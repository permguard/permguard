// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The offline restore of a Host on `postgresql-s3` (`req1-iam-community.md` Restore and clone,
//! One semantics on both backends): what of it reaches the database and the bucket, as
//! `permguard_host::restore` reaches a volume's files.
//!
//! | On a volume                                  | Here                                              |
//! | -------------------------------------------- | ------------------------------------------------- |
//! | `LOCK` held, the claim generation raised     | the Host's lease taken by the restore: [`Fence`]  |
//! | `host/identity/BOOT`, the last start         | the identity's start record: [`last_start`]       |
//! | the mutation journal's last `security_seq`s  | `permguard_security_seq`: [`security_seqs`]       |
//! | `host/shipped.cbor`, what the Audit Plane acknowledged | `permguard_shipped`: [`shipped`]        |
//! | the layout scan of `spaces/` and `tenants/`  | the registry and the tenant keys: [`layout_findings`] |
//! | a `clone` removes every directory of `spaces/` | [`Fence::retire_copied_spaces`]                 |
//! | a backup's barrier goes with the process     | the snapshot's barrier lowered: [`lower_barrier`] |
//! | `host spaces remove` deletes `spaces/<plane_id>/` | its rows: [`remove_space`], then its objects: [`retire_space_objects`] |

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use permguard_core::identifier::Uuid;

use permguard_core::security::SecuritySeq;
use permguard_host::audit::ship::{Shipped, ShippedStore as _};
use permguard_host::restore::RestoreStore;
use permguard_host::spaces::Floors;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::records::Boot;
use permguard_host_postgres::host_state::SharedShipped;
use permguard_postgres as pg;

use crate::{Connected, Owner};

/// The fence of a restore: the Host's lease, held by the restore under a holder of its own, its
/// generation the one the plan binds. While the restore runs, every unit of work it opens checks
/// that the holding is still its own ([`Fence::guard`]), so a restore that lost its fence writes
/// nothing.
#[derive(Clone)]
pub struct Fence {
    database: pg::Database,
    lease: pg::lease::Lease,
}

impl Fence {
    /// Takes the Host's lease as `holder` for `ttl`, or extends the holding `holder` has: `None`
    /// while another holds it, an instance of the Host or a restore planned under another holder.
    pub fn take(connected: &Connected, holder: &str, ttl: Duration) -> Result<Option<Self>> {
        Ok(
            permguard_host_postgres::host_state::take_fence(&connected.database, holder, ttl)
                .map_err(anyhow::Error::msg)
                .context("taking the Host's lease")?
                .map(|lease| Self {
                    database: connected.database.clone(),
                    lease,
                }),
        )
    }

    /// The generation of the holding: a new holder's always exceeds every one before it.
    pub fn generation(&self) -> u64 {
        u64::try_from(self.lease.generation).unwrap_or(0)
    }

    /// Makes the holding the fence of every unit of work this thread opens on the database, until
    /// the answer is dropped.
    #[must_use]
    pub fn guard(&self) -> pg::database::Fenced {
        self.database.fenced(self.lease.clone())
    }

    /// The restore marker, written under this holding.
    pub fn marker(&self) -> Arc<dyn RestoreStore> {
        Arc::new(permguard_host_postgres::host_state::SharedRestore::under(
            self.database.clone(),
            self.lease.clone(),
        ))
    }

    /// Ends the holding now, so the next start takes the Host's lease at once.
    pub fn release(&self) -> Result<()> {
        permguard_host_postgres::host_state::release_fence(&self.database, &self.lease)
            .map_err(anyhow::Error::msg)
            .context("releasing the Host's lease")
    }

    /// Keeps `floors` in the registry of the spaces, under this holding: what the Host publishes
    /// from then on is above each.
    pub fn publish_above(&self, floors: &Floors) -> Result<()> {
        permguard_host_postgres::host_state::publish_above(&self.database, &self.lease, floors)
            .map_err(anyhow::Error::msg)
            .context("keeping what the Host publishes above")
    }

    /// The space `plane_id` removed again, its rows and its objects, under this holding: what
    /// `restore reconcile` does when it replays a `host spaces remove`. Answers whether the
    /// registry held it. The registry holds from then on what the record of the removal says the
    /// space had `published`, and what it had in the restored database, which the one of `owners`,
    /// those the program links, that keeps its Plane's tables reads.
    pub fn retire_space(
        &self,
        connected: &Connected,
        owners: &[Owner],
        plane_id: PlaneId,
        published: &Floors,
    ) -> Result<bool> {
        let registry = permguard_host_postgres::host_state::SharedSpaces::read(&self.database)
            .map_err(anyhow::Error::msg)?;
        let mut floors = match registry.get(plane_id) {
            Some(space) => published_by(connected, owners, space).map_err(anyhow::Error::msg)?,
            None => Floors::default(),
        };
        floors.merge(published);
        let held = permguard_host_postgres::host_state::retire_space(
            &self.database,
            &self.lease,
            plane_id,
            &floors,
        )
        .map_err(anyhow::Error::msg)
        .context("retiring the space's rows")?;
        retire_space_objects(connected, plane_id)?;
        Ok(held)
    }

    /// What a `clone` restore does to the snapshot's spaces (`req1-iam-community.md` Restore and
    /// clone: `clone` starts no copied space): every row keyed by a space but the Host's own, the
    /// registry's with them, whoever keeps it, in one transaction under this holding; then every object of a space in the bucket, `<plane_id>/…` below the
    /// deployment's prefix, which no row names any longer. A run a crash interrupted after the
    /// rows finds the objects left and removes them. Answers how many objects were removed.
    pub fn retire_copied_spaces(&self, connected: &Connected) -> Result<usize> {
        permguard_host_postgres::host_state::retire_spaces(&self.database, &self.lease)
            .map_err(anyhow::Error::msg)
            .context("retiring the copied spaces' rows")?;
        let objects = connected
            .bucket
            .list("")
            .context("listing the bucket's prefix")?;
        let mut removed = 0;
        for object in objects {
            let space = object
                .key
                .split('/')
                .next()
                .and_then(Uuid::parse)
                .map(|space| PlaneId::from_bytes(*space.as_bytes()));
            if space.is_some_and(|space| space != PlaneId::HOST) {
                connected
                    .bucket
                    .delete(&object.key)
                    .with_context(|| format!("removing {}", object.key))?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Removes the space `plane_id` of the Host this backend keeps (`req1-iam-community.md`
/// Configuration and runtime state: `permguard host spaces remove`), `owners` those of the tables
/// the program links, offline, under the Host's lease taken as `holder` and held to the end: refused
/// while an instance holds it. One operation of `engine`, a security mutation of the Host's own
/// space, deletes every row of the space, its keys and its registry row with them. Its objects in
/// the bucket are the caller's to remove once this answered, with [`retire_space_objects`]: removed
/// before the commit, a crash would put back rows whose objects are gone.
pub fn remove_space(
    connected: &Connected,
    owners: &[Owner],
    engine: &dyn permguard_host::operations::mutation::Engine,
    plane_id: PlaneId,
    initiator: &str,
    holder: &str,
) -> std::result::Result<
    permguard_host::spaces::Space,
    permguard_host::operations::mutation::MutationError<String>,
> {
    let store =
        permguard_host_postgres::host_state::SharedSpaces::new(connected.database.clone(), holder);
    let state = SharedState {
        store: &store,
        connected,
        owners,
    };
    permguard_host::spaces::remove(engine, &store, plane_id, initiator, &state)
}

/// Whether the Host recorded that it removed the space `plane_id`: what of it may be left is its
/// objects, which [`retire_space_objects`] removes.
pub fn removal_recorded(connected: &Connected, plane_id: PlaneId) -> Result<bool> {
    permguard_host_postgres::host_state::removal_recorded(&connected.database, plane_id)
        .map_err(anyhow::Error::msg)
        .context("reading the removals of spaces")
}

/// The rows of a space, which its removal deletes in its own transaction. The layout is one for the
/// whole database, so none goes with a space.
struct SharedState<'a> {
    store: &'a permguard_host_postgres::host_state::SharedSpaces,
    connected: &'a Connected,
    owners: &'a [Owner],
}

/// The highest number `space` published under each name: the epochs of its rings, and its documents
/// as the one of `owners` that keeps its Plane's tables reads them.
fn published_by(
    connected: &Connected,
    owners: &[Owner],
    space: &permguard_host::spaces::Space,
) -> std::result::Result<Floors, String> {
    let plane_id = space.plane_id();
    let mut floors = permguard_host_postgres::ring::published_in(&connected.database, plane_id)
        .map_err(|error| format!("reading the keys it signed with: {error}"))?;
    for owner in owners.iter().filter(|owner| owner.keeps(space.kind())) {
        if let Some(published) = owner.published {
            let documents = published(connected, plane_id)
                .map_err(|error| format!("reading what it published: {error:#}"))?;
            floors.merge(&documents);
        }
    }
    Ok(floors)
}

impl permguard_host::spaces::SpaceState for SharedState<'_> {
    fn published(
        &self,
        space: &permguard_host::spaces::Space,
    ) -> std::result::Result<Floors, String> {
        published_by(self.connected, self.owners, space)
    }

    fn unlay(
        &self,
        _space: &permguard_host::spaces::Space,
        _left: &permguard_host::spaces::Spaces,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    fn remove(&self, plane_id: PlaneId) -> std::result::Result<bool, String> {
        self.store.retire(plane_id).map(|()| true)
    }
}

/// Removes every object of the space `plane_id` from the bucket, `<plane_id>/…` below the
/// deployment's prefix, which no row names once its rows are gone (`req1-iam-community.md`
/// Configuration and runtime state: `permguard host spaces remove`). Answers how many.
pub fn retire_space_objects(connected: &Connected, plane_id: PlaneId) -> Result<usize> {
    let prefix = format!("{plane_id}/");
    let objects = connected
        .bucket
        .list(&prefix)
        .context("listing the space's objects")?;
    let mut removed = 0;
    for object in objects {
        connected
            .bucket
            .delete(&object.key)
            .with_context(|| format!("removing {}", object.key))?;
        removed += 1;
    }
    Ok(removed)
}

/// The record of the Host's last start, `None` when it never started: the boot id the snapshot
/// last recorded, which a restore's plan and run read before their own open of the identity
/// records theirs.
pub fn last_start(connected: &Connected) -> Result<Option<Boot>> {
    permguard_host_postgres::identity::PostgresIdentity::new(connected.database.clone())
        .last_start()
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("reading the identity's last start")?
        .map(|bytes| {
            Boot::decode(&bytes)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("reading the identity's last start")
        })
        .transpose()
}

/// The restore marker the database holds, `None` when the Host was never restored.
pub fn marker(connected: &Connected) -> Result<Option<permguard_host::restore::Marker>> {
    permguard_host_postgres::host_state::SharedRestore::new(connected.database.clone(), "")
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the restore marker")
}

/// The last number of each space's `security_seq` the database holds.
pub fn security_seqs(connected: &Connected) -> Result<BTreeMap<PlaneId, SecuritySeq>> {
    permguard_host_postgres::host_state::security_seqs(&connected.database)
        .map_err(anyhow::Error::msg)
        .context("reading the spaces' `security_seq`")
}

/// What the Audit Plane acknowledged of the Host's trails, as the database holds it.
pub fn shipped(connected: &Connected) -> Result<Shipped> {
    SharedShipped::new(connected.database.clone(), "restore")
        .load()
        .map_err(anyhow::Error::msg)
}

/// The rings the database holds, by name.
pub fn held_rings(connected: &Connected) -> Result<Vec<String>> {
    permguard_host_postgres::ring::held(&connected.database)
        .context("reading the rings the database holds")
}

/// The damage the restore's scan finds in the layout of the shared state: a registry that does
/// not read, a space under the Host's own plane id, a tenant's row keyed by no tenant.
pub fn layout_findings(connected: &Connected) -> Result<Vec<String>> {
    permguard_host_postgres::host_state::layout_findings(&connected.database)
        .map_err(anyhow::Error::msg)
        .context("scanning the shared state")
}

/// Lowers the backup barrier the snapshot was taken in, which no instance of the restored Host
/// prepared, under the restore's fence: as a volume's barrier goes with its process, mutations of
/// the restored Host, the restore's own first, are not held by it.
pub fn lower_barrier(connected: &Connected) -> Result<()> {
    permguard_host_postgres::backups::lower_any(&connected.database)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("lowering the snapshot's backup barrier")
}
