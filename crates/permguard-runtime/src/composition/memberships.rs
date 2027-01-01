// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a Host, in the three turns a start takes them in:
//!
//! | Turn      | What it does                                                                     |
//! | --------- | -------------------------------------------------------------------------------- |
//! | [`open`]  | opens the side each space takes of them, and the secrets it keeps                |
//! | [`serve`] | serves the sessions of the members, and the API they are administered by         |
//! | [`drive`] | runs the passes that keep them: leases, zone keys, joins, shipping and imports   |

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_host::composition::{Backend, Declaration, FenceGate};
use permguard_host::membership::Sides;
use permguard_host::secrets::{Coordinator, SpaceSecrets};
use permguard_host::tasks::contracts::Contracts;
use permguard_host_core::ids::PlaneId;

use super::identity::Identified;
use super::storage::OpenedStorage;

mod passes;
mod served;

pub(super) use passes::{DeliveredZoneKeys, drive};
pub(super) use served::{Served, calls_out, serve};

/// The memberships of this Host, open and recovered.
pub(super) struct Memberships {
    /// What coordinates the zones of the tenants of each Control Plane's space.
    pub(super) coordinators: BTreeMap<PlaneId, Coordinator>,
    /// The secrets of each side's space, by tenant.
    pub(super) secrets: BTreeMap<PlaneId, Arc<dyn SpaceSecrets>>,
    pub(super) sides: Sides,
    /// The tasks this Host can take a part in.
    pub(super) contracts: Arc<Contracts>,
}

/// The memberships (WP-4.1): each space's own side, a Control Plane's the memberships it
/// coordinates, a Data Plane's those it follows its Control Plane with
/// (`req1-iam-community.md` Host Space Capabilities, Membership sides): its store in the
/// space on the volume, rows keyed by its plane id on the shared backend, so a membership
/// mutation a crash left open is resolved before anything reads it.
///
/// `declared` is what the Planes of this Host declare, and `fences` the tenant fences of each Control
/// Plane's space.
pub(super) fn open(
    declared: &[Declaration],
    storage: &OpenedStorage,
    identified: &Identified,
    fences: &BTreeMap<PlaneId, Arc<FenceGate>>,
) -> Result<Memberships> {
    let backend = storage.backend.open();
    // A coordinator restored for disaster recovery on the shared backend re-anchors each
    // membership's chain at its first revision since, as a volume's does (BUG-0199).
    let restored = match backend {
        Backend::Shared(shared) => permguard_host::restore::anchor(shared.restore.as_ref())
            .map_err(anyhow::Error::msg)
            .context("reading the restore of the shared backend")?,
        Backend::Volume(_) => None,
    };
    // The task contracts this Host speaks and the sides of them it takes: its own and those
    // its selected Planes declare (WP-4.4, ISO-007), so an approval names no task this Host
    // cannot serve.
    let contracts = Arc::new(
        declared
            .iter()
            .try_fold(
                permguard_host::membership::contracts::contracts(),
                Contracts::with_declared,
            )
            .context("reading the task contracts of the Planes")?,
    );
    let sides = Sides::new(
        identified
            .placed
            .iter()
            .filter(|placed| permguard_host::membership::keeps_a_side(placed.space.kind()))
            .map(|placed| {
                let plane_id = placed.space.plane_id();
                let store = match backend {
                    Backend::Volume(volume) => permguard_host::membership::Store::open(
                        volume,
                        plane_id,
                        Arc::clone(&contracts),
                    )
                    .with_context(|| {
                        format!(
                            "opening the memberships of {} on {}",
                            placed.space.identifier(),
                            volume.root().display()
                        )
                    })?,
                    Backend::Shared(shared) => permguard_host::membership::Store::open_in(
                        (shared
                            .handle::<permguard_host::membership::store::SharedMembers>()
                            .context("the shared backend keeps no memberships")?
                            .space)(plane_id),
                        Arc::clone(&contracts),
                        restored.clone(),
                    )
                    .with_context(|| {
                        format!("opening the memberships of {}", placed.space.identifier())
                    })?,
                };
                Ok(permguard_host::membership::Side {
                    space: placed.space.clone(),
                    store,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    );
    // A Control Plane's space follows none: it is its own `control` coordinator, so a remote
    // one it held is ignored; every other space follows the one its configuration names, local
    // or remote (iteration 05, decision C6; CL Memberships).
    sides.hold_control_planes();
    for side in sides.iter() {
        // A member's leases are written once a backup barrier lowers, as the rings' maintenance
        // waits: the snapshot holds the memberships it was inventoried with (BUG-0475).
        if let Some(engine) = &identified.file_mutations {
            side.store.set_hold(Arc::new(engine.barrier()));
        }
        identified
            .mutations
            .recover(&permguard_host::membership::Memberships(&side.store))
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "recovering the membership mutations of {} a crash left open",
                    side.space.identifier()
                )
            })?;
        // No new invitation, enrollment or approval naming a tenant its fence does not serve
        // (Tenants): the fences of the Control Plane whose side it is.
        if let Some(gate) = fences.get(&side.space.plane_id()) {
            side.store.hold_fences(Arc::clone(gate));
        }
        // The Control Plane reads the Authority Plane's revocations for the memberships it
        // coordinates: until its first successful read since this start, and past
        // `revocation.max_staleness` with none since the last, nothing is admitted (the one
        // rule of `registration::revocations`).
        if side.coordinates() {
            // Every change of the memberships it coordinates is a security mutation of the
            // Control Plane's space, replayed by `restore reconcile` (Restore and clone).
            side.store
                .number_security(Arc::clone(&identified.mutations), side.space.plane_id());
            side.store.require_revocations(Arc::new(
                permguard_host::registration::revocations::Freshness::new(
                    identified.config.revocation_max_staleness(),
                ),
            ));
        }
    }
    // Each side's space keeps its secrets by tenant (`req1-iam-community.md` Files on the
    // volume, Secrets; Tenants on the volume): `spaces/<plane_id>/secrets/tenants/<tenant>/`
    // on the volume, rows keyed by its plane id and tenant on the shared backend, sealed by
    // the `file` custody's key-encryption key, bound to this Host. A Control Plane's space
    // keeps there the zone root it mints per tenant, a Data Plane's the zone keys its Control
    // Plane delivered to it.
    let secrets: BTreeMap<PlaneId, Arc<dyn SpaceSecrets>> = {
        // What one space keeps there, by its plane id.
        let open: Box<dyn Fn(PlaneId) -> Result<Arc<dyn SpaceSecrets>> + '_> = match backend {
            Backend::Volume(volume) => Box::new(|plane_id| {
                let secrets =
                    permguard_host::secrets::files::FileSpaceSecrets::open(volume, plane_id)?;
                Ok(Arc::new(secrets))
            }),
            Backend::Shared(shared) => {
                let sealer = Arc::new(
                    identified
                        .custodian
                        .sealer(identified.identity.host_id())
                        .map_err(anyhow::Error::msg)
                        .context("sealing the spaces' secrets")?,
                );
                Box::new(move |plane_id| Ok((shared.secrets)(Arc::clone(&sealer) as _, plane_id)))
            }
        };
        sides
            .iter()
            .map(|side| {
                let plane_id = side.space.plane_id();
                let secrets = open(plane_id).with_context(|| {
                    format!("opening the secrets of {}", side.space.identifier())
                })?;
                Ok((plane_id, secrets))
            })
            .collect::<Result<_>>()?
    };
    // Each Control Plane's space coordinates the zones of its tenants with the roots it keeps,
    // at `operations.secrets.zone_key_version`, this Host the authority of their keys (WP-3.3).
    let zone_key_version: permguard_host::secrets::KeyVersion = identified
        .config
        .secrets_zone_key_version()
        .parse()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let coordinators: BTreeMap<PlaneId, Coordinator> = sides
        .coordinating()
        .filter_map(|side| {
            let plane_id = side.space.plane_id();
            secrets.get(&plane_id).map(|secrets| {
                (
                    plane_id,
                    Coordinator::new(
                        Arc::clone(secrets),
                        identified.identity.host_id(),
                        zone_key_version,
                    ),
                )
            })
        })
        .collect();
    for side in sides.coordinating() {
        // The version keys are delivered at, what the member view compares a receipt with
        // (BUG-0097).
        side.store.hold_root_version(zone_key_version.get());
    }
    Ok(Memberships {
        coordinators,
        secrets,
        sides,
        contracts,
    })
}
