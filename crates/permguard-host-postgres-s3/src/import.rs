// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The import of a stopped volume into the `postgresql-s3` backend (iteration 03, WP-28.1): the
//! volume's layout read in this one place, each store carried by the importer WP-27.6 gave it,
//! under the names the backend keeps it under.
//!
//! | Step        | What it does                                                                         |
//! | ----------- | ------------------------------------------------------------------------------------ |
//! | at rest     | no mutation left open, no trail its index names lost: a start on files settles them  |
//! | into nothing | the deployment written as importing, the volume's id, refused over one already kept |
//! | stores      | each store read without writing and written in a transaction of its own: the Host's, then each Plane's by its own adapter ([`Owner::import`]) |
//! | completed   | the deployment cleared last: a start refuses a database an import did not complete   |
//!
//! What is not carried is what the backend's own rules leave behind (decision X117): what a deleted
//! zone or ledger left, temporaries, a frame's claim, and the Data Plane's state. A Plane whose adapter
//! carries nothing is said, with its space, for a volume that keeps one.

use std::sync::Arc;

use anyhow::{Context, Result, bail};

use permguard_core::Config;
use permguard_host::secrets::sealed::Sealer;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::volume::Volume;
use permguard_postgres as pg;

use crate::stores::{CLOCK_MARK, trails as kept_trails};
use crate::streams::PostgresRuns;
use crate::{Connected, Owner, OwnerOf, claim_prefix};

/// What one import carried: each store's name and how many records of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    /// The id the deployment keeps: the volume's.
    pub deployment: [u8; 16],
    /// Each store carried, in the order it was, and how many of its records.
    pub stores: Vec<(&'static str, usize)>,
}

impl Imported {
    /// Says the store `store` was carried, and how many `records` of it.
    pub fn carried(&mut self, store: &'static str, records: usize) {
        tracing::info!(
            event.name = "storage.import_store",
            component = "host",
            store,
            records,
            "a store of the volume was imported"
        );
        self.stores.push((store, records));
    }
}

/// An error as text: what a store answers that is not a [`std::error::Error`] of its own.
pub fn said<E: std::fmt::Display>(error: E) -> anyhow::Error {
    anyhow::anyhow!("{error}")
}

/// What an import reads, and what it writes into: the volume, claimed by this process and at rest,
/// and the backend, which holds nothing.
pub struct Import<'a> {
    /// The server's configuration on the backend, its working directory the volume's.
    pub config: &'a Config,
    pub volume: &'a Volume,
    pub connected: &'a Connected,
    /// Seals the secrets the backend keeps sealed, under the custody's key-encryption key.
    pub sealer: &'a Arc<Sealer>,
}

/// Carries what `import` names, every store of the Host and those each of `planes` carries, as the
/// volume kept it.
pub fn volume(import: &Import<'_>, planes: &[Owner]) -> Result<Imported> {
    let Import {
        volume,
        connected,
        sealer,
        ..
    } = *import;
    at_rest(volume)?;
    let database = &connected.database;
    let id = volume.id();
    if !permguard_host_postgres::deployment::begin_import(database, &id)
        .context("writing the deployment")?
    {
        bail!(
            "the database keeps a deployment already: a server started on it, or an import began; \
             a volume is imported into a database that holds nothing"
        );
    }
    // The prefix is the new deployment's from its first byte (iteration 05, WP-37.4).
    claim_prefix(&connected.bucket, &id, true)?;
    let mut imported = Imported {
        deployment: id,
        stores: Vec::new(),
    };
    host(volume, connected, sealer, &mut imported)?;
    host_state(volume, database, &mut imported)?;
    for plane in planes {
        match plane.import {
            Some(carry) => carry(import, &mut imported)?,
            None => say_left(volume, plane)?,
        }
    }
    streams(volume, connected, &mut imported)?;
    if !permguard_host_postgres::deployment::complete_import(database, &id)
        .context("completing the deployment")?
    {
        bail!("the database keeps no import of this volume under way: another wrote to it");
    }
    Ok(imported)
}

/// The spaces of `volume` that hold state of `plane`: those of its kind, or the Host's for a Plane
/// that runs in none and keeps something there.
fn left(volume: &Volume, plane: &Owner) -> Result<Vec<PlaneId>> {
    use permguard_host::spaces::SpaceStore as _;

    let OwnerOf::Plane { kind, .. } = plane.of else {
        return Ok(Vec::new());
    };
    let Some(kind) = kind else {
        let kept = permguard_host::composition::spaceless_data(volume.root(), plane.schema.scope);
        return Ok(kept.exists().then_some(PlaneId::HOST).into_iter().collect());
    };
    let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the space registry")?
        .unwrap_or_default();

    Ok(spaces
        .iter()
        .filter(|space| space.kind() == kind)
        .map(|space| space.plane_id())
        .collect())
}

/// Says the state of `plane` that stays on `volume`, for each space that holds some.
fn say_left(volume: &Volume, plane: &Owner) -> Result<()> {
    for space in left(volume, plane)? {
        tracing::warn!(
            event.name = "storage.import_left",
            component = "host",
            store = plane.schema.scope,
            %space,
            "the import carries nothing of this Plane: what its space holds stays on the volume, \
             and it starts empty on the backend"
        );
    }
    Ok(())
}

/// The Host's state a volume keeps under `host/`: the space registry, each space's last
/// `security_seq`, the platform record and what the Audit Plane acknowledged, into the Host's
/// shared state, then the registrations on both sides.
fn host_state(volume: &Volume, database: &pg::Database, imported: &mut Imported) -> Result<()> {
    use permguard_host::audit::ship::ShippedStore as _;
    use permguard_host::platform::PlatformStore as _;
    use permguard_host::spaces::SpaceStore as _;

    let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the space registry")?
        .unwrap_or_default();
    let platform = permguard_host::platform::VolumePlatform::new(volume.root())
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the platform record")?;
    let engine = permguard_host::operations::mutation::Mutations::open_offline(
        volume,
        permguard_host::membership::registry(),
        permguard_core::build::VERSION,
    )
    .map_err(anyhow::Error::msg)
    .context("opening the mutation journal")?;
    let counters: Vec<_> = spaces
        .iter()
        .filter_map(|space| {
            engine
                .last_security_seq(&space.plane_id())
                .map(|last| (space.plane_id(), last))
        })
        .collect();
    drop(engine);
    let shipped = permguard_host::audit::ship::VolumeShipped::new(volume.root())
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading what the Audit Plane acknowledged")?;
    let shipped = (!shipped.0.is_empty()).then_some(shipped);
    permguard_host_postgres::host_state::import(
        database,
        &spaces,
        platform.as_ref(),
        &counters,
        shipped.as_ref(),
    )
    .map_err(anyhow::Error::msg)
    .context("importing the Host's shared state")?;
    imported.carried("spaces", spaces.iter().count());
    imported.carried("security_seq", counters.len());
    imported.carried("platform", usize::from(platform.is_some()));
    imported.carried(
        "audit acknowledgements",
        shipped.as_ref().map_or(0, |shipped| shipped.0.len()),
    );
    registrations(volume, &spaces, database, imported)
}

/// The registrations a volume keeps, on both sides: each coordinating space's registry, below
/// `spaces/<plane_id>/members/registrations`, and the Host's own enrollments and registrations,
/// `host/registered`. Without them a coordinator served from the backend holds no registration of
/// the Hosts that registered with it on the volume, and refuses their sessions.
fn registrations(
    volume: &Volume,
    spaces: &permguard_host::spaces::Spaces,
    database: &pg::Database,
    imported: &mut Imported,
) -> Result<()> {
    use permguard_host::registration::host::RegisteredStore as _;
    use permguard_host::registration::registrar::RegistrationStore as _;
    use permguard_host::registration::store::{
        MEMBERS, REGISTRY, VolumeRegistered, VolumeRegistrations,
    };

    let mut registries = Vec::new();
    for space in spaces.iter() {
        let kept = volume
            .root()
            .join(permguard_host::spaces::DIRECTORY)
            .join(space.plane_id().to_string())
            .join(MEMBERS)
            .join(REGISTRY);
        if !kept.is_file() {
            continue;
        }
        let registry = VolumeRegistrations::new(volume.root(), space.plane_id())
            .load()
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "reading the registrations of the space {}",
                    space.plane_id()
                )
            })?;
        registries.push((space.plane_id(), registry));
    }
    let registered = VolumeRegistered::new(volume.root())
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the Host's registrations")?;
    let registered = (!registered.coordinators.is_empty()).then_some(registered);
    permguard_host_postgres::registrations::import(database, &registries, registered.as_ref())
        .map_err(anyhow::Error::msg)
        .context("importing the registrations")?;
    imported.carried("registries", registries.len());
    imported.carried("host registrations", usize::from(registered.is_some()));
    Ok(())
}

/// Refuses a volume a start on files has something left to settle on: an operation the mutation
/// engine began and did not end, or a trail its index names and the volume lacks.
fn at_rest(volume: &Volume) -> Result<()> {
    let mutations = permguard_host::operations::mutation::Mutations::open_offline(
        volume,
        permguard_host::membership::registry(),
        permguard_core::build::VERSION,
    )
    .map_err(said)
    .context("opening the volume's mutation journal")?;
    let open = mutations.open_intents();
    if !open.is_empty() {
        bail!(
            "{} operation(s) began on the volume and did not end: start the server on files once, \
             so it settles them, then import",
            open.len()
        );
    }
    Ok(())
}

/// The Host's stores: its identity and keys, its memberships and peers, its secrets and trust,
/// its holds and plans, its clock and its trails.
fn host(
    volume: &Volume,
    connected: &Connected,
    sealer: &Arc<Sealer>,
    imported: &mut Imported,
) -> Result<()> {
    use permguard_host::keys::slots::copy_into as copy_slots;
    use permguard_host_core::rings::HOST_IDENTITY;

    let database = &connected.database;
    let now = permguard_core::time::unix_now();

    let identity = permguard_host::identity::files::FileIdentity::open(volume)
        .map_err(said)
        .context("opening the identity")?;
    permguard_host_postgres::identity::PostgresIdentity::new(database.clone())
        .import(&identity.export().map_err(said)?)
        .map_err(said)
        .context("importing the identity")?;
    imported.carried("identity", 1);
    let (_, keys) = permguard_host::identity::files::directories(volume)?;
    let slots = copy_slots(
        &permguard_host::keys::slots::files::FileSlots::new(keys),
        &permguard_host_postgres::slots::PostgresSlots::new(database.clone(), HOST_IDENTITY),
    )
    .map_err(said)
    .context("importing the identity's key slots")?;
    imported.carried("identity key slots", slots);
    let (rings, ring_slots) = rings(volume, database)?;
    imported.carried("key rings", rings);
    imported.carried("key ring slots", ring_slots);

    // Each space's side of its memberships, under its plane id there as under
    // `spaces/<plane_id>/members/` here: a space that never kept one is laid out by nothing.
    let members = {
        use permguard_host::spaces::SpaceStore as _;
        let mut carried = 0;
        let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
            .load()
            .map_err(anyhow::Error::msg)
            .context("reading the space registry")?
            .unwrap_or_default();
        for space in spaces.iter().filter(|space| {
            permguard_host::membership::keeps_a_side(space.kind())
                && permguard_host::membership::files::FileMembers::held(volume, space.plane_id())
        }) {
            carried +=
                permguard_host::membership::files::FileMembers::open(volume, space.plane_id())
                    .map_err(said)
                    .with_context(|| {
                        format!("opening the memberships of the space {}", space.plane_id())
                    })?
                    .copy_into(&permguard_host_postgres::members::PostgresMembers::new(
                        database.clone(),
                        space.plane_id(),
                    ))
                    .map_err(said)
                    .with_context(|| {
                        format!(
                            "importing the memberships of the space {}",
                            space.plane_id()
                        )
                    })?;
        }
        carried
    };
    imported.carried("memberships", members);
    let witnesses = permguard_host_postgres::witnesses::PostgresWitnesses::new(database.clone())
        .import(
            &permguard_host::secrets::files::FileWitnesses::open(volume)
                .map_err(said)?
                .export()
                .map_err(said)?,
        )
        .map_err(said)
        .context("importing the secrets' witnesses")?;
    imported.carried("secret witnesses", witnesses);
    // Each space's secrets, by tenant, under its plane id there as under
    // `spaces/<plane_id>/secrets/tenants/<tenant>/` here: the zone roots a Control Plane's space
    // minted and the zone keys a member space was delivered, each sealed again for this Host.
    let (roots, delivered) = {
        use permguard_host::secrets::SpaceSecrets as _;
        use permguard_host::spaces::SpaceStore as _;
        let (mut roots, mut delivered) = (0, 0);
        let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
            .load()
            .map_err(anyhow::Error::msg)
            .context("reading the space registry")?
            .unwrap_or_default();
        for space in spaces.iter().filter(|space| {
            permguard_host::secrets::files::FileSpaceSecrets::held(volume, space.plane_id())
        }) {
            let source =
                permguard_host::secrets::files::FileSpaceSecrets::open(volume, space.plane_id())
                    .map_err(said)?;
            let target = permguard_host_postgres::space_secrets::PostgresSpaceSecrets::new(
                database.clone(),
                Arc::clone(sealer),
                space.plane_id(),
            );
            for (tenant, version, root) in source.export_roots().map_err(said)? {
                target
                    .keep_root(tenant, version, &root)
                    .map_err(said)
                    .context("importing a zone root")?;
                roots += 1;
            }
            for (tuple, key) in source.export_delivered().map_err(said)? {
                target
                    .keep(&tuple, &key)
                    .map_err(said)
                    .context("importing a delivered zone key")?;
                delivered += 1;
            }
        }
        (roots, delivered)
    };
    imported.carried("zone roots", roots);
    imported.carried("delivered zone keys", delivered);
    let versions =
        permguard_host::identity::witness::files::FileVersionWitnesses::new(volume.root())
            .export()
            .map_err(said)?;
    let target =
        permguard_host_postgres::witnesses::PostgresVersionWitnesses::new(database.clone());
    target
        .import(&versions)
        .map_err(said)
        .context("importing the versions' witnesses")?;
    imported.carried("version witnesses", versions.len());

    let held = permguard_host::authz::held::files::FileHeld::open(volume)?;
    let (carried, left) = permguard_host::authz::authority::carry_held(
        permguard_host::authz::held::HeldStore::keys(&held)
            .map_err(said)?
            .as_ref(),
        &held.export().map_err(said)?,
        &permguard_host_postgres::held::PostgresHeld::new(database.clone()),
        now,
    )
    .map_err(said)
    .context("importing what the Host held of the Authority Plane")?;
    if left > 0 {
        tracing::warn!(
            event.name = "storage.import_left",
            component = "host",
            store = "held status lists",
            left,
            "status lists that do not verify under the held key set were not carried, as a \
             start does not restore them"
        );
    }
    imported.carried("held status lists", carried);
    let bootstrap = permguard_host::authz::store::BootstrapStore::bootstrap(
        &permguard_host::authz::store::files::FileBootstrap::open(volume).map_err(said)?,
    )
    .map_err(said)?;
    if let Some(commitment) = &bootstrap {
        permguard_host_postgres::bootstrap::PostgresBootstrap::new(database.clone())
            .import(commitment)
            .map_err(said)
            .context("importing the bootstrap principal")?;
    }
    imported.carried("bootstrap principal", usize::from(bootstrap.is_some()));
    let holds = match permguard_host::holds::files::FileHolds::open_to_read(volume)? {
        Some(holds) => permguard_host::holds::HoldStore::list(&holds).map_err(said)?,
        None => Vec::new(),
    };
    let holds = permguard_host_postgres::holds::PostgresHolds::new(database.clone())
        .import(&holds)
        .map_err(said)
        .context("importing the holds")?;
    imported.carried("holds", holds);
    let (replay, _) =
        permguard_host::api::replay::files::FileReplay::open(volume, now).map_err(said)?;
    let plans = permguard_host_postgres::replay::PostgresReplay::new(database.clone())
        .import(&permguard_host::api::replay::ReplayStore::plans(&replay).map_err(said)?)
        .map_err(said)
        .context("importing the plans")?;
    imported.carried("plans", plans);

    use permguard_host::time::ClockMark as _;
    if let Some(mark) = permguard_host::time::files::FileClockMark::open(volume)?
        .read()
        .map_err(said)?
    {
        permguard_host_postgres::time::PostgresClockMark::new(
            Arc::new(database.clone()),
            CLOCK_MARK,
        )
        .raise(mark)
        .map_err(said)
        .context("importing the clock's mark")?;
    }
    imported.carried("clock mark", 1);

    let trails = trails(volume, connected)?;
    imported.carried("audit trails", trails);
    Ok(())
}

/// Every ring of the volume, the Host's below `host/keys/` and each space's below
/// `spaces/<plane_id>/keys/`, its records and the slots of its private keys, each under the ring's
/// name, read from its journal; the retired rings' records go with the ring they were. Answers how
/// many rings and how many slots.
fn rings(volume: &Volume, database: &pg::Database) -> Result<(usize, usize)> {
    use permguard_host::keys::ring::files::{DIRECTORY, FileRing, PRIVATE, RETIRED, name_in};

    // The Host's sets are named by the Host, `host.<set>`; a space's by its journal's kids,
    // `<plane_id>.<kind>:<thumbprint>`, its directory naming only the set.
    let mut homes = Vec::new();
    if let Some(keys) = existing(volume.host(), DIRECTORY)? {
        homes.push((keys, true));
    }
    let root = Dir::open(volume.root())?;
    if let Some(spaces) = existing(&root, permguard_host::spaces::DIRECTORY)? {
        for space in spaces.subdirs()? {
            if let Some(keys) = existing(&spaces.subdir(&space, false)?, DIRECTORY)? {
                homes.push((keys, false));
            }
        }
    }
    let (mut rings, mut slots) = (0, 0);
    for (keys, hosts) in homes {
        for set in keys.subdirs()? {
            if set == RETIRED {
                continue;
            }
            let dir = keys.subdir(&set, false)?;
            let ring = if hosts {
                format!("host.{set}")
            } else {
                let Some(ring) = name_in(&dir)
                    .map_err(said)
                    .with_context(|| format!("reading the ring of `{set}`"))?
                else {
                    continue;
                };
                ring
            };
            let private = existing(&dir, PRIVATE)?;
            let records = FileRing::open(dir, &ring)
                .map_err(said)?
                .export()
                .map_err(said)
                .with_context(|| format!("reading the ring `{ring}`"))?;
            permguard_host_postgres::ring::PostgresRing::new(database.clone(), &ring)
                .import(&records)
                .map_err(said)
                .with_context(|| format!("importing the ring `{ring}`"))?;
            if let Some(private) = private {
                slots += permguard_host::keys::slots::copy_into(
                    &permguard_host::keys::slots::files::FileSlots::new(private),
                    &permguard_host_postgres::slots::PostgresSlots::new(database.clone(), &ring),
                )
                .map_err(said)
                .with_context(|| format!("importing the slots of the ring `{ring}`"))?;
            }
            rings += 1;
        }
    }
    Ok((rings, slots))
}

/// Every audit trail of the volume, each as it was. A trail the volume's index names and the
/// volume lacks refuses: on files it is said at every start, and no record of it is carried.
fn trails(volume: &Volume, connected: &Connected) -> Result<usize> {
    use permguard_host::audit::store::{FileTrails, Trails as _};

    let day = permguard_host::audit::trail::day_name(permguard_core::time::unix_now());
    let (files, lost) = FileTrails::open(volume, &day)?;
    if !lost.is_empty() {
        bail!(
            "the volume's audit index names trails the volume lacks ({}): a trail deleted whole is \
             said at every start on files, and an import would carry nothing that says it",
            lost.join(", ")
        );
    }
    let target = kept_trails(connected);
    let mut carried = 0;
    for listed in files.held().map_err(said)? {
        let class = listed.class;
        let resource = listed
            .resource
            .map_err(said)
            .with_context(|| format!("the {} trail {}", class.as_str(), listed.digest))?;
        let Some(held) = files.view(class, &resource).map_err(said)? else {
            continue;
        };
        target
            .import(class, &resource, files.space_of(&resource), held.as_ref())
            .map_err(said)
            .with_context(|| format!("importing the {} trail of `{resource}`", class.as_str()))?;
        carried += 1;
    }
    Ok(carried)
}

/// Every stream consumer's runs, below `spaces/<plane_id>/streams/<type>/<version>/consumer` of
/// each space the Host's registry holds, and below `spaces/<nil>/streams/<plane>/` for a Plane that
/// runs in none, each under its space's plane id and the name the backend keeps its consumer's runs
/// under. A producer is the Data Plane's, and stays on files (decision X103).
fn streams(volume: &Volume, connected: &Connected, imported: &mut Imported) -> Result<()> {
    use permguard_host::spaces::SpaceStore as _;
    use permguard_stream::engine::{Place, STREAMS};

    let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
        .load()
        .map_err(anyhow::Error::msg)
        .context("reading the space registry")?
        .unwrap_or_default();
    let mut consumers = 0;
    for space in spaces.iter() {
        let directory = volume.root().join(space.directory());
        if !directory.is_dir() {
            continue;
        }
        if let Some(streams) = existing(&Dir::open(&directory)?, STREAMS)? {
            consumers += consumers_of(volume, connected, &streams, Place::Space(space.plane_id()))?;
        }
    }
    let of_no_space = volume
        .root()
        .join(permguard_host::spaces::DIRECTORY)
        .join(PlaneId::HOST.to_string());
    if of_no_space.is_dir()
        && let Some(streams) = existing(&Dir::open(&of_no_space)?, STREAMS)?
    {
        for plane in streams.subdirs()? {
            let kept = streams.subdir(&plane, false)?;
            consumers += consumers_of(volume, connected, &kept, Place::Host(&plane))?;
        }
    }
    imported.carried("stream consumers", consumers);
    Ok(())
}

/// Imports the runs of every consumer below `streams`, `<type>/<version>/consumer`, whose streams
/// live in `place`; answers how many there were.
fn consumers_of(
    volume: &Volume,
    connected: &Connected,
    streams: &Dir,
    place: permguard_stream::engine::Place<'_>,
) -> Result<usize> {
    use permguard_stream::engine::consumer::export;
    use permguard_stream::engine::consumer::store::FileRuns;

    let mut consumers = 0;
    for stream_type in streams.subdirs()? {
        let type_dir = streams.subdir(&stream_type, false)?;
        for version in type_dir.subdirs()? {
            let Some(consumer) = existing(&type_dir.subdir(&version, false)?, CONSUMER)? else {
                continue;
            };
            let files = FileRuns::new(
                consumer,
                volume.generation(),
                permguard_host_core::storage::journal::DEFAULT_SEGMENT_BYTES,
            );
            let name = place.name_of(&stream_type, &version);
            PostgresRuns::new(
                connected.database.clone(),
                connected.bucket.clone(),
                place.plane_id(),
                &name,
            )
            .import(&export(&files).map_err(said)?)
            .map_err(said)
            .with_context(|| format!("importing the runs of the consumer `{name}` of {place}"))?;
            consumers += 1;
        }
    }
    Ok(consumers)
}

/// The role directory of a stream's consumer, below its version.
const CONSUMER: &str = "consumer";

/// The subdirectory `name` of `dir`, when there is one: nothing is created on the volume.
fn existing(dir: &Dir, name: &str) -> Result<Option<Dir>> {
    if !dir.child_path(name).is_dir() {
        return Ok(None);
    }
    Ok(Some(dir.subdir(name, false)?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::assurance::AssuranceProfile;

    use super::*;
    use crate::Unpaused;

    /// A Plane that runs in no space leaves what it keeps in the Host's, below its own name: an
    /// import says so for a volume that holds some, and says nothing for one that holds none.
    #[test]
    fn what_a_plane_of_no_space_leaves_on_the_volume_is_in_the_hosts() {
        let root = std::env::temp_dir().join(format!("permguard-left-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let plane = |scope| Owner {
            of: OwnerOf::Plane {
                kind: None,
                dormant: crate::never_dormant,
                needs: &[],
            },
            schema: permguard_database::Schema {
                scope,
                name: "",
                migrations: &[],
            },
            stores: |_, _| Vec::new(),
            import: None,
            unpaused: Unpaused::NONE,
        };
        assert_eq!(left(&volume, &plane("reme")).expect("read"), []);
        std::fs::create_dir_all(root.join(format!("spaces/{}/data/reme", PlaneId::HOST)))
            .expect("what it keeps");
        assert_eq!(
            left(&volume, &plane("reme")).expect("read"),
            [PlaneId::HOST]
        );
        assert_eq!(left(&volume, &plane("other")).expect("read"), []);
        drop(volume);
        std::fs::remove_dir_all(root).expect("removed");
    }
}
