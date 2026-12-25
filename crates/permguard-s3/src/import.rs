// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The import of a stopped volume into the `postgresql-s3` backend (iteration 03, WP-28.1): the
//! volume's layout read in this one place, each store carried by the importer WP-27.6 gave it,
//! under the names [`crate::backend`] keeps it under.
//!
//! | Step        | What it does                                                                         |
//! | ----------- | ------------------------------------------------------------------------------------ |
//! | at rest     | no mutation left open, no trail its index names lost: a start on files settles them  |
//! | into nothing | the deployment written as importing, the volume's id, refused over one already kept |
//! | stores      | each store read without writing and written in a transaction of its own              |
//! | completed   | the deployment cleared last: a start refuses a database an import did not complete   |
//!
//! What is not carried is what the backend's own rules leave behind (decision X117): what a deleted
//! zone or ledger left, temporaries, a frame's claim, and the Data Plane's state.

use std::sync::Arc;

use anyhow::{Context, Result, bail};

use permguard_core::Config;
use permguard_core::catalog::{Catalog as _, Selector};
use permguard_host::secrets::sealed::Sealer;
use permguard_host::storage::Dir;
use permguard_host::storage::volume::Volume;
use permguard_postgres as pg;

use crate::backend::Connected;

/// What one import carried: each store's name and how many records of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    /// The id the deployment keeps: the volume's.
    pub deployment: [u8; 16],
    /// Each store carried, in the order it was, and how many of its records.
    pub stores: Vec<(&'static str, usize)>,
}

impl Imported {
    fn carried(&mut self, store: &'static str, records: usize) {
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
fn said<E: std::fmt::Display>(error: E) -> anyhow::Error {
    anyhow::anyhow!("{error}")
}

/// Imports `volume`, claimed by this process and at rest, into `connected`, which holds nothing:
/// every store a Control Plane or an Authority Plane keeps, as the volume kept it. `config` is
/// the server's on the backend, its working directory the volume's, and `sealer` seals the
/// secrets the backend keeps sealed, under the custody's key-encryption key.
pub fn volume(
    config: &Config,
    volume: &Volume,
    connected: &Connected,
    sealer: Arc<Sealer>,
) -> Result<Imported> {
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
    crate::backend::claim_prefix(&connected.bucket, &id, true)?;
    let mut imported = Imported {
        deployment: id,
        stores: Vec::new(),
    };
    host(volume, connected, &sealer, &mut imported)?;
    host_state(volume, database, &mut imported)?;
    control_plane(config, connected, &sealer, &mut imported)?;
    authority_plane(volume, connected, &mut imported)?;
    streams(volume, connected, &mut imported)?;
    if !permguard_host_postgres::deployment::complete_import(database, &id)
        .context("completing the deployment")?
    {
        bail!("the database keeps no import of this volume under way: another wrote to it");
    }
    Ok(imported)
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
    use permguard_host::membership::registration::host::RegisteredStore as _;
    use permguard_host::membership::registration::registrar::RegistrationStore as _;
    use permguard_host::membership::registration::store::{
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
    use permguard_host::keys::ring::HOST_IDENTITY;
    use permguard_host::keys::slots::copy_into as copy_slots;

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
            crate::backend::CLOCK_MARK,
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
    let target = permguard_host_postgres::audit::PostgresTrails::new(connected.database.clone())
        .with_objects(Arc::new(connected.bucket.clone()));
    let mut carried = 0;
    for (class, digest, resource) in files.held().map_err(said)? {
        let resource = resource
            .map_err(said)
            .with_context(|| format!("the {} trail {digest}", class.as_str()))?;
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

/// The Control Plane's stores: the catalog, each live ledger with its objects, each live zone's
/// archives, and the cursor roots of its evidence stores, each under the plane id of the space the
/// Host's registry gives it and, but the cursor roots, its tenant.
fn control_plane(
    config: &Config,
    connected: &Connected,
    sealer: &Arc<Sealer>,
    imported: &mut Imported,
) -> Result<()> {
    use permguard_control_plane::catalog::archives::{ArchiveStore as _, FileArchives, Keeping};
    use permguard_control_plane::store::{FileLedgers, Ledgers as _, copy_objects};

    let database = &connected.database;
    // The Control Plane's data in its space, as the Host's registry holds it: nothing to carry
    // from a volume whose Host never ran one.
    let Some(space) = permguard_host::spaces::space_at(
        config.working_dir(),
        permguard_core::identifier::Kind::ControlPlane,
    )
    .map_err(anyhow::Error::msg)?
    else {
        for what in [
            "zones",
            "ledgers",
            "ledger objects",
            "archives",
            "cursor roots",
        ] {
            imported.carried(what, 0);
        }
        return Ok(());
    };
    let zones_root = config
        .working_dir()
        .join(space.directory())
        .join(permguard_host::spaces::DATA);
    let plane_id = space.plane_id();
    let catalog = permguard_std::catalog::FileCatalog::new(&zones_root);
    permguard_control_plane::catalog::postgres::PostgresCatalog::new(database.clone(), plane_id)
        .import(&catalog.export().context("reading the catalog")?)
        .map_err(said)
        .context("importing the catalog")?;
    let zones = catalog.all_zones().map_err(said)?;
    imported.carried("zones", zones.len());

    let files = FileLedgers::new(zones_root.clone());
    let ledgers = crate::control_plane::PostgresLedgers::new(
        database.clone(),
        connected.bucket.clone(),
        plane_id,
    );
    let archives = FileArchives::new(&zones_root);
    let kept = crate::control_plane::PostgresArchives::new(
        database.clone(),
        connected.bucket.clone(),
        plane_id,
    );
    let (mut carried, mut objects, mut archived) = (0, 0, 0);
    for zone in &zones {
        for ledger in catalog
            .list_ledgers(zone.tenant, &Selector::Id(zone.id.clone()))
            .map_err(said)?
        {
            let from = files.file(zone.tenant, &zone.id, &ledger.id);
            let to = ledgers.ledger(zone.tenant, &zone.id, &ledger.id);
            // The objects first: no ref names one the bucket lacks.
            objects += copy_objects(from.as_ref(), to.as_ref())
                .with_context(|| format!("publishing the objects of the ledger {}", ledger.id))?;
            ledgers
                .import(zone.tenant, &zone.id, &ledger.id, &from.export()?)
                .with_context(|| format!("importing the ledger {}", ledger.id))?;
            carried += 1;
        }
        for (record, asked, archive) in archives.export(zone.tenant, &zone.id).map_err(said)? {
            if kept
                .keep(zone.tenant, &zone.id, &archive, &asked, &record)
                .map_err(said)
                .with_context(|| format!("importing the archive {}", record.id))?
                != Keeping::Kept
            {
                bail!(
                    "the archive {} was held already: an import writes into nothing",
                    record.id
                );
            }
            archived += 1;
        }
    }
    imported.carried("ledgers", carried);
    imported.carried("ledger objects", objects);
    imported.carried("archives", archived);

    let mut roots = 0;
    for store in [
        permguard_control_plane::plane::DECISIONS_API,
        permguard_control_plane::plane::EVENTS_API,
    ] {
        let directory = permguard_control_plane::plane::cursor_directory(&zones_root, store);
        if let Some(held) =
            permguard_control_plane::decisions::cursorkey::files::FileCursorRoots::new(&directory)
                .export()?
        {
            permguard_control_plane::decisions::cursorkey::postgres::PostgresCursorRoots::new(
                database.clone(),
                Arc::clone(sealer),
                plane_id,
                store,
            )
            .import(&held)
            .with_context(|| format!("importing the cursor root of the {store} store"))?;
            roots += 1;
        }
    }
    imported.carried("cursor roots", roots);
    Ok(())
}

/// The Authority Plane's identities, tokens, marks and Identity Sources, from its directory of
/// the volume, which is read only at this build's layout: the backend is laid out first, its
/// manifest written before any store (SEC-055). An offline mark stays where it is: a file of the
/// instance, beside its configuration (decision X105).
fn authority_plane(volume: &Volume, connected: &Connected, imported: &mut Imported) -> Result<()> {
    use permguard_authority_plane::marks::MarkStore as _;

    let database = &connected.database;

    let directory = permguard_host::spaces::state_at(
        volume.root(),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .map_err(anyhow::Error::msg)?
    .unwrap_or_default();
    if !directory.is_dir() {
        imported.carried("identities", 0);
        imported.carried("tokens", 0);
        imported.carried("identity sources", 0);
        return Ok(());
    }
    // The space the volume's registry gives the Authority Plane: its stores are kept under its
    // plane id here as under `spaces/<plane_id>/` there.
    let space = {
        use permguard_host::spaces::SpaceStore as _;
        permguard_host::spaces::VolumeSpaces::new(volume)
            .load()
            .map_err(anyhow::Error::msg)
            .context("reading the space registry")?
            .and_then(|spaces| {
                spaces
                    .iter()
                    .find(|space| space.kind() == permguard_core::identifier::Kind::AuthorityPlane)
                    .map(permguard_host::spaces::Space::plane_id)
            })
            .context(
                "the volume keeps an Authority Plane's state and its registry no space of it",
            )?
    };
    // A volume of another layout is never read, here as at a start.
    let layout = permguard_host::storage::layout::Layout::open(
        volume,
        permguard_authority_plane::layout::SUBSYSTEM,
    )?;
    let manifest = layout.manifest()?.map(|manifest| manifest.version);
    permguard_authority_plane::layout::judge(manifest, true)?;
    crate::backend::authority_layout(connected, space, permguard_core::time::unix_now())?;
    permguard_authority_plane::state::postgres::open_space(database, &space)
        .context("making the revision rows of the Authority Plane's space")?;
    let dir = Dir::open(&directory)?;
    let options = volume.journal_options(permguard_host::storage::journal::Options::default());
    let (tokens, _) = permguard_authority_plane::tokens::files::FileTokens::open(&dir, options)
        .map_err(said)
        .context("opening the tokens")?;
    let tokens = tokens.export();
    permguard_authority_plane::tokens::postgres::PostgresTokens::new(database.clone(), space)
        .import(&tokens)
        .map_err(said)
        .context("importing the tokens")?;
    imported.carried("tokens", tokens.tokens.len());
    let marks = permguard_authority_plane::marks::files::FileMarks::new(dir).held();
    permguard_authority_plane::tokens::postgres::PostgresMarks::new(database.clone(), space)
        .keep(&marks)
        .map_err(said)
        .context("importing the status lists' marks")?;
    imported.carried("status list marks", marks.len());
    let dir = Dir::open(&directory)?;
    table::<permguard_authority_plane::identities::Identity>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::identities::STORE,
            store: permguard_authority_plane::identities::STORE,
            tenants_table: Some(permguard_authority_plane::layout::tables::IDENTITIES),
        },
        ("identities", imported),
    )?;
    table::<permguard_authority_plane::identity_sources::IdentitySource>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::identity_sources::STORE,
            store: permguard_authority_plane::identity_sources::STORE,
            tenants_table: Some(permguard_authority_plane::layout::tables::IDENTITY_SOURCES),
        },
        ("identity sources", imported),
    )?;
    table::<permguard_authority_plane::identities::Move>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::identities::MOVES_DIRECTORY,
            store: permguard_authority_plane::identities::MOVES,
            tenants_table: None,
        },
        ("moves", imported),
    )?;
    table::<permguard_authority_plane::successions::Held>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::successions::DIRECTORY,
            store: permguard_authority_plane::successions::STORE,
            tenants_table: None,
        },
        ("successions", imported),
    )?;
    table::<permguard_authority_plane::revocations::Revoked>(
        &dir,
        options,
        database,
        space,
        Names {
            directory: permguard_authority_plane::revocations::DIRECTORY,
            store: permguard_authority_plane::revocations::STORE,
            tenants_table: None,
        },
        ("revocations", imported),
    )?;
    Ok(())
}

/// Where one table of the Authority Plane's state is kept, on the volume and in the space.
struct Names {
    /// Its directory of the volume.
    directory: &'static str,
    /// Its store of the space.
    store: &'static str,
    /// Its table of `0001`, for a table of the tenants' data; none for the space's own state.
    tenants_table: Option<&'static str>,
}

/// One table of the Authority Plane's state, from its directory of the volume into its store of
/// the space `space`, counted as `counted.0`.
fn table<T: permguard_authority_plane::state::Item>(
    dir: &Dir,
    options: permguard_host::storage::journal::Options,
    database: &pg::Database,
    space: permguard_host::spaces::PlaneId,
    names: Names,
    counted: (&'static str, &mut Imported),
) -> Result<()> {
    use permguard_authority_plane::state::files::FileTable;
    use permguard_authority_plane::state::postgres::PostgresTable;

    let opened = match names.tenants_table {
        Some(_) => FileTable::<T>::of_tenants(dir, names.directory, options),
        None => FileTable::<T>::open(dir, names.directory, options),
    };
    let (held, _) = opened
        .map_err(said)
        .with_context(|| format!("opening the {}", counted.0))?;
    let held = held.export();
    let target = match names.tenants_table {
        Some(rows) => PostgresTable::<T>::of_tenants(database.clone(), space, names.store, rows)
            .map_err(said)?,
        None => PostgresTable::<T>::new(database.clone(), space, names.store),
    };
    target
        .import(&held)
        .map_err(said)
        .with_context(|| format!("importing the {}", counted.0))?;
    counted.1.carried(counted.0, held.items.len());
    Ok(())
}

/// Every stream consumer's runs, below `spaces/<plane_id>/streams/<type>/<version>/consumer` of
/// each space the Host's registry holds, each under its space's plane id and the name the backend
/// keeps its consumer's runs under. A producer is the Data Plane's, and stays on files (decision
/// X103).
fn streams(volume: &Volume, connected: &Connected, imported: &mut Imported) -> Result<()> {
    use permguard_host::spaces::SpaceStore as _;
    use permguard_stream::engine::consumer::export;
    use permguard_stream::engine::consumer::store::FileRuns;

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
        let Some(streams) = existing(&Dir::open(&directory)?, permguard_stream::engine::STREAMS)?
        else {
            continue;
        };
        for stream_type in streams.subdirs()? {
            let type_dir = streams.subdir(&stream_type, false)?;
            for version in type_dir.subdirs()? {
                let Some(consumer) = existing(&type_dir.subdir(&version, false)?, CONSUMER)? else {
                    continue;
                };
                let files = FileRuns::new(
                    consumer,
                    volume.generation(),
                    permguard_host::storage::journal::DEFAULT_SEGMENT_BYTES,
                );
                let name = crate::backend::consumer(&stream_type, &version);
                crate::streams::PostgresRuns::new(
                    connected.database.clone(),
                    connected.bucket.clone(),
                    space.plane_id(),
                    &name,
                )
                .import(&export(&files).map_err(said)?)
                .map_err(said)
                .with_context(|| {
                    format!(
                        "importing the runs of the consumer `{name}` of the space {}",
                        space.plane_id()
                    )
                })?;
                consumers += 1;
            }
        }
    }
    imported.carried("stream consumers", consumers);
    Ok(())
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
