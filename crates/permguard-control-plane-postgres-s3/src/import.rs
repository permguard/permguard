// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's stores carried from a stopped volume.

use std::sync::Arc;

use anyhow::{Context, Result, bail};

use permguard_control_plane::catalog::Catalog as _;
use permguard_core::catalog::Selector;
use permguard_host_postgres_s3::import::{Import, Imported, said};

use crate::{PostgresArchives, PostgresLedgers};

/// The Control Plane's stores: the catalog, each live ledger with its objects, each live zone's
/// archives, and the cursor roots of its evidence stores, each under the plane id of the space the
/// Host's registry gives it and, but the cursor roots, its tenant.
pub(crate) fn stores(import: &Import<'_>, imported: &mut Imported) -> Result<()> {
    use permguard_control_plane::catalog::archives::{ArchiveStore as _, FileArchives, Keeping};
    use permguard_control_plane::store::{FileLedgers, Ledgers as _, copy_objects};

    let Import {
        config,
        connected,
        sealer,
        ..
    } = *import;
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
    let catalog = permguard_control_plane::catalog::files::FileCatalog::new(&zones_root);
    permguard_control_plane::catalog::postgres::PostgresCatalog::new(database.clone(), plane_id)
        .import(&catalog.export().context("reading the catalog")?)
        .map_err(said)
        .context("importing the catalog")?;
    let zones = catalog.all_zones().map_err(said)?;
    imported.carried("zones", zones.len());

    let files = FileLedgers::new(zones_root.clone());
    let ledgers = PostgresLedgers::new(database.clone(), connected.bucket.clone(), plane_id);
    let archives = FileArchives::new(&zones_root);
    let kept = PostgresArchives::new(database.clone(), connected.bucket.clone(), plane_id);
    let (mut carried, mut objects, mut archived) = (0, 0, 0);
    for zone in &zones {
        for ledger in catalog
            .list_ledgers(zone.tenant, &Selector::Id(zone.id))
            .map_err(said)?
        {
            let from = files.file(zone.tenant, zone.id, ledger.id);
            let to = ledgers.ledger(zone.tenant, zone.id, ledger.id);
            // The objects first: no ref names one the bucket lacks.
            objects += copy_objects(from.as_ref(), to.as_ref())
                .with_context(|| format!("publishing the objects of the ledger {}", ledger.id))?;
            ledgers
                .import(zone.tenant, zone.id, ledger.id, &from.export()?)
                .with_context(|| format!("importing the ledger {}", ledger.id))?;
            carried += 1;
        }
        for (record, asked, archive) in archives.export(zone.tenant, zone.id).map_err(said)? {
            if kept
                .keep(zone.tenant, zone.id, &archive, &asked, &record)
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
