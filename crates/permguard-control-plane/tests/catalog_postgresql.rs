// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog kept on PostgreSQL: its contract, its spaces and tenants kept apart, a volume's
//! catalog imported, and instances that change it together.
//!
//! The tests need a server and say where it is with `PERMGUARD_TEST_POSTGRES`;
//! `scripts/test-postgres.sh` starts a disposable one and runs them. Without the variable each
//! test says it was skipped and passes. Every test works in a schema of its own, at this build's
//! Host and Control Plane tables, and drops it.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Barrier};

use permguard_control_plane::catalog::Catalog;
use permguard_control_plane::catalog::files::FileCatalog;
use permguard_control_plane::catalog::postgres::PostgresCatalog;
use permguard_control_plane::catalog::{CatalogError, Write};
use permguard_control_plane::database::SCHEMA;
use permguard_core::catalog::Selector;
use permguard_database::Schema;
use permguard_host_postgres::testing::{Cases, Server, config, scratch_for, server};
use permguard_postgres::Database;

/// The owners of the tables these tests read and write, beside the Host's.
const OWNERS: &[Schema] = &[SCHEMA];

/// The Control Plane's space the stores of these tests are of.
const SPACE: permguard_host_core::ids::PlaneId =
    permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]);

const INSTANCES: usize = 6;

/// One store an instance, each over a pool of its own on `schema`.
fn instances<S>(server: &Server, schema: &str, store: impl Fn(Database) -> S) -> Vec<S> {
    (0..INSTANCES)
        .map(|_| {
            store(
                Database::connect(config(server, Some(schema.to_owned()), 2))
                    .expect("an instance connects"),
            )
        })
        .collect()
}

/// What every instance answered `call`, all released at once.
fn together<S: Sync, T: Send>(stores: &[S], call: impl Fn(usize, &S) -> T + Sync) -> Vec<T> {
    let barrier = Barrier::new(stores.len());
    std::thread::scope(|scope| {
        let running: Vec<_> = stores
            .iter()
            .enumerate()
            .map(|(instance, store)| {
                let (barrier, call) = (&barrier, &call);
                scope.spawn(move || {
                    barrier.wait();
                    call(instance, store)
                })
            })
            .collect();
        running
            .into_iter()
            .map(|instance| instance.join().expect("an instance finished"))
            .collect()
    })
}

#[test]
fn the_catalog_keeps_its_contract_on_postgresql() {
    let Some(server) = server("the_catalog_keeps_its_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::with(server, OWNERS);
    permguard_control_plane::catalog::suite::run(&|| {
        Arc::new(PostgresCatalog::new(cases.next(), SPACE))
    });
}

/// SEC-023 and SEC-042: the catalog's rows name their space and their tenant beside it, as a
/// volume keeps them under `spaces/<plane_id>/data/tenants/<tenant>/`. Two Control Planes' spaces
/// in one database hold zones of one name apart, and neither reads, lists or deletes the other's;
/// a tenant's listing opens only its own rows, and its deletion removes only its own.
#[test]
fn sec_023_each_space_and_tenant_reads_only_its_own_catalog_rows_on_postgresql() {
    use permguard_control_plane::catalog::Catalog;
    use permguard_control_plane::catalog::{CatalogError, TenantTombstone, Write};
    use permguard_core::catalog::Selector;
    use permguard_core::identifier::Tenant;

    let Some(server) =
        server("sec_023_each_space_and_tenant_reads_only_its_own_catalog_rows_on_postgresql")
    else {
        return;
    };
    let cases = Cases::with(server, OWNERS);
    let database = cases.next();
    let ours = PostgresCatalog::new(database.clone(), SPACE);
    let theirs = PostgresCatalog::new(
        database.clone(),
        permguard_host_core::ids::PlaneId::from_bytes([0x6d; 16]),
    );
    let other = Tenant::parse("2000000000000009").expect("a tenant");

    let mine = ours
        .create_zone("billing", Tenant::Platform)
        .expect("created");
    let yours = theirs
        .create_zone("billing", Tenant::Platform)
        .expect("a name is one in its space");
    assert_ne!(mine.id, yours.id);
    ours.create_ledger(Tenant::Platform, &Selector::Id(mine.id), "main")
        .expect("a ledger");
    assert!(matches!(
        theirs.get_zone(Tenant::Platform, &Selector::Id(mine.id)),
        Err(CatalogError::NotFound { .. })
    ));
    assert_eq!(
        theirs.list_zones(Tenant::Platform).expect("listed"),
        vec![yours.clone()]
    );
    assert_eq!(ours.holdings().expect("counted"), (1, 1));
    assert_eq!(theirs.holdings().expect("counted"), (1, 0));

    // A tenant's rows are its own: a listing of one opens no other's, and another space holds
    // none of them.
    let apart = ours
        .create_zone("billing", other)
        .expect("a name is one in its tenant");
    assert_eq!(
        ours.list_zones(Tenant::Platform).expect("listed"),
        vec![mine.clone()]
    );
    assert_eq!(ours.list_zones(other).expect("listed"), vec![apart.clone()]);
    assert_eq!(
        ours.tenants().expect("listed"),
        vec![Tenant::Platform, other]
    );
    assert_eq!(theirs.tenants().expect("listed"), vec![Tenant::Platform]);

    // The tenant deleted in one space: its rows there go, its tombstone stays, and nothing of
    // the other space or of the other tenant moves.
    ours.delete_zone(other, &Selector::Id(apart.id))
        .expect("deleted");
    let tombstone = TenantTombstone {
        tenant: other,
        deleted_at: 1,
        generation: 3,
        participants: "[]".to_owned(),
        operation: None,
    };
    ours.delete_tenant_with(&tombstone, &Write::default())
        .expect("the tenant's tombstone");
    ours.remove_tenant(other).expect("removed");
    assert!(ours.zone_tombstones(other).expect("listed").is_empty());
    assert!(ours.tenant_tombstone(other).expect("read").is_some());
    assert!(theirs.tenant_tombstone(other).expect("read").is_none());
    assert!(matches!(
        ours.create_zone("billing", other),
        Err(CatalogError::TenantDeleted { .. })
    ));
    theirs
        .create_zone("billing", other)
        .expect("the tombstone is the space's own");
    assert_eq!(
        ours.list_zones(Tenant::Platform).expect("listed"),
        vec![mine]
    );
}

/// The catalog, a deleted ledger's tombstone and the marks of the names among it, read back on
/// PostgreSQL as the file backend held it: a name taken again starts above what it reached.
#[test]
fn the_catalog_is_imported_as_it_was_on_postgresql() {
    let Some(server) = server("the_catalog_is_imported_as_it_was_on_postgresql") else {
        return;
    };
    let root =
        std::env::temp_dir().join(format!("permguard-import-catalog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let files = FileCatalog::new(&root);
    let zone = files
        .create_zone("payments", permguard_core::identifier::Tenant::Platform)
        .expect("created");
    let by_id = Selector::Id(zone.id);
    files
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &by_id,
            "orders",
        )
        .expect("created");
    let gone = files
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &by_id,
            "refunds",
        )
        .expect("created");
    files
        .rename_ledger(
            permguard_core::identifier::Tenant::Platform,
            &by_id,
            &Selector::Name("orders".to_owned()),
            "purchases",
        )
        .expect("renamed");
    files
        .delete_ledger(
            permguard_core::identifier::Tenant::Platform,
            &by_id,
            &Selector::Name("refunds".to_owned()),
        )
        .expect("deleted");
    let doomed = files
        .create_zone("scratch", permguard_core::identifier::Tenant::Platform)
        .expect("created");
    files
        .delete_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(doomed.id),
        )
        .expect("deleted");
    files
        .create_zone("billing", permguard_core::identifier::Tenant::Platform)
        .expect("created");

    let cases = Cases::with(server, OWNERS);
    let target = PostgresCatalog::new(
        cases.next(),
        permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]),
    );
    target
        .import(&files.export().expect("exported"))
        .expect("imported");
    assert_eq!(
        target
            .list_zones(permguard_core::identifier::Tenant::Platform)
            .expect("listed"),
        files
            .list_zones(permguard_core::identifier::Tenant::Platform)
            .expect("listed")
    );
    assert_eq!(
        target
            .list_ledgers(permguard_core::identifier::Tenant::Platform, &by_id)
            .expect("listed"),
        files
            .list_ledgers(permguard_core::identifier::Tenant::Platform, &by_id)
            .expect("listed")
    );
    assert_eq!(
        target
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                gone.id
            )
            .expect("read"),
        files
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                gone.id
            )
            .expect("read")
    );
    assert!(
        target
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                gone.id
            )
            .expect("read")
            .is_some()
    );
    assert_eq!(
        target
            .zone_tombstone(permguard_core::identifier::Tenant::Platform, doomed.id)
            .expect("read"),
        files
            .zone_tombstone(permguard_core::identifier::Tenant::Platform, doomed.id)
            .expect("read")
    );
    // A name a record left starts above what it reached, on both.
    let again = target
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &by_id,
            "orders",
        )
        .expect("created");
    let on_files = files
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &by_id,
            "orders",
        )
        .expect("created");
    assert_eq!(again.revision, on_files.revision);
    assert!(again.revision > 1);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn instances_that_change_the_catalog_together_apply_once_on_postgresql() {
    let Some(server) =
        server("instances_that_change_the_catalog_together_apply_once_on_postgresql")
    else {
        return;
    };
    let scratch = scratch_for(&server, 8, OWNERS);
    let space = permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]);
    let catalogs = instances(&server, &scratch.schema, |database| {
        PostgresCatalog::new(database, space)
    });

    let created = together(&catalogs, |_, catalog| {
        catalog.create_zone("delivery", permguard_core::identifier::Tenant::Platform)
    });
    for answer in &created {
        assert!(
            matches!(answer, Ok(_) | Err(CatalogError::NameTaken { .. })),
            "an instance was answered {answer:?}"
        );
    }
    assert_eq!(created.iter().filter(|answer| answer.is_ok()).count(), 1);
    assert_eq!(
        catalogs[0]
            .list_zones(permguard_core::identifier::Tenant::Platform)
            .expect("listed")
            .len(),
        1
    );

    let zone = Selector::parse("delivery");
    let created = together(&catalogs, |_, catalog| {
        catalog.create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            "policies",
        )
    });
    assert_eq!(created.iter().filter(|answer| answer.is_ok()).count(), 1);
    assert_eq!(
        catalogs[0]
            .list_ledgers(permguard_core::identifier::Tenant::Platform, &zone)
            .expect("listed")
            .len(),
        1
    );

    // A zone deleted while a ledger is created in it: the zone goes empty, or it stays with
    // its ledger, and never a ledger is left in a zone that is gone.
    catalogs[0]
        .create_zone("leaving", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let leaving = Selector::parse("leaving");
    let answers = together(&catalogs, |instance, catalog| {
        if instance == 0 {
            catalog
                .delete_zone(permguard_core::identifier::Tenant::Platform, &leaving)
                .map(|_| ())
        } else {
            catalog
                .create_ledger(
                    permguard_core::identifier::Tenant::Platform,
                    &leaving,
                    &format!("ledger-{instance}"),
                )
                .map(|_| ())
        }
    });
    match catalogs[0].get_zone(permguard_core::identifier::Tenant::Platform, &leaving) {
        Ok(_) => assert!(
            matches!(answers[0], Err(CatalogError::NotEmpty { .. })),
            "a zone that holds ledgers is kept: {:?}",
            answers[0]
        ),
        Err(CatalogError::NotFound { .. }) => {
            assert!(answers[0].is_ok());
            for answer in &answers[1..] {
                assert!(
                    matches!(answer, Err(CatalogError::NotFound { .. })),
                    "a ledger was created in a zone that is gone: {answer:?}"
                );
            }
        }
        Err(other) => panic!("the zone reads {other}"),
    }

    // Renames held to one revision: one applies, the others learn the revision moved.
    let held = Write {
        expected_revision: Some(1),
        operation: None,
        provenance: None,
        fence: None,
    };
    let renamed = together(&catalogs, |instance, catalog| {
        catalog.rename_zone_with(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            &format!("delivery-{instance}"),
            &held,
        )
    });
    assert_eq!(renamed.iter().filter(|answer| answer.is_ok()).count(), 1);
    for answer in renamed.iter().filter(|answer| answer.is_err()) {
        assert!(
            matches!(
                answer,
                Err(CatalogError::RevisionConflict { .. } | CatalogError::NotFound { .. })
            ),
            "an instance was answered {answer:?}"
        );
    }
}
