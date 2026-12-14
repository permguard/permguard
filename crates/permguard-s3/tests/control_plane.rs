// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's stores kept on PostgreSQL and S3: each passes the conformance suite its
//! file backend passes.
//!
//! The tests need both servers, as `permguard_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them. `scripts/test-s3.sh --then scripts/test-postgres.sh`
//! starts both and runs them.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use permguard_control_plane::catalog::archives::{ArchiveError, ArchiveStore, Keeping, Requested};
use permguard_control_plane::catalog::imports::ArchiveRecord;
use permguard_control_plane::store::{Ledgers as _, REFS_DOMAIN};
use permguard_postgres::testing::{Cases, server};
use permguard_s3::control_plane::{PostgresArchives, PostgresLedgers};
use permguard_s3::testing::scratch;

/// The Control Plane's space the stores of these tests are of.
const SPACE: permguard_host::spaces::PlaneId =
    permguard_host::spaces::PlaneId::from_bytes([0x5c; 16]);

/// Where the bucket keeps the application tenant's zone `zone` of [`SPACE`].
fn zone_objects(zone: &str) -> String {
    format!("{SPACE}/tenants/application/zones/{zone}/")
}

/// The ledger store passes the contract's suite, each case on a ledger of its own, every ref
/// update inside an operation of the mutation engine.
#[test]
fn the_ledgers_keep_their_contract_on_postgresql_and_s3() {
    let test = "the_ledgers_keep_their_contract_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let made = AtomicUsize::new(0);
    permguard_control_plane::store::suite::run(
        &|| {
            let ledger = made.fetch_add(1, Ordering::Relaxed);
            PostgresLedgers::new(cases.next(), bucket.clone(), SPACE).ledger(
                permguard_core::identifier::Tenant::Application,
                "zone",
                &format!("ledger-{ledger}"),
            )
        },
        &|work| cases.operate(REFS_DOMAIN, work),
    );
}

/// The tenants' fences pass the contract's suite on PostgreSQL, each case on a database of its own:
/// read at every call from the shared state, one serializable update after another (Tenants).
#[test]
fn the_fences_keep_their_contract_on_postgresql() {
    let test = "the_fences_keep_their_contract_on_postgresql";
    let Some(server) = server(test) else {
        return;
    };
    let cases = Cases::new(server);
    permguard_control_plane::fences::suite::run(&|| {
        Arc::new(permguard_s3::control_plane::PostgresFences::new(
            cases.next(),
            SPACE,
        ))
    });
}

/// BUG-0452: a bucket that does not answer leaves the ledger store unavailable, not failed: a
/// push or a pull meeting it is answered `unavailable`, which a retry later serves, as the
/// instance's readiness already says; an object the store does hold is read again once it answers.
#[test]
fn a_bucket_that_does_not_answer_leaves_the_ledger_store_unavailable() {
    use permguard_control_plane::engine::EngineError;
    use permguard_control_plane::store::StoreError;

    let test = "a_bucket_that_does_not_answer_leaves_the_ledger_store_unavailable";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    // A port nothing listens on: the bucket refuses every connection.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port();
    let mut config =
        permguard_s3::testing::config(test, "unanswering/", permguard_s3::Tls::Disabled)
            .expect("the test server is named");
    config.host = "127.0.0.1".to_owned();
    config.port = closed;
    config.timeout = std::time::Duration::from_secs(2);
    let unanswering = permguard_s3::Bucket::connect(config).expect("a client");

    let cases = Cases::new(server);
    let database = cases.next();
    let held = PostgresLedgers::new(database.clone(), bucket, SPACE)
        .ledger(
            permguard_core::identifier::Tenant::Application,
            "zone",
            "ledger",
        )
        .put_object(
            &permguard_objects::object::Blob {
                media_type: permguard_core::domains::media::POLICY_CEDAR.to_owned(),
                data: b"permit".to_vec(),
            }
            .encode()
            .expect("a blob"),
        )
        .expect("landed")
        .0;
    let store = PostgresLedgers::new(database, unanswering, SPACE).ledger(
        permguard_core::identifier::Tenant::Application,
        "zone",
        "ledger",
    );

    let read = store
        .get_object(&held)
        .expect_err("the bucket does not answer");
    assert!(matches!(read, StoreError::Unavailable { .. }), "{read:?}");
    assert!(matches!(
        EngineError::from(read),
        EngineError::StoreUnavailable { .. }
    ));
    let written = store
        .put_object(
            &permguard_objects::object::Blob {
                media_type: permguard_core::domains::media::POLICY_CEDAR.to_owned(),
                data: b"forbid".to_vec(),
            }
            .encode()
            .expect("a blob"),
        )
        .expect_err("the bucket does not answer");
    assert!(
        matches!(written, StoreError::Unavailable { .. }),
        "{written:?}"
    );
}

/// The archive store passes the contract's suite, each case in a database and under a prefix
/// of the bucket of its own; and whatever the requests of a case were answered, the bucket
/// holds the bytes of the archives the zone keeps and no others.
#[test]
fn the_archives_keep_their_contract_on_postgresql_and_s3() {
    let test = "the_archives_keep_their_contract_on_postgresql_and_s3";
    let Some(server) = server(test) else {
        return;
    };
    let cases = Cases::new(server);
    let made = Mutex::new(Vec::new());
    permguard_control_plane::catalog::archives::suite::run(&|| {
        let bucket = scratch(test).expect("the run names a bucket");
        let database = cases.next();
        made.lock()
            .expect("the stores")
            .push((database.clone(), bucket.clone()));
        Arc::new(PostgresArchives::new(database, bucket, SPACE))
    });
    let made = made.into_inner().expect("the stores");
    assert!(made.len() > 4, "every case made a store");
    for (database, bucket) in &made {
        let mut bytes: Vec<String> = bucket
            .list("")
            .expect("listed")
            .into_iter()
            .map(|object| object.key)
            .collect();
        bytes.sort();
        let mut rows: Vec<String> = database
            .write(|unit| {
                Ok(unit
                    .query("SELECT tenant, zone, id FROM permguard_archives", &[])?
                    .iter()
                    .map(|row| {
                        format!(
                            "{SPACE}/tenants/{}/zones/{}/archives/{}",
                            row.get::<_, String>(0),
                            row.get::<_, String>(1),
                            row.get::<_, String>(2)
                        )
                    })
                    .collect())
            })
            .expect("read");
        rows.sort();
        assert_eq!(bytes, rows, "one object an archive, and no other");
    }
}

/// Bytes a keeping that stopped left under an archive's key give way to the archive; the bytes
/// of an archive that is kept are never replaced.
#[test]
fn bytes_no_row_names_give_way_on_postgresql_and_s3() {
    let test = "bytes_no_row_names_give_way_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let store = PostgresArchives::new(cases.next(), bucket.clone(), SPACE);
    let record = |name: &str| ArchiveRecord {
        id: "0190a000-0000-7000-8000-000000000001".to_owned(),
        name: name.to_owned(),
        imported_at: 1,
        manifest_digest: "sha256:00".to_owned(),
        source_host_id: "host".to_owned(),
        source_zone_id: "zone".to_owned(),
        source_zone_name: "source".to_owned(),
        ledgers: Vec::new(),
    };
    let asked = |request_id: &str, name: &str| Requested {
        request_id: request_id.to_owned(),
        name: name.to_owned(),
        manifest_digest: "sha256:00".to_owned(),
    };
    let key = &format!(
        "{}archives/0190a000-0000-7000-8000-000000000001",
        zone_objects("z1")
    );
    bucket
        .put_new(key, b"left by a keeping that stopped")
        .expect("published");
    let kept = store
        .keep(
            permguard_core::identifier::Tenant::Application,
            "z1",
            b"the archive",
            &asked("import-1", "backup"),
            &record("backup"),
        )
        .expect("answered");
    assert_eq!(kept, Keeping::Kept);
    assert_eq!(
        bucket.get(key, 64).expect("read").as_deref(),
        Some(&b"the archive"[..])
    );
    // Another request, another name, the id of the archive that is kept.
    let refused = store.keep(
        permguard_core::identifier::Tenant::Application,
        "z1",
        b"another archive",
        &asked("import-2", "audit"),
        &record("audit"),
    );
    assert!(
        matches!(refused, Err(ArchiveError::Record(_))),
        "{refused:?}"
    );
    assert_eq!(
        bucket.get(key, 64).expect("read").as_deref(),
        Some(&b"the archive"[..])
    );
    assert_eq!(
        store
            .archived(permguard_core::identifier::Tenant::Application, "z1")
            .expect("listed")
            .len(),
        1
    );
}

/// The deep verification on PostgreSQL and S3 reads each object through its ledger's store
/// (WP-28.2): an object whose bytes are not what its digest names is found, named by its place,
/// and left as it is; the others are read.
#[test]
fn the_deep_verification_finds_an_object_altered_in_the_bucket() {
    use permguard_core::catalog::{Catalog as _, Selector};
    use permguard_host::storage::verify::{Budget, Mode};

    let test = "the_deep_verification_finds_an_object_altered_in_the_bucket";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let catalog = permguard_postgres::catalog::PostgresCatalog::new(database.clone(), SPACE);
    let zone = catalog
        .create_zone("payments", permguard_core::identifier::Tenant::Application)
        .expect("created");
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Application,
            &Selector::Id(zone.id.clone()),
            "orders",
        )
        .expect("created");
    let ledgers = PostgresLedgers::new(database, bucket.clone(), SPACE);
    let store = ledgers.ledger(
        permguard_core::identifier::Tenant::Application,
        &zone.id,
        &ledger.id,
    );
    let digests: Vec<_> = ["one", "two", "three"]
        .iter()
        .map(|text| {
            store
                .put_object(
                    &permguard_objects::object::Blob {
                        media_type: permguard_core::domains::media::POLICY_CEDAR.to_owned(),
                        data: text.as_bytes().to_vec(),
                    }
                    .encode()
                    .expect("a blob"),
                )
                .expect("landed")
                .0
        })
        .collect();
    // The bytes of one object replaced in the bucket, behind the store.
    let hex = digests[1]
        .to_string()
        .trim_start_matches("sha256:")
        .to_owned();
    let (fan, rest) = hex.split_at(2);
    let key = format!(
        "{}ledgers/{}/objects/{fan}/{rest}",
        zone_objects(&zone.id),
        ledger.id
    );
    bucket.delete(&key).expect("removed");
    bucket
        .put_new(&key, b"not what the digest names")
        .expect("put");

    let report = permguard_control_plane::verify::pass_stores(
        &catalog,
        &ledgers,
        Mode::Full,
        &mut Budget::unbounded(),
    );
    assert!(report.complete);
    assert_eq!(report.files_checked, 3);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert!(
        report.findings[0]
            .path
            .to_string_lossy()
            .ends_with(&digests[1].to_string()),
        "{:?}",
        report.findings
    );
    // Left as it is: the store still refuses it.
    assert!(store.get_object(&digests[1]).is_err());
}

/// The bytes a keeping of an archive left without its record are removed past the grace, and
/// those of an archive kept stay (WP-28.2).
#[test]
fn the_bytes_no_archive_record_names_are_swept() {
    let test = "the_bytes_no_archive_record_names_are_swept";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let archives = PostgresArchives::new(cases.next(), bucket.clone(), SPACE);
    let zone = "01a00000-0000-7000-8000-00000000000a";
    let record = ArchiveRecord {
        id: "01c00000-0000-7000-8000-000000000001".to_owned(),
        name: "kept".to_owned(),
        imported_at: 1_800_000_000,
        manifest_digest: format!("sha256:{}", "ab".repeat(32)),
        source_host_id: "11".repeat(16),
        source_zone_id: "01d00000-0000-7000-8000-00000000000a".to_owned(),
        source_zone_name: "delivery".to_owned(),
        ledgers: Vec::new(),
    };
    let asked = Requested {
        request_id: "request-1".to_owned(),
        name: record.name.clone(),
        manifest_digest: record.manifest_digest.clone(),
    };
    assert_eq!(
        archives
            .keep(
                permguard_core::identifier::Tenant::Application,
                zone,
                b"a kept archive",
                &asked,
                &record
            )
            .expect("kept"),
        Keeping::Kept
    );
    let orphan = format!(
        "{}archives/01c00000-0000-7000-8000-000000000002",
        zone_objects(zone)
    );
    bucket
        .put_new(&orphan, b"left by a keeping that stopped")
        .expect("put");
    // Within the grace a keeping may still be writing its record: nothing goes.
    assert_eq!(
        archives
            .sweep_unnamed(
                permguard_core::identifier::Tenant::Application,
                zone,
                std::time::Duration::from_secs(3_600)
            )
            .expect("swept"),
        0
    );
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    assert_eq!(
        archives
            .sweep_unnamed(
                permguard_core::identifier::Tenant::Application,
                zone,
                std::time::Duration::ZERO
            )
            .expect("swept"),
        1
    );
    assert_eq!(bucket.get(&orphan, 1024).expect("read"), None);
    assert_eq!(
        bucket
            .get(
                &format!("{}archives/{}", zone_objects(zone), record.id),
                1024
            )
            .expect("read"),
        Some(b"a kept archive".to_vec())
    );
}

/// SEC-038, Tenants: on `postgresql-s3` a catalog write reads its tenant's fence in its own
/// transaction, never from a cache. A fence that commits between a call's check and its write
/// refuses the write `tenant_fenced`, nothing written; `deleting` still serves the deletion
/// sequence; and an update of the fence waits for a write that holds it, so no write served
/// under one state commits after a change of it.
#[test]
fn sec_038_a_catalog_write_reads_its_fence_in_its_own_transaction_on_postgresql() {
    use permguard_control_plane::fences::FenceStore as _;
    use permguard_core::catalog::{Catalog as _, CatalogError, Selector, Write, WriteFence};
    use permguard_core::fence::{FenceState, Fenced, FencedCall};
    use permguard_core::identifier::Tenant;
    use permguard_postgres::catalog::FenceGuard as _;

    let test = "sec_038_a_catalog_write_reads_its_fence_in_its_own_transaction_on_postgresql";
    let Some(server) = server(test) else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let fences = Arc::new(permguard_s3::control_plane::PostgresFences::new(
        database.clone(),
        SPACE,
    ));
    let catalog = permguard_postgres::catalog::PostgresCatalog::new(database.clone(), SPACE)
        .with_fences(fences.clone());
    let held = |call| Write {
        fence: Some(WriteFence {
            tenant: Tenant::Application,
            call,
        }),
        ..Write::default()
    };
    let fence = |state| {
        fences
            .update(Tenant::Application, &mut |record| {
                record.state = state;
                record.generation += 1;
                Ok(true)
            })
            .map(|updated| updated.record.generation)
            .map_err(|failed| format!("{failed:?}"))
            .expect("the fence changed")
    };
    let zone = catalog
        .create_zone_with("payments", Tenant::Application, &held(FencedCall::Other))
        .expect("open: served");

    // The call's check reads `open`; the fence commits `suspended` before its write.
    let checked = fences.get(Tenant::Application).expect("read");
    assert!(checked.is_none_or(|record| record.state == FenceState::Open));
    let generation = fence(FenceState::Suspended);
    let refused = catalog
        .create_ledger_with(
            permguard_core::identifier::Tenant::Application,
            &Selector::Id(zone.id.clone()),
            "orders",
            &held(FencedCall::Other),
        )
        .expect_err("the fence read where the write commits refuses it");
    assert!(
        matches!(
            refused,
            CatalogError::Fenced(Fenced {
                tenant: Tenant::Application,
                state: FenceState::Suspended,
                generation: held_at,
            }) if held_at == generation
        ),
        "{refused:?}"
    );
    assert!(
        catalog
            .list_ledgers(
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone.id.clone())
            )
            .expect("listed")
            .is_empty(),
        "nothing written"
    );

    // `deleting` serves the deletion sequence and nothing else.
    fence(FenceState::Deleting);
    assert!(matches!(
        catalog.rename_zone_with(
            permguard_core::identifier::Tenant::Application,
            &Selector::Id(zone.id.clone()),
            "renamed",
            &held(FencedCall::Other)
        ),
        Err(CatalogError::Fenced(_))
    ));
    catalog
        .delete_zone_with(
            permguard_core::identifier::Tenant::Application,
            &Selector::Id(zone.id.clone()),
            &held(FencedCall::Deletion),
        )
        .expect("a deletion is served under `deleting`");

    // A write holding the fence keeps an update of it waiting until the write commits.
    let other = Tenant::parse("0198f2aa-0000-7000-8000-0000000000aa").expect("a tenant");
    let (holding, held_now) = std::sync::mpsc::channel();
    let writer = {
        let (database, fences) = (database.clone(), fences.clone());
        std::thread::spawn(move || {
            database
                .transaction(|unit| {
                    fences.hold(
                        unit,
                        WriteFence {
                            tenant: other,
                            call: FencedCall::Other,
                        },
                    )?;
                    let _ = holding.send(());
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    Ok(())
                })
                .expect("the database answered")
                .expect("open: served");
            std::time::Instant::now()
        })
    };
    held_now.recv().expect("the writer holds the fence");
    fences
        .update(other, &mut |record| {
            record.state = FenceState::Suspended;
            record.generation += 1;
            Ok(true)
        })
        .map_err(|failed| format!("{failed:?}"))
        .expect("suspended");
    let updated = std::time::Instant::now();
    let committed = writer.join().expect("the writer ended");
    assert!(
        updated >= committed,
        "the fence's update committed only after the write that held it"
    );
}

/// SEC-038, Tenants: on `postgresql-s3` a push's ref update reads its tenant's fence, the one its
/// ledger's identity carries, in its own transaction, never from a cache. A fence that commits between the push's check and
/// its ref update refuses the update `tenant_fenced` and moves no ref, on any instance; once the
/// fence serves writes again the same update moves it.
#[test]
fn sec_038_a_push_reads_its_fence_in_the_ref_updates_own_transaction_on_postgresql() {
    use permguard_control_plane::fences::FenceStore as _;
    use permguard_control_plane::store::{RefUpdate, StoreError};
    use permguard_core::catalog::{Catalog as _, Write};
    use permguard_core::fence::{FenceState, Fenced};
    use permguard_core::identifier::Tenant;
    use permguard_objects::digest::Digest;

    let test = "sec_038_a_push_reads_its_fence_in_the_ref_updates_own_transaction_on_postgresql";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let fences = Arc::new(permguard_s3::control_plane::PostgresFences::new(
        database.clone(),
        SPACE,
    ));
    let zone = permguard_postgres::catalog::PostgresCatalog::new(database.clone(), SPACE)
        .create_zone_with("payments", Tenant::Application, &Write::default())
        .expect("a zone of `application`");
    // Two instances of the Control Plane over the same database.
    let instance = || {
        PostgresLedgers::new(database.clone(), bucket.clone(), SPACE)
            .with_fences(fences.clone())
            .ledger(zone.tenant, &zone.id, "orders")
    };
    let (one, two) = (instance(), instance());
    let fence = |state| {
        fences
            .update(Tenant::Application, &mut |record| {
                record.state = state;
                record.generation += 1;
                Ok(true)
            })
            .map(|updated| updated.record.generation)
            .map_err(|failed| format!("{failed:?}"))
            .expect("the fence changed")
    };
    let update = |store: &Arc<dyn permguard_control_plane::store::LedgerStore>, head: &[u8]| {
        let mut answer = None;
        cases.operate(REFS_DOMAIN, &mut |applying| {
            answer = Some(store.update_ref(applying, "main", None, &Digest::compute(head)));
        });
        answer.expect("the operation ran")
    };

    // The push's check, on the first instance, reads `open`; the other commits `suspended`
    // before the first instance's ref update.
    let checked = fences.get(Tenant::Application).expect("read");
    assert!(checked.is_none_or(|record| record.state == FenceState::Open));
    let generation = fence(FenceState::Suspended);
    let refused = update(&one, b"head").expect_err("the fence read where the update commits");
    assert!(
        matches!(
            refused,
            StoreError::Fenced(Fenced {
                tenant: Tenant::Application,
                state: FenceState::Suspended,
                generation: held_at,
            }) if held_at == generation
        ),
        "{refused:?}"
    );
    assert_eq!(two.read_ref("main").expect("read"), None, "no ref moved");

    fence(FenceState::Open);
    assert!(matches!(
        update(&two, b"head").expect("served again"),
        RefUpdate::Updated(_)
    ));
}

/// SEC-023, SEC-042, Tenants on the volume (Every backend): the Control Plane's ledgers, their
/// archives and its fences name their space and their tenant in every row, and every object is
/// under `<plane_id>/tenants/<tenant>/`. One zone id in two tenants and in two spaces is four
/// apart stores: what one holds the others never read, and removing one tenant's zone removes its
/// rows, its archives and its objects whole, and nothing of the others'.
#[test]
fn sec_023_each_space_and_tenant_keeps_its_ledgers_archives_and_fences_apart_on_postgresql_and_s3()
{
    use permguard_control_plane::fences::FenceStore as _;
    use permguard_core::fence::FenceState;
    use permguard_core::identifier::Tenant;

    let test = "sec_023_each_space_and_tenant_keeps_its_ledgers_archives_and_fences_apart_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let elsewhere = permguard_host::spaces::PlaneId::from_bytes([0x6d; 16]);
    let other = Tenant::parse("0198f2aa-0000-7000-8000-000000000009").expect("a tenant");
    let zone = "01a00000-0000-7000-8000-00000000000a";
    let blob = permguard_objects::object::Blob {
        media_type: permguard_core::domains::media::POLICY_CEDAR.to_owned(),
        data: b"permit".to_vec(),
    }
    .encode()
    .expect("a blob");
    let record = ArchiveRecord {
        id: "01c00000-0000-7000-8000-000000000001".to_owned(),
        name: "kept".to_owned(),
        imported_at: 1_800_000_000,
        manifest_digest: format!("sha256:{}", "ab".repeat(32)),
        source_host_id: "11".repeat(16),
        source_zone_id: "01d00000-0000-7000-8000-00000000000a".to_owned(),
        source_zone_name: "delivery".to_owned(),
        ledgers: Vec::new(),
    };
    let asked = Requested {
        request_id: "request-1".to_owned(),
        name: record.name.clone(),
        manifest_digest: record.manifest_digest.clone(),
    };
    let stores = [
        (SPACE, Tenant::Application),
        (SPACE, other),
        (elsewhere, Tenant::Application),
    ];
    let mut digest = None;
    for (space, tenant) in stores {
        let ledgers = PostgresLedgers::new(database.clone(), bucket.clone(), space);
        let (landed, _) = ledgers
            .ledger(tenant, zone, "ledger")
            .put_object(&blob)
            .expect("landed");
        digest = Some(landed);
        assert_eq!(
            PostgresArchives::new(database.clone(), bucket.clone(), space)
                .keep(tenant, zone, b"an archive", &asked, &record)
                .expect("kept"),
            Keeping::Kept,
            "each tenant of each space keeps its own"
        );
    }
    let digest = digest.expect("a digest");
    let mut keys: Vec<String> = bucket
        .list("")
        .expect("listed")
        .into_iter()
        .map(|object| object.key)
        .filter(|key| key.contains("/zones/"))
        .collect();
    keys.sort();
    assert_eq!(keys.len(), 6, "{keys:?}");
    for (space, tenant) in stores {
        let prefix = format!("{space}/tenants/{tenant}/zones/{zone}/");
        assert_eq!(
            keys.iter().filter(|key| key.starts_with(&prefix)).count(),
            2,
            "an object and an archive under {prefix}"
        );
    }

    // The other tenant's zone removed in one space: its rows and objects go, archives included.
    assert!(
        PostgresLedgers::new(database.clone(), bucket.clone(), SPACE)
            .remove_zone(other, zone)
            .expect("removed")
    );
    let ledger_of = |space, tenant| {
        PostgresLedgers::new(database.clone(), bucket.clone(), space).ledger(tenant, zone, "ledger")
    };
    assert!(!ledger_of(SPACE, other).has_object(&digest));
    assert!(
        PostgresArchives::new(database.clone(), bucket.clone(), SPACE)
            .archived(other, zone)
            .expect("listed")
            .is_empty()
    );
    assert!(
        bucket
            .list(&format!("{SPACE}/tenants/{other}/"))
            .expect("listed")
            .is_empty()
    );
    for (space, tenant) in [
        (SPACE, Tenant::Application),
        (elsewhere, Tenant::Application),
    ] {
        assert!(ledger_of(space, tenant).has_object(&digest));
        assert_eq!(
            PostgresArchives::new(database.clone(), bucket.clone(), space)
                .archived(tenant, zone)
                .expect("listed"),
            vec![record.clone()]
        );
    }

    // A fence is its space's: one suspended in one space leaves the other's open.
    let fences = |space| permguard_s3::control_plane::PostgresFences::new(database.clone(), space);
    fences(SPACE)
        .update(Tenant::Application, &mut |held| {
            held.state = FenceState::Suspended;
            held.generation += 1;
            Ok(true)
        })
        .map_err(|failed| format!("{failed:?}"))
        .expect("suspended");
    assert_eq!(
        fences(SPACE)
            .get(Tenant::Application)
            .expect("read")
            .map(|held| held.state),
        Some(FenceState::Suspended)
    );
    assert!(
        fences(elsewhere)
            .get(Tenant::Application)
            .expect("read")
            .is_none()
    );
    assert_eq!(fences(elsewhere).list().expect("listed"), Vec::new());
}
