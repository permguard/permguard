// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A stream consumer's runs kept on PostgreSQL and S3: they pass the conformance suite the file
//! backend passes.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_core::identifier::HostId;
use permguard_host_postgres::testing::{Cases, server};
use permguard_stream::engine::Place;
use permguard_stream_postgres_s3::{PostgresRuns, SCHEMA};

#[test]
fn a_consumers_runs_keep_their_contract_on_postgresql_and_s3() {
    contract(
        "a_consumers_runs_keep_their_contract_on_postgresql_and_s3",
        Place::Space(SPACE),
        "decisions",
    );
}

/// A Plane that runs in no space keeps its streams in the Host's, each named below the Plane: its
/// consumer's runs keep the same contract under that name.
#[test]
fn a_spaceless_planes_runs_keep_the_same_contract_on_postgresql_and_s3() {
    contract(
        "a_spaceless_planes_runs_keep_the_same_contract_on_postgresql_and_s3",
        Place::Host("fixture"),
        "receipts",
    );
}

/// The conformance suite over the runs of the consumer of `stream_type`, version 1, in `place`,
/// named as the backend names them.
fn contract(test: &str, place: Place<'_>, stream_type: &str) {
    let consumer = place.name_of(stream_type, "1");
    let space = place.plane_id();
    let Some(server) = server(test) else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
    permguard_stream::engine::consumer::suite::run(
        &|| {
            let bucket = permguard_s3::testing::scratch(test).expect("the run names a bucket");
            Arc::new(PostgresRuns::new(cases.next(), bucket, space, &consumer))
        },
        // A row of the case made last, whose runs these are.
        &|_, component, producer, run| {
            let tenant = component
                .split('/')
                .nth(1)
                .expect("a component names its tenant");
            cases
                .current()
                .write(|unit| {
                    unit.execute(
                        "INSERT INTO permguard_stream_runs (plane_id, tenant, consumer, component, producer, run, first_index, next_index)
                         VALUES ($1, $2, $3, $4, $5, $6, 0, 0)",
                        &[&&space.as_bytes()[..], &tenant, &consumer, &component, &producer, &run],
                    )
                })
                .expect("kept");
        },
    );
}

/// The Control Plane's space the runs of these tests are of.
const SPACE: permguard_host_core::ids::PlaneId =
    permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]);

/// SEC-023, SEC-042, Tenants on the volume (Every backend): a consumer's runs name their space
/// and their tenant in every row, and their files are under `<plane_id>/tenants/<tenant>/`. The
/// same run of one consumer in two spaces is two runs: one space never lists or reads the other's,
/// and removing a tenant's runs in one space removes its rows and files there and nothing else.
#[test]
fn sec_023_each_space_and_tenant_keeps_its_runs_apart_on_postgresql_and_s3() {
    use permguard_stream::engine::consumer::store::Runs as _;

    let test = "sec_023_each_space_and_tenant_keeps_its_runs_apart_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
    let database = cases.next();
    let elsewhere = permguard_host_core::ids::PlaneId::from_bytes([0x6d; 16]);
    let ours = PostgresRuns::new(database.clone(), bucket.clone(), SPACE, "decisions/1");
    let theirs = PostgresRuns::new(database.clone(), bucket.clone(), elsewhere, "decisions/1");
    let (producer, run) = (HostId::from_bytes([0xb2; 16]), "c3".repeat(16));
    let application = format!("tenants/platform/{}", "a1".repeat(32));
    let other = format!("tenants/2000000000000009/{}", "a1".repeat(32));
    for (runs, component) in [
        (&ours, &application),
        (&ours, &other),
        (&theirs, &application),
    ] {
        let mut held = runs
            .open(component, producer, &run, true)
            .expect("opened")
            .expect("created");
        held.append(1, b"a frame").expect("appended");
        held.publish("batches", "1-1.jws", b"a batch")
            .expect("kept");
    }
    let mut components = ours.components().expect("listed");
    components.sort();
    assert_eq!(components, [other.clone(), application.clone()]);
    assert_eq!(
        theirs.components().expect("listed"),
        std::slice::from_ref(&application)
    );
    for (space, tenant) in [
        (SPACE, "platform"),
        (SPACE, "2000000000000009"),
        (elsewhere, "platform"),
    ] {
        assert_eq!(
            bucket
                .list(&format!("{space}/tenants/{tenant}/streams/decisions/1/"))
                .expect("listed")
                .len(),
            1,
            "one batch under the tenant of its space"
        );
    }
    // A component that names no tenant is no run of a consumer.
    assert!(ours.open(&"a1".repeat(32), producer, &run, true).is_err());

    assert!(ours.remove_tenant("platform").expect("removed"));
    assert!(
        ours.peek(&application, producer, &run)
            .expect("read")
            .is_none()
    );
    assert!(ours.peek(&other, producer, &run).expect("read").is_some());
    assert!(
        theirs
            .peek(&application, producer, &run)
            .expect("read")
            .is_some()
    );
    assert!(
        bucket
            .list(&format!("{SPACE}/tenants/platform/"))
            .expect("listed")
            .is_empty()
    );
    assert_eq!(
        bucket
            .list(&format!("{elsewhere}/tenants/platform/"))
            .expect("listed")
            .len(),
        1
    );
}

/// A consumer's runs, a deleted prefix among them, imported (iteration 03, WP-27.6) and read back
/// on PostgreSQL and S3 as the file backend held them: every frame at its own index.
#[test]
fn a_consumers_runs_are_imported_as_they_were() {
    use permguard_stream::engine::consumer::export;
    use permguard_stream::engine::consumer::store::{FileRuns, Runs as _};

    let test = "a_consumers_runs_are_imported_as_they_were";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let root = std::env::temp_dir().join(format!("permguard-runs-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    let files = FileRuns::new(
        permguard_host_core::storage::Dir::create_root(&root).expect("a directory"),
        1,
        64,
    );
    let (component, producer) = (
        format!("tenants/platform/{}", "a1".repeat(32)),
        HostId::from_bytes([0xb2; 16]),
    );
    for run in ["c3".repeat(16), "d4".repeat(16)] {
        let mut held = files
            .open(&component, producer, &run, true)
            .expect("opened")
            .expect("created");
        for n in 0..6u8 {
            held.append(1, &[n; 40]).expect("appended");
        }
        held.drop_prefix(2).expect("dropped");
        held.replace_view("STATE", b"state").expect("kept");
        held.replace_view("signers.cbor", b"signers").expect("kept");
        held.publish("batches", "1-6.jws", b"a batch")
            .expect("kept");
        held.publish("statements", "ab.cbor", b"a statement")
            .expect("kept");
    }
    files
        .replace_producer_view(&component, producer, "FORKED", b"forked")
        .expect("kept");
    files
        .replace_resource_view(&component, "IMPORT", b"import")
        .expect("kept");
    let exported = export(&files).expect("exported");
    assert_eq!(exported.runs.len(), 2);
    assert!(exported.runs.iter().all(|run| run.first_index > 0));

    let cases = Cases::with(server, &[SCHEMA]);
    let target = PostgresRuns::new(cases.next(), bucket, SPACE, "decisions/1");
    target.import(&exported).expect("imported");
    let mut read = export(&target).expect("read back");
    // A frame's claim is the writer's on files; the database keeps none.
    let mut carried = exported.clone();
    for runs in [&mut read, &mut carried] {
        for run in &mut runs.runs {
            for frame in &mut run.frames {
                frame.claim = 0;
            }
        }
    }
    assert_eq!(read, carried);
    // The next frame follows the last one carried.
    let mut held = target
        .open(&component, producer, &"c3".repeat(16), false)
        .expect("opened")
        .expect("held");
    assert_eq!(held.append(1, &[9; 40]).expect("appended"), 6);
    let _ = std::fs::remove_dir_all(root);
}
