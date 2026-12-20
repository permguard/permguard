// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A stream consumer's runs kept on PostgreSQL and S3: they pass the conformance suite the file
//! backend passes.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_host_postgres::testing::{Cases, server};
use permguard_s3::streams::PostgresRuns;

#[test]
fn a_consumers_runs_keep_their_contract_on_postgresql_and_s3() {
    let test = "a_consumers_runs_keep_their_contract_on_postgresql_and_s3";
    let Some(server) = server(test) else {
        return;
    };
    let cases = Cases::new(server);
    permguard_stream::engine::consumer::suite::run(&|| {
        let bucket = permguard_s3::testing::scratch(test).expect("the run names a bucket");
        Arc::new(PostgresRuns::new(
            cases.next(),
            bucket,
            SPACE,
            "decisions/1",
        ))
    });
}

/// The Control Plane's space the runs of these tests are of.
const SPACE: permguard_host::spaces::PlaneId =
    permguard_host::spaces::PlaneId::from_bytes([0x5c; 16]);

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
    let cases = Cases::new(server);
    let database = cases.next();
    let elsewhere = permguard_host::spaces::PlaneId::from_bytes([0x6d; 16]);
    let ours = PostgresRuns::new(database.clone(), bucket.clone(), SPACE, "decisions/1");
    let theirs = PostgresRuns::new(database.clone(), bucket.clone(), elsewhere, "decisions/1");
    let (producer, run) = ("b2".repeat(16), "c3".repeat(16));
    let application = format!("tenants/application/{}", "a1".repeat(32));
    let other = format!(
        "tenants/0198f2aa-0000-7000-8000-000000000009/{}",
        "a1".repeat(32)
    );
    for (runs, component) in [
        (&ours, &application),
        (&ours, &other),
        (&theirs, &application),
    ] {
        let mut held = runs
            .open(component, &producer, &run, true)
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
        (SPACE, "application"),
        (SPACE, "0198f2aa-0000-7000-8000-000000000009"),
        (elsewhere, "application"),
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
    assert!(ours.open(&"a1".repeat(32), &producer, &run, true).is_err());

    assert!(ours.remove_tenant("application").expect("removed"));
    assert!(
        ours.peek(&application, &producer, &run)
            .expect("read")
            .is_none()
    );
    assert!(ours.peek(&other, &producer, &run).expect("read").is_some());
    assert!(
        theirs
            .peek(&application, &producer, &run)
            .expect("read")
            .is_some()
    );
    assert!(
        bucket
            .list(&format!("{SPACE}/tenants/application/"))
            .expect("listed")
            .is_empty()
    );
    assert_eq!(
        bucket
            .list(&format!("{elsewhere}/tenants/application/"))
            .expect("listed")
            .len(),
        1
    );
}
