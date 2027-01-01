// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SEC-055 on `postgresql-s3` (`req1-iam-community.md` Configuration and runtime state, Files on
//! the volume; Release gate): the Authority Plane serves a store only at this build's layout. A
//! database whose `0001` another release set up is refused when the backend opens, by the checksum
//! `permguard-database` keeps (`Changed`); the bucket's manifest is read before anything of the
//! store, written first into a store that holds nothing, and a store holding anything without it,
//! or at another version, is refused. Every refusal says what to do and names nothing it found
//! there.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use permguard_authority_plane::layout::{self, REFUSED, Unserved};
use permguard_authority_plane::plane::AuthorityStores;
use permguard_authority_plane::state::Table as _;
use permguard_authority_plane::state::postgres::{PostgresTable, open_space};
use permguard_authority_plane_postgres_s3::{PLANE, manifest_key, serve_layout};
use permguard_database::schema::{self, Mode};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::layout::{LayoutManifest, MAX_RECORD_BYTES};
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres_s3::{Connected, schemas, shared};

const NOW: u64 = 1_800_000_000;
/// The Authority Plane's space.
const SPACE: PlaneId = PlaneId::from_bytes([0x4a; 16]);

/// The two servers' test case, or `None` when the run names either not.
fn connected(test: &str) -> Option<(Cases, Connected)> {
    let server = server(test)?;
    let bucket = permguard_s3::testing::scratch(test)?;
    let cases = Cases::with(server, &[PLANE.schema]);
    let database = cases.next();
    Some((cases, Connected { database, bucket }))
}

/// The manifest's version the bucket holds, if any.
fn manifest(connected: &Connected) -> Option<u16> {
    connected
        .bucket
        .get(&manifest_key(), MAX_RECORD_BYTES)
        .expect("answered")
        .map(|bytes| LayoutManifest::decode(&bytes).expect("reads").version)
}

/// What the Authority Plane's space of another release left: its revision rows, a change of its
/// state committed, and no manifest.
fn state_of_before(connected: &Connected) {
    open_space(&connected.database, &SPACE).expect("the space's rows");
    PostgresTable::<permguard_authority_plane::revocations::Revoked>::new(
        connected.database.clone(),
        SPACE,
        permguard_authority_plane::revocations::STORE,
    )
    .change(
        None,
        vec![permguard_authority_plane::state::Written::put(
            permguard_authority_plane::revocations::Revoked::Key {
                thumbprint: "f00d".repeat(16),
                identity_source: "administration/acme-ca".to_owned(),
                serial: "0a1b".to_owned(),
                at: NOW,
            },
        )],
        "another release",
        NOW,
    )
    .expect("a change of before");
}

/// The refusal says what is done on each backend and names no table, prefix or object it found.
fn says_the_way_out(said: &str) {
    assert_eq!(said, REFUSED);
    assert!(
        said.contains("on `postgresql-s3`, start on a new store"),
        "{said}"
    );
    for found in [
        "permguard_",
        "MANIFEST",
        "layout/",
        "revocations",
        "tenants",
    ] {
        assert!(!said.contains(found), "{found}: {said}");
    }
}

/// SEC-055: a database whose Authority Plane tables another release set up, their migration `1`
/// recorded with other statements than this build's, is refused when the backend opens, before
/// anything is migrated or read, and the refusal says to recreate the store.
#[test]
fn sec_055_a_database_of_another_release_is_refused_at_start_and_s3() {
    refused_at_start(
        "sec_055_a_database_of_another_release_is_refused_at_start_and_s3",
        "the checksum of another release's 0001",
    );
}

/// SEC-055: a database of version 2, its `0001` the one version 2 shipped, which records no
/// certificate given a token, is one of another release too.
#[test]
fn sec_055_a_database_of_version_2_is_refused_at_start_and_s3() {
    refused_at_start(
        "sec_055_a_database_of_version_2_is_refused_at_start_and_s3",
        "ab135225906281e6bda67c181ac0e0400341e922f274ee841ddeb8fd60dd02be",
    );
}

/// The backend refuses to open on a database whose Authority Plane's `0001` is recorded with
/// `checksum`, saying to recreate the store and naming no table.
fn refused_at_start(test: &str, checksum: &str) {
    let Some((_cases, connected)) = connected(test) else {
        return;
    };
    connected
        .database
        .write(|unit| {
            unit.execute(
                "UPDATE schema_migrations SET checksum = $1 WHERE scope = 'authority' AND version = 1",
                &[&checksum],
            )
            .map(|_| ())
        })
        .expect("recorded");
    let refused = schema::check_all(
        &connected.database,
        &schemas(&[PLANE]),
        Mode::Auto,
        permguard_host_postgres_s3::tables::COMMAND,
    )
    .expect_err("refused at start");
    assert!(
        matches!(
            refused,
            schema::Refusal::SetUpOtherwise {
                scope: "authority",
                ..
            }
        ),
        "{refused}"
    );
    let said = refused.to_string();
    assert!(said.contains("set up by another release"), "{said}");
    assert!(said.contains("recreate the store"), "{said}");
    assert!(!said.contains("permguard_authority"), "{said}");
}

/// The first start of an empty store writes the manifest before anything else, and every later
/// start serves the store at version 3, its stores opened through the Authority Plane's own
/// composition.
#[test]
fn an_empty_store_is_laid_out_at_version_3_and_s3() {
    let Some((_cases, connected)) = connected("an_empty_store_is_laid_out_at_version_3_and_s3")
    else {
        return;
    };
    // The backend as a start opens it, its prefix claimed first.
    let backend = shared(&connected, &[PLANE]).expect("composed");
    assert_eq!(manifest(&connected), None);
    serve_layout(&connected, SPACE, NOW).expect("laid out");
    assert_eq!(manifest(&connected), Some(3));
    state_of_before(&connected);
    serve_layout(&connected, SPACE, NOW + 1).expect("served again");
    let stores = backend
        .handle::<AuthorityStores>()
        .expect("the Authority Plane's stores");
    let opened = (stores.space)(SPACE).expect("served");
    assert_eq!(opened.revocations.revision().expect("read"), 1);
}

/// SEC-055: a bucket of another release, the Authority Plane's state in the database and no
/// manifest, is refused at start, through the stores the composition opens, and nothing is
/// written; a manifest of another version, 2 among them, is refused as well.
#[test]
fn sec_055_a_bucket_of_another_layout_is_refused_and_s3() {
    let Some((_cases, connected)) =
        connected("sec_055_a_bucket_of_another_layout_is_refused_and_s3")
    else {
        return;
    };
    let backend = shared(&connected, &[PLANE]).expect("composed");
    state_of_before(&connected);
    let refused = serve_layout(&connected, SPACE, NOW).expect_err("refused");
    assert_eq!(refused, Unserved::Refused);
    says_the_way_out(&refused.to_string());
    let stores = backend
        .handle::<AuthorityStores>()
        .expect("the Authority Plane's stores");
    let Err(refused) = (stores.space)(SPACE) else {
        panic!("a store of another layout is opened");
    };
    says_the_way_out(&refused.to_string());
    assert_eq!(manifest(&connected), None, "no manifest is written over it");

    for version in [2, layout::VERSION + 1] {
        let Some((_cases, connected)) =
            self::connected("sec_055_a_bucket_of_another_layout_is_refused_and_s3")
        else {
            return;
        };
        let _backend = shared(&connected, &[PLANE]).expect("composed");
        let other = LayoutManifest {
            subsystem: layout::SUBSYSTEM.to_owned(),
            version,
            declared_at: NOW,
        };
        connected
            .bucket
            .put_new(&manifest_key(), &other.encode().expect("encodes"))
            .expect("written");
        assert_eq!(
            serve_layout(&connected, SPACE, NOW),
            Err(Unserved::Refused),
            "version {version}"
        );
        assert_eq!(manifest(&connected), Some(version), "left as it was");
    }
}

/// Each table the barrier of a backup does not pause is one of the schema, so that a table added
/// or renamed is named here too: the barrier pauses, and refuses, what it does not know.
#[test]
fn a_backup_names_tables_the_schema_holds() {
    let statements: String = PLANE
        .schema
        .migrations
        .iter()
        .map(|migration| migration.statements)
        .collect();
    for table in PLANE
        .unpaused
        .started
        .iter()
        .chain(PLANE.unpaused.refreshed)
    {
        assert!(
            statements.contains(&format!("CREATE TABLE {table} (")),
            "{table}"
        );
    }
    assert!(
        PLANE
            .unpaused
            .started
            .contains(&"permguard_authority_certificates"),
        "a token issued past the barrier records its certificate"
    );
}
