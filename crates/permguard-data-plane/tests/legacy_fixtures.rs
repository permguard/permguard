// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A policy mirror as this release lays it out in the Data Plane's space: the fixture that pins
//! the layout (`req1-iam-community.md` Files on the volume).
//!
//! `tests/fixtures/legacy/v1/mirrors` is a mirrors root, the Data Plane's data in its space: one
//! `tenants/platform/zones/<zone>/ledgers/<ledger>` directory with its `FORMAT` pin, one
//! content-addressed object and the `refs/main` checkpoint. A directory in a shape of an earlier
//! release is no mirror: nothing of it is listed, served or removed. Setting
//! `PERMGUARD_CAPTURE_LEGACY_FIXTURES=1` rewrites the fixture instead; that is done once per
//! layout version and reviewed, never to make a failing test pass.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use permguard_core::domains;
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_data_plane::mirrors::layout::{Mirror, on_disk};
use permguard_mirror::checkpoint::{self, Checkpoint};
use permguard_mirror::objects;
use permguard_mirror::store::FsStore;
use permguard_objects::object::Blob;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/legacy/v1/mirrors"
);

fn scratch() -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("permguard-legacy-mirrors-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("the target directory is created");
    for entry in fs::read_dir(from).expect("the source directory is listed") {
        let entry = entry.expect("an entry is read");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a file type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("a file is copied");
        }
    }
}

fn mirror() -> Mirror {
    Mirror {
        tenant: permguard_core::identifier::Tenant::Platform,
        zone_id: ZoneId::from_bytes([0xaa; 16]),
        ledger_id: LedgerId::from_bytes([0xc1; 16]),
    }
}

fn blob() -> Vec<u8> {
    Blob {
        media_type: domains::media::POLICY_CEDAR.to_owned(),
        data: b"forbid(principal, action, resource);\n".to_vec(),
    }
    .encode()
    .expect("the blob encodes")
}

fn build(root: &Path) {
    let directory = mirror().path(root);
    fs::create_dir_all(&directory).expect("the mirror directory is created");
    fs::write(directory.join("FORMAT"), b"1\n").expect("the pin is written");
    let store = FsStore::new(&directory);
    let digest = objects::put(&store, "objects", &blob()).expect("the object lands");
    checkpoint::write(
        &store,
        "refs/main",
        &Checkpoint {
            head: digest.to_string(),
            counter: 1,
            ref_digest: None,
            ..Checkpoint::default()
        },
    )
    .expect("the checkpoint is written");
}

fn verify(root: &Path) {
    assert_eq!(
        on_disk(root).expect("the mirrors are listed"),
        vec![mirror()]
    );
    let directory = mirror().path(root);
    let store = FsStore::new(&directory);
    let bytes = blob();
    let digest = permguard_objects::Digest::compute(&bytes);
    assert_eq!(
        objects::get(&store, "objects", &digest).expect("the object reads"),
        Some(bytes)
    );
    let found = checkpoint::read(&store, "refs/main")
        .expect("the checkpoint reads")
        .expect("the checkpoint exists");
    assert_eq!(found.head, digest.to_string());
    assert_eq!(found.counter, 1);
}

#[test]
fn test_the_v1_mirror_fixture_is_read_by_the_current_code() {
    let work = scratch();
    if std::env::var_os("PERMGUARD_CAPTURE_LEGACY_FIXTURES").is_some() {
        build(&work);
        let _ = fs::remove_dir_all(FIXTURE);
        copy_dir(&work, Path::new(FIXTURE));
    } else {
        copy_dir(Path::new(FIXTURE), &work);
    }
    verify(&work);
}

/// S-001: a mirror an earlier release left in the first shape, `<zone>/<ledger>` at the root, is
/// no mirror of this release: never listed, never served, and no round reads or removes it.
#[tokio::test(flavor = "multi_thread")]
async fn test_a_mirror_in_the_first_shape_is_no_mirror_and_no_round_reads_it() {
    let work = std::env::temp_dir().join(format!(
        "permguard-legacy-mirrors-retired-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work);
    let first_shape = work.join("zone-a").join("ledger-a");
    copy_dir(&mirror().path(Path::new(FIXTURE)), &first_shape);
    assert!(on_disk(&work).expect("listed").is_empty(), "never listed");
    assert!(
        permguard_data_plane::authz::store::mirrors(&work).is_empty(),
        "never served"
    );
    let outcome = permguard_data_plane::mirrors::round::run(std::sync::Arc::new(
        permguard_data_plane::mirrors::round::Context {
            cleanup: None,
            expire_after: None,
            runner: &permguard_data_plane::mirrors::RUNNER,
            follower: None,
            plane_id: String::new(),
            tasks: None,
            selections: Default::default(),
            decider: None,
            root: work.clone(),
            deadline: std::time::Duration::from_secs(30),
            stale_after: None,
            reap_grace: std::time::Duration::ZERO,
            holds: Default::default(),
            parallelism: 1,
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            metrics: permguard_core::Metrics::none(),
        },
    ))
    .await;
    assert_eq!((outcome.reaped, outcome.candidacy), (0, Vec::new()));
    assert!(first_shape.join("FORMAT").is_file(), "nothing of it read");
}
