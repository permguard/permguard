// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Control Plane's data as this release writes it, kept so that every later layout can prove it
//! still reads it.
//!
//! `tests/fixtures/legacy/v1/data` is a Control Plane's data in its space, written by the current
//! code: the catalog (`tenants/<tenant>/zones.json`, `tenants/<tenant>/zones/<zone-id>/
//! ledgers.json`) and, nested under it exactly where the Control Plane opens it, one ledger store
//! at `tenants/<tenant>/zones/<zone-id>/ledgers/<ledger-id>` with `FORMAT`, one content-addressed
//! blob and one ref. In CI the fixture is copied aside, the ledger is found through the catalog and
//! its store opened, which must find the same object and ref. Setting
//! `PERMGUARD_CAPTURE_LEGACY_FIXTURES=1` rewrites the fixture from the current code instead; that
//! is done once per layout version and reviewed, never to make a failing test pass.
//!
//! The fixture is the v1 compatibility baseline: every later migration of this store must read it.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use permguard_control_plane::catalog::Catalog;
use permguard_control_plane::catalog::files::FileCatalog;
use permguard_control_plane::store::{FileObjectStore, LedgerStore};
use permguard_core::{Selector, domains};
use permguard_objects::object::Blob;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/legacy/v1/data");

fn scratch() -> PathBuf {
    let path = std::env::temp_dir().join(format!("permguard-legacy-data-{}", std::process::id()));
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

fn blob() -> Vec<u8> {
    Blob {
        media_type: domains::media::POLICY_CEDAR.to_owned(),
        data: b"permit(principal, action, resource);\n".to_vec(),
    }
    .encode()
    .expect("the blob encodes")
}

/// The ledger directory, found through the catalog the way the Control Plane finds it.
fn ledger_directory(root: &Path) -> PathBuf {
    let catalog = FileCatalog::new(root);
    let zones = catalog
        .list_zones(permguard_core::identifier::Tenant::Platform)
        .expect("the zones list");
    assert_eq!(
        zones
            .iter()
            .map(|zone| zone.name.as_str())
            .collect::<Vec<_>>(),
        ["billing"]
    );
    let ledger = catalog
        .get_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zones[0].id),
            &Selector::parse("invoices"),
        )
        .expect("the ledger is in the catalog");
    permguard_host::spaces::tenants::zone_directory(
        root,
        permguard_core::identifier::Tenant::Platform,
        zones[0].id,
    )
    .join("ledgers")
    .join(ledger.id.to_string())
}

fn build(root: &Path) {
    let catalog = FileCatalog::new(root);
    catalog
        .create_zone("billing", permguard_core::identifier::Tenant::Platform)
        .expect("the zone is created");
    catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("billing"),
            "invoices",
        )
        .expect("the ledger is created");
    let store = FileObjectStore::new(ledger_directory(root));
    let (digest, _) = store.put_object(&blob()).expect("the object lands");
    write_ref(&store, "refs/main", &digest);
}

fn verify(root: &Path) {
    let directory = ledger_directory(root);
    let store = FileObjectStore::new(&directory);
    let bytes = blob();
    let digest = permguard_objects::Digest::compute(&bytes);
    assert_eq!(
        fs::read_to_string(directory.join("FORMAT"))
            .expect("FORMAT is present")
            .trim(),
        "1"
    );
    assert_eq!(
        store.get_object(&digest).expect("the object reads"),
        Some(bytes),
        "the blob is found by its digest"
    );
    let state = store
        .read_ref("refs/main")
        .expect("the ref reads")
        .expect("the ref exists");
    assert_eq!(state.head, digest);
    assert_eq!(state.counter, 1);
}

#[test]
fn test_the_v1_data_fixture_is_read_by_the_current_code() {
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

/// A ref written the way the server writes one: through an offline mutation transaction.
fn write_ref(
    store: &FileObjectStore,
    name: &str,
    head: &permguard_objects::Digest,
) -> permguard_control_plane::store::RefUpdate {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let volume = std::env::temp_dir().join(format!(
        "permguard-test-volume-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&volume);
    let mutations = permguard_control_plane::store::testing::offline_ref_mutations(&volume)
        .expect("a mutation transaction opens");
    permguard_control_plane::store::testing::update_ref(&mutations, store, name, None, head)
        .expect("the ref is created")
}
