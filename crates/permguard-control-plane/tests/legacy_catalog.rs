// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog as this release writes it, kept so that every later layout can prove it still
//! reads it.
//!
//! Each fixture under `tests/fixtures/legacy/v1/` is a volume fragment written by the current code.
//! In CI a fixture is copied aside and opened by the current store, which must find the same
//! zones and ledgers. Setting `PERMGUARD_CAPTURE_LEGACY_FIXTURES=1` rewrites the fixtures from the
//! current code instead; that is done once per layout version and reviewed, never to make a
//! failing test pass. Nothing of before is among them: a first setup reads nothing of before
//! (`req1-iam-community.md` A structural change, S-001).
//!
//! This fixture is the v1 compatibility baseline: every later migration of the catalog must read
//! it.

#![allow(clippy::expect_used, clippy::unwrap_used)]
// The fixture is the catalog's: a build without it has nothing to read.
#![cfg(feature = "catalog")]

use std::fs;
use std::path::{Path, PathBuf};

use permguard_control_plane::catalog::Catalog;
use permguard_control_plane::catalog::files::FileCatalog;
use permguard_core::Selector;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/legacy/v1");

fn capturing() -> bool {
    std::env::var_os("PERMGUARD_CAPTURE_LEGACY_FIXTURES").is_some()
}

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("permguard-legacy-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// Removes the empty directories under `directory`, deepest first. Git keeps no empty directory, so
/// a fixture holding one would read differently from a clean checkout than from the capture.
fn prune_empty(directory: &Path) {
    for entry in fs::read_dir(directory).expect("the directory is listed") {
        let entry = entry.expect("an entry is read");
        if entry.file_type().expect("a file type").is_dir() {
            prune_empty(&entry.path());
            if fs::read_dir(entry.path())
                .expect("the directory is listed")
                .next()
                .is_none()
            {
                fs::remove_dir(entry.path()).expect("the empty directory is removed");
            }
        }
    }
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

/// Builds into `work` when capturing and publishes it as the fixture; otherwise restores the
/// fixture into `work`. Either way `work` is what the verification reads.
fn stage(name: &str, work: &Path, build: impl FnOnce(&Path)) {
    let fixture = Path::new(FIXTURES).join(name);
    if capturing() {
        build(work);
        let _ = fs::remove_dir_all(&fixture);
        copy_dir(work, &fixture);
        prune_empty(&fixture);
    } else {
        copy_dir(&fixture, work);
    }
}

#[test]
fn test_the_v1_catalog_fixture_is_read_by_the_current_code() {
    let work = scratch("catalog");
    stage("catalog", &work, |directory| {
        let catalog = FileCatalog::new(directory);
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
    });

    let catalog = FileCatalog::new(&work);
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
    let ledgers = catalog
        .list_ledgers(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("billing"),
        )
        .expect("the ledgers list");
    assert_eq!(
        ledgers
            .iter()
            .map(|ledger| ledger.name.as_str())
            .collect::<Vec<_>>(),
        ["invoices"]
    );
    let tenant = work.join("tenants").join("platform");
    assert!(tenant.join("zones.json").exists());
    assert!(
        tenant
            .join("zones")
            .join(zones[0].id.to_string())
            .join("ledgers.json")
            .exists()
    );
}
