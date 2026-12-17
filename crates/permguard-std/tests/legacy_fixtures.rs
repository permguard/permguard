// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog and the key ring as this release writes them, kept so that every later layout can
//! prove it still reads them.
//!
//! Each fixture under `tests/fixtures/legacy/v1/` is a volume fragment written by the current code.
//! In CI a fixture is copied aside and opened by the current store, which must find the same
//! zones and keys. Setting `PERMGUARD_CAPTURE_LEGACY_FIXTURES=1` rewrites the fixtures from the
//! current code instead; that is done once per layout version and reviewed, never to make a
//! failing test pass. The JSON-lines audit chain of before is not among them: a first setup reads
//! nothing of before (`req1-iam-community.md` A structural change, S-001).
//!
//! These fixtures are the v1 compatibility baseline: every later migration of the catalog or the
//! key ring must read them.

#![allow(clippy::expect_used, clippy::unwrap_used)]
// The fixtures read the catalog and the key ring: a build without either has nothing to read.
#![cfg(all(feature = "catalog", feature = "keys"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use permguard_core::keys::{PublicSet as _, Sign as _};
use permguard_core::{Catalog, KeyManager, Maintenance, Selector};
use permguard_std::catalog::FileCatalog;
use permguard_std::keys::{Clock, DirectoryKeyManager, KeyPolicy};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/legacy/v1");

/// One instant, so that a fixture captured today and verified next year see the same clock.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        1_759_276_800
    }
}

fn policy() -> KeyPolicy {
    KeyPolicy {
        publish_ahead: Duration::from_secs(600),
        rotate_every: Duration::from_secs(30 * 86_400),
        retain: Duration::from_secs(60 * 86_400),
        verify_retain: Duration::from_secs(365 * 86_400),
    }
}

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
            .create_zone("billing", permguard_core::identifier::Tenant::Application)
            .expect("the zone is created");
        catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Application,
                &Selector::parse("billing"),
                "invoices",
            )
            .expect("the ledger is created");
    });

    let catalog = FileCatalog::new(&work);
    let zones = catalog
        .list_zones(permguard_core::identifier::Tenant::Application)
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
            permguard_core::identifier::Tenant::Application,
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
    let tenant = work.join("tenants").join("application");
    assert!(tenant.join("zones.json").exists());
    assert!(
        tenant
            .join("zones")
            .join(&zones[0].id)
            .join("ledgers.json")
            .exists()
    );
}

#[test]
fn test_the_v1_key_ring_fixture_is_read_and_signs_with_the_current_code() {
    let work = scratch("keys");
    stage("keys", &work, |directory| {
        let manager = DirectoryKeyManager::with_clock(directory, policy(), Box::new(FixedClock));
        manager.maintain().expect("the first key is minted");
    });

    // The key is named from the bytes on disk, not from the manager, so that a manager which minted
    // a fresh key instead of reading the captured one cannot agree with itself and pass.
    let captured = captured_kid(&work.join("ring.json"));

    let manager = DirectoryKeyManager::with_clock(&work, policy(), Box::new(FixedClock));
    let keys = manager.public_keys().expect("the public set reads");
    assert_eq!(keys.len(), 1, "one key, as captured");
    assert_eq!(keys[0].kid, captured);
    let active = manager.active_key_id().expect("one key is active");
    assert_eq!(active.as_str(), captured);
    assert_eq!(
        manager.maintain().expect("maintenance runs"),
        Maintenance::default(),
        "the captured ring needs nothing at the captured instant"
    );

    // The private half on disk still signs, and the published half verifies what it signed.
    let signature = manager.sign(b"legacy fixture").expect("the ring signs");
    assert_eq!(signature.key_id().as_str(), captured);
    let public = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&keys[0].x)
        .expect("the published key is base64url");
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
        .verify(b"legacy fixture", signature.bytes())
        .expect("the signature verifies under the published key");
    assert!(work.join("ring.json").exists());
}

fn captured_kid(ring: &Path) -> String {
    let ring: serde_json::Value =
        serde_json::from_slice(&fs::read(ring).expect("ring.json is present")).expect("JSON");
    let keys = ring["keys"].as_array().expect("the ring lists keys");
    assert_eq!(keys.len(), 1, "one key, as captured");
    keys[0]["kid"]
        .as_str()
        .expect("the key has a kid")
        .to_owned()
}
