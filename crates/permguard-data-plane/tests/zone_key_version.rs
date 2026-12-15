// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! WP-3.3 (owner decision of 2026-10-08): a zone key version never names two keys in a tenant's
//! decision log: a version witnessed under one key is refused under another. The witness is the
//! tenant's `ZONE_KEYS`, in the tenant's data in the Data Plane's space (`req1-iam-community.md`
//! Files on the volume, Tenants on the volume); nothing outside the tenant tree is read (S-001).

#![allow(clippy::expect_used)]

use std::path::PathBuf;

use permguard_core::identifier::Tenant;
use permguard_data_plane::decisions::{
    ZONE_KEYS_FILE, check_zone_key_version, witnessed_tenants, zone_keys_path,
};
use permguard_host::identity::witness::HostScope;
use permguard_host::secrets::{Coordinator, KeyVersion, Root, ZoneHandle, ZonePurpose};

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-zone-key-version-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("created");
    path
}

fn tags(root: u8, version: u64) -> ZoneHandle {
    ZoneHandle::coordinated(
        ZonePurpose::DecisionCommitment,
        Coordinator::of_root(
            Root::from_material(&[root; 32], KeyVersion::new(version).expect("a version"))
                .expect("a root"),
            [1; 16],
        ),
    )
}

/// The volume, and the Data Plane's data in its space, below a fresh scratch.
struct At {
    volume: PathBuf,
    data: PathBuf,
}

fn laid_out(tag: &str) -> At {
    let volume = scratch(tag);
    At {
        data: volume.join("spaces/plane/data"),
        volume,
    }
}

/// [`check_zone_key_version`] for the tenant `application`.
fn check(at: &At, keys: &ZoneHandle, scope: Option<&HostScope>) -> anyhow::Result<()> {
    check_zone_key_version(&at.data, Tenant::Application, keys, scope)
}

fn witness(at: &At) -> PathBuf {
    zone_keys_path(&at.data, Tenant::Application)
}

#[test]
fn a_version_witnessed_under_one_key_is_refused_under_another() {
    let at = laid_out("witnessed");
    check(&at, &tags(7, 1), None).expect("first seen");
    check(&at, &tags(7, 1), None).expect("the same key");
    let refused = check(&at, &tags(8, 1), None).expect_err("another key under v1");
    assert!(
        format!("{refused:#}").contains("another key"),
        "{refused:#}"
    );
    let held = std::fs::read_to_string(witness(&at)).expect("recorded");
    assert!(
        !at.volume
            .join("data/decisions")
            .join(ZONE_KEYS_FILE)
            .exists(),
        "never outside the tenant's data"
    );
    assert!(
        held.starts_with("v1\t") && !held.contains(&"07".repeat(8)),
        "{held}"
    );
}

/// S-001: the witness is the tenant's alone, in its data: one kept outside the tenant tree, where a
/// release before kept it beside or in the decision spool, is never read.
#[test]
fn the_witness_is_the_tenants_and_nothing_outside_its_data_is_read() {
    let at = laid_out("tenant");
    check(&at, &tags(7, 1), None).expect("first seen");
    assert_eq!(
        witness(&at),
        at.data.join("tenants/application").join(ZONE_KEYS_FILE),
        "in the tenant's data"
    );
    let before = std::fs::read_to_string(witness(&at)).expect("recorded");
    for old in ["data/decisions", "data/decisions/spool"] {
        let old = at.volume.join(old);
        std::fs::create_dir_all(&old).expect("created");
        std::fs::write(old.join(ZONE_KEYS_FILE), &before)
            .expect("a witness where a release before kept it");
    }

    // Another tenant witnesses on its own, from its first record.
    let tenant = Tenant::parse("0198f2aa-0000-7000-8000-000000000077").expect("a tenant");
    check_zone_key_version(&at.data, tenant, &tags(7, 1), None).expect("its own first record");
    assert_eq!(
        witnessed_tenants(&at.data),
        vec![Tenant::Application, tenant]
    );
    let fresh = laid_out("fresh");
    let old = fresh.volume.join("data/decisions");
    std::fs::create_dir_all(&old).expect("created");
    std::fs::write(old.join(ZONE_KEYS_FILE), &before).expect("an old witness");
    check(&fresh, &tags(8, 1), None).expect("nothing outside the tenant's data is read");
    assert!(
        !std::fs::read_to_string(witness(&fresh))
            .expect("recorded")
            .eq(&before),
        "witnessed under its own key"
    );
}

/// The zone keys of the Host `host`, as its coordinator root derives them.
fn tags_of(root: u8, version: u64, host: [u8; 16]) -> ZoneHandle {
    ZoneHandle::coordinated(
        ZonePurpose::DecisionCommitment,
        Coordinator::of_root(
            Root::from_material(&[root; 32], KeyVersion::new(version).expect("a version"))
                .expect("a root"),
            host,
        ),
    )
}

/// BUG-0079: the zone keys derive from the `host_id`, so after an identity reset the same root
/// and version are another key; the new Host witnesses its own, and the log starts. Without a
/// reset, another key under the version is still refused.
#[test]
fn after_an_identity_reset_the_new_host_witnesses_its_own_key_under_the_same_version() {
    let scope = |host: &str, reset: bool| HostScope {
        host_id: host.to_owned(),
        reset,
    };
    // Written before witnesses named a Host: the old Host's, by version alone.
    let at = laid_out("reset-legacy");
    check(&at, &tags_of(7, 1, [1; 16]), None).expect("witnessed");
    check(
        &at,
        &tags_of(7, 1, [2; 16]),
        Some(&scope("new-host", false)),
    )
    .expect_err("another key under v1, and no reset to explain it");
    check(&at, &tags_of(7, 1, [2; 16]), Some(&scope("new-host", true)))
        .expect("after a reset the new Host's v1 is its own key");
    check(&at, &tags_of(7, 1, [2; 16]), Some(&scope("new-host", true))).expect("and starts again");
    check(&at, &tags_of(8, 1, [2; 16]), Some(&scope("new-host", true)))
        .expect_err("a reset explains nothing for the new Host's own label");
    let text = std::fs::read_to_string(witness(&at)).expect("the witness");
    assert!(
        text.contains("v1@retired\t") && text.contains("v1@new-host\t"),
        "{text}"
    );
}
