// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An all-in-one loses its Authority Plane and keeps its volume (`req1-iam-community.md`
//! Configuration and runtime state: `permguard host spaces remove`), as an upgrade does that moves
//! the Authority Plane to a workload of its own, or starts it again empty:
//!
//! 1. the Platform, the Authority and the Control Plane start on one volume, and stop;
//! 2. the Authority Plane's space is removed, its layout with it: the Platform and the Control
//!    Plane start on the volume, and the Control Plane answers;
//! 3. the configuration names an Authority Plane again: it starts beside them in a new space, its
//!    store laid out anew.
//!
//! A Host that follows the Authority Plane keeps the epoch of each of its key sets and the revision
//! of its Identity Sources, by the Host that publishes them, and refuses what goes back: the
//! Authority Plane added after the removal publishes above the one removed, on a volume and on a
//! database and a bucket.

#![allow(clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::path::Path;

use permguard_core::assurance::AssuranceProfile;
use permguard_host::spaces::{SpaceStore as _, VolumeSpaces};
use permguard_host_core::storage::volume::Volume;
use support::hosts::{self, ADMINISTRATOR, AUTHORITY, Cli, PREFIX, Scratch};

/// The test an offline command line runs in ([`hosts::offline_entry`]).
#[test]
fn offline_line() {
    hosts::offline_entry();
}

/// The plane id of each space the stopped Host on `dir` holds, by its Plane's identifier.
fn spaces(dir: &Path) -> BTreeMap<String, String> {
    let volume = Volume::claim(dir, AssuranceProfile::Development).expect("the server stopped");
    VolumeSpaces::new(&volume)
        .load()
        .expect("read")
        .expect("a registry")
        .iter()
        .map(|space| (space.identifier().to_string(), space.plane_id().to_string()))
        .collect()
}

#[test]
fn a_volume_that_loses_its_authority_plane_serves_the_others_and_takes_a_new_one() {
    let scratch = Scratch::new("authority-removed");
    let dir = scratch.volume("volume");
    let [platform, authority, control] = [(); 3].map(|()| hosts::free_port());
    let configure = |with_authority: bool| {
        let (planes, section) = if with_authority {
            (
                "[platform, authority, control]",
                format!(
                    "authorityPlane:\n  public:\n    {}\n",
                    hosts::public(authority, "authority-plane", "none", "    ")
                ),
            )
        } else {
            ("[platform, control]", String::new())
        };
        let text = format!(
            "{}{section}controlPlane:\n  public:\n    {}\n",
            hosts::host_config(
                hosts::free_port(),
                None,
                planes,
                &support::platform(
                    platform,
                    &format!("https://localhost:{authority}"),
                    &support::SHARED
                ),
            ),
            hosts::public(control, "control-plane", "none", "    "),
        );
        std::fs::write(dir.join("config.yml"), text).expect("written");
    };
    let manifest = dir.join("host/layout/authority/MANIFEST");

    configure(true);
    hosts::start(&dir).stop();
    assert!(manifest.is_file());
    let before = spaces(&dir);
    let removed = before[AUTHORITY].clone();
    hosts::offline(
        "offline_line",
        &dir,
        &serde_json::json!([
            "permguard",
            "host",
            "spaces",
            "remove",
            "--volume",
            dir,
            "--space",
            removed,
            "--confirm",
            AUTHORITY
        ]),
    );
    assert!(!manifest.exists());
    assert!(!dir.join("spaces").join(&removed).exists());

    configure(false);
    let running = hosts::start(&dir);
    let health = support::http::exchange(
        "GET",
        &format!("https://localhost:{control}/health"),
        &[],
        None,
        Some(&dir.join("tls/ca.pem")),
    )
    .expect("the Control Plane answers");
    assert_eq!(health.status, 200, "{}", health.body);
    running.stop();
    let mut kept = before.clone();
    kept.remove(AUTHORITY);
    assert_eq!(
        spaces(&dir),
        kept,
        "the other spaces are the ones they were"
    );

    configure(true);
    hosts::start(&dir).stop();
    let after = spaces(&dir);
    assert_ne!(after[AUTHORITY], removed, "a new space");
    assert_eq!(after.len(), before.len());
    assert!(manifest.is_file(), "its store laid out anew");
}

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";

/// The plane id of the space of the Authority Plane the Host on `dir` added last, as its log says.
fn added(dir: &Path) -> String {
    hosts::logged(dir)
        .lines()
        .filter(|line| line.contains("\"host.space_added\"") && line.contains(AUTHORITY))
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|line| line["plane_id"].as_str().map(str::to_owned))
        .next_back()
        .expect("the Authority Plane's space added")
}

/// What the Host on `dir` keeps of the Authority Plane it follows: the epoch of its `tokens` and
/// of its `trust`, and the revision of its Identity Sources; `None` until it holds the three.
fn kept(dir: &Path) -> Option<[u64; 3]> {
    let bytes = std::fs::read(dir.join("host/authority/keys.json")).ok()?;
    let kept: permguard_host::authz::held::KeptKeys = serde_json::from_slice(&bytes).ok()?;
    let sets = kept.sets?;
    Some([
        sets.tokens.epoch,
        sets.trust.epoch,
        sets.identity_sources?.revision,
    ])
}

/// The trust root loses its Authority Plane and runs another one in its place, its state where
/// `storage` puts it, while the Control Plane of another Host goes on.
fn added_again(tag: &str, storage: impl FnOnce(&Path) -> Option<String>) {
    let scratch = Scratch::new(tag);
    let [root, cluster] = ["root", "cluster"].map(|name| scratch.volume(name));
    let [platform, authority, control] = [(); 3].map(|()| hosts::free_port());
    let storage = storage(&root);
    std::fs::write(
        root.join("config.yml"),
        hosts::trust_root(platform, authority, storage.as_deref()),
    )
    .expect("written");
    let running = hosts::start(&root);
    let cli = Cli {
        first: root.clone(),
        platform,
    };
    let administer = || cli.attach(ADMINISTRATOR, BILLING, &["zone-manager@plane/control/*"]);
    administer();
    // More changes than the next Authority Plane is given: its own revisions stay below.
    for (kind, resource, permission) in [
        ("host", BILLING, "hosts.enroll@plane/control/*"),
        ("control-plane", AUTHORITY, "key-reporter@plane/authority"),
    ] {
        cli.attach(&format!("{PREFIX}/{kind}/"), resource, &[permission]);
    }

    hosts::share_authority(&root, &cluster);
    hosts::issue_credential(&root, &cluster, "billing", BILLING);
    std::fs::write(
        cluster.join("config.yml"),
        format!(
            "{}controlPlane:\n{}",
            hosts::host_config(
                hosts::free_port(),
                Some(hosts::free_port()),
                "[control]",
                &hosts::platform_reader(platform)
            ),
            hosts::control_plane("billing", control),
        ),
    )
    .expect("written");
    let _cluster = hosts::start(&cluster);
    let answers = || cli.toward(BILLING, control, &["zones", "list"]).status == 0;
    let logs = [root.as_path(), cluster.as_path()];
    hosts::wait_until(&logs, "a token of the first Authority Plane taken", answers);
    hosts::wait_until(&logs, "its Identity Sources kept", || {
        kept(&cluster).is_some()
    });
    running.stop();
    let before = kept(&cluster).expect("kept");

    let removed = added(&root);
    let mut line = serde_json::json!([
        "permguard",
        "host",
        "spaces",
        "remove",
        "--space",
        removed,
        "--confirm",
        AUTHORITY
    ]);
    let named = match &storage {
        Some(_) => ["--server-config".into(), root.join("config.yml")],
        None => ["--volume".into(), root.clone()],
    };
    line.as_array_mut()
        .expect("a line")
        .extend(named.map(|argument| serde_json::json!(argument)));
    hosts::offline("offline_line", &root, &line);

    let _running = hosts::start(&root);
    assert_ne!(added(&root), removed, "a new space");
    administer();
    hosts::wait_until(
        &logs,
        "a token of the second Authority Plane taken by a Host that knew the first",
        answers,
    );
    hosts::wait_until(
        &logs,
        &format!("the Identity Sources of the second kept in place of the first's, {before:?}"),
        || {
            kept(&cluster)
                .is_some_and(|kept| kept.iter().zip(before).all(|(now, then)| *now > then))
        },
    );
}

#[test]
fn a_host_that_knew_the_authority_plane_removed_takes_the_one_added_since() {
    added_again("authority-added-again", |_| None);
}

#[test]
fn a_host_that_knew_the_authority_plane_removed_takes_the_one_added_since_on_postgresql_and_s3() {
    let test = "a_host_that_knew_the_authority_plane_removed_takes_the_one_added_since_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        permguard_host_postgres::testing::server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let schema = permguard_host_postgres::testing::scratch_for(
        &server,
        2,
        &permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect::<Vec<_>>(),
    );
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    let bucket = permguard_s3::Config {
        prefix: format!("added-again-{}-{}/", std::process::id(), schema.schema),
        ..bucket
    };
    added_again("authority-added-again-shared", |dir| {
        Some(hosts::shared_storage(dir, &database, &bucket))
    });
}
