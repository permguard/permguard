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

#![allow(clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::path::Path;

use permguard_core::assurance::AssuranceProfile;
use permguard_host::spaces::{SpaceStore as _, VolumeSpaces};
use permguard_host_core::storage::volume::Volume;
use support::hosts::{self, AUTHORITY, Scratch};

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
