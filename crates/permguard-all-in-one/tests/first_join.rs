// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Data Plane's Host started fresh joins its Control Plane as soon as it can prove it
//! (`req1-iam-community.md` Memberships, steps 2 and 3; Key registration; SEC-002).
//!
//! Two Hosts, each a process on a volume of its own: the first runs the Platform and Authority
//! Planes and the Control Plane `billing`, the second the Data Plane `billing-dp-01`, which follows
//! it by `dataPlane.control`, with `audit.ship_interval` left at its default minute. Every
//! permission is given before the second Host starts. That Host reads its platform record from the
//! first, then, at once, the Identity Sources the Authority Plane publishes, the only ones it
//! proves the Control Plane's credential under; a registering pass that ran before them runs again
//! as soon as they are held, not a minute later. The Data Plane is registered at the Control Plane
//! within seconds, and the join at start, which waits for that registration, is answered by the
//! Control Plane: no grant admits it yet, nothing is refused.

#![allow(clippy::expect_used)]

mod support;

use std::time::{Duration, Instant};

use permguard_host::membership::registration::host::RegisteredStore as _;
use permguard_host::membership::registration::store::VolumeRegistered;
use support::hosts::{self, Cli, PREFIX, Scratch};

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";
const BILLING_DP: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01";

/// Well inside both the minute a registering pass waits between two passes and the minute a join
/// at start waits for its registration.
const PROMPTLY: Duration = Duration::from_secs(30);

#[cfg(unix)]
#[test]
fn sec_002_a_fresh_data_plane_registers_and_joins_as_soon_as_it_can_prove_its_control_plane() {
    let scratch = Scratch::new("first-join");
    let (first, member) = (scratch.volume("billing"), scratch.volume("data-plane"));
    let (platform, authority, peer) = (hosts::free_port(), hosts::free_port(), hosts::free_port());
    let control = hosts::free_port();
    let authority_url = format!("https://localhost:{authority}");
    // The Peer API serves the Control Plane's credential: none before it runs.
    let first_config = |planes: &str, control_plane: String| {
        let serving = (!control_plane.is_empty()).then_some(peer);
        format!(
            "{}authorityPlane:\n  public:\n    {}\n{control_plane}",
            hosts::host_config(
                hosts::free_port(),
                serving,
                planes,
                &support::platform(platform, &authority_url, &support::SHARED)
            ),
            hosts::public(authority, "authority-plane", "none", "    "),
        )
    };
    std::fs::write(
        first.join("config.yml"),
        first_config("[platform, authority]", String::new()),
    )
    .expect("written");
    hosts::start(&first).stop();
    hosts::issue_credential(&first, &first, "billing", BILLING);
    std::fs::write(
        first.join("config.yml"),
        first_config(
            "[platform, authority, control]",
            format!(
                "controlPlane:\n{}",
                hosts::control_plane("billing", control)
            ),
        ),
    )
    .expect("written");
    let _billing = hosts::start(&first);
    let cli = Cli {
        first: first.clone(),
        platform,
    };
    // The permissions of the specification's table: every Host enrolls at the Control Plane, the
    // Data Plane joins it on both Plane trees.
    cli.attach(
        &format!("{PREFIX}/host/"),
        BILLING,
        &["hosts.enroll@plane/control/*"],
    );
    cli.attach(
        BILLING_DP,
        BILLING,
        &[
            "data-plane-member@plane/control/tenant/platform/profile/native/*",
            "data-plane-member@plane/data/tenant/platform/profile/native/*",
        ],
    );

    hosts::share_authority(&first, &member);
    hosts::issue_credential(&first, &member, "billing-dp-01", BILLING_DP);
    let shipping = "audit:\n  ship_interval: 5s\n";
    let member_config = hosts::host_config(
        hosts::free_port(),
        None,
        "[data]",
        &hosts::platform_reader(platform),
    );
    assert!(member_config.contains(shipping), "{member_config}");
    std::fs::write(
        member.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            member_config.replace(shipping, ""),
            hosts::data_plane("billing-dp-01", hosts::free_port(), peer, BILLING),
        ),
    )
    .expect("written");
    let started = Instant::now();
    let _member = hosts::start(&member);

    let answered = || {
        hosts::logged(&member).lines().any(|line| {
            line.contains("\"host.join_state\"")
                && line.contains("\"holds\":false")
                && line.contains("no grant there admits it")
        })
    };
    while !answered() {
        assert!(
            started.elapsed() < PROMPTLY,
            "the join at start answered by the Control Plane within {PROMPTLY:?}, never seen:\n{}",
            hosts::logged(&member)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    // Registered before the join: no join made unregistered, or refused.
    let log = hosts::logged(&member);
    let kept = VolumeRegistered::new(&member)
        .load()
        .expect("the Host's registrations");
    let at = kept
        .coordinators
        .get(BILLING)
        .expect("registered at billing");
    assert_eq!(at.spaces.len(), 1, "{at:?}");
    assert!(
        at.spaces.values().all(|space| space.acknowledged.is_some()),
        "{at:?}"
    );
    for unexpected in ["\"host.join_unregistered\"", "\"host.join_refused\""] {
        assert!(!log.contains(unexpected), "{unexpected} logged:\n{log}");
    }
}
