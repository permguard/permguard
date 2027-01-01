// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Moving a Data Plane to another cluster, end to end (`req1-iam-community.md` Moving a Data Plane
//! to another cluster, steps 1 to 6; Identities and permissions, One cluster; SEC-040; D-766).
//!
//! Three Hosts, each a process on a volume of its own: the first runs the Platform and Authority
//! Planes and the Control Plane `billing`, the second the Control Plane `payments`, the third the
//! Data Plane `billing-dp-01`, which joins `billing` at start and mirrors its zone. The move: every
//! replica stopped (step 1); the Data Plane's `billing` destination deleted, its tokens toward it
//! revoked and the move recorded (2); its memberships at `billing` revoked (3); `payments` given
//! only through the barrier, refused without one (4); the space restarted on `payments`, dropping
//! the old cluster before it joins (5), and joining `payments` at start inside a grant there (6).

#![allow(clippy::expect_used)]

mod support;

use std::path::Path;
use std::sync::Arc;

use support::hosts::{self, ADMINISTRATOR, Cli, PREFIX, Scratch};

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";
const PAYMENTS: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/payments";
const DATA_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01";
const AUDIT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/default";
const MEMBER: &str = "data-plane-member@plane/control/tenant/platform/profile/native/*";
const MANAGER: [&str; 2] = [
    "membership-manager@plane/control/tenant/platform/*",
    "membership.read@plane/control/tenant/platform/*",
];
/// The test the offline command lines run in.
const OFFLINE: &str = "an_offline_command_line_in_a_process_of_its_own";

#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    hosts::offline_entry();
}

/// The Data Plane's space on the volume `dir`, its root.
fn data_plane_root(dir: &Path) -> std::path::PathBuf {
    let space = permguard_host::spaces::space_at(dir, permguard_core::identifier::Kind::DataPlane)
        .expect("the space registry reads")
        .expect("the Data Plane's space");
    dir.join(space.directory())
}

/// The names below `dir`, sorted: nothing when it is not there.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|read| {
            read.flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Whether the Control Plane at `port` lists the Data Plane's replica on the Host `host_id` a
/// participant of the tenant `platform`: a replica in a membership whose mirror round reached it.
fn participates(cli: &Cli, control: &str, port: u16, host_id: &str) -> bool {
    let status = cli.toward(control, port, &["tenants", "fence", "status", "platform"]);
    assert_eq!(status.status, 0, "{}", status.said);
    status.report["fence"]["participants"]
        .as_array()
        .is_some_and(|participants| {
            participants
                .iter()
                .any(|participant| participant["host_id"] == host_id)
        })
}

/// The Data Plane's memberships at `billing`, as its administrator lists them with a token for
/// the space (`membership.read` on their selector).
fn at_billing(cli: &Cli, operations: u16) -> Vec<serde_json::Value> {
    let listed = cli.host(operations, &["host", "members", "list", "--space", BILLING]);
    assert_eq!(listed.status, 0, "{}", listed.said);
    listed.report["members"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|member| member["member"]["identifier"] == DATA_PLANE)
        .collect()
}

#[cfg(unix)]
#[test]
fn sec_040_a_data_plane_moves_to_another_cluster_only_through_its_barrier() {
    let scratch = Scratch::new("move-data-plane");
    let (first, second, member) = (
        scratch.volume("billing"),
        scratch.volume("payments"),
        scratch.volume("data-plane"),
    );
    let (platform, authority) = (hosts::free_port(), hosts::free_port());
    let (billing, payments) = (hosts::free_port(), hosts::free_port());
    let (billing_peer, payments_peer) = (hosts::free_port(), hosts::free_port());
    let operations = [hosts::free_port(), hosts::free_port(), hosts::free_port()];
    let authority_url = format!("https://localhost:{authority}");
    let billing_config = |planes: &str, control: bool| {
        format!(
            "{}authorityPlane:\n  public:\n    {}\n{}",
            hosts::host_config(
                operations[0],
                control.then_some(billing_peer),
                planes,
                &support::platform(platform, &authority_url, &support::SHARED)
            ),
            hosts::public(authority, "authority-plane", "none", "    "),
            if control {
                format!(
                    "controlPlane:\n{}",
                    hosts::control_plane("billing", billing)
                )
            } else {
                String::new()
            }
        )
    };
    std::fs::write(
        first.join("config.yml"),
        billing_config("[platform, authority]", false),
    )
    .expect("written");
    hosts::start(&first).stop();
    hosts::bootstrap(OFFLINE, &first, &first.join("tls/administrator.pem"));
    hosts::issue_credential(&first, &first, "billing", BILLING);
    std::fs::write(
        first.join("config.yml"),
        billing_config("[platform, authority, control]", true),
    )
    .expect("written");
    let _billing = hosts::start(&first);
    // The cluster `payments`, on a Host of its own under the same authority.
    hosts::share_authority(&first, &second);
    hosts::issue_credential(&first, &second, "payments", PAYMENTS);
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}controlPlane:\n{}",
            hosts::host_config(
                operations[1],
                Some(payments_peer),
                "[control]",
                &hosts::platform_reader(platform)
            ),
            hosts::control_plane("payments", payments),
        ),
    )
    .expect("written");
    let _payments = hosts::start(&second);
    let cli = Cli {
        first: first.clone(),
        platform,
    };

    // The permissions of the specification's table: every Host enrolls at both Control Planes, the
    // Data Plane joins `billing` and ships its trail at the Audit Plane, and the administrator
    // manages both clusters' zones, grants and memberships.
    for control in [BILLING, PAYMENTS] {
        cli.attach(
            &format!("{PREFIX}/host/"),
            control,
            &["hosts.enroll@plane/control/*"],
        );
        cli.attach(
            ADMINISTRATOR,
            control,
            &["zone-manager@plane/control/*", MANAGER[0], MANAGER[1]],
        );
    }
    cli.attach(DATA_PLANE, BILLING, &[MEMBER]);
    cli.attach(DATA_PLANE, AUDIT, &["audit-member@plane/audit/*"]);

    let logs_of_controls = [first.as_path(), second.as_path()];
    // A zone in each cluster, and a grant there admitting the Data Plane, its task mirroring the
    // zone.
    for (control, port, operations, name) in [
        (BILLING, billing, operations[0], "invoices"),
        (PAYMENTS, payments, operations[1], "payouts"),
    ] {
        // A Control Plane judges a token once its Host holds the Authority Plane's key sets,
        // read at its refresh: until then it answers `unavailable`.
        let mut created = cli.toward(control, port, &["zones", "create", name]);
        hosts::wait_until(&logs_of_controls, "the zone created", || {
            if created.status == 0 || !created.said.contains("503") {
                return true;
            }
            created = cli.toward(control, port, &["zones", "create", name]);
            false
        });
        assert_eq!(created.status, 0, "{}", created.said);
        let zone = created.report["zone"]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("the zone's id")
            .to_owned();
        let tasks = scratch.0.join(format!("{name}.json"));
        hosts::mirror_tasks(
            &tasks,
            &format!("plane/control/tenant/platform/profile/native/zone/{zone}/*"),
        );
        let granted = cli.host(
            operations,
            &[
                "host",
                "members",
                "grants",
                "--space",
                control,
                "create",
                "--prefix",
                DATA_PLANE,
                "--selector",
                "plane/control/tenant/platform/profile/native/*",
                "--tasks",
                tasks.to_str().expect("UTF-8"),
                "--approval",
                "automatic",
                "--auto-approve-limit",
                "4",
                "--expires",
                "2099-01-01T00:00:00Z",
            ],
        );
        assert_eq!(granted.status, 0, "{}", granted.said);
    }

    // The Data Plane, on a Host of its own, follows `billing`.
    hosts::share_authority(&first, &member);
    hosts::issue_credential(&first, &member, "billing-dp-01", DATA_PLANE);
    let follow = |peer: u16, control: &str| {
        std::fs::write(
            member.join("config.yml"),
            format!(
                "{}dataPlane:\n{}",
                hosts::host_config(
                    operations[2],
                    None,
                    "[data]",
                    &hosts::platform_reader(platform)
                ),
                hosts::data_plane("billing-dp-01", hosts::free_port(), peer, control),
            ),
        )
        .expect("written");
    };
    follow(billing_peer, BILLING);
    let running = hosts::start(&member);
    let (_, host_id) = hosts::host_of(&member);
    let logs = [first.as_path(), second.as_path(), member.as_path()];
    hosts::wait_until(&logs, "the Data Plane mirroring `billing`", || {
        participates(&cli, BILLING, billing, &host_id)
    });
    let joined = at_billing(&cli, operations[0]);
    assert!(
        !joined.is_empty() && joined.iter().all(|held| held["status"] == "active"),
        "{joined:?}"
    );
    // The coordinator lists the replica as it answers its first round, and the replica keeps the
    // fences that answer carries: it may be listed a moment before it holds them.
    let mut old_fences = Vec::new();
    hosts::wait_until(
        &logs,
        "the mirrors' fences of `billing`, held by the space",
        || {
            old_fences = names(&data_plane_root(&member).join("data/fences"));
            !old_fences.is_empty()
        },
    );

    // Step 1: every replica stopped.
    running.stop();
    // Step 2: the Data Plane's `billing` destination detached; its identity keeps its Audit Plane's,
    // so nothing widens, and the move is recorded.
    cli.detach(DATA_PLANE, BILLING);
    // Step 3: its memberships at `billing` revoked.
    for held in &joined {
        let id = held["membership_id"].as_str().expect("an id");
        let plan = scratch.0.join(format!("revoke-{id}.json"));
        let planned = cli.host(
            operations[0],
            &[
                "host",
                "members",
                "revoke",
                "plan",
                id,
                "--space",
                BILLING,
                "--reason",
                "moved to payments",
                "--out",
                plan.to_str().expect("UTF-8"),
            ],
        );
        assert_eq!(planned.status, 0, "{}", planned.said);
        let ran = cli.host(
            operations[0],
            &[
                "host",
                "members",
                "revoke",
                "run",
                id,
                "--space",
                BILLING,
                "--confirm-file",
                plan.to_str().expect("UTF-8"),
            ],
        );
        assert_eq!(ran.status, 0, "{}", ran.said);
    }
    assert!(
        at_billing(&cli, operations[0])
            .iter()
            .all(|held| held["status"] == "revoked")
    );
    // Step 4: no session of the identifier is left at `billing`, as the operator confirms it;
    // `payments` refused without a barrier, given through `stopped`.
    let sessions = cli.host(
        operations[0],
        &["host", "members", "sessions", "--space", BILLING],
    );
    assert_eq!(sessions.status, 0, "{}", sessions.said);
    assert!(
        sessions.report["sessions"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{}",
        sessions.report
    );
    let data_plane = support::identities::identity(&|args| cli.ok(args), DATA_PLANE);
    let to_payments = [
        "authority",
        "identities",
        "permissions",
        "attach",
        &data_plane,
        "--resource",
        PAYMENTS,
        "--permission",
        MEMBER,
    ];
    let refused = cli.run(&to_payments);
    assert_eq!(refused.code, "barrier_unmet", "{}", refused.said);
    let mut stopped = to_payments.to_vec();
    stopped.extend(["--barrier", "stopped"]);
    cli.ok(&stopped);

    // Step 5: the space restarted on `payments` drops the old cluster before it joins; step 6:
    // it joins `payments` at start inside the grant there, and mirrors its zone.
    follow(payments_peer, PAYMENTS);
    let running = hosts::start(&member);
    hosts::wait_until(&logs, "the Data Plane mirroring `payments`", || {
        participates(&cli, PAYMENTS, payments, &host_id)
    });
    running.stop();
    let fences = names(&data_plane_root(&member).join("data/fences"));
    assert!(
        old_fences.iter().all(|old| !fences.contains(old)),
        "the old cluster's fences dropped: {old_fences:?} {fences:?}"
    );
    // The memberships at `billing` ended at the member, `orphaned`; the one at `payments` active.
    let space =
        permguard_host::spaces::space_at(&member, permguard_core::identifier::Kind::DataPlane)
            .expect("the space registry reads")
            .expect("the Data Plane's space");
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &member,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the stopped volume opens");
    let side = permguard_host::membership::Store::open_in(
        Arc::new(
            permguard_host::membership::files::FileMembers::open(&volume, space.plane_id())
                .expect("the Data Plane's side opens"),
        ),
        std::sync::Arc::new(permguard_host::membership::contracts::testing::known()),
        None,
    )
    .expect("its journal replays");
    let held: Vec<(String, String)> = side
        .memberships()
        .into_iter()
        .map(|(_, held)| {
            (
                held.request.coordinator.identifier.to_string(),
                held.status.as_str().to_owned(),
            )
        })
        .collect();
    assert!(
        held.iter()
            .filter(|(coordinator, _)| coordinator == BILLING)
            .all(|(_, status)| status == "orphaned"),
        "{held:?}"
    );
    assert!(
        held.iter()
            .any(|(coordinator, status)| coordinator == PAYMENTS && status == "active"),
        "{held:?}"
    );
}
