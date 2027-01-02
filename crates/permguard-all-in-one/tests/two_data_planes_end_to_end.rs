// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Two Data Planes of one Host, each of its own cluster, end to end (`req1-iam-community.md`
//! Host: "one Host may run Data Planes of different clusters, each in its own membership with
//! its own Control Plane"; Host Space Capabilities; Kinds, One of each per Host; SEC-018; D-689;
//! Platform Plane, Spaces: "a Host with Data Planes only, or with spaces of several clusters,
//! reads the same record"; SEC-047; Verification: two clusters on the one Authority, Audit and
//! Inventory Plane the Platform Plane names).
//!
//! Three Hosts, each a process on a volume of its own: the first runs the Platform, Authority,
//! Audit and Inventory Planes and the Control Plane `billing`, the second the Control Plane
//! `payments`, and the third
//! the Data Planes `billing-dp-01` and `payments-dp-01`, each following its own Control Plane by
//! `dataPlane.control`. Each cluster holds a ledger with policies pushed through a workspace
//! remote, and grants its Data Plane `policy.mirror` and `zone.secrets`. Each Data Plane joins its
//! own Control Plane at start, mirrors its ledger, holds its zone keys, and decides from its own
//! mirror alone, recording each decision in its own space's decision log. Every Host, the one with
//! Data Planes only and of both clusters among them, is ready and ships and reports to the one
//! Audit and Inventory Plane the Platform Plane names, each of its spaces in its report.
//! Last, the membership one of them ships under is revoked at its Control Plane: the space joins
//! again by itself, and what it had recorded and not shipped reaches the Control Plane. The new one
//! is then ended on the member, with a token for its Host.

#![allow(clippy::expect_used)]

mod clusters;
mod support;

use std::path::Path;

use clusters::{
    BILLING, BILLING_DP, PAYMENTS, decided, developer_toward, files, granted, keeping_decisions,
    with_policies,
};
use support::hosts::{self, ADMINISTRATOR, Cli, PREFIX, Scratch};

const PAYMENTS_DP: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/payments-dp-01";
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
const AUDIT_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/audit-plane/default";
const INVENTORY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/inventory-plane/default";

/// A public listener of a shared Plane on `port`, over HTTP and gRPC, serving `cert` under the
/// DNS name `host`.
fn listener(port: u16, cert: &str, host: &str) -> String {
    let tls = format!("tls: {{ cert: tls/{cert}.pem, key: tls/{cert}.key }}");
    format!(
        "    http: {{ enabled: true, addr: 127.0.0.1:{port}, public_url: \"https://{host}:{port}\", \
         {tls} }}\n    grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n"
    )
}

/// Whether the Host on `dir` answers its readiness probe ready: its `host.addr`, read from its
/// configuration.
fn ready(dir: &Path) -> bool {
    use std::io::{Read as _, Write as _};
    let config = std::fs::read_to_string(dir.join("config.yml")).expect("the configuration");
    let address = config
        .split("host:\n  addr: ")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .expect("host.addr")
        .to_owned();
    let Ok(mut stream) = std::net::TcpStream::connect(&address) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    if stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer.starts_with("HTTP/1.1 200")
}

/// What the Audit and the Inventory Plane, through the CLI, say of the Host `host_id`: its state at
/// each, and the identifiers of the spaces its last report names.
fn seen(cli: &Cli, host_id: &str) -> (String, String, Vec<String>) {
    let audit = cli.run(&["audit", "hosts", host_id]);
    let inventory = cli.run(&["inventory", "host", host_id]);
    let spaces = inventory.report["report"]["spaces"]
        .as_array()
        .map(|spaces| {
            spaces
                .iter()
                .filter_map(|space| space["identifier"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    (
        audit.report["state"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        inventory.report["state"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        spaces,
    )
}

/// One cluster: its Control Plane, the port it listens on, its Data Plane and the port that one
/// listens on.
struct Cluster {
    control: &'static str,
    /// The volume of the Control Plane's Host, and its Operations API.
    volume: std::path::PathBuf,
    operations: u16,
    port: u16,
    data_plane: &'static str,
    data_port: u16,
    zone: String,
    ledger: String,
}

#[cfg(unix)]
#[test]
fn sec_018_sec_047_two_clusters_and_a_host_of_both_share_the_partitions_planes_end_to_end() {
    let scratch = Scratch::new("two-data-planes-clusters");
    let (first, second, member) = (
        scratch.volume("billing"),
        scratch.volume("payments"),
        scratch.volume("data-planes"),
    );
    let (platform, authority) = (hosts::free_port(), hosts::free_port());
    let (audit, inventory) = (hosts::free_port(), hosts::free_port());
    let (billing_peer, payments_peer) = (hosts::free_port(), hosts::free_port());
    let mut clusters = [
        Cluster {
            control: BILLING,
            volume: first.clone(),
            operations: hosts::free_port(),
            port: hosts::free_port(),
            data_plane: BILLING_DP,
            data_port: hosts::free_port(),
            zone: String::new(),
            ledger: String::new(),
        },
        Cluster {
            control: PAYMENTS,
            volume: second.clone(),
            operations: hosts::free_port(),
            port: hosts::free_port(),
            data_plane: PAYMENTS_DP,
            data_port: hosts::free_port(),
            zone: String::new(),
            ledger: String::new(),
        },
    ];
    let authority_url = format!("https://localhost:{authority}");
    // The Audit and Inventory Plane beside the Authority Plane, their Peer API the first Host's.
    let shared = support::Shared {
        audit: (support::SHARED.audit.0, audit),
        inventory: ("inventory-plane.localhost", inventory),
        peer: billing_peer,
    };
    let billing_config = |control: bool| {
        format!(
            "{}authorityPlane:\n  public:\n    {}\n{}auditPlane:\n  name: default\n  public:\n{}inventoryPlane:\n  name: default\n  public:\n{}",
            hosts::host_config(
                clusters[0].operations,
                Some(billing_peer),
                if control {
                    "[platform, authority, audit, inventory, control]"
                } else {
                    "[platform, authority, audit, inventory]"
                },
                &support::platform(platform, &authority_url, &shared)
            ),
            hosts::public(authority, "authority-plane", "none", "    "),
            if control {
                format!(
                    "controlPlane:\n{}",
                    keeping_decisions("billing", clusters[0].port)
                )
            } else {
                String::new()
            },
            listener(audit, "audit-plane", "audit-plane.localhost"),
            listener(inventory, "inventory-plane", "inventory-plane.localhost"),
        )
    };
    std::fs::write(first.join("config.yml"), billing_config(false)).expect("written");
    hosts::start(&first).stop();
    hosts::issue_credential(&first, &first, "billing", BILLING);
    std::fs::write(first.join("config.yml"), billing_config(true)).expect("written");
    let _billing = hosts::start(&first);
    hosts::share_authority(&first, &second);
    hosts::issue_credential(&first, &second, "payments", PAYMENTS);
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}controlPlane:\n{}",
            hosts::host_config(
                clusters[1].operations,
                Some(payments_peer),
                "[control]",
                &hosts::platform_reader(platform)
            ),
            keeping_decisions("payments", clusters[1].port),
        ),
    )
    .expect("written");
    let _payments = hosts::start(&second);
    let cli = Cli {
        first: first.clone(),
        platform,
    };
    let logs = [first.as_path(), second.as_path(), member.as_path()];

    // The permissions of the specification's table toward the shared Planes: every Host enrolls and
    // reports, every space ships its trails, and each Plane reports its keys; the administrator
    // reads both.
    let host_prefix = format!("{PREFIX}/host/");
    for (identifier, resource, scope) in [
        (
            host_prefix.as_str(),
            AUDIT_PLANE,
            "host-member@plane/audit/*",
        ),
        (
            host_prefix.as_str(),
            INVENTORY_PLANE,
            "host-member@plane/inventory/*",
        ),
        (
            &*format!("{PREFIX}/control-plane/"),
            AUDIT_PLANE,
            "audit-member@plane/audit/*",
        ),
        (
            &*format!("{PREFIX}/data-plane/"),
            AUDIT_PLANE,
            "audit-member@plane/audit/*",
        ),
        (AUTHORITY_PLANE, AUDIT_PLANE, "audit-member@plane/audit/*"),
        (INVENTORY_PLANE, AUDIT_PLANE, "audit-member@plane/audit/*"),
        (AUDIT_PLANE, AUTHORITY_PLANE, "key-reporter@plane/authority"),
        (
            INVENTORY_PLANE,
            AUTHORITY_PLANE,
            "key-reporter@plane/authority",
        ),
        (ADMINISTRATOR, AUDIT_PLANE, "auditor@plane/audit/*"),
        (
            ADMINISTRATOR,
            INVENTORY_PLANE,
            "inventory-reader@plane/inventory/*",
        ),
    ] {
        cli.attach(identifier, resource, &[scope]);
    }

    for cluster in &mut clusters {
        // The permissions of the specification's table, each Data Plane toward its own Control Plane
        // on both Plane trees.
        cli.attach(
            &format!("{PREFIX}/host/"),
            cluster.control,
            &["hosts.enroll@plane/control/*"],
        );
        cli.attach(
            cluster.data_plane,
            cluster.control,
            &[
                "data-plane-member@plane/control/tenant/platform/profile/native/*",
                "data-plane-member@plane/data/tenant/platform/profile/native/*",
            ],
        );
        cli.attach(
            ADMINISTRATOR,
            cluster.control,
            &[
                "zone-manager@plane/control/*",
                "ledger-manager@plane/control/tenant/platform/profile/native/*",
                "ledger-pusher@plane/control/tenant/platform/profile/native/*",
                "membership-manager@plane/control/tenant/platform/*",
                "membership.read@plane/control/tenant/platform/*",
                "membership-manager@plane/data/tenant/platform/*",
                "membership.read@plane/data/tenant/platform/*",
                "evidence-reader@plane/control/tenant/platform/profile/native/*",
            ],
        );
        cli.attach(
            ADMINISTRATOR,
            cluster.data_plane,
            &["streams.read@plane/data/tenant/platform/*"],
        );
        (cluster.zone, cluster.ledger) = with_policies(
            &cli,
            &scratch,
            &logs,
            cluster.control,
            cluster.port,
            &cluster.volume,
        );
        granted(
            &cli,
            &scratch,
            cluster.operations,
            cluster.control,
            cluster.data_plane,
            &cluster.zone,
            &cluster.ledger,
        );
    }

    // The Data Planes' Host, under the same authority: each space follows its own Control Plane.
    let member_operations = hosts::free_port();
    hosts::share_authority(&first, &member);
    hosts::issue_credential(&first, &member, "billing-dp-01", BILLING_DP);
    hosts::issue_credential(&first, &member, "payments-dp-01", PAYMENTS_DP);
    std::fs::write(
        member.join("config.yml"),
        format!(
            "{}dataPlane:\n{}{}",
            hosts::host_config(
                member_operations,
                None,
                "[data]",
                &hosts::platform_reader(platform)
            ),
            hosts::data_plane(
                "billing-dp-01",
                clusters[0].data_port,
                billing_peer,
                BILLING
            ),
            hosts::data_plane(
                "payments-dp-01",
                clusters[1].data_port,
                payments_peer,
                PAYMENTS
            ),
        ),
    )
    .expect("written");
    let running = hosts::start(&member);

    let mut recorded = Vec::new();
    // Each Data Plane decides the example's request from its own mirror, once its zone keys are
    // held, and only from its own: the other cluster's ledger is not one it holds.
    for (at, cluster) in clusters.iter().enumerate() {
        let other = &clusters[1 - at];
        let token = developer_toward(&first, authority, cluster.data_plane);
        let mut answered = decided(
            &first,
            cluster.data_port,
            &token,
            &cluster.zone,
            &cluster.ledger,
        );
        hosts::wait_until(&logs, "a decision from the Data Plane's own mirror", || {
            if answered.is_ok() {
                return true;
            }
            answered = decided(
                &first,
                cluster.data_port,
                &token,
                &cluster.zone,
                &cluster.ledger,
            );
            false
        });
        let answer = answered.expect("decided");
        assert_eq!(answer["decision"], true, "{}: {answer}", cluster.data_plane);
        recorded.push(answer["context"]["id"].as_str().expect("its id").to_owned());
        let refused = decided(
            &first,
            cluster.data_port,
            &token,
            &other.zone,
            &other.ledger,
        )
        .expect_err("the other cluster's ledger");
        assert!(
            refused.starts_with("ledger_not_served"),
            "{}: {refused}",
            cluster.data_plane
        );
    }

    // Each decision reaches the Control Plane of its own cluster, which verifies its batch under the
    // keys that space registered there and acknowledges it (SEC-018): both spaces seal under a ring
    // `data.attest`, each its own.
    for (cluster, id) in clusters.iter().zip(&recorded) {
        let resource = format!(
            "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
            cluster.zone, cluster.ledger
        );
        hosts::wait_until(
            &logs,
            "the decision acknowledged by its Control Plane",
            || {
                let answered = cli.host(
                    member_operations,
                    &[
                        "host",
                        "--space",
                        cluster.data_plane,
                        "streams",
                        "subscriptions",
                        "data",
                        "decisions",
                        "--resource",
                        &resource,
                    ],
                );
                assert_eq!(answered.status, 0, "{}", answered.said);
                answered.report["subscriptions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|subscription| subscription["acked"].as_array().into_iter().flatten())
                    .any(|run| run["acked"].as_u64().is_some_and(|acked| acked > 0))
            },
        );
        let read = cli.toward(
            cluster.control,
            cluster.port,
            &[
                "decisions",
                "get",
                id,
                "--zone",
                "main",
                "--ledger",
                "policies",
            ],
        );
        assert_eq!(read.status, 0, "{}: {}", cluster.control, read.said);
    }

    // Every Host is ready, and the Audit and the Inventory Plane the Platform Plane names know
    // each: the Host of both clusters' Data Planes and nothing else, live, its report naming both.
    for dir in [&first, &second, &member] {
        hosts::wait_until(&logs, "the Host ready", || ready(dir));
    }
    let (_, member_id) = hosts::host_of(&member);
    let mut expected = vec![BILLING_DP.to_owned(), PAYMENTS_DP.to_owned()];
    expected.sort();
    hosts::wait_until(
        &logs,
        "the Data Planes' Host live at both shared Planes",
        || {
            let (audit_state, inventory_state, mut spaces) = seen(&cli, &member_id);
            spaces.sort();
            audit_state == "live" && inventory_state == "live" && spaces == expected
        },
    );
    for (dir, control) in [(&first, BILLING), (&second, PAYMENTS)] {
        let (_, host_id) = hosts::host_of(dir);
        hosts::wait_until(
            &logs,
            "a Control Plane's Host live at both shared Planes",
            || {
                let (audit_state, inventory_state, spaces) = seen(&cli, &host_id);
                audit_state == "live"
                    && inventory_state == "live"
                    && spaces.iter().any(|space| space == control)
            },
        );
    }

    // The way out of a stream that ships nothing more: its membership is revoked at its Control
    // Plane, and the space joins again by itself. What was recorded and never shipped is carried
    // into the new membership's run and reaches the Control Plane. The membership that ships gives
    // the zone keys too, so no decision is answered from when this Host learns of the revocation
    // until the space has joined again, and decisions go on by themselves then.
    let cluster = &clusters[1];
    let token = developer_toward(&first, authority, cluster.data_plane);
    let decide = || {
        decided(
            &first,
            cluster.data_port,
            &token,
            &cluster.zone,
            &cluster.ledger,
        )
        .map(|answer| answer["context"]["id"].as_str().expect("its id").to_owned())
    };
    let shipped_under = || {
        let answered = cli.host(
            member_operations,
            &[
                "host",
                "--space",
                cluster.data_plane,
                "streams",
                "subscriptions",
                "data",
                "decisions",
                "--resource",
                &format!(
                    "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                    cluster.zone, cluster.ledger
                ),
            ],
        );
        assert_eq!(answered.status, 0, "{}", answered.said);
        answered.report["subscriptions"][0]["membership"]
            .as_str()
            .map(str::to_owned)
    };
    let members = |args: &[&str]| {
        let mut line = vec!["host", "members", "--space", cluster.control];
        line.extend_from_slice(args);
        let answered = cli.host(cluster.operations, &line);
        assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
        answered.report
    };
    let arrived = |id: &str| {
        cli.toward(
            cluster.control,
            cluster.port,
            &[
                "decisions",
                "get",
                id,
                "--zone",
                "main",
                "--ledger",
                "policies",
            ],
        )
        .status
            == 0
    };
    let left = shipped_under().expect("the membership it ships under");
    let plan = scratch.0.join("revoke.json");
    let plan = plan.to_str().expect("UTF-8");
    members(&[
        "revoke",
        "plan",
        &left,
        "--reason",
        "ships nothing more",
        "--out",
        plan,
    ]);
    // Deciding all along: the last decisions before the first refusal are recorded under a
    // membership that ships nothing more.
    let (answered, refused_at, why) = std::thread::scope(|scope| {
        let deciding = scope.spawn(|| {
            let started = std::time::Instant::now();
            let mut answered = Vec::new();
            loop {
                match decide() {
                    Ok(id) => answered.push(id),
                    Err(why) => return (answered, std::time::Instant::now(), why),
                }
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(120),
                    "the revocation is never learned"
                );
            }
        });
        members(&["revoke", "run", &left, "--confirm-file", plan]);
        deciding.join().expect("decided")
    });
    assert!(why.contains("pseudonym key is not held"), "{why}");
    let last = answered.last().expect("decided before the revocation");
    assert!(!arrived(last), "recorded, and never shipped");
    let mut resumed = None;
    hosts::wait_until(&logs, "a decision once the space joined again", || {
        resumed = decide().ok();
        resumed.is_some()
    });
    eprintln!(
        "decisions refused for {:.1} s: {why}",
        refused_at.elapsed().as_secs_f64()
    );
    for id in answered.iter().rev().take(5).chain(&resumed) {
        hosts::wait_until(&logs, "each decision at its Control Plane", || arrived(id));
    }
    let joined = shipped_under().expect("the membership joined again");
    assert_ne!(joined, left, "a membership of its own");

    // The same membership, held on two Hosts, is ended on each by what that Host asks: on the
    // member under `membership.admin` on the Host, with its token, never under `members.revoke` of
    // one of its spaces; at the coordinator under that on its space, never with the Host's token.
    cli.attach(
        ADMINISTRATOR,
        cluster.data_plane,
        &["membership-manager@plane/data/tenant/platform/*"],
    );
    let (member_host, _) = hosts::host_of(&member);
    let (control_host, _) = hosts::host_of(&cluster.volume);
    for host in [&member_host, &control_host] {
        cli.attach(
            ADMINISTRATOR,
            host,
            &["membership.admin@host", "membership.read@host"],
        );
    }
    let planned = scratch.0.join("revoke-on-member.json");
    let planned = planned.to_str().expect("UTF-8");
    let revoke = |operations: u16, about: [&str; 2], step: &[&str]| {
        let mut line = vec!["host", "members", about[0], about[1], "revoke"];
        line.extend_from_slice(step);
        cli.host(operations, &line)
    };
    let plan = ["plan", &joined, "--reason", "left", "--out", planned];
    for (operations, about) in [
        (member_operations, ["--space", cluster.data_plane]),
        (cluster.operations, ["--host", &control_host]),
    ] {
        let refused = revoke(operations, about, &plan);
        assert_eq!(refused.code, "forbidden", "{about:?}: {}", refused.said);
    }
    let on_member = ["--host", member_host.as_str()];
    // What the member does of its membership takes its Host's token too, and the lists answer what
    // both of its spaces hold; what its coordinator alone does is refused by the command.
    let of_member = |args: &[&str]| {
        let mut line = vec!["host", "members", on_member[0], on_member[1]];
        line.extend_from_slice(args);
        cli.host(member_operations, &line)
    };
    for command in ["get", "sync", "verify", "sessions"] {
        let answered = of_member(&[command, &joined]);
        assert_eq!(answered.status, 0, "{command}: {}", answered.said);
    }
    let held = of_member(&["get", &joined]).report;
    assert_eq!(held["role"], "member", "{held}");
    assert_eq!(held["status"], "active", "{held}");
    let listed = of_member(&["list"]);
    assert_eq!(listed.status, 0, "{}", listed.said);
    let rows = listed.report["members"].as_array().expect("the members");
    assert!(rows.contains(&held), "{rows:?}");
    for space in [BILLING_DP, PAYMENTS_DP] {
        assert!(
            rows.iter()
                .any(|row| row["member"]["identifier"] == space && row["status"] == "active"),
            "{space}: {rows:?}"
        );
    }
    assert!(rows.iter().all(|row| row["role"] == "member"), "{rows:?}");
    let every = of_member(&["sessions"]);
    assert_eq!(every.status, 0, "{}", every.said);
    assert!(every.report.get(&joined).is_some(), "{}", every.report);
    let fenced = of_member(&[
        "fence",
        &joined,
        "--expected-revision",
        "1",
        "--reason",
        "left",
    ]);
    assert_eq!(fenced.status, 64, "{}", fenced.said);
    let answered = revoke(member_operations, on_member, &plan);
    assert_eq!(answered.status, 0, "{}", answered.said);
    let run = ["run", &joined, "--confirm-file", planned];
    let refused = revoke(member_operations, ["--space", cluster.data_plane], &run);
    assert_eq!(refused.code, "forbidden", "{}", refused.said);
    assert_eq!(members(&["get", &joined])["status"], "active");
    let ended = revoke(member_operations, on_member, &run);
    assert_eq!(ended.status, 0, "{}", ended.said);
    assert_eq!(ended.report["status"], "revoked", "{}", ended.report);
    assert_eq!(
        members(&["get", &joined])["status"],
        "revoked",
        "its coordinator was asked"
    );
    running.stop();

    // Each Data Plane's space holds its own mirror, its own zone keys and its own decision log,
    // and nothing of the other cluster's ledger.
    let registry = |identifier: &str| {
        let (space, _) =
            permguard_host::spaces::testing::registered(&member, identifier).expect("the space");
        member.join(space.directory())
    };
    for (at, cluster) in clusters.iter().enumerate() {
        let other = &clusters[1 - at];
        let root = registry(cluster.data_plane);
        let held = files(&root);
        let names = |text: &str| held.iter().any(|path| path.contains(text));
        assert!(
            names(&cluster.ledger),
            "{}: its mirror: {held:?}",
            cluster.data_plane
        );
        assert!(
            !names(&other.ledger),
            "{}: no other mirror",
            cluster.data_plane
        );
        assert!(
            names("ZONE_KEYS"),
            "{}: its zone keys: {held:?}",
            cluster.data_plane
        );
        assert!(
            held.iter()
                .any(|path| path.starts_with("streams/") && path.contains("decision")),
            "{}: its decision log: {held:?}",
            cluster.data_plane
        );
        assert!(
            held.iter().any(|path| path.starts_with("audit/")),
            "{}: its audit trail: {held:?}",
            cluster.data_plane
        );
    }
}
