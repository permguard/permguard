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
//!
//! A backup of a Control Plane's server taken while its member is at work verifies as consistent, on a
//! volume and on `postgresql-s3`; one of the member's own server finds no difference of its space.
//!
//! A replica that went on mirroring from a Control Plane lost past its last backup is not excluded as
//! `expired` from the one restored in its place while it still decides, on both.
//!
//! And a Host of its own Control Plane and a Data Plane that follows another: what an ended
//! membership left outlives a collection, and reaches the Control Plane the Data Plane follows.

#![allow(clippy::expect_used)]

mod support;

use std::path::Path;

use support::hosts::{self, ADMINISTRATOR, Cli, PREFIX, Scratch};

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";
const PAYMENTS: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/payments";
const BILLING_DP: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01";
const PAYMENTS_DP: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/payments-dp-01";
const DEVELOPER: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/developer";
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

/// A client trusting the volume's local CA, presenting the certificate `stem` provisioning wrote,
/// sending `token` when given.
fn presenting(dir: &Path, stem: &str, token: Option<&str>) -> permguard_client::TlsOptions {
    let tls = dir.join("tls");
    permguard_client::TlsOptions {
        ca_file: Some(tls.join("ca.pem")),
        cert_file: Some(tls.join(format!("{stem}.pem"))),
        key_file: Some(tls.join(format!("{stem}.key"))),
        token: token
            .map(|token| permguard_peer_client::tls::Secret::new(token.as_bytes().to_vec())),
        ..permguard_client::TlsOptions::default()
    }
}

/// The developer's token for `resource`, asked with its certificate at the Authority Plane.
fn developer_toward(dir: &Path, authority: u16, resource: &str) -> String {
    permguard_client::authority::client(
        &format!("https://localhost:{authority}"),
        &presenting(dir, "developer", None),
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("the Authority Plane's client")
    .issue_token(&permguard_client::authority::TokenAsk {
        client_id: DEVELOPER.to_owned(),
        resource: Some(resource.to_owned()),
        ..permguard_client::authority::TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the developer's token for {resource}: {}", failure.detail))
    .access_token
}

/// What the Data Plane at `port` answers the developer, `token`, asking the example's permitted
/// request in `zone`/`ledger`.
fn decided(
    dir: &Path,
    port: u16,
    token: &str,
    zone: &str,
    ledger: &str,
) -> Result<serde_json::Value, String> {
    let example = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/basics/requests/permit.json");
    let mut request: serde_json::Value =
        serde_json::from_slice(&std::fs::read(example).expect("the example's request"))
            .expect("JSON");
    request["zone"] = serde_json::json!(zone);
    request["ledger"] = serde_json::json!(ledger);
    permguard_client::pdp::client(
        &format!("https://localhost:{port}"),
        &presenting(dir, "developer", Some(token)),
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("the Data Plane's client")
    .evaluate(&request)
    .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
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

/// Every file below `dir`, by its path relative to it.
fn files(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut walking = vec![dir.to_path_buf()];
    while let Some(at) = walking.pop() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walking.push(path);
            } else if let Ok(relative) = path.strip_prefix(dir) {
                found.push(relative.display().to_string());
            }
        }
    }
    found.sort();
    found
}

/// One Control Plane that keeps the decisions its Data Planes ship, at `port`.
fn keeping_decisions(stem: &str, port: u16) -> String {
    format!(
        "{}\x20   decisions: {{ enabled: \"true\" }}\n",
        hosts::control_plane(stem, port)
    )
}

/// A zone `main` and a ledger `policies` of the Control Plane `control` at `port`, on `volume`, the
/// example's policies pushed into it through a workspace remote named by the Control Plane's
/// identifier and proved at first contact: their ids.
fn with_policies(
    cli: &Cli,
    scratch: &Scratch,
    logs: &[&Path],
    control: &str,
    port: u16,
    volume: &Path,
) -> (String, String) {
    let id = |created: &hosts::Answered, kind: &str| {
        assert_eq!(created.status, 0, "{}", created.said);
        created.report[kind]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("its id")
            .to_owned()
    };
    let mut created = cli.toward(control, port, &["zones", "create", "main"]);
    hosts::wait_until(logs, "the zone created", || {
        if created.status == 0 || !created.said.contains("503") {
            return true;
        }
        created = cli.toward(control, port, &["zones", "create", "main"]);
        false
    });
    let zone = id(&created, "zone");
    let created = cli.toward(
        control,
        port,
        &["ledgers", "create", "policies", "--zone", "main"],
    );
    let ledger = id(&created, "ledger");
    let workspace = scratch.0.join(format!("workspace-{port}"));
    std::fs::create_dir_all(&workspace).expect("the workspace");
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/basics");
    for file in files(&example) {
        let to = workspace.join(&file);
        std::fs::create_dir_all(to.parent().expect("a parent")).expect("created");
        std::fs::copy(example.join(&file), to).expect("copied");
    }
    let at = workspace.display().to_string();
    let url = format!("https://localhost:{port}");
    let identity = hosts::identity_of(volume);
    cli.ok(&["-w", &at, "init"]);
    cli.ok(&[
        "-w",
        &at,
        "remote",
        "add",
        "origin",
        control,
        "--url",
        &url,
        "--identity",
        &identity,
    ]);
    cli.ok(&[
        "-w",
        &at,
        "checkout",
        "origin/tenants/platform/profile/native/zones/main/ledgers/policies",
    ]);
    cli.ok(&["-w", &at, "apply", "-m", "the example's policies"]);
    (zone, ledger)
}

/// The grants of `control` that admit `data_plane`, which mirrors the zone over the control tree,
/// and gets the zone's keys and ships its decisions over the data tree, as the specification's two
/// memberships do: their ids.
fn granted(
    cli: &Cli,
    scratch: &Scratch,
    operations: u16,
    control: &str,
    data_plane: &str,
    zone: &str,
    ledger: &str,
) -> Vec<String> {
    let mirrored = format!("plane/control/tenant/platform/profile/native/zone/{zone}/*");
    let keys = format!("plane/data/tenant/platform/profile/native/zone/{zone}");
    let (below, ledger) = (format!("{keys}/*"), format!("{keys}/ledger/{ledger}"));
    [
        (
            "control",
            vec![(
                "policy-mirror",
                "policy.mirror",
                mirrored.as_str(),
                "policy",
            )],
        ),
        (
            "data",
            vec![
                (
                    "zone-pseudonyms",
                    "zone.secrets",
                    below.as_str(),
                    permguard_core::domains::kdf::AUDIT_PSEUDONYM,
                ),
                (
                    "ledger-tags",
                    "zone.secrets",
                    ledger.as_str(),
                    permguard_core::domains::kdf::DECISION_COMMITMENT,
                ),
                ("decisions", "decisions.ship", below.as_str(), "decision"),
            ],
        ),
    ]
    .into_iter()
    .map(|(tree, tasks)| {
        let file = scratch.0.join(format!("{operations}-{tree}.json"));
        hosts::tasks(&file, &tasks);
        let selector = format!("plane/{tree}/tenant/platform/profile/native/*");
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
                data_plane,
                "--selector",
                &selector,
                "--tasks",
                file.to_str().expect("UTF-8"),
                "--approval",
                "automatic",
                "--auto-approve-limit",
                "2",
                "--expires",
                "2099-01-01T00:00:00Z",
            ],
        );
        assert_eq!(granted.status, 0, "{tree}: {}", granted.said);
        granted.report["grant"]["grant_id"]
            .as_str()
            .or_else(|| granted.report["grant_id"].as_str())
            .unwrap_or_else(|| panic!("the grant's id: {}", granted.report))
            .to_owned()
    })
    .collect()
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

/// The server of the Control Plane [`BILLING`] with the Platform and the Authority Planes, holding
/// the example's policies and the grants that admit [`BILLING_DP`], and what reads the two sides.
#[cfg(unix)]
struct Followed {
    running: hosts::Running,
    cli: Cli,
    first: std::path::PathBuf,
    /// The ports of the Platform Plane, the Authority Plane, the Control Plane, its Peer API and
    /// its Operations API.
    platform: u16,
    authority: u16,
    billing: u16,
    peer: u16,
    operations: u16,
    zone: String,
    ledger: String,
    grants: Vec<String>,
}

/// What the local task's subscription answers in place of a membership: none.
#[cfg(unix)]
const LOCAL: &str = "00000000-0000-0000-0000-000000000000";

#[cfg(unix)]
impl Followed {
    fn start(scratch: &Scratch) -> Self {
        Self::start_on(scratch, &|_| String::new())
    }

    /// [`Followed::start`], what the server keeps on the backend of `storage`, which answers the
    /// section of its configuration for its volume: none on the volume itself.
    fn start_on(scratch: &Scratch, storage: &dyn Fn(&Path) -> String) -> Self {
        let first = scratch.volume("billing");
        let storage = storage(&first);
        let [platform, authority, billing, peer, operations] = [(); 5].map(|()| hosts::free_port());
        let authority_url = format!("https://localhost:{authority}");
        let config = |control: bool| {
            let text = format!(
                "{storage}{}authorityPlane:\n  public:\n    {}\n{}",
                hosts::host_config(
                    operations,
                    control.then_some(peer),
                    if control {
                        "[platform, authority, control]"
                    } else {
                        "[platform, authority]"
                    },
                    &support::platform(platform, &authority_url, &support::SHARED)
                ),
                hosts::public(authority, "authority-plane", "none", "    "),
                if control {
                    format!("controlPlane:\n{}", keeping_decisions("billing", billing))
                } else {
                    String::new()
                },
            );
            if storage.is_empty() {
                text
            } else {
                // The keys of a Host on a database are sealed with a key it is given.
                text.replace(
                    "keys: { enabled:",
                    "keys: { custody: file, kek_ref: kek, enabled:",
                )
            }
        };
        std::fs::write(first.join("config.yml"), config(false)).expect("written");
        hosts::start(&first).stop();
        hosts::issue_credential(&first, &first, "billing", BILLING);
        std::fs::write(first.join("config.yml"), config(true)).expect("written");
        let running = hosts::start(&first);
        let cli = Cli {
            first: first.clone(),
            platform,
        };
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
        cli.attach(
            ADMINISTRATOR,
            BILLING,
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
            BILLING_DP,
            &["streams.read@plane/data/tenant/platform/*"],
        );
        let logs = [first.as_path()];
        let (zone, ledger) = with_policies(&cli, scratch, &logs, BILLING, billing, &first);
        let grants = granted(
            &cli, scratch, operations, BILLING, BILLING_DP, &zone, &ledger,
        );
        Self {
            running,
            cli,
            first,
            platform,
            authority,
            billing,
            peer,
            operations,
            zone,
            ledger,
            grants,
        }
    }

    /// The volume of a second server, `name`, with the credential of [`BILLING_DP`].
    fn second(&self, scratch: &Scratch, name: &str) -> std::path::PathBuf {
        let volume = scratch.volume(name);
        hosts::share_authority(&self.first, &volume);
        hosts::issue_credential(&self.first, &volume, "billing-dp-01", BILLING_DP);
        volume
    }

    /// What the Data Plane at `port` decides of the example's request, by its id.
    fn decide(&self, port: u16, token: &str) -> Result<String, String> {
        decided(&self.first, port, token, &self.zone, &self.ledger)
            .map(|answer| answer["context"]["id"].as_str().expect("its id").to_owned())
    }

    /// Whether the Control Plane the space follows has the decision `id`.
    fn arrived(&self, id: &str) -> bool {
        let line = [
            "decisions",
            "get",
            id,
            "--zone",
            "main",
            "--ledger",
            "policies",
        ];
        self.cli.toward(BILLING, self.billing, &line).status == 0
    }

    /// What each membership of the stream on the Host at `operations` has of every run.
    fn acknowledged(&self, operations: u16) -> Vec<(String, u64)> {
        let resource = format!(
            "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
            self.zone, self.ledger
        );
        let answered = self.cli.host(
            operations,
            &[
                "host",
                "--space",
                BILLING_DP,
                "streams",
                "subscriptions",
                "data",
                "decisions",
                "--resource",
                &resource,
            ],
        );
        assert_eq!(answered.status, 0, "{}", answered.said);
        let listed = answered.report["subscriptions"].as_array().cloned();
        listed
            .into_iter()
            .flatten()
            .map(|held| {
                let acked = held["acked"].as_array().into_iter().flatten();
                (
                    held["membership"].as_str().unwrap_or(LOCAL).to_owned(),
                    acked.filter_map(|run| run["acked"].as_u64()).sum(),
                )
            })
            .collect()
    }
}

/// The test an offline command line runs in ([`hosts::offline_entry`]).
#[cfg(unix)]
const OFFLINE: &str = "an_offline_command_line_in_a_process_of_its_own";

#[cfg(unix)]
#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    hosts::offline_entry();
}

/// What the server keeps of a member at work on one backend, read and rewritten by the test once the
/// server is killed: a mirror round by its Host and its replica, a view of a received run by the
/// run and the view's name.
#[cfg(unix)]
trait Kept {
    /// What is kept at one moment, whole.
    type Snapshot;
    /// What `backup verify` names the replay slots, the mirror rounds and the views of a run by: a
    /// part of each path.
    const NAMED: [&'static str; 3];
    /// The flag and its value `backup verify` reads what is kept with.
    fn snapshot(&self) -> [String; 2];
    fn slots(&self) -> std::collections::BTreeMap<String, Vec<u8>>;
    /// The one replica's round, as its record says it.
    fn round(&self) -> Option<serde_json::Value>;
    /// Keeps `record` as the round of `host_id` and `replica`, or none.
    fn keep_round(&self, host_id: &str, replica: &str, record: Option<&str>);
    /// A run of decisions received.
    fn run(&self) -> String;
    fn view(&self, run: &str, name: &str) -> Option<Vec<u8>>;
    /// Keeps `bytes` as the view `name` of `run`, or none.
    fn keep_view(&self, run: &str, name: &str, bytes: Option<&[u8]>);
    /// Takes what is kept, the server stopped.
    fn take(&self) -> Self::Snapshot;
    /// Puts `snapshot` back in place of what is kept, the server stopped, as the storage of a lost
    /// one is restored: its fence raised, for the restore that follows.
    fn put_back(&self, snapshot: Self::Snapshot);
}

/// [`Kept`] on the volume: a run named by its directory below `spaces`.
#[cfg(unix)]
struct OnAVolume(std::path::PathBuf);

#[cfg(unix)]
impl OnAVolume {
    fn spaces(&self) -> std::path::PathBuf {
        self.0.join("spaces")
    }

    fn rounds(&self) -> Option<std::path::PathBuf> {
        let kept = files(&self.spaces())
            .into_iter()
            .find(|path| path.contains("/data/fences/rounds/") && path.ends_with(".json"))?;
        Some(self.spaces().join(kept))
    }

    fn run_at(&self, run: &str) -> permguard_host_core::storage::Dir {
        permguard_host_core::storage::Dir::open(&self.spaces().join(run)).expect("its directory")
    }

    /// The directories of the volume the server writes, apart from what this test gives it.
    fn held(&self) -> Vec<String> {
        let entries = std::fs::read_dir(&self.0).expect("the volume");
        entries
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !matches!(name.as_str(), "tls" | "cli"))
            .collect()
    }
}

#[cfg(unix)]
impl Kept for OnAVolume {
    type Snapshot = std::path::PathBuf;
    const NAMED: [&'static str; 3] = ["/members/replay/", "/data/fences/rounds/", "/consumer/"];

    fn snapshot(&self) -> [String; 2] {
        ["--volume".to_owned(), self.0.display().to_string()]
    }

    fn slots(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        files(&self.spaces())
            .into_iter()
            .filter(|path| path.contains(Self::NAMED[0]) && !path.contains("/.tmp-"))
            .filter_map(|path| Some((path.clone(), std::fs::read(self.spaces().join(path)).ok()?)))
            .collect()
    }

    fn round(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&std::fs::read(self.rounds()?).ok()?).ok()
    }

    fn keep_round(&self, host_id: &str, replica: &str, record: Option<&str>) {
        let space = files(&self.spaces())
            .into_iter()
            .find_map(|path| Some(path.split_once("/data/fences/")?.0.to_owned()))
            .expect("the Control Plane's space");
        let rounds = self.spaces().join(space).join("data/fences/rounds");
        let at = rounds.join(format!("{host_id}.{replica}.json"));
        match record {
            Some(record) => std::fs::write(at, record).expect("written"),
            None => std::fs::remove_file(at).expect("removed"),
        }
    }

    fn run(&self) -> String {
        files(&self.spaces())
            .into_iter()
            .filter(|path| path.contains("/streams/decisions/") && path.contains(Self::NAMED[2]))
            .find_map(|path| Some(path.strip_suffix("/STATE")?.to_owned()))
            .expect("a run received")
    }

    fn view(&self, run: &str, name: &str) -> Option<Vec<u8>> {
        permguard_host_core::storage::write::read_view(
            &self.run_at(run),
            name,
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
    }

    fn keep_view(&self, run: &str, name: &str, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => permguard_host_core::storage::write::replace_view(
                &self.run_at(run),
                name,
                permguard_host_core::storage::format::VIEW,
                bytes,
            )
            .expect("written"),
            None => std::fs::remove_file(self.spaces().join(run).join(name)).expect("removed"),
        }
    }

    fn take(&self) -> Self::Snapshot {
        let snapshot = self.0.with_extension("snapshot");
        for held in self.held() {
            copied(&self.0.join(&held), &snapshot.join(&held));
        }
        snapshot
    }

    fn put_back(&self, snapshot: Self::Snapshot) {
        for held in self.held() {
            std::fs::remove_dir_all(self.0.join(held)).expect("removed");
        }
        copied(&snapshot, &self.0);
        let boot = permguard_host_core::records::Boot::decode(
            &std::fs::read(self.0.join("host/identity/BOOT")).expect("a start recorded"),
        )
        .expect("a BOOT");
        permguard_host_core::storage::volume::set_claim(&self.0, boot.generation + 1)
            .expect("claimed");
    }
}

/// Copies the tree `from` to `to`.
#[cfg(unix)]
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("its directory");
    for entry in std::fs::read_dir(from).expect("the tree").flatten() {
        let (from, to) = (entry.path(), to.join(entry.file_name()));
        if from.is_dir() {
            copied(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copied");
        }
    }
}

/// [`Kept`] in the tables of a schema of its own, under the configuration at `config`.
#[cfg(unix)]
struct InTables {
    database: std::sync::Arc<permguard_postgres::Database>,
    config: std::path::PathBuf,
}

#[cfg(unix)]
impl InTables {
    /// Runs one statement that changes one row.
    fn change(&self, sql: &str, params: &[&(dyn permguard_postgres::ToSql + Sync)]) {
        let changed = self.database.write(|unit| unit.execute(sql, params));
        assert_eq!(changed.expect("written"), 1, "{sql}");
    }
}

#[cfg(unix)]
impl Kept for InTables {
    /// The rows of each table, as JSON.
    type Snapshot = Vec<(String, String)>;
    const NAMED: [&'static str; 3] = [
        "database/permguard_member_documents/",
        "database/permguard_fence_rounds/",
        "database/permguard_stream_views/",
    ];

    fn snapshot(&self) -> [String; 2] {
        [
            "--server-config".to_owned(),
            self.config.display().to_string(),
        ]
    }

    fn slots(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        let rows = self.database.write(|unit| {
            unit.query(
                "SELECT encode(owner, 'hex') || '/' || scope || '/' || name, record
                 FROM permguard_member_documents WHERE kind = 'replay_slot'",
                &[],
            )
        });
        let rows = rows.expect("read");
        rows.iter().map(|row| (row.get(0), row.get(1))).collect()
    }

    fn round(&self) -> Option<serde_json::Value> {
        let row = self
            .database
            .write(|unit| unit.query_opt("SELECT record FROM permguard_fence_rounds", &[]));
        serde_json::from_str(row.expect("read")?.get(0)).ok()
    }

    fn keep_round(&self, host_id: &str, replica: &str, record: Option<&str>) {
        match record {
            Some(record) => self.change(
                "INSERT INTO permguard_fence_rounds (plane_id, host_id, replica, record)
                 SELECT DISTINCT plane_id, $1, $2, $3 FROM permguard_fences
                 ON CONFLICT (plane_id, host_id, replica) DO UPDATE SET record = EXCLUDED.record",
                &[&host_id, &replica, &record],
            ),
            None => self.change(
                "DELETE FROM permguard_fence_rounds WHERE host_id = $1 AND replica = $2",
                &[&host_id, &replica],
            ),
        }
    }

    fn run(&self) -> String {
        let row = self.database.write(|unit| {
            unit.query_one(
                "SELECT run FROM permguard_stream_views
                 WHERE name = 'STATE' AND consumer LIKE 'decisions%' ORDER BY run LIMIT 1",
                &[],
            )
        });
        row.expect("a run received").get(0)
    }

    fn view(&self, run: &str, name: &str) -> Option<Vec<u8>> {
        let row = self.database.write(|unit| {
            unit.query_opt(
                "SELECT bytes FROM permguard_stream_views WHERE run = $1 AND name = $2",
                &[&run, &name],
            )
        });
        row.expect("read").map(|row| row.get(0))
    }

    fn keep_view(&self, run: &str, name: &str, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => self.change(
                "INSERT INTO permguard_stream_views
                     (plane_id, tenant, consumer, component, producer, run, name, bytes)
                 SELECT plane_id, tenant, consumer, component, producer, run, $2, $3
                 FROM permguard_stream_runs WHERE run = $1
                 ON CONFLICT (plane_id, tenant, consumer, component, producer, run, name)
                     DO UPDATE SET bytes = EXCLUDED.bytes",
                &[&run, &name, &bytes],
            ),
            None => self.change(
                "DELETE FROM permguard_stream_views WHERE run = $1 AND name = $2",
                &[&run, &name],
            ),
        }
    }

    fn take(&self) -> Self::Snapshot {
        let taken = self.database.write(|unit| {
            let tables = unit.query(
                "SELECT table_name::text FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
                &[],
            )?;
            let rows = |table: String| {
                let row = unit.query_one(
                    &format!("SELECT coalesce(jsonb_agg(t), '[]')::text FROM \"{table}\" t"),
                    &[],
                )?;
                Ok((table, row.get(0)))
            };
            tables.iter().map(|row| rows(row.get(0))).collect()
        });
        taken.expect("read")
    }

    fn put_back(&self, snapshot: Self::Snapshot) {
        let put = self.database.write(|unit| {
            // As a dump is loaded: no foreign key is checked row by row.
            unit.batch_execute("SET LOCAL session_replication_role = replica")?;
            for (table, _) in &snapshot {
                unit.execute(&format!("DELETE FROM \"{table}\""), &[])?;
            }
            for (table, rows) in &snapshot {
                unit.execute(
                    &format!(
                        "INSERT INTO \"{table}\" OVERRIDING SYSTEM VALUE
                         SELECT * FROM jsonb_populate_recordset(NULL::\"{table}\", $1::text::jsonb)"
                    ),
                    &[rows],
                )?;
            }
            Ok(())
        });
        put.expect("written");
    }
}

/// [`Followed::start`] on `postgresql-s3`, in a schema and under a prefix of the test's own, for
/// `test`: `None` where no server is given to it. The schema goes away with the last of them.
#[cfg(unix)]
fn followed_in_tables(
    scratch: &Scratch,
    test: &str,
) -> Option<(
    Followed,
    InTables,
    permguard_host_postgres::testing::Scratch,
)> {
    let server = permguard_host_postgres::testing::server(test)?;
    let bucket = permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled)?;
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
        prefix: format!("followed-{}-{}/", std::process::id(), schema.schema),
        ..bucket
    };
    let followed = Followed::start_on(scratch, &|volume| {
        // The keys' and the secrets' section is the one every Host of these tests has.
        let storage =
            permguard_host_postgres_s3::testing::shared_storage(volume, &database, &bucket);
        let keys = storage.find("operations:\n").expect("its section");
        storage[..keys].to_owned()
    });
    let kept = InTables {
        database: schema.database.clone(),
        config: followed.first.join("config.yml"),
    };
    Some((followed, kept, schema))
}

/// A backup prepared on a running server, and what its verification says once the server is killed.
#[cfg(unix)]
struct AtWork {
    dir: std::path::PathBuf,
    manifest: String,
    bundle: String,
    pin: String,
    /// What `backup verify` names the storage by.
    at: [String; 2],
}

#[cfg(unix)]
impl AtWork {
    /// Raises the barrier on the server of the volume `dir`, whose Operations API is at `operations`.
    fn prepare(cli: &Cli, operations: u16, dir: &Path, at: [String; 2]) -> Self {
        let file = |name: &str| dir.join(name).display().to_string();
        let (token, bundle, manifest) = (
            file("backup.token"),
            file("bundle.json"),
            file("manifest.txt"),
        );
        cli.attach(
            ADMINISTRATOR,
            &format!("{PREFIX}/host/"),
            &["operator@host"],
        );
        let (identifier, _) = hosts::host_of(dir);
        let host = |args: &[&str]| {
            let line = [&["host", "--host", &identifier], args].concat();
            let answered = cli.host(operations, &line);
            assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
            answered.report
        };
        let prepared = host(&["backup", "prepare", "--token-out", &token]);
        std::fs::write(
            &manifest,
            prepared["manifest"].as_str().expect("a manifest"),
        )
        .expect("written");
        host(&[
            "keys",
            "bundle",
            "export",
            "--resource",
            "host",
            "--out",
            &bundle,
        ]);
        Self {
            dir: dir.to_owned(),
            manifest,
            bundle,
            pin: hosts::identity_of(dir),
            at,
        }
    }

    fn verify(&self) -> serde_json::Value {
        let [flag, at] = &self.at;
        hosts::offline_report(
            OFFLINE,
            &self.dir,
            &[
                "backup",
                "verify",
                flag,
                at,
                "--manifest",
                &self.manifest,
                "--bundle",
                &self.bundle,
                "--pin",
                &self.pin,
            ],
        )
    }

    /// What it says, which is that the backup is consistent.
    fn consistent(&self, what: &str) -> serde_json::Value {
        let told = self.verify();
        assert_eq!(
            told["consistency"], "application_consistent",
            "{what}: {told:#}"
        );
        told
    }

    /// It says one difference.
    fn differs(&self, what: &str) {
        let told = self.verify();
        assert_eq!(told["consistency"], "crash_consistent", "{what}: {told:#}");
        assert_eq!(
            told["differences"].as_array().expect("a list").len(),
            1,
            "{what}: {told:#}"
        );
    }
}

/// The paths `told` lists under `named`.
#[cfg(unix)]
fn listed<'a>(told: &'a serde_json::Value, named: &str) -> Vec<&'a str> {
    let paths = told[named].as_array().expect("a list").iter();
    paths.filter_map(serde_json::Value::as_str).collect()
}

/// A backup of the server `followed` while the Data Plane that follows it is at work: once the barrier
/// holds, the member goes on exchanging tasks, mirrors and ships a decision the server receives. The
/// server is killed there, inside the barrier, which leaves what a storage snapshot would hold, and
/// `backup verify` says the backup is consistent, naming what the member changed (D-055, D-056).
///
/// What is kept is then changed to what no member at work leaves, one change at a time: each is a
/// difference, and with it undone there is none.
#[cfg(unix)]
fn a_backup_of_a_coordinator_at_work_is_consistent<K: Kept>(
    scratch: &Scratch,
    followed: Followed,
    kept: &K,
) {
    let second = followed.second(scratch, "second");
    let (operations, data_port) = (hosts::free_port(), hosts::free_port());
    let logs = [followed.first.as_path(), second.as_path()];
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            hosts::host_config(
                operations,
                None,
                "[data]",
                &hosts::platform_reader(followed.platform)
            ),
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        ),
    )
    .expect("written");
    let _member = hosts::start(&second);
    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let shipped = |what: &str| {
        let mut decided = None;
        hosts::wait_until(&logs, what, || {
            decided = followed.decide(data_port, &token).ok();
            decided.is_some()
        });
        let id = decided.expect("decided");
        hosts::wait_until(&logs, "it at the Control Plane it follows", || {
            followed.arrived(&id)
        });
    };
    shipped("a decision of the space");

    let backup = AtWork::prepare(
        &followed.cli,
        followed.operations,
        &followed.first,
        kept.snapshot(),
    );
    let (slots, round) = (kept.slots(), kept.round().expect("a round before"));
    shipped("a decision inside the barrier");
    hosts::wait_until(&logs, "the member answered inside the barrier", || {
        let now = kept.slots();
        now.iter()
            .filter(|(name, slot)| slots.get(*name) != Some(*slot))
            .count()
            >= 5
            && kept.round().is_some_and(|now| now["at"] != round["at"])
    });
    drop(followed.running);

    let consistent = |what: &str| backup.consistent(what);
    let differs = |what: &str| backup.differs(what);
    let told = consistent("as the member left it");
    let refreshed = listed(&told, "refreshed");
    for (named, least) in K::NAMED.into_iter().zip([5, 1, 1]) {
        let many = refreshed.iter().filter(|path| path.contains(named)).count();
        assert!(many >= least, "{many} of `{named}`: {told:#}");
    }
    let round = kept.round().expect("its round");
    let [host_id, replica] = ["host_id", "plane_id"].map(|name| round[name].as_str().expect("one"));
    let with = |change: &[(&str, serde_json::Value)]| {
        let mut record = round.clone();
        for (name, value) in change {
            record[*name] = value.clone();
        }
        record.to_string()
    };
    let other = "11111111-1111-4111-8111-111111111111";
    for (what, record) in [
        ("a round run before the prepare", with(&[("at", 1.into())])),
        ("another Host's round", with(&[("host_id", other.into())])),
        (
            "another replica's round",
            with(&[("plane_id", other.into())]),
        ),
        ("a round that does not read", "{}".to_owned()),
    ] {
        kept.keep_round(host_id, replica, Some(&record));
        differs(what);
    }
    kept.keep_round(host_id, replica, None);
    differs("no round where the manifest has one");
    kept.keep_round(host_id, replica, Some(&round.to_string()));
    let joined = with(&[("plane_id", other.into())]);
    kept.keep_round(host_id, other, Some(&joined));
    consistent("the first round of a replica");
    let joined = with(&[("plane_id", other.into()), ("at", 1.into())]);
    kept.keep_round(host_id, other, Some(&joined));
    differs("a new round run before the prepare");
    kept.keep_round(host_id, other, None);

    let run = kept.run();
    for name in ["STATE", "signers.cbor"] {
        let bytes = kept.view(&run, name).expect("a view of the run");
        kept.keep_view(&run, name, Some(b"no view"));
        differs(&format!("a {name} that does not decode"));
        kept.keep_view(&run, name, None);
        differs(&format!("no {name}"));
        kept.keep_view(&run, name, Some(&bytes));
    }
    for name in ["START", "ANCHOR"] {
        assert_eq!(kept.view(&run, name), None, "{name}");
        let state = kept.view(&run, "STATE").expect("its state");
        kept.keep_view(&run, name, Some(&state));
        differs(&format!("a {name} since"));
        kept.keep_view(&run, name, None);
    }
    consistent("each change undone");
}

/// D-055 and D-056 on a volume (SEC-042).
#[cfg(unix)]
#[test]
fn sec_042_a_backup_taken_while_a_member_is_at_work_is_consistent() {
    let scratch = Scratch::new("backup-at-work");
    let followed = Followed::start(&scratch);
    let kept = OnAVolume(followed.first.clone());
    a_backup_of_a_coordinator_at_work_is_consistent(&scratch, followed, &kept);
}

/// D-055 and D-056 on `postgresql-s3` (SEC-042).
#[cfg(unix)]
#[test]
fn sec_042_a_backup_taken_while_a_member_is_at_work_is_consistent_on_postgresql_and_s3() {
    let scratch = Scratch::new("backup-at-work-shared");
    let test =
        "sec_042_a_backup_taken_while_a_member_is_at_work_is_consistent_on_postgresql_and_s3";
    let Some((followed, kept, _schema)) = followed_in_tables(&scratch, test) else {
        return;
    };
    a_backup_of_a_coordinator_at_work_is_consistent(&scratch, followed, &kept);
}

/// A backup of the server of a Data Plane at work (D-058, SEC-042): once the barrier holds, the Data
/// Plane goes on deciding, seals what it recorded and ships it to the Control Plane it follows, which
/// acknowledges it. The server is killed there, and `backup verify` says no difference of its space,
/// naming what the spool changed.
///
/// The spool is then changed to what no Data Plane at work leaves, one change at a time: each is a
/// difference, and with it undone there is none.
#[cfg(unix)]
#[test]
fn sec_042_a_data_plane_at_work_while_a_backup_is_taken_is_no_difference() {
    let scratch = Scratch::new("backup-data-plane");
    let followed = Followed::start(&scratch);
    let second = followed.second(&scratch, "second");
    let (operations, data_port) = (hosts::free_port(), hosts::free_port());
    let logs = [followed.first.as_path(), second.as_path()];
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            hosts::host_config(
                operations,
                None,
                "[data]",
                &hosts::platform_reader(followed.platform)
            ),
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        ),
    )
    .expect("written");
    let member = hosts::start(&second);
    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let acknowledged = || -> u64 {
        let held = followed.acknowledged(operations);
        held.iter().map(|(_, acked)| acked).sum()
    };
    let shipped = |what: &str| {
        let mut decided = None;
        hosts::wait_until(&logs, what, || {
            decided = followed.decide(data_port, &token).ok();
            decided.is_some()
        });
        let id = decided.expect("decided");
        hosts::wait_until(&logs, "it at the Control Plane it follows", || {
            followed.arrived(&id)
        });
    };
    shipped("a decision of the space");
    hosts::wait_until(&logs, "it acknowledged", || acknowledged() >= 1);
    let before = acknowledged();

    let volume = ["--volume".to_owned(), second.display().to_string()];
    let backup = AtWork::prepare(&followed.cli, operations, &second, volume);
    shipped("a decision inside the barrier");
    hosts::wait_until(&logs, "it acknowledged", || acknowledged() > before);
    drop(member);

    // What the Host holds of the Authority Plane, written again when that publishes anew, names whom
    // it trusts: a difference, and none of the space's.
    let of_the_space = |told: &serde_json::Value| -> Vec<String> {
        let differences = listed(told, "differences").into_iter();
        differences
            .filter(|path| !path.starts_with("host/authority/keys.json:"))
            .map(str::to_owned)
            .collect()
    };
    let told = backup.verify();
    assert_eq!(of_the_space(&told), Vec::<String>::new(), "{told:#}");
    let refreshed = listed(&told, "refreshed");
    for named in ["/STATE", "/subscriptions/"] {
        let spooled = |path: &&&str| path.contains("/producer/") && path.contains(named);
        assert!(
            refreshed.iter().any(|path| spooled(&path)),
            "{named}: {told:#}"
        );
    }
    let sealed = |path: &&str| path.contains("/producer/") && path.ends_with(".jws");
    let started = listed(&told, "started");
    let batch = started.into_iter().find(sealed).expect("a batch sealed");

    let batch = second.join(batch);
    let run = batch.parent().expect("its run");
    let spool = run.ancestors().nth(2).expect("its stream");
    let subscription = std::fs::read_dir(spool.join("subscriptions"))
        .expect("the subscriptions")
        .flatten()
        .next()
        .expect("one")
        .path();
    let state = spool.join("STATE");
    for (what, at, bytes) in [
        ("a STATE that does not decode", &state, Some("no view")),
        ("no STATE", &state, None),
        ("a subscription that does not", &subscription, Some("no")),
        ("no subscription", &subscription, None),
        ("a collection since", &run.join("PRUNED"), Some("through")),
        ("a carry since", &spool.join("CARRY"), Some("a run")),
    ] {
        let held = std::fs::read(at).ok();
        let changed = |bytes: Option<&[u8]>| match bytes {
            Some(bytes) => std::fs::write(at, bytes).expect("written"),
            None => std::fs::remove_file(at).expect("removed"),
        };
        changed(bytes.map(str::as_bytes));
        let told = backup.verify();
        assert_eq!(of_the_space(&told).len(), 1, "{what}: {told:#}");
        changed(held.as_deref());
    }
    let told = backup.verify();
    assert_eq!(
        of_the_space(&told),
        Vec::<String>::new(),
        "each change undone: {told:#}"
    );
}

/// A replica is excluded as `expired` only once what the lost Control Plane was told of it has passed
/// too (D-058): the server `followed` is restored from a snapshot an hour old while the Data Plane that
/// follows it, which went on mirroring from it past the snapshot, cannot reach the restored one. Its
/// round of the snapshot is long past its `expire_after`, and it still decides: the barrier counts
/// from when the restored Control Plane was let serve, on every start since.
#[cfg(unix)]
fn a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve<K: Kept>(
    scratch: &Scratch,
    followed: Followed,
    kept: &K,
) {
    const EXPIRE_AFTER: u64 = 600;
    let second = followed.second(scratch, "second");
    let Followed {
        running,
        cli,
        first,
        platform,
        authority,
        billing,
        peer,
        zone,
        ledger,
        ..
    } = followed;
    let data_port = hosts::free_port();
    let logs = [first.as_path(), second.as_path()];
    std::fs::write(
        second.join("config.yml"),
        format!(
            "{}dataPlane:\n{}",
            hosts::host_config(
                hosts::free_port(),
                None,
                "[data]",
                &hosts::platform_reader(platform)
            ),
            hosts::data_plane("billing-dp-01", data_port, peer, BILLING)
                .replace("interval: 1s", "interval: 1s, expire_after: 10m"),
        ),
    )
    .expect("written");
    let _replica = hosts::start(&second);
    // With a token of its own each time: a restore revokes every key of the tokens before it.
    let decides = || {
        let token = developer_toward(&first, authority, BILLING_DP);
        hosts::wait_until(&logs, "a decision of the replica", || {
            decided(&first, data_port, &token, &zone, &ledger).is_ok()
        });
    };
    decides();
    hosts::wait_until(&logs, "a round kept", || kept.round().is_some());

    running.stop();
    let snapshot = kept.take();
    let at = kept.round().expect("its round")["at"].clone();
    let lost = hosts::start(&first);
    hosts::wait_until(&logs, "a round past the snapshot", || {
        kept.round().is_some_and(|round| round["at"] != at)
    });
    lost.stop();

    kept.put_back(snapshot);
    let mut round = kept.round().expect("the round of the snapshot");
    assert_eq!(round["expire_after"], EXPIRE_AFTER);
    round["at"] = (round["at"].as_u64().expect("a time") - 3600).into();
    let [host_id, replica] = ["host_id", "plane_id"].map(|name| round[name].as_str().expect("one"));
    kept.keep_round(host_id, replica, Some(&round.to_string()));
    // The restored server answers at another address, where the replica does not look.
    let config = std::fs::read_to_string(first.join("config.yml")).expect("its configuration");
    let moved = config.replace(
        &format!("peer:\n  addr: 127.0.0.1:{peer}"),
        &format!("peer:\n  addr: 127.0.0.1:{}", hosts::free_port()),
    );
    assert_ne!(moved, config);
    std::fs::write(first.join("config.yml"), moved).expect("written");
    let plan = first.join("restore.plan").display().to_string();
    let offline = |args: &[&str]| {
        let [flag, at] = kept.snapshot();
        let config = first.join("config.yml").display().to_string();
        let mut line = args.to_vec();
        line.extend([flag.as_str(), at.as_str()]);
        if flag != "--server-config" {
            line.extend(["--server-config", &config]);
        }
        hosts::offline_report(OFFLINE, &first, &line)
    };
    offline(&[
        "restore",
        "plan",
        "--mode",
        "dr",
        "--reason",
        "the server is lost",
        "--out",
        &plan,
    ]);
    offline(&["restore", "run", "--mode", "dr", "--confirm-file", &plan]);
    let before = permguard_core::time::unix_now();
    offline(&[
        "restore",
        "reconcile",
        "--accept-risk",
        "no Audit Plane in this test",
        "--operator",
        "mario",
    ]);
    let after = permguard_core::time::unix_now();

    let exclude = || {
        let answered = cli.toward(
            BILLING,
            billing,
            &[
                "tenants",
                "fence",
                "exclude",
                "platform",
                "--data-plane",
                BILLING_DP,
                "--barrier",
                "expired",
            ],
        );
        decides();
        assert_ne!(answered.status, 0, "excluded while it decides");
        assert_eq!(answered.code, "barrier_unmet", "{}", answered.said);
        answered.said
    };
    let restored = hosts::start(&first);
    hosts::wait_until(&logs, "the tenant fenced", || {
        let line = ["tenants", "fence", "platform", "--state", "deleting"];
        cli.toward(BILLING, billing, &line).status == 0
    });
    let said = exclude();
    let holds_from = said
        .rsplit("only after ")
        .next()
        .and_then(|rest| rest.split_once('Z'))
        .map(|(at, _)| format!("{at}Z"))
        .expect("when it holds");
    // `time.max_clock_skew` is 30 seconds unset.
    assert!(
        (before..=after).any(|settled| {
            let at = i64::try_from(settled + EXPIRE_AFTER + 30).expect("a time");
            permguard_core::time::to_rfc3339(at) == holds_from
        }),
        "{said}"
    );
    restored.stop();

    // A later start moves nothing.
    let _again = hosts::start(&first);
    hosts::wait_until(&logs, "the Control Plane again", || {
        let line = ["tenants", "fence", "status", "platform"];
        cli.toward(BILLING, billing, &line).status == 0
    });
    assert!(exclude().contains(&holds_from), "{holds_from}");
}

/// D-058 on a volume (SEC-038).
#[cfg(unix)]
#[test]
fn sec_038_a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve() {
    let scratch = Scratch::new("restored-rounds");
    let followed = Followed::start(&scratch);
    let kept = OnAVolume(followed.first.clone());
    a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve(&scratch, followed, &kept);
}

/// D-058 on `postgresql-s3` (SEC-038).
#[cfg(unix)]
#[test]
fn sec_038_a_replica_of_a_lost_control_plane_is_not_excluded_on_postgresql_and_s3() {
    let scratch = Scratch::new("restored-rounds-shared");
    let test = "sec_038_a_replica_of_a_lost_control_plane_is_not_excluded_on_postgresql_and_s3";
    let Some((followed, kept, _schema)) = followed_in_tables(&scratch, test) else {
        return;
    };
    a_replica_of_a_lost_control_plane_is_not_excluded_while_it_may_serve(&scratch, followed, &kept);
}

/// A Host running a Control Plane of its own and a Data Plane that follows another: every record
/// is offered to both, and the one on the same Host, which holds no such ledger, is done with it
/// first. The membership it ships under is revoked with decisions its Control Plane never had, and
/// none can take its place yet. The Host restarts, and its collection deletes none of them, nor
/// those recorded since: once a membership is given again, each reaches the Control Plane the
/// space follows.
#[cfg(unix)]
#[test]
fn a_collection_keeps_what_an_ended_membership_left_on_a_host_of_both_planes() {
    let scratch = Scratch::new("both-planes-carry");
    let followed = Followed::start(&scratch);
    let both = followed.second(&scratch, "both");
    hosts::issue_credential(&followed.first, &both, "payments", PAYMENTS);
    let (both_operations, data_port) = (hosts::free_port(), hosts::free_port());
    let (cli, operations) = (&followed.cli, followed.operations);
    let logs = [followed.first.as_path(), both.as_path()];
    std::fs::write(
        both.join("config.yml"),
        format!(
            "{}controlPlane:\n{}dataPlane:\n{}",
            hosts::host_config(
                both_operations,
                None,
                "[control, data]",
                &hosts::platform_reader(followed.platform)
            ),
            keeping_decisions("payments", hosts::free_port()),
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        ),
    )
    .expect("written");
    let running = hosts::start(&both);

    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let decide = || followed.decide(data_port, &token);
    let arrived = |id: &str| followed.arrived(id);
    let acknowledged = || followed.acknowledged(both_operations);
    let mut shipped = None;
    hosts::wait_until(&logs, "a decision of the space", || {
        shipped = decide().ok();
        shipped.is_some()
    });
    let shipped = shipped.expect("decided");
    hosts::wait_until(&logs, "the decision at both Control Planes", || {
        arrived(&shipped)
            && acknowledged()
                .iter()
                .filter(|(_, acked)| *acked > 0)
                .count()
                == 2
    });
    let left = acknowledged()
        .into_iter()
        .map(|(membership, _)| membership)
        .find(|membership| membership != LOCAL)
        .expect("the membership it ships under");

    // No other membership until the grants are given back, then the revocation, deciding all along.
    let members = |args: &[&str]| {
        let mut line = vec!["host", "members", "--space", BILLING];
        line.extend_from_slice(args);
        let answered = cli.host(operations, &line);
        assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
        answered.report
    };
    let turn = |step: &str| {
        for grant in &followed.grants {
            let view = members(&["grants", "get", grant]);
            let revision = view["grant"]["revision"]
                .as_u64()
                .or_else(|| view["revision"].as_u64())
                .expect("its revision")
                .to_string();
            members(&["grants", step, grant, "--expected-revision", &revision]);
        }
    };
    turn("suspend");
    let plan = scratch.0.join("revoke.json");
    let plan = plan.to_str().expect("UTF-8");
    members(&["revoke", "plan", &left, "--reason", "ended", "--out", plan]);
    let ended = std::sync::atomic::AtomicBool::new(false);
    let answered = std::thread::scope(|scope| {
        let deciding = scope.spawn(|| {
            let mut answered = Vec::new();
            while !ended.load(std::sync::atomic::Ordering::SeqCst) {
                answered.extend(decide().ok());
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            answered
        });
        members(&["revoke", "run", &left, "--confirm-file", plan]);
        hosts::wait_until(&logs, "the end of the membership on the member", || {
            acknowledged()
                .iter()
                .all(|(membership, _)| membership == LOCAL)
        });
        ended.store(true, std::sync::atomic::Ordering::SeqCst);
        deciding.join().expect("decided")
    });
    let last = answered.last().expect("decided before the revocation");
    assert!(!arrived(last), "recorded, and never shipped");
    let recorded = 1 + answered.len() as u64;
    hosts::wait_until(&logs, "the local task done with every one", || {
        acknowledged().iter().map(|(_, acked)| acked).sum::<u64>() >= recorded
    });

    // A start collects at once: what both had goes, what one alone never had stays.
    running.stop();
    let _running = hosts::start(&both);
    hosts::wait_until(&logs, "a collection", || {
        hosts::logged(&both).contains("host.stream.pruned")
    });
    turn("resume");
    for id in answered.iter().rev() {
        hosts::wait_until(
            &logs,
            "each decision at the Control Plane it follows",
            || arrived(id),
        );
    }
    assert!(
        !hosts::logged(&both).contains("host.stream.run_unshipped"),
        "nothing was lost"
    );
}

/// A Data Plane server that comes to run a Control Plane too, its stream already without the first
/// records: the Control Plane it follows had acknowledged them, and a start deleted them. The task
/// toward its own Control Plane reads the stream from what is left and goes on with it, in place of
/// asking for the first record for ever, and every decision still reaches the Control Plane the
/// space follows.
#[cfg(unix)]
#[test]
fn a_data_plane_server_that_gains_a_control_plane_reads_its_stream_from_what_is_left() {
    let scratch = Scratch::new("gains-control");
    let followed = Followed::start(&scratch);
    let second = followed.second(&scratch, "second");
    hosts::issue_credential(&followed.first, &second, "payments", PAYMENTS);
    let (operations, data_port) = (hosts::free_port(), hosts::free_port());
    let logs = [followed.first.as_path(), second.as_path()];
    let config = |control: bool| {
        format!(
            "{}{}dataPlane:\n{}",
            hosts::host_config(
                operations,
                None,
                if control { "[control, data]" } else { "[data]" },
                &hosts::platform_reader(followed.platform)
            ),
            if control {
                format!(
                    "controlPlane:\n{}",
                    keeping_decisions("payments", hosts::free_port())
                )
            } else {
                String::new()
            },
            hosts::data_plane("billing-dp-01", data_port, followed.peer, BILLING),
        )
    };
    std::fs::write(second.join("config.yml"), config(false)).expect("written");
    let running = hosts::start(&second);

    let token = developer_toward(&followed.first, followed.authority, BILLING_DP);
    let decide = |what: &str| {
        let mut decided = None;
        hosts::wait_until(&logs, what, || {
            decided = followed.decide(data_port, &token).ok();
            decided.is_some()
        });
        decided.expect("decided")
    };
    let acknowledged = |local: bool| -> u64 {
        followed
            .acknowledged(operations)
            .iter()
            .filter(|(membership, _)| (membership == LOCAL) == local)
            .map(|(_, acked)| acked)
            .sum()
    };
    for _ in 0..3 {
        let id = decide("a decision of the space");
        hosts::wait_until(&logs, "it at the Control Plane it follows", || {
            followed.arrived(&id)
        });
    }
    hosts::wait_until(&logs, "the three acknowledged", || acknowledged(false) >= 3);

    // A start collects at once what the one membership of the stream has.
    running.stop();
    let running = hosts::start(&second);
    hosts::wait_until(&logs, "a collection", || {
        hosts::logged(&second).contains("host.stream.pruned")
    });
    let kept = decide("a decision after the collection");
    running.stop();

    std::fs::write(second.join("config.yml"), config(true)).expect("written");
    let _running = hosts::start(&second);
    let later = decide("a decision beside its own Control Plane");
    for id in [&kept, &later] {
        hosts::wait_until(&logs, "each at the Control Plane it follows", || {
            followed.arrived(id)
        });
    }
    hosts::wait_until(&logs, "the local task done with every record", || {
        let theirs = acknowledged(false);
        theirs >= 2 && acknowledged(true) >= theirs
    });
    let logged = hosts::logged(&second);
    assert!(
        logged.contains("host.stream.run_started_late"),
        "it started past what was deleted"
    );
    assert!(
        !logged.contains("host.stream.run_unshipped"),
        "nothing was lost"
    );
}
