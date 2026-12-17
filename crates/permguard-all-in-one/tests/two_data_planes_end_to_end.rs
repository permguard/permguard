// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Two Data Planes of one Host, each of its own cluster, end to end (`req1-iam-community.md`
//! Host: "one Host may run Data Planes of different clusters, each in its own membership with
//! its own Control Plane"; Host Space Capabilities; Kinds, One of each per Host; SEC-018; D-689).
//!
//! Three Hosts, each a process on a volume of its own: the first runs the Platform and Authority
//! Planes and the Control Plane `billing`, the second the Control Plane `payments`, and the third
//! the Data Planes `billing-dp-01` and `payments-dp-01`, each following its own Control Plane by
//! `dataPlane.control`. Each cluster holds a ledger with policies pushed through a workspace
//! remote, and grants its Data Plane `policy.mirror` and `zone.secrets`. Each Data Plane joins its
//! own Control Plane at start, mirrors its ledger, holds its zone keys, and decides from its own
//! mirror alone, recording each decision in its own space's decision log.

#![allow(clippy::expect_used)]

mod support;

use std::path::Path;

use support::hosts::{self, ADMINISTRATOR, Cli, PREFIX, Scratch};

const BILLING: &str = "permguard://localhost/global/local/control-plane/billing";
const PAYMENTS: &str = "permguard://localhost/global/local/control-plane/payments";
const BILLING_DP: &str = "permguard://localhost/global/local/data-plane/billing-dp-01";
const PAYMENTS_DP: &str = "permguard://localhost/global/local/data-plane/payments-dp-01";
const DEVELOPER: &str =
    "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer";

/// A client trusting the volume's local CA, presenting the certificate `stem` provisioning wrote,
/// sending `token` when given.
fn presenting(dir: &Path, stem: &str, token: Option<&str>) -> permguard_client::tls::TlsOptions {
    let tls = dir.join("tls");
    permguard_client::tls::TlsOptions {
        ca_file: Some(tls.join("ca.pem")),
        cert_file: Some(tls.join(format!("{stem}.pem"))),
        key_file: Some(tls.join(format!("{stem}.key"))),
        token: token.map(|token| permguard_client::tls::Credential::new(token.as_bytes().to_vec())),
        ..permguard_client::tls::TlsOptions::default()
    }
}

/// The developer's token for `resource`, asked with its certificate at the Authority Plane.
fn developer_toward(dir: &Path, authority: u16, resource: &str) -> String {
    permguard_client::authority::client(
        &format!("https://localhost:{authority}"),
        &presenting(dir, "developer", None),
        Box::new(permguard_client::narrate::Silent),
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
        Box::new(permguard_client::narrate::Silent),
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

#[cfg(unix)]
#[test]
fn sec_018_two_data_planes_of_one_host_each_mirror_and_record_from_their_own_cluster() {
    let scratch = Scratch::new("two-data-planes-clusters");
    let (first, second, member) = (
        scratch.volume("billing"),
        scratch.volume("payments"),
        scratch.volume("data-planes"),
    );
    let (platform, authority) = (hosts::free_port(), hosts::free_port());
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
    let billing_config = |control: bool| {
        format!(
            "{}authorityPlane:\n  public:\n    {}\n{}",
            hosts::host_config(
                clusters[0].operations,
                control.then_some(billing_peer),
                if control {
                    "[platform, authority, control]"
                } else {
                    "[platform, authority]"
                },
                &support::platform(platform, &authority_url, &support::SHARED)
            ),
            hosts::public(authority, "authority-plane", "none", "    "),
            if control {
                format!(
                    "controlPlane:\n{}",
                    hosts::control_plane("billing", clusters[0].port)
                )
            } else {
                String::new()
            }
        )
    };
    std::fs::write(first.join("config.yml"), billing_config(false)).expect("written");
    hosts::start(&first).stop();
    hosts::attest(&first, &first, "billing", BILLING);
    std::fs::write(first.join("config.yml"), billing_config(true)).expect("written");
    let _billing = hosts::start(&first);
    hosts::share_authority(&first, &second);
    hosts::attest(&first, &second, "payments", PAYMENTS);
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
            hosts::control_plane("payments", clusters[1].port),
        ),
    )
    .expect("written");
    let _payments = hosts::start(&second);
    let cli = Cli {
        first: first.clone(),
        platform,
    };
    let logs = [first.as_path(), second.as_path(), member.as_path()];

    for cluster in &mut clusters {
        // The rights of the specification's table, each Data Plane toward its own Control Plane
        // on both Plane trees.
        cli.rights(
            &format!("{PREFIX}/host/"),
            cluster.control,
            &["hosts.enroll@plane/control/*"],
        );
        cli.rights(
            cluster.data_plane,
            cluster.control,
            &[
                "data-plane-member@plane/control/tenant/application/profile/native/*",
                "data-plane-member@plane/data/tenant/application/profile/native/*",
            ],
        );
        cli.rights(
            ADMINISTRATOR,
            cluster.control,
            &[
                "zone-manager@plane/control/*",
                "ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*",
                "membership-manager,membership.read@plane/control/tenant/application/*",
                "membership-manager,membership.read@plane/data/tenant/application/*",
            ],
        );
        // A zone and a ledger, the example's policies pushed into it through a workspace remote
        // named by the Control Plane's identifier and proved at first contact.
        let mut created = cli.toward(cluster.control, cluster.port, &["zones", "create", "main"]);
        hosts::wait_until(&logs, "the zone created", || {
            if created.status == 0 || !created.said.contains("503") {
                return true;
            }
            created = cli.toward(cluster.control, cluster.port, &["zones", "create", "main"]);
            false
        });
        assert_eq!(created.status, 0, "{}", created.said);
        cluster.zone = created.report["zone"]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("the zone's id")
            .to_owned();
        let created = cli.toward(
            cluster.control,
            cluster.port,
            &["ledgers", "create", "policies", "--zone", "main"],
        );
        assert_eq!(created.status, 0, "{}", created.said);
        cluster.ledger = created.report["ledger"]["id"]
            .as_str()
            .or_else(|| created.report["id"].as_str())
            .expect("the ledger's id")
            .to_owned();
        let workspace = scratch.0.join(format!("workspace-{}", cluster.port));
        std::fs::create_dir_all(&workspace).expect("the workspace");
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/basics");
        for file in files(&example) {
            let to = workspace.join(&file);
            std::fs::create_dir_all(to.parent().expect("a parent")).expect("created");
            std::fs::copy(example.join(&file), to).expect("copied");
        }
        let at = workspace.display().to_string();
        let url = format!("https://localhost:{}", cluster.port);
        let identity = hosts::identity_of(&cluster.volume);
        cli.ok(&["-w", &at, "init"]);
        cli.ok(&[
            "-w",
            &at,
            "remote",
            "add",
            "origin",
            cluster.control,
            "--url",
            &url,
            "--identity",
            &identity,
        ]);
        cli.ok(&[
            "-w",
            &at,
            "checkout",
            "origin/tenants/application/profile/native/zones/main/ledgers/policies",
        ]);
        cli.ok(&["-w", &at, "apply", "-m", "the example's policies"]);

        // Its Data Plane mirrors the zone over the control tree, and gets the zone's keys over
        // the data tree, as the specification's two memberships do.
        let zone = format!(
            "plane/control/tenant/application/profile/native/zone/{}/*",
            cluster.zone
        );
        let keys = format!(
            "plane/data/tenant/application/profile/native/zone/{}",
            cluster.zone
        );
        let ledger = format!("{keys}/ledger/{}", cluster.ledger);
        for (tree, tasks) in [
            (
                "control",
                vec![("policy-mirror", "policy.mirror", zone.as_str(), "policy")],
            ),
            (
                "data",
                vec![
                    (
                        "zone-pseudonyms",
                        "zone.secrets",
                        &*format!("{keys}/*"),
                        permguard_core::domains::kdf::AUDIT_PSEUDONYM,
                    ),
                    (
                        "ledger-tags",
                        "zone.secrets",
                        ledger.as_str(),
                        permguard_core::domains::kdf::DECISION_COMMITMENT,
                    ),
                ],
            ),
        ] {
            let file = scratch.0.join(format!("{}-{tree}.json", cluster.port));
            hosts::tasks(&file, &tasks);
            let selector = format!("plane/{tree}/tenant/application/profile/native/*");
            let granted = cli.host(
                cluster.operations,
                &[
                    "host",
                    "members",
                    "grants",
                    "--space",
                    cluster.control,
                    "create",
                    "--prefix",
                    cluster.data_plane,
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
        }
    }

    // The Data Planes' Host, under the same authority: each space follows its own Control Plane.
    hosts::share_authority(&first, &member);
    hosts::attest(&first, &member, "billing-dp-01", BILLING_DP);
    hosts::attest(&first, &member, "payments-dp-01", PAYMENTS_DP);
    std::fs::write(
        member.join("config.yml"),
        format!(
            "{}dataPlane:\n{}{}",
            hosts::host_config(
                hosts::free_port(),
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
        let refused = decided(
            &first,
            cluster.data_port,
            &token,
            &other.zone,
            &other.ledger,
        )
        .expect_err("the other cluster's ledger");
        assert!(
            refused.starts_with("forbidden") || refused.starts_with("not_found"),
            "{}: {refused}",
            cluster.data_plane
        );
    }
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
