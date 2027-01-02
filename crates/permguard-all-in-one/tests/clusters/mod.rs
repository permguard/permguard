// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of a Control Plane and the Data Plane that follows it share, each a server on a
//! volume of its own: a ledger with the example's policies, the grants that admit the Data Plane, and
//! a decision asked of it. [`followed`] runs the one server and answers for the two; [`kept`] reads
//! and rewrites what it keeps, on a volume and on `postgresql-s3`.

#![allow(dead_code)]

#[cfg(unix)]
pub mod followed;
#[cfg(unix)]
pub mod kept;

use std::path::Path;

use crate::support::hosts::{self, Cli, Scratch};

pub const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";
pub const PAYMENTS: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/payments";
pub const BILLING_DP: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01";
pub const DEVELOPER: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/developer";

/// A client trusting the volume's local CA, presenting the certificate `stem` provisioning wrote,
/// sending `token` when given.
pub fn presenting(dir: &Path, stem: &str, token: Option<&str>) -> permguard_client::TlsOptions {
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
pub fn developer_toward(dir: &Path, authority: u16, resource: &str) -> String {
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
pub fn decided(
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

/// Every file below `dir`, by its path relative to it.
pub fn files(dir: &Path) -> Vec<String> {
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
pub fn keeping_decisions(stem: &str, port: u16) -> String {
    format!(
        "{}\x20   decisions: {{ enabled: \"true\" }}\n",
        hosts::control_plane(stem, port)
    )
}

/// A zone `main` and a ledger `policies` of the Control Plane `control` at `port`, on `volume`, the
/// example's policies pushed into it through a workspace remote named by the Control Plane's
/// identifier and proved at first contact: their ids.
pub fn with_policies(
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
pub fn granted(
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
