// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Workspace remotes, named by the Control Plane's identifier and proved at first contact
//! (`req1-iam-community.md` Workspace remotes, Resolution, Who the server is; SEC-021, SEC-048).
//!
//! The Control Plane here answers `GET /control-plane/v1/ring-statement?challenge=` with a Host
//! presentation, a `control.attest` ring statement and the first-contact proof, signed by an
//! attestation a test CA issued. The Authority Plane publishes its key sets and that CA as the
//! authority of `permguard://localhost/global/local/`, and is reached proving its own attestation
//! under the anchor the CLI is given, `--platform-anchor`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use permguard_core::TlsSettings;
use permguard_host::authz::published::PublishedAuthority;
use permguard_host::authz::testing::{TestAuthority, TestIdentity};
use permguard_host::first_contact;
use permguard_host::x509::testing::Ca;
use serde_json::Value;

const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
const BILLING: &str = "permguard://localhost/global/local/control-plane/billing";
const PAYMENTS: &str = "permguard://localhost/global/local/control-plane/payments";

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-cli-remotes-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

fn pem_of(der: &[u8]) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// An attestation of `identifier` the CA issued, served under `localhost`: its certificate and
/// key files under `dir`, named `name`.
fn attestation(ca: &Ca, dir: &Path, name: &str, identifier: &str) -> (PathBuf, PathBuf) {
    let (der, key) = ca.attest_server(identifier, &["localhost"]);
    let (certificate, key_file) = (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    );
    std::fs::write(&certificate, pem_of(&der)).expect("written");
    std::fs::write(&key_file, key.serialize_pem()).expect("written");
    (certificate, key_file)
}

/// Serves `router` over TLS with the certificate and key given, on a runtime of its own.
fn serve(router: Router, certificate: &Path, key: &Path) -> std::net::SocketAddr {
    let settings = TlsSettings::new(certificate, key);
    let (bound, address) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async move {
            let surface = permguard_transport::Surface::listener("fake", "127.0.0.1:0", router)
                .tls(Some(&settings))
                .start()
                .await
                .expect("binds");
            bound.send(surface.address()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    address.recv().expect("started")
}

/// The Authority Plane: its key sets, and the CA published as the authority of every workload of
/// `permguard://localhost/global/local/`, reached under its attestation of [`AUTHORITY_PLANE`].
fn authority_plane(ca: &Ca, dir: &Path) -> String {
    let authority = Arc::new(TestAuthority::new());
    let published = authority.authorities(
        1,
        permguard_core::time::unix_now(),
        vec![PublishedAuthority {
            owner: "platform".to_owned(),
            id: "local".to_owned(),
            state: "active".to_owned(),
            format: "x509".to_owned(),
            anchors: vec![ca.pem()],
            crl: None,
            prefixes: vec!["permguard://localhost/global/local/".to_owned()],
        }],
    );
    let keys = authority.key_set().to_string();
    let router = Router::new()
        .route(
            "/authority/v1/keys",
            get(move || {
                let keys = keys.clone();
                async move { ([("content-type", "application/json")], keys) }
            }),
        )
        .route(
            "/authority/v1/authorities",
            get(move || {
                let published = published.clone();
                async move { published }
            }),
        );
    let (certificate, key) = attestation(ca, dir, "authority-plane", AUTHORITY_PLANE);
    format!(
        "https://localhost:{}",
        serve(router, &certificate, &key).port()
    )
}

/// A Control Plane served under a certificate `ca` issued, whose first-contact proof is signed by
/// the attestation of `proves` `attesting` issued: its address, and the fingerprint of the Host
/// identity it presents.
fn control_plane(ca: &Ca, attesting: &Ca, dir: &Path, proves: &str) -> (String, String) {
    let identity = TestIdentity::new(9);
    let ring_key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3; 32]).expect("a key");
    let presentation = identity.presentation();
    let statement = identity.statement(permguard_host::keys::ring::CONTROL_ATTEST, 1, &[&ring_key]);
    let fingerprint = permguard_client::verify::verify_anchor(
        &presentation,
        &statement,
        None,
        permguard_core::time::unix_now(),
    )
    .expect("the Host's ring verifies")
    .first_fingerprint;
    let (certificate, key) = attestation(ca, dir, "control-plane", proves);
    let (attested, attested_key) = attestation(attesting, dir, "control-plane-proof", proves);
    let (chain_pem, key_pem) = (
        std::fs::read(&attested).expect("read"),
        std::fs::read(&attested_key).expect("read"),
    );
    let proves = proves.to_owned();
    let host_identity = fingerprint.clone();
    let router = Router::new().route(
        "/control-plane/v1/ring-statement",
        get(
            move |axum::extract::RawQuery(query): axum::extract::RawQuery| {
                use base64::Engine as _;
                let encode =
                    |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
                let challenge = query
                    .as_deref()
                    .and_then(|query| query.strip_prefix("challenge="))
                    .unwrap_or_default()
                    .to_owned();
                let proof = first_contact::sign(
                    &chain_pem,
                    &key_pem,
                    &first_contact::Claims {
                        challenge,
                        identifier: proves.clone(),
                        host_identity: host_identity.clone(),
                        key_ring: first_contact::ring_digest(&statement),
                    },
                )
                .expect("signed");
                let answer = serde_json::json!({
                    "presentation": encode(&presentation),
                    "statement": encode(&statement),
                    "proof": proof,
                })
                .to_string();
                async move { ([("content-type", "application/json")], answer) }
            },
        ),
    );
    // The catalog answers no ledger: a checkout, once the remote is proved, asks it by tenant.
    let router = router.fallback(|uri: axum::http::Uri| async move {
        (
            axum::http::StatusCode::NOT_FOUND,
            [("content-type", "application/json")],
            serde_json::json!({
                "class": "not_found",
                "code": "not_found",
                "message": format!("nothing at {uri}"),
            })
            .to_string(),
        )
    });
    let address = serve(router, &certificate, &key);
    (format!("https://localhost:{}", address.port()), fingerprint)
}

/// The CLI in `workdir`, the CA trusted for every DNS certificate here.
fn cli(workdir: &Path, ca: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
        .arg("-w")
        .arg(workdir)
        .args(["-o", "json", "--tls-ca-file"])
        .arg(ca)
        .args(args)
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the CLI runs")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A workspace in `dir`, and the CA, its anchor file, and the Authority Plane.
struct Lab {
    dir: PathBuf,
    workspace: PathBuf,
    ca: Ca,
    anchor: PathBuf,
    authority: String,
}

impl Lab {
    fn new(tag: &str) -> Self {
        let dir = scratch(tag);
        let ca = Ca::new("local", None);
        let anchor = dir.join("anchor.pem");
        std::fs::write(&anchor, ca.pem()).expect("the anchor");
        let authority = authority_plane(&ca, &dir);
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).expect("created");
        let lab = Self {
            dir,
            workspace,
            ca,
            anchor,
            authority,
        };
        let init = lab.run(&["init", "remotes"]);
        assert!(init.status.success(), "{}", stderr(&init));
        lab
    }

    fn run(&self, args: &[&str]) -> Output {
        cli(&self.workspace, &self.anchor, args)
    }

    /// `args`, with the anchor and the Authority Plane the proof is checked under.
    fn proving(&self, args: &[&str]) -> Output {
        let mut full = vec![
            "--platform-anchor",
            self.anchor.to_str().unwrap(),
            "--authority-endpoint",
            &self.authority,
        ];
        full.extend_from_slice(args);
        self.run(&full)
    }

    fn remotes(&self) -> Value {
        let listed = self.run(&["remote", "list"]);
        assert!(listed.status.success(), "{}", stderr(&listed));
        serde_json::from_slice(&listed.stdout).expect("JSON")
    }
}

/// SEC-021: a remote whose proof names the identifier named is remembered by that identifier,
/// its `--url` and the Host identity pinned; its address said where, never who.
#[test]
fn sec_021_a_remote_is_remembered_once_it_proves_the_identifier_named() {
    let lab = Lab::new("proved");
    let (url, fingerprint) = control_plane(&lab.ca, &lab.ca, &lab.dir, BILLING);
    let added = lab.proving(&[
        "remote",
        "add",
        "origin",
        BILLING,
        "--url",
        &url,
        "--identity",
        &fingerprint,
    ]);
    assert!(added.status.success(), "{}", stderr(&added));
    let added: Value = serde_json::from_slice(&added.stdout).expect("JSON");
    assert_eq!(added["identifier"], BILLING, "{added}");
    let listed = lab.remotes();
    assert_eq!(listed["remotes"][0]["identifier"], BILLING, "{listed}");
    assert_eq!(listed["remotes"][0]["url"], url.as_str(), "{listed}");
    assert_eq!(
        listed["remotes"][0]["identity"],
        fingerprint.as_str(),
        "{listed}"
    );

    // `origin/…` stands for the identifier it was added with: the checkout proves it again, under
    // its pin, then asks the catalog for the ledger by its tenant, which this one does not hold.
    let checkout = lab.proving(&[
        "checkout",
        "origin/tenants/application/profile/native/zones/delivery/ledgers/release",
    ]);
    let failure: Value = serde_json::from_slice(&checkout.stderr).expect("a JSON refusal");
    assert_eq!(failure["code"], "not_found", "{failure}");
    assert!(
        failure["message"]
            .as_str()
            .unwrap_or_default()
            .contains("/catalog/v1/zones/delivery/ledgers/release?tenant=application"),
        "the ledger is asked under its tenant: {failure}"
    );
}

/// SEC-021: a CLI never accepts a Plane other than the identifier it named: a remote whose proof
/// names another identifier is refused, `identity_mismatch`, whatever answered at its address,
/// and nothing is remembered.
#[test]
fn sec_021_a_remote_whose_proof_names_another_identifier_is_refused() {
    let lab = Lab::new("another");
    let (url, fingerprint) = control_plane(&lab.ca, &lab.ca, &lab.dir, PAYMENTS);
    let refused = lab.proving(&[
        "remote",
        "add",
        "origin",
        BILLING,
        "--url",
        &url,
        "--identity",
        &fingerprint,
    ]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    let failure: Value = serde_json::from_slice(&refused.stderr).expect("a JSON refusal");
    assert_eq!(failure["code"], "identity_mismatch", "{failure}");
    assert!(
        failure["message"]
            .as_str()
            .unwrap_or_default()
            .contains(PAYMENTS),
        "{failure}"
    );
    assert_eq!(lab.remotes()["remotes"], serde_json::json!([]));

    // A clone of a ledger of billing, at the address payments answers, is refused the same way,
    // and creates nothing.
    let target = lab.dir.join("clone");
    let reference =
        format!("{BILLING}/tenants/application/profile/native/zones/delivery/ledgers/release");
    let cloned = lab.proving(&[
        "--accept-identity",
        &fingerprint,
        "clone",
        &reference,
        target.to_str().unwrap(),
        "--url",
        &url,
    ]);
    assert_eq!(cloned.status.code(), Some(64), "{}", stderr(&cloned));
    assert!(
        stderr(&cloned).contains("identity_mismatch"),
        "{}",
        stderr(&cloned)
    );
    assert!(!target.exists(), "nothing is created");
}

/// SEC-021: an attestation a CA the Authority Plane does not publish signed proves nothing, and
/// without `auth.client.platform_anchor` no proof can be checked: every remote is refused.
#[test]
fn sec_021_a_proof_outside_the_published_authorities_or_without_the_anchor_is_refused() {
    let lab = Lab::new("unpublished");
    let elsewhere = Ca::new("elsewhere", None);
    let (url, fingerprint) = control_plane(&lab.ca, &elsewhere, &lab.dir, BILLING);
    let refused = lab.proving(&[
        "remote",
        "add",
        "origin",
        BILLING,
        "--url",
        &url,
        "--identity",
        &fingerprint,
    ]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("identity_mismatch"),
        "{}",
        stderr(&refused)
    );

    let (url, fingerprint) = control_plane(&lab.ca, &lab.ca, &lab.dir, BILLING);
    let unanchored = lab.run(&[
        "--authority-endpoint",
        &lab.authority,
        "remote",
        "add",
        "origin",
        BILLING,
        "--url",
        &url,
        "--identity",
        &fingerprint,
    ]);
    assert_eq!(
        unanchored.status.code(),
        Some(64),
        "{}",
        stderr(&unanchored)
    );
    assert!(
        stderr(&unanchored).contains("auth.client.platform_anchor is not configured"),
        "{}",
        stderr(&unanchored)
    );
    assert_eq!(lab.remotes()["remotes"], serde_json::json!([]));
}

/// SEC-048: a reference has one canonical native form; another profile, none where a zone
/// follows, and `profile/*` are refused `invalid_argument` by `clone` and `checkout`, never read
/// as native, and today's forms are refused with the target form.
#[test]
fn sec_048_a_reference_in_another_profile_or_none_is_refused() {
    let lab = Lab::new("profile");
    for reference in [
        format!("{BILLING}/tenants/application/profile/iam/zones/delivery/ledgers/release"),
        format!("{BILLING}/tenants/application/zones/delivery/ledgers/release"),
        format!("{BILLING}/tenants/application/profile/*/zones/delivery/ledgers/release"),
        format!("{BILLING}/tenants/application/profile/native/zones/delivery"),
        "origin/delivery/release".to_owned(),
    ] {
        for verb in ["clone", "checkout"] {
            let output = lab.proving(&[verb, &reference]);
            assert_eq!(
                output.status.code(),
                Some(64),
                "{verb} {reference}: {}",
                stderr(&output)
            );
            let failure: Value = serde_json::from_slice(&output.stderr).expect("a JSON refusal");
            assert_eq!(
                failure["code"], "invalid_argument",
                "{verb} {reference}: {failure}"
            );
            assert!(
                failure["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("profile/native/zones/<zone>/ledgers/<ledger>"),
                "{verb} {reference}: {failure}"
            );
        }
    }
    // Today's `remote add <name> <url>` is refused with the target form, before any contact.
    let today = lab.run(&["remote", "add", "origin", "https://localhost:6443"]);
    assert_eq!(today.status.code(), Some(64), "{}", stderr(&today));
    assert!(
        stderr(&today).contains("remote add origin <identifier> [--url <url>]"),
        "{}",
        stderr(&today)
    );
    assert_eq!(lab.remotes()["remotes"], serde_json::json!([]));
}
