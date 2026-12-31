// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Workspace remotes, named by the Control Plane's identifier and proved at first contact
//! (`req1-iam-community.md` Workspace remotes, Resolution, Who the server is; SEC-021, SEC-048).
//!
//! The Control Plane here answers `GET /control-plane/v1/ring-statement?challenge=` with a Host
//! presentation, a `control.attest` ring statement and the first-contact proof, signed by a
//! credential a test CA issued. The Authority Plane publishes its key sets and that CA as the
//! authority of `permguard://cluster.local/global/local-region/`, and is reached proving its own credential
//! under the anchor the CLI is given, `--platform-anchor`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::routing::get;
use permguard_authority_contract::published::{
    IdentityState, PublishedIdentity, PublishedIdentitySource, SourceKind, SourceState,
};
use permguard_client::v1 as proto;
use permguard_client::v1::git_like_store_server::{GitLikeStore, GitLikeStoreServer};
use permguard_core::TlsSettings;
use permguard_host::authz::testing::{TestAuthority, TestIdentity};
use permguard_host::first_contact;
use permguard_host_core::x509::testing::Ca;
use serde_json::Value;

const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
const PLATFORM_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/platform-plane";
const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";
const PAYMENTS: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/payments";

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

/// A credential of `identifier` the CA issued, served under `localhost`: its certificate and
/// key files under `dir`, named `name`.
fn credential(ca: &Ca, dir: &Path, name: &str, identifier: &str) -> (PathBuf, PathBuf) {
    let (der, key) = ca.issue_server(identifier, &["localhost"]);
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

/// Every request the stubs here received, in order: who received it, its path, and
/// the `authorization` and `dpop` headers it carried.
type Log = Arc<Mutex<Vec<Received>>>;

#[derive(Debug, Clone)]
struct Received {
    by: &'static str,
    path: String,
    authorization: Option<String>,
    dpop: Option<String>,
}

/// `router`, each request it receives recorded in `log` as received by `by`.
fn recorded(router: Router, by: &'static str, log: Log) -> Router {
    router.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let log = Arc::clone(&log);
            let header = |name: &str| {
                request
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(ToOwned::to_owned)
            };
            let received = Received {
                by,
                path: request.uri().path().to_owned(),
                authorization: header("authorization"),
                dpop: header("dpop"),
            };
            log.lock().unwrap().push(received);
            async move { next.run(request).await }
        },
    ))
}

/// The Authority Plane: its key sets, and the CA published as the authority of every workload of
/// `permguard://cluster.local/global/local-region/`, reached under its credential of [`AUTHORITY_PLANE`];
/// every request it receives recorded in `log`.
fn authority_plane(ca: &Ca, dir: &Path, log: Log) -> String {
    let authority = Arc::new(TestAuthority::new());
    let published = authority.identity_sources(
        1,
        permguard_core::time::unix_now(),
        vec![PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            tenant: "platform".to_owned(),
            name: "local".to_owned(),
            kind: SourceKind::X509,
            state: SourceState::Active,
            anchors: vec![ca.pem()],
            crls: Vec::new(),
            trust_domain: None,
            bundle: None,
            map: Vec::new(),
            identities: vec![PublishedIdentity {
                identifier: "permguard://cluster.local/global/local-region/".to_owned(),
                subject: None,
                state: IdentityState::Active,
            }],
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
            "/authority/v1/identity-sources",
            get(move || {
                let published = published.clone();
                async move { published }
            }),
        );
    let (certificate, key) = credential(ca, dir, "authority-plane", AUTHORITY_PLANE);
    let router = recorded(router, "authority-plane", log);
    format!(
        "https://localhost:{}",
        serve(router, &certificate, &key).port()
    )
}

/// What a Control Plane answers a first contact: its Host's presentation and `control.attest` ring
/// statement, and the proof of `proves` for the caller's challenge, signed by a credential
/// the CA `issuing` issued.
#[derive(Clone)]
struct Prover {
    presentation: Vec<u8>,
    statement: Vec<u8>,
    chain_pem: Vec<u8>,
    key_pem: Vec<u8>,
    proves: String,
    fingerprint: String,
}

impl Prover {
    fn new(issuing: &Ca, dir: &Path, proves: &str) -> Self {
        let identity = TestIdentity::new(9);
        let ring_key =
            ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3; 32]).expect("a key");
        let presentation = identity.presentation();
        let statement = identity.statement(
            permguard_host::keys::ring::testing::CONTROL_ATTEST,
            1,
            &[&ring_key],
        );
        let fingerprint = permguard_client::verify::verify_anchor(
            &presentation,
            &statement,
            None,
            permguard_core::time::unix_now(),
        )
        .expect("the Host's ring verifies")
        .first_fingerprint;
        let (certificate, key) = credential(issuing, dir, "control-plane-proof", proves);
        Self {
            presentation,
            statement,
            chain_pem: std::fs::read(&certificate).expect("read"),
            key_pem: std::fs::read(&key).expect("read"),
            proves: proves.to_owned(),
            fingerprint,
        }
    }

    /// The proof of the identifier for `challenge`.
    fn proof(&self, challenge: String) -> String {
        first_contact::sign(
            &self.chain_pem,
            &self.key_pem,
            &first_contact::Claims {
                challenge,
                identifier: self.proves.clone(),
                host_identity: self.fingerprint.clone(),
                key_ring: first_contact::ring_digest(&self.statement),
            },
        )
        .expect("signed")
    }

    /// `GET /control-plane/v1/ring-statement?challenge=`.
    fn router(self) -> Router {
        Router::new().route(
            "/control-plane/v1/ring-statement",
            get(
                move |axum::extract::RawQuery(query): axum::extract::RawQuery| {
                    use base64::Engine as _;
                    let encode = |bytes: &[u8]| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
                    };
                    let challenge = query
                        .as_deref()
                        .and_then(|query| query.strip_prefix("challenge="))
                        .unwrap_or_default()
                        .to_owned();
                    let answer = serde_json::json!({
                        "presentation": encode(&self.presentation),
                        "statement": encode(&self.statement),
                        "proof": self.proof(challenge),
                    })
                    .to_string();
                    async move { ([("content-type", "application/json")], answer) }
                },
            ),
        )
    }
}

/// The Platform Plane, proved as [`PLATFORM_PLANE`] under `ca`, its document naming the Authority
/// Plane at `authority`: where the CLI reads which Authority Plane a proof is checked under.
fn platform_plane(ca: &Ca, dir: &Path, authority: &str) -> String {
    use permguard_core::platform::{AuthorityPlane, SharedPlane};
    let id =
        |text: &str| permguard_core::identifier::PermguardId::parse(text).expect("an identifier");
    let shared = |text: &str| SharedPlane {
        identifier: id(text),
        peer: "https://localhost:5445".to_owned(),
        url: "https://localhost:9443".to_owned(),
        history: Vec::new(),
    };
    let record = permguard_host::platform::document::sealed(
        id(PLATFORM_PLANE),
        permguard_core::platform::development_infrastructure(),
        AuthorityPlane {
            identifier: id(AUTHORITY_PLANE),
            url: authority.to_owned(),
            issuer: authority.to_owned(),
        },
        shared("permguard://cluster.local/global/local-region/platform/audit-plane/default"),
        shared("permguard://cluster.local/global/local-region/platform/inventory-plane/default"),
    )
    .expect("a document");
    let document = permguard_host::platform::document::encode(&record).expect("encoded");
    let router = Router::new().route(
        permguard_host::platform::document::WELL_KNOWN_PATH,
        get(move || {
            let document = document.clone();
            async move { document }
        }),
    );
    let (certificate, key) = credential(ca, dir, "platform-plane", PLATFORM_PLANE);
    format!(
        "https://localhost:{}",
        serve(router, &certificate, &key).port()
    )
}

/// A Control Plane served under a certificate `ca` issued, whose first-contact proof is signed by
/// the credential of `proves` the CA `issuing` issued: its address, and the fingerprint of the Host
/// identity it presents.
fn control_plane(ca: &Ca, issuing: &Ca, dir: &Path, proves: &str) -> (String, String) {
    let prover = Prover::new(issuing, dir, proves);
    let fingerprint = prover.fingerprint.clone();
    let (certificate, key) = credential(ca, dir, "control-plane", proves);
    // The catalog answers no ledger: a checkout, once the remote is proved, asks it by tenant.
    let router = prover.router().fallback(|uri: axum::http::Uri| async move {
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

/// A workspace in `dir`, and the CA, its anchor file, and the Platform Plane naming the Authority
/// Plane.
struct Lab {
    dir: PathBuf,
    workspace: PathBuf,
    ca: Ca,
    anchor: PathBuf,
    /// What the Authority Plane received.
    log: Log,
    platform: String,
}

impl Lab {
    fn new(tag: &str) -> Self {
        let dir = scratch(tag);
        let ca = Ca::new("local", None);
        let anchor = dir.join("anchor.pem");
        std::fs::write(&anchor, ca.pem()).expect("the anchor");
        let log = Log::default();
        let authority = authority_plane(&ca, &dir, Arc::clone(&log));
        let platform = platform_plane(&ca, &dir, &authority);
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).expect("created");
        let lab = Self {
            dir,
            workspace,
            ca,
            anchor,
            log,
            platform,
        };
        let init = lab.run(&["init", "remotes"]);
        assert!(init.status.success(), "{}", stderr(&init));
        lab
    }

    fn run(&self, args: &[&str]) -> Output {
        cli(&self.workspace, &self.anchor, args)
    }

    /// `args`, with the anchor and the Platform Plane that names the Authority Plane the proof is
    /// checked under.
    fn proving(&self, args: &[&str]) -> Output {
        let mut full = vec![
            "--platform-anchor",
            self.anchor.to_str().unwrap(),
            "--platform-endpoint",
            &self.platform,
            "--platform",
            PLATFORM_PLANE,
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
        "origin/tenants/2000000000000077/profile/native/zones/delivery/ledgers/release",
    ]);
    let failure: Value = serde_json::from_slice(&checkout.stderr).expect("a JSON refusal");
    assert_eq!(failure["code"], "not_found", "{failure}");
    assert!(
        failure["message"]
            .as_str()
            .unwrap_or_default()
            .contains("/catalog/v1/zones/delivery/ledgers/release?tenant=2000000000000077"),
        "the ledger is asked under its tenant: {failure}"
    );
}

/// SEC-021, for a program that embeds the CLI: `permguard_cli::proof::first_contact` proves a
/// Control Plane under the Platform Plane's record and anchor, and answers the Host identity a
/// caller pins; a proof of another identifier is refused saying so, before the Platform Plane is
/// asked for anything.
#[test]
fn a_program_proves_a_control_plane_by_the_cli_s_first_contact() {
    use permguard_cli::proof::{Platform, Unproved, first_contact};
    use permguard_client::TlsOptions;
    use permguard_core::identifier::PermguardId;
    use permguard_peer_client::narrate::Silent;

    let lab = Lab::new("library");
    let anchor = Arc::new(
        permguard_host::authz::server::PlatformAnchor::read(&lab.anchor).expect("the anchor"),
    );
    let record = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(permguard_outbound::authority_refresh::fetch_platform(
            &lab.platform,
            &PermguardId::parse(PLATFORM_PLANE).expect("an identifier"),
            Arc::clone(&anchor),
        ))
        .expect("the platform record");
    let platform = || {
        Ok::<_, String>(Platform {
            record: record.clone(),
            anchor: Arc::clone(&anchor),
        })
    };
    let tls = TlsOptions {
        ca_file: Some(lab.anchor.clone()),
        ..TlsOptions::default()
    };
    let billing = PermguardId::parse(BILLING).expect("an identifier");

    let (url, fingerprint) = control_plane(&lab.ca, &lab.ca, &lab.dir, BILLING);
    let proved = first_contact(&url, &tls, &billing, Box::new(Silent), platform).expect("proved");
    assert_eq!(proved.identifier, billing);
    assert_eq!(proved.host_identity.first_fingerprint, fingerprint);

    let elsewhere = lab.dir.join("payments");
    std::fs::create_dir_all(&elsewhere).expect("created");
    let (url, _) = control_plane(&lab.ca, &lab.ca, &elsewhere, PAYMENTS);
    let mut asked = false;
    let refused = first_contact(&url, &tls, &billing, Box::new(Silent), || {
        asked = true;
        platform()
    })
    .expect_err("another Control Plane");
    assert!(matches!(refused, Unproved::Refused(_)), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        format!("the proof names `{PAYMENTS}`: whatever answered is another Control Plane")
    );
    assert!(
        !asked,
        "the Platform Plane is asked nothing for a proof that fails by itself"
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
        format!("{BILLING}/tenants/platform/profile/native/zones/delivery/ledgers/release");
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

/// SEC-021: a credential a CA the Authority Plane does not publish signed proves nothing, and
/// without `auth.client.platform_anchor` no proof can be checked: every remote is refused.
#[test]
fn sec_021_a_proof_outside_the_published_identity_sources_or_without_the_anchor_is_refused() {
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
        "--platform-endpoint",
        &lab.platform,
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
        format!("{BILLING}/tenants/platform/profile/iam/zones/delivery/ledgers/release"),
        format!("{BILLING}/tenants/platform/zones/delivery/ledgers/release"),
        format!("{BILLING}/tenants/platform/profile/*/zones/delivery/ledgers/release"),
        format!("{BILLING}/tenants/platform/profile/native/zones/delivery"),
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

/// The first contact over gRPC: `GetRingStatement` answered as the REST route answers it, and no
/// other call served.
#[derive(Clone)]
struct GrpcProver(Prover);

#[tonic::async_trait]
impl GitLikeStore for GrpcProver {
    async fn get_ref(
        &self,
        _: tonic::Request<proto::GetRefRequest>,
    ) -> Result<tonic::Response<proto::GetRefResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no ledger is held here"))
    }

    async fn negotiate_push(
        &self,
        _: tonic::Request<proto::NegotiatePushRequest>,
    ) -> Result<tonic::Response<proto::NegotiatePushResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no ledger is held here"))
    }

    async fn upload_objects(
        &self,
        _: tonic::Request<proto::UploadObjectsRequest>,
    ) -> Result<tonic::Response<proto::UploadObjectsResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no ledger is held here"))
    }

    async fn commit_push(
        &self,
        _: tonic::Request<proto::CommitPushRequest>,
    ) -> Result<tonic::Response<proto::CommitPushResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no ledger is held here"))
    }

    async fn negotiate_pull(
        &self,
        _: tonic::Request<proto::NegotiatePullRequest>,
    ) -> Result<tonic::Response<proto::NegotiatePullResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no ledger is held here"))
    }

    async fn fetch_objects(
        &self,
        _: tonic::Request<proto::FetchObjectsRequest>,
    ) -> Result<tonic::Response<proto::FetchObjectsResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no ledger is held here"))
    }

    async fn get_key_ring(
        &self,
        _: tonic::Request<proto::GetKeyRingRequest>,
    ) -> Result<tonic::Response<proto::GetKeyRingResponse>, tonic::Status> {
        Err(tonic::Status::not_found("no key ring is served here"))
    }

    async fn get_ring_statement(
        &self,
        request: tonic::Request<proto::GetRingStatementRequest>,
    ) -> Result<tonic::Response<proto::GetRingStatementResponse>, tonic::Status> {
        Ok(tonic::Response::new(proto::GetRingStatementResponse {
            presentation: self.0.presentation.clone(),
            statement: self.0.statement.clone(),
            proof: self.0.proof(request.into_inner().challenge),
        }))
    }
}

/// A Control Plane answering the first contact over REST and gRPC on one port, proving `proves`
/// under the lab's CA, every request it receives recorded in the lab's log; any other route is
/// refused `not_found`. Its port, and the fingerprint of the Host identity it presents.
fn recorded_control_plane(lab: &Lab, proves: &str) -> (u16, String) {
    let prover = Prover::new(&lab.ca, &lab.dir, proves);
    let fingerprint = prover.fingerprint.clone();
    let mut routes = tonic::service::RoutesBuilder::default();
    routes.add_service(GitLikeStoreServer::new(GrpcProver(prover.clone())));
    let router = prover
        .router()
        .merge(routes.routes().into_axum_router())
        .fallback(|uri: axum::http::Uri| async move {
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
    let (certificate, key) = credential(&lab.ca, &lab.dir, "control-plane", proves);
    let router = recorded(router, "control-plane", Arc::clone(&lab.log));
    (serve(router, &certificate, &key).port(), fingerprint)
}

/// SEC-021, `req1-iam-community.md` CL CLI ("checks the Plane's proof before sending anything
/// else") and Workspace remotes (Where, never who): the first contact carries no credential, no
/// `Authorization` header and no DPoP proof, and no token is asked before the proof is checked, on
/// both transports. A remote that proves another identifier never sees the workload's token,
/// nor is one asked for it; one that proves the identifier named gets its token asked only after.
#[test]
fn sec_021_an_unproved_remote_receives_no_credential_and_no_token_is_asked_before_its_proof() {
    for scheme in ["https", "grpcs"] {
        let lab = Lab::new(&format!("unproved-{scheme}"));
        let (certificate, key) = credential(
            &lab.ca,
            &lab.dir,
            "billing-workload",
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("0600");
        }
        let with_key = |args: &[&str]| {
            let mut full = vec![
                "--credential-cert",
                certificate.to_str().unwrap(),
                "--credential-key",
                key.to_str().unwrap(),
            ];
            full.extend_from_slice(args);
            lab.proving(&full)
        };
        let first_contacts = |log: &[Received]| -> Vec<Received> {
            log.iter()
                .filter(|received| {
                    received.path.contains("ring-statement")
                        || received.path.ends_with("/GetRingStatement")
                })
                .cloned()
                .collect()
        };

        // Another identifier answers: refused `identity_mismatch`, and it saw no credential. A
        // token asked before the proof would have stopped the command at the stub Authority
        // Plane's refusal instead.
        let (port, fingerprint) = recorded_control_plane(&lab, PAYMENTS);
        let url = format!("{scheme}://localhost:{port}");
        let refused = with_key(&[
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
            refused.status.code(),
            Some(64),
            "{scheme}: {}",
            stderr(&refused)
        );
        assert!(
            stderr(&refused).contains("identity_mismatch"),
            "{scheme}: {}",
            stderr(&refused)
        );
        // Its certificate names another identifier: refused in the handshake (D-883), so not
        // even the first contact is sent.
        let log = lab.log.lock().unwrap().clone();
        let contacts = first_contacts(&log);
        assert!(contacts.is_empty(), "{scheme}: {log:?}");
        assert!(
            log.iter().all(|received| received.by != "control-plane"
                || received.authorization.is_none() && received.dpop.is_none()),
            "{scheme}: the unproved remote received no credential at all: {log:?}"
        );
        lab.log.lock().unwrap().clear();

        // The identifier named answers: proved first, on a request with no credential; the token
        // for it is asked only after (the stub Authority Plane issues none, so the checkout stops
        // there).
        let (port, fingerprint) = recorded_control_plane(&lab, BILLING);
        let url = format!("{scheme}://localhost:{port}");
        let added = with_key(&[
            "remote",
            "add",
            "origin",
            BILLING,
            "--url",
            &url,
            "--identity",
            &fingerprint,
        ]);
        assert!(added.status.success(), "{scheme}: {}", stderr(&added));
        let checkout = with_key(&[
            "checkout",
            "origin/tenants/platform/profile/native/zones/delivery/ledgers/release",
        ]);
        // The stub Authority Plane refuses the token request (its listener authenticates no
        // caller), so the checkout stops when it asks the token, after the proof.
        assert!(
            stderr(&checkout).contains("the Authority Plane issued no token"),
            "{scheme}: the token is asked once proved: {}",
            stderr(&checkout)
        );
        let log = lab.log.lock().unwrap().clone();
        let contacts = first_contacts(&log);
        assert_eq!(
            contacts.len(),
            2,
            "{scheme}: `remote add`, then `checkout`: {log:?}"
        );
        assert!(
            log.iter().all(|received| received.by != "control-plane"
                || received.authorization.is_none() && received.dpop.is_none()),
            "{scheme}: no credential reached the Control Plane: {log:?}"
        );
        // The checkout's proof was checked whole, the published Identity Sources read, before the
        // token.
        let last_contact = log
            .iter()
            .rposition(|received| received.by == "control-plane")
            .expect("a first contact");
        assert!(
            log[last_contact..]
                .iter()
                .any(|received| received.path == "/authority/v1/identity-sources"),
            "{scheme}: the proof is checked before the token is asked: {log:?}"
        );
    }
}

/// `req1-iam-community.md` CLI (`inspect` "probes each configured Plane by identifier and
/// resolved address, and reports the identifier each proves"): a Control Plane whose proof names
/// the identifier configured is reported proving it; one whose proof names another is reported
/// unproved, `identity_mismatch`, and the command exits `64`, the operator's to fix.
#[test]
fn inspect_reports_the_identifier_each_control_plane_proves() {
    let lab = Lab::new("inspect");
    let inspected = |url: &str| {
        let output = lab.proving(&[
            "--control-plane",
            BILLING,
            "--control-endpoint",
            url,
            "inspect",
        ]);
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("a JSON report: {output:?}"));
        (output, report)
    };

    let (url, _) = control_plane(&lab.ca, &lab.ca, &lab.dir, BILLING);
    let control = |report: &Value| -> Value {
        report["planes"]
            .as_array()
            .and_then(|planes| planes.iter().find(|plane| plane["plane"] == "control"))
            .cloned()
            .unwrap_or_else(|| panic!("the Control Plane is probed: {report}"))
    };
    let (_, report) = inspected(&url);
    // The Platform Plane the lab names is probed first, by its identifier.
    assert_eq!(report["planes"][0]["plane"], "platform", "{report}");
    let plane = &control(&report);
    assert_eq!(plane["identifier"], BILLING, "{report}");
    assert_eq!(plane["proves"], BILLING, "{report}");
    assert!(plane["unproved"].is_null(), "{report}");

    let (url, _) = control_plane(&lab.ca, &lab.ca, &lab.dir, PAYMENTS);
    let (output, report) = inspected(&url);
    let plane = &control(&report);
    assert_eq!(plane["identifier"], BILLING, "{report}");
    assert!(plane["proves"].is_null(), "{report}");
    assert!(
        plane["unproved"]
            .as_str()
            .unwrap_or_default()
            .contains(PAYMENTS),
        "the identifier whatever answered proved: {report}"
    );
    assert_eq!(output.status.code(), Some(64), "{output:?}");
}
