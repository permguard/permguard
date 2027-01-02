// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every network command over `https` and over `grpcs`, against one fake plane serving both on
//! one TLS port (TC-1, owner decisions of 2026-10-10).
//!
//! The plane answers the same data on both transports: JSON over REST, the generated messages
//! over gRPC. Each command runs twice, once per scheme, and its report and exit status must be the
//! same once the endpoint itself is set aside. The operator's token travels as a bearer on every
//! request of both transports, and never appears in what the command prints.
//!
//! Pull, push and clone are covered at the client by the wire tests of
//! `permguard-client`, the Control Plane's NOTP routers being private (owner decision).
//! The Host facade of the client is run here against the real Operations API on its own listener.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::routing::{get, post};
use permguard_client::pdp_v1 as pdp;
use permguard_client::pdp_v1::policy_decision_point_server::{
    PolicyDecisionPoint, PolicyDecisionPointServer,
};
use permguard_client::v1 as proto;
use permguard_client::v1::control_plane_server::{ControlPlane, ControlPlaneServer};
use permguard_client::v1::decision_log_server::{DecisionLog, DecisionLogServer};
use permguard_client::v1::event_log_server::{EventLog, EventLogServer};
use permguard_client::v1::zone_catalog_server::{ZoneCatalog, ZoneCatalogServer};
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_core::{ClientAuth, TlsSettings};
use serde_json::Value;
use tonic::{Request, Response, Status};

const TOKEN: &str = "op-token-0123456789abcdef";
const DECISION: &str = r#"{"kind":"decision","seq":1,"id":"d-1","at":"2026-01-01T00:00:00Z"}"#;
const EVENT: &str = r#"{"kind":"request","seq":1,"id":"e-1","at":"2026-01-01T00:00:00Z"}"#;
const DISCOVERY: &str = r#"{"plane":"control-plane","transports":{"http":true,"grpc":true}}"#;

/// The binary, naming the Planes every command toward one names, by identifier
/// (`req1-iam-community.md` CLI): the development ones; each test reaches them at the endpoint it
/// gives.
fn permguard() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
    command
        .env(
            "PERMGUARD_CONTROL_PLANE",
            "permguard://cluster.local/global/local-region/platform/control-plane/default",
        )
        .env(
            "PERMGUARD_DATA_PLANE",
            "permguard://cluster.local/global/local-region/platform/data-plane/default",
        );
    command
}

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-cli-transports-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// A certificate authority and the certificate of `localhost` it signed, written under `dir`.
struct Pki {
    authority: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
    /// The Data Plane's certificate, its key beside it as `data-server.key`: the fake plane serves
    /// it on a listener of its own, the Data Plane the CLI proves.
    #[allow(dead_code)]
    data_certificate: PathBuf,
    /// An operator's client certificate the same authority signed, and its key's PEM.
    client_certificate: PathBuf,
    client_key_pem: String,
    /// The operator's certificate past its dates, for the same key.
    expired_client: PathBuf,
}

fn pki(dir: &Path) -> Pki {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let authority = params.self_signed(&authority_key).expect("self-signed");
    let issuer = rcgen::Issuer::from_params(&params, &authority_key);
    // Each Plane's server certificate is its credential: its one URI SAN is the identifier the
    // CLI expects, beside the DNS name it dials (`req1-iam-community.md` Who the server is).
    let plane = |identifier: &str| {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("parameters");
        params
            .subject_alt_names
            .push(rcgen::SanType::URI(identifier.try_into().expect("a URI")));
        // And the loopback address, for a test that dials it rather than `localhost`.
        params.subject_alt_names.push(rcgen::SanType::IpAddress(
            std::net::Ipv4Addr::LOCALHOST.into(),
        ));
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let signed = params.signed_by(&key, &issuer).expect("signed");
        (signed, key)
    };
    let (signed, server_key) =
        plane("permguard://cluster.local/global/local-region/platform/control-plane/default");
    let (data_signed, data_key) =
        plane("permguard://cluster.local/global/local-region/platform/data-plane/default");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("written");
        path
    };
    // The operator's credential: its one URI SAN is its identifier (`req1-iam-community.md`
    // Credential).
    let operator = |params: &mut rcgen::CertificateParams| {
        params.subject_alt_names = vec![rcgen::SanType::URI(
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/operator"
                .try_into()
                .expect("a URI"),
        )];
    };
    let mut client = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    operator(&mut client);
    let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let client_signed = client.signed_by(&client_key, &issuer).expect("signed");
    // The same operator's certificate, past its dates: what a `credential` listener refuses at
    // the handshake (BUG-0050).
    let mut expired = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    operator(&mut expired);
    expired.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let expired = expired.signed_by(&client_key, &issuer).expect("signed");
    Pki {
        authority: write("ca.pem", &authority.pem()),
        certificate: write("server.pem", &signed.pem()),
        key: write("server.key", &server_key.serialize_pem()),
        data_certificate: {
            write("data-server.key", &data_key.serialize_pem());
            write("data-server.pem", &data_signed.pem())
        },
        client_certificate: write("client.pem", &client_signed.pem()),
        client_key_pem: client_key.serialize_pem(),
        expired_client: write("expired.pem", &expired.pem()),
    }
}

/// Every `authorization` value the plane received, over either transport.
type Seen = Arc<Mutex<Vec<Option<String>>>>;

/// Serves `router` over TLS on a loopback port, on a runtime of its own; the address it bound.
fn serve(router: Router, pki: &Pki, seen: Seen) -> SocketAddr {
    serve_with(
        router,
        TlsSettings::new(&pki.certificate, &pki.key),
        seen,
        Arc::new(Bearers),
    )
}

/// The Data Plane's port of each fake plane served over TLS, by its Control Plane's port.
static DATA_PORTS: Mutex<Vec<(u16, u16)>> = Mutex::new(Vec::new());

/// `endpoint` of a fake plane, as the Data Plane is reached: its listener that serves the Data
/// Plane's certificate when it has one, the same address otherwise.
fn data_endpoint(endpoint: &str) -> String {
    let Some((base, port)) = endpoint.rsplit_once(':') else {
        return endpoint.to_owned();
    };
    let port: u16 = port.parse().unwrap_or_default();
    let data = DATA_PORTS
        .lock()
        .unwrap()
        .iter()
        .find(|(control, _)| *control == port)
        .map_or(port, |(_, data)| *data);
    format!("{base}:{data}")
}

/// Serves `router` under `settings`, `authenticator` deciding who each bearer is: over TLS, a
/// second listener serves the same router with the Data Plane's certificate (`data_endpoint`).
fn serve_with(
    router: Router,
    settings: impl Into<Option<TlsSettings>>,
    seen: Seen,
    authenticator: Arc<dyn permguard_core::authz::Authenticator>,
) -> SocketAddr {
    let settings = settings.into();
    let data = settings.as_ref().map(|settings| {
        TlsSettings::new(
            settings.certificate().with_file_name("data-server.pem"),
            settings.key().with_file_name("data-server.key"),
        )
        .with_client_auth(settings.client_auth())
    });
    let control = listen(
        router.clone(),
        settings,
        Arc::clone(&seen),
        Arc::clone(&authenticator),
    );
    if let Some(data) = data.filter(|data| data.certificate().exists()) {
        let data = listen(router, Some(data), seen, authenticator);
        DATA_PORTS
            .lock()
            .unwrap()
            .push((control.port(), data.port()));
    }
    control
}

/// Serves `router` under `settings` on a loopback port.
fn listen(
    router: Router,
    settings: Option<TlsSettings>,
    seen: Seen,
    authenticator: Arc<dyn permguard_core::authz::Authenticator>,
) -> SocketAddr {
    let (bound, address) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the plane's runtime starts");
        runtime.block_on(async move {
            let recorded = router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let seen = Arc::clone(&seen);
                    async move {
                        seen.lock().unwrap().push(
                            request
                                .headers()
                                .get("authorization")
                                .and_then(|value| value.to_str().ok())
                                .map(ToOwned::to_owned),
                        );
                        next.run(request).await
                    }
                },
            ));
            let surface =
                permguard_transport::Surface::listener("fake-plane", "127.0.0.1:0", recorded)
                    .tls(settings.as_ref())
                    .authenticator(Some(authenticator))
                    .start()
                    .await
                    .expect("the plane binds");
            bound.send(surface.address()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    address.recv().expect("the plane started")
}

/// A Platform Plane over TLS whose document names the Authority Plane at `authority`: what a
/// command that asks a token reads first.
fn serve_platform(pki: &Pki, authority: &str) -> SocketAddr {
    use permguard_core::platform::{AuthorityPlane, SharedPlane};
    use permguard_host::platform::document;
    let id = |path: &str| {
        permguard_core::identifier::PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/{path}"
        ))
        .expect("an identifier")
    };
    let shared = |path: &str| SharedPlane {
        identifier: id(path),
        peer: "https://localhost:5445".to_owned(),
        url: "https://localhost:9443".to_owned(),
        history: Vec::new(),
    };
    let record = document::sealed(
        id("platform-plane"),
        permguard_core::platform::development_infrastructure(),
        AuthorityPlane {
            identifier: id("authority-plane"),
            url: authority.to_owned(),
            issuer: authority.to_owned(),
        },
        shared("audit-plane/default"),
        shared("inventory-plane/default"),
    )
    .expect("a document");
    let published = document::encode(&record).expect("encoded");
    let router = Router::new().route(
        document::WELL_KNOWN_PATH,
        get(move || {
            let published = published.clone();
            async move { published }
        }),
    );
    let settings = TlsSettings::new(&pki.certificate, &pki.key);
    let (bound, address) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the plane's runtime starts");
        runtime.block_on(async move {
            let surface =
                permguard_transport::Surface::listener("platform-plane", "127.0.0.1:0", router)
                    .tls(Some(&settings))
                    .readable_by_anyone(vec![document::WELL_KNOWN_PATH.to_owned()])
                    .start()
                    .await
                    .expect("the plane binds");
            bound.send(surface.address()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    address.recv().expect("the plane started")
}

/// The fake plane: the same answers over REST and over gRPC.
#[derive(Clone, Default)]
struct Plane;

fn zone(id: &str, name: &str) -> proto::Zone {
    proto::Zone {
        id: id.into(),
        name: name.into(),
        tenant: "platform".into(),
        created_at: 1,
        updated_at: 1,
        revision: 1,
    }
}

fn ledger() -> proto::Ledger {
    proto::Ledger {
        serving_members: Vec::new(),
        id: "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1".into(),
        zone_id: "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1".into(),
        name: "main-ledger".into(),
        created_at: 1,
        updated_at: 1,
        default_ref: "main".into(),
        revision: 1,
        state: "active".into(),
        provenance: None,
        import_incomplete: false,
    }
}

/// A re-homed ledger its re-home has not filled (BUG-0390), as both transports answer it.
fn incomplete_ledger() -> proto::Ledger {
    proto::Ledger {
        id: "b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2".into(),
        name: "copy-crash".into(),
        provenance: Some(proto::LedgerProvenance {
            manifest_digest: "sha256:ef".into(),
            source_host_id: "09c509c509c509c509c509c509c509c5".into(),
            source_zone_id: "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9".into(),
            source_ledger_id: "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9".into(),
            exported_at: 1_790_000_000,
            heads: vec![proto::LedgerImportedHead {
                r#ref: "main".into(),
                head: "sha256:12".into(),
            }],
        }),
        import_incomplete: true,
        ..ledger()
    }
}

fn rest() -> Router {
    let zones = r#"{"zones":[{"id":"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1","name":"acme","tenant":"platform","created_at":1,"updated_at":1,"revision":1},{"id":"a2a2a2a2-a2a2-a2a2-a2a2-a2a2a2a2a2a2","name":"beta","tenant":"platform","created_at":1,"updated_at":1,"revision":1}],"next_page_token":""}"#;
    let ledgers = r#"[{"id":"b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1","zone_id":"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1","name":"main-ledger","default_ref":"main","created_at":1,"updated_at":1,"revision":1,"state":"active"},{"id":"b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2","zone_id":"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1","name":"copy-crash","default_ref":"main","created_at":1,"updated_at":1,"revision":1,"state":"active","provenance":{"manifest_digest":"sha256:ef","source_host_id":"09c509c509c509c509c509c509c509c5","source_zone_id":"a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9","source_ledger_id":"b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9","exported_at":1790000000,"heads":[{"ref":"main","head":"sha256:12"}]},"import_incomplete":true}]"#;
    let json = |body: String| {
        move || {
            let body = body.clone();
            async move { ([("content-type", "application/json")], body) }
        }
    };
    let page = |record: &str| {
        format!(r#"{{"records":[{record}],"next":"n-1","more":false,"high_watermark":"h-1"}}"#)
    };
    Router::new()
        .route("/catalog/v1/zones", get(json(zones.to_owned())))
        .route("/catalog/v1/zones/acme/ledgers", get(json(ledgers.to_owned())))
        .route(
            "/catalog/v1/zones/acme/ledgers/main-ledger",
            // The Control Plane's answer, with the members the Host's composition names; the
            // binding carries members a later server may add, which a client reads past.
            get(json(
                serde_json::json!({
                    "id": "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1", "zone_id": "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", "name": "main-ledger", "default_ref": "main",
                    "created_at": 1, "updated_at": 1, "revision": 1, "state": "active",
                    "provenance": {
                        "manifest_digest": "sha256:ef", "source_host_id": "09c509c509c509c509c509c509c509c5",
                        "source_zone_id": "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9", "source_ledger_id": "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9",
                        "exported_at": 1_790_000_000_u64,
                        "heads": [{"ref": "main", "head": "sha256:12"}]
                    },
                    "serving_members": [{
                        "host_id": "01a30000-0000-7000-8000-000000000001", "membership_id": "m-1", "task_id": "mirror",
                        "declared_assurance": "production",
                        "assurance_binding_status": {
                            "verdict": "accepted", "current": true, "policy_revision": "p-3",
                            "task_ids": ["mirror"],
                            "claims": [{"control": "key.storage", "class": "attested", "by": "verifier-1"}],
                            "appraised_by": "verifier-1", "issued_at": "2026-10-01T00:00:00Z",
                            "expires_at": "2027-01-01T00:00:00Z", "binding_digest": "sha256:cd"
                        },
                        "lease_state": "live", "last_session_at": "2026-10-25T10:00:00Z",
                        "progress": {
                            "report_seq": 7, "reported_at": "2026-10-25T09:59:00Z",
                            "received_at": "2026-10-25T10:00:00Z", "state": "serving",
                            "checkpoint_digest": "sha256:ab", "stale": false
                        }
                    }, {
                        "host_id": "02b40000-0000-7000-8000-000000000002", "membership_id": "m-2", "task_id": "mirror",
                        "declared_assurance": "development", "lease_state": "none"
                    }]
                })
                .to_string(),
            )),
        )
        .route(
            "/catalog/v1/zones/acme/ledgers/copy-crash",
            // A re-homed ledger its re-home has not filled (BUG-0390).
            get(json(
                serde_json::json!({
                    "id": "b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2", "zone_id": "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", "name": "copy-crash", "default_ref": "main",
                    "created_at": 1, "updated_at": 1, "revision": 1, "state": "active",
                    "provenance": {
                        "manifest_digest": "sha256:ef", "source_host_id": "09c509c509c509c509c509c509c509c5",
                        "source_zone_id": "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9", "source_ledger_id": "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9",
                        "exported_at": 1_790_000_000_u64,
                        "heads": [{"ref": "main", "head": "sha256:12"}]
                    },
                    "import_incomplete": true
                })
                .to_string(),
            )),
        )
        .route(
            "/catalog/v1/zones/acme/import",
            post(|body: String| async move {
                use base64::Engine as _;
                let sent: Value = serde_json::from_str(&body).expect("JSON");
                let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
                assert_eq!(sent["mode"], "re-home");
                assert_eq!(sent["name"], "copy");
                assert_eq!(sent["pin"], "sha256:pin");
                assert_eq!(sent["archive"], b64(ARCHIVE));
                assert_eq!(sent["bundle"]["manifest"], b64(b"bundle"));
                assert_eq!(sent["bundle"]["items"][0], b64(b"item"));
                let answer = serde_json::json!({
                    "mode": "re-home",
                    "manifest_digest": format!("sha256:{}", "cd".repeat(32)),
                    "source_host_id": "07".repeat(16),
                    "source_zone_id": "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9",
                    "ledgers": [{
                        "id": "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1", "zone_id": "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", "name": "copy", "default_ref": "main",
                        "created_at": 1, "updated_at": 1, "revision": 1, "state": "active",
                        "provenance": {
                            "manifest_digest": format!("sha256:{}", "cd".repeat(32)),
                            "source_host_id": "07".repeat(16),
                            "source_zone_id": "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9",
                            "source_ledger_id": "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9",
                            "exported_at": 1_800_000_000u64,
                        }
                    }],
                });
                ([("content-type", "application/json")], answer.to_string())
            }),
        )
        .route(
            "/catalog/v1/zones/acme/ledgers/main-ledger/export",
            post(|| async {
                use base64::Engine as _;
                let answer = exported();
                let body = serde_json::json!({
                    "archive": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&answer.archive),
                    "zone_id": answer.zone_id,
                    "bundle_digest": answer.bundle_digest,
                    "bundle_bytes": answer.bundle_bytes,
                    "exported_at": answer.exported_at,
                    "ledgers": [{"id": "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1", "name": "main-ledger", "refs": 1, "objects": 4, "statements": 1}],
                });
                ([("content-type", "application/json")], body.to_string())
            }),
        )
        .route(
            "/.well-known/server-configuration",
            get(json(DISCOVERY.to_owned())),
        )
        .route(
            "/version",
            get(json(
                r#"{"plane":"control-plane","product":"Permguard","version":"0.1.0","commit":"abc"}"#
                    .to_owned(),
            )),
        )
        .route("/health", get(json(r#"{"live":true,"ready":true}"#.to_owned())))
        .route(
            "/access/v1/evaluation",
            post(|body: axum::body::Bytes| async move { evaluation(&body) }),
        )
        .route(
            "/decisions/v1/zones/acme/ledgers/main-ledger/records",
            get({
                let held = page(DECISION);
                move |query: axum::extract::RawQuery| {
                    let held = held.clone();
                    async move { in_tenant(query.0.as_deref(), held) }
                }
            }),
        )
        // The Control Plane's answer for a ledger it does not hold (BUG-0127).
        .route(
            "/decisions/v1/zones/acme/ledgers/nosuch/records",
            get(|| async {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    [("content-type", "application/json")],
                    r#"{"class":"not_found","code":"scope_unknown","message":"no ledger `acme/nosuch`"}"#,
                )
            }),
        )
        .route(
            "/events/v1alpha1/zones/acme/ledgers/main-ledger/records",
            get({
                let held = page(EVENT);
                move |query: axum::extract::RawQuery| {
                    let held = held.clone();
                    async move { in_tenant(query.0.as_deref(), held) }
                }
            }),
        )
        .route(
            "/notp/v1/zones/a5a5a5a5-a5a5-a5a5-a5a5-a5a5a5a5a5a5/ledgers/b4b4b4b4-b4b4-b4b4-b4b4-b4b4b4b4b4b4/push/negotiate",
            post(|| async {
                (
                    [("content-type", "application/cbor")],
                    permguard_notp::NegotiatePushResponse {
                        missing: Vec::new(),
                        max_batch_bytes: 8 * 1024 * 1024,
                        max_batch_objects: 1000,
                        compression: None,
                        transfer_id: [0x7a; 16],
                        reservation: 3,
                        expiry: 1_800_000_000,
                    }
                    .encode()
                    .expect("it encodes"),
                )
            }),
        )
}

fn grpc() -> Router {
    let mut routes = tonic::service::RoutesBuilder::default();
    routes.add_service(ControlPlaneServer::new(Plane));
    routes.add_service(pdp::data_plane_server::DataPlaneServer::new(Plane));
    routes.add_service(ZoneCatalogServer::new(Plane));
    routes.add_service(PolicyDecisionPointServer::new(Plane));
    routes.add_service(DecisionLogServer::new(Plane));
    routes.add_service(EventLogServer::new(Plane));
    routes.routes().into_axum_router()
}

#[tonic::async_trait]
impl ControlPlane for Plane {
    async fn get_info(
        &self,
        _request: Request<proto::GetInfoRequest>,
    ) -> Result<Response<proto::GetInfoResponse>, Status> {
        Ok(Response::new(proto::GetInfoResponse {
            plane: "control-plane".into(),
            product: "Permguard".into(),
            version: "0.1.0".into(),
            commit: "abc".into(),
        }))
    }

    async fn get_health(
        &self,
        _request: Request<proto::GetHealthRequest>,
    ) -> Result<Response<proto::GetHealthResponse>, Status> {
        Ok(Response::new(proto::GetHealthResponse {
            live: true,
            ready: true,
            ..Default::default()
        }))
    }

    async fn get_server_configuration(
        &self,
        _request: Request<proto::GetServerConfigurationRequest>,
    ) -> Result<Response<proto::GetServerConfigurationResponse>, Status> {
        Ok(Response::new(proto::GetServerConfigurationResponse {
            document_json: DISCOVERY.into(),
        }))
    }

    async fn get_streams(
        &self,
        _request: Request<proto::GetStreamsRequest>,
    ) -> Result<Response<proto::GetStreamsResponse>, Status> {
        unserved()
    }
}

/// The data plane's own identity and health service: the same answers as `/version` and
/// `/health`, the fake being one process.
#[tonic::async_trait]
impl pdp::data_plane_server::DataPlane for Plane {
    async fn get_info(
        &self,
        _request: Request<pdp::GetInfoRequest>,
    ) -> Result<Response<pdp::GetInfoResponse>, Status> {
        Ok(Response::new(pdp::GetInfoResponse {
            plane: "control-plane".into(),
            product: "Permguard".into(),
            version: "0.1.0".into(),
            commit: "abc".into(),
        }))
    }

    async fn get_health(
        &self,
        _request: Request<pdp::GetHealthRequest>,
    ) -> Result<Response<pdp::GetHealthResponse>, Status> {
        Ok(Response::new(pdp::GetHealthResponse {
            live: true,
            ready: true,
            ..Default::default()
        }))
    }

    async fn get_server_configuration(
        &self,
        _request: Request<pdp::GetServerConfigurationRequest>,
    ) -> Result<Response<pdp::GetServerConfigurationResponse>, Status> {
        unserved()
    }

    async fn get_keys(
        &self,
        _request: Request<pdp::GetKeysRequest>,
    ) -> Result<Response<pdp::GetKeysResponse>, Status> {
        unserved()
    }

    async fn get_streams(
        &self,
        _request: Request<pdp::GetStreamsRequest>,
    ) -> Result<Response<pdp::GetStreamsResponse>, Status> {
        unserved()
    }
}

/// What the fake does not serve.
fn unserved<T>() -> Result<Response<T>, Status> {
    Err(Status::unimplemented("the fake plane does not serve this"))
}

#[tonic::async_trait]
impl ZoneCatalog for Plane {
    async fn create_zone(
        &self,
        _request: Request<proto::CreateZoneRequest>,
    ) -> Result<Response<proto::ZoneResponse>, Status> {
        unserved()
    }

    async fn list_zones(
        &self,
        _request: Request<proto::ListZonesRequest>,
    ) -> Result<Response<proto::ListZonesResponse>, Status> {
        Ok(Response::new(proto::ListZonesResponse {
            zones: vec![
                zone("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", "acme"),
                zone("a2a2a2a2-a2a2-a2a2-a2a2-a2a2a2a2a2a2", "beta"),
            ],
            next_page_token: String::new(),
        }))
    }

    async fn get_zone(
        &self,
        _request: Request<proto::GetZoneRequest>,
    ) -> Result<Response<proto::GetZoneResponse>, Status> {
        unserved()
    }

    async fn rename_zone(
        &self,
        _request: Request<proto::RenameZoneRequest>,
    ) -> Result<Response<proto::ZoneResponse>, Status> {
        unserved()
    }

    async fn delete_zone(
        &self,
        _request: Request<proto::DeleteZoneRequest>,
    ) -> Result<Response<proto::ZoneResponse>, Status> {
        unserved()
    }

    async fn create_ledger(
        &self,
        _request: Request<proto::CreateLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        unserved()
    }

    async fn list_ledgers(
        &self,
        _request: Request<proto::ListLedgersRequest>,
    ) -> Result<Response<proto::ListLedgersResponse>, Status> {
        Ok(Response::new(proto::ListLedgersResponse {
            ledgers: vec![ledger(), incomplete_ledger()],
        }))
    }

    async fn get_ledger(
        &self,
        request: Request<proto::GetLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        if request.get_ref().ledger == "copy-crash" {
            return Ok(Response::new(proto::LedgerResponse {
                ledger: Some(incomplete_ledger()),
            }));
        }
        Ok(Response::new(proto::LedgerResponse {
            ledger: Some(proto::Ledger {
                serving_members: vec![
                    proto::ServingMember {
                        host_id: "01a30000-0000-7000-8000-000000000001".into(),
                        membership_id: "m-1".into(),
                        task_id: "mirror".into(),
                        declared_assurance: "production".into(),
                        assurance_binding_status: Some(proto::ServingAssurance {
                            verdict: "accepted".into(),
                            current: true,
                            policy_revision: "p-3".into(),
                            claims: vec![proto::ServingClaim {
                                control: "key.storage".into(),
                                class: "attested".into(),
                                by: "verifier-1".into(),
                            }],
                            expires_at: "2027-01-01T00:00:00Z".into(),
                        }),
                        lease_state: "live".into(),
                        last_session_at: Some("2026-10-25T10:00:00Z".into()),
                        progress: Some(proto::ServingProgress {
                            report_seq: 7,
                            reported_at: "2026-10-25T09:59:00Z".into(),
                            received_at: "2026-10-25T10:00:00Z".into(),
                            state: Some("serving".into()),
                            checkpoint_digest: Some("sha256:ab".into()),
                            stale: false,
                        }),
                    },
                    proto::ServingMember {
                        host_id: "02b40000-0000-7000-8000-000000000002".into(),
                        membership_id: "m-2".into(),
                        task_id: "mirror".into(),
                        declared_assurance: "development".into(),
                        assurance_binding_status: None,
                        lease_state: "none".into(),
                        last_session_at: None,
                        progress: None,
                    },
                ],
                provenance: Some(proto::LedgerProvenance {
                    manifest_digest: "sha256:ef".into(),
                    source_host_id: "09c509c509c509c509c509c509c509c5".into(),
                    source_zone_id: "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9".into(),
                    source_ledger_id: "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9".into(),
                    exported_at: 1_790_000_000,
                    heads: vec![proto::LedgerImportedHead {
                        r#ref: "main".into(),
                        head: "sha256:12".into(),
                    }],
                }),
                ..ledger()
            }),
        }))
    }

    async fn rename_ledger(
        &self,
        _request: Request<proto::RenameLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        unserved()
    }

    async fn delete_ledger(
        &self,
        _request: Request<proto::DeleteLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        unserved()
    }

    async fn archive_ledger(
        &self,
        _request: Request<proto::ArchiveLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        unserved()
    }

    async fn restore_ledger(
        &self,
        _request: Request<proto::RestoreLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        unserved()
    }

    async fn export_ledger(
        &self,
        request: Request<proto::ExportLedgerRequest>,
    ) -> Result<Response<proto::ExportResponse>, Status> {
        let request = request.into_inner();
        assert_eq!(
            (request.zone.as_str(), request.ledger.as_str()),
            ("acme", "main-ledger")
        );
        Ok(Response::new(exported()))
    }

    async fn export_zone(
        &self,
        _request: Request<proto::ExportZoneRequest>,
    ) -> Result<Response<proto::ExportResponse>, Status> {
        unserved()
    }

    async fn import(
        &self,
        request: Request<proto::ImportRequest>,
    ) -> Result<Response<proto::ImportResponse>, Status> {
        let request = request.into_inner();
        assert_eq!(
            (
                request.zone.as_str(),
                request.mode.as_str(),
                request.name.as_str(),
                request.pin.as_str()
            ),
            ("acme", "re-home", "copy", "sha256:pin")
        );
        assert_eq!(request.archive, ARCHIVE);
        assert_eq!(request.bundle_manifest, b"bundle".to_vec());
        assert_eq!(request.bundle_items, vec![b"item".to_vec()]);
        Ok(Response::new(proto::ImportResponse {
            mode: "re-home".to_owned(),
            manifest_digest: format!("sha256:{}", "cd".repeat(32)),
            source_host_id: "07".repeat(16),
            source_zone_id: "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9".to_owned(),
            archive: None,
            ledgers: vec![proto::Ledger {
                name: "copy".to_owned(),
                provenance: Some(proto::LedgerProvenance {
                    manifest_digest: format!("sha256:{}", "cd".repeat(32)),
                    source_host_id: "07".repeat(16),
                    source_zone_id: "a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9".to_owned(),
                    source_ledger_id: "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9".to_owned(),
                    exported_at: 1_800_000_000,
                    heads: Vec::new(),
                }),
                ..ledger()
            }],
        }))
    }
}

/// What the fake answers an export: an archive of a few bytes, and what it binds.
fn exported() -> proto::ExportResponse {
    proto::ExportResponse {
        archive: ARCHIVE.to_vec(),
        zone_id: "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1".to_owned(),
        bundle_digest: format!("sha256:{}", "ab".repeat(32)),
        bundle_bytes: 3,
        exported_at: 1_800_000_000,
        ledgers: vec![proto::ExportedLedger {
            id: "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1".to_owned(),
            name: "main-ledger".to_owned(),
            refs: 1,
            objects: 4,
            statements: 1,
        }],
    }
}

/// The refusal the plane gives a stated empty profile (BUG-0012), the same on both transports.
const NO_SUCH_PROFILE: &str = "this ledger declares no profile `` (it declares: default, gateway)";

/// Whether a stated profile is empty: stated, and blank.
fn empty_profile(profile: Option<&str>) -> bool {
    profile.is_some_and(|profile| profile.trim().is_empty())
}

/// The fake's REST evaluation: a permit, or the plane's refusal of an empty profile.
/// A tenant the fake planes hold nothing of: a read or a decision naming it is answered as the
/// planes answer a zone that tenant does not hold.
const ELSEWHERE: &str = "2000000000000170";

/// A read's page, or the Control Plane's refusal of a scope its tenant does not hold.
fn in_tenant(
    query: Option<&str>,
    page: String,
) -> (
    axum::http::StatusCode,
    [(&'static str, &'static str); 1],
    String,
) {
    if query.is_some_and(|query| {
        query
            .split('&')
            .any(|pair| pair == format!("tenant={ELSEWHERE}"))
    }) {
        return (
            axum::http::StatusCode::NOT_FOUND,
            [("content-type", "application/json")],
            r#"{"class":"not_found","code":"scope_unknown","message":"no ledger `acme/main-ledger` in that tenant"}"#.to_owned(),
        );
    }
    (
        axum::http::StatusCode::OK,
        [("content-type", "application/json")],
        page,
    )
}

/// The gRPC refusal of a scope or a ledger the tenant `ELSEWHERE` does not hold.
fn not_held_in(code: &str) -> Status {
    let mut status = Status::not_found("not held in that tenant");
    status.metadata_mut().insert(
        permguard_core::GRPC_ERROR_CLASS,
        "not_found".parse().expect("ascii"),
    );
    status.metadata_mut().insert(
        permguard_core::GRPC_ERROR_CODE,
        code.parse().expect("ascii"),
    );
    status
}

fn evaluation(
    body: &[u8],
) -> (
    axum::http::StatusCode,
    [(&'static str, &'static str); 1],
    String,
) {
    let asked: Value = serde_json::from_slice(body).unwrap_or_default();
    if asked.get("tenant").and_then(Value::as_str) == Some(ELSEWHERE) {
        return (
            axum::http::StatusCode::NOT_FOUND,
            [("content-type", "application/json")],
            r#"{"class":"not_found","code":"ledger_not_served","message":"this plane does not serve `acme/main-ledger`"}"#.to_owned(),
        );
    }
    if empty_profile(asked.get("profile").and_then(Value::as_str)) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            [("content-type", "application/json")],
            serde_json::json!({
                "class": "validation",
                "code": "profile_unknown",
                "message": NO_SUCH_PROFILE,
            })
            .to_string(),
        );
    }
    (
        axum::http::StatusCode::OK,
        [("content-type", "application/json")],
        r#"{"decision":true,"context":{"id":"01","policies":["readers"]}}"#.to_owned(),
    )
}

/// The archive bytes the fake answers.
const ARCHIVE: &[u8] = &[0xa2, 0x01, 0x40, 0x02, 0x40, 0xff];

#[tonic::async_trait]
impl PolicyDecisionPoint for Plane {
    async fn evaluate(
        &self,
        request: Request<pdp::EvaluateRequest>,
    ) -> Result<Response<pdp::EvaluateResponse>, Status> {
        if request.get_ref().tenant == ELSEWHERE {
            return Err(not_held_in("ledger_not_served"));
        }
        if empty_profile(request.get_ref().profile.as_deref()) {
            let mut status = Status::invalid_argument(NO_SUCH_PROFILE);
            status.metadata_mut().insert(
                permguard_core::GRPC_ERROR_CLASS,
                "validation".parse().expect("ascii"),
            );
            status.metadata_mut().insert(
                permguard_core::GRPC_ERROR_CODE,
                "profile_unknown".parse().expect("ascii"),
            );
            return Err(status);
        }
        Ok(Response::new(pdp::EvaluateResponse {
            decision: true,
            context: Some(pdp::DecisionContext {
                id: "01".into(),
                policies: vec!["readers".into()],
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn evaluate_many(
        &self,
        request: Request<pdp::EvaluateRequest>,
    ) -> Result<Response<pdp::EvaluateResponse>, Status> {
        self.evaluate(request).await
    }

    async fn get_configuration(
        &self,
        _request: Request<pdp::GetConfigurationRequest>,
    ) -> Result<Response<pdp::GetConfigurationResponse>, Status> {
        unserved()
    }
}

#[tonic::async_trait]
impl DecisionLog for Plane {
    async fn get_configuration(
        &self,
        _request: Request<proto::GetDecisionConfigurationRequest>,
    ) -> Result<Response<proto::GetDecisionConfigurationResponse>, Status> {
        unserved()
    }

    async fn read(
        &self,
        request: Request<proto::ReadRequest>,
    ) -> Result<Response<proto::ReadResponse>, Status> {
        if request.get_ref().tenant == ELSEWHERE {
            return Err(not_held_in("scope_unknown"));
        }
        // The Control Plane's answer for a ledger it does not hold (BUG-0127).
        if request.get_ref().ledger == "nosuch" {
            let mut status = Status::not_found("no ledger `acme/nosuch`");
            status.metadata_mut().insert(
                permguard_core::GRPC_ERROR_CLASS,
                "not_found".parse().expect("ascii"),
            );
            status.metadata_mut().insert(
                permguard_core::GRPC_ERROR_CODE,
                "scope_unknown".parse().expect("ascii"),
            );
            return Err(status);
        }
        Ok(Response::new(proto::ReadResponse {
            records: vec![DECISION.as_bytes().to_vec()],
            next: "n-1".into(),
            more: false,
            high_watermark: "h-1".into(),
            ..Default::default()
        }))
    }

    async fn get_signers(
        &self,
        _request: Request<proto::GetDecisionSignersRequest>,
    ) -> Result<Response<proto::GetDecisionSignersResponse>, Status> {
        unserved()
    }
}

#[tonic::async_trait]
impl EventLog for Plane {
    async fn list_records(
        &self,
        request: Request<proto::ListRecordsRequest>,
    ) -> Result<Response<proto::ListRecordsResponse>, Status> {
        if request.get_ref().tenant == ELSEWHERE {
            return Err(not_held_in("scope_unknown"));
        }
        Ok(Response::new(proto::ListRecordsResponse {
            records: vec![EVENT.as_bytes().to_vec()],
            next: "n-1".into(),
            more: false,
            high_watermark: "h-1".into(),
            ..Default::default()
        }))
    }

    async fn get_record(
        &self,
        _request: Request<proto::GetRecordRequest>,
    ) -> Result<Response<proto::GetRecordResponse>, Status> {
        unserved()
    }

    async fn get_event_configuration(
        &self,
        _request: Request<proto::GetEventConfigurationRequest>,
    ) -> Result<Response<proto::GetEventConfigurationResponse>, Status> {
        unserved()
    }

    async fn get_signers(
        &self,
        _request: Request<proto::GetSignersRequest>,
    ) -> Result<Response<proto::GetSignersResponse>, Status> {
        unserved()
    }
}

/// The CLI, without the `PERMGUARD_*` variables of the shell running the tests.
fn cli(workdir: &Path, args: &[&str]) -> Output {
    let mut command = permguard();
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(workdir)
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .args(args)
        .output()
        .expect("the CLI runs")
}

/// A token file readable by its owner only.
fn token_file(dir: &Path) -> PathBuf {
    let path = dir.join("token");
    let mut file = std::fs::File::create(&path).expect("created");
    writeln!(file, "{TOKEN}").expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    write_token_key(&path);
    path
}

/// The private key of the `cnf.jkt` of the token at `token`, given with it: written owner-only
/// beside it, at [`token_key`].
fn write_token_key(token: &Path) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    std::fs::write(token_key(token), key.serialize_pem()).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(token_key(token), std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
}

/// The key file of the token at `token`, beside it.
fn token_key(token: &Path) -> PathBuf {
    let mut name = token.file_name().unwrap_or_default().to_os_string();
    name.push(".key");
    token.with_file_name(name)
}

/// The report with what differs by nature set aside: the endpoint, and the instants.
fn normalized(text: &str, endpoint: &str) -> Value {
    let mut value: Value = serde_json::from_str(&text.replace(endpoint, "ENDPOINT"))
        .unwrap_or_else(|_| Value::String(text.replace(endpoint, "ENDPOINT")));
    fn strip(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.remove("latency_ms");
                map.remove("checked_at");
                map.values_mut().for_each(strip);
            }
            Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut value);
    value
}

/// A workspace with one Cedar policy and one case, for `test --remote`.
fn workspace(dir: &Path) {
    std::fs::create_dir_all(dir.join("cedar")).unwrap();
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::create_dir_all(dir.join("requests")).unwrap();
    std::fs::write(
        dir.join("cedar/readers.cedar"),
        "@alias(\"readers\")\npermit (principal, action == Action::\"read\", resource);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("requests/read.json"),
        r#"{"subject":{"type":"User","id":"alice"},"action":{"name":"read"},
            "resource":{"type":"Document","id":"budget"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: alice reads\n  request: ../requests/read.json\n  expect: { decision: permit, policies: [readers] }\n",
    )
    .unwrap();
    let init = cli(dir, &["init", "remote-cases"]);
    assert!(init.status.success(), "{init:?}");
}

#[test]
fn every_network_command_answers_the_same_over_https_and_grpcs() {
    let dir = scratch("parity");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve(rest().merge(grpc()), &pki, Arc::clone(&seen));
    let token = token_file(&dir);
    std::fs::write(
        dir.join("check.json"),
        r#"{"subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"budget"}}"#,
    )
    .unwrap();
    let cases = dir.join("cases");
    std::fs::create_dir_all(&cases).unwrap();
    workspace(&cases);
    let remote = dir.join("remote-ws");
    std::fs::create_dir_all(&remote).unwrap();
    assert!(cli(&remote, &["init", "remote-ws"]).status.success());

    let port = address.port();
    let commands: Vec<(&str, &Path, Vec<String>)> = vec![
        (
            "zones list",
            &dir,
            vec!["zones".into(), "list".into(), "--control-endpoint".into()],
        ),
        (
            "ledgers list",
            &dir,
            vec![
                "ledgers".into(),
                "list".into(),
                "--zone".into(),
                "acme".into(),
                "--control-endpoint".into(),
            ],
        ),
        (
            "check",
            &dir,
            vec![
                "check".into(),
                "--file".into(),
                "check.json".into(),
                "--zone".into(),
                "acme".into(),
                "--ledger".into(),
                "main-ledger".into(),
                "--data-endpoint".into(),
            ],
        ),
        (
            "test --remote",
            &cases,
            vec![
                "test".into(),
                "--remote".into(),
                "--zone".into(),
                "acme".into(),
                "--ledger".into(),
                "main-ledger".into(),
                "--data-endpoint".into(),
            ],
        ),
        (
            "decisions list",
            &dir,
            vec![
                "decisions".into(),
                "list".into(),
                "--zone".into(),
                "acme".into(),
                "--ledger".into(),
                "main-ledger".into(),
                "--control-endpoint".into(),
            ],
        ),
        (
            "events list",
            &dir,
            vec![
                "events".into(),
                "list".into(),
                "--zone".into(),
                "acme".into(),
                "--ledger".into(),
                "main-ledger".into(),
                "--control-endpoint".into(),
            ],
        ),
        // `remote add` is proved at first contact, over both transports, by the remotes' own
        // tests (`remotes.rs`, SEC-021).
        (
            "inspect",
            &dir,
            vec!["inspect".into(), "--control-endpoint".into()],
        ),
    ];
    for (name, workdir, args) in commands {
        let mut answers = Vec::new();
        for scheme in ["https", "grpcs"] {
            let endpoint = format!("{scheme}://localhost:{port}");
            let mut full: Vec<String> = vec![
                "-o".into(),
                "json".into(),
                "--tls-ca-file".into(),
                pki.authority.display().to_string(),
                "--token-file".into(),
                token.display().to_string(),
                "--token-key-file".into(),
                token_key(&token).display().to_string(),
            ];
            let to_data = args.last().is_some_and(|flag| flag == "--data-endpoint");
            let reached = if to_data {
                data_endpoint(&endpoint)
            } else {
                endpoint.clone()
            };
            full.extend(args.iter().cloned());
            full.push(reached.clone());
            if name == "inspect" {
                full.push("--data-endpoint".into());
                full.push(data_endpoint(&endpoint));
            }
            if name == "remote add" {
                // A remote is remembered once: the second scheme replaces the first.
                let _ = cli(workdir, &["remote", "remove", "origin"]);
            }
            let refs: Vec<&str> = full.iter().map(String::as_str).collect();
            let before = seen.lock().unwrap().len();
            let output = cli(workdir, &refs);
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(
                !stdout.contains(TOKEN) && !stderr.contains(TOKEN),
                "{name} over {scheme} printed the token"
            );
            let received: Vec<Option<String>> = seen.lock().unwrap()[before..].to_vec();
            // `inspect` asks both planes, each at least its identity: two requests or more.
            let least = if name == "inspect" { 2 } else { 1 };
            assert!(
                received.len() >= least,
                "{name} over {scheme} reached the plane {} times: {stderr}",
                received.len()
            );
            // The token given goes with a proof of its key (D-271).
            assert!(
                received
                    .iter()
                    .all(|value| value.as_deref() == Some(&format!("DPoP {TOKEN}"))),
                "{name} over {scheme} sent {received:?}"
            );
            // `inspect` names the Data Plane's listener beside the Control Plane's.
            let stdout = stdout.replace(&data_endpoint(&endpoint), "DATA_ENDPOINT");
            answers.push((output.status.code(), normalized(&stdout, &reached), stderr));
        }
        let (https, grpcs) = (&answers[0], &answers[1]);
        assert_eq!(
            https.0, grpcs.0,
            "{name}: exits differ: {} / {}",
            https.2, grpcs.2
        );
        assert_eq!(https.1, grpcs.1, "{name}: reports differ");
        // The fake cites a policy by a name the workspace does not hold, so `test --remote` is a
        // completed negative check on both transports alike: exit 2.
        let expected = if name == "test --remote" { 2 } else { 0 };
        assert_eq!(https.0, Some(expected), "{name}: {} {}", https.2, https.1);
    }
}

/// WP-7.10: `ledgers export` writes the archive the plane answers, byte for byte, to a new file
/// only its owner reads, and reports what it binds alike on both transports; a file already there
/// is refused.
#[test]
fn a_ledger_export_writes_the_archive_on_both_transports() {
    let dir = scratch("export");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    let mut reports = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let file = dir.join(format!("{scheme}.export"));
        let args = [
            "-o",
            "json",
            "--tls-ca-file",
            &pki.authority.display().to_string(),
            "ledgers",
            "export",
            "--zone",
            "acme",
            "main-ledger",
            "--out",
            &file.display().to_string(),
            "--control-endpoint",
            &endpoint,
        ];
        let output = cli(&dir, &args);
        assert!(output.status.success(), "{scheme}: {output:?}");
        assert_eq!(std::fs::read(&file).expect("written"), ARCHIVE, "{scheme}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&file)
                .expect("written")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{scheme}: the owner's alone");
        }
        let mut report: Value = serde_json::from_slice(&output.stdout).expect("JSON");
        assert_eq!(report["ledgers"][0]["objects"], 4, "{scheme}");
        report["path"] = Value::Null;
        reports.push(report);
        let again = cli(&dir, &args);
        assert!(
            !again.status.success(),
            "{scheme}: an existing file is kept"
        );
        assert_eq!(std::fs::read(&file).expect("kept"), ARCHIVE);
    }
    assert_eq!(reports[0], reports[1], "the transports report alike");
}

/// WP-7.10: `ledgers import` hands the plane the archive, the keys bundle file decoded and the
/// pin, alike on both transports, and reports the ledger re-homed with its provenance; an `--as`
/// naming no zone is refused before anything is read.
#[test]
fn a_ledger_import_hands_the_archive_and_the_bundle_on_both_transports() {
    use base64::Engine as _;
    let dir = scratch("import");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    let archive = dir.join("release.export");
    std::fs::write(&archive, ARCHIVE).expect("written");
    let bundle = dir.join("source.bundle");
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    std::fs::write(
        &bundle,
        serde_json::json!({"manifest": b64(b"bundle"), "items": [b64(b"item")]}).to_string(),
    )
    .expect("written");
    let run = |scheme: &str, target: &str| {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        cli(
            &dir,
            &[
                "-o",
                "json",
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "ledgers",
                "import",
                &archive.display().to_string(),
                "--as",
                target,
                "--mode",
                "re-home",
                "--bundle",
                &bundle.display().to_string(),
                "--pin",
                "sha256:pin",
                "--control-endpoint",
                &endpoint,
            ],
        )
    };
    let mut reports = Vec::new();
    for scheme in ["https", "grpcs"] {
        let output = run(scheme, "acme/copy");
        assert!(output.status.success(), "{scheme}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).expect("JSON");
        assert_eq!(
            report["ledgers"][0]["provenance"]["source_ledger_id"],
            "b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9",
            "{scheme}"
        );
        reports.push(report);
    }
    assert_eq!(
        reports[0]["ledgers"][0]["provenance"],
        reports[1]["ledgers"][0]["provenance"]
    );
    let refused = run("https", "copy");
    assert_eq!(refused.status.code(), Some(64), "{refused:?}");
}

/// BUG-0012: `check` sends a stated empty profile on both transports, as stated, and the plane's
/// refusal reaches the operator with the profiles the ledger declares, exit 64; an absent profile
/// is still asked as `default`.
#[test]
fn an_empty_profile_reaches_the_plane_and_its_refusal_names_the_profiles() {
    let dir = scratch("empty-profile");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    std::fs::write(
        dir.join("whole.json"),
        r#"{"subject":{"type":"u","id":"a"},"action":{"name":"read"},"resource":{"type":"d","id":"b"}}"#,
    )
    .expect("written");
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let ask = |profile: Option<&str>| {
            let mut args = vec![
                "--tls-ca-file".to_owned(),
                pki.authority.display().to_string(),
                "check".to_owned(),
                "--file".to_owned(),
                "whole.json".to_owned(),
                "--zone".to_owned(),
                "acme".to_owned(),
                "--ledger".to_owned(),
                "main-ledger".to_owned(),
                "--data-endpoint".to_owned(),
                data_endpoint(&endpoint),
            ];
            if let Some(profile) = profile {
                args.extend(["--profile".to_owned(), profile.to_owned()]);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            cli(&dir, &args)
        };
        for empty in ["", "  "] {
            let refused = ask(Some(empty));
            let said = String::from_utf8_lossy(&refused.stderr).into_owned();
            assert_eq!(
                refused.status.code(),
                Some(64),
                "{scheme} {empty:?}: {said}"
            );
            assert!(
                said.contains("profile_unknown"),
                "{scheme} {empty:?}: {said}"
            );
            assert!(
                said.contains("it declares: default, gateway"),
                "{scheme} {empty:?}: {said}"
            );
        }
        let answered = ask(None);
        assert!(answered.status.success(), "{scheme}: {answered:?}");
    }
}

/// `req1-iam-community.md` CL CLI (`check`, `decisions`, `events`: `--tenant` beside `--zone`;
/// only that tenant's data is read): the tenant reaches the plane on both transports, and a
/// tenant the plane holds nothing of is answered as such; left out, it is `platform`'s.
#[test]
fn the_tenant_beside_the_zone_reaches_the_plane_on_both_transports() {
    let dir = scratch("tenant-beside-zone");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    std::fs::write(
        dir.join("whole.json"),
        r#"{"subject":{"type":"u","id":"a"},"action":{"name":"read"},"resource":{"type":"d","id":"b"}}"#,
    )
    .expect("written");
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let data = data_endpoint(&endpoint);
        let ask = |command: &[&str], tenant: Option<&str>| {
            let target = match command[0] {
                "check" => ["--data-endpoint".to_owned(), data.clone()],
                _ => ["--control-endpoint".to_owned(), endpoint.clone()],
            };
            let mut args: Vec<String> = vec![
                "--tls-ca-file".to_owned(),
                pki.authority.display().to_string(),
            ];
            args.extend(target);
            args.extend(command.iter().map(|arg| (*arg).to_owned()));
            args.extend(["--zone", "acme", "--ledger", "main-ledger"].map(str::to_owned));
            if let Some(tenant) = tenant {
                args.extend(["--tenant".to_owned(), tenant.to_owned()]);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            cli(&dir, &args)
        };
        for (command, code) in [
            (&["check", "--file", "whole.json"][..], "ledger_not_served"),
            (&["decisions", "list"][..], "scope_unknown"),
            (&["events", "list"][..], "scope_unknown"),
        ] {
            for tenant in [None, Some("platform")] {
                let answered = ask(command, tenant);
                assert!(
                    answered.status.success(),
                    "{scheme} {command:?} {tenant:?}: {answered:?}"
                );
            }
            let refused = ask(command, Some(ELSEWHERE));
            let said = String::from_utf8_lossy(&refused.stderr).into_owned();
            assert!(!refused.status.success(), "{scheme} {command:?}: {said}");
            assert!(said.contains(code), "{scheme} {command:?}: {said}");
            let malformed = ask(command, Some("Application"));
            let said = String::from_utf8_lossy(&malformed.stderr).into_owned();
            assert_eq!(
                malformed.status.code(),
                Some(64),
                "{scheme} {command:?}: {said}"
            );
            assert!(
                said.contains("is not a tenant"),
                "{scheme} {command:?}: {said}"
            );
        }
    }
}

/// `req1-iam-community.md` CL CLI (`test --remote`: "Toward `data-plane.identifier`; `--tenant`
/// beside `--zone`"), D-1048: the tenant named beside the zone reaches the plane with each case on
/// both transports. `platform`'s ledger, left out or named, answers each case with its
/// decision; a tenant the plane holds nothing of fails every case on the plane's refusal,
/// `ledger_not_served`, which the report carries; a tenant that is none is refused before anything
/// is sent.
#[test]
fn test_remote_takes_the_tenant_beside_the_zone_on_both_transports() {
    let dir = scratch("test-remote-tenant");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    // The workspace in a folder of its own, beside the test's certificates.
    let dir = dir.join("workspace");
    std::fs::create_dir_all(&dir).expect("created");
    workspace(&dir);
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let data = data_endpoint(&endpoint);
        let ask = |tenant: Option<&str>| {
            let mut args = vec![
                "--tls-ca-file".to_owned(),
                pki.authority.display().to_string(),
                "-o".to_owned(),
                "json".to_owned(),
                "test".to_owned(),
                "--remote".to_owned(),
                "--zone".to_owned(),
                "acme".to_owned(),
                "--ledger".to_owned(),
                "main-ledger".to_owned(),
                "--data-endpoint".to_owned(),
                data.clone(),
            ];
            if let Some(tenant) = tenant {
                args.extend(["--tenant".to_owned(), tenant.to_owned()]);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            cli(&dir, &args)
        };
        let case = |output: &Output| -> Value {
            let report: Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|_| panic!("{scheme}: a report: {output:?}"));
            report["cases"][0].clone()
        };
        for tenant in [None, Some("platform")] {
            let answered = case(&ask(tenant));
            assert_eq!(
                answered["decision"], true,
                "{scheme} {tenant:?}: {answered}"
            );
            assert_eq!(
                answered["error"],
                Value::Null,
                "{scheme} {tenant:?}: {answered}"
            );
        }
        let elsewhere = ask(Some(ELSEWHERE));
        assert_eq!(elsewhere.status.code(), Some(2), "{scheme}: {elsewhere:?}");
        let refused = case(&elsewhere);
        assert_eq!(refused["passed"], false, "{scheme}: {refused}");
        assert!(
            refused.to_string().contains("ledger_not_served"),
            "{scheme}: the plane's refusal for the tenant named: {refused}"
        );
        let malformed = ask(Some("Application"));
        assert_eq!(malformed.status.code(), Some(64), "{scheme}: {malformed:?}");
        assert!(
            String::from_utf8_lossy(&malformed.stderr).contains("is not a tenant"),
            "{scheme}: {malformed:?}"
        );
    }
}

/// A data plane alone, over both transports: its discovery names it, and nothing of the control
/// plane is served.
struct DataOnly;

const DATA_DISCOVERY: &str = r#"{"plane":"data-plane","transports":{"http":true,"grpc":true}}"#;

#[tonic::async_trait]
impl pdp::data_plane_server::DataPlane for DataOnly {
    async fn get_info(
        &self,
        _request: Request<pdp::GetInfoRequest>,
    ) -> Result<Response<pdp::GetInfoResponse>, Status> {
        unserved()
    }

    async fn get_health(
        &self,
        _request: Request<pdp::GetHealthRequest>,
    ) -> Result<Response<pdp::GetHealthResponse>, Status> {
        unserved()
    }

    async fn get_server_configuration(
        &self,
        _request: Request<pdp::GetServerConfigurationRequest>,
    ) -> Result<Response<pdp::GetServerConfigurationResponse>, Status> {
        Ok(Response::new(pdp::GetServerConfigurationResponse {
            document_json: DATA_DISCOVERY.into(),
        }))
    }

    async fn get_keys(
        &self,
        _request: Request<pdp::GetKeysRequest>,
    ) -> Result<Response<pdp::GetKeysResponse>, Status> {
        unserved()
    }

    async fn get_streams(
        &self,
        _request: Request<pdp::GetStreamsRequest>,
    ) -> Result<Response<pdp::GetStreamsResponse>, Status> {
        unserved()
    }
}

/// BUG-0022, `req1-iam-community.md` Workspace remotes (Only a Control Plane): `remote add` of a
/// Data Plane is refused by name, the same usage error on both transports, exit 64, before
/// anything is sent.
#[test]
fn a_remote_that_is_a_data_plane_is_refused_by_name_on_both_transports() {
    let dir = scratch("remote-data-plane");
    let pki = pki(&dir);
    let mut routes = tonic::service::RoutesBuilder::default();
    routes.add_service(pdp::data_plane_server::DataPlaneServer::new(DataOnly));
    let router = routes.routes().into_axum_router().route(
        "/.well-known/server-configuration",
        get(|| async { ([("content-type", "application/json")], DATA_DISCOVERY) }),
    );
    let address = serve(router, &pki, Seen::default());
    let remote = dir.join("ws");
    std::fs::create_dir_all(&remote).expect("created");
    workspace(&remote);
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &remote,
            &[
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "remote",
                "add",
                "origin",
                "permguard://cluster.local/global/local-region/platform/data-plane/default",
                "--url",
                &endpoint,
            ],
        );
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(64), "{scheme}: {said}");
        assert!(said.contains("`data-plane`"), "{scheme}: {said}");
        let listed = cli(&remote, &["remote", "list"]);
        assert!(
            !String::from_utf8_lossy(&listed.stdout).contains("origin"),
            "{scheme}: nothing is remembered"
        );
    }
}

#[test]
fn an_unreachable_single_target_exits_sixty_nine() {
    let dir = scratch("unreachable");
    // Nothing listens on it, and no test beside this one is handed it.
    let port = permguard_conformance::ports::free_port().unwrap();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://127.0.0.1:{port}");
        let output = cli(&dir, &["zones", "list", "--control-endpoint", &endpoint]);
        assert_eq!(output.status.code(), Some(69), "{scheme}: {output:?}");
    }
}

/// A token given travels with a proof of its key, `DPoP`, on both transports (D-271), and never
/// in a report: the verbose trace names the token file, never its content.
#[test]
fn the_token_given_travels_with_its_key_on_both_transports_and_never_in_a_report() {
    let dir = scratch("token");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve(rest().merge(grpc()), &pki, Arc::clone(&seen));
    let token = token_file(&dir);
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &dir,
            &[
                "-v",
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "--token-file",
                &token.display().to_string(),
                "--token-key-file",
                &token_key(&token).display().to_string(),
                "zones",
                "list",
                "--control-endpoint",
                &endpoint,
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let printed = String::from_utf8_lossy(&output.stdout).into_owned()
            + String::from_utf8_lossy(&output.stderr).as_ref();
        assert!(printed.contains(&token.display().to_string()), "{printed}");
        assert!(!printed.contains(TOKEN), "{printed}");
    }
    let seen = seen.lock().unwrap();
    assert!(
        !seen.is_empty()
            && seen
                .iter()
                .all(|value| value.as_deref() == Some(&format!("DPoP {TOKEN}"))),
        "{seen:?}"
    );
}

/// The Host facade of the client, against the real Operations API on its own listener: status and
/// identity read the same over `https` and `grpcs`; an absent membership service refuses alike.
#[test]
fn the_host_facade_reads_the_same_over_https_and_grpcs() {
    use permguard_client::host;
    use permguard_peer_client::narrate::Silent;
    use permguard_peer_client::tls::{Secret, TlsOptions};

    let dir = scratch("host");
    let pki = pki(&dir);
    let address = host_listener(&dir, &pki);
    let admin_token = dir.join("admin-token");
    std::fs::write(&admin_token, ADMIN).expect("the administrator token writes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&admin_token, std::fs::Permissions::from_mode(0o600))
            .expect("the token is private");
    }
    write_token_key(&admin_token);
    let tls = |token: Option<&str>| TlsOptions {
        ca_file: Some(pki.authority.clone()),
        token: token.map(|token| Secret::new(token.as_bytes().to_vec())),
        ..TlsOptions::default()
    };
    let mut statuses = Vec::new();
    let mut identities = Vec::new();
    let mut members_refused = Vec::new();
    let mut verify_refused = Vec::new();
    let mut cli_identities = Vec::new();
    for scheme in ["https", "grpcs"] {
        let url = format!("{scheme}://localhost:{}", address.port());
        let client = host::client(&url, &tls(Some(ADMIN)), Box::new(Silent)).expect("a client");
        statuses.push(client.status().expect("the status"));
        identities.push(client.identity().expect("the identity"));
        members_refused.push(
            client
                .members(None, None, None)
                .expect_err("this fixture composes no membership service"),
        );
        verify_refused.push(
            client
                .verify_member(
                    "0198f2aa-0000-7000-8000-000000000002",
                    &permguard_host_core::operations::membership::VerifyMember {
                        idempotency: permguard_core::idempotency::Idempotency::keyed(
                            "transport-verify".to_owned(),
                        ),
                    },
                )
                .expect_err("this fixture composes no membership service"),
        );
        // Nobody: refused the same way on both.
        let anonymous = host::client(&url, &tls(None), Box::new(Silent)).expect("a client");
        let refused = anonymous.status().expect_err("nobody reads the status");
        assert_eq!(refused.reason, "unauthenticated", "{scheme}: {refused:?}");

        let output = cli(
            &dir,
            &[
                "-o",
                "json",
                "--host-endpoint",
                &url,
                "--tls-ca-file",
                pki.authority.to_str().expect("a UTF-8 path"),
                "--token-file",
                admin_token.to_str().expect("a UTF-8 path"),
                "--token-key-file",
                token_key(&admin_token).to_str().expect("a UTF-8 path"),
                "host",
                "identity",
                "show",
            ],
        );
        assert!(output.status.success(), "{scheme}: {output:?}");
        cli_identities
            .push(serde_json::from_slice::<Value>(&output.stdout).expect("the CLI answers JSON"));
    }
    assert_eq!(statuses[0], statuses[1]);
    assert_eq!(identities[0], identities[1]);
    assert_eq!(members_refused[0].reason, members_refused[1].reason);
    assert_eq!(verify_refused[0].reason, verify_refused[1].reason);
    assert_eq!(cli_identities[0], cli_identities[1]);
    for shown in &cli_identities {
        assert!(shown["host_id"].as_str().is_some_and(|id| !id.is_empty()));
        assert_eq!(shown["epoch"], 1);
        assert!(
            shown["fingerprint"]
                .as_str()
                .is_some_and(|fingerprint| fingerprint.starts_with("sha256:"))
        );
    }
    assert!(!identities[0].document.is_empty());
}

/// The administrator's bearer: [`Bearers`] gives it every operation on the Host.
const ADMIN: &str = "sa:admin";

/// `Bearer <name>` is the workload `<name>`'s access token: [`ADMIN`]'s holds every
/// operation on the Host, any other nothing; without a bearer, nobody.
struct Bearers;

impl permguard_core::authz::Authenticator for Bearers {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<permguard_core::authz::Actor, permguard_core::AccessDenial> {
        let bearer = presented.bearer;
        use permguard_core::authz::{
            Actor, ActorContext, AuthorizationDetail, Principal, Resource, Selector, TokenGrant,
            operations,
        };
        Ok(match bearer {
            Some(name) => Actor::Authenticated(ActorContext::of_token(
                Principal::of_subject(
                    "https://authority.test",
                    &format!(
                        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{}",
                        name.strip_prefix("sa:").unwrap_or(name)
                    ),
                )
                .expect("a principal"),
                TokenGrant {
                    tenant: None,
                    expires_at: u64::MAX,
                    degraded: false,
                    // A token for the Host: what a call about the Host's own asks.
                    audience: "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf".to_owned(),
                    confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                    details: if name == ADMIN {
                        vec![AuthorizationDetail {
                            actions: operations::ALL.iter().map(|op| (*op).to_owned()).collect(),
                            selector: Selector::under(Resource::host()),
                        }]
                    } else {
                        Vec::new()
                    },
                    jti: "0198f2aa-0000-7000-8000-0000000000ad".to_owned(),
                    list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
                    list_iat: 1,
                    list_digest: [0; 32],
                    list_index: 0,
                },
            )),
            None => Actor::Anonymous,
        })
    }
}

/// An Operations API over its own volume, served on a TLS listener with [`Bearers`].
fn host_listener(dir: &Path, pki: &Pki) -> SocketAddr {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_host::api::{Composition, HostApi};
    use permguard_host::authz::Authorization;
    use permguard_host_core::operations::host::{Assurance, Effective};
    use permguard_host_core::storage::volume::Volume;

    let volume =
        Volume::claim(&dir.join("volume"), AssuranceProfile::Development).expect("claimed");
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open_offline(
            &volume,
            permguard_host::membership::registry(),
            "test",
        )
        .expect("the mutation journal"),
    );
    let identity = Arc::new(
        permguard_host::identity::Identity::provision(
            &volume,
            Arc::new(permguard_host::keys::FileKeyProvider::new(
                permguard_host::identity::directories(&volume)
                    .expect("the identity directory")
                    .1,
            )),
            permguard_host::identity::Suite::Ed25519Sha256V1,
            permguard_core::time::unix_now(),
            permguard_core::time::unix_now() * 1000,
        )
        .expect("provisioned"),
    );
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
        &volume,
        permguard_core::time::unix_now(),
    )
    .expect("the replay");
    let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
    let api = Arc::new(HostApi::new(Composition {
        authorization: Arc::new(Authorization::closed()),
        replay,
        keys: Arc::new(permguard_host::keys::registry::Registry::new(
            Some(Arc::clone(&identity)),
            Vec::new(),
        )),
        health: permguard_core::Health::new(),
        assurance: Assurance::of(
            &permguard_core::assurance::Assurance::new(AssuranceProfile::Development, [])
                .report(&[]),
        ),
        effective: Effective {
            revision: 0,
            settings: Vec::new(),
            public_grants: Vec::new(),
        },
        trail: "test".to_owned(),
        mutations: Some(mutations),
        identity: Some(identity),
        time: Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        )),
        peer_sessions: permguard_core::PeerSessionsReport {
            served: false,
            reason: Some(permguard_core::PeerSessionsReport::NO_LISTENER),
        },
        listeners: vec![permguard_core::ListenerReport::of(
            "operations-api",
            permguard_core::ListenerClass::Operations,
            Some(&TlsSettings::new("c", "k")),
            false,
        )],
        audit: None,
    }));
    let memberships = Arc::new(permguard_host::api::members::MembershipsApi::new(
        permguard_host::api::PartApi::over(Arc::clone(&api)),
        Vec::new(),
        permguard_host::api::sessions::PeerSessions::none(),
    ));
    std::mem::forget(volume);
    let settings = TlsSettings::new(&pki.certificate, &pki.key);
    let (bound, address) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the Host's runtime");
        runtime.block_on(async move {
            let surface = permguard_transport::Surface::listener(
                "operations-api",
                "127.0.0.1:0",
                permguard_server::host_api::routes(
                    &permguard_server::host_api::Served::new(
                        api,
                        permguard_core::Disclosure::Full,
                        permguard_host::blocking::for_tests(
                            permguard_host::blocking::Store::OperationsApi,
                        ),
                    ),
                    Some(memberships),
                )
                .into_router(),
            )
            .tls(Some(&settings))
            .authenticator(Some(Arc::new(Bearers)))
            .start()
            .await
            .expect("the Operations API binds");
            bound.send(surface.address()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    address.recv().expect("the Operations API started")
}

/// TC-1: a decision read asked to verify, whose records no inclusion path accounts for, ran and
/// did not pass: exit 2 with `decisions_unverified`, over both transports alike.
#[test]
fn a_decision_read_that_does_not_verify_exits_two_over_both_transports() {
    let dir = scratch("decisions-verify");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &dir,
            &[
                "-o",
                "json",
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "decisions",
                "list",
                "--zone",
                "acme",
                "--ledger",
                "main-ledger",
                "--verify",
                "--control-endpoint",
                &endpoint,
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{scheme}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("decisions_unverified"),
            "{scheme}: {stderr}"
        );
        // The report is printed before the refusal: what did not verify is shown.
        assert!(!output.stdout.is_empty(), "{scheme}");
    }
}

/// BUG-0127: a decision read of a ledger the Control Plane does not hold is refused with the
/// class the server named, `not_found`, over both transports.
#[test]
fn a_decision_read_of_an_unknown_ledger_keeps_the_servers_class() {
    let dir = scratch("decisions-scope-unknown");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &dir,
            &[
                "-o",
                "json",
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "decisions",
                "list",
                "--zone",
                "acme",
                "--ledger",
                "nosuch",
                "--control-endpoint",
                &endpoint,
            ],
        );
        assert_eq!(output.status.code(), Some(64), "{scheme}: {output:?}");
        let refused: serde_json::Value =
            serde_json::from_slice(&output.stderr).expect("a JSON refusal");
        assert_eq!(refused["class"], "not_found", "{scheme}: {refused}");
        assert_eq!(refused["code"], "scope_unknown", "{scheme}: {refused}");
    }
}

/// BUG-0465: a followed decision tail reads again, rather than ending, when the surface says it
/// cannot serve now: a `503` whose code is not `unavailable`, `plane_not_ready`, or a gateway's
/// `502`, `503` or `429` with no Permguard body; a refusal of what was asked still ends it.
#[test]
fn a_followed_decision_tail_waits_out_a_surface_that_cannot_serve_now() {
    use axum::http::StatusCode;

    let dir = scratch("decisions-tail-waits");
    let pki = pki(&dir);
    let answer = |status: StatusCode, body: &'static str| {
        get(move || async move { (status, [("content-type", "text/plain")], body) })
    };
    let router = Router::new()
        .route(
            "/decisions/v1/zones/acme/ledgers/not-ready/records",
            answer(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"class":"unavailable","code":"plane_not_ready","message":"the plane is not Ready"}"#,
            ),
        )
        .route(
            "/decisions/v1/zones/acme/ledgers/gateway-502/records",
            answer(StatusCode::BAD_GATEWAY, "Bad Gateway"),
        )
        .route(
            "/decisions/v1/zones/acme/ledgers/gateway-503/records",
            answer(StatusCode::SERVICE_UNAVAILABLE, "no healthy upstream"),
        )
        .route(
            "/decisions/v1/zones/acme/ledgers/gateway-429/records",
            answer(StatusCode::TOO_MANY_REQUESTS, "Too Many Requests"),
        )
        .route(
            "/decisions/v1/zones/acme/ledgers/refused/records",
            answer(
                StatusCode::BAD_REQUEST,
                r#"{"class":"validation","code":"offset_invalid","message":"no such offset"}"#,
            ),
        );
    let address = serve(router, &pki, Seen::default());
    // The loopback address, not `localhost`: Windows tries `::1` first, where nothing listens,
    // and its refusal comes after two seconds, past the time each tail is given below.
    let endpoint = format!("https://127.0.0.1:{}", address.port());
    let tail = |ledger: &str| {
        let mut command = permguard();
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("PERMGUARD_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&dir)
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .args([
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "decisions",
                "tail",
                "--zone",
                "acme",
                "--ledger",
                ledger,
                "--follow",
                "--control-endpoint",
                &endpoint,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("the CLI runs")
    };
    for ledger in ["not-ready", "gateway-502", "gateway-503", "gateway-429"] {
        let mut child = tail(ledger);
        // What it says, line by line, as it says it: the test waits for the tail to have read
        // again after its wait, and to say it will once more, not for a time that usually covers it.
        let stderr = child.stderr.take().expect("its errors are piped");
        let (lines, said) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufRead::lines(std::io::BufReader::new(stderr)) {
                let Ok(line) = line else { break };
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut heard = Vec::new();
        while heard
            .iter()
            .filter(|line: &&String| line.contains("read again"))
            .count()
            < 2
        {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match said.recv_timeout(left) {
                Ok(line) => heard.push(line),
                Err(_) => break,
            }
        }
        let ended = child.try_wait().expect("the tail is polled");
        let _ = child.kill();
        child.wait().expect("the tail is reaped");
        reader.join().expect("its errors are read to the end");
        heard.extend(said.try_iter());
        let heard = heard.join("\n");
        assert!(
            ended.is_none(),
            "{ledger}: the tail ended ({ended:?}): {heard}"
        );
        assert!(
            heard.matches("read again").count() >= 2,
            "{ledger}: the tail read again after its wait: {heard}"
        );
    }
    let output = tail("refused").wait_with_output().expect("the tail ends");
    assert_eq!(output.status.code(), Some(64), "{output:?}");
}

/// The CLI with `env` set, beside the hermetic environment of [`cli`].
fn cli_with(workdir: &Path, env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = permguard();
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(workdir)
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .envs(env.iter().copied())
        .args(args)
        .output()
        .expect("the CLI runs")
}

/// TC-1: a push over REST, on TLS, carries the operator's token (the gRPC case is the client's
/// wire test): the same writer every NOTP verb shares.
#[test]
fn a_push_over_https_carries_the_operators_token() {
    use permguard_client::remote::Remote as _;

    let dir = scratch("notp-https");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve(rest().merge(grpc()), &pki, Arc::clone(&seen));
    let remote = permguard_client::remote_http::HttpRemote::connect(
        &format!("https://localhost:{}", address.port()),
        &permguard_client::TlsOptions {
            ca_file: Some(pki.authority.clone()),
            token: Some(permguard_peer_client::tls::Secret::new(
                TOKEN.as_bytes().to_vec(),
            )),
            ..Default::default()
        },
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("connects");
    remote.bind(
        ZoneId::from_bytes([0xa5; 16]),
        LedgerId::from_bytes([0xb4; 16]),
    );
    let digest = permguard_objects::digest::Digest::compute(b"1");
    remote
        .negotiate_push(&permguard_notp::NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: digest.clone(),
            expected_ref: None,
            closure: vec![permguard_notp::ObjectClaim { digest, size: 3 }],
            request_id: "push-1".into(),
        })
        .expect("the negotiation answers over TLS");
    assert_eq!(*seen.lock().unwrap(), vec![Some(format!("Bearer {TOKEN}"))]);
}

/// `Bearer denied-token` is refused at the gate; anyone else passes.
struct Refusing;

impl permguard_core::authz::Authenticator for Refusing {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<permguard_core::authz::Actor, permguard_core::AccessDenial> {
        let bearer = presented.bearer;
        if bearer == Some("denied-token") {
            return Err(permguard_core::AccessDenial::unauthenticated(
                "this credential maps to nobody",
            ));
        }
        Bearers.authenticate(presented)
    }
}

/// TC-1: a denial at the gate reads the same over both transports: no class, the code
/// `unauthenticated`, the operator's to fix (64).
#[test]
fn a_denial_reads_the_same_over_https_and_grpcs() {
    let dir = scratch("denial");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve_with(
        rest().merge(grpc()),
        TlsSettings::new(&pki.certificate, &pki.key),
        Arc::clone(&seen),
        Arc::new(Refusing),
    );
    let token = dir.join("denied");
    std::fs::write(&token, "denied-token\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    write_token_key(&token);
    std::fs::write(
        dir.join("check.json"),
        r#"{"subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"budget"}}"#,
    )
    .unwrap();
    for (command, flag) in [
        (vec!["zones", "list"], "--control-endpoint"),
        (
            vec![
                "check",
                "--file",
                "check.json",
                "--zone",
                "acme",
                "--ledger",
                "main-ledger",
            ],
            "--data-endpoint",
        ),
    ] {
        let mut answers = Vec::new();
        for scheme in ["https", "grpcs"] {
            let endpoint = format!("{scheme}://localhost:{}", address.port());
            let key = token_key(&token);
            let mut args = vec![
                "-o",
                "json",
                "--tls-ca-file",
                pki.authority.to_str().unwrap(),
                "--token-file",
                token.to_str().unwrap(),
                "--token-key-file",
                key.to_str().unwrap(),
            ];
            let reached = if flag == "--data-endpoint" {
                data_endpoint(&endpoint)
            } else {
                endpoint.clone()
            };
            args.extend(command.iter().copied());
            args.push(flag);
            args.push(&reached);
            let output = cli(&dir, &args);
            let failure: Value = serde_json::from_slice(&output.stderr)
                .unwrap_or_else(|_| panic!("{command:?} {scheme}: {output:?}"));
            answers.push((
                output.status.code(),
                failure["class"].clone(),
                failure["code"].clone(),
            ));
        }
        assert_eq!(answers[0], answers[1], "{command:?}");
        assert_eq!(
            answers[0],
            // A denial has no class, as on the wire.
            (Some(64), Value::Null, Value::from("unauthenticated")),
            "{command:?}"
        );
    }
    // `inspect` reads the denial as a plane that answered and refused this client, with the
    // denial's code, and exits `64` over both transports (BUG-0086).
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &dir,
            &[
                "-o",
                "json",
                "--tls-ca-file",
                pki.authority.to_str().unwrap(),
                "--token-file",
                token.to_str().unwrap(),
                "--token-key-file",
                token_key(&token).to_str().unwrap(),
                "inspect",
                "--control-endpoint",
                &endpoint,
                "--data-endpoint",
                &data_endpoint(&endpoint),
            ],
        );
        assert_eq!(output.status.code(), Some(64), "{scheme}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["refused"], 2, "{scheme}: {report}");
        assert_eq!(report["reachable"], 2, "{scheme}: {report}");
        for plane in report["planes"].as_array().unwrap() {
            assert_eq!(plane["status"], "refused", "{scheme}: {plane}");
            assert_eq!(plane["reason"], "unauthenticated", "{scheme}: {plane}");
        }
    }
    // A workspace remote is sent no token before its proof (`req1-iam-community.md` CL CLI): the
    // plane that denies every token is never asked with one, and what it answers the first contact
    // with, no proof, refuses it as the proof's failure, the operator's to fix, with no
    // `(class/code)` suffix (BUG-0087).
    seen.lock().unwrap().clear();
    let workspace = dir.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let init = cli(
        &dir,
        &[
            "-w",
            workspace.to_str().unwrap(),
            "init",
            "denied-workspace",
        ],
    );
    assert!(init.status.success(), "{init:?}");
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &dir,
            &[
                "-w",
                workspace.to_str().unwrap(),
                "-o",
                "json",
                "--tls-ca-file",
                pki.authority.to_str().unwrap(),
                "--token-file",
                token.to_str().unwrap(),
                "--token-key-file",
                token_key(&token).to_str().unwrap(),
                "--platform-anchor",
                pki.authority.to_str().unwrap(),
                "--platform-endpoint",
                &endpoint,
                "--platform",
                "permguard://cluster.local/global/local-region/platform/platform-plane",
                "remote",
                "add",
                &format!("r{scheme}"),
                "permguard://cluster.local/global/local-region/platform/control-plane/default",
                "--url",
                &endpoint,
            ],
        );
        let failure: Value = serde_json::from_slice(&output.stderr)
            .unwrap_or_else(|_| panic!("remote add {scheme}: {output:?}"));
        assert_eq!(
            (output.status.code(), failure["code"].clone()),
            (Some(64), Value::from("identity_mismatch")),
            "remote add {scheme}: {failure}"
        );
        assert!(
            seen.lock().unwrap().iter().all(Option::is_none),
            "remote add {scheme}: no token reached the unproved plane: {:?}",
            seen.lock().unwrap()
        );
        assert!(
            !failure["message"]
                .as_str()
                .unwrap_or_default()
                .contains("(/"),
            "{failure}"
        );
    }
}

/// TC-1, `req1-iam-community.md` CLI: the token from the configuration, `auth.token_file` relative
/// to the configuration file's directory (a token planted where the command runs is not read),
/// sent as a bearer on a TLS listener over both transports; a token file and a certificate
/// configured together are two credentials, refused before anything is sent.
#[test]
fn the_configuration_names_the_token_and_the_key_by_reference() {
    let dir = scratch("configured");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve_with(
        rest().merge(grpc()),
        TlsSettings::new(&pki.certificate, &pki.key),
        Arc::clone(&seen),
        Arc::new(Bearers),
    );
    let conf = dir.join("conf");
    std::fs::create_dir_all(&conf).unwrap();
    let configured = token_file(&conf);
    assert!(configured.starts_with(&conf));
    // A token where the command runs, which the relative path must not reach.
    std::fs::write(dir.join("token"), "planted-token\n").unwrap();
    std::fs::write(
        conf.join("cli-config.yml"),
        "auth:\n  tokenFile: token\n  tokenKeyFile: token.key\n",
    )
    .unwrap();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let before = seen.lock().unwrap().len();
        let output = cli_with(
            &dir,
            &[(
                "PERMGUARD_CONFIG",
                conf.join("cli-config.yml").to_str().unwrap(),
            )],
            &[
                "--tls-ca-file",
                pki.authority.to_str().unwrap(),
                "zones",
                "list",
                "--control-endpoint",
                &endpoint,
            ],
        );
        assert!(output.status.success(), "{scheme}: {output:?}");
        let received = seen.lock().unwrap()[before..].to_vec();
        assert!(
            !received.is_empty()
                && received
                    .iter()
                    .all(|value| value.as_deref() == Some(&format!("DPoP {TOKEN}"))),
            "{scheme}: {received:?}"
        );
    }
    std::fs::write(
        conf.join("cli-config.yml"),
        "auth:\n  tokenFile: token\n  tokenKeyFile: token.key\ncredential:\n  keyRef: env:PG_TEST_OPERATOR_KEY\n",
    )
    .unwrap();
    let before = seen.lock().unwrap().len();
    let output = cli_with(
        &dir,
        &[
            (
                "PERMGUARD_CONFIG",
                conf.join("cli-config.yml").to_str().unwrap(),
            ),
            ("PG_TEST_OPERATOR_KEY", &pki.client_key_pem),
        ],
        &[
            "--tls-ca-file",
            pki.authority.to_str().unwrap(),
            "--credential-cert",
            pki.client_certificate.to_str().unwrap(),
            "zones",
            "list",
            "--control-endpoint",
            &format!("https://localhost:{}", address.port()),
        ],
    );
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(64), "{said}");
    assert!(said.contains("one credential per configuration"), "{said}");
    assert!(!said.contains("PRIVATE KEY"), "{said}");
    assert_eq!(seen.lock().unwrap().len(), before, "nothing is sent");
}

/// D-271, `req1-iam-community.md` CLI (`--token-file`: "or the certificate of its
/// `cnf.x5t#S256`; it counts as the one credential"): a token given with the certificate it is
/// bound to is one credential, the certificate shown on the handshake of a listener that asks
/// for one and the token beside it, over both transports.
#[test]
fn a_token_given_with_its_certificate_is_one_credential_shown_beside_it() {
    let dir = scratch("given-certificate");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve_with(
        rest().merge(grpc()),
        TlsSettings::new(&pki.certificate, &pki.key).with_client_auth(ClientAuth::Credential),
        Arc::clone(&seen),
        Arc::new(Bearers),
    );
    let token = token_file(&dir);
    let key = dir.join("client.key");
    std::fs::write(&key, &pki.client_key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    for scheme in ["https", "grpcs"] {
        let before = seen.lock().unwrap().len();
        let output = cli(
            &dir,
            &[
                "--tls-ca-file",
                pki.authority.to_str().unwrap(),
                "--token-file",
                token.to_str().unwrap(),
                "--credential-cert",
                pki.client_certificate.to_str().unwrap(),
                "--credential-key",
                key.to_str().unwrap(),
                "zones",
                "list",
                "--control-endpoint",
                &format!("{scheme}://localhost:{}", address.port()),
            ],
        );
        assert!(output.status.success(), "{scheme}: {output:?}");
        let received = seen.lock().unwrap()[before..].to_vec();
        assert!(
            !received.is_empty()
                && received
                    .iter()
                    .all(|value| value.as_deref() == Some(&format!("Bearer {TOKEN}"))),
            "{scheme}: {received:?}"
        );
    }
}

/// TC-1: an event read asked to verify, whose record no inclusion path accounts for, ran and did
/// not pass: exit 2 with `events_unverified`, over both transports alike.
#[test]
fn an_event_read_that_does_not_verify_exits_two_over_both_transports() {
    let dir = scratch("events-verify");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let output = cli(
            &dir,
            &[
                "-o",
                "json",
                "-v",
                "--tls-ca-file",
                pki.authority.to_str().unwrap(),
                "events",
                "list",
                "--zone",
                "acme",
                "--ledger",
                "main-ledger",
                "--verify",
                "--control-endpoint",
                &endpoint,
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{scheme}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("events_unverified"), "{scheme}: {stderr}");
        // The names were resolved to the ids the records carry before they were checked
        // (BUG-0132).
        assert!(
            stderr.contains("acme/main-ledger is zone a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1 ledger b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1"),
            "{scheme}: {stderr}"
        );
        assert!(!output.stdout.is_empty(), "{scheme}");
    }
}

/// TC-5: `ledgers get` prints the members assigned to serve the ledger with what they reported,
/// alike over REST and gRPC, and says that the assurance is declared and the progress
/// member-reported.
#[test]
fn a_ledger_get_lists_its_serving_members_on_both_transports() {
    let dir = scratch("members");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    let mut answers = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let get = |format: &str| {
            cli(
                &dir,
                &[
                    "-o",
                    format,
                    "--tls-ca-file",
                    &pki.authority.display().to_string(),
                    "ledgers",
                    "get",
                    "--zone",
                    "acme",
                    "main-ledger",
                    "--control-endpoint",
                    &endpoint,
                ],
            )
        };
        let output = get("json");
        assert!(output.status.success(), "{scheme}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).expect("JSON");
        let member = &report["serving_members"][0];
        assert_eq!(member["lease_state"], "live", "{scheme}");
        assert_eq!(member["progress"]["report_seq"], 7, "{scheme}");
        assert_eq!(
            member["assurance_binding_status"]["claims"][0]["by"], "verifier-1",
            "{scheme}"
        );
        assert!(
            report["serving_members"][1]["progress"].is_null(),
            "{scheme}"
        );
        // BUG-0375: a re-homed ledger's provenance, its heads included, in every format.
        let provenance = &report["provenance"];
        assert_eq!(
            provenance["source_host_id"], "09c509c509c509c509c509c509c509c5",
            "{scheme}"
        );
        assert_eq!(provenance["manifest_digest"], "sha256:ef", "{scheme}");
        assert_eq!(
            provenance["exported_at"], "2026-09-21T14:13:20Z",
            "{scheme}"
        );
        assert_eq!(provenance["heads"][0]["ref"], "main", "{scheme}");
        assert_eq!(provenance["heads"][0]["head"], "sha256:12", "{scheme}");
        let yaml = String::from_utf8_lossy(&get("yaml").stdout).into_owned();
        assert!(
            yaml.contains("source_ledger_id: b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9"),
            "{scheme}: {yaml}"
        );
        // A ledger with no provenance reads as before.
        let listed = cli(
            &dir,
            &[
                "-o",
                "json",
                "--tls-ca-file",
                &pki.authority.display().to_string(),
                "ledgers",
                "list",
                "--zone",
                "acme",
                "--control-endpoint",
                &endpoint,
            ],
        );
        assert!(listed.status.success(), "{scheme}: {listed:?}");
        let listed: Value = serde_json::from_slice(&listed.stdout).expect("JSON");
        assert_eq!(listed["ledgers"][0]["name"], "main-ledger", "{scheme}");
        assert!(
            listed["ledgers"][0].get("provenance").is_none(),
            "{scheme}: {listed}"
        );
        let terminal = get("terminal");
        let text = String::from_utf8_lossy(&terminal.stdout).into_owned();
        for line in [
            "re-homed from: ledger b9b9b9b9-b9b9-b9b9-b9b9-b9b9b9b9b9b9 of zone a9a9a9a9-a9a9-a9a9-a9a9-a9a9a9a9a9a9 on host 09c509c509c509c509c509c509c509c5, exported 2026-09-21T14:13:20Z",
            "manifest: sha256:ef",
            "head: main sha256:12",
            "served by (assigned; progress is member-reported):",
            "task mirror lease live, last session 2026-10-25T10:00:00Z",
            "declared assurance production (declared, not verified); binding accepted, current \
             under policy p-3 until 2027-01-01T00:00:00Z",
            "reported #7 at 2026-10-25T09:59:00Z (serving), received 2026-10-25T10:00:00Z, \
             checkpoint sha256:ab",
            "task mirror lease none",
            "declared assurance development (declared, not verified)",
            "no report yet",
        ] {
            assert!(text.contains(line), "{scheme}: `{line}` in {text}");
        }
        assert!(!text.contains("stale"), "{scheme}: {text}");
        answers.push(report);
    }
    assert_eq!(
        answers[0], answers[1],
        "the same members over REST and gRPC"
    );
}

/// BUG-0390: a re-homed ledger its re-home has not filled is never listed as an ordinary one:
/// `ledgers list` and `ledgers get` mark it, in every format and alike over REST and gRPC, and
/// `ledgers get` tells the operator to run the same import again; an ordinary ledger is not marked.
#[test]
fn a_ledger_its_rehome_did_not_fill_is_marked_on_both_transports() {
    let dir = scratch("import-incomplete");
    let pki = pki(&dir);
    let address = serve(rest().merge(grpc()), &pki, Seen::default());
    let mut answers = Vec::new();
    for scheme in ["https", "grpcs"] {
        let endpoint = format!("{scheme}://localhost:{}", address.port());
        let ca = pki.authority.display().to_string();
        let run = |format: &str, command: &[&str]| {
            let mut args = vec!["-o", format, "--tls-ca-file", &ca, "ledgers"];
            args.extend_from_slice(command);
            args.extend_from_slice(&["--zone", "acme", "--control-endpoint", &endpoint]);
            let output = cli(&dir, &args);
            assert!(output.status.success(), "{scheme}: {output:?}");
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let listed: Value = serde_json::from_str(&run("json", &["list"])).expect("JSON");
        assert_eq!(listed["ledgers"][0]["name"], "main-ledger", "{scheme}");
        assert!(
            listed["ledgers"][0].get("import_incomplete").is_none(),
            "{scheme}: an ordinary ledger is not marked: {listed}"
        );
        assert_eq!(listed["ledgers"][1]["name"], "copy-crash", "{scheme}");
        assert_eq!(listed["ledgers"][1]["import_incomplete"], true, "{scheme}");
        assert_eq!(listed["ledgers"][1]["state"], "active", "{scheme}");
        let text = run("terminal", &["list"]);
        let line = |name: &str| {
            text.lines()
                .find(|line| line.contains(name))
                .unwrap_or_default()
                .to_owned()
        };
        assert!(
            line("copy-crash").contains("import incomplete: run the same import again"),
            "{scheme}: {text}"
        );
        assert!(!line("main-ledger").contains("import"), "{scheme}: {text}");

        let got: Value = serde_json::from_str(&run("json", &["get", "copy-crash"])).expect("JSON");
        assert_eq!(got["import_incomplete"], true, "{scheme}");
        let yaml = run("yaml", &["get", "copy-crash"]);
        assert!(yaml.contains("import_incomplete: true"), "{scheme}: {yaml}");
        let text = run("terminal", &["get", "copy-crash"]);
        for said in [
            "import:  incomplete: the re-home that created this ledger has not filled it, and it \
             serves no pull and takes no push until it is",
            "run the same `permguard ledgers import` again, the archive of the manifest below as \
             this ledger, and it fills it",
            "manifest: sha256:ef",
        ] {
            assert!(text.contains(said), "{scheme}: `{said}` in {text}");
        }
        let plain = run("terminal", &["get", "main-ledger"]);
        assert!(!plain.contains("import:"), "{scheme}: {plain}");
        answers.push((listed, got));
    }
    assert_eq!(
        answers[0], answers[1],
        "the same answers over REST and gRPC"
    );
}

/// DEC-0008 option A (BUG-0050, BUG-0180, BUG-0253): what the operator has to fix at the
/// transport, a certificate refused at the handshake or a scheme that does not match the
/// listener, exits `64` with the code that names it, over REST and gRPC alike and from every
/// command; a listener that does not answer still exits `69`.
/// `inspect` shows the configured credential on the handshake, as every command does: a listener
/// that asks a client certificate (`client_auth: credential`) answers its probe, which fails the
/// handshake without one (`req1-iam-community.md` CL CLI: `inspect` probes each configured Plane).
#[test]
fn inspect_shows_the_configured_credential_to_a_listener_that_asks_one() {
    let dir = scratch("inspect-mutual");
    let pki = pki(&dir);
    let key = dir.join("client.key");
    std::fs::write(&key, &pki.client_key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mutual = serve_with(
        rest().merge(grpc()),
        TlsSettings::new(&pki.certificate, &pki.key).with_client_auth(ClientAuth::Credential),
        Seen::default(),
        Arc::new(Bearers),
    );
    let endpoint = format!("https://localhost:{}", mutual.port());
    let probe = |credential: &[&str]| -> Value {
        let mut args = vec![
            "-o",
            "json",
            "--tls-ca-file",
            pki.authority.to_str().unwrap(),
        ];
        args.extend_from_slice(credential);
        args.extend_from_slice(&["inspect", "--control-endpoint", &endpoint]);
        let output = cli(&dir, &args);
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    };
    let without = probe(&[]);
    assert_eq!(
        without["planes"][0]["reason"], "tls_client_certificate_required",
        "{without}"
    );
    let with = probe(&[
        "--credential-cert",
        pki.client_certificate.to_str().unwrap(),
        "--credential-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(with["planes"][0]["plane"], "control", "{with}");
    assert_eq!(with["planes"][0]["status"], "ready", "{with}");
}

/// `inspect` asks the Planes over `grpcs` as over `https`: a listener that asks a client
/// certificate (`client_auth: credential`) and is shown none answered and refused, exit `64`,
/// never unreachable; shown the configured credential, each answers ready.
#[test]
fn inspect_reports_a_data_plane_over_grpcs_that_asks_a_certificate() {
    let dir = scratch("inspect-mutual-grpcs");
    let pki = pki(&dir);
    let key = dir.join("client.key");
    std::fs::write(&key, &pki.client_key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mutual = serve_with(
        rest().merge(grpc()),
        TlsSettings::new(&pki.certificate, &pki.key).with_client_auth(ClientAuth::Credential),
        Seen::default(),
        Arc::new(Bearers),
    );
    let control = format!("grpcs://localhost:{}", mutual.port());
    let data = data_endpoint(&control);
    let probe = |credential: &[&str]| -> (Option<i32>, Value) {
        let mut args = vec![
            "-o",
            "json",
            "--tls-ca-file",
            pki.authority.to_str().unwrap(),
        ];
        args.extend_from_slice(credential);
        args.extend_from_slice(&[
            "inspect",
            "--control-endpoint",
            &control,
            "--data-endpoint",
            &data,
        ]);
        let output = cli(&dir, &args);
        let report =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"));
        (output.status.code(), report)
    };
    let (status, without) = probe(&[]);
    for (at, plane) in [(0, "control"), (1, "data")] {
        assert_eq!(without["planes"][at]["plane"], plane, "{without}");
        assert_eq!(without["planes"][at]["status"], "refused", "{without}");
        assert_eq!(
            without["planes"][at]["reason"], "tls_client_certificate_required",
            "{without}"
        );
    }
    assert_eq!(without["reachable"], 2, "{without}");
    assert_eq!(status, Some(64), "{without}");
    let (status, with) = probe(&[
        "--credential-cert",
        pki.client_certificate.to_str().unwrap(),
        "--credential-key",
        key.to_str().unwrap(),
    ]);
    for at in [0, 1] {
        assert_eq!(with["planes"][at]["status"], "ready", "{with}");
    }
    assert_eq!(
        with["planes"][1]["proves"],
        "permguard://cluster.local/global/local-region/platform/data-plane/default",
        "{with}"
    );
    assert_eq!(status, Some(0), "{with}");
}

/// A walk toward Planes whose listeners ask for a client certificate (`client_auth: credential`),
/// on ports of their own: the Control Plane's document over HTTPS, the Data Plane's over gRPC,
/// both linked from a process document on a listener that asks for nothing.
struct AskingWalk {
    dir: PathBuf,
    authority: String,
    certificate: String,
    key: String,
    start: String,
    /// Every `authorization` value the Planes received.
    seen: Seen,
}

impl AskingWalk {
    fn new(tag: &str) -> Self {
        let dir = scratch(tag);
        let pki = pki(&dir);
        let key = dir.join("client.key");
        std::fs::write(&key, &pki.client_key_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let seen = Seen::default();
        let asking = || {
            TlsSettings::new(&pki.certificate, &pki.key).with_client_auth(ClientAuth::Credential)
        };
        let control = serve_with(
            rest().merge(grpc()),
            asking(),
            Arc::clone(&seen),
            Arc::new(Bearers),
        );
        let mut routes = tonic::service::RoutesBuilder::default();
        routes.add_service(pdp::data_plane_server::DataPlaneServer::new(DataOnly));
        let data = serve_with(
            routes.routes().into_axum_router(),
            asking(),
            Arc::clone(&seen),
            Arc::new(Bearers),
        );
        let process_document = serde_json::json!({
            "state": "serving",
            "planes": {
                "control-plane": {
                    "state": "ready",
                    "server_configuration": format!(
                        "https://localhost:{}/.well-known/server-configuration",
                        control.port()
                    )
                },
                "data-plane": {
                    "state": "ready",
                    "grpc_endpoint": format!("https://localhost:{}", data.port())
                }
            }
        })
        .to_string();
        let process = serve(
            Router::new().route(
                "/.well-known/server-configuration",
                get(move || {
                    let body = process_document.clone();
                    async move { ([("content-type", "application/json")], body) }
                }),
            ),
            &pki,
            Seen::default(),
        );
        Self {
            start: format!("https://localhost:{}", process.port()),
            authority: pki.authority.display().to_string(),
            certificate: pki.client_certificate.display().to_string(),
            key: key.display().to_string(),
            dir,
            seen,
        }
    }

    /// `discover` from the process document, with `credential` flags and `environment`.
    fn run(&self, format: &str, credential: &[&str], environment: &[(&str, &str)]) -> Output {
        let mut command = permguard();
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("PERMGUARD_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&self.dir)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .envs(environment.iter().copied())
            .args(["-o", format, "--tls-ca-file", &self.authority])
            .args(credential)
            .args(["discover", &self.start])
            .output()
            .expect("the CLI runs")
    }
}

fn report_of(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
}

/// Without a credential, a Plane whose listener asks for a client certificate answered: `discover`
/// reports it asking for one, never unreachable, over HTTPS and over gRPC alike, and exits `64`,
/// the operator's to fix, as every command does before such a listener (`req1-iam-community.md`
/// CL CLI, `discover`; Configure a listener).
#[test]
fn discover_reports_a_linked_plane_that_asks_a_certificate_none_was_given_for() {
    let walk = AskingWalk::new("discover-asked");
    let without = walk.run("json", &[], &[]);
    let answered = report_of(&without);
    assert_eq!(without.status.code(), Some(64), "{answered}");
    for (at, plane, over) in [(0, "control-plane", "http"), (1, "data-plane", "grpc")] {
        let view = &answered["planes"][at];
        assert_eq!(view["plane"], plane, "{answered}");
        assert_eq!(view["over"], over, "{answered}");
        assert_eq!(view["asks_client_certificate"], true, "{answered}");
        assert!(view.get("unreachable").is_none(), "{answered}");
    }
    assert_eq!(answered["complete"], false, "{answered}");
    let text = walk.run("terminal", &[], &[]);
    assert_eq!(text.status.code(), Some(64), "{text:?}");
    let text = String::from_utf8_lossy(&text.stdout);
    assert_eq!(
        text.matches(
            "  asks for a client certificate: its document is read with --credential-cert and \
             --credential-key"
        )
        .count(),
        2,
        "{text}"
    );
    assert!(!text.contains("unreachable"), "{text}");
    assert!(
        text.contains(
            "some listeners ask for a client certificate: show one with --credential-cert and \
             --credential-key"
        ),
        "{text}"
    );
    assert!(!text.contains("some links did not answer"), "{text}");
}

/// `discover` shows the operator's credential, by its flags or by its variables, to every listener
/// of the walk that asks for one, the Planes a process document links to included, over HTTPS and
/// over gRPC alike: every document is read, and no token is sent (`req1-iam-community.md` CL CLI,
/// `discover`).
#[test]
fn discover_shows_the_credential_to_a_linked_plane_that_asks_one() {
    let walk = AskingWalk::new("discover-shown");
    let (cert, key) = (walk.certificate.as_str(), walk.key.as_str());
    for (credential, environment) in [
        (
            &["--credential-cert", cert, "--credential-key", key][..],
            &[][..],
        ),
        (
            &[][..],
            &[
                ("PERMGUARD_CREDENTIAL_CERT", cert),
                ("PERMGUARD_CREDENTIAL_KEY", key),
            ][..],
        ),
    ] {
        let with = walk.run("json", credential, environment);
        let read = report_of(&with);
        assert_eq!(with.status.code(), Some(0), "{read}: {with:?}");
        for (at, plane, over) in [(0, "control-plane", "http"), (1, "data-plane", "grpc")] {
            let view = &read["planes"][at];
            assert_eq!(view["plane"], plane, "{read}");
            assert_eq!(view["over"], over, "{read}");
            assert!(view.get("asks_client_certificate").is_none(), "{read}");
            assert!(view.get("unreachable").is_none(), "{read}");
        }
        assert_eq!(read["complete"], true, "{read}");
    }
    let seen = walk.seen.lock().unwrap();
    assert!(!seen.is_empty(), "the Planes were reached");
    assert!(seen.iter().all(Option::is_none), "no token is sent");
}

#[test]
fn a_refused_certificate_or_a_wrong_scheme_is_the_operators_to_fix_on_every_transport() {
    let dir = scratch("handshake");
    let pki = pki(&dir);
    let key = dir.join("client.key");
    std::fs::write(&key, &pki.client_key_pem).unwrap();
    std::fs::write(
        dir.join("check.json"),
        r#"{"subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"budget"}}"#,
    )
    .unwrap();
    let mutual = serve_with(
        rest().merge(grpc()),
        TlsSettings::new(&pki.certificate, &pki.key).with_client_auth(ClientAuth::Credential),
        Seen::default(),
        Arc::new(Bearers),
    );
    let plain = serve_with(
        rest().merge(grpc()),
        None,
        Seen::default(),
        Arc::new(Bearers),
    );
    let closed = permguard_conformance::ports::free_port().unwrap();
    // A listener that accepts every connection and closes it at once (BUG-0449).
    let closing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dropping = closing.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for connection in closing.incoming() {
            drop(connection);
        }
    });
    let ca = pki.authority.to_str().unwrap();
    let cert = pki.client_certificate.to_str().unwrap();
    let key = key.to_str().unwrap();
    let identity = [
        "--tls-ca-file",
        ca,
        "--credential-cert",
        cert,
        "--credential-key",
        key,
    ];
    let expired = pki.expired_client.to_str().unwrap();
    // A certificate is the credential its tokens are asked with at the Authority Plane; the
    // handshake that shows it fails first, so the Authority Plane is never reached.
    let authority = format!("https://localhost:{closed}");
    let expired = [
        "--tls-ca-file",
        ca,
        "--credential-cert",
        expired,
        "--credential-key",
        key,
        "--platform-endpoint",
        &authority,
    ];
    let workspace = dir.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let init = cli(&dir, &["-w", workspace.to_str().unwrap(), "init"]);
    assert!(init.status.success(), "{init:?}");

    // (endpoint, flags, the code, the status)
    let cases: Vec<(String, &[&str], &str, i32)> = vec![
        (
            format!("https://localhost:{}", mutual.port()),
            &identity[..2],
            "tls_client_certificate_required",
            64,
        ),
        (
            format!("grpcs://localhost:{}", mutual.port()),
            &identity[..2],
            "tls_client_certificate_required",
            64,
        ),
        (
            format!("https://localhost:{}", mutual.port()),
            &expired,
            // Refused at the handshake, or, where the handshake ends before the listener judges
            // the certificate, before any token is asked with it.
            "tls_handshake_failed|usage",
            64,
        ),
        (
            format!("grpcs://localhost:{}", mutual.port()),
            &expired,
            // Refused at the handshake, or, where the handshake ends before the listener judges
            // the certificate, before any token is asked with it.
            "tls_handshake_failed|usage",
            64,
        ),
        (
            format!("http://localhost:{}", mutual.port()),
            &[],
            "tls_expected",
            64,
        ),
        (
            format!("grpc://localhost:{}", mutual.port()),
            &[],
            "tls_expected",
            64,
        ),
        (
            format!("https://localhost:{}", plain.port()),
            &identity[..2],
            "plaintext_expected",
            64,
        ),
        (
            format!("grpcs://localhost:{}", plain.port()),
            &identity[..2],
            "plaintext_expected",
            64,
        ),
        (
            format!("https://localhost:{closed}"),
            &identity[..2],
            "connection_refused",
            69,
        ),
        // Over gRPC a port nothing listens on, a name that does not resolve and a connection
        // closed at once are the world's, named as over HTTP (BUG-0449, BUG-0493).
        (
            format!("grpcs://localhost:{closed}"),
            &identity[..2],
            "connection_refused",
            69,
        ),
        (
            format!("grpc://localhost:{closed}"),
            &[],
            "connection_refused",
            69,
        ),
        (
            "https://nonexistent.invalid:6443".to_owned(),
            &identity[..2],
            "resolve_failed",
            69,
        ),
        (
            "grpcs://nonexistent.invalid:6443".to_owned(),
            &identity[..2],
            "resolve_failed",
            69,
        ),
        (
            format!("http://localhost:{dropping}"),
            &[],
            "transport_failed|malformed_response",
            69,
        ),
        (
            format!("grpc://localhost:{dropping}"),
            &[],
            "transport_failed|malformed_response",
            69,
        ),
    ];
    for (endpoint, flags, code, status) in cases {
        let grpc = endpoint.starts_with("grpc");
        let mut commands: Vec<Vec<String>> = vec![
            vec![
                "zones".into(),
                "list".into(),
                "--control-endpoint".into(),
                endpoint.clone(),
            ],
            vec![
                "check".into(),
                "--file".into(),
                "check.json".into(),
                "--zone".into(),
                "acme".into(),
                "--ledger".into(),
                "main-ledger".into(),
                "--data-endpoint".into(),
                data_endpoint(&endpoint),
            ],
            // A remote's first contact is its proof, asked of whatever answers before anything
            // else: the same refusals.
            vec![
                "-w".into(),
                workspace.to_str().unwrap().into(),
                "--platform-anchor".into(),
                ca.into(),
                "remote".into(),
                "add".into(),
                "origin".into(),
                "permguard://cluster.local/global/local-region/platform/control-plane/default".into(),
                "--url".into(),
                endpoint.clone(),
            ],
            vec![
                "--platform-anchor".into(),
                ca.into(),
                "clone".into(),
                "permguard://cluster.local/global/local-region/platform/control-plane/default/tenants/platform/profile/native/zones/acme/ledgers/main-ledger".into(),
                dir.join(format!("clone-{code}-{grpc}"))
                    .to_str()
                    .unwrap()
                    .into(),
                "--url".into(),
                endpoint.clone(),
            ],
        ];
        if !grpc {
            commands.push(vec!["discover".into(), endpoint.clone()]);
        }
        for command in commands {
            // A remote is proved under the anchor, which takes TLS alone: in the clear it is
            // refused before any contact, `tls_expected` (D-1069).
            let clear = endpoint.starts_with("http://") || endpoint.starts_with("grpc://");
            let (code, status) = if clear && command.iter().any(|word| word == "--platform-anchor")
            {
                ("tls_expected", 64)
            } else {
                (code, status)
            };
            let mut args = vec!["-o", "json"];
            args.extend(flags.iter().copied());
            // The Platform Plane that names the Authority Plane a remote's proof is checked under,
            // named once.
            if !flags.contains(&"--platform-endpoint") {
                args.extend([
                    "--platform-endpoint",
                    authority.as_str(),
                    "--platform",
                    "permguard://cluster.local/global/local-region/platform/platform-plane",
                ]);
            }
            args.extend(command.iter().map(String::as_str));
            let output = cli(&dir, &args);
            let failure: Value = serde_json::from_slice(&output.stderr)
                .unwrap_or_else(|_| panic!("{command:?}: {output:?}"));
            // A connection closed without an answer reads as either, as over HTTP.
            assert_eq!(output.status.code(), Some(status), "{command:?}: {failure}");
            assert!(
                code.split('|')
                    .any(|code| failure["code"].as_str() == Some(code)),
                "{command:?}: {failure}"
            );
            if code == "tls_expected" || code == "plaintext_expected" {
                let other = match endpoint.split_once("://").map(|(scheme, _)| scheme) {
                    Some("http") => "https://",
                    Some("https") => "http://",
                    Some("grpc") => "grpcs://",
                    _ => "grpc://",
                };
                let message = failure["message"].as_str().unwrap_or_default();
                assert!(
                    message.contains(&format!("reach it as {other} instead")),
                    "{command:?}: {message}"
                );
                assert!(!message.contains("InvalidContentType"), "{message}");
            }
            if status == 69 {
                // The endpoint is named, never a bare "dns error" or "transport error".
                let message = failure["message"].as_str().unwrap_or_default();
                let named = endpoint.split_once("://").map_or("", |(_, rest)| rest);
                assert!(message.contains(named), "{command:?}: {message}");
                assert_eq!(failure["class"].as_str(), Some("unavailable"), "{failure}");
            }
        }
    }

    // A Platform Plane endpoint pointed at a plain listener is the operator's to fix, the whole URL
    // named (BUG-0369).
    let in_the_clear = format!("https://localhost:{}", plain.port());
    let command = ["authority", "identities", "list"];
    let mut args = vec![
        "-o",
        "json",
        "--tls-ca-file",
        ca,
        "--platform-endpoint",
        &in_the_clear,
        "--credential-cert",
        cert,
        "--credential-key",
        key,
    ];
    args.extend_from_slice(&command);
    let output = cli(&dir, &args);
    let failure: Value = serde_json::from_slice(&output.stderr)
        .unwrap_or_else(|_| panic!("{command:?}: {output:?}"));
    let message = failure["message"].as_str().unwrap_or_default();
    assert_eq!(
        (
            output.status.code(),
            failure["class"].as_str(),
            failure["code"].as_str()
        ),
        (Some(64), Some("validation"), Some("plaintext_expected")),
        "{command:?}: {failure}"
    );
    assert!(message.contains(&in_the_clear), "{command:?}: {message}");

    // A Plane whose listener asks for a client certificate is never sent a JWT's token
    // (`req1-iam-community.md` Example 4: the CLI with a JWT of an issuer), the Platform Plane read
    // first: the command says why and what to set.
    let jwt = dir.join("client.jwt");
    std::fs::write(
        &jwt,
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJwaXBlbGluZSJ9.c2lnbmF0dXJl\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let platform = format!(
        "https://localhost:{}",
        serve_platform(&pki, &format!("https://localhost:{closed}")).port()
    );
    let control = format!("https://localhost:{}", mutual.port());
    let command = ["zones", "list", "--control-endpoint", &control];
    let mut args = vec![
        "-o",
        "json",
        "--tls-ca-file",
        ca,
        "--platform-endpoint",
        &platform,
        "--credential-jwt-file",
        jwt.to_str().unwrap(),
    ];
    args.extend_from_slice(&command);
    let output = cli(&dir, &args);
    let failure: Value = serde_json::from_slice(&output.stderr)
        .unwrap_or_else(|_| panic!("{command:?}: {output:?}"));
    let message = failure["message"].as_str().unwrap_or_default();
    assert_eq!(
        (
            output.status.code(),
            failure["class"].as_str(),
            failure["code"].as_str()
        ),
        (
            Some(64),
            Some("validation"),
            Some("tls_client_certificate_required")
        ),
        "{command:?}: {failure}"
    );
    assert_eq!(
        message,
        format!(
            "localhost:{} asks for a client certificate, and this client proves itself with a JWT \
             of an issuer. Use a certificate (credential.cert, credential.key) or an SVID \
             (credential.spiffe.socket), or a listener without mutual TLS.",
            mutual.port()
        ),
        "{command:?}"
    );

    // A credential that cannot be used is named on both transports, with one code, never a
    // bare `transport error` (BUG-0450): a certificate and a key that do not belong together, and
    // a certificate file that holds no certificate.
    let server_key = pki.key.to_str().unwrap();
    for (certificate, key, said) in [
        (cert, server_key, "is not the key of its certificate"),
        (key, key, "holds no certificate"),
    ] {
        let mut codes = Vec::new();
        for scheme in ["https", "grpcs"] {
            let output = cli(
                &dir,
                &[
                    "-o",
                    "json",
                    "--tls-ca-file",
                    ca,
                    "--platform-endpoint",
                    &authority,
                    "--credential-cert",
                    certificate,
                    "--credential-key",
                    key,
                    "zones",
                    "list",
                    "--control-endpoint",
                    &format!("{scheme}://localhost:{}", mutual.port()),
                ],
            );
            let failure: Value = serde_json::from_slice(&output.stderr)
                .unwrap_or_else(|_| panic!("{scheme}: {output:?}"));
            assert_eq!(output.status.code(), Some(64), "{scheme}: {failure}");
            let message = failure["message"].as_str().unwrap_or_default();
            assert!(message.contains(said), "{scheme}: {message}");
            assert!(!message.contains("transport error"), "{scheme}: {message}");
            codes.push(failure["code"].as_str().unwrap_or_default().to_owned());
        }
        assert_eq!(codes[0], codes[1], "one code on both transports: {codes:?}");
    }
}

/// BUG-0312, DEC-0008: a `200` whose body is not a decision, `{}` or a `decision` that is not a
/// boolean, is refused as a malformed answer, exit `70` with `decode_failed`, never printed as a
/// deny; a real decision is printed as before.
#[test]
fn an_answer_that_is_not_a_decision_is_refused() {
    let dir = scratch("not-a-decision");
    for (body, status) in [
        ("{}", Some(70)),
        (r#"{"decision":"yes"}"#, Some(70)),
        (r#"{"decision":false}"#, Some(0)),
        (r#"{"decision":true}"#, Some(0)),
    ] {
        let answered = body.to_owned();
        let router = Router::new().route(
            "/access/v1/evaluation",
            // The request's body read before the answer, as a Plane reads it: an answer sent with
            // the body still unread closes the connection under it, and the client may meet the
            // reset before the answer.
            post(move |_request: axum::body::Bytes| {
                let answered = answered.clone();
                async move { ([("content-type", "application/json")], answered) }
            }),
        );
        let address = serve_with(router, None, Seen::default(), Arc::new(Bearers));
        let endpoint = format!("http://localhost:{}", address.port());
        for format in ["terminal", "json"] {
            let output = cli(
                &dir,
                &[
                    "-o",
                    format,
                    "check",
                    "--zone",
                    "acme",
                    "--ledger",
                    "main",
                    "--subject",
                    "user:alice",
                    "--action",
                    "read",
                    "--resource",
                    "doc:x",
                    "--data-endpoint",
                    &endpoint,
                ],
            );
            assert_eq!(output.status.code(), status, "{body} {format}: {output:?}");
            if status == Some(70) {
                let said = String::from_utf8_lossy(&output.stderr);
                assert!(said.contains("decode_failed"), "{body}: {said}");
                assert!(said.contains("decision"), "{body}: {said}");
                assert!(
                    output.stdout.is_empty()
                        || !String::from_utf8_lossy(&output.stdout).contains("DENY"),
                    "{body}"
                );
            }
        }
    }
}

/// SEC-021, D-883 (`req1-iam-community.md` Who the server is, CL CLI): a Plane whose certificate's
/// URI SAN is another identifier is refused in the handshake, before anything is sent, over both
/// transports, `identity_mismatch`; `--tls-skip-verify` skips the DNS name, never the proof.
#[test]
fn sec_021_a_plane_whose_uri_san_is_another_identifier_is_refused_before_anything_is_sent() {
    let dir = scratch("wrong-san");
    let pki = pki(&dir);
    let seen = Seen::default();
    let address = serve(rest().merge(grpc()), &pki, Arc::clone(&seen));
    let token = token_file(&dir);
    let key = token_key(&token);
    for scheme in ["https", "grpcs"] {
        // The Data Plane's listener, asked as the Control Plane: its certificate names
        // `…/data-plane/local`.
        let wrong = data_endpoint(&format!("{scheme}://localhost:{}", address.port()));
        // `--tls-skip-verify` is refused over grpcs on its own (BUG-0331): https alone.
        let mut trusts = vec![vec!["--tls-ca-file", pki.authority.to_str().unwrap()]];
        if scheme == "https" {
            trusts.push(vec!["--tls-skip-verify"]);
        }
        for trust in trusts {
            // A token is never sent with the DNS check off: that run carries none.
            let mut args = vec!["-o", "json"];
            if trust[0] != "--tls-skip-verify" {
                args.extend([
                    "--token-file",
                    token.to_str().unwrap(),
                    "--token-key-file",
                    key.to_str().unwrap(),
                ]);
            }
            args.extend(trust.iter().copied());
            args.extend(["zones", "list", "--control-endpoint", &wrong]);
            let output = cli(&dir, &args);
            assert_eq!(
                output.status.code(),
                Some(64),
                "{scheme} {trust:?}: {output:?}"
            );
            // The refusal is the last line: `--tls-skip-verify` warns before it.
            let said = String::from_utf8_lossy(&output.stderr).into_owned();
            let failure: Value = serde_json::from_str(said.lines().last().unwrap_or_default())
                .unwrap_or_else(|_| panic!("{scheme}: {output:?}"));
            assert_eq!(failure["code"], "identity_mismatch", "{scheme}: {failure}");
            let message = failure["message"].as_str().unwrap_or_default();
            assert!(
                message.contains(
                    "permguard://cluster.local/global/local-region/platform/control-plane/default"
                ) && message.contains(
                    "permguard://cluster.local/global/local-region/platform/data-plane/default"
                ),
                "{scheme}: {message}"
            );
        }
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no request reached the plane: {:?}",
        seen.lock().unwrap()
    );
    // The same Plane at its own listener answers.
    let right = cli(
        &dir,
        &[
            "--tls-ca-file",
            pki.authority.to_str().unwrap(),
            "--token-file",
            token.to_str().unwrap(),
            "--token-key-file",
            token_key(&token).to_str().unwrap(),
            "zones",
            "list",
            "--control-endpoint",
            &format!("https://localhost:{}", address.port()),
        ],
    );
    assert_eq!(right.status.code(), Some(0), "{right:?}");
}
