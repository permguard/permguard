// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! DPoP end to end on a running all-in-one (`req1-iam-community.md` Token profiles, Exchange it
//! for a token, What a Plane checks, Who can use mTLS; SEC-004, SEC-017, SEC-020).
//!
//! A workload attested by a test certificate asks the Authority Plane's real `/token`, over REST
//! and over gRPC, for a token toward the Control Plane's TLS listener: it sends a DPoP proof of its
//! key and is given a token of `token_type` `DPoP`, `cnf.jkt` its key's thumbprint, `aud` the
//! Control Plane. Its first call on a connection is refused `use_dpop_nonce` with the replica's
//! `DPoP-Nonce`, signed again and retried once on the same connection, and served; a gRPC channel's
//! next call is served without a refusal. The same token sent as `Bearer` is refused, and so is a
//! `jkt` token on a `credential` listener, where the certificate-bound token of the same workload
//! is admitted; a proof sent twice is refused `dpop_proof_replayed`. A rotated certificate gives a
//! token of the new key's thumbprint on a new connection. A workload whose credential is a JWT of
//! an `oidc` source binds a key of its own, gets a `DPoP` token bound to it and is served the same
//! way.

#![allow(clippy::expect_used)]

mod support;

/// The test the offline command lines run in.
const OFFLINE: &str = "an_offline_command_line_in_a_process_of_its_own";

#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    support::hosts::offline_entry();
}

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use permguard_authority_contract::management::{Attach, NewIdentity};
use permguard_authority_plane::state::files::FileTable;
use permguard_client::Failure;
use permguard_client::authority::TokenAsk;
use permguard_peer_client::credentials::{
    Authorizer, Certificate, CertificateCredential, Listener,
};
use permguard_peer_client::narrate::Silent;
use permguard_peer_client::tls::{Secret, TlsOptions};
use permguard_peer_client::token_source::{
    self, AuthorityPlane, Jwt, Profile, Renewal, TokenSource,
};

/// The development Authority Plane's identifier, as its credential names it.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The Control Plane, on a TLS listener: DPoP.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/default";
/// The Data Plane, on a `credential` listener: mTLS.
const DATA_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/default";
/// The applications of the platform the test's authority attests, of type `administration`.
const ATTESTED: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/application/";
/// The workload of type `administration` a JWT of the `oidc` source [`IDP`] proves.
const JWT_WORKLOAD: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/pipeline";
/// The `oidc` source of `platform`, of type `administration`, that proves [`JWT_WORKLOAD`].
const IDP: &str = "corp-idp";
/// Its issuer, and the audience its JWTs name.
const ISSUER: &str = "https://idp.acme.com";
const AUDIENCE: &str = "permguard";

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

fn free_port() -> u16 {
    support::ports::free_port()
}

/// The scratch directory, the volume, removed at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The runtime running on a scratch directory, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A certificate's files and its DER.
type Issued = (PathBuf, PathBuf, Vec<u8>);

/// An authority, the listeners' certificates, the Planes' credentials and the workload's two
/// certificates, the first and the one it rotates to, each on a key of its own.
struct Pki {
    ca: PathBuf,
    workload: Issued,
    first: Issued,
    renewed: Issued,
}

fn pki(dir: &Path) -> Pki {
    let tls = dir.join("tls");
    std::fs::create_dir_all(&tls).expect("the tls folder");
    let write = |name: &str, text: &str| {
        let path = tls.join(name);
        std::fs::write(&path, text).expect("written");
        path
    };
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let authority = params.self_signed(&authority_key).expect("self-signed");
    let issuer = rcgen::Issuer::from_params(&params, &authority_key);
    let ca = write("ca.pem", &authority.pem());
    // Its key too: provisioning signs the Host's own credential with it once the Host's
    // identity is open, every space starting with its credential.
    write("ca.key", &authority_key.serialize_pem());
    let issue = |stem: &str, names: Vec<String>, uri: Option<String>| {
        let mut asked = rcgen::CertificateParams::new(names).expect("parameters");
        asked
            .distinguished_name
            .push(rcgen::DnType::CommonName, stem);
        if let Some(uri) = uri {
            asked.subject_alt_names = vec![rcgen::SanType::URI(
                rcgen::string::Ia5String::try_from(uri).expect("a URI"),
            )];
            asked.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            ];
        }
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let certificate = asked.signed_by(&key, &issuer).expect("signed");
        (
            write(&format!("{stem}.pem"), &certificate.pem()),
            write(&format!("{stem}.key"), &key.serialize_pem()),
            certificate.der().to_vec(),
        )
    };
    let _ = issue("server", vec!["localhost".to_owned()], None);
    // The development administrator's, under the volume's local authority, which this test's is:
    // the Authority Plane's first start makes its identity, never its certificate.
    let _ = issue(
        "administrator",
        Vec::new(),
        Some(
            permguard_host::credential::DEVELOPMENT_PEOPLE[0]
                .identifier
                .to_owned(),
        ),
    );
    let _ = issue(
        "authority-plane",
        Vec::new(),
        Some(AUTHORITY_PLANE.to_owned()),
    );
    // The Platform Plane's, which its listener serves and every Host proves under the anchor.
    let _ = issue(
        "platform-plane",
        Vec::new(),
        Some(support::PLATFORM_PLANE.to_owned()),
    );
    let _ = issue("control-plane", Vec::new(), Some(CONTROL_PLANE.to_owned()));
    let _ = issue("data-plane", Vec::new(), Some(DATA_PLANE.to_owned()));
    let workload = format!("{ATTESTED}orders");
    let first = issue("orders-first", Vec::new(), Some(workload.clone()));
    let renewed = issue("orders-renewed", Vec::new(), Some(workload));
    let current = (
        tls.join("orders.pem"),
        tls.join("orders.key"),
        first.2.clone(),
    );
    std::fs::copy(&first.0, &current.0).expect("in place");
    std::fs::copy(&first.1, &current.1).expect("in place");
    Pki {
        ca,
        workload: current,
        first,
        renewed,
    }
}

/// Puts `issued` in place of the workload's credential, as a renewal does.
fn rotate(pki: &Pki, issued: &Issued) {
    std::fs::copy(&issued.0, &pki.workload.0).expect("the certificate replaced");
    std::fs::copy(&issued.1, &pki.workload.1).expect("the key replaced");
}

/// The ports the runtime listens on, and the one in front of the Control Plane.
#[derive(Clone, Copy)]
struct Ports {
    authority: u16,
    control: u16,
    front: u16,
    data: u16,
    host: u16,
}

fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        authority: free_port(),
        control: free_port(),
        front: free_port(),
        data: free_port(),
        host: free_port(),
    };
    // A proof's `htu` is compared with the listener's public URL: where the client reaches it,
    // `localhost`, and the Control Plane through the port in front of it.
    let public = |port: u16, client_auth: &str, public_url: Option<u16>| {
        let tls = format!(
            "tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: {client_auth} }}"
        );
        let url = public_url
            .map(|front| format!("public_url: https://localhost:{front}, "))
            .unwrap_or_default();
        format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port}, {url}{tls} }}\n    \
             grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}"
        )
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {}\
             authorityPlane:\n  public:\n    {}\n\
             \x20 credential: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  name: default\n  public:\n    {}\n\
             \x20 credential: {{ cert: tls/control-plane.pem, key: tls/control-plane.key }}\n\
             dataPlane:\n  name: default\n  public:\n    {}\n\
             \x20 credential: {{ cert: tls/data-plane.pem, key: tls/data-plane.key }}\n",
            ports.host,
            support::platform(free_port(), &format!("https://localhost:{}", ports.authority), &support::SHARED),
            public(ports.authority, "none", Some(ports.authority)),
            public(ports.control, "none", Some(ports.front)),
            public(ports.data, "credential", None),
        ),
    )
    .expect("the config writes");
    ports
}

/// Starts the runtime on `dir`, configured already, and waits until it serves.
fn start(dir: &Path) -> Running {
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    let running = Running(child);
    assert!(
        seen.contains("server.started"),
        "{seen}\n{}",
        std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
    );
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    running
}

/// A port that forwards every connection to `target`, counting them: what shows that a request
/// and its retry went on one connection.
fn counting(front: u16, target: u16) -> Arc<AtomicUsize> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", front)).expect("the front port");
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    std::thread::spawn(move || {
        for inbound in listener.incoming().flatten() {
            counted.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let Ok(outbound) = std::net::TcpStream::connect(("127.0.0.1", target)) else {
                    return;
                };
                let (Ok(mut inbound_read), Ok(mut outbound_write)) =
                    (inbound.try_clone(), outbound.try_clone())
                else {
                    return;
                };
                let upstream = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut inbound_read, &mut outbound_write);
                    let _ = outbound_write.shutdown(std::net::Shutdown::Write);
                });
                let (mut outbound_read, mut inbound_write) = (outbound, inbound);
                let _ = std::io::copy(&mut outbound_read, &mut inbound_write);
                let _ = inbound_write.shutdown(std::net::Shutdown::Write);
                let _ = upstream.join();
            });
        }
    });
    connections
}

/// The development administrator's certificate and key, as provisioning wrote them, under the
/// test's authority `pki`.
fn administrator(dir: &Path, pki: &Pki) -> TlsOptions {
    TlsOptions {
        cert_file: Some(dir.join("tls").join("administrator.pem")),
        key_file: Some(dir.join("tls").join("administrator.key")),
        ..anchors(pki)
    }
}

fn anchors(pki: &Pki) -> TlsOptions {
    TlsOptions {
        ca_file: Some(pki.ca.clone()),
        ..TlsOptions::default()
    }
}

/// Starts the runtime once, bootstraps its administrator offline, proved by the test's authority
/// as the Identity Source `test-ca`, then as that administrator, by its certificate, registers the
/// identity of the workload `orders` admitting it, which reads the Control Plane's catalogue and
/// evaluates on the Data Plane; then stops.
fn first_start(dir: &Path, pki: &Pki, ports: Ports) {
    // The first start makes the Authority Plane's space and no identity: its first
    // administrator comes from `authority bootstrap`, offline, proved by the test's authority.
    drop(start(dir));
    support::hosts::authority_bootstrap(
        OFFLINE,
        dir,
        &support::hosts::administrator_bundle("test-ca", &pki.ca),
    );
    let running = start(dir);
    let endpoint = format!("https://localhost:{}", ports.authority);
    let token =
        permguard_client::authority::client(&endpoint, &administrator(dir, pki), Box::new(Silent))
            .expect("the Authority Plane's client")
            .issue_token(&TokenAsk {
                client_id: permguard_host::credential::DEVELOPMENT_PEOPLE[0]
                    .identifier
                    .to_owned(),
                ..TokenAsk::default()
            })
            .unwrap_or_else(|failure| panic!("the administrator's token: {}", failure.detail))
            .access_token;
    let client = permguard_client::authority::management(
        &endpoint,
        &TlsOptions {
            token: Some(Secret::new(token.into_bytes())),
            // Bound to the certificate, the token travels beside it.
            ..administrator(dir, pki)
        },
        Box::new(Silent),
    )
    .expect("the Authority Plane's client");
    client
        .create_identity(
            "",
            "platform",
            &NewIdentity {
                name: "orders".to_owned(),
                r#type: Some("administration".to_owned()),
                sources: vec!["test-ca".to_owned()],
                subject: Some(format!("{ATTESTED}orders")),
                ..NewIdentity::default()
            },
        )
        .unwrap_or_else(|failure| panic!("orders's identity: {}", failure.detail));
    client
        .attach_permission(
            "",
            "platform",
            "orders",
            &Attach {
                resource: CONTROL_PLANE.to_owned(),
                assignments: vec![
                    "ledger-reader@plane/control/tenant/platform/profile/native/*".to_owned(),
                ],
                ..Attach::default()
            },
        )
        .unwrap_or_else(|failure| panic!("orders's permission: {}", failure.detail));
    client
        .attach_permission(
            "",
            "platform",
            "orders",
            &Attach {
                resource: DATA_PLANE.to_owned(),
                assignments: vec![
                    "evaluator@plane/data/tenant/platform/profile/native/*".to_owned(),
                ],
                ..Attach::default()
            },
        )
        .unwrap_or_else(|failure| panic!("orders's permission: {}", failure.detail));
    drop(running);
}

/// A source's requests toward one destination, recording the nonce each request was signed with:
/// `None` for a connection's first proof, the replica's once it gave one.
#[derive(Debug)]
struct Recorded {
    inner: Arc<dyn Authorizer>,
    nonces: Mutex<Vec<Option<String>>>,
}

impl Recorded {
    fn taken(&self) -> Vec<Option<String>> {
        std::mem::take(&mut *self.nonces.lock().expect("the record"))
    }
}

impl Authorizer for Recorded {
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        self.inner.certificate()
    }

    fn prepare(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
    ) -> Result<(), Failure> {
        self.inner.prepare(listener, certificate)
    }

    fn headers(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        self.nonces
            .lock()
            .expect("the record")
            .push(nonce.map(str::to_owned));
        self.inner
            .headers(listener, certificate, method, url, nonce)
    }

    fn refused(&self) {
        self.inner.refused();
    }
}

/// The same headers on every request: one proof sent as many times as it is asked.
#[derive(Debug)]
struct Fixed(Vec<(&'static str, String)>);

impl Authorizer for Fixed {
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        Ok(None)
    }

    fn prepare(&self, _: Listener, _: Option<&Arc<Certificate>>) -> Result<(), Failure> {
        Ok(())
    }

    fn headers(
        &self,
        _: Listener,
        _: Option<&Arc<Certificate>>,
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        Ok(self.0.clone())
    }
}

/// A token's claims.
fn claims_of(token: &Secret) -> serde_json::Value {
    permguard_host_core::token::claims_of(std::str::from_utf8(token.expose()).expect("text"))
        .expect("its claims")
}

/// The Control Plane's catalog at `url` with `tls`.
fn catalog(url: &str, tls: &TlsOptions) -> Box<dyn permguard_client::catalog::Catalog> {
    permguard_client::catalog::client(url, tls, Box::new(Silent), None)
        .expect("the catalog's client")
}

#[test]
fn sec_017_a_dpop_bound_token_from_token_end_to_end_on_both_protocols() {
    let dir = std::env::temp_dir().join(format!("permguard-dpop-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let pki = pki(&scratch.0);
    let ports = configure(&scratch.0);
    first_start(&scratch.0, &pki, ports);
    let _running = start(&scratch.0);
    let connections = counting(ports.front, ports.control);

    for (scheme, transport) in [("https", "REST"), ("grpcs", "gRPC")] {
        rotate(&pki, &pki.first);
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane::at(&format!("{scheme}://localhost:{}", ports.authority)),
                token_source::Credential::Certificate(CertificateCredential::new(
                    pki.workload.0.clone(),
                    pki.workload.1.clone(),
                )),
                None,
                Renewal::Workload,
                anchors(&pki),
            )
            .expect("a source"),
        );
        let jkt = |source: &TokenSource| {
            source
                .certificate()
                .expect("read")
                .expect("a credential")
                .proof_key
                .jkt()
                .to_owned()
        };

        // `/token` with a proof: `DPoP`, `cnf.jkt` the key's thumbprint, `aud` the Control Plane;
        // the source refuses any other `token_type` or confirmation it is answered with.
        let issued = source
            .token(Some(CONTROL_PLANE), Listener::Tls, None)
            .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));
        assert_eq!(issued.profile, Profile::Dpop, "{transport}");
        let claims = claims_of(&issued.token);
        assert_eq!(
            claims["cnf"],
            serde_json::json!({ "jkt": jkt(&source) }),
            "{transport}: one confirmation, the key's"
        );
        assert_eq!(claims["aud"], CONTROL_PLANE, "{transport}");

        // A Control Plane call: refused `use_dpop_nonce`, signed again with the replica's nonce and
        // sent once more on the same connection, served.
        let recorded = Arc::new(Recorded {
            inner: source.toward(Some(CONTROL_PLANE)),
            nonces: Mutex::new(Vec::new()),
        });
        let front = format!("{scheme}://localhost:{}", ports.front);
        let bound = catalog(
            &front,
            &TlsOptions {
                authorizer: Some(Arc::clone(&recorded) as Arc<dyn Authorizer>),
                ..anchors(&pki)
            },
        );
        let before = connections.load(Ordering::SeqCst);
        bound
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));
        let nonces = recorded.taken();
        assert_eq!(nonces.len(), 2, "{transport}: one retry: {nonces:?}");
        assert!(nonces[0].is_none(), "{transport}: the first proof has none");
        let nonce = nonces[1].clone().expect("the replica's nonce");
        let made = connections.load(Ordering::SeqCst) - before;
        assert_eq!(
            made,
            if transport == "REST" { 1 } else { 2 },
            "{transport}: the retry on its request's connection (gRPC: beside the handshake that \
             tells the listener's profile)"
        );
        // The next call: a gRPC channel signs with the nonce it holds and is served at once, on
        // the same connection; a REST request is a connection of its own, with its own retry.
        let before = connections.load(Ordering::SeqCst);
        bound
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));
        let nonces = recorded.taken();
        match transport {
            "REST" => {
                assert_eq!(nonces.len(), 2, "{transport}: {nonces:?}");
                assert_eq!(connections.load(Ordering::SeqCst) - before, 1);
            }
            _ => {
                assert_eq!(nonces, [Some(nonce.clone())], "{transport}: no refusal");
                assert_eq!(connections.load(Ordering::SeqCst) - before, 0);
            }
        }

        // The token sent as `Bearer`: refused.
        let bearer = catalog(
            &front,
            &TlsOptions {
                token: Some(issued.token.clone()),
                ..anchors(&pki)
            },
        );
        let refused = bearer
            .list_zones(None, None)
            .expect_err("a DPoP token is never sent as Bearer");
        assert_eq!(
            refused.reason,
            permguard_core::codes::common::UNAUTHENTICATED,
            "{transport}: {}",
            refused.detail
        );

        // One proof sent twice: served once, then refused as a replay.
        let token = std::str::from_utf8(issued.token.expose())
            .expect("text")
            .to_owned();
        let (method, url) = match transport {
            "REST" => (
                "GET",
                format!("https://localhost:{}/catalog/v1/zones", ports.front),
            ),
            _ => (
                "POST",
                format!(
                    "https://localhost:{}/permguard.control.v1.ZoneCatalog/ListZones",
                    ports.front
                ),
            ),
        };
        let proof = source
            .certificate()
            .expect("read")
            .expect("a credential")
            .proof_key
            .proof(
                method,
                &url,
                Some(&token),
                Some(&nonce),
                permguard_core::time::unix_now(),
            )
            .expect("a proof");
        let replayed = catalog(
            &front,
            &TlsOptions {
                authorizer: Some(Arc::new(Fixed(vec![
                    ("Authorization", format!("DPoP {token}")),
                    ("DPoP", proof),
                ]))),
                ..anchors(&pki)
            },
        );
        replayed
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{transport}: the proof once: {}", failure.detail));
        let again = replayed
            .list_zones(None, None)
            .expect_err("the same proof again");
        assert_eq!(
            again.reason,
            permguard_core::codes::iam::DPOP_PROOF_REPLAYED,
            "{transport}: {}",
            again.detail
        );

        // On the Data Plane's `credential` listener, with the workload's certificate: its
        // certificate-bound token is admitted, its `jkt` token refused.
        let data = format!("{scheme}://localhost:{}", ports.data);
        let with_certificate = |token: Secret| {
            permguard_client::pdp::client(
                &data,
                &TlsOptions {
                    cert_file: Some(pki.workload.0.clone()),
                    key_file: Some(pki.workload.1.clone()),
                    token: Some(token),
                    ..anchors(&pki)
                },
                Box::new(Silent),
            )
            .expect("the Data Plane's client")
            .evaluate(&serde_json::json!({}))
        };
        let certificate_bound = source
            .token(Some(DATA_PLANE), Listener::Mtls, None)
            .expect("a certificate-bound token");
        assert!(claims_of(&certificate_bound.token)["cnf"]["x5t#S256"].is_string());
        let admitted = with_certificate(certificate_bound.token);
        assert!(
            admitted.as_ref().err().is_none_or(
                |failure| failure.reason != permguard_core::codes::common::UNAUTHENTICATED
            ),
            "{transport}: admitted, whatever the empty request answers: {admitted:?}"
        );
        let key_bound = source
            .token(Some(DATA_PLANE), Listener::Tls, None)
            .expect("a key-bound token");
        assert!(claims_of(&key_bound.token)["cnf"]["jkt"].is_string());
        let refused =
            with_certificate(key_bound.token).expect_err("a DPoP token goes to TLS listeners");
        assert_eq!(
            refused.reason,
            permguard_core::codes::common::UNAUTHENTICATED,
            "{transport}: {}",
            refused.detail
        );

        // SEC-020: the certificate rotated on disk gives a token of the new key's thumbprint, on a
        // new connection, served.
        let first_jkt = jkt(&source);
        rotate(&pki, &pki.renewed);
        let before = connections.load(Ordering::SeqCst);
        bound
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{transport} after the rotation: {}", failure.detail));
        assert!(connections.load(Ordering::SeqCst) > before, "{transport}");
        let renewed = source
            .token(Some(CONTROL_PLANE), Listener::Tls, None)
            .expect("the token held");
        assert_eq!(
            claims_of(&renewed.token)["cnf"]["jkt"],
            jkt(&source),
            "{transport}"
        );
        assert_ne!(jkt(&source), first_jkt, "{transport}: another key");
        let _ = recorded.taken();
    }
}

/// A local issuer of JWTs: one ES256 key, its JWK, and the JWTs it signs, each with a `jti` of its
/// own.
struct Issuer {
    key: ring::signature::EcdsaKeyPair,
    signed: AtomicUsize,
}

impl Issuer {
    fn new() -> Self {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let random = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).expect("a key");
        Self {
            key: EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                pkcs8.as_ref(),
                &random,
            )
            .expect("a key"),
            signed: AtomicUsize::new(0),
        }
    }

    fn jwk(&self) -> serde_json::Value {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let point = self.key.public_key().as_ref();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        serde_json::json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "kid": "k-1",
            "x": encode(&point[1..33]), "y": encode(&point[33..]),
        })
    }

    /// A new JWT of `subject`, for five minutes.
    fn jwt(&self, subject: &str) -> String {
        use base64::Engine as _;
        let encode = |text: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        let now = permguard_core::time::unix_now();
        let jti = format!("jti-{}", self.signed.fetch_add(1, Ordering::SeqCst));
        let signing = format!(
            "{}.{}",
            encode(serde_json::json!({ "alg": "ES256", "kid": "k-1" }).to_string()),
            encode(
                serde_json::json!({
                    "iss": ISSUER, "aud": AUDIENCE, "sub": subject, "jti": jti,
                    "iat": now, "exp": now + 300,
                })
                .to_string()
            )
        );
        let signature = self
            .key
            .sign(&ring::rand::SystemRandom::new(), signing.as_bytes())
            .expect("signed");
        format!(
            "{signing}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.as_ref())
        )
    }
}

/// Writes, as `authority bootstrap` writes a source, offline, the runtime stopped, the `oidc`
/// source [`IDP`] of `platform`, of type `administration`, its JWKS `issuer`'s key as fetched now,
/// its rule mapping `pipeline/{name}` to a workload in the platform's identity pool.
fn seed_oidc_source(
    plane: &permguard_host_core::storage::Dir,
    options: permguard_host_core::storage::journal::Options,
    issuer: &Issuer,
) {
    use permguard_authority_plane::identity_sources::{self, IdentitySource, SourceState};
    use permguard_authority_plane::ports::{IdentitySourceRegistry as _, IdentitySourcesChange};

    let (table, _) =
        FileTable::<IdentitySource>::of_tenants(plane, identity_sources::STORE, options)
            .expect("the sources open");
    let sources = identity_sources::local::LocalSources::new(table);
    let serde_json::Value::Object(settings) = serde_json::json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "algorithms": ["ES256"],
        "map": [{
            "subject": "pipeline/{name}",
            "permguard": "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{name}",
        }],
    }) else {
        unreachable!("an object")
    };
    let now = permguard_core::time::unix_now();
    sources
        .change(
            None,
            IdentitySourcesChange {
                written: vec![IdentitySource {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    name: IDP.to_owned(),
                    r#type: Some(permguard_core::identifier::TenantType::Administration),
                    kind: identity_sources::OIDC.to_owned(),
                    state: SourceState::Active,
                    settings,
                    material: Some(serde_json::json!({
                        "jwks_at": now,
                        "keys": [issuer.jwk()],
                    })),
                }],
                removed: Vec::new(),
            },
            "test",
            now,
        )
        .expect("seeded");
}

/// SEC-017, SEC-063, Who can use mTLS ("a token got with a JWT is always bound to the caller's
/// key"): a workload whose credential is a JWT of an `oidc` source shows no certificate, binds a
/// key of its own and presents the JWT at the real `/token` with a proof of that key, over REST and
/// over gRPC; it is given a `DPoP` token bound to that key, `private_key_jwt`, and the Control
/// Plane's TLS listener serves it with that key's proofs. A JWT is spent once: each token asks
/// another.
#[test]
fn sec_017_a_jwt_s_token_is_bound_to_its_own_key_end_to_end_on_both_protocols() {
    let dir = std::env::temp_dir().join(format!("permguard-dpop-jwt-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let pki = pki(&scratch.0);
    let ports = configure(&scratch.0);
    drop(start(&scratch.0));
    let issuer = Arc::new(Issuer::new());
    {
        let volume =
            permguard_host_core::storage::volume::hold(&scratch.0).expect("the volume is held");
        let plane = permguard_host_core::storage::Dir::open(
            &permguard_host::spaces::state_at(
                &scratch.0,
                permguard_core::identifier::Kind::AuthorityPlane,
            )
            .expect("the space registry")
            .expect("the Authority Plane's space"),
        )
        .expect("the Authority Plane's directory");
        let options =
            volume.journal_options(permguard_host_core::storage::journal::Options::default());
        seed_oidc_source(&plane, options, &issuer);
        seed_identity(
            &plane,
            options,
            JWT_WORKLOAD,
            Some((IDP, "pipeline/pipeline")),
            &[(CONTROL_PLANE, "zone-manager@plane/control/*")],
        );
    }
    let _running = start(&scratch.0);
    let _connections = counting(ports.front, ports.control);

    for (scheme, transport) in [("https", "REST"), ("grpcs", "gRPC")] {
        let signer = Arc::clone(&issuer);
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane::at(&format!("{scheme}://localhost:{}", ports.authority)),
                token_source::Credential::Jwt(Jwt::provider(move || {
                    Ok(zeroize::Zeroizing::new(signer.jwt("pipeline/pipeline")))
                })),
                None,
                Renewal::Workload,
                anchors(&pki),
            )
            .expect("a source"),
        );
        let front = format!("{scheme}://localhost:{}", ports.front);
        catalog(
            &front,
            &TlsOptions {
                authorizer: Some(source.toward(Some(CONTROL_PLANE))),
                ..anchors(&pki)
            },
        )
        .list_zones(None, None)
        .unwrap_or_else(|failure| panic!("{transport}: the JWT: {}", failure.detail));
        let held = source
            .token(Some(CONTROL_PLANE), Listener::Tls, None)
            .expect("the token held");
        assert_eq!(held.profile, Profile::Dpop, "{transport}");
        let claims = claims_of(&held.token);
        assert_eq!(
            claims["cnf"],
            serde_json::json!({ "jkt": source.bound_jkt().expect("a key bound") }),
            "{transport}: bound to the workload's own key"
        );
        assert_eq!(claims["sub"], JWT_WORKLOAD, "{transport}");
        assert_eq!(claims["aud"], CONTROL_PLANE, "{transport}");
        assert_eq!(
            claims["permguard_identity_source"]["method"], "private_key_jwt",
            "{transport}"
        );
        assert_eq!(
            claims["permguard_identity_source"]["name"], IDP,
            "{transport}"
        );
    }
}

/// Writes, as `authority bootstrap` writes an identity, offline, the runtime stopped, the
/// assignments `(destination, <permission>@<selector>)` of the identity of `identifier`: one held
/// keeps its name and its sources; a new one admits the development's `local` source, its subject
/// its identifier, or, with `oidc`, that source of `platform` and the subject its JWTs name; one in
/// the identity pool is of type `administration`.
fn seed_identity(
    plane: &permguard_host_core::storage::Dir,
    options: permguard_host_core::storage::journal::Options,
    identifier: &str,
    oidc: Option<(&str, &str)>,
    assignments: &[(&str, &str)],
) {
    use permguard_authority_plane::identities::{self, Assignment, Identity, IdentityState};
    use permguard_authority_plane::identity_sources::SourceRef;
    use permguard_authority_plane::ports::{IdentitiesChange, IdentityDirectory as _};
    use permguard_authority_plane::subject::Subject;

    let (table, _) = FileTable::<Identity>::of_tenants(plane, identities::STORE, options)
        .expect("the identities open");
    let directory = identities::local::LocalDirectory::new(table);
    let key = Subject::parse(identifier).expect("a key");
    let now = permguard_core::time::unix_now();
    let assignments: Vec<Assignment> = assignments
        .iter()
        .enumerate()
        .map(|(at, (resource, written))| {
            let (permission, selector) = written.split_once('@').expect("an assignment");
            Assignment {
                id: format!("0198f2b1-0000-7000-8000-{:012}", at + 1),
                resource: Subject::parse(resource).expect("a destination"),
                permission: permission.to_owned(),
                selector: selector.to_owned(),
            }
        })
        .collect();
    let held = directory
        .all()
        .expect("the identities read")
        .into_iter()
        .find(|held| held.identifier == key);
    let written = match held {
        Some(held) => Identity {
            assignments,
            ..held
        },
        None => {
            let tenant = identities::owner_of(&key);
            let name = identifier
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_owned();
            let (source, subject) = match oidc {
                Some((source, subject)) => (source, Some(subject.to_owned())),
                None => (
                    "local",
                    (!identifier.ends_with('/')).then(|| identifier.to_owned()),
                ),
            };
            Identity {
                tenant,
                name,
                r#type: identifier
                    .contains("/identity-pool/")
                    .then_some(permguard_core::identifier::TenantType::Administration),
                subject,
                sources: vec![SourceRef {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    name: source.to_owned(),
                }],
                identifier: key,
                state: IdentityState::Active,
                description: String::new(),
                assignments,
                created_at: now,
                updated_at: now,
            }
        }
    };
    directory
        .change(
            None,
            IdentitiesChange {
                written: vec![written],
                removed: Vec::new(),
            },
            "test",
            now,
        )
        .expect("seeded");
}
