// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Certificate-bound tokens on a running all-in-one (`req1-iam-community.md` Token profiles,
//! RFC 8705).
//!
//! The Authority Plane's own listener asks for a client certificate without requiring one, verified
//! against the anchors of its `x509` Identity Sources; the Control Plane's listener is
//! `client_auth: credential`. A workload proved by its certificate obtains a token for the Control Plane that
//! carries the certificate's `x5t#S256`, and the Control Plane admits it only on a connection
//! presenting the same certificate: another certificate is refused `401`, and a connection with
//! none never completes its handshake, over REST and over gRPC alike. The workload's identity,
//! and the Identity Source that proves it, the administrator registers through the Authority
//! Plane's API with its certificate, no credential made for the workload (D33). The Control and
//! Data Planes answer as the identifiers of their credentials, issued by the test's own authority.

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

use base64::Engine as _;
use permguard_authority_contract::management::{Attach, NewIdentity};
use permguard_client::narrate::Silent;
use permguard_client::tls::{Secret, TlsOptions};

/// The development Authority Plane's identifier, as the volume's credential names it.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The Control Plane the tokens are asked for.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/default";
/// The applications of the platform the test's authority attests, of type `administration`.
const ATTESTED: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/application/";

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

/// An authority, a server certificate for `localhost`, and two client certificates attesting
/// two workloads.
struct Pki {
    ca: PathBuf,
    one: (PathBuf, PathBuf, Vec<u8>),
    other: (PathBuf, PathBuf, Vec<u8>),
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
    // The Authority Plane's own credential, under the test's authority: provisioning makes none
    // beside a PKI it did not make.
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
    // The Control Plane's and the Data Plane's, the identifiers their listeners answer as.
    let _ = issue("control-plane", Vec::new(), Some(CONTROL_PLANE.to_owned()));
    let _ = issue(
        "data-plane",
        Vec::new(),
        Some(
            "permguard://cluster.local/global/local-region/platform/data-plane/default".to_owned(),
        ),
    );
    Pki {
        ca,
        one: issue(
            "client-one",
            Vec::new(),
            Some(format!("{ATTESTED}client-one")),
        ),
        other: issue(
            "client-other",
            Vec::new(),
            Some(format!("{ATTESTED}client-other")),
        ),
    }
}

/// The ports the runtime listens on.
#[derive(Clone, Copy)]
struct Ports {
    authority: u16,
    control: u16,
    data: u16,
    host: u16,
}

fn configure(dir: &Path) -> Ports {
    let ports = Ports {
        authority: free_port(),
        control: free_port(),
        data: free_port(),
        host: free_port(),
    };
    // Both transports on one port: the Authority Plane asks for a client certificate by itself,
    // the other Planes require one.
    let public = |port: u16, client_auth: &str| {
        let tls = format!(
            "tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: {client_auth} }}"
        );
        format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n    \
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
            public(ports.authority, "none"),
            public(ports.control, "credential"),
            public(ports.data, "credential"),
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

fn tls(pki: &Pki, client: Option<&(PathBuf, PathBuf, Vec<u8>)>) -> TlsOptions {
    TlsOptions {
        ca_file: Some(pki.ca.clone()),
        cert_file: client.map(|(cert, _, _)| cert.clone()),
        key_file: client.map(|(_, key, _)| key.clone()),
        ..TlsOptions::default()
    }
}

/// A token for the Control Plane, with the certificate `tls` presents attesting `client_id`.
fn token(endpoint: &str, tls: &TlsOptions, client_id: &str) -> String {
    permguard_client::authority::client(endpoint, tls, Box::new(Silent))
        .expect("the Authority Plane's client")
        .issue_token(&permguard_client::authority::TokenAsk {
            client_id: client_id.to_owned(),
            resource: Some(CONTROL_PLANE.to_owned()),
            ..permguard_client::authority::TokenAsk::default()
        })
        .unwrap_or_else(|failure| panic!("a token at {endpoint}: {}", failure.detail))
        .access_token
}

/// What the Control Plane at `endpoint` answers to `token` over `tls`: the zones, or the refusal.
fn zones(endpoint: &str, tls: &TlsOptions, token: &str) -> Result<usize, String> {
    let tls = TlsOptions {
        token: Some(Secret::new(token.as_bytes().to_vec())),
        ..tls.clone()
    };
    permguard_client::catalog::client(endpoint, &tls, Box::new(Silent), None)
        .expect("the catalog's client")
        .list_zones(None, None)
        .map(|zones| zones.zones.len())
        .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
}

fn thumbprint(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, der))
}

#[test]
fn a_token_bound_to_a_certificate_is_refused_with_another_or_none() {
    let dir = std::env::temp_dir().join(format!("permguard-bound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let pki = pki(&scratch.0);
    let ports = configure(&scratch.0);
    first_start(&scratch.0, &pki, ports);
    let _running = start(&scratch.0);
    for (scheme, secure) in [("https", "REST"), ("grpcs", "gRPC")] {
        let authority = format!("{scheme}://localhost:{}", ports.authority);
        let control = format!("{scheme}://localhost:{}", ports.control);
        let one = tls(&pki, Some(&pki.one));
        let other = tls(&pki, Some(&pki.other));
        let none = tls(&pki, None);

        let bound = token(&authority, &one, &format!("{ATTESTED}client-one"));
        let claims =
            permguard_host::authz::access_tokens::claims_of(&bound).expect("the claims read");
        assert_eq!(
            claims["cnf"]["x5t#S256"].as_str(),
            Some(thumbprint(&pki.one.2).as_str()),
            "{secure}: bound to the certificate it was asked with"
        );
        assert_eq!(
            claims["sub"].as_str(),
            Some(format!("{ATTESTED}client-one").as_str())
        );
        assert_eq!(claims["aud"].as_str(), Some(CONTROL_PLANE), "{secure}");
        zones(&control, &one, &bound)
            .unwrap_or_else(|refused| panic!("{secure}: its own certificate: {refused}"));
        let refused = zones(&control, &other, &bound)
            .expect_err("a bound token replayed with another certificate is refused");
        assert!(refused.contains("unauthenticated"), "{secure}: {refused}");
        let refused = zones(&control, &none, &bound)
            .expect_err("no certificate, no handshake on a `credential` listener");
        assert!(
            refused.contains("tls_client_certificate_required"),
            "{secure}: {refused}"
        );
    }
}

/// Starts the runtime once, bootstraps its administrator offline, proved by the test's authority
/// as the Identity Source `test-ca`, then with the administrator's token, asked with its
/// certificate, registers `client-one`'s identity admitting it, which reads the Control Plane's
/// catalogue; then stops it.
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
    let administrator = TlsOptions {
        cert_file: Some(dir.join("tls").join("administrator.pem")),
        key_file: Some(dir.join("tls").join("administrator.key")),
        ..tls(pki, None)
    };
    let admin = permguard_client::authority::management(
        &endpoint,
        &TlsOptions {
            token: Some(Secret::new(
                permguard_client::authority::client(&endpoint, &administrator, Box::new(Silent))
                    .expect("the Authority Plane's client")
                    .issue_token(&permguard_client::authority::TokenAsk {
                        client_id: permguard_host::credential::DEVELOPMENT_PEOPLE[0]
                            .identifier
                            .to_owned(),
                        ..permguard_client::authority::TokenAsk::default()
                    })
                    .unwrap_or_else(|failure| {
                        panic!("the administrator's token: {}", failure.detail)
                    })
                    .access_token
                    .into_bytes(),
            )),
            // Bound to the certificate, the token travels beside it.
            ..administrator.clone()
        },
        Box::new(Silent),
    )
    .expect("the Authority Plane's client");
    let client_one = format!("{ATTESTED}client-one");
    admin
        .create_identity(
            "",
            "platform",
            &NewIdentity {
                name: "client-one".to_owned(),
                r#type: Some("administration".to_owned()),
                sources: vec!["test-ca".to_owned()],
                subject: Some(client_one),
                ..NewIdentity::default()
            },
        )
        .unwrap_or_else(|failure| panic!("client-one's identity: {}", failure.detail));
    admin
        .attach_permission(
            "",
            "platform",
            "client-one",
            &Attach {
                resource: CONTROL_PLANE.to_owned(),
                assignments: vec![
                    "ledger-reader@plane/control/tenant/platform/profile/native/*".to_owned(),
                ],
                ..Attach::default()
            },
        )
        .unwrap_or_else(|failure| panic!("client-one's permission: {}", failure.detail));
    drop(running);
}
