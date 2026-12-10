// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Certificate-bound tokens on a running all-in-one (iteration 06, D16, RFC 8705).
//!
//! The Authority Plane and the Control Plane ask for a client certificate and admit a connection
//! without one. A token asked over a connection presenting a certificate carries that
//! certificate's `x5t#S256`, and the Control Plane admits it only on a connection presenting the
//! same certificate: another certificate, or none, is refused `401`, over REST and over gRPC
//! alike. A token asked without a certificate is unbound, and admitted under `development`.

#![allow(clippy::expect_used)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use base64::Engine as _;
use permguard_client::narrate::Silent;
use permguard_client::tls::{Credential, TlsOptions};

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
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
        .port()
}

struct Running {
    child: Child,
    dir: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// An authority, a server certificate for `localhost`, and two client certificates.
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
    let authority_key = rcgen::KeyPair::generate().expect("a key");
    let authority = params.self_signed(&authority_key).expect("self-signed");
    let issuer = rcgen::Issuer::from_params(&params, &authority_key);
    let ca = write("ca.pem", &authority.pem());
    let issue = |stem: &str, names: Vec<String>| {
        let mut asked = rcgen::CertificateParams::new(names).expect("parameters");
        asked
            .distinguished_name
            .push(rcgen::DnType::CommonName, stem);
        let key = rcgen::KeyPair::generate().expect("a key");
        let certificate = asked.signed_by(&key, &issuer).expect("signed");
        (
            write(&format!("{stem}.pem"), &certificate.pem()),
            write(&format!("{stem}.key"), &key.serialize_pem()),
            certificate.der().to_vec(),
        )
    };
    let _ = issue("server", vec!["localhost".to_owned()]);
    Pki {
        ca,
        one: issue("client-one", vec!["client-one".to_owned()]),
        other: issue("client-other", vec!["client-other".to_owned()]),
    }
}

fn start(tag: &str) -> (Running, Pki, u16, u16) {
    let dir = std::env::temp_dir().join(format!("permguard-bound-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let pki = pki(&dir);
    let (authority, control, data, host) = (free_port(), free_port(), free_port(), free_port());
    // Both transports on one port, each asking for a client certificate and admitting none.
    let public = |port: u16| {
        let tls = "tls: { cert: tls/server.pem, key: tls/server.key, client_ca: tls/ca.pem, \
                   client_auth: optional }";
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
             host:\n  addr: 127.0.0.1:{host}\n\
             runtime:\n  planes: [authority, control, data]\n\
             authority:\n  url: https://localhost:{authority}\n\
             authorityPlane:\n  public:\n    {}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory, coordinator_root_ref: zone-root }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {}\n\
             dataPlane:\n  public:\n    {}\n",
            public(authority),
            public(control),
            public(data),
        ),
    )
    .expect("the config writes");
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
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
    let running = Running { child, dir };
    assert!(
        seen.contains("server.started"),
        "{seen}\n{}",
        std::fs::read_to_string(running.dir.join("stderr.log")).unwrap_or_default()
    );
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    (running, pki, authority, control)
}

/// The administrator's key the Authority Plane wrote on its first start.
fn admin_key(dir: &Path) -> (String, String) {
    let text = std::fs::read_to_string(dir.join("planes/authority/admin.key"))
        .expect("the administrator's key is written");
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name).map(str::trim).map(str::to_owned))
            .unwrap_or_else(|| panic!("no {name} in the key file"))
    };
    (field("access_key:"), field("secret_key:"))
}

fn tls(pki: &Pki, client: Option<&(PathBuf, PathBuf, Vec<u8>)>) -> TlsOptions {
    TlsOptions {
        ca_file: Some(pki.ca.clone()),
        cert_file: client.map(|(cert, _, _)| cert.clone()),
        key_file: client.map(|(_, key, _)| key.clone()),
        ..TlsOptions::default()
    }
}

fn token(endpoint: &str, tls: &TlsOptions, key: &(String, String)) -> String {
    permguard_client::authority::client(endpoint, tls, Box::new(Silent))
        .expect("the Authority Plane's client")
        .issue_token(&permguard_client::authority::TokenAsk {
            access_key: key.0.clone(),
            secret_key: zeroize::Zeroizing::new(key.1.clone()),
            scope: None,
            lifetime: None,
        })
        .unwrap_or_else(|failure| panic!("a token at {endpoint}: {}", failure.detail))
        .access_token
}

/// What the Control Plane at `endpoint` answers to `token` over `tls`: the zones, or the refusal.
fn zones(endpoint: &str, tls: &TlsOptions, token: &str) -> Result<usize, String> {
    let tls = TlsOptions {
        token: Some(Credential::new(token.as_bytes().to_vec())),
        ..tls.clone()
    };
    permguard_client::catalog::client(endpoint, &tls, Box::new(Silent))
        .expect("the catalog's client")
        .list_zones(None, None)
        .map(|zones| zones.len())
        .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
}

fn thumbprint(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, der))
}

#[test]
fn a_token_bound_to_a_certificate_is_refused_with_another_or_none() {
    let (running, pki, authority, control) = start("bound");
    let key = admin_key(&running.dir);
    for (scheme, secure) in [("https", "REST"), ("grpcs", "gRPC")] {
        let authority = format!("{scheme}://localhost:{authority}");
        let control = format!("{scheme}://localhost:{control}");
        let one = tls(&pki, Some(&pki.one));
        let other = tls(&pki, Some(&pki.other));
        let none = tls(&pki, None);

        let bound = token(&authority, &one, &key);
        let claims =
            permguard_host::authz::access_tokens::claims_of(&bound).expect("the claims read");
        assert_eq!(
            claims["cnf"]["x5t#S256"].as_str(),
            Some(thumbprint(&pki.one.2).as_str()),
            "{secure}: bound to the certificate it was asked with"
        );
        zones(&control, &one, &bound)
            .unwrap_or_else(|refused| panic!("{secure}: its own certificate: {refused}"));
        for (with, presented) in [("another certificate", &other), ("no certificate", &none)] {
            let refused = zones(&control, presented, &bound)
                .expect_err("a bound token replayed elsewhere is refused");
            assert!(
                refused.contains("unauthenticated"),
                "{secure}, {with}: {refused}"
            );
        }

        let unbound = token(&authority, &none, &key);
        let claims =
            permguard_host::authz::access_tokens::claims_of(&unbound).expect("the claims read");
        assert!(claims.get("cnf").is_none(), "{secure}: {claims}");
        zones(&control, &none, &unbound)
            .unwrap_or_else(|refused| panic!("{secure}: unbound, under development: {refused}"));
    }
}
