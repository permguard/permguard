// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The development volume's people, end to end (`req1-iam-community.md` What goes away, Who can
//! use mTLS).
//!
//! A fresh all-in-one under `autogenerate` makes no operator's client certificate and no bootstrap
//! principal: its local CA attests an administrator of `administration` and a developer of
//! `application`, and the Authority Plane registers that CA as the authority `local` at its first
//! start, with its CRL, the administrator given what `authority rights bootstrap` gives and the
//! developer every zone role of `application`. Each person exchanges the certificate for a token at
//! `/token`, on the Authority Plane's own listener, which asks for a certificate without requiring
//! one and verifies it against the authorities it holds; the developer's token, bound to the
//! certificate, then reaches a Control Plane whose listener is `client_auth: attestation`. A
//! certificate that is no attestation never completes the Authority Plane's handshake, and the
//! token says who the person is, never the certificate on the connection.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use permguard_client::narrate::Silent;
use permguard_client::tls::{Credential, TlsOptions};

/// The development Authority Plane, as provisioning attests it.
const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
/// The Control Plane the developer's token is asked for.
const CONTROL_PLANE: &str = "permguard://localhost/global/local/control-plane/local";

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

/// Writes the configuration: the Authority Plane in TLS, its listener asking for a certificate by
/// itself; the Control Plane in mTLS. Answers the Authority Plane's and the Control Plane's ports.
fn configure(dir: &Path) -> (u16, u16) {
    let (authority, control, data, host) = (free_port(), free_port(), free_port(), free_port());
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
             host:\n  addr: 127.0.0.1:{host}\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {}\
             authorityPlane:\n  public:\n    {}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory, coordinator_root_ref: zone-root }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  public:\n    {}\n\
             dataPlane:\n  public:\n    {}\n",
            support::platform(free_port(), &format!("https://localhost:{authority}")),
            public(authority, "none"),
            public(control, "attestation"),
            public(data, "attestation"),
        ),
    )
    .expect("the config writes");
    (authority, control)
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
    assert!(
        seen.contains("authority.development_seeded"),
        "the first start seeds the local authority: {seen}"
    );
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    running
}

/// A client trusting the volume's local CA, presenting the certificate `stem` provisioning wrote.
fn presenting(dir: &Path, stem: Option<&str>) -> TlsOptions {
    let tls = dir.join("tls");
    TlsOptions {
        ca_file: Some(tls.join("ca.pem")),
        cert_file: stem.map(|stem| tls.join(format!("{stem}.pem"))),
        key_file: stem.map(|stem| tls.join(format!("{stem}.key"))),
        ..TlsOptions::default()
    }
}

/// A token for `resource`, asked with the certificate `tls` presents attesting `identifier`.
fn token(
    endpoint: &str,
    tls: &TlsOptions,
    identifier: &str,
    resource: Option<&str>,
) -> Result<String, String> {
    permguard_client::authority::client(endpoint, tls, Box::new(Silent))
        .expect("the Authority Plane's client")
        .issue_token(&permguard_client::authority::TokenAsk {
            client_id: identifier.to_owned(),
            resource: resource.map(str::to_owned),
            ..permguard_client::authority::TokenAsk::default()
        })
        .map(|answer| answer.access_token)
        .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
}

/// The `x5t#S256` of the certificate in the PEM file `pem`: the SHA-256 of its DER.
fn thumbprint(pem: &Path) -> String {
    use base64::Engine as _;
    let text = std::fs::read_to_string(pem).expect("the certificate reads");
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM is base64");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, &der))
}

#[test]
fn the_development_people_are_attested_by_the_local_authority() {
    let dir = std::env::temp_dir().join(format!("permguard-people-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let (authority_port, control_port) = configure(&scratch.0);
    let _running = start(&scratch.0);
    let tls = scratch.0.join("tls");
    for file in ["client.pem", "client.key"] {
        assert!(
            !tls.join(file).exists(),
            "no operator's certificate: {file}"
        );
    }
    let administrator = format!("{AUTHORITY_PLANE}/tenants/administration/identity/administrator");
    let developer = format!("{AUTHORITY_PLANE}/tenants/application/identity/developer");

    for scheme in ["https", "grpcs"] {
        let authority = format!("{scheme}://localhost:{authority_port}");
        let control = format!("{scheme}://localhost:{control_port}");

        // The developer: a token bound to the certificate, of the tenant `application`, attested by
        // `local`, carrying the zone roles' operations, no role.
        let bound = token(
            &authority,
            &presenting(&scratch.0, Some("developer")),
            &developer,
            Some(CONTROL_PLANE),
        )
        .unwrap_or_else(|refused| panic!("{scheme}: the developer's token: {refused}"));
        let claims =
            permguard_host::authz::access_tokens::claims_of(&bound).expect("the claims read");
        assert_eq!(claims["sub"].as_str(), Some(developer.as_str()), "{scheme}");
        assert_eq!(claims["permguard_tenant"]["id"], "application", "{scheme}");
        assert_eq!(
            claims["permguard_attestation"]["authority"], "local",
            "{scheme}"
        );
        assert_eq!(claims["permguard_attestation"]["owner"], "platform");
        assert_eq!(
            claims["cnf"]["x5t#S256"].as_str(),
            Some(thumbprint(&tls.join("developer.pem")).as_str()),
            "{scheme}"
        );
        let details = claims["authorization_details"]
            .as_array()
            .expect("the elements");
        assert!(
            details.iter().any(|element| {
                element["selector"] == "plane/control/tenant/application/profile/native/*"
                    && element["actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "catalog.read")
                    })
            }),
            "{scheme}: {details:?}"
        );
        // On the `attestation` listener, with the same certificate: served.
        permguard_client::catalog::client(
            &control,
            &TlsOptions {
                token: Some(Credential::new(bound.as_bytes().to_vec())),
                ..presenting(&scratch.0, Some("developer"))
            },
            Box::new(Silent),
            None,
        )
        .expect("the catalog's client")
        .list_zones(None, None)
        .unwrap_or_else(|failure| {
            panic!(
                "{scheme}: the developer reads the zones: {}",
                failure.detail
            )
        });

        // The administrator: toward the Authority Plane, what `authority rights bootstrap` gives.
        let administers = token(
            &authority,
            &presenting(&scratch.0, Some("administrator")),
            &administrator,
            None,
        )
        .unwrap_or_else(|refused| panic!("{scheme}: the administrator's token: {refused}"));
        let claims =
            permguard_host::authz::access_tokens::claims_of(&administers).expect("the claims");
        assert_eq!(claims["aud"].as_str(), Some(AUTHORITY_PLANE));
        assert_eq!(claims["permguard_tenant"]["type"], "administration");
        let details = claims["authorization_details"]
            .as_array()
            .expect("the elements");
        assert!(
            details.iter().any(|element| {
                element["selector"] == "plane/authority"
                    && element["actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "rights.write")
                    })
            }),
            "{scheme}: {details:?}"
        );
        let listed = permguard_client::authority::client(
            &authority,
            &TlsOptions {
                token: Some(Credential::new(administers.as_bytes().to_vec())),
                ..presenting(&scratch.0, Some("administrator"))
            },
            Box::new(Silent),
        )
        .expect("the Authority Plane's client")
        .authority("local", None)
        .unwrap_or_else(|failure| panic!("{scheme}: the local authority: {}", failure.detail));
        assert_eq!(
            listed.authority.prefixes,
            vec!["permguard://localhost/global/"]
        );
        assert!(listed.authority.crl.is_some(), "its CRL is kept beside it");

        // A certificate of the local CA that is no attestation, one URI SAN short: the Authority
        // Plane's listener verifies against its authorities, and ends the handshake.
        let refused = token(
            &authority,
            &presenting(&scratch.0, Some("server")),
            &developer,
            Some(CONTROL_PLANE),
        )
        .expect_err("no attestation, no token");
        assert!(
            refused.contains("tls"),
            "{scheme}: refused at the handshake: {refused}"
        );
    }
}
