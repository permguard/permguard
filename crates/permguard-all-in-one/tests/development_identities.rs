// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The development volume's people, end to end (`req1-iam-community.md` What goes away, Who can
//! use mTLS).
//!
//! A fresh all-in-one under `autogenerate` makes no operator's client certificate and no bootstrap
//! principal: its local CA issues the certificates of an administrator of type `administration`
//! and a developer of type `application`, both in the platform's identity pool `default`, and the
//! Authority Plane registers that CA as the Identity Source `local` of type `administration` at its
//! first start, with its CRL, the administrator given what `authority bootstrap` gives and the
//! developer every zone permission of `platform`. Each person exchanges the
//! certificate for a token at `/token`, on the Authority Plane's own listener, which asks for a
//! certificate without requiring one and verifies it against the Identity Sources it holds; the developer's token, bound to the
//! certificate, then reaches a Control Plane whose listener is `client_auth: credential`. A
//! certificate that is no credential never completes the Authority Plane's handshake, and the
//! token says who the person is, never the certificate on the connection.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use permguard_client::narrate::Silent;
use permguard_client::tls::{Secret, TlsOptions};

/// The development Authority Plane, as provisioning attests it.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The Control Plane the developer's token is asked for.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/default";
/// The platform's identity pool, where the development people are.
const POOL: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default";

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
             \x20 secrets: {{ provider: directory }}\n\
             \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
             controlPlane:\n  name: default\n  public:\n    {}\n\
             dataPlane:\n  name: default\n  public:\n    {}\n",
            support::platform(free_port(), &format!("https://localhost:{authority}"), &support::SHARED),
            public(authority, "none"),
            public(control, "credential"),
            public(data, "credential"),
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

/// A token for `resource`, asked with the certificate `tls` presents, naming `identifier`.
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
fn the_development_people_are_proved_by_the_local_identity_source() {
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
    let administrator = format!("{POOL}/identity/administrator");
    let developer = format!("{POOL}/identity/developer");

    for scheme in ["https", "grpcs"] {
        let authority = format!("{scheme}://localhost:{authority_port}");
        let control = format!("{scheme}://localhost:{control_port}");

        // The developer: a token bound to the certificate, of the tenant `platform` and of type
        // `application`, proved by `local`, carrying the zone permissions' operations, no
        // permission.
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
        assert_eq!(
            claims["permguard_tenant"],
            serde_json::json!({"id": "platform", "type": "application"}),
            "{scheme}"
        );
        assert_eq!(
            claims["permguard_identity_source"]["name"], "local",
            "{scheme}"
        );
        assert_eq!(claims["permguard_identity_source"]["tenant"], "platform");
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
                element["selector"] == "plane/control/tenant/platform/profile/native/*"
                    && element["actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "catalog.read")
                    })
            }),
            "{scheme}: {details:?}"
        );
        // On the `credential` listener, with the same certificate: served.
        permguard_client::catalog::client(
            &control,
            &TlsOptions {
                token: Some(Secret::new(bound.as_bytes().to_vec())),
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

        // The administrator: toward the Authority Plane, what `authority bootstrap` gives.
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
        assert_eq!(
            claims["permguard_tenant"],
            serde_json::json!({"id": "platform", "type": "administration"})
        );
        let details = claims["authorization_details"]
            .as_array()
            .expect("the elements");
        assert!(
            details.iter().any(|element| {
                element["selector"] == "plane/authority"
                    && element["actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "identities.write")
                    })
            }),
            "{scheme}: {details:?}"
        );

        // A certificate of the local CA that is no credential, one URI SAN short: the local source
        // maps by no rule, so it proves nothing at `/token`, whatever the listener let through.
        let refused = token(
            &authority,
            &presenting(&scratch.0, Some("server")),
            &developer,
            Some(CONTROL_PLANE),
        )
        .expect_err("no credential, no token");
        assert!(
            refused.contains("invalid_client"),
            "{scheme}: refused, no source proving it: {refused}"
        );
    }
}
