// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A certificate, its token and the connection that shows them rotate together
//! (`req1-iam-community.md` Run a Plane with its credential, SEC-020), on a running all-in-one.
//!
//! A workload attested by its certificate reaches the Control Plane's `credential` listener
//! through the client, its token source asking the Authority Plane for a token bound to the
//! certificate (`cnf.x5t#S256`). When the certificate and its key are replaced on disk, the same
//! client's next call shows the new certificate on a new connection and carries a new token bound
//! to it, over REST and over gRPC alike: the Control Plane admits a token only on a connection
//! showing the certificate it names, so a call that mixed the two would be refused. Once the
//! certificate has expired, no new token is asked with it.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;

use base64::Engine as _;
use permguard_authority_plane::state::files::FileTable;
use permguard_client::authority::{Anchor, AuthorityTerms, TrustedAuthority};
use permguard_client::credentials::{CredentialFiles, Listener};
use permguard_client::narrate::Silent;
use permguard_client::tls::{Credential, TlsOptions};
use permguard_client::token_source::{AuthorityPlane, Credentials, Renewal, TokenSource};

/// The development Authority Plane's identifier, as the volume's credential names it.
const AUTHORITY_PLANE: &str = "permguard://localhost/global/local/authority-plane";
/// The Control Plane the tokens are asked for.
const CONTROL_PLANE: &str = "permguard://localhost/global/local/control-plane/local";
/// The workloads the test's authority attests.
const ATTESTED: &str = "permguard://localhost/global/local/application/";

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
    /// `client-one`'s next certificate, on a key of its own, and one whose validity has ended.
    renewed: (PathBuf, PathBuf, Vec<u8>),
    expired: (PathBuf, PathBuf, Vec<u8>),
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
        Some("permguard://localhost/global/local/data-plane/local".to_owned()),
    );
    let expired = {
        let mut asked = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        asked.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(format!("{ATTESTED}client-one")).expect("a URI"),
        )];
        asked.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        asked.not_before = rcgen::date_time_ymd(2020, 1, 1);
        asked.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let certificate = asked.signed_by(&key, &issuer).expect("signed");
        (
            write("expired.pem", &certificate.pem()),
            write("expired.key", &key.serialize_pem()),
            certificate.der().to_vec(),
        )
    };
    Pki {
        ca,
        one: issue(
            "client-one",
            Vec::new(),
            Some(format!("{ATTESTED}client-one")),
        ),
        renewed: issue(
            "client-one-renewed",
            Vec::new(),
            Some(format!("{ATTESTED}client-one")),
        ),
        expired,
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
             controlPlane:\n  public:\n    {}\n\
             \x20 credential: {{ cert: tls/control-plane.pem, key: tls/control-plane.key }}\n\
             dataPlane:\n  public:\n    {}\n\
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

/// Gives the attested workload `client-one` `zone-manager` on the Control Plane's tree, as
/// `authority rights bootstrap` writes an entry: offline, the runtime stopped.
fn seed_rights(dir: &Path) {
    let volume = permguard_host::storage::volume::hold(dir).expect("the volume is held");
    let plane = permguard_host::storage::Dir::open(
        &permguard_host::spaces::state_at(dir, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry")
            .expect("the Authority Plane's space"),
    )
    .expect("the Authority Plane's directory");
    let options = volume.journal_options(permguard_host::storage::journal::Options::default());
    seed_identity(
        &plane,
        options,
        &format!("{ATTESTED}client-one"),
        &[(CONTROL_PLANE, "zone-manager@plane/control/*")],
    );
}

/// The administrator's key the Authority Plane wrote on its first start.
fn admin_key(dir: &Path) -> (String, String) {
    let text = std::fs::read_to_string(
        permguard_host::spaces::state_at(dir, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry")
            .expect("the Authority Plane's space")
            .join("admin.key"),
    )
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

fn thumbprint(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ring::digest::digest(&ring::digest::SHA256, der))
}

/// The token `source` holds toward the Control Plane's mTLS listener: the thumbprint it is
/// bound to.
fn bound_to(source: &TokenSource) -> String {
    let issued = source
        .token(Some(CONTROL_PLANE), Listener::Mtls, None)
        .expect("the token held");
    let claims = permguard_host::authz::access_tokens::claims_of(
        std::str::from_utf8(issued.token.expose()).expect("text"),
    )
    .expect("its claims");
    claims["cnf"]["x5t#S256"]
        .as_str()
        .expect("bound to a certificate")
        .to_owned()
}

/// Writes `certificate` and `key` in place of the workload's credential, as a renewal does.
fn replace(pki: &Pki, (certificate, key, _): &(PathBuf, PathBuf, Vec<u8>)) {
    std::fs::copy(certificate, &pki.one.0).expect("the certificate replaced");
    std::fs::copy(key, &pki.one.1).expect("the key replaced");
}

#[test]
#[ignore = "WP-07: the client's source calls speak the Identity Sources' routes and bodies of WP-03"]
fn sec_020_a_certificate_its_token_and_its_connection_rotate_together() {
    let dir = std::env::temp_dir().join(format!("permguard-rotation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let scratch = Scratch(dir);
    let pki = pki(&scratch.0);
    let first = keep(&pki.one, &scratch.0, "first");
    let (renewed, expired) = (pki.renewed.clone(), pki.expired.clone());
    let ports = configure(&scratch.0);
    let _ = admin_key_after_first_start(&scratch.0, &pki, ports);
    seed_rights(&scratch.0);
    let _running = start(&scratch.0);
    for (scheme, transport) in [("https", "REST"), ("grpcs", "gRPC")] {
        replace(&pki, &first);
        let anchors = tls(&pki, None);
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane::at(&format!("{scheme}://localhost:{}", ports.authority)),
                Credentials::Certificate(CredentialFiles::new(
                    pki.one.0.clone(),
                    pki.one.1.clone(),
                )),
                None,
                Renewal::Workload,
                anchors.clone(),
            )
            .expect("a source"),
        );
        let catalog = permguard_client::catalog::client(
            &format!("{scheme}://localhost:{}", ports.control),
            &TlsOptions {
                authorizer: Some(source.toward(Some(CONTROL_PLANE))),
                ..anchors
            },
            Box::new(Silent),
            None,
        )
        .expect("the catalog's client");

        catalog
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));
        assert_eq!(bound_to(&source), thumbprint(&first.2), "{transport}");

        // Renewed on disk: the same client shows the new certificate on a new connection, with a
        // new token bound to it; the Control Plane, which admits a token only beside the
        // certificate it names, serves it.
        replace(&pki, &renewed);
        catalog
            .list_zones(None, None)
            .unwrap_or_else(|failure| panic!("{transport} after the renewal: {}", failure.detail));
        assert_eq!(bound_to(&source), thumbprint(&renewed.2), "{transport}");

        // Expired: no new token is asked with it, and the call it would carry is not made.
        replace(&pki, &expired);
        let refused = source
            .token(Some(CONTROL_PLANE), Listener::Mtls, None)
            .expect_err("no token with an expired certificate");
        assert!(
            refused.detail.contains("expired"),
            "{transport}: {}",
            refused.detail
        );
        assert!(catalog.list_zones(None, None).is_err(), "{transport}");
    }
}

/// A copy of `credential`'s files under `stem`: what is put back in place later.
fn keep(
    (certificate, key, der): &(PathBuf, PathBuf, Vec<u8>),
    dir: &Path,
    stem: &str,
) -> (PathBuf, PathBuf, Vec<u8>) {
    let kept = (
        dir.join(format!("{stem}.pem")),
        dir.join(format!("{stem}.key")),
        der.clone(),
    );
    std::fs::copy(certificate, &kept.0).expect("kept");
    std::fs::copy(key, &kept.1).expect("kept");
    kept
}

/// Starts the runtime once, trusts the test's authority for the workloads under [`ATTESTED`]
/// with the administrator's token, and stops it: the administrator's key.
fn admin_key_after_first_start(dir: &Path, pki: &Pki, ports: Ports) -> (String, String) {
    let running = start(dir);
    let key = admin_key(dir);
    let endpoint = format!("https://localhost:{}", ports.authority);
    let none = tls(pki, None);
    let admin = permguard_client::authority::client(
        &endpoint,
        &TlsOptions {
            token: Some(Credential::new(
                permguard_client::authority::client(&endpoint, &none, Box::new(Silent))
                    .expect("the Authority Plane's client")
                    .issue_token(&permguard_client::authority::TokenAsk {
                        client_id: key.0.clone(),
                        secret_key: zeroize::Zeroizing::new(key.1.clone()),
                        ..permguard_client::authority::TokenAsk::default()
                    })
                    .unwrap_or_else(|failure| {
                        panic!("the administrator's token: {}", failure.detail)
                    })
                    .access_token
                    .into_bytes(),
            )),
            ..none.clone()
        },
        Box::new(Silent),
    )
    .expect("the Authority Plane's client");
    admin
        .set_authority(
            "",
            &TrustedAuthority {
                id: "test-ca".to_owned(),
                owner: None,
                state: None,
                format: "x509".to_owned(),
                anchor: Some(Anchor {
                    pem: std::fs::read_to_string(&pki.ca).expect("the CA reads"),
                }),
                crl: None,
                prefixes: vec![ATTESTED.to_owned()],
                trust_domain: None,
                bundle: None,
                map: Vec::new(),
            },
            &AuthorityTerms::default(),
        )
        .unwrap_or_else(|failure| panic!("the authority is set: {}", failure.detail));
    drop(running);
    key
}

/// Writes, as `authority bootstrap` writes an identity, offline, the runtime stopped, the
/// assignments `(destination, <permission>@<selector>)` of the identity of `identifier`: one held
/// keeps its name, its sources and its credentials; a new one admits the development's `local`
/// source, or its tenant's `permguard` for a service account.
fn seed_identity(
    plane: &permguard_host::storage::Dir,
    options: permguard_host::storage::journal::Options,
    identifier: &str,
    assignments: &[(&str, &str)],
) {
    use permguard_authority_plane::identities::{self, Assignment, Identity, IdentityState};
    use permguard_authority_plane::identity_sources::SourceRef;
    use permguard_authority_plane::key::Key;
    use permguard_authority_plane::ports::{IdentitiesChange, IdentityDirectory as _};

    let (table, _) = FileTable::<Identity>::of_tenants(plane, identities::DIRECTORY, options)
        .expect("the identities open");
    let directory = identities::local::LocalDirectory::new(table);
    let key = Key::parse(identifier).expect("a key");
    let now = permguard_core::time::unix_now();
    let assignments: Vec<Assignment> = assignments
        .iter()
        .enumerate()
        .map(|(at, (resource, written))| {
            let (permission, selector) = written.split_once('@').expect("an assignment");
            Assignment {
                id: format!("0198f2b1-0000-7000-8000-{:012}", at + 1),
                resource: Key::parse(resource).expect("a destination"),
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
            let service_account = matches!(&key, Key::Identifier(exact)
                if exact.principal() == Some(permguard_core::identifier::Principal::ServiceAccount));
            let name = identifier
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_owned();
            Identity {
                tenant,
                name,
                subject: (!service_account && !identifier.ends_with('/'))
                    .then(|| identifier.to_owned()),
                sources: vec![if service_account {
                    SourceRef {
                        tenant,
                        name: "permguard".to_owned(),
                    }
                } else {
                    SourceRef {
                        tenant: permguard_core::identifier::Tenant::Administration,
                        name: "local".to_owned(),
                    }
                }],
                identifier: key,
                state: IdentityState::Active,
                description: String::new(),
                credentials: Vec::new(),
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
