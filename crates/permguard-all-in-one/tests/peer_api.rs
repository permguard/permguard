// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Peer API on a running all-in-one (`req1-iam-community.md` APIs): `peer.addr` binds one
//! listener apart from the Operations API, and the TLS handshake shows the attestation of the
//! space the caller's server name names, the Control Plane's, issued in development with its DNS
//! name beside its URI SAN; a name no space holds shows nothing.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

/// The development Control Plane, as provisioning attests it.
const CONTROL_PLANE: &str = "permguard://localhost/global/local/control-plane/local";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
        .port()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the all-in-one on `dir` with its Peer API at `peer`, and waits until it serves.
fn start(dir: &Path, peer: u16) -> Running {
    let tls = "tls: { cert: tls/server.pem, key: tls/server.key }";
    let public = |port: u16| {
        format!(
            "http: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n    \
             grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}"
        )
    };
    let authority = free_port();
    let platform = support::platform(
        free_port(),
        &format!("https://localhost:{authority}"),
        &support::SHARED,
    );
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{}\n\
             peer:\n  addr: 127.0.0.1:{peer}\n\
             public:\n  {tls}\n\
             runtime:\n  planes: [platform, authority, control, data]\n\
             {platform}\
             authorityPlane:\n  public:\n    {}\n\
             controlPlane:\n  public:\n    {}\n\
             dataPlane:\n  public:\n    {}\n",
            free_port(),
            public(authority),
            public(free_port()),
            public(free_port()),
        ),
    )
    .expect("the config writes");
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    let mut child = command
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
        seen.contains("server.started") && seen.contains("peer_api.listening"),
        "{seen}\n{}",
        std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
    );
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    running
}

/// Keeps the certificate a server shows, and checks its handshake signature for real.
#[derive(Debug, Default)]
struct Shown(Mutex<Option<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for Shown {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().expect("held") = Some(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signed,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The URI SAN of the attestation the Peer API at `port` shows a caller asking `name`, the caller
/// showing the development administrator's certificate; `None` when the handshake fails.
fn shown(dir: &Path, port: u16, name: &str) -> Option<String> {
    use rustls::pki_types::pem::PemObject as _;

    let verifier = Arc::new(Shown::default());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as _)
        .with_client_auth_cert(
            CertificateDer::pem_file_iter(dir.join("tls/administrator.pem"))
                .expect("the certificate")
                .collect::<Result<Vec<_>, _>>()
                .expect("reads"),
            rustls::pki_types::PrivateKeyDer::from_pem_file(dir.join("tls/administrator.key"))
                .expect("the key"),
        )
        .expect("a client identity");
    let mut connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(name.to_owned()).expect("a name"),
    )
    .expect("a connection");
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    while connection.is_handshaking() {
        connection.complete_io(&mut tcp).ok()?;
    }
    let der = verifier.0.lock().expect("held").clone()?;
    let (_, parsed) = X509Certificate::from_der(&der).expect("parses");
    parsed
        .subject_alternative_name()
        .expect("reads")
        .expect("names")
        .value
        .general_names
        .iter()
        .find_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
}

#[test]
fn the_peer_api_shows_the_control_planes_attestation_by_its_server_name() {
    let dir = std::env::temp_dir().join(format!("permguard-peer-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    let _scratch = Scratch(dir.clone());
    let peer = free_port();
    let _running = start(&dir, peer);

    assert_eq!(
        shown(&dir, peer, "localhost").as_deref(),
        Some(CONTROL_PLANE),
        "the Control Plane's attestation, by its DNS name"
    );
    assert_eq!(
        shown(&dir, peer, "cp.elsewhere.example"),
        None,
        "a name no space holds shows nothing"
    );
}
