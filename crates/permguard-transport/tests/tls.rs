// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a listener does with certificates, driven from outside the crate.
//!
//! Here rather than beside the code because the interesting cases need a certificate authority, a
//! server certificate, a client certificate and a real handshake — that is a fixture, not a unit
//! test, and burying it in `lib.rs` makes the module twice as long as the thing it describes.
//!
//! The short checks that fit in three lines stayed inline. This is the other kind.

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use permguard_core::authz::ListenerProfile;
use permguard_core::tls::ClientTrust;
use permguard_core::{ClientAuth, TlsSettings, TlsVersion};
use permguard_transport::{Surface, load_certificates, load_key, server_config};

/// A little certificate authority, and the certificates it signed.
///
/// Generated per test rather than checked in: a committed test certificate is a certificate that
/// expires one day and fails a build nobody changed.
struct Pki {
    directory: std::path::PathBuf,
    authority: rcgen::Certificate,
    authority_key: rcgen::KeyPair,
    authority_params: rcgen::CertificateParams,
}

impl Pki {
    fn new(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "permguard-tls-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&directory).expect("creating the fixture directory");

        let mut params =
            rcgen::CertificateParams::new(Vec::new()).expect("the authority parameters build");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let authority_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("the authority key is generated");
        let authority = params
            .self_signed(&authority_key)
            .expect("the authority signs itself");
        let params = params.clone();

        Self {
            directory,
            authority,
            authority_key,
            authority_params: params,
        }
    }

    fn write(&self, name: &str, contents: &str) -> std::path::PathBuf {
        let path = self.directory.join(name);
        let mut file = std::fs::File::create(&path).expect("writing the fixture");
        file.write_all(contents.as_bytes())
            .expect("writing the fixture");

        path
    }

    /// Writes the authority certificate, which is what a verifier is built from.
    fn authority_pem(&self) -> std::path::PathBuf {
        self.write("ca.pem", &self.authority.pem())
    }

    /// Issues a certificate for `name`, signed by this authority.
    fn issue(&self, stem: &str, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let params =
            rcgen::CertificateParams::new(vec![name.to_owned()]).expect("parameters build");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("the key is generated");
        let issuer = rcgen::Issuer::from_params(&self.authority_params, &self.authority_key);
        let certificate = params
            .signed_by(&key, &issuer)
            .expect("the authority signs it");

        (
            self.write(&format!("{stem}.pem"), &certificate.pem()),
            self.write(&format!("{stem}.key"), &key.serialize_pem()),
        )
    }
}

/// Issues a self-signed certificate for `localhost` and writes it out.
fn self_signed(pki: &Pki, stem: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("the certificate is issued");

    (
        pki.write(&format!("{stem}.pem"), &issued.cert.pem()),
        pki.write(&format!("{stem}.key"), &issued.signing_key.serialize_pem()),
    )
}

fn router() -> Router {
    Router::new().route("/", get(|| async { "served\n" }))
}

#[tokio::test]
async fn test_a_plain_listener_binds_serves_and_reports_the_port_it_got() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .start()
        .await
        .expect("the listener binds");

    assert_ne!(
        surface.address().port(),
        0,
        "port zero resolves to a real one"
    );

    let address = surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
    assert_ne!(address.port(), 0);
}

#[tokio::test]
async fn test_a_port_already_taken_is_a_failure_to_start() {
    let taken = Surface::listener("test", "127.0.0.1:0", router())
        .start()
        .await
        .expect("the first listener binds");
    let address = taken.address().to_string();

    let error = Surface::listener("test", &address, router())
        .start()
        .await
        .expect_err("the port is taken");

    assert!(format!("{error:#}").contains(&address));
    taken
        .stop(Duration::from_secs(5))
        .await
        .expect("the first listener stops");
}

#[tokio::test]
async fn test_an_unreadable_address_never_reaches_the_socket() {
    let error = Surface::listener("test", "not-an-address", router())
        .start()
        .await
        .expect_err("the address is unreadable");

    assert!(format!("{error:#}").contains("not-an-address"));
}

#[test]
fn test_material_that_is_not_a_certificate_is_reported_as_such() {
    let pki = Pki::new("garbage");
    let certificate = pki.write("garbage.pem", "not a certificate at all\n");
    let key = pki.write("garbage.key", "not a key either\n");

    let error = server_config(&TlsSettings::new(&certificate, &key), None, None)
        .expect_err("neither file is what it claims");

    assert!(format!("{error:#}").contains("garbage.pem"));
}

#[test]
fn test_the_protocol_floor_is_what_the_settings_asked_for() {
    let pki = Pki::new("floor");
    let (certificate, key) = self_signed(&pki, "server");

    // Both build; what differs is what a 1.2 client will be allowed to negotiate.
    let modern = server_config(&TlsSettings::new(&certificate, &key), None, None)
        .expect("the modern floor builds");
    let permissive = server_config(
        &TlsSettings::new(&certificate, &key).with_min_version(TlsVersion::V1_2),
        None,
        None,
    )
    .expect("the permissive floor builds");

    assert!(
        !modern.alpn_protocols.is_empty(),
        "gRPC needs h2 advertised"
    );
    assert_eq!(modern.alpn_protocols, permissive.alpn_protocols);
}

#[test]
fn test_the_listener_serves_with_the_pinned_policy() {
    // WP-2.11: every listener, mutual or not, at either floor, negotiates only what the policy
    // names, never what the provider would offer by default.
    let pki = Pki::new("policy");
    let (certificate, key) = self_signed(&pki, "server");
    let pinned: Vec<String> = permguard_transport::CIPHER_SUITES
        .iter()
        .map(|suite| format!("{:?}", suite.suite()))
        .collect();
    for settings in [
        TlsSettings::new(&certificate, &key),
        TlsSettings::new(&certificate, &key).with_min_version(TlsVersion::V1_2),
        TlsSettings::new(&certificate, &key).with_client_auth(ClientAuth::Attestation),
    ] {
        let config = server_config(&settings, None, None).expect("it builds");
        let served: Vec<String> = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| format!("{:?}", suite.suite()))
            .collect();
        assert_eq!(served, pinned);
        let groups: Vec<String> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect();
        assert_eq!(groups, ["X25519", "secp256r1", "secp384r1"]);
    }
}

/// Connects and completes a TLS handshake, returning what the server said.
async fn speak_tls(address: SocketAddr, config: rustls::ClientConfig) -> Result<String, String> {
    let connector = TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    let name = ServerName::try_from("localhost").map_err(|error| error.to_string())?;

    let mut stream = connector
        .connect(name, stream)
        .await
        .map_err(|error| error.to_string())?;

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|error| error.to_string())?;

    let mut said = Vec::new();
    stream
        .read_to_end(&mut said)
        .await
        .map_err(|error| error.to_string())?;

    Ok(String::from_utf8_lossy(&said).into_owned())
}

/// The root store a client uses to decide it is talking to the right server.
fn roots_of(certificate: &Path) -> RootCertStore {
    let mut roots = RootCertStore::empty();

    for certificate in load_certificates(certificate).expect("the certificate reads") {
        roots.add(certificate).expect("the root is added");
    }

    roots
}

/// The router that answers the proof of a key its request carries: the listener profile, and the
/// fingerprint of the certificate whose key the handshake proved, or `none`.
fn profile_router() -> Router {
    Router::new().route(
        "/",
        get(
            |axum::Extension(profile): axum::Extension<ListenerProfile>,
             peer: Option<axum::Extension<Arc<permguard_core::PeerIdentity>>>| async move {
                format!(
                    "profile={profile:?} peer={}",
                    peer.map_or_else(|| "none".to_owned(), |peer| peer.fingerprint().to_owned())
                )
            },
        ),
    )
}

/// The authentication boundary of a listener, recording what each request presented to it: the
/// profile the transport attached, the identifiers the listener answers as and the URL it is
/// reached at.
#[derive(Default)]
struct Recording(std::sync::Mutex<Vec<Presentation>>);

/// What one request presented: its profile, the identifiers answered as, the URL reached at.
type Presentation = (ListenerProfile, Vec<String>, Option<String>);

impl permguard_core::authz::Authenticator for Recording {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<permguard_core::authz::Actor, permguard_core::api::AccessDenial> {
        self.0.lock().expect("the record").push((
            presented.profile,
            presented
                .audiences
                .iter()
                .map(ToString::to_string)
                .collect(),
            presented.public_url.map(str::to_owned),
        ));
        Ok(permguard_core::authz::Actor::Anonymous)
    }
}

/// A client configuration on the `ring` provider, the one `ClientConfig::builder()` resolved to
/// until rustls 0.23.49 deprecated it, offering `versions`.
fn client_builder(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("the ring provider offers these versions")
}

/// A client that trusts `roots` and presents `identity`, its certificate and key, when given.
fn client(roots: RootCertStore, identity: Option<(&Path, &Path)>) -> rustls::ClientConfig {
    let builder = client_builder(rustls::DEFAULT_VERSIONS).with_root_certificates(roots);
    match identity {
        Some((certificate, key)) => builder
            .with_client_auth_cert(
                load_certificates(certificate).expect("the client certificate reads"),
                load_key(key).expect("the client key reads"),
            )
            .expect("the client identity builds"),
        None => builder.with_no_client_auth(),
    }
}

/// `req1-iam-community.md` Configure a listener, Where the checks run: an `attestation` listener
/// requires a client certificate and proves its key with no authority, so a certificate nobody
/// registered is served and one no client presents never reaches the application; a certificate
/// past its dates is refused at the handshake.
#[tokio::test]
async fn test_an_attestation_listener_requires_a_certificate_and_names_no_authority() {
    let pki = Pki::new("attestation");
    let authority = pki.authority_pem();
    let (server_cert, server_key) = pki.issue("server", "localhost");
    // A certificate no authority of this listener knows: self-signed.
    let (client_cert, client_key) = self_signed(&pki, "client");

    let settings =
        TlsSettings::new(&server_cert, &server_key).with_client_auth(ClientAuth::Attestation);
    assert!(settings.is_mutual());

    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .tls(Some(&settings))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // Without a certificate the connection never becomes a request: the server ends the
    // handshake, and the application is never reached at all. An access key's holder has none.
    let refused = speak_tls(address, client(roots_of(&authority), None)).await;
    assert!(
        refused.is_err(),
        "a client with no certificate was served: {refused:?}"
    );

    // Any certificate whose key the client proves is served: no authority is consulted here.
    let said = speak_tls(
        address,
        client(roots_of(&authority), Some((&client_cert, &client_key))),
    )
    .await
    .expect("a client proving its key is served");
    assert!(said.contains("served"), "{said}");

    // A certificate past its dates proves nothing current.
    let mut params =
        rcgen::CertificateParams::new(vec!["expired".to_owned()]).expect("parameters build");
    params.not_before = rcgen::date_time_ymd(2001, 1, 1);
    params.not_after = rcgen::date_time_ymd(2002, 1, 1);
    let expired_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let expired = params.self_signed(&expired_key).expect("signed");
    let expired = (
        pki.write("expired.pem", &expired.pem()),
        pki.write("expired.key", &expired_key.serialize_pem()),
    );
    let refused = speak_tls(
        address,
        client(roots_of(&authority), Some((&expired.0, &expired.1))),
    )
    .await;
    assert!(refused.is_err(), "an expired certificate was served");

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// SEC-017 (the transport's part, `req1-iam-community.md` Token profiles, Accept or refuse): every
/// request carries the profile of its connection, decided by the listener and never by a token:
/// `Attestation` on an `attestation` listener, whose connections all prove a certificate's key, and
/// `Tls` on a TLS listener, which asks for none, whatever certificate a client holds. A token's
/// `cnf` is checked against it: the authentication boundary, inside the connection's layer, is
/// handed that profile with the identifiers the listener answers as, and the URL a DPoP proof's
/// `htu` names: `https://` and the bound address, without a `public_url`.
#[tokio::test]
async fn sec_017_every_request_carries_the_profile_of_the_listener_it_arrived_on() {
    const SERVING: &str = "permguard://localhost/global/local/control-plane/local";
    let pki = Pki::new("profiles");
    let authority = pki.authority_pem();
    let (server_cert, server_key) = pki.issue("server", "localhost");
    let (client_cert, client_key) = pki.issue("client", "a-client");
    let fingerprint = permguard_transport::fingerprint(
        &load_certificates(&client_cert).expect("the client certificate reads")[0],
    );

    for (client_auth, expected) in [
        (ClientAuth::None, "profile=Tls peer=none".to_owned()),
        (
            ClientAuth::Attestation,
            format!("profile=Attestation peer={fingerprint}"),
        ),
    ] {
        let settings = TlsSettings::new(&server_cert, &server_key).with_client_auth(client_auth);
        let recording = Arc::new(Recording::default());
        let surface = Surface::listener("test", "127.0.0.1:0", profile_router())
            .tls(Some(&settings))
            .authenticator(Some(Arc::clone(&recording) as _))
            .serving(vec![
                permguard_core::identifier::Identifier::parse(SERVING).expect("an identifier"),
            ])
            .start()
            .await
            .expect("the listener binds");
        // The same client, holding a certificate, on both listeners.
        let said = speak_tls(
            surface.address(),
            client(roots_of(&authority), Some((&client_cert, &client_key))),
        )
        .await
        .expect("served");
        assert!(said.ends_with(&expected), "{client_auth:?}: {said}");
        let profile = match client_auth {
            ClientAuth::None => ListenerProfile::Tls,
            ClientAuth::Attestation => ListenerProfile::Attestation,
        };
        assert_eq!(
            *recording.0.lock().expect("the record"),
            vec![(
                profile,
                vec![SERVING.to_owned()],
                Some(format!("https://{}", surface.address()))
            )],
            "{client_auth:?}: what the authentication boundary was handed"
        );
        surface
            .stop(Duration::from_secs(5))
            .await
            .expect("the listener stops");
    }

    // The clear carries the TLS profile: no key was proved.
    let surface = Surface::listener("test", "127.0.0.1:0", profile_router())
        .start()
        .await
        .expect("the listener binds");
    let mut stream = TcpStream::connect(surface.address())
        .await
        .expect("connects");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("written");
    let mut said = Vec::new();
    stream.read_to_end(&mut said).await.expect("read");
    let said = String::from_utf8_lossy(&said);
    assert!(said.ends_with("profile=Tls peer=none"), "{said}");
    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// Completes a handshake and one request with `config`, answering how the handshake went.
async fn handshake_kind(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> rustls::HandshakeKind {
    let connector = TlsConnector::from(config);
    let stream = TcpStream::connect(address).await.expect("connects");
    let name = ServerName::try_from("localhost").expect("a name");
    let mut stream = connector.connect(name, stream).await.expect("handshake");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("written");
    // Read to the end, so the session tickets a server sends after the handshake are taken.
    let mut said = Vec::new();
    stream.read_to_end(&mut said).await.expect("read");
    stream
        .get_ref()
        .1
        .handshake_kind()
        .expect("the handshake completed")
}

/// `req1-iam-community.md` Configure a listener: an `attestation` listener resumes no TLS session
/// and takes no early data, so every connection proves the key in a full handshake; the same client
/// resumes on a TLS listener, which shows it would have here.
#[tokio::test]
async fn test_an_attestation_listener_resumes_no_session_and_takes_no_early_data() {
    let pki = Pki::new("resumption");
    let authority = pki.authority_pem();
    let (server_cert, server_key) = pki.issue("server", "localhost");
    let (client_cert, client_key) = pki.issue("client", "a-client");

    let attestation =
        TlsSettings::new(&server_cert, &server_key).with_client_auth(ClientAuth::Attestation);
    let built = server_config(&attestation, None, None).expect("it builds");
    assert_eq!(built.max_early_data_size, 0, "no early data");
    assert_eq!(built.send_tls13_tickets, 0, "no ticket");

    for (settings, resumes) in [
        (TlsSettings::new(&server_cert, &server_key), true),
        (attestation, false),
    ] {
        let surface = Surface::listener("test", "127.0.0.1:0", router())
            .tls(Some(&settings))
            .start()
            .await
            .expect("the listener binds");
        let config = Arc::new(client(
            roots_of(&authority),
            Some((&client_cert, &client_key)),
        ));
        assert_eq!(
            handshake_kind(surface.address(), Arc::clone(&config)).await,
            rustls::HandshakeKind::Full
        );
        let second = handshake_kind(surface.address(), config).await;
        assert_eq!(
            second == rustls::HandshakeKind::Resumed,
            resumes,
            "{:?}: {second:?}",
            settings.client_auth()
        );
        surface
            .stop(Duration::from_secs(5))
            .await
            .expect("the listener stops");
    }
}

#[tokio::test]
async fn test_a_tls_listener_serves_a_client_that_trusts_it() {
    let pki = Pki::new("tls");
    let (certificate, key) = self_signed(&pki, "server");
    let settings = TlsSettings::new(&certificate, &key);

    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .tls(Some(&settings))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let client = client_builder(rustls::DEFAULT_VERSIONS)
        .with_root_certificates(roots_of(&certificate))
        .with_no_client_auth();

    let said = speak_tls(address, client)
        .await
        .expect("the handshake works");
    assert!(said.contains("served"), "{said}");

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// The router that answers the channel binding its request carries, in hex, or `none`.
fn binding_router() -> Router {
    Router::new().route(
        "/",
        get(
            |binding: Option<axum::Extension<Arc<permguard_core::ChannelBinding>>>| async move {
                binding.map_or_else(
                    || "none".to_owned(),
                    |binding| {
                        binding
                            .exporter()
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect()
                    },
                )
            },
        ),
    )
}

/// Speaks over `config` and answers what the server said with the client's own binding.
async fn bound(
    address: SocketAddr,
    config: rustls::ClientConfig,
) -> (String, Option<permguard_core::ChannelBinding>) {
    let connector = TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(address).await.expect("connected");
    let name = ServerName::try_from("localhost").expect("a name");
    let mut stream = connector.connect(name, stream).await.expect("handshaken");
    let mine = permguard_transport::channel_binding(&**stream.get_ref().1);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("written");
    let mut said = Vec::new();
    stream.read_to_end(&mut said).await.expect("read");
    (String::from_utf8_lossy(&said).into_owned(), mine)
}

/// WP-2.3: every request of a TLS 1.3 connection carries the RFC 9266 exporter the client
/// computes on its side; each connection has its own; a TLS 1.2 connection carries none.
#[tokio::test]
async fn test_a_tls_1_3_connection_carries_its_channel_binding_and_a_1_2_one_none() {
    let pki = Pki::new("binding");
    let (certificate, key) = self_signed(&pki, "server");
    let settings = TlsSettings::new(&certificate, &key).with_min_version(TlsVersion::V1_2);
    let surface = Surface::listener("test", "127.0.0.1:0", binding_router())
        .tls(Some(&settings))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();
    let client = || {
        client_builder(rustls::DEFAULT_VERSIONS)
            .with_root_certificates(roots_of(&certificate))
            .with_no_client_auth()
    };

    let (said, mine) = bound(address, client()).await;
    let mine = mine.expect("a TLS 1.3 client computes its binding");
    let hex: String = mine
        .exporter()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(said.contains(&hex), "{said}");
    let (again, other) = bound(address, client()).await;
    assert_ne!(
        other.expect("a binding").exporter(),
        mine.exporter(),
        "another connection, another exporter"
    );
    assert!(!again.contains(&hex), "{again}");

    let old = client_builder(&[&rustls::version::TLS12])
        .with_root_certificates(roots_of(&certificate))
        .with_no_client_auth();
    let (said, mine) = bound(address, old).await;
    assert!(mine.is_none(), "no binding on TLS 1.2");
    assert!(said.ends_with("none"), "{said}");

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// WP-8.1: every request of a TLS connection carries the address it came from, what a sign-in's
/// per-source lockout keys on.
#[tokio::test]
async fn test_a_tls_request_carries_the_address_it_came_from() {
    let pki = Pki::new("address");
    let (certificate, key) = self_signed(&pki, "server");
    let settings = TlsSettings::new(&certificate, &key);
    let router = Router::new().route(
        "/",
        get(
            |address: Option<axum::Extension<Arc<permguard_transport::PeerAddress>>>| async move {
                address.map_or_else(
                    || "address=none".to_owned(),
                    |address| format!("address={}", address.0.0),
                )
            },
        ),
    );
    let surface = Surface::listener("test", "127.0.0.1:0", router)
        .tls(Some(&settings))
        .start()
        .await
        .expect("the listener binds");
    let client = client_builder(rustls::DEFAULT_VERSIONS)
        .with_root_certificates(roots_of(&certificate))
        .with_no_client_auth();
    let said = speak_tls(surface.address(), client)
        .await
        .expect("the handshake works");
    assert!(said.contains("address=127.0.0.1"), "{said}");
    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// A trust that holds one certificate, and can be told to hold another: what the Authority Plane
/// swaps on each change of its authorities.
#[derive(Default)]
struct Swapped(std::sync::Mutex<Vec<Vec<u8>>>);

impl ClientTrust for Swapped {
    fn verify(&self, chain: &[Vec<u8>], _now: u64) -> Result<(), String> {
        let held = self.0.lock().map_err(|_| "poisoned".to_owned())?;
        if chain.first().is_some_and(|leaf| held.contains(leaf)) {
            Ok(())
        } else {
            Err("no authority holds it".to_owned())
        }
    }
}

/// `req1-iam-community.md` Who can use mTLS, The listener follows: the Authority Plane's own
/// listener asks for a client certificate without requiring it, so a client without one is
/// admitted at the handshake and, holding no token, refused at the boundary; one presented is
/// verified against the trust as it stands at each handshake, and a change of that trust reaches
/// the next connection without dropping the one open.
#[tokio::test]
async fn test_the_authority_listener_asks_a_certificate_and_follows_its_trust() {
    let pki = Pki::new("trusted");
    let authority = pki.authority_pem();
    let (server_cert, server_key) = pki.issue("server", "localhost");
    let (client_cert, client_key) = pki.issue("client", "a-client");
    let client_der = load_certificates(&client_cert).expect("the client certificate reads")[0]
        .as_ref()
        .to_vec();
    let settings = TlsSettings::new(&server_cert, &server_key);
    let trust = Arc::new(Swapped::default());
    let surface = Surface::listener("test", "127.0.0.1:0", profile_router())
        .tls(Some(&settings))
        .client_trust(Some(Arc::clone(&trust) as Arc<dyn ClientTrust>))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // Admitted at the handshake, and refused at the boundary: a connection without a
    // certificate is there for a bearer token to authenticate it, and nobody is served as
    // anonymous (BUG-0263).
    let said = speak_tls(address, client(roots_of(&authority), None))
        .await
        .expect("a client without a certificate is admitted at the handshake");
    assert!(said.starts_with("HTTP/1.1 401"), "{said}");

    // A certificate the trust does not hold ends the handshake.
    let refused = speak_tls(
        address,
        client(roots_of(&authority), Some((&client_cert, &client_key))),
    )
    .await;
    assert!(refused.is_err(), "an untrusted certificate was served");

    // A connection open across the change keeps serving; the next one is verified against the
    // trust now in force and carries the proved key.
    let open = TlsConnector::from(Arc::new(client(roots_of(&authority), None)))
        .connect(
            ServerName::try_from("localhost").expect("a name"),
            TcpStream::connect(address).await.expect("connects"),
        )
        .await
        .expect("the open connection's handshake");
    trust.0.lock().expect("held").push(client_der);
    let said = speak_tls(
        address,
        client(roots_of(&authority), Some((&client_cert, &client_key))),
    )
    .await
    .expect("a trusted certificate is served");
    assert!(said.contains("profile=Attestation peer="), "{said}");
    let mut open = open;
    open.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("the open connection still writes");
    let mut said = Vec::new();
    open.read_to_end(&mut said)
        .await
        .expect("the open connection still reads");
    assert!(
        String::from_utf8_lossy(&said).starts_with("HTTP/1.1 401"),
        "answered on the connection opened before the change"
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// BUG-0183: under TLS a listener whose authenticator verifies bearer tokens can authenticate a
/// caller, so discovery may offer what only an authenticated caller is given; with no token
/// authenticator and no client certificates it cannot.
#[tokio::test]
async fn test_a_tls_listener_with_a_token_authenticator_can_authenticate_a_caller() {
    use permguard_core::AccessDenial;
    use permguard_core::authz::{Actor, Authenticator, ListenerAuthenticates};

    struct Tokens;
    impl Authenticator for Tokens {
        fn authenticate(
            &self,
            _presented: &permguard_core::authz::Presented<'_>,
        ) -> Result<Actor, AccessDenial> {
            Ok(Actor::Anonymous)
        }
        fn verifies_bearer_tokens(&self) -> bool {
            true
        }
    }

    let pki = Pki::new("tls-authenticates");
    let (certificate, key) = self_signed(&pki, "server");
    let settings = TlsSettings::new(&certificate, &key);
    let reading = || {
        Router::new().route(
            "/",
            get(
                |axum::Extension(held): axum::Extension<ListenerAuthenticates>| async move {
                    if held.0 { "authenticates" } else { "nobody" }
                },
            ),
        )
    };
    for (authenticator, expected) in [
        (None, "nobody"),
        (
            Some(Arc::new(Tokens) as Arc<dyn Authenticator>),
            "authenticates",
        ),
    ] {
        let surface = Surface::listener("test", "127.0.0.1:0", reading())
            .tls(Some(&settings))
            .authenticator(authenticator)
            .start()
            .await
            .expect("the listener binds");
        let client = client_builder(rustls::DEFAULT_VERSIONS)
            .with_root_certificates(roots_of(&certificate))
            .with_no_client_auth();
        let said = speak_tls(surface.address(), client)
            .await
            .expect("the handshake works");
        assert!(said.ends_with(expected), "{said}");
        surface
            .stop(Duration::from_secs(5))
            .await
            .expect("the listener stops");
    }
}

/// D-316: a client that sends plaintext to a TLS listener reads the listener's refusal, its TLS
/// alert, then the end of the connection, never a reset: the listener reads and drops what the
/// client sent before it closes, so no unread byte turns the close into a reset that could reach
/// the client before the alert. Each round sends far more than the first read takes.
#[tokio::test]
async fn test_a_failed_handshake_sends_its_alert_and_closes_without_a_reset() {
    let pki = Pki::new("lingering");
    let (certificate, key) = self_signed(&pki, "server");
    let settings = TlsSettings::new(&certificate, &key);
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .tls(Some(&settings))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let body = "x".repeat(32 * 1024);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for round in 0..20 {
        let mut stream = TcpStream::connect(address).await.expect("connects");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("the request is sent");
        let mut answered = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answered))
            .await
            .expect("the listener closes the connection");
        assert!(
            read.is_ok(),
            "round {round}: the connection ended in {read:?}, after {answered:?}"
        );
        assert_eq!(
            answered.first(),
            Some(&0x15),
            "round {round}: a TLS alert record, {answered:?}"
        );
    }

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// D-961: a listener whose key the Host's custody holds names it by its reference, `pkcs11:` or
/// `kms:`, never a file: its settings check the certificate alone, keep the reference where a path
/// is resolved, and build only with the key the custody opened, which signs every handshake; one
/// the custody did not open is refused, naming the reference.
#[tokio::test]
async fn test_a_listener_signs_through_a_key_the_custody_holds() {
    let pki = Pki::new("held");
    let (certificate, key) = self_signed(&pki, "server");
    let settings = TlsSettings::new(&certificate, "pkcs11:platform-plane");
    assert_eq!(settings.held_key(), Some("pkcs11:platform-plane"));
    settings
        .validate()
        .expect("the certificate is a file, the key a reference");
    assert_eq!(
        settings.resolved_in(Path::new("/srv")).held_key(),
        Some("pkcs11:platform-plane"),
        "a reference is never resolved as a path"
    );
    assert_eq!(
        settings.files().count(),
        1,
        "only the certificate is watched"
    );
    let error = server_config(&settings, None, None).expect_err("no key opened for it");
    assert!(
        format!("{error:#}").contains("pkcs11:platform-plane"),
        "{error:#}"
    );
    // The custody's key, as the Host opens it: a signing key that never leaves it.
    let held: permguard_transport::HeldKey =
        rustls::crypto::ring::sign::any_supported_type(&load_key(&key).expect("the key reads"))
            .expect("a key of a supported type");
    let surface = Surface::listener("held", "127.0.0.1:0", router())
        .tls(Some(&settings))
        .held_key(Some(held))
        .start()
        .await
        .expect("the listener binds");
    let mut roots = RootCertStore::empty();
    for trusted in load_certificates(&certificate).expect("the certificate reads") {
        roots.add(trusted).expect("a root");
    }
    let connector = TlsConnector::from(Arc::new(
        client_builder(rustls::DEFAULT_VERSIONS)
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let stream = TcpStream::connect(surface.address())
        .await
        .expect("connects");
    let mut tls = connector
        .connect(ServerName::try_from("localhost").expect("a name"), stream)
        .await
        .expect("the handshake, signed by the held key, verifies");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("written");
    let mut answer = Vec::new();
    tls.read_to_end(&mut answer).await.expect("read");
    assert!(String::from_utf8_lossy(&answer).contains("served"));
    surface.stop(Duration::from_secs(1)).await.expect("stopped");
}
