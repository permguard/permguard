// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One listener for every space of a Host (`req1-iam-community.md` APIs, the Peer API): the TLS
//! handshake shows the attestation of the space the caller's server name names, the token's `aud`
//! must name that space and no other, and a mismatch is refused before any route reads the request.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

use permguard_core::AccessDenial;
use permguard_core::authz::{Actor, Authenticator, Presented};
use permguard_core::identifier::Identifier;
use permguard_transport::{Attestations, Served, ServedAttestation, ServedKey, Surface};

const BILLING: &str = "permguard://acme.com/global/eu-west-1/control-plane/billing";
const PAYMENTS: &str = "permguard://acme.com/global/eu-west-1/control-plane/payments";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-transport-attestations-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// An attestation of `identifier` with the DNS names `names`, self-signed: a space's certificate
/// and key, written below `dir`.
fn attestation(
    dir: &std::path::Path,
    stem: &str,
    identifier: &str,
    names: &[&str],
) -> (PathBuf, PathBuf) {
    let mut params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .expect("params");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(identifier).expect("a URI"),
    ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = params.self_signed(&key).expect("signed");
    let (cert, key_path) = (
        dir.join(format!("{stem}.pem")),
        dir.join(format!("{stem}.key")),
    );
    std::fs::write(&cert, certificate.pem()).expect("written");
    std::fs::write(&key_path, key.serialize_pem()).expect("written");
    (cert, key_path)
}

fn served(identifier: &str, (cert, key): (PathBuf, PathBuf)) -> ServedAttestation {
    ServedAttestation {
        identifier: Identifier::parse(identifier).expect("an identifier"),
        source: Served::Files {
            certificate: cert,
            key: ServedKey::File(key),
        },
    }
}

/// Admits a token whose text is one of the audiences the listener offers it: what the Host's
/// verifier checks at its step on `aud`, here alone.
struct AudienceIsTheToken;

impl Authenticator for AudienceIsTheToken {
    fn authenticate(&self, presented: &Presented<'_>) -> Result<Actor, AccessDenial> {
        match presented.bearer {
            None => Ok(Actor::Anonymous),
            Some(token)
                if presented
                    .audiences
                    .iter()
                    .any(|audience| audience.to_string() == token) =>
            {
                Ok(Actor::Anonymous)
            }
            Some(_) => Err(AccessDenial::unauthenticated(
                "the token's aud is not the space this connection showed",
            )),
        }
    }
}

/// A client that accepts whatever server certificate it is shown and keeps it, and shows its
/// own: a peer proving its key on the listener.
#[derive(Debug, Default)]
struct Shown(std::sync::Mutex<Option<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for Shown {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // The handshake is signed by the key of the certificate shown: verified for real.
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

/// Connects to `address` asking `name`, showing the client certificate at `client`, and sends one
/// `GET /` with `token`: the status line answered, and the URI SAN of the certificate shown.
async fn ask(
    address: std::net::SocketAddr,
    name: &str,
    client: &(PathBuf, PathBuf),
    token: Option<&str>,
) -> Result<(String, String), String> {
    let verifier = Arc::new(Shown::default());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as _)
        .with_client_auth_cert(
            permguard_transport::load_certificates(&client.0).expect("its certificate"),
            permguard_transport::load_key(&client.1).expect("its key"),
        )
        .expect("a client identity");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(address)
        .await
        .map_err(|e| e.to_string())?;
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name.to_owned()).expect("a name"), tcp)
        .await
        .map_err(|e| e.to_string())?;
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {name}\r\n{authorization}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer).await;
    let shown = verifier
        .0
        .lock()
        .unwrap()
        .clone()
        .expect("a certificate was shown");
    let (_, parsed) = X509Certificate::from_der(&shown).expect("parses");
    let uri = parsed
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .find_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
        .expect("a URI SAN");
    Ok((answer.lines().next().unwrap_or_default().to_owned(), uri))
}

async fn listener(attestations: Attestations) -> Surface {
    Surface::listener(
        "peer-api",
        "127.0.0.1:0",
        Router::new().route("/", get(|| async { "read by the space\n" })),
    )
    .attestations(Arc::new(attestations))
    .authenticator(Some(Arc::new(AudienceIsTheToken)))
    .start()
    .await
    .expect("the listener binds")
}

/// The handshake shows the attestation of the space the server name names, and a token whose
/// `aud` is that space is served; one naming the Host's other space, or no space of the Host, is
/// refused before the route reads it.
#[tokio::test]
async fn one_listener_serves_every_space_its_sni_and_aud_pick_one() {
    let dir = scratch("pick");
    let attestations = Attestations::new(vec![
        served(
            BILLING,
            attestation(&dir, "billing", BILLING, &["cp.billing.acme.internal"]),
        ),
        served(
            PAYMENTS,
            attestation(&dir, "payments", PAYMENTS, &["cp.payments.acme.internal"]),
        ),
    ])
    .expect("two spaces, two names");
    let surface = listener(attestations).await;
    let client = attestation(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
        &["dp.billing.acme.internal"],
    );
    let address = surface.address();

    for (name, identifier) in [
        ("cp.billing.acme.internal", BILLING),
        ("cp.payments.acme.internal", PAYMENTS),
    ] {
        let (status, shown) = ask(address, name, &client, Some(identifier))
            .await
            .expect("served");
        assert_eq!(
            shown, identifier,
            "SNI {name} picks its space's attestation"
        );
        assert!(status.contains("200"), "{name}: {status}");
    }
    // The connection showed billing: a token for payments, or for nothing this Host runs, is
    // refused before any space reads it.
    for aud in [
        PAYMENTS,
        "permguard://acme.com/global/eu-west-1/control-plane/elsewhere",
    ] {
        let (status, shown) = ask(address, "cp.billing.acme.internal", &client, Some(aud))
            .await
            .expect("answered");
        assert_eq!(shown, BILLING);
        assert!(status.contains("401"), "aud {aud}: {status}");
    }
    // A name no space holds shows no attestation: the handshake ends.
    assert!(
        ask(address, "cp.other.acme.internal", &client, None)
            .await
            .is_err(),
        "no space is named"
    );
    let _ = surface.stop(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// A space whose certificate names no DNS name cannot be picked, and two spaces under one name
/// cannot be told apart: both refused when the listener is described.
#[test]
fn a_space_without_a_dns_name_or_two_under_one_are_refused() {
    let dir = scratch("refused");
    let refused = Attestations::new(vec![served(
        BILLING,
        attestation(&dir, "nameless", BILLING, &[]),
    )])
    .expect_err("no DNS name");
    assert!(
        format!("{refused:#}").contains("names no DNS name"),
        "{refused:#}"
    );

    let refused = Attestations::new(vec![
        served(
            BILLING,
            attestation(&dir, "one", BILLING, &["cp.acme.internal"]),
        ),
        served(
            PAYMENTS,
            attestation(&dir, "two", PAYMENTS, &["cp.acme.internal"]),
        ),
    ])
    .expect_err("one name, two spaces");
    assert!(
        format!("{refused:#}").contains("both name `cp.acme.internal`"),
        "{refused:#}"
    );

    let refused = Attestations::new(vec![served(
        PAYMENTS,
        attestation(&dir, "other", BILLING, &["cp.acme.internal"]),
    )])
    .expect_err("another identifier");
    assert!(format!("{refused:#}").contains("URI SANs"), "{refused:#}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A certificate replaced on disk is the one the next connection shows (SEC-020): its space
/// rotates without a restart.
#[tokio::test]
async fn sec_020_a_replaced_certificate_is_shown_by_the_next_connection() {
    let dir = scratch("rotate");
    let files = attestation(&dir, "billing", BILLING, &["cp.billing.acme.internal"]);
    let surface =
        listener(Attestations::new(vec![served(BILLING, files.clone())]).expect("one space")).await;
    let client = attestation(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/host/h",
        &["h"],
    );
    let first = shown_der(&surface, &client).await;
    // The modification time moves forward even on a coarse file system clock.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let replaced = attestation(&dir, "billing", BILLING, &["cp.billing.acme.internal"]);
    assert_eq!(replaced, files);
    let second = shown_der(&surface, &client).await;
    assert_ne!(first, second, "the new certificate is shown");
    let _ = surface.stop(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(dir);
}

async fn shown_der(surface: &Surface, client: &(PathBuf, PathBuf)) -> Vec<u8> {
    let verifier = Arc::new(Shown::default());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as _)
        .with_client_auth_cert(
            permguard_transport::load_certificates(&client.0).expect("its certificate"),
            permguard_transport::load_key(&client.1).expect("its key"),
        )
        .expect("a client identity");
    let tcp = TcpStream::connect(surface.address())
        .await
        .expect("connects");
    let _stream = TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("cp.billing.acme.internal").expect("a name"),
            tcp,
        )
        .await
        .expect("the handshake completes");
    verifier.0.lock().unwrap().clone().expect("shown")
}

/// Authority Plane and SPIFFE (One SVID per space) and SEC-020: a space attested by an X.509-SVID
/// is served by the SVID its Workload API gives, whose one URI SAN is its SPIFFE ID, picked by its
/// DNS name as a certificate is, a token for the identifier its SPIFFE ID maps to admitted; once the
/// Workload API rotates it, the next connection shows the new one. An SVID whose URI SAN is not
/// the SPIFFE ID the space names is refused.
#[tokio::test]
async fn sec_020_a_space_attested_by_an_svid_shows_the_one_its_workload_api_gives() {
    let dir = scratch("svid");
    let spiffe_id = "spiffe://acme.com/eu-west-1/control-plane/billing";
    let rotated = Arc::new(std::sync::Mutex::new(None::<(Vec<u8>, Vec<u8>)>));
    let issue = |stem: &str| {
        let (cert, key) = attestation(&dir, stem, spiffe_id, &["cp.billing.acme.internal"]);
        (
            std::fs::read(cert).expect("its chain"),
            std::fs::read(key).expect("its key"),
        )
    };
    *rotated.lock().unwrap() = Some(issue("svid-1"));
    let read: permguard_transport::SvidRead = {
        let rotated = Arc::clone(&rotated);
        Arc::new(move || {
            rotated
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| "no SVID".to_owned())
        })
    };
    let svid = |spiffe_id: &str| ServedAttestation {
        identifier: Identifier::parse(BILLING).expect("an identifier"),
        source: Served::Svid {
            spiffe_id: spiffe_id.to_owned(),
            read: Arc::clone(&read),
        },
    };
    let refused = Attestations::new(vec![svid("spiffe://acme.com/ns/other/sa/billing")])
        .expect_err("another SPIFFE ID");
    assert!(format!("{refused:#}").contains("URI SANs"), "{refused:#}");
    let surface = listener(Attestations::new(vec![svid(spiffe_id)]).expect("one space")).await;
    let client = attestation(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
        &["dp.billing.acme.internal"],
    );
    let (status, shown) = ask(
        surface.address(),
        "cp.billing.acme.internal",
        &client,
        Some(BILLING),
    )
    .await
    .expect("served");
    assert_eq!(shown, spiffe_id, "the SVID, by its SPIFFE ID");
    assert!(status.contains("200"), "the space it maps to: {status}");
    let first = shown_der(&surface, &client).await;
    *rotated.lock().unwrap() = Some(issue("svid-2"));
    let second = shown_der(&surface, &client).await;
    assert_ne!(first, second, "the rotated SVID is shown");
    let _ = surface.stop(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(dir);
}
