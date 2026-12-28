// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One listener for every space of a Host (`req1-iam-community.md` APIs, the Peer API): the TLS
//! handshake shows the credential of the space the caller's server name names, the token's `aud`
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
use permguard_core::identifier::PermguardId;
use permguard_transport::{Credentials, Served, ServedCredential, ServedKey, Surface};

const BILLING: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
const PAYMENTS: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-transport-credentials-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// A credential of `identifier` with the DNS names `names`, self-signed: a space's certificate
/// and key, written below `dir`.
fn credential(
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

fn served(identifier: &str, (cert, key): (PathBuf, PathBuf)) -> ServedCredential {
    ServedCredential {
        identifier: PermguardId::parse(identifier).expect("an identifier"),
        source: Served::Files {
            certificate: cert,
            chain: None,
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

/// A client that accepts whatever server certificate it is shown and keeps it, its end entity
/// first and the intermediates after it, and shows its own: a peer proving its key on the
/// listener.
#[derive(Debug, Default)]
struct Shown(std::sync::Mutex<Option<Vec<Vec<u8>>>>);

impl rustls::client::danger::ServerCertVerifier for Shown {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(
            std::iter::once(end_entity)
                .chain(intermediates)
                .map(|der| der.as_ref().to_vec())
                .collect(),
        );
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
        .as_ref()
        .and_then(|chain| chain.first().cloned())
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

async fn listener(credentials: Credentials) -> Surface {
    Surface::listener(
        "peer-api",
        "127.0.0.1:0",
        Router::new().route("/", get(|| async { "read by the space\n" })),
    )
    .credentials(Arc::new(credentials))
    .authenticator(Some(Arc::new(AudienceIsTheToken)))
    .start()
    .await
    .expect("the listener binds")
}

/// The handshake shows the credential of the space the server name names, and a token whose
/// `aud` is that space is served; one naming the Host's other space, or no space of the Host, is
/// refused before the route reads it.
#[tokio::test]
async fn one_listener_serves_every_space_its_sni_and_aud_pick_one() {
    let dir = scratch("pick");
    let credentials = Credentials::new(vec![
        served(
            BILLING,
            credential(&dir, "billing", BILLING, &["cp.billing.acme.internal"]),
        ),
        served(
            PAYMENTS,
            credential(&dir, "payments", PAYMENTS, &["cp.payments.acme.internal"]),
        ),
    ])
    .expect("two spaces, two names");
    let surface = listener(credentials).await;
    let client = credential(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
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
        assert_eq!(shown, identifier, "SNI {name} picks its space's credential");
        assert!(status.contains("200"), "{name}: {status}");
    }
    // The connection showed billing: a token for payments, or for nothing this Host runs, is
    // refused before any space reads it.
    for aud in [
        PAYMENTS,
        "permguard://acme.com/global/eu-west-1/platform/control-plane/elsewhere",
    ] {
        let (status, shown) = ask(address, "cp.billing.acme.internal", &client, Some(aud))
            .await
            .expect("answered");
        assert_eq!(shown, BILLING);
        assert!(status.contains("401"), "aud {aud}: {status}");
    }
    // A name no space holds shows no credential: the handshake ends.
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
    let refused = Credentials::new(vec![served(
        BILLING,
        credential(&dir, "nameless", BILLING, &[]),
    )])
    .expect_err("no DNS name");
    assert!(
        format!("{refused:#}").contains("names no DNS name"),
        "{refused:#}"
    );

    let refused = Credentials::new(vec![
        served(
            BILLING,
            credential(&dir, "one", BILLING, &["cp.acme.internal"]),
        ),
        served(
            PAYMENTS,
            credential(&dir, "two", PAYMENTS, &["cp.acme.internal"]),
        ),
    ])
    .expect_err("one name, two spaces");
    assert!(
        format!("{refused:#}").contains("both name `cp.acme.internal`"),
        "{refused:#}"
    );

    let refused = Credentials::new(vec![served(
        PAYMENTS,
        credential(&dir, "other", BILLING, &["cp.acme.internal"]),
    )])
    .expect_err("another identifier");
    assert!(format!("{refused:#}").contains("URI SANs"), "{refused:#}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A space whose certificate an external PKI names by its own names, a URI of its own and a DNS
/// name, and no Permguard ID, is served as the identifier the start mapped them to
/// (`req1-iam-community.md` An external PKI); one that names another Permguard ID is refused.
#[test]
fn a_space_named_by_an_external_pki_s_own_names_is_served() {
    let dir = scratch("pki");
    Credentials::new(vec![served(
        BILLING,
        credential(
            &dir,
            "pki",
            "https://id.acme.internal/cp/billing",
            &["billing.cp.acme.internal"],
        ),
    )])
    .expect("its own names, mapped at start");
    let refused = Credentials::new(vec![served(
        BILLING,
        credential(&dir, "named", PAYMENTS, &["billing.cp.acme.internal"]),
    )])
    .expect_err("another Permguard ID");
    assert!(format!("{refused:#}").contains("URI SANs"), "{refused:#}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A certificate replaced on disk is the one the next connection shows (SEC-020): its space
/// rotates without a restart.
#[tokio::test]
async fn sec_020_a_replaced_certificate_is_shown_by_the_next_connection() {
    let dir = scratch("rotate");
    let files = credential(&dir, "billing", BILLING, &["cp.billing.acme.internal"]);
    let surface =
        listener(Credentials::new(vec![served(BILLING, files.clone())]).expect("one space")).await;
    let client = credential(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/platform/host/h",
        &["h"],
    );
    let first = shown_chain(&surface, &client).await.remove(0);
    // The modification time moves forward even on a coarse file system clock.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let replaced = credential(&dir, "billing", BILLING, &["cp.billing.acme.internal"]);
    assert_eq!(replaced, files);
    let second = shown_chain(&surface, &client).await.remove(0);
    assert_ne!(first, second, "the new certificate is shown");
    let _ = surface.stop(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// The chain the listener shows a client asking `cp.billing.acme.internal`, its end entity first.
async fn shown_chain(surface: &Surface, client: &(PathBuf, PathBuf)) -> Vec<Vec<u8>> {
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

/// An external PKI, The chain: a space whose credential names a chain shows its certificate
/// followed by the intermediates of its chain file, so a peer that holds only the PKI's offline
/// root verifies it; replaced, the chain alone is what the next connection shows.
#[tokio::test]
async fn a_credential_with_a_chain_shows_its_intermediates_after_its_certificate() {
    let dir = scratch("chain");
    let ca = |name: &str| {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        (params, key)
    };
    let (root_params, root_key) = ca("offline root");
    let root = rcgen::Issuer::new(root_params, root_key);
    let issuing = |name: &str| {
        let (params, key) = ca(name);
        let certificate = params.signed_by(&key, &root).expect("signed");
        (certificate, rcgen::Issuer::new(params, key))
    };
    let (first_issuing, first) = issuing("issuing 1");
    let mut params =
        rcgen::CertificateParams::new(vec!["cp.billing.acme.internal".to_owned()]).expect("params");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(BILLING).expect("a URI"),
    ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let leaf = params.signed_by(&key, &first).expect("signed");
    let (cert, key_path, chain) = (
        dir.join("billing.pem"),
        dir.join("billing.key"),
        dir.join("chain.pem"),
    );
    std::fs::write(&cert, leaf.pem()).expect("written");
    std::fs::write(&key_path, key.serialize_pem()).expect("written");
    std::fs::write(&chain, first_issuing.pem()).expect("written");
    let surface = listener(
        Credentials::new(vec![ServedCredential {
            identifier: PermguardId::parse(BILLING).expect("an identifier"),
            source: Served::Files {
                certificate: cert,
                chain: Some(chain.clone()),
                key: ServedKey::File(key_path),
            },
        }])
        .expect("one space"),
    )
    .await;
    let client = credential(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/platform/host/h",
        &["h"],
    );
    assert_eq!(
        shown_chain(&surface, &client).await,
        vec![leaf.der().to_vec(), first_issuing.der().to_vec()],
        "the certificate, then its intermediate"
    );
    // The PKI's second issuing CA in the chain file: read again, as a replaced certificate is.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (second_issuing, _) = issuing("issuing 2");
    std::fs::write(&chain, second_issuing.pem()).expect("written");
    assert_eq!(
        shown_chain(&surface, &client).await[1],
        second_issuing.der().to_vec(),
        "the chain read again"
    );
    let _ = surface.stop(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// Authority Plane and SPIFFE (One SVID per space) and SEC-020: a space attested by an X.509-SVID
/// is served by the SVID its Workload API gives, whose one URI SAN is its SPIFFE ID, picked by its
/// DNS name as a certificate is, a token for the identifier its SPIFFE ID maps to admitted; once the
/// Workload API rotates it, the next connection shows the new one. An SVID whose URI SAN is not
/// the SPIFFE ID the space names is refused.
#[tokio::test]
async fn sec_020_a_space_attested_by_an_svid_shows_the_one_its_workload_api_gives() {
    let dir = scratch("svid");
    let spiffe_id = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
    let rotated = Arc::new(std::sync::Mutex::new(None::<(Vec<u8>, Vec<u8>)>));
    let issue = |stem: &str| {
        let (cert, key) = credential(&dir, stem, spiffe_id, &["cp.billing.acme.internal"]);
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
    let svid = |spiffe_id: &str| ServedCredential {
        identifier: PermguardId::parse(BILLING).expect("an identifier"),
        source: Served::Svid {
            spiffe_id: spiffe_id.to_owned(),
            read: Arc::clone(&read),
        },
    };
    let refused = Credentials::new(vec![svid("spiffe://acme.com/ns/other/sa/billing")])
        .expect_err("another SPIFFE ID");
    assert!(format!("{refused:#}").contains("URI SANs"), "{refused:#}");
    let surface = listener(Credentials::new(vec![svid(spiffe_id)]).expect("one space")).await;
    let client = credential(
        &dir,
        "member",
        "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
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
    let first = shown_chain(&surface, &client).await.remove(0);
    *rotated.lock().unwrap() = Some(issue("svid-2"));
    let second = shown_chain(&surface, &client).await.remove(0);
    assert_ne!(first, second, "the rotated SVID is shown");
    let _ = surface.stop(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// An SVID of `spiffe_id` with the DNS names `names`, self-signed, valid from a minute ago for
/// `seconds` from now: its chain and its key, PEM.
fn svid_valid_for(spiffe_id: &str, names: &[&str], seconds: u64) -> (Vec<u8>, Vec<u8>) {
    let now = permguard_core::time::unix_now();
    let mut params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .expect("params");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(spiffe_id).expect("a URI"),
    ));
    params.not_before = rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(now - 60);
    params.not_after =
        rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(now + seconds);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = params.self_signed(&key).expect("signed");
    (
        certificate.pem().into_bytes(),
        key.serialize_pem().into_bytes(),
    )
}

/// A space served by the SVID `read` gives.
fn served_svid(
    identifier: &str,
    spiffe_id: &str,
    read: permguard_transport::SvidRead,
) -> ServedCredential {
    ServedCredential {
        identifier: PermguardId::parse(identifier).expect("an identifier"),
        source: Served::Svid {
            spiffe_id: spiffe_id.to_owned(),
            read,
        },
    }
}

/// Authority Plane and SPIFFE, Renewal (`req5-startup-and-lab-robustness.md` F7, No space waits on
/// another): a handshake reads the SVID of the space whose name it asks alone; the SVID of a space
/// listed before it is not read, so a read that hangs there holds no other space's handshake.
#[test]
fn a_handshake_reads_the_svid_of_the_space_it_asks_alone() {
    let billing_id = "spiffe://acme.com/ns/billing/sa/control-plane";
    let payments_id = "spiffe://acme.com/ns/payments/sa/control-plane";
    let billing = svid_valid_for(billing_id, &["cp.billing.acme.internal"], 3600);
    let payments = svid_valid_for(payments_id, &["cp.payments.acme.internal"], 3600);
    // Billing's read counts its calls and, once armed, hangs for three seconds.
    let hangs = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let billing_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let read: permguard_transport::SvidRead = {
        let (hangs, reads) = (Arc::clone(&hangs), Arc::clone(&billing_reads));
        Arc::new(move || {
            reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if hangs.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok(billing.clone())
        })
    };
    let credentials = Credentials::new(vec![
        served_svid(BILLING, billing_id, read),
        served_svid(
            PAYMENTS,
            payments_id,
            Arc::new(move || Ok(payments.clone())),
        ),
    ])
    .expect("two spaces");
    let read_at_start = billing_reads.load(std::sync::atomic::Ordering::SeqCst);
    hangs.store(true, std::sync::atomic::Ordering::SeqCst);
    let started = std::time::Instant::now();
    for _ in 0..10 {
        let (shown, _) = credentials
            .pick("cp.payments.acme.internal")
            .expect("payments' SVID");
        assert_eq!(shown.to_string(), PAYMENTS);
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "payments' handshakes waited {:?}",
        started.elapsed()
    );
    assert_eq!(
        billing_reads.load(std::sync::atomic::Ordering::SeqCst),
        read_at_start,
        "billing's SVID not read for payments' handshake"
    );
    // A name no space holds reads every SVID held, which never waits on a Workload API: here the
    // read answers at once again.
    hangs.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(credentials.pick("unknown.acme.internal").is_none());
    assert_eq!(
        billing_reads.load(std::sync::atomic::Ordering::SeqCst),
        read_at_start + 1,
        "a name no space holds reads each SVID once"
    );
}

/// Authority Plane and SPIFFE, Renewal (`req5-startup-and-lab-robustness.md` F7): an SVID rotated
/// with a DNS name it did not hold is shown to the first caller asking that name, with no handshake
/// asking one of its old names first; a name no SVID holds is still refused.
#[test]
fn a_dns_name_an_svid_gains_at_rotation_is_served_at_once() {
    let spiffe_id = "spiffe://acme.com/ns/billing/sa/control-plane";
    let (old, new) = ("cp.billing.acme.internal", "cp-2.billing.acme.internal");
    let given = Arc::new(std::sync::Mutex::new(svid_valid_for(
        spiffe_id,
        &[old],
        3600,
    )));
    let read: permguard_transport::SvidRead = {
        let given = Arc::clone(&given);
        Arc::new(move || Ok(given.lock().unwrap().clone()))
    };
    let credentials = Credentials::new(vec![
        served(
            PAYMENTS,
            credential(
                &scratch("renamed"),
                "payments",
                PAYMENTS,
                &["cp.payments.acme.internal"],
            ),
        ),
        served_svid(BILLING, spiffe_id, read),
    ])
    .expect("two spaces");
    assert!(credentials.pick(new).is_none(), "not a name it holds yet");
    *given.lock().unwrap() = svid_valid_for(spiffe_id, &[new], 3600);
    let (shown, certified) = credentials.pick(new).expect("the new name, at once");
    assert_eq!(shown.to_string(), BILLING);
    let (_, leaf) = X509Certificate::from_der(certified.cert[0].as_ref()).expect("a certificate");
    assert!(
        leaf.subject_alternative_name()
            .expect("its SANs")
            .expect("present")
            .value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::DNSName(dns) if *dns == new)),
        "the rotated SVID"
    );
    assert!(
        credentials.pick(old).is_none(),
        "the name it no longer holds"
    );
    assert!(credentials.pick("cp.payments.acme.internal").is_some());
}

/// Authority Plane and SPIFFE, Renewal (`req5-startup-and-lab-robustness.md` F7, Never past its
/// end): an SVID past its `not_after` is shown to no caller, even when its Workload API still gives
/// it; a read refused is shown to none either; the next valid SVID is shown again. An SVID already
/// past its end does not start the listener.
#[test]
fn an_svid_past_its_end_is_shown_to_no_one() {
    let spiffe_id = "spiffe://acme.com/ns/billing/sa/control-plane";
    let name = "cp.billing.acme.internal";
    let given = Arc::new(std::sync::Mutex::new(Ok::<_, String>(svid_valid_for(
        spiffe_id,
        &[name],
        2,
    ))));
    let read: permguard_transport::SvidRead = {
        let given = Arc::clone(&given);
        Arc::new(move || given.lock().unwrap().clone())
    };
    let credentials =
        Credentials::new(vec![served_svid(BILLING, spiffe_id, read.clone())]).expect("one space");
    assert!(credentials.pick(name).is_some(), "valid");
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(
        credentials.pick(name).is_none(),
        "past its end, though the read still gives it"
    );
    *given.lock().unwrap() = Ok(svid_valid_for(spiffe_id, &[name], 3600));
    assert!(credentials.pick(name).is_some(), "a new SVID is shown");
    *given.lock().unwrap() = Err("the SVID ended".to_owned());
    assert!(
        credentials.pick(name).is_none(),
        "a refused read shows nothing"
    );

    *given.lock().unwrap() = Ok(svid_valid_for(spiffe_id, &[name], 0));
    let refused =
        Credentials::new(vec![served_svid(BILLING, spiffe_id, read)]).expect_err("past its end");
    assert!(format!("{refused:#}").contains("ended at"), "{refused:#}");
}
