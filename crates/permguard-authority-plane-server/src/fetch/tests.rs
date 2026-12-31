// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trust fetcher's network against real TLS endpoints on this machine: its egress rules, its
//! limits, the two profiles a bundle endpoint is trusted by, and a failure that fails its own fetch
//! only.

#![allow(clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use permguard_host_core::x509::testing::Ca;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

/// What a test endpoint answers every request.
#[derive(Clone)]
enum Answer {
    Ok(Vec<u8>),
    /// A body with `Cache-Control: max-age=<seconds>`.
    Cached(Vec<u8>, u64),
    Status(u16),
    Redirect,
    /// Each path's body, 404 for any other: an issuer's discovery document and its JWKS.
    Paths(Vec<(String, Vec<u8>)>),
}

/// An HTTPS endpoint on 127.0.0.1 showing `certificate`, its key `key`, answering `answer`: its
/// address, and how many connections reached it.
async fn serve(
    certificate: Vec<u8>,
    key: &rcgen::KeyPair,
    answer: Answer,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bound");
    serve_on(listener, certificate, key, answer)
}

/// [`serve`] on `listener`, bound already, so what it answers may name its own address.
fn serve_on(
    listener: tokio::net::TcpListener,
    certificate: Vec<u8>,
    key: &rcgen::KeyPair,
    answer: Answer,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let config = rustls::ServerConfig::builder_with_provider(permguard_tls::provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(certificate)],
            rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("a key"),
        )
        .expect("a server");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let address = listener.local_addr().expect("an address");
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            let (acceptor, answer) = (acceptor.clone(), answer.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                let path = String::from_utf8_lossy(&request)
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                let (status, headers, body) = match answer {
                    Answer::Ok(body) => ("200 OK", String::new(), body),
                    Answer::Paths(paths) => match paths.into_iter().find(|(at, _)| *at == path) {
                        Some((_, body)) => ("200 OK", String::new(), body),
                        None => ("404 Not Found", String::new(), Vec::new()),
                    },
                    Answer::Cached(body, seconds) => (
                        "200 OK",
                        format!("cache-control: public, max-age={seconds}\r\n"),
                        body,
                    ),
                    Answer::Status(code) => (
                        if code == 500 {
                            "500 Internal Server Error"
                        } else {
                            "404 Not Found"
                        },
                        String::new(),
                        Vec::new(),
                    ),
                    Answer::Redirect => (
                        "302 Found",
                        "location: https://127.0.0.1:1/bundle\r\n".to_owned(),
                        Vec::new(),
                    ),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, connections)
}

/// A server certificate of `ca` for 127.0.0.1, as a public endpoint shows one.
fn web_certificate(ca: &Ca) -> (Vec<u8>, rcgen::KeyPair) {
    server_certificate(ca, "127.0.0.1")
}

/// A server certificate of `ca` for `name`, a host name or an IP address.
fn server_certificate(ca: &Ca, name: &str) -> (Vec<u8>, rcgen::KeyPair) {
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("params");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let certificate = params.signed_by(&key, &issuer).expect("signed");
    (certificate.der().to_vec(), key)
}

/// The roots an `https_web` endpoint is trusted by in a test: `ca` alone.
fn web_roots(ca: &Ca) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.der()))
        .expect("a root");
    roots
}

/// The loopback addresses, allowed.
fn loopback() -> Egress {
    Egress::new(
        vec![
            "127.0.0.1".parse().expect("a network"),
            "::1".parse().expect("a network"),
        ],
        false,
    )
}

/// SEC-034: a fetch never reaches a destination the egress rules refuse: loopback, private,
/// link-local (the cloud metadata address among them) and unspecified addresses are refused unless
/// `authorityPlane.egress.allow` lists them, every address a name resolves to is checked, and
/// nothing is sent when one is refused; only `https`, but in `development`.
#[tokio::test]
async fn sec_034_a_fetch_never_reaches_a_destination_the_egress_rules_refuse() {
    let closed = Egress::default();
    for refused in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "::",
        "fd00:ec2::254",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        let address: IpAddr = refused.parse().expect("an address");
        assert!(
            matches!(
                closed.admits("https://idp.test/bundle", address),
                Err(refusal) if refusal.failure() == &Failure::Egress(Rule::Address)
            ),
            "{refused}"
        );
    }
    closed
        .admits(
            "https://idp.test/bundle",
            "203.0.113.7".parse().expect("an address"),
        )
        .expect_err("for documentation, never a public address");
    closed
        .admits(
            "https://idp.test/bundle",
            "8.8.8.8".parse().expect("an address"),
        )
        .expect("a public address");
    let allowed = Egress::new(vec!["10.1.0.0/16".parse().expect("a network")], false);
    allowed
        .admits(
            "https://idp.test/bundle",
            "10.1.2.3".parse().expect("an address"),
        )
        .expect("listed");
    assert!(
        allowed
            .admits(
                "https://idp.test/bundle",
                "10.2.0.1".parse().expect("an address")
            )
            .is_err()
    );

    let ca = Ca::new("public CA", None);
    let (certificate, key) = web_certificate(&ca);
    let bundle = permguard_host_core::spiffe::testing::bundle_json(&[ca.der()], 1, 300);
    let (address, connections) = serve(certificate, &key, Answer::Ok(bundle.into_bytes())).await;
    let url = format!("https://{address}/bundle");
    let refused = HttpFetch::new(Egress::default(), web_roots(&ca))
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect_err("loopback, not allowed");
    assert!(matches!(refused.failure(), Failure::Egress(_)), "{refused}");
    let by_name = HttpFetch::new(Egress::default(), web_roots(&ca))
        .fetch(
            &format!("https://localhost:{}/bundle", address.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("a name that resolves to loopback");
    assert!(matches!(by_name.failure(), Failure::Egress(_)), "{by_name}");
    // SEC-072: the address `localhost` resolved to is the operator's detail alone.
    let reason = by_name.to_string();
    assert!(
        !reason.contains("127.0.0.1") && !reason.contains("::1"),
        "{reason}"
    );
    assert!(by_name.detail().contains(" is loopback"), "{by_name:?}");
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "nothing reached the endpoint"
    );
    let plain = HttpFetch::new(loopback(), web_roots(&ca))
        .fetch(
            &format!("http://{address}/bundle"),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("http outside development");
    assert!(matches!(plain.failure(), Failure::Egress(_)), "{plain}");
    let read = HttpFetch::new(loopback(), web_roots(&ca))
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect("allowed");
    assert!(permguard_host_core::spiffe::Bundle::parse(&read.body).is_ok());
    assert_eq!(read.max_age, None);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

/// A fetch follows no redirect, reads at most 1 MiB, and trusts an `https_web` endpoint only under
/// the platform's roots.
#[tokio::test]
async fn a_fetch_follows_no_redirect_and_reads_within_its_limit() {
    let ca = Ca::new("public CA", None);
    let fetcher = HttpFetch::new(loopback(), web_roots(&ca));
    let (certificate, key) = web_certificate(&ca);
    let (redirecting, _) = serve(certificate.clone(), &key, Answer::Redirect).await;
    let redirect = fetcher
        .fetch(
            &format!("https://{redirecting}/bundle"),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("a redirect");
    assert!(refused_text(&redirect).contains("redirect"), "{redirect}");
    let (large, _) = serve(
        certificate.clone(),
        &key,
        Answer::Ok(vec![b' '; MAX_ANSWER_BYTES + 1]),
    )
    .await;
    assert!(
        fetcher
            .fetch(
                &format!("https://{large}/bundle"),
                "application/json",
                &Endpoint::Web
            )
            .await
            .is_err(),
        "past 1 MiB"
    );
    let stranger = Ca::new("another CA", None);
    let (unknown, unknown_key) = web_certificate(&stranger);
    let (untrusted, _) = serve(unknown, &unknown_key, Answer::Ok(b"{}".to_vec())).await;
    assert!(
        fetcher
            .fetch(
                &format!("https://{untrusted}/bundle"),
                "application/json",
                &Endpoint::Web
            )
            .await
            .is_err(),
        "a certificate the roots do not hold"
    );
}

/// What the operator reads of `refused`, in the log: the addresses tried, the proxy and
/// every error, where the reason a tenant reads says the address and the kind of failure alone.
fn refused_text(refused: &Refused) -> String {
    refused.detail().to_owned()
}

/// `req1-iam-community.md` Federation, the `https_spiffe` profile: the endpoint is trusted by an
/// SVID of its trust domain, the SPIFFE ID the source names, under the bundle held; another
/// SPIFFE ID, or an SVID the bundle does not root, ends the handshake.
#[tokio::test]
async fn an_https_spiffe_endpoint_is_trusted_by_its_svid_only() {
    let spire = Ca::new("acme SPIRE", None);
    let (certificate, key) = spire.issue_server("spiffe://acme.com/spire/server", &["localhost"]);
    let bundle = permguard_host_core::spiffe::testing::bundle_json(&[spire.der()], 9, 300);
    let (address, _) = serve(certificate, &key, Answer::Ok(bundle.into_bytes())).await;
    let fetcher = HttpFetch::new(loopback(), rustls::RootCertStore::empty());
    let url = format!("https://{address}/");
    let named = |id: &str, roots: Vec<Vec<u8>>| Endpoint::Spiffe {
        id: SpiffeId::parse(id).expect("a SPIFFE ID"),
        roots,
    };
    fetcher
        .fetch(
            &url,
            "application/json",
            &named("spiffe://acme.com/spire/server", vec![spire.der()]),
        )
        .await
        .expect("its SVID");
    assert!(
        fetcher
            .fetch(
                &url,
                "application/json",
                &named("spiffe://acme.com/spire/other", vec![spire.der()])
            )
            .await
            .is_err(),
        "another SPIFFE ID"
    );
    assert!(
        fetcher
            .fetch(
                &url,
                "application/json",
                &named(
                    "spiffe://acme.com/spire/server",
                    vec![Ca::new("another", None).der()]
                )
            )
            .await
            .is_err(),
        "a root the bundle does not hold"
    );
}

/// SEC-034, the network's side: an endpoint that fails fails its own fetch only; another
/// source's endpoint, read beside it, answers its bundle.
#[tokio::test]
async fn sec_034_a_failing_endpoint_fails_its_own_fetch_only() {
    use permguard_authority_plane::fetcher::{Due, Read};
    use permguard_authority_plane::identity_sources::{IdentitySource, SPIFFE, SourceState};

    let ca = Ca::new("public CA", None);
    let (certificate, key) = web_certificate(&ca);
    let bundle = permguard_host_core::spiffe::testing::bundle_json(&[ca.der()], 3, 300);
    let (failing, _) = serve(certificate.clone(), &key, Answer::Status(500)).await;
    let (serving, _) = serve(certificate, &key, Answer::Ok(bundle.into_bytes())).await;
    let fetcher = HttpFetch::new(loopback(), web_roots(&ca));
    let source = |name: &str, address: SocketAddr| {
        let serde_json::Value::Object(settings) = serde_json::json!({
            "trust_domain": format!("{name}.example"),
            "bundle": { "url": format!("https://{address}/bundle") },
            "map": [],
        }) else {
            unreachable!("an object")
        };
        IdentitySource {
            tenant: permguard_core::identifier::Tenant::Platform,
            name: name.to_owned(),
            r#type: Some(permguard_core::identifier::TenantType::Administration),
            kind: SPIFFE.to_owned(),
            state: SourceState::Active,
            settings,
            material: None,
        }
    };
    let one = |source: IdentitySource| {
        let mut due = Due::of(&source).expect("its fetches");
        assert_eq!(due.len(), 1, "one endpoint");
        due.remove(0)
    };
    let broken = one(source("broken", failing));
    let working = one(source("working", serving));
    let (broken, working) = tokio::join!(broken.read(&fetcher), working.read(&fetcher));
    let refused = broken.expect_err("its endpoint fails");
    assert!(refused.to_string().contains("500"), "{refused}");
    match working.expect("the other endpoint answers") {
        Read::Bundle(bundle) => assert_eq!(bundle.sequence, 3),
        Read::Crl(_) | Read::Jwks { .. } => panic!("a bundle was asked"),
    }
}

/// `req1-iam-community.md` The JWKS: fetched and refreshed: an `oidc` source's JWKS read through
/// the fetcher from its `https` URL, the keys that count kept, and the answer's `Cache-Control`
/// `max-age` given to pace its refresh.
#[tokio::test]
async fn a_jwks_is_fetched_with_its_max_age() {
    use base64::Engine as _;
    use permguard_authority_plane::fetcher::{Due, Read};
    use permguard_authority_plane::identity_sources::{IdentitySource, OIDC, SourceState};
    use ring::signature::KeyPair as _;

    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .expect("a key");
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("a key");
    let jwk = serde_json::json!({
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": "k-1",
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
    });
    let jwks = serde_json::json!({ "keys": [jwk] })
        .to_string()
        .into_bytes();
    let ca = Ca::new("public CA", None);
    let (certificate, key) = web_certificate(&ca);
    let (address, _) = serve(certificate, &key, Answer::Cached(jwks, 900)).await;
    let serde_json::Value::Object(settings) = serde_json::json!({
        "issuer": "https://idp.acme.com",
        "audience": "https://ap.acme.com:8443/authority/v1/token",
        "jwks": { "url": format!("https://{address}/keys") },
        "algorithms": ["EdDSA"],
        "map": [],
    }) else {
        unreachable!("an object")
    };
    let source = IdentitySource {
        tenant: permguard_core::identifier::Tenant::Platform,
        name: "corp-idp".to_owned(),
        r#type: Some(permguard_core::identifier::TenantType::Administration),
        kind: OIDC.to_owned(),
        state: SourceState::Active,
        settings,
        material: None,
    };
    let due = Due::of(&source).expect("its fetches").remove(0);
    match due
        .read(&HttpFetch::new(loopback(), web_roots(&ca)))
        .await
        .expect("read")
    {
        Read::Jwks {
            keys,
            max_age,
            discovered,
        } => {
            assert_eq!(keys, vec![jwk]);
            assert_eq!(max_age, Some(900));
            assert_eq!(discovered, None);
        }
        other => panic!("a JWKS: {other:?}"),
    }
}

/// What a TLS endpoint that asks for a client certificate saw of a fetch: whether a certificate
/// came, and the request's head.
#[derive(Default)]
struct Seen {
    certificate: std::sync::Mutex<Option<bool>>,
    head: std::sync::Mutex<String>,
}

/// An HTTPS endpoint on 127.0.0.1 that asks every client for a certificate, without requiring
/// one, and answers `{}` once it read a request's head; or, when `silent`, never answers.
async fn asking(
    ca: &Ca,
    certificate: Vec<u8>,
    key: &rcgen::KeyPair,
    silent: bool,
) -> (SocketAddr, Arc<Seen>) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.der()))
        .expect("a root");
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        permguard_tls::provider(),
    )
    .allow_unauthenticated()
    .build()
    .expect("a verifier");
    let config = rustls::ServerConfig::builder_with_provider(permguard_tls::provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(certificate)],
            rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("a key"),
        )
        .expect("a server");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bound");
    let address = listener.local_addr().expect("an address");
    let seen = Arc::new(Seen::default());
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut stream) = acceptor.accept(tcp).await else {
            return;
        };
        *kept.certificate.lock().expect("held") =
            Some(stream.get_ref().1.peer_certificates().is_some());
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => request.extend_from_slice(&buffer[..read]),
            }
        }
        *kept.head.lock().expect("held") = String::from_utf8_lossy(&request).into_owned();
        if silent {
            // The connection held open, nothing answered: the fetch's bound ends it.
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            return;
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
            .await;
        let _ = stream.shutdown().await;
    });
    (address, seen)
}

/// SEC-034, `req1-iam-community.md` The bundle: an endpoint or a fixed root (Credentials): a fetch
/// sends no credential, no client certificate even to an endpoint that asks for one, no token and
/// no cookie.
#[tokio::test]
async fn sec_034_a_fetch_sends_no_credential() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = web_certificate(&ca);
    let (address, seen) = asking(&ca, certificate, &key, false).await;
    let read = HttpFetch::new(loopback(), web_roots(&ca))
        .fetch(
            &format!("https://{address}/bundle"),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect("answered");
    assert_eq!(read.body, b"{}");
    assert_eq!(
        *seen.certificate.lock().expect("held"),
        Some(false),
        "no client certificate, though the endpoint asked for one"
    );
    let head = seen.head.lock().expect("held").to_ascii_lowercase();
    assert!(head.starts_with("get /bundle "), "{head}");
    for header in ["authorization:", "cookie:", "proxy-authorization:", "dpop:"] {
        assert!(!head.contains(header), "{header} sent: {head}");
    }
}

/// SEC-034, the Limits: a fetch takes 10 seconds at most, the connection, the handshake and the
/// answer together: an endpoint that takes the request and never answers fails that fetch at its
/// bound, and only it.
#[tokio::test]
async fn sec_034_a_fetch_ends_within_ten_seconds() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = web_certificate(&ca);
    let (address, seen) = asking(&ca, certificate, &key, true).await;
    let started = std::time::Instant::now();
    let refused = HttpFetch::new(loopback(), web_roots(&ca))
        .fetch(
            &format!("https://{address}/bundle"),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("no answer");
    let took = started.elapsed();
    assert_eq!(FETCH_TIMEOUT, std::time::Duration::from_secs(10));
    assert!(
        took >= FETCH_TIMEOUT && took < FETCH_TIMEOUT + std::time::Duration::from_secs(3),
        "{took:?}"
    );
    assert!(
        refused.failure() == &Failure::Timeout && refused.to_string().contains("within 10s"),
        "{refused}"
    );
    assert!(
        seen.head.lock().expect("held").starts_with("GET /bundle "),
        "the request reached the endpoint, which never answered"
    );
}

/// One Ed25519 signing key of an issuer, as its JWKS publishes it.
fn issuer_jwk(kid: &str) -> serde_json::Value {
    use base64::Engine as _;
    use ring::signature::KeyPair as _;

    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .expect("a key");
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("a key");
    serde_json::json!({
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": kid,
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
    })
}

/// An issuer on 127.0.0.1 showing a certificate of `ca`, serving its discovery document and the
/// JWKS of `jwk` it names: its URL, and how many connections reached it.
async fn issuer(ca: &Ca, jwk: &serde_json::Value) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bound");
    let issuer = format!("https://{}", listener.local_addr().expect("an address"));
    let discovery = serde_json::json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/keys") });
    let (certificate, key) = web_certificate(ca);
    let (_, connections) = serve_on(
        listener,
        certificate,
        &key,
        Answer::Paths(vec![
            (
                permguard_authority_plane::identity_sources::oidc::DISCOVERY.to_owned(),
                discovery.to_string().into_bytes(),
            ),
            (
                "/keys".to_owned(),
                serde_json::json!({ "keys": [jwk] })
                    .to_string()
                    .into_bytes(),
            ),
        ]),
    );
    (issuer, connections)
}

/// An `oidc` source of `issuer`, naming `anchor` as its `tls.anchor` when given.
fn oidc_source(
    name: &str,
    issuer: &str,
    anchor: Option<&Ca>,
) -> permguard_authority_plane::identity_sources::IdentitySource {
    use permguard_authority_plane::identity_sources::{IdentitySource, OIDC, SourceState};

    let mut settings = serde_json::json!({
        "issuer": issuer,
        "audience": "https://ap.acme.com:8443/authority/v1/token",
        "algorithms": ["EdDSA"],
        "map": [],
    });
    if let Some(ca) = anchor {
        settings["tls"] = serde_json::json!({ "anchor": { "pem": ca.pem() } });
    }
    let serde_json::Value::Object(settings) = settings else {
        unreachable!("an object")
    };
    IdentitySource {
        tenant: permguard_core::identifier::Tenant::Platform,
        name: name.to_owned(),
        r#type: Some(permguard_core::identifier::TenantType::Administration),
        kind: OIDC.to_owned(),
        state: SourceState::Active,
        settings,
        material: None,
    }
}

/// What reading `source`'s JWKS through `fetcher` gives: its keys and the JWKS URL its issuer's
/// discovery document named, or why it read nothing.
async fn jwks_of(
    source: &permguard_authority_plane::identity_sources::IdentitySource,
    fetcher: &HttpFetch,
) -> Result<(Vec<serde_json::Value>, Option<String>), Refused> {
    use permguard_authority_plane::fetcher::{Due, Read};

    let mut due = Due::of(source).expect("its fetches");
    assert_eq!(due.len(), 1, "one issuer");
    match due.remove(0).read(fetcher).await? {
        Read::Jwks {
            keys, discovered, ..
        } => Ok((keys, discovered)),
        other => panic!("a JWKS: {other:?}"),
    }
}

/// SEC-069, `req3-oidc-private-issuers.md` Scope, Replaces, Trust isolated by source: an issuer
/// served under a private CA is read, its discovery document and the JWKS it names, by the source
/// that names that CA as its `tls.anchor`; a second source of the same issuer without it is
/// refused, under the platform's roots, and so is a source naming another CA. The anchor replaces
/// the platform's roots: under it, an issuer a CA of the platform's roots serves is refused.
#[tokio::test]
async fn sec_069_an_issuer_under_a_private_ca_is_read_by_the_source_naming_it_alone() {
    let public = Ca::new("public CA", None);
    let private = Ca::new("corp private CA", None);
    let fetcher = HttpFetch::new(loopback(), web_roots(&public));
    let jwk = issuer_jwk("k-corp");
    let (corp, _) = issuer(&private, &jwk).await;

    let (keys, discovered) = jwks_of(&oidc_source("corp-idp", &corp, Some(&private)), &fetcher)
        .await
        .expect("the source naming its CA");
    assert_eq!(keys, vec![jwk.clone()]);
    assert_eq!(
        discovered,
        Some(format!("{corp}/keys")),
        "the JWKS the discovery document names, read under the same anchor"
    );
    for (source, why) in [
        (
            oidc_source("copied-idp", &corp, None),
            "the platform's roots",
        ),
        (
            oidc_source("other-idp", &corp, Some(&Ca::new("another CA", None))),
            "another CA",
        ),
    ] {
        let refused = jwks_of(&source, &fetcher).await.expect_err(why);
        assert!(
            matches!(refused.failure(), Failure::Tls(text) if text.starts_with("the TLS handshake")),
            "{why}: {refused}"
        );
    }

    // The anchor replaces the platform's roots: an issuer they trust is refused under it.
    let (public_issuer, _) = issuer(&public, &jwk).await;
    jwks_of(&oidc_source("web-idp", &public_issuer, None), &fetcher)
        .await
        .expect("under the platform's roots");
    let refused = jwks_of(
        &oidc_source("web-idp", &public_issuer, Some(&private)),
        &fetcher,
    )
    .await
    .expect_err("under the anchor alone");
    assert!(
        refused.to_string().contains("the TLS handshake"),
        "{refused}"
    );
}

/// `req3-oidc-private-issuers.md` Verification and Expiry later: under the anchor the server's
/// certificate is verified in full, its name against the URL's host among the rest, so a
/// certificate of the anchor for another name is refused; an anchor past its validity refuses
/// every fetch, though WebPKI never reads a root's dates.
#[tokio::test]
async fn sec_069_under_its_anchor_a_server_is_verified_in_full() {
    let private = Ca::new("corp private CA", None);
    let fetcher = HttpFetch::new(loopback(), rustls::RootCertStore::empty());
    let anchored = |ca: &Ca| Endpoint::Anchored {
        roots: vec![ca.der()],
    };
    let (certificate, key) = server_certificate(&private, "127.0.0.1");
    let (named, _) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let url = |address: SocketAddr| format!("https://{address}/keys");
    fetcher
        .fetch(&url(named), "application/json", &anchored(&private))
        .await
        .expect("its certificate, for its host, under the anchor");

    let (certificate, key) = server_certificate(&private, "idp.corp.internal");
    let (misnamed, _) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let refused = fetcher
        .fetch(&url(misnamed), "application/json", &anchored(&private))
        .await
        .expect_err("a certificate for another name");
    assert!(
        refused.to_string().contains("the TLS handshake"),
        "{refused}"
    );

    let expired = Ca::expired("corp old CA");
    let (certificate, key) = server_certificate(&expired, "127.0.0.1");
    let (under_expired, _) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let refused = fetcher
        .fetch(&url(under_expired), "application/json", &anchored(&expired))
        .await
        .expect_err("an anchor past its validity");
    assert!(
        refused.to_string().contains("outside its validity"),
        "{refused}"
    );
    let refused = fetcher
        .fetch(
            &url(named),
            "application/json",
            &Endpoint::Anchored { roots: Vec::new() },
        )
        .await
        .expect_err("no CA certificate");
    assert!(refused.to_string().contains("tls.anchor"), "{refused}");
}

/// SEC-034 with SEC-069, `req3-oidc-private-issuers.md` Egress: an anchor opens no address; a
/// private issuer the egress rules do not list is refused before anything is sent, whatever CA
/// its source names, and `https` stays mandatory outside `development`.
#[tokio::test]
async fn sec_069_an_anchor_opens_no_address() {
    let private = Ca::new("corp private CA", None);
    let jwk = issuer_jwk("k-corp");
    let (corp, connections) = issuer(&private, &jwk).await;
    let source = oidc_source("corp-idp", &corp, Some(&private));
    let closed = HttpFetch::new(Egress::default(), rustls::RootCertStore::empty());
    let refused = jwks_of(&source, &closed)
        .await
        .expect_err("loopback, not allowed");
    assert!(matches!(refused.failure(), Failure::Egress(_)), "{refused}");
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "nothing reached the issuer"
    );
    let plain = HttpFetch::new(loopback(), rustls::RootCertStore::empty())
        .fetch(
            &corp.replace("https://", "http://"),
            "application/json",
            &Endpoint::Anchored {
                roots: vec![private.der()],
            },
        )
        .await
        .expect_err("http outside development");
    assert!(matches!(plain.failure(), Failure::Egress(_)), "{plain}");
    jwks_of(
        &source,
        &HttpFetch::new(loopback(), rustls::RootCertStore::empty()),
    )
    .await
    .expect("allowed, under its anchor");
}

/// A port of 127.0.0.1 nothing listens on: bound, then released, so a connection to it is refused.
async fn closed_port() -> SocketAddr {
    tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bound")
        .local_addr()
        .expect("an address")
}

/// The issuer `idp.test`, its certificate from `ca`, at the addresses a test resolves it to: the
/// fetcher, the target and the endpoint [`HttpFetch::exchange_at`] is asked with.
fn idp(ca: &Ca, egress: Egress) -> (HttpFetch, Target, Endpoint) {
    let target = egress
        .target("https://idp.test/bundle")
        .expect("an https URL");
    (HttpFetch::new(egress, web_roots(ca)), target, Endpoint::Web)
}

/// `req3-oidc-private-issuers.md` Every address the issuer resolves to, Order: a first address that
/// refuses the connection is passed over for the next, which answers.
#[tokio::test]
async fn every_address_a_first_address_that_refuses_is_passed_over_for_the_next() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (good, connections) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (fetcher, target, endpoint) = idp(&ca, loopback());
    let fetched = fetcher
        .exchange_at(
            "https://idp.test/bundle",
            "application/json",
            &target,
            &endpoint,
            &[closed_port().await, good],
        )
        .await
        .expect("the second address answers");
    assert_eq!(fetched.body, b"{}");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

/// `req3-oidc-private-issuers.md` Every address the issuer resolves to, Bound: a first address that
/// never answers, a documentation address the egress rules list, takes [`CONNECT_TIMEOUT`] at
/// most, and the next one answers within the fetch's own bound.
#[tokio::test]
async fn every_address_a_first_address_that_never_answers_is_given_up_within_its_bound() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (good, connections) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let egress = Egress::new(
        vec![
            "127.0.0.1".parse().expect("a network"),
            "192.0.2.0/24".parse().expect("a network"),
        ],
        false,
    );
    let (fetcher, target, endpoint) = idp(&ca, egress);
    let black_hole: SocketAddr = "192.0.2.1:443".parse().expect("an address");
    let started = std::time::Instant::now();
    let fetched = tokio::time::timeout(
        FETCH_TIMEOUT,
        fetcher.exchange_at(
            "https://idp.test/bundle",
            "application/json",
            &target,
            &endpoint,
            &[black_hole, good],
        ),
    )
    .await
    .expect("within the fetch's bound")
    .expect("the second address answers");
    assert_eq!(fetched.body, b"{}");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert!(
        started.elapsed() < CONNECT_TIMEOUT + std::time::Duration::from_secs(2),
        "the first address given up after {:?}",
        started.elapsed()
    );
}

/// `req3-oidc-private-issuers.md` Every address the issuer resolves to, Failure: when no address
/// accepts the connection, the fetch is refused naming each address tried.
#[tokio::test]
async fn every_address_when_none_connects_the_failure_names_each() {
    let ca = Ca::new("public CA", None);
    let (fetcher, target, endpoint) = idp(&ca, loopback());
    let addresses = [closed_port().await, closed_port().await];
    let refused = fetcher
        .exchange_at(
            "https://idp.test/bundle",
            "application/json",
            &target,
            &endpoint,
            &addresses,
        )
        .await
        .expect_err("no address connects");
    assert_eq!(refused.failure(), &Failure::NoConnection, "{refused:?}");
    let text = refused.detail();
    assert!(
        text.starts_with("https://idp.test/bundle: connecting: no address accepted a connection: "),
        "{text}"
    );
    for address in addresses {
        assert!(
            text.contains(&format!("{address}: ")),
            "{address} in {text}"
        );
    }
    // SEC-072: the tenant reads the address its source gives, never the ones it resolved to.
    assert_eq!(
        refused.to_string(),
        "https://idp.test/bundle: no address of its host accepted a connection"
    );
    let refused = fetcher
        .exchange_at(
            "https://idp.test/bundle",
            "application/json",
            &target,
            &endpoint,
            &[],
        )
        .await
        .expect_err("no address at all");
    assert_eq!(
        (
            refused_text(&refused).as_str(),
            refused.to_string().as_str()
        ),
        (
            "https://idp.test/bundle: its host resolves to nothing",
            "https://idp.test/bundle: its host was not resolved"
        )
    );
}

/// `req3-oidc-private-issuers.md` Every address the issuer resolves to, Egress: one address the
/// rules refuse, among addresses that answer, refuses the whole fetch before any is tried.
#[tokio::test]
async fn every_address_one_the_egress_rules_refuse_refuses_the_whole_fetch() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (good, connections) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (fetcher, target, endpoint) = idp(&ca, loopback());
    let private: SocketAddr = "10.0.0.1:443".parse().expect("an address");
    for addresses in [[good, private], [private, good]] {
        let refused = fetcher
            .exchange_at(
                "https://idp.test/bundle",
                "application/json",
                &target,
                &endpoint,
                &addresses,
            )
            .await
            .expect_err("10.0.0.1 is not listed");
        assert!(
            matches!(refused.failure(), Failure::Egress(_)),
            "{refused:?}"
        );
    }
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "nothing is tried once one address is refused"
    );
}

/// `req3-oidc-private-issuers.md` Every address the issuer resolves to, Once joined: once an
/// address accepts the connection, a failure of TLS or of HTTP is the fetch's own, and the next
/// address, which would answer, is never tried.
#[tokio::test]
async fn every_address_a_failure_once_joined_is_the_fetchs_own() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (good, after) = serve(certificate.clone(), &key, Answer::Ok(b"{}".to_vec())).await;
    let (other_name, other_key) = server_certificate(&ca, "other.test");
    let (wrong_name, first_tls) = serve(other_name, &other_key, Answer::Ok(b"{}".to_vec())).await;
    let (failing, first_http) = serve(certificate, &key, Answer::Status(500)).await;
    let (fetcher, target, endpoint) = idp(&ca, loopback());
    for (first, joined, why) in [
        (wrong_name, &first_tls, "the TLS handshake"),
        (failing, &first_http, "answered 500"),
    ] {
        let refused = fetcher
            .exchange_at(
                "https://idp.test/bundle",
                "application/json",
                &target,
                &endpoint,
                &[first, good],
            )
            .await
            .expect_err("the first address joined, then failed");
        assert!(refused_text(&refused).contains(why), "{refused:?}");
        assert_eq!(joined.load(Ordering::SeqCst), 1);
    }
    assert_eq!(after.load(Ordering::SeqCst), 0, "no other address tried");
}

// SEC-070, the fetcher through an egress proxy. Marked a test module in its own right, as the
// repository's checks read test code by its `#[cfg(test)]`.
#[cfg(test)]
mod proxy;
