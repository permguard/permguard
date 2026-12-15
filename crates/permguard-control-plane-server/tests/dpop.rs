// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A key-bound token at a real Plane server (`req1-iam-community.md` Accept or refuse, What a Plane
//! checks, step 4; SEC-004, SEC-017; CL-INTERN-05): the Control Plane listening on TLS, REST and
//! gRPC on one port, takes a token bound by `cnf.jkt` only with a DPoP proof its key signed. A
//! proof without the replica's nonce is refused `use_dpop_nonce` and given the nonce, the proof
//! with it is served, the same proof sent again is refused `dpop_proof_replayed`, and the token
//! sent as a bearer is refused, over either protocol.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::operations;
use permguard_core::config::SETTING_WORKING_DIR;
use permguard_core::keys::KeyManager as _;
use permguard_core::{Catalog as _, Config, PlaneContext, ProductIdentity, ServerContext};
use permguard_host::authz::PrincipalMapper;
use permguard_host::authz::dpop::{thumbprint, token_hash};
use permguard_host::authz::testing::TestAuthority;
use permguard_host::composition::{Authorization, CONTROL_ATTEST, Host};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::json;

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-dpop-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// A certificate authority and the certificate of `localhost` it signed: the CA's path, the
/// certificate's and its key's.
fn pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority_key = rcgen::KeyPair::generate().expect("a key");
    let authority = params.self_signed(&authority_key).expect("self-signed");
    let issuer = rcgen::Issuer::from_params(&params, &authority_key);
    let server = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("parameters");
    let server_key = rcgen::KeyPair::generate().expect("a key");
    let signed = server.signed_by(&server_key, &issuer).expect("signed");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("written");
        path
    };
    (
        write("ca.pem", &authority.pem()),
        write("server.pem", &signed.pem()),
        write("server.key", &server_key.serialize_pem()),
    )
}

/// The workload's key: P-256, as an attestation key is in the specification's examples.
struct Key(EcdsaKeyPair);

impl Key {
    fn new() -> Self {
        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).expect("a key");
        Self(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("a key"),
        )
    }

    fn jwk(&self) -> serde_json::Value {
        let point = self.0.public_key().as_ref();
        json!({
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        })
    }

    /// A DPoP proof (RFC 9449) of `method` on `url` for `token`, carrying `nonce` when given.
    fn proof(&self, method: &str, url: &str, token: &str, nonce: Option<&str>) -> String {
        let mut claims = json!({
            "jti": URL_SAFE_NO_PAD.encode(ring::rand::generate::<[u8; 16]>(&SystemRandom::new()).expect("random").expose()),
            "htm": method,
            "htu": url,
            "iat": permguard_core::time::unix_now(),
            "ath": token_hash(token),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk()});
        let signing = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .0
            .sign(&SystemRandom::new(), signing.as_bytes())
            .expect("signed");
        format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

/// The Control Plane served on TLS at `127.0.0.1:port`, REST and gRPC on one port, verifying the
/// tokens of `authority`, its public URL `https://localhost:<port>`.
fn serve(dir: &Path, authority: &TestAuthority, port: u16) -> PathBuf {
    let config: &'static Config = Box::leak(Box::new(
        Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            vec![permguard_server::plane::SETTING_CONTROL_HTTP_ADDR],
            permguard_core::config::Layers::new().with_environment(vec![
                (
                    SETTING_WORKING_DIR.to_owned(),
                    dir.to_string_lossy().into_owned(),
                ),
                (
                    permguard_server::plane::SETTING_CONTROL_HTTP_ADDR.to_owned(),
                    format!("127.0.0.1:{port}"),
                ),
            ]),
        )
        .expect("the configuration builds"),
    ));
    // The Control Plane's space: its catalog and ledgers are in its data, by tenant.
    let space = permguard_host::spaces::Space::new(
        permguard_host::spaces::PlaneId::from_bytes([0x01; 16]),
        permguard_core::identifier::Identifier::parse(
            "permguard://localhost/global/local/control-plane/test",
        )
        .expect("an identifier"),
    )
    .expect("a Plane's space");
    let catalog = Arc::new(permguard_std::catalog::FileCatalog::new(
        dir.join(space.directory())
            .join(permguard_host::spaces::DATA),
    ));
    catalog
        .create_zone("billing", permguard_core::identifier::Tenant::Application)
        .expect("billing");
    let keys = Arc::new(permguard_std::keys::DirectoryKeyManager::new(
        dir.join("keys/control"),
        permguard_std::keys::KeyPolicy {
            publish_ahead: std::time::Duration::ZERO,
            rotate_every: std::time::Duration::from_secs(3600),
            retain: std::time::Duration::from_secs(3600),
            verify_retain: std::time::Duration::from_secs(3600),
        },
    ));
    keys.maintain().expect("published");
    keys.maintain().expect("activated");
    let held = permguard_host::storage::volume::Volume::claim(
        dir,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume is claimed");
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open_offline(&held, "test")
            .expect("the mutation journal opens"),
    );
    let module = permguard_control_plane_server::module();
    let registration = Host::builder()
        .volume(&held)
        .space_ring(space.plane_id(), CONTROL_ATTEST, keys)
        .space("control", space)
        .host_id([0x11; 16])
        .mutations(mutations)
        .authorization(Arc::new(Authorization::closed()))
        .build()
        .register(module.declaration(config))
        .expect("the control plane registers");
    std::mem::forget(held);
    let server: &'static ServerContext<'static> = Box::leak(Box::new(
        ServerContext::new(
            ProductIdentity::new(
                "permguard-control-plane",
                "Permguard",
                "tagline",
                "about",
                "",
            ),
            config,
            Box::leak(Box::new(permguard_std::storage::MemoryStorage::new())),
            Box::leak(Box::new(permguard_std::audit::RecordingAuditSink::new())),
        )
        .with_catalog(catalog)
        .with_plane_handles("control", Arc::new(registration)),
    ));
    let context = PlaneContext::new(server, "control");
    let router = module
        .http_routes(&context)
        .merge(module.grpc_routes(&context));
    let authenticator = Arc::new(authority.authenticator(Arc::new(PrincipalMapper::empty())));
    let (ca, certificate, key) = pki(dir);
    let settings = permguard_core::TlsSettings::new(&certificate, &key);
    let (bound, started) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the plane's runtime starts");
        runtime.block_on(async move {
            let surface = permguard_transport::Surface::listener(
                "control-plane",
                &format!("127.0.0.1:{port}"),
                router,
            )
            .tls(Some(&settings))
            .authenticator(Some(authenticator))
            .serving(vec![permguard_host::authz::testing::audience()])
            .public_url(Some(format!("https://localhost:{port}")))
            .start()
            .await
            .expect("the plane binds");
            bound.send(()).expect("the test waits");
            std::future::pending::<()>().await;
            drop(surface);
        });
    });
    started.recv().expect("the plane started");
    ca
}

/// What an HTTP/1.1 exchange over TLS answered: its status and headers, lower-cased.
#[derive(Debug)]
struct Answered {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

/// `GET path` with `headers`, over TLS to `localhost:port`, trusting `ca`.
fn http_get(port: u16, ca: &Path, path: &str, headers: &[(&str, &str)]) -> Answered {
    use rustls::pki_types::pem::PemObject as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_file(ca).expect("the CA"))
        .expect("trusted");
    let config = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
        .with_safe_default_protocol_versions()
        .expect("protocols")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let raw = runtime.block_on(async {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connected");
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
                tcp,
            )
            .await
            .expect("the handshake");
        let mut request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        tls.write_all(request.as_bytes()).await.expect("sent");
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await;
        raw
    });
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("a status line");
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Answered {
        status,
        headers,
        body: body.to_owned(),
    }
}

/// SEC-004 and SEC-017 at a real Plane server, over REST and gRPC: a `jkt` token is served only
/// with its proof, signed with the replica's nonce, once; never as a bearer.
#[test]
fn sec_017_a_dpop_bound_token_is_served_with_its_proof_once_on_both_protocols() {
    let dir = scratch("server");
    let authority = TestAuthority::new();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
        .port();
    let ca = serve(&dir, &authority, port);
    let key = Key::new();
    let jkt = thumbprint(&key.jwk()).expect("a thumbprint");
    let token = authority.bound_token(
        "billing",
        &jkt,
        &[(
            &[operations::CATALOG_READ],
            "plane/control/tenant/application/profile/native/*",
        )],
    );
    let authorization = format!("DPoP {token}");

    // REST: the nonce asked, then served, then the same proof refused as replayed.
    let url = format!("https://localhost:{port}/catalog/v1/zones");
    let first = key.proof("GET", &url, &token, None);
    let asked = http_get(
        port,
        &ca,
        "/catalog/v1/zones",
        &[("Authorization", &authorization), ("DPoP", &first)],
    );
    assert_eq!(asked.status, 401);
    let nonce = asked
        .headers
        .get("dpop-nonce")
        .expect("the replica's nonce")
        .clone();
    assert!(
        asked
            .headers
            .get("www-authenticate")
            .is_some_and(|challenge| challenge.contains("use_dpop_nonce")),
        "{:?}",
        asked.headers
    );
    let proof = key.proof("GET", &url, &token, Some(&nonce));
    let served = http_get(
        port,
        &ca,
        "/catalog/v1/zones",
        &[("Authorization", &authorization), ("DPoP", &proof)],
    );
    assert_eq!(served.status, 200, "with its proof and the nonce");
    let replayed = http_get(
        port,
        &ca,
        "/catalog/v1/zones",
        &[("Authorization", &authorization), ("DPoP", &proof)],
    );
    // RFC 9449's challenge names an invalid proof; the stable code says why.
    assert_eq!(replayed.status, 401);
    assert!(
        replayed
            .headers
            .get("www-authenticate")
            .is_some_and(|challenge| challenge.contains("invalid_dpop_proof")),
        "{replayed:?}"
    );
    assert!(
        replayed
            .body
            .contains(permguard_core::codes::iam::DPOP_PROOF_REPLAYED),
        "{replayed:?}"
    );
    let bearer = http_get(
        port,
        &ca,
        "/catalog/v1/zones",
        &[("Authorization", &format!("Bearer {token}"))],
    );
    assert_eq!(bearer.status, 401, "a bound token is no bearer");

    // gRPC: the same on the same port, the proof as `dpop` metadata.
    let channel = permguard_client::grpc::GrpcChannel::connect(
        &format!("grpcs://localhost:{port}"),
        &permguard_client::tls::TlsOptions {
            ca_file: Some(ca),
            ..permguard_client::tls::TlsOptions::default()
        },
        Box::new(permguard_client::narrate::Silent),
    )
    .expect("a channel");
    let rpc_url = format!("https://localhost:{port}/permguard.control.v1.ZoneCatalog/ListZones");
    let call = |scheme: &str, proof: Option<&str>| {
        let mut request = tonic::Request::new(permguard_client::v1::ListZonesRequest {
            page_size: 0,
            page_token: String::new(),
            tenant: String::new(),
        });
        request.metadata_mut().insert(
            "authorization",
            format!("{scheme} {token}").parse().expect("metadata"),
        );
        if let Some(proof) = proof {
            request
                .metadata_mut()
                .insert("dpop", proof.parse().expect("metadata"));
        }
        let mut client =
            permguard_client::v1::zone_catalog_client::ZoneCatalogClient::new(channel.channel());
        channel.run("ListZones", client.list_zones(request))
    };
    let refused =
        call("DPoP", Some(&key.proof("POST", &rpc_url, &token, None))).expect_err("no nonce yet");
    assert_eq!(
        permguard_client::grpc::refusal_of(&refused).as_deref(),
        Some(permguard_core::codes::iam::USE_DPOP_NONCE),
        "{refused:?}"
    );
    let nonce = refused
        .metadata()
        .get("dpop-nonce")
        .and_then(|value| value.to_str().ok())
        .expect("the replica's nonce")
        .to_owned();
    let proof = key.proof("POST", &rpc_url, &token, Some(&nonce));
    call("DPoP", Some(&proof)).expect("served with its proof and the nonce");
    let replayed = call("DPoP", Some(&proof)).expect_err("the same proof again");
    assert_eq!(
        permguard_client::grpc::refusal_of(&replayed).as_deref(),
        Some(permguard_core::codes::iam::DPOP_PROOF_REPLAYED),
        "{replayed:?}"
    );
    let bearer = call("Bearer", None).expect_err("a bound token is no bearer");
    assert_eq!(bearer.code(), tonic::Code::Unauthenticated, "{bearer:?}");
}
