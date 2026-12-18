// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client's DPoP against the Planes' verifier (`req1-iam-community.md` Token profiles, What a
//! Plane checks; WP-09), over REST and over gRPC.
//!
//! A workload attested by its certificate calls a TLS listener through the client: its token
//! source asks the token endpoint for a token bound to its key, with a proof, and is given one of
//! `token_type` `DPoP` and `cnf.jkt`; each request carries the token under the `DPoP` scheme with
//! a proof of its key. A connection's first proof carries no nonce, is refused `use_dpop_nonce`,
//! and is signed again with the replica's nonce and sent once more on the same connection; a gRPC
//! channel keeps the nonce for its next calls. The Plane is a real listener (`permguard-transport`)
//! with the Host's token verifier and DPoP replica; the token endpoint is a stand-in minting with
//! the test authority, as the Authority Plane's `/token` does once a proof comes. An access key's
//! client binds a key of its own when the token endpoint requires one, as under `regulated`, and
//! is then served as a workload's DPoP client is.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use permguard_client::authority_v1 as proto;
use permguard_client::credentials::{AttestationFiles, Listener};
use permguard_client::narrate::Silent;
use permguard_client::tls::TlsOptions;
use permguard_client::token_source::{AuthorityPlane, Credentials, Renewal, TokenSource};
use permguard_core::authz::{Actor, Authenticator, Presented};
use permguard_core::{ClientAuth, TlsSettings};
use permguard_host::authz::dpop::{Expected, Refusal, Replica};
use permguard_host::authz::testing::{ISSUER, TestAuthority};
use permguard_transport::Surface;

/// The Plane the tokens are for.
const PLANE: &str = "permguard://localhost/global/local/control-plane/local";
/// The workload the test's authority attests.
const WORKLOAD: &str = "permguard://localhost/global/local/application/orders";
/// The access key of a client that signs in with one, and its secret.
const ACCESS_KEY: &str = "pgak_DPOPWIRE00000000000000";
const SECRET_KEY: &str = "pgsk_dpopwire000000000000000000000000000000";

/// A scratch directory, removed at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An authority, the listeners' certificate for `localhost`, and the workload's attestation.
fn pki(dir: &Path) -> (PathBuf, (PathBuf, PathBuf), (PathBuf, PathBuf)) {
    std::fs::create_dir_all(dir).expect("the scratch directory");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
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
    let issue = |stem: &str, names: Vec<String>, uri: Option<&str>| {
        let mut asked = rcgen::CertificateParams::new(names).expect("parameters");
        if let Some(uri) = uri {
            asked.subject_alt_names = vec![rcgen::SanType::URI(
                rcgen::string::Ia5String::try_from(uri.to_owned()).expect("a URI"),
            )];
        }
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let certificate = asked.signed_by(&key, &issuer).expect("signed");
        (
            write(&format!("{stem}.pem"), &certificate.pem()),
            write(&format!("{stem}.key"), &key.serialize_pem()),
        )
    };
    let server = issue("server", vec!["localhost".to_owned()], None);
    let workload = issue("workload", Vec::new(), Some(WORKLOAD));
    // The same workload's next certificate, on a key of its own, put in place to rotate.
    let _ = issue("workload-next", Vec::new(), Some(WORKLOAD));
    (ca, server, workload)
}

/// Puts `stem`'s certificate and key in place of the workload's attestation.
fn rotate_to(dir: &Path, stem: &str) {
    for extension in ["pem", "key"] {
        std::fs::copy(
            dir.join(format!("{stem}.{extension}")),
            dir.join(format!("workload.{extension}")),
        )
        .expect("put in place");
    }
}

/// The Plane's authentication boundary, the Host's token verifier, recording each outcome.
struct Recording {
    inner: permguard_host::authz::access_tokens::TokenAuthenticator,
    outcomes: Mutex<Vec<String>>,
}

impl Authenticator for Recording {
    fn authenticate(
        &self,
        presented: &Presented<'_>,
    ) -> Result<Actor, permguard_core::api::AccessDenial> {
        let outcome = self.inner.authenticate(presented);
        self.outcomes
            .lock()
            .expect("the record")
            .push(match &outcome {
                Ok(Actor::Authenticated(_)) => "authenticated".to_owned(),
                Ok(_) => "anonymous".to_owned(),
                Err(denial) => denial.code().to_owned(),
            });
        outcome
    }

    fn verifies_bearer_tokens(&self) -> bool {
        self.inner.verifies_bearer_tokens()
    }

    fn dpop_nonce(&self) -> Option<String> {
        self.inner.dpop_nonce()
    }
}

/// What the Plane served: an authenticated caller's roles, none.
async fn roles(actor: Option<axum::Extension<Arc<Actor>>>) -> Response {
    match actor.as_deref().map(Arc::as_ref) {
        Some(Actor::Authenticated(_)) => {
            axum::Json(serde_json::json!({ "roles": [], "next_page_token": "" })).into_response()
        }
        _ => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// The Plane's `RolesService`, for authenticated callers.
struct Roles;

#[tonic::async_trait]
impl proto::roles_service_server::RolesService for Roles {
    async fn list_roles(
        &self,
        request: tonic::Request<proto::ListRolesRequest>,
    ) -> Result<tonic::Response<proto::ListRolesResponse>, tonic::Status> {
        match request.extensions().get::<Arc<Actor>>().map(Arc::as_ref) {
            Some(Actor::Authenticated(_)) => Ok(tonic::Response::new(Default::default())),
            _ => Err(tonic::Status::unauthenticated("no caller")),
        }
    }

    async fn get_role(
        &self,
        _: tonic::Request<proto::GetRoleRequest>,
    ) -> Result<tonic::Response<proto::GetRoleResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }
}

/// The stand-in token endpoint: a proof of the caller's key, with this replica's nonce, gives a
/// token of `token_type` `DPoP` bound to that key, toward the `resource` asked.
struct Endpoint {
    authority: Arc<TestAuthority>,
    replica: Replica,
    public_url: Mutex<String>,
    issued: AtomicUsize,
    /// The asks refused for the proof they lacked.
    refused: AtomicUsize,
}

/// Why the stand-in refuses, or the token it issues.
enum Issued {
    Nonce(String),
    Refused(String),
    Token(String),
}

impl Endpoint {
    fn issue(&self, path: &str, proof: Option<&str>, client_id: &str, resource: &str) -> Issued {
        let now = permguard_core::time::unix_now();
        let Some(proof) = proof else {
            // Every token is bound to a key, as under `regulated`: an ask without a proof is
            // refused for it, an access key's included.
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Issued::Refused("a token bound to a key is asked with its proof".to_owned());
        };
        let url = format!("{}{path}", self.public_url.lock().expect("the URL"));
        let expected = Expected {
            method: "POST",
            url: &url,
            access_token: None,
            jkt: None,
            principal: client_id,
        };
        match self.replica.check(proof, &expected, now) {
            Ok(proved) => {
                self.issued.fetch_add(1, Ordering::SeqCst);
                // An access key stands for its account: here, the workload's identifier.
                let subject = if client_id == ACCESS_KEY {
                    WORKLOAD
                } else {
                    client_id
                };
                Issued::Token(self.authority.workload_token(
                    subject,
                    resource,
                    serde_json::json!({ "jkt": proved.jkt }),
                    &[(&["rights.read"], "plane/authority")],
                    600,
                ))
            }
            Err(Refusal::UseNonce) => Issued::Nonce(self.replica.nonce(now).expect("a nonce")),
            Err(refusal) => Issued::Refused(refusal.sentence().to_owned()),
        }
    }
}

/// `application/x-www-form-urlencoded`, decoded.
fn form(body: &[u8]) -> std::collections::HashMap<String, String> {
    let decode = |text: &str| {
        let bytes = text.replace('+', " ").into_bytes();
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'%' && at + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).expect("hex");
                out.push(u8::from_str_radix(hex, 16).expect("hex"));
                at += 3;
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }
        String::from_utf8(out).expect("text")
    };
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

/// The stand-in token endpoint over gRPC.
struct Tokens(Arc<Endpoint>);

#[tonic::async_trait]
impl proto::token_service_server::TokenService for Tokens {
    async fn issue_token(
        &self,
        request: tonic::Request<proto::IssueTokenRequest>,
    ) -> Result<tonic::Response<proto::IssueTokenResponse>, tonic::Status> {
        let proof = request
            .metadata()
            .get("dpop")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let asked = request.into_inner();
        match self.0.issue(
            "/permguard.authority.v1.TokenService/IssueToken",
            proof.as_deref(),
            &asked.client_id,
            &asked.resource,
        ) {
            Issued::Token(token) => Ok(tonic::Response::new(proto::IssueTokenResponse {
                access_token: token,
                token_type: "DPoP".to_owned(),
                expires_in: 600,
                ..Default::default()
            })),
            Issued::Nonce(nonce) => {
                let mut metadata = tonic::metadata::MetadataMap::new();
                metadata.insert(
                    permguard_core::GRPC_ERROR_CODE,
                    permguard_core::codes::iam::USE_DPOP_NONCE
                        .parse()
                        .expect("a value"),
                );
                metadata.insert("dpop-nonce", nonce.parse().expect("a value"));
                Err(tonic::Status::with_metadata(
                    tonic::Code::Unauthenticated,
                    "sign again with the nonce",
                    metadata,
                ))
            }
            // As the Authority Plane answers a refused proof over gRPC: its code, then why.
            Issued::Refused(why) => Err(tonic::Status::invalid_argument(format!(
                "invalid_dpop_proof: {why}"
            ))),
        }
    }

    async fn get_metadata(
        &self,
        _: tonic::Request<proto::GetMetadataRequest>,
    ) -> Result<tonic::Response<proto::GetMetadataResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }

    async fn get_keys(
        &self,
        _: tonic::Request<proto::GetKeysRequest>,
    ) -> Result<tonic::Response<proto::GetKeysResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }

    async fn get_authorities(
        &self,
        _: tonic::Request<proto::GetAuthoritiesRequest>,
    ) -> Result<tonic::Response<proto::GetAuthoritiesResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }

    async fn list_status_lists(
        &self,
        _: tonic::Request<proto::ListStatusListsRequest>,
    ) -> Result<tonic::Response<proto::ListStatusListsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }

    async fn get_status_list(
        &self,
        _: tonic::Request<proto::GetStatusListRequest>,
    ) -> Result<tonic::Response<proto::GetStatusListResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }

    async fn list_tokens(
        &self,
        _: tonic::Request<proto::ListTokensRequest>,
    ) -> Result<tonic::Response<proto::ListTokensResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }

    async fn revoke_token(
        &self,
        _: tonic::Request<proto::RevokeTokenRequest>,
    ) -> Result<tonic::Response<proto::RevokeTokenResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not here"))
    }
}

/// The token endpoint over REST: RFC 9449's `400 use_dpop_nonce` with `DPoP-Nonce` for a proof
/// without the nonce.
async fn token(
    axum::extract::State(endpoint): axum::extract::State<Arc<Endpoint>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let asked = form(&body);
    let proof = headers.get("dpop").and_then(|value| value.to_str().ok());
    let field = |name: &str| asked.get(name).cloned().unwrap_or_default();
    // An access key's client proves itself with `client_secret_basic`: its id in the header.
    let basic = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).ok()
        })
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .and_then(|pair| pair.split_once(':').map(|(id, _)| id.to_owned()));
    let client_id = basic.unwrap_or_else(|| field("client_id"));
    match endpoint.issue("/authority/v1/token", proof, &client_id, &field("resource")) {
        Issued::Token(token) => axum::Json(serde_json::json!({
            "access_token": token, "token_type": "DPoP", "expires_in": 600, "scope": "",
        }))
        .into_response(),
        Issued::Nonce(nonce) => (
            StatusCode::BAD_REQUEST,
            [("dpop-nonce", nonce)],
            axum::Json(serde_json::json!({ "error": "use_dpop_nonce" })),
        )
            .into_response(),
        Issued::Refused(why) => (
            StatusCode::BAD_REQUEST,
            axum::Json(
                serde_json::json!({ "error": "invalid_dpop_proof", "error_description": why }),
            ),
        )
            .into_response(),
    }
}

/// A port that forwards every connection to `target`, counting them.
async fn counting(
    listener: tokio::net::TcpListener,
    target: std::net::SocketAddr,
) -> Arc<AtomicUsize> {
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    connections
}

/// ARCH-004 and SEC-017, the client's side: a workload's token toward a TLS listener is bound to
/// its key and sent with a proof, over REST and gRPC; the nonce challenge costs one retry, on the
/// same connection, and a gRPC channel carries the nonce to its next calls.
#[tokio::test(flavor = "multi_thread")]
async fn a_workload_calls_a_tls_listener_with_dpop_and_one_nonce_retry() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("permguard-dpop-wire-{}", std::process::id())));
    let (ca, (server_cert, server_key), (workload_cert, workload_key)) = pki(&scratch.0);
    for extension in ["pem", "key"] {
        std::fs::copy(
            scratch.0.join(format!("workload.{extension}")),
            scratch.0.join(format!("workload-first.{extension}")),
        )
        .expect("kept");
    }
    let dir = scratch.0.clone();
    let authority = Arc::new(TestAuthority::new());

    // The token endpoint: a listener that asks for the workload's certificate.
    let endpoint = Arc::new(Endpoint {
        authority: Arc::clone(&authority),
        replica: Replica::new(Default::default(), permguard_core::Metrics::none(), 0),
        public_url: Mutex::new(String::new()),
        issued: AtomicUsize::new(0),
        refused: AtomicUsize::new(0),
    });
    let token_router = Router::new()
        .route("/authority/v1/token", axum::routing::post(token))
        .with_state(Arc::clone(&endpoint))
        .merge(
            tonic::service::Routes::new(proto::token_service_server::TokenServiceServer::new(
                Tokens(Arc::clone(&endpoint)),
            ))
            .into_axum_router(),
        );
    let attestation =
        TlsSettings::new(&server_cert, &server_key).with_client_auth(ClientAuth::Attestation);
    let token_surface = Surface::listener("token", "127.0.0.1:0", token_router)
        .tls(Some(&attestation))
        .start()
        .await
        .expect("the token endpoint listens");
    *endpoint.public_url.lock().expect("the URL") = format!("https://{}", token_surface.address());

    // The Plane: a TLS listener, its verifier the Host's, behind a port that counts connections.
    let front = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let front_address = front.local_addr().expect("bound");
    let recording = Arc::new(Recording {
        inner: authority.authenticator(Arc::new(permguard_host::authz::PrincipalMapper::empty())),
        outcomes: Mutex::new(Vec::new()),
    });
    let plane_router = Router::new()
        .route("/authority/v1/roles", axum::routing::get(roles))
        .merge(
            tonic::service::Routes::new(proto::roles_service_server::RolesServiceServer::new(
                Roles,
            ))
            .into_axum_router(),
        );
    let tls = TlsSettings::new(&server_cert, &server_key);
    let plane = Surface::listener("plane", "127.0.0.1:0", plane_router)
        .tls(Some(&tls))
        .authenticator(Some(Arc::clone(&recording) as Arc<dyn Authenticator>))
        .serving(vec![
            permguard_core::identifier::Identifier::parse(PLANE).expect("an identifier"),
        ])
        .public_url(Some(format!("https://{front_address}")))
        .start()
        .await
        .expect("the Plane listens");
    let connections = counting(front, plane.address()).await;

    let token_address = token_surface.address();
    let outcomes = Arc::clone(&recording);
    let endpoint_seen = Arc::clone(&endpoint);
    tokio::task::spawn_blocking(move || {
        for (scheme, transport) in [("https", "REST"), ("grpcs", "gRPC")] {
            let anchors = TlsOptions {
                ca_file: Some(ca.clone()),
                server_name: Some("localhost".to_owned()),
                ..TlsOptions::default()
            };
            let renewals = Arc::new(Accepted::default());
            let source = Arc::new(
                TokenSource::new(
                    AuthorityPlane {
                        url: format!("{scheme}://{token_address}"),
                        issuer: Some(ISSUER.to_owned()),
                    },
                    Credentials::Attestation(AttestationFiles::new(
                        workload_cert.clone(),
                        workload_key.clone(),
                    )),
                    None,
                    Renewal::Workload,
                    anchors.clone(),
                )
                .expect("a source")
                .metered(permguard_core::Metrics::new(
                    Arc::clone(&renewals) as Arc<dyn permguard_core::Recorder>
                )),
            );
            let client = permguard_client::authority::client(
                &format!("{scheme}://{front_address}"),
                &TlsOptions {
                    authorizer: Some(source.toward(Some(PLANE))),
                    ..anchors
                },
                Box::new(Silent),
            )
            .expect("the Plane's client");
            outcomes.outcomes.lock().expect("the record").clear();
            let before = connections.load(Ordering::SeqCst);
            let issued = endpoint_seen.issued.load(Ordering::SeqCst);

            client
                .roles(None)
                .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));
            client
                .roles(None)
                .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));

            // One token, bound to the key, asked with a proof once the endpoint gave its nonce.
            assert_eq!(
                endpoint_seen.issued.load(Ordering::SeqCst),
                issued + 1,
                "{transport}: one token for both calls"
            );
            // Counted once, accepted: a token renewed is a token asked.
            assert_eq!(
                renewals.0.load(Ordering::SeqCst),
                1,
                "{transport}: permguard_token_renewals_total{{outcome=accepted}}"
            );
            let outcomes = outcomes.outcomes.lock().expect("the record").clone();
            let made = connections.load(Ordering::SeqCst) - before;
            // SEC-020: the certificate replaced on disk is shown by the next connection, and the
            // token it carries is a new one, bound to the new key; a gRPC channel opens a new
            // connection for it.
            let held = |source: &TokenSource| {
                let issued = source
                    .token(Some(PLANE), Listener::Tls, None)
                    .expect("the token held");
                permguard_host::authz::access_tokens::claims_of(
                    std::str::from_utf8(issued.token.expose()).expect("text"),
                )
                .expect("its claims")["cnf"]["jkt"]
                    .as_str()
                    .expect("bound to a key")
                    .to_owned()
            };
            let jkt = |source: &TokenSource| {
                source
                    .attested()
                    .expect("read")
                    .expect("an attestation")
                    .proof_key
                    .jkt()
                    .to_owned()
            };
            assert_eq!(held(&source), jkt(&source), "{transport}");
            let bound_before = held(&source);
            let rotated_at = connections.load(Ordering::SeqCst);
            rotate_to(&dir, "workload-next");
            client.roles(None).unwrap_or_else(|failure| {
                panic!("{transport} after the rotation: {}", failure.detail)
            });
            assert_eq!(
                endpoint_seen.issued.load(Ordering::SeqCst),
                issued + 2,
                "{transport}: a new token for the new certificate"
            );
            assert_eq!(held(&source), jkt(&source), "{transport}");
            assert_ne!(held(&source), bound_before, "{transport}");
            assert_eq!(
                connections.load(Ordering::SeqCst) - rotated_at,
                if transport == "REST" { 1 } else { 2 },
                "{transport}: a new connection shows the new certificate"
            );
            rotate_to(&dir, "workload-first");
            match transport {
                // A connection per request; on each, the proof without a nonce, then with it.
                "REST" => {
                    assert_eq!(
                        outcomes,
                        [
                            "use_dpop_nonce",
                            "authenticated",
                            "use_dpop_nonce",
                            "authenticated"
                        ],
                        "{transport}"
                    );
                    assert_eq!(
                        made, 2,
                        "{transport}: each retry on its request's connection"
                    );
                }
                // One connection, beside the handshake that tells the listener's profile: the
                // nonce learnt on the first call serves the second.
                _ => {
                    assert_eq!(
                        outcomes,
                        ["use_dpop_nonce", "authenticated", "authenticated"],
                        "{transport}"
                    );
                    assert_eq!(made, 2, "{transport}: the probe and the one connection");
                }
            }
        }
    })
    .await
    .expect("the client ran");

    plane
        .stop(Duration::from_secs(5))
        .await
        .expect("the Plane stops");
    token_surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the token endpoint stops");
}

/// Who can use mTLS ("a token got with an access key is a bearer, unless the client sent a DPoP
/// proof to `/token`: then it is bound to that key"), SEC-004: an access key's client whose token
/// endpoint binds every token, as the Authority Plane does under `regulated`, is refused its
/// bearer ask once, binds a key of its own, kept for the source's life, and gets a `DPoP` token
/// bound to it, sent with that key's proofs; a client that binds from the start never asks a
/// bearer. Over REST and gRPC.
#[tokio::test(flavor = "multi_thread")]
async fn sec_004_an_access_key_binds_a_key_of_its_own_when_the_token_endpoint_requires_it() {
    use permguard_client::token_source::Profile;

    let scratch = Scratch(
        std::env::temp_dir().join(format!("permguard-dpop-access-key-{}", std::process::id())),
    );
    let (ca, (server_cert, server_key), _) = pki(&scratch.0);
    let authority = Arc::new(TestAuthority::new());
    let endpoint = Arc::new(Endpoint {
        authority: Arc::clone(&authority),
        replica: Replica::new(Default::default(), permguard_core::Metrics::none(), 0),
        public_url: Mutex::new(String::new()),
        issued: AtomicUsize::new(0),
        refused: AtomicUsize::new(0),
    });
    let token_router = Router::new()
        .route("/authority/v1/token", axum::routing::post(token))
        .with_state(Arc::clone(&endpoint))
        .merge(
            tonic::service::Routes::new(proto::token_service_server::TokenServiceServer::new(
                Tokens(Arc::clone(&endpoint)),
            ))
            .into_axum_router(),
        );
    // An access key shows no certificate: the token endpoint asks none here, and reads the
    // client's `Basic` itself.
    let tls = TlsSettings::new(&server_cert, &server_key);
    let token_surface = Surface::listener("token", "127.0.0.1:0", token_router)
        .tls(Some(&tls))
        .client_authentication(["/authority/v1/token".to_owned()])
        .start()
        .await
        .expect("the token endpoint listens");
    *endpoint.public_url.lock().expect("the URL") = format!("https://{}", token_surface.address());
    let recording = Arc::new(Recording {
        inner: authority.authenticator(Arc::new(permguard_host::authz::PrincipalMapper::empty())),
        outcomes: Mutex::new(Vec::new()),
    });
    let plane_router = Router::new()
        .route("/authority/v1/roles", axum::routing::get(roles))
        .merge(
            tonic::service::Routes::new(proto::roles_service_server::RolesServiceServer::new(
                Roles,
            ))
            .into_axum_router(),
        );
    let front = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let front_address = front.local_addr().expect("bound");
    let plane = Surface::listener("plane", "127.0.0.1:0", plane_router)
        .tls(Some(&tls))
        .authenticator(Some(Arc::clone(&recording) as Arc<dyn Authenticator>))
        .serving(vec![
            permguard_core::identifier::Identifier::parse(PLANE).expect("an identifier"),
        ])
        .public_url(Some(format!("https://{front_address}")))
        .start()
        .await
        .expect("the Plane listens");
    let _connections = counting(front, plane.address()).await;

    let token_address = token_surface.address();
    let seen = Arc::clone(&endpoint);
    let outcomes = Arc::clone(&recording);
    tokio::task::spawn_blocking(move || {
        for (scheme, transport) in [("https", "REST"), ("grpcs", "gRPC")] {
            for binding in [false, true] {
                let anchors = TlsOptions {
                    ca_file: Some(ca.clone()),
                    server_name: Some("localhost".to_owned()),
                    ..TlsOptions::default()
                };
                let source = TokenSource::new(
                    AuthorityPlane {
                        url: format!("{scheme}://{token_address}"),
                        issuer: Some(ISSUER.to_owned()),
                    },
                    Credentials::AccessKey {
                        access_key: ACCESS_KEY.to_owned(),
                        secret_key: zeroize::Zeroizing::new(SECRET_KEY.to_owned()),
                    },
                    None,
                    Renewal::Workload,
                    anchors.clone(),
                )
                .expect("a source");
                // The default is the specification's: a bearer.
                assert_eq!(
                    source.profile(Listener::Tls).expect("TLS"),
                    Profile::Bearer,
                    "{transport}"
                );
                let source = Arc::new(if binding {
                    source.binding_access_key().expect("a key of its own")
                } else {
                    source
                });
                let client = permguard_client::authority::client(
                    &format!("{scheme}://{front_address}"),
                    &TlsOptions {
                        authorizer: Some(source.toward(Some(PLANE))),
                        ..anchors
                    },
                    Box::new(Silent),
                )
                .expect("the Plane's client");
                outcomes.outcomes.lock().expect("the record").clear();
                let refused = seen.refused.load(Ordering::SeqCst);

                client
                    .roles(None)
                    .unwrap_or_else(|failure| panic!("{transport}: {}", failure.detail));

                // Bound now, for the source's life: the token's `cnf.jkt` is the source's key, and
                // the Plane admitted it with that key's proof, after one nonce challenge.
                assert_eq!(
                    source.profile(Listener::Tls).expect("TLS"),
                    Profile::Dpop,
                    "{transport}"
                );
                let issued = source
                    .token(Some(PLANE), Listener::Tls, None)
                    .expect("the token held");
                assert_eq!(issued.profile, Profile::Dpop, "{transport}");
                let claims = permguard_host::authz::access_tokens::claims_of(
                    std::str::from_utf8(issued.token.expose()).expect("text"),
                )
                .expect("its claims");
                assert!(
                    claims["cnf"]["jkt"]
                        .as_str()
                        .is_some_and(|jkt| !jkt.is_empty()),
                    "{transport}: bound to a key"
                );
                assert!(claims["cnf"].get("x5t#S256").is_none(), "{transport}");
                assert_eq!(
                    outcomes.outcomes.lock().expect("the record").clone(),
                    ["use_dpop_nonce", "authenticated"],
                    "{transport}"
                );
                // A client that binds from the start never asks a bearer; one that does not is
                // refused its bearer ask once.
                assert_eq!(
                    seen.refused.load(Ordering::SeqCst) - refused,
                    usize::from(!binding),
                    "{transport}"
                );
            }
        }
    })
    .await
    .expect("the client ran");

    plane
        .stop(Duration::from_secs(5))
        .await
        .expect("the Plane stops");
    token_surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the token endpoint stops");
}

/// A Plane that refuses every proof `use_dpop_nonce`, each time with a nonce it has not given
/// before, counting the proofs it refused.
struct Nagging {
    refused: AtomicUsize,
}

impl Authenticator for Nagging {
    fn authenticate(&self, _: &Presented<'_>) -> Result<Actor, permguard_core::api::AccessDenial> {
        self.refused.fetch_add(1, Ordering::SeqCst);
        Err(permguard_core::api::AccessDenial::dpop(
            permguard_core::codes::iam::USE_DPOP_NONCE,
            "sign again with the nonce",
        ))
    }

    fn verifies_bearer_tokens(&self) -> bool {
        true
    }

    fn dpop_nonce(&self) -> Option<String> {
        Some(format!("nonce-{}", self.refused.load(Ordering::SeqCst)))
    }
}

/// What a Plane checks: "on `use_dpop_nonce` it signs again with the new one, once: a second
/// refusal is an error, never a loop". A client whose retry with the nonce is refused again
/// returns that refusal to its caller after two proofs a call, over REST and over gRPC.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_use_dpop_nonce_refusal_is_returned_never_retried_again() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("permguard-dpop-second-{}", std::process::id())));
    let (ca, (server_cert, server_key), (workload_cert, workload_key)) = pki(&scratch.0);
    let authority = Arc::new(TestAuthority::new());
    let endpoint = Arc::new(Endpoint {
        authority: Arc::clone(&authority),
        replica: Replica::new(Default::default(), permguard_core::Metrics::none(), 0),
        public_url: Mutex::new(String::new()),
        issued: AtomicUsize::new(0),
        refused: AtomicUsize::new(0),
    });
    let token_router = Router::new()
        .route("/authority/v1/token", axum::routing::post(token))
        .with_state(Arc::clone(&endpoint))
        .merge(
            tonic::service::Routes::new(proto::token_service_server::TokenServiceServer::new(
                Tokens(Arc::clone(&endpoint)),
            ))
            .into_axum_router(),
        );
    let attestation =
        TlsSettings::new(&server_cert, &server_key).with_client_auth(ClientAuth::Attestation);
    let token_surface = Surface::listener("token", "127.0.0.1:0", token_router)
        .tls(Some(&attestation))
        .start()
        .await
        .expect("the token endpoint listens");
    *endpoint.public_url.lock().expect("the URL") = format!("https://{}", token_surface.address());

    let nagging = Arc::new(Nagging {
        refused: AtomicUsize::new(0),
    });
    let plane_router = Router::new()
        .route("/authority/v1/roles", axum::routing::get(roles))
        .merge(
            tonic::service::Routes::new(proto::roles_service_server::RolesServiceServer::new(
                Roles,
            ))
            .into_axum_router(),
        );
    let tls = TlsSettings::new(&server_cert, &server_key);
    let plane = Surface::listener("plane", "127.0.0.1:0", plane_router)
        .tls(Some(&tls))
        .authenticator(Some(Arc::clone(&nagging) as Arc<dyn Authenticator>))
        .serving(vec![
            permguard_core::identifier::Identifier::parse(PLANE).expect("an identifier"),
        ])
        .start()
        .await
        .expect("the Plane listens");
    let plane_address = plane.address();
    let token_address = token_surface.address();
    let refused = Arc::clone(&nagging);
    tokio::task::spawn_blocking(move || {
        for (scheme, transport) in [("https", "REST"), ("grpcs", "gRPC")] {
            let anchors = TlsOptions {
                ca_file: Some(ca.clone()),
                server_name: Some("localhost".to_owned()),
                ..TlsOptions::default()
            };
            let renewals = Arc::new(Accepted::default());
            let source = Arc::new(
                TokenSource::new(
                    AuthorityPlane {
                        url: format!("{scheme}://{token_address}"),
                        issuer: Some(ISSUER.to_owned()),
                    },
                    Credentials::Attestation(AttestationFiles::new(
                        workload_cert.clone(),
                        workload_key.clone(),
                    )),
                    None,
                    Renewal::Workload,
                    anchors.clone(),
                )
                .expect("a source")
                .metered(permguard_core::Metrics::new(
                    Arc::clone(&renewals) as Arc<dyn permguard_core::Recorder>
                )),
            );
            let client = permguard_client::authority::client(
                &format!("{scheme}://{plane_address}"),
                &TlsOptions {
                    authorizer: Some(source.toward(Some(PLANE))),
                    ..anchors
                },
                Box::new(Silent),
            )
            .expect("the Plane's client");
            for call in 1..=2 {
                let before = refused.refused.load(Ordering::SeqCst);
                let failure = client
                    .roles(None)
                    .expect_err("every proof refused: the call fails");
                assert_eq!(
                    refused.refused.load(Ordering::SeqCst) - before,
                    2,
                    "{transport}, call {call}: the proof, then once with the nonce, never more"
                );
                assert!(
                    failure.reason == permguard_core::codes::iam::USE_DPOP_NONCE
                        || failure
                            .detail
                            .contains(permguard_core::codes::iam::USE_DPOP_NONCE),
                    "{transport}, call {call}: the second refusal is the answer: {failure:?}"
                );
            }
        }
    })
    .await
    .expect("the client ran");

    plane
        .stop(Duration::from_secs(5))
        .await
        .expect("the Plane stops");
    token_surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the token endpoint stops");
}

/// Counts the tokens a source asked and was given.
#[derive(Debug, Default)]
struct Accepted(std::sync::atomic::AtomicU64);

impl permguard_core::Recorder for Accepted {
    fn record(
        &self,
        metric: &permguard_core::Metric,
        labels: &[permguard_core::Label<'_>],
        value: f64,
    ) {
        if metric.name() == permguard_client::token_source::RENEWALS.name()
            && labels.iter().any(|(_, value)| *value == "accepted")
        {
            self.0.fetch_add(value as u64, Ordering::SeqCst);
        }
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}
