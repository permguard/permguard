// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of the Host's two APIs share, this kit's and those of each crate that answers
//! routes on them: a Host's facade over a volume of its own, its callers, each transport driven as
//! a client would drive it, and the walk of every route a contract states.

#![allow(clippy::expect_used, clippy::panic, clippy::unreachable, dead_code)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use permguard_conformance::contracts::host_v1;
use permguard_conformance::parity::Outcome;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, Authenticator, Principal, Resource, Selector, operations,
};
use permguard_core::{AccessDenial, Health};
use permguard_host::api::{Composition, HostApi};
use permguard_host::authz::{Authorization, PublicGrant};
use permguard_host::composition::HOST_OPERATIONS;
use permguard_host_core::operations::host::{Assurance, Effective};
use permguard_host_core::storage::volume::Volume;
use serde_json::{Value, json};
use tower::ServiceExt as _;

pub const ADMIN: &str = "sa:admin";
pub const STRANGER: &str = "sa:stranger";

/// Identifiers and instants a mutation mints: two facades cannot share them.
pub const MINTED: &[&str] = &[
    "grant_id",
    "operation_id",
    "issued_at",
    "plan_id",
    "plan_digest",
    "expires",
    // A revision names the grant it is about and the second it happened.
    "target",
    "at",
    // The identity each facade provisioned for itself, and its bytes per transport.
    "document",
    "successions",
    "succession",
    "first_public_key",
    // The ring keys each facade generated, and what names and binds them (WP-3.1).
    "kid",
    "x",
    "digest",
    "binding",
    // The verification bundle each facade built of its own keys (WP-3.4).
    "frontier",
    "manifest",
    "bundle_digest",
    "items",
    // A stream anchor's bytes: base64 over REST, bytes over gRPC.
    "anchor",
    "token",
    "created_at",
    // The identity each facade's reset retired and provisioned (WP-4.1).
    "old_host_id",
    "host_id",
    "fingerprint",
    "first_fingerprint",
    "witness",
    // The plan receipts and approvals each facade signed with its own key (WP-3.9).
    "receipt",
    "approval",
    // The audit records each facade wrote, at its own time and boot (WP-3.7).
    "record",
    // And the `keys export` document of each facade's own operations ring.
    "verification_keys",
    // The backups each facade prepared (WP-7.8): their operation, barrier and end.
    "backup",
    "expires_at",
    "ended_at",
];

pub fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-api-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// The authenticator of these tests: `Bearer <name>` is a token of `<name>`, the administrator's
/// holding every operation on the Host and anybody else's nothing, so a vector names who it acts
/// as the same way on both transports.
pub struct Bearers;

/// The scopes the administrator's token holds: every operation, on the Host.
pub fn admin_grant() -> permguard_core::authz::TokenGrant {
    permguard_core::authz::TokenGrant {
        tenant: None,
        expires_at: u64::MAX,
        degraded: false,
        audience:
            "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                .to_owned(),
        confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
        details: [
            Resource::host(),
            Resource::plane("control"),
            Resource::plane("data"),
        ]
        .into_iter()
        .map(|resource| permguard_core::authz::AuthorizationDetail {
            actions: operations::ALL
                .iter()
                .map(|operation| (*operation).to_owned())
                .collect(),
            selector: Selector::under(resource),
        })
        .collect(),
        jti: "jti-of-admin".to_owned(),
        list_uri: "https://authority.test/authority/v1/status-lists/l".to_owned(),
        list_iat: 1,
        list_digest: [0; 32],
        list_index: 0,
    }
}

impl Authenticator for Bearers {
    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<Actor, AccessDenial> {
        let bearer = presented.bearer;
        match bearer {
            Some(name) => Ok(Actor::Authenticated(ActorContext::of_token(
                Principal::of_subject(
                    "https://authority.test",
                    &format!(
                        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{}",
                        name.strip_prefix("sa:").unwrap_or(name)
                    ),
                )
                .expect("a principal"),
                if name == ADMIN {
                    admin_grant()
                } else {
                    permguard_core::authz::TokenGrant {
                        tenant: None,
                        expires_at: u64::MAX,
                        degraded: false,
                        audience: "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf".to_owned(),
                        confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                        details: Vec::new(),
                        ..admin_grant()
                    }
                },
            ))),
            None => Ok(Actor::Anonymous),
        }
    }
}

/// The same mapping, as the gRPC boundary would apply it before the handlers.
pub fn bearer_interceptor(
    mut request: tonic::Request<()>,
) -> Result<tonic::Request<()>, tonic::Status> {
    let bearer = request
        .metadata()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned);
    let actor = Bearers
        .authenticate(&permguard_core::authz::Presented::new(
            None,
            bearer.as_deref(),
        ))
        .expect("the test mapper never refuses");
    request.extensions_mut().insert(Arc::new(actor));
    Ok(request)
}

/// The facade of a Host over its own volume, and that volume's directory: the administrator's token
/// holds every Host operation and `keys.read` is public, as a deployment would declare it. What its
/// parts answer is `parts`, made of the volume and of the facade they are over.
pub fn host_with(
    tag: &str,
    parts: impl FnOnce(&Volume, &Arc<HostApi>) -> Vec<permguard_host::api::Answers>,
) -> (Arc<HostApi>, PathBuf) {
    let root = scratch(tag);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open_offline(
            &volume,
            permguard_host::membership::registry(),
            "test",
        )
        .expect("the mutation journal opens"),
    );
    let keys_path = permguard_host::identity::directories(&volume)
        .expect("the identity directory")
        .1
        .path()
        .to_path_buf();
    let provisioner: permguard_host::identity::reset::Provisioner = Arc::new(move |_| {
        Ok(Arc::new(permguard_host::keys::FileKeyProvider::new(
            permguard_host_core::storage::Dir::open(&keys_path)?,
        ))
            as Arc<dyn permguard_host_core::keys::KeyProvider>)
    });
    let identity = Arc::new(
        permguard_host::identity::Identity::provision(
            &volume,
            Arc::new(permguard_host::keys::FileKeyProvider::new(
                permguard_host::identity::directories(&volume)
                    .expect("the identity directory")
                    .1,
            )),
            permguard_host::identity::Suite::Ed25519Sha256V1,
            permguard_core::time::unix_now(),
            permguard_core::time::unix_now() * 1000,
        )
        .expect("the identity is provisioned")
        .with_provisioner(provisioner),
    );
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
        &volume,
        permguard_core::time::unix_now(),
    )
    .expect("the replay opens");
    let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
    // The operations ring, on the volume and bound by the identity (WP-3.1).
    let ring = Arc::new(
        permguard_host::keys::ring::Ring::open(
            &volume,
            HOST_OPERATIONS.as_str(),
            permguard_host::identity::Suite::Ed25519Sha256V1,
            permguard_host::keys::ring::Policy {
                publish_ahead: std::time::Duration::from_secs(600),
                rotate_every: std::time::Duration::from_secs(3600),
                retain: std::time::Duration::from_secs(7200),
            },
            Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
        )
        .expect("the ring opens")
        .with_binder(identity.clone()),
    );
    permguard_core::KeyManager::maintain(ring.as_ref()).expect("the ring is maintained");
    let keys = Arc::new(permguard_host::keys::registry::Registry::new(
        Some(Arc::clone(&identity)),
        vec![Arc::clone(&ring)],
    ));
    // Two `operations` records of the Host in the trail the audit routes read (WP-3.7): the
    // offline mutation journal writes `security:host` through an engine of its own.
    let audit = Arc::new(
        permguard_host::audit::Engine::open(
            &volume,
            permguard_host::membership::registry(),
            permguard_host::audit::Stamp::draw(
                identity.host_id(),
                "9.9.9",
                permguard_host::audit::config_revision([]),
            )
            .expect("a stamp"),
            Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
            None,
        )
        .expect("the audit engine opens"),
    );
    // Sealed under the operations ring, as the server seals them: what a reset checkpoints.
    audit.seal_with(ring as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
    for _ in 0..2 {
        audit
            .append(
                &permguard_core::AuditEvent::new(
                    "server.start",
                    permguard_core::Subject::System("host"),
                ),
                None,
            )
            .expect("an operations record");
    }
    // The volume's backups (WP-7.8), opened while the volume is claimed.
    let backups = permguard_host::operations::backup::Backups::open(&volume, Default::default())
        .expect("the backups open");
    let api = Arc::new(
        HostApi::new(Composition {
            authorization: Arc::new(Authorization::public_only(&[PublicGrant::new(
                &[operations::KEYS_READ],
                Selector::exactly(Resource::host()),
            )])),
            replay,
            keys,
            health: Health::new(),
            assurance: Assurance::of(
                &permguard_core::assurance::Assurance::new(
                    AssuranceProfile::Development,
                    [permguard_core::assurance::Control::Tls13Only],
                )
                .report(&[permguard_core::assurance::Relaxation::CustodyPlaintext]),
            ),
            effective: Effective {
                revision: 0,
                settings: Vec::new(),
                public_grants: Vec::new(),
            },
            trail: "recording".to_owned(),
            mutations: Some(Arc::clone(&mutations) as _),
            identity: Some(identity),
            time: Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
            peer_sessions: permguard_core::PeerSessionsReport {
                served: false,
                reason: Some(permguard_core::PeerSessionsReport::NO_LISTENER),
            },
            // A listener of each authentication shape, with and without a TLS minimum (WP-2.11).
            listeners: vec![
                permguard_core::ListenerReport::of(
                    "data-http",
                    permguard_core::ListenerClass::PlanePublic,
                    None,
                    true,
                ),
                permguard_core::ListenerReport::of(
                    "operations-api",
                    permguard_core::ListenerClass::Operations,
                    Some(
                        &permguard_core::TlsSettings::new("c", "k")
                            .with_client_auth(permguard_core::ClientAuth::Credential)
                            .with_min_version(permguard_core::TlsVersion::V1_2),
                    ),
                    false,
                ),
            ],
            audit: Some(audit),
        })
        .with_backups(
            Arc::new(permguard_host::operations::backup::OnVolume::new(
                Arc::new(backups),
                mutations,
            )),
            None,
            None,
        ),
    );
    api.with_parts(parts(&volume, &api))
        .expect("each answers its own");
    // The volume stays claimed for the life of the test process: the stores hold its directory.
    std::mem::forget(volume);
    // The object sweep a Control Plane provides (WP-7.11b), answering fixed reports.
    api.gc_jobs()
        .provide(
            permguard_host::gc::OBJECTS,
            "control",
            None,
            Arc::new(FixedSweep) as Arc<dyn permguard_host::gc::GcJob>,
        )
        .expect("the object sweep is provided");
    (api, root)
}

/// A sweep answering one ledger's fixed report (WP-7.11b).
pub struct FixedSweep;

impl permguard_host::gc::GcJob for FixedSweep {
    fn plan(
        &self,
        scope: &permguard_core::authz::Resource,
    ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError> {
        Ok(fixed_report(scope, 0))
    }

    fn run(
        &self,
        scope: &permguard_core::authz::Resource,
        _plan_id: &str,
    ) -> Result<permguard_host_core::operations::host::Report, permguard_host::gc::GcError> {
        Ok(fixed_report(scope, 1))
    }
}

pub fn fixed_report(
    scope: &permguard_core::authz::Resource,
    removed: u64,
) -> permguard_host_core::operations::host::Report {
    permguard_host_core::operations::host::Report {
        entries: vec![permguard_host_core::operations::host::Entry {
            resource: format!("{scope}/zone/z/ledger/l"),
            candidates: 1,
            candidate_bytes: 64,
            removed,
            removed_bytes: removed * 64,
            kept: vec![permguard_host_core::operations::host::Kept {
                reason: "reachable".to_owned(),
                count: 3,
            }],
        }],
        resumes_at: None,
        skipped: Vec::new(),
        omitted: 0,
    }
}

/// The receipt a plan answered, base64url: REST answers it so, gRPC as bytes.
pub fn receipt_of(planned: &Outcome) -> String {
    use base64::Engine as _;
    let Outcome::Answered(value) = planned else {
        panic!("the plan was refused: {planned:?}")
    };
    match &value["receipt"] {
        Value::String(text) => text.clone(),
        Value::Array(bytes) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            bytes
                .iter()
                .map(|byte| {
                    byte.as_u64()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .expect("a byte")
                })
                .collect::<Vec<u8>>(),
        ),
        other => panic!("a receipt: {other}"),
    }
}

/// A receipt as gRPC carries it.
pub fn receipt_bytes(receipt: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(receipt)
        .unwrap_or_else(|_| receipt.as_bytes().to_vec())
}

/// One transport of the Operations API, driven as a client would drive it.
pub enum Transport {
    Rest(axum::Router),
    Grpc(String),
}

/// What one call answered, reduced to what must not differ between transports.
pub fn reduced_http(status: StatusCode, body: &[u8]) -> Outcome {
    let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if status.is_success() {
        Outcome::Answered(value)
    } else {
        Outcome::Refused {
            class: value["class"].as_str().unwrap_or_default().to_owned(),
            code: value["code"].as_str().unwrap_or_default().to_owned(),
        }
    }
}

pub fn reduced_grpc<T: serde::Serialize>(
    result: Result<tonic::Response<T>, tonic::Status>,
) -> Outcome {
    match result {
        Ok(response) => Outcome::Answered(
            serde_json::to_value(response.into_inner()).expect("a gRPC answer serializes"),
        ),
        Err(status) => {
            let metadata = |key: &str| {
                status
                    .metadata()
                    .get(key)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            Outcome::Refused {
                class: metadata(permguard_core::GRPC_ERROR_CLASS),
                code: metadata(permguard_core::GRPC_ERROR_CODE),
            }
        }
    }
}

impl Transport {
    pub async fn rest(
        &self,
        method: &str,
        path: &str,
        who: Option<&str>,
        body: Option<Value>,
    ) -> Outcome {
        let Self::Rest(router) = self else {
            unreachable!("asked of the gRPC transport")
        };
        let mut request = Request::builder().method(method).uri(path);
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let request = request
            .body(axum::body::Body::from(
                body.map(|body| body.to_string()).unwrap_or_default(),
            ))
            .expect("a request");
        let response = router.clone().oneshot(request).await.expect("answered");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("reads")
            .to_bytes();
        reduced_http(status, &bytes)
    }

    /// [`Self::rest`], a change under its idempotency key, the `Idempotency-Key` header.
    pub async fn rest_keyed(
        &self,
        method: &str,
        path: &str,
        who: Option<&str>,
        key: &str,
        body: Option<Value>,
    ) -> Outcome {
        let Self::Rest(router) = self else {
            unreachable!("asked of the gRPC transport")
        };
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("idempotency-key", key);
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let request = request
            .body(axum::body::Body::from(
                body.map(|body| body.to_string()).unwrap_or_default(),
            ))
            .expect("a request");
        let response = router.clone().oneshot(request).await.expect("answered");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("reads")
            .to_bytes();
        reduced_http(status, &bytes)
    }

    pub fn grpc_request<T>(who: Option<&str>, inner: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(inner);
        if let Some(who) = who {
            request.metadata_mut().insert(
                "authorization",
                format!("Bearer {who}").parse().expect("a metadata value"),
            );
        }
        request
    }

    pub async fn operations(
        &self,
    ) -> host_v1::operations_service_client::OperationsServiceClient<tonic::transport::Channel>
    {
        host_v1::operations_service_client::OperationsServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    pub async fn prepare_backup(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("POST", "/host/v1/backup/prepare", who, Some(json!({})))
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.operations()
                    .await
                    .prepare_backup(Self::grpc_request(
                        who,
                        host_v1::PrepareBackupRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    pub fn grpc_url(&self) -> &str {
        let Self::Grpc(url) = self else {
            unreachable!("asked of the REST transport")
        };
        url.trim_start_matches("grpc://")
    }
}

pub fn member<'a>(outcome: &'a Outcome, path: &[&str]) -> &'a str {
    let Outcome::Answered(value) = outcome else {
        panic!("expected an answer, got {outcome:?}")
    };
    let mut at = value;
    for step in path {
        at = &at[*step];
    }
    at.as_str()
        .unwrap_or_else(|| panic!("{path:?} is not a string in {value}"))
}

/// What one call of the walk answered: the HTTP status, or the gRPC status code.
pub type Answered = (u16, String);

/// The paths of `documents` with their operations, each with the document its schemas are in.
pub fn operations_of(documents: &[Value]) -> impl Iterator<Item = (&Value, &String, &Value)> {
    documents.iter().flat_map(|document| {
        document["paths"]
            .as_object()
            .expect("paths")
            .iter()
            .map(move |(path, operations)| (document, path, operations))
    })
}

/// A body for `schema`, every required member filled with a value of its type: the walk asks
/// whether a route authorizes, not whether the body is meaningful, so a refusal for the body
/// would hide the answer. `seed` keeps request ids distinct.
pub fn walk_body(document: &Value, schema: &Value, seed: usize) -> Value {
    let schema = match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => {
            let name = reference.rsplit('/').next().expect("a schema name");
            &document["components"]["schemas"][name]
        }
        None => schema,
    };
    let kinds: Vec<&str> = match &schema["type"] {
        Value::String(kind) => vec![kind.as_str()],
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => vec!["object"],
    };
    if kinds.contains(&"null") {
        return Value::Null;
    }
    if let Some(first) = schema["enum"].as_array().and_then(|values| values.first()) {
        return first.clone();
    }
    match kinds.first().copied().unwrap_or("object") {
        // Of a width that decodes as base64url too, which a member of bytes is read as.
        "string" => json!(format!("walk-{seed:03}")),
        "integer" | "number" => json!(0),
        "boolean" => json!(false),
        "array" => {
            if schema["minItems"].as_u64().unwrap_or(0) > 0 {
                json!([walk_body(document, &schema["items"], seed)])
            } else {
                json!([])
            }
        }
        _ => {
            let mut object = serde_json::Map::new();
            for name in schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                // A body that names its resource names `host`, as the walked queries and gRPC
                // messages do: the route is then asked about authorization, not the grammar.
                let value = if name == "resource" {
                    json!("host")
                } else {
                    walk_body(document, &schema["properties"][name], seed)
                };
                object.insert(name.to_owned(), value);
            }
            Value::Object(object)
        }
    }
}

pub async fn walk_rest(
    router: &axum::Router,
    method: &str,
    path: &str,
    body: Option<&Value>,
    who: Option<&str>,
) -> Answered {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let request = request
        .body(axum::body::Body::from(
            body.map(Value::to_string).unwrap_or_default(),
        ))
        .expect("a request");
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        router.clone().oneshot(request),
    )
    .await
    .unwrap_or_else(|_| panic!("{method} {path} as {who:?}: no answer within 10 s"))
    .expect("answered");
    let status = response.status().as_u16();
    let challenge = response
        .headers()
        .get_all(axum::http::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    (status, challenge)
}

/// One message of `fields`, `(type, name, number)` as `host.proto` declares them, with every
/// `string resource` set to `host`: a route that names its resource first is authorized on it,
/// and every other field stays at its default.
pub fn walk_message(fields: &[(String, String, u32)]) -> Vec<u8> {
    let mut message = Vec::new();
    for (kind, name, number) in fields {
        if kind == "string" && name == "resource" {
            message.push(u8::try_from(number << 3 | 2).expect("a one-byte tag"));
            message.push(4);
            message.extend_from_slice(b"host");
        }
    }
    let mut framed = vec![0u8];
    framed.extend_from_slice(&u32::try_from(message.len()).expect("small").to_be_bytes());
    framed.extend_from_slice(&message);
    framed
}

pub async fn walk_grpc(
    router: &axum::Router,
    rpc: &str,
    message: &[u8],
    who: Option<&str>,
) -> Answered {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/{rpc}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    let request = request
        .body(axum::body::Body::from(message.to_vec()))
        .expect("a request");
    let answered = async {
        let response = router.clone().oneshot(request).await.expect("answered");
        let (parts, body) = response.into_parts();
        let header = |headers: &axum::http::HeaderMap, name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        if let Some(status) = header(&parts.headers, "grpc-status") {
            return (status, header(&parts.headers, "grpc-message"));
        }
        let collected = body.collect().await.expect("the body reads");
        let trailers = collected.trailers().cloned().unwrap_or_default();
        (
            header(&trailers, "grpc-status").unwrap_or_else(|| "none".to_owned()),
            header(&trailers, "grpc-message"),
        )
    };
    let (status, message) = tokio::time::timeout(std::time::Duration::from_secs(10), answered)
        .await
        .unwrap_or_else(|_| panic!("{rpc} as {who:?}: no answer within 10 s"));
    (
        status.parse().unwrap_or(u16::MAX),
        message.unwrap_or_default(),
    )
}

/// How a route outside the Host's grants answers, checked for every caller.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Open {
    /// The same refusal to nobody, a stranger and the administrator: nothing is behind it.
    RefusedToEveryone,
    /// Open by the deployment's own public grant, `keys.read` on the Host in this facade: to nobody,
    /// never to a token that holds no such scope.
    Public,
}

/// The offence, if any, of an open route's three answers. `refused` are the codes that turn a
/// caller away for who it is.
pub fn open_offence(
    route: &str,
    open: Open,
    answers: [&Answered; 3],
    refused: [u16; 2],
) -> Option<String> {
    let [nobody, stranger, admin] = answers;
    let fine = match open {
        Open::RefusedToEveryone => {
            nobody.0 == stranger.0
                && stranger.0 == admin.0
                && !(200..300).contains(&admin.0)
                && admin.0 != 0
        }
        // A public grant opens the route to nobody; a token decides alone, so the stranger's,
        // which holds no scope, is refused where the route authorizes at all.
        Open::Public => [nobody, admin]
            .iter()
            .all(|answer| !refused.contains(&answer.0)),
    };
    (!fine).then(|| format!("{route} ({open:?}): answered {nobody:?}, {stranger:?}, {admin:?}"))
}

/// What [`walk`] asks, and how each open route answers.
pub struct Walked<'a> {
    /// The OpenAPI documents whose operations are asked.
    pub documents: &'a [&'a str],
    /// The proto files whose calls are asked, each with its package.
    pub protos: &'a [(&'a str, &'a str)],
    /// The routes a caller reaches without a grant of its own, each with why.
    pub open: &'a [(&'a str, Open, &'a str)],
    /// Routes whose resource lies outside the administrator's selector, each with why.
    pub outside: &'a [(&'a str, &'a str)],
    /// The services the Peer API alone serves.
    pub on_the_peer_api: &'a [&'a str],
}

/// The OpenAPI documents of these names.
pub fn documents(names: &[&str]) -> Vec<Value> {
    let root = permguard_conformance::contracts::root().join("openapi");
    names
        .iter()
        .map(|name| {
            serde_json::from_slice(&std::fs::read(root.join(name)).expect("the document reads"))
                .expect("the document is JSON")
        })
        .collect()
}

/// Asks every route of `walked_as`, on `router` or, for what the Peer API alone serves, on `peer`, as
/// nobody, as a stranger and as the administrator, and refuses the ones that answer any of them
/// otherwise than they should: nobody is refused `401` (`UNAUTHENTICATED`), a principal without a
/// grant `403` (`PERMISSION_DENIED`), and the administrator is never refused for who it is. How many
/// REST routes and how many gRPC methods were asked.
pub async fn walk(
    router: &axum::Router,
    peer: &axum::Router,
    walked_as: &Walked<'_>,
) -> (usize, usize) {
    let root = permguard_conformance::contracts::root();
    let documents = documents(walked_as.documents);
    let open = |route: &str| {
        walked_as
            .open
            .iter()
            .find(|(open, _, _)| *open == route)
            .map(|(_, open, _)| *open)
    };

    let mut offences = Vec::new();
    let mut walked = 0;
    let mut seed = 0;
    for (document, path, operations) in operations_of(&documents) {
        for (method, operation) in operations.as_object().expect("operations") {
            if !["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                continue;
            }
            let method = method.to_uppercase();
            let route = format!("{method} {path}");
            // Path parameters take their schema's first value, or a well-formed name; required
            // query parameters a resource or a request id: a route that validates them before it
            // authorizes is then asked about authorization, not about its arguments.
            let parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let mut concrete = path
                .split('/')
                .map(|segment| {
                    let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    else {
                        return segment.to_owned();
                    };
                    parameters
                        .iter()
                        .find(|parameter| parameter["name"] == name)
                        .and_then(|parameter| parameter["schema"]["enum"][0].as_str())
                        .map_or_else(
                            || match name {
                                "class" => "security".to_owned(),
                                "plane" => "data".to_owned(),
                                _ => "walk".to_owned(),
                            },
                            str::to_owned,
                        )
                })
                .collect::<Vec<_>>()
                .join("/");
            let query: Vec<String> = parameters
                .iter()
                .filter(|parameter| parameter["in"] == "query" && parameter["required"] == true)
                .map(|parameter| {
                    let name = parameter["name"].as_str().expect("a name");
                    if name == "resource" {
                        "resource=host".to_owned()
                    } else {
                        format!("{name}=walk-query")
                    }
                })
                .collect();
            if !query.is_empty() {
                concrete = format!("{concrete}?{}", query.join("&"));
            }
            let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
            let body = |seed: &mut usize| {
                *seed += 1;
                (!schema.is_null()).then(|| walk_body(document, schema, *seed))
            };
            walked += 1;
            let router = if operation["x-permguard-endpoint"]["category"] == "peer"
                && operation["x-permguard-endpoint"]["credential"] == "access token"
            {
                peer
            } else {
                router
            };
            let nobody =
                walk_rest(router, &method, &concrete, body(&mut seed).as_ref(), None).await;
            let stranger = walk_rest(
                router,
                &method,
                &concrete,
                body(&mut seed).as_ref(),
                Some(STRANGER),
            )
            .await;
            let admin = walk_rest(
                router,
                &method,
                &concrete,
                body(&mut seed).as_ref(),
                Some(ADMIN),
            )
            .await;
            if let Some(kind) = open(&route) {
                offences.extend(open_offence(
                    &route,
                    kind,
                    [&nobody, &stranger, &admin],
                    [401, 403],
                ));
                continue;
            }
            if nobody.0 != 401 || !nobody.1.contains("Mutual-TLS") {
                offences.push(format!(
                    "{route}: nobody answered {nobody:?}, not 401 with a challenge"
                ));
            }
            if stranger.0 != 403 {
                offences.push(format!(
                    "{route}: a stranger answered {stranger:?}, not 403"
                ));
            }
            let outside = walked_as
                .outside
                .iter()
                .any(|(outside, _)| *outside == route);
            if admin.0 == 401 || (admin.0 == 403 && !outside) {
                offences.push(format!("{route}: the administrator answered {admin:?}"));
            }
        }
    }
    let protos: Vec<(&str, String)> = walked_as
        .protos
        .iter()
        .map(|(package, path)| {
            let proto = std::fs::read_to_string(root.join(path)).expect("the proto reads");
            (*package, proto)
        })
        .collect();
    // The messages' scalar fields, `type name = number;`, by message.
    let mut messages: std::collections::HashMap<String, Vec<(String, String, u32)>> =
        std::collections::HashMap::new();
    let mut current = None;
    for line in protos
        .iter()
        .flat_map(|(_, proto)| proto.lines())
        .map(str::trim)
    {
        if let Some(name) = line.strip_prefix("message ") {
            current = Some(name.trim_end_matches('{').trim().to_owned());
            continue;
        }
        let words: Vec<&str> = line.trim_end_matches(';').split_whitespace().collect();
        let field = match words.as_slice() {
            ["optional" | "repeated", kind, name, "=", number] | [kind, name, "=", number] => {
                number.parse().ok().map(|number| (*kind, *name, number))
            }
            _ => None,
        };
        if let (Some(message), Some((kind, name, number))) = (&current, field) {
            messages.entry(message.clone()).or_default().push((
                kind.to_owned(),
                name.to_owned(),
                number,
            ));
        }
    }
    let mut rpcs = 0;
    for (package, proto) in &protos {
        let mut service = String::new();
        for line in proto.lines().map(str::trim) {
            if let Some(name) = line.strip_prefix("service ") {
                service = name.trim_end_matches('{').trim().to_owned();
                continue;
            }
            let Some(rest) = line.strip_prefix("rpc ") else {
                continue;
            };
            let method = rest.split('(').next().expect("a method").trim();
            let input = rest
                .split('(')
                .nth(1)
                .and_then(|input| input.split(')').next())
                .expect("an input")
                .trim_start_matches("stream ")
                .trim();
            let message = walk_message(messages.get(input).map_or(&[][..], Vec::as_slice));
            let rpc = format!("{package}.{service}/{method}");
            rpcs += 1;
            let router = if walked_as.on_the_peer_api.contains(&service.as_str()) {
                peer
            } else {
                router
            };
            let nobody = walk_grpc(router, &rpc, &message, None).await;
            let stranger = walk_grpc(router, &rpc, &message, Some(STRANGER)).await;
            let admin = walk_grpc(router, &rpc, &message, Some(ADMIN)).await;
            if let Some(kind) = open(&rpc) {
                offences.extend(open_offence(
                    &rpc,
                    kind,
                    [&nobody, &stranger, &admin],
                    [16, 7],
                ));
                continue;
            }
            // UNAUTHENTICATED is 16, PERMISSION_DENIED 7.
            if nobody.0 != 16 {
                offences.push(format!(
                    "{rpc}: nobody answered {nobody:?}, not UNAUTHENTICATED"
                ));
            }
            if stranger.0 != 7 {
                offences.push(format!(
                    "{rpc}: a stranger answered {stranger:?}, not PERMISSION_DENIED"
                ));
            }
            let outside = walked_as.outside.iter().any(|(outside, _)| *outside == rpc);
            if admin.0 == 16 || (admin.0 == 7 && !outside) {
                offences.push(format!("{rpc}: the administrator answered {admin:?}"));
            }
        }
    }
    assert!(offences.is_empty(), "{}", offences.join("\n"));

    (walked, rpcs)
}

/// One gRPC call of `path` through `router`, with an empty message: the `grpc-status` it answers.
pub async fn grpc_status_at(router: axum::Router, path: &str) -> Option<String> {
    grpc_status_as(router, path, None).await
}

/// [`grpc_status_at`], asked by `bearer` when one is given.
pub async fn grpc_status_as(
    router: axum::Router,
    path: &str,
    bearer: Option<&str>,
) -> Option<String> {
    let mut builder = Request::builder().method("POST").uri(path);
    if let Some(bearer) = bearer {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
    }
    let request = builder
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(axum::body::Body::from(vec![0u8, 0, 0, 0, 0]))
        .expect("a request");
    let response = router.oneshot(request).await.expect("answered");
    if let Some(status) = response.headers().get("grpc-status") {
        return status.to_str().ok().map(str::to_owned);
    }
    let collected = response.into_body().collect().await.expect("the body");
    collected
        .trailers()
        .and_then(|trailers| trailers.get("grpc-status"))
        .and_then(|status| status.to_str().ok())
        .map(str::to_owned)
}
