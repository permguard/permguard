// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Operations API: `/host/v1/…`, each route one call into the facade.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRef, FromRequest, Path, RawQuery, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;

use permguard_core::authz::operations;
use permguard_core::{ApiError, Disclosure, ErrorClass, Refusal, codes};
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;
use permguard_host::api::peer_planes::{SendHeartbeat, SendReport, ShipBatch};
use permguard_host::api::registrations::{EnrollHost, RegisterKeys};
use permguard_host::blocking::Blocking;
use permguard_host_core::operations::host::{
    AuditCheckpointQuery, AuditCheckpointRequest, AuditExportQuery, AuditQuery, KeyBundleQuery,
    PlanAuthorityTrust, PlanIdentityReset, PlanKeyRevoke, RotateIdentity, RotateRing,
    RunAuthorityTrust, RunIdentityReset, RunKeyRevoke, VerifyIdentity,
};
use permguard_host_core::operations::membership::{
    AppraiseMember, ApproveMember, ChangeGrant, ChangeMember, ChangeMemberRecord, CreateGrant,
    PlanMemberRevoke, ReleaseControl, ReplaceControl, RunMemberRevoke, SyncMembership,
    VerifyMember,
};
use permguard_host_core::operations::streams::StreamQuery;
use permguard_transport::{ActorOf, Idempotent};

use super::WIRE;
use crate::plane::routes::{Routes, get, post};

/// What every handler reaches: the Host's facade and how much a refusal says.
#[derive(Clone)]
pub(crate) struct Served {
    api: Arc<HostApi>,
    disclosure: Disclosure,
    /// The store pool the listener's blocking calls run in (req5 P8, P10).
    pool: Blocking,
}

impl Served {
    fn refuse(&self, refusal: &Refusal) -> Response {
        WIRE.http_refusal(refusal, self.disclosure)
    }
}

/// What the handlers of the memberships reach: theirs, beside the Host's.
#[derive(Clone)]
pub(crate) struct ServedMemberships {
    host: Served,
    memberships: Arc<MembershipsApi>,
}

impl FromRef<ServedMemberships> for Served {
    fn from_ref(served: &ServedMemberships) -> Self {
        served.host.clone()
    }
}

/// The routes of the Operations API: the Host's, and those of its memberships when it has them.
pub fn routes(
    api: Arc<HostApi>,
    memberships: Option<Arc<MembershipsApi>>,
    disclosure: Disclosure,
    pool: Blocking,
) -> Routes {
    let host = Served {
        api,
        disclosure,
        pool,
    };
    let routes = host_routes().with_state(host.clone());

    match memberships {
        Some(memberships) => {
            routes.merge(membership_routes().with_state(ServedMemberships { host, memberships }))
        }
        None => routes,
    }
}

/// The Peer API's REST routes: the Host identity's document, which a peer reads to know whom the
/// PeerChannel at the same address proves, Key registration at a Control, Audit or Inventory Plane
/// of this Host (`req1-iam-community.md` Memberships, step 3; Audit Plane, 2. keys), and
/// `audit.ship` and `inventory.report` to the Audit and Inventory Plane of this Host.
pub fn peer_routes(api: Arc<HostApi>, disclosure: Disclosure, pool: Blocking) -> Routes {
    Routes::new()
        .route("/host/v1/identity", get(identity))
        .route(
            "/host/v1/registrations/challenge",
            post(registration_challenge),
        )
        .route("/host/v1/registrations/enroll", post(enroll_host))
        .route("/host/v1/registrations/register", post(register_keys))
        .route("/host/v1/audit-ship", post(ship_audit))
        .route("/host/v1/audit-ship/heartbeat", post(ship_audit_heartbeat))
        .route("/host/v1/inventory-report", post(send_inventory_report))
        .route(
            "/host/v1/inventory-report/heartbeat",
            post(send_inventory_heartbeat),
        )
        .with_state(Served {
            api,
            disclosure,
            pool,
        })
}

/// The certificate the connection showed, whose key a registration names as its credential.
type Shown = Option<axum::Extension<Arc<permguard_core::PeerIdentity>>>;

/// `POST /host/v1/registrations/challenge`, on the Peer API: each call writes the registry
/// durably, so it runs off the async workers.
async fn registration_challenge(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.registration_challenge(&actor)).await
}

/// `POST /host/v1/registrations/enroll`, on the Peer API.
async fn enroll_host(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Closed(enroll): Closed<EnrollHost>,
) -> Response {
    blocking(&served, move |api| api.enroll_host(&actor, enroll)).await
}

/// `POST /host/v1/registrations/register`, on the Peer API.
async fn register_keys(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    shown: Shown,
    Closed(register): Closed<RegisterKeys>,
) -> Response {
    let peer = shown.map(|axum::Extension(peer)| peer);
    blocking(&served, move |api| {
        api.register_keys(&actor, peer.as_deref(), register)
    })
    .await
}

/// `POST /host/v1/audit-ship`, on the Peer API: each batch is kept durably before it is
/// acknowledged, so it runs off the async workers.
async fn ship_audit(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    shown: Shown,
    Closed(body): Closed<ShipBatch>,
) -> Response {
    let peer = shown.map(|axum::Extension(peer)| peer);
    blocking(&served, move |api| {
        api.ship_audit(&actor, peer.as_deref(), body)
    })
    .await
}

/// `POST /host/v1/audit-ship/heartbeat`, on the Peer API.
async fn ship_audit_heartbeat(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    shown: Shown,
    Closed(body): Closed<SendHeartbeat>,
) -> Response {
    let peer = shown.map(|axum::Extension(peer)| peer);
    blocking(&served, move |api| {
        api.ship_audit_heartbeat(&actor, peer.as_deref(), body)
    })
    .await
}

/// `POST /host/v1/inventory-report`, on the Peer API.
async fn send_inventory_report(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    shown: Shown,
    Closed(body): Closed<SendReport>,
) -> Response {
    let peer = shown.map(|axum::Extension(peer)| peer);
    blocking(&served, move |api| {
        api.send_inventory_report(&actor, peer.as_deref(), body)
    })
    .await
}

/// `POST /host/v1/inventory-report/heartbeat`, on the Peer API.
async fn send_inventory_heartbeat(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    shown: Shown,
    Closed(body): Closed<SendHeartbeat>,
) -> Response {
    let peer = shown.map(|axum::Extension(peer)| peer);
    blocking(&served, move |api| {
        api.send_inventory_heartbeat(&actor, peer.as_deref(), body)
    })
    .await
}

/// What every Host serves about itself.
fn host_routes() -> Routes<Served> {
    Routes::new()
        .route("/host/v1/identity", get(identity))
        .route("/host/v1/identity/verify", post(verify_identity))
        .route("/host/v1/identity/rotate", post(rotate_identity))
        .route("/host/v1/identity/reset/plan", post(plan_identity_reset))
        .route("/host/v1/identity/reset/run", post(run_identity_reset))
        .route("/host/v1/authority/trust/plan", post(plan_authority_trust))
        .route("/host/v1/authority/trust/run", post(run_authority_trust))
        .route("/host/v1/ring-bindings", get(ring_bindings))
        .route("/host/v1/credentials", get(credentials))
        .route("/host/v1/keys", get(list_rings))
        .route("/host/v1/keys/bundle", get(key_bundle))
        .route("/host/v1/keys/{ring}", get(get_ring))
        .route("/host/v1/keys/{ring}/states", get(ring_key_states))
        .route("/host/v1/keys/{ring}/rotate", post(rotate_ring))
        .route("/host/v1/keys/{ring}/revoke/plan", post(plan_key_revoke))
        .route("/host/v1/keys/{ring}/revoke/run", post(run_key_revoke))
        .route("/host/v1/audit/{class}/records", get(audit_records))
        .route(
            "/host/v1/audit/{class}/checkpoints",
            get(audit_checkpoints).post(audit_checkpoint),
        )
        .route("/host/v1/audit/{class}/export", get(audit_export))
        // The stream reads (WP-5.7a); batches travel on the task transport (owner decision).
        .route("/host/v1/streams", get(streams_list))
        .route(
            "/host/v1/streams/{plane}/{stream_type}/frontier",
            get(stream_frontier),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/records",
            get(stream_records),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/signers",
            get(stream_signers),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/subscriptions",
            get(stream_subscriptions),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/gaps",
            get(stream_gaps),
        )
        .route(
            "/host/v1/streams/{plane}/{stream_type}/anchors",
            get(stream_anchors),
        )
        .route("/host/v1/plans", get(list_plans))
        .route("/host/v1/plans/{id}/approve", post(approve_plan))
        .route("/host/v1/status", get(status))
        .route("/host/v1/config/effective", get(effective_config))
        .route("/host/v1/backup/prepare", post(prepare_backup))
        .route("/host/v1/backup/finalize", post(finalize_backup))
        .route("/host/v1/backup/abort", post(abort_backup))
        .route("/host/v1/backups", get(list_backups))
        .route("/host/v1/gc/{job}/plan", post(plan_gc))
        .route("/host/v1/gc/{job}/run", post(run_gc))
}

/// What a Host with memberships serves of them.
fn membership_routes() -> Routes<ServedMemberships> {
    Routes::new()
        .route("/host/v1/sessions/hello", post(session_over_rest))
        .route("/host/v1/sessions/prove", post(session_over_rest))
        .route("/host/v1/members", get(list_members))
        .route(
            "/host/v1/members/grants",
            get(list_grants).post(create_grant),
        )
        .route("/host/v1/members/grants/{id}", get(get_grant))
        .route("/host/v1/members/grants/{id}/suspend", post(suspend_grant))
        .route("/host/v1/members/grants/{id}/resume", post(resume_grant))
        .route("/host/v1/members/grants/{id}/revoke", post(revoke_grant))
        .route("/host/v1/members/enroll", post(enroll_over_rest))
        .route("/host/v1/members/{id}", get(get_member))
        .route("/host/v1/members/{id}/verify", post(verify_member))
        .route("/host/v1/members/{id}/approve", post(approve_member))
        .route("/host/v1/members/{id}/reject", post(reject_member))
        .route("/host/v1/members/{id}/suspend", post(suspend_member))
        .route("/host/v1/members/{id}/resume", post(resume_member))
        .route("/host/v1/members/{id}/fence", post(fence_member))
        .route("/host/v1/imports/gaps/accept", post(accept_import_gaps))
        .route("/host/v1/members/{id}/record", post(change_member_record))
        .route("/host/v1/members/{id}/appraise", post(appraise_member))
        .route("/host/v1/members/{id}/sessions", get(member_sessions))
        .route(
            "/host/v1/tasks/{task}/session",
            post(task_session_over_rest),
        )
        .route(
            "/host/v1/members/{id}/revoke/plan",
            post(plan_member_revoke),
        )
        .route("/host/v1/members/{id}/revoke/run", post(run_member_revoke))
        .route(
            "/host/v1/memberships/control/replace",
            post(replace_control),
        )
        .route(
            "/host/v1/memberships/control/release",
            post(release_control),
        )
        .route("/host/v1/memberships/{id}/sync", post(sync_membership))
}

/// A closed JSON body: declared `application/json`, well formed, no member the shape does not
/// name. Anything else is `invalid_argument` in the shared shape; the one answer that stays the
/// framework's is the transport's body limit, a plain-text `413` from the `Surface`, which every
/// listener answers alike before any handler.
///
/// The media type is checked first and on purpose: a browser sends a `text/plain` POST cross-site
/// without a preflight, carrying the client certificate the listener authenticates with.
struct Closed<T>(T);

impl<T, S> FromRequest<S> for Closed<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
    Served: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Response> {
        let served = Served::from_ref(state);
        let refuse = |message: String| {
            served.refuse(&Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                message,
            )))
        };
        let json = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(refuse(
                "the body must be declared `Content-Type: application/json`".to_owned(),
            ));
        }
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(IntoResponse::into_response)?;
        serde_json::from_slice(&bytes)
            .map(Closed)
            .map_err(|error| refuse(format!("the body is not the request's shape: {error}")))
    }
}

fn answer<T: serde::Serialize>(
    served: &Served,
    status: StatusCode,
    result: Result<T, Refusal>,
) -> Response {
    match result {
        Ok(value) => (status, Json(value)).into_response(),
        Err(refusal) => served.refuse(&refusal),
    }
}

/// Peer sessions are never separate requests: refused whoever asks, before any body is read
/// (WP-2.3).
async fn session_over_rest(State(served): State<ServedMemberships>) -> Response {
    served.host.refuse(&served.memberships.session_over_rest())
}

async fn identity(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.identity(&actor)).await
}

async fn verify_identity(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Closed(verify): Closed<VerifyIdentity>,
) -> Response {
    awaited(&served, move |api| async move {
        api.verify_identity(&actor, verify).await
    })
    .await
}

async fn rotate_identity(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut rotate): Closed<RotateIdentity>,
) -> Response {
    rotate.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.rotate_identity(&actor, rotate).await
    })
    .await
}

async fn plan_identity_reset(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut plan): Closed<PlanIdentityReset>,
) -> Response {
    plan.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.plan_identity_reset(&actor, plan).await
    })
    .await
}

async fn run_identity_reset(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut run): Closed<RunIdentityReset>,
) -> Response {
    run.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.run_identity_reset(&actor, run).await
    })
    .await
}

async fn plan_authority_trust(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut plan): Closed<PlanAuthorityTrust>,
) -> Response {
    plan.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.plan_authority_trust(&actor, plan).await
    })
    .await
}

async fn run_authority_trust(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut run): Closed<RunAuthorityTrust>,
) -> Response {
    run.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.run_authority_trust(&actor, run).await
    })
    .await
}

async fn credentials(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.credentials(&actor)).await
}

async fn ring_bindings(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.ring_bindings(&actor)).await
}

async fn list_rings(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.rings(&actor)).await
}

async fn key_bundle(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let ([resource, frontier, cursor, limit], malformed) = read_query(
        query.as_deref(),
        ["resource", "frontier", "cursor", "limit"],
    );
    if let Some(malformed) = malformed {
        return refuse_query(
            &served,
            &actor,
            &[operations::KEYS_READ],
            resource.as_deref(),
            &malformed,
        );
    }
    let query = KeyBundleQuery {
        resource: resource.unwrap_or_default(),
        frontier,
        cursor,
        // A limit that is not a number is out of range, and refused as one.
        limit: limit.map(|text| text.parse().unwrap_or(0)),
    };
    blocking(&served, move |api| api.key_bundle(&actor, &query)).await
}

/// The numbers of a query, by name; one that does not read leaves a message the facade refuses
/// once the resource is admitted.
fn numbers<const N: usize>(
    names: [&str; N],
    values: [Option<String>; N],
    malformed: &mut Option<String>,
) -> [Option<u64>; N] {
    let mut read = [None; N];
    for (index, value) in values.into_iter().enumerate() {
        if let Some(text) = value {
            match text.parse::<u64>() {
                Ok(number) => read[index] = Some(number),
                Err(_) => {
                    malformed.get_or_insert_with(|| {
                        format!("`{}` is an unsigned integer", names[index])
                    });
                }
            }
        }
    }
    read
}

async fn streams_list(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.streams_list(&actor)).await
}

/// The query of a stream read: `resource`, and for `records` `producer`, `run`, `from` and
/// `limit`.
fn stream_query(query: Option<&str>) -> StreamQuery {
    let ([resource, producer, run, from, limit], mut malformed) =
        read_query(query, ["resource", "producer", "run", "from", "limit"]);
    let [from, limit] = numbers(["from", "limit"], [from, limit], &mut malformed);
    StreamQuery {
        resource: resource.unwrap_or_default(),
        producer,
        run,
        from,
        // A limit beyond 32 bits is out of range, and refused as one.
        limit: limit.map(|limit| u32::try_from(limit).unwrap_or(0)),
        malformed,
    }
}

async fn stream_frontier(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_frontier(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_records(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_records(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_signers(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_signers(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_subscriptions(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_subscriptions(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_gaps(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_gaps(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn stream_anchors(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((plane, stream_type)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = stream_query(query.as_deref());
    blocking(&served, move |api| {
        api.stream_anchors(&actor, &plane, &stream_type, &query)
    })
    .await
}

async fn audit_records(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(class): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let ([resource, from, to, cursor, limit], mut malformed) = read_query(
        query.as_deref(),
        ["resource", "from", "to", "cursor", "limit"],
    );
    let [from, to, limit] = numbers(["from", "to", "limit"], [from, to, limit], &mut malformed);
    let query = AuditQuery {
        resource: resource.unwrap_or_default(),
        from,
        to,
        cursor,
        // A limit beyond 32 bits is out of range, and refused as one.
        limit: limit.map(|limit| u32::try_from(limit).unwrap_or(0)),
        malformed,
    };
    blocking(&served, move |api| {
        api.audit_records(&actor, &class, &query)
    })
    .await
}

async fn audit_checkpoints(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(class): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let ([resource, period], malformed) = read_query(query.as_deref(), ["resource", "period"]);
    if let Some(malformed) = malformed {
        return refuse_query(
            &served,
            &actor,
            &[operations::AUDIT_READ],
            resource.as_deref(),
            &malformed,
        );
    }
    let query = AuditCheckpointQuery {
        resource: resource.unwrap_or_default(),
        period,
    };
    blocking(&served, move |api| {
        api.audit_checkpoints(&actor, &class, &query)
    })
    .await
}

async fn audit_checkpoint(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(class): Path<String>,
    Closed(request): Closed<AuditCheckpointRequest>,
) -> Response {
    blocking(&served, move |api| {
        api.audit_checkpoint(&actor, &class, &request)
    })
    .await
}

async fn audit_export(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(class): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let ([resource, frontier, cursor, limit], mut malformed) = read_query(
        query.as_deref(),
        ["resource", "frontier", "cursor", "limit"],
    );
    let [frontier, limit] = numbers(["frontier", "limit"], [frontier, limit], &mut malformed);
    let query = AuditExportQuery {
        resource: resource.unwrap_or_default(),
        frontier,
        cursor,
        limit: limit.map(|limit| u32::try_from(limit).unwrap_or(0)),
        malformed,
    };
    blocking(&served, move |api| api.audit_export(&actor, &class, &query)).await
}

async fn get_ring(State(served): State<Served>, Path(ring): Path<String>) -> Response {
    let read = served
        .pool
        .call(super::COMPONENT, &served.api, move |api| api.ring(&ring))
        .await;
    match read {
        Ok(view) => {
            let mut response = (StatusCode::OK, Json(&view)).into_response();
            if let Ok(value) = HeaderValue::from_str(&format!("max-age={}", view.cache_max_age)) {
                response.headers_mut().insert(header::CACHE_CONTROL, value);
            }
            response
        }
        Err(refusal) => served.refuse(&refusal),
    }
}

async fn ring_key_states(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(ring): Path<String>,
) -> Response {
    blocking(&served, move |api| api.ring_key_states(&actor, &ring)).await
}

async fn rotate_ring(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(ring): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut rotate): Closed<RotateRing>,
) -> Response {
    rotate.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.rotate_ring(&actor, &ring, rotate).await
    })
    .await
}

async fn plan_key_revoke(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(ring): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut plan): Closed<PlanKeyRevoke>,
) -> Response {
    plan.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.plan_key_revoke(&actor, &ring, plan).await
    })
    .await
}

async fn run_key_revoke(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(ring): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut run): Closed<RunKeyRevoke>,
) -> Response {
    run.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.run_key_revoke(&actor, &ring, run).await
    })
    .await
}

async fn list_grants(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let ([status, page_size, page_token], malformed) =
        read_query(query.as_deref(), ["status", "page_size", "page_token"]);
    let page_size = match page_size.as_deref().map(str::parse::<usize>).transpose() {
        Ok(size) => size,
        Err(_) => {
            return refuse_query(
                &served.host,
                &actor,
                &[operations::MEMBERSHIP_READ],
                None,
                "`page_size` is a number",
            );
        }
    };
    if let Some(malformed) = malformed {
        return refuse_query(
            &served.host,
            &actor,
            &[operations::MEMBERSHIP_READ],
            None,
            &malformed,
        );
    }
    on_memberships(&served, move |api| {
        api.grants(&actor, status.as_deref(), page_size, page_token.as_deref())
    })
    .await
}

async fn create_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut create): Closed<CreateGrant>,
) -> Response {
    create.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.create_grant(&actor, create).await
    })
    .await
}

async fn get_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    on_memberships(&served, move |api| api.grant(&actor, &id)).await
}

async fn change_grant(
    served: ServedMemberships,
    actor: Arc<permguard_core::authz::Actor>,
    id: String,
    change: permguard_host::membership::grants::GrantChange,
    idempotency: permguard_core::idempotency::Idempotency,
    mut request: ChangeGrant,
) -> Response {
    request.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.change_grant(&actor, &id, change, request).await
    })
    .await
}

async fn suspend_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(request): Closed<ChangeGrant>,
) -> Response {
    use permguard_host::membership::grants::GrantChange;
    change_grant(
        served,
        actor,
        id,
        GrantChange::Suspend,
        idempotency,
        request,
    )
    .await
}

async fn resume_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(request): Closed<ChangeGrant>,
) -> Response {
    use permguard_host::membership::grants::GrantChange;
    change_grant(served, actor, id, GrantChange::Resume, idempotency, request).await
}

async fn revoke_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(request): Closed<ChangeGrant>,
) -> Response {
    use permguard_host::membership::grants::GrantChange;
    change_grant(served, actor, id, GrantChange::Revoke, idempotency, request).await
}

/// An enrollment is never a request of its own: refused whoever asks, before any body is read.
async fn enroll_over_rest(State(served): State<ServedMemberships>) -> Response {
    served.host.refuse(&served.memberships.enroll_over_rest())
}

async fn task_session_over_rest(State(served): State<ServedMemberships>) -> Response {
    served
        .host
        .refuse(&served.memberships.task_session_over_rest())
}

async fn member_sessions(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    on_memberships(&served, move |api| api.member_sessions(&actor, &id)).await
}

async fn list_plans(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let ([status], malformed) = read_query(query.as_deref(), ["status"]);
    if let Some(malformed) = malformed {
        return refuse_query(
            &served,
            &actor,
            &[
                operations::GC_MANAGE,
                operations::IDENTITY_ADMIN,
                operations::KEYS_ADMIN,
                operations::MEMBERSHIP_ADMIN,
            ],
            None,
            &malformed,
        );
    }
    blocking(&served, move |api| api.plans(&actor, status.as_deref())).await
}

async fn approve_plan(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut approve): Closed<permguard_host_core::operations::host::ApprovePlan>,
) -> Response {
    approve.idempotency = idempotency;
    awaited(&served, move |api| async move {
        api.approve_plan(&actor, &id, approve).await
    })
    .await
}

/// Runs `call` on the facade off the async workers, in the listener's store pool (WP-7.8, req5
/// P8): every call that reads or writes a store, the backups' reading the whole volume among them.
/// A full pool sheds it, `overloaded` (503); a call that panicked is `internal`.
async fn blocking<T: serde::Serialize + Send + 'static>(
    served: &Served,
    call: impl FnOnce(&HostApi) -> Result<T, Refusal> + Send + 'static,
) -> Response {
    let answered = served.pool.call(super::COMPONENT, &served.api, call).await;
    answer(served, StatusCode::OK, answered)
}

/// [`blocking`] for a facade call that awaits between its store calls: it runs to its end on a
/// thread of the listener's store pool, so none of its store calls runs on an async worker.
async fn awaited<T, F, Fut>(served: &Served, call: F) -> Response
where
    T: serde::Serialize + Send + 'static,
    F: FnOnce(Arc<HostApi>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, Refusal>>,
{
    let answered = served
        .pool
        .call_to_end(super::COMPONENT, &served.api, call)
        .await;
    answer(served, StatusCode::OK, answered)
}

/// [`blocking`] on the memberships.
async fn on_memberships<T: serde::Serialize + Send + 'static>(
    served: &ServedMemberships,
    call: impl FnOnce(&MembershipsApi) -> Result<T, Refusal> + Send + 'static,
) -> Response {
    let answered = served
        .host
        .pool
        .call(super::COMPONENT, &served.memberships, call)
        .await;
    answer(&served.host, StatusCode::OK, answered)
}

/// [`awaited`] on the memberships.
async fn awaited_on_memberships<T, F, Fut>(served: &ServedMemberships, call: F) -> Response
where
    T: serde::Serialize + Send + 'static,
    F: FnOnce(Arc<MembershipsApi>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, Refusal>>,
{
    let answered = served
        .host
        .pool
        .call_to_end(super::COMPONENT, &served.memberships, call)
        .await;
    answer(&served.host, StatusCode::OK, answered)
}

/// `POST /host/v1/backup/prepare` (WP-7.8).
async fn prepare_backup(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Closed(prepare): Closed<permguard_host_core::operations::host::PrepareBackup>,
) -> Response {
    blocking(&served, move |api| api.prepare_backup(&actor, prepare)).await
}

async fn finalize_backup(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Closed(finalize): Closed<permguard_host_core::operations::host::FinalizeBackup>,
) -> Response {
    blocking(&served, move |api| api.finalize_backup(&actor, finalize)).await
}

async fn abort_backup(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Closed(abort): Closed<permguard_host_core::operations::host::AbortBackup>,
) -> Response {
    blocking(&served, move |api| api.abort_backup(&actor, abort)).await
}

async fn list_backups(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.list_backups(&actor)).await
}

/// `POST /host/v1/gc/{job}/plan` (WP-7.11b): the job's sweep is read off the async workers.
async fn plan_gc(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(job): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut plan): Closed<permguard_host_core::operations::host::PlanGc>,
) -> Response {
    plan.idempotency = idempotency;
    blocking(&served, move |api| api.plan_gc(&actor, &job, plan)).await
}

/// `POST /host/v1/gc/{job}/run` (WP-7.11b).
async fn run_gc(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(job): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut run): Closed<permguard_host_core::operations::host::RunGc>,
) -> Response {
    run.idempotency = idempotency;
    blocking(&served, move |api| api.run_gc(&actor, &job, run)).await
}

async fn list_members(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let ([status, page_size, page_token], malformed) =
        read_query(query.as_deref(), ["status", "page_size", "page_token"]);
    let Ok(page_size) = page_size.as_deref().map(str::parse::<usize>).transpose() else {
        return refuse_query(
            &served.host,
            &actor,
            &[operations::MEMBERSHIP_READ],
            None,
            "`page_size` is a number",
        );
    };
    if let Some(malformed) = malformed {
        return refuse_query(
            &served.host,
            &actor,
            &[operations::MEMBERSHIP_READ],
            None,
            &malformed,
        );
    }
    on_memberships(&served, move |api| {
        api.members(&actor, status.as_deref(), page_size, page_token.as_deref())
    })
    .await
}

async fn get_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    on_memberships(&served, move |api| api.member(&actor, &id)).await
}

async fn approve_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut approve): Closed<ApproveMember>,
) -> Response {
    approve.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.approve_member(&actor, &id, approve).await
    })
    .await
}

async fn reject_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.reject_member(&actor, &id, change).await
    })
    .await
}

async fn suspend_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.suspend_member(&actor, &id, change).await
    })
    .await
}

async fn resume_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.resume_member(&actor, &id, change).await
    })
    .await
}

async fn fence_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.fence_member(&actor, &id, change).await
    })
    .await
}

async fn accept_import_gaps(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut accept): Closed<permguard_host_core::operations::membership::AcceptImportGaps>,
) -> Response {
    accept.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.accept_import_gaps(&actor, accept).await
    })
    .await
}

async fn change_member_record(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMemberRecord>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.change_member_record(&actor, &id, change).await
    })
    .await
}

async fn appraise_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut appraise): Closed<AppraiseMember>,
) -> Response {
    appraise.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.appraise_member(&actor, &id, appraise).await
    })
    .await
}

async fn plan_member_revoke(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut plan): Closed<PlanMemberRevoke>,
) -> Response {
    plan.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.plan_member_revoke(&actor, &id, plan).await
    })
    .await
}

async fn run_member_revoke(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut run): Closed<RunMemberRevoke>,
) -> Response {
    run.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.run_member_revoke(&actor, &id, run).await
    })
    .await
}

async fn replace_control(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut replace): Closed<ReplaceControl>,
) -> Response {
    replace.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.replace_control(&actor, replace).await
    })
    .await
}

async fn release_control(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut release): Closed<ReleaseControl>,
) -> Response {
    release.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.release_control(&actor, release).await
    })
    .await
}

async fn sync_membership(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut sync): Closed<SyncMembership>,
) -> Response {
    sync.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.sync_membership(&actor, &id, sync).await
    })
    .await
}

async fn verify_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut verify): Closed<VerifyMember>,
) -> Response {
    verify.idempotency = idempotency;
    awaited_on_memberships(&served, move |api| async move {
        api.verify_member(&actor, &id, verify).await
    })
    .await
}

async fn status(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.status(&actor)).await
}

async fn effective_config(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    blocking(&served, move |api| api.effective_config(&actor)).await
}

/// The values of `names` in `query`, percent-decoded, and why the query is not one of them when
/// it is not: a parameter nobody declared, one given twice, one without a value or with an empty
/// one (BUG-0167, DEC-0019). The values read are kept beside the refusal, the first of a repeated
/// one, so the route still names the resource it authorizes on before it refuses.
fn query_members(query: Option<&str>, names: &[&str]) -> (Vec<Option<String>>, Option<String>) {
    let mut values: Vec<Option<String>> = vec![None; names.len()];
    let mut malformed = None;
    for pair in query.unwrap_or_default().split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((name, value)) = pair.split_once('=') else {
            malformed.get_or_insert_with(|| format!("`{}` has no value", percent_decode(pair)));
            continue;
        };
        let name = percent_decode(name);
        let Some(index) = names.iter().position(|wanted| *wanted == name) else {
            malformed.get_or_insert_with(|| {
                format!(
                    "`{name}` is not a parameter of this request: it takes {}",
                    names.join(", ")
                )
            });
            continue;
        };
        if values[index].is_some() {
            malformed.get_or_insert_with(|| format!("`{name}` is given more than once"));
            continue;
        }
        if value.is_empty() {
            malformed
                .get_or_insert_with(|| format!("`{name}` is empty: leave it out to mean none"));
            continue;
        }
        values[index] = Some(percent_decode(value));
    }
    (values, malformed)
}

/// [`query_members`] for `N` names.
fn read_query<const N: usize>(
    query: Option<&str>,
    names: [&str; N],
) -> ([Option<String>; N], Option<String>) {
    let (values, malformed) = query_members(query, &names);
    (
        <[Option<String>; N]>::try_from(values).unwrap_or_else(|_| std::array::from_fn(|_| None)),
        malformed,
    )
}

/// The answer to a query `refuse_query` found malformed: `invalid_argument`, but only to a
/// caller holding one of `operations` on the route's resource (`resource` when the query named
/// a well-formed one, the Host otherwise); anyone else is refused as the route refuses them, and
/// learns nothing of what the query said.
fn refuse_query(
    served: &Served,
    actor: &permguard_core::authz::Actor,
    operations: &[&str],
    resource: Option<&str>,
    malformed: &str,
) -> Response {
    let resource = resource
        .and_then(|resource| permguard_core::authz::Resource::parse(resource).ok())
        .unwrap_or_else(permguard_core::authz::Resource::host);
    served.refuse(
        &served
            .api
            .refuse_query(actor, operations, &resource, malformed),
    )
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escaped = bytes[index] == b'%'
            && index + 2 < bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit();
        if escaped {
            let pair = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("00");
            decoded.push(u8::from_str_radix(pair, 16).unwrap_or(b'%'));
            index += 3;
            continue;
        }
        decoded.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

// Roles, local users and identity providers (WP-8.1).

#[cfg(test)]
mod tests {
    #[test]
    fn query_members_decode_and_refuse_what_is_not_one_of_them() {
        let (values, malformed) = super::query_members(
            Some("selector=plane%2Fcontrol%2F*&principal=spiffe%3A%2F%2Facme%2Fa"),
            &["principal", "selector"],
        );
        assert_eq!(malformed, None);
        assert_eq!(values[0].as_deref(), Some("spiffe://acme/a"));
        assert_eq!(values[1].as_deref(), Some("plane/control/*"));
        assert_eq!(
            super::query_members(Some(""), &["principal"]),
            (vec![None], None),
            "an absent parameter is absent"
        );
        assert_eq!(
            super::percent_decode("a+b%2"),
            "a b%2",
            "a dangling escape is kept as written"
        );
        assert_eq!(super::percent_decode("%zz"), "%zz");
        assert_eq!(super::percent_decode("%41%4a"), "AJ");
        // BUG-0167: unknown, repeated, empty and valueless parameters are refused by name.
        for (query, said) in [
            ("principal=a&other=1", "`other` is not a parameter"),
            (
                "principal=a&principal=b",
                "`principal` is given more than once",
            ),
            ("principal=&selector=x", "`principal` is empty"),
            ("principal", "`principal` has no value"),
        ] {
            let (_, refused) = super::query_members(Some(query), &["principal", "selector"]);
            let Some(refused) = refused else {
                panic!("{query} was read as well formed");
            };
            assert!(refused.contains(said), "{query}: {refused}");
        }
    }
}
