// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a Host on its two APIs: both transports answer the same vectors through one
//! facade, a retried mutation returns its stored result on each, each answer is what `contracts/`
//! states, nobody asks without a grant, and the channel between two Hosts is the Peer API's.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use permguard_conformance::contracts::membership_v1;
use permguard_conformance::parity::{Outcome, assert_parity, serve};
use permguard_core::Disclosure;
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;
use permguard_host::api::sessions::PeerSessions;
use permguard_host::blocking::{Blocking, Store};
use permguard_host_core::storage::volume::Volume;
use permguard_server::host_api::{self, Served};
use permguard_server::plane::Routes;
use permguard_server::plane::admission::{Stated, admitted};
use permguard_transport::ActorLayer;
use serde_json::{Value, json};
use tower::ServiceExt as _;

#[path = "../../permguard-server/tests/support/operations.rs"]
mod support;

use support::{
    ADMIN, Bearers, MINTED, Open, STRANGER, Transport, Walked, grpc_status_as, grpc_status_at,
    host_with, member, reduced_grpc, reduced_http, walk,
};

/// The memberships of a Host, and the volume it keeps its stores on.
fn facade_on(tag: &str) -> (Arc<MembershipsApi>, PathBuf) {
    let mut memberships = None;
    let (_, root) = host_with(tag, |volume, api| {
        vec![memberships.insert(memberships_of(volume, api)).answers()]
    });
    (memberships.expect("the Host has memberships"), root)
}

fn facade(tag: &str) -> Arc<MembershipsApi> {
    facade_on(tag).0
}

/// The memberships of the Host of `api`, of one space and with nobody yet.
fn memberships_of(volume: &Volume, api: &Arc<HostApi>) -> Arc<MembershipsApi> {
    let members = permguard_host::membership::Store::open(
        volume,
        permguard_host::membership::sides::testing::SPACE,
        Arc::new(permguard_host::membership::contracts::testing::known()),
    )
    .expect("the memberships open");
    let sides = vec![Arc::new(permguard_host::api::members::MembershipService {
        space: permguard_host::membership::sides::testing::space(),
        control: None,
        store: members,
        contracts: Arc::new(permguard_host::membership::contracts::testing::known()),
        connector: None,
        appraisal: permguard_host::membership::appraisal::Appraisal::default(),
        live: Arc::default(),
        shipping: None,
        importing: None,
    })];
    Arc::new(MembershipsApi::new(
        permguard_host::api::PartApi::over(Arc::clone(api)),
        sides,
        PeerSessions::none(),
    ))
}

/// What the routes of `store`'s listener over `api` read.
fn served(api: &Arc<HostApi>, store: Store) -> Served {
    Served::new(
        Arc::clone(api),
        Disclosure::Minimal,
        permguard_host::blocking::for_tests(store),
    )
}

/// The Operations API of a Host with the memberships `api`, their blocking calls in `pool`.
fn operations_in(api: &Arc<MembershipsApi>, pool: Blocking) -> Routes {
    let served = Served::new(Arc::clone(api.host()), Disclosure::Minimal, pool);
    host_api::routes(&served).beside(permguard_membership_server::routes(
        &served,
        Arc::clone(api),
    ))
}

fn operations(api: &Arc<MembershipsApi>) -> Routes {
    operations_in(
        api,
        permguard_host::blocking::for_tests(Store::OperationsApi),
    )
}

/// The Peer API of a Host with the memberships `api`.
fn peer(api: &Arc<MembershipsApi>) -> Routes {
    let served = served(api.host(), Store::PeerApi);
    host_api::peer_routes(&served).beside(permguard_membership_server::peer_routes(
        &served,
        Arc::clone(api),
    ))
}

/// `routes` behind the authentication boundary, as a listener serves them.
fn behind(routes: Routes) -> axum::Router {
    routes
        .into_router()
        .layer(ActorLayer::new(Arc::new(Bearers)))
}

impl Transport {
    async fn memberships(
        &self,
    ) -> membership_v1::membership_service_client::MembershipServiceClient<tonic::transport::Channel>
    {
        membership_v1::membership_service_client::MembershipServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    fn task() -> (Value, membership_v1::MembershipTask) {
        let limits = membership_v1::TaskLimits {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 86_400,
        };
        (
            json!({
                "task_id": "decisions",
                "type": "decisions.ship",
                "selector": "plane/data/*",
                "resource_types": ["decision"],
                "required": true,
                "limits": {
                    "max_body_bytes": limits.max_body_bytes,
                    "max_concurrency": limits.max_concurrency,
                    "max_rate_per_minute": limits.max_rate_per_minute,
                    "max_batch_records": limits.max_batch_records,
                    "retention_seconds": limits.retention_seconds,
                },
            }),
            membership_v1::MembershipTask {
                task_id: "decisions".to_owned(),
                r#type: "decisions.ship".to_owned(),
                selector: "plane/data/*".to_owned(),
                resource_types: vec!["decision".to_owned()],
                required: true,
                limits: Some(limits),
                ..Default::default()
            },
        )
    }

    async fn grants(
        &self,
    ) -> membership_v1::grant_service_client::GrantServiceClient<tonic::transport::Channel> {
        membership_v1::grant_service_client::GrantServiceClient::connect(format!(
            "http://{}",
            self.grpc_url()
        ))
        .await
        .expect("the gRPC endpoint answers")
    }

    async fn create_grant(&self, who: Option<&str>, request_id: &str) -> Outcome {
        let (rest, grpc) = Self::task();
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    "/host/v1/members/grants",
                    who,
                    request_id,
                    Some(json!({
                        "prefix": "permguard://cluster.local/global/local-region/platform/data-plane/",
                        "selector": "plane/data/*",
                        "tasks": [rest],
                        "approval": "manual",
                        "min_assurance": "production" })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.grants()
                    .await
                    .create_grant(Self::grpc_request(
                        who,
                        membership_v1::CreateGrantRequest {
                            idempotency_key: request_id.to_owned(),
                            prefix: "permguard://cluster.local/global/local-region/platform/data-plane/"
                                .to_owned(),
                            selector: "plane/data/*".to_owned(),
                            tasks: vec![grpc],
                            approval: "manual".to_owned(),
                            min_assurance: Some("production".to_owned()),
                            ..Default::default()
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn list_grants(&self, who: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => self.rest("GET", "/host/v1/members/grants", who, None).await,
            Self::Grpc(_) => reduced_grpc(
                self.grants()
                    .await
                    .list_grants(Self::grpc_request(
                        who,
                        membership_v1::ListGrantsRequest::default(),
                    ))
                    .await,
            ),
        }
    }

    async fn revoke_grant(&self, who: Option<&str>, id: &str, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/grants/{id}/revoke"),
                    who,
                    request_id,
                    Some(json!({})),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.grants()
                    .await
                    .revoke_grant(Self::grpc_request(
                        who,
                        membership_v1::GrantChangeRequest {
                            grant_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn list_members(&self, who: Option<&str>, status: Option<&str>) -> Outcome {
        match self {
            Self::Rest(_) => {
                let path = status.map_or_else(
                    || "/host/v1/members".to_owned(),
                    |status| format!("/host/v1/members?status={status}"),
                );
                self.rest("GET", &path, who, None).await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .list_members(Self::grpc_request(
                        who,
                        membership_v1::ListMembersRequest {
                            status: status.unwrap_or_default().to_owned(),
                            ..Default::default()
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn get_member(&self, who: Option<&str>, id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("GET", &format!("/host/v1/members/{id}"), who, None)
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .get_member(Self::grpc_request(
                        who,
                        membership_v1::GetMemberRequest {
                            membership_id: id.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    async fn suspend_member(&self, who: Option<&str>, id: &str, request_id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/{id}/suspend"),
                    who,
                    request_id,
                    Some(json!({ "expected_revision": 1 })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .suspend_member(Self::grpc_request(
                        who,
                        membership_v1::SuspendMemberRequest {
                            membership_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: 1,
                            reason: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    /// The open task sessions of a membership (WP-4.3).
    async fn member_sessions(&self, who: Option<&str>, id: &str) -> Outcome {
        match self {
            Self::Rest(_) => {
                self.rest("GET", &format!("/host/v1/members/{id}/sessions"), who, None)
                    .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .list_member_sessions(Self::grpc_request(
                        who,
                        membership_v1::ListMemberSessionsRequest {
                            membership_id: id.to_owned(),
                        },
                    ))
                    .await,
            ),
        }
    }

    /// An approval bringing one operator approval and one piece of evidence (WP-4.2): the two
    /// transports decode the offer alike, base64url on REST and raw bytes on gRPC.
    async fn approve_member_assured(
        &self,
        who: Option<&str>,
        id: &str,
        request_id: &str,
    ) -> Outcome {
        use base64::Engine as _;
        let control = permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL;
        let evidence = vec![0xEE_u8; 40];
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/{id}/approve"),
                    who,
                    request_id,
                    Some(json!({
                        "expected_revision": 1,
                        "assurance": {
                            "approvals": [{
                                "control": control,
                                "reason": "dual control witnessed",
                                "expires_at": "2099-01-01T00:00:00Z" }],
                            "evidence": [{
                                "verifier": "tpm-quote",
                                "evidence": base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .encode(&evidence) }] } })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .approve_member(Self::grpc_request(
                        who,
                        membership_v1::ApproveMemberRequest {
                            membership_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: 1,
                            narrow: None,
                            lease_policy: None,
                            assurance: Some(membership_v1::AssuranceOffer {
                                approvals: vec![membership_v1::OperatorApproval {
                                    control: control.to_owned(),
                                    reason: "dual control witnessed".to_owned(),
                                    expires_at: "2099-01-01T00:00:00Z".to_owned(),
                                }],
                                evidence: vec![membership_v1::AttestationEvidence {
                                    verifier: "tpm-quote".to_owned(),
                                    evidence,
                                }],
                            }),
                            groups: None,
                            name: None,
                        },
                    ))
                    .await,
            ),
        }
    }

    /// An appraisal renewing a binding with one operator approval of `control` (WP-4.2).
    async fn appraise_member(
        &self,
        who: Option<&str>,
        id: &str,
        request_id: &str,
        control: &str,
    ) -> Outcome {
        let expires_at = "2099-01-01T00:00:00Z";
        let reason = "dual control witnessed";
        match self {
            Self::Rest(_) => {
                self.rest_keyed(
                    "POST",
                    &format!("/host/v1/members/{id}/appraise"),
                    who,
                    request_id,
                    Some(json!({
                        "expected_revision": 1,
                        "approvals": [{
                            "control": control,
                            "reason": reason,
                            "expires_at": expires_at }] })),
                )
                .await
            }
            Self::Grpc(_) => reduced_grpc(
                self.memberships()
                    .await
                    .appraise_member(Self::grpc_request(
                        who,
                        membership_v1::AppraiseMemberRequest {
                            membership_id: id.to_owned(),
                            idempotency_key: request_id.to_owned(),
                            expected_revision: 1,
                            approvals: vec![membership_v1::OperatorApproval {
                                control: control.to_owned(),
                                reason: reason.to_owned(),
                                expires_at: expires_at.to_owned(),
                            }],
                            evidence: Vec::new(),
                            revoke: None,
                        },
                    ))
                    .await,
            ),
        }
    }
}

/// Every step of the script, named, with what this transport answered. The retried mutations are
/// compared with their first answers here, unmasked: the replay window returns what was stored,
/// operation id included.
async fn script(transport: &Transport) -> Vec<(&'static str, Outcome)> {
    let admin = Some(ADMIN);
    let mut steps = Vec::new();
    // What a Host answers before any peer enrolled (WP-4.1).
    steps.push((
        "list the memberships",
        transport.list_members(admin, None).await,
    ));
    steps.push((
        "list the memberships of an unknown status",
        transport.list_members(admin, Some("gone")).await,
    ));
    steps.push((
        "list the grants as a stranger",
        transport.list_grants(Some(STRANGER)).await,
    ));
    let granted = transport.create_grant(admin, "g1").await;
    steps.push(("make a grant", granted.clone()));
    steps.push((
        "make it again under the same request id",
        transport.create_grant(admin, "g1").await,
    ));
    steps.push(("list the grants", transport.list_grants(admin).await));
    let grant_id = member(&granted, &["grant", "grant_id"]).to_owned();
    let revoked = transport.revoke_grant(admin, &grant_id, "r1").await;
    let retried = transport.revoke_grant(admin, &grant_id, "r1").await;
    assert_eq!(
        retried, revoked,
        "a retried revocation returns the stored answer"
    );
    steps.push(("revoke the grant", revoked));
    steps.push((
        "revoke an unknown grant",
        transport
            .revoke_grant(admin, "0190a5c3-0000-7000-8000-000000000011", "r2")
            .await,
    ));
    steps.push((
        "read an unknown membership",
        transport
            .get_member(admin, "0190a5c3-0000-7000-8000-000000000022")
            .await,
    ));
    steps.push((
        "read a malformed membership id",
        transport.get_member(admin, "not-an-id").await,
    ));
    steps.push((
        "suspend an unknown membership",
        transport
            .suspend_member(admin, "0190a5c3-0000-7000-8000-000000000022", "s1")
            .await,
    ));
    steps.push((
        "list the sessions of an unknown membership",
        transport
            .member_sessions(admin, "0190a5c3-0000-7000-8000-000000000022")
            .await,
    ));
    steps.push((
        "list sessions as a stranger",
        transport
            .member_sessions(Some(STRANGER), "0190a5c3-0000-7000-8000-000000000022")
            .await,
    ));
    steps.push((
        "approve an unknown membership bringing an approval and evidence",
        transport
            .approve_member_assured(admin, "0190a5c3-0000-7000-8000-000000000022", "ap1")
            .await,
    ));
    steps.push((
        "appraise an unknown membership",
        transport
            .appraise_member(
                admin,
                "0190a5c3-0000-7000-8000-000000000022",
                "a1",
                permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL,
            )
            .await,
    ));
    steps.push((
        "appraise with an approval of no control",
        transport
            .appraise_member(
                admin,
                "0190a5c3-0000-7000-8000-000000000022",
                "a2",
                "custody.magic",
            )
            .await,
    ));

    // A backup holds every mutation of the Host (WP-7.8), theirs among them.
    transport.prepare_backup(admin).await;
    steps.push((
        "grant under the barrier",
        transport.create_grant(admin, "barrier").await,
    ));
    steps
}

/// The vectors of the common envelope: the same script, once per transport, every step the same
/// outcome. Each transport has its own facade, since a mutation mints what cannot be shared.
#[tokio::test(flavor = "multi_thread")]
async fn both_transports_answer_the_same_vectors_and_replay_the_same_mutations() {
    let rest = Transport::Rest(behind(operations(&facade("vectors-rest"))));
    let served = serve(
        axum::Router::new(),
        behind(operations(&facade("vectors-grpc"))).into(),
    );
    let grpc = Transport::Grpc(served.grpc);

    let over_rest = script(&rest).await;
    let over_grpc = script(&grpc).await;
    assert_eq!(over_rest.len(), over_grpc.len());
    for ((case, rest), (_, grpc)) in over_rest.into_iter().zip(over_grpc) {
        assert_parity(case, rest.masked(MINTED), grpc.masked(MINTED));
    }
}

/// The schema of `membership.json` each answered step of the script conforms to.
fn schema_of(case: &str) -> &'static str {
    match case {
        "list the memberships" => "Members",
        "make a grant" | "make it again under the same request id" | "revoke the grant" => {
            "GrantChanged"
        }
        "list the grants" => "Grants",
        other => panic!("`{other}` answered and names no schema"),
    }
}

/// Every REST answer of the script is an instance of its schema: the document describes the wire,
/// not a wish.
#[tokio::test]
async fn every_rest_answer_conforms_to_the_memberships_document() {
    let rest = Transport::Rest(behind(operations(&facade("schemas"))));
    let document = permguard_conformance::schema::Document::load("membership.json");
    let mut answered = 0;
    for (case, outcome) in script(&rest).await {
        if let Outcome::Answered(value) = &outcome {
            document.check_json(schema_of(case), value);
            answered += 1;
        }
    }
    assert_eq!(answered, 5, "the answers that were checked");
}

/// The refusals the script expects, by step: a vector whose class or code drifts fails here, before
/// parity could pass with two identical mistakes.
#[tokio::test]
async fn the_rest_vectors_refuse_with_the_contract_codes() {
    use permguard_core::codes::{common, host};

    let rest = Transport::Rest(behind(operations(&facade("codes"))));
    let steps = script(&rest).await;
    let refused = |case: &str| -> (String, String) {
        match steps.iter().find(|(name, _)| *name == case) {
            Some((_, Outcome::Refused { class, code })) => (class.clone(), code.clone()),
            other => panic!("`{case}` was not refused: {other:?}"),
        }
    };
    assert_eq!(
        refused("grant under the barrier"),
        ("unavailable".to_owned(), common::UNAVAILABLE.to_owned())
    );
    for (case, class, code) in [
        (
            "list the memberships of an unknown status",
            "validation",
            common::INVALID_ARGUMENT,
        ),
        ("revoke an unknown grant", "not_found", host::GRANT_UNKNOWN),
        (
            "read an unknown membership",
            "not_found",
            host::MEMBERSHIP_UNKNOWN,
        ),
        (
            "read a malformed membership id",
            "validation",
            common::INVALID_ARGUMENT,
        ),
        (
            "suspend an unknown membership",
            "not_found",
            host::MEMBERSHIP_UNKNOWN,
        ),
    ] {
        assert_eq!(refused(case), (class.to_owned(), code.to_owned()), "{case}");
    }
    assert_eq!(
        refused("list the grants as a stranger"),
        (String::new(), common::FORBIDDEN.to_owned())
    );
    // An enrollment is never a request of its own.
    let Transport::Rest(router) = &rest else {
        unreachable!("the REST transport")
    };
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/host/v1/members/enroll")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .expect("a request"),
        )
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("reads")
        .to_bytes();
    assert_eq!(
        reduced_http(StatusCode::SERVICE_UNAVAILABLE, &body),
        Outcome::Refused {
            class: "unavailable".to_owned(),
            code: host::PEER_SESSIONS_UNSERVEABLE.to_owned(),
        }
    );
    // Nor is a task session (WP-4.3): it runs on the PeerChannel, opened by its lease request.
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/host/v1/tasks/decisions/session")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .expect("a request"),
        )
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("reads")
        .to_bytes();
    assert_eq!(
        reduced_http(StatusCode::SERVICE_UNAVAILABLE, &body),
        Outcome::Refused {
            class: "unavailable".to_owned(),
            code: host::PEER_SESSIONS_UNSERVEABLE.to_owned(),
        }
    );
}

/// The routes a caller reaches without a grant of its own, each with why.
const OPEN_ROUTES: &[(&str, Open, &str)] = &[
    (
        "POST /host/v1/sessions/hello",
        Open::RefusedToEveryone,
        "a peer session runs on the peer channel only (WP-2.3)",
    ),
    (
        "POST /host/v1/sessions/prove",
        Open::RefusedToEveryone,
        "a peer session runs on the peer channel only (WP-2.3)",
    ),
    (
        "POST /host/v1/members/enroll",
        Open::RefusedToEveryone,
        "an enrollment runs inside a proven peer session (WP-4.1)",
    ),
    (
        "POST /host/v1/tasks/{task}/session",
        Open::RefusedToEveryone,
        "a task session runs inside a proven peer session (WP-4.3)",
    ),
    (
        "permguard.membership.v1.PeerSessionService/PeerChannel",
        Open::RefusedToEveryone,
        "the peer channel proves the peer Host itself, on a listener that serves it (WP-2.3)",
    ),
];

/// G5 (WP-8.1): every route of the memberships, REST from `membership.json` and gRPC from
/// `membership.proto`, served beside the Host's own behind the authentication boundary. Nobody is
/// refused `401` (`UNAUTHENTICATED`), a principal without a grant `403` (`PERMISSION_DENIED`), and
/// the administrator is never refused for who it is. A route added without authorizing fails here,
/// unless `OPEN_ROUTES` says why it is open.
#[tokio::test(flavor = "multi_thread")]
async fn every_route_on_both_bindings_refuses_nobody_and_strangers_and_admits_the_administrator() {
    let (walked, rpcs) = walk(
        &behind(operations(&facade("walk"))),
        &behind(peer(&facade("walk-peer"))),
        &Walked {
            documents: &["membership.json"],
            protos: &[(
                "permguard.membership.v1",
                "proto/permguard/membership/v1/membership.proto",
            )],
            open: OPEN_ROUTES,
            outside: &[],
            on_the_peer_api: &[],
        },
    )
    .await;
    assert_eq!(
        (walked, rpcs),
        (28, 25),
        "the routes and the methods walked"
    );
}

/// BUG-0167: a read of the memberships refuses an empty parameter as `invalid_argument`, to a caller
/// holding its grant only; nobody and strangers are refused as the route refuses them, before
/// anything of the query is read.
#[tokio::test]
async fn a_malformed_query_is_invalid_to_the_admitted_and_denied_to_everyone_else() {
    let router = behind(operations(&facade("malformed-query")));
    for (path, who, expected) in [
        ("/host/v1/members?status=", Some(ADMIN), 400),
        ("/host/v1/members?status=", None, 401),
        ("/host/v1/members?status=", Some(STRANGER), 403),
        // Absent, it keeps its meaning.
        ("/host/v1/members", Some(ADMIN), 200),
    ] {
        let mut asked = Request::builder().uri(path);
        if let Some(who) = who {
            asked = asked.header("authorization", format!("Bearer {who}"));
        }
        let response = router
            .clone()
            .oneshot(asked.body(axum::body::Body::empty()).expect("a request"))
            .await
            .expect("answered");
        assert_eq!(response.status().as_u16(), expected, "{path} as {who:?}");
        if expected == 400 {
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("reads")
                .to_bytes();
            let answer: Value = serde_json::from_slice(&bytes).expect("a JSON body");
            assert_eq!(answer["code"], "invalid_argument", "{answer}");
        }
    }
}

/// The Host's two APIs (`req1-iam-community.md` APIs): the PeerChannel, on which membership
/// requests, joins and task sessions run, is the Peer API's and `UNIMPLEMENTED` on the Operations
/// API, which says where it is; the operators' calls are not on the Peer API.
#[tokio::test]
async fn the_peer_channel_is_the_peer_apis_and_the_operations_are_not() {
    let unimplemented = Some("12".to_owned());
    let api = facade("two-apis");
    let behind_no_rules = |routes: Routes| {
        routes
            .into_router()
            .layer(ActorLayer::new(Arc::new(permguard_core::authz::NoRules)))
    };
    let (operations, peer) = (
        behind_no_rules(operations(&api)),
        behind_no_rules(peer(&api)),
    );
    let channel = permguard_membership::channel::CHANNEL_PATH;
    assert_eq!(
        grpc_status_at(operations.clone(), channel).await,
        unimplemented
    );
    // It answers on the Peer API: its handshake asks a peer session of it.
    assert_ne!(grpc_status_at(peer.clone(), channel).await, unimplemented);
    for method in [
        "MembershipService/ListMembers",
        "MembershipService/VerifyIdentity",
        "GrantService/ListGrants",
    ] {
        let path = format!("/permguard.membership.v1.{method}");
        assert_eq!(
            grpc_status_at(peer.clone(), &path).await,
            unimplemented,
            "{method}"
        );
        assert_ne!(
            grpc_status_at(operations.clone(), &path).await,
            unimplemented,
            "{method} is the Operations API's"
        );
    }
}

/// D-040, D-044: the memberships are on the two APIs of a Host a Plane brought them to, each route
/// stated by their own contract, and on no other.
#[tokio::test]
async fn the_two_apis_serve_the_memberships_with_their_surface_alone() {
    let surface = permguard_membership_server::surface();
    for brought in [false, true] {
        let api = facade(&format!("memberships-brought-{brought}"));
        let (operations, peer, contracts) = if brought {
            (operations(&api), peer(&api), surface.contracts())
        } else {
            (
                host_api::routes(&served(api.host(), Store::OperationsApi)),
                host_api::peer_routes(&served(api.host(), Store::PeerApi)),
                Vec::new(),
            )
        };
        let as_the_listener_does = |routes: Routes, name: &str| {
            let stated = Stated::of_the_host(contracts.clone()).expect("the contracts read");
            admitted(
                routes,
                name,
                &stated,
                Arc::clone(api.host().authorization()) as _,
            )
            .expect("the contracts state every route")
            .layer(ActorLayer::new(Arc::new(Bearers)))
        };
        let operations = as_the_listener_does(operations, "Operations API");
        let peer = as_the_listener_does(peer, "Peer API");

        for (method, path, there) in [
            ("GET", "/host/v1/members", 200),
            ("GET", "/host/v1/members/grants", 200),
            // No body, so it is asked nothing it can answer.
            ("POST", "/host/v1/identity/verify", 400),
        ] {
            let asked = Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {ADMIN}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::empty())
                .expect("a request");
            let answered = operations.clone().oneshot(asked).await.expect("answered");
            let expected = if brought { there } else { 404 };
            assert_eq!(answered.status().as_u16(), expected, "{path}, {brought}");
        }
        for (router, service, there) in [
            (&operations, "MembershipService/ListMembers", true),
            (&operations, "GrantService/ListGrants", true),
            // The Peer API's, whatever the Host has.
            (&operations, "PeerSessionService/PeerChannel", false),
            (&peer, "PeerSessionService/PeerChannel", true),
        ] {
            let path = format!("/permguard.membership.v1.{service}");
            let answered = grpc_status_as(router.clone(), &path, Some(ADMIN)).await;
            assert_eq!(
                answered.as_deref() != Some("12"),
                brought && there,
                "{service}, {brought}: {answered:?}"
            );
        }
    }
}

/// D-040: without the memberships no operation of theirs is there, whichever it is: what the Host's
/// API serves only with them is every route below their resources and the services of their gRPC
/// package, and each of those is answered as one that does not exist, to the administrator.
#[tokio::test]
async fn a_host_without_the_memberships_serves_no_operation_of_theirs() {
    use permguard_server::plane::routes::Served;

    let of_theirs = |served: &Served| match served {
        Served::Route(_, path) => {
            path == "/host/v1/identity/verify"
                || path
                    .strip_prefix("/host/v1/")
                    .and_then(|rest| rest.split('/').next())
                    .is_some_and(|resource| {
                        ["members", "memberships", "imports", "tasks", "sessions"]
                            .contains(&resource)
                    })
        }
        Served::Service(name) => name.starts_with("permguard.membership.v1."),
    };
    let api = facade("memberships-there");
    let with = operations(&api);
    let without = host_api::routes(&served(api.host(), Store::OperationsApi));
    let left: Vec<&Served> = without
        .served()
        .iter()
        .filter(|one| of_theirs(one))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let theirs: Vec<&Served> = with
        .served()
        .iter()
        .filter(|one| !without.served().contains(one))
        .collect();
    assert!(theirs.iter().all(|one| of_theirs(one)), "{theirs:?}");

    let router = behind(without);
    let mut walked = 0;
    let mut services = Vec::new();
    for served in theirs {
        let (method, path) = match served {
            Served::Route(method, path) => (method, path),
            Served::Service(name) => {
                services.push(*name);
                continue;
            }
        };
        let named: Vec<&str> = path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "one"
                } else {
                    segment
                }
            })
            .collect();
        let request = Request::builder()
            .method(method.clone())
            .uri(named.join("/"))
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .expect("a request");
        let answered = router.clone().oneshot(request).await.expect("answered");
        assert_eq!(answered.status(), StatusCode::NOT_FOUND, "{method} {path}");
        walked += 1;
    }
    assert_eq!(walked, 28, "the routes of the memberships");

    services.sort_unstable();
    assert_eq!(
        services,
        [
            "permguard.membership.v1.GrantService",
            "permguard.membership.v1.MembershipService",
            "permguard.membership.v1.PeerSessionService"
        ]
    );
    let contract =
        include_str!("../../../contracts/proto/permguard/membership/v1/membership.proto");
    for service in services {
        let name = service.rsplit('.').next().expect("its name");
        let (_, stated) = contract
            .split_once(&format!("service {name} {{"))
            .expect("the contract states it");
        let (stated, _) = stated.split_once("\n}").expect("its end");
        let methods: Vec<&str> = stated
            .lines()
            .filter_map(|line| line.trim().strip_prefix("rpc ")?.split('(').next())
            .collect();
        assert!(!methods.is_empty(), "{service}");
        for method in methods {
            let path = format!("/{service}/{method}");
            let answered = grpc_status_as(router.clone(), &path, Some(ADMIN)).await;
            assert_eq!(answered.as_deref(), Some("12"), "{path}");
        }
    }
}

/// req5 P8: behind a slow disk, every flush of the volume taking a second and a half, grant
/// creations of the Operations API, as many at once as its store pool holds and more than the
/// runtime's workers, hold threads of the pool and never a worker; one more is refused at once,
/// `overloaded` (503), and each held one is answered once its store calls return.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_store_holds_the_operations_api_pool_and_never_the_workers() {
    const SLOW: std::time::Duration = std::time::Duration::from_millis(1500);
    let (api, root) = facade_on("slow-store");
    let pool = permguard_host::blocking::Blocking::store(
        permguard_host::blocking::Store::OperationsApi,
        3,
        permguard_core::Metrics::none(),
    );
    let router = behind(operations_in(&api, pool.clone()));
    let _slow = permguard_core::fault::inject(
        &root,
        permguard_core::fault::Fault::SlowFsync { delay: SLOW },
    );
    let next = std::sync::atomic::AtomicUsize::new(0);
    permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
        &pool,
        SLOW,
        permguard_core::limits::OVERLOADED,
        || {
            let key = format!(
                "slow-store-{}",
                next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let router = router.clone();
            async move {
                let (task, _) = Transport::task();
                let request = Request::builder()
                    .method("POST")
                    .uri("/host/v1/members/grants")
                    .header("authorization", format!("Bearer {ADMIN}"))
                    .header("content-type", "application/json")
                    .header("idempotency-key", key)
                    .body(axum::body::Body::from(
                        json!({
                            "prefix": "permguard://cluster.local/global/local-region/platform/data-plane/",
                            "selector": "plane/data/*",
                            "tasks": [task],
                            "approval": "manual",
                            "min_assurance": "production",
                        })
                        .to_string(),
                    ))
                    .expect("a request");
                let response = router.oneshot(request).await.expect("answered");
                let status = response.status().as_u16();
                let body = response
                    .into_body()
                    .collect()
                    .await
                    .expect("reads")
                    .to_bytes()
                    .to_vec();
                (status, body)
            }
        },
    )
    .await;
}
