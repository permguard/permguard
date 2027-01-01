// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `TenantFenceService` and `/catalog/v1/tenants/{tenant}/fence` (`req1-iam-community.md`,
//! Tenants): routes and extraction, the domain being [`permguard_control_plane::fences`].

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tonic::Status;

use permguard_control_plane::fences::{Approval, Changed, FenceRecord, HeldPlan, ManagementAnswer};
use permguard_core::fence::{Barrier, FenceState};
use permguard_core::identifier::Tenant;
use permguard_core::{ApiError, ErrorClass, Refusal, codes};
use permguard_server::plane::routes::{Routes, get, post};
use permguard_transport::{ActorOf, Idempotent};

use super::CatalogFacade;
use crate::WIRE;
use crate::v1;

/// The fence routes, beside the catalog's.
pub(crate) fn routes(facade: CatalogFacade) -> Routes {
    Routes::new()
        .route(
            "/catalog/v1/tenants/{tenant}/fence",
            get(get_fence).put(set_fence),
        )
        .route(
            "/catalog/v1/tenants/{tenant}/fence/exclusions",
            post(exclude),
        )
        .route(
            "/catalog/v1/tenants/{tenant}/fence/plans/{plan}",
            post(approve),
        )
        .with_state(facade)
}

/// One participant replica, as the API shows it.
#[derive(Debug, Serialize)]
struct ParticipantView {
    data_plane: String,
    host_id: String,
    plane_id: String,
    acknowledged_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cleanup: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exclusion: Option<ExclusionView>,
}

#[derive(Debug, Serialize)]
struct ExclusionView {
    barrier: &'static str,
    stated_by: String,
    at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval: Option<ApprovalView>,
}

/// The plan an exclusion ran under, as the API shows it.
#[derive(Debug, Serialize)]
struct ApprovalView {
    plan_id: String,
    planned_by: String,
    approved_by: Vec<String>,
    approved_at: String,
}

/// A planned `stopped` exclusion, as the API shows it.
#[derive(Debug, Serialize)]
struct PlanView {
    plan_id: String,
    data_plane: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_id: Option<String>,
    barrier: String,
    planned_by: String,
    expires: String,
    approvals_required: u64,
    approvals: Vec<PlanApprovalView>,
}

#[derive(Debug, Serialize)]
struct PlanApprovalView {
    principal: String,
    approved_at: String,
}

fn approval_view(approval: &Approval) -> ApprovalView {
    ApprovalView {
        plan_id: approval.plan_id.clone(),
        planned_by: approval.planned_by.clone(),
        approved_by: approval.approved_by.clone(),
        approved_at: rfc3339(approval.approved_at),
    }
}

/// What a plan asked, read back from the exclusion it holds.
fn asked<'a>(held: &'a HeldPlan, member: &str) -> Option<&'a str> {
    held.request.get(member).and_then(serde_json::Value::as_str)
}

fn plan_view(held: &HeldPlan) -> PlanView {
    PlanView {
        plan_id: held.plan.plan_id.clone(),
        data_plane: asked(held, "data_plane").unwrap_or_default().to_owned(),
        host_id: asked(held, "host_id").map(str::to_owned),
        barrier: asked(held, "barrier").unwrap_or_default().to_owned(),
        planned_by: held.plan.principal.clone(),
        expires: rfc3339(held.plan.expires),
        approvals_required: held.plan.approvals_required,
        approvals: held
            .plan
            .approvals
            .iter()
            .map(|approval| PlanApprovalView {
                principal: approval.principal.clone(),
                approved_at: rfc3339(approval.approved_at),
            })
            .collect(),
    }
}

/// A tenant's fence, as the API shows it.
#[derive(Debug, Serialize)]
struct FenceView {
    tenant: String,
    state: &'static str,
    generation: u64,
    in_force: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    deletion: Option<&'static str>,
    participants: Vec<ParticipantView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    plans: Vec<PlanView>,
}

fn rfc3339(at: u64) -> String {
    permguard_core::time::to_rfc3339(i64::try_from(at).unwrap_or(i64::MAX))
}

fn view(record: &FenceRecord, deletion: Option<&'static str>) -> FenceView {
    FenceView {
        tenant: record.tenant.to_string(),
        state: record.state.as_str(),
        generation: record.generation,
        in_force: record.in_force(),
        deletion,
        participants: record
            .participants
            .iter()
            .map(|participant| ParticipantView {
                data_plane: participant.data_plane.clone(),
                host_id: participant.host_id.hyphenated(),
                plane_id: participant.plane_id.clone(),
                acknowledged_generation: participant.acknowledged,
                cleanup: record.cleanup(participant),
                exclusion: participant
                    .exclusion
                    .as_ref()
                    .map(|exclusion| ExclusionView {
                        barrier: exclusion.barrier.as_str(),
                        stated_by: exclusion.stated_by.clone(),
                        at: rfc3339(exclusion.at),
                        approval: exclusion.approval.as_ref().map(approval_view),
                    }),
            })
            .collect(),
        plans: record.plans.iter().map(plan_view).collect(),
    }
}

#[derive(Debug, Serialize)]
struct FenceAnswer {
    answer: ManagementAnswer,
    fence: FenceView,
}

#[derive(Debug, Serialize)]
struct GetFenceAnswer {
    fence: FenceView,
}

/// `changed` with its `witnessed`, as the facade's witness tells once the change committed.
async fn witnessed(facade: &CatalogFacade, mut changed: Changed) -> Changed {
    changed.witnessed = facade.witnessed().await;
    changed
}

fn answered(changed: &Changed) -> FenceAnswer {
    FenceAnswer {
        answer: changed.answer(),
        fence: view(&changed.record, changed.record.deletion()),
    }
}

fn invalid(message: impl Into<String>) -> Refusal {
    ApiError::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        message,
    )
    .into()
}

/// The tenant a route names, `platform` or an Account ID, read as every route reads it.
fn tenant(named: &str) -> Result<Tenant, Refusal> {
    permguard_core::identifier::named_tenant(Some(named)).map_err(Into::into)
}

fn state(named: &str) -> Result<FenceState, Refusal> {
    FenceState::parse(named)
        .ok_or_else(|| invalid("a fence's `state` is `open`, `suspended` or `deleting`"))
}

fn barrier(named: &str) -> Result<Barrier, Refusal> {
    Barrier::parse(named).ok_or_else(|| invalid("a `barrier` is `stopped` or `expired`"))
}

fn answer<T: Serialize>(facade: &CatalogFacade, outcome: Result<T, Refusal>) -> Response {
    match outcome {
        Ok(payload) => (StatusCode::OK, Json(payload)).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, facade.disclosure),
    }
}

/// A closed JSON body, refused `invalid_argument` as the catalog's bodies are.
async fn closed<T: serde::de::DeserializeOwned>(
    request: Request,
    what: &str,
) -> Result<T, Refusal> {
    let json = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err(invalid(
            "the body must be declared `Content-Type: application/json`",
        ));
    }
    let bytes = axum::body::to_bytes(request.into_body(), usize::MAX)
        .await
        .map_err(|error| invalid(format!("the body does not read: {error}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("the body is not {what}: {error}")))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFenceBody {
    state: String,
    #[serde(default)]
    expected_revision: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExclusionBody {
    data_plane: String,
    #[serde(default)]
    host_id: Option<String>,
    barrier: String,
    #[serde(default)]
    plan: Option<String>,
}

async fn get_fence(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(named): Path<String>,
) -> Response {
    let outcome = match tenant(&named) {
        Ok(tenant) => facade
            .pooled(move |facade| async move { facade.fences.status(&actor, tenant).await })
            .await
            .map(|status| GetFenceAnswer {
                fence: view(&status.record, status.deletion()),
            }),
        Err(refusal) => Err(refusal),
    };
    answer(&facade, outcome)
}

async fn set_fence(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(named): Path<String>,
    Idempotent(idempotency): Idempotent,
    request: Request,
) -> Response {
    let outcome = async {
        let tenant = tenant(&named)?;
        let body: SetFenceBody = closed(request, "a fence change").await?;
        let state = state(&body.state)?;
        let changed = facade
            .pooled(move |facade| async move {
                facade
                    .fences
                    .set(&actor, tenant, state, body.expected_revision, &idempotency)
            })
            .await?;
        Ok(answered(&witnessed(&facade, changed).await))
    }
    .await;
    answer(&facade, outcome)
}

async fn exclude(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(named): Path<String>,
    Idempotent(idempotency): Idempotent,
    request: Request,
) -> Response {
    let outcome = async {
        let tenant = tenant(&named)?;
        let body: ExclusionBody = closed(request, "an exclusion").await?;
        let barrier = barrier(&body.barrier)?;
        let changed = facade
            .pooled(move |facade| async move {
                facade.fences.exclude(
                    &actor,
                    tenant,
                    &body.data_plane,
                    body.host_id.as_deref(),
                    barrier,
                    body.plan.as_deref(),
                    &idempotency,
                )
            })
            .await?;
        Ok(answered(&witnessed(&facade, changed).await))
    }
    .await;
    answer(&facade, outcome)
}

/// `POST /catalog/v1/tenants/{tenant}/fence/plans/{plan}:approve`, which takes no body.
async fn approve(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((named, plan)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
) -> Response {
    let outcome = async {
        let tenant = tenant(&named)?;
        let plan = plan
            .strip_suffix(":approve")
            .ok_or_else(|| invalid("POST `{plan}:approve`"))?
            .to_owned();
        let changed = facade
            .pooled(move |facade| async move {
                facade.fences.approve(&actor, tenant, &plan, &idempotency)
            })
            .await?;
        Ok(answered(&witnessed(&facade, changed).await))
    }
    .await;
    answer(&facade, outcome)
}

/// Every shape the fence routes read and answer, each with the schema of `catalog.json` that
/// describes it: a deleting fence with a cleaned, an excluded and a pending replica, and every
/// body member given.
#[cfg(test)]
pub(crate) fn wire_samples() -> Vec<(&'static str, serde_json::Value)> {
    use permguard_control_plane::fences::{Exclusion, Participant};
    use permguard_core::identifier::HostId;

    let participant = |host: u8, cleaned: bool, exclusion: Option<Exclusion>| Participant {
        data_plane: "permguard://cluster.local/global/local-region/platform/data-plane/dp-01"
            .to_owned(),
        host_id: HostId::from_bytes((host as u128).to_be_bytes()),
        plane_id: String::new(),
        acknowledged: 2,
        cleaned,
        exclusion,
        overdue: 0,
    };
    let record = FenceRecord {
        tenant: Tenant::Platform,
        state: FenceState::Deleting,
        generation: 2,
        changed_at: 1,
        participants: vec![
            participant(1, true, None),
            participant(
                2,
                false,
                Some(Exclusion {
                    barrier: Barrier::Stopped,
                    stated_by: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario".to_owned(),
                    at: 1,
                    approval: Some(Approval {
                        plan_id: "0198f2b0-0000-7000-8000-000000000041".to_owned(),
                        planned_by: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario".to_owned(),
                        approved_by: vec!["permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/lucia".to_owned()],
                        approved_at: 1,
                    }),
                }),
            ),
            participant(3, false, None),
        ],
        operation: None,
        plans: vec![HeldPlan {
            plan: permguard_host::api::replay::Plan {
                plan_id: "0198f2b0-0000-7000-8000-000000000043".to_owned(),
                operation: "tenants.fence".to_owned(),
                target: "fence/application".to_owned(),
                revision: 0,
                digest: "sha256:00".to_owned(),
                expires: 2,
                principal: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario".to_owned(),
                kind: "tenants.fence.excluded".to_owned(),
                receipt: String::new(),
                approvals_required: 1,
                approvals: vec![permguard_host::api::replay::PlanApproval {
                    principal: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/lucia".to_owned(),
                    approved_at: 1,
                    envelope: String::new(),
                    operation_id: "0198f2b0-0000-7000-8000-000000000044".to_owned(),
                    token: None,
                    issuer: None,
                }],
                created_at: 1,
                issuer: None,
            },
            request: serde_json::json!({
                "tenant": "platform",
                "data_plane": "permguard://cluster.local/global/local-region/platform/data-plane/dp-01",
                "host_id": format!("{:032x}", 3),
                "barrier": "stopped",
            }),
        }],
    };
    let changed = Changed {
        operation_id: "0198f2b0-0000-7000-8000-000000000042".to_owned(),
        record: record.clone(),
        witnessed: false,
    };
    let json = |value: &dyn erased::Json| value.json();
    vec![
        (
            "GetFenceAnswer",
            json(&GetFenceAnswer {
                fence: view(&record, record.deletion()),
            }),
        ),
        ("FenceAnswer", json(&answered(&changed))),
        (
            "SetFenceBody",
            serde_json::json!({"state": "deleting", "expected_revision": 1}),
        ),
        (
            "ExclusionBody",
            serde_json::json!({
                "data_plane": "permguard://cluster.local/global/local-region/platform/data-plane/dp-01",
                "host_id": format!("{:032x}", 3),
                "barrier": "stopped",
                "plan": "0198f2b0-0000-7000-8000-000000000043",
            }),
        ),
    ]
}

#[cfg(test)]
mod erased {
    /// A value as JSON, whatever its type.
    pub(super) trait Json {
        fn json(&self) -> serde_json::Value;
    }

    impl<T: serde::Serialize> Json for T {
        fn json(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
        }
    }
}

// --- gRPC ---------------------------------------------------------------------------------------

fn wire_fence(record: &FenceRecord, deletion: Option<&'static str>) -> v1::Fence {
    v1::Fence {
        tenant: record.tenant.to_string(),
        state: record.state.as_str().to_owned(),
        generation: record.generation,
        in_force: record.in_force(),
        deletion: deletion.map(str::to_owned),
        participants: record
            .participants
            .iter()
            .map(|participant| v1::FenceParticipant {
                data_plane: participant.data_plane.clone(),
                host_id: participant.host_id.hyphenated(),
                plane_id: participant.plane_id.clone(),
                acknowledged_generation: participant.acknowledged,
                cleanup: record.cleanup(participant).map(str::to_owned),
                exclusion: participant
                    .exclusion
                    .as_ref()
                    .map(|exclusion| v1::FenceExclusion {
                        barrier: exclusion.barrier.as_str().to_owned(),
                        stated_by: exclusion.stated_by.clone(),
                        at: rfc3339(exclusion.at),
                        approval: exclusion.approval.as_ref().map(|approval| {
                            let view = approval_view(approval);
                            v1::FenceExclusionApproval {
                                plan_id: view.plan_id,
                                planned_by: view.planned_by,
                                approved_by: view.approved_by,
                                approved_at: view.approved_at,
                            }
                        }),
                    }),
            })
            .collect(),
        plans: record
            .plans
            .iter()
            .map(|held| {
                let view = plan_view(held);
                v1::FencePlan {
                    plan_id: view.plan_id,
                    data_plane: view.data_plane,
                    host_id: view.host_id,
                    barrier: view.barrier,
                    planned_by: view.planned_by,
                    expires: view.expires,
                    approvals_required: view.approvals_required,
                    approvals: view
                        .approvals
                        .into_iter()
                        .map(|approval| v1::FencePlanApproval {
                            principal: approval.principal,
                            approved_at: approval.approved_at,
                        })
                        .collect(),
                }
            })
            .collect(),
    }
}

/// What a change of this Plane's management APIs answers, on the wire.
pub(crate) fn wire_management(answer: ManagementAnswer) -> v1::ManagementAnswer {
    v1::ManagementAnswer {
        operation_id: answer.operation_id,
        state: answer.state,
        revision: answer.revision,
        tokens_revoked: answer.tokens_revoked,
        propagation: answer.propagation,
        bounded_at: None,
        witnessed: answer.witnessed,
    }
}

fn wire_answer(changed: &Changed) -> v1::FenceResponse {
    v1::FenceResponse {
        answer: Some(wire_management(changed.answer())),
        fence: Some(wire_fence(&changed.record, changed.record.deletion())),
    }
}

fn refused(facade: &CatalogFacade, refusal: Refusal) -> Status {
    WIRE.grpc_refusal(&refusal, facade.disclosure)
}

#[tonic::async_trait]
impl v1::tenant_fence_service_server::TenantFenceService for crate::served::Served<CatalogFacade> {
    async fn set_fence(
        &self,
        request: tonic::Request<v1::SetFenceRequest>,
    ) -> Result<tonic::Response<v1::FenceResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let (tenant, state) = tenant(&request.tenant)
            .and_then(|tenant| Ok((tenant, state(&request.state)?)))
            .map_err(|refusal| refused(&self.0, refusal))?;
        let changed = self
            .0
            .pooled(move |facade| async move {
                facade.fences.set(
                    &actor,
                    tenant,
                    state,
                    request.expected_revision,
                    &idempotency,
                )
            })
            .await
            .map_err(|refusal| refused(&self.0, refusal))?;
        let changed = witnessed(&self.0, changed).await;
        Ok(tonic::Response::new(wire_answer(&changed)))
    }

    async fn get_fence(
        &self,
        request: tonic::Request<v1::GetFenceRequest>,
    ) -> Result<tonic::Response<v1::GetFenceResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let tenant = tenant(&request.tenant).map_err(|refusal| refused(&self.0, refusal))?;
        let status = self
            .0
            .pooled(move |facade| async move { facade.fences.status(&actor, tenant).await })
            .await
            .map_err(|refusal| refused(&self.0, refusal))?;
        Ok(tonic::Response::new(v1::GetFenceResponse {
            fence: Some(wire_fence(&status.record, status.deletion())),
        }))
    }

    async fn exclude_data_plane(
        &self,
        request: tonic::Request<v1::ExcludeDataPlaneRequest>,
    ) -> Result<tonic::Response<v1::FenceResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let (tenant, barrier) = tenant(&request.tenant)
            .and_then(|tenant| Ok((tenant, barrier(&request.barrier)?)))
            .map_err(|refusal| refused(&self.0, refusal))?;
        let changed = self
            .0
            .pooled(move |facade| async move {
                facade.fences.exclude(
                    &actor,
                    tenant,
                    &request.data_plane,
                    request.host_id.as_deref(),
                    barrier,
                    request.plan.as_deref(),
                    &idempotency,
                )
            })
            .await
            .map_err(|refusal| refused(&self.0, refusal))?;
        let changed = witnessed(&self.0, changed).await;
        Ok(tonic::Response::new(wire_answer(&changed)))
    }

    async fn approve_plan(
        &self,
        request: tonic::Request<v1::ApproveFencePlanRequest>,
    ) -> Result<tonic::Response<v1::FenceResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let tenant = tenant(&request.tenant).map_err(|refusal| refused(&self.0, refusal))?;
        let changed = self
            .0
            .pooled(move |facade| async move {
                facade
                    .fences
                    .approve(&actor, tenant, &request.plan_id, &idempotency)
            })
            .await
            .map_err(|refusal| refused(&self.0, refusal))?;
        let changed = witnessed(&self.0, changed).await;
        Ok(tonic::Response::new(wire_answer(&changed)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use axum::body::Body;
    use http::Request as HttpRequest;
    use tower::util::ServiceExt;

    use permguard_control_plane::catalog::CatalogFacade;
    use permguard_control_plane::catalog::files::FileCatalog;
    use permguard_core::{Disclosure, Metrics};
    use permguard_host::composition::{Authorization, MutationHandle};

    use crate::v1;
    use crate::v1::tenant_fence_service_server::TenantFenceService as _;

    fn facade(name: &str) -> CatalogFacade {
        let root =
            std::env::temp_dir().join(format!("permguard-fence-api-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        let authorization = Arc::new(Authorization::permissive());
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root.join("fences-volume"),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume");
        let engine = permguard_host::operations::mutation::Mutations::open_offline(
            &volume,
            permguard_host::audit::REGISTRY,
            "test",
        )
        .expect("a transaction");
        CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::testing(
                root.join("fences"),
                Arc::clone(&authorization),
                Some(MutationHandle::new(
                    Arc::new(engine),
                    permguard_control_plane::fences::DOMAIN,
                )),
            ),
            host: None,
            authorization,
            catalog: Arc::new(FileCatalog::new(root.join("zones"))),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            recorder: None,
            disclosure: Disclosure::Full,
            audit_refusals: false,
            metrics: Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        }
    }

    fn routes(facade: CatalogFacade) -> axum::Router {
        super::routes(facade.clone())
            .into_router()
            .merge(crate::catalog::http::routes(facade, 1 << 20).into_router())
            .layer(permguard_transport::ActorLayer::new(Arc::new(
                permguard_core::NoRules,
            )))
    }

    async fn send(
        routes: &axum::Router,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let request = HttpRequest::builder().method(method).uri(path);
        let request = match body {
            Some(body) => request.header("content-type", "application/json").header(
                "idempotency-key",
                format!("{method}-{path}-{body}").replace(' ', ""),
            ),
            None => request,
        }
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
        .expect("a request");
        let answer = routes.clone().oneshot(request).await.expect("answered");
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .expect("read");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// ARCH-005, SEC-038: a tenant is fenced through `PUT /catalog/v1/tenants/{tenant}/fence`,
    /// read back with `GET`, and the next catalog call on its zones meets the fence, with no file
    /// edited and no restart; a stale generation is `revision_conflict`, a malformed tenant
    /// `invalid_argument`. gRPC answers the same fence.
    #[tokio::test]
    async fn arch_005_sec_038_a_fence_set_through_the_api_takes_effect_at_the_next_call() {
        let facade = facade("rest");
        let routes = routes(facade.clone());
        let tenant = "2000000000000170";
        let fence = format!("/catalog/v1/tenants/{tenant}/fence");

        let (status, body) = send(&routes, "GET", &fence, None).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            (&body["fence"]["state"], &body["fence"]["generation"]),
            (&serde_json::json!("open"), &serde_json::json!(0))
        );
        let (status, body) = send(
            &routes,
            "POST",
            &format!("/catalog/v1/zones?tenant={tenant}"),
            Some(r#"{"name":"payroll"}"#),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(body["zone"]["tenant"], tenant);

        let (status, body) = send(&routes, "PUT", &fence, Some(r#"{"state":"suspended"}"#)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["answer"]["revision"], 1);
        assert_eq!(body["answer"]["propagation"], "complete");
        assert_eq!(body["fence"]["state"], "suspended");

        let (status, body) = send(
            &routes,
            "PATCH",
            &format!("/catalog/v1/zones/payroll?tenant={tenant}"),
            Some(r#"{"name":"payroll-eu","expected_revision":1}"#),
        )
        .await;
        assert_eq!(
            (status, &body["code"]),
            (403, &serde_json::json!("tenant_fenced"))
        );

        let (status, body) = send(
            &routes,
            "PUT",
            &fence,
            Some(r#"{"state":"open","expected_revision":0}"#),
        )
        .await;
        assert_eq!(
            (status, &body["code"]),
            (409, &serde_json::json!("revision_conflict"))
        );
        let (status, body) = send(
            &routes,
            "PUT",
            "/catalog/v1/tenants/Application/fence",
            Some(r#"{"state":"open"}"#),
        )
        .await;
        assert_eq!(
            (status, &body["code"]),
            (400, &serde_json::json!("invalid_argument"))
        );

        let mut request = tonic::Request::new(v1::GetFenceRequest {
            tenant: tenant.to_owned(),
        });
        request
            .extensions_mut()
            .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
        let answered = crate::served::Served(facade)
            .get_fence(request)
            .await
            .expect("answered")
            .into_inner()
            .fence
            .expect("a fence");
        assert_eq!(
            (answered.state.as_str(), answered.generation),
            ("suspended", 1)
        );
    }
}
