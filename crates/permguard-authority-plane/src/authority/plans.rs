// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `operations.dual_control` on the Authority Plane (`req1-iam-community.md` Trust the CA at the
//! Authority Plane, Who; Moving a Data Plane to another cluster, step 4): under `regulated` a change
//! of the Identity Sources and a moved Data Plane's `stopped` barrier run only once a second principal
//! approved them, as the Host's plans run (`permguard_host::api::plans`), by the same rules.
//!
//! | Step     | Who                    | What                                                       |
//! | -------- | ---------------------- | ---------------------------------------------------------- |
//! | plan     | the caller             | the change asked without `plan`: planned, nothing applied, refused `plan_approvals_missing` naming the plan |
//! | approve  | another principal      | `POST /authority/v1/plans/{id}:approve`, holding the change's operation on its owner; never the planner, once each |
//! | run      | the planner alone      | the same change again with `plan`: its approvals standing, the plan consumed in the change's transaction and recorded whole in its security record |
//!
//! The plans are kept in the Authority Plane's state, the table [`STORE`], so a plan is consumed in
//! the very transaction of the change it approves, on a volume and on PostgreSQL alike. An approval
//! is judged by [`permguard_host::api::plans::judge_approval`] and a run by
//! [`permguard_host::api::plans::approvals_stand`], the Host's own rules.

use permguard_core::authz::{Actor, Resource};
use permguard_core::idempotency::Idempotency;
use permguard_core::{ApiError, ErrorClass, Fact, codes};
use permguard_host::api::plans::{
    DEFAULT_APPROVAL_TTL, Standing, approvals_stand, judge_approval, token_entry,
};
use permguard_host::api::replay::{Plan, PlanApproval};
use permguard_host::operations::mutation::{Applied, Applying, Failure};
use serde::{Deserialize, Serialize};

use super::{Authority, Refusal, not_found, rfc3339, unavailable};
use crate::authority::ChangeError;
use crate::state::{self, Item, Written};

/// The table of the plans among the Authority Plane's state.
pub const STORE: &str = "plans";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "trust/plans";
/// The domain a plan's making and its approvals run in.
pub const DOMAIN: &str = "authority.plans";

/// The audit actions of the plans.
pub mod actions {
    pub const PLANNED: &str = "authority.plan.created";
    pub const APPROVED: &str = "authority.plan.approved";
}

/// A plan of a change under dual control, as the state keeps it: the Host's plan, the change it
/// stands for, whole, and whether it was run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldPlan {
    pub plan: Plan,
    /// The resource its operation is authorized on: the owner's, `plane/authority` or
    /// `plane/authority/tenant/<t>`.
    pub resource: String,
    /// The change asked, as the caller sent it but its plan: what an approver approves.
    pub request: serde_json::Value,
    pub consumed: bool,
}

impl Item for HeldPlan {
    fn key(&self) -> String {
        self.plan.plan_id.clone()
    }

    /// The space's own state.
    fn tenant(&self) -> Option<permguard_core::identifier::Tenant> {
        None
    }

    fn terms(&self) -> Vec<String> {
        Vec::new()
    }
}

/// One approval, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    /// The approver as its principal is written (`permguard_core::authz::Principal`): a Permguard
    /// ID for a token's `sub`, but `cert:sha256:<hex>` for the Host's recovery certificate, so a
    /// text and not a Permguard ID.
    pub principal: String,
    /// RFC 3339.
    pub approved_at: String,
    /// Whether it no longer stands, and so counts for nothing.
    pub lapsed: bool,
}

/// A plan, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanView {
    pub plan_id: String,
    /// The change planned: the audit action it is recorded under.
    pub operation: String,
    /// What an approver holds, the change's operation, on `resource`.
    pub approved_with: String,
    pub resource: String,
    /// The key of what it changes: a source's `<tenant>/<name>`, a Data Plane's identifier. Not
    /// a Permguard ID, since a source's key is none: the key as the plan's table writes it.
    pub target: String,
    /// The change asked, but its plan.
    pub request: serde_json::Value,
    /// The planner, who alone runs it, as its principal is written: a text and not a Permguard
    /// ID, as [`ApprovalView::principal`].
    pub principal: String,
    /// RFC 3339.
    pub expires: String,
    pub approvals_required: u64,
    pub approvals: Vec<ApprovalView>,
    /// `pending`, `ready`, `consumed` or `expired`.
    pub status: String,
}

/// What an approval answers (Management APIs): how far it went, `complete` at commit since an
/// approval takes effect where it is committed, and the plan as it left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproved {
    pub answer: super::ManagementAnswer,
    pub plan: PlanView,
}

/// `POST /authority/v1/plans/{id}:approve`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovePlan {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// What a change under dual control asks of its plan.
pub(super) struct Controlled<'a> {
    /// The audit action the change is recorded under.
    pub action: &'static str,
    /// The operation it runs under, which an approver holds too.
    pub operation: &'static str,
    pub resource: Resource,
    /// The key of what it changes, as [`PlanView::target`]: a text, not a Permguard ID.
    pub target: &'a str,
    /// The change asked, its plan left out.
    pub request: serde_json::Value,
    /// The plan the caller names, when it names one.
    pub plan: Option<&'a str>,
}

/// What a change under dual control runs with: the plan approved for it, or none when dual
/// control is not in force.
pub(super) type Approved = Option<HeldPlan>;

/// What a change asked, as a plan binds it: every member but `plan`, wherever the request holds it.
pub(super) fn asked<R: Serialize>(request: &R) -> Result<serde_json::Value, Refusal> {
    fn without_plan(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(members) => {
                members.remove("plan");
                members.values_mut().for_each(without_plan);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(without_plan),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(request).map_err(unavailable)?;
    without_plan(&mut value);
    Ok(value)
}

/// A refusal of the Host's rules, as the Authority Plane answers it.
fn refusal_of(refusal: permguard_host::api::Refusal) -> Refusal {
    match refusal {
        permguard_host::api::Refusal::Api(error)
        | permguard_host::api::Refusal::Conflict { error, .. } => Refusal::Api(error),
        permguard_host::api::Refusal::Denied(denial) => Refusal::Denied(denial),
    }
}

/// What an approval answers of how far it went: committed, `complete` where it is committed, the
/// plans' revision it left.
fn approved(operation_id: String, revision: u64) -> super::ManagementAnswer {
    super::ManagementAnswer {
        operation_id,
        state: "committed".to_owned(),
        revision,
        tokens_revoked: 0,
        propagation: "complete".to_owned(),
        bounded_at: None,
        witnessed: false,
    }
}

fn state_failure(error: state::StateError) -> Failure<ChangeError> {
    match error {
        state::StateError::Invalid(detail) => Failure::Refused(ChangeError::Invalid(detail)),
        state::StateError::Unavailable(detail) => {
            Failure::Indeterminate(ChangeError::Unavailable(detail))
        }
    }
}

impl Authority {
    /// How an approval is judged: it stands for the Host's approval ttl.
    fn standing(&self) -> Standing<'static> {
        Standing {
            ttl: DEFAULT_APPROVAL_TTL,
            tokens: None,
        }
    }

    fn plan_view(&self, held: &HeldPlan, now: u64) -> PlanView {
        let standing = self.standing();
        let plan = &held.plan;
        PlanView {
            plan_id: plan.plan_id.clone(),
            operation: plan.kind.clone(),
            approved_with: plan.operation.clone(),
            resource: held.resource.clone(),
            target: plan.target.clone(),
            request: held.request.clone(),
            principal: plan.principal.clone(),
            expires: rfc3339(plan.expires),
            approvals_required: plan.approvals_required,
            approvals: plan
                .approvals
                .iter()
                .map(|approval| ApprovalView {
                    principal: approval.principal.clone(),
                    approved_at: rfc3339(approval.approved_at),
                    lapsed: !standing.stands(approval, now),
                })
                .collect(),
            status: if held.consumed {
                "consumed"
            } else if plan.expires <= now {
                "expired"
            } else if standing.count(plan, now) < plan.approvals_required {
                "pending"
            } else {
                "ready"
            }
            .to_owned(),
        }
    }

    fn held_plan(&self, plan_id: &str) -> Result<HeldPlan, Refusal> {
        self.plans
            .get(plan_id)
            .map_err(unavailable)?
            .ok_or_else(|| {
                Refusal::Api(ApiError::new(
                    ErrorClass::NotFound,
                    codes::host::PLAN_UNKNOWN,
                    "no plan of that id is held",
                ))
            })
    }

    /// Under `operations.dual_control`, what `controlled` may run with: without a plan the change
    /// is planned and refused `plan_approvals_missing`, naming the plan another principal
    /// approves; with one, the plan must be the caller's, made for this very change, neither run
    /// nor expired, and hold the approvals it requires. `None` when dual control is not in force.
    pub(super) fn dual_controlled(
        &self,
        actor: &Actor,
        controlled: Controlled<'_>,
        now: u64,
    ) -> Result<Approved, Refusal> {
        if !self.dual_control {
            return Ok(None);
        }
        let (principal, issuer) = {
            let principal = actor.principal()?;
            (principal.to_string(), principal.issuer().map(str::to_owned))
        };
        let digest = permguard_host::operations::plan::plan_digest(
            controlled.action,
            controlled.target,
            0,
            &[("request", &controlled.request.to_string())],
        )
        .to_string();
        let Some(plan_id) = controlled.plan.map(str::trim).filter(|id| !id.is_empty()) else {
            let planned =
                self.make_plan(&principal, issuer.as_deref(), &controlled, digest, now)?;
            return Err(Refusal::Api(ApiError::new(
                ErrorClass::Conflict,
                codes::host::PLAN_APPROVALS_MISSING,
                format!(
                    "this change takes `operations.dual_control`: plan {} waits for the approval \
                     of another principal holding `{}` on `{}` (`permguard authority plans \
                     approve {}`); then send the change again with its plan",
                    planned.plan.plan_id,
                    controlled.operation,
                    controlled.resource,
                    planned.plan.plan_id
                ),
            )));
        };
        let held = self.held_plan(plan_id)?;
        if held.plan.principal != principal || held.plan.issuer != issuer {
            return Err(Refusal::Api(ApiError::new(
                ErrorClass::NotFound,
                codes::host::PLAN_UNKNOWN,
                "no plan of that id is held for this principal",
            )));
        }
        if held.consumed || held.plan.expires <= now {
            return Err(Refusal::Api(ApiError::new(
                ErrorClass::Conflict,
                codes::host::PLAN_EXPIRED,
                "this plan was run already, or has expired: plan again",
            )));
        }
        if held.plan.digest != digest {
            return Err(Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::host::PLAN_DIGEST_MISMATCH,
                "the plan was made for another change than this one",
            )));
        }
        approvals_stand(&held.plan, now, &self.standing()).map_err(refusal_of)?;
        Ok(Some(held))
    }

    /// Plans `controlled` for `principal`, in a mutation of its own: one approval required, by
    /// a principal other than the planner.
    fn make_plan(
        &self,
        principal: &str,
        issuer: Option<&str>,
        controlled: &Controlled<'_>,
        digest: String,
        now: u64,
    ) -> Result<HeldPlan, Refusal> {
        let plan_id = permguard_host::api::replay::mint_id().map_err(refusal_of)?;
        let held = HeldPlan {
            plan: Plan {
                plan_id: plan_id.clone(),
                operation: controlled.operation.to_owned(),
                target: controlled.target.to_owned(),
                revision: 0,
                digest,
                expires: now
                    .saturating_add(permguard_host::operations::plan::APPROVED_LIFETIME.as_secs()),
                principal: principal.to_owned(),
                kind: controlled.action.to_owned(),
                receipt: String::new(),
                approvals_required: 1,
                approvals: Vec::new(),
                created_at: now,
                issuer: issuer.map(str::to_owned),
            },
            resource: controlled.resource.to_string(),
            request: controlled.request.clone(),
            consumed: false,
        };
        self.transact(
            principal,
            DOMAIN,
            actions::PLANNED,
            actions::PLANNED,
            &Idempotency::none(),
            &(&plan_id, &held.request),
            &plan_id,
            || Ok(()),
            |applying| {
                let revision = self
                    .plans
                    .change(
                        Some(applying),
                        vec![Written::put(held.clone())],
                        principal,
                        now,
                    )
                    .map_err(state_failure)?;
                Ok(Applied {
                    revision: revision.revision,
                    target: Some(plan_id.clone()),
                    value: (),
                })
            },
            |_| Ok(()),
        )?;
        Ok(held)
    }

    /// Consumes `held`, inside the change `applying` runs: once, so a second run of the same
    /// plan, here or on another replica, is refused.
    pub(super) fn consume_plan(
        &self,
        applying: &Applying<'_>,
        held: &HeldPlan,
        by: &str,
        now: u64,
    ) -> Result<(), Failure<ChangeError>> {
        let current = self
            .plans
            .get(&held.plan.plan_id)
            .map_err(state_failure)?
            .ok_or_else(|| {
                Failure::Refused(ChangeError::NotFound("the plan is gone".to_owned()))
            })?;
        if current.consumed {
            return Err(Failure::Refused(ChangeError::Refused(ApiError::new(
                ErrorClass::Conflict,
                codes::host::PLAN_EXPIRED,
                "this plan was run already",
            ))));
        }
        self.plans
            .change(
                Some(applying),
                vec![Written::put(HeldPlan {
                    consumed: true,
                    ..current
                })],
                by,
                now,
            )
            .map(|_| ())
            .map_err(state_failure)
    }

    /// `GET /authority/v1/plans/{id}`: a plan, to its planner and to whoever may approve it.
    pub fn get_plan(&self, actor: &Actor, plan_id: &str) -> Result<PlanView, Refusal> {
        let held = self.held_plan(plan_id)?;
        let principal = actor.principal()?;
        if held.plan.principal != principal.to_string()
            || held.plan.issuer.as_deref() != principal.issuer()
        {
            let resource = Resource::parse(&held.resource).map_err(unavailable)?;
            self.admit_on(actor, &held.plan.operation, &resource)?;
        }
        Ok(self.plan_view(&held, self.now()))
    }

    /// `POST /authority/v1/plans/{id}:approve`: one approval of a principal other than the
    /// planner, holding the change's operation on its owner, judged as the Host judges one.
    pub fn approve_plan(
        &self,
        actor: &Actor,
        plan_id: &str,
        approve: ApprovePlan,
    ) -> Result<PlanApproved, Refusal> {
        let held = self
            .held_plan(plan_id)
            .map_err(|_| not_found("no plan of that id is held"))?;
        let resource = Resource::parse(&held.resource).map_err(unavailable)?;
        let principal = self.admit_on(actor, &held.plan.operation, &resource)?;
        let issuer = actor.principal()?.issuer().map(str::to_owned);
        let now = self.now();
        let standing = self.standing();
        let judge = |held: &HeldPlan| {
            judge_approval(
                &held.plan,
                held.consumed,
                (&principal, issuer.as_deref()),
                now,
                &standing,
            )
            .map_err(refusal_of)
        };
        judge(&held)?;
        let token = token_entry(actor);
        let (view, _) = self.transact(
            &principal,
            DOMAIN,
            actions::APPROVED,
            actions::APPROVED,
            &approve.idempotency,
            &(plan_id, &approve),
            plan_id,
            || Ok(()),
            |applying| {
                // Judged again on the plan as it stands in the step that records the approval.
                let mut current =
                    self.plans
                        .get(plan_id)
                        .map_err(state_failure)?
                        .ok_or_else(|| {
                            Failure::Refused(ChangeError::NotFound("the plan is gone".to_owned()))
                        })?;
                judge(&current).map_err(|refusal| {
                    Failure::Refused(match refusal {
                        Refusal::Api(error) => ChangeError::Refused(error),
                        Refusal::Denied(denial) => ChangeError::Denied(denial),
                    })
                })?;
                current.plan.approvals.push(PlanApproval {
                    principal: principal.clone(),
                    approved_at: now,
                    envelope: String::new(),
                    operation_id: applying.operation_id().to_string(),
                    token: token.clone(),
                    issuer: issuer.clone(),
                });
                let revision = self
                    .plans
                    .change(
                        Some(applying),
                        vec![Written::put(current.clone())],
                        &principal,
                        now,
                    )
                    .map_err(state_failure)?;
                Ok(Applied {
                    revision: revision.revision,
                    target: Some(plan_id.to_owned()),
                    value: PlanApproved {
                        answer: approved(applying.operation_id().to_string(), revision.revision),
                        plan: self.plan_view(&current, now),
                    },
                })
            },
            |operation_id| {
                let revision = self.plans.revision().map_err(unavailable)?;
                self.held_plan(plan_id).map(|held| PlanApproved {
                    answer: approved(operation_id, revision),
                    plan: self.plan_view(&held, now),
                })
            },
        )?;
        Ok(view)
    }
}

/// What a change run under a plan records of it in its security record, whole: the plan, its
/// planner, who approved it and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Approval {
    pub plan_id: String,
    pub planned_by: String,
    /// Every principal whose approval stood, in the order they approved.
    pub approved_by: String,
    /// When the last of them approved.
    pub approved_at: u64,
}

impl Approval {
    pub(super) fn of(held: &HeldPlan) -> Self {
        let approvals = &held.plan.approvals;
        Self {
            plan_id: held.plan.plan_id.clone(),
            planned_by: held.plan.principal.clone(),
            approved_by: approvals
                .iter()
                .map(|approval| approval.principal.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            approved_at: approvals
                .iter()
                .map(|approval| approval.approved_at)
                .max()
                .unwrap_or_default(),
        }
    }

    /// The facts of the record.
    pub(super) fn facts(&self) -> [(&'static str, Fact<'_>); 4] {
        [
            ("plan_id", Fact::Text(&self.plan_id)),
            ("planned_by", Fact::Text(&self.planned_by)),
            ("approved_by", Fact::Text(&self.approved_by)),
            ("approved_at", Fact::Uint(self.approved_at)),
        ]
    }
}
