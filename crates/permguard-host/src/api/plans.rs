// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Plan receipts and dual control on the Operations API (WP-3.9, owner decisions of 2026-10-11).
//!
//! | Route                               | What                                                         |
//! | ----------------------------------- | ------------------------------------------------------------ |
//! | every `…/plan` of a two-step change | answers the receipt and how many approvals it requires       |
//! | every `…/run`                       | presents the receipt, the planner alone, once the approvals  |
//! |                                     | are given                                                    |
//! | `GET /host/v1/plans?status`         | the plans whose operation the caller may do                  |
//! | `POST /host/v1/plans/{id}/approve`  | one approval per principal holding the operation's grant,    |
//! |                                     | never the planner's                                          |
//!
//! A receipt needs the `host.operations` ring: without `operations.keys` a plan is refused
//! `unavailable`, as the verification bundle is (WP-3.4).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::HostId;
use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, Principal, Resource, operations};
use permguard_core::{ErrorClass, codes};

use crate::keys::ring::HOST_OPERATIONS;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Applying, Begin, Failure, MutationError, Outcome};
use crate::operations::plan::{
    self, Approval, IDENTITY_RESET, KEYS_REVOKE, MEMBERSHIP_REVOKE, PlanReceipt, PlanSigner,
};

use super::replay::{
    self, Plan, PlanApproval, Replay, ReplayError, TokenEntry, Unapproved, mint_id,
};
use super::{HostApi, Mutation, Receipt, Refusal};
use super::{rfc3339, unreachable_reconciliation};
use crate::authz::access_tokens::TokenStanding;

/// The action an approval is recorded under, in the `security` trail.
pub const AUDIT_APPROVED: &str = "host.plan.approved";

/// The action a plan consumed ahead of its change is recorded under: the offline reset's.
pub const AUDIT_CONSUMED: &str = "host.plan.consumed";

/// One approval as the plans store shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    pub principal: String,
    /// RFC 3339.
    pub approved_at: String,
    /// COSE_Sign1 `permguard.operation.approval.v1`, base64url.
    pub approval: String,
    /// Whether the approval no longer stands, and so does not count (BUG-0099).
    #[serde(default)]
    pub lapsed: bool,
}

/// One plan as the plans store shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanView {
    pub plan_id: String,
    /// `grant.revoke`, `keys.revoke`, `membership.revoke`, `identity.reset` or `authority.trust`.
    pub operation: String,
    pub target: String,
    pub revision: u64,
    /// The planner.
    pub principal: String,
    pub plan_digest: String,
    /// RFC 3339.
    pub expires: String,
    pub approvals_required: u64,
    pub approvals: Vec<ApprovalView>,
    /// `pending`, `ready`, `consumed` or `expired`.
    pub status: String,
    /// The receipt, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
}

/// What `GET /host/v1/plans` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanList {
    pub plans: Vec<PlanView>,
}

/// `POST /host/v1/plans/{id}/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovePlan {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// What an approval answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproved {
    pub receipt: Receipt,
    pub plan: PlanView,
}

/// What a plan step adds to its answer.
#[derive(Debug, Clone)]
pub struct Issued {
    pub plan: Plan,
    /// The receipt, base64url.
    pub receipt: String,
    /// The receipt's bytes: what the offline reset writes.
    pub envelope: Vec<u8>,
    pub plan_digest: String,
    pub approvals_required: u64,
    pub expires: u64,
}

/// What a plan step asks [`sign_plan`] for.
pub struct Issue<'a> {
    /// The operation as the receipt names it.
    pub kind: &'static str,
    /// The operation as the plan's run checks it.
    pub internal: &'static str,
    /// What the run reads back from the plan.
    pub stored_target: String,
    /// The exact resource the receipt names.
    pub target: String,
    pub revision: u64,
    pub parameters: &'a [(&'a str, &'a str)],
    pub principal: &'a Principal,
}

/// How long an approval stands unless `operations.dual_control.approval_ttl` says otherwise: an
/// hour (BUG-0099, owner decision of 2026-11-20).
pub const DEFAULT_APPROVAL_TTL: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// What an approval is judged by when a plan is listed, approved again or run (BUG-0099): it
/// stands while it is younger than `ttl` and, when it was made with an access token and `tokens`
/// reads the lists, while that token is still `VALID` in its status list; a list not held now
/// reads as not standing. Without `tokens`, the offline commands' case, the ttl alone bounds it.
#[derive(Clone, Copy)]
pub struct Standing<'a> {
    pub ttl: std::time::Duration,
    pub tokens: Option<&'a dyn TokenStanding>,
}

impl Standing<'_> {
    /// The rule of a stopped Host's offline commands, which hold no current status list: the
    /// default ttl alone.
    pub fn offline() -> Self {
        Self {
            ttl: DEFAULT_APPROVAL_TTL,
            tokens: None,
        }
    }

    /// Whether `approval` stands at `now`.
    pub fn stands(&self, approval: &PlanApproval, now: u64) -> bool {
        if approval.approved_at.saturating_add(self.ttl.as_secs()) <= now {
            return false;
        }
        match (&approval.token, self.tokens) {
            (Some(entry), Some(tokens)) => tokens
                .standing(&entry.uri, entry.index, now)
                .unwrap_or(false),
            _ => true,
        }
    }

    /// How many distinct principals hold an approval of `plan` that stands at `now`.
    pub fn count(&self, plan: &Plan, now: u64) -> u64 {
        let standing: std::collections::BTreeSet<(&str, Option<&str>)> = plan
            .approvals
            .iter()
            .filter(|approval| self.stands(approval, now))
            .map(|approval| (approval.principal.as_str(), approval.issuer.as_deref()))
            .collect();
        standing.len() as u64
    }
}

/// Whether `principal` may approve `plan` at `now`, as every approval of `operations.dual_control`
/// is judged (WP-3.9): a plan neither run nor expired, never by its planner, once by each
/// principal while its approval stands, and none past the approvals it requires. What the Host's
/// plans and the Authority Plane's changes under dual control both decide an approval by.
pub fn judge_approval(
    plan: &Plan,
    consumed: bool,
    (name, issuer): (&str, Option<&str>),
    now: u64,
    standing: &Standing<'_>,
) -> Result<(), Refusal> {
    if consumed {
        return Err(Refusal::new(
            ErrorClass::Conflict,
            codes::host::PLAN_EXPIRED,
            "this plan was already run",
        ));
    }
    if plan.expires <= now {
        return Err(Refusal::new(
            ErrorClass::Conflict,
            codes::host::PLAN_EXPIRED,
            "this plan has expired",
        ));
    }
    if plan.principal == name && plan.issuer.as_deref() == issuer {
        return Err(Refusal::new(
            ErrorClass::Conflict,
            codes::host::PLAN_SELF_APPROVAL,
            "the planner cannot approve its own plan",
        ));
    }
    // An approval that lapsed counts for nothing: its principal may approve again.
    if plan.approvals.iter().any(|held| {
        held.principal == name && held.issuer.as_deref() == issuer && standing.stands(held, now)
    }) {
        return Err(Refusal::new(
            ErrorClass::Conflict,
            codes::host::PLAN_APPROVAL_REFUSED,
            "this principal approved the plan already",
        ));
    }
    if standing.count(plan, now) >= plan.approvals_required {
        return Err(Refusal::new(
            ErrorClass::Conflict,
            codes::host::PLAN_APPROVAL_REFUSED,
            "the plan holds every approval it requires",
        ));
    }
    Ok(())
}

/// Refuses `plan` while it holds fewer approvals that stand at `now` than it requires: what a
/// run reads before it changes anything (BUG-0099).
pub fn approvals_stand(plan: &Plan, now: u64, standing: &Standing<'_>) -> Result<(), Refusal> {
    let standing_now = standing.count(plan, now);
    if standing_now >= plan.approvals_required {
        return Ok(());
    }
    let lapsed = plan.approvals.len() as u64 - standing_now.min(plan.approvals.len() as u64);
    Err(Refusal::new(
        ErrorClass::Conflict,
        codes::host::PLAN_APPROVALS_MISSING,
        if lapsed > 0 {
            format!(
                "the plan requires {} approval(s) and holds {standing_now} that still stand: \
                 {lapsed} lapsed, older than the approval ttl or made with an access token no \
                 longer valid; ask for a fresh approval",
                plan.approvals_required
            )
        } else {
            format!(
                "the plan requires {} approval(s) and holds {standing_now}",
                plan.approvals_required
            )
        },
    ))
}

/// The entry of `actor`'s access token in its status list, when it acted by one.
pub fn token_entry(actor: &Actor) -> Option<TokenEntry> {
    match actor {
        Actor::Authenticated(context) => context.token().map(|token| TokenEntry {
            uri: token.list_uri.clone(),
            index: token.list_index,
        }),
        _ => None,
    }
}

/// The grant an operation needs, which its approvers need too.
fn grant_of(kind: &str) -> Option<&'static str> {
    match kind {
        KEYS_REVOKE => Some(operations::KEYS_ADMIN),
        MEMBERSHIP_REVOKE => Some(operations::MEMBERSHIP_ADMIN),
        IDENTITY_RESET | plan::AUTHORITY_TRUST => Some(operations::IDENTITY_ADMIN),
        plan::GC_OBJECTS | plan::GC_TENANT => Some(operations::GC_MANAGE),
        _ => None,
    }
}

/// The operation an approval of `kind` runs under, in the [`replay::DOMAIN`] domain.
fn approval_of(kind: &str) -> Option<&'static str> {
    match kind {
        KEYS_REVOKE => Some("keys.revoke.approve"),
        MEMBERSHIP_REVOKE => Some("members.revoke.approve"),
        IDENTITY_RESET => Some("identity.reset.approve"),
        plan::AUTHORITY_TRUST => Some("authority.trust.approve"),
        _ => None,
    }
}

fn status_of(plan: &Plan, consumed: bool, now: u64, standing: &Standing<'_>) -> &'static str {
    if consumed {
        "consumed"
    } else if plan.expires <= now {
        "expired"
    } else if standing.count(plan, now) < plan.approvals_required {
        "pending"
    } else {
        "ready"
    }
}

/// `plan` as `viewer` sees it: the receipt is the planner's capability, shown to the planner alone.
fn view(plan: &Plan, consumed: bool, now: u64, viewer: &str, standing: &Standing<'_>) -> PlanView {
    let receipt = URL_SAFE_NO_PAD
        .decode(&plan.receipt)
        .ok()
        .and_then(|bytes| plan::read_receipt(&bytes).ok());
    PlanView {
        plan_id: plan.plan_id.clone(),
        operation: plan.kind.clone(),
        target: receipt
            .as_ref()
            .map_or_else(|| plan.target.clone(), |receipt| receipt.target.clone()),
        revision: plan.revision,
        principal: plan.principal.clone(),
        plan_digest: plan.digest.clone(),
        expires: rfc3339(plan.expires),
        approvals_required: plan.approvals_required,
        approvals: plan
            .approvals
            .iter()
            .map(|approval| ApprovalView {
                principal: approval.principal.clone(),
                approved_at: rfc3339(approval.approved_at),
                approval: approval.envelope.clone(),
                lapsed: !standing.stands(approval, now),
            })
            .collect(),
        status: status_of(plan, consumed, now, standing).to_owned(),
        receipt: if viewer == plan.principal {
            plan.receipt.clone()
        } else {
            String::new()
        },
    }
}

fn unknown() -> Refusal {
    Refusal::new(
        ErrorClass::NotFound,
        codes::host::PLAN_UNKNOWN,
        "no plan of that id is held",
    )
}

/// Signs the receipt of `issue` with `signer`, the `host.operations` ring, and answers the plan
/// the plans store keeps: what every plan step of the Operations API and the offline reset write.
/// No signer refuses `unavailable`.
pub fn sign_plan(
    signer: Option<&dyn PlanSigner>,
    issue: Issue<'_>,
    host_id: HostId,
    dual_control: bool,
    now: u64,
) -> Result<Issued, Refusal> {
    let signer = signer.ok_or_else(|| {
        Refusal::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "a plan receipt is signed by `host.operations`, and this Host runs without \
             `operations.keys`",
        )
    })?;
    let plan_id = mint_id()?;
    let nonce = mint_id()?;
    let bytes16 = |text: &str| -> Result<[u8; 16], Refusal> {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .filter_map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
            .collect();
        bytes
            .try_into()
            .map_err(|_| unreachable_reconciliation(issue.internal))
    };
    // An offline plan names no authenticated planner, so the planner counts for nobody: under
    // dual control it takes one approval more, each by a distinct principal (BUG-0100).
    let base = plan::approvals_required(issue.kind, dual_control);
    let approvals_required = base + u64::from(base > 0 && *issue.principal == Principal::Offline);
    let expires = now.saturating_add(plan::lifetime(approvals_required).as_secs());
    let plan_digest =
        plan::plan_digest(issue.kind, &issue.target, issue.revision, issue.parameters);
    let receipt = PlanReceipt {
        plan_id: bytes16(&plan_id)?,
        operation: issue.kind.to_owned(),
        target: issue.target.clone(),
        revision: issue.revision,
        principal: issue.principal.to_string(),
        issuer: issue.principal.issuer().map(str::to_owned),
        plan_digest: plan_digest.clone(),
        expires,
        nonce: bytes16(&nonce)?,
        approvals_required,
        host_id,
        created_at: now,
    };
    let envelope = signer.sign_receipt(&receipt).map_err(|error| {
        Refusal::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            format!("the plan receipt could not be signed: {error}"),
        )
    })?;
    let encoded = URL_SAFE_NO_PAD.encode(&envelope);
    let plan = Plan {
        plan_id,
        operation: issue.internal.to_owned(),
        target: issue.stored_target,
        revision: issue.revision,
        digest: plan_digest.to_string(),
        expires,
        principal: issue.principal.to_string(),
        issuer: issue.principal.issuer().map(str::to_owned),
        kind: issue.kind.to_owned(),
        receipt: encoded.clone(),
        approvals_required,
        approvals: Vec::new(),
        created_at: now,
    };
    Ok(Issued {
        plan,
        receipt: encoded,
        envelope,
        plan_digest: plan_digest.to_string(),
        approvals_required,
        expires,
    })
}

/// The plan the receipt `bytes` names, when the receipt names `host_id`, the Host identity the
/// run is on, `replay` holds it for `principal`, it was neither run nor expired at `now`, the bytes
/// are the receipt the plan step answered, and it holds the approvals it requires, each still
/// standing under `standing` (BUG-0099): what every run step reads before it changes anything.
pub fn held_plan(
    replay: &Replay,
    principal: &Principal,
    bytes: &[u8],
    host_id: HostId,
    now: u64,
    standing: &Standing<'_>,
) -> Result<Plan, Refusal> {
    let receipt = plan::read_receipt(bytes).map_err(|error| {
        Refusal::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            format!("`receipt` is not a plan receipt: {error}"),
        )
    })?;
    let plan_id: String = receipt
        .plan_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let plan = replay.plan_of(principal, &plan_id, now)?;
    // A receipt is its Host identity's: one made before an identity reset names the identity that
    // was retired, and runs nothing on the one that took its place, whether the run is the Host
    // API's or an offline command's (BUG-0346). After the store's answer, so a receipt already
    // spent still says so.
    if receipt.host_id != host_id {
        return Err(Refusal::new(
            ErrorClass::NotFound,
            codes::host::PLAN_UNKNOWN,
            "the receipt names another Host identity than this one: plan again",
        ));
    }
    let held = URL_SAFE_NO_PAD.decode(&plan.receipt).unwrap_or_default();
    if held != bytes {
        return Err(Refusal::new(
            ErrorClass::Validation,
            codes::host::PLAN_DIGEST_MISMATCH,
            "the receipt presented is not the one the plan step answered",
        ));
    }
    approvals_stand(&plan, now, standing)?;
    Ok(plan)
}

/// Consumes `plan` of `principal` in an operation of its own, before the change it plans runs:
/// what the offline reset does, whose change is several operations and completes without its
/// plan once interrupted. Whatever happens after, the receipt is spent: plan again. The store
/// spends a plan once: a second consumption, from this process or another, is refused with
/// [`ReplayError::PlanConsumed`] and nothing is written.
pub fn consume_plan(
    mutations: &dyn crate::operations::mutation::Engine,
    replay: &Replay,
    principal: &Principal,
    plan: &Plan,
) -> Result<(), MutationError<ReplayError>> {
    let target = Some(format!("consume:{}", plan.plan_id));
    let outcome = mutations.run(
        Begin {
            domain: replay::DOMAIN,
            operation: "plan.consume",
            action: AUDIT_CONSUMED,
            initiator: Initiator::System(principal.to_string()),
            request: None,
            target: target.clone(),
        },
        |applying| {
            // A store that failed may hold the consumption all the same: recovery says.
            replay
                .consume(applying, principal, &plan.plan_id)
                .map_err(|error| match error {
                    ReplayError::Unavailable(_) => Failure::Indeterminate(error),
                    refused => Failure::Refused(refused),
                })?;
            Ok(Applied {
                revision: plan.revision,
                target: target.clone(),
                value: (),
            })
        },
    )?;
    match outcome {
        Outcome::Applied(()) => Ok(()),
        _ => Err(MutationError::Unavailable(
            "the plan's consumption was answered from another operation".to_owned(),
        )),
    }
}

impl HostApi {
    /// Whether `operations.dual_control` is in force: required by `regulated`, or switched on.
    pub(super) fn dual_control(&self) -> bool {
        use permguard_core::assurance::{AssuranceProfile, Control};
        let control = Control::OperationsDualControl;
        self.assurance
            .profile
            .parse::<AssuranceProfile>()
            .is_ok_and(|profile| profile.at_least(control.floor()))
            || self
                .assurance
                .added_controls
                .iter()
                .any(|added| added == control.name())
    }

    /// What this Host judges an approval by (BUG-0099).
    pub(super) fn standing(&self) -> Standing<'_> {
        Standing {
            ttl: self.approval_ttl,
            tokens: self.token_standing.as_deref(),
        }
    }

    /// Mints a plan inside the plan step's operation: its id, nonce and digest, its receipt
    /// signed under `host.operations`, the plan kept for its run and its approvals.
    /// The Host a receipt or an approval names: one without an identity signs neither.
    fn receipt_host_id(&self) -> Result<HostId, Refusal> {
        self.identity
            .as_ref()
            .map(|identity| identity.host_id())
            .ok_or_else(|| {
                Refusal::new(
                    ErrorClass::Unavailable,
                    codes::common::UNAVAILABLE,
                    "a plan receipt names the Host, and this Host has no identity",
                )
            })
    }

    pub(super) fn issue_plan(
        &self,
        applying: &Applying<'_>,
        issue: Issue<'_>,
        now: u64,
    ) -> Result<Issued, Refusal> {
        let signer = self.keys.ring(HOST_OPERATIONS);
        let host_id = self.receipt_host_id()?;
        let issued = sign_plan(
            signer.map(|ring| ring.as_ref() as &dyn PlanSigner),
            issue,
            host_id,
            self.dual_control(),
            now,
        )?;
        self.replay.plan(applying, issued.plan.clone())?;
        Ok(issued)
    }

    /// The plan the receipt `presented` stands for, held for `principal`: the very receipt the
    /// plan step answered, not run, not expired, with every approval it requires.
    pub(super) fn presented_plan(
        &self,
        principal: &Principal,
        presented: &str,
        now: u64,
    ) -> Result<Plan, Refusal> {
        let bytes = URL_SAFE_NO_PAD.decode(presented).map_err(|_| {
            Refusal::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                "`receipt` is the plan receipt the plan step answered, base64url",
            )
        })?;
        held_plan(
            &self.replay,
            principal,
            &bytes,
            self.receipt_host_id()?,
            now,
            &self.standing(),
        )
    }

    /// `GET /host/v1/plans?status`: the plans whose operation the caller may do on the Host.
    pub fn plans(&self, actor: &Actor, status: Option<&str>) -> Result<PlanList, Refusal> {
        // Someone authenticated, holding at least one of the operations' grants: anyone else is
        // refused as every route refuses.
        let holds = |grant: &str| {
            self.authorization
                .authorize(actor, grant, &Resource::host())
                .is_ok()
        };
        if !plan::OPERATIONS
            .iter()
            .filter_map(|kind| grant_of(kind))
            .any(holds)
        {
            return Err(Refusal::Denied(actor.without_grant()));
        }
        // The filter is read once the caller is admitted, never before (BUG-0167).
        if let Some(status) = status
            && !matches!(status, "pending" | "ready" | "consumed" | "expired")
        {
            return Err(Refusal::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                "`status` is `pending`, `ready`, `consumed` or `expired`",
            ));
        }
        let principal = actor.principal()?;
        let _permit = self.bounds.admit(&principal)?;
        let now = self.time.now_secs();
        let mut plans: Vec<PlanView> = self
            .replay
            .plans()?
            .into_iter()
            .filter(|(plan, _)| {
                grant_of(&plan.kind).is_some_and(|grant| {
                    self.authorization
                        .authorize(actor, grant, &Resource::host())
                        .is_ok()
                })
            })
            .map(|(plan, consumed)| {
                view(
                    &plan,
                    consumed,
                    now,
                    &principal.to_string(),
                    &self.standing(),
                )
            })
            .filter(|view| status.is_none_or(|status| view.status == status))
            .collect();
        plans.sort_by(|a, b| a.plan_id.cmp(&b.plan_id));
        Ok(PlanList { plans })
    }

    /// `POST /host/v1/plans/{id}/approve`: one approval of a principal holding the plan's
    /// operation grant, not the planner, attested by the Host under `host.operations`.
    pub async fn approve_plan(
        &self,
        actor: &Actor,
        plan_id: &str,
        approve: ApprovePlan,
    ) -> Result<PlanApproved, Refusal> {
        let principal = actor.principal()?;
        let Some((held, _)) = self.replay.find(plan_id)? else {
            // Nothing to approve: a caller holding none of the operations' grants learns nothing.
            let any = plan::OPERATIONS
                .iter()
                .filter_map(|kind| grant_of(kind))
                .any(|grant| {
                    self.authorization
                        .authorize(actor, grant, &Resource::host())
                        .is_ok()
                });
            if !any {
                return Err(Refusal::Denied(actor.without_grant()));
            }
            return Err(unknown());
        };
        let grant = grant_of(&held.kind).ok_or_else(unknown)?;
        let operation = approval_of(&held.kind).ok_or_else(unknown)?;
        let admitted = self.admit_host(actor, grant)?;
        let signer = self.keys.ring(HOST_OPERATIONS).ok_or_else(|| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "an approval is attested by `host.operations`, and this Host runs without \
                 `operations.keys`",
            )
        })?;
        let mutation = Mutation {
            idempotency: approve.idempotency.clone(),
            expected_revision: None,
        };
        let now = self.time.now_secs();
        let target = (plan_id, &approve);
        // Whether `principal` may approve `plan` as it stands: what the check reads before the
        // intent, and what the store reads again in the step that records the approval.
        let judge = |plan: &Plan, consumed: bool| -> Result<(), Refusal> {
            judge_approval(
                plan,
                consumed,
                (&principal.to_string(), principal.issuer()),
                now,
                &self.standing(),
            )
        };
        self.transact(
            replay::DOMAIN,
            &admitted.principal,
            operation,
            AUDIT_APPROVED,
            &mutation,
            &target,
            Some(plan_id.to_owned()),
            || {
                let (plan, consumed) = self.replay.find(plan_id)?.ok_or_else(unknown)?;
                judge(&plan, consumed)
            },
            |applying| {
                // Judged and attested by the store in the step that records it: the plan the
                // approval joins is the plan it was decided for.
                let attest = |plan: &Plan, consumed: bool| -> Result<PlanApproval, Refusal> {
                    judge(plan, consumed)?;
                    let approval = Approval {
                        plan_digest: permguard_objects::digest::Digest::parse(&plan.digest)
                            .map_err(|_| unreachable_reconciliation(operation))?,
                        principal: admitted.principal.to_string(),
                        approved_at: now,
                        host_id: self.receipt_host_id()?,
                        issuer: admitted.principal.issuer().map(str::to_owned),
                    };
                    let envelope = signer.sign_approval(&approval).map_err(|error| {
                        Refusal::new(
                            ErrorClass::Unavailable,
                            codes::common::UNAVAILABLE,
                            format!("the approval could not be attested: {error}"),
                        )
                    })?;
                    Ok(PlanApproval {
                        issuer: approval.issuer,
                        principal: approval.principal,
                        approved_at: now,
                        envelope: URL_SAFE_NO_PAD.encode(envelope),
                        operation_id: applying.operation_id().to_string(),
                        token: token_entry(actor),
                    })
                };
                // A store that failed may hold the approval all the same: recovery says.
                let plan = self
                    .replay
                    .approve(applying, plan_id, &attest)
                    .map_err(|unapproved| match unapproved {
                        Unapproved::Refused(refusal) => Failure::Refused(refusal),
                        Unapproved::Store(error @ ReplayError::Unavailable(_)) => {
                            Failure::Indeterminate(Refusal::from(error))
                        }
                        Unapproved::Store(error) => Failure::Refused(Refusal::from(error)),
                    })?
                    .ok_or_else(|| Failure::Refused(unknown()))?;
                Ok(Applied {
                    revision: plan.revision,
                    target: Some(plan.plan_id.clone()),
                    value: PlanApproved {
                        receipt: self.receipt(applying.operation_id(), plan.revision),
                        plan: view(
                            &plan,
                            false,
                            now,
                            &admitted.principal.to_string(),
                            &self.standing(),
                        ),
                    },
                })
            },
            // Recovery commits an approval whose frame is durable: its retry answers the plan.
            |operation_id, revision, _| {
                let (plan, consumed) = self.replay.find(plan_id)?.ok_or_else(unknown)?;
                Ok(PlanApproved {
                    receipt: self.receipt(operation_id, revision),
                    plan: view(
                        &plan,
                        consumed,
                        now,
                        &admitted.principal.to_string(),
                        &self.standing(),
                    ),
                })
            },
        )
    }
}

#[cfg(test)]
mod tests;
