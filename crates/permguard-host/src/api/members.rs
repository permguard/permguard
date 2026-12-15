// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships on the Host API (WP-4.1, owner decisions of 2026-10-09).
//!
//! | Route                                          | Grant              | Answer                                   |
//! | ---------------------------------------------- | ------------------ | ---------------------------------------- |
//! | `POST /host/v1/members/invites`                | `membership.admin` | the invitation and its token, once       |
//! | `GET /host/v1/members/invites`                 | `membership.read`  | the invitations, by hash, never a token  |
//! | `DELETE /host/v1/members/invites/{id}`         | `membership.admin` | a receipt                                |
//! | `GET /host/v1/members`, `…/{id}`               | `membership.read`  | status, selector, tasks, epoch, lease    |
//! | `POST …/{id}/approve`, `reject`                | `membership.admin` | a receipt and the manifest               |
//! | `POST …/{id}/suspend`, `resume`, `fence`       | `membership.admin` | a receipt and the manifest, a new epoch  |
//! | `POST …/{id}/appraise`                         | `membership.admin` | a receipt and the manifest, a new epoch  |
//! | `GET …/{id}/sessions`                          | `membership.read`  | the open task sessions, with boot ids    |
//! | `POST …/{id}/verify`                           | `membership.admin` | proof now, or a durable scheduled proof  |
//! | `POST …/{id}/revoke/plan`, `…/revoke/run`      | `membership.admin` | a plan; a receipt and the manifest       |
//! | `POST /host/v1/memberships/join`, `…/{id}/sync`| `membership.admin` | the member's view of the membership      |
//! | `POST /host/v1/memberships/control/replace`    | `membership.admin` | the memberships ended, the one joined    |
//! | `POST /host/v1/memberships/control/release`    | `membership.admin` | the memberships ended                    |
//!
//! `POST /host/v1/members/enroll` and `POST /host/v1/tasks/{task}/session` run only inside a
//! proven peer session (the `PeerChannel`); a listing never carries a token, a proof, a key or a
//! secret reference.
//!
//! A task requiring controls is approved only under an assurance binding the coordinator appraises
//! (WP-4.2): `approve` and `appraise` take the operator's approvals and the evidence; the member
//! view shows the binding and, while one is wanted, the appraisal state and its nonce.

use permguard_core::idempotency::Idempotency;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use permguard_core::assurance::{AssuranceProfile, Control};
use permguard_core::authz::{Actor, Selector, operations};
use permguard_core::{ErrorClass, codes};

use super::replay::Plan;
use super::{HostApi, Mutation, Receipt, Refusal};
use super::{Planned, rfc3339};
use crate::identity::record::uuid_text;
use crate::membership::appraisal::{self, Appraisal, Approval, Evidence};
use crate::membership::member::{Connector, Join, Member, Target};
use crate::membership::record::{
    AssuranceBinding, Invitation, LeasePolicy, Limits, Manifest, OperatorApproval, Role, SpaceRef,
    Status, Task, TaskType,
};
use crate::membership::service::code_of;
use crate::membership::{
    APPRAISE, APPROVE, AUDIT_APPRAISED, AUDIT_APPROVED, AUDIT_ASSURANCE_APPROVED,
    AUDIT_ASSURANCE_REVOKED, AUDIT_FENCED, AUDIT_INVITE_REVOKED, AUDIT_INVITED,
    AUDIT_MEMBER_RECORD, AUDIT_REJECTED, AUDIT_RESUMED, AUDIT_REVOKE_PLANNED, AUDIT_REVOKED,
    AUDIT_SUSPENDED, AUDIT_VERIFIED, Capabilities, Coordinator, DOMAIN, FENCE, Held, INVITE,
    INVITE_REVOKE, MEMBER_RECORD, MembershipError, Narrow, NewInvite, Offered, REJECT, RESUME,
    REVOKE_PLAN, REVOKE_RUN, SUSPEND, Store, VERIFY,
};
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Applying, Failure};
use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};
use permguard_objects::cose::Sign1;

mod control;
pub use control::{
    ControlEnded, ControlReleased, ControlReplaced, DRAIN_TIMEOUT_DEFAULT, DRAIN_TIMEOUT_MAX,
    ReleaseControl, ReplaceControl, StreamAbandoned,
};

/// The revocation a plan names.
const REVOKE: &str = "members.revoke";
/// The capability an unshipped stream degrades (WP-5.8).
const EVIDENCE: &str = "evidence";
/// How many unshipped streams, or late trails, the readiness names; the rest are counted.
const UNSHIPPED_NAMED: usize = 8;
/// The capability a checkpoint that did not leave the volume in time degrades (WP-5.9).
const AUDIT_EGRESS: &str = "audit_egress";
/// The capability a subscription the coordinator refused degrades until it ships again (F-08).
const EVIDENCE_SHIPPING: &str = "evidence_shipping";
/// The capability an ignored `control` membership degrades until its operator ends it
/// (iteration 05, decision C6).
const MEMBERSHIP_CONFLICT: &str = codes::host::MEMBERSHIP_CONFLICT;
/// The capability a membership whose two Hosts trust different Authority Planes degrades, as
/// the last pass found it (iteration 05, decision C7).
const AUTHORITY_MISMATCH: &str = codes::host::AUTHORITY_MISMATCH;

/// What the composition hands the facade for the memberships.
pub struct MembershipService {
    /// The space whose side this is: a Control Plane's coordinates, a Data Plane's follows.
    pub space: crate::spaces::Space,
    /// The Control Plane a Data Plane's side follows, as `dataPlane.control` names it: what it
    /// joins; `None` on a Control Plane's side, which follows none.
    pub control: Option<permguard_core::planes::settings::FollowedControl>,
    pub store: Arc<Store>,
    /// The task contracts this Host and its Planes registered (WP-4.4).
    pub capabilities: Capabilities,
    /// How this Host reaches a coordinator; without one, a join and a sync are
    /// `peer_client_unconfigured`.
    pub connector: Option<Arc<dyn Connector>>,
    /// The coordinator's appraisal policy and the verifiers it trusts (WP-4.2).
    pub appraisal: Appraisal,
    /// The open task sessions this Host coordinates (WP-4.3).
    pub live: Arc<crate::membership::task::LiveSessions>,
    /// The streams this Host signs, as a re-pin cuts them over (WP-5.2); without an engine it
    /// signs none.
    pub streams: Option<Arc<dyn crate::composition::StreamCutovers>>,
    /// The streams this Host ships over its ship tasks (WP-5.4); without an engine it ships none.
    pub shipping: Option<Arc<dyn crate::composition::StreamShipping>>,
    /// The consumer and the ledgers the member side imports with, as its `events.import` tasks
    /// deliver them (WP-6.2c2a); without one it imports nothing.
    pub importing: Option<Arc<crate::membership::member::import::Importing>>,
}

/// One open task session of a membership, as an operator reads it (WP-4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionView {
    pub task_id: String,
    pub epoch: u64,
    /// The member's incarnation, hex: two at once is a clone alarm.
    pub member_boot_id: String,
    pub coordinator_boot_id: String,
    pub opened_at: String,
    pub expires_at: String,
}

/// `GET /host/v1/members/{id}/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSessions {
    pub sessions: Vec<SessionView>,
}

/// A task's limits, as the Host API spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsView {
    pub max_body_bytes: u64,
    pub max_concurrency: u64,
    pub max_rate_per_minute: u64,
    pub max_batch_records: u64,
    pub retention_seconds: u64,
}

/// A task, as the Host API spells it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskView {
    pub task_id: String,
    #[serde(rename = "type")]
    pub task_type: String,
    /// The roles the type fixes; answered, and refused on a request that names others.
    #[serde(default)]
    pub provider_role: Option<String>,
    #[serde(default)]
    pub consumer_role: Option<String>,
    pub selector: String,
    pub resource_types: Vec<String>,
    pub required: bool,
    pub limits: LimitsView,
    #[serde(default)]
    pub assurance_requirements: Vec<String>,
    /// The contract version both sides speak (WP-4.4); 1 when a request leaves it out.
    #[serde(default)]
    pub version: Option<u64>,
}

impl From<&Task> for TaskView {
    fn from(task: &Task) -> Self {
        Self {
            task_id: task.task_id.clone(),
            task_type: task.task_type.as_str().to_owned(),
            provider_role: Some(task.task_type.provider().as_str().to_owned()),
            consumer_role: Some(task.task_type.consumer().as_str().to_owned()),
            selector: task.selector.to_string(),
            resource_types: task.resource_types.clone(),
            required: task.required,
            limits: LimitsView {
                max_body_bytes: task.limits.max_body_bytes,
                max_concurrency: task.limits.max_concurrency,
                max_rate_per_minute: task.limits.max_rate_per_minute,
                max_batch_records: task.limits.max_batch_records,
                retention_seconds: task.limits.retention_seconds,
            },
            assurance_requirements: task.assurance_requirements.clone(),
            version: Some(task.version),
        }
    }
}

fn invalid(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        detail,
    )
}

impl TaskView {
    fn task(&self) -> Result<Task, Refusal> {
        let task_type: TaskType = self
            .task_type
            .parse()
            .map_err(|_| invalid(format!("`{}` is not a task type", self.task_type)))?;
        for (named, role) in [
            (&self.provider_role, task_type.provider()),
            (&self.consumer_role, task_type.consumer()),
        ] {
            if named.as_deref().is_some_and(|named| named != role.as_str()) {
                return Err(invalid(format!(
                    "`{}` is provided by the {} and consumed by the {}",
                    self.task_type,
                    task_type.provider().as_str(),
                    task_type.consumer().as_str()
                )));
            }
        }
        let task = Task {
            task_id: self.task_id.clone(),
            task_type,
            selector: selector(&self.selector)?,
            resource_types: self.resource_types.clone(),
            required: self.required,
            limits: Limits {
                max_body_bytes: self.limits.max_body_bytes,
                max_concurrency: self.limits.max_concurrency,
                max_rate_per_minute: self.limits.max_rate_per_minute,
                max_batch_records: self.limits.max_batch_records,
                retention_seconds: self.limits.retention_seconds,
            },
            assurance_requirements: self.assurance_requirements.clone(),
            version: self.version.unwrap_or(1),
        };
        task.check().map_err(|error| invalid(error.0))?;
        // A task that could never deliver is refused when it is offered, not when a session
        // first asks (BUG-0096).
        crate::membership::zone::check_offer(&task).map_err(invalid)?;
        check_ship_floor(&task)?;
        Ok(task)
    }
}

/// Refuses a ship task whose `max_body_bytes` is below the floor one batch needs (BUG-0441): its
/// member could seal a batch no message of the task carries, and the membership would look
/// healthy and ship nothing. Asked of an invitation, a join and an approval, never of a manifest
/// already signed.
fn check_ship_floor(task: &Task) -> Result<(), Refusal> {
    let Some(floor) = crate::membership::shipping::ship_floor(task.task_type) else {
        return Ok(());
    };
    if task.limits.max_body_bytes >= floor {
        return Ok(());
    }
    Err(invalid(format!(
        "the `{}` task `{}` sets `max_body_bytes` to {}, below the {floor} bytes one batch may \
         take: the largest ring statement it travels with, its envelope and signature, and one \
         record at the bound its stream enforces",
        task.task_type.as_str(),
        task.task_id,
        task.limits.max_body_bytes
    )))
}

/// A membership's or a task's selector, in the native form only (Resource profile): another
/// profile, none where a zone follows, and `profile/*` are refused `invalid_selector`.
fn selector(text: &str) -> Result<Selector, Refusal> {
    Selector::parse(text).map_err(|error| {
        Refusal::new(
            ErrorClass::Validation,
            error.code(),
            format!("`{text}`: {error}"),
        )
    })
}

fn tasks(views: &[TaskView]) -> Result<Vec<Task>, Refusal> {
    views.iter().map(TaskView::task).collect()
}

fn profile(text: &str) -> Result<AssuranceProfile, Refusal> {
    text.parse()
        .map_err(|_| invalid(format!("`{text}` is not an assurance profile")))
}

fn time(text: &str, what: &str) -> Result<u64, Refusal> {
    permguard_core::time::from_rfc3339(text)
        .and_then(|at| u64::try_from(at).ok())
        .ok_or_else(|| invalid(format!("`{what}` is an RFC 3339 time")))
}

/// Reads a membership or invitation id in its UUID text.
pub(super) fn id_of(text: &str) -> Result<[u8; 16], Refusal> {
    if !text.is_ascii() {
        return Err(invalid("an id is the UUID's text"));
    }
    let digits: String = text.chars().filter(|c| *c != '-').collect();
    if digits.len() != 32 || text.len() != 36 {
        return Err(invalid(format!("`{text}` is not an id")));
    }
    let mut id = [0u8; 16];
    for (at, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[at * 2..at * 2 + 2], 16)
            .map_err(|_| invalid(format!("`{text}` is not an id")))?;
    }
    if uuid_text(&id) != text {
        return Err(invalid(format!("`{text}` is not an id")));
    }
    Ok(id)
}

/// `POST /host/v1/members/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInvite {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    /// RFC 3339; 24 hours from now when absent, at most 7 days.
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub expected_fingerprint: Option<String>,
    #[serde(default)]
    pub min_assurance: Option<String>,
    /// Always 1: an invitation is used once.
    #[serde(default = "one")]
    pub max_uses: u64,
    /// The member name (WP-10.1): 1 to 63 of `a-z`, `0-9`, `-`, `_`, `.`.
    #[serde(default)]
    pub name: Option<String>,
    /// The member's groups (WP-10.1), sorted, each once.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

fn one() -> u64 {
    1
}

/// What creating an invitation answers: the token, once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCreated {
    pub receipt: Receipt,
    pub invite_id: String,
    /// 256 random bits, base64url without padding: shown now and never again.
    pub token: String,
    pub expires: String,
    /// The Authority Plane this Host trusts (iteration 05, decisions C7 and I5): what the
    /// handoff carries to the member; `null` when the Host holds no trust.
    #[serde(default)]
    pub authority: Option<AuthorityView>,
}

/// An Authority Plane a Host trusts (iteration 05, decision C7): its issuer, normalized, absent
/// when it trusts none, and the audience.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub audience: String,
}

impl From<crate::membership::record::Authority> for AuthorityView {
    fn from(authority: crate::membership::record::Authority) -> Self {
        Self {
            issuer: authority.issuer,
            audience: authority.audience,
        }
    }
}

impl From<&AuthorityView> for crate::membership::record::Authority {
    fn from(view: &AuthorityView) -> Self {
        Self::new(view.issuer.as_deref(), &view.audience)
    }
}

/// Never the token: a `{:?}` must not put an invitation's secret in a log.
impl std::fmt::Debug for InviteCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteCreated")
            .field("invite_id", &self.invite_id)
            .field("expires", &self.expires)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// What the engine keeps of an invitation's issue: everything but the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InviteIssued {
    receipt: Receipt,
    invite_id: String,
    expires: String,
}

/// The refusal of a retried invitation: its token was shown once and is held nowhere.
fn shown_once() -> Refusal {
    Refusal::new(
        ErrorClass::Conflict,
        codes::host::INVITE_TOKEN_SHOWN,
        "the invitation was issued and its token cannot be shown again: delete it and invite again",
    )
}

/// One invitation, as listed: by its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteView {
    pub invite_id: String,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    pub expires: String,
    pub expected_fingerprint: Option<String>,
    pub min_assurance: Option<String>,
    pub max_uses: u64,
    /// `issued`, `consumed`, `expired` or `revoked`.
    pub status: String,
    pub created_at: String,
    pub created_by: String,
}

impl InviteView {
    fn of(invitation: &Invitation, status: &str) -> Self {
        Self {
            invite_id: uuid_text(&invitation.invite_id),
            selector: invitation.selector.to_string(),
            tasks: invitation.tasks.iter().map(TaskView::from).collect(),
            expires: rfc3339(invitation.expires),
            expected_fingerprint: invitation.expected_fingerprint.clone(),
            min_assurance: invitation.min_assurance.map(|p| p.as_str().to_owned()),
            max_uses: invitation.max_uses,
            status: status.to_owned(),
            created_at: rfc3339(invitation.created_at),
            created_by: invitation.created_by.clone(),
        }
    }
}

/// `GET /host/v1/members/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invites {
    pub invites: Vec<InviteView>,
}

/// What deleting an invitation answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteDeleted {
    pub receipt: Receipt,
}

/// A membership's party, as the Host API spells it: a space, by its identifier and plane id, on
/// its Host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceView {
    pub identifier: String,
    pub plane_id: String,
    pub host_id: String,
    pub epoch: u64,
    /// The fingerprint of the Host identity's first key.
    pub fingerprint: String,
}

impl From<&SpaceRef> for SpaceView {
    fn from(space: &SpaceRef) -> Self {
        Self {
            identifier: space.identifier.to_string(),
            plane_id: uuid_text(&space.plane_id),
            host_id: uuid_text(&space.host_id),
            epoch: space.epoch,
            fingerprint: space.fingerprint.clone(),
        }
    }
}

/// A lease policy, as the Host API spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasePolicyView {
    pub max_session_seconds: u64,
    pub offline_grace_seconds: u64,
    pub clock_skew_seconds: u64,
    pub dormant_after_seconds: u64,
    pub revoke_after_seconds: u64,
}

impl From<&LeasePolicy> for LeasePolicyView {
    fn from(policy: &LeasePolicy) -> Self {
        Self {
            max_session_seconds: policy.max_session_seconds,
            offline_grace_seconds: policy.offline_grace_seconds,
            clock_skew_seconds: policy.clock_skew_seconds,
            dormant_after_seconds: policy.dormant_after_seconds,
            revoke_after_seconds: policy.revoke_after_seconds,
        }
    }
}

/// One membership, as an operator reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    pub membership_id: String,
    /// This Host's role in it.
    pub role: String,
    pub status: String,
    /// The fence: one more at every manifest; 0 while pending.
    pub epoch: u64,
    /// What `expected_revision` names.
    pub revision: u64,
    pub coordinator: SpaceView,
    pub member: SpaceView,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    pub member_assurance: String,
    /// The lease policy the manifest signs; `null` while pending.
    pub lease_policy: Option<LeasePolicyView>,
    /// The manifest in force, COSE_Sign1 base64url; `null` while pending.
    pub manifest: Option<String>,
    pub updated_at: String,
    /// The coordinator's last session of any task, from its own clock; `null` on a member or
    /// before the first (WP-4.4).
    pub last_session_at: Option<String>,
    /// The assurance binding the manifest signs; `null` when it signs none (WP-4.2).
    #[serde(default)]
    pub assurance: Option<AssuranceView>,
    /// While the coordinator appraises the tasks' controls: what the policy wants, what the
    /// declaration meets and the nonce evidence binds to; `null` otherwise (WP-4.2).
    #[serde(default)]
    pub appraisal: Option<AppraisalView>,
    /// Held for review since a peer named this epoch, which this coordinator never issued: no
    /// task until it is revoked (WP-4.3); `null` when not held.
    #[serde(default)]
    pub held_epoch: Option<u64>,
    /// Per task, what the coordinator observed: its last session and the member's last report,
    /// labelled member-reported (WP-4.4); empty on a member.
    #[serde(default)]
    pub task_progress: Vec<TaskObservedView>,
    /// The member's audit trails whose last checkpoint the coordinator refused as a fork of the
    /// trail it keeps: a sealed day rewritten (BUG-0154); empty on a member and when none.
    #[serde(default)]
    pub audit_forks: Vec<AuditForkView>,
    /// The member record the manifest signs (WP-10.1); `null` while pending.
    #[serde(default)]
    pub member_id: Option<String>,
    /// The member's name: the manifest's, or while pending the one requested; `null` when none.
    #[serde(default)]
    pub name: Option<String>,
    /// The member's groups: the manifest's, or while pending the ones requested.
    #[serde(default)]
    pub groups: Vec<String>,
    /// `control`, or `null` for a membership of no kind (iteration 05, decision C1).
    #[serde(default)]
    pub kind: Option<String>,
    /// On a member, for a live `control` membership: `in_force`, or `ignored` when another
    /// coordinator is in force (iteration 05, decision C6); `null` otherwise.
    #[serde(default)]
    pub control_state: Option<String>,
    /// On a member, the address it dials its coordinator at; `null` on a coordinator.
    #[serde(default)]
    pub coordinator_address: Option<String>,
    /// The other Host's Authority Plane, as the enrollment carried it (iteration 05, decision
    /// C7); `null` for a membership enrolled before.
    #[serde(default)]
    pub authority: Option<AuthorityView>,
    /// The difference the last pass found between the two Hosts' Authority Planes, both named;
    /// `null` when none.
    #[serde(default)]
    pub authority_mismatch: Option<String>,
    /// On a coordinator, where the member last said it is reached, labelled member-reported
    /// (iteration 05, decision C8); `null` on a member and before the first report.
    #[serde(default)]
    pub member_endpoints: Option<MemberEndpointsView>,
    /// On a member, for a live membership, each task of its manifest as the last lease this
    /// incarnation kept for it stands: `unleased`, `live`, `grace` or `offline` (BUG-0437);
    /// empty on a coordinator, while pending and once the membership ended.
    #[serde(default)]
    pub task_leases: Vec<TaskLeaseView>,
}

/// Where one task of a member's membership stands, by the last lease this incarnation kept for it
/// and the offline grace the manifest in force signs (BUG-0437): what a `policy.mirror` task's
/// mirrors are served by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLeaseView {
    pub task_id: String,
    /// `unleased`: no lease kept since this Host started, nothing bounds it yet; `live`: its
    /// lease runs; `grace`: its lease expired and the offline grace runs; `offline`: past both,
    /// what it mirrors is not served until a session leases it again.
    pub state: String,
    /// When the lease kept expires or expired, RFC 3339; `null` while `unleased`.
    #[serde(default)]
    pub lease_expires_at: Option<String>,
    /// When the offline grace ends or ended, counted from the lease's issue, RFC 3339; `null`
    /// while `unleased`.
    #[serde(default)]
    pub grace_until: Option<String>,
}

/// Where a member said it is reached: informative, never dialed by the coordinator (iteration 05,
/// decision C8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEndpointsView {
    /// Its Host listener; `null` when it reports none.
    #[serde(default)]
    pub admin: Option<String>,
    /// Its Server Host; `null` when it reports none.
    #[serde(default)]
    pub telemetry: Option<String>,
    /// When the coordinator received them, RFC 3339.
    pub reported_at: String,
}

/// One resource of a member's report, as the member stated it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressResourceView {
    pub resource: String,
    pub state: String,
    #[serde(default)]
    pub frontier: Option<String>,
    #[serde(default)]
    pub checkpoint_digest: Option<String>,
    /// When the member says it verified, RFC 3339; never the coordinator's time.
    #[serde(default)]
    pub verified_at: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// A member's last report of one task: what it says it did, not proof that it is reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberReportedView {
    pub report_seq: u64,
    pub manifest_epoch: u64,
    /// The member's incarnation that reported, hex.
    pub member_boot_id: String,
    /// When the member says it reported, RFC 3339.
    pub reported_at: String,
    /// When this coordinator received it, RFC 3339.
    pub received_at: String,
    pub resources: Vec<ProgressResourceView>,
}

/// What a coordinator observed of one task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskObservedView {
    pub task_id: String,
    /// The last session leased for the task, from the coordinator's clock, RFC 3339.
    #[serde(default)]
    pub last_session_at: Option<String>,
    /// The member's last report; `null` before the first.
    #[serde(default)]
    pub member_reported: Option<MemberReportedView>,
    /// Whether that report is past its session bound or of another epoch.
    pub stale: bool,
    /// The `zone.secrets` receipts, one per resource: the versions received and confirmed, never
    /// a key, witness or confirmation value (WP-4.7); empty before the first and for any other
    /// task.
    #[serde(default)]
    pub zone_receipts: Vec<ZoneReceiptView>,
}

/// What a member confirmed it received of one `zone.secrets` task (WP-4.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneReceiptView {
    /// The resource the keys were delivered over.
    pub resource: String,
    pub manifest_epoch: u64,
    /// When the coordinator verified the confirmation, RFC 3339.
    pub confirmed_at: String,
    /// `sha256:` hex of the transcript.
    pub transcript_digest: String,
    pub keys: Vec<ZoneTupleView>,
    /// Whether the keys confirmed are of an older version than the coordinator's root delivers
    /// at now: the member receives the new version at its next pass (BUG-0097).
    #[serde(default)]
    pub behind: bool,
}

/// One key a member received: its coordinates, never its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneTupleView {
    pub purpose: String,
    pub zone_id: String,
    pub scope: String,
    pub version: u64,
}

impl ZoneReceiptView {
    fn of(receipt: &crate::membership::zone::Receipt, root: Option<u64>) -> Self {
        let held = receipt.tuples.iter().map(|tuple| tuple.version).max();
        Self {
            behind: root.is_some_and(|root| held.is_some_and(|held| held < root)),
            resource: receipt.resource.clone(),
            manifest_epoch: receipt.epoch,
            confirmed_at: rfc3339(receipt.confirmed_at),
            transcript_digest: format!(
                "sha256:{}",
                receipt
                    .transcript_digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
            keys: receipt
                .tuples
                .iter()
                .map(|tuple| ZoneTupleView {
                    purpose: tuple.purpose.as_str().to_owned(),
                    zone_id: uuid_text(&tuple.zone),
                    scope: uuid_text(&tuple.scope),
                    version: tuple.version,
                })
                .collect(),
        }
    }
}

impl MemberReportedView {
    fn of(report: &crate::membership::record::TaskProgress, received_at: u64) -> Self {
        Self {
            report_seq: report.report_seq,
            manifest_epoch: report.manifest_epoch,
            member_boot_id: report
                .member_boot_id
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            reported_at: rfc3339(report.reported_at),
            received_at: rfc3339(received_at),
            resources: report
                .resources
                .iter()
                .map(|resource| ProgressResourceView {
                    resource: resource.resource.clone(),
                    state: resource.state.clone(),
                    frontier: resource.frontier.clone(),
                    checkpoint_digest: resource.checkpoint_digest.as_ref().map(ToString::to_string),
                    verified_at: resource.verified_at.map(rfc3339),
                    reason: resource.reason.clone(),
                })
                .collect(),
        }
    }
}

impl TaskObservedView {
    fn of(observed: &crate::membership::progress::Observed, root: Option<u64>) -> Self {
        Self {
            task_id: observed.task_id.clone(),
            last_session_at: observed.last_session_at.map(rfc3339),
            member_reported: observed
                .progress
                .as_ref()
                .map(|(report, received_at)| MemberReportedView::of(report, *received_at)),
            stale: observed.stale,
            zone_receipts: observed
                .zone_receipts
                .iter()
                .map(|receipt| ZoneReceiptView::of(receipt, root))
                .collect(),
        }
    }
}

/// A member's last report of one resource, as the catalog shows it (WP-4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServingProgressView {
    pub report_seq: u64,
    /// When the member says it reported, RFC 3339.
    pub reported_at: String,
    /// When the coordinator received it, RFC 3339.
    pub received_at: String,
    /// What the member says of the resource; `null` when the report does not name it.
    #[serde(default)]
    pub state: Option<String>,
    /// The checkpoint the member says it verified last.
    #[serde(default)]
    pub checkpoint_digest: Option<String>,
    pub stale: bool,
}

/// One member assigned to serve a resource, as `GetLedger` shows it: assignment and
/// observations, not a guarantee that it serves now (WP-4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServingMemberView {
    pub host_id: String,
    pub membership_id: String,
    pub task_id: String,
    /// What the member declared, never rendered as verified.
    pub declared_assurance: String,
    /// The coordinator's appraisal; `null` when the manifest signs no binding.
    #[serde(default)]
    pub assurance_binding_status: Option<AssuranceView>,
    /// `live` while a session's lease runs, `none` otherwise.
    pub lease_state: String,
    #[serde(default)]
    pub last_session_at: Option<String>,
    /// The member's last report, labelled member-reported; `null` before the first.
    #[serde(default)]
    pub progress: Option<ServingProgressView>,
}

/// One claim of a binding, without the record it cites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimView {
    pub control: String,
    pub class: String,
    pub by: String,
}

/// An assurance binding, as an operator reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssuranceView {
    /// `accepted` or `revoked`.
    pub verdict: String,
    /// Whether it admits tasks now: accepted, unexpired and, on the coordinator, under the policy
    /// in force.
    pub current: bool,
    pub policy_revision: String,
    pub task_ids: Vec<String>,
    pub claims: Vec<ClaimView>,
    pub appraised_by: String,
    pub issued_at: String,
    pub expires_at: String,
    /// What a task admission answers it by.
    pub binding_digest: String,
}

/// One control the tasks require, as the policy and the declaration stand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementView {
    pub control: String,
    /// The least class the policy wants; `null` when it does not appraise the control, which
    /// makes the task unapprovable.
    pub wants: Option<String>,
    /// Whether the member's declaration meets it.
    pub declared: bool,
}

/// The appraisal state of a membership whose tasks require controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppraisalView {
    pub policy_revision: String,
    /// The nonce evidence for this revision binds to, base64url: it changes with every revision.
    pub nonce: String,
    pub requirements: Vec<RequirementView>,
}

/// What the views read beside a membership.
struct Viewing<'a> {
    appraisal: &'a Appraisal,
    coordinator: Option<[u8; 16]>,
    now: u64,
    store: &'a Store,
    /// The `control` memberships this Host ignores, read once per answer (iteration 05, C6).
    ignored: std::collections::BTreeMap<[u8; 16], [u8; 16]>,
    /// The differences of Authority Plane the last passes found (iteration 05, C7).
    drift: std::collections::BTreeMap<[u8; 16], String>,
    /// This Host's incarnation: the leases it kept are the ones a member's tasks stand by
    /// (BUG-0437); `None` without an identity.
    boot_id: Option<[u8; 16]>,
}

impl AssuranceView {
    fn of(binding: &AssuranceBinding, current: bool) -> Self {
        Self {
            verdict: binding.verdict.as_str().to_owned(),
            current,
            policy_revision: binding.policy_revision.to_string(),
            task_ids: binding.task_ids.clone(),
            claims: binding
                .claims
                .iter()
                .map(|claim| ClaimView {
                    control: claim.control.name().to_owned(),
                    class: claim.class.as_str().to_owned(),
                    by: claim.by.clone(),
                })
                .collect(),
            appraised_by: binding.appraised_by.clone(),
            issued_at: rfc3339(binding.issued_at),
            expires_at: rfc3339(binding.expires_at),
            binding_digest: binding
                .digest()
                .map(|digest| digest.to_string())
                .unwrap_or_default(),
        }
    }
}

/// One audit trail of a member whose checkpoint the coordinator refused as a fork (BUG-0154).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditForkView {
    /// The trail: its class and resource.
    pub trail: String,
    /// `sha256:` hex of the last checkpoint the coordinator keeps of it.
    pub kept_checkpoint: String,
    /// `sha256:` hex of the checkpoint refused.
    pub offered_checkpoint: String,
    /// When the coordinator refused it, RFC 3339.
    pub detected_at: String,
}

impl MemberView {
    fn of(held: &Held, viewing: &Viewing<'_>) -> Self {
        use crate::membership::record::MembershipKind;
        let (selector, tasks) = match &held.manifest {
            Some((manifest, ..)) => (&manifest.selector, &manifest.tasks),
            None => (&held.request.selector, &held.request.tasks),
        };
        let id = &held.request.membership_id;
        let kind = MembershipKind::of(tasks);
        let binding = held
            .manifest
            .as_ref()
            .and_then(|(manifest, ..)| manifest.assurance_binding.as_ref());
        let assurance = binding.map(|binding| {
            let current = match held.role {
                Role::Coordinator => viewing.appraisal.is_current(binding, viewing.now),
                // The member cannot read its coordinator's policy: the verdict and the expiry.
                Role::Member => {
                    binding.verdict == crate::membership::record::Verdict::Accepted
                        && viewing.now < binding.expires_at
                }
            };
            AssuranceView::of(binding, current)
        });
        // The coordinator's appraisal state, while it can still appraise: pending or active.
        let appraisal = viewing
            .coordinator
            .filter(|_| {
                held.role == Role::Coordinator
                    && matches!(held.status, Status::Pending | Status::Active)
            })
            .and_then(|coordinator| {
                let requirements = viewing
                    .appraisal
                    .requirements(tasks, held.request.member_assurance)
                    .ok()?;
                if requirements.is_empty() {
                    return None;
                }
                let state = match &held.manifest {
                    Some((_, _, digest)) => digest.clone(),
                    None => {
                        permguard_objects::digest::Digest::compute(&held.request.encode().ok()?)
                    }
                };
                Some(AppraisalView {
                    policy_revision: viewing.appraisal.policy.revision().to_string(),
                    nonce: URL_SAFE_NO_PAD.encode(appraisal::nonce(
                        &coordinator,
                        &held.request.membership_id,
                        &state,
                    )),
                    requirements: requirements
                        .into_iter()
                        .map(|requirement| RequirementView {
                            control: requirement.control.name().to_owned(),
                            wants: requirement.wants.map(|class| class.as_str().to_owned()),
                            declared: requirement.declared,
                        })
                        .collect(),
                })
            });
        // What the coordinator observed of each task: a store that cannot be read shows nothing
        // rather than a guess.
        let task_progress: Vec<TaskObservedView> = match (&held.manifest, held.role) {
            (Some((manifest, ..)), Role::Coordinator) => viewing
                .store
                .observed(manifest, viewing.now)
                .map(|observed| {
                    let root = viewing.store.root_version();
                    observed
                        .iter()
                        .map(|task| TaskObservedView::of(task, root))
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let last_session_at = task_progress
            .iter()
            .filter_map(|task| task.last_session_at.clone())
            .max();
        // The forks of its audit trails the coordinator found: a store that cannot be read shows
        // nothing rather than a guess.
        let audit_forks: Vec<AuditForkView> = match held.role {
            Role::Coordinator => viewing
                .store
                .audit_forks(&held.request.membership_id)
                .map(|forks| {
                    forks
                        .into_iter()
                        .map(|fork| AuditForkView {
                            trail: fork.trail,
                            kept_checkpoint: format!(
                                "sha256:{}",
                                permguard_core::encoding::hex(&fork.kept)
                            ),
                            offered_checkpoint: format!(
                                "sha256:{}",
                                permguard_core::encoding::hex(&fork.offered)
                            ),
                            detected_at: rfc3339(fork.detected_at),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            Role::Member => Vec::new(),
        };
        // Where each task stands by the lease this incarnation kept (BUG-0437): a lease that
        // cannot be read shows its task as nothing rather than a guess.
        let task_leases: Vec<TaskLeaseView> = match (&held.manifest, held.role, viewing.boot_id) {
            (Some((manifest, ..)), Role::Member, Some(boot_id)) if !held.status.is_terminal() => {
                manifest
                    .tasks
                    .iter()
                    .filter_map(|task| {
                        let bounds = crate::membership::member::Member::lease_bounds(
                            viewing.store,
                            id,
                            &task.task_id,
                            &boot_id,
                        )
                        .ok()?;
                        Some(TaskLeaseView::of(&task.task_id, bounds, viewing.now))
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        Self {
            membership_id: uuid_text(&held.request.membership_id),
            role: held.role.as_str().to_owned(),
            status: held.status.as_str().to_owned(),
            epoch: held.epoch(),
            revision: held.revision,
            coordinator: (&held.request.coordinator).into(),
            member: (&held.request.member).into(),
            selector: selector.to_string(),
            tasks: tasks.iter().map(TaskView::from).collect(),
            member_assurance: held.request.member_assurance.as_str().to_owned(),
            lease_policy: held
                .manifest
                .as_ref()
                .map(|(manifest, ..)| (&manifest.lease_policy).into()),
            manifest: held
                .manifest
                .as_ref()
                .map(|(_, envelope, _)| URL_SAFE_NO_PAD.encode(envelope)),
            updated_at: rfc3339(held.updated_at),
            last_session_at,
            assurance,
            appraisal,
            held_epoch: held.held_epoch,
            task_progress,
            audit_forks,
            member_id: held
                .manifest
                .as_ref()
                .map(|(manifest, ..)| uuid_text(&manifest.member_record.member_id)),
            name: match &held.manifest {
                Some((manifest, ..)) => Some(manifest.member_record.name.clone()),
                None => held.request.name.clone(),
            },
            groups: match &held.manifest {
                Some((manifest, ..)) => manifest.member_record.groups.clone(),
                None => held.request.groups.clone().unwrap_or_default(),
            },
            kind: kind.map(|kind| kind.as_str().to_owned()),
            control_state: (held.role == Role::Member
                && !held.status.is_terminal()
                && kind == Some(MembershipKind::Control))
            .then(|| {
                if viewing.ignored.contains_key(id) {
                    "ignored"
                } else {
                    "in_force"
                }
                .to_owned()
            }),
            coordinator_address: match held.role {
                Role::Member => held.request.coordinator_address.clone(),
                Role::Coordinator => None,
            },
            authority: held.request.authority.clone().map(Into::into),
            authority_mismatch: viewing.drift.get(id).cloned(),
            member_endpoints: match held.role {
                Role::Coordinator => viewing.store.reported_endpoints(id).map(|(endpoints, at)| {
                    MemberEndpointsView {
                        admin: endpoints.admin,
                        telemetry: endpoints.telemetry,
                        reported_at: rfc3339(at),
                    }
                }),
                Role::Member => None,
            },
            task_leases,
        }
    }
}

/// A required task of a member's active membership past its lease and its offline grace
/// (BUG-0437).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OfflineTask {
    pub membership_id: [u8; 16],
    pub task_id: String,
    pub task_type: TaskType,
    /// When its grace ended, Unix seconds.
    pub grace_until: u64,
    pub offline_grace_seconds: u64,
}

impl TaskLeaseView {
    fn of(task_id: &str, bounds: Option<crate::membership::member::LeaseBounds>, now: u64) -> Self {
        Self {
            task_id: task_id.to_owned(),
            state: bounds
                .map_or("unleased", |bounds| bounds.standing(now).as_str())
                .to_owned(),
            lease_expires_at: bounds.map(|bounds| rfc3339(bounds.expires_at)),
            grace_until: bounds.map(|bounds| rfc3339(bounds.grace_until)),
        }
    }
}

/// `GET /host/v1/members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Members {
    pub members: Vec<MemberView>,
}

/// `POST …/{id}/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveMember {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub expected_revision: u64,
    /// A narrowing of the request: never wider.
    #[serde(default)]
    pub narrow: Option<NarrowView>,
    #[serde(default)]
    pub lease_policy: Option<LeasePolicyView>,
    /// What the tasks' controls are appraised with (WP-4.2).
    #[serde(default)]
    pub assurance: Option<AssuranceOffer>,
    /// The member name (WP-10.1): 1 to 63 of `a-z`, `0-9`, `-`, `_`, `.`.
    #[serde(default)]
    pub name: Option<String>,
    /// The member's groups (WP-10.1), sorted, each once.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

/// An operator's approval of one control: an accountable risk decision, with its reason and
/// expiry; the principal is the caller's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalView {
    pub control: String,
    pub reason: String,
    pub expires_at: String,
}

/// One piece of evidence for a registered verifier, base64url; kept by its digest alone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceView {
    pub verifier: String,
    pub evidence: String,
}

impl std::fmt::Debug for EvidenceView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidenceView")
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

/// What an approval brings for the controls the tasks require.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssuranceOffer {
    #[serde(default)]
    pub approvals: Vec<ApprovalView>,
    #[serde(default)]
    pub evidence: Vec<EvidenceView>,
}

/// `POST …/{id}/appraise`: the binding of an active membership renewed, or revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppraiseMember {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub expected_revision: u64,
    #[serde(default)]
    pub approvals: Vec<ApprovalView>,
    #[serde(default)]
    pub evidence: Vec<EvidenceView>,
    /// Revokes the binding instead: it admits no task from then on.
    #[serde(default)]
    pub revoke: Option<RevokeBinding>,
}

/// Why a binding is revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeBinding {
    pub reason: String,
}

/// The approvals and evidence of a request, read.
fn offer(
    approvals: &[ApprovalView],
    evidence: &[EvidenceView],
) -> Result<(Vec<Approval>, Vec<Evidence>), Refusal> {
    let approvals = approvals
        .iter()
        .map(|view| {
            let control = view.control.parse::<Control>().map_err(invalid)?;
            // Spelled exactly, as a task's requirement is.
            if control.name() != view.control {
                return Err(invalid(format!(
                    "`{}` is not a control's name",
                    view.control
                )));
            }
            Ok(Approval {
                control,
                reason: view.reason.clone(),
                expires_at: time(&view.expires_at, "expires_at")?,
            })
        })
        .collect::<Result<_, Refusal>>()?;
    if evidence.len() > appraisal::MAX_EVIDENCE_ITEMS {
        return Err(invalid(format!(
            "at most {} pieces of evidence",
            appraisal::MAX_EVIDENCE_ITEMS
        )));
    }
    let evidence = evidence
        .iter()
        .map(|view| {
            Ok(Evidence {
                verifier: view.verifier.clone(),
                evidence: URL_SAFE_NO_PAD
                    .decode(&view.evidence)
                    .map_err(|_| invalid("`evidence` is base64url"))?,
            })
        })
        .collect::<Result<_, Refusal>>()?;
    Ok((approvals, evidence))
}

/// An approval's narrowing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrowView {
    pub selector: String,
    pub tasks: Vec<TaskView>,
}

/// `POST …/{id}/reject`, `suspend`, `resume`, `fence`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeMember {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub expected_revision: u64,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST …/{id}/record`: the member renamed, its groups changed, or both (WP-10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeMemberRecord {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The revision of the membership `{id}` names.
    pub expected_revision: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

/// What a transition answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberChanged {
    /// The receipt; its revision is the membership's.
    pub receipt: Receipt,
    pub status: String,
    pub epoch: u64,
    /// The manifest issued, COSE_Sign1 base64url.
    pub manifest: String,
}

/// `POST …/{id}/revoke/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanMemberRevoke {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub reason: String,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// `POST …/{id}/revoke/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunMemberRevoke {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// `POST /host/v1/memberships/join`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinMembership {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub coordinator: CoordinatorView,
    pub invite_id: String,
    /// The token the coordinator's operator handed over, base64url; never kept.
    pub token: String,
    pub requested: NarrowView,
    /// The member name (WP-10.1): 1 to 63 of `a-z`, `0-9`, `-`, `_`, `.`.
    #[serde(default)]
    pub name: Option<String>,
    /// The member's groups (WP-10.1), sorted, each once.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

/// Never the token: a `{:?}` must not put an invitation's secret in a log.
impl std::fmt::Debug for JoinMembership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinMembership")
            .field("idempotency", &self.idempotency)
            .field("invite_id", &self.invite_id)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// What an invitation says of its coordinator, out of band with the token: where and who it is
/// are the Control Plane the joining space follows (`dataPlane.control`), never the invitation's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorView {
    /// The Authority Plane the coordinator trusts, as its invitation named it (iteration 05,
    /// decision C7); absent from an older coordinator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<AuthorityView>,
}

/// `POST /host/v1/memberships/{id}/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncMembership {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// `POST /host/v1/members/{id}/verify` on either side of a membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyMember {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// One verification operation: immediate proof by a member, or a durable challenge scheduled by
/// its coordinator for the next inbound proven peer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberVerification {
    pub receipt: Receipt,
    pub membership_id: String,
    /// `proved` or `scheduled`.
    pub status: String,
    /// RFC 3339, present for a durable coordinator schedule.
    pub scheduled_at: Option<String>,
    pub member: MemberView,
}

/// A membership refusal, as the Host API answers it.
/// The codes a peer answers when it cannot take a request now and may later: a transport that did
/// not reach it, or a coordinator busy or starting. Anything else it refused is its decision.
pub const TRANSIENT_PEER_CODES: [&str; 2] =
    [codes::common::UNAVAILABLE, codes::common::PLANE_NOT_READY];

/// What the coordinator, or the transport to it, answered a membership request with, when that
/// is what refused it: the code [`refusal_of`] keeps, internal, beside the one the caller sees.
pub fn peer_code(refusal: &Refusal) -> Option<&str> {
    refusal
        .error()?
        .internal_detail()?
        .strip_prefix('`')?
        .split('`')
        .next()
}

/// Whether a membership request may succeed if asked again: refused by nothing but the transport
/// or a coordinator that could not take it now. A peer's own refusal, its session's included, is
/// final.
pub fn retryable(refusal: &Refusal) -> bool {
    match refusal.error() {
        Some(error) if error.class() == ErrorClass::Unavailable => {
            error.code() != codes::host::PEER_CLIENT_UNCONFIGURED
                && peer_code(refusal).is_none_or(|code| TRANSIENT_PEER_CODES.contains(&code))
        }
        _ => false,
    }
}

/// A reason is recorded in the audit trail, which takes nothing shaped like a secret (BUG-0153).
pub(super) const REASON_SECRET: &str =
    "`reason` is shaped like a token, a key or a proof: it is recorded in the audit trail";

/// Whether a coordinator's refusal, or this Host's of it, says the Control Plane the membership
/// names was proved by another Host than the one it names: what a coordinator whose identity was
/// reset looks like from its members (BUG-0164).
pub fn coordinator_changed(reason: &str) -> bool {
    reason.contains(crate::session::ANOTHER_HOST)
}

/// What a member is told when its coordinator answers as another Host (BUG-0164).
const COORDINATOR_CHANGED: &str = "the Control Plane the membership names is proved by another \
     Host than the one it names: if its identity was reset, its memberships ended there; end \
     this one on this Host with `permguard host members revoke plan <id>` and `revoke run`, which \
     records it `orphaned`, and join the coordinator's new identity with a new invitation";

pub fn refusal_of(error: MembershipError) -> Refusal {
    // What the coordinator refused keeps its code where the caller can act on it; a transport
    // failure is `unavailable`, its detail internal.
    if let MembershipError::Remote { code, reason } = &error {
        // What the peer said, kept internal as it said it: [`peer_code`] reads it there.
        let said = code;
        if code == codes::host::SESSION_REFUSED && coordinator_changed(reason) {
            return Refusal::Api(
                permguard_core::ApiError::new(
                    ErrorClass::Conflict,
                    codes::host::SESSION_REFUSED,
                    COORDINATOR_CHANGED,
                )
                .with_internal(format!("`{said}`: {reason}")),
            );
        }
        let (class, code) = match code.as_str() {
            codes::host::ENROLLMENT_REFUSED => {
                (ErrorClass::Validation, codes::host::ENROLLMENT_REFUSED)
            }
            codes::common::INVALID_ARGUMENT => {
                (ErrorClass::Validation, codes::common::INVALID_ARGUMENT)
            }
            codes::host::MEMBERSHIP_UNKNOWN => {
                (ErrorClass::NotFound, codes::host::MEMBERSHIP_UNKNOWN)
            }
            // The name the join asked for is another live member Host's (BUG-0289).
            codes::host::MEMBER_NAME_TAKEN => {
                (ErrorClass::Conflict, codes::host::MEMBER_NAME_TAKEN)
            }
            codes::host::IDENTITY_RESET_INCOMPLETE => {
                (ErrorClass::Conflict, codes::host::IDENTITY_RESET_INCOMPLETE)
            }
            // This Host's own peer client could not be used (WP-2.11): said as such, the detail
            // kept internal.
            codes::host::PEER_CLIENT_UNCONFIGURED => (
                ErrorClass::Unavailable,
                codes::host::PEER_CLIENT_UNCONFIGURED,
            ),
            _ => (ErrorClass::Unavailable, codes::common::UNAVAILABLE),
        };
        let message = if code == codes::host::MEMBER_NAME_TAKEN {
            "the coordinator refused the member name asked for: another live member Host holds \
             it; choose another name, or revoke that Host's memberships first"
        } else {
            "the coordinator did not complete it"
        };
        return Refusal::Api(
            permguard_core::ApiError::new(class, code, message)
                .with_internal(format!("`{said}`: {reason}")),
        );
    }
    if let MembershipError::Fenced(message) = &error {
        return Refusal::Denied(permguard_core::AccessDenial::Forbidden {
            code: codes::iam::TENANT_FENCED,
            message: message.clone(),
        });
    }
    let class = match &error {
        MembershipError::Unknown(_) => ErrorClass::NotFound,
        MembershipError::Conflict { expected, current } => {
            return Refusal::revision_mismatch(*expected, *current);
        }
        MembershipError::Transition { .. }
        | MembershipError::HostRevoked(_)
        | MembershipError::Equivocation(_)
        | MembershipError::NotSuccessor(_)
        | MembershipError::Held(_)
        | MembershipError::NameTaken(_)
        | MembershipError::RecordConflict(_)
        | MembershipError::MembershipConflict(_)
        | MembershipError::AuthorityMismatch(_)
        | MembershipError::OutOfOrder(_) => ErrorClass::Conflict,
        MembershipError::AssuranceUnavailable(_)
        | MembershipError::Ring(_)
        | MembershipError::Unavailable(_)
        | MembershipError::Storage(_) => ErrorClass::Unavailable,
        _ => ErrorClass::Validation,
    };
    let code = match &error {
        MembershipError::Widened(_) => codes::host::MEMBERSHIP_WIDENED,
        MembershipError::TaskUnserved(_) => codes::host::TASK_UNSERVED,
        other => code_of(other),
    };
    if matches!(error, MembershipError::Storage(_)) {
        return Refusal::Api(
            permguard_core::ApiError::new(class, code, "the membership operation did not complete")
                .with_internal(error.to_string()),
        );
    }
    Refusal::new(class, code, error.to_string())
}

fn failure(error: MembershipError) -> Failure<Refusal> {
    if error.is_indeterminate() {
        Failure::Indeterminate(refusal_of(error))
    } else {
        Failure::Refused(refusal_of(error))
    }
}

impl HostApi {
    /// The one membership side of this Host, when it keeps exactly one: what a call that names
    /// no space is about.
    pub(super) fn memberships(&self) -> Result<&MembershipService, Refusal> {
        match self.memberships.as_slice() {
            [] => Err(Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "no membership store is open on this process",
            )),
            [only] => Ok(only),
            several => Err(invalid(format!(
                "this Host keeps the memberships of several spaces ({}): ask the token for the \
                 space the call is about (`--space`)",
                several
                    .iter()
                    .map(|side| side.space.identifier().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// The membership side a call is about: the space its token is for (`req1-iam-community.md`
    /// APIs: a call to the Operations API carries a token for the space, for its memberships and
    /// grants), or the one side of a Host that keeps one.
    pub(super) fn memberships_of(&self, actor: &Actor) -> Result<&MembershipService, Refusal> {
        let audience = match actor {
            Actor::Authenticated(context) => context.audience(),
            Actor::Anonymous | Actor::Unmapped { .. } => None,
        };
        let space = audience
            .and_then(|audience| permguard_core::identifier::Identifier::parse(audience).ok())
            .filter(|audience| audience.kind() != permguard_core::identifier::Kind::Host);
        match space {
            Some(space) => self
                .memberships
                .iter()
                .find(|side| *side.space.identifier() == space)
                .map(AsRef::as_ref)
                .ok_or_else(|| {
                    Refusal::new(
                        ErrorClass::NotFound,
                        codes::common::NOT_FOUND,
                        format!("no space of this Host keeps the memberships of {space}"),
                    )
                }),
            None => self.memberships(),
        }
    }

    /// The membership side a call is about, as its store holds it now.
    pub(super) fn memberships_now_of(&self, actor: &Actor) -> Result<&MembershipService, Refusal> {
        let memberships = self.memberships_of(actor)?;
        memberships.store.catch_up();
        Ok(memberships)
    }

    /// The membership side of the space `plane_id`.
    pub(crate) fn side(&self, plane_id: crate::spaces::PlaneId) -> Option<&MembershipService> {
        self.sides().find(|side| side.space.plane_id() == plane_id)
    }

    /// Every membership side of this Host, in the order of their plane ids.
    pub(super) fn sides(&self) -> impl Iterator<Item = &MembershipService> {
        self.memberships.iter().map(AsRef::as_ref)
    }

    /// The side whose coordinated memberships cover `resource`, a zone being one Control Plane's;
    /// the one side of a Host that keeps one when none covers it.
    pub(super) fn coordinating_for(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Option<&MembershipService> {
        self.sides()
            .find(|side| {
                side.store.memberships().into_iter().any(|(_, held)| {
                    held.role == Role::Coordinator
                        && held.manifest.as_ref().is_some_and(|(manifest, ..)| {
                            manifest
                                .tasks
                                .iter()
                                .any(|task| task.selector.contains(resource))
                        })
                })
            })
            .or_else(|| self.memberships().ok())
    }

    /// Every membership side of this Host, each as its store holds it now.
    pub(super) fn sides_now(&self) -> Vec<&MembershipService> {
        self.sides().inspect(|side| side.store.catch_up()).collect()
    }

    /// The side that holds the membership `id`, of whatever role.
    pub(super) fn holding(&self, id: &[u8; 16]) -> Option<&MembershipService> {
        self.sides()
            .find(|side| side.store.membership(id).is_some())
    }

    /// The assurance profile this Host declares to a coordinator: the one its volume runs under.
    pub(super) fn declared_assurance(&self) -> Result<AssuranceProfile, Refusal> {
        self.assurance.profile.parse().map_err(|_| {
            Refusal::new(
                ErrorClass::Internal,
                codes::common::INTERNAL,
                "the assurance profile in force does not read back",
            )
        })
    }

    /// What the member views read beside a membership: the appraisal, this Host as coordinator
    /// (when its identity is open) and the time.
    fn viewing<'a>(&'a self, memberships: &'a MembershipService) -> Viewing<'a> {
        Viewing {
            appraisal: &memberships.appraisal,
            coordinator: self
                .host_identity()
                .ok()
                .map(crate::identity::Identity::host_id),
            now: self.time.now_secs(),
            store: &memberships.store,
            ignored: memberships.store.ignored(),
            drift: memberships.store.authority_drift(),
            boot_id: self.host_identity().ok().map(|identity| identity.boot_id()),
        }
    }

    /// Records why an operator changed a membership, inside the operation and before its change,
    /// under the operation's own action (BUG-0153): the `reason` a suspension, a resumption, a
    /// fence, a rejection or a revocation was asked with, which its phase records cannot carry. A
    /// record that cannot be written refuses the operation.
    fn record_reason(
        &self,
        applying: &Applying<'_>,
        action: &'static str,
        principal: &permguard_core::authz::Principal,
        membership_id: &str,
        reason: &str,
    ) -> Result<(), Failure<Refusal>> {
        let mutations = self.mutations().map_err(Failure::Refused)?;
        let operation_id = applying.operation_id();
        let facts = [("reason", Fact::Text(reason))];
        mutations
            .project(
                &AuditEvent::new(action, Subject::Principal(&principal.to_string()))
                    .issued_by(principal.issuer())
                    .in_operation(operation_id.as_bytes(), AuditPhase::Intent)
                    .with_outcome(AuditOutcome::Ok)
                    .on(membership_id)
                    .with_facts(&facts),
            )
            .map_err(|error| {
                Failure::Refused(Refusal::Api(
                    permguard_core::ApiError::new(
                        ErrorClass::Unavailable,
                        codes::common::UNAVAILABLE,
                        "the audit trail did not take the change's reason",
                    )
                    .with_internal(error),
                ))
            })
    }

    /// Records each operator approval an operation took, inside it, before its change: the
    /// principal, the scope, the reason and the expiry (WP-4.2). A record that cannot be written
    /// refuses the operation.
    fn record_approvals(
        &self,
        applying: &Applying<'_>,
        approvals: &[OperatorApproval],
    ) -> Result<(), Failure<Refusal>> {
        if approvals.is_empty() {
            return Ok(());
        }
        let mutations = self.mutations().map_err(Failure::Refused)?;
        let operation_id = applying.operation_id();
        for approval in approvals {
            let target = uuid_text(&approval.membership_id);
            let tasks = approval.task_ids.join(",");
            let record = approval
                .digest()
                .map_err(|error| failure(MembershipError::from(error)))?
                .to_string();
            let facts = [
                ("control", Fact::Text(approval.control.name())),
                ("tasks", Fact::Text(&tasks)),
                ("reason", Fact::Text(&approval.reason)),
                ("expires_at", Fact::Uint(approval.expires_at)),
                ("record", Fact::Text(&record)),
            ];
            mutations
                .project(
                    &AuditEvent::new(
                        AUDIT_ASSURANCE_APPROVED,
                        Subject::Principal(&approval.principal),
                    )
                    .in_operation(operation_id.as_bytes(), AuditPhase::Intent)
                    .with_outcome(AuditOutcome::Ok)
                    .on(&target)
                    .with_facts(&facts),
                )
                .map_err(|error| {
                    // Nothing changed yet: the approval is refused, never applied unrecorded.
                    Failure::Refused(Refusal::Api(
                        permguard_core::ApiError::new(
                            ErrorClass::Unavailable,
                            codes::common::UNAVAILABLE,
                            "the audit trail did not take the operator's approval",
                        )
                        .with_internal(error),
                    ))
                })?;
        }
        Ok(())
    }

    /// Records a binding's revocation inside its operation, before its change: the principal,
    /// the reason and the controls it revoked (WP-4.2). A record that cannot be written refuses
    /// the operation.
    fn record_revocation(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        manifest: &Manifest,
        reason: &str,
    ) -> Result<(), Failure<Refusal>> {
        let mutations = self.mutations().map_err(Failure::Refused)?;
        let operation_id = applying.operation_id();
        let target = uuid_text(&manifest.membership_id);
        let controls = manifest
            .assurance_binding
            .as_ref()
            .map(|binding| {
                binding
                    .claims
                    .iter()
                    .map(|claim| claim.control.name())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let facts = [
            ("controls", Fact::Text(&controls)),
            ("reason", Fact::Text(reason)),
        ];
        mutations
            .project(
                &AuditEvent::new(AUDIT_ASSURANCE_REVOKED, Subject::Principal(principal))
                    .in_operation(operation_id.as_bytes(), AuditPhase::Intent)
                    .with_outcome(AuditOutcome::Ok)
                    .on(&target)
                    .with_facts(&facts),
            )
            .map_err(|error| {
                Failure::Refused(Refusal::Api(
                    permguard_core::ApiError::new(
                        ErrorClass::Unavailable,
                        codes::common::UNAVAILABLE,
                        "the audit trail did not take the revocation",
                    )
                    .with_internal(error),
                ))
            })
    }

    pub(super) fn coordinator(&self) -> Result<Coordinator<'_>, Refusal> {
        Ok(Coordinator {
            identity: self.host_identity()?,
            rings: self.keys.rings(),
        })
    }

    /// `POST /host/v1/members/invites`.
    pub async fn create_invite(
        &self,
        actor: &Actor,
        invite: CreateInvite,
    ) -> Result<InviteCreated, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        // A retired identity offers nothing more.
        self.host_identity()?;
        let memberships = self.memberships_now_of(actor)?;
        if invite.max_uses != 1 {
            return Err(invalid("`max_uses` is 1: an invitation is used once"));
        }
        let offered = tasks(&invite.tasks)?;
        // `zone.secrets` is offered only by a Host that serves it, one running a Control Plane:
        // the approval refuses it `task_unserved` otherwise, and a member would join for keys it
        // never receives (BUG-0096).
        for task in offered
            .iter()
            .filter(|task| task.task_type == crate::membership::record::TaskType::ZoneSecrets)
        {
            if !memberships.capabilities.acts(
                task.task_type,
                task.version,
                crate::membership::record::Role::Coordinator,
            ) {
                return Err(Refusal::new(
                    ErrorClass::Validation,
                    codes::host::TASK_UNSERVED,
                    format!(
                        "this Host serves no `{}` version {} as a coordinator: it cannot offer it",
                        task.task_type.as_str(),
                        task.version
                    ),
                ));
            }
        }
        let new = NewInvite {
            selector: selector(&invite.selector)?,
            tasks: offered,
            expires: invite
                .expires
                .as_deref()
                .map(|text| time(text, "expires"))
                .transpose()?,
            expected_fingerprint: invite.expected_fingerprint.clone(),
            min_assurance: invite.min_assurance.as_deref().map(profile).transpose()?,
            name: invite.name.clone(),
            groups: invite.groups.clone(),
        };
        let mutation = Mutation {
            idempotency: invite.idempotency.clone(),
            expected_revision: None,
        };
        let now = self.time.now_secs();
        let by = admitted.principal.to_string();
        // The engine keeps what a mutation answers, to replay it: the token stays out of it, in
        // this cell, so it reaches the caller once and no file.
        let minted = std::cell::Cell::new(None::<[u8; 32]>);
        let issued = self.transact(
            DOMAIN,
            &admitted.principal,
            INVITE,
            AUDIT_INVITED,
            &mutation,
            &invite,
            None,
            || Ok(()),
            |applying| {
                let (invitation, token) = memberships
                    .store
                    .invite(applying, new.clone(), &by, now)
                    .map_err(failure)?;
                minted.set(Some(token));
                Ok(Applied {
                    revision: 0,
                    target: Some(uuid_text(&invitation.invite_id)),
                    value: InviteIssued {
                        receipt: self.receipt(applying.operation_id(), 0),
                        invite_id: uuid_text(&invitation.invite_id),
                        expires: rfc3339(invitation.expires),
                    },
                })
            },
            |_, _, _| Err(shown_once()),
        )?;
        // A retry is answered from the replay window, which holds no token.
        let token = minted.take().ok_or_else(shown_once)?;
        Ok(InviteCreated {
            receipt: issued.receipt,
            invite_id: issued.invite_id,
            token: URL_SAFE_NO_PAD.encode(token),
            expires: issued.expires,
            // The Authority Plane this Host trusts, for the member to compare before it sends
            // anything, and the sign that this Host reads the labels of iteration 05 (decisions
            // C7 and I5).
            authority: memberships.store.authority().map(Into::into),
        })
    }

    /// `GET /host/v1/members/invites`.
    pub fn invites(&self, actor: &Actor) -> Result<Invites, Refusal> {
        let _admitted = self.admit(actor, operations::MEMBERSHIP_READ)?;
        let now = self.time.now_secs();
        Ok(Invites {
            invites: self
                .memberships_now_of(actor)?
                .store
                .invitations(now)
                .iter()
                .map(|(invitation, status)| InviteView::of(invitation, status))
                .collect(),
        })
    }

    /// `DELETE /host/v1/members/invites/{id}`.
    pub async fn delete_invite(
        &self,
        actor: &Actor,
        id: &str,
        idempotency: Idempotency,
    ) -> Result<InviteDeleted, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let invite_id = id_of(id)?;
        let mutation = Mutation {
            idempotency,
            expected_revision: None,
        };
        let now = self.time.now_secs();
        self.transact(
            DOMAIN,
            &admitted.principal,
            INVITE_REVOKE,
            AUDIT_INVITE_REVOKED,
            &mutation,
            &id,
            Some(id.to_owned()),
            || Ok(()),
            |applying| {
                memberships
                    .store
                    .revoke_invite(applying, &invite_id, now)
                    .map_err(|error| match error {
                        MembershipError::Unknown(detail) => Failure::Refused(Refusal::new(
                            ErrorClass::NotFound,
                            codes::host::INVITE_UNKNOWN,
                            detail,
                        )),
                        other => failure(other),
                    })?;
                Ok(Applied {
                    revision: 0,
                    target: Some(id.to_owned()),
                    value: InviteDeleted {
                        receipt: self.receipt(applying.operation_id(), 0),
                    },
                })
            },
            |operation_id, revision, _| {
                Ok(InviteDeleted {
                    receipt: self.receipt(operation_id, revision),
                })
            },
        )
    }

    /// `GET /host/v1/members?status=`.
    pub fn members(&self, actor: &Actor, status: Option<&str>) -> Result<Members, Refusal> {
        let _admitted = self.admit(actor, operations::MEMBERSHIP_READ)?;
        let status = status
            .map(|text| {
                text.parse::<Status>()
                    .map_err(|_| invalid(format!("`{text}` is not a membership status")))
            })
            .transpose()?;
        let memberships = self.memberships_now_of(actor)?;
        let viewing = self.viewing(memberships);
        Ok(Members {
            members: memberships
                .store
                .memberships()
                .iter()
                .filter(|(_, held)| status.is_none_or(|status| held.status == status))
                .map(|(_, held)| MemberView::of(held, &viewing))
                .collect(),
        })
    }

    /// `GET /host/v1/members/{id}`.
    pub fn member(&self, actor: &Actor, id: &str) -> Result<MemberView, Refusal> {
        let _admitted = self.admit(actor, operations::MEMBERSHIP_READ)?;
        let memberships = self.memberships_now_of(actor)?;
        let held = memberships
            .store
            .membership(&id_of(id)?)
            .ok_or_else(|| refusal_of(MembershipError::Unknown(format!("no membership `{id}`"))))?;
        Ok(MemberView::of(&held, &self.viewing(memberships)))
    }

    /// The required origins of `resource` for `events.import` (WP-6.2c1, owner decision of
    /// 2026-10-19): the members this Host coordinates, active and not held, whose `events.ship`
    /// task covers it, each with its manifest in force; the revision digests their hosts and
    /// memberships. Empty without a membership store.
    pub fn import_origins(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Result<crate::membership::import::OriginSet, String> {
        for memberships in self.sides() {
            let origins = self.import_origins_in(memberships, resource)?;
            if !origins.origins.is_empty() {
                return Ok(origins);
            }
        }
        Ok(crate::membership::import::OriginSet::default())
    }

    pub(crate) fn import_origins_in(
        &self,
        memberships: &MembershipService,
        resource: &permguard_core::authz::Resource,
    ) -> Result<crate::membership::import::OriginSet, String> {
        let mut origins = Vec::new();
        let mut named = Vec::new();
        let mut pins = Vec::new();
        for (id, held) in memberships.store.memberships() {
            let Some((manifest, envelope, _)) = held.manifest.as_ref() else {
                continue;
            };
            if held.role != Role::Coordinator
                || held.status != Status::Active
                || held.held_epoch.is_some()
                || !manifest.tasks.iter().any(|task| {
                    task.task_type == TaskType::EventsShip && task.selector.contains(resource)
                })
            {
                continue;
            }
            let host_id = held.request.member.host_id;
            named.push((host_id, id));
            // Every manifest of the membership, oldest first: the sets its batches were sealed
            // under, retired ones included (after the review).
            let history: Vec<Manifest> = memberships
                .store
                .history(&id)
                .iter()
                .filter_map(|envelope| {
                    Sign1::decode(envelope)
                        .ok()
                        .and_then(|sign1| Manifest::decode(sign1.payload_unverified()).ok())
                })
                .collect();
            pins.push((host_id, crate::membership::import::origin_pins(&history)));
            origins.push(crate::membership::import::Origin {
                host_id,
                membership_id: id,
                manifest: envelope.clone(),
            });
        }
        origins.sort_by_key(|origin| origin.host_id);
        if origins
            .windows(2)
            .any(|pair| pair[0].host_id == pair[1].host_id)
        {
            // Two active memberships of one Host: its one stream cannot be named twice.
            return Err("a member holds two active memberships covering the resource".to_owned());
        }
        Ok(crate::membership::import::OriginSet {
            revision: crate::membership::import::revision(&named)
                .map_err(|error| error.to_string())?,
            origins,
            pins,
        })
    }

    /// The members this Host coordinates whose active `policy.mirror` task covers `resource`,
    /// with what it observed of them (WP-4.4): what the Control Plane's `GetLedger` answers
    /// beside a ledger, authorized there. Empty without a membership store.
    /// The member whose Host id is `host_id`, active or suspended, as its record names it (owner
    /// decision of 2026-11-15); `None` without memberships or for a Host id none of them names.
    pub fn member_named(&self, host_id: &[u8; 16]) -> Option<crate::composition::MemberName> {
        let record = self
            .sides()
            .find_map(|memberships| memberships.store.live_member(host_id))?;
        Some(crate::composition::MemberName {
            member_id: uuid_text(&record.member_id),
            name: record.name,
        })
    }

    pub fn serving_members(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Vec<ServingMemberView> {
        self.sides()
            .flat_map(|memberships| self.serving_members_in(memberships, resource))
            .collect()
    }

    pub(crate) fn serving_members_in(
        &self,
        memberships: &MembershipService,
        resource: &permguard_core::authz::Resource,
    ) -> Vec<ServingMemberView> {
        let viewing = self.viewing(memberships);
        let mut serving = Vec::new();
        for (id, held) in memberships.store.memberships() {
            let Some((manifest, ..)) = held.manifest.as_ref() else {
                continue;
            };
            if held.role != Role::Coordinator
                || held.status != Status::Active
                || held.held_epoch.is_some()
            {
                continue;
            }
            let live = memberships.live.of(&id);
            let observed_all = memberships
                .store
                .observed(manifest, viewing.now)
                .unwrap_or_default();
            for task in manifest.tasks.iter().filter(|task| {
                task.task_type == TaskType::PolicyMirror && task.selector.contains(resource)
            }) {
                let observed = observed_all
                    .iter()
                    .find(|observed| observed.task_id == task.task_id)
                    .cloned();
                let target = resource.to_string();
                let progress = observed.as_ref().and_then(|observed| {
                    let (report, received_at) = observed.progress.as_ref()?;
                    let named = report
                        .resources
                        .iter()
                        .find(|named| named.resource == target);
                    Some(ServingProgressView {
                        report_seq: report.report_seq,
                        reported_at: rfc3339(report.reported_at),
                        received_at: rfc3339(*received_at),
                        state: named.map(|named| named.state.clone()),
                        checkpoint_digest: named
                            .and_then(|named| named.checkpoint_digest.as_ref())
                            .map(ToString::to_string),
                        stale: observed.stale,
                    })
                });
                serving.push(ServingMemberView {
                    host_id: uuid_text(&held.request.member.host_id),
                    membership_id: uuid_text(&id),
                    task_id: task.task_id.clone(),
                    declared_assurance: held.request.member_assurance.as_str().to_owned(),
                    assurance_binding_status: manifest.assurance_binding.as_ref().map(|binding| {
                        AssuranceView::of(
                            binding,
                            viewing.appraisal.is_current(binding, viewing.now),
                        )
                    }),
                    lease_state: if live
                        .iter()
                        .any(|open| open.task_id == task.task_id && viewing.now < open.expires_at)
                    {
                        "live"
                    } else {
                        "none"
                    }
                    .to_owned(),
                    last_session_at: observed
                        .as_ref()
                        .and_then(|observed| observed.last_session_at)
                        .map(rfc3339),
                    progress,
                });
            }
        }
        serving
    }

    /// `GET /host/v1/members/{id}/sessions`: the open task sessions of a membership this Host
    /// coordinates, with the boot ids a clone alarm names (WP-4.3).
    pub fn member_sessions(&self, actor: &Actor, id: &str) -> Result<MemberSessions, Refusal> {
        let _admitted = self.admit(actor, operations::MEMBERSHIP_READ)?;
        let memberships = self.memberships_now_of(actor)?;
        let membership_id = id_of(id)?;
        memberships
            .store
            .membership(&membership_id)
            .ok_or_else(|| refusal_of(MembershipError::Unknown(format!("no membership `{id}`"))))?;
        let now = self.time.now_secs();
        let mut sessions: Vec<SessionView> = memberships
            .live
            .of(&membership_id)
            .into_iter()
            // A connection whose lease ran out serves nothing more.
            .filter(|live| now < live.expires_at)
            .map(|live| SessionView {
                task_id: live.task_id,
                epoch: live.epoch,
                member_boot_id: permguard_core::encoding::hex(&live.member_boot_id),
                coordinator_boot_id: permguard_core::encoding::hex(&live.coordinator_boot_id),
                opened_at: rfc3339(live.opened_at),
                expires_at: rfc3339(live.expires_at),
            })
            .collect();
        sessions.sort_by(|a, b| (&a.opened_at, &a.task_id).cmp(&(&b.opened_at, &b.task_id)));
        Ok(MemberSessions { sessions })
    }

    /// `POST …/{id}/approve`: the genesis manifest, the request narrowed when asked.
    pub async fn approve_member(
        &self,
        actor: &Actor,
        id: &str,
        approve: ApproveMember,
    ) -> Result<MemberChanged, Refusal> {
        let changed = self.approve_member_held(actor, id, approve).await?;
        Ok(changed)
    }

    async fn approve_member_held(
        &self,
        actor: &Actor,
        id: &str,
        approve: ApproveMember,
    ) -> Result<MemberChanged, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let coordinator = self.coordinator()?;
        let membership_id = id_of(id)?;
        let mut narrow = approve
            .narrow
            .as_ref()
            .map(|narrow| {
                Ok::<_, Refusal>(Narrow {
                    selector: selector(&narrow.selector)?,
                    tasks: tasks(&narrow.tasks)?,
                    name: approve.name.clone(),
                    groups: approve.groups.clone(),
                })
            })
            .transpose()?;
        // A name or groups without a narrowing approve the request as asked, named.
        if narrow.is_none()
            && (approve.name.is_some() || approve.groups.is_some())
            && let Some(held) = memberships.store.membership(&membership_id)
        {
            narrow = Some(Narrow {
                selector: held.request.selector.clone(),
                tasks: held.request.tasks.clone(),
                name: approve.name.clone(),
                groups: approve.groups.clone(),
            });
        }
        let lease_policy = approve.lease_policy.map(|view| LeasePolicy {
            max_session_seconds: view.max_session_seconds,
            offline_grace_seconds: view.offline_grace_seconds,
            clock_skew_seconds: view.clock_skew_seconds,
            dormant_after_seconds: view.dormant_after_seconds,
            revoke_after_seconds: view.revoke_after_seconds,
        });
        // Every bound at least 1, the refusal naming it, before anything is signed (BUG-0093).
        if let Some(policy) = &lease_policy {
            policy.check().map_err(|error| invalid(error.0))?;
        }
        // Every ship task approved carries one batch, the requested ones as the narrowed
        // (BUG-0441): a request enrolled from an invitation issued before the floor is refused
        // here, before anything is signed.
        match &narrow {
            Some(narrow) => narrow.tasks.iter().try_for_each(check_ship_floor)?,
            None => {
                if let Some(held) = memberships.store.membership(&membership_id) {
                    held.request.tasks.iter().try_for_each(check_ship_floor)?;
                }
            }
        }
        let (approvals, evidence) = match &approve.assurance {
            Some(offered) => offer(&offered.approvals, &offered.evidence)?,
            None => (Vec::new(), Vec::new()),
        };
        let offered = Offered {
            appraisal: &memberships.appraisal,
            approvals: &approvals,
            evidence: &evidence,
            principal: &admitted.principal.to_string(),
        };
        let now = self.time.now_secs();
        let check = || {
            memberships
                .store
                .check_approve(
                    &coordinator,
                    &memberships.capabilities,
                    &membership_id,
                    narrow.as_ref(),
                    lease_policy,
                    &offered,
                    Some(approve.expected_revision),
                    now,
                )
                .map(|(manifest, _, approvals)| (manifest, approvals))
        };
        let mutation = Mutation {
            idempotency: approve.idempotency.clone(),
            expected_revision: Some(approve.expected_revision),
        };
        self.transact(
            DOMAIN,
            &admitted.principal,
            APPROVE,
            AUDIT_APPROVED,
            &mutation,
            &(id, &approve),
            Some(id.to_owned()),
            // Checked inside the operation, so a refused approval (a task no Plane serves, a
            // control short of what the policy wants) leaves its intent and its refusal in the
            // audit trail.
            || Ok(()),
            |applying| {
                let (manifest, approvals) = check().map_err(failure)?;
                self.record_approvals(applying, &approvals)?;
                let (envelope, _) = memberships
                    .store
                    .approve(applying, &coordinator, &manifest, now)
                    .map_err(failure)?;
                self.changed(applying, &membership_id, &manifest, &envelope)
            },
            |operation_id, revision, _| {
                self.reconciled(&membership_id, operation_id, revision, APPROVE)
            },
        )
    }

    fn changed(
        &self,
        applying: &crate::operations::mutation::Applying<'_>,
        id: &[u8; 16],
        manifest: &Manifest,
        envelope: &[u8],
    ) -> Result<Applied<MemberChanged>, Failure<Refusal>> {
        let revision = self
            .memberships()
            .map_err(Failure::Refused)?
            .store
            .membership(id)
            .map_or(0, |held| held.revision);
        Ok(Applied {
            revision,
            target: Some(uuid_text(id)),
            value: MemberChanged {
                receipt: self.receipt(applying.operation_id(), revision),
                status: manifest.status.as_str().to_owned(),
                epoch: manifest.epoch,
                manifest: URL_SAFE_NO_PAD.encode(envelope),
            },
        })
    }

    /// The answer of an operation recovery committed: the manifest of the revision it produced,
    /// not whatever the membership holds now.
    fn reconciled(
        &self,
        id: &[u8; 16],
        operation_id: crate::operations::journal::OperationId,
        revision: u64,
        operation: &str,
    ) -> Result<MemberChanged, Refusal> {
        let unreachable = || super::unreachable_reconciliation(operation);
        let store = &self.holding(id).ok_or_else(unreachable)?.store;
        // The enrollment is a membership's revision 1, each manifest one more: the manifest of
        // revision `r` is the one of epoch `r - 1`.
        let envelope = store
            .history(id)
            .into_iter()
            .nth(usize::try_from(revision.saturating_sub(2)).unwrap_or(usize::MAX))
            .filter(|_| revision >= 2)
            .ok_or_else(unreachable)?;
        let manifest = Sign1::decode(&envelope)
            .ok()
            .and_then(|sign1| Manifest::decode(sign1.payload_unverified()).ok())
            .ok_or_else(unreachable)?;
        Ok(MemberChanged {
            receipt: self.receipt(operation_id, revision),
            status: manifest.status.as_str().to_owned(),
            epoch: manifest.epoch,
            manifest: URL_SAFE_NO_PAD.encode(envelope),
        })
    }

    /// A coordinator's transition to `to`, one manifest: reject, suspend, resume, fence.
    async fn change(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMember,
        to: Status,
        operation: &'static str,
        action: &'static str,
    ) -> Result<MemberChanged, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let coordinator = self.coordinator()?;
        let membership_id = id_of(id)?;
        if change
            .reason
            .as_deref()
            .is_some_and(|reason| reason.len() > 256 || reason.chars().any(char::is_control))
        {
            return Err(invalid("`reason` is printable text of at most 256 bytes"));
        }
        if change
            .reason
            .as_deref()
            .is_some_and(crate::audit::looks_secret)
        {
            return Err(invalid(REASON_SECRET));
        }
        let now = self.time.now_secs();
        let check = || {
            memberships.store.check_successor(
                &coordinator,
                &membership_id,
                to,
                Some(change.expected_revision),
                now,
            )
        };
        let mutation = Mutation {
            idempotency: change.idempotency.clone(),
            expected_revision: Some(change.expected_revision),
        };
        self.transact(
            DOMAIN,
            &admitted.principal,
            operation,
            action,
            &mutation,
            &(id, operation, &change),
            Some(id.to_owned()),
            || check().map(|_| ()).map_err(refusal_of),
            |applying| {
                let manifest = check().map_err(failure)?;
                if let Some(reason) = change.reason.as_deref() {
                    self.record_reason(applying, action, &admitted.principal, id, reason)?;
                }
                let (envelope, _) = if manifest.epoch == 1 {
                    memberships
                        .store
                        .approve(applying, &coordinator, &manifest, now)
                } else {
                    memberships
                        .store
                        .transition(applying, &coordinator, &manifest, now)
                }
                .map_err(failure)?;
                self.changed(applying, &membership_id, &manifest, &envelope)
            },
            |operation_id, revision, _| {
                self.reconciled(&membership_id, operation_id, revision, operation)
            },
        )
    }

    /// `POST …/{id}/record`: the member of membership `id` renamed or regrouped, every live
    /// membership of its Host revised in place, in one operation (WP-10.3). The answer is the
    /// revision of the membership named.
    pub async fn change_member_record(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMemberRecord,
    ) -> Result<MemberChanged, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let coordinator = self.coordinator()?;
        let membership_id = id_of(id)?;
        if change.name.is_none() && change.groups.is_none() {
            return Err(invalid("name `name`, `groups` or both"));
        }
        let now = self.time.now_secs();
        let check = || {
            let held = memberships
                .store
                .membership(&membership_id)
                .ok_or_else(|| MembershipError::Unknown(format!("no membership `{id}`")))?;
            if held.revision != change.expected_revision {
                return Err(MembershipError::Conflict {
                    expected: change.expected_revision,
                    current: held.revision,
                });
            }
            memberships.store.check_member_record(
                &coordinator,
                &membership_id,
                change.name.clone(),
                change.groups.clone(),
                now,
            )
        };
        let mutation = Mutation {
            idempotency: change.idempotency.clone(),
            expected_revision: Some(change.expected_revision),
        };
        self.transact(
            DOMAIN,
            &admitted.principal,
            MEMBER_RECORD,
            AUDIT_MEMBER_RECORD,
            &mutation,
            &(id, MEMBER_RECORD, &change),
            Some(id.to_owned()),
            || match check() {
                Ok(successors) if successors.is_empty() => {
                    Err(invalid("the member already has that name and those groups"))
                }
                Ok(_) => Ok(()),
                Err(error) => Err(refusal_of(error)),
            },
            |applying| {
                let successors = check().map_err(failure)?;
                let mut answer = None;
                for manifest in &successors {
                    let (envelope, _) = memberships
                        .store
                        .transition(applying, &coordinator, manifest, now)
                        .map_err(failure)?;
                    if manifest.membership_id == membership_id {
                        answer =
                            Some(self.changed(applying, &membership_id, manifest, &envelope)?);
                    }
                }
                // The membership named may already carry the record, a change interrupted half-way
                // and asked again: it answers as it stands.
                match answer {
                    Some(answer) => Ok(answer),
                    None => {
                        let (manifest, envelope, _) = memberships
                            .store
                            .membership(&membership_id)
                            .and_then(|held| held.manifest)
                            .ok_or_else(|| {
                                failure(MembershipError::Unknown(format!("no membership `{id}`")))
                            })?;
                        self.changed(applying, &membership_id, &manifest, &envelope)
                    }
                }
            },
            |operation_id, revision, _| {
                self.reconciled(&membership_id, operation_id, revision, MEMBER_RECORD)
            },
        )
    }

    /// `POST …/{id}/reject`.
    pub async fn reject_member(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMember,
    ) -> Result<MemberChanged, Refusal> {
        let changed = self.reject_member_held(actor, id, change).await?;
        Ok(changed)
    }

    async fn reject_member_held(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMember,
    ) -> Result<MemberChanged, Refusal> {
        self.change(actor, id, change, Status::Rejected, REJECT, AUDIT_REJECTED)
            .await
    }

    /// `POST …/{id}/suspend`.
    pub async fn suspend_member(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMember,
    ) -> Result<MemberChanged, Refusal> {
        self.change(
            actor,
            id,
            change,
            Status::Suspended,
            SUSPEND,
            AUDIT_SUSPENDED,
        )
        .await
    }

    /// `POST …/{id}/resume`: active again, a new epoch.
    pub async fn resume_member(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMember,
    ) -> Result<MemberChanged, Refusal> {
        // Admitted before anything of the membership is read.
        let _admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let held = self
            .memberships_now_of(actor)?
            .store
            .membership(&id_of(id)?)
            .ok_or_else(|| refusal_of(MembershipError::Unknown(format!("no membership `{id}`"))))?;
        if held.status != Status::Suspended {
            return Err(refusal_of(MembershipError::Transition {
                from: held.status,
                to: Status::Active,
            }));
        }
        self.change(actor, id, change, Status::Active, RESUME, AUDIT_RESUMED)
            .await
    }

    /// `POST …/{id}/fence`: still active, a new epoch.
    pub async fn fence_member(
        &self,
        actor: &Actor,
        id: &str,
        change: ChangeMember,
    ) -> Result<MemberChanged, Refusal> {
        // Admitted before anything of the membership is read.
        let _admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let held = self
            .memberships_now_of(actor)?
            .store
            .membership(&id_of(id)?)
            .ok_or_else(|| refusal_of(MembershipError::Unknown(format!("no membership `{id}`"))))?;
        if held.status != Status::Active {
            return Err(refusal_of(MembershipError::Transition {
                from: held.status,
                to: Status::Active,
            }));
        }
        self.change(actor, id, change, Status::Active, FENCE, AUDIT_FENCED)
            .await
    }

    /// `POST …/{id}/appraise`: the binding renewed from the approvals and evidence given, or
    /// revoked; still active, a new epoch.
    pub async fn appraise_member(
        &self,
        actor: &Actor,
        id: &str,
        appraise: AppraiseMember,
    ) -> Result<MemberChanged, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let coordinator = self.coordinator()?;
        let membership_id = id_of(id)?;
        if let Some(revoke) = &appraise.revoke {
            crate::membership::record::check_reason(&revoke.reason)
                .map_err(|error| invalid(error.0))?;
        }
        let (approvals, evidence) = offer(&appraise.approvals, &appraise.evidence)?;
        let offered = Offered {
            appraisal: &memberships.appraisal,
            approvals: &approvals,
            evidence: &evidence,
            principal: &admitted.principal.to_string(),
        };
        let now = self.time.now_secs();
        let check = || {
            memberships.store.check_appraise(
                &coordinator,
                &membership_id,
                &offered,
                appraise.revoke.is_some(),
                Some(appraise.expected_revision),
                now,
            )
        };
        let mutation = Mutation {
            idempotency: appraise.idempotency.clone(),
            expected_revision: Some(appraise.expected_revision),
        };
        self.transact(
            DOMAIN,
            &admitted.principal,
            APPRAISE,
            AUDIT_APPRAISED,
            &mutation,
            &(id, &appraise),
            Some(id.to_owned()),
            // Inside the operation, so a refused appraisal is in the audit trail too.
            || Ok(()),
            |applying| {
                let (manifest, approvals) = check().map_err(failure)?;
                self.record_approvals(applying, &approvals)?;
                if let Some(revoke) = &appraise.revoke {
                    self.record_revocation(
                        applying,
                        &admitted.principal.to_string(),
                        &manifest,
                        &revoke.reason,
                    )?;
                }
                let (envelope, _) = memberships
                    .store
                    .transition(applying, &coordinator, &manifest, now)
                    .map_err(failure)?;
                self.changed(applying, &membership_id, &manifest, &envelope)
            },
            |operation_id, revision, _| {
                self.reconciled(&membership_id, operation_id, revision, APPRAISE)
            },
        )
    }

    /// `POST …/{id}/revoke/plan`.
    pub async fn plan_member_revoke(
        &self,
        actor: &Actor,
        id: &str,
        plan: PlanMemberRevoke,
    ) -> Result<Planned, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let coordinator = self.coordinator()?;
        let membership_id = id_of(id)?;
        if plan.reason.is_empty()
            || plan.reason.len() > 256
            || plan.reason.chars().any(char::is_control)
        {
            return Err(invalid("`reason` is printable text of 1 to 256 bytes"));
        }
        if crate::audit::looks_secret(&plan.reason) {
            return Err(invalid(REASON_SECRET));
        }
        let now = self.time.now_secs();
        let current = || -> Result<u64, Refusal> {
            // A membership this Host holds as a member is revoked by asking its coordinator, or,
            // when it cannot acknowledge, ended here as `orphaned` (BUG-0164): any status not
            // already terminal.
            if let Some(held) = memberships
                .store
                .membership(&membership_id)
                .filter(|held| held.role == crate::membership::record::Role::Member)
            {
                if held.status.is_terminal() {
                    return Err(refusal_of(MembershipError::Transition {
                        from: held.status,
                        to: Status::Revoked,
                    }));
                }
                if let Some(expected) = plan.expected_revision
                    && expected != held.revision
                {
                    return Err(Refusal::revision_mismatch(expected, held.revision));
                }
                return Ok(held.revision);
            }
            memberships
                .store
                .check_successor(
                    &coordinator,
                    &membership_id,
                    Status::Revoked,
                    plan.expected_revision,
                    now,
                )
                .map_err(refusal_of)?;
            Ok(memberships
                .store
                .membership(&membership_id)
                .map_or(0, |held| held.revision))
        };
        let mutation = Mutation {
            idempotency: plan.idempotency.clone(),
            expected_revision: plan.expected_revision,
        };
        let target = format!("{id}\n{}", plan.reason);
        self.transact(
            DOMAIN,
            &admitted.principal,
            REVOKE_PLAN,
            AUDIT_REVOKE_PLANNED,
            &mutation,
            &(id, &plan),
            Some(id.to_owned()),
            || current().map(|_| ()),
            |applying| {
                let revision = current().map_err(Failure::Refused)?;
                self.record_reason(
                    applying,
                    AUDIT_REVOKE_PLANNED,
                    &admitted.principal,
                    id,
                    &plan.reason,
                )?;
                let issued = self
                    .issue_plan(
                        applying,
                        super::plans::Issue {
                            kind: crate::operations::plan::MEMBERSHIP_REVOKE,
                            internal: REVOKE,
                            stored_target: target.clone(),
                            target: id.to_owned(),
                            revision,
                            parameters: &[("reason", plan.reason.as_str())],
                            principal: &admitted.principal,
                        },
                        now,
                    )
                    .map_err(Failure::Refused)?;
                Ok(Applied {
                    revision,
                    target: Some(id.to_owned()),
                    value: Planned {
                        plan_id: issued.plan.plan_id,
                        plan_digest: issued.plan_digest,
                        expires: rfc3339(issued.expires),
                        revision,
                        receipt: issued.receipt,
                        approvals_required: issued.approvals_required,
                    },
                })
            },
            |_, _, _| Err(super::unreachable_reconciliation(REVOKE_PLAN)),
        )
    }

    /// `POST …/{id}/revoke/run`: the revoked manifest.
    pub async fn run_member_revoke(
        &self,
        actor: &Actor,
        id: &str,
        run: RunMemberRevoke,
    ) -> Result<MemberChanged, Refusal> {
        let changed = self.run_member_revoke_held(actor, id, run).await?;
        Ok(changed)
    }

    async fn run_member_revoke_held(
        &self,
        actor: &Actor,
        id: &str,
        run: RunMemberRevoke,
    ) -> Result<MemberChanged, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        let coordinator = self.coordinator()?;
        let membership_id = id_of(id)?;
        let now = self.time.now_secs();
        let presented = || -> Result<Plan, Refusal> {
            let plan = self.presented_plan(&admitted.principal, &run.receipt, now)?;
            if plan.operation != REVOKE || plan.target.split('\n').next() != Some(id) {
                return Err(Refusal::new(
                    ErrorClass::NotFound,
                    codes::host::PLAN_UNKNOWN,
                    "no plan of that id is held for this membership",
                ));
            }
            Ok(plan)
        };
        let mutation = Mutation {
            idempotency: run.idempotency.clone(),
            expected_revision: None,
        };
        // A membership this Host holds as a member (BUG-0164): its coordinator is asked first,
        // as an identity reset asks it; what it could not acknowledge is ended here.
        let as_member = memberships
            .store
            .membership(&membership_id)
            .is_some_and(|held| held.role == crate::membership::record::Role::Member);
        let asked = if as_member
            && presented().is_ok()
            && memberships
                .store
                .membership(&membership_id)
                .is_some_and(|held| !held.status.is_terminal())
        {
            Some(self.ask_revoke(&admitted.principal, &membership_id).await)
        } else {
            None
        };
        if as_member {
            return self.transact(
                DOMAIN,
                &admitted.principal,
                REVOKE_RUN,
                AUDIT_REVOKED,
                &mutation,
                &(id, &run),
                Some(id.to_owned()),
                || presented().map(|_| ()),
                |applying| {
                    let plan = presented().map_err(Failure::Refused)?;
                    if let Some((_, reason)) = plan.target.split_once('\n') {
                        self.record_reason(
                            applying,
                            AUDIT_REVOKED,
                            &admitted.principal,
                            id,
                            reason,
                        )?;
                    }
                    match &asked {
                        Some(Ok(_)) => {}
                        Some(Err(error)) => {
                            tracing::warn!(
                                event.name = "host.membership.orphaned",
                                component = super::COMPONENT,
                                membership_id = %id,
                                error = %error,
                                "the coordinator did not acknowledge the revocation: the \
                                 membership is ended on this Host as orphaned, and stays active \
                                 at its coordinator until revoked there"
                            );
                            memberships
                                .store
                                .orphan(applying, &membership_id, now)
                                .map_err(failure)?;
                        }
                        None => {
                            return Err(Failure::Refused(refusal_of(
                                MembershipError::Transition {
                                    from: memberships
                                        .store
                                        .membership(&membership_id)
                                        .map_or(Status::Revoked, |held| held.status),
                                    to: Status::Revoked,
                                },
                            )));
                        }
                    }
                    match self
                        .replay
                        .consume(applying, &admitted.principal, &plan.plan_id)
                    {
                        Ok(()) => {}
                        // The coordinator's answer changed nothing inside this operation, so the
                        // receipt is its only guard: one another run spent meanwhile runs once.
                        Err(error @ super::replay::ReplayError::PlanConsumed)
                            if matches!(asked, Some(Ok(_))) =>
                        {
                            return Err(Failure::Refused(Refusal::from(error)));
                        }
                        Err(error) => tracing::warn!(
                            event.name = "host.plan_unconsumed",
                            component = super::COMPONENT,
                            error = %error,
                            "a run plan could not be marked consumed; the membership is ended"
                        ),
                    }
                    let held = memberships
                        .store
                        .membership(&membership_id)
                        .ok_or_else(|| {
                            Failure::Refused(super::unreachable_reconciliation(REVOKE_RUN))
                        })?;
                    Ok(Applied {
                        revision: held.revision,
                        target: Some(id.to_owned()),
                        value: MemberChanged {
                            receipt: self.receipt(applying.operation_id(), held.revision),
                            status: held.status.as_str().to_owned(),
                            epoch: held.epoch(),
                            manifest: held
                                .manifest
                                .as_ref()
                                .map(|(_, envelope, _)| URL_SAFE_NO_PAD.encode(envelope))
                                .unwrap_or_default(),
                        },
                    })
                },
                |operation_id, revision, _| {
                    self.reconciled(&membership_id, operation_id, revision, REVOKE_RUN)
                },
            );
        }
        self.transact(
            DOMAIN,
            &admitted.principal,
            REVOKE_RUN,
            AUDIT_REVOKED,
            &mutation,
            &(id, &run),
            Some(id.to_owned()),
            || presented().map(|_| ()),
            |applying| {
                let plan = presented().map_err(Failure::Refused)?;
                // The reason the plan was issued with, carried by the run's record too.
                if let Some((_, reason)) = plan.target.split_once('\n') {
                    self.record_reason(applying, AUDIT_REVOKED, &admitted.principal, id, reason)?;
                }
                let manifest = memberships
                    .store
                    .check_successor(
                        &coordinator,
                        &membership_id,
                        Status::Revoked,
                        Some(plan.revision),
                        now,
                    )
                    .map_err(failure)?;
                let (envelope, _) = memberships
                    .store
                    .transition(applying, &coordinator, &manifest, now)
                    .map_err(failure)?;
                if let Err(error) =
                    self.replay
                        .consume(applying, &admitted.principal, &plan.plan_id)
                {
                    tracing::warn!(
                        event.name = "host.plan_unconsumed",
                        component = super::COMPONENT,
                        error = %error,
                        "a run plan could not be marked consumed; the membership is revoked"
                    );
                }
                self.changed(applying, &membership_id, &manifest, &envelope)
            },
            |operation_id, revision, _| {
                self.reconciled(&membership_id, operation_id, revision, REVOKE_RUN)
            },
        )
    }

    /// Asks the coordinator of a membership this Host holds as a member to revoke it: its revoked
    /// manifest, recorded, or why it could not.
    async fn ask_revoke(
        &self,
        principal: &permguard_core::authz::Principal,
        id: &[u8; 16],
    ) -> Result<crate::membership::Held, String> {
        let memberships = self.holding(id).ok_or_else(|| {
            format!(
                "no side of this Host holds the membership {}",
                uuid_text(id)
            )
        })?;
        let connector =
            Self::connector_of(memberships).map_err(|refusal| format!("{refusal:?}"))?;
        self.acting_member(memberships, connector)
            .map_err(|refusal| format!("{refusal:?}"))?
            .revoke(crate::operations::journal::Initiator::of(principal), id)
            .await
            .map_err(|error| error.to_string())
    }

    /// The side a join this Host makes by itself is about, with the client it reaches its
    /// coordinator with: the one side of a Host that keeps one, else its one Data Plane's.
    fn member_side(&self) -> Result<(&MembershipService, &dyn Connector), Refusal> {
        let memberships = match self.memberships() {
            Ok(only) => only,
            Err(several) => {
                let mut following = self.sides().filter(|side| {
                    side.space.kind() == permguard_core::identifier::Kind::DataPlane
                });
                match (following.next(), following.next()) {
                    (Some(only), None) => only,
                    _ => return Err(several),
                }
            }
        };
        Ok((memberships, Self::connector_of(memberships)?))
    }

    /// The member side a call is about, the space its token is for, with the client it reaches
    /// its coordinator with.
    fn member_side_of(
        &self,
        actor: &Actor,
    ) -> Result<(&MembershipService, &dyn Connector), Refusal> {
        let memberships = self.memberships_of(actor)?;
        Ok((memberships, Self::connector_of(memberships)?))
    }

    /// The coordinator a Data Plane's side joins: the Control Plane its configuration names
    /// (`dataPlane.control`), reached with the space's own token.
    pub(super) fn followed(memberships: &MembershipService) -> Result<Target, Refusal> {
        let control = memberships.control.as_ref().ok_or_else(|| {
            Refusal::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                format!(
                    "`{}` follows no Control Plane: a Data Plane joins the one `dataPlane.control` \
                     names",
                    memberships.space.identifier()
                ),
            )
        })?;
        crate::membership::peer_address(&control.url).map_err(invalid)?;
        Ok(Target {
            address: control.url.clone(),
            identifier: control.identifier.clone(),
            space: Some(memberships.space.plane_id()),
            coordinator: None,
        })
    }

    /// The client the side `memberships` reaches its coordinator with.
    fn connector_of(memberships: &MembershipService) -> Result<&dyn Connector, Refusal> {
        memberships.connector.as_deref().ok_or_else(|| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::host::PEER_CLIENT_UNCONFIGURED,
                "this Host cannot reach a coordinator: its Host listener has no TLS certificate \
                 or demands no client certificate (`client_auth: attestation`)",
            )
        })
    }

    /// Re-pins every ring of this Host its memberships as a member pin at an older epoch, or
    /// under a binding the ring has since issued again (WP-4.5, BUG-0442): the server's periodic
    /// pass. Nothing without a peer client.
    pub async fn repin_due(&self) -> usize {
        // Each side that follows a Control Plane, through its own memberships.
        let mut done = 0;
        for memberships in self.sides() {
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            done += member
                .repin_due(crate::operations::journal::Initiator::System(
                    "host".to_owned(),
                ))
                .await;
        }
        done
    }

    /// The `control` memberships this Host ignores (iteration 05, decision C6), as UUID text:
    /// the mirrors their tasks listed end as those of an ended membership do.
    pub fn ignored_memberships(&self) -> Vec<String> {
        self.sides()
            .flat_map(|memberships| {
                memberships
                    .store
                    .ignored()
                    .keys()
                    .map(uuid_text)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Names on the Host's readiness the memberships whose two Hosts trust different Authority
    /// Planes, as the last pass found them (iteration 05, decision C7): `degraded:
    /// authority_mismatch`, each membership with both pairs; restored once none differs. A
    /// difference stops no task. Answers them.
    pub fn check_authority(&self) -> Vec<([u8; 16], String)> {
        let drift: Vec<([u8; 16], String)> = self
            .sides()
            .flat_map(|memberships| memberships.store.authority_drift())
            .collect();
        let lifecycle = self.health.lifecycle();
        if drift.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, AUTHORITY_MISMATCH);
            return drift;
        }
        let named: Vec<String> = drift
            .iter()
            .take(UNSHIPPED_NAMED)
            .map(|(id, why)| format!("membership {}: {why}", uuid_text(id)))
            .collect();
        let more = drift.len().saturating_sub(UNSHIPPED_NAMED);
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            AUTHORITY_MISMATCH,
            format!(
                "Hosts of one `control` relationship trust different Authority Planes, so a \
                 token of one is refused by the other: {}{}",
                named.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ),
        );
        drift
    }

    /// Names the `control` memberships this Host ignores on its readiness, each with its
    /// coordinator (iteration 05, decision C6), and the zone keys of one purpose last found
    /// received from several coordinators (decision C11): `degraded: membership_conflict` while
    /// either is held, restored once neither is. Answers the memberships ignored.
    pub fn check_memberships(&self) -> Vec<([u8; 16], [u8; 16])> {
        let ignored: Vec<([u8; 16], [u8; 16])> = self
            .sides()
            .flat_map(|memberships| memberships.store.ignored())
            .collect();
        let ambiguous: std::collections::BTreeMap<_, _> = self
            .sides()
            .flat_map(|memberships| memberships.store.zone_keys_ambiguous())
            .collect();
        let lifecycle = self.health.lifecycle();
        if ignored.is_empty() && ambiguous.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, MEMBERSHIP_CONFLICT);
            return ignored;
        }
        let mut said = Vec::new();
        if !ignored.is_empty() {
            let named: Vec<String> = ignored
                .iter()
                .take(UNSHIPPED_NAMED)
                .map(|(id, coordinator)| {
                    format!(
                        "{} of the coordinator {}",
                        uuid_text(id),
                        uuid_text(coordinator)
                    )
                })
                .collect();
            let more = ignored.len().saturating_sub(UNSHIPPED_NAMED);
            said.push(format!(
                "`control` memberships ignored, a Host having one `control` coordinator: {}{}; \
                 end each with `permguard host members revoke`",
                named.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ));
        }
        if !ambiguous.is_empty() {
            let named: Vec<String> = ambiguous
                .iter()
                .map(|(purpose, coordinators)| {
                    format!(
                        "`{}` from the coordinators {}",
                        purpose.as_str(),
                        coordinators
                            .iter()
                            .map(uuid_text)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
                .collect();
            said.push(format!(
                "zone keys received from several coordinators, so none is used: {}",
                named.join("; ")
            ));
        }
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            MEMBERSHIP_CONFLICT,
            said.join(". "),
        );
        ignored
    }

    /// Adopts what the coordinators of this Host's memberships as a member decided since the last
    /// pass, a revocation, a suspension or a resumption (BUG-0152): the server's periodic pass.
    /// Nothing without a peer client.
    pub async fn sync_due(&self) -> usize {
        // Each side that follows a Control Plane, through its own memberships.
        let mut done = 0;
        for memberships in self.sides() {
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            done += member
                .sync_due(crate::operations::journal::Initiator::System(
                    "host".to_owned(),
                ))
                .await;
        }
        done
    }

    /// Receives the zone keys every `zone.secrets` task of this Host's memberships as a member
    /// grants, each side into the keys of its own space, `keys` (WP-4.7): the server's periodic
    /// pass. Nothing without a peer client, nor for a side whose space keeps no keys.
    pub async fn zone_due(
        &self,
        keys: &std::collections::BTreeMap<crate::spaces::PlaneId, Arc<crate::secrets::ZoneKeys>>,
    ) -> usize {
        // Each side that follows a Control Plane, through its own memberships, into its own space.
        let mut done = 0;
        for memberships in self.sides() {
            let Some(keys) = keys.get(&memberships.space.plane_id()) else {
                continue;
            };
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            done += member
                .zone_due(
                    crate::operations::journal::Initiator::System("host".to_owned()),
                    keys,
                )
                .await;
        }
        done
    }

    /// Ends the grace of this Host's rings that its memberships as a member keep retiring, once
    /// each ring activated its new key (WP-4.5): the server's periodic pass.
    pub async fn cutover_due(&self) -> usize {
        // Each side that follows a Control Plane, through its own memberships.
        let mut done = 0;
        for memberships in self.sides() {
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            done += member
                .cutover_due(crate::operations::journal::Initiator::System(
                    "host".to_owned(),
                ))
                .await;
        }
        done
    }

    /// Exports the audit checkpoints this Host's `audit.checkpoints` tasks have not had
    /// acknowledged (WP-5.9): the server's periodic pass, after the streams.
    pub async fn export_checkpoints_due(&self) -> usize {
        let Some(engine) = self.audit.as_deref() else {
            return 0;
        };
        // Each side that follows a Control Plane, through its own memberships.
        let mut done = 0;
        for memberships in self.sides() {
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            done += member
                .export_checkpoints(
                    crate::operations::journal::Initiator::System("host".to_owned()),
                    engine,
                )
                .await;
        }
        done
    }

    /// Checks that every trail's checkpoints left the volume within `max_lag` (WP-5.9, owner
    /// decision of 2026-10-16): a trail whose oldest checkpoint not acknowledged by a required
    /// `audit.checkpoints` task is older, or that no required task exports, degrades
    /// `audit_egress`, named; restored once none is. `enforce` is whether the profile asks it,
    /// `production` upward. Answers the trails named.
    pub fn check_audit_egress(
        &self,
        enforce: bool,
        max_lag: std::time::Duration,
    ) -> Result<Vec<String>, String> {
        let lifecycle = self.health.lifecycle();
        if !enforce {
            lifecycle.restore(permguard_core::lifecycle::HOST, AUDIT_EGRESS);
            return Ok(Vec::new());
        }
        // A check that cannot be made is never a healthy one (after the review).
        let late = self.late_trails(max_lag).unwrap_or_else(|error| {
            vec![format!(
                "the checkpoints' egress could not be checked: {error}"
            )]
        });
        if late.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, AUDIT_EGRESS);
        } else {
            let more = late.len().saturating_sub(UNSHIPPED_NAMED);
            lifecycle.degrade(
                permguard_core::lifecycle::HOST,
                AUDIT_EGRESS,
                format!(
                    "audit checkpoints have not left the volume: {}{}",
                    late.iter()
                        .take(UNSHIPPED_NAMED)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; "),
                    if more > 0 {
                        format!("; and {more} more")
                    } else {
                        String::new()
                    }
                ),
            );
        }
        Ok(late)
    }

    /// The trails whose checkpoints did not leave the volume within `max_lag`, each named with
    /// why.
    fn late_trails(&self, max_lag: std::time::Duration) -> Result<Vec<String>, String> {
        let Some(engine) = self.audit.as_deref() else {
            return Ok(vec![
                "no audit engine is composed: nothing seals or exports the trails".to_owned(),
            ]);
        };
        let now = self.time.now_secs();
        let mut late = Vec::new();
        for (class, resource) in engine.trails_held().map_err(|error| error.to_string())? {
            let trail = format!("{}:{resource}", class.as_str());
            let listing = engine
                .checkpoints(class, &resource, None)
                .map_err(|error| format!("{error:?}"))?;
            if listing.files.is_empty() {
                continue;
            }
            let exporters: Vec<_> = self
                .sides()
                .flat_map(|memberships| memberships.store.exporting(&resource))
                .filter(|(.., required)| *required)
                .collect();
            if exporters.is_empty() {
                late.push(format!(
                    "{trail}: no required audit.checkpoints task exports it"
                ));
                continue;
            }
            for (id, task_id, _) in exporters {
                let acks = self
                    .holding(&id)
                    .map(|memberships| memberships.store.egress_acks(&id, &task_id))
                    .transpose()
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default();
                let from = match crate::membership::egress::pending_from(&listing, acks.of(&trail))
                {
                    Ok(from) => from,
                    Err(error) => {
                        late.push(format!("{trail}: {error}"));
                        break;
                    }
                };
                let Some(oldest) = listing.files.get(from) else {
                    continue;
                };
                let created = crate::audit::checkpoint::read_unverified(&oldest.envelope)
                    .map_err(|error| error.to_string())?
                    .created_at;
                if now.saturating_sub(created) >= max_lag.as_secs() {
                    late.push(format!(
                        "{trail}: not acknowledged since {}",
                        permguard_core::time::to_rfc3339(
                            i64::try_from(created).unwrap_or(i64::MAX)
                        )
                    ));
                    break;
                }
            }
        }
        Ok(late)
    }

    /// Ships what this Host's ship tasks have due, reconciling (WP-5.4): what a drain, the resume
    /// at start and a test ask.
    pub async fn ship_due(&self) -> usize {
        self.ship_round(true).await.shipped
    }

    /// One shipping round (iteration 04, `1-architecture/6` Shipping): every membership's ship
    /// tasks on the sessions kept across rounds, then the local ship tasks. `reconcile` also
    /// probes an idle task's coordinator (BUG-0186), which the membership pass asks and a wake
    /// does not.
    pub async fn ship_round(&self, reconcile: bool) -> crate::membership::member::ShipRound {
        // Each side that follows a Control Plane ships through its own memberships.
        let mut round = crate::membership::member::ShipRound::default();
        for memberships in self.sides() {
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            let shipped = member
                .ship_round(
                    crate::operations::journal::Initiator::System("host".to_owned()),
                    &self.ship_sessions,
                    reconcile,
                )
                .await;
            round.shipped += shipped.shipped;
            round.dropped += shipped.dropped;
            round.behind |= shipped.behind;
            round.retry_after = match (round.retry_after, shipped.retry_after) {
                (Some(held), Some(more)) => Some(held.min(more)),
                (held, more) => held.or(more),
            };
        }
        // The local ship tasks beside the memberships': no session, no coordinator to reach.
        if let Some(local) = &self.local_shipping {
            let local = local.ship_due();
            round.shipped += local.shipped;
            round.dropped += local.dropped.len();
            for dropped in &local.dropped {
                tracing::warn!(
                    event.name = "host.stream.dropped",
                    component = "host",
                    code = permguard_core::codes::stream::LEDGER_NOT_HELD,
                    stream = %dropped.resource,
                    run = %dropped.run,
                    through = dropped.through,
                    "the Control Plane holds no zone or ledger of this run: it is dropped and \
                     never sent again"
                );
                if let Ok(mutations) = self.mutations() {
                    crate::membership::member::record_dropped(
                        mutations,
                        &crate::membership::local::LOCAL_MEMBERSHIP,
                        &dropped.task_id,
                        &dropped.resource,
                        &dropped.run,
                        dropped.through,
                    );
                }
            }
        }
        // Whether or not this round could reach a coordinator: what it refused earlier still
        // keeps those streams from shipping.
        self.report_refused();
        round
    }

    /// Registers `wake` with the engine this Host ships from, once: called when an append is
    /// durable (iteration 04, WP-31.1). Answers whether there is an engine to wake it.
    pub fn on_append(&self, wake: crate::composition::Wake) -> bool {
        let engine = self.shipping().cloned().or_else(|| {
            self.local_shipping
                .as_ref()
                .map(|local| Arc::clone(local.engine()))
        });
        match engine {
            Some(engine) => {
                engine.on_append(wake);
                true
            }
            None => false,
        }
    }

    /// Registers the shipper the runtime drives, once: what [`HostApi::wake_shipping`] wakes.
    pub fn set_shipper(&self, wake: Arc<dyn Fn(bool) + Send + Sync>) {
        let _ = self.shipper.set(wake);
    }

    /// Registers how this facade waits between the shipping passes of a drain it runs itself,
    /// once (iteration 05, decision C10): without it, a drain judges after one pass.
    pub fn set_pause(&self, pause: super::Pause) {
        let _ = self.pause.set(pause);
    }

    /// Wakes the shipper, asking it to reconcile when `reconcile` is set (iteration 04,
    /// `1-architecture/6` Reconciliation): answers whether one runs to be woken.
    pub fn wake_shipping(&self, reconcile: bool) -> bool {
        match self.shipper.get() {
            Some(wake) => {
                wake(reconcile);
                true
            }
            None => false,
        }
    }

    /// Whether this Host ships anything: to a coordinator, or to its own Control Plane.
    pub fn ships_anything(&self) -> bool {
        self.ships_streams() || self.local_shipping.is_some()
    }

    /// The ship sessions kept open now: a measure (iteration 04, WP-32.1).
    pub fn ship_sessions_open(&self) -> usize {
        self.ship_sessions.held()
    }

    /// Names the subscriptions the coordinator refused on the Host's health, `degraded:
    /// evidence_shipping`, and the memberships with ship tasks whose coordinator answers as
    /// another Host (BUG-0164), and restores it once none remains (F-08): a refusal never stops
    /// shipping silently. A stream engine that cannot be read leaves the last report standing.
    fn report_refused(&self) {
        let Some(engine) = self.shipping() else {
            return;
        };
        let refused = match engine.refused() {
            Ok(refused) => refused,
            Err(error) => {
                tracing::warn!(
                    event.name = "host.membership.refused_unread",
                    component = "host",
                    error = %error,
                    "the refused subscriptions could not be read: the last report stands and the next pass reads again"
                );
                return;
            }
        };
        let changed = self
            .memberships()
            .map(|memberships| memberships.store.coordinators_changed())
            .unwrap_or_default();
        let lifecycle = self.health.lifecycle();
        if refused.is_empty() && changed.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, EVIDENCE_SHIPPING);
            return;
        }
        let mut said = Vec::new();
        if !refused.is_empty() {
            let named: Vec<String> = refused
                .iter()
                .take(UNSHIPPED_NAMED)
                .map(|held| {
                    format!(
                        "{} {} on task {} of membership {}: {}",
                        held.stream,
                        held.resource,
                        held.task_id,
                        uuid_text(&held.membership_id),
                        held.state
                    )
                })
                .collect();
            let more = refused.len().saturating_sub(UNSHIPPED_NAMED);
            said.push(format!(
                "streams not shipped: {}{}",
                named.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ));
        }
        if !changed.is_empty() {
            let named: Vec<String> = changed
                .iter()
                .take(UNSHIPPED_NAMED)
                .map(|(id, tasks)| format!("{} (tasks {})", uuid_text(id), tasks.join(", ")))
                .collect();
            let more = changed.len().saturating_sub(UNSHIPPED_NAMED);
            said.push(format!(
                "memberships whose coordinator answers as another Host, so nothing is shipped to \
                 it: {}{}; if its identity was reset, end each with `permguard host members \
                 revoke plan <id>` and `revoke run`, and join its new identity",
                named.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ));
        }
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            EVIDENCE_SHIPPING,
            said.join(". "),
        );
    }

    /// The `policy.mirror` tasks of every active membership this Host holds as a member, from
    /// the manifests in force (WP-7.2a): what a Data Plane mirror round snapshots.
    /// The memberships this Host held as a member that ended for good (BUG-0190): revoked,
    /// rejected, expired or orphaned, as UUID text.
    pub fn ended_memberships(&self) -> Vec<String> {
        self.sides()
            .flat_map(|memberships| self.ended_memberships_in(memberships))
            .collect()
    }

    pub(crate) fn ended_memberships_in(&self, memberships: &MembershipService) -> Vec<String> {
        use crate::membership::record::{Role, Status};

        memberships
            .store
            .memberships()
            .into_iter()
            .filter(|(_, held)| {
                held.role == Role::Member
                    && matches!(
                        held.status,
                        Status::Revoked | Status::Rejected | Status::Expired | Status::Orphaned
                    )
            })
            .map(|(membership_id, _)| crate::identity::record::uuid_text(&membership_id))
            .collect()
    }

    pub fn mirror_tasks(&self) -> Vec<crate::composition::MirrorTask> {
        self.sides()
            .flat_map(|memberships| self.mirror_tasks_in(memberships))
            .collect()
    }

    pub(crate) fn mirror_tasks_in(
        &self,
        memberships: &MembershipService,
    ) -> Vec<crate::composition::MirrorTask> {
        let mut tasks = Vec::new();
        // An ignored `control` membership follows no mirror (iteration 05, decision C6).
        for (membership_id, held) in memberships.store.memberships_in_force() {
            if held.role != crate::membership::record::Role::Member
                || held.status != crate::membership::record::Status::Active
            {
                continue;
            }
            // The nil id is the local task's (WP-7.7): a membership minted with it is never
            // mirrored, so no coordinator can pass a task of its own off as this Host's.
            if membership_id == crate::membership::local::LOCAL_MEMBERSHIP {
                tracing::warn!(
                    event.name = "host.membership.nil_id",
                    component = "host",
                    "a membership holds the nil id, which only the local task carries: its tasks \
                     are not mirrored"
                );
                continue;
            }
            let Some((manifest, ..)) = &held.manifest else {
                continue;
            };
            for task in &manifest.tasks {
                if task.task_type != crate::membership::record::TaskType::PolicyMirror {
                    continue;
                }
                // A mirror runs over the zone or the ledger its selector names.
                let Some(resource) = task.selector.resource() else {
                    continue;
                };
                tasks.push(crate::composition::MirrorTask {
                    membership_id,
                    task_id: task.task_id.clone(),
                    coordinator: held.request.coordinator.host_id,
                    revision: manifest.epoch,
                    resource: resource.to_string(),
                    required: task.required,
                    max_body_bytes: task.limits.max_body_bytes,
                    max_concurrency: task.limits.max_concurrency,
                    max_rate_per_minute: task.limits.max_rate_per_minute,
                });
            }
        }
        tasks
    }

    /// The `policy.mirror` tasks of [`HostApi::mirror_tasks`] past their offline grace: the
    /// last lease this Host kept for each has expired, and the grace its signed lease policy
    /// gives has run out (BUG-0437). What they mirror is no longer served.
    pub fn lapsed_tasks(&self) -> Vec<crate::composition::LapsedTask> {
        self.sides()
            .flat_map(|memberships| self.lapsed_tasks_in(memberships))
            .collect()
    }

    pub(crate) fn lapsed_tasks_in(
        &self,
        memberships: &MembershipService,
    ) -> Vec<crate::composition::LapsedTask> {
        let Ok(identity) = self.host_identity() else {
            return Vec::new();
        };
        let boot_id = identity.boot_id();
        let now = self.time.now_secs();
        self.mirror_tasks_in(memberships)
            .into_iter()
            .filter_map(|task| {
                let ended = crate::membership::member::Member::grace_ended(
                    &memberships.store,
                    &task.membership_id,
                    &task.task_id,
                    &boot_id,
                    now,
                );
                match ended {
                    Ok(Some(since)) => Some(crate::composition::LapsedTask {
                        membership_id: task.membership_id,
                        task_id: task.task_id,
                        since,
                    }),
                    Ok(None) => None,
                    Err(error) => {
                        tracing::warn!(
                            event.name = "host.membership.lease_unreadable",
                            component = "host",
                            membership = %crate::identity::record::uuid_text(&task.membership_id),
                            task = task.task_id.as_str(),
                            error = %error,
                            "the lease this Host kept for a task cannot be read: its offline \
                             grace is judged at its next session"
                        );
                        None
                    }
                }
            })
            .collect()
    }

    /// The required tasks of the active memberships this Host holds as a member that stand
    /// `offline`: past the last lease this incarnation kept and the offline grace the manifest
    /// signs (BUG-0437). What `host status` reports as degraded until a session leases them
    /// again; a lease that cannot be read is logged where the lapse is judged and left out here.
    pub(crate) fn offline_tasks(&self) -> Vec<OfflineTask> {
        self.sides()
            .flat_map(|memberships| self.offline_tasks_in(memberships))
            .collect()
    }

    fn offline_tasks_in(&self, memberships: &MembershipService) -> Vec<OfflineTask> {
        let Ok(identity) = self.host_identity() else {
            return Vec::new();
        };
        let boot_id = identity.boot_id();
        let now = self.time.now_secs();
        let mut offline = Vec::new();
        for (id, held) in memberships.store.memberships() {
            let Some((manifest, ..)) = &held.manifest else {
                continue;
            };
            if held.role != Role::Member || held.status != Status::Active {
                continue;
            }
            for task in manifest.tasks.iter().filter(|task| task.required) {
                let Ok(Some(bounds)) = crate::membership::member::Member::lease_bounds(
                    &memberships.store,
                    &id,
                    &task.task_id,
                    &boot_id,
                ) else {
                    continue;
                };
                if bounds.standing(now) == crate::membership::member::Standing::Offline {
                    offline.push(OfflineTask {
                        membership_id: id,
                        task_id: task.task_id.clone(),
                        task_type: task.task_type,
                        grace_until: bounds.grace_until,
                        offline_grace_seconds: manifest.lease_policy.offline_grace_seconds,
                    });
                }
            }
        }
        offline
    }

    /// Opens a `policy.mirror` task session for `task` and turns it into a watch from
    /// `positions` (WP-7.2c, `WatchRefs`): the coordinator answers at once, then sends the hints
    /// of refs that move past them, and heartbeats.
    pub async fn watch_mirror(
        &self,
        task: &crate::composition::MirrorTask,
        positions: Vec<(String, u64)>,
    ) -> Result<Box<dyn crate::composition::MirrorWatch>, crate::composition::MirrorRefusal> {
        let mut held = self.member_task(task).await?;
        held.watch(positions).await.map_err(mirror_refusal)?;
        Ok(Box::new(MirrorWatching { task: held }))
    }

    /// A member task session over `task`'s resource, its lease verified and kept.
    async fn member_task(
        &self,
        task: &crate::composition::MirrorTask,
    ) -> Result<crate::membership::member::MemberTask, crate::composition::MirrorRefusal> {
        let refused = |refusal: Refusal| match refusal {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => {
                crate::composition::MirrorRefusal {
                    code: error.code().to_owned(),
                    reason: error.to_string(),
                }
            }
            Refusal::Denied(denial) => crate::composition::MirrorRefusal {
                code: denial.code().to_owned(),
                reason: denial.message().to_owned(),
            },
        };
        // The side that holds the task's membership: the space whose mirrors it feeds.
        let memberships =
            self.holding(&task.membership_id)
                .ok_or_else(|| crate::composition::MirrorRefusal {
                    code: codes::host::MEMBERSHIP_UNKNOWN.to_owned(),
                    reason: "no side of this Host holds the task's membership".to_owned(),
                })?;
        let connector = Self::connector_of(memberships).map_err(refused)?;
        let member = self
            .acting_member(memberships, connector)
            .map_err(refused)?;
        member
            .open_task(
                crate::operations::journal::Initiator::System("host".to_owned()),
                &task.membership_id,
                &task.task_id,
                &task.resource,
                Vec::new(),
            )
            .await
            .map_err(mirror_refusal)
    }

    /// Opens a `policy.mirror` task session for `task` (WP-7.2a): the lease verified under the
    /// coordinator's pin, bound to the connection, and kept; the session carries the mirror
    /// round's reads.
    pub async fn open_mirror(
        &self,
        task: &crate::composition::MirrorTask,
    ) -> Result<Box<dyn crate::composition::MirrorSession>, crate::composition::MirrorRefusal> {
        let held = self.member_task(task).await?;
        let memberships =
            self.holding(&task.membership_id)
                .ok_or_else(|| crate::composition::MirrorRefusal {
                    code: codes::common::UNAVAILABLE.to_owned(),
                    reason: "no membership store is open on this process".to_owned(),
                })?;
        // The `control.attest` set of the manifest in force once the session opened — a revision
        // the coordinator issued at it already accepted — its binding verified under the
        // coordinator's identity the session just proved (WP-7.2b).
        let ring = memberships
            .store
            .membership(&task.membership_id)
            .and_then(|membership| {
                let (manifest, ..) = membership.manifest?;
                let statements = memberships
                    .store
                    .statements_held(&task.membership_id, manifest.epoch);
                crate::membership::verified_control_attest(
                    &manifest.ring_pins,
                    &statements,
                    held.peer(),
                )
            });
        Ok(Box::new(MirrorHeld {
            task: held,
            ring,
            time: Arc::clone(&self.time),
        }))
    }

    /// Imports what this Host's `events.import` tasks have due (WP-6.2c2a): the server's periodic
    /// pass. Nothing without a consumer composed for it.
    pub async fn import_due(&self) -> usize {
        let mut done = 0;
        for memberships in self.sides() {
            let (Ok(connector), Some(importing)) = (
                Self::connector_of(memberships),
                memberships.importing.as_ref(),
            ) else {
                continue;
            };
            let Ok(member) = self.acting_member(memberships, connector) else {
                continue;
            };
            done += member
                .import_due(
                    crate::operations::journal::Initiator::System("host".to_owned()),
                    importing,
                )
                .await;
        }
        done
    }

    /// Every stream the Host ships, when one is composed.
    pub(crate) fn shipping(&self) -> Option<&Arc<dyn crate::composition::StreamShipping>> {
        self.shipping.as_ref()
    }

    /// Whether this Host ships streams at all: a stream engine composed on its member side
    /// (WP-5.8).
    pub fn ships_streams(&self) -> bool {
        self.shipping().is_some()
    }

    /// The streams an identity a reset retired left on this volume with records no subscription
    /// acknowledged (BUG-0163): nothing when this Host ships no streams.
    pub fn streams_retired(&self) -> Result<Vec<crate::composition::Retired>, String> {
        self.shipping()
            .map_or(Ok(Vec::new()), |engine| engine.retired())
    }

    /// Whether this process's Host identity was reset (WP-4.9): it signs nothing more, so a drain
    /// ships nothing and only marks what is behind, which needs no identity (BUG-0163).
    pub fn identity_retired(&self) -> bool {
        self.identity
            .as_deref()
            .is_some_and(crate::identity::Identity::is_retired)
    }

    /// Keeps a subscription for every ship task of every live membership, shipping nothing
    /// (WP-5.8): a drain calls it before it judges. Nothing without a peer client, but the local
    /// ship tasks' subscriptions.
    pub fn register_subscriptions(&self) -> Result<(), String> {
        if let Some(local) = &self.local_shipping {
            local.register()?;
        }
        for memberships in self.sides() {
            let Ok(connector) = Self::connector_of(memberships) else {
                continue;
            };
            self.acting_member(memberships, connector)
                .map_err(|refusal| format!("{refusal:?}"))?
                .register_subscriptions()?;
        }
        Ok(())
    }

    /// Whether a stream is behind its required subscriptions now (WP-5.8): what a drain still has
    /// to ship.
    pub fn shipping_behind(&self) -> Result<bool, String> {
        Ok(!self.streams_behind()?.is_empty())
    }

    /// The streams behind their required subscriptions now, each with what it is acknowledged
    /// through: what the shipping watch judges a stall against
    /// (`8-architecture-storage-operations.md`, service objectives).
    pub fn streams_behind(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        match self.shipping() {
            Some(engine) => engine.behind(),
            None => Ok(Vec::new()),
        }
    }

    /// Marks every stream still behind `unshipped` in its STATE, as an incomplete drain leaves
    /// it, and reports them (WP-5.8): answers the marks.
    pub fn mark_unshipped(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        let Some(engine) = self.shipping() else {
            return Ok(Vec::new());
        };
        let marked = engine.mark_unshipped()?;
        self.report_unshipped(&marked);
        Ok(marked)
    }

    /// Removes the marks of the streams shipped since, and reports those that remain: the Host
    /// is `degraded: evidence` while one does (WP-5.8).
    pub fn settle_unshipped(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        let Some(engine) = self.shipping() else {
            return Ok(Vec::new());
        };
        let remaining = engine.settle_unshipped()?;
        self.report_unshipped(&remaining);
        Ok(remaining)
    }

    /// Names the unshipped streams on the Host's readiness, for a controller that must not take
    /// the volume for scratch; restored once none remains.
    fn report_unshipped(&self, remaining: &[crate::composition::Unshipped]) {
        let lifecycle = self.health.lifecycle();
        if remaining.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, EVIDENCE);
            return;
        }
        let named: Vec<String> = remaining
            .iter()
            .take(UNSHIPPED_NAMED)
            .map(|mark| {
                format!(
                    "{} {} through {} (acknowledged through {})",
                    mark.stream, mark.resource, mark.tail, mark.truncate_safe
                )
            })
            .collect();
        let more = remaining.len().saturating_sub(UNSHIPPED_NAMED);
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            EVIDENCE,
            format!(
                "unshipped evidence: {}{}",
                named.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ),
        );
    }

    pub(super) fn acting_member<'a>(
        &'a self,
        memberships: &'a MembershipService,
        connector: &'a dyn Connector,
    ) -> Result<Member<'a>, Refusal> {
        Ok(Member {
            space: &memberships.space,
            store: &memberships.store,
            mutations: self.mutations()?,
            identity: self.host_identity()?,
            rings: self.keys.rings(),
            capabilities: &memberships.capabilities,
            connector,
            declared_assurance: self.declared_assurance()?,
            time: &self.time,
            streams: memberships.streams.as_deref(),
            shipping: memberships.shipping.as_deref(),
        })
    }

    /// `POST /host/v1/members/enroll` as a request of its own: an enrollment runs only inside a
    /// proven peer session, whoever asks.
    pub fn enroll_over_rest(&self) -> Refusal {
        Refusal::new(
            ErrorClass::Unavailable,
            codes::host::PEER_SESSIONS_UNSERVEABLE,
            "an enrollment runs inside a peer session, operation `enroll`, on the \
             `permguard.host.v1.IdentityService/PeerChannel` stream, never as a request of its own",
        )
    }

    /// `POST /host/v1/tasks/{task}/session`: a task session runs on the `PeerChannel`, opened by
    /// its lease request (owner decision of 2026-10-10), never as a request of its own.
    pub fn task_session_over_rest(&self) -> Refusal {
        Refusal::new(
            ErrorClass::Unavailable,
            codes::host::PEER_SESSIONS_UNSERVEABLE,
            "a task session runs inside a peer session, operation `task`, on the \
             `permguard.host.v1.IdentityService/PeerChannel` stream, opened by its lease request",
        )
    }

    /// `POST /host/v1/memberships/join`: enrolls with a coordinator and records the membership
    /// `pending` on this side.
    pub async fn join_membership(
        &self,
        actor: &Actor,
        join: JoinMembership,
    ) -> Result<MemberView, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let (memberships, connector) = self.member_side_of(actor)?;
        Mutation {
            idempotency: join.idempotency.clone(),
            expected_revision: None,
        }
        .validated()?;
        let coordinator = Self::followed(memberships)?;
        let token = URL_SAFE_NO_PAD
            .decode(&join.token)
            .map_err(|_| invalid("`token` is base64url"))?;
        let held = self
            .acting_member(memberships, connector)?
            .join(
                Initiator::of(&admitted.principal),
                Join {
                    coordinator,
                    invite_id: id_of(&join.invite_id)?,
                    token,
                    selector: selector(&join.requested.selector)?,
                    tasks: tasks(&join.requested.tasks)?,
                    name: join.name.clone(),
                    groups: join.groups.clone(),
                    authority: join.coordinator.authority.as_ref().map(Into::into),
                },
            )
            .await
            .map_err(refusal_of)?;
        Ok(MemberView::of(&held, &self.viewing(memberships)))
    }

    /// Whether this Host holds a membership as a member, whatever its status.
    pub fn holds_a_membership_as_member(&self) -> bool {
        self.sides().any(|memberships| {
            memberships
                .store
                .memberships()
                .into_iter()
                .any(|(_, held)| held.role == Role::Member)
        })
    }

    /// The membership this Host joined with `handoff`'s invitation, as a member, whatever it
    /// became, and whether it still waits for its approval: such an invitation is never joined
    /// again (TD-5).
    pub fn joined_with(
        &self,
        handoff: &super::host_input::InvitationHandoff,
    ) -> Option<(String, bool)> {
        self.sides()
            .find_map(|memberships| self.joined_with_in(memberships, handoff))
    }

    fn joined_with_in(
        &self,
        memberships: &MembershipService,
        handoff: &super::host_input::InvitationHandoff,
    ) -> Option<(String, bool)> {
        let invite = id_of(&handoff.invite_id).ok()?;
        let me = self.host_identity().ok()?.host_id();
        memberships
            .store
            .memberships()
            .into_iter()
            .find(|(_, held)| {
                held.role == Role::Member
                    && held.request.invite_id == invite
                    && held.request.member.host_id == me
            })
            .map(|(id, held)| (uuid_text(&id), held.status == Status::Pending))
    }

    /// The memberships this Host's identity holds as a member and that have not ended, and those
    /// still waiting for their approval (TD-5).
    pub fn joined_memberships(&self) -> (usize, Vec<String>) {
        self.sides()
            .map(|memberships| self.joined_memberships_in(memberships))
            .fold((0, Vec::new()), |(count, mut pending), (more, waiting)| {
                pending.extend(waiting);
                (count + more, pending)
            })
    }

    fn joined_memberships_in(&self, memberships: &MembershipService) -> (usize, Vec<String>) {
        let Ok(me) = self.host_identity().map(|identity| identity.host_id()) else {
            return (0, Vec::new());
        };
        // A membership that ended, rejected, revoked or expired, holds no place: a reissued
        // invitation in its file is read and joined again.
        let mine: Vec<_> = memberships
            .store
            .memberships()
            .into_iter()
            .filter(|(_, held)| {
                held.role == Role::Member
                    && held.request.member.host_id == me
                    && !held.status.is_terminal()
            })
            .collect();
        let pending = mine
            .iter()
            .filter(|(_, held)| held.status == Status::Pending)
            .map(|(id, _)| uuid_text(id))
            .collect();
        (mine.len(), pending)
    }

    /// Whether this Host can join a coordinator at all: a membership side and a client to reach
    /// the coordinator with; a refusal here is the configuration's, never the coordinator's.
    pub fn can_join(&self) -> Result<(), Refusal> {
        self.member_side().map(|_| ())
    }

    /// Joins with a configured invitation, as this Host itself, at start (iteration 02, TD-5;
    /// the bridge until grants replace invitations): the handoff of version 1, not expired, the
    /// coordinator the Control Plane the joining Data Plane space follows (`dataPlane.control`),
    /// the session carrying that space's token. The join makes a pending membership the
    /// coordinator approves as any other.
    pub async fn join_from_invitation(
        &self,
        handoff: &super::host_input::InvitationHandoff,
        name: Option<String>,
        groups: Vec<String>,
    ) -> Result<MemberView, Refusal> {
        if handoff.version != 1 {
            return Err(invalid("the invitation handoff's version is not 1"));
        }
        let expires = permguard_core::time::from_rfc3339(&handoff.expires)
            .ok_or_else(|| invalid("the invitation's expiry does not read"))?;
        if expires <= self.time.now() {
            return Err(invalid("the invitation expired"));
        }
        let (memberships, connector) = self.member_side()?;
        let coordinator = Self::followed(memberships)?;
        let token = URL_SAFE_NO_PAD
            .decode(&handoff.token)
            .map_err(|_| invalid("the invitation's token is not base64url"))?;
        let held = self
            .acting_member(memberships, connector)?
            .join(
                Initiator::System("join".to_owned()),
                Join {
                    coordinator,
                    invite_id: id_of(&handoff.invite_id)?,
                    token,
                    selector: selector(&handoff.requested.selector)?,
                    tasks: tasks(&handoff.requested.tasks)?,
                    name,
                    groups: (!groups.is_empty()).then_some(groups),
                    authority: handoff.coordinator.authority.as_ref().map(Into::into),
                },
            )
            .await
            .map_err(refusal_of)?;
        Ok(MemberView::of(&held, &self.viewing(memberships)))
    }

    /// Syncs a membership this Host joined by itself (TD-5): what the coordinator decided of it,
    /// its approval or its rejection, read by this Host without an operator.
    pub async fn sync_joined(&self, id: &str) -> Result<MemberView, Refusal> {
        let id = id_of(id)?;
        let memberships = self.holding(&id).ok_or_else(|| {
            refusal_of(MembershipError::Unknown(format!(
                "no membership `{}`",
                uuid_text(&id)
            )))
        })?;
        let connector = Self::connector_of(memberships)?;
        let held = self
            .acting_member(memberships, connector)?
            .sync(Initiator::System("join".to_owned()), &id)
            .await
            .map_err(refusal_of)?;
        Ok(MemberView::of(&held, &self.viewing(memberships)))
    }

    /// `POST /host/v1/memberships/{id}/sync`: the coordinator's manifests since the one held.
    pub async fn sync_membership(
        &self,
        actor: &Actor,
        id: &str,
        sync: SyncMembership,
    ) -> Result<MemberView, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let (memberships, connector) = self.member_side_of(actor)?;
        Mutation {
            idempotency: sync.idempotency.clone(),
            expected_revision: None,
        }
        .validated()?;
        let held = self
            .acting_member(memberships, connector)?
            .sync(Initiator::of(&admitted.principal), &id_of(id)?)
            .await
            .map_err(refusal_of)?;
        Ok(MemberView::of(&held, &self.viewing(memberships)))
    }

    /// `POST /host/v1/members/{id}/verify`: a member proves immediately by running the normal
    /// proven sync; a coordinator durably schedules the next inbound proof and an exact replay
    /// returns that first schedule.
    pub async fn verify_member(
        &self,
        actor: &Actor,
        id: &str,
        verify: VerifyMember,
    ) -> Result<MemberVerification, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let mutation = Mutation {
            idempotency: verify.idempotency.clone(),
            expected_revision: None,
        };
        mutation.validated()?;
        let membership_id = id_of(id)?;
        let memberships = self.memberships_now_of(actor)?;
        let held = memberships
            .store
            .membership(&membership_id)
            .ok_or_else(|| refusal_of(MembershipError::Unknown(format!("no membership `{id}`"))))?;
        if held.role == Role::Member {
            if let Some(replayed) = self.replayed(
                DOMAIN,
                &admitted.principal,
                VERIFY,
                AUDIT_VERIFIED,
                &mutation,
                &(id, &verify),
                Some(id.to_owned()),
                |operation_id, _, _| {
                    memberships
                        .store
                        .verification_result(&operation_id)
                        .map_err(refusal_of)
                },
            )? {
                return Ok(replayed);
            }
            let connector = memberships.connector.as_deref().ok_or_else(|| {
                Refusal::new(
                    ErrorClass::Unavailable,
                    codes::host::PEER_CLIENT_UNCONFIGURED,
                    "this Host cannot reach a coordinator: its Host listener has no TLS certificate \
                     or demands no client certificate (`client_auth: attestation`)",
                )
            })?;
            let held = self
                .acting_member(memberships, connector)?
                .sync(Initiator::of(&admitted.principal), &membership_id)
                .await
                .map_err(refusal_of)?;
            return self.transact(
                DOMAIN,
                &admitted.principal,
                VERIFY,
                AUDIT_VERIFIED,
                &mutation,
                &(id, &verify),
                Some(id.to_owned()),
                || Ok(()),
                |applying| {
                    let value = MemberVerification {
                        receipt: self.receipt(applying.operation_id(), held.revision),
                        membership_id: id.to_owned(),
                        status: "proved".to_owned(),
                        scheduled_at: None,
                        member: MemberView::of(&held, &self.viewing(memberships)),
                    };
                    memberships
                        .store
                        .record_verification_result(applying, &membership_id, held.revision, &value)
                        .map_err(failure)?;
                    Ok(Applied {
                        revision: held.revision,
                        target: Some(id.to_owned()),
                        value,
                    })
                },
                |operation_id, _, _| {
                    memberships
                        .store
                        .verification_result(&operation_id)
                        .map_err(refusal_of)
                },
            );
        }
        let now = self.time.now_secs();
        self.transact(
            DOMAIN,
            &admitted.principal,
            VERIFY,
            AUDIT_VERIFIED,
            &mutation,
            &(id, &verify),
            Some(id.to_owned()),
            || Ok(()),
            |applying| {
                let scheduled = memberships
                    .store
                    .schedule_verification_mutation(applying, &membership_id, now)
                    .map_err(failure)?;
                let value = MemberVerification {
                    receipt: self.receipt(applying.operation_id(), held.revision),
                    membership_id: id.to_owned(),
                    status: "scheduled".to_owned(),
                    scheduled_at: Some(rfc3339(scheduled)),
                    member: MemberView::of(&held, &self.viewing(memberships)),
                };
                memberships
                    .store
                    .record_verification_result(applying, &membership_id, held.revision, &value)
                    .map_err(failure)?;
                Ok(Applied {
                    revision: held.revision,
                    target: Some(id.to_owned()),
                    value,
                })
            },
            |operation_id, _, _| {
                memberships
                    .store
                    .verification_result(&operation_id)
                    .map_err(refusal_of)
            },
        )
    }
}

#[cfg(test)]
pub(crate) mod tests;

/// What a `policy.mirror` request is numbered by: the coordinator's replay window answers a request
/// id it saw with the answer it gave, so each is used once in this incarnation, the boot id naming
/// the incarnation.
static MIRROR_REQUEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// An open `policy.mirror` session, as the member holds it (WP-7.2a).
struct MirrorHeld {
    task: crate::membership::member::MemberTask,
    ring: Option<crate::composition::PinnedRing>,
    /// The Host's guarded clock, what a progress report is dated by (WP-2.12).
    time: Arc<crate::time::TimeGuard>,
}

impl crate::composition::MirrorSession for MirrorHeld {
    fn ring(&self) -> Option<crate::composition::PinnedRing> {
        self.ring.clone()
    }

    fn report(
        &mut self,
        resources: Vec<crate::membership::record::ProgressResource>,
    ) -> permguard_core::BoxFuture<'_, Result<(), crate::composition::MirrorRefusal>> {
        Box::pin(async move {
            let lease = &self.task.lease;
            let progress = crate::membership::record::TaskProgress {
                membership_id: lease.membership_id,
                task_id: lease.task_id.clone(),
                manifest_epoch: lease.epoch,
                member_boot_id: lease.member_boot_id,
                report_seq: crate::membership::member::next_report_seq(),
                reported_at: self.time.now_secs(),
                resources,
            };
            self.task
                .report(&progress)
                .await
                .map(|_| ())
                .map_err(mirror_refusal)
        })
    }

    fn call(
        &mut self,
        body: Vec<u8>,
    ) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, crate::composition::MirrorRefusal>> {
        Box::pin(async move {
            let request_id = format!(
                "mirror-{}-{}",
                self.task
                    .lease
                    .member_boot_id
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                MIRROR_REQUEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
            );
            self.task
                .send(&request_id, body)
                .await
                .map_err(mirror_refusal)
        })
    }
}

/// A `policy.mirror` session turned into a watch (WP-7.2c).
struct MirrorWatching {
    task: crate::membership::member::MemberTask,
}

impl crate::composition::MirrorWatch for MirrorWatching {
    fn next(
        &mut self,
    ) -> permguard_core::BoxFuture<'_, Result<Vec<(String, u64)>, crate::composition::MirrorRefusal>>
    {
        Box::pin(async move {
            self.task
                .next_event()
                .await
                .map(|event| {
                    event
                        .hints
                        .into_iter()
                        .map(|hint| (hint.key, hint.counter))
                        .collect()
                })
                .map_err(mirror_refusal)
        })
    }
}

/// A membership error as a mirror refusal: the coordinator's code when it answered one.
fn mirror_refusal(error: crate::membership::MembershipError) -> crate::composition::MirrorRefusal {
    match error {
        crate::membership::MembershipError::Remote { code, reason } => {
            crate::composition::MirrorRefusal { code, reason }
        }
        other => crate::composition::MirrorRefusal {
            code: codes::common::UNAVAILABLE.to_owned(),
            reason: other.to_string(),
        },
    }
}
