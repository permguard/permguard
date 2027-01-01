// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships: the members, their tasks, the sessions open, the grants they are made under, the
//! coordinator a space follows and the history a member imports.

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, Uuid, ZoneId, host_id};
use serde::{Deserialize, Serialize};

use super::host::Receipt;
use crate::manifest::{LeasePolicy, SpaceRef, Task};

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

/// A task's limits, as the Operations API spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsView {
    pub max_body_bytes: u64,
    pub max_concurrency: u64,
    pub max_rate_per_minute: u64,
    pub max_batch_records: u64,
    pub retention_seconds: u64,
}

/// A task, as the Operations API spells it.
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
            provider_role: Some(task.provider.as_str().to_owned()),
            consumer_role: Some(task.provider.other().as_str().to_owned()),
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

/// An Authority Plane a Host trusts (iteration 05, decision C7): its issuer, normalized, absent
/// when it trusts none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

/// A membership's party, as the Operations API spells it: a space, by its identifier and plane id,
/// on its Host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceView {
    pub identifier: String,
    pub plane_id: String,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub epoch: u64,
    /// The fingerprint of the Host identity's first key.
    pub fingerprint: String,
}

impl From<&SpaceRef> for SpaceView {
    fn from(space: &SpaceRef) -> Self {
        Self {
            identifier: space.identifier.to_string(),
            plane_id: Uuid::from_bytes(space.plane_id).to_string(),
            host_id: space.host_id,
            epoch: space.epoch,
            fingerprint: space.fingerprint.clone(),
        }
    }
}

/// A lease policy, as the Operations API spells it.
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
    /// The grant the membership was made under.
    pub grant_id: String,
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
    /// The member record the manifest signs (WP-10.1); `null` while pending.
    #[serde(default, with = "host_id::hyphenated::optional")]
    pub member_id: Option<HostId>,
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
    /// Its Operations API; `null` when it reports none.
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
    pub zone_id: ZoneId,
    /// The zone itself, or the ledger the key is for.
    pub scope: Uuid,
    pub version: u64,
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
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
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

/// `GET /host/v1/members`: a page of the memberships, by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Members {
    pub members: Vec<MemberView>,
    /// Where the next page starts; empty on the last.
    pub next_page_token: String,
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

/// What a transition answers: how far it went, as every management change (Management APIs),
/// its revision the membership's, and the manifest it issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberChanged {
    pub answer: ManagementAnswer,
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

/// `POST /host/v1/memberships/control/replace`: how the coordinator in force is left before the
/// space joins the one its configuration names now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceControl {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// Why, recorded with each revocation: printable text of 1 to 256 bytes.
    pub reason: String,
    /// How long the ship subscriptions may take to acknowledge their streams' heads: 60 seconds
    /// unless given, at most 3600.
    #[serde(default)]
    pub drain_timeout_seconds: Option<u64>,
    /// Revokes even when a stream is still behind, its records left in the trail.
    #[serde(default)]
    pub abandon_unshipped: bool,
    /// The identifier of the space whose coordinator is replaced: wanted on a Host where several
    /// spaces follow a Control Plane, and that space's own when given on any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
}

/// `POST /host/v1/memberships/control/release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseControl {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// Why, recorded with each revocation: printable text of 1 to 256 bytes.
    pub reason: String,
}

/// A `control` membership a replace or a release ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEnded {
    pub membership_id: String,
    /// The coordinator's `host_id`.
    #[serde(with = "host_id::hyphenated")]
    pub coordinator: HostId,
    /// `revoked`, its coordinator acknowledging, or `orphaned`, ended here alone.
    pub status: String,
    /// How far its revocation went (Management APIs).
    pub answer: ManagementAnswer,
}

/// A stream a replace left behind its subscriptions, `abandon_unshipped` asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamAbandoned {
    /// `<plane>/<type>`.
    pub stream: String,
    pub resource: String,
    pub tail: u64,
    /// What the subscriptions acknowledged through.
    pub acknowledged_through: u64,
}

/// What a replace did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlReplaced {
    pub ended: Vec<ControlEnded>,
    pub abandoned: Vec<StreamAbandoned>,
    /// The memberships joined with the new coordinator, one under each grant there that admits
    /// the space.
    pub joined: Vec<MemberView>,
}

/// What a release did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReleased {
    pub ended: Vec<ControlEnded>,
}

/// `POST /host/v1/members/grants`: `host members grants create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    /// The request's idempotency key: `Idempotency-Key` over REST, `idempotency_key` over gRPC.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The grant it is made under; none for a grant made inside the maker's own right.
    #[serde(default)]
    pub parent: Option<String>,
    /// An identifier prefix ending with `/`, or one identifier.
    pub prefix: String,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    /// `automatic` or `manual`.
    pub approval: String,
    #[serde(default)]
    pub auto_approve_limit: Option<u64>,
    #[serde(default)]
    pub max_instances: Option<u64>,
    /// 1 when absent: no grant of a grant.
    #[serde(default)]
    pub max_depth: Option<u64>,
    /// RFC 3339; required with `automatic`.
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub min_assurance: Option<String>,
}

/// `POST /host/v1/members/grants/{id}/suspend`, `resume` or `revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeGrant {
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The grant's revision the caller read.
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// One grant, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantView {
    pub grant_id: String,
    pub parent: Option<String>,
    pub prefix: String,
    pub selector: String,
    pub tasks: Vec<TaskView>,
    pub approval: String,
    pub auto_approve_limit: Option<u64>,
    pub max_instances: Option<u64>,
    pub max_depth: u64,
    pub expires: Option<String>,
    pub min_assurance: Option<String>,
    /// `active`, `suspended`, `revoked` or `expired`.
    pub status: String,
    pub revision: u64,
    pub created_at: String,
    /// Who made it: its identifier, and the Authority Plane that vouched for it.
    pub created_by: String,
    pub issuer: Option<String>,
}

/// `GET /host/v1/members/grants`: a page of the space's grants, by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grants {
    pub grants: Vec<GrantView>,
    /// Where the next page starts; empty on the last.
    pub next_page_token: String,
}

/// What every change of a management API answers (Management APIs): how far it went. A grant and
/// a membership take effect where they are committed, at their coordinator, so their propagation
/// is `complete` at commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    pub state: String,
    pub revision: u64,
    pub tokens_revoked: u64,
    pub propagation: String,
    /// RFC 3339, with a `bounded` propagation only: none for a grant.
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}

/// What a grant's creation or change answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantChanged {
    pub answer: ManagementAnswer,
    pub grant: GrantView,
    /// The grants and memberships under it the change reached, this one excluded; none for a
    /// create.
    pub grants_affected: u64,
    pub memberships_affected: u64,
}

/// `POST /host/v1/imports/gaps/accept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptImportGaps {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The ledger the gaps are of: `plane/data/tenant/<tenant>/profile/native/zone/<zone id>/ledger/<ledger id>`.
    pub resource: String,
    /// The origin Host: its UUID text, as `host.membership.import_gap` logs it, or 32 hex digits.
    pub origin: String,
    /// The origin's run, 32 hex digits.
    pub run: String,
    /// Why the missing history may be decided without: printable, at most 256 bytes.
    pub reason: String,
}

/// What an acceptance answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportGapsAccepted {
    pub receipt: Receipt,
    /// How many open gaps of the run it accepted.
    pub accepted: u64,
}
