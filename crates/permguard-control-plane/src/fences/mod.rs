// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Tenant fences on this Control Plane (`req1-iam-community.md`, Tenants): `TenantFenceService`,
//! the check every call's resource passes, and the side of `policy.mirror` that carries them.
//!
//! | What                     | Where it is kept                                                    |
//! | ------------------------ | ------------------------------------------------------------------- |
//! | a tenant's fence         | one [`FenceRecord`] a tenant: state, generation, participants      |
//! | a replica's last round   | one [`Round`] a replica, `(host_id, plane_id)`: when, `expire_after` |
//! | a `stopped` exclusion's plan | in the tenant's [`FenceRecord`], until it is run or expires     |
//!
//! A fence is read from the store at every call, never from a cache, so every instance of a
//! Control Plane on a shared store applies a generation from its commit. A replica becomes a
//! participant of a tenant at its first mirror round that reaches the tenant, a zone of it listed
//! or its session's resource inside it, and stays one until it is cleaned or excluded: nothing a
//! membership, a session or a restart does removes it. Each replica acknowledges for itself, in a
//! round of its own session; a fence is in force once every participant acknowledged its
//! generation, or, under `deleting`, is excluded.
//!
//! Under `operations.dual_control` a `stopped` barrier is a second principal's (Tenants; owner's
//! call, D-WP97-3): the exclusion asked without a plan is planned, nothing excluded, and refused
//! `plan_approvals_missing` naming the plan; another principal holding `tenants.fence` on the
//! tenant approves it ([`Fences::approve`]), judged by the Host's own rules
//! ([`judge_approval`]); the planner asks the same exclusion again with the plan, which must hold
//! its approvals ([`approvals_stand`]) and is consumed in the exclusion's own update.

pub mod files;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::catalog::{CatalogError, WriteFence};
use permguard_core::authz::{Actor, Resource, operations};
use permguard_core::fence::{Barrier, FenceState, Fenced, FencedCall};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, Tenant, host_id};
use permguard_core::metrics::{Metric, Metrics};
use permguard_core::{ApiError, ErrorClass, Refusal, Subject, codes};
use permguard_host::api::plans::{
    DEFAULT_APPROVAL_TTL, Standing, approvals_stand, judge_approval, token_entry,
};
use permguard_host::api::replay::{Plan, PlanApproval};
use serde::{Deserialize, Serialize};

pub use files::FileFences;

/// The mutation domain of the fences: what recovery asks of them.
pub const DOMAIN: &str = "fences";

/// A fence set: its operation and the audit action of its phases.
const SET: (&str, &str) = ("fence.set", "tenants.fence.set");
/// A replica excluded from a deletion.
const EXCLUDE: (&str, &str) = ("fence.exclude", "tenants.fence.excluded");
/// A `stopped` exclusion planned under `operations.dual_control`.
const PLAN: (&str, &str) = ("fence.plan", "tenants.fence.planned");
/// A second principal's approval of such a plan.
const APPROVE: (&str, &str) = ("fence.approve", "tenants.fence.plan_approved");

/// The audit action of a replica listed past `tenants.fence.ack_timeout`.
pub const UNACKNOWLEDGED: &str = "fence.unacknowledged";

/// Replicas past `tenants.fence.ack_timeout` without acknowledging a generation, counted once a
/// generation each.
const LATE: Metric = Metric::counter(
    "permguard_fence_unacknowledged_total",
    "Participant replicas listed for not acknowledging a tenant's fence within \
     tenants.fence.ack_timeout.",
);

/// A tenant's fence on this Control Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceRecord {
    pub tenant: Tenant,
    pub state: FenceState,
    /// Rises with every change; 0 for a tenant never fenced.
    pub generation: u64,
    /// When the generation was set, seconds since the epoch on this Control Plane's clock.
    pub changed_at: u64,
    pub participants: Vec<Participant>,
    /// The operation that last changed the state, for recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// The `stopped` exclusions planned under `operations.dual_control`, each until it is run or
    /// expires.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plans: Vec<HeldPlan>,
}

/// A `stopped` exclusion planned under `operations.dual_control`: the Host's plan, and the
/// exclusion it stands for, whole, what an approver approves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldPlan {
    pub plan: Plan,
    pub request: serde_json::Value,
}

/// One replica of a Data Plane, one Host's space of it, participant of a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Participant {
    pub data_plane: String,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub plane_id: String,
    /// The highest generation it acknowledged in a round of its own session.
    pub acknowledged: u64,
    /// Under `deleting`: it acknowledged the cleanup of the tenant in its space.
    pub cleaned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusion: Option<Exclusion>,
    /// The generation for which it was listed past `tenants.fence.ack_timeout`; 0 for none.
    pub overdue: u64,
}

impl Participant {
    /// Whether it is the replica `other` is, whatever each says of it.
    pub(crate) fn is(&self, other: &Self) -> bool {
        self.host_id == other.host_id && self.plane_id == other.plane_id
    }
}

/// A replica's exclusion from a deletion: its barrier, who stated it and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    pub barrier: Barrier,
    pub stated_by: String,
    pub at: u64,
    /// The plan a second principal approved, when `operations.dual_control` was in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
}

/// What an exclusion run under a plan records of it, whole: the plan, its planner, who approved
/// it and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub plan_id: String,
    pub planned_by: String,
    /// Every principal whose approval stood, in the order they approved.
    pub approved_by: Vec<String>,
    /// When the last of them approved, seconds since the epoch.
    pub approved_at: u64,
}

impl Approval {
    fn of(plan: &Plan) -> Self {
        Self {
            plan_id: plan.plan_id.clone(),
            planned_by: plan.principal.clone(),
            approved_by: plan
                .approvals
                .iter()
                .map(|approval| approval.principal.clone())
                .collect(),
            approved_at: plan
                .approvals
                .iter()
                .map(|approval| approval.approved_at)
                .max()
                .unwrap_or_default(),
        }
    }
}

/// A replica's last mirror round, on this Control Plane's clock, with the `expire_after` it
/// reported in it: what an `expired` barrier reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round {
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub plane_id: String,
    pub data_plane: String,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_after: Option<u64>,
}

impl Round {
    /// Whether `bytes` are the round of the replica `(host_id, plane_id)`, kept under those names, run
    /// since `prepared`, seconds since the epoch: what the verification of a backup prepared then tells
    /// as refreshed, a round being kept at every one the replica runs
    /// (`req-005-plane-isolation.md`, D-056).
    ///
    /// An `expired` barrier excludes a replica once its last round is old enough: a later round only
    /// postpones it, an earlier one brings it nearer, so one from before the prepare is a difference.
    pub fn refreshed_as(host_id: &str, plane_id: &str, bytes: &[u8], prepared: u64) -> bool {
        serde_json::from_slice::<Self>(bytes).is_ok_and(|round| {
            round.host_id.hyphenated() == host_id
                && round.plane_id == plane_id
                && round.at >= prepared
        })
    }
}

impl FenceRecord {
    /// The fence of a tenant never fenced: `open`, at generation 0, with no participant.
    pub fn open(tenant: Tenant) -> Self {
        Self {
            tenant,
            state: FenceState::Open,
            generation: 0,
            changed_at: 0,
            participants: Vec::new(),
            operation: None,
            plans: Vec::new(),
        }
    }

    /// Whether every participant acknowledged this generation, or under `deleting` is excluded.
    pub fn in_force(&self) -> bool {
        self.participants.iter().all(|participant| {
            participant.acknowledged >= self.generation
                || (self.state == FenceState::Deleting && participant.exclusion.is_some())
        })
    }

    /// What a participant's cleanup is: `cleaned`, `excluded` or `pending`, under `deleting` only.
    /// An excluded replica that comes back, cleans up and acknowledges is listed cleaned from
    /// then, its exclusion kept as the record of its barrier (Tenants on the volume, step 4).
    pub fn cleanup(&self, participant: &Participant) -> Option<&'static str> {
        (self.state == FenceState::Deleting).then_some(if participant.cleaned {
            "cleaned"
        } else if participant.exclusion.is_some() {
            "excluded"
        } else {
            "pending"
        })
    }

    /// Under `deleting`: `pending` until every participant is cleaned or excluded,
    /// `out_of_service` from then.
    pub fn deletion(&self) -> Option<&'static str> {
        (self.state == FenceState::Deleting).then_some(
            if self
                .participants
                .iter()
                .all(|participant| self.cleanup(participant) != Some("pending"))
            {
                "out_of_service"
            } else {
                "pending"
            },
        )
    }

    /// The fence as a mirror round carries it.
    pub fn fenced(&self) -> Fenced {
        Fenced {
            tenant: self.tenant,
            state: self.state,
            generation: self.generation,
        }
    }
}

/// Why a fence change was refused, nothing written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refused {
    /// Not `open` and `suspended` to each other, nor either to `deleting`.
    Transition { from: FenceState, to: FenceState },
    /// The generation is no longer the one the caller read.
    Revision { current: u64 },
    /// An exclusion of a tenant that is not fenced `deleting`.
    NotDeleting { state: FenceState },
    /// A barrier that does not hold.
    Unmet(String),
    /// No pending replica of the Data Plane named.
    NoReplica(String),
    /// A plan of `operations.dual_control` refused: its stable code and why.
    Plan { code: String, message: String },
    /// The store failed during the change, which may have been written.
    Store(String),
}

/// The stable codes a plan is refused with, as the Host's rules give them.
const PLAN_CODES: [&str; 6] = [
    codes::host::PLAN_UNKNOWN,
    codes::host::PLAN_EXPIRED,
    codes::host::PLAN_DIGEST_MISMATCH,
    codes::host::PLAN_SELF_APPROVAL,
    codes::host::PLAN_APPROVAL_REFUSED,
    codes::host::PLAN_APPROVALS_MISSING,
];

impl Refused {
    fn plan(code: &'static str, message: impl Into<String>) -> Self {
        Self::Plan {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    /// A refusal of the Host's plan rules, kept as its code and message.
    fn of_plan_rules(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => {
                Self::plan(error.code(), error.message())
            }
            Refusal::Denied(denial) => {
                Self::plan(codes::host::PLAN_APPROVAL_REFUSED, denial.to_string())
            }
        }
    }
}

impl Refused {
    fn api(&self) -> ApiError {
        match self {
            Self::Transition { from, to } => ApiError::new(
                ErrorClass::Conflict,
                codes::iam::FENCE_TRANSITION,
                format!(
                    "a fence goes from `open` and `suspended` to each other, either to `deleting`, \
                     which is final: not from `{from}` to `{to}`"
                ),
            ),
            Self::Revision { current } => ApiError::new(
                ErrorClass::Conflict,
                codes::catalog::REVISION_CONFLICT,
                format!(
                    "the fence is at generation {current}, not the one this change expected: read \
                     it again and retry"
                ),
            ),
            Self::NotDeleting { state } => ApiError::new(
                ErrorClass::Conflict,
                codes::iam::FENCE_TRANSITION,
                format!(
                    "a replica is excluded only from a deletion: the tenant is fenced `{state}`, \
                     not `deleting`"
                ),
            ),
            Self::Unmet(why) => {
                ApiError::new(ErrorClass::Conflict, codes::iam::BARRIER_UNMET, why.clone())
            }
            Self::NoReplica(why) => {
                ApiError::new(ErrorClass::NotFound, codes::common::NOT_FOUND, why.clone())
            }
            Self::Plan { code, message } => {
                let code = PLAN_CODES
                    .into_iter()
                    .find(|known| known == code)
                    .unwrap_or(codes::host::PLAN_APPROVAL_REFUSED);
                let class = match code {
                    codes::host::PLAN_UNKNOWN => ErrorClass::NotFound,
                    codes::host::PLAN_DIGEST_MISMATCH => ErrorClass::Validation,
                    _ => ErrorClass::Conflict,
                };
                ApiError::new(class, code, message.clone())
            }
            Self::Store(detail) => ApiError::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "the fences' store did not answer the change",
            )
            .with_internal(detail.clone()),
        }
    }
}

/// Why an update did not apply.
#[derive(Debug)]
pub enum Failed {
    Refused(Refused),
    /// The store failed, or did not answer: the update may have been written.
    Store(String),
}

/// What an update left.
#[derive(Debug, Clone)]
pub struct Updated {
    pub record: FenceRecord,
    /// Whether it wrote anything.
    pub changed: bool,
}

/// A tenant's fence held for one write of its data, until the hold is dropped: no change of the
/// fence commits while it is held (`req1-iam-community.md`, Tenants).
#[must_use = "the fence is held only while the hold lives"]
pub struct FenceHold<'a> {
    _shared: Option<std::sync::RwLockReadGuard<'a, ()>>,
}

impl<'a> FenceHold<'a> {
    /// The hold of a store whose fences share the write's own transaction: the write reads the
    /// fence there and holds it until it commits, so nothing is held here.
    pub fn in_the_writes_transaction() -> Self {
        Self { _shared: None }
    }

    /// The hold of a store whose fences are this process's: `shared`, its lock taken shared.
    pub(crate) fn shared(shared: std::sync::RwLockReadGuard<'a, ()>) -> Self {
        Self {
            _shared: Some(shared),
        }
    }
}

/// The fences as the Host's memberships are held to them (`permguard-host`
/// `composition::TenantFences`): each tenant's state, `open` for one never fenced.
pub struct MembershipFences(pub Arc<dyn FenceStore>);

impl permguard_host::composition::TenantFences for MembershipFences {
    fn state(&self, tenant: Tenant) -> Result<permguard_core::fence::FenceState, String> {
        Ok(self
            .0
            .get(tenant)?
            .map(|fence| fence.state)
            .unwrap_or_default())
    }
}

/// Where a Control Plane keeps its fences: on its volume, or in its shared state.
pub trait FenceStore: Send + Sync {
    /// Holds the fence of `fence.tenant` for a write of the tenant's data, `fence.call`, until the
    /// hold is dropped, refused [`CatalogError::Fenced`] when the fence read now does not serve
    /// it: a change of the fence waits for the hold, so a write the fence served commits before
    /// any change of it, and one it no longer serves commits nothing. A store whose fences share
    /// the write's transaction, `postgresql-s3`'s, reads and holds the fence in that transaction
    /// instead, and answers [`FenceHold::in_the_writes_transaction`].
    fn hold_for_write(&self, fence: WriteFence) -> Result<FenceHold<'_>, CatalogError>;

    /// The fence of `tenant`, `None` for a tenant never fenced nor reached by a round.
    fn get(&self, tenant: Tenant) -> Result<Option<FenceRecord>, String>;

    /// Every fence kept, by tenant.
    fn list(&self) -> Result<Vec<FenceRecord>, String>;

    /// Reads the fence of `tenant`, an open one when none is kept, hands it to `change`, and
    /// writes it when `change` answers that it changed it: atomically against every other update
    /// of the tenant, on every instance.
    fn update(
        &self,
        tenant: Tenant,
        change: &mut dyn FnMut(&mut FenceRecord) -> Result<bool, Refused>,
    ) -> Result<Updated, Failed>;

    /// The last round of the replica `(host_id, plane_id)`, when it ran one.
    fn round(&self, host_id: HostId, plane_id: &str) -> Result<Option<Round>, String>;

    /// Keeps `round` as its replica's last.
    fn record_round(&self, round: &Round) -> Result<(), String>;
}

/// What a replica reports in a mirror round: who it is, its `expire_after`, and, per tenant, the
/// generation it holds and whether it cleaned up under `deleting`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub data_plane: String,
    pub plane_id: String,
    pub expire_after: Option<u64>,
    pub acknowledged: Vec<(Tenant, u64, bool)>,
}

/// What every change of a management API of this Plane answers (Management APIs): a fence's,
/// its generation the revision, a zone's, its revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    pub state: String,
    pub revision: u64,
    pub tokens_revoked: u64,
    /// A fence's: `complete` once every participant replica acknowledged the generation, `pending`
    /// until; a zone's: `complete` at commit, where it takes effect.
    pub propagation: String,
    pub witnessed: bool,
}

impl ManagementAnswer {
    /// A change `operation_id` committed at `revision` that takes effect where it is committed,
    /// as a zone does: its propagation `complete` at commit, nothing revoked.
    pub fn committed(operation_id: String, revision: u64) -> Self {
        Self {
            operation_id,
            state: "committed".to_owned(),
            revision,
            tokens_revoked: 0,
            propagation: "complete".to_owned(),
            witnessed: false,
        }
    }
}

/// A fence change as it is answered, and as a retry learns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    pub operation_id: String,
    pub record: FenceRecord,
    /// Whether the Audit Plane, on another Host, acknowledged the change (`regulated`): set once
    /// the change is answered, never by the transaction that made it.
    #[serde(default)]
    pub witnessed: bool,
}

impl Changed {
    pub fn answer(&self) -> ManagementAnswer {
        ManagementAnswer {
            operation_id: self.operation_id.clone(),
            state: "committed".to_owned(),
            revision: self.record.generation,
            tokens_revoked: 0,
            propagation: if self.record.in_force() {
                "complete"
            } else {
                "pending"
            }
            .to_owned(),
            witnessed: self.witnessed,
        }
    }
}

/// The fences of a Control Plane, and what decides and changes them.
#[derive(Clone)]
pub struct Fences {
    pub store: Arc<dyn FenceStore>,
    /// `tenants.fence.ack_timeout`: past it, a replica that has not acknowledged is listed,
    /// counted and recorded.
    pub ack_timeout: Duration,
    /// `time.max_clock_skew`, added to the `expire_after` an `expired` barrier reads.
    pub max_clock_skew: Duration,
    /// Since when this Control Plane serves from a snapshot, seconds since the epoch; `None` when it was
    /// never restored ([`permguard_host::restore::Restored::serves_since`]). The Control Plane it replaces
    /// went on answering rounds past the snapshot, which it cannot know: an `expired` barrier counts
    /// from no sooner (`req-005-plane-isolation.md`, D-058).
    pub restored: Option<u64>,
    /// Whether `operations.dual_control` is in force: a `stopped` barrier then carries the
    /// operator's approval.
    pub dual_control: bool,
    pub metrics: Metrics,
    pub recorder: Option<crate::handles::Audit>,
    /// The fences' mutation transaction; every change is refused `unavailable` without one.
    pub mutations: Option<permguard_host::composition::MutationHandle>,
    pub authorization: Arc<permguard_host::composition::Authorization>,
    /// The catalog whose tenant tombstones say a deletion ended: `GetFence` answers `deleted`
    /// once `gc tenant run` left one. `None` where no catalog is composed.
    pub catalog: Option<Arc<dyn crate::catalog::Catalog>>,
}

/// A tenant's fence as `GetFence` answers it: its record, and whether this Control Plane's catalog
/// holds the tenant's tombstone (Tenants on the volume, a deletion ends three times).
#[derive(Debug, Clone)]
pub struct FenceStatus {
    pub record: FenceRecord,
    /// `gc tenant run` left the tenant's tombstone: the tenant is deleted here.
    pub deleted: bool,
}

impl FenceStatus {
    /// Under `deleting`: `pending` until every participant is cleaned or excluded,
    /// `out_of_service` from then, and `deleted` once the tombstone refuses the tenant here.
    pub fn deletion(&self) -> Option<&'static str> {
        match self.record.deletion() {
            Some(_) if self.deleted => Some("deleted"),
            deletion => deletion,
        }
    }
}

/// The tenant's part of this Plane: what `tenants.fence` is asked on.
fn tenant_resource(tenant: Tenant) -> Resource {
    Resource::plane_tenant(crate::PLANE, tenant)
}

fn unavailable(detail: impl Into<String>) -> Refusal {
    ApiError::new(
        ErrorClass::Unavailable,
        codes::common::UNAVAILABLE,
        "the fences' store does not answer: retrying later is reasonable",
    )
    .with_internal(detail.into())
    .into()
}

fn invalid(message: impl Into<String>) -> Refusal {
    ApiError::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        message,
    )
    .into()
}

/// A tenant as a call names it: its canonical form, `platform` when it names none.
pub fn tenant_of(named: Option<&str>) -> Result<Tenant, Refusal> {
    permguard_core::identifier::named_tenant(named).map_err(Refusal::from)
}

impl Fences {
    /// The fence of `tenant` as the store holds it now: an open one when none is kept.
    pub fn record(&self, tenant: Tenant) -> Result<FenceRecord, Refusal> {
        Ok(self
            .store
            .get(tenant)
            .map_err(unavailable)?
            .unwrap_or_else(|| FenceRecord::open(tenant)))
    }

    /// The fence of `tenant` held for a write of its data serving `call`, until the hold is
    /// dropped ([`FenceStore::hold_for_write`]): what a write holds from its check to its
    /// commit.
    pub fn hold(&self, tenant: Tenant, call: FencedCall) -> Result<FenceHold<'_>, CatalogError> {
        self.store.hold_for_write(WriteFence { tenant, call })
    }

    /// Whether the fence of `tenant` serves `call`, read from the store at this call: refused
    /// `tenant_fenced` otherwise.
    pub fn check(&self, tenant: Tenant, call: FencedCall) -> Result<(), Refusal> {
        let record = self.record(tenant)?;
        if record.state.serves(call) {
            Ok(())
        } else {
            Err(record.fenced().refusal().into())
        }
    }

    /// [`Self::check`] for `actor` asking `operation` on `tenant`.
    pub fn serves(&self, actor: &Actor, operation: &str, tenant: Tenant) -> Result<(), Refusal> {
        self.check(
            tenant,
            FencedCall::of(operation, actor.tenant_type(), actor.object_kind()),
        )
    }

    /// `GetFence`: the fence of `tenant`, under `tenants.fence`, always served, a deleted tenant's
    /// included: its participants stay listed, and a replica that comes back still acknowledges
    /// its cleanup. A replica past `tenants.fence.ack_timeout` is counted and recorded here, once
    /// for a generation.
    pub async fn status(&self, actor: &Actor, tenant: Tenant) -> Result<FenceStatus, Refusal> {
        self.authorization
            .authorize(actor, operations::TENANTS_FENCE, &tenant_resource(tenant))?;
        let record = self.record(tenant)?;
        let (record, noted) = self.note_late(record)?;
        self.record_late(record.tenant, &noted).await;
        let deleted = match &self.catalog {
            Some(catalog) => catalog
                .tenant_tombstone(tenant)
                .map_err(|error| unavailable(error.to_string()))?
                .is_some(),
            None => false,
        };
        Ok(FenceStatus { record, deleted })
    }

    /// Records in the trail each participant `noted` late, said in the log whatever the trail
    /// answers: a status read or a round is not refused because a record could not be written.
    async fn record_late(&self, tenant: Tenant, noted: &[String]) {
        if let Some(recorder) = &self.recorder {
            for replica in noted {
                let _ = recorder
                    .record_on(
                        UNACKNOWLEDGED,
                        Subject::System("control-plane"),
                        &format!("fence/{tenant}/{replica}"),
                    )
                    .await;
            }
        }
    }

    /// Lists and counts once a generation every participant of `record` that has not
    /// acknowledged it within `tenants.fence.ack_timeout`, and answers which, for the trail.
    fn note_late(&self, record: FenceRecord) -> Result<(FenceRecord, Vec<String>), Refusal> {
        let now = permguard_core::time::unix_now();
        let due = record.changed_at.saturating_add(self.ack_timeout.as_secs());
        let late = |record: &FenceRecord, participant: &Participant| {
            record.generation > 0
                && now >= due
                && participant.acknowledged < record.generation
                && participant.exclusion.is_none()
                && participant.overdue < record.generation
        };
        if !record
            .participants
            .iter()
            .any(|participant| late(&record, participant))
        {
            return Ok((record, Vec::new()));
        }
        let mut noted = Vec::new();
        let updated = self
            .store
            .update(record.tenant, &mut |record| {
                noted.clear();
                let generation = record.generation;
                let snapshot = record.clone();
                for participant in &mut record.participants {
                    if late(&snapshot, participant) {
                        participant.overdue = generation;
                        noted.push(format!(
                            "{} {}/{}",
                            participant.data_plane,
                            participant.host_id.hyphenated(),
                            participant.plane_id
                        ));
                    }
                }
                Ok(!noted.is_empty())
            })
            .map_err(|failed| match failed {
                Failed::Refused(refused) => refused.api().into(),
                Failed::Store(detail) => unavailable(detail),
            })?;
        for replica in &noted {
            self.metrics.count(&LATE, &[]);
            tracing::warn!(
                event.name = "fence.unacknowledged",
                component = crate::COMPONENT,
                generation = record.generation,
                replica = replica.as_str(),
                "a participant replica has not acknowledged the tenant's fence within \
                 tenants.fence.ack_timeout: wait for the bound of its mirrors' expire_after, or \
                 under deleting exclude it"
            );
        }
        Ok((updated.record, noted))
    }

    /// `SetFence`: `tenant` fenced `state`, under `tenants.fence`, at the generation the caller
    /// read when it names one; the generation rises by one.
    pub fn set(
        &self,
        actor: &Actor,
        tenant: Tenant,
        state: FenceState,
        expected: Option<u64>,
        idempotency: &Idempotency,
    ) -> Result<Changed, Refusal> {
        self.authorization
            .authorize(actor, operations::TENANTS_FENCE, &tenant_resource(tenant))?;
        let request = serde_json::json!({
            "tenant": tenant.to_string(),
            "state": state.as_str(),
            "expected_revision": expected,
        });
        self.mutate(
            actor,
            SET,
            idempotency,
            request,
            tenant,
            &mut |record, _| {
                if let Some(expected) = expected
                    && expected != record.generation
                {
                    return Err(Refused::Revision {
                        current: record.generation,
                    });
                }
                if !record.state.may_become(state) {
                    return Err(Refused::Transition {
                        from: record.state,
                        to: state,
                    });
                }
                record.state = state;
                record.generation += 1;
                record.changed_at = permguard_core::time::unix_now();
                Ok(true)
            },
        )
    }

    /// `ExcludeDataPlane`: under `deleting`, the replica of `data_plane` on `host_id`, or every
    /// pending one of it, excluded on its own `barrier`; no membership is revoked. `host_id` is
    /// the caller's word, which a plan binds as it was given: one that is no Host's names no
    /// replica.
    #[allow(clippy::too_many_arguments)]
    pub fn exclude(
        &self,
        actor: &Actor,
        tenant: Tenant,
        data_plane: &str,
        host_id: Option<&str>,
        barrier: Barrier,
        plan: Option<&str>,
        idempotency: &Idempotency,
    ) -> Result<Changed, Refusal> {
        self.authorization
            .authorize(actor, operations::TENANTS_FENCE, &tenant_resource(tenant))?;
        permguard_core::identifier::PermguardId::parse(data_plane)
            .ok()
            .filter(|identifier| identifier.kind() == permguard_core::identifier::Kind::DataPlane)
            .ok_or_else(|| invalid(format!("`{data_plane}` is not a Data Plane's identifier")))?;
        let now = permguard_core::time::unix_now();
        let (stated_by, issuer) = {
            let principal = actor.principal()?;
            (principal.to_string(), principal.issuer().map(str::to_owned))
        };
        // What the exclusion asks, as a plan binds it: every member but the plan.
        let asked = serde_json::json!({
            "tenant": tenant.to_string(),
            "data_plane": data_plane,
            "host_id": host_id,
            "barrier": barrier.as_str(),
        });
        let digest = permguard_host::operations::plan::plan_digest(
            EXCLUDE.1,
            &target(tenant),
            0,
            &[("request", &asked.to_string())],
        )
        .to_string();
        let controlled = barrier == Barrier::Stopped && self.dual_control;
        let plan_id = match plan.map(str::trim).filter(|plan| !plan.is_empty()) {
            Some(plan_id) if controlled => Some(plan_id.to_owned()),
            _ if controlled => {
                let planned = self.make_plan(actor, tenant, &stated_by, &asked, digest, now)?;
                return Err(ApiError::new(
                    ErrorClass::Conflict,
                    codes::host::PLAN_APPROVALS_MISSING,
                    format!(
                        "a `stopped` barrier takes `operations.dual_control`, in force: plan {} \
                         waits for the approval of another principal holding `tenants.fence` on \
                         the tenant (`permguard tenants fence approve {tenant} {}`); then ask the \
                         exclusion again with `--plan {}`",
                        planned, planned, planned
                    ),
                )
                .into());
            }
            _ => None,
        };
        let standing = Standing {
            ttl: DEFAULT_APPROVAL_TTL,
            tokens: None,
        };
        // Each replica's last round, read before the change: an `expired` barrier is checked on
        // this Control Plane's clock against what the replica itself reported.
        let record = self.record(tenant)?;
        let mut rounds = Vec::new();
        for participant in &record.participants {
            rounds.push((
                participant.host_id,
                participant.plane_id.clone(),
                self.store
                    .round(participant.host_id, &participant.plane_id)
                    .map_err(unavailable)?,
            ));
        }
        let named_host = host_id.map(HostId::parse_hyphenated);
        let skew = self.max_clock_skew.as_secs();
        let mut request = asked.clone();
        request["plan"] = serde_json::json!(plan_id);
        self.mutate(
            actor,
            EXCLUDE,
            idempotency,
            request,
            tenant,
            &mut |record, _| {
                if record.state != FenceState::Deleting {
                    return Err(Refused::NotDeleting {
                        state: record.state,
                    });
                }
                // The plan, judged on the record as it stands, and consumed with the exclusion.
                let approval = match &plan_id {
                    None => None,
                    Some(plan_id) => {
                        let at = record
                            .plans
                            .iter()
                            .position(|held| {
                                held.plan.plan_id == *plan_id
                                    && held.plan.principal == stated_by
                                    && held.plan.issuer == issuer
                            })
                            .ok_or_else(|| {
                                Refused::plan(
                                    codes::host::PLAN_UNKNOWN,
                                    "no plan of that id is held for this principal: it was run \
                                     already, or never made",
                                )
                            })?;
                        let held = &record.plans[at].plan;
                        if held.expires <= now {
                            return Err(Refused::plan(
                                codes::host::PLAN_EXPIRED,
                                "this plan has expired: plan again",
                            ));
                        }
                        if held.digest != digest {
                            return Err(Refused::plan(
                                codes::host::PLAN_DIGEST_MISMATCH,
                                "the plan was made for another exclusion than this one",
                            ));
                        }
                        approvals_stand(held, now, &standing).map_err(Refused::of_plan_rules)?;
                        Some(Approval::of(&record.plans.remove(at).plan))
                    }
                };
                let mut excluded = 0;
                for participant in &mut record.participants {
                    let named = participant.data_plane == data_plane
                        && named_host.is_none_or(|host| host == Some(participant.host_id));
                    if !named || participant.cleaned || participant.exclusion.is_some() {
                        continue;
                    }
                    if barrier == Barrier::Expired {
                        let round = rounds
                            .iter()
                            .find(|(host, plane, _)| {
                                *host == participant.host_id && *plane == participant.plane_id
                            })
                            .and_then(|(_, _, round)| round.as_ref());
                        let Some(expire_after) = round.and_then(|round| round.expire_after) else {
                            return Err(Refused::Unmet(format!(
                                "the replica {}/{} reported no `expire_after` in its last mirror \
                             round: it is excluded only as `stopped`",
                                participant.host_id.hyphenated(),
                                participant.plane_id
                            )));
                        };
                        let ran = round.map_or(0, |round| round.at);
                        let last = self.restored.map_or(ran, |since| since.max(ran));
                        let holds_from = last.saturating_add(expire_after).saturating_add(skew);
                        if now <= holds_from {
                            let spelled = |at: u64| {
                                permguard_core::time::to_rfc3339(
                                    i64::try_from(at).unwrap_or(i64::MAX),
                                )
                            };
                            let why = if last == ran {
                                format!("ran its last mirror round at {}", spelled(ran))
                            } else {
                                format!(
                                    "may have run a mirror round with the Control Plane this one \
                                     was restored in place of, at {} at the latest",
                                    spelled(last)
                                )
                            };
                            return Err(Refused::Unmet(format!(
                                "the replica {}/{} {why}: its mirrors expire after \
                                 {expire_after}s, and with `time.max_clock_skew` the barrier holds \
                                 only after {}",
                                participant.host_id.hyphenated(),
                                participant.plane_id,
                                spelled(holds_from),
                            )));
                        }
                    }
                    participant.exclusion = Some(Exclusion {
                        barrier,
                        stated_by: stated_by.clone(),
                        at: now,
                        approval: approval.clone(),
                    });
                    excluded += 1;
                }
                if excluded == 0 {
                    return Err(Refused::NoReplica(format!(
                        "no pending replica of `{data_plane}`{} is a participant of the tenant",
                        host_id
                            .map(|host| format!(" on {host}"))
                            .unwrap_or_default()
                    )));
                }
                Ok(true)
            },
        )
    }

    /// Plans the exclusion `asked` for `principal`, in a mutation of its own: one approval
    /// required, by a principal other than the planner, within the Host's plan lifetime. Plans
    /// past their expiry are dropped from the record. Answers the plan's id.
    fn make_plan(
        &self,
        actor: &Actor,
        tenant: Tenant,
        principal: &str,
        asked: &serde_json::Value,
        digest: String,
        now: u64,
    ) -> Result<String, Refusal> {
        let plan_id = permguard_host::api::replay::mint_id().map_err(|refusal| match refusal {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => Refusal::from(error),
            Refusal::Denied(_) => unavailable("no plan id could be drawn"),
        })?;
        let held = HeldPlan {
            plan: Plan {
                plan_id: plan_id.clone(),
                operation: operations::TENANTS_FENCE.to_owned(),
                target: target(tenant),
                revision: 0,
                digest,
                expires: now
                    .saturating_add(permguard_host::operations::plan::APPROVED_LIFETIME.as_secs()),
                principal: principal.to_owned(),
                kind: EXCLUDE.1.to_owned(),
                receipt: String::new(),
                approvals_required: 1,
                approvals: Vec::new(),
                created_at: now,
                issuer: actor.principal()?.issuer().map(str::to_owned),
            },
            request: asked.clone(),
        };
        let request = serde_json::json!({ "plan_id": plan_id, "request": asked });
        self.mutate(
            actor,
            PLAN,
            &Idempotency::none(),
            request,
            tenant,
            &mut |record, _| {
                record.plans.retain(|kept| kept.plan.expires > now);
                record.plans.push(held.clone());
                Ok(true)
            },
        )?;
        Ok(plan_id)
    }

    /// `ApprovePlan`: one approval of the plan `plan_id` of `tenant`'s fence, by a principal other
    /// than its planner holding `tenants.fence` on the tenant, judged as the Host judges one, on
    /// the record as it stands; the approval is recorded whole with the plan.
    pub fn approve(
        &self,
        actor: &Actor,
        tenant: Tenant,
        plan_id: &str,
        idempotency: &Idempotency,
    ) -> Result<Changed, Refusal> {
        self.authorization
            .authorize(actor, operations::TENANTS_FENCE, &tenant_resource(tenant))?;
        let (principal, issuer) = {
            let principal = actor.principal()?;
            (principal.to_string(), principal.issuer().map(str::to_owned))
        };
        let token = token_entry(actor);
        let standing = Standing {
            ttl: DEFAULT_APPROVAL_TTL,
            tokens: None,
        };
        let request = serde_json::json!({ "tenant": tenant.to_string(), "plan_id": plan_id });
        let now = permguard_core::time::unix_now();
        self.mutate(
            actor,
            APPROVE,
            idempotency,
            request,
            tenant,
            &mut |record, operation_id| {
                let held = record
                    .plans
                    .iter_mut()
                    .find(|held| held.plan.plan_id == plan_id)
                    .ok_or_else(|| {
                        Refused::plan(codes::host::PLAN_UNKNOWN, "no plan of that id is held")
                    })?;
                judge_approval(
                    &held.plan,
                    false,
                    (&principal, issuer.as_deref()),
                    now,
                    &standing,
                )
                .map_err(Refused::of_plan_rules)?;
                held.plan.approvals.push(PlanApproval {
                    principal: principal.clone(),
                    approved_at: now,
                    envelope: String::new(),
                    operation_id: operation_id.to_owned(),
                    token: token.clone(),
                    issuer: issuer.clone(),
                });
                Ok(true)
            },
        )
    }

    /// One change of the fence of `tenant` in the fences' mutation transaction: its intent, the
    /// store's update carrying the operation id, its commit and its phased audit records. A
    /// retry under the same idempotency key with the same request learns the first answer.
    fn mutate(
        &self,
        actor: &Actor,
        (operation, action): (&'static str, &'static str),
        idempotency: &Idempotency,
        request: serde_json::Value,
        tenant: Tenant,
        change: &mut dyn FnMut(&mut FenceRecord, &str) -> Result<bool, Refused>,
    ) -> Result<Changed, Refusal> {
        use permguard_host::operations::journal::{Initiator, RequestKey};
        use permguard_host::operations::mutation::{Applied, Begin, Failure, Outcome};

        let Some(mutations) = &self.mutations else {
            return Err(ApiError::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "the Host composes no mutation transaction, so the fences take no change",
            )
            .into());
        };
        let principal = actor.principal()?.to_string();
        let begin = Begin {
            domain: DOMAIN,
            operation,
            action,
            initiator: Initiator::of(&actor.principal()?),
            request: RequestKey::of(idempotency, operation, &request)?,
            target: Some(target(tenant)),
        };
        let outcome = mutations.run_checked(
            begin,
            || Ok::<(), Refused>(()),
            |applying| {
                // A fence set or an exclusion is a security mutation: it takes the next number of
                // the space's `security_seq` (Restore and clone). A plan and its approval change no
                // fence until the change they hold runs.
                if action == SET.1 || action == EXCLUDE.1 {
                    mutations
                        .security_seq(applying)
                        .map_err(|detail| Failure::Refused(Refused::Store(detail)))?;
                }
                let operation_id = applying.operation_id().to_string();
                let mut tagged = |record: &mut FenceRecord| {
                    let changed = change(record, &operation_id)?;
                    if changed {
                        record.operation = Some(operation_id.clone());
                    }
                    Ok(changed)
                };
                match self.store.update(tenant, &mut tagged) {
                    Ok(updated) => {
                        // The fence as the change left it, recorded whole with the number it
                        // took, which reconcile replays.
                        if action == SET.1 || action == EXCLUDE.1 {
                            let change = if action == SET.1 {
                                crate::security::FENCE_SET
                            } else {
                                crate::security::FENCE_EXCLUDED
                            };
                            crate::security::record(
                                mutations,
                                applying,
                                Subject::Principal(&principal),
                                change,
                                &crate::security::Mutation::Fence(crate::security::Fence::of(
                                    &updated.record,
                                )),
                            )
                            .map_err(|detail| Failure::Indeterminate(Refused::Store(detail)))?;
                        }
                        Ok(Applied {
                            revision: updated.record.generation,
                            target: Some(target(tenant)),
                            value: Changed {
                                operation_id,
                                record: updated.record,
                                witnessed: false,
                            },
                        })
                    }
                    Err(Failed::Refused(refused)) => Err(Failure::Refused(refused)),
                    Err(Failed::Store(detail)) => {
                        Err(Failure::Indeterminate(Refused::Store(detail)))
                    }
                }
            },
        );
        match outcome {
            Ok(Outcome::Applied(changed) | Outcome::Replayed(changed)) => Ok(changed),
            Ok(Outcome::Reconciled {
                operation_id,
                target: _,
                revision: _,
            }) => Ok(Changed {
                operation_id: operation_id.to_string(),
                record: self.record(tenant)?,
                witnessed: false,
            }),
            Err(error) => Err(failed(error)),
        }
    }

    /// One mirror round of the replica `(host_id, report.plane_id)` of `report.data_plane`, in a
    /// session whose resource reaches `tenants`: the replica is recorded a participant of each,
    /// with the generation it acknowledged and its cleanup, its round is kept with the
    /// `expire_after` it reported, and the fences of those tenants are answered.
    pub fn round(
        &self,
        host_id: HostId,
        report: &Report,
        tenants: &BTreeSet<Tenant>,
    ) -> Result<Vec<Fenced>, String> {
        self.store.record_round(&Round {
            host_id,
            plane_id: report.plane_id.clone(),
            data_plane: report.data_plane.clone(),
            at: permguard_core::time::unix_now(),
            expire_after: report.expire_after,
        })?;
        let mut fences = Vec::new();
        for tenant in tenants {
            let acknowledged = report
                .acknowledged
                .iter()
                .find(|(acked, _, _)| acked == tenant)
                .map(|(_, generation, cleaned)| (*generation, *cleaned));
            let updated = self
                .store
                .update(*tenant, &mut |record| {
                    let generation = record.generation;
                    let deleting = record.state == FenceState::Deleting;
                    let mut changed = false;
                    let at = match record.participants.iter().position(|participant| {
                        participant.host_id == host_id && participant.plane_id == report.plane_id
                    }) {
                        Some(at) => at,
                        None => {
                            changed = true;
                            record.participants.push(Participant {
                                data_plane: report.data_plane.clone(),
                                host_id,
                                plane_id: report.plane_id.clone(),
                                acknowledged: 0,
                                cleaned: false,
                                exclusion: None,
                                overdue: 0,
                            });
                            record.participants.len() - 1
                        }
                    };
                    let participant = &mut record.participants[at];
                    if let Some((held, cleaned)) = acknowledged {
                        let held = held.min(generation);
                        if held > participant.acknowledged {
                            participant.acknowledged = held;
                            changed = true;
                        }
                        if deleting && cleaned && held == generation && !participant.cleaned {
                            participant.cleaned = true;
                            changed = true;
                        }
                    }
                    Ok(changed)
                })
                .map_err(|failed| match failed {
                    Failed::Refused(refused) => format!("{refused:?}"),
                    Failed::Store(detail) => detail,
                })?;
            let (record, noted) = self
                .note_late(updated.record)
                .map_err(|refusal| format!("{refusal:?}"))?;
            // A round runs on the Host's task thread: its records are written on the runtime,
            // without waiting for them.
            if !noted.is_empty()
                && let Ok(runtime) = tokio::runtime::Handle::try_current()
            {
                let fences = self.clone();
                let tenant = record.tenant;
                runtime.spawn(async move { fences.record_late(tenant, &noted).await });
            }
            if record.generation > 0 {
                fences.push(record.fenced());
            }
        }
        Ok(fences)
    }
}

/// The target a fence change names.
fn target(tenant: Tenant) -> String {
    format!("fence/{tenant}")
}

/// The refusal a transaction's error answers.
fn failed(error: permguard_host::operations::mutation::MutationError<Refused>) -> Refusal {
    use permguard_host::operations::mutation::MutationError;

    match error {
        MutationError::Refused(refused) => refused.api().into(),
        MutationError::IdempotencyConflict(detail) => ApiError::new(
            ErrorClass::Conflict,
            codes::iam::IDEMPOTENCY_CONFLICT,
            detail,
        )
        .into(),
        MutationError::InFlight(detail) => ApiError::new(
            ErrorClass::Unavailable,
            codes::host::REQUEST_IN_FLIGHT,
            detail,
        )
        .into(),
        MutationError::AuditUnavailable(detail) => ApiError::new(
            ErrorClass::Unavailable,
            codes::host::AUDIT_UNAVAILABLE,
            "the change was not made: its audit record could not be written",
        )
        .with_internal(detail)
        .into(),
        MutationError::Unrecorded(detail) => crate::unrecorded(detail).into(),
        MutationError::Indeterminate(refused) => crate::unrecorded(format!("{refused:?}")).into(),
        MutationError::Unavailable(detail) | MutationError::Quiesced(detail) => ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "the fences' mutation journal could not be written: nothing was changed",
        )
        .with_internal(detail)
        .into(),
    }
}

/// The fences as the mutation transaction's domain: an operation shows when the fence its target
/// names was last changed by it.
pub struct FenceDomain {
    pub store: Arc<dyn FenceStore>,
}

impl permguard_host::operations::mutation::Domain for FenceDomain {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &permguard_host_core::ids::OperationId,
        target: Option<&str>,
    ) -> Result<Option<permguard_host::operations::mutation::Observed>, String> {
        let Some(tenant) = target
            .and_then(|target| target.strip_prefix("fence/"))
            .and_then(Tenant::parse)
        else {
            return Ok(None);
        };
        let operation = operation_id.to_string();
        Ok(self.store.get(tenant)?.and_then(|record| {
            (record.operation.as_deref() == Some(operation.as_str())).then(|| {
                permguard_host::operations::mutation::Observed {
                    revision: record.generation,
                    target: target.map(str::to_owned),
                }
            })
        }))
    }
}

/// `mutations` once the fence changes a crash left open are resolved against `store`; `None`,
/// and every change refused `unavailable`, when the recovery fails.
pub fn recovered(
    mutations: permguard_host::composition::MutationHandle,
    store: &Arc<dyn FenceStore>,
) -> Option<permguard_host::composition::MutationHandle> {
    let domain = FenceDomain {
        store: Arc::clone(store),
    };
    match mutations.recover(&domain) {
        Ok(_) => Some(mutations),
        Err(error) => {
            tracing::error!(
                event.name = "fence.mutations_unrecovered",
                component = crate::COMPONENT,
                error = %error,
                "the fences take no change: the changes a crash left open could not be resolved"
            );
            None
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Fences {
    /// The fences of a volume under `directory`, for a test: decided by `authorization`, changed
    /// through `mutations` when given, every other setting its default.
    pub fn testing(
        directory: impl Into<std::path::PathBuf>,
        authorization: Arc<permguard_host::composition::Authorization>,
        mutations: Option<permguard_host::composition::MutationHandle>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::new(FileFences::new(directory)),
            ack_timeout: permguard_core::config::DEFAULT_TENANTS_FENCE_ACK_TIMEOUT,
            max_clock_skew: Duration::from_secs(30),
            restored: None,
            dual_control: false,
            metrics: Metrics::none(),
            recorder: None,
            mutations,
            authorization,
            catalog: None,
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Fences {
    /// Fences on a fresh directory of their own, every tenant `open`, for a test about something
    /// else than fences: they serve every call, and nobody changes them.
    pub fn open_for_tests() -> Arc<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "permguard-fences-open-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        Self::testing(
            directory,
            Arc::new(permguard_host::composition::Authorization::closed()),
            None,
        )
    }
}
