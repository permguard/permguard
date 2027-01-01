// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identity reset on the Operations API (WP-4.1, owner decisions of 2026-10-09): two steps
//! under `identity.admin`, a destructive mutation that leaves a new `host_id` for the next start.
//!
//! | Route                                   | Answer                                                         |
//! | --------------------------------------- | -------------------------------------------------------------- |
//! | `POST /host/v1/identity/reset/plan`     | the plan: every live membership and what the reset does to it  |
//! | `POST /host/v1/identity/reset/run`      | the receipt, the revocations, `orphaned[]` and the new identity |
//!
//! The run follows the blueprint's order: new task sessions stopped by the store's fence (WP-4.9);
//! each coordinator asked to revoke the memberships this Host is a member of, their revoked
//! manifests kept as receipts; a normal reset that does not reach them all is refused
//! (`identity_reset_incomplete`), its fence lifted, and changes no identity, an emergency one
//! marks them `orphaned` and names their coordinators; the memberships this Host coordinates
//! ended here; the audit trails checkpointed while their signing ring is active (WP-4.9); then
//! the identity retired, its public evidence kept and the next provisioned.
//! The process signs nothing more and serves the new identity after a restart.

use permguard_core::BoxFuture;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, host_id};
use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, operations};
use permguard_core::{ErrorClass, codes};

use super::members::SpaceView;
use super::{HostApi, Mutation, Receipt, Refusal};
use super::{rfc3339, unreachable_reconciliation};
use crate::identity::reset::{AUDIT_RESET, AUDIT_RESET_PLANNED, RESET_PLAN, RESET_RUN};
use crate::identity::{self, IdentityError};
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Engine, Failure};

/// The reset a plan names.
const RESET: &str = "identity.reset";

/// How a reset treats a coordinator it does not reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Refused until every coordinator acknowledged.
    Normal,
    /// The unreached memberships `orphaned`, their coordinators named.
    Emergency,
}

impl Mode {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "normal" => Some(Self::Normal),
            "emergency" => Some(Self::Emergency),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Emergency => "emergency",
        }
    }
}

/// `POST /host/v1/identity/reset/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanIdentityReset {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// `normal` or `emergency`.
    pub mode: String,
    /// Why, printable: kept in the audit.
    pub reason: String,
}

/// One live membership, as a reset plan names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetMembership {
    pub membership_id: String,
    /// This Host's role in it.
    pub role: String,
    pub status: String,
    /// The other Host.
    pub peer: SpaceView,
    /// Where the coordinator is, for a membership this Host is a member of.
    pub address: Option<String>,
    /// `revoke_remote`, `revoke_local` or `reject_local`.
    pub step: String,
}

/// What a reset plan answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResetPlan {
    pub plan_id: String,
    /// What the plan changes, `sha256:<hex>`: what each approval names (WP-3.9).
    pub plan_digest: String,
    /// RFC 3339: when the plan can no longer be run.
    pub expires: String,
    /// The identity epoch the plan was made at.
    pub revision: u64,
    pub mode: String,
    pub memberships: Vec<ResetMembership>,
    /// The receipt the run presents, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
    /// How many principals other than the planner must approve it before it runs.
    pub approvals_required: u64,
}

/// `POST /host/v1/identity/reset/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunIdentityReset {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// A membership the reset ended, with its last manifest: a coordinator's revocation receipt, or
/// the manifest this Host issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetEnded {
    pub membership_id: String,
    pub role: String,
    pub status: String,
    pub epoch: u64,
    /// COSE_Sign1 `permguard.membership.manifest.v1`, base64url.
    pub manifest: Option<String>,
}

/// A membership the reset left `orphaned`: its coordinator revokes it out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetOrphaned {
    pub membership_id: String,
    pub coordinator: SpaceView,
    pub address: Option<String>,
}

/// What a reset run answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResetDone {
    pub receipt: Receipt,
    #[serde(with = "host_id::hyphenated")]
    pub old_host_id: HostId,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    /// The new identity's first fingerprint: what peers pin.
    pub fingerprint: String,
    /// The new identity's external witness, for `host.identity.witness`.
    pub witness: String,
    pub ended: Vec<ResetEnded>,
    pub orphaned: Vec<ResetOrphaned>,
    /// Always true: the process serves the new identity after a restart.
    pub restart_required: bool,
}

fn invalid(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        detail,
    )
}

fn retired() -> Refusal {
    Refusal::new(
        ErrorClass::Unavailable,
        codes::host::IDENTITY_UNAVAILABLE,
        "the Host identity was reset: restart the process to serve the new one",
    )
}

fn unprovisioned() -> Refusal {
    Refusal::new(
        ErrorClass::Unavailable,
        codes::host::IDENTITY_UNAVAILABLE,
        "this process cannot provision a new identity: no provisioner is composed",
    )
}

/// What a reset settles before the identity goes: the memberships held under it (WP-4.1).
pub trait ResetPart: Send + Sync {
    /// Reads what the other instances made, on a store they share (WP-29.1).
    fn catch_up(&self);

    /// What a reset would settle.
    fn planned(&self) -> ResetPlanned;

    /// Takes nothing new under this identity from here, a task session included, in every
    /// instance (WP-4.9). The fence is lifted when it is dropped before [`ResetFence::hold`]; one
    /// an earlier run left held stays held.
    fn fence(&self) -> Result<Box<dyn ResetFence + '_>, Refusal>;
}

/// What a plan names and is bound to.
pub struct ResetPlanned {
    pub memberships: Vec<ResetMembership>,
    /// What the plan is bound to: everything it settles, at its revision. Empty for nothing.
    pub digest: String,
}

/// A run of a reset under its fence. What it settles is what stands when it is first asked: the
/// fence keeps everything else out.
pub trait ResetFence: Send + Sync {
    /// Reads what the run settles and answers what a plan of it is bound to.
    fn plan(&mut self) -> String;

    /// Whether every local step is possible at `now`; nothing is changed.
    fn preflight(&self, now: u64) -> Result<(), Refusal>;

    /// Refused when the fence every instance sees is lost (X171).
    fn holds(&self) -> Result<(), Refusal>;

    /// Asks each coordinator to revoke what this Host is a member of, one by one, and answers
    /// those that did not acknowledge.
    fn revoke_remote<'a>(
        &'a mut self,
        mutations: &'a dyn Engine,
        initiator: &'a Initiator,
    ) -> BoxFuture<'a, Result<Vec<ResetOrphaned>, Refusal>>;

    /// Keeps the fence whatever becomes of the run: what follows is irreversible.
    fn hold(&mut self);

    /// Ends here what this Host coordinates, and leaves `orphaned` what no coordinator
    /// acknowledged. Answers everything the run ended, the coordinators' revocations first.
    fn end(
        &mut self,
        mutations: &dyn Engine,
        initiator: &Initiator,
        now: u64,
    ) -> Result<(Vec<ResetEnded>, Vec<ResetOrphaned>), Refusal>;

    /// The identity retired: the other instances take changes again, under the next one; this
    /// process stays fenced until it restarts.
    fn release(&self);
}

impl HostApi {
    /// `POST /host/v1/identity/reset/plan`.
    pub async fn plan_identity_reset(
        &self,
        actor: &Actor,
        plan: PlanIdentityReset,
    ) -> Result<IdentityResetPlan, Refusal> {
        let admitted = self.admit_host(actor, operations::IDENTITY_ADMIN)?;
        let identity = self.host_identity()?;
        if !identity.can_reset() {
            return Err(unprovisioned());
        }
        let mode =
            Mode::parse(&plan.mode).ok_or_else(|| invalid("`mode` is `normal` or `emergency`"))?;
        if plan.reason.is_empty()
            || plan.reason.len() > 256
            || plan.reason.chars().any(char::is_control)
        {
            return Err(invalid("`reason` is printable text of 1 to 256 bytes"));
        }
        self.reset.catch_up();
        let now = self.time.now_secs();
        let mutation = Mutation {
            idempotency: plan.idempotency.clone(),
            expected_revision: None,
        };
        let target = Some(format!("reset:{}", identity.host_id().hyphenated()));
        self.transact(
            identity::DOMAIN,
            &admitted.principal,
            RESET_PLAN,
            AUDIT_RESET_PLANNED,
            &mutation,
            &plan,
            target.clone(),
            || Ok(()),
            |applying| {
                let ResetPlanned {
                    memberships,
                    digest: bound,
                } = self.reset.planned();
                let held = format!("{}\n{bound}", mode.as_str());
                let revision = identity.epoch();
                let issued = self
                    .issue_plan(
                        applying,
                        super::plans::Issue {
                            kind: crate::operations::plan::IDENTITY_RESET,
                            internal: RESET,
                            stored_target: held,
                            target: identity.host_id().hyphenated(),
                            revision,
                            parameters: &[
                                ("mode", mode.as_str()),
                                ("memberships", bound.as_str()),
                                ("reason", plan.reason.as_str()),
                            ],
                            principal: &admitted.principal,
                        },
                        now,
                    )
                    .map_err(Failure::Refused)?;
                Ok(Applied {
                    revision,
                    target: target.clone(),
                    value: IdentityResetPlan {
                        plan_id: issued.plan.plan_id,
                        plan_digest: issued.plan_digest,
                        expires: rfc3339(issued.expires),
                        revision,
                        mode: mode.as_str().to_owned(),
                        memberships,
                        receipt: issued.receipt,
                        approvals_required: issued.approvals_required,
                    },
                })
            },
            |_, _, _| Err(unreachable_reconciliation(RESET_PLAN)),
        )
    }

    /// `POST /host/v1/identity/reset/run`.
    pub async fn run_identity_reset(
        &self,
        actor: &Actor,
        run: RunIdentityReset,
    ) -> Result<IdentityResetDone, Refusal> {
        let admitted = self.admit_host(actor, operations::IDENTITY_ADMIN)?;
        let mutation = Mutation {
            idempotency: run.idempotency.clone(),
            expected_revision: None,
        };
        mutation.validated()?;
        let identity = self.open_identity()?;
        if identity.is_retired() {
            // The run that reset it, retried, answers from the replay window; nothing else runs.
            return self.transact(
                identity::DOMAIN,
                &admitted.principal,
                RESET_RUN,
                AUDIT_RESET,
                &mutation,
                &run,
                None,
                || Err(retired()),
                |_| Err(Failure::Refused(retired())),
                |_, _, _| Err(retired()),
            );
        }
        if !identity.can_reset() {
            return Err(unprovisioned());
        }
        self.reset.catch_up();
        // The checkpoint the reset requires must be possible before anything is taken or changed.
        self.sealing_audit()?;
        // From here nothing new is taken under this identity, before what it holds is enumerated
        // (WP-4.9): what the plan bound is all there is. The fence is lifted when the run ends
        // before anything irreversible, held once it revokes or ends.
        let mut fence = self.reset.fence()?;
        let now = self.time.now_secs();
        let plan = self.presented_plan(&admitted.principal, &run.receipt, now)?;
        if plan.operation != RESET {
            return Err(Refusal::new(
                ErrorClass::NotFound,
                codes::host::PLAN_UNKNOWN,
                "no reset plan of that id is held",
            ));
        }
        let (mode, bound) = plan
            .target
            .split_once('\n')
            .and_then(|(mode, bound)| Some((Mode::parse(mode)?, bound)))
            .ok_or_else(|| unreachable_reconciliation(RESET_RUN))?;
        if plan.revision != identity.epoch() || fence.plan() != bound {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::host::REVISION_MISMATCH,
                "the identity or its memberships changed since the plan: plan again",
            ));
        }
        let initiator = Initiator::of(&admitted.principal);
        // Nothing irreversible before every local step is known to be possible.
        fence.preflight(now)?;
        let mutations = self.mutations()?;

        // Nothing irreversible once the fence every instance sees is lost (X171).
        fence.holds()?;
        // Each coordinator asked to revoke; its revoked manifest is the receipt.
        let unreached = fence.revoke_remote(mutations, &initiator).await?;
        if !unreached.is_empty() && mode == Mode::Normal {
            let named: Vec<String> = unreached
                .iter()
                .map(|left| {
                    format!(
                        "{} (membership {}, {})",
                        left.coordinator.host_id.hyphenated(),
                        left.membership_id,
                        left.address.as_deref().unwrap_or("no address")
                    )
                })
                .collect();
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::host::IDENTITY_RESET_INCOMPLETE,
                format!(
                    "these coordinators did not acknowledge the revocation, and the identity is \
                     unchanged: {}; plan again once they answer, or plan an emergency reset",
                    named.join("; ")
                ),
            ));
        }
        // From here the run is irreversible: the fence stays; what was offered goes first.
        fence.holds()?;
        fence.hold();
        let (ended, orphaned) = fence.end(mutations, &initiator, now)?;
        // The local evidence sealed while the rings that sign it are still active (WP-4.9).
        self.checkpoint_evidence()?;

        // The identity itself, last: retired here, its evidence kept, the next provisioned.
        fence.holds()?;
        let old = identity.host_id();
        let suite = identity.suite();
        let done = self.transact(
            identity::DOMAIN,
            &admitted.principal,
            RESET_RUN,
            AUDIT_RESET,
            &mutation,
            &run,
            Some(format!("reset:{}", old.hyphenated())),
            || Ok(()),
            |applying| {
                // A security mutation of the Host's space (Restore and clone).
                self.numbered_in_host(applying)?;
                let reset = identity
                    .reset(
                        applying,
                        self.keys.rings(),
                        suite,
                        now,
                        now.saturating_mul(1000),
                    )
                    .map_err(|error| match error {
                        IdentityError::Refused(_) => Failure::Refused(unprovisioned()),
                        IdentityError::Retired => Failure::Refused(retired()),
                        other => Failure::Indeterminate(Refusal::Api(
                            permguard_core::ApiError::new(
                                ErrorClass::Internal,
                                codes::host::MUTATION_UNRECORDED,
                                "the reset did not complete: run it again",
                            )
                            .with_internal(other.to_string()),
                        )),
                    })?;
                if let Err(error) =
                    self.replay
                        .consume(applying, &admitted.principal, &plan.plan_id)
                {
                    tracing::warn!(
                        event.name = "host.plan_unconsumed",
                        component = super::COMPONENT,
                        error = %error,
                        "a reset plan could not be marked consumed; the identity is reset"
                    );
                }
                Ok(Applied {
                    revision: 1,
                    target: Some(format!("host:{}", reset.host_id.hyphenated())),
                    value: IdentityResetDone {
                        receipt: self.receipt(applying.operation_id(), 1),
                        old_host_id: old,
                        host_id: reset.host_id,
                        fingerprint: reset.fingerprint,
                        witness: reset.witness,
                        ended: ended.clone(),
                        orphaned: orphaned.clone(),
                        restart_required: true,
                    },
                })
            },
            |_, _, _| Err(unreachable_reconciliation(RESET_RUN)),
        )?;
        self.health.lifecycle().degrade(
            permguard_core::lifecycle::HOST,
            "identity",
            "the Host identity was reset: restart the process to serve the new one",
        );
        tracing::warn!(
            event.name = "host.identity_reset",
            component = super::COMPONENT,
            old_host_id = %done.old_host_id.hyphenated(),
            host_id = %done.host_id.hyphenated(),
            orphaned = done.orphaned.len(),
            "the Host identity was reset; the process signs nothing more and needs a restart"
        );
        fence.release();
        Ok(done)
    }
}

impl HostApi {
    /// The audit engine that checkpoints the trails before a reset: a reset requires a recovery
    /// audit checkpoint (`2-architecture-server-host-identity.md`), so a process composing no
    /// engine or no signer is refused before anything changes (WP-4.9).
    fn sealing_audit(&self) -> Result<&crate::audit::Engine, Refusal> {
        match self.audit.as_deref() {
            Some(audit) if audit.seals() => Ok(audit),
            _ => Err(Refusal::new(
                ErrorClass::Unavailable,
                codes::host::AUDIT_UNAVAILABLE,
                "this process seals no audit trail, and a reset requires a recovery audit \
                 checkpoint: nothing changed",
            )),
        }
    }

    /// Checkpoints every audit trail before an identity reset retires the `host.operations` ring
    /// that signs the checkpoints (WP-4.9, owner decision of 2026-10-15): refused, the identity
    /// unchanged, when one fails.
    fn checkpoint_evidence(&self) -> Result<(), Refusal> {
        let sealed = self.sealing_audit()?.checkpoint_all().map_err(|error| {
            tracing::error!(
                event.name = "host.identity_reset_unsealed",
                component = super::COMPONENT,
                error = %error,
                "an identity reset was refused: the audit trails could not be checkpointed"
            );
            Refusal::Api(
                permguard_core::ApiError::new(
                    ErrorClass::Unavailable,
                    codes::host::AUDIT_UNAVAILABLE,
                    "the audit trails could not be checkpointed before the reset, and the \
                     identity is unchanged: plan again once they can",
                )
                .with_internal(error.to_string()),
            )
        })?;
        tracing::info!(
            event.name = "host.identity_reset_sealed",
            component = super::COMPONENT,
            checkpoints = sealed.len(),
            "the audit trails were checkpointed before the identity reset"
        );
        // The streams too (BUG-0163): closed to appends, every record appended sealed while the
        // rings that sign it are active, so nothing is journaled into a run its identity can no
        // longer seal. A decision the log requires is refused from here until the restart.
        if let Some(engine) = self.shipping() {
            let batches = engine.close().map_err(|error| {
                tracing::error!(
                    event.name = "host.identity_reset_unsealed",
                    component = super::COMPONENT,
                    error = %error,
                    "an identity reset was refused: the streams could not be sealed"
                );
                Refusal::Api(
                    permguard_core::ApiError::new(
                        ErrorClass::Unavailable,
                        codes::host::AUDIT_UNAVAILABLE,
                        "the streams could not be sealed before the reset, and the identity is \
                         unchanged: they take no more records until the server restarts; plan \
                         again once they can be sealed",
                    )
                    .with_internal(error),
                )
            })?;
            tracing::info!(
                event.name = "host.identity_reset_streams_sealed",
                component = super::COMPONENT,
                batches,
                "the streams were sealed and closed to appends before the identity reset"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
