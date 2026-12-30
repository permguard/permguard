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

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, Uuid, host_id};
use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, operations};
use permguard_core::{ErrorClass, codes};

use super::members::{SpaceView, refusal_of};
use super::{HostApi, Mutation, Receipt, Refusal};
use super::{rfc3339, unreachable_reconciliation};
use crate::identity::reset::{AUDIT_RESET, AUDIT_RESET_PLANNED, RESET_PLAN, RESET_RUN};
use crate::identity::{self, IdentityError};
use crate::membership::reset::{self as settle, Step};
use crate::membership::{Held, MembershipError};
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Failure};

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

impl ResetMembership {
    fn of(id: &[u8; 16], held: &Held, step: Step) -> Self {
        let peer = match held.role {
            crate::membership::record::Role::Coordinator => &held.request.member,
            crate::membership::record::Role::Member => &held.request.coordinator,
        };
        Self {
            membership_id: Uuid::from_bytes(*id).to_string(),
            role: held.role.as_str().to_owned(),
            status: held.status.as_str().to_owned(),
            peer: peer.into(),
            address: held.request.coordinator_address.clone(),
            step: step.as_str().to_owned(),
        }
    }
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

impl ResetEnded {
    fn of(held: &Held) -> Self {
        Self {
            membership_id: Uuid::from_bytes(held.request.membership_id).to_string(),
            role: held.role.as_str().to_owned(),
            status: held.status.as_str().to_owned(),
            epoch: held.epoch(),
            manifest: held
                .manifest
                .as_ref()
                .map(|(_, envelope, _)| URL_SAFE_NO_PAD.encode(envelope)),
        }
    }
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
        // The memberships as each side's store holds them: on a store other instances share,
        // every one they made (WP-29.1). A reset is the Host's, so it settles every space's side.
        let sides = self.sides_now();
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
                let planned = planned_in(&sides);
                let bound = settle::digest_target(&planned);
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
                        memberships: planned
                            .iter()
                            .map(|(id, held, step)| ResetMembership::of(id, held, *step))
                            .collect(),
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
        // The memberships as each side's store holds them: on a store other instances share,
        // every one they made (WP-29.1). A reset is the Host's, so it settles every space's side.
        let sides = self.sides_now();
        // The checkpoint the reset requires must be possible before anything is taken or changed.
        self.sealing_audit()?;
        // From here nothing new is taken under this identity, a task session included, before the
        // memberships are enumerated (WP-4.9): what the plan bound is all there is. The fence is
        // lifted when the run ends before anything irreversible, held once it revokes or ends.
        let mut fences = sides
            .iter()
            .map(|side| Fence::take(&side.store))
            .collect::<Result<Vec<_>, _>>()
            .map_err(refusal_of)?;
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
        let planned = planned_in(&sides);
        if plan.revision != identity.epoch() || settle::digest_target(&planned) != bound {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::host::REVISION_MISMATCH,
                "the identity or its memberships changed since the plan: plan again",
            ));
        }
        let initiator = Initiator::of(&admitted.principal);
        // Nothing irreversible before every local step is known to be possible.
        let coordinator = self.coordinator()?;
        for side in &sides {
            settle::preflight(&side.store, &coordinator, now).map_err(refusal_of)?;
        }
        let mutations = self.mutations()?;

        // Nothing irreversible once the fence every instance sees is lost (X171).
        fences_hold(&sides)?;
        // Each coordinator asked to revoke; its revoked manifest is the receipt.
        let mut ended = Vec::new();
        let mut unreached = Vec::new();
        for (id, held, step) in &planned {
            if *step != Step::RevokeRemote {
                continue;
            }
            let Some(memberships) = sides
                .iter()
                .find(|side| side.store.membership(id).is_some())
            else {
                continue;
            };
            let answered = match memberships.connector.as_deref() {
                Some(connector) => {
                    self.acting_member(memberships, connector)?
                        .revoke(initiator.clone(), id)
                        .await
                }
                None => Err(MembershipError::Remote {
                    code: codes::host::PEER_CLIENT_UNCONFIGURED.to_owned(),
                    reason: "this Host has no peer client".to_owned(),
                }),
            };
            match answered {
                Ok(revoked) => ended.push(ResetEnded::of(&revoked)),
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.identity_reset_unacknowledged",
                        component = super::COMPONENT,
                        membership_id = %Uuid::from_bytes(*id),
                        error = %error,
                        "a coordinator did not acknowledge the revocation a reset asked for"
                    );
                    unreached.push((*id, held.clone()));
                }
            }
        }
        if !unreached.is_empty() && mode == Mode::Normal {
            let named: Vec<String> = unreached
                .iter()
                .map(|(id, held)| {
                    format!(
                        "{} (membership {}, {})",
                        held.request.coordinator.host_id.hyphenated(),
                        Uuid::from_bytes(*id),
                        held.request
                            .coordinator_address
                            .as_deref()
                            .unwrap_or("no address")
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
        fences_hold(&sides)?;
        for fence in &mut fences {
            fence.hold();
        }
        let mut orphaned = Vec::new();
        for side in &sides {
            for held in
                settle::end_coordinated(&side.store, mutations, &coordinator, &initiator, now)
                    .map_err(refusal_of)?
            {
                ended.push(ResetEnded::of(&held));
            }
            let ids: Vec<[u8; 16]> = unreached
                .iter()
                .map(|(id, _)| *id)
                .filter(|id| side.store.membership(id).is_some())
                .collect();
            orphaned.extend(
                settle::orphan(&side.store, mutations, &ids, &initiator, now)
                    .map_err(refusal_of)?,
            );
        }
        let orphaned: Vec<ResetOrphaned> = orphaned
            .iter()
            .map(|held| ResetOrphaned {
                membership_id: Uuid::from_bytes(held.request.membership_id).to_string(),
                coordinator: (&held.request.coordinator).into(),
                address: held.request.coordinator_address.clone(),
            })
            .collect();

        // The local evidence sealed while the rings that sign it are still active (WP-4.9).
        self.checkpoint_evidence()?;

        // The identity itself, last: retired here, its evidence kept, the next provisioned.
        fences_hold(&sides)?;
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
        // The identity retired: the other instances take changes again, under the next one;
        // this process stays fenced until it restarts.
        for side in &sides {
            side.store.release_shared_fence();
        }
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

/// What every side of the Host would settle, one after the other in the order of their spaces.
fn planned_in(
    sides: &[&super::members::MembershipService],
) -> Vec<([u8; 16], crate::membership::Held, Step)> {
    sides
        .iter()
        .flat_map(|side| settle::plan(&side.store))
        .collect()
}

/// Whether the fence of every side still holds, every instance seeing it (X171).
fn fences_hold(sides: &[&super::members::MembershipService]) -> Result<(), Refusal> {
    for side in sides {
        side.store.fence_holds().map_err(refusal_of)?;
    }
    Ok(())
}

/// The fence a reset run takes before it asks its coordinators: lifted when the run ends before
/// anything irreversible, held once it revokes or ends anything here.
struct Fence<'a> {
    store: &'a crate::membership::Store,
    held: bool,
}

impl<'a> Fence<'a> {
    /// Fences `store`, in every instance on a store they share; a fence an earlier run left held
    /// stays held whatever this run does. A fence that cannot be taken refuses the run.
    fn take(store: &'a crate::membership::Store) -> Result<Self, MembershipError> {
        let held = store.is_fenced();
        store.fence()?;
        Ok(Self { store, held })
    }

    fn hold(&mut self) {
        self.held = true;
    }
}

impl Drop for Fence<'_> {
    fn drop(&mut self) {
        if !self.held {
            self.store.unfence();
        }
    }
}

#[cfg(test)]
mod tests;
