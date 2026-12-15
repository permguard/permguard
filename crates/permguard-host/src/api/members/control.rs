// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A member's `control` coordinator replaced or released (iteration 05, decision C10): each step
//! the existing operation, audited as itself, under `membership.admin`.
//!
//! | Route                                          | Grant              | Answer                              |
//! | ---------------------------------------------- | ------------------ | ----------------------------------- |
//! | `POST /host/v1/memberships/control/replace`    | `membership.admin` | the memberships ended, the join     |
//! | `POST /host/v1/memberships/control/release`    | `membership.admin` | the memberships ended               |

use permguard_core::idempotency::Idempotency;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, Principal, operations};
use permguard_core::{ErrorClass, codes};

use super::{
    CoordinatorView, DOMAIN, HostApi, JoinMembership, MemberView, Mutation, NarrowView, REVOKE_RUN,
    Receipt, Refusal, failure, id_of, invalid, refusal_of, selector, tasks,
};
use crate::identity::record::uuid_text;
use crate::membership::AUDIT_REVOKED;
use crate::membership::member::Join;
use crate::operations::mutation::{Applied, Failure};

/// How long a replace waits for its streams to drain unless told otherwise.
pub const DRAIN_TIMEOUT_DEFAULT: Duration = Duration::from_secs(60);
/// The longest a replace waits for its streams to drain.
pub const DRAIN_TIMEOUT_MAX: Duration = Duration::from_secs(3600);
/// How often a draining replace looks again.
const DRAIN_RETRY: Duration = Duration::from_millis(500);

/// `POST /host/v1/memberships/control/replace`: the invitation of the new coordinator, as
/// `POST /host/v1/memberships/join` takes it, and how the old one is left.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceControl {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// Why, recorded with each revocation: printable text of 1 to 256 bytes.
    pub reason: String,
    pub coordinator: CoordinatorView,
    pub invite_id: String,
    /// The token the new coordinator's operator handed over, base64url; never kept.
    pub token: String,
    pub requested: NarrowView,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    /// How long the ship subscriptions may take to acknowledge their streams' heads: 60 seconds
    /// unless given, at most 3600.
    #[serde(default)]
    pub drain_timeout_seconds: Option<u64>,
    /// Revokes even when a stream is still behind, its records left in the trail.
    #[serde(default)]
    pub abandon_unshipped: bool,
}

/// Never the token: a `{:?}` must not put an invitation's secret in a log.
impl std::fmt::Debug for ReplaceControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplaceControl")
            .field("idempotency", &self.idempotency)
            .field("invite_id", &self.invite_id)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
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
    pub coordinator: String,
    /// `revoked`, its coordinator acknowledging, or `orphaned`, ended here alone.
    pub status: String,
    /// The receipt of its revocation.
    pub receipt: Receipt,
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
    /// The membership joined with the new coordinator, pending its approval.
    pub joined: MemberView,
}

/// What a release did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReleased {
    pub ended: Vec<ControlEnded>,
}

/// What a Data Plane's space dropped of the cluster it left, at start (`req1-iam-community.md`
/// Moving a Data Plane to another cluster, step 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterLeft {
    /// The Control Plane the space follows now, `dataPlane.control.identifier`.
    pub control: permguard_core::identifier::Identifier,
    /// The memberships of the Control Planes it followed before, ended here `orphaned`.
    pub orphaned: Vec<String>,
    /// Whether any of their state was there to drop.
    pub dropped: bool,
}

/// A reason as a revocation takes it.
fn reason_of(reason: &str) -> Result<(), Refusal> {
    if reason.is_empty() || reason.len() > 256 || reason.chars().any(char::is_control) {
        return Err(invalid("`reason` is printable text of 1 to 256 bytes"));
    }
    if crate::audit::looks_secret(reason) {
        return Err(invalid(super::REASON_SECRET));
    }
    Ok(())
}

impl HostApi {
    /// `POST /host/v1/memberships/control/replace`: checks the new invitation as a join would,
    /// waits until no stream is behind its subscriptions, revokes every `control` membership of
    /// the coordinator in force, then joins the new one (iteration 05, decision C10). A check
    /// that fails or a drain that does not complete changes nothing.
    pub async fn replace_control(
        &self,
        actor: &Actor,
        replace: ReplaceControl,
    ) -> Result<ControlReplaced, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let (memberships, connector) = self.member_side_of(actor)?;
        memberships.store.catch_up();
        Mutation {
            idempotency: replace.idempotency.clone(),
            expected_revision: None,
        }
        .validated()?;
        reason_of(&replace.reason)?;
        let timeout = match replace.drain_timeout_seconds {
            None => DRAIN_TIMEOUT_DEFAULT,
            Some(seconds @ 1..) if Duration::from_secs(seconds) <= DRAIN_TIMEOUT_MAX => {
                Duration::from_secs(seconds)
            }
            Some(_) => return Err(invalid("`drain_timeout_seconds` is 1 to 3600")),
        };
        let join = Join {
            coordinator: Self::followed(memberships)?,
            invite_id: id_of(&replace.invite_id)?,
            token: URL_SAFE_NO_PAD
                .decode(&replace.token)
                .map_err(|_| invalid("`token` is base64url"))?,
            selector: selector(&replace.requested.selector)?,
            tasks: tasks(&replace.requested.tasks)?,
            name: replace.name.clone(),
            groups: replace.groups.clone(),
            authority: replace.coordinator.authority.as_ref().map(Into::into),
        };
        if crate::membership::record::MembershipKind::of(&join.tasks)
            != Some(crate::membership::record::MembershipKind::Control)
        {
            return Err(invalid(
                "the invitation grants no `control` membership: join it beside the coordinator",
            ));
        }
        // The coordinator in force and its live `control` memberships: what the replace ends.
        let ignored = memberships.store.ignored();
        let in_force: BTreeMap<[u8; 16], [u8; 16]> = memberships
            .store
            .live_control()
            .into_iter()
            .filter(|(id, _)| !ignored.contains_key(id))
            .collect();
        // A replace to the coordinator already in force has nothing to replace: refused, so a
        // replace asked again after it completed never ends the coordinator it joined.
        if in_force.keys().any(|id| {
            memberships.store.membership(id).is_some_and(|held| {
                held.request.coordinator.identifier == join.coordinator.identifier
            })
        }) {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::host::MEMBERSHIP_CONFLICT,
                format!(
                    "the coordinator {} is the `control` coordinator in force already: nothing \
                     to replace",
                    join.coordinator.identifier
                ),
            ));
        }
        let ending: BTreeSet<[u8; 16]> = in_force.into_keys().collect();
        if ending.is_empty() {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::host::MEMBERSHIP_CONFLICT,
                "this Host has no `control` coordinator to replace: join the new one",
            ));
        }
        // Checked first, so nothing ends for an invitation the join would refuse.
        self.acting_member(memberships, connector)?
            .admissible(&join, &ending)
            .map_err(refusal_of)?;
        let behind = self.drain_shipping(timeout).await?;
        if !behind.is_empty() && !replace.abandon_unshipped {
            let named: Vec<String> = behind
                .iter()
                .map(|mark| {
                    format!(
                        "{} {} through {} (acknowledged through {})",
                        mark.stream, mark.resource, mark.tail, mark.truncate_safe
                    )
                })
                .collect();
            return Err(Refusal::new(
                ErrorClass::Unavailable,
                codes::host::CONTROL_NOT_DRAINED,
                format!(
                    "streams still behind their subscriptions after {} seconds, so nothing was \
                     revoked: {}; wait longer with `drain_timeout_seconds`, or leave them in the \
                     trail with `abandon_unshipped`",
                    timeout.as_secs(),
                    named.join("; ")
                ),
            ));
        }
        let records: u64 = behind
            .iter()
            .map(|mark| mark.tail.saturating_sub(mark.truncate_safe))
            .sum();
        let reason = if behind.is_empty() {
            replace.reason.clone()
        } else {
            format!(
                "{} (replaced abandoning {records} unshipped record(s) of {} stream(s), kept in \
                 the trail)",
                replace.reason,
                behind.len()
            )
        };
        let mut ended = Vec::new();
        for id in &ending {
            ended.push(
                self.end_control(&admitted.principal, &replace.idempotency, id, &reason)
                    .await?,
            );
        }
        let joined = self
            .join_membership(
                actor,
                JoinMembership {
                    idempotency: replace.idempotency.clone(),
                    coordinator: replace.coordinator.clone(),
                    invite_id: replace.invite_id.clone(),
                    token: replace.token.clone(),
                    requested: replace.requested.clone(),
                    name: replace.name.clone(),
                    groups: replace.groups.clone(),
                },
            )
            .await
            .map_err(|refusal| {
                // The one step no check can take first: the new coordinator's answer. It keeps
                // its class and code, and says what was ended before it.
                let Some(error) = refusal.error() else {
                    return refusal;
                };
                let mut said = permguard_core::ApiError::new(
                    error.class(),
                    error.code(),
                    format!(
                        "{}; the `control` memberships {} were ended first: join the new \
                         coordinator again with a good invitation",
                        error.disclosed_message(permguard_core::Disclosure::Minimal),
                        ended
                            .iter()
                            .map(|ended| ended.membership_id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
                if let Some(internal) = error.internal_detail() {
                    said = said.with_internal(internal);
                }
                Refusal::Api(said)
            })?;
        Ok(ControlReplaced {
            ended,
            abandoned: behind
                .into_iter()
                .map(|mark| StreamAbandoned {
                    stream: mark.stream,
                    resource: mark.resource,
                    tail: mark.tail,
                    acknowledged_through: mark.truncate_safe,
                })
                .collect(),
            joined,
        })
    }

    /// Step 5 of moving a Data Plane to another cluster (`req1-iam-community.md`), for the side of
    /// the space `plane_id`, at start, before the space serves or joins: when it still holds, as
    /// a member, memberships not ended of a Control Plane other than the one its configuration
    /// now names (`MembershipService.control`, `dataPlane.control.identifier`), it drops
    /// `cluster`, everything it keeps of the old cluster, then ends those memberships here
    /// `orphaned`, its old Control Plane having revoked them out of band (step 3). Dropped first,
    /// so a start that stops between the two drops again what nothing new has replaced yet; ended
    /// after, so a later start drops nothing the new Control Plane brought. Answers `None` when
    /// the side follows no Control Plane, or none but the one named.
    pub fn leave_other_cluster(
        &self,
        plane_id: crate::spaces::PlaneId,
        cluster: &crate::composition::ClusterData,
    ) -> Result<Option<ClusterLeft>, Refusal> {
        let unavailable = |detail: String| {
            Refusal::new(ErrorClass::Unavailable, codes::common::UNAVAILABLE, detail)
        };
        let side = self.side(plane_id).ok_or_else(|| {
            unavailable(format!(
                "no membership side is open for the space {plane_id}"
            ))
        })?;
        let Some(control) = side.control.as_ref() else {
            return Ok(None);
        };
        side.store.catch_up();
        let old: Vec<[u8; 16]> = side
            .store
            .memberships()
            .into_iter()
            .filter(|(_, held)| {
                held.role == crate::membership::record::Role::Member
                    && !held.status.is_terminal()
                    && held.request.coordinator.identifier != control.identifier
            })
            .map(|(id, _)| id)
            .collect();
        if old.is_empty() {
            return Ok(None);
        }
        let dropped = cluster.remove().map_err(|error| {
            unavailable(format!(
                "the state of the cluster `{}` left could not be dropped: {error}",
                side.space.identifier()
            ))
        })?;
        let orphaned = crate::membership::reset::orphan(
            &side.store,
            self.mutations()?,
            &old,
            &crate::operations::journal::Initiator::System("host".to_owned()),
            self.time.now_secs(),
        )
        .map_err(refusal_of)?;
        let left = ClusterLeft {
            control: control.identifier.clone(),
            orphaned: orphaned
                .iter()
                .map(|held| uuid_text(&held.request.membership_id))
                .collect(),
            dropped,
        };
        tracing::warn!(
            event.name = "host.membership.cluster_left",
            component = super::super::COMPONENT,
            space = %side.space.identifier(),
            control = %left.control,
            orphaned = left.orphaned.len(),
            dropped = left.dropped,
            "the space follows another Control Plane: what it kept of the old cluster was dropped, \
             and its memberships there ended here as orphaned"
        );
        Ok(Some(left))
    }

    /// `POST /host/v1/memberships/control/release`: ends every `control` membership this Host
    /// holds as a member, its coordinator asked, `orphaned` when it does not acknowledge
    /// (iteration 05, decision C10). Nothing recorded is deleted.
    pub async fn release_control(
        &self,
        actor: &Actor,
        release: ReleaseControl,
    ) -> Result<ControlReleased, Refusal> {
        let admitted = self.admit(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.memberships_now_of(actor)?;
        Mutation {
            idempotency: release.idempotency.clone(),
            expected_revision: None,
        }
        .validated()?;
        reason_of(&release.reason)?;
        let mut ended = Vec::new();
        for id in memberships.store.live_control().keys() {
            ended.push(
                self.end_control(
                    &admitted.principal,
                    &release.idempotency,
                    id,
                    &release.reason,
                )
                .await?,
            );
        }
        Ok(ControlReleased { ended })
    }

    /// Ends `id`, a `control` membership held as a member, as `revoke/run` does (BUG-0164): its
    /// coordinator asked first, `orphaned` here when it could not acknowledge, the reason
    /// recorded. Its request is the operator's, one per membership.
    async fn end_control(
        &self,
        principal: &Principal,
        idempotency: &Idempotency,
        id: &[u8; 16],
        reason: &str,
    ) -> Result<ControlEnded, Refusal> {
        let memberships = self.holding(id).ok_or_else(|| {
            refusal_of(crate::membership::MembershipError::Unknown(format!(
                "no membership `{}`",
                uuid_text(id)
            )))
        })?;
        memberships.store.catch_up();
        let text = uuid_text(id);
        let coordinator = memberships
            .store
            .membership(id)
            .map(|held| uuid_text(&held.request.coordinator.host_id))
            .unwrap_or_default();
        let asked = self.ask_revoke(principal, id).await;
        let now = self.time.now_secs();
        // One request per membership, derived from the operator's, so a replace asked again
        // answers what each step recorded.
        let mutation = Mutation {
            idempotency: idempotency.derived(|key| {
                format!(
                    "control-{}",
                    permguard_core::encoding::hex(
                        &<sha2::Sha256 as sha2::Digest>::digest(format!("{key}\n{text}"))[..16]
                    )
                )
            }),
            expected_revision: None,
        };
        let changed = self.transact(
            DOMAIN,
            principal,
            REVOKE_RUN,
            AUDIT_REVOKED,
            &mutation,
            &(text.as_str(), reason),
            Some(text.clone()),
            || Ok(()),
            |applying| {
                self.record_reason(applying, AUDIT_REVOKED, principal, &text, reason)?;
                if let Err(error) = &asked {
                    tracing::warn!(
                        event.name = "host.membership.orphaned",
                        component = super::super::COMPONENT,
                        membership_id = %text,
                        error = %error,
                        "the coordinator did not acknowledge the revocation: the membership is \
                         ended on this Host as orphaned, and stays active at its coordinator \
                         until revoked there"
                    );
                    memberships
                        .store
                        .orphan(applying, id, now)
                        .map_err(failure)?;
                }
                let held = memberships
                    .store
                    .membership(id)
                    .ok_or_else(|| Failure::Refused(invalid("the membership is no longer held")))?;
                Ok(Applied {
                    revision: held.revision,
                    target: Some(text.clone()),
                    value: super::MemberChanged {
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
            |operation_id, revision, _| self.reconciled(id, operation_id, revision, REVOKE_RUN),
        )?;
        Ok(ControlEnded {
            membership_id: text,
            coordinator,
            status: changed.status,
            receipt: changed.receipt,
        })
    }

    /// Ships until no stream is behind its required subscriptions or `timeout` passed: the
    /// streams still behind. A Host whose identity a reset retired ships nothing, so every
    /// stream behind stays so. Without the runtime's pause it judges after one pass, so a
    /// stream behind then refuses the replace rather than waiting on nothing.
    async fn drain_shipping(
        &self,
        timeout: Duration,
    ) -> Result<Vec<crate::composition::Unshipped>, Refusal> {
        if !self.ships_streams() {
            return Ok(Vec::new());
        }
        let unavailable = |error: String| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                format!("the streams to ship could not be read: {error}"),
            )
        };
        self.register_subscriptions().map_err(unavailable)?;
        let deadline = Instant::now() + timeout;
        loop {
            if !self.identity_retired() {
                self.ship_due().await;
            }
            let behind = self.streams_behind().map_err(unavailable)?;
            let left = deadline.saturating_duration_since(Instant::now());
            let pause = self.pause.get();
            if behind.is_empty() || left.is_zero() {
                return Ok(behind);
            }
            let Some(pause) = pause else {
                return Ok(behind);
            };
            pause(left.min(DRAIN_RETRY)).await;
        }
    }
}
