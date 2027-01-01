// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A member's `control` coordinator replaced or released (iteration 05, decision C10): each step
//! the existing operation, audited as itself, under `membership.admin` on the Host, which a token
//! for the Host carries (`--host`): a release ends the coordinators of every side of the Host, a
//! replace names the space it is about when several follow one.
//!
//! | Route                                          | Grant              | Answer                              |
//! | ---------------------------------------------- | ------------------ | ----------------------------------- |
//! | `POST /host/v1/memberships/control/replace`    | `membership.admin` | the memberships ended, those joined |
//! | `POST /host/v1/memberships/control/release`    | `membership.admin` | the memberships ended               |

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, Uuid, host_id};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, Principal, operations};
use permguard_core::{AccessDenial, ApiError, ErrorClass, codes};

use super::{
    DOMAIN, HostApi, MemberView, MembershipService, Mutation, REVOKE_RUN, Refusal, failure,
    invalid, refusal_of,
};
use crate::membership::AUDIT_REVOKED;
use crate::membership::record::Status;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Failure};

/// How long a replace waits for its streams to drain unless told otherwise.
pub const DRAIN_TIMEOUT_DEFAULT: Duration = Duration::from_secs(60);
/// The longest a replace waits for its streams to drain.
pub const DRAIN_TIMEOUT_MAX: Duration = Duration::from_secs(3600);
/// How often a draining replace looks again.
const DRAIN_RETRY: Duration = Duration::from_millis(500);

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
    pub answer: super::ManagementAnswer,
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

/// What a Data Plane's space dropped of the cluster it left, at start (`req1-iam-community.md`
/// Moving a Data Plane to another cluster, step 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterLeft {
    /// The Control Plane the space follows now, `dataPlane.control.identifier`.
    pub control: permguard_core::identifier::PermguardId,
    /// The memberships of the Control Planes it followed before, ended here `orphaned`.
    pub orphaned: Vec<String>,
    /// Whether any of their state was there to drop.
    pub dropped: bool,
}

/// The key `membership_id` ends under: one request per membership, derived from the operator's, so
/// a replace asked again answers what each step recorded.
pub(super) fn ending_of(idempotency: &Idempotency, membership_id: &str) -> Idempotency {
    idempotency.derived(|key| {
        format!(
            "control-{}",
            permguard_core::encoding::hex(
                &<sha2::Sha256 as sha2::Digest>::digest(format!("{key}\n{membership_id}"))[..16]
            )
        )
    })
}

/// What a replace or a release did to the `control` memberships it goes through.
#[derive(Default)]
struct Ending {
    /// Those it ended.
    ended: Vec<ControlEnded>,
    /// Every one that is over, by id, with its status: those it ended, and one that ended by
    /// itself before its turn, revoked at its coordinator or orphaned by another call.
    over: Vec<(String, String)>,
    failed: Vec<NotEnded>,
}

/// A `control` membership a replace or a release did not end, as far as it knows.
struct NotEnded {
    membership_id: String,
    /// The space that holds it.
    space: String,
    /// What it is now, `None` when it is held no more: a change that could not be recorded may
    /// have been applied.
    status: Option<Status>,
    refusal: Refusal,
}

impl NotEnded {
    /// Whether it is in force still: its end was refused, and nothing more is to be said of it.
    fn in_force(&self) -> bool {
        self.status.is_some_and(|status| !status.is_terminal())
    }
}

/// A membership's status as an answer names it, `None` when it is held no more.
fn status_named(status: Option<Status>) -> &'static str {
    status.map_or("no longer held", Status::as_str)
}

/// Whether `refusal` says that what was to end was over already, or is held no more. Any other,
/// of an end that may have been applied and was not recorded among them, is an end not known to
/// be one, whatever the membership is now.
fn says_over(refusal: &Refusal) -> bool {
    refusal.error().is_some_and(|error| {
        [
            codes::host::MEMBERSHIP_TRANSITION_REFUSED,
            codes::host::MEMBERSHIP_UNKNOWN,
        ]
        .contains(&error.code())
    })
}

/// What a call is refused with when a membership is not known to have ended, `None` when each
/// ended: of the class and code of the first that did not end, naming every one that did not, its
/// status and why, and every one that did, which the operator would otherwise take for left. What
/// the server alone may know of each stays internal. The only one asked, in force still, is
/// refused as its own end was.
fn ended_in_part(over: &[(String, String)], mut failed: Vec<NotEnded>) -> Option<Refusal> {
    if over.is_empty() && failed.len() == 1 && failed[0].in_force() {
        return failed.pop().map(|only| only.refusal);
    }
    let first = failed.first()?;
    let listed = |each: Vec<String>| each.join("; ");
    let message = format!(
        "{} of {} `control` memberships are not known to have ended: {}. Ended: {}",
        failed.len(),
        failed.len() + over.len(),
        listed(
            failed
                .iter()
                .map(|left| format!(
                    "`{}` of `{}`, {}, {}",
                    left.membership_id,
                    left.space,
                    status_named(left.status),
                    left.refusal.message()
                ))
                .collect()
        ),
        if over.is_empty() {
            "none".to_owned()
        } else {
            listed(
                over.iter()
                    .map(|(id, status)| format!("`{id}`, {status}"))
                    .collect(),
            )
        }
    );
    let internal = listed(
        failed
            .iter()
            .filter_map(|left| {
                let detail = left.refusal.error()?.internal_detail()?;
                Some(format!("`{}`: {detail}", left.membership_id))
            })
            .collect(),
    );
    Some(match &first.refusal {
        Refusal::Denied(AccessDenial::Unavailable { code, .. }) => {
            Refusal::Denied(AccessDenial::Unavailable { code, message })
        }
        Refusal::Denied(denial) => Refusal::Denied(AccessDenial::Forbidden {
            code: denial.code(),
            message,
        }),
        Refusal::Api(error) | Refusal::Conflict { error, .. } => {
            let error = ApiError::new(error.class(), error.code(), message);
            Refusal::Api(if internal.is_empty() {
                error
            } else {
                error.with_internal(internal)
            })
        }
    })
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
    /// The side whose coordinator a replace is about: the one of the space `named`, which follows
    /// a Control Plane, or the only one that follows one. A Host has one answer for who may
    /// replace, `membership.admin` on itself, so which of its spaces is meant is in the request
    /// and never in the token.
    pub(super) fn replaced_side(&self, named: Option<&str>) -> Result<&MembershipService, Refusal> {
        let following: Vec<&MembershipService> =
            self.sides().filter(|side| side.control.is_some()).collect();
        let spaces = || {
            following
                .iter()
                .map(|side| side.space.identifier().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (named, following.as_slice()) {
            // No space follows a Control Plane: a Host of one side says which, as ever.
            (_, []) => match self.sides().collect::<Vec<_>>().as_slice() {
                [_, _, ..] => Err(invalid(
                    "no space of this Host follows a coordinator its configuration names",
                )),
                _ => self.memberships(),
            },
            (None, [only]) => Ok(only),
            (None, _) => Err(invalid(format!(
                "several spaces of this Host follow a coordinator ({}): name the one whose \
                 coordinator is replaced in `space`",
                spaces()
            ))),
            (Some(named), _) => following
                .iter()
                .find(|side| side.space.identifier().to_string() == named)
                .copied()
                .ok_or_else(|| {
                    invalid(format!(
                        "no space of this Host named `{named}` follows a coordinator: `space` is \
                         one of {}",
                        spaces()
                    ))
                }),
        }
    }

    /// `POST /host/v1/memberships/control/replace`: once the space's configuration names its new
    /// Control Plane (`dataPlane.control`), waits until no stream is behind its subscriptions,
    /// revokes every `control` membership of the coordinator in force, then joins the new one
    /// inside its grants (iteration 05, decision C10). A check that fails or a drain that does not
    /// complete changes nothing.
    pub async fn replace_control(
        &self,
        actor: &Actor,
        replace: ReplaceControl,
    ) -> Result<ControlReplaced, Refusal> {
        let admitted = self.admit_host(actor, operations::MEMBERSHIP_ADMIN)?;
        let memberships = self.replaced_side(replace.space.as_deref())?;
        let connector = Self::connector_of(memberships)?;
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
        let coordinator = Self::followed(memberships)?;
        // The coordinator in force and its live `control` memberships: what the replace ends.
        let ignored = memberships.store.ignored();
        let in_force: BTreeMap<[u8; 16], HostId> = memberships
            .store
            .live_control()
            .into_iter()
            .filter(|(id, _)| !ignored.contains_key(id))
            .collect();
        // A replace to the coordinator already in force has nothing to replace: refused, so a
        // replace asked again after it completed never ends the coordinator it joined.
        if in_force.keys().any(|id| {
            memberships
                .store
                .membership(id)
                .is_some_and(|held| held.request.coordinator.identifier == coordinator.identifier)
        }) {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::host::MEMBERSHIP_CONFLICT,
                format!(
                    "the coordinator {} is the `control` coordinator in force already: nothing \
                     to replace",
                    coordinator.identifier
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
        // Checked first, so nothing ends for a join this space could never make.
        if memberships.space.kind() == permguard_core::identifier::Kind::ControlPlane {
            return Err(refusal_of(
                crate::membership::MembershipError::MembershipConflict(
                    "a Control Plane's space follows no Control Plane".to_owned(),
                ),
            ));
        }
        let behind = self.drain_shipping(memberships, timeout).await?;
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
        let mut done = Ending::default();
        self.end_each(
            &admitted.principal,
            &replace.idempotency,
            memberships,
            &ending,
            &reason,
            &mut done,
        )
        .await;
        let Ending {
            ended,
            over,
            failed,
        } = done;
        // Nothing is joined while one is in force.
        if let Some(refusal) = ended_in_part(&over, failed) {
            return Err(refusal);
        }
        let joined = self
            .acting_member(memberships, connector)?
            .join(Initiator::of(&admitted.principal), coordinator)
            .await
            .map_err(|error| {
                // The one step no check can take first: the new coordinator's answer. It keeps
                // its code, and says what was ended before it.
                let refusal = refusal_of(error);
                let Some(error) = refusal.error() else {
                    return refusal;
                };
                let mut said = permguard_core::ApiError::new(
                    error.class(),
                    error.code(),
                    format!(
                        "{}; the `control` memberships {} were ended first: the space joins the \
                         new coordinator at its next start, inside a grant there",
                        error.disclosed_message(permguard_core::Disclosure::Minimal),
                        over.iter()
                            .map(|(id, _)| id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
                if let Some(internal) = error.internal_detail() {
                    said = said.with_internal(internal);
                }
                Refusal::Api(said)
            })?;
        let viewing = self.viewing(memberships);
        let joined = joined
            .iter()
            .map(|held| MemberView::of(held, &viewing))
            .collect();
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
        plane_id: permguard_host_core::ids::PlaneId,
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
                .map(|held| Uuid::from_bytes(held.request.membership_id).to_string())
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
    /// holds as a member, of every side that follows a coordinator, its coordinator asked,
    /// `orphaned` when it does not acknowledge (iteration 05, decision C10). Nothing recorded is
    /// deleted. One that does not end keeps no other from ending: the release is then refused,
    /// naming which did not end and which did. One that ended by itself meanwhile is over, and not
    /// among those the release answers it ended.
    pub async fn release_control(
        &self,
        actor: &Actor,
        release: ReleaseControl,
    ) -> Result<ControlReleased, Refusal> {
        let admitted = self.admit_host(actor, operations::MEMBERSHIP_ADMIN)?;
        let sides = self.sides_now();
        if sides.is_empty() {
            // No store is open: refused as every other membership call is.
            self.memberships()?;
        }
        Mutation {
            idempotency: release.idempotency.clone(),
            expected_revision: None,
        }
        .validated()?;
        reason_of(&release.reason)?;
        let mut done = Ending::default();
        for side in sides {
            let live = side.store.live_control().into_keys().collect();
            self.end_each(
                &admitted.principal,
                &release.idempotency,
                side,
                &live,
                &release.reason,
                &mut done,
            )
            .await;
        }
        match ended_in_part(&done.over, done.failed) {
            Some(refusal) => Err(refusal),
            None => Ok(ControlReleased { ended: done.ended }),
        }
    }

    /// Ends each of `ids`, `control` memberships `side` holds as a member, into `done`: one that
    /// does not end keeps no other from ending. One whose end is refused as it is over already,
    /// or held no more, is over: what was asked of it is so. One whose end was not recorded is
    /// not, though it reads as ended here: nothing says it stays so.
    async fn end_each(
        &self,
        principal: &Principal,
        idempotency: &Idempotency,
        side: &MembershipService,
        ids: &BTreeSet<[u8; 16]>,
        reason: &str,
        done: &mut Ending,
    ) {
        for id in ids {
            match self.end_control(principal, idempotency, id, reason).await {
                Ok(one) => {
                    done.over
                        .push((one.membership_id.clone(), one.status.clone()));
                    done.ended.push(one);
                }
                Err(refusal) => {
                    let left = NotEnded {
                        membership_id: Uuid::from_bytes(*id).to_string(),
                        space: side.space.identifier().to_string(),
                        status: side.store.membership(id).map(|held| held.status),
                        refusal,
                    };
                    if says_over(&left.refusal) && !left.in_force() {
                        done.over
                            .push((left.membership_id, status_named(left.status).to_owned()));
                    } else {
                        done.failed.push(left);
                    }
                }
            }
        }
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
        let gone = || {
            refusal_of(crate::membership::MembershipError::Unknown(format!(
                "no membership `{}`",
                Uuid::from_bytes(*id)
            )))
        };
        let memberships = self.holding_as_member(id).ok_or_else(gone)?;
        memberships.store.catch_up();
        let text = Uuid::from_bytes(*id).to_string();
        let coordinator = memberships
            .store
            .membership(id)
            .map(|held| held.request.coordinator.host_id)
            .ok_or_else(gone)?;
        let asked = self.ask_revoke(principal, id).await;
        let now = self.time.now_secs();
        let mutation = Mutation {
            idempotency: ending_of(idempotency, &text),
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
                    .ok_or_else(|| Failure::Refused(gone()))?;
                Ok(Applied {
                    revision: held.revision,
                    target: Some(text.clone()),
                    value: super::MemberChanged {
                        answer: super::ManagementAnswer::committed(
                            applying.operation_id().to_string(),
                            held.revision,
                        ),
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
                Self::reconciled(memberships, id, operation_id, revision, REVOKE_RUN)
            },
        )?;
        Ok(ControlEnded {
            membership_id: text,
            coordinator,
            status: changed.status,
            answer: changed.answer,
        })
    }

    /// Ships until no stream of the side `memberships` is behind its required subscriptions or
    /// `timeout` passed: those still behind. Another space's streams go to another coordinator,
    /// which this replace leaves in force: they neither hold it back nor are abandoned by it. A
    /// Host whose identity a reset retired ships nothing, so every stream behind stays so. Without
    /// the runtime's pause it judges after one pass, so a stream behind then refuses the replace
    /// rather than waiting on nothing.
    pub(super) async fn drain_shipping(
        &self,
        memberships: &MembershipService,
        timeout: Duration,
    ) -> Result<Vec<crate::composition::Unshipped>, Refusal> {
        let Some(engine) = memberships.shipping.as_ref() else {
            return Ok(Vec::new());
        };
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
            let behind = engine.behind().map_err(unavailable)?;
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
