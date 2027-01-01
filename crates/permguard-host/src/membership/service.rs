// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a coordinator serves on a membership session (WP-4.1): the one request of an `enroll` or
//! a `membership` session, each a transaction of the mutation engine whose initiator is the
//! session's principal, the token's `sub`, and whose commit asks the session's token again.
//! A `membership` or `task` session reaches only a membership whose member is the space its
//! registration names: another space's is refused `forbidden`, even of the same Host.
//!
//! | Operation    | Request                         | Answer                         | Mutation          |
//! | ------------ | ------------------------------- | ------------------------------ | ----------------- |
//! | `enroll`     | [`EnrollRequest`]               | [`EnrollAnswer`], each membership under a grant that admits the member | `members.enroll`, then `members.approve` for each approved at once |
//! | `membership` | [`MembershipRequest`] `fetch`   | [`MembershipAnswer`]           | none              |
//! | `membership` | [`MembershipRequest`] `revoke`  | [`MembershipAnswer`], `revoked`| `members.revoke.peer` |
//!
//! A refusal tells the peer one stable code; the reason goes to the log and the audit record,
//! never on the wire.
//!
//! [`MembershipAnswer`]: super::record::MembershipAnswer

use std::sync::Arc;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::codes;
use permguard_core::identifier::Uuid;

use super::record::{Action, EnrollAnswer, EnrollRequest, Joined, MembershipRequest, Pending};
use super::{
    APPROVE, AUDIT_APPROVED, AUDIT_ENROLLED, AUDIT_REVOKED, Coordinator, DOMAIN, ENROLL, Enrolling,
    MembershipError, Offered, REVOKE_PEER, Store,
};
use crate::identity::Identity;
use crate::keys::registry::Registry;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};
use crate::refusal::Refusal;
use crate::session::record::{EXPORTER_BYTES, Operation};
use crate::session::{Member, Service, Session};
use crate::tasks::contracts::Contracts;
use crate::time::TimeGuard;
use permguard_host_core::manifest::{Role, Status};
use permguard_host_core::published::Verified;

/// The coordinator's side of the memberships, as a session serves it.
#[derive(Clone)]
pub struct Coordinating {
    /// The Control Plane's space whose side this is.
    pub space: crate::spaces::Space,
    pub store: Arc<Store>,
    pub mutations: Arc<dyn crate::operations::mutation::Engine>,
    pub identity: Arc<Identity>,
    pub keys: Arc<Registry>,
    pub contracts: Arc<Contracts>,
    pub time: Arc<TimeGuard>,
    /// The open task sessions, the appraisal and the task handlers (WP-4.3).
    pub tasks: Arc<super::task::Tasks>,
}

fn refusal(code: &'static str, reason: impl Into<String>) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

/// The stable code a membership refusal tells a peer.
pub fn code_of(error: &MembershipError) -> &'static str {
    match error {
        MembershipError::Enrollment(_) => codes::host::ENROLLMENT_REFUSED,
        MembershipError::Unknown(_) => codes::host::MEMBERSHIP_UNKNOWN,
        MembershipError::Transition { .. } => codes::host::MEMBERSHIP_TRANSITION_REFUSED,
        MembershipError::Equivocation(_) => codes::host::MANIFEST_EQUIVOCATION,
        MembershipError::NotSuccessor(_) => codes::host::MANIFEST_NOT_SUCCESSOR,
        MembershipError::Storage(_) | MembershipError::Ring(_) => codes::common::UNAVAILABLE,
        MembershipError::AssuranceRefused(_) => codes::host::ASSURANCE_REFUSED,
        MembershipError::AssuranceUnavailable(_) => codes::host::ASSURANCE_UNAVAILABLE,
        MembershipError::Held(_) => codes::host::MEMBERSHIP_HELD,
        MembershipError::NameTaken(_) => codes::host::MEMBER_NAME_TAKEN,
        MembershipError::RecordConflict(_) => codes::host::MEMBER_RECORD_CONFLICT,
        MembershipError::MembershipConflict(_) => codes::host::MEMBERSHIP_CONFLICT,
        MembershipError::AuthorityMismatch(_) => codes::host::AUTHORITY_MISMATCH,
        MembershipError::OutOfOrder(_) => codes::host::REPORT_OUT_OF_ORDER,
        MembershipError::TaskUnserved(_) => codes::host::TASK_UNSERVED,
        MembershipError::Fenced(_) => codes::iam::TENANT_FENCED,
        MembershipError::GrantUnknown(_) => codes::host::GRANT_UNKNOWN,
        MembershipError::GrantTerminal(_) => codes::host::GRANT_TERMINAL,
        MembershipError::OutsideLineage(_) => codes::iam::GRANT_OUTSIDE_LINEAGE,
        MembershipError::GrantUnstanding(_) => codes::common::FORBIDDEN,
        MembershipError::Unavailable(_) => codes::common::UNAVAILABLE,
        MembershipError::HostRevoked(_) => codes::host::MEMBERSHIP_TRANSITION_REFUSED,
        _ => codes::common::INVALID_ARGUMENT,
    }
}

fn of(error: MembershipError) -> Refusal {
    refusal(code_of(&error), error.to_string())
}

fn engine(error: MutationError<MembershipError>) -> Refusal {
    match error {
        MutationError::Refused(error) => of(error),
        other => refusal(codes::common::UNAVAILABLE, other.to_string()),
    }
}

fn failure(error: MembershipError) -> Failure<MembershipError> {
    if error.is_indeterminate() {
        Failure::Indeterminate(error)
    } else {
        Failure::Refused(error)
    }
}

/// The registration of a session that serves a request: every operation but `prove` has one.
pub(super) fn registration_of(session: &Session) -> Result<&Member, Refusal> {
    session.registration.as_ref().ok_or_else(|| {
        refusal(
            codes::common::FORBIDDEN,
            "the session holds no registration: it serves no request",
        )
    })
}

/// Runs `session`'s check of its token inside a commit, as a refusal the mutation fails with.
pub(super) fn standing(session: &Session) -> Result<(), Failure<MembershipError>> {
    session
        .stands()
        .map_err(|refused| Failure::Refused(MembershipError::Unavailable(refused.to_string())))
}

impl Coordinating {
    /// Refuses a session whose member is not the member of the membership `id` it names: another
    /// space's membership is never reachable, even from the same Host (SEC-025).
    pub(super) fn member_of(&self, id: &[u8; 16], member: &Member) -> Result<(), Refusal> {
        match self.store.membership(id) {
            Some(held)
                if held.role == Role::Coordinator && !member.is_party(&held.request.member) =>
            {
                Err(refusal(
                    codes::common::FORBIDDEN,
                    "the membership is another space's: a session reaches only its own",
                ))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn coordinator(&self) -> Coordinator<'_> {
        Coordinator {
            identity: &self.identity,
            rings: self.keys.rings(),
        }
    }

    fn enroll(
        &self,
        session: &Session,
        peer: &Verified,
        presentation: &[u8],
        bytes: &[u8],
    ) -> Result<Vec<u8>, Refusal> {
        let request =
            EnrollRequest::decode(bytes).map_err(|error| of(MembershipError::Invalid(error.0)))?;
        let member = registration_of(session)?;
        let now = self.time.now_secs();
        let enrolling = Enrolling {
            member,
            space: &self.space,
            peer,
            presentation,
            declared_assurance: session.declared_assurance,
        };
        let coordinator = self.coordinator();
        let plan = self
            .store
            .check_join(&coordinator, &enrolling, &request, now)
            .map_err(of)?;
        let made: Vec<_> = plan
            .new
            .iter()
            .map(|(pending, _)| pending.clone())
            .collect();
        if !made.is_empty() {
            let outcome = self
                .mutations
                .run(
                    Begin {
                        domain: DOMAIN,
                        operation: ENROLL,
                        action: AUDIT_ENROLLED,
                        initiator: Initiator::of(&session.principal),
                        request: None,
                        target: Some(Uuid::from_bytes(made[0].membership_id).to_string()),
                    },
                    |applying| {
                        standing(session)?;
                        self.store.enroll(applying, &made, now).map_err(failure)?;
                        Ok(Applied {
                            revision: 1,
                            target: Some(Uuid::from_bytes(made[0].membership_id).to_string()),
                            value: (),
                        })
                    },
                )
                .map_err(engine)?;
            if !matches!(outcome, Outcome::Applied(())) {
                return Err(refusal(
                    codes::common::UNAVAILABLE,
                    "the enrollment answered without applying",
                ));
            }
        }
        let mut joined = plan.held;
        for (pending, at_once) in &plan.new {
            // Where the member says it is reached, labelled member-reported (iteration 05, C8).
            self.store
                .note_endpoints(&pending.membership_id, request.endpoints.as_ref(), now);
            let status = if *at_once {
                self.approve_at_once(session, &coordinator, pending, now)
            } else {
                Status::Pending
            };
            joined.push(Joined {
                membership_id: pending.membership_id,
                grant_id: pending.grant_id,
                status,
                selector: pending.selector.clone(),
                tasks: pending.tasks.clone(),
            });
        }
        EnrollAnswer {
            joined,
            coordinator: coordinator
                .party(self.space.identifier(), *self.space.plane_id().as_bytes()),
        }
        .encode()
        .map_err(|error| refusal(codes::common::UNAVAILABLE, error.0))
    }

    /// Approves `pending` at once inside its automatic grant, as an approval with nothing offered
    /// would: a task whose controls want evidence or an operator's approval leaves it `pending`,
    /// for an operator, and so does any refusal. Answers the status it ends in.
    fn approve_at_once(
        &self,
        session: &Session,
        coordinator: &Coordinator<'_>,
        pending: &Pending,
        now: u64,
    ) -> Status {
        let id = pending.membership_id;
        let principal = session.principal.to_string();
        let offered = Offered {
            appraisal: &self.tasks.appraisal,
            approvals: &[],
            evidence: &[],
            principal: &principal,
            issuer: session.principal.issuer(),
        };
        let approved = self.mutations.run(
            Begin {
                domain: DOMAIN,
                operation: APPROVE,
                action: AUDIT_APPROVED,
                initiator: Initiator::of(&session.principal),
                request: None,
                target: Some(Uuid::from_bytes(id).to_string()),
            },
            |applying| {
                standing(session)?;
                let (manifest, ..) = self
                    .store
                    .check_approve(
                        coordinator,
                        &self.contracts,
                        &id,
                        None,
                        None,
                        &offered,
                        Some(1),
                        now,
                    )
                    .map_err(failure)?;
                self.store
                    .approve(applying, coordinator, &manifest, now)
                    .map_err(failure)?;
                Ok(Applied {
                    revision: 2,
                    target: Some(Uuid::from_bytes(id).to_string()),
                    value: (),
                })
            },
        );
        match approved {
            Ok(Outcome::Applied(())) => Status::Active,
            Ok(_) => Status::Pending,
            Err(error) => {
                tracing::info!(
                    event.name = "host.membership.approval_awaited",
                    component = "host",
                    membership = %Uuid::from_bytes(id),
                    reason = %error,
                    "a join inside an automatic grant waits for an operator's approval"
                );
                Status::Pending
            }
        }
    }

    fn membership(&self, session: &Session, bytes: &[u8]) -> Result<Vec<u8>, Refusal> {
        let request = MembershipRequest::decode(bytes)
            .map_err(|error| of(MembershipError::Invalid(error.0)))?;
        // The session named the membership; the request may not name another.
        if session.membership_id.as_deref()
            != Some(Uuid::from_bytes(request.membership_id).to_string().as_str())
        {
            return Err(refusal(
                codes::host::MEMBERSHIP_UNKNOWN,
                "the request names another membership than the session",
            ));
        }
        let id = request.membership_id;
        let member = registration_of(session)?;
        self.member_of(&id, member)?;
        let coordinator = self.coordinator();
        // Only the member of the membership reaches it.
        self.store
            .answer(&coordinator, &id, member, None, None)
            .map_err(of)?;
        if request.action == Action::Revoke {
            let held = self
                .store
                .membership(&id)
                .ok_or_else(|| of(MembershipError::Unknown("no such membership".to_owned())))?;
            // A membership that already ended answers the manifest that ended it; a pending one
            // ends by a rejection, a genesis; any other by its revoked successor.
            if !held.status.is_terminal() {
                let to = if held.status == Status::Pending {
                    Status::Rejected
                } else {
                    Status::Revoked
                };
                let now = self.time.now_secs();
                let next = self
                    .store
                    .check_successor(&coordinator, &id, to, None, now)
                    .map_err(of)?;
                self.mutations
                    .run(
                        Begin {
                            domain: DOMAIN,
                            operation: REVOKE_PEER,
                            action: AUDIT_REVOKED,
                            initiator: Initiator::of(&session.principal),
                            request: None,
                            target: Some(Uuid::from_bytes(id).to_string()),
                        },
                        |applying| {
                            standing(session)?;
                            if next.epoch == 1 {
                                self.store.approve(applying, &coordinator, &next, now)
                            } else {
                                self.store.transition(applying, &coordinator, &next, now)
                            }
                            .map_err(failure)?;
                            Ok(Applied {
                                revision: self
                                    .store
                                    .membership(&id)
                                    .map_or(0, |held| held.revision),
                                target: Some(Uuid::from_bytes(id).to_string()),
                                value: (),
                            })
                        },
                    )
                    .map_err(engine)?;
            }
        }
        let answer = self
            .store
            .answer(
                &coordinator,
                &id,
                member,
                request.held_epoch,
                request.authority.as_ref(),
            )
            .map_err(of)?;
        // Where the member says it is reached now (iteration 05, C8): answered, so the member's.
        self.store
            .note_endpoints(&id, request.endpoints.as_ref(), self.time.now_secs());
        answer
            .encode()
            .map_err(|error| refusal(codes::common::UNAVAILABLE, error.0))
    }
}

impl Service for Coordinating {
    fn established(&self, session: &Session) -> Result<(), Refusal> {
        let (Some(named), Some(member)) = (
            session.membership_id.as_deref(),
            session.registration.as_ref(),
        ) else {
            return Ok(());
        };
        let Some((id, _)) = self
            .store
            .memberships()
            .into_iter()
            .find(|(id, _)| Uuid::from_bytes(*id).to_string() == named)
        else {
            return Ok(());
        };
        self.store
            .satisfy_verification(&id, member)
            .map(|_| ())
            .map_err(of)
    }

    fn serve(
        &self,
        session: &Session,
        peer: &Verified,
        presentation: &[u8],
        _exporter: &[u8; EXPORTER_BYTES],
        request: &[u8],
    ) -> Result<Vec<u8>, Refusal> {
        // A reset retired this identity: a session established before it serves nothing more.
        if self.identity.is_retired() {
            return Err(refusal(
                codes::common::UNAVAILABLE,
                "this Host's identity was reset",
            ));
        }
        match session.operation {
            Operation::Enroll => self.enroll(session, peer, presentation, request),
            Operation::Membership => self.membership(session, request),
            // A task session is opened by its lease request, never served as one request; a
            // `prove` serves nothing.
            Operation::Task | Operation::Prove => Err(refusal(
                codes::common::INVALID_ARGUMENT,
                "a task session opens with its lease request",
            )),
        }
    }

    fn open_task(
        &self,
        session: &Session,
        peer: &Verified,
        exporter: &[u8; EXPORTER_BYTES],
        request: &[u8],
    ) -> Result<(Vec<u8>, Box<dyn crate::session::TaskSession>), Refusal> {
        if self.identity.is_retired() {
            return Err(refusal(
                codes::common::UNAVAILABLE,
                "this Host's identity was reset",
            ));
        }
        // A reset under way takes no task session before it asks its coordinators (WP-4.9). A
        // session that passed this check as the fence landed is one opened just before the run:
        // the revocation ends it at its next frame.
        // On a store instances share, a reset another instance runs fences this one too (X171);
        // a store that cannot say is a session not opened.
        if self.store.fenced_anywhere().unwrap_or(true) {
            return Err(refusal(
                codes::common::UNAVAILABLE,
                "an identity reset is under way on this Host",
            ));
        }
        self.open_lease(session, peer, exporter, request)
    }
}

/// Whether `declared` meets `floor`.
pub fn meets(declared: AssuranceProfile, floor: AssuranceProfile) -> bool {
    super::rank(declared) >= super::rank(floor)
}

impl Coordinating {
    /// Runs one store change of `id` as an operation of the membership domain.
    pub(super) fn change(
        &self,
        operation: &'static str,
        action: &'static str,
        initiator: Initiator,
        id: &[u8; 16],
        mut apply: impl FnMut(&crate::operations::mutation::Applying<'_>) -> Result<(), MembershipError>,
    ) -> Result<(), MembershipError> {
        let target = Uuid::from_bytes(*id).to_string();
        let outcome = self
            .mutations
            .run(
                Begin {
                    domain: DOMAIN,
                    operation,
                    action,
                    initiator,
                    request: None,
                    target: Some(target.clone()),
                },
                |applying| {
                    apply(applying).map_err(|error| {
                        if error.is_indeterminate() {
                            Failure::Indeterminate(error)
                        } else {
                            Failure::Refused(error)
                        }
                    })?;
                    Ok(Applied {
                        revision: self.store.membership(id).map_or(0, |held| held.revision),
                        target: Some(target.clone()),
                        value: (),
                    })
                },
            )
            .map_err(|error| match error {
                MutationError::Refused(error) => error,
                other => MembershipError::Storage(other.to_string()),
            })?;
        match outcome {
            Outcome::Applied(()) => Ok(()),
            _ => Err(MembershipError::Storage(format!(
                "`{operation}` answered without applying"
            ))),
        }
    }
}
