// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The member's side (WP-4.1; `req1-iam-community.md` Memberships): every session is the member's
//! to open, so a join, a sync of the manifest and a revocation asked of the coordinator all go
//! through a [`Connector`] the server composes: TLS 1.3 to the Control Plane's Peer API, the
//! member space's credential as client certificate and its token toward the Control Plane, the
//! server and the first-contact proof checked as [`crate::session::check_proved`] says. Nothing is
//! pinned: the coordinator Host the proof bound to the Control Plane's identifier is checked
//! against the membership it acts for.
//!
//! ```text
//! join    ─▶ session `enroll` ─▶ answer {membership_id, pending, coordinator}
//!         ─▶ `members.join`: the token never kept
//! sync    ─▶ session `membership` {fetch, held_epoch} ─▶ manifests verified in order
//!         ─▶ `members.sync`: one transaction per manifest accepted
//! revoke  ─▶ session `membership` {revoke} ─▶ the successor in status `revoked`, the receipt
//! task    ─▶ session `task` (membership and task in the hello) ─▶ lease request {epoch, boot id}
//!         ─▶ the lease verified under the operations key the session's proof presented, bound
//!            to the connection, kept
//!         ─▶ task messages on the same connection, each naming the lease's epoch (WP-4.3)
//! ```

use permguard_core::BoxFuture;
use permguard_core::assurance::AssuranceProfile;

use super::contracts::Contracts;
use super::record::{
    Action, EnrollAnswer, EnrollRequest, Lease, LeaseAnswer, LeaseRequest, MembershipAnswer,
    MembershipRequest, MessageKind, Pending, ProgressAnswer, Role, SpaceRef, Status, TaskAnswer,
    TaskMessage, TaskProgress, WatchEvent, WatchRequest, channel_binding,
};
use super::{
    AUDIT_JOINED, AUDIT_REANCHORED, AUDIT_SYNCED, DOMAIN, Held, JOIN, MembershipError, SYNC, Store,
};
use crate::identity::Identity;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};
use crate::refusal::Refusal;
use crate::session::record::Operation;
use crate::spaces::Space;
use crate::time::TimeGuard;
use permguard_core::identifier::{HostId, PermguardId, Uuid};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::published::Verified;

/// The progress state of a stream an incomplete drain left behind (WP-5.8).
pub const UNSHIPPED: &str = "unshipped";
/// The progress state of a stream whose drain mark went: its tail is shipped (WP-5.8).
pub const SHIPPED: &str = "shipped";

/// The progress reports this process sent: the coordinator numbers them per incarnation.
static REPORT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The next progress report's number in this incarnation, shared by every task this process
/// reports on (WP-7.2d).
pub(crate) fn next_report_seq() -> u64 {
    REPORT_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

pub mod import;

/// The coordinator a member reaches: where, which Control Plane must answer there, and whose
/// token the session carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The Control Plane's Peer API, `https://<host>:<port>`.
    pub address: String,
    /// The Control Plane, `control.identifier`: what the server's credential and its
    /// first-contact proof must name.
    pub identifier: PermguardId,
    /// The member's space, whose token and credential the session carries; `None` for the Host's
    /// own, only for `prove`.
    pub space: Option<PlaneId>,
    /// The coordinator Host the membership names, for its endpoints only: never what proves who
    /// answers.
    pub coordinator: Option<HostId>,
}

/// Builds the one request of a session from the coordinator Host the session proved and the
/// connection's exporter: an enrollment's token proof is bound to both.
pub type Build = Box<dyn FnOnce(&Verified, &[u8; 32]) -> Result<Vec<u8>, Refusal> + Send>;

/// One exchange: a session of `operation` naming `membership_id`, carrying the request `build`
/// makes.
pub struct Exchange {
    pub operation: Operation,
    pub membership_id: Option<[u8; 16]>,
    pub build: Build,
}

/// What an exchange answered: the coordinator Host the session's proof bound to the target's
/// identifier, and its answer.
pub struct Exchanged {
    pub peer: Verified,
    /// The coordinator's key sets the proof presented, bound to `peer`.
    pub rings: crate::session::ProvedRings,
    pub answer: Vec<u8>,
}

/// The first frame of a task session: the lease request `build` makes, on a session naming the
/// membership and the task.
pub struct TaskOpen {
    pub membership_id: [u8; 16],
    pub task_id: String,
    pub build: Build,
}

/// An open task session: the coordinator Host the session's proof bound to the target's
/// identifier, the connection's exporter, the lease answer, and the connection itself for the
/// messages that follow.
pub struct TaskOpened {
    pub peer: Verified,
    /// The coordinator's key sets the proof presented, bound to `peer`.
    pub rings: crate::session::ProvedRings,
    pub exporter: [u8; 32],
    pub answer: Vec<u8>,
    pub channel: Box<dyn TaskChannel>,
}

/// The Control Plane that answered a `prove` session: the identifier its proof named, and the Host
/// identity the proof bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedPeer {
    pub identifier: PermguardId,
    pub host_id: HostId,
    pub epoch: u64,
    /// The current epoch's key fingerprint.
    pub fingerprint: String,
    /// The epoch-1 key's fingerprint.
    pub first_fingerprint: String,
}

/// The connection of an open task session: one message, one answer, in order; closed when
/// dropped.
pub trait TaskChannel: Send {
    fn exchange(&mut self, message: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, Refusal>>;

    /// The next frame the coordinator sends unasked, on a session that became a watch (WP-4.4):
    /// a refusal when it ends the watch or sends nothing within the transport's bound.
    fn receive(&mut self) -> BoxFuture<'_, Result<Vec<u8>, Refusal>>;
}

/// Opens one session to a coordinator, sends one request, reads one answer.
pub trait Connector: Send + Sync {
    /// Opens a `prove` session to `target`, checks the coordinator's proof, then closes it
    /// without sending a request.
    fn prove(&self, target: Target) -> BoxFuture<'_, Result<ProvedPeer, Refusal>>;

    /// Opens a session of `exchange`'s operation, sends its one request, reads one answer.
    fn exchange(
        &self,
        target: Target,
        exchange: Exchange,
    ) -> BoxFuture<'_, Result<Exchanged, Refusal>>;

    /// Opens a task session and sends its lease request (WP-4.3): the session stays open.
    fn open_task(
        &self,
        target: Target,
        open: TaskOpen,
    ) -> BoxFuture<'_, Result<TaskOpened, Refusal>>;
}

/// Where a member's task stands (owner decision of 2026-10-10): what the task handlers (WP-4.4)
/// consult before a remote action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// No lease was ever held for the task.
    Unleased,
    /// The lease runs until `expires_at`.
    Live { expires_at: u64 },
    /// The lease expired; local work continues, no new remote action without a new lease, until
    /// `until`.
    Grace { until: u64 },
    /// Beyond the offline grace: no new remote action.
    Offline,
}

/// Where a leased task stands by time alone, as an operator reads it (BUG-0437).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Its lease runs.
    Live,
    /// Its lease expired and the offline grace runs: what it mirrors is still served.
    Grace,
    /// Past its lease and its offline grace: what it mirrors is not served until a lease.
    Offline,
}

impl Standing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Grace => "grace",
            Self::Offline => "offline",
        }
    }
}

/// The bounds of the last lease a member kept for one task (BUG-0437), Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseBounds {
    /// When the lease expires.
    pub expires_at: u64,
    /// When the offline grace the manifest in force signs ends, counted from the lease's issue.
    pub grace_until: u64,
}

impl LeaseBounds {
    /// Where the task stands at `now`: `live` before its lease expires, `offline` once both the
    /// lease and the grace have run out, `grace` in between.
    pub fn standing(&self, now: u64) -> Standing {
        if now < self.expires_at {
            Standing::Live
        } else if now < self.grace_until {
            Standing::Grace
        } else {
            Standing::Offline
        }
    }
}

/// An open task session, as the member holds it.
pub struct MemberTask {
    pub lease: Lease,
    channel: Box<dyn TaskChannel>,
    /// The coordinator as the session proved it.
    peer: permguard_host_core::published::Verified,
    /// The coordinator's key sets the session's proof presented: what its leases, its head
    /// statements, its checkpoints and its zone keys verify under.
    rings: crate::session::ProvedRings,
    /// The request id of the watch this session became (WP-4.4).
    watch: Option<String>,
}

impl MemberTask {
    /// The coordinator as the session proved it.
    pub fn peer(&self) -> &permguard_host_core::published::Verified {
        &self.peer
    }

    /// The coordinator's key sets the session's proof presented, bound to [`MemberTask::peer`].
    pub fn rings(&self) -> &crate::session::ProvedRings {
        &self.rings
    }

    /// The session's connection, for tests that send what a member never would.
    #[cfg(test)]
    pub(crate) fn channel_for_tests(&mut self) -> &mut dyn TaskChannel {
        self.channel.as_mut()
    }

    /// Sends one message under the lease's epoch: the handler's answer, or the coordinator's
    /// refusal.
    pub async fn send(
        &mut self,
        request_id: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, MembershipError> {
        self.exchange(MessageKind::Handler, request_id, body).await
    }

    /// Reports `progress` for this session's task (WP-4.4): the coordinator keeps it, exactly, with
    /// the time it arrived, and answers both.
    pub async fn report(
        &mut self,
        progress: &TaskProgress,
    ) -> Result<ProgressAnswer, MembershipError> {
        let request_id = format!("progress-{}", progress.report_seq);
        let answer = self
            .exchange(MessageKind::Progress, &request_id, progress.encode()?)
            .await?;
        Ok(ProgressAnswer::decode(&answer)?)
    }

    /// Turns this session into a watch from `positions`, the counter held per key (WP-4.4): the
    /// coordinator answers at once, then sends hints and heartbeats, read with
    /// [`MemberTask::next_event`]. The session takes no other message.
    pub async fn watch(&mut self, positions: Vec<(String, u64)>) -> Result<(), MembershipError> {
        let request_id = "watch".to_owned();
        let answer = self
            .exchange(
                MessageKind::Watch,
                &request_id,
                WatchRequest { positions }.encode()?,
            )
            .await?;
        WatchEvent::decode(&answer)?;
        self.watch = Some(request_id);
        Ok(())
    }

    /// The next event of this session's watch: hints, or none for a heartbeat.
    pub async fn next_event(&mut self) -> Result<WatchEvent, MembershipError> {
        let Some(request_id) = self.watch.clone() else {
            return Err(MembershipError::Invalid(
                "this session is not a watch".to_owned(),
            ));
        };
        let frame = self.channel.receive().await.map_err(remote)?;
        let answer = TaskAnswer::decode(&frame)?;
        if answer.request_id != request_id {
            return Err(MembershipError::Unverified(
                "the event names another request".to_owned(),
            ));
        }
        Ok(WatchEvent::decode(&answer.body)?)
    }

    async fn exchange(
        &mut self,
        kind: MessageKind,
        request_id: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, MembershipError> {
        let message = TaskMessage {
            membership_id: self.lease.membership_id,
            task_id: self.lease.task_id.clone(),
            epoch: self.lease.epoch,
            request_id: request_id.to_owned(),
            body,
            kind,
        }
        .encode()?;
        let answer = self.channel.exchange(message).await.map_err(remote)?;
        let answer = TaskAnswer::decode(&answer)?;
        if answer.request_id != request_id {
            return Err(MembershipError::Unverified(
                "the answer names another request".to_owned(),
            ));
        }
        Ok(answer.body)
    }
}

/// The member's memberships, and what reaching their coordinators takes.
/// The answers that end a session for the membership's state, after which the member syncs the
/// membership before it opens another (`1-architecture/3`, Sessions, leases and fencing).
const SESSION_ENDED_BY_STATE: [&str; 5] = [
    permguard_core::codes::host::MEMBERSHIP_TRANSITION_REFUSED,
    permguard_core::codes::host::MEMBERSHIP_HELD,
    permguard_core::codes::host::MEMBERSHIP_UNKNOWN,
    permguard_core::codes::host::EPOCH_STALE,
    permguard_core::codes::host::EPOCH_UNKNOWN,
];

/// What one shipping round did (iteration 04, `1-architecture/6` Shipping).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShipRound {
    /// The batches the coordinators answered.
    pub shipped: usize,
    /// The batches refused `ledger_not_held`, whose runs were dropped: never sent again.
    pub dropped: usize,
    /// Something due was left: a bucket empty, a deferral, a session that failed, a stream in
    /// another round's hands. The shipper comes back soon rather than at the next wake.
    pub behind: bool,
    /// The shortest wait until a task's bucket has a token, when one is empty.
    pub retry_after: Option<std::time::Duration>,
}

/// What one stream's turn in a round did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct StreamRound {
    shipped: usize,
    dropped: usize,
    behind: bool,
}

pub struct Member<'a> {
    /// The space whose side this is: a Data Plane's, which follows its Control Plane.
    pub space: &'a Space,
    pub store: &'a Store,
    pub mutations: &'a dyn crate::operations::mutation::Engine,
    pub identity: &'a Identity,
    pub contracts: &'a Contracts,
    pub connector: &'a dyn Connector,
    pub declared_assurance: AssuranceProfile,
    pub time: &'a TimeGuard,
    /// The streams this Host ships, as its ship tasks deliver them (WP-5.4); without an engine
    /// it ships none.
    pub shipping: Option<&'a dyn crate::composition::StreamShipping>,
}

/// The action a run dropped on `ledger_not_held` is recorded under, in the Host's trail.
pub const AUDIT_STREAM_DROPPED: &str = "host.stream.dropped";

/// Records `AUDIT_STREAM_DROPPED` for the run `run` of `resource`, dropped through `through` under
/// the task `task_id` of `membership_id`; a record refused is logged.
pub(crate) fn record_dropped(
    mutations: &dyn crate::operations::mutation::Engine,
    membership_id: &[u8; 16],
    task_id: &str,
    resource: &str,
    run: &str,
    through: u64,
) {
    use permguard_core::{AuditEvent, AuditOutcome, Fact, Subject};

    let target = Uuid::from_bytes(*membership_id).to_string();
    let facts = [
        ("task", Fact::Text(task_id)),
        ("stream", Fact::Text(resource)),
        ("run", Fact::Text(run)),
        ("through", Fact::Uint(through)),
    ];
    let event = AuditEvent::new(AUDIT_STREAM_DROPPED, Subject::System("host"))
        .on(&target)
        .with_outcome(AuditOutcome::Ok)
        .with_facts(&facts);
    if let Err(error) = mutations.project(&event) {
        tracing::error!(
            event.name = "host.stream.drop_unrecorded",
            component = "host",
            error = %error,
            "a dropped run could not be recorded in the Host's trail"
        );
    }
}

fn remote(refusal: Refusal) -> MembershipError {
    MembershipError::Remote {
        code: refusal.code.to_owned(),
        reason: refusal.reason,
    }
}

fn failure(error: MembershipError) -> Failure<MembershipError> {
    if error.is_indeterminate() {
        Failure::Indeterminate(error)
    } else {
        Failure::Refused(error)
    }
}

fn engine(error: MutationError<MembershipError>) -> MembershipError {
    match error {
        MutationError::Refused(error) => error,
        other => MembershipError::Storage(other.to_string()),
    }
}

impl Member<'_> {
    /// This space as a membership's member: its identifier and plane id, on this Host at its
    /// identity's epoch now.
    fn party(&self) -> SpaceRef {
        SpaceRef {
            identifier: self.space.identifier().clone(),
            host_id: self.identity.host_id(),
            plane_id: *self.space.plane_id().as_bytes(),
            epoch: self.identity.epoch(),
            fingerprint: self.identity.first_fingerprint().to_owned(),
        }
    }

    /// The coordinator the membership `held` names: the party of the manifest held, else of its
    /// request.
    fn named_coordinator(held: &Held) -> SpaceRef {
        held.manifest
            .as_ref()
            .map_or(&held.request.coordinator, |(manifest, ..)| {
                &manifest.coordinator
            })
            .clone()
    }

    /// Refuses `peer`, the coordinator Host a session's proof bound to the Control Plane `named`
    /// is, unless it is that coordinator: its Host and first fingerprint, at an epoch never below
    /// the one named. Another one is a coordinator whose identity was reset, or another Host
    /// altogether (BUG-0164). Checked before anything is sent on the session.
    fn proved_coordinator(named: &SpaceRef, peer: &Verified) -> Result<(), Refusal> {
        if peer.host_id != named.host_id
            || peer.first_fingerprint() != named.fingerprint
            || peer.epoch < named.epoch
        {
            return Err(Refusal {
                code: permguard_core::codes::host::SESSION_REFUSED,
                reason: format!(
                    "{}: `{}` proved the Host {} at epoch {}, the membership names {} at epoch {}",
                    crate::session::ANOTHER_HOST,
                    named.identifier,
                    peer.host_id.hyphenated(),
                    peer.epoch,
                    named.host_id.hyphenated(),
                    named.epoch
                ),
            });
        }
        Ok(())
    }

    /// What this space checks before it joins `coordinator` (Memberships, Uniqueness): a
    /// Control Plane's space follows none, and a space follows one Control Plane, the one its
    /// configuration names. Another space of a Host that runs a Control Plane follows the one it
    /// names, that one included (CL Memberships, D-606).
    pub fn may_join(&self, coordinator: &PermguardId) -> Result<(), MembershipError> {
        if self.space.kind() == permguard_core::identifier::Kind::ControlPlane {
            return Err(MembershipError::MembershipConflict(
                "this space runs a Control Plane: a Control Plane's space follows no Control Plane"
                    .to_owned(),
            ));
        }
        if let Some((id, other)) = self
            .store
            .follows_another(coordinator, self.space.plane_id().as_bytes())
        {
            return Err(MembershipError::MembershipConflict(format!(
                "this space is the member of the membership {} of the Control Plane {other}: a \
                 space follows one Control Plane",
                Uuid::from_bytes(id)
            )));
        }
        Ok(())
    }

    /// Joins `coordinator`, the Control Plane this space follows (Memberships, step 2): enrolls
    /// on a session carrying the space's token, then records `pending` every membership the
    /// coordinator answers that this side does not hold yet, one under each grant that admits
    /// the space. A join made again records only what is new: a grant made since, or an answer
    /// an earlier attempt lost. Answers every membership the coordinator named.
    pub async fn join(
        &self,
        initiator: Initiator,
        coordinator: Target,
    ) -> Result<Vec<Held>, MembershipError> {
        self.may_join(&coordinator.identifier)?;
        let me = self.party();
        let request = EnrollRequest {
            member: me.clone(),
            capabilities: self.contracts.taken(),
            authority: self.store.authority(),
            endpoints: Some(self.store.endpoints()),
        };
        let build: super::member::Build = Box::new(move |_, _| {
            request.encode().map_err(|error| Refusal {
                code: permguard_core::codes::common::INVALID_ARGUMENT,
                reason: error.0,
            })
        });
        // The session carries this space's token, whatever the target named.
        let target = Target {
            space: Some(self.space.plane_id()),
            ..coordinator.clone()
        };
        let exchanged = self
            .connector
            .exchange(
                target,
                Exchange {
                    operation: Operation::Enroll,
                    membership_id: None,
                    build,
                },
            )
            .await
            .map_err(remote)?;
        let answer = EnrollAnswer::decode(&exchanged.answer)?;
        // A join has no membership yet: the coordinator is whichever Host proved the Control Plane
        // the space follows, and the party it records is that Host in that Control Plane's space.
        if answer.coordinator.identifier != coordinator.identifier
            || answer.coordinator.host_id != exchanged.peer.host_id
            || answer.coordinator.epoch != exchanged.peer.epoch
            || answer.coordinator.fingerprint != exchanged.peer.first_fingerprint()
        {
            return Err(MembershipError::Unverified(
                "the coordinator answered another party than the Control Plane and Host the \
                 session proved"
                    .to_owned(),
            ));
        }
        let now = self.time.now_secs();
        let mut held = Vec::new();
        let mut refused = None;
        for joined in answer.joined {
            let id = joined.membership_id;
            if let Some(known) = self.store.membership(&id) {
                held.push(known);
                continue;
            }
            let pending = Pending {
                membership_id: id,
                grant_id: joined.grant_id,
                coordinator: answer.coordinator.clone(),
                member: me.clone(),
                selector: joined.selector,
                tasks: joined.tasks,
                member_assurance: self.declared_assurance,
                requested_at: now,
                coordinator_address: Some(coordinator.address.clone()),
                identity: None,
                capabilities: self.contracts.taken(),
                name: None,
                groups: None,
                // The coordinator's pair, as its answers to this membership name it.
                authority: None,
            };
            match self.record_joined(initiator.clone(), &pending, now) {
                Ok(recorded) => held.push(recorded),
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.membership.join_unrecorded",
                        component = "host",
                        membership = %Uuid::from_bytes(id),
                        reason = %error,
                        "the coordinator made a membership this space does not take"
                    );
                    refused.get_or_insert(error);
                }
            }
        }
        match refused {
            Some(error) if held.is_empty() => Err(error),
            _ => Ok(held),
        }
    }

    /// Records `pending` as this side's copy of a membership its coordinator made.
    fn record_joined(
        &self,
        initiator: Initiator,
        pending: &Pending,
        now: u64,
    ) -> Result<Held, MembershipError> {
        let id = pending.membership_id;
        let outcome = self
            .mutations
            .run(
                Begin {
                    domain: DOMAIN,
                    operation: JOIN,
                    action: AUDIT_JOINED,
                    initiator,
                    request: None,
                    target: Some(Uuid::from_bytes(id).to_string()),
                },
                |applying| {
                    self.store.join(applying, pending, now).map_err(failure)?;
                    Ok(Applied {
                        revision: 1,
                        target: Some(Uuid::from_bytes(id).to_string()),
                        value: (),
                    })
                },
            )
            .map_err(engine)?;
        if !matches!(outcome, Outcome::Applied(())) {
            return Err(MembershipError::Storage(
                "the join answered without applying".to_owned(),
            ));
        }
        self.store
            .membership(&id)
            .ok_or_else(|| MembershipError::Storage("the joined membership is not held".to_owned()))
    }

    /// Where the membership `held` reaches its coordinator: the Control Plane it names, with the
    /// token of the member space it names.
    fn target(held: &Held) -> Result<Target, MembershipError> {
        Ok(Target {
            address: held.request.coordinator_address.clone().ok_or_else(|| {
                MembershipError::Invalid("the membership names no coordinator address".to_owned())
            })?,
            identifier: held.request.coordinator.identifier.clone(),
            space: Some(PlaneId::from_bytes(held.request.member.plane_id)),
            coordinator: Some(held.request.coordinator.host_id),
        })
    }

    /// Asks the coordinator for `action` on `id` and records every manifest it answers, each the
    /// exact successor of the one before.
    async fn ask(
        &self,
        initiator: Initiator,
        id: &[u8; 16],
        action: Action,
    ) -> Result<Held, MembershipError> {
        let held = self.store.membership(id).ok_or_else(|| {
            MembershipError::Unknown(format!("no membership `{}`", Uuid::from_bytes(*id)))
        })?;
        if held.role != Role::Member {
            return Err(MembershipError::Unknown(
                "this Host is the coordinator of that membership".to_owned(),
            ));
        }
        // This Host's pair and where it is reached, compared and noted by the coordinator
        // (iteration 05, decisions C7 and C8).
        let request = MembershipRequest {
            action,
            membership_id: *id,
            held_epoch: Some(held.epoch()),
            authority: self.store.authority(),
            endpoints: Some(self.store.endpoints()),
        }
        .encode()?;
        let exchanged = self
            .connector
            .exchange(
                Self::target(&held)?,
                Exchange {
                    operation: Operation::Membership,
                    membership_id: Some(*id),
                    build: {
                        let named = Self::named_coordinator(&held);
                        Box::new(move |peer, _| {
                            Self::proved_coordinator(&named, peer)?;
                            Ok(request)
                        })
                    },
                },
            )
            .await
            .map_err(remote)?;
        let answer = MembershipAnswer::decode(&exchanged.answer)?;
        let now = self.time.now_secs();
        let accepted = self.store.check_sync(id, &exchanged.peer, &answer, now)?;
        // The coordinator's pair now, compared at every pass: a difference stops no task.
        self.store.note_authority(id, answer.authority.as_ref());
        for (manifest, envelope, digest) in accepted {
            // A restored coordinator's re-anchor is a break in the chain this Host held: said at
            // WARN and recorded as such (BUG-0199).
            let reanchored = manifest.restore.is_some();
            if reanchored {
                tracing::warn!(
                    event.name = "host.membership.reanchored",
                    component = "host",
                    membership_id = %Uuid::from_bytes(*id),
                    epoch = manifest.epoch,
                    "the coordinator was restored from a snapshot and re-anchored this \
                     membership's chain: this Host adopts its manifest in place of the one it held"
                );
            }
            let outcome = self
                .mutations
                .run(
                    Begin {
                        domain: DOMAIN,
                        operation: SYNC,
                        action: if reanchored {
                            AUDIT_REANCHORED
                        } else {
                            AUDIT_SYNCED
                        },
                        initiator: initiator.clone(),
                        request: None,
                        target: Some(Uuid::from_bytes(*id).to_string()),
                    },
                    |applying| {
                        self.store
                            .accept(applying, &manifest, &envelope, &digest, now)
                            .map_err(failure)?;
                        Ok(Applied {
                            revision: self.store.membership(id).map_or(0, |held| held.revision),
                            target: Some(Uuid::from_bytes(*id).to_string()),
                            value: (),
                        })
                    },
                )
                .map_err(engine)?;
            if !matches!(outcome, Outcome::Applied(())) {
                return Err(MembershipError::Storage(
                    "a manifest answered without applying".to_owned(),
                ));
            }
        }
        self.subscribe_shipping();
        // The receipt of a revocation is the coordinator's manifest that ended the membership:
        // revoked, or rejected while it was pending, or expired.
        if action == Action::Revoke
            && !self
                .store
                .membership(id)
                .is_some_and(|held| held.status.is_terminal() && held.status != Status::Orphaned)
        {
            return Err(MembershipError::Remote {
                code: permguard_core::codes::host::IDENTITY_RESET_INCOMPLETE.to_owned(),
                reason: "the coordinator answered no revoked manifest".to_owned(),
            });
        }
        self.store
            .membership(id)
            .ok_or_else(|| MembershipError::Storage("the membership is no longer held".to_owned()))
    }

    /// Fetches and records the coordinator's manifests since the one held.
    pub async fn sync(&self, initiator: Initiator, id: &[u8; 16]) -> Result<Held, MembershipError> {
        self.ask(initiator, id, Action::Fetch).await
    }

    /// Fetches the manifests of every membership this Host holds as a member that the coordinator
    /// may still move, pending, active or suspended: the server's periodic pass (BUG-0152). A
    /// revocation, a suspension or a resumption on the coordinator is adopted here within one
    /// pass, with no operator action on the member. Answers how many moved; one that fails is
    /// logged and tried again at the next pass.
    pub async fn sync_due(&self, initiator: Initiator) -> usize {
        let mut moved = 0;
        for (id, held) in self.store.memberships() {
            if held.role != super::record::Role::Member
                || !matches!(
                    held.status,
                    super::record::Status::Pending
                        | super::record::Status::Active
                        | super::record::Status::Suspended
                )
            {
                continue;
            }
            match self.sync(initiator.clone(), &id).await {
                Ok(synced) if synced.status != held.status || synced.epoch() != held.epoch() => {
                    tracing::info!(
                        event.name = "host.membership.synced",
                        component = "host",
                        membership_id = %Uuid::from_bytes(id),
                        status = %synced.status.as_str(),
                        "the coordinator moved this membership, and this Host adopted it"
                    );
                    self.store.note_coordinator_changed(&id, false);
                    moved += 1;
                }
                Ok(_) => self.store.note_coordinator_changed(&id, false),
                // A coordinator whose identity was reset answers as another Host: said at WARN,
                // with the way out, and on the Host's health while it ships for it (BUG-0164).
                Err(error) if crate::api::members::coordinator_changed(&error.to_string()) => {
                    self.store.note_coordinator_changed(&id, true);
                    tracing::warn!(
                        event.name = "host.membership.coordinator_changed",
                        component = "host",
                        membership_id = %Uuid::from_bytes(id),
                        error = %error,
                        "the coordinator at the pinned address answers as another Host: if its \
                         identity was reset, end this membership here with `host --host \
                         <identifier> members revoke plan` and `revoke run`"
                    );
                }
                Err(error) => tracing::debug!(
                    event.name = "host.membership.sync_failed",
                    component = "host",
                    membership_id = %Uuid::from_bytes(id),
                    error = %error,
                    "the membership could not be synced: the next pass tries again"
                ),
            }
        }
        moved
    }

    /// Asks the coordinator to revoke `id`; its revoked manifest, recorded, is the receipt.
    pub async fn revoke(
        &self,
        initiator: Initiator,
        id: &[u8; 16],
    ) -> Result<Held, MembershipError> {
        self.ask(initiator, id, Action::Revoke).await
    }

    /// Accepts `envelope`, a revision the coordinator answered on a task session, as the exact
    /// successor of the manifest held: verified under the `host.operations` set the session's
    /// proof presented, `rings`.
    fn accept_revision(
        &self,
        initiator: Initiator,
        id: &[u8; 16],
        peer: &permguard_host_core::published::Verified,
        rings: &crate::session::ProvedRings,
        envelope: Vec<u8>,
        now: u64,
    ) -> Result<(), MembershipError> {
        let accepted = self.store.check_sync(
            id,
            peer,
            &MembershipAnswer {
                status: Status::Active,
                manifests: vec![envelope],
                ring_statements: vec![rings.operations.clone()],
                authority: None,
            },
            now,
        )?;
        for (manifest, envelope, digest) in accepted {
            self.mutations
                .run(
                    Begin {
                        domain: DOMAIN,
                        operation: SYNC,
                        action: AUDIT_SYNCED,
                        initiator: initiator.clone(),
                        request: None,
                        target: Some(Uuid::from_bytes(*id).to_string()),
                    },
                    |applying| {
                        self.store
                            .accept(applying, &manifest, &envelope, &digest, now)
                            .map_err(failure)?;
                        Ok(Applied {
                            revision: 0,
                            target: Some(Uuid::from_bytes(*id).to_string()),
                            value: (),
                        })
                    },
                )
                .map_err(engine)?;
        }
        self.subscribe_shipping();
        Ok(())
    }

    /// Registers the subscriptions of the manifests just accepted (TD-3): a manifest that made a
    /// ship task live has its fence remembered now, so a record the plane writes before the next
    /// pass opens its genesis run under that fence and is shipped, rather than landing in an
    /// unfenced run the pass then ends with nothing to ship it. Logged, never refused: the pass
    /// registers them again.
    fn subscribe_shipping(&self) {
        if let Err(error) = self.register_subscriptions() {
            tracing::warn!(
                event.name = "host.membership.subscribe_failed",
                component = "host",
                error = %error,
                "the ship tasks of an accepted manifest could not be registered: the next pass does"
            );
        }
    }

    /// Ships what every active ship task of this Host's memberships has due (WP-5.4, owner
    /// decision): per stream, a session on its resource, batches until the engine has none or an
    /// answer stops it. A store the coordinator cannot reach now backs the subscription off.
    /// Answers how many batches were answered.
    /// Keeps a subscription for every ship task of every membership this Host is a member of
    /// and that has not ended, without shipping (WP-5.8, after the review): what a drain judges
    /// against, so a membership no pass reached yet is never taken as owed nothing.
    pub fn register_subscriptions(&self) -> Result<(), String> {
        let Some(engine) = self.shipping else {
            return Ok(());
        };
        // An ignored `control` membership ships nothing (iteration 05, decision C6).
        for (id, held) in self.store.memberships_in_force() {
            if held.role != Role::Member
                || matches!(
                    held.status,
                    Status::Revoked | Status::Rejected | Status::Expired | Status::Orphaned
                )
            {
                continue;
            }
            let Some((manifest, ..)) = &held.manifest else {
                continue;
            };
            for task in manifest.tasks.iter().filter(|task| {
                matches!(
                    task.task_type,
                    super::record::TaskType::DECISIONS_SHIP | super::record::TaskType::EVENTS_SHIP
                )
            }) {
                let subscription = crate::composition::Subscribed {
                    membership_id: id,
                    task_type: task.task_type,
                    task_id: &task.task_id,
                    required: task.required,
                    epoch: manifest.epoch,
                    selector: &task.selector,
                    coordinator_boot_id: None,
                };
                engine.due(&subscription)?;
                // A stream not read is not one owed nothing.
                if let Some(unread) = engine.unread(&subscription).into_iter().next() {
                    return Err(unread);
                }
            }
        }
        Ok(())
    }

    /// Ships what this Host's ship tasks have due on sessions opened for the pass and closed after
    /// it, reconciling as the membership pass does: what a test or a one-off pass asks.
    pub async fn ship_due(&self, initiator: Initiator) -> usize {
        self.ship_round(initiator, &super::shipping::ShipSessions::default(), true)
            .await
            .shipped
    }

    /// One shipping round (iteration 04, `1-architecture/6` Shipping): every active membership's
    /// ship tasks, every stream with something due, in turn, on the sessions `kept` holds open
    /// across rounds, within each task's signed rate and window. `reconcile` also probes an idle
    /// task's coordinator for a restored incarnation (BUG-0186), which only the membership pass
    /// asks, since it opens a session for a task with nothing to ship.
    pub async fn ship_round(
        &self,
        initiator: Initiator,
        kept: &super::shipping::ShipSessions,
        reconcile: bool,
    ) -> ShipRound {
        let mut round = ShipRound::default();
        let Some(engine) = self.shipping else {
            return round;
        };
        let mut live = std::collections::BTreeSet::new();
        let ignored = self.store.ignored();
        for (id, held) in self.store.memberships() {
            if held.role != Role::Member {
                continue;
            }
            // A membership that ended, a signed change, leaves its subscriptions: they stop
            // blocking deletion (after the review). A suspended one keeps them, to resume. An
            // ignored `control` membership leaves them as an ended one does (iteration 05,
            // decision C6): what they had not acknowledged stays in the trail.
            if ignored.contains_key(&id)
                || matches!(
                    held.status,
                    Status::Revoked | Status::Rejected | Status::Expired | Status::Orphaned
                )
            {
                if let Err(error) = engine.retain(&id, &[]) {
                    tracing::warn!(
                        event.name = "host.membership.ship_failed",
                        component = "host",
                        membership_id = %Uuid::from_bytes(id),
                        error = %error,
                        "the subscriptions of an ended membership could not be dropped"
                    );
                }
                continue;
            }
            if held.status != Status::Active {
                continue;
            }
            let Some((manifest, ..)) = &held.manifest else {
                continue;
            };
            let tasks: Vec<&super::record::Task> = manifest
                .tasks
                .iter()
                .filter(|task| {
                    matches!(
                        task.task_type,
                        super::record::TaskType::DECISIONS_SHIP
                            | super::record::TaskType::EVENTS_SHIP
                    )
                })
                .collect();
            let ids: Vec<String> = tasks.iter().map(|task| task.task_id.clone()).collect();
            if let Err(error) = engine.retain(&id, &ids) {
                tracing::warn!(
                    event.name = "host.membership.ship_failed",
                    component = "host",
                    membership_id = %Uuid::from_bytes(id),
                    error = %error,
                    "the subscriptions of a membership could not be kept to its manifest"
                );
            }
            for task in tasks {
                let task_key = (id, task.task_id.clone());
                live.insert(task_key.clone());
                let subscription = crate::composition::Subscribed {
                    membership_id: id,
                    task_type: task.task_type,
                    task_id: &task.task_id,
                    required: task.required,
                    epoch: manifest.epoch,
                    selector: &task.selector,
                    coordinator_boot_id: None,
                };
                let resources = match engine.due(&subscription) {
                    Ok(resources) => resources,
                    Err(error) => {
                        tracing::warn!(
                            event.name = "host.membership.ship_failed",
                            component = "host",
                            membership_id = %Uuid::from_bytes(id),
                            task = %task.task_id,
                            error = %error,
                            "a ship task's streams could not be read: the next round tries again"
                        );
                        round.behind = true;
                        continue;
                    }
                };
                // A stream that could not be read is the engine's to say: the others ship, and the
                // round goes again for it.
                round.behind |= !engine.unread(&subscription).is_empty();
                // An idle task still learns of a coordinator restored from a snapshot
                // (BUG-0186): one session's lease names its incarnation, and every stream
                // acknowledged under another is shipped, probed with its last retained batch.
                let resources = if resources.is_empty() && reconcile {
                    self.restored_since(&initiator, &subscription, engine, kept)
                        .await
                } else {
                    resources
                };
                for resource in kept.in_turn(&task_key, resources) {
                    match self
                        .ship_stream(&initiator, &subscription, task, &resource, engine, kept)
                        .await
                    {
                        Ok(stream) => {
                            round.shipped += stream.shipped;
                            round.dropped += stream.dropped;
                            round.behind |= stream.behind;
                        }
                        Err(error) => {
                            round.behind = true;
                            tracing::warn!(
                                event.name = "host.membership.ship_failed",
                                component = "host",
                                membership_id = %Uuid::from_bytes(id),
                                task = %task.task_id,
                                error = %error,
                                "a stream could not be shipped: the next round tries again"
                            );
                        }
                    }
                }
                let wait = kept.token_wait(&task_key, self.time.elapsed());
                if !wait.is_zero() {
                    round.retry_after = Some(round.retry_after.map_or(wait, |held| held.min(wait)));
                }
            }
        }
        kept.sweep(self.time.elapsed(), &live);
        round
    }

    /// The streams of `subscription`'s task a coordinator incarnation other than the one now
    /// serving acknowledged whole, learned by one session on a stream it holds (BUG-0186); none
    /// when it holds no stream or the session does not open, which the next pass asks again.
    async fn restored_since(
        &self,
        initiator: &Initiator,
        subscription: &crate::composition::Subscribed<'_>,
        engine: &dyn crate::composition::StreamShipping,
        kept: &super::shipping::ShipSessions,
    ) -> Vec<String> {
        let Some(resource) = engine
            .held(subscription)
            .ok()
            .and_then(|held| held.into_iter().next())
        else {
            return Vec::new();
        };
        let Ok(session) = self
            .open_task(
                initiator.clone(),
                &subscription.membership_id,
                subscription.task_id,
                &resource,
                Vec::new(),
            )
            .await
        else {
            return Vec::new();
        };
        let probed = crate::composition::Subscribed {
            epoch: session.lease.epoch,
            coordinator_boot_id: Some(session.lease.coordinator_boot_id),
            ..*subscription
        };
        drop(session);
        let elsewhere = engine.acked_elsewhere(&probed).unwrap_or_default();
        if !elsewhere.is_empty() {
            // A restart answers under a new incarnation too: only an answer below what it had
            // acknowledged is a restore, said `host.stream.coordinator_restored` where it comes
            // (BUG-0476).
            tracing::debug!(
                event.name = "host.stream.coordinator_probed",
                component = "host",
                membership_id = %Uuid::from_bytes(subscription.membership_id),
                task = %subscription.task_id,
                streams = elsewhere.len(),
                "the coordinator answers under another incarnation: the streams it acknowledged \
                 whole are probed, and resent only if it lost them"
            );
            // A session kept from a round before answers under the earlier incarnation, so the
            // probe would wait for it to fail: the task's sessions are opened afresh (BUG-0186).
            kept.forget(&(subscription.membership_id, subscription.task_id.to_owned()));
        }
        elsewhere
    }

    /// Ships `resource`'s stream on the session `kept` holds for it, or a new one within the
    /// task's window, while its bucket has tokens (iteration 04, WP-31.2).
    async fn ship_stream(
        &self,
        initiator: &Initiator,
        subscription: &crate::composition::Subscribed<'_>,
        task: &super::record::Task,
        resource: &str,
        engine: &dyn crate::composition::StreamShipping,
        kept: &super::shipping::ShipSessions,
    ) -> Result<StreamRound, MembershipError> {
        let key = (
            subscription.membership_id,
            subscription.task_id.to_owned(),
            resource.to_owned(),
        );
        let held = match kept.take(&key, self.time.now_secs()) {
            // Another round ships it now: it goes on there.
            super::shipping::Taken::Busy => return Ok(StreamRound::default()),
            super::shipping::Taken::Free(held) => held,
        };
        // Given back however this round ends, a timeout dropping it mid-flight included.
        let taking = super::shipping::Taking::new(kept, key);
        match self
            .ship_on(initiator, subscription, task, resource, engine, kept, held)
            .await
        {
            Ok((stream, held)) => {
                taking.put(held);
                Ok(stream)
            }
            Err(error) => {
                // A session that failed is closed: the next round opens another.
                taking.put(None);
                // Ended by the membership's state: adopted at once, never shipped under a
                // membership its coordinator suspended or revoked (`1-architecture/3`).
                if let MembershipError::Remote { code, .. } = &error
                    && SESSION_ENDED_BY_STATE.contains(&code.as_str())
                    && let Err(sync) = self
                        .sync(initiator.clone(), &subscription.membership_id)
                        .await
                {
                    tracing::warn!(
                        event.name = "host.membership.sync_failed",
                        component = "host",
                        membership_id = %Uuid::from_bytes(subscription.membership_id),
                        error = %sync,
                        "the membership a ship session was ended for could not be synced: the \
                         next pass does"
                    );
                }
                Err(error)
            }
        }
    }

    /// Sends what `resource` has due on `held`, opened when it is `None`; answers what it shipped
    /// and the session to keep.
    #[allow(clippy::too_many_arguments)]
    async fn ship_on(
        &self,
        initiator: &Initiator,
        subscription: &crate::composition::Subscribed<'_>,
        task: &super::record::Task,
        resource: &str,
        engine: &dyn crate::composition::StreamShipping,
        kept: &super::shipping::ShipSessions,
        held: Option<Box<super::shipping::Held>>,
    ) -> Result<(StreamRound, Option<Box<super::shipping::Held>>), MembershipError> {
        let storage = MembershipError::Storage;
        let task_key = (subscription.membership_id, subscription.task_id.to_owned());
        let mut stream = StreamRound::default();
        // Nothing sent yet and no token: the stream waits for the bucket, its session kept.
        if held.is_none()
            && !kept.token(
                &task_key,
                task.limits.max_rate_per_minute,
                self.time.elapsed(),
            )
        {
            stream.behind = true;
            return Ok((stream, held));
        }
        let mut first_token = held.is_none();
        let mut held = match held {
            Some(held) => held,
            None => {
                if !kept.make_room(&task_key, task.limits.max_concurrency) {
                    stream.behind = true;
                    return Ok((stream, None));
                }
                let session = self
                    .open_task(
                        initiator.clone(),
                        &subscription.membership_id,
                        subscription.task_id,
                        resource,
                        Vec::new(),
                    )
                    .await?;
                Box::new(super::shipping::Held::new(session, self.time.elapsed()))
            }
        };
        // The task's limit is a ceiling the manifest signs; a shipment is also one task message,
        // and a message travels in one peer frame. A batch is sealed to this budget and never
        // again, so a budget past the frame would seal a batch no session could ever carry: the
        // coordinator drops the frame and the stream stops behind it.
        let max_bytes = held
            .task
            .lease
            .limits
            .max_body_bytes
            .min(u64::try_from(super::record::MAX_BODY_BYTES).unwrap_or(u64::MAX));
        // And the most records a batch carries, which a batch is sealed to likewise (BUG-0399).
        let max_records = held.task.lease.limits.max_batch_records;
        // The lease's epoch: a revision the session took is the one a pause is set at (after the
        // review); its coordinator boot id tells a restored coordinator (WP-7.9b).
        let subscription = &crate::composition::Subscribed {
            epoch: held.task.lease.epoch,
            coordinator_boot_id: Some(held.task.lease.coordinator_boot_id),
            ..*subscription
        };
        // A stream an incomplete drain left behind is reported to the coordinator (WP-5.8).
        let marked = engine
            .unshipped_on(subscription, resource)
            .map_err(storage)?;
        let shipped = async {
            loop {
                // A token first, so no batch is sealed that the rate would not let leave; the one
                // the round took for a new session is the first shipment's.
                if !first_token
                    && !kept.token_ready(
                        &task_key,
                        task.limits.max_rate_per_minute,
                        self.time.elapsed(),
                    )
                {
                    stream.behind = true;
                    break;
                }
                let Some(shipment) = engine
                    .next(subscription, resource, max_bytes, max_records)
                    .map_err(storage)?
                else {
                    break;
                };
                if !first_token {
                    kept.token(
                        &task_key,
                        task.limits.max_rate_per_minute,
                        self.time.elapsed(),
                    );
                }
                first_token = false;
                match held
                    .task
                    .send(&shipment.request_id, shipment.body.clone())
                    .await
                {
                    Ok(answer) => {
                        stream.shipped += 1;
                        held.used = self.time.elapsed();
                        if !engine
                            .answered(subscription, resource, &shipment, &answer)
                            .map_err(storage)?
                        {
                            break;
                        }
                    }
                    // A zone or a ledger the coordinator does not hold, deleted or never created,
                    // or a tenant it fences `deleting` (Tenants on the volume, Refused, dropped):
                    // the run is dropped, recorded and counted, never sent again; what follows of
                    // it is refused and dropped likewise, so the spool drains.
                    Err(MembershipError::Remote { code, .. })
                        if code == permguard_core::codes::stream::LEDGER_NOT_HELD =>
                    {
                        let through = engine
                            .dropped(subscription, resource, &shipment)
                            .map_err(storage)?;
                        stream.dropped += 1;
                        self.record_dropped(subscription, resource, &shipment, through);
                    }
                    // Not kept now, or a tenant fenced `suspended`: sent again later.
                    Err(MembershipError::Remote { code, .. })
                        if code == permguard_core::codes::stream::STORE_UNAVAILABLE
                            || code == permguard_core::codes::iam::TENANT_FENCED =>
                    {
                        engine.deferred(subscription, resource).map_err(storage)?;
                        stream.behind = true;
                        break;
                    }
                    Err(MembershipError::Remote { code, .. })
                        if code == permguard_core::codes::host::RATE_LIMITED =>
                    {
                        kept.rate_limited(&task_key, self.time.elapsed());
                        stream.behind = true;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        }
        .await;
        // Reported whatever ended the loop: a round that shipped the tail and then lost its
        // session still tries to say so before the mark goes (after the review).
        if let Some(marked) = marked {
            let remaining = engine
                .unshipped_on(subscription, resource)
                .map_err(storage)?;
            self.report_unshipped(&mut held.task, subscription, &marked, remaining.as_ref())
                .await;
        }
        shipped.map(|()| (stream, Some(held)))
    }

    /// Records in the Host's trail a run its coordinator refused `ledger_not_held` and that was
    /// dropped through `through`: said in the log whatever the trail answers.
    fn record_dropped(
        &self,
        subscription: &crate::composition::Subscribed<'_>,
        resource: &str,
        shipment: &crate::composition::Shipment,
        through: u64,
    ) {
        let run = permguard_core::encoding::hex(&shipment.run);
        tracing::warn!(
            event.name = "host.stream.dropped",
            component = "host",
            code = permguard_core::codes::stream::LEDGER_NOT_HELD,
            stream = %resource,
            run = %run,
            through,
            "the coordinator holds no zone or ledger of this run: it is dropped and never sent \
             again"
        );
        record_dropped(
            self.mutations,
            &subscription.membership_id,
            subscription.task_id,
            resource,
            &run,
            through,
        );
    }

    /// Reports a marked stream on its ship task's session (WP-5.8, interpretation of
    /// 2026-10-15): `unshipped` with its tail and what is acknowledged, or `shipped` once the
    /// mark went. A report that fails is logged: the next pass reports again.
    async fn report_unshipped(
        &self,
        session: &mut MemberTask,
        subscription: &crate::composition::Subscribed<'_>,
        marked: &crate::composition::Unshipped,
        remaining: Option<&crate::composition::Unshipped>,
    ) {
        let resource = match remaining {
            Some(remaining) => super::record::ProgressResource {
                resource: remaining.resource.clone(),
                state: UNSHIPPED.to_owned(),
                frontier: Some(remaining.tail.to_string()),
                checkpoint_digest: None,
                verified_at: None,
                reason: Some(format!("acknowledged through {}", remaining.truncate_safe)),
            },
            None => super::record::ProgressResource {
                resource: marked.resource.clone(),
                state: SHIPPED.to_owned(),
                frontier: Some(marked.tail.to_string()),
                checkpoint_digest: None,
                verified_at: None,
                reason: None,
            },
        };
        let progress = TaskProgress {
            membership_id: subscription.membership_id,
            task_id: subscription.task_id.to_owned(),
            manifest_epoch: session.lease.epoch,
            member_boot_id: self.identity.boot_id(),
            report_seq: next_report_seq(),
            reported_at: self.time.now_secs(),
            resources: vec![resource],
        };
        if let Err(error) = session.report(&progress).await {
            tracing::warn!(
                event.name = "host.membership.progress_failed",
                component = "host",
                membership_id = %Uuid::from_bytes(subscription.membership_id),
                task = %subscription.task_id,
                error = %error,
                "an unshipped stream could not be reported: the next pass reports it again"
            );
        }
    }

    /// Opens a task session of `id` over `resource` (WP-4.3): only the member opens one. The
    /// lease is verified under the `host.operations` key the session's proof presented, bound to
    /// this connection and this incarnation, and kept; evidence, when given, is appraised first
    /// and the revised manifest accepted as the exact successor.
    /// A coordinator that moved past the epoch held is synced with once, and the session asked
    /// for again.
    pub async fn open_task(
        &self,
        initiator: Initiator,
        id: &[u8; 16],
        task_id: &str,
        resource: &str,
        evidence: Vec<(String, Vec<u8>)>,
    ) -> Result<MemberTask, MembershipError> {
        match self
            .open_task_once(initiator.clone(), id, task_id, resource, evidence.clone())
            .await
        {
            Err(MembershipError::Remote { code, .. })
                if code == permguard_core::codes::host::EPOCH_STALE =>
            {
                self.sync(initiator.clone(), id).await?;
                self.open_task_once(initiator, id, task_id, resource, evidence)
                    .await
            }
            other => other,
        }
    }

    async fn open_task_once(
        &self,
        initiator: Initiator,
        id: &[u8; 16],
        task_id: &str,
        resource: &str,
        evidence: Vec<(String, Vec<u8>)>,
    ) -> Result<MemberTask, MembershipError> {
        // A reset under way opens no task session under the identity it retires (WP-4.9).
        self.store.unfenced()?;
        let held = self.store.membership(id).ok_or_else(|| {
            MembershipError::Unknown(format!("no membership `{}`", Uuid::from_bytes(*id)))
        })?;
        // The coordinator never dials: a membership this Host coordinates opens no task session.
        if held.role != Role::Member {
            return Err(MembershipError::Unknown(
                "this Host is the coordinator of that membership".to_owned(),
            ));
        }
        if held.status != Status::Active || held.manifest.is_none() {
            return Err(MembershipError::Transition {
                from: held.status,
                to: Status::Active,
            });
        }
        // An ignored `control` membership runs no task of the `control` kind: refused here,
        // before anything is sent (iteration 05, decision C6).
        if let Some(coordinator) = self.store.ignored().get(id)
            && held.granted().iter().any(|task| {
                task.task_id == task_id
                    && self
                        .store
                        .contracts()
                        .kind_of(std::slice::from_ref(task))
                        .is_some()
            })
        {
            return Err(MembershipError::MembershipConflict(format!(
                "the `control` membership {} of the coordinator {} is ignored: this Host's \
                 `control` coordinator is another",
                Uuid::from_bytes(*id),
                coordinator.hyphenated()
            )));
        }
        let boot_id = self.identity.boot_id();
        let request = LeaseRequest {
            membership_id: *id,
            task_id: task_id.to_owned(),
            epoch: held.epoch(),
            resource: resource.to_owned(),
            member_boot_id: boot_id,
            evidence,
        }
        .encode()?;
        let opened = self
            .connector
            .open_task(
                Self::target(&held)?,
                TaskOpen {
                    membership_id: *id,
                    task_id: task_id.to_owned(),
                    build: {
                        let named = Self::named_coordinator(&held);
                        Box::new(move |peer, _| {
                            Self::proved_coordinator(&named, peer)?;
                            Ok(request)
                        })
                    },
                },
            )
            .await
            .map_err(remote)?;
        let answer = LeaseAnswer::decode(&opened.answer)?;
        let now = self.time.now_secs();
        // A revision the appraisal at the session issued: the exact successor, accepted first.
        if let Some(envelope) = answer.manifest {
            self.accept_revision(
                initiator.clone(),
                id,
                &opened.peer,
                &opened.rings,
                envelope,
                now,
            )?;
        }
        let held = self.store.membership(id).ok_or_else(|| {
            MembershipError::Storage("the membership is no longer held".to_owned())
        })?;
        let Some((manifest, ..)) = &held.manifest else {
            return Err(MembershipError::Storage("no manifest held".to_owned()));
        };
        // The key sets the proof presented are this Control Plane's: its space, the membership's.
        if permguard_host_core::rings::space_of(&opened.rings.attest.ring)
            .map(|space| *space.as_bytes())
            != Some(manifest.coordinator.plane_id)
        {
            return Err(MembershipError::Unverified(
                "the session presented another space's `control.attest` than the membership's \
                 coordinator"
                    .to_owned(),
            ));
        }
        let lease = super::verify_lease(
            &answer.lease,
            &opened.peer,
            std::slice::from_ref(&opened.rings.operations),
        )?;
        let skew = manifest.lease_policy.clock_skew_seconds;
        let granted = manifest.tasks.iter().find(|task| task.task_id == task_id);
        let ours = lease.membership_id == *id
            && granted
                .is_some_and(|task| task.selector == lease.selector && task.limits == lease.limits)
            && lease.expires_at
                <= lease
                    .issued_at
                    .saturating_add(manifest.lease_policy.max_session_seconds)
                    .min(manifest.not_after)
            && lease.task_id == task_id
            && lease.epoch == manifest.epoch
            && lease.coordinator == held.request.coordinator.host_id
            && lease.coordinator == opened.peer.host_id
            && lease.coordinator_plane_id == held.request.coordinator.plane_id
            && lease.member == self.identity.host_id()
            && lease.member_plane_id == held.request.member.plane_id
            && lease.member_boot_id == boot_id
            && lease.resource == resource
            && lease.channel_binding == channel_binding(&opened.exporter);
        if !ours {
            return Err(MembershipError::Unverified(
                "the lease names another membership, task, scope, epoch, Host, incarnation, \
                 resource or connection, or runs past its bound"
                    .to_owned(),
            ));
        }
        // The coordinator's clock may run ahead within the skew it signed, no further.
        if lease.issued_at > now.saturating_add(skew) || lease.expires_at <= now {
            return Err(MembershipError::Unverified(
                "the lease is issued beyond the clock skew, or already expired".to_owned(),
            ));
        }
        self.store.keep_lease(id, task_id, &answer.lease)?;
        Ok(MemberTask {
            peer: opened.peer.clone(),
            rings: opened.rings,
            watch: None,
            lease,
            channel: opened.channel,
        })
    }

    /// Where the task `task_id` of `id` stands at `now`: never extended locally.
    pub fn task_state(
        store: &Store,
        id: &[u8; 16],
        task_id: &str,
        boot_id: &[u8; 16],
        now: u64,
    ) -> Result<TaskState, MembershipError> {
        let Some(held) = store.membership(id) else {
            return Err(MembershipError::Unknown(format!(
                "no membership `{}`",
                Uuid::from_bytes(*id)
            )));
        };
        let Some((manifest, ..)) = &held.manifest else {
            return Ok(TaskState::Unleased);
        };
        let Some(lease) = Self::kept_lease(store, id, task_id, boot_id)? else {
            return Ok(TaskState::Unleased);
        };
        // A lease of an epoch the membership has moved past grants nothing.
        if lease.epoch != manifest.epoch || held.status != Status::Active {
            return Ok(TaskState::Offline);
        }
        if now < lease.expires_at {
            return Ok(TaskState::Live {
                expires_at: lease.expires_at,
            });
        }
        let until = lease
            .issued_at
            .saturating_add(manifest.lease_policy.offline_grace_seconds);
        if now < until {
            Ok(TaskState::Grace { until })
        } else {
            Ok(TaskState::Offline)
        }
    }

    /// When the offline grace of the task `task_id` of `id` ended, once `now` is past it: the
    /// last lease this incarnation kept for the task has expired, and the grace the manifest in
    /// force signs, counted from its issue, has run out (BUG-0437). `None` while the task is
    /// leased or in its grace, and for a task never leased here.
    ///
    /// By time alone: a manifest revised since the lease was kept moves no bound, so a member is
    /// never cut off by a revision its next session would lease again.
    pub fn grace_ended(
        store: &Store,
        id: &[u8; 16],
        task_id: &str,
        boot_id: &[u8; 16],
        now: u64,
    ) -> Result<Option<u64>, MembershipError> {
        Ok(Self::lease_bounds(store, id, task_id, boot_id)?
            .filter(|bounds| bounds.standing(now) == Standing::Offline)
            .map(|bounds| bounds.grace_until))
    }

    /// The bounds of the last lease this incarnation kept for the task `task_id` of `id`: when
    /// it expires, and when the offline grace the manifest in force signs, counted from its
    /// issue, ends (BUG-0437). `None` for a membership with no manifest and for a task not leased
    /// by this incarnation. What [`Member::grace_ended`] bounds serving by, and what an operator
    /// reads of the task in the membership view, so the two never disagree.
    pub fn lease_bounds(
        store: &Store,
        id: &[u8; 16],
        task_id: &str,
        boot_id: &[u8; 16],
    ) -> Result<Option<LeaseBounds>, MembershipError> {
        let Some((manifest, ..)) = store.membership(id).and_then(|held| held.manifest) else {
            return Ok(None);
        };
        let Some(lease) = Self::kept_lease(store, id, task_id, boot_id)? else {
            return Ok(None);
        };
        Ok(Some(LeaseBounds {
            expires_at: lease.expires_at,
            grace_until: lease
                .issued_at
                .saturating_add(manifest.lease_policy.offline_grace_seconds),
        }))
    }

    /// The lease this incarnation kept for the task `task_id` of `id`, when it kept one.
    fn kept_lease(
        store: &Store,
        id: &[u8; 16],
        task_id: &str,
        boot_id: &[u8; 16],
    ) -> Result<Option<Lease>, MembershipError> {
        let Some(envelope) = store.lease(id, task_id)? else {
            return Ok(None);
        };
        // This Host verified the lease when it kept it; its own file is read back as kept.
        let sign1 = permguard_objects::cose::Sign1::decode(&envelope)
            .map_err(|error| MembershipError::Storage(error.to_string()))?;
        let lease = Lease::decode(sign1.payload_unverified())?;
        // A lease of another incarnation, a restored or copied volume's predecessor, is none:
        // this one leases again before work.
        Ok((lease.member_boot_id == *boot_id).then_some(lease))
    }
}
