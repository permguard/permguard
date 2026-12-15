// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The member's side (WP-4.1; `req1-iam-community.md` Memberships): every session is the member's
//! to open, so a join, a sync of the manifest and a revocation asked of the coordinator all go
//! through a [`Connector`] the server composes: TLS 1.3 to the Control Plane's Peer API, the
//! member space's attestation as client certificate and its token toward the Control Plane, the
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
//!         ─▶ the lease verified under the pinned operations key, bound to the connection, kept
//!         ─▶ task messages on the same connection, each naming the lease's epoch (WP-4.3)
//! ```

use std::sync::Arc;

use permguard_core::BoxFuture;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Selector;

use super::record::{
    Action, Cutover, EnrollAnswer, EnrollRequest, Lease, LeaseAnswer, LeaseRequest,
    MembershipAnswer, MembershipRequest, MessageKind, Pending, ProgressAnswer, Role, SpaceRef,
    Status, Task, TaskAnswer, TaskMessage, TaskProgress, WatchEvent, WatchRequest, channel_binding,
};
use super::{
    AUDIT_JOINED, AUDIT_REANCHORED, AUDIT_SYNCED, Capabilities, DOMAIN, Held, JOIN,
    MembershipError, SYNC, Store, rings_needed, statement_of, token_proof,
};
use crate::identity::record::uuid_text;
use crate::identity::{Identity, Verified};
use crate::keys::ring::Ring;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};
use crate::session::Refusal;
use crate::session::record::Operation;
use crate::spaces::{PlaneId, Space};
use crate::time::TimeGuard;
use permguard_core::identifier::Identifier;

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
    /// The Control Plane, `control.identifier`: what the server's attestation and its
    /// first-contact proof must name.
    pub identifier: Identifier,
    /// The member's space, whose token and attestation the session carries; `None` for the Host's
    /// own, only for `prove`.
    pub space: Option<PlaneId>,
    /// The coordinator Host the membership names, for its endpoints only: never what proves who
    /// answers.
    pub coordinator: Option<[u8; 16]>,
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
    pub exporter: [u8; 32],
    pub answer: Vec<u8>,
    pub channel: Box<dyn TaskChannel>,
}

/// The Control Plane that answered a `prove` session: the identifier its proof named, and the Host
/// identity the proof bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedPeer {
    pub identifier: Identifier,
    pub host_id: [u8; 16],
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
    /// The coordinator as the session proved it: what a re-pin's manifest and lease verify under.
    peer: crate::identity::Verified,
    /// The request id of the watch this session became (WP-4.4).
    watch: Option<String>,
}

impl MemberTask {
    /// The coordinator as the session proved it.
    pub fn peer(&self) -> &crate::identity::Verified {
        &self.peer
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

    /// Sends `body` as a message of `kind`, for tests that send what a member never would.
    #[cfg(test)]
    pub(crate) async fn exchange_for_tests(
        &mut self,
        kind: MessageKind,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, MembershipError> {
        self.exchange(kind, "test", body).await
    }

    /// Sends `cutover`, the first sequence of each stream under a re-pinned set (WP-4.5): answered
    /// once the coordinator journaled it.
    pub async fn cutover(&mut self, cutover: &Cutover) -> Result<(), MembershipError> {
        self.exchange(
            MessageKind::Cutover,
            &format!("cutover-{}-{}", cutover.ring, cutover.epoch),
            cutover.encode()?,
        )
        .await
        .map(|_| ())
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

/// What a join names: the invitation, the bridge until grants replace it, and the Control Plane
/// the joining space follows (`dataPlane.control`).
#[derive(Clone)]
pub struct Join {
    pub coordinator: Target,
    pub invite_id: [u8; 16],
    /// The token, from the coordinator's operator out of band; never kept.
    pub token: Vec<u8>,
    pub selector: Selector,
    pub tasks: Vec<Task>,
    /// The member name to ask for; the coordinator's approval decides (WP-10.1).
    pub name: Option<String>,
    /// The groups to ask for; the coordinator's approval decides (WP-10.1).
    pub groups: Option<Vec<String>>,
    /// The Authority Plane the coordinator trusts, as its invitation names it (iteration 05,
    /// decision C7); none from an older coordinator.
    pub authority: Option<super::record::Authority>,
}

/// Never the token: a `{:?}` must not put an invitation's secret in a log.
impl std::fmt::Debug for Join {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Join")
            .field("invite_id", &self.invite_id)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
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
    pub rings: &'a [Arc<Ring>],
    pub capabilities: &'a Capabilities,
    pub connector: &'a dyn Connector,
    pub declared_assurance: AssuranceProfile,
    pub time: &'a TimeGuard,
    /// The streams this Host signs, as a re-pin cuts them over (WP-5.2); without an engine it
    /// signs none.
    pub streams: Option<&'a dyn crate::composition::StreamCutovers>,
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

    let target = uuid_text(membership_id);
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
                    uuid_text(&peer.host_id),
                    peer.epoch,
                    uuid_text(&named.host_id),
                    named.epoch
                ),
            });
        }
        Ok(())
    }

    /// Joins a coordinator: enrolls on a session to it, then records the membership `pending`.
    /// What this Host checks of `join` before anything is sent, as if the memberships `ending`
    /// had ended: tasks, the one `control` coordinator (iteration 05, decisions C3 to C5, checked
    /// again where the join is recorded), the Authority Plane (decision C7), the Planes acting in
    /// each task and the rings they need. A replace checks its invitation so before it ends
    /// anything (decision C10).
    pub fn admissible(
        &self,
        join: &Join,
        ending: &std::collections::BTreeSet<[u8; 16]>,
    ) -> Result<(), MembershipError> {
        if join.tasks.is_empty() {
            return Err(MembershipError::Invalid(
                "a membership grants at least one task".to_owned(),
            ));
        }
        let control = super::record::MembershipKind::of(&join.tasks)
            == Some(super::record::MembershipKind::Control);
        if control && self.capabilities.runs_a_control_plane() {
            return Err(MembershipError::MembershipConflict(
                "this Host runs a Control Plane, its own `control` coordinator: it joins no other"
                    .to_owned(),
            ));
        }
        if let Some(conflict) =
            self.store
                .control_conflict_ending(&join.coordinator.identifier, &join.tasks, ending)
        {
            return Err(MembershipError::MembershipConflict(conflict));
        }
        // A membership of no kind is not compared.
        if control
            && let Some(why) = join
                .authority
                .as_ref()
                .and_then(|theirs| self.store.authority_mismatch(theirs))
        {
            return Err(MembershipError::AuthorityMismatch(why));
        }
        for task in &join.tasks {
            if !self
                .capabilities
                .acts(task.task_type, task.version, Role::Member)
            {
                return Err(MembershipError::TaskUnserved(format!(
                    "no Plane of this Host registered the {} of `{}` version {}",
                    super::record::ContractRole::of(task.task_type, Role::Member).as_str(),
                    task.task_type.as_str(),
                    task.version
                )));
            }
        }
        for (owner, ring) in rings_needed(&join.tasks) {
            if owner == Role::Member
                && !self
                    .rings
                    .iter()
                    .any(|held| crate::keys::ring::of_kind(held.id(), ring))
            {
                return Err(MembershipError::Ring(format!(
                    "this Host composes no ring `{ring}`"
                )));
            }
        }
        Ok(())
    }

    pub async fn join(&self, initiator: Initiator, join: Join) -> Result<Held, MembershipError> {
        // A join retried after it was recorded answers what it recorded: the token is spent, and
        // the coordinator would refuse it. Only this identity's: after a reset the membership an
        // old identity joined is never the new one's (WP-4.9).
        let me = self.party();
        if let Some((_, held)) = self.store.memberships().into_iter().find(|(_, held)| {
            held.role == Role::Member
                && held.request.invite_id == join.invite_id
                && held.request.coordinator.identifier == join.coordinator.identifier
                && held.request.member.host_id == me.host_id
                && held.request.member.plane_id == me.plane_id
        }) {
            let same = held.request.coordinator_address.as_deref()
                == Some(join.coordinator.address.as_str())
                && held.request.selector == join.selector
                && held.request.tasks == join.tasks;
            if !same {
                return Err(MembershipError::Invalid(
                    "this invitation was joined with another request: its membership is held"
                        .to_owned(),
                ));
            }
            return Ok(held);
        }
        self.admissible(&join, &std::collections::BTreeSet::new())?;
        // This Host's pair, shown only to a coordinator that named its own: an older one reads
        // no such label.
        let shown = join.authority.as_ref().and(self.store.authority());
        // Where this Host is reached, reported only to a coordinator that named its pair: one
        // that reads the label (iteration 05, decisions C8 and I5).
        let endpoints = join.authority.as_ref().map(|_| self.store.endpoints());
        // The rings the member's tasks need pinned, presented with their bindings.
        let mut statements = Vec::new();
        for (owner, ring) in rings_needed(&join.tasks) {
            if owner != Role::Member {
                continue;
            }
            let held = self
                .rings
                .iter()
                .find(|held| crate::keys::ring::of_kind(held.id(), ring))
                .ok_or_else(|| {
                    MembershipError::Ring(format!("this Host composes no ring `{ring}`"))
                })?;
            statements.push(statement_of(held)?);
        }
        let token = join.token.clone();
        let member = me;
        let (selector, tasks, invite_id) =
            (join.selector.clone(), join.tasks.clone(), join.invite_id);
        let request_member = member.clone();
        let request_statements = statements.clone();
        let capabilities = self.capabilities.list();
        let request_capabilities = capabilities.clone();
        let name = join
            .name
            .clone()
            .map(super::record::member_name)
            .transpose()?;
        let groups = join
            .groups
            .clone()
            .map(super::record::member_groups)
            .transpose()?;
        let (request_name, request_groups) = (name.clone(), groups.clone());
        let build: super::member::Build = Box::new(move |coordinator, exporter| {
            EnrollRequest {
                invite_id,
                token_proof: token_proof(
                    &token,
                    &coordinator.host_id,
                    &request_member.host_id,
                    exporter,
                ),
                selector,
                tasks,
                member: request_member,
                ring_statements: request_statements,
                capabilities: request_capabilities.clone(),
                name: request_name.clone(),
                groups: request_groups.clone(),
                authority: shown.clone(),
                endpoints: endpoints.clone(),
            }
            .encode()
            .map_err(|error| Refusal {
                code: permguard_core::codes::common::INVALID_ARGUMENT,
                reason: error.0,
            })
        });
        // The session carries this space's token, whatever the target named.
        let target = Target {
            space: Some(self.space.plane_id()),
            ..join.coordinator.clone()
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
        if answer.coordinator.identifier != join.coordinator.identifier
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
        let pending = Pending {
            membership_id: answer.membership_id,
            invite_id: join.invite_id,
            coordinator: answer.coordinator,
            member,
            selector: join.selector,
            tasks: join.tasks,
            member_assurance: self.declared_assurance,
            ring_statements: statements,
            requested_at: now,
            coordinator_address: Some(join.coordinator.address),
            identity: None,
            capabilities,
            name,
            groups,
            authority: join.authority,
        };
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
                    target: Some(uuid_text(&id)),
                },
                |applying| {
                    self.store.join(applying, &pending, now).map_err(failure)?;
                    Ok(Applied {
                        revision: 1,
                        target: Some(uuid_text(&id)),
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
            MembershipError::Unknown(format!("no membership `{}`", uuid_text(id)))
        })?;
        if held.role != Role::Member {
            return Err(MembershipError::Unknown(
                "this Host is the coordinator of that membership".to_owned(),
            ));
        }
        // This Host's pair, shown only to a coordinator whose own it holds (iteration 05,
        // decision C7): an older one reads no such label.
        let request = MembershipRequest {
            action,
            membership_id: *id,
            held_epoch: Some(held.epoch()),
            authority: held.request.authority.as_ref().and(self.store.authority()),
            endpoints: held
                .request
                .authority
                .as_ref()
                .map(|_| self.store.endpoints()),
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
                    membership_id = %uuid_text(id),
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
                        target: Some(uuid_text(id)),
                    },
                    |applying| {
                        self.store
                            .accept_with(
                                applying,
                                &manifest,
                                &envelope,
                                &digest,
                                &answer.ring_statements,
                                now,
                            )
                            .map_err(failure)?;
                        Ok(Applied {
                            revision: self.store.membership(id).map_or(0, |held| held.revision),
                            target: Some(uuid_text(id)),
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
                        membership_id = %uuid_text(&id),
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
                        membership_id = %uuid_text(&id),
                        error = %error,
                        "the coordinator at the pinned address answers as another Host: if its \
                         identity was reset, end this membership here with `host members revoke \
                         plan` and `revoke run`"
                    );
                }
                Err(error) => tracing::debug!(
                    event.name = "host.membership.sync_failed",
                    component = "host",
                    membership_id = %uuid_text(&id),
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
    /// successor of the manifest held.
    fn accept_revision(
        &self,
        initiator: Initiator,
        id: &[u8; 16],
        peer: &crate::identity::Verified,
        envelope: Vec<u8>,
        now: u64,
    ) -> Result<(), MembershipError> {
        let held = self.store.membership(id).ok_or_else(|| {
            MembershipError::Unknown(format!("no membership `{}`", uuid_text(id)))
        })?;
        let statements = self.store.statements_held(id, held.epoch());
        let accepted = self.store.check_sync(
            id,
            peer,
            &MembershipAnswer {
                status: Status::Active,
                manifests: vec![envelope],
                ring_statements: statements.clone(),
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
                        target: Some(uuid_text(id)),
                    },
                    |applying| {
                        self.store
                            .accept_with(applying, &manifest, &envelope, &digest, &statements, now)
                            .map_err(failure)?;
                        Ok(Applied {
                            revision: 0,
                            target: Some(uuid_text(id)),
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

    /// Re-pins this Host's `ring` on the membership of `task` (WP-4.5): the statement of the
    /// ring's current set, the manifest the coordinator answers accepted as the exact successor
    /// carrying it, and the new lease on the same connection, which the session goes on under.
    /// Only once this returns may the ring's prepublished key take over.
    pub async fn repin(
        &self,
        initiator: Initiator,
        task: &mut MemberTask,
        ring: &str,
    ) -> Result<(), MembershipError> {
        let id = task.lease.membership_id;
        let statement = super::statement_of(
            self.rings
                .iter()
                .find(|held| held.id() == ring)
                .ok_or_else(|| MembershipError::Ring(format!("this Host composes no `{ring}`")))?,
        )?;
        let answer = task
            .exchange(
                MessageKind::Repin,
                &format!("repin-{ring}-{}", statement.epoch),
                statement.encode()?,
            )
            .await?;
        let answer = LeaseAnswer::decode(&answer)?;
        let envelope = answer.manifest.ok_or_else(|| {
            MembershipError::Unverified("the re-pin answered no manifest".to_owned())
        })?;
        let now = self.time.now_secs();
        let peer = task.peer.clone();
        // A revision this Host cannot verify with the statements it holds (the coordinator's own
        // rings moved since) is fetched with them by a sync (after the review).
        if let Err(MembershipError::Unverified(_)) =
            self.accept_revision(initiator.clone(), &id, &peer, envelope, now)
        {
            self.sync(initiator, &id).await?;
        }
        let held = self.store.membership(&id).ok_or_else(|| {
            MembershipError::Storage("the membership is no longer held".to_owned())
        })?;
        let Some((manifest, ..)) = &held.manifest else {
            return Err(MembershipError::Storage("no manifest held".to_owned()));
        };
        // The manifest pins the set this Host presented, and keeps the one it replaced retiring.
        let pinned = manifest.ring_pins.iter().any(|pin| {
            pin.owner == Role::Member
                && pin.ring == ring
                && !pin.retiring
                && pin.epoch == statement.epoch
                && pin.binding == statement.binding
        });
        if !pinned {
            return Err(MembershipError::Unverified(format!(
                "the manifest does not pin the `{ring}` set this Host presented"
            )));
        }
        let statements = self.store.statements_held(&id, manifest.epoch);
        let lease = super::verify_lease(&answer.lease, &peer, manifest, &statements)?;
        let skew = manifest.lease_policy.clock_skew_seconds;
        let same = Lease {
            epoch: task.lease.epoch,
            issued_at: task.lease.issued_at,
            ..lease.clone()
        } == task.lease;
        if !same || lease.epoch != manifest.epoch || lease.issued_at > now.saturating_add(skew) {
            return Err(MembershipError::Unverified(
                "the re-pin's lease is not this session's at the manifest's epoch".to_owned(),
            ));
        }
        self.store.keep_lease(&id, &lease.task_id, &answer.lease)?;
        task.lease = lease;
        Ok(())
    }

    /// A task session of `id` on the first of `tasks` that takes one, over the resource its
    /// selector names; a selector of a tenant's native resources or of every tenant names none.
    async fn any_session(
        &self,
        initiator: &Initiator,
        id: &[u8; 16],
        tasks: &[Task],
    ) -> Result<MemberTask, MembershipError> {
        let mut last = MembershipError::Invalid("the membership grants no task".to_owned());
        for task in tasks {
            let Some(resource) = task.selector.resource() else {
                continue;
            };
            match self
                .open_task(
                    initiator.clone(),
                    id,
                    &task.task_id,
                    &resource.to_string(),
                    Vec::new(),
                )
                .await
            {
                Ok(session) => return Ok(session),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Ends the grace of every ring of this Host that an active membership it is a member of keeps
    /// retiring, once the ring activated its new key: the cutover names each stream the
    /// membership fences under the ring from the first sequence the new key seals, and is
    /// stream-less only when this Host signs none (WP-5.2, owner decision). A stream engine that
    /// cannot say which streams it signs sends nothing. Answers how many rings were cut over.
    pub async fn cutover_due(&self, initiator: Initiator) -> usize {
        let mut done = 0;
        for (id, held) in self.store.memberships() {
            if held.role != Role::Member || held.status != Status::Active {
                continue;
            }
            let Some((manifest, ..)) = &held.manifest else {
                continue;
            };
            for pin in manifest
                .ring_pins
                .iter()
                .filter(|pin| pin.owner == Role::Member && !pin.retiring)
            {
                let retiring = manifest
                    .ring_pins
                    .iter()
                    .filter(|other| {
                        other.owner == Role::Member && other.ring == pin.ring && other.retiring
                    })
                    .map(|other| other.epoch)
                    .max();
                let Some(ring) = self.rings.iter().find(|ring| ring.id() == pin.ring) else {
                    continue;
                };
                // Activated: the active key is one the current pin's set published and the
                // retiring one did not. A key a later rotation prepublished meanwhile waits for
                // its own re-pin, which this cutover's grace holds back: it never holds the
                // cutover back in turn (BUG-0104).
                let activated = retiring.is_some_and(|retired| {
                    ring.active_published_epoch()
                        .ok()
                        .flatten()
                        .is_some_and(|published| published > retired && published <= pin.epoch)
                });
                if !activated {
                    continue;
                }
                let streams = match self.due_streams(&id, ring) {
                    Ok(streams) => streams,
                    Err(error) => {
                        tracing::warn!(
                            event.name = "host.membership.cutover_failed",
                            component = "host",
                            membership_id = %uuid_text(&id),
                            ring = %pin.ring,
                            error = %error,
                            "a ring's streams are unknown: no cutover is sent, the next pass tries again"
                        );
                        continue;
                    }
                };
                let sent = async {
                    let mut session = self.any_session(&initiator, &id, &manifest.tasks).await?;
                    let mut chunks: Vec<&[(String, u64)]> =
                        streams.1.chunks(super::record::MAX_STREAMS).collect();
                    if chunks.is_empty() {
                        chunks.push(&[]);
                    }
                    for chunk in chunks {
                        session
                            .cutover(&Cutover {
                                ring: pin.ring.clone(),
                                epoch: pin.epoch,
                                streams: chunk.to_vec(),
                            })
                            .await?;
                    }
                    Ok::<_, MembershipError>(())
                }
                .await;
                match sent {
                    Ok(()) => {
                        done += 1;
                        if let (Some(engine), false) = (self.streams, streams.1.is_empty())
                            && let Err(error) = engine.journaled(&pin.ring, &streams.0, &streams.1)
                        {
                            tracing::warn!(
                                event.name = "host.membership.cutover_failed",
                                component = "host",
                                membership_id = %uuid_text(&id),
                                ring = %pin.ring,
                                error = %error,
                                "a journaled cutover could not be recorded: the next pass sends it again"
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        event.name = "host.membership.cutover_failed",
                        component = "host",
                        membership_id = %uuid_text(&id),
                        ring = %pin.ring,
                        error = %error,
                        "a ring's cutover could not be sent: the next pass tries again"
                    ),
                }
            }
        }
        done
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
                    super::record::TaskType::DecisionsShip | super::record::TaskType::EventsShip
                )
            }) {
                engine.due(&crate::composition::Subscribed {
                    membership_id: id,
                    task_type: task.task_type,
                    task_id: &task.task_id,
                    required: task.required,
                    epoch: manifest.epoch,
                    selector: &task.selector,
                    coordinator_boot_id: None,
                })?;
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
        // A ring moved since the coordinator last saw it is re-pinned, and a key activated since
        // cut over, before anything is shipped: a batch shipped under a set the coordinator does
        // not pin yet is answered `unverifiable`, and its subscription would wait for the
        // membership pass (BUG-0409). Nothing is sent when nothing moved.
        self.repin_due(initiator.clone()).await;
        self.cutover_due(initiator.clone()).await;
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
                        membership_id = %uuid_text(&id),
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
                        super::record::TaskType::DecisionsShip
                            | super::record::TaskType::EventsShip
                    )
                })
                .collect();
            let ids: Vec<String> = tasks.iter().map(|task| task.task_id.clone()).collect();
            if let Err(error) = engine.retain(&id, &ids) {
                tracing::warn!(
                    event.name = "host.membership.ship_failed",
                    component = "host",
                    membership_id = %uuid_text(&id),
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
                            membership_id = %uuid_text(&id),
                            task = %task.task_id,
                            error = %error,
                            "a ship task's streams could not be read: the next round tries again"
                        );
                        round.behind = true;
                        continue;
                    }
                };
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
                                membership_id = %uuid_text(&id),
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
                membership_id = %uuid_text(&subscription.membership_id),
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
        match self
            .ship_on(initiator, subscription, task, resource, engine, kept, held)
            .await
        {
            Ok((stream, held)) => {
                kept.put(&key, held);
                Ok(stream)
            }
            Err(error) => {
                // A session that failed is closed: the next round opens another.
                kept.put(&key, None);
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
                        membership_id = %uuid_text(&subscription.membership_id),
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
                membership_id = %uuid_text(&subscription.membership_id),
                task = %subscription.task_id,
                error = %error,
                "an unshipped stream could not be reported: the next pass reports it again"
            );
        }
    }

    /// The active key of `ring` and the streams of membership `id` it cuts over, in order.
    fn due_streams(
        &self,
        id: &[u8; 16],
        ring: &Ring,
    ) -> Result<(String, Vec<(String, u64)>), String> {
        use permguard_core::keys::Sign as _;
        let kid = ring
            .active_key_id()
            .map_err(|error| error.to_string())?
            .as_str()
            .to_owned();
        let mut streams = match self.streams {
            Some(engine) => engine.due(id, ring.id(), &kid)?,
            None => Vec::new(),
        };
        streams.sort();
        streams.dedup();
        if streams.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err("a stream is due from two sequences".to_owned());
        }
        Ok((kid, streams))
    }

    /// Re-pins every ring of this Host that an active membership it is a member of pins at an
    /// older epoch, or under a binding the ring has since issued again (WP-4.5, BUG-0442): one
    /// task session per ring and membership, on the first task that takes one. A failure is
    /// logged and the next one tried; answers how many were re-pinned.
    pub async fn repin_due(&self, initiator: Initiator) -> usize {
        let mut done = 0;
        for (id, held) in self.store.memberships() {
            if held.role != Role::Member || held.status != Status::Active {
                continue;
            }
            let Some((manifest, ..)) = &held.manifest else {
                continue;
            };
            for pin in manifest
                .ring_pins
                .iter()
                .filter(|pin| pin.owner == Role::Member && !pin.retiring)
            {
                // A set at a later epoch, or the pinned set bound again: an identity rotation,
                // or a renewal, has the ring issue the binding of the same set anew, which the
                // coordinator's pin must carry before it verifies a batch again (BUG-0442).
                let lagging = self
                    .rings
                    .iter()
                    .find(|ring| ring.id() == pin.ring)
                    .and_then(|ring| super::statement_of(ring).ok())
                    .is_some_and(|statement| {
                        statement.epoch > pin.epoch
                            || (statement.epoch == pin.epoch && statement.binding != pin.binding)
                    });
                if !lagging {
                    continue;
                }
                let repinned = async {
                    let mut session = self.any_session(&initiator, &id, &manifest.tasks).await?;
                    self.repin(initiator.clone(), &mut session, &pin.ring).await
                }
                .await;
                match repinned {
                    Ok(()) => done += 1,
                    Err(error) => tracing::warn!(
                        event.name = "host.membership.repin_failed",
                        component = "host",
                        membership_id = %uuid_text(&id),
                        ring = %pin.ring,
                        error = %error,
                        "a ring could not be re-pinned: the next pass tries again, and its key waits"
                    ),
                }
            }
        }
        done
    }

    /// Opens a task session of `id` over `resource` (WP-4.3): only the member opens one. The
    /// lease is verified under the coordinator's pinned operations key, bound to this
    /// connection and this incarnation, and kept; evidence, when given, is appraised first and
    /// the revised manifest accepted as the exact successor.
    /// A coordinator that moved past the epoch held is synced with once, and the session asked
    /// for again (WP-4.5, after the review: its own rings re-pinned).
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
            MembershipError::Unknown(format!("no membership `{}`", uuid_text(id)))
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
            && held
                .granted()
                .iter()
                .any(|task| task.task_id == task_id && task.task_type.kind().is_some())
        {
            return Err(MembershipError::MembershipConflict(format!(
                "the `control` membership {} of the coordinator {} is ignored: this Host's \
                 `control` coordinator is another",
                uuid_text(id),
                uuid_text(coordinator)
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
            self.accept_revision(initiator.clone(), id, &opened.peer, envelope, now)?;
        }
        let held = self.store.membership(id).ok_or_else(|| {
            MembershipError::Storage("the membership is no longer held".to_owned())
        })?;
        let Some((manifest, ..)) = &held.manifest else {
            return Err(MembershipError::Storage("no manifest held".to_owned()));
        };
        let statements = self.store.statements_held(id, manifest.epoch);
        let lease = super::verify_lease(&answer.lease, &opened.peer, manifest, &statements)?;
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
                uuid_text(id)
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
