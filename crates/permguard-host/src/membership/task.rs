// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Task sessions, leases and fencing (WP-4.3; owner decisions of 2026-10-10).
//!
//! The member opens every task session; the coordinator never dials. On a proven `task`
//! session naming one membership and one task, the first frame is a [`LeaseRequest`]: the
//! coordinator finds the membership active, the peer its member and the epoch its own, admits
//! the task over the resource ([`super::appraisal::Appraisal::admit`]), refuses a second
//! incarnation of the member while another holds an open session (the clone alarm), and signs a
//! [`Lease`] bound to the connection. Every later frame is a [`TaskMessage`], fenced on its epoch
//! and on the lease's expiry before the task's handler (WP-4.4) sees it.
//!
//! | Observation                         | Answer                                                    |
//! | ----------------------------------- | --------------------------------------------------------- |
//! | an epoch below the current one      | `epoch_stale`, audited, the session ended                 |
//! | an epoch above any issued           | `epoch_unknown`, audited, the membership held until revoked |
//! | the lease expired                   | `lease_expired`, the session ended                        |
//! | another boot id holds a session     | `clone_suspected`, the membership suspended, a clone alarm |
//! | the clock in anomaly                | no new lease (`unavailable`)                              |

use permguard_core::encoding::hex;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_core::domains::protected;
use permguard_core::keys::Sign as _;
use permguard_core::{AuditEvent, AuditOutcome, Fact, Subject};
use permguard_objects::cose::Sign1;

use super::appraisal::{Appraisal, Evidence};
use super::record::{
    LastSession, Lease, LeaseAnswer, LeaseRequest, Limits, MessageKind, ProgressAnswer, Status,
    TaskAnswer, TaskMessage, TaskProgress, TaskType, WatchRequest, channel_binding,
};
use super::replay::{Gate, message_digest};
use super::watch::{Hub, LeaseFence, Watch};
use super::{
    APPRAISE, AUDIT_APPRAISED, AUDIT_SUSPENDED, DOMAIN, Held, MembershipError, Offered, SUSPEND,
};
use crate::identity::Verified;
use crate::identity::record::{subject, uuid_text};
use crate::keys::ring::HOST_OPERATIONS;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{Applied, Begin, Failure, Outcome};
use crate::session::record::EXPORTER_BYTES;
use crate::session::{Refusal, Session, TaskRefusal, TaskSession, Watching};

/// A lease was issued (`security`).
pub const AUDIT_LEASE_ISSUED: &str = "host.membership.lease_issued";
/// A message or lease request named an epoch below the membership's (`security`).
pub const AUDIT_EPOCH_STALE: &str = "host.membership.epoch_stale";
/// A message or lease request named an epoch this coordinator never issued (`security`).
pub const AUDIT_EPOCH_UNKNOWN: &str = "host.membership.epoch_unknown";
/// Two incarnations of one member, two boot ids, at once (`security`).
pub const AUDIT_CLONE_ALARM: &str = "host.membership.clone_alarm";
/// A stream the coordinator ingests found forked: the incident, the membership suspended
/// (WP-5.3, owner decision).
pub const AUDIT_STREAM_FORKED: &str = "host.stream.forked";
/// A member's audit checkpoint that does not continue the trail the coordinator keeps: a sealed
/// day rewritten (`security`, BUG-0154).
pub const AUDIT_CHECKPOINT_FORKED: &str = "host.audit_checkpoint_forked";
/// A membership held for review, a mutation of the store.
pub const AUDIT_HELD: &str = "host.membership.held";
/// A re-pin presenting a set below the pin (`security`, WP-4.5).
pub const AUDIT_REPIN_ROLLBACK: &str = "host.membership.repin_rollback";
/// A re-pin presenting another set at the pinned epoch (`security`, WP-4.5).
pub const AUDIT_REPIN_EQUIVOCATION: &str = "host.membership.repin_equivocation";
/// The operation that holds a membership for review.
pub const HOLD: &str = "members.hold";

/// One open task session, as the coordinator holds it in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Live {
    pub task_id: String,
    pub epoch: u64,
    /// The member's space, as the session's registration names it.
    pub member_plane_id: [u8; 16],
    pub member_boot_id: [u8; 16],
    pub coordinator_boot_id: [u8; 16],
    pub opened_at: u64,
    pub expires_at: u64,
}

/// The open task sessions, by membership (owner decision: in memory, the connection alive). On a
/// backend other instances share they are its store's, so the clone alarm sees a session another
/// instance holds (iteration 03, WP-28.4).
#[derive(Default)]
pub struct LiveSessions {
    sessions: Mutex<BTreeMap<[u8; 16], BTreeMap<u64, Live>>>,
    next: Mutex<u64>,
    shared: Option<Arc<dyn SessionStore>>,
    /// By membership, the incarnation last refused for another's open session, and when it was
    /// first: the clone alarm waits on it (BUG-0411). One a membership, so a member naming boot ids
    /// of its own invention grows nothing.
    suspected: Mutex<BTreeMap<[u8; 16], Suspected>>,
}

/// An incarnation refused for another's open session, by its boot id, and when it first was.
type Suspected = ([u8; 16], u64);

impl std::fmt::Debug for LiveSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveSessions").finish_non_exhaustive()
    }
}

/// Where the open task sessions of every instance are kept, on a backend they share (WP-28.4).
pub trait SessionStore: Send + Sync {
    /// Opens `live` for `membership_id` as [`LiveSessions`] opens one, whichever instance holds
    /// the others: answers the session's key.
    fn open(
        &self,
        membership_id: &[u8; 16],
        live: &Live,
        now: u64,
        max_concurrency: u64,
    ) -> Result<String, Unopened>;

    /// Closes the session `key`.
    fn close(&self, membership_id: &[u8; 16], key: &str);

    /// The epoch the session `key` runs under now.
    fn set_epoch(&self, membership_id: &[u8; 16], key: &str, epoch: u64);

    /// The open sessions of `membership_id`, on every instance, their leases running at `now`.
    fn of(&self, membership_id: &[u8; 16], now: u64) -> Vec<Live>;

    /// Whether a session of the member space `plane_id` under the boot `boot_id`, on any
    /// instance, holds a lease running at `now`; a store that cannot say answers `true`, so no
    /// registration replaces a boot it cannot see ended.
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16], now: u64) -> bool;
}

/// What a composition hands the Host for its task sessions, as a backend's handle: the sessions of
/// a coordinating space, made for its plane id, every instance's.
#[derive(Clone)]
pub struct SharedSessions(
    pub Arc<dyn Fn(crate::spaces::PlaneId) -> Arc<dyn SessionStore> + Send + Sync>,
);

/// Why a session was not opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unopened {
    /// Another incarnation of the member holds this open session.
    Clone(Live),
    /// The task holds its signed `max_concurrency` of running sessions.
    Busy,
    /// The store of the sessions every instance holds did not answer: nothing is opened.
    Unavailable(String),
}

/// Holds one session open; dropped with its connection.
#[derive(Debug)]
pub struct Opened {
    sessions: Arc<LiveSessions>,
    membership_id: [u8; 16],
    key: OpenedKey,
}

/// Where an open session is held: this instance's memory, or the store every instance shares.
#[derive(Debug)]
enum OpenedKey {
    Local(u64),
    Shared(String),
}

impl Opened {
    /// The epoch the session's lease now runs under: a re-pin leases it again (WP-4.5).
    fn set_epoch(&self, epoch: u64) {
        let key = match &self.key {
            OpenedKey::Local(key) => *key,
            OpenedKey::Shared(key) => {
                if let Some(shared) = &self.sessions.shared {
                    shared.set_epoch(&self.membership_id, key, epoch);
                }
                return;
            }
        };
        if let Some(live) = self
            .sessions
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&self.membership_id)
            .and_then(|open| open.get_mut(&key))
        {
            live.epoch = epoch;
        }
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let key = match &self.key {
            OpenedKey::Local(key) => *key,
            OpenedKey::Shared(key) => {
                if let Some(shared) = &self.sessions.shared {
                    shared.close(&self.membership_id, key);
                }
                return;
            }
        };
        let mut sessions = self
            .sessions
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = sessions.get_mut(&self.membership_id) {
            open.remove(&key);
            if open.is_empty() {
                sessions.remove(&self.membership_id);
            }
        }
    }
}

impl LiveSessions {
    /// The sessions `store` keeps for every instance that shares it (WP-28.4).
    pub fn shared(store: Arc<dyn SessionStore>) -> Self {
        Self {
            shared: Some(store),
            ..Self::default()
        }
    }

    /// Opens `live` for `membership_id`, unless another incarnation of the member holds an open
    /// session whose lease runs at `now` (that one is answered), or its task already holds
    /// `max_concurrency` running sessions (WP-4.4).
    pub(crate) fn open(
        self: &Arc<Self>,
        membership_id: [u8; 16],
        live: Live,
        now: u64,
        max_concurrency: u64,
    ) -> Result<Opened, Unopened> {
        if let Some(shared) = &self.shared {
            let key = shared.open(&membership_id, &live, now, max_concurrency)?;
            return Ok(Opened {
                sessions: Arc::clone(self),
                membership_id,
                key: OpenedKey::Shared(key),
            });
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let open = sessions.entry(membership_id).or_default();
        if let Some(other) = open
            .values()
            .find(|other| other.member_boot_id != live.member_boot_id && now < other.expires_at)
        {
            return Err(Unopened::Clone(other.clone()));
        }
        let running = open
            .values()
            .filter(|other| other.task_id == live.task_id && now < other.expires_at)
            .count();
        if u64::try_from(running).unwrap_or(u64::MAX) >= max_concurrency {
            return Err(Unopened::Busy);
        }
        let key = {
            let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            *next += 1;
            *next
        };
        open.insert(key, live);
        Ok(Opened {
            sessions: Arc::clone(self),
            membership_id,
            key: OpenedKey::Local(key),
        })
    }

    /// An open session of `membership_id` from another incarnation than `boot_id`, its lease
    /// running at `now`.
    fn conflict(&self, membership_id: &[u8; 16], boot_id: &[u8; 16], now: u64) -> Option<Live> {
        // On a shared store a session that does not read is no conflict here: the open repeats
        // the check where it inserts, and refuses when the store does not answer.
        if let Some(shared) = &self.shared {
            return shared
                .of(membership_id, now)
                .into_iter()
                .find(|other| other.member_boot_id != *boot_id && now < other.expires_at);
        }
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(membership_id)?
            .values()
            .find(|other| other.member_boot_id != *boot_id && now < other.expires_at)
            .cloned()
    }

    /// Whether the incarnation `boot_id` of `membership_id`, refused for another's open session at
    /// `now`, has been refused so for `grace` seconds: long enough for the listener to have dropped
    /// a connection gone without a close, so the other session is a live incarnation (BUG-0411).
    /// The first refusal is kept, and forgotten once the alarm is due; a grace of zero is due at
    /// once.
    fn conflict_lasted(
        &self,
        membership_id: &[u8; 16],
        boot_id: &[u8; 16],
        now: u64,
        grace: u64,
    ) -> Lasted {
        if grace == 0 {
            return Lasted::Due;
        }
        let mut suspected = self
            .suspected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match suspected.get(membership_id) {
            Some((boot, first)) if boot == boot_id => {
                if now.saturating_sub(*first) >= grace {
                    suspected.remove(membership_id);
                    Lasted::Due
                } else {
                    Lasted::Waiting { first: *first }
                }
            }
            _ => {
                suspected.insert(*membership_id, (*boot_id, now));
                Lasted::First
            }
        }
    }

    /// Forgets the refusal [`LiveSessions::conflict_lasted`] keeps of `membership_id`: a session
    /// of it opened, so no other incarnation held one.
    fn conflict_cleared(&self, membership_id: &[u8; 16]) {
        self.suspected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(membership_id);
    }

    /// The open sessions of `membership_id`.
    pub fn of(&self, membership_id: &[u8; 16]) -> Vec<Live> {
        if let Some(shared) = &self.shared {
            return shared.of(membership_id, permguard_core::time::unix_now());
        }
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(membership_id)
            .map(|open| open.values().cloned().collect())
            .unwrap_or_default()
    }
}

/// The live sessions as the coordinating space's registrations read them
/// (`req1-iam-community.md` Key registration): another boot of a space beside a session of the
/// boot its registration holds, its lease running, is a clone (SEC-007).
impl crate::membership::registration::registrar::Sessions for LiveSessions {
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16]) -> bool {
        let now = permguard_core::time::unix_now();
        if let Some(shared) = &self.shared {
            return shared.live(plane_id, boot_id, now);
        }
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .flat_map(BTreeMap::values)
            .any(|live| {
                live.member_plane_id == *plane_id
                    && live.member_boot_id == *boot_id
                    && now < live.expires_at
            })
    }
}

/// How long an incarnation has been refused for another's open session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lasted {
    /// Refused so for the first time.
    First,
    /// Refused so since `first`, inside the grace.
    Waiting { first: u64 },
    /// Refused so for the whole grace: the other session is a live incarnation.
    Due,
}

/// What a task's handler is told of the message it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskContext {
    pub membership_id: [u8; 16],
    pub task_id: String,
    pub task_type: TaskType,
    /// The contract version the task speaks (WP-4.4).
    pub version: u64,
    pub epoch: u64,
    pub resource: String,
    /// The task's signed selector, as the lease carries it (WP-7.2a): whether the session's
    /// resource reaches below itself is the task's to say, never the handler's to assume.
    pub selector: permguard_core::authz::Selector,
    pub member: [u8; 16],
    pub request_id: String,
    /// The task's signed limits: `max_batch_records` and `retention_seconds` are the handler's
    /// to apply (WP-4.4, owner decision).
    pub limits: Limits,
    /// The channel binding of the session's lease: exporter-bound, one per connection, what a
    /// handler binds an answer to this session with (WP-4.7).
    pub channel_binding: [u8; 32],
}

/// The handler a Plane registers for a task type and version (WP-4.4; none ships before
/// WP-4.7 and WP-7.x, so a declared contract answers `not_served_yet` until then).
pub trait TaskHandler: Send + Sync {
    /// Answers one message's body, or refuses it with a stable code; the session stays open.
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal>;

    /// [`TaskHandler::handle`] for a handler that may report an incident on the membership it
    /// answers for (WP-5.3); what the session calls.
    fn handle_with(
        &self,
        context: &TaskContext,
        body: &[u8],
        incidents: &dyn Incidents,
    ) -> Result<Vec<u8>, Refusal> {
        let _ = incidents;
        self.handle(context, body)
    }

    /// Whether the replay window may keep its answers on disk. A handler whose answers carry what
    /// may be kept nowhere, the keys `zone.secrets` delivers, answers a repeat itself (WP-4.7).
    fn keeps_answers(&self) -> bool {
        true
    }
}

/// What a task handler reports beyond its answer: an incident that suspends the membership it
/// answers for (WP-5.3, owner decision).
pub trait Incidents {
    /// Records the stream at `stream` found forked at `at_seq` in the `security` trail, then
    /// suspends the membership: a `suspended` manifest, a new epoch.
    fn stream_forked(&self, stream: &str, at_seq: u64) -> Result<(), String>;

    /// Records in the `security` trail that the member's checkpoint of `trail`, `offered`, does
    /// not continue the one the coordinator keeps, `kept` (BUG-0154). A double that records
    /// nothing answers `Ok`.
    fn audit_forked(&self, trail: &str, kept: [u8; 32], offered: [u8; 32]) -> Result<(), String> {
        let _ = (trail, kept, offered);
        Ok(())
    }
}

/// The incidents of one task session, against its membership.
struct SessionIncidents<'a> {
    coordinating: &'a super::service::Coordinating,
    peer: &'a Verified,
    membership_id: [u8; 16],
    task_id: &'a str,
    now: u64,
}

impl Incidents for SessionIncidents<'_> {
    fn audit_forked(&self, trail: &str, kept: [u8; 32], offered: [u8; 32]) -> Result<(), String> {
        let (kept, offered) = (
            format!("sha256:{}", hex(&kept)),
            format!("sha256:{}", hex(&offered)),
        );
        self.coordinating.observe(
            AUDIT_CHECKPOINT_FORKED,
            self.peer,
            &uuid_text(&self.membership_id),
            &[
                ("task", Fact::Text(self.task_id)),
                ("trail", Fact::Text(trail)),
                ("kept", Fact::Text(&kept)),
                ("offered", Fact::Text(&offered)),
            ],
        );
        Ok(())
    }

    fn stream_forked(&self, stream: &str, at_seq: u64) -> Result<(), String> {
        // Reported again on every delivery until the membership is suspended, once: a
        // suspension that failed is retried, a done one neither recorded nor tried twice (after
        // the review).
        if self
            .coordinating
            .store
            .membership(&self.membership_id)
            .is_some_and(|held| held.status != Status::Active)
        {
            return Ok(());
        }
        self.coordinating.observe(
            AUDIT_STREAM_FORKED,
            self.peer,
            &uuid_text(&self.membership_id),
            &[
                ("task", Fact::Text(self.task_id)),
                ("stream", Fact::Text(stream)),
                ("at_seq", Fact::Uint(at_seq)),
            ],
        );
        self.coordinating
            .suspend_member(self.peer, &self.membership_id, self.now)
            .map_err(|error| error.to_string())
    }
}

/// A handler a Plane provides once it is composed, after the Host built its task sessions
/// (WP-7.12): until the Plane fills it, it answers `not_served_yet`, as an unregistered contract
/// does.
#[derive(Default)]
pub struct Deferred(std::sync::OnceLock<Arc<dyn TaskHandler>>);

impl std::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Deferred(filled: {})", self.0.get().is_some())
    }
}

impl Deferred {
    /// Fills it with `handler`; it is filled once, and a second Plane's handler is refused.
    pub fn fill(&self, handler: Arc<dyn TaskHandler>) -> Result<(), MembershipError> {
        self.0.set(handler).map_err(|_| {
            MembershipError::Invalid("a deferred task handler is filled once".to_owned())
        })
    }

    fn unserved() -> Refusal {
        refusal(
            codes::host::NOT_SERVED_YET,
            "the Plane that serves this task is not composed",
        )
    }
}

impl TaskHandler for Deferred {
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        match self.0.get() {
            Some(handler) => handler.handle(context, body),
            None => Err(Self::unserved()),
        }
    }

    fn handle_with(
        &self,
        context: &TaskContext,
        body: &[u8],
        incidents: &dyn Incidents,
    ) -> Result<Vec<u8>, Refusal> {
        match self.0.get() {
            Some(handler) => handler.handle_with(context, body, incidents),
            None => Err(Self::unserved()),
        }
    }

    fn keeps_answers(&self) -> bool {
        self.0.get().is_none_or(|handler| handler.keeps_answers())
    }
}

/// The task handlers by task type and contract version (WP-4.4). A contract a Plane declared
/// without registering its handler answers `not_served_yet`.
#[derive(Clone, Default)]
pub struct TaskHandlers(BTreeMap<(TaskType, u64), Arc<dyn TaskHandler>>);

impl std::fmt::Debug for TaskHandlers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

impl TaskHandlers {
    /// These and `handler` for `task` at `version`; a second handler of the same contract is
    /// refused, so each resolves to exactly one (WP-4.7).
    pub fn register(
        mut self,
        task: TaskType,
        version: u64,
        handler: Arc<dyn TaskHandler>,
    ) -> Result<Self, MembershipError> {
        if self.0.contains_key(&(task, version)) {
            return Err(MembershipError::Invalid(format!(
                "a second handler of `{}` version {version}",
                task.as_str()
            )));
        }
        self.0.insert((task, version), handler);
        Ok(self)
    }

    /// Whether a handler serves `task` at `version`.
    pub fn serves(&self, task: TaskType, version: u64) -> bool {
        self.0.contains_key(&(task, version))
    }
}

/// What the coordinator's task sessions share: the open sessions, the appraisal, the handlers, the
/// rate windows and the watches.
#[derive(Debug)]
pub struct Tasks {
    pub live: Arc<LiveSessions>,
    pub appraisal: Arc<Appraisal>,
    pub handlers: TaskHandlers,
    /// The messages of the last minute, by membership and task (WP-4.4).
    pub rates: Rates,
    /// Where handlers publish watch hints (WP-4.4).
    pub hub: Arc<Hub>,
    /// How long a quiet watch waits before its heartbeat.
    pub watch_heartbeat: std::time::Duration,
    /// How long an incarnation refused for another's open session is refused so before the clone
    /// alarm: the time the listener takes to drop a connection gone without a close
    /// ([`permguard_core::Limits::dead_peer_noticed_within`]), so a member restarted while a cut
    /// path kept its old sessions is not taken for a clone (BUG-0411). Zero raises it at once.
    pub clone_grace: std::time::Duration,
}

impl Default for Tasks {
    fn default() -> Self {
        Self {
            live: Arc::default(),
            appraisal: Arc::default(),
            handlers: TaskHandlers::default(),
            rates: Rates::default(),
            hub: Arc::default(),
            watch_heartbeat: super::watch::HEARTBEAT,
            clone_grace: std::time::Duration::ZERO,
        }
    }
}

/// When each of a task's messages of the last minute arrived, by membership and task.
type Taken = BTreeMap<([u8; 16], String), std::collections::VecDeque<u64>>;

/// The messages each task took in its last minute, against its signed `max_rate_per_minute`.
#[derive(Debug, Default)]
pub struct Rates(Mutex<Taken>);

impl Rates {
    /// Counts one message of `task_id` of `membership_id` at `now`, unless the task took
    /// `max_per_minute` in the minute before.
    fn admit(
        &self,
        membership_id: &[u8; 16],
        task_id: &str,
        max_per_minute: u64,
        now: u64,
    ) -> bool {
        let mut rates = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = rates
            .entry((*membership_id, task_id.to_owned()))
            .or_default();
        while taken.front().is_some_and(|at| at.saturating_add(60) <= now) {
            taken.pop_front();
        }
        if u64::try_from(taken.len()).unwrap_or(u64::MAX) >= max_per_minute {
            return false;
        }
        taken.push_back(now);
        true
    }
}

fn refusal(code: &'static str, reason: impl Into<String>) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

fn ended(code: &'static str, reason: impl Into<String>) -> TaskRefusal {
    TaskRefusal {
        refusal: refusal(code, reason),
        end: true,
    }
}

fn of(error: MembershipError) -> Refusal {
    refusal(super::service::code_of(&error), error.to_string())
}

impl super::service::Coordinating {
    /// Writes a `security` record of a task session's observation; a record refused is logged,
    /// never answered to the peer as anything but the refusal it accompanies.
    fn observe(&self, action: &str, peer: &Verified, target: &str, facts: &[(&str, Fact<'_>)]) {
        let who = subject(&peer.host_id);
        let event = AuditEvent::new(action, Subject::System(&who))
            .on(target)
            .with_outcome(AuditOutcome::Ok)
            .with_facts(facts);
        if let Err(error) = self.mutations.project(&event) {
            tracing::error!(
                event.name = "host.membership.task_unrecorded",
                component = "host",
                action = action,
                error = %error,
                "a task session observation could not be recorded in the security trail"
            );
        }
    }

    /// The epoch a peer named against the membership's: stale and unknown are refused and
    /// audited, unknown also holds the membership for review.
    fn fence(
        &self,
        peer: &Verified,
        held: &Held,
        task_id: &str,
        named: u64,
        now: u64,
    ) -> Result<(), Refusal> {
        let id = held.request.membership_id;
        let target = uuid_text(&id);
        let current = held.epoch();
        if named < current {
            self.observe(
                AUDIT_EPOCH_STALE,
                peer,
                &target,
                &[
                    ("task", Fact::Text(task_id)),
                    ("presented", Fact::Uint(named)),
                    ("current", Fact::Uint(current)),
                ],
            );
            return Err(refusal(
                codes::host::EPOCH_STALE,
                format!("epoch {named} is behind the membership's {current}: sync and ask again"),
            ));
        }
        if named > current {
            self.observe(
                AUDIT_EPOCH_UNKNOWN,
                peer,
                &target,
                &[
                    ("task", Fact::Text(task_id)),
                    ("presented", Fact::Uint(named)),
                    ("current", Fact::Uint(current)),
                ],
            );
            if let Err(error) = self.hold(peer, &id, named, now) {
                tracing::error!(
                    event.name = "host.membership.hold_failed",
                    component = "host",
                    membership_id = %target,
                    error = %error,
                    "a membership naming an unknown epoch could not be held for review"
                );
            }
            return Err(refusal(
                codes::host::EPOCH_UNKNOWN,
                format!("epoch {named} was never issued: the membership is held for review"),
            ));
        }
        Ok(())
    }

    fn hold(
        &self,
        peer: &Verified,
        id: &[u8; 16],
        seen: u64,
        now: u64,
    ) -> Result<(), MembershipError> {
        self.mutations
            .run(
                Begin {
                    domain: DOMAIN,
                    operation: HOLD,
                    action: AUDIT_HELD,
                    initiator: Initiator::System(subject(&peer.host_id)),
                    request: None,
                    target: Some(uuid_text(id)),
                },
                |applying| {
                    self.store
                        .hold(applying, id, seen, now)
                        .map_err(Failure::Refused)?;
                    Ok(Applied {
                        revision: 0,
                        target: Some(uuid_text(id)),
                        value: (),
                    })
                },
            )
            .map(|_| ())
            .map_err(|error| MembershipError::Storage(error.to_string()))
    }

    /// Suspends a membership on a clone alarm or a stream's fork: a `suspended` manifest, a new
    /// epoch.
    fn suspend_member(
        &self,
        peer: &Verified,
        id: &[u8; 16],
        now: u64,
    ) -> Result<(), MembershipError> {
        let coordinator = self.coordinator();
        let manifest =
            self.store
                .check_successor(&coordinator, id, Status::Suspended, None, now)?;
        let outcome = self
            .mutations
            .run(
                Begin {
                    domain: DOMAIN,
                    operation: SUSPEND,
                    action: AUDIT_SUSPENDED,
                    initiator: Initiator::System(subject(&peer.host_id)),
                    request: None,
                    target: Some(uuid_text(id)),
                },
                |applying| {
                    self.store
                        .transition(applying, &coordinator, &manifest, now)
                        .map_err(Failure::Refused)?;
                    Ok(Applied {
                        revision: 0,
                        target: Some(uuid_text(id)),
                        value: (),
                    })
                },
            )
            .map_err(|error| MembershipError::Storage(error.to_string()))?;
        match outcome {
            Outcome::Applied(()) => Ok(()),
            _ => Err(MembershipError::Storage(
                "the suspension answered without applying".to_owned(),
            )),
        }
    }

    /// Appraises the evidence a lease request brings, as `POST …/appraise` does, the member's
    /// Host as the appraiser: the revised manifest and its envelope.
    fn appraise_at_session(
        &self,
        peer: &Verified,
        id: &[u8; 16],
        evidence: Vec<Evidence>,
        now: u64,
    ) -> Result<Vec<u8>, MembershipError> {
        let coordinator = self.coordinator();
        let who = subject(&peer.host_id);
        let (manifest, _) = self.store.check_appraise(
            &coordinator,
            id,
            &Offered {
                appraisal: &self.tasks.appraisal,
                approvals: &[],
                evidence: &evidence,
                principal: &who,
            },
            false,
            None,
            now,
        )?;
        let outcome = self
            .mutations
            .run(
                Begin {
                    domain: DOMAIN,
                    operation: APPRAISE,
                    action: AUDIT_APPRAISED,
                    initiator: Initiator::System(who.clone()),
                    request: None,
                    target: Some(uuid_text(id)),
                },
                |applying| {
                    let (envelope, _) = self
                        .store
                        .transition(applying, &coordinator, &manifest, now)
                        .map_err(Failure::Refused)?;
                    Ok(Applied {
                        revision: 0,
                        target: Some(uuid_text(id)),
                        value: envelope,
                    })
                },
            )
            .map_err(|error| match error {
                crate::operations::mutation::MutationError::Refused(error) => error,
                other => MembershipError::Storage(other.to_string()),
            })?;
        match outcome {
            Outcome::Applied(envelope) => Ok(envelope),
            _ => Err(MembershipError::Storage(
                "the appraisal answered without applying".to_owned(),
            )),
        }
    }

    /// Opens a task session: the lease, or the refusal that ends the session.
    pub(super) fn open_lease(
        &self,
        session: &Session,
        peer: &Verified,
        exporter: &[u8; EXPORTER_BYTES],
        bytes: &[u8],
    ) -> Result<(Vec<u8>, Box<dyn TaskSession>), Refusal> {
        let request = LeaseRequest::decode(bytes)
            .map_err(|error| refusal(codes::common::INVALID_ARGUMENT, error.0))?;
        let id = request.membership_id;
        // The hello named the membership and the task; the request may name no other.
        if session.membership_id.as_deref() != Some(uuid_text(&id).as_str())
            || session.task.as_deref() != Some(request.task_id.as_str())
        {
            return Err(refusal(
                codes::common::INVALID_ARGUMENT,
                "the lease request names another membership or task than the session",
            ));
        }
        let member = super::service::registration_of(session)?;
        self.member_of(&id, member)?;
        let held = self
            .store
            .membership(&id)
            .filter(|held| {
                held.role == super::record::Role::Coordinator && held.request.member.is(member)
            })
            .ok_or_else(|| {
                refusal(
                    codes::host::MEMBERSHIP_UNKNOWN,
                    "no membership of that id names this member",
                )
            })?;
        // A revoked Host gets no lease, before the revocation's reading suspends its memberships;
        // and none while the revocations are too old to say (Revocation, Host compromised).
        self.store
            .revocations_stand(self.time.now_secs())
            .map_err(|error| refusal(codes::common::UNAVAILABLE, error.to_string()))?;
        if self.store.host_revoked(&peer.host_id) {
            return Err(refusal(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                "the Authority Plane revoked this Host: none of its memberships is leased",
            ));
        }
        if let Some(seen) = held.held_epoch {
            return Err(refusal(
                codes::host::MEMBERSHIP_HELD,
                format!("held for review since epoch {seen} was named: revoke it and enroll again"),
            ));
        }
        // No new lease while the clock is in anomaly; a lease's times are wall time.
        // A pending membership has no manifest, no epoch, no task yet: refused before any epoch
        // is read, so nothing pending is ever held.
        let Some((current, ..)) = held.manifest.clone() else {
            return Err(refusal(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                "the membership is pending: no task yet",
            ));
        };
        // No new lease while the clock is in anomaly; a lease's times are wall time.
        let now = self
            .time
            .lease_now()
            .map_err(|anomaly| refusal(codes::common::UNAVAILABLE, anomaly.to_string()))?;
        let now = u64::try_from(now).unwrap_or(0);
        self.fence(peer, &held, &request.task_id, request.epoch, now)?;
        if current.status != Status::Active {
            return Err(refusal(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                format!("the membership is {}: no task is leased", current.status),
            ));
        }
        // Silent past its `dormant_after`: no lease, before the dormancy pass suspends it (WP-4.6).
        // A lease is no mutation: one read a second short of the threshold may be signed as the
        // pass suspends; it names the superseded epoch, so its first message ends it.
        if self
            .store
            .dormancy(&id, now, self.time.downtime())
            .map_err(|error| refusal(codes::common::UNAVAILABLE, error.to_string()))?
            .is_some()
        {
            return Err(refusal(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                "the membership is dormant: no task is leased",
            ));
        }
        // The task and the resource, and no other incarnation open, before anything is written.
        let resource = Resource::parse(&request.resource)
            .map_err(|error| refusal(codes::common::INVALID_ARGUMENT, error.to_string()))?;
        let granted = current
            .tasks
            .iter()
            .find(|task| task.task_id == request.task_id)
            .ok_or_else(|| {
                refusal(
                    codes::common::INVALID_ARGUMENT,
                    format!("the membership grants no task `{}`", request.task_id),
                )
            })?;
        if !granted.selector.contains(&resource) {
            return Err(refusal(
                codes::common::INVALID_ARGUMENT,
                format!("`{resource}` is outside the task's selector"),
            ));
        }
        let target = uuid_text(&id);
        if let Some(other) = self.tasks.live.conflict(&id, &request.member_boot_id, now) {
            return Err(self.conflicted(peer, &id, &request, &other, now));
        }
        // The lease is the session's registration's: another boot than the one it registered
        // under is a copy of the space running beside it (SEC-007).
        if request.member_boot_id != member.boot_id {
            return Err(refusal(
                codes::host::CLONE_SUSPECTED,
                "the lease request names another boot than the session's registration: a clone",
            ));
        }

        // Evidence at the session revises the binding last, a new epoch (WP-4.2 owner decision).
        let (manifest, revised) = if request.evidence.is_empty() {
            (current, None)
        } else {
            let evidence = request
                .evidence
                .iter()
                .map(|(verifier, evidence)| Evidence {
                    verifier: verifier.clone(),
                    evidence: evidence.clone(),
                })
                .collect();
            let envelope = self
                .appraise_at_session(peer, &id, evidence, now)
                .map_err(of)?;
            let manifest = Sign1::decode(&envelope)
                .ok()
                .and_then(|sign1| super::record::Manifest::decode(sign1.payload_unverified()).ok())
                .ok_or_else(|| refusal(codes::common::UNAVAILABLE, "the revision does not read"))?;
            (manifest, Some(envelope))
        };
        let admitted = self
            .tasks
            .appraisal
            .admit(&manifest, &request.task_id, &resource, now)
            .map_err(of)?;
        let task = manifest
            .tasks
            .iter()
            .find(|task| task.task_id == request.task_id)
            .cloned()
            .ok_or_else(|| refusal(codes::common::INVALID_ARGUMENT, "no such task"))?;
        // A lease ends no later than the token it is issued under, nor the membership above it
        // (SEC-005).
        let expires_at = now
            .saturating_add(manifest.lease_policy.max_session_seconds)
            .min(admitted.not_after.unwrap_or(u64::MAX))
            .min(manifest.not_after)
            .min(session.expires_at);
        if expires_at <= now {
            return Err(refusal(
                codes::common::UNAUTHENTICATED,
                "the session's token has expired: no lease is issued under it",
            ));
        }
        let coordinator_boot_id = self.identity.boot_id();

        // Signed only by a key of the operations set the manifest pins: after a rotation the
        // member could not verify it, so none is issued until the re-pin (owner decision).
        let operations = self
            .keys
            .rings()
            .iter()
            .find(|ring| ring.id() == HOST_OPERATIONS)
            .cloned()
            .ok_or_else(|| refusal(codes::common::UNAVAILABLE, "no `host.operations` ring"))?;
        let active = operations
            .active_key_id()
            .map_err(|error| refusal(codes::common::UNAVAILABLE, error.to_string()))?;
        let pinned =
            super::pinned_kids(&manifest, &self.store.statements_held(&id, manifest.epoch));
        if !pinned.iter().any(|kid| kid == active.as_str()) {
            return Err(refusal(
                codes::common::UNAVAILABLE,
                "the operations key rotated past the one the manifest pins: re-pin first",
            ));
        }

        // Open, the clone check repeated under the lock that inserts, the task's signed
        // concurrency with it (WP-4.4).
        let opened = match self.tasks.live.open(
            id,
            Live {
                task_id: request.task_id.clone(),
                epoch: manifest.epoch,
                member_plane_id: member.plane_id,
                member_boot_id: request.member_boot_id,
                coordinator_boot_id,
                opened_at: now,
                expires_at,
            },
            now,
            task.limits.max_concurrency,
        ) {
            Ok(opened) => {
                self.tasks.live.conflict_cleared(&id);
                opened
            }
            Err(Unopened::Clone(other)) => {
                return Err(self.conflicted(peer, &id, &request, &other, now));
            }
            Err(Unopened::Unavailable(detail)) => {
                return Err(refusal(
                    codes::common::UNAVAILABLE,
                    format!("the task sessions could not be read: {detail}"),
                ));
            }
            Err(Unopened::Busy) => {
                return Err(refusal(
                    codes::host::TASK_BUSY,
                    format!(
                        "the task holds its {} running session(s): open one when another closes",
                        task.limits.max_concurrency
                    ),
                ));
            }
        };

        let lease = Lease {
            membership_id: id,
            task_id: request.task_id.clone(),
            epoch: manifest.epoch,
            coordinator: self.identity.host_id(),
            member: peer.host_id,
            coordinator_plane_id: manifest.coordinator.plane_id,
            member_plane_id: member.plane_id,
            coordinator_boot_id,
            member_boot_id: request.member_boot_id,
            selector: task.selector.clone(),
            resource: request.resource.clone(),
            limits: task.limits,
            issued_at: now,
            expires_at,
            channel_binding: channel_binding(exporter),
            binding_digest: admitted.binding,
        };
        // Signed only under a token that still stands.
        session.stands()?;
        let envelope = sign_lease(&operations, &lease).map_err(of)?;
        // The coordinator's own clock of the task's sessions, what `last_session_at` shows and
        // dormancy reads: kept before the lease is recorded and answered (WP-4.4).
        self.store
            .keep_last_session(
                &id,
                &request.task_id,
                &LastSession {
                    at: now,
                    member_boot_id: request.member_boot_id,
                },
            )
            .map_err(|error| refusal(codes::common::UNAVAILABLE, error.to_string()))?;
        // The member holds this manifest now: what the activation gate waits for (WP-4.5).
        self.store
            .keep_delivered(
                &id,
                &super::record::Delivered {
                    epoch: manifest.epoch,
                    at: now,
                },
            )
            .map_err(|error| refusal(codes::common::UNAVAILABLE, error.to_string()))?;
        // No lease without its record: the trail refusing it refuses the lease (fail closed).
        let (boot, coordinator_boot) = (hex(&request.member_boot_id), hex(&coordinator_boot_id));
        let who = subject(&peer.host_id);
        self.mutations
            .project(
                &AuditEvent::new(AUDIT_LEASE_ISSUED, Subject::System(&who))
                    .on(&target)
                    .with_outcome(AuditOutcome::Ok)
                    .with_facts(&[
                        ("task", Fact::Text(&request.task_id)),
                        ("epoch", Fact::Uint(manifest.epoch)),
                        ("resource", Fact::Text(&request.resource)),
                        ("member_boot_id", Fact::Text(&boot)),
                        ("coordinator_boot_id", Fact::Text(&coordinator_boot)),
                        ("expires_at", Fact::Uint(expires_at)),
                    ]),
            )
            .map_err(|error| {
                refusal(
                    codes::host::AUDIT_UNAVAILABLE,
                    format!("the lease could not be recorded: {error}"),
                )
            })?;

        let answer = LeaseAnswer {
            lease: envelope,
            manifest: revised,
        }
        .encode()
        .map_err(|error| refusal(codes::common::UNAVAILABLE, error.0))?;
        Ok((
            answer,
            Box::new(CoordinatorTask {
                coordinating: self.clone(),
                peer: peer.clone(),
                lease,
                task_type: task.task_type,
                version: task.version,
                watch: None,
                watching: false,
                _opened: opened,
            }),
        ))
    }

    /// A lease asked by an incarnation of the member while another holds an open session. The
    /// other may be a connection gone without a close, which the listener has not dropped yet: a
    /// member restarted behind a cut path (BUG-0411). Until that has had the time to happen the
    /// lease is refused `task_busy`, which the member retries; a conflict that outlasts it is a
    /// second live incarnation, and raises the clone alarm.
    fn conflicted(
        &self,
        peer: &Verified,
        id: &[u8; 16],
        request: &LeaseRequest,
        other: &Live,
        now: u64,
    ) -> Refusal {
        let grace = self.tasks.clone_grace;
        let grace = grace.as_secs() + u64::from(grace.subsec_nanos() > 0);
        let first = match self
            .tasks
            .live
            .conflict_lasted(id, &request.member_boot_id, now, grace)
        {
            Lasted::Due => return self.clone_alarm(peer, id, request, other, now),
            Lasted::First => {
                tracing::warn!(
                    event.name = "host.membership.clone_suspected",
                    component = "host",
                    membership_id = %uuid_text(id),
                    task = request.task_id.as_str(),
                    open_boot_id = %hex(&other.member_boot_id),
                    new_boot_id = %hex(&request.member_boot_id),
                    grace_seconds = grace,
                    "another incarnation of the member holds a session: refused until its \
                     connection is dropped, and taken for a clone if it still holds one after the \
                     grace"
                );
                now
            }
            Lasted::Waiting { first } => first,
        };
        refusal(
            codes::host::TASK_BUSY,
            format!(
                "another incarnation of this member holds a session, which may be a connection \
                 gone without a close: retry; it is taken for a clone if it still holds one in {}s",
                (first + grace).saturating_sub(now)
            ),
        )
    }

    /// A second incarnation of the member while another holds an open session: the alarm
    /// recorded, the membership suspended, the refusal answered.
    fn clone_alarm(
        &self,
        peer: &Verified,
        id: &[u8; 16],
        request: &LeaseRequest,
        other: &Live,
        now: u64,
    ) -> Refusal {
        let target = uuid_text(id);
        let (open, new) = (hex(&other.member_boot_id), hex(&request.member_boot_id));
        self.observe(
            AUDIT_CLONE_ALARM,
            peer,
            &target,
            &[
                ("task", Fact::Text(&request.task_id)),
                ("open_boot_id", Fact::Text(&open)),
                ("new_boot_id", Fact::Text(&new)),
            ],
        );
        if let Err(error) = self.suspend_member(peer, id, now) {
            tracing::error!(
                event.name = "host.membership.clone_unsuspended",
                component = "host",
                membership_id = %target,
                error = %error,
                "a membership with two incarnations of its member could not be suspended"
            );
        }
        refusal(
            codes::host::CLONE_SUSPECTED,
            "another incarnation of this member holds a session: the membership is suspended",
        )
    }
}

/// Signs `lease` under the coordinator's `host.operations` ring.
pub fn sign_lease(
    operations: &crate::keys::ring::Ring,
    lease: &Lease,
) -> Result<Vec<u8>, MembershipError> {
    let kid = operations
        .active_key_id()
        .map_err(|error| MembershipError::Ring(error.to_string()))?;
    let envelope = Sign1::sign_with(
        operations.suite(),
        protected::MEMBERSHIP_LEASE,
        kid.as_str().as_bytes(),
        lease.encode()?,
        |bytes| {
            let signature = operations.sign(bytes).map_err(|error| error.to_string())?;
            if signature.key_id() != &kid {
                return Err("the signing key rotated mid-signature".to_owned());
            }
            Ok(signature.bytes().to_vec())
        },
    )
    .map_err(|error| MembershipError::Ring(error.to_string()))?;
    envelope
        .encode()
        .map_err(|error| MembershipError::Ring(error.to_string()))
}

/// The coordinator's side of one open task session.
struct CoordinatorTask {
    coordinating: super::service::Coordinating,
    peer: Verified,
    lease: Lease,
    task_type: TaskType,
    version: u64,
    /// The watch this session became, until the transport takes it.
    watch: Option<Box<dyn Watching>>,
    /// Whether the session became a watch: it takes no other message.
    watching: bool,
    _opened: Opened,
}

fn kept(code: &'static str, reason: impl Into<String>) -> TaskRefusal {
    TaskRefusal {
        refusal: refusal(code, reason),
        end: false,
    }
}

impl CoordinatorTask {
    /// Keeps a progress report the member sent for this session's task (WP-4.4).
    fn progress(&self, message: &TaskMessage, now: u64) -> Result<Vec<u8>, TaskRefusal> {
        let report = TaskProgress::decode(&message.body)
            .map_err(|error| kept(codes::common::INVALID_ARGUMENT, error.0))?;
        if report.membership_id != self.lease.membership_id
            || report.task_id != self.lease.task_id
            || report.manifest_epoch != self.lease.epoch
            || report.member_boot_id != self.lease.member_boot_id
        {
            return Err(kept(
                codes::common::INVALID_ARGUMENT,
                "the report names another membership, task, epoch or incarnation than its session",
            ));
        }
        self.coordinating
            .store
            .keep_progress(&report, &message.body, now)
            .map_err(|error| kept(super::service::code_of(&error), error.to_string()))?;
        let body = ProgressAnswer {
            report_seq: report.report_seq,
            received_at: now,
        }
        .encode()
        .map_err(|error| ended(codes::common::UNAVAILABLE, error.0))?;
        TaskAnswer {
            request_id: message.request_id.clone(),
            body,
        }
        .encode()
        .map_err(|error| ended(codes::common::UNAVAILABLE, error.0))
    }

    /// Re-pins the member's ring the message's statement names (WP-4.5): the manifest at the next
    /// epoch, answered with a new lease on this connection, so the session goes on.
    fn repin(&mut self, message: &TaskMessage, now: u64) -> Result<Vec<u8>, TaskRefusal> {
        let statement = super::record::RingStatement::decode(&message.body)
            .map_err(|error| kept(codes::common::INVALID_ARGUMENT, error.0))?;
        let id = self.lease.membership_id;
        let target = uuid_text(&id);
        if let Err(error) = self.coordinating.repin(&self.peer, &id, &statement, now) {
            // A set presented as current below the pin, or two sets at one epoch, is recorded.
            let observed = match &error {
                MembershipError::NotSuccessor(_) => Some(AUDIT_REPIN_ROLLBACK),
                MembershipError::Equivocation(_) => Some(AUDIT_REPIN_EQUIVOCATION),
                _ => None,
            };
            if let Some(action) = observed {
                self.coordinating.observe(
                    action,
                    &self.peer,
                    &target,
                    &[
                        ("ring", Fact::Text(&statement.ring)),
                        ("epoch", Fact::Uint(statement.epoch)),
                    ],
                );
            }
            return Err(kept(super::service::code_of(&error), error.to_string()));
        }
        let parts = &self.coordinating;
        let held = parts
            .store
            .membership(&id)
            .ok_or_else(|| ended(codes::host::MEMBERSHIP_UNKNOWN, "the membership is gone"))?;
        let Some((manifest, envelope, _)) = held.manifest else {
            return Err(ended(codes::common::UNAVAILABLE, "no manifest held"));
        };
        let operations = parts
            .keys
            .rings()
            .iter()
            .find(|ring| ring.id() == HOST_OPERATIONS)
            .cloned()
            .ok_or_else(|| ended(codes::common::UNAVAILABLE, "no `host.operations` ring"))?;
        let lease = Lease {
            epoch: manifest.epoch,
            issued_at: now,
            ..self.lease.clone()
        };
        let signed = sign_lease(&operations, &lease)
            .map_err(|error| ended(codes::common::UNAVAILABLE, error.to_string()))?;
        parts
            .store
            .keep_delivered(
                &id,
                &super::record::Delivered {
                    epoch: manifest.epoch,
                    at: now,
                },
            )
            .map_err(|error| ended(codes::common::UNAVAILABLE, error.to_string()))?;
        let (boot, coordinator_boot) =
            (hex(&lease.member_boot_id), hex(&lease.coordinator_boot_id));
        parts
            .mutations
            .project(
                &AuditEvent::new(
                    AUDIT_LEASE_ISSUED,
                    Subject::System(&subject(&self.peer.host_id)),
                )
                .on(&target)
                .with_outcome(AuditOutcome::Ok)
                .with_facts(&[
                    ("task", Fact::Text(&lease.task_id)),
                    ("epoch", Fact::Uint(lease.epoch)),
                    ("resource", Fact::Text(&lease.resource)),
                    ("member_boot_id", Fact::Text(&boot)),
                    ("coordinator_boot_id", Fact::Text(&coordinator_boot)),
                    ("expires_at", Fact::Uint(lease.expires_at)),
                ]),
            )
            .map_err(|error| {
                ended(
                    codes::host::AUDIT_UNAVAILABLE,
                    format!("the lease could not be recorded: {error}"),
                )
            })?;
        self._opened.set_epoch(manifest.epoch);
        self.lease = lease;
        let body = LeaseAnswer {
            lease: signed,
            manifest: Some(envelope),
        }
        .encode()
        .map_err(|error| ended(codes::common::UNAVAILABLE, error.0))?;
        TaskAnswer {
            request_id: message.request_id.clone(),
            body,
        }
        .encode()
        .map_err(|error| ended(codes::common::UNAVAILABLE, error.0))
    }

    /// Journals the member's cutover before it is answered (WP-4.5).
    fn cutover(&self, message: &TaskMessage, now: u64) -> Result<Vec<u8>, TaskRefusal> {
        let cutover = super::record::Cutover::decode(&message.body)
            .map_err(|error| kept(codes::common::INVALID_ARGUMENT, error.0))?;
        self.coordinating
            .cutover(&self.peer, &self.lease.membership_id, &cutover, now)
            .map_err(|error| kept(super::service::code_of(&error), error.to_string()))?;
        TaskAnswer {
            request_id: message.request_id.clone(),
            body: Vec::new(),
        }
        .encode()
        .map_err(|error| ended(codes::common::UNAVAILABLE, error.0))
    }

    /// Turns the session into a watch (WP-4.4): one per session, its answer an empty event.
    fn watch(&mut self, message: &TaskMessage) -> Result<Vec<u8>, TaskRefusal> {
        let request = WatchRequest::decode(&message.body)
            .map_err(|error| kept(codes::common::INVALID_ARGUMENT, error.0))?;
        let parts = &self.coordinating;
        let queue = parts
            .tasks
            .hub
            .subscribe(self.task_type, &self.lease, &request)
            .map_err(|error| ended(codes::common::INVALID_ARGUMENT, error))?;
        let mut watch = Watch {
            queue,
            request_id: message.request_id.clone(),
            fence: Box::new(LeaseFence {
                store: Arc::clone(&parts.store),
                time: Arc::clone(&parts.time),
                lease: self.lease.clone(),
            }),
            heartbeat: parts.tasks.watch_heartbeat,
        };
        let answer = watch
            .heartbeat()
            .map_err(|refusal| TaskRefusal { refusal, end: true })?;
        self.watch = Some(Box::new(watch));
        self.watching = true;
        Ok(answer)
    }

    /// Answers a message for the task's handler through the replay gate (WP-4.4).
    fn handled(&self, message: &TaskMessage, bytes: &[u8]) -> Result<Vec<u8>, TaskRefusal> {
        let parts = &self.coordinating;
        let id = &self.lease.membership_id;
        let handler = parts
            .tasks
            .handlers
            .0
            .get(&(self.task_type, self.version))
            .cloned();
        // An answer the window may not keep, the keys `zone.secrets` delivers, bypasses it: its
        // handler answers a repeat itself (WP-4.7, owner decision).
        if let Some(handler) = handler.as_ref().filter(|handler| !handler.keeps_answers()) {
            return self.answered(handler.as_ref(), message);
        }
        let digest = message_digest(bytes, &self.lease.resource);
        let reservation = match parts
            .store
            .gate(id, &self.lease.task_id, &message.request_id, &digest)
            .map_err(|error| ended(codes::common::UNAVAILABLE, error.to_string()))?
        {
            Gate::Replay(answer) => return Ok(answer),
            Gate::Reused => {
                return Err(kept(
                    codes::host::REQUEST_ID_REUSED,
                    "this request id answered another message, or is being answered",
                ));
            }
            Gate::New(reservation) => reservation,
        };
        let Some(handler) = handler else {
            return Err(kept(
                codes::host::NOT_SERVED_YET,
                "no handler serves this task's version yet",
            ));
        };
        let answer = self.answered(handler.as_ref(), message)?;
        // Kept before it is answered: a repeat after a crash before this reaches the handler
        // again, which a handler's own idempotency answers.
        parts
            .store
            .remember(reservation, &answer)
            .map_err(|error| ended(codes::common::UNAVAILABLE, error.to_string()))?;
        Ok(answer)
    }

    /// The handler's answer to `message`, bounded and encoded.
    fn answered(
        &self,
        handler: &dyn TaskHandler,
        message: &TaskMessage,
    ) -> Result<Vec<u8>, TaskRefusal> {
        let context = TaskContext {
            membership_id: self.lease.membership_id,
            task_id: self.lease.task_id.clone(),
            task_type: self.task_type,
            version: self.version,
            epoch: self.lease.epoch,
            resource: self.lease.resource.clone(),
            selector: self.lease.selector.clone(),
            member: self.peer.host_id,
            request_id: message.request_id.clone(),
            limits: self.lease.limits,
            channel_binding: self.lease.channel_binding,
        };
        let incidents = SessionIncidents {
            coordinating: &self.coordinating,
            peer: &self.peer,
            membership_id: self.lease.membership_id,
            task_id: &self.lease.task_id,
            now: self.coordinating.time.now_secs(),
        };
        let body = handler
            .handle_with(&context, &message.body, &incidents)
            .map_err(|refusal| TaskRefusal {
                refusal,
                end: false,
            })?;
        // An answer the member could not read, nor the window keep, is never sent.
        if body.len() > super::record::MAX_BODY_BYTES {
            tracing::error!(
                event.name = "host.membership.task_answer_oversized",
                component = "host",
                task_type = self.task_type.as_str(),
                bytes = body.len(),
                "a task handler answered over the task message bound"
            );
            return Err(kept(
                codes::common::UNAVAILABLE,
                "the handler's answer is over the task message bound",
            ));
        }
        TaskAnswer {
            request_id: message.request_id.clone(),
            body,
        }
        .encode()
        .map_err(|error| ended(codes::common::UNAVAILABLE, error.0))
    }
}

impl TaskSession for CoordinatorTask {
    fn message(&mut self, bytes: &[u8]) -> Result<Vec<u8>, TaskRefusal> {
        if self.watching {
            return Err(ended(
                codes::common::INVALID_ARGUMENT,
                "the session belongs to its watch",
            ));
        }
        let message = TaskMessage::decode(bytes)
            .map_err(|error| ended(codes::common::INVALID_ARGUMENT, error.0))?;
        let parts = &self.coordinating;
        if message.membership_id != self.lease.membership_id
            || message.task_id != self.lease.task_id
        {
            return Err(ended(
                codes::common::INVALID_ARGUMENT,
                "the message names another membership or task than its session",
            ));
        }
        // A reset under way, here or on another instance, or done: no message is taken under the
        // identity it retires, however long its session has been open (iteration 04: ship
        // sessions are kept across batches, so the check at the session's start is not enough).
        if parts.identity.is_retired() || parts.store.fenced_anywhere().unwrap_or(true) {
            return Err(ended(
                codes::common::UNAVAILABLE,
                "an identity reset is under way on this Host",
            ));
        }
        let held = parts
            .store
            .membership(&self.lease.membership_id)
            .ok_or_else(|| ended(codes::host::MEMBERSHIP_UNKNOWN, "the membership is gone"))?;
        if let Some(seen) = held.held_epoch {
            return Err(ended(
                codes::host::MEMBERSHIP_HELD,
                format!("held for review since epoch {seen} was named"),
            ));
        }
        let now = parts.time.now_secs();
        // The message's epoch, then the lease's: a lease issued before a fence is stale too.
        parts
            .fence(&self.peer, &held, &message.task_id, message.epoch, now)
            .map_err(|refusal| TaskRefusal { refusal, end: true })?;
        parts
            .fence(&self.peer, &held, &message.task_id, self.lease.epoch, now)
            .map_err(|refusal| TaskRefusal { refusal, end: true })?;
        if held.status != Status::Active {
            return Err(ended(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                format!("the membership is {}: the session ends", held.status),
            ));
        }
        if now >= self.lease.expires_at {
            return Err(ended(
                codes::host::LEASE_EXPIRED,
                "the lease expired: open a new session",
            ));
        }
        // The task's signed limits on a body and on the messages a minute (the task-limits
        // invariant).
        if u64::try_from(message.body.len()).unwrap_or(u64::MAX) > self.lease.limits.max_body_bytes
        {
            return Err(kept(
                codes::common::INVALID_ARGUMENT,
                "the body is over the task's signed `max_body_bytes`",
            ));
        }
        if !parts.tasks.rates.admit(
            &self.lease.membership_id,
            &self.lease.task_id,
            self.lease.limits.max_rate_per_minute,
            now,
        ) {
            // Recorded where it is refused, as a refused session is: the member is told, and the
            // operator who signed the rate sees it held (BUG-0435).
            tracing::warn!(
                event.name = "host.task_message_refused",
                component = "host",
                membership = crate::identity::record::uuid_text(&self.lease.membership_id).as_str(),
                task = self.lease.task_id.as_str(),
                code = codes::host::RATE_LIMITED,
                max_rate_per_minute = self.lease.limits.max_rate_per_minute,
                "a task message was refused over its signed rate"
            );
            return Err(kept(
                codes::host::RATE_LIMITED,
                "the task is over its signed `max_rate_per_minute`",
            ));
        }
        match message.kind {
            MessageKind::Progress => self.progress(&message, now),
            MessageKind::Watch => self.watch(&message),
            MessageKind::Handler => self.handled(&message, bytes),
            MessageKind::Repin => self.repin(&message, now),
            MessageKind::Cutover => self.cutover(&message, now),
        }
    }

    fn take_watch(&mut self) -> Option<Box<dyn Watching>> {
        self.watch.take()
    }
}

#[cfg(test)]
pub(crate) mod tests;
