// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A task as the member that runs it reaches it: the tasks its memberships grant it, a session on
//! one, and a watch. The member opens every session; its coordinator never dials.

use permguard_core::BoxFuture;
use permguard_core::identifier::HostId;

use super::progress::ProgressResource;

/// One `policy.mirror` task this Host holds as a member, as a mirror round snapshots it (WP-7.2a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberTask {
    pub membership_id: [u8; 16],
    pub task_id: String,
    /// The coordinator: the authority of every ledger the task serves.
    pub coordinator: HostId,
    /// The epoch of the manifest the task was read from: the task's revision.
    pub revision: u64,
    /// The resource the task's selector covers, which a session reads under.
    pub resource: String,
    /// Whether the coordinator marked the task required: what the plane's readiness waits for.
    pub required: bool,
    /// The largest message the signed task lets a session carry.
    pub max_body_bytes: u64,
    /// The most sessions the signed task lets the member hold at once: a watch takes one, so a
    /// task signed with one is not watched, and its rounds keep the session (BUG-0434).
    pub max_concurrency: u64,
    /// The most messages a minute the signed task lets the member send, every session of the
    /// task together: what its sessions pace their messages to (BUG-0435).
    pub max_rate_per_minute: u64,
}

/// A `policy.mirror` task past the offline grace its signed lease policy gives (BUG-0437): its
/// coordinator has not leased it again since, and what it mirrors is no longer served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LapsedTask {
    pub membership_id: [u8; 16],
    pub task_id: String,
    /// When the grace ended, in Unix seconds.
    pub since: u64,
}

/// A coordinator's key set as a member verified it (WP-7.2b): its binding under the coordinator's
/// Host identity a session proved, its epoch, the digest of its keys, and the keys, each the
/// RFC 7517 JSON its statement carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRing {
    pub epoch: u64,
    pub key_set_digest: [u8; 32],
    /// The exact `COSE_Sign1` binding of the set under the coordinator's identity.
    pub binding: Vec<u8>,
    pub keys: Vec<String>,
}

/// A refusal on a `policy.mirror` session: the stable code, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRefusal {
    pub code: String,
    pub reason: String,
}

impl std::fmt::Display for MemberRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

/// An open `policy.mirror` task session (WP-7.2a): one message, one answer, in order.
pub trait MemberSession: Send {
    fn call(&mut self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, MemberRefusal>>;

    /// The coordinator's `control.attest` set the session's proof presented, its binding
    /// verified under the coordinator's Host identity the session proved (WP-7.2b): what the
    /// ledgers' head statements verify under. `None` when the binding does not verify.
    fn ring(&self) -> Option<VerifiedRing>;

    /// Reports `resources`, one per ledger the task mirrors, as this session's task progress
    /// (WP-7.2d, `policy.mirror` progress): one bounded snapshot, numbered in this incarnation,
    /// which the coordinator keeps as member-reported state.
    fn report(
        &mut self,
        resources: Vec<ProgressResource>,
    ) -> BoxFuture<'_, Result<(), MemberRefusal>>;
}

/// A `policy.mirror` watch (WP-7.2c, `WatchRefs`): the hints the coordinator sends as refs move.
pub trait MemberWatch: Send {
    /// The next hints, each `(zone_id/ledger_id/ref, counter)` of a ref that moved past what the
    /// member holds; none for a heartbeat. A refusal ends the watch: lost, overflowed, fenced or
    /// silent past its bound.
    fn next(&mut self) -> BoxFuture<'_, Result<Vec<(String, u64)>, MemberRefusal>>;
}

/// The member side of `policy.mirror` (WP-7.2a): the tasks this Host holds, and a session on
/// one. The member opens every session; the coordinator never dials.
pub trait MemberTasks: Send + Sync {
    /// The active `policy.mirror` tasks of every membership this Host holds as a member.
    fn tasks(&self) -> Vec<MemberTask>;

    /// The memberships this Host held as a member that have ended for good — revoked, rejected,
    /// expired or orphaned — as UUID text: the mirrors their tasks listed are no longer served,
    /// whatever the grace (BUG-0190). A suspended membership is not among them.
    fn ended_memberships(&self) -> Vec<String> {
        Vec::new()
    }

    /// The `control` memberships this Host ignores, as UUID text (iteration 05, decision C6):
    /// the mirrors their tasks listed end as those of an ended membership do.
    fn ignored_memberships(&self) -> Vec<String> {
        Vec::new()
    }

    /// The tasks of [`MemberTasks::tasks`] past their offline grace (BUG-0437).
    fn lapsed_tasks(&self) -> Vec<LapsedTask> {
        Vec::new()
    }

    /// Opens a task session over `task`'s resource, its lease verified and kept.
    fn open<'a>(
        &'a self,
        task: &'a MemberTask,
    ) -> BoxFuture<'a, Result<Box<dyn MemberSession>, MemberRefusal>>;

    /// Opens a session over `task`'s resource and turns it into a watch from `positions`, the
    /// counter held per `zone_id/ledger_id/ref` (WP-7.2c).
    fn watch<'a>(
        &'a self,
        task: &'a MemberTask,
        positions: Vec<(String, u64)>,
    ) -> BoxFuture<'a, Result<Box<dyn MemberWatch>, MemberRefusal>>;
}
