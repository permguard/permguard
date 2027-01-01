// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What answers a task's messages: the handler a Plane provides, what it is told of each message,
//! and the slot it fills once it is composed.

use std::sync::Arc;

use permguard_core::codes;
use permguard_core::identifier::HostId;
use permguard_host_core::manifest::{Limits, TaskType};

use crate::refusal::Refusal;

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
    pub member: HostId,
    /// The member's space, as its lease names it: whose registered keys verify what it signs.
    pub member_plane_id: [u8; 16],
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

    /// Starts the run `start` is the anchor of past its beginning, for the local task: a server
    /// that comes to run both sides holds runs whose first records it had deleted. Called in this
    /// process alone, before the batch that follows the anchor; no message of a session reaches
    /// it, and a consumer takes no other run but from its first record. Refused by a handler that
    /// keeps no run.
    fn start(&self, context: &TaskContext, start: &[u8]) -> Result<(), Refusal> {
        let _ = (context, start);
        Err(Refusal {
            code: codes::host::NOT_SERVED_YET,
            reason: "this task starts no run past its beginning".to_owned(),
        })
    }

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
}

/// A second handler for a task whose handler a Plane filled already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyFilled;

impl std::fmt::Display for AlreadyFilled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a deferred task handler is filled once")
    }
}

impl std::error::Error for AlreadyFilled {}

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
    pub fn fill(&self, handler: Arc<dyn TaskHandler>) -> Result<(), AlreadyFilled> {
        self.0.set(handler).map_err(|_| AlreadyFilled)
    }

    fn unserved() -> Refusal {
        Refusal {
            code: codes::host::NOT_SERVED_YET,
            reason: "the Plane that serves this task is not composed".to_owned(),
        }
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
