// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Watches: one long-lived request per task session, the member's (WP-4.4; owner decisions of
//! 2026-10-11).
//!
//! A member sends a `watch` message with the counter it holds per key; the session then belongs
//! to the watch. A handler publishes hints through the [`Hub`]; each watch whose task, selector
//! and resource cover the hint queues it, coalesced by key, the newest counter winning. The
//! transport sends what a watch yields: the hints queued, or a heartbeat when nothing came for
//! [`HEARTBEAT`]. A queue past [`MAX_WATCH_KEYS`] keys ends the watch `watch_overflow`; a fence,
//! a membership no longer active or the lease's expiry end it too. A hint carries no policy and
//! grants nothing: the member runs its ordinary round.
//!
//! [`Hub`]: crate::tasks::watch::Hub
//! [`MAX_WATCH_KEYS`]: crate::tasks::watch::MAX_WATCH_KEYS

use crate::tasks::watch::Queue;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::codes;

use super::record::{Lease, TaskAnswer, WatchEvent};
use crate::refusal::Refusal;
use crate::session::Watching;
use crate::tasks::watch::WatchHint;
use permguard_host_core::manifest::Status;

/// How long a quiet watch waits before it sends a heartbeat (owner decision).
pub const HEARTBEAT: Duration = Duration::from_secs(15);

/// What a watch checks before it sends: the session's lease and the membership it serves.
pub(crate) trait Fence: Send + Sync {
    /// `Err` when the watch must end: a refusal with its code.
    fn check(&self) -> Result<(), Refusal>;
}

/// A task session that became a watch.
pub(crate) struct Watch {
    pub(crate) queue: Arc<Queue>,
    pub(crate) request_id: String,
    pub(crate) fence: Box<dyn Fence>,
    pub(crate) heartbeat: Duration,
}

impl Watch {
    fn event(&self, hints: Vec<WatchHint>) -> Result<Vec<u8>, Refusal> {
        let body = WatchEvent { hints }.encode().map_err(|error| Refusal {
            code: codes::common::UNAVAILABLE,
            reason: error.0,
        })?;
        TaskAnswer {
            request_id: self.request_id.clone(),
            body,
        }
        .encode()
        .map_err(|error| Refusal {
            code: codes::common::UNAVAILABLE,
            reason: error.0,
        })
    }

    fn ready(&self) -> Result<Option<Vec<u8>>, Refusal> {
        self.fence.check()?;
        match self.queue.take() {
            None => Err(Refusal {
                code: codes::host::WATCH_OVERFLOW,
                reason: "the watch's queue overflowed: run an ordinary round".to_owned(),
            }),
            Some(hints) if hints.is_empty() => Ok(None),
            Some(hints) => self.event(hints).map(Some),
        }
    }
}

impl Watching for Watch {
    fn poll(&mut self) -> Result<Option<Vec<u8>>, Refusal> {
        self.ready()
    }

    fn heartbeat(&mut self) -> Result<Vec<u8>, Refusal> {
        self.fence.check()?;
        self.event(Vec::new())
    }

    fn on_hint(&self, wake: Box<dyn Fn() + Send + Sync>) {
        self.queue.on_hint(wake);
    }

    fn interval(&self) -> Duration {
        self.heartbeat
    }
}

/// The fence of a coordinator's watch: the membership active at the lease's epoch, the lease
/// running.
pub(crate) struct LeaseFence {
    pub(crate) store: Arc<super::Store>,
    pub(crate) time: Arc<crate::time::TimeGuard>,
    pub(crate) lease: Lease,
}

impl Fence for LeaseFence {
    fn check(&self) -> Result<(), Refusal> {
        let ended = |code: &'static str, reason: &str| Refusal {
            code,
            reason: reason.to_owned(),
        };
        let held = self
            .store
            .membership(&self.lease.membership_id)
            .ok_or_else(|| ended(codes::host::MEMBERSHIP_UNKNOWN, "the membership is gone"))?;
        if held.held_epoch.is_some() {
            return Err(ended(codes::host::MEMBERSHIP_HELD, "held for review"));
        }
        let Some((manifest, ..)) = held.manifest else {
            return Err(ended(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                "no manifest",
            ));
        };
        if manifest.epoch != self.lease.epoch {
            return Err(ended(
                codes::host::EPOCH_STALE,
                "the membership moved to another epoch",
            ));
        }
        if manifest.status != Status::Active {
            return Err(ended(
                codes::host::MEMBERSHIP_TRANSITION_REFUSED,
                "the membership is no longer active",
            ));
        }
        if self.time.now_secs() >= self.lease.expires_at {
            return Err(ended(codes::host::LEASE_EXPIRED, "the lease expired"));
        }
        Ok(())
    }
}
