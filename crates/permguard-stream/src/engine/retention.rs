// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Retention and its garbage collection (WP-5.6b; owner decisions of 2026-10-15 and 2026-10-17).
//!
//! | Class      | Producer deletes                                 | Consumer deletes                                    |
//! | ---------- | ------------------------------------------------ | --------------------------------------------------- |
//! | `evidence` | at or below `truncate_safe`                      | past its task's retention, after the anchor         |
//! | `history`  | at or below `min(truncate_safe, retention_safe)` | the same, never below a registered floor            |
//!
//! Every producer and consumer handle is [`Pass`]: `plan` says what a pass's first step would
//! delete and changes nothing; `run` deletes in steps of at most [`MAX_PRUNE_BATCHES`] batch
//! files per stream, each holding the stream's own lock for that stream alone, and takes another
//! step while one deletes the whole bound, so a pass deletes everything due (BUG-0412). For each
//! run a step writes the [`Anchor`] first, then the audit record the caller writes, then deletes;
//! a record that cannot be written deletes nothing. A stream with nothing to delete is audited too. A pass that finds another of
//! the same handle running does nothing ([`Lease`]). A deletion stops at the end of a whole batch
//! file, and a journal segment goes only when nothing it holds is still kept.
//!
//! [`Anchor`]: super::anchor::Anchor
//! [`Pass`]: permguard_host::streams::Pass

use std::sync::atomic::{AtomicBool, Ordering};

use permguard_host::streams::Passed;

/// The most batch files one step of a pass deletes of one stream (owner decision of 2026-10-17).
pub const MAX_PRUNE_BATCHES: usize = 1024;

/// The bound a step applies: [`MAX_PRUNE_BATCHES`], or the smaller one a test of this crate set
/// on its thread, so that stepping is proved without making a thousand batches.
pub(crate) fn prune_bound() -> usize {
    #[cfg(test)]
    if let Some(bound) = TEST_PRUNE_BOUND.with(std::cell::Cell::get) {
        return bound;
    }
    MAX_PRUNE_BATCHES
}

#[cfg(test)]
thread_local! {
    /// The bound of [`prune_bound`] on this test's thread, when it sets one.
    pub(crate) static TEST_PRUNE_BOUND: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Whether one step over a stream deleted as many batch files as a step may: then more may be
/// due, and the pass takes another step (BUG-0412).
pub(crate) fn filled_the_bound(step: &[Passed]) -> bool {
    step.iter().map(|passed| passed.batches).sum::<u64>() >= prune_bound() as u64
}

/// The floor a Plane registers for a `history` stream (owner decision of 2026-10-17): per
/// resource and run, the last sequence no loaded temporal contract reads any more; `None` keeps
/// the run whole.
pub trait RetentionFloor: Send + Sync {
    fn retention_safe(&self, resource: &str, run: &[u8; 16]) -> Option<u64>;
}

/// The floor a `history` stream is kept above until its Plane registers its own (WP-6.2a): the
/// whole of every run, so nothing a loaded contract may still read goes before the Plane says.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeepWhole;

impl RetentionFloor for KeepWhole {
    fn retention_safe(&self, _resource: &str, _run: &[u8; 16]) -> Option<u64> {
        None
    }
}

/// The floor a Plane registered through the composition (WP-6.2a).
pub(crate) struct PlaneFloor(
    pub(crate) std::sync::Arc<dyn permguard_host::composition::StreamFloor>,
);

impl RetentionFloor for PlaneFloor {
    fn retention_safe(&self, resource: &str, run: &[u8; 16]) -> Option<u64> {
        self.0.retention_safe(resource, run)
    }
}

/// What keeps a handle's passes from overlapping: held for one pass.
#[derive(Debug, Default)]
pub struct Lease(AtomicBool);

/// A pass holding the lease, released when dropped.
pub struct Held<'a>(&'a Lease);

impl Lease {
    /// The lease for one pass; `None` while another holds it.
    pub fn take(&self) -> Option<Held<'_>> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Held(self))
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        (self.0).0.store(false, Ordering::Release);
    }
}
