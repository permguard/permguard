// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams this Host ships, whatever space they live in, as a drain, a reset of the identity
//! and the shipping watch judge them (WP-5.8): what is behind its required subscriptions, and the
//! marks an incomplete drain leaves. What ships them is the memberships'.

use std::sync::Arc;

use super::HostApi;

/// The capability an unshipped stream degrades (WP-5.8).
const EVIDENCE: &str = "evidence";
/// How many unshipped streams, or late trails, the readiness names; the rest are counted.
pub(crate) const UNSHIPPED_NAMED: usize = 8;

impl HostApi {
    /// Every stream the Host ships, when one is composed.
    pub(crate) fn shipping(&self) -> Option<&Arc<dyn crate::composition::StreamShipping>> {
        self.shipping.as_ref()
    }

    /// Whether this Host ships streams at all: a stream engine composed on its member side
    /// (WP-5.8).
    pub fn ships_streams(&self) -> bool {
        self.shipping().is_some()
    }

    /// The streams an identity a reset retired left on this volume with records no subscription
    /// acknowledged (BUG-0163): nothing when this Host ships no streams.
    pub fn streams_retired(&self) -> Result<Vec<crate::composition::Retired>, String> {
        self.shipping()
            .map_or(Ok(Vec::new()), |engine| engine.retired())
    }

    /// Whether this process's Host identity was reset (WP-4.9): it signs nothing more, so a drain
    /// ships nothing and only marks what is behind, which needs no identity (BUG-0163).
    pub fn identity_retired(&self) -> bool {
        self.identity
            .as_deref()
            .is_some_and(crate::identity::Identity::is_retired)
    }

    /// Whether a stream is behind its required subscriptions now (WP-5.8): what a drain still has
    /// to ship.
    pub fn shipping_behind(&self) -> Result<bool, String> {
        Ok(!self.streams_behind()?.is_empty())
    }

    /// The streams behind their required subscriptions now, each with what it is acknowledged
    /// through: what the shipping watch judges a stall against
    /// (`8-architecture-storage-operations.md`, service objectives).
    pub fn streams_behind(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        match self.shipping() {
            Some(engine) => engine.behind(),
            None => Ok(Vec::new()),
        }
    }

    /// Marks every stream still behind `unshipped` in its STATE, as an incomplete drain leaves
    /// it, and reports them (WP-5.8): answers the marks.
    pub fn mark_unshipped(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        let Some(engine) = self.shipping() else {
            return Ok(Vec::new());
        };
        let marked = engine.mark_unshipped()?;
        self.report_unshipped(&marked);
        Ok(marked)
    }

    /// Removes the marks of the streams shipped since, and reports those that remain: the Host
    /// is `degraded: evidence` while one does (WP-5.8).
    pub fn settle_unshipped(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        let Some(engine) = self.shipping() else {
            return Ok(Vec::new());
        };
        let remaining = engine.settle_unshipped()?;
        self.report_unshipped(&remaining);
        Ok(remaining)
    }

    /// Names the unshipped streams on the Host's readiness, for a controller that must not take
    /// the volume for scratch; restored once none remains.
    fn report_unshipped(&self, remaining: &[crate::composition::Unshipped]) {
        let lifecycle = self.health.lifecycle();
        if remaining.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, EVIDENCE);
            return;
        }
        let named: Vec<String> = remaining
            .iter()
            .take(UNSHIPPED_NAMED)
            .map(|mark| {
                format!(
                    "{} {} through {} (acknowledged through {})",
                    mark.stream, mark.resource, mark.tail, mark.truncate_safe
                )
            })
            .collect();
        let more = remaining.len().saturating_sub(UNSHIPPED_NAMED);
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            EVIDENCE,
            format!(
                "unshipped evidence: {}{}",
                named.join("; "),
                if more > 0 {
                    format!("; and {more} more")
                } else {
                    String::new()
                }
            ),
        );
    }
}
