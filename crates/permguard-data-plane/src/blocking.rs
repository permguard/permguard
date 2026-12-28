// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Data Plane's bounded pools, one of each for the process: evaluations, decision records,
//! and the loads and replay its storage work is. What a pool is, and why it refuses rather than
//! queue, is [`permguard_host::blocking`]'s, which every surface's store pool shares.
//!
//! The storage and evidence pools run a request's store calls, so their statements end at
//! `limits.request_timeout`, as every surface's do (`req5-startup-and-lab-robustness.md`, P12).

use std::sync::OnceLock;

pub use permguard_host::blocking::{AtCapacity, Blocking, Refused};

/// The storage pool shared by every request path in this data plane.
static SHARED: OnceLock<Blocking> = OnceLock::new();

/// The evaluation pool shared by every request path in this data plane.
static EVALUATING: OnceLock<Blocking> = OnceLock::new();

/// The evidence pool shared by every request path in this data plane.
static RECORDING: OnceLock<Blocking> = OnceLock::new();

/// The process-wide evidence pool: as many decision records at once as `max_blocking`, apart from
/// the loads and replay [`shared`] bounds.
pub fn evidence(context: &permguard_core::PlaneContext<'_>) -> Blocking {
    RECORDING
        .get_or_init(|| {
            Blocking::evidence(context.config().max_blocking(), context.metrics().clone())
                .bounding_statements(context.config().limits().request_timeout())
        })
        .clone()
}

/// The process-wide storage pool, composed from the deployment's configured bound.
pub fn shared(context: &permguard_core::PlaneContext<'_>) -> Blocking {
    SHARED
        .get_or_init(|| {
            Blocking::new(context.config().max_blocking(), context.metrics().clone())
                .bounding_statements(context.config().limits().request_timeout())
        })
        .clone()
}

/// The process-wide evaluation pool, sized to the configured slots (the Host's cores unless set)
/// and queue.
pub fn evaluation(context: &permguard_core::PlaneContext<'_>) -> Blocking {
    EVALUATING
        .get_or_init(|| {
            Blocking::evaluation(
                context.config().evaluation_concurrency(),
                context.config().evaluation_queue(),
                context.metrics().clone(),
            )
        })
        .clone()
}
