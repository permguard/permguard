// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Data Plane's bounded pools, one of each for the process: evaluations, decision records,
//! and the loads and replay its storage work is. What a pool is, and why it refuses rather than
//! queue, is [`permguard_host::blocking`]'s, which every surface's store pool shares.
//!
//! | Pool           | Runs                                                     | Bound                                 |
//! | -------------- | -------------------------------------------------------- | ------------------------------------- |
//! | [`evaluation`] | policy evaluation                                        | the Host's cores, and a bounded queue |
//! | [`evidence`]   | decision-record appends and the group flush they wait on | `max_blocking`, no queue              |
//! | [`shared`]     | ledger loads, temporal staging and replay                | `max_blocking`, no queue              |
//!
//! The evaluation pool runs as many evaluations as there are cores: more at once would only make
//! each slower.
//!
//! The storage and evidence pools run a request's store calls, so their statements end at
//! `limits.request_timeout`, as every surface's do (`req5-startup-and-lab-robustness.md`, P12).

use std::sync::OnceLock;

use permguard_core::metrics::{Metric, Metrics, SECONDS as BUCKETS};
use permguard_host::blocking::Instruments;
pub use permguard_host::blocking::{AtCapacity, Blocking, Refused};

/// The evidence pool: decision records and the flush they wait on, refused at its bound.
static EVIDENCE: Instruments = Instruments {
    work: "evidence",
    in_flight: Metric::gauge(
        "permguard_evidence_in_flight",
        "Decision records being appended or waiting for their group flush.",
    ),
    capacity: Metric::gauge(
        "permguard_evidence_capacity",
        "How many decision records may be appended or awaiting their flush at once.",
    ),
    refused: Metric::counter(
        "permguard_evidence_refused_total",
        "Decision records refused because the evidence pool's bound was reached.",
    ),
    seconds: Metric::histogram(
        "permguard_evidence_seconds",
        "How long one decision record took to append and settle.",
        BUCKETS,
    ),
    queued: None,
};

/// The evaluation pool: CPU work, as many at once as the cores, a burst queued in front.
static EVALUATION: Instruments = Instruments {
    work: "evaluation",
    in_flight: Metric::gauge(
        "permguard_evaluation_in_flight",
        "Policy evaluations currently running, against the evaluation pool's size.",
    ),
    capacity: Metric::gauge(
        "permguard_evaluation_capacity",
        "How many policy evaluations may run at once.",
    ),
    refused: Metric::counter(
        "permguard_evaluation_refused_total",
        "Policy evaluations refused: the queue was full, or the request's deadline passed waiting.",
    ),
    seconds: Metric::histogram(
        "permguard_evaluation_seconds",
        "How long one policy evaluation ran, once it had a slot.",
        BUCKETS,
    ),
    queued: Some(Metric::gauge(
        "permguard_evaluation_queued",
        "Policy evaluations waiting for a slot.",
    )),
};

/// The storage pool shared by every request path in this data plane.
static SHARED: OnceLock<Blocking> = OnceLock::new();

/// The evaluation pool shared by every request path in this data plane.
static EVALUATING: OnceLock<Blocking> = OnceLock::new();

/// The evidence pool shared by every request path in this data plane.
static RECORDING: OnceLock<Blocking> = OnceLock::new();

/// An evidence pool of `capacity` slots: a record past them is refused at once.
pub fn evidence_pool(capacity: usize, metrics: Metrics) -> Blocking {
    Blocking::measured(capacity, 0, metrics, &EVIDENCE)
}

/// An evaluation pool of `capacity` slots, at most `queue` evaluations waiting for one, each until
/// its request's deadline.
pub fn evaluation_pool(capacity: usize, queue: usize, metrics: Metrics) -> Blocking {
    Blocking::measured(capacity, queue, metrics, &EVALUATION)
}

/// The process-wide evidence pool: as many decision records at once as `max_blocking`, apart from
/// the loads and replay [`shared`] bounds.
pub fn evidence(context: &permguard_core::PlaneContext<'_>) -> Blocking {
    RECORDING
        .get_or_init(|| {
            evidence_pool(context.config().max_blocking(), context.metrics().clone())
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
            evaluation_pool(
                context.config().evaluation_concurrency(),
                context.config().evaluation_queue(),
                context.metrics().clone(),
            )
        })
        .clone()
}
