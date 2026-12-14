// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the temporal path counts about itself.
//!
//! The stateless path's questions plus the ones only a stateful interface has: *is the history
//! keeping up* — how long the durable append takes, how many records a flush covers; *is anybody
//! retrying* — idempotent submissions and, separately, conflicts, which are not the same event and
//! must never be counted as one.
//!
//! Labels are the zone and ledger names, like the decision path's, and bounded the same way.

use permguard_core::metrics::{Metric, SECONDS};

/// Occurrences submitted, by zone, ledger and outcome: `decided`, `accepted`, `refused`.
pub const SUBMISSIONS: Metric = Metric::counter(
    "permguard_temporal_submissions_total",
    "Temporal event submissions, by outcome.",
);

/// Submissions that never reached the journal, by why.
pub const REFUSALS: Metric = Metric::counter(
    "permguard_temporal_refusals_total",
    "Temporal submissions refused before anything was recorded, by reason.",
);

/// How long one whole submission took: validation, the durable append, the fan-out and the log.
pub const SUBMISSION_SECONDS: Metric = Metric::histogram(
    "permguard_temporal_submission_seconds",
    "How long a temporal submission took, end to end.",
    SECONDS,
);

/// How long the durable append took — the `fsync`, which is the floor under every submission.
///
/// Separated from the total on purpose: a plane that has become slow is either waiting on its disk
/// or evaluating a large policy set, and these two numbers are what tell those apart.
pub const APPEND_SECONDS: Metric = Metric::histogram(
    "permguard_temporal_append_seconds",
    "How long making one event record durable took.",
    SECONDS,
);

/// How long observing and deciding one occurrence took, across the addressed partitions.
pub const APPLY_SECONDS: Metric = Metric::histogram(
    "permguard_temporal_apply_seconds",
    "How long observing and deciding one occurrence took.",
    SECONDS,
);

/// Retries recognised as the occurrence already recorded, answered from what was stored.
pub const IDEMPOTENT: Metric = Metric::counter(
    "permguard_temporal_idempotent_total",
    "Submissions recognised as an already-recorded occurrence.",
);

/// One event id carrying two different occurrences. Never zero for long without a reason.
pub const CONFLICTS: Metric = Metric::counter(
    "permguard_temporal_conflicts_total",
    "Submissions whose event id was already recorded with different content.",
);

/// How many holes an imported history currently has that nobody has accepted.
///
/// A gauge and not a counter: a counter says how many times this plane fell behind retention, and
/// this says whether its history is whole *now*. `shared-bounded` refuses to decide while it is
/// above zero, and `shared-eventual` decides while it is above zero — which is exactly why an
/// operator needs to see the number in both modes.
pub const IMPORT_GAPS_OPEN: Metric = Metric::gauge(
    "permguard_temporal_import_gaps_open",
    "Unresolved holes across every imported history.",
);

/// How stale the imported history is, in seconds.
///
/// What `shared-bounded` fails decisions closed on. Published whether or not that mode is on, so a
/// deployment can see what it would be committing to before it commits to it.
pub const IMPORT_STALENESS: Metric = Metric::gauge(
    "permguard_temporal_import_staleness_seconds",
    "The longest time any import subscription has gone without a successful read.",
);

/// `fsync`s performed on the event journals, by zone and ledger.
///
/// Read against [`SUBMISSIONS`]: one flush per submission means every submission paid for its own
/// disk barrier, and a ratio well below one means concurrent submissions are sharing them, which is
/// what `events.stream.group_commit_max_delay` buys. It never goes the other way — a record is
/// never acknowledged before the flush covering it returned.
pub const FLUSHES: Metric = Metric::counter(
    "permguard_temporal_flushes_total",
    "Journal flushes performed.",
);

/// How many records one flush covered.
///
/// The distribution, not the average: a deployment where most flushes carry one record and a few
/// carry two hundred is a deployment whose load is bursty, and that is a different thing to tune
/// from one where every flush carries ten.
pub const BATCH_RECORDS: Metric = Metric::histogram(
    "permguard_temporal_batch_records",
    "How many event records one journal flush covered.",
    BATCH_SIZES,
);

/// Boundaries for [`BATCH_RECORDS`]: one, a handful, a burst, the cap.
const BATCH_SIZES: &[f64] = &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 1024.0];
