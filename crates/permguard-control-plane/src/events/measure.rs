// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the event reads count about themselves: reads by scope and outcome, and how much work a
//! filtered read did that a consumer did not see.

use permguard_core::metrics::Metric;

/// Reads answered, by scope and outcome: `ok`, `expired`, `refused`, `denied` (WP-6.3c).
pub const READS: Metric = Metric::counter(
    "permguard_events_reads_total",
    "Event reads answered, by scope and outcome.",
);

/// Positions examined to answer a read.
///
/// Against `permguard_events_records_returned_total`, this is what makes a sparse filter visible:
/// a store examining a thousand positions to return two is a store that needs a better index, and
/// the difference is not otherwise observable from outside.
pub const EXAMINED: Metric = Metric::counter(
    "permguard_events_positions_examined_total",
    "Positions examined while answering reads, by scope.",
);

/// Records returned to readers.
pub const RETURNED: Metric = Metric::counter(
    "permguard_events_records_returned_total",
    "Event records returned to readers, by scope.",
);
