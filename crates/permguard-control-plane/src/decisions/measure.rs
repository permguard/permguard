// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the decision-log reads report about themselves.

use permguard_core::metrics::Metric;

/// Pages served to readers, by scope kind.
pub const READS: Metric = Metric::counter(
    "permguard_decisions_reads_total",
    "Pages of decision records served, by scope kind and outcome.",
);
