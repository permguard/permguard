// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the decision log reports about itself: the records written to the
//! decision stream, the permits sampling kept out of it, and how much of its
//! bound the fullest stream holds unacknowledged.
//!
//! Shipping is the Host's: a stream behind its subscriptions, how fresh what
//! reaches the Control Plane is and what a coordinator refused are the Host's
//! stream metrics (`permguard_stream_shipping_stalled_seconds`,
//! `permguard_stream_ship_freshness_seconds`, `permguard_stream_ship_dropped_total`).

use permguard_core::metrics::Metric;

/// Records written to the spool, by kind.
pub const WRITTEN: Metric = Metric::counter(
    "permguard_decisions_written_total",
    "Decision-log records written to the spool, by kind.",
);

/// Permits not recorded because sampling said so.
///
/// Not loss: a sampled-out permit was never a record and leaves no hole in the
/// stream, which is what keeps a completeness claim readable.
pub const SAMPLED_OUT: Metric = Metric::counter(
    "permguard_decisions_sampled_out_total",
    "Permits deliberately not recorded, at the declared rate.",
);

/// The bytes the fullest decision stream holds that no required subscription
/// acknowledged, the figure `log.spool.bytes` bounds and the `spool_headroom`
/// objective is measured against: the cost of a Control Plane that does not
/// acknowledge, being spent.
pub const SPOOL_BYTES: Metric = Metric::gauge(
    "permguard_decisions_spool_bytes",
    "Bytes the fullest decision stream holds unacknowledged by its required subscriptions, against log.spool.bytes.",
);
