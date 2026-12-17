// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How far the Host's trails stand behind its Audit Plane (`req1-iam-community.md` Audit Plane;
//! CL Memberships: `operations.audit.checkpoints.max_lag` and `objectives.checkpoint_export_lag`
//! replaced with Audit Plane ingestion, acknowledgement and silence objectives).
//!
//! | Measure           | What it is                                                              |
//! | ----------------- | ----------------------------------------------------------------------- |
//! | `ingestion`       | the age of the oldest record no Audit Plane acknowledged                |
//! | `acknowledgement` | the age of the oldest seal no Audit Plane acknowledged                  |
//! | `silence`         | how long since an Audit Plane last acknowledged a batch or a heartbeat  |
//!
//! The first two are read from what the Host keeps: its trails, and what the Audit Plane
//! acknowledged of each ([`ShippedStore`]). The third is told by the shipper, which calls
//! [`ShipLag::acknowledged`] once a batch or a heartbeat is acknowledged; before the first, the
//! silence counts from the start of this process, so a Host that never reaches its Audit Plane is
//! silent from its start.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::checkpoint::read_unverified;
use super::ship::{ShippedStore, Shipper};
use super::{Class, Engine, trail};

/// What one measure found, in seconds at the time it was taken.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lags {
    /// The age of the oldest record no Audit Plane acknowledged; `None` when every one is.
    pub ingestion: Option<u64>,
    /// The age of the oldest seal no Audit Plane acknowledged; `None` when every one is.
    pub acknowledgement: Option<u64>,
    /// How long since an Audit Plane last acknowledged a batch or a heartbeat of this Host.
    pub silence: u64,
}

/// The Host's trails against what its Audit Plane acknowledged of them.
pub struct ShipLag {
    engine: Arc<Engine>,
    shipped: Arc<dyn ShippedStore>,
    /// When an Audit Plane last acknowledged a batch or a heartbeat, or this process started.
    heard: AtomicU64,
}

impl ShipLag {
    /// The trails of `engine` against the acknowledgements `shipped` keeps, the silence counted
    /// from `started_at` until the first acknowledgement.
    pub fn new(engine: Arc<Engine>, shipped: Arc<dyn ShippedStore>, started_at: u64) -> Self {
        Self {
            engine,
            shipped,
            heard: AtomicU64::new(started_at),
        }
    }

    /// The Audit Plane acknowledged a batch or a heartbeat of this Host at `at`, the Host's
    /// clock: what the shipper tells after each.
    pub fn acknowledged(&self, at: u64) {
        self.heard.fetch_max(at, Ordering::SeqCst);
    }

    /// The three measures at `now`.
    pub fn measure(&self, now: u64) -> Result<Lags, String> {
        let shipped = self.shipped.load()?;
        let mut oldest_record: Option<u64> = None;
        let mut oldest_seal: Option<u64> = None;
        for (apart, class, resource) in self
            .engine
            .shipped_trails()
            .map_err(|error| error.to_string())?
        {
            let shipper = apart
                .or_else(|| self.engine.space_of(&resource))
                .map_or(Shipper::Host, Shipper::Space);
            let name = format!("{}:{resource}", class.as_str());
            let acked = shipped.of(shipper, &name);
            let from = acked
                .and_then(|acked| acked.through)
                .map_or(0, |seq| seq + 1);
            if let Some(at) = self.first_record_from(apart, class, &resource, from)? {
                oldest_record = Some(oldest_record.map_or(at, |held| held.min(at)));
            }
            let seal = acked.and_then(|acked| acked.seal.as_ref().map(|(name, _)| name));
            if let Some(at) = self.first_seal_after(apart, class, &resource, seal)? {
                oldest_seal = Some(oldest_seal.map_or(at, |held| held.min(at)));
            }
        }
        Ok(Lags {
            ingestion: oldest_record.map(|at| now.saturating_sub(at)),
            acknowledgement: oldest_seal.map(|at| now.saturating_sub(at)),
            silence: now.saturating_sub(self.heard.load(Ordering::SeqCst)),
        })
    }

    /// When the first record of the trail at or after the sequence `from` was written; `None`
    /// when it holds none.
    fn first_record_from(
        &self,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        from: u64,
    ) -> Result<Option<u64>, String> {
        let Some(store) = self.engine.trail_view_in(apart, class, resource)? else {
            return Ok(None);
        };
        // Newest day first, down to the first day holding a record not acknowledged.
        let mut found = None;
        for day in trail::days(store.as_ref())
            .map_err(|error| error.to_string())?
            .into_iter()
            .rev()
        {
            let held = trail::read_day(store.as_ref(), &day).map_err(|error| error.to_string())?;
            match held.iter().find(|record| record.seq >= from) {
                Some(record) => found = Some(record.at),
                None => break,
            }
            if held.first().is_none_or(|first| first.seq <= from) {
                break;
            }
        }
        Ok(found)
    }

    /// When the first seal of the trail after the one named `acknowledged` was made; every seal
    /// when none is.
    fn first_seal_after(
        &self,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        acknowledged: Option<&String>,
    ) -> Result<Option<u64>, String> {
        let listing = self
            .engine
            .checkpoints_in(apart, class, resource, None)
            .map_err(|error| format!("{error:?}"))?;
        let start = match acknowledged {
            None => 0,
            Some(name) => listing
                .files
                .iter()
                .position(|file| file.name == *name)
                .map_or_else(
                    || {
                        listing
                            .files
                            .iter()
                            .position(|file| file.name > *name)
                            .unwrap_or(listing.files.len())
                    },
                    |at| at + 1,
                ),
        };
        listing
            .files
            .get(start)
            .map(|file| {
                read_unverified(&file.envelope)
                    .map(|sealed| sealed.created_at)
                    .map_err(|error| format!("the seal {} of {resource}: {error}", file.name))
            })
            .transpose()
    }
}
