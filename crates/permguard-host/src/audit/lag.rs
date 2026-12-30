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
//!
//! Each trail is measured on its own. The record that follows records it lost, or a prefix retention
//! deleted, is the oldest it holds, so its age is measured; a trail that cannot be read has no age,
//! and is named in [`Lags::unmeasured`], for whoever judges to hold it against the objective.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use super::backlog::{Marks, Records, Unread, envelope, sealed_past, seals_between, view};
use super::checkpoint::{Anchor, read_unverified};
use super::ship::{Shipped, ShippedStore, Shipper};
use super::{Engine, HeldTrail, trail_name};

/// What one measure found, in seconds at the time it was taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lags {
    /// The age of the oldest record no Audit Plane acknowledged; `None` when every one is.
    pub ingestion: Option<u64>,
    /// The age of the oldest seal no Audit Plane acknowledged; `None` when every one is.
    pub acknowledgement: Option<u64>,
    /// How long since an Audit Plane last acknowledged a batch or a heartbeat of this Host.
    pub silence: u64,
    /// The trails that could not be measured, each named with why: how far behind they stand is
    /// not known.
    pub unmeasured: Vec<String>,
}

/// What the trails measured so far hold back, by when it was written.
#[derive(Default)]
struct Oldest {
    record: Option<u64>,
    seal: Option<u64>,
    unmeasured: Vec<String>,
}

/// The earlier of two times, when there is any.
fn earlier(one: Option<u64>, other: Option<u64>) -> Option<u64> {
    one.into_iter().chain(other).min()
}

/// The Host's trails against what its Audit Plane acknowledged of them.
pub struct ShipLag {
    engine: Arc<Engine>,
    shipped: Arc<dyn ShippedStore>,
    /// When an Audit Plane last acknowledged a batch or a heartbeat, or this process started.
    heard: AtomicU64,
    /// The first record each trail had not acknowledged when last measured, by its sequence, and
    /// when it was written: while the Audit Plane is away, nothing is read again.
    records: Mutex<BTreeMap<HeldTrail, (u64, u64)>>,
    /// The first seal likewise, by the name of the one acknowledged before it.
    seals: Mutex<BTreeMap<HeldTrail, (Option<String>, u64)>>,
    /// Where each of those records is.
    marks: Marks,
}

impl ShipLag {
    /// The trails of `engine` against the acknowledgements `shipped` keeps, the silence counted
    /// from `started_at` until the first acknowledgement.
    pub fn new(engine: Arc<Engine>, shipped: Arc<dyn ShippedStore>, started_at: u64) -> Self {
        Self {
            engine,
            shipped,
            heard: AtomicU64::new(started_at),
            records: Mutex::default(),
            seals: Mutex::default(),
            marks: Marks::default(),
        }
    }

    /// The Audit Plane acknowledged a batch or a heartbeat of this Host at `at`, the Host's
    /// clock: what the shipper tells after each.
    pub fn acknowledged(&self, at: u64) {
        self.heard.fetch_max(at, Ordering::SeqCst);
    }

    /// The three measures at `now`, of every trail that can be measured.
    pub fn measure(&self, now: u64) -> Lags {
        let mut oldest = Oldest::default();
        if let Err(error) = self.measure_trails(&mut oldest) {
            oldest.unmeasured.push(error);
        }
        Lags {
            ingestion: oldest.record.map(|at| now.saturating_sub(at)),
            acknowledgement: oldest.seal.map(|at| now.saturating_sub(at)),
            silence: now.saturating_sub(self.heard.load(Ordering::SeqCst)),
            unmeasured: oldest.unmeasured,
        }
    }

    fn measure_trails(&self, oldest: &mut Oldest) -> Result<(), String> {
        let shipped = self.shipped.load()?;
        let trails = self
            .engine
            .shipped_trails()
            .map_err(|error| error.to_string())?;
        oldest.unmeasured.extend(
            trails
                .unreadable
                .into_iter()
                .map(|(_, unreadable)| format!("{}: {}", unreadable.trail, unreadable.reason)),
        );
        for held in trails.held {
            if let Err(error) = self.measure_trail(&held, &shipped, oldest) {
                oldest
                    .unmeasured
                    .push(format!("{}: {error}", trail_name(held.1, &held.2)));
            }
        }
        Ok(())
    }

    fn measure_trail(
        &self,
        held: &HeldTrail,
        shipped: &Shipped,
        oldest: &mut Oldest,
    ) -> Result<(), String> {
        let (apart, class, resource) = held;
        let shipper = apart
            .or_else(|| self.engine.space_of(resource))
            .map_or(Shipper::Host, Shipper::Space);
        let Some(state) = self.engine.trail_state(held)? else {
            return Ok(());
        };
        let acked = shipped.of(shipper, &trail_name(*class, resource));
        let seal = acked.and_then(|acked| acked.seal.as_ref().map(|(name, _)| name.as_str()));
        let last = state.last_checkpoint.map(|seal| seal.name);
        let sealed = self.first_seal_after(held, seal, last.as_deref());
        let written = self
            .first_not_acknowledged(held, acked.and_then(|acked| acked.through))
            .and_then(|from| self.first_record_from(held, from, state.next_seq));
        oldest.seal = earlier(oldest.seal, sealed.as_ref().ok().copied().flatten());
        oldest.record = earlier(oldest.record, written.as_ref().ok().copied().flatten());
        written.and(sealed).map(|_| ())
    }

    /// The first record of `held` not acknowledged after `through`: with none acknowledged, the
    /// first one retention kept.
    fn first_not_acknowledged(
        &self,
        held: &HeldTrail,
        through: Option<u64>,
    ) -> Result<u64, String> {
        if let Some(through) = through {
            return Ok(through + 1);
        }
        let (apart, class, resource) = held;
        self.engine
            .anchor_bytes_in(*apart, *class, resource)
            .map_err(|error| error.to_string())?
            .map_or(Ok(0), |anchor| {
                Anchor::decode(&anchor)
                    .map(|anchor| anchor.low_watermark)
                    .map_err(|error| format!("its anchor: {error}"))
            })
    }

    /// When the first record of `held` from the sequence `from` up to `end`, left out, was
    /// written, the next one it holds when it lost that one; `None` when there is none to hold.
    fn first_record_from(
        &self,
        held: &HeldTrail,
        from: u64,
        end: u64,
    ) -> Result<Option<u64>, String> {
        if from >= end {
            return Ok(None);
        }
        let mut found = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, at)) = found.get(held).filter(|(known, _)| *known == from) {
            return Ok(Some(*at));
        }
        let store = view(&self.engine, held)?;
        let near = self.marks.of(held);
        let mut records = Records::of(store.as_ref(), near.as_ref(), from, end)?;
        let first = records.next().transpose();
        let mark = match &first {
            Ok(_) => records.mark(),
            Err(_) => records.again(),
        };
        self.marks.keep(held, mark);
        if let Err(Unread::Lost { next: Some(_), .. }) = first {
            // Its age is not remembered: the records lost may come back.
            return Ok(records.next().transpose()?.map(|stored| stored.record.at));
        }
        let at = first?.map(|stored| stored.record.at);
        if let Some(at) = at {
            found.insert(held.clone(), (from, at));
        }
        Ok(at)
    }

    /// When the first seal of `held` after the one named `acknowledged`, up to the newest, `last`,
    /// was made; the first of all when none is acknowledged.
    fn first_seal_after(
        &self,
        held: &HeldTrail,
        acknowledged: Option<&str>,
        last: Option<&str>,
    ) -> Result<Option<u64>, String> {
        if !sealed_past(last, acknowledged) {
            return Ok(None);
        }
        let mut found = self.seals.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, at)) = found
            .get(held)
            .filter(|(known, _)| known.as_deref() == acknowledged)
        {
            return Ok(Some(*at));
        }
        let store = view(&self.engine, held)?;
        let Some(name) = seals_between(store.as_ref(), acknowledged, last)?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        let envelope = envelope(store.as_ref(), &name)?;
        let at = read_unverified(&envelope)
            .map_err(|error| format!("the seal {name} of {}: {error}", held.2))?
            .created_at;
        found.insert(held.clone(), (acknowledged.map(ToOwned::to_owned), at));
        Ok(Some(at))
    }
}
