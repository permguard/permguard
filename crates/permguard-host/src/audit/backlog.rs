// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The backlog of a trail, what no Audit Plane acknowledged yet, read a piece at a time: whoever
//! goes through it holds a chunk of a day file ([`trail::CHUNK_BYTES`]) and one record, however
//! long the Audit Plane was away.
//!
//! ```text
//! acknowledged ──▶ [ from ───────────── the backlog ─────────────── end )   a trail
//!                    │ Records: record by record, day file after day file
//!                    │ Marks: where the last reading stopped, so the next starts there
//!                    ├─ Numbers: the lowest `security_seq` in it
//!                    └─ Handovers: its handover record, and the key epochs that sign it
//! ```
//!
//! What is remembered between two readings is kept in memory alone and only saves reading again:
//! without it, after a restart, the start of the backlog is found from the first record of each
//! day file, and what must be looked for in the whole backlog is looked for again. That is done a
//! bounded number of records at a time too ([`Room`]), each look going on where the last stopped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, PoisonError};

use permguard_core::security::SecuritySeq;
use permguard_objects::digest::Digest;

use super::checkpoint::{envelope_digest, order_of, ordered, read_unverified};
use super::record::{AuditRecord, FactValue, MAX_RECORD_BYTES};
use super::trail::{CHUNK_BYTES, DayRecords, Place, Stored, TrailStore};
use super::{Engine, HANDOVER, HANDOVER_AUDIT_PLANE, HANDOVER_CHECKPOINT, HeldTrail};

/// Where a reading of a trail goes on: a day file, and the next record's place in it.
#[derive(Debug, Clone)]
pub(super) struct Mark {
    day: String,
    place: Place,
}

/// What a trail is kept in, to read it.
pub(super) fn view(engine: &Engine, held: &HeldTrail) -> Result<Box<dyn TrailStore>, String> {
    let (apart, class, resource) = held;
    engine
        .trail_view_in(*apart, *class, resource)?
        .ok_or_else(|| "the Host no longer holds the trail".to_owned())
}

/// The records of a trail from one sequence up to another, left out, across its day files. A day
/// file that ends inside a record before the last one asked for is corruption, never skipped, and
/// so is a record that is not there: whoever looks for a number would take it for none.
pub(super) struct Records<'a> {
    store: &'a dyn TrailStore,
    /// The day files after the one being read.
    days: VecDeque<String>,
    day: Option<DayRecords<'a>>,
    from: u64,
    end: u64,
    /// The sequence after the last record read.
    next: u64,
}

impl<'a> Records<'a> {
    /// The records of the trail in `store` from `from` up to `end`, left out. `known` is where an
    /// earlier reading stopped, used when it is not past `from`.
    pub(super) fn of(
        store: &'a dyn TrailStore,
        known: Option<&Mark>,
        from: u64,
        end: u64,
    ) -> Result<Self, String> {
        let mut records = Self {
            store,
            days: VecDeque::new(),
            day: None,
            from,
            end,
            next: from,
        };
        if from >= end {
            return Ok(records);
        }
        let days = store.days().map_err(|error| error.to_string())?;
        let start = match known.filter(|mark| mark.place.seq <= from) {
            Some(mark) => Some(mark.clone()),
            None => first_day(store, &days, from)?.map(|day| Mark {
                day,
                place: Place::default(),
            }),
        };
        if let Some(start) = start {
            // The day may be gone, its records acknowledged and past their retention: it then
            // holds nothing, and the reading goes on in the days after it.
            records.days = days.into_iter().filter(|day| *day > start.day).collect();
            records.next = start.place.seq;
            records.day = Some(DayRecords::from(
                store,
                &start.day,
                start.place,
                CHUNK_BYTES,
            ));
        }
        Ok(records)
    }

    /// Where the reading stands: at the record after the last one it answered.
    pub(super) fn mark(&self) -> Option<Mark> {
        self.day.as_ref().map(|day| Mark {
            day: day.day().to_owned(),
            place: day.place(),
        })
    }

    fn read_next(&mut self) -> Result<Option<Stored>, String> {
        while self.next < self.end {
            let Some(day) = &mut self.day else {
                return Err(self.missing());
            };
            match day.next().transpose().map_err(|error| error.to_string())? {
                Some(stored) => {
                    if stored.record.seq > self.next.max(self.from) {
                        return Err(self.missing());
                    }
                    self.next = stored.record.seq + 1;
                    if stored.record.seq >= self.from {
                        return Ok(Some(stored));
                    }
                }
                None => {
                    day.whole().map_err(|error| error.to_string())?;
                    let Some(next) = self.days.pop_front() else {
                        return Err(self.missing());
                    };
                    let start = Place {
                        seq: self.next,
                        offset: 0,
                    };
                    self.day = Some(DayRecords::from(self.store, &next, start, CHUNK_BYTES));
                }
            }
        }
        Ok(None)
    }

    fn missing(&self) -> String {
        format!(
            "the trail does not hold its record {}, and continues at {}",
            self.next.max(self.from),
            self.end
        )
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Stored, String>;

    fn next(&mut self) -> Option<Self::Item> {
        self.read_next().transpose()
    }
}

/// The day file the record `from` is in, among `days`, oldest first: the newest one that starts
/// at or before it, or the oldest one holding a record when all start after it.
fn first_day(store: &dyn TrailStore, days: &[String], from: u64) -> Result<Option<String>, String> {
    let mut found = None;
    for day in days.iter().rev() {
        let first = DayRecords::from(store, day, Place::default(), MAX_RECORD_BYTES)
            .next()
            .transpose()
            .map_err(|error| error.to_string())?;
        if let Some(first) = first {
            found = Some(day.clone());
            if first.record.seq <= from {
                break;
            }
        }
    }
    Ok(found)
}

/// Where each trail was last read up to.
#[derive(Debug, Default)]
pub(super) struct Marks(Mutex<BTreeMap<HeldTrail, Mark>>);

impl Marks {
    /// Where the reading of `held` stopped.
    pub(super) fn of(&self, held: &HeldTrail) -> Option<Mark> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(held)
            .cloned()
    }

    /// Keeps where the reading of `held` stopped, or forgets it when it failed.
    pub(super) fn keep(&self, held: &HeldTrail, mark: Option<Mark>) {
        let mut marks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match mark {
            Some(mark) => marks.insert(held.clone(), mark),
            None => marks.remove(held),
        };
    }
}

/// The seals of a trail after the one named `after`, up to the one named `last`, oldest first: by
/// name, none read.
pub(super) fn seals_between(
    store: &dyn TrailStore,
    after: Option<&str>,
    last: Option<&str>,
) -> Result<Vec<String>, String> {
    let last = last.and_then(order_of);
    let after = after.and_then(order_of);
    if last <= after {
        return Ok(Vec::new());
    }
    let names = store
        .checkpoint_names()
        .map_err(|error| error.to_string())?;
    Ok(ordered(names)
        .into_iter()
        .filter(|name| {
            let order = order_of(name);
            order > after && order <= last
        })
        .collect())
}

/// The envelope of the seal `name`; empty, which does not read, when it is gone.
pub(super) fn envelope(store: &dyn TrailStore, name: &str) -> Result<Vec<u8>, String> {
    Ok(store
        .checkpoint(name)
        .map_err(|error| error.to_string())?
        .unwrap_or_default())
}

/// Whether the seal named `last` comes after the one named `after`.
pub(super) fn sealed_past(last: Option<&str>, after: Option<&str>) -> bool {
    last.and_then(order_of) > after.and_then(order_of)
}

/// How many more records may be read looking through backlogs, in one pass.
#[derive(Debug)]
pub(super) struct Room {
    left: usize,
    /// Whether a look stopped for lack of room, to go on at the next pass.
    pub(super) ended: bool,
}

impl Room {
    pub(super) fn new(records: usize) -> Self {
        Self {
            left: records,
            ended: false,
        }
    }

    /// Takes the room of one record, when there is any.
    fn take(&mut self) -> bool {
        match self.left.checked_sub(1) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                self.ended = true;
                false
            }
        }
    }
}

/// The `security_seq` a record of a numbered security mutation carries.
pub(super) fn security_seq(record: &AuditRecord) -> Option<SecuritySeq> {
    match (
        record.facts.get("security_epoch"),
        record.facts.get("security_number"),
    ) {
        (Some(FactValue::Uint(epoch)), Some(FactValue::Uint(number))) => {
            SecuritySeq::new(*epoch, *number)
        }
        _ => None,
    }
}

/// The lowest number of a backlog, as far as it was looked through.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Lowest {
    Number(SecuritySeq),
    /// The backlog carries no number.
    None,
    /// Not looked through yet: it may carry any.
    Unknown,
}

/// The records of a trail looked through for its first number: every one from `from` up to `next`
/// carries none but `first`, the last one looked at, with its sequence.
#[derive(Debug, Clone)]
struct NumberLook {
    from: u64,
    next: u64,
    first: Option<(SecuritySeq, u64)>,
    mark: Option<Mark>,
}

/// The lowest `security_seq` of each trail's backlog. A space gives one number at a time, and its
/// record is written before the next is given (`crate::operations::mutation`), so the numbers of a
/// trail never decrease: its first is its lowest.
#[derive(Debug, Default)]
pub(super) struct Numbers(Mutex<BTreeMap<HeldTrail, NumberLook>>);

impl Numbers {
    /// The lowest number the trail `held` carries from the sequence `from` up to `end`, left out;
    /// `near` is a mark of the trail to start from the first time.
    pub(super) fn lowest(
        &self,
        engine: &Engine,
        held: &HeldTrail,
        near: Option<Mark>,
        from: u64,
        end: u64,
        room: &mut Room,
    ) -> Result<Lowest, String> {
        let mut looks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut look = looks
            .remove(held)
            .filter(|look| look.from <= from)
            .unwrap_or(NumberLook {
                from,
                next: from,
                first: None,
                mark: near,
            });
        look.from = from;
        look.next = look.next.max(from);
        look.first = look.first.filter(|(_, seq)| *seq >= from);
        // A look that fails is forgotten, and starts again at the next pass.
        let complete = look.first.is_some() || go_on(engine, held, &mut look, end, room)?;
        let lowest = match look.first {
            Some((number, _)) => Lowest::Number(number),
            None if complete => Lowest::None,
            None => Lowest::Unknown,
        };
        looks.insert(held.clone(), look);
        Ok(lowest)
    }
}

/// Looks on for the first number up to `end`; answers whether it was found or there is none.
fn go_on(
    engine: &Engine,
    held: &HeldTrail,
    look: &mut NumberLook,
    end: u64,
    room: &mut Room,
) -> Result<bool, String> {
    if look.next >= end {
        return Ok(true);
    }
    let store = view(engine, held)?;
    let mut records = Records::of(store.as_ref(), look.mark.as_ref(), look.next, end)?;
    while look.first.is_none() {
        if !room.take() {
            look.mark = records.mark();
            return Ok(false);
        }
        let Some(stored) = records.next() else {
            break;
        };
        let record = stored?.record;
        look.next = record.seq + 1;
        look.first = security_seq(&record).map(|number| (number, record.seq));
    }
    look.mark = records.mark();
    Ok(true)
}

/// Where a trail another Audit Plane acknowledged is handed over from: the last checkpoint that one
/// acknowledged, or the trail's start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HandedFrom {
    pub(super) audit_plane: String,
    pub(super) checkpoint: Digest,
    /// The last record the checkpoint covers.
    pub(super) through: Option<u64>,
    /// The checkpoint's name.
    pub(super) seal: Option<String>,
}

impl HandedFrom {
    /// Whether `record` is the handover record of a trail handed over from here.
    fn is_stated_by(&self, record: &AuditRecord) -> bool {
        record.action == HANDOVER
            && record.facts.get(HANDOVER_AUDIT_PLANE)
                == Some(&FactValue::Text(self.audit_plane.clone()))
            && record.facts.get(HANDOVER_CHECKPOINT)
                == Some(&FactValue::Text(self.checkpoint.to_string()))
    }
}

/// What was found of a trail handed over, looked through from where it is handed over from.
#[derive(Debug, Clone)]
pub(super) struct HandoverLook {
    from: HandedFrom,
    /// The first record not looked at.
    pub(super) next: u64,
    /// The last seal looked at.
    seal: Option<String>,
    mark: Option<Mark>,
    /// The `host.operations` epochs that sign what is shipped again.
    pub(super) epochs: BTreeSet<u64>,
    /// The handover record's bytes, once found.
    pub(super) record: Option<Vec<u8>>,
}

/// What a handover needs of each trail another Audit Plane acknowledged.
#[derive(Debug, Default)]
pub(super) struct Handovers(Mutex<BTreeMap<HeldTrail, HandoverLook>>);

impl Handovers {
    /// Looks on through the trail `held`, handed over from `from`, up to the sequence `end`, left
    /// out, and the seal `last`: answers what was found, and whether it was looked through whole.
    pub(super) fn look(
        &self,
        engine: &Engine,
        held: &HeldTrail,
        from: &HandedFrom,
        end: u64,
        last: Option<&str>,
        room: &mut Room,
    ) -> Result<(HandoverLook, bool), String> {
        let mut looks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut look = looks
            .remove(held)
            .filter(|look| look.from == *from)
            .unwrap_or_else(|| HandoverLook {
                from: from.clone(),
                next: from.through.map_or(0, |through| through + 1),
                seal: from.seal.clone(),
                mark: None,
                epochs: BTreeSet::new(),
                record: None,
            });
        // A look that fails is forgotten, and starts again at the next pass.
        let complete = look.go_on(engine, held, end, last, room)?;
        looks.insert(held.clone(), look.clone());
        Ok((look, complete))
    }

    /// Forgets the trail `held`, handed over.
    pub(super) fn forget(&self, held: &HeldTrail) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(held);
    }
}

impl HandoverLook {
    fn go_on(
        &mut self,
        engine: &Engine,
        held: &HeldTrail,
        end: u64,
        last: Option<&str>,
        room: &mut Room,
    ) -> Result<bool, String> {
        let store = view(engine, held)?;
        let mut records = Records::of(store.as_ref(), self.mark.as_ref(), self.next, end)?;
        while self.next < end {
            if !room.take() {
                self.mark = records.mark();
                return Ok(false);
            }
            let Some(stored) = records.next() else {
                break;
            };
            let Stored { bytes, record } = stored?;
            self.next = record.seq + 1;
            if self.record.is_none() && self.from.is_stated_by(&record) {
                self.record = Some(bytes);
            }
            if let Some(key) = record.key
                && key.purpose == crate::keys::ring::HOST_OPERATIONS
            {
                self.epochs.insert(key.epoch);
            }
        }
        self.mark = records.mark().or_else(|| self.mark.take());
        for name in seals_between(store.as_ref(), self.seal.as_deref(), last)? {
            if !room.take() {
                return Ok(false);
            }
            let envelope = envelope(store.as_ref(), &name)?;
            let sealed = read_unverified(&envelope)
                .map_err(|error| format!("the seal {name} does not read: {error}"))?;
            self.epochs.insert(sealed.key_set_epoch);
            self.seal = Some(name);
        }
        Ok(true)
    }
}

/// Refuses a trail whose seal `name` is no longer the one an Audit Plane acknowledged, by its
/// digest; answers the last sequence it covers.
pub(super) fn acknowledged_seal(
    store: &dyn TrailStore,
    name: &str,
    digest: &[u8; 32],
) -> Result<(Digest, u64), String> {
    let envelope = store
        .checkpoint(name)
        .map_err(|error| error.to_string())?
        .filter(|envelope| envelope_digest(envelope).raw() == digest)
        .ok_or_else(|| {
            format!(
                "the seal the Audit Plane acknowledged, {name}, is no longer the one the trail \
                 holds"
            )
        })?;
    let sealed = read_unverified(&envelope)
        .map_err(|error| format!("the seal {name} does not read: {error}"))?;
    Ok((envelope_digest(&envelope), sealed.last_seq))
}
