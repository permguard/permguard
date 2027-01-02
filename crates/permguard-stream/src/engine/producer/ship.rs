// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Shipping a producer's batches to its subscriptions (WP-5.4; owner decisions of 2026-10-14).
//!
//! ```text
//! producer/<sha256(resource)>/<producer-host>/
//! ├── subscriptions/<membership>-<task>.cbor   {1 membership, 2 task, 3 required,
//! │                                             4 [{1 run, 2 acked, 3? boot,
//! │                                                4? [{1 acked, 2 at}]}], 5 state,
//! │                                             6? paused_epoch, 7? reason}
//! └── batches/<run>/PRUNED                     {1 through}: the batch files deleted
//! ```
//!
//! Each subscription keeps its own acknowledgement per run. `truncate_safe` of a run is the least
//! acknowledgement of the required subscriptions; it is kept as STATE's `acknowledged_seq` of the
//! current run, and the batch files every required subscription acknowledged are deleted, never one
//! beyond it. An optional subscription never blocks; with no required one nothing does. The answers
//! move a subscription as the contract says: `ok` moves its ack, `out_of_order` resends from
//! `expected_seq`, `unverifiable` backs it off and is shown as `paused` until another answer,
//! `fork` and `gone` stop it, an ack beyond what the producer holds stops it as `ack_ahead`; a
//! deferral backs it off, from 100 ms doubled to 30 s with full jitter, in memory, on the monotonic
//! clock (iteration 04, G4).
//!
//! A coordinator restored from a snapshot (WP-7.9b) answers under a new boot id with what it held
//! then. Each run's acknowledgement keeps the boot id of the incarnation that answered it: the
//! first answer below it under another rewinds the run and resends from the coordinator's
//! position, or stops the subscription `producer_gap` when that position was already deleted;
//! a complete run acknowledged under an earlier incarnation is probed once, its last retained
//! batch sent again. A stream is probed in its next session, once it has something to ship.

use permguard_core::encoding::hex;
use permguard_core::identifier::Uuid;
use std::sync::PoisonError;

use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_host::composition::{self, Shipment, StreamShipping, Subscribed};
use permguard_host::tasks::local::LOCAL_MEMBERSHIP;
use permguard_host_core::storage::Dir;
// What a ship message carries beside its batch's records: the envelope, the signature, the
// framing; the statement is counted on its own. The Host's, which a ship task's floor counts too
// (BUG-0441).
use permguard_host::tasks::shipping::SHIP_OVERHEAD_BYTES;
use permguard_host_core::storage::format;
use permguard_host_core::storage::write::{read_view, replace_view};
use permguard_objects::cbor::Value;

use super::super::batch::SealedBatch;
use super::super::codec::{Map, encode, uint};
use super::super::ingest::{Answer, Outcome, Ship};
use super::super::state::{State, Unshipped};
use super::super::{RecordCodec, StreamError};
use super::seal::{batches_of, known, pruned_of};
use super::{HeldKey, Physical, Producer, RECORDS, Unverified, decode_group};

pub(super) const SUBSCRIPTIONS: &str = "subscriptions";
pub(super) const BATCHES: &str = "batches";
/// The most bytes a subscription's file takes.
pub const MAX_SUBSCRIPTION_BYTES: usize = 64 * 1024;
/// The first wait of a subscription backing off, and the longest, in milliseconds (iteration 04,
/// G4): five minutes after a coordinator recovers is not seconds of freshness.
const BACKOFF_BASE_MS: u64 = 100;
const BACKOFF_CAP_MS: u64 = 30_000;

/// Where a subscription stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionState {
    Active,
    /// Answered `fork`, `gone`, `closed`, or acknowledged beyond what the producer holds:
    /// stopped until an operator acts.
    Stopped {
        reason: String,
    },
}

/// One subscription of a producer's stream: a membership's ship task.
/// When a run's acknowledgement reached a value: `(acked, at)`, `at` in seconds (WP-7.9b).
pub type Point = (u64, u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub membership_id: [u8; 16],
    pub task_id: String,
    pub required: bool,
    /// The highest contiguous sequence the consumer acknowledged, per run, in run order.
    pub runs: Vec<([u8; 16], u64)>,
    /// The coordinator boot id each run's acknowledgement was last answered under (WP-7.9b):
    /// what tells a restored coordinator from one that lost acknowledged records. A run answered
    /// before it was recorded has none.
    pub boots: Vec<([u8; 16], [u8; 16])>,
    /// When each run's acknowledgement reached each kept point, `(acked, at)` oldest first, kept
    /// only under an acknowledged retention (WP-7.9b): what tells how long ago a batch was
    /// acknowledged.
    pub points: Vec<([u8; 16], Vec<Point>)>,
    pub state: SubscriptionState,
}

impl Subscription {
    pub(crate) fn new(subscribed: &Subscribed<'_>) -> Self {
        Self {
            membership_id: subscribed.membership_id,
            task_id: subscribed.task_id.to_owned(),
            required: subscribed.required,
            runs: Vec::new(),
            boots: Vec::new(),
            points: Vec::new(),
            state: SubscriptionState::Active,
        }
    }

    /// The points of `run`'s acknowledgement, oldest first.
    pub fn points(&self, run: &[u8; 16]) -> &[(u64, u64)] {
        self.points
            .iter()
            .find(|(held, _)| held == run)
            .map_or(&[], |(_, points)| points.as_slice())
    }

    /// The highest sequence of `run` acknowledged at or before `cutoff`, `0` when none was.
    pub fn acked_by(&self, run: &[u8; 16], cutoff: u64) -> u64 {
        self.points(run)
            .iter()
            .filter(|(_, at)| *at <= cutoff)
            .map(|(acked, _)| *acked)
            .max()
            .unwrap_or(0)
    }

    /// Records that `run`'s acknowledgement stands at its current value at `now`, under a
    /// retention of `retention` seconds, and answers whether the points changed. Every point
    /// dropped leaves less deletable, never more: a point above the acknowledgement (a restore
    /// lowered it), the previous newest when it is closer than a sixteenth of the retention to
    /// the one before, and every point older than the newest one already past the retention. A
    /// clock stepped back stamps no earlier than the newest point: later keeps more.
    pub(crate) fn note_acked(&mut self, run: [u8; 16], now: u64, retention: u64) -> bool {
        let acked = self.acked(&run);
        if acked == 0 {
            return false;
        }
        let at = match self.points.iter().position(|(held, _)| *held == run) {
            Some(at) => at,
            None => {
                self.points.push((run, Vec::new()));
                self.points.len() - 1
            }
        };
        let points = &mut self.points[at].1;
        let before = points.clone();
        points.retain(|(seq, _)| *seq <= acked);
        let now = now.max(points.last().map_or(0, |(_, at)| *at));
        if !points.last().is_some_and(|(seq, _)| *seq == acked) {
            let step = (retention / 16).max(1);
            if let [.., previous, newest] = points.as_slice()
                && newest.1.saturating_sub(previous.1) < step
            {
                points.pop();
            }
            points.push((acked, now));
        }
        let cutoff = now.saturating_sub(retention);
        if let Some(oldest) = points.iter().rposition(|(_, at)| *at <= cutoff) {
            points.drain(..oldest);
        }
        *points != before
    }

    /// The coordinator boot id `run`'s acknowledgement was last answered under.
    pub fn boot(&self, run: &[u8; 16]) -> Option<[u8; 16]> {
        self.boots
            .iter()
            .find(|(held, _)| held == run)
            .map(|(_, boot)| *boot)
    }

    /// Records `boot` for `run`, which then has an acknowledgement, if only of nothing: a boot is
    /// kept with its run.
    fn set_boot(&mut self, run: [u8; 16], boot: [u8; 16]) {
        if !self.runs.iter().any(|(held, _)| *held == run) {
            self.runs.push((run, 0));
        }
        match self.boots.iter_mut().find(|(held, _)| *held == run) {
            Some(held) => held.1 = boot,
            None => self.boots.push((run, boot)),
        }
    }

    /// Counts `run` through `through` as done with, no coordinator having acknowledged it: no
    /// incarnation of one answers for it, so none is asked again.
    fn pass_over(&mut self, run: [u8; 16], through: u64) {
        self.set_acked(run, through);
        self.boots.retain(|(held, _)| *held != run);
    }

    /// The acknowledgement of `run`.
    pub fn acked(&self, run: &[u8; 16]) -> u64 {
        self.runs
            .iter()
            .find(|(held, _)| held == run)
            .map_or(0, |(_, acked)| *acked)
    }

    fn set_acked(&mut self, run: [u8; 16], acked: u64) {
        match self.runs.iter_mut().find(|(held, _)| *held == run) {
            Some(held) => held.1 = acked,
            None => self.runs.push((run, acked)),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, StreamError> {
        let mut runs = Vec::new();
        for (run, acked) in &self.runs {
            let mut pairs = vec![
                (Value::Int(1), Value::Bytes(run.to_vec())),
                (Value::Int(2), uint(*acked)?),
            ];
            if let Some(boot) = self.boot(run) {
                pairs.push((Value::Int(3), Value::Bytes(boot.to_vec())));
            }
            let points = self.points(run);
            if !points.is_empty() {
                let mut kept = Vec::new();
                for (acked, at) in points {
                    kept.push(Value::Map(vec![
                        (Value::Int(1), uint(*acked)?),
                        (Value::Int(2), uint(*at)?),
                    ]));
                }
                pairs.push((Value::Int(4), Value::Array(kept)));
            }
            runs.push(Value::Map(pairs));
        }
        let mut pairs = vec![
            (1, Value::Bytes(self.membership_id.to_vec())),
            (2, Value::Text(self.task_id.clone())),
            (3, Value::Bool(self.required)),
            (4, Value::Array(runs)),
        ];
        match &self.state {
            SubscriptionState::Active => pairs.push((5, uint(0)?)),
            SubscriptionState::Stopped { reason } => {
                pairs.push((5, uint(2)?));
                pairs.push((7, Value::Text(reason.clone())));
            }
        }
        let bytes = encode(pairs)?;
        // What `decode` would refuse is never written: the subscription stays readable.
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(StreamError::Invalid(format!(
                "a subscription of {} runs is out of its bound of {MAX_SUBSCRIPTION_BYTES} bytes",
                self.runs.len()
            )));
        }
        Ok(bytes)
    }

    // conformance: boundary
    pub fn decode(bytes: &[u8]) -> Result<Self, StreamError> {
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(StreamError::Invalid(
                "a subscription is out of its bound".to_owned(),
            ));
        }
        let mut map = Map::read(bytes, "a subscription")?;
        let membership_id = map.fixed(1)?;
        let task_id = map.text(2)?;
        let Value::Bool(required) = map.value(3)? else {
            return Err(StreamError::Invalid(
                "a subscription's requirement is a boolean".to_owned(),
            ));
        };
        let mut runs: Vec<([u8; 16], u64)> = Vec::new();
        let mut boots: Vec<([u8; 16], [u8; 16])> = Vec::new();
        let mut points: Vec<([u8; 16], Vec<Point>)> = Vec::new();
        for value in map.array(4)? {
            let mut run = Map::of(value, "a subscription's run")?;
            let id: [u8; 16] = run.fixed(1)?;
            let acked = run.uint(2)?;
            let boot = run
                .optional_bytes(3)?
                .map(|bytes| super::super::codec::fixed::<16>(bytes, "a run's coordinator boot id"))
                .transpose()?;
            let mut kept: Vec<(u64, u64)> = Vec::new();
            if let Some(value) = run.optional(4) {
                let Value::Array(values) = value else {
                    return Err(StreamError::Invalid(
                        "a run's acknowledgement points are an array".to_owned(),
                    ));
                };
                for value in values {
                    let mut point = Map::of(value, "an acknowledgement point")?;
                    let held = (point.uint(1)?, point.uint(2)?);
                    point.finish()?;
                    // Oldest first, neither going back: what `note_acked` writes.
                    if kept
                        .last()
                        .is_some_and(|last: &(u64, u64)| held.0 <= last.0 || held.1 < last.1)
                    {
                        return Err(StreamError::Invalid(
                            "a run's acknowledgement points are out of order".to_owned(),
                        ));
                    }
                    kept.push(held);
                }
            }
            run.finish()?;
            if let Some(boot) = boot {
                boots.push((id, boot));
            }
            if !kept.is_empty() {
                points.push((id, kept));
            }
            if runs.iter().any(|(held, _)| *held == id) {
                return Err(StreamError::Invalid(
                    "a subscription names a run twice".to_owned(),
                ));
            }
            runs.push((id, acked));
        }
        let state = match map.uint(5)? {
            0 => SubscriptionState::Active,
            2 => SubscriptionState::Stopped {
                reason: map.text(7)?,
            },
            other => {
                return Err(StreamError::Invalid(format!(
                    "{other} is no subscription state"
                )));
            }
        };
        map.finish()?;
        super::super::name(&task_id, "task")?;
        Ok(Self {
            membership_id,
            task_id,
            required,
            runs,
            boots,
            points,
            state,
        })
    }
}

/// The bounds a stream's unacknowledged records are held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureBounds {
    pub max_bytes: u64,
    pub max_age_secs: u64,
}

/// The retained batch file of `run` holding `seq`, sealing nothing: what a probe sends again.
fn retained_holding(
    physical: &Physical,
    run: &[u8; 16],
    seq: u64,
) -> Result<Option<Vec<u8>>, StreamError> {
    let dir = physical
        .writer()
        .dir
        .subdir(BATCHES, true)?
        .subdir(&hex(run), true)?;
    match batches_of(&dir)?
        .into_iter()
        .find(|(first, last, _)| (*first..=*last).contains(&seq))
    {
        Some((_, _, name)) => Ok(dir.read(&name)?),
        None => Ok(None),
    }
}

/// The subscriptions directory of a producer stream.
fn subscriptions_dir(dir: &Dir) -> Result<Dir, StreamError> {
    Ok(dir.subdir(SUBSCRIPTIONS, true)?)
}

pub(super) fn file_name(membership_id: &[u8; 16], task_id: &str) -> Result<String, StreamError> {
    super::super::name(task_id, "task")?;
    Ok(format!("{}-{task_id}.cbor", hex(membership_id)))
}

/// Every subscription of the stream in `dir`, creating nothing: none when it never had one
/// (WP-5.7a, a read path).
pub(super) fn subscriptions_held(dir: &Dir) -> Result<Vec<Subscription>, StreamError> {
    if !dir.subdirs()?.iter().any(|name| name == SUBSCRIPTIONS) {
        return Ok(Vec::new());
    }
    subscriptions_of(dir)
}

/// How many records of `runs`, a stream's in the order it wrote them with their last sequence, the
/// Host they are meant for does not hold: read from `dir` alone, as of a stream whose producer is
/// gone (BUG-0163). A run a membership fenced is meant for that membership's coordinator, so the
/// local task's acknowledgement says nothing of it; one marked for a carry waits past what is done
/// of it. An earlier build named no run its coordinator held whole: an ended run a membership
/// fenced, with neither a subscription of it nor a carry, is left out rather than guessed.
pub(super) fn unacknowledged_of(
    dir: &Dir,
    state: Option<&State>,
    runs: &[(super::super::run::RunStatement, u64)],
) -> Result<u64, StreamError> {
    let held = subscriptions_held(dir)?;
    let (carried, acknowledged) = (carried_runs(dir)?, acknowledged_runs(dir)?);
    let pending = pending_carries(dir)?;
    let local = held
        .iter()
        .any(|subscription| subscription.membership_id == LOCAL_MEMBERSHIP);
    let mut records = 0u64;
    for (statement, last) in runs {
        let run = &statement.run_id;
        let done = if let Some(carry) = pending.iter().find(|carry| carry.run == *run) {
            carry.done
        } else if carried.contains(run) || acknowledged.contains(run) {
            continue;
        } else {
            let fence = statement
                .fence
                .as_ref()
                .map(|fence| fence.membership_id)
                .filter(|fence| *fence != LOCAL_MEMBERSHIP);
            let taken = held
                .iter()
                .filter(|subscription| {
                    fence.is_none_or(|fence| fence == subscription.membership_id)
                })
                .map(|subscription| subscription.acked(run))
                .max();
            // STATE's run is the newest, and its acknowledgement the least of every subscription
            // that read it: the local task's alone once the membership's is gone.
            let stated = state
                .filter(|state| state.run_id == *run && (fence.is_none() || !local))
                .map(|state| state.acknowledged_seq);
            let newest = runs.last().is_some_and(|(newest, _)| newest.run_id == *run);
            match taken.max(stated) {
                Some(done) => done,
                None if fence.is_none() || newest => 0,
                None => continue,
            }
        };
        records += last.saturating_sub(done);
    }
    Ok(records)
}

/// Every subscription of the stream in `dir`.
pub(super) fn subscriptions_of(dir: &Dir) -> Result<Vec<Subscription>, StreamError> {
    let subscriptions = subscriptions_dir(dir)?;
    let mut found = Vec::new();
    for name in subscriptions.names()? {
        if !name.ends_with(".cbor") {
            continue;
        }
        if let Some(bytes) = read_view(&subscriptions, &name, format::VIEW)? {
            found.push(Subscription::decode(&bytes)?);
        }
    }
    Ok(found)
}

fn subscription_of(
    dir: &Dir,
    membership_id: &[u8; 16],
    task_id: &str,
) -> Result<Option<Subscription>, StreamError> {
    read_view(
        &subscriptions_dir(dir)?,
        &file_name(membership_id, task_id)?,
        format::VIEW,
    )?
    .map(|bytes| Subscription::decode(&bytes))
    .transpose()
}

pub(super) fn keep_subscription(dir: &Dir, subscription: &Subscription) -> Result<(), StreamError> {
    replace_view(
        &subscriptions_dir(dir)?,
        &file_name(&subscription.membership_id, &subscription.task_id)?,
        format::VIEW,
        &subscription.encode()?,
    )?;
    Ok(())
}

/// `truncate_safe` of `run`, fenced by `fence`: the least acknowledgement of the required
/// subscriptions of that membership, the only ones it is ever shipped to (after the review);
/// `None` when none exists, nothing blocking.
pub(super) fn truncate_safe_of(
    subscriptions: &[Subscription],
    run: &[u8; 16],
    fence: Option<[u8; 16]>,
) -> Option<u64> {
    subscriptions
        .iter()
        .filter(|subscription| {
            subscription.required && reads_run(subscription.membership_id, fence)
        })
        .map(|subscription| subscription.acked(run))
        .min()
}

/// What every required subscription of the fencing membership had acknowledged of `run` at
/// `cutoff` (WP-7.9b): the least of their acknowledgements by then; `None` when none exists.
pub(super) fn acknowledged_by(
    subscriptions: &[Subscription],
    run: &[u8; 16],
    fence: Option<[u8; 16]>,
    cutoff: u64,
) -> Option<u64> {
    subscriptions
        .iter()
        .filter(|subscription| {
            subscription.required && reads_run(subscription.membership_id, fence)
        })
        .map(|subscription| subscription.acked_by(run, cutoff))
        .min()
}

/// A carry begun in a stream's directory (BUG-0115): `{1 run, 2 through, 3 done}`.
const CARRY: &str = "CARRY";
/// The carries a stream begins once the one under way ends, in the order its runs were written:
/// `{1 [{1 run, 2 through, 3 done}]}`. Beside [`CARRY`], so a marker an earlier build left is read
/// as it is, and a build that knows no second file still carries the run named there.
const CARRY_NEXT: &str = "CARRY_NEXT";
/// The runs a stream carried into a fenced successor (BUG-0115): `{1 [run]}`.
const CARRIED: &str = "CARRIED";
/// The ended runs whose coordinator had acknowledged every record when their membership ended:
/// `{1 [run]}`. No other membership ships them, and nothing of them waits or is lost.
const ACKNOWLEDGED: &str = "ACKNOWLEDGED";
/// The records of a run an ended membership fenced that were gone before a carry could read them,
/// as [`Unheld`]: no coordinator gets them from this stream, and every process says so.
const NOT_CARRIED: &str = "NOT_CARRIED";
/// The records `acknowledged_retention` deleted before a membership's coordinator had them, as
/// [`Unheld`]: of a run no membership fenced, gone before a carry could read them, or of one a
/// membership fenced whose task is not `required`, which holds no deletion back. Whatever does was
/// done with them and no membership's coordinator gets them from this stream. The operator's
/// setting deleted them and nothing brings them back, so every process logs it and `host streams
/// list` counts them, and health does not degrade for them.
const COLLECTED: &str = "COLLECTED";
/// The records the coordinator of the membership that fenced their run refused, as [`Unheld`]: it
/// holds no such ledger. They are not sent again, and not taken for its own.
const REFUSED: &str = "REFUSED";
/// The records this Host's own Control Plane refused, as [`Unheld`]: it holds no such ledger, as
/// of a Data Plane that follows another. The local task is done with them and nobody has them.
const REFUSED_HERE: &str = "REFUSED_HERE";
/// The runs the local task reads from past their beginning, their first records deleted before it
/// read the stream: `{1 [run]}`, each until its consumer has the first batch there is. What tells
/// such a run from one whose consumer lost what it had acknowledged, which is an incident.
const STARTED: &str = "STARTED";
/// The runs a `dr` restore ended (BUG-0410): `{1 [run]}`. A coordinator may hold more of one
/// than the snapshot kept, which is what the restore's rollover is for.
const RESTORE_ENDED: &str = "RESTORE_ENDED";
/// How many records a carry reads at a time.
const CARRY_PAGE: usize = 256;
/// How many of a stream's last records a carry that goes on looks through for its last copy: those
/// appended between a restart and the first pass stand after it.
const CARRY_LOOK_BACK: usize = 4096;

/// A run whose records a live membership's run takes: those past `done`, up to the last the run
/// holds once it ended, `through` or a later one. An open run is marked with nothing to take too,
/// as what is appended to it until then is taken with the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Carry {
    run: [u8; 16],
    through: u64,
    done: u64,
}

impl Carry {
    fn encode(&self) -> Result<Vec<u8>, StreamError> {
        encode(vec![
            (1, Value::Bytes(self.run.to_vec())),
            (2, uint(self.through)?),
            (3, uint(self.done)?),
        ])
    }

    fn decode(bytes: &[u8]) -> Result<Self, StreamError> {
        Self::of(Map::read(bytes, CARRY_NAME)?)
    }

    fn of(mut map: Map) -> Result<Self, StreamError> {
        let run = map.fixed(1)?;
        let through = map.uint(2)?;
        let done = map.uint(3)?;
        map.finish()?;
        Ok(Self {
            run,
            through,
            done: done.min(through),
        })
    }
}

/// What an error names a carry.
const CARRY_NAME: &str = "a stream's carry";

/// The carry under way in `dir`'s stream.
fn carry_of(dir: &Dir) -> Result<Option<Carry>, StreamError> {
    read_view(dir, CARRY, format::VIEW)?
        .map(|bytes| Carry::decode(&bytes))
        .transpose()
}

/// The carries `dir`'s stream begins after the one under way, in order.
fn next_carries(dir: &Dir) -> Result<Vec<Carry>, StreamError> {
    let Some(bytes) = read_view(dir, CARRY_NEXT, format::VIEW)? else {
        return Ok(Vec::new());
    };
    let mut map = Map::read(&bytes, "a stream's next carries")?;
    let carries = map
        .array(1)?
        .into_iter()
        .map(|value| Carry::of(Map::of(value, CARRY_NAME)?))
        .collect::<Result<_, _>>()?;
    map.finish()?;
    Ok(carries)
}

fn keep_next_carries(dir: &Dir, carries: &[Carry]) -> Result<(), StreamError> {
    if carries.is_empty() {
        dir.unlink(CARRY_NEXT)?;
        return Ok(());
    }
    let carries = carries
        .iter()
        .map(|carry| {
            Ok(Value::Map(vec![
                (Value::Int(1), Value::Bytes(carry.run.to_vec())),
                (Value::Int(2), uint(carry.through)?),
                (Value::Int(3), uint(carry.done)?),
            ]))
        })
        .collect::<Result<_, StreamError>>()?;
    replace_view(
        dir,
        CARRY_NEXT,
        format::VIEW,
        &encode(vec![(1, Value::Array(carries))])?,
    )?;
    Ok(())
}

/// What of a stream waits for a membership: by run, the last sequence that does not.
#[derive(Debug, Default)]
pub(super) struct Awaited {
    /// The carries not finished, each past what is done of it.
    pub(super) carries: Vec<([u8; 16], u64)>,
    /// While one is pending the local task may have opened a run of its own, which the next
    /// membership's takes the place of: what of it this Host's own Control Plane refused, nobody
    /// has yet.
    pub(super) refused: Vec<([u8; 16], u64)>,
}

/// What of `dir`'s stream waits for a membership.
pub(super) fn awaited(dir: &Dir) -> Result<Awaited, StreamError> {
    let pending = pending_carries(dir)?;
    if pending.is_empty() {
        return Ok(Awaited::default());
    }
    let carried = carried_runs(dir)?;
    Ok(Awaited {
        carries: pending
            .into_iter()
            .map(|carry| (carry.run, carry.done))
            .collect(),
        refused: unheld(dir, REFUSED_HERE)?
            .into_iter()
            .filter(|refused| !carried.contains(&refused.run))
            .map(|refused| (refused.run, refused.first.saturating_sub(1)))
            .collect(),
    })
}

/// Every carry of `dir`'s stream not finished, the one under way first.
fn pending_carries(dir: &Dir) -> Result<Vec<Carry>, StreamError> {
    let carried = carried_runs(dir)?;
    let mut pending: Vec<Carry> = carry_of(dir)?.into_iter().collect();
    for next in next_carries(dir)? {
        // Named twice, or carried already: a crash between the two writes of a step.
        if !carried.contains(&next.run) && !pending.iter().any(|held| held.run == next.run) {
            pending.push(next);
        }
    }
    Ok(pending)
}

/// Marks `carries`, in order, after those of `dir`'s stream not finished yet; one marked or
/// carried already is not marked again. The first is under way at once when nothing was, written
/// before the ones after it: marking the same again after a crash between the two adds what is
/// missing, in the same order.
fn mark_carries(dir: &Dir, carries: &[Carry]) -> Result<(), StreamError> {
    let carried = carried_runs(dir)?;
    let mut pending = pending_carries(dir)?;
    let marked = pending.len();
    for carry in carries {
        if !carried.contains(&carry.run) && !pending.iter().any(|held| held.run == carry.run) {
            pending.push(*carry);
        }
    }
    if pending.len() == marked {
        return Ok(());
    }
    if carry_of(dir)?.is_none()
        && let Some(first) = pending.first()
    {
        replace_view(dir, CARRY, format::VIEW, &first.encode()?)?;
    }
    keep_next_carries(dir, &pending[1..])
}

fn encode_runs(runs: &[[u8; 16]]) -> Result<Vec<u8>, StreamError> {
    encode(vec![(
        1,
        Value::Array(runs.iter().map(|run| Value::Bytes(run.to_vec())).collect()),
    )])
}

/// The runs the view `name` of `dir`'s stream lists, `what` naming them in an error.
fn runs_view(dir: &Dir, name: &str, what: &'static str) -> Result<Vec<[u8; 16]>, StreamError> {
    let Some(bytes) = read_view(dir, name, format::VIEW)? else {
        return Ok(Vec::new());
    };
    let mut map = Map::read(&bytes, what)?;
    let mut runs = Vec::new();
    for value in map.array(1)? {
        let Value::Bytes(bytes) = value else {
            return Err(StreamError::Invalid(format!("{what}: a run is 16 bytes")));
        };
        runs.push(super::super::codec::fixed(bytes, what)?);
    }
    map.finish()?;
    Ok(runs)
}

/// The runs `dir`'s stream carried into a fenced successor (BUG-0115).
fn carried_runs(dir: &Dir) -> Result<Vec<[u8; 16]>, StreamError> {
    runs_view(dir, CARRIED, "a stream's carried runs")
}

/// The runs of `dir`'s stream whose coordinator holds every record, of a membership that ended.
fn acknowledged_runs(dir: &Dir) -> Result<Vec<[u8; 16]>, StreamError> {
    runs_view(dir, ACKNOWLEDGED, "a stream's acknowledged runs")
}

/// Names `runs` of `dir`'s stream as held whole by the coordinator of a membership that ended.
fn note_acknowledged(dir: &Dir, runs: &[[u8; 16]]) -> Result<(), StreamError> {
    let mut named = acknowledged_runs(dir)?;
    let before = named.len();
    for run in runs {
        if !named.contains(run) {
            named.push(*run);
        }
    }
    if named.len() > before {
        replace_view(dir, ACKNOWLEDGED, format::VIEW, &encode_runs(&named)?)?;
    }
    Ok(())
}

/// The records of one run a reader of it does not have: `records` of them, the first `first`, none
/// past `through`. A view lists them as `{1 [{1 run, 2 first, 3 through, 4 records}]}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unheld {
    run: [u8; 16],
    first: u64,
    through: u64,
    records: u64,
}

/// How many records of `dir`'s stream `acknowledged_retention` deleted that no membership's
/// coordinator is sent.
pub(super) fn collected_records(dir: &Dir) -> Result<u64, StreamError> {
    Ok(unheld(dir, COLLECTED)?
        .iter()
        .map(|collected| collected.records)
        .sum())
}

/// What an error names an [`Unheld`].
const UNHELD_NAME: &str = "a stream's records nobody has";

/// What the view `name` of `dir`'s stream lists, by run.
fn unheld(dir: &Dir, name: &str) -> Result<Vec<Unheld>, StreamError> {
    let Some(bytes) = read_view(dir, name, format::VIEW)? else {
        return Ok(Vec::new());
    };
    let mut map = Map::read(&bytes, UNHELD_NAME)?;
    let named = map
        .array(1)?
        .into_iter()
        .map(|value| {
            let mut entry = Map::of(value, UNHELD_NAME)?;
            let named = Unheld {
                run: entry.fixed(1)?,
                first: entry.uint(2)?,
                through: entry.uint(3)?,
                records: entry.uint(4)?,
            };
            entry.finish()?;
            Ok(named)
        })
        .collect::<Result<_, StreamError>>()?;
    map.finish()?;
    Ok(named)
}

/// Adds the records `first..=last` of `run` to the view `name`. Said again after a crash, the ones
/// named already count once.
fn note_unheld(
    dir: &Dir,
    name: &str,
    run: [u8; 16],
    first: u64,
    last: u64,
) -> Result<(), StreamError> {
    let mut named = unheld(dir, name)?;
    match named.iter_mut().find(|held| held.run == run) {
        Some(held) if held.through >= last => return Ok(()),
        Some(held) => {
            held.records += last - held.through.max(first.saturating_sub(1));
            held.through = last;
        }
        None => named.push(Unheld {
            run,
            first,
            through: last,
            records: (last + 1).saturating_sub(first),
        }),
    }
    let named = named
        .iter()
        .map(|held| {
            Ok(Value::Map(vec![
                (Value::Int(1), Value::Bytes(held.run.to_vec())),
                (Value::Int(2), uint(held.first)?),
                (Value::Int(3), uint(held.through)?),
                (Value::Int(4), uint(held.records)?),
            ]))
        })
        .collect::<Result<_, StreamError>>()?;
    replace_view(
        dir,
        name,
        format::VIEW,
        &encode(vec![(1, Value::Array(named))])?,
    )?;
    Ok(())
}

/// What of `run` was deleted before the coordinator of the membership that fenced it had it,
/// `(first, last)`, `theirs` being every subscription of the stream that membership holds. `None`
/// while one of them is required: that one bounds a deletion, so what is gone was acknowledged.
fn deleted_unacknowledged(
    dir: &Dir,
    theirs: &[&Subscription],
    run: &[u8; 16],
) -> Result<Option<(u64, u64)>, StreamError> {
    if theirs.is_empty() || theirs.iter().any(|subscription| subscription.required) {
        return Ok(None);
    }
    let gone = pruned_of(&run_dir(dir, run)?)?;
    let acked = theirs.iter().map(|subscription| subscription.acked(run));
    // What their coordinator refused is stated as refused.
    let refused = unheld(dir, REFUSED)?
        .into_iter()
        .filter(|refused| refused.run == *run)
        .map(|refused| refused.through);
    let done = acked.chain(refused).max().unwrap_or(0);
    Ok((gone > done).then_some((done + 1, gone)))
}

/// The runs of `dir`'s stream `acknowledged_retention` deleted a part of that nobody is sent.
fn collected_runs(dir: &Dir) -> Result<Vec<[u8; 16]>, StreamError> {
    Ok(unheld(dir, COLLECTED)?
        .iter()
        .map(|collected| collected.run)
        .collect())
}

/// The runs of `dir`'s stream the local task starts past their beginning.
fn started_runs(dir: &Dir) -> Result<Vec<[u8; 16]>, StreamError> {
    runs_view(dir, STARTED, "a stream's runs started past their beginning")
}

fn keep_started(dir: &Dir, runs: &[[u8; 16]]) -> Result<(), StreamError> {
    if runs.is_empty() {
        dir.unlink(STARTED)?;
        return Ok(());
    }
    replace_view(dir, STARTED, format::VIEW, &encode_runs(runs)?)?;
    Ok(())
}

/// The directory of the batches of `run` in `dir`'s stream.
fn run_dir(dir: &Dir, run: &[u8; 16]) -> Result<Dir, StreamError> {
    Ok(dir.subdir(BATCHES, true)?.subdir(&hex(run), true)?)
}

/// Names `run` of `dir`'s stream as ended by a `dr` restore (BUG-0410), before it is rolled over.
pub(super) fn note_restore_ended(dir: &Dir, run: [u8; 16]) -> Result<(), StreamError> {
    let mut ended = runs_view(dir, RESTORE_ENDED, "a stream's runs a restore ended")?;
    if !ended.contains(&run) {
        ended.push(run);
        replace_view(dir, RESTORE_ENDED, format::VIEW, &encode_runs(&ended)?)?;
    }
    Ok(())
}

/// Whether a subscription of `membership_id` reads a run fenced by `fence` (DEC-0034 option A):
/// a membership the runs it fences, the local task of a Host running both Planes every run, so
/// its own Control Plane reads what a membership ships and what none does.
pub(super) fn reads_run(membership_id: [u8; 16], fence: Option<[u8; 16]>) -> bool {
    membership_id == LOCAL_MEMBERSHIP || fence == Some(membership_id)
}

/// The fence of the runs `subscribed` ships.
fn fence_of(subscribed: &Subscribed<'_>) -> super::super::run::Fence {
    super::super::run::Fence {
        membership_id: subscribed.membership_id,
        task_id: subscribed.task_id.to_owned(),
        epoch: subscribed.epoch,
    }
}

/// The bytes of the records in `frames` past their run's floor in `floors`; `current` is the run
/// open before the first frame, when a prefix went (WP-5.6).
fn unacknowledged_bytes(
    frames: &[permguard_host_core::storage::journal::Frame],
    mut current: Option<[u8; 16]>,
    floors: &[([u8; 16], u64)],
) -> Result<u64, StreamError> {
    let mut bytes = 0u64;
    for frame in frames {
        match frame.kind {
            super::RUN_OPEN => {
                current = Some(
                    super::super::run::RunStatement::decode(
                        permguard_objects::cose::Sign1::decode(&frame.payload)
                            .map_err(|error| StreamError::Invalid(error.to_string()))?
                            .payload_unverified(),
                    )?
                    .run_id,
                );
            }
            RECORDS => {
                let floor = current
                    .and_then(|run| floors.iter().find(|(held, _)| *held == run))
                    .map(|(_, floor)| *floor);
                let Some(floor) = floor else {
                    continue;
                };
                let (first, records) = decode_group(&frame.payload)?;
                for (offset, record) in records.iter().enumerate() {
                    if first + offset as u64 > floor {
                        bytes += record.len() as u64;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(bytes)
}

/// The longest hold-off after `deferrals` earlier deferrals in a row, in milliseconds: 100 ms,
/// doubled each time, capped at 30 s. The hold-off itself is drawn in `[0, ceiling]` (full
/// jitter).
pub(super) fn backoff_ceiling(deferrals: u32) -> u64 {
    BACKOFF_BASE_MS
        .saturating_mul(1u64.checked_shl(deferrals).unwrap_or(u64::MAX))
        .min(BACKOFF_CAP_MS)
}

/// How long the next try waits after `deferrals` that found no room or no answer, in milliseconds:
/// a full-jitter draw under [`backoff_ceiling`], and at least one millisecond, since a draw of 0,
/// one in 101 on the first deferral, would leave what was deferred due at once, deferred in name
/// only.
pub(super) fn hold_off_ms(deferrals: u32) -> u64 {
    jitter(backoff_ceiling(deferrals)).max(1)
}

/// Uniform in `[0, n]`, from the OS random source; 0 when it refuses.
pub(super) fn jitter(n: u64) -> u64 {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        return 0;
    }
    u64::from_be_bytes(bytes) % n.saturating_add(1)
}

impl<C: RecordCodec> Producer<C> {
    /// Whether this producer's descriptor is the one `subscribed`'s task ships.
    fn ships(&self, subscribed: &Subscribed<'_>) -> bool {
        self.descriptor.task_type() == Some(subscribed.task_type)
    }

    /// Rolls the stream of `physical` over to a successor fenced by `subscribed` when its task
    /// covers the stream and the current run is unfenced, or fenced by an older epoch of the same
    /// task (owner decision of 2026-10-13, WP-6.1): the run a subscription ships carries its
    /// fence. So is one of this epoch whose coordinator cannot go on with it, its next records
    /// deleted before it had them. A run fenced by a task no live subscription holds any more, a
    /// membership that ended, belongs to nobody and is rolled over too (BUG-0198); so is one
    /// fenced by the local task when a membership covers the stream, which the local task reads
    /// whatever fences it (BUG-0229, DEC-0034 option A). A run fenced by another live membership
    /// is left to it, and
    /// a forked stream to its operator.
    fn fence_for(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
    ) -> Result<(), StreamError> {
        let covered = Resource::parse(&physical.key.resource)
            .is_ok_and(|resource| subscribed.selector.contains(&resource));
        if !covered {
            return Ok(());
        }
        let stale = {
            let writer = physical.writer();
            if writer
                .state
                .as_ref()
                .is_some_and(|state| state.forked_at_seq.is_some())
            {
                return Ok(());
            }
            match writer.run.as_ref().filter(|run| !run.ended) {
                None => false,
                Some(run) => match &run.statement.fence {
                    None => true,
                    Some(fence)
                        if fence.membership_id == subscribed.membership_id
                            && fence.task_id == subscribed.task_id =>
                    {
                        // Or its coordinator cannot go on with it: what is left of it is carried
                        // ([`Self::pass_over_deleted`]).
                        let run = run.statement.run_id;
                        fence.epoch < subscribed.epoch
                            || (pending_carries(&writer.dir)?
                                .iter()
                                .any(|carry| carry.run == run)
                                && collected_runs(&writer.dir)?.contains(&run))
                    }
                    Some(fence) => {
                        let live = self.remembers(&fence.membership_id, &fence.task_id)
                            || subscriptions_held(&writer.dir)?.iter().any(|held| {
                                held.membership_id == fence.membership_id
                                    && held.task_id == fence.task_id
                            });
                        !live
                            || (fence.membership_id == LOCAL_MEMBERSHIP
                                && subscribed.membership_id != LOCAL_MEMBERSHIP)
                    }
                },
            }
        };
        if stale {
            // The open run no membership fenced, unfenced or fenced by the local task, when the
            // Plane can rewrite its records: carried into the run this subscription fences, so
            // what was recorded before the first membership reaches its coordinator (BUG-0115),
            // and what an append adds before the run ends with it. A Host running both Planes
            // carries too: its local task reads the original and the copy, and its Control Plane
            // reads the original alone, as each copy names it (BUG-0398). A run the local task
            // rolls over itself, as the first subscription of the stream, is not carried: no
            // coordinator waits for it. One whose turn comes after others still pending is carried
            // after them, below. The open run of a membership that ended is marked as its
            // subscription leaves; one that had none is marked here.
            let own = physical
                .writer()
                .run
                .as_ref()
                .and_then(|run| run.statement.fence.as_ref())
                .is_some_and(|fence| {
                    fence.membership_id == subscribed.membership_id
                        && fence.task_id == subscribed.task_id
                });
            // A run of an older epoch of this very task is shipped by its subscription.
            let left = if own || self.carrier().is_none() {
                None
            } else {
                self.left_open(physical)?
            };
            {
                let writer = physical.writer();
                let carry = writer
                    .run
                    .as_ref()
                    .filter(|run| {
                        !run.ended
                            && subscribed.membership_id != LOCAL_MEMBERSHIP
                            && run
                                .statement
                                .fence
                                .as_ref()
                                .is_none_or(|fence| fence.membership_id == LOCAL_MEMBERSHIP)
                    })
                    .map(|run| Carry {
                        run: run.statement.run_id,
                        through: run.last_seq,
                        done: 0,
                    })
                    .filter(|_| self.carrier().is_some())
                    .or(left);
                mark_carries(&writer.dir, carry.as_slice())?;
            }
            // The subscription is kept before its run opens, so a restart between the two never
            // finds the run's fence held by nobody.
            {
                let writer = physical.writer();
                if subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)?
                    .is_none()
                {
                    keep_subscription(&writer.dir, &Subscription::new(subscribed))?;
                }
            }
            physical.rollover(&self.context, Some(fence_of(subscribed)), None)?;
        }
        // The local task takes no carry: what an ended membership left waits for the coordinator
        // of a live one, and this Host's own Control Plane reads the original. Taken into a run
        // of the local task it would have this Host's acknowledgements alone for a bound.
        if subscribed.membership_id == LOCAL_MEMBERSHIP {
            return Ok(());
        }
        self.take_over(physical, subscribed)?;
        // A carry begun is finished, here or after a restart (BUG-0115).
        self.carry_pending(physical)
    }

    /// Drops from `physical` every subscription of `membership_id` but those of `task_ids`, what
    /// its coordinator never acknowledged marked to be carried first.
    fn leave(
        &self,
        physical: &Physical,
        membership_id: &[u8; 16],
        task_ids: &[String],
    ) -> Result<(), StreamError> {
        let carrier = self.carrier().is_some();
        let leaves = |membership: &[u8; 16], task: &String| {
            membership == membership_id && !task_ids.contains(task)
        };
        let fenced_by_it = |run: &&super::Run| {
            !run.ended
                && run
                    .statement
                    .fence
                    .as_ref()
                    .is_some_and(|fence| leaves(&fence.membership_id, &fence.task_id))
        };
        // Its open run without a subscription of it: marked too, when none is.
        if carrier
            && physical
                .writer()
                .run
                .as_ref()
                .filter(fenced_by_it)
                .is_some()
        {
            let left = self.left_open(physical)?;
            mark_carries(&physical.writer().dir, left.as_slice())?;
        }
        if !subscriptions_held(&physical.writer().dir)?
            .iter()
            .any(|held| leaves(&held.membership_id, &held.task_id))
        {
            return Ok(());
        }
        // It leaves every run it fenced, the ones a restart ended too: read before the writer is
        // held, as reading them holds it.
        let views = match self.signer.as_deref() {
            Some(signer) => physical.fences(signer, &self.descriptor)?,
            None => Vec::new(),
        };
        let writer = physical.writer();
        let dir = subscriptions_dir(&writer.dir)?;
        let held = subscriptions_of(&writer.dir)?;
        let leaving: Vec<&Subscription> = held
            .iter()
            .filter(|held| leaves(&held.membership_id, &held.task_id))
            .collect();
        let theirs: Vec<&Subscription> = held
            .iter()
            .filter(|held| held.membership_id == *membership_id)
            .collect();
        // What the coordinator holds of `run`, whichever of its tasks shipped it.
        let acked = |run: &[u8; 16]| {
            leaving
                .iter()
                .map(|subscription| subscription.acked(run))
                .max()
                .unwrap_or(0)
        };
        // The open run a subscription that leaves fences outlives it: what its coordinator
        // never acknowledged is carried into the run a live membership fences next, as for a
        // run no membership fenced, so decisions answered while it ended still reach a
        // coordinator (BUG-0198, BUG-0164), on a Host running both Planes too, whose Control
        // Plane reads the original alone (BUG-0398). Marked now, while what it acknowledged is
        // still known, and whether or not anything waits: what is appended to it until the
        // next membership fences a run is its to carry too.
        let open = writer
            .run
            .as_ref()
            .filter(fenced_by_it)
            .map(|run| (run.statement.run_id, run.last_seq));
        // And every other run it fenced, open or ended, oldest first: each of its epochs opened
        // one, and the first its coordinator did not take held back the ones after it. One judged
        // when another of its tasks left is not judged again.
        let acknowledged = acknowledged_runs(&writer.dir)?;
        // Nor is one another membership's run took the rest of, which its coordinator never had.
        let carried = carried_runs(&writer.dir)?;
        let mut fenced: Vec<([u8; 16], u64)> = views
            .iter()
            .filter(|view| {
                view.fence
                    .as_ref()
                    .is_some_and(|fence| leaves(&fence.membership_id, &fence.task_id))
                    && open.is_none_or(|(held, _)| held != view.run)
                    && !acknowledged.contains(&view.run)
                    && !carried.contains(&view.run)
            })
            .map(|view| (view.run, view.last))
            .collect();
        fenced.extend(open);
        // While the membership lives, each is marked with what its coordinator had, were it all:
        // another task of it that ships the stream goes on from there ([`Self::take_over`]).
        let lives = !task_ids.is_empty();
        let refused = unheld(&writer.dir, REFUSED)?;
        let mut left = Vec::new();
        for (run, through) in fenced {
            let mut done = acked(&run);
            // What a task that holds no deletion back lost before its coordinator had it is not
            // its coordinator's: said, and what is left of the run goes on after it.
            if let Some((first, gone)) = deleted_unacknowledged(&writer.dir, &theirs, &run)?
                && (carrier || gone >= through)
            {
                note_unheld(&writer.dir, COLLECTED, run, first, gone)?;
                done = gone;
            }
            left.push(Carry { run, through, done });
        }
        let collected = collected_runs(&writer.dir)?;
        let (marked, whole): (Vec<Carry>, Vec<Carry>) = left.into_iter().partition(|carry| {
            carry.done < carry.through || lives || open.is_some_and(|(held, _)| held == carry.run)
        });
        // One with a batch the coordinator refused, or with records deleted before it had them,
        // is done with, and not its coordinator's.
        let whole: Vec<[u8; 16]> = whole
            .iter()
            .filter(|carry| carry.through > 0)
            .filter(|carry| !refused.iter().any(|refused| refused.run == carry.run))
            .filter(|carry| !collected.contains(&carry.run))
            .map(|carry| carry.run)
            .collect();
        note_acknowledged(&writer.dir, &whole)?;
        if carrier {
            mark_carries(&writer.dir, &marked)?;
        }
        for subscription in leaving {
            dir.unlink(&file_name(
                &subscription.membership_id,
                &subscription.task_id,
            )?)?;
        }
        dir.sync()?;
        Ok(())
    }

    /// Gives `subscribed` the runs marked for a carry that an earlier task of its own membership
    /// fenced: its subscription reads them, so it ships what is left of each as it was sealed,
    /// from where their coordinator has it, and nothing of them is carried to the same one. A run
    /// another membership's run took a part of is left to its carry, and so is one whose
    /// coordinator cannot go on with it, its next records deleted before it had them.
    fn take_over(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
    ) -> Result<(), StreamError> {
        if pending_carries(&physical.writer().dir)?.is_empty() {
            return Ok(());
        }
        let own: Vec<[u8; 16]> = Self::journal_runs(physical)?
            .into_iter()
            .filter(|(_, fence, ..)| *fence == Some(subscribed.membership_id))
            .map(|(run, ..)| run)
            .collect();
        let writer = physical.writer();
        let carried = carried_runs(&writer.dir)?;
        let collected = collected_runs(&writer.dir)?;
        let (taken, rest): (Vec<Carry>, Vec<Carry>) = pending_carries(&writer.dir)?
            .into_iter()
            .partition(|carry| {
                own.contains(&carry.run)
                    && !carried.contains(&carry.run)
                    && !collected.contains(&carry.run)
            });
        if taken.is_empty() {
            return Ok(());
        }
        let mut subscription =
            subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)?
                .unwrap_or_else(|| Subscription::new(subscribed));
        for carry in &taken {
            if subscription.acked(&carry.run) < carry.done {
                subscription.set_acked(carry.run, carry.done);
            }
        }
        // Kept before the marks go: one of the two bounds a deletion at every moment.
        keep_subscription(&writer.dir, &subscription)?;
        match rest.split_first() {
            Some((first, after)) => {
                replace_view(&writer.dir, CARRY, format::VIEW, &first.encode()?)?;
                keep_next_carries(&writer.dir, after)
            }
            None => {
                keep_next_carries(&writer.dir, &[])?;
                writer.dir.unlink(CARRY)?;
                Ok(())
            }
        }
    }

    /// The Plane's rewriter of its records, when it registered one (BUG-0115).
    fn carrier(&self) -> Option<composition::Rebase> {
        self.carrier
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The carry of the open run of `physical` when a membership fences it that holds no
    /// subscription of it any more, and none is marked: a run opened and never subscribed to
    /// before its membership ended, or one an earlier build left, which marked an open run only
    /// with records its coordinator had not acknowledged. What that coordinator has of it is what
    /// STATE kept of its acknowledgement: a batch sealed is not one acknowledged, as the local
    /// task, a clean stop or an identity reset seals one too. On a Host whose local task reads the
    /// stream STATE's follows that task alone once the membership's subscription is gone, so none
    /// of it is taken for held: a record may reach a coordinator twice, and never none.
    /// A forked stream is its operator's, and one without a ring ships nothing.
    fn left_open(&self, physical: &Physical) -> Result<Option<Carry>, StreamError> {
        if self.signer.is_none() {
            return Ok(None);
        }
        let writer = physical.writer();
        if writer
            .state
            .as_ref()
            .is_some_and(|state| state.forked_at_seq.is_some())
        {
            return Ok(None);
        }
        let Some(run) = writer.run.as_ref().filter(|run| !run.ended) else {
            return Ok(None);
        };
        let Some(fence) = run
            .statement
            .fence
            .as_ref()
            .filter(|fence| fence.membership_id != LOCAL_MEMBERSHIP)
        else {
            return Ok(None);
        };
        let run_id = run.statement.run_id;
        let held = subscriptions_held(&writer.dir)?;
        let subscribed = held
            .iter()
            .any(|held| held.membership_id == fence.membership_id && held.task_id == fence.task_id);
        if subscribed
            || pending_carries(&writer.dir)?
                .iter()
                .any(|carry| carry.run == run_id)
        {
            return Ok(None);
        }
        let local = held
            .iter()
            .any(|held| held.membership_id == LOCAL_MEMBERSHIP);
        let done = writer
            .state
            .as_ref()
            .filter(|state| state.run_id == run_id && !local)
            .map_or(0, |state| state.acknowledged_seq.min(run.last_seq));
        Ok(Some(Carry {
            run: run_id,
            through: run.last_seq,
            done,
        }))
    }

    /// The carries of `physical` not finished, each with how many records wait: those its run
    /// holds now past what is done. One with none, an open run nothing was appended to since its
    /// coordinator had it whole, is left out. After them the open run of the local task, when this
    /// Host's own Control Plane refused it.
    fn waiting(&self, physical: &Physical) -> Result<Vec<(Carry, u64)>, StreamError> {
        let (pending, open) = {
            let writer = physical.writer();
            let open = writer
                .run
                .as_ref()
                .filter(|run| !run.ended)
                .map(|run| (run.statement.run_id, run.last_seq));
            let mut pending = pending_carries(&writer.dir)?;
            let own = writer
                .run
                .as_ref()
                .and_then(|run| run.statement.fence.as_ref())
                .is_some_and(|fence| fence.membership_id == LOCAL_MEMBERSHIP);
            if let Some((run, last_seq)) = open.filter(|_| own)
                && let Some((_, done)) = awaited(&writer.dir)?
                    .refused
                    .into_iter()
                    .find(|(refused, _)| *refused == run)
            {
                pending.push(Carry {
                    run,
                    through: last_seq,
                    done,
                });
            }
            (pending, open)
        };
        let mut last: Vec<([u8; 16], u64)> = open.into_iter().collect();
        // One that ended since it was marked, a crash before its carry.
        if pending
            .iter()
            .any(|carry| last.iter().all(|(run, _)| *run != carry.run))
        {
            last = Self::journal_runs(physical)?
                .into_iter()
                .map(|(run, _, last_seq, ..)| (run, last_seq))
                .collect();
        }
        Ok(pending
            .into_iter()
            .filter_map(|carry| {
                let through = last
                    .iter()
                    .find(|(run, _)| *run == carry.run)
                    .map_or(carry.through, |(_, last_seq)| carry.through.max(*last_seq));
                let waiting = through.saturating_sub(carry.done);
                (waiting > 0).then_some((carry, waiting))
            })
            .collect())
    }

    /// The open run a membership that ended left unmarked, which the next one carries: what a
    /// deletion of `physical` leaves alone beside the carries not finished.
    pub(super) fn left_to_carry(
        &self,
        physical: &Physical,
    ) -> Result<Option<([u8; 16], u64)>, StreamError> {
        if self.carrier().is_none() {
            return Ok(None);
        }
        Ok(self
            .left_open(physical)?
            .map(|carry| (carry.run, carry.done)))
    }

    /// Carries every run marked, one after the other in the order they were written. The next is
    /// put under way only once the one before it is done with, and leaves the list after that:
    /// a restart between any two writes resumes with the same runs in the same order.
    fn carry_pending(&self, physical: &Physical) -> Result<(), StreamError> {
        let Some(rebase) = self.carrier() else {
            return Ok(());
        };
        loop {
            let under_way = {
                let writer = physical.writer();
                match carry_of(&writer.dir)? {
                    Some(carry) => Some(carry),
                    // A build that knows one carry finished it, and left the others.
                    None => {
                        let first = pending_carries(&writer.dir)?.first().copied();
                        if let Some(first) = &first {
                            replace_view(&writer.dir, CARRY, format::VIEW, &first.encode()?)?;
                        }
                        first
                    }
                }
            };
            let Some(carry) = under_way else {
                return Ok(());
            };
            // Never into itself: an open run waits for the one that takes its place.
            if physical
                .writer()
                .run
                .as_ref()
                .is_some_and(|open| !open.ended && open.statement.run_id == carry.run)
            {
                return Ok(());
            }
            self.carry_run(physical, &rebase, carry)?;
            let writer = physical.writer();
            let waiting: Vec<Carry> = pending_carries(&writer.dir)?
                .into_iter()
                .filter(|next| next.run != carry.run)
                .collect();
            match waiting.split_first() {
                Some((next, after)) => {
                    replace_view(&writer.dir, CARRY, format::VIEW, &next.encode()?)?;
                    keep_next_carries(&writer.dir, after)?;
                }
                None => {
                    keep_next_carries(&writer.dir, &[])?;
                    writer.dir.unlink(CARRY)?;
                    return Ok(());
                }
            }
        }
    }

    /// Appends again, to the current run, the records of the run `carry` names that are not yet
    /// carried, each rewritten for its new place by the Plane, the marker kept at every step so a
    /// restart resumes where it stopped (BUG-0115). What there is to carry is judged now, the run
    /// ended: the run is named carried before its first record is, and one of which nothing is
    /// left to carry is named as its coordinator's, never as carried. A record the journal holds
    /// no more is never counted as carried: it is stated, on the log, and on health where a
    /// membership's coordinator should have had it.
    fn carry_run(
        &self,
        physical: &Physical,
        rebase: &composition::Rebase,
        carry: Carry,
    ) -> Result<(), StreamError> {
        let Carry {
            run,
            through,
            mut done,
        } = carry;
        let resource = Resource::parse(&physical.key.resource)
            .map_err(|error| StreamError::Invalid(format!("the stream's resource: {error}")))?;
        let held = Self::journal_runs(physical)?
            .into_iter()
            .find(|(held, ..)| *held == run);
        // Whatever the run took before it ended, an append racing the rollover included.
        let through = held
            .as_ref()
            .map_or(through, |(_, _, last_seq, ..)| through.max(*last_seq));
        // What of it is gone was deleted under `acknowledged_retention` with no membership to hold
        // it back, once the local task was done with it, or is of a membership that ended.
        let own = held
            .as_ref()
            .is_some_and(|(_, fence, ..)| fence.is_none_or(|fence| fence == LOCAL_MEMBERSHIP));
        let gone = if own { COLLECTED } else { NOT_CARRIED };
        let mut named = {
            let writer = physical.writer();
            let named = carried_runs(&writer.dir)?.contains(&run);
            if done >= through && !named {
                // Empty, the run is nobody's to name; with records not found, or refused, it is
                // named there.
                let mut lost = false;
                for name in [NOT_CARRIED, COLLECTED, REFUSED] {
                    lost |= unheld(&writer.dir, name)?
                        .iter()
                        .any(|lost| lost.run == run);
                }
                return if through > 0 && !lost {
                    note_acknowledged(&writer.dir, &[run])
                } else {
                    Ok(())
                };
            }
            named
        };
        let keep = |done: u64| {
            replace_view(
                &physical.writer().dir,
                CARRY,
                format::VIEW,
                &Carry { run, through, done }.encode()?,
            )
            .map_err(StreamError::from)
        };
        // Only a carry that had begun can have stopped between an append and its marker, and only
        // for the record it goes on with.
        let mut resumed = named;
        let mut records = 0u64;
        while done < through {
            let page = self.produced_records(&resource, &run, done + 1, CARRY_PAGE)?;
            // The next record there is: past `through` when none is left.
            let found = page
                .records
                .first()
                .map_or(through + 1, |(seq, _)| (*seq).min(through + 1));
            if found > done + 1 {
                // Before the marker moves past them: a stop in between names them again.
                note_unheld(&physical.writer().dir, gone, run, done + 1, found - 1)?;
                done = found - 1;
                keep(done)?;
            }
            for (seq, bytes) in page.records {
                if seq > through || seq != done + 1 {
                    break;
                }
                if !named {
                    let writer = physical.writer();
                    let mut carried = carried_runs(&writer.dir)?;
                    carried.push(run);
                    replace_view(&writer.dir, CARRIED, format::VIEW, &encode_runs(&carried)?)?;
                    named = true;
                }
                let from = composition::CarriedFrom { run_id: run, seq };
                let copied = std::mem::take(&mut resumed) && self.copied(physical, from)?;
                if !copied {
                    self.append_with(&resource, |position| {
                        Ok(vec![rebase(
                            &bytes,
                            composition::StreamPosition {
                                run_id: position.run_id,
                                seq: position.seq,
                                prev: position.prev,
                            },
                            from,
                        )?])
                    })?;
                    records += 1;
                }
                done = seq;
                keep(done)?;
            }
        }
        if records > 0 {
            tracing::info!(
                event.name = "host.stream.run_carried",
                component = "stream",
                stream = %self.stream_name(),
                resource = %physical.key.resource,
                run = %hex(&run),
                records,
                "the records of a run no live membership fences were carried into the run a live \
                 one fences: its coordinator receives them"
            );
        }
        Ok(())
    }

    /// Whether the copy of the record at `from` is among the last records of `physical` already:
    /// what a stop between its append and the marker leaves. The records appended since, before
    /// the carry went on, stand after it, so the last [`CARRY_LOOK_BACK`] are read.
    fn copied(
        &self,
        physical: &Physical,
        from: composition::CarriedFrom,
    ) -> Result<bool, StreamError> {
        let mut left = CARRY_LOOK_BACK;
        for (run, _, last, ..) in Self::journal_runs(physical)?.into_iter().rev() {
            if run == from.run_id || last == 0 {
                continue;
            }
            let first = last.saturating_sub(left as u64 - 1).max(1);
            let page = Self::run_page(physical, &run, first, left)?;
            for (_, bytes) in page.records.iter().rev() {
                let record = self.codec.decode(bytes).map_err(StreamError::Invalid)?;
                if self.codec.is_carried_from(&record, from) {
                    return Ok(true);
                }
            }
            left = left.saturating_sub(page.records.len());
            if left == 0 {
                break;
            }
        }
        Ok(false)
    }

    /// Whether any subscription of `membership_id` is live on `physical`: kept in its directory,
    /// or seen shipping by this process and not dropped since.
    fn membership_live(
        &self,
        physical: &Physical,
        membership_id: &[u8; 16],
    ) -> Result<bool, StreamError> {
        let remembered = self
            .fences
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(_, fence)| fence.membership_id == *membership_id);
        Ok(remembered
            || subscriptions_held(&physical.writer().dir)?
                .iter()
                .any(|held| held.membership_id == *membership_id))
    }

    /// States, once per run and process, the records of a covered run that `subscribed`'s
    /// membership will never be shipped: unfenced, written before any membership covered the
    /// stream; fenced by the local task, read only by this Host's own Control Plane; or fenced by
    /// a membership that ended (BUG-0105, DEC-0010 answer 3). Its batches name the fence they were
    /// sealed under, which no other membership's coordinator takes, so the loss is said, with its
    /// count, rather than left silent: at WARN, and on health while the process runs (BUG-0115).
    fn state_unshipped(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        runs: &[super::seal::RunView],
    ) -> Result<(), StreamError> {
        if subscribed.membership_id == LOCAL_MEMBERSHIP {
            return Ok(());
        }
        let carried = carried_runs(&physical.writer().dir)?;
        // A run whose carry is pending is on its way to a coordinator, not lost; one the
        // coordinator of an ended membership holds whole never was.
        let carrying = pending_carries(&physical.writer().dir)?;
        let acknowledged = acknowledged_runs(&physical.writer().dir)?;
        // One of which nothing was left to carry is said below, with what was not found of it.
        let lost = unheld(&physical.writer().dir, NOT_CARRIED)?;
        let collected = unheld(&physical.writer().dir, COLLECTED)?;
        // And one of which the coordinator of an ended membership refused a part, whatever was
        // carried of the rest. Without a carrier nothing was: the whole run is said, below.
        let refused = match self.carrier() {
            Some(_) => unheld(&physical.writer().dir, REFUSED)?,
            None => Vec::new(),
        };
        for (run, fence, last, _) in runs {
            let refused = refused.iter().find(|refused| refused.run == *run);
            if let (Some(refused), Some(held)) = (refused, fence)
                && *held != subscribed.membership_id
                && !self.membership_live(physical, held)?
            {
                self.state_lost(
                    physical,
                    subscribed,
                    run,
                    refused.records,
                    "refused by the coordinator of a membership that ended, which held no such \
                     ledger",
                );
                continue;
            }
            if *last == 0
                || *fence == Some(subscribed.membership_id)
                || carried.contains(run)
                || carrying.iter().any(|carry| carry.run == *run)
                || acknowledged.contains(run)
                || lost.iter().chain(&collected).any(|lost| lost.run == *run)
            {
                continue;
            }
            let reason = match fence {
                None => "written before any membership's task covered the stream",
                Some(held) if *held == LOCAL_MEMBERSHIP => {
                    "fenced by the local task: read by this Host's own Control Plane only"
                }
                Some(held) if !self.membership_live(physical, held)? => {
                    "fenced by a membership that ended"
                }
                Some(_) => continue,
            };
            self.state_lost(physical, subscribed, run, *last, reason);
        }
        for lost in lost {
            self.state_lost(
                physical,
                subscribed,
                &lost.run,
                lost.records,
                "of a membership that ended, and deleted before they were carried",
            );
        }
        if collected.is_empty() {
            return Ok(());
        }
        let refused = unheld(&physical.writer().dir, REFUSED_HERE)?;
        for lost in collected {
            // Of these the local task's coordinator had none either.
            let nobody = refused
                .iter()
                .find(|refused| refused.run == lost.run)
                .map_or(0, |refused| {
                    (lost.through.min(refused.through) + 1)
                        .saturating_sub(lost.first.max(refused.first))
                        .min(refused.records)
                        .min(lost.records)
                });
            let of_a_membership = runs
                .iter()
                .find(|(run, ..)| *run == lost.run)
                .and_then(|(_, fence, ..)| *fence)
                .is_some_and(|fence| fence != LOCAL_MEMBERSHIP);
            let (done, refused) = if of_a_membership {
                (
                    "deleted under `acknowledged_retention` before the coordinator of the \
                     membership that fenced the run had them, its task not being `required`",
                    "deleted under `acknowledged_retention` before the coordinator of the \
                     membership that fenced the run had them, its task not being `required`, and \
                     refused by the local task's coordinator, which held no such ledger: nobody \
                     has them",
                )
            } else {
                (
                    "deleted under `acknowledged_retention` before a membership covered the \
                     stream, once the local task was done with them",
                    "deleted under `acknowledged_retention` before a membership covered the \
                     stream, and refused by the local task's coordinator, which held no such \
                     ledger: nobody has them",
                )
            };
            for (records, reason) in [(lost.records - nobody, done), (nobody, refused)] {
                let first = records > 0
                    && self
                        .collected
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert((lost.run, reason));
                if first {
                    self.warn_unshipped(physical, subscribed, &lost.run, records, reason);
                }
            }
        }
        Ok(())
    }

    /// Says `records` of `run` never reach the coordinator of `subscribed`'s membership, and why:
    /// at WARN once per run, reason and process, and on health while the process runs.
    fn state_lost(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        run: &[u8; 16],
        records: u64,
        reason: &str,
    ) {
        {
            let mut stated = self.stated.lock().unwrap_or_else(PoisonError::into_inner);
            let text = format!(
                "{records} record(s) of run {} are not shipped to this membership's coordinator: \
                 {reason}",
                hex(run)
            );
            match stated.get_mut(run) {
                Some(held) if held.state.contains(reason) => return,
                Some(held) => held.state = format!("{}; {text}", held.state),
                None => {
                    stated.insert(
                        *run,
                        composition::RefusedShipping {
                            membership_id: subscribed.membership_id,
                            stream: self.stream_name(),
                            resource: physical.key.resource.clone(),
                            task_id: subscribed.task_id.to_owned(),
                            state: text,
                        },
                    );
                }
            }
        }
        self.warn_unshipped(physical, subscribed, run, records, reason);
    }

    fn warn_unshipped(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        run: &[u8; 16],
        records: u64,
        reason: &str,
    ) {
        tracing::warn!(
            event.name = "host.stream.run_unshipped",
            component = "stream",
            stream = %self.stream_name(),
            resource = %physical.key.resource,
            run = %hex(run),
            records,
            membership_id = %Uuid::from_bytes(subscribed.membership_id),
            reason,
            "the records of this run are not shipped to this membership's coordinator"
        );
    }

    /// Whether `subscribed` ships `physical` now: its run fenced, what waited for it carried, its
    /// subscription kept.
    fn due_on(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        signer: &permguard_host::keys::ring::Ring,
        now: u64,
    ) -> Result<bool, StreamError> {
        self.fence_for(physical, subscribed)?;
        self.note_holder(physical, subscribed);
        // A forked stream ships nothing until its operator approves a successor, and keeps no
        // other stream from shipping (WP-6.1, found by its test).
        let mut runs = match physical.runs(signer, &self.descriptor) {
            Err(StreamError::Forked { .. }) => return Ok(false),
            runs => runs?,
        };
        let backing_off = self
            .backoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&Self::backoff_key(&physical.key.resource, subscribed))
            .is_some_and(|(_, until)| *until > now);
        if self.pass_over_deleted(physical, subscribed, &runs, backing_off)? {
            self.fence_for(physical, subscribed)?;
            runs = physical.runs(signer, &self.descriptor)?;
        }
        if Resource::parse(&physical.key.resource)
            .is_ok_and(|resource| subscribed.selector.contains(&resource))
        {
            self.state_unshipped(physical, subscribed, &runs)?;
        }
        let fenced: Vec<&super::seal::RunView> = runs
            .iter()
            .filter(|(_, fence, ..)| reads_run(subscribed.membership_id, *fence))
            .collect();
        if fenced.is_empty() {
            return Ok(false);
        }
        let writer = physical.writer();
        let mut subscription =
            subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)?
                .unwrap_or_else(|| Subscription::new(subscribed));
        let changed = subscription.required != subscribed.required;
        subscription.required = subscribed.required;
        if changed
            || subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)?
                .is_none()
        {
            keep_subscription(&writer.dir, &subscription)?;
        }
        self.start_where_it_can(&writer, subscribed, &mut subscription, &fenced)?;
        drop(writer);
        if subscription.state != SubscriptionState::Active {
            return Ok(false);
        }
        if backing_off {
            return Ok(false);
        }
        Ok(fenced
            .iter()
            .any(|(run, _, last, _)| subscription.acked(run) < *last))
    }

    /// Counts, of each run `subscribed`'s membership fenced, what was deleted before its
    /// coordinator had it, which a task that is not `required` holds back no deletion of: stated
    /// as what the setting deleted, never acknowledged. A coordinator takes a run from its first
    /// record on, without a gap, so it takes nothing of this one any more: what is left is marked
    /// to be carried into the next run of the membership, and the open run ends for it. Answers
    /// whether one was marked, which waits for a record to carry and for the subscription not to
    /// back off: a coordinator that is down is no reason to end a run at every pass. Without a
    /// carrier what is left cannot reach the coordinator, and the subscription stops there.
    fn pass_over_deleted(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        runs: &[super::seal::RunView],
        backing_off: bool,
    ) -> Result<bool, StreamError> {
        if subscribed.membership_id == LOCAL_MEMBERSHIP {
            return Ok(false);
        }
        let writer = physical.writer();
        let held = subscriptions_of(&writer.dir)?;
        let theirs: Vec<&Subscription> = held
            .iter()
            .filter(|held| held.membership_id == subscribed.membership_id)
            .collect();
        let Some(mut subscription) = theirs
            .iter()
            .find(|held| {
                held.task_id == subscribed.task_id && held.state == SubscriptionState::Active
            })
            .map(|held| (*held).clone())
        else {
            return Ok(false);
        };
        let carrier = self.carrier().is_some();
        let mut done = acknowledged_runs(&writer.dir)?;
        done.extend(carried_runs(&writer.dir)?);
        let collected = collected_runs(&writer.dir)?;
        let (mut marked, mut moved) = (Vec::new(), false);
        for (run, fence, last, _) in runs {
            if *fence != Some(subscribed.membership_id)
                || subscription.acked(run) >= *last
                || done.contains(run)
            {
                continue;
            }
            let open = writer
                .run
                .as_ref()
                .is_some_and(|open| !open.ended && open.statement.run_id == *run);
            let lost = deleted_unacknowledged(&writer.dir, &theirs, run)?
                .filter(|(_, gone)| carrier || (!open && gone >= last));
            if let Some((first, gone)) = lost {
                note_unheld(&writer.dir, COLLECTED, *run, first, gone)?;
                subscription.pass_over(*run, gone);
                moved = true;
            }
            let acked = subscription.acked(run);
            if (lost.is_some() || collected.contains(run))
                && carrier
                && !backing_off
                && acked < *last
            {
                marked.push(Carry {
                    run: *run,
                    through: *last,
                    done: acked,
                });
            }
        }
        if moved {
            keep_subscription(&writer.dir, &subscription)?;
        }
        mark_carries(&writer.dir, &marked)?;
        Ok(!marked.is_empty())
    }

    /// Moves `subscription` to where it can read each run it has not acknowledged through, when it
    /// is newer than the run: a membership ignored and then in force again, and the local task of a
    /// server that comes to run both sides. Kept before anything ships, as it bounds a deletion.
    ///
    /// A run its own membership fenced that its coordinator has whole, or that another
    /// membership's run took the rest of, is done. Of any other, what was deleted had been
    /// acknowledged by what bounds a deletion, so it starts from what is left. The local task's
    /// consumer never had the rest, which the membership that fenced the run shipped: it is given
    /// the run from there, with the anchor of what went.
    fn start_where_it_can(
        &self,
        writer: &super::Writer,
        subscribed: &Subscribed<'_>,
        subscription: &mut Subscription,
        fenced: &[&super::seal::RunView],
    ) -> Result<(), StreamError> {
        let unread: Vec<(&[u8; 16], u64)> = fenced
            .iter()
            .filter(|(run, _, last, _)| subscription.acked(run) < *last)
            .map(|(run, _, last, _)| (run, *last))
            .collect();
        if unread.is_empty() {
            return Ok(());
        }
        let local = subscribed.membership_id == LOCAL_MEMBERSHIP;
        let done = if local {
            Vec::new()
        } else {
            let mut done = acknowledged_runs(&writer.dir)?;
            done.extend(carried_runs(&writer.dir)?);
            done
        };
        let mut moved = false;
        for (run, last) in unread {
            if done.contains(run) {
                subscription.set_acked(*run, last);
                moved = true;
                continue;
            }
            let batches = run_dir(&writer.dir, run)?;
            let gone = pruned_of(&batches)?;
            if gone <= subscription.acked(run) {
                continue;
            }
            let open = writer
                .run
                .as_ref()
                .is_some_and(|open| !open.ended && open.statement.run_id == *run);
            // Nothing is left of an ended run deleted whole. Without the anchor of what went a
            // consumer cannot start the run: it is passed over.
            let anchored = read_view(&batches, super::super::anchor::ANCHOR, format::VIEW)?;
            let from = match (local && (open || gone < last), anchored) {
                (true, None) => last,
                (true, Some(_)) => {
                    let mut started = started_runs(&writer.dir)?;
                    if !started.contains(run) {
                        started.push(*run);
                        keep_started(&writer.dir, &started)?;
                    }
                    gone
                }
                (false, _) => gone,
            };
            tracing::info!(
                event.name = "host.stream.run_started_late",
                component = "stream",
                stream = %self.stream_name(),
                run = %hex(run),
                membership_id = %Uuid::from_bytes(subscribed.membership_id),
                deleted = gone,
                from = from + 1,
                "the first records of this run were acknowledged and deleted before this task read \
                 the stream: it reads the run from what is left"
            );
            subscription.set_acked(*run, from);
            moved = true;
        }
        if moved {
            keep_subscription(&writer.dir, subscription)?;
        }
        Ok(())
    }

    /// The anchor the local task's consumer starts `run` with, when it is about to read the first
    /// batch left of a run started past its beginning.
    fn start_of(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        run: &[u8; 16],
    ) -> Result<Option<Vec<u8>>, StreamError> {
        if subscribed.membership_id != LOCAL_MEMBERSHIP {
            return Ok(None);
        }
        let writer = physical.writer();
        if !started_runs(&writer.dir)?.contains(run) {
            return Ok(None);
        }
        read_view(
            &run_dir(&writer.dir, run)?,
            super::super::anchor::ANCHOR,
            format::VIEW,
        )
        .map_err(StreamError::from)
    }

    /// Keeps what the last pass of `subscribed` could not read, in place of what the one before it
    /// could not: each said at WARN when it starts or its reason changes, and on health until a
    /// pass reads it.
    fn note_failing(
        &self,
        subscribed: &Subscribed<'_>,
        failing: std::collections::BTreeMap<String, String>,
    ) {
        let mut held = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut before = std::mem::take(&mut *held);
        for (stream, why) in failing {
            let key = Self::held_key(&stream, subscribed);
            if before.get(&key) != Some(&why) {
                tracing::warn!(
                    event.name = "host.stream.unread",
                    component = "stream",
                    stream = %self.stream_name(),
                    resource = %stream,
                    membership_id = %Uuid::from_bytes(subscribed.membership_id),
                    task = %subscribed.task_id,
                    error = %why,
                    "a stream cannot be read or carried now: nothing of it is shipped under this \
                     task, the others go on, and the next pass tries it again"
                );
            }
            held.insert(key, why);
        }
        before.retain(|(_, membership_id, task_id), _| {
            *membership_id != subscribed.membership_id || task_id != subscribed.task_id
        });
        held.extend(before);
    }

    /// Whether a coordinator incarnation other than `boot` acknowledged `physical` whole for
    /// `subscribed`, with a batch of it left to probe the present one with.
    fn acked_elsewhere_on(
        &self,
        physical: &Physical,
        subscribed: &Subscribed<'_>,
        signer: &permguard_host::keys::ring::Ring,
        boot: [u8; 16],
    ) -> Result<bool, StreamError> {
        let runs = match physical.runs(signer, &self.descriptor) {
            Err(StreamError::Forked { .. }) => return Ok(false),
            runs => runs?,
        };
        let Some(subscription) = subscription_of(
            &physical.writer().dir,
            &subscribed.membership_id,
            subscribed.task_id,
        )?
        else {
            return Ok(false);
        };
        if subscription.state != SubscriptionState::Active {
            return Ok(false);
        }
        // Only a run `next` can probe, with a batch it still retains: one whose batches are
        // gone is never probed, its incarnation never updated, and it would be named at
        // every pass (BUG-0476).
        for (run, _, last, _) in runs.iter().filter(|(run, fence, last, _)| {
            reads_run(subscribed.membership_id, *fence)
                && subscription.acked(run) >= *last
                && *last > 0
                && subscription.boot(run).is_some_and(|before| before != boot)
        }) {
            if retained_holding(physical, run, subscription.acked(run).min(*last))?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The live membership other than `subscribed`'s whose fence holds the open run of a stream
    /// `subscribed` covers, after [`Self::fence_for`]: named on health, as the stream cannot
    /// ship to `subscribed` (BUG-0198, BUG-0229).
    fn note_holder(&self, physical: &Physical, subscribed: &Subscribed<'_>) {
        if subscribed.membership_id == LOCAL_MEMBERSHIP {
            return;
        }
        let covered = Resource::parse(&physical.key.resource)
            .is_ok_and(|resource| subscribed.selector.contains(&resource));
        let holder = covered
            .then(|| {
                physical
                    .writer()
                    .run
                    .as_ref()
                    .filter(|run| !run.ended)
                    .and_then(|run| run.statement.fence.as_ref())
                    .map(|fence| fence.membership_id)
                    .filter(|held| *held != subscribed.membership_id)
            })
            .flatten();
        let key = Self::held_key(&physical.key.resource, subscribed);
        let mut held_by = self.held_by.lock().unwrap_or_else(PoisonError::into_inner);
        match holder {
            Some(holder) => {
                if held_by.insert(key, holder) != Some(holder) {
                    tracing::warn!(
                        event.name = "host.stream.run_held",
                        component = "stream",
                        stream = %self.stream_name(),
                        resource = %physical.key.resource,
                        membership_id = %Uuid::from_bytes(subscribed.membership_id),
                        holder = %Uuid::from_bytes(holder),
                        "the stream's open run is fenced by another live membership: nothing is shipped to this one"
                    );
                }
            }
            None => {
                held_by.remove(&key);
            }
        }
    }

    pub(super) fn signer_ring(&self) -> Result<&permguard_host::keys::ring::Ring, StreamError> {
        self.signer.as_deref().ok_or_else(|| {
            StreamError::Sign("the producer was handed no ring to seal under".to_owned())
        })
    }

    /// What a subscription of `resource` is held, and shown, under.
    fn held_key(resource: &str, subscribed: &Subscribed<'_>) -> HeldKey {
        (
            resource.to_owned(),
            subscribed.membership_id,
            subscribed.task_id.to_owned(),
        )
    }

    /// Keeps the batch `subscribed` waits with, which its coordinator cannot verify, and says it.
    fn note_unverified(
        &self,
        resource: &str,
        subscribed: &Subscribed<'_>,
        shipment: &Shipment,
    ) -> Result<(), StreamError> {
        let kid = SealedBatch::decode(&Ship::decode(&shipment.body)?.batch)?.kid()?;
        let own = known(self.signer_ring()?, &kid)?.is_some();
        // Said when it happens (BUG-0104): a rotation's key, which this space's next registration
        // carries; the subscription backs off and ships the batch again then. A key the ring never
        // held is in no registration of this space, whatever it waits.
        if own {
            tracing::warn!(
                event.name = "host.stream.unverifiable",
                component = "host",
                code = codes::stream::UNVERIFIABLE,
                stream = %resource,
                run = %hex(&shipment.run),
                kid = %kid,
                "the coordinator cannot verify the batch under the keys this space registered \
                 there: shipped again once its registration carries the key"
            );
        } else {
            tracing::warn!(
                event.name = "host.stream.unverifiable",
                component = "host",
                code = codes::stream::UNVERIFIABLE,
                stream = %resource,
                run = %hex(&shipment.run),
                first_seq = shipment.first_seq,
                kid = %kid,
                "the batch is sealed by a key this space's ring never held, so no registration \
                 carries it: nothing from it on reaches the coordinator until an operator acts"
            );
        }
        self.unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                Self::held_key(resource, subscribed),
                Unverified {
                    run: shipment.run,
                    first_seq: shipment.first_seq,
                    last_seq: shipment.last_seq,
                    kid,
                    own,
                },
            );
        Ok(())
    }

    /// Forgets the batch `subscribed` waited with: its coordinator answered otherwise.
    fn forget_unverified(&self, resource: &str, subscribed: &Subscribed<'_>) {
        self.unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&Self::held_key(resource, subscribed));
    }

    fn backoff_key(resource: &str, subscribed: &Subscribed<'_>) -> String {
        format!(
            "{resource}|{}|{}",
            hex(&subscribed.membership_id),
            subscribed.task_id
        )
    }

    /// The monotonic clock a backoff is measured on, in milliseconds.
    fn monotonic_ms(&self) -> u64 {
        super::monotonic_ms(&self.context)
    }

    /// Holds `subscribed` off `resource` until the wall-clock second `until`, as a deferral would:
    /// what a test sets without the jitter.
    #[cfg(test)]
    pub(crate) fn hold_off(&self, resource: &str, subscribed: &Subscribed<'_>, until: u64) {
        let wait = until
            .saturating_sub(self.context.time.now_secs())
            .saturating_mul(1000);
        let until = self.monotonic_ms().saturating_add(wait);
        self.backoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(Self::backoff_key(resource, subscribed), (1, until));
    }

    /// The subscription of `membership_id`'s task `task_id` on `resource`'s stream.
    pub fn subscription(
        &self,
        resource: &Resource,
        membership_id: &[u8; 16],
        task_id: &str,
    ) -> Result<Option<Subscription>, StreamError> {
        let physical = self.physical(resource)?;
        let writer = physical.writer();
        subscription_of(&writer.dir, membership_id, task_id)
    }

    /// `truncate_safe` of `resource`'s run `run`: the least required acknowledgement, `None`
    /// when no required subscription exists.
    pub fn truncate_safe(
        &self,
        resource: &Resource,
        run: &[u8; 16],
    ) -> Result<Option<u64>, StreamError> {
        let signer = self.signer_ring()?;
        let physical = self.physical(resource)?;
        let fence = physical
            .runs(signer, &self.descriptor)?
            .into_iter()
            .find(|(held, ..)| held == run)
            .and_then(|(_, fence, ..)| fence);
        let writer = physical.writer();
        Ok(truncate_safe_of(
            &subscriptions_of(&writer.dir)?,
            run,
            fence,
        ))
    }

    /// Whether `resource`'s stream holds more unacknowledged than `bounds` allow: the bytes of
    /// the records past each run's `truncate_safe`, and the age of the oldest sealed batch no
    /// required subscription acknowledged (owner decision). With no required subscription, nothing
    /// is unacknowledged.
    pub fn pressure(
        &self,
        resource: &Resource,
        bounds: PressureBounds,
    ) -> Result<Option<&'static str>, StreamError> {
        self.measure_pressure(resource, bounds)
            .map(|measured| measured.verdict)
    }

    /// [`Self::pressure`], with the unacknowledged bytes and the oldest unacknowledged batch's
    /// time it measured (BUG-0119).
    pub fn measure_pressure(
        &self,
        resource: &Resource,
        bounds: PressureBounds,
    ) -> Result<permguard_host::composition::PressureMeasure, StreamError> {
        use permguard_host::composition::PressureMeasure;
        let signer = self.signer_ring()?;
        let physical = self.physical(resource)?;
        // A stream a failed write stopped records nothing: not a pressure that ends with an
        // acknowledgement, a measure that fails, which a Plane refuses its records and holds its
        // readiness on. One refused for want of space is retried here when due, so the measure a
        // Plane takes on its cadence is what resumes it once there is room again (BUG-0430).
        if let Some(failed) = physical.stopped(&self.context) {
            return Err(StreamError::Invalid(format!(
                "the stream stopped: {failed}"
            )));
        }
        let runs = physical.runs(signer, &self.descriptor)?;
        // What the measure needs of the writer, taken under its lock and released before the
        // journal is read: a measure never stalls the flushes behind it (WP-6.1, after the
        // review).
        let (floors, current, first_index, records_dir, batches) = {
            let writer = physical.writer();
            let subscriptions = subscriptions_of(&writer.dir)?;
            let floors: Vec<([u8; 16], u64)> = runs
                .iter()
                .filter_map(|(run, fence, ..)| {
                    truncate_safe_of(&subscriptions, run, *fence).map(|safe| (*run, safe))
                })
                .collect();
            if floors.is_empty() {
                return Ok(PressureMeasure::default());
            }
            // Below the journal's first frame the run may have opened earlier (WP-5.6).
            let current = writer
                .base()
                .map(|base| {
                    Ok::<_, StreamError>(
                        super::super::run::RunStatement::decode(
                            permguard_objects::cose::Sign1::decode(&base.statement)
                                .map_err(|error| StreamError::Invalid(error.to_string()))?
                                .payload_unverified(),
                        )?
                        .run_id,
                    )
                })
                .transpose()?;
            (
                floors,
                current,
                writer.journal.first_index(),
                writer.dir.subdir(super::RECORDS_DIR, false)?,
                writer.dir.subdir(BATCHES, true)?,
            )
        };
        // Read without the lock: an append under way leaves at most a torn tail, which is not a
        // frame yet. A prefix deleted meanwhile moves the first frame, and the frames are then
        // read again under the lock.
        let frames = match permguard_host_core::storage::journal::read_frames(&records_dir) {
            Ok(frames)
                if frames
                    .first()
                    .is_none_or(|frame| frame.index == first_index) =>
            {
                frames
            }
            _ => physical.writer().journal.frames()?,
        };
        let bytes = unacknowledged_bytes(&frames, current, &floors)?;
        let mut measured = PressureMeasure {
            verdict: None,
            unacknowledged_bytes: Some(bytes),
            oldest_unacknowledged_at: None,
        };
        if bytes >= bounds.max_bytes {
            measured.verdict = Some(codes::stream::SPOOL_FULL);
            return Ok(measured);
        }
        // The age of the oldest sealed batch past its run's floor.
        let now = self.context.time.now_secs();
        let root = batches;
        for (run, floor) in &floors {
            let dir = root.subdir(&hex(run), true)?;
            let Some((_, _, name)) = batches_of(&dir)?
                .into_iter()
                .find(|(_, last, _)| last > floor)
            else {
                continue;
            };
            let bytes = dir.read(&name)?.unwrap_or_default();
            let created = SealedBatch::decode(&bytes)?
                .envelope_unverified()?
                .created_at;
            let created = permguard_core::time::from_rfc3339(&created)
                .and_then(|seconds| u64::try_from(seconds).ok())
                .ok_or_else(|| StreamError::Corruption(format!("`{name}` names no time")))?;
            measured.oldest_unacknowledged_at = Some(
                measured
                    .oldest_unacknowledged_at
                    .map_or(created, |oldest| oldest.min(created)),
            );
            if now.saturating_sub(created) >= bounds.max_age_secs {
                measured.verdict = Some(codes::stream::AGE_EXPIRY);
                return Ok(measured);
            }
        }
        Ok(measured)
    }

    /// Moves STATE's `acknowledged_seq` to the current run's `truncate_safe`. Deleting what every
    /// required subscription acknowledged is the garbage collection's (WP-5.6b, owner decision of
    /// 2026-10-15), never the shipping loop's.
    fn truncate(&self, physical: &Physical) -> Result<(), StreamError> {
        let signer = self.signer_ring()?;
        let runs = physical.runs(signer, &self.descriptor)?;
        let mut writer = physical.writer();
        let subscriptions = subscriptions_of(&writer.dir)?;
        let current = writer.run.as_ref().map(|current| current.statement.run_id);
        for (run, fence, last_seq, _) in &runs {
            if current != Some(*run) {
                continue;
            }
            if let Some(safe) = truncate_safe_of(&subscriptions, run, *fence) {
                writer.keep_acknowledged(safe.min(*last_seq))?;
            }
        }
        Ok(())
    }

    /// The physical stream of a lease's `resource`.
    fn stream_of(&self, resource: &str) -> Result<std::sync::Arc<Physical>, StreamError> {
        let resource =
            Resource::parse(resource).map_err(|error| StreamError::Invalid(error.to_string()))?;
        self.physical(&resource)
    }

    /// The batch file holding `seq` of `run`, sealing the next when none does yet, of at most
    /// `max_records` records.
    fn batch_holding(
        &self,
        physical: &Physical,
        resource: &str,
        run: [u8; 16],
        seq: u64,
        max_record_bytes: usize,
        max_records: u64,
    ) -> Result<Option<Vec<u8>>, StreamError> {
        let resource =
            Resource::parse(resource).map_err(|error| StreamError::Invalid(error.to_string()))?;
        loop {
            let dir = physical
                .writer()
                .dir
                .subdir(BATCHES, true)?
                .subdir(&hex(&run), true)?;
            if let Some((_, _, name)) = batches_of(&dir)?
                .into_iter()
                .find(|(first, last, _)| (*first..=*last).contains(&seq))
            {
                return Ok(dir.read(&name)?);
            }
            if seq <= pruned_of(&dir)? {
                // Deleted when every required subscription had it: this one is behind them.
                return Err(StreamError::Invalid(format!(
                    "sequence {seq} of run {} was deleted after every required subscription \
                     acknowledged it",
                    hex(&run)
                )));
            }
            match self.seal_within(&resource, max_records, max_record_bytes)? {
                super::Sealing::Sealed { .. } => continue,
                super::Sealing::Nothing => {
                    return Ok(None);
                }
            }
        }
    }
}

impl<C: RecordCodec> Producer<C> {
    /// `<plane>/<type>`: the stream as its Plane declares it.
    fn stream_name(&self) -> String {
        format!("{}/{}", self.descriptor.plane, self.descriptor.stream_type)
    }

    /// The mark `physical` would take now: its newest run that a required subscription is
    /// behind on (interpretation of 2026-10-15), `None` when none is.
    pub(super) fn behind_of(&self, physical: &Physical) -> Result<Option<Unshipped>, StreamError> {
        let signer = self.signer_ring()?;
        let runs = physical.runs(signer, &self.descriptor)?;
        let writer = physical.writer();
        let subscriptions = subscriptions_of(&writer.dir)?;
        Ok(runs.iter().rev().find_map(|(run, fence, last, _)| {
            truncate_safe_of(&subscriptions, run, *fence)
                .filter(|safe| safe < last)
                .map(|safe| Unshipped {
                    tail: *last,
                    truncate_safe: safe,
                    run: *run,
                })
        }))
    }

    /// Whether `mark` still holds on `physical` (owner decision of 2026-10-15, after the
    /// review): its run is behind its tail, or a run before it is behind its own end, whatever
    /// membership fences it. Runs opened after the drain owe the drain nothing.
    fn still_behind(&self, physical: &Physical, mark: Unshipped) -> Result<bool, StreamError> {
        let signer = self.signer_ring()?;
        let runs = physical.runs(signer, &self.descriptor)?;
        let writer = physical.writer();
        let subscriptions = subscriptions_of(&writer.dir)?;
        // A mark whose run is no longer listed holds every run listed to its end.
        let through = runs
            .iter()
            .position(|(run, ..)| *run == mark.run)
            .map_or(runs.len(), |at| at + 1);
        Ok(runs[..through].iter().any(|(run, fence, last, _)| {
            let owed = if *run == mark.run {
                (*last).min(mark.tail)
            } else {
                *last
            };
            truncate_safe_of(&subscriptions, run, *fence).is_some_and(|safe| safe < owed)
        }))
    }

    /// The mark `physical` holds, removed when nothing is behind at or below its tail; the one
    /// that remains carries what is acknowledged now.
    fn settle(&self, physical: &Physical) -> Result<Option<composition::Unshipped>, StreamError> {
        let held = physical
            .writer()
            .state
            .as_ref()
            .and_then(|state| state.unshipped);
        let Some(held) = held else {
            return Ok(None);
        };
        if !self.still_behind(physical, held)? {
            physical.writer().keep_unshipped(None)?;
            return Ok(None);
        }
        // What the marked run's required subscriptions acknowledge now.
        let now = Unshipped {
            truncate_safe: self
                .run_safe(physical, &held.run)?
                .unwrap_or(held.truncate_safe)
                .min(held.tail),
            ..held
        };
        Ok(Some(self.unshipped_of(physical, now)))
    }

    /// `truncate_safe` of `physical`'s run `run`, `None` when no required subscription holds it.
    fn run_safe(&self, physical: &Physical, run: &[u8; 16]) -> Result<Option<u64>, StreamError> {
        let signer = self.signer_ring()?;
        let fence = physical
            .runs(signer, &self.descriptor)?
            .into_iter()
            .find(|(held, ..)| held == run)
            .and_then(|(_, fence, ..)| fence);
        let writer = physical.writer();
        Ok(truncate_safe_of(
            &subscriptions_of(&writer.dir)?,
            run,
            fence,
        ))
    }

    fn unshipped_of(&self, physical: &Physical, mark: Unshipped) -> composition::Unshipped {
        composition::Unshipped {
            stream: self.stream_name(),
            resource: physical.key.resource.clone(),
            tail: mark.tail,
            truncate_safe: mark.truncate_safe,
        }
    }
}

impl<C: RecordCodec> StreamShipping for Producer<C> {
    fn on_append(&self, wake: composition::Wake) {
        self.add_wake(wake);
    }

    fn held(&self, subscribed: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let wrap = |error: StreamError| error.to_string();
        if !self.ships(subscribed) {
            return Ok(Vec::new());
        }
        // A stream holds the task's subscription only once the task shipped on it: that is the
        // coverage, as `due` reads it.
        let mut held = Vec::new();
        // One that cannot be read is said by `due`, and keeps no other from being probed.
        for physical in &self.readable().map_err(wrap)?.0 {
            if let Ok(Some(_)) = subscription_of(
                &physical.writer().dir,
                &subscribed.membership_id,
                subscribed.task_id,
            ) {
                held.push(physical.key.resource.clone());
            }
        }
        Ok(held)
    }

    fn acked_elsewhere(&self, subscribed: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let wrap = |error: StreamError| error.to_string();
        let Some(boot) = subscribed.coordinator_boot_id else {
            return Ok(Vec::new());
        };
        if !self.ships(subscribed) {
            return Ok(Vec::new());
        }
        let signer = self.signer_ring().map_err(wrap)?;
        // One that cannot be read is said by `due`, and keeps no other from being probed.
        let (streams, _) = self.readable().map_err(wrap)?;
        Ok(streams
            .iter()
            .filter(|physical| {
                self.acked_elsewhere_on(physical, subscribed, signer, boot)
                    .unwrap_or(false)
            })
            .map(|physical| physical.key.resource.clone())
            .collect())
    }

    fn retired(&self) -> Result<Vec<composition::Retired>, String> {
        Ok(self
            .retired_streams()
            .map_err(|error| error.to_string())?
            .warn_and_go_on(&permguard_host::streams::Pass::name(self)))
    }

    fn close(&self) -> Result<usize, String> {
        let wrap = |error: StreamError| error.to_string();
        // Closed first: an append racing the seals is refused, never left unsealed behind them.
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut sealed = 0;
        for physical in self.every().map_err(wrap)? {
            let resource = Resource::parse(&physical.key.resource)
                .map_err(|error| format!("the stream of `{}`: {error}", physical.key.resource))?;
            loop {
                match self.seal(&resource, u64::MAX) {
                    Ok(super::Sealing::Sealed { .. }) => sealed += 1,
                    // A forked stream seals nothing: left to the drain's mark.
                    Ok(super::Sealing::Nothing) | Err(StreamError::Forked { .. }) => break,
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
        Ok(sealed)
    }

    fn refused(&self) -> Result<Vec<composition::RefusedShipping>, String> {
        let wrap = |error: StreamError| error.to_string();
        let mut found = Vec::new();
        let (streams, unopened) = self.readable().map_err(wrap)?;
        // One that cannot be read is named, and keeps what the others say.
        let mut unread: std::collections::BTreeMap<String, String> = unopened
            .into_iter()
            .map(|(stream, error)| (stream, wrap(error)))
            .collect();
        for physical in &streams {
            // A read: a stream nobody subscribed to yet gains no directory for being asked.
            let subscriptions = match subscriptions_held(&physical.writer().dir) {
                Ok(subscriptions) => subscriptions,
                Err(error) => {
                    unread.insert(physical.key.resource.clone(), wrap(error));
                    continue;
                }
            };
            for subscription in subscriptions {
                let state = match &subscription.state {
                    SubscriptionState::Active => continue,
                    // Stopped by this member, not by an answer of the coordinator (BUG-0441).
                    SubscriptionState::Stopped { reason }
                        if reason == codes::stream::UNSHIPPABLE =>
                    {
                        format!(
                            "stopped: {reason}, by this member: a batch it sealed is over the \
                             task's signed `max_body_bytes` or `max_batch_records`"
                        )
                    }
                    SubscriptionState::Stopped { reason } => format!("stopped: {reason}"),
                };
                found.push(composition::RefusedShipping {
                    membership_id: subscription.membership_id,
                    stream: self.stream_name(),
                    resource: physical.key.resource.clone(),
                    task_id: subscription.task_id.clone(),
                    state,
                });
            }
        }
        // A stream found corrupt, its sealed range's batches gone: it is not sealed again, so
        // nothing past it ships, and it is said so on health rather than only logged (BUG-0116).
        for (resource, why) in self
            .corrupt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            found.push(composition::RefusedShipping {
                membership_id: [0; 16],
                stream: self.stream_name(),
                resource: resource.clone(),
                task_id: String::new(),
                state: format!("corrupt, not sealed again: {why}"),
            });
        }
        // The runs no live membership ships, stated at WARN by this process: named on health too,
        // so a loss is never told by a log line alone (BUG-0115, BUG-0398).
        found.extend(
            self.stated
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned(),
        );
        // Records a membership that ended never had acknowledged, waiting for a live one to carry
        // them to its coordinator: not shipped until then, and said so (BUG-0198, BUG-0164).
        for physical in &streams {
            let waiting = match self.waiting(physical) {
                Ok(waiting) => waiting,
                Err(error) => {
                    unread.insert(physical.key.resource.clone(), wrap(error));
                    continue;
                }
            };
            for (carry, waiting) in waiting {
                let writer = physical.writer();
                let fence = writer
                    .run
                    .as_ref()
                    .filter(|held| held.statement.run_id == carry.run)
                    .and_then(|held| held.statement.fence.clone());
                found.push(composition::RefusedShipping {
                    membership_id: fence.as_ref().map_or([0; 16], |fence| fence.membership_id),
                    stream: self.stream_name(),
                    resource: physical.key.resource.clone(),
                    task_id: fence.map(|fence| fence.task_id).unwrap_or_default(),
                    state: format!(
                        "{} record(s) of run {} wait for a live membership covering the stream to \
                         carry them to its coordinator",
                        waiting,
                        hex(&carry.run)
                    ),
                });
            }
        }
        // What a pass could not read, by the subscription it ships nothing under; then what this
        // one cannot, where no pass said it.
        let failing = self
            .failing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        unread.retain(|stream, _| !failing.keys().any(|(resource, ..)| resource == stream));
        let unread = unread
            .into_iter()
            .map(|(stream, why)| ((stream, [0; 16], String::new()), why));
        for ((resource, membership_id, task_id), why) in failing.into_iter().chain(unread) {
            found.push(composition::RefusedShipping {
                membership_id,
                stream: self.stream_name(),
                resource,
                task_id,
                state: format!("cannot be read or carried now, tried again at every pass: {why}"),
            });
        }
        // A live subscription whose stream another live membership's run holds ships nothing,
        // and says so (BUG-0198, BUG-0229).
        for ((resource, membership_id, task_id), holder) in self
            .held_by
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            found.push(composition::RefusedShipping {
                membership_id: *membership_id,
                stream: self.stream_name(),
                resource: resource.clone(),
                task_id: task_id.clone(),
                state: format!(
                    "its open run is fenced by membership {}",
                    Uuid::from_bytes(*holder)
                ),
            });
        }
        // A batch no registration will ever let its coordinator verify; one that waits for a
        // rotation's registration ships by itself, and is said by its subscription alone.
        for ((resource, membership_id, task_id), waits) in self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, waits)| !waits.own)
        {
            found.push(composition::RefusedShipping {
                membership_id: *membership_id,
                stream: self.stream_name(),
                resource: resource.clone(),
                task_id: task_id.clone(),
                state: format!(
                    "paused: {}: batch {}-{} of run {} is sealed by key `{}`, which this space \
                     never held: nothing from it on ships until this membership is revoked at \
                     its coordinator and the space joins again; its other tasks stop in between, \
                     and decisions are refused without its zone keys or its mirrors",
                    codes::stream::UNVERIFIABLE,
                    waits.first_seq,
                    waits.last_seq,
                    hex(&waits.run),
                    waits.kid
                ),
            });
        }
        Ok(found)
    }

    fn behind(&self) -> Result<Vec<composition::Unshipped>, String> {
        let wrap = |error: StreamError| error.to_string();
        let mut found = Vec::new();
        for physical in self.every().map_err(wrap)? {
            if let Some(mark) = self.behind_of(&physical).map_err(wrap)? {
                found.push(self.unshipped_of(&physical, mark));
            }
        }
        Ok(found)
    }

    fn mark_unshipped(&self) -> Result<Vec<composition::Unshipped>, String> {
        let wrap = |error: StreamError| error.to_string();
        let mut marked = Vec::new();
        for physical in self.every().map_err(wrap)? {
            let Some(mark) = self.behind_of(&physical).map_err(wrap)? else {
                continue;
            };
            physical.writer().keep_unshipped(Some(mark)).map_err(wrap)?;
            marked.push(self.unshipped_of(&physical, mark));
        }
        Ok(marked)
    }

    fn unshipped_on(
        &self,
        subscribed: &Subscribed<'_>,
        resource: &str,
    ) -> Result<Option<composition::Unshipped>, String> {
        let wrap = |error: StreamError| error.to_string();
        if !self.ships(subscribed) {
            return Ok(None);
        }
        let physical = self.stream_of(resource).map_err(wrap)?;
        self.settle(&physical).map_err(wrap)
    }

    fn settle_unshipped(&self) -> Result<Vec<composition::Unshipped>, String> {
        let wrap = |error: StreamError| error.to_string();
        let mut remaining = Vec::new();
        for physical in self.every().map_err(wrap)? {
            remaining.extend(self.settle(&physical).map_err(wrap)?);
        }
        Ok(remaining)
    }

    fn due(&self, subscribed: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let wrap = |error: StreamError| error.to_string();
        if !self.ships(subscribed) {
            return Ok(Vec::new());
        }
        let signer = self.signer_ring().map_err(wrap)?;
        let now = self.monotonic_ms();
        self.remember_fence(subscribed.selector, fence_of(subscribed));
        let mut due = Vec::new();
        // One stream that cannot be read, or carried into, keeps no other from shipping: it is
        // said of that stream alone, and read again at the next pass.
        let (streams, unopened) = self.readable().map_err(wrap)?;
        let mut failing: std::collections::BTreeMap<String, String> = unopened
            .into_iter()
            .map(|(stream, error)| (stream, wrap(error)))
            .collect();
        for physical in &streams {
            let resource = physical.key.resource.clone();
            match self.due_on(physical, subscribed, signer, now) {
                Ok(true) => due.push(resource),
                Ok(false) => {}
                Err(error) => {
                    failing.insert(resource, wrap(error));
                }
            }
        }
        self.note_failing(subscribed, failing);
        Ok(due)
    }

    fn unread(&self, subscribed: &Subscribed<'_>) -> Vec<String> {
        self.failing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((_, membership_id, task_id), _)| {
                *membership_id == subscribed.membership_id && task_id == subscribed.task_id
            })
            .map(|((resource, ..), why)| format!("{} {resource}: {why}", self.stream_name()))
            .collect()
    }

    fn next(
        &self,
        subscribed: &Subscribed<'_>,
        resource: &str,
        max_bytes: u64,
        max_records: u64,
    ) -> Result<Option<Shipment>, String> {
        let wrap = |error: StreamError| error.to_string();
        if !self.ships(subscribed) {
            return Ok(None);
        }
        let signer = self.signer_ring().map_err(wrap)?;
        let physical = self.stream_of(resource).map_err(wrap)?;
        let runs = physical.runs(signer, &self.descriptor).map_err(wrap)?;
        let subscription = {
            let writer = physical.writer();
            subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)
                .map_err(wrap)?
                .unwrap_or_else(|| Subscription::new(subscribed))
        };
        if subscription.state != SubscriptionState::Active {
            return Ok(None);
        }
        // The oldest run of the membership the subscription has not acknowledged through, or a
        // complete one acknowledged under an earlier incarnation of the coordinator, probed with
        // its last retained batch (WP-7.9b).
        let mut chosen = None;
        for (run, fence, last, _) in &runs {
            if !reads_run(subscribed.membership_id, *fence) {
                continue;
            }
            let acked = subscription.acked(run);
            if acked < *last {
                chosen = Some((run, None));
                break;
            }
            let earlier = matches!(
                (subscribed.coordinator_boot_id, subscription.boot(run)),
                (Some(now), Some(before)) if now != before
            );
            if earlier && let Some(probe) = retained_holding(&physical, run, acked).map_err(wrap)? {
                chosen = Some((run, Some(probe)));
                break;
            }
        }
        let Some((run, probe)) = chosen else {
            return Ok(None);
        };
        let statement = permguard_host::keys::ring::statement_of(signer)
            .map_err(|error| error.to_string())?
            .encode()
            .map_err(|error| error.0)?;
        let budget = usize::try_from(max_bytes)
            .unwrap_or(usize::MAX)
            .saturating_sub(statement.len() + SHIP_OVERHEAD_BYTES);
        let batch = match probe {
            Some(batch) => batch,
            None => {
                let seq = subscription.acked(run) + 1;
                let Some(batch) = self
                    .batch_holding(&physical, resource, *run, seq, budget, max_records)
                    .map_err(wrap)?
                else {
                    return Ok(None);
                };
                batch
            }
        };
        let envelope = SealedBatch::decode(&batch)
            .and_then(|batch| batch.envelope_unverified())
            .map_err(wrap)?;
        let body = Ship { batch, statement }.encode().map_err(wrap)?;
        let records = envelope
            .last_seq
            .saturating_sub(envelope.first_seq)
            .saturating_add(1);
        if body.len() as u64 > max_bytes || records > max_records {
            // Sealed for another task's wider bound, of bytes or of records (BUG-0399), and
            // immutable: this subscription cannot be sent it, and stops rather than failing every
            // pass (after the review), said when it stops (BUG-0441).
            tracing::error!(
                event.name = "host.stream.subscription_stopped",
                component = "host",
                code = codes::stream::UNSHIPPABLE,
                membership_id = %Uuid::from_bytes(subscribed.membership_id),
                task = %subscribed.task_id,
                stream = %resource,
                run = %hex(run),
                bytes = body.len(),
                max_body_bytes = max_bytes,
                records,
                max_batch_records = max_records,
                "a batch sealed for this stream is over the task's signed bound and cannot be \
                 sent: the subscription is stopped by this member until an operator acts"
            );
            let writer = physical.writer();
            let mut subscription =
                subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)
                    .map_err(wrap)?
                    .unwrap_or_else(|| Subscription::new(subscribed));
            subscription.state = SubscriptionState::Stopped {
                reason: codes::stream::UNSHIPPABLE.to_owned(),
            };
            keep_subscription(&writer.dir, &subscription).map_err(wrap)?;
            return Ok(None);
        }
        let start = self.start_of(&physical, subscribed, run).map_err(wrap)?;
        Ok(Some(Shipment {
            request_id: format!(
                "ship-{}-{}-{:016x}",
                &envelope.run[..8],
                envelope.first_seq,
                jitter(u64::MAX - 1)
            ),
            body,
            run: *run,
            first_seq: envelope.first_seq,
            last_seq: envelope.last_seq,
            start,
        }))
    }

    fn answered(
        &self,
        subscribed: &Subscribed<'_>,
        resource: &str,
        shipment: &Shipment,
        answer: &[u8],
    ) -> Result<bool, String> {
        let wrap = |error: StreamError| error.to_string();
        if !self.ships(subscribed) {
            return Ok(false);
        }
        let answer = Answer::decode(answer).map_err(wrap)?;
        let signer = self.signer_ring().map_err(wrap)?;
        let physical = self.stream_of(resource).map_err(wrap)?;
        // What was sealed of the run: no consumer holds more than it was sent (after the review).
        let (last, sealed) = physical
            .runs(signer, &self.descriptor)
            .map_err(wrap)?
            .into_iter()
            .find(|(run, ..)| *run == shipment.run)
            .map_or((0, 0), |(_, _, last, sealed)| (last, sealed));
        let go_on = {
            let writer = physical.writer();
            let mut subscription =
                subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)
                    .map_err(wrap)?
                    .unwrap_or_else(|| Subscription::new(subscribed));
            let held = subscription.acked(&shipment.run);
            let stopped_before = matches!(subscription.state, SubscriptionState::Stopped { .. });
            let restore_ended = answer.acked > sealed
                && runs_view(
                    &writer.dir,
                    RESTORE_ENDED,
                    "a stream's runs a restore ended",
                )
                .map_err(wrap)?
                .contains(&shipment.run);
            // A coordinator restored from a snapshot answers under a new boot id with what it
            // held then (WP-7.9b): the first answer below the ack under another incarnation.
            let restored = match (
                subscribed.coordinator_boot_id,
                subscription.boot(&shipment.run),
            ) {
                (Some(now), Some(before)) => now != before,
                _ => false,
            };
            let deleted = if restored && answer.acked < held {
                let run_dir = writer
                    .dir
                    .subdir(BATCHES, true)
                    .and_then(|dir| dir.subdir(&hex(&shipment.run), true))
                    .map_err(|error| error.to_string())?;
                pruned_of(&run_dir).map_err(wrap)?
            } else {
                0
            };
            // A run with records deleted before its coordinator had them: where the subscription
            // stands on it is not what one acknowledged ([`Self::pass_over_deleted`]).
            let passed_over = subscribed.membership_id != LOCAL_MEMBERSHIP
                && collected_runs(&writer.dir)
                    .map_err(wrap)?
                    .contains(&shipment.run);
            let go_on = match answer.outcome {
                // Sent before the deletion was met and answered after: nothing of the run is asked
                // of the coordinator any more, and the next pass goes on with what there is.
                Outcome::Ok | Outcome::OutOfOrder if passed_over && answer.acked < held => false,
                // A run a `dr` restore ended, of which the coordinator holds more than the
                // snapshot kept: what the restore's rollover is for. The run counts as shipped
                // whole, and its successors ship (BUG-0410).
                Outcome::Ok | Outcome::OutOfOrder if restore_ended && last >= held => {
                    tracing::warn!(
                        event.name = "host.stream.restore_ended_run_ahead",
                        component = "host",
                        stream = %resource,
                        run = %hex(&shipment.run),
                        held = last,
                        acked = answer.acked,
                        "the coordinator holds more of a run a dr restore ended than this member \
                         kept: the run counts as shipped, and its successors ship"
                    );
                    subscription.set_acked(shipment.run, last);
                    true
                }
                Outcome::Ok | Outcome::OutOfOrder if answer.acked > sealed => {
                    subscription.state = SubscriptionState::Stopped {
                        reason: codes::stream::ACK_AHEAD.to_owned(),
                    };
                    false
                }
                // Restored below what was deleted: a durable producer gap, nothing reconstructed;
                // the ack stays where it was.
                Outcome::Ok | Outcome::OutOfOrder
                    if restored && answer.acked < held && answer.acked < deleted =>
                {
                    tracing::warn!(
                        event.name = "host.stream.producer_gap",
                        component = "host",
                        stream = %resource,
                        run = %hex(&shipment.run),
                        restored = answer.acked,
                        deleted,
                        "a restored coordinator needs records this producer already deleted: the \
                         subscription stops"
                    );
                    subscription.state = SubscriptionState::Stopped {
                        reason: codes::stream::PRODUCER_GAP.to_owned(),
                    };
                    false
                }
                // Restored: resent from the coordinator's position, byte for byte.
                Outcome::Ok | Outcome::OutOfOrder if restored && answer.acked < held => {
                    tracing::warn!(
                        event.name = "host.stream.coordinator_restored",
                        component = "host",
                        stream = %resource,
                        run = %hex(&shipment.run),
                        acked = held,
                        restored = answer.acked,
                        "the coordinator answers from a restored snapshot: resending from its \
                         position"
                    );
                    subscription.set_acked(shipment.run, answer.acked);
                    true
                }
                // A consumer acknowledging less than it had lost acknowledged records: an
                // incident, never a resend; the ack never moves backwards (after the review).
                Outcome::Ok | Outcome::OutOfOrder if answer.acked < held => {
                    subscription.state = SubscriptionState::Stopped {
                        reason: codes::stream::ACK_BEHIND.to_owned(),
                    };
                    false
                }
                // Short of the batch it was sent: shipped again next pass, never in a loop.
                Outcome::Ok if answer.acked < shipment.last_seq => {
                    subscription.set_acked(shipment.run, answer.acked);
                    false
                }
                Outcome::Ok => {
                    subscription.set_acked(shipment.run, answer.acked);
                    true
                }
                // The consumer's view: resent from its next sequence.
                Outcome::OutOfOrder => {
                    subscription.set_acked(shipment.run, answer.acked);
                    true
                }
                Outcome::Unverifiable => {
                    self.note_unverified(resource, subscribed, shipment)
                        .map_err(wrap)?;
                    false
                }
                Outcome::Fork | Outcome::Gone | Outcome::Closed => {
                    subscription.state = SubscriptionState::Stopped {
                        reason: answer.outcome.code().to_owned(),
                    };
                    false
                }
            };
            // A subscription the coordinator stops is said when it stops, at ERROR, with its reason:
            // nothing ships under it until an operator acts (BUG-0027).
            if let SubscriptionState::Stopped { reason } = &subscription.state
                && !stopped_before
            {
                tracing::error!(
                    event.name = "host.stream.subscription_stopped",
                    component = "host",
                    code = %reason,
                    stream = %resource,
                    run = %hex(&shipment.run),
                    "the coordinator refused this stream: the subscription is stopped and nothing \
                     ships under it until an operator acts"
                );
            }
            // An answer that states a position names the incarnation that gave it; one that does
            // not, `unverifiable` above all, leaves the next its chance to be read as a restore.
            if let Some(boot) = subscribed.coordinator_boot_id
                && !passed_over
                && matches!(answer.outcome, Outcome::Ok | Outcome::OutOfOrder)
            {
                subscription.set_boot(shipment.run, boot);
            }
            // When the acknowledgement got where it stands: what the retention ages (WP-7.9b).
            if let Some(retention) = self.acknowledged_retention_secs() {
                subscription.note_acked(shipment.run, self.context.time.now_secs(), retention);
            }
            keep_subscription(&writer.dir, &subscription).map_err(wrap)?;
            // Its consumer has the run now.
            if shipment.start.is_some() && subscription.acked(&shipment.run) >= shipment.first_seq {
                let mut started = started_runs(&writer.dir).map_err(wrap)?;
                started.retain(|run| *run != shipment.run);
                keep_started(&writer.dir, &started).map_err(wrap)?;
            }
            go_on
        };
        // A batch the coordinator cannot verify yet is offered again later, backing off as a
        // deferral does; any other answer ends the backoff.
        if answer.outcome == Outcome::Unverifiable {
            self.deferred(subscribed, resource)?;
        } else {
            self.forget_unverified(resource, subscribed);
            self.backoff
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&Self::backoff_key(resource, subscribed));
        }
        self.truncate(&physical).map_err(wrap)?;
        Ok(go_on)
    }

    fn dropped(
        &self,
        subscribed: &Subscribed<'_>,
        resource: &str,
        shipment: &Shipment,
    ) -> Result<u64, String> {
        let wrap = |error: StreamError| error.to_string();
        if !self.ships(subscribed) {
            return Err(format!("{resource} is not shipped under this subscription"));
        }
        let signer = self.signer_ring().map_err(wrap)?;
        let physical = self.stream_of(resource).map_err(wrap)?;
        // Every record of the run sealed so far: the coordinator holds none of it and never will.
        let sealed = physical
            .runs(signer, &self.descriptor)
            .map_err(wrap)?
            .into_iter()
            .find(|(run, ..)| *run == shipment.run)
            .map_or(shipment.last_seq, |(_, _, _, sealed)| sealed)
            .max(shipment.last_seq);
        {
            let writer = physical.writer();
            let mut subscription =
                subscription_of(&writer.dir, &subscribed.membership_id, subscribed.task_id)
                    .map_err(wrap)?
                    .unwrap_or_else(|| Subscription::new(subscribed));
            let acked = subscription.acked(&shipment.run);
            if acked < sealed {
                // Said before the acknowledgement that lets a collection have them.
                let refused = if subscribed.membership_id == LOCAL_MEMBERSHIP {
                    REFUSED_HERE
                } else {
                    REFUSED
                };
                note_unheld(
                    &writer.dir,
                    refused,
                    shipment.run,
                    shipment.first_seq.max(acked + 1),
                    sealed,
                )
                .map_err(wrap)?;
                subscription.set_acked(shipment.run, sealed);
            }
            keep_subscription(&writer.dir, &subscription).map_err(wrap)?;
        }
        self.forget_unverified(resource, subscribed);
        self.backoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&Self::backoff_key(resource, subscribed));
        self.truncate(&physical).map_err(wrap)?;
        Ok(sealed)
    }

    fn deferred(&self, subscribed: &Subscribed<'_>, resource: &str) -> Result<(), String> {
        if !self.ships(subscribed) {
            return Ok(());
        }
        let now = self.monotonic_ms();
        let mut backoff = self.backoff.lock().unwrap_or_else(PoisonError::into_inner);
        let held = backoff
            .entry(Self::backoff_key(resource, subscribed))
            .or_insert((0, now));
        let wait = hold_off_ms(held.0);
        held.0 = held.0.saturating_add(1);
        held.1 = now.saturating_add(wait);
        Ok(())
    }

    fn retain(&self, membership_id: &[u8; 16], task_ids: &[String]) -> Result<(), String> {
        let wrap = |error: StreamError| error.to_string();
        // A task dropped, or a membership that ended, fences no run any more (BUG-0198).
        self.forget_fences(membership_id, task_ids);
        self.held_by
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, held, task), _| held != membership_id || task_ids.contains(task));
        self.unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, held, task), _| held != membership_id || task_ids.contains(task));
        self.failing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, held, task), _| held != membership_id || task_ids.contains(task));
        // One stream that fails keeps no other from being left: a forked one, its operator's until a
        // successor is approved, is left then, as every round asks again.
        let (streams, unopened) = self.readable().map_err(wrap)?;
        let mut failed = unopened.into_iter().map(|(_, error)| error).next();
        for physical in &streams {
            match self.leave(physical, membership_id, task_ids) {
                Ok(()) | Err(StreamError::Forked { .. }) => {}
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
        }
        failed.map_or(Ok(()), |error| Err(wrap(error)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::{
        CARRIED, CARRY, CARRY_NEXT, Carry, Dir, Value, backoff_ceiling, encode, encode_runs,
        format, hold_off_ms, jitter, keep_next_carries, mark_carries, next_carries,
        pending_carries, read_view, replace_view,
    };

    fn carry(run: u8, through: u64, done: u64) -> Carry {
        Carry {
            run: [run; 16],
            through,
            done,
        }
    }

    fn stream_dir(tag: &str) -> Dir {
        let root = std::env::temp_dir().join(format!("pg-carries-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        Dir::open(&root).expect("opened")
    }

    /// The carries of a stream are marked once, in order, whatever a crash left between two writes:
    /// the first alone, the next still listed beside the one under way, or one carried already.
    #[test]
    fn carries_are_marked_once_and_in_order_after_a_crash_between_two_writes() {
        let dir = stream_dir("marked");
        let all = [carry(1, 3, 0), carry(2, 5, 1), carry(3, 2, 0)];
        mark_carries(&dir, &all).expect("marked");
        assert_eq!(pending_carries(&dir).expect("read"), all);
        mark_carries(&dir, &all).expect("marked again");
        assert_eq!(pending_carries(&dir).expect("read"), all);

        // Only the first was written: marking again adds the others after it.
        dir.unlink(CARRY_NEXT).expect("removed");
        mark_carries(&dir, &all).expect("marked again");
        assert_eq!(pending_carries(&dir).expect("read"), all);

        // The second put under way, and not yet off the list.
        replace_view(
            &dir,
            CARRIED,
            format::VIEW,
            &encode_runs(&[[1; 16]]).expect("encodes"),
        )
        .expect("written");
        replace_view(
            &dir,
            CARRY,
            format::VIEW,
            &all[1].encode().expect("encodes"),
        )
        .expect("written");
        assert_eq!(pending_carries(&dir).expect("read"), all[1..]);
        mark_carries(&dir, &all).expect("marked again");
        assert_eq!(pending_carries(&dir).expect("read"), all[1..]);

        // A run marked later goes after them.
        mark_carries(&dir, &[carry(4, 1, 0)]).expect("marked");
        assert_eq!(
            pending_carries(&dir).expect("read"),
            [all[1], all[2], carry(4, 1, 0)]
        );
    }

    /// The marker of 0.4.4, one carry in one file, `{1 run, 2 through, 3 done}`: read as it is, and
    /// written in the same bytes when one run alone is carried, with no second file.
    #[test]
    fn the_marker_an_earlier_build_left_is_read_as_it_is() {
        let earlier = encode(vec![
            (1, Value::Bytes(vec![7; 16])),
            (2, Value::Int(9)),
            (3, Value::Int(4)),
        ])
        .expect("encodes");
        let dir = stream_dir("earlier");
        replace_view(&dir, CARRY, format::VIEW, &earlier).expect("written");
        assert_eq!(pending_carries(&dir).expect("read"), [carry(7, 9, 4)]);

        let fresh = stream_dir("alone");
        mark_carries(&fresh, &[carry(7, 9, 4)]).expect("marked");
        assert_eq!(
            read_view(&fresh, CARRY, format::VIEW).expect("read"),
            Some(earlier)
        );
        assert!(
            read_view(&fresh, CARRY_NEXT, format::VIEW)
                .expect("read")
                .is_none()
        );
        keep_next_carries(&fresh, &[carry(8, 1, 0)]).expect("kept");
        assert_eq!(next_carries(&fresh).expect("read"), [carry(8, 1, 0)]);
    }

    /// `4-data-plane-decision-log.md` (Shipping): a deferral backs off with full-jitter
    /// exponential backoff, 100 ms doubled per deferral up to 30 s, and never beyond it however
    /// long the deferrals go on (iteration 04, G4).
    #[test]
    fn a_deferral_backs_off_exponentially_up_to_its_cap() {
        let ceilings: Vec<u64> = (0..12).map(backoff_ceiling).collect();
        assert_eq!(
            ceilings,
            vec![
                100, 200, 400, 800, 1_600, 3_200, 6_400, 12_800, 25_600, 30_000, 30_000, 30_000
            ]
        );
        for deferrals in [57, 58, 63, 64, 65, 1_000, u32::MAX] {
            assert_eq!(backoff_ceiling(deferrals), 30_000, "{deferrals} deferrals");
        }
    }

    /// Full jitter: the hold-off is drawn anywhere in `[0, ceiling]`, so producers deferred
    /// together do not come back together.
    #[test]
    fn the_hold_off_is_drawn_across_the_whole_window() {
        let draws: Vec<u64> = (0..2_000).map(|_| jitter(300)).collect();
        assert!(
            draws.iter().all(|draw| *draw <= 300),
            "never beyond the ceiling"
        );
        assert!(
            draws.iter().any(|draw| *draw < 30),
            "the bottom of the window"
        );
        assert!(
            draws.iter().any(|draw| *draw > 270),
            "the top of the window"
        );
        let distinct: std::collections::BTreeSet<_> = draws.iter().collect();
        assert!(distinct.len() > 100, "spread, not a few fixed values");
        assert_eq!(jitter(0), 0, "a zero ceiling holds nothing off");
    }

    /// A deferral always holds off: a draw of 0 is a millisecond, and nothing waits past the
    /// ceiling.
    #[test]
    fn a_deferral_always_holds_off_and_never_past_the_ceiling() {
        for deferrals in 0..12 {
            for _ in 0..2_000 {
                let wait = hold_off_ms(deferrals);
                assert!(wait >= 1, "{deferrals} deferrals: held off");
                assert!(wait <= backoff_ceiling(deferrals), "{deferrals} deferrals");
            }
        }
    }
}
