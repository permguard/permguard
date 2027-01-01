// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a member keeps between two shipments (iteration 04, WP-31.1 and WP-31.2;
//! `1-architecture/6` Shipping): the ship sessions it holds open across batches, and each task's
//! token bucket.
//!
//! | Kept            | Rule                                                                                       |
//! | --------------- | ------------------------------------------------------------------------------------------ |
//! | a session       | one per membership, task and stream, kept until its lease is four fifths gone or it idles  |
//! | the window      | at most the task's signed `max_concurrency` sessions; the one idle longest gives way       |
//! | a bucket        | one per task, refilled at its signed `max_rate_per_minute`, shared by every stream of it   |
//! | in use          | a session a round is sending on is taken out and marked: no second round sends on it       |
//!
//! Nothing here is held across an await: a round takes a session out under the lock, sends on it
//! with no lock held, and puts it back. A second round, a drain or the reconciliation, finds the
//! stream in use and leaves it to the first, so a stream never has two batches in flight.

use crate::tasks::shipping::{Bucket, RATE_LIMITED_WAIT};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use super::member::OpenTask;

/// A session with nothing sent for this long is closed.
pub const IDLE: Duration = Duration::from_secs(30);

/// A membership's task on one stream.
pub type StreamKey = ([u8; 16], String, String);

/// A membership's task.
pub type TaskKey = ([u8; 16], String);

/// A session kept open.
pub struct Held {
    pub task: OpenTask,
    /// The wall-clock second past which a new session replaces it: four fifths of its lease.
    pub renew_at: u64,
    /// When it last sent, on the monotonic clock.
    pub used: Duration,
}

impl Held {
    /// `task`, renewed once four fifths of its lease have passed, last used at `now`.
    pub fn new(task: OpenTask, now: Duration) -> Self {
        let issued = task.lease.issued_at;
        let life = task.lease.expires_at.saturating_sub(issued);
        Self {
            renew_at: issued.saturating_add(life.saturating_mul(4) / 5),
            task,
            used: now,
        }
    }
}

#[derive(Default)]
struct Kept {
    sessions: BTreeMap<StreamKey, Box<Held>>,
    busy: BTreeSet<StreamKey>,
    buckets: BTreeMap<TaskKey, Bucket>,
    /// Where each task's next round starts among its streams: the round robin.
    turns: BTreeMap<TaskKey, usize>,
}

/// The ship sessions and buckets a member keeps (iteration 04, WP-31.2): one per Host.
#[derive(Default)]
pub struct ShipSessions {
    kept: Mutex<Kept>,
}

/// What taking a stream for a round answered.
pub enum Taken {
    /// Another round is sending on it.
    Busy,
    /// The session kept for it, if any; the stream is marked in use until [`ShipSessions::put`].
    Free(Option<Box<Held>>),
}

/// A stream taken for a round, given back when it is dropped: a round ended before it put its
/// session back, as a drain's or a resume's budget ends one mid-flight, leaves the stream free for
/// the next round rather than busy for good.
pub struct Taking<'a> {
    sessions: &'a ShipSessions,
    key: Option<StreamKey>,
}

impl<'a> Taking<'a> {
    /// The round on `key`, which [`ShipSessions::take`] answered free.
    pub fn new(sessions: &'a ShipSessions, key: StreamKey) -> Self {
        Self {
            sessions,
            key: Some(key),
        }
    }

    /// Ends the round, keeping `held` when it is still good.
    pub fn put(mut self, held: Option<Box<Held>>) {
        if let Some(key) = self.key.take() {
            self.sessions.put(&key, held);
        }
    }
}

impl Drop for Taking<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.sessions.put(&key, None);
        }
    }
}

impl ShipSessions {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes `key` for a round: its kept session, unless another round holds it. A session past
    /// its renewal at `now_secs` is dropped, so the round opens a new one.
    pub fn take(&self, key: &StreamKey, now_secs: u64) -> Taken {
        let mut kept = self.kept();
        if !kept.busy.insert(key.clone()) {
            return Taken::Busy;
        }
        let held = kept.sessions.remove(key);
        Taken::Free(held.filter(|held| now_secs < held.renew_at))
    }

    /// Ends the round on `key`, keeping `held` when it is still good.
    pub fn put(&self, key: &StreamKey, held: Option<Box<Held>>) {
        let mut kept = self.kept();
        kept.busy.remove(key);
        if let Some(held) = held {
            kept.sessions.insert(key.clone(), held);
        }
    }

    /// Drops the sessions `task` keeps: they were opened under a coordinator incarnation that no
    /// longer serves (BUG-0186), and the next round opens new ones. One in use is not kept here
    /// until its round puts it back.
    pub fn forget(&self, task: &TaskKey) {
        self.kept()
            .sessions
            .retain(|(membership, task_id, _), _| *membership != task.0 || *task_id != task.1);
    }

    /// Makes room for a new session of `task` within `max_concurrency`: closes the sessions of the
    /// task idle longest, never one in use. Answers whether there is room.
    pub fn make_room(&self, task: &TaskKey, max_concurrency: u64) -> bool {
        let mut kept = self.kept();
        let open = |kept: &Kept| {
            let held = kept
                .sessions
                .keys()
                .filter(|key| key.0 == task.0 && key.1 == task.1)
                .count();
            let busy = kept
                .busy
                .iter()
                .filter(|key| key.0 == task.0 && key.1 == task.1)
                .count();
            // The stream being taken is marked busy already: it is the one asking for room.
            (held + busy).saturating_sub(1) as u64
        };
        while open(&kept) >= max_concurrency.max(1) {
            let Some(oldest) = kept
                .sessions
                .iter()
                .filter(|(key, _)| key.0 == task.0 && key.1 == task.1)
                .min_by_key(|(_, held)| held.used)
                .map(|(key, _)| key.clone())
            else {
                return false;
            };
            kept.sessions.remove(&oldest);
        }
        true
    }

    /// Closes every session idle since before `now - IDLE`, and every session of a task not in
    /// `live`: a membership that ended, a task its manifest dropped.
    pub fn sweep(&self, now: Duration, live: &BTreeSet<TaskKey>) {
        let mut kept = self.kept();
        kept.sessions.retain(|key, held| {
            live.contains(&(key.0, key.1.clone())) && now.saturating_sub(held.used) < IDLE
        });
        kept.buckets.retain(|task, _| live.contains(task));
        kept.turns.retain(|task, _| live.contains(task));
    }

    /// Takes a token of `task`'s bucket at `now`, its rate `rate_per_minute`.
    pub fn token(&self, task: &TaskKey, rate_per_minute: u64, now: Duration) -> bool {
        let mut kept = self.kept();
        let bucket = kept
            .buckets
            .entry(task.clone())
            .or_insert_with(|| Bucket::new(rate_per_minute, now));
        bucket.rate(rate_per_minute, now);
        bucket.take(now)
    }

    /// Whether `task`'s bucket has a token at `now`, taking none: asked before a batch is sealed,
    /// so none is sealed that the rate would not let leave.
    pub fn token_ready(&self, task: &TaskKey, rate_per_minute: u64, now: Duration) -> bool {
        let mut kept = self.kept();
        let bucket = kept
            .buckets
            .entry(task.clone())
            .or_insert_with(|| Bucket::new(rate_per_minute, now));
        bucket.rate(rate_per_minute, now);
        bucket.wait(now).is_zero()
    }

    /// How long until `task`'s bucket has a token.
    pub fn token_wait(&self, task: &TaskKey, now: Duration) -> Duration {
        self.kept()
            .buckets
            .get(task)
            .map_or(Duration::ZERO, |bucket| bucket.wait(now))
    }

    /// The coordinator answered `rate_limited` for `task`.
    pub fn rate_limited(&self, task: &TaskKey, now: Duration) {
        if let Some(bucket) = self.kept().buckets.get_mut(task) {
            bucket.empty_for(RATE_LIMITED_WAIT, now);
        }
    }

    /// `streams` in the order `task`'s round takes them: from its turn on, and the turn moved one
    /// on, so a busy stream never starves a quiet one.
    pub fn in_turn(&self, task: &TaskKey, mut streams: Vec<String>) -> Vec<String> {
        streams.sort();
        if streams.is_empty() {
            return streams;
        }
        let mut kept = self.kept();
        let turn = kept.turns.entry(task.clone()).or_insert(0);
        let start = *turn % streams.len();
        *turn = turn.wrapping_add(1);
        streams.rotate_left(start);
        streams
    }

    /// How many sessions are kept, in use or not: a measure.
    pub fn held(&self) -> usize {
        let kept = self.kept();
        kept.sessions.len() + kept.busy.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The streams of a task take turns: each round starts one further on.
    #[test]
    fn the_streams_of_a_task_take_turns() {
        let sessions = ShipSessions::default();
        let task: TaskKey = ([1; 16], "decisions".to_owned());
        let streams = vec!["c".to_owned(), "a".to_owned(), "b".to_owned()];
        assert_eq!(sessions.in_turn(&task, streams.clone()), ["a", "b", "c"]);
        assert_eq!(sessions.in_turn(&task, streams.clone()), ["b", "c", "a"]);
        assert_eq!(sessions.in_turn(&task, streams.clone()), ["c", "a", "b"]);
        assert_eq!(sessions.in_turn(&task, streams), ["a", "b", "c"]);
    }

    /// A stream another round is sending on is left to it, and free again once put back.
    #[test]
    fn a_stream_in_use_is_left_to_the_round_holding_it() {
        let sessions = ShipSessions::default();
        let key: StreamKey = (
            [1; 16],
            "decisions".to_owned(),
            "plane/data/tenant/platform/profile/native/zone/z".to_owned(),
        );
        assert!(matches!(sessions.take(&key, 0), Taken::Free(None)));
        assert!(matches!(sessions.take(&key, 0), Taken::Busy));
        sessions.put(&key, None);
        assert!(matches!(sessions.take(&key, 0), Taken::Free(None)));
    }

    /// A round dropped before it put its session back, as a budget's timeout drops one, frees its
    /// stream: the next round takes it.
    #[test]
    fn a_round_dropped_mid_flight_leaves_its_stream_free() {
        let sessions = ShipSessions::default();
        let key: StreamKey = (
            [1; 16],
            "decisions".to_owned(),
            "plane/data/tenant/platform/profile/native/zone/z".to_owned(),
        );
        assert!(matches!(sessions.take(&key, 0), Taken::Free(None)));
        let taking = Taking::new(&sessions, key.clone());
        assert!(matches!(sessions.take(&key, 0), Taken::Busy));
        drop(taking);
        assert!(matches!(sessions.take(&key, 0), Taken::Free(None)));
    }
}
