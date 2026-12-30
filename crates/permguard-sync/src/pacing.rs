// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A member's `policy.mirror` messages within each task's signed `max_rate_per_minute`
//! (BUG-0435).
//!
//! ```text
//! every session of a task ─▶ one token bucket, refilled at the task's signed rate
//!   a round's message, a progress report, a watch opened ─▶ waits for its token, then is sent
//!   `rate_limited` answered ─▶ the bucket is emptied for a second: it and the coordinator disagree
//! ```
//!
//! The coordinator counts every message of a task against its rate and refuses the one past it,
//! so a round paced here completes, however low the rate, where one sent at once is refused part
//! way. The bucket is the one a ship task keeps ([`Bucket`]); opening a session is no message.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::BoxFuture;
use permguard_host::composition::{
    LapsedTask, MirrorRefusal, MirrorSession, MirrorTask, MirrorTasks, MirrorWatch, VerifiedRing,
};
use permguard_host::membership::record::ProgressResource;
use permguard_host::membership::shipping::{Bucket, RATE_LIMITED_WAIT};

/// A membership's task.
type TaskKey = ([u8; 16], String);

/// Each task's bucket, on the clock the waits run on.
struct Buckets {
    started: tokio::time::Instant,
    held: Mutex<BTreeMap<TaskKey, Bucket>>,
}

impl Buckets {
    fn now(&self) -> Duration {
        self.started.elapsed()
    }

    /// Waits until `task` may send its next message, and takes its token.
    async fn token(&self, task: &TaskKey, rate_per_minute: u64) {
        loop {
            let wait = {
                let now = self.now();
                let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
                let bucket = held
                    .entry(task.clone())
                    .or_insert_with(|| Bucket::new(rate_per_minute, now));
                bucket.rate(rate_per_minute, now);
                if bucket.take(now) {
                    return;
                }
                // A rate of none never refills: waited a second at a time, as a refusal is.
                Some(bucket.wait(now))
                    .filter(|wait| !wait.is_zero())
                    .unwrap_or(RATE_LIMITED_WAIT)
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// What the coordinator answered `task`: a `rate_limited` empties its bucket for a second.
    fn answered<T>(&self, task: &TaskKey, answer: &Result<T, MirrorRefusal>) {
        if let Err(refusal) = answer
            && refusal.code == permguard_core::codes::host::RATE_LIMITED
        {
            let now = self.now();
            if let Some(bucket) = self
                .held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(task)
            {
                bucket.empty_for(RATE_LIMITED_WAIT, now);
            }
        }
    }
}

/// `MirrorTasks` whose sessions and watches send within each task's signed rate.
pub struct Paced {
    inner: Arc<dyn MirrorTasks>,
    buckets: Arc<Buckets>,
}

impl Paced {
    pub fn new(inner: Arc<dyn MirrorTasks>) -> Self {
        Self {
            inner,
            buckets: Arc::new(Buckets {
                started: tokio::time::Instant::now(),
                held: Mutex::new(BTreeMap::new()),
            }),
        }
    }
}

fn key_of(task: &MirrorTask) -> TaskKey {
    (task.membership_id, task.task_id.clone())
}

impl MirrorTasks for Paced {
    fn mirror_tasks(&self) -> Vec<MirrorTask> {
        self.inner.mirror_tasks()
    }

    fn ended_memberships(&self) -> Vec<String> {
        self.inner.ended_memberships()
    }

    fn ignored_memberships(&self) -> Vec<String> {
        self.inner.ignored_memberships()
    }

    fn lapsed_tasks(&self) -> Vec<LapsedTask> {
        self.inner.lapsed_tasks()
    }

    fn open_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
        Box::pin(async move {
            let session = self.inner.open_mirror(task).await?;
            Ok(Box::new(PacedSession {
                inner: session,
                task: key_of(task),
                rate_per_minute: task.max_rate_per_minute,
                buckets: Arc::clone(&self.buckets),
            }) as Box<dyn MirrorSession>)
        })
    }

    fn watch_mirror<'a>(
        &'a self,
        task: &'a MirrorTask,
        positions: Vec<(String, u64)>,
    ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
        Box::pin(async move {
            // Opening the watch is one message; what the coordinator sends on it after is none.
            let key = key_of(task);
            self.buckets.token(&key, task.max_rate_per_minute).await;
            let watch = self.inner.watch_mirror(task, positions).await;
            self.buckets.answered(&key, &watch);
            watch
        })
    }
}

/// A session whose every message waits for its task's token.
struct PacedSession {
    inner: Box<dyn MirrorSession>,
    task: TaskKey,
    rate_per_minute: u64,
    buckets: Arc<Buckets>,
}

impl MirrorSession for PacedSession {
    fn call(&mut self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, MirrorRefusal>> {
        Box::pin(async move {
            self.buckets.token(&self.task, self.rate_per_minute).await;
            let answer = self.inner.call(body).await;
            self.buckets.answered(&self.task, &answer);
            answer
        })
    }

    fn ring(&self) -> Option<VerifiedRing> {
        self.inner.ring()
    }

    fn report(
        &mut self,
        resources: Vec<ProgressResource>,
    ) -> BoxFuture<'_, Result<(), MirrorRefusal>> {
        Box::pin(async move {
            self.buckets.token(&self.task, self.rate_per_minute).await;
            let answer = self.inner.report(resources).await;
            self.buckets.answered(&self.task, &answer);
            answer
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::collections::VecDeque;

    use super::*;
    use permguard_core::identifier::HostId;

    /// When each message of the task left, from the test's start, and what each is answered.
    #[derive(Default)]
    struct Log {
        sent: Mutex<Vec<Duration>>,
        answers: Mutex<VecDeque<Result<Vec<u8>, MirrorRefusal>>>,
    }

    struct Tasks {
        started: tokio::time::Instant,
        log: Arc<Log>,
    }

    struct Session {
        started: tokio::time::Instant,
        log: Arc<Log>,
    }

    impl MirrorSession for Session {
        fn call(&mut self, _body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, MirrorRefusal>> {
            self.log
                .sent
                .lock()
                .expect("the log")
                .push(self.started.elapsed());
            let answer = self
                .log
                .answers
                .lock()
                .expect("the answers")
                .pop_front()
                .unwrap_or(Ok(Vec::new()));
            Box::pin(std::future::ready(answer))
        }

        fn ring(&self) -> Option<VerifiedRing> {
            None
        }

        fn report(&mut self, _: Vec<ProgressResource>) -> BoxFuture<'_, Result<(), MirrorRefusal>> {
            self.log
                .sent
                .lock()
                .expect("the log")
                .push(self.started.elapsed());
            Box::pin(std::future::ready(Ok(())))
        }
    }

    struct Quiet;

    impl MirrorWatch for Quiet {
        fn next(&mut self) -> BoxFuture<'_, Result<Vec<(String, u64)>, MirrorRefusal>> {
            Box::pin(std::future::pending())
        }
    }

    impl MirrorTasks for Tasks {
        fn mirror_tasks(&self) -> Vec<MirrorTask> {
            vec![task(6)]
        }

        fn open_mirror<'a>(
            &'a self,
            _task: &'a MirrorTask,
        ) -> BoxFuture<'a, Result<Box<dyn MirrorSession>, MirrorRefusal>> {
            Box::pin(std::future::ready(Ok(Box::new(Session {
                started: self.started,
                log: Arc::clone(&self.log),
            })
                as Box<dyn MirrorSession>)))
        }

        fn watch_mirror<'a>(
            &'a self,
            _task: &'a MirrorTask,
            _positions: Vec<(String, u64)>,
        ) -> BoxFuture<'a, Result<Box<dyn MirrorWatch>, MirrorRefusal>> {
            self.log
                .sent
                .lock()
                .expect("the log")
                .push(self.started.elapsed());
            Box::pin(std::future::ready(Ok(
                Box::new(Quiet) as Box<dyn MirrorWatch>
            )))
        }
    }

    fn task(rate_per_minute: u64) -> MirrorTask {
        MirrorTask {
            membership_id: [1; 16],
            task_id: "mirror".into(),
            coordinator: HostId::from_bytes([0x11; 16]),
            revision: 1,
            resource: "plane/control".into(),
            required: true,
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: rate_per_minute,
        }
    }

    fn pacing() -> (Paced, Arc<Log>) {
        let log = Arc::new(Log::default());
        let tasks = Tasks {
            started: tokio::time::Instant::now(),
            log: Arc::clone(&log),
        };
        (Paced::new(Arc::new(tasks)), log)
    }

    fn sent(log: &Log) -> Vec<u64> {
        log.sent
            .lock()
            .expect("the log")
            .iter()
            .map(Duration::as_secs)
            .collect()
    }

    /// BUG-0435: at 6 messages a minute every message of the task, over two sessions, a report
    /// and its watch together, leaves ten seconds after the one before; none is sent to be
    /// refused.
    #[tokio::test(start_paused = true)]
    async fn every_session_of_a_task_sends_within_its_signed_rate() {
        let (paced, log) = pacing();
        let task = task(6);
        let mut first = paced.open_mirror(&task).await.expect("a session");
        let mut second = paced.open_mirror(&task).await.expect("a session");
        first.call(Vec::new()).await.expect("answered");
        second.call(Vec::new()).await.expect("answered");
        first.report(Vec::new()).await.expect("reported");
        drop(
            paced
                .watch_mirror(&task, Vec::new())
                .await
                .expect("a watch"),
        );
        first.call(Vec::new()).await.expect("answered");
        assert_eq!(sent(&log), vec![0, 10, 20, 30, 40]);
    }

    /// BUG-0435: a `rate_limited` answer means the bucket and the coordinator disagree: the next
    /// message waits a second whatever the bucket held.
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_answer_holds_the_next_message_a_second() {
        let (paced, log) = pacing();
        let task = task(600);
        log.answers
            .lock()
            .expect("the answers")
            .push_back(Err(MirrorRefusal {
                code: permguard_core::codes::host::RATE_LIMITED.to_owned(),
                reason: "over the rate".to_owned(),
            }));
        let mut session = paced.open_mirror(&task).await.expect("a session");
        assert!(session.call(Vec::new()).await.is_err());
        session.call(Vec::new()).await.expect("answered");
        let at = log.sent.lock().expect("the log").clone();
        assert_eq!(at[0], Duration::ZERO);
        assert!(at[1] >= RATE_LIMITED_WAIT, "{at:?}");
        // At 600 a minute ten leave at once, the bucket's second's worth.
        let (paced, log) = pacing();
        let mut session = paced.open_mirror(&task).await.expect("a session");
        for _ in 0..10 {
            session.call(Vec::new()).await.expect("answered");
        }
        assert_eq!(sent(&log), vec![0; 10]);
    }
}
