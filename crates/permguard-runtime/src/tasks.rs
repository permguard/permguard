// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tasks a start leaves running beside the server: one owner, so every way out of it ends them
//! all (ISO-014).
//!
//! | The way out                            | What ends them                                        |
//! | -------------------------------------- | ----------------------------------------------------- |
//! | the stop was asked                     | [`Tasks::finish`], which waits and names what is left |
//! | the run failed, or the start before it | [`Tasks::release`], which waits for their threads too |
//! | the start was given up                 | the owner dropped, which aborts and cannot wait       |
//!
//! An abort ends a task at its next `.await`. It never stops a call that blocks its thread, nor one
//! a task had given to a blocking thread: that one runs to its end. A process that stops leaves
//! those to its exit, a delivery to a Plane that does not answer among them; one whose start failed
//! may start again, on the volume they still hold.

use std::time::Duration;

use permguard_core::config::MIN_SHUTDOWN_RELEASE;
use permguard_host::blocking::{Followed, followed};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

/// The least time an ended task is given to have its turn: far more than an idle one needs, and too
/// little for a stop to notice.
const TURN: Duration = Duration::from_millis(100);

/// The running tasks, each with the name a stop calls it by.
#[derive(Default)]
pub struct Tasks(Vec<Running>);

struct Running {
    name: &'static str,
    task: JoinHandle<()>,
    /// The threads it handed work to, when it was started here.
    followed: Option<Followed>,
}

impl Tasks {
    /// Runs `work` until this owner ends it, or whoever takes the answer does before.
    pub fn spawn(
        &mut self,
        name: &'static str,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> AbortHandle {
        let (work, followed) = followed(work);
        let task = tokio::spawn(work);
        let abort = task.abort_handle();
        self.0.push(Running {
            name,
            task,
            followed: Some(followed),
        });
        abort
    }

    /// Takes `task`, already running, to end it with the others.
    pub fn hold(&mut self, name: &'static str, task: JoinHandle<()>) {
        self.0.push(Running {
            name,
            task,
            followed: None,
        });
    }

    /// Ends every task and waits for each until `deadline`: the names of those still running then.
    ///
    /// A task ends when its runtime gives it a turn, so the wait is never shorter than [`TURN`],
    /// past the deadline too: a stop that used its whole budget names the task that does not end,
    /// never one that was only waiting its turn.
    pub async fn finish(mut self, deadline: Instant) -> Vec<&'static str> {
        self.abort();
        let deadline = deadline.max(Instant::now() + TURN);
        let mut left = Vec::new();
        for running in &mut self.0 {
            let ended = tokio::time::timeout_at(deadline, &mut running.task).await;
            if ended.is_err() {
                left.push(running.name);
            }
        }
        left
    }

    /// Ends every task of a start that failed, and waits for each and for the threads it handed
    /// work to, [`MIN_SHUTDOWN_RELEASE`] for all of them: the names of those still running then.
    pub async fn release(mut self) -> Vec<&'static str> {
        self.abort();
        let deadline = Instant::now() + MIN_SHUTDOWN_RELEASE;
        let mut left = Vec::new();
        for running in &mut self.0 {
            let ended = tokio::time::timeout_at(deadline, async {
                let _ = (&mut running.task).await;
                if let Some(followed) = &mut running.followed {
                    followed.ended().await;
                }
            });
            if ended.await.is_err() {
                left.push(running.name);
            }
        }
        left
    }

    /// The name of each task, in the order they were given.
    #[cfg(test)]
    pub fn names(&self) -> Vec<&'static str> {
        self.0.iter().map(|running| running.name).collect()
    }

    fn abort(&self) {
        for running in &self.0 {
            running.task.abort();
        }
    }
}

/// Says which tasks, those of `left`, were still running at the end of what their end was given.
pub fn say_left(left: &[&'static str]) {
    if !left.is_empty() {
        tracing::warn!(
            event.name = "server.tasks_left",
            component = "server",
            tasks = %left.join("; "),
            "what runs beside the server did not end within the shutdown budget"
        );
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use permguard_host::blocking::hand_over;

    use super::*;

    /// A task waiting is ended and not named; one that holds its thread past the deadline is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_does_not_end_by_the_deadline_is_named() {
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let mut tasks = Tasks::default();
        tasks.spawn("waits", std::future::pending());
        tasks.spawn("holds its thread", async move {
            entered.send(()).expect("somebody waits");
            let _ = held.recv();
        });
        waiting.await.expect("the task runs");

        let left = tasks
            .finish(Instant::now() + Duration::from_millis(200))
            .await;

        assert_eq!(left, ["holds its thread"]);
        drop(release);
    }

    /// A task that waits is not one left running, however late the stop is: on one thread it has
    /// had no turn when the budget is already spent.
    #[tokio::test]
    async fn iso_014_a_task_that_waits_is_not_named_past_the_deadline() {
        let mut tasks = Tasks::default();
        for name in ["one", "two", "three"] {
            tasks.spawn(name, std::future::pending());
        }
        let deadline = Instant::now();
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert_eq!(tasks.finish(deadline).await, [""; 0]);
    }

    /// A start that failed waits for the thread a task handed work to, and names the task whose
    /// thread has not ended a second later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn iso_014_a_release_waits_for_the_threads_its_tasks_handed_work_to() {
        for (holds, left) in [(false, vec![]), (true, vec!["a pass"])] {
            let (entered, running) = tokio::sync::oneshot::channel();
            let (release, held) = std::sync::mpsc::channel::<()>();
            let ended = Arc::new(AtomicBool::new(false));
            let ending = Arc::clone(&ended);
            let mut tasks = Tasks::default();
            tasks.spawn("waits", std::future::pending());
            tasks.spawn("a pass", async move {
                let pass = hand_over(move || {
                    entered.send(()).expect("somebody waits");
                    let _ =
                        held.recv_timeout(Duration::from_millis(if holds { 60_000 } else { 200 }));
                    ending.store(true, Ordering::SeqCst);
                });
                pass.await.expect("the pass");
            });
            running.await.expect("the pass runs");

            let began = Instant::now();
            assert_eq!(tasks.release().await, left);

            assert_eq!(ended.load(Ordering::SeqCst), !holds);
            assert_eq!(began.elapsed() >= MIN_SHUTDOWN_RELEASE, holds);
            drop(release);
        }
    }

    /// The owner dropped, for a way out that cannot wait, ends its tasks all the same.
    #[tokio::test]
    async fn an_owner_dropped_ends_its_tasks() {
        let task = tokio::spawn(std::future::pending::<()>());
        let watched = task.abort_handle();
        let mut tasks = Tasks::default();
        tasks.hold("waits", task);

        drop(tasks);

        tokio::time::timeout(Duration::from_secs(5), async {
            while !watched.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("ended");
    }
}
