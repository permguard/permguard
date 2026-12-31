// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tasks a start leaves running beside the server: one owner, so every way out of it ends them
//! all (ISO-014).
//!
//! | The way out                           | What ends them                                         |
//! | ------------------------------------- | ------------------------------------------------------ |
//! | the run returned, a stop or a failure | [`Tasks::finish`], which waits and names what is left  |
//! | the start failed before anything ran  | the owner dropped, which aborts and cannot wait        |
//!
//! An abort ends a task at its next `.await`. It never stops a call that blocks its thread, nor one
//! a task had given to a blocking thread: that one runs to its end.

use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The running tasks, each with the name a stop calls it by.
#[derive(Default)]
pub struct Tasks(Vec<(&'static str, JoinHandle<()>)>);

impl Tasks {
    /// Runs `work` until this owner ends it.
    pub fn spawn(&mut self, name: &'static str, work: impl Future<Output = ()> + Send + 'static) {
        self.hold(name, tokio::spawn(work));
    }

    /// Takes `task`, already running, to end it with the others.
    pub fn hold(&mut self, name: &'static str, task: JoinHandle<()>) {
        self.0.push((name, task));
    }

    /// Ends every task and waits for each until `deadline`: the names of those still running then.
    pub async fn finish(mut self, deadline: Instant) -> Vec<&'static str> {
        self.abort();
        let mut left = Vec::new();
        for (name, task) in &mut self.0 {
            if tokio::time::timeout_at(deadline, task).await.is_err() {
                left.push(*name);
            }
        }
        left
    }

    fn abort(&self) {
        for (_, task) in &self.0 {
            task.abort();
        }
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

    use std::time::Duration;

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
