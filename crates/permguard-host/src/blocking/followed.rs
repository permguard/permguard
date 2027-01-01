// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The blocking threads a task hands work to, known to whoever ends the task.
//!
//! An abort ends a task at its next `.await`, and never the work it had handed to a blocking
//! thread, which runs to its end holding whatever it was given: a Host's trails, its volume.
//! [`followed`] tells when that work has ended too.

use std::convert::Infallible;

use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::task::JoinHandle;

tokio::task_local! {
    /// Held by the followed task and by each thread it handed work to.
    static HELD: Sender<Infallible>;
}

/// What a followed task has running: itself and the blocking threads it handed work to.
pub struct Followed(Receiver<Infallible>);

impl Followed {
    /// Resolves once the task and every thread it handed work to have ended.
    pub async fn ended(&mut self) {
        // Nothing is ever sent: the channel closes with its last holder.
        while self.0.recv().await.is_some() {}
    }
}

/// `work`, to be run as a task, and what tells when it has ended with all it handed over.
pub fn followed<F: Future>(work: F) -> (impl Future<Output = F::Output>, Followed) {
    let (held, ended) = channel(1);
    (HELD.scope(held, work), Followed(ended))
}

/// Runs `work` on a blocking thread, as [`tokio::task::spawn_blocking`] does: a task that is
/// [`followed`] has not ended before `work` has, nor before what `work` hands over in its turn.
pub fn hand_over<T, F>(work: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match HELD.try_with(Clone::clone) {
        Ok(held) => tokio::task::spawn_blocking(move || HELD.sync_scope(held, work)),
        Err(_) => tokio::task::spawn_blocking(work),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    /// A task aborted has ended only once the thread it handed work to has, and the thread that
    /// one handed work to.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn iso_014_a_task_has_not_ended_before_the_threads_it_handed_work_to() {
        let (entered, running) = tokio::sync::oneshot::channel();
        let (release, held) = mpsc::channel::<()>();
        let (work, mut followed) = followed(async move {
            let runtime = tokio::runtime::Handle::current();
            let _ = hand_over(move || {
                // Left running by the thread that handed it over, as a wait cut short leaves one.
                runtime.block_on(async {
                    drop(hand_over(move || {
                        entered.send(()).expect("somebody waits");
                        let _ = held.recv();
                    }));
                });
            })
            .await;
            std::future::pending::<()>().await;
        });
        let task = tokio::spawn(work);
        running.await.expect("the thread runs");
        task.abort();
        assert!(task.await.expect_err("aborted").is_cancelled());

        let waited = tokio::time::timeout(Duration::from_millis(100), followed.ended());
        waited.await.expect_err("its thread still runs");

        drop(release);
        tokio::time::timeout(Duration::from_secs(5), followed.ended())
            .await
            .expect("its thread ended");
    }

    /// Work handed over by a task nobody follows runs as it would anywhere.
    #[tokio::test]
    async fn work_handed_over_by_nobody_followed_runs() {
        assert_eq!(hand_over(|| 1).await.expect("it ran"), 1);
    }
}
