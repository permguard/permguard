// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Shedding said once when it starts and once when it ends (req5 P9).
//!
//! A surface past its budget refuses each request it cannot serve, and under a flood that is
//! thousands a second. One warning each filled the log's queue, which then dropped every other
//! record, the ones that say why the flood came among them. So a source of refusals keeps an
//! [`Episode`]: the first refusal opens it and is said, the ones after it are counted, and once
//! [`QUIET`] passes with none the episode ends and is said with its count. The refusals stay
//! counted one by one in the source's metric; only the log is per episode.
//!
//! | Moment                         | Said                                                      |
//! | ------------------------------ | --------------------------------------------------------- |
//! | the first refusal              | `started`, at once, on the refusing thread                |
//! | every refusal while it is open | nothing                                                   |
//! | [`QUIET`] with no refusal      | `ended`, with the count and how long it lasted            |
//!
//! The end is said by a thread of its own, `permguard-shedding`, one at most per open episode,
//! which sleeps until [`QUIET`] has passed since the last refusal. A thread the system does not
//! give leaves the episode open: the next refusal after [`QUIET`] says its end before it opens
//! the next, so no end is lost, only said late.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a source refuses nothing before its episode is said to have ended.
pub const QUIET: Duration = Duration::from_secs(1);

/// What ends an episode: how many it refused, and from its first refusal to its last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// The requests refused in the episode, its first included.
    pub shed: u64,
    /// From the first refusal to the last.
    pub lasted: Duration,
}

/// What says an episode's end, once.
type Saying = Box<dyn FnOnce(Ended) + Send>;

/// The episodes of one source of refusals: at most one open at a time.
#[derive(Default)]
pub struct Episode {
    open: Mutex<Option<Open>>,
}

impl std::fmt::Debug for Episode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Episode").finish_non_exhaustive()
    }
}

/// An episode under way.
struct Open {
    shed: u64,
    started: Instant,
    last: Instant,
    /// Taken by whoever closes the episode, so its end is said once.
    ended: Option<Saying>,
}

impl Episode {
    /// A source that has refused nothing yet.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Counts one request refused now. When it opens an episode, `started` is called before this
    /// returns, and `ended` once [`QUIET`] passes with no refusal; otherwise neither is called.
    pub fn shed(
        self: &Arc<Self>,
        started: impl FnOnce(),
        ended: impl FnOnce(Ended) + Send + 'static,
    ) {
        let now = Instant::now();
        let (closed, opened) = {
            let mut open = self.lock();
            // An episode whose end its thread never said, the system having given none, ends here.
            let closed = match open.as_ref() {
                Some(held) if now.duration_since(held.last) >= QUIET => open.take().and_then(close),
                _ => None,
            };
            match open.as_mut() {
                Some(held) => {
                    held.shed = held.shed.saturating_add(1);
                    held.last = now;
                    (closed, false)
                }
                None => {
                    *open = Some(Open {
                        shed: 1,
                        started: now,
                        last: now,
                        ended: Some(Box::new(ended)),
                    });
                    (closed, true)
                }
            }
        };
        if let Some((saying, was)) = closed {
            saying(was);
        }
        if opened {
            started();
            let watched = Arc::clone(self);
            // No thread: the next refusal past `QUIET` says the end instead.
            let _ = std::thread::Builder::new()
                .name("permguard-shedding".to_owned())
                .spawn(move || watched.watch());
        }
    }

    /// Sleeps until [`QUIET`] has passed since the last refusal, then ends the episode.
    fn watch(&self) {
        loop {
            let wait = {
                let mut open = self.lock();
                let Some(held) = open.as_ref() else {
                    return;
                };
                let quiet_for = held.last.elapsed();
                if quiet_for >= QUIET {
                    let closed = open.take().and_then(close);
                    drop(open);
                    if let Some((saying, was)) = closed {
                        saying(was);
                    }
                    return;
                }
                QUIET - quiet_for
            };
            std::thread::sleep(wait);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The end of `open` and what says it, when it has not been said.
fn close(mut open: Open) -> Option<(Saying, Ended)> {
    let saying = open.ended.take()?;
    Some((
        saying,
        Ended {
            shed: open.shed,
            lasted: open.last.duration_since(open.started),
        },
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    /// A flood is said once when it starts and once when it ends, with its count; the next one is
    /// an episode of its own.
    #[test]
    fn a_flood_is_said_at_its_start_and_at_its_end_with_its_count() {
        let episode = Episode::new();
        let started = Arc::new(AtomicU64::new(0));
        let (ends, ended) = mpsc::channel();
        let flood = |count: u64| {
            for _ in 0..count {
                let counted = Arc::clone(&started);
                let ends = ends.clone();
                episode.shed(
                    move || {
                        counted.fetch_add(1, Ordering::SeqCst);
                    },
                    move |was| {
                        let _ = ends.send(was);
                    },
                );
            }
        };

        flood(5_000);
        assert_eq!(started.load(Ordering::SeqCst), 1, "said once at its start");
        let was = ended
            .recv_timeout(QUIET * 5)
            .expect("the end is said once the source is quiet");
        assert_eq!(was.shed, 5_000);
        assert!(
            ended.recv_timeout(QUIET * 2).is_err(),
            "the end is said once"
        );

        flood(3);
        assert_eq!(
            started.load(Ordering::SeqCst),
            2,
            "a new flood is a new episode"
        );
        assert_eq!(
            ended.recv_timeout(QUIET * 5).expect("its end").shed,
            3,
            "counted on its own"
        );
    }

    /// An episode whose thread said nothing is ended by the next refusal past the quiet time,
    /// with its own count, before the next episode opens.
    #[test]
    fn an_end_its_thread_did_not_say_is_said_by_the_next_refusal() {
        let episode = Episode::new();
        let now = Instant::now();
        let (ends, ended) = mpsc::channel();
        *episode.lock() = Some(Open {
            shed: 7,
            started: now.checked_sub(QUIET * 3).expect("an instant"),
            last: now.checked_sub(QUIET * 2).expect("an instant"),
            ended: Some(Box::new(move |was| {
                let _ = ends.send(was);
            })),
        });
        let opened = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&opened);
        episode.shed(
            move || {
                counted.fetch_add(1, Ordering::SeqCst);
            },
            |_| {},
        );
        let was = ended
            .try_recv()
            .expect("said before the next episode opens");
        assert_eq!(was.shed, 7);
        assert_eq!(was.lasted, QUIET);
        assert_eq!(opened.load(Ordering::SeqCst), 1, "and the next one opens");
    }
}
