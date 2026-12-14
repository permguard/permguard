// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The loop that keeps the event history's floors.
//!
//! # Why this is a service and not a task on the submission path
//!
//! Because a submission may never wait on it. The Host's producer records and ships every event
//! over `events.ship` (WP-6.2a), and its consumer keeps what the Host imports over
//! `events.import`; what runs here is what the plane still owns: the floor each of them deletes
//! above.
//!
//! # Why the floor is not the acknowledgement
//!
//! A decision record acknowledged may be deleted. An event record acknowledged may be deleted only
//! if no loaded policy could still read it: it is also the history this plane decides against. So
//! the floor is what was observed before
//!
//! ```text
//! now - (retention minimum + allowed lateness + clock skew)
//! ```
//!
//! and the Host deletes only below it. Deleting on the acknowledgement alone would silently change
//! what this plane's future decisions mean.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use permguard_core::{BoxFuture, PlaneContext, PlaneTask, future::ready};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

const COMPONENT: &str = "temporal";

/// How often a round keeps the floors.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);

/// The running loop, and the way to ask it to stop.
struct Running {
    task: JoinHandle<()>,
    stop: watch::Sender<bool>,
}

/// Keeps the floors below which the Host deletes what no loaded window reads.
pub struct EventService {
    tick: Option<Duration>,
    running: Mutex<Option<Running>>,
}

impl Default for EventService {
    fn default() -> Self {
        Self::new()
    }
}

impl EventService {
    /// Builds the service that keeps this plane's event history's floors.
    pub fn new() -> Self {
        Self {
            tick: None,
            running: Mutex::new(None),
        }
    }

    /// Keeps the floors at a fixed cadence regardless of configuration.
    pub fn every(mut self, tick: Duration) -> Self {
        self.tick = Some(tick);

        self
    }
}

impl PlaneTask for EventService {
    fn name(&self) -> &'static str {
        "events"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let config = context.config();
            if !super::served(config) {
                return Ok(());
            }
            let Some(submitter) = super::submitter(context) else {
                // Reported in detail where it was decided. Fatal here, and deliberately: a plane
                // configured to record history and unable to would answer every submission by
                // failing closed, which is a plane that refuses every request while appearing to
                // be running.
                return Err(anyhow!(
                    "the temporal interface is enabled and this plane cannot record its \
                     events: refusing to start rather than fail every submission closed"
                ));
            };
            // The stream is sealed under the plane's `data.attest` ring, and nothing unsealed is
            // ever shipped: a log without it would grow until its bounds refused every
            // submission and reach no coordinator.
            if crate::handles::event_signer(context).is_none() {
                return Err(anyhow!(
                    "the temporal interface is enabled and no signing ring is composed \
                     (dataPlane.keys): event records would leave this plane unattributable, and \
                     an unattributable history is one nobody can act on"
                ));
            }

            let interval = self.tick.unwrap_or(DEFAULT_INTERVAL);
            let streams = Arc::clone(submitter.streams());
            // The origins the member Host imports, whose floor this loop keeps too (WP-6.2c2b1).
            let imported = submitter.imported().cloned();
            let retention = streams.bounds().retention_minimum;
            // Recorded on the Host's producer and shipped by it over `events.ship` (WP-6.2a): this
            // loop keeps the floor the producer deletes above current, and nothing else ships.
            info!(
                event.name = "events.recording",
                component = COMPONENT,
                interval.seconds = interval.as_secs(),
                retention.seconds = retention.as_secs(),
                "events are recorded on the Host's stream and shipped over events.ship"
            );

            let (stop, mut stopped) = watch::channel(false);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = tokio::time::sleep(interval) => {
                            // Blocking: a round reads and flushes files. Off the runtime's threads.
                            let streams = Arc::clone(&streams);
                            let imported = imported.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                keep_floors(&streams, imported.as_deref(), retention);
                            })
                            .await;
                        }
                        _ = stopped.changed() => break,
                    }
                }
            });

            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the event service lock is poisoned"))? =
                Some(Running { task, stop });

            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        let running = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the event service lock is poisoned"))),
        };

        Box::pin(async move {
            let Some(running) = running else {
                return Ok(());
            };
            let _ = running.stop.send(true);
            let _ = running.task.await;

            Ok(())
        })
    }
}

/// Keeps the floor the Host's producer deletes above current: what no loaded window reads, plus
/// what lateness and skew may add (WP-6.2a); and the one its consumer deletes the imported
/// origins' runs above (WP-6.2c2b1).
fn keep_floors(
    streams: &super::streams::Streams,
    imported: Option<&super::imported::Imported>,
    retention: Duration,
) {
    let required = streams.bounds().required_retention(retention);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or_default();
    let horizon = now.saturating_sub(required.as_secs() as i64);
    if let Some(imported) = imported
        && let Err(error) = imported.refresh_floors(horizon)
    {
        warn!(
            event.name = "events.import_floor_unmeasured",
            component = COMPONENT,
            error = %error,
            "the imported runs' retention floor could not be measured: they are kept"
        );
    }
    if let Err(error) = streams.refresh_floors(horizon) {
        // The floor last measured stays, and a run never measured is kept whole: the safe
        // direction.
        warn!(
            event.name = "events.floor_unmeasured",
            component = COMPONENT,
            error = %error,
            "the event stream's retention floor could not be measured"
        );
    }
}
