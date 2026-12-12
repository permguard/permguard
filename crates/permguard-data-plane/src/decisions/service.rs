// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The loops beside the decision log: measuring its pressure, and shipping a legacy spool.
//!
//! # Why these are a service and not tasks on the decision path
//!
//! Because the decision path may never wait on them. The Host's producer ships the log over
//! `decisions.ship` (WP-6.1); what runs here is what the plane still owns:
//!
//! - **the pressure measure**, once a second: each stream's unacknowledged bytes and age against
//!   the bounds, read from memory by every decision, which never reads a journal itself;
//! - **the legacy shipper**, only on an upgraded plane whose version 1 spool still holds records:
//!   it ships them to the configured destination until the spool is empty, and stops.
//!
//! # What stops the legacy shipper
//!
//! An empty spool, or a refusal on the merits — a signature that does not verify, a chain that
//! does not hold, a stream the store has closed. Those are incidents, and a loop that retried
//! them would spin forever while hiding the one thing an operator needed to see. Everything else
//! is retried with backoff, because the records are still on this plane's own disk.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use permguard_core::{BoxFuture, PlaneContext, PlaneHealth, PlaneTask, future::ready};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

const COMPONENT: &str = "data-plane";

/// How often the decision log's pressure is measured.
const MEASURE_EVERY: Duration = Duration::from_secs(1);

/// The running loops, and the way to ask them to stop.
struct Running {
    tasks: Vec<JoinHandle<()>>,
    stop: watch::Sender<bool>,
}

/// Measures the decision log, and ships a legacy spool until it is empty.
pub struct DecisionService {
    tick: Option<Duration>,
    running: Mutex<Option<Running>>,
}

impl Default for DecisionService {
    fn default() -> Self {
        Self::new()
    }
}

impl DecisionService {
    /// Builds the service beside this plane's decision log.
    pub fn new() -> Self {
        Self {
            tick: None,
            running: Mutex::new(None),
        }
    }

    /// Ships a legacy spool at a fixed cadence regardless of configuration.
    pub fn every(mut self, tick: Duration) -> Self {
        self.tick = Some(tick);

        self
    }
}

impl PlaneTask for DecisionService {
    fn name(&self) -> &'static str {
        "decisions"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let config = context.config();
            if !config.log_enabled() {
                return Ok(());
            }
            let Some(log) = super::host_log(context) else {
                // Reported in detail where it was decided. Fatal here, and deliberately: a plane
                // configured to record and unable to would refuse every decision, `required`
                // being the only mode written. Refusing to start is the honest failure.
                return Err(anyhow!(
                    "the decision log is enabled and this plane cannot write it: refusing to \
                     start rather than refuse every decision"
                ));
            };
            // Pseudonymisation is not optional once records leave this plane.
            // `docs/decision-logs.md` states that subject and principal
            // identifiers are tokenised **at the source**, so that the control
            // plane — a different trust domain, with a different set of readers
            // — never holds a raw one. A plane that shipped them raw would make
            // that sentence false, and it would do so silently.
            if crate::handles::zone_key(
                context,
                permguard_host::secrets::ZonePurpose::AuditPseudonym,
            )
            .is_none()
            {
                return Err(anyhow!(
                    "the decision log is enabled and the Host holds no zone keys for pseudonyms \
                     (operations.secrets.coordinator_root_ref): subject and principal identifiers \
                     are tokenised under the zone's key before a record leaves this plane, and \
                     there is nothing here to tokenise them with"
                ));
            }
            // The stream is sealed under the plane's `data.attest` ring, and nothing unsealed is
            // ever shipped or acknowledged: a log without it would grow unbounded and reach no
            // coordinator. Refused, as records that leave unattributable always were.
            if crate::handles::decision_signer(context).is_none() {
                error!(
                    event.name = "decisions.unsigned",
                    component = COMPONENT,
                    "the decision log is on and no signing ring is composed (dataPlane.keys)"
                );
                return Err(anyhow!(
                    "the decision log is enabled and no signing ring is composed \
                     (dataPlane.keys): its records would never be sealed or shipped"
                ));
            }
            let (stop, stopped) = watch::channel(false);
            let tasks = vec![tokio::spawn(measure(log, context.health(), stopped))];

            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the decision service lock is poisoned"))? =
                Some(Running { tasks, stop });

            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        let running = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the decision service lock is poisoned"))),
        };

        Box::pin(async move {
            let Some(running) = running else {
                return Ok(());
            };
            let _ = running.stop.send(true);
            for task in running.tasks {
                let _ = task.await;
            }

            Ok(())
        })
    }
}

/// The key and capability readiness is held under while the log records no decision.
const UNRECORDABLE: &str = "decisions";
const UNRECORDABLE_CAPABILITY: &str = "decisions.recordable";

/// Measures `log`'s pressure every [`MEASURE_EVERY`] until stopped, off the runtime's threads:
/// the measure reads journals.
///
/// While every stream the log writes refuses its decisions, the plane answers none: the
/// process's readiness is held, so a balancer sends the requests to a replica that answers, and
/// released at the first measure that finds a stream recording again (BUG-0417). One stream
/// still recording keeps the plane ready, as one servable mirror does (BUG-0046).
async fn measure(
    log: Arc<super::HostLog>,
    health: PlaneHealth,
    mut stopped: watch::Receiver<bool>,
) {
    let mut held = false;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(MEASURE_EVERY) => {
                let log = Arc::clone(&log);
                let measured = tokio::task::spawn_blocking(move || {
                    log.measure();
                    log.unrecordable()
                })
                .await;
                if let Ok(unrecordable) = measured {
                    held = hold_unrecordable(&health, held, unrecordable);
                }
            }
            _ = stopped.changed() => break,
        }
    }
    hold_unrecordable(&health, held, None);
}

/// Holds readiness for `unrecordable`, or releases it, saying so when that changes; answers
/// whether it is held.
fn hold_unrecordable(health: &PlaneHealth, held: bool, unrecordable: Option<String>) -> bool {
    match unrecordable {
        Some(reason) => {
            if !held {
                warn!(
                    event.name = "decisions.unrecordable",
                    component = COMPONENT,
                    reason = reason.as_str(),
                    "readiness held: this plane records no decision, and refuses every one"
                );
            }
            health.hold(UNRECORDABLE, UNRECORDABLE_CAPABILITY, reason);
            true
        }
        None => {
            if held {
                info!(
                    event.name = "decisions.recordable",
                    component = COMPONENT,
                    "readiness released: this plane records decisions again"
                );
            }
            health.release(UNRECORDABLE, UNRECORDABLE_CAPABILITY);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use permguard_core::Health;
    use permguard_core::lifecycle::{HOST, Kind, Phase};

    use super::*;

    /// BUG-0417: a plane whose log records no decision is not ready, its Host's line naming why,
    /// and is ready again once it records; a stopped service leaves nothing held.
    #[test]
    fn readiness_is_held_while_the_log_records_no_decision() {
        let health = Health::new();
        health
            .lifecycle()
            .enter("data", Kind::Plane, true, Phase::Serving);
        health.lifecycle().advance(HOST, Phase::Serving);
        let plane = PlaneHealth::new(health.clone(), "data");
        assert!(plane.is_ready());

        let held = hold_unrecordable(&plane, false, Some("spool_full".to_owned()));
        assert!(held);
        assert!(!plane.is_ready(), "a plane refusing every decision");
        let host = plane
            .report()
            .components
            .into_iter()
            .find(|component| component.component == HOST)
            .expect("the Host");
        assert!(
            host.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("readiness held by decisions")),
            "{:?}",
            host.reason
        );

        let held = hold_unrecordable(&plane, held, None);
        assert!(!held);
        assert!(plane.is_ready(), "a plane recording again");
    }
}
