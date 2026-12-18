// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What this control plane holds, as numbers an operator can page on: objects and bytes, in total.
//!
//! # Why a loop rather than a counter
//!
//! The obvious design is to add up bytes as objects arrive. It is also wrong
//! in the way that matters: a process that restarts would report nothing until
//! the next push, a store trimmed by hand would never be noticed, and the one
//! number an operator actually wants — *how much disk is this deployment
//! using* — would be a running total nobody could reconcile with `du`.
//!
//! So it is measured, not accumulated: a walk of the store on a slow cadence,
//! publishing gauges that are true when they are read. The walk costs one
//! `stat` per object file and no reads; on a store of a hundred thousand
//! objects it is milliseconds, and it happens once a minute, off every request
//! path.
//!
//! # What it answers
//!
//! | Question                               | Metric                    |
//! | -------------------------------------- | ------------------------- |
//! | how much disk is this deployment using | `permguard_store_bytes`   |
//! | how many objects it holds              | `permguard_store_objects` |
//!
//! Totals only, with no label. Which zone or ledger is growing is a question for the catalog,
//! asked by an authorized caller: a series per zone or per ledger would be a tenant identifier
//! in the telemetry, which P10 forbids.
//!
//! The same measure, by tenant, is what this Plane's space holds in its Host's Inventory report
//! (`req1-iam-community.md` Inventory Plane, Tenants and Usage): [`TenantHoldings`], the tenants
//! of the zones the catalog holds, with those zones and the bytes their ledgers hold, read through
//! the catalog and the ledger stores, so a volume and `postgresql-s3` report the same.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use permguard_core::catalog::{Catalog, Selector};
use permguard_core::metrics::{Metric, SECONDS};
use permguard_core::{BoxFuture, Metrics, PlaneContext, PlaneTask, ready};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::store::{LedgerStore, Ledgers};

const COMPONENT: &str = "control-plane";

/// The single job a pass is (WP-28.2).
pub const JOB: &str = "objects/inventory";

/// How often the store is measured. Not configurable on purpose: it is cheap,
/// and a knob whose only effect is the freshness of a gauge is a knob nobody
/// should have to reason about.
const EVERY: Duration = Duration::from_secs(60);

/// Objects every ledger of this control plane holds. Totals only: a ledger's or a zone's own
/// size would be a series per tenant, which P10 forbids; per-ledger figures are an authorized
/// question for the catalog, not a label.
pub const STORE_OBJECTS: Metric = Metric::gauge(
    "permguard_store_objects",
    "Objects every ledger of this control plane holds.",
);

/// The whole deployment, in bytes.
pub const STORE_BYTES: Metric = Metric::gauge(
    "permguard_store_bytes",
    "Bytes every ledger of this control plane occupies on disk.",
);

/// How long a measurement took, so a store that has grown past this design
/// says so rather than quietly slowing something down.
pub const WALK_SECONDS: Metric = Metric::histogram(
    "permguard_inventory_walk_seconds",
    "How long measuring the whole store took.",
    SECONDS,
);

/// The service the plane mounts.
pub struct InventoryService {
    /// The stores this plane composed: what it measures is what it serves.
    ledgers: crate::plane::ComposedStores,
    every: Duration,
    running: Mutex<Option<Running>>,
}

struct Running {
    task: JoinHandle<()>,
    stop: watch::Sender<bool>,
}

impl InventoryService {
    /// The service, on its ordinary cadence.
    pub fn new(ledgers: crate::plane::ComposedStores) -> Self {
        Self {
            ledgers,
            every: EVERY,
            running: Mutex::new(None),
        }
    }

    /// A faster cadence, for a test that cannot wait a minute.
    #[cfg(test)]
    pub fn every(mut self, every: Duration) -> Self {
        self.every = every;

        self
    }
}

impl PlaneTask for InventoryService {
    fn name(&self) -> &'static str {
        "inventory"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some(catalog) = context.catalog().cloned() else {
                debug!(
                    event.name = "inventory.disabled",
                    component = COMPONENT,
                    "no catalog is composed: there is nothing to measure"
                );

                return Ok(());
            };
            let Some(ledgers) = self.ledgers.under(context).map(|stores| stores.ledgers) else {
                debug!(
                    event.name = "inventory.disabled",
                    component = COMPONENT,
                    "this plane keeps no data: there is nothing to measure"
                );
                return Ok(());
            };
            // What the space holds, by tenant, for the Host's Inventory report: measured by
            // whichever instance reports, at most at the report's pace.
            if let (Some(holdings), Some(plane_id)) = (
                context.extension::<permguard_host::inventory::SpaceHoldings>(),
                crate::handles::registration(context)
                    .and_then(|held| held.space().map(|space| *space.plane_id().as_bytes())),
            ) {
                holdings.publish(
                    plane_id,
                    Arc::new(permguard_host::inventory::Measured::new(
                        Box::new(TenantHoldings {
                            catalog: Arc::clone(&catalog),
                            ledgers: Arc::clone(&ledgers),
                        }),
                        context.config().inventory_report_interval(),
                    )),
                );
            }
            let metrics = context.metrics().clone();
            let every = self.every;

            // One instance measures an interval, a walk of every store being what it costs: the
            // job's lease (WP-28.2). The gauges are that instance's.
            let jobs = context
                .extension::<permguard_host::jobs::Jobs>()
                .map_or_else(permguard_host::jobs::Jobs::on_volume, |jobs| {
                    permguard_host::jobs::Jobs::clone(&jobs)
                });
            // Once at start, so a plane that has just come up already reports
            // what it holds rather than waiting out the first interval.
            jobs.run(JOB, every, &mut || {
                measure(&catalog, ledgers.as_ref(), &metrics);
                true
            });

            let (stop, mut stopped) = watch::channel(false);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(every) => {
                            let catalog = Arc::clone(&catalog);
                            let ledgers = Arc::clone(&ledgers);
                            let metrics = metrics.clone();
                            let jobs = jobs.clone();
                            // A directory walk is blocking work; it does not
                            // belong on a runtime thread that answers requests.
                            let _ = tokio::task::spawn_blocking(move || {
                                jobs.run(JOB, every, &mut || {
                                    measure(&catalog, ledgers.as_ref(), &metrics);
                                    true
                                });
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
                .map_err(|_| anyhow!("the inventory service lock is poisoned"))? =
                Some(Running { task, stop });

            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        let running = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the inventory service lock is poisoned"))),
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

/// What the zones of the catalog hold, by tenant: each tenant's zones, the bytes their ledgers
/// hold and how many objects. A zone whose ledgers cannot be listed counts for nothing this round.
fn by_tenant(
    catalog: &dyn Catalog,
    stores: &dyn Ledgers,
) -> Result<BTreeMap<String, (permguard_host::inventory::TenantHeld, u64)>, String> {
    let zones = catalog.all_zones().map_err(|error| error.to_string())?;
    let mut held: BTreeMap<String, (permguard_host::inventory::TenantHeld, u64)> = BTreeMap::new();
    for zone in &zones {
        let tenant = held.entry(zone.tenant.to_string()).or_default();
        tenant.0.zones.insert(zone.id.clone());
        let ledgers = match catalog.list_ledgers(zone.tenant, &Selector::Id(zone.id.clone())) {
            Ok(ledgers) => ledgers,
            Err(error) => {
                warn!(
                    event.name = "inventory.zone_failed",
                    component = COMPONENT,
                    zone = zone.id.as_str(),
                    error = %error,
                    "a zone's ledgers could not be listed"
                );
                continue;
            }
        };
        for ledger in &ledgers {
            let objects = held_by(stores.ledger(zone.tenant, &zone.id, &ledger.id).as_ref());
            tenant.0.bytes += objects.bytes;
            tenant.1 += objects.objects;
        }
    }
    Ok(held)
}

/// What this Control Plane's space holds, by tenant, for its Host's Inventory report: the tenants
/// of the zones its catalog holds, with their zones and the bytes their ledgers hold at rest.
pub struct TenantHoldings {
    pub catalog: Arc<dyn Catalog>,
    pub ledgers: Arc<dyn Ledgers>,
}

impl permguard_host::inventory::Holdings for TenantHoldings {
    fn by_tenant(&self) -> Result<BTreeMap<String, permguard_host::inventory::TenantHeld>, String> {
        Ok(by_tenant(self.catalog.as_ref(), self.ledgers.as_ref())?
            .into_iter()
            .map(|(tenant, (held, _))| (tenant, held))
            .collect())
    }
}

/// One pass: every zone, every ledger, published as gauges.
fn measure(catalog: &Arc<dyn Catalog>, stores: &dyn Ledgers, metrics: &Metrics) {
    let started = Instant::now();
    let held = match by_tenant(catalog.as_ref(), stores) {
        Ok(held) => held,
        Err(error) => {
            warn!(
                event.name = "inventory.failed",
                component = COMPONENT,
                error = %error,
                "the catalog could not be listed: what this plane holds is not reported this round"
            );

            return;
        }
    };
    let total: u64 = held.values().map(|(tenant, _)| tenant.bytes).sum();
    let objects: u64 = held.values().map(|(_, objects)| objects).sum();
    let zones: usize = held.values().map(|(tenant, _)| tenant.zones.len()).sum();

    metrics.set(&STORE_BYTES, &[], total as f64);
    metrics.set(&STORE_OBJECTS, &[], objects as f64);
    metrics.observe(&WALK_SECONDS, &[], started.elapsed().as_secs_f64());
    debug!(
        event.name = "inventory.measured",
        component = COMPONENT,
        zones,
        bytes = total,
        "what this plane holds was measured"
    );
}

/// What one ledger's directory holds.
#[derive(Debug, Default, PartialEq, Eq)]
struct Held {
    bytes: u64,
    objects: u64,
}

/// What one ledger's store holds. Nothing is read: the store answers each object's size at rest.
/// A ledger that cannot be listed counts for nothing this round.
fn held_by(ledger: &dyn LedgerStore) -> Held {
    let objects = ledger.list_objects().unwrap_or_default();
    Held {
        bytes: objects.iter().map(|object| object.bytes).sum(),
        objects: objects.len() as u64,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::store::FileObjectStore;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-inventory-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");

        dir
    }

    #[test]
    fn a_ledger_that_is_not_there_holds_nothing() {
        assert_eq!(
            held_by(&FileObjectStore::new("/nonexistent/ledger")),
            Held::default()
        );
    }

    #[test]
    fn what_is_on_disk_is_what_is_counted() {
        let ledger = scratch("counted");
        let fan = ledger.join("objects").join("ab");
        std::fs::create_dir_all(&fan).expect("the fanout exists");
        std::fs::write(fan.join("c".repeat(62)), b"twelve bytes").expect("an object");
        std::fs::write(fan.join("d".repeat(62)), b"four").expect("another");
        // A directory inside the fanout is not an object.
        std::fs::create_dir_all(fan.join("nested")).expect("a directory");
        // Nor is a temporary a write left behind.
        std::fs::write(fan.join(".tmp-0123456789abcdef"), b"partial").expect("a temporary");

        assert_eq!(
            held_by(&FileObjectStore::new(&ledger)),
            Held {
                bytes: 16,
                objects: 2
            }
        );
    }
}
