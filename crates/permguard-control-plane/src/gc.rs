// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Reclaiming what nothing references.
//!
//! # The leak this closes
//!
//! A content-addressed store only ever adds. A push uploads its objects first
//! and commits second, so between the two they are legitimately unreachable —
//! and if the commit never comes (a connection lost, a conflict nobody
//! retried, a client that crashed) they stay unreachable forever. The same is
//! true of a history that moved: the objects only the abandoned side of it
//! reached are dead the moment the ref does not name them.
//!
//! Nothing else in this server ever deletes an object, so without this the
//! disk of every long-lived deployment climbs in one direction.
//!
//! # The rule, and why it is safe
//!
//! ```text
//! keep  =  reachable from ANY ref or kept root   ∪   pinned by a kept transfer session   ∪   younger than the grace period
//!       ∪  everything of a ledger a hold keeps
//! ```
//!
//! A hold (WP-7.3c) names a ledger, or a zone and so every ledger of it, and keeps all it holds,
//! unreachable objects included, until it expires or is released. The holds are read once per
//! pass, before any ledger: holds that cannot be read sweep nothing that pass.
//!
//! Reachability is computed from **every ref of the ledger**, not the default
//! one, walking commits to their predecessors, their manifest and their tree,
//! and trees to their entries. Everything else is a candidate — and a
//! candidate is only removed once it is **older than `storage.gc.grace`**,
//! which keeps an object a crash left behind safe for a while. What keeps a
//! push in flight safe is its transfer session (WP-7.12): every object its
//! closure declared is pinned while the session is open, and for the grace
//! after it ends, however long the push takes. An open session past its expiry
//! is closed first, and a pull session pins what its negotiation answered
//! missing until it expires. The server refuses a grace period shorter than any
//! write lasts.
//!
//! Two more properties this relies on, both already true of the store:
//! objects are **immutable and content-addressed**, so an object removed by
//! mistake can be re-uploaded byte-identically by any client that has it; and
//! ref updates are atomic, so a sweep either sees a ref before or after a
//! commit, never halfway.
//!
//! # A pass is bounded, and checked again before it deletes
//!
//! A pass removes at most `storage.gc.max_removals` objects (WP-7.11): one that reaches the bound
//! stops in the ledger it was sweeping, and the next pass starts there, the ledgers in the
//! catalog's order, wrapping around. The cursor lives in memory: a restart starts over, which only
//! sweeps again what is still unreachable and old; a ledger deleted meanwhile sends it back to the
//! first. A ledger that yields the bound's worth every pass keeps the cursor: the bound is sized
//! so it does not. Under each ledger's transfer lock, after its pins are read and its refs walked
//! and before anything of it is removed, the holds are read again: a hold added since the pass
//! began keeps the ledger whole.
//!
//! # What it never does
//!
//! It never reads an object to decide its fate — only the reachability walk
//! decodes, and only what a ref reaches. It never removes a ref, a signature
//! or anything outside the object fanout: the paths it touches are built from
//! digests it just listed. And it never runs on the request path.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::catalog::Catalog;
use anyhow::{Result, anyhow};
use permguard_core::catalog::Selector;
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_core::metrics::{Metric, SECONDS};
use permguard_core::{BoxFuture, Metrics, PlaneContext, PlaneTask, Subject, ready};
use permguard_objects::digest::Digest;
use permguard_objects::object::{self, Object};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::store::{LedgerStore, Ledgers};

const COMPONENT: &str = "control-plane";

/// The single job a pass is (WP-28.2).
pub const JOB: &str = "objects/collection";

/// Objects removed, by zone and ledger.
pub const REMOVED: Metric = Metric::counter(
    "permguard_gc_objects_removed_total",
    "Objects removed because nothing referenced them.",
);

/// Bytes reclaimed.
pub const RECLAIMED: Metric = Metric::counter(
    "permguard_gc_bytes_reclaimed_total",
    "Bytes reclaimed by removing unreferenced objects.",
);

/// Objects that are unreachable and still inside the grace period — the ones
/// a sweep deliberately left alone. A number that keeps climbing is a client
/// abandoning pushes.
pub const RETAINED: Metric = Metric::gauge(
    "permguard_gc_objects_retained",
    "Unreachable objects held back because they are younger than the grace period.",
);

/// Sweeps, by outcome: `ok`, `partial` (a ledger could not be swept).
pub const SWEEPS: Metric = Metric::counter(
    "permguard_gc_sweeps_total",
    "Garbage-collection sweeps, by outcome.",
);

/// How long a whole sweep took.
pub const SWEEP_SECONDS: Metric = Metric::histogram(
    "permguard_gc_sweep_seconds",
    "How long a garbage-collection sweep took.",
    SECONDS,
);

/// The service the control plane mounts.
pub struct GcService {
    /// The ledgers this plane composed, the ones a push goes through.
    ledgers: crate::plane::ComposedStores,
    /// A cadence override, for a test that cannot wait six hours.
    every: Option<Duration>,
    running: Mutex<Option<Running>>,
}

struct Running {
    task: JoinHandle<()>,
    stop: watch::Sender<bool>,
}

impl GcService {
    /// The service; what it does comes from the configuration.
    pub fn new(ledgers: crate::plane::ComposedStores) -> Self {
        Self {
            ledgers,
            every: None,
            running: Mutex::new(None),
        }
    }

    /// Runs on a fixed cadence regardless of configuration — what a test asks
    /// for.
    #[cfg(test)]
    pub fn every(mut self, every: Duration) -> Self {
        self.every = Some(every);

        self
    }
}

impl PlaneTask for GcService {
    fn name(&self) -> &'static str {
        "gc"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let config = context.config();
            if !config.gc_enabled() {
                info!(
                    event.name = "gc.disabled",
                    component = COMPONENT,
                    "unreferenced objects are kept: this store only grows"
                );

                return Ok(());
            }
            let Some(catalog) = crate::plane::catalog(context) else {
                debug!(
                    event.name = "gc.disabled",
                    component = COMPONENT,
                    "no catalog is composed: there is nothing to sweep"
                );

                return Ok(());
            };

            let Some(stores) = self.ledgers.under(context) else {
                debug!(
                    event.name = "gc.disabled",
                    component = COMPONENT,
                    "this plane keeps no data: there is nothing to sweep"
                );
                return Ok(());
            };
            let sweep = Sweep {
                catalog,
                ledgers: stores.ledgers,
                archives: Some(stores.archives),
                grace: config.gc_grace(),
                metrics: context.metrics().clone(),
                recorder: crate::handles::audit(context),
                holds: crate::handles::holds(context),
                max_removals: usize::try_from(config.gc_max_removals()).unwrap_or(usize::MAX),
                cursor: Arc::new(Mutex::new(None)),
                serial: Arc::new(Mutex::new(())),
            };
            // The operator's plan and run on the Operations API, over this very sweep (WP-7.11b). A
            // store whose collection is switched off keeps every object, an operator's run
            // included: the job is not provided then.
            if let Some(registration) = crate::handles::registration(context) {
                let job = Arc::new(ObjectsJob {
                    sweep: sweep.clone(),
                    runtime: tokio::runtime::Handle::try_current().ok(),
                });
                if let Err(error) = registration.provide_gc_job(permguard_host::gc::OBJECTS, job) {
                    warn!(
                        event.name = "gc.job_unprovided",
                        component = COMPONENT,
                        error = %error,
                        "the operator's object sweep is not served by this plane"
                    );
                }
            }
            let every = self.every.unwrap_or_else(|| config.gc_interval());
            info!(
                event.name = "gc.following",
                component = COMPONENT,
                interval.seconds = every.as_secs(),
                grace.seconds = sweep.grace.as_secs(),
                "unreferenced objects older than the grace period will be reclaimed"
            );

            // One instance collects the ledgers an interval: the job's lease (WP-28.2).
            let jobs = context
                .extension::<permguard_host::jobs::Jobs>()
                .map_or_else(permguard_host::jobs::Jobs::on_volume, |jobs| {
                    permguard_host::jobs::Jobs::clone(&jobs)
                });
            let (stop, mut stopped) = watch::channel(false);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        // The first sweep is one interval away, not at start:
                        // a plane that has just come up is the worst moment to
                        // spend a directory walk, and nothing is urgent here.
                        _ = tokio::time::sleep(every) => {
                            let (sweep, jobs) = (sweep.clone(), jobs.clone());
                            let outcome = tokio::task::spawn_blocking(move || {
                                let mut outcome = None;
                                jobs.run(JOB, every, &mut || {
                                    outcome = Some(sweep.run());
                                    true
                                });
                                (sweep, outcome)
                            })
                            .await;
                            if let Ok((sweep, Some(outcome))) = outcome {
                                sweep.report(&outcome).await;
                            }
                        }
                        _ = stopped.changed() => break,
                    }
                }
            });

            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the gc service lock is poisoned"))? =
                Some(Running { task, stop });

            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        let running = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the gc service lock is poisoned"))),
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

/// Everything one sweep needs, resolved once.
#[derive(Clone)]
struct Sweep {
    catalog: Arc<dyn Catalog>,
    /// The ledgers' stores, the ones every push goes through: a sweep and a push meet in a
    /// ledger's holds.
    ledgers: Arc<dyn Ledgers>,
    /// The zones' archives: the bytes a keeping that stopped left are the background pass's to
    /// remove too (WP-28.2).
    archives: Option<Arc<dyn crate::catalog::archives::ArchiveStore>>,
    grace: Duration,
    metrics: Metrics,
    recorder: Option<crate::handles::Audit>,
    /// The Host's holds (WP-7.3c): `Ok(None)` without a Host; an error when a Host registered the
    /// plane and handed it none, which sweeps nothing (after the review).
    holds: std::result::Result<Option<Arc<dyn permguard_host::holds::HoldStore>>, ()>,
    /// The most objects one pass removes (WP-7.11).
    max_removals: usize,
    /// The zone and the ledger the last pass stopped in at its bound: where the next starts.
    cursor: Arc<Mutex<Option<(ZoneId, LedgerId)>>>,
    /// Held by every pass that removes: the background pass and an operator's run never
    /// interleave (WP-7.11b).
    serial: Arc<Mutex<()>>,
}

/// What a pass covers: every ledger, a zone's, or one (WP-7.11b).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Scope {
    All,
    Zone(ZoneId),
    Ledger(ZoneId, LedgerId),
}

impl Scope {
    /// The scope an operator's plan names: this Plane, or a zone or a ledger of it. A resource
    /// names a zone and a ledger by text: one that is no id is one the catalog does not hold.
    fn of(resource: &permguard_core::authz::Resource) -> std::result::Result<Self, String> {
        use permguard_core::authz::Resource;
        match resource {
            Resource::Plane { plane } if plane == crate::PLANE => Ok(Self::All),
            Resource::Zone {
                plane,
                tenant,
                zone_id,
            } if plane == crate::PLANE => ZoneId::parse(zone_id)
                .map(Self::Zone)
                .ok_or_else(|| no_zone(*tenant, zone_id)),
            Resource::Ledger {
                plane,
                tenant,
                zone_id,
                ledger_id,
            } if plane == crate::PLANE => {
                let zone = ZoneId::parse(zone_id).ok_or_else(|| no_zone(*tenant, zone_id))?;
                let ledger = LedgerId::parse(ledger_id)
                    .ok_or_else(|| no_ledger(&format!("ledger {zone_id}/{ledger_id}")))?;
                Ok(Self::Ledger(zone, ledger))
            }
            other => Err(format!("`{other}` is not this Plane's to sweep")),
        }
    }

    fn covers_zone(&self, zone: ZoneId) -> bool {
        match self {
            Self::All => true,
            Self::Zone(of) | Self::Ledger(of, _) => *of == zone,
        }
    }

    fn covers(&self, zone: ZoneId, ledger: LedgerId) -> bool {
        match self {
            Self::Ledger(of, which) => *of == zone && *which == ledger,
            _ => self.covers_zone(zone),
        }
    }
}

/// What a pass does: the background pass and an operator's run remove, a plan only counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Sweep,
    Plan,
}

/// One ledger as a pass left it, for an operator's report.
#[derive(Debug)]
enum Left {
    Swept(Swept),
    /// A hold the pass listed keeps it whole, with this many objects.
    Held(usize),
    Skipped(String),
}

/// What one pass did, ledger by ledger.
#[derive(Debug, Default)]
struct Pass {
    outcome: Outcome,
    ledgers: Vec<(ZoneId, LedgerId, Left)>,
}

/// What a sweep did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ledgers: usize,
    pub removed: usize,
    pub reclaimed: u64,
    /// Unreachable, and left alone because they are still young.
    pub retained: usize,
    /// Temporary files of interrupted writes, removed.
    pub temporaries: usize,
    /// Ledgers that could not be swept — a store that would not list, a ref
    /// that would not read. Nothing was removed for those.
    pub skipped: usize,
    /// Ledgers a hold keeps, left whole (WP-7.3c).
    pub held: usize,
    /// The holds could not be read: nothing was swept (after the review).
    pub holds_unreadable: bool,
    /// The pass reached its removal bound in this zone's ledger: the next starts there (WP-7.11).
    pub resumes_at: Option<(ZoneId, LedgerId)>,
}

impl Outcome {
    /// How the sweep ended, in one word.
    pub fn label(&self) -> &'static str {
        if self.skipped == 0 && !self.holds_unreadable {
            "ok"
        } else {
            "partial"
        }
    }
}

impl Sweep {
    /// One background pass over every ledger of every zone.
    fn run(&self) -> Outcome {
        let outcome = self.pass(&Scope::All, Act::Sweep, false).outcome;
        self.sweep_archives();
        outcome
    }

    /// Removes the archives' bytes no record names, past the grace, zone by zone.
    fn sweep_archives(&self) {
        let Some(archives) = &self.archives else {
            return;
        };
        let zones = match self.catalog.all_zones() {
            Ok(zones) => zones,
            Err(error) => {
                warn!(
                    event.name = "gc.archives_unswept",
                    component = COMPONENT,
                    error = %error,
                    "the zones could not be listed: no archive's bytes are swept this round"
                );
                return;
            }
        };
        for zone in zones {
            match archives.sweep_unnamed(zone.tenant, zone.id, self.grace) {
                Ok(0) => {}
                Ok(removed) => info!(
                    event.name = "gc.archives_swept",
                    component = COMPONENT,
                    removed,
                    "bytes a keeping of an archive left without its record were removed"
                ),
                Err(error) => warn!(
                    event.name = "gc.archives_unswept",
                    component = COMPONENT,
                    error = %error,
                    "a zone's archives could not be swept: the next round tries again"
                ),
            }
        }
    }

    /// One pass over the ledgers `scope` covers. `listing` keeps, for an operator's report, what
    /// each ledger was left as.
    fn pass(&self, scope: &Scope, act: Act, listing: bool) -> Pass {
        let _serial = (act == Act::Sweep).then(|| {
            self.serial
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let started = Instant::now();
        let mut pass = Pass::default();
        let outcome = &mut pass.outcome;
        let now = permguard_core::time::unix_now();
        // The holds first, once: a pass that cannot know what is held removes nothing.
        let listed = match &self.holds {
            Ok(None) => Ok(Vec::new()),
            Ok(Some(store)) => store.list().map_err(|error| error.to_string()),
            Err(()) => Err("the Host handed this plane no holds".to_owned()),
        };
        let holds = match listed {
            Ok(holds) => holds,
            Err(error) => {
                warn!(
                    event.name = "gc.holds_unreadable",
                    component = COMPONENT,
                    error = %error,
                    "the holds could not be read: nothing is swept this round"
                );
                outcome.holds_unreadable = true;

                return pass;
            }
        };
        for hold in &holds {
            if hold.status(now) == permguard_host::holds::Status::ReviewDue {
                warn!(
                    event.name = "gc.hold_review_due",
                    component = COMPONENT,
                    hold = hold.id.as_str(),
                    "a hold is past its review date: it still keeps what it names"
                );
            }
        }
        let zones = match self.catalog.all_zones() {
            Ok(zones) => zones,
            Err(error) => {
                warn!(
                    event.name = "gc.failed",
                    component = COMPONENT,
                    error = %error,
                    "the catalog could not be listed: nothing is swept this round"
                );
                outcome.skipped += 1;

                return pass;
            }
        };

        let mut listed = std::collections::BTreeSet::new();
        let mut order: Vec<(permguard_core::identifier::Tenant, ZoneId, LedgerId)> = Vec::new();
        for zone in zones.iter().filter(|zone| scope.covers_zone(zone.id)) {
            let ledgers = match self
                .catalog
                .list_ledgers(zone.tenant, &Selector::Id(zone.id))
            {
                Ok(ledgers) => ledgers,
                Err(error) => {
                    warn!(
                        event.name = "gc.zone_failed",
                        component = COMPONENT,
                        zone = %zone.id,
                        error = %error,
                        "a zone's ledgers could not be listed"
                    );
                    outcome.skipped += 1;
                    continue;
                }
            };
            for ledger in ledgers
                .iter()
                .filter(|ledger| scope.covers(zone.id, ledger.id))
            {
                listed.insert(format!("{}/{}", zone.id, ledger.id));
                order.push((zone.tenant, zone.id, ledger.id));
            }
        }
        // Where the last whole pass stopped at its bound, wrapping around: every ledger gets its
        // turn. A plan and a scoped run neither read nor move it.
        let cursored = *scope == Scope::All && act == Act::Sweep;
        if cursored {
            let start = self
                .cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .and_then(|key| {
                    order
                        .iter()
                        .position(|(_, zone, ledger)| (*zone, *ledger) == key)
                })
                .unwrap_or(0);
            order.rotate_left(start);
        }
        // A plan counts every candidate: the bound is a run's.
        let mut budget = match act {
            Act::Sweep => self.max_removals,
            Act::Plan => usize::MAX,
        };
        for (tenant, zone, ledger) in order {
            let outcome = &mut pass.outcome;
            outcome.ledgers += 1;
            let store = self.ledgers.ledger(tenant, zone, ledger);
            let store = store.as_ref();
            if holds.iter().any(|hold| hold.keeps(zone, ledger, now)) {
                outcome.held += 1;
                if listing {
                    let left = match store.list_objects() {
                        Ok(objects) => Left::Held(objects.len()),
                        Err(error) => Left::Skipped(error.to_string()),
                    };
                    pass.ledgers.push((zone, ledger, left));
                }
                continue;
            }
            match self.sweep_ledger_as(store, zone, ledger, &mut budget, act) {
                Ok(swept) => {
                    outcome.removed += swept.removed;
                    outcome.reclaimed += swept.reclaimed;
                    outcome.retained += swept.retained;
                    outcome.temporaries += swept.temporaries;
                    if swept.held {
                        outcome.held += 1;
                    }
                    let exhausted = swept.exhausted;
                    if listing {
                        pass.ledgers.push((zone, ledger, Left::Swept(swept)));
                    }
                    if exhausted {
                        let key = (zone, ledger);
                        if cursored {
                            *self
                                .cursor
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
                        }
                        pass.outcome.resumes_at = Some(key);
                        break;
                    }
                }
                Err(error) => {
                    if listing {
                        pass.ledgers
                            .push((zone, ledger, Left::Skipped(error.to_string())));
                    }
                    let outcome = &mut pass.outcome;
                    outcome.skipped += 1;
                    // A sweep stopped after it removed objects is not a ledger left as it was: what
                    // it removed is counted, and said (BUG-0486).
                    match error.downcast_ref::<StoppedPartWay>() {
                        Some(stopped) => {
                            outcome.removed += stopped.swept.removed;
                            outcome.reclaimed += stopped.swept.reclaimed;
                            outcome.temporaries += stopped.swept.temporaries;
                            warn!(
                                event.name = "gc.ledger_failed",
                                component = COMPONENT,
                                zone = %zone,
                                ledger = %ledger,
                                removed = stopped.swept.removed,
                                bytes = stopped.swept.reclaimed,
                                error = %error,
                                "the collection of this ledger stopped part way: what it removed \
                                 is counted, and the next pass decides again"
                            );
                        }
                        None => warn!(
                            event.name = "gc.ledger_failed",
                            component = COMPONENT,
                            zone = %zone,
                            ledger = %ledger,
                            error = %error,
                            "this ledger was left exactly as it was"
                        ),
                    }
                }
            }
        }

        // A plan leaves the metrics as they were.
        if act == Act::Plan {
            return pass;
        }
        let outcome = &pass.outcome;
        // A ledger the catalog no longer lists stops counting toward what is retained. Only after a
        // listing that reached every zone and a whole pass that reached every ledger: neither a zone
        // that could not be listed, a pass cut at its bound nor a scoped run is evidence that a
        // ledger is gone.
        if *scope == Scope::All && outcome.skipped == 0 && outcome.resumes_at.is_none() {
            self.metrics
                .retain_aggregated(&RETAINED, permguard_core::Aggregate::Sum, |resource| {
                    listed.contains(resource)
                });
        }

        self.metrics.count(
            &SWEEPS,
            &[(permguard_core::metrics::labels::OUTCOME, outcome.label())],
        );
        self.metrics
            .observe(&SWEEP_SECONDS, &[], started.elapsed().as_secs_f64());

        pass
    }

    /// One ledger, with what a service adds around the sweep: labels, metrics
    /// and a line in the log.
    /// `zone` and `ledger` are ids: they key the retained-objects aggregate and name the ledger in the
    /// log, where a name would be a tenant identifier.
    #[cfg(test)]
    fn sweep_ledger(
        &self,
        store: &dyn LedgerStore,
        zone: ZoneId,
        ledger: LedgerId,
        budget: &mut usize,
    ) -> Result<Swept> {
        self.sweep_ledger_as(store, zone, ledger, budget, Act::Sweep)
    }

    /// [`Self::sweep_ledger`] as `act` does it: a plan removes nothing and leaves the metrics.
    fn sweep_ledger_as(
        &self,
        store: &dyn LedgerStore,
        zone: ZoneId,
        ledger: LedgerId,
        budget: &mut usize,
        act: Act,
    ) -> Result<Swept> {
        // The holds read again under the ledger's lock, right before its removals (WP-7.11).
        let held_now = || -> Result<bool> {
            let now = permguard_core::time::unix_now();
            match &self.holds {
                Ok(None) => Ok(false),
                Ok(Some(holds)) => holds
                    .keeps(zone, ledger, now)
                    .map_err(|error| anyhow!("{error}")),
                Err(()) => Err(anyhow!("the Host handed this plane no holds")),
            }
        };
        let swept = match sweep_within(
            store,
            &format!("{zone}/{ledger}"),
            self.grace,
            budget,
            &held_now,
            act == Act::Plan,
        ) {
            Ok(swept) => swept,
            Err(error) => {
                if let Some(stopped) = error.downcast_ref::<StoppedPartWay>() {
                    self.count_removed(zone, ledger, &stopped.swept);
                }
                return Err(error);
            }
        };
        if act == Act::Plan {
            return Ok(swept);
        }

        self.count_removed(zone, ledger, &swept);
        self.metrics.set_aggregated(
            &RETAINED,
            permguard_core::Aggregate::Sum,
            &format!("{zone}/{ledger}"),
            swept.retained as f64,
        );

        Ok(swept)
    }

    /// The removal metrics and log line of one ledger's sweep, whole or stopped part way.
    fn count_removed(&self, zone: ZoneId, ledger: LedgerId, swept: &Swept) {
        if swept.removed == 0 {
            return;
        }
        self.metrics.add(&REMOVED, &[], swept.removed as f64);
        self.metrics.add(&RECLAIMED, &[], swept.reclaimed as f64);
        info!(
            event.name = "gc.ledger_swept",
            component = COMPONENT,
            zone = %zone,
            ledger = %ledger,
            removed = swept.removed,
            bytes = swept.reclaimed,
            "unreferenced objects were reclaimed"
        );
    }

    /// Puts the sweep on the trail.
    ///
    /// Recorded whether or not anything was removed: "nothing was deleted at
    /// 03:00" is what lets an auditor account for a store's contents over
    /// time, and a trail that only carried deletions could not.
    async fn report(&self, outcome: &Outcome) {
        self.report_run(outcome, None).await;
    }

    /// [`Self::report`], naming the operator's plan a run spent and the scope it swept
    /// (WP-7.11b).
    async fn report_run(&self, outcome: &Outcome, run: Option<(&str, &Scope)>) {
        info!(
            event.name = "gc.sweep",
            component = COMPONENT,
            outcome = outcome.label(),
            ledgers = outcome.ledgers,
            removed = outcome.removed,
            bytes = outcome.reclaimed,
            retained = outcome.retained,
            temporaries = outcome.temporaries,
            skipped = outcome.skipped,
            held = outcome.held,
            holds_unreadable = outcome.holds_unreadable,
            "a garbage-collection sweep finished"
        );
        let Some(recorder) = &self.recorder else {
            return;
        };
        let target = match run {
            Some((plan_id, scope)) => format!(
                "{}; the run of plan {plan_id} on {}",
                trail_target(outcome),
                scope_label(scope)
            ),
            None => trail_target(outcome),
        };
        if let Err(error) = recorder
            .record_on("store.swept", Subject::System(COMPONENT), &target)
            .await
        {
            warn!(
                event.name = "gc.audit_failed",
                component = COMPONENT,
                error = %error,
                "objects were reclaimed and the audit record was not written"
            );
        }
    }
}

/// What an operator is told of a zone the catalog does not hold in `tenant`.
fn no_zone(tenant: permguard_core::identifier::Tenant, zone: &str) -> String {
    format!("the catalog holds no zone {zone} of the tenant `{tenant}`")
}

/// What an operator is told of a scope, as [`scope_label`] names it, that holds no ledger.
fn no_ledger(scope: &str) -> String {
    format!(
        "the catalog holds no ledger of {scope}: no zone or ledger has that id, or it holds none \
         (`permguard zones list` prints the ids)"
    )
}

/// The scope a run swept, as its record names it.
fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::All => "every ledger".to_owned(),
        Scope::Zone(zone) => format!("zone {zone}"),
        Scope::Ledger(zone, ledger) => format!("ledger {zone}/{ledger}"),
    }
}

/// The operator's object sweep the Operations API plans and runs (WP-7.11b): the background pass's
/// sweep, scoped, serialized with it and within its bound.
struct ObjectsJob {
    sweep: Sweep,
    /// The runtime a run's `store.swept` record is written on, without waiting for it: a job is
    /// called on a blocking thread, which never blocks on a runtime (after the review).
    runtime: Option<tokio::runtime::Handle>,
}

impl ObjectsJob {
    /// `pass` over `scope`, refused when a zone or ledger scope names nothing of the catalog.
    fn passed(
        &self,
        scope: &Scope,
        act: Act,
    ) -> std::result::Result<Pass, permguard_host::gc::GcError> {
        let pass = self.sweep.pass(scope, act, true);
        let outcome = &pass.outcome;
        if *scope != Scope::All
            && outcome.ledgers == 0
            && outcome.skipped == 0
            && !outcome.holds_unreadable
        {
            // An id that names no zone or ledger reads the same as one holding none: both are
            // said, so the answer is never taken for an empty zone the operator named by name
            // (BUG-0297).
            return Err(permguard_host::gc::GcError::NotFound(no_ledger(
                &scope_label(scope),
            )));
        }
        Ok(pass)
    }
}

impl ObjectsJob {
    /// The pass's scope `resource` names, refused when it names a zone of another tenant than
    /// the zone's own: the operator's right was asked on that tenant's resource.
    fn scoped(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> std::result::Result<Scope, permguard_host::gc::GcError> {
        // The zone first: a ledger of a zone the tenant does not hold is answered as the zone is.
        if resource.plane_id() == Some(crate::PLANE)
            && let (Some(tenant), Some(zone)) = (resource.tenant(), resource.zone_id())
        {
            let held = ZoneId::parse(zone).is_some_and(|zone| {
                self.sweep
                    .catalog
                    .get_zone(tenant, &Selector::Id(zone))
                    .is_ok()
            });
            if !held {
                return Err(permguard_host::gc::GcError::NotFound(no_zone(tenant, zone)));
            }
        }
        Scope::of(resource).map_err(permguard_host::gc::GcError::NotFound)
    }
}

impl permguard_host::gc::GcJob for ObjectsJob {
    fn plan(
        &self,
        scope: &permguard_core::authz::Resource,
    ) -> std::result::Result<
        permguard_host_core::operations::host::Report,
        permguard_host::gc::GcError,
    > {
        let scope = self.scoped(scope)?;
        Ok(report_of(
            &self.passed(&scope, Act::Plan)?,
            self.sweep.catalog.as_ref(),
        ))
    }

    fn run(
        &self,
        scope: &permguard_core::authz::Resource,
        plan_id: &str,
    ) -> std::result::Result<
        permguard_host_core::operations::host::Report,
        permguard_host::gc::GcError,
    > {
        let scope = self.scoped(scope)?;
        let pass = self.passed(&scope, Act::Sweep)?;
        // Recorded like the background pass, whatever it removed; the Host records the run too.
        match &self.runtime {
            Some(runtime) => {
                let sweep = self.sweep.clone();
                let outcome = pass.outcome.clone();
                let plan_id = plan_id.to_owned();
                let recorded = scope.clone();
                runtime.spawn(async move {
                    sweep
                        .report_run(&outcome, Some((&plan_id, &recorded)))
                        .await;
                });
            }
            None => warn!(
                event.name = "gc.audit_failed",
                component = COMPONENT,
                "an operator's sweep ran without a runtime to record it on"
            ),
        }
        Ok(report_of(&pass, self.sweep.catalog.as_ref()))
    }
}

/// What an operator is answered of `pass`: every ledger it left, what it removed or would, what
/// it kept and why.
fn report_of(pass: &Pass, catalog: &dyn Catalog) -> permguard_host_core::operations::host::Report {
    use permguard_host::gc::MAX_ENTRIES;
    use permguard_host_core::operations::host::{Entry, Kept, Report};
    let kept = |reasons: &[(&str, usize)]| -> Vec<Kept> {
        reasons
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(reason, count)| Kept {
                reason: (*reason).to_owned(),
                count: *count as u64,
            })
            .collect()
    };
    // Each ledger named under its zone's tenant; a zone the catalog no longer lists is named
    // by the Plane alone.
    let tenants: std::collections::BTreeMap<ZoneId, permguard_core::identifier::Tenant> = catalog
        .all_zones()
        .unwrap_or_default()
        .into_iter()
        .map(|zone| (zone.id, zone.tenant))
        .collect();
    let resource = |zone: ZoneId, ledger: LedgerId| match tenants.get(&zone) {
        Some(tenant) => crate::catalog::ledger_resource(*tenant, zone, ledger).to_string(),
        None => crate::catalog::plane_resource().to_string(),
    };
    let mut report = Report {
        resumes_at: pass
            .outcome
            .resumes_at
            .map(|(zone, ledger)| resource(zone, ledger)),
        ..Report::default()
    };
    if pass.outcome.holds_unreadable {
        report
            .skipped
            .push("every ledger: the holds could not be read, nothing was swept".to_owned());
    }
    for (zone, ledger, left) in &pass.ledgers {
        let (zone, ledger) = (*zone, *ledger);
        let entry = match left {
            Left::Skipped(error) => {
                report
                    .skipped
                    .push(format!("{}: {error}", resource(zone, ledger)));
                continue;
            }
            Left::Held(objects) => Entry {
                resource: resource(zone, ledger),
                kept: kept(&[("held", *objects)]),
                ..Entry::default()
            },
            Left::Swept(swept) if swept.held => Entry {
                resource: resource(zone, ledger),
                kept: kept(&[("held", swept.held_objects)]),
                ..Entry::default()
            },
            Left::Swept(swept) => Entry {
                resource: resource(zone, ledger),
                candidates: swept.candidates as u64,
                candidate_bytes: swept.candidate_bytes,
                removed: swept.removed as u64,
                removed_bytes: swept.reclaimed,
                kept: kept(&[
                    ("reachable", swept.reached),
                    ("pinned", swept.pinned),
                    ("grace", swept.retained - swept.deferred),
                    ("bound", swept.deferred),
                ]),
            },
        };
        if report.entries.len() < MAX_ENTRIES {
            report.entries.push(entry);
        } else {
            report.omitted += 1;
        }
    }
    report
}

/// What the `store.swept` record names: every count of the pass, the held ledgers included
/// (WP-7.3c).
fn trail_target(outcome: &Outcome) -> String {
    if outcome.holds_unreadable {
        return "nothing swept: the holds could not be read".to_owned();
    }
    let counts = format!(
        "{} ledgers swept, {} objects removed, {} bytes reclaimed, {} retained, {} skipped, {} held",
        outcome.ledgers,
        outcome.removed,
        outcome.reclaimed,
        outcome.retained,
        outcome.skipped,
        outcome.held
    );
    match &outcome.resumes_at {
        Some((zone, ledger)) => {
            format!("{counts}; stopped at its bound, resumes at {zone}/{ledger}")
        }
        None => counts,
    }
}

/// What one ledger's sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Objects removed.
    pub removed: usize,
    /// Bytes reclaimed by removing them.
    pub reclaimed: u64,
    /// Unreachable, and left alone because they are still young — what a push
    /// in flight looks like from here.
    pub retained: usize,
    /// Temporary files of writes a crash interrupted, removed once older than
    /// the grace period.
    pub temporaries: usize,
    /// A hold found under the ledger's lock kept it whole (WP-7.11).
    pub held: bool,
    /// The pass's removal bound was reached in this ledger: what is left goes at the next.
    pub exhausted: bool,
    /// Objects a ref reaches (WP-7.11b).
    pub reached: usize,
    /// Objects no ref reaches that a transfer session pins.
    pub pinned: usize,
    /// Objects old enough and unreachable: what a plan answers, what a run removes or leaves to
    /// the next past its bound.
    pub candidates: usize,
    pub candidate_bytes: u64,
    /// Candidates left past the bound, counted in `retained` too.
    pub deferred: usize,
    /// The objects a hold found under the lock kept, every one of the ledger's.
    pub held_objects: usize,
}

/// A sweep that stopped after removing objects, by a transfer hold lost or a removal refused:
/// what it removed, which the pass counts, and why it stopped (BUG-0486).
#[derive(Debug)]
pub struct StoppedPartWay {
    /// What the sweep did before it stopped.
    pub swept: Swept,
    /// Why it stopped.
    pub reason: String,
}

impl std::fmt::Display for StoppedPartWay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for StoppedPartWay {}

/// Sweeps one ledger's store: what its refs reach stays, the rest goes once it
/// is older than `grace`.
///
/// The unit the service is built from, and the one a test can drive: no
/// catalog, no clock but the filesystem's, no metrics. It answers what it did,
/// or refuses — a store whose closure has a hole is left exactly as it was.
pub fn sweep_once(store: &dyn LedgerStore, grace: Duration) -> Result<Swept> {
    let mut unbounded = usize::MAX;
    sweep_within(store, "", grace, &mut unbounded, &|| Ok(false), false)
}

/// [`sweep_once`], removing at most `budget` objects, and keeping the ledger whole when `held`
/// answers that a hold keeps it, asked under the ledger's transfer lock before anything is
/// removed (WP-7.11). A `plan` changes nothing: no session is closed, no temporary and no object
/// removed, every candidate counted (WP-7.11b). `ledger` names the ledger in the log, by its ids.
pub(crate) fn sweep_within(
    store: &dyn LedgerStore,
    ledger: &str,
    grace: Duration,
    budget: &mut usize,
    held: &dyn Fn() -> Result<bool>,
    plan: bool,
) -> Result<Swept> {
    // Held to the end of the sweep: a negotiation that pins an object waits until the sweep has
    // decided, so nothing it was told is present is removed after it was told.
    let transfers = store.transfers().map_err(|error| anyhow!("{error}"))?;
    sweep_under(store, &transfers, ledger, grace, budget, held, plan)
}

/// How many objects are removed between two checks that the transfer hold is still the
/// sweep's (iteration 05, C13).
const REMOVALS_PER_CHECK: usize = 64;

/// [`sweep_within`], under the ledger's transfer sessions `transfers`, already held.
fn sweep_under(
    store: &dyn LedgerStore,
    transfers: &crate::transfer::Transfers<'_>,
    ledger: &str,
    grace: Duration,
    budget: &mut usize,
    held: &dyn Fn() -> Result<bool>,
    plan: bool,
) -> Result<Swept> {
    // The transfer sessions first (WP-7.12): one past its expiry is closed before it stops
    // counting, and every session still kept pins what its transfer may touch. A session that
    // does not read stops the sweep of this ledger: what it pins is not known.
    let now = SystemTime::now();
    // A held ledger is kept whole, its transfer sessions too: asked before any is closed, and
    // asked again below, right before anything is removed (after the review).
    let kept_whole = || -> Result<Swept> {
        let objects = store.list_objects().map_err(|error| anyhow!("{error}"))?;
        Ok(Swept {
            held: true,
            held_objects: objects.len(),
            ..Swept::default()
        })
    };
    if held()? {
        return kept_whole();
    }
    let pinned = {
        let unix = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        // A plan closes nothing: a session past its expiry still pins what it pinned.
        if !plan {
            transfers
                .sweep(unix, grace)
                .map_err(|error| anyhow!("{error}"))?;
        }
        transfers.pins().map_err(|error| anyhow!("{error}"))?
    };
    let objects = store.list_objects().map_err(|error| anyhow!("{error}"))?;
    let reached = if objects.is_empty() {
        BTreeSet::new()
    } else {
        reachable(store)?
    };
    // The holds read again last, right before anything is removed: a hold added since the pass
    // began, even during the walk above, keeps the ledger whole, temporaries included (WP-7.11).
    if held()? {
        return Ok(Swept {
            held: true,
            held_objects: objects.len(),
            ..Swept::default()
        });
    }
    // A temporary is a write that never finished, unless it is younger than any write lasts: the
    // grace period that keeps a push in flight safe keeps its temporaries safe too.
    // A temporary that cannot be swept costs disk, not correctness: it never stops the
    // collection of the objects.
    let temporaries = if plan {
        0
    } else {
        match store.sweep_temporaries(grace) {
            Ok(swept) => swept,
            Err(error) => {
                warn!(
                    event.name = "gc.temporaries_not_swept",
                    component = COMPONENT,
                    ledger = ledger,
                    error = %error,
                    "the temporaries of interrupted writes could not be swept"
                );
                0
            }
        }
    };
    let mut swept = Swept {
        temporaries,
        ..Swept::default()
    };

    for object in objects {
        if reached.contains(&object.digest) {
            swept.reached += 1;
            continue;
        }
        if pinned.contains(&object.digest) {
            swept.pinned += 1;
            continue;
        }
        // Young and unreachable is what a push in flight looks like.
        let age = now
            .duration_since(object.modified)
            .unwrap_or(Duration::ZERO);
        if age < grace {
            swept.retained += 1;
            continue;
        }
        swept.candidates += 1;
        swept.candidate_bytes += object.bytes;
        if plan {
            continue;
        }
        // Past the bound the rest is left to the next pass, still counted as retained.
        if *budget == 0 {
            swept.exhausted = true;
            swept.retained += 1;
            swept.deferred += 1;
            continue;
        }
        // What was decided under the transfer hold is removed only while it is held: a hold lost
        // with its connection lets a push on another instance be told an object is present, so
        // the sweep stops before its next batch, and the next pass decides again (C13).
        if swept.removed.is_multiple_of(REMOVALS_PER_CHECK) && !transfers.held() {
            let reason = format!(
                "the transfer hold of the ledger {ledger} was lost: the collection stopped after \
                 {} removals, and the next pass decides again",
                swept.removed
            );
            return Err(StoppedPartWay { swept, reason }.into());
        }
        *budget -= 1;
        let reclaimed = match store.remove_object(&object.digest) {
            Ok(reclaimed) => reclaimed,
            Err(error) if swept.removed > 0 => {
                let reason = format!(
                    "{error}: the collection of the ledger {ledger} stopped after {} removals",
                    swept.removed
                );
                return Err(StoppedPartWay { swept, reason }.into());
            }
            Err(error) => return Err(anyhow!("{error}")),
        };
        swept.removed += 1;
        swept.reclaimed += reclaimed;
    }

    Ok(swept)
}

/// Everything every ref of this ledger reaches.
///
/// Every ref, not the default one: a ledger may serve several, and a sweep
/// that knew about one would delete the others. A hole in the closure — an
/// object a ref names and the store does not hold — stops the sweep for this
/// ledger rather than being walked around: a store that cannot be fully read
/// is not a store to delete from.
pub fn reachable(store: &dyn LedgerStore) -> Result<BTreeSet<Digest>> {
    let refs = store.list_refs().map_err(|error| anyhow!("{error}"))?;
    // The roots a re-home kept reach the history it imported, whatever the refs say (BUG-0185).
    let roots = store.roots().map_err(|error| anyhow!("{error}"))?;
    reachable_from(
        store,
        refs.into_iter().map(|(_, state)| state.head).chain(roots),
    )
}

/// Everything `heads` reach in `store`; a hole in the closure is an error, as for [`reachable`].
pub fn reachable_from(
    store: &dyn LedgerStore,
    heads: impl IntoIterator<Item = Digest>,
) -> Result<BTreeSet<Digest>> {
    let mut reached = BTreeSet::new();
    let mut queue: Vec<Digest> = heads.into_iter().collect();

    while let Some(digest) = queue.pop() {
        if !reached.insert(digest.clone()) {
            continue;
        }
        let bytes = store
            .get_object(&digest)
            .map_err(|error| anyhow!("{error}"))?
            .ok_or_else(|| {
                anyhow!("the object {digest} is referenced and missing: refusing to sweep")
            })?;
        match object::decode(&bytes).map_err(|error| anyhow!("{digest}: {error}"))? {
            Object::Commit(commit) => {
                queue.push(commit.tree);
                queue.push(commit.manifest);
                queue.extend(commit.predecessors);
            }
            Object::Tree(tree) => {
                queue.extend(tree.entries.into_iter().map(|entry| entry.digest));
            }
            Object::Blob(_) => {}
        }
    }

    Ok(reached)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use crate::catalog::files::FileCatalog;
    use permguard_core::assurance::AssuranceProfile;
    use permguard_host::holds::files::FileHolds;
    use permguard_host::holds::{Deadline, HoldStore, NewHold};
    use permguard_host::operations::journal::Initiator;
    use permguard_host::operations::mutation::Mutations;
    use permguard_host_core::storage::volume::Volume;
    use permguard_objects::object::Blob;

    use super::*;
    use crate::store::{FileLedgers, FileObjectStore};
    use permguard_core::identifier::{HostId, LedgerId, ZoneId};

    /// Two ledgers of one zone, each holding one orphan old enough to go, and the volume's holds.
    struct Fixture {
        sweep: Sweep,
        holds: Arc<FileHolds>,
        /// The volume's security trail, which the transaction writes, read in place.
        trail: Arc<permguard_host::holds::files::VolumeTrail>,
        mutations: Mutations,
        zone: ZoneId,
        ledgers: Vec<(LedgerId, Arc<FileObjectStore>, permguard_objects::Digest)>,
        root: std::path::PathBuf,
    }

    fn fixture(tag: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "permguard-gc-holds-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog = Arc::new(FileCatalog::new(root.join("zones")));
        let zone = catalog
            .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        // The sweep's own stores: a test reads and writes a ledger through the one it sweeps.
        let files = Arc::new(FileLedgers::new(root.join("zones")));
        let mut ledgers = Vec::new();
        for name in ["policies", "rules"] {
            let ledger = catalog
                .create_ledger(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::Id(zone.id),
                    name,
                )
                .expect("a ledger");
            let store = files.file(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                ledger.id,
            );
            let bytes = Blob {
                media_type: "application/vnd.permguard.policy.cedar".to_owned(),
                data: format!("permit (principal, action, resource); // {name}").into_bytes(),
            }
            .encode()
            .expect("a blob");
            let digest = store.put_object(&bytes).expect("stored").0;
            let hex = digest.to_string();
            let hex = &hex["sha256:".len()..];
            std::fs::File::options()
                .write(true)
                .open(store.root().join("objects").join(&hex[..2]).join(&hex[2..]))
                .expect("the object")
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(30 * 86_400))
                .expect("aged");
            ledgers.push((ledger.id, store, digest));
        }
        let volume =
            Volume::claim(&root.join("volume"), AssuranceProfile::Development).expect("a volume");
        let holds = Arc::new(FileHolds::open(&volume).expect("the holds"));
        let mutations = Mutations::open_offline(&volume, permguard_host::audit::REGISTRY, "test")
            .expect("the transaction");
        let trail =
            Arc::new(permguard_host::holds::files::VolumeTrail::open(&volume).expect("the trail"));
        Fixture {
            sweep: Sweep {
                catalog,
                ledgers: files,
                archives: None,
                grace: Duration::from_secs(60),
                metrics: Metrics::none(),
                recorder: None,
                holds: Ok(Some(Arc::clone(&holds) as Arc<dyn HoldStore>)),
                max_removals: usize::MAX,
                cursor: Arc::new(Mutex::new(None)),
                serial: Arc::new(Mutex::new(())),
            },
            holds,
            trail,
            mutations,
            zone: zone.id,
            ledgers,
            root: root.join("zones"),
        }
    }

    fn hold(fixture: &Fixture, resource: String) -> String {
        permguard_host::holds::add(
            &fixture.mutations,
            &*fixture.holds,
            Initiator::System("test".to_owned()),
            NewHold {
                resource,
                owner: "legal".to_owned(),
                reason: "litigation".to_owned(),
                deadline: Deadline::Review(permguard_core::time::unix_now() + 3_600),
            },
            permguard_core::time::unix_now(),
        )
        .expect("held")
        .id
    }

    fn present(fixture: &Fixture) -> Vec<bool> {
        fixture
            .ledgers
            .iter()
            .map(|(_, store, digest)| store.has_object(digest))
            .collect()
    }

    /// Transfer sessions whose hold is lost after `kept` answers that it is held.
    struct Losing {
        kept: std::sync::atomic::AtomicUsize,
    }

    impl crate::store::TransferSessions for Losing {
        fn get(&self, _: &[u8; 16]) -> crate::store::Result<Option<Vec<u8>>> {
            Ok(None)
        }

        fn list(&self) -> crate::store::Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }

        fn put(&self, _: &[u8; 16], _: &[u8]) -> crate::store::Result<()> {
            Ok(())
        }

        fn remove(&self, _: &[u8; 16]) -> crate::store::Result<()> {
            Ok(())
        }

        fn held(&self) -> bool {
            use std::sync::atomic::Ordering::SeqCst;
            let mut left = self.kept.load(SeqCst);
            while left > 0 {
                match self.kept.compare_exchange(left, left - 1, SeqCst, SeqCst) {
                    Ok(_) => return true,
                    Err(now) => left = now,
                }
            }
            false
        }
    }

    /// C13: a sweep whose transfer hold is lost half-way removes nothing after the batch it was
    /// held for: a push on another instance may have been told an object is there meanwhile
    /// (iteration 05, WP-37.2).
    #[test]
    fn a_sweep_that_lost_its_transfer_hold_removes_nothing_more() {
        let root = std::env::temp_dir().join(format!(
            "permguard-gc-lost-hold-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = FileLedgers::new(root.join("zones")).file(
            permguard_core::identifier::Tenant::Platform,
            ZoneId::from_bytes([0xa1; 16]),
            LedgerId::from_bytes([0xb1; 16]),
        );
        let orphans = REMOVALS_PER_CHECK + 6;
        for n in 0..orphans {
            let bytes = Blob {
                media_type: "application/vnd.permguard.policy.cedar".to_owned(),
                data: format!("permit (principal, action, resource); // {n}").into_bytes(),
            }
            .encode()
            .expect("a blob");
            store.put_object(&bytes).expect("stored");
        }
        let transfers = crate::transfer::Transfers::new(
            &*store,
            Box::new(Losing {
                kept: std::sync::atomic::AtomicUsize::new(1),
            }),
        );
        let mut budget = usize::MAX;
        let stopped = sweep_under(
            &*store,
            &transfers,
            "zone/ledger",
            Duration::ZERO,
            &mut budget,
            &|| Ok(false),
            false,
        )
        .expect_err("a lost hold stops the sweep");
        assert!(stopped.to_string().contains("was lost"), "{stopped}");
        // What it removed before it stopped is reported, never "left as it was" (BUG-0486).
        let reported = stopped
            .downcast_ref::<StoppedPartWay>()
            .expect("a stop after removals carries what was removed");
        assert_eq!(reported.swept.removed, REMOVALS_PER_CHECK);
        assert!(reported.swept.reclaimed > 0);
        assert_eq!(
            store.list_objects().expect("listed").len(),
            orphans - REMOVALS_PER_CHECK,
            "only the batch decided under the hold is removed"
        );
        drop(transfers);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// BUG-0185: what a kept root reaches is never swept while its ledger exists, as a re-home's
    /// imported history; the ledger beside it, with no root, is swept as before.
    #[test]
    fn what_a_kept_root_reaches_is_never_swept() {
        let fixture = fixture("roots");
        let (_, store, digest) = &fixture.ledgers[0];
        store
            .keep_roots(std::slice::from_ref(digest))
            .expect("kept");
        store
            .keep_roots(std::slice::from_ref(digest))
            .expect("kept again: nothing changes");
        assert_eq!(store.roots().expect("read"), vec![digest.clone()]);
        let outcome = fixture.sweep.run();
        assert_eq!(outcome.removed, 1, "only the ledger without a root");
        assert_eq!(present(&fixture), vec![true, false]);
        let outcome = fixture.sweep.run();
        assert_eq!(outcome.removed, 0);
        assert_eq!(present(&fixture), vec![true, false]);
    }

    /// WP-7.3c, owner decision of 2026-10-21: a held ledger is not swept at all, its unreachable
    /// objects included; the ledger beside it is swept as before, and a released hold keeps
    /// nothing.
    #[test]
    fn a_held_ledger_is_not_swept() {
        let fixture = fixture("ledger");
        let id = hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
                fixture.zone, fixture.ledgers[0].0
            ),
        );

        let outcome = fixture.sweep.run();
        assert_eq!((outcome.held, outcome.removed, outcome.skipped), (1, 1, 0));
        assert_eq!(present(&fixture), vec![true, false]);

        permguard_host::holds::release(
            &fixture.mutations,
            &*fixture.holds,
            Initiator::System("test".to_owned()),
            &id,
        )
        .expect("released");
        let outcome = fixture.sweep.run();
        assert_eq!((outcome.held, outcome.removed), (0, 1));
        assert_eq!(present(&fixture), vec![false, false]);
    }

    /// WP-7.3c, owner decision of 2026-10-21: a zone's hold keeps every ledger of the zone.
    #[test]
    fn a_zone_hold_keeps_every_ledger_of_the_zone() {
        let fixture = fixture("zone");
        hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}",
                fixture.zone
            ),
        );

        let outcome = fixture.sweep.run();
        assert_eq!((outcome.held, outcome.removed), (2, 0));
        assert_eq!(present(&fixture), vec![true, true]);
    }

    /// BUG-0172: a hold whose file is removed without a release is not lost: the holds read as
    /// unreadable and the pass sweeps nothing, the held ledger's objects and its neighbour's alike.
    #[test]
    fn a_hold_removed_without_a_release_sweeps_nothing() {
        let fixture = fixture("removed");
        let id = hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
                fixture.zone, fixture.ledgers[0].0
            ),
        );
        let volume = fixture.root.parent().expect("the root").join("volume");
        std::fs::remove_file(
            volume
                .join("host")
                .join(permguard_host::holds::DIRECTORY)
                .join(format!("{id}.json")),
        )
        .expect("removed outside a release");

        let outcome = fixture.sweep.run();
        assert!(outcome.holds_unreadable);
        assert_eq!((outcome.removed, outcome.ledgers), (0, 0));
        assert_eq!(present(&fixture), vec![true, true]);
    }

    /// BUG-0365: the holds a Host hands its planes are read against the security trail. A hold
    /// whose expiry is moved into the past, its index entry rewritten to match, reads as expired
    /// to the index alone; against the trail its add recorded it does not read, so the pass
    /// sweeps nothing, the held ledger's objects and its neighbour's alike. So too for a hold
    /// removed with its index entry.
    #[test]
    fn a_hold_lifted_with_its_index_rewritten_sweeps_nothing() {
        use permguard_host::holds::trail::{SecurityTrail, TrailChecked};

        let mut fixture = fixture("lifted");
        fixture.sweep.holds = Ok(Some(Arc::new(TrailChecked::new(
            Arc::clone(&fixture.holds) as Arc<dyn HoldStore>,
            Arc::clone(&fixture.trail) as Arc<dyn SecurityTrail>,
        )) as Arc<dyn HoldStore>));
        let id = hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
                fixture.zone, fixture.ledgers[0].0
            ),
        );
        // Read against the trail, the hold keeps its ledger and its neighbour is swept.
        let outcome = fixture.sweep.run();
        assert!(!outcome.holds_unreadable);
        assert_eq!((outcome.held, outcome.removed), (1, 1));
        assert_eq!(present(&fixture), vec![true, false]);

        let now = permguard_core::time::unix_now();
        let mut held = fixture.holds.get(&id).expect("read").expect("held");
        held.review_at = None;
        held.expires_at = Some(1);
        fixture.holds.rewrite_for_tests(&held).expect("rewritten");
        assert!(
            !fixture
                .holds
                .keeps(fixture.zone, fixture.ledgers[0].0, now)
                .expect("the index agrees"),
            "the index alone reads the hold as expired"
        );

        let outcome = fixture.sweep.run();
        assert!(outcome.holds_unreadable);
        assert_eq!((outcome.removed, outcome.ledgers), (0, 0));
        assert_eq!(present(&fixture), vec![true, false]);

        // Removed with its entry: the same.
        let holds = fixture
            .root
            .parent()
            .expect("the root")
            .join("volume")
            .join("host")
            .join(permguard_host::holds::DIRECTORY);
        std::fs::remove_file(holds.join(format!("{id}.json"))).expect("removed");
        let index = holds.join(permguard_host::holds::files::INDEX);
        let mut entries: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&index).expect("read")).expect("json");
        entries["holds"]
            .as_object_mut()
            .expect("the entries")
            .remove(&id)
            .expect("its entry");
        std::fs::write(&index, serde_json::to_vec(&entries).expect("json")).expect("rewritten");
        assert!(fixture.holds.list().expect("the index agrees").is_empty());

        let outcome = fixture.sweep.run();
        assert!(outcome.holds_unreadable);
        assert_eq!((outcome.removed, outcome.ledgers), (0, 0));
        assert_eq!(present(&fixture), vec![true, false]);
    }

    /// WP-7.3c, owner decision of 2026-10-21: holds that cannot be read sweep nothing that pass.
    #[test]
    fn unreadable_holds_sweep_nothing() {
        let fixture = fixture("unreadable");
        let volume = fixture.root.parent().expect("the root").join("volume");
        std::fs::write(
            volume
                .join("host")
                .join(permguard_host::holds::DIRECTORY)
                .join("01a00000-0000-7000-8000-00000000000c.json"),
            b"{ not a hold",
        )
        .expect("a broken hold");

        let outcome = fixture.sweep.run();
        assert!(outcome.holds_unreadable);
        assert_eq!(
            (outcome.removed, outcome.ledgers, outcome.label()),
            (0, 0, "partial")
        );
        assert_eq!(present(&fixture), vec![true, true]);
        assert_eq!(
            trail_target(&outcome),
            "nothing swept: the holds could not be read"
        );
    }

    /// WP-7.3c, after the review: a plane a Host registered, declaring it reads the holds and
    /// handed none, sweeps nothing: it cannot know what is held.
    #[test]
    fn a_plane_handed_no_holds_sweeps_nothing() {
        let mut fixture = fixture("missing");
        fixture.sweep.holds = Err(());

        let outcome = fixture.sweep.run();
        assert!(outcome.holds_unreadable);
        assert_eq!(present(&fixture), vec![true, true]);
    }

    /// WP-7.3c, owner decision of 2026-10-21: an expired hold keeps nothing; its ledger is swept.
    #[test]
    fn an_expired_hold_keeps_nothing_from_the_sweep() {
        let fixture = fixture("expired");
        let id = hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
                fixture.zone, fixture.ledgers[0].0
            ),
        );
        // Its deadline moved into the past, as the clock would move it: file and index together,
        // since a file changed alone is refused (BUG-0172).
        let mut held = fixture.holds.get(&id).expect("read").expect("held");
        held.review_at = None;
        held.expires_at = Some(1);
        fixture.holds.rewrite_for_tests(&held).expect("rewritten");

        let outcome = fixture.sweep.run();
        assert_eq!((outcome.held, outcome.removed), (0, 2));
        assert_eq!(present(&fixture), vec![false, false]);
    }

    /// WP-7.11: a hold added after a pass listed the holds still keeps its ledger whole: the
    /// sweep reads them again under the ledger's lock, before anything of it is removed.
    #[test]
    fn a_hold_added_during_a_pass_keeps_its_ledger() {
        let fixture = fixture("hold-during");
        let (ledger, store, digest) = &fixture.ledgers[0];
        hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
                fixture.zone, ledger
            ),
        );
        let temporary = store.root().join("objects").join(".tmp-stale");
        std::fs::write(&temporary, b"half").expect("a temporary");
        std::fs::File::options()
            .write(true)
            .open(&temporary)
            .expect("the temporary")
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(30 * 86_400))
            .expect("aged");
        let mut budget = usize::MAX;
        let swept = fixture
            .sweep
            .sweep_ledger(store.as_ref(), fixture.zone, *ledger, &mut budget)
            .expect("swept");
        assert!(swept.held);
        assert_eq!((swept.removed, swept.temporaries), (0, 0));
        assert!(store.has_object(digest), "kept");
        assert!(temporary.exists(), "its temporaries too");
        // The same temporary in a ledger no hold keeps is swept: the one above was kept.
        let (other, free, _) = &fixture.ledgers[1];
        let stale = free.root().join("objects").join(".tmp-stale");
        std::fs::write(&stale, b"half").expect("a temporary");
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .expect("the temporary")
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(30 * 86_400))
            .expect("aged");
        let swept = fixture
            .sweep
            .sweep_ledger(free.as_ref(), fixture.zone, *other, &mut budget)
            .expect("swept");
        assert_eq!((swept.held, swept.temporaries), (false, 1));
    }

    /// WP-7.11: a pass removes at most its bound and the next resumes in the ledger it stopped
    /// in, so every ledger is reached however much is due; the record says where it resumes.
    #[test]
    fn a_pass_stops_at_its_bound_and_the_next_resumes_there() {
        let mut fixture = fixture("bounded");
        fixture.sweep.max_removals = 1;
        let first = fixture.sweep.run();
        assert_eq!(first.removed, 1);
        let (zone, ledger) = first.resumes_at.expect("cut at its bound");
        assert!(trail_target(&first).contains(&format!("resumes at {zone}/{ledger}")));
        let gone: Vec<bool> = present(&fixture).iter().map(|held| !held).collect();
        assert_eq!(gone.iter().filter(|gone| **gone).count(), 1);
        let (stopped, _, _) = fixture
            .ledgers
            .iter()
            .find(|(_, store, digest)| store.has_object(digest))
            .expect("one left");
        assert_eq!((zone, ledger), (fixture.zone, *stopped));
        // An old orphan appears where the first pass already swept: the next pass starts where
        // the first stopped, so it removes the stopped ledger's and leaves this one's.
        let (_, swept_store, _) = fixture
            .ledgers
            .iter()
            .find(|(_, store, digest)| !store.has_object(digest))
            .expect("the swept ledger");
        let late = Blob {
            media_type: "application/vnd.permguard.policy.cedar".to_owned(),
            data: b"a late orphan".to_vec(),
        }
        .encode()
        .expect("a blob");
        let late = swept_store.put_object(&late).expect("stored").0;
        let hex = late.to_string();
        let hex = &hex["sha256:".len()..];
        std::fs::File::options()
            .write(true)
            .open(
                swept_store
                    .root()
                    .join("objects")
                    .join(&hex[..2])
                    .join(&hex[2..]),
            )
            .expect("the object")
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(30 * 86_400))
            .expect("aged");
        let second = fixture.sweep.run();
        assert_eq!(second.removed, 1);
        assert_eq!(present(&fixture), vec![false, false]);
        assert!(
            swept_store.has_object(&late),
            "the pass started where the last stopped"
        );
        let _ = fixture.sweep.run();
        assert!(!swept_store.has_object(&late));
        // Nothing left: the pass ends without a cursor.
        let last = fixture.sweep.run();
        assert_eq!((last.removed, last.resumes_at), (0, None));
    }

    /// WP-7.11: with no budget left a ledger is not swept at all, and is where the next pass
    /// starts.
    #[test]
    fn no_budget_removes_nothing() {
        let fixture = fixture("no-budget");
        let (ledger, store, digest) = &fixture.ledgers[0];
        let mut budget = 0;
        let swept = fixture
            .sweep
            .sweep_ledger(store.as_ref(), fixture.zone, *ledger, &mut budget)
            .expect("swept");
        assert!(swept.exhausted);
        assert_eq!(swept.removed, 0);
        assert!(store.has_object(digest));
    }

    /// WP-7.3c, owner decision of 2026-10-21: the `store.swept` record counts the held ledgers.
    #[test]
    fn the_sweep_record_counts_the_held_ledgers() {
        let target = trail_target(&Outcome {
            ledgers: 3,
            removed: 4,
            reclaimed: 5,
            retained: 6,
            temporaries: 0,
            skipped: 0,
            held: 2,
            holds_unreadable: false,
            resumes_at: None,
        });
        assert_eq!(
            target,
            "3 ledgers swept, 4 objects removed, 5 bytes reclaimed, 6 retained, 0 skipped, 2 held"
        );
    }

    fn job(fixture: &Fixture) -> ObjectsJob {
        ObjectsJob {
            sweep: fixture.sweep.clone(),
            runtime: None,
        }
    }

    fn ledger_resource(fixture: &Fixture, index: usize) -> permguard_core::authz::Resource {
        permguard_core::authz::Resource::ledger(
            crate::PLANE,
            permguard_core::identifier::Tenant::Platform,
            fixture.zone,
            fixture.ledgers[index].0,
        )
    }

    /// An aged temporary in the first ledger's fanout: what an interrupted write leaves.
    fn temporary(fixture: &Fixture) -> std::path::PathBuf {
        let (_, store, digest) = &fixture.ledgers[0];
        let hex = digest.to_string();
        let path = store
            .root()
            .join("objects")
            .join(&hex["sha256:".len().."sha256:".len() + 2])
            .join(".tmp-00000000000000aa");
        std::fs::write(&path, b"interrupted").expect("written");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("the temporary")
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3_600))
            .expect("aged");
        path
    }

    /// WP-7.11b: a plan removes nothing, temporaries included, and counts what a run of the same
    /// scope removes; a run of one ledger leaves the other.
    #[test]
    fn a_plan_changes_nothing_and_counts_what_a_run_removes() {
        use permguard_host::gc::GcJob as _;
        let fixture = fixture("job-plan");
        let job = job(&fixture);
        let temporary = temporary(&fixture);
        let planned = job
            .plan(&permguard_core::authz::Resource::plane(crate::PLANE))
            .expect("planned");
        assert_eq!(planned.entries.len(), 2);
        for (index, entry) in planned.entries.iter().enumerate() {
            assert_eq!(entry.resource, ledger_resource(&fixture, index).to_string());
            assert_eq!(entry.candidates, 1, "{entry:?}");
            assert!(entry.candidate_bytes > 0);
            assert_eq!((entry.removed, entry.removed_bytes), (0, 0));
        }
        assert_eq!(
            present(&fixture),
            vec![true, true],
            "a plan removes nothing"
        );
        assert!(temporary.exists(), "a plan leaves the temporaries");
        assert!(planned.resumes_at.is_none());

        let ran = job
            .run(&ledger_resource(&fixture, 0), "plan-1")
            .expect("ran");
        assert_eq!(ran.entries.len(), 1, "the scope alone");
        assert_eq!(ran.entries[0].removed, 1);
        assert_eq!(
            ran.entries[0].removed_bytes,
            planned.entries[0].candidate_bytes
        );
        assert_eq!(present(&fixture), vec![false, true]);
        assert!(!temporary.exists(), "a run sweeps the temporaries");

        let replanned = job
            .plan(&permguard_core::authz::Resource::zone(
                crate::PLANE,
                permguard_core::identifier::Tenant::Platform,
                fixture.zone,
            ))
            .expect("planned");
        let candidates: Vec<u64> = replanned
            .entries
            .iter()
            .map(|entry| entry.candidates)
            .collect();
        assert_eq!(candidates, vec![0, 1]);
    }

    /// WP-7.11b: a plan closes no transfer session: one open past its expiry is still open after
    /// it, and still pins what it pinned; a run closes it as the background pass does.
    #[test]
    fn a_plan_closes_no_session_and_a_run_does() {
        use crate::transfer::{Direction, Session, State};
        use permguard_host::gc::GcJob as _;
        use permguard_host_core::operations::host::Kept;
        let fixture = fixture("job-session");
        let (_, store, digest) = &fixture.ledgers[0];
        let now = permguard_core::time::unix_now();
        store
            .transfers()
            .expect("the transfers")
            .put(&Session {
                transfer_id: [7; 16],
                direction: Direction::Push,
                principal: "operator".to_owned(),
                authority_host_id: HostId::from_bytes([1; 16]),
                zone: fixture.zone,
                ledger: fixture.ledgers[0].0,
                r#ref: "main".to_owned(),
                request_id: "push-1".to_owned(),
                parameters: permguard_objects::Digest::compute(b"parameters"),
                new_head: Some(permguard_objects::Digest::compute(b"head")),
                expected_ref: None,
                max_batch_bytes: 1024,
                max_batch_objects: 10,
                reservation: 100,
                landed: 0,
                expiry: now - 10,
                state: State::Open,
                closed_at: None,
                pins: vec![digest.clone()],
                result: None,
            })
            .expect("an expired session");
        let open = |store: &dyn LedgerStore| {
            store
                .transfers()
                .expect("the transfers")
                .list()
                .expect("listed")
                .iter()
                .any(|session| session.state == State::Open)
        };
        let ledger = ledger_resource(&fixture, 0);
        let planned = job(&fixture).plan(&ledger).expect("planned");
        assert!(open(store.as_ref()), "a plan closes nothing");
        assert_eq!(
            planned.entries[0].kept,
            vec![Kept {
                reason: "pinned".to_owned(),
                count: 1,
            }]
        );
        assert_eq!(planned.entries[0].candidates, 0);
        job(&fixture).run(&ledger, "plan-4").expect("ran");
        assert!(!open(store.as_ref()), "a run closes the expired session");
        assert!(store.has_object(digest), "whose pin lasts the grace after");
    }

    /// WP-7.11, after the review: the holds are asked twice under the lock, before any session
    /// is closed and right before anything is removed; a hold that appears between the two keeps
    /// the ledger whole.
    #[test]
    fn a_hold_found_at_the_second_ask_keeps_the_ledger() {
        let fixture = fixture("held-late");
        let (_, store, digest) = &fixture.ledgers[0];
        let asked = std::cell::Cell::new(0);
        let held = || -> Result<bool> {
            asked.set(asked.get() + 1);
            Ok(asked.get() > 1)
        };
        let mut budget = usize::MAX;
        let swept = sweep_within(
            store.as_ref(),
            "",
            Duration::from_secs(60),
            &mut budget,
            &held,
            false,
        )
        .expect("swept");
        assert_eq!(asked.get(), 2);
        assert!(swept.held);
        assert_eq!((swept.removed, swept.held_objects), (0, 1));
        assert!(store.has_object(digest));
        // Found at the first ask: kept whole before any session is closed, counted the same.
        let first = || -> Result<bool> { Ok(true) };
        let swept = sweep_within(
            store.as_ref(),
            "",
            Duration::from_secs(60),
            &mut budget,
            &first,
            false,
        )
        .expect("swept");
        assert_eq!((swept.held, swept.held_objects), (true, 1));
    }

    /// WP-7.11b, after the review: neither a plan nor a scoped run reads or moves the cursor the
    /// background pass resumes at; and a scope naming nothing of the catalog is refused.
    #[test]
    fn a_plan_or_a_scoped_run_leaves_the_cursor() {
        use permguard_host::gc::{GcError, GcJob as _};
        let mut fixture = fixture("job-cursor");
        fixture.sweep.max_removals = 0;
        let first = fixture.sweep.run();
        let at = first.resumes_at.expect("stopped at its bound");
        let cursor = || *fixture.sweep.cursor.lock().expect("the cursor");
        assert_eq!(cursor(), Some(at));
        let job = job(&fixture);
        job.plan(&permguard_core::authz::Resource::plane(crate::PLANE))
            .expect("planned");
        assert_eq!(cursor(), Some(at), "a plan leaves it");
        job.run(&ledger_resource(&fixture, 1), "plan-5")
            .expect("ran");
        assert_eq!(cursor(), Some(at), "a scoped run leaves it");
        assert!(matches!(
            job.plan(&permguard_core::authz::Resource::zone(
                crate::PLANE,
                permguard_core::identifier::Tenant::Platform,
                ZoneId::from_bytes([0xa7; 16])
            )),
            Err(GcError::NotFound(_))
        ));
        assert!(matches!(
            job.run(
                &permguard_core::authz::Resource::ledger(
                    crate::PLANE,
                    permguard_core::identifier::Tenant::Platform,
                    fixture.zone,
                    LedgerId::from_bytes([0xb7; 16])
                ),
                "plan-6"
            ),
            Err(GcError::NotFound(_))
        ));
    }

    /// WP-7.11b: a plan says why it keeps what it keeps: a held ledger whole, a young object for
    /// the grace, and the bound a run stops at.
    #[test]
    fn a_report_says_what_is_kept_and_why() {
        use permguard_host::gc::GcJob as _;
        use permguard_host_core::operations::host::Kept;
        let mut fixture = fixture("job-kept");
        hold(
            &fixture,
            format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
                fixture.zone, fixture.ledgers[0].0
            ),
        );
        let (_, store, _) = &fixture.ledgers[1];
        store
            .put_object(
                &Blob {
                    media_type: "application/vnd.permguard.policy.cedar".to_owned(),
                    data: b"forbid (principal, action, resource);".to_vec(),
                }
                .encode()
                .expect("a blob"),
            )
            .expect("a young orphan");
        let plane = permguard_core::authz::Resource::plane(crate::PLANE);
        let planned = job(&fixture).plan(&plane).expect("planned");
        let held = Kept {
            reason: "held".to_owned(),
            count: 1,
        };
        let grace = Kept {
            reason: "grace".to_owned(),
            count: 1,
        };
        assert_eq!(planned.entries[0].kept, vec![held.clone()]);
        assert_eq!(planned.entries[0].candidates, 0);
        assert_eq!(planned.entries[1].kept, vec![grace.clone()]);
        assert_eq!(planned.entries[1].candidates, 1);
        assert_eq!(present(&fixture), vec![true, true]);

        // No removal left: the run stops in the unheld ledger and says it resumes there.
        fixture.sweep.max_removals = 0;
        let ran = job(&fixture).run(&plane, "plan-2").expect("ran");
        assert_eq!(ran.entries[0].kept, vec![held]);
        let bound = Kept {
            reason: "bound".to_owned(),
            count: 1,
        };
        assert_eq!(ran.entries[1].kept, vec![grace, bound]);
        assert_eq!(ran.entries[1].removed, 0);
        assert_eq!(
            ran.resumes_at.as_deref(),
            Some(ledger_resource(&fixture, 1).to_string().as_str())
        );
        assert_eq!(present(&fixture), vec![true, true]);
    }

    /// WP-7.11b: an operator's run waits for a pass in progress, and a scope that is not this
    /// Plane's is refused.
    #[test]
    fn a_run_waits_for_the_pass_in_progress() {
        use permguard_host::gc::GcJob as _;
        let fixture = fixture("job-serial");
        let job = job(&fixture);
        assert!(
            job.plan(&permguard_core::authz::Resource::plane("data-plane"))
                .is_err()
        );
        assert!(
            job.run(&permguard_core::authz::Resource::host(), "p")
                .is_err()
        );
        let serial = Arc::clone(&fixture.sweep.serial);
        let held = serial.lock().expect("the pass in progress");
        let running = std::thread::spawn(move || {
            job.run(
                &permguard_core::authz::Resource::plane(crate::PLANE),
                "plan-3",
            )
        });
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(present(&fixture), vec![true, true], "the run waits");
        drop(held);
        let ran = running.join().expect("joined").expect("ran");
        assert_eq!(
            ran.entries.iter().map(|entry| entry.removed).sum::<u64>(),
            2
        );
        assert_eq!(present(&fixture), vec![false, false]);
    }

    /// WP-7.11b: the record of an operator's run names its plan and scope.
    #[test]
    fn a_run_record_names_its_plan_and_scope() {
        assert_eq!(scope_label(&Scope::All), "every ledger");
        assert_eq!(
            scope_label(&Scope::Zone(ZoneId::from_bytes([0xa5; 16]))),
            "zone a5a5a5a5-a5a5-a5a5-a5a5-a5a5a5a5a5a5"
        );
        assert_eq!(
            scope_label(&Scope::Ledger(
                ZoneId::from_bytes([0xa5; 16]),
                LedgerId::from_bytes([0xb4; 16])
            )),
            "ledger a5a5a5a5-a5a5-a5a5-a5a5-a5a5a5a5a5a5/b4b4b4b4-b4b4-b4b4-b4b4-b4b4b4b4b4b4"
        );
        assert_eq!(
            Scope::of(&permguard_core::authz::Resource::zone(
                crate::PLANE,
                permguard_core::identifier::Tenant::Platform,
                ZoneId::from_bytes([0xa5; 16])
            )),
            Ok(Scope::Zone(ZoneId::from_bytes([0xa5; 16])))
        );
        assert!(
            Scope::Ledger(
                ZoneId::from_bytes([0xa5; 16]),
                LedgerId::from_bytes([0xb4; 16])
            )
            .covers(
                ZoneId::from_bytes([0xa5; 16]),
                LedgerId::from_bytes([0xb4; 16])
            )
        );
        assert!(
            !Scope::Ledger(
                ZoneId::from_bytes([0xa5; 16]),
                LedgerId::from_bytes([0xb4; 16])
            )
            .covers(
                ZoneId::from_bytes([0xa5; 16]),
                LedgerId::from_bytes([0xb8; 16])
            )
        );
        assert!(!Scope::Zone(ZoneId::from_bytes([0xa5; 16])).covers(
            ZoneId::from_bytes([0xa8; 16]),
            LedgerId::from_bytes([0xb4; 16])
        ));
    }
}
