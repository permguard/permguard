// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Keeping the ledgers this plane serves current, without asking anybody.
//!
//! # What it is
//!
//! A lifecycle service with one job: every so often, ask each coordinator of
//! this Host's `policy.mirror` tasks what they cover, mirror the zones and
//! ledgers this plane follows, and remove the mirrors it no longer follows. A
//! process hosting both Planes also follows its own Control Plane, through
//! the local task (WP-7.7); a configured URL is no longer a source. Each
//! ledger gets its own directory on the volume, and they are all live at
//! once — a PDP serving four ledgers is four mirrors, not four processes.
//!
//! # The cadence, honestly
//!
//! | Setting | Default | What it guarantees |
//! | --- | --- | --- |
//! | `mirrors.interval` | 30s | how often a round *starts*, not how long it takes |
//! | `mirrors.jitter` | 0.1 | the spread that stops every replica waking at the same instant: each round waits `interval × (1 + jitter × u)`, `u ∈ [-1, 1]` from the CSPRNG, drawn again every round |
//! | `mirrors.timeout` | 2m | **per ledger**: a ledger that exceeds it is abandoned for this round |
//! | `mirrors.parallelism` | 4 | how many ledgers are mirrored at once |
//!
//! A tick that arrives while the previous round is still working is
//! **skipped** and counted, not queued: rounds never overlap, so a slow
//! control plane produces a slower cadence rather than a growing pile of
//! work. And what a timeout can do is bounded by what a thread can be told —
//! see [`round`] for the exact promise.
//!
//! # What it never does
//!
//! Accept anything it cannot prove. Every mirror advances through the same
//! verification the CLI uses: the signed head statement checked against the
//! published ring, the `(counter, digest)` table that refuses a rollback or
//! an equivocation, and the whole closure present before a checkpoint moves.
//! A compromised or confused server can make this plane *stale*. It cannot
//! make it serve policy nobody signed.

// The layout, the verified state and the reap candidacy of a mirror are `permguard-mirror`'s.
pub use permguard_mirror::{layout, state, tombstone};

// The round, its tasks, what they report and count are `permguard-sync`'s; the service that
// runs them on this plane's cadence, with this plane's handles, is here.
pub use permguard_sync::{hints, measure, progress, readiness, round, source, task};

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_core::metrics::labels;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask, Subject, ready};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const COMPONENT: &str = "data-plane";

/// The Data Plane as the synchronization it runs names it.
pub static RUNNER: permguard_sync::Runner = permguard_sync::Runner {
    component: COMPONENT,
    listed_plane: "control",
    no_task: "this Host holds no active `policy.mirror` task: it mirrors nothing, and serves only \
              the mirrors it already holds, until its join at start is admitted by a grant at the \
              Control Plane `dataPlane.control` names, or its membership is resumed",
    no_fences: "the coordinator answered no fences this round: once tenants.fence.ack_timeout has \
                passed since a round confirmed them, this plane serves none of the zones it \
                mirrors from it until a round does",
    blocked: crate::authz::measure::BLOCKED,
};

/// What a Data Plane's space holds, by tenant, on its volume (`req1-iam-community.md` Inventory
/// Plane, Tenants and Usage; Tenants on the volume, the Data Plane's row): each tenant's
/// directory `tenants/<tenant>/` of its data, the zones it mirrors there and the bytes it holds.
struct Mirrored {
    root: std::path::PathBuf,
}

impl permguard_host::inventory::Holdings for Mirrored {
    fn by_tenant(
        &self,
    ) -> Result<std::collections::BTreeMap<String, permguard_host::inventory::TenantHeld>, String>
    {
        use permguard_host::spaces::tenants::{ZONES, tenant_directory, tenants_in};
        let mut held = std::collections::BTreeMap::new();
        for tenant in tenants_in(&self.root).map_err(|error| error.to_string())? {
            let directory = tenant_directory(&self.root, tenant);
            let zones = std::fs::read_dir(directory.join(ZONES))
                .map(|read| {
                    read.filter_map(Result::ok)
                        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                        // A name that is no zone's id is no mirror's, as where they are listed.
                        .filter_map(|entry| ZoneId::parse(entry.file_name().to_str()?))
                        .collect()
                })
                .unwrap_or_default();
            held.insert(
                tenant.to_string(),
                permguard_host::inventory::TenantHeld {
                    zones,
                    bytes: size_of(&directory),
                },
            );
        }
        Ok(held)
    }
}

/// The bytes the files below `dir` hold; links are not followed.
fn size_of(dir: &std::path::Path) -> u64 {
    let Ok(read) = std::fs::read_dir(dir) else {
        return 0;
    };
    read.filter_map(Result::ok)
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => size_of(&entry.path()),
            Ok(kind) if kind.is_file() => entry.metadata().map_or(0, |meta| meta.len()),
            _ => 0,
        })
        .sum()
}

/// The service the plane mounts. Does nothing at all when this Host has no
/// `policy.mirror` task to follow — a PDP that is fed by other means is a
/// legitimate deployment, not a misconfiguration.
pub struct MirrorService {
    /// A cadence override, for a test that cannot wait thirty seconds.
    tick: Option<Duration>,
    running: Mutex<Option<Running>>,
}

struct Running {
    task: JoinHandle<()>,
    stop: watch::Sender<bool>,
}

impl Default for MirrorService {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorService {
    /// Builds the service; what it follows comes from the configuration.
    pub fn new() -> Self {
        Self {
            tick: None,
            running: Mutex::new(None),
        }
    }

    /// Runs on a fixed cadence regardless of configuration — what a test that
    /// cannot wait thirty seconds asks for.
    #[cfg(test)]
    pub fn every(mut self, tick: Duration) -> Self {
        self.tick = Some(tick);

        self
    }
}

impl PlaneTask for MirrorService {
    fn name(&self) -> &'static str {
        "sync"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let config = context.config();
            // The tasks of this Host's memberships come and go with them, and a process hosting
            // both Planes has its local task: a Host that has any runs the round, which
            // snapshots them every time (WP-7.2a, WP-7.7).
            // Every session of a task, its rounds' and its watch's, sends within the task's
            // signed rate: one set of buckets for the life of the plane (BUG-0435).
            let tasks = crate::handles::mirror_tasks(context).map(|tasks| {
                Arc::new(permguard_sync::pacing::Paced::new(tasks))
                    as Arc<dyn permguard_host::tasks::member::MemberTasks>
            });
            if config.mirrors_enabled() && tasks.is_none() {
                // Mirroring is on, and this Host can hold no task: no Operations API, so no
                // membership, and not both Planes, so no local task. Nothing will ever be
                // mirrored, and a configured URL is no longer a source (WP-7.7).
                warn!(
                    event.name = "sync.no_source",
                    component = COMPONENT,
                    "mirrors are on and this Host can follow no `policy.mirror` task: give it a \
                     Operations API (`admin`) and enroll it, or turn mirroring off"
                );
            }
            // The mirrors live in this Plane's space, by tenant: a Host that gives it no space on a
            // volume gives it nowhere to keep one.
            let root = crate::handles::data_dir(context);
            // What the space holds, by tenant, for the Host's Inventory report: its mirrors and
            // zone keys under `tenants/<tenant>/`, measured at most at the report's pace.
            if let (Some(root), Some((holdings, plane_id))) =
                (&root, crate::handles::holdings(context))
            {
                holdings.publish(
                    plane_id,
                    Arc::new(permguard_host::inventory::Measured::new(
                        Box::new(Mirrored { root: root.clone() }),
                        config.inventory_report_interval(),
                    )),
                );
            }
            if config.mirrors_enabled() && tasks.is_some() && root.is_none() {
                warn!(
                    event.name = "sync.no_space",
                    component = COMPONENT,
                    "mirrors are on and the Host gives this Plane no space on a volume: it mirrors \
                     nothing"
                );
            }
            // The history its Host imports is kept only for what this replica mirrors, under the
            // fences its rounds confirmed (Filed on receipt): until it registers, none is kept.
            if let Some(root) = &root {
                crate::handles::receive_imports(
                    context,
                    Arc::new(ImportReceipt { root: root.clone() }),
                );
            }
            let (Some(tasks), Some(root)) = (tasks.filter(|_| config.mirrors_enabled()), root)
            else {
                info!(
                    event.name = "sync.disabled",
                    component = COMPONENT,
                    "this plane mirrors nothing: it serves whatever its volume already holds"
                );
                context.health().service(
                    self.name(),
                    permguard_core::lifecycle::ServiceState::Disabled,
                    None,
                    None,
                    Some("this plane mirrors nothing".to_owned()),
                );

                return Ok(());
            };

            // Patterns compile here, at startup, where a typo is somebody's problem to fix now
            // rather than a mirror that follows nothing.
            let selections = source::TaskSelections::compile(
                config.mirror_task_selections(),
                config.mirror_local(),
            )?;
            if tasks
                .tasks()
                .iter()
                .any(permguard_host::tasks::local::is_local)
            {
                let (zones, ledgers) = selections.local_patterns();
                info!(
                    event.name = "sync.following",
                    component = COMPONENT,
                    task = permguard_host::tasks::local::LOCAL_TASK,
                    zone.patterns = zones.as_str(),
                    ledger.patterns = ledgers.as_str(),
                    "following this Host's own Control Plane"
                );
            }

            let interval = self.tick.unwrap_or_else(|| config.mirrors_interval());
            let context_for_round = Arc::new(round::Context {
                runner: &RUNNER,
                tasks: Some(tasks),
                selections,
                root,
                // The same decider both surfaces answer from: a ledger that
                // arrives here is checked and compiled once, and the first
                // request after a sync is as fast as the thousandth.
                decider: Some(crate::authz::decider(context)),
                deadline: config.mirrors_timeout(),
                parallelism: config.mirrors_parallelism(),
                stale_after: config.mirrors_stale_after(),
                expire_after: config.mirrors_expire_after(),
                follower: context.identifier().cloned(),
                plane_id: crate::handles::plane_id(context),
                cleanup: Some(Arc::new(Cleanup::of(context))),
                reap_grace: config.mirrors_reap_grace(),
                holds: crate::handles::holds(context),
                // One pool for the life of the plane, not one per round: work
                // abandoned by one round is still outstanding during the next,
                // and a pool rebuilt every round would forget that.
                permits: Arc::new(tokio::sync::Semaphore::new(
                    config.mirrors_parallelism().max(1),
                )),
                metrics: context.metrics().clone(),
            });
            let jitter = config.mirrors_jitter();
            let recorder = crate::handles::audit(context);
            let health = context.health();
            let name = self.name();
            let expire_after = config.mirrors_expire_after();

            // The first round runs before the loop, so a plane that starts is
            // a plane that has already tried: nobody has to wait an interval
            // to learn the configuration is wrong. What it found decides
            // whether the plane leaves Load (P2, F-13).
            let ready_without_mirrors = config.mirrors_ready_without_mirrors();
            let outcome = round::run(Arc::clone(&context_for_round)).await;
            let mut answered_once = outcome.sources.iter().any(round::SourceOutcome::succeeded);
            readiness::report(
                &health,
                &context_for_round.root,
                expire_after,
                &outcome,
                std::time::SystemTime::now(),
            );
            readiness::hold_unservable(
                &health,
                &context_for_round.root,
                expire_after,
                answered_once,
                ready_without_mirrors,
            );
            health.service(
                name,
                service_state(&outcome),
                outcome.label_success().then(std::time::SystemTime::now),
                Some(std::time::SystemTime::now() + with_jitter(interval, jitter)),
                service_reason(&outcome),
            );
            report(&recorder, outcome).await;

            let (stop, mut stopped) = watch::channel(false);
            // What wakes a round before its tick: a ref hint, or a watch that ended (WP-7.2c,
            // F-19). Every task the plane follows is watched while the plane runs.
            let wake = Arc::new(tokio::sync::Notify::new());
            if let Some(tasks) = context_for_round.tasks.clone() {
                tokio::spawn(hints::run(
                    Arc::new(hints::Watching {
                        runner: &RUNNER,
                        tasks,
                        selections: context_for_round.selections.clone(),
                        root: context_for_round.root.clone(),
                        wake: Arc::clone(&wake),
                        retry: interval,
                    }),
                    stopped.clone(),
                ));
            }

            let task = tokio::spawn(async move {
                let mut last_round = tokio::time::Instant::now();
                loop {
                    let wait = with_jitter(interval, jitter);
                    let spacing = HINT_SPACING.min(interval);
                    if !next_round(wait, spacing, last_round, &wake, &mut stopped).await {
                        break;
                    }
                    last_round = tokio::time::Instant::now();
                    // Rounds never overlap: the next wait starts when this round ends. Every tick
                    // a round outlasts is skipped and counted — a slow server slows the cadence,
                    // it does not build a backlog.
                    let outcome = round::run(Arc::clone(&context_for_round)).await;
                    let skipped = skipped_ticks(last_round.elapsed(), interval);
                    if skipped > 0 {
                        context_for_round.metrics.add(
                            &measure::ROUNDS,
                            &[(labels::OUTCOME, "skipped")],
                            skipped as f64,
                        );
                        debug!(
                            event.name = "sync.round_skipped",
                            component = COMPONENT,
                            ticks = skipped,
                            "the round outlasted its interval: the ticks it covered are skipped"
                        );
                    }
                    readiness::report(
                        &health,
                        &context_for_round.root,
                        expire_after,
                        &outcome,
                        std::time::SystemTime::now(),
                    );
                    answered_once |= outcome.sources.iter().any(round::SourceOutcome::succeeded);
                    readiness::hold_unservable(
                        &health,
                        &context_for_round.root,
                        expire_after,
                        answered_once,
                        ready_without_mirrors,
                    );
                    health.service(
                        name,
                        service_state(&outcome),
                        outcome.label_success().then(std::time::SystemTime::now),
                        Some(std::time::SystemTime::now() + with_jitter(interval, jitter)),
                        service_reason(&outcome),
                    );
                    report(&recorder, outcome).await;
                }
            });

            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the sync service lock is poisoned"))? =
                Some(Running { task, stop });

            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        let running = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the sync service lock is poisoned"))),
        };

        Box::pin(async move {
            let Some(running) = running else {
                return Ok(());
            };
            let _ = running.stop.send(true);
            match running.task.await {
                Ok(()) => debug!(
                    event.name = "sync.stopped",
                    component = COMPONENT,
                    "no longer mirroring"
                ),
                Err(error) => warn!(
                    event.name = "sync.stop_failed",
                    component = COMPONENT,
                    error = %error,
                    "the sync task did not finish"
                ),
            }

            Ok(())
        })
    }
}

/// The loop's lifecycle state after a round: running, or in backoff when a coordinator did not
/// answer or refused the round — the next round is the retry, at the configured cadence.
fn service_state(outcome: &round::Outcome) -> permguard_core::lifecycle::ServiceState {
    if outcome.unreachable > 0 || !outcome.refused.is_empty() {
        permguard_core::lifecycle::ServiceState::Backoff
    } else {
        permguard_core::lifecycle::ServiceState::Running
    }
}

/// Why the loop is in backoff, when it is: the coordinators that did not answer, and those that
/// refused the round, each said apart (BUG-0434, BUG-0435).
fn service_reason(outcome: &round::Outcome) -> Option<String> {
    let mut why = Vec::new();
    if outcome.unreachable > 0 {
        why.push(format!(
            "{} coordinator(s) did not answer",
            outcome.unreachable
        ));
    }
    if !outcome.refused.is_empty() {
        let refusals: Vec<&str> = outcome.refused.values().map(String::as_str).collect();
        why.push(format!(
            "{} coordinator(s) refused the round ({})",
            outcome.refused.len(),
            refusals.join("; ")
        ));
    }
    (!why.is_empty()).then(|| format!("{}; retrying at the configured interval", why.join(", ")))
}

/// How many ticks of `interval` a round that took `took` outlasted: the ones it skipped.
fn skipped_ticks(took: Duration, interval: Duration) -> u64 {
    if interval.is_zero() {
        return 0;
    }
    (took.as_nanos() / interval.as_nanos()) as u64
}

/// The least time between two rounds when a hint wakes the second one.
const HINT_SPACING: Duration = Duration::from_secs(1);

/// Waits for the next round: `wait` passing, or a wake, which still lets `spacing` pass since
/// `last_round` began. `false` when the service stops meanwhile.
///
/// A hinted round is an ordinary one: it negotiates, verifies and checkpoints like any other.
/// The spacing keeps a coordinator that hints in a burst from driving rounds back to back.
async fn next_round(
    wait: Duration,
    spacing: Duration,
    last_round: tokio::time::Instant,
    wake: &tokio::sync::Notify,
    stopped: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(wait) => true,
        _ = wake.notified() => tokio::select! {
            _ = tokio::time::sleep_until(last_round + spacing) => true,
            _ = stopped.changed() => false,
        },
        _ = stopped.changed() => false,
    }
}

/// Spreads the wait, so replicas of this plane do not all wake at once and
/// ask one control plane for everything at the same instant.
///
/// The wait is `interval × (1 + fraction × u)` with `u ∈ [-1, 1]` drawn from the operating
/// system's CSPRNG (F-20): `0.1` means ±10% of the interval, both halves reached. It is drawn
/// **again for every round** and per Host, not once at startup: a fleet that happened to align
/// on its first tick does not stay aligned, and a fleet running one build shares no sequence.
fn with_jitter(interval: Duration, fraction: f64) -> Duration {
    jittered(interval, fraction, uniform())
}

/// The wait for one draw `u ∈ [-1, 1]`, never below a tenth of a second.
fn jittered(interval: Duration, fraction: f64, u: f64) -> Duration {
    if fraction <= 0.0 {
        return interval;
    }
    let factor = 1.0 + fraction * u.clamp(-1.0, 1.0);

    Duration::from_secs_f64((interval.as_secs_f64() * factor).max(0.1))
}

/// One independent `u ∈ [-1, 1]` from the operating system's CSPRNG; `0`, the interval itself,
/// when it gives none, and said.
fn uniform() -> f64 {
    use ring::rand::SecureRandom as _;

    let mut bytes = [0u8; 4];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        warn!(
            event.name = "sync.jitter_unavailable",
            component = COMPONENT,
            "the operating system gave no randomness: this round waits the bare interval"
        );
        return 0.0;
    }

    2.0 * f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX) - 1.0
}

/// Puts one round on the trail and in the log.
///
/// Every round is recorded, including the quiet ones: "nothing changed" is
/// the fact an auditor needs in order to say the plane was current at a given
/// hour, and a trail that only carries changes cannot answer that.
async fn report(recorder: &Option<crate::handles::Audit>, outcome: round::Outcome) {
    info!(
        event.name = "sync.round",
        component = COMPONENT,
        outcome = outcome.label(),
        synchronized = outcome.synchronized,
        blocked = outcome.blocked,
        failed = outcome.failed,
        reaped = outcome.reaped,
        unreachable = outcome.unreachable,
        refused = outcome.refused.len(),
        "a synchronization round finished"
    );

    if let Some(recorder) = recorder {
        audited(recorder, &outcome).await;
    }
}

/// Where a round's audit records go: the plane's audit handle, or a test's log.
trait Records: Sync {
    fn record_on<'a>(
        &'a self,
        action: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, std::result::Result<(), String>>;
}

impl Records for crate::handles::Audit {
    fn record_on<'a>(
        &'a self,
        action: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, std::result::Result<(), String>> {
        Box::pin(async move {
            permguard_host::composition::AuditHandle::record_on(
                self,
                action,
                Subject::System(COMPONENT),
                target,
            )
            .await
            .map_err(|error| error.to_string())
        })
    }
}

/// Records the round, then each reap candidacy on its own record: a mirror tombstoned, restored
/// or reaped (WP-7.2d).
async fn audited(recorder: &dyn Records, outcome: &round::Outcome) {
    let target = format!(
        "{} synchronized, {} blocked, {} failed, {} reaped, {} coordinators unreachable",
        outcome.synchronized, outcome.blocked, outcome.failed, outcome.reaped, outcome.unreachable
    );
    if let Err(error) = recorder.record_on("ledger.synchronized", &target).await {
        warn!(
            event.name = "sync.audit_failed",
            component = COMPONENT,
            error = %error,
            "the round happened and its audit record did not"
        );
    }
    for (action, mirror) in &outcome.candidacy {
        if let Err(error) = recorder.record_on(action, mirror).await {
            warn!(
                event.name = "sync.audit_failed",
                component = COMPONENT,
                error = %error,
                action = *action,
                "a reap candidacy changed and its audit record did not"
            );
        }
    }
}

/// What this replica removes of a tenant being deleted (`req1-iam-community.md`, Tenants on the
/// volume, step 3): once its spool holds no run of the tenant, every `tenants/<tenant>/`
/// directory of its space, the runs it received of it under `streams/…/consumer/`, and its data
/// and secrets under `data/` and `secrets/`.
struct Cleanup {
    producers: Vec<permguard_host::composition::StreamProducer>,
    consumers: Vec<permguard_host::composition::StreamConsumer>,
    tenant_data: Option<permguard_host::composition::TenantData>,
}

impl Cleanup {
    fn of(context: &PlaneContext<'_>) -> Self {
        #[allow(unused_mut)]
        let mut cleanup = Self {
            producers: Vec::new(),
            consumers: Vec::new(),
            tenant_data: crate::handles::tenant_data(context),
        };
        #[cfg(feature = "decision-evidence")]
        cleanup
            .producers
            .extend(crate::handles::decision_producer(context));
        #[cfg(feature = "event-evidence")]
        {
            cleanup
                .producers
                .extend(crate::handles::event_producer(context));
            cleanup
                .consumers
                .extend(crate::handles::event_consumer(context));
        }
        let _ = context;
        cleanup
    }
}

impl permguard_sync::fenced::Cleanup for Cleanup {
    fn clean(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String> {
        for producer in &self.producers {
            if producer.holds_tenant(tenant)? {
                return Ok(false);
            }
        }
        for consumer in &self.consumers {
            consumer.remove_tenant(tenant)?;
        }
        if let Some(tenant_data) = &self.tenant_data {
            tenant_data.remove(tenant)?;
        }
        Ok(true)
    }
}

/// Which batches of the history its Host imports over `events.import` this replica keeps
/// (`req1-iam-community.md`, Tenants on the volume, Filed on receipt), read at every batch from
/// its mirrors and the fences its rounds confirmed, as the Control Plane reads its catalog and its
/// fences for what it receives:
///
/// | The batch's resource                                       | Answer            |
/// | ---------------------------------------------------------- | ----------------- |
/// | a ledger this replica mirrors, its tenant `open`           | kept              |
/// | its tenant fenced `suspended`                              | `tenant_fenced`   |
/// | its tenant fenced `deleting`                               | `ledger_not_held` |
/// | a ledger it does not mirror, or not of the tenant named, deleted or never mirrored | `ledger_not_held` |
///
/// A refused batch is kept nowhere: a late batch never brings back a deleted zone or tenant.
pub struct ImportReceipt {
    /// The Plane's data in its space, where its mirrors and their fences are kept.
    pub root: std::path::PathBuf,
}

impl ImportReceipt {
    fn not_held(reason: String) -> permguard_host::refusal::Refusal {
        permguard_host::refusal::Refusal {
            code: permguard_core::codes::stream::LEDGER_NOT_HELD,
            reason,
        }
    }
}

impl permguard_host::composition::RunReceipt for ImportReceipt {
    fn receives(
        &self,
        resource: &permguard_core::authz::Resource,
    ) -> Result<(), permguard_host::refusal::Refusal> {
        let permguard_core::authz::Resource::Ledger {
            tenant,
            zone_id,
            ledger_id,
            ..
        } = resource
        else {
            return Err(Self::not_held(format!(
                "`{resource}` names no ledger this Data Plane mirrors"
            )));
        };
        // Held: mirrored under the tenant the resource names, its identity written by a round. A
        // resource names both by text: one that is no id is one no round mirrored.
        let Some(identity) = ZoneId::parse(zone_id)
            .zip(LedgerId::parse(ledger_id))
            .map(|(zone_id, ledger_id)| layout::Mirror {
                tenant: *tenant,
                zone_id,
                ledger_id,
            })
            .and_then(|mirror| permguard_mirror::held::identity_of(&mirror.path(&self.root)))
            .filter(|identity| identity.tenant == *tenant)
        else {
            return Err(Self::not_held(format!(
                "this Data Plane mirrors no ledger `{resource}`"
            )));
        };
        let fence = identity
            .authority
            .and_then(|authority| permguard_mirror::fences::read(&self.root, authority))
            .and_then(|held| {
                held.fences
                    .into_iter()
                    .find(|fence| fence.tenant == *tenant)
            });
        match fence.map(|fence| fence.state) {
            Some(permguard_core::fence::FenceState::Deleting) => Err(Self::not_held(format!(
                "the tenant {tenant} is being deleted: none of its history is kept"
            ))),
            Some(permguard_core::fence::FenceState::Suspended) => {
                Err(permguard_host::refusal::Refusal {
                    code: permguard_core::codes::iam::TENANT_FENCED,
                    reason: format!("the tenant {tenant} is suspended: imported again later"),
                })
            }
            Some(permguard_core::fence::FenceState::Open) | None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use permguard_core::identifier::{HostId, LedgerId, Uuid};

    /// Inventory Plane, Tenants and Usage: a Data Plane's space holds, of each tenant, the zones
    /// it mirrors under `tenants/<tenant>/zones/` and the bytes its `tenants/<tenant>/` holds,
    /// zone keys included; a tenant with only its zone keys is held with no zone.
    #[test]
    fn a_data_planes_holdings_are_its_tenants_directories() {
        use permguard_host::inventory::Holdings as _;
        let root = std::env::temp_dir().join(format!("pg-mirrored-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let zone = "0198f2aa-0000-7000-8000-000000000010";
        let ledger = root
            .join("tenants/platform/zones")
            .join(zone)
            .join("ledgers/l1");
        std::fs::create_dir_all(&ledger).expect("a mirror");
        std::fs::write(ledger.join("object"), [0u8; 40]).expect("an object");
        std::fs::write(root.join("tenants/platform/ZONE_KEYS"), [0u8; 2]).expect("keys");
        let other = "2000000000000177";
        std::fs::create_dir_all(root.join("tenants").join(other)).expect("a tenant");
        std::fs::write(root.join("tenants").join(other).join("ZONE_KEYS"), [0u8; 3]).expect("keys");

        let held = Mirrored { root: root.clone() }
            .by_tenant()
            .expect("measured");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            held["platform"].zones,
            std::collections::BTreeSet::from([ZoneId::parse(zone).expect("a zone's id")])
        );
        assert_eq!(held["platform"].bytes, 42);
        assert!(held[other].zones.is_empty());
        assert_eq!(held[other].bytes, 3);
    }

    /// BUG-0434, BUG-0435: a round a coordinator refused puts the loop in backoff, and the
    /// reason says the refusal apart from the coordinators that did not answer.
    #[test]
    fn a_refused_round_backs_off_and_is_said_apart_from_an_unanswered_one() {
        let mut outcome = round::Outcome::default();
        assert_eq!(
            service_state(&outcome),
            permguard_core::lifecycle::ServiceState::Running
        );
        assert_eq!(service_reason(&outcome), None);

        outcome
            .refused
            .insert("https://cp.example".to_owned(), "rate_limited".to_owned());
        assert_eq!(
            service_state(&outcome),
            permguard_core::lifecycle::ServiceState::Backoff
        );
        assert_eq!(
            service_reason(&outcome).as_deref(),
            Some(
                "1 coordinator(s) refused the round (rate_limited); retrying at the configured interval"
            )
        );

        outcome.unreachable = 1;
        assert_eq!(
            service_reason(&outcome).as_deref(),
            Some(
                "1 coordinator(s) did not answer, 1 coordinator(s) refused the round (rate_limited); retrying at the configured interval"
            )
        );
    }

    /// SEC-024, Tenants on the volume (Filed on receipt): the history imported over
    /// `events.import` is kept only for a ledger this replica mirrors, under the tenant the
    /// resource names; `ledger_not_held` for one it does not mirror or under `deleting`,
    /// `tenant_fenced` under `suspended`.
    #[test]
    fn sec_024_the_imported_history_is_kept_only_for_a_mirrored_ledger() {
        use permguard_core::authz::Resource;
        use permguard_core::fence::FenceState;
        use permguard_core::identifier::Tenant;
        use permguard_host::composition::RunReceipt as _;

        let root = std::env::temp_dir().join(format!(
            "permguard-import-receipt-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let tenant = Tenant::parse("2000000000000170").expect("a tenant");
        let zone = ZoneId::parse("0198f2aa-0000-7000-8000-000000000010").expect("a zone's id");
        let ledger =
            LedgerId::parse("0198f2aa-0000-7000-8000-000000000020").expect("a ledger's id");
        let authority = HostId::parse_hex("0123456789abcdef0123456789abcdef").expect("a host's id");
        let mirror = layout::Mirror {
            tenant,
            zone_id: zone,
            ledger_id: ledger,
        };
        std::fs::create_dir_all(mirror.path(&root)).expect("the mirror");
        permguard_mirror::held::record(
            &mirror.path(&root),
            &permguard_mirror::held::Identity {
                zone_id: zone,
                zone_name: "payroll".to_owned(),
                ledger_id: ledger,
                ledger_name: "main".to_owned(),
                server: "local".to_owned(),
                authority: Some(authority),
                task: None,
                tenant,
            },
        )
        .expect("its identity");
        let receipt = ImportReceipt { root: root.clone() };
        let code = |resource: &Resource| receipt.receives(resource).map_err(|refused| refused.code);
        let held = Resource::ledger("data", tenant, zone, ledger);
        assert_eq!(code(&held), Ok(()));
        // Another ledger, another tenant naming the same ids, a zone alone: none mirrored.
        for other in [
            Resource::ledger(
                "data",
                tenant,
                zone,
                LedgerId::parse("0198f2aa-0000-7000-8000-000000000021").expect("a ledger's id"),
            ),
            Resource::ledger("data", Tenant::Platform, zone, ledger),
            Resource::zone("data", tenant, zone),
        ] {
            assert_eq!(
                code(&other),
                Err(permguard_core::codes::stream::LEDGER_NOT_HELD),
                "{other}"
            );
        }
        for (state, refused) in [
            (
                FenceState::Suspended,
                Err(permguard_core::codes::iam::TENANT_FENCED),
            ),
            (
                FenceState::Deleting,
                Err(permguard_core::codes::stream::LEDGER_NOT_HELD),
            ),
            (FenceState::Open, Ok(())),
        ] {
            permguard_mirror::fences::write(
                &root,
                authority,
                &permguard_mirror::fences::Held::confirmed(
                    vec![permguard_mirror::fences::HeldFence {
                        tenant,
                        state,
                        generation: 1,
                    }],
                    1,
                ),
            )
            .expect("the fences");
            assert_eq!(code(&held), refused, "{state:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_jitter_means_the_interval_exactly() {
        let interval = Duration::from_secs(30);
        assert_eq!(with_jitter(interval, 0.0), interval);
    }

    /// F-20: the wait is `interval × (1 + jitter × u)` over the whole of `u ∈ [-1, 1]`, and the
    /// draws reach both halves.
    #[test]
    fn jitter_spreads_the_whole_fraction_over_both_halves() {
        let interval = Duration::from_secs(30);
        assert_eq!(jittered(interval, 0.1, -1.0), Duration::from_secs(27));
        assert_eq!(jittered(interval, 0.1, 1.0), Duration::from_secs(33));
        assert_eq!(jittered(interval, 0.1, 0.0), interval);
        assert_eq!(
            jittered(interval, 0.1, 7.0),
            Duration::from_secs(33),
            "a draw outside [-1, 1] is held to it"
        );

        let (mut below, mut above) = (0, 0);
        for _ in 0..256 {
            let waited = with_jitter(interval, 0.1);
            assert!(
                (Duration::from_secs(27)..=Duration::from_secs(33)).contains(&waited),
                "a tenth of thirty seconds is ±3s, got {waited:?}"
            );
            if waited < interval {
                below += 1;
            }
            if waited > interval {
                above += 1;
            }
        }
        assert!(
            below > 32 && above > 32,
            "both halves are drawn: {below} below, {above} above"
        );
    }

    #[test]
    fn a_wait_is_never_zero_however_the_numbers_fall() {
        assert!(with_jitter(Duration::from_millis(1), 0.5) >= Duration::from_millis(100));
    }

    /// WP-7.2c: a hint wakes the round before its tick, but never sooner than the spacing after
    /// the last one; without a hint the tick decides.
    #[tokio::test(start_paused = true)]
    async fn a_hint_wakes_the_round_no_sooner_than_its_spacing() {
        use tokio::time::Instant;
        let wake = tokio::sync::Notify::new();
        let (_stop, mut stopped) = watch::channel(false);
        let (wait, spacing) = (Duration::from_secs(30), Duration::from_secs(1));

        let begun = Instant::now();
        assert!(next_round(wait, spacing, begun, &wake, &mut stopped).await);
        assert_eq!(begun.elapsed(), wait, "no hint: the tick");

        let last = Instant::now();
        wake.notify_one();
        assert!(next_round(wait, spacing, last, &wake, &mut stopped).await);
        assert_eq!(last.elapsed(), spacing, "a hint at once: the spacing");

        let last = Instant::now();
        tokio::time::advance(Duration::from_secs(5)).await;
        wake.notify_one();
        let hinted = Instant::now();
        assert!(next_round(wait, spacing, last, &wake, &mut stopped).await);
        assert_eq!(
            hinted.elapsed(),
            Duration::ZERO,
            "a hint past the spacing: now"
        );
    }

    /// WP-7.2c: a stop ends the wait, a hinted one in its spacing included.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_the_wait_for_the_next_round() {
        use tokio::time::Instant;
        let (wait, spacing) = (Duration::from_secs(30), Duration::from_secs(60));
        let (stop, mut stopped) = watch::channel(false);
        let _ = stop.send(true);
        let wake = tokio::sync::Notify::new();
        assert!(!next_round(wait, spacing, Instant::now(), &wake, &mut stopped).await);

        let (stop, mut stopped) = watch::channel(false);
        let waiting = tokio::spawn(async move {
            let wake = tokio::sync::Notify::new();
            wake.notify_one();
            let begun = Instant::now();
            let next = next_round(wait, spacing, begun, &wake, &mut stopped).await;
            (next, begun.elapsed())
        });
        tokio::time::sleep(Duration::from_secs(10)).await;
        let _ = stop.send(true);
        let (next, waited) = waiting.await.expect("the wait ends");
        assert!(!next, "a stop during the spacing");
        assert!(waited < spacing, "{waited:?}");
    }

    /// WP-7.2d: a round is recorded, and each reap candidacy on a record of its own naming the
    /// mirror.
    #[tokio::test]
    async fn a_round_records_each_reap_candidacy() {
        #[derive(Default)]
        struct Log(std::sync::Mutex<Vec<(String, String)>>);
        impl Records for Log {
            fn record_on<'a>(
                &'a self,
                action: &'a str,
                target: &'a str,
            ) -> BoxFuture<'a, std::result::Result<(), String>> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((action.to_owned(), target.to_owned()));
                Box::pin(std::future::ready(Ok(())))
            }
        }
        let log = Log::default();
        let outcome = round::Outcome {
            reaped: 1,
            candidacy: vec![
                ("mirror.tombstoned", "a/z/l1".to_owned()),
                ("mirror.restored", "a/z/l2".to_owned()),
                ("mirror.reaped", "a/z/l3".to_owned()),
            ],
            ..Default::default()
        };
        audited(&log, &outcome).await;
        let recorded = log
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let actions: Vec<(&str, &str)> = recorded
            .iter()
            .map(|(action, target)| (action.as_str(), target.as_str()))
            .collect();
        assert_eq!(
            actions,
            vec![
                (
                    "ledger.synchronized",
                    "0 synchronized, 0 blocked, 0 failed, 1 reaped, 0 coordinators unreachable"
                ),
                ("mirror.tombstoned", "a/z/l1"),
                ("mirror.restored", "a/z/l2"),
                ("mirror.reaped", "a/z/l3"),
            ]
        );
    }

    /// SEC-039, step 3 of deleting a tenant (Tenants on the volume): once its spool holds no run of
    /// the tenant, a replica's cleanup removes every `tenants/<tenant>/` directory of its space,
    /// under `data/` (its mirrors and `ZONE_KEYS`), `streams/…/consumer/` (the runs it received)
    /// and `secrets/`, through the Host's stream engine and the space's data on the volume; another
    /// tenant's directories stay.
    #[cfg(feature = "event-evidence")]
    #[test]
    fn sec_039_a_replica_removes_every_directory_of_a_deleted_tenant_and_keeps_anothers() {
        use permguard_core::identifier::Tenant;
        use permguard_host::keys::ring::{Policy, Ring};
        use permguard_host_core::rings::HOST_OPERATIONS;
        use permguard_sync::fenced::Cleanup as _;

        let root = std::env::temp_dir().join(format!(
            "permguard-data-plane-cleanup-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("the volume's root");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            Duration::from_secs(30),
        ));
        let identity = Arc::new(
            permguard_host::identity::Identity::provision(
                &volume,
                Arc::new(permguard_host::keys::FileKeyProvider::new(
                    permguard_host::identity::directories(&volume)
                        .expect("the identity directory")
                        .1,
                )),
                permguard_host::identity::Suite::Ed25519Sha256V1,
                permguard_core::time::unix_now(),
                permguard_core::time::unix_now() * 1000,
            )
            .expect("provisioned"),
        );
        let operations = Arc::new(
            Ring::open(
                &volume,
                HOST_OPERATIONS,
                permguard_host::identity::Suite::Ed25519Sha256V1,
                Policy {
                    publish_ahead: Duration::from_secs(600),
                    rotate_every: Duration::from_secs(3600),
                    retain: Duration::from_secs(7200),
                },
                Arc::clone(&time),
            )
            .expect("the ring opens")
            .with_binder(identity.clone()),
        );
        permguard_core::KeyManager::maintain(operations.as_ref()).expect("maintained");
        let space = permguard_host::spaces::Space::new(
            permguard_host_core::ids::PlaneId::from_bytes([2; 16]),
            permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/dp-01",
            )
            .expect("an identifier"),
        )
        .expect("a space");
        // The runs the replica's event consumer received, filed by tenant.
        let consumer =
            permguard_stream::engine::Streams::open(&volume, &identity, operations, time)
                .expect("the engine opens")
                .register_consumer(
                    space.plane_id(),
                    permguard_events::stream::descriptor(),
                    permguard_events::stream::Codec,
                )
                .expect("registered");
        let cleanup = Cleanup {
            producers: Vec::new(),
            consumers: vec![permguard_host::composition::StreamConsumer::over(Arc::new(
                consumer,
            ))],
            tenant_data: Some(permguard_host::composition::TenantData::new(
                root.clone(),
                space.clone(),
            )),
        };

        let deleted = Tenant::parse("2000000000000077").expect("a tenant");
        let space_dir = root.join(space.directory());
        let held_by = |tenant: Tenant| {
            let data = space_dir.join(format!("data/tenants/{tenant}"));
            [
                data.join("zones/z1/ledgers/l1"),
                data.join("ZONE_KEYS"),
                space_dir.join(format!("streams/events/1/consumer/tenants/{tenant}/run")),
                space_dir.join(format!("secrets/tenants/{tenant}/zone-use")),
            ]
        };
        // The zone keys its Control Plane delivered to the replica, each in its tenant's secrets.
        let keys = permguard_host::secrets::ZoneKeys::open(&volume, space.plane_id())
            .expect("the replica's keys");
        let coordinator = permguard_host::secrets::Coordinator::of_root(
            permguard_host::secrets::Root::from_material(
                &[9; 32],
                permguard_host::secrets::KeyVersion::new(1).expect("v1"),
            )
            .expect("a root"),
            HostId::from_bytes([9; 16]),
        );
        for tenant in [deleted, Tenant::Platform] {
            coordinator
                .deliver(
                    &keys,
                    tenant,
                    permguard_host::secrets::ZonePurpose::AuditPseudonym,
                    &ZoneId::from_bytes([3; 16]),
                    &Uuid::from_bytes([3; 16]),
                )
                .expect("delivered");
            for held in held_by(tenant) {
                if held.ends_with("zone-use") {
                    continue;
                }
                if held.ends_with("l1") || held.ends_with("run") {
                    std::fs::create_dir_all(&held).expect("a directory");
                } else {
                    std::fs::create_dir_all(held.parent().expect("a parent")).expect("made");
                    std::fs::write(&held, b"held").expect("a file");
                }
            }
        }

        assert_eq!(
            cleanup.clean(deleted),
            Ok(true),
            "nothing of it in the spool"
        );
        for gone in [
            space_dir.join(format!("data/tenants/{deleted}")),
            space_dir.join(format!("streams/events/1/consumer/tenants/{deleted}")),
            space_dir.join(format!("secrets/tenants/{deleted}")),
        ] {
            assert!(!gone.exists(), "{} removed whole", gone.display());
        }
        for kept in held_by(Tenant::Platform) {
            assert!(kept.exists(), "another tenant's {} stays", kept.display());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// The skipped ticks are the ones a round outlasted: none within the interval, one per whole
    /// interval past it.
    #[test]
    fn a_round_skips_every_tick_it_outlasts() {
        let interval = Duration::from_secs(30);
        assert_eq!(skipped_ticks(Duration::from_secs(29), interval), 0);
        assert_eq!(skipped_ticks(Duration::from_secs(30), interval), 1);
        assert_eq!(skipped_ticks(Duration::from_secs(95), interval), 3);
        assert_eq!(skipped_ticks(Duration::from_secs(95), Duration::ZERO), 0);
    }
}
