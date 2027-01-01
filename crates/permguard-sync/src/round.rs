// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One round of synchronization: ask each coordinator what its `policy.mirror` tasks cover, keep
//! what is followed, mirror it, and remove what is no longer wanted. The local task of a process
//! hosting both Planes is one more coordinator: this Host (WP-7.7).
//!
//! # The order matters
//!
//! Discovery first, then mirroring, then reaping — and reaping only for
//! coordinators that **answered**. A coordinator that is unreachable must not
//! look like one that deleted everything: an unanswered coordinator
//! contributes nothing to the desired set, and nothing on disk is removed
//! because of it. Losing a connection is not a reason to lose a policy.
//!
//! # What a timeout can and cannot do
//!
//! Each mirror runs with a deadline, and the transports carry it into their
//! socket timeouts, which is where a stuck exchange actually gets cut. A
//! blocking thread cannot be killed in Rust — nothing can — so the honest
//! guarantee is this: a mirror that exceeds its deadline is **abandoned for
//! this round** (the round moves on and reports it), and the work it was
//! doing ends when its socket times out. Objects already fetched stay: they
//! are immutable and the next round reuses them.

use permguard_host::tasks::member::{LapsedTask, MemberTask, MemberTasks, VerifiedRing};
use std::sync::Arc;
use std::time::{Duration, Instant};

use permguard_core::Metrics;
use permguard_core::identifier::{HostId, LedgerId, Uuid, ZoneId};
use permguard_mirror::FsStore;
use permguard_mirror::pull::TrackedRef;

use permguard_mirror::held::Identity;
use tracing::{debug, error, info, warn};

use crate::layout::{self, Mirror};
use crate::measure;

/// What one round did, for the log line, the audit record and the gauges.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Mirrors that advanced or were already current.
    pub synchronized: usize,
    /// Mirrors this engine may not serve: synchronized, and refused by the
    /// load gate. Counted apart from failures, because nothing went wrong
    /// here — the ledger simply asks for an engine this one is not.
    pub blocked: usize,
    /// Mirrors that failed or ran out of their deadline.
    pub failed: usize,
    /// Mirrors removed: no longer followed, or gone from the server.
    pub reaped: usize,
    /// Coordinators that did not answer at all — the reason nothing was reaped
    /// for them.
    pub unreachable: usize,
    /// Coordinators that answered and refused the round, by source key, with the refusal: up,
    /// and nothing reaped for them either (BUG-0434, BUG-0435).
    pub refused: std::collections::BTreeMap<String, String>,
    /// Pairs of names more than one mirror answers to, which the decision path refuses until an
    /// alias names the authority they mean.
    pub contested: usize,
    /// How each coordinator fared, by its source key: what the plane's
    /// readiness is decided from (P2, F-13).
    pub sources: Vec<SourceOutcome>,
    /// Failures by the coordinator that listed the mirror, folded into `sources`
    /// once the round is over; of no interest after that.
    pub failed_by_server: std::collections::BTreeMap<String, usize>,
    /// Of those failures, the mirrors present and damaged, by label and by the coordinator that
    /// listed them, folded into `sources` likewise (BUG-0431).
    pub damaged_by_server: std::collections::BTreeMap<String, Vec<String>>,
    /// The coordinators this round's `policy.mirror` tasks named, by source key, and whether any
    /// of their tasks is required (WP-7.2a): what readiness waits for.
    pub coordinators: Vec<(String, bool)>,
    /// The coordinators, by source key, whose listing stayed incomplete this round: the ledgers
    /// past the ones they named are neither mirrored nor reaped (BUG-0448).
    pub incomplete: Vec<String>,
    /// The coordinators, by source key, a required task of which `mirrors.tasks` leaves out:
    /// awaited all the same, and said so (BUG-0424).
    pub left_out: Vec<String>,
    /// What became of reap candidates this round, each `(action, mirror)`, the mirror by its label
    /// (WP-7.2d): `mirror.tombstoned`, `mirror.restored` or `mirror.reaped`, for the audit trail.
    pub candidacy: Vec<(&'static str, String)>,
    /// The mirrors past the staleness bound at the end of the round, by label, and whether the
    /// task or server they come from is required (WP-7.2d, F-14).
    pub stale: Vec<(String, bool)>,
}

/// One server's part in a round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceOutcome {
    /// The server, exactly as configured.
    pub url: String,
    /// Whether it answered discovery at all.
    pub answered: bool,
    /// What it refused this round's listing with, when it did: it is up, and said no.
    pub refused: Option<String>,
    /// Mirrors it offered that were not mirrored this round.
    pub failed: usize,
    /// Of those, the mirrors present and damaged, by label: refused `ledger_damaged` rather than
    /// serving what they last verified (BUG-0431).
    pub damaged: Vec<String>,
}

impl SourceOutcome {
    /// Whether a round from this server succeeded: it answered, and every
    /// ledger it offered is mirrored.
    pub fn succeeded(&self) -> bool {
        self.answered && self.failed == 0
    }
}

impl Outcome {
    /// How the round ended, in one word, for the counter and the record.
    pub fn label(&self) -> &'static str {
        if self.label_success() {
            "ok"
        } else {
            "partial"
        }
    }

    /// Whether the round was a success for the loop's own record: nothing
    /// failed, every server answered and listed whole, nothing was contested.
    pub fn label_success(&self) -> bool {
        self.failed == 0
            && self.unreachable == 0
            && self.refused.is_empty()
            && self.contested == 0
            && self.incomplete.is_empty()
    }
}

/// The Host's legal and incident holds as the reap reads them (WP-7.3c).
#[derive(Clone, Default)]
pub enum Holds {
    /// No Host registered this plane: nothing is held.
    #[default]
    None,
    /// The Host's hold store.
    Store(Arc<dyn permguard_host::holds::HoldStore>),
    /// The plane reads holds and was handed none: nothing is reaped, since what a hold keeps is
    /// never guessed.
    Unavailable,
}

impl std::fmt::Debug for Holds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Store(_) => "Store",
            Self::Unavailable => "Unavailable",
        })
    }
}

/// Everything a round needs, resolved once at start.
pub struct Context {
    /// Who runs the round.
    pub runner: &'static crate::Runner,
    /// The member side of `policy.mirror` (WP-7.2a): the tasks this Host holds, snapshot every
    /// round, and a session on each. `None` where the Host holds no memberships.
    pub tasks: Option<Arc<dyn MemberTasks>>,
    /// How the file narrows those tasks: none, every task followed whole.
    pub selections: super::source::TaskSelections,
    pub root: std::path::PathBuf,
    /// The decision path, so a ledger that just arrived is checked and
    /// compiled here — off the request path, where it belongs. `None` in a
    /// test that is only about mirroring.
    pub decider: Option<Arc<dyn crate::Warm>>,
    pub deadline: Duration,
    pub parallelism: usize,
    /// The deployment's staleness bound, when it set one: a mirror whose last
    /// verified synchronization is older than this is alarmed on, per round.
    pub stale_after: Option<Duration>,
    /// `dataPlane.mirrors.expire_after`, which every round reports to its coordinators
    /// (`req1-iam-community.md`, Tenants): what an `expired` exclusion is checked against.
    pub expire_after: Option<Duration>,
    /// The identifier of the Plane that follows the tasks, which every round reports; none when no
    /// credential names it, which the report's wire text writes empty.
    pub follower: Option<permguard_core::identifier::PermguardId>,
    /// The replica's space on its Host, the plane id of the Host's registry, which every round
    /// reports beside its Host: a fence is acknowledged by replica (`req1-iam-community.md`
    /// Tenants); empty for a Data Plane of a Host with no registry.
    pub plane_id: String,
    /// What the replica removes of a tenant fenced `deleting` once it mirrors none of its zones:
    /// its spool drained, every `tenants/<tenant>/` directory of its space (Tenants on the volume,
    /// step 3). `None` where the Host composes no streams, which hold nothing of a tenant then.
    pub cleanup: Option<Arc<dyn crate::fenced::Cleanup>>,
    /// How long a task mirror its task no longer lists is kept before it is reaped (WP-7.2d).
    pub reap_grace: Duration,
    /// The Host's holds: a mirror whose ledger or zone a hold in force names is never reaped.
    pub holds: Holds,
    /// The bound on work that is **physically** outstanding.
    ///
    /// A deadline abandons a mirror logically; the blocking task it started
    /// keeps running until its socket gives up, and a blocking task cannot be
    /// killed. So the permit is held by the work itself and released when the
    /// work ends, not when the round stops waiting for it. Without this, a
    /// pathological endpoint accumulates threads across rounds while
    /// `parallelism` reports a number nobody is enforcing.
    pub permits: Arc<tokio::sync::Semaphore>,
    pub metrics: Metrics,
}

/// Runs one round to completion.
///
/// Sequential across coordinators (there are a handful, and one slow coordinator must not hide
/// another's failure in a race), concurrent across ledgers up to the configured parallelism —
/// because that is where the work is.
pub async fn run(context: Arc<Context>) -> Outcome {
    let started = Instant::now();
    let mut outcome = Outcome::default();
    let mut served: Vec<Served> = Vec::new();
    let mut answered = Vec::new();
    // The tasks whose listing was complete this round, as `<membership-id>/<task-id>` with their
    // revision: the only evidence a task mirror is no longer served (WP-7.2a).
    let mut listed_whole: Vec<(String, u64)> = Vec::new();
    // The session of every task listed this round: what its progress is reported on (WP-7.2d).
    let mut sessions = Vec::new();
    // What the staleness alarm names as required: the required tasks this Host holds, whether
    // their coordinator answered or not (WP-7.2d).
    let mut required: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // What this Host already knows ends a task mirror, whatever a coordinator lists: the tasks it
    // holds, which the configuration may no longer follow, and the memberships that ended
    // (BUG-0190, BUG-0193).
    let mut held_tasks: Vec<MemberTask> = Vec::new();
    let mut ended: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // The `control` memberships this Host ignores (iteration 05, decision C6).
    let mut ignored: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // The mirrored ledgers their coordinator says it deleted (BUG-0192).
    let mut deleted: Vec<Deleted> = Vec::new();

    // The coordinators of this Host's `policy.mirror` tasks (WP-7.2a): each its own source, its
    // ledgers of its authority.
    if let Some(tasks) = &context.tasks {
        let held = tasks.tasks();
        held_tasks.clone_from(&held);
        ended.extend(tasks.ended_memberships());
        ignored.extend(tasks.ignored_memberships());
        if held.is_empty() {
            // Not a failure: a plane not yet enrolled holds no task, and refuses every ledger as
            // one it does not serve; one whose membership is suspended holds no active task, and
            // keeps serving the mirrors it has, which no round moves (BUG-0438). Said every round,
            // so it is never mistaken for a quiet plane.
            warn!(
                event.name = "sync.no_task",
                component = context.runner.component,
                "{}",
                context.runner.no_task
            );
        }
        context.selections.report_unmatched(context.runner, &held);
        required.extend(held.iter().filter(|task| task.required).map(task_label));
        // A required task the file leaves out still counts for readiness: the signed manifest
        // says what the plane waits for, not a local file (WP-7.2a).
        let left_out: Vec<(String, bool)> = held
            .iter()
            .filter(|task| {
                task.required
                    && !context
                        .selections
                        .follows_task(&task.membership_id, &task.task_id)
            })
            .map(|task| (source_key(task.coordinator), true))
            .collect();
        let followed = held
            .into_iter()
            .filter(|task| {
                context
                    .selections
                    .follows_task(&task.membership_id, &task.task_id)
            })
            .collect();
        // What each task already mirrors here, which its listing asks the coordinator about: a
        // ledger it deleted ends at once (BUG-0192).
        let mirrored = mirrored_by_task(&context.root);
        for coordinator in by_coordinator(followed) {
            let key = coordinator.key();
            // The round's start, before its first request: what its mirrors' age counts from.
            let round_started = std::time::SystemTime::now();
            let report = super::fenced::report(&context, coordinator.authority);
            match listed(
                context.runner,
                tasks.as_ref(),
                &coordinator,
                &context.selections,
                &mirrored,
                &report,
                round_started,
            )
            .await
            {
                Ok(Listed {
                    found,
                    complete,
                    whole,
                    sessions: opened,
                    deleted: gone,
                    fences,
                }) => {
                    super::fenced::confirmed(
                        context.runner,
                        &context.root,
                        coordinator.authority,
                        fences,
                        round_started,
                    );
                    deleted.extend(gone);
                    listed_whole.extend(whole);
                    sessions.extend(opened);
                    debug!(
                        event.name = "sync.discovered",
                        component = context.runner.component,
                        server = key.as_str(),
                        mirrors = found.len(),
                        complete,
                        "the coordinator listed what its tasks cover"
                    );
                    // Only a complete listing of every task of the coordinator is evidence of
                    // what it no longer serves.
                    if complete {
                        answered.push(key.clone());
                    } else {
                        warn!(
                            event.name = "sync.listing_incomplete",
                            component = context.runner.component,
                            server = key.as_str(),
                            mirrors = found.len(),
                            "the coordinator's listing is not complete: the ledgers past the ones \
                             it named are not mirrored, and nothing it serves is removed"
                        );
                        outcome.incomplete.push(key.clone());
                    }
                    served.extend(found);
                }
                Err(error) => match &error.refused {
                    Some(code) => {
                        warn!(
                            event.name = "sync.server_refused",
                            component = context.runner.component,
                            server = key.as_str(),
                            code = code.as_str(),
                            error = %error,
                            "the coordinator refused the round: nothing it serves is removed on \
                             its account"
                        );
                        outcome.refused.insert(key.clone(), error.detail);
                    }
                    None => {
                        outcome.unreachable += 1;
                        warn!(
                            event.name = "sync.server_unreachable",
                            component = context.runner.component,
                            server = key.as_str(),
                            error = %error,
                            "the coordinator did not answer: nothing it serves is removed on its \
                             account"
                        );
                    }
                },
            }
            outcome.coordinators.push((key, coordinator.required));
        }
        for (key, required) in left_out {
            if !outcome.left_out.contains(&key) {
                outcome.left_out.push(key.clone());
            }
            match outcome
                .coordinators
                .iter_mut()
                .find(|(known, _)| *known == key)
            {
                Some((_, known)) => *known |= required,
                None => outcome.coordinators.push((key, required)),
            }
        }
    }

    // A mirror is named by its tenant and its ids, never by its coordinator: a pair listed twice is
    // one mirror, and of a pair two coordinators list only the first coordinator's is mirrored, a
    // Data Plane following one Control Plane; the other's is a failure of its round, said so.
    served.sort_by(|left, right| left.mirror.cmp(&right.mirror));
    served.dedup_by(|later, kept| {
        if later.mirror != kept.mirror {
            return false;
        }
        if later.identity.authority != kept.identity.authority {
            warn!(
                event.name = "sync.mirror_claimed",
                component = context.runner.component,
                server = later.server.as_str(),
                ledger = later.mirror.label().as_str(),
                "another coordinator lists these ids too: they are mirrored from one coordinator \
                 only, never from this one"
            );
            outcome.failed += 1;
            *outcome
                .failed_by_server
                .entry(later.server.clone())
                .or_default() += 1;
        }
        true
    });
    let mut wanted: Vec<Mirror> = served.iter().map(|held| held.mirror.clone()).collect();
    wanted.sort();
    wanted.dedup();

    // Mirror what is wanted, a bounded number at a time.
    let mut running = Vec::new();
    let parallelism = context.parallelism.max(1);
    for held in served.clone() {
        let carried = Arc::clone(&context);
        // The server is kept beside the task, not inside it: a mirror that panics is still
        // charged to the server that offered it, so its source cannot count as succeeded.
        let server = held.server.clone();
        running.push((
            server,
            tokio::spawn(async move {
                let mirror = held.mirror.clone();
                let outcome = mirror_one(&carried, &held).await;
                (mirror, outcome)
            }),
        ));
        if running.len() >= parallelism {
            outcome.absorb(join(context.runner, &mut running).await);
        }
    }
    outcome.absorb(join(context.runner, &mut running).await);

    // Reap, but only what a coordinator that *answered this round* no longer wants.
    let known = Known {
        held: &held_tasks,
        ended: &ended,
        ignored: &ignored,
        served: &served,
        deleted: &deleted,
    };
    let (reaped, candidacy) = reap(&context, &wanted, &answered, &listed_whole, &known);
    outcome.reaped = reaped;
    outcome.candidacy = candidacy;
    // Once this round's sessions leased what they could: the mirrors of a task past its offline
    // grace are not served until its coordinator leases it again (BUG-0437).
    if let Some(tasks) = &context.tasks {
        mark_lapsed(context.runner, &context.root, &tasks.lapsed_tasks());
    }
    // Two mirrors answering to one name are refused at the decision path: said here too, every
    // round, so the contest is seen before a request is refused over it (WP-7.2a).
    for ((zone, ledger), claimants) in permguard_mirror::held::contests(&context.root) {
        outcome.contested += 1;
        warn!(
            event.name = "sync.ledger_contested",
            component = context.runner.component,
            zone = zone.as_str(),
            ledger = ledger.as_str(),
            mirrors = claimants.join(", ").as_str(),
            one_authority = permguard_mirror::held::contested_within_one_authority(
                &context.root,
                &zone,
                &ledger
            ),
            "more than one mirror answers to this ledger's names: neither is served until one of \
             them is no longer followed, the `zones` and `ledgers` of `mirrors.tasks` or \
             `mirrors.local` leaving it out of all but one task; mirrors of two \
             authorities are told apart by an alias in `mirrors.aliases`, and two of one \
             authority, a ledger deleted or replaced under the same names, by the round that \
             removes the one its coordinator deleted or replaced"
        );
    }
    outcome.stale = staleness(&context, &required);
    // What each task's mirrors came to, on its own session (WP-7.2d).
    super::progress::report(
        context.runner,
        &context.root,
        &sessions,
        context.stale_after,
        context.deadline,
    )
    .await;
    let coordinators = outcome
        .coordinators
        .iter()
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    outcome.sources = coordinators
        .into_iter()
        .map(|url| SourceOutcome {
            answered: answered.iter().any(|answered| answered == &url),
            refused: outcome.refused.get(&url).cloned(),
            failed: outcome.failed_by_server.get(&url).copied().unwrap_or(0),
            damaged: outcome
                .damaged_by_server
                .get(&url)
                .cloned()
                .unwrap_or_default(),
            url,
        })
        .collect();

    context.metrics.count(
        &measure::ROUNDS,
        &[(permguard_core::metrics::labels::OUTCOME, outcome.label())],
    );
    context.metrics.observe(
        &measure::ROUND_SECONDS,
        &[],
        started.elapsed().as_secs_f64(),
    );
    holdings(&context);

    outcome
}

impl Outcome {
    fn absorb(&mut self, tally: Tally) {
        self.synchronized += tally.synchronized;
        self.blocked += tally.blocked;
        self.failed += tally.failed;
        for (server, failed) in tally.failed_by_server {
            *self.failed_by_server.entry(server).or_default() += failed;
        }
        for (server, damaged) in tally.damaged_by_server {
            self.damaged_by_server
                .entry(server)
                .or_default()
                .extend(damaged);
        }
    }
}

/// Waits for the running mirrors and counts how they ended, by the server that offered each.
async fn join(
    runner: &crate::Runner,
    running: &mut Vec<(String, tokio::task::JoinHandle<(Mirror, Attempt)>)>,
) -> Tally {
    let mut tally = Tally::default();
    for (server, handle) in running.drain(..) {
        match handle.await {
            Ok((_, Attempt::Current)) => tally.synchronized += 1,
            Ok((_, Attempt::Blocked)) => {
                tally.synchronized += 1;
                tally.blocked += 1;
            }
            Ok((_, Attempt::Failed)) => {
                tally.failed += 1;
                *tally.failed_by_server.entry(server).or_default() += 1;
            }
            Ok((mirror, Attempt::Damaged)) => {
                tally.failed += 1;
                *tally.failed_by_server.entry(server.clone()).or_default() += 1;
                tally
                    .damaged_by_server
                    .entry(server)
                    .or_default()
                    .push(mirror.label());
            }
            // A panicking mirror is a bug, and it must not take the loop with it; it is a
            // failure of the server's round like any other.
            Err(error) => {
                tally.failed += 1;
                *tally.failed_by_server.entry(server).or_default() += 1;
                warn!(
                    event.name = "sync.mirror_panicked",
                    component = runner.component,
                    error = %error,
                    "a mirror task ended abnormally"
                );
            }
        }
    }

    tally
}

/// What a batch of mirrors came to.
#[derive(Debug, Default)]
struct Tally {
    synchronized: usize,
    blocked: usize,
    failed: usize,
    failed_by_server: std::collections::BTreeMap<String, usize>,
    damaged_by_server: std::collections::BTreeMap<String, Vec<String>>,
}

/// How one mirror's round ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    /// Mirrored, and serveable.
    Current,
    /// Mirrored, and this engine may not serve it.
    Blocked,
    /// Not mirrored.
    Failed,
    /// Present, and damaged: not mirrored, and refused rather than served (BUG-0431).
    Damaged,
}

/// One ledger a coordinator's task listed: where it goes, who told us, and what it is called —
/// the names are what a decision request will ask for.
#[derive(Debug, Clone)]
pub struct Served {
    pub mirror: Mirror,
    /// When the round that listed it started: what its freshness counts from.
    pub round_started: std::time::SystemTime,
    pub server: String,
    pub identity: Identity,
    /// How its reads travel: the session of the task that listed it.
    pub via: Via,
}

/// How a mirror's reads travel: a `policy.mirror` task session (WP-7.2a), the task's bound on a
/// message, the `control.attest` set its session's first-contact proof presented (or, for the
/// local task, this Host's own) and the coordinator the statements must name (WP-7.2b).
#[derive(Clone)]
pub struct Via {
    pub session: super::task::Shared,
    pub max_body_bytes: u64,
    pub ring: VerifiedRing,
    pub coordinator: HostId,
    /// The task's revision: the epoch of the manifest it was read from (WP-7.2c).
    pub revision: u64,
}

impl std::fmt::Debug for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Via")
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

/// The `policy.mirror` tasks of one coordinator: one source, however many tasks and sessions
/// reach it (F-16).
pub(super) struct Coordinator {
    pub(super) authority: HostId,
    pub(super) tasks: Vec<MemberTask>,
    pub(super) required: bool,
}

impl Coordinator {
    /// The source key its mirrors are attributed to, in their identity and in the outcome.
    pub(super) fn key(&self) -> String {
        source_key(self.authority)
    }
}

/// The source key of the mirrors an authority serves.
pub fn source_key(authority: HostId) -> String {
    format!("host:{}", authority.hex())
}

/// `tasks`, grouped by coordinator, in a stable order.
pub(super) fn by_coordinator(tasks: Vec<MemberTask>) -> Vec<Coordinator> {
    let mut grouped: std::collections::BTreeMap<HostId, Coordinator> =
        std::collections::BTreeMap::new();
    for task in tasks {
        let held = grouped
            .entry(task.coordinator)
            .or_insert_with(|| Coordinator {
                authority: task.coordinator,
                tasks: Vec::new(),
                required: false,
            });
        held.required |= task.required;
        held.tasks.push(task);
    }
    let mut coordinators: Vec<Coordinator> = grouped.into_values().collect();
    for coordinator in &mut coordinators {
        coordinator.tasks.sort_by(|left, right| {
            (left.membership_id, &left.task_id).cmp(&(right.membership_id, &right.task_id))
        });
    }
    coordinators
}

/// What `coordinator`'s tasks list, and whether every listing was complete: a session per task,
/// its ledgers of the coordinator's authority. A task that cannot be opened or listed fails
/// the coordinator for this round.
async fn listed(
    runner: &crate::Runner,
    tasks: &dyn MemberTasks,
    coordinator: &Coordinator,
    selections: &super::source::TaskSelections,
    mirrored: &std::collections::BTreeMap<String, Vec<permguard_notp::LedgerIds>>,
    report: &permguard_notp::Round,
    round_started: std::time::SystemTime,
) -> Result<Listed, super::task::Unlisted> {
    let mut found = Vec::new();
    // Every task's first listing answered the fences, or the round confirms none.
    let mut fences = Some(Vec::new());
    let mut deleted = Vec::new();
    let mut complete = true;
    let mut whole = Vec::new();
    let mut sessions = Vec::new();
    for task in &coordinator.tasks {
        let session = tasks
            .open(task)
            .await
            .map_err(|refusal| super::task::Unlisted {
                refused: super::task::refused_by_coordinator(&refusal),
                detail: format!("opening task `{}`: {refusal}", task.task_id),
            })?;
        // The set the session's proof presented, its binding verified under the coordinator's
        // identity: a task without one has nothing its statements could verify under, and none
        // of its ledgers is mirrored (WP-7.2b).
        let Some(ring) = session.ring() else {
            warn!(
                event.name = "sync.task_unverified_ring",
                component = runner.component,
                task = task.task_id.as_str(),
                "the session presented no coordinator `control.attest` set this Host can verify: \
                 none of the task's ledgers is mirrored"
            );
            return Err(super::task::Unlisted::from(format!(
                "task `{}`: its session presented no verifiable coordinator `control.attest` set",
                task.task_id
            )));
        };
        let session: super::task::Shared = Arc::new(tokio::sync::Mutex::new(session));
        sessions.push((task.clone(), Arc::clone(&session)));
        let label = task_label(task);
        let held = mirrored.get(&label).map_or(&[][..], Vec::as_slice);
        let listing = super::task::list(&session, task, held, report).await?;
        complete &= listing.complete;
        fences = fences.zip(listing.fences).map(|(mut held, answered)| {
            held.extend(answered);
            held
        });
        deleted.extend(
            listing
                .deleted
                .unwrap_or_default()
                .into_iter()
                .map(|ids| Deleted {
                    authority: coordinator.authority,
                    zone_id: ids.zone_id,
                    ledger_id: ids.ledger_id,
                }),
        );
        if listing.complete {
            whole.push((label.clone(), task.revision));
        }
        for ledger in listing.ledgers {
            if !selections.follows(
                &task.membership_id,
                &task.task_id,
                &ledger.zone_name,
                &ledger.ledger_name,
            ) {
                continue;
            }
            found.push(Served {
                round_started,
                mirror: Mirror {
                    tenant: ledger.tenant,
                    zone_id: ledger.zone_id,
                    ledger_id: ledger.ledger_id,
                },
                server: coordinator.key(),
                identity: Identity {
                    zone_id: ledger.zone_id,
                    zone_name: ledger.zone_name,
                    ledger_id: ledger.ledger_id,
                    ledger_name: ledger.ledger_name,
                    server: coordinator.key(),
                    authority: Some(coordinator.authority),
                    task: Some(label.clone()),
                    tenant: ledger.tenant,
                },
                via: Via {
                    session: Arc::clone(&session),
                    max_body_bytes: task.max_body_bytes,
                    ring: ring.clone(),
                    coordinator: task.coordinator,
                    revision: task.revision,
                },
            });
        }
    }
    Ok(Listed {
        found,
        complete,
        whole,
        sessions,
        deleted,
        fences,
    })
}

/// What a coordinator's tasks listed: the ledgers, whether every listing was complete, the tasks
/// that listed whole with their revisions, and the session of each task, for its progress.
struct Listed {
    found: Vec<Served>,
    complete: bool,
    whole: Vec<(String, u64)>,
    sessions: Vec<(MemberTask, super::task::Shared)>,
    /// The mirrored ledgers the coordinator said it deleted (BUG-0192).
    deleted: Vec<Deleted>,
    /// The fences its tasks' listings carried; `None` when a listing carried none.
    fences: Option<Vec<permguard_notp::MirroredFence>>,
}

/// A ledger a coordinator said it deleted (BUG-0192): its ids, and that coordinator.
#[derive(Debug, Clone)]
struct Deleted {
    authority: HostId,
    zone_id: ZoneId,
    ledger_id: LedgerId,
}

/// The ledgers each task mirrors on this Host, by the task's label, from the mirrors' identity
/// files: what a listing asks its coordinator about (BUG-0192). A mirror that cannot be read is
/// left out: it is asked about once it reads.
fn mirrored_by_task(
    root: &std::path::Path,
) -> std::collections::BTreeMap<String, Vec<permguard_notp::LedgerIds>> {
    let mut by_task: std::collections::BTreeMap<String, Vec<permguard_notp::LedgerIds>> =
        std::collections::BTreeMap::new();
    for mirror in permguard_mirror::held::mirrors(root) {
        if let Some(task) = mirror.identity.task {
            by_task
                .entry(task)
                .or_default()
                .push(permguard_notp::LedgerIds {
                    zone_id: mirror.identity.zone_id,
                    ledger_id: mirror.identity.ledger_id,
                });
        }
    }
    by_task
}

/// How a task names the mirrors it listed: `<membership-id>/<task-id>`.
pub fn task_label(task: &MemberTask) -> String {
    format!("{}/{}", Uuid::from_bytes(task.membership_id), task.task_id)
}

/// Marks every mirror a task of `lapsed` listed as lapsed, and clears the mark of every other
/// (BUG-0437): the coordinator signed how long its policies are served unreached.
pub(crate) fn mark_lapsed(runner: &crate::Runner, root: &std::path::Path, lapsed: &[LapsedTask]) {
    for mirror in permguard_mirror::held::mirrors(root) {
        let lapse = mirror.identity.task.as_deref().and_then(|label| {
            lapsed.iter().find(|task| {
                label == format!("{}/{}", Uuid::from_bytes(task.membership_id), task.task_id)
            })
        });
        let Some(task) = lapse else {
            permguard_mirror::held::clear_lapsed(&mirror.path);
            continue;
        };
        if permguard_mirror::held::lapsed(&mirror.path).is_some() {
            continue;
        }
        let reason = format!(
            "its coordinator has not leased its task `{}` since the offline grace its lease \
             policy signs (`offline_grace_seconds`) ended at {}",
            task.task_id,
            permguard_core::time::to_rfc3339(i64::try_from(task.since).unwrap_or(i64::MAX))
        );
        warn!(
            event.name = "sync.mirror_lapsed",
            component = runner.component,
            ledger = mirror.log_id().as_str(),
            reason = reason.as_str(),
            "a mirror's task is past its offline grace: it is not served until its coordinator \
             leases the task again"
        );
        if let Err(error) = permguard_mirror::held::mark_lapsed(&mirror.path, &reason) {
            error!(
                event.name = "sync.mirror_lapse_unrecorded",
                component = runner.component,
                ledger = mirror.log_id().as_str(),
                error = error.as_str(),
                "a mirror past its task's offline grace could not be marked: the next round tries \
                 again"
            );
        }
    }
}

/// Mirrors one ledger, within its deadline, and prepares it for serving.
async fn mirror_one(context: &Context, served: &Served) -> Attempt {
    let mirror = &served.mirror;
    let server = served.server.as_str();
    let started = Instant::now();
    let path = mirror.path(&context.root);
    let mirror_path = path.clone();
    let tracked = TrackedRef {
        zone_id: mirror.zone_id,
        ledger_id: mirror.ledger_id,
        r#ref: "main".to_owned(),
    };

    // A Data Plane mirrors the one Control Plane it follows, and a mirror's path names no
    // coordinator: ids another coordinator's mirror already holds are never pulled into it from
    // this one, and its own coordinator's round keeps or removes it (Memberships, Zone provenance).
    if let Some(held) = permguard_mirror::held::identity_of(&path)
        && held.authority != served.identity.authority
    {
        warn!(
            event.name = "sync.mirror_claimed",
            component = context.runner.component,
            server = server,
            ledger = mirror.label().as_str(),
            "another coordinator's mirror holds these ids: it is not pulled from this one"
        );
        return Attempt::Failed;
    }
    let identity = served.identity.clone();
    let via = served.via.clone();
    let label = mirror.label();
    let runtime = tokio::runtime::Handle::current();
    // Held by the work, not by the wait: see `Context::permits`.
    let permit = match Arc::clone(&context.permits).acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => return Attempt::Failed,
    };
    let runner = context.runner;
    let work = blocking(move || {
        let _permit = permit;
        std::fs::create_dir_all(&path).map_err(|error| format!("creating the mirror: {error}"))?;
        // What this mirror is called, beside what it is. Written every round,
        // so a rename upstream reaches this plane with the next sync.
        permguard_mirror::held::record(&path, &identity)?;
        let store = FsStore::new(&path);
        // The pull and its verification on the task's session (WP-7.2a), its statements verified
        // under the coordinator's `control.attest` set (WP-7.2b), switched through the mirror's journal
        // (WP-7.2c).
        let Via {
            session,
            max_body_bytes,
            ring,
            coordinator,
            revision,
        } = via;
        // A checkpoint that does not parse is a view damaged at rest, refused `ledger_damaged`
        // until it is repaired (BUG-0431).
        let unparseable = match permguard_mirror::checkpoint::stored(&store, "refs/main")? {
            permguard_mirror::checkpoint::Stored::Unparseable(error) => Some(error),
            _ => None,
        };
        // The state in force first: views a crash left behind the journal are rewritten, and a
        // checkpoint that does not parse with them.
        let held = super::state::recover(&path)?;
        // The coordinator restored from a snapshot since this mirror was verified, as its
        // membership's re-anchor says: the head it signs now replaces the history it lost
        // (BUG-0445).
        let reanchor = held.as_ref().is_some_and(|held| {
            permguard_host_core::manifest::reanchored_since(held.revision, revision)
        });
        // A checkpoint that did not parse, and no journal state to write it again from: nothing on
        // the volume names a state to continue from. The mirror is pulled as one never verified,
        // bound to the authority and the `control.attest` set its session presented, and the
        // switch replaces the damaged view.
        let unanchored = unparseable.is_some() && held.is_none();
        if let Some(error) = unparseable {
            if unanchored {
                warn!(
                    event.name = "sync.checkpoint_unreadable",
                    component = runner.component,
                    ledger = label.as_str(),
                    error = error.as_str(),
                    "the mirror's checkpoint did not parse and its journal holds no state: it is \
                     pulled as a mirror never verified, bound to the set its session presented, and \
                     refused `ledger_damaged` until then"
                );
            } else {
                warn!(
                    event.name = "sync.checkpoint_repaired",
                    component = runner.component,
                    ledger = label.as_str(),
                    error = error.as_str(),
                    "the mirror's checkpoint did not parse: it is written again from the mirror's \
                     journal, the state last verified, and the round goes on from there"
                );
            }
        }
        let remote = super::task::TaskRemote::new(
            session,
            runtime,
            tracked.zone_id,
            tracked.ledger_id,
            max_body_bytes,
            &ring,
        );
        let verified = super::task::verified_pull(
            &store,
            &tracked,
            &remote,
            &ring,
            coordinator,
            reanchor || unanchored,
        )?;
        let state = super::state::MirrorState {
            revision,
            authority: verified.authority_host_id,
            zone: tracked.zone_id,
            ledger: tracked.ledger_id,
            reference: verified.reference.clone(),
            head: verified.head.clone(),
            counter: verified.counter,
            ref_digest: verified.ref_digest.clone(),
            ring_epoch: verified.ring_epoch,
            key_set_digest: ring.key_set_digest,
            verified_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|since| since.as_secs())
                .unwrap_or_default(),
            closure_digest: super::state::closure_digest(&verified.closure),
            verified: verified.statement.clone(),
            ring_binding: ring.binding.clone(),
        };
        // What the mirror held before, when the re-anchor replaced it.
        let replaced = match held {
            Some(held) if reanchor => {
                super::state::reanchor(&path, &state)?;
                (held.head != state.head).then_some((held.counter, held.head))
            }
            _ => {
                super::state::commit(&path, &state)?;
                None
            }
        };
        Ok((verified.counter, verified.fetched, replaced))
    });

    match tokio::time::timeout(context.deadline, work).await {
        Ok(Ok((counter, fetched, replaced))) => {
            if let Some((held_counter, held_head)) = replaced {
                warn!(
                    event.name = "sync.mirror_reanchored",
                    component = context.runner.component,
                    server = server,
                    ledger = mirror.label().as_str(),
                    counter = counter,
                    replaced.counter = held_counter,
                    replaced.head = %held_head,
                    "the coordinator was restored from a snapshot and re-anchored its membership: \
                     the mirror follows the head it signs now, in place of the one it lost"
                );
            }
            permguard_mirror::held::clear_diverged(&mirror_path);
            context.metrics.count(
                &measure::MIRRORS,
                &[(
                    permguard_core::metrics::labels::OUTCOME,
                    if fetched > 0 { "ok" } else { "unchanged" },
                )],
            );
            context
                .metrics
                .add(&measure::FETCHED_OBJECTS, &[], fetched as f64);
            permguard_mirror::held::touch_synced(&mirror_path, served.round_started);
            context.metrics.set_aggregated(
                &measure::MIRROR_AGE,
                permguard_core::Aggregate::Max,
                &mirror_key(mirror),
                0.0,
            );
            context.metrics.observe(
                &measure::MIRROR_SECONDS,
                &[],
                started.elapsed().as_secs_f64(),
            );
            if fetched > 0 {
                info!(
                    event.name = "sync.mirrored",
                    component = context.runner.component,
                    server = server,
                    ledger = mirror.label().as_str(),
                    counter = counter,
                    objects = fetched,
                    "the mirror advanced"
                );
            }

            // Now that the volume holds it: may this engine serve it, and can
            // it be compiled? Done here, once, off the decision path.
            warm(context, served).await
        }
        // A ledger with no history yet is not a failure: it is a ledger
        // nobody has applied to. The mirror exists, holds nothing, and fills
        // itself on the round after the first commit — pageing somebody for
        // every freshly created ledger would train them to ignore the page.
        Ok(Err(error)) if is_empty_ledger(&error) => {
            context.metrics.count(
                &measure::MIRRORS,
                &[(permguard_core::metrics::labels::OUTCOME, "empty")],
            );
            // A verified "nothing yet" is still a confirmation: the server
            // answered, and the emptiness is its answer. The marker beside no ref is what makes
            // the ledger `ledger_empty` rather than `ledger_not_mirrored` (BUG-0435).
            permguard_mirror::held::touch_synced(&mirror_path, served.round_started);
            context.metrics.set_aggregated(
                &measure::MIRROR_AGE,
                permguard_core::Aggregate::Max,
                &mirror_key(mirror),
                0.0,
            );
            debug!(
                event.name = "sync.ledger_empty",
                component = context.runner.component,
                server = server,
                ledger = mirror.label().as_str(),
                "the ledger has no history yet: the mirror waits for the first commit"
            );

            Attempt::Current
        }
        // A coordinator that presents a history this mirror does not continue: what the mirror
        // holds is a commit its coordinator no longer stands behind, and it is not served until a
        // round verifies again — after a restore, once the coordinator re-anchors the membership
        // (BUG-0445).
        Ok(Err(error)) if permguard_mirror::verify::diverged(&error) => {
            context.metrics.count(
                &measure::MIRRORS,
                &[(permguard_core::metrics::labels::OUTCOME, "diverged")],
            );
            if let Err(marking) = permguard_mirror::held::mark_diverged(&mirror_path, &error) {
                error!(
                    event.name = "sync.mirror_unmarked",
                    component = context.runner.component,
                    ledger = mirror.label().as_str(),
                    error = %marking,
                    "the divergence could not be recorded: the mirror is still served"
                );
            }
            error!(
                event.name = "sync.mirror_diverged",
                component = context.runner.component,
                server = server,
                ledger = mirror.label().as_str(),
                error = %error,
                "the coordinator presents a history this mirror does not continue: the ledger is \
                 not served until it verifies again; a coordinator restored from a snapshot \
                 re-anchors it with its next revision of the membership"
            );

            Attempt::Failed
        }
        Ok(Err(error)) => {
            context.metrics.count(
                &measure::MIRRORS,
                &[(permguard_core::metrics::labels::OUTCOME, "failed")],
            );
            // What the mirror holds is still served only when it can be read: one damaged — an
            // object, or a checkpoint that does not parse — that this round could not repair is
            // refused, and said so (BUG-0431).
            if matches!(warm(context, served).await, Attempt::Damaged) {
                warn!(
                    event.name = "sync.mirror_failed",
                    component = context.runner.component,
                    server = server,
                    ledger = mirror.label().as_str(),
                    error = %error,
                    "the mirror did not advance, and what it holds is damaged: it is refused \
                     `ledger_damaged` until a round fetches it whole"
                );

                return Attempt::Damaged;
            }
            warn!(
                event.name = "sync.mirror_failed",
                component = context.runner.component,
                server = server,
                ledger = mirror.label().as_str(),
                error = %error,
                "the mirror did not advance; what it already holds is still served"
            );

            Attempt::Failed
        }
        Err(_) => {
            context.metrics.count(
                &measure::MIRRORS,
                &[(permguard_core::metrics::labels::OUTCOME, "timeout")],
            );
            // As for a pull that failed: a damaged mirror is refused, and said so (BUG-0431).
            if matches!(warm(context, served).await, Attempt::Damaged) {
                warn!(
                    event.name = "sync.mirror_timeout",
                    component = context.runner.component,
                    server = server,
                    ledger = mirror.label().as_str(),
                    deadline.seconds = context.deadline.as_secs(),
                    "the mirror ran out of its deadline, and what it holds is damaged: it is \
                     refused `ledger_damaged` until a round fetches it whole"
                );

                return Attempt::Damaged;
            }
            warn!(
                event.name = "sync.mirror_timeout",
                component = context.runner.component,
                server = server,
                ledger = mirror.label().as_str(),
                deadline.seconds = context.deadline.as_secs(),
                "the mirror ran out of its deadline and is abandoned for this round"
            );

            Attempt::Failed
        }
    }
}

/// Publishes how stale every held mirror is, and alarms on each past the deployment's bound
/// (WP-7.2d, F-14): the mirrors this round could not reach included, which is the point — a plane
/// cut off from its coordinator still measures what it holds, from its last verified
/// synchronization, and the alarm names each ledger, its task or server, and whether that is
/// required. Answers the stale mirrors by label.
fn staleness(
    context: &Context,
    required: &std::collections::BTreeSet<String>,
) -> Vec<(String, bool)> {
    let mut stale = Vec::new();
    let Ok(present) = layout::on_disk(&context.root) else {
        return stale;
    };
    for mirror in present {
        let path = mirror.path(&context.root);
        let Some(age) = permguard_mirror::held::synced_age(&path) else {
            continue;
        };
        context.metrics.set_aggregated(
            &measure::MIRROR_AGE,
            permguard_core::Aggregate::Max,
            &mirror_key(&mirror),
            age.as_secs_f64(),
        );
        let Some(bound) = context.stale_after else {
            continue;
        };
        if age < bound {
            continue;
        }
        let identity = permguard_mirror::held::identity_of(&path);
        let source = identity
            .as_ref()
            .map(|held| held.task.clone().unwrap_or_else(|| held.server.clone()))
            .unwrap_or_default();
        let is_required = required.contains(&source);
        warn!(
            event.name = "sync.mirror_stale",
            component = context.runner.component,
            ledger = mirror.label().as_str(),
            source = source.as_str(),
            required = is_required,
            age.seconds = age.as_secs(),
            bound.seconds = bound.as_secs(),
            "this mirror is older than the deployment's staleness bound: it is still served, and \
             this line is the alarm"
        );
        stale.push((mirror.label(), is_required));
    }
    context
        .metrics
        .set(&measure::MIRRORS_STALE, &[], stale.len() as f64);
    stale
}

/// Reads a mirrored ledger for serving: the load gate, then the compile, into
/// the cache the surfaces answer from.
///
/// A ledger this engine may not serve is **not** a failed mirror: the mirror is
/// exactly what the server holds. It is a ledger that answers `unavailable`
/// until it changes, and [`permguard_mirror::block`] is what remembers that so the
/// next round costs one file read.
async fn warm(context: &Context, served: &Served) -> Attempt {
    let Some(decider) = context.decider.clone() else {
        return Attempt::Current;
    };
    let held = permguard_mirror::held::Mirror {
        path: served.mirror.path(&context.root),
        identity: served.identity.clone(),
    };
    let warmed = match blocking(move || Ok(decider.warm(&held))).await {
        Ok(warmed) => warmed,
        Err(error) => crate::Warmed::Damaged(error),
    };
    context.metrics.count(
        &measure::WARMED,
        &[(permguard_core::metrics::labels::OUTCOME, warmed.label())],
    );

    match &warmed {
        crate::Warmed::Ready { compiled } => {
            if *compiled > 0 {
                info!(
                    event.name = "sync.ledger_ready",
                    component = context.runner.component,
                    ledger = served.mirror.label().as_str(),
                    partitions = compiled,
                    "the ledger is compiled and ready to answer decisions"
                );
            }

            Attempt::Current
        }
        crate::Warmed::Empty => Attempt::Current,
        crate::Warmed::Blocked(_) => Attempt::Blocked,
        crate::Warmed::Damaged(detail) => {
            warn!(
                event.name = "sync.ledger_damaged",
                component = context.runner.component,
                ledger = served.mirror.label().as_str(),
                error = detail.as_str(),
                "the mirror is present and could not be read for serving: it is refused \
                 `ledger_damaged` until a round fetches it whole"
            );

            Attempt::Damaged
        }
    }
}

/// Whether a refusal means "this ledger has no history yet" rather than
/// "something went wrong" — the server says so through the not-found class of
/// the shared taxonomy, on both transports.
fn is_empty_ledger(error: &str) -> bool {
    error.contains("not_found") || error.contains("NotFound") || error.contains("no ref")
}

/// Removes mirrors on disk that no answering server wants any more, and what became of each
/// task mirror's candidacy (WP-7.2d).
/// What this Host knows of its own that ends a task mirror, beside a coordinator's listings.
struct Known<'a> {
    /// The `policy.mirror` tasks this Host holds.
    held: &'a [MemberTask],
    /// The memberships that ended for good, as UUID text.
    ended: &'a std::collections::BTreeSet<String>,
    /// The `control` memberships this Host ignores, as UUID text (iteration 05, decision C6).
    ignored: &'a std::collections::BTreeSet<String>,
    /// What the coordinators listed this round.
    served: &'a [Served],
    /// The mirrored ledgers their coordinator deleted (BUG-0192).
    deleted: &'a [Deleted],
}

/// Why a task mirror is no longer served on a decision this Host already holds, rather than on a
/// coordinator's absence, which the grace protects against: its membership ended (BUG-0190) or is
/// an ignored `control` one (iteration 05, decision C6), the
/// configuration no longer follows its task or its ledger (BUG-0193), its coordinator deleted its
/// ledger, or its coordinator lists a ledger of the same zone and name under another id, the one
/// that replaced it (BUG-0192).
fn ended_by(context: &Context, known: &Known<'_>, identity: &Identity) -> Option<&'static str> {
    let task = identity.task.as_deref()?;
    let membership = task.split('/').next().unwrap_or_default();
    if known.ended.contains(membership) {
        return Some("membership_ended");
    }
    if known.ignored.contains(membership) {
        return Some("membership_ignored");
    }
    if let Some(held) = known.held.iter().find(|held| task_label(held) == task)
        && !context.selections.follows(
            &held.membership_id,
            &held.task_id,
            &identity.zone_name,
            &identity.ledger_name,
        )
    {
        return Some("not_followed");
    }
    if known.deleted.iter().any(|gone| {
        identity.authority == Some(gone.authority)
            && gone.zone_id == identity.zone_id
            && gone.ledger_id == identity.ledger_id
    }) {
        return Some("deleted");
    }
    let replaced = known.served.iter().any(|served| {
        served.identity.authority == identity.authority
            && served.identity.zone_id == identity.zone_id
            && served.identity.ledger_name == identity.ledger_name
            && served.identity.ledger_id != identity.ledger_id
    });
    replaced.then_some("replaced")
}

fn reap(
    context: &Context,
    wanted: &[Mirror],
    answered: &[String],
    listed_whole: &[(String, u64)],
    known: &Known<'_>,
) -> (usize, Vec<(&'static str, String)>) {
    let mut candidacy = Vec::new();
    let Ok(present) = layout::on_disk(&context.root) else {
        return (0, candidacy);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or_default();
    let mut removed = 0;
    for mirror in present {
        let path = mirror.path(&context.root);
        if wanted.contains(&mirror) {
            // Listed again: a candidacy ends, and the mirror was never touched (WP-7.2d).
            match super::tombstone::clear(&path) {
                Ok(true) => {
                    info!(
                        event.name = "sync.mirror_restored",
                        component = context.runner.component,
                        ledger = mirror.label().as_str(),
                        "its task lists the mirror again: it is no longer a reap candidate"
                    );
                    candidacy.push(("mirror.restored", mirror.label()));
                }
                Ok(false) => {}
                Err(error) => warn!(
                    event.name = "sync.tombstone_unremovable",
                    component = context.runner.component,
                    ledger = mirror.label().as_str(),
                    error = error.as_str(),
                    "the tombstone of a listed mirror could not be removed"
                ),
            }
            continue;
        }
        // Ended by what this Host knows of its own: reaped at once, no grace, unless a hold keeps it
        // (BUG-0190, BUG-0192, BUG-0193).
        if let Some(identity) = permguard_mirror::held::identity_of(&path)
            && let Some(reason) = ended_by(context, known, &identity)
        {
            if held_by_a_hold(context, &mirror, now) {
                continue;
            }
            info!(
                event.name = "sync.mirror_ended",
                component = context.runner.component,
                ledger = mirror.label().as_str(),
                reason,
                "this Host knows the mirror is no longer served — its membership ended, its \
                 configuration no longer follows it, or its ledger was deleted or replaced — so \
                 it is removed now rather than after the grace"
            );
            candidacy.push(("mirror.tombstoned", mirror.label()));
            removed += remove_reaped(context, &mirror, reason, &mut candidacy);
            continue;
        }
        // Absence is only evidence of deletion when the observation was
        // complete — and it is complete only for the server that put this
        // mirror here. A mirror whose server did not answer this round is a
        // mirror nobody has said anything about: it stays.
        //
        // Without this, a partition towards one of several control planes
        // would delete that control plane's policies from this plane, which is
        // exactly the failure the unreachable-server rule exists to prevent.
        let identity = permguard_mirror::held::identity_of(&path);
        // A task's mirror is attributed to that task, not to its coordinator: another task of
        // the same coordinator listing whole says nothing of it, and a task this round did not
        // list — its membership suspended, its listing cut short — removes nothing (WP-7.2a).
        // Its own task's whole listing is the evidence, and the only one: what another task of
        // the coordinator listed, whole or not, decides nothing about it.
        let task_whole = match identity.as_ref().and_then(|held| held.task.as_ref()) {
            Some(task) => match listed_whole.iter().find(|(whole, _)| whole == task) {
                Some((_, revision)) => Some((task.clone(), *revision)),
                None => {
                    debug!(
                        event.name = "sync.reap_skipped",
                        component = context.runner.component,
                        ledger = mirror.label().as_str(),
                        task = task.as_str(),
                        "the task that listed it did not list whole this round: nothing is removed"
                    );
                    continue;
                }
            },
            None => None,
        };
        let source = identity.map(|identity| identity.server);
        match &source {
            _ if task_whole.is_some() => {}
            Some(server) if answered.iter().any(|answered| answered == server) => {}
            Some(server) => {
                debug!(
                    event.name = "sync.reap_skipped",
                    component = context.runner.component,
                    ledger = mirror.label().as_str(),
                    server = server.as_str(),
                    "its server did not answer this round: nothing is removed on its account"
                );
                continue;
            }
            None => {
                // No identity file: this plane cannot attribute the mirror to
                // any server, so it cannot know whether anybody still wants
                // it. Reported rather than removed — the safe direction.
                context.metrics.count(
                    &measure::REAPED,
                    &[(permguard_core::metrics::labels::REASON, "unattributable")],
                );
                warn!(
                    event.name = "sync.reap_unattributable",
                    component = context.runner.component,
                    ledger = mirror.label().as_str(),
                    "the mirror names no server: it was left in place"
                );
                continue;
            }
        }
        // A task mirror goes only on a second complete listing without it, the grace after the
        // first: the first writes its tombstone and the mirror keeps serving (WP-7.2d).
        if let Some((task, revision)) = task_whole {
            let first = match super::tombstone::read(&path) {
                Ok(Some(tombstone)) => Some(tombstone.first_absent_at),
                Ok(None) => None,
                Err(error) => {
                    // Unreadable: the candidacy starts again, never shortened.
                    warn!(
                        event.name = "sync.tombstone_unreadable",
                        component = context.runner.component,
                        ledger = mirror.label().as_str(),
                        error = error.as_str(),
                        "the mirror's tombstone could not be read: its grace starts again"
                    );
                    None
                }
            };
            let Some(first) = first else {
                let tombstone = super::tombstone::Tombstone {
                    first_absent_at: now,
                    task,
                    revision,
                };
                match super::tombstone::write(&path, &tombstone) {
                    Ok(()) => {
                        info!(
                            event.name = "sync.mirror_tombstoned",
                            component = context.runner.component,
                            ledger = mirror.label().as_str(),
                            grace.seconds = context.reap_grace.as_secs(),
                            "its task no longer lists the mirror: it is a reap candidate, and \
                             still served"
                        );
                        candidacy.push(("mirror.tombstoned", mirror.label()));
                    }
                    Err(error) => warn!(
                        event.name = "sync.reap_refused",
                        component = context.runner.component,
                        ledger = mirror.label().as_str(),
                        error = error.as_str(),
                        "the mirror's tombstone could not be written: it was left in place"
                    ),
                }
                continue;
            };
            if now.saturating_sub(first) < context.reap_grace.as_secs() {
                debug!(
                    event.name = "sync.reap_deferred",
                    component = context.runner.component,
                    ledger = mirror.label().as_str(),
                    "the mirror is a reap candidate within its grace"
                );
                continue;
            }
        }
        // A hold keeps the ledger: the mirror stays, a candidate, until the hold goes (WP-7.3c).
        if held_by_a_hold(context, &mirror, now) {
            continue;
        }
        removed += remove_reaped(context, &mirror, "not_followed", &mut candidacy);
    }
    (removed, candidacy)
}

/// Whether a hold keeps `mirror`'s ledger (WP-7.3c), or the holds cannot be read: either way the
/// mirror stays.
fn held_by_a_hold(context: &Context, mirror: &Mirror, now: u64) -> bool {
    let held = match &context.holds {
        Holds::None => Ok(false),
        Holds::Store(store) => store
            .keeps(mirror.zone_id, mirror.ledger_id, now)
            .map_err(|error| error.to_string()),
        Holds::Unavailable => Err("this plane was handed no hold store".to_owned()),
    };
    match held {
        Ok(false) => false,
        Ok(true) => {
            info!(
                event.name = "sync.reap_held",
                component = context.runner.component,
                ledger = mirror.label().as_str(),
                "a hold keeps this ledger: the mirror stays"
            );
            true
        }
        Err(error) => {
            warn!(
                event.name = "sync.reap_refused",
                component = context.runner.component,
                ledger = mirror.label().as_str(),
                error = error.as_str(),
                "the holds could not be read: nothing is removed"
            );
            true
        }
    }
}

/// Removes `mirror`, counted under `reason` and recorded as `mirror.reaped`: one when it went.
fn remove_reaped(
    context: &Context,
    mirror: &Mirror,
    reason: &'static str,
    candidacy: &mut Vec<(&'static str, String)>,
) -> usize {
    match layout::remove(&context.root, mirror) {
        Ok(()) => {
            context.metrics.count(
                &measure::REAPED,
                &[(permguard_core::metrics::labels::REASON, reason)],
            );
            info!(
                event.name = "sync.reaped",
                component = context.runner.component,
                ledger = mirror.label().as_str(),
                reason,
                "the mirror is no longer followed and was removed"
            );
            candidacy.push(("mirror.reaped", mirror.label()));
            1
        }
        Err(error) => {
            warn!(
                event.name = "sync.reap_refused",
                component = context.runner.component,
                ledger = mirror.label().as_str(),
                error = %format!("{error:#}"),
                "the mirror was left in place"
            );
            0
        }
    }
}

/// Refreshes the holdings gauges: how many mirrors, in how many zones, and
/// what they occupy. Read from disk rather than counted along the way, so the
/// numbers cannot drift from the volume.
fn holdings(context: &Context) {
    if !context.metrics.is_recording() {
        return;
    }
    let Ok(present) = layout::on_disk(&context.root) else {
        return;
    };
    // A mirror that is no longer on the volume stops counting: its age would otherwise hold the
    // oldest-mirror gauge up until the process restarts, and its blocked state would stay counted.
    let held: std::collections::BTreeSet<String> = present.iter().map(mirror_key).collect();
    for (metric, how) in [
        (&measure::MIRROR_AGE, permguard_core::Aggregate::Max),
        (&context.runner.blocked, permguard_core::Aggregate::Sum),
    ] {
        context
            .metrics
            .retain_aggregated(metric, how, |resource| held.contains(resource));
    }

    // Totals only: a mirror's own size would be a series per ledger, which P10 forbids.
    let mut zones = std::collections::BTreeSet::new();
    let mut total_bytes = 0u64;
    for mirror in &present {
        total_bytes += layout::size_of(&context.root, mirror);
        zones.insert(mirror.zone_id);
    }
    context
        .metrics
        .set(&measure::MIRROR_BYTES, &[], total_bytes as f64);
    context
        .metrics
        .set(&measure::MIRRORS_HELD, &[], present.len() as f64);
    context
        .metrics
        .set(&measure::ZONES_HELD, &[], zones.len() as f64);
}

/// Runs blocking work on the blocking pool, flattening the join error: a
/// panicking mirror is a bug, and it reads as a failure of that mirror alone.
async fn blocking<T, F>(work: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(outcome) => outcome,
        Err(error) => Err(format!("the task ended abnormally: {error}")),
    }
}

/// The resource a mirror's age is kept under: the oldest mirror is the series, never the mirror.
fn mirror_key(mirror: &Mirror) -> String {
    format!("{}/{}", mirror.zone_id, mirror.ledger_id)
}
