// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The readiness monitor of the declared service objectives (TS-5): readiness becomes false before
//! a safety margin is exhausted, not after the objective has been violated.
//!
//! | Objective               | Measured as                                                    | Held when                       |
//! | ----------------------- | -------------------------------------------------------------- | ------------------------------- |
//! | `mirror_staleness`      | `permguard_sync_mirror_age_seconds`, the stalest mirror        | past four fifths of it          |
//! | `spool_headroom`        | the gauge of the spool a Plane declares, against its capacity  | less free than the headroom     |
//! | `audit_ingestion_lag`   | the oldest record no Audit Plane acknowledged                  | past four fifths of it          |
//! | `audit_acknowledgement_lag` | the oldest seal no Audit Plane acknowledged                | past four fifths of it          |
//! | `audit_silence`         | since the Audit Plane last acknowledged a batch or a heartbeat | past four fifths of it          |
//! | `backup_interval`       | the newest finalized backup, or the volume's creation          | past four fifths of it          |
//! | `evidence_shipping_lag` | the longest a stream behind has gone with no acknowledgement   | past four fifths of it          |
//! | the qualification       | the qualified record's `expires_at`, from `production`         | once it has passed              |
//!
//! A trail that cannot be measured counts against `audit_ingestion_lag` and
//! `audit_acknowledgement_lag`: how far behind it stands is not known, so neither is within its
//! margin. The first look that cannot measure it leaves the verdict before it as it is, and the
//! second in a row counts; a Host that was given no verdict yet is held at the first.
//!
//! A hold names its objective and is released by the first pass that measures it within its
//! margin. The other objectives are validated at Bootstrap against the bounds that act on them
//! ([`permguard_core::objectives`]): what a subsystem enforces itself is not measured twice. The
//! hold's reason is a sentence of numbers; the objective is the only label, so the telemetry it
//! reaches stays bounded.
//!
//! The audit watch measures the same three every pass ([`ShipLag`]) and, where the assurance
//! profile requires the trails to leave the volume (`audit.external_checkpoints`, from
//! `production`), makes the Host `degraded: audit_shipping` while one passes
//! `operations.audit.ship.max_lag` or a trail cannot be measured, named, and restores it once none
//! does (`req1-iam-community.md`
//! Audit Plane).
//!
//! The shipping watch runs whatever the profile (`8-architecture-storage-operations.md`, service
//! objectives): a stream behind its required subscriptions whose acknowledgement has not moved for
//! longer than [`SHIPPING_STALL`], or four fifths of `evidence_shipping_lag` when that is shorter,
//! never less than [`SHIPPING_FLOOR`], one reconnection and one watch pass, makes the Host
//! `degraded: shipping`, named, and sets [`SHIPPING_STALLED`]; readiness is held only past four
//! fifths of the declared objective, never under the same floor. It clears when the acknowledgement moves. A
//! stall is learned within minutes, never from a missing record. The watch remembers in-process:
//! after a restart a stream still stalled is named again one bound later.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::metrics::Metric;
use permguard_core::objectives::{Objectives, within_margin};
use permguard_host::audit::lag::{Lags, ShipLag};
use permguard_host::composition::Unshipped;

/// What a stale qualification holds readiness under, beside the objectives.
pub const STORAGE_QUALIFICATION: &str = "storage_qualification";

/// How often the measures are read.
pub const PASS: Duration = Duration::from_secs(15);

/// The capability a shipping stall degrades the Host on: `degraded: shipping`.
pub const SHIPPING: &str = "shipping";

/// The capability trails standing behind their Audit Plane past `operations.audit.ship.max_lag`
/// degrade the Host on: `degraded: audit_shipping`.
pub const AUDIT_SHIPPING: &str = "audit_shipping";

/// How long a stream may stay behind with no acknowledgement before it is stalled, when
/// `evidence_shipping_lag` is not declared.
pub const SHIPPING_STALL: Duration = Duration::from_secs(300);

/// The longest a reconnection and a resend take in normal operation: a full-jitter backoff that
/// reaches seconds, a new session, the batch again (iteration 04, G3).
pub const SHIPPING_RESEND: Duration = Duration::from_secs(15);

/// The shortest a stream may stay behind before it counts as stalled, whatever the objective:
/// shipping is continuous (iteration 04), so a record waits for no pass, only for a reconnection
/// ([`SHIPPING_RESEND`]), and this watch reads once every [`PASS`] (BUG-0250).
/// `evidence_shipping_lag` is therefore useful from a margin of this, 30s, an objective of at
/// least 38s; a shorter one is measured against this floor, which is said at start.
pub const SHIPPING_FLOOR: Duration =
    Duration::from_secs(SHIPPING_RESEND.as_secs() + PASS.as_secs());

/// How many stalled streams a degradation names; the rest are counted.
const STALLS_NAMED: usize = 5;

/// How long the longest stream behind has gone without an acknowledgement, in seconds; 0 when
/// none is behind, or one has just fallen behind.
pub const SHIPPING_STALLED: Metric = Metric::gauge(
    "permguard_stream_shipping_stalled_seconds",
    "Seconds the longest stream behind its required subscriptions has gone with no acknowledgement.",
);

/// The shipping watch's memory: for each stream behind, what it was acknowledged through and when
/// that last moved, on the guard's monotonic time.
#[derive(Debug, Default)]
pub struct Stalls {
    since: BTreeMap<(String, String), (u64, Duration)>,
}

impl Stalls {
    /// Takes the streams `behind` at `now`: a stream no longer behind is forgotten, one whose
    /// acknowledgement moved starts again. Answers each stream with how long it has gone without
    /// moving, the longest first.
    pub fn observe(&mut self, behind: &[Unshipped], now: Duration) -> Vec<(String, Duration)> {
        let mut kept = BTreeMap::new();
        for stream in behind {
            let key = (stream.stream.clone(), stream.resource.clone());
            let since = match self.since.get(&key) {
                Some((acked, since)) if *acked == stream.truncate_safe => *since,
                _ => now,
            };
            kept.insert(key, (stream.truncate_safe, since));
        }
        self.since = kept;
        let mut stalled: Vec<(String, Duration)> = self
            .since
            .iter()
            .map(|((stream, resource), (acked, since))| {
                (
                    format!("{stream} {resource} acknowledged through {acked}"),
                    now.saturating_sub(*since),
                )
            })
            .collect();
        stalled.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        stalled
    }
}

/// The Host's shipping degradation for `stalled`, the streams past `bound`: `None` when none is.
pub fn shipping_degradation(stalled: &[(String, Duration)], bound: Duration) -> Option<String> {
    let past: Vec<&(String, Duration)> = stalled.iter().filter(|(_, idle)| *idle > bound).collect();
    if past.is_empty() {
        return None;
    }
    let named: Vec<String> = past
        .iter()
        .take(STALLS_NAMED)
        .map(|(stream, idle)| format!("{stream}, not moved for {}s", idle.as_secs()))
        .collect();
    let more = past.len().saturating_sub(STALLS_NAMED);
    Some(format!(
        "{}: past the {}s bound: {}{}",
        permguard_core::codes::stream::SHIPPING_STALLED,
        bound.as_secs(),
        named.join("; "),
        if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        }
    ))
}

/// What one pass measured; `None` where nothing measured it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Measures {
    /// Seconds since the stalest mirror last synchronized.
    pub mirror_age: Option<f64>,
    /// Bytes the spool nearest its capacity holds, and the most it may hold.
    pub spool: Option<(f64, u64)>,
    /// How far the Host's trails stand behind its Audit Plane; `None` when this process ships no
    /// trail.
    pub audit: Option<Lags>,
    /// Whether the verdict before on the audit trails stands, unless a lag that was measured is
    /// past its bound: this look alone could not measure some trail.
    pub audit_verdict_stands: bool,
    /// How long since the newest finalized backup, or since the volume was created without one.
    pub since_backup: Option<Duration>,
    /// When the volume's qualification record expired, once it has: from `production` the volume
    /// is then out of Ready like an unqualified one (TS-5).
    pub qualification_expired_at: Option<i64>,
    /// Each stream behind its required subscriptions, with how long it has gone without an
    /// acknowledgement, the longest first; empty when none is behind, `None` when this process
    /// ships nothing or its streams could not be read this pass.
    pub stalled: Option<Vec<(String, Duration)>>,
}

/// Each monitored objective, with the reason to hold readiness for it, or `None` to release it.
pub fn judge(objectives: &Objectives, measures: &Measures) -> Vec<(&'static str, Option<String>)> {
    let mut judged = vec![(
        STORAGE_QUALIFICATION,
        measures.qualification_expired_at.map(|at| {
            format!(
                "{}: the volume's qualification record expired at {}: renew its evidence",
                permguard_core::codes::storage::QUALIFICATION_STALE,
                permguard_core::time::to_rfc3339(at)
            )
        }),
    )];
    if let Some(objective) = objectives.mirror_staleness {
        let margin = within_margin(objective);
        judged.push((
            "mirror_staleness",
            measures
                .mirror_age
                .filter(|age| *age > margin.as_secs_f64())
                .map(|age| {
                    format!(
                        "the stalest mirror is {age:.0}s old, past {}s, four fifths of the \
                         {}s objective",
                        margin.as_secs(),
                        objective.as_secs()
                    )
                }),
        ));
    }
    if let Some(headroom) = objectives.spool_headroom {
        judged.push((
            "spool_headroom",
            measures.spool.and_then(|(held, capacity)| {
                if capacity == 0 {
                    return None;
                }
                #[allow(clippy::cast_precision_loss)]
                let capacity = capacity as f64;
                let free = 100.0 * (capacity - held) / capacity;
                (free < f64::from(headroom)).then(|| {
                    format!(
                        "the decision spool has {free:.1}% free, under the {headroom}% headroom"
                    )
                })
            }),
        ));
    }
    if let Some(lags) = &measures.audit {
        let unmeasured = unmeasured(lags);
        let measured = [
            (
                "audit_ingestion_lag",
                objectives.audit_ingestion_lag,
                lags.ingestion,
                unmeasured.as_ref(),
                "the oldest record no Audit Plane acknowledged",
            ),
            (
                "audit_acknowledgement_lag",
                objectives.audit_acknowledgement_lag,
                lags.acknowledgement,
                unmeasured.as_ref(),
                "the oldest seal no Audit Plane acknowledged",
            ),
            (
                "audit_silence",
                objectives.audit_silence,
                Some(lags.silence),
                None,
                "the time since the Audit Plane last acknowledged a batch or a heartbeat",
            ),
        ];
        for (objective, declared, lag, unmeasured, what) in measured {
            let Some(declared) = declared else {
                continue;
            };
            let margin = within_margin(declared);
            let past = lag.filter(|lag| *lag > margin.as_secs()).map(|lag| {
                format!(
                    "{what} is {lag}s, past {}s, four fifths of the {}s objective",
                    margin.as_secs(),
                    declared.as_secs()
                )
            });
            if past.is_none() && unmeasured.is_some() && measures.audit_verdict_stands {
                continue;
            }
            judged.push((objective, past.or_else(|| unmeasured.cloned())));
        }
    }
    // Unmeasured this pass, the objective keeps its hold or its release.
    if let (Some(lag), Some(_)) = (objectives.evidence_shipping_lag, &measures.stalled) {
        let margin = shipping_margin(lag);
        judged.push((
            "evidence_shipping_lag",
            measures
                .stalled
                .as_ref()
                .and_then(|stalled| stalled.first())
                .filter(|(_, idle)| *idle > margin)
                .map(|(stream, idle)| {
                    format!(
                        "{stream} has not shipped for {}s, past {}s, four fifths of the {}s \
                         objective or the {}s reconnection floor",
                        idle.as_secs(),
                        margin.as_secs(),
                        lag.as_secs(),
                        SHIPPING_FLOOR.as_secs()
                    )
                }),
        ));
    }
    if let Some(interval) = objectives.backup_interval {
        let margin = within_margin(interval);
        judged.push((
            "backup_interval",
            measures
                .since_backup
                .filter(|since| *since > margin)
                .map(|since| {
                    format!(
                        "no backup finalized for {}s, past {}s, four fifths of the {}s interval",
                        since.as_secs(),
                        margin.as_secs(),
                        interval.as_secs()
                    )
                }),
        ));
    }
    judged
}

/// What the looks at the audit trails before this one came to.
#[derive(Debug, Default)]
struct AuditLooks {
    /// Whether one of them measured every trail.
    judged: bool,
    /// Whether the last one could not.
    failed: bool,
}

impl AuditLooks {
    /// Takes the look that found `lags`; answers whether the verdict before it stands.
    fn observe(&mut self, lags: &Lags) -> bool {
        let fails = !lags.unmeasured.is_empty();
        let stands = fails && self.judged && !self.failed;
        self.judged |= !fails;
        self.failed = fails;
        stands
    }
}

/// The trails of `lags` that could not be measured, named with why; `None` when all were.
fn unmeasured(lags: &Lags) -> Option<String> {
    if lags.unmeasured.is_empty() {
        return None;
    }
    let named: Vec<&str> = lags
        .unmeasured
        .iter()
        .take(STALLS_NAMED)
        .map(String::as_str)
        .collect();
    let more = match lags.unmeasured.len().saturating_sub(STALLS_NAMED) {
        0 => String::new(),
        more => format!("; and {more} more"),
    };
    Some(format!(
        "trails cannot be measured, so how far behind they stand is not known: {}{more}",
        named.join("; ")
    ))
}

/// How long a stream may stay behind before the Host is `degraded: shipping`: four fifths of
/// `evidence_shipping_lag`, at most [`SHIPPING_STALL`], never under [`SHIPPING_FLOOR`].
pub fn shipping_bound(evidence_shipping_lag: Option<Duration>) -> Duration {
    evidence_shipping_lag
        .map_or(SHIPPING_STALL, |lag| within_margin(lag).min(SHIPPING_STALL))
        .max(SHIPPING_FLOOR)
}

/// The margin past which `evidence_shipping_lag` holds readiness: four fifths of it, never under
/// [`SHIPPING_FLOOR`].
pub fn shipping_margin(evidence_shipping_lag: Duration) -> Duration {
    within_margin(evidence_shipping_lag).max(SHIPPING_FLOOR)
}

/// What a pass reads the measures from.
pub struct Sources {
    pub health: permguard_core::Health,
    pub metrics: permguard_core::Metrics,
    /// The Host's backups, on its volume or on `postgresql-s3`: the interval since the last one
    /// finalized is measured from them.
    pub backups: Option<Arc<dyn permguard_host::operations::backup::BackupStore>>,
    /// The spool each Plane of this process keeps, by its declaration, with the space it runs in.
    pub spools: Vec<(
        Option<permguard_host_core::ids::PlaneId>,
        permguard_host::composition::Spool,
    )>,
    /// The Host's guarded time: a monitor never reads a clock of its own.
    pub time: Arc<permguard_host::time::TimeGuard>,
    /// When the volume was created, in seconds: without a finalized backup, the backup interval
    /// runs from there, so a restart never restarts it.
    pub volume_created: u64,
    /// When the volume's qualification record expires, from `production`: judged at every pass,
    /// not only at Bootstrap.
    pub qualification_expires_at: Option<i64>,
    /// The Host whose streams the shipping watch reads, when it ships any.
    pub shipping: Option<Arc<permguard_host::api::HostApi>>,
    /// The Host's trails against its Audit Plane, when this process ships them.
    pub audit: Option<Arc<ShipLag>>,
    /// `operations.audit.ship.max_lag`, where the assurance profile requires the trails to leave
    /// the volume (`audit.external_checkpoints`); `None` below it.
    pub audit_enforced: Option<Duration>,
}

/// Measures every [`PASS`] and holds or releases readiness by objective, for as long as what this
/// answers is polled.
pub fn drive(
    objectives: Objectives,
    sources: Sources,
) -> impl Future<Output = ()> + Send + 'static {
    let sources = Arc::new(sources);
    let stalls = Arc::new(Mutex::new(Stalls::default()));
    let bound = shipping_bound(objectives.evidence_shipping_lag);
    if let Some(lag) = objectives.evidence_shipping_lag
        && within_margin(lag) < SHIPPING_FLOOR
    {
        tracing::warn!(
            event.name = "host.objective_below_ship_pass",
            objective = "evidence_shipping_lag",
            "objectives.evidence_shipping_lag ({}s) has a margin of {}s, below the {}s a \
             reconnection and a resend may take ({}s) with one watch pass: it is measured against \
             {}s; declare at least {}s",
            lag.as_secs(),
            within_margin(lag).as_secs(),
            SHIPPING_FLOOR.as_secs(),
            SHIPPING_RESEND.as_secs(),
            SHIPPING_FLOOR.as_secs(),
            (SHIPPING_FLOOR.as_secs() * 5).div_ceil(4)
        );
    }
    async move {
        let mut interval = tokio::time::interval(PASS);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stalled_before = false;
        let mut unmeasured_before = Vec::new();
        let mut looks = AuditLooks::default();
        loop {
            interval.tick().await;
            // A backups listing, a metrics snapshot and the streams on disk: off the async threads.
            let measuring = Arc::clone(&sources);
            let watching = Arc::clone(&stalls);
            let Ok(mut measures) =
                permguard_host::blocking::hand_over(move || measure(&measuring, &watching)).await
            else {
                continue;
            };
            let lifecycle = sources.health.lifecycle();
            stalled_before = watch_shipping(&sources, &measures, bound, stalled_before);
            if let Some(lags) = &measures.audit {
                if lags.unmeasured != unmeasured_before {
                    say_unmeasured(&lags.unmeasured);
                    unmeasured_before.clone_from(&lags.unmeasured);
                }
                measures.audit_verdict_stands = looks.observe(lags);
            }
            watch_audit(&sources, &measures);
            let held = lifecycle.holds();
            for (objective, hold) in judge(&objectives, &measures) {
                match hold {
                    Some(reason) => {
                        if !held.contains_key(objective) {
                            tracing::warn!(
                                event.name = "host.objective_margin",
                                code = permguard_core::codes::storage::OBJECTIVE_MARGIN,
                                objective,
                                reason = %reason,
                                "readiness held: an objective's margin is exhausted"
                            );
                        }
                        lifecycle.hold(objective, reason);
                    }
                    None if held.contains_key(objective) => {
                        tracing::info!(
                            event.name = "host.objective_restored",
                            objective,
                            "readiness released: the objective is within its margin again"
                        );
                        lifecycle.release(objective);
                    }
                    None => {}
                }
            }
        }
    }
}

/// The shipping watch's verdict applied: `degraded: shipping` while a stream is stalled past
/// `bound`, a warning when it starts and a note when it clears, the gauge every pass. Answers
/// whether a stall holds now.
fn watch_shipping(sources: &Sources, measures: &Measures, bound: Duration, before: bool) -> bool {
    // Unread this pass, or nothing shipped here: the verdict of the last stands.
    let Some(stalled) = measures.stalled.as_deref() else {
        return before;
    };
    let longest = stalled.first().map_or(0, |(_, idle)| idle.as_secs());
    #[allow(clippy::cast_precision_loss)]
    sources.metrics.set(&SHIPPING_STALLED, &[], longest as f64);
    let lifecycle = sources.health.lifecycle();
    match shipping_degradation(stalled, bound) {
        Some(reason) => {
            if !before {
                tracing::warn!(
                    event.name = "host.shipping_stalled",
                    code = permguard_core::codes::stream::SHIPPING_STALLED,
                    reason = %reason,
                    "evidence is not reaching its consumers: degraded until it moves"
                );
            }
            lifecycle.degrade(permguard_core::lifecycle::HOST, SHIPPING, reason);
            true
        }
        None => {
            if before {
                tracing::info!(
                    event.name = "host.shipping_resumed",
                    "evidence reaches its consumers again"
                );
                lifecycle.restore(permguard_core::lifecycle::HOST, SHIPPING);
            }
            false
        }
    }
}

/// The Host's audit shipping degradation for `lags` past `max_lag`, a trail that could not be
/// measured counting as past it: `None` when none is.
pub fn audit_shipping_degradation(lags: &Lags, max_lag: Duration) -> Option<String> {
    let max = max_lag.as_secs();
    let mut past: Vec<String> = [
        ("the oldest record not acknowledged", lags.ingestion),
        ("the oldest seal not acknowledged", lags.acknowledgement),
        ("the silence of the Audit Plane", Some(lags.silence)),
    ]
    .into_iter()
    .filter_map(|(what, lag)| {
        lag.filter(|lag| *lag > max)
            .map(|lag| format!("{what} is {lag}s old"))
    })
    .collect();
    past.extend(unmeasured(lags));
    (!past.is_empty()).then(|| {
        format!(
            "the audit trails stand behind their Audit Plane past operations.audit.ship.max_lag \
             ({max}s), or may: {}",
            past.join("; ")
        )
    })
}

/// Says which trails could not be measured, once each time they change.
fn say_unmeasured(unmeasured: &[String]) {
    if unmeasured.is_empty() {
        tracing::info!(
            event.name = "host.audit_shipping_read",
            "every audit trail is measured against the Audit Plane again"
        );
    } else {
        tracing::warn!(
            event.name = "host.audit_shipping_unread",
            error = %unmeasured.join("; "),
            "audit trails could not be measured against the Audit Plane: from the second look in a \
             row on, they count against its objectives until they are"
        );
    }
}

/// The audit watch's verdict applied: `degraded: audit_shipping` while `lags` pass `max_lag`,
/// restored once they do not, as it was while the verdict before stands; nothing where the profile
/// does not require it.
fn watch_audit(sources: &Sources, measures: &Measures) {
    let (Some(max_lag), Some(lags)) = (sources.audit_enforced, measures.audit.as_ref()) else {
        return;
    };
    let lifecycle = sources.health.lifecycle();
    if measures.audit_verdict_stands {
        let measured = Lags {
            unmeasured: Vec::new(),
            ..lags.clone()
        };
        if audit_shipping_degradation(&measured, max_lag).is_none() {
            return;
        }
    }
    match audit_shipping_degradation(lags, max_lag) {
        Some(reason) => lifecycle.degrade(permguard_core::lifecycle::HOST, AUDIT_SHIPPING, reason),
        None => lifecycle.restore(permguard_core::lifecycle::HOST, AUDIT_SHIPPING),
    }
}

/// When a record expiring at `expires_at` expired, once `now` has reached it.
pub fn expired(expires_at: Option<i64>, now: i64) -> Option<i64> {
    expires_at.filter(|at| *at <= now)
}

/// Of the bytes each spool holds and the most it may hold, those of the one nearest its capacity; a
/// spool of no capacity is measured against none.
fn fullest(spools: impl Iterator<Item = (f64, u64)>) -> Option<(f64, u64)> {
    #[allow(clippy::cast_precision_loss)]
    let used = |(held, capacity): &(f64, u64)| held / *capacity as f64;
    spools
        .filter(|(_, capacity)| *capacity > 0)
        .max_by(|one, other| used(one).total_cmp(&used(other)))
}

fn measure(sources: &Sources, stalls: &Mutex<Stalls>) -> Measures {
    use permguard_core::metrics::Reading;

    let gauge = |name: &str| {
        sources
            .metrics
            .snapshot()
            .into_iter()
            .filter(|sample| sample.metric.name() == name)
            .filter_map(|sample| match sample.reading {
                Reading::Value(value) => Some(value),
                Reading::Distribution { .. } => None,
            })
            .reduce(f64::max)
    };
    let now = sources.time.now_secs();
    let since_backup = sources.backups.as_ref().map(|backups| {
        let newest = backups.list().ok().and_then(|listed| {
            listed
                .into_iter()
                .filter(|backup| backup.state == permguard_host::operations::backup::FINALIZED)
                .filter_map(|backup| backup.ended_at)
                .max()
        });
        Duration::from_secs(now.saturating_sub(newest.unwrap_or(sources.volume_created)))
    });
    let qualification_expired_at = expired(sources.qualification_expires_at, sources.time.now());
    Measures {
        mirror_age: gauge("permguard_sync_mirror_age_seconds"),
        spool: fullest(sources.spools.iter().filter_map(|(space, spool)| {
            Some((spool.held(&sources.metrics, *space)?, spool.bytes))
        })),
        audit: sources.audit.as_ref().map(|lag| lag.measure(now)),
        audit_verdict_stands: false,
        since_backup,
        qualification_expired_at,
        stalled: sources
            .shipping
            .as_ref()
            .and_then(|api| match api.streams_behind() {
                Ok(behind) => Some(behind),
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.shipping_unread",
                        error = %error,
                        "the streams behind could not be read: the shipping watch keeps its verdict"
                    );
                    None
                }
            })
            .map(|behind| {
                stalls
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .observe(&behind, sources.time.elapsed())
            }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn objectives() -> Objectives {
        Objectives {
            mirror_staleness: Some(Duration::from_secs(300)),
            spool_headroom: Some(20),
            audit_ingestion_lag: Some(Duration::from_secs(3600)),
            audit_acknowledgement_lag: Some(Duration::from_secs(3600)),
            audit_silence: Some(Duration::from_secs(3600)),
            backup_interval: Some(Duration::from_secs(86_400)),
            evidence_shipping_lag: Some(Duration::from_secs(300)),
            ..Objectives::default()
        }
    }

    fn held(judged: &[(&'static str, Option<String>)]) -> Vec<&'static str> {
        judged
            .iter()
            .filter(|(_, hold)| hold.is_some())
            .map(|(objective, _)| *objective)
            .collect()
    }

    /// Several Planes of one kind, each with a spool of its own capacity: the one nearest its
    /// capacity is judged, whatever the others hold.
    #[test]
    fn the_spool_nearest_its_capacity_is_the_one_judged() {
        assert_eq!(fullest([].into_iter()), None);
        assert_eq!(
            fullest([(900.0, 10_000), (90.0, 100), (5_000.0, 0)].into_iter()),
            Some((90.0, 100))
        );
    }

    #[test]
    fn within_every_margin_nothing_is_held() {
        let judged = judge(
            &objectives(),
            &Measures {
                mirror_age: Some(240.0),
                spool: Some((800.0, 1000)),
                audit: Some(Lags {
                    ingestion: Some(2_880),
                    acknowledgement: None,
                    silence: 60,
                    unmeasured: Vec::new(),
                }),
                audit_verdict_stands: false,
                since_backup: Some(Duration::from_secs(69_120)),
                qualification_expired_at: None,
                stalled: Some(vec![(
                    "data/decisions plane/data/tenant/platform/profile/native/zone/z/ledger/l acknowledged through 7".to_owned(),
                    Duration::from_secs(240),
                )]),
            },
        );
        assert_eq!(
            judged.len(),
            8,
            "every declared objective, and the qualification"
        );
        assert!(held(&judged).is_empty(), "{judged:?}");
    }

    /// Each objective is held before it is violated: past four fifths, or below the headroom.
    #[test]
    fn each_objective_is_held_once_its_margin_is_exhausted() {
        let cases = [
            (
                Measures {
                    mirror_age: Some(241.0),
                    ..Measures::default()
                },
                "mirror_staleness",
            ),
            (
                Measures {
                    spool: Some((801.0, 1000)),
                    ..Measures::default()
                },
                "spool_headroom",
            ),
            (
                Measures {
                    audit: Some(Lags {
                        ingestion: Some(2_881),
                        acknowledgement: None,
                        silence: 0,
                        unmeasured: Vec::new(),
                    }),
                    ..Measures::default()
                },
                "audit_ingestion_lag",
            ),
            (
                Measures {
                    audit: Some(Lags {
                        ingestion: None,
                        acknowledgement: Some(2_881),
                        silence: 0,
                        unmeasured: Vec::new(),
                    }),
                    ..Measures::default()
                },
                "audit_acknowledgement_lag",
            ),
            (
                Measures {
                    audit: Some(Lags {
                        ingestion: None,
                        acknowledgement: None,
                        silence: 2_881,
                        unmeasured: Vec::new(),
                    }),
                    ..Measures::default()
                },
                "audit_silence",
            ),
            (
                Measures {
                    since_backup: Some(Duration::from_secs(69_121)),
                    ..Measures::default()
                },
                "backup_interval",
            ),
            (
                Measures {
                    stalled: Some(vec![(
                        "s r acknowledged through 1".to_owned(),
                        Duration::from_secs(241),
                    )]),
                    ..Measures::default()
                },
                "evidence_shipping_lag",
            ),
        ];
        for (measures, objective) in cases {
            let judged = judge(&objectives(), &measures);
            assert_eq!(held(&judged), [objective], "{judged:?}");
            let reason = judged
                .iter()
                .find(|(name, _)| *name == objective)
                .and_then(|(_, hold)| hold.clone())
                .unwrap_or_default();
            assert!(!reason.is_empty());
        }
    }

    /// BUG-0250, iteration 04 (G3): shipping is continuous, so a record waits only for a
    /// reconnection, not for a pass. With `evidence_shipping_lag: 20s` the watch and the hold are
    /// measured against the 30s floor, one reconnection and one watch pass: a stream idle 24s is
    /// neither `degraded: shipping` nor holds readiness; one idle past the floor, a coordinator
    /// down, still does both.
    #[test]
    fn a_record_waiting_for_a_reconnection_is_not_a_stall() {
        assert_eq!(SHIPPING_FLOOR, Duration::from_secs(30));
        let short = Some(Duration::from_secs(20));
        assert_eq!(shipping_bound(short), SHIPPING_FLOOR);
        assert_eq!(shipping_margin(Duration::from_secs(20)), SHIPPING_FLOOR);
        assert_eq!(
            shipping_bound(None),
            SHIPPING_STALL,
            "the default is untouched"
        );
        assert_eq!(
            shipping_bound(Some(Duration::from_secs(200))),
            Duration::from_secs(160),
            "an objective above the floor is measured at four fifths, as before"
        );

        let declared = Objectives {
            evidence_shipping_lag: short,
            ..Objectives::default()
        };
        let idle = |seconds| {
            Measures {
            stalled: Some(vec![(
                "data/decisions plane/data/tenant/platform/profile/native/zone/z/ledger/l acknowledged through 7".to_owned(),
                Duration::from_secs(seconds),
            )]),
            ..Measures::default()
        }
        };
        for within in [16, 24, 30] {
            assert!(
                held(&judge(&declared, &idle(within))).is_empty(),
                "{within}s"
            );
            assert_eq!(
                shipping_degradation(
                    idle(within).stalled.as_deref().unwrap_or_default(),
                    shipping_bound(short)
                ),
                None,
                "{within}s"
            );
        }
        assert_eq!(
            held(&judge(&declared, &idle(31))),
            ["evidence_shipping_lag"]
        );
        assert!(
            shipping_degradation(
                idle(31).stalled.as_deref().unwrap_or_default(),
                shipping_bound(short)
            )
            .is_some()
        );
    }

    #[test]
    fn a_qualification_record_that_expires_while_serving_holds_readiness() {
        let judged = judge(
            &Objectives::default(),
            &Measures {
                qualification_expired_at: Some(1_800_000_000),
                ..Measures::default()
            },
        );
        assert_eq!(held(&judged), [STORAGE_QUALIFICATION]);
        let reason = judged[0].1.clone().unwrap_or_default();
        assert!(
            reason.starts_with("storage_qualification_stale"),
            "{reason}"
        );
    }

    /// The record expires at its `expires_at`, not a second later, and never without one.
    #[test]
    fn a_record_expires_at_its_expiry() {
        assert_eq!(expired(Some(100), 99), None);
        assert_eq!(expired(Some(100), 100), Some(100));
        assert_eq!(expired(Some(100), 101), Some(100));
        assert_eq!(expired(None, i64::MAX), None);
    }

    #[test]
    fn an_objective_not_declared_is_not_monitored() {
        let judged = judge(
            &Objectives::default(),
            &Measures {
                mirror_age: Some(1e9),
                audit: Some(Lags {
                    ingestion: Some(1_000_000),
                    acknowledgement: Some(1_000_000),
                    silence: 1_000_000,
                    unmeasured: Vec::new(),
                }),
                ..Measures::default()
            },
        );
        assert_eq!(judged.len(), 1, "only the qualification: {judged:?}");
        assert!(held(&judged).is_empty());
    }

    fn behind(stream: &str, acked: u64) -> Unshipped {
        Unshipped {
            stream: "data/decisions".to_owned(),
            resource: stream.to_owned(),
            tail: acked + 10,
            truncate_safe: acked,
        }
    }

    /// A stream behind whose acknowledgement does not move is stalled for as long as it does
    /// not; one that moves starts again, and one that caught up is forgotten.
    #[test]
    fn a_stall_is_how_long_a_stream_behind_has_not_moved() {
        let mut stalls = Stalls::default();
        let at = Duration::from_secs;
        assert!(stalls.observe(&[], at(0)).is_empty());
        stalls.observe(&[behind("a", 5), behind("b", 9)], at(10));
        let watched = stalls.observe(&[behind("a", 5), behind("b", 12)], at(400));
        assert_eq!(
            watched,
            vec![
                (
                    "data/decisions a acknowledged through 5".to_owned(),
                    at(390)
                ),
                ("data/decisions b acknowledged through 12".to_owned(), at(0)),
            ]
        );
        // `a` caught up, then fell behind again: its clock starts over; `b` has not moved since 400.
        stalls.observe(&[behind("b", 12)], at(410));
        let again = stalls.observe(&[behind("a", 5), behind("b", 12)], at(420));
        assert_eq!(
            again[0],
            (
                "data/decisions b acknowledged through 12".to_owned(),
                at(20)
            )
        );
        assert_eq!(
            again[1],
            ("data/decisions a acknowledged through 5".to_owned(), at(0))
        );
    }

    /// The Host is degraded on `shipping` only past the bound, naming the streams, the code first.
    #[test]
    fn the_shipping_degradation_names_the_streams_past_the_bound() {
        let bound = SHIPPING_STALL;
        let at = Duration::from_secs;
        assert_eq!(shipping_degradation(&[], bound), None);
        assert_eq!(
            shipping_degradation(&[("s".to_owned(), at(300))], bound),
            None
        );
        let reason = shipping_degradation(
            &[
                ("s1".to_owned(), at(900)),
                ("s2".to_owned(), at(301)),
                ("s3".to_owned(), at(10)),
            ],
            bound,
        )
        .unwrap_or_default();
        assert_eq!(
            reason,
            "shipping_stalled: past the 300s bound: s1, not moved for 900s; s2, not moved for 301s"
        );
        let many: Vec<(String, Duration)> = (0..8).map(|n| (format!("s{n}"), at(1000))).collect();
        assert!(
            shipping_degradation(&many, bound)
                .unwrap_or_default()
                .ends_with("; and 3 more")
        );
    }

    /// Streams that could not be read leave `evidence_shipping_lag` unjudged: its hold or its
    /// release stands until a pass reads them.
    #[test]
    fn an_unread_shipping_pass_keeps_the_last_verdict() {
        let judged = judge(&objectives(), &Measures::default());
        assert!(
            judged
                .iter()
                .all(|(objective, _)| *objective != "evidence_shipping_lag"),
            "{judged:?}"
        );
    }

    /// Where the profile requires the trails to leave the volume, the Host is `degraded:
    /// audit_shipping` once one measure passes `operations.audit.ship.max_lag`, naming each.
    #[test]
    fn the_audit_shipping_degradation_names_each_lag_past_the_bound() {
        let max = Duration::from_secs(7_200);
        let within = Lags {
            ingestion: Some(7_200),
            acknowledgement: None,
            silence: 60,
            unmeasured: Vec::new(),
        };
        assert_eq!(audit_shipping_degradation(&within, max), None);
        let reason = audit_shipping_degradation(
            &Lags {
                ingestion: Some(7_201),
                acknowledgement: Some(9_000),
                silence: 7_201,
                unmeasured: Vec::new(),
            },
            max,
        )
        .unwrap_or_default();
        assert!(reason.contains("(7200s)"), "{reason}");
        for said in [
            "the oldest record not acknowledged is 7201s old",
            "the oldest seal not acknowledged is 9000s old",
            "the silence of the Audit Plane is 7201s old",
        ] {
            assert!(reason.contains(said), "{said}: {reason}");
        }
    }

    /// A trail that cannot be measured counts against the objectives, never for them: both lags are
    /// held and the Host is degraded, each naming it; the silence, which is known, is not.
    #[test]
    fn a_trail_that_cannot_be_measured_counts_against_the_objectives() {
        let lags = Lags {
            ingestion: Some(1),
            acknowledgement: None,
            silence: 1,
            unmeasured: vec!["security:host: a day file that does not read".to_owned()],
        };
        let judged = judge(
            &objectives(),
            &Measures {
                audit: Some(lags.clone()),
                ..Measures::default()
            },
        );
        assert_eq!(
            held(&judged),
            ["audit_ingestion_lag", "audit_acknowledgement_lag"]
        );
        for (_, reason) in judged.iter().filter(|(_, hold)| hold.is_some()) {
            let reason = reason.as_deref().unwrap_or_default();
            assert!(reason.contains("security:host: a day file"), "{reason}");
        }
        let reason = audit_shipping_degradation(&lags, Duration::from_secs(7_200));
        assert!(
            reason.is_some_and(|reason| reason.contains("security:host: a day file")),
            "degraded, naming the trail"
        );
    }

    /// The first look that cannot measure a trail leaves the verdict before it as it is, held or
    /// released, and the second in a row counts; a lag that was measured past its margin counts at
    /// once, and a Host given no verdict yet is held at the first.
    #[test]
    fn one_look_that_fails_leaves_the_verdict_before_it() {
        let look = |ingestion, fails: bool| Lags {
            ingestion: Some(ingestion),
            acknowledgement: None,
            silence: 1,
            unmeasured: fails
                .then(|| "security:host: not read".to_owned())
                .into_iter()
                .collect(),
        };
        let mut looks = AuditLooks::default();
        let mut judged = |lags: Lags| {
            let measures = Measures {
                audit_verdict_stands: looks.observe(&lags),
                audit: Some(lags),
                ..Measures::default()
            };
            judge(&objectives(), &measures)
        };
        let both = ["audit_ingestion_lag", "audit_acknowledgement_lag"];
        assert_eq!(held(&judged(look(1, true))), both, "no verdict yet");
        assert!(held(&judged(look(1, false))).is_empty(), "measured");
        let once = judged(look(1, true));
        assert!(
            once.iter().all(|(objective, _)| !both.contains(objective)),
            "neither held nor released: {once:?}"
        );
        assert_eq!(held(&judged(look(1, true))), both, "the second in a row");
        assert!(held(&judged(look(1, false))).is_empty(), "measured again");
        assert_eq!(
            held(&judged(look(2_881, true))),
            ["audit_ingestion_lag"],
            "what was measured counts"
        );
    }

    /// The monitor over a Host's own trails, what the Audit Plane acknowledged of them being what
    /// does not read: one such look changes neither readiness nor the degradation, the next holds
    /// and degrades, one that reads it clears both, and a Host that starts so is held at its first.
    #[tokio::test(start_paused = true)]
    async fn the_monitor_holds_readiness_from_the_second_look_that_fails() {
        let world = crate::audit_ship::tests::world("looks");
        world.write();
        let lifecycle = |health: &permguard_core::Health| {
            let degraded = health
                .lifecycle()
                .component(permguard_core::lifecycle::HOST)
                .is_some_and(|host| {
                    host.degraded
                        .iter()
                        .any(|held| held.capability == AUDIT_SHIPPING)
                });
            (!health.lifecycle().holds().is_empty(), degraded)
        };
        let watch = |shipped: &crate::audit_ship::Shipped, health: &permguard_core::Health| {
            tokio::spawn(drive(
                objectives(),
                Sources {
                    health: health.clone(),
                    metrics: shipped.metrics.clone(),
                    backups: None,
                    spools: Vec::new(),
                    time: Arc::clone(&world.time),
                    volume_created: world.time.now_secs(),
                    qualification_expires_at: None,
                    shipping: None,
                    audit: Some(Arc::clone(&shipped.lag)),
                    audit_enforced: Some(Duration::from_secs(7_200)),
                },
            ))
        };
        let acknowledged = world.volume.root().join("host/shipped.cbor");
        let damage = || std::fs::write(&acknowledged, b"damaged").expect("written");

        let health = permguard_core::Health::new();
        let monitoring = watch(&world.shipped, &health);
        tokio::time::sleep(PASS / 2).await;
        assert_eq!(lifecycle(&health), (false, false), "measured");
        damage();
        tokio::time::sleep(PASS).await;
        assert_eq!(lifecycle(&health), (false, false), "one look that fails");
        tokio::time::sleep(PASS).await;
        assert_eq!(lifecycle(&health), (true, true), "the second in a row");
        std::fs::remove_file(&acknowledged).expect("removed");
        tokio::time::sleep(PASS).await;
        assert_eq!(lifecycle(&health), (false, false), "measured again");
        monitoring.abort();

        damage();
        let started = world.restarted();
        let health = permguard_core::Health::new();
        let _monitoring = watch(&started, &health);
        tokio::time::sleep(PASS / 2).await;
        assert_eq!(lifecycle(&health), (true, true), "no verdict before it");
    }
}
