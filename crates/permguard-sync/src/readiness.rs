// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the mirrors say about this plane's readiness (P2, F-13).
//!
//! A Data Plane whose required ledgers are not mirrored and verified is in Load and decides
//! nothing. The ledgers a coordinator's tasks cover are known only once it answers, so the rule is
//! by coordinator (session interpretation, status.md): a coordinator one of whose `policy.mirror`
//! tasks is required — the local task of a process hosting both Planes always is (WP-7.7) — is
//! satisfied when a round from it succeeded in this process, or when the volume already holds at
//! least one mirror of its authority whose last verified synchronization is younger than
//! `mirrors.expire_after`, and none under it older. Otherwise the plane waits, stalled since the
//! first round that found it so, and the Host lists it in `load` with the reason.
//!
//! A coordinator that is satisfied once and then lost — down, its checkpoints ageing past the
//! bound — is reported as degraded on a plane that already serves: the phases do not go back, and
//! the decision path refuses an expired mirror on its own.

use std::path::Path;
use std::time::{Duration, SystemTime};

use permguard_core::PlaneHealth;
use permguard_core::identifier::HostId;

use super::round::Outcome;
use permguard_mirror::held as store;

/// Reports every coordinator from `outcome` and what `root` holds: a required one as satisfied or
/// awaited; an optional one never awaited, but named as degraded once the plane serves without it.
pub fn report(
    health: &PlaneHealth,
    root: &Path,
    expire_after: Option<Duration>,
    outcome: &Outcome,
    now: SystemTime,
) {
    let held = store::mirrors(root);
    // The coordinators of this Host's `policy.mirror` tasks (WP-7.2a): required when one of
    // their signed tasks is, their mirrors the ones of their authority.
    for (key, required) in &outcome.coordinators {
        let requirement = format!("mirrors:{key}");
        let authority = key.strip_prefix("host:").and_then(HostId::parse_hex);
        match satisfied(
            key,
            |identity| authority.is_some() && identity.authority == authority,
            expire_after,
            outcome,
            &held,
        ) {
            // What it holds still serves, and a plane in load does not wait on the rest; a plane
            // that serves names what this round left behind (BUG-0443, BUG-0448).
            Ok(()) => match shortfall(key, outcome) {
                Some(reason) if health.phase().accepts_work() => {
                    health.wait(&requirement, reason, now);
                }
                _ => health.satisfy(&requirement),
            },
            Err(reason) if *required || health.phase().accepts_work() => {
                health.wait(&requirement, reason, now);
            }
            Err(_) => {}
        }
    }
}

/// The key and capability a plane that can answer no request holds readiness under.
pub const UNSERVABLE: &str = "mirrors";
const UNSERVABLE_CAPABILITY: &str = "mirrors.servable";

/// Holds the process's readiness while this plane holds no mirror it can answer from, and
/// releases it once it does (BUG-0046, DEC-0009 option B, rule 3): none yet because no coordinator
/// has answered, or every one never verified or past `mirrors.expire_after`. A plane whose
/// coordinator answered with nothing to mirror is ready — an empty ledger set is answered
/// correctly — and `mirrors.ready_without_mirrors` lets an operator keep it ready regardless.
pub fn hold_unservable(
    health: &PlaneHealth,
    root: &Path,
    expire_after: Option<Duration>,
    answered_once: bool,
    ready_without_mirrors: bool,
) {
    let held = store::mirrors(root);
    let servable = held
        .iter()
        .filter(|mirror| {
            store::diverged(&mirror.path).is_none()
                && store::lapsed(&mirror.path).is_none()
                && store::synced_age(&mirror.path)
                    .is_some_and(|age| expire_after.is_none_or(|bound| age < bound))
        })
        .count();
    let reason = if ready_without_mirrors || servable > 0 || (held.is_empty() && answered_once) {
        None
    } else if held.is_empty() {
        Some(
            "no coordinator has answered yet and the volume holds no mirror: this plane can \
             answer no request (`mirrors.ready_without_mirrors` keeps it ready anyway)"
                .to_owned(),
        )
    } else {
        Some(format!(
            "every mirror this plane holds ({}) is unverified, diverged from its coordinator, \
             past `mirrors.expire_after` or past its task's offline grace: it can answer no \
             request until a synchronization succeeds",
            held.len()
        ))
    };
    match reason {
        Some(reason) => health.hold(UNSERVABLE, UNSERVABLE_CAPABILITY, reason),
        None => health.release(UNSERVABLE, UNSERVABLE_CAPABILITY),
    }
}

/// What this round left behind for the coordinator `key`, when it answered: ledgers past an
/// incomplete listing, or ledgers that failed to mirror.
fn shortfall(key: &str, outcome: &Outcome) -> Option<String> {
    if outcome
        .incomplete
        .iter()
        .any(|incomplete| incomplete == key)
    {
        return Some(
            "its listing was not complete: the ledgers past the ones it named are not mirrored"
                .to_owned(),
        );
    }
    outcome
        .sources
        .iter()
        .find(|reported| reported.url == key && reported.answered && reported.failed > 0)
        .map(|reported| {
            let damaged = if reported.damaged.is_empty() {
                String::new()
            } else {
                format!(
                    "; damaged and refused `ledger_damaged` until a round fetches them whole: {}",
                    reported.damaged.join(", ")
                )
            };
            format!(
                "{} of its ledgers failed to mirror this round: a ledger whose mirror is whole \
                 serves what it last verified{damaged}",
                reported.failed
            )
        })
}

/// Whether the coordinator `key` is satisfied, or why not, in the terms an operator would fix it
/// in.
fn satisfied(
    key: &str,
    follows: impl Fn(&store::Identity) -> bool,
    expire_after: Option<Duration>,
    outcome: &Outcome,
    held: &[store::Mirror],
) -> Result<(), String> {
    let this_round = outcome.sources.iter().find(|reported| reported.url == key);
    if this_round.is_some_and(super::round::SourceOutcome::succeeded) {
        return Ok(());
    }

    // No successful round: what the volume holds decides, and only verified checkpoints count.
    let matching: Vec<&store::Mirror> = held
        .iter()
        .filter(|mirror| follows(&mirror.identity))
        .collect();
    let round = match this_round {
        // Never asked: the file leaves its required task out, and the signed manifest still makes
        // the plane wait for it (WP-7.2a, BUG-0424).
        Some(reported) if !reported.answered && outcome.left_out.iter().any(|left| left == key) => {
            "its required `policy.mirror` task is left out by `mirrors.tasks`, so no round asks \
             it, and a required task is awaited whatever the file follows: follow it again, or \
             end its membership"
                .to_owned()
        }
        Some(super::round::SourceOutcome {
            answered: false,
            refused: Some(refusal),
            ..
        }) => format!("the coordinator refused the round ({refusal})"),
        Some(reported) if !reported.answered => "the coordinator did not answer".to_owned(),
        Some(reported) => format!(
            "{} of its ledgers failed to mirror this round",
            reported.failed
        ),
        None => "no round has asked the coordinator yet".to_owned(),
    };
    if matching.is_empty() {
        return Err(format!(
            "{round}, and the volume holds no mirror of its authority"
        ));
    }
    let mut fresh = 0;
    for mirror in &matching {
        // A mirror its coordinator's history no longer continues is not served (BUG-0445).
        if let Some(reason) = store::diverged(&mirror.path) {
            return Err(format!(
                "{round}, and the mirror {} diverged from its coordinator: {reason}",
                mirror.log_id()
            ));
        }
        // Nor one past the offline grace its coordinator signed (BUG-0437).
        if let Some(reason) = store::lapsed(&mirror.path) {
            return Err(format!(
                "{round}, and the mirror {} is not served: {reason}",
                mirror.log_id()
            ));
        }
        match store::synced_age(&mirror.path) {
            None => {
                return Err(format!(
                    "{round}, and the mirror {} was never verified by this plane",
                    mirror.log_id()
                ));
            }
            Some(age) if expire_after.is_some_and(|bound| age >= bound) => {
                return Err(format!(
                    "{round}, and the mirror {} was last verified {}s ago, past `mirrors.expire_after`",
                    mirror.log_id(),
                    age.as_secs()
                ));
            }
            Some(_) => fresh += 1,
        }
    }
    debug_assert_eq!(fresh, matching.len());

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::identifier::{LedgerId, ZoneId};
    use permguard_core::lifecycle::{Kind, Phase};
    use permguard_core::{Health, PlaneHealth};

    const CP: HostId = HostId::from_bytes([0x11; 16]);
    const OTHER: HostId = HostId::from_bytes([0x22; 16]);
    const LEDGER: LedgerId = LedgerId::from_bytes([0x1e; 16]);

    fn key(authority: HostId) -> String {
        super::super::round::source_key(authority)
    }

    /// The id a test gives the zone it calls `name`: the name's own first bytes.
    fn zone_id(name: &str) -> ZoneId {
        let mut bytes = [0; 16];
        for (byte, letter) in bytes.iter_mut().zip(name.bytes()) {
            *byte = letter;
        }
        ZoneId::from_bytes(bytes)
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-mirror-readiness-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        dir
    }

    fn plane_in_load() -> (Health, PlaneHealth) {
        let health = Health::new();
        health
            .lifecycle()
            .enter("data", Kind::Plane, true, Phase::Load);
        health
            .lifecycle()
            .advance(permguard_core::lifecycle::HOST, Phase::Ready);
        (health.clone(), PlaneHealth::new(health, "data"))
    }

    /// A round in which each `(authority, required, answered)` coordinator answered or not.
    fn round(coordinators: &[(HostId, bool, bool)]) -> Outcome {
        Outcome {
            unreachable: coordinators.iter().filter(|(_, _, up)| !up).count(),
            sources: coordinators
                .iter()
                .map(
                    |(authority, _, answered)| super::super::round::SourceOutcome {
                        url: key(*authority),
                        answered: *answered,
                        refused: None,
                        failed: 0,
                        damaged: Vec::new(),
                    },
                )
                .collect(),
            coordinators: coordinators
                .iter()
                .map(|(authority, required, _)| (key(*authority), *required))
                .collect(),
            ..Outcome::default()
        }
    }

    fn mirror(root: &Path, authority: HostId, zone: &str, synced: Option<SystemTime>) {
        let path = super::super::layout::Mirror {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone_id: zone_id(zone),
            ledger_id: LEDGER,
        }
        .path(root);
        std::fs::create_dir_all(&path).expect("the mirror directory is created");
        store::record(
            &path,
            &store::Identity {
                tenant: permguard_core::identifier::Tenant::Platform,
                task: Some("00000000-0000-0000-0000-000000000000/local".to_owned()),
                authority: Some(authority),
                zone_id: zone_id(zone),
                zone_name: zone.to_owned(),
                ledger_id: LEDGER,
                ledger_name: "main".to_owned(),
                server: key(authority),
            },
        )
        .expect("the identity is written");
        if let Some(when) = synced {
            store::touch_synced(&path, std::time::SystemTime::now());
            let synced = std::fs::File::options()
                .write(true)
                .open(path.join(store::SYNCED_FILE))
                .expect("the marker opens");
            synced.set_modified(when).expect("the marker is dated");
        }
    }

    /// BUG-0437: a round marks the mirrors of a task past its offline grace, which then serve no
    /// request and satisfy no coordinator, and clears the mark once the task is leased again.
    #[test]
    fn a_mirror_past_its_tasks_offline_grace_serves_nothing_until_leased_again() {
        let (health, plane) = plane_in_load();
        health
            .lifecycle()
            .advance(permguard_core::lifecycle::HOST, Phase::Serving);
        let root = scratch("lapsed");
        mirror(&root, CP, "acme", Some(SystemTime::now()));
        let path = store::mirrors(&root).remove(0).path;
        let lapsed = permguard_host::tasks::member::LapsedTask {
            membership_id: [0; 16],
            task_id: "local".to_owned(),
            since: 1_700_000_000,
        };

        super::super::round::mark_lapsed(&crate::TEST_RUNNER, &root, std::slice::from_ref(&lapsed));
        let reason = store::lapsed(&path).expect("marked");
        assert!(reason.contains("offline grace"), "{reason}");
        hold_unservable(&plane, &root, None, true, false);
        assert!(health.lifecycle().holds().contains_key(UNSERVABLE));
        let refused = satisfied(
            &key(CP),
            |_| true,
            None,
            &round(&[(CP, true, false)]),
            &store::mirrors(&root),
        )
        .expect_err("a lapsed mirror satisfies nothing");
        assert!(refused.contains("offline grace"), "{refused}");

        super::super::round::mark_lapsed(&crate::TEST_RUNNER, &root, &[]);
        assert_eq!(store::lapsed(&path), None);
        hold_unservable(&plane, &root, None, true, false);
        assert!(!health.lifecycle().holds().contains_key(UNSERVABLE));
    }

    /// BUG-0424: a coordinator whose required task `mirrors.tasks` leaves out is awaited all the
    /// same, and the plane says that is why, not that the coordinator did not answer.
    /// BUG-0431: a damaged mirror is named as refused, not counted among those that serve what
    /// they last verified.
    #[test]
    fn a_damaged_mirror_is_named_as_refused_in_what_the_round_left_behind() {
        let mut outcome = round(&[(CP, true, true)]);
        outcome.sources[0].failed = 2;
        outcome.sources[0].damaged = vec!["acme/main".to_owned()];
        let reason = super::shortfall(&key(CP), &outcome).expect("left behind");
        assert!(reason.starts_with("2 of its ledgers failed"), "{reason}");
        assert!(
            reason
                .ends_with("refused `ledger_damaged` until a round fetches them whole: acme/main"),
            "{reason}"
        );
        outcome.sources[0].damaged.clear();
        let reason = super::shortfall(&key(CP), &outcome).expect("left behind");
        assert!(!reason.contains("ledger_damaged"), "{reason}");
    }

    #[test]
    fn a_required_task_left_out_is_named_as_what_the_plane_waits_for() {
        let root = scratch("left-out");
        let (health, plane) = plane_in_load();
        let mut outcome = round(&[(CP, true, true), (OTHER, true, false)]);
        outcome.left_out.push(key(OTHER));
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &outcome,
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.state.as_str(), "load");
        let reason = data.reason.unwrap_or_default();
        assert!(reason.contains("left out by `mirrors.tasks`"), "{reason}");
        assert!(!reason.contains("did not answer"), "{reason}");
    }

    #[test]
    fn f13_the_coordinator_down_and_no_checkpoint_keeps_the_plane_in_load() {
        let root = scratch("down-empty");
        let (health, plane) = plane_in_load();
        let now = SystemTime::now();
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, false)]),
            now,
        );
        health.lifecycle().settle("data");
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.state.as_str(), "load");
        assert_eq!(data.stalled_since, Some(now));
        assert_eq!(
            data.reason.as_deref(),
            Some("the coordinator did not answer, and the volume holds no mirror of its authority")
        );
        assert!(!health.is_ready(), "a required plane in load is not ready");
        assert!(
            health.is_live(),
            "a remote dependency never touches liveness"
        );
    }

    /// BUG-0434, BUG-0435: a coordinator that answered and refused the round is named as
    /// refusing it, with its refusal, not as one that did not answer.
    #[test]
    fn a_coordinator_that_refused_the_round_is_named_as_refusing_it() {
        let root = scratch("refused-empty");
        let (health, plane) = plane_in_load();
        let mut outcome = round(&[(CP, true, true)]);
        outcome.sources[0].answered = false;
        outcome.sources[0].refused = Some("rate_limited".to_owned());
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &outcome,
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.state.as_str(), "load");
        let reason = data.reason.unwrap_or_default();
        assert!(
            reason.starts_with("the coordinator refused the round (rate_limited)"),
            "{reason}"
        );
        assert!(!reason.contains("did not answer"), "{reason}");
    }

    #[test]
    fn f13_the_coordinator_down_with_a_fresh_checkpoint_is_ready() {
        let root = scratch("down-fresh");
        mirror(&root, CP, "acme", Some(SystemTime::now()));
        let (health, plane) = plane_in_load();
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, false)]),
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        assert_eq!(health.lifecycle().phase("data"), Some(Phase::Ready));
        assert!(health.is_ready());
    }

    #[test]
    fn a_checkpoint_past_expire_after_does_not_satisfy_and_an_unverified_mirror_never_does() {
        let root = scratch("down-stale");
        mirror(
            &root,
            CP,
            "acme",
            Some(SystemTime::now() - Duration::from_secs(3600)),
        );
        let (health, plane) = plane_in_load();
        let down = round(&[(CP, true, false)]);
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &down,
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.state.as_str(), "load");
        assert!(
            data.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("past `mirrors.expire_after`")),
            "{:?}",
            data.reason
        );

        // Without a bound the same checkpoint counts, however old.
        report(&plane, &root, None, &down, SystemTime::now());
        assert_eq!(health.lifecycle().phase("data"), Some(Phase::Ready));

        // A mirror this plane never verified is not a checkpoint.
        let root = scratch("down-unverified");
        mirror(&root, CP, "acme", None);
        let (health, plane) = plane_in_load();
        report(&plane, &root, None, &down, SystemTime::now());
        health.lifecycle().settle("data");
        assert_eq!(health.lifecycle().phase("data"), Some(Phase::Load));
    }

    #[test]
    fn a_successful_round_satisfies_and_an_optional_coordinator_never_gates() {
        let root = scratch("round");
        let (health, plane) = plane_in_load();
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, true), (OTHER, false, false)]),
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        assert_eq!(health.lifecycle().phase("data"), Some(Phase::Ready));
        assert!(health.lifecycle().awaiting("data").is_empty());

        // A later round that loses both degrades a serving plane; it does not go back.
        health.set_ready(true);
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, false), (OTHER, false, false)]),
            SystemTime::now(),
        );
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.state.as_str(), "serving");
        // Both are named: the required one, and the optional one no round reached either.
        let named: Vec<&str> = data
            .degraded
            .iter()
            .map(|degraded| degraded.capability.as_str())
            .collect();
        assert_eq!(
            named,
            vec![
                format!("mirrors:{}", key(CP)),
                format!("mirrors:{}", key(OTHER))
            ]
        );
        assert!(health.is_ready());
        // The degradation clears with the next good round.
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, true), (OTHER, false, true)]),
            SystemTime::now(),
        );
        assert!(
            health
                .lifecycle()
                .component("data")
                .is_some_and(|data| data.degraded.is_empty())
        );
    }

    #[test]
    fn an_optional_coordinator_is_never_awaited_and_is_named_degraded_once_the_plane_serves() {
        let root = scratch("optional");
        let (health, plane) = plane_in_load();
        let down = round(&[(OTHER, false, false)]);
        report(&plane, &root, None, &down, SystemTime::now());
        assert!(
            health.lifecycle().awaiting("data").is_empty(),
            "never awaited in load"
        );
        health.lifecycle().settle("data");
        health.set_ready(true);
        report(&plane, &root, None, &down, SystemTime::now());
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.state.as_str(), "serving");
        assert_eq!(
            data.degraded.len(),
            1,
            "named once the plane serves without it"
        );
        assert!(health.is_ready());
        report(
            &plane,
            &root,
            None,
            &round(&[(OTHER, false, true)]),
            SystemTime::now(),
        );
        assert!(
            health
                .lifecycle()
                .component("data")
                .expect("listed")
                .degraded
                .is_empty()
        );
    }

    /// WP-7.2a: a fresh mirror of the coordinator's authority satisfies it while it is down;
    /// one under another authority does not.
    #[test]
    fn only_a_mirror_under_its_own_authority_satisfies_a_coordinator() {
        let root = scratch("task-fresh");
        mirror(&root, CP, "acme", Some(SystemTime::now()));
        mirror(&root, OTHER, "other", Some(SystemTime::now()));
        let (health, plane) = plane_in_load();
        report(
            &plane,
            &root,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, false)]),
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        assert_ne!(
            health
                .lifecycle()
                .component("data")
                .expect("listed")
                .state
                .as_str(),
            "load",
            "its own fresh mirror satisfies it"
        );

        let elsewhere = scratch("task-elsewhere");
        mirror(&elsewhere, OTHER, "acme", Some(SystemTime::now()));
        let (health, plane) = plane_in_load();
        report(
            &plane,
            &elsewhere,
            Some(Duration::from_secs(600)),
            &round(&[(CP, true, false)]),
            SystemTime::now(),
        );
        health.lifecycle().settle("data");
        assert_eq!(
            health
                .lifecycle()
                .component("data")
                .expect("listed")
                .state
                .as_str(),
            "load",
            "another coordinator's mirror is not this one's"
        );
    }

    /// BUG-0046, BUG-0195: readiness is held while no mirror can be answered from — none yet with
    /// no coordinator answered, or every one past `expire_after` — and released once one can; the
    /// Host's line on `/health` names what holds it.
    #[test]
    fn readiness_is_held_while_no_mirror_can_be_answered_from() {
        let (health, plane) = plane_in_load();
        health
            .lifecycle()
            .advance(permguard_core::lifecycle::HOST, Phase::Serving);
        let root = scratch("unservable");
        let held = |health: &Health| health.lifecycle().holds().contains_key(UNSERVABLE);
        let bound = Some(Duration::from_secs(60));

        // Nothing held and nobody answered: held, and said on the Host's line.
        hold_unservable(&plane, &root, bound, false, false);
        assert!(held(&health));
        let host = plane
            .report()
            .components
            .into_iter()
            .find(|component| component.component == permguard_core::lifecycle::HOST)
            .expect("the Host");
        assert!(
            host.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("readiness held by mirrors")),
            "{:?}",
            host.reason
        );
        // An operator who allows it keeps the plane ready.
        hold_unservable(&plane, &root, bound, false, true);
        assert!(!held(&health));
        // A coordinator that answered with nothing to mirror: an empty set is answered correctly.
        hold_unservable(&plane, &root, bound, true, false);
        assert!(!held(&health));

        // Every mirror past the bound: held; fresh again: released.
        mirror(
            &root,
            CP,
            "acme",
            Some(SystemTime::now() - Duration::from_secs(600)),
        );
        hold_unservable(&plane, &root, bound, true, false);
        assert!(held(&health));
        mirror(&root, CP, "acme", Some(SystemTime::now()));
        hold_unservable(&plane, &root, bound, true, false);
        assert!(!held(&health));
        // One servable among expired ones keeps it ready.
        mirror(
            &root,
            OTHER,
            "beta",
            Some(SystemTime::now() - Duration::from_secs(600)),
        );
        hold_unservable(&plane, &root, bound, true, false);
        assert!(!held(&health));
    }

    /// BUG-0448: a coordinator whose listing stayed incomplete is named degraded on a serving
    /// plane, and never awaited by one in load; a complete listing clears it.
    #[test]
    fn an_incomplete_listing_is_named_once_the_plane_serves() {
        let root = scratch("incomplete");
        mirror(&root, CP, "acme", Some(SystemTime::now()));
        let (health, plane) = plane_in_load();
        let mut cut = round(&[(CP, true, true)]);
        cut.incomplete = vec![key(CP)];
        report(&plane, &root, None, &cut, SystemTime::now());
        assert!(
            health.lifecycle().awaiting("data").is_empty(),
            "load waits on no listing"
        );
        health.lifecycle().settle("data");
        health.set_ready(true);
        report(&plane, &root, None, &cut, SystemTime::now());
        let data = health.lifecycle().component("data").expect("listed");
        assert_eq!(data.degraded.len(), 1, "{:?}", data.degraded);
        assert!(
            data.degraded[0].reason.contains("listing was not complete"),
            "{}",
            data.degraded[0].reason
        );
        report(
            &plane,
            &root,
            None,
            &round(&[(CP, true, true)]),
            SystemTime::now(),
        );
        assert!(
            health
                .lifecycle()
                .component("data")
                .expect("listed")
                .degraded
                .is_empty()
        );
    }

    /// BUG-0445: a fresh mirror diverged from its coordinator is not served. The coordinator
    /// answered and its round failed: a serving plane names it degraded with the refusal, and a
    /// plane whose only mirror diverged holds its readiness.
    #[test]
    fn a_diverged_mirror_degrades_its_coordinator_and_serves_nothing() {
        let root = scratch("diverged");
        mirror(&root, CP, "acme", Some(SystemTime::now()));
        let (health, plane) = plane_in_load();
        health.lifecycle().settle("data");
        health
            .lifecycle()
            .advance(permguard_core::lifecycle::HOST, Phase::Serving);
        health.set_ready(true);
        let mut failed = round(&[(CP, true, true)]);
        failed.sources[0].failed = 1;
        report(&plane, &root, None, &failed, SystemTime::now());
        let degraded = |health: &Health| {
            health
                .lifecycle()
                .component("data")
                .expect("listed")
                .degraded
        };
        // BUG-0443: a ledger that failed to mirror is named, the fresh mirror still served.
        let named = degraded(&health);
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(
            named[0]
                .reason
                .contains("1 of its ledgers failed to mirror"),
            "{}",
            named[0].reason
        );
        hold_unservable(&plane, &root, None, true, false);
        assert!(!health.lifecycle().holds().contains_key(UNSERVABLE));

        let path = store::mirrors(&root).remove(0).path;
        store::mark_diverged(
            &path,
            "equivocation: the server presented a different head for counter 2",
        )
        .expect("marked");
        report(&plane, &root, None, &failed, SystemTime::now());
        let named = degraded(&health);
        assert_eq!(named.len(), 1, "{named:?}");
        assert_eq!(named[0].capability, format!("mirrors:{}", key(CP)));
        assert!(
            named[0]
                .reason
                .contains("diverged from its coordinator: equivocation"),
            "{}",
            named[0].reason
        );
        hold_unservable(&plane, &root, None, true, false);
        assert!(health.lifecycle().holds().contains_key(UNSERVABLE));
        assert!(!health.is_ready());

        store::clear_diverged(&path);
        report(
            &plane,
            &root,
            None,
            &round(&[(CP, true, true)]),
            SystemTime::now(),
        );
        hold_unservable(&plane, &root, None, true, false);
        assert!(degraded(&health).is_empty());
        assert!(health.is_ready());
    }
}
