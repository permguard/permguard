// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The import pass of a `shared-bounded` member (BUG-0130).
//!
//! `shared-bounded` decides only on shared history the Host verified within
//! `events.pull.max_staleness`, and the Host verifies a coordinator's checkpoint when it imports.
//! The membership pass imports once a minute, so a bound below a minute refused most decisions
//! with nothing behind. A `shared-bounded` member imports on its own pass instead, every half of
//! its bound, within [`FLOOR`] and [`CEILING`]: a healthy import keeps the history fresher than the
//! bound asks, and the membership pass leaves the import to it.

use std::sync::Arc;
use std::time::Duration;

use permguard_core::Config;
use permguard_core::config::Consistency;
use permguard_host::api::members::MembershipsApi;

/// The shortest pass: each one opens an import session per ledger.
pub const FLOOR: Duration = Duration::from_secs(2);
/// The longest: the membership pass's.
pub const CEILING: Duration = crate::memberships::PASS;

/// The pass a bound of `max_staleness` is met by: half of it, within [`FLOOR`] and [`CEILING`].
pub fn interval_for(max_staleness: Duration) -> Duration {
    (max_staleness / 2).clamp(FLOOR, CEILING)
}

/// The bound this Host's import pass meets: the tightest `events.pull.max_staleness` of the spaces
/// whose own configuration asks for `shared-bounded`; `None` when none does.
///
/// One pass imports for every space, and each entry of a `dataPlane` list states a mode and a bound
/// of its own, which the Host's configuration does not hold.
pub fn bound_of<'a>(configs: impl IntoIterator<Item = &'a Config>) -> Option<Duration> {
    configs
        .into_iter()
        .filter(|config| config.events_pull_mode() == Consistency::SharedBounded)
        .map(Config::events_pull_max_staleness)
        .min()
}

/// Imports what this Host's import tasks have due now and every [`interval_for`] `max_staleness`,
/// for as long as what this answers is polled. A bound the pass cannot meet, below twice the
/// [`FLOOR`], is said once at start.
pub fn drive(
    api: Arc<MembershipsApi>,
    max_staleness: Duration,
) -> impl Future<Output = ()> + Send + 'static {
    let every = interval_for(max_staleness);
    if max_staleness < FLOOR * 2 {
        tracing::warn!(
            event.name = "host.import_bound_unmet",
            component = "host",
            max_staleness_seconds = max_staleness.as_secs_f64(),
            pass_seconds = every.as_secs_f64(),
            "events.pull.max_staleness is below twice the shortest import pass: decisions are \
             refused history_stale between passes; declare at least 4s"
        );
    }
    async move {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let imported = api.import_due().await;
            if imported > 0 {
                tracing::debug!(
                    event.name = "host.membership.imported",
                    component = "host",
                    batches = imported,
                    "this Host's import tasks brought the origins' batches"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    use permguard_core::BuildSettings;
    use permguard_core::config::{
        Layers, SETTING_EVENTS_PULL_MAX_STALENESS, SETTING_EVENTS_PULL_MODE,
    };

    /// The configuration of a space that states this mode and this bound.
    fn asking(mode: &str, max_staleness: &str) -> Config {
        Config::from_layers(
            BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            [SETTING_EVENTS_PULL_MODE, SETTING_EVENTS_PULL_MAX_STALENESS],
            Layers {
                file: [
                    (SETTING_EVENTS_PULL_MODE, mode),
                    (SETTING_EVENTS_PULL_MAX_STALENESS, max_staleness),
                ]
                .map(|(setting, value)| (setting.to_owned(), value.to_owned()))
                .into(),
                ..Layers::default()
            },
        )
        .expect("the configuration of a space")
    }

    /// Several Data Planes of one Host: the pass keeps the tightest bound any of them asks
    /// `shared-bounded` decisions under, and a space of another mode asks for none.
    #[test]
    fn the_bound_is_the_tightest_a_shared_bounded_space_states() {
        let (eventual, slow, tight) = (
            asking("shared-eventual", "5s"),
            asking("shared-bounded", "40s"),
            asking("shared-bounded", "20s"),
        );
        let host = Config::default();
        assert_eq!(bound_of([&host, &eventual]), None);
        assert_eq!(
            bound_of([&host, &eventual, &slow, &tight]),
            Some(Duration::from_secs(20))
        );
    }

    #[test]
    fn the_pass_is_half_the_bound_within_its_floor_and_ceiling() {
        assert_eq!(
            interval_for(Duration::from_secs(10)),
            Duration::from_secs(5)
        );
        assert_eq!(interval_for(Duration::from_secs(1)), FLOOR);
        assert_eq!(interval_for(Duration::from_secs(600)), CEILING);
        // The default bound is met with room: a pass of half of it.
        let default = permguard_core::config::DEFAULT_EVENTS_PULL_MAX_STALENESS;
        assert!(interval_for(default) * 2 <= default);
    }
}
