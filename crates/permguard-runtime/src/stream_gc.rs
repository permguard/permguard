// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams' garbage collection (WP-5.6b, owner decisions of 2026-10-15 and 2026-10-17): at
//! start and every hour, every producer and consumer the engine serves runs one pass, in bounded
//! steps, on a blocking thread, never on a request path. Each step over a stream is a
//! `host.stream.pruned` security record, written after its anchor and before anything goes; a
//! record the trail refuses deletes nothing.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use permguard_core::identifier::HostId;
use permguard_core::{AuditEvent, AuditOutcome, Fact, Subject};
use permguard_host::audit::Engine;
use permguard_host::streams::{Pass, Passed, Retention};
use permguard_host::time::TimeGuard;
use permguard_host_core::manifest::TaskType;

/// How often a pass runs; the first is at start.
pub const PASS: Duration = Duration::from_secs(3600);
/// The single job the pass is (WP-28.2).
pub const JOB: &str = "streams/collection";

/// The audit action of a pass over one stream.
pub const AUDIT_PRUNED: &str = "host.stream.pruned";

/// The record of `pruned`, written into `engine`'s trail.
pub fn record(engine: &Engine, pruned: &Passed) -> Result<(), String> {
    let run = pruned
        .run
        .map(|run| permguard_core::encoding::hex(&run))
        .unwrap_or_default();
    engine
        .append(
            &AuditEvent::new(AUDIT_PRUNED, Subject::System("stream-gc"))
                .on(&pruned.stream)
                .with_outcome(AuditOutcome::Ok)
                .with_facts(&[
                    ("stream", Fact::Text(&pruned.stream)),
                    ("role", Fact::Text(pruned.role)),
                    ("run", Fact::Text(&run)),
                    ("through", Fact::Uint(pruned.through)),
                    ("batches", Fact::Uint(pruned.batches)),
                ]),
            None,
        )
        .map_err(|refused| refused.to_string())
}

/// One pass of every handle at `now`: what each deleted, in order; a handle that failed or found
/// a pass of its own running is logged and skipped.
pub fn pass(handles: &[Arc<dyn Pass>], engine: &Engine, now: u64) -> Vec<Passed> {
    let mut deleted = Vec::new();
    for handle in handles {
        match handle.run(now, &|pruned| record(engine, pruned)) {
            Ok(Some(pruned)) => deleted.extend(pruned),
            Ok(None) => tracing::warn!(
                event.name = "host.stream.prune_skipped",
                component = "host",
                handle = %handle.name(),
                "a pass of this handle is still running; it runs again within the hour"
            ),
            Err(error) => tracing::error!(
                event.name = "host.stream.prune_failed",
                component = "host",
                handle = %handle.name(),
                error = %error,
                "a garbage collection pass failed; it runs again within the hour"
            ),
        }
    }
    deleted
}

/// Runs a pass over `handles` now and every [`PASS`], for as long as it is polled.
pub async fn drive(
    handles: Vec<Arc<dyn Pass>>,
    engine: Arc<Engine>,
    time: Arc<TimeGuard>,
    jobs: permguard_host::jobs::Jobs,
) {
    let mut interval = tokio::time::interval(PASS);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let (handles, engine, now, jobs) = (
            handles.clone(),
            Arc::clone(&engine),
            time.now_secs(),
            jobs.clone(),
        );
        // One instance collects the streams an hour: the job's lease (WP-28.2).
        match permguard_host::blocking::hand_over(move || {
            let mut deleted = Vec::new();
            jobs.run(JOB, PASS, &mut || {
                deleted = pass(&handles, &engine, now);
                true
            });
            deleted
        })
        .await
        {
            Ok(deleted) => {
                let batches: u64 = deleted.iter().map(|pruned| pruned.batches).sum();
                if batches > 0 {
                    tracing::info!(
                        event.name = "host.stream.pruned",
                        component = "host",
                        batches,
                        "stream batches past retention deleted"
                    );
                }
            }
            Err(error) => tracing::error!(
                event.name = "host.stream.prune_failed",
                component = "host",
                error = %error,
                "the garbage collection stopped; it runs again within the hour"
            ),
        }
    }
}

/// What the parts of this Host say of the streams it receives (WP-5.6b), bound once they are open:
/// before, nothing is said, and nothing deleted.
pub struct Kept(pub Arc<OnceLock<Vec<Arc<dyn Retention>>>>);

impl Kept {
    fn said(&self) -> impl Iterator<Item = &Arc<dyn Retention>> {
        self.0.get().into_iter().flatten()
    }
}

impl Retention for Kept {
    /// The longest any of them says.
    fn seconds(&self, task: TaskType, resource: &str, producer: &HostId) -> Option<u64> {
        self.said()
            .filter_map(|part| part.seconds(task, resource, producer))
            .max()
    }

    fn receives(&self, task: TaskType, resource: &str) -> bool {
        self.said().any(|part| part.receives(task, resource))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::assurance::AssuranceProfile;

    /// A part that keeps what it is told of for so long, and brings it or not.
    struct Says(Option<u64>, bool);

    impl Retention for Says {
        fn seconds(&self, _: TaskType, _: &str, _: &HostId) -> Option<u64> {
            self.0
        }

        fn receives(&self, _: TaskType, _: &str) -> bool {
            self.1
        }
    }

    /// Before the parts are bound nothing is said of a stream; then it is kept as long as the one
    /// that keeps it longest says, and brought when one of them brings it.
    #[test]
    fn a_stream_is_kept_by_what_the_parts_say_once_they_are_bound() {
        let bound = Arc::new(OnceLock::new());
        let kept = Kept(Arc::clone(&bound));
        let task = TaskType::named("example.ship");
        let producer = HostId::from_bytes([7; 16]);
        assert_eq!(kept.seconds(task, "a resource", &producer), None);
        assert!(!kept.receives(task, "a resource"));

        let parts: Vec<Arc<dyn Retention>> = vec![
            Arc::new(Says(Some(60), false)),
            Arc::new(Says(None, true)),
            Arc::new(Says(Some(600), false)),
        ];
        assert!(bound.set(parts).is_ok());

        assert_eq!(kept.seconds(task, "a resource", &producer), Some(600));
        assert!(kept.receives(task, "a resource"));
    }

    struct Fixed(Result<Option<Vec<Passed>>, ()>, &'static str);

    impl Pass for Fixed {
        fn name(&self) -> String {
            self.1.to_owned()
        }

        fn plan(&self, _: u64) -> Result<Vec<Passed>, String> {
            Ok(Vec::new())
        }

        fn run(
            &self,
            _: u64,
            audit: permguard_host::streams::PassAudit<'_>,
        ) -> Result<Option<Vec<Passed>>, String> {
            match &self.0 {
                Ok(Some(pruned)) => {
                    for record in pruned {
                        audit(record)?;
                    }
                    Ok(Some(pruned.clone()))
                }
                Ok(None) => Ok(None),
                Err(()) => Err("down".to_owned()),
            }
        }
    }

    /// WP-5.6b: a pass runs every handle, records each stream's `host.stream.pruned` in the
    /// security trail, and goes on past a handle that failed or found its own pass running.
    #[test]
    fn a_pass_records_every_stream_and_goes_on_past_a_failure() {
        let root =
            std::env::temp_dir().join(format!("permguard-server-stream-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            AssuranceProfile::Development,
        )
        .expect("claimed");
        let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
        let engine = Engine::open(
            &volume,
            permguard_host::audit::REGISTRY,
            permguard_host::audit::Stamp {
                host_id: HostId::from_bytes([1; 16]),
                boot_id: [2; 16],
                build: "0.0.0".to_owned(),
                config_revision: permguard_host::audit::config_revision([("a", Some("b"))]),
            },
            time,
            None,
        )
        .expect("the engine opens");
        let deleted = Passed {
            stream: "data/decisions/abc/def".to_owned(),
            role: "producer",
            run: Some([3; 16]),
            through: 12,
            batches: 6,
        };
        let nothing = Passed {
            stream: "data/events/abc/def".to_owned(),
            role: "consumer",
            run: None,
            through: 0,
            batches: 0,
        };
        let handles: Vec<Arc<dyn Pass>> = vec![
            Arc::new(Fixed(Err(()), "failing")),
            Arc::new(Fixed(Ok(None), "busy")),
            Arc::new(Fixed(
                Ok(Some(vec![deleted.clone(), nothing.clone()])),
                "working",
            )),
        ];
        assert_eq!(pass(&handles, &engine, 1), vec![deleted, nothing]);
        let page = engine
            .read(
                permguard_host::audit::Class::Security,
                permguard_host::audit::HOST,
                &permguard_host::audit::query::Query::default(),
            )
            .expect("read");
        let pruned: Vec<_> = page
            .records
            .iter()
            .filter(|record| record.action == AUDIT_PRUNED)
            .collect();
        assert_eq!(pruned.len(), 2);
        assert_eq!(pruned[0].target.as_deref(), Some("data/decisions/abc/def"));
        let facts = &pruned[0].facts;
        assert_eq!(facts.len(), 5);
        assert!(format!("{facts:?}").contains("03030303030303030303030303030303"));
    }
}
