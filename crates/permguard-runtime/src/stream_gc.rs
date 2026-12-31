// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams' garbage collection (WP-5.6b, owner decisions of 2026-10-15 and 2026-10-17): at
//! start and every hour, every producer and consumer the engine serves runs one pass, in bounded
//! steps, on a blocking thread, never on a request path. Each step over a stream is a
//! `host.stream.pruned` security record, written after its anchor and before anything goes; a
//! record the trail refuses deletes nothing.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use permguard_core::authz::Resource;
use permguard_core::identifier::HostId;
use permguard_core::{AuditEvent, AuditOutcome, Fact, Subject};
use permguard_host::audit::Engine;
use permguard_host::membership::record::{Manifest, TaskType};
use permguard_host::streams::{Pass, Passed, Retention};
use permguard_host::time::TimeGuard;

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
        match tokio::task::spawn_blocking(move || {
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

/// What the memberships of this Host say of the streams it receives (WP-5.6b): how long the tasks
/// that ship one keep it, and whether one brings it. The memberships are bound once the server
/// opened them; before, nothing is said, and nothing deleted.
pub struct Memberships(pub Arc<OnceLock<permguard_host::membership::Sides>>);

impl Memberships {
    /// The manifests of the memberships `kept` holds true of.
    fn manifests(
        &self,
        kept: impl Fn(&permguard_host::membership::Held) -> bool,
    ) -> Option<Vec<Manifest>> {
        Some(
            self.0
                .get()?
                .memberships()
                .into_iter()
                .filter(|(_, held)| kept(held))
                .filter_map(|(_, held)| held.manifest.map(|(manifest, ..)| manifest))
                .collect(),
        )
    }
}

impl Retention for Memberships {
    fn seconds(&self, task: TaskType, resource: &str, producer: &HostId) -> Option<u64> {
        retention_of(&self.manifests(|_| true)?, task, resource, producer)
    }

    fn receives(&self, task: TaskType, resource: &str) -> bool {
        use permguard_host::membership::record::{Role, Status};

        self.manifests(|held| held.role == Role::Member && held.status == Status::Active)
            .is_some_and(|manifests| received(&manifests, task, resource))
    }
}

/// The retention of the event consumer (WP-6.2c2b1): what a ship task says of a run shipped to
/// this Host; for an origin this Host imports over `events.import`, none of its own once the Data
/// Plane registered its floor, so the windows it loaded bound those runs alone; before it does,
/// and for any other run, what the memberships say.
pub struct EventRetention {
    pub memberships: Memberships,
    /// The event consumer, bound once it is built.
    pub consumer: OnceLock<
        std::sync::Weak<permguard_stream::engine::Consumer<permguard_events::stream::Codec>>,
    >,
}

impl Retention for EventRetention {
    fn seconds(&self, task: TaskType, resource: &str, producer: &HostId) -> Option<u64> {
        if let Some(seconds) = self.memberships.seconds(task, resource, producer) {
            return Some(seconds);
        }
        let consumer = self.consumer.get()?.upgrade()?;
        (consumer.plane_floor_registered() && self.receives(TaskType::EVENTS_IMPORT, resource))
            .then_some(0)
    }

    fn receives(&self, task: TaskType, resource: &str) -> bool {
        self.memberships.receives(task, resource)
    }
}

/// Whether one of `manifests`, a member's, brings `resource` by `task`.
fn received(manifests: &[Manifest], task: TaskType, resource: &str) -> bool {
    let Ok(resource) = Resource::parse(resource) else {
        return false;
    };
    manifests.iter().any(|manifest| {
        manifest.selector.contains(&resource)
            && manifest
                .tasks
                .iter()
                .any(|held| held.task_type == task && held.selector.contains(&resource))
    })
}

/// The longest `retention_seconds` among `manifests`' tasks of type `task` that ship `resource`
/// from `producer`: the manifest's member is the producer, and both its selector and the task's
/// hold the resource.
fn retention_of(
    manifests: &[Manifest],
    task: TaskType,
    resource: &str,
    producer: &HostId,
) -> Option<u64> {
    let resource = Resource::parse(resource).ok()?;
    manifests
        .iter()
        .filter(|manifest| {
            manifest.member.host_id == *producer && manifest.selector.contains(&resource)
        })
        .flat_map(|manifest| &manifest.tasks)
        .filter(|held| held.task_type == task && held.selector.contains(&resource))
        .map(|held| held.limits.retention_seconds)
        .max()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::authz::Selector;
    use permguard_host::membership::record::{LeasePolicy, Limits, SpaceRef, Status, Task};

    const PRODUCER: HostId = HostId::from_bytes([7; 16]);

    fn task(task_type: TaskType, selector: &str, retention_seconds: u64) -> Task {
        Task {
            task_id: format!("{}-{retention_seconds}", task_type.as_str()),
            task_type,
            provider: permguard_host::membership::contracts::Contracts::default()
                .known(task_type, 1)
                .expect("one of Permguard's own")
                .provider,
            selector: Selector::parse(selector).expect("a selector"),
            resource_types: Vec::new(),
            required: true,
            limits: Limits {
                max_body_bytes: 1024,
                max_concurrency: 1,
                max_rate_per_minute: 60,
                max_batch_records: 100,
                retention_seconds,
            },
            assurance_requirements: Vec::new(),
            version: 1,
        }
    }

    fn manifest(member: HostId, selector: &str, tasks: Vec<Task>) -> Manifest {
        let space = |identifier: &str, host_id| SpaceRef {
            identifier: permguard_core::identifier::PermguardId::parse(identifier)
                .expect("an identifier"),
            host_id,
            plane_id: *host_id.as_bytes(),
            epoch: 1,
            fingerprint: "sha256:00".to_owned(),
        };
        Manifest {
            membership_id: [1; 16],
            coordinator: space(
                "permguard://cluster.local/global/local-region/platform/control-plane/local",
                HostId::from_bytes([2; 16]),
            ),
            member: space(
                "permguard://cluster.local/global/local-region/platform/data-plane/local",
                member,
            ),
            selector: Selector::parse(selector).expect("a selector"),
            tasks,
            member_assurance: AssuranceProfile::Development,
            min_assurance: None,
            assurance_binding: None,
            epoch: 1,
            lease_policy: LeasePolicy {
                max_session_seconds: 3600,
                offline_grace_seconds: 86_400,
                clock_skew_seconds: 30,
                dormant_after_seconds: 2_592_000,
                revoke_after_seconds: 7_776_000,
            },
            previous: None,
            issued_at: 1,
            not_after: 2,
            status: Status::Active,
            restore: None,
            member_record: permguard_host::membership::record::MemberRecord {
                member_id: HostId::from_bytes([
                    0x01, 0x9a, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x6d,
                ]),
                name: "dp-test".to_owned(),
                groups: Vec::new(),
            },
        }
    }

    /// WP-5.6b: a consumer keeps a stream as long as the longest task of its type shipping that
    /// resource from that producer says; another producer, type or resource gives nothing.
    /// WP-6.2c2b1: a member's manifest with an `events.import` task covering a ledger is what makes
    /// the ledger's imported runs bounded by the Data Plane's floor alone.
    #[test]
    fn a_ledger_is_imported_when_a_members_import_task_covers_it() {
        let resource = "plane/data/tenant/platform/profile/native/zone/z/ledger/l";
        let importing = manifest(
            HostId::from_bytes([3; 16]),
            "plane/data/*",
            vec![task(
                TaskType::EVENTS_IMPORT,
                "plane/data/tenant/platform/profile/native/zone/z/*",
                0,
            )],
        );
        let imported = |manifests: &[Manifest], resource: &str| {
            received(manifests, TaskType::EVENTS_IMPORT, resource)
        };
        assert!(imported(std::slice::from_ref(&importing), resource));
        assert!(!imported(
            std::slice::from_ref(&importing),
            "plane/data/tenant/platform/profile/native/zone/other/ledger/l"
        ));
        let shipping = manifest(
            HostId::from_bytes([3; 16]),
            "plane/data/*",
            vec![task(TaskType::EVENTS_SHIP, "plane/data/*", 60)],
        );
        assert!(
            !imported(&[shipping], resource),
            "shipping is not importing"
        );
        let narrow = manifest(
            HostId::from_bytes([3; 16]),
            "plane/data/tenant/platform/profile/native/zone/other/*",
            vec![task(TaskType::EVENTS_IMPORT, "plane/data/*", 0)],
        );
        assert!(
            !imported(&[narrow], resource),
            "the manifest's selector too"
        );
        assert!(!imported(&[importing], "not a resource"));
    }

    /// Before the consumer is bound, or with no ship task, nothing is deleted.
    #[test]
    fn the_event_retention_waits_for_its_consumer_and_its_members() {
        let retention = EventRetention {
            memberships: Memberships(Arc::new(OnceLock::new())),
            consumer: OnceLock::new(),
        };
        assert_eq!(
            retention.seconds(
                TaskType::EVENTS_SHIP,
                "plane/data/tenant/platform/profile/native/zone/z/ledger/l",
                &PRODUCER
            ),
            None
        );
    }

    #[test]
    fn a_consumers_retention_is_the_longest_task_shipping_its_stream() {
        let resource = "plane/data/tenant/platform/profile/native/zone/z/ledger/l";
        let manifests = vec![
            manifest(
                PRODUCER,
                "plane/data/*",
                vec![
                    task(TaskType::DECISIONS_SHIP, "plane/data/*", 60),
                    task(
                        TaskType::DECISIONS_SHIP,
                        "plane/data/tenant/platform/profile/native/zone/z/*",
                        600,
                    ),
                    task(
                        TaskType::DECISIONS_SHIP,
                        "plane/data/tenant/platform/profile/native/zone/other/*",
                        6000,
                    ),
                    task(TaskType::EVENTS_SHIP, "plane/data/*", 60_000),
                ],
            ),
            manifest(
                HostId::from_bytes([9; 16]),
                "plane/data/*",
                vec![task(TaskType::DECISIONS_SHIP, "plane/data/*", 1)],
            ),
            manifest(
                PRODUCER,
                "plane/control",
                vec![task(TaskType::DECISIONS_SHIP, "plane/data/*", 9)],
            ),
        ];
        assert_eq!(
            retention_of(&manifests, TaskType::DECISIONS_SHIP, resource, &PRODUCER),
            Some(600)
        );
        assert_eq!(
            retention_of(&manifests, TaskType::EVENTS_SHIP, resource, &PRODUCER),
            Some(60_000)
        );
        assert_eq!(
            retention_of(
                &manifests,
                TaskType::DECISIONS_SHIP,
                resource,
                &HostId::from_bytes([8; 16])
            ),
            None
        );
        assert_eq!(
            retention_of(
                &manifests,
                TaskType::DECISIONS_SHIP,
                "not a resource",
                &PRODUCER
            ),
            None
        );
        // Before the memberships are bound, nothing.
        let unbound = Memberships(Arc::new(OnceLock::new()));
        assert_eq!(
            unbound.seconds(TaskType::DECISIONS_SHIP, resource, &PRODUCER),
            None
        );
        assert!(!unbound.receives(TaskType::EVENTS_IMPORT, resource));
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
