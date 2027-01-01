// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How long a Host keeps the streams it receives, by what its memberships say (WP-5.6b).

use permguard_core::authz::Resource;
use permguard_core::identifier::HostId;
use permguard_host::membership::{Held, Sides};
use permguard_host::streams::Retention;
use permguard_host_core::manifest::{Manifest, Role, Status, TaskType};

/// What the memberships of a Host say of the streams it receives: how long the tasks that ship one
/// keep it, and whether one brings it.
pub(super) struct Received(pub(super) Sides);

impl Received {
    /// The manifests of the memberships `kept` holds true of.
    fn manifests(&self, kept: impl Fn(&Held) -> bool) -> Vec<Manifest> {
        self.0
            .memberships()
            .into_iter()
            .filter(|(_, held)| kept(held))
            .filter_map(|(_, held)| held.manifest.map(|(manifest, ..)| manifest))
            .collect()
    }
}

impl Retention for Received {
    fn seconds(&self, task: TaskType, resource: &str, producer: &HostId) -> Option<u64> {
        retention_of(&self.manifests(|_| true), task, resource, producer)
    }

    fn receives(&self, task: TaskType, resource: &str) -> bool {
        let active = |held: &Held| held.role == Role::Member && held.status == Status::Active;
        received(&self.manifests(active), task, resource)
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

    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::authz::Selector;
    use permguard_host::membership::contracts::{DECISIONS_SHIP, EVENTS_IMPORT, EVENTS_SHIP};
    use permguard_host_core::manifest::{LeasePolicy, Limits, MemberRecord, SpaceRef, Task};

    use super::*;

    const PRODUCER: HostId = HostId::from_bytes([7; 16]);

    fn task(task_type: TaskType, selector: &str, retention_seconds: u64) -> Task {
        Task {
            task_id: format!("{}-{retention_seconds}", task_type.as_str()),
            task_type,
            provider: permguard_host::membership::contracts::contracts()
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
            member_record: MemberRecord {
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
                EVENTS_IMPORT.task_type,
                "plane/data/tenant/platform/profile/native/zone/z/*",
                0,
            )],
        );
        let imported = |manifests: &[Manifest], resource: &str| {
            received(manifests, EVENTS_IMPORT.task_type, resource)
        };
        assert!(imported(std::slice::from_ref(&importing), resource));
        assert!(!imported(
            std::slice::from_ref(&importing),
            "plane/data/tenant/platform/profile/native/zone/other/ledger/l"
        ));
        let shipping = manifest(
            HostId::from_bytes([3; 16]),
            "plane/data/*",
            vec![task(EVENTS_SHIP.task_type, "plane/data/*", 60)],
        );
        assert!(
            !imported(&[shipping], resource),
            "shipping is not importing"
        );
        let narrow = manifest(
            HostId::from_bytes([3; 16]),
            "plane/data/tenant/platform/profile/native/zone/other/*",
            vec![task(EVENTS_IMPORT.task_type, "plane/data/*", 0)],
        );
        assert!(
            !imported(&[narrow], resource),
            "the manifest's selector too"
        );
        assert!(!imported(&[importing], "not a resource"));
    }

    #[test]
    fn a_consumers_retention_is_the_longest_task_shipping_its_stream() {
        let resource = "plane/data/tenant/platform/profile/native/zone/z/ledger/l";
        let manifests = vec![
            manifest(
                PRODUCER,
                "plane/data/*",
                vec![
                    task(DECISIONS_SHIP.task_type, "plane/data/*", 60),
                    task(
                        DECISIONS_SHIP.task_type,
                        "plane/data/tenant/platform/profile/native/zone/z/*",
                        600,
                    ),
                    task(
                        DECISIONS_SHIP.task_type,
                        "plane/data/tenant/platform/profile/native/zone/other/*",
                        6000,
                    ),
                    task(EVENTS_SHIP.task_type, "plane/data/*", 60_000),
                ],
            ),
            manifest(
                HostId::from_bytes([9; 16]),
                "plane/data/*",
                vec![task(DECISIONS_SHIP.task_type, "plane/data/*", 1)],
            ),
            manifest(
                PRODUCER,
                "plane/control",
                vec![task(DECISIONS_SHIP.task_type, "plane/data/*", 9)],
            ),
        ];
        assert_eq!(
            retention_of(&manifests, DECISIONS_SHIP.task_type, resource, &PRODUCER),
            Some(600)
        );
        assert_eq!(
            retention_of(&manifests, EVENTS_SHIP.task_type, resource, &PRODUCER),
            Some(60_000)
        );
        assert_eq!(
            retention_of(
                &manifests,
                DECISIONS_SHIP.task_type,
                resource,
                &HostId::from_bytes([8; 16])
            ),
            None
        );
        assert_eq!(
            retention_of(
                &manifests,
                DECISIONS_SHIP.task_type,
                "not a resource",
                &PRODUCER
            ),
            None
        );
    }
}
