// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The slots the Planes of a Host fill with the handlers of the tasks they answer (WP-7.12,
//! ISO-007).
//!
//! A coordinating space opens its task sessions before the Planes are composed, so each task
//! routes to a slot its Plane fills later. The tasks come from what the Planes declare: those of
//! the space's own Plane, and those of the Planes that run in no space, which hold no membership
//! of their own and are reached through every coordinator of the Host.

use std::collections::BTreeMap;
use std::sync::Arc;

use permguard_host::composition::Declaration;
use permguard_host::membership::task::TaskHandlers;
use permguard_host::tasks::handler::{Deferred, TaskHandler};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::manifest::TaskType;

/// One slot for each task and version.
pub(crate) type Slots = BTreeMap<(TaskType, u64), Arc<Deferred>>;

/// The slots of a Host.
#[derive(Debug, Default)]
pub(crate) struct TaskSlots {
    spaces: BTreeMap<PlaneId, Slots>,
    /// Those of the Planes that run in no space: one each, whichever coordinator routes to it.
    spaceless: Slots,
}

impl TaskSlots {
    /// A slot for each task the Plane of each of `coordinating` answers, and for each one the
    /// Planes of `spaceless` do.
    pub(crate) fn new(
        coordinating: impl IntoIterator<Item = (PlaneId, Option<Declaration>)>,
        spaceless: impl IntoIterator<Item = Declaration>,
    ) -> Self {
        let slots = |declaration: Declaration| {
            declaration
                .answered_tasks()
                .into_iter()
                .map(|task| (task, Arc::default()))
        };
        Self {
            spaces: coordinating
                .into_iter()
                .map(|(space, declared)| (space, declared.into_iter().flat_map(slots).collect()))
                .collect(),
            spaceless: spaceless.into_iter().flat_map(slots).collect(),
        }
    }

    /// What the Plane of `space` fills.
    pub(crate) fn of(&self, space: &PlaneId) -> Slots {
        self.spaces.get(space).cloned().unwrap_or_default()
    }

    /// What the Planes that run in no space fill.
    pub(crate) fn of_the_spaceless(&self) -> &Slots {
        &self.spaceless
    }

    /// The slot of `task` of the one coordinating space of a Host; none when it runs several.
    pub(crate) fn of_the_only_space(&self, task: (TaskType, u64)) -> Option<Arc<Deferred>> {
        match self.spaces.values().collect::<Vec<_>>().as_slice() {
            [only] => only.get(&task).cloned(),
            _ => None,
        }
    }

    /// `handlers` with every task the sessions of the coordinating `space` route to a slot: each
    /// one `handlers` serves already is the Host's to answer, and keeps that handler.
    pub(crate) fn served_by(
        &self,
        space: &PlaneId,
        handlers: TaskHandlers,
    ) -> anyhow::Result<TaskHandlers> {
        let Some(own) = self.spaces.get(space) else {
            return Ok(handlers);
        };
        own.iter()
            .chain(&self.spaceless)
            .try_fold(handlers, |handlers, ((task, version), slot)| {
                if handlers.serves(*task, *version) {
                    return Ok(handlers);
                }
                handlers
                    .register(*task, *version, Arc::clone(slot) as Arc<dyn TaskHandler>)
                    .map_err(|error| anyhow::anyhow!("{error}"))
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::refusal::Refusal;
    use permguard_host::tasks::contracts::ContractRole;
    use permguard_host::tasks::contracts::{Contract, DECISIONS_SHIP, POLICY_MIRROR, ZONE_SECRETS};
    use permguard_host::tasks::handler::TaskContext;
    use permguard_host_core::manifest::Role;

    use super::*;

    const FIRST: PlaneId = PlaneId::from_bytes([1; 16]);
    const SECOND: PlaneId = PlaneId::from_bytes([2; 16]);
    const MEMBER: PlaneId = PlaneId::from_bytes([3; 16]);

    static REPORT: Contract = Contract {
        task_type: TaskType::named("fixture.report"),
        version: 1,
        provider: Role::Member,
        kind: None,
        ring: permguard_host::composition::HOST_OPERATIONS,
        messages: "this test",
    };

    struct Host;

    impl TaskHandler for Host {
        fn handle(&self, _: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
            Ok(body.to_vec())
        }
    }

    fn control() -> Declaration {
        Declaration::new("control")
            .task(&POLICY_MIRROR, ContractRole::Provider)
            .task(&DECISIONS_SHIP, ContractRole::Consumer)
    }

    /// Every coordinator of a Host reaches the tasks of its own Plane and those of a Plane that
    /// runs in no space, whose one slot answers for all of them; a member's side has none.
    #[test]
    fn a_coordinating_space_routes_its_planes_tasks_and_those_of_the_spaceless() {
        let slots = TaskSlots::new(
            [(FIRST, Some(control())), (SECOND, Some(control()))],
            [Declaration::new("fixture").task(&REPORT, ContractRole::Consumer)],
        );
        let shipped = (DECISIONS_SHIP.task_type, 1);
        let hosts = || {
            TaskHandlers::default()
                .register(shipped.0, shipped.1, Arc::new(Host))
                .expect("the Host's own")
        };
        for space in [FIRST, SECOND] {
            let served = slots.served_by(&space, hosts()).expect("served");
            for contract in [&POLICY_MIRROR, &DECISIONS_SHIP, &REPORT] {
                assert!(
                    served.serves(contract.task_type, 1),
                    "{}",
                    contract.task_type.as_str()
                );
            }
            assert!(!served.serves(ZONE_SECRETS.task_type, 1), "nobody's here");
        }
        let member = slots
            .served_by(&MEMBER, TaskHandlers::default())
            .expect("served");
        assert!(!member.serves(REPORT.task_type, 1), "it coordinates none");

        let mirror = (POLICY_MIRROR.task_type, 1);
        assert!(
            !Arc::ptr_eq(&slots.of(&FIRST)[&mirror], &slots.of(&SECOND)[&mirror]),
            "each space its own"
        );
        assert!(
            slots
                .of(&FIRST)
                .keys()
                .all(|(task, _)| *task != REPORT.task_type)
        );
        assert_eq!(
            slots.of_the_spaceless().keys().collect::<Vec<_>>(),
            [&(REPORT.task_type, 1)]
        );
        assert!(slots.of_the_only_space(mirror).is_none(), "it runs two");
        assert!(
            TaskSlots::new([(FIRST, Some(control()))], [])
                .of_the_only_space(mirror)
                .is_some()
        );
    }
}
