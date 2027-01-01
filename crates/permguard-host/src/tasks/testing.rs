// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The contracts of the Host's tests, as a part of it would bring them: tasks of no Plane and of no
//! membership, so that what a Host does with a contract is tested without the memberships'.

use permguard_host_core::manifest::{Role, TaskType};

use super::contracts::{Contract, ContractRole, Contracts, MembershipKind};

/// A task the coordinator provides and its members consume.
pub(crate) static PULL: Contract = Contract {
    task_type: TaskType::named("part.pull"),
    version: 1,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "the tests'",
};

/// [`PULL`] at its next version.
pub(crate) static PULL_2: Contract = Contract { version: 2, ..PULL };

/// A task that ships a stream of its member.
pub(crate) static SHIP: Contract = Contract {
    task_type: TaskType::named("part.ship"),
    provider: Role::Member,
    ..PULL
};

/// A second task that ships a stream of its member.
pub(crate) static TRACE: Contract = Contract {
    task_type: TaskType::named("part.trace"),
    ..SHIP
};

/// A task the coordinator provides, whose member side a part of the Host takes.
pub(crate) static IMPORT: Contract = Contract {
    task_type: TaskType::named("part.import"),
    ..PULL
};

/// A task a part of the Host takes both sides of.
pub(crate) static KEYS: Contract = Contract {
    task_type: TaskType::named("part.keys"),
    ..PULL
};

/// What a part brings a Host of the tests: these contracts, with the sides it takes itself.
pub(crate) fn contracts() -> Contracts {
    Contracts::knowing([&PULL, &SHIP, &TRACE, &IMPORT, &KEYS]).taking([
        (&KEYS, ContractRole::Provider),
        (&KEYS, ContractRole::Consumer),
        (&IMPORT, ContractRole::Consumer),
    ])
}
