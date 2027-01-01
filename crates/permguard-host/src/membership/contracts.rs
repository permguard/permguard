// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tasks a membership of Permguard grants, as the memberships read them in a grant (WP-4.7;
//! owner decision of 2026-10-12; ISO-007).
//!
//! | Task type        | Provider    | Consumer    | Bodies            |
//! | ---------------- | ----------- | ----------- | ----------------- |
//! | `policy.mirror`  | coordinator | member      | WP-7.x            |
//! | `decisions.ship` | member      | coordinator | WP-5.x            |
//! | `events.ship`    | member      | coordinator | WP-5.x            |
//! | `events.import`  | coordinator | member      | [`super::import`] |
//! | `zone.secrets`   | coordinator | member      | [`super::zone`]   |
//!
//! The five are Permguard's own, so every Host reads the memberships that grant them, also one
//! whose build takes no side of some. The capability that serves a task states its contract too: a
//! Plane that declares another than the one here does not register. A Plane of another repository
//! brings a contract of its own with the side it takes.
//!
//! The memberships take three sides themselves, and no Plane may claim one: both of
//! `zone.secrets`, and the member's of `events.import`.

use permguard_host_core::manifest::{Role, TaskType};

use crate::composition::DATA_ATTEST;
use crate::tasks::contracts::{Contract, ContractRole, Contracts, MembershipKind};
use crate::tasks::shipping::ship_floor;

pub static POLICY_MIRROR: Contract = Contract {
    task_type: TaskType::named("policy.mirror"),
    version: 1,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/6-contract-ledger-notp.md: the NOTP pull messages and WatchRefs",
};

pub static DECISIONS_SHIP: Contract = Contract {
    task_type: TaskType::named("decisions.ship"),
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/3-contract-evidence-decisions.md: decision evidence batches",
};

pub static EVENTS_SHIP: Contract = Contract {
    task_type: TaskType::named("events.ship"),
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/4-contract-evidence-events.md: event evidence batches",
};

pub static EVENTS_IMPORT: Contract = Contract {
    task_type: TaskType::named("events.import"),
    version: super::import::VERSION,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "permguard_host::membership::import: origins with their checkpoint, and batches as the origins shipped them",
};

pub static ZONE_SECRETS: Contract = Contract {
    task_type: TaskType::named("zone.secrets"),
    version: super::zone::VERSION,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "permguard_host::membership::zone: request, delivery, confirmation, receipt",
};

/// Permguard's own contracts, in the order a signed list of capabilities names their tasks.
pub static PERMGUARD: [&Contract; 5] = [
    &POLICY_MIRROR,
    &DECISIONS_SHIP,
    &EVENTS_SHIP,
    &EVENTS_IMPORT,
    &ZONE_SECRETS,
];

/// What the memberships bring a Host: Permguard's own contracts, with the sides they take
/// themselves, whatever Planes it runs: both of `zone.secrets`, and the member's of
/// `events.import`, whose batches the Host ingests into its own consumer (owner decision of
/// 2026-10-19).
pub fn contracts() -> Contracts {
    Contracts::knowing(PERMGUARD).taking([
        (&ZONE_SECRETS, ContractRole::Provider),
        (&ZONE_SECRETS, ContractRole::Consumer),
        (&EVENTS_IMPORT, ContractRole::Consumer),
    ])
}

/// Whether `task` ships a stream of the member's evidence.
pub fn ships(task: TaskType) -> bool {
    largest_record(task).is_some()
}

/// The smallest `max_body_bytes` a grant of `task` may set (BUG-0441); `None` for a task that
/// ships no stream.
pub fn smallest_body(task: TaskType) -> Option<u64> {
    largest_record(task).map(|record| ship_floor(DATA_ATTEST.as_str(), record))
}

/// The bound the stream `task` ships puts on one record.
fn largest_record(task: TaskType) -> Option<u64> {
    if task == DECISIONS_SHIP.task_type {
        Some(permguard_core::config::DECISIONS_STREAM_MAX_RECORD_BYTES)
    } else if task == EVENTS_SHIP.task_type {
        Some(permguard_core::config::EVENTS_STREAM_MAX_RECORD_BYTES)
    } else {
        None
    }
}

/// The contracts of the tests: those a composition builds from the declarations of its Planes.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::{Contract, Contracts, DECISIONS_SHIP, PERMGUARD, POLICY_MIRROR, Role, TaskType};

    /// A version Permguard does not ship: what a test of versions declares.
    pub static POLICY_MIRROR_2: Contract = Contract {
        version: 2,
        ..POLICY_MIRROR
    };
    /// A version Permguard does not ship: what a test of versions declares.
    pub static DECISIONS_SHIP_2: Contract = Contract {
        version: 2,
        ..DECISIONS_SHIP
    };

    /// Permguard's own contracts, no side of any taken.
    pub fn known() -> Contracts {
        Contracts::knowing(PERMGUARD)
    }

    /// Permguard's own contracts, with the side each of `sides` takes in its task.
    pub fn acting(sides: impl IntoIterator<Item = (TaskType, Role)>) -> Contracts {
        sides.into_iter().fold(known(), |contracts, (task, role)| {
            and_acting(contracts, task, role)
        })
    }

    /// `contracts`, with the side `role` takes in `task` as well.
    #[allow(clippy::expect_used)]
    pub fn and_acting(contracts: Contracts, task: TaskType, role: Role) -> Contracts {
        let contract = PERMGUARD
            .iter()
            .find(|contract| contract.task_type == task)
            .expect("one of Permguard's own tasks");
        contracts
            .with(contract, contract.side_of(role))
            .expect("Permguard's own contract")
    }

    /// Both sides of every contract of Permguard.
    pub fn all() -> Contracts {
        acting(PERMGUARD.iter().flat_map(|contract| {
            [Role::Coordinator, Role::Member].map(|role| (contract.task_type, role))
        }))
    }
}

#[cfg(test)]
mod tests;
