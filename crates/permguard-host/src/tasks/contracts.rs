// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The task contracts of a Host (WP-4.7; owner decision of 2026-10-12; ISO-007).
//!
//! | Task type        | Provider    | Consumer    | Bodies            |
//! | ---------------- | ----------- | ----------- | ----------------- |
//! | `policy.mirror`  | coordinator | member      | WP-7.x            |
//! | `decisions.ship` | member      | coordinator | WP-5.x            |
//! | `events.ship`    | member      | coordinator | WP-5.x            |
//! | `events.import`  | coordinator | member      | [`crate::membership::import`] |
//! | `zone.secrets`   | coordinator | member      | [`crate::membership::zone`]   |
//!
//! A contract says what a task is: its name and version, the role that provides it, the kind of
//! membership a grant of it makes, the key set its provider signs under, and where its messages are
//! defined. Which side of it this Host
//! takes is said by who takes it: the Host for `zone.secrets` and for the member's side of
//! `events.import`, a Plane's declaration for the rest
//! ([`crate::composition::Declaration::task`]). [`Contracts`] holds both, built once by the
//! composition.
//!
//! The five above are Permguard's own, so every Host reads the memberships that grant them, also
//! one whose build takes no side of some. A Plane of another repository brings a contract of its
//! own with the side it takes. A task no contract states is refused where it enters, naming it
//! ([`Contracts::known`]): a grant, an approval, a join, and the manifest in force a member is
//! given.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use crate::composition::{CONTROL_ATTEST, DATA_ATTEST, HOST_OPERATIONS, RingId};

use permguard_host_core::manifest::{Role, Task, TaskType};
use permguard_host_core::records::RecordError;

/// What a relationship between two Hosts is for (iteration 05, decisions C1 and C2): a property
/// of a task's contract, never a field, so a membership's kind follows from the tasks it grants
/// and no record can state one kind and grant the tasks of another
/// ([`Contracts::kind_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MembershipKind {
    /// The coordinator whose policies a member serves, whose zone keys it holds and to which it
    /// ships its evidence: one coordinator Host per member.
    Control,
}

impl MembershipKind {
    pub const ALL: [Self; 1] = [Self::Control];
    /// What a grant of any of Permguard's own tasks makes.
    pub const PERMGUARD: Self = Self::Control;

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
        }
    }

    /// How many coordinators of the kind a member holds: `unique`, one.
    pub fn cardinality(self) -> &'static str {
        match self {
            Self::Control => "unique",
        }
    }
}

/// Which side of a task a contract serves: the provider's handler or the consumer's client
/// (WP-4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractRole {
    Provider,
    Consumer,
}

impl ContractRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Consumer => "consumer",
        }
    }

    /// The side `role` takes in a task `provider` provides.
    pub fn of(provider: Role, role: Role) -> Self {
        if provider == role {
            Self::Provider
        } else {
            Self::Consumer
        }
    }
}

impl FromStr for ContractRole {
    type Err = RecordError;

    fn from_str(text: &str) -> Result<Self, RecordError> {
        match text {
            "provider" => Ok(Self::Provider),
            "consumer" => Ok(Self::Consumer),
            _ => Err(RecordError(format!("`{text}` is not a contract role"))),
        }
    }
}

/// A task contract a Host registered (WP-4.4, owner decision): what the member declares in its
/// enrollment request and the coordinator holds of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability {
    pub task_type: TaskType,
    pub version: u64,
    pub role: ContractRole,
}

/// One versioned task contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contract {
    pub task_type: TaskType,
    pub version: u64,
    /// The role that provides the task; the other one consumes it. The same at every version.
    pub provider: Role,
    /// The kind of membership a grant of the task makes (iteration 05, decision C1); `None` for a
    /// task that makes none. The same at every version.
    pub kind: Option<MembershipKind>,
    /// The key set the provider signs what it sends under, by its kind; the Host's own ring for a
    /// provider that keeps none for its evidence.
    pub ring: RingId,
    /// The document or module defining its message bodies.
    pub messages: &'static str,
}

impl Contract {
    /// The side `role` takes in it.
    pub fn side_of(&self, role: Role) -> ContractRole {
        ContractRole::of(self.provider, role)
    }

    /// The role that takes `side`.
    pub fn role_of(&self, side: ContractRole) -> Role {
        match side {
            ContractRole::Provider => self.provider,
            ContractRole::Consumer => self.provider.other(),
        }
    }
}

pub static POLICY_MIRROR: Contract = Contract {
    task_type: TaskType::POLICY_MIRROR,
    version: 1,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    ring: CONTROL_ATTEST,
    messages: "7-contracts/6-contract-ledger-notp.md: the NOTP pull messages and WatchRefs",
};

pub static DECISIONS_SHIP: Contract = Contract {
    task_type: TaskType::DECISIONS_SHIP,
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    ring: DATA_ATTEST,
    messages: "7-contracts/3-contract-evidence-decisions.md: decision evidence batches",
};

pub static EVENTS_SHIP: Contract = Contract {
    task_type: TaskType::EVENTS_SHIP,
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    ring: DATA_ATTEST,
    messages: "7-contracts/4-contract-evidence-events.md: event evidence batches",
};

pub static EVENTS_IMPORT: Contract = Contract {
    task_type: TaskType::EVENTS_IMPORT,
    version: crate::membership::import::VERSION,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    ring: CONTROL_ATTEST,
    messages: "permguard_host::membership::import: origins with their checkpoint, and batches as the origins shipped them",
};

pub static ZONE_SECRETS: Contract = Contract {
    task_type: TaskType::ZONE_SECRETS,
    version: crate::membership::zone::VERSION,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    ring: HOST_OPERATIONS,
    messages: "permguard_host::membership::zone: request, delivery, confirmation, receipt",
};

/// Permguard's own contracts, in the order of their types.
pub static PERMGUARD: [&Contract; 5] = [
    &POLICY_MIRROR,
    &DECISIONS_SHIP,
    &EVENTS_SHIP,
    &EVENTS_IMPORT,
    &ZONE_SECRETS,
];

/// The sides the Host takes itself, whatever Planes it runs: both of `zone.secrets`, and the
/// member's of `events.import`, whose batches it ingests into its own consumer (owner decision of
/// 2026-10-19). No Plane may claim one.
const OF_THE_HOST: [(&Contract, ContractRole); 3] = [
    (&ZONE_SECRETS, ContractRole::Provider),
    (&ZONE_SECRETS, ContractRole::Consumer),
    (&EVENTS_IMPORT, ContractRole::Consumer),
];

/// Whether the Host takes `side` of `task` itself, at any version.
pub fn of_the_host(task: TaskType, side: ContractRole) -> bool {
    OF_THE_HOST
        .iter()
        .any(|(contract, taken)| contract.task_type == task && *taken == side)
}

/// Two contracts that state one task differently: a version stated twice, or two versions whose
/// provider or kind differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub task_type: TaskType,
    pub version: u64,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "two contracts state `{}` differently at version {}",
            self.task_type.as_str(),
            self.version
        )
    }
}

impl std::error::Error for Conflict {}

/// The task contracts one Host speaks, and the sides of them it takes (WP-4.4, owner decisions of
/// 2026-10-11). Approval refuses a task unless the coordinator takes its side of the task's exact
/// version and the member declared the other in its request (the task-capability invariant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contracts {
    known: BTreeMap<(TaskType, u64), &'static Contract>,
    taken: BTreeSet<Capability>,
}

impl Default for Contracts {
    /// Permguard's own contracts, no side of any taken.
    fn default() -> Self {
        Self {
            known: PERMGUARD
                .iter()
                .map(|contract| ((contract.task_type, contract.version), *contract))
                .collect(),
            taken: BTreeSet::new(),
        }
    }
}

impl Contracts {
    /// Those of a Host with no Plane: Permguard's own, with the sides the Host takes itself.
    pub fn of_the_host() -> Self {
        let mut contracts = Self::default();
        for (contract, side) in OF_THE_HOST {
            contracts.taken.insert(capability(contract, side));
        }
        contracts
    }

    /// These and the contracts `declaration` brings, each with the side its Plane takes.
    pub fn with_declared(
        self,
        declaration: &crate::composition::Declaration,
    ) -> Result<Self, Conflict> {
        declaration
            .tasks()
            .iter()
            .try_fold(self, |contracts, (contract, side)| {
                contracts.with(contract, *side)
            })
    }

    /// These and `side` of `contract`; refused when a contract held states the task otherwise.
    pub fn with(
        mut self,
        contract: &'static Contract,
        side: ContractRole,
    ) -> Result<Self, Conflict> {
        let key = (contract.task_type, contract.version);
        let agrees = self.of_type(contract.task_type).all(|held| {
            held.provider == contract.provider
                && held.kind == contract.kind
                && (held.version != contract.version || held == contract)
        });
        if !agrees {
            return Err(Conflict {
                task_type: contract.task_type,
                version: contract.version,
            });
        }
        self.known.insert(key, contract);
        self.taken.insert(capability(contract, side));
        Ok(self)
    }

    /// The same contracts without the provider's side of `zone.secrets`: those of a Host no space
    /// of which derives zone keys (BUG-0096).
    pub fn without_zone_keys(mut self) -> Self {
        self.taken
            .remove(&capability(&ZONE_SECRETS, ContractRole::Provider));
        self
    }

    fn of_type(&self, task: TaskType) -> impl Iterator<Item = &'static Contract> + '_ {
        self.known
            .range((task, 0)..=(task, u64::MAX))
            .map(|(_, contract)| *contract)
    }

    /// The contract of `task` at `version`; at another version of it, whose provider and kind are
    /// the same, when this one is not held. `None` for a task no contract here states.
    pub fn known(&self, task: TaskType, version: u64) -> Option<&'static Contract> {
        self.known
            .get(&(task, version))
            .copied()
            .or_else(|| self.of_type(task).next())
    }

    /// The contract `task` follows, or why nothing of this Host could serve it: no contract here
    /// states it, or the one that does has the other role provide it.
    pub fn followed(&self, task: &Task) -> Result<&'static Contract, String> {
        let contract = self
            .known(task.task_type, task.version)
            .ok_or_else(|| unserved(task.task_type, task.version))?;
        if contract.provider != task.provider {
            return Err(format!(
                "this Host does not serve `{}` version {} provided by the {}: the task's contract \
                 has the {} provide it",
                task.task_type.as_str(),
                task.version,
                task.provider.as_str(),
                contract.provider.as_str()
            ));
        }
        Ok(contract)
    }

    /// Whether this Host takes the side `role` takes in `task`, at its exact version.
    pub fn acts(&self, task: &Task, role: Role) -> bool {
        self.taken.contains(&Capability {
            task_type: task.task_type,
            version: task.version,
            role: ContractRole::of(task.provider, role),
        }) && self.followed(task).is_ok()
    }

    /// Every side taken, in order: what a member declares in its enrollment request.
    pub fn taken(&self) -> Vec<Capability> {
        self.taken.iter().copied().collect()
    }

    /// The kind of a membership granting `tasks`: the kind of a task that has one; a membership
    /// granting only tasks of no kind has none.
    pub fn kind_of(&self, tasks: &[Task]) -> Option<MembershipKind> {
        tasks.iter().find_map(|task| {
            self.known(task.task_type, task.version)
                .and_then(|contract| contract.kind)
        })
    }
}

fn capability(contract: &Contract, side: ContractRole) -> Capability {
    Capability {
        task_type: contract.task_type,
        version: contract.version,
        role: side,
    }
}

/// Why a task no contract of this Host states is refused.
pub fn unserved(task: TaskType, version: u64) -> String {
    format!(
        "this Host does not serve `{}` version {version}: no Plane of it brings the task's contract",
        task.as_str()
    )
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

    /// Permguard's own contracts, with the side each of `sides` takes in its task.
    pub fn acting(sides: impl IntoIterator<Item = (TaskType, Role)>) -> Contracts {
        sides
            .into_iter()
            .fold(Contracts::default(), |contracts, (task, role)| {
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
