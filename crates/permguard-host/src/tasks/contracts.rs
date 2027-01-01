// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The task contracts of a Host (WP-4.7; owner decision of 2026-10-12; ISO-007): what a contract
//! is, and the ones a Host knows with the sides of them it takes.
//!
//! A contract says what a task is: its name and version, the role that provides it, the kind of
//! membership a grant of it makes, and where its messages are defined. The capability that serves a
//! task states it, and declares the side it takes with
//! [`crate::composition::Declaration::task`]; the memberships state those they read in a grant.
//! None is named here.
//!
//! The ring its provider signs under is no part of a contract, since the memberships that grant the
//! task know no Plane's ring: the capability says it beside the contract ([`SignedTask`]), and a
//! stream sealed under another is refused when it is registered.
//!
//! [`Contracts`] holds both, built once by the composition. A task no contract states is refused
//! where it enters, naming it ([`Contracts::known`]): a grant, an approval, a join, and the
//! manifest in force a member is given.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use crate::composition::RingId;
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

    /// This task, whose provider signs what it sends under `ring`.
    pub const fn signed_under(&'static self, ring: RingId) -> SignedTask {
        SignedTask {
            contract: self,
            ring,
        }
    }
}

/// A task as the capability that serves it states it: its contract, and beside it the ring its
/// provider signs what it sends under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTask {
    pub contract: &'static Contract,
    pub ring: RingId,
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
/// version and the member declared the other in its request (the task-capability invariant). By
/// default no task is known and no side is taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contracts {
    known: BTreeMap<(TaskType, u64), &'static Contract>,
    taken: BTreeSet<Capability>,
}

impl Contracts {
    /// These contracts, each task stated once, with no side of any taken.
    pub fn knowing(contracts: impl IntoIterator<Item = &'static Contract>) -> Self {
        Self {
            known: contracts
                .into_iter()
                .map(|contract| ((contract.task_type, contract.version), contract))
                .collect(),
            taken: BTreeSet::new(),
        }
    }

    /// These, with each of `sides` of a contract known here taken: what a part of the Host takes
    /// itself, whatever Planes it runs, and no Plane may claim.
    pub fn taking(
        mut self,
        sides: impl IntoIterator<Item = (&'static Contract, ContractRole)>,
    ) -> Self {
        self.taken.extend(
            sides
                .into_iter()
                .map(|(contract, side)| capability(contract, side)),
        );
        self
    }

    /// These and those `others` states, with the sides it takes; refused when the two state one task
    /// differently.
    pub fn and(mut self, others: Self) -> Result<Self, Conflict> {
        for contract in others.known.into_values() {
            self = self.knowing_too(contract)?;
        }
        self.taken.extend(others.taken);
        Ok(self)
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
        self = self.knowing_too(contract)?;
        self.taken.insert(capability(contract, side));
        Ok(self)
    }

    /// These and `contract`, no side of it taken; refused when a contract held states the task
    /// otherwise.
    fn knowing_too(mut self, contract: &'static Contract) -> Result<Self, Conflict> {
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
        self.known
            .insert((contract.task_type, contract.version), contract);
        Ok(self)
    }

    /// These without `side` of `contract`: a side nothing of this Host can serve.
    pub fn without(mut self, contract: &Contract, side: ContractRole) -> Self {
        self.taken.remove(&capability(contract, side));
        self
    }

    /// Whether a contract here states `task`, at any version.
    pub fn states(&self, task: TaskType) -> bool {
        self.of_type(task).next().is_some()
    }

    /// Whether `side` of `task` is taken here, at any version.
    pub fn takes(&self, task: TaskType, side: ContractRole) -> bool {
        self.taken
            .iter()
            .any(|taken| taken.task_type == task && taken.role == side)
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

#[cfg(test)]
mod tests;
