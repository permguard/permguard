#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The synchronization of the mirrors a Host follows (the crate boundaries refactoring, RD-12):
//! the round that discovers what the `policy.mirror` tasks list, pulls each ledger into its
//! verified mirror over the task's own session, and reaps what no task names any longer.
//!
//! | Module                     | What it is                                                              |
//! | -------------------------- | ----------------------------------------------------------------------- |
//! | [`source`]                 | where a mirror comes from: the task, its coordinator, its membership    |
//! | [`task`]                   | one ledger pulled over a task session and proven before it is switched  |
//! | [`round`]                  | one round over every task: discovery, pulls, contention, reaping        |
//! | [`progress`], [`hints`]    | what each mirror reports, and the hints a coordinator sends to hurry it |
//! | [`pacing`]                 | each task's messages within its signed rate                             |
//! | [`readiness`]              | whether the mirrors are current enough for the plane to say it is ready |
//! | [`measure`]                | what the loop counts about itself                                       |
//!
//! Client-neutral: who answers a pull is the session of a task the Host serves, and this package
//! opens no connection. What decides against a mirror is not here either: a round tells it that a
//! mirror advanced through [`Warm`], and hears back what warming it concluded.

pub mod fenced;
pub mod hints;
pub mod measure;
pub mod pacing;
pub mod progress;
pub mod readiness;
pub mod round;
pub mod source;
pub mod task;

// The layout, the verified state and the reap candidacy of a mirror are `permguard-mirror`'s.
pub use permguard_mirror::{layout, state, tombstone};

use permguard_host::tasks::contracts::{Contract, MembershipKind};
use permguard_host_core::manifest::{Role, TaskType};

/// The task the mirrors are fed by, as the Data Plane that follows a Control Plane declares it.
pub static POLICY_MIRROR: Contract = Contract {
    task_type: TaskType::named("policy.mirror"),
    version: 1,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/6-contract-ledger-notp.md: the NOTP pull messages and WatchRefs",
};

/// Who runs the synchronization, as its log lines and its reports say it: this package names no
/// Plane.
#[derive(Debug)]
pub struct Runner {
    /// The `component` of a round's lines, and of the watches' between rounds.
    pub component: &'static str,
    /// The Plane whose ledgers a task lists, when the resource it covers names none.
    pub listed_plane: &'static str,
    /// What is said, each round, while the Host holds no task.
    pub no_task: &'static str,
    /// What is said when a coordinator answers no fences.
    pub no_fences: &'static str,
    /// The gauge of the ledgers it cannot serve, which a round keeps to the mirrors still held.
    pub blocked: permguard_core::metrics::Metric,
}

/// What warming one mirror concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warmed {
    /// Compiled and held; `compiled` counts what this call had to build.
    Ready { compiled: usize },
    /// Nothing to serve yet: a ledger nobody has applied to.
    Empty,
    /// This engine may not serve it, and the block file says so.
    Blocked(String),
    /// The mirror is unreadable — a missing or corrupt object.
    Damaged(String),
}

impl Warmed {
    /// One word, for the log line and the metric label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Empty => "empty",
            Self::Blocked(_) => "blocked",
            Self::Damaged(_) => "damaged",
        }
    }
}

/// What a round tells that a mirror advanced: whoever decides against it, which reads it, says
/// whether it may serve it, and compiles it if it may. Off the decision path, and blocking: a
/// round calls it on the blocking pool.
pub trait Warm: Send + Sync {
    fn warm(&self, mirror: &permguard_mirror::held::Mirror) -> Warmed;
}

/// The runner of the tests.
#[cfg(test)]
pub(crate) static TEST_RUNNER: Runner = Runner {
    component: "sync-test",
    listed_plane: "control",
    no_task: "this Host holds no task",
    no_fences: "the coordinator answered no fences",
    blocked: permguard_core::metrics::Metric::gauge(
        "permguard_sync_test_blocked",
        "Ledgers the runner of a test cannot serve.",
    ),
};
