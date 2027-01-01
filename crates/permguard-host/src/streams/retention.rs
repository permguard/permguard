// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The passes that delete what is past its retention, as the Host runs them (WP-5.6b): at start
//! and every hour it runs each [`Pass`] it was handed, and writes what each deletes in the
//! security trail before it goes. How long a stream is kept is what the memberships say of the
//! task that brought it ([`Retention`]).

use permguard_core::identifier::HostId;

use permguard_host_core::manifest::TaskType;

/// What one step deleted, or would delete, of one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The stream: plane, type, resource digest, producer and, for a consumer, run.
    pub stream: String,
    /// `producer` or `consumer`.
    pub role: &'static str,
    /// The run whose prefix goes; `None` for a stream with nothing to delete.
    pub run: Option<[u8; 16]>,
    /// The last sequence deleted, 0 with nothing to delete.
    pub through: u64,
    /// The batch files deleted.
    pub batches: u64,
}

impl Passed {
    /// A stream with nothing to delete.
    pub fn nothing(stream: String, role: &'static str) -> Self {
        Self {
            stream,
            role,
            run: None,
            through: 0,
            batches: 0,
        }
    }
}

/// What the memberships say of the streams a Host receives: for how long each is kept, and
/// whether one brings it at all (WP-5.6b).
pub trait Retention: Send + Sync {
    /// The `retention_seconds` of the tasks of type `task` that ship `resource` from `producer`,
    /// the longest; `None` when no task does, which keeps everything.
    fn seconds(&self, task: TaskType, resource: &str, producer: &HostId) -> Option<u64>;
    /// Whether an active membership of this Host as a member brings `resource` by `task`.
    fn receives(&self, task: TaskType, resource: &str) -> bool;
}

/// The audit record a pass writes for each stream before it deletes anything.
pub type PassAudit<'a> = &'a dyn Fn(&Passed) -> Result<(), String>;

/// What the garbage collection job runs: one stream handle's.
pub trait Pass: Send + Sync {
    /// The handle's name, `<role> <plane>/<type>` version.
    fn name(&self) -> String;
    /// What a pass at `now` would delete; deletes nothing and writes no anchor, mark or record.
    /// Opening a stream to plan may still finish what a crash left, as any open does.
    fn plan(&self, now: u64) -> Result<Vec<Passed>, String>;
    /// One pass at `now`, in bounded steps, each audited through `audit` before it deletes;
    /// `None` when another pass of this handle is running.
    fn run(&self, now: u64, audit: PassAudit<'_>) -> Result<Option<Vec<Passed>>, String>;
}
