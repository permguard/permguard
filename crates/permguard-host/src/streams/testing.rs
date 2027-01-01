// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A stream that keeps nothing, for the tests of what holds the streams of a Host and of what
//! listens for them (tests and `test-support` only).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use permguard_core::authz::Resource;
use permguard_core::identifier::{HostId, Tenant};
use permguard_host_core::manifest::TaskType;
use permguard_host_core::operations::streams::{
    AnchorView, Frontier, RecordPage, RunSigners, StreamView, SubscriptionView,
};

use super::{Inspect, Pass, PassAudit, Passed, StreamIngest};
use crate::composition::{
    ConsumedPage, ConsumedRun, MemberKeys, RunReceipt, StreamConsumerReads, Wake,
};
use crate::tasks::handler::TaskHandler;

/// A consumer of the stream `<0>/<1>` that keeps nothing, and counts the batches it heard
/// another instance took; the task `.3` ships it, under `fixture.ring`.
pub struct Empty(
    &'static str,
    &'static str,
    AtomicUsize,
    Option<(TaskType, u64)>,
);

impl Empty {
    /// The one of the stream `<plane>/<stream_type>`, which no task ships.
    pub fn of(plane: &'static str, stream_type: &'static str) -> Self {
        Self(plane, stream_type, AtomicUsize::new(0), None)
    }

    /// The same one, which the task `task` ships.
    pub fn shipped_by(self, task: (TaskType, u64)) -> Self {
        Self(self.0, self.1, self.2, Some(task))
    }

    /// How many batches it heard another instance took.
    pub fn taken_elsewhere(&self) -> usize {
        self.2.load(Ordering::SeqCst)
    }
}

impl StreamConsumerReads for Empty {
    fn runs(&self, _: &Resource) -> Result<Vec<ConsumedRun>, String> {
        Ok(Vec::new())
    }
    fn locate(&self, _: Tenant, _: &HostId, _: &[u8; 16]) -> Result<Option<Resource>, String> {
        Ok(None)
    }
    fn records(
        &self,
        _: &Resource,
        _: &HostId,
        _: &[u8; 16],
        _: u64,
        _: usize,
    ) -> Result<ConsumedPage, String> {
        Ok(ConsumedPage::default())
    }
    fn batch(
        &self,
        _: &Resource,
        _: &HostId,
        _: &[u8; 16],
        _: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

impl StreamIngest for Empty {
    fn ingest(
        self: Arc<Self>,
        _: Arc<dyn MemberKeys>,
        _: Option<Arc<dyn RunReceipt>>,
    ) -> Arc<dyn TaskHandler> {
        unreachable!("no task ships it")
    }
    fn relay_to(&self, _: Wake) {}
    fn heard(&self) {
        self.2.fetch_add(1, Ordering::SeqCst);
    }
}

impl Pass for Empty {
    fn name(&self) -> String {
        format!("consumer {}/{}", self.0, self.1)
    }
    fn plan(&self, _: u64) -> Result<Vec<Passed>, String> {
        Ok(Vec::new())
    }
    fn run(&self, _: u64, _: PassAudit<'_>) -> Result<Option<Vec<Passed>>, String> {
        Ok(Some(Vec::new()))
    }
}

impl Inspect for Empty {
    fn role(&self) -> &'static str {
        "consumer"
    }
    fn serves(&self, plane: &str, stream_type: &str) -> bool {
        (self.0, self.1) == (plane, stream_type)
    }
    fn shipped_by(&self) -> Option<(TaskType, u64)> {
        self.3
    }
    fn ring(&self) -> &'static str {
        "fixture.ring"
    }
    fn view(&self) -> Result<StreamView, String> {
        Err("nothing is kept".to_owned())
    }
    fn unnamed_producers(&self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    fn frontier(&self, _: &str, _: &mut Frontier) -> Result<(), String> {
        Ok(())
    }
    fn records(
        &self,
        _: &str,
        _: Option<(&HostId, &[u8; 16])>,
        _: u64,
        _: usize,
    ) -> Result<Option<RecordPage>, String> {
        Ok(None)
    }
    fn signers(&self, _: &str) -> Result<Vec<RunSigners>, String> {
        Ok(Vec::new())
    }
    fn subscriptions(&self, _: &str) -> Result<Vec<SubscriptionView>, String> {
        Ok(Vec::new())
    }
    fn anchors(&self, _: &str) -> Result<Vec<AnchorView>, String> {
        Ok(Vec::new())
    }
}
