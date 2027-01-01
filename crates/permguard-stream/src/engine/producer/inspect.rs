// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a producer handle answers the Operations API (WP-5.7a): its streams, runs, records,
//! signers, subscriptions and anchors, read from the streams it already holds, never one it would
//! create.

use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, Uuid};
use std::sync::Arc;

use permguard_host::streams::Inspect;
use permguard_host_core::operations::streams::{
    AnchorView, Frontier, ProducerRun, RecordPage, ResourceState, RunAck, RunSigners, StreamView,
    SubscriptionView,
};

use super::super::anchor::{Anchor, anchor_in};
use super::super::reads::{anchor_view, page_view, span_view};
use super::super::{RecordCodec, StreamError};
use super::seal::spans_of;
use super::ship::{collected_records, subscriptions_held, truncate_safe_of};
use super::{Physical, Producer, SubscriptionState};

/// One run as the journal holds it: `(run, fence, last_seq, ended, claimed)`, `claimed` the
/// sealed watermark its successor's signed statement names, 0 for none (BUG-0116).
pub(super) type JournalRun = ([u8; 16], Option<[u8; 16]>, u64, bool, u64);

impl<C: RecordCodec> Producer<C> {
    /// The stream of `resource` this producer holds, never one it would open anew: the open one,
    /// or the one whose directory exists; no other stream is opened (after the review).
    pub(super) fn held(&self, resource: &str) -> Result<Option<Arc<Physical>>, StreamError> {
        let Ok(parsed) = permguard_core::authz::Resource::parse(resource) else {
            return Ok(None);
        };
        let Ok(key) = self.descriptor.key(&parsed, self.context.host_id) else {
            return Ok(None);
        };
        let mut streams = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(open) = streams.get(&key.resource) {
            return Ok(Some(Arc::clone(open)));
        }
        let component = key.resource_component();
        if !self.context.dir.subdirs()?.contains(&component)
            || !self
                .context
                .dir
                .subdir(&component, false)?
                .subdirs()?
                .contains(&self.context.host_id.hex())
        {
            return Ok(None);
        }
        let physical = Arc::new(Physical::open(
            &self.context,
            &self.descriptor,
            key.clone(),
        )?);
        streams.insert(key.resource, Arc::clone(&physical));
        Ok(Some(physical))
    }

    /// Each run `physical`'s journal holds, from STATE's base on, `(run, fence, last_seq,
    /// ended, claimed)`, read under one guard and writing nothing (after the review).
    pub(super) fn journal_runs(physical: &Physical) -> Result<Vec<JournalRun>, StreamError> {
        let writer = physical.writer();
        let statement = |envelope: &[u8]| {
            super::super::run::RunStatement::decode(
                permguard_objects::cose::Sign1::decode(envelope)
                    .map_err(|error| StreamError::Invalid(error.to_string()))?
                    .payload_unverified(),
            )
        };
        let mut runs = Vec::new();
        if let Some(base) = writer.base() {
            let held = statement(&base.statement)?;
            runs.push((
                held.run_id,
                held.fence.map(|fence| fence.membership_id),
                base.last_seq,
                base.ended,
                0,
            ));
        }
        for frame in writer.journal.frames()? {
            match frame.kind {
                super::RUN_OPEN => {
                    let held = statement(&frame.payload)?;
                    if let Some(claimed) = held.predecessor_sealed_seq
                        && let Some(previous) = runs.last_mut()
                        && held.predecessor.is_some_and(|end| end.run_id == previous.0)
                    {
                        previous.4 = claimed;
                    }
                    runs.push((
                        held.run_id,
                        held.fence.map(|fence| fence.membership_id),
                        0,
                        false,
                        0,
                    ));
                }
                super::RECORDS => {
                    let (first, group) = super::decode_group(&frame.payload)?;
                    if let Some(run) = runs.last_mut() {
                        run.2 = first + group.len() as u64 - 1;
                    }
                }
                super::TERMINAL => {
                    if let Some(run) = runs.last_mut() {
                        run.3 = true;
                    }
                }
                _ => {}
            }
        }
        Ok(runs)
    }

    /// The last sequence `run`'s batch files seal, read without creating their directory.
    fn sealed_of(physical: &Physical, run: &[u8; 16]) -> Result<u64, StreamError> {
        let writer = physical.writer();
        if !writer.dir.subdirs()?.iter().any(|name| name == "batches") {
            return Ok(0);
        }
        let batches = writer.dir.subdir("batches", false)?;
        let name = hex(run);
        if !batches.subdirs()?.contains(&name) {
            return Ok(0);
        }
        let dir = batches.subdir(&name, false)?;
        Ok(match super::seal::batches_of(&dir)?.last() {
            Some((_, last, _)) => *last,
            None => super::seal::pruned_of(&dir)?,
        })
    }

    /// The anchor of `run` in `physical`'s batches, when a prefix went.
    fn anchor_of(physical: &Physical, run: &[u8; 16]) -> Result<Option<Anchor>, StreamError> {
        let writer = physical.writer();
        if !writer.dir.subdirs()?.iter().any(|name| name == "batches") {
            return Ok(None);
        }
        let batches = writer.dir.subdir("batches", false)?;
        let name = hex(run);
        if !batches.subdirs()?.contains(&name) {
            return Ok(None);
        }
        anchor_in(&batches.subdir(&name, false)?)
    }

    /// The runs `physical`'s journal holds, in order.
    fn run_ids(physical: &Physical) -> Result<Vec<[u8; 16]>, StreamError> {
        Ok(Self::journal_runs(physical)?
            .into_iter()
            .map(|(run, ..)| run)
            .collect())
    }
}

impl<C: RecordCodec> Inspect for Producer<C> {
    fn role(&self) -> &'static str {
        "producer"
    }

    fn serves(&self, plane: &str, stream_type: &str) -> bool {
        self.descriptor.plane == plane && self.descriptor.stream_type == stream_type
    }

    fn shipped_by(&self) -> Option<(permguard_host_core::manifest::TaskType, u64)> {
        self.descriptor
            .task
            .map(|task| (task.contract.task_type, task.contract.version))
    }

    fn ring(&self) -> &'static str {
        self.descriptor.ring
    }

    fn view(&self) -> Result<StreamView, String> {
        let mut resources = Vec::new();
        for physical in self.every()? {
            let writer = physical.writer();
            let state = match writer.state.as_ref() {
                Some(state) if state.forked_at_seq.is_some() => "forked",
                Some(state) if state.unshipped.is_some() => "behind",
                _ => "open",
            };
            let collected =
                collected_records(&writer.dir).map_err(|error: StreamError| error.to_string())?;
            resources.push(ResourceState {
                resource: physical.key.resource.clone(),
                state: state.to_owned(),
                collected: (collected > 0).then_some(collected),
            });
        }
        // What an identity a reset retired left unshipped on this volume (BUG-0163).
        let retired = self
            .retired_streams()?
            .warn_and_go_on(&permguard_host::streams::Pass::name(self));
        for retired in retired {
            resources.push(ResourceState {
                resource: retired.resource,
                state: "retired".to_owned(),
                collected: None,
            });
        }
        Ok(StreamView {
            plane: self.descriptor.plane.clone(),
            stream_type: self.descriptor.stream_type.clone(),
            version: self.descriptor.version,
            role: "producer".to_owned(),
            retention: self.descriptor.retention.as_str().to_owned(),
            ring: self.descriptor.ring.to_owned(),
            task: self
                .descriptor
                .task_type()
                .map(|task| task.as_str().to_owned()),
            resources,
        })
    }

    fn unnamed_producers(&self) -> Result<Vec<String>, String> {
        let keeper = permguard_host::streams::Pass::name(self);
        Ok(self
            .retired_streams()?
            .misnamed()
            .iter()
            .map(|path| format!("{keeper}: {path}"))
            .collect())
    }

    fn frontier(&self, resource: &str, into: &mut Frontier) -> Result<(), String> {
        let Some(physical) = self.held(resource)? else {
            return Ok(());
        };
        // Read from the journal and the batch files alone: never through the sealer's survey,
        // which writes, and which refuses a forked stream (after the review).
        let subscriptions = subscriptions_held(&physical.writer().dir)?;
        let signed = physical
            .writer()
            .state
            .as_ref()
            .map(|state| (state.run_id, state.signed_seq));
        let mut runs = Vec::new();
        for (run, fence, last_seq, ended, claimed) in Self::journal_runs(&physical)? {
            let low_watermark =
                Self::anchor_of(&physical, &run)?.map_or(1, |anchor| anchor.low_watermark);
            // What STATE counted never moves back, whatever batch files remain (BUG-0116).
            let counted = signed
                .filter(|(held, _)| *held == run)
                .map_or(0, |(_, seq)| seq);
            runs.push(ProducerRun {
                run: hex(&run),
                ended,
                last_seq,
                // Nor what its successor's signed statement says was sealed.
                sealed: Self::sealed_of(&physical, &run)?.max(counted).max(claimed),
                acknowledged: truncate_safe_of(&subscriptions, &run, fence),
                low_watermark,
            });
        }
        // The seal moves to a run only once every run before it is sealed through its end: a run
        // a later sealed run follows was sealed through its last record, even with its batches
        // gone since, and is said so rather than read back as never sealed (BUG-0116).
        let mut later_sealed = false;
        for run in runs.iter_mut().rev() {
            if later_sealed {
                run.sealed = run.sealed.max(run.last_seq);
            }
            later_sealed |= run.sealed > 0;
        }
        into.producer.extend(runs);
        Ok(())
    }

    fn records(
        &self,
        resource: &str,
        run: Option<(&HostId, &[u8; 16])>,
        from: u64,
        limit: usize,
    ) -> Result<Option<RecordPage>, String> {
        if run.is_some() {
            return Ok(None);
        }
        let Some(physical) = self.held(resource)? else {
            return Ok(None);
        };
        let (current, last_seq) = {
            let writer = physical.writer();
            let Some(current) = writer.run.as_ref() else {
                return Ok(None);
            };
            (current.statement.run_id, current.last_seq)
        };
        let page = Self::page_of(&physical, from, limit)?;
        Ok(Some(page_view(
            "producer",
            &physical.key.producer_host_id,
            resource,
            &current,
            page,
            limit,
            last_seq,
            self.descriptor.record_domain,
        )?))
    }

    fn signers(&self, resource: &str) -> Result<Vec<RunSigners>, String> {
        let Some(physical) = self.held(resource)? else {
            return Ok(Vec::new());
        };
        let spans = spans_of(&physical.writer().dir)?;
        Ok(spans
            .runs
            .iter()
            .map(|(run, spans)| RunSigners {
                role: "producer".to_owned(),
                producer: physical.key.producer_host_id,
                run: hex(run),
                spans: spans.iter().map(span_view).collect(),
            })
            .collect())
    }

    fn subscriptions(&self, resource: &str) -> Result<Vec<SubscriptionView>, String> {
        let Some(physical) = self.held(resource)? else {
            return Ok(Vec::new());
        };
        let subscriptions = subscriptions_held(&physical.writer().dir)?;
        let unverified = self
            .unverified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(subscriptions
            .into_iter()
            .map(|subscription| {
                let waits = unverified.contains_key(&(
                    physical.key.resource.clone(),
                    subscription.membership_id,
                    subscription.task_id.clone(),
                ));
                let (state, reason) = match &subscription.state {
                    SubscriptionState::Active if waits => (
                        "paused",
                        Some(permguard_core::codes::stream::UNVERIFIABLE.to_owned()),
                    ),
                    SubscriptionState::Active => ("active", None),
                    SubscriptionState::Stopped { reason } => ("stopped", Some(reason.clone())),
                };
                SubscriptionView {
                    membership: Uuid::from_bytes(subscription.membership_id).to_string(),
                    task: subscription.task_id.clone(),
                    required: subscription.required,
                    state: state.to_owned(),
                    reason,
                    acked: subscription
                        .runs
                        .iter()
                        .map(|(run, acked)| RunAck {
                            run: hex(run),
                            acked: *acked,
                        })
                        .collect(),
                }
            })
            .collect())
    }

    fn anchors(&self, resource: &str) -> Result<Vec<AnchorView>, String> {
        let Some(physical) = self.held(resource)? else {
            return Ok(Vec::new());
        };
        let mut anchors = Vec::new();
        for run in Self::run_ids(&physical)? {
            if let Some(anchor) = Self::anchor_of(&physical, &run)? {
                anchors.push(anchor_view(
                    "producer",
                    &physical.key.producer_host_id,
                    &anchor,
                )?);
            }
        }
        Ok(anchors)
    }
}
