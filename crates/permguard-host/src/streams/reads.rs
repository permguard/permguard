// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API's stream reads (WP-5.7a): every producer and consumer handle the Host serves,
//! answering [`StreamReads`] by plane and type. A read never creates a stream, a directory or a run
//! it does not find.

use std::sync::Arc;

use permguard_core::encoding::hex;
use permguard_core::identifier::HostId;

use crate::api::streams::StreamReads;
use permguard_host_core::manifest::TaskType;
use permguard_host_core::operations::streams::{
    AnchorView, Frontier, GapEntry, RecordPage, RunSigners, StreamView, SubscriptionView,
};

/// What one producer or consumer handle answers of its streams.
pub trait Inspect: Send + Sync {
    /// `producer` or `consumer`.
    fn role(&self) -> &'static str;
    /// Whether the handle's descriptor is `plane/stream_type`.
    fn serves(&self, plane: &str, stream_type: &str) -> bool;
    /// The task that ships the stream's batches, and its version; `None` for a stream no task ships.
    fn shipped_by(&self) -> Option<(TaskType, u64)>;
    /// The ring the stream's batches are signed under, by its kind.
    fn ring(&self) -> &'static str;
    fn view(&self) -> Result<StreamView, String>;
    /// What a producer keeps under a name that is no producer's id, by its stream and path:
    /// [`Inspect::view`] goes on without it. A consumer answers none: its copies are not this Host's
    /// to ship.
    fn unnamed_producers(&self) -> Result<Vec<String>, String>;
    fn frontier(&self, resource: &str, into: &mut Frontier) -> Result<(), String>;
    /// The page of the producer's current run (`run` `None`) or of the consumer run named;
    /// `None` when this handle does not hold it.
    fn records(
        &self,
        resource: &str,
        run: Option<(&HostId, &[u8; 16])>,
        from: u64,
        limit: usize,
    ) -> Result<Option<RecordPage>, String>;
    fn signers(&self, resource: &str) -> Result<Vec<RunSigners>, String>;
    fn subscriptions(&self, resource: &str) -> Result<Vec<SubscriptionView>, String>;
    fn anchors(&self, resource: &str) -> Result<Vec<AnchorView>, String>;
}

/// Every handle the server serves, answering the Operations API.
#[derive(Default)]
pub struct Reads {
    handles: Vec<Arc<dyn Inspect>>,
}

impl Reads {
    /// These and `handle`.
    pub fn with(mut self, handle: Arc<dyn Inspect>) -> Self {
        self.handles.push(handle);
        self
    }

    fn serving(&self, plane: &str, stream_type: &str) -> Vec<&Arc<dyn Inspect>> {
        self.handles
            .iter()
            .filter(|handle| handle.serves(plane, stream_type))
            .collect()
    }
}

impl StreamReads for Reads {
    fn list(&self) -> Result<Vec<StreamView>, String> {
        self.handles.iter().map(|handle| handle.view()).collect()
    }

    fn unnamed_producers(&self) -> Result<Vec<String>, String> {
        let mut found = Vec::new();
        for handle in &self.handles {
            found.extend(handle.unnamed_producers()?);
        }
        Ok(found)
    }

    fn frontier(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
    ) -> Result<Option<Frontier>, String> {
        let handles = self.serving(plane, stream_type);
        if handles.is_empty() {
            return Ok(None);
        }
        let mut frontier = Frontier {
            resource: resource.to_owned(),
            ..Frontier::default()
        };
        for handle in handles {
            handle.frontier(resource, &mut frontier)?;
        }
        Ok(Some(frontier))
    }

    fn records(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
        run: Option<(&HostId, &[u8; 16])>,
        from: u64,
        limit: usize,
    ) -> Result<Option<RecordPage>, String> {
        let handles = self.serving(plane, stream_type);
        if handles.is_empty() {
            return Ok(None);
        }
        for handle in handles {
            if let Some(page) = handle.records(resource, run, from, limit)? {
                return Ok(Some(page));
            }
        }
        // A stream served, a run it does not hold: an empty page, never an error that says
        // more than the caller asked.
        Ok(Some(RecordPage {
            resource: resource.to_owned(),
            run: run.map(|(_, run)| hex(run)).unwrap_or_default(),
            records: Vec::new(),
            next: None,
            gap: None,
        }))
    }

    fn signers(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
    ) -> Result<Option<Vec<RunSigners>>, String> {
        self.collect(plane, stream_type, |handle| handle.signers(resource))
    }

    fn subscriptions(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
    ) -> Result<Option<Vec<SubscriptionView>>, String> {
        self.collect(plane, stream_type, |handle| handle.subscriptions(resource))
    }

    fn gaps(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
    ) -> Result<Option<Vec<GapEntry>>, String> {
        Ok(self.anchors(plane, stream_type, resource)?.map(|anchors| {
            anchors
                .into_iter()
                .map(|anchor| GapEntry {
                    role: anchor.role,
                    producer: anchor.producer,
                    run: anchor.run,
                    low_watermark: anchor.low_watermark,
                })
                .collect()
        }))
    }

    fn anchors(
        &self,
        plane: &str,
        stream_type: &str,
        resource: &str,
    ) -> Result<Option<Vec<AnchorView>>, String> {
        self.collect(plane, stream_type, |handle| handle.anchors(resource))
    }
}

impl Reads {
    fn collect<T>(
        &self,
        plane: &str,
        stream_type: &str,
        read: impl Fn(&Arc<dyn Inspect>) -> Result<Vec<T>, String>,
    ) -> Result<Option<Vec<T>>, String> {
        let handles = self.serving(plane, stream_type);
        if handles.is_empty() {
            return Ok(None);
        }
        let mut all = Vec::new();
        for handle in handles {
            all.extend(read(handle)?);
        }
        Ok(Some(all))
    }
}
