// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams a Host serves, by the name a Plane declares each under: what the composition reaches
//! them through ([`StreamEngine`]), what ships them, what deletes what is past their retention, and
//! what reads them for the Operations API.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use super::reads::{Inspect, Reads};
use super::retention::Pass;
use crate::composition::{
    RefusedShipping, Retired, Shipment, StreamAppender, StreamConsumerReads, StreamEngine,
    StreamShipping, Subscribed, Unshipped, Wake,
};

/// The producers the engine serves, by the name a Plane declares its stream under: what the
/// server hands the composition as its [`StreamEngine`].
#[derive(Default)]
pub struct Served {
    producers: BTreeMap<String, Arc<dyn StreamAppender>>,
    shipping: Vec<Arc<dyn StreamShipping>>,
    passes: Vec<Arc<dyn Pass>>,
    inspected: Vec<Arc<dyn Inspect>>,
    consumers: BTreeMap<String, Arc<dyn StreamConsumerReads>>,
}

impl fmt::Debug for Served {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.producers.keys()).finish()
    }
}

impl Served {
    /// The Operations API's reads of these producers (WP-5.7a), with what else the server serves.
    pub fn reads(&self) -> Reads {
        self.inspected
            .iter()
            .fold(Reads::default(), |reads, handle| {
                reads.with(Arc::clone(handle))
            })
    }

    /// The producers the garbage collection runs (WP-5.6b).
    pub fn passes(&self) -> Vec<Arc<dyn Pass>> {
        self.passes.clone()
    }

    /// These and `producer`, served as `name` (`<plane>/<type>`).
    pub fn with<P>(mut self, name: &str, producer: Arc<P>) -> Self
    where
        P: StreamAppender + StreamShipping + Pass + Inspect + 'static,
    {
        self.producers.insert(
            name.to_owned(),
            Arc::clone(&producer) as Arc<dyn StreamAppender>,
        );
        self.passes.push(Arc::clone(&producer) as Arc<dyn Pass>);
        self.inspected
            .push(Arc::clone(&producer) as Arc<dyn Inspect>);
        self.shipping.push(producer);
        self
    }

    /// These and `consumer`, read as `name` by the Planes that declare they read it (WP-6.1).
    pub fn with_consumer<P>(mut self, name: &str, consumer: Arc<P>) -> Self
    where
        P: StreamConsumerReads + 'static,
    {
        self.consumers
            .insert(name.to_owned(), consumer as Arc<dyn StreamConsumerReads>);
        self
    }

    /// The names served, in order.
    pub fn names(&self) -> Vec<&str> {
        self.producers.keys().map(String::as_str).collect()
    }
}

impl StreamEngine for Served {
    fn producer(&self, stream: &str) -> Option<Arc<dyn StreamAppender>> {
        self.producers.get(stream).map(Arc::clone)
    }

    fn consumer(&self, stream: &str) -> Option<Arc<dyn StreamConsumerReads>> {
        self.consumers.get(stream).map(Arc::clone)
    }
}

impl StreamShipping for Served {
    fn on_append(&self, wake: Wake) {
        for producer in &self.shipping {
            producer.on_append(Arc::clone(&wake));
        }
    }

    fn due(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let mut due = Vec::new();
        for producer in &self.shipping {
            due.extend(producer.due(subscription)?);
        }
        Ok(due)
    }

    fn held(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let mut held = Vec::new();
        for producer in &self.shipping {
            held.extend(producer.held(subscription)?);
        }
        Ok(held)
    }

    fn acked_elsewhere(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let mut found = Vec::new();
        for producer in &self.shipping {
            found.extend(producer.acked_elsewhere(subscription)?);
        }
        Ok(found)
    }

    fn next(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
        max_bytes: u64,
        max_records: u64,
    ) -> Result<Option<Shipment>, String> {
        for producer in &self.shipping {
            if let Some(shipment) = producer.next(subscription, resource, max_bytes, max_records)? {
                return Ok(Some(shipment));
            }
        }
        Ok(None)
    }

    fn answered(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
        shipment: &Shipment,
        answer: &[u8],
    ) -> Result<bool, String> {
        let mut go_on = false;
        for producer in &self.shipping {
            go_on |= producer.answered(subscription, resource, shipment, answer)?;
        }
        Ok(go_on)
    }

    fn deferred(&self, subscription: &Subscribed<'_>, resource: &str) -> Result<(), String> {
        for producer in &self.shipping {
            producer.deferred(subscription, resource)?;
        }
        Ok(())
    }

    fn dropped(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
        shipment: &Shipment,
    ) -> Result<u64, String> {
        // The producer that sealed the shipment's run drops it; every other holds no such run.
        let mut refused = None;
        for producer in &self.shipping {
            match producer.dropped(subscription, resource, shipment) {
                Ok(through) => return Ok(through),
                Err(error) => refused = Some(error),
            }
        }
        Err(refused.unwrap_or_else(|| format!("no producer ships {resource}")))
    }

    fn retain(&self, membership_id: &[u8; 16], task_ids: &[String]) -> Result<(), String> {
        for producer in &self.shipping {
            producer.retain(membership_id, task_ids)?;
        }
        Ok(())
    }

    fn behind(&self) -> Result<Vec<Unshipped>, String> {
        let mut found = Vec::new();
        for producer in &self.shipping {
            found.extend(producer.behind()?);
        }
        Ok(found)
    }

    fn mark_unshipped(&self) -> Result<Vec<Unshipped>, String> {
        let mut marked = Vec::new();
        for producer in &self.shipping {
            marked.extend(producer.mark_unshipped()?);
        }
        Ok(marked)
    }

    fn unshipped_on(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
    ) -> Result<Option<Unshipped>, String> {
        for producer in &self.shipping {
            if let Some(mark) = producer.unshipped_on(subscription, resource)? {
                return Ok(Some(mark));
            }
        }
        Ok(None)
    }

    fn settle_unshipped(&self) -> Result<Vec<Unshipped>, String> {
        let mut remaining = Vec::new();
        for producer in &self.shipping {
            remaining.extend(producer.settle_unshipped()?);
        }
        Ok(remaining)
    }

    fn refused(&self) -> Result<Vec<RefusedShipping>, String> {
        let mut found = Vec::new();
        for producer in &self.shipping {
            found.extend(producer.refused()?);
        }
        Ok(found)
    }

    fn retired(&self) -> Result<Vec<Retired>, String> {
        let mut found = Vec::new();
        for producer in &self.shipping {
            found.extend(producer.retired()?);
        }
        Ok(found)
    }

    fn close(&self) -> Result<usize, String> {
        // Every producer closed before any seals, so no stream takes a record the others would
        // refuse.
        let mut sealed = 0;
        let mut first = None;
        for producer in &self.shipping {
            match producer.close() {
                Ok(count) => sealed += count,
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        first.map_or(Ok(sealed), Err)
    }
}
