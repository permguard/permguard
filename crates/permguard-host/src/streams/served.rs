// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams a Host serves, by the name a Plane declares each under.
//!
//! Each Plane opens its own and answers them as [`Served`]: what it writes ([`Produced`]) and what
//! it keeps of what other Hosts ship ([`Consumed`]). The Host runs them all alike, and never knows
//! whose they are: it hands a Plane the producer and the consumer it declared ([`StreamEngine`]),
//! ships and seals ([`StreamShipping`]), takes the batches of the task that ships a stream
//! ([`StreamIngest`]), deletes what is past its retention ([`Pass`]) and reads each for the
//! Operations API ([`Inspect`]).

use std::fmt;
use std::sync::Arc;

use permguard_core::authz::Resource;

use super::reads::{Inspect, Reads};
use super::retention::Pass;
use crate::composition::{
    MemberKeys, RefusedShipping, Retired, RunReceipt, Shipment, StreamAppender,
    StreamConsumerReads, StreamEngine, StreamImport, StreamShipping, Subscribed, Unshipped, Wake,
};
use crate::tasks::handler::TaskHandler;
use permguard_host_core::manifest::TaskType;

/// A stream a Plane of this Host writes.
pub trait Produced: StreamAppender + StreamShipping + Pass + Inspect {}

impl<T: StreamAppender + StreamShipping + Pass + Inspect> Produced for T {}

/// A stream a Plane of this Host keeps of what the Hosts that write it ship.
pub trait Consumed: StreamConsumerReads + StreamIngest + Pass + Inspect {}

impl<T: StreamConsumerReads + StreamIngest + Pass + Inspect> Consumed for T {}

/// How a consumer takes what is shipped to it, and tells the other instances of a backend they
/// share that it did.
pub trait StreamIngest: Send + Sync {
    /// The task whose messages bring the stream's batches, and its version; `None` for a stream no
    /// task ships.
    fn shipped_by(&self) -> Option<(TaskType, u64)>;

    /// The ring the stream's batches are signed under, by its kind.
    fn ring(&self) -> &'static str;

    /// The handler of that task: each batch verified under what `keys` registered, and kept when
    /// `receipt`, the check of the Plane that keeps the stream, takes it.
    fn ingest(
        self: Arc<Self>,
        keys: Arc<dyn MemberKeys>,
        receipt: Option<Arc<dyn RunReceipt>>,
    ) -> Arc<dyn TaskHandler>;

    /// Registers `wake`, called once a batch is acknowledged here, never for one another instance
    /// took: a notification never comes back (iteration 04, WP-33.2).
    fn relay_to(&self, wake: Wake);

    /// Another instance took a batch: whoever waits here reads again.
    fn heard(&self);
}

/// The history a space brings from the Hosts that wrote it, over the task its member side takes
/// (WP-6.2c2a).
#[derive(Clone)]
pub struct Imported {
    /// The consumer it is kept in.
    pub engine: Arc<dyn StreamImport>,
    /// The ledgers it is brought for; `None` for a space that brings none.
    pub ledgers: Option<Vec<Resource>>,
}

/// Streams by the name each is declared under, `<plane>/<type>`: those of one Plane as it opened
/// them, or those of a whole Host.
#[derive(Clone, Default)]
pub struct Served {
    producers: Vec<(String, Arc<dyn Produced>)>,
    consumers: Vec<(String, Arc<dyn Consumed>)>,
    imported: Option<Imported>,
}

impl fmt::Debug for Served {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Served")
            .field("producers", &self.names())
            .field(
                "consumers",
                &self
                    .consumers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Served {
    /// These and `producer`, served as `name`.
    pub fn with(mut self, name: &str, producer: Arc<dyn Produced>) -> Self {
        self.producers.push((name.to_owned(), producer));
        self
    }

    /// These and `consumer`, read as `name` by the Planes that declare they read it (WP-6.1).
    pub fn with_consumer(mut self, name: &str, consumer: Arc<dyn Consumed>) -> Self {
        self.consumers.push((name.to_owned(), consumer));
        self
    }

    /// These, `engine` keeping the history the space brings of `ledgers`.
    pub fn with_import(
        mut self,
        engine: Arc<dyn StreamImport>,
        ledgers: Option<Vec<Resource>>,
    ) -> Self {
        self.imported = Some(Imported { engine, ledgers });
        self
    }

    /// The producers, in the order they were opened.
    pub fn producers(&self) -> impl Iterator<Item = (&str, &Arc<dyn Produced>)> {
        self.producers
            .iter()
            .map(|(name, producer)| (name.as_str(), producer))
    }

    /// The consumers, in the order they were opened.
    pub fn consumers(&self) -> impl Iterator<Item = (&str, &Arc<dyn Consumed>)> {
        self.consumers
            .iter()
            .map(|(name, consumer)| (name.as_str(), consumer))
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.producers.is_empty() && self.consumers.is_empty()
    }

    /// The history the space brings, when a consumer here keeps one.
    pub fn imported(&self) -> Option<&Imported> {
        self.imported.as_ref()
    }

    /// The Operations API's reads of these streams (WP-5.7a), the producers first.
    pub fn reads(&self) -> Reads {
        let producers = self
            .producers
            .iter()
            .map(|(_, producer)| Arc::clone(producer) as Arc<dyn Inspect>);
        let consumers = self
            .consumers
            .iter()
            .map(|(_, consumer)| Arc::clone(consumer) as Arc<dyn Inspect>);
        producers
            .chain(consumers)
            .fold(Reads::default(), Reads::with)
    }

    /// What the garbage collection runs over these streams (WP-5.6b), the producers first.
    pub fn passes(&self) -> Vec<Arc<dyn Pass>> {
        let producers = self
            .producers
            .iter()
            .map(|(_, producer)| Arc::clone(producer) as Arc<dyn Pass>);
        let consumers = self
            .consumers
            .iter()
            .map(|(_, consumer)| Arc::clone(consumer) as Arc<dyn Pass>);
        producers.chain(consumers).collect()
    }

    /// The names of the streams written, in the order they were opened.
    pub fn names(&self) -> Vec<&str> {
        self.producers().map(|(name, _)| name).collect()
    }
}

impl StreamEngine for Served {
    fn producer(&self, stream: &str) -> Option<Arc<dyn StreamAppender>> {
        self.producers()
            .find(|(name, _)| *name == stream)
            .map(|(_, producer)| Arc::clone(producer) as Arc<dyn StreamAppender>)
    }

    fn consumer(&self, stream: &str) -> Option<Arc<dyn StreamConsumerReads>> {
        self.consumers()
            .find(|(name, _)| *name == stream)
            .map(|(_, consumer)| Arc::clone(consumer) as Arc<dyn StreamConsumerReads>)
    }
}

impl StreamShipping for Served {
    fn writes(&self) -> bool {
        !self.producers.is_empty()
    }

    fn on_append(&self, wake: Wake) {
        for (_, producer) in &self.producers {
            producer.on_append(Arc::clone(&wake));
        }
    }

    fn due(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let mut due = Vec::new();
        for (_, producer) in &self.producers {
            due.extend(producer.due(subscription)?);
        }
        Ok(due)
    }

    fn unread(&self, subscription: &Subscribed<'_>) -> Vec<String> {
        self.producers
            .iter()
            .flat_map(|(_, producer)| producer.unread(subscription))
            .collect()
    }

    fn held(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let mut held = Vec::new();
        for (_, producer) in &self.producers {
            held.extend(producer.held(subscription)?);
        }
        Ok(held)
    }

    fn acked_elsewhere(&self, subscription: &Subscribed<'_>) -> Result<Vec<String>, String> {
        let mut found = Vec::new();
        for (_, producer) in &self.producers {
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
        for (_, producer) in &self.producers {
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
        for (_, producer) in &self.producers {
            go_on |= producer.answered(subscription, resource, shipment, answer)?;
        }
        Ok(go_on)
    }

    fn deferred(&self, subscription: &Subscribed<'_>, resource: &str) -> Result<(), String> {
        for (_, producer) in &self.producers {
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
        for (_, producer) in &self.producers {
            match producer.dropped(subscription, resource, shipment) {
                Ok(through) => return Ok(through),
                Err(error) => refused = Some(error),
            }
        }
        Err(refused.unwrap_or_else(|| format!("no producer ships {resource}")))
    }

    fn retain(&self, membership_id: &[u8; 16], task_ids: &[String]) -> Result<(), String> {
        // A stream type that fails keeps no other from being left.
        let mut failed = None;
        for (_, producer) in &self.producers {
            if let Err(error) = producer.retain(membership_id, task_ids) {
                failed.get_or_insert(error);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn behind(&self) -> Result<Vec<Unshipped>, String> {
        let mut found = Vec::new();
        for (_, producer) in &self.producers {
            found.extend(producer.behind()?);
        }
        Ok(found)
    }

    fn mark_unshipped(&self) -> Result<Vec<Unshipped>, String> {
        let mut marked = Vec::new();
        for (_, producer) in &self.producers {
            marked.extend(producer.mark_unshipped()?);
        }
        Ok(marked)
    }

    fn unshipped_on(
        &self,
        subscription: &Subscribed<'_>,
        resource: &str,
    ) -> Result<Option<Unshipped>, String> {
        for (_, producer) in &self.producers {
            if let Some(mark) = producer.unshipped_on(subscription, resource)? {
                return Ok(Some(mark));
            }
        }
        Ok(None)
    }

    fn settle_unshipped(&self) -> Result<Vec<Unshipped>, String> {
        let mut remaining = Vec::new();
        for (_, producer) in &self.producers {
            remaining.extend(producer.settle_unshipped()?);
        }
        Ok(remaining)
    }

    fn refused(&self) -> Result<Vec<RefusedShipping>, String> {
        let mut found = Vec::new();
        for (_, producer) in &self.producers {
            found.extend(producer.refused()?);
        }
        Ok(found)
    }

    fn retired(&self) -> Result<Vec<Retired>, String> {
        let mut found = Vec::new();
        for (_, producer) in &self.producers {
            found.extend(producer.retired()?);
        }
        Ok(found)
    }

    fn close(&self) -> Result<usize, String> {
        // Every producer closed before any seals, so no stream takes a record the others would
        // refuse.
        let mut sealed = 0;
        let mut first = None;
        for (_, producer) in &self.producers {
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
