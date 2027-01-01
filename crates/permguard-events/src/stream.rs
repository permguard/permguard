// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The event journal as the Host's stream engine registers it (WP-5.1; owner decision of
//! 2026-10-13): its descriptor and its record codec. The journal keeps writing until WP-6.2
//! adopts the engine.

use std::sync::{Arc, OnceLock, Weak};

use permguard_core::domains::{digest, protected};
use permguard_core::encoding::hex;
use permguard_core::identifier::HostId;
use permguard_host::composition::CarriedFrom;
use permguard_host::composition::RingId;
use permguard_host::streams;
use permguard_host::tasks::contracts::{Contract, MembershipKind, SignedTask};
use permguard_host_core::manifest::{Role, TaskType};
use permguard_host_core::rings::DATA_ATTEST;
use permguard_stream::engine::open::PlaneStreams;
use permguard_stream::engine::retention::KeepWhole;
use permguard_stream::engine::{
    Consumer, Descriptor, Producer, RecordCodec, ResourceShape, Retention,
};
use serde_json::Value;

/// The stream's name in the Data Plane's declaration.
pub const STREAM: &str = "data/events";

/// The task that ships the journal to the Control Plane its Data Plane follows.
pub static EVENTS_SHIP: Contract = Contract {
    task_type: TaskType::named("events.ship"),
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/4-contract-evidence-events.md: event evidence batches",
};

/// The same, as the Data Plane that ships the journal signs it.
pub static EVENTS_SHIP_SIGNED: SignedTask = EVENTS_SHIP.signed_under(RingId::new(DATA_ATTEST));

/// The task that hands a Data Plane what the others of its Control Plane recorded.
pub static EVENTS_IMPORT: Contract = Contract {
    task_type: TaskType::named("events.import"),
    version: 1,
    provider: Role::Coordinator,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "permguard_host::membership::import: origins with their checkpoint, and batches as the origins shipped them",
};

/// The event journal's descriptor, version 1.
pub fn descriptor() -> Descriptor {
    Descriptor {
        plane: "data".to_owned(),
        stream_type: "events".to_owned(),
        version: 1,
        batch_typ: protected::EVENT_BATCH,
        record_domain: digest::EVENT_RECORD,
        codec_version: 1,
        event_types: Vec::new(),
        resource_shape: ResourceShape::Ledger,
        max_record_bytes: permguard_core::config::EVENTS_STREAM_MAX_RECORD_BYTES as u32,
        max_batch_records: 1000,
        retention: Retention::History,
        subscription_required: true,
        ring: EVENTS_SHIP_SIGNED.ring.as_str(),
        task: Some(EVENTS_SHIP_SIGNED),
    }
}

/// An event record: canonical JSON (RFC 8785) that [`crate::record::validate`] accepts.
#[derive(Debug, Clone, Copy, Default)]
pub struct Codec;

impl RecordCodec for Codec {
    type Record = Value;

    fn encode(&self, record: &Value) -> Result<Vec<u8>, String> {
        permguard_canonical::jcs::canonicalize(record).map_err(|error| error.to_string())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Value, String> {
        let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        crate::record::validate(&value).map_err(|error| format!("not an event record: {error}"))?;
        Ok(value)
    }

    fn is_carried_from(&self, record: &Value, from: CarriedFrom) -> bool {
        let named = serde_json::json!({ "instance": hex(&from.run_id), "seq": from.seq });
        record.pointer("/stream/producer/carried_from") == Some(&named)
    }
}

/// The producer of the event log among the streams a Plane opens; `None` on a shared backend,
/// which keeps none. It is a `history` stream: kept whole until the Data Plane registers the floor
/// its loaded contracts read from (WP-6.2a).
pub fn producer(streams: &PlaneStreams<'_>) -> anyhow::Result<Option<Producer<Codec>>> {
    Ok(streams
        .producer(descriptor(), Codec)?
        .map(|events| events.with_retention_floor(Arc::new(KeepWhole))))
}

/// The consumer of the events other Hosts ship here, and of the history the member side brings:
/// that one is kept as long as the Data Plane's windows read it (WP-6.2c2b1).
pub fn consumer(streams: &PlaneStreams<'_>) -> anyhow::Result<Arc<Consumer<Codec>>> {
    let retention = Arc::new(EventRetention {
        memberships: Arc::clone(streams.retention()),
        consumer: OnceLock::new(),
    });
    let consumer = Arc::new(
        streams
            .consumer(descriptor(), Codec)?
            .with_retention(Arc::clone(&retention) as Arc<dyn streams::Retention>),
    );
    let _ = retention.consumer.set(Arc::downgrade(&consumer));
    Ok(consumer)
}

/// The retention of the event consumer (WP-6.2c2b1): what a ship task says of a run shipped to
/// this Host; for an origin this Host imports over `events.import`, none of its own once the Data
/// Plane registered its floor, so the windows it loaded bound those runs alone; before it does,
/// and for any other run, what the memberships say.
struct EventRetention {
    memberships: Arc<dyn streams::Retention>,
    /// The event consumer, bound once it is built.
    consumer: OnceLock<Weak<Consumer<Codec>>>,
}

impl streams::Retention for EventRetention {
    fn seconds(&self, task: TaskType, resource: &str, producer: &HostId) -> Option<u64> {
        if let Some(seconds) = self.memberships.seconds(task, resource, producer) {
            return Some(seconds);
        }
        let consumer = self.consumer.get()?.upgrade()?;
        (consumer.plane_floor_registered() && self.receives(EVENTS_IMPORT.task_type, resource))
            .then_some(0)
    }

    fn receives(&self, task: TaskType, resource: &str) -> bool {
        self.memberships.receives(task, resource)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A Host whose memberships say nothing yet.
    struct Silent;

    impl streams::Retention for Silent {
        fn seconds(&self, _: TaskType, _: &str, _: &HostId) -> Option<u64> {
            None
        }

        fn receives(&self, _: TaskType, _: &str) -> bool {
            true
        }
    }

    /// Before the consumer is bound, or with no ship task, nothing is deleted.
    #[test]
    fn the_event_retention_waits_for_its_consumer_and_its_members() {
        use permguard_host::streams::Retention as _;

        let retention = EventRetention {
            memberships: Arc::new(Silent),
            consumer: OnceLock::new(),
        };
        assert_eq!(
            retention.seconds(
                EVENTS_SHIP.task_type,
                "plane/data/tenant/platform/profile/native/zone/z/ledger/l",
                &HostId::from_bytes([7; 16])
            ),
            None
        );
    }
}
