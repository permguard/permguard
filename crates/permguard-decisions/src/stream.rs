// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision log as the Host's stream engine registers it (WP-5.1; owner decision of
//! 2026-10-13): its descriptor and its record codec. The Data Plane records every decision on this
//! engine (WP-6.1).

use std::sync::Arc;

use permguard_core::decisions::IncludeSection;
use permguard_core::domains::{digest, protected};
use permguard_core::encoding::hex;
use permguard_host::composition::CarriedFrom;
use permguard_host::composition::RingId;
use permguard_host::tasks::contracts::{Contract, MembershipKind, SignedTask};
use permguard_host_core::manifest::{Role, TaskType};
use permguard_host_core::rings::DATA_ATTEST;
use permguard_stream::engine::open::PlaneStreams;
use permguard_stream::engine::{
    Consumer, Descriptor, Producer, RecordCodec, ResourceShape, Retention,
};
use serde_json::Value;

/// The stream's name in the Data Plane's declaration.
pub const STREAM: &str = "data/decisions";

/// The task that ships the log to the Control Plane its Data Plane follows.
pub static DECISIONS_SHIP: Contract = Contract {
    task_type: TaskType::named("decisions.ship"),
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "7-contracts/3-contract-evidence-decisions.md: decision evidence batches",
};

/// The same, as the Data Plane that ships the log signs it.
pub static DECISIONS_SHIP_SIGNED: SignedTask =
    DECISIONS_SHIP.signed_under(RingId::new(DATA_ATTEST));

/// The decision log's descriptor, version 1.
pub fn descriptor() -> Descriptor {
    Descriptor {
        plane: "data".to_owned(),
        stream_type: "decisions".to_owned(),
        version: 1,
        batch_typ: protected::DECISION_BATCH,
        record_domain: digest::DECISION_RECORD,
        codec_version: 1,
        event_types: Vec::new(),
        resource_shape: ResourceShape::Ledger,
        max_record_bytes: permguard_core::config::DECISIONS_STREAM_MAX_RECORD_BYTES as u32,
        max_batch_records: 1000,
        retention: Retention::Evidence,
        subscription_required: true,
        ring: DECISIONS_SHIP_SIGNED.ring.as_str(),
        task: Some(DECISIONS_SHIP_SIGNED),
    }
}

/// A decision record: canonical JSON (RFC 8785) that reads as [`crate::record::Record`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Codec;

impl RecordCodec for Codec {
    type Record = Value;

    fn encode(&self, record: &Value) -> Result<Vec<u8>, String> {
        permguard_canonical::jcs::canonicalize(record).map_err(|error| error.to_string())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Value, String> {
        let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        serde_json::from_value::<crate::record::Record>(value.clone())
            .map_err(|error| format!("not a decision record: {error}"))?;
        Ok(value)
    }

    fn is_carried_from(&self, record: &Value, from: CarriedFrom) -> bool {
        let named = serde_json::json!({ "instance": hex(&from.run_id), "seq": from.seq });
        record.pointer("/stream/carried_from") == Some(&named)
    }
}

/// The producer of the decision log among the streams a Plane opens; `None` on a shared backend,
/// which keeps none.
pub fn producer(streams: &PlaneStreams<'_>) -> anyhow::Result<Option<Producer<Codec>>> {
    streams.producer(descriptor(), Codec)
}

/// The consumer of the decisions other Hosts ship here. What the store accepts in clear,
/// `ceiling`, holds over what a coordinator takes exactly as over the Control Plane's own ingest
/// (`controlPlane.decisions.accept`).
pub fn consumer(
    streams: &PlaneStreams<'_>,
    ceiling: Option<IncludeSection>,
) -> anyhow::Result<Consumer<Codec>> {
    let consumer = streams.consumer(descriptor(), Codec)?;
    Ok(match ceiling {
        Some(ceiling) => consumer.with_admission(Arc::new(move |bytes: &[u8]| {
            let record: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
            match crate::ceiling::beyond(&record, &ceiling) {
                Some(member) => Err(crate::ceiling::refusal(&member)),
                None => Ok(()),
            }
        })),
        None => consumer,
    })
}
