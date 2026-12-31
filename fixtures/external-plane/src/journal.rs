// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A stream of the Plane's own, `fixture/receipts`: a line for each receipt it issued, each chained
//! to the one before. What leaves the Host is sealed under the Plane's own ring; no task ships this
//! one, so its lines stay on the volume, and are sealed when the Host closes it before a reset.
//!
//! The Plane opens the engine and names everything it signs under itself: the batch's `typ`, the
//! domain of its records, the ring. Permguard's registries hold none of them, and a stream that
//! named one of theirs would be refused. The Host learns only the stream's name, from the
//! declaration, and from then on runs it as it runs Permguard's: it collects what is past its
//! retention and shows it at `GET /host/v1/streams`.
//!
//! The engine keeps what a Host writes of a stream on files alone, so on the shared backend the
//! Plane declares no stream, and its receipts are counted without a line each.

use std::sync::Arc;

use permguard_core::Config;
use permguard_core::authz::Resource;
use permguard_host::composition::{Opening, StreamProducer};
use permguard_host::streams::{Role, Served, StreamDescriptor, StreamIdentity, StreamVerifier};
use permguard_stream::engine::open::PlaneStreams;
use permguard_stream::engine::verify::Verifier;
use permguard_stream::engine::{Descriptor, RecordCodec, ResourceShape, Retention};
use permguard_stream::layout::stream_directory;
use serde::{Deserialize, Serialize};

use crate::evidence::RING;

/// The stream, as the Plane declares it and asks for it: `<plane>/<type>`.
pub const STREAM: &str = "fixture/receipts";

/// One line: which receipt it was, counted from the first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    pub receipt: u64,
}

/// A line's bytes: its JSON.
struct Lines;

impl RecordCodec for Lines {
    type Record = Issued;

    fn encode(&self, line: &Issued) -> Result<Vec<u8>, String> {
        serde_json::to_vec(line).map_err(|error| error.to_string())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Issued, String> {
        serde_json::from_slice(bytes).map_err(|error| error.to_string())
    }
}

/// What the stream is. No task ships it, so no coordinator has to take a line before it goes.
fn descriptor() -> Descriptor {
    Descriptor {
        plane: crate::PLANE.to_owned(),
        stream_type: "receipts".to_owned(),
        version: 1,
        batch_typ: "fixture.receipts.batch.v1",
        record_domain: "fixture.receipts.record.v1\n",
        codec_version: 1,
        event_types: Vec::new(),
        resource_shape: ResourceShape::Plane,
        max_record_bytes: 1024,
        max_batch_records: 100,
        retention: Retention::Evidence,
        subscription_required: false,
        ring: RING.as_str(),
        task: None,
    }
}

/// Whether the Plane writes the stream under `config`: on a volume.
pub fn written(config: &Config) -> bool {
    config.storage_backend().has_volume()
}

/// The stream as the Plane declares it to the Host; none where it writes none.
pub fn declared(config: &Config) -> Vec<StreamDescriptor> {
    if !written(config) {
        return Vec::new();
    }
    StreamIdentity::new(crate::COMPONENT, "receipts")
        .map(|identity| StreamDescriptor {
            directory: stream_directory(&config.data_directory(), &identity, Role::Producer),
            identity,
            stream: STREAM.to_owned(),
            role: Role::Producer,
            record_type: "fixture.receipts.record.v1".to_owned(),
            enabled: true,
        })
        .into_iter()
        .collect()
}

/// Opens the stream; none on a Host that keeps no operations ring, or on the shared backend.
pub fn open(opening: &Opening<'_>) -> anyhow::Result<Served> {
    let Some(streams) = PlaneStreams::open(opening)? else {
        return Ok(Served::default());
    };
    Ok(match streams.producer(descriptor(), Lines)? {
        Some(lines) => Served::default().with(STREAM, Arc::new(lines)),
        None => Served::default(),
    })
}

/// How a copy of the stream is checked offline, by the engine that wrote it.
pub fn verifier() -> Option<Box<dyn StreamVerifier>> {
    let verifier = Verifier::over(vec![descriptor()])?;

    Some(Box::new(verifier))
}

/// Writes the line of `receipt`, durable once this answers. It writes to the disk: a route calls it
/// on a blocking thread.
pub fn note(lines: &StreamProducer, receipt: u64) -> Result<(), String> {
    let line = Lines.encode(&Issued { receipt })?;
    lines
        .append(&Resource::plane(crate::PLANE), &line)
        .map(|_| ())
}
