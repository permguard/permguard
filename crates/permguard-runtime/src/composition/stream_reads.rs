// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The reads of the streams of a Host, one of its parts: every stream its Planes opened, as the
//! Operations API answers of them.

use std::sync::Arc;

use anyhow::Result;
use permguard_host::api::Answers;
use permguard_host::composition::{HostPart, HostState, OpenedPart, PartServing, ServedPart};

/// The reads of the streams of a Host (WP-5.7a): a Host without them answers of none.
#[derive(Debug, Clone, Copy, Default)]
pub struct StreamReadsPart;

impl HostPart for StreamReadsPart {
    fn name(&self) -> &'static str {
        "streams"
    }

    fn open(&self, _: &HostState<'_>) -> Result<Box<dyn OpenedPart>> {
        Ok(Box::new(*self))
    }
}

impl OpenedPart for StreamReadsPart {
    fn serve(&self, host: &HostState<'_>, _: &PartServing<'_>) -> Result<ServedPart> {
        Ok(ServedPart {
            answers: Answers {
                streams: host
                    .every_stream
                    .as_ref()
                    .map(|streams| Arc::new(streams.reads()) as _),
                ..Answers::default()
            },
            handles: Vec::new(),
            driven: None,
        })
    }
}
