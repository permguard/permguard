#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The reads of the streams of a Host on its Operations API: `/host/v1/streams…` and
//! `permguard.stream.v1.StreamService`, which the Planes that write or keep a stream bring to their
//! Host ([`PlaneModule::host_surfaces`](permguard_server::PlaneModule::host_surfaces)). A server
//! without them answers as one that never had them.
//!
//! | What           | Where                                                             |
//! | -------------- | ----------------------------------------------------------------- |
//! | the contract   | `contracts/openapi/streams.json`, `permguard/stream/v1/stream.proto` |
//! | who may ask    | read from it, by the listener                                     |
//! | the answers    | the Host's facade, `permguard_host::api::streams`                 |
//! | what they read | [`StreamReadsPart`], the part these routes come with              |

use std::sync::{Arc, LazyLock};

use permguard_core::ServerContext;
use permguard_host::composition::HostPart;
use permguard_runtime::StreamReadsPart;
use permguard_server::host_api::{HostSurface, Served};
use permguard_server::plane::{GrpcServices, Routes};

pub mod grpc;
mod http;

/// The stream reads of a Host: the same part at every call, so the Planes of a Host that bring them
/// bring one.
pub fn surface() -> Arc<dyn HostSurface> {
    Arc::new(StreamReads)
}

/// Every route of the stream reads, REST and gRPC, over what `served` reaches.
pub fn routes(served: &Served) -> Routes {
    let mut services = GrpcServices::default();
    services.add_service(grpc::service(served));

    http::routes(served).merge(services.routes())
}

struct StreamReads;

impl HostSurface for StreamReads {
    fn part(&self) -> Arc<dyn HostPart> {
        static PART: LazyLock<Arc<dyn HostPart>> = LazyLock::new(|| Arc::new(StreamReadsPart));

        Arc::clone(&PART)
    }

    fn contracts(&self) -> Vec<&'static str> {
        vec![include_str!("../../../contracts/openapi/streams.json")]
    }

    fn operations(&self, served: &Served, _: &ServerContext<'_>) -> anyhow::Result<Routes> {
        Ok(routes(served))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two Planes of one Host bring one part of each name, which a Host refuses two of.
    #[test]
    fn the_part_every_plane_brings_is_the_same_one() {
        assert!(Arc::ptr_eq(&surface().part(), &surface().part()));
    }
}
