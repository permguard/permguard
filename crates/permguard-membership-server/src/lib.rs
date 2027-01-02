#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a Host on its two APIs, which the Planes that hold one bring to their Host
//! ([`PlaneModule::host_surfaces`](permguard_server::PlaneModule::host_surfaces)). A server without
//! them answers as one that never had them.
//!
//! | What           | Where                                                                           |
//! | -------------- | ------------------------------------------------------------------------------- |
//! | the contract   | `contracts/openapi/membership.json`, `permguard/membership/v1/membership.proto` |
//! | who may ask    | read from it, by the listener                                                   |
//! | the operators' | `/host/v1/members…`, `MembershipService`, `GrantService`: the Operations API    |
//! | another Host's | `PeerSessionService/PeerChannel`, one stream per session: the Peer API          |
//! | the answers    | the facade of the memberships, `permguard_host::api::members`                   |
//! | what they read | `permguard_membership::part()`, the part these routes come with                 |

use std::sync::Arc;

use anyhow::Context as _;
use axum::extract::FromRef;
use permguard_core::ServerContext;
use permguard_host::api::members::MembershipsApi;
use permguard_host::composition::HostPart;
use permguard_server::host_api::{HostSurface, Served};
use permguard_server::plane::{GrpcServices, Routes};

mod grpc;
mod http;
mod peer;

/// The memberships of a Host: the same part at every call, so the Planes of a Host that bring them
/// bring one.
pub fn surface() -> Arc<dyn HostSurface> {
    Arc::new(Memberships)
}

/// Every route of the memberships on the Operations API, REST and gRPC: `memberships`, served as
/// `host` is.
pub fn routes(host: &Served, memberships: Arc<MembershipsApi>) -> Routes {
    let served = ServedMemberships {
        host: host.clone(),
        memberships,
    };

    http::routes(&served).merge(grpc::services(&served).routes())
}

/// What the memberships answer on the Peer API: the channel between two Hosts alone.
pub fn peer_routes(host: &Served, memberships: Arc<MembershipsApi>) -> Routes {
    let served = ServedMemberships {
        host: host.clone().on_the_peer_api(),
        memberships,
    };
    let mut services = GrpcServices::default();
    services.add_service(grpc::sessions(&served));

    services.routes()
}

/// What each route reaches: the facade of the memberships, beside what the Host's own routes do.
#[derive(Clone)]
struct ServedMemberships {
    host: Served,
    memberships: Arc<MembershipsApi>,
}

impl FromRef<ServedMemberships> for Served {
    fn from_ref(served: &ServedMemberships) -> Self {
        served.host.clone()
    }
}

struct Memberships;

impl HostSurface for Memberships {
    fn part(&self) -> Arc<dyn HostPart> {
        permguard_membership::part()
    }

    fn contracts(&self) -> Vec<&'static str> {
        vec![include_str!("../../../contracts/openapi/membership.json")]
    }

    fn operations(&self, served: &Served, context: &ServerContext<'_>) -> anyhow::Result<Routes> {
        Ok(routes(served, memberships(context)?))
    }

    fn peer(&self, served: &Served, context: &ServerContext<'_>) -> anyhow::Result<Routes> {
        Ok(peer_routes(served, memberships(context)?))
    }

    fn streaming(&self) -> Vec<&'static str> {
        vec![permguard_membership::channel::CHANNEL_PATH]
    }
}

/// The facade the part handed the Host when it opened.
fn memberships(context: &ServerContext<'_>) -> anyhow::Result<Arc<MembershipsApi>> {
    context
        .host_handles::<MembershipsApi>()
        .context("the composition opened no memberships: their routes have nothing to ask")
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
