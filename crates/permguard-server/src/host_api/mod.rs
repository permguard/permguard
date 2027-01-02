// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's two APIs (`req1-iam-community.md` APIs), over the one facade
//! `permguard_host::api::HostApi` and the memberships' over it,
//! `permguard_host::api::members::MembershipsApi`. The handlers here decode, hand the actor the boundary decided
//! to the facade, and map its answer onto the wire; nothing is decided in this module.
//!
//! | API            | Listener                          | Serves                                    |
//! | -------------- | --------------------------------- | ----------------------------------------- |
//! | Operations API | `admin`, `5444`: [`OperationsApiService`] | REST under `/host/v1`, gRPC in `permguard.host.v1`, `permguard.membership.v1` and `permguard.stream.v1`, for operators |
//! | Peer API       | `peer`, `5445`: [`PeerApiService`]  | The PeerChannel: membership requests, joins, task sessions; Key registration at a Control, Audit or Inventory Plane: `RegistrationService`, `/host/v1/registrations/…`; `audit.ship` and `inventory.report`: `SharedPlaneService`, `/host/v1/audit-ship`, `/host/v1/inventory-report` |
//!
//! The Operations API is the `admin` section of the configuration: `admin.addr` and `admin.tls`
//! (owner decision, 2026-10-06). TLS is required and mutual TLS with it, `client_auth:
//! credential`, except on a loopback bind under `development_mode`; every route authorizes with
//! the caller's access token, or the recovery principal. The Peer API is `peer.addr`: one listener
//! for every space of the Host, each space's credential picked by the server name its caller
//! asks, a token's `aud` held to that space.

pub mod grpc;
pub mod http;
pub mod peer;
pub mod peer_service;
mod served;
pub mod service;

/// The generated server half of `permguard.host.v1`.
#[allow(clippy::all, missing_docs)]
pub mod v1 {
    pub use permguard_contracts::host::v1::*;
}

/// The generated server half of `permguard.membership.v1`.
#[allow(clippy::all, missing_docs)]
pub mod membership_v1 {
    pub use permguard_contracts::membership::v1::*;
}

/// The generated server half of `permguard.stream.v1`.
#[allow(clippy::all, missing_docs)]
pub mod stream_v1 {
    pub use permguard_contracts::stream::v1::*;
}

use std::sync::Arc;

use permguard_core::Disclosure;
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;
use permguard_host::blocking::Blocking;

use crate::plane::{GrpcServices, Routes};
use crate::wire::Wire;

pub use peer_service::PeerApiService;
pub use served::Served;

/// The largest message `SharedPlaneService` reads: a batch or a report of 1 MiB, base64url in
/// REST and raw here, with room for its framing.
const SHARED_PLANE_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
pub use service::OperationsApiService;

/// The `component` every record of the Operations API's listener carries.
pub const COMPONENT: &str = "operations-api";
/// How both APIs' refusals reach each wire.
const WIRE: Wire = Wire::new(COMPONENT);
/// The `component` every record of the Peer API's listener carries.
pub const PEER_COMPONENT: &str = "peer-api";

/// The Operations API, both transports on one router: the REST routes and the gRPC services, the
/// path nothing serves answered as the protocol's own "no such thing". A Host without memberships
/// serves none of their routes and services. The PeerChannel is the Peer API's: here it is
/// `UNIMPLEMENTED`.
///
/// Their blocking calls run in `pool`, the Operations API's store pool in a server
/// ([`permguard_host::blocking::Store::OperationsApi`]).
pub fn routes(
    api: Arc<HostApi>,
    memberships: Option<Arc<MembershipsApi>>,
    disclosure: Disclosure,
    pool: Blocking,
) -> Routes {
    let rest = http::routes(
        Arc::clone(&api),
        memberships.clone(),
        disclosure,
        pool.clone(),
    );
    crate::plane::shared_port(rest, grpc_routes(api, memberships, disclosure, pool))
}

/// The Peer API (`req1-iam-community.md` APIs): the PeerChannel, on which membership requests,
/// joins, task sessions and audit shipping are each a frame of a peer session, the Host
/// identity's document a peer reads to know whom that channel proves, and Key registration at a
/// Control, Audit or Inventory Plane of this Host, `RegistrationService` and its REST routes, and
/// `audit.ship` and `inventory.report` to the Audit and Inventory Plane of this Host,
/// `SharedPlaneService` and its REST routes, each call under the token of its caller; every other
/// path is the Operations API's, `UNIMPLEMENTED` here.
///
/// A Host without memberships serves no PeerChannel: it is `UNIMPLEMENTED` there too.
///
/// Its blocking calls and its sessions' frames run in `pool`, the Peer API's store pool in a server
/// ([`permguard_host::blocking::Store::PeerApi`]).
pub fn peer_routes(
    api: Arc<HostApi>,
    memberships: Option<Arc<MembershipsApi>>,
    disclosure: Disclosure,
    pool: Blocking,
) -> Routes {
    let mut routes = GrpcServices::default();
    let peer_served = Served::new(Arc::clone(&api), disclosure, pool.clone()).on_the_peer_api();
    routes.add_service(v1::identity_service_server::IdentityServiceServer::new(
        peer_served.clone(),
    ));
    let channel = memberships.as_ref().map(|_| peer::channel_path());
    if let Some(memberships) = memberships {
        routes.add_service(peer_sessions(grpc::ServedMemberships::new(
            peer_served.clone(),
            memberships,
        )));
    }
    routes.add_service(
        v1::registration_service_server::RegistrationServiceServer::new(peer_served.clone()),
    );
    routes.add_service(
        v1::shared_plane_service_server::SharedPlaneServiceServer::new(peer_served)
            .max_decoding_message_size(SHARED_PLANE_MESSAGE_BYTES),
    );
    let registration = format!(
        "/{}",
        <v1::registration_service_server::RegistrationServiceServer<Served> as tonic::server::NamedService>::NAME
    );
    let shared = format!(
        "/{}",
        <v1::shared_plane_service_server::SharedPlaneServiceServer<Served> as tonic::server::NamedService>::NAME
    );
    let mut served = vec![
        format!(
            "/{}/GetIdentity",
            permguard_core::domains::grpc::HOST_IDENTITY_SERVICE
        ),
        format!("{registration}/Challenge"),
        format!("{registration}/Enroll"),
        format!("{registration}/Register"),
        format!("{shared}/Ship"),
        format!("{shared}/ShipHeartbeat"),
        format!("{shared}/Report"),
        format!("{shared}/ReportHeartbeat"),
    ];
    served.extend(channel);
    let grpc = routes.routes().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let answered = served.iter().any(|path| request.uri().path() == path);
            async move {
                if answered {
                    return next.run(request).await;
                }
                tonic::Status::unimplemented(
                    "the Peer API serves the PeerChannel, the Host identity, Key registration, \
                         `audit.ship` and `inventory.report` alone: operators use the Operations \
                         API, `admin.addr`",
                )
                .into_http()
            }
        },
    ));
    crate::plane::shared_port(http::peer_routes(api, disclosure, pool), grpc)
}

/// The service of the PeerChannel over `memberships`, each message within a peer session's frame.
fn peer_sessions(
    memberships: grpc::ServedMemberships,
) -> membership_v1::peer_session_service_server::PeerSessionServiceServer<grpc::ServedMemberships> {
    membership_v1::peer_session_service_server::PeerSessionServiceServer::new(memberships)
        .max_decoding_message_size(peer::MAX_MESSAGE_BYTES)
}

/// The gRPC services of the Operations API, for a composition that serves them on their own.
pub fn grpc_routes(
    api: Arc<HostApi>,
    memberships: Option<Arc<MembershipsApi>>,
    disclosure: Disclosure,
    pool: Blocking,
) -> Routes {
    let mut routes = GrpcServices::default();
    let served = Served::new(api, disclosure, pool);
    let memberships =
        memberships.map(|memberships| grpc::ServedMemberships::new(served.clone(), memberships));
    routes.add_service(v1::identity_service_server::IdentityServiceServer::new(
        served.clone(),
    ));
    routes.add_service(v1::key_service_server::KeyServiceServer::new(
        served.clone(),
    ));
    if let Some(memberships) = memberships {
        routes.add_service(
            membership_v1::membership_service_server::MembershipServiceServer::new(
                memberships.clone(),
            ),
        );
        routes.add_service(peer_sessions(memberships.clone()));
        routes
            .add_service(membership_v1::grant_service_server::GrantServiceServer::new(memberships));
    }
    routes.add_service(stream_v1::stream_service_server::StreamServiceServer::new(
        served.clone(),
    ));
    routes.add_service(v1::evidence_service_server::EvidenceServiceServer::new(
        served.clone(),
    ));
    routes.add_service(v1::operations_service_server::OperationsServiceServer::new(
        served,
    ));
    routes.routes()
}
