// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's two APIs (`req1-iam-community.md` APIs): what the Host itself answers, over the one
//! facade `permguard_host::api::HostApi`, and beside it what the Planes bring ([`HostSurface`]). The
//! handlers here decode, hand the actor the boundary decided to the facade, and map its answer onto
//! the wire; nothing is decided in this module.
//!
//! | API            | Listener                                  | What the Host answers on it                                                            |
//! | -------------- | ----------------------------------------- | -------------------------------------------------------------------------------------- |
//! | Operations API | `admin`, `5444`: [`OperationsApiService`] | REST under `/host/v1` and `permguard.host.v1`, for operators                           |
//! | Peer API       | `peer`, `5445`: [`PeerApiService`]        | its identity; the registrations, the trails shipped and the reports another Host sends |
//!
//! The Operations API is the `admin` section of the configuration: `admin.addr` and `admin.tls`
//! (owner decision, 2026-10-06). TLS is required and mutual TLS with it, `client_auth:
//! credential`, except on a loopback bind under `development_mode`; every route authorizes with
//! the caller's access token, or the recovery principal. The Peer API is `peer.addr`: one listener
//! for every space of the Host, each space's credential picked by the server name its caller
//! asks, a token's `aud` held to that space.

pub mod grpc;
pub mod http;
pub mod peer_service;
mod served;
pub mod service;
mod surface;

/// The generated server half of `permguard.host.v1`.
#[allow(clippy::all, missing_docs)]
pub mod v1 {
    pub use permguard_contracts::host::v1::*;
}

use crate::plane::{GrpcServices, Routes};

pub use peer_service::PeerApiService;
pub use served::Served;
pub use surface::{HostSurface, HostSurfaces};

/// The largest message `SharedPlaneService` reads: a batch or a report of 1 MiB, base64url in
/// REST and raw here, with room for its framing.
const SHARED_PLANE_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
pub use service::OperationsApiService;

/// The `component` every record of the Operations API's listener carries.
pub const COMPONENT: &str = "operations-api";
/// The `component` every record of the Peer API's listener carries.
pub const PEER_COMPONENT: &str = "peer-api";

/// What the Host itself answers on the Operations API, both transports on one router: the REST
/// routes and the gRPC services, the path nothing serves answered as the protocol's own "no such
/// thing". What the Planes bring is served beside it ([`HostSurface::operations`]).
///
/// The blocking calls run in the pool of `served`, the Operations API's store pool in a server
/// ([`permguard_host::blocking::Store::OperationsApi`]).
pub fn routes(served: &Served) -> Routes {
    crate::plane::shared_port(http::routes(served), grpc_routes(served))
}

/// What the Host itself answers on the Peer API (`req1-iam-community.md` APIs): the Host identity's
/// document, which a peer reads to know whom a connection proves, Key registration at a Plane of
/// this Host that takes it, `RegistrationService` and its REST routes, and `audit.ship` and
/// `inventory.report`, `SharedPlaneService` and its REST routes, each call under the token of its
/// caller; every other method of these services is the Operations API's, `UNIMPLEMENTED` here. What
/// the Planes bring is served beside it ([`HostSurface::peer`]).
///
/// The blocking calls run in the pool of `served`, the Peer API's store pool in a server
/// ([`permguard_host::blocking::Store::PeerApi`]), and each is recorded as that API's
/// ([`Served::on_the_peer_api`]).
pub fn peer_routes(served: &Served) -> Routes {
    let mut routes = GrpcServices::default();
    let peer_served = served.clone().on_the_peer_api();
    routes.add_service(v1::identity_service_server::IdentityServiceServer::new(
        peer_served.clone(),
    ));
    routes.add_service(
        v1::registration_service_server::RegistrationServiceServer::new(peer_served.clone()),
    );
    routes.add_service(
        v1::shared_plane_service_server::SharedPlaneServiceServer::new(peer_served.clone())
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
    let served = [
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
    let grpc = routes.routes().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let answered = served.iter().any(|path| request.uri().path() == path);
            async move {
                if answered {
                    return next.run(request).await;
                }
                tonic::Status::unimplemented(
                    "the Peer API does not serve this method: operators use the Operations API, \
                     `admin.addr`",
                )
                .into_http()
            }
        },
    ));
    crate::plane::shared_port(http::peer_routes(&peer_served), grpc)
}

/// The gRPC services of the Operations API, for a composition that serves them on their own.
pub fn grpc_routes(served: &Served) -> Routes {
    let mut routes = GrpcServices::default();
    routes.add_service(v1::identity_service_server::IdentityServiceServer::new(
        served.clone(),
    ));
    routes.add_service(v1::key_service_server::KeyServiceServer::new(
        served.clone(),
    ));
    routes.add_service(v1::evidence_service_server::EvidenceServiceServer::new(
        served.clone(),
    ));
    routes.add_service(v1::operations_service_server::OperationsServiceServer::new(
        served.clone(),
    ));
    routes.routes()
}
