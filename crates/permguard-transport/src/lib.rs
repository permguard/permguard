// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One listener for every Permguard surface.
//!
//! The public surface, the administrative surface and telemetry all end up serving an `axum::Router`
//! — gRPC included, because `tonic` can hand its routes over as one. So the part that is easy to get
//! wrong is written once, here, instead of three times: binding, TLS, mutual TLS, re-reading
//! material that changed, and a shutdown that lets connections in flight finish.
//!
//! # Binding happens before serving
//!
//! The listener is bound synchronously, before any task is spawned. A port that is already taken is
//! then a failure to *start*, reported by the service that could not start — not something a client
//! discovers later by failing to connect.
//!
//! # What TLS means here (`req1-iam-community.md` Transport)
//!
//! * a certificate and key make the listener authenticate **itself**;
//! * `client_auth: credential` makes it demand a certificate **back** and the proof of its key in
//!   a full handshake, its dates checked and no authority: a client that presents none never
//!   reaches the application at all, and no session is resumed;
//! * the Authority Plane's own listener asks for a certificate without requiring one, verified
//!   against the anchors of its `x509` Identity Sources now ([`Listener::client_trust`]);
//! * the protocol floor defaults to 1.3, and 1.2 has to be asked for by name;
//! * the suites and key-exchange groups are the ones [`provider`] names, never a provider's default.
//!
//! # Which key the client proved
//!
//! A handshake knows exactly which certificate's key was proved; a request handler, by default,
//! does not. Every connection here carries it into each request as an
//! [`Arc<PeerIdentity>`](permguard_core::PeerIdentity) extension, beside the connection's
//! [`ListenerProfile`](permguard_core::authz::ListenerProfile): what a token's `cnf` is checked
//! against. Who the caller is, and what it may do, is in its token.

#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]

mod actor;
mod admission;
mod client;
mod credentials;
mod digest;
mod drain;
mod gate;
mod guard;
mod idempotency;
mod identity;
mod inflight;
mod material;
mod measure;
mod reload;
mod request;
mod serve;
mod shed;
mod surface;

pub use actor::{ActorLayer, ActorOf, actor_of};
pub use admission::{AdmissionLayer, AdmittedRoute, OpenedRoute, Requirement, covers};
pub use credentials::{Credentials, Served, ServedCredential, ServedKey, ShownSpace, SvidRead};
pub use digest::digest;
pub use gate::unserved;
pub use guard::LimitedAcceptor;
pub use idempotency::{Idempotent, idempotency_in, idempotency_of};
pub use identity::{
    EXPORTER_LABEL, ListenerUrl, PeerAcceptor, PeerAddress, WithPeer, channel_binding, fingerprint,
    identity_of,
};
pub use material::{HeldKey, load_certificates, load_key, server_config};
pub use measure::{ACCEPTED, CERTIFICATE_EXPIRY, CONNECTIONS, LATENCY, REFUSED, REQUESTS};
pub use permguard_tls::{CIPHER_SUITES, provider};
pub use reload::{Reloaded, reload_all};
pub use request::RequestId;
pub(crate) use shed::shed;
pub use surface::{Listener, Surface, bound_body};
