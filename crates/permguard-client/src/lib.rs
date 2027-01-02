#![forbid(unsafe_code)]
#![deny(clippy::all)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client of Permguard: what a program asks of its servers for a user, the command line and
//! Permguard Admin first.
//!
//! A surface is a facade with one answer over either transport, the scheme of the URL choosing it.
//! Each is a feature, and brings its own Plane's contract and no other's, so a program that asks for
//! decisions links nothing of the ledgers:
//!
//! | Feature               | Module                           | Asks                                                  |
//! | --------------------- | -------------------------------- | ----------------------------------------------------- |
//! | `catalog`             | `catalog`                        | the Control Plane, for its zones and ledgers          |
//! | `notp`                | `connect`, `remote_http`, `pull` | the Control Plane, for a ledger and its proofs        |
//! | `decisions`, `events` | `decisions`, `events`            | the Control Plane, for the evidence members shipped   |
//! | `pdp`                 | `pdp`, `attestation`             | the Data Plane, for a decision, and proves it         |
//! | `temporal`            | `temporal`                       | the Data Plane, for one against a history             |
//! | `authority`           | `authority`                      | the Authority Plane: tokens, identities, permissions  |
//! | `audit`, `inventory`  | `audit`, `inventory`             | the Audit and the Inventory Plane, for their reads    |
//! | `host`                | `host`                           | any Host, for its Operations API                      |
//! | any but `host`        | `documents`                      | the Plane of that surface, for what it says of itself |
//! | `http`, `grpc`        | `http`, `grpc`                   | the transports, one of them at least                  |
//!
//! How a server is reached, proved and shown a credential is `permguard-peer-client`'s.
//!
//! **Pull only, on purpose.** The push verbs are on the wire and anybody may
//! call them, but the logic here builds a *mirror*: it learns the last
//! commit, fetches what it lacks, proves the closure and the signature, and
//! moves a checkpoint. Nothing here knows about source files, a manifest or
//! a workspace — that is the CLI's authoring layer, one level up.
//!
//! What must not enter: a policy language's engine, since a request needs none; a contract under a
//! feature of another Plane; the Host, outside `host`; what a Host asks of other servers, which is
//! `permguard-outbound`'s.

// A surface is called over a transport: a build that selects one and neither transport is an
// invalid profile, refused here rather than left to answer every URL with a refusal.
#[cfg(all(
    any(
        feature = "control",
        feature = "data",
        feature = "authority",
        feature = "host"
    ),
    not(any(feature = "http", feature = "grpc"))
))]
compile_error!(
    "permguard-client: a surface is selected and no transport; select `http`, `grpc` or both"
);

// The transports.
#[cfg(feature = "grpc")]
pub mod grpc;
/// REST: the connection the calls of `catalog` are made on.
#[cfg(feature = "http")]
pub mod http {
    pub use permguard_peer_client::http::Client;
}

// The generated contracts the gRPC transport speaks, each with the surfaces that name it.
#[cfg(all(feature = "grpc", feature = "authority"))]
pub mod authority_v1;
#[cfg(all(feature = "grpc", feature = "host"))]
pub mod host_v1;
#[cfg(all(feature = "grpc", feature = "host"))]
pub mod membership_v1;
#[cfg(all(feature = "grpc", feature = "data"))]
pub mod pdp_v1;
#[cfg(all(feature = "grpc", feature = "host"))]
pub mod stream_v1;
#[cfg(all(feature = "grpc", feature = "control"))]
pub mod v1;

// The surfaces.
#[cfg(feature = "pdp")]
pub mod attestation;
#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "authority")]
pub mod authority;
#[cfg(feature = "catalog")]
pub mod catalog;
#[cfg(feature = "notp")]
pub mod connect;
#[cfg(feature = "decisions")]
pub mod decisions;
#[cfg(all(feature = "decisions", feature = "grpc"))]
pub mod decisions_grpc;
#[cfg(any(
    feature = "control",
    feature = "data",
    feature = "authority",
    feature = "audit",
    feature = "inventory"
))]
pub mod documents;
#[cfg(feature = "events")]
pub mod events;
#[cfg(all(feature = "events", feature = "grpc"))]
pub mod events_grpc;
#[cfg(feature = "host")]
pub mod host;
#[cfg(all(feature = "host", feature = "grpc"))]
mod host_proto;
#[cfg(feature = "inventory")]
pub mod inventory;
#[cfg(feature = "pdp")]
pub mod pdp;
#[cfg(all(feature = "notp", feature = "http"))]
pub mod remote_http;
#[cfg(feature = "temporal")]
pub mod temporal;

// What the signatures of the surfaces name of `permguard-peer-client`: where a server is, what it
// takes to trust it, who is told of each exchange, and what a call that failed says. `http` and
// `grpc` name the connection some of them take, and `authority` shows the token exchange, which is
// part of that surface. Nothing else of it is reachable from here: what builds a credential, a
// token's source or a proof names that crate.
pub use permguard_peer_client::{Endpoint, Narrator, TlsOptions, failure::Failure};

// The verified local mirror is `permguard-mirror`'s; its modules stay reachable from here, where the
// command line and Permguard Admin already name them.
#[cfg(feature = "notp")]
pub use permguard_mirror::{anchored, checkpoint, objects, pull, remote, store, verify};

#[cfg(feature = "notp")]
pub use connect::AnyRemote;
#[cfg(feature = "notp")]
pub use permguard_mirror::{FsStore, RefAnswer, Remote, Store};
