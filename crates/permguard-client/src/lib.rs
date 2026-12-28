#![forbid(unsafe_code)]
#![deny(clippy::all)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client side of a Permguard control plane, for everything that is not
//! the plane itself: the CLI today, the data plane's mirror next.
//!
//! | Layer | What it is |
//! | --- | --- |
//! | [`endpoint`], [`tls`] | where a server is and what it takes to trust it — one URL, and the scheme decides the transport |
//! | [`http`], [`grpc`] | the two transports, behaving identically: same framing, same negotiated compression, same discovery check, same error taxonomy |
//! | [`remote`], [`catalog`] | what can be asked: the six NOTP verbs, and the zone/ledger catalog |
//! | [`host`] | the Operations API over REST and gRPC: status and identity today (TC-1) |
//! | [`credentials`], [`dpop`], `token_source` | what a connection shows and a request carries: the client's credential, its key's DPoP proofs, and the tokens it gets per destination and listener profile |
//! | `registration` | a Host's Key registration at the Control Plane a space follows, on its Peer API, its server proved under the published Identity Sources |
//! | [`store`], [`objects`], [`checkpoint`] | where the local half lives, and what it holds |
//! | [`verify`], [`pull`] | the proof discipline, and the fetch cycle that respects it |
//!
//! **Pull only, on purpose.** The push verbs are on the wire and anybody may
//! call them, but the logic here builds a *mirror*: it learns the last
//! commit, fetches what it lacks, proves the closure and the signature, and
//! moves a checkpoint. Nothing here knows about source files, a manifest or
//! a workspace — that is the CLI's authoring layer, one level up.
//!
//! Authentication is one rule for every consumer (`req1-iam-community.md` SDKs, Token profiles):
//! a token given is sent as it is; a client with its own credential gets its tokens itself, for
//! the one destination it names, of the profile the listener's handshake tells, bound to its
//! certificate toward mTLS and to its key, with a DPoP proof, toward TLS.

/// The most bytes this crate will accept in one answer, on either transport.
///
/// A client that reads whatever the socket delivers hands the server a lever
/// over its memory — and "the server" includes a compromised one, which is
/// exactly the peer the verification downstream exists for. The number is
/// generous next to everything these protocols carry (NOTP batches default to
/// 8 MiB, decision pages to 1000 records) and exists to bound a lie, not to
/// tune a transfer.
pub const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// The most bytes a Host's own background exchanges take in one answer (req5 P3): its revocations
/// watch at the Authority Plane, its registrations, reports and audit shipping at its coordinators
/// and shared Planes. Each carries a challenge, an acknowledgement or a page of revocations, far
/// below it, so a peer that answers more is lying and costs the Host nothing more.
pub const MAX_BACKGROUND_RESPONSE_BYTES: u64 = 1024 * 1024;

// A surface is called over a transport: a build that selects one and neither transport is an
// invalid profile, refused here rather than left to answer every URL with a refusal.
#[cfg(all(
    any(
        feature = "catalog",
        feature = "notp",
        feature = "decisions",
        feature = "events",
        feature = "pdp",
        feature = "temporal",
        feature = "host",
        feature = "authority",
        feature = "documents"
    ),
    not(any(feature = "http", feature = "grpc"))
))]
compile_error!(
    "permguard-client: a surface is selected and no transport; select `http`, `grpc` or both"
);

pub mod credentials;
pub mod dpop;
pub mod encode;
pub mod endpoint;
pub mod failure;
pub mod narrate;
pub mod tls;
pub mod transport;

// The transports.
#[cfg(feature = "grpc")]
pub mod grpc;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "http")]
pub(crate) mod rest;
// The names an asynchronous connection resolves.
#[cfg(any(feature = "grpc", feature = "authority-refresh"))]
mod resolve;

// The generated contracts the gRPC transport speaks, where the surfaces name them.
#[cfg(all(
    feature = "grpc",
    any(
        feature = "authority",
        feature = "documents",
        feature = "authority-refresh"
    )
))]
pub mod authority_v1;
#[cfg(all(feature = "grpc", any(feature = "host", feature = "peer")))]
pub mod host_v1;
#[cfg(feature = "grpc")]
pub mod pdp_v1;
#[cfg(feature = "grpc")]
pub mod v1;

// The surfaces.
#[cfg(feature = "pdp")]
pub mod attestation;
#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "authority")]
pub mod authority;
#[cfg(feature = "authority-refresh")]
pub mod authority_refresh;
#[cfg(feature = "catalog")]
pub mod catalog;
#[cfg(feature = "notp")]
pub mod connect;
#[cfg(feature = "decisions")]
pub mod decisions;
#[cfg(all(feature = "decisions", feature = "grpc"))]
pub mod decisions_grpc;
#[cfg(feature = "documents")]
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
#[cfg(feature = "peer")]
pub mod peer;
#[cfg(all(feature = "authority", feature = "http"))]
pub mod registration;
#[cfg(all(feature = "notp", feature = "http"))]
pub mod remote_http;
#[cfg(all(feature = "authority", feature = "http"))]
pub mod shared_planes;
#[cfg(feature = "temporal")]
pub mod temporal;
#[cfg(feature = "authority")]
pub mod token_source;
#[cfg(feature = "grpc")]
pub mod workload_api;

// The verified local mirror is `permguard-mirror`'s; its modules stay reachable from here, where the
// command line and Permguard Admin already name them.
pub use permguard_mirror::{anchored, checkpoint, objects, pull, remote, store, verify};

#[cfg(feature = "notp")]
pub use connect::AnyRemote;
pub use endpoint::Endpoint;
pub use narrate::Narrator;
pub use permguard_mirror::{FsStore, RefAnswer, Remote, Store};
pub use tls::TlsOptions;
