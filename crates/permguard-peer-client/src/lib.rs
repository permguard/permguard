// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a program speaks to a Permguard peer, whatever it then asks.
//!
//! A server speaks to other servers, its Authority Plane first, and so does a client: both dial an
//! address, prove who answers, show a credential, and carry a token bound to it. That is here, once,
//! so a server links it without the surfaces of `permguard-client`, which is built on it:
//!
//! | Module                          | What it holds                                                              |
//! | ------------------------------- | -------------------------------------------------------------------------- |
//! | [`endpoint`], [`transport`]     | where a peer is: one URL, whose scheme names the transport                 |
//! | [`tls`]                         | what it takes to trust it, and how it is proved to be who it should        |
//! | [`credentials`], `workload_api` | what a connection shows: a certificate and its key, wherever they are held |
//! | [`dpop`]                        | the proofs a request carries of the credential's key                       |
//! | `http`, `rest`                  | the REST transport, and an answer read as its payload or its refusal       |
//! | `grpc`                          | the gRPC transport                                                         |
//! | `resolve`                       | the addresses an asynchronous connection is opened to                      |
//! | `authority`, `token_source`     | the token asked of the Authority Plane, and kept while it is good          |
//! | [`failure`], [`narrate`]        | what a call that failed says, and how each exchange is told                |
//! | [`encode`]                      | a caller's own string put into a URL                                       |
//!
//! Authentication is one rule for every consumer (`req1-iam-community.md` SDKs, Token profiles):
//! a token given is sent as it is; a client with its own credential gets its tokens itself, for
//! the one destination it names, of the profile the listener's handshake tells, bound to its
//! certificate toward mTLS and to its key, with a DPoP proof, toward TLS.
//!
//! What must not enter: a surface of a Plane, which is `permguard-client`'s; the contract of any
//! Plane but the token exchange's; the Host, whose peers `permguard-outbound` reaches through this;
//! a policy language.

#![forbid(unsafe_code)]
#![deny(clippy::all)]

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

#[cfg(all(feature = "authority", not(any(feature = "http", feature = "grpc"))))]
compile_error!(
    "permguard-peer-client: `authority` is selected and no transport; select `http`, `grpc` or both"
);

#[cfg(feature = "authority")]
pub mod authority;
pub mod credentials;
pub mod dpop;
pub mod encode;
pub mod endpoint;
pub mod failure;
#[cfg(feature = "grpc")]
pub mod grpc;
#[cfg(feature = "http")]
pub mod http;
pub mod narrate;
#[cfg(feature = "resolve")]
pub mod resolve;
#[cfg(feature = "http")]
pub mod rest;
pub mod tls;
#[cfg(feature = "authority")]
pub mod token_source;
pub mod transport;
#[cfg(feature = "grpc")]
pub mod workload_api;

pub use endpoint::Endpoint;
pub use narrate::Narrator;
pub use tls::TlsOptions;
