#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The contract of an Authority Plane (`req1-iam-community.md` The contract of an Authority
//! Plane): what every Plane and client reads from it, and what an Authority Plane of another
//! product writes, Permguard's own included. Every module but [`management`] is its runtime level,
//! which every Authority Plane serves; one may leave the management level out.
//!
//! | Module          | What it is                                                                         |
//! | --------------- | ---------------------------------------------------------------------------------- |
//! | [`discovery`]   | the discovery document: the contract's version and levels, the source kinds served |
//! | [`metadata`]    | the OAuth authorization server metadata (RFC 8414)                                 |
//! | [`claims`]      | the token's claims, `permguard_crit`, and its `authorization_details` element      |
//! | [`token`]       | the token endpoint's grant and answer (RFC 6749, RFC 9396)                         |
//! | [`dpop`]        | the DPoP proof's type and algorithms (RFC 9449), and the confirmation `cnf`        |
//! | [`keys`]        | the key sets' document, with `permguard_host` and `permguard_key_sets`             |
//! | [`status`]      | the token's status list reference and the status list token's claims               |
//! | [`published`]   | the published document of the sources, the one Hosts read                          |
//! | [`revocations`] | the Hosts revoked and the keys denied, as the coordinating Planes read them        |
//! | [`paths`]       | the runtime level's routes under the Authority Plane's URL                         |
//! | [`permissions`] | the permission catalogue, `contracts/permissions.json`, embedded                   |
//! | [`management`]  | the management level: Identity Sources, identities, permissions, tokens and plans  |
//!
//! The crate depends on no crate of the Authority Plane, so a Plane, a client and an Authority
//! Plane of another product compile against it alone (ARCH-013). It holds the wire forms only:
//! what a Plane makes of them, a selector parsed or a key set verified, is that Plane's.

pub mod claims;
pub mod discovery;
pub mod dpop;
pub mod keys;
pub mod management;
pub mod metadata;
pub mod paths;
pub mod permissions;
pub mod published;
pub mod revocations;
pub mod status;
pub mod token;
