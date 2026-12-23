#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane (`req1-iam-community.md` Authority Plane): it turns a credential into a
//! token, and is the only one that signs tokens. An Identity Source says who the caller is, the
//! permissions attached to the identity its credential proves say what the caller may do, and the
//! token carries them; it issues the access tokens, publishes the keys that verify them and the
//! lists that revoke them. Every other Plane, and every Host API, verifies a token by itself, with
//! no call to this plane on the request path.
//!
//! | Concept              | Module                   | Port                              |
//! | -------------------- | ------------------------ | --------------------------------- |
//! | Identity Source      | [`identity_sources`]     | [`ports::IdentitySourceRegistry`] |
//! | Identity             | [`identities`]           | [`ports::IdentityDirectory`]      |
//! | Permission           | the contract's catalogue | [`ports::PermissionCatalog`]      |
//! | The store, version 1 | [`layout`], [`database`] | the local backend of each port    |
//!
//! Enterprise composes it with its own tenant directory, permission policy and admission, and an
//! Authority Plane of another product with backends and Identity Source kinds of its own
//! ([`ports::Backends`]), never another kind of token.
//!
//! This package is the Plane's domain: it serves nothing and listens nowhere. Its routes over HTTP
//! and gRPC, its module for the composition and its binary are `permguard-authority-plane-server`'s
//! (the crate boundaries refactoring, RD-1).

pub mod access_keys;
pub mod accounts;
pub mod admin;
pub mod authorities;
pub mod authority;
#[cfg(test)]
mod bench;
pub mod bootstrap;
pub mod cbor;
pub mod completion;
pub mod database;
pub mod deletion;
pub mod development;
pub mod discovery;
pub mod fetcher;
mod handles;
pub mod identities;
pub mod identity_sources;
#[cfg(test)]
mod instances;
pub mod issuing;
pub mod key;
pub mod layout;
pub mod listener;
pub mod marks;
pub mod plane;
pub mod ports;
pub mod replay;
pub mod revocations;
pub mod rights;
pub mod security;
pub mod state;
pub mod successions;
pub mod tenants;
pub mod tokens;

pub use plane::{Composition, issuer_of};

/// The Plane's id, as configuration spells it.
pub const PLANE: &str = "authority";
/// The component name its logs and metrics carry.
pub const COMPONENT: &str = "authority-plane";
