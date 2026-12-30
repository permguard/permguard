// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Permguard ID (`req2-permguard-ids.md`): the one place that builds, parses and splits a
//! `permguard://` identifier, a prefix of identifiers and a name, and maps an identifier to its
//! SPIFFE ID and back.
//!
//! ```text
//! permguard://{org}/{partition}/{region}/{tenant}/{kind}                      a singleton
//! permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}               an instance
//! permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id}
//! ```
//!
//! Every position is fixed: the tenant is always the fourth segment, the kind the fifth, and an
//! object kind the seventh, only under `identity-pool/{pool}`. A kind is a singleton, one per
//! partition and never named, or an instance, always named; there is no third rule. A name, a pool
//! and an object's id are a [`Name`]: a UUID v7, or a name an operator chose.
//!
//! | Type                  | What it is                                                                 |
//! | --------------------- | -------------------------------------------------------------------------- |
//! | [`PermguardId`]       | an identifier: a Plane, a Host, an identity pool, or an object of a pool   |
//! | [`PermguardIdPrefix`] | whole segments ending with `/`, covering every identifier strictly below   |
//! | [`Scope`]             | `{org}/{partition}/{region}`: where a resource was created                 |
//! | [`Tenant`]            | `platform` or an [`AccountId`]: always the fourth segment                  |
//! | [`Kind`]              | the fifth segment, with its [`Naming`]                                      |
//! | [`ObjectKind`]        | the seventh segment, what an identity pool holds                           |
//! | [`Name`]              | a `{name}`, `{pool}` or `{id}`: a UUID v7 or a chosen name                  |
//! | [`Uuid`]              | a UUID in its one spelling: what every id below is, and what mints it      |
//! | [`HostId`]            | a Host's id, written in two named spellings                                |
//! | [`ZoneId`]            | a zone's id                                                                |
//! | [`LedgerId`]          | a ledger's id                                                              |
//! | [`read_hex`]          | an id with no type of its own, 32 hexadecimal digits in either case        |
//! | [`ParseError`]        | a refusal, always `invalid_argument`, with its [`Reason`]                  |
//!
//! Every type is valid by construction: its fields are private and every constructor checks what the
//! parser checks. A text has one spelling: any other is refused, never normalised, so every check
//! runs on these types and never on a string. The whole grammar is parsed, Enterprise's kinds and
//! object kinds included; which of them a product serves is the product's ([`ObjectKind::COMMUNITY`]).
//!
//! The crate depends on serde alone, so that every product that reads a Permguard ID, Admin and the
//! Enterprise repositories included, depends on it and nothing more (D-022).

#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]

mod error;
mod grammar;
pub mod host_id;
mod id;
mod ids;
mod name;
mod parts;
mod prefix;
mod scope;
mod text;

pub use error::{Expected, INVALID_ARGUMENT, ParseError, Reason};
pub use id::PermguardId;
pub use ids::{HostId, LedgerId, ZoneId};
pub use name::Name;
pub use parts::{
    AccountId, Kind, Naming, ObjectKind, Org, Partition, Segment, Tenant, Uuid, read_hex,
};
pub use prefix::PermguardIdPrefix;
pub use scope::Scope;

/// The scheme every Permguard ID starts with, in lower case.
pub const SCHEME: &str = "permguard://";

/// Whether `text` is written in the Permguard ID's scheme: what a caller asks to tell an identifier
/// from another kind of name before it parses it, a URI SAN among a certificate's, a reference
/// from an address. It says nothing of the rest: only [`PermguardId::parse`] does.
pub fn has_scheme(text: &str) -> bool {
    text.starts_with(SCHEME)
}

/// The scheme of the SPIFFE ID a Permguard ID maps to.
pub const SPIFFE_SCHEME: &str = "spiffe://";

/// The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.
pub const MAX_BYTES: usize = 2048;

/// The segment that opens what a Plane holds of a tenant, in a reference below the Plane's
/// identifier: never a name.
pub const TENANTS: &str = "tenants";

#[cfg(test)]
mod tests;
