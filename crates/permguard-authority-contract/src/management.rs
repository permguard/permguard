// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The documents of the management level (`req1-iam-community.md` Manage identities and
//! permissions, Register the CA as an Identity Source): what an Authority Plane answers under
//! `/authority/v1`, over REST and gRPC alike, and what a client sends it. One definition, which
//! the Authority Plane writes and a client reads.
//!
//! | Module               | What it holds                                                          |
//! | -------------------- | ---------------------------------------------------------------------- |
//! | `identity_sources`   | Identity Sources, their JWKS and their fetches, and the file of them   |
//! | `identities`         | identities, their assignments, and the file of them                    |
//! | `permissions`        | the permission catalogue as listed, and each permission's holders      |
//! | `tokens`             | the tokens issued, and their revocation                                |
//! | `plans`              | the changes `operations.dual_control` holds                            |
//!
//! An answer is read with the members this build does not know left out, so a newer Authority
//! Plane is still read; the file of identities refuses them, because a member dropped there would
//! be a change its author asked for and never got.

mod identities;
mod identity_sources;
mod permissions;
mod plans;
mod tokens;

pub use identities::*;
pub use identity_sources::*;
pub use permissions::*;
pub use plans::*;
pub use tokens::*;

use serde::{Deserialize, Serialize};

/// The tenant a list names to list every tenant the caller manages: never a tenant's name.
pub const EVERY_TENANT: &str = "-";

/// The most bytes the items of one page of a list take, as JSON writes them. A page ends before the
/// item that would pass it and never holds none, so it may hold fewer than asked: the next one goes
/// on from there. A client reads an answer of this and of what surrounds the items, over either
/// transport.
pub const MAX_PAGE_BYTES: u64 = 32 * 1024 * 1024;

/// The most bytes a client reads in one answer of a management API, over either transport: the
/// largest page, and as much again for what surrounds its items. An `export` past it is refused.
pub const MAX_ANSWER_BYTES: u64 = 2 * MAX_PAGE_BYTES;

/// What every change of a management API answers (Management APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    /// `committed`, or `dry_run`.
    pub state: String,
    /// The owner's revision the change left; the one held, for a dry run.
    pub revision: u64,
    pub tokens_revoked: u64,
    /// `bounded`: no Plane acknowledges a source.
    pub propagation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}
