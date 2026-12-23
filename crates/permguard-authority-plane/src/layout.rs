// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's store at version 1 (`req1-iam-community.md` Configuration and runtime
//! state, Files on the volume, Tenants on the volume): the same names on every backend.
//!
//! ```text
//! host/layout/authority/MANIFEST                  the layout, at version 1
//! spaces/<plane_id>/data/lists/                   the space's own state: the status lists
//! spaces/<plane_id>/data/trust/                   the published document, revocations, plans
//! spaces/<plane_id>/data/tenants/<tenant>/
//!     identity-sources/                           the tenant's Identity Sources
//!     identities/                                 its identities
//!     credentials/                                its service accounts' credentials
//!     assignments/                                the permissions attached to its identities
//!     tokens/                                     the tokens issued to its identities
//! ```
//!
//! | Backend    | Version 1                                                                                                 |
//! | ---------- | --------------------------------------------------------------------------------------------------------- |
//! | A volume   | the tree above, and the manifest through the Host's `storage::layout`                                     |
//! | S3         | the same names under `…/<plane_id>/tenants/<tenant>/`; the manifest read before any object                |
//! | PostgreSQL | migration `0001` ([`crate::database`]), the tables of [`tables`]; the manifest in the Host's shared state |
//!
//! The Authority Plane serves a store only when it holds this layout, or nothing of the Authority
//! Plane at all, in which case its first start writes the manifest before anything else; any other
//! store is refused at start and never read (SEC-055).

/// The subsystem the layout manifest names, `host/layout/authority/MANIFEST`.
pub const SUBSYSTEM: &str = "authority";
/// The layout this build lays out and reads.
pub const VERSION: u16 = 1;

/// The space's status lists, below `spaces/<plane_id>/data/`.
pub const LISTS: &str = "lists";
/// The space's published document, revocations, plans and successions, below
/// `spaces/<plane_id>/data/`.
pub const TRUST: &str = "trust";
/// One directory a tenant, below `spaces/<plane_id>/data/`.
pub const TENANTS: &str = "tenants";

/// A tenant's Identity Sources, below `data/tenants/<tenant>/`.
pub const IDENTITY_SOURCES: &str = "identity-sources";
/// A tenant's identities, below `data/tenants/<tenant>/`.
pub const IDENTITIES: &str = "identities";
/// A tenant's credentials, below `data/tenants/<tenant>/`.
pub const CREDENTIALS: &str = "credentials";
/// A tenant's assignments, below `data/tenants/<tenant>/`.
pub const ASSIGNMENTS: &str = "assignments";
/// A tenant's tokens, below `data/tenants/<tenant>/`.
pub const TOKENS: &str = "tokens";

/// The tables of migration `0001` that hold each tenant's data, `tenant` beside `plane_id` in the
/// key of every row.
pub mod tables {
    pub const IDENTITY_SOURCES: &str = "permguard_authority_identity_sources";
    pub const IDENTITIES: &str = "permguard_authority_identities";
    pub const CREDENTIALS: &str = "permguard_authority_credentials";
    pub const ASSIGNMENTS: &str = "permguard_authority_assignments";
    pub const TOKENS: &str = "permguard_authority_tokens";
}
