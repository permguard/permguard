#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane (`req1-iam-community.md` Authority Plane): it turns a credential into a
//! token, and is the only one that signs tokens. An Identity Source says who the caller is, the
//! permissions attached to the identity its credential proves say what the caller may do, and the
//! token carries them; it issues the access tokens, publishes the keys that verify them and the
//! lists that revoke them. Every other Plane, and every Host, verifies a token by itself, with
//! no call to this plane on the request path.
//!
//! | Concept              | Module                   | Port                              |
//! | -------------------- | ------------------------ | --------------------------------- |
//! | Identity Source      | [`identity_sources`]     | [`ports::IdentitySourceRegistry`] |
//! | Identity             | [`identities`]           | [`ports::IdentityDirectory`]      |
//! | Permission           | [`permissions`]          | [`ports::PermissionCatalog`]      |
//! | The store, version 1 | [`layout`], [`database`] | the local backend of each port    |
//!
//! Enterprise composes it with its own tenant directory, permission policy and admission, and an
//! Authority Plane of another product with backends and Identity Source kinds of its own
//! ([`ports::Backends`]), never another kind of token.
//!
//! This package is the Plane's domain: it serves nothing and listens nowhere. Its routes over HTTP
//! and gRPC, its module for the composition and its binary are `permguard-authority-plane-server`'s
//! (the crate boundaries refactoring, RD-1).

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
pub mod layout;
pub mod listener;
pub mod marks;
pub mod permissions;
pub mod plane;
pub mod ports;
pub mod replay;
pub mod revocations;
pub mod security;
pub mod state;
pub mod subject;
pub mod successions;
pub mod tenants;
pub mod tokens;

pub use plane::{Composition, issuer_of};

/// The Plane's id, as configuration spells it.
pub const PLANE: &str = "authority";
/// The component name its logs and metrics carry.
pub const COMPONENT: &str = "authority-plane";

/// The tenant named by an Account ID the tests use beside `platform`.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used)]
pub(crate) fn test_account() -> permguard_core::identifier::Tenant {
    permguard_core::identifier::Tenant::parse("1048293746102938").expect("an Account ID")
}

/// The tests' tenant directory: `platform`, as Community's, and every Account ID active, admitting
/// the type `application` alone, as an Enterprise directory holds them.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TestTenants;

#[cfg(test)]
impl permguard_core::extension::TenantDirectory for TestTenants {
    fn tenant(
        &self,
        tenant: permguard_core::identifier::Tenant,
    ) -> Option<permguard_core::extension::TenantEntry> {
        use permguard_core::extension::{FixedTenants, TenantEntry, TenantState};
        match tenant {
            permguard_core::identifier::Tenant::Platform => FixedTenants.tenant(tenant),
            permguard_core::identifier::Tenant::Account(_) => Some(TenantEntry {
                state: TenantState::Active,
                types: TenantEntry::ACCOUNT_TYPES,
            }),
        }
    }
}
