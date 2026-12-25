// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Permguard IDs, as every crate of the workspace reads them: the crate `permguard-id`, re-exported
//! whole, and what only a Community Plane adds to it.
//!
//! | Here                         | What                                                                       |
//! | ---------------------------- | -------------------------------------------------------------------------- |
//! | `permguard_id::*`            | [`PermguardId`], [`PermguardIdPrefix`], [`Name`], [`Scope`], the parts     |
//! | [`Reference`]                | what a Plane holds, named below its identifier                             |
//! | [`TenantType`]               | how far a principal reaches: its record's, never read from an identifier   |
//! | [`administration_principal`] | whether a caller is a principal of type `administration`                   |
//! | [`named_tenant`]             | the tenant a call names beside its zone, refused as an [`crate::ApiError`] |
//! | [`community_serves`]         | the one check of an object kind at every Community boundary (D-021)        |
//!
//! Every refusal is [`crate::codes::common::INVALID_ARGUMENT`].

mod reference;

use std::fmt;

pub use permguard_id::*;
pub use reference::Reference;

/// How far a principal reaches: its identity record's, never read from an identifier, and the
/// member `type` of the claim `permguard_tenant`. Not a permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TenantType {
    Administration,
    Application,
}

impl TenantType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Administration => "administration",
            Self::Application => "application",
        }
    }
}

impl fmt::Display for TenantType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a caller is a principal of type `administration` (`req1-iam-community.md` Tenants, A
/// principal of the type): an `identity` or a `workload` whose record's type is `administration`.
/// An application of type `administration`, the platform's, is never one, nor a Host or a Plane,
/// which carry no type. What a fence's reads of a `suspended` tenant, and every other check that
/// asks for such a principal, read.
pub fn administration_principal(
    tenant_type: Option<TenantType>,
    object_kind: Option<ObjectKind>,
) -> bool {
    tenant_type == Some(TenantType::Administration)
        && object_kind.is_some_and(ObjectKind::is_principal)
}

/// The tenant a call names beside its zone: its canonical form, `platform` when it names none or
/// an empty one (`req1-iam-community.md` Tenants). Anything else than `platform` or an Account ID,
/// a principal's type such as `administration` among them, is refused `invalid_argument`, before
/// anything is authorized.
pub fn named_tenant(named: Option<&str>) -> Result<Tenant, crate::ApiError> {
    match named.filter(|named| !named.is_empty()) {
        None => Ok(Tenant::Platform),
        Some(named) => Tenant::parse(named).ok_or_else(|| {
            crate::ApiError::new(
                crate::ErrorClass::Validation,
                crate::codes::common::INVALID_ARGUMENT,
                format!("`{named}` is not a tenant: {}", Tenant::form()),
            )
        }),
    }
}

/// The one check every Community boundary that creates, admits or resolves an object of an identity
/// pool runs on its object kind, before any store is read (`req1-iam-community.md` Canonical form,
/// D-021 of iteration 3): `identity`, `workload`, `application` and `identity-source` pass, as
/// does what names no object kind, a Plane, a Host, a pool or a prefix above the object kinds.
/// Any other object kind parses, since the grammar is Enterprise's too, but Community serves
/// nothing of it: refused `invalid_argument`, naming it.
pub fn community_serves(object_kind: Option<ObjectKind>) -> Result<(), crate::ApiError> {
    match object_kind {
        Some(object_kind) if !object_kind.is_served_by_community() => Err(crate::ApiError::new(
            crate::ErrorClass::Validation,
            crate::codes::common::INVALID_ARGUMENT,
            format!(
                "`{object_kind}` is an object kind Community does not serve: {}",
                ObjectKind::COMMUNITY
                    .iter()
                    .map(|served| format!("`{served}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
