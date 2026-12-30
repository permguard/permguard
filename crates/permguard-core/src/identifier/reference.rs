// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane holds, named below its identifier.
//!
//! ```text
//! {plane identifier}/tenants/{tenant}
//! {control or data plane}/tenants/{tenant}/profile/native/zones/{zone}
//! {control plane}/tenants/{tenant}/profile/native/zones/{zone}/ledgers/{ledger}[@{ref}]
//! ```
//!
//! The Plane's identifier is a [`PermguardId`], read by `permguard-id`: the Authority Plane's
//! without a name, every other Plane's with one (D-019). `tenants` opens what the Plane holds of a
//! tenant.

use std::fmt;

use super::{
    Expected, Kind, LedgerId, ParseError, PermguardId, Reason, TENANTS, Tenant, Uuid, ZoneId,
};
use crate::catalog::{self, CatalogId, Selector};
use crate::names;

/// The one resource profile of Community: required, fixed in the code, never configured.
const NATIVE: &str = "native";

/// A tenant of a Plane, and on a Control or Data Plane a zone of it, and on a Control Plane a
/// ledger of that zone and a ref: never a [`PermguardId`], whose part it starts with.
///
/// The resource profile is checked and kept nowhere: `native` is the only one, which the canonical
/// form writes between the tenant and the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    plane: PermguardId,
    tenant: Tenant,
    zone: Option<Selector<ZoneId>>,
    ledger: Option<Selector<LedgerId>>,
    ref_name: Option<String>,
}

impl Reference {
    /// Reads a reference in its canonical form, refusing every other spelling: another profile
    /// than `native`, a zone without the profile before it and `profile/*` among them.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::Reference, text, reason);
        let (plane, below) = PermguardId::parse_leading(text, Expected::Reference)?;
        Self::below(plane, below).map_err(refused)
    }

    /// The reference whose Plane is `plane` and whose text after it is `below`, `/` first.
    fn below(plane: PermguardId, below: &str) -> Result<Self, Reason> {
        let (path, ref_name) = match below.split_once('@') {
            Some((path, ref_name)) => (path, Some(ref_name)),
            None => (below, None),
        };
        if path.ends_with('/') {
            return Err(Reason::TrailingSlash);
        }
        if !matches!(
            plane.kind(),
            Kind::AuthorityPlane
                | Kind::AuditPlane
                | Kind::InventoryPlane
                | Kind::ControlPlane
                | Kind::DataPlane
        ) {
            return Err(Reason::NotAPlane);
        }
        let path = path.strip_prefix('/').ok_or(Reason::Shape)?;
        let parts: Vec<&str> = path.split('/').collect();
        if parts.iter().any(|part| part.is_empty()) {
            return Err(Reason::EmptySegment);
        }
        let [TENANTS, tenant, after @ ..] = parts.as_slice() else {
            return Err(Reason::Shape);
        };
        let tenant = Tenant::parse(tenant).ok_or(Reason::Tenant)?;
        let holds_zones = matches!(plane.kind(), Kind::ControlPlane | Kind::DataPlane);
        let holds_ledgers = plane.kind() == Kind::ControlPlane;
        let (zone, ledger) = match after {
            [] => (None, None),
            [first, ..] if !holds_zones && *first == "profile" => {
                return Err(Reason::ProfileNotHere);
            }
            ["zones", ..] if holds_zones => return Err(Reason::ProfileRequired),
            ["profile", profile, ..] if *profile != NATIVE => return Err(Reason::ProfileOther),
            ["profile", NATIVE, "zones", zone] if holds_zones => (Some(catalog_part(zone)?), None),
            ["profile", NATIVE, "zones", zone, "ledgers", ledger] if holds_ledgers => {
                (Some(catalog_part(zone)?), Some(catalog_part(ledger)?))
            }
            _ => return Err(Reason::Shape),
        };
        let ref_name = match ref_name {
            None => None,
            Some(_) if ledger.is_none() => return Err(Reason::Shape),
            Some(ref_name) if names::is_ref_name(ref_name) => Some(ref_name.to_owned()),
            Some(_) => return Err(Reason::RefName),
        };
        Ok(Self {
            plane,
            tenant,
            zone,
            ledger,
            ref_name,
        })
    }

    /// The Plane that holds what the reference names: the token's `resource`.
    pub fn identifier(&self) -> &PermguardId {
        &self.plane
    }

    pub fn tenant(&self) -> Tenant {
        self.tenant
    }

    /// The zone, by name or id; only below a Control or Data Plane.
    pub fn zone(&self) -> Option<&Selector<ZoneId>> {
        self.zone.as_ref()
    }

    /// The ledger, by name or id; only below a Control Plane.
    pub fn ledger(&self) -> Option<&Selector<LedgerId>> {
        self.ledger.as_ref()
    }

    /// The ref after `@`, when the reference names one; only with a ledger.
    pub fn ref_name(&self) -> Option<&str> {
        self.ref_name.as_deref()
    }

    /// The same reference, naming `ref_name` when it names no ref: `None` when it names no ledger,
    /// which takes no ref, or when `ref_name` is not a ref's name. A ref it names stays.
    pub fn or_ref(mut self, ref_name: &str) -> Option<Self> {
        if self.ref_name.is_some() {
            return Some(self);
        }
        if self.ledger.is_none() || !names::is_ref_name(ref_name) {
            return None;
        }
        self.ref_name = Some(ref_name.to_owned());
        Some(self)
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{TENANTS}/{}", self.plane, self.tenant)?;
        if let Some(zone) = &self.zone {
            write!(f, "/profile/{NATIVE}/zones/{zone}")?;
        }
        if let Some(ledger) = &self.ledger {
            write!(f, "/ledgers/{ledger}")?;
        }
        if let Some(ref_name) = &self.ref_name {
            write!(f, "@{ref_name}")?;
        }
        Ok(())
    }
}

/// A zone or a ledger: its id, a UUID in lower case, or a name the catalog accepts.
fn catalog_part<I: CatalogId>(text: &str) -> Result<Selector<I>, Reason> {
    if let Some(uuid) = Uuid::parse(text) {
        return Ok(Selector::Id(I::from_uuid(uuid)));
    }
    catalog::validate_name(text)
        .map(|()| Selector::Name(text.to_owned()))
        .map_err(|_| Reason::CatalogName)
}
