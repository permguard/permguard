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
//! The Plane's identifier is the new grammar's, `…/{region}/{tenant}/{kind}[/{name}]`. A tenant's
//! first Control Plane has no name, so `tenants`, never a name, is what tells its references from
//! a further Control Plane's.

use std::fmt;

use super::parts::{Kind, Org, Tenant, Uuid};
use super::{Expected, Identifier, ParseError, Reason, TENANTS, segments, split, tenant_segment};
use crate::catalog::{self, Selector};
use crate::names;

/// The one resource profile of Community: required, fixed in the code, never configured.
const NATIVE: &str = "native";

/// A tenant of a Plane, and on a Control or Data Plane a zone of it, and on a Control Plane a
/// ledger of that zone and a ref: never an [`Identifier`], whose part it starts with.
///
/// The resource profile is checked and kept nowhere: `native` is the only one, which the canonical
/// form writes between the tenant and the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    plane: Identifier,
    tenant: Tenant,
    zone: Option<Selector>,
    ledger: Option<Selector>,
    ref_name: Option<String>,
}

impl Reference {
    /// Reads a reference in its canonical form, refusing every other spelling: another profile
    /// than `native`, a zone without the profile before it and `profile/*` among them.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::Reference, text, reason);
        let (org, path) = split(text).map_err(refused)?;
        let path = path.ok_or(Reason::Shape).map_err(refused)?;
        let (path, ref_name) = match path.split_once('@') {
            Some((path, ref_name)) => (path, Some(ref_name)),
            None => (path, None),
        };
        if path.ends_with('/') {
            return Err(refused(Reason::TrailingSlash));
        }
        let segments = segments(path).map_err(refused)?;
        Self::from_segments(org, &segments, ref_name).map_err(refused)
    }

    fn from_segments(org: Org, segments: &[&str], ref_name: Option<&str>) -> Result<Self, Reason> {
        let [_partition, _region, owner, kind, tail @ ..] = segments else {
            return Err(Reason::Shape);
        };
        // The fourth segment is read first, so that a reference of the form before Permguard IDs
        // is refused for its missing tenant.
        tenant_segment(owner)?;
        // The Plane's identifier ends where its kind says: a name for a Data Plane; for a Control,
        // Audit or Inventory Plane, a name unless `tenants` follows the kind (a tenant's first
        // Control Plane, the active Audit or Inventory Plane); none for the Authority Plane.
        let named = match Kind::parse(kind).ok_or(Reason::Kind)? {
            Kind::DataPlane => 1,
            Kind::ControlPlane | Kind::AuditPlane | Kind::InventoryPlane => {
                usize::from(tail.first().is_some_and(|first| *first != TENANTS))
            }
            Kind::AuthorityPlane => 0,
            _ => return Err(Reason::NotAPlane),
        };
        let (plane, below) = segments.split_at((4 + named).min(segments.len()));
        let plane = Identifier::from_segments(org, plane)?;
        let [TENANTS, tenant, after @ ..] = below else {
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
    pub fn identifier(&self) -> &Identifier {
        &self.plane
    }

    pub fn tenant(&self) -> Tenant {
        self.tenant
    }

    /// The zone, by name or id; only below a Control or Data Plane.
    pub fn zone(&self) -> Option<&Selector> {
        self.zone.as_ref()
    }

    /// The ledger, by name or id; only below a Control Plane.
    pub fn ledger(&self) -> Option<&Selector> {
        self.ledger.as_ref()
    }

    /// The ref after `@`, when the reference names one; only with a ledger.
    pub fn ref_name(&self) -> Option<&str> {
        self.ref_name.as_deref()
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
fn catalog_part(text: &str) -> Result<Selector, Reason> {
    if Uuid::parse(text).is_some() {
        return Ok(Selector::Id(text.to_owned()));
    }
    catalog::validate_name(text)
        .map(|()| Selector::Name(text.to_owned()))
        .map_err(|_| Reason::CatalogName)
}
