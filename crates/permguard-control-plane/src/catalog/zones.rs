// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What each zone operation *means*: the domain, with no wire in sight.
//!
//! Every function here is the single implementation both transports call, so HTTP and gRPC cannot
//! drift apart on semantics, auditing or errors. Anything a transport needs beyond `Result` — a
//! status code, a metadata key — is the server package's `wire`'s business.
//!
//! Authorization comes first (WP-2.4): a zone is the platform's to create, rename and delete,
//! under `zones.write` (`req1-iam-community.md` Roles, `zone-manager`): on every native resource
//! of the tenant it is created under for a creation, whose id the catalog makes only then, and on
//! the exact zone for what names one; `catalog.read` lists and reads. The facade resolves a name
//! only after the caller is known to hold something here, and never discloses what lies outside
//! its grants ([`super::gate`]).
//!
//! A zone belongs to the tenant it is created under, `application` when none is named, any
//! well-formed tenant but `administration` (`tenant_forbidden`), and never changes it: a Plane
//! checks a tenant's form, never whether it exists (Tenants). A listing shows the zones of the
//! tenants the caller's scopes reach, by tenant, and only those the tenant's fence serves it.

use std::collections::BTreeMap;

use permguard_core::Zone;
use permguard_core::authz::{Actor, operations};
use permguard_core::catalog::{Selector, Write};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_core::{AccessDenial, codes};

use super::{CatalogFacade, ZoneRef, plane_resource, zone_resource};
use crate::refusal::Refusal;

#[tracing::instrument(name = "zone.create", skip_all)]
pub async fn create(
    facade: &CatalogFacade,
    actor: &Actor,
    name: &str,
    tenant: Tenant,
    idempotency: &Idempotency,
) -> Result<Zone, Refusal> {
    // The platform's own tenant holds no zone: its principals reach every zone already.
    if tenant == Tenant::Administration {
        return Err(AccessDenial::Forbidden {
            code: codes::iam::TENANT_FORBIDDEN,
            message: "no zone is created under `administration`: a zone belongs to \
                      `application` or to another tenant"
                .to_owned(),
        }
        .into());
    }
    facade
        .authorization
        .authorize_native(actor, operations::ZONES_WRITE, crate::PLANE, tenant)?;
    facade
        .fences
        .serves(actor, operations::ZONES_WRITE, tenant)?;
    let change = super::Change {
        idempotency,
        tenant,
        request: serde_json::json!({ "name": name, "tenant": tenant.to_string() }),
        name: Some(name),
        part: None,
    };
    facade
        .mutate(
            actor,
            super::ZONE_CREATE,
            change,
            super::target::NEW_ZONE.to_owned(),
            |write| facade.catalog.create_zone_with(name, tenant, write),
        )
        .await
        .map(Zone::public)
}

/// The zones the caller may read, windowed, those of `tenant` only when it names one. A caller
/// with no `catalog.read` anywhere under the plane is refused; one with grants on some zones sees
/// those and no other, and none of a tenant whose fence does not serve it the read.
pub fn list(
    facade: &CatalogFacade,
    actor: &Actor,
    tenant: Option<Tenant>,
    window: super::ListWindow,
) -> Result<Vec<Zone>, Refusal> {
    facade
        .authorization
        .may_act_under(actor, operations::CATALOG_READ, &plane_resource())?;
    let mut served: BTreeMap<Tenant, bool> = BTreeMap::new();
    let mut zones = Vec::new();
    for zone in facade.catalog.list_zones().map_err(super::api_error)? {
        if tenant.is_some_and(|tenant| tenant != zone.tenant)
            || facade
                .authorize(
                    actor,
                    operations::CATALOG_READ,
                    &zone_resource(zone.tenant, &zone.id),
                )
                .is_err()
        {
            continue;
        }
        let serves = match served.get(&zone.tenant) {
            Some(serves) => *serves,
            None => {
                let serves = facade
                    .fences
                    .serves(actor, operations::CATALOG_READ, zone.tenant)
                    .is_ok();
                served.insert(zone.tenant, serves);
                serves
            }
        };
        if serves {
            zones.push(zone.public());
        }
    }

    Ok(window.apply(zones))
}

pub fn get(facade: &CatalogFacade, actor: &Actor, zone: ZoneRef<'_>) -> Result<Zone, Refusal> {
    facade
        .resolve_zone(actor, operations::CATALOG_READ, zone)
        .map(Zone::public)
}

#[tracing::instrument(name = "zone.rename", skip_all)]
pub async fn rename<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    name: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Zone, Refusal> {
    let zone = zone.into();
    let change = super::Change {
        idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.zone,
            "tenant": zone.tenant.to_string(),
            "name": name,
            "expected_revision": expected_revision,
        }),
        name: Some(name),
        part: None,
    };
    // A retry learns the first answer before the zone is resolved, which that answer may have
    // renamed (after the review); the admission check comes first, as it does for a lookup.
    facade
        .authorization
        .may_act_under(actor, operations::ZONES_WRITE, &plane_resource())?;
    if let Some(done) = facade.replayed(actor, super::ZONE_RENAME, &change).await? {
        return Ok(Zone::public(done));
    }
    let resolved = facade.resolve_zone(actor, operations::ZONES_WRITE, zone)?;
    // A rename to the name it has, at the revision expected, changes nothing: the zone is answered
    // as it is, its revision unmoved and nothing recorded as applied (BUG-0147). At another
    // revision the store refuses it, as it refuses any change.
    if resolved.name == name && resolved.revision == expected_revision {
        return Ok(Zone::public(resolved));
    }
    let id = Selector::Id(resolved.id.clone());
    facade
        .mutate(
            actor,
            super::ZONE_RENAME,
            change,
            super::target::zone(&resolved.id),
            |write| {
                facade.catalog.rename_zone_with(
                    &id,
                    name,
                    &Write {
                        expected_revision: Some(expected_revision),
                        ..*write
                    },
                )
            },
        )
        .await
        .map(Zone::public)
}

#[tracing::instrument(name = "zone.delete", skip_all)]
pub async fn delete<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Zone, Refusal> {
    let zone = zone.into();
    let change = super::Change {
        idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.zone,
            "tenant": zone.tenant.to_string(),
            "expected_revision": expected_revision,
        }),
        name: None,
        part: None,
    };
    // A retry learns the first answer before the zone, which that answer deleted, is resolved.
    facade
        .authorization
        .may_act_under(actor, operations::ZONES_WRITE, &plane_resource())?;
    if let Some(done) = facade.replayed(actor, super::ZONE_DELETE, &change).await? {
        return Ok(Zone::public(done));
    }
    // Deleting a zone is a step of a tenant's deletion, which a fence `deleting` serves.
    let resolved = facade.resolve_zone_for_deletion(actor, operations::ZONES_WRITE, zone)?;
    let id = Selector::Id(resolved.id.clone());
    facade
        .mutate(
            actor,
            super::ZONE_DELETE,
            change,
            super::target::zone(&resolved.id),
            |write| {
                facade.catalog.delete_zone_with(
                    &id,
                    &Write {
                        expected_revision: Some(expected_revision),
                        ..*write
                    },
                )
            },
        )
        .await
        .map(Zone::public)
}
