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
//! tenants the caller's scopes reach, by tenant, and only those the tenant's fence serves it: a
//! listing or a get of a zone is, under `deleting`, a step of the deletion sequence (Tenants).

use permguard_core::Zone;
use permguard_core::authz::{Actor, operations};
use permguard_core::catalog::{Selector, Write};
use permguard_core::fence::FencedCall;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_core::{AccessDenial, codes};

use super::{CatalogFacade, Committed, ZoneRef, plane_resource, zone_resource};
use crate::fences::ManagementAnswer;
use crate::refusal::Refusal;

/// What a change of a zone answers (Management APIs): how far it went, `complete` at commit since
/// a zone takes effect where it is committed, and the zone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZoneChanged {
    pub answer: ManagementAnswer,
    pub zone: Zone,
}

impl ZoneChanged {
    fn of(committed: Committed<Zone>) -> Self {
        Self {
            answer: ManagementAnswer::committed(committed.operation_id, committed.value.revision),
            zone: committed.value.public(),
        }
    }
}

/// One page of the zones a caller may read (Management APIs, List), in the order of their ids,
/// and the token of the next page, empty on the last.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZonePage {
    pub zones: Vec<Zone>,
    pub next_page_token: String,
}

#[tracing::instrument(name = "zone.create", skip_all)]
pub async fn create(
    facade: &CatalogFacade,
    actor: &Actor,
    name: &str,
    tenant: Tenant,
    idempotency: &Idempotency,
) -> Result<ZoneChanged, Refusal> {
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
    // A deleted tenant is answered as deleted before its fence, still `deleting`, is read: its
    // tombstone refuses every zone created under it from then (`tenant_deleted`), and the create
    // reads it again in its own transaction.
    if facade
        .catalog
        .tenant_tombstone(tenant)
        .map_err(super::catalog_refusal)?
        .is_some()
    {
        return Err(super::catalog_refusal(
            permguard_core::catalog::CatalogError::TenantDeleted { tenant },
        ));
    }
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
    let mut changed = facade
        .mutate(
            actor,
            super::ZONE_CREATE,
            change,
            super::target::new_zone(tenant),
            |write| {
                facade
                    .catalog
                    .create_zone_with(name, tenant, write)
                    .map(|zone| Committed::of(write, zone))
            },
        )
        .await
        .map(ZoneChanged::of)?;
    changed.answer.witnessed = facade.witnessed().await;
    Ok(changed)
}

/// One page of the zones the caller may read, those of `tenant` only when it names one: at most
/// `page_size`, 100 by default and 1 000 at most, after `page_token`, in the order of their ids. A
/// caller with no `catalog.read` anywhere under the plane is refused; one with grants on some zones
/// sees those and no other, and none of a tenant whose fence does not serve it the listing. The
/// catalog is read one tenant at a time, and only the tenants the caller reaches (Tenants on the
/// volume, At rest, by directory).
pub fn list(
    facade: &CatalogFacade,
    actor: &Actor,
    tenant: Option<Tenant>,
    page: super::Page<'_>,
) -> Result<ZonePage, Refusal> {
    facade
        .authorization
        .may_act_under(actor, operations::CATALOG_READ, &plane_resource())?;
    let tenants = match tenant {
        Some(tenant) => vec![tenant],
        None => facade.catalog.tenants().map_err(super::catalog_refusal)?,
    };
    let mut zones = Vec::new();
    for tenant in tenants {
        let reached = facade
            .authorization
            .may_act_under(
                actor,
                operations::CATALOG_READ,
                &permguard_core::authz::Resource::plane_tenant(crate::PLANE, tenant),
            )
            .is_ok();
        if !reached
            || facade
                .fences
                .check(tenant, FencedCall::listing(actor.tenant_type()))
                .is_err()
        {
            continue;
        }
        for zone in facade
            .catalog
            .list_zones(tenant)
            .map_err(super::catalog_refusal)?
        {
            if facade
                .authorize(
                    actor,
                    operations::CATALOG_READ,
                    &zone_resource(zone.tenant, &zone.id),
                )
                .is_ok()
            {
                zones.push(zone.public());
            }
        }
    }
    zones.sort_by(|a, b| a.id.cmp(&b.id));
    let (zones, next_page_token) = page.apply(zones, |zone| zone.id.clone())?;

    Ok(ZonePage {
        zones,
        next_page_token,
    })
}

pub fn get(facade: &CatalogFacade, actor: &Actor, zone: ZoneRef<'_>) -> Result<Zone, Refusal> {
    facade
        .resolve_zone_listed(actor, operations::CATALOG_READ, zone)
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
) -> Result<ZoneChanged, Refusal> {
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
        let mut changed = ZoneChanged::of(done);
        changed.answer.witnessed = facade.witnessed().await;
        return Ok(changed);
    }
    let resolved = facade.resolve_zone(actor, operations::ZONES_WRITE, zone)?;
    // A rename to the name it has, at the revision expected, changes nothing: the zone is answered
    // as it is, by the operation that last changed it, its revision unmoved and nothing recorded
    // as applied (BUG-0147). At another revision the store refuses it, as it refuses any change.
    if resolved.name == name && resolved.revision == expected_revision {
        return Ok(ZoneChanged::of(Committed {
            operation_id: resolved.operation.clone().unwrap_or_default(),
            value: resolved,
        }));
    }
    let id = Selector::Id(resolved.id.clone());
    let mut changed = facade
        .mutate(
            actor,
            super::ZONE_RENAME,
            change,
            super::target::zone(resolved.tenant, &resolved.id),
            |write| {
                facade
                    .catalog
                    .rename_zone_with(
                        resolved.tenant,
                        &id,
                        name,
                        &Write {
                            expected_revision: Some(expected_revision),
                            ..*write
                        },
                    )
                    .map(|zone| Committed::of(write, zone))
            },
        )
        .await
        .map(ZoneChanged::of)?;
    changed.answer.witnessed = facade.witnessed().await;
    Ok(changed)
}

#[tracing::instrument(name = "zone.delete", skip_all)]
pub async fn delete<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<ZoneChanged, Refusal> {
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
        let mut changed = ZoneChanged::of(done);
        changed.answer.witnessed = facade.witnessed().await;
        return Ok(changed);
    }
    // Deleting a zone is a step of a tenant's deletion, which a fence `deleting` serves.
    let resolved = facade.resolve_zone_for_deletion(actor, operations::ZONES_WRITE, zone)?;
    let id = Selector::Id(resolved.id.clone());
    let mut changed = facade
        .mutate(
            actor,
            super::ZONE_DELETE,
            change,
            super::target::zone(resolved.tenant, &resolved.id),
            |write| {
                facade
                    .catalog
                    .delete_zone_with(
                        resolved.tenant,
                        &id,
                        &Write {
                            expected_revision: Some(expected_revision),
                            ..*write
                        },
                    )
                    .map(|zone| Committed::of(write, zone))
            },
        )
        .await
        .map(ZoneChanged::of)?;
    changed.answer.witnessed = facade.witnessed().await;
    Ok(changed)
}
