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

use permguard_core::Zone;
use permguard_core::authz::{Actor, operations};
use permguard_core::catalog::{Selector, Write};
use permguard_core::idempotency::Idempotency;

use super::{CatalogFacade, plane_resource, zone_resource};
use crate::refusal::Refusal;

#[tracing::instrument(name = "zone.create", skip_all)]
pub async fn create(
    facade: &CatalogFacade,
    actor: &Actor,
    name: &str,
    idempotency: &Idempotency,
) -> Result<Zone, Refusal> {
    facade.authorization.authorize_native(
        actor,
        operations::ZONES_WRITE,
        crate::PLANE,
        super::ZONE_TENANT,
    )?;
    let change = super::Change {
        idempotency,
        request: serde_json::json!({ "name": name }),
        name: Some(name),
        part: None,
    };
    facade
        .mutate(
            actor,
            super::ZONE_CREATE,
            change,
            super::target::NEW_ZONE.to_owned(),
            |write| facade.catalog.create_zone_with(name, write),
        )
        .await
        .map(Zone::public)
}

/// The zones the caller may read, windowed. A caller with no `catalog.read` anywhere under the
/// plane is refused; one with grants on some zones sees those and no other.
pub fn list(
    facade: &CatalogFacade,
    actor: &Actor,
    window: super::ListWindow,
) -> Result<Vec<Zone>, Refusal> {
    facade
        .authorization
        .may_act_under(actor, operations::CATALOG_READ, &plane_resource())?;
    let zones = facade
        .catalog
        .list_zones()
        .map_err(super::api_error)?
        .into_iter()
        .filter(|zone| {
            facade
                .authorize(
                    actor,
                    operations::CATALOG_READ,
                    &zone_resource(super::ZONE_TENANT, &zone.id),
                )
                .is_ok()
        })
        .map(Zone::public)
        .collect();

    Ok(window.apply(zones))
}

pub fn get(facade: &CatalogFacade, actor: &Actor, zone: &str) -> Result<Zone, Refusal> {
    facade
        .resolve_zone(actor, operations::CATALOG_READ, zone)
        .map(Zone::public)
}

#[tracing::instrument(name = "zone.rename", skip_all)]
pub async fn rename(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: &str,
    name: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Zone, Refusal> {
    let change = super::Change {
        idempotency,
        request: serde_json::json!({
            "zone": zone,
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
pub async fn delete(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Zone, Refusal> {
    let change = super::Change {
        idempotency,
        request: serde_json::json!({ "zone": zone, "expected_revision": expected_revision }),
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
    let resolved = facade.resolve_zone(actor, operations::ZONES_WRITE, zone)?;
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
