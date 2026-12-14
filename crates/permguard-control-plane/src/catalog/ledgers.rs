// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What each ledger operation *means* — the ledger twin of [`super::zones`], same rules:
//! one implementation, both transports, no wire in sight, authorization before lookup.

use permguard_core::authz::{Actor, operations};
use permguard_core::catalog::{Selector, Write};
use permguard_core::idempotency::Idempotency;
use permguard_core::{Ledger, LedgerState};

use super::{CatalogFacade, ZoneRef, ledger_resource};
use crate::refusal::Refusal;

/// A retry learns the first answer before anything is resolved, which that answer may have
/// renamed or deleted (after the review); the admission check comes first, as it does for a
/// lookup.
async fn replayed(
    facade: &CatalogFacade,
    actor: &Actor,
    mutation: super::Mutation,
    change: &super::Change<'_>,
) -> Result<Option<Ledger>, Refusal> {
    facade.authorization.may_act_under(
        actor,
        operations::CATALOG_WRITE,
        &super::plane_resource(),
    )?;
    facade.replayed(actor, mutation, change).await
}

#[tracing::instrument(name = "ledger.create", skip_all)]
pub async fn create<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    name: &str,
    idempotency: &Idempotency,
) -> Result<Ledger, Refusal> {
    let zone = zone.into();
    let change = super::Change {
        idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.zone,
            "tenant": zone.tenant.to_string(),
            "name": name,
        }),
        name: Some(name),
        part: None,
    };
    if let Some(done) = replayed(facade, actor, super::LEDGER_CREATE, &change).await? {
        return Ok(Ledger::public(done));
    }
    // Creating in a zone is writing the zone.
    let resolved = facade.resolve_zone(actor, operations::CATALOG_WRITE, zone)?;
    let zone_id = Selector::Id(resolved.id.clone());
    facade
        .mutate(
            actor,
            super::LEDGER_CREATE,
            change,
            super::target::new_ledger(resolved.tenant, &resolved.id),
            |write| {
                facade
                    .catalog
                    .create_ledger_with(resolved.tenant, &zone_id, name, write)
            },
        )
        .await
        .map(Ledger::public)
}

/// Creates a re-homed ledger in `zone` (WP-7.10): a create's transaction, the record carrying the
/// provenance of the export it was imported from. The import checked its authorization, its
/// archive and its name.
pub(crate) async fn create_rehomed(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: &permguard_core::Zone,
    name: &str,
    provenance: &permguard_core::Provenance,
    change: super::Change<'_>,
) -> Result<Ledger, Refusal> {
    let zone_id = Selector::Id(zone.id.clone());
    facade
        .mutate(
            actor,
            super::LEDGER_CREATE,
            change,
            super::target::new_ledger(zone.tenant, &zone.id),
            |write| {
                facade.catalog.create_ledger_with(
                    zone.tenant,
                    &zone_id,
                    name,
                    &Write {
                        provenance: Some(provenance),
                        ..*write
                    },
                )
            },
        )
        .await
}

/// The ledgers of a zone the caller may read, windowed: a grant on one ledger is enough to name
/// the zone and see that ledger, and no other.
pub fn list<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    window: super::ListWindow,
) -> Result<Vec<Ledger>, Refusal> {
    let zone = zone.into();
    let resolved = facade.resolve_zone_for_children(actor, operations::CATALOG_READ, zone)?;
    let ledgers: Vec<Ledger> = facade
        .catalog
        .list_ledgers(resolved.tenant, &Selector::Id(resolved.id.clone()))
        .map_err(super::catalog_refusal)?
        .into_iter()
        .filter(|ledger| {
            facade
                .authorize(
                    actor,
                    operations::CATALOG_READ,
                    &ledger_resource(resolved.tenant, &resolved.id, &ledger.id),
                )
                .is_ok()
        })
        .collect();
    // The window first: only the ledgers answered have their roots read.
    window
        .apply(ledgers)
        .into_iter()
        .map(|ledger| facade.answered(resolved.tenant, ledger))
        .collect()
}

/// The ledger with the members this Host coordinates whose `policy.mirror` task covers it
/// (WP-4.4): `GetLedger`'s answer, authorized as `get` is.
pub fn get_served<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    ledger: &str,
) -> Result<super::serving::LedgerServed, Refusal> {
    let zone = zone.into();
    let (zone, ledger) =
        facade.resolve_ledger_listed(actor, operations::CATALOG_READ, zone, ledger)?;
    let serving_members = facade
        .host
        .as_ref()
        .map(|host| {
            host.serving_members(&super::ledger_resource(zone.tenant, &zone.id, &ledger.id))
                .into_iter()
                .map(super::serving::ServingMember::from)
                .collect()
        })
        .unwrap_or_default();
    Ok(super::serving::LedgerServed {
        ledger: facade.answered(zone.tenant, ledger)?,
        serving_members,
    })
}

#[tracing::instrument(name = "ledger.rename", skip_all)]
pub async fn rename<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    ledger: &str,
    name: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Ledger, Refusal> {
    let zone = zone.into();
    let change = super::Change {
        idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.zone,
            "tenant": zone.tenant.to_string(),
            "ledger": ledger,
            "name": name,
            "expected_revision": expected_revision,
        }),
        name: Some(name),
        part: None,
    };
    if let Some(done) = replayed(facade, actor, super::LEDGER_RENAME, &change).await? {
        return Ok(Ledger::public(done));
    }
    let (zone, resolved) = facade.resolve_ledger(actor, operations::CATALOG_WRITE, zone, ledger)?;
    // A rename to the name it has, at the revision expected, changes nothing (BUG-0147).
    if resolved.name == name && resolved.revision == expected_revision {
        return Ok(Ledger::public(resolved));
    }
    let (zone_id, id) = (
        Selector::Id(zone.id.clone()),
        Selector::Id(resolved.id.clone()),
    );
    facade
        .mutate(
            actor,
            super::LEDGER_RENAME,
            change,
            super::target::ledger(zone.tenant, &zone.id, &resolved.id),
            |write| {
                facade.catalog.rename_ledger_with(
                    zone.tenant,
                    &zone_id,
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
        .map(Ledger::public)
}

#[tracing::instrument(name = "ledger.delete", skip_all)]
pub async fn delete<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    ledger: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Ledger, Refusal> {
    let zone = zone.into();
    let change = super::Change {
        idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.zone,
            "tenant": zone.tenant.to_string(),
            "ledger": ledger,
            "expected_revision": expected_revision,
        }),
        name: None,
        part: None,
    };
    if let Some(done) = replayed(facade, actor, super::LEDGER_DELETE, &change).await? {
        return Ok(Ledger::public(done));
    }
    // Deleting a ledger is a step of a tenant's deletion, which a fence `deleting` serves.
    let (zone, resolved) =
        facade.resolve_ledger_for_deletion(actor, operations::CATALOG_WRITE, zone, ledger)?;
    let (zone_id, id) = (
        Selector::Id(zone.id.clone()),
        Selector::Id(resolved.id.clone()),
    );
    facade
        .mutate(
            actor,
            super::LEDGER_DELETE,
            change,
            super::target::ledger(zone.tenant, &zone.id, &resolved.id),
            |write| {
                facade.catalog.delete_ledger_with(
                    zone.tenant,
                    &zone_id,
                    &id,
                    &Write {
                        expected_revision: Some(expected_revision),
                        ..*write
                    },
                )
            },
        )
        .await
        .map(Ledger::public)
}

/// Archives a ledger (WP-7.3b, owner decision of 2026-10-21): it stays readable, pulled and
/// mirrored, and refuses a push.
#[tracing::instrument(name = "ledger.archive", skip_all)]
pub async fn archive<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    ledger: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Ledger, Refusal> {
    let zone = zone.into();
    set_state(
        facade,
        actor,
        (zone, ledger),
        LedgerState::Archived,
        expected_revision,
        idempotency,
    )
    .await
}

/// Restores an archived ledger: it takes pushes again.
#[tracing::instrument(name = "ledger.restore", skip_all)]
pub async fn restore<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<ZoneRef<'z>>,
    ledger: &str,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Ledger, Refusal> {
    let zone = zone.into();
    set_state(
        facade,
        actor,
        (zone, ledger),
        LedgerState::Active,
        expected_revision,
        idempotency,
    )
    .await
}

async fn set_state(
    facade: &CatalogFacade,
    actor: &Actor,
    (zone, ledger): (ZoneRef<'_>, &str),
    state: LedgerState,
    expected_revision: u64,
    idempotency: &Idempotency,
) -> Result<Ledger, Refusal> {
    let mutation = match state {
        LedgerState::Archived => super::LEDGER_ARCHIVE,
        LedgerState::Active => super::LEDGER_RESTORE,
    };
    let change = super::Change {
        idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.zone,
            "tenant": zone.tenant.to_string(),
            "ledger": ledger,
            "expected_revision": expected_revision,
        }),
        name: None,
        part: None,
    };
    if let Some(done) = replayed(facade, actor, mutation, &change).await? {
        return Ok(Ledger::public(done));
    }
    let (zone, resolved) = facade.resolve_ledger(actor, operations::CATALOG_WRITE, zone, ledger)?;
    // A restore of an active ledger, or an archive of an archived one, at the revision expected,
    // changes nothing: answered as it is, nothing applied (BUG-0147).
    if resolved.state == state && resolved.revision == expected_revision {
        return Ok(Ledger::public(resolved));
    }
    let (zone_id, id) = (
        Selector::Id(zone.id.clone()),
        Selector::Id(resolved.id.clone()),
    );
    facade
        .mutate(
            actor,
            mutation,
            change,
            super::target::ledger(zone.tenant, &zone.id, &resolved.id),
            |write| {
                facade.catalog.set_ledger_state_with(
                    zone.tenant,
                    &zone_id,
                    &id,
                    state,
                    &Write {
                        expected_revision: Some(expected_revision),
                        ..*write
                    },
                )
            },
        )
        .await
        .map(Ledger::public)
}
