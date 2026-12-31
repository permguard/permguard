// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which stream runs this Control Plane keeps of what its Data Planes ship
//! (`req1-iam-community.md`, Tenants on the volume, Filed on receipt).
//!
//! | The run's resource                                         | Answer            |
//! | ---------------------------------------------------------- | ----------------- |
//! | a zone and a ledger the catalog holds, its tenant `open`    | kept              |
//! | its tenant fenced `suspended`                              | `tenant_fenced`   |
//! | its tenant fenced `deleting`                               | `ledger_not_held` |
//! | a zone or a ledger the catalog does not hold, or not of the tenant the resource names, deleted or never created | `ledger_not_held` |
//! | the catalog or the fences do not answer                    | `store_unavailable` |
//!
//! A refused batch is kept nowhere: a late batch never brings back a deleted zone or tenant, and
//! under `deleting` the producer drops the run, so its spool drains and the deletion never waits
//! on it; under `suspended` it is sent again once the tenant is `open`.

use std::sync::Arc;

use crate::catalog::Catalog;
use crate::catalog::CatalogError;
use permguard_core::authz::Resource;
use permguard_core::catalog::Selector;
use permguard_core::codes;
use permguard_core::fence::FenceState;
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_host::session::Refusal;

use crate::fences::FenceStore;

/// The receipt check of this Control Plane: its catalog and its fences, read at every batch.
pub struct Receipt {
    pub catalog: Arc<dyn Catalog>,
    pub fences: Arc<dyn FenceStore>,
}

fn not_held(reason: String) -> Refusal {
    Refusal {
        code: codes::stream::LEDGER_NOT_HELD,
        reason,
    }
}

fn unavailable(reason: String) -> Refusal {
    Refusal {
        code: codes::stream::STORE_UNAVAILABLE,
        reason,
    }
}

impl permguard_host::composition::RunReceipt for Receipt {
    fn receives(&self, resource: &Resource) -> Result<(), Refusal> {
        let (tenant, zone_id, ledger_id) = match resource {
            Resource::Zone {
                tenant, zone_id, ..
            } => (*tenant, zone_id, None),
            Resource::Ledger {
                tenant,
                zone_id,
                ledger_id,
                ..
            } => (*tenant, zone_id, Some(ledger_id)),
            other => {
                return Err(not_held(format!(
                    "`{other}` names no zone or ledger this Control Plane holds"
                )));
            }
        };
        let fence = self
            .fences
            .get(tenant)
            .map_err(|error| unavailable(format!("the fences did not answer: {error}")))?;
        match fence.map(|fence| fence.state) {
            Some(FenceState::Deleting) => {
                return Err(not_held(format!(
                    "the tenant {tenant} is being deleted: none of its runs is kept"
                )));
            }
            Some(FenceState::Suspended) => {
                return Err(Refusal {
                    code: codes::iam::TENANT_FENCED,
                    reason: format!("the tenant {tenant} is suspended: send the run again later"),
                });
            }
            Some(FenceState::Open) | None => {}
        }
        let refused = |error: CatalogError, what: &str| match error {
            CatalogError::NotFound { .. } => not_held(format!(
                "this Control Plane holds no {what} of `{resource}`"
            )),
            other => unavailable(format!("the catalog did not answer: {other}")),
        };
        // Read in the tenant the resource names: a zone of another tenant is one it does not hold.
        // A resource names both by text: one that is no id is one it does not hold either.
        let unheld = |kind, selector: &str| CatalogError::NotFound {
            kind,
            selector: selector.to_owned(),
        };
        let zone = ZoneId::parse(zone_id)
            .ok_or_else(|| unheld("zone", zone_id))
            .and_then(|zone| {
                let zone = Selector::Id(zone);
                self.catalog.get_zone(tenant, &zone).map(|_| zone)
            })
            .map_err(|error| refused(error, "zone"))?;
        if let Some(ledger_id) = ledger_id {
            LedgerId::parse(ledger_id)
                .ok_or_else(|| unheld("ledger", ledger_id))
                .and_then(|ledger| {
                    self.catalog
                        .get_ledger(tenant, &zone, &Selector::Id(ledger))
                })
                .map_err(|error| refused(error, "ledger"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use crate::catalog::files::FileCatalog;
    use permguard_core::identifier::Tenant;
    use permguard_host::composition::RunReceipt as _;

    use super::*;
    use crate::fences::{FenceRecord, FileFences};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-receipt-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        root
    }

    fn ledger(tenant: Tenant, zone: &str, ledger: &str) -> Resource {
        Resource::Ledger {
            plane: "data".to_owned(),
            tenant,
            zone_id: zone.to_owned(),
            ledger_id: ledger.to_owned(),
        }
    }

    fn fenced(fences: &FileFences, tenant: Tenant, state: FenceState) {
        fences
            .update(tenant, &mut |record: &mut FenceRecord| {
                record.state = state;
                record.generation += 1;
                Ok(true)
            })
            .expect("fenced");
    }

    /// SEC-024, SEC-038: a run is kept only for a zone and a ledger the catalog holds, of the
    /// tenant its resource names, under a fence that takes it: a zone or a ledger deleted or
    /// never created, and a tenant fenced `deleting`, are refused `ledger_not_held`; a tenant
    /// fenced `suspended` `tenant_fenced` (Tenants on the volume, Filed on receipt).
    #[test]
    fn sec_024_a_run_is_kept_only_for_what_the_catalog_holds_under_a_fence_that_takes_it() {
        let root = scratch("held");
        let catalog = Arc::new(FileCatalog::new(root.join("zones")));
        let fences = Arc::new(FileFences::new(root.join("fences")));
        let receipt = Receipt {
            catalog: Arc::clone(&catalog) as Arc<dyn Catalog>,
            fences: Arc::clone(&fences) as Arc<dyn FenceStore>,
        };
        let zone = catalog
            .create_zone("billing", Tenant::Platform)
            .expect("zone");
        let held = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone.id),
                "orders",
            )
            .expect("ledger");
        let code = |resource: &Resource| receipt.receives(resource).err().map(|r| r.code);

        assert_eq!(
            code(&ledger(
                Tenant::Platform,
                &zone.id.to_string(),
                &held.id.to_string()
            )),
            None
        );
        // A ledger never created, a zone never created, a zone of another tenant.
        let not_held = Some(codes::stream::LEDGER_NOT_HELD);
        assert_eq!(
            code(&ledger(Tenant::Platform, &zone.id.to_string(), "none")),
            not_held
        );
        assert_eq!(
            code(&ledger(Tenant::Platform, "none", &held.id.to_string())),
            not_held
        );
        let other = Tenant::parse("2000000000000099").expect("tenant");
        assert_eq!(
            code(&ledger(other, &zone.id.to_string(), &held.id.to_string())),
            not_held
        );
        // Suspended, then deleting.
        fenced(&fences, Tenant::Platform, FenceState::Suspended);
        assert_eq!(
            code(&ledger(
                Tenant::Platform,
                &zone.id.to_string(),
                &held.id.to_string()
            )),
            Some(codes::iam::TENANT_FENCED)
        );
        fenced(&fences, Tenant::Platform, FenceState::Deleting);
        assert_eq!(
            code(&ledger(
                Tenant::Platform,
                &zone.id.to_string(),
                &held.id.to_string()
            )),
            not_held
        );
        // A deleted ledger is not held either, whatever the fence.
        let open = Tenant::parse("2000000000000098").expect("tenant");
        let zone = catalog.create_zone("payments", open).expect("zone");
        let gone = catalog
            .create_ledger(open, &Selector::Id(zone.id), "refunds")
            .expect("ledger");
        catalog
            .delete_ledger(open, &Selector::Id(zone.id), &Selector::Id(gone.id))
            .expect("deleted");
        assert_eq!(
            code(&ledger(open, &zone.id.to_string(), &gone.id.to_string())),
            not_held
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
