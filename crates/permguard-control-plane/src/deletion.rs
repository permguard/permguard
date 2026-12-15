// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Deleting a tenant on this Control Plane (`req1-iam-community.md`, Tenants on the volume, step
//! 6): `permguard gc tenant plan` and `run`, the Host API's garbage-collection job `tenant` on
//! `plane/control/tenant/<tenant>`, under `gc.manage`.
//!
//! | The run                                  | Refused `deletion_incomplete` unless                |
//! | ---------------------------------------- | --------------------------------------------------- |
//! | checks, in the catalog's own transaction | the tenant is fenced `deleting`                     |
//! |                                          | the fence is in force                               |
//! |                                          | every participant replica is cleaned or excluded   |
//! |                                          | the tenant holds no zone (read under the zones' lock) and no hold |
//! | leaves the tenant's tombstone            | a security mutation: the fence's last generation and every participant's record |
//! | then removes the tenant's data           | its deleted zones' ledgers, the runs it received, then every `tenants/<tenant>/` of its space, under `data/` and `secrets/`, whole, the event indexes over those runs with it; on the shared backend what its deleted zones held |
//!
//! The fixed tenants, `administration` and `application`, are never deleted (`invalid_argument`).
//! The tombstone refuses every zone created under the tenant from then (`tenant_deleted`), and
//! `zones create` takes the same mutation domain, so a zone created during the deletion stops it.
//! The fence stays, `deleting`, with its participants: a replica that comes back after the
//! deletion still learns it, cleans up and acknowledges, and `tenants fence status` answers for the
//! tenant until every participant is cleaned.

use std::sync::Arc;

use permguard_core::authz::Resource;
use permguard_core::catalog::{Catalog, CatalogError, TenantTombstone};
use permguard_core::codes;
use permguard_core::fence::FenceState;
use permguard_core::identifier::Tenant;
use permguard_host::gc::{Entry, GcError, GcJob, Report};
use permguard_host::holds::HoldStore;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Begin, Failure, MutationError, Outcome};

use crate::catalog::CATALOG_DOMAIN;
use crate::fences::{FenceRecord, Fences};

/// The operation and the phased audit action of a tenant's deletion.
const DELETE: (&str, &str) = ("catalog.tenant.delete", "catalog.tenant.deleted");

/// The job `tenant` of this Control Plane.
pub struct TenantJob {
    pub catalog: Arc<dyn Catalog>,
    pub fences: Arc<Fences>,
    /// The Host's holds: a tenant one names is not deleted. `None` on a Host that composes none.
    pub holds: Option<Arc<dyn HoldStore>>,
    /// The Host's consumers of the streams this Plane receives, whose runs of the tenant go.
    pub consumers: Vec<permguard_host::composition::StreamConsumer>,
    /// Every ledger's store: what the tenant's deleted zones held goes, on every backend.
    pub ledgers: Arc<dyn crate::store::Ledgers>,
    /// The tenant's directories in this Plane's space, `data/tenants/<tenant>/` and
    /// `secrets/tenants/<tenant>/`, removed whole; `None` on a Host with no volume.
    pub tenant_data: Option<permguard_host::composition::TenantData>,
    /// The catalog's mutation transaction; every run is refused `unavailable` without one.
    pub mutations: Option<permguard_host::composition::MutationHandle>,
}

fn incomplete(why: impl Into<String>) -> GcError {
    GcError::Refused {
        code: codes::iam::DELETION_INCOMPLETE,
        why: why.into(),
    }
}

/// The tenant `scope` names on this Plane: `plane/control/tenant/<tenant>`, never a fixed one.
fn tenant_of(scope: &Resource) -> Result<Tenant, GcError> {
    let tenant = match scope {
        Resource::Tenant { plane, tenant } if plane == crate::PLANE => *tenant,
        other => {
            return Err(GcError::Refused {
                code: codes::common::INVALID_ARGUMENT,
                why: format!(
                    "the job deletes a tenant of this Control Plane, `plane/{}/tenant/<tenant>`, \
                     not `{other}`",
                    crate::PLANE
                ),
            });
        }
    };
    if matches!(tenant, Tenant::Administration | Tenant::Application) {
        return Err(GcError::Refused {
            code: codes::common::INVALID_ARGUMENT,
            why: format!("`{tenant}` is a fixed tenant: it is never deleted"),
        });
    }
    Ok(tenant)
}

impl TenantJob {
    /// Why `tenant` cannot be deleted now, its fence as read; `None` when it can, but for the
    /// zones the catalog checks again under its own lock.
    fn blocked(&self, tenant: Tenant, fence: &FenceRecord) -> Result<Option<String>, GcError> {
        if fence.state != FenceState::Deleting {
            return Ok(Some(format!(
                "the tenant is fenced `{}`, not `deleting`",
                fence.state
            )));
        }
        if !fence.in_force() {
            return Ok(Some(
                "the fence is not in force: a participant replica has not acknowledged its \
                 generation"
                    .to_owned(),
            ));
        }
        let pending: Vec<String> = fence
            .participants
            .iter()
            .filter(|participant| fence.cleanup(participant) == Some("pending"))
            .map(|participant| {
                format!(
                    "{} {}/{}",
                    participant.data_plane, participant.host_id, participant.plane_id
                )
            })
            .collect();
        if !pending.is_empty() {
            return Ok(Some(format!(
                "participant replicas neither cleaned nor excluded: {}",
                pending.join(", ")
            )));
        }
        let zones = self
            .catalog
            .list_zones(tenant)
            .map_err(|error| GcError::Failed(error.to_string()))?
            .len();
        if zones > 0 {
            return Ok(Some(format!("the tenant still holds {zones} zone(s)")));
        }
        if let Some(holds) = &self.holds {
            let now = permguard_core::time::unix_now();
            let held = holds
                .list()
                .map_err(|error| GcError::Failed(error.to_string()))?
                .into_iter()
                .filter(|hold| hold.expires_at.is_none_or(|at| at > now))
                .filter(|hold| {
                    Resource::parse(&hold.resource)
                        .ok()
                        .and_then(|resource| resource.tenant())
                        == Some(tenant)
                })
                .count();
            if held > 0 {
                return Ok(Some(format!(
                    "{held} hold(s) keep what the tenant holds: release them first"
                )));
            }
        }
        Ok(None)
    }

    /// The fence of `tenant` as the store holds it now.
    fn fence(&self, tenant: Tenant) -> Result<FenceRecord, GcError> {
        self.fences
            .store
            .get(tenant)
            .map(|fence| fence.unwrap_or_else(|| FenceRecord::open(tenant)))
            .map_err(GcError::Failed)
    }

    /// The zones of `tenant` its catalog deleted, by id: what its deletion removes the ledgers of.
    fn deleted_zones(&self, tenant: Tenant) -> Result<Vec<String>, GcError> {
        Ok(self
            .catalog
            .zone_tombstones(tenant)
            .map_err(|error| GcError::Failed(error.to_string()))?
            .into_iter()
            .map(|tombstone| tombstone.id)
            .collect())
    }

    /// What deleting `tenant` removes: what each of its deleted zones held.
    fn entries(&self, tenant: Tenant) -> Result<Vec<Entry>, GcError> {
        Ok(self
            .deleted_zones(tenant)?
            .into_iter()
            .map(|zone| Entry {
                resource: crate::catalog::zone_resource(tenant, &zone).to_string(),
                candidates: 1,
                ..Entry::default()
            })
            .collect())
    }

    /// Leaves the tenant's tombstone, a security mutation, in the catalog's transaction, every
    /// condition read again there.
    fn bury(&self, tenant: Tenant, plan_id: &str) -> Result<TenantTombstone, GcError> {
        let mutations = self.mutations.as_ref().ok_or_else(|| {
            GcError::Failed("the Host composes no mutation transaction for the catalog".to_owned())
        })?;
        let target = format!("tenant/{tenant}");
        let outcome = mutations.run_checked(
            Begin {
                domain: CATALOG_DOMAIN,
                operation: DELETE.0,
                action: DELETE.1,
                initiator: Initiator::System(format!("gc.tenant {plan_id}")),
                request: None,
                target: Some(target.clone()),
            },
            || Ok::<(), GcError>(()),
            |applying| {
                mutations
                    .security_seq(applying)
                    .map_err(|detail| Failure::Refused(GcError::Failed(detail)))?;
                let fence = self.fence(tenant).map_err(Failure::Refused)?;
                if let Some(why) = self.blocked(tenant, &fence).map_err(Failure::Refused)? {
                    return Err(Failure::Refused(incomplete(why)));
                }
                let participants = serde_json::to_string(&fence.participants)
                    .map_err(|error| Failure::Refused(GcError::Failed(error.to_string())))?;
                let operation_id = applying.operation_id().to_string();
                let tombstone = TenantTombstone {
                    tenant,
                    deleted_at: permguard_core::time::unix_now(),
                    generation: fence.generation,
                    participants,
                    operation: None,
                };
                match self.catalog.delete_tenant_with(
                    &tombstone,
                    &permguard_core::catalog::Write {
                        operation: Some(&operation_id),
                        ..permguard_core::catalog::Write::default()
                    },
                ) {
                    Ok(kept) => {
                        // The tombstone recorded whole with its number, which reconcile replays.
                        let initiator = format!("gc.tenant {plan_id}");
                        crate::security::record(
                            mutations,
                            applying,
                            permguard_core::Subject::System(&initiator),
                            crate::security::TENANT_DELETED,
                            &crate::security::Mutation::Tombstone(kept.clone()),
                        )
                        .map_err(|detail| Failure::Indeterminate(GcError::Failed(detail)))?;
                        Ok(Applied {
                            revision: kept.generation,
                            target: Some(target.clone()),
                            value: kept,
                        })
                    }
                    Err(CatalogError::TenantHoldsZones { zones, .. }) => Err(Failure::Refused(
                        incomplete(format!("the tenant still holds {zones} zone(s)")),
                    )),
                    Err(
                        error @ (CatalogError::Backend { .. } | CatalogError::Unavailable { .. }),
                    ) => Err(Failure::Indeterminate(GcError::Failed(error.to_string()))),
                    Err(error) => Err(Failure::Refused(GcError::Failed(error.to_string()))),
                }
            },
        );
        match outcome {
            Ok(Outcome::Applied(kept) | Outcome::Replayed(kept)) => Ok(kept),
            Ok(Outcome::Reconciled { .. }) => self
                .catalog
                .tenant_tombstone(tenant)
                .map_err(|error| GcError::Failed(error.to_string()))?
                .ok_or_else(|| GcError::Failed("the tenant's tombstone is gone".to_owned())),
            Err(MutationError::Refused(error) | MutationError::Indeterminate(error)) => Err(error),
            Err(error) => Err(GcError::Failed(error.to_string())),
        }
    }
}

impl GcJob for TenantJob {
    fn plan(&self, scope: &Resource) -> Result<Report, GcError> {
        let tenant = tenant_of(scope)?;
        let fence = self.fence(tenant)?;
        if self
            .catalog
            .tenant_tombstone(tenant)
            .map_err(|error| GcError::Failed(error.to_string()))?
            .is_none()
            && let Some(why) = self.blocked(tenant, &fence)?
        {
            return Err(incomplete(why));
        }
        Ok(Report {
            entries: self.entries(tenant)?,
            ..Report::default()
        })
    }

    fn run(&self, scope: &Resource, plan_id: &str) -> Result<Report, GcError> {
        let tenant = tenant_of(scope)?;
        // The tombstone first: from then no zone is created under the tenant, and a crash before
        // the removals below leaves them to the next run, which finds the tombstone held.
        self.bury(tenant, plan_id)?;
        let mut entries = Vec::new();
        for zone in self.deleted_zones(tenant)? {
            if !self
                .ledgers
                .remove_zone(tenant, &zone)
                .map_err(|error| GcError::Failed(error.to_string()))?
            {
                continue;
            }
            entries.push(Entry {
                resource: crate::catalog::zone_resource(tenant, &zone).to_string(),
                candidates: 1,
                removed: 1,
                ..Entry::default()
            });
        }
        let mut removed_runs = 0;
        for consumer in &self.consumers {
            if consumer.remove_tenant(tenant).map_err(GcError::Failed)? {
                removed_runs += 1;
            }
        }
        if removed_runs > 0 {
            entries.push(Entry {
                resource: Resource::plane_tenant(crate::PLANE, tenant).to_string(),
                candidates: removed_runs,
                removed: removed_runs,
                ..Entry::default()
            });
        }
        // Last, every record the catalog keeps of the tenant but its tombstone, on a volume its
        // directory, `data/tenants/<tenant>/`, whole; then every other `tenants/<tenant>/` of the
        // Plane's space, `secrets/tenants/<tenant>/`, whole. What a crash leaves before them, the
        // next run removes, finding the tombstone held.
        self.catalog
            .remove_tenant(tenant)
            .map_err(|error| GcError::Failed(error.to_string()))?;
        if let Some(tenant_data) = &self.tenant_data
            && tenant_data.remove(tenant).map_err(GcError::Failed)?
        {
            entries.push(Entry {
                resource: Resource::plane_tenant(crate::PLANE, tenant).to_string(),
                candidates: 1,
                removed: 1,
                ..Entry::default()
            });
        }
        tracing::info!(
            event.name = "catalog.tenant_deleted",
            component = crate::COMPONENT,
            "the tenant is deleted on this Control Plane: its tombstone refuses every new zone of it"
        );
        Ok(Report {
            entries,
            ..Report::default()
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use permguard_core::catalog::Selector;

    use permguard_host::composition::{Authorization, MutationHandle};
    use permguard_std::catalog::FileCatalog;

    use super::*;
    use crate::fences::Report as Round;

    const TENANT: &str = "0198f2aa-0000-7000-8000-000000000077";

    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-deletion-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        root
    }

    fn code(error: GcError) -> &'static str {
        match error {
            GcError::Refused { code, .. } => code,
            other => panic!("not refused with a code: {other}"),
        }
    }

    fn round(fences: &Fences, tenant: Tenant, generation: u64, cleaned: bool) {
        fences
            .round(
                "01a26437-4af8-7cdf-a862-9ef8d58f9abf",
                &Round {
                    data_plane: "permguard://localhost/global/local/data-plane/dp-01".to_owned(),
                    plane_id: "0198f2aa-0000-7000-8000-000000000002".to_owned(),
                    expire_after: Some(600),
                    acknowledged: vec![(tenant, generation, cleaned)],
                },
                &BTreeSet::from([tenant]),
            )
            .expect("a round");
    }

    /// SEC-024, SEC-039: a tenant is deleted only once it is fenced `deleting`, the fence in
    /// force, every participant replica cleaned or excluded, and it holds no zone, else
    /// `deletion_incomplete`; the run leaves its tombstone, which keeps the fence's generation and
    /// every participant's record and refuses every new zone of it (`tenant_deleted`), and
    /// removes the tenant's directory, `data/tenants/<tenant>/`, whole, its zones' tombstones
    /// included; the fixed tenants are never deleted.
    #[test]
    fn sec_039_a_tenant_is_deleted_only_when_complete_and_never_comes_back_by_a_zone() {
        let root = scratch("run");
        let tenant = Tenant::parse(TENANT).expect("a tenant");
        let scope = Resource::plane_tenant(crate::PLANE, tenant);
        let volume = permguard_host::storage::volume::Volume::claim(
            &root.join("volume"),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a test volume");
        let engine = Arc::new(
            permguard_host::operations::mutation::Mutations::open_offline(&volume, "test")
                .expect("a mutation transaction"),
        );
        let fences = Fences::testing(root.join("fences"), Arc::new(Authorization::closed()), None);
        // The tenant's directories in the Plane's space, and another tenant's beside them.
        let space = permguard_host::spaces::Space::new(
            permguard_host::spaces::PlaneId::from_bytes([1; 16]),
            permguard_core::identifier::Identifier::parse(
                "permguard://localhost/global/local/control-plane/billing",
            )
            .expect("an identifier"),
        )
        .expect("a space");
        let space_dir = root.join("volume").join(space.directory());
        // The Control Plane's data in its space, the catalog's and the ledgers' root.
        let data = space_dir.join("data");
        let catalog = Arc::new(FileCatalog::new(data.clone()));
        let theirs = [
            space_dir.join(format!("data/tenants/{tenant}")),
            space_dir.join(format!("secrets/tenants/{tenant}")),
        ];
        let kept = space_dir.join("data/tenants/application/zones");
        std::fs::create_dir_all(theirs[0].join("zones")).expect("made");
        std::fs::create_dir_all(&kept).expect("made");
        // The zone root the space minted for each tenant, as `zone.secrets` asks it (D-617).
        let coordinator = permguard_host::secrets::Coordinator::new(
            Arc::new(
                permguard_host::secrets::files::FileSpaceSecrets::open(&volume, space.plane_id())
                    .expect("the space's secrets"),
            ),
            [9; 16],
            permguard_host::secrets::KeyVersion::new(1).expect("v1"),
        );
        for minted in [tenant, Tenant::Application] {
            coordinator
                .distributed(
                    minted,
                    permguard_host::secrets::ZonePurpose::AuditPseudonym,
                    &[3; 16],
                    &[3; 16],
                )
                .expect("a zone key under the tenant's root");
        }
        let kept_root = space_dir.join("secrets/tenants/application/zone-root/v1");
        assert!(theirs[1].join("zone-root/v1").is_file() && kept_root.is_file());
        let job = TenantJob {
            catalog: Arc::clone(&catalog) as Arc<dyn Catalog>,
            fences: Arc::clone(&fences),
            holds: None,
            consumers: Vec::new(),
            ledgers: Arc::new(crate::store::FileLedgers::new(data.clone())),
            tenant_data: Some(permguard_host::composition::TenantData::new(
                root.join("volume"),
                space,
            )),
            mutations: Some(MutationHandle::new(engine, CATALOG_DOMAIN)),
        };
        // A zone of the tenant, its ledger, both deleted: the zone's directory stays.
        let zone = catalog.create_zone("billing", tenant).expect("a zone");
        let ledger = catalog
            .create_ledger(tenant, &Selector::Id(zone.id.clone()), "orders")
            .expect("a ledger");
        let held = catalog.create_zone("payments", tenant).expect("a zone");
        round(&fences, tenant, 0, false);
        let refused = |job: &TenantJob| code(job.run(&scope, "plan").expect_err("refused"));

        // Open: not `deleting`.
        assert_eq!(refused(&job), codes::iam::DELETION_INCOMPLETE);
        fences
            .store
            .update(tenant, &mut |record| {
                record.state = FenceState::Deleting;
                record.generation += 1;
                Ok(true)
            })
            .expect("fenced");
        // Deleting, its participant has not acknowledged: not in force.
        assert_eq!(refused(&job), codes::iam::DELETION_INCOMPLETE);
        // Acknowledged, not cleaned.
        round(&fences, tenant, 1, false);
        assert_eq!(refused(&job), codes::iam::DELETION_INCOMPLETE);
        assert_eq!(
            code(job.plan(&scope).expect_err("refused")),
            codes::iam::DELETION_INCOMPLETE
        );
        // Cleaned, the tenant still holds a zone.
        round(&fences, tenant, 1, true);
        assert_eq!(refused(&job), codes::iam::DELETION_INCOMPLETE);
        catalog
            .delete_zone(tenant, &Selector::Id(held.id.clone()))
            .expect("deleted");
        catalog
            .delete_ledger(
                tenant,
                &Selector::Id(zone.id.clone()),
                &Selector::Id(ledger.id.clone()),
            )
            .expect("deleted");
        catalog
            .delete_zone(tenant, &Selector::Id(zone.id.clone()))
            .expect("deleted");
        // What the tenant keeps on the volume: its directory under the Plane's data, the deleted
        // zones' directories and tombstones in it.
        let directory = permguard_host::spaces::tenants::tenant_directory(&data, tenant);
        let zone_directory =
            permguard_host::spaces::tenants::zone_directory(&data, tenant, &zone.id);
        std::fs::create_dir_all(
            zone_directory
                .join("ledgers")
                .join(&ledger.id)
                .join("objects"),
        )
        .expect("what the ledger held");
        // The event index of what its Data Planes shipped, positions in the runs received.
        let index = zone_directory
            .join(crate::events::index::DIRECTORY)
            .join(&ledger.id);
        std::fs::create_dir_all(&index).expect("the zone's event index");
        std::fs::write(index.join("01-02.idx"), b"[1,\"login\"]\n").expect("a run's positions");
        assert!(zone_directory.is_dir());
        assert!(
            catalog
                .zone_tombstone(tenant, &zone.id)
                .expect("read")
                .is_some()
        );

        // Nothing of the tenant was removed while the deletion was incomplete.
        assert!(theirs.iter().all(|dir| dir.is_dir()));

        // Complete: planned, run, its tombstone left and what the zones left removed, then every
        // `tenants/<tenant>/` of the space whole, and nothing of another tenant.
        let planned = job.plan(&scope).expect("planned");
        assert_eq!(planned.entries.len(), 2, "both deleted zones: {planned:?}");
        let ran = job.run(&scope, "plan").expect("ran");
        assert_eq!(
            ran.entries.iter().map(|entry| entry.removed).sum::<u64>(),
            3
        );
        // `data/tenants/<tenant>/` is gone whole, its zones' tombstones with it; the tenant's
        // tombstone stays, at the catalog's root.
        assert!(!directory.exists(), "{} is removed", directory.display());
        assert!(!index.exists(), "the event index goes with its tenant");
        assert!(
            catalog
                .zone_tombstone(tenant, &zone.id)
                .expect("read")
                .is_none()
        );
        assert!(catalog.zone_tombstones(tenant).expect("read").is_empty());
        assert!(
            data.join("tombstones")
                .join("tenants")
                .join(format!("{tenant}.json"))
                .is_file()
        );
        for dir in &theirs {
            assert!(!dir.exists(), "{} removed whole", dir.display());
        }
        assert!(kept.is_dir(), "another tenant's data stays");
        assert!(kept_root.is_file(), "another tenant's zone root stays");
        let tombstone = catalog
            .tenant_tombstone(tenant)
            .expect("read")
            .expect("its tombstone");
        assert_eq!(tombstone.generation, 1);
        let participants: Vec<crate::fences::Participant> =
            serde_json::from_str(&tombstone.participants).expect("the participants' record");
        assert_eq!(participants.len(), 1);
        assert!(participants[0].cleaned);
        // A deleted tenant never comes back by a zone.
        assert!(matches!(
            catalog.create_zone("again", tenant),
            Err(CatalogError::TenantDeleted { .. })
        ));
        // The fence stays, with its participants, for a replica that comes back.
        assert_eq!(
            fences.store.get(tenant).expect("read").expect("held").state,
            FenceState::Deleting
        );
        // A run again finds the tombstone held: nothing more to remove.
        assert!(job.run(&scope, "again").expect("ran").entries.is_empty());
        // The fixed tenants are never deleted.
        for fixed in [Tenant::Administration, Tenant::Application] {
            assert_eq!(
                code(
                    job.run(&Resource::plane_tenant(crate::PLANE, fixed), "plan")
                        .expect_err("refused")
                ),
                codes::common::INVALID_ARGUMENT
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }
}
