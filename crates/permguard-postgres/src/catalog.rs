// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`Catalog`]: the zones and the ledgers of one database.
//!
//! | Rule of the contract                              | Kept by                                     |
//! | ------------------------------------------------- | ------------------------------------------- |
//! | a zone's name is one in its tenant, its owner      | the unique key of `permguard_zones`         |
//! | a zone keeps the tenant it was created under      | `tenant`, written once, never updated       |
//! | a ledger's name is one in its zone                | the unique key of `permguard_ledgers`       |
//! | a zone that holds ledgers is not deleted          | the count and the delete in one transaction |
//! | a change held to a revision applies once          | the read and the write in one transaction   |
//! | an id that is gone is never minted again          | `permguard_catalog_tombstones`, by its key  |
//! | a name taken again starts above what it reached   | `permguard_catalog_marks`                   |
//!
//! Every call is one serializable unit of work: what it checked is what it wrote on, on any
//! instance. A write held to its tenant's fence reads the fence first in its own unit, through
//! the [`FenceGuard`] the Control Plane composes over the same database, and holds it until the
//! unit commits (`req1-iam-community.md`, Tenants): a write the fence no longer serves commits
//! nothing, and none commits after a change of the fence it was served under.

use std::sync::Arc;

use permguard_core::catalog::{
    Catalog, CatalogError, Exported, FIRST_REVISION, Ledger, LedgerState, Provenance, Selector,
    Tombstone, Write, WriteFence, validate_name,
};
use permguard_core::identifier::Tenant;
use permguard_host::identity::record::{uuid_text, uuid_v7};
use postgres::Row;

use crate::database::{Database, DbError, Failure, Unit};

/// One step of a unit of work: its value, or why the unit stops.
pub type Step<T> = Result<T, Failure<CatalogError>>;

/// The marks of the names the zones held.
const ZONE_NAMES: &str = "zones";
/// The marks of the paths `<zone name>/<ledger name>` the ledgers held.
const LEDGER_PATHS: &str = "paths";
/// How many ids are minted before a source that keeps minting buried ones is a failure.
const MINT_ATTEMPTS: usize = 8;

const ZONE: &str = "id, name, created_at, updated_at, revision, operation, tenant";
const LEDGER: &str = "id, zone_id, name, default_ref, created_at, updated_at, revision, \
                      operation, state, provenance";

/// What reads a write's tenant fence in the write's own unit of work and holds it there until
/// the unit ends (`req1-iam-community.md`, Tenants): the fences the Control Plane keeps in the
/// same database.
pub trait FenceGuard: Send + Sync + std::fmt::Debug {
    /// Refuses [`CatalogError::Fenced`] when the fence of `fence.tenant`, read in `unit`, does not
    /// serve `fence.call`; a change of the fence waits for `unit` to end.
    fn hold(&self, unit: &Unit, fence: WriteFence) -> Step<()>;
}

/// The catalog of one database.
#[derive(Debug, Clone)]
pub struct PostgresCatalog {
    database: Database,
    /// The tenants' fences in the same database, when a Control Plane composed them.
    fences: Option<Arc<dyn FenceGuard>>,
}

/// A database that did not answer is unavailable, as its error says, not a failure of the
/// catalog (BUG-0452).
fn unanswered(error: DbError) -> CatalogError {
    match error {
        DbError::Unavailable(_) => CatalogError::Unavailable {
            detail: error.to_string(),
        },
        error => CatalogError::backend(error),
    }
}

fn refused<T>(error: CatalogError) -> Step<T> {
    Err(Failure::Refused(error))
}

fn unread(what: &str) -> Failure<CatalogError> {
    Failure::Refused(CatalogError::backend(format!(
        "{what} held does not read as one"
    )))
}

fn number(row: &Row, column: usize) -> Step<u64> {
    u64::try_from(row.get::<_, i64>(column)).map_err(|_| unread("a number"))
}

fn stored(value: u64) -> Step<i64> {
    i64::try_from(value)
        .map_err(|_| Failure::Refused(CatalogError::backend("a number past what the store keeps")))
}

fn zone_of(row: &Row) -> Step<permguard_core::catalog::Zone> {
    Ok(permguard_core::catalog::Zone {
        id: row.get(0),
        name: row.get(1),
        created_at: number(row, 2)?,
        updated_at: number(row, 3)?,
        revision: number(row, 4)?,
        operation: row.get(5),
        tenant: Tenant::parse(&row.get::<_, String>(6)).ok_or_else(|| unread("a tenant"))?,
    })
}

fn ledger_of(row: &Row) -> Step<Ledger> {
    let provenance = row
        .get::<_, Option<String>>(9)
        .map(|text| serde_json::from_str::<Provenance>(&text))
        .transpose()
        .map_err(|_| unread("a provenance"))?;
    Ok(Ledger {
        id: row.get(0),
        zone_id: row.get(1),
        name: row.get(2),
        default_ref: row.get(3),
        created_at: number(row, 4)?,
        updated_at: number(row, 5)?,
        revision: number(row, 6)?,
        operation: row.get(7),
        state: match row.get::<_, &str>(8) {
            "active" => LedgerState::Active,
            "archived" => LedgerState::Archived,
            _ => return Err(unread("a ledger's state")),
        },
        provenance,
        import_incomplete: false,
    })
}

fn column(selector: &Selector) -> &'static str {
    match selector {
        Selector::Id(_) => "id",
        Selector::Name(_) => "name",
    }
}

/// `tenant`'s zone `zone` names: a zone of another tenant is, to the call, one that does not exist.
fn find_zone(
    unit: &Unit,
    tenant: Tenant,
    zone: &Selector,
) -> Step<Option<permguard_core::catalog::Zone>> {
    unit.query_opt(
        &format!(
            "SELECT {ZONE} FROM permguard_zones WHERE {} = $1 AND tenant = $2",
            column(zone)
        ),
        &[&zone.as_str(), &tenant.to_string()],
    )?
    .as_ref()
    .map(zone_of)
    .transpose()
}

/// The zone of `tenant` that holds `name`: a zone's name is unique within its tenant, its owner
/// (`req1-iam-community.md`, Management APIs), so no tenant learns another's zone names.
fn name_holder(
    unit: &Unit,
    tenant: Tenant,
    name: &str,
) -> Step<Option<permguard_core::catalog::Zone>> {
    unit.query_opt(
        &format!("SELECT {ZONE} FROM permguard_zones WHERE name = $1 AND tenant = $2"),
        &[&name, &tenant.to_string()],
    )?
    .as_ref()
    .map(zone_of)
    .transpose()
}

/// The scope of the marks of `tenant`'s zone names: a tenant's names, and the revisions they
/// reached, are its own.
fn zone_names(tenant: Tenant) -> String {
    format!("{ZONE_NAMES}/{tenant}")
}

/// The scope of the marks of `tenant`'s ledger paths, `<zone name>/<ledger name>`.
fn ledger_paths(tenant: Tenant) -> String {
    format!("{LEDGER_PATHS}/{tenant}")
}

fn require_zone(
    unit: &Unit,
    tenant: Tenant,
    zone: &Selector,
) -> Step<permguard_core::catalog::Zone> {
    find_zone(unit, tenant, zone)?.map_or_else(|| refused(missing("zone", zone)), Ok)
}

fn find_ledger(unit: &Unit, zone_id: &str, ledger: &Selector) -> Step<Option<Ledger>> {
    unit.query_opt(
        &format!(
            "SELECT {LEDGER} FROM permguard_ledgers WHERE zone_id = $1 AND {} = $2",
            column(ledger)
        ),
        &[&zone_id, &ledger.as_str()],
    )?
    .as_ref()
    .map(ledger_of)
    .transpose()
}

fn missing(kind: &'static str, selector: &Selector) -> CatalogError {
    CatalogError::NotFound {
        kind,
        selector: selector.to_string(),
    }
}

fn stale(kind: &'static str, selector: &Selector, current: u64) -> CatalogError {
    CatalogError::RevisionConflict {
        kind,
        selector: selector.to_string(),
        current,
    }
}

fn ledger_names(zone_id: &str) -> String {
    format!("ledgers/{zone_id}")
}

fn path(zone_name: &str, ledger_name: &str) -> String {
    format!("{zone_name}/{ledger_name}")
}

/// The revision a record created under `name` starts at: one above the highest any record
/// reached under it, [`FIRST_REVISION`] for a name never held.
fn first_revision_for(unit: &Unit, scope: &str, name: &str) -> Step<u64> {
    match unit.query_opt(
        "SELECT reached FROM permguard_catalog_marks WHERE scope = $1 AND name = $2",
        &[&scope, &name],
    )? {
        Some(row) => Ok(number(&row, 0)?.saturating_add(1)),
        None => Ok(FIRST_REVISION),
    }
}

/// Records that a record leaves `name` at `revision`, in the unit of work that moves it.
fn mark_name(unit: &Unit, scope: &str, name: &str, revision: u64) -> Step<()> {
    unit.execute(
        "INSERT INTO permguard_catalog_marks (scope, name, reached) VALUES ($1, $2, $3)
         ON CONFLICT (scope, name) DO UPDATE
         SET reached = GREATEST(permguard_catalog_marks.reached, EXCLUDED.reached)",
        &[&scope, &name, &stored(revision)?],
    )?;
    Ok(())
}

/// An id no zone or ledger ever had: a UUIDv7 whose moment and random bits are the database's.
fn fresh(unit: &Unit) -> Step<String> {
    for _ in 0..MINT_ATTEMPTS {
        let row = unit.query_one(
            "SELECT uuid_send(gen_random_uuid()),
                    (extract(epoch FROM clock_timestamp()) * 1000)::bigint",
            &[],
        )?;
        let random: [u8; 10] = row
            .get::<_, Vec<u8>>(0)
            .get(6..)
            .and_then(|bits| bits.try_into().ok())
            .ok_or_else(|| unread("a random id"))?;
        let id = uuid_text(&uuid_v7(number(&row, 1)?, random));
        let buried = unit
            .query_opt(
                "SELECT 1 FROM permguard_catalog_tombstones WHERE id = $1",
                &[&id],
            )?
            .is_some();
        if !buried {
            return Ok(id);
        }
    }
    refused(CatalogError::backend(
        "every id minted has a tombstone: the random source is not random",
    ))
}

#[allow(clippy::too_many_arguments)]
fn bury(
    unit: &Unit,
    id: &str,
    zone_id: Option<&str>,
    name: &str,
    revision: u64,
    tenant: Tenant,
    write: &Write<'_>,
) -> Step<()> {
    unit.execute(
        "INSERT INTO permguard_catalog_tombstones
             (id, zone_id, name, deleted_at, revision, operation, tenant)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &id,
            &zone_id,
            &name,
            &stored(permguard_core::time::unix_now())?,
            &stored(revision)?,
            &write.operation,
            &tenant.to_string(),
        ],
    )?;
    Ok(())
}

fn tombstone(unit: &Unit, id: &str, zone_id: Option<&str>) -> Step<Option<Tombstone>> {
    unit.query_opt(
        "SELECT id, zone_id, name, deleted_at, revision, operation, tenant
         FROM permguard_catalog_tombstones
         WHERE id = $1 AND zone_id IS NOT DISTINCT FROM $2",
        &[&id, &zone_id],
    )?
    .map(|row| {
        Ok(Tombstone {
            id: row.get(0),
            zone_id: row.get(1),
            name: row.get(2),
            deleted_at: number(&row, 3)?,
            revision: number(&row, 4)?,
            operation: row.get(5),
            tenant: tenant_of(&row.get::<_, String>(6))?,
        })
    })
    .transpose()
}

/// A tenant as a row stores it.
fn tenant_of(text: &str) -> Step<Tenant> {
    Tenant::parse(text).ok_or_else(|| unread("a tenant"))
}

/// The tombstone a deleted tenant left, when there is one.
fn tenant_tombstone(
    unit: &Unit,
    tenant: Tenant,
) -> Step<Option<permguard_core::catalog::TenantTombstone>> {
    unit.query_opt(
        "SELECT deleted_at, generation, participants, operation
         FROM permguard_catalog_tenant_tombstones WHERE tenant = $1",
        &[&tenant.to_string()],
    )?
    .map(|row| {
        Ok(permguard_core::catalog::TenantTombstone {
            tenant,
            deleted_at: number(&row, 0)?,
            generation: number(&row, 1)?,
            participants: row.get(2),
            operation: row.get(3),
        })
    })
    .transpose()
}

impl PostgresCatalog {
    /// The catalog of `database`, whose schema is this build's.
    pub fn new(database: Database) -> Self {
        Self {
            database,
            fences: None,
        }
    }

    /// The same catalog, every write held to its tenant's fence by `fences`, in its own unit.
    pub fn with_fences(self, fences: Arc<dyn FenceGuard>) -> Self {
        Self {
            fences: Some(fences),
            ..self
        }
    }

    /// Holds `write` to its tenant's fence in `unit`, before anything is written.
    fn fenced(&self, unit: &Unit, write: &Write<'_>) -> Step<()> {
        match (&self.fences, write.fence) {
            (Some(fences), Some(fence)) => fences.hold(unit, fence),
            _ => Ok(()),
        }
    }

    fn unit<T>(&self, work: impl Fn(&Unit) -> Step<T>) -> Result<T, CatalogError> {
        self.database.transaction(work).map_err(unanswered)?
    }

    /// Writes `ledger` over the row of its id and answers it.
    fn rewrite(unit: &Unit, ledger: Ledger) -> Step<Ledger> {
        unit.execute(
            "UPDATE permguard_ledgers
             SET name = $2, updated_at = $3, revision = $4, operation = $5, state = $6
             WHERE id = $1",
            &[
                &ledger.id,
                &ledger.name,
                &stored(ledger.updated_at)?,
                &stored(ledger.revision)?,
                &ledger.operation,
                &ledger.state.as_str(),
            ],
        )?;
        Ok(ledger)
    }
}

impl PostgresCatalog {
    /// Writes `exported`, as another backend held it, in one transaction: the import of a
    /// volume (iteration 03, WP-27.6), into a database no server is using. Each record keeps its
    /// id, its revision and its operation, the zones and the ledgers their order; a record
    /// already held refuses.
    pub fn import(&self, exported: &Exported) -> Result<(), CatalogError> {
        self.database
            .transaction(|unit| {
                for zone in &exported.zones {
                    unit.execute(
                        "INSERT INTO permguard_zones
                             (id, name, created_at, updated_at, revision, operation, tenant)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)",
                        &[
                            &zone.id,
                            &zone.name,
                            &stored(zone.created_at)?,
                            &stored(zone.updated_at)?,
                            &stored(zone.revision)?,
                            &zone.operation,
                            &zone.tenant.to_string(),
                        ],
                    )?;
                }
                for ledger in &exported.ledgers {
                    let provenance = ledger
                        .provenance
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|_| {
                            Failure::Refused(CatalogError::backend("a provenance does not encode"))
                        })?;
                    unit.execute(
                        "INSERT INTO permguard_ledgers
                             (id, zone_id, name, default_ref, created_at, updated_at, revision,
                              operation, state, provenance)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                        &[
                            &ledger.id,
                            &ledger.zone_id,
                            &ledger.name,
                            &ledger.default_ref,
                            &stored(ledger.created_at)?,
                            &stored(ledger.updated_at)?,
                            &stored(ledger.revision)?,
                            &ledger.operation,
                            &match ledger.state {
                                LedgerState::Active => "active",
                                LedgerState::Archived => "archived",
                            },
                            &provenance,
                        ],
                    )?;
                }
                for tombstone in &exported.tombstones {
                    unit.execute(
                        "INSERT INTO permguard_catalog_tombstones
                             (id, zone_id, name, deleted_at, revision, operation, tenant)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)",
                        &[
                            &tombstone.id,
                            &tombstone.zone_id,
                            &tombstone.name,
                            &stored(tombstone.deleted_at)?,
                            &stored(tombstone.revision)?,
                            &tombstone.operation,
                            &tombstone.tenant.to_string(),
                        ],
                    )?;
                }
                let mut marks: Vec<(String, &String, u64)> = Vec::new();
                for (tenant, names) in &exported.zone_names {
                    for (name, reached) in names {
                        marks.push((zone_names(*tenant), name, *reached));
                    }
                }
                for (zone_id, names) in &exported.ledger_names {
                    for (name, reached) in names {
                        marks.push((ledger_names(zone_id), name, *reached));
                    }
                }
                for (tenant, paths) in &exported.ledger_paths {
                    for (name, reached) in paths {
                        marks.push((ledger_paths(*tenant), name, *reached));
                    }
                }
                for (scope, name, reached) in marks {
                    unit.execute(
                        "INSERT INTO permguard_catalog_marks (scope, name, reached)
                         VALUES ($1, $2, $3)",
                        &[&scope, name, &stored(reached)?],
                    )?;
                }
                Ok(())
            })
            .map_err(unanswered)?
    }
}

impl Catalog for PostgresCatalog {
    fn name(&self) -> &'static str {
        "postgresql"
    }

    fn create_zone_with(
        &self,
        name: &str,
        tenant: Tenant,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        validate_name(name)?;
        self.unit(|unit| {
            self.fenced(unit, write)?;
            // A deleted tenant never comes back by a new zone: read in the zone's own
            // serializable transaction, against the tenant's deletion.
            if tenant_tombstone(unit, tenant)?.is_some() {
                return refused(CatalogError::TenantDeleted { tenant });
            }
            if name_holder(unit, tenant, name)?.is_some() {
                return refused(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zones of the tenant `{tenant}`"),
                });
            }
            let at = permguard_core::time::unix_now();
            let zone = permguard_core::catalog::Zone {
                id: fresh(unit)?,
                name: name.to_owned(),
                tenant,
                created_at: at,
                updated_at: at,
                revision: first_revision_for(unit, &zone_names(tenant), name)?,
                operation: write.operation.map(str::to_owned),
            };
            unit.execute(
                "INSERT INTO permguard_zones
                     (id, name, created_at, updated_at, revision, operation, tenant)
                 VALUES ($1, $2, $3, $3, $4, $5, $6)",
                &[
                    &zone.id,
                    &zone.name,
                    &stored(at)?,
                    &stored(zone.revision)?,
                    &zone.operation,
                    &zone.tenant.to_string(),
                ],
            )?;
            Ok(zone)
        })
    }

    fn tenants(&self) -> Result<Vec<Tenant>, CatalogError> {
        self.unit(|unit| {
            let mut tenants = unit
                .query("SELECT DISTINCT tenant FROM permguard_zones", &[])?
                .iter()
                .map(|row| tenant_of(&row.get::<_, String>(0)))
                .collect::<Step<Vec<_>>>()?;
            tenants.sort();
            Ok(tenants)
        })
    }

    fn list_zones(
        &self,
        tenant: Tenant,
    ) -> Result<Vec<permguard_core::catalog::Zone>, CatalogError> {
        self.unit(|unit| {
            unit.query(
                &format!("SELECT {ZONE} FROM permguard_zones WHERE tenant = $1 ORDER BY position"),
                &[&tenant.to_string()],
            )?
            .iter()
            .map(zone_of)
            .collect()
        })
    }

    fn all_zones(&self) -> Result<Vec<permguard_core::catalog::Zone>, CatalogError> {
        self.unit(|unit| {
            unit.query(
                &format!("SELECT {ZONE} FROM permguard_zones ORDER BY position"),
                &[],
            )?
            .iter()
            .map(zone_of)
            .collect()
        })
    }

    fn get_zone(
        &self,
        tenant: Tenant,
        zone: &Selector,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        self.unit(|unit| require_zone(unit, tenant, zone))
    }

    fn rename_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        name: &str,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        validate_name(name)?;
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let found = find_zone(unit, tenant, zone)?;
            // The revision first: a change that expected another one applies nothing.
            if let Some(found) = &found
                && !write.admits(found.revision)
            {
                return refused(stale("zone", zone, found.revision));
            }
            let holder = name_holder(unit, tenant, name)?;
            if holder
                .as_ref()
                .is_some_and(|holder| found.as_ref().is_none_or(|found| found.id != holder.id))
            {
                return refused(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zones of the tenant `{tenant}`"),
                });
            }
            let Some(mut found) = found else {
                return refused(missing("zone", zone));
            };
            // A rename to the name it has changes nothing: no revision, no write.
            if found.name == name {
                return Ok(found);
            }
            mark_name(unit, &zone_names(tenant), &found.name, found.revision)?;
            // Its ledgers leave their paths under the old name with it: a zone that takes that
            // name later creates its ledgers above them. They take the paths under the new name
            // above every revision a ledger reached there, as a ledger created there would: a
            // change read from a ledger deleted under that path never matches them (BUG-0146).
            for row in unit.query(
                "SELECT id, name, revision FROM permguard_ledgers WHERE zone_id = $1",
                &[&found.id],
            )? {
                let (id, ledger): (String, String) = (row.get(0), row.get(1));
                let revision = number(&row, 2)?;
                mark_name(
                    unit,
                    &ledger_paths(tenant),
                    &path(&found.name, &ledger),
                    revision,
                )?;
                let floor = first_revision_for(unit, &ledger_paths(tenant), &path(name, &ledger))?;
                if revision < floor {
                    unit.execute(
                        "UPDATE permguard_ledgers SET revision = $2 WHERE id = $1",
                        &[&id, &stored(floor)?],
                    )?;
                }
            }
            found.name = name.to_owned();
            found.updated_at = permguard_core::time::unix_now();
            found.revision = found
                .revision
                .max(first_revision_for(unit, &zone_names(tenant), name)?.saturating_sub(1))
                + 1;
            found.operation = write.operation.map(str::to_owned);
            unit.execute(
                "UPDATE permguard_zones
                 SET name = $2, updated_at = $3, revision = $4, operation = $5 WHERE id = $1",
                &[
                    &found.id,
                    &found.name,
                    &stored(found.updated_at)?,
                    &stored(found.revision)?,
                    &found.operation,
                ],
            )?;
            Ok(found)
        })
    }

    fn delete_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let found = require_zone(unit, tenant, zone)?;
            if !write.admits(found.revision) {
                return refused(stale("zone", zone, found.revision));
            }
            let ledgers: i64 = unit
                .query_one(
                    "SELECT COUNT(*) FROM permguard_ledgers WHERE zone_id = $1",
                    &[&found.id],
                )?
                .get(0);
            if ledgers > 0 {
                return refused(CatalogError::NotEmpty {
                    zone: found.name.clone(),
                    ledgers: usize::try_from(ledgers).unwrap_or(usize::MAX),
                });
            }
            mark_name(unit, &zone_names(tenant), &found.name, found.revision)?;
            bury(
                unit,
                &found.id,
                None,
                &found.name,
                found.revision,
                found.tenant,
                write,
            )?;
            unit.execute("DELETE FROM permguard_zones WHERE id = $1", &[&found.id])?;
            Ok(found)
        })
    }

    fn create_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        validate_name(name)?;
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, tenant, zone)?;
            if find_ledger(unit, &owner.id, &Selector::Name(name.to_owned()))?.is_some() {
                return refused(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zone `{}`", owner.name),
                });
            }
            let at = permguard_core::time::unix_now();
            let ledger = Ledger {
                id: fresh(unit)?,
                zone_id: owner.id.clone(),
                name: name.to_owned(),
                default_ref: "main".to_owned(),
                created_at: at,
                updated_at: at,
                revision: first_revision_for(unit, &ledger_names(&owner.id), name)?.max(
                    first_revision_for(unit, &ledger_paths(tenant), &path(&owner.name, name))?,
                ),
                operation: write.operation.map(str::to_owned),
                state: LedgerState::Active,
                provenance: write.provenance.cloned(),
                import_incomplete: false,
            };
            let provenance = ledger
                .provenance
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| {
                    Failure::Refused(CatalogError::backend(format!(
                        "a provenance does not encode: {error}"
                    )))
                })?;
            unit.execute(
                "INSERT INTO permguard_ledgers
                     (id, zone_id, name, default_ref, created_at, updated_at, revision,
                      operation, state, provenance)
                 VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9)",
                &[
                    &ledger.id,
                    &ledger.zone_id,
                    &ledger.name,
                    &ledger.default_ref,
                    &stored(at)?,
                    &stored(ledger.revision)?,
                    &ledger.operation,
                    &ledger.state.as_str(),
                    &provenance,
                ],
            )?;
            Ok(ledger)
        })
    }

    fn list_ledgers(&self, tenant: Tenant, zone: &Selector) -> Result<Vec<Ledger>, CatalogError> {
        self.unit(|unit| {
            let owner = require_zone(unit, tenant, zone)?;
            unit.query(
                &format!(
                    "SELECT {LEDGER} FROM permguard_ledgers WHERE zone_id = $1 ORDER BY position"
                ),
                &[&owner.id],
            )?
            .iter()
            .map(ledger_of)
            .collect()
        })
    }

    fn holdings(&self) -> Result<(usize, usize), CatalogError> {
        self.unit(|unit| {
            let row = unit.query_one(
                "SELECT (SELECT COUNT(*) FROM permguard_zones),
                        (SELECT COUNT(*) FROM permguard_ledgers)",
                &[],
            )?;
            let count =
                |column| usize::try_from(number(&row, column)?).map_err(|_| unread("a count"));
            Ok((count(0)?, count(1)?))
        })
    }

    fn get_ledger(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
    ) -> Result<Ledger, CatalogError> {
        self.unit(|unit| {
            let owner = require_zone(unit, tenant, zone)?;
            find_ledger(unit, &owner.id, ledger)?
                .map_or_else(|| refused(missing("ledger", ledger)), Ok)
        })
    }

    fn rename_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        validate_name(name)?;
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, tenant, zone)?;
            let found = find_ledger(unit, &owner.id, ledger)?;
            if let Some(found) = &found
                && !write.admits(found.revision)
            {
                return refused(stale("ledger", ledger, found.revision));
            }
            let holder = find_ledger(unit, &owner.id, &Selector::Name(name.to_owned()))?;
            if holder
                .as_ref()
                .is_some_and(|holder| found.as_ref().is_none_or(|found| found.id != holder.id))
            {
                return refused(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zone `{}`", owner.name),
                });
            }
            let Some(mut found) = found else {
                return refused(missing("ledger", ledger));
            };
            // A rename to the name it has changes nothing: no revision, no write.
            if found.name == name {
                return Ok(found);
            }
            let names = ledger_names(&owner.id);
            mark_name(unit, &names, &found.name, found.revision)?;
            mark_name(
                unit,
                &ledger_paths(tenant),
                &path(&owner.name, &found.name),
                found.revision,
            )?;
            found.revision = found
                .revision
                .max(first_revision_for(unit, &names, name)?.saturating_sub(1))
                .max(
                    first_revision_for(unit, &ledger_paths(tenant), &path(&owner.name, name))?
                        .saturating_sub(1),
                )
                + 1;
            found.name = name.to_owned();
            found.updated_at = permguard_core::time::unix_now();
            found.operation = write.operation.map(str::to_owned);
            Self::rewrite(unit, found)
        })
    }

    fn delete_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, tenant, zone)?;
            let Some(found) = find_ledger(unit, &owner.id, ledger)? else {
                return refused(missing("ledger", ledger));
            };
            if !write.admits(found.revision) {
                return refused(stale("ledger", ledger, found.revision));
            }
            mark_name(unit, &ledger_names(&owner.id), &found.name, found.revision)?;
            mark_name(
                unit,
                &ledger_paths(tenant),
                &path(&owner.name, &found.name),
                found.revision,
            )?;
            bury(
                unit,
                &found.id,
                Some(&owner.id),
                &found.name,
                found.revision,
                owner.tenant,
                write,
            )?;
            unit.execute("DELETE FROM permguard_ledgers WHERE id = $1", &[&found.id])?;
            Ok(found)
        })
    }

    fn zone_tombstones(&self, tenant: Tenant) -> Result<Vec<Tombstone>, CatalogError> {
        self.unit(|unit| {
            unit.query(
                "SELECT id FROM permguard_catalog_tombstones
                 WHERE zone_id IS NULL AND tenant = $1 ORDER BY id",
                &[&tenant.to_string()],
            )?
            .into_iter()
            .map(|row| tombstone(unit, row.get(0), None))
            .filter_map(Result::transpose)
            .collect()
        })
    }

    fn tenant_tombstone(
        &self,
        tenant: Tenant,
    ) -> Result<Option<permguard_core::catalog::TenantTombstone>, CatalogError> {
        self.unit(|unit| tenant_tombstone(unit, tenant))
    }

    fn delete_tenant_with(
        &self,
        tombstone: &permguard_core::catalog::TenantTombstone,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::TenantTombstone, CatalogError> {
        self.unit(|unit| {
            if let Some(held) = tenant_tombstone(unit, tombstone.tenant)? {
                return Ok(held);
            }
            let zones: i64 = unit
                .query_one(
                    "SELECT COUNT(*) FROM permguard_zones WHERE tenant = $1",
                    &[&tombstone.tenant.to_string()],
                )?
                .get(0);
            if zones > 0 {
                return refused(CatalogError::TenantHoldsZones {
                    tenant: tombstone.tenant,
                    zones: usize::try_from(zones).unwrap_or(usize::MAX),
                });
            }
            let kept = permguard_core::catalog::TenantTombstone {
                operation: write.operation.map(str::to_owned),
                ..tombstone.clone()
            };
            unit.execute(
                "INSERT INTO permguard_catalog_tenant_tombstones
                     (tenant, deleted_at, generation, participants, operation)
                 VALUES ($1, $2, $3, $4, $5)",
                &[
                    &kept.tenant.to_string(),
                    &stored(kept.deleted_at)?,
                    &stored(kept.generation)?,
                    &kept.participants,
                    &kept.operation,
                ],
            )?;
            Ok(kept)
        })
    }

    fn zone_tombstone(
        &self,
        tenant: Tenant,
        zone_id: &str,
    ) -> Result<Option<Tombstone>, CatalogError> {
        self.unit(|unit| {
            Ok(tombstone(unit, zone_id, None)?.filter(|buried| buried.tenant == tenant))
        })
    }

    fn ledger_tombstone(
        &self,
        tenant: Tenant,
        zone_id: &str,
        ledger_id: &str,
    ) -> Result<Option<Tombstone>, CatalogError> {
        self.unit(|unit| {
            Ok(tombstone(unit, ledger_id, Some(zone_id))?.filter(|buried| buried.tenant == tenant))
        })
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), CatalogError> {
        self.unit(|unit| {
            if tenant_tombstone(unit, tenant)?.is_none() {
                return refused(CatalogError::backend(format!(
                    "the tenant {tenant} is not deleted: nothing of it is removed"
                )));
            }
            // The marks of its zones' ledgers' names, of its zone names and of its ledger paths,
            // then the tombstones of its zones and ledgers; its own tombstone stays.
            unit.execute(
                "DELETE FROM permguard_catalog_marks WHERE scope IN (
                     SELECT 'ledgers/' || id FROM permguard_catalog_tombstones
                     WHERE zone_id IS NULL AND tenant = $1)",
                &[&tenant.to_string()],
            )?;
            unit.execute(
                "DELETE FROM permguard_catalog_marks WHERE scope IN ($1, $2)",
                &[&zone_names(tenant), &ledger_paths(tenant)],
            )?;
            unit.execute(
                "DELETE FROM permguard_catalog_tombstones WHERE tenant = $1",
                &[&tenant.to_string()],
            )?;
            Ok(())
        })
    }

    fn set_ledger_state_with(
        &self,
        tenant: Tenant,
        zone: &Selector,
        ledger: &Selector,
        state: LedgerState,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, tenant, zone)?;
            let Some(mut found) = find_ledger(unit, &owner.id, ledger)? else {
                return refused(missing("ledger", ledger));
            };
            if !write.admits(found.revision) {
                return refused(stale("ledger", ledger, found.revision));
            }
            // A state it is already in changes nothing: no revision, no write.
            if found.state == state {
                return Ok(found);
            }
            found.state = state;
            found.updated_at = permguard_core::time::unix_now();
            found.revision += 1;
            found.operation = write.operation.map(str::to_owned);
            Self::rewrite(unit, found)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BUG-0452: a database that does not answer leaves the catalog unavailable, which a retry
    /// later serves; one that answered unreadably is a failure of the catalog.
    #[test]
    fn a_database_that_does_not_answer_leaves_the_catalog_unavailable() {
        let unavailable = unanswered(DbError::Unavailable("connection closed".to_owned()));
        assert!(
            matches!(&unavailable, CatalogError::Unavailable { detail } if detail.contains("connection closed")),
            "{unavailable:?}"
        );
        assert!(matches!(
            unanswered(DbError::Record("a row".to_owned())),
            CatalogError::Backend { .. }
        ));
    }
}
