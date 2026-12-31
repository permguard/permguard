// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`Catalog`]: the zones and the ledgers of one Control Plane's space
//! in one database.
//!
//! Every row names the space, `plane_id`, and the tenant it is of, as a volume keeps the catalog
//! under `spaces/<plane_id>/data/tenants/<tenant>/` (`req1-iam-community.md`, Tenants on the
//! volume, Every backend): a call opens only its space's rows, and a call for a tenant only that
//! tenant's.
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
    Catalog, CatalogError, CatalogId, Exported, FIRST_REVISION, Ledger, LedgerState, Provenance,
    ReplayedZone, Selector, Tombstone, Write, WriteFence, validate_name,
};
use permguard_core::identifier::{LedgerId, Tenant, Uuid, ZoneId};
use permguard_host_core::ids::PlaneId;
use permguard_postgres::Row;

use permguard_postgres::{Database, DbError, Failure, Unit};

/// One step of a unit of work: its value, or why the unit stops.
pub type Step<T> = Result<T, Failure<CatalogError>>;

/// The marks of the names a tenant's zones held.
const ZONE_NAMES: &str = "zones";
/// The marks of the paths `<zone name>/<ledger name>` a tenant's ledgers held.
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

/// The catalog of one Control Plane's space in one database.
#[derive(Debug, Clone)]
pub struct PostgresCatalog {
    database: Database,
    /// The space every row of this catalog names.
    space: PlaneId,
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

fn zone_id(text: &str) -> Step<ZoneId> {
    ZoneId::parse(text).ok_or_else(|| unread("a zone's id"))
}

fn ledger_id(text: &str) -> Step<LedgerId> {
    LedgerId::parse(text).ok_or_else(|| unread("a ledger's id"))
}

/// The id a tombstone keeps, of a zone or of a ledger.
fn buried_id(text: &str) -> Step<Uuid> {
    Uuid::parse(text).ok_or_else(|| unread("a tombstone's id"))
}

fn zone_of(row: &Row) -> Step<permguard_core::catalog::Zone> {
    Ok(permguard_core::catalog::Zone {
        id: zone_id(&row.get::<_, String>(0))?,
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
        id: ledger_id(&row.get::<_, String>(0))?,
        zone_id: zone_id(&row.get::<_, String>(1))?,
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

fn column<I>(selector: &Selector<I>) -> &'static str {
    match selector {
        Selector::Id(_) => "id",
        Selector::Name(_) => "name",
    }
}

/// The rows of one space: what every statement of the catalog names first.
#[derive(Clone, Copy)]
struct In<'a> {
    space: &'a [u8],
}

/// `tenant`'s zone `zone` names: a zone of another tenant is, to the call, one that does not exist.
fn find_zone(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    zone: &Selector<ZoneId>,
) -> Step<Option<permguard_core::catalog::Zone>> {
    unit.query_opt(
        &format!(
            "SELECT {ZONE} FROM permguard_zones
             WHERE plane_id = $1 AND tenant = $2 AND {} = $3",
            column(zone)
        ),
        &[&at.space, &tenant.to_string(), &zone.to_string()],
    )?
    .as_ref()
    .map(zone_of)
    .transpose()
}

/// The zone of `tenant` that holds `name`: a zone's name is unique within its tenant, its owner
/// (`req1-iam-community.md`, Management APIs), so no tenant learns another's zone names.
fn name_holder(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    name: &str,
) -> Step<Option<permguard_core::catalog::Zone>> {
    unit.query_opt(
        &format!(
            "SELECT {ZONE} FROM permguard_zones WHERE plane_id = $1 AND tenant = $2 AND name = $3"
        ),
        &[&at.space, &tenant.to_string(), &name],
    )?
    .as_ref()
    .map(zone_of)
    .transpose()
}

fn require_zone(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    zone: &Selector<ZoneId>,
) -> Step<permguard_core::catalog::Zone> {
    find_zone(unit, at, tenant, zone)?.map_or_else(|| refused(missing("zone", zone)), Ok)
}

/// The ledger `ledger` of `owner`, a zone of this space.
fn find_ledger(
    unit: &Unit,
    at: In<'_>,
    owner: &permguard_core::catalog::Zone,
    ledger: &Selector<LedgerId>,
) -> Step<Option<Ledger>> {
    unit.query_opt(
        &format!(
            "SELECT {LEDGER} FROM permguard_ledgers
             WHERE plane_id = $1 AND tenant = $2 AND zone_id = $3 AND {} = $4",
            column(ledger)
        ),
        &[
            &at.space,
            &owner.tenant.to_string(),
            &owner.id.to_string(),
            &ledger.to_string(),
        ],
    )?
    .as_ref()
    .map(ledger_of)
    .transpose()
}

fn missing<I: std::fmt::Display>(kind: &'static str, selector: &Selector<I>) -> CatalogError {
    CatalogError::NotFound {
        kind,
        selector: selector.to_string(),
    }
}

fn stale<I: std::fmt::Display>(
    kind: &'static str,
    selector: &Selector<I>,
    current: u64,
) -> CatalogError {
    CatalogError::RevisionConflict {
        kind,
        selector: selector.to_string(),
        current,
    }
}

fn ledger_names(zone_id: ZoneId) -> String {
    format!("ledgers/{zone_id}")
}

fn path(zone_name: &str, ledger_name: &str) -> String {
    format!("{zone_name}/{ledger_name}")
}

/// The revision a record of `tenant` created under `name` starts at: one above the highest any
/// record reached under it, [`FIRST_REVISION`] for a name never held.
fn first_revision_for(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    scope: &str,
    name: &str,
) -> Step<u64> {
    match unit.query_opt(
        "SELECT reached FROM permguard_catalog_marks
         WHERE plane_id = $1 AND tenant = $2 AND scope = $3 AND name = $4",
        &[&at.space, &tenant.to_string(), &scope, &name],
    )? {
        Some(row) => Ok(number(&row, 0)?.saturating_add(1)),
        None => Ok(FIRST_REVISION),
    }
}

/// Records that a record of `tenant` leaves `name` at `revision`, in the unit of work that moves it.
fn mark_name(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    scope: &str,
    name: &str,
    revision: u64,
) -> Step<()> {
    unit.execute(
        "INSERT INTO permguard_catalog_marks (plane_id, tenant, scope, name, reached)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (plane_id, tenant, scope, name) DO UPDATE
         SET reached = GREATEST(permguard_catalog_marks.reached, EXCLUDED.reached)",
        &[
            &at.space,
            &tenant.to_string(),
            &scope,
            &name,
            &stored(revision)?,
        ],
    )?;
    Ok(())
}

/// An id no zone or ledger of the space ever had: a UUIDv7 whose moment and random bits are the
/// database's.
fn fresh<I: CatalogId>(unit: &Unit, at: In<'_>) -> Step<I> {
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
        let id = Uuid::v7(number(&row, 1)?, random);
        let buried = unit
            .query_opt(
                "SELECT 1 FROM permguard_catalog_tombstones WHERE plane_id = $1 AND id = $2",
                &[&at.space, &id.to_string()],
            )?
            .is_some();
        if !buried {
            return Ok(I::from_uuid(id));
        }
    }
    refused(CatalogError::backend(
        "every id minted has a tombstone: the random source is not random",
    ))
}

#[allow(clippy::too_many_arguments)]
fn bury(
    unit: &Unit,
    at: In<'_>,
    id: Uuid,
    zone_id: Option<ZoneId>,
    name: &str,
    revision: u64,
    tenant: Tenant,
    write: &Write<'_>,
) -> Step<()> {
    unit.execute(
        "INSERT INTO permguard_catalog_tombstones
             (id, zone_id, name, deleted_at, revision, operation, tenant, plane_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        &[
            &id.to_string(),
            &zone_id.map(|zone_id| zone_id.to_string()),
            &name,
            &stored(permguard_core::time::unix_now())?,
            &stored(revision)?,
            &write.operation,
            &tenant.to_string(),
            &at.space,
        ],
    )?;
    Ok(())
}

/// Keeps `tombstone` as it was recorded: what a replayed deletion leaves.
fn entomb(unit: &Unit, at: In<'_>, tombstone: &Tombstone) -> Step<()> {
    unit.execute(
        "INSERT INTO permguard_catalog_tombstones
             (id, zone_id, name, deleted_at, revision, operation, tenant, plane_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        &[
            &tombstone.id.to_string(),
            &tombstone.zone_id.map(|zone_id| zone_id.to_string()),
            &tombstone.name,
            &stored(tombstone.deleted_at)?,
            &stored(tombstone.revision)?,
            &tombstone.operation,
            &tombstone.tenant.to_string(),
            &at.space,
        ],
    )?;
    Ok(())
}

/// The ledgers of the zone `zone_id`, renamed from `from` to `to`, leave their paths under the
/// old name with it: a zone that takes that name later creates its ledgers above them. They take
/// the paths under the new name above every revision a ledger reached there, as a ledger created
/// there would: a change read from a ledger deleted under that path never matches them
/// (BUG-0146).
fn move_ledger_paths(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    zone_id: ZoneId,
    from: &str,
    to: &str,
) -> Step<()> {
    for row in unit.query(
        "SELECT id, name, revision FROM permguard_ledgers
         WHERE plane_id = $1 AND tenant = $2 AND zone_id = $3",
        &[&at.space, &tenant.to_string(), &zone_id.to_string()],
    )? {
        let (id, ledger): (String, String) = (row.get(0), row.get(1));
        let revision = number(&row, 2)?;
        mark_name(
            unit,
            at,
            tenant,
            LEDGER_PATHS,
            &path(from, &ledger),
            revision,
        )?;
        let floor = first_revision_for(unit, at, tenant, LEDGER_PATHS, &path(to, &ledger))?;
        if revision < floor {
            unit.execute(
                "UPDATE permguard_ledgers SET revision = $2
                 WHERE plane_id = $3 AND tenant = $4 AND id = $1",
                &[&id, &stored(floor)?, &at.space, &tenant.to_string()],
            )?;
        }
    }
    Ok(())
}

/// What the zone or ledger `id` of `tenant` left, `zone_id` its zone for a ledger.
fn tombstone(
    unit: &Unit,
    at: In<'_>,
    tenant: Tenant,
    id: Uuid,
    zone_id: Option<ZoneId>,
) -> Step<Option<Tombstone>> {
    unit.query_opt(
        "SELECT id, zone_id, name, deleted_at, revision, operation, tenant
         FROM permguard_catalog_tombstones
         WHERE plane_id = $1 AND tenant = $2 AND id = $3 AND zone_id IS NOT DISTINCT FROM $4",
        &[
            &at.space,
            &tenant.to_string(),
            &id.to_string(),
            &zone_id.map(|zone_id| zone_id.to_string()),
        ],
    )?
    .map(|row| {
        Ok(Tombstone {
            id: buried_id(&row.get::<_, String>(0))?,
            zone_id: row
                .get::<_, Option<String>>(1)
                .map(|text| self::zone_id(&text))
                .transpose()?,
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
    at: In<'_>,
    tenant: Tenant,
) -> Step<Option<permguard_core::catalog::TenantTombstone>> {
    unit.query_opt(
        "SELECT deleted_at, generation, participants, operation
         FROM permguard_catalog_tenant_tombstones WHERE plane_id = $1 AND tenant = $2",
        &[&at.space, &tenant.to_string()],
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
    /// The catalog of the Control Plane's space `space` in `database`, whose schema is this
    /// build's.
    pub fn new(database: Database, space: PlaneId) -> Self {
        Self {
            database,
            space,
            fences: None,
        }
    }

    /// The rows of this catalog's space.
    fn at(&self) -> In<'_> {
        In {
            space: self.space.as_bytes(),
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

    /// Writes `ledger`, of `tenant`, over the row of its id and answers it.
    fn rewrite(unit: &Unit, at: In<'_>, tenant: Tenant, ledger: Ledger) -> Step<Ledger> {
        unit.execute(
            "UPDATE permguard_ledgers
             SET name = $2, updated_at = $3, revision = $4, operation = $5, state = $6
             WHERE id = $1 AND plane_id = $7 AND tenant = $8",
            &[
                &ledger.id.to_string(),
                &ledger.name,
                &stored(ledger.updated_at)?,
                &stored(ledger.revision)?,
                &ledger.operation,
                &ledger.state.as_str(),
                &at.space,
                &tenant.to_string(),
            ],
        )?;
        Ok(ledger)
    }
}

impl PostgresCatalog {
    /// Writes `exported`, as another backend held it, in one transaction: the import of a
    /// volume (iteration 03, WP-27.6), into a database no server is using. Each record keeps its
    /// id, its revision and its operation, the zones and the ledgers their order, each under its
    /// tenant in this catalog's space; a record already held refuses. The marks of a zone's
    /// ledger names go under the zone's tenant, read from the zone or its tombstone: a zone
    /// neither holds is one whose id is never minted again, so its marks guard nothing.
    pub fn import(&self, exported: &Exported) -> Result<(), CatalogError> {
        let at = self.at();
        let mut tenants: std::collections::BTreeMap<ZoneId, Tenant> = exported
            .zones
            .iter()
            .map(|zone| (zone.id, zone.tenant))
            .collect();
        for buried in exported
            .tombstones
            .iter()
            .filter(|buried| buried.zone_id.is_none())
        {
            tenants
                .entry(ZoneId::from_uuid(buried.id))
                .or_insert(buried.tenant);
        }
        self.database
            .transaction(|unit| {
                for zone in &exported.zones {
                    unit.execute(
                        "INSERT INTO permguard_zones
                             (plane_id, id, name, created_at, updated_at, revision, operation,
                              tenant)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &[
                            &at.space,
                            &zone.id.to_string(),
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
                    let Some(tenant) = tenants.get(&ledger.zone_id) else {
                        return refused(CatalogError::backend(format!(
                            "the ledger {} names a zone the catalog does not hold",
                            ledger.id
                        )));
                    };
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
                             (plane_id, tenant, id, zone_id, name, default_ref, created_at,
                              updated_at, revision, operation, state, provenance)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                        &[
                            &at.space,
                            &tenant.to_string(),
                            &ledger.id.to_string(),
                            &ledger.zone_id.to_string(),
                            &ledger.name,
                            &ledger.default_ref,
                            &stored(ledger.created_at)?,
                            &stored(ledger.updated_at)?,
                            &stored(ledger.revision)?,
                            &ledger.operation,
                            &ledger.state.as_str(),
                            &provenance,
                        ],
                    )?;
                }
                for tombstone in &exported.tombstones {
                    unit.execute(
                        "INSERT INTO permguard_catalog_tombstones
                             (plane_id, id, zone_id, name, deleted_at, revision, operation, tenant)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &[
                            &at.space,
                            &tombstone.id.to_string(),
                            &tombstone.zone_id.map(|zone_id| zone_id.to_string()),
                            &tombstone.name,
                            &stored(tombstone.deleted_at)?,
                            &stored(tombstone.revision)?,
                            &tombstone.operation,
                            &tombstone.tenant.to_string(),
                        ],
                    )?;
                }
                let mut marks: Vec<(Tenant, String, &String, u64)> = Vec::new();
                for (tenant, names) in &exported.zone_names {
                    for (name, reached) in names {
                        marks.push((*tenant, ZONE_NAMES.to_owned(), name, *reached));
                    }
                }
                for (zone_id, names) in &exported.ledger_names {
                    let Some(tenant) = tenants.get(zone_id) else {
                        continue;
                    };
                    for (name, reached) in names {
                        marks.push((*tenant, ledger_names(*zone_id), name, *reached));
                    }
                }
                for (tenant, paths) in &exported.ledger_paths {
                    for (name, reached) in paths {
                        marks.push((*tenant, LEDGER_PATHS.to_owned(), name, *reached));
                    }
                }
                for (tenant, scope, name, reached) in marks {
                    unit.execute(
                        "INSERT INTO permguard_catalog_marks (plane_id, tenant, scope, name, reached)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[
                            &at.space,
                            &tenant.to_string(),
                            &scope,
                            name,
                            &stored(reached)?,
                        ],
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
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            // A deleted tenant never comes back by a new zone: read in the zone's own
            // serializable transaction, against the tenant's deletion.
            if tenant_tombstone(unit, at, tenant)?.is_some() {
                return refused(CatalogError::TenantDeleted { tenant });
            }
            if name_holder(unit, at, tenant, name)?.is_some() {
                return refused(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zones of the tenant `{tenant}`"),
                });
            }
            let at_time = permguard_core::time::unix_now();
            let zone = permguard_core::catalog::Zone {
                id: fresh(unit, at)?,
                name: name.to_owned(),
                tenant,
                created_at: at_time,
                updated_at: at_time,
                revision: first_revision_for(unit, at, tenant, ZONE_NAMES, name)?,
                operation: write.operation.map(str::to_owned),
            };
            unit.execute(
                "INSERT INTO permguard_zones
                     (plane_id, id, name, created_at, updated_at, revision, operation, tenant)
                 VALUES ($1, $2, $3, $4, $4, $5, $6, $7)",
                &[
                    &at.space,
                    &zone.id.to_string(),
                    &zone.name,
                    &stored(at_time)?,
                    &stored(zone.revision)?,
                    &zone.operation,
                    &zone.tenant.to_string(),
                ],
            )?;
            Ok(zone)
        })
    }

    fn tenants(&self) -> Result<Vec<Tenant>, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            let mut tenants = unit
                .query(
                    "SELECT DISTINCT tenant FROM permguard_zones WHERE plane_id = $1",
                    &[&at.space],
                )?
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
        let at = self.at();
        self.unit(|unit| {
            unit.query(
                &format!(
                    "SELECT {ZONE} FROM permguard_zones WHERE plane_id = $1 AND tenant = $2
                     ORDER BY position"
                ),
                &[&at.space, &tenant.to_string()],
            )?
            .iter()
            .map(zone_of)
            .collect()
        })
    }

    fn get_zone(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        let at = self.at();
        self.unit(|unit| require_zone(unit, at, tenant, zone))
    }

    fn rename_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        name: &str,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        validate_name(name)?;
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let found = find_zone(unit, at, tenant, zone)?;
            // The revision first: a change that expected another one applies nothing.
            if let Some(found) = &found
                && !write.admits(found.revision)
            {
                return refused(stale("zone", zone, found.revision));
            }
            let holder = name_holder(unit, at, tenant, name)?;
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
            mark_name(unit, at, tenant, ZONE_NAMES, &found.name, found.revision)?;
            move_ledger_paths(unit, at, tenant, found.id, &found.name, name)?;
            found.name = name.to_owned();
            found.updated_at = permguard_core::time::unix_now();
            found.revision = found
                .revision
                .max(first_revision_for(unit, at, tenant, ZONE_NAMES, name)?.saturating_sub(1))
                + 1;
            found.operation = write.operation.map(str::to_owned);
            unit.execute(
                "UPDATE permguard_zones
                 SET name = $2, updated_at = $3, revision = $4, operation = $5
                 WHERE plane_id = $6 AND tenant = $7 AND id = $1",
                &[
                    &found.id.to_string(),
                    &found.name,
                    &stored(found.updated_at)?,
                    &stored(found.revision)?,
                    &found.operation,
                    &at.space,
                    &tenant.to_string(),
                ],
            )?;
            Ok(found)
        })
    }

    fn delete_zone_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let found = require_zone(unit, at, tenant, zone)?;
            if !write.admits(found.revision) {
                return refused(stale("zone", zone, found.revision));
            }
            let ledgers: i64 = unit
                .query_one(
                    "SELECT COUNT(*) FROM permguard_ledgers
                     WHERE plane_id = $1 AND tenant = $2 AND zone_id = $3",
                    &[&at.space, &tenant.to_string(), &found.id.to_string()],
                )?
                .get(0);
            if ledgers > 0 {
                return refused(CatalogError::NotEmpty {
                    zone: found.name.clone(),
                    ledgers: usize::try_from(ledgers).unwrap_or(usize::MAX),
                });
            }
            mark_name(unit, at, tenant, ZONE_NAMES, &found.name, found.revision)?;
            bury(
                unit,
                at,
                found.id.uuid(),
                None,
                &found.name,
                found.revision,
                found.tenant,
                write,
            )?;
            unit.execute(
                "DELETE FROM permguard_zones WHERE plane_id = $1 AND tenant = $2 AND id = $3",
                &[&at.space, &tenant.to_string(), &found.id.to_string()],
            )?;
            Ok(found)
        })
    }

    fn create_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        validate_name(name)?;
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, at, tenant, zone)?;
            if find_ledger(unit, at, &owner, &Selector::Name(name.to_owned()))?.is_some() {
                return refused(CatalogError::NameTaken {
                    name: name.to_owned(),
                    scope: format!("the zone `{}`", owner.name),
                });
            }
            let at_time = permguard_core::time::unix_now();
            let ledger = Ledger {
                id: fresh(unit, at)?,
                zone_id: owner.id,
                name: name.to_owned(),
                default_ref: "main".to_owned(),
                created_at: at_time,
                updated_at: at_time,
                revision: first_revision_for(unit, at, tenant, &ledger_names(owner.id), name)?.max(
                    first_revision_for(unit, at, tenant, LEDGER_PATHS, &path(&owner.name, name))?,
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
                     (plane_id, tenant, id, zone_id, name, default_ref, created_at, updated_at,
                      revision, operation, state, provenance)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8, $9, $10, $11)",
                &[
                    &at.space,
                    &tenant.to_string(),
                    &ledger.id.to_string(),
                    &ledger.zone_id.to_string(),
                    &ledger.name,
                    &ledger.default_ref,
                    &stored(at_time)?,
                    &stored(ledger.revision)?,
                    &ledger.operation,
                    &ledger.state.as_str(),
                    &provenance,
                ],
            )?;
            Ok(ledger)
        })
    }

    fn list_ledgers(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
    ) -> Result<Vec<Ledger>, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            let owner = require_zone(unit, at, tenant, zone)?;
            unit.query(
                &format!(
                    "SELECT {LEDGER} FROM permguard_ledgers
                     WHERE plane_id = $1 AND tenant = $2 AND zone_id = $3 ORDER BY position"
                ),
                &[&at.space, &tenant.to_string(), &owner.id.to_string()],
            )?
            .iter()
            .map(ledger_of)
            .collect()
        })
    }

    fn holdings(&self) -> Result<(usize, usize), CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            let row = unit.query_one(
                "SELECT (SELECT COUNT(*) FROM permguard_zones WHERE plane_id = $1),
                        (SELECT COUNT(*) FROM permguard_ledgers WHERE plane_id = $1)",
                &[&at.space],
            )?;
            let count =
                |column| usize::try_from(number(&row, column)?).map_err(|_| unread("a count"));
            Ok((count(0)?, count(1)?))
        })
    }

    fn get_ledger(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
    ) -> Result<Ledger, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            let owner = require_zone(unit, at, tenant, zone)?;
            find_ledger(unit, at, &owner, ledger)?
                .map_or_else(|| refused(missing("ledger", ledger)), Ok)
        })
    }

    fn rename_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        name: &str,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        validate_name(name)?;
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, at, tenant, zone)?;
            let found = find_ledger(unit, at, &owner, ledger)?;
            if let Some(found) = &found
                && !write.admits(found.revision)
            {
                return refused(stale("ledger", ledger, found.revision));
            }
            let holder = find_ledger(unit, at, &owner, &Selector::Name(name.to_owned()))?;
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
            let names = ledger_names(owner.id);
            mark_name(unit, at, tenant, &names, &found.name, found.revision)?;
            mark_name(
                unit,
                at,
                tenant,
                LEDGER_PATHS,
                &path(&owner.name, &found.name),
                found.revision,
            )?;
            found.revision = found
                .revision
                .max(first_revision_for(unit, at, tenant, &names, name)?.saturating_sub(1))
                .max(
                    first_revision_for(unit, at, tenant, LEDGER_PATHS, &path(&owner.name, name))?
                        .saturating_sub(1),
                )
                + 1;
            found.name = name.to_owned();
            found.updated_at = permguard_core::time::unix_now();
            found.operation = write.operation.map(str::to_owned);
            Self::rewrite(unit, at, tenant, found)
        })
    }

    fn delete_ledger_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, at, tenant, zone)?;
            let Some(found) = find_ledger(unit, at, &owner, ledger)? else {
                return refused(missing("ledger", ledger));
            };
            if !write.admits(found.revision) {
                return refused(stale("ledger", ledger, found.revision));
            }
            mark_name(
                unit,
                at,
                tenant,
                &ledger_names(owner.id),
                &found.name,
                found.revision,
            )?;
            mark_name(
                unit,
                at,
                tenant,
                LEDGER_PATHS,
                &path(&owner.name, &found.name),
                found.revision,
            )?;
            bury(
                unit,
                at,
                found.id.uuid(),
                Some(owner.id),
                &found.name,
                found.revision,
                owner.tenant,
                write,
            )?;
            unit.execute(
                "DELETE FROM permguard_ledgers WHERE plane_id = $1 AND tenant = $2 AND id = $3",
                &[&at.space, &tenant.to_string(), &found.id.to_string()],
            )?;
            Ok(found)
        })
    }

    fn zone_tombstones(&self, tenant: Tenant) -> Result<Vec<Tombstone>, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            unit.query(
                "SELECT id FROM permguard_catalog_tombstones
                 WHERE plane_id = $1 AND tenant = $2 AND zone_id IS NULL ORDER BY id",
                &[&at.space, &tenant.to_string()],
            )?
            .into_iter()
            .map(|row| tombstone(unit, at, tenant, buried_id(row.get(0))?, None))
            .filter_map(Result::transpose)
            .collect()
        })
    }

    fn tenant_tombstone(
        &self,
        tenant: Tenant,
    ) -> Result<Option<permguard_core::catalog::TenantTombstone>, CatalogError> {
        let at = self.at();
        self.unit(|unit| tenant_tombstone(unit, at, tenant))
    }

    fn delete_tenant_with(
        &self,
        tombstone: &permguard_core::catalog::TenantTombstone,
        write: &Write<'_>,
    ) -> Result<permguard_core::catalog::TenantTombstone, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            if let Some(held) = tenant_tombstone(unit, at, tombstone.tenant)? {
                return Ok(held);
            }
            let zones: i64 = unit
                .query_one(
                    "SELECT COUNT(*) FROM permguard_zones WHERE plane_id = $1 AND tenant = $2",
                    &[&at.space, &tombstone.tenant.to_string()],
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
                     (plane_id, tenant, deleted_at, generation, participants, operation)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &at.space,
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

    fn replay_zone(&self, change: &ReplayedZone, write: &Write<'_>) -> Result<(), CatalogError> {
        let at = self.at();
        let (tenant, id) = match change {
            ReplayedZone::Created(zone) | ReplayedZone::Renamed(zone) => (zone.tenant, zone.id),
            ReplayedZone::Deleted(tombstone) => (tombstone.tenant, ZoneId::from_uuid(tombstone.id)),
        };
        let selector = Selector::Id(id);
        let operation = write.operation.map(str::to_owned);
        self.unit(|unit| {
            let held = find_zone(unit, at, tenant, &selector)?;
            let buried = tombstone(unit, at, tenant, id.uuid(), None)?.is_some();
            let taken = |name: &str| -> Step<()> {
                match name_holder(unit, at, tenant, name)? {
                    Some(holder) if holder.id != id => refused(CatalogError::NameTaken {
                        name: name.to_owned(),
                        scope: format!("the zones of the tenant `{tenant}`"),
                    }),
                    _ => Ok(()),
                }
            };
            let Some(found) = held else {
                return match change {
                    // An empty zone: what a ledger of it held is the storage's recovery point.
                    ReplayedZone::Created(zone) if !buried => {
                        taken(&zone.name)?;
                        unit.execute(
                            "INSERT INTO permguard_zones
                                 (plane_id, id, name, created_at, updated_at, revision, operation,
                                  tenant)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                            &[
                                &at.space,
                                &zone.id.to_string(),
                                &zone.name,
                                &stored(zone.created_at)?,
                                &stored(zone.updated_at)?,
                                &stored(zone.revision)?,
                                &operation,
                                &tenant.to_string(),
                            ],
                        )?;
                        Ok(())
                    }
                    _ if buried => Ok(()),
                    _ => refused(missing("zone", &selector)),
                };
            };
            match change {
                ReplayedZone::Created(_) => Ok(()),
                ReplayedZone::Renamed(zone) => {
                    if found.name == zone.name && found.revision >= zone.revision {
                        return Ok(());
                    }
                    taken(&zone.name)?;
                    mark_name(unit, at, tenant, ZONE_NAMES, &found.name, found.revision)?;
                    move_ledger_paths(unit, at, tenant, found.id, &found.name, &zone.name)?;
                    unit.execute(
                        "UPDATE permguard_zones
                         SET name = $2, updated_at = $3, revision = $4, operation = $5
                         WHERE plane_id = $6 AND tenant = $7 AND id = $1",
                        &[
                            &found.id.to_string(),
                            &zone.name,
                            &stored(zone.updated_at)?,
                            &stored(found.revision.max(zone.revision))?,
                            &operation,
                            &at.space,
                            &tenant.to_string(),
                        ],
                    )?;
                    Ok(())
                }
                // A deletion, its ledgers with it: each tombstoned, then the zone.
                ReplayedZone::Deleted(deleted) => {
                    for row in unit.query(
                        "SELECT id, name, revision FROM permguard_ledgers
                         WHERE plane_id = $1 AND tenant = $2 AND zone_id = $3",
                        &[&at.space, &tenant.to_string(), &found.id.to_string()],
                    )? {
                        let (ledger, name): (String, String) = (row.get(0), row.get(1));
                        let revision = number(&row, 2)?;
                        mark_name(unit, at, tenant, &ledger_names(found.id), &name, revision)?;
                        mark_name(
                            unit,
                            at,
                            tenant,
                            LEDGER_PATHS,
                            &path(&found.name, &name),
                            revision,
                        )?;
                        entomb(
                            unit,
                            at,
                            &Tombstone {
                                id: buried_id(&ledger)?,
                                zone_id: Some(found.id),
                                name,
                                deleted_at: deleted.deleted_at,
                                revision,
                                operation: operation.clone(),
                                tenant,
                            },
                        )?;
                    }
                    unit.execute(
                        "DELETE FROM permguard_ledgers
                         WHERE plane_id = $1 AND tenant = $2 AND zone_id = $3",
                        &[&at.space, &tenant.to_string(), &found.id.to_string()],
                    )?;
                    mark_name(unit, at, tenant, ZONE_NAMES, &found.name, found.revision)?;
                    entomb(
                        unit,
                        at,
                        &Tombstone {
                            operation: operation.clone(),
                            ..deleted.clone()
                        },
                    )?;
                    unit.execute(
                        "DELETE FROM permguard_zones
                         WHERE plane_id = $1 AND tenant = $2 AND id = $3",
                        &[&at.space, &tenant.to_string(), &found.id.to_string()],
                    )?;
                    Ok(())
                }
            }
        })
    }

    fn zone_tombstone(
        &self,
        tenant: Tenant,
        zone_id: ZoneId,
    ) -> Result<Option<Tombstone>, CatalogError> {
        let at = self.at();
        self.unit(|unit| tombstone(unit, at, tenant, zone_id.uuid(), None))
    }

    fn ledger_tombstone(
        &self,
        tenant: Tenant,
        zone_id: ZoneId,
        ledger_id: LedgerId,
    ) -> Result<Option<Tombstone>, CatalogError> {
        let at = self.at();
        self.unit(|unit| tombstone(unit, at, tenant, ledger_id.uuid(), Some(zone_id)))
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            if tenant_tombstone(unit, at, tenant)?.is_none() {
                return refused(CatalogError::backend(format!(
                    "the tenant {tenant} is not deleted: nothing of it is removed"
                )));
            }
            // Every mark of its names and the tombstones of its zones and ledgers, its rows of
            // the space whole; its own tombstone stays.
            for table in ["permguard_catalog_marks", "permguard_catalog_tombstones"] {
                unit.execute(
                    &format!("DELETE FROM {table} WHERE plane_id = $1 AND tenant = $2"),
                    &[&at.space, &tenant.to_string()],
                )?;
            }
            Ok(())
        })
    }

    fn set_ledger_state_with(
        &self,
        tenant: Tenant,
        zone: &Selector<ZoneId>,
        ledger: &Selector<LedgerId>,
        state: LedgerState,
        write: &Write<'_>,
    ) -> Result<Ledger, CatalogError> {
        let at = self.at();
        self.unit(|unit| {
            self.fenced(unit, write)?;
            let owner = require_zone(unit, at, tenant, zone)?;
            let Some(mut found) = find_ledger(unit, at, &owner, ledger)? else {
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
            Self::rewrite(unit, at, tenant, found)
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
