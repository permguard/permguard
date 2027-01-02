// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`FenceStore`]: a tenant's fence one row of `permguard_fences`, a
//! replica's last mirror round one row of `permguard_fence_rounds`, each under the plane id of the
//! Control Plane's space that keeps it, as a volume keeps them under `spaces/<plane_id>/data/fences/`
//! (`req1-iam-community.md`, Tenants on the volume, Every backend).
//!
//! | Rule of the contract                                | Kept by                                                  |
//! | --------------------------------------------------- | -------------------------------------------------------- |
//! | a fence is read at every call, on any instance      | each read a query, nothing cached                        |
//! | an update sees the one before it                    | the read and the write in one serializable transaction   |
//! | a refused update keeps nothing                      | its transaction ended without a write                    |
//! | a write is served by the fence where it commits     | the fence read in the write's transaction, [`FenceGuard`] |
//! | no write served under a fence commits after another | the write holds the row `FOR SHARE`, an update `FOR UPDATE` |
//!
//! A catalog write reads its tenant's fence in its own transaction, never from a cache
//! (`req1-iam-community.md`, Tenants): it first makes sure the tenant's row exists, an open fence
//! at generation 0 when none was kept, so there is always a row to hold, then reads it
//! `FOR SHARE`. An update of the fence takes the row `FOR UPDATE`, and so waits for every write
//! holding it to commit; a write that reaches the row after an update committed is not
//! serialized, runs again and reads the new fence. So a write the fence served commits before any
//! change of it, and a write it no longer serves commits nothing, on every instance.

use std::cell::RefCell;

use permguard_control_plane::catalog::postgres::{FenceGuard, Step};
use permguard_control_plane::catalog::{CatalogError, WriteFence};
use permguard_control_plane::fences::{
    Failed, FenceHold, FenceRecord, FenceStore, Refused, Round, Updated,
};
use permguard_core::identifier::{HostId, Tenant};
use permguard_host_core::ids::PlaneId;
use permguard_postgres::{Database, Failure, Row, Unit};

/// The fences of one Control Plane's space in one database.
#[derive(Debug, Clone)]
pub struct PostgresFences {
    database: Database,
    space: PlaneId,
}

impl PostgresFences {
    /// The fences of the space `space` kept in `database`, whose schema is this build's.
    pub fn new(database: Database, space: PlaneId) -> Self {
        Self { database, space }
    }

    fn space(&self) -> &[u8] {
        self.space.as_bytes()
    }
}

/// Whether `row` of `permguard_fence_rounds` is a round run since a backup was prepared
/// ([`Round::refreshed_as`]).
pub(crate) fn refreshed(row: &Row, prepared: u64) -> bool {
    let read = || -> Option<[String; 3]> {
        Some([
            row.try_get("host_id").ok()?,
            row.try_get("replica").ok()?,
            row.try_get("record").ok()?,
        ])
    };
    read().is_some_and(|[host_id, replica, record]| {
        Round::refreshed_as(&host_id, &replica, record.as_bytes(), prepared)
    })
}

fn decoded<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| format!("a fence record does not read: {error}"))
}

fn fence_of(
    unit: &Unit,
    space: &[u8],
    tenant: Tenant,
) -> Result<Option<FenceRecord>, Failure<String>> {
    unit.query_opt(
        "SELECT record FROM permguard_fences WHERE plane_id = $1 AND tenant = $2",
        &[&space, &tenant.to_string()],
    )?
    .map(|row| decoded(row.get(0)).map_err(Failure::Refused))
    .transpose()
}

/// The fence of `tenant` for its update: the row taken `FOR UPDATE`, so the update waits for
/// every write that holds it.
fn fence_for_update(
    unit: &Unit,
    space: &[u8],
    tenant: Tenant,
) -> Result<Option<FenceRecord>, Failure<String>> {
    unit.query_opt(
        "SELECT record FROM permguard_fences WHERE plane_id = $1 AND tenant = $2 FOR UPDATE",
        &[&space, &tenant.to_string()],
    )?
    .map(|row| decoded(row.get(0)).map_err(Failure::Refused))
    .transpose()
}

/// The fence of `tenant` as a write in `unit` is held to: the row made to exist, an open fence
/// when none was kept, and read `FOR SHARE`, held until `unit` ends.
fn fence_held(unit: &Unit, space: &[u8], tenant: Tenant) -> Result<FenceRecord, Failure<String>> {
    let open = serde_json::to_string(&FenceRecord::open(tenant))
        .map_err(|error| Failure::Refused(format!("a fence record does not encode: {error}")))?;
    unit.execute(
        "INSERT INTO permguard_fences (plane_id, tenant, generation, record)
         VALUES ($1, $2, 0, $3)
         ON CONFLICT (plane_id, tenant) DO NOTHING",
        &[&space, &tenant.to_string(), &open],
    )?;
    let row = unit.query_one(
        "SELECT record FROM permguard_fences WHERE plane_id = $1 AND tenant = $2 FOR SHARE",
        &[&space, &tenant.to_string()],
    )?;
    decoded(row.get(0)).map_err(Failure::Refused)
}

impl FenceGuard for PostgresFences {
    fn hold(&self, unit: &Unit, fence: WriteFence) -> Step<()> {
        let held =
            fence_held(unit, self.space(), fence.tenant).map_err(|failure| match failure {
                Failure::Db(error) => Failure::Db(error),
                Failure::Refused(detail) => Failure::Refused(CatalogError::backend(detail)),
            })?;
        if held.state.serves(fence.call) {
            Ok(())
        } else {
            Err(Failure::Refused(CatalogError::Fenced(held.fenced())))
        }
    }
}

impl FenceStore for PostgresFences {
    /// The write reads the fence in its own transaction and holds it there, [`FenceGuard`]: the
    /// catalog's through [`permguard_control_plane::catalog::postgres::PostgresCatalog::with_fences`], a push's
    /// ref update through [`crate::PostgresLedgers::with_fences`].
    fn hold_for_write(&self, _: WriteFence) -> Result<FenceHold<'_>, CatalogError> {
        Ok(FenceHold::in_the_writes_transaction())
    }

    fn get(&self, tenant: Tenant) -> Result<Option<FenceRecord>, String> {
        self.database
            .transaction(|unit| fence_of(unit, self.space(), tenant))
            .map_err(|error| error.to_string())?
    }

    fn list(&self) -> Result<Vec<FenceRecord>, String> {
        self.database
            .transaction(|unit| {
                unit.query(
                    "SELECT record FROM permguard_fences WHERE plane_id = $1 ORDER BY tenant",
                    &[&self.space()],
                )?
                .iter()
                .map(|row| decoded(row.get(0)).map_err(Failure::Refused))
                .collect::<Result<Vec<FenceRecord>, _>>()
            })
            .map_err(|error| error.to_string())?
    }

    fn update(
        &self,
        tenant: Tenant,
        change: &mut dyn FnMut(&mut FenceRecord) -> Result<bool, Refused>,
    ) -> Result<Updated, Failed> {
        // A transaction the database could not serialize runs again: the change reads the record
        // the second run reads.
        let change = RefCell::new(change);
        let outcome = self.database.transaction(|unit| {
            let mut record = fence_for_update(unit, self.space(), tenant)
                .map_err(|failure| match failure {
                    Failure::Db(error) => Failure::Db(error),
                    Failure::Refused(detail) => Failure::Refused(Failed::Store(detail)),
                })?
                .unwrap_or_else(|| FenceRecord::open(tenant));
            let changed = (change.borrow_mut())(&mut record)
                .map_err(|refused| Failure::Refused(Failed::Refused(refused)))?;
            if changed {
                let text = serde_json::to_string(&record).map_err(|error| {
                    Failure::Refused(Failed::Store(format!(
                        "a fence record does not encode: {error}"
                    )))
                })?;
                let generation = i64::try_from(record.generation).map_err(|_| {
                    Failure::Refused(Failed::Store(
                        "a generation past what the store keeps".to_owned(),
                    ))
                })?;
                unit.execute(
                    "INSERT INTO permguard_fences (plane_id, tenant, generation, record)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (plane_id, tenant) DO UPDATE
                         SET generation = EXCLUDED.generation, record = EXCLUDED.record",
                    &[&self.space(), &tenant.to_string(), &generation, &text],
                )?;
            }
            Ok(Updated { record, changed })
        });
        match outcome {
            Ok(result) => result,
            Err(error) => Err(Failed::Store(error.to_string())),
        }
    }

    fn round(&self, host_id: HostId, plane_id: &str) -> Result<Option<Round>, String> {
        self.database
            .transaction(|unit| {
                unit.query_opt(
                    "SELECT record FROM permguard_fence_rounds
                     WHERE plane_id = $1 AND host_id = $2 AND replica = $3",
                    &[&self.space(), &host_id.hyphenated(), &plane_id],
                )?
                .map(|row| decoded(row.get(0)).map_err(Failure::Refused))
                .transpose()
            })
            .map_err(|error| error.to_string())?
    }

    fn record_round(&self, round: &Round) -> Result<(), String> {
        let text = serde_json::to_string(round)
            .map_err(|error| format!("a round does not encode: {error}"))?;
        self.database
            .transaction::<(), String>(|unit| {
                unit.execute(
                    "INSERT INTO permguard_fence_rounds (plane_id, host_id, replica, record)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (plane_id, host_id, replica) DO UPDATE SET record = EXCLUDED.record",
                    &[&self.space(), &round.host_id.hyphenated(), &round.plane_id, &text],
                )?;
                Ok(())
            })
            .map_err(|error| error.to_string())?
    }
}
