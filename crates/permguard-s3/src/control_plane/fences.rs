// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`FenceStore`]: a tenant's fence one row of `permguard_fences`, a
//! replica's last mirror round one row of `permguard_fence_rounds`.
//!
//! | Rule of the contract                         | Kept by                                     |
//! | -------------------------------------------- | ------------------------------------------- |
//! | a fence is read at every call, on any instance | each read a query, nothing cached          |
//! | an update sees the one before it             | the read and the write in one serializable transaction |
//! | a refused update keeps nothing               | its transaction ended without a write       |

use std::cell::RefCell;

use permguard_control_plane::fences::{Failed, FenceRecord, FenceStore, Refused, Round, Updated};
use permguard_core::identifier::Tenant;
use permguard_postgres::{Database, Failure, Unit};

/// The fences of one database.
#[derive(Debug, Clone)]
pub struct PostgresFences {
    database: Database,
}

impl PostgresFences {
    /// The fences kept in `database`, whose schema is this build's.
    pub fn new(database: Database) -> Self {
        Self { database }
    }
}

fn decoded<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| format!("a fence record does not read: {error}"))
}

fn fence_of(unit: &Unit, tenant: Tenant) -> Result<Option<FenceRecord>, Failure<String>> {
    unit.query_opt(
        "SELECT record FROM permguard_fences WHERE tenant = $1",
        &[&tenant.to_string()],
    )?
    .map(|row| decoded(row.get(0)).map_err(Failure::Refused))
    .transpose()
}

impl FenceStore for PostgresFences {
    fn get(&self, tenant: Tenant) -> Result<Option<FenceRecord>, String> {
        self.database
            .transaction(|unit| fence_of(unit, tenant))
            .map_err(|error| error.to_string())?
    }

    fn list(&self) -> Result<Vec<FenceRecord>, String> {
        self.database
            .transaction(|unit| {
                unit.query("SELECT record FROM permguard_fences ORDER BY tenant", &[])?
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
            let mut record = fence_of(unit, tenant)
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
                    "INSERT INTO permguard_fences (tenant, generation, record)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (tenant) DO UPDATE
                         SET generation = EXCLUDED.generation, record = EXCLUDED.record",
                    &[&tenant.to_string(), &generation, &text],
                )?;
            }
            Ok(Updated { record, changed })
        });
        match outcome {
            Ok(result) => result,
            Err(error) => Err(Failed::Store(error.to_string())),
        }
    }

    fn round(&self, host_id: &str, plane_id: &str) -> Result<Option<Round>, String> {
        self.database
            .transaction(|unit| {
                unit.query_opt(
                    "SELECT record FROM permguard_fence_rounds WHERE host_id = $1 AND plane_id = $2",
                    &[&host_id, &plane_id],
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
                    "INSERT INTO permguard_fence_rounds (host_id, plane_id, record)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (host_id, plane_id) DO UPDATE SET record = EXCLUDED.record",
                    &[&round.host_id, &round.plane_id, &text],
                )?;
                Ok(())
            })
            .map_err(|error| error.to_string())?
    }
}
