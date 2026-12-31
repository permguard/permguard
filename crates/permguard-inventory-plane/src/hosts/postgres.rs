// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts on PostgreSQL: a row of `permguard_inventory_hosts` a Host, keyed by the Inventory
//! Plane's space and the `host_id`, as a volume keeps them at the root of `spaces/<plane_id>/data/`.
//! A change of one Host is one `SERIALIZABLE` transaction that reads the row for update, decides
//! and writes it: every instance behind one address answers, and a write runs once.

use permguard_core::Refusal;
use permguard_core::identifier::HostId;
use permguard_host::inventory::Ack;
use permguard_host::listed::Listed;
use permguard_host_core::ids::PlaneId;
use permguard_postgres::{Database, Failure};

use super::{Change, HostStore, Kept, StoreError};

/// The Hosts of the Inventory Plane's space `plane` in one database.
#[derive(Debug, Clone)]
pub struct PostgresHosts {
    database: Database,
    plane: PlaneId,
}

impl PostgresHosts {
    pub fn new(database: Database, plane: PlaneId) -> Self {
        Self { database, plane }
    }

    fn plane(&self) -> &[u8] {
        self.plane.as_bytes()
    }
}

fn failed(error: impl std::fmt::Display) -> StoreError {
    StoreError(format!("the Hosts on PostgreSQL: {error}"))
}

fn kept_of(row: &permguard_postgres::Row) -> Result<Kept, String> {
    Kept::read(&row.get::<_, Vec<u8>>(0))
}

impl HostStore for PostgresHosts {
    fn change(
        &self,
        host_id: HostId,
        change: Change<'_>,
    ) -> Result<Result<Ack, Refusal>, StoreError> {
        self.database
            .transaction(|unit| {
                let held = unit
                    .query_opt(
                        "SELECT kept FROM permguard_inventory_hosts
                         WHERE plane_id = $1 AND host_id = $2 FOR UPDATE",
                        &[&self.plane(), &host_id.hyphenated()],
                    )?
                    .map(|row| kept_of(&row))
                    .transpose()
                    .map_err(|error| Failure::Refused(crate::inventory::unavailable(&error)))?;
                let step = change(held).map_err(Failure::Refused)?;
                if let Some(kept) = &step.keep {
                    let body = kept
                        .encode()
                        .map_err(|error| Failure::Refused(crate::inventory::unavailable(&error)))?;
                    unit.execute(
                        "INSERT INTO permguard_inventory_hosts (plane_id, host_id, kept)
                         VALUES ($1, $2, $3)
                         ON CONFLICT (plane_id, host_id) DO UPDATE SET kept = EXCLUDED.kept",
                        &[&self.plane(), &host_id.hyphenated(), &body],
                    )?;
                }
                Ok(step.ack)
            })
            .map_err(failed)
    }

    fn get(&self, host_id: HostId) -> Result<Option<Kept>, StoreError> {
        let row = self
            .database
            .write(|unit| {
                unit.query_opt(
                    "SELECT kept FROM permguard_inventory_hosts
                     WHERE plane_id = $1 AND host_id = $2",
                    &[&self.plane(), &host_id.hyphenated()],
                )
            })
            .map_err(failed)?;
        row.map(|row| kept_of(&row).map_err(StoreError)).transpose()
    }

    fn all(&self) -> Result<Listed<Kept>, StoreError> {
        let rows = self
            .database
            .write(|unit| {
                unit.query(
                    "SELECT kept, host_id FROM permguard_inventory_hosts
                     WHERE plane_id = $1 ORDER BY host_id",
                    &[&self.plane()],
                )
            })
            .map_err(failed)?;
        let mut kept = Listed::default();
        for row in &rows {
            let named: String = row.get(1);
            // Named as a volume names it, below its directory of the Hosts.
            match HostId::parse_hyphenated(&named) {
                Some(_) => kept.push(kept_of(row).map_err(StoreError)?),
                None => kept.misname(format!("{}/{named}", super::files::DIRECTORY)),
            }
        }
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use permguard_host_postgres::testing::{scratch_for, server};

    #[test]
    fn the_hosts_keep_their_contract_on_postgresql() {
        let Some(server) = server("the_hosts_keep_their_contract_on_postgresql") else {
            return;
        };
        let scratch = scratch_for(&server, 8, &[crate::database::SCHEMA]);
        let plane = PlaneId::from_bytes([0x1a; 16]);
        crate::hosts::suite::contract(
            &PostgresHosts::new((*scratch.database).clone(), plane),
            &|name, kept| {
                let body = kept.encode().expect("encoded");
                scratch
                    .database
                    .write(|unit| {
                        unit.execute(
                            "INSERT INTO permguard_inventory_hosts (plane_id, host_id, kept)
                             VALUES ($1, $2, $3)",
                            &[&&plane.as_bytes()[..], &name, &body],
                        )
                    })
                    .expect("kept");
            },
        );
        // Another space of the same database keeps its own Hosts.
        let other =
            PostgresHosts::new((*scratch.database).clone(), PlaneId::from_bytes([0x2b; 16]));
        assert_eq!(other.all().expect("read").whole(), Ok(Vec::new()));
    }
}
