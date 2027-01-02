// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A table on PostgreSQL, every row keyed by the Authority Plane's space as a volume keeps it under
//! `spaces/<plane_id>/data/` (`req1-iam-community.md` Tenants on the volume): its revision a row of
//! `permguard_authority_revisions`, the operations that changed it rows of
//! `permguard_authority_state_operations`.
//!
//! | Kind            | Its items                                                                         | Its tenants' revisions                 |
//! | --------------- | --------------------------------------------------------------------------------- | -------------------------------------- |
//! | the space's own | `permguard_authority_state` by store, its terms `permguard_authority_state_terms` | none                                   |
//! | the tenants'    | a table of `0001`, `tenant` beside `plane_id` in its key, its terms a `text[]`    | `permguard_authority_tenant_revisions` |
//!
//! | Rule of the contract                         | Kept by                                                  |
//! | -------------------------------------------- | -------------------------------------------------------- |
//! | one change is all of its items or none       | one transaction                                          |
//! | the revision rises by one with every change  | the table's revision row, raised in that transaction     |
//! | each tenant's revision rises with its change | the tenant's row, raised in that transaction             |
//! | an item never moves to another tenant        | the row a change replaces answers its tenant, or refuses |
//! | one tenant's read reads no other's           | `tenant` in the key of every row of a tenant's data      |
//!
//! Inside a unit of work of its thread, the token's transaction or an operation's, every call is
//! part of it.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::{OperationId, PlaneId};
use permguard_postgres::{Database, DbError, Failure, Unit};

use super::{Item, Revised, StateError, Table, Written, named, placed, tenants};
use crate::layout;

impl From<DbError> for StateError {
    fn from(error: DbError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// Every store of the Authority Plane's space that keeps a revision row: its tokens, and each
/// table of its state.
const REVISED: [&str; 8] = [
    "tokens",
    layout::IDENTITY_SOURCES,
    layout::IDENTITIES,
    crate::identities::MOVES,
    crate::authority::PUBLISHED_STORE,
    crate::authority::PLANS_STORE,
    crate::revocations::STORE,
    crate::successions::STORE,
];

/// The tables of `0001` that hold the tenants' data, each a table of the tenants' here.
const TENANT_TABLES: [&str; 2] = [layout::tables::IDENTITY_SOURCES, layout::tables::IDENTITIES];

/// Makes the revision rows of the Authority Plane's space `plane`, each at nothing, where the
/// space has none yet: what its stores raise. Run before any store of the space is used; run
/// again, it changes nothing.
pub fn open_space(database: &Database, plane: &PlaneId) -> Result<(), DbError> {
    let stores: Vec<&str> = REVISED.to_vec();
    database.write(|unit| {
        unit.execute(
            "INSERT INTO permguard_authority_revisions (plane_id, store, revision)
             SELECT $1, store, 0 FROM unnest($2::text[]) AS store
             ON CONFLICT (plane_id, store) DO NOTHING",
            &[&plane.as_bytes().as_slice(), &stores],
        )
        .map(|_| ())
    })
}

/// The space the tests keep the Authority Plane's state in, its rows made in `database`.
#[cfg(test)]
pub(crate) fn space(database: &Database) -> PlaneId {
    let plane = PlaneId::from_bytes([0xa5; 16]);
    open_space(database, &plane).unwrap_or_else(|error| panic!("the space's rows: {error}"));
    plane
}

/// Where a table's items are kept.
#[derive(Debug, Clone, Copy)]
enum Rows {
    /// The space's own: rows of `permguard_authority_state` under the table's store.
    Space,
    /// The tenants': rows of this table of `0001`.
    Tenants(&'static str),
}

/// A table of the Authority Plane's space `plane` of one database: `store` names it among the
/// Authority Plane's.
#[derive(Debug, Clone)]
pub struct PostgresTable<T> {
    database: Database,
    plane: PlaneId,
    store: &'static str,
    rows: Rows,
    item: PhantomData<fn() -> T>,
}

fn unreadable(error: impl std::fmt::Display) -> Failure<StateError> {
    Failure::Refused(StateError::Unavailable(format!(
        "an item the table holds does not read: {error}"
    )))
}

fn refused(detail: String) -> Failure<StateError> {
    Failure::Refused(StateError::Invalid(detail))
}

impl<T: Item> PostgresTable<T> {
    /// The table of the space's own state `store` of the space `plane` of `database`, whose schema
    /// is this build's and whose rows of the space are made ([`open_space`]).
    pub fn new(database: Database, plane: PlaneId, store: &'static str) -> Self {
        Self {
            database,
            plane,
            store,
            rows: Rows::Space,
            item: PhantomData,
        }
    }

    /// The table of the tenants' data `store` of the space `plane` of `database`, its items rows
    /// of `table`, one of the tables of `0001` that hold the tenants' data
    /// ([`layout::tables`]); any other is refused.
    pub fn of_tenants(
        database: Database,
        plane: PlaneId,
        store: &'static str,
        table: &'static str,
    ) -> Result<Self, StateError> {
        if !TENANT_TABLES.contains(&table) {
            return Err(StateError::Invalid(format!(
                "`{table}` is not a table of the tenants' data"
            )));
        }
        Ok(Self {
            database,
            plane,
            store,
            rows: Rows::Tenants(table),
            item: PhantomData,
        })
    }

    fn plane(&self) -> &[u8] {
        self.plane.as_bytes()
    }

    /// Runs `work`, which only reads, in the unit of work this thread is inside, and in a
    /// transaction of its own otherwise.
    fn within<R>(
        &self,
        work: impl Fn(&Unit) -> Result<R, Failure<StateError>>,
    ) -> Result<R, StateError> {
        self.database.transaction(work)?
    }

    /// Runs `work`, which writes, in the turn of a change among the tokens ([`crate::issuing`]):
    /// the one the unit of work this thread is inside holds, and one of its own otherwise. A unit
    /// that holds none is refused. The sources' signed document alone takes no turn: no issue reads
    /// it, and its publication has an order of its own ([`crate::issuing::Issuing::alone`]).
    fn writing<R>(
        &self,
        work: impl Fn(&Unit) -> Result<R, Failure<StateError>>,
    ) -> Result<R, StateError> {
        if self.store == crate::authority::PUBLISHED_STORE {
            return self.within(work);
        }
        self.database
            .transaction_in_turn(crate::issuing::CHANGE, work)?
    }

    /// The items `condition` keeps, by key: the space's own under the table's store, or a table of
    /// the tenants' rows; `$1` is the space, and `parameters` follow it.
    fn items(
        &self,
        unit: &Unit,
        condition: &str,
        parameters: &[&(dyn permguard_postgres::ToSql + Sync)],
    ) -> Result<Vec<T>, Failure<StateError>> {
        let plane = self.plane();
        let mut bound: Vec<&(dyn permguard_postgres::ToSql + Sync)> = vec![&plane];
        let query = match self.rows {
            Rows::Space => {
                bound.push(&self.store);
                format!(
                    "SELECT value FROM permguard_authority_state
                     WHERE plane_id = $1 AND store = $2 AND {condition} ORDER BY key"
                )
            }
            Rows::Tenants(table) => format!(
                "SELECT value FROM {table} WHERE plane_id = $1 AND {condition} ORDER BY key"
            ),
        };
        bound.extend_from_slice(parameters);
        unit.query(&query, &bound)?
            .into_iter()
            .map(|row| serde_json::from_str::<T>(&row.get::<_, String>(0)).map_err(unreadable))
            .collect()
    }

    /// The placeholder of the first parameter after the space's, and the store's for the space's
    /// own state.
    fn first(&self) -> usize {
        match self.rows {
            Rows::Space => 3,
            Rows::Tenants(_) => 2,
        }
    }
}

impl<T: Item> PostgresTable<T> {
    /// Writes `exported`, as another backend held it, in one transaction: the import of a volume
    /// into a database no server is using. The table keeps its revisions and its operations; a
    /// table changed here before refuses.
    pub fn import(&self, exported: &super::Exported<T>) -> Result<(), StateError> {
        let kept = |value: u64| {
            i64::try_from(value)
                .map_err(|_| Failure::Refused(StateError::Invalid("a revision past range".into())))
        };
        let plane = self.plane();
        self.writing(|unit| {
            let raised = unit.execute(
                "UPDATE permguard_authority_revisions SET revision = $2
                 WHERE plane_id = $3 AND store = $1 AND revision = 0",
                &[&self.store, &kept(exported.revision)?, &plane],
            )?;
            if raised != 1 {
                return Err(refused(
                    "the table was changed here before the import".to_owned(),
                ));
            }
            for (tenant, revision) in &exported.tenants {
                unit.execute(
                    "INSERT INTO permguard_authority_tenant_revisions
                         (store, tenant, revision, plane_id)
                     VALUES ($1, $2, $3, $4)",
                    &[&self.store, &tenant.to_string(), &kept(*revision)?, &plane],
                )?;
            }
            let written: Vec<Written<T>> =
                exported.items.iter().cloned().map(Written::put).collect();
            // A table that held nothing imports nothing but its revisions.
            if !written.is_empty() {
                placed(&written, matches!(self.rows, Rows::Tenants(_)))
                    .map_err(Failure::Refused)?;
            }
            self.put(unit, &written, "import", 0)?;
            for (operation, revision, named) in &exported.operations {
                unit.execute(
                    "INSERT INTO permguard_authority_state_operations
                         (store, operation_id, revision, named, plane_id)
                     VALUES ($1, $2, $3, $4, $5)",
                    &[
                        &self.store,
                        &operation.as_bytes().as_slice(),
                        &kept(*revision)?,
                        named,
                        &plane,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Replaces the item under each key of `items` by what it writes, or removes it, in their
    /// order.
    fn put(
        &self,
        unit: &Unit,
        items: &[Written<T>],
        by: &str,
        at: i64,
    ) -> Result<(), Failure<StateError>> {
        match self.rows {
            Rows::Space => self.put_in_space(unit, items, by, at),
            Rows::Tenants(table) => items
                .iter()
                .try_for_each(|written| self.put_in_tenant(unit, table, written, by, at)),
        }
    }

    /// The items of the space's own state, written together: a CRL denies thousands of keys in one
    /// change. Of two items of one key the last counts, as written one after the other.
    fn put_in_space(
        &self,
        unit: &Unit,
        items: &[Written<T>],
        by: &str,
        at: i64,
    ) -> Result<(), Failure<StateError>> {
        let plane = self.plane();
        let last: BTreeMap<&str, Option<&T>> = items
            .iter()
            .map(|written| (written.key.as_str(), written.item.as_ref()))
            .collect();
        let replaced: Vec<&str> = last.keys().copied().collect();
        // Joined, and not `= ANY`: a PostgreSQL before 14 compares each row with every key.
        unit.execute(
            "DELETE FROM permguard_authority_state AS held
             USING unnest($2::text[]) AS replaced(key)
             WHERE held.plane_id = $3 AND held.store = $1 AND held.key = replaced.key",
            &[&self.store, &replaced, &plane],
        )?;
        let (mut keys, mut values) = (Vec::new(), Vec::new());
        let (mut terms, mut named) = (Vec::new(), Vec::new());
        for (key, item) in last {
            let Some(item) = item else {
                continue;
            };
            keys.push(key);
            values.push(serde_json::to_string(item).map_err(|error| refused(error.to_string()))?);
            for term in item.terms() {
                terms.push(term);
                named.push(key);
            }
        }
        unit.execute(
            "INSERT INTO permguard_authority_state
                 (store, key, value, updated_by, updated_at, plane_id)
             SELECT $1, item.key, item.value, $4, $5, $6
             FROM unnest($2::text[], $3::text[]) AS item(key, value)",
            &[&self.store, &keys, &values, &by, &at, &plane],
        )?;
        unit.execute(
            "INSERT INTO permguard_authority_state_terms (store, term, key, plane_id)
             SELECT $1, item.term, item.key, $4
             FROM unnest($2::text[], $3::text[]) AS item(term, key)
             ON CONFLICT DO NOTHING",
            &[&self.store, &terms, &named, &plane],
        )?;
        Ok(())
    }

    /// An item of a tenant's: one held under another tenant refuses.
    fn put_in_tenant(
        &self,
        unit: &Unit,
        table: &str,
        written: &Written<T>,
        by: &str,
        at: i64,
    ) -> Result<(), Failure<StateError>> {
        let Some(tenant) = written.tenant else {
            return Err(refused(format!(
                "`{}` is not of the kind of item this table holds",
                written.key
            )));
        };
        let plane = self.plane();
        let tenant = tenant.to_string();
        let held = unit.query(
            &format!("DELETE FROM {table} WHERE plane_id = $1 AND key = $2 RETURNING tenant"),
            &[&plane, &written.key],
        )?;
        if held.iter().any(|row| row.get::<_, String>(0) != tenant) {
            return Err(refused(format!(
                "`{}` is held under another tenant: an item never moves to another",
                written.key
            )));
        }
        let Some(item) = &written.item else {
            return Ok(());
        };
        let value = serde_json::to_string(item).map_err(|error| refused(error.to_string()))?;
        unit.execute(
            &format!(
                "INSERT INTO {table} (plane_id, tenant, key, value, terms, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)"
            ),
            &[
                &plane,
                &tenant,
                &written.key,
                &value,
                &item.terms(),
                &by,
                &at,
            ],
        )?;
        Ok(())
    }
}

impl<T: Item> Table<T> for PostgresTable<T> {
    fn revision(&self) -> Result<u64, StateError> {
        self.within(|unit| {
            let revision: i64 = unit
                .query_one(
                    "SELECT revision FROM permguard_authority_revisions
                     WHERE plane_id = $2 AND store = $1",
                    &[&self.store, &self.plane()],
                )?
                .get(0);
            Ok(revision.unsigned_abs())
        })
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, StateError> {
        self.within(|unit| {
            Ok(unit
                .query_opt(
                    "SELECT revision FROM permguard_authority_tenant_revisions
                     WHERE plane_id = $3 AND store = $1 AND tenant = $2",
                    &[&self.store, &tenant.to_string(), &self.plane()],
                )?
                .map_or(0, |row| row.get::<_, i64>(0).unsigned_abs()))
        })
    }

    fn all(&self) -> Result<Vec<T>, StateError> {
        self.within(|unit| self.items(unit, "true", &[]))
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<T>, StateError> {
        if matches!(self.rows, Rows::Space) {
            return Ok(Vec::new());
        }
        let tenant = tenant.to_string();
        self.within(|unit| self.items(unit, "tenant = $2", &[&tenant]))
    }

    fn get(&self, key: &str) -> Result<Option<T>, StateError> {
        let condition = format!("key = ${}", self.first());
        self.within(|unit| Ok(self.items(unit, &condition, &[&key])?.pop()))
    }

    fn matching(&self, terms: &[String]) -> Result<Vec<T>, StateError> {
        let terms = terms.to_vec();
        let condition = match self.rows {
            Rows::Space => "key IN (SELECT t.key FROM permguard_authority_state_terms t
                                    WHERE t.plane_id = $1 AND t.store = $2 AND t.term = ANY($3))"
                .to_owned(),
            Rows::Tenants(_) => "terms && $2::text[]".to_owned(),
        };
        self.within(|unit| self.items(unit, &condition, &[&terms]))
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        items: Vec<Written<T>>,
        by: &str,
        now: u64,
    ) -> Result<Revised, StateError> {
        placed(&items, matches!(self.rows, Rows::Tenants(_)))?;
        let at = i64::try_from(now).map_err(|_| StateError::Invalid("a time past range".into()))?;
        let plane = self.plane();
        self.writing(|unit| {
            let revision: i64 = unit
                .query_one(
                    "UPDATE permguard_authority_revisions SET revision = revision + 1
                     WHERE plane_id = $2 AND store = $1 RETURNING revision",
                    &[&self.store, &plane],
                )?
                .get(0);
            for tenant in tenants(&items) {
                unit.execute(
                    "INSERT INTO permguard_authority_tenant_revisions AS held
                         (store, tenant, revision, plane_id)
                     VALUES ($1, $2, 1, $3)
                     ON CONFLICT (plane_id, store, tenant) DO UPDATE SET revision = held.revision + 1",
                    &[&self.store, &tenant.to_string(), &plane],
                )?;
            }
            self.put(unit, &items, by, at)?;
            if let Some(applying) = applying {
                unit.execute(
                    "INSERT INTO permguard_authority_state_operations
                         (store, operation_id, revision, named, plane_id)
                     VALUES ($1, $2, $3, $4, $5)",
                    &[
                        &self.store,
                        &applying.operation_id().as_bytes().as_slice(),
                        &revision,
                        &named(&items),
                        &plane,
                    ],
                )?;
            }
            Ok(Revised {
                revision: revision.unsigned_abs(),
            })
        })
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, StateError> {
        self.within(|unit| {
            Ok(unit
                .query_opt(
                    "SELECT revision, named FROM permguard_authority_state_operations
                     WHERE plane_id = $3 AND store = $1 AND operation_id = $2",
                    &[
                        &self.store,
                        &operation_id.as_bytes().as_slice(),
                        &self.plane(),
                    ],
                )?
                .map(|row| (row.get::<_, i64>(0).unsigned_abs(), row.get(1))))
        })
    }

    /// The tenant's rows of the table deleted; its revision row stays.
    fn remove_tenant(&self, tenant: Tenant) -> Result<bool, StateError> {
        let Rows::Tenants(table) = self.rows else {
            return Err(StateError::Invalid(
                "a table of the space's own state holds no tenant's data".to_owned(),
            ));
        };
        let tenant = tenant.to_string();
        let plane = self.plane();
        self.writing(|unit| {
            Ok(unit.execute(
                &format!("DELETE FROM {table} WHERE plane_id = $1 AND tenant = $2"),
                &[&plane, &tenant],
            )? > 0)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use permguard_host_postgres::testing::{Cases, server};

    use super::*;
    use crate::state::suite::{Thing, run};

    /// The PostgreSQL backend passes the suite the file backend passes, both kinds of table.
    #[test]
    fn the_state_keeps_its_contract_on_postgresql() {
        let Some(server) = server("the_state_keeps_its_contract_on_postgresql") else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        for (store, table) in [
            (layout::IDENTITY_SOURCES, layout::tables::IDENTITY_SOURCES),
            (layout::IDENTITIES, layout::tables::IDENTITIES),
        ] {
            run(
                &|| {
                    let database = cases.next();
                    let plane = space(&database);
                    Arc::new(
                        PostgresTable::<Thing>::of_tenants(database, plane, store, table)
                            .expect("a table of the tenants' data"),
                    ) as _
                },
                &|| {
                    let database = cases.next();
                    let plane = space(&database);
                    Arc::new(PostgresTable::<Thing>::new(
                        database,
                        plane,
                        crate::authority::PLANS_STORE,
                    )) as _
                },
            );
        }
    }

    /// Each tenant's rows carry its tenant beside the space, and a table that is not one of the
    /// tenants' data is never written as one.
    #[test]
    fn a_tenants_rows_are_keyed_by_its_tenant_on_postgresql() {
        let Some(server) = server("a_tenants_rows_are_keyed_by_its_tenant_on_postgresql") else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        let database = cases.next();
        let plane = space(&database);
        assert!(
            PostgresTable::<Thing>::of_tenants(
                database.clone(),
                plane,
                "tokens",
                layout::tables::TOKENS,
            )
            .is_err()
        );
        let table = PostgresTable::<Thing>::of_tenants(
            database.clone(),
            plane,
            layout::IDENTITIES,
            layout::tables::IDENTITIES,
        )
        .expect("a table of the tenants' data");
        table
            .change(
                None,
                vec![
                    Written::put(Thing::new("a", Some(Tenant::Platform), &["x"])),
                    Written::put(Thing::new("b", Some(crate::test_account()), &["x"])),
                ],
                "t",
                1,
            )
            .expect("written");
        let rows = database
            .write(|unit| {
                unit.query(
                    "SELECT tenant, key, terms FROM permguard_authority_identities
                     WHERE plane_id = $1 ORDER BY key",
                    &[&plane.as_bytes().as_slice()],
                )
            })
            .expect("read");
        let rows: Vec<(String, String, Vec<String>)> = rows
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect();
        assert_eq!(
            rows,
            [
                ("platform".to_owned(), "a".to_owned(), vec!["x".to_owned()]),
                (
                    "1048293746102938".to_owned(),
                    "b".to_owned(),
                    vec!["x".to_owned()]
                ),
            ]
        );
    }

    /// A table a volume held, read back on PostgreSQL as it was, revisions and operations; an
    /// import over a table changed here is refused.
    #[test]
    fn a_table_of_a_volume_is_imported_as_it_was() {
        use permguard_host_core::storage::dir::Dir;
        use permguard_host_core::storage::journal::Options;

        use crate::state::files::FileTable;

        let Some(server) = server("a_table_of_a_volume_is_imported_as_it_was") else {
            return;
        };
        let root =
            std::env::temp_dir().join(format!("pg-authority-state-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = Dir::open(&root).expect("a directory");
        let (files, _) =
            FileTable::<Thing>::of_tenants(&dir, layout::IDENTITIES, Options::default())
                .expect("opens");
        files
            .change(
                None,
                vec![Written::put(Thing::new(
                    "a",
                    Some(Tenant::Platform),
                    &["x"],
                ))],
                "t",
                1,
            )
            .expect("written");
        files
            .change(
                None,
                vec![Written::put(Thing::new(
                    "b",
                    Some(crate::test_account()),
                    &["y"],
                ))],
                "t",
                2,
            )
            .expect("written");
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        let database = cases.next();
        let target = PostgresTable::<Thing>::of_tenants(
            database.clone(),
            space(&database),
            layout::IDENTITIES,
            layout::tables::IDENTITIES,
        )
        .expect("a table of the tenants' data");
        target.import(&files.export()).expect("imported");
        assert_eq!(target.revision().expect("read"), 2);
        assert_eq!(
            target.tenant_revision(crate::test_account()).expect("read"),
            1
        );
        assert_eq!(target.all().expect("read"), files.all().expect("read"));
        assert_eq!(target.matching(&["y".to_owned()]).expect("read").len(), 1);
        assert!(target.import(&files.export()).is_err(), "imported once");
        let _ = std::fs::remove_dir_all(root);
    }
}
