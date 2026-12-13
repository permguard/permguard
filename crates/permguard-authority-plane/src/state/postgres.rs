// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A table on PostgreSQL: a row an item, a row a term it is found by, the table's revision a row
//! of `permguard_authority_revisions`, and a row per owner.
//!
//! | Rule of the contract                          | Kept by                                          |
//! | --------------------------------------------- | ------------------------------------------------ |
//! | one change is all of its items or none        | one transaction                                  |
//! | the revision rises by one with every change   | the table's revision row, raised in that transaction |
//! | each owner's revision rises with its change   | the owner's row, raised in that transaction      |
//! | an item is found by its terms                 | `permguard_authority_state_terms`                |
//!
//! Inside a unit of work of its thread, the token's transaction or an operation's, every call is
//! part of it.

use std::marker::PhantomData;

use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_postgres::{Database, DbError, Failure, Unit};

use super::{Item, Revised, StateError, Table, Written, named, owners};

impl From<DbError> for StateError {
    fn from(error: DbError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// A table of one database: `store` names it among the Authority Plane's.
#[derive(Debug, Clone)]
pub struct PostgresTable<T> {
    database: Database,
    store: &'static str,
    item: PhantomData<fn() -> T>,
}

fn unreadable(error: impl std::fmt::Display) -> Failure<StateError> {
    Failure::Refused(StateError::Unavailable(format!(
        "an item the table holds does not read: {error}"
    )))
}

impl<T: Item> PostgresTable<T> {
    /// The table `store` of `database`, whose schema is this build's.
    pub fn new(database: Database, store: &'static str) -> Self {
        Self {
            database,
            store,
            item: PhantomData,
        }
    }

    fn within<R>(
        &self,
        work: impl Fn(&Unit) -> Result<R, Failure<StateError>>,
    ) -> Result<R, StateError> {
        self.database.transaction(work)?
    }

    fn items(
        &self,
        unit: &Unit,
        condition: &str,
        parameters: &[&(dyn permguard_postgres::ToSql + Sync)],
    ) -> Result<Vec<T>, Failure<StateError>> {
        unit.query(
            &format!(
                "SELECT value FROM permguard_authority_state s WHERE s.store = $1 AND {condition}
                 ORDER BY s.key"
            ),
            parameters,
        )?
        .into_iter()
        .map(|row| serde_json::from_str::<T>(&row.get::<_, String>(0)).map_err(unreadable))
        .collect()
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
        self.within(|unit| {
            let raised = unit.execute(
                "UPDATE permguard_authority_revisions SET revision = $2
                 WHERE store = $1 AND revision = 0",
                &[&self.store, &kept(exported.revision)?],
            )?;
            if raised != 1 {
                return Err(Failure::Refused(StateError::Invalid(
                    "the table was changed here before the import".to_owned(),
                )));
            }
            for (owner, revision) in &exported.owners {
                unit.execute(
                    "INSERT INTO permguard_authority_owner_revisions (store, owner, revision)
                     VALUES ($1, $2, $3)",
                    &[&self.store, owner, &kept(*revision)?],
                )?;
            }
            for item in &exported.items {
                let value = serde_json::to_string(item)
                    .map_err(|error| Failure::Refused(StateError::Invalid(error.to_string())))?;
                unit.execute(
                    "INSERT INTO permguard_authority_state
                         (store, key, owner, value, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4, 'import', 0)",
                    &[&self.store, &item.key(), &item.owner(), &value],
                )?;
                for term in item.terms() {
                    unit.execute(
                        "INSERT INTO permguard_authority_state_terms (store, term, key)
                         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                        &[&self.store, &term, &item.key()],
                    )?;
                }
            }
            for (operation, revision, named) in &exported.operations {
                unit.execute(
                    "INSERT INTO permguard_authority_state_operations
                         (store, operation_id, revision, named)
                     VALUES ($1, $2, $3, $4)",
                    &[
                        &self.store,
                        &operation.as_bytes().as_slice(),
                        &kept(*revision)?,
                        named,
                    ],
                )?;
            }
            Ok(())
        })
    }
}

impl<T: Item> Table<T> for PostgresTable<T> {
    fn revision(&self) -> Result<u64, StateError> {
        self.within(|unit| {
            let revision: i64 = unit
                .query_one(
                    "SELECT revision FROM permguard_authority_revisions WHERE store = $1",
                    &[&self.store],
                )?
                .get(0);
            Ok(revision.unsigned_abs())
        })
    }

    fn owner_revision(&self, owner: &str) -> Result<u64, StateError> {
        self.within(|unit| {
            Ok(unit
                .query_opt(
                    "SELECT revision FROM permguard_authority_owner_revisions
                     WHERE store = $1 AND owner = $2",
                    &[&self.store, &owner],
                )?
                .map_or(0, |row| row.get::<_, i64>(0).unsigned_abs()))
        })
    }

    fn all(&self) -> Result<Vec<T>, StateError> {
        self.within(|unit| self.items(unit, "true", &[&self.store]))
    }

    fn get(&self, key: &str) -> Result<Option<T>, StateError> {
        self.within(|unit| Ok(self.items(unit, "s.key = $2", &[&self.store, &key])?.pop()))
    }

    fn matching(&self, terms: &[String]) -> Result<Vec<T>, StateError> {
        let terms = terms.to_vec();
        self.within(|unit| {
            self.items(
                unit,
                "s.key IN (SELECT t.key FROM permguard_authority_state_terms t
                           WHERE t.store = $1 AND t.term = ANY($2))",
                &[&self.store, &terms],
            )
        })
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        items: Vec<Written<T>>,
        by: &str,
        now: u64,
    ) -> Result<Revised, StateError> {
        if items.is_empty() {
            return Err(StateError::Invalid(
                "a change writes at least one item".into(),
            ));
        }
        let mut encoded = Vec::with_capacity(items.len());
        for written in &items {
            let value = written
                .item
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| StateError::Invalid(error.to_string()))?;
            let terms = written.item.as_ref().map(Item::terms).unwrap_or_default();
            encoded.push((written.key.clone(), written.owner.clone(), value, terms));
        }
        let at = i64::try_from(now).map_err(|_| StateError::Invalid("a time past range".into()))?;
        self.within(|unit| {
            let revision: i64 = unit
                .query_one(
                    "UPDATE permguard_authority_revisions SET revision = revision + 1
                     WHERE store = $1 RETURNING revision",
                    &[&self.store],
                )?
                .get(0);
            for owner in owners(&items) {
                unit.execute(
                    "INSERT INTO permguard_authority_owner_revisions AS held (store, owner, revision)
                     VALUES ($1, $2, 1)
                     ON CONFLICT (store, owner) DO UPDATE SET revision = held.revision + 1",
                    &[&self.store, &owner],
                )?;
            }
            for (key, owner, value, terms) in &encoded {
                unit.execute(
                    "DELETE FROM permguard_authority_state WHERE store = $1 AND key = $2",
                    &[&self.store, key],
                )?;
                let Some(value) = value else {
                    continue;
                };
                unit.execute(
                    "INSERT INTO permguard_authority_state
                         (store, key, owner, value, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    &[&self.store, key, owner, value, &by, &at],
                )?;
                for term in terms {
                    unit.execute(
                        "INSERT INTO permguard_authority_state_terms (store, term, key)
                         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                        &[&self.store, term, key],
                    )?;
                }
            }
            if let Some(applying) = applying {
                unit.execute(
                    "INSERT INTO permguard_authority_state_operations
                         (store, operation_id, revision, named)
                     VALUES ($1, $2, $3, $4)",
                    &[
                        &self.store,
                        &applying.operation_id().as_bytes().as_slice(),
                        &revision,
                        &named(&items),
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
                     WHERE store = $1 AND operation_id = $2",
                    &[&self.store, &operation_id.as_bytes().as_slice()],
                )?
                .map(|row| (row.get::<_, i64>(0).unsigned_abs(), row.get(1))))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use permguard_postgres::testing::{Cases, server};

    use super::*;
    use crate::state::suite::{Thing, run};

    /// The PostgreSQL backend passes the suite the file backend passes.
    #[test]
    fn the_state_keeps_its_contract_on_postgresql() {
        let Some(server) = server("the_state_keeps_its_contract_on_postgresql") else {
            return;
        };
        let cases = Cases::new(server);
        for store in ["rights", "authorities"] {
            run(&|| Arc::new(PostgresTable::<Thing>::new(cases.next(), store)) as _);
        }
    }

    /// A table a volume held, read back on PostgreSQL as it was, revisions and operations; an
    /// import over a table changed here is refused.
    #[test]
    fn a_table_of_a_volume_is_imported_as_it_was() {
        use permguard_host::storage::dir::Dir;
        use permguard_host::storage::journal::Options;

        use crate::state::Written;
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
            FileTable::<Thing>::open(&dir, "table", Options::default()).expect("opens");
        files
            .change(
                None,
                vec![Written::put(Thing::new("a", "platform", &["x"]))],
                "t",
                1,
            )
            .expect("written");
        files
            .change(
                None,
                vec![Written::put(Thing::new("b", "application", &["y"]))],
                "t",
                2,
            )
            .expect("written");
        let cases = Cases::new(server);
        let target = PostgresTable::<Thing>::new(cases.next(), "rights");
        target.import(&files.export()).expect("imported");
        assert_eq!(target.revision().expect("read"), 2);
        assert_eq!(target.owner_revision("application").expect("read"), 1);
        assert_eq!(target.all().expect("read"), files.all().expect("read"));
        assert_eq!(target.matching(&["y".to_owned()]).expect("read").len(), 1);
        assert!(target.import(&files.export()).is_err(), "imported once");
        let _ = std::fs::remove_dir_all(root);
    }
}
