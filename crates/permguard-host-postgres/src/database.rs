// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's tables: scope `host` of the deployment's schema, versioned by `permguard-database`
//! as every owner's are. A step is never edited once released: a change is a new version.

use anyhow::{Context as _, Result};

use permguard_database::schema::{self, Command, Refusal, Status};
use permguard_database::{Migration, Mode, Schema};
use permguard_postgres::{Database, DbError};

/// The Host's steps, from 1 with no gap.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "the host",
        statements: include_str!("../migrations/db/0001_host.sql"),
    },
    Migration {
        version: 2,
        name: "the audit queries' cursor root",
        statements: include_str!("../migrations/db/0002_audit_cursor_roots.sql"),
    },
];

/// The Host's tables in the connection's schema.
pub const SCHEMA: Schema = Schema {
    scope: "host",
    name: "",
    migrations: MIGRATIONS,
};

/// The last release whose first migration of the Host's tables is not this build's: a database one
/// up to it set up is refused, and nothing converts it.
pub const SET_UP_OTHERWISE_THROUGH: &str = "0.4.4";

/// The command that reads and migrates these tables, in the words of Permguard's command line.
pub const COMMAND: Command = Command {
    status: "permguard database status",
    plan: "permguard database plan",
    run: "permguard database migrate --backup <name>",
};

/// The versions each owner had applied, by scope.
pub type Applied = Vec<(&'static str, Vec<u32>)>;

/// The check at start of `owners`, the Host first ([`schema::check_all`]): a database an earlier
/// release set up is refused before its tables are compared with this build's.
pub fn check_all(database: &Database, owners: &[Schema], mode: Mode) -> Result<Applied> {
    refuse_the_first_record(database)?;
    schema::check_all(database, owners, mode, COMMAND).map_err(refusal)
}

/// What the command does of `owners`, the Host first ([`schema::migrate_all`]), refusing what
/// [`check_all`] refuses.
pub fn migrate_all(
    database: &Database,
    owners: &[Schema],
    backup: Option<&str>,
) -> Result<Applied> {
    refuse_the_first_record(database)?;
    schema::migrate_all(database, owners, backup).map_err(refusal)
}

/// What the tables of each of `owners` are at, the Host's as another release's in a database that
/// keeps the first releases' record of its versions.
pub fn statuses(database: &Database, owners: &[Schema]) -> Result<Vec<Status>> {
    let first = keeps_the_first_record(database)?;
    owners
        .iter()
        .map(|owner| {
            let status = schema::status(database, owner)
                .with_context(|| format!("reading the versions of the {}", owner.label()))?;
            Ok(if first && owner.scope == SCHEMA.scope {
                status.of_another_release()
            } else {
                status
            })
        })
        .collect()
}

/// Whether the database keeps its versions where the releases up to 0.1.39 did, in a table of
/// their own rather than by owner: `schema_migrations` then says nothing of its tables, which are
/// there. A schema that does not exist, whose name the server answers as null, keeps nothing.
fn keeps_the_first_record(database: &Database) -> Result<bool, DbError> {
    database.write(|unit| {
        Ok(unit
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_class \
                 JOIN pg_namespace ON pg_namespace.oid = pg_class.relnamespace \
                 WHERE nspname = current_schema() AND relname = 'permguard_schema')",
                &[],
            )?
            .get(0))
    })
}

fn refuse_the_first_record(database: &Database) -> Result<()> {
    if keeps_the_first_record(database).context("reading the versions of the tables")? {
        return Err(refusal(Refusal::SetUpOtherwise {
            scope: SCHEMA.scope,
            schema: SCHEMA.name,
        }));
    }
    Ok(())
}

/// `refused` in an operator's words: the Host's tables set up otherwise are a database of an
/// earlier release, which the Host's crate alone can name.
fn refusal(refused: Refusal) -> anyhow::Error {
    match refused {
        Refusal::SetUpOtherwise { scope, .. } if scope == SCHEMA.scope => anyhow::anyhow!(
            "the database was set up by Permguard {SET_UP_OTHERWISE_THROUGH} or earlier, and this \
             release does not read it: nothing converts it. Export the ledgers with the release \
             that wrote it, then start this one on an empty schema (`storage.postgresql.schema`) \
             and an empty prefix of the bucket. Nothing was changed"
        ),
        other => other.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_s_tables_are_well_formed() {
        assert!(SCHEMA.well_formed());
        assert_eq!(SCHEMA.known(), 2);
    }
}
