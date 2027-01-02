// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a test of a store kept on PostgreSQL needs of the schema: a schema of its own, brought to
//! this build's versions of the owners it reads and writes, and no other.
//!
//! The server and the empty schema are `permguard_postgres::testing`'s; this module adds the
//! owners. Each crate that owns tables names its [`Schema`], so a test migrates exactly the
//! owners its stores live on, as the deployment's start does for all of them.

#![allow(clippy::expect_used)]

use permguard_postgres::testing::{Scratch, Server, scratch_with};

use crate::schema::{Origin, Schema, migrate};

/// A schema of the test's own, through a pool of `pool` connections, at this build's version
/// of every owner of `owners`, in their order.
pub fn scratch_for(server: &Server, pool: usize, owners: &[Schema]) -> Scratch {
    let scratch = scratch_with(server, pool);
    for owner in owners {
        assert_eq!(
            migrate(&scratch.database, owner, Origin::Start).expect("migrated"),
            owner
                .steps()
                .iter()
                .map(|step| step.version)
                .collect::<Vec<_>>(),
            "{} is brought to this build's version",
            owner.label()
        );
    }
    scratch
}

/// Every table the steps of `owners` create, the versions' own among them, in name order: what a
/// database at this build's versions of them holds, and no other.
pub fn tables_of(owners: &[Schema]) -> Vec<String> {
    let tables: std::collections::BTreeSet<String> = owners
        .iter()
        .flat_map(Schema::steps)
        .flat_map(|step| step.statements.lines())
        .filter_map(|line| line.strip_prefix("CREATE TABLE "))
        .map(|rest| rest.strip_prefix("IF NOT EXISTS ").unwrap_or(rest))
        .filter_map(|rest| rest.split([' ', '(']).next())
        .map(str::to_owned)
        .collect();
    tables.into_iter().collect()
}

/// Every table of the schema of `scratch`, in name order, as the database's catalog has them.
pub fn tables_in(scratch: &Scratch) -> Vec<String> {
    scratch
        .database
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT table_name::text FROM information_schema.tables \
                     WHERE table_schema = current_schema() ORDER BY table_name::text COLLATE \"C\"",
                    &[],
                )?
                .iter()
                .map(|row| row.get(0))
                .collect())
        })
        .expect("the catalog reads")
}
