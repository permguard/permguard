// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's tables: scope `host` of the deployment's schema, versioned by `permguard-database`
//! as every owner's are. A step is never edited once released: a change is a new version.

use permguard_database::{Migration, Schema};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_s_tables_are_well_formed() {
        assert!(SCHEMA.well_formed());
        assert_eq!(SCHEMA.known(), 2);
    }
}
