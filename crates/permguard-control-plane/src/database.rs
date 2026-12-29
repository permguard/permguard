// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's tables: scope [`crate::PLANE`] of the deployment's schema, beside the Host's
//! and the other Planes', versioned by `permguard-database` as every owner's are. A step is never
//! edited once released: a change is a new version.

use permguard_database::{Migration, Schema};

/// The Control Plane's steps, from 1 with no gap.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "the control plane",
        statements: include_str!("../migrations/db/0001_control_plane.sql"),
    },
    Migration {
        version: 2,
        name: "the host's cursor root removed",
        statements: include_str!("../migrations/db/0002_host_cursor_root_removed.sql"),
    },
];

/// The Control Plane's tables in the connection's schema.
pub const SCHEMA: Schema = Schema {
    scope: crate::PLANE,
    name: "",
    migrations: MIGRATIONS,
};

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn the_control_plane_s_tables_are_well_formed() {
        assert!(SCHEMA.well_formed());
        assert_eq!(SCHEMA.scope, "control");
        assert_eq!(SCHEMA.known(), 2);
    }
    /// A deployment of the release before keeps the Host's root among the Control Plane's: the step
    /// removes that row, and leaves each space's own.
    #[test]
    fn the_step_removes_the_hosts_cursor_root_alone_on_postgresql() {
        use permguard_database::schema::{Origin, migrate};

        let Some(server) = permguard_postgres::testing::server(
            "the_step_removes_the_hosts_cursor_root_alone_on_postgresql",
        ) else {
            return;
        };
        let scratch = permguard_postgres::testing::scratch_with(&server, 2);
        let released = Schema {
            migrations: MIGRATIONS.get(..1).expect("the first step"),
            ..SCHEMA
        };
        migrate(&scratch.database, &released, Origin::Start).expect("the release before");
        let (host, space) = ([0u8; 16], [7u8; 16]);
        for plane in [host, space] {
            scratch
                .database
                .write(|unit| {
                    unit.execute(
                        "INSERT INTO permguard_cursor_roots (plane_id, store) VALUES ($1, 'kept')",
                        &[&plane.as_slice()],
                    )
                })
                .expect("a root");
        }

        let applied = migrate(&scratch.database, &SCHEMA, Origin::Start).expect("migrated");
        assert_eq!(applied, [2]);
        let left: Vec<Vec<u8>> = scratch
            .database
            .write(|unit| {
                Ok(unit
                    .query("SELECT plane_id FROM permguard_cursor_roots", &[])?
                    .iter()
                    .map(|row| row.get(0))
                    .collect())
            })
            .expect("read");
        assert_eq!(left, [space.to_vec()]);
    }
}
