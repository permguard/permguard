// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's tables: scope [`crate::PLANE`] of the deployment's schema, beside the Host's
//! and the other Planes', versioned by `permguard-database` as every owner's are. A step is never
//! edited once released: a change is a new version.

use permguard_database::{Migration, Schema};

/// The Authority Plane's steps, from 1 with no gap.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "the authority plane",
    statements: include_str!("../migrations/db/0001_authority_plane.sql"),
}];

/// The Authority Plane's tables in the connection's schema.
pub const SCHEMA: Schema = Schema {
    scope: crate::PLANE,
    name: "",
    migrations: MIGRATIONS,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_authority_plane_s_tables_are_well_formed() {
        assert!(SCHEMA.well_formed());
        assert_eq!(SCHEMA.scope, "authority");
        assert_eq!(SCHEMA.known(), 1);
    }
}
