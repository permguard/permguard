// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane's tables: scope [`crate::PLANE`] of the deployment's schema, beside the Host's
//! and the other Planes', versioned by `permguard-database` as every owner's are. A step is never
//! edited once released: a change is a new version.

use permguard_database::{Migration, Schema};

/// The Inventory Plane's steps, from 1 with no gap.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "the inventory plane",
    statements: include_str!("../migrations/db/0001_inventory_plane.sql"),
}];

/// The Inventory Plane's tables in the connection's schema.
pub const SCHEMA: Schema = Schema {
    scope: crate::PLANE,
    name: "",
    migrations: MIGRATIONS,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_inventory_plane_s_tables_are_well_formed() {
        assert!(SCHEMA.well_formed());
        assert_eq!(SCHEMA.scope, "inventory");
        assert_eq!(SCHEMA.known(), 1);
    }
}
