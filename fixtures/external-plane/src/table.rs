// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Plane keeps on the `postgresql-s3` backend of its Host: the count of its receipts, in
//! a table of its own.
//!
//! The table is the Plane's: its name starts with the Plane's id, its steps are recorded under the
//! scope `fixture` in the deployment's schema, and nothing of Permguard's knows it. A server that
//! composes [`BACKEND`] into its backend has the table, brought to this build's version with the
//! Host's; one that does not never sees it.

use std::sync::Arc;

use anyhow::Result;

use permguard_database::{Migration, Schema};
use permguard_host::backend::Outage;
use permguard_host_postgres_s3::{Connected, Owner, OwnerOf, Stores, Unpaused, never_dormant};
use permguard_postgres::Database;

/// The Plane's tables. A step is never edited once released: a change is a new one.
pub const SCHEMA: Schema = Schema {
    scope: crate::PLANE,
    name: "",
    migrations: &[Migration {
        version: 1,
        name: "the fixture plane",
        statements: include_str!("../migrations/0001_fixture_plane.sql"),
    }],
};

/// The Plane, as the backend of a Host composes it. It runs in no space, so it names no kind of
/// one. A receipt is counted outside the Host's operations, which a backup's barrier holds: a row
/// a backup finds later than its manifest is a later count, not a difference.
pub const BACKEND: Owner = Owner {
    of: OwnerOf::Plane {
        kind: None,
        dormant: never_dormant,
        // Its own task is granted in memberships, whose part it brings its Host.
        needs: &["memberships"],
    },
    schema: SCHEMA,
    stores,
    import: None,
    left: None,
    unpaused: Unpaused {
        started: &[],
        refreshed: &["fixture_issued"],
        left_out: &[],
        in_part: &[],
    },
    published: None,
};

/// The Plane's stores over the connection, which `PlaneModule::open` finds again by their type.
fn stores(connected: &Connected, _: &Outage) -> Result<Stores> {
    Ok(Stores::of_the_planes(vec![Arc::new(Issued(connected.database.clone()))]))
}

/// The count of the receipts, one row that every instance of the server counts in.
pub struct Issued(Database);

impl Issued {
    /// How many were issued.
    pub fn issued(&self) -> anyhow::Result<u64> {
        let row = self
            .0
            .write(|unit| unit.query_opt("SELECT issued FROM fixture_issued", &[]))?;

        row.map_or(Ok(0), |row| Ok(u64::try_from(row.get::<_, i64>(0))?))
    }

    /// Counts one more, and answers which it is.
    pub fn note(&self) -> anyhow::Result<u64> {
        let row = self.0.write(|unit| {
            unit.query_one(
                "INSERT INTO fixture_issued (issued) VALUES (1)
                 ON CONFLICT (only_row) DO UPDATE SET issued = fixture_issued.issued + 1
                 RETURNING issued",
                &[],
            )
        })?;

        Ok(u64::try_from(row.get::<_, i64>(0))?)
    }
}
