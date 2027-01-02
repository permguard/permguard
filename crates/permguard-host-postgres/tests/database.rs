// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A database an earlier release set up is refused, by the start and by the command, and keeps
//! exactly what it held.
//!
//! The SQL of a release is kept under `tests/data/<tag>/`, as its tag has it: it is never edited.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use permguard_database::schema::{self, Origin};
use permguard_database::{Migration, Mode, Schema};
use permguard_host_postgres::database::{self, SCHEMA};
use permguard_host_postgres::testing::{config, server};
use permguard_postgres::Database;
use permguard_postgres::testing::scratch_with;

/// The Host's tables of v0.1.40 to v0.4.0.
const V0_4_0: Schema = Schema {
    scope: "host",
    name: "",
    migrations: &[Migration {
        version: 1,
        name: "the host",
        statements: include_str!("data/v0.4.0/0001_host.sql"),
    }],
};

/// The Host's tables of v0.4.4, and with its first step alone those of v0.4.1 to v0.4.3.
const V0_4_4: Schema = Schema {
    scope: "host",
    name: "",
    migrations: &[
        Migration {
            version: 1,
            name: "the host",
            statements: include_str!("data/v0.4.4/0001_host.sql"),
        },
        Migration {
            version: 2,
            name: "the audit queries' cursor root",
            statements: include_str!("data/v0.4.4/0002_audit_cursor_roots.sql"),
        },
    ],
};

/// An owner new to the schema, which a refusal must leave without a table.
const NEW: Schema = Schema {
    scope: "newcomer",
    name: "",
    migrations: &[Migration {
        version: 1,
        name: "the newcomer",
        statements: "CREATE TABLE newcomer (id integer PRIMARY KEY);",
    }],
};

/// Every table and every version recorded: what a refusal leaves as it was.
fn held(database: &Database) -> Vec<String> {
    let listed = |sql: &str| -> Vec<String> {
        database
            .write(|unit| Ok(unit.query(sql, &[])?.iter().map(|row| row.get(0)).collect()))
            .expect("read")
    };
    let mut held = listed(
        "SELECT table_name || '.' || column_name || ' ' || data_type \
         FROM information_schema.columns WHERE table_schema = current_schema() ORDER BY 1",
    );
    if held
        .iter()
        .any(|column| column.starts_with("schema_migrations."))
    {
        held.extend(listed(
            "SELECT scope || ' ' || version || ' ' || checksum || ' ' || applied_at \
             FROM schema_migrations ORDER BY scope, version",
        ));
    }
    held
}

/// The start under either mode and the command refuse `database`, naming the releases, and change
/// nothing; the statuses say whose tables they are.
fn refused_and_unchanged(database: &Database) {
    let owners = [SCHEMA, NEW];
    let before = held(database);
    for refused in [
        database::check_all(database, &owners, Mode::Auto).expect_err("at start, in development"),
        database::check_all(database, &owners, Mode::Manual).expect_err("at start"),
        database::migrate_all(database, &owners, Some("snap-1")).expect_err("by the command"),
    ] {
        let said = format!("{refused:#}");
        assert!(
            said.contains("set up by Permguard 0.4.4 or earlier"),
            "{said}"
        );
        assert!(said.contains("Nothing was changed"), "{said}");
    }
    let statuses = database::statuses(database, &owners).expect("read");
    assert!(statuses[0].set_up_otherwise, "{:?}", statuses[0]);
    assert!(!statuses[1].set_up_otherwise, "{:?}", statuses[1]);
    assert_eq!(held(database), before);
}

#[test]
fn the_sql_of_a_release_is_as_its_tag_has_it() {
    let checksums = |tables: &Schema| -> Vec<String> {
        let steps = tables.migrations.iter();
        steps.map(|step| step.checksum().to_string()).collect()
    };
    assert_eq!(
        checksums(&V0_4_0),
        ["209657b395a0b264e81d4575c3631490adec07d2148d0a359af8508f58fa34f7"]
    );
    assert_eq!(
        checksums(&V0_4_4),
        [
            "8c821ef5900a62ace4ddc79b2d4ffaf1518f39b4bc0b3d6307a05d2123aa875c",
            "7428636905048e7bada1b58bb57ac823b27a6d339dd4d22493d3b2c2913647ba",
        ]
    );
}

/// A database of v0.1.40 to v0.4.0: its versions are recorded by owner, its first step another.
#[test]
fn a_database_of_0_4_0_is_refused_and_left_as_it_was() {
    let Some(server) = server("a_database_of_0_4_0_is_refused_and_left_as_it_was") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    schema::migrate(&scratch.database, &V0_4_0, Origin::Start).expect("set up as 0.4.0 does");
    refused_and_unchanged(&scratch.database);
}

/// A database of v0.4.1 to v0.4.4, whose first step made for the Host tables that other owners make
/// now: at either version, its first step is another.
#[test]
fn a_database_of_0_4_4_is_refused_and_left_as_it_was() {
    let Some(server) = server("a_database_of_0_4_4_is_refused_and_left_as_it_was") else {
        return;
    };
    let before_0_4_4 = Schema {
        migrations: &V0_4_4.migrations[..1],
        ..V0_4_4
    };
    for earlier in [before_0_4_4, V0_4_4] {
        let scratch = scratch_with(&server, 2);
        schema::migrate(&scratch.database, &earlier, Origin::Start).expect("set up as it does");
        refused_and_unchanged(&scratch.database);
    }
}

/// A database of v0.1.35 to v0.1.39: its versions are in `permguard_schema`, so every owner reads
/// as new to it, and its tables are there. The statements are the head of that release's own.
#[test]
fn a_database_of_0_1_39_is_refused_and_left_as_it_was() {
    let Some(server) = server("a_database_of_0_1_39_is_refused_and_left_as_it_was") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    scratch
        .database
        .write(|unit| {
            unit.batch_execute(
                "CREATE TABLE permguard_schema (
                     version integer PRIMARY KEY CHECK (version > 0),
                     name text NOT NULL,
                     applied_at timestamptz NOT NULL DEFAULT now()
                 );
                 INSERT INTO permguard_schema (version, name) VALUES (1, 'foundations');
                 CREATE TABLE permguard_leases (
                     name text PRIMARY KEY,
                     holder text NOT NULL,
                     generation bigint NOT NULL CHECK (generation > 0),
                     expires_at timestamptz NOT NULL
                 );",
            )
        })
        .expect("set up as 0.1.39 does");
    refused_and_unchanged(&scratch.database);
}

/// Under `manual` a start on tables behind this build's says what moves them, in the words of the
/// command Permguard has.
#[test]
fn tables_behind_are_refused_with_permguards_own_command() {
    let Some(server) = server("tables_behind_are_refused_with_permguards_own_command") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    let refused = database::check_all(&scratch.database, &[SCHEMA], Mode::Manual)
        .expect_err("no table is there");
    let said = format!("{refused:#}");
    assert!(
        said.contains(
            "review them with `permguard database plan` and apply them with `permguard database \
             migrate --backup <name>`"
        ),
        "{said}"
    );
}

/// A database this build sets up is its own: the next start finds nothing to do.
#[test]
fn a_database_of_this_build_is_taken() {
    let Some(server) = server("a_database_of_this_build_is_taken") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    let owners = [SCHEMA, NEW];
    database::check_all(&scratch.database, &owners, Mode::Auto).expect("set up");
    let again = database::check_all(&scratch.database, &owners, Mode::Manual).expect("current");
    assert!(
        again.iter().all(|(_, applied)| applied.is_empty()),
        "{again:?}"
    );
}

/// A schema that does not exist has no current schema to look the first releases' record up in: the
/// statuses say it does not exist, and the start and the command what to do of it.
#[test]
fn a_schema_that_does_not_exist_is_told_as_one() {
    let Some(server) = server("a_schema_that_does_not_exist_is_told_as_one") else {
        return;
    };
    let missing = format!("missing_host_{}", std::process::id());
    let database = Database::connect(config(&server, Some(missing), 1)).expect("connected");
    let owners = [SCHEMA, NEW];

    let statuses = database::statuses(&database, &owners).expect("read");
    assert!(
        statuses
            .iter()
            .all(|status| !status.exists && !status.set_up_otherwise),
        "{statuses:?}"
    );
    for refused in [
        database::check_all(&database, &owners, Mode::Auto).expect_err("at start, in development"),
        database::check_all(&database, &owners, Mode::Manual).expect_err("at start"),
        database::migrate_all(&database, &owners, Some("snap-1")).expect_err("by the command"),
    ] {
        let said = format!("{refused:#}");
        assert!(
            said.contains("the schema does not exist, or its role cannot use it"),
            "{said}"
        );
    }
}
