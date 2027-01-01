// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Owners' tables against a real PostgreSQL (knowledge: permguard 1-architecture/8 § The schema,
//! by owner). `scripts/test-postgres.sh` starts a disposable server and names it in
//! `PERMGUARD_TEST_POSTGRES`; without it each test says it was skipped and passes, unless the run
//! set its servers up, where a skip is a failure. Every test works in a schema of its own and
//! drops it.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use permguard_database::command::COMMAND;
use permguard_database::schema::{self, BASELINE, Origin, Refusal};
use permguard_database::{Migration, Mode, Schema};
use permguard_postgres::Database;
use permguard_postgres::testing::{config, scratch_with, server};

const ONE: &[Migration] = &[Migration {
    version: 1,
    name: "first",
    statements: "CREATE TABLE first (id integer PRIMARY KEY);",
}];

const OTHER: &[Migration] = &[Migration {
    version: 1,
    name: "other",
    statements: "CREATE TABLE other (id integer PRIMARY KEY);",
}];

/// An owner of the connection's schema, as Permguard's are.
fn owner(scope: &'static str, migrations: &'static [Migration]) -> Schema {
    Schema {
        scope,
        name: "",
        migrations,
    }
}

#[test]
fn a_fresh_scope_is_brought_to_version_0_once() {
    let Some(server) = server("a_fresh_scope_is_brought_to_version_0_once") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    let host = owner("host", &[]);
    assert_eq!(
        schema::check(&scratch.database, &host, Mode::Auto, COMMAND).unwrap(),
        [0]
    );
    assert!(
        schema::check(&scratch.database, &host, Mode::Auto, COMMAND)
            .unwrap()
            .is_empty()
    );
    assert!(
        schema::check(&scratch.database, &host, Mode::Manual, COMMAND)
            .unwrap()
            .is_empty()
    );
    let status = schema::status(&scratch.database, &host).unwrap();
    assert!(status.current_with_build());
    assert_eq!(status.applied.len(), 1);
    assert_eq!(status.applied[0].applied_by, "start");
    assert_eq!(status.applied[0].checksum, BASELINE.checksum());
}

#[test]
fn owners_of_one_schema_keep_their_versions_apart() {
    let Some(server) = server("owners_of_one_schema_keep_their_versions_apart") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    let host = owner("host", ONE);
    let control = owner("control", OTHER);
    let applied =
        schema::check_all(&scratch.database, &[host, control], Mode::Auto, COMMAND).unwrap();
    assert_eq!(applied, [("host", vec![0, 1]), ("control", vec![0, 1])]);
    for schema in [host, control] {
        let status = schema::status(&scratch.database, &schema).unwrap();
        assert!(status.current_with_build(), "{}", schema.scope);
        assert_eq!(
            status.applied.iter().map(|a| a.version).collect::<Vec<_>>(),
            [0, 1]
        );
    }
    // A third owner, new to the schema, starts from its own baseline.
    let audit = owner("audit", &[]);
    assert_eq!(
        schema::check(&scratch.database, &audit, Mode::Auto, COMMAND).unwrap(),
        [0]
    );
}

#[test]
fn manual_refuses_tables_behind_and_the_command_moves_them() {
    let Some(server) = server("manual_refuses_tables_behind_and_the_command_moves_them") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    let host = owner("host", ONE);
    let refused = schema::check(&scratch.database, &host, Mode::Manual, COMMAND).unwrap_err();
    assert!(
        matches!(&refused, Refusal::Behind { current: None, known: 1, missing, .. } if missing == &[0, 1]),
        "{refused}"
    );
    assert!(
        refused
            .to_string()
            .contains("with `migrate plan` and apply them with `migrate run --backup <name>`"),
        "{refused}"
    );
    let applied = schema::migrate(
        &scratch.database,
        &host,
        Origin::Command {
            backup: Some("snap-1"),
        },
    )
    .unwrap();
    assert_eq!(applied, [0, 1]);
    assert!(
        schema::check(&scratch.database, &host, Mode::Manual, COMMAND)
            .unwrap()
            .is_empty()
    );
    let status = schema::status(&scratch.database, &host).unwrap();
    assert_eq!(status.applied[1].applied_by, "migrate");
    assert_eq!(status.applied[1].note.as_deref(), Some("backup: snap-1"));
}

/// E29: tables newer than the build refuse, and change nothing: no owner is migrated while
/// another is refused.
#[test]
fn what_blocks_one_owner_refuses_before_any_is_migrated() {
    let Some(server) = server("what_blocks_one_owner_refuses_before_any_is_migrated") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    // A newer build migrated the control tables to a version this one does not know.
    schema::migrate(&scratch.database, &owner("control", OTHER), Origin::Start).unwrap();
    let host = owner("host", ONE);
    let older_control = owner("control", &[]);
    for mode in [Mode::Auto, Mode::Manual] {
        let refused = schema::check_all(&scratch.database, &[host, older_control], mode, COMMAND)
            .unwrap_err();
        assert!(matches!(refused, Refusal::Ahead { .. }), "{refused}");
    }
    let host_status = schema::status(&scratch.database, &host).unwrap();
    assert!(
        host_status.applied.is_empty(),
        "the host tables were left as they were"
    );
    // Under `manual`, one owner behind refuses the start before another is touched.
    let scratch = scratch_with(&server, 2);
    schema::migrate(&scratch.database, &owner("host", &[]), Origin::Start).unwrap();
    let refused = schema::check_all(
        &scratch.database,
        &[owner("host", ONE), owner("control", OTHER)],
        Mode::Manual,
        COMMAND,
    )
    .unwrap_err();
    assert!(
        matches!(&refused, Refusal::Behind { scope: "host", missing, .. } if missing == &[1]),
        "{refused}"
    );
    let control = schema::status(&scratch.database, &owner("control", OTHER)).unwrap();
    assert!(control.applied.is_empty());
}

/// Tables another release set up are refused whatever it did to them after, under either mode and
/// by the command, and the owners beside them, new to the schema, get no table.
#[test]
fn tables_another_release_set_up_are_refused_and_nothing_is_applied() {
    let Some(server) = server("tables_another_release_set_up_are_refused_and_nothing_is_applied")
    else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    const LATER: &[Migration] = &[
        OTHER[0],
        Migration {
            version: 2,
            name: "later",
            statements: "ALTER TABLE other ADD COLUMN text text;",
        },
    ];
    schema::migrate(&scratch.database, &owner("host", LATER), Origin::Start).unwrap();
    let owners = [owner("host", ONE), owner("streams", OTHER)];
    let refusals = [
        schema::check_all(&scratch.database, &owners, Mode::Auto, COMMAND).unwrap_err(),
        schema::check_all(&scratch.database, &owners, Mode::Manual, COMMAND).unwrap_err(),
        schema::migrate_all(&scratch.database, &owners, Some("snap-1")).unwrap_err(),
    ];
    for refused in refusals {
        assert!(
            matches!(refused, Refusal::SetUpOtherwise { scope: "host", .. }),
            "{refused}"
        );
    }
    let streams = schema::status(&scratch.database, &owners[1]).unwrap();
    assert!(streams.applied.is_empty(), "{streams:?}");
}

#[test]
fn an_edited_migration_is_refused() {
    let Some(server) = server("an_edited_migration_is_refused") else {
        return;
    };
    let scratch = scratch_with(&server, 2);
    let host = owner("host", &[]);
    schema::check(&scratch.database, &host, Mode::Auto, COMMAND).unwrap();
    scratch
        .database
        .write(|unit| unit.batch_execute("UPDATE schema_migrations SET checksum = 'edited'"))
        .unwrap();
    let refused = schema::check(&scratch.database, &host, Mode::Auto, COMMAND).unwrap_err();
    assert!(matches!(refused, Refusal::Changed { .. }), "{refused}");
}

#[test]
fn a_schema_that_does_not_exist_is_refused() {
    let Some(server) = server("a_schema_that_does_not_exist_is_refused") else {
        return;
    };
    let missing = format!("missing_{}", std::process::id());
    let database = Database::connect(config(&server, Some(missing), 1)).unwrap();
    let refused = schema::check(&database, &owner("host", &[]), Mode::Auto, COMMAND).unwrap_err();
    assert!(matches!(refused, Refusal::NoSchema { .. }), "{refused}");
    assert!(refused.to_string().contains("administrator"), "{refused}");
}

/// E29: instances that start together apply each step once.
#[test]
fn instances_starting_together_migrate_once() {
    let Some(server) = server("instances_starting_together_migrate_once") else {
        return;
    };
    let scratch = scratch_with(&server, 1);
    let schemas = [owner("host", ONE), owner("control", OTHER)];
    let applied: Vec<Vec<(&str, Vec<u32>)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let server = &server;
                let name = scratch.schema.clone();
                scope.spawn(move || {
                    let database = Database::connect(config(server, Some(name), 1)).unwrap();
                    schema::check_all(&database, &schemas, Mode::Auto, COMMAND).unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    for scope in ["host", "control"] {
        let mut every: Vec<u32> = applied
            .iter()
            .flatten()
            .filter(|(owner, _)| *owner == scope)
            .flat_map(|(_, versions)| versions.clone())
            .collect();
        every.sort_unstable();
        assert_eq!(every, [0, 1], "{scope}: each version applied once");
    }
}
