// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A schema's migrations, by owner: the version table, what each owner's tables are at, and
//! migrating them (knowledge: permguard 1-architecture/8 § The schema, by owner; Enterprise
//! permguard-enterprise-platform/03-database § 3).
//!
//! Each owner of tables, a Plane or the Host, is a [`Schema`]: a scope, the PostgreSQL schema
//! its tables live in, and its migrations. Version 0 is the baseline every scope shares,
//! `schema_migrations` keyed by scope and version. An owner's own migrations count from 1 with
//! no gap and are never edited once released: a change is a new one. Each is applied in a
//! transaction of its own that holds the schema's migration scope, so two instances starting
//! together migrate once, and the second finds nothing left to do.
//!
//! Several owners may share one schema, as Permguard's do, or keep one each, as the Enterprise
//! Planes do: the version table tells them apart by scope.

use permguard_postgres::{Database, DbError, Failure, SqlError, Unit};
use sha2::{Digest as _, Sha256};

/// One step of an owner's tables: the statements that take them from the version before.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub statements: &'static str,
}

impl Migration {
    /// SHA-256 of the statements, line endings normalised to `\n`: one checksum on every platform
    /// the build was made on.
    pub fn checksum(&self) -> String {
        let normalised = self.statements.replace("\r\n", "\n");
        permguard_core::encoding::hex(&Sha256::digest(normalised.as_bytes()))
    }
}

/// The baseline, version 0 of every scope: the table the versions are recorded in, made once in
/// the schema the connection's search path names.
pub const BASELINE: Migration = Migration {
    version: 0,
    name: "baseline",
    statements: include_str!("../migrations/db/0000_baseline.sql"),
};

/// The tables of one owner: who it is in the version table, where its tables live, and its
/// migrations after the baseline.
#[derive(Debug, Clone, Copy)]
pub struct Schema {
    /// The owner in `schema_migrations.scope`: lowercase letters, digits and `_`, `host` or a
    /// Plane's id.
    pub scope: &'static str,
    /// The PostgreSQL schema its tables live in, lowercase letters, digits and `_`; empty for the
    /// one the connection's search path names, which a deployment's configuration chooses.
    pub name: &'static str,
    /// The owner's own migrations, from 1, oldest first.
    pub migrations: &'static [Migration],
}

impl Schema {
    /// Every step, the baseline first.
    pub fn steps(&self) -> Vec<Migration> {
        std::iter::once(BASELINE)
            .chain(self.migrations.iter().copied())
            .collect()
    }

    /// The version this build knows.
    pub fn known(&self) -> u32 {
        self.migrations.last().map_or(0, |last| last.version)
    }

    /// Whether the scope is a name, the migrations count from 1 with no gap and none is empty: a
    /// build that breaks it is a mistake its tests catch.
    pub fn well_formed(&self) -> bool {
        let name = |text: &str| {
            text.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        };
        !self.scope.is_empty()
            && name(self.scope)
            && name(self.name)
            && self
                .migrations
                .iter()
                .enumerate()
                .all(|(index, migration)| {
                    u32::try_from(index + 1).is_ok_and(|v| v == migration.version)
                        && !migration.name.is_empty()
                        && !migration.statements.trim().is_empty()
                })
    }

    /// How a sentence names it: the schema, and the owner when the schema is not named after it.
    pub fn label(&self) -> String {
        label(self.scope, self.name)
    }
}

fn label(scope: &str, schema: &str) -> String {
    match schema {
        "" => format!("`{scope}` tables"),
        schema if schema == scope => format!("schema `{schema}`"),
        schema => format!("`{scope}` tables in schema `{schema}`"),
    }
}

/// A version an owner's tables record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub version: u32,
    pub name: String,
    pub checksum: String,
    pub applied_at: String,
    pub applied_by: String,
    pub note: Option<String>,
}

/// What an owner's tables are at, against what the build knows.
#[derive(Debug, Clone)]
pub struct Status {
    pub scope: &'static str,
    pub schema: &'static str,
    /// Whether the schema exists: the bootstrap made it, or the search path names one.
    pub exists: bool,
    /// The versions recorded for the scope; none when `schema_migrations` is not there yet.
    pub applied: Vec<Applied>,
    /// The version this build knows.
    pub known: u32,
    /// The steps the scope lacks, oldest first.
    pub pending: Vec<Migration>,
    /// The versions recorded whose statements this build has otherwise.
    pub changed: Vec<u32>,
    /// The versions recorded that this build does not know: a newer build migrated it.
    pub unknown: Vec<u32>,
    /// Whether another release set the tables up, their first migration other than this build's:
    /// no step leads from them to these, so what follows is not compared and the three lists
    /// above are empty.
    pub set_up_otherwise: bool,
}

impl Status {
    /// This status, of tables another release set up.
    #[must_use]
    pub fn of_another_release(self) -> Self {
        Self {
            pending: Vec::new(),
            changed: Vec::new(),
            unknown: Vec::new(),
            set_up_otherwise: true,
            ..self
        }
    }

    /// The highest version recorded; none before the baseline.
    pub fn current(&self) -> Option<u32> {
        self.applied.iter().map(|applied| applied.version).max()
    }

    /// Whether the scope is exactly at the build's version, nothing changed.
    pub fn current_with_build(&self) -> bool {
        self.exists
            && !self.set_up_otherwise
            && self.pending.is_empty()
            && self.changed.is_empty()
            && self.unknown.is_empty()
    }

    /// How a sentence names the owner's tables.
    pub fn label(&self) -> String {
        label(self.scope, self.schema)
    }
}

/// The command an operator reads and migrates the tables with, in the words of the program that has
/// it: what a refusal tells them to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command {
    /// What says the version of each owner's tables and what blocks them.
    pub status: &'static str,
    /// What shows the statements a run would execute.
    pub plan: &'static str,
    /// What brings the tables to the build's version, the backup it names included.
    pub run: &'static str,
}

/// Why an owner's tables are not served, or not migrated.
#[derive(Debug)]
pub enum Refusal {
    /// The schema does not exist, or the role cannot see it.
    NoSchema {
        scope: &'static str,
        schema: &'static str,
    },
    /// Another release set the tables up: the first migration recorded has other statements than
    /// this build's, and no step leads from those tables to these
    /// (`req1-iam-community.md` SEC-055).
    SetUpOtherwise {
        scope: &'static str,
        schema: &'static str,
    },
    /// The tables are behind, and the mode leaves migrating to an operator.
    Behind {
        scope: &'static str,
        schema: &'static str,
        current: Option<u32>,
        known: u32,
        missing: Vec<u32>,
        command: Command,
    },
    /// A newer build migrated them.
    Ahead {
        scope: &'static str,
        schema: &'static str,
        versions: Vec<u32>,
        known: u32,
    },
    /// A migration recorded after the first has other statements in this build: a released step
    /// was edited.
    Changed {
        scope: &'static str,
        schema: &'static str,
        versions: Vec<u32>,
    },
    /// The database failed.
    Database(DbError),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let list = |versions: &[u32]| {
            versions
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            Self::NoSchema { scope, schema } => write!(
                formatter,
                "the {} cannot be reached: the schema does not exist, or its role cannot use \
                 it; the database's administrator creates it",
                label(scope, schema)
            ),
            Self::SetUpOtherwise { scope, schema } => write!(
                formatter,
                "the {} were set up by another release: the migration that sets them up has \
                 other statements than this build's, and nothing reads or converts tables set up \
                 otherwise; recreate the store, these tables empty, and start again",
                label(scope, schema)
            ),
            Self::Behind {
                scope,
                schema,
                current,
                known,
                missing,
                command,
            } => write!(
                formatter,
                "the {} are at version {}, this build needs {known}, so they lack {}; review \
                 them with `{}` and apply them with `{}`",
                label(scope, schema),
                current.map_or_else(|| "none".to_owned(), |version| version.to_string()),
                match missing.as_slice() {
                    [one] => format!("version {one}"),
                    many => format!("versions {}", list(many)),
                },
                command.plan,
                command.run
            ),
            Self::Ahead {
                scope,
                schema,
                versions,
                known,
            } => write!(
                formatter,
                "the {} hold versions {} this build does not know, it knows up to {known}: a \
                 newer build migrated them, and an older one must not serve them",
                label(scope, schema),
                list(versions)
            ),
            Self::Changed {
                scope,
                schema,
                versions,
            } => write!(
                formatter,
                "the {} recorded versions {} with other statements than this build's: a \
                 released migration was edited; restore it and add a new one",
                label(scope, schema),
                list(versions)
            ),
            Self::Database(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for Refusal {}

impl From<DbError> for Refusal {
    fn from(error: DbError) -> Self {
        Self::Database(error)
    }
}

/// What `schema`'s tables are at, read in `unit`.
fn read(unit: &Unit, schema: &Schema) -> Result<Status, SqlError> {
    let exists: bool = unit
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_namespace \
                            WHERE nspname = COALESCE(NULLIF($1::text, ''), current_schema()))",
            &[&schema.name],
        )?
        .get(0);
    let table: bool = exists
        && unit
            .query_one(
                "SELECT to_regclass(format('%I.schema_migrations', \
                        COALESCE(NULLIF($1::text, ''), current_schema()))) IS NOT NULL",
                &[&schema.name],
            )?
            .get(0);
    let applied = if table {
        unit.query(
            "SELECT version, name, checksum, \
                    to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                    applied_by, note \
             FROM schema_migrations WHERE scope = $1 ORDER BY version",
            &[&schema.scope],
        )?
        .iter()
        .map(|row| Applied {
            version: u32::try_from(row.get::<_, i32>(0)).unwrap_or_default(),
            name: row.get(1),
            checksum: row.get(2),
            applied_at: row.get(3),
            applied_by: row.get(4),
            note: row.get(5),
        })
        .collect()
    } else {
        Vec::new()
    };
    Ok(compare(schema, exists, applied))
}

/// The status of `applied` against the build's steps: the step that sets the tables up first,
/// since under another one no later version says anything.
fn compare(schema: &Schema, exists: bool, applied: Vec<Applied>) -> Status {
    let steps = schema.steps();
    let pending = steps
        .iter()
        .filter(|step| !applied.iter().any(|done| done.version == step.version))
        .copied()
        .collect();
    let changed = applied
        .iter()
        .filter(|done| {
            steps
                .iter()
                .any(|step| step.version == done.version && step.checksum() != done.checksum)
        })
        .map(|done| done.version)
        .collect::<Vec<_>>();
    let set_up_otherwise = changed.contains(&1);
    let unknown = applied
        .iter()
        .filter(|done| !steps.iter().any(|step| step.version == done.version))
        .map(|done| done.version)
        .collect();
    let status = Status {
        scope: schema.scope,
        schema: schema.name,
        exists,
        applied,
        known: schema.known(),
        pending,
        changed,
        unknown,
        set_up_otherwise: false,
    };
    if set_up_otherwise {
        status.of_another_release()
    } else {
        status
    }
}

/// What `schema`'s tables are at.
pub fn status(database: &Database, schema: &Schema) -> Result<Status, Refusal> {
    Ok(database.write(|unit| read(unit, schema))?)
}

/// What keeps `status` from being served or migrated, whatever the mode: no schema, tables another
/// release set up, versions newer than the build's, or versions recorded with other statements;
/// `None` when only steps are missing, or none.
pub fn blocked(status: &Status) -> Option<Refusal> {
    if !status.exists {
        return Some(Refusal::NoSchema {
            scope: status.scope,
            schema: status.schema,
        });
    }
    if status.set_up_otherwise {
        return Some(Refusal::SetUpOtherwise {
            scope: status.scope,
            schema: status.schema,
        });
    }
    if !status.unknown.is_empty() {
        return Some(Refusal::Ahead {
            scope: status.scope,
            schema: status.schema,
            versions: status.unknown.clone(),
            known: status.known,
        });
    }
    if !status.changed.is_empty() {
        return Some(Refusal::Changed {
            scope: status.scope,
            schema: status.schema,
            versions: status.changed.clone(),
        });
    }
    None
}

/// Who applies a migration, as `schema_migrations.applied_by` records it.
#[derive(Debug, Clone, Copy)]
pub enum Origin<'a> {
    /// The start, in development.
    Start,
    /// The command's run, with the backup taken before it, when one was named.
    Command { backup: Option<&'a str> },
}

/// Brings `schema`'s tables to the build's version: each missing step in a transaction of its
/// own, under the schema's migration scope. Answers the versions applied, none when they were
/// current.
pub fn migrate(
    database: &Database,
    schema: &Schema,
    origin: Origin<'_>,
) -> Result<Vec<u32>, Refusal> {
    let (applied_by, note) = match origin {
        Origin::Start => ("start", None),
        Origin::Command { backup } => ("migrate", backup.map(|name| format!("backup: {name}"))),
    };
    let mut done = Vec::new();
    for step in schema.steps() {
        // One scope for every owner of the schema: `permguard-postgres` keys it under the
        // connection's schema, and the baseline every owner shares is made once under it.
        let applied = database.under_scope("migrations", |unit| {
            let status = read(unit, schema)?;
            if let Some(refusal) = blocked(&status) {
                return Err(Failure::Refused(refusal));
            }
            if status
                .applied
                .iter()
                .any(|done| done.version == step.version)
            {
                return Ok(false);
            }
            unit.batch_execute(step.statements)?;
            let version = i32::try_from(step.version).unwrap_or(i32::MAX);
            unit.execute(
                "INSERT INTO schema_migrations (scope, version, name, checksum, applied_by, note) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &schema.scope,
                    &version,
                    &step.name,
                    &step.checksum(),
                    &applied_by,
                    &note,
                ],
            )?;
            Ok(true)
        })?;
        if applied? {
            done.push(step.version);
        }
    }
    Ok(done)
}

/// Who brings the schema to the build's version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The start migrates: development alone.
    Auto,
    /// The start refuses tables that are behind; an operator migrates them with the command.
    Manual,
}

impl Mode {
    /// The mode `text` names, `auto` or `manual`; `key` is where it was read, for the refusal.
    pub fn parse(text: &str, key: &str) -> anyhow::Result<Self> {
        match text.trim() {
            "auto" => Ok(Self::Auto),
            "manual" => Ok(Self::Manual),
            other => anyhow::bail!("`{key}` is `{other}`: it is `auto` or `manual`"),
        }
    }

    /// The mode in force under `profile`, `said` the one the configuration names at `key`:
    /// `auto` in development unless it says otherwise, `manual` above it, where `auto` is refused
    /// and `command` is what migrates instead.
    pub fn resolve(
        said: Option<Self>,
        profile: permguard_core::assurance::AssuranceProfile,
        key: &str,
        command: Command,
    ) -> anyhow::Result<Self> {
        let development = profile == permguard_core::assurance::AssuranceProfile::Development;
        match said {
            Some(Self::Auto) if !development => anyhow::bail!(
                "`{key}` is `auto` under the `{profile}` profile: only development migrates at \
                 start; set it to `manual` and run `{}` yourself",
                command.run
            ),
            Some(mode) => Ok(mode),
            None if development => Ok(Self::Auto),
            None => Ok(Self::Manual),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

/// What the command's run does for the owners of one schema: refused before any is migrated when one
/// of them is blocked, then each brought to the build's version in order, every step recorded as
/// the command's with the backup taken before it.
pub fn migrate_all(
    database: &Database,
    schemas: &[Schema],
    backup: Option<&str>,
) -> Result<Vec<(&'static str, Vec<u32>)>, Refusal> {
    for schema in schemas {
        if let Some(refusal) = blocked(&status(database, schema)?) {
            return Err(refusal);
        }
    }
    schemas
        .iter()
        .map(|schema| {
            Ok((
                schema.scope,
                migrate(database, schema, Origin::Command { backup })?,
            ))
        })
        .collect()
}

/// The check at start of one owner's tables: at the build's version they are served; behind,
/// they are migrated under `auto` and refused under `manual`, which names `command`; anything else
/// is refused.
pub fn check(
    database: &Database,
    schema: &Schema,
    mode: Mode,
    command: Command,
) -> Result<Vec<u32>, Refusal> {
    Ok(
        check_all(database, std::slice::from_ref(schema), mode, command)?
            .into_iter()
            .flat_map(|(_, applied)| applied)
            .collect(),
    )
}

/// The check at start of several owners sharing one connection, `schemas` in the order they are
/// migrated: what blocks any of them, or what `manual` leaves behind, refuses before any is
/// migrated. Answers each scope with the versions applied to it.
pub fn check_all(
    database: &Database,
    schemas: &[Schema],
    mode: Mode,
    command: Command,
) -> Result<Vec<(&'static str, Vec<u32>)>, Refusal> {
    let mut behind = Vec::new();
    for schema in schemas {
        let status = status(database, schema)?;
        if let Some(refusal) = blocked(&status) {
            return Err(refusal);
        }
        if !status.pending.is_empty() {
            behind.push((schema, status));
        }
    }
    if mode == Mode::Manual
        && let Some((schema, status)) = behind.first()
    {
        return Err(Refusal::Behind {
            scope: schema.scope,
            schema: schema.name,
            current: status.current(),
            known: status.known,
            missing: status.pending.iter().map(|step| step.version).collect(),
            command,
        });
    }
    schemas
        .iter()
        .map(|schema| Ok((schema.scope, migrate(database, schema, Origin::Start)?)))
        .collect()
}

/// What `status` says of the tables, as the command writes it: true when they are current with the
/// build.
pub fn write_status(output: &mut dyn std::io::Write, status: &Status) -> std::io::Result<bool> {
    if !status.exists {
        writeln!(
            output,
            "  the schema does not exist, or its role cannot use it"
        )?;
        return Ok(false);
    }
    writeln!(
        output,
        "  at version {}, this build knows {}",
        status
            .current()
            .map_or_else(|| "none".to_owned(), |version| version.to_string()),
        status.known
    )?;
    for applied in &status.applied {
        writeln!(
            output,
            "  {:>4}  {:<32} {}  {}{}",
            applied.version,
            applied.name,
            applied.applied_at,
            applied.applied_by,
            applied
                .note
                .as_deref()
                .map(|note| format!(" ({note})"))
                .unwrap_or_default()
        )?;
    }
    if status.set_up_otherwise {
        writeln!(
            output,
            "  set up by another release: this build reads none of it, and nothing converts it"
        )?;
    }
    for step in &status.pending {
        writeln!(output, "  {:>4}  {:<32} missing", step.version, step.name)?;
    }
    for version in &status.changed {
        writeln!(
            output,
            "  {version:>4}  changed: recorded with other statements than this build's"
        )?;
    }
    for version in &status.unknown {
        writeln!(
            output,
            "  {version:>4}  unknown to this build: a newer one migrated the tables"
        )?;
    }
    Ok(status.current_with_build())
}

/// The SQL a run would execute for `status`, as the command writes its plan: false when something
/// blocks it, which `command` says.
pub fn write_plan(
    output: &mut dyn std::io::Write,
    status: &Status,
    command: Command,
) -> std::io::Result<bool> {
    if blocked(status).is_some() {
        writeln!(
            output,
            "-- {}: no plan: `{}` says what blocks it",
            status.label(),
            command.status
        )?;
        return Ok(false);
    }
    if status.pending.is_empty() {
        writeln!(
            output,
            "-- {}: nothing to do, at version {}",
            status.label(),
            status.known
        )?;
        return Ok(true);
    }
    writeln!(output, "-- {}", status.label())?;
    for step in &status.pending {
        writeln!(
            output,
            "-- version {}: {} (sha256 {})",
            step.version,
            step.name,
            step.checksum()
        )?;
        writeln!(output, "{}", step.statements.trim_end())?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const ONE: &[Migration] = &[Migration {
        version: 1,
        name: "first",
        statements: "CREATE TABLE first (id integer);",
    }];

    fn schema(migrations: &'static [Migration]) -> Schema {
        Schema {
            scope: "iam",
            name: "iam",
            migrations,
        }
    }

    fn applied(version: u32, checksum: &str) -> Applied {
        Applied {
            version,
            name: String::new(),
            checksum: checksum.to_owned(),
            applied_at: String::new(),
            applied_by: "start".to_owned(),
            note: None,
        }
    }

    /// The words of no program in particular.
    const COMMAND: Command = Command {
        status: "say",
        plan: "see",
        run: "move",
    };

    #[test]
    fn the_checksum_ignores_line_endings() {
        let lf = Migration {
            version: 1,
            name: "x",
            statements: "a;\nb;\n",
        };
        let crlf = Migration {
            version: 1,
            name: "x",
            statements: "a;\r\nb;\r\n",
        };
        assert_eq!(lf.checksum(), crlf.checksum());
        assert_eq!(lf.checksum().len(), 64);
    }

    #[test]
    fn versions_count_from_one_with_no_gap_under_a_named_scope() {
        assert!(schema(&[]).well_formed());
        assert!(schema(ONE).well_formed());
        let gap = &[Migration {
            version: 2,
            name: "x",
            statements: "SELECT 1;",
        }];
        assert!(!schema(gap).well_formed());
        let empty = &[Migration {
            version: 1,
            name: "x",
            statements: "  ",
        }];
        assert!(!schema(empty).well_formed());
        for (scope, name) in [("", ""), ("Host", ""), ("host", "a-b")] {
            assert!(
                !Schema {
                    scope,
                    name,
                    migrations: ONE
                }
                .well_formed(),
                "{scope} {name}"
            );
        }
        assert!(
            Schema {
                scope: "host",
                name: "",
                migrations: ONE
            }
            .well_formed()
        );
    }

    #[test]
    fn a_fresh_scope_lacks_the_baseline_alone() {
        let status = compare(&schema(&[]), true, Vec::new());
        assert_eq!(
            status.pending.iter().map(|m| m.version).collect::<Vec<_>>(),
            [0]
        );
        assert_eq!(status.current(), None);
        assert!(!status.current_with_build());
    }

    #[test]
    fn an_edited_or_unknown_version_blocks() {
        let status = compare(&schema(&[]), true, vec![applied(0, "other")]);
        assert_eq!(status.changed, [0]);
        assert!(matches!(blocked(&status), Some(Refusal::Changed { .. })));
        let status = compare(
            &schema(&[]),
            true,
            vec![applied(0, &BASELINE.checksum()), applied(1, "x")],
        );
        assert_eq!(status.unknown, [1]);
        assert!(matches!(blocked(&status), Some(Refusal::Ahead { .. })));
        let status = compare(&schema(&[]), false, Vec::new());
        assert!(matches!(blocked(&status), Some(Refusal::NoSchema { .. })));
    }

    #[test]
    fn a_refusal_names_the_owner_and_what_to_do() {
        let behind = Refusal::Behind {
            scope: "control",
            schema: "",
            current: None,
            known: 0,
            missing: vec![0],
            command: COMMAND,
        };
        let text = behind.to_string();
        assert!(
            text.contains("review them with `see` and apply them with `move`"),
            "{text}"
        );
        assert!(text.contains("`control` tables"), "{text}");
        let none = Refusal::NoSchema {
            scope: "iam",
            schema: "iam",
        }
        .to_string();
        assert!(none.contains("schema `iam`"), "{none}");
        assert!(
            Refusal::Changed {
                scope: "audit",
                schema: "pg",
                versions: vec![1]
            }
            .to_string()
            .contains("`audit` tables in schema `pg`")
        );
    }

    /// SEC-055: tables another release set up, their first migration other than this build's, are
    /// to be recreated, never converted, and the refusal names no table; an edited later step is
    /// a developer's to restore.
    #[test]
    fn tables_set_up_by_another_release_are_to_be_recreated() {
        let status = compare(
            &schema(ONE),
            true,
            vec![
                applied(0, &BASELINE.checksum()),
                applied(1, "another release"),
            ],
        );
        assert!(
            status.set_up_otherwise && status.changed.is_empty(),
            "{status:?}"
        );
        let refused = blocked(&status).expect("refused");
        assert!(
            matches!(refused, Refusal::SetUpOtherwise { scope: "iam", .. }),
            "{refused}"
        );
        let refusal = refused.to_string();
        assert_eq!(
            refusal,
            "the schema `iam` were set up by another release: the migration that sets them up \
             has other statements than this build's, and nothing reads or converts tables set \
             up otherwise; recreate the store, these tables empty, and start again"
        );
        let edited = Refusal::Changed {
            scope: "host",
            schema: "",
            versions: vec![2],
        }
        .to_string();
        assert!(edited.contains("restore it and add a new one"), "{edited}");
        assert!(!edited.contains("recreate"), "{edited}");
    }

    /// Tables another release set up and then took further than this build knows are its tables,
    /// not a newer build's: the first step is compared before any other. Right up to there, a
    /// later version is a newer build's.
    #[test]
    fn another_first_step_is_told_before_a_version_this_build_does_not_know() {
        let of = |first: &str| {
            compare(
                &schema(ONE),
                true,
                vec![
                    applied(0, &BASELINE.checksum()),
                    applied(1, first),
                    applied(2, "later"),
                ],
            )
        };
        let otherwise = of("another release");
        assert!(matches!(
            blocked(&otherwise),
            Some(Refusal::SetUpOtherwise { .. })
        ));
        assert!(otherwise.unknown.is_empty() && !otherwise.current_with_build());
        let mut said = Vec::new();
        assert!(!write_status(&mut said, &otherwise).unwrap());
        let said = String::from_utf8(said).unwrap();
        assert!(said.contains("set up by another release"), "{said}");
        assert!(!said.contains("a newer one migrated"), "{said}");
        let mut planned = Vec::new();
        assert!(!write_plan(&mut planned, &otherwise, COMMAND).unwrap());
        let planned = String::from_utf8(planned).unwrap();
        assert!(planned.contains("`say` says what blocks it"), "{planned}");

        let newer = of(&ONE[0].checksum());
        assert_eq!(newer.unknown, [2]);
        assert!(matches!(blocked(&newer), Some(Refusal::Ahead { .. })));
    }

    #[test]
    fn auto_is_developments_alone() {
        use permguard_core::assurance::AssuranceProfile::{Development, Production, Regulated};
        assert_eq!(
            Mode::resolve(None, Development, "k", COMMAND).unwrap(),
            Mode::Auto
        );
        assert_eq!(
            Mode::resolve(None, Production, "k", COMMAND).unwrap(),
            Mode::Manual
        );
        assert_eq!(
            Mode::resolve(None, Regulated, "k", COMMAND).unwrap(),
            Mode::Manual
        );
        assert_eq!(
            Mode::resolve(Some(Mode::Manual), Development, "k", COMMAND).unwrap(),
            Mode::Manual
        );
        for profile in [Production, Regulated] {
            let refused = Mode::resolve(Some(Mode::Auto), profile, "the.key", COMMAND).unwrap_err();
            let refused = refused.to_string();
            assert!(
                refused.contains("the.key") && refused.contains("run `move` yourself"),
                "{refused}"
            );
        }
        assert!(Mode::parse("sometimes", "k").is_err());
        assert_eq!(Mode::parse(" manual ", "k").unwrap(), Mode::Manual);
    }

    #[test]
    fn a_plan_shows_the_statements_and_a_blocked_one_says_so() {
        let mut output = Vec::new();
        let status = compare(&schema(ONE), true, vec![applied(0, &BASELINE.checksum())]);
        assert!(write_plan(&mut output, &status, COMMAND).unwrap());
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("CREATE TABLE first"), "{text}");
        assert!(text.contains(&ONE[0].checksum()), "{text}");
        let mut output = Vec::new();
        let edited = compare(&schema(ONE), true, vec![applied(0, "x")]);
        assert!(!write_plan(&mut output, &edited, COMMAND).unwrap());
    }
}
