// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Generic, forward-only PostgreSQL schema migrations with SHA-256 integrity checks.
//!
//! Version 0 is the shared baseline (`schema_migrations`). A schema's own migrations count from 1
//! with no gap and are never edited once released: any change is a new version. Each step runs in
//! its own transaction under the schema's migration scope, so concurrent instances starting
//! together migrate once and the rest find nothing pending.

use sha2::{Digest as _, Sha256};

use crate::database::{Database, DbError, Failure, SqlError, Unit};

/// How startup handles a schema that is behind the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Apply missing migrations automatically at startup (development).
    Auto,
    /// Refuse to start when migrations are pending; an operator runs them explicitly (production).
    Manual,
}

impl Mode {
    /// Canonical lowercase name for logs and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

/// One forward-only migration step.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub statements: &'static str,
}

impl Migration {
    /// SHA-256 hex digest of `statements` with line endings normalized to `\n`.
    #[must_use]
    pub fn checksum(&self) -> String {
        let normalized = self.statements.replace("\r\n", "\n");
        Sha256::digest(normalized.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// Version 0 baseline shared by every schema: creates `schema_migrations`.
pub const BASELINE: Migration = Migration {
    version: 0,
    name: "baseline",
    statements: include_str!("../migrations/db/0000_baseline.sql"),
};

/// A schema and its ordered forward-only migrations after [`BASELINE`].
///
/// When `name` is empty, the connection's active `current_schema()` is inspected.
#[derive(Debug, Clone, Copy)]
pub struct Schema {
    /// Schema name (`lowercase`, digits, `_`), or `""` to use the connection's `current_schema()`.
    pub name: &'static str,
    /// Migrations numbered `1..=N` without gaps, oldest first.
    pub migrations: &'static [Migration],
}

impl Schema {
    /// Every step starting with [`BASELINE`].
    #[must_use]
    pub fn steps(&self) -> Vec<Migration> {
        std::iter::once(BASELINE)
            .chain(self.migrations.iter().copied())
            .collect()
    }

    /// Highest version known to this build (`0` when `migrations` is empty).
    #[must_use]
    pub fn known(&self) -> u32 {
        self.migrations.last().map_or(0, |last| last.version)
    }

    /// Whether migrations count strictly from `1` with no gaps and non-empty SQL.
    #[must_use]
    pub fn well_formed(&self) -> bool {
        self.migrations
            .iter()
            .enumerate()
            .all(|(index, migration)| {
                u32::try_from(index + 1).is_ok_and(|v| v == migration.version)
                    && !migration.name.is_empty()
                    && !migration.statements.trim().is_empty()
            })
    }
}

/// One row recorded in `schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub version: u32,
    pub name: String,
    pub checksum: String,
    pub applied_at: String,
    pub applied_by: String,
    pub note: Option<String>,
}

/// Observed state of a schema compared against the build's [`Schema`].
#[derive(Debug, Clone)]
pub struct Status {
    pub schema: &'static str,
    pub exists: bool,
    pub applied: Vec<Applied>,
    pub known: u32,
    pub pending: Vec<Migration>,
    pub changed: Vec<u32>,
    pub unknown: Vec<u32>,
}

impl Status {
    /// Highest recorded version, or `None` before baseline is applied.
    #[must_use]
    pub fn current(&self) -> Option<u32> {
        self.applied.iter().map(|applied| applied.version).max()
    }

    /// Whether the schema exists and matches this build exactly.
    #[must_use]
    pub fn current_with_build(&self) -> bool {
        self.exists && self.pending.is_empty() && self.changed.is_empty() && self.unknown.is_empty()
    }
}

/// Reason a schema cannot be served or migrated.
#[derive(Debug)]
pub enum Refusal {
    NoSchema {
        schema: &'static str,
    },
    Behind {
        schema: &'static str,
        current: Option<u32>,
        known: u32,
        missing: Vec<u32>,
    },
    Ahead {
        schema: &'static str,
        versions: Vec<u32>,
        known: u32,
    },
    Changed {
        schema: &'static str,
        versions: Vec<u32>,
    },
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
        fn label(schema: &str) -> &str {
            if schema.is_empty() { "current" } else { schema }
        }
        match self {
            Self::NoSchema { schema } => write!(
                formatter,
                "the schema `{}` does not exist, or its role cannot use it",
                label(schema)
            ),
            Self::Behind {
                schema,
                current,
                known,
                missing,
            } => write!(
                formatter,
                "the schema `{}` is at version {}, this build needs {known}, so it lacks {}; \
                 review them with `migrate plan` and apply them with `migrate run --backup <name>`",
                label(schema),
                current.map_or_else(|| "none".to_owned(), |version| version.to_string()),
                list(missing),
            ),
            Self::Ahead {
                schema,
                versions,
                known,
            } => write!(
                formatter,
                "the schema `{}` holds versions {} this build does not know, it knows up to \
                 {known}: a newer build migrated it, and an older one must not serve it",
                label(schema),
                list(versions),
            ),
            Self::Changed { schema, versions } => write!(
                formatter,
                "the schema `{}` recorded versions {} with other statements than this build's: \
                 a released migration was edited; restore it and add a new one",
                label(schema),
                list(versions),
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

fn read(unit: &Unit, schema: &Schema) -> Result<Status, SqlError> {
    let exists: bool = unit
        .query_one(
            "SELECT EXISTS ( \
                 SELECT 1 FROM pg_namespace \
                 WHERE nspname = COALESCE(NULLIF($1::text, ''), current_schema()) \
             )",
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
             FROM schema_migrations ORDER BY version",
            &[],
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
        .collect();
    let unknown = applied
        .iter()
        .filter(|done| !steps.iter().any(|step| step.version == done.version))
        .map(|done| done.version)
        .collect();
    Status {
        schema: schema.name,
        exists,
        applied,
        known: schema.known(),
        pending,
        changed,
        unknown,
    }
}

/// Inspects the current migration state of `schema` in `database`.
pub fn status(database: &Database, schema: &Schema) -> Result<Status, Refusal> {
    Ok(database.write(|unit| read(unit, schema))?)
}

fn blocked(status: &Status) -> Option<Refusal> {
    if !status.exists {
        return Some(Refusal::NoSchema {
            schema: status.schema,
        });
    }
    if !status.unknown.is_empty() {
        return Some(Refusal::Ahead {
            schema: status.schema,
            versions: status.unknown.clone(),
            known: status.known,
        });
    }
    if !status.changed.is_empty() {
        return Some(Refusal::Changed {
            schema: status.schema,
            versions: status.changed.clone(),
        });
    }
    None
}

/// Caller recorded in `schema_migrations.applied_by`.
#[derive(Debug, Clone, Copy)]
pub enum Origin<'a> {
    /// Automatic migration during startup.
    Start,
    /// Explicit operator migration command, with optional backup label.
    Command { backup: Option<&'a str> },
}

/// Applies every missing step of `schema` in order, each in its own transaction under the
/// schema's migration scope, returning the versions applied.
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
        let applied = database.under_scope("migrations", |unit| {
            let current = read(unit, schema)?;
            if let Some(refusal) = blocked(&current) {
                return Err(Failure::Refused(refusal));
            }
            if current
                .applied
                .iter()
                .any(|recorded| recorded.version == step.version)
            {
                return Ok(false);
            }
            unit.batch_execute(step.statements)?;
            let version = i32::try_from(step.version).unwrap_or(i32::MAX);
            unit.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_by, note) \
                 VALUES ($1, $2, $3, $4, $5)",
                &[&version, &step.name, &step.checksum(), &applied_by, &note],
            )?;
            Ok(true)
        })?;
        if applied? {
            done.push(step.version);
        }
    }
    Ok(done)
}

/// Startup check: serves when current, migrates under [`Mode::Auto`], refuses under [`Mode::Manual`].
pub fn check(database: &Database, schema: &Schema, mode: Mode) -> Result<Vec<u32>, Refusal> {
    let current = status(database, schema)?;
    if let Some(refusal) = blocked(&current) {
        return Err(refusal);
    }
    if current.pending.is_empty() {
        return Ok(Vec::new());
    }
    match mode {
        Mode::Auto => migrate(database, schema, Origin::Start),
        Mode::Manual => Err(Refusal::Behind {
            schema: schema.name,
            current: current.current(),
            known: current.known,
            missing: current.pending.iter().map(|step| step.version).collect(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &[Migration] = &[Migration {
        version: 1,
        name: "first",
        statements: "CREATE TABLE first (id integer);",
    }];

    fn applied(version: u32, checksum: &str) -> Applied {
        Applied {
            version,
            name: format!("v{version}"),
            checksum: checksum.to_owned(),
            applied_at: "2026-12-20T00:00:00Z".to_owned(),
            applied_by: "test".to_owned(),
            note: None,
        }
    }

    #[test]
    fn checksum_normalizes_line_endings() {
        let lf = Migration {
            version: 1,
            name: "a",
            statements: "SELECT 1;\nSELECT 2;\n",
        };
        let crlf = Migration {
            version: 1,
            name: "a",
            statements: "SELECT 1;\r\nSELECT 2;\r\n",
        };
        assert_eq!(lf.checksum(), crlf.checksum());
    }

    #[test]
    fn well_formed_rejects_gaps() {
        let ok = Schema {
            name: "s",
            migrations: ONE,
        };
        assert!(ok.well_formed());
        let gap = &[Migration {
            version: 2,
            name: "second",
            statements: "SELECT 1;",
        }];
        assert!(
            !Schema {
                name: "s",
                migrations: gap,
            }
            .well_formed()
        );
    }

    #[test]
    fn compare_detects_current_changed_and_ahead() {
        let schema = Schema {
            name: "s",
            migrations: ONE,
        };
        let current = compare(
            &schema,
            true,
            vec![
                applied(0, &BASELINE.checksum()),
                applied(1, &ONE[0].checksum()),
            ],
        );
        assert!(current.current_with_build());
        assert!(blocked(&current).is_none());

        let edited = compare(
            &schema,
            true,
            vec![applied(0, &BASELINE.checksum()), applied(1, "bad")],
        );
        assert!(matches!(blocked(&edited), Some(Refusal::Changed { .. })));

        let ahead = compare(
            &schema,
            true,
            vec![
                applied(0, &BASELINE.checksum()),
                applied(1, &ONE[0].checksum()),
                applied(2, "future"),
            ],
        );
        assert!(matches!(blocked(&ahead), Some(Refusal::Ahead { .. })));
    }
}
