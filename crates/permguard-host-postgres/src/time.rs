// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`ClockMark`]: one row a Host, `permguard_clock_marks`.
//!
//! The mark only rises, and the statement that raises it says so: it writes only where the mark
//! held is lower, whichever instance raised that one.

use std::sync::Arc;

use permguard_host::time::{ClockMark, MarkError};

use permguard_postgres::database::{Database, DbError};

/// A database that did not answer, or answered what this store cannot read, as the contract
/// says it: the orphan rule keeps a `From` here, since neither type is this crate's.
fn unanswered(error: DbError) -> MarkError {
    MarkError::Unavailable(Box::new(error))
}

/// The clock's high-water mark of the Host `scope` names, in the database.
pub struct PostgresClockMark {
    database: Arc<Database>,
    scope: String,
}

impl PostgresClockMark {
    /// The mark kept under `scope`: the Host's, one for all its instances.
    pub fn new(database: Arc<Database>, scope: impl Into<String>) -> Self {
        Self {
            database,
            scope: scope.into(),
        }
    }
}

impl ClockMark for PostgresClockMark {
    fn read(&self) -> Result<Option<i64>, MarkError> {
        self.database
            .write(|transaction| {
                Ok(transaction
                    .query_opt(
                        "SELECT mark FROM permguard_clock_marks WHERE scope = $1",
                        &[&self.scope],
                    )?
                    .map(|row| row.get(0)))
            })
            .map_err(unanswered)
    }

    fn raise(&self, mark: i64) -> Result<(), MarkError> {
        self.database
            .write(|transaction| {
                transaction.execute(
                    "INSERT INTO permguard_clock_marks AS held (scope, mark) VALUES ($1, $2)
                 ON CONFLICT (scope) DO UPDATE SET mark = EXCLUDED.mark
                 WHERE held.mark < EXCLUDED.mark",
                    &[&self.scope, &mark],
                )
            })
            .map_err(unanswered)?;
        Ok(())
    }

    fn remedy(&self) -> String {
        format!(
            "with every instance stopped, delete the row of `{}` in `permguard_clock_marks`",
            self.scope
        )
    }
}
