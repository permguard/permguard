// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! The migrations of PostgreSQL tables, by owner (knowledge: permguard 1-architecture/8 § The
//! schema, by owner; Enterprise permguard-enterprise-platform/03-database).
//!
//! Each owner of tables, the Host or a Plane, keeps its migrations beside its stores, and the
//! build knows the version they must be at. Tables at another version are not served: under the
//! `development` profile the start brings them up to date, from `production` up an operator does:
//! with `permguard database migrate` in Permguard, with a Plane binary's `migrate` in the
//! Enterprise.
//!
//! | Module       | What it is                                                                           |
//! | ------------ | ------------------------------------------------------------------------------------ |
//! | [`schema`]   | the migrations, the version table by scope, the mode, the check, `status` and `plan` |
//! | [`settings`] | a Plane's own `<plane>Database:` section, its keys and its connection: Enterprise    |
//! | [`command`]  | a Plane binary's `migrate status`, `plan` and `run`: Enterprise                      |
//! | `testing`    | a test's schema at the versions of the owners it names: feature `test-support`       |
//!
//! Permguard's owners share the deployment's one schema and connection, opened by its storage
//! backend, which checks at start the Host's tables and those of the Planes the process serves; the
//! Enterprise Planes keep a database, a role and a schema each, through [`settings`] and
//! [`command`], and `permguard-server`'s feature `database` checks a Plane's at start. Both build on
//! `permguard-postgres`: its connections, their TLS and its units of work.

pub mod command;
pub mod schema;
pub mod settings;
#[cfg(feature = "test-support")]
pub mod testing;

pub use schema::{Migration, Mode, Schema};
pub use settings::DatabaseKeys;

/// Selects the process-wide TLS provider before any client or listener builds a Rustls
/// configuration. AWS clients enable AWS-LC while Permguard's pinned TLS policy uses `ring`, so a
/// binary that contains both must make the choice explicitly.
pub fn install_crypto_provider() {
    // Rustls 0.23.48 deprecates the ring provider; Permguard's TLS policy remains pinned to it.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Everything a Plane says about its database: what the composition and the command need.
#[derive(Debug, Clone, Copy)]
pub struct PlaneDatabase {
    /// The Plane's id, as `runtime.planes` names it.
    pub plane: &'static str,
    /// The Plane's name, as a sentence says it: `IAM`, `Mission Control`.
    pub title: &'static str,
    /// Its section's keys.
    pub keys: DatabaseKeys,
    /// Its schema and the migrations that build it.
    pub schema: Schema,
}

/// Runs `work` on a thread of its own, outside any asynchronous runtime, and answers what it
/// answered. The PostgreSQL client is synchronous: it blocks on a runtime of its own, which a
/// thread that drives asynchronous tasks may not do, and closing a connection does the same. The
/// binaries start inside such a runtime, so every piece of database work here runs apart, its
/// connections opened and closed on that thread.
pub fn apart<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| match scope.spawn(work).join() {
        Ok(answer) => answer,
        Err(panic) => std::panic::resume_unwind(panic),
    })
}

/// Runs `work` as [`apart`] does, for a caller that is asynchronous: the runtime's threads keep
/// driving tasks while the database answers. The caller waits on the runtime's blocking pool, whose
/// size bounds how much of this work runs at once.
///
/// Work that gives no answer is an error the caller refuses on, never a panic of its own task: what
/// it wrote is unknown, so it is reported as not done. A caller that stops waiting does not stop
/// the work, which runs to its end.
pub async fn apart_async<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Unanswered> {
    tokio::task::spawn_blocking(move || apart(work))
        .await
        .map_err(|error| {
            if error.is_panic() {
                Unanswered::Panicked
            } else {
                Unanswered::Cancelled
            }
        })
}

/// Why work run by [`apart_async`] gave no answer. A panic's message is not carried: the panic hook
/// already wrote it, and an answer to a caller must not repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unanswered {
    /// The work panicked.
    Panicked,
    /// The runtime was shutting down, and never started the work.
    Cancelled,
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Panicked => "the database work panicked before it answered",
            Self::Cancelled => "the runtime was shutting down before the database work started",
        })
    }
}

impl std::error::Error for Unanswered {}

/// A Plane's connections to its schema, kept for the process's life: they are closed apart from
/// any asynchronous runtime when the value goes, as [`apart`] says why.
pub struct Connected {
    database: Option<permguard_postgres::Database>,
}

impl Connected {
    /// The connections to `plane`'s schema that `settings` names, the schema found at this build's
    /// version: a Plane serves its schema only then.
    pub fn open(
        settings: &settings::DatabaseSettings,
        plane: &PlaneDatabase,
    ) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        apart(|| {
            let database =
                permguard_postgres::Database::connect(settings.connection(plane.schema.name)?)
                    .with_context(|| {
                        format!(
                            "connecting the {} Plane to its schema `{}`, {}",
                            plane.title,
                            plane.schema.name,
                            settings.target()
                        )
                    })?;
            let status = schema::status(&database, &plane.schema)?;
            if !status.current_with_build() {
                anyhow::bail!(
                    "the {} Plane's schema `{}` is not at this build's version {}: `{}` says why",
                    plane.title,
                    plane.schema.name,
                    plane.schema.known(),
                    command::COMMAND.status
                );
            }
            Ok(Self {
                database: Some(database),
            })
        })
    }

    /// Connections the caller opened and whose schema it checked itself: a test's scratch schema.
    pub fn adopt(database: permguard_postgres::Database) -> Self {
        Self {
            database: Some(database),
        }
    }

    /// The connections.
    pub fn database(&self) -> &permguard_postgres::Database {
        self.database
            .as_ref()
            .unwrap_or_else(|| unreachable!("the database is taken only when the value goes"))
    }
}

impl std::fmt::Debug for Connected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Connected").finish_non_exhaustive()
    }
}

impl Drop for Connected {
    fn drop(&mut self) {
        if let Some(database) = self.database.take() {
            apart(move || drop(database));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic)]

    use super::{Unanswered, apart_async};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
    }

    /// The work runs on a thread that may block on a runtime of its own, as the PostgreSQL client
    /// does, and its answer comes back to the caller.
    #[test]
    fn apart_async_answers_what_the_work_answered() {
        let caller = std::thread::current().id();
        let (thread, answer) = runtime()
            .block_on(apart_async(|| {
                (std::thread::current().id(), runtime().block_on(async { 7 }))
            }))
            .expect("answered");
        assert_ne!(thread, caller);
        assert_eq!(answer, 7);
    }

    #[test]
    fn apart_async_answers_a_panic_as_an_error() {
        let answer = runtime().block_on(apart_async(|| -> u8 { panic!("the work failed") }));
        assert_eq!(answer, Err(Unanswered::Panicked));
    }

    /// A runtime that is shutting down starts no new work: the caller is told, and does not wait.
    #[test]
    fn apart_async_answers_work_never_started_as_cancelled() {
        let stopped = runtime();
        let handle = stopped.handle().clone();
        stopped.shutdown_background();
        assert_eq!(
            handle.block_on(apart_async(|| 7)),
            Err(Unanswered::Cancelled)
        );
    }
}
