// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of a store kept on PostgreSQL share beyond the driver's server and empty
//! schema: a schema of a test's own at this build's Host tables, with the tables of the Planes
//! the test names beside them, and the mutation engine and audit trails over it.
//!
//! Every store a Plane keeps on PostgreSQL writes inside the Host's unit of work, under its
//! leases and its mutation journal, so a case always has the Host's tables.

#![allow(clippy::expect_used, clippy::panic)]

pub use permguard_database::testing::{tables_in, tables_of};
pub use permguard_postgres::testing::{
    SERVERS, Scratch, Server, VARIABLE, config, server, skipped,
};

use permguard_core::identifier::HostId;
use permguard_database::Schema;
use permguard_postgres::Database;

/// A schema of the test's own, through a pool of `pool` connections, at this build's Host tables
/// and those of `owners`.
pub fn scratch_for(server: &Server, pool: usize, owners: &[Schema]) -> Scratch {
    let all: Vec<Schema> = std::iter::once(crate::SCHEMA)
        .chain(owners.iter().copied())
        .collect();
    permguard_database::testing::scratch_for(server, pool, &all)
}

/// A schema of the test's own at this build's Host tables, through a pool of `pool` connections.
pub fn scratch_with(server: &Server, pool: usize) -> Scratch {
    scratch_for(server, pool, &[])
}

/// A schema of the test's own at this build's Host tables.
pub fn scratch(server: &Server) -> Scratch {
    scratch_with(server, 8)
}

/// The cases of one conformance suite: each a schema of its own, kept until the suite ends, and
/// operations run by the mutation engine of the case made last.
pub struct Cases {
    server: Server,
    owners: Vec<Schema>,
    /// The table every operation takes its turn at, alone.
    turns: Option<&'static str>,
    made: std::sync::Mutex<Vec<Scratch>>,
}

impl Cases {
    /// Cases of the Host's tables alone.
    pub fn new(server: Server) -> Self {
        Self::with(server, &[])
    }

    /// Cases of the Host's tables and those of `owners`.
    pub fn with(server: Server, owners: &[Schema]) -> Self {
        Self {
            server,
            owners: owners.to_vec(),
            turns: None,
            made: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// These cases, each operation made in a turn alone at `table`, as a Plane's that takes turns.
    #[must_use]
    pub fn in_turn(self, table: &'static str) -> Self {
        Self {
            turns: Some(table),
            ..self
        }
    }

    /// The database of a new case, empty at this build's versions of its owners.
    pub fn next(&self) -> Database {
        let case = scratch_for(&self.server, 8, &self.owners);
        let database = Database::clone(&case.database);
        self.made.lock().expect("lock").push(case);
        database
    }

    /// The database of the case made last.
    pub fn current(&self) -> Database {
        self.made
            .lock()
            .expect("lock")
            .last()
            .map(|case| Database::clone(&case.database))
            .expect("a case was made")
    }

    /// Runs `work` inside one operation of `domain`, applied by the mutation engine of the
    /// current case's database: every store call `work` makes is in that operation's
    /// transaction. The engine runs an operation again when the database could not serialize it
    /// with another, so `work` may run more than once.
    pub fn operate(
        &self,
        domain: &'static str,
        work: &mut dyn FnMut(&permguard_host::operations::mutation::Applying<'_>),
    ) {
        use permguard_host::operations::journal::Initiator;
        use permguard_host::operations::mutation::{Applied, Begin, Engine, run_checked_on};

        let engine: std::sync::Arc<dyn Engine> = std::sync::Arc::new(engine(self.current()));
        let engine = match self.turns {
            Some(table) => engine.in_turn(table).expect("a database gives turns"),
            None => engine,
        };
        run_checked_on::<(), String>(
            engine.as_ref(),
            Begin {
                domain,
                operation: "suite.operation",
                action: "suite.operated",
                initiator: Initiator::System("suite".to_owned()),
                request: None,
                target: None,
            },
            || Ok(()),
            |applying| {
                work(applying);
                Ok(Applied {
                    revision: 0,
                    target: None,
                    value: (),
                })
            },
        )
        .expect("the operation ran");
    }
}

/// The audit engine of a test over the trails of `database`: the Host's registry, and the actions
/// the tests of this backend record that the product does not.
pub fn audit(database: &Database) -> std::sync::Arc<permguard_host::audit::Engine> {
    audit_recording(database, &[])
}

/// [`audit`], which records `actions` too: those of a part of the Host the test drives.
pub fn audit_recording(
    database: &Database,
    actions: &[permguard_host::audit::ActionSchema],
) -> std::sync::Arc<permguard_host::audit::Engine> {
    use permguard_host::audit::{ActionSchema, Class, Engine, HOST, Stamp, registry_with};

    let of_the_tests = ["suite.operated", "host.grant.created"].map(|action| ActionSchema {
        action,
        class: Class::Security,
        root: HOST,
        facts: &[],
        max_bytes: 8 * 1024,
        phases: true,
    });
    let engine = Engine::over(
        std::sync::Arc::new(crate::audit::PostgresTrails::new(database.clone())),
        Vec::new(),
        registry_with(of_the_tests.into_iter().chain(actions.iter().copied())),
        Stamp {
            host_id: HostId::from_bytes([1; 16]),
            boot_id: [2; 16],
            build: "0.0.0-test".to_owned(),
            config_revision: permguard_objects::digest::Digest::compute(b"test"),
        },
        std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        )),
        None,
    )
    .expect("the audit engine of a test");
    std::sync::Arc::new(engine)
}

/// The mutation engine of a test on `database`, its audit records written to the trails of
/// that database.
pub fn engine(database: Database) -> crate::mutations::PostgresMutations {
    engine_recording(database, &[])
}

/// [`engine`], over an audit engine which records `actions` too ([`audit_recording`]).
pub fn engine_recording(
    database: Database,
    actions: &[permguard_host::audit::ActionSchema],
) -> crate::mutations::PostgresMutations {
    let audit = audit_recording(&database, actions);
    crate::mutations::PostgresMutations::new(database, audit)
}

/// What seals the secrets of a test's Host: a key-encryption key of the secret store, the same
/// on every instance of the test.
pub fn sealer() -> std::sync::Arc<permguard_host::secrets::sealed::Sealer> {
    use permguard_host::keys::custody::{Keks, SecretKek};
    use permguard_host::secrets::{KeyVersion, Root};

    let root =
        Root::from_material(&[42; 32], KeyVersion::new(1).expect("a version")).expect("a root");
    std::sync::Arc::new(permguard_host::secrets::sealed::Sealer::new(
        Keks {
            current: std::sync::Arc::new(SecretKek::from_root("kek", &root).expect("a KEK")),
            previous: None,
        },
        HostId::from_bytes([1; 16]),
    ))
}
