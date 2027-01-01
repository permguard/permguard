// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of this backend share, in this crate and in every crate that keeps a store
//! here: where the test server is, and a schema of a test's own.
//!
//! The tests need a server and say where it is with `PERMGUARD_TEST_POSTGRES`, a connection
//! string such as `host=127.0.0.1 port=5432 user=permguard password=… dbname=permguard`;
//! `scripts/test-postgres.sh` starts a disposable one and runs them. Without the variable
//! [`server`] says the test was skipped and the test passes: a build with no database at hand
//! stays green, and the pipeline that has one runs them. A run whose script set its servers up
//! names them in `PERMGUARD_TEST_SERVERS` ([`SERVERS`]), and there a test that would skip fails
//! instead ([`skipped`]): a backend run is never green by skipping. Every test works in a schema
//! of its own and drops it.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::database::{DEFAULT_SCOPE_WAIT, DEFAULT_WAIT};
use crate::{Config, Database, Tls};

pub mod unanswering;

pub const VARIABLE: &str = "PERMGUARD_TEST_POSTGRES";

/// The servers the run's scripts set up, `postgres` and `s3`, space separated: set by
/// `scripts/test-postgres.sh` and `scripts/test-s3.sh`, read by every test that needs a server.
pub const SERVERS: &str = "PERMGUARD_TEST_SERVERS";

/// Says that `test` was skipped because `why`; in a run whose script set its servers up
/// ([`SERVERS`]) the test fails instead, since a test that skips there proves nothing.
pub fn skipped(test: &str, why: &str) {
    if let Ok(servers) = std::env::var(SERVERS) {
        panic!(
            "{test}: {why}, in a run that set up its servers ({SERVERS}={servers}): a backend \
             run never passes a test by skipping it"
        );
    }
    eprintln!("{test}: skipped, {why}");
}

/// Where the test server is.
#[derive(Debug, Clone)]
pub struct Server(tokio_postgres::Config);

/// Where the test server is, or `None` with a line saying the test was skipped.
pub fn server(test: &str) -> Option<Server> {
    match std::env::var(VARIABLE) {
        Ok(text) => Some(Server(text.parse().expect("a connection string"))),
        Err(_) => {
            skipped(test, &format!("{VARIABLE} names no PostgreSQL"));
            None
        }
    }
}

/// A database of the test server, in a schema of its own and still empty; the schema is dropped
/// when the answer is. The owners of the tables bring it to their versions
/// (`permguard_database::testing`).
pub struct Scratch {
    pub database: Arc<Database>,
    admin: Config,
    pub schema: String,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(admin) = Database::connect(self.admin.clone()) {
            let statement = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema);
            let _ = admin.write(|transaction| transaction.batch_execute(&statement));
        }
    }
}

pub fn config(server: &Server, schema: Option<String>, pool: usize) -> Config {
    let server = &server.0;
    let host = match server.get_hosts().first().expect("a host") {
        tokio_postgres::config::Host::Tcp(host) => host.clone(),
        #[cfg(unix)]
        tokio_postgres::config::Host::Unix(_) => panic!("{VARIABLE} names a TCP host"),
    };
    Config {
        host,
        port: server.get_ports().first().copied().unwrap_or(5432),
        database: server.get_dbname().expect("a database").to_owned(),
        user: server.get_user().expect("a user").to_owned(),
        password: server
            .get_password()
            .map(|password| String::from_utf8(password.to_vec()).expect("a UTF-8 password")),
        schema,
        tls: Tls::Disabled,
        pool,
        wait: DEFAULT_WAIT,
        scope_wait: DEFAULT_SCOPE_WAIT,
    }
}

/// A schema of the test's own, empty, reached through a pool of `pool` connections.
pub fn scratch_with(server: &Server, pool: usize) -> Scratch {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let schema = format!(
        "t{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let admin = config(server, None, 1);
    let statement = format!("CREATE SCHEMA {schema}");
    Database::connect(admin.clone())
        .expect("the test server answers")
        .write(|transaction| transaction.batch_execute(&statement))
        .expect("a schema of the test's own");
    let database =
        Arc::new(Database::connect(config(server, Some(schema.clone()), pool)).expect("connected"));
    Scratch {
        database,
        admin,
        schema,
    }
}
