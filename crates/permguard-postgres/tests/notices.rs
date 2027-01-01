// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the server tells beside its answers is logged as the product's other events are.

#![allow(clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_postgres::testing::unanswering::{Answers, Server};
use permguard_postgres::{Database, Tls};

/// The lines logged.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<u8>>>);

impl Write for Logged {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(line)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_notice_of_the_server_is_an_event_of_the_product() {
    let server = Server::new(&[Answers::Noticed(1)]);
    let logged = Logged::default();
    let writer = logged.clone();
    tracing::subscriber::with_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
        || Database::connect(server.config(Tls::Disabled, Duration::from_secs(10))),
    )
    .expect("the database answers");
    let logged = logged.0.lock().unwrap_or_else(PoisonError::into_inner);
    let logged = String::from_utf8_lossy(&logged);
    for said in [
        "INFO",
        "event.name=\"storage.database_notice\"",
        "component=\"host\"",
        "severity=\"WARNING\"",
        "code=\"01000\"",
        "mind the table",
    ] {
        assert!(logged.contains(said), "{said}: {logged}");
    }
}
