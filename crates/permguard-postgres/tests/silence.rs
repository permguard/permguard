// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A database that accepts a connection and then does not answer is told within the connection's
//! wait, wherever it stops answering: before the startup, in the TLS handshake, at what it is asked
//! of the connection, the last thing of an opening, or at a statement this crate sends of its own.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use permguard_postgres::database::Turn;
use permguard_postgres::testing::unanswering::{Answers, PASSWORD, Server, within};
use permguard_postgres::{Database, DbError, Tls};

const WAIT: Duration = Duration::from_secs(1);
/// Past it, a wait of [`WAIT`] had no bound. Wide: the machine may be at other work.
const LATE: Duration = Duration::from_secs(8);

fn verified() -> Tls {
    Tls::Verified(Arc::new(rustls::RootCertStore::empty()))
}

/// What a refusal said, which holds no secret.
fn said<T>(refused: Result<T, DbError>) -> String {
    let Err(DbError::Unavailable(said)) = refused else {
        panic!("a database that does not answer is unavailable");
    };
    assert!(!said.contains(PASSWORD), "{said}");
    said
}

#[test]
fn a_connection_accepted_and_not_answered_is_told_within_its_wait() {
    for (answers, tls) in [
        (Answers::Nothing, Tls::Disabled),
        (Answers::Nothing, verified()),
        (Answers::TlsAccepted, verified()),
        (Answers::Startup, Tls::Disabled),
    ] {
        let server = Server::new(&[answers]);
        let config = server.config(tls.clone(), WAIT);
        let (refused, took) = within(LATE, move || Database::connect(config));
        assert_eq!(
            said(refused),
            "connecting: the database accepted the connection and did not answer in 1s",
            "{answers:?}, {tls:?}"
        );
        assert!(took >= WAIT, "{took:?}: given up before its wait");
        assert_eq!((server.accepted(), server.left_open()), (1, 0));
    }
}

/// An address that accepts and does not answer leaves the next one its share, and each is told.
/// That all of them together end within the one wait is measured without the machine's clock,
/// beside the code that shares it.
#[test]
fn an_address_that_does_not_answer_leaves_the_next_its_share() {
    let (silent, answering) = (
        Server::new(&[Answers::Nothing]),
        Server::new(&[Answers::Statements(1)]),
    );
    permguard_core::resolve::testing::pin(
        "one-answers.test",
        vec![silent.address, answering.address],
    );
    permguard_core::resolve::testing::pin("none-answers.test", vec![silent.address; 2]);

    let named = |host: &str| permguard_postgres::Config {
        host: host.to_owned(),
        ..silent.config(Tls::Disabled, 2 * WAIT)
    };
    let config = named("one-answers.test");
    let (connected, took) = within(LATE, move || Database::connect(config).map(|_| ()));
    connected.expect("the next address answers");
    assert!(
        took >= WAIT,
        "{took:?}: the first was given less than its share"
    );

    let config = named("none-answers.test");
    let (refused, took) = within(LATE, move || Database::connect(config));
    let each = format!(
        "{} accepted the connection and did not answer",
        silent.address
    );
    assert_eq!(
        said(refused),
        format!(
            "connecting: no address of `none-answers.test` gave a session within 2s: {each}; {each}"
        )
    );
    assert!(took >= 2 * WAIT, "{took:?}: given up before the wait");
}

/// What this crate asks of its own before, between and after a caller's statements is bounded
/// too: no `statement_timeout` is in force there, and a silent server would enforce none.
#[test]
fn a_statement_of_this_crate_s_own_is_answered_within_the_wait() {
    const SILENT: &str = "the database did not answer in 1s";

    // The readiness question, the first statement on an open connection.
    let server = Server::new(&[Answers::Statements(0)]);
    let config = server.config(Tls::Disabled, WAIT);
    let (refused, _) = within(LATE, move || Database::connect(config));
    assert_eq!(said(refused), SILENT);
    assert_eq!(server.left_open(), 0);

    // Each on a second connection, which answers so many statements before the one asked.
    type Ask = fn(&Database) -> Result<(), DbError>;
    let asks: [(&str, usize, Ask); 6] = [
        ("a unit's BEGIN", 0, |database| database.begin().map(|_| ())),
        ("a request's statement_timeout", 1, |database| {
            permguard_core::statement_bound::within(WAIT, || database.begin()).map(|_| ())
        }),
        ("a scope's lock_timeout", 1, |database| {
            database
                .under_scope::<(), ()>("scope", |_| Ok(()))
                .map(|_| ())
        }),
        ("a turn's lock_timeout", 1, |database| {
            database.begin_in_turn(Turn::alone("turns")).map(|_| ())
        }),
        ("a hold's lock_timeout", 0, |database| {
            database.hold("scope").map(|_| ())
        }),
        ("a hold's lock", 0, |database| {
            database.try_hold("scope", WAIT).map(|_| ())
        }),
    ];
    for (what, answered, ask) in asks {
        let server = Server::new(&[Answers::Statements(1), Answers::Statements(answered)]);
        let config = server.config(Tls::Disabled, WAIT);
        let (refused, _) = within(LATE, move || {
            ask(&Database::connect(config).expect("the first connection answers"))
        });
        assert_eq!(said(refused), SILENT, "{what}");
        assert_eq!(server.left_open(), 0, "{what}");
    }
}

/// A database that goes silent while a scope is waited for is told as silent, whatever this crate
/// asks of the connection afterwards.
#[test]
fn a_database_that_goes_silent_while_a_scope_is_waited_for_is_told_as_silent() {
    // The bound of the wait is answered, and the lock is not.
    let server = Server::new(&[Answers::Statements(1), Answers::Statements(1)]);
    let config = server.config(Tls::Disabled, WAIT);
    let (refused, _) = within(LATE, move || {
        let database = Database::connect(config).expect("the first connection answers");
        database.hold("scope").map(|_| ())
    });
    assert_eq!(said(refused), "the database did not answer in 2s");
    assert_eq!(server.left_open(), 0);
}

/// The same while a turn is waited for, by a unit its caller ends and by one that is run.
#[test]
fn a_database_that_goes_silent_while_a_turn_is_waited_for_is_told_as_silent() {
    type Ask = fn(&Database) -> Result<(), DbError>;
    let asks: [Ask; 2] = [
        |database| database.begin_in_turn(Turn::alone("turns")).map(|_| ()),
        |database| {
            database
                .transaction_in_turn::<(), ()>(Turn::side_by_side("turns"), |_| Ok(()))
                .map(|_| ())
        },
    ];
    for ask in asks {
        // The unit begins and the bound of the wait is answered, and the lock is not.
        let server = Server::new(&[Answers::Statements(1), Answers::Statements(2)]);
        let config = server.config(Tls::Disabled, WAIT);
        let (refused, _) = within(LATE, move || {
            ask(&Database::connect(config).expect("the first connection answers"))
        });
        assert_eq!(said(refused), "the database did not answer in 2s");
        assert_eq!(server.left_open(), 0);
    }
}

/// A unit dropped without a commit on a connection that stopped answering is given up within the
/// wait, and its place in the pool is given back.
#[test]
fn a_unit_rolled_back_on_a_silent_connection_gives_its_place_back() {
    let server = Server::new(&[Answers::Statements(1)]);
    let config = server.config(Tls::Disabled, WAIT);
    let (begun, _) = within(2 * LATE, move || {
        let database = Database::connect(config).expect("the first connection answers");
        // More than the pool has: each finds the place of the one before.
        (0..3)
            .map(|_| database.begin().map(drop))
            .collect::<Vec<_>>()
    });
    for begun in begun {
        begun.expect("a unit begins");
    }
    assert_eq!(server.left_open(), 0);
}

/// A listener on a database that does not answer tells it at each attempt, and stops when asked.
#[test]
fn a_listener_on_a_silent_database_tells_it_and_stops() {
    for (second, told) in [
        (
            Answers::Nothing,
            "connecting: the database accepted the connection and did not answer in 1s",
        ),
        (Answers::Statements(0), "the database did not answer in 1s"),
    ] {
        let server = Server::new(&[Answers::Statements(1), second]);
        let config = server.config(Tls::Disabled, WAIT);
        let (lost, _) = within(2 * LATE, move || {
            let database = Database::connect(config).expect("the first connection answers");
            let (tell, lost) = std::sync::mpsc::channel();
            let listening = database
                .listen(
                    "hints",
                    Box::new(|_| {}),
                    Box::new(move |error| {
                        let _ = tell.send(error.to_string());
                    }),
                )
                .expect("a listening thread");
            let first = lost.recv_timeout(LATE).expect("told once");
            let again = lost.recv_timeout(LATE).expect("told at the next attempt");
            drop(listening);
            [first, again]
        });
        let told = format!("PostgreSQL is not available: {told}");
        assert_eq!(lost, [told.clone(), told]);
        assert_eq!(server.left_open(), 0);
    }
}

/// Under verified TLS a server that answers it speaks none gets no session in the clear: whoever
/// answers could be anyone, and the startup that follows names the user and proves the password.
#[test]
fn a_server_that_refuses_tls_is_never_spoken_to_in_the_clear() {
    let server = Server::new(&[Answers::TlsRefused]);
    let config = server.config(verified(), WAIT);
    let (refused, _) = within(LATE, move || Database::connect(config));
    said(refused);
    assert_eq!(server.left_open(), 0);
    assert_eq!(server.startups(), 0, "a startup was sent in the clear");
}
