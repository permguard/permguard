// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A connection lost in the middle of a unit of work, ended or silent, at a caller's statement and
//! at the `COMMIT`: what the caller is told, what is run again, and what the pool keeps.

#![allow(clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use permguard_postgres::testing::unanswering::{Answers, Server};
use permguard_postgres::{Database, DbError, Failure, SqlError, Tls, Unit};

const WAIT: Duration = Duration::from_secs(1);
/// Past it, what was asked is never answered. Wide: the machine may be at other work.
const LATE: Duration = Duration::from_secs(30);

const CHANGE: &str = "INSERT INTO kept VALUES (1)";

/// The connection of the unit of work under test: the first one is readiness's.
const LOST: usize = 1;

/// How the connection is lost.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Loss {
    /// It ends with no word of the server's.
    Cut,
    /// The server is shut down, and says so.
    Ended,
    /// The server is shut down and says so, and its end is still to come.
    Ending,
    /// The server answers nothing more, and then it ends.
    Silent,
}

const LOSSES: [Loss; 4] = [Loss::Cut, Loss::Ended, Loss::Ending, Loss::Silent];

/// What a server shut down says.
const ENDED: &str = "terminating connection due to administrator (57P01)";

/// A database whose second connection answers `answered` statements and is then lost as `loss`
/// says, and whose others answer everything, over a pool of one connection.
fn losing(loss: Loss, answered: usize) -> (Server, Database) {
    let server = Server::new(&[
        Answers::Statements(1),
        match loss {
            Loss::Cut => Answers::Cut(answered),
            Loss::Ended => Answers::Ended(answered),
            Loss::Ending => Answers::Ending(answered),
            Loss::Silent => Answers::Statements(answered),
        },
        Answers::Statements(usize::MAX),
    ]);
    let database = Database::connect(permguard_postgres::Config {
        pool: 1,
        ..server.config(Tls::Disabled, WAIT)
    })
    .expect("the first connection answers");
    (server, database)
}

/// What `work` answers, `loss` happening to it. What a silent server was asked by a caller has no
/// bound but the server's own, so it is answered only once its connection ends.
fn lost<T: Send + 'static>(
    server: &Server,
    loss: Loss,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (told, answer) = channel();
    std::thread::spawn(move || {
        let _ = told.send(work());
    });
    if loss == Loss::Silent {
        assert!(
            matches!(
                answer.recv_timeout(2 * WAIT),
                Err(RecvTimeoutError::Timeout)
            ),
            "answered while the database was silent"
        );
        server.cut(LOST);
    }
    answer.recv_timeout(LATE).expect("answered")
}

/// The change of one row, counting in `runs` how often it is made.
fn changed(database: &Database, runs: &AtomicUsize) -> Result<(), DbError> {
    database
        .transaction::<(), Infallible>(|unit| {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(unit.batch_execute(CHANGE)?)
        })
        .map(|_| ())
}

/// The lost connection is closed, and the next unit of work, on a pool of one, has another.
fn the_next_unit_has_another_connection(server: &Server, database: &Database) {
    let runs = AtomicUsize::new(0);
    changed(database, &runs).expect("another connection answers");
    assert_eq!(server.accepted(), LOST + 2);
    assert_eq!(
        server.asked(LOST + 1),
        ["BEGIN ISOLATION LEVEL SERIALIZABLE", CHANGE, "COMMIT"]
    );
}

fn said(refused: Result<(), DbError>) -> String {
    let Err(DbError::Unavailable(said)) = refused else {
        panic!("a lost connection is a database not available: {refused:?}");
    };
    said
}

#[test]
fn a_connection_lost_at_a_caller_s_statement_keeps_nothing_and_leaves_the_pool() {
    for loss in LOSSES {
        let (server, database) = losing(loss, 1);
        let runs = Arc::new(AtomicUsize::new(0));
        let (working, counted) = (database.clone(), Arc::clone(&runs));
        let refused = lost(&server, loss, move || changed(&working, &counted));
        let said = said(refused);
        assert!(!said.contains("commit"), "{loss:?}: {said}");
        assert!(
            !matches!(loss, Loss::Ended | Loss::Ending) || said == ENDED,
            "{said}"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1, "{loss:?}: run again");
        assert_eq!(
            server.asked(LOST),
            ["BEGIN ISOLATION LEVEL SERIALIZABLE", CHANGE],
            "{loss:?}"
        );
        the_next_unit_has_another_connection(&server, &database);
    }
}

/// A `COMMIT` with no answer may have been done: the caller is told so, and it is never asked
/// again, for what it did could be done twice.
#[test]
fn a_connection_lost_at_the_commit_is_told_as_possibly_applied_and_never_run_again() {
    for loss in LOSSES {
        let (server, database) = losing(loss, 2);
        let runs = Arc::new(AtomicUsize::new(0));
        let (working, counted) = (database.clone(), Arc::clone(&runs));
        let refused = lost(&server, loss, move || changed(&working, &counted));
        let said = said(refused);
        assert!(
            said.starts_with(
                "the database did not answer the commit, and may have kept what the unit of work \
                 did: "
            ),
            "{loss:?}: {said}"
        );
        assert!(
            !matches!(loss, Loss::Ended | Loss::Ending) || said.ends_with(ENDED),
            "{said}"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1, "{loss:?}: run again");
        assert_eq!(
            server.asked(LOST),
            ["BEGIN ISOLATION LEVEL SERIALIZABLE", CHANGE, "COMMIT"],
            "{loss:?}"
        );
        the_next_unit_has_another_connection(&server, &database);
    }
}

/// A caller that ends its unit itself tells the two apart: a commit with no answer, and one never
/// asked because a statement before it failed.
#[test]
fn a_unit_tells_a_commit_with_no_answer_from_one_never_asked() {
    for loss in LOSSES {
        let committed = |unit: &Unit| {
            let _ = unit.batch_execute(CHANGE);
            unit.commit()
        };
        for (answered, unanswered) in [(2, true), (1, false)] {
            let (server, database) = losing(loss, answered);
            let working = database.clone();
            let refused = lost(&server, loss, move || {
                committed(&working.begin().expect("a unit begins"))
            })
            .expect_err("the connection was lost");
            assert_eq!(
                matches!(refused, SqlError::Unanswered(_)),
                unanswered,
                "{loss:?}, {answered} answered: {refused:?}"
            );
            assert_eq!(
                server
                    .asked(LOST)
                    .iter()
                    .filter(|asked| *asked == "COMMIT")
                    .count(),
                usize::from(unanswered),
                "{loss:?}, {answered} answered"
            );
            the_next_unit_has_another_connection(&server, &database);
        }
    }
}

/// The server's word that it ends the connection closes it here too, its end still to come: the
/// pool hands it to nobody.
#[test]
fn a_connection_the_server_ends_as_a_unit_begins_leaves_the_pool() {
    for loss in [Loss::Cut, Loss::Ending] {
        let (server, database) = losing(loss, 0);
        database.begin().expect_err("the connection was lost");
        the_next_unit_has_another_connection(&server, &database);
    }
}

/// Work that joins `database`'s open unit, makes its change, and refuses for a reason of its own
/// whatever the change was answered.
fn joined(database: &Database) -> Result<Result<(), &'static str>, DbError> {
    let unit = database.begin().expect("a unit begins");
    let _inside = database.enter(&unit);
    let refused = database.transaction::<(), _>(|unit| {
        let _ = unit.batch_execute(CHANGE);
        Err(Failure::Refused("the rule"))
    })?;
    unit.commit()?;
    Ok(refused)
}

/// Joined work that refuses takes its unit back to where it began. On a connection lost before
/// that, nothing takes it back, and the caller is told what lost it.
#[test]
fn joined_work_that_refuses_on_a_lost_connection_is_told_what_lost_it() {
    for loss in LOSSES {
        let (server, database) = losing(loss, 2);
        let working = database.clone();
        let refused = lost(&server, loss, move || joined(&working).map(|_| ()));
        let said = said(refused);
        assert!(
            said.starts_with("a statement of the unit of work failed: "),
            "{loss:?}: {said}"
        );
        assert!(
            !matches!(loss, Loss::Ended | Loss::Ending) || said.ends_with(ENDED),
            "{said}"
        );
        assert_eq!(server.asked(LOST).last().map(String::as_str), Some(CHANGE));
        the_next_unit_has_another_connection(&server, &database);
    }

    // A change refused on a connection that goes on is undone, and the unit is kept without it.
    let server = Server::new(&[Answers::Statements(1), Answers::Refused(2)]);
    let database = Database::connect(server.config(Tls::Disabled, WAIT)).expect("connected");
    assert_eq!(joined(&database).expect("kept"), Err("the rule"));
    assert_eq!(
        server.asked(LOST)[2..],
        [CHANGE, "ROLLBACK TO SAVEPOINT permguard_joined", "COMMIT"]
    );
}
