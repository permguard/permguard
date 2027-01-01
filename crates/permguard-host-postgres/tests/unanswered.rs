// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The mutation engine on a database that is lost at the commit: the operation may be kept, and the
//! engine says so, and makes it once. The server is the one that stops answering where a test says
//! (`permguard_postgres::testing::unanswering`), so the test needs no PostgreSQL.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::{AuditEvent, AuditPhase};
use permguard_host::audit::ActionSchema;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{
    Applied, Begin, MutationError, Projection, run_checked_on,
};
use permguard_host_postgres::mutations::PostgresMutations;
use permguard_postgres::testing::unanswering::{Answers, Reply, Server, Type, Value};
use permguard_postgres::{Database, Tls};

/// The statements of an operation before its commit, each answered.
const BEFORE_THE_COMMIT: usize = 7;
/// The connection the operation is made on: the first one is readiness's.
const OPERATION: usize = 1;

/// What each statement of the engine is answered: the scopes are free and no barrier holds.
fn reply(statement: &str) -> Reply {
    let (parameters, value) = if statement.contains("pg_try_advisory_xact_lock_shared") {
        (vec![Type::TEXT], Some(Value::Bool(true)))
    } else if statement.contains("FROM permguard_backup_barrier") {
        (vec![], Some(Value::Bool(false)))
    } else if statement.contains("INSERT INTO permguard_mutations") {
        ([vec![Type::BYTEA], vec![Type::TEXT; 9]].concat(), None)
    } else if statement.contains("SET revision = $2, result = $3, target = $4") {
        (vec![Type::BYTEA, Type::INT8, Type::BYTEA, Type::TEXT], None)
    } else {
        panic!("the engine asked what this test does not answer: {statement}")
    };
    Reply { parameters, value }
}

/// The phases recorded, which a real trail keeps in the operation's own transaction.
#[derive(Default)]
struct Recorded(Mutex<Vec<AuditPhase>>);

impl Projection for Recorded {
    fn project(&self, event: &AuditEvent<'_>) -> Result<(), String> {
        let phase = event.operation().map(|(_, phase)| phase);
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(phase);
        Ok(())
    }

    fn registry(&self) -> &[ActionSchema] {
        &[]
    }
}

/// One operation on a database that answers the commit as `answers` says: what the caller is told,
/// its commit asked once and its change made once.
fn told(answers: Answers) -> MutationError<String> {
    let server = Server::replying(
        &[
            Answers::Statements(1),
            answers,
            Answers::Statements(usize::MAX),
        ],
        reply,
    );
    let database = Database::connect(server.config(Tls::Disabled, Duration::from_secs(10)))
        .expect("the first connection answers");
    let recorded = Arc::new(Recorded::default());
    let engine = PostgresMutations::new(database, Arc::clone(&recorded) as Arc<dyn Projection>);
    let made = AtomicUsize::new(0);
    let told = run_checked_on(
        &engine,
        Begin {
            domain: "grants",
            operation: "grants.create",
            action: "host.grant.created",
            initiator: Initiator::System("expiry".to_owned()),
            request: None,
            target: Some("grant/new".to_owned()),
        },
        || Ok::<(), String>(()),
        |_| {
            made.fetch_add(1, Ordering::SeqCst);
            Ok(Applied {
                revision: 1,
                target: None,
                value: "created".to_owned(),
            })
        },
    )
    .expect_err("the commit was not answered as done");

    assert_eq!(made.load(Ordering::SeqCst), 1, "{answers:?}: run again");
    assert_eq!(
        *recorded.0.lock().unwrap_or_else(PoisonError::into_inner),
        [AuditPhase::Intent, AuditPhase::Applied]
    );
    let asked = server.asked(OPERATION);
    assert_eq!(asked[BEFORE_THE_COMMIT], "COMMIT", "{asked:?}");
    assert_eq!(server.accepted(), OPERATION + 1, "{answers:?}: asked again");
    told
}

/// A commit whose answer is lost is told as one that may have been made, whether the connection
/// ended or the server said it ends it; one the database refuses kept nothing.
#[test]
fn a_mutation_whose_commit_is_not_answered_is_told_as_possibly_applied_and_made_once() {
    for lost in [
        Answers::Cut(BEFORE_THE_COMMIT),
        Answers::Ended(BEFORE_THE_COMMIT),
    ] {
        let told = told(lost);
        let MutationError::Unrecorded(said) = &told else {
            panic!("{lost:?}: the operation may be kept, and the caller is told {told:?}");
        };
        assert!(
            said.contains("the database did not answer the commit, and may have kept"),
            "{said}"
        );
    }

    let told = told(Answers::Refused(BEFORE_THE_COMMIT));
    let MutationError::Unavailable(said) = &told else {
        panic!("the database kept nothing, and the caller is told {told:?}");
    };
    assert!(said.contains("the rule is not kept (23514)"), "{said}");
}
