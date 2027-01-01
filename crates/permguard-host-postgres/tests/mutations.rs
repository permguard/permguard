// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The mutation engine on PostgreSQL against a real server (iteration 03, E23 to E25, E30):
//! what the file engine's callers are promised, kept by one transaction.
//!
//! The tests need a server, as `foundations.rs` says, and are skipped without one.

#![allow(clippy::expect_used, clippy::panic)]

use permguard_host::membership::contracts::DECISIONS_SHIP;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};

use permguard_host::operations::journal::{Initiator, RequestKey};
use permguard_host::operations::mutation::{
    Applied, Applying, Begin, Engine as _, Failure, MutationError, Outcome, replayed_on,
    run_checked_on,
};
use permguard_host_postgres::mutations::PostgresMutations;
use permguard_host_postgres::testing::{config, scratch, server};
use permguard_postgres::{Database, Unit};

/// A request of `principal` to create the grant `request_id` names.
fn begin(principal: &str, request_id: &str, digest: &str) -> Begin {
    Begin {
        domain: "grants",
        operation: "grants.create",
        action: "host.grant.created",
        initiator: Initiator::named(principal.to_owned()),
        request: Some(RequestKey {
            request_id: request_id.to_owned(),
            digest: digest.to_owned(),
        }),
        target: Some("grant/new".to_owned()),
    }
}

/// The domain of the tests: one table of grants, each written beside the operation that made it.
fn domain(database: &Database) {
    database
        .write(|unit| {
            unit.batch_execute(
                "CREATE TABLE grants (name text PRIMARY KEY, operation bytea NOT NULL)",
            )
        })
        .expect("the domain's table");
}

/// The domain write: the grant `name`, inside the unit the engine handed over.
fn grant(applying: &Applying<'_>, name: &str) -> Result<Applied<String>, Failure<String>> {
    let unit = applying
        .unit::<Unit>()
        .ok_or_else(|| Failure::Refused("no unit of work".to_owned()))?;
    unit.execute(
        "INSERT INTO grants (name, operation) VALUES ($1, $2)",
        &[&name, &applying.operation_id().as_bytes().as_slice()],
    )
    .map_err(|error| Failure::Indeterminate(error.to_string()))?;
    Ok(Applied {
        revision: 1,
        target: Some(format!("grant/{name}")),
        value: format!("created {name}"),
    })
}

/// Every record of the Host's security trail, in its order.
fn audited(database: &Database) -> Vec<permguard_host::audit::record::AuditRecord> {
    permguard_host_postgres::testing::audit(database)
        .read(
            permguard_host::audit::Class::Security,
            permguard_host::audit::HOST,
            &permguard_host::audit::query::Query::default(),
        )
        .expect("the trail reads")
        .records
}

fn count(database: &Database, query: &str) -> i64 {
    database
        .write(|unit| Ok(unit.query_one(query, &[])?.get(0)))
        .expect("read")
}

/// BUG-0383: while the backend does not answer, no operation is begun: refused as under a barrier,
/// nothing written, the trail untouched; one that cuts a credential off is applied still, and
/// every one again once the backend answers.
#[test]
fn no_change_is_begun_while_the_backend_does_not_answer() {
    let Some(server) = server("no_change_is_begun_while_the_backend_does_not_answer") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let outage = permguard_host::backend::Outage::default();
    let engine = permguard_host_postgres::testing::engine(Database::clone(database))
        .with_outage(outage.clone());
    outage.hold("S3: connection refused".to_owned());

    let refused = run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect_err("refused while the backend does not answer");
    let MutationError::Quiesced(detail) = refused else {
        panic!("refused as under a barrier, not {refused:?}");
    };
    assert!(detail.contains("S3: connection refused"), "{detail}");
    assert_eq!(count(database, "SELECT count(*) FROM grants"), 0);
    assert!(audited(database).is_empty(), "nothing in the trail");

    let cut_off = Begin {
        operation: "authority.tokens.revoke",
        ..begin("alice", "request-2", "d2")
    };
    run_checked_on(
        &engine,
        cut_off,
        || Ok::<(), String>(()),
        |applying| grant(applying, "revoked"),
    )
    .expect("a cut-off never waits");

    outage.release();
    run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect("applied once the backend answers");
    assert_eq!(count(database, "SELECT count(*) FROM grants"), 2);
}

/// E24: the change, the operation's row and its audit rows are kept together, and a retry of
/// the same request learns the first answer without the domain write being run again; the same
/// id under another request is refused, and another principal's same id is its own request.
#[test]
fn an_operation_is_kept_whole_and_a_retry_learns_its_answer() {
    let Some(server) = server("an_operation_is_kept_whole_and_a_retry_learns_its_answer") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));

    let first = run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect("applied");
    assert_eq!(first, Outcome::Applied("created read".to_owned()));
    assert_eq!(count(database, "SELECT count(*) FROM grants"), 1);
    assert_eq!(
        count(
            database,
            "SELECT count(*) FROM permguard_mutations m JOIN grants g
             ON g.operation = m.operation_id
             WHERE m.state = 'applied' AND m.revision = 1 AND m.target = 'grant/read'"
        ),
        1,
        "the operation's row names the write it made"
    );
    // Its audit record is in the Host's security trail, one record a phase, of one operation.
    let recorded = audited(database);
    assert_eq!(
        recorded
            .iter()
            .map(|record| (
                record.phase.as_deref(),
                record.action.as_str(),
                record.outcome.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            (Some("intent"), "host.grant.created", "ok"),
            (Some("applied"), "host.grant.created", "ok"),
        ]
    );
    assert!(recorded[0].operation_id.is_some());
    assert_eq!(recorded[0].operation_id, recorded[1].operation_id);
    assert_eq!(recorded[1].target.as_deref(), Some("grant/read"));
    // The engine keeps no pseudonym root here: the principal is rendered as the file backend
    // renders it, never in the clear.
    assert!(
        !recorded[0].principal.contains("alice"),
        "{}",
        recorded[0].principal
    );

    let ran = AtomicUsize::new(0);
    let retry = run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| {
            ran.fetch_add(1, Ordering::SeqCst);
            grant(applying, "read")
        },
    )
    .expect("answered");
    assert_eq!(retry, Outcome::Replayed("created read".to_owned()));
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the write is not run again");
    assert_eq!(
        replayed_on::<String, String>(&engine, &begin("alice", "request-1", "d1"))
            .expect("answered"),
        Some(Outcome::Replayed("created read".to_owned()))
    );
    assert_eq!(
        replayed_on::<String, String>(&engine, &begin("alice", "request-2", "d1"))
            .expect("answered"),
        None
    );

    let reused = run_checked_on(
        &engine,
        begin("alice", "request-1", "another"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "write"),
    );
    assert!(
        matches!(reused, Err(MutationError::IdempotencyConflict(_))),
        "{reused:?}"
    );
    let other = run_checked_on(
        &engine,
        begin("bob", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "write"),
    )
    .expect("another principal's request");
    assert_eq!(other, Outcome::Applied("created write".to_owned()));
    assert_eq!(count(database, "SELECT count(*) FROM grants"), 2);
}

/// A principal is the pair (`iss`, `sub`) (`req1-iam-community.md` Every caller has an identifier,
/// CL Host "Keep the issuer beside every stored identifier"; D-289): an operation's row keeps the
/// Authority Plane that vouched for its principal beside it, and so do its audit records, as the
/// file engine's journal and records do; a Host process's operation names none.
#[test]
fn an_operation_keeps_the_issuer_beside_its_principal() {
    let Some(server) = server("an_operation_keeps_the_issuer_beside_its_principal") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let issuer = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
    run_checked_on(
        &engine,
        Begin {
            initiator: Initiator::Principal {
                name: "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario".to_owned(),
                issuer: Some(issuer.to_owned()),
            },
            ..begin("unused", "request-1", "d1")
        },
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect("applied");
    run_checked_on(
        &engine,
        Begin {
            initiator: Initiator::System("expiry".to_owned()),
            request: None,
            ..begin("unused", "request-2", "d2")
        },
        || Ok::<(), String>(()),
        |applying| grant(applying, "write"),
    )
    .expect("applied");
    let kept: Vec<(String, Option<String>)> = database
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT initiator_kind, initiator_issuer FROM permguard_mutations
                     ORDER BY initiator_kind",
                    &[],
                )?
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect())
        })
        .expect("read");
    assert_eq!(
        kept,
        [
            ("principal".to_owned(), Some(issuer.to_owned())),
            ("system".to_owned(), None),
        ]
    );
    let recorded = audited(database);
    assert_eq!(recorded[0].issuer.as_deref(), Some(issuer));
    assert_eq!(recorded[1].issuer.as_deref(), Some(issuer));
    assert_eq!(recorded[2].issuer, None);
}

/// A domain write reads what it wrote: what a store does on the thread of an operation it does
/// inside the operation's transaction, while another thread, and this one once the operation
/// ended, read what is committed.
#[test]
fn a_store_inside_an_operation_reads_and_writes_in_it() {
    let Some(server) = server("a_store_inside_an_operation_reads_and_writes_in_it") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let refused = run_checked_on::<String, String>(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok(()),
        |applying| {
            grant(applying, "read")?;
            // A store's own read, and its own write, with no token: both inside the operation.
            assert_eq!(count(database, "SELECT count(*) FROM grants"), 1);
            database
                .write(|unit| {
                    unit.execute(
                        "INSERT INTO grants (name, operation) VALUES ('beside', '\\x00')",
                        &[],
                    )
                })
                .expect("written beside");
            assert_eq!(count(database, "SELECT count(*) FROM grants"), 2);
            // Another thread is not inside it, and reads what is committed.
            let elsewhere = std::thread::scope(|scope| {
                scope
                    .spawn(|| count(database, "SELECT count(*) FROM grants"))
                    .join()
                    .expect("read")
            });
            assert_eq!(elsewhere, 0);
            Err(Failure::Refused(
                "undone with everything beside it".to_owned(),
            ))
        },
    );
    assert!(
        matches!(refused, Err(MutationError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(
        count(database, "SELECT count(*) FROM grants"),
        0,
        "the write beside it was undone with the operation"
    );
}

/// A domain write that refuses is undone, and the operation is kept as failed with its record;
/// a validation that refuses keeps nothing at all; a write that cannot say keeps nothing. The
/// same request id then applies anew.
#[test]
fn a_refused_write_is_undone_and_recorded_failed() {
    let Some(server) = server("a_refused_write_is_undone_and_recorded_failed") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));

    let refused = run_checked_on::<String, String>(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok(()),
        |applying| {
            grant(applying, "read")?;
            Err(Failure::Refused("not allowed".to_owned()))
        },
    );
    assert!(matches!(refused, Err(MutationError::Refused(reason)) if reason == "not allowed"));
    assert_eq!(
        count(database, "SELECT count(*) FROM grants"),
        0,
        "the write is undone"
    );
    assert_eq!(
        count(
            database,
            "SELECT count(*) FROM permguard_mutations WHERE state = 'failed'"
        ),
        1
    );
    assert_eq!(
        audited(database)
            .iter()
            .map(|record| (
                record.phase.clone().unwrap_or_default(),
                record.outcome.clone()
            ))
            .collect::<Vec<_>>(),
        [
            ("intent".to_owned(), "ok".to_owned()),
            ("failed".to_owned(), "failed".to_owned()),
        ],
        "the refused write's audit record is kept, and nothing else of it"
    );

    let unchecked = run_checked_on::<String, String>(
        &engine,
        begin("alice", "request-2", "d1"),
        || Err("not valid".to_owned()),
        |_| unreachable!("a refused validation applies nothing"),
    );
    assert!(matches!(unchecked, Err(MutationError::Refused(reason)) if reason == "not valid"));
    let unknown = run_checked_on::<String, String>(
        &engine,
        begin("alice", "request-3", "d1"),
        || Ok(()),
        |applying| {
            grant(applying, "read")?;
            Err(Failure::Indeterminate(
                "the write may have landed".to_owned(),
            ))
        },
    );
    assert!(
        matches!(unknown, Err(MutationError::Indeterminate(_))),
        "{unknown:?}"
    );
    assert_eq!(count(database, "SELECT count(*) FROM grants"), 0);
    assert_eq!(
        count(database, "SELECT count(*) FROM permguard_mutations"),
        1
    );

    // The id of the refused request is free: the same request applies anew.
    let again = run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect("applied anew");
    assert_eq!(again, Outcome::Applied("created read".to_owned()));
}

/// A domain write whose statement failed, and that answered applied all the same, is not
/// believed: the operation is not committed, nothing of it is kept, and a retry applies it.
#[test]
fn a_write_whose_statement_failed_is_never_answered_applied() {
    let Some(server) = server("a_write_whose_statement_failed_is_never_answered_applied") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect("applied");
    let answered = run_checked_on::<String, String>(
        &engine,
        begin("alice", "request-2", "d1"),
        || Ok(()),
        |applying| {
            // The same grant again: the statement fails, and the write says applied.
            let _ = grant(applying, "read");
            Ok(Applied {
                revision: 2,
                target: None,
                value: "never made".to_owned(),
            })
        },
    );
    assert!(
        matches!(answered, Err(MutationError::Unavailable(_))),
        "{answered:?}"
    );
    assert_eq!(
        count(
            database,
            "SELECT count(*) FROM permguard_mutations WHERE state = 'applied'"
        ),
        1,
        "the second operation was not kept"
    );
    assert_eq!(
        replayed_on::<String, String>(&engine, &begin("alice", "request-2", "d1"))
            .expect("answered"),
        None,
        "and its request id answers nothing"
    );
}

/// E30: of the instances that apply one request at the same moment, each on connections of its
/// own, one write is kept; every instance is answered that write's answer or told to retry,
/// and a retry learns it.
#[test]
fn instances_that_apply_one_request_together_keep_one_write() {
    let Some(server) = server("instances_that_apply_one_request_together_keep_one_write") else {
        return;
    };
    let scratch = scratch(&server);
    domain(&scratch.database);
    const INSTANCES: usize = 6;
    const ROUNDS: usize = 4;
    let instances: Vec<PostgresMutations> = (0..INSTANCES)
        .map(|_| {
            permguard_host_postgres::testing::engine(
                Database::connect(config(&server, Some(scratch.schema.clone()), 2))
                    .expect("an instance connects"),
            )
        })
        .collect();
    for round in 0..ROUNDS {
        let request = format!("request-{round}");
        let name = format!("grant-{round}");
        let barrier = Barrier::new(INSTANCES);
        let answers: Vec<_> = std::thread::scope(|scope| {
            let running: Vec<_> = instances
                .iter()
                .map(|engine| {
                    let (barrier, request, name) = (&barrier, &request, &name);
                    scope.spawn(move || {
                        barrier.wait();
                        run_checked_on(
                            engine,
                            begin("alice", request, "d1"),
                            || Ok::<(), String>(()),
                            |applying| grant(applying, name),
                        )
                    })
                })
                .collect();
            running
                .into_iter()
                .map(|instance| instance.join().expect("an instance finished"))
                .collect()
        });
        assert_eq!(
            count(
                &scratch.database,
                &format!("SELECT count(*) FROM grants WHERE name = '{name}'")
            ),
            1,
            "round {round}: one write: {answers:?}"
        );
        let expected = format!("created {name}");
        let mut applied = 0;
        for answer in &answers {
            match answer {
                Ok(Outcome::Applied(value)) => {
                    assert_eq!(value, &expected);
                    applied += 1;
                }
                Ok(Outcome::Replayed(value)) => assert_eq!(value, &expected),
                // Kept nothing, and says so: the caller's retry is answered below.
                Err(MutationError::Unavailable(_)) => {}
                other => panic!("round {round}: an instance answered {other:?}"),
            }
        }
        assert_eq!(
            applied, 1,
            "round {round}: one instance applied: {answers:?}"
        );
        for engine in &instances {
            assert_eq!(
                replayed_on::<String, String>(engine, &begin("alice", &request, "d1"))
                    .expect("answered"),
                Some(Outcome::Replayed(expected.clone()))
            );
        }
    }
    assert_eq!(
        count(
            &scratch.database,
            "SELECT count(*) FROM permguard_mutations WHERE state = 'applied'"
        ),
        ROUNDS as i64
    );
}

/// A mutation asked from a thread that drives asynchronous tasks, with a domain write that
/// could not be sent to another thread, is run where it was asked.
#[test]
fn a_mutation_runs_from_inside_a_runtime_on_the_callers_thread() {
    let Some(server) = server("a_mutation_runs_from_inside_a_runtime_on_the_callers_thread") else {
        return;
    };
    let scratch = scratch(&server);
    domain(&scratch.database);
    let engine = permguard_host_postgres::testing::engine(Database::clone(&scratch.database));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    // Not `Send`: the write stays on the thread that asked.
    let seen = std::rc::Rc::new(std::cell::Cell::new(0));
    let answer = runtime.block_on(async {
        run_checked_on(
            &engine,
            begin("alice", "request-1", "d1"),
            || Ok::<(), String>(()),
            |applying| {
                seen.set(seen.get() + 1);
                grant(applying, "read")
            },
        )
    });
    assert_eq!(
        answer.expect("applied"),
        Outcome::Applied("created read".to_owned())
    );
    assert_eq!(seen.get(), 1);
    assert!(
        engine
            .recover(&NoDomain)
            .expect("nothing to recover")
            .reconciled
            .is_empty()
    );
}

struct NoDomain;

impl permguard_host::operations::mutation::Domain for NoDomain {
    fn name(&self) -> &'static str {
        "grants"
    }

    fn observe(
        &self,
        _operation_id: &permguard_host_core::ids::OperationId,
        _target: Option<&str>,
    ) -> Result<Option<permguard_host::operations::mutation::Observed>, String> {
        Ok(None)
    }
}

const CHILD_SCHEMA: &str = "PERMGUARD_TEST_POSTGRES_CHILD_SCHEMA";

/// The kill test's child: dies inside the domain write of a mutation.
#[test]
#[ignore = "the kill test's child, run by `a_process_killed_inside_a_mutation_leaves_nothing`"]
fn child_dies_inside_a_mutation() {
    let (Ok(schema), Some(server)) = (
        std::env::var(CHILD_SCHEMA),
        server("child_dies_inside_a_mutation"),
    ) else {
        return;
    };
    let engine = permguard_host_postgres::testing::engine(
        Database::connect(config(&server, Some(schema), 1)).expect("connected"),
    );
    let _ = run_checked_on::<String, String>(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok(()),
        |applying| {
            grant(applying, "read")?;
            std::process::abort();
        },
    );
}

/// E30: a process killed inside a mutation leaves no write, no operation, no audit row and no
/// hold: the same request applies at once on another instance.
#[test]
fn a_process_killed_inside_a_mutation_leaves_nothing() {
    let Some(server) = server("a_process_killed_inside_a_mutation_leaves_nothing") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    domain(database);
    let status = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--ignored",
            "--exact",
            "child_dies_inside_a_mutation",
            "--nocapture",
        ])
        .env(CHILD_SCHEMA, &scratch.schema)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("the child runs");
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(
            status.signal(),
            Some(6),
            "the child aborted inside its domain write"
        );
    }
    assert!(!status.success());
    assert_eq!(
        count(
            database,
            "SELECT (SELECT count(*) FROM grants) + (SELECT count(*) FROM permguard_mutations)
                  + (SELECT count(*) FROM permguard_audit_records)"
        ),
        0,
        "nothing of the killed mutation is kept"
    );
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let applied = run_checked_on(
        &engine,
        begin("alice", "request-1", "d1"),
        || Ok::<(), String>(()),
        |applying| grant(applying, "read"),
    )
    .expect("the same request applies on another instance");
    assert_eq!(applied, Outcome::Applied("created read".to_owned()));
}

/// Operations that all change one row, many at once, each holding it a while: every one is
/// applied. One that keeps
/// losing to the others stops racing them and queues on its domain's scope, so none gives up
/// after its last attempt however many arrive together.
#[test]
fn operations_that_all_change_one_row_are_all_applied() {
    let Some(server) = server("operations_that_all_change_one_row_are_all_applied") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    database
        .write(|unit| {
            unit.batch_execute(
                "CREATE TABLE counter (id integer PRIMARY KEY, value bigint NOT NULL);
                 INSERT INTO counter VALUES (1, 0);",
            )
        })
        .expect("the domain's table");
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    // Each write holds the row a while, so the operations meet as they would on a loaded
    // machine: without the queue some lose every attempt they have.
    const THREADS: usize = 24;
    const EACH: usize = 4;
    let together = Barrier::new(THREADS);
    let answers: Vec<bool> = std::thread::scope(|scope| {
        let running: Vec<_> = (0..THREADS)
            .map(|_| {
                let (engine, together) = (&engine, &together);
                scope.spawn(move || {
                    together.wait();
                    (0..EACH)
                        .map(|_| {
                            run_checked_on(
                                engine,
                                Begin {
                                    domain: "grants",
                                    operation: "grants.create",
                                    action: "host.grant.created",
                                    initiator: Initiator::System("test".to_owned()),
                                    request: None,
                                    target: None,
                                },
                                || Ok::<(), String>(()),
                                |applying| {
                                    let unit = applying
                                        .unit::<Unit>()
                                        .ok_or_else(|| Failure::Refused("no unit".to_owned()))?;
                                    unit.batch_execute(
                                        "UPDATE counter SET value = value + 1 WHERE id = 1;
                                         SELECT pg_sleep(0.01);",
                                    )
                                    .map_err(|error| Failure::Indeterminate(error.to_string()))?;
                                    Ok(Applied {
                                        revision: 1,
                                        target: None,
                                        value: (),
                                    })
                                },
                            )
                            .is_ok()
                        })
                        .collect::<Vec<bool>>()
                })
            })
            .collect();
        running
            .into_iter()
            .flat_map(|thread| thread.join().expect("a writer finished"))
            .collect()
    });
    assert!(
        answers.iter().all(|applied| *applied),
        "every operation is applied"
    );
    assert_eq!(
        count(database, "SELECT value FROM counter WHERE id = 1"),
        (THREADS * EACH) as i64
    );
}

/// X113, for a unit of work outside any operation: units that all change one row, each holding
/// it a while, are all applied, the ones that keep losing queued rather than given up on.
#[test]
fn units_of_work_that_all_change_one_row_are_all_applied() {
    let Some(server) = server("units_of_work_that_all_change_one_row_are_all_applied") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    database
        .write(|unit| {
            unit.batch_execute(
                "CREATE TABLE counter (id integer PRIMARY KEY, value bigint NOT NULL);
                 INSERT INTO counter VALUES (1, 0);",
            )
        })
        .expect("the table");
    const THREADS: usize = 40;
    const EACH: usize = 4;
    let together = Barrier::new(THREADS);
    let answers: Vec<bool> = std::thread::scope(|scope| {
        let running: Vec<_> = (0..THREADS)
            .map(|_| {
                let together = &together;
                scope.spawn(move || {
                    together.wait();
                    (0..EACH)
                        .map(|_| {
                            database
                                .write(|unit| {
                                    unit.batch_execute(
                                        "UPDATE counter SET value = value + 1 WHERE id = 1;
                                         SELECT pg_sleep(0.03);",
                                    )
                                })
                                .is_ok()
                        })
                        .collect::<Vec<bool>>()
                })
            })
            .collect();
        running
            .into_iter()
            .flat_map(|thread| thread.join().expect("the thread"))
            .collect()
    });
    assert!(
        answers.iter().all(|applied| *applied),
        "a unit of work gave up"
    );
    let value: i64 = database
        .write(|unit| Ok(unit.query_one("SELECT value FROM counter", &[])?.get(0)))
        .expect("read");
    assert_eq!(value, i64::try_from(THREADS * EACH).expect("small"));
}

/// X68: every attempt of an operation ends once, told whether it was kept: the attempts a
/// contended row made the engine run again end unkept, the one committed ends kept, and a refused
/// operation ends unkept. What a domain write changes outside the database waits for it.
#[test]
fn every_attempt_ends_once_told_whether_it_was_kept() {
    let Some(server) = server("every_attempt_ends_once_told_whether_it_was_kept") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    database
        .write(|unit| {
            unit.batch_execute(
                "CREATE TABLE counter (id integer PRIMARY KEY, value bigint NOT NULL);
                 INSERT INTO counter VALUES (1, 0);",
            )
        })
        .expect("the domain's table");
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let (attempts, kept, undone) = (
        std::sync::Arc::new(AtomicUsize::new(0)),
        std::sync::Arc::new(AtomicUsize::new(0)),
        std::sync::Arc::new(AtomicUsize::new(0)),
    );
    const THREADS: usize = 12;
    let together = Barrier::new(THREADS);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            let (engine, together) = (&engine, &together);
            let (attempts, kept, undone) = (&attempts, &kept, &undone);
            scope.spawn(move || {
                together.wait();
                run_checked_on(
                    engine,
                    Begin {
                        domain: "grants",
                        operation: "grants.create",
                        action: "host.grant.created",
                        initiator: Initiator::System("test".to_owned()),
                        request: None,
                        target: None,
                    },
                    || Ok::<(), String>(()),
                    |applying| {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        let (kept, undone) =
                            (std::sync::Arc::clone(kept), std::sync::Arc::clone(undone));
                        applying.on_end(move |was_kept| {
                            let ended = if was_kept { &kept } else { &undone };
                            ended.fetch_add(1, Ordering::SeqCst);
                        });
                        let unit = applying
                            .unit::<Unit>()
                            .ok_or_else(|| Failure::Refused("no unit".to_owned()))?;
                        unit.batch_execute(
                            "UPDATE counter SET value = value + 1 WHERE id = 1;
                             SELECT pg_sleep(0.01);",
                        )
                        .map_err(|error| Failure::Indeterminate(error.to_string()))?;
                        Ok(Applied {
                            revision: 1,
                            target: None,
                            value: (),
                        })
                    },
                )
                .expect("applied");
            });
        }
    });
    assert_eq!(
        kept.load(Ordering::SeqCst),
        THREADS,
        "one kept end an operation"
    );
    assert_eq!(
        kept.load(Ordering::SeqCst) + undone.load(Ordering::SeqCst),
        attempts.load(Ordering::SeqCst),
        "every attempt ends, once"
    );
    // A refused operation keeps nothing, and its attempt is told so.
    let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let refused = run_checked_on::<(), String>(
        &engine,
        Begin {
            domain: "grants",
            operation: "grants.create",
            action: "host.grant.created",
            initiator: Initiator::System("test".to_owned()),
            request: None,
            target: None,
        },
        || Ok(()),
        |applying| {
            let told = std::sync::Arc::clone(&told);
            applying.on_end(move |was_kept| told.lock().expect("held").push(was_kept));
            Err(Failure::Refused("no".to_owned()))
        },
    );
    assert!(matches!(refused, Err(MutationError::Refused(_))));
    assert_eq!(*told.lock().expect("held"), vec![false]);
}

/// X68 for the memberships: an operation whose entry was written and that the database then
/// undid leaves the memberships as they are kept, and the next operation applies. A process that
/// showed the undone entry would write the next one past it, and every one after be refused.
#[test]
fn an_undone_membership_entry_is_never_shown() {
    use permguard_host::membership::Store;
    use permguard_host::membership::grants::NewGrant;
    use permguard_host_core::manifest::{Limits, Role, Task};

    let Some(server) = server("an_undone_membership_entry_is_never_shown") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let store = Store::open_in(
        std::sync::Arc::new(permguard_host_postgres::members::PostgresMembers::new(
            Database::clone(database),
            permguard_host::membership::sides::testing::SPACE,
        )),
        std::sync::Arc::new(permguard_host::membership::contracts::testing::known()),
        None,
    )
    .expect("opens");
    let new = || NewGrant {
        parent: None,
        admits: permguard_host::membership::record::Admits::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/",
        )
        .expect("a prefix"),
        approval: permguard_host::membership::record::Approval::Manual,
        auto_approve_limit: None,
        max_instances: None,
        max_depth: None,
        selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![Task {
            version: 1,
            task_id: "decisions".to_owned(),
            task_type: DECISIONS_SHIP.task_type,
            provider: Role::Member,
            selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
            resource_types: vec!["decision".to_owned()],
            required: true,
            limits: Limits {
                max_body_bytes: 1 << 20,
                max_concurrency: 4,
                max_rate_per_minute: 600,
                max_batch_records: 1000,
                retention_seconds: 30 * 86_400,
            },
            assurance_requirements: Vec::new(),
        }],
        expires: None,
        min_assurance: None,
    };
    let grant = |refuse: bool| {
        run_checked_on::<(), String>(
            &engine,
            Begin {
                domain: permguard_host::membership::DOMAIN,
                operation: permguard_host::membership::GRANT,
                action: permguard_host::membership::AUDIT_GRANTED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            || Ok(()),
            |applying| {
                granted(&store, applying, new())
                    .map_err(|error| Failure::Refused(error.to_string()))?;
                if refuse {
                    // The entry is written; the operation is undone after it.
                    return Err(Failure::Refused("undone".to_owned()));
                }
                Ok(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
    };
    grant(false).expect("the first grant");
    assert_eq!(store.seq(), 1);
    assert!(matches!(grant(true), Err(MutationError::Refused(_))));
    assert_eq!(store.seq(), 1, "the undone entry is not shown");
    grant(false).expect("the next grant follows what is kept");
    assert_eq!(store.seq(), 2);
    assert_eq!(
        count(database, "SELECT COUNT(*) FROM permguard_member_entries"),
        2
    );
}

/// WP-28.4: the memberships two instances keep in one database: a change made through one is
/// read by the other, which makes its own change after it rather than over it.
#[test]
fn a_membership_changed_on_one_instance_is_read_on_another() {
    use permguard_host::membership::Store;
    use permguard_host::membership::grants::NewGrant;
    use permguard_host_core::manifest::{Limits, Role, Task};

    let Some(server) = server("a_membership_changed_on_one_instance_is_read_on_another") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let instance = || {
        Store::open_in(
            std::sync::Arc::new(permguard_host_postgres::members::PostgresMembers::new(
                Database::clone(database),
                permguard_host::membership::sides::testing::SPACE,
            )),
            std::sync::Arc::new(permguard_host::membership::contracts::testing::known()),
            None,
        )
        .expect("opens")
    };
    let (one, other) = (instance(), instance());
    let new = || NewGrant {
        parent: None,
        admits: permguard_host::membership::record::Admits::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/",
        )
        .expect("a prefix"),
        approval: permguard_host::membership::record::Approval::Manual,
        auto_approve_limit: None,
        max_instances: None,
        max_depth: None,
        selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![Task {
            version: 1,
            task_id: "decisions".to_owned(),
            task_type: DECISIONS_SHIP.task_type,
            provider: Role::Member,
            selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
            resource_types: vec!["decision".to_owned()],
            required: true,
            limits: Limits {
                max_body_bytes: 1 << 20,
                max_concurrency: 4,
                max_rate_per_minute: 600,
                max_batch_records: 1000,
                retention_seconds: 30 * 86_400,
            },
            assurance_requirements: Vec::new(),
        }],
        expires: None,
        min_assurance: None,
    };
    let grant = |store: &Store| {
        run_checked_on::<(), String>(
            &engine,
            Begin {
                domain: permguard_host::membership::DOMAIN,
                operation: permguard_host::membership::GRANT,
                action: permguard_host::membership::AUDIT_GRANTED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            || Ok(()),
            |applying| {
                granted(store, applying, new())
                    .map_err(|error| Failure::Refused(error.to_string()))?;
                Ok(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
    };
    grant(&one).expect("granted on the first instance");
    grant(&other).expect("granted on the other, after the first's entry");
    assert_eq!(other.seq(), 2);
    assert_eq!(other.grants().len(), 2, "the other reads the first's grant");
    // The first reads the other's within the bound.
    std::thread::sleep(permguard_host::membership::FRESH_FOR);
    assert_eq!(one.seq(), 2);
    assert_eq!(one.grants().len(), 2);
    // WP-28.6: an operator's request reads what the store holds at once, not within the bound.
    grant(&other).expect("a third, on the other");
    assert_eq!(one.grants().len(), 2, "read within the bound");
    one.catch_up();
    assert_eq!(one.seq(), 3, "caught up at once");
    assert_eq!(one.grants().len(), 3);
}

/// WP-29.1: an operator's rotation of a ring on PostgreSQL, through the mutation engine as the
/// Operations API runs it. An operation the database undoes after the ring rotated leaves the ring
/// at the epoch it was, so the rotation asked again of that epoch is made (found by the drills: the
/// view kept the undone successor, and every rotation after it was refused); a kept one moves
/// the epoch by one; a second rotation of the same epoch is refused for the successor that waits.
#[test]
fn a_ring_rotates_through_the_engine_on_postgresql() {
    use permguard_core::KeyManager as _;
    use permguard_host::keys::FileKeyProvider;
    use permguard_host::keys::ring::testing::DATA_ATTEST;
    use permguard_host::keys::ring::{Policy, Ring};
    use permguard_host::time::TimeGuard;
    use permguard_host_postgres::ring::PostgresRing;
    use permguard_host_postgres::slots::PostgresSlots;
    use permguard_objects::crypto::suite::Suite;

    let Some(server) = server("a_ring_rotates_through_the_engine_on_postgresql") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    let ring = Ring::open_with(
        std::sync::Arc::new(PostgresRing::new(Database::clone(database), DATA_ATTEST)),
        std::sync::Arc::new(FileKeyProvider::over(std::sync::Arc::new(
            PostgresSlots::new(Database::clone(database), DATA_ATTEST),
        ))),
        DATA_ATTEST,
        Suite::Ed25519Sha256V1,
        Policy {
            publish_ahead: std::time::Duration::from_secs(300),
            rotate_every: std::time::Duration::from_secs(3_600),
            retain: std::time::Duration::from_secs(86_400),
        },
        std::sync::Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
    )
    .expect("opens");
    ring.maintain().expect("published");
    ring.maintain().expect("activated");
    let before = ring.epoch();
    let rotate_then = |expected: u64, refused: bool| {
        run_checked_on::<_, String>(
            &engine,
            Begin {
                domain: permguard_host::keys::ring::DOMAIN,
                operation: permguard_host::keys::ring::ROTATE,
                action: permguard_host::keys::ring::AUDIT_ROTATED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: Some(format!("{DATA_ATTEST}:epoch:{}", expected + 1)),
            },
            || {
                if ring.epoch() == expected {
                    Ok(())
                } else {
                    Err(format!(
                        "expected {expected}, the ring is at {}",
                        ring.epoch()
                    ))
                }
            },
            |applying| {
                let rotated = ring
                    .rotate(applying, expected)
                    .map_err(|error| Failure::Refused(error.to_string()))?;
                if refused {
                    return Err(Failure::Refused(
                        "refused after the ring rotated".to_owned(),
                    ));
                }
                Ok(Applied {
                    revision: rotated.epoch,
                    target: None,
                    value: rotated.epoch,
                })
            },
        )
    };
    let rotate = |expected: u64| rotate_then(expected, false);
    rotate_then(before, true).expect_err("refused, and undone");
    assert_eq!(
        ring.epoch(),
        before,
        "the undone rotation is not in the view"
    );
    let rotated = rotate(before).expect("rotated");
    assert!(
        matches!(rotated, Outcome::Applied(epoch) if epoch == before + 1),
        "{rotated:?}"
    );
    assert_eq!(ring.epoch(), before + 1);
    ring.refresh().expect("read again");
    assert_eq!(ring.epoch(), before + 1, "as the database holds it");
    let again = rotate(before + 1).expect_err("a successor waits");
    assert!(format!("{again:?}").contains("prepublished"), "{again:?}");
}

/// X171: an identity reset fences the memberships of every instance. A change another instance
/// has under way is waited for, and is in what the reset reads once the fence is taken; while the
/// fence is held no instance takes a change that creates authority or opens a task session, and
/// no second reset fences past its bound; a fence lost with its connection is told before anything
/// irreversible; once the reset is done or lifted the other instances take changes again, and the
/// process that reset stays fenced.
#[test]
fn a_reset_fences_the_memberships_of_every_instance_on_postgresql() {
    use permguard_host::membership::Store;
    use permguard_host::membership::grants::NewGrant;
    use permguard_host_core::manifest::{Limits, Role, Task};

    let Some(server) = server("a_reset_fences_the_memberships_of_every_instance_on_postgresql")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let engine = std::sync::Arc::new(permguard_host_postgres::testing::engine(Database::clone(
        database,
    )));
    // The instance that resets waits for a change under way as a reset does, for the product's
    // bound: how long that change takes to commit is the database's, which under load is more
    // than a short bound. The other instance's reset is refused within a short one of its own.
    let instance = |fence_wait: std::time::Duration| {
        Store::open_in(
            std::sync::Arc::new(
                permguard_host_postgres::members::PostgresMembers::new(
                    Database::clone(database),
                    permguard_host::membership::sides::testing::SPACE,
                )
                .with_fence_wait(fence_wait),
            ),
            std::sync::Arc::new(permguard_host::membership::contracts::testing::known()),
            None,
        )
        .expect("opens")
    };
    let (resetting, other) = (
        instance(permguard_host_postgres::members::FENCE_WAIT),
        instance(std::time::Duration::from_millis(500)),
    );
    let entries = || {
        database
            .write(|unit| {
                Ok(unit
                    .query_one("SELECT count(*) FROM permguard_member_entries", &[])?
                    .get::<_, i64>(0))
            })
            .expect("counted")
    };
    let new = || NewGrant {
        parent: None,
        admits: permguard_host::membership::record::Admits::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/",
        )
        .expect("a prefix"),
        approval: permguard_host::membership::record::Approval::Manual,
        auto_approve_limit: None,
        max_instances: None,
        max_depth: None,
        selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![Task {
            version: 1,
            task_id: "decisions".to_owned(),
            task_type: DECISIONS_SHIP.task_type,
            provider: Role::Member,
            selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
            resource_types: vec!["decision".to_owned()],
            required: true,
            limits: Limits {
                max_body_bytes: 1 << 20,
                max_concurrency: 4,
                max_rate_per_minute: 600,
                max_batch_records: 1000,
                retention_seconds: 30 * 86_400,
            },
            assurance_requirements: Vec::new(),
        }],
        expires: None,
        min_assurance: None,
    };
    let grant = |store: &Store, before_commit: &dyn Fn()| {
        run_checked_on::<(), String>(
            &*engine,
            Begin {
                domain: permguard_host::membership::DOMAIN,
                operation: permguard_host::membership::GRANT,
                action: permguard_host::membership::AUDIT_GRANTED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            || Ok(()),
            |applying| {
                granted(store, applying, new())
                    .map_err(|error| Failure::Refused(error.to_string()))?;
                before_commit();
                Ok(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
    };

    // A change under way on the other instance when the reset fences: the fence waits for it,
    // and the reset reads it.
    let (started, go) = (Barrier::new(2), Barrier::new(2));
    let fenced_at = std::thread::scope(|scope| {
        let changing = scope.spawn(|| {
            grant(&other, &|| {
                started.wait();
                go.wait();
            })
            .expect("the change under way is kept")
        });
        started.wait();
        let fencing = scope.spawn(|| {
            resetting.fence().expect("fenced");
            std::time::Instant::now()
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let waited = !fencing.is_finished();
        let released = std::time::Instant::now();
        // Let go before anything is asserted: a failed assertion must not leave a thread waiting.
        go.wait();
        changing.join().expect("the change");
        let fenced_at = fencing.join().expect("the fence");
        (waited, fenced_at >= released)
    });
    assert_eq!(
        fenced_at,
        (true, true),
        "the fence waits for the change under way"
    );
    assert_eq!(
        resetting.grants().len(),
        1,
        "the reset reads the change it waited for"
    );

    // While the fence is held, no instance takes a change that creates authority, and keeps
    // nothing of the one it refused; a task session is not opened either.
    let before = entries();
    let refused = grant(&other, &|| {}).expect_err("fenced");
    assert!(
        format!("{refused:?}").contains("an identity reset is under way"),
        "{refused:?}"
    );
    assert_eq!(entries(), before, "nothing of the refused change is kept");
    assert!(
        other.fenced_anywhere().expect("asked"),
        "no task session either"
    );
    // A second reset, on the other instance, is refused within its bound.
    let started = std::time::Instant::now();
    other.fence().expect_err("a reset fences already");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(!other.is_fenced(), "the refused reset left no fence");
    resetting.fence_holds().expect("the fence holds");

    // Lifted, the other instance takes it again.
    resetting.unfence();
    grant(&other, &|| {}).expect("taken once the fence is lifted");

    // A fence lost with its connection is told before anything irreversible, and lets the
    // other instances go.
    resetting.fence().expect("fenced again");
    database
        .write(|unit| {
            // This test's fence alone: the server's other locks are other tests'.
            unit.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_locks
                 WHERE locktype = 'advisory' AND mode = 'ExclusiveLock' AND granted
                   AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($1, 0)",
                &[
                    &database.scope_key(&permguard_host_postgres::members::fence_scope(
                        permguard_host::membership::sides::testing::SPACE,
                    )),
                ],
            )
        })
        .expect("the fence's connection dropped");
    resetting.fence_holds().expect_err("the fence was lost");
    grant(&other, &|| {}).expect("the other instance goes on");
    resetting.unfence();

    // A reset done lets the other instances go; the process that reset stays fenced.
    resetting.fence().expect("fenced for a reset");
    resetting.release_shared_fence();
    grant(&other, &|| {}).expect("the other instance goes on under the next identity");
    grant(&resetting, &|| {}).expect_err("the process that reset stays fenced");
}

/// Makes `new` at `store`, as an administrator of the test's partition, inside `applying`.
fn granted(
    store: &permguard_host::membership::Store,
    applying: &permguard_host::operations::mutation::Applying<'_>,
    new: permguard_host::membership::grants::NewGrant,
) -> Result<(), permguard_host::membership::MembershipError> {
    let now = permguard_core::time::unix_now();
    let maker = permguard_core::authz::Principal::identified(
        "permguard://cluster.local/global/local-region/platform/authority-plane",
        permguard_core::identifier::PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario",
        )
        .expect("an identifier"),
    );
    let grant = store.check_grant(
        &permguard_host::membership::sides::testing::space(),
        new,
        &maker,
        now,
    )?;
    store.record_grant(applying, &grant, now)
}

/// The place `record` carries of its space's `security_seq`, with that space.
fn place(
    record: &permguard_host::audit::record::AuditRecord,
) -> Option<(String, permguard_core::security::SecuritySeq)> {
    use permguard_host::audit::record::FactValue;

    let uint = |name: &str| match record.facts.get(name) {
        Some(FactValue::Uint(number)) => Some(*number),
        _ => None,
    };
    let Some(FactValue::Text(space)) = record.facts.get("plane_id") else {
        assert!(
            !record.facts.contains_key("security_epoch")
                && !record.facts.contains_key("security_number"),
            "a number with no space: {record:?}"
        );
        return None;
    };
    Some((
        space.clone(),
        permguard_core::security::SecuritySeq::new(
            uint("security_epoch")?,
            uint("security_number")?,
        )?,
    ))
}

/// What both engines keep of a security mutation's number (Restore and clone, "its record carries
/// it, whatever trail the record goes to"), asked of `engine`, whose records `audited` reads: the
/// outcome of an operation whose action declares the number carries its space and the number, and
/// no other phase does; the next takes the next, with no gap; one recorded whole in a record of its
/// own carries it in that one alone.
fn an_outcome_carries_its_number(
    engine: &dyn permguard_host::operations::mutation::Engine,
    audited: &dyn Fn() -> Vec<permguard_host::audit::record::AuditRecord>,
) {
    use permguard_core::security::SecuritySeq;
    use permguard_host::restore::host;
    use permguard_host_core::ids::PlaneId;

    let run = |action: &'static str, whole: bool, refuse: bool| {
        engine.run(
            Begin {
                domain: "identity",
                operation: "test.numbered",
                action,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            |applying: &Applying<'_>| {
                let taken = engine
                    .security_seq(applying, &PlaneId::HOST)
                    .map_err(Failure::Refused)?
                    .expect("both engines keep a counter");
                if whole {
                    host::record(
                        engine,
                        applying,
                        permguard_core::Subject::System("test"),
                        taken,
                        &host::Mutation::SpaceRemoved {
                            plane_id: PlaneId::from_bytes([7; 16]).to_string(),
                            identifier: "a space".to_owned(),
                        },
                    )
                    .map_err(Failure::Refused)?;
                }
                if refuse {
                    return Err(Failure::Refused("refused".to_owned()));
                }
                Ok::<_, Failure<String>>(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
    };
    let rotated = permguard_host::identity::AUDIT_ROTATED;
    let removed = permguard_host::spaces::AUDIT_REMOVED;
    run(rotated, false, false).expect("applied");
    run(rotated, false, true).expect_err("refused");
    run(permguard_host::keys::ring::AUDIT_ROTATED, false, false).expect("applied");
    run(removed, true, false).expect("applied");
    run(permguard_host::identity::reset::AUDIT_RESET, false, false).expect("applied");

    let host = PlaneId::HOST.to_string();
    let at = |number| Some((host.clone(), SecuritySeq::new(0, number).expect("a place")));
    let kept: Vec<_> = audited()
        .iter()
        .map(|record| {
            (
                record.action.clone(),
                record.phase.clone().unwrap_or_default(),
                place(record),
            )
        })
        .collect();
    let row = |action: &str, phase: &str, place| (action.to_owned(), phase.to_owned(), place);
    assert_eq!(
        kept,
        [
            row(rotated, "intent", None),
            row(rotated, "applied", at(1)),
            row(rotated, "intent", None),
            row(rotated, "failed", None),
            row(permguard_host::keys::ring::AUDIT_ROTATED, "intent", None),
            row(permguard_host::keys::ring::AUDIT_ROTATED, "applied", at(2)),
            row(removed, "intent", None),
            row(host::SPACE_REMOVED, "intent", at(3)),
            row(removed, "applied", None),
            row(permguard_host::identity::reset::AUDIT_RESET, "intent", None),
            row(
                permguard_host::identity::reset::AUDIT_RESET,
                "applied",
                at(4)
            ),
        ]
    );
}

/// SEC-027 (Restore and clone): the number a security mutation took is in its record on
/// PostgreSQL, or a restore finds a gap nobody can fill.
#[test]
fn sec_027_an_outcome_record_carries_its_number_on_postgresql() {
    let Some(server) = server("sec_027_an_outcome_record_carries_its_number_on_postgresql") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let engine = permguard_host_postgres::testing::engine(Database::clone(database));
    an_outcome_carries_its_number(&engine, &|| audited(database));
}

/// SEC-027: the same of the engine of a volume, whose records the other's are to equal.
#[test]
fn sec_027_an_outcome_record_carries_its_number_on_a_volume() {
    use permguard_host::audit;
    use permguard_host::operations::mutation::{Mutations, Projection};
    use std::sync::Arc;

    let root =
        std::env::temp_dir().join(format!("permguard-outcome-number-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed");
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        std::time::Duration::from_secs(30),
    ));
    let trails = Arc::new(
        audit::Engine::open(
            &volume,
            permguard_host::membership::registry(),
            audit::Stamp {
                host_id: permguard_core::identifier::HostId::from_bytes([1; 16]),
                boot_id: [2; 16],
                build: "0.0.0-test".to_owned(),
                config_revision: permguard_objects::digest::Digest::compute(b"test"),
            },
            Arc::clone(&time),
            None,
        )
        .expect("the audit engine opens"),
    );
    let engine = Mutations::open(&volume, Arc::clone(&trails) as Arc<dyn Projection>, time)
        .expect("the journal opens");
    an_outcome_carries_its_number(&engine, &|| {
        trails
            .read(
                audit::Class::Security,
                audit::HOST,
                &audit::query::Query::default(),
            )
            .expect("the trail reads")
            .records
    });
    drop(engine);
    let _ = std::fs::remove_dir_all(&root);
}
