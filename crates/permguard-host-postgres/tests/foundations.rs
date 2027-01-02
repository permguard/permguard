// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The foundations against a real PostgreSQL: the unit of work, the leases, and the
//! first store contract's conformance suite on this backend.
//!
//! The tests need a server and say where it is with `PERMGUARD_TEST_POSTGRES`, a connection
//! string such as `host=127.0.0.1 port=5432 user=permguard password=… dbname=permguard`;
//! `scripts/test-postgres.sh` starts a disposable one and runs them. Without the variable each
//! test says it was skipped and passes: a build with no database at hand stays green, and the
//! pipeline that has one runs them. Every test works in a schema of its own and drops it.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use permguard_host_postgres::time::PostgresClockMark;
use permguard_postgres::database::Turn;
use permguard_postgres::lease::{self, Lost};
use permguard_postgres::{Config, Database, DbError, Failure, Tls};

use permguard_host_postgres::testing::{config, scratch, scratch_with, server};

/// E25: of the units of work that read one row and write what they read plus one, none is lost:
/// the ones the database could not serialize are run again, and the row counts them all.
#[test]
fn units_of_work_that_read_then_write_lose_no_update() {
    let Some(server) = server("units_of_work_that_read_then_write_lose_no_update") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    database
        .write(|transaction| {
            transaction.batch_execute(
                "CREATE TABLE counter (id integer PRIMARY KEY, value bigint NOT NULL);
                 INSERT INTO counter VALUES (1, 0)",
            )
        })
        .expect("a counter");
    const THREADS: usize = 8;
    const EACH: usize = 10;
    let barrier = Barrier::new(THREADS);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                barrier.wait();
                for _ in 0..EACH {
                    database
                        .write(|transaction| {
                            let value: i64 = transaction
                                .query_one("SELECT value FROM counter WHERE id = 1", &[])?
                                .get(0);
                            transaction.execute(
                                "UPDATE counter SET value = $1 WHERE id = 1",
                                &[&(value + 1)],
                            )
                        })
                        .expect("counted");
                }
            });
        }
    });
    let value: i64 = database
        .write(|transaction| {
            Ok(transaction
                .query_one("SELECT value FROM counter WHERE id = 1", &[])?
                .get(0))
        })
        .expect("read");
    assert_eq!(value, (THREADS * EACH) as i64);
}

/// A refusal of the work rolls its transaction back: nothing it wrote is kept.
#[test]
fn a_refused_unit_of_work_changes_nothing() {
    let Some(server) = server("a_refused_unit_of_work_changes_nothing") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let refused = database
        .transaction::<(), &str>(|transaction| {
            transaction.execute(
                "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('refused', 7)",
                &[],
            )?;
            Err(Failure::Refused("not this time"))
        })
        .expect("the database answered");
    assert_eq!(refused, Err("not this time"));
    let kept: i64 = database
        .write(|transaction| {
            Ok(transaction
                .query_one("SELECT count(*) FROM permguard_clock_marks", &[])?
                .get(0))
        })
        .expect("read");
    assert_eq!(kept, 0);
}

/// Work done inside a unit of work is part of it: it reads what the unit wrote and is kept
/// with it, on the unit's connection. What it refuses keeps nothing of its own, even after a
/// statement of it failed, and the unit goes on from where the work began.
#[test]
fn work_inside_a_unit_of_work_is_part_of_it_and_its_refusal_keeps_nothing() {
    let Some(server) =
        server("work_inside_a_unit_of_work_is_part_of_it_and_its_refusal_keeps_nothing")
    else {
        return;
    };
    // One connection: work that opened a unit of its own would wait for it and fail.
    let scratch = scratch_with(&server, 1);
    let database = &scratch.database;
    let marks = |database: &Database| -> Vec<String> {
        database
            .write(|unit| {
                Ok(unit
                    .query(
                        "SELECT scope FROM permguard_clock_marks ORDER BY scope",
                        &[],
                    )?
                    .into_iter()
                    .map(|row| row.get(0))
                    .collect())
            })
            .expect("read")
    };
    let insert = "INSERT INTO permguard_clock_marks (scope, mark) VALUES ($1, 1)";
    database
        .transaction::<(), &str>(|unit| {
            unit.execute(insert, &[&"outer"])?;
            assert_eq!(
                marks(database),
                ["outer"],
                "the work reads what the unit wrote"
            );
            database
                .write(|inner| inner.execute(insert, &[&"inner"]))
                .expect("the work is part of the unit");
            // A refusal after a write, and one after a statement the database refused.
            let refused = database
                .transaction::<(), &str>(|inner| {
                    inner.execute(insert, &[&"refused"])?;
                    Err(Failure::Refused("not this one"))
                })
                .expect("the database answered");
            assert_eq!(refused, Err("not this one"));
            let refused = database
                .transaction::<(), &str>(|inner| {
                    inner.execute(insert, &[&"refused"])?;
                    match inner.execute(insert, &[&"outer"]) {
                        Err(_) => Err(Failure::Refused("taken")),
                        Ok(_) => Ok(()),
                    }
                })
                .expect("the database answered");
            assert_eq!(refused, Err("taken"));
            Ok(())
        })
        .expect("the database answered")
        .expect("the unit goes on after the refusals and is committed");
    assert_eq!(marks(database), ["inner", "outer"]);
}

/// A unit of work one of whose statements failed is never said committed, even when the work
/// went on and answered as if nothing had happened: the database undoes such a transaction at
/// its `COMMIT` without a word, and the unit says what the statement was answered instead.
#[test]
fn a_unit_whose_statement_failed_is_not_committed() {
    let Some(server) = server("a_unit_whose_statement_failed_is_not_committed") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('held', 1)",
                &[],
            )
        })
        .expect("a row");
    let answered = database.write(|unit| {
        unit.execute(
            "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('beside', 2)",
            &[],
        )?;
        // The same key again: refused, and the work goes on as if it had not been.
        let _ = unit.execute(
            "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('held', 3)",
            &[],
        );
        Ok(())
    });
    assert!(
        matches!(answered, Err(DbError::Unavailable(_))),
        "{answered:?}"
    );
    let kept: i64 = database
        .write(|unit| {
            Ok(unit
                .query_one("SELECT count(*) FROM permguard_clock_marks", &[])?
                .get(0))
        })
        .expect("read");
    assert_eq!(kept, 1, "nothing of the failed unit is kept");
}

/// BUG-0433: work that refuses after one of its statements could not be serialized refused
/// because of it: the unit is run again, alone and when the work joined a unit, never answered
/// as the work's own refusal with the change lost.
#[test]
fn a_refusal_after_a_serialization_failure_runs_the_unit_again() {
    let Some(server) = server("a_refusal_after_a_serialization_failure_runs_the_unit_again") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let raise = "DO $$ BEGIN RAISE EXCEPTION 'raced' USING ERRCODE = '40001'; END $$";
    let marks = |database: &Database| -> i64 {
        database
            .write(|unit| {
                Ok(unit
                    .query_one("SELECT count(*) FROM permguard_clock_marks", &[])?
                    .get(0))
            })
            .expect("read")
    };

    // Alone: the first attempt meets the failure and refuses, the second writes.
    let attempts = AtomicUsize::new(0);
    let answered = database.transaction(|unit| {
        if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = unit.execute(raise, &[]);
            return Err(Failure::Refused("the work could not go on"));
        }
        unit.execute(
            "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('alone', 1)",
            &[],
        )?;
        Ok(())
    });
    assert!(matches!(answered, Ok(Ok(()))), "{answered:?}");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(marks(database), 1);

    // Joined: the work inside refuses after the failure, the unit it joined is run again, and
    // what both wrote is kept once.
    let attempts = AtomicUsize::new(0);
    let answered = database.transaction(|unit| {
        unit.execute(
            "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('outer', 1)",
            &[],
        )?;
        let inner = database.transaction(|unit| {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = unit.execute(raise, &[]);
                return Err(Failure::Refused("the work could not go on"));
            }
            unit.execute(
                "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('inner', 1)",
                &[],
            )?;
            Ok(())
        });
        match inner {
            Ok(Ok(())) => Ok(()),
            Ok(Err(refusal)) => Err(Failure::Refused(refusal.to_owned())),
            Err(error) => Err(Failure::Refused(error.to_string())),
        }
    });
    assert!(matches!(answered, Ok(Ok(()))), "{answered:?}");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(marks(database), 3);
}

/// A scope is held by one transaction at a time, to the transaction's end.
#[test]
fn a_scope_is_held_by_one_transaction_at_a_time() {
    let Some(server) = server("a_scope_is_held_by_one_transaction_at_a_time") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let inside = AtomicUsize::new(0);
    let most = AtomicUsize::new(0);
    let barrier = Barrier::new(6);
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                barrier.wait();
                database
                    .under_scope::<(), ()>("one at a time", |_| {
                        let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        inside.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .expect("the database answered")
                    .expect("held and released");
            });
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

/// BUG-0433, D-WP83-9: the units of one pool that wait for one scope wait in the process, holding
/// no connection, and one of them on the database: however many wait, the pool's other work still
/// gets a connection within the pool's own bound, and every one of them is taken in turn.
#[test]
fn units_waiting_for_one_scope_hold_one_connection_of_their_pool() {
    let Some(server) = server("units_waiting_for_one_scope_hold_one_connection_of_their_pool")
    else {
        return;
    };
    let scratch = scratch(&server);
    // Two connections, and a short wait for one: a pool exhausted shows at once.
    let database = Database::connect(Config {
        wait: Duration::from_secs(2),
        ..config(&server, Some(scratch.schema.clone()), 2)
    })
    .expect("connected");
    const WAITERS: usize = 4;
    let (holding, release) = (Barrier::new(2), Barrier::new(2));
    let taken = AtomicUsize::new(0);
    let other = std::thread::scope(|scope| {
        scope.spawn(|| {
            database
                .under_scope::<(), ()>("one at a time", |_| {
                    holding.wait();
                    release.wait();
                    taken.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .expect("the database answered")
                .expect("held and released");
        });
        holding.wait();
        // The scope held, on one of the two connections: more units wait for it.
        for _ in 0..WAITERS {
            scope.spawn(|| {
                database
                    .under_scope::<(), ()>("one at a time", |_| {
                        taken.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .expect("the database answered")
                    .expect("taken in turn");
            });
        }
        std::thread::sleep(Duration::from_millis(500));
        // The pool's other work: a connection is free, the waiting units hold none.
        let other = database.write(|unit| unit.query_one("SELECT 1", &[]).map(|_| ()));
        release.wait();
        other
    });
    other.expect("the pool's other work gets a connection while the units wait for the scope");
    assert_eq!(taken.load(Ordering::SeqCst), WAITERS + 1);
}

/// A lease is one holder's until it expires or is released; each new holding is a new
/// generation; a write under a lease that was lost is refused in its own transaction (E27).
#[test]
fn a_lease_has_one_holder_and_a_lost_one_writes_nothing() {
    let Some(server) = server("a_lease_has_one_holder_and_a_lost_one_writes_nothing") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let long = Duration::from_secs(60);

    // Of the instances that ask together, one is given the lease.
    let barrier = Barrier::new(6);
    let given: Vec<_> = std::thread::scope(|scope| {
        let askers: Vec<_> = (0..6)
            .map(|asker| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    lease::acquire(
                        database,
                        "ring.maintenance",
                        &format!("instance-{asker}"),
                        long,
                    )
                    .expect("answered")
                })
            })
            .collect();
        askers
            .into_iter()
            .filter_map(|asker| asker.join().expect("an asker finished"))
            .collect()
    });
    assert_eq!(given.len(), 1, "{given:?}");
    let first = given[0].clone();
    assert_eq!(first.generation, 1);

    // The holder asking again keeps its holding; another is refused while it holds.
    assert_eq!(
        lease::acquire(database, "ring.maintenance", &first.holder, long).expect("answered"),
        Some(first.clone())
    );
    assert_eq!(
        lease::acquire(database, "ring.maintenance", "another", long).expect("answered"),
        None
    );
    assert_eq!(
        lease::renew(database, &first, long).expect("answered"),
        Ok(())
    );

    // A write under the lease commits while the lease is held.
    let write = |held: &lease::Lease, mark: i64| {
        database
            .transaction::<(), Lost>(|transaction| {
                lease::held(transaction, held, Lost)?;
                transaction.execute(
                    "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('leased', $1)
                     ON CONFLICT (scope) DO UPDATE SET mark = EXCLUDED.mark",
                    &[&mark],
                )?;
                Ok(())
            })
            .expect("the database answered")
    };
    assert_eq!(write(&first, 1), Ok(()));

    // Released, it is another's at the next generation, and the first holder writes nothing.
    lease::release(database, &first).expect("released");
    let second = lease::acquire(database, "ring.maintenance", "another", long)
        .expect("answered")
        .expect("free once released");
    assert_eq!(second.generation, 2);
    assert_eq!(write(&first, 2), Err(Lost), "a lost lease writes nothing");
    assert_eq!(
        lease::renew(database, &first, long).expect("answered"),
        Err(Lost)
    );
    assert_eq!(write(&second, 3), Ok(()));

    // An expired lease is taken without a release.
    let short = lease::acquire(
        database,
        "audit.sweep",
        "instance-a",
        Duration::from_millis(50),
    )
    .expect("answered")
    .expect("free");
    std::thread::sleep(Duration::from_millis(120));
    let taken = lease::acquire(database, "audit.sweep", "instance-b", long)
        .expect("answered")
        .expect("expired");
    assert_eq!((short.generation, taken.generation), (1, 2));
    let mark: i64 = database
        .write(|transaction| {
            Ok(transaction
                .query_one(
                    "SELECT mark FROM permguard_clock_marks WHERE scope = 'leased'",
                    &[],
                )?
                .get(0))
        })
        .expect("read");
    assert_eq!(mark, 3);
}

/// The first store contract on this backend passes the suite the file backend passes, each case
/// on a mark of its own, and two instances over one database share the mark.
#[test]
fn the_clock_mark_keeps_its_contract_on_postgresql() {
    let Some(server) = server("the_clock_mark_keeps_its_contract_on_postgresql") else {
        return;
    };
    let scratch = scratch(&server);
    let made = AtomicUsize::new(0);
    permguard_host::time::suite::run(&|| {
        let case = made.fetch_add(1, Ordering::Relaxed);
        Arc::new(PostgresClockMark::new(
            Arc::clone(&scratch.database),
            format!("suite-{case}"),
        ))
    });

    use permguard_host::time::ClockMark as _;
    let other = Arc::new(
        Database::connect(config(&server, Some(scratch.schema.clone()), 2)).expect("connected"),
    );
    let (one, two) = (
        PostgresClockMark::new(Arc::clone(&scratch.database), "host"),
        PostgresClockMark::new(other, "host"),
    );
    one.raise(1_800_000_100).expect("raised");
    two.raise(1_800_000_050)
        .expect("a lower mark from another instance");
    assert_eq!(two.read().expect("read"), Some(1_800_000_100));
}

/// A unit of work asked from a thread that drives asynchronous tasks is run, as a store
/// contract called from a request handler is.
#[test]
fn a_unit_of_work_runs_from_inside_a_runtime() {
    let Some(server) = server("a_unit_of_work_runs_from_inside_a_runtime") else {
        return;
    };
    let scratch = scratch(&server);
    let database = Arc::clone(&scratch.database);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let one: i32 = runtime.block_on(async move {
        database
            .write(|transaction| Ok(transaction.query_one("SELECT 1", &[])?.get(0)))
            .expect("answered")
    });
    assert_eq!(one, 1);
}

/// A proxy to `target` that forwards both ways until it is frozen: then it holds what it reads,
/// accepting and acknowledging all the while, as a database server that is paused does, and
/// forwards it once thawed.
fn freezing_proxy(target: (String, u16)) -> (u16, Arc<std::sync::atomic::AtomicBool>) {
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};

    let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("bound").port();
    let pump =
        |mut from: TcpStream, mut to: TcpStream, frozen: Arc<std::sync::atomic::AtomicBool>| {
            std::thread::spawn(move || {
                let mut buffer = [0u8; 16 * 1024];
                while let Ok(read) = from.read(&mut buffer) {
                    if read == 0 {
                        break;
                    }
                    while frozen.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    if to.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
                let _ = to.shutdown(Shutdown::Write);
            });
        };
    let held = Arc::clone(&frozen);
    std::thread::spawn(move || {
        for inbound in listener.incoming().flatten() {
            let Ok(outbound) = TcpStream::connect((target.0.as_str(), target.1)) else {
                continue;
            };
            let (Ok(inbound_back), Ok(outbound_back)) = (inbound.try_clone(), outbound.try_clone())
            else {
                continue;
            };
            pump(inbound, outbound, Arc::clone(&held));
            pump(outbound_back, inbound_back, Arc::clone(&held));
        }
    });
    (port, frozen)
}

/// BUG-0382: a database that accepts and never answers holds no worker of the runtime: with
/// more units of work waiting on it than the runtime has workers, a task still runs at once, so
/// the listeners those workers drive, health and readiness among them, keep answering. Once the
/// database answers, every unit of work ends.
#[test]
fn a_database_that_never_answers_holds_no_worker_of_the_runtime() {
    let Some(server) = server("a_database_that_never_answers_holds_no_worker_of_the_runtime")
    else {
        return;
    };
    let scratch = permguard_postgres::testing::scratch_with(&server, 1);
    let mut through = config(&server, Some(scratch.schema.clone()), 2);
    let (port, frozen) = freezing_proxy((through.host.clone(), through.port));
    through.host = "127.0.0.1".to_owned();
    through.port = port;
    let database = Arc::new(Database::connect(through).expect("connects through the proxy"));
    database
        .write(|unit| Ok(unit.query_one("SELECT 1", &[])?.get::<_, i32>(0)))
        .expect("answered before the freeze");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    frozen.store(true, Ordering::SeqCst);
    // Two units on the pool's two connections, the others waiting for one: more than the
    // runtime's workers.
    let waiting: Vec<_> = (0..4)
        .map(|_| {
            let database = Arc::clone(&database);
            runtime.spawn(async move {
                database.write(|unit| Ok(unit.query_one("SELECT 1", &[])?.get::<_, i32>(0)))
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let (ran, answered) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        let _ = ran.send(());
    });
    let ran = answered.recv_timeout(Duration::from_secs(2));
    frozen.store(false, Ordering::SeqCst);
    assert!(
        ran.is_ok(),
        "a task waited behind the units the database holds"
    );
    for unit in waiting {
        assert_eq!(
            runtime
                .block_on(unit)
                .expect("the task ended")
                .expect("answered once the database answers"),
            1
        );
    }
}

/// BUG-0368: a database dropped inside an asynchronous task, as a start refused after its backend
/// was opened drops it, closes every connection apart, its readiness one too, and does not panic.
#[test]
fn a_database_dropped_inside_a_runtime_closes_its_connections_apart() {
    let Some(server) = server("a_database_dropped_inside_a_runtime_closes_its_connections_apart")
    else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let database = Database::connect(config(&server, None, 2)).expect("connects");
        database
            .write(|transaction| Ok(transaction.query_one("SELECT 1", &[])?.get::<_, i32>(0)))
            .expect("answered");
        drop(database);
    });
}

/// BUG-0432: a listener told to stop stops while notifications keep coming, never waiting for a
/// pause in them that a busy deployment does not have.
#[test]
fn a_listener_stops_while_notifications_keep_coming() {
    let Some(server) = server("a_listener_stops_while_notifications_keep_coming") else {
        return;
    };
    let database = Database::connect(config(&server, None, 2)).expect("connects");
    let (sender, heard) = std::sync::mpsc::channel::<()>();
    let sender = std::sync::Mutex::new(sender);
    let listening = database
        .listen(
            "permguard_test_busy",
            Box::new(move |_| {
                let _ = sender.lock().expect("held").send(());
            }),
            Box::new(|_| {}),
        )
        .expect("listening");
    let notifying = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let notifier = {
        let (database, notifying) = (database.clone(), Arc::clone(&notifying));
        std::thread::spawn(move || {
            // Bounded, so that a listener that never stops fails the test rather than hangs it.
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while notifying.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                let _ = database.write(|unit| {
                    unit.execute("SELECT pg_notify('permguard_test_busy', 'x')", &[])
                        .map(|_| ())
                });
                std::thread::sleep(Duration::from_millis(50));
            }
        })
    };
    heard
        .recv_timeout(Duration::from_secs(10))
        .expect("the listener hears");
    let started = std::time::Instant::now();
    drop(listening);
    let stopped = started.elapsed();
    notifying.store(false, Ordering::SeqCst);
    notifier.join().expect("the notifier ends");
    assert!(
        stopped < Duration::from_secs(5),
        "stopped after {stopped:?}, notifications coming every 50 ms"
    );
}

const CHILD_SCHEMA: &str = "PERMGUARD_TEST_POSTGRES_CHILD_SCHEMA";

/// The kill test's child: writes inside a unit of work and dies before the work ends.
#[test]
#[ignore = "the kill test's child, run by `a_process_killed_inside_a_unit_of_work_leaves_nothing`"]
fn child_dies_inside_a_unit_of_work() {
    let (Ok(schema), Some(server)) = (
        std::env::var(CHILD_SCHEMA),
        server("child_dies_inside_a_unit_of_work"),
    ) else {
        return;
    };
    let database = Database::connect(config(&server, Some(schema), 1)).expect("connected");
    let _ = database.write(|transaction| {
        transaction.execute(
            "INSERT INTO permguard_clock_marks (scope, mark) VALUES ('killed', 7)",
            &[],
        )?;
        // The lease row is taken too, so the parent proves no hold outlives the process.
        transaction.execute(
            "INSERT INTO permguard_leases (name, holder, generation, expires_at)
             VALUES ('killed', 'child', 1, now() + interval '1 hour')",
            &[],
        )?;
        std::process::abort();
        #[allow(unreachable_code)]
        Ok(())
    });
}

/// E30: a process killed in the middle of a unit of work leaves nothing of it: no row, and no
/// hold on what it touched, so the next instance does the same work at once.
#[test]
fn a_process_killed_inside_a_unit_of_work_leaves_nothing() {
    let Some(server) = server("a_process_killed_inside_a_unit_of_work_leaves_nothing") else {
        return;
    };
    let scratch = scratch(&server);
    let status = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--ignored",
            "--exact",
            "child_dies_inside_a_unit_of_work",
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
            "the child aborted inside its unit of work"
        );
    }
    assert!(!status.success(), "the child died inside its unit of work");

    let database = &scratch.database;
    let kept: i64 = database
        .write(|transaction| {
            Ok(transaction
                .query_one(
                    "SELECT (SELECT count(*) FROM permguard_clock_marks)
                          + (SELECT count(*) FROM permguard_leases)",
                    &[],
                )?
                .get(0))
        })
        .expect("read");
    assert_eq!(kept, 0, "nothing of the killed work is kept");
    // Nothing is held: the same rows are written by the next instance without a wait.
    let taken = lease::acquire(database, "killed", "survivor", Duration::from_secs(60))
        .expect("answered")
        .expect("free");
    assert_eq!(taken.generation, 1);
}

/// The connection is TLS, the server's certificate verified against the roots the configuration
/// names: with them the session is encrypted, and with other roots there is no session at all.
/// `PERMGUARD_TEST_POSTGRES_CA` names the test server's certificate authority.
#[test]
fn a_verified_connection_is_encrypted_and_an_unknown_authority_is_refused() {
    let test = "a_verified_connection_is_encrypted_and_an_unknown_authority_is_refused";
    let Some(server) = server(test) else {
        return;
    };
    let Ok(authority) = std::env::var("PERMGUARD_TEST_POSTGRES_CA") else {
        permguard_host_postgres::testing::skipped(
            test,
            "PERMGUARD_TEST_POSTGRES_CA names no certificate authority",
        );
        return;
    };
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(&authority).expect("the authority reads") {
        roots
            .add(certificate.expect("a certificate"))
            .expect("a root");
    }
    let verified = Config {
        tls: Tls::Verified(Arc::new(roots)),
        ..config(&server, None, 1)
    };
    let database = Database::connect(verified.clone()).expect("connected over TLS");
    let encrypted: bool = database
        .write(|transaction| {
            Ok(transaction
                .query_one(
                    "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                    &[],
                )?
                .get(0))
        })
        .expect("read");
    assert!(encrypted, "the session is encrypted");

    // Named `localhost`, the server is dialled where the system's resolver puts it, the loopback
    // when it has no address, and its certificate is still checked against that name, which it
    // carries.
    let by_name = Config {
        host: "localhost".to_owned(),
        ..verified.clone()
    };
    Database::connect(by_name).expect("connected over TLS to `localhost`");

    // Roots that do not hold the server's authority: no session, never one in the clear.
    let stranger = Config {
        tls: Tls::Verified(Arc::new(rustls::RootCertStore::empty())),
        ..verified
    };
    assert!(matches!(
        Database::connect(stranger),
        Err(DbError::Unavailable(_))
    ));
}

/// A database that does not answer is said unavailable, in the time it is waited for.
#[test]
fn a_database_that_does_not_answer_is_unavailable() {
    let unreachable = Config {
        host: "127.0.0.1".to_owned(),
        // The discard port: nothing answers PostgreSQL there.
        port: 9,
        database: "permguard".to_owned(),
        user: "permguard".to_owned(),
        password: None,
        schema: None,
        tls: Tls::Disabled,
        pool: 1,
        wait: Duration::from_secs(2),
        scope_wait: Duration::from_secs(2),
    };
    assert!(matches!(
        Database::connect(unreachable),
        Err(DbError::Unavailable(_))
    ));
}

/// A notification made on one connection reaches a listener on another, when the unit of work
/// that makes it commits and not when it is undone (iteration 03, WP-28.4).
#[test]
fn a_notification_reaches_a_listener_when_its_unit_commits_on_postgresql() {
    let Some(server) =
        server("a_notification_reaches_a_listener_when_its_unit_commits_on_postgresql")
    else {
        return;
    };
    let database = Database::connect(config(&server, None, 2)).expect("connects");
    let (sender, heard) = std::sync::mpsc::channel::<String>();
    let sender = std::sync::Mutex::new(sender);
    let _listening = database
        .listen(
            "permguard_test_hints",
            Box::new(move |payload| {
                let _ = sender.lock().expect("held").send(payload.to_owned());
            }),
            Box::new(|_| {}),
        )
        .expect("listening");
    let notify = |payload: &'static str| {
        database.write(|unit| {
            unit.execute("SELECT pg_notify('permguard_test_hints', $1)", &[&payload])
                .map(|_| ())
        })
    };
    // The listener needs a moment to be listening.
    let wait = std::time::Duration::from_secs(10);
    let deadline = std::time::Instant::now() + wait;
    loop {
        notify("ready").expect("notified");
        if let Ok(payload) = heard.recv_timeout(std::time::Duration::from_millis(200)) {
            assert_eq!(payload, "ready");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "never heard");
    }
    while heard.try_recv().is_ok() {}
    // Undone: not heard.
    let undone: Result<Result<(), String>, _> = database.transaction(|unit| {
        unit.execute("SELECT pg_notify('permguard_test_hints', 'undone')", &[])?;
        Err(permguard_postgres::Failure::Refused("undone".to_owned()))
    });
    assert!(matches!(undone, Ok(Err(_))));
    notify("kept").expect("notified");
    assert_eq!(heard.recv_timeout(wait).expect("heard"), "kept");
    assert!(
        heard
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
    );
}

/// A scope another holds is waited for within a bound, then refused naming the scope and the
/// process that holds it, never waited for without end: a holder gone without closing its
/// connection held every other instance for the kernel's timeout (iteration 05, WP-37.1).
#[test]
fn a_scope_held_past_the_bound_is_refused_naming_its_holder() {
    let Some(server) = server("a_scope_held_past_the_bound_is_refused_naming_its_holder") else {
        return;
    };
    let scratch = scratch(&server);
    let held = scratch.database.hold("busy").expect("the scope is free");
    let waiting = Database::connect(Config {
        scope_wait: Duration::from_secs(1),
        ..config(&server, Some(scratch.schema.clone()), 2)
    })
    .expect("another instance connects");
    let (sender, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let refused = waiting.hold("busy").map(drop);
        let _ = sender.send((refused, started.elapsed()));
    });
    let (refused, waited) = answer
        .recv_timeout(Duration::from_secs(20))
        .expect("a wait for a held scope ends within its bound");
    let Err(DbError::Unavailable(reason)) = refused else {
        panic!("a scope held past the bound is refused unavailable: {refused:?}");
    };
    assert!(reason.contains("`busy`"), "{reason}");
    assert!(reason.contains("server process"), "{reason}");
    assert!(waited < Duration::from_secs(10), "waited {waited:?}");
    drop(held);
    drop(
        scratch
            .database
            .hold("busy")
            .expect("let go, the scope is taken at once"),
    );
}

/// A scope's holder is kept alive by the server too: a holder whose host died lets the scope go
/// within half a minute, and so does a waiter (iteration 05, WP-37.1).
#[test]
fn a_scope_holder_is_kept_alive_by_the_server() {
    let Some(server) = server("a_scope_holder_is_kept_alive_by_the_server") else {
        return;
    };
    let scratch = scratch(&server);
    let held = scratch.database.hold("kept").expect("the scope is free");
    let setting = |name: &str| -> String {
        held.query(&format!("SHOW {name}"), &[])
            .expect("answered")
            .first()
            .map(|row| row.get::<_, String>(0))
            .expect("one row")
    };
    assert_eq!(setting("tcp_keepalives_idle"), "10");
    assert_eq!(setting("tcp_keepalives_interval"), "5");
    assert_eq!(setting("tcp_keepalives_count"), "3");
    assert_eq!(
        setting("lock_timeout"),
        "0",
        "the bound applies to the wait alone"
    );
    let version: i32 = setting("server_version_num").parse().expect("a number");
    if version >= 140_000 {
        assert_eq!(setting("client_connection_check_interval"), "5s");
    }
}

/// Every connection is kept alive by the server, a unit's as a scope's holder's: what a unit holds
/// when its host dies, a turn among it, is given back within half a minute and not once the
/// server's own keepalives notice, two hours later on Linux.
#[test]
fn a_unit_s_connection_is_kept_alive_by_the_server() {
    let Some(server) = server("a_unit_s_connection_is_kept_alive_by_the_server") else {
        return;
    };
    let scratch = scratch(&server);
    // One connection, no scope ever held on it.
    let database =
        Database::connect(config(&server, Some(scratch.schema.clone()), 1)).expect("connects");
    let (version, settings) = database
        .transaction::<_, ()>(|unit| {
            Ok((
                shown(unit, "server_version_num"),
                [
                    "tcp_keepalives_idle",
                    "tcp_keepalives_interval",
                    "tcp_keepalives_count",
                    "tcp_user_timeout",
                ]
                .map(|name| shown(unit, name)),
            ))
        })
        .expect("the database answered")
        .expect("read");
    assert_eq!(
        settings.map(|setting| setting.expect("shown")),
        ["10", "5", "3", "30000"]
    );
    // PostgreSQL 13 has no such setting.
    let version: i32 = version.expect("shown").parse().expect("a number");
    if version >= 140_000 {
        let checked = database
            .transaction::<_, ()>(|unit| Ok(shown(unit, "client_connection_check_interval")))
            .expect("the database answered")
            .expect("read")
            .expect("shown");
        assert_eq!(checked, "5s");
    }
}

/// A transaction's scope is waited for within the same bound, and its work's own statements
/// then wait as any statement does (iteration 05, WP-37.1).
#[test]
fn a_transaction_scope_held_past_the_bound_is_refused() {
    let Some(server) = server("a_transaction_scope_held_past_the_bound_is_refused") else {
        return;
    };
    let scratch = scratch(&server);
    let waiting = Database::connect(Config {
        scope_wait: Duration::from_secs(1),
        ..config(&server, Some(scratch.schema.clone()), 2)
    })
    .expect("another instance connects");
    let inside = Barrier::new(2);
    let refused = std::thread::scope(|scope| {
        scope.spawn(|| {
            scratch
                .database
                .under_scope::<(), ()>("long", |_| {
                    inside.wait();
                    std::thread::sleep(Duration::from_secs(3));
                    Ok(())
                })
                .expect("the database answered")
                .expect("held and released");
        });
        inside.wait();
        waiting.under_scope::<(), ()>("long", |_| Ok(()))
    });
    let Err(DbError::Unavailable(reason)) = refused else {
        panic!("a transaction's scope held past the bound is refused: {refused:?}");
    };
    assert!(reason.contains("`long`"), "{reason}");
    waiting
        .under_scope::<(), ()>("long", |unit| {
            let bound: String = unit
                .query_one("SHOW lock_timeout", &[])
                .map(|row| row.get(0))
                .map_err(Failure::Db)?;
            assert_eq!(
                bound, "0",
                "the work's statements are not bounded by the scope's wait"
            );
            Ok(())
        })
        .expect("the database answered")
        .expect("let go, the scope is taken");
}

/// What a unit of work answers to `SHOW <name>`.
fn shown(unit: &permguard_postgres::Unit, name: &str) -> Result<String, Failure<()>> {
    unit.query_one(&format!("SHOW {name}"), &[])
        .map(|row| row.get(0))
        .map_err(Failure::Db)
}

/// P12 (`req5-startup-and-lab-robustness.md`): a request's statement stuck behind a row lock
/// another session holds is cancelled at the request's bound, refused unavailable, never run
/// again, and its unit rolled back: what it wrote before the stuck statement is not kept.
#[test]
fn a_requests_statement_past_its_bound_is_refused_and_its_unit_rolled_back() {
    let Some(server) =
        server("a_requests_statement_past_its_bound_is_refused_and_its_unit_rolled_back")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    database
        .write(|unit| {
            unit.batch_execute(
                "CREATE TABLE counter (id integer PRIMARY KEY, value bigint NOT NULL);
                 INSERT INTO counter VALUES (1, 0);
                 CREATE TABLE marks (id integer PRIMARY KEY)",
            )
        })
        .expect("the tables");
    let locked = Barrier::new(2);
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let attempts = AtomicUsize::new(0);
    let (refused, waited) = std::thread::scope(|scope| {
        let holder = scope.spawn(|| {
            // Another session holds the row until it is told to let go.
            database
                .write(|unit| {
                    unit.query("SELECT value FROM counter WHERE id = 1 FOR UPDATE", &[])?;
                    locked.wait();
                    let _ = released
                        .lock()
                        .expect("one holder")
                        .recv_timeout(Duration::from_secs(20));
                    Ok(())
                })
                .expect("the holder commits");
        });
        locked.wait();
        let started = std::time::Instant::now();
        let refused = permguard_core::statement_bound::within(Duration::from_millis(500), || {
            database.write(|unit| {
                attempts.fetch_add(1, Ordering::SeqCst);
                unit.execute("INSERT INTO marks VALUES (1)", &[])?;
                unit.execute("UPDATE counter SET value = value + 1 WHERE id = 1", &[])
            })
        });
        let waited = started.elapsed();
        let _ = release.send(());
        holder.join().expect("the holder ends");
        (refused, waited)
    });
    let Err(DbError::Unavailable(reason)) = refused else {
        panic!("a statement past the request's bound is refused unavailable: {refused:?}");
    };
    assert!(reason.contains("limits.request_timeout"), "{reason}");
    assert!(reason.contains("57014"), "{reason}");
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "a cancelled statement is never run again"
    );
    assert!(
        waited >= Duration::from_millis(400) && waited < Duration::from_secs(10),
        "the statement waited its bound and no longer: {waited:?}"
    );
    let (marks, value): (i64, i64) = database
        .write(|unit| {
            Ok((
                unit.query_one("SELECT count(*) FROM marks", &[])?.get(0),
                unit.query_one("SELECT value FROM counter WHERE id = 1", &[])?
                    .get(0),
            ))
        })
        .expect("read");
    assert_eq!(
        (marks, value),
        (0, 0),
        "the unit was rolled back, its first write with it"
    );
}

/// P12: the bound is a request's and its units' alone. A unit outside a request, as background
/// work and a migration run, has none; a scope held across units, even by a request, has none; a
/// request's units, scoped or not, opened by `transaction` or by `begin`, carry it, and a scoped
/// one only after its scope was taken, its `lock_timeout` back at none.
#[test]
fn a_requests_bound_reaches_its_units_alone() {
    let Some(server) = server("a_requests_bound_reaches_its_units_alone") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let outside = database
        .transaction(|unit| shown(unit, "statement_timeout"))
        .expect("the database answered")
        .expect("read");
    assert_eq!(outside, "0", "work outside a request has no bound");
    let begun = database.begin().expect("a unit of work");
    assert_eq!(
        begun
            .query_one("SHOW statement_timeout", &[])
            .map(|row| row.get::<_, String>(0))
            .expect("read"),
        "0"
    );
    drop(begun);

    permguard_core::statement_bound::within(Duration::from_secs(30), || {
        let plain = database
            .transaction(|unit| shown(unit, "statement_timeout"))
            .expect("the database answered")
            .expect("read");
        assert_eq!(plain, "30s");
        let (statements, locks) = database
            .under_scope("bounded", |unit| {
                Ok((
                    shown(unit, "statement_timeout")?,
                    shown(unit, "lock_timeout")?,
                ))
            })
            .expect("the database answered")
            .expect("read");
        assert_eq!(
            (statements.as_str(), locks.as_str()),
            ("30s", "0"),
            "a scoped unit is bounded once its scope is held, its scope's wait reset"
        );
        let begun = database.begin().expect("a unit of work");
        assert_eq!(
            begun
                .query_one("SHOW statement_timeout", &[])
                .map(|row| row.get::<_, String>(0))
                .expect("read"),
            "30s",
            "the mutation engine's units carry it too"
        );
        drop(begun);
        let held = database.hold("kept").expect("the scope is free");
        assert_eq!(
            held.query("SHOW statement_timeout", &[])
                .expect("answered")
                .first()
                .map(|row| row.get::<_, String>(0))
                .expect("one row"),
            "0",
            "a scope's hold is no unit of work, and keeps no bound"
        );
    });
}

/// P12: a request's bound never shortens a scope's wait nor changes its refusal. A scope another
/// unit holds is still waited for `scope_wait`, past a request's shorter bound, and refused with
/// the scope's own words, not as a cancelled statement.
#[test]
fn a_scope_another_holds_is_refused_after_its_wait_under_a_shorter_request_bound() {
    let Some(server) =
        server("a_scope_another_holds_is_refused_after_its_wait_under_a_shorter_request_bound")
    else {
        return;
    };
    let scratch = scratch(&server);
    let waiting = Database::connect(Config {
        scope_wait: Duration::from_secs(1),
        ..config(&server, Some(scratch.schema.clone()), 2)
    })
    .expect("another instance connects");
    let inside = Barrier::new(2);
    let (refused, waited) = std::thread::scope(|scope| {
        scope.spawn(|| {
            scratch
                .database
                .under_scope::<(), ()>("long", |_| {
                    inside.wait();
                    std::thread::sleep(Duration::from_secs(3));
                    Ok(())
                })
                .expect("the database answered")
                .expect("held and released");
        });
        inside.wait();
        let started = std::time::Instant::now();
        let refused = permguard_core::statement_bound::within(Duration::from_millis(200), || {
            waiting.under_scope::<(), ()>("long", |_| Ok(()))
        });
        (refused, started.elapsed())
    });
    let Err(DbError::Unavailable(reason)) = refused else {
        panic!("a scope held past its wait is refused: {refused:?}");
    };
    assert!(
        reason.contains("the scope `long` stayed held for 1s"),
        "{reason}"
    );
    assert!(!reason.contains("request_timeout"), "{reason}");
    assert!(
        waited >= Duration::from_millis(900),
        "the scope was waited for its whole wait, not the request's bound: {waited:?}"
    );
}

/// The turns of the tests: a table that holds no row, and one of marks the units write and count.
fn turns(database: &Database) {
    database
        .write(|unit| {
            unit.batch_execute("CREATE TABLE turns (); CREATE TABLE marks (mark integer NOT NULL)")
        })
        .expect("the tables");
}

const BESIDE: Turn = Turn::side_by_side("turns");
const ALONE: Turn = Turn::alone("turns");

/// How many sessions wait for their turn.
fn waiting(database: &Database) -> i64 {
    database
        .write(|unit| {
            Ok(unit
                .query_one(
                    "SELECT count(*) FROM pg_locks
                     WHERE relation = 'turns'::regclass AND NOT granted",
                    &[],
                )?
                .get(0))
        })
        .expect("the locks read")
}

fn until_waiting(database: &Database, many: i64) {
    let started = std::time::Instant::now();
    while waiting(database) < many {
        assert!(started.elapsed() < Duration::from_secs(60), "none waits");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// D-047: a unit alone reads after its wait, so what the unit it waited for committed is in its
/// snapshot and it is not run again. Units side by side run together, and one asked after the
/// unit alone runs after it, and reads what it wrote.
#[test]
fn a_unit_in_its_turn_reads_what_it_waited_for_and_is_not_passed_over() {
    let Some(server) = server("a_unit_in_its_turn_reads_what_it_waited_for_and_is_not_passed_over")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    turns(database);
    let counted = |turn: Turn, runs: &AtomicUsize| {
        database
            .transaction_in_turn::<i64, ()>(turn, |unit| {
                runs.fetch_add(1, Ordering::SeqCst);
                let read: i64 = unit.query_one("SELECT count(*) FROM marks", &[])?.get(0);
                unit.execute("INSERT INTO marks VALUES ($1)", &[&(read as i32)])?;
                Ok(read)
            })
            .expect("the database answered")
            .expect("counted")
    };
    let (alone, after) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let held = database.begin_in_turn(BESIDE).expect("a turn");
    drop(database.begin_in_turn(BESIDE).expect("another beside it"));
    std::thread::scope(|scope| {
        let change = scope.spawn(|| counted(ALONE, &alone));
        until_waiting(database, 1);
        let later = scope.spawn(|| counted(BESIDE, &after));
        until_waiting(database, 2);
        held.execute("INSERT INTO marks VALUES (-1)", &[])
            .expect("written");
        held.commit().expect("committed");
        drop(held);
        assert_eq!(change.join().expect("ended"), 1, "what it waited for");
        assert_eq!(later.join().expect("ended"), 2, "and what came before it");
    });
    assert_eq!(
        (alone.into_inner(), after.into_inner()),
        (1, 1),
        "neither was run again"
    );
}

/// D-047: a turn is given back by whatever ends its unit: a refusal, and a session the server
/// ended, with nothing to clean.
#[test]
fn a_turn_is_given_back_when_its_unit_ends_however_it_ends() {
    let Some(server) = server("a_turn_is_given_back_when_its_unit_ends_however_it_ends") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    turns(database);
    let refused =
        database.transaction_in_turn::<(), &str>(ALONE, |_| Err(Failure::Refused("not this time")));
    assert_eq!(
        refused.expect("the database answered"),
        Err("not this time")
    );
    let held = database.begin_in_turn(ALONE).expect("given back");
    let session: i32 = held
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("read")
        .get(0);
    std::thread::scope(|scope| {
        let next = scope.spawn(|| database.begin_in_turn(ALONE).map(drop));
        until_waiting(database, 1);
        database
            .write(|unit| unit.execute("SELECT pg_terminate_backend($1)", &[&session]))
            .expect("the session is ended");
        next.join().expect("ended").expect("the next turn");
    });
}

/// A turn is not kept by a request that stopped: its unit, asking nothing for the whole of the
/// request's bound, is ended by the server, and who waits gets the turn. Only such a unit is: one in
/// a turn and of no request, and a request's in no turn, may ask nothing for as long as they need.
#[test]
fn a_turn_a_stopped_request_holds_is_given_back_at_its_bound() {
    let Some(server) = server("a_turn_a_stopped_request_holds_is_given_back_at_its_bound") else {
        return;
    };
    const BOUND: Duration = Duration::from_secs(2);
    let scratch = scratch(&server);
    let database = &scratch.database;
    turns(database);
    let idle = |unit: &permguard_postgres::Unit| {
        shown(unit, "idle_in_transaction_session_timeout").expect("shown")
    };
    let outside = database.begin_in_turn(BESIDE).expect("a turn");
    assert_eq!(idle(&outside), "0", "no request's");
    drop(outside);
    let held = permguard_core::statement_bound::within(BOUND, || {
        let unit = database.begin().expect("a unit of work");
        assert_eq!(idle(&unit), "0", "in no turn");
        drop(unit);
        database.begin_in_turn(ALONE).expect("a turn")
    });
    assert_eq!(idle(&held), "2s");
    held.execute("INSERT INTO marks VALUES (1)", &[])
        .expect("written");
    let started = std::time::Instant::now();
    let next = database
        .transaction_in_turn::<i64, ()>(ALONE, |unit| {
            Ok(unit.query_one("SELECT count(*) FROM marks", &[])?.get(0))
        })
        .expect("the turn is given")
        .expect("counted");
    assert!(started.elapsed() < BOUND * 5, "{:?}", started.elapsed());
    assert_eq!(next, 0, "nothing of the stopped unit is kept");
    held.execute("INSERT INTO marks VALUES (2)", &[])
        .expect_err("its connection was ended");
    held.commit().expect_err("and it commits nothing");
}

/// D-047: a turn is waited for as a scope is, and for half of a request's bound at most, so the
/// refusal is the turn's and comes before the request ends; the work is not run, and is not tried
/// again. Once it is given, the work's own statements wait as any statement does, within the
/// request's bound.
#[test]
fn a_turn_not_given_in_time_is_refused_and_bounds_nothing_after_it() {
    let Some(server) = server("a_turn_not_given_in_time_is_refused_and_bounds_nothing_after_it")
    else {
        return;
    };
    let scratch = scratch(&server);
    turns(&scratch.database);
    let waiting = Database::connect(Config {
        scope_wait: Duration::from_secs(1),
        ..config(&server, Some(scratch.schema.clone()), 2)
    })
    .expect("another instance connects");
    let ran = AtomicUsize::new(0);
    let asked = |bound: Option<Duration>| {
        let asked = || {
            waiting.transaction_in_turn::<_, ()>(ALONE, |unit| {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok((
                    shown(unit, "statement_timeout")?,
                    shown(unit, "lock_timeout")?,
                ))
            })
        };
        let started = std::time::Instant::now();
        let answer = match bound {
            Some(bound) => permguard_core::statement_bound::within(bound, asked),
            None => asked(),
        };
        (answer, started.elapsed())
    };
    let held = scratch.database.begin_in_turn(BESIDE).expect("a turn");
    for (bound, wait) in [
        (None, Duration::from_secs(1)),
        (Some(Duration::from_secs(1)), Duration::from_millis(500)),
        (Some(Duration::from_secs(30)), Duration::from_secs(1)),
    ] {
        let (refused, took) = asked(bound);
        let Err(DbError::NoTurn { turn, waited }) = refused else {
            panic!("no turn, no answer: {refused:?}");
        };
        assert_eq!((turn, waited), (ALONE, wait));
        assert!(
            took >= wait && took < wait + Duration::from_secs(10),
            "{took:?}"
        );
    }
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the work is not run");
    drop(held);
    let (given, _) = asked(Some(Duration::from_secs(30)));
    assert_eq!(
        given.expect("the database answered"),
        Ok(("30s".to_owned(), "0".to_owned()))
    );
}

/// D-048: work in a turn is part of the unit it is called inside when that unit holds the same
/// turn, and ends with it; inside a unit that holds another turn, or none, it is refused and not
/// run: that unit has read already, and would do beside the others what is done in its turn.
#[test]
fn work_in_a_turn_joins_the_unit_that_holds_it_and_no_other() {
    let Some(server) = server("work_in_a_turn_joins_the_unit_that_holds_it_and_no_other") else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    turns(database);
    let marks = || -> i64 {
        database
            .write(|unit| Ok(unit.query_one("SELECT count(*) FROM marks", &[])?.get(0)))
            .expect("counted")
    };
    let mark = |turn: Turn| {
        database
            .transaction_in_turn::<(), ()>(turn, |unit| {
                unit.execute("INSERT INTO marks VALUES (1)", &[])?;
                Ok(())
            })
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    for turn in [BESIDE, ALONE] {
        let other = if turn == ALONE { BESIDE } else { ALONE };
        let inside = |turn: Turn, within: Option<Turn>, kept: bool| {
            let answer = std::sync::Mutex::new(Ok(()));
            let work = |_: &permguard_postgres::Unit| {
                *answer.lock().expect("lock") = mark(turn);
                if kept {
                    Ok(())
                } else {
                    Err(Failure::Refused("the unit keeps nothing"))
                }
            };
            let ended = match within {
                Some(held) => database.transaction_in_turn(held, work),
                None => database.transaction(work),
            };
            assert_eq!(ended.expect("the database answered").is_ok(), kept);
            answer.into_inner().expect("lock")
        };
        let before = marks();
        inside(turn, Some(turn), false).expect("part of the unit");
        assert_eq!(marks(), before, "it ends with the unit: {turn:?}");
        inside(turn, Some(turn), true).expect("part of the unit");
        assert_eq!(marks(), before + 1, "{turn:?}");
        for within in [Some(other), None] {
            let refused = inside(turn, within, true).expect_err("another unit's");
            assert!(
                refused.contains("not taken inside a unit"),
                "{turn:?} in {within:?}: {refused}"
            );
        }
        assert_eq!(marks(), before + 1, "nothing was run: {turn:?}");
    }
}

/// D-048: units side by side are `READ COMMITTED`: the one that waited for a lock reads, in its
/// next statement, what the unit it waited for committed, and neither is run again though each
/// wrote what the other read. A unit alone is `SERIALIZABLE`.
#[test]
fn units_side_by_side_read_what_a_lock_waited_for_and_are_not_run_again() {
    let Some(server) =
        server("units_side_by_side_read_what_a_lock_waited_for_and_are_not_run_again")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    turns(database);
    for (turn, isolation) in [(BESIDE, "read committed"), (ALONE, "serializable")] {
        let said = database
            .transaction_in_turn::<_, ()>(turn, |unit| shown(unit, "transaction_isolation"))
            .expect("the database answered");
        assert_eq!(said, Ok(isolation.to_owned()), "{turn:?}");
    }

    let (units, runs) = (8, AtomicUsize::new(0));
    let start = Barrier::new(units);
    let mut read: Vec<i64> = std::thread::scope(|scope| {
        let units: Vec<_> = (0..units)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    database
                        .transaction_in_turn::<i64, ()>(BESIDE, |unit| {
                            runs.fetch_add(1, Ordering::SeqCst);
                            unit.query_one("SELECT count(*) FROM marks", &[])?;
                            unit.execute("SELECT pg_advisory_xact_lock(48)", &[])?;
                            let read: i64 =
                                unit.query_one("SELECT count(*) FROM marks", &[])?.get(0);
                            unit.execute("INSERT INTO marks VALUES ($1)", &[&(read as i32)])?;
                            Ok(read)
                        })
                        .expect("the database answered")
                        .expect("counted")
                })
            })
            .collect();
        units
            .into_iter()
            .map(|unit| unit.join().expect("ended"))
            .collect()
    });
    read.sort_unstable();
    assert_eq!(read, (0..units as i64).collect::<Vec<_>>(), "one by one");
    assert_eq!(runs.into_inner(), units, "none was run again");
}
