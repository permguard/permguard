// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Several instances on one database: each its own pool of connections, as each process has, all on
//! one schema, adding to and changing one space's memberships together.
//!
//! The tests need a server, as `permguard_host_postgres::testing` says, and are skipped without one.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Barrier;

use permguard_host::membership::MembershipError;
use permguard_host::membership::store::{Doc, MemberStore};
use permguard_host_postgres::testing::{Scratch, Server, config, scratch_for, server};
use permguard_membership_postgres::SCHEMA;
use permguard_membership_postgres::members::PostgresMembers;
use permguard_postgres::database::Database;

const INSTANCES: usize = 6;
const ROUNDS: u64 = 4;

/// One store an instance, each over a pool of its own on `schema`.
fn instances<S>(server: &Server, schema: &str, store: impl Fn(Database) -> S) -> Vec<S> {
    (0..INSTANCES)
        .map(|_| {
            store(
                Database::connect(config(server, Some(schema.to_owned()), 2))
                    .expect("an instance connects"),
            )
        })
        .collect()
}

/// What every instance answered `call`, all released at once.
fn together<S: Sync, T: Send>(stores: &[S], call: impl Fn(usize, &S) -> T + Sync) -> Vec<T> {
    let barrier = Barrier::new(stores.len());
    std::thread::scope(|scope| {
        let running: Vec<_> = stores
            .iter()
            .enumerate()
            .map(|(instance, store)| {
                let (barrier, call) = (&barrier, &call);
                scope.spawn(move || {
                    barrier.wait();
                    call(instance, store)
                })
            })
            .collect();
        running
            .into_iter()
            .map(|instance| instance.join().expect("an instance finished"))
            .collect()
    })
}

/// A schema of the test's own at this build's tables.
fn scratch(server: &Server) -> Scratch {
    scratch_for(server, 8, &[SCHEMA])
}

#[test]
fn instances_that_add_one_membership_entry_together_add_it_once_on_postgresql() {
    let test = "instances_that_add_one_membership_entry_together_add_it_once_on_postgresql";
    let Some(server) = server(test) else {
        return;
    };
    let scratch = scratch(&server);
    let members = instances(&server, &scratch.schema, |database| {
        PostgresMembers::new(database, permguard_host::membership::sides::testing::SPACE)
    });
    for seq in 1..=ROUNDS {
        // A CBOR unsigned integer below 24 is its own byte: each instance adds another entry.
        let added = together(&members, |instance, store| {
            store.append(seq, &[instance as u8])
        });
        for answer in &added {
            assert!(
                matches!(answer, Ok(()) | Err(MembershipError::Conflict { .. })),
                "an instance was answered {answer:?}"
            );
        }
        assert_eq!(added.iter().filter(|answer| answer.is_ok()).count(), 1);
        assert_eq!(members[0].entries().expect("reads").len() as u64, seq);
    }
}

#[test]
fn instances_that_change_one_document_together_lose_no_change_on_postgresql() {
    let Some(server) =
        server("instances_that_change_one_document_together_lose_no_change_on_postgresql")
    else {
        return;
    };
    let scratch = scratch(&server);
    let members = instances(&server, &scratch.schema, |database| {
        PostgresMembers::new(database, permguard_host::membership::sides::testing::SPACE)
    });
    const EACH: u64 = 10;
    let membership = [7u8; 16];
    let doc = Doc::Progress {
        membership: &membership,
        task: "events.ship",
    };
    together(&members, |_, store| {
        for _ in 0..EACH {
            store
                .change(&doc, &mut |held| {
                    let count = held.map_or(0, |bytes| {
                        u64::from_be_bytes(bytes.try_into().expect("eight bytes"))
                    });
                    Ok(Some((count + 1).to_be_bytes().to_vec()))
                })
                .expect("changed");
        }
    });
    assert_eq!(
        members[0].doc(&doc).expect("reads"),
        Some((INSTANCES as u64 * EACH).to_be_bytes().to_vec()),
        "every change was given what the one before it kept, on whatever instance"
    );
}

/// A change of a document made alone while an operation holds another change of it, not yet
/// committed, is asked again on what the operation kept: the first time stays.
#[test]
fn a_change_alone_sees_the_one_an_operation_made_on_postgresql() {
    let Some(server) = server("a_change_alone_sees_the_one_an_operation_made_on_postgresql") else {
        return;
    };
    let scratch = scratch(&server);
    let databases = instances(&server, &scratch.schema, |database| database);
    let membership = [7u8; 16];
    let doc = Doc::Verification {
        membership: &membership,
    };
    // What every caller does: the first time asked stays, and every one is answered it.
    let schedule = |store: &PostgresMembers, now: u64| {
        let mut scheduled = now;
        store
            .change(&doc, &mut |held| match held {
                Some(first) => {
                    scheduled = u64::from_be_bytes(first.try_into().expect("eight bytes"));
                    Ok(None)
                }
                None => {
                    scheduled = now;
                    Ok(Some(now.to_be_bytes().to_vec()))
                }
            })
            .expect("changed");
        scheduled
    };
    let inside = &databases[0];
    let unit = inside.begin().expect("a unit of work");
    let first = {
        let _entered = inside.enter(&unit);
        schedule(
            &PostgresMembers::new(
                inside.clone(),
                permguard_host::membership::sides::testing::SPACE,
            ),
            100,
        )
    };
    assert_eq!(first, 100);
    let alone = PostgresMembers::new(
        databases[1].clone(),
        permguard_host::membership::sides::testing::SPACE,
    );
    let second = std::thread::scope(|scope| {
        let asked = scope.spawn(|| schedule(&alone, 200));
        // Long enough for the change made alone to reach the row the operation holds.
        std::thread::sleep(std::time::Duration::from_millis(300));
        unit.commit().expect("the operation is committed");
        asked.join().expect("the change alone finished")
    });
    assert_eq!(second, 100, "every one is answered the first time");
    assert_eq!(
        alone.doc(&doc).expect("reads"),
        Some(100u64.to_be_bytes().to_vec())
    );
}
