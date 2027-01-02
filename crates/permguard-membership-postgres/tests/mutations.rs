// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships changed inside the mutation engine on PostgreSQL: what the file engine's callers
//! are promised of them, kept by one transaction, across the instances of a Host.
//!
//! The tests need a server, as `permguard_host_postgres::testing` says, and are skipped without one.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Barrier;

use permguard_host::membership::contracts::DECISIONS_SHIP;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{
    Applied, Begin, Failure, MutationError, run_checked_on,
};
use permguard_host_postgres::mutations::PostgresMutations;
use permguard_host_postgres::testing::{Scratch, Server, engine_recording, scratch_for, server};
use permguard_membership_postgres::SCHEMA;
use permguard_postgres::Database;

/// A schema of the test's own at this build's tables.
fn scratch(server: &Server) -> Scratch {
    scratch_for(server, 8, &[SCHEMA])
}

/// The mutation engine of a test, which records the memberships' actions too.
fn engine(database: Database) -> PostgresMutations {
    engine_recording(database, permguard_host::membership::actions::ACTIONS)
}

fn count(database: &Database, query: &str) -> i64 {
    database
        .write(|unit| Ok(unit.query_one(query, &[])?.get(0)))
        .expect("read")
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
    let engine = engine(Database::clone(database));
    let store = Store::open_in(
        std::sync::Arc::new(
            permguard_membership_postgres::members::PostgresMembers::new(
                Database::clone(database),
                permguard_host::membership::sides::testing::SPACE,
            ),
        ),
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
    let engine = engine(Database::clone(database));
    let instance = || {
        Store::open_in(
            std::sync::Arc::new(
                permguard_membership_postgres::members::PostgresMembers::new(
                    Database::clone(database),
                    permguard_host::membership::sides::testing::SPACE,
                ),
            ),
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
    let engine = std::sync::Arc::new(engine(Database::clone(database)));
    // The instance that resets waits for a change under way as a reset does, for the product's
    // bound: how long that change takes to commit is the database's, which under load is more
    // than a short bound. The other instance's reset is refused within a short one of its own.
    let instance = |fence_wait: std::time::Duration| {
        Store::open_in(
            std::sync::Arc::new(
                permguard_membership_postgres::members::PostgresMembers::new(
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
        instance(permguard_membership_postgres::members::FENCE_WAIT),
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
                &format!(
                    "SELECT pg_terminate_backend(pid) FROM pg_locks
                     WHERE locktype = 'advisory' AND mode = 'ExclusiveLock' AND granted
                       AND ((classid::bigint << 32) | objid::bigint) = {}",
                    permguard_postgres::database::scope_key("$1")
                ),
                &[&permguard_membership_postgres::members::fence_scope(
                    permguard_host::membership::sides::testing::SPACE,
                )],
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
