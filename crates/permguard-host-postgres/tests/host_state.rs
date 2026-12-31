// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's shared state on PostgreSQL (`req1-iam-community.md` Instances, Configuration and
//! runtime state, Platform Plane, Restore and clone, One semantics on both backends): the space
//! registry and the platform record, written under the Host's lease, and each space's
//! `security_seq`, a row raised in the transaction of every security mutation.
//!
//! The tests need a server, as `foundations.rs` says, and are skipped without one.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Barrier;
use std::time::Duration;

use permguard_core::identifier::PermguardId;
use permguard_core::platform::{PlatformPlaneConfig, PlatformRecord};
use permguard_core::security::SecuritySeq;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Engine, Failure};
use permguard_host::platform::PlatformStore;
use permguard_host::restore::{Awaiting, Marker, Mode, RestoreStore};
use permguard_host::spaces::{self, Mismatch, OpenError, SpaceStore};
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::host_state::{
    HOST_LEASE, SharedPlatform, SharedRestore, SharedSpaces,
};
use permguard_host_postgres::testing::{engine, scratch, server};
use permguard_postgres::{Database, lease};

const PLANES: &str = "permguard://acme.com/global/eu-west-1/platform";

fn id(path: &str) -> PermguardId {
    PermguardId::parse(&format!("{PLANES}/{path}")).expect("an identifier")
}

fn opened(store: &dyn SpaceStore, planes: &[&str]) -> Result<spaces::Reconciled, OpenError> {
    let configured: Vec<_> = planes.iter().map(|plane| id(plane)).collect();
    spaces::open(store, &configured, 1_797_096_425_000)
}

/// SEC-018: every instance of a shared Host reads one registry, so it serves one state per Plane:
/// the plane ids the first instance minted are every other's; an instance adds a space only while
/// it holds the Host's lease; a space removed is refused on every instance.
#[test]
fn sec_018_every_instance_of_a_shared_host_reads_one_space_registry() {
    let Some(server) = server("sec_018_every_instance_of_a_shared_host_reads_one_space_registry")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;

    let first = SharedSpaces::new(Database::clone(database), "instance-a");
    let held = opened(&first, &["control-plane/billing", "authority-plane"]).expect("opened");
    assert_eq!(held.added.len(), 2, "the first start registers every space");

    // While the first instance holds the lease, another reads the same plane ids, and is refused
    // a space the registry does not hold.
    let second = SharedSpaces::new(Database::clone(database), "instance-b");
    let same = opened(&second, &["control-plane/billing", "authority-plane"]).expect("opened");
    assert!(same.added.is_empty());
    assert_eq!(same.spaces, held.spaces, "one registry for every instance");
    drop(second);
    let third = SharedSpaces::new(Database::clone(database), "instance-c");
    let refused = opened(
        &third,
        &[
            "control-plane/billing",
            "authority-plane",
            "data-plane/dp-01",
        ],
    )
    .expect_err("refused");
    assert!(
        matches!(refused, OpenError::Mismatch(Mismatch::AddedWithoutLease(_))),
        "{refused}"
    );
    assert!(
        refused.to_string().starts_with("spaces_mismatch"),
        "{refused}"
    );
    drop(third);

    // Once the holder lets the lease go, another instance adds a space, and keeps the others.
    drop(first);
    let fourth = SharedSpaces::new(Database::clone(database), "instance-d");
    let grown = opened(
        &fourth,
        &[
            "control-plane/billing",
            "authority-plane",
            "data-plane/dp-01",
        ],
    )
    .expect("opened");
    assert_eq!(grown.added.len(), 1);
    for space in held.spaces.iter() {
        assert_eq!(grown.spaces.get(space.plane_id()), Some(space));
    }
    drop(fourth);

    // A space the registry holds and the configuration no longer names is refused, lease or not.
    let fifth = SharedSpaces::new(Database::clone(database), "instance-e");
    let removed = opened(&fifth, &["control-plane/billing"]).expect_err("refused");
    assert!(
        matches!(removed, OpenError::Mismatch(Mismatch::Removed(_))),
        "{removed}"
    );
    assert_eq!(
        SharedSpaces::read(database).expect("read"),
        grown.spaces,
        "the registry, a row a space, is the one every instance reads"
    );
}

/// A write to the registry checks the Host's lease in its own transaction: an instance that lost
/// it writes nothing.
#[test]
fn a_registry_write_by_an_instance_that_lost_the_lease_writes_nothing() {
    let Some(server) = server("a_registry_write_by_an_instance_that_lost_the_lease_writes_nothing")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let store = SharedSpaces::new(Database::clone(database), "instance-a");
    assert_eq!(store.lease(), spaces::Lease::Held);
    let registry = permguard_host::spaces::Spaces::default()
        .reconcile(&[id("control-plane/billing")], spaces::Lease::Held, || {
            Some(PlaneId::from_bytes([7; 16]))
        })
        .expect("reconciled")
        .spaces;
    // The holding is taken over: as if it expired and another instance took it.
    database
        .write(|unit| {
            unit.execute(
                "UPDATE permguard_leases SET holder = 'instance-b', generation = generation + 1
                 WHERE name = $1",
                &[&HOST_LEASE],
            )
        })
        .expect("taken over");
    let refused = store.store(&registry).expect_err("refused");
    assert!(refused.contains("lease"), "{refused}");
    assert!(
        SharedSpaces::read(database).expect("read").is_empty(),
        "nothing written"
    );
}

fn published(audit: &str, history: &str) -> PlatformRecord {
    let text = format!(
        "credential:
  cert: /etc/permguard/credentials/platform-plane.pem
  key: /etc/permguard/credentials/platform-plane.key
authority:
  identifier: {PLANES}/authority-plane
  url: https://ap.acme.com:8443
audit:
  identifier: {PLANES}/{audit}
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history: {history}
inventory:
  identifier: {PLANES}/inventory-plane/default
  peer: https://inventory.acme.internal:5445
  url: https://inventory.acme.com:10443
"
    );
    let section: permguard_core::Value = serde_norway::from_str(&text).expect("YAML");
    let config = PlatformPlaneConfig::parse(&section).expect("a platformPlane section");
    permguard_host::platform::document::publish(
        &config,
        &id("platform-plane"),
        permguard_core::platform::development_infrastructure(),
    )
    .expect("published")
}

/// The platform record of a shared Host is one row every instance reads, replaced whole under the
/// Host's lease; while another instance holds the lease, a write waits, then is refused.
#[test]
fn the_platform_record_is_a_row_of_the_shared_state_written_under_the_hosts_lease() {
    let Some(server) =
        server("the_platform_record_is_a_row_of_the_shared_state_written_under_the_hosts_lease")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let one = SharedPlatform::new(Database::clone(database), "instance-a");
    let other = SharedPlatform::new(Database::clone(database), "instance-b");
    assert_eq!(other.load().expect("read"), None, "none before the first");

    let first = published("audit-plane/default", "[]");
    one.store(&first).expect("written");
    assert_eq!(other.load().expect("read"), Some(first.clone()));
    let succeeded = published(
        "audit-plane/2027",
        &format!(
            "[{{ identifier: \"{PLANES}/audit-plane/default\", url: \"https://audit.acme.com:9443\" }}]"
        ),
    );
    other.store(&succeeded).expect("written");
    assert_eq!(
        one.load().expect("read"),
        Some(succeeded.clone()),
        "replaced whole"
    );

    // Another instance holds the lease for longer than a write waits: the write is refused and
    // the row keeps what it held.
    let holding = lease::acquire(database, HOST_LEASE, "instance-c", Duration::from_secs(600))
        .expect("asked")
        .expect("taken");
    let refused = one.store(&first).expect_err("refused");
    assert!(refused.contains("lease"), "{refused}");
    assert_eq!(other.load().expect("read"), Some(succeeded));
    lease::release(database, &holding).expect("released");
    one.store(&first).expect("written once the lease is free");
    assert_eq!(other.load().expect("read"), Some(first));
}

/// Restore and clone, One semantics on both backends: the restore marker of a shared Host is a
/// row of its shared state, read by every instance and written under the Host's lease: a `dr`'s
/// marker with the spaces it leaves awaiting `restore reconcile` reads back whole, and a write while
/// another instance holds the lease is refused and changes nothing.
#[test]
fn the_restore_marker_is_a_row_of_the_shared_state_written_under_the_hosts_lease() {
    let Some(server) =
        server("the_restore_marker_is_a_row_of_the_shared_state_written_under_the_hosts_lease")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let one = SharedRestore::new(Database::clone(database), "instance-a");
    let other = SharedRestore::new(Database::clone(database), "instance-b");
    assert_eq!(other.load().expect("read"), None, "never restored");
    let marker = |mode: Mode, generation: u64| Marker {
        mode,
        at: 1_800_000_000,
        generation,
        previous_boot_id: [7; 16],
        plan_id: [8; 16],
        awaiting: if mode == Mode::Dr {
            vec![Awaiting {
                plane_id: PlaneId::from_bytes([2; 16]),
                last: SecuritySeq::new(0, 41),
                trails: None,
            }]
        } else {
            Vec::new()
        },
        settled: Vec::new(),
        plans: Vec::new(),
        audit_plane: None,
    };
    let dr = marker(Mode::Dr, 3);
    one.store(&dr).expect("written");
    let read = other.load().expect("read").expect("a marker");
    assert_eq!(read, dr, "read back whole");
    assert!(read.awaits(PlaneId::from_bytes([2; 16])));

    let holding = lease::acquire(database, HOST_LEASE, "instance-c", Duration::from_secs(600))
        .expect("asked")
        .expect("taken");
    let refused = one.store(&marker(Mode::Forensic, 4)).expect_err("refused");
    assert!(refused.contains("lease"), "{refused}");
    assert_eq!(other.load().expect("read"), Some(dr));
    lease::release(database, &holding).expect("released");
    let forensic = marker(Mode::Forensic, 4);
    one.store(&forensic)
        .expect("written once the lease is free");
    assert_eq!(
        other.load().expect("read"),
        Some(forensic),
        "replaced whole"
    );
}

fn begin() -> Begin {
    Begin {
        domain: "authority.identities",
        operation: "identities.write",
        action: "authority.identities.recorded",
        initiator: Initiator::System("test".to_owned()),
        request: None,
        target: None,
    }
}

/// Runs one mutation that takes `space`'s next number twice, and refuses after it when `refuse`.
fn numbered(
    engine: &dyn Engine,
    space: PlaneId,
    refuse: bool,
) -> Result<SecuritySeq, permguard_host::operations::mutation::MutationError<String>> {
    let mut taken = None;
    engine
        .run(begin(), |applying: &Applying<'_>| {
            let number = engine
                .security_seq(applying, &space)
                .map_err(Failure::Refused)?
                .expect("the shared backend keeps a counter");
            let again = engine
                .security_seq(applying, &space)
                .map_err(Failure::Refused)?
                .expect("a counter");
            assert_eq!(number, again, "one mutation, one number");
            taken = Some(number);
            if refuse {
                return Err(Failure::Refused("refused after taking a number".to_owned()));
            }
            Ok::<_, Failure<String>>(Applied {
                revision: 1,
                target: None,
                value: (),
            })
        })
        .map(|_| taken.expect("taken"))
}

/// SEC-027 and SEC-042 (Restore and clone, "the counter continues from it"): `restore reconcile`
/// raises a space's row to the watermark it proved, in its operation, never lowering it, and a
/// refused operation raises nothing; the next mutation takes the number after the watermark.
#[test]
fn sec_027_reconcile_continues_the_counter_from_its_watermark_on_postgresql() {
    let Some(server) =
        server("sec_027_reconcile_continues_the_counter_from_its_watermark_on_postgresql")
    else {
        return;
    };
    let scratch = scratch(&server);
    let held = engine(Database::clone(&scratch.database));
    let engine: &dyn Engine = &held;
    let space = PlaneId::from_bytes([3; 16]);
    let watermark = SecuritySeq::new(0, 7).expect("a place");
    let raise = |to: SecuritySeq, refuse: bool| {
        engine.run(begin(), |applying: &Applying<'_>| {
            engine
                .continue_security_seq(applying, &space, to)
                .map_err(Failure::Refused)?;
            if refuse {
                return Err(Failure::Refused("refused after raising".to_owned()));
            }
            Ok::<_, Failure<String>>(Applied {
                revision: 1,
                target: None,
                value: (),
            })
        })
    };
    raise(watermark, true).expect_err("refused");
    assert_eq!(
        numbered(engine, space, false).expect("applied"),
        SecuritySeq::FIRST,
        "a refused reconcile raised nothing"
    );
    raise(watermark, false).expect("raised");
    raise(SecuritySeq::new(0, 3).expect("a place"), false).expect("never lowered");
    assert_eq!(
        numbered(engine, space, false).expect("applied"),
        SecuritySeq::new(0, 8).expect("a place"),
        "the next mutation follows the watermark"
    );
}

/// SEC-042, the counter: each space's `security_seq` is a row raised in the mutation's own
/// transaction, never a database sequence, so a mutation rolled back takes no number; the numbers
/// of one space follow each other with no gap and no repeat across instances running at once, and
/// each space counts on its own.
#[test]
fn sec_042_each_spaces_security_seq_is_a_row_raised_in_the_mutations_transaction() {
    let Some(server) =
        server("sec_042_each_spaces_security_seq_is_a_row_raised_in_the_mutations_transaction")
    else {
        return;
    };
    let scratch = scratch(&server);
    let database = &scratch.database;
    let first = engine(Database::clone(database));
    let space = PlaneId::from_bytes([1; 16]);
    let other = PlaneId::from_bytes([2; 16]);

    assert_eq!(
        numbered(&first, space, false).expect("applied"),
        SecuritySeq::FIRST
    );
    numbered(&first, space, true).expect_err("refused");
    assert_eq!(
        numbered(&first, space, false).expect("applied"),
        SecuritySeq::new(0, 2).expect("a place"),
        "the refused mutation took no number"
    );
    assert_eq!(
        numbered(&first, other, false).expect("applied"),
        SecuritySeq::FIRST,
        "each space counts on its own"
    );

    // Instances that number together, each with its own engine, take every number once.
    const INSTANCES: usize = 6;
    let barrier = Barrier::new(INSTANCES);
    let mut taken: Vec<u64> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..INSTANCES)
            .map(|_| {
                let database = Database::clone(database);
                let barrier = &barrier;
                scope.spawn(move || {
                    let engine = engine(database);
                    barrier.wait();
                    numbered(&engine, space, false).expect("applied").number()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("joined"))
            .collect()
    });
    taken.sort_unstable();
    assert_eq!(taken, (3..3 + INSTANCES as u64).collect::<Vec<_>>());

    let sequences: i64 = database
        .write(|unit| {
            Ok(unit
                .query_one(
                    "SELECT count(*) FROM information_schema.columns
                     WHERE table_schema = current_schema()
                       AND table_name = 'permguard_security_seq'
                       AND (column_default IS NOT NULL OR is_identity = 'YES')",
                    &[],
                )?
                .get(0))
        })
        .expect("read");
    assert_eq!(
        sequences, 0,
        "no database sequence numbers a mutation: the row is raised"
    );
}
