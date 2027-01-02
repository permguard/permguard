// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's store contracts kept on PostgreSQL: each passes the conformance suite its file
//! backend passes, every change of an operation inside a transaction of the mutation engine.
//!
//! The tests need a server, as `foundations.rs` says, and are skipped without one.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_host_postgres::audit::PostgresTrails;
use permguard_host_postgres::bootstrap::PostgresBootstrap;
use permguard_host_postgres::held::PostgresHeld;
use permguard_host_postgres::holds::PostgresHolds;
use permguard_host_postgres::identity::PostgresIdentity;
use permguard_host_postgres::replay::PostgresReplay;
use permguard_host_postgres::ring::PostgresRing;
use permguard_host_postgres::slots::PostgresSlots;
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres::witnesses::{PostgresVersionWitnesses, PostgresWitnesses};

#[test]
fn the_holds_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_holds_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::holds::suite::run(&|| Arc::new(PostgresHolds::new(cases.next())), &|work| {
        cases.operate(permguard_host::holds::DOMAIN, work)
    });
}

#[test]
fn the_bootstrap_commitment_keeps_its_contract_on_postgresql() {
    let Some(server) = server("the_bootstrap_commitment_keeps_its_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::authz::store::suite::run(
        &|| Arc::new(PostgresBootstrap::new(cases.next())),
        &|work| cases.operate("authz.bootstrap", work),
    );
}

#[test]
fn the_witnesses_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_witnesses_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::secrets::suite::run_witnesses(&|| {
        Arc::new(PostgresWitnesses::new(cases.next()))
    });
}

#[test]
fn the_version_witnesses_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_version_witnesses_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::identity::witness::suite::run(&|| {
        Arc::new(PostgresVersionWitnesses::new(cases.next()))
    });
}

#[test]
fn what_a_host_holds_of_the_authority_keeps_its_contract_on_postgresql() {
    let Some(server) =
        server("what_a_host_holds_of_the_authority_keeps_its_contract_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::authz::held::suite::run(&|| Arc::new(PostgresHeld::new(cases.next())));
}

#[test]
fn the_plans_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_plans_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::api::replay::suite::run(
        &|| Arc::new(PostgresReplay::new(cases.next())),
        &|work| cases.operate("host.plans", work),
    );
}

#[test]
fn the_identity_keeps_its_contract_on_postgresql() {
    let Some(server) = server("the_identity_keeps_its_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::identity::suite::run(
        &|| Arc::new(PostgresIdentity::new(cases.next())),
        &|work| cases.operate("host.identity", work),
    );
}

#[test]
fn a_ring_keeps_its_contract_on_postgresql() {
    let Some(server) = server("a_ring_keeps_its_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::keys::ring::suite::run(
        &|| Arc::new(PostgresRing::new(cases.next(), "host-signing")),
        &|work| cases.operate("host.keys", work),
    );
}

#[test]
fn the_rings_of_one_database_are_apart_on_postgresql() {
    use permguard_host::keys::ring::store::RingStore;

    let Some(server) = server("the_rings_of_one_database_are_apart_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let (one, other) = (
        PostgresRing::new(database.clone(), "one"),
        PostgresRing::new(database, "other"),
    );
    one.append(1, &[0x01]).expect("added");
    one.replace_view(b"the view of one").expect("written");
    one.publish_public("thumb", b"a key of one")
        .expect("published");
    assert!(other.entries().expect("reads").is_empty());
    assert_eq!(other.view().expect("reads"), None);
    assert_eq!(other.public("thumb").expect("reads"), None);
    other.append(1, &[0x02]).expect("its own first entry");
    other.clear().expect("cleared");
    other.forget_entries().expect("forgotten");
    assert_eq!(one.entries().expect("reads").len(), 1);
    assert!(one.view().expect("reads").is_some());
    assert!(one.public("thumb").expect("reads").is_some());
}

#[test]
fn the_audit_trails_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_audit_trails_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::audit::suite::run(&|| Arc::new(PostgresTrails::new(cases.next())));
}

/// SEC-042: what the Audit Plane acknowledged of a shared Host's trails keeps the contract of a
/// volume's `host/shipped.cbor`, each handle another instance writing under the Host's lease, and
/// nothing is written while another instance holds it.
#[test]
fn sec_042_the_audit_ship_acknowledgements_keep_their_contract_on_postgresql() {
    use permguard_host::audit::ship::ShippedStore as _;
    use permguard_host_postgres::host_state::{HOST_LEASE, SharedShipped};

    let Some(server) =
        server("sec_042_the_audit_ship_acknowledgements_keep_their_contract_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let instances = std::sync::atomic::AtomicUsize::new(0);
    permguard_host::audit::suite::shipped(&|| {
        let named = instances.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Arc::new(SharedShipped::new(
            permguard_postgres::Database::clone(&database),
            format!("instance-{named}"),
        ))
    });

    let holding = permguard_postgres::lease::acquire(
        &database,
        HOST_LEASE,
        "holder",
        std::time::Duration::from_secs(30),
    )
    .expect("the database answers")
    .expect("the lease is free");
    let late = SharedShipped::new(permguard_postgres::Database::clone(&database), "late");
    let kept = late.load().expect("loads");
    let refused = late
        .store(&Default::default())
        .expect_err("another instance holds the Host's lease");
    assert!(refused.contains("lease"), "{refused}");
    assert_eq!(late.load().expect("loads"), kept, "nothing written");
    permguard_postgres::lease::release(&database, &holding).expect("released");
}

#[test]
fn the_key_slots_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_key_slots_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::keys::slots::suite::run(&|| {
        Arc::new(PostgresSlots::new(cases.next(), "host.operations"))
    });
}

/// SEC-018 (Host Space Capabilities: two Planes never share keys; D-WP24b-3, D-WP24c-3): the
/// slots of a key set are its ring's, and a space's ring is named `<plane_id>.<kind>`, so two
/// spaces of one kind on one shared Host each keep their own slots, as each keeps its own
/// `spaces/<plane_id>/keys/<set>/private/` on a volume.
#[test]
fn sec_018_each_space_keeps_the_key_slots_of_its_own_ring_on_postgresql() {
    use permguard_host::keys::slots::{Kind, SlotStore as _};

    let Some(server) =
        server("sec_018_each_space_keeps_the_key_slots_of_its_own_ring_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let ring_of = |byte| {
        permguard_host_core::rings::in_space(
            permguard_host_core::ids::PlaneId::from_bytes([byte; 16]),
            permguard_host_core::rings::DATA_ATTEST,
        )
    };
    let (first, second) = (
        PostgresSlots::new(database.clone(), ring_of(1)),
        PostgresSlots::new(database, ring_of(2)),
    );
    first
        .fill(Kind::Key, "k1", b"the first space's key")
        .expect("filled");
    second
        .fill(Kind::Key, "k1", b"the second space's key")
        .expect("one name in another ring is another slot");
    assert_eq!(
        first.read(Kind::Key, "k1").expect("read").as_deref(),
        Some(&b"the first space's key"[..])
    );
    assert_eq!(
        second.read(Kind::Key, "k1").expect("read").as_deref(),
        Some(&b"the second space's key"[..])
    );
    second
        .fill(Kind::Key, "k2", b"only the second space's")
        .expect("filled");
    assert_eq!(
        first.slots(Kind::Key).expect("listed"),
        vec!["k1".to_owned()]
    );
    first.empty(Kind::Key, "k1").expect("emptied");
    assert_eq!(
        second.read(Kind::Key, "k1").expect("read").as_deref(),
        Some(&b"the second space's key"[..]),
        "emptying one space's slot leaves the other's"
    );
}
