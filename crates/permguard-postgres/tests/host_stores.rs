// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's store contracts kept on PostgreSQL: each passes the conformance suite its file
//! backend passes, every change of an operation inside a transaction of the mutation engine.
//!
//! The tests need a server, as `foundations.rs` says, and are skipped without one.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_host::secrets::{KeyVersion, SpaceSecrets as _};
use permguard_postgres::audit::PostgresTrails;
use permguard_postgres::bootstrap::PostgresBootstrap;
use permguard_postgres::catalog::PostgresCatalog;
use permguard_postgres::held::PostgresHeld;
use permguard_postgres::holds::PostgresHolds;
use permguard_postgres::identity::PostgresIdentity;
use permguard_postgres::members::PostgresMembers;
use permguard_postgres::replay::PostgresReplay;
use permguard_postgres::ring::PostgresRing;
use permguard_postgres::slots::PostgresSlots;
use permguard_postgres::space_secrets::PostgresSpaceSecrets;
use permguard_postgres::testing::{Cases, server};
use permguard_postgres::witnesses::{PostgresVersionWitnesses, PostgresWitnesses};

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

/// `req1-iam-community.md` Host Space Capabilities (Membership sides), CL Storage backends
/// (`plane_id` in every key of a membership): two spaces of one Host keep their sides apart on
/// PostgreSQL, as on a volume (SEC-042).
#[test]
fn sec_018_each_space_keeps_its_own_side_of_its_memberships_on_postgresql() {
    let Some(server) =
        server("sec_018_each_space_keeps_its_own_side_of_its_memberships_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    permguard_host::membership::suite::apart(&|plane_id| {
        Arc::new(PostgresMembers::new(database.clone(), plane_id))
    });
}

/// SEC-003 and SEC-042 (Revocation, Host compromised): a Host a coordinator recorded revoked stays
/// revoked across its restart on PostgreSQL, as on a volume.
#[test]
fn sec_003_a_revoked_host_stays_recorded_across_a_restart_on_postgresql() {
    let Some(server) =
        server("sec_003_a_revoked_host_stays_recorded_across_a_restart_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    permguard_host::membership::suite::revoked_hosts_survive_a_restart(
        &|| {
            Arc::new(PostgresMembers::new(
                database.clone(),
                permguard_host::membership::sides::testing::SPACE,
            ))
        },
        &|work| cases.operate(permguard_host::membership::DOMAIN, work),
    );
}

#[test]
fn the_memberships_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_memberships_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::membership::suite::run(&|| {
        Arc::new(PostgresMembers::new(
            cases.next(),
            permguard_host::membership::sides::testing::SPACE,
        ))
    });
}

#[test]
fn the_catalog_keeps_its_contract_on_postgresql() {
    let Some(server) = server("the_catalog_keeps_its_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    permguard_core::catalog::suite::run(&|| Arc::new(PostgresCatalog::new(cases.next(), SPACE)));
}

/// The Control Plane's space the stores of these tests are of.
const SPACE: permguard_host::spaces::PlaneId =
    permguard_host::spaces::PlaneId::from_bytes([0x5c; 16]);

/// SEC-023 and SEC-042: the catalog's rows name their space and their tenant beside it, as a
/// volume keeps them under `spaces/<plane_id>/data/tenants/<tenant>/`. Two Control Planes' spaces
/// in one database hold zones of one name apart, and neither reads, lists or deletes the other's;
/// a tenant's listing opens only its own rows, and its deletion removes only its own.
#[test]
fn sec_023_each_space_and_tenant_reads_only_its_own_catalog_rows_on_postgresql() {
    use permguard_core::catalog::{Catalog, CatalogError, Selector, TenantTombstone, Write};
    use permguard_core::identifier::Tenant;

    let Some(server) =
        server("sec_023_each_space_and_tenant_reads_only_its_own_catalog_rows_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let ours = PostgresCatalog::new(database.clone(), SPACE);
    let theirs = PostgresCatalog::new(
        database.clone(),
        permguard_host::spaces::PlaneId::from_bytes([0x6d; 16]),
    );
    let other = Tenant::parse("0198f2aa-0000-7000-8000-000000000009").expect("a tenant");

    let mine = ours
        .create_zone("billing", Tenant::Application)
        .expect("created");
    let yours = theirs
        .create_zone("billing", Tenant::Application)
        .expect("a name is one in its space");
    assert_ne!(mine.id, yours.id);
    ours.create_ledger(Tenant::Application, &Selector::Id(mine.id.clone()), "main")
        .expect("a ledger");
    assert!(matches!(
        theirs.get_zone(Tenant::Application, &Selector::Id(mine.id.clone())),
        Err(CatalogError::NotFound { .. })
    ));
    assert_eq!(
        theirs.list_zones(Tenant::Application).expect("listed"),
        vec![yours.clone()]
    );
    assert_eq!(ours.holdings().expect("counted"), (1, 1));
    assert_eq!(theirs.holdings().expect("counted"), (1, 0));

    // A tenant's rows are its own: a listing of one opens no other's, and another space holds
    // none of them.
    let apart = ours
        .create_zone("billing", other)
        .expect("a name is one in its tenant");
    assert_eq!(
        ours.list_zones(Tenant::Application).expect("listed"),
        vec![mine.clone()]
    );
    assert_eq!(ours.list_zones(other).expect("listed"), vec![apart.clone()]);
    assert_eq!(
        ours.tenants().expect("listed"),
        vec![Tenant::Application, other]
    );
    assert_eq!(theirs.tenants().expect("listed"), vec![Tenant::Application]);

    // The tenant deleted in one space: its rows there go, its tombstone stays, and nothing of
    // the other space or of the other tenant moves.
    ours.delete_zone(other, &Selector::Id(apart.id.clone()))
        .expect("deleted");
    let tombstone = TenantTombstone {
        tenant: other,
        deleted_at: 1,
        generation: 3,
        participants: "[]".to_owned(),
        operation: None,
    };
    ours.delete_tenant_with(&tombstone, &Write::default())
        .expect("the tenant's tombstone");
    ours.remove_tenant(other).expect("removed");
    assert!(ours.zone_tombstones(other).expect("listed").is_empty());
    assert!(ours.tenant_tombstone(other).expect("read").is_some());
    assert!(theirs.tenant_tombstone(other).expect("read").is_none());
    assert!(matches!(
        ours.create_zone("billing", other),
        Err(CatalogError::TenantDeleted { .. })
    ));
    theirs
        .create_zone("billing", other)
        .expect("the tombstone is the space's own");
    assert_eq!(
        ours.list_zones(Tenant::Application).expect("listed"),
        vec![mine]
    );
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
    use permguard_postgres::host_state::{HOST_LEASE, SharedShipped};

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
        permguard_host::keys::ring::in_space(
            permguard_host::spaces::PlaneId::from_bytes([byte; 16]),
            permguard_host::keys::ring::DATA_ATTEST,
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

/// SEC-023, the tenant part, on `postgresql-s3`: a space's secrets keep the contract a volume's
/// do, each tenant's zone roots and delivered keys read under that tenant alone and removed with
/// it, and every one sealed, none in the clear.
#[test]
fn sec_023_a_spaces_secrets_keep_their_contract_by_tenant_sealed_on_postgresql() {
    let Some(server) =
        server("sec_023_a_spaces_secrets_keep_their_contract_by_tenant_sealed_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    permguard_host::secrets::suite::run_space_secrets(&|| {
        Arc::new(PostgresSpaceSecrets::new(
            cases.next(),
            permguard_postgres::testing::sealer(),
            SPACE,
        ))
    });
    // What the last case kept: every secret sealed, none in the clear.
    let rows: Vec<Vec<u8>> = cases
        .current()
        .write(|unit| {
            let mut rows = Vec::new();
            for table in ["permguard_zone_roots", "permguard_delivered_keys"] {
                rows.extend(
                    unit.query(&format!("SELECT wrapped FROM {table}"), &[])?
                        .into_iter()
                        .map(|row| row.get::<_, Vec<u8>>(0)),
                );
            }
            Ok(rows)
        })
        .expect("read");
    assert!(!rows.is_empty());
    for row in rows {
        for byte in 1..=4u8 {
            assert!(
                !row.windows(32).any(|window| window == [byte; 32]),
                "a secret is in the clear"
            );
        }
    }
}

/// SEC-018 on `postgresql-s3`: every instance of a shared Host reads one state per Plane, and a
/// space's zone roots are that space's: two Control Planes of one Host on one database each mint
/// and read their own root of a tenant, a row moved to another space does not open there, and
/// removing a tenant of one space leaves the other's.
#[test]
fn sec_018_each_space_keeps_its_own_zone_roots_on_postgresql() {
    let Some(server) = server("sec_018_each_space_keeps_its_own_zone_roots_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let other_space = permguard_host::spaces::PlaneId::from_bytes([0xc2; 16]);
    let space = |plane_id| {
        PostgresSpaceSecrets::new(
            database.clone(),
            permguard_postgres::testing::sealer(),
            plane_id,
        )
    };
    let v1 = KeyVersion::new(1).expect("a version");
    let tenant = permguard_core::identifier::Tenant::Application;
    assert_eq!(
        *space(SPACE).keep_root(tenant, v1, &[1; 32]).expect("kept"),
        [1; 32]
    );
    assert!(
        space(other_space).root(tenant, v1).expect("read").is_none(),
        "another space holds none of this space's roots"
    );
    assert_eq!(
        *space(other_space)
            .keep_root(tenant, v1, &[2; 32])
            .expect("kept"),
        [2; 32]
    );
    // A second instance of the Host reads the same rows.
    assert_eq!(
        space(SPACE).root(tenant, v1).expect("read").as_deref(),
        Some(&[1; 32])
    );
    // A row sealed for one space, moved under another, does not open there.
    database
        .write(|unit| {
            unit.execute(
                "DELETE FROM permguard_zone_roots WHERE plane_id = $1",
                &[&other_space.as_bytes().as_slice()],
            )?;
            unit.execute(
                "INSERT INTO permguard_zone_roots
                     SELECT $1, tenant, version, kek_ref, kek_version, wrap_algorithm, wrapped
                     FROM permguard_zone_roots WHERE plane_id = $2",
                &[
                    &other_space.as_bytes().as_slice(),
                    &SPACE.as_bytes().as_slice(),
                ],
            )
        })
        .expect("moved");
    assert!(
        space(other_space).root(tenant, v1).is_err(),
        "a root sealed for another space is refused, never read"
    );
    assert!(space(other_space).remove_tenant(tenant).expect("removed"));
    assert_eq!(
        space(SPACE).root(tenant, v1).expect("read").as_deref(),
        Some(&[1; 32]),
        "removing one space's tenant leaves another space's"
    );
}
