// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a space and its secrets kept on PostgreSQL: each store passes the conformance
//! suite its file backend passes, every change of an operation inside a transaction of the mutation
//! engine, and no space reaches another's.
//!
//! The tests need a server, as `permguard_host_postgres::testing` says, and are skipped without one.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_host::secrets::{KeyVersion, SpaceSecrets as _};
use permguard_host_postgres::testing::{Cases, server};
use permguard_membership_postgres::SCHEMA;
use permguard_membership_postgres::members::PostgresMembers;
use permguard_membership_postgres::space_secrets::PostgresSpaceSecrets;

/// The Control Plane's space the stores of these tests are of.
const SPACE: permguard_host_core::ids::PlaneId =
    permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]);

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
    let cases = Cases::with(server, &[SCHEMA]);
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
    let cases = Cases::with(server, &[SCHEMA]);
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
    let cases = Cases::with(server, &[SCHEMA]);
    permguard_host::membership::suite::run(&|| {
        Arc::new(PostgresMembers::new(
            cases.next(),
            permguard_host::membership::sides::testing::SPACE,
        ))
    });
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
    let cases = Cases::with(server, &[SCHEMA]);
    permguard_host::secrets::suite::run_space_secrets(&|| {
        Arc::new(PostgresSpaceSecrets::new(
            cases.next(),
            permguard_host_postgres::testing::sealer(),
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
    let cases = Cases::with(server, &[SCHEMA]);
    let database = cases.next();
    let other_space = permguard_host_core::ids::PlaneId::from_bytes([0xc2; 16]);
    let space = |plane_id| {
        PostgresSpaceSecrets::new(
            database.clone(),
            permguard_host_postgres::testing::sealer(),
            plane_id,
        )
    };
    let v1 = KeyVersion::new(1).expect("a version");
    let tenant = permguard_core::identifier::Tenant::Platform;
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
