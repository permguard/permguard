// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Control Plane's space holds, by tenant, for its Host's Inventory report
//! (`req1-iam-community.md` Inventory Plane, Tenants and Usage; One semantics on both backends;
//! SEC-042): the tenants of the zones its catalog holds, with those zones and the bytes their
//! ledgers hold, the same on a volume and on `postgresql-s3`.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use permguard_control_plane::inventory::TenantHoldings;
use permguard_control_plane::store::Ledgers;
use permguard_core::catalog::{Catalog, Selector};
use permguard_core::identifier::Tenant;
use permguard_host::inventory::Holdings as _;

/// A tenant other than the fixed two, as Community creates a zone under one.
const OTHER: &str = "0198f2aa-0000-7000-8000-0000000000b1";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg-holdings-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

/// A policy blob of `size` bytes of text: an object a ledger keeps.
fn blob(size: usize, fill: u8) -> Vec<u8> {
    permguard_objects::object::Blob {
        media_type: "application/vnd.permguard.policy.cedar".into(),
        data: vec![fill; size],
    }
    .encode()
    .expect("encodes")
}

/// What the holdings say, each tenant's zones by name and its bytes.
fn read(
    holdings: &TenantHoldings,
    catalog: &dyn Catalog,
) -> BTreeMap<String, (BTreeSet<String>, u64)> {
    holdings
        .by_tenant()
        .expect("measured")
        .into_iter()
        .map(|(tenant, held)| {
            let parsed = Tenant::parse(&tenant).expect("a tenant");
            let names = held
                .zones
                .iter()
                .map(|id| {
                    catalog
                        .get_zone(parsed, &Selector::Id(id.clone()))
                        .expect("a zone held")
                        .name
                })
                .collect();
            (tenant, (names, held.bytes))
        })
        .collect()
}

/// The zones of two tenants made through the catalog: each tenant named with its zones, a zone
/// with no ledger included; the bytes of a tenant rising as its ledger grows, and only its; a
/// tenant whose last zone is deleted no longer named.
fn holdings_follow_the_catalog_and_the_ledgers(
    catalog: Arc<dyn Catalog>,
    ledgers: Arc<dyn Ledgers>,
) {
    let other = Tenant::parse(OTHER).expect("a tenant");
    let payroll = catalog
        .create_zone("payroll", Tenant::Application)
        .expect("created");
    catalog
        .create_zone("empty", Tenant::Application)
        .expect("created");
    let billing = catalog.create_zone("billing", other).expect("created");
    let ledger = catalog
        .create_ledger(
            Tenant::Application,
            &Selector::Id(payroll.id.clone()),
            "salaries",
        )
        .expect("created");
    let store = ledgers.ledger(Tenant::Application, &payroll.id, &ledger.id);
    store.put_object(&blob(300, b'a')).expect("an object");
    let holdings = TenantHoldings {
        catalog: Arc::clone(&catalog),
        ledgers: Arc::clone(&ledgers),
    };

    let first = read(&holdings, catalog.as_ref());
    assert_eq!(
        first.keys().cloned().collect::<Vec<_>>(),
        vec![OTHER.to_owned(), "application".to_owned()],
        "{first:?}"
    );
    assert_eq!(
        first["application"].0,
        BTreeSet::from(["payroll".to_owned(), "empty".to_owned()])
    );
    assert_eq!(first[OTHER].0, BTreeSet::from(["billing".to_owned()]));
    assert!(first["application"].1 > 0, "{first:?}");
    assert_eq!(first[OTHER].1, 0, "a tenant with no ledger holds no byte");

    store.put_object(&blob(4000, b'b')).expect("another object");
    let grown = read(&holdings, catalog.as_ref());
    assert!(
        grown["application"].1 > first["application"].1,
        "the tenant's bytes rise with its ledger: {first:?} then {grown:?}"
    );
    assert_eq!(grown[OTHER].1, 0, "and no other tenant's");

    catalog
        .delete_zone(other, &Selector::Id(billing.id))
        .expect("deleted");
    let after = read(&holdings, catalog.as_ref());
    assert!(
        !after.contains_key(OTHER),
        "a tenant whose last zone is deleted is no longer held: {after:?}"
    );
}

#[test]
fn sec_042_a_control_planes_holdings_by_tenant_on_a_volume() {
    let data = scratch("volume");
    holdings_follow_the_catalog_and_the_ledgers(
        Arc::new(permguard_std::catalog::FileCatalog::new(&data)),
        Arc::new(permguard_control_plane::store::FileLedgers::new(&data)),
    );
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn sec_042_a_control_planes_holdings_by_tenant_on_postgresql_and_s3() {
    const TEST: &str = "sec_042_a_control_planes_holdings_by_tenant_on_postgresql_and_s3";
    let Some(server) = permguard_host_postgres::testing::server(TEST) else {
        return;
    };
    let Some(bucket) = permguard_s3::testing::scratch(TEST) else {
        return;
    };
    let scratch = permguard_host_postgres::testing::scratch_for(
        &server,
        8,
        &[permguard_control_plane::database::SCHEMA],
    );
    let database = (*scratch.database).clone();
    let space = permguard_host::spaces::PlaneId::from_bytes([0x5d; 16]);
    holdings_follow_the_catalog_and_the_ledgers(
        Arc::new(
            permguard_control_plane::catalog::postgres::PostgresCatalog::new(
                database.clone(),
                space,
            ),
        ),
        Arc::new(permguard_s3::control_plane::PostgresLedgers::new(
            database, bucket, space,
        )),
    );
}
