// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane's own binary on the `postgresql-s3` backend (ISO-005): the tables its start
//! makes are the Host's and its Plane's, and no other owner's.
//!
//! The test needs both servers: `scripts/test-s3.sh --then scripts/test-postgres.sh` starts them.

#![cfg(all(unix, feature = "bin"))]
#![allow(clippy::expect_used)]

use permguard_conformance::ports::free_port;
use permguard_host_postgres::testing::tables_of;
use permguard_host_postgres_s3::testing::Served;

/// The tables are read from the database's catalog while the server serves, and compared with those
/// the steps of each owner expected create, so one more is a failure too.
#[test]
fn iso_005_the_inventory_planes_server_makes_its_own_tables_alone_on_postgresql_and_s3() {
    let sections = format!(
        "runtime:\n  planes: [inventory]\n\
         platform:\n  url: https://localhost:1\n  \
         identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
         anchor: tls/ca.pem\n\
         inventoryPlane:\n  name: default\n  public:\n    http:\n      addr: 127.0.0.1:{port}\n      \
         tls: {{ cert: tls/inventory-plane.pem, key: tls/inventory-plane.key }}\n",
        port = free_port().expect("a free loopback port"),
    );
    let Some(mut served) = Served::start(
        "iso_005_the_inventory_planes_server_makes_its_own_tables_alone_on_postgresql_and_s3",
        "inventory",
        env!("CARGO_BIN_EXE_permguard-inventory-plane"),
        &sections,
    ) else {
        return;
    };
    assert_eq!(
        served.tables(),
        tables_of(&[
            permguard_host_postgres::SCHEMA,
            permguard_inventory_plane_postgres_s3::PLANE.schema,
        ])
    );
}
