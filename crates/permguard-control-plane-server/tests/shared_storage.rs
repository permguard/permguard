// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's own binary on the `postgresql-s3` backend (ISO-005): the tables its start
//! makes are the Host's, its Plane's and those of the capabilities it needs, the memberships' and
//! the streams'. The binary may serve the Authority Plane beside it, whose tables are made when it
//! does and never when it does not.
//!
//! The test needs both servers: `scripts/test-s3.sh --then scripts/test-postgres.sh` starts them.

#![cfg(all(unix, feature = "bin"))]
#![allow(clippy::expect_used)]

use permguard_conformance::ports::free_port;
use permguard_host_postgres::testing::tables_of;
use permguard_host_postgres_s3::testing::Served;

/// The tables are read from the database's catalog while the server serves, and compared with those
/// the steps of each owner expected create, so one more is a failure too. The Authority Plane is
/// off in both ways a configuration has: `runtime.planes` leaves it out, or names it and its section
/// gives it no listener.
#[test]
fn iso_005_the_control_planes_server_makes_the_tables_it_serves_alone_on_postgresql_and_s3() {
    let port = || free_port().expect("a free loopback port");
    let own = [
        permguard_host_postgres::SCHEMA,
        permguard_membership_postgres::SCHEMA,
        permguard_stream_postgres_s3::SCHEMA,
        permguard_control_plane_postgres_s3::PLANE.schema,
    ];
    let authority = permguard_authority_plane_postgres_s3::PLANE.schema;
    let beside = [&own[..], &[authority]].concat();
    let listening = format!(
        "authorityPlane:\n  public:\n    http:\n      addr: 127.0.0.1:{}\n      \
         tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }}\n",
        port()
    );
    for (deployment, planes, authority, expected) in [
        ("control-alone", "[control]", "", &own[..]),
        ("control-dormant", "[authority, control]", "", &own[..]),
        (
            "control-authority",
            "[authority, control]",
            listening.as_str(),
            &beside[..],
        ),
    ] {
        let sections = format!(
            "runtime:\n  planes: {planes}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
             anchor: tls/ca.pem\n\
             controlPlane:\n  name: default\n  public:\n    http:\n      addr: 127.0.0.1:{}\n      \
             tls: {{ cert: tls/control-plane.pem, key: tls/control-plane.key }}\n{authority}",
            port()
        );
        let Some(mut served) = Served::start(
            "iso_005_the_control_planes_server_makes_the_tables_it_serves_alone_on_postgresql_and_s3",
            deployment,
            env!("CARGO_BIN_EXE_permguard-control-plane"),
            &sections,
        ) else {
            return;
        };
        assert_eq!(served.tables(), tables_of(expected), "{deployment}");
    }
}
