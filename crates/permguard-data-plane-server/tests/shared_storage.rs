// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Data Plane's own binary where its configuration names the `postgresql-s3` backend (ISO-005): it
//! serves from files alone, so the start is refused before anything is opened, and no table is made.

#![cfg(all(unix, feature = "bin"))]
#![allow(clippy::expect_used)]

use permguard_conformance::ports::free_port;
use permguard_host_postgres_s3::testing::refused;

#[test]
fn iso_005_the_data_planes_server_serves_from_files_alone() {
    let sections = format!(
        "runtime:\n  planes: [data]\n\
         platform:\n  url: https://localhost:1\n  \
         identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
         anchor: tls/ca.pem\n\
         dataPlane:\n  name: default\n  public:\n    http:\n      addr: 127.0.0.1:{port}\n      \
         tls: {{ cert: tls/data-plane.pem, key: tls/data-plane.key }}\n",
        port = free_port().expect("a free loopback port"),
    );
    let said = refused(
        "data",
        env!("CARGO_BIN_EXE_permguard-data-plane"),
        &sections,
    );
    assert!(
        said.contains(
            "storage.backend is `postgresql-s3`, and this build serves from `files` alone"
        ),
        "{said}"
    );
}
