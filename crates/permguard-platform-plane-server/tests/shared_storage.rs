// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane's own binary where its configuration names the `postgresql-s3` backend
//! (ISO-005): it keeps nothing there and links no store of it, so the start is refused before
//! anything is opened, and no table is made.

#![cfg(all(unix, feature = "bin"))]
#![allow(clippy::expect_used)]

use permguard_conformance::ports::free_port;
use permguard_host_postgres_s3::testing::refused;

#[test]
fn iso_005_the_platform_planes_server_serves_from_files_alone() {
    let sections = format!(
        "runtime:\n  planes: [platform]\n\
         platform:\n  url: https://localhost:1\n  \
         identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
         anchor: tls/ca.pem\n\
         platformPlane:\n  public:\n    http:\n      addr: 127.0.0.1:{port}\n      \
         public_url: \"https://localhost:{port}\"\n  \
         authority:\n    \
         identifier: permguard://cluster.local/global/local-region/platform/authority-plane\n    \
         url: https://localhost:1\n  \
         audit:\n    \
         identifier: permguard://cluster.local/global/local-region/platform/audit-plane/default\n    \
         peer: https://audit-plane.localhost:1\n    url: https://localhost:1\n    history: []\n  \
         inventory:\n    \
         identifier: permguard://cluster.local/global/local-region/platform/inventory-plane/default\n    \
         peer: https://inventory-plane.localhost:1\n    url: https://localhost:1\n    history: []\n",
        port = free_port().expect("a free loopback port"),
    );
    let said = refused(
        "platform",
        env!("CARGO_BIN_EXE_permguard-platform-plane"),
        &sections,
    );
    assert!(
        said.contains(
            "storage.backend is `postgresql-s3`, and this build serves from `files` alone"
        ),
        "{said}"
    );
}
