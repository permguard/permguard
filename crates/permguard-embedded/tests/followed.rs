// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An application built without the memberships, whose configuration names a Control Plane for its
//! Data Plane to follow: refused as it is read, naming the feature that joins it.

#![cfg(not(feature = "membership"))]
#![allow(clippy::expect_used)]

use permguard_core::{BuildSettings, ProductIdentity};
use permguard_embedded::Embedded;

const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/default";
const DATA_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/default";

#[test]
fn test_a_control_plane_to_follow_is_refused_by_a_build_with_no_memberships() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-embedded-followed-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the test's directory");
    let (volume, file) = (dir.join("volume"), dir.join("config.yml"));
    let (cert, key) = (dir.join("data-plane.pem"), dir.join("data-plane.key"));
    permguard_host::credential::testing::write_credential(&cert, &key, DATA_PLANE)
        .expect("the Data Plane's credential");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\nhost:\n  addr: \"off\"\n\
             credential:\n  cert: {}\n  key: {}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
             anchor: {}\n\
             dataPlane:\n  credential:\n    cert: {}\n    key: {}\n  control:\n    \
             url: https://localhost:1\n    identifier: {CONTROL_PLANE}\n",
            volume.display(),
            dir.join("host.pem").display(),
            dir.join("host.key").display(),
            dir.join("anchor.pem").display(),
            cert.display(),
            key.display(),
        ),
    )
    .expect("the configuration file");
    let (embedded, _started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");

    let refused = embedded
        .config(&file)
        .expect_err("nothing of this build joins it");

    let refused = format!("{refused:#}");
    for said in ["dataPlane.control", CONTROL_PLANE, "feature `membership`"] {
        assert!(refused.contains(said), "{said}: {refused}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
