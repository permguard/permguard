// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Audit Plane checks before the process starts: a credential that can prove it, as the
//! Inventory Plane checks its own (`permguard_host::credential::check_at_start`).

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use permguard_core::ConfigFile;
use permguard_server::plane::settings::{PlaneSettingKeys, plane_settings};

/// A scratch directory of its own for `tag`.
fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-audit-startup-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// The configuration of an Audit Plane that listens, names its Platform Plane and holds a
/// credential naming `identifier`, read the way its binary reads it.
fn listening_as(dir: &Path, identifier: &str) -> permguard_core::Config {
    let (cert, key) = (dir.join("audit-plane.pem"), dir.join("audit-plane.key"));
    permguard_host::credential::testing::write_credential(&cert, &key, identifier)
        .expect("the credential is written");
    let yaml = format!(
        "development_mode: false\n\
         autogenerate: false\n\
         working_dir: {dir}\n\
         platform:\n  url: \"https://platform.acme.com:11443\"\n  \
         identifier: \"permguard://acme.com/global/eu-west-1/platform/platform-plane\"\n  \
         anchor: {cert}\n\
         auditPlane:\n  credential:\n    cert: {cert}\n    key: {key}\n  \
         public:\n    grpc:\n      addr: 127.0.0.1:9443\n",
        dir = dir.display(),
        cert = cert.display(),
        key = key.display(),
    );
    let path = dir.join("config.yml");
    std::fs::write(&path, yaml).expect("written");
    let file = ConfigFile::load(&path).expect("the configuration parses");
    let mut pairs = file.settings();
    let section = file.section("auditPlane").expect("an auditPlane section");
    pairs.extend(plane_settings(section, PlaneSettingKeys::AUDIT).expect("its settings"));
    let declared: Vec<String> = pairs.iter().map(|(key, _)| key.clone()).collect();
    permguard_core::Config::from_layers(
        permguard_core::config::BuildSettings::new("0.0.0-test", "2022", "Nitro Agility S.r.l."),
        declared,
        permguard_core::config::Layers::new().with_file(pairs),
    )
    .expect("the configuration builds")
}

/// A credential naming another kind's identifier does not start an Audit Plane, and its own
/// kind's does.
#[test]
fn an_audit_plane_does_not_start_with_another_kind_s_credential() {
    let module = permguard_audit_plane_server::module();

    let dir = scratch("other-kind");
    let refused = module
        .startup_check(&listening_as(
            &dir,
            "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default",
        ))
        .expect_err("another kind's identifier is refused");
    assert_eq!(
        refused.to_string(),
        format!(
            "{}: its URI SAN `permguard://acme.com/global/eu-west-1/platform/inventory-plane/default` is not the \
             identifier of the Audit Plane",
            dir.join("audit-plane.pem").display()
        )
    );

    let dir = scratch("own-kind");
    module
        .startup_check(&listening_as(
            &dir,
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
        ))
        .expect("its own kind's identifier starts it");
}
