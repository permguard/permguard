// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's shipped configurations, read the way its binary reads them: each parses, its
//! `auditPlane` section turns into the settings its listeners read, and the whole builds the
//! configuration the server starts with, the Audit Plane given a listener and a Platform Plane.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use permguard_core::ConfigFile;
use permguard_server::plane::settings::{PlaneSettingKeys, plane_settings};

fn shipped() -> Vec<PathBuf> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../permguard-audit-plane");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&directory)
        .expect("the crate directory is readable")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("config.") && name.ends_with(".yml"))
        })
        .collect();
    files.sort();
    assert_eq!(files.len(), 2, "the template and the local one: {files:?}");
    files
}

#[test]
fn every_shipped_configuration_starts_an_audit_plane() {
    for path in shipped() {
        let file = ConfigFile::load(&path)
            .unwrap_or_else(|error| panic!("{} does not parse: {error:#}", path.display()));
        let mut pairs = file.settings();
        let section = file.section("auditPlane").expect("an auditPlane section");
        let listener = plane_settings(section, PlaneSettingKeys::AUDIT)
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        assert!(
            listener
                .iter()
                .any(|(key, _)| key == PlaneSettingKeys::AUDIT.http().addr),
            "{} gives the Audit Plane no listener",
            path.display()
        );
        pairs.extend(listener);
        let declared: Vec<String> = pairs.iter().map(|(key, _)| key.clone()).collect();
        let config = permguard_core::Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            declared,
            permguard_core::config::Layers::new().with_file(pairs),
        )
        .unwrap_or_else(|error| panic!("{} does not start: {error:#}", path.display()));
        assert!(
            config.platform().is_some(),
            "{} names no Platform Plane",
            path.display()
        );
    }
}
