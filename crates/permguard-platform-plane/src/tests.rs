// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use permguard_core::planes::settings::{PlaneSettingKeys, platform_plane_settings};

const PLANES: &str = "permguard://acme.com/global/eu-west-1";

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-platform-plane-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// The `platformPlane` section of the specification's example, its attestation in `dir`.
fn section(dir: &std::path::Path) -> permguard_core::Value {
    serde_norway::from_str(&format!(
        "attestation:
  cert: {dir}/platform-plane.pem
  key: {dir}/platform-plane.key
public:
  http: {{ addr: 0.0.0.0:11443, public_url: \"https://platform.acme.com:11443\" }}
authority:
  identifier: {PLANES}/authority-plane
  url: https://ap.acme.com:8443
audit:
  identifier: {PLANES}/audit-plane
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history: []
inventory:
  identifier: {PLANES}/inventory-plane
  peer: https://inventory.acme.internal:5445
  url: https://inventory.acme.com:10443
",
        dir = dir.display()
    ))
    .expect("YAML")
}

fn config(settings: Vec<(String, String)>) -> Config {
    Config::from_layers(
        permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
        PlaneSettingKeys::PLATFORM.settings(),
        permguard_core::config::Layers {
            file: settings.into_iter().collect(),
            ..Default::default()
        },
    )
    .expect("the test configuration builds")
}

/// ARCH-009: the Platform Plane is configuration only. Its identifier comes from its attestation,
/// what it publishes from its section, with no other Plane running; its listener serves that
/// attestation, HTTP only, and the document holds nothing of the file but named fields.
#[test]
fn arch_009_the_platform_plane_publishes_its_configuration_alone() {
    let dir = scratch("publishes");
    permguard_host::attestation::testing::write_attestation(
        &dir.join("platform-plane.pem"),
        &dir.join("platform-plane.key"),
        &format!("{PLANES}/platform-plane"),
    )
    .expect("the attestation");
    let value = section(&dir);
    let settings = platform_plane_settings(&value).expect("the section's settings");
    let keys = PlaneSettingKeys::PLATFORM;
    let setting = |key: &str| {
        settings
            .iter()
            .find(|(held, _)| held == key)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(setting(keys.http().addr).as_deref(), Some("0.0.0.0:11443"));
    assert_eq!(setting(keys.grpc().enabled).as_deref(), Some("false"));
    assert_eq!(
        setting(keys.http().tls.cert),
        Some(dir.join("platform-plane.pem").display().to_string()),
        "the listener serves the attestation"
    );
    let config = config(settings);
    let parsed = PlatformPlaneConfig::parse(&value).expect("parsed");
    startup_check(&config, Some(&parsed)).expect("a Platform Plane that starts alone");
    let platform = Platform::compose(&config, &parsed).expect("composed");
    assert_eq!(
        platform.record().platform().to_string(),
        format!("{PLANES}/platform-plane")
    );
    let read = document::decode(platform.document()).expect("a Host reads it");
    assert_eq!(&read, platform.record());
    let text = String::from_utf8(platform.document().to_vec()).expect("text");
    assert!(!text.contains("platform-plane.key"), "{text}");
    assert!(
        !text.contains("11443"),
        "its own listener is no Plane it names: {text}"
    );

    // Attested as another org: every Plane it names is of another partition, refused.
    permguard_host::attestation::testing::write_attestation(
        &dir.join("platform-plane.pem"),
        &dir.join("platform-plane.key"),
        "permguard://pluto.com/global/eu-west-1/platform-plane",
    )
    .expect("the attestation");
    let said = startup_check(&config, Some(&parsed)).expect_err("another partition");
    assert!(said.contains("another org or partition"), "{said}");
    // Without its section it is dormant, as every Plane given no address is.
    startup_check(&config, None).expect("no section, nothing served");
    let _ = std::fs::remove_dir_all(&dir);
}
