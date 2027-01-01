// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use permguard_core::planes::settings::{PlaneSettingKeys, platform_plane_settings};

const PLANES: &str = "permguard://acme.com/global/eu-west-1/platform";

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-platform-plane-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// The `platformPlane` section of the specification's example, its credential in `dir`.
fn section(dir: &std::path::Path) -> permguard_core::Value {
    serde_norway::from_str(&format!(
        "credential:
  cert: {cert}
  key: {key}
public:
  http: {{ addr: 0.0.0.0:11443, public_url: \"https://platform.acme.com:11443\" }}
infrastructure:
  sources:
    - {{ name: acme-ca, kind: x509 }}
    - {{ name: acme-spire, kind: spiffe }}
authority:
  identifier: {PLANES}/authority-plane
  url: https://ap.acme.com:8443
audit:
  identifier: {PLANES}/audit-plane/default
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history: []
inventory:
  identifier: {PLANES}/inventory-plane/default
  peer: https://inventory.acme.internal:5445
  url: https://inventory.acme.com:10443
",
        // Joined by the platform, as the assertions name them: on Windows with its own separator.
        cert = dir.join("platform-plane.pem").display(),
        key = dir.join("platform-plane.key").display(),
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

/// ARCH-009: the Platform Plane is configuration only. Its identifier comes from its credential,
/// what it publishes from its section, with no other Plane running; its listener serves that
/// credential, HTTP only, and the document holds nothing of the file but named fields.
#[test]
fn arch_009_the_platform_plane_publishes_its_configuration_alone() {
    let dir = scratch("publishes");
    permguard_host::credential::testing::write_credential(
        &dir.join("platform-plane.pem"),
        &dir.join("platform-plane.key"),
        &format!("{PLANES}/platform-plane"),
    )
    .expect("the credential");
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
        "the listener serves the credential"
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
    let names: Vec<(&str, &str)> = read
        .infrastructure()
        .iter()
        .map(|source| (source.name.as_str(), source.kind.as_str()))
        .collect();
    assert_eq!(names, [("acme-ca", "x509"), ("acme-spire", "spiffe")]);
    let text = String::from_utf8(platform.document().to_vec()).expect("text");
    assert!(!text.contains("platform-plane.key"), "{text}");
    assert!(
        !text.contains("11443"),
        "its own listener is no Plane it names: {text}"
    );

    // Proved as another org: every Plane it names is of another partition, refused.
    permguard_host::credential::testing::write_credential(
        &dir.join("platform-plane.pem"),
        &dir.join("platform-plane.key"),
        "permguard://pluto.com/global/eu-west-1/platform/platform-plane",
    )
    .expect("the credential");
    let said = startup_check(&config, Some(&parsed)).expect_err("another partition");
    assert!(said.contains("another org or partition"), "{said}");
    // Without its section it is dormant, as every Plane given no address is.
    startup_check(&config, None).expect("no section, nothing served");
    let _ = std::fs::remove_dir_all(&dir);
}

/// ARCH-009, Configuration, the source: under `autogenerate`, before provisioning wrote its
/// credential, the Platform Plane's section is checked against the identifier the development
/// credential will carry, `permguard://cluster.local/global/local-region/platform/platform-plane`:
/// a section naming another org's Planes is refused at start, never left to serve no route.
#[test]
fn arch_009_under_autogenerate_the_section_is_checked_at_start() {
    let dir = scratch("autogenerate");
    // The specification's section, its credential left to provisioning.
    let value: permguard_core::Value = serde_norway::from_str(
        &serde_norway::to_string(&section(&dir))
            .expect("YAML")
            .lines()
            .skip_while(|line| *line != "public:")
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("YAML");
    let mut settings = platform_plane_settings(&value).expect("the section's settings");
    settings.push((
        permguard_core::config::SETTING_AUTOGENERATE.to_owned(),
        "true".to_owned(),
    ));
    settings.push((
        permguard_core::config::SETTING_WORKING_DIR.to_owned(),
        dir.display().to_string(),
    ));
    let config = config(settings);
    assert!(config.autogenerate());
    let parsed = PlatformPlaneConfig::parse(&value).expect("parsed");
    assert!(parsed.credential().is_none());
    let said = startup_check(&config, Some(&parsed)).expect_err("another org");
    assert!(said.contains("another org or partition"), "{said}");

    let local: permguard_core::Value = serde_norway::from_str(
        "public:
  http: { addr: 0.0.0.0:11443 }
authority:
  identifier: permguard://cluster.local/global/local-region/platform/authority-plane
  url: https://localhost:8443
audit:
  identifier: permguard://cluster.local/global/local-region/platform/audit-plane/default
  peer: https://localhost:5445
  url: https://localhost:9443
inventory:
  identifier: permguard://cluster.local/global/local-region/platform/inventory-plane/default
  peer: https://localhost:5445
  url: https://localhost:10443
",
    )
    .expect("YAML");
    let parsed = PlatformPlaneConfig::parse(&local).expect("parsed");
    startup_check(&config, Some(&parsed)).expect("the development partition's own Planes");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The infrastructure's sources (`req1-iam-community.md` The infrastructure's sources, Required;
/// D29): a Platform Plane whose section names none is refused at start, naming the setting, but
/// under `autogenerate`, where it publishes the development CA's, `{ name: local, kind: x509 }`,
/// the source the development Authority Plane registers.
#[test]
fn d29_the_infrastructure_s_sources_are_required_but_under_autogenerate() {
    let dir = scratch("infrastructure");
    permguard_host::credential::testing::write_credential(
        &dir.join("platform-plane.pem"),
        &dir.join("platform-plane.key"),
        &format!("{PLANES}/platform-plane"),
    )
    .expect("the credential");
    let mut value = section(&dir);
    value
        .as_mapping_mut()
        .expect("a mapping")
        .remove("infrastructure")
        .expect("the sources");
    let parsed = PlatformPlaneConfig::parse(&value).expect("parsed");
    assert_eq!(parsed.infrastructure(), None);
    let settings = platform_plane_settings(&value).expect("the section's settings");

    let said = startup_check(&config(settings.clone()), Some(&parsed)).expect_err("required");
    assert!(
        said.starts_with("platformPlane.infrastructure.sources is required"),
        "{said}"
    );
    let said = Platform::compose(&config(settings.clone()), &parsed).expect_err("required");
    assert!(
        said.contains("platformPlane.infrastructure.sources"),
        "{said}"
    );

    let mut developing = settings;
    developing.push((
        permguard_core::config::SETTING_AUTOGENERATE.to_owned(),
        "true".to_owned(),
    ));
    let config = config(developing);
    startup_check(&config, Some(&parsed)).expect("the development CA's under autogenerate");
    let platform = Platform::compose(&config, &parsed).expect("composed");
    let published: Vec<(&str, &str)> = platform
        .record()
        .infrastructure()
        .iter()
        .map(|source| (source.name.as_str(), source.kind.as_str()))
        .collect();
    assert_eq!(published, [("local", "x509")]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// D-961: the Platform Plane's listener takes its credential's key by reference, held by the
/// Host's custody (`pkcs11:`, `kms:`), as every Plane's credential does: its listener names the
/// reference, which the server signs through, never a file; its SVID stays refused (D-507).
#[test]
fn the_platform_planes_listener_takes_its_key_from_the_custody() {
    let dir = scratch("custody");
    permguard_host::credential::testing::write_credential(
        &dir.join("platform-plane.pem"),
        &dir.join("platform-plane.key"),
        &format!("{PLANES}/platform-plane"),
    )
    .expect("the credential");
    let held = format!("{}", dir.join("platform-plane.key").display());
    let text = serde_norway::to_string(&section(&dir))
        .expect("YAML")
        .replace(&held, "pkcs11:platform-plane");
    let value: permguard_core::Value = serde_norway::from_str(&text).expect("YAML");
    let settings = platform_plane_settings(&value).expect("a custody key is taken");
    let keys = PlaneSettingKeys::PLATFORM;
    let setting = |key: &str| {
        settings
            .iter()
            .find(|(held, _)| held == key)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        setting(keys.http().tls.key).as_deref(),
        Some("pkcs11:platform-plane"),
        "the listener names the key the custody holds"
    );
    assert_eq!(
        setting(keys.credential().key).as_deref(),
        Some("pkcs11:platform-plane")
    );
    let listener = permguard_core::planes::settings::tls_for(&config(settings), keys.http().tls)
        .expect("its listener's TLS")
        .expect("served over TLS");
    assert_eq!(listener.held_key(), Some("pkcs11:platform-plane"));
    let svid: permguard_core::Value = serde_norway::from_str(&text.replace(
        "credential:\n  cert:",
        "credential:\n  spiffe: { socket: unix:///run/spire.sock, id: spiffe://acme.com/platform }\n  x_cert:",
    ))
    .expect("YAML");
    assert!(
        platform_plane_settings(&svid).is_err(),
        "an SVID stays refused"
    );
}

/// WP-11 (fresh eyes 1): under `autogenerate` the record a development Platform Plane publishes
/// names the Audit and Inventory Planes the Host names in development, the same source the
/// development Authority Plane seeds their identities from: a Plane named `lab-a` while the record
/// names `…/default`, or one the Host would name with a UUID v7 at this start, is refused at start,
/// naming both settings; the name the record states passes.
#[test]
fn under_autogenerate_the_record_names_the_planes_the_host_names() {
    use permguard_core::planes::settings::{
        SETTING_AUDIT_PLANE_NAME, SETTING_INVENTORY_PLANE_NAME,
    };
    let dir = scratch("development-names");
    let local: permguard_core::Value = serde_norway::from_str(
        "public:
  http: { addr: 0.0.0.0:11443 }
authority:
  identifier: permguard://cluster.local/global/local-region/platform/authority-plane
  url: https://localhost:8443
audit:
  identifier: permguard://cluster.local/global/local-region/platform/audit-plane/lab-a
  peer: https://localhost:5445
  url: https://localhost:9443
inventory:
  identifier: permguard://cluster.local/global/local-region/platform/inventory-plane/default
  peer: https://localhost:5445
  url: https://localhost:10443
",
    )
    .expect("YAML");
    let parsed = PlatformPlaneConfig::parse(&local).expect("parsed");
    let developing = |names: &[(&str, &str)]| {
        let mut settings = platform_plane_settings(&local).expect("the section's settings");
        settings.extend([
            (
                permguard_core::config::SETTING_AUTOGENERATE.to_owned(),
                "true".to_owned(),
            ),
            (
                permguard_core::config::SETTING_WORKING_DIR.to_owned(),
                dir.display().to_string(),
            ),
        ]);
        settings.extend(
            names
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        );
        Config::from_layers(
            permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            [
                PlaneSettingKeys::PLATFORM.settings(),
                PlaneSettingKeys::AUDIT.settings(),
                PlaneSettingKeys::INVENTORY.settings(),
            ]
            .concat(),
            permguard_core::config::Layers {
                file: settings.into_iter().collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    };
    startup_check(
        &developing(&[
            (SETTING_AUDIT_PLANE_NAME, "lab-a"),
            (SETTING_INVENTORY_PLANE_NAME, "default"),
        ]),
        Some(&parsed),
    )
    .expect("the record names the Planes the Host names");
    let said = startup_check(
        &developing(&[
            (SETTING_AUDIT_PLANE_NAME, "lab-b"),
            (SETTING_INVENTORY_PLANE_NAME, "default"),
        ]),
        Some(&parsed),
    )
    .expect_err("another name");
    assert!(
        said.contains("platformPlane.audit.identifier") && said.contains("audit-plane/lab-b"),
        "{said}"
    );
    let listening = PlaneSettingKeys::INVENTORY.http().addr;
    startup_check(
        &developing(&[(SETTING_AUDIT_PLANE_NAME, "lab-a")]),
        Some(&parsed),
    )
    .expect("an Inventory Plane with no listener runs elsewhere");
    startup_check(
        &developing(&[
            (SETTING_AUDIT_PLANE_NAME, "lab-a"),
            (listening, "127.0.0.1:10443"),
            (PlaneSettingKeys::INVENTORY.http().enabled, "false"),
        ]),
        Some(&parsed),
    )
    .expect("an address beside `enabled: false` is no listener, and the server keeps it dormant");
    // A volume of 0.4.4 keeps a name for it all the same, made by the first start.
    let names = dir.join(permguard_host::credential::NAMES);
    std::fs::create_dir_all(&names).expect("the names' directory");
    std::fs::write(
        names.join("inventory-plane"),
        "0198a3b4-4af8-7cdf-a862-9ef8d58f9abf\n",
    )
    .expect("a kept name");
    startup_check(
        &developing(&[(SETTING_AUDIT_PLANE_NAME, "lab-a")]),
        Some(&parsed),
    )
    .expect("a name kept for a Plane that runs elsewhere names nobody");
    std::fs::remove_dir_all(&names).expect("the kept name is removed");
    let said = startup_check(
        &developing(&[
            (SETTING_AUDIT_PLANE_NAME, "lab-a"),
            (listening, "127.0.0.1:10443"),
        ]),
        Some(&parsed),
    )
    .expect_err("a name generated at this start");
    assert!(
        said.contains("platformPlane.inventory.identifier") && said.contains("inventoryPlane.name"),
        "{said}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
