// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The settings the IAM target adds (`req1-iam-community.md`, Configure, Platform Plane, Run a
//! Plane with its credential, Revocation bounds, and the Change list's defaults): each read from
//! the file as the operator writes it and from the environment, typed, defaulted, and refused at
//! start with the setting it is about.

#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;

use permguard_core::config::*;
use permguard_core::credential::Credential;
use permguard_core::{BuildSettings, Config, ConfigFile};

const MINUTE: Duration = Duration::from_secs(60);
const GIB: u64 = 1024 * 1024 * 1024;
const PLATFORM: &str = "permguard://acme.com/global/eu-west-1/platform/platform-plane";

fn build() -> BuildSettings {
    BuildSettings::new("1.2.3", "2026", "Build Holder")
}

fn layers(file: &str, environment: &[(&str, &str)]) -> Result<Config, String> {
    let file = ConfigFile::parse(file).map_err(|error| format!("{error:#}"))?;
    Config::from_layers(
        build(),
        Vec::<String>::new(),
        Layers::new().with_file(file.settings()).with_environment(
            environment
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        ),
    )
    .map_err(|error| format!("{error:#}"))
}

fn read(file: &str) -> Config {
    layers(file, &[]).unwrap_or_else(|error| panic!("{error}"))
}

fn refused(file: &str, environment: &[(&str, &str)]) -> String {
    layers(file, environment).expect_err("refused at start")
}

const PLATFORM_BLOCK: &str = "platform:
  url: https://platform.acme.com:11443
  identifier: permguard://acme.com/global/eu-west-1/platform/platform-plane
  anchor: /etc/permguard/credentials/chain.pem
";

#[test]
fn the_defaults_are_the_specifications() {
    let config = read("");
    assert_eq!(config.platform(), None, "no Platform Plane named");
    assert_eq!(config.platform_refresh(), 5 * MINUTE);
    assert_eq!(config.credential(), None);
    // No Peer API unless stated (a Data Plane's Host needs none); stated, port 5445 by default.
    assert_eq!((config.peer_addr(), config.peer_public_url()), (None, None));
    assert_eq!(permguard_core::config::DEFAULT_PEER_PORT, 5445);
    assert_eq!(config.revocation_refresh(), Duration::from_secs(30));
    assert_eq!(config.revocation_max_staleness(), 5 * MINUTE);
    assert_eq!(config.dpop_nonce_lifetime(), 5 * MINUTE);
    assert_eq!(config.dpop_jti_cache(), 100_000);
    assert_eq!(config.dpop_jti_per_principal(), 1_000);
    assert_eq!(config.tenants_fence_ack_timeout(), 5 * MINUTE);
    assert_eq!(config.audit_ship_interval(), MINUTE);
    assert_eq!(config.audit_checkpoint_interval(), 60 * MINUTE);
    assert_eq!(config.audit_host_dead_after(), 15 * MINUTE);
    assert_eq!(config.audit_quarantine_retention(), 30 * 24 * 60 * MINUTE);
    assert_eq!(config.audit_quarantine_host_quota(), GIB);
    assert_eq!(config.audit_quarantine_quota(), 20 * GIB);
    assert_eq!(config.inventory_report_interval(), MINUTE);
    assert_eq!(config.inventory_host_dead_after(), 15 * MINUTE);
}

#[test]
fn every_setting_is_read_from_the_file_as_the_operator_writes_it() {
    let config = read(&format!(
        "{PLATFORM_BLOCK}  refresh: 2m
credential:
  cert: credential/host.pem
  key: credential/host.key
  chain: credential/chain.pem
peer:
  addr: 0.0.0.0:5445
  public_url: https://h-01a26437.acme.internal:5445/
revocation:
  refresh: 15s
  max_staleness: 2m
dpop:
  nonce_lifetime: 10m
  jti_cache: 50000
  jti_per_principal: 500
tenants:
  fence:
    ack_timeout: 1m
audit:
  ship_interval: 30s
  checkpoint_interval: 30m
  host_dead_after: 10m
  quarantine:
    retention: 7d
    host_quota: 512M
    quota: 4G
inventory:
  report_interval: 20s
  host_dead_after: 5m
"
    ));
    let platform = config.platform().expect("a Platform Plane");
    assert_eq!(platform.url(), "https://platform.acme.com:11443");
    assert_eq!(platform.identifier().to_string(), PLATFORM);
    assert_eq!(
        platform.anchor(),
        PathBuf::from("/etc/permguard/credentials/chain.pem")
    );
    assert_eq!(config.platform_refresh(), 2 * MINUTE);
    assert_eq!(
        config.credential(),
        Some(&Credential::Files {
            cert: "credential/host.pem".into(),
            key: permguard_core::credential::CredentialKey::File("credential/host.key".into()),
            chain: Some("credential/chain.pem".into()),
        })
    );
    assert_eq!(config.peer_addr(), Some("0.0.0.0:5445"));
    assert_eq!(
        config.peer_public_url().as_deref(),
        Some("https://h-01a26437.acme.internal:5445")
    );
    assert_eq!(config.revocation_refresh(), Duration::from_secs(15));
    assert_eq!(config.revocation_max_staleness(), 2 * MINUTE);
    assert_eq!(config.dpop_nonce_lifetime(), 10 * MINUTE);
    assert_eq!(config.dpop_jti_cache(), 50_000);
    assert_eq!(config.dpop_jti_per_principal(), 500);
    assert_eq!(config.tenants_fence_ack_timeout(), MINUTE);
    assert_eq!(config.audit_ship_interval(), Duration::from_secs(30));
    assert_eq!(config.audit_checkpoint_interval(), 30 * MINUTE);
    assert_eq!(config.audit_host_dead_after(), 10 * MINUTE);
    assert_eq!(config.audit_quarantine_retention(), 7 * 24 * 60 * MINUTE);
    assert_eq!(config.audit_quarantine_host_quota(), 512 * 1024 * 1024);
    assert_eq!(config.audit_quarantine_quota(), 4 * GIB);
    assert_eq!(config.inventory_report_interval(), Duration::from_secs(20));
    assert_eq!(config.inventory_host_dead_after(), 5 * MINUTE);
}

#[test]
fn the_environment_overrides_the_file_and_states_an_svid() {
    let config = layers(
        PLATFORM_BLOCK,
        &[
            (SETTING_PLATFORM_URL, "https://platform.acme.internal:11443"),
            (
                SETTING_CREDENTIAL_SPIFFE_SOCKET,
                "unix:///run/spire/sockets/agent.sock",
            ),
            (
                SETTING_CREDENTIAL_SPIFFE_ID,
                "spiffe://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            ),
            (SETTING_DPOP_JTI_CACHE, "2000"),
        ],
    )
    .expect("the layers build a config");
    assert_eq!(
        config.platform().expect("a Platform Plane").url(),
        "https://platform.acme.internal:11443"
    );
    assert!(matches!(
        config.credential(),
        Some(Credential::Spiffe { .. })
    ));
    assert_eq!(config.dpop_jti_cache(), 2_000);
}

#[test]
fn the_platform_plane_is_named_whole_by_url_identifier_and_anchor() {
    let said = refused(
        "platform:\n  url: https://platform.acme.com:11443\n  identifier: permguard://acme.com/global/eu-west-1/platform/platform-plane\n",
        &[],
    );
    assert!(said.contains("missing PERMGUARD_PLATFORM_ANCHOR"), "{said}");
    let said = refused("platform:\n  anchor: chain.pem\n", &[]);
    assert!(
        said.contains("missing PERMGUARD_PLATFORM_URL and PERMGUARD_PLATFORM_IDENTIFIER"),
        "{said}"
    );
    let said = refused("platform:\n  refresh: 5m\n  tls: {}\n", &[]);
    assert!(said.contains("unknown field `tls`"), "{said}");
}

#[test]
fn the_platform_plane_is_an_https_url_and_a_platform_plane_identifier() {
    for (url, identifier, setting) in [
        (
            "http://platform.acme.com:11443",
            PLATFORM,
            SETTING_PLATFORM_URL,
        ),
        ("platform.acme.com:11443", PLATFORM, SETTING_PLATFORM_URL),
        (
            "https://platform.acme.com:11443",
            "permguard://acme.com/global/eu-west-1/platform/authority-plane",
            SETTING_PLATFORM_IDENTIFIER,
        ),
        (
            "https://platform.acme.com:11443",
            "permguard://acme.com/global/eu-west-1/platform/platform-plane/second",
            SETTING_PLATFORM_IDENTIFIER,
        ),
        (
            "https://platform.acme.com:11443",
            "permguard://ACME.com/global/eu-west-1/platform-plane",
            SETTING_PLATFORM_IDENTIFIER,
        ),
    ] {
        let said = refused(
            "",
            &[
                (SETTING_PLATFORM_URL, url),
                (SETTING_PLATFORM_IDENTIFIER, identifier),
                (SETTING_PLATFORM_ANCHOR, "chain.pem"),
            ],
        );
        assert!(said.contains(setting), "{url} {identifier}: {said}");
    }
}

#[test]
fn a_duration_count_or_size_that_cannot_be_read_is_refused_by_its_setting() {
    for (setting, value) in [
        (SETTING_PLATFORM_REFRESH, "0s"),
        (SETTING_REVOCATION_REFRESH, "soon"),
        (SETTING_REVOCATION_MAX_STALENESS, "0"),
        (SETTING_DPOP_NONCE_LIFETIME, "-5m"),
        (SETTING_DPOP_JTI_CACHE, "0"),
        (SETTING_DPOP_JTI_PER_PRINCIPAL, "many"),
        (SETTING_TENANTS_FENCE_ACK_TIMEOUT, "0m"),
        (SETTING_AUDIT_SHIP_INTERVAL, "1 minute"),
        (SETTING_AUDIT_CHECKPOINT_INTERVAL, "0h"),
        (SETTING_AUDIT_HOST_DEAD_AFTER, "x"),
        (SETTING_AUDIT_QUARANTINE_RETENTION, "0d"),
        (SETTING_AUDIT_QUARANTINE_HOST_QUOTA, "0"),
        (SETTING_AUDIT_QUARANTINE_QUOTA, "lots"),
        (SETTING_INVENTORY_REPORT_INTERVAL, "0s"),
        (SETTING_INVENTORY_HOST_DEAD_AFTER, "never"),
    ] {
        let said = refused("", &[(setting, value)]);
        assert!(said.contains(setting), "{setting}={value}: {said}");
    }
}

#[test]
fn bounds_that_contradict_each_other_are_refused_naming_both() {
    for (pairs, first, second) in [
        (
            &[(SETTING_REVOCATION_REFRESH, "5m")][..],
            SETTING_REVOCATION_REFRESH,
            SETTING_REVOCATION_MAX_STALENESS,
        ),
        (
            &[(SETTING_DPOP_JTI_PER_PRINCIPAL, "200000")][..],
            SETTING_DPOP_JTI_PER_PRINCIPAL,
            SETTING_DPOP_JTI_CACHE,
        ),
        (
            &[(SETTING_AUDIT_QUARANTINE_HOST_QUOTA, "21G")][..],
            SETTING_AUDIT_QUARANTINE_HOST_QUOTA,
            SETTING_AUDIT_QUARANTINE_QUOTA,
        ),
        (
            &[(SETTING_AUDIT_HOST_DEAD_AFTER, "3m")][..],
            SETTING_AUDIT_HOST_DEAD_AFTER,
            SETTING_AUDIT_SHIP_INTERVAL,
        ),
        (
            &[(SETTING_INVENTORY_REPORT_INTERVAL, "5m")][..],
            SETTING_INVENTORY_HOST_DEAD_AFTER,
            SETTING_INVENTORY_REPORT_INTERVAL,
        ),
    ] {
        let said = refused("", pairs);
        assert!(
            said.contains(first) && said.contains(second),
            "{pairs:?}: {said}"
        );
    }
    // Just inside each bound.
    layers(
        "",
        &[
            (SETTING_REVOCATION_REFRESH, "299s"),
            (SETTING_DPOP_JTI_PER_PRINCIPAL, "100000"),
            (SETTING_AUDIT_QUARANTINE_HOST_QUOTA, "20G"),
            (SETTING_AUDIT_HOST_DEAD_AFTER, "181s"),
        ],
    )
    .expect("inside every bound");
}

#[test]
fn the_host_credential_is_files_or_an_svid_never_both() {
    let said = refused("credential:\n  cert: host.pem\n", &[]);
    assert!(
        said.contains("PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY"),
        "{said}"
    );
    let said = refused(
        "credential:\n  cert: host.pem\n  key: host.key\n  spiffe:\n    socket: unix:///agent.sock\n    id: spiffe://acme.com/host\n",
        &[],
    );
    assert!(said.contains("one of the two"), "{said}");
    let said = refused(
        "credential:\n  spiffe:\n    socket: unix:///agent.sock\n    id: acme.com/host\n",
        &[],
    );
    assert!(said.contains("PERMGUARD_CREDENTIAL_SPIFFE_ID"), "{said}");
    let said = refused("credential:\n  authorities: []\n", &[]);
    assert!(said.contains("unknown field `authorities`"), "{said}");
}

#[test]
fn the_peer_api_binds_a_host_and_port_and_is_reached_over_https() {
    let config = read("peer:\n  addr: 0.0.0.0:5445\n");
    assert_eq!(
        config.peer_public_url().as_deref(),
        Some("https://0.0.0.0:5445"),
        "the listener's address unless stated"
    );
    // An embedded Host binds no listener: what it states is published, the application serving the
    // Peer API there, and an address is not.
    assert_eq!(config.embedded().peer_public_url(), None);
    for stated in ["", "  addr: 0.0.0.0:5445\n"] {
        let config = read(&format!(
            "peer:\n{stated}  public_url: https://h.acme.internal:5445/\n"
        ));
        assert_eq!(
            config.embedded().peer_public_url().as_deref(),
            Some("https://h.acme.internal:5445"),
            "{stated}"
        );
    }
    let said = refused("peer:\n  addr: \"5445\"\n", &[]);
    assert!(said.contains("PERMGUARD_PEER_ADDR"), "{said}");
    let said = refused(
        "peer:\n  addr: 0.0.0.0:5445\n  public_url: http://h.acme.internal:5445\n",
        &[],
    );
    assert!(said.contains("PERMGUARD_PEER_PUBLIC_URL"), "{said}");
}

/// Where a listener is reached from outside is `public_url`, as the specification names it: the
/// old name, in a file or in the environment, is refused at start naming `public_url`, never read.
#[test]
fn a_listener_s_advertised_url_is_refused_naming_public_url() {
    for (file, old, new) in [
        (
            "peer:\n  addr: 0.0.0.0:5445\n  advertised_url: https://h.acme.internal:5445\n",
            "`peer.advertised_url`",
            "`peer.public_url`",
        ),
        (
            "admin:\n  advertised_url: https://ops.acme.com:5444\n",
            "`admin.advertised_url`",
            "`admin.public_url`",
        ),
        (
            "dataPlane:\n  public:\n    http:\n      addr: 0.0.0.0:7443\n      advertised_url: https://dp.acme.com:7443\n",
            "`dataPlane.public.http.advertised_url`",
            "`dataPlane.public.http.public_url`",
        ),
        (
            "platformPlane:\n  public:\n    http: { advertised_url: \"https://platform.acme.com:11443\" }\n",
            "`platformPlane.public.http.advertised_url`",
            "`platformPlane.public.http.public_url`",
        ),
    ] {
        let said = refused(file, &[]);
        assert!(said.contains(old) && said.contains(new), "{said}");
    }

    let config = read("");
    let said = config
        .check_environment(["PERMGUARD_PEER_ADVERTISED_URL"])
        .expect_err("the old name is refused")
        .to_string();
    assert!(said.contains("`PERMGUARD_PEER_PUBLIC_URL`"), "{said}");
    config
        .check_environment(["PERMGUARD_PEER_PUBLIC_URL", "PERMGUARD_ADMIN_PUBLIC_URL"])
        .expect("the setting's name is read");
}

/// No Host names its Audit or Inventory Plane: an address or an identifier under `audit` or
/// `inventory` is refused at start naming `platform`, whose Platform Plane names them.
#[test]
fn a_host_naming_its_audit_or_inventory_plane_is_refused_naming_platform() {
    for (file, member) in [
        (
            "audit:\n  url: https://audit.acme.com:9443\n",
            "`audit.url`",
        ),
        (
            "audit:\n  ship_interval: 30s\n  identifier: permguard://acme.com/global/eu-west-1/platform/audit-plane/default\n",
            "`audit.identifier`",
        ),
        (
            "inventory:\n  peer: https://inventory.acme.internal:5445\n",
            "`inventory.peer`",
        ),
        (
            "inventory:\n  url: https://inventory.acme.com:10443\n",
            "`inventory.url`",
        ),
    ] {
        let said = refused(file, &[]);
        assert!(
            said.contains(member) && said.contains("`platform` names"),
            "{file}: {said}"
        );
    }
    let said = refused("audit:\n  quarantine:\n    hosts: 3\n", &[]);
    assert!(said.contains("unknown field `hosts`"), "{said}");
}

/// SEC-047: no Host names its Authority Plane either: an `authority` section, whatever it holds,
/// is refused at start naming `platform`.
#[test]
fn sec_047_a_host_naming_its_authority_plane_is_refused_naming_platform() {
    for file in [
        "authority:\n  url: https://ap.acme.com:8443\n",
        "authority:\n  external: true\n",
        "authority:\n  operations: [reme.rules.write]\n",
        "authority: {}\n",
    ] {
        let said = refused(file, &[]);
        assert!(
            said.contains("`authority` is no setting of a Host") && said.contains("`platform`"),
            "{file}: {said}"
        );
    }
}

#[test]
fn every_new_setting_is_listed_in_force_with_its_class() {
    let config = read(&format!("{PLATFORM_BLOCK}peer:\n  addr: 0.0.0.0:5445\n"));
    let settings = config.effective_settings();
    let find = |key: &str| {
        settings
            .iter()
            .find(|setting| setting.key == key)
            .unwrap_or_else(|| panic!("{key} is listed"))
    };
    for (key, value, class) in [
        (
            SETTING_PLATFORM_URL,
            Some("https://platform.acme.com:11443"),
            SettingClass::Static,
        ),
        (
            SETTING_PLATFORM_IDENTIFIER,
            Some(PLATFORM),
            SettingClass::Static,
        ),
        (
            SETTING_PLATFORM_ANCHOR,
            Some("/etc/permguard/credentials/chain.pem"),
            SettingClass::Startup,
        ),
        (SETTING_PLATFORM_REFRESH, Some("300s"), SettingClass::Static),
        (SETTING_CREDENTIAL_CERT, None, SettingClass::Startup),
        (
            SETTING_PEER_ADDR,
            Some("0.0.0.0:5445"),
            SettingClass::Startup,
        ),
        (SETTING_PEER_PUBLIC_URL, None, SettingClass::Startup),
        (
            SETTING_REVOCATION_REFRESH,
            Some("30s"),
            SettingClass::Static,
        ),
        (
            SETTING_REVOCATION_MAX_STALENESS,
            Some("300s"),
            SettingClass::Static,
        ),
        (
            SETTING_DPOP_NONCE_LIFETIME,
            Some("300s"),
            SettingClass::Static,
        ),
        (SETTING_DPOP_JTI_CACHE, Some("100000"), SettingClass::Static),
        (
            SETTING_DPOP_JTI_PER_PRINCIPAL,
            Some("1000"),
            SettingClass::Static,
        ),
        (
            SETTING_TENANTS_FENCE_ACK_TIMEOUT,
            Some("300s"),
            SettingClass::Static,
        ),
        (
            SETTING_AUDIT_SHIP_INTERVAL,
            Some("60s"),
            SettingClass::Static,
        ),
        (
            SETTING_AUDIT_CHECKPOINT_INTERVAL,
            Some("3600s"),
            SettingClass::Static,
        ),
        (
            SETTING_AUDIT_HOST_DEAD_AFTER,
            Some("900s"),
            SettingClass::Static,
        ),
        (
            SETTING_AUDIT_QUARANTINE_RETENTION,
            Some("2592000s"),
            SettingClass::Static,
        ),
        (
            SETTING_AUDIT_QUARANTINE_HOST_QUOTA,
            Some("1073741824"),
            SettingClass::Static,
        ),
        (
            SETTING_AUDIT_QUARANTINE_QUOTA,
            Some("21474836480"),
            SettingClass::Static,
        ),
        (
            SETTING_INVENTORY_REPORT_INTERVAL,
            Some("60s"),
            SettingClass::Static,
        ),
        (
            SETTING_INVENTORY_HOST_DEAD_AFTER,
            Some("900s"),
            SettingClass::Static,
        ),
    ] {
        let setting = find(key);
        assert_eq!(setting.value.as_deref(), value, "{key}");
        assert_eq!(setting.class, class, "{key}");
    }
    config
        .check_environment([SETTING_PLATFORM_URL, SETTING_DPOP_JTI_CACHE])
        .expect("a new setting is a setting of this build");
}
