// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The configurations the server refuses to start with.
//!
//! Every case here is a deployment that would have worked — served requests, answered probes, looked
//! healthy — while being wrong in a way nobody would have noticed until it mattered. That is exactly
//! the class of mistake a startup check is for, and the class most worth having tests for: a
//! validation rule that stops being enforced fails silently by definition.

use permguard_core::config::*;
use permguard_core::{BuildSettings, Config};

/// The extra-settings layer of a build that declares none.
const NO_DECLARED: [&str; 0] = [];

/// Builds a config from one layer of settings.
fn config(settings: &[(&str, &str)]) -> Config {
    Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        NO_DECLARED,
        Layers::new().with_file(
            settings
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the layers build a config")
}

/// The least a configuration needs before any of the rules below are the reason it fails.
fn serving(extra: &[(&str, &str)]) -> Config {
    // `development` unless a test states otherwise: the rules below are not about the profile, and
    // `production` refuses plaintext key custody before a key lifecycle rule is reached (WP-2.8).
    let stated = extra
        .iter()
        .any(|(key, _)| *key == SETTING_ASSURANCE_PROFILE);
    let mut settings = vec![(SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:6443")];
    if !stated {
        settings.push((SETTING_ASSURANCE_PROFILE, "development"));
    }
    settings.extend_from_slice(extra);

    config(&settings)
}

/// Returns why a configuration was refused, failing the test if it was not.
fn refusal(config: &Config) -> String {
    format!(
        "{:#}",
        config
            .validate()
            .expect_err("this configuration is refused")
    )
}

#[test]
fn test_generating_material_is_refused_to_a_deployment_that_has_not_said_it_is_a_laptop() {
    let refused = serving(&[(SETTING_AUTOGENERATE, "true")]);

    assert!(refusal(&refused).contains("development"));

    // With both, it is a decision somebody wrote down twice.
    serving(&[
        (SETTING_AUTOGENERATE, "true"),
        (SETTING_DEVELOPMENT_MODE, "true"),
    ])
    .validate()
    .expect("a development deployment may generate what it is missing");
}

/// The Host listener's TLS material, as real files: validation checks the material before it
/// checks the policy, and these tests are about the policy.
fn host_listener_tls(tag: &str, client_ca: bool) -> Vec<(&'static str, String)> {
    let volume = std::env::temp_dir().join(format!(
        "permguard-refusals-admin-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(volume.join("tls")).expect("the fixture directory is created");
    for name in ["server.pem", "server.key", "ca.pem"] {
        std::fs::write(volume.join("tls").join(name), "placeholder").expect("the file is written");
    }
    let mut settings = vec![
        (SETTING_WORKING_DIR, volume.to_string_lossy().into_owned()),
        (SETTING_ADMIN_TLS_CERT, "tls/server.pem".to_owned()),
        (SETTING_ADMIN_TLS_KEY, "tls/server.key".to_owned()),
    ];
    if client_ca {
        settings.push((SETTING_ADMIN_TLS_CLIENT_CA, "tls/ca.pem".to_owned()));
    }
    settings
}

#[test]
fn test_a_host_listener_without_tls_is_refused_wherever_it_binds() {
    // Grants and keys are administered over it (WP-2.5): nothing administrative in the clear.
    for address in ["0.0.0.0:5444", "127.0.0.1:5444"] {
        let why = refusal(&serving(&[
            (SETTING_ADMIN_ADDR, address),
            (SETTING_DEVELOPMENT_MODE, "true"),
        ]));
        assert!(why.contains(address), "{why}");
        assert!(why.contains("admin.tls.cert"), "{why}");
    }
}

#[test]
fn test_a_host_listener_the_world_can_reach_must_demand_a_certificate() {
    // The configuration that reads as fine and hands administration to anyone who can route to it.
    let tls = host_listener_tls("exposed", false);
    let mut settings: Vec<(&str, &str)> = tls
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    settings.push((SETTING_ADMIN_ADDR, "0.0.0.0:5444"));
    settings.push((SETTING_DEVELOPMENT_MODE, "true"));
    let why = refusal(&serving(&settings));

    assert!(why.contains("0.0.0.0:5444"), "{why}");
    assert!(why.contains("client_ca"), "{why}");
}

#[test]
fn test_the_host_listener_advertised_url_is_optional_and_https() {
    let tls = host_listener_tls("advertised", true);
    let mut settings: Vec<(&str, &str)> = tls
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    settings.push((SETTING_ADMIN_ADDR, "0.0.0.0:5444"));
    settings.push((SETTING_ADMIN_ALLOW, "cn:operator"));
    serving(&settings)
        .validate()
        .expect("a mutual listener on every interface needs no advertised URL");

    settings.push((SETTING_ADMIN_ADVERTISED_URL, "http://ops.example.com:5444"));
    let why = refusal(&serving(&settings));
    assert!(why.contains("https"), "{why}");
    // Checked whether or not a listener is configured: a stated URL is a stated URL.
    let why = refusal(&serving(&[(
        SETTING_ADMIN_ADVERTISED_URL,
        "http://ops.example.com:5444",
    )]));
    assert!(why.contains("https"), "{why}");

    settings.pop();
    settings.push((
        SETTING_ADMIN_ADVERTISED_URL,
        "https://ops.example.com:5444/",
    ));
    let config = serving(&settings);
    config.validate().expect("an https URL is accepted");
    assert_eq!(
        config.admin_advertised_url(),
        Some("https://ops.example.com:5444")
    );
}

#[test]
fn test_a_deployment_with_only_the_host_listener_is_legal() {
    // Nothing public, the Server Host surface off: the Host listener alone can be reached.
    let tls = host_listener_tls("alone", false);
    let mut settings: Vec<(&str, &str)> = tls
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    settings.push((SETTING_TELEMETRY_ADDR, "off"));
    settings.push((SETTING_ADMIN_ADDR, "127.0.0.1:5444"));
    settings.push((SETTING_DEVELOPMENT_MODE, "true"));
    settings.push((SETTING_ASSURANCE_PROFILE, "development"));
    config(&settings)
        .validate()
        .expect("the Host listener is a listener");
    assert!(config(&settings).admin_plain_tls_allowed());
}

#[test]
fn test_the_effective_configuration_never_carries_the_rest_of_the_environment() {
    // The environment is a layer, and a layer holds whatever the process was started with.
    let config = Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        ["PERMGUARD_EXTRA_DECLARED"],
        Layers::new()
            .with_file(vec![(
                SETTING_PUBLIC_HTTP_ADDR.to_owned(),
                "0.0.0.0:6443".to_owned(),
            )])
            .with_environment(vec![
                ("PATH".to_owned(), "/usr/bin".to_owned()),
                ("AZURE_CLIENT_SECRET".to_owned(), "hunter2".to_owned()),
                (
                    "DATABASE_URL".to_owned(),
                    "postgres://u:pass@db/x".to_owned(),
                ),
                ("PERMGUARD_NOT_A_SETTING".to_owned(), "x".to_owned()),
                ("PERMGUARD_EXTRA_DECLARED".to_owned(), "declared".to_owned()),
                (SETTING_LOG_LEVEL.to_owned(), "debug".to_owned()),
            ]),
    )
    .expect("the layers build a config");
    let supplied: Vec<(&str, &str, SettingOrigin)> = config.supplied_settings().collect();
    let keys: Vec<&str> = supplied.iter().map(|(key, _, _)| *key).collect();
    assert_eq!(
        keys,
        vec![
            "PERMGUARD_EXTRA_DECLARED",
            SETTING_LOG_LEVEL,
            SETTING_PUBLIC_HTTP_ADDR
        ],
        "only settings this build reads, in key order"
    );
    assert!(
        supplied
            .iter()
            .any(|(key, value, origin)| *key == SETTING_LOG_LEVEL
                && *value == "debug"
                && *origin == SettingOrigin::Environment)
    );
    assert!(
        supplied
            .iter()
            .any(|(key, _, origin)| *key == SETTING_PUBLIC_HTTP_ADDR
                && *origin == SettingOrigin::File)
    );
}

/// BUG-0488: development mode lifts refusals a `production` or `regulated` profile promises, so
/// it is refused under them, naming both settings, before any refusal it would lift is reached.
#[test]
fn test_development_mode_is_refused_under_a_production_profile() {
    for profile in ["production", "regulated"] {
        let why = refusal(&serving(&[
            (SETTING_ASSURANCE_PROFILE, profile),
            (SETTING_DEVELOPMENT_MODE, "true"),
            (SETTING_STORAGE_S3_ENCRYPTION, "none"),
        ]));
        assert!(
            why.contains(SETTING_DEVELOPMENT_MODE) && why.contains(SETTING_ASSURANCE_PROFILE),
            "{profile}: {why}"
        );
        assert!(why.contains(&format!("`{profile}`")), "{profile}: {why}");
    }
    let laptop = serving(&[
        (SETTING_ASSURANCE_PROFILE, "development"),
        (SETTING_DEVELOPMENT_MODE, "true"),
    ]);
    if let Err(error) = laptop.validate() {
        assert!(
            !format!("{error:#}").contains(SETTING_DEVELOPMENT_MODE),
            "development mode stands under the development profile: {error:#}"
        );
    }
}

#[test]
fn test_plain_tls_on_loopback_is_allowed_in_development_only() {
    let tls = host_listener_tls("loopback", false);
    for address in ["127.0.0.1:5444", "localhost:5444", "[::1]:5444"] {
        let mut settings: Vec<(&str, &str)> = tls
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        settings.push((SETTING_ADMIN_ADDR, address));
        let why = refusal(&serving(&settings));
        assert!(why.contains("client_ca"), "{address}: {why}");
        settings.push((SETTING_DEVELOPMENT_MODE, "true"));
        serving(&settings)
            .validate()
            .unwrap_or_else(|error| panic!("{address} was refused in development: {error:#}"));
    }
}

#[test]
fn test_mutual_tls_needs_no_list_of_peers_now_that_a_certificate_grants_nothing() {
    // Real files, because validation checks the material before it checks the policy and this test
    // is about the policy.
    // Unique per process and per thread: a fixed name is shared with every other run.
    let volume = std::env::temp_dir().join(format!(
        "permguard-refusals-mtls-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(volume.join("tls")).expect("the fixture directory is created");
    for name in ["server.pem", "server.key", "ca.pem"] {
        std::fs::write(volume.join("tls").join(name), "placeholder")
            .expect("the fixture is written");
    }
    let volume = volume.to_str().expect("a UTF-8 path");

    let mutual = [
        (SETTING_WORKING_DIR, volume),
        (SETTING_ADMIN_ADDR, "0.0.0.0:6443"),
        (SETTING_ADMIN_TLS_CERT, "tls/server.pem"),
        (SETTING_ADMIN_TLS_KEY, "tls/server.key"),
        (SETTING_ADMIN_TLS_CLIENT_CA, "tls/ca.pem"),
    ];

    // A certificate answers "who is this" and grants nothing by itself: administration is decided
    // by an access token's scopes, and only the bootstrap principal's own certificate acts. So a
    // deployment outside development needs no list of peers, required or optional.
    serving(&mutual)
        .validate()
        .expect("a certificate alone administers nothing");
    let mut optional = mutual.to_vec();
    optional.push((SETTING_ADMIN_TLS_CLIENT_AUTH, "optional"));
    serving(&optional)
        .validate()
        .expect("operators with tokens and no certificate reach the listener");

    // A list of peers still gates the connection when a deployment names one.
    let mut listed = mutual.to_vec();
    listed.push((SETTING_ADMIN_ALLOW, "cn:local-operator"));
    serving(&listed)
        .validate()
        .expect("naming a peer stays a deployment's choice");
}

#[test]
fn test_a_list_of_peers_is_read_one_entry_per_line() {
    let listed = serving(&[(
        SETTING_ADMIN_ALLOW,
        // A distinguished name contains commas, which is why lines separate the entries.
        "cn:first\ndn:CN=second,O=Permguard\n\n",
    )]);

    assert_eq!(listed.admin_allow().len(), 2);
    assert_eq!(listed.admin_allow()[0].to_string(), "cn:first");
    assert_eq!(
        listed.admin_allow()[1].to_string(),
        "dn:CN=second,O=Permguard"
    );
}

#[test]
fn test_a_peer_that_cannot_be_read_stops_the_start_rather_than_being_skipped() {
    // Silently dropping an unreadable entry would produce a shorter allowlist than the one written,
    // which is a configuration that denies people for reasons nobody can see.
    let error = Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        NO_DECLARED,
        Layers::new().with_file(vec![(
            SETTING_ADMIN_ALLOW.to_owned(),
            "sha256:nonsense".to_owned(),
        )]),
    )
    .expect_err("an unreadable entry is refused");

    assert!(format!("{error:#}").contains("64 hexadecimal"));
}

#[test]
fn test_a_key_that_would_never_get_a_turn_is_refused() {
    // Published for a day, replaced after an hour: the successor is superseded before it signs, and
    // the deployment would discover it a month later.
    let backwards = serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "1d"),
        (SETTING_KEYS_ROTATE_EVERY, "1h"),
        (SETTING_KEYS_RETAIN, "30d"),
    ]);

    assert!(refusal(&backwards).contains("never get a turn"));
}

#[test]
fn test_a_retention_shorter_than_the_rotation_is_refused() {
    // Keys replaced every thirty days and kept for one leaves twenty-nine days of signatures with no
    // published key to verify against — which is indistinguishable from forgery to whoever holds one.
    let forgetful = serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "1h"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
        (SETTING_KEYS_RETAIN, "1d"),
    ]);

    assert!(refusal(&forgetful).contains("no published key"));
}

#[test]
fn test_an_enabled_ring_whose_lifecycle_was_never_stated_is_refused() {
    // Signing policy is security, so it must be stated, not defaulted: an operations ring turned on
    // without a lifecycle would otherwise rotate on windows nobody chose. The refusal names the first
    // knob it is missing rather than inventing one.
    let undeclared = serving(&[(SETTING_KEYS_ENABLED, "true")]);
    assert!(
        refusal(&undeclared).contains("`operations.keys.publish_ahead` is not set"),
        "{}",
        refusal(&undeclared)
    );

    // Stating two of the three is still short: each knob is required on its own.
    let partial = serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "1h"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
    ]);
    assert!(
        refusal(&partial).contains("`operations.keys.retain` is not set"),
        "{}",
        refusal(&partial)
    );
}

#[test]
fn test_a_key_published_inside_the_cache_age_and_the_clock_skew_is_refused() {
    // WP-3.1: 300 s of key-set cache and 30 s of clock skew; a key published 320 s ahead starts
    // signing while a verifier whose clock runs behind still holds a set without it.
    let early = serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "320s"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
        (SETTING_KEYS_RETAIN, "365d"),
    ]);
    assert!(
        refusal(&early).contains("clocks may differ"),
        "{}",
        refusal(&early)
    );
    serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "330s"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
        (SETTING_KEYS_RETAIN, "365d"),
    ])
    .validate()
    .expect("the cache age and the skew are covered");
}

#[test]
fn test_a_key_retention_shorter_than_the_audit_retention_is_refused() {
    // WP-3.1: a retired key leaves the published set after `retain`; a seal kept for longer would
    // outlive the key that verifies it.
    let short = serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "1h"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
        (SETTING_KEYS_RETAIN, "60d"),
        (SETTING_AUDIT_RETENTION, "90d"),
    ]);
    assert!(
        refusal(&short).contains("outlive the key"),
        "{}",
        refusal(&short)
    );
}

#[test]
fn test_a_security_audit_retention_under_one_day_is_refused() {
    // WP-3.7: retention deletes whole sealed days.
    let short = serving(&[(SETTING_AUDIT_RETENTION_SECURITY, "12h")]);
    assert!(
        refusal(&short).contains("under one day"),
        "{}",
        refusal(&short)
    );
    serving(&[(SETTING_AUDIT_RETENTION_SECURITY, "1d")])
        .validate()
        .expect("a day is accepted");
}

#[test]
fn test_a_sound_key_lifecycle_is_accepted() {
    serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "1h"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
        (SETTING_KEYS_RETAIN, "365d"),
    ])
    .validate()
    .expect("the defaults a deployment would write are accepted");
}

#[test]
fn test_a_revocation_list_with_nothing_to_revoke_against_is_refused() {
    // Naming a list without a client authority reads as stricter than it is: the file is configured,
    // nobody is checked against it, and the deployment believes otherwise.
    let pointless = serving(&[
        (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
        (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
        (SETTING_PUBLIC_TLS_CRL, "tls/ca.crl"),
    ]);

    assert!(refusal(&pointless).contains("no client authority"));
}

#[test]
fn test_durations_are_read_in_the_units_a_deployment_writes_them_in() {
    let written = serving(&[
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_KEYS_PUBLISH_AHEAD, "90m"),
        (SETTING_KEYS_ROTATE_EVERY, "2d"),
        (SETTING_KEYS_RETAIN, "8760h"),
        (SETTING_AUDIT_RETENTION, "90d"),
        (SETTING_TLS_RELOAD_INTERVAL, "45"),
    ]);

    assert_eq!(written.keys_publish_ahead().as_secs(), 90 * 60);
    assert_eq!(written.keys_rotate_every().as_secs(), 2 * 86_400);
    assert_eq!(written.keys_retain().as_secs(), 8_760 * 3_600);
    assert_eq!(written.audit_retention().as_secs(), 90 * 86_400);
    // No suffix means seconds, which is what every other tool assumes.
    assert_eq!(written.tls_reload_interval().as_secs(), 45);
}

#[test]
fn test_transport_material_is_re_read_unless_a_deployment_says_otherwise() {
    let default = serving(&[
        (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
        (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
    ]);

    // On by default: the failure mode of not reloading is a certificate that expires on a Sunday.
    assert!(default.tls_reload());
    assert!(default.public_tls().and_then(|tls| tls.reload()).is_some());

    let pinned = serving(&[
        (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
        (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
        (SETTING_TLS_RELOAD, "false"),
    ]);

    assert!(pinned.public_tls().and_then(|tls| tls.reload()).is_none());
}

#[test]
fn test_the_volume_is_where_everything_the_configuration_names_resolves() {
    let deployed = serving(&[
        (SETTING_WORKING_DIR, "/var/lib/permguard"),
        (SETTING_KEYS_ENABLED, "true"),
        (SETTING_AUDIT_SINK, "file"),
        (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
        (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
    ]);

    assert_eq!(
        deployed.keys_directory(),
        std::path::Path::new("/var/lib/permguard/operations/keys")
    );
    assert_eq!(
        deployed.audit_directory(),
        std::path::Path::new("/var/lib/permguard/operations/audit")
    );
    assert_eq!(
        deployed.secrets_directory(),
        std::path::Path::new("/var/lib/permguard/operations/secrets")
    );
    assert_eq!(
        deployed
            .public_tls()
            .expect("it is configured")
            .certificate(),
        std::path::Path::new("/var/lib/permguard/tls/server.pem")
    );
}

#[test]
fn test_the_custody_rules_refuse_what_cannot_hold_a_key() {
    // WP-3.2: a remote KMS never signs while a request waits, on either Plane's ring.
    let kms = [
        (SETTING_KEYS_KMS_ADDRESS, "https://vault.example:8200"),
        (SETTING_KEYS_KMS_TOKEN_REF, "vault-token"),
    ];
    for plane in [SETTING_DATA_KEYS_ENABLED, SETTING_CONTROL_KEYS_ENABLED] {
        let mut remote = vec![(SETTING_KEYS_CUSTODY, "kms"), (plane, "true")];
        remote.extend_from_slice(&kms);
        assert!(
            refusal(&serving(&remote)).contains("signs while a request waits"),
            "{plane}"
        );
    }
    // The identity and operations rings may be remote while the Host records no decisions and no
    // events (TS-4: `host.operations` signs a stream's run on the decision path); data.attest
    // stays local.
    let mut split = vec![
        (SETTING_KEYS_CUSTODY, "file"),
        (SETTING_KEYS_IDENTITY_CUSTODY, "kms"),
        (SETTING_KEYS_OPERATIONS_CUSTODY, "kms"),
        (SETTING_DATA_KEYS_ENABLED, "true"),
    ];
    split.extend_from_slice(&kms);
    let config = serving(&split);
    config.validate().expect("remote off the request path");
    assert_eq!(config.keys_custody_of("host.identity"), KeyCustody::Kms);
    assert_eq!(config.keys_custody_of("data.attest"), KeyCustody::File);

    for (name, settings, says) in [
        (
            "a kms without its address",
            vec![
                (SETTING_KEYS_IDENTITY_CUSTODY, "kms"),
                (SETTING_KEYS_KMS_TOKEN_REF, "t"),
            ],
            SETTING_KEYS_KMS_ADDRESS,
        ),
        (
            "a kms over plain HTTP",
            vec![
                (SETTING_KEYS_IDENTITY_CUSTODY, "kms"),
                (SETTING_KEYS_KMS_ADDRESS, "http://vault:8200"),
                (SETTING_KEYS_KMS_TOKEN_REF, "t"),
            ],
            "https",
        ),
        (
            "a kms without a token",
            vec![
                (SETTING_KEYS_IDENTITY_CUSTODY, "kms"),
                (SETTING_KEYS_KMS_ADDRESS, "https://vault:8200"),
            ],
            SETTING_KEYS_KMS_TOKEN_REF,
        ),
        (
            "a token without its module",
            vec![(SETTING_KEYS_IDENTITY_CUSTODY, "pkcs11")],
            SETTING_KEYS_PKCS11_MODULE,
        ),
        (
            "a KEK version that is not vN",
            vec![(SETTING_KEYS_KEK_VERSION, "2")],
            "vN",
        ),
        (
            "half a KEK rotation",
            vec![(SETTING_KEYS_PREVIOUS_KEK_REF, "old")],
            SETTING_KEYS_PREVIOUS_KEK_VERSION,
        ),
        (
            "a rotation to the same KEK",
            vec![
                (SETTING_KEYS_KEK_REF, "kek"),
                (SETTING_KEYS_PREVIOUS_KEK_REF, "kek"),
                (SETTING_KEYS_PREVIOUS_KEK_VERSION, "v1"),
            ],
            "is the current one",
        ),
        (
            "regulated keys in files",
            vec![(SETTING_ASSURANCE_PROFILE, "regulated")],
            "PKCS#11 token or a KMS",
        ),
    ] {
        let why = format!(
            "{:#}",
            serving(&settings)
                .validate()
                .expect_err(&format!("{name} is refused"))
        );
        assert!(why.contains(says), "{name}: {why}");
    }
    let unknown = Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        NO_DECLARED,
        Layers::new().with_file(vec![(SETTING_KEYS_CUSTODY.to_owned(), "vault".to_owned())]),
    )
    .expect_err("not a custody");
    assert!(format!("{unknown:#}").contains("pkcs11"));
}

#[test]
fn test_the_custody_defaults_follow_the_profile() {
    let development = serving(&[]);
    assert_eq!(development.keys_custody(), KeyCustody::Development);
    let production = serving(&[(SETTING_ASSURANCE_PROFILE, "production")]);
    assert_eq!(production.keys_custody(), KeyCustody::File);
    assert_eq!(production.keys_kek_provider(), KekProvider::Secret);
    assert_eq!(production.keys_kek_version(), "v1");
    assert_eq!(production.keys_kms_mount(), "transit");
}

#[test]
fn test_a_telemetry_listener_on_a_public_address_without_tls_is_refused_from_production() {
    // WP-2.11: the telemetry class stays inside the host and its private networks unless it
    // serves TLS; development keeps the startup report.
    for address in ["203.0.113.7:5443", "[2001:db8::7]:5443"] {
        for profile in ["production", "regulated"] {
            let why = refusal(&serving(&[
                (SETTING_ASSURANCE_PROFILE, profile),
                (SETTING_TELEMETRY_ADDR, address),
            ]));
            assert!(why.contains(address), "{profile}: {why}");
            assert!(why.contains("host.tls.cert"), "{profile}: {why}");
        }
        serving(&[(SETTING_TELEMETRY_ADDR, address)])
            .validate()
            .unwrap_or_else(|error| panic!("{address} in development: {error:#}"));
    }
}

#[test]
fn test_a_telemetry_listener_on_a_wildcard_private_or_named_address_starts() {
    for address in [
        "0.0.0.0:5443",
        "[::]:5443",
        "127.0.0.1:5443",
        "10.0.0.7:5443",
        "192.168.1.9:5443",
        "[fd00::7]:5443",
        "permguard:5443",
    ] {
        serving(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            (SETTING_TELEMETRY_ADDR, address),
        ])
        .validate()
        .unwrap_or_else(|error| panic!("{address} was refused: {error:#}"));
    }
}

#[test]
fn test_the_host_listener_takes_no_upstream_termination() {
    // WP-2.11: a peer session signs this process's own exporter, so no setting lets the Host
    // listener sit behind a terminating proxy; the public surface may say so, never beside TLS.
    let refused = permguard_core::ConfigFile::parse(
        "admin:\n  addr: 127.0.0.1:5444\n  tls:\n    terminated_upstream: true\n",
    )
    .expect_err("the Host listener never serves behind one");
    assert!(
        format!("{refused:#}").contains("admin.tls.terminated_upstream"),
        "{refused:#}"
    );
    let refused =
        permguard_core::ConfigFile::parse("admin:\n  tls:\n    allow: [\"cn:operator\"]\n")
            .expect_err("read nowhere");
    assert!(
        format!("{refused:#}").contains("admin.allow"),
        "{refused:#}"
    );
    let file =
        permguard_core::ConfigFile::parse("public:\n  tls:\n    terminated_upstream: true\n")
            .expect("the public surface may declare it");
    assert!(
        file.settings().contains(&(
            SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM.to_owned(),
            "true".to_owned()
        )),
        "{:?}",
        file.settings()
    );
    let why = refusal(&serving(&[
        (SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM, "true"),
        (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
        (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
    ]));
    assert!(why.contains("public.tls.terminated_upstream"), "{why}");
}

/// The `authority.tokens` custody, when stated, is the ring's own and is held to the profile's
/// rules like any ring: plaintext is a relaxation `production` refuses.
#[test]
fn a_stated_authority_tokens_custody_is_read_and_held_to_the_profile() {
    let config = serving(&[(SETTING_KEYS_TOKENS_CUSTODY, "kms")]);
    assert_eq!(config.keys_custody_of("authority.tokens"), KeyCustody::Kms);
    assert!(config.keys_tokens_custody_stated());
    assert!(
        config
            .keys_custodies()
            .contains(&("authority.tokens", KeyCustody::Kms))
    );
    // Unstated, it is the Host's custody and listed nowhere: the composition opens it.
    let unstated = serving(&[]);
    assert!(!unstated.keys_tokens_custody_stated());
    assert!(
        unstated
            .keys_custodies()
            .iter()
            .all(|(ring, _)| *ring != "authority.tokens")
    );
    assert_eq!(
        unstated.keys_custody_of("authority.tokens"),
        unstated.keys_custody()
    );
    let plaintext = serving(&[
        (SETTING_ASSURANCE_PROFILE, "production"),
        (SETTING_KEYS_CUSTODY, "file"),
        (SETTING_KEYS_TOKENS_CUSTODY, "development"),
    ]);
    assert!(
        plaintext
            .relaxations_in_force()
            .contains(&permguard_core::assurance::Relaxation::CustodyPlaintext)
    );
}

/// TD-5: a join from an invitation names its file and its coordinator's pin, both or neither, and
/// may take them from two layers: the pin in the file, each replica's invitation from its
/// environment.
#[test]
fn a_join_names_its_invitation_and_its_pin_from_any_layer() {
    let pin = format!("sha256:{}", "AB".repeat(32));
    let layered = Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        NO_DECLARED,
        Layers::new()
            .with_file(vec![
                (SETTING_HOST_JOIN_PIN_FINGERPRINT.to_owned(), pin.clone()),
                (
                    SETTING_HOST_JOIN_GROUPS.to_owned(),
                    "payments, eu, payments".to_owned(),
                ),
            ])
            .with_environment(vec![(
                SETTING_HOST_JOIN_INVITATION_FILE.to_owned(),
                "/var/run/permguard/join/control-2, /var/run/permguard/join/data-2".to_owned(),
            )]),
    )
    .expect("a join from two layers");
    let join = layered.host_join().expect("a join");
    assert_eq!(
        join.invitation_files,
        [
            std::path::PathBuf::from("/var/run/permguard/join/control-2"),
            std::path::PathBuf::from("/var/run/permguard/join/data-2")
        ]
    );
    assert_eq!(join.pin_fingerprint, pin.to_ascii_lowercase());
    assert_eq!(join.groups, ["eu", "payments"]);
    assert!(config(&[]).host_join().is_none(), "none unless configured");

    let refused = |settings: &[(&str, &str)]| {
        Config::from_layers(
            BuildSettings::new("1.2.3", "2026", "Build Holder"),
            NO_DECLARED,
            Layers::new().with_file(
                settings
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect::<Vec<_>>(),
            ),
        )
        .expect_err("refused")
        .to_string()
    };
    assert!(
        refused(&[(SETTING_HOST_JOIN_INVITATION_FILE, "/i")]).contains("pins its coordinator"),
        "an invitation without its pin"
    );
    assert!(
        refused(&[(SETTING_HOST_JOIN_PIN_FINGERPRINT, &pin)]).contains("name its invitation"),
        "a pin without its invitation"
    );
    assert!(
        refused(&[
            (SETTING_HOST_JOIN_INVITATION_FILE, "/i"),
            (SETTING_HOST_JOIN_PIN_FINGERPRINT, "sha256:short"),
        ])
        .contains("sha256:<64 hex>"),
        "a pin that is no fingerprint"
    );
    assert!(
        refused(&[
            (SETTING_HOST_JOIN_INVITATION_FILE, "/i"),
            (SETTING_HOST_JOIN_PIN_FINGERPRINT, &pin),
            (SETTING_HOST_JOIN_GROUPS, "eu, Payments"),
        ])
        .contains("not a group name"),
        "a group the membership would refuse, refused at start"
    );
    assert!(
        refused(&[
            (SETTING_HOST_JOIN_INVITATION_FILE, "/i"),
            (SETTING_HOST_JOIN_PIN_FINGERPRINT, &pin),
            (SETTING_HOST_JOIN_NAME, "billing 0"),
        ])
        .contains("not a member name"),
        "a name the membership would refuse, refused at start"
    );
    assert!(
        refused(&[(SETTING_HOST_JOIN_NAME, "dp-a")]).contains("are a join's"),
        "a name with no join"
    );
}

/// A server with no listener at all can only be a mistake, and is refused. A process embedded in
/// an application is reached by it and binds none: the composition that embeds says so, and no
/// setting can.
#[test]
fn test_a_process_with_no_listener_is_refused_unless_a_composition_embeds_it() {
    let unreachable = config(&[
        (SETTING_ASSURANCE_PROFILE, "development"),
        (SETTING_TELEMETRY_ADDR, "off"),
    ]);

    assert!(refusal(&unreachable).contains("defines no listen address at all"));
    assert!(!unreachable.is_embedded());

    let embedded = unreachable.embedded();
    assert!(embedded.is_embedded());
    embedded
        .validate()
        .expect("an embedded process binds no listener by design");
}
