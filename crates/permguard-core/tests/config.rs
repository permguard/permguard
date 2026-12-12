// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How the configuration layers resolve, driven from outside the crate.
//!
//! Here rather than beside the code because precedence is the kind of thing that needs a table of
//! cases to be convincing: five layers, each overwriting only what it actually declares. Every case
//! is three lines, and there are thirty of them.

use std::time::Duration;

use permguard_core::config::*;
use permguard_core::{
    BuildSettings, ClaimMapping, Config, EXCHANGE_ON_UNMATCHED_SCOPE_REJECT,
    EXCHANGE_SOURCE_FORMAT_JWT, EXCHANGE_SOURCE_OAUTH_ACCESS_TOKEN, ExchangeProfileClaims,
    ExchangeProfileConfig, ExchangeProfilePrivileges, ExchangeProfileSource,
    ExchangeTokenValidation, LogFormat, LogLevel, PrivilegeEmit, PrivilegeRule, RealmInput,
    TlsVersion, TokenInitialExpiryPolicy, TrustedAttesterConfig,
};

/// The extra-settings layer of a build that declares none.
const NO_DECLARED: [&str; 0] = [];
const CONTROL_HTTP_ADDR: &str = "PERMGUARD_CONTROL_HTTP_ADDR";
const CONTROL_HTTP_ENABLED: &str = "PERMGUARD_CONTROL_HTTP_ENABLED";

fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn build_settings() -> BuildSettings {
    BuildSettings::new("1.2.3", "2026", "Build Holder")
}

/// Builds a config from the three input layers, failing the test on an unreadable value.
///
/// The parameters are in precedence order — file, then environment, then command line — so a call
/// reads the same way the layers apply.
fn config(file: &[(&str, &str)], env: &[(&str, &str)], cli: &[(&str, &str)]) -> Config {
    Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new()
            .with_file(pairs(file))
            .with_environment(pairs(env))
            .with_command_line(pairs(cli)),
    )
    .expect("the layers build a config")
}

/// Builds a config for a build that declares extra setting keys.
fn declaring(
    declared: &[&str],
    file: &[(&str, &str)],
    env: &[(&str, &str)],
    cli: &[(&str, &str)],
) -> Config {
    Config::from_layers(
        build_settings(),
        declared.to_vec(),
        Layers::new()
            .with_file(pairs(file))
            .with_environment(pairs(env))
            .with_command_line(pairs(cli)),
    )
    .expect("the layers build a config")
}

fn servable() -> Config {
    // `development`: the rules these tests reach are not the profile's, and a realm's token ring,
    // on by default, is plaintext custody that `production` refuses until WP-3.2.
    config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ASSURANCE_PROFILE, "development"),
        ],
        &[],
        &[],
    )
}

#[test]
fn test_from_layers_uses_build_metadata_after_defaults() {
    let config = config(&[], &[], &[]);

    assert_eq!(config.version(), "1.2.3");
    assert_eq!(config.copyright_year(), "2026");
    assert_eq!(config.copyright_holder(), "Build Holder");
}

#[test]
fn test_absent_values_do_not_overwrite_existing_values() {
    let config = config(&[], &[(SETTING_COPYRIGHT_HOLDER, "Env Holder")], &[]);

    assert_eq!(config.version(), "1.2.3");
    assert_eq!(config.copyright_year(), "2026");
    assert_eq!(config.copyright_holder(), "Env Holder");
}

#[test]
fn test_layers_are_applied_in_default_build_file_environment_cli_order() {
    // One setting declared by every layer at once, so the winner names the order outright. The build
    // metadata supplies the version, and each layer after it overwrites what the one before said.
    let every_layer = config(
        &[(SETTING_VERSION, "from-the-file")],
        &[(SETTING_VERSION, "from-the-environment")],
        &[(SETTING_VERSION, "from-the-command-line")],
    );
    assert_eq!(every_layer.version(), "from-the-command-line");

    // Take the last layer away, and the one before it wins — down to the build metadata.
    let without_cli = config(
        &[(SETTING_VERSION, "from-the-file")],
        &[(SETTING_VERSION, "from-the-environment")],
        &[],
    );
    assert_eq!(without_cli.version(), "from-the-environment");

    let file_only = config(&[(SETTING_VERSION, "from-the-file")], &[], &[]);
    assert_eq!(file_only.version(), "from-the-file");

    let nothing = config(&[], &[], &[]);
    assert_eq!(
        nothing.version(),
        "1.2.3",
        "the build metadata is the floor"
    );
}

#[test]
fn test_the_environment_overwrites_the_file_and_is_overwritten_by_the_command_line() {
    // The rule that matters in practice: a file travels with the build — baked into an image, copied
    // between environments — and the environment is set by whoever is running this instance. When
    // they disagree, the one that knows something the other could not is the environment.
    let config = config(
        &[
            (SETTING_VERSION, "file-version"),
            (SETTING_COPYRIGHT_HOLDER, "File Holder"),
        ],
        &[(SETTING_VERSION, "env-version")],
        &[(SETTING_COPYRIGHT_HOLDER, "CLI Holder")],
    );

    assert_eq!(config.version(), "env-version");
    assert_eq!(config.copyright_year(), "2026");
    assert_eq!(config.copyright_holder(), "CLI Holder");
}

#[test]
fn test_unknown_inputs_do_not_change_typed_config() {
    let with_noise = config(
        &[("unknown", "file")],
        &[("PATH", "/usr/bin")],
        &[("other", "cli")],
    );
    let without = config(&[], &[], &[]);

    assert_eq!(with_noise.version(), without.version());
    assert_eq!(with_noise.copyright_holder(), without.copyright_holder());
    assert_eq!(with_noise.public_http_addr(), without.public_http_addr());
    assert_eq!(with_noise.admin_addr(), without.admin_addr());
    assert_eq!(with_noise.log_level(), without.log_level());
    assert_eq!(with_noise.log_format(), without.log_format());
}

#[test]
fn test_a_registered_section_reads_back_as_its_own_type() {
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Feature {
        enabled: bool,
    }

    impl permguard_core::ConfigSection for Feature {
        const NAME: &'static str = "feature";
    }

    let plain = config(&[], &[], &[]);
    assert!(plain.section::<Feature>().is_none());

    let with_section = plain.with_section(Feature { enabled: true });
    assert!(
        with_section
            .section::<Feature>()
            .expect("the section is kept")
            .enabled
    );
    assert_eq!(
        with_section.section_names().collect::<Vec<_>>(),
        vec!["feature"]
    );
}

#[test]
fn test_listen_addresses_have_no_built_in_default() {
    let config = config(&[], &[], &[]);

    assert_eq!(config.public_http_addr(), None);
    assert_eq!(config.telemetry_addr(), None);
    assert_eq!(config.admin_addr(), None);
}

#[test]
fn test_command_line_addresses_override_the_configuration_file() {
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_PUBLIC_GRPC_ADDR, "0.0.0.0:5556"),
            (SETTING_ADMIN_ADDR, "127.0.0.1:5557"),
        ],
        &[],
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "127.0.0.1:9999"),
            (SETTING_PUBLIC_GRPC_ADDR, "127.0.0.1:9998"),
        ],
    );

    assert_eq!(config.public_http_addr(), Some("127.0.0.1:9999"));
    assert_eq!(config.public_grpc_addr(), Some("127.0.0.1:9998"));
    assert_eq!(config.admin_addr(), Some("127.0.0.1:5557"));
}

#[test]
fn test_public_http_and_grpc_can_be_served_independently() {
    let split = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_PUBLIC_GRPC_ADDR, "0.0.0.0:5557"),
        ],
        &[],
        &[],
    );

    assert_eq!(split.public_http_addr(), Some("0.0.0.0:5556"));
    assert_eq!(split.public_grpc_addr(), Some("0.0.0.0:5557"));
    assert!(split.validate().is_ok());

    let grpc_only = config(
        &[
            (SETTING_PUBLIC_HTTP_ENABLED, "false"),
            (SETTING_PUBLIC_GRPC_ADDR, "0.0.0.0:5557"),
        ],
        &[],
        &[],
    );

    assert_eq!(grpc_only.public_http_addr(), None);
    assert_eq!(grpc_only.public_grpc_addr(), Some("0.0.0.0:5557"));
    assert!(grpc_only.validate().is_ok());
}

#[test]
fn test_validate_accepts_a_config_with_a_public_address() {
    assert!(servable().validate().is_ok());
}

#[test]
fn test_validate_rejects_a_config_with_no_listen_address_at_all() {
    // Nothing public, the Server Host surface switched off, no Host listener: nothing to reach.
    let config = config(&[(SETTING_TELEMETRY_ADDR, "off")], &[], &[]);

    let error = config.validate().expect_err("no listen address is invalid");
    assert!(format!("{error}").contains("no listen address"));
}

#[test]
fn test_validate_accepts_a_host_only_config() {
    // Zero planes is a legal deployment: the Server Host surface alone satisfies validation.
    let config = config(&[(SETTING_TELEMETRY_ADDR, "0.0.0.0:5443")], &[], &[]);

    assert!(config.validate().is_ok());
}

#[test]
fn test_the_host_surface_opt_out_reads_back_as_no_address() {
    let config = config(&[(SETTING_TELEMETRY_ADDR, "off")], &[], &[]);

    assert_eq!(config.telemetry_addr(), None);
    // And `off` alone is a process nothing can reach, so it does not validate.
    assert!(config.validate().is_err());
}

#[test]
fn test_validate_accepts_a_declared_plane_address() {
    let config = declaring(
        &[CONTROL_HTTP_ADDR],
        &[(CONTROL_HTTP_ADDR, "127.0.0.1:6443")],
        &[],
        &[],
    );

    config.validate().expect("the plane address is servable");
}

#[test]
fn test_validate_rejects_a_disabled_declared_plane_address() {
    let config = declaring(
        &[CONTROL_HTTP_ENABLED, CONTROL_HTTP_ADDR],
        &[
            (CONTROL_HTTP_ENABLED, "false"),
            (CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
        ],
        &[],
        &[],
    );

    assert!(config.validate().is_err());
}

#[test]
fn test_the_public_surface_has_one_address_and_tls_is_a_property_of_it() {
    // There is no second address for "the same surface, but encrypted": whether it is HTTP or HTTPS
    // is decided by `public.tls`. A surface that accepted an https address and never bound it would be
    // a configuration that looks served and is not.
    let plain = config(&[(SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556")], &[], &[]);
    assert!(plain.validate().is_ok());
    assert!(plain.public_tls().is_none());

    let secured = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_PUBLIC_TLS_CERT, "/nonexistent/server.pem"),
            (SETTING_PUBLIC_TLS_KEY, "/nonexistent/server.key"),
        ],
        &[],
        &[],
    );
    assert_eq!(secured.public_http_addr(), Some("0.0.0.0:5556"));
    assert!(secured.public_tls().is_some());
}

#[test]
fn test_validate_rejects_a_blank_declared_address() {
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ADMIN_ADDR, "   "),
        ],
        &[],
        &[],
    );

    let error = config.validate().expect_err("a blank address is invalid");
    assert!(format!("{error}").contains("admin"));
}

#[test]
fn test_the_shutdown_budget_defaults_to_what_kubernetes_gives_a_pod() {
    assert_eq!(
        config(&[], &[], &[]).shutdown_timeout(),
        Duration::from_secs(30)
    );
}

#[test]
fn test_the_drain_takes_part_of_the_budget_and_never_all_of_it() {
    let defaults = config(&[], &[], &[]);
    assert_eq!(defaults.shutdown_drain_timeout(), Duration::from_secs(25));
    assert!(defaults.shutdown_drain_timeout() < defaults.shutdown_timeout());

    let set = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:6443"),
            (SETTING_SHUTDOWN_TIMEOUT, "60s"),
            (SETTING_SHUTDOWN_DRAIN_TIMEOUT, "50s"),
        ],
        &[],
        &[],
    );
    assert_eq!(set.shutdown_drain_timeout(), Duration::from_secs(50));
    set.validate().expect("a drain inside the budget validates");

    for drain in ["30s", "45s", "29500ms"] {
        let refused = config(
            &[
                (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:6443"),
                (SETTING_SHUTDOWN_DRAIN_TIMEOUT, drain),
            ],
            &[],
            &[],
        );
        let error = refused
            .validate()
            .expect_err("a drain as long as the budget leaves nothing to release with");
        assert!(
            format!("{error}").contains("shutdown.drain_timeout"),
            "{error}"
        );
    }
}

/// The listeners keep serving after readiness goes false while an orchestrator removes the
/// endpoint: nothing by default, inside the drain when set, refused when it would take all of it.
#[test]
fn test_the_deregistration_delay_is_zero_by_default_and_inside_the_drain() {
    let defaults = config(&[], &[], &[]);
    assert_eq!(defaults.shutdown_deregister_delay(), Duration::ZERO);

    let set = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:6443"),
            (SETTING_SHUTDOWN_DEREGISTER_DELAY, "3s"),
        ],
        &[],
        &[],
    );
    assert_eq!(set.shutdown_deregister_delay(), Duration::from_secs(3));
    set.validate().expect("a delay inside the drain validates");

    for delay in ["25s", "40s"] {
        let refused = config(
            &[
                (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:6443"),
                (SETTING_SHUTDOWN_DEREGISTER_DELAY, delay),
            ],
            &[],
            &[],
        );
        let error = refused
            .validate()
            .expect_err("a delay as long as the drain leaves the drain nothing");
        assert!(
            format!("{error}").contains("shutdown.deregister_delay"),
            "{error}"
        );
    }
}

#[test]
fn test_a_shutdown_budget_is_read_in_seconds_minutes_or_hours() {
    let cases = [("45", 45), ("45s", 45), ("2m", 120), ("1h", 3600)];

    for (written, seconds) in cases {
        assert_eq!(
            config(&[(SETTING_SHUTDOWN_TIMEOUT, written)], &[], &[]).shutdown_timeout(),
            Duration::from_secs(seconds),
            "reading {written}"
        );
    }
}

#[test]
fn test_an_unreadable_shutdown_budget_is_an_error() {
    // The empty string is absent, not unreadable: that case is covered above.
    for written in ["soon", "0", "-5", "   "] {
        assert!(
            Config::from_layers(
                build_settings(),
                NO_DECLARED,
                Layers::new()
                    .with_file(pairs(&[(SETTING_SHUTDOWN_TIMEOUT, written)]))
                    .with_environment(pairs(&[]))
                    .with_command_line(pairs(&[])),
            )
            .is_err(),
            "`{written}` should not be a budget"
        );
    }
}

#[test]
fn test_without_an_issuer_a_public_url_is_the_path_itself() {
    let config = config(&[], &[], &[]);

    assert!(config.issuer().is_none());
    assert_eq!(
        config.public_url("/.well-known/jwks.json"),
        "/.well-known/jwks.json"
    );
    assert_eq!(config.public_path_prefix(), "");
}

#[test]
fn test_an_issuer_makes_public_urls_absolute() {
    let config = config(
        &[(SETTING_ISSUER, "https://login.example.com/permguard")],
        &[],
        &[],
    );

    assert_eq!(
        config.public_url("/.well-known/jwks.json"),
        "https://login.example.com/permguard/.well-known/jwks.json"
    );
}

#[test]
fn test_a_trailing_slash_on_the_issuer_never_doubles_up() {
    let config = config(&[(SETTING_ISSUER, "https://login.example.com/")], &[], &[]);

    assert_eq!(
        config.public_url("/.well-known/jwks.json"),
        "https://login.example.com/.well-known/jwks.json"
    );
}

#[test]
fn test_an_issuer_that_offers_no_protection_is_refused() {
    // The issuer is a public identity clients fetch keys from — RFC 8414 requires https — so a
    // plaintext one is refused outside development, and loopback is not an exception: nobody
    // advertises a loopback issuer to real clients.
    for plaintext in ["http://login.example.com", "http://localhost:6443"] {
        let refused = config(
            &[
                (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
                (SETTING_ISSUER, plaintext),
            ],
            &[],
            &[],
        );
        let error = refused
            .validate()
            .expect_err("a plaintext issuer is refused in production");
        assert!(format!("{error}").contains("not https"), "{error}");
    }

    // Development mode is the single switch that relaxes it, the same one every other relaxation is
    // justified against — a local run over http on localhost is exactly what it is for.
    let local = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ISSUER, "http://localhost:6443"),
            (SETTING_DEVELOPMENT_MODE, "true"),
            // Development mode stands only under its own profile (BUG-0488).
            (SETTING_ASSURANCE_PROFILE, "development"),
        ],
        &[],
        &[],
    );
    assert!(local.validate().is_ok(), "development mode permits http");
}

#[test]
fn test_a_realm_issuer_is_held_to_the_same_https_rule_as_the_server() {
    // A realm's own issuer is a public identity too, so a plaintext one is refused in production —
    // the check reaches each realm, not only the deployment's public URL.
    let refused = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            issuer: Some("http://acme.example.com".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");
    let error = refused
        .validate()
        .expect_err("a plaintext realm issuer is refused");
    let error = format!("{error}");
    assert!(error.contains("realm `acme`"), "{error}");
    assert!(error.contains("not https"), "{error}");
}

#[test]
fn test_a_path_prefix_has_to_look_like_a_path() {
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_PUBLIC_PATH_PREFIX, "permguard"),
        ],
        &[],
        &[],
    );

    let error = config.validate().expect_err("a prefix without a slash");
    assert!(format!("{error}").contains("does not start with a slash"));
}

#[test]
fn test_an_empty_value_means_the_setting_was_never_supplied() {
    // How a Taskfile or a container manifest expresses "not this time" for an optional setting.
    let config = config(
        &[],
        &[
            (SETTING_PUBLIC_TLS_CERT, ""),
            (SETTING_PUBLIC_TLS_KEY, ""),
            (SETTING_LOG_LEVEL, ""),
        ],
        &[],
    );

    assert!(config.public_tls().is_none());
    assert_eq!(config.log_level(), LogLevel::Info, "the default survives");
}

#[test]
fn test_whitespace_is_not_empty_because_it_is_a_typo() {
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ADMIN_ADDR, "   "),
        ],
        &[],
        &[],
    );

    assert!(
        config.validate().is_err(),
        "a blank address should be reported, not quietly dropped"
    );
}

#[test]
fn test_a_surface_without_tls_settings_serves_in_the_clear() {
    let config = config(&[], &[], &[]);

    assert!(config.public_tls().is_none());
    assert!(config.admin_tls().is_none());
    assert!(config.telemetry_tls().is_none());
}

#[test]
fn test_tls_material_is_read_per_surface_and_defaults_to_the_modern_floor() {
    let config = config(
        &[
            (SETTING_PUBLIC_TLS_CERT, "/tls/public.pem"),
            (SETTING_PUBLIC_TLS_KEY, "/tls/public.key"),
            (SETTING_ADMIN_TLS_CERT, "/tls/admin.pem"),
            (SETTING_ADMIN_TLS_KEY, "/tls/admin.key"),
            (SETTING_ADMIN_TLS_CLIENT_CA, "/tls/clients.pem"),
        ],
        &[],
        &[],
    );

    let public = config
        .public_tls()
        .expect("the public surface has material");
    assert_eq!(
        public.certificate(),
        std::path::Path::new("/tls/public.pem")
    );
    assert_eq!(public.min_version(), TlsVersion::V1_3);
    assert!(!public.is_mutual());

    let admin = config.admin_tls().expect("the admin surface has material");
    assert!(admin.is_mutual(), "a client CA is what makes it mutual");
}

#[test]
fn test_a_certificate_without_its_key_is_refused_rather_than_ignored() {
    let only_cert = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new()
            .with_file(pairs(&[(SETTING_PUBLIC_TLS_CERT, "/tls/public.pem")]))
            .with_environment(pairs(&[]))
            .with_command_line(pairs(&[])),
    );
    assert!(
        only_cert.is_err(),
        "serving in the clear here would be silent"
    );

    let only_key = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new()
            .with_file(pairs(&[(SETTING_ADMIN_TLS_KEY, "/tls/admin.key")]))
            .with_environment(pairs(&[]))
            .with_command_line(pairs(&[])),
    );
    assert!(only_key.is_err());
}

#[test]
fn test_the_protocol_floor_can_be_lowered_by_naming_it() {
    let config = config(
        &[
            (SETTING_PUBLIC_TLS_CERT, "/tls/public.pem"),
            (SETTING_PUBLIC_TLS_KEY, "/tls/public.key"),
            (SETTING_PUBLIC_TLS_MIN_VERSION, "1.2"),
        ],
        &[],
        &[],
    );

    assert_eq!(
        config
            .public_tls()
            .expect("the public surface has material")
            .min_version(),
        TlsVersion::V1_2
    );
}

#[test]
fn test_telemetry_is_offered_tls_but_never_a_client_authority() {
    let config = config(
        &[
            (SETTING_TELEMETRY_TLS_CERT, "/tls/telemetry.pem"),
            (SETTING_TELEMETRY_TLS_KEY, "/tls/telemetry.key"),
        ],
        &[],
        &[],
    );

    let telemetry = config
        .telemetry_tls()
        .expect("the telemetry surface has material");
    assert!(
        !telemetry.is_mutual(),
        "a scrape and a kubelet probe have no client identity to present"
    );
}

#[test]
fn test_material_that_names_missing_files_stops_validation() {
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_PUBLIC_TLS_CERT, "/nonexistent/public.pem"),
            (SETTING_PUBLIC_TLS_KEY, "/nonexistent/public.key"),
        ],
        &[],
        &[],
    );

    let error = config.validate().expect_err("the files are not there");
    assert!(format!("{error:#}").contains("/nonexistent/public.pem"));
}

#[test]
fn test_logging_defaults_to_the_production_settings() {
    let config = config(&[], &[], &[]);

    assert_eq!(config.log_level(), LogLevel::Info);
    assert_eq!(config.log_format(), LogFormat::Json);
}

#[test]
fn test_logging_settings_travel_through_the_same_layers() {
    let config = config(
        &[(SETTING_LOG_LEVEL, "warn")],
        &[
            (SETTING_LOG_LEVEL, "error"),
            (SETTING_LOG_FORMAT, "terminal"),
        ],
        &[(SETTING_LOG_LEVEL, "debug")],
    );

    assert_eq!(config.log_level(), LogLevel::Debug);
    assert_eq!(config.log_format(), LogFormat::Terminal);
}

#[test]
fn test_an_unreadable_log_level_is_an_error_not_a_silent_default() {
    let error = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new()
            .with_file(pairs(&[]))
            .with_environment(pairs(&[(SETTING_LOG_LEVEL, "verbose")]))
            .with_command_line(pairs(&[])),
    )
    .expect_err("`verbose` is not a level");

    let message = format!("{error:#}");
    assert!(message.contains(SETTING_LOG_LEVEL));
    assert!(message.contains("verbose"));
}

#[test]
fn test_an_unreadable_log_format_is_an_error_not_a_silent_default() {
    let error = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new()
            .with_file(pairs(&[(SETTING_LOG_FORMAT, "xml")]))
            .with_environment(pairs(&[]))
            .with_command_line(pairs(&[])),
    )
    .expect_err("`xml` is not a format");

    let message = format!("{error:#}");
    assert!(message.contains(SETTING_LOG_FORMAT));
    assert!(message.contains("xml"));
}

#[test]
fn test_a_declared_setting_travels_through_every_layer() {
    // A setting a build added obeys the same precedence as a typed one: no capability gets its own
    // rules about which layer wins.
    let config = declaring(
        &["PERMGUARD_SSO_ISSUER"],
        &[("PERMGUARD_SSO_ISSUER", "file")],
        &[("PERMGUARD_SSO_ISSUER", "env")],
        &[],
    );

    assert_eq!(config.setting("PERMGUARD_SSO_ISSUER"), Some("env"));
    assert_eq!(
        config.declared_settings().collect::<Vec<_>>(),
        vec!["PERMGUARD_SSO_ISSUER"]
    );
}

#[test]
fn test_an_undeclared_setting_never_reaches_the_config() {
    let config = config(&[], &[("PERMGUARD_SSO_ISSUER", "env")], &[]);

    assert_eq!(config.setting("PERMGUARD_SSO_ISSUER"), None);
}

#[test]
fn test_a_declared_setting_no_layer_supplies_stays_absent() {
    let config = declaring(&["PERMGUARD_SSO_ISSUER"], &[], &[], &[]);

    assert_eq!(config.setting("PERMGUARD_SSO_ISSUER"), None);
}

#[test]
fn test_a_deployment_with_no_realms_is_a_plain_server() {
    // The ordinary single-issuer case: nothing declared, nothing to enumerate, everything at root.
    let config = servable();

    assert!(config.realms().is_empty());
    config.validate().expect("a server with no realms is valid");
}

/// A minimal realm override: it names itself and states the token-signing lifecycle every realm must
/// (signing policy is security, never inherited from the server nor defaulted). Everything else —
/// operations keys, trail, secrets — still inherits the server.
fn realm(name: &str) -> RealmInput {
    RealmInput {
        name: name.to_owned(),
        token_keys_publish_ahead: Some("1h".to_owned()),
        token_keys_rotate_every: Some("30d".to_owned()),
        token_keys_retain: Some("400d".to_owned()),
        token_lifetime: Some("1h".to_owned()),
        ..RealmInput::default()
    }
}

fn exchange_profile() -> ExchangeProfileConfig {
    ExchangeProfileConfig {
        id: "corporate-oauth-to-pic".to_owned(),
        source: ExchangeProfileSource {
            token_type: EXCHANGE_SOURCE_OAUTH_ACCESS_TOKEN.to_owned(),
            format: EXCHANGE_SOURCE_FORMAT_JWT.to_owned(),
            issuer: "https://idp.example.com".to_owned(),
            discovery_url: None,
            audience: "permguard".to_owned(),
            validation: ExchangeTokenValidation {
                allowed_algorithms: vec!["ES256".to_owned()],
                require_expiration: true,
                require_token_type: Some("at+jwt".to_owned()),
            },
        },
        claims: ExchangeProfileClaims {
            identity_context: [
                (
                    "type".to_owned(),
                    ClaimMapping {
                        value: Some("user".to_owned()),
                        ..ClaimMapping::default()
                    },
                ),
                (
                    "id".to_owned(),
                    ClaimMapping {
                        from: Some("sub".to_owned()),
                        ..ClaimMapping::default()
                    },
                ),
            ]
            .into_iter()
            .collect(),
            scopes: ClaimMapping {
                from: Some("scope".to_owned()),
                value_type: Some("set".to_owned()),
                encoding: Some("space-delimited".to_owned()),
                ..ClaimMapping::default()
            },
        },
        privileges: ExchangeProfilePrivileges {
            source: "scopes".to_owned(),
            rules: vec![
                PrivilegeRule {
                    name: "resource-instance".to_owned(),
                    priority: 10,
                    pattern: "^(?<resourceType>[a-z][a-z0-9_-]*):(?<operation>[a-z][a-z0-9_-]*):(?<resourceId>[a-zA-Z0-9_-]+)$".to_owned(),
                    emit: PrivilegeEmit {
                        scope: "${raw}".to_owned(),
                        operation: "${operation}".to_owned(),
                        resource_type: "${resourceType}".to_owned(),
                        resource_id: "${resourceId}".to_owned(),
                    },
                },
                PrivilegeRule {
                    name: "resource-collection".to_owned(),
                    priority: 1,
                    pattern: "^(?<resourceType>[a-z][a-z0-9_-]*):(?<operation>[a-z][a-z0-9_-]*)$"
                        .to_owned(),
                    emit: PrivilegeEmit {
                        scope: "${raw}".to_owned(),
                        operation: "${operation}".to_owned(),
                        resource_type: "${resourceType}".to_owned(),
                        resource_id: "*".to_owned(),
                    },
                },
            ],
        },
        on_unmatched_scope: EXCHANGE_ON_UNMATCHED_SCOPE_REJECT.to_owned(),
    }
}

fn trusted_attester() -> TrustedAttesterConfig {
    TrustedAttesterConfig {
        id: "corporate-por-attester".to_owned(),
        issuer: "https://attestation.example.com".to_owned(),
        jwks_uri: "https://attestation.example.com/jwks.json".to_owned(),
        proof_types: vec!["sd-jwt".to_owned()],
        formats: vec!["sd-jwt".to_owned()],
    }
}

#[test]
fn test_a_realm_gets_its_own_resource_directories_under_the_volume() {
    // Isolation is on disk: a realm's keys, trail and secrets never share a directory with the
    // server's or with another realm's.
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_WORKING_DIR, "/var/lib/permguard"),
        ],
        &[],
        &[],
    )
    .with_realms([realm("acme")])
    .expect("the realm resolves");

    assert_eq!(
        config.realm_keys_directory("acme"),
        std::path::PathBuf::from("/var/lib/permguard/realms/acme/operations/keys")
    );
    assert_eq!(
        config.realm_audit_directory("acme"),
        std::path::PathBuf::from("/var/lib/permguard/realms/acme/operations/audit")
    );
    assert_eq!(
        config.realm_secrets_directory("acme"),
        std::path::PathBuf::from("/var/lib/permguard/realms/acme/operations/secrets")
    );
    // The realm's token-signing ring is separate, at the realm's top level.
    assert_eq!(
        config.realm_token_keys_directory("acme"),
        std::path::PathBuf::from("/var/lib/permguard/realms/acme/keys")
    );
    // And the mount path is derived, not configured.
    assert_eq!(config.realms()[0].mount_path(), "/realms/acme");
}

#[test]
fn test_a_realm_keeps_its_exchange_profiles_in_the_resolved_config() {
    let mut input = realm("acme");
    input.exchange_profiles = vec![exchange_profile()];
    let config = servable().with_realms([input]).expect("the realm resolves");

    let profiles = config.realms()[0].exchange_profiles();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, "corporate-oauth-to-pic");
    config
        .validate()
        .expect("a complete exchange profile is valid");
}

#[test]
fn test_invalid_exchange_profiles_are_refused() {
    let mut missing_algorithms = exchange_profile();
    missing_algorithms
        .source
        .validation
        .allowed_algorithms
        .clear();
    let mut input = realm("acme");
    input.exchange_profiles = vec![missing_algorithms];
    let config = servable().with_realms([input]).expect("the realm resolves");
    let error = config
        .validate()
        .expect_err("a profile without allowed algorithms is refused");
    assert!(format!("{error}").contains("algorithms"), "{error}");

    let mut duplicate_priorities = exchange_profile();
    duplicate_priorities.privileges.rules[1].priority = 10;
    let mut input = realm("beta");
    input.exchange_profiles = vec![duplicate_priorities];
    let config = servable().with_realms([input]).expect("the realm resolves");
    let error = config
        .validate()
        .expect_err("ambiguous rule order is refused");
    assert!(format!("{error}").contains("priority"), "{error}");
}

#[test]
fn test_a_realm_keeps_its_trusted_attesters_in_the_resolved_config() {
    let mut input = realm("acme");
    input.trusted_attesters = vec![trusted_attester()];
    let config = servable().with_realms([input]).expect("the realm resolves");

    let attesters = config.realms()[0].trusted_attesters();
    assert_eq!(attesters.len(), 1);
    assert_eq!(attesters[0].id, "corporate-por-attester");
    assert_eq!(attesters[0].formats, vec!["sd-jwt"]);
    config.validate().expect("the attester metadata is valid");
}

#[test]
fn test_invalid_trusted_attesters_are_refused() {
    let mut no_proof_types = trusted_attester();
    no_proof_types.proof_types.clear();
    let mut input = realm("acme");
    input.trusted_attesters = vec![no_proof_types];
    let config = servable().with_realms([input]).expect("the realm resolves");
    let error = config
        .validate()
        .expect_err("an attester without proof types is refused");
    assert!(format!("{error}").contains("proof types"), "{error}");

    let mut unsupported = trusted_attester();
    unsupported.formats = vec!["jwt".to_owned()];
    let mut input = realm("beta");
    input.trusted_attesters = vec![unsupported];
    let config = servable().with_realms([input]).expect("the realm resolves");
    let error = config
        .validate()
        .expect_err("an attester without sd-jwt format is refused");
    assert!(format!("{error}").contains("sd-jwt"), "{error}");
}

#[test]
fn test_a_realm_inherits_the_servers_policy_and_overrides_only_what_it_states() {
    let config = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_KEYS_ROTATE_EVERY, "30d"),
            (SETTING_KEYS_RETAIN, "400d"),
        ],
        &[],
        &[],
    )
    .with_realms([
        // acme overrides only its operations rotation cadence; retention must inherit the server's 400d.
        RealmInput {
            name: "acme".to_owned(),
            operations_keys_rotate_every: Some("90d".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        },
        // globex states nothing about keys, so it inherits both.
        realm("globex"),
    ])
    .expect("the realms resolve");

    let acme = &config.realms()[0];
    assert_eq!(
        acme.operations_keys_rotate_every(),
        std::time::Duration::from_secs(90 * 86_400)
    );
    assert_eq!(
        acme.operations_keys_retain(),
        std::time::Duration::from_secs(400 * 86_400)
    );

    let globex = &config.realms()[1];
    assert_eq!(
        globex.operations_keys_rotate_every(),
        std::time::Duration::from_secs(30 * 86_400)
    );
    assert_eq!(
        globex.operations_keys_retain(),
        std::time::Duration::from_secs(400 * 86_400)
    );
    assert_eq!(
        globex.key_cache_stale_for(),
        std::time::Duration::from_secs(3_600)
    );
    assert_eq!(
        globex.token_initial_expiry_policy(),
        TokenInitialExpiryPolicy::Later
    );
}

#[test]
fn test_a_realm_may_configure_the_token_initial_expiry_policy() {
    let config = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            token_initial_expiry_policy: Some("oauth".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");

    assert_eq!(
        config.realms()[0].token_initial_expiry_policy(),
        TokenInitialExpiryPolicy::OAuth
    );
}

#[test]
fn test_an_unknown_token_initial_expiry_policy_is_refused() {
    let error = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            token_initial_expiry_policy: Some("tomorrowish".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect_err("an unknown expiry policy is refused");
    assert!(
        format!("{error:#}").contains("later, pic or oauth"),
        "{error:#}"
    );
}

#[test]
fn test_a_realm_may_configure_the_upstream_key_cache_stale_window() {
    let config = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            key_cache_stale_for: Some("10m".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");

    assert_eq!(
        config.realms()[0].key_cache_stale_for(),
        Duration::from_secs(600)
    );
}

#[test]
fn test_a_realm_may_fail_closed_on_upstream_key_cache_refresh_failure() {
    let config = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            key_cache_stale_for: Some("0s".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");

    assert_eq!(config.realms()[0].key_cache_stale_for(), Duration::ZERO);
}

#[test]
fn test_a_realm_may_pseudonymise_from_the_environment_under_its_own_prefix() {
    let config = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            audit_pseudonym_enabled: Some("true".to_owned()),
            audit_pseudonym_key_ref: Some("audit-pseudonym".to_owned()),
            secrets_provider: Some("environment".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");

    let acme = &config.realms()[0];
    assert!(acme.audit_pseudonym_enabled());
    // The default per-realm prefix carries the realm name, so two realms cannot collide.
    assert_eq!(acme.secrets_env_prefix(), "PERMGUARD_SECRET_ACME");
    config
        .validate()
        .expect("a realm with a provider and a key ref is valid");
}

#[test]
fn test_a_realm_that_pseudonymises_without_a_provider_is_refused() {
    let config = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            audit_pseudonym_enabled: Some("true".to_owned()),
            audit_pseudonym_key_ref: Some("audit-pseudonym".to_owned()),
            secrets_provider: Some("none".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");

    let error = config.validate().expect_err("no provider is refused");
    assert!(format!("{error}").contains("nowhere"), "{error}");
}

#[test]
fn test_a_realm_rotation_that_would_strand_its_signatures_is_refused() {
    // The same overlap arithmetic as the server's, per realm: retain shorter than rotate.
    let config = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            operations_keys_enabled: Some("true".to_owned()),
            operations_keys_rotate_every: Some("30d".to_owned()),
            operations_keys_retain: Some("1d".to_owned()),
            token_keys_publish_ahead: Some("1h".to_owned()),
            token_keys_rotate_every: Some("30d".to_owned()),
            token_keys_retain: Some("400d".to_owned()),
            token_lifetime: Some("1h".to_owned()),
            ..RealmInput::default()
        }])
        .expect("the realm resolves");

    let error = config
        .validate()
        .expect_err("a stranding lifecycle is refused");
    assert!(format!("{error}").contains("realm `acme`"), "{error}");
}

#[test]
fn test_a_token_signing_realm_that_states_no_key_lifecycle_is_refused() {
    // Signing policy is security: a realm that signs tokens (the default) must state its own token
    // ring's lifecycle. It is never inherited from the server's operations keys, and this build
    // defaults none, so a realm that names only itself is refused when it resolves.
    let error = servable()
        .with_realms([RealmInput {
            name: "acme".to_owned(),
            ..RealmInput::default()
        }])
        .expect_err("a token-signing realm with no key lifecycle is refused");
    let error = format!("{error}");
    assert!(error.contains("realm `acme`"), "{error}");
    assert!(error.contains("signs tokens"), "{error}");

    // A realm that turns its token ring off, on the other hand, needs no lifecycle.
    servable()
        .with_realms([RealmInput {
            name: "quiet".to_owned(),
            token_keys_enabled: Some("false".to_owned()),
            ..RealmInput::default()
        }])
        .expect("a realm that signs no tokens needs no token-key lifecycle");
}

#[test]
fn test_two_realms_with_the_same_name_are_refused() {
    // Which key signs, which trail records, is not a question to answer by insertion order.
    let config = servable()
        .with_realms([realm("acme"), realm("acme")])
        .expect("the realms resolve");

    let error = config
        .validate()
        .expect_err("a duplicate realm name is refused");
    assert!(format!("{error}").contains("unique"), "{error}");
}

#[test]
fn test_a_realm_name_that_could_escape_a_path_or_a_directory_is_refused() {
    for bad in ["../etc", "a/b", "ACME", "has space", "-lead", "trail-", ""] {
        let config = servable()
            .with_realms([realm(bad)])
            .expect("the realm resolves");

        assert!(
            config.validate().is_err(),
            "the realm name `{bad}` was accepted"
        );
    }
}

#[test]
fn test_listed_defaults_to_closed_and_is_opt_in() {
    // Fail-closed: a realm is enumerable only if it said so.
    let config = servable()
        .with_realms([
            realm("hidden"),
            RealmInput {
                name: "shown".to_owned(),
                listed: Some("true".to_owned()),
                token_keys_publish_ahead: Some("1h".to_owned()),
                token_keys_rotate_every: Some("30d".to_owned()),
                token_keys_retain: Some("400d".to_owned()),
                token_lifetime: Some("1h".to_owned()),
                ..RealmInput::default()
            },
        ])
        .expect("the realms resolve");

    assert!(!config.realms()[0].listed());
    assert!(config.realms()[1].listed());
}

#[test]
fn test_the_peer_bounds_are_read_from_settings() {
    let bounded = config(
        &[
            (SETTING_LIMITS_CONNECTIONS_PER_PEER, "8"),
            (SETTING_LIMITS_PEER_EXEMPT, "10.0.0.0/8, ::1"),
            (SETTING_LIMITS_CONNECTION_LIFETIME, "1h"),
            (SETTING_LIMITS_WRITE_STALL_TIMEOUT, "15s"),
        ],
        &[],
        &[],
    );
    let limits = bounded.limits();

    assert_eq!(limits.connections_per_peer(), 8);
    assert!(limits.is_peer_exempt("10.9.8.7".parse().expect("an address")));
    assert!(limits.is_peer_exempt("::1".parse().expect("an address")));
    assert!(!limits.is_peer_exempt("203.0.113.7".parse().expect("an address")));
    assert_eq!(
        limits.connection_lifetime(),
        Some(std::time::Duration::from_secs(3600))
    );
    assert_eq!(
        limits.write_stall_timeout(),
        std::time::Duration::from_secs(15)
    );
}

#[test]
fn test_zero_switches_the_per_peer_bound_and_the_lifetime_off() {
    // Zero is the documented "off" for both: a per-peer bound of zero admits everything, and a
    // lifetime of zero is no lifetime — unlike the pool limit, where zero would accept nothing and
    // is refused.
    let off = config(
        &[
            (SETTING_LIMITS_CONNECTIONS_PER_PEER, "0"),
            (SETTING_LIMITS_CONNECTION_LIFETIME, "0s"),
        ],
        &[],
        &[],
    );

    assert_eq!(off.limits().connections_per_peer(), 0);
    assert_eq!(off.limits().connection_lifetime(), None);
}

#[test]
fn test_an_exempt_entry_that_is_not_an_address_is_refused() {
    let refused = Config::from_layers(
        BuildSettings::new("1.2.3", "2022", "Testing Co."),
        Vec::<String>::new(),
        Layers {
            file: vec![(
                SETTING_LIMITS_PEER_EXEMPT.to_owned(),
                "10.0.0.0/8, not-an-address".to_owned(),
            )],
            environment: Vec::new(),
            command_line: Vec::new(),
        },
    );

    assert!(refused.is_err(), "an unreadable exemption was accepted");
}

/// BUG-0495: a head bound below 8k, which hyper's HTTP/1 server panics on, is refused at start
/// naming the setting; 8k itself is served.
#[test]
fn test_a_header_bound_below_8k_is_refused() {
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_file(pairs(&[(SETTING_LIMITS_HEADER_BYTES, "8191")])),
    )
    .expect_err("hyper cannot bound a head below 8k");
    let said = format!("{refused:#}");
    assert!(
        said.contains(SETTING_LIMITS_HEADER_BYTES) && said.contains("below 8192 bytes"),
        "{said}"
    );

    let floor = config(&[(SETTING_LIMITS_HEADER_BYTES, "8k")], &[], &[]);
    assert_eq!(floor.limits().header_bytes(), 8192);
}

/// A list with no identity to check it against is a list nothing can satisfy — a misconfiguration,
/// refused at startup rather than discovered as every client getting 403.
#[test]
fn test_an_allow_list_without_a_client_authority_is_refused() {
    let config = config(
        &[
            (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
            (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
            (SETTING_PUBLIC_TLS_ALLOW, "cn:the-billing-service"),
            (SETTING_PUBLIC_HTTP_ADDR, "127.0.0.1:6443"),
        ],
        &[],
        &[],
    );

    let refused = config.validate();

    assert!(
        refused.is_err(),
        "an allow list with no client_ca was accepted"
    );
    assert!(
        format!("{:#}", refused.expect_err("refused")).contains("client certificate"),
        "the refusal does not say what is missing"
    );
}

#[test]
fn test_the_allow_list_reads_every_entry_form() {
    let config = config(
        &[
            (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
            (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
            (SETTING_PUBLIC_TLS_CLIENT_CA, "tls/clients.pem"),
            (
                SETTING_PUBLIC_TLS_ALLOW,
                "cn:the-billing-service\ndn:CN=batch,O=Example\nsha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ],
        &[],
        &[],
    );
    let tls = config.public_tls().expect("the public surface has TLS");

    assert_eq!(tls.allow().len(), 3);
}

/// BUG-0418: an allow list written with no entry, or with an empty or blank one, is refused naming
/// its key, in the file and in the environment, never read as no list: no list answers every
/// certificate the client CA signed.
#[test]
fn test_an_allow_list_that_names_no_peer_is_refused() {
    for (text, says) in [
        ("admin:\n  allow: [\"\"]\n", "`admin.allow[0]` is empty"),
        (
            "admin:\n  allow: [\"cn:a\", \"  \"]\n",
            "`admin.allow[1]` is empty",
        ),
        ("admin:\n  allow: []\n", "`admin.allow` lists no peer"),
        (
            "public:\n  tls:\n    allow: [\" \"]\n",
            "`public.tls.allow[0]` is empty",
        ),
        (
            "public:\n  tls:\n    allow: []\n",
            "`public.tls.allow` lists no peer",
        ),
    ] {
        let refused = format!(
            "{:#}",
            permguard_core::ConfigFile::parse(text).expect_err(text)
        );
        assert!(refused.contains(says), "{text}: {refused}");
    }
    for setting in [SETTING_ADMIN_ALLOW, SETTING_PUBLIC_TLS_ALLOW] {
        let refused = Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[
                (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
                (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
                (setting, "  \n "),
            ])),
        )
        .expect_err("a list of blank lines");
        assert!(
            format!("{refused:#}").contains("names no peer"),
            "{setting}: {refused:#}"
        );
    }
}

/// BUG-0357: a Host id, a fingerprint or an endpoint holding a space or a line break would be read
/// as more coordinators, endpoints or pins than the file has, so it is refused naming the key.
#[test]
fn test_a_host_list_value_that_is_not_one_word_is_refused() {
    const ID: &str = "0198f2aa-0000-7000-8000-000000000001";
    const PRINT: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    for (text, says) in [
        (
            format!(
                "host:\n  coordinator_endpoints:\n    - host_id: \"{ID} https://a:1\"\n      endpoints: [\"https://b:2\"]\n"
            ),
            "`host.coordinator_endpoints[0].host_id`",
        ),
        (
            format!(
                "host:\n  coordinator_endpoints:\n    - host_id: \"{ID}\\n{ID}\"\n      endpoints: [\"https://b:2\"]\n"
            ),
            "`host.coordinator_endpoints[0].host_id`",
        ),
        (
            format!(
                "host:\n  coordinator_endpoints:\n    - host_id: \"{ID}\"\n      endpoints: [\"https://a:1 https://b:2\"]\n"
            ),
            "`host.coordinator_endpoints[0].endpoints[0]`",
        ),
        (
            format!(
                "host:\n  peers:\n    - host_id: \"{ID}\\n{ID}\"\n      fingerprint: \"{PRINT}\"\n"
            ),
            "`host.peers[0].host_id`",
        ),
        (
            format!("host:\n  peers:\n    - host_id: \"{ID}\"\n      fingerprint: \"{PRINT} x\"\n"),
            "`host.peers[0].fingerprint`",
        ),
    ] {
        let refused = format!(
            "{:#}",
            permguard_core::ConfigFile::parse(&text).expect_err(&text)
        );
        assert!(refused.contains(says), "{text}: {refused}");
    }
    let file = permguard_core::ConfigFile::parse(&format!(
        "host:\n  coordinator_endpoints:\n    - host_id: \"{ID}\"\n      endpoints: [\"https://a:1\", \"https://b:2\"]\n"
    ))
    .expect("one word each");
    assert!(file.settings().contains(&(
        SETTING_HOST_COORDINATOR_ENDPOINTS.to_owned(),
        format!("{ID} https://a:1 https://b:2")
    )));
}

/// BUG-0416: a listener's TLS block split across layers is one block, merged key by key: the
/// environment's client CA, CRL, client authentication and minimum version stand beside the file's
/// certificate, and the other way round; the origins report names the layer of each key.
#[test]
fn test_a_tls_block_split_across_layers_is_merged_key_by_key() {
    let split = config(
        &[
            (SETTING_PUBLIC_TLS_CERT, "tls/server.pem"),
            (SETTING_PUBLIC_TLS_KEY, "tls/server.key"),
        ],
        &[
            (SETTING_PUBLIC_TLS_CLIENT_CA, "tls/clients.pem"),
            (SETTING_PUBLIC_TLS_CRL, "tls/clients.crl"),
            (SETTING_PUBLIC_TLS_CLIENT_AUTH, "optional"),
            (SETTING_PUBLIC_TLS_MIN_VERSION, "1.2"),
        ],
        &[],
    );
    let tls = split.public_tls().expect("TLS");
    assert!(
        tls.client_ca()
            .is_some_and(|path| path.ends_with("tls/clients.pem"))
    );
    assert!(
        tls.crl()
            .is_some_and(|path| path.ends_with("tls/clients.crl"))
    );
    assert_eq!(tls.client_auth().as_str(), "optional");
    assert_eq!(tls.min_version(), permguard_core::TlsVersion::V1_2);
    let origin = |key: &str| {
        split
            .supplied_settings()
            .find(|(name, _, _)| *name == key)
            .map(|(_, _, origin)| origin)
    };
    assert_eq!(origin(SETTING_PUBLIC_TLS_CERT), Some(SettingOrigin::File));
    assert_eq!(
        origin(SETTING_PUBLIC_TLS_CLIENT_CA),
        Some(SettingOrigin::Environment)
    );

    // A certificate the environment rotates keeps the file's client CA.
    let rotated = config(
        &[
            (SETTING_ADMIN_TLS_CERT, "tls/server.pem"),
            (SETTING_ADMIN_TLS_KEY, "tls/server.key"),
            (SETTING_ADMIN_TLS_CLIENT_CA, "tls/clients.pem"),
        ],
        &[
            (SETTING_ADMIN_TLS_CERT, "tls/next.pem"),
            (SETTING_ADMIN_TLS_KEY, "tls/next.key"),
        ],
        &[],
    );
    let tls = rotated.admin_tls().expect("TLS");
    assert!(tls.certificate().ends_with("tls/next.pem"));
    assert!(
        tls.client_ca()
            .is_some_and(|path| path.ends_with("tls/clients.pem"))
    );
}

/// BUG-0351: a file value the environment overrides is never read, so it cannot refuse the start;
/// the value in force is the environment's.
#[test]
fn test_a_file_value_the_environment_overrides_is_never_read() {
    let config = config(
        &[(SETTING_LOG_LEVEL, "verbose")],
        &[(SETTING_LOG_LEVEL, "debug")],
        &[],
    );
    assert_eq!(config.log_level().as_str(), "debug");
}

#[test]
fn test_build_disclosure_is_on_unless_switched_off() {
    let default = config(&[], &[], &[]);

    assert!(default.disclose_build());

    let hidden = config(&[(SETTING_PUBLIC_DISCLOSE_BUILD, "false")], &[], &[]);

    assert!(!hidden.disclose_build());
}

/// Explicit configuration wins; without one, the development flag decides — and the safe posture is
/// the one a deployment gets by saying nothing.
#[test]
fn test_error_detail_follows_the_deployment() {
    use permguard_core::Disclosure;

    let silent = config(&[], &[], &[]);
    assert_eq!(silent.error_detail(), Disclosure::Minimal);

    let development = config(&[(SETTING_DEVELOPMENT_MODE, "true")], &[], &[]);
    assert_eq!(development.error_detail(), Disclosure::Full);

    // Explicit beats derived, in both directions.
    let hardened_dev = config(
        &[
            (SETTING_DEVELOPMENT_MODE, "true"),
            (SETTING_PUBLIC_ERROR_DETAIL, "minimal"),
        ],
        &[],
        &[],
    );
    assert_eq!(hardened_dev.error_detail(), Disclosure::Minimal);

    let refused = Config::from_layers(
        BuildSettings::new("1.2.3", "2022", "Testing Co."),
        Vec::<String>::new(),
        Layers {
            file: vec![(
                SETTING_PUBLIC_ERROR_DETAIL.to_owned(),
                "everything".to_owned(),
            )],
            environment: Vec::new(),
            command_line: Vec::new(),
        },
    );
    assert!(refused.is_err(), "an unreadable detail level was accepted");
}

#[test]
fn test_audit_refusals_default_off_and_readable() {
    assert!(
        !config(&[], &[], &[]).audit_refusals(),
        "the default must be the quiet trail"
    );
    assert!(config(&[(SETTING_AUDIT_REFUSALS, "true")], &[], &[]).audit_refusals());
}

#[test]
fn test_mirror_freshness_bounds_parse_and_zero_means_unbounded() {
    let bounded = config(
        &[
            ("PERMGUARD_MIRRORS_STALE_AFTER", "5m"),
            ("PERMGUARD_MIRRORS_EXPIRE_AFTER", "1h"),
        ],
        &[],
        &[],
    );
    assert_eq!(
        bounded.mirrors_stale_after(),
        Some(std::time::Duration::from_secs(300))
    );
    assert_eq!(
        bounded.mirrors_expire_after(),
        Some(std::time::Duration::from_secs(3600))
    );

    let unbounded = config(
        &[
            ("PERMGUARD_MIRRORS_STALE_AFTER", "0s"),
            ("PERMGUARD_MIRRORS_EXPIRE_AFTER", "0s"),
        ],
        &[],
        &[],
    );
    assert_eq!(unbounded.mirrors_stale_after(), None, "0s is no bound");
    assert_eq!(unbounded.mirrors_expire_after(), None);
}

#[test]
fn test_a_mirror_cannot_expire_before_it_is_stale() {
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_file(pairs(&[
            ("PERMGUARD_MIRRORS_STALE_AFTER", "1h"),
            ("PERMGUARD_MIRRORS_EXPIRE_AFTER", "5m"),
        ])),
    );

    assert!(
        refused.is_err(),
        "expire_after below stale_after is a lie about the deployment"
    );
}

/// WP-7.2d: the reap grace defaults to an hour and may be `0s`; the revocation objective is
/// absent by default, and one the polling bound `interval × (1 + jitter)` cannot meet is refused.
#[test]
fn test_the_reap_grace_and_the_revocation_objective() {
    let default = config(&[], &[], &[]);
    assert_eq!(
        default.mirrors_reap_grace(),
        std::time::Duration::from_secs(3600)
    );
    assert_eq!(default.mirrors_revocation_objective(), None);
    let zero = config(&[("PERMGUARD_MIRRORS_REAP_GRACE", "0s")], &[], &[]);
    assert_eq!(zero.mirrors_reap_grace(), std::time::Duration::ZERO);

    // 30s with a jitter of 0.1 polls within 33s: met at 33s, refused at 32s.
    let met = config(
        &[
            ("PERMGUARD_MIRRORS_INTERVAL", "30s"),
            ("PERMGUARD_MIRRORS_JITTER", "0.1"),
            ("PERMGUARD_MIRRORS_REVOCATION_OBJECTIVE", "33s"),
        ],
        &[],
        &[],
    );
    assert_eq!(
        met.mirrors_revocation_objective(),
        Some(std::time::Duration::from_secs(33))
    );
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_file(pairs(&[
            ("PERMGUARD_MIRRORS_INTERVAL", "30s"),
            ("PERMGUARD_MIRRORS_JITTER", "0.1"),
            ("PERMGUARD_MIRRORS_REVOCATION_OBJECTIVE", "32s"),
        ])),
    )
    .expect_err("polling cannot meet it");
    assert!(
        format!("{refused:#}").contains("PERMGUARD_MIRRORS_REVOCATION_OBJECTIVE"),
        "{refused:#}"
    );
    let none = config(
        &[("PERMGUARD_MIRRORS_REVOCATION_OBJECTIVE", "0s")],
        &[],
        &[],
    );
    assert_eq!(
        none.mirrors_revocation_objective(),
        None,
        "0s declares none"
    );
}

/// WP-7.8: the backup labels are absent by default, read trimmed from the file's
/// `operations.backup` or the environment, and refused when not a label.
#[test]
fn test_the_backup_labels_are_read_and_bounded() {
    let unset = config(&[], &[], &[]);
    assert_eq!(unset.backup_recovery_key_id(), None);
    assert_eq!(unset.backup_encryption_profile(), None);
    let set = config(
        &[
            (
                "PERMGUARD_BACKUP_RECOVERY_KEY_ID",
                " kms:backups/recovery-1 ",
            ),
            ("PERMGUARD_BACKUP_ENCRYPTION_PROFILE", "aes-256-gcm"),
        ],
        &[],
        &[],
    );
    assert_eq!(set.backup_recovery_key_id(), Some("kms:backups/recovery-1"));
    assert_eq!(set.backup_encryption_profile(), Some("aes-256-gcm"));
    for refused in ["a key with spaces", "k\u{e8}y", &"x".repeat(257)] {
        assert!(
            Config::from_layers(
                build_settings(),
                NO_DECLARED,
                Layers::new().with_file(pairs(&[("PERMGUARD_BACKUP_RECOVERY_KEY_ID", refused)])),
            )
            .is_err(),
            "`{refused}`"
        );
    }
}

/// Durations are read in the units the settings are actually written in.
///
/// The `ms` case is the one that mattered: [`DEFAULT_EVENTS_GROUP_COMMIT_DELAY`] is five
/// milliseconds, and until the parser learned the suffix, that default could not be written down in
/// the file that configures it — the shipped `config.local-experimental.yml` said `5ms` and the plane
/// refused to start reading its own configuration.
#[test]
fn a_duration_is_read_in_every_unit_a_setting_is_written_in() {
    let cases: &[(&str, Duration)] = &[
        ("5ms", Duration::from_millis(5)),
        ("500MS", Duration::from_millis(500)),
        ("30s", Duration::from_secs(30)),
        ("2m", Duration::from_secs(120)),
        ("1h", Duration::from_secs(3_600)),
        ("90d", Duration::from_secs(90 * 86_400)),
        // No suffix still means seconds: the settings that predate the units keep their meaning.
        ("45", Duration::from_secs(45)),
    ];

    for (written, expected) in cases {
        let config = config(&[(SETTING_EVENTS_GROUP_COMMIT_DELAY, written)], &[], &[]);
        assert_eq!(
            config.events_group_commit_delay(),
            *expected,
            "`{written}` should read as {expected:?}"
        );
    }
}

/// The default of the sub-second setting is expressible in its own configuration format.
#[test]
fn the_group_commit_default_can_be_written_down() {
    let defaulted = config(&[], &[], &[]);
    assert_eq!(
        defaulted.events_group_commit_delay(),
        DEFAULT_EVENTS_GROUP_COMMIT_DELAY
    );

    let written = config(&[(SETTING_EVENTS_GROUP_COMMIT_DELAY, "5ms")], &[], &[]);
    assert_eq!(
        written.events_group_commit_delay(),
        DEFAULT_EVENTS_GROUP_COMMIT_DELAY,
        "writing the default explicitly must mean the same as leaving it out"
    );
}

/// TL-5: the warm-state budgets and the replay plan default to the owner's numbers, read what is
/// written, and refuse a bound of nothing and a zone or partition bound above the Host's.
#[test]
fn the_warm_budgets_and_the_replay_plan_are_read_and_bounded() {
    let defaulted = config(&[], &[], &[]);
    assert_eq!(defaulted.events_warm_bytes(), DEFAULT_EVENTS_WARM_BYTES);
    assert_eq!(
        defaulted.events_warm_zone_bytes(),
        DEFAULT_EVENTS_WARM_BYTES / 4,
        "a quarter of the Host's"
    );
    assert_eq!(
        defaulted.events_warm_partition_bytes(),
        DEFAULT_EVENTS_WARM_PARTITION_BYTES
    );
    assert_eq!(
        defaulted.events_replay_max_records(),
        DEFAULT_EVENTS_REPLAY_MAX_RECORDS
    );
    assert_eq!(
        defaulted.events_replay_max_bytes(),
        DEFAULT_EVENTS_REPLAY_MAX_BYTES
    );
    assert_eq!(
        defaulted.events_replay_timeout(),
        DEFAULT_EVENTS_REPLAY_TIMEOUT
    );
    assert_eq!(
        defaulted.events_replay_concurrency(),
        DEFAULT_EVENTS_REPLAY_CONCURRENCY
    );
    assert_eq!(defaulted.events_replay_prewarm(), 0, "prewarm is off");

    let written = config(
        &[
            (SETTING_EVENTS_WARM_BYTES, "1G"),
            (SETTING_EVENTS_WARM_ZONE_BYTES, "100M"),
            (SETTING_EVENTS_WARM_PARTITION_BYTES, "10M"),
            (SETTING_EVENTS_REPLAY_MAX_RECORDS, "10"),
            (SETTING_EVENTS_REPLAY_MAX_BYTES, "1M"),
            (SETTING_EVENTS_REPLAY_TIMEOUT, "250ms"),
            (SETTING_EVENTS_REPLAY_CONCURRENCY, "1"),
            (SETTING_EVENTS_REPLAY_PREWARM, "32"),
        ],
        &[],
        &[],
    );
    assert_eq!(written.events_warm_bytes(), 1024 * 1024 * 1024);
    assert_eq!(written.events_warm_zone_bytes(), 100 * 1024 * 1024);
    assert_eq!(written.events_warm_partition_bytes(), 10 * 1024 * 1024);
    assert_eq!(written.events_replay_max_records(), 10);
    assert_eq!(written.events_replay_max_bytes(), 1024 * 1024);
    assert_eq!(written.events_replay_timeout(), Duration::from_millis(250));
    assert_eq!(written.events_replay_concurrency(), 1);
    assert_eq!(written.events_replay_prewarm(), 32);

    let refused = |pairs_written: &[(&str, &str)]| {
        format!(
            "{:#}",
            Config::from_layers(
                build_settings(),
                NO_DECLARED,
                Layers::new().with_file(pairs(pairs_written)),
            )
            .expect_err("refused")
        )
    };
    for key in [
        SETTING_EVENTS_WARM_BYTES,
        SETTING_EVENTS_WARM_ZONE_BYTES,
        SETTING_EVENTS_WARM_PARTITION_BYTES,
        SETTING_EVENTS_REPLAY_MAX_RECORDS,
        SETTING_EVENTS_REPLAY_MAX_BYTES,
        SETTING_EVENTS_REPLAY_TIMEOUT,
        SETTING_EVENTS_REPLAY_CONCURRENCY,
    ] {
        let message = refused(&[(key, "0")]);
        assert!(message.contains(key), "{key}: {message}");
    }
    for (key, above) in [
        (SETTING_EVENTS_WARM_ZONE_BYTES, "larger than the Host's"),
        (
            SETTING_EVENTS_WARM_PARTITION_BYTES,
            "larger than its zone's",
        ),
    ] {
        let message = refused(&[(SETTING_EVENTS_WARM_BYTES, "64M"), (key, "128M")]);
        assert!(message.contains(above), "{key}: {message}");
        assert!(
            message.contains(key),
            "the refusal names the key set: {message}"
        );
    }

    // BUG-0177: the Host's bound lowered alone, to any size, starts; the zone and partition
    // defaults follow it rather than outgrow it.
    for host in ["1", "1M", "32M", "63M"] {
        let lowered = config(&[(SETTING_EVENTS_WARM_BYTES, host)], &[], &[]);
        assert!(
            lowered.events_warm_zone_bytes() <= lowered.events_warm_bytes(),
            "{host}"
        );
        assert!(
            lowered.events_warm_partition_bytes() <= lowered.events_warm_zone_bytes(),
            "{host}"
        );
    }
}

/// `ms` is tested before `s`, so a millisecond value is never read as a broken second value.
#[test]
fn a_millisecond_value_is_not_mistaken_for_a_malformed_second_value() {
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_file(pairs(&[(SETTING_EVENTS_GROUP_COMMIT_DELAY, "5xs")])),
    )
    .expect_err("`5xs` is not a duration");
    let message = format!("{refused:#}");
    assert!(
        message.contains("5ms"),
        "the refusal names the units it accepts: {message}"
    );
}

/// Event producers are their own identity-bound trust policy, never an unbound fallback.
///
/// `controlPlane.events.producer_keys` was a field the configuration file accepted and nothing
/// read: an operator who narrowed the event producers got a plane that went on accepting every
/// decision producer, and nothing said so.
#[test]
fn the_event_producers_are_named_in_their_own_right() {
    let events = permguard_core::decisions::EventProducerSource {
        path: "events.jwks".to_owned(),
        producer: "plane-a".to_owned(),
        zone: "acme".to_owned(),
        ledger: "main".to_owned(),
    };
    let decisions = permguard_core::decisions::DecisionProducerSource {
        path: "decisions.jwks".to_owned(),
        pdp: "plane-a".to_owned(),
    };
    let both = config(&[], &[], &[])
        .with_decision_producer_keys([decisions.clone()])
        .with_event_producer_keys([events.clone()]);
    assert_eq!(both.event_producer_keys(), [events]);
    assert_eq!(
        both.decision_producer_keys(),
        std::slice::from_ref(&decisions)
    );
    assert!(both.event_producer_keys_declared());

    // An event signature proves bytes, not authorization to claim a producer or tenant. The
    // decision key list carries a different binding — key to `pdp` — and cannot stand in.
    let inherited = config(&[], &[], &[]).with_decision_producer_keys([decisions]);
    assert!(inherited.event_producer_keys().is_empty());
    assert!(
        !inherited.event_producer_keys_declared(),
        "and the deployment can tell the fallback from a choice"
    );

    // Neither: nothing is accepted, which is what fail-closed means here.
    let neither = config(&[], &[], &[]);
    assert!(neither.event_producer_keys().is_empty());
}

/// The cache's tenant is the zone: without a setting a zone may hold a quarter of the cache;
/// stated, it holds what was stated; zero, or more than the whole cache, is refused.
#[test]
fn test_a_zone_holds_a_quarter_of_the_cache_unless_told_otherwise() {
    use permguard_core::config::{
        SETTING_AUTHZ_CACHE_BYTES, SETTING_AUTHZ_CACHE_PARTITIONS, SETTING_AUTHZ_CACHE_ZONE_BYTES,
        SETTING_AUTHZ_CACHE_ZONE_PARTITIONS,
    };

    let defaulted = config(
        &[
            (SETTING_AUTHZ_CACHE_PARTITIONS, "64"),
            (SETTING_AUTHZ_CACHE_BYTES, "256M"),
        ],
        &[],
        &[],
    );
    assert_eq!(defaulted.authz_cache_zone_partitions(), 16);
    assert_eq!(defaulted.authz_cache_zone_bytes(), 64 * 1024 * 1024);

    // A small cache keeps a floor of 4 partitions and 64 MiB per zone, or the whole cache when it
    // is smaller than that.
    let small = config(
        &[
            (SETTING_AUTHZ_CACHE_PARTITIONS, "8"),
            (SETTING_AUTHZ_CACHE_BYTES, "128M"),
        ],
        &[],
        &[],
    );
    assert_eq!(small.authz_cache_zone_partitions(), 4);
    assert_eq!(small.authz_cache_zone_bytes(), 64 * 1024 * 1024);
    let tiny = config(
        &[
            (SETTING_AUTHZ_CACHE_PARTITIONS, "2"),
            (SETTING_AUTHZ_CACHE_BYTES, "16M"),
        ],
        &[],
        &[],
    );
    assert_eq!(tiny.authz_cache_zone_partitions(), 2);
    assert_eq!(tiny.authz_cache_zone_bytes(), 16 * 1024 * 1024);

    let stated = config(
        &[
            (SETTING_AUTHZ_CACHE_ZONE_PARTITIONS, "8"),
            (SETTING_AUTHZ_CACHE_ZONE_BYTES, "32M"),
        ],
        &[],
        &[],
    );
    assert_eq!(stated.authz_cache_zone_partitions(), 8);
    assert_eq!(stated.authz_cache_zone_bytes(), 32 * 1024 * 1024);

    // Layers combine before the bound is judged: the file's small cache, raised on the command
    // line, admits the zone the environment asked for.
    let layered = config(
        &[(SETTING_AUTHZ_CACHE_PARTITIONS, "50")],
        &[(SETTING_AUTHZ_CACHE_ZONE_PARTITIONS, "100")],
        &[(SETTING_AUTHZ_CACHE_PARTITIONS, "500")],
    );
    assert_eq!(layered.authz_cache_zone_partitions(), 100);

    for (setting, value, said) in [
        (SETTING_AUTHZ_CACHE_ZONE_PARTITIONS, "0", "keep nothing"),
        (SETTING_AUTHZ_CACHE_ZONE_BYTES, "0", "zero"),
        (
            SETTING_AUTHZ_CACHE_ZONE_PARTITIONS,
            "65",
            "larger than the whole cache",
        ),
        (
            SETTING_AUTHZ_CACHE_ZONE_BYTES,
            "1G",
            "larger than the whole cache",
        ),
    ] {
        let refused = Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[(setting, value)])),
        )
        .expect_err("a zone bound that bounds nothing is refused");
        assert!(
            format!("{refused:#}").contains(said),
            "{setting}={value}: {refused:#}"
        );
    }
}

/// WP-2.12: the Host's clock bound is read from `time.max_clock_skew`, defaults to thirty seconds,
/// and is never zero.
#[test]
fn test_the_clock_bound_is_read_defaults_to_thirty_seconds_and_is_never_zero() {
    assert_eq!(
        config(&[], &[], &[]).time_max_clock_skew(),
        Duration::from_secs(30)
    );
    assert_eq!(
        config(&[(SETTING_TIME_MAX_CLOCK_SKEW, "2m")], &[], &[]).time_max_clock_skew(),
        Duration::from_secs(120)
    );
    let refused = Config::from_layers(
        build_settings(),
        Vec::<String>::new(),
        Layers::new().with_file(pairs(&[(SETTING_TIME_MAX_CLOCK_SKEW, "0s")])),
    )
    .expect_err("zero");
    assert!(format!("{refused:#}").contains(SETTING_TIME_MAX_CLOCK_SKEW));
    let file = permguard_core::ConfigFile::parse("time:\n  max_clock_skew: 45s\n").expect("parses");
    assert!(
        file.settings()
            .contains(&(SETTING_TIME_MAX_CLOCK_SKEW.to_owned(), "45s".to_owned()))
    );
}

/// WP-4.2: the appraisal policy is read as `control=class` pairs from either layer, names each
/// control once with a registered class, and bounds a binding at thirty days unless told.
#[test]
fn test_the_appraisal_policy_is_read_pair_by_pair_and_bounds_a_binding_at_thirty_days() {
    use permguard_core::assurance::{Control, EvidenceClass};

    let defaults = config(&[], &[], &[]);
    assert!(defaults.membership_appraisal_controls().is_empty());
    assert_eq!(
        defaults.membership_appraisal_max_binding(),
        Duration::from_secs(30 * 86_400)
    );
    let read = config(
        &[
            (
                SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
                "custody.hsm=attested, tls.1_3_only=declared\noperations.dual_control=operator-approved",
            ),
            (SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING, "365d"),
        ],
        &[],
        &[],
    );
    assert_eq!(
        read.membership_appraisal_controls()
            .iter()
            .map(|(control, class)| (*control, *class))
            .collect::<Vec<_>>(),
        vec![
            (Control::CustodyHsm, EvidenceClass::Attested),
            (
                Control::OperationsDualControl,
                EvidenceClass::OperatorApproved
            ),
            (Control::Tls13Only, EvidenceClass::Declared),
        ]
    );
    assert_eq!(
        read.membership_appraisal_max_binding(),
        Duration::from_secs(365 * 86_400),
        "a year at most, a year accepted"
    );
    for (setting, value, said) in [
        (
            SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
            "custody.hsm",
            "control=class",
        ),
        (
            SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
            "custody.hsm=trusted",
            "evidence class",
        ),
        (
            SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
            "custody.magic=attested",
            "assurance control",
        ),
        (
            SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
            "custody.hsm=attested,custody.hsm=declared",
            "twice",
        ),
        (SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING, "0s", "zero"),
        (SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING, "366d", "365 days"),
    ] {
        let refused = Config::from_layers(
            build_settings(),
            Vec::<String>::new(),
            Layers::new().with_file(pairs(&[(setting, value)])),
        )
        .expect_err("refused");
        assert!(
            format!("{refused:#}").contains(said) && format!("{refused:#}").contains(setting),
            "{setting}={value}: {refused:#}"
        );
    }
    let file = permguard_core::ConfigFile::parse(
        "membership:\n  appraisal:\n    controls:\n      tls.1_3_only: declared\n      custody.hsm: attested\n    max_binding: 1d\n",
    )
    .expect("parses");
    let settings = file.settings();
    assert!(settings.contains(&(
        SETTING_MEMBERSHIP_APPRAISAL_CONTROLS.to_owned(),
        "custody.hsm=attested,tls.1_3_only=declared".to_owned()
    )));
    assert!(settings.contains(&(
        SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING.to_owned(),
        "1d".to_owned()
    )));
}

const PEER_A: &str = "0198f2aa-0000-7000-8000-000000000001";
const PEER_B: &str = "0198f2aa-0000-7000-8000-000000000002";

fn fingerprint(byte: char) -> String {
    format!("sha256:{}", byte.to_string().repeat(64))
}

/// WP-2.3: `host.peers` pins each Host once, by a lowercase UUIDv7 and its first fingerprint.
#[test]
fn test_pinned_peers_are_read_checked_and_pinned_once() {
    let pins = format!(
        "{PEER_A} {}\n{PEER_B} {}",
        fingerprint('a'),
        fingerprint('b')
    );
    let pinned = config(
        &[
            (SETTING_TELEMETRY_ADDR, "0.0.0.0:5443"),
            (SETTING_HOST_PEERS, &pins),
        ],
        &[],
        &[],
    );
    pinned.validate().expect("two pins validate");
    let peers = pinned.host_peers();
    assert_eq!(peers.len(), 2);
    assert_eq!(
        peers[0].to_string(),
        format!("{PEER_A} {}", fingerprint('a'))
    );
    assert_eq!(peers[1].fingerprint(), fingerprint('b'));

    let twice = format!(
        "{PEER_A} {}\n{PEER_A} {}",
        fingerprint('a'),
        fingerprint('b')
    );
    let doubled = config(
        &[
            (SETTING_TELEMETRY_ADDR, "0.0.0.0:5443"),
            (SETTING_HOST_PEERS, &twice),
        ],
        &[],
        &[],
    );
    let error = doubled
        .validate()
        .expect_err("one pin per Host")
        .to_string();
    assert!(error.contains("twice"), "{error}");

    for malformed in [
        PEER_A.to_owned(),
        format!("{} {}", PEER_A.to_uppercase(), fingerprint('a')),
        format!("0198f2aa-0000-4000-8000-000000000001 {}", fingerprint('a')),
        format!("{PEER_A} sha256:{}", "A".repeat(64)),
        format!("{PEER_A} sha256:{}", "a".repeat(63)),
        format!("{PEER_A} {}", "a".repeat(64)),
    ] {
        assert!(
            Config::from_layers(
                build_settings(),
                NO_DECLARED,
                Layers::new().with_file(pairs(&[(SETTING_HOST_PEERS, &malformed)])),
            )
            .is_err(),
            "`{malformed}` is no pin"
        );
    }
}

/// WP-28.7: `host.coordinator_endpoints` names each coordinator once, by a lowercase UUIDv7 and
/// its endpoints, each `https://<host>:<port>` once, in canonical form.
#[test]
fn test_coordinator_endpoints_are_read_checked_and_named_once() {
    let lines =
        format!("{PEER_A} https://cp-1:5444 grpcs://cp-2:5444/\n{PEER_B} https://cp.example:5444");
    let named = config(
        &[
            (SETTING_TELEMETRY_ADDR, "0.0.0.0:5443"),
            (SETTING_HOST_COORDINATOR_ENDPOINTS, &lines),
        ],
        &[],
        &[],
    );
    named.validate().expect("two coordinators validate");
    let coordinators = named.host_coordinator_endpoints();
    assert_eq!(coordinators.len(), 2);
    assert_eq!(
        coordinators[0].endpoints(),
        ["https://cp-1:5444", "https://cp-2:5444"],
        "in canonical form, in the order written"
    );
    assert_eq!(
        coordinators[0].to_string(),
        format!("{PEER_A} https://cp-1:5444 https://cp-2:5444")
    );

    let twice = format!("{PEER_A} https://cp-1:5444\n{PEER_A} https://cp-2:5444");
    let doubled = config(
        &[
            (SETTING_TELEMETRY_ADDR, "0.0.0.0:5443"),
            (SETTING_HOST_COORDINATOR_ENDPOINTS, &twice),
        ],
        &[],
        &[],
    );
    let error = doubled
        .validate()
        .expect_err("one line per coordinator")
        .to_string();
    assert!(error.contains("twice"), "{error}");

    let many = (0..17)
        .map(|at| format!("https://cp-{at}:5444"))
        .collect::<Vec<_>>()
        .join(" ");
    for malformed in [
        PEER_A.to_owned(),
        format!("{} https://cp-1:5444", PEER_A.to_uppercase()),
        "0198f2aa-0000-4000-8000-000000000001 https://cp-1:5444".to_owned(),
        format!("{PEER_A} http://cp-1:5444"),
        format!("{PEER_A} https://cp-1"),
        format!("{PEER_A} https://cp-1:5444/path"),
        format!("{PEER_A} https://cp-1:5444 https://cp-1:5444/"),
        format!("{PEER_A} {many}"),
    ] {
        assert!(
            Config::from_layers(
                build_settings(),
                NO_DECLARED,
                Layers::new().with_file(pairs(&[(SETTING_HOST_COORDINATOR_ENDPOINTS, &malformed)])),
            )
            .is_err(),
            "`{malformed}` names no coordinator's endpoints"
        );
    }
}

/// WP-2.3: peer sessions default to `end_to_end` only on a mutual-TLS listener, and stating
/// `end_to_end` for one without a client CA is refused.
#[test]
fn test_peer_sessions_default_by_the_listener_and_end_to_end_needs_mutual_tls() {
    use permguard_core::PeerSessions;

    let none = config(&[(SETTING_TELEMETRY_ADDR, "0.0.0.0:5443")], &[], &[]);
    assert_eq!(none.admin_peer_sessions(), PeerSessions::Disabled);
    assert!(!none.peer_sessions().served);

    // Material that exists, so validation reaches the rule under test.
    let volume =
        std::env::temp_dir().join(format!("permguard-peer-sessions-{}", std::process::id()));
    std::fs::create_dir_all(volume.join("tls")).expect("the directory");
    for name in ["server.pem", "server.key"] {
        std::fs::write(volume.join("tls").join(name), b"material").expect("written");
    }
    let working_dir = volume.display().to_string();
    let stated = config(
        &[
            (SETTING_WORKING_DIR, &working_dir),
            (SETTING_ADMIN_ADDR, "127.0.0.1:5444"),
            (SETTING_ADMIN_TLS_CERT, "tls/server.pem"),
            (SETTING_ADMIN_TLS_KEY, "tls/server.key"),
            (SETTING_ADMIN_PEER_SESSIONS, "end_to_end"),
            (SETTING_DEVELOPMENT_MODE, "true"),
            (SETTING_ASSURANCE_PROFILE, "development"),
        ],
        &[],
        &[],
    );
    let error = format!(
        "{:#}",
        stated.validate().expect_err("end to end needs a client CA")
    );
    assert!(error.contains("admin.peer_sessions"), "{error}");

    assert!(
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[(SETTING_ADMIN_PEER_SESSIONS, "proxied")])),
        )
        .is_err(),
        "an unknown mode is refused"
    );
}

/// WP-3.3: key versions are `vN`; the old commitment key settings are refused with the new ones
/// named. The decision log starts without a coordinator root, on the zone keys a member receives
/// over `zone.secrets` (BUG-0344).
#[test]
fn test_key_versions_the_coordinator_root_and_the_retired_commitment_key() {
    let base = [(SETTING_TELEMETRY_ADDR, "0.0.0.0:5443")];
    let with = |extra: &[(&str, &str)]| {
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[&base[..], extra].concat())),
        )
    };
    let valid = with(&[(SETTING_SECRETS_ZONE_KEY_VERSION, "v3")]).expect("builds");
    valid.validate().expect("`v3` is a version");
    assert_eq!(valid.secrets_zone_key_version(), "v3");
    for refused in ["3", "v0", "v03", "version-2"] {
        let config = with(&[(SETTING_SECRETS_ZONE_KEY_VERSION, refused)]).expect("builds");
        assert!(config.validate().is_err(), "`{refused}`");
    }

    for retired in [
        SETTING_LOG_COMMITMENT_KEY_REF,
        SETTING_LOG_COMMITMENT_KEY_VERSION,
    ] {
        let refused = format!("{:#}", with(&[(retired, "x")]).expect_err("refused"));
        assert!(
            refused.contains("retired") && refused.contains("coordinator_root_ref"),
            "{refused}"
        );
    }

    let logging = [
        (SETTING_LOG_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_KEY_REF, "audit-pseudonym"),
    ];
    let member = with(&logging).expect("a member keys with what it is delivered");
    assert!(member.log_enabled() && member.secrets_coordinator_root_ref().is_none());
    let rooted = with(
        &[
            &logging[..],
            &[(SETTING_SECRETS_COORDINATOR_ROOT_REF, "coordinator-root")],
        ]
        .concat(),
    )
    .expect("builds with a coordinator root");
    assert_eq!(
        rooted
            .secrets_coordinator_root_ref()
            .map(|reference| reference.name()),
        Some("coordinator-root")
    );
}

/// WP-6.6b: response signing follows the data plane's signing ring unless set, and its lifetime
/// and skew are whole seconds within their bounds.
#[test]
fn response_signing_follows_the_ring_and_its_lifetime_is_bounded() {
    use permguard_core::config::{
        SETTING_DATA_KEYS_ENABLED, SETTING_RESPONSE_SIGNING_CLOCK_SKEW,
        SETTING_RESPONSE_SIGNING_ENABLED, SETTING_RESPONSE_SIGNING_VALIDITY,
    };
    let built = |extra: &[(&'static str, &'static str)]| {
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(extra)),
        )
    };
    let with_ring = built(&[(SETTING_DATA_KEYS_ENABLED, "true")]).expect("builds");
    assert!(with_ring.response_signing_enabled(), "on with the ring");
    assert_eq!(with_ring.response_signing_validity().as_secs(), 300);
    assert_eq!(with_ring.response_signing_clock_skew().as_secs(), 30);
    let without = built(&[(SETTING_DATA_KEYS_ENABLED, "false")]).expect("builds");
    assert!(!without.response_signing_enabled(), "off without it");
    let off = built(&[
        (SETTING_DATA_KEYS_ENABLED, "true"),
        (SETTING_RESPONSE_SIGNING_ENABLED, "false"),
    ])
    .expect("builds");
    assert!(!off.response_signing_enabled(), "off when said");
    let set = built(&[
        (SETTING_RESPONSE_SIGNING_VALIDITY, "1h"),
        (SETTING_RESPONSE_SIGNING_CLOCK_SKEW, "5m"),
    ])
    .expect("the bounds themselves");
    assert_eq!(set.response_signing_validity().as_secs(), 3600);
    assert_eq!(set.response_signing_clock_skew().as_secs(), 300);
    for (key, value) in [
        (SETTING_RESPONSE_SIGNING_VALIDITY, "0s"),
        (SETTING_RESPONSE_SIGNING_VALIDITY, "3601s"),
        (SETTING_RESPONSE_SIGNING_VALIDITY, "1500ms"),
        (SETTING_RESPONSE_SIGNING_CLOCK_SKEW, "301s"),
        (SETTING_RESPONSE_SIGNING_CLOCK_SKEW, "0s"),
    ] {
        let error = built(&[(key, value)]).expect_err("out of bounds");
        assert!(
            format!("{error:#}").contains(key),
            "{key}={value}: {error:#}"
        );
    }
}

/// WP-6.6: `required` answers only what it recorded, so permit sampling below one is refused
/// under it and accepted with no log.
#[test]
fn permit_sampling_below_one_is_refused_under_the_required_mode() {
    let logging = [
        (SETTING_AUDIT_PSEUDONYM_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_KEY_REF, "audit-pseudonym"),
        (SETTING_SECRETS_COORDINATOR_ROOT_REF, "coordinator-root"),
    ];
    let built = |extra: &[(&'static str, &'static str)]| {
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[&logging[..], extra].concat())),
        )
    };
    let error = built(&[
        (SETTING_LOG_MODE, "required"),
        (permguard_core::config::SETTING_LOG_SAMPLE_PERMITS, "0.5"),
    ])
    .expect_err("an answer with no record, under the mode that promises one");
    assert!(
        format!("{error:#}").contains(permguard_core::config::SETTING_LOG_SAMPLE_PERMITS),
        "{error:#}"
    );
    built(&[
        (SETTING_LOG_MODE, "required"),
        (permguard_core::config::SETTING_LOG_SAMPLE_PERMITS, "1.0"),
    ])
    .expect("every permit recorded");
    built(&[
        (SETTING_LOG_MODE, "disabled"),
        (permguard_core::config::SETTING_LOG_SAMPLE_PERMITS, "0.5"),
    ])
    .expect("no log, nothing promised");
}

/// WP-6.1: `log.mode` is `required` or `disabled`, following `log.enabled` when unset and
/// refusing an explicit `log.enabled` that contradicts it; `best-effort`, `on_full: open` and the
/// plane's own name are refused, each naming what replaces it.
#[test]
fn the_decision_log_mode_is_required_or_disabled_and_the_plane_names_no_stream() {
    let logging = [
        (SETTING_AUDIT_PSEUDONYM_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_KEY_REF, "audit-pseudonym"),
        (SETTING_SECRETS_COORDINATOR_ROOT_REF, "coordinator-root"),
    ];
    let built = |extra: &[(&'static str, &'static str)]| {
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[&logging[..], extra].concat())),
        )
    };

    assert_eq!(
        built(&[]).expect("off by default").log_mode(),
        DecisionLogMode::Disabled
    );
    let on = built(&[(SETTING_LOG_ENABLED, "true")]).expect("on");
    assert_eq!(on.log_mode(), DecisionLogMode::Required, "required when on");
    assert_eq!(
        on.effective_settings()
            .into_iter()
            .find(|setting| setting.key == SETTING_LOG_MODE)
            .and_then(|setting| setting.value)
            .as_deref(),
        Some("required"),
        "published as it is in force"
    );
    let required = built(&[(SETTING_LOG_MODE, "required")]).expect("required");
    assert!(required.log_enabled(), "the mode turns the log on");
    let disabled = built(&[(SETTING_LOG_MODE, "disabled")]).expect("disabled");
    assert!(!disabled.log_enabled());
    built(&[
        (SETTING_LOG_MODE, "required"),
        (SETTING_LOG_ENABLED, "true"),
    ])
    .expect("an agreeing `enabled`");
    built(&[
        (SETTING_LOG_ON_FULL, "closed"),
        (SETTING_LOG_ENABLED, "true"),
    ])
    .expect("`closed` changes nothing");

    // Two layers saying the log is on and off are refused like one.
    for (file, environment) in [
        (
            (SETTING_LOG_MODE, "required"),
            (SETTING_LOG_ENABLED, "false"),
        ),
        (
            (SETTING_LOG_ENABLED, "false"),
            (SETTING_LOG_MODE, "required"),
        ),
    ] {
        let error = Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new()
                .with_file(pairs(&[&logging[..], &[file]].concat()))
                .with_environment(vec![(environment.0.to_owned(), environment.1.to_owned())]),
        )
        .expect_err("refused");
        assert!(
            format!("{error:#}").contains(SETTING_LOG_ENABLED),
            "{error:#}"
        );
    }
    let overridden = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new()
            .with_file(pairs(
                &[&logging[..], &[(SETTING_LOG_MODE, "disabled")]].concat(),
            ))
            .with_environment(vec![(SETTING_LOG_MODE.to_owned(), "required".to_owned())]),
    )
    .expect("a later layer's mode wins over an earlier one's");
    assert_eq!(overridden.log_mode(), DecisionLogMode::Required);

    for (refused, names) in [
        (vec![(SETTING_LOG_MODE, "best-effort")], "loss"),
        (vec![(SETTING_LOG_MODE, "open")], "required"),
        (
            vec![
                (SETTING_LOG_MODE, "required"),
                (SETTING_LOG_ENABLED, "false"),
            ],
            SETTING_LOG_ENABLED,
        ),
        (
            vec![
                (SETTING_LOG_MODE, "disabled"),
                (SETTING_LOG_ENABLED, "true"),
            ],
            SETTING_LOG_ENABLED,
        ),
        (vec![(SETTING_LOG_ON_FULL, "open")], SETTING_LOG_MODE),
        (vec![(SETTING_LOG_ON_FULL, "sometimes")], "closed"),
        (vec![(SETTING_LOG_PDP_ID, "pdp-1")], "host_id"),
        (vec![(SETTING_EVENTS_PRODUCER_ID, "plane-1")], "host_id"),
        // BUG-0133: nothing polls since the Host imports the history.
        (vec![(SETTING_EVENTS_PULL_INTERVAL, "2s")], "events.import"),
        // Iteration 02, WP-10.4: the Host's engine seals and ships the stream.
        (vec![(SETTING_LOG_BATCH_BYTES, "256k")], "decisions.ship"),
        (vec![(SETTING_LOG_BATCH_INTERVAL, "1s")], "decisions.ship"),
    ] {
        let error = format!("{:#}", built(&refused).expect_err("refused"));
        assert!(error.contains(names), "{refused:?}: {error}");
    }
}

/// A sealed `security` audit day is kept for ever unless the deployment sets its own retention,
/// apart from the `access` and `operations` one (WP-3.7, owner decision of 2026-10-11).
#[test]
fn test_security_audit_days_are_kept_for_ever_unless_their_retention_is_set() {
    let default = config(&[], &[], &[]);
    assert_eq!(default.audit_retention_security(), None);
    assert_eq!(default.audit_retention(), Duration::from_secs(90 * 86_400));
    let set = config(&[(SETTING_AUDIT_RETENTION_SECURITY, "365d")], &[], &[]);
    assert_eq!(
        set.audit_retention_security(),
        Some(Duration::from_secs(365 * 86_400))
    );
    assert_eq!(set.audit_retention(), Duration::from_secs(90 * 86_400));
}

/// WP-5.9: a checkpoint may wait two hours for its acknowledgement unless the deployment says
/// otherwise, from the environment or `operations.audit.checkpoints.max_lag`; never zero.
#[test]
fn test_a_checkpoint_waits_two_hours_for_its_acknowledgement_unless_told() {
    assert_eq!(
        config(&[], &[], &[]).audit_checkpoints_max_lag(),
        Duration::from_secs(2 * 3600)
    );
    assert_eq!(
        config(&[], &[(SETTING_AUDIT_CHECKPOINTS_MAX_LAG, "30m")], &[]).audit_checkpoints_max_lag(),
        Duration::from_secs(30 * 60)
    );
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_environment(pairs(&[(SETTING_AUDIT_CHECKPOINTS_MAX_LAG, "0s")])),
    )
    .expect_err("zero");
    assert!(
        format!("{refused:#}").contains(SETTING_AUDIT_CHECKPOINTS_MAX_LAG),
        "{refused:#}"
    );
    let file = permguard_core::ConfigFile::parse(
        "operations:\n  audit:\n    checkpoints:\n      max_lag: 45m\n",
    )
    .expect("parses");
    assert!(file.settings().contains(&(
        SETTING_AUDIT_CHECKPOINTS_MAX_LAG.to_owned(),
        "45m".to_owned()
    )));
}

/// WP-5.5: a read cursor is valid 24 hours after it is issued unless the deployment says
/// otherwise, from the environment or `operations.streams.cursor_ttl`.
#[test]
fn test_a_read_cursor_is_valid_a_day_unless_told() {
    assert_eq!(
        config(&[], &[], &[]).stream_cursor_ttl(),
        Duration::from_secs(24 * 3600)
    );
    assert_eq!(
        config(&[], &[(SETTING_STREAM_CURSOR_TTL, "2h")], &[]).stream_cursor_ttl(),
        Duration::from_secs(2 * 3600)
    );
    let file = permguard_core::ConfigFile::parse("operations:\n  streams:\n    cursor_ttl: 6h\n")
        .expect("parses");
    assert!(
        file.settings()
            .contains(&(SETTING_STREAM_CURSOR_TTL.to_owned(), "6h".to_owned()))
    );
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_environment(pairs(&[(SETTING_STREAM_CURSOR_TTL, "366d")])),
    )
    .expect_err("past a year");
    assert!(
        format!("{refused:#}").contains("longest a read cursor"),
        "{refused:#}"
    );
    assert_eq!(
        config(&[], &[(SETTING_STREAM_CURSOR_TTL, "365d")], &[]).stream_cursor_ttl(),
        Duration::from_secs(365 * 24 * 3600)
    );
}

/// WP-7.9b: a producer deletes what every required coordinator acknowledged at once unless the
/// deployment declares how long to keep it, from the environment or
/// `operations.streams.acknowledged_retention`; a malformed value is refused.
#[test]
fn test_acknowledged_batches_are_kept_only_as_long_as_declared() {
    assert_eq!(
        config(&[], &[], &[]).stream_acknowledged_retention(),
        Duration::ZERO
    );
    assert_eq!(
        config(&[], &[(SETTING_STREAM_ACKNOWLEDGED_RETENTION, "0s")], &[])
            .stream_acknowledged_retention(),
        Duration::ZERO
    );
    assert_eq!(
        config(&[], &[(SETTING_STREAM_ACKNOWLEDGED_RETENTION, "26h")], &[])
            .stream_acknowledged_retention(),
        Duration::from_secs(26 * 3600)
    );
    let file = permguard_core::ConfigFile::parse(
        "operations:\n  streams:\n    acknowledged_retention: 2d\n",
    )
    .expect("parses");
    assert!(file.settings().contains(&(
        SETTING_STREAM_ACKNOWLEDGED_RETENTION.to_owned(),
        "2d".to_owned()
    )));
    assert!(
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new()
                .with_environment(pairs(&[(SETTING_STREAM_ACKNOWLEDGED_RETENTION, "soon")])),
        )
        .is_err()
    );
}

/// Iteration 04, `1-architecture/6` Shipping: the shipper lingers 200 ms after an append unless
/// the deployment says otherwise, from the environment or `operations.streams.ship_linger`; zero
/// ships at once; past five seconds, or malformed, it is refused.
#[test]
fn test_the_shipper_lingers_as_declared_within_five_seconds() {
    assert_eq!(
        config(&[], &[], &[]).ship_linger(),
        Duration::from_millis(200)
    );
    assert_eq!(
        config(&[], &[(SETTING_STREAM_SHIP_LINGER, "0s")], &[]).ship_linger(),
        Duration::ZERO
    );
    assert_eq!(
        config(&[], &[(SETTING_STREAM_SHIP_LINGER, "5s")], &[]).ship_linger(),
        Duration::from_secs(5)
    );
    let file =
        permguard_core::ConfigFile::parse("operations:\n  streams:\n    ship_linger: 50ms\n")
            .expect("parses");
    assert!(
        file.settings()
            .contains(&(SETTING_STREAM_SHIP_LINGER.to_owned(), "50ms".to_owned()))
    );
    for refused in ["6s", "soon"] {
        assert!(
            Config::from_layers(
                build_settings(),
                NO_DECLARED,
                Layers::new().with_environment(pairs(&[(SETTING_STREAM_SHIP_LINGER, refused)])),
            )
            .is_err(),
            "{refused}"
        );
    }
}

/// WP-7.11: a sweep removes at most ten thousand objects unless the deployment says otherwise,
/// from the environment or `controlPlane.storage.gc.max_removals`; zero is refused.
#[test]
fn test_a_sweep_removes_a_bounded_number_of_objects() {
    assert_eq!(config(&[], &[], &[]).gc_max_removals(), 10_000);
    assert_eq!(
        config(&[], &[(SETTING_GC_MAX_REMOVALS, "250")], &[]).gc_max_removals(),
        250
    );
    assert!(
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_environment(pairs(&[(SETTING_GC_MAX_REMOVALS, "0")])),
        )
        .is_err()
    );
}

/// Iteration 03, E1 and E7: a process keeps its state on files unless its configuration names
/// the other backend, in `storage.backend` or the environment; a name that is neither is refused.
#[test]
fn test_the_storage_backend_is_files_unless_the_configuration_says_otherwise() {
    use permguard_core::volume::Backend;

    let default = config(&[], &[], &[]);
    assert_eq!(default.storage_backend(), Backend::Files);
    assert!(default.storage_backend().has_volume());

    let named = config(
        &[],
        &[(
            permguard_core::config::SETTING_STORAGE_BACKEND,
            "postgresql-s3",
        )],
        &[],
    );
    assert_eq!(named.storage_backend(), Backend::PostgresqlS3);
    assert!(!named.storage_backend().has_volume());

    let file =
        permguard_core::ConfigFile::parse("storage:\n  backend: postgresql-s3\n").expect("parses");
    let pairs_of_file: Vec<(String, String)> = file.settings();
    let pairs_of_file: Vec<(&str, &str)> = pairs_of_file
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        config(&pairs_of_file, &[], &[]).storage_backend(),
        Backend::PostgresqlS3
    );

    assert!(
        Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_environment(pairs(&[(
                permguard_core::config::SETTING_STORAGE_BACKEND,
                "sqlite"
            )])),
        )
        .is_err()
    );
    let refusal = permguard_core::volume::unsupported_command(Backend::PostgresqlS3, "a backup");
    assert!(
        refusal.starts_with(permguard_core::codes::storage::BACKEND_UNSUPPORTED),
        "{refusal}"
    );
}

/// Iteration 03, WP-27.5: on the `postgresql-s3` backend no key is kept in the clear, so the
/// `development` custody is refused at start, for every ring; on files it stays allowed in
/// `development`, and another custody is not refused for that reason.
#[test]
fn test_the_shared_backend_keeps_no_key_in_the_clear() {
    let with = |backend: &str, custody: &str| {
        config(
            &[
                (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
                (SETTING_ASSURANCE_PROFILE, "development"),
                (permguard_core::config::SETTING_STORAGE_BACKEND, backend),
                (permguard_core::config::SETTING_KEYS_CUSTODY, custody),
            ],
            &[],
            &[],
        )
        .validate()
    };
    let refused = with("postgresql-s3", "development").expect_err("a key in the clear is refused");
    assert!(
        refused.to_string().contains("keeps no key in the clear"),
        "{refused}"
    );
    assert!(with("files", "development").is_ok());
    if let Err(other) = with("postgresql-s3", "file") {
        assert!(
            !other.to_string().contains("keeps no key in the clear"),
            "{other}"
        );
    }
}

/// Iteration 03, WP-28.1: a process on `postgresql-s3` is told where its database and its
/// bucket are, or refuses before it connects; a connection is in the clear only in development
/// and only on a loopback address. On files the settings are not read.
#[test]
fn test_the_shared_backend_is_told_where_its_database_and_bucket_are() {
    use permguard_core::config::{
        SETTING_STORAGE_BACKEND, SETTING_STORAGE_POSTGRESQL_DATABASE,
        SETTING_STORAGE_POSTGRESQL_HOST, SETTING_STORAGE_POSTGRESQL_TLS,
        SETTING_STORAGE_POSTGRESQL_USER, SETTING_STORAGE_S3_ACCESS_KEY, SETTING_STORAGE_S3_BUCKET,
        SETTING_STORAGE_S3_ENDPOINT, SETTING_STORAGE_S3_REGION, SETTING_STORAGE_S3_SECRET_REF,
    };
    let complete = [
        (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
        (permguard_core::config::SETTING_KEYS_CUSTODY, "file"),
        (SETTING_STORAGE_BACKEND, "postgresql-s3"),
        (SETTING_STORAGE_POSTGRESQL_HOST, "db.internal"),
        (SETTING_STORAGE_POSTGRESQL_DATABASE, "permguard"),
        (SETTING_STORAGE_POSTGRESQL_USER, "permguard"),
        (SETTING_STORAGE_S3_ENDPOINT, "https://s3.internal:9000"),
        (SETTING_STORAGE_S3_REGION, "eu-west-1"),
        (SETTING_STORAGE_S3_BUCKET, "permguard"),
        (SETTING_STORAGE_S3_ACCESS_KEY, "AKIA"),
        (SETTING_STORAGE_S3_SECRET_REF, "s3-secret"),
    ];
    let with = |changes: &[(&str, &str)], development: bool| {
        let mut settings: Vec<(&str, &str)> = complete
            .iter()
            .filter(|(key, _)| !changes.iter().any(|(changed, _)| changed == key))
            .copied()
            .collect();
        settings.extend(changes.iter().filter(|(_, value)| !value.is_empty()));
        settings.push((SETTING_ASSURANCE_PROFILE, "development"));
        settings.push((
            permguard_core::config::SETTING_DEVELOPMENT_MODE,
            if development { "true" } else { "false" },
        ));
        let config = config(&settings, &[], &[]);
        let connection = config.storage_connection().clone();
        (config.validate().map(|_| ()), connection)
    };
    let refusal = |result: Result<(), anyhow::Error>| match result {
        Ok(()) => String::new(),
        Err(error) => format!("{error:#}"),
    };
    // What the backend needs, one at a time, each by its key in the file and by its variable
    // (BUG-0379).
    for (key, missing) in [
        ("storage.postgresql.host", SETTING_STORAGE_POSTGRESQL_HOST),
        (
            "storage.postgresql.database",
            SETTING_STORAGE_POSTGRESQL_DATABASE,
        ),
        ("storage.postgresql.user", SETTING_STORAGE_POSTGRESQL_USER),
        ("storage.s3.endpoint", SETTING_STORAGE_S3_ENDPOINT),
        ("storage.s3.region", SETTING_STORAGE_S3_REGION),
        ("storage.s3.bucket", SETTING_STORAGE_S3_BUCKET),
        ("storage.s3.access_key", SETTING_STORAGE_S3_ACCESS_KEY),
        ("storage.s3.secret_ref", SETTING_STORAGE_S3_SECRET_REF),
    ] {
        let (result, _) = with(&[(missing, "")], true);
        let refused = refusal(result);
        assert!(
            refused.contains(&format!(
                "needs `{key}` in the configuration file or {missing} in the environment"
            )),
            "{missing}: {refused}"
        );
    }
    // Defaults, and nothing about the connection refused when it is complete.
    let (result, connection) = with(&[], true);
    assert!(!refusal(result).contains("postgresql-s3` storage backend needs"));
    assert_eq!(connection.postgresql_port(), 5432);
    assert_eq!(connection.postgresql_pool(), 16);
    assert!(connection.postgresql_tls);
    // In the clear: only in development, only on a loopback address.
    for (changes, development, refused) in [
        (
            vec![(SETTING_STORAGE_S3_ENDPOINT, "http://127.0.0.1:9000")],
            true,
            false,
        ),
        (
            vec![(SETTING_STORAGE_S3_ENDPOINT, "http://127.0.0.1:9000")],
            false,
            true,
        ),
        (
            vec![(SETTING_STORAGE_S3_ENDPOINT, "http://s3.internal:9000")],
            true,
            true,
        ),
        (
            vec![(SETTING_STORAGE_S3_ENDPOINT, "s3.internal:9000")],
            true,
            true,
        ),
        (
            vec![
                (SETTING_STORAGE_POSTGRESQL_TLS, "disabled"),
                (SETTING_STORAGE_POSTGRESQL_HOST, "127.0.0.1"),
            ],
            true,
            false,
        ),
        (
            vec![(SETTING_STORAGE_POSTGRESQL_TLS, "disabled")],
            true,
            true,
        ),
        (
            vec![
                (SETTING_STORAGE_POSTGRESQL_TLS, "disabled"),
                (SETTING_STORAGE_POSTGRESQL_HOST, "127.0.0.1"),
            ],
            false,
            true,
        ),
    ]
    .into_iter()
    // A loopback address is `localhost` or a loopback IP written literally; a host name that
    // starts like one, or a URL whose host follows user information, is not (BUG-0358).
    .chain(
        [
            ("http://localhost:9000", false),
            ("http://[::1]:9000", false),
            ("http://127.0.0.1:9000/bucket", false),
            ("http://127.example.invalid:9000", true),
            ("http://localhost:1@10.0.0.1", true),
            ("http://10.0.0.1:9000", true),
        ]
        .map(|(endpoint, refused)| (vec![(SETTING_STORAGE_S3_ENDPOINT, endpoint)], true, refused)),
    )
    .chain(
        ["127.example.invalid", "localhost", "::1", "10.0.0.1"].map(|host| {
            (
                vec![
                    (SETTING_STORAGE_POSTGRESQL_TLS, "disabled"),
                    (SETTING_STORAGE_POSTGRESQL_HOST, host),
                ],
                true,
                !matches!(host, "localhost" | "::1"),
            )
        }),
    ) {
        let (result, _) = with(&changes, development);
        let text = refusal(result);
        let in_the_clear = text.contains("in the clear") || text.contains("https://host:port");
        assert_eq!(
            in_the_clear, refused,
            "{changes:?} in development {development}: {text}"
        );
    }
    // What the bucket encrypts with: its own keys by default, or a key of its KMS; nothing only
    // in development.
    use permguard_core::config::SETTING_STORAGE_S3_ENCRYPTION;
    assert_eq!(connection.s3_encryption, "managed");
    for (encryption, development, refused) in [
        ("kms:permguard", false, false),
        ("none", true, false),
        ("none", false, true),
        ("kms:", true, true),
        ("aes", true, true),
    ] {
        let (result, _) = with(&[(SETTING_STORAGE_S3_ENCRYPTION, encryption)], development);
        let text = refusal(result);
        assert_eq!(
            text.contains(SETTING_STORAGE_S3_ENCRYPTION),
            refused,
            "{encryption} in development {development}: {text}"
        );
    }
    // On files nothing of it is asked for.
    let files = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ASSURANCE_PROFILE, "development"),
        ],
        &[],
        &[],
    )
    .validate();
    assert!(!refusal(files.map(|_| ())).contains("postgresql-s3"));
}

/// WP-7.12: a transfer session stays open fifteen minutes by default, and at most an hour.
#[test]
fn test_a_transfer_session_is_open_at_most_an_hour() {
    assert_eq!(
        config(&[], &[], &[]).notp_transfer_ttl(),
        Duration::from_secs(15 * 60)
    );
    assert_eq!(
        config(&[], &[(SETTING_NOTP_TRANSFER_TTL, "1h")], &[]).notp_transfer_ttl(),
        Duration::from_secs(60 * 60)
    );
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_environment(pairs(&[(SETTING_NOTP_TRANSFER_TTL, "61m")])),
    )
    .expect_err("past an hour");
    assert!(
        format!("{refused:#}").contains("longest a transfer session"),
        "{refused:#}"
    );
}

/// TS-3: evaluation runs on a pool of its own, sized to the Host's cores unless a deployment sets
/// it, with a bounded queue in front; the storage pool keeps `max_blocking`.
#[test]
fn test_the_evaluation_pool_defaults_to_the_cores_and_is_configured_apart_from_storage() {
    let defaults = config(&[], &[], &[]);
    assert_eq!(defaults.evaluation_concurrency(), host_cores());
    assert_eq!(defaults.evaluation_queue(), default_max_blocking());
    assert_eq!(defaults.max_blocking(), default_max_blocking());

    let set = config(
        &[(SETTING_EVALUATION_CONCURRENCY, "3")],
        &[(SETTING_EVALUATION_QUEUE, "0")],
        &[],
    );
    assert_eq!(
        (set.evaluation_concurrency(), set.evaluation_queue()),
        (3, 0)
    );
    let effective: std::collections::BTreeMap<String, Option<String>> = set
        .effective_settings()
        .into_iter()
        .map(|setting| (setting.key, setting.value))
        .collect();
    assert_eq!(
        effective[SETTING_EVALUATION_CONCURRENCY].as_deref(),
        Some("3")
    );
    // Unset, the value in force is the cores, rendered — never an empty setting.
    let effective: std::collections::BTreeMap<String, Option<String>> = defaults
        .effective_settings()
        .into_iter()
        .map(|setting| (setting.key, setting.value))
        .collect();
    assert_eq!(
        effective[SETTING_EVALUATION_CONCURRENCY].as_deref(),
        Some(host_cores().to_string().as_str())
    );
}

#[test]
fn test_an_evaluation_pool_of_no_slots_is_refused() {
    let refused = Config::from_layers(
        build_settings(),
        NO_DECLARED,
        Layers::new().with_environment(pairs(&[(SETTING_EVALUATION_CONCURRENCY, "0")])),
    );
    let error = refused.expect_err("zero slots decide nothing").to_string();
    assert!(error.contains(SETTING_EVALUATION_CONCURRENCY), "{error}");
}

/// The two pools draw on the runtime's blocking threads: asking for more than it lends would let
/// one wait invisibly behind the other.
#[test]
fn test_pools_that_together_exceed_the_runtimes_blocking_threads_are_refused() {
    let fits = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ASSURANCE_PROFILE, "development"),
            (SETTING_EVALUATION_CONCURRENCY, "256"),
            (SETTING_MAX_BLOCKING, "128"),
        ],
        &[],
        &[],
    );
    assert!(fits.validate().is_ok());
    let over = config(
        &[
            (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
            (SETTING_ASSURANCE_PROFILE, "development"),
            (SETTING_EVALUATION_CONCURRENCY, "257"),
            (SETTING_MAX_BLOCKING, "128"),
        ],
        &[],
        &[],
    );
    let error = over
        .validate()
        .expect_err("more than the runtime lends")
        .to_string();
    assert!(
        error.contains(&RUNTIME_BLOCKING_THREADS.to_string()),
        "{error}"
    );
}

/// TS-4: `host.operations` opens a decision stream's run while the decision waits, and the
/// no-network invariant keeps a remote KMS off that path: with the decision log on, a `kms`
/// `host.operations` is refused at start; with it off, the same custody is accepted.
#[test]
fn test_a_kms_operations_ring_is_refused_where_decisions_are_recorded() {
    let kms = [
        (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:5556"),
        (SETTING_ASSURANCE_PROFILE, "development"),
        (SETTING_KEYS_OPERATIONS_CUSTODY, "kms"),
        (SETTING_KEYS_KMS_ADDRESS, "https://vault:8200"),
        (SETTING_KEYS_KMS_TOKEN_REF, "vault-token"),
    ];
    let recording = [
        (SETTING_LOG_ENABLED, "true"),
        (SETTING_SECRETS_COORDINATOR_ROOT_REF, "zone-root"),
        (SETTING_AUDIT_PSEUDONYM_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_KEY_REF, "audit-pseudonym"),
    ];
    let refused = config(&[&kms[..], &recording[..]].concat(), &[], &[])
        .validate()
        .expect_err("a remote KMS on the decision path")
        .to_string();
    assert!(refused.contains("decision path"), "{refused}");
    let accepted = config(&kms, &[], &[]).validate();
    assert!(
        accepted.is_ok(),
        "off the decision path the KMS keeps the ring: {accepted:?}"
    );
}

/// BUG-0160: the largest event record a Data Plane accepts is never more than the Host's event
/// stream carries. The default is the stream's own bound, `256K` is read, and a larger value is
/// refused, naming the bound, rather than capped in silence.
#[test]
fn test_the_event_record_bound_never_exceeds_the_stream() {
    use permguard_core::config::{
        DEFAULT_EVENTS_MAX_RECORD_BYTES, EVENTS_STREAM_MAX_RECORD_BYTES,
        SETTING_EVENTS_MAX_RECORD_BYTES,
    };

    const { assert!(DEFAULT_EVENTS_MAX_RECORD_BYTES <= EVENTS_STREAM_MAX_RECORD_BYTES) };
    assert_eq!(
        config(&[], &[], &[]).events_max_record_bytes(),
        EVENTS_STREAM_MAX_RECORD_BYTES
    );
    assert_eq!(
        config(&[], &[(SETTING_EVENTS_MAX_RECORD_BYTES, "256K")], &[]).events_max_record_bytes(),
        256 * 1024
    );
    assert_eq!(
        config(&[], &[(SETTING_EVENTS_MAX_RECORD_BYTES, "64K")], &[]).events_max_record_bytes(),
        64 * 1024
    );
    for larger in ["1M", "4M", "262145"] {
        let refused = Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_environment(pairs(&[(SETTING_EVENTS_MAX_RECORD_BYTES, larger)])),
        )
        .expect_err("past the stream's bound");
        assert!(
            format!("{refused:#}").contains("256K or less"),
            "{larger}: {refused:#}"
        );
    }
}

/// BUG-0256: the quarantine's threshold and cooldown default to 3 and 30s, are read from the
/// `dataPlane.authz.quarantine` block's settings, and are refused outside 1 to 100 overruns and
/// 1s to 1h.
#[test]
fn the_quarantine_bounds_are_configured_within_their_limits() {
    use permguard_core::config::{
        SETTING_AUTHZ_QUARANTINE_COOLDOWN, SETTING_AUTHZ_QUARANTINE_OVERRUNS,
    };

    let defaults = config(&[], &[], &[]);
    assert_eq!(defaults.authz_quarantine_overruns(), 3);
    assert_eq!(
        defaults.authz_quarantine_cooldown(),
        std::time::Duration::from_secs(30)
    );
    let set = config(
        &[
            (SETTING_AUTHZ_QUARANTINE_OVERRUNS, "5"),
            (SETTING_AUTHZ_QUARANTINE_COOLDOWN, "2m"),
        ],
        &[],
        &[],
    );
    assert_eq!(set.authz_quarantine_overruns(), 5);
    assert_eq!(
        set.authz_quarantine_cooldown(),
        std::time::Duration::from_secs(120)
    );
    for (key, value) in [
        (SETTING_AUTHZ_QUARANTINE_OVERRUNS, "0"),
        (SETTING_AUTHZ_QUARANTINE_OVERRUNS, "101"),
        (SETTING_AUTHZ_QUARANTINE_COOLDOWN, "0s"),
        (SETTING_AUTHZ_QUARANTINE_COOLDOWN, "2h"),
    ] {
        let refused = Config::from_layers(
            build_settings(),
            NO_DECLARED,
            Layers::new().with_file(pairs(&[(key, value)])),
        );
        assert!(refused.is_err(), "{key}={value}");
    }
}
