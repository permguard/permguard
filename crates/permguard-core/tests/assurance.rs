// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The assurance framework at Bootstrap (WP-2.8): the profile a configuration states, the controls
//! it adds, the relaxations its values amount to, and what `Config::validate` refuses.

#![allow(clippy::expect_used)]

use permguard_core::assurance::{AssuranceProfile, EvidenceClass, Relaxation};
use permguard_core::config::*;
use permguard_core::{BuildSettings, Config};

fn config(settings: &[(&str, &str)]) -> Config {
    // A stated key lifecycle, so a test that enables a ring reaches the profile's judgement and
    // not the lifecycle rule, which runs first.
    let mut all = vec![
        (SETTING_PUBLIC_HTTP_ADDR, "0.0.0.0:6443"),
        (SETTING_KEYS_PUBLISH_AHEAD, "1h"),
        (SETTING_KEYS_ROTATE_EVERY, "30d"),
        (SETTING_KEYS_RETAIN, "365d"),
    ];
    all.extend_from_slice(settings);
    Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        [
            "PERMGUARD_DATA_HTTP_TLS_MIN_VERSION",
            "PERMGUARD_DATA_HTTP_TLS_TERMINATED_UPSTREAM",
            SETTING_DATA_GRPC_ADDR,
            SETTING_DATA_GRPC_ENABLED,
            SETTING_RUNTIME_PLANES,
        ],
        Layers::new().with_file(
            all.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the layers build a config")
}

/// What `regulated` keeps the identity and operations keys in (WP-3.2): a PKCS#11 token.
const IN_A_TOKEN: &[(&str, &str)] = &[
    (SETTING_KEYS_IDENTITY_CUSTODY, "pkcs11"),
    (SETTING_KEYS_OPERATIONS_CUSTODY, "pkcs11"),
    (
        SETTING_KEYS_PKCS11_MODULE,
        "/usr/lib/softhsm/libsofthsm2.so",
    ),
    (SETTING_KEYS_PKCS11_TOKEN_LABEL, "permguard"),
    (SETTING_KEYS_PKCS11_PIN_REF, "hsm-pin"),
];

/// `settings` under `regulated`, its keys in a token.
fn regulated(settings: &[(&str, &str)]) -> Config {
    let mut all = vec![(SETTING_ASSURANCE_PROFILE, "regulated")];
    all.extend_from_slice(IN_A_TOKEN);
    all.extend_from_slice(settings);
    config(&all)
}

fn refusal(config: &Config) -> String {
    format!("{:#}", config.validate().expect_err("refused at Bootstrap"))
}

#[test]
fn a_configuration_that_states_no_profile_is_production() {
    let config = config(&[]);
    assert_eq!(config.assurance().profile(), AssuranceProfile::Production);
    config.validate().expect("nothing relaxed, nothing refused");
    let report = config.assurance().report(&config.relaxations_in_force());
    assert_eq!(report.profile, "production");
    assert_eq!(report.enforcement, "local");
    assert!(report.added_controls.is_empty() && report.relaxations.is_empty());
}

#[test]
fn the_profile_is_one_of_three_words() {
    for (word, profile) in [
        ("development", AssuranceProfile::Development),
        ("production", AssuranceProfile::Production),
        ("regulated", AssuranceProfile::Regulated),
    ] {
        assert_eq!(
            config(&[(SETTING_ASSURANCE_PROFILE, word)])
                .assurance()
                .profile(),
            profile
        );
    }
    let refused = Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![(
            SETTING_ASSURANCE_PROFILE.to_owned(),
            "high-assurance".to_owned(),
        )]),
    )
    .expect_err("a retired spelling is not a profile");
    assert!(format!("{refused:#}").contains("PERMGUARD_ASSURANCE_PROFILE"));
}

/// Row `TLS`: 1.2 is a published relaxation under `development` and `production`, refused under
/// `regulated` and wherever `tls.1_3_only` was added.
#[test]
fn a_tls_1_2_minimum_is_a_published_relaxation_below_regulated_and_refused_at_it() {
    for profile in ["development", "production"] {
        let relaxed = config(&[
            (SETTING_ASSURANCE_PROFILE, profile),
            ("PERMGUARD_DATA_HTTP_TLS_MIN_VERSION", "1.2"),
        ]);
        relaxed.validate().expect("permitted");
        // Under `development` the identity key is plaintext too (WP-3.2): its custody defaults
        // to `development` there.
        let (expected, published) = if profile == "development" {
            (
                vec![Relaxation::Tls12Compat, Relaxation::CustodyPlaintext],
                vec!["custody.plaintext", "tls.1_2_compat"],
            )
        } else {
            (vec![Relaxation::Tls12Compat], vec!["tls.1_2_compat"])
        };
        assert_eq!(relaxed.relaxations_in_force(), expected);
        assert_eq!(
            relaxed
                .assurance()
                .report(&relaxed.relaxations_in_force())
                .relaxations,
            published,
            "published under {profile}"
        );
    }
    let regulated = regulated(&[("PERMGUARD_DATA_HTTP_TLS_MIN_VERSION", "1.2")]);
    let why = refusal(&regulated);
    assert!(
        why.contains("tls.1_2_compat") && why.contains("tls.1_3_only"),
        "{why}"
    );

    let ratcheted = config(&[
        (SETTING_ASSURANCE_ADDED_CONTROLS, "tls.1_3_only"),
        ("PERMGUARD_DATA_HTTP_TLS_MIN_VERSION", "1.2"),
    ]);
    assert!(refusal(&ratcheted).contains("tls.1_2_compat"));
    let clean = config(&[(SETTING_ASSURANCE_ADDED_CONTROLS, "tls.1_3_only")]);
    clean.validate().expect("1.3 everywhere");
    assert_eq!(
        clean.assurance().report(&[]).added_controls,
        vec!["tls.1_3_only"]
    );
}

/// Row `private key custody`: a key ring kept in plaintext files is permitted and published under
/// `development` and refused at Bootstrap from `production` (owner decision, 2026-10-07).
#[test]
fn plaintext_key_custody_is_published_in_development_and_refused_from_production() {
    for ring in [
        SETTING_KEYS_ENABLED,
        SETTING_CONTROL_KEYS_ENABLED,
        SETTING_DATA_KEYS_ENABLED,
    ] {
        let development = config(&[(SETTING_ASSURANCE_PROFILE, "development"), (ring, "true")]);
        assert_eq!(
            development.relaxations_in_force(),
            vec![Relaxation::CustodyPlaintext],
            "{ring}"
        );
        for profile in ["production", "regulated"] {
            // Stated: outside development the custody defaults to `file` (WP-3.2).
            let why = refusal(&config(&[
                (SETTING_ASSURANCE_PROFILE, profile),
                (SETTING_KEYS_CUSTODY, "development"),
                (ring, "true"),
            ]));
            assert!(
                why.contains("custody.plaintext") && why.contains("custody.encrypted"),
                "{ring} under {profile}: {why}"
            );
        }
    }
}

/// Row `experimental runtimes`: opted into below `regulated`, never served at it.
#[test]
fn an_experimental_runtime_is_never_opted_into_under_regulated() {
    let key = experimental_setting_key("dogwood");
    config(&[
        (SETTING_ASSURANCE_PROFILE, "production"),
        (key.as_str(), "true"),
    ])
    .validate()
    .expect("the language gate decides below regulated");
    let why = refusal(&regulated(&[(key.as_str(), "true")]));
    assert!(
        why.contains("dogwood") && why.contains("runtime.experimental_forbidden"),
        "{why}"
    );
    let ratcheted = config(&[
        (
            SETTING_ASSURANCE_ADDED_CONTROLS,
            "runtime.experimental_forbidden",
        ),
        (key.as_str(), "true"),
    ]);
    assert!(refusal(&ratcheted).contains("runtime.experimental_forbidden"));
}

/// The ratchet: a control is added by name and never removed; an unknown name is refused when the
/// configuration is read, and a control of the own profile is in force without being listed.
#[test]
fn added_controls_are_read_by_name_and_an_unknown_one_is_refused() {
    let added = config(&[
        (SETTING_ASSURANCE_PROFILE, "production"),
        (
            SETTING_ASSURANCE_ADDED_CONTROLS,
            "tls.1_3_only,\nruntime.experimental_forbidden, schema.partition",
        ),
    ]);
    assert_eq!(
        added.assurance().report(&[]).added_controls,
        vec!["runtime.experimental_forbidden", "tls.1_3_only"]
    );
    let refused = Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(vec![(
            SETTING_ASSURANCE_ADDED_CONTROLS.to_owned(),
            "tls.1_2_compat".to_owned(),
        )]),
    )
    .expect_err("a relaxation is not a control, and nothing disables one");
    assert!(format!("{refused:#}").contains("not an assurance control"));
}

/// The ratchet never lists a control as in force that nothing enforces: a control this build
/// enforces only at its floor cannot be added below it.
#[test]
fn a_control_enforced_only_at_its_floor_cannot_be_added_below_it() {
    for control in ["custody.hsm", "schema.rego_input"] {
        let why = refusal(&config(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            (SETTING_ASSURANCE_ADDED_CONTROLS, control),
        ]));
        assert!(why.contains(control) && why.contains("regulated"), "{why}");
    }
    // At its own floor it is in force anyway, so naming it changes nothing and is accepted.
    regulated(&[(SETTING_ASSURANCE_ADDED_CONTROLS, "custody.hsm")])
        .validate()
        .expect("a control of the own profile");
    // The plan receipts enforce dual control wherever it is in force (WP-3.9): a production
    // deployment may add it.
    config(&[
        (SETTING_ASSURANCE_PROFILE, "production"),
        (SETTING_ASSURANCE_ADDED_CONTROLS, "operations.dual_control"),
    ])
    .validate()
    .expect("dual control added below its floor");
    // `custody.encrypted` is enforced at Bootstrap, so a development machine may add it.
    let why = refusal(&config(&[
        (SETTING_ASSURANCE_PROFILE, "development"),
        (SETTING_ASSURANCE_ADDED_CONTROLS, "custody.encrypted"),
        (SETTING_KEYS_ENABLED, "true"),
    ]));
    assert!(why.contains("custody.plaintext"), "{why}");
}

#[test]
fn the_file_carries_the_profile_and_the_added_controls() {
    let file = permguard_core::ConfigFile::parse(
        "assurance:\n  profile: regulated\n  added_controls: [custody.hsm, tls.1_3_only]\n",
    )
    .expect("the file parses");
    let settings = file.settings();
    assert!(settings.contains(&(SETTING_ASSURANCE_PROFILE.to_owned(), "regulated".to_owned())));
    assert!(settings.contains(&(
        SETTING_ASSURANCE_ADDED_CONTROLS.to_owned(),
        "custody.hsm,tls.1_3_only".to_owned()
    )));
}

/// WP-4.2: the evidence classes are a threshold, weakest first, by their stable names.
#[test]
fn the_evidence_classes_are_ordered_weakest_first_by_their_stable_names() {
    assert!(EvidenceClass::Declared < EvidenceClass::OperatorApproved);
    assert!(EvidenceClass::OperatorApproved < EvidenceClass::Attested);
    for (class, name) in [
        (EvidenceClass::Declared, "declared"),
        (EvidenceClass::OperatorApproved, "operator-approved"),
        (EvidenceClass::Attested, "attested"),
    ] {
        assert_eq!(class.as_str(), name);
        assert_eq!(name.parse::<EvidenceClass>(), Ok(class));
    }
    assert!("approved".parse::<EvidenceClass>().is_err());
}

/// WP-2.11: a declared upstream TLS termination, the process's or a Plane endpoint's, is the
/// relaxation `tls.terminated_upstream`: published below `regulated`, refused at it and wherever
/// `tls.1_3_only` was added.
#[test]
fn test_an_upstream_termination_is_a_relaxation_regulated_refuses() {
    for declared in [
        SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM,
        "PERMGUARD_DATA_HTTP_TLS_TERMINATED_UPSTREAM",
    ] {
        let relaxed = config(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            (declared, "true"),
            (SETTING_PUBLIC_TRUSTED_PROXIES, "127.0.0.1/32,::1/128"),
        ]);
        relaxed.validate().expect("permitted under production");
        assert_eq!(
            relaxed.relaxations_in_force(),
            vec![Relaxation::TlsTerminatedUpstream],
            "{declared}"
        );
        assert_eq!(
            relaxed
                .assurance()
                .report(&relaxed.relaxations_in_force())
                .relaxations,
            vec!["tls.terminated_upstream"]
        );
        let why = refusal(&regulated(&[(declared, "true")]));
        assert!(
            why.contains("tls.terminated_upstream") && why.contains("tls.1_3_only"),
            "{why}"
        );
        let ratcheted = config(&[
            (SETTING_ASSURANCE_ADDED_CONTROLS, "tls.1_3_only"),
            (declared, "true"),
        ]);
        assert!(refusal(&ratcheted).contains("tls.terminated_upstream"));
        let stated_false = config(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            (declared, "false"),
        ]);
        assert!(stated_false.relaxations_in_force().is_empty(), "{declared}");
        // A value that does not read as false errs toward publishing and refusing.
        let unreadable = config(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            ("PERMGUARD_DATA_HTTP_TLS_TERMINATED_UPSTREAM", "perhaps"),
        ]);
        assert_eq!(
            unreadable.relaxations_in_force(),
            vec![Relaxation::TlsTerminatedUpstream]
        );
    }
}

/// Iteration 06, D13: behind a terminator every connection comes from the proxy, so from
/// `production` up a declared termination needs the proxies the client is read from. Development
/// is not asked, and a list that cannot be read, or that trusts every address, is refused.
#[test]
fn test_an_upstream_termination_without_trusted_proxies_is_refused_from_production() {
    for declared in [
        SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM,
        "PERMGUARD_DATA_HTTP_TLS_TERMINATED_UPSTREAM",
    ] {
        let why = refusal(&config(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            (declared, "true"),
        ]));
        assert!(
            why.contains("public.trusted_proxies") && why.contains(SETTING_PUBLIC_TRUSTED_PROXIES),
            "{why}"
        );
        config(&[
            (SETTING_ASSURANCE_PROFILE, "development"),
            (declared, "true"),
        ])
        .validate()
        .expect("development is not asked for the list");
        let listed = config(&[
            (SETTING_ASSURANCE_PROFILE, "production"),
            (declared, "true"),
            (SETTING_PUBLIC_TRUSTED_PROXIES, "10.0.0.0/8"),
        ]);
        listed.validate().expect("the list is stated");
        assert!(
            listed
                .public_trusted_proxies()
                .trusts("10.1.2.3".parse().expect("ip"))
        );
    }
    for unreadable in ["10.0.0.0/33", "ingress.internal", "0.0.0.0/0"] {
        let refused = Config::from_layers(
            BuildSettings::new("1.2.3", "2026", "Build Holder"),
            std::iter::empty::<&str>(),
            Layers::new().with_file(vec![(
                SETTING_PUBLIC_TRUSTED_PROXIES.to_owned(),
                unreadable.to_owned(),
            )]),
        );
        assert!(refused.is_err(), "{unreadable}");
    }
}

/// WP-7.5b, IFACE-06: the Data Plane's evaluation interfaces over gRPC are a published relaxation,
/// `grpc.transport_parity_partial`, wherever its gRPC listener serves them; not while the listener
/// is off or unset; and under `regulated`, which requires the strict decoder, they are not served,
/// so nothing is relaxed and Bootstrap passes.
#[test]
fn grpc_evaluation_is_a_published_partial_parity_below_regulated_and_not_served_at_it() {
    let served = config(&[(SETTING_DATA_GRPC_ADDR, "0.0.0.0:7443")]);
    served.validate().expect("permitted under production");
    assert!(served.grpc_evaluation_served());
    assert!(
        config(&[
            (SETTING_DATA_GRPC_ADDR, "0.0.0.0:7443"),
            (SETTING_RUNTIME_PLANES, "control, data"),
        ])
        .grpc_evaluation_served(),
        "the data plane among the hosted ones"
    );
    assert_eq!(
        served.relaxations_in_force(),
        vec![Relaxation::GrpcTransportParityPartial]
    );
    assert_eq!(
        served
            .assurance()
            .report(&served.relaxations_in_force())
            .relaxations,
        vec!["grpc.transport_parity_partial"]
    );

    for (case, settings) in [
        ("no listener", vec![]),
        (
            "a listener switched off",
            vec![
                (SETTING_DATA_GRPC_ADDR, "0.0.0.0:7443"),
                (SETTING_DATA_GRPC_ENABLED, "false"),
            ],
        ),
        ("an empty address", vec![(SETTING_DATA_GRPC_ADDR, "  ")]),
        (
            "a process that does not host the data plane",
            vec![
                (SETTING_DATA_GRPC_ADDR, "0.0.0.0:7443"),
                (SETTING_RUNTIME_PLANES, "control"),
            ],
        ),
    ] {
        let quiet = config(&settings);
        assert!(!quiet.grpc_evaluation_served(), "{case}");
        assert!(quiet.relaxations_in_force().is_empty(), "{case}");
    }

    let strict = regulated(&[(SETTING_DATA_GRPC_ADDR, "0.0.0.0:7443")]);
    assert!(
        !strict.grpc_evaluation_served(),
        "the strict decoder is required and absent: not served"
    );
    assert!(
        !strict
            .relaxations_in_force()
            .contains(&Relaxation::GrpcTransportParityPartial)
    );
    strict
        .validate()
        .expect("nothing regulated forbids is in force");
    assert!(!strict.grpc_evaluation_permitted());
    assert!(served.grpc_evaluation_permitted());
}

/// Every member of a decision kept in clear, `["*"]` in the decision log's `include` or the
/// decision store's `accept`, is the relaxation `decisions.include_all`: published under
/// `production`, refused under `regulated` and wherever `decisions.include_named` was added.
#[test]
fn test_including_every_member_is_a_relaxation_regulated_refuses() {
    use permguard_core::decisions::IncludeSection;

    let every = IncludeSection {
        context: vec!["*".to_owned()],
        ..IncludeSection::default()
    };
    let named = IncludeSection {
        context: vec!["mfa".to_owned()],
        ..IncludeSection::default()
    };
    let logs = |config: Config, include: &IncludeSection| {
        config
            .with_log_destination(None, include.clone())
            .expect("a well-formed include")
    };
    let stores = |config: Config, accept: &IncludeSection| {
        config
            .with_decision_accept(Some(accept.clone()))
            .expect("a well-formed accept")
    };

    for relaxed in [
        logs(config(&[(SETTING_ASSURANCE_PROFILE, "production")]), &every),
        stores(config(&[(SETTING_ASSURANCE_PROFILE, "production")]), &every),
    ] {
        relaxed.validate().expect("permitted under production");
        assert_eq!(
            relaxed
                .assurance()
                .report(&relaxed.relaxations_in_force())
                .relaxations,
            vec!["decisions.include_all"]
        );
    }
    logs(
        config(&[(SETTING_ASSURANCE_PROFILE, "development")]),
        &every,
    )
    .validate()
    .expect("permitted under development");
    for refused in [logs(regulated(&[]), &every), stores(regulated(&[]), &every)] {
        let why = refusal(&refused);
        assert!(
            why.contains("decisions.include_all") && why.contains("decisions.include_named"),
            "{why}"
        );
    }
    let ratcheted = config(&[(SETTING_ASSURANCE_ADDED_CONTROLS, "decisions.include_named")]);
    assert!(refusal(&logs(ratcheted, &every)).contains("decisions.include_all"));

    // Members named one at a time relax nothing, under any profile.
    let one_at_a_time = logs(regulated(&[]), &named);
    one_at_a_time
        .validate()
        .expect("named members are what regulated asks for");
    assert!(one_at_a_time.relaxations_in_force().is_empty());
}

/// `*` stands alone, and a name is never empty: both refused when the block is read.
#[test]
fn test_an_include_mixing_the_star_with_names_is_refused() {
    use permguard_core::decisions::IncludeSection;

    let mixed = IncludeSection {
        subject_properties: vec!["*".to_owned(), "department".to_owned()],
        ..IncludeSection::default()
    };
    let why = config(&[])
        .with_log_destination(None, mixed.clone())
        .expect_err("refused");
    assert!(
        why.to_string()
            .contains("dataPlane.decisions.log.include.subject_properties"),
        "{why}"
    );
    let why = config(&[])
        .with_decision_accept(Some(mixed))
        .expect_err("refused");
    assert!(
        why.to_string()
            .contains("controlPlane.decisions.accept.subject_properties"),
        "{why}"
    );
    let empty = IncludeSection {
        context: vec![" ".to_owned()],
        ..IncludeSection::default()
    };
    assert!(config(&[]).with_log_destination(None, empty).is_err());
}

/// The ceiling a decision store holds its producers to: the declared one, nothing in clear under
/// `regulated` when none is declared, and the producers' own inclusion otherwise.
#[test]
fn test_the_decision_ceiling_defaults_to_nothing_in_clear_under_regulated() {
    use permguard_core::decisions::IncludeSection;

    assert_eq!(
        regulated(&[]).decision_ceiling(),
        Some(IncludeSection::default())
    );
    assert_eq!(
        config(&[(SETTING_ASSURANCE_PROFILE, "production")]).decision_ceiling(),
        None
    );
    let declared = IncludeSection {
        context: vec!["mfa".to_owned()],
        ..IncludeSection::default()
    };
    let config = regulated(&[])
        .with_decision_accept(Some(declared.clone()))
        .expect("well formed");
    assert_eq!(config.decision_ceiling(), Some(declared));
}

/// `req4-egress-proxy-otlp-tls.md` Part 1, Profiles (O5), SEC-071: `regulated` refuses an
/// `http://` collector off loopback at the start, the exporter's own and Bootstrap's, and
/// `production` and `development` accept it; a loopback `http://` collector, an `https://` one and
/// an exporter that is off are accepted under `regulated`.
#[test]
fn test_an_http_collector_off_loopback_is_refused_under_regulated_alone() {
    let off_loopback = |endpoint: &'static str| {
        [
            (SETTING_OTEL_ENABLED, "true"),
            (SETTING_OTEL_ENDPOINT, endpoint),
        ]
    };
    let lab = off_loopback("http://otel-collector.observability.svc:4317");
    for profile in ["development", "production"] {
        let mut settings = vec![(SETTING_ASSURANCE_PROFILE, profile)];
        settings.extend_from_slice(&lab);
        let accepted = config(&settings);
        accepted.validate().expect(profile);
        accepted.validate_otel().expect(profile);
    }

    for endpoint in [
        "http://otel-collector.observability.svc:4317",
        "http://10.20.0.7:4317",
        // User information names no host: the host is the one after it (BUG-0358).
        "http://127.0.0.1:1@10.20.0.7:4317",
    ] {
        let refused = regulated(&off_loopback(endpoint));
        let at_bootstrap = refusal(&refused);
        let at_the_exporter = format!(
            "{:#}",
            refused.validate_otel().expect_err("the exporter's start")
        );
        for why in [at_bootstrap, at_the_exporter] {
            assert!(why.contains("otel.tls_beyond_loopback"), "{why}");
            assert!(why.contains("regulated"), "{why}");
            assert!(why.contains(SETTING_OTEL_ENDPOINT), "{why}");
            assert!(why.contains("write the endpoint as `https://`"), "{why}");
            assert!(!why.contains("127.0.0.1:1@"), "no user information: {why}");
        }
    }

    for endpoint in [
        "http://127.0.0.1:4317",
        "http://127.8.9.10:4317",
        "http://localhost:4317",
        "http://LOCALHOST",
        "http://[::1]:4317",
        "https://otel-collector.observability.svc:4317",
    ] {
        let accepted = regulated(&off_loopback(endpoint));
        accepted.validate().expect(endpoint);
        accepted.validate_otel().expect(endpoint);
    }
    regulated(&[(
        SETTING_OTEL_ENDPOINT,
        "http://otel-collector.observability.svc:4317",
    )])
    .validate()
    .expect("an exporter that is off sends nothing");

    // Enforced at Bootstrap, so a production deployment may add it.
    let mut added = vec![(SETTING_ASSURANCE_ADDED_CONTROLS, "otel.tls_beyond_loopback")];
    added.extend_from_slice(&lab);
    assert!(refusal(&config(&added)).contains("otel.tls_beyond_loopback"));
}
