// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#[test]
fn module_metadata_identifies_control_plane() {
    let module = permguard_control_plane_server::module();

    assert_eq!(module.id(), "control");
    assert_eq!(module.component(), "control-plane");
    assert_eq!(module.description(), "control plane");
}

/// Decisions arrive over the Host's `decisions.ship` (iteration 02, WP-10.4): the decision log
/// starts with no producer authority of its own, and a configuration still naming producer key
/// files is refused at start, the log on or off, not believed in force.
#[test]
fn the_decision_log_starts_with_no_producer_keys_and_refuses_retired_ones() {
    use permguard_core::config::SETTING_DECISION_STORE_ENABLED;

    let module = permguard_control_plane_server::module();
    let configured = |enabled: &str| {
        permguard_core::Config::from_layers(
            permguard_server::plane::build_settings("0.0.0-test"),
            vec![permguard_server::plane::SETTING_RUNTIME_PLANES],
            permguard_core::config::Layers {
                file: [(
                    SETTING_DECISION_STORE_ENABLED.to_owned(),
                    enabled.to_owned(),
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    };
    let retired = |config: permguard_core::Config| {
        config.with_decision_producer_keys([permguard_core::decisions::DecisionProducerSource {
            path: "producer.jwks".to_owned(),
            pdp: "plane-a".to_owned(),
        }])
    };

    module
        .startup_check(&configured("true"))
        .expect("the decision log starts with no producer key files");
    for enabled in ["true", "false"] {
        let refused = module
            .startup_check(&retired(configured(enabled)))
            .expect_err("a retired setting is refused");
        assert!(refused.to_string().contains("is retired"), "{refused}");
    }
}

/// The event store takes two switches, and one is not enough.
///
/// # What this is actually about
///
/// The control plane's gate has to be the same shape as the data plane's, because the two ends are
/// one contract: a deployment where the producer ships and the receiver refuses, or the reverse, is
/// a deployment that discovers its mistake as unattributable batches piling up in a spool. So both
/// ends read the same experimental switch alongside their own, and the half-said combination stops
/// the process rather than starting one that answers nothing.
#[test]
fn the_event_store_needs_both_switches_and_says_so_when_it_has_one() {
    use permguard_core::config::{SETTING_EVENT_STORE_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD};

    let module = permguard_control_plane_server::module();

    let settings = |extra: &[(&str, &str)]| {
        permguard_core::Config::from_layers(
            permguard_server::plane::build_settings("0.0.0-test"),
            vec![permguard_server::plane::SETTING_RUNTIME_PLANES],
            permguard_core::config::Layers {
                file: extra
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    };

    assert!(module.startup_check(&settings(&[])).is_ok());

    let half = settings(&[(SETTING_EVENT_STORE_ENABLED, "true")]);
    let refused = module
        .startup_check(&half)
        .expect_err("a plane configured half-way does not start");
    let said = refused.to_string();
    assert!(said.contains("experimental.dogwood.enabled"), "{said}");
    assert!(said.contains("controlPlane.events.enabled"), "{said}");

    // Both switches, and no key file: events arrive over the Host's `events.ship` (WP-6.2b).
    let both = settings(&[
        (SETTING_EVENT_STORE_ENABLED, "true"),
        (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
    ]);
    assert!(module.startup_check(&both).is_ok());
}

/// WP-6.2b (owner decision of 2026-10-18): the event producer key files are retired, and a
/// configuration still naming one is refused rather than believed in force.
#[test]
fn a_declared_event_producer_key_set_is_refused_as_retired() {
    use permguard_core::config::{SETTING_EVENT_STORE_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD};

    let module = permguard_control_plane_server::module();
    let base = permguard_core::Config::from_layers(
        permguard_server::plane::build_settings("0.0.0-test"),
        vec![permguard_server::plane::SETTING_RUNTIME_PLANES],
        permguard_core::config::Layers {
            file: [
                (SETTING_EVENT_STORE_ENABLED.to_owned(), "true".to_owned()),
                (SETTING_EXPERIMENTAL_DOGWOOD.to_owned(), "true".to_owned()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        },
    )
    .expect("the test configuration builds");
    let bound = base.with_event_producer_keys([permguard_core::decisions::EventProducerSource {
        path: "keys/data-plane-events.jwks".to_owned(),
        producer: "data-plane-test".to_owned(),
        zone: "*".to_owned(),
        ledger: "*".to_owned(),
    }]);
    let refused = module
        .startup_check(&bound)
        .expect_err("a retired setting is refused");
    assert!(refused.to_string().contains("is retired"), "{refused}");
}
