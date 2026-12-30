// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The embedded Data Plane under the profile this build selected, outside the repository's
//! workspace (`11-refactoring/1-dependencies.md`, Verification requirements).
//!
//! | Profile                 | What is proven                                                                                                                       |
//! | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
//! | no language             | the start is refused, by name: a Data Plane decides with a language                                                                  |
//! | `cedar` or `rego` alone | the basics example narrowed to that language is decided as it says; as published, with both, its manifest is refused by the language |
//! | a build without Dogwood | an event history is refused at the start, by the feature it lacks                                                                    |
//! | `dogwood` alone         | the temporal example decided in order: permitted, denied, recorded                                                                   |
//! | `registered-cedar`      | the engine the application registers decides as the feature would                                                                    |
//! | `cedar` and registered  | one language twice: the start is refused, nothing replaced                                                                           |
//!
//! Each test is compiled only in the profile it speaks of; `scripts/check-embedded-fixture.sh`
//! runs every profile and refuses one that ran no test.

// Each profile compiles part of this file: what one test imports, another profile does not use.
#![allow(unused_imports, clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_data_plane::embedded::StartError;
use permguard_embedded_fixture::embed;

// The Host an application composes and the repository's examples as verified mirrors: the Data
// Plane's own test support, read here so both suites start the Plane over the same composition.
#[allow(dead_code)]
#[path = "../../../crates/permguard-data-plane/tests/support/embedded.rs"]
mod composed;
#[allow(dead_code)]
#[path = "../../../crates/permguard-data-plane/tests/support/examples.rs"]
mod examples;

use composed::{Recording, capabilities, config, scratch};

/// A build with no language carries nothing to decide with, and says so instead of starting.
#[cfg(not(any(
    feature = "cedar",
    feature = "rego",
    feature = "dogwood",
    feature = "registered-cedar"
)))]
#[tokio::test]
async fn test_a_build_with_no_language_refuses_to_start() {
    let working = scratch("no-language");

    let refused = match embed(capabilities(
        config(&working, &[]),
        Arc::new(Recording::default()),
    ))
    .await
    {
        Ok(_) => panic!("a Data Plane with no language started"),
        Err(refused) => refused,
    };

    assert!(
        matches!(refused, StartError::Configuration(_)),
        "refused for another reason: {refused}"
    );
    assert!(
        refused.to_string().contains("carries no policy language"),
        "{refused}"
    );
}

/// An event history is decided the way Dogwood decides: a build without it refuses the start.
#[cfg(all(
    any(feature = "cedar", feature = "rego"),
    not(feature = "dogwood"),
    not(feature = "registered-cedar")
))]
#[tokio::test]
async fn test_an_event_history_is_refused_in_a_build_without_dogwood() {
    use permguard_core::config::{SETTING_EVENTS_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD};

    let working = scratch("events-without-dogwood");

    let refused = match embed(capabilities(
        config(
            &working,
            &[
                (SETTING_EVENTS_ENABLED, "true"),
                (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
            ],
        ),
        Arc::new(Recording::default()),
    ))
    .await
    {
        Ok(_) => panic!("an event history was served without Dogwood"),
        Err(refused) => refused,
    };

    assert!(
        matches!(refused, StartError::Configuration(_)),
        "refused for another reason: {refused}"
    );
    assert!(refused.to_string().contains("dogwood"), "{refused}");
}

/// One language alone: the example as an author publishes it for this build is decided as its
/// cases say, and the example published with both languages is refused, never permitted.
#[cfg(all(
    not(feature = "registered-cedar"),
    any(
        all(feature = "cedar", not(feature = "rego"), not(feature = "dogwood")),
        all(feature = "rego", not(feature = "cedar"), not(feature = "dogwood"))
    )
))]
mod one_language {
    use permguard_core::authz::Actor;
    use permguard_core::identifier::{LedgerId, ZoneId};

    use super::*;

    #[cfg(feature = "cedar")]
    const LANGUAGE: &str = "cedar";
    #[cfg(feature = "rego")]
    const LANGUAGE: &str = "rego";

    /// The requests of the example this language answers by itself, a permit and a deny: Cedar's
    /// carry its entities and ask the default profile, Rego's ask the gateway profile it holds
    /// alone.
    #[cfg(feature = "cedar")]
    const REQUESTS: [&str; 2] = ["permit.json", "deny.json"];
    #[cfg(feature = "rego")]
    const REQUESTS: [&str; 2] = ["gateway-permit.json", "boxcarred.json"];

    const ZONE_ID: &str = "01a1a166-5743-7014-b7bf-197ed0437363";
    const LEDGER_ID: &str = "01a1a166-5747-7d8c-a96a-6e17f5281a37";

    /// The cases of the example this language answers by itself, as the example states them.
    fn cases() -> Vec<(String, examples::Case)> {
        examples::cases("basics")
            .into_iter()
            .filter(|(_, case)| {
                case.profile.is_none()
                    && case.expect.decision.is_some()
                    && std::path::Path::new(&case.request)
                        .file_name()
                        .and_then(std::ffi::OsStr::to_str)
                        .is_some_and(|request| REQUESTS.contains(&request))
            })
            .collect()
    }

    #[tokio::test]
    async fn test_the_example_narrowed_to_the_one_language_is_decided_as_its_cases_say() {
        let working = scratch("one-language");
        let config = config(&working, &[]);
        examples::provision_manifest(
            &composed::mirrors(config.working_dir()),
            "basics",
            examples::manifest_narrowed_to("basics", LANGUAGE),
            ZoneId::parse(ZONE_ID).expect("a zone's id"),
            LedgerId::parse(LEDGER_ID).expect("a ledger's id"),
        );
        let streams = Arc::new(Recording::default());

        let runtime = embed(capabilities(config, Arc::clone(&streams)))
            .await
            .expect("the embedded Data Plane starts with one language");
        assert!(runtime.health().is_ready(), "ready once its services run");

        let cases = cases();
        let wanted: Vec<&str> = cases
            .iter()
            .filter_map(|(_, case)| case.expect.decision.as_deref())
            .collect();
        assert!(
            wanted.contains(&"permit") && wanted.contains(&"deny"),
            "a permit and a deny: {wanted:?}"
        );
        for (name, case) in &cases {
            let wanted = case.expect.decision.as_deref().expect("a decision");
            let answer = runtime
                .evaluate(&Actor::Anonymous, examples::request(name, case), None)
                .await
                .unwrap_or_else(|refused| panic!("{name}/{}: refused: {refused:?}", case.name));
            assert_eq!(
                answer.decision,
                wanted == "permit",
                "{LANGUAGE} alone, {name}/{}: expected {wanted}",
                case.name
            );
        }

        let shutdown = runtime.shutdown(Duration::from_secs(10)).await;
        assert!(
            shutdown.unfinished.is_empty(),
            "everything drained: {:?}",
            shutdown.unfinished
        );
    }

    /// The example as its directory publishes it names both languages: this build reads no such
    /// manifest, and says which language it lacks, so no ledger of it is ever loaded here.
    #[test]
    fn test_the_example_as_published_names_a_language_this_build_refuses_by_name() {
        let other = if LANGUAGE == "cedar" { "rego" } else { "cedar" };
        let published = std::fs::read(examples::example("basics").join("manifest.yml"))
            .expect("the example carries a manifest");

        let refused = permguard_languages::manifest_file::from_yaml(&published)
            .expect_err("a manifest naming a language this build does not carry");

        assert!(refused.contains(other), "{refused}");
    }
}

/// Dogwood alone: the repository's temporal example is one history, each occurrence recorded and
/// decided against what came before it, as the example's cases say.
#[cfg(all(feature = "dogwood", not(feature = "cedar"), not(feature = "rego")))]
#[tokio::test]
async fn test_a_build_with_dogwood_alone_decides_the_temporal_example_in_order() {
    use permguard_core::authz::Actor;
    use permguard_core::config::{
        SETTING_EVENTS_ALLOWED_LATENESS, SETTING_EVENTS_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD,
    };
    use permguard_core::identifier::{LedgerId, ZoneId};
    use permguard_data_plane::embedded::SubmitRequest;

    const EXAMPLE: &str = "dogwood-session-access";

    let working = scratch("dogwood-alone");
    let config = config(
        &working,
        &[
            (SETTING_EVENTS_ENABLED, "true"),
            (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
            // The example's history spans an hour and ten minutes, and ends a minute ago.
            (SETTING_EVENTS_ALLOWED_LATENESS, "2h"),
        ],
    );
    examples::provision_named(
        &composed::mirrors(config.working_dir()),
        EXAMPLE,
        examples::manifest(EXAMPLE),
        (
            ZoneId::parse("01a3185c-5000-7000-8000-000000000a01").expect("a zone's id"),
            "acme",
        ),
        (
            LedgerId::parse("01a3185c-5000-7000-8000-000000000b01").expect("a ledger's id"),
            "agent-governance",
        ),
    );

    let runtime = embed(capabilities(config, Arc::new(Recording::default())))
        .await
        .expect("the embedded Data Plane starts with Dogwood alone");
    assert!(runtime.health().is_ready(), "ready once its services run");

    let (mut permitted, mut denied, mut history) = (0, 0, 0);
    for occurrence in examples::timeline(EXAMPLE, 60) {
        let request: SubmitRequest = serde_json::from_value(occurrence.submission.clone())
            .unwrap_or_else(|error| panic!("{}: not a submission: {error}", occurrence.file));
        let answer = runtime
            .submit(&Actor::Anonymous, request)
            .await
            .unwrap_or_else(|refused| panic!("{}: refused: {refused:?}", occurrence.file));
        assert_eq!(
            answer.decision, occurrence.decision,
            "{}: decided {:?}, and the example says {:?}",
            occurrence.file, answer.decision, occurrence.decision
        );
        match occurrence.decision {
            Some(true) => permitted += 1,
            Some(false) => denied += 1,
            None => history += 1,
        }
    }
    assert!(
        permitted >= 1 && denied >= 3 && history >= 1,
        "the example permits, denies and records: {permitted}, {denied}, {history}"
    );

    let shutdown = runtime.shutdown(Duration::from_secs(10)).await;
    assert!(
        shutdown.unfinished.is_empty(),
        "everything drained: {:?}",
        shutdown.unfinished
    );
}

/// Every language: the application's own selection of them all decides the example as published.
#[cfg(all(feature = "cedar", feature = "rego", feature = "dogwood"))]
#[tokio::test]
async fn test_a_build_with_every_language_decides_the_example_as_published() {
    use permguard_core::authz::Actor;
    use permguard_core::identifier::{LedgerId, ZoneId};

    let working = scratch("every-language");
    let config = config(&working, &[]);
    examples::provision_as(
        &composed::mirrors(config.working_dir()),
        "basics",
        ZoneId::parse("01a1a166-5743-7014-b7bf-197ed0437363").expect("a zone's id"),
        LedgerId::parse("01a1a166-5747-7d8c-a96a-6e17f5281a37").expect("a ledger's id"),
    );

    let runtime = embed(capabilities(config, Arc::new(Recording::default())))
        .await
        .expect("the embedded Data Plane starts with every language");

    let mut decided = 0;
    for (name, case) in examples::cases("basics") {
        let Some(wanted) = case.expect.decision.as_deref() else {
            continue;
        };
        let answer = runtime
            .evaluate(&Actor::Anonymous, examples::request(&name, &case), None)
            .await
            .unwrap_or_else(|refused| panic!("{name}/{}: refused: {refused:?}", case.name));
        assert_eq!(answer.decision, wanted == "permit", "{name}/{}", case.name);
        decided += 1;
    }
    assert!(decided > 0, "the example claims decisions");

    let shutdown = runtime.shutdown(Duration::from_secs(10)).await;
    assert!(shutdown.unfinished.is_empty(), "{:?}", shutdown.unfinished);
}

/// The engine an application links and registers itself, with no language feature of the Data
/// Plane: the same implementation reached the other way, deciding the example narrowed to Cedar.
///
/// One test: an engine is registered once in a process, before its catalogue is read.
#[cfg(all(
    feature = "registered-cedar",
    not(any(feature = "cedar", feature = "rego", feature = "dogwood"))
))]
#[tokio::test]
async fn test_an_engine_the_application_registers_decides_as_the_feature_would() {
    use permguard_core::authz::Actor;
    use permguard_core::identifier::{LedgerId, ZoneId};

    let working = scratch("registered");
    let config = config(&working, &[]);
    // Provisioned once the Plane started: reading a manifest reads the catalogue, and the
    // registration comes first.
    let mirrors = composed::mirrors(config.working_dir());

    let runtime = embed(capabilities(config, Arc::new(Recording::default())))
        .await
        .expect("the embedded Data Plane starts with the engine the application registered");
    assert!(runtime.health().is_ready(), "ready once its services run");

    examples::provision_manifest(
        &mirrors,
        "basics",
        examples::manifest_narrowed_to("basics", "cedar"),
        ZoneId::parse("01a1a166-5743-7014-b7bf-197ed0437363").expect("a zone's id"),
        LedgerId::parse("01a1a166-5747-7d8c-a96a-6e17f5281a37").expect("a ledger's id"),
    );
    let (mut permitted, mut denied) = (0, 0);
    for (name, case) in examples::cases("basics") {
        let Some(wanted) = case.expect.decision.as_deref() else {
            continue;
        };
        let asked = std::path::Path::new(&case.request)
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|request| ["permit.json", "deny.json"].contains(&request));
        if !asked || case.profile.is_some() {
            continue;
        }
        let answer = runtime
            .evaluate(&Actor::Anonymous, examples::request(&name, &case), None)
            .await
            .unwrap_or_else(|refused| panic!("{name}/{}: refused: {refused:?}", case.name));
        assert_eq!(answer.decision, wanted == "permit", "{name}/{}", case.name);
        if answer.decision {
            permitted += 1;
        } else {
            denied += 1;
        }
    }
    assert!(permitted >= 1 && denied >= 1, "a permit and a deny");

    let shutdown = runtime.shutdown(Duration::from_secs(10)).await;
    assert!(shutdown.unfinished.is_empty(), "{:?}", shutdown.unfinished);
}

/// A language selected by a feature and registered too is one language twice: the start is
/// refused, by name, and nothing is replaced.
#[cfg(all(feature = "registered-cedar", feature = "cedar"))]
#[tokio::test]
async fn test_a_language_selected_and_registered_too_refuses_the_start() {
    let working = scratch("registered-twice");

    let refused = match embed(capabilities(
        config(&working, &[]),
        Arc::new(Recording::default()),
    ))
    .await
    {
        Ok(_) => panic!("an engine was registered over the one a feature carries"),
        Err(refused) => refused,
    };

    assert!(
        matches!(refused, StartError::Configuration(_)),
        "refused for another reason: {refused}"
    );
    assert!(refused.to_string().contains("never replaced"), "{refused}");
}
