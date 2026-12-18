// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The resource and selector vectors (`contracts/vectors/selectors.json`, iteration 1, SEC-048),
//! computed by an independent generator and read here by `permguard_core::authz`: every accepted
//! text with its parts and written back unchanged, every refused one refused with its code,
//! `invalid_argument` for a resource and `invalid_selector` for a selector, and every selector
//! covering exactly the resources the generator says, segment by segment. The SDKs read the same
//! file.

#![allow(clippy::expect_used)]

use permguard_core::authz::{Resource, Selector};
use permguard_core::codes;
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/selectors.json"
    ))
    .expect("the vectors read");
    serde_json::from_str(&text).expect("the vectors parse")
}

fn entries<'a>(vectors: &'a Value, section: &str, outcome: &str) -> &'a [Value] {
    let entries = vectors[section][outcome]
        .as_array()
        .unwrap_or_else(|| panic!("{section}.{outcome} is a list"));
    assert!(!entries.is_empty(), "{section}.{outcome} holds vectors");
    entries
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("{value} is text"))
}

/// The vector's optional part, `null` when absent.
fn part(entry: &Value, field: &str) -> Option<String> {
    entry[field].as_str().map(ToOwned::to_owned)
}

/// The parts a resource reads as, in the vectors' names.
fn parts_of(resource: &Resource) -> [Option<String>; 4] {
    [
        resource.plane_id().map(ToOwned::to_owned),
        resource.tenant().map(|tenant| tenant.to_string()),
        resource.zone_id().map(ToOwned::to_owned),
        match resource {
            Resource::Ledger { ledger_id, .. } => Some(ledger_id.clone()),
            _ => None,
        },
    ]
}

fn expected_parts(entry: &Value) -> [Option<String>; 4] {
    ["plane", "tenant", "zone", "ledger"].map(|field| part(entry, field))
}

#[test]
fn sec_048_the_accepted_resources_read_in_the_native_form_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "resources", "accepted") {
        let input = text(&entry["text"]);
        let parsed = Resource::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.resource_type(), text(&entry["type"]), "{input}");
        assert_eq!(parts_of(&parsed), expected_parts(entry), "{input}");
        assert_eq!(parsed.to_string(), input);
    }
}

/// Another profile, none where a zone follows, `profile/*`, a profile or a zone below a Plane
/// that holds none, and today's `plane/<plane>/zone/…`: each refused `invalid_argument`, never read
/// as `native`.
#[test]
fn sec_048_the_refused_resources_are_refused_invalid_argument() {
    let vectors = vectors();
    for entry in entries(&vectors, "resources", "refused") {
        let input = text(&entry["text"]);
        let error =
            Resource::parse(input).expect_err(&format!("refused: {input} ({})", entry["why"]));
        assert_eq!(text(&entry["code"]), codes::common::INVALID_ARGUMENT);
        assert_eq!(error.code(), text(&entry["code"]), "{input}");
    }
}

#[test]
fn sec_048_the_accepted_selectors_cover_exactly_what_the_generator_says_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "selectors", "accepted") {
        let input = text(&entry["text"]);
        let parsed = Selector::parse(input).unwrap_or_else(|error| panic!("{error}"));
        let (form, parts) = match &parsed {
            Selector::Exactly(resource) => ("exactly", parts_of(resource)),
            Selector::Under(resource) => ("under", parts_of(resource)),
            Selector::Native { plane, tenant } => (
                "native",
                [Some(plane.clone()), Some(tenant.to_string()), None, None],
            ),
            Selector::EveryTenant { plane } => {
                ("every_tenant", [Some(plane.clone()), None, None, None])
            }
        };
        assert_eq!(form, text(&entry["form"]), "{input}");
        assert_eq!(parts, expected_parts(entry), "{input}");
        assert_eq!(parsed.to_string(), input);
        for (list, covered) in [("covers", true), ("covers_not", false)] {
            for resource in entry[list].as_array().expect("a list") {
                let resource =
                    Resource::parse(text(resource)).unwrap_or_else(|error| panic!("{error}"));
                assert_eq!(
                    parsed.contains(&resource),
                    covered,
                    "{input} and {resource}: {list}"
                );
            }
        }
    }
}

/// Another profile, none where a zone follows, `profile/*`, `plane/authority/tenant/<t>/*`, a
/// wildcard anywhere but at the end and today's form: each refused `invalid_selector`, covering
/// nothing.
#[test]
fn sec_048_the_refused_selectors_are_refused_invalid_selector() {
    let vectors = vectors();
    for entry in entries(&vectors, "selectors", "refused") {
        let input = text(&entry["text"]);
        let error =
            Selector::parse(input).expect_err(&format!("refused: {input} ({})", entry["why"]));
        assert_eq!(text(&entry["code"]), codes::host::INVALID_SELECTOR);
        assert_eq!(error.code(), text(&entry["code"]), "{input}");
    }
}
