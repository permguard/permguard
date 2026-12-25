// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identifier vectors (`contracts/vectors/identifiers.json`, iteration 1, WP-01; Permguard IDs,
//! iteration 3), computed by an independent generator, read here through `permguard_core::identifier`:
//! the references below a Plane, which `permguard-core` reads, each accepted one with its parts
//! and written back unchanged, each refused one refused `invalid_argument` for the reason the vector
//! names, a reference of before included. The names, identifiers, prefixes, SPIFFE IDs and
//! constructions are `permguard-id`'s, read by `crates/permguard-id/tests/vectors.rs`; the SDKs read
//! the same file.

#![allow(clippy::expect_used)]

use permguard_core::codes;
use permguard_core::identifier::{ParseError, PermguardId, PermguardIdPrefix, Reference};
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/identifiers.json"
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

/// Every refused text of `section` is refused by `parse`, with the code and the reason the vector
/// names.
fn refused<T: std::fmt::Debug>(section: &str, parse: impl Fn(&str) -> Result<T, ParseError>) {
    let vectors = vectors();
    for entry in entries(&vectors, section, "refused") {
        let input = text(&entry["text"]);
        let error = parse(input).expect_err(&format!("refused: {input} ({})", entry["why"]));
        assert_eq!(text(&entry["code"]), codes::common::INVALID_ARGUMENT);
        assert_eq!(error.code(), text(&entry["code"]), "{input}");
        assert_eq!(
            error.reason().as_str(),
            text(&entry["reason"]),
            "{input} ({})",
            entry["why"]
        );
    }
}

#[test]
fn the_accepted_references_read_as_the_generator_reads_them_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "references", "accepted") {
        let input = text(&entry["text"]);
        let parsed = Reference::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            parsed.identifier().to_string(),
            text(&entry["identifier"]),
            "{input}"
        );
        assert_eq!(
            parsed.tenant().to_string(),
            text(&entry["tenant"]),
            "{input}"
        );
        assert_eq!(
            parsed.zone().map(|zone| zone.to_string()),
            part(entry, "zone"),
            "{input}"
        );
        assert_eq!(
            parsed.ledger().map(|ledger| ledger.to_string()),
            part(entry, "ledger"),
            "{input}"
        );
        assert_eq!(
            parsed.ref_name().map(ToOwned::to_owned),
            part(entry, "ref"),
            "{input}"
        );
        assert_eq!(parsed.to_string(), input);
    }
}

/// SEC-048, the reference part: another profile, none where a zone follows and `profile/*` are
/// refused `invalid_argument`, as every SDK must refuse them.
#[test]
fn sec_048_the_refused_references_are_refused_invalid_argument() {
    refused("references", Reference::parse);
}

/// An accepted text of one form is refused by the other two: a reference is never an identifier,
/// and a prefix neither.
#[test]
fn each_form_refuses_the_texts_of_the_others() {
    let vectors = vectors();
    for section in ["identifiers", "prefixes"] {
        for entry in entries(&vectors, section, "accepted") {
            let input = text(&entry["text"]);
            assert!(Reference::parse(input).is_err(), "{input}");
        }
    }
    for entry in entries(&vectors, "references", "accepted") {
        let input = text(&entry["text"]);
        assert!(PermguardId::parse(input).is_err(), "{input}");
        assert!(PermguardIdPrefix::parse(input).is_err(), "{input}");
    }
}
