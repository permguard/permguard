// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identifier vectors (`contracts/vectors/identifiers.json`, iteration 1, WP-01; Permguard IDs,
//! iteration 3), computed by an independent generator and read here by `permguard_core::identifier`:
//! every accepted text with its parts, its tenant, pool and object, and written back unchanged,
//! every refused one, an identifier of before included, refused `invalid_argument`. The SDKs read
//! the same file.

#![allow(clippy::expect_used)]

use permguard_core::codes;
use permguard_core::identifier::{
    Identifier, Kind, Naming, ObjectKind, ParseError, Prefix, Reference,
};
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

/// Every refused text of `section` is refused by `parse`, with the code the vector names.
fn refused<T: std::fmt::Debug>(section: &str, parse: impl Fn(&str) -> Result<T, ParseError>) {
    let vectors = vectors();
    for entry in entries(&vectors, section, "refused") {
        let input = text(&entry["text"]);
        let error = parse(input).expect_err(&format!("refused: {input} ({})", entry["why"]));
        assert_eq!(text(&entry["code"]), codes::common::INVALID_ARGUMENT);
        assert_eq!(error.code(), text(&entry["code"]), "{input}");
    }
}

#[test]
fn the_accepted_identifiers_read_as_the_generator_reads_them_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "identifiers", "accepted") {
        let input = text(&entry["text"]);
        let parsed = Identifier::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.org().as_str(), text(&entry["org"]), "{input}");
        assert_eq!(
            parsed.partition().to_string(),
            text(&entry["partition"]),
            "{input}"
        );
        assert_eq!(parsed.region().as_str(), text(&entry["region"]), "{input}");
        assert_eq!(parsed.kind().as_str(), text(&entry["kind"]), "{input}");
        assert_eq!(
            parsed.tenant().to_string(),
            text(&entry["tenant"]),
            "{input}"
        );
        assert_eq!(
            parsed.name().map(|name| name.to_string()),
            part(entry, "name"),
            "{input}"
        );
        assert_eq!(
            parsed.pool().map(|pool| pool.to_string()),
            part(entry, "pool"),
            "{input}"
        );
        assert_eq!(
            parsed.object_kind().map(|kind| kind.as_str().to_owned()),
            part(entry, "object_kind"),
            "{input}"
        );
        assert_eq!(
            parsed.object_id().map(|id| id.to_string()),
            part(entry, "object_id"),
            "{input}"
        );
        assert_eq!(parsed.to_string(), input);
    }
}

#[test]
fn the_refused_identifiers_are_refused_invalid_argument() {
    refused("identifiers", Identifier::parse);
}

#[test]
fn the_accepted_prefixes_cover_exactly_what_the_generator_says_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "prefixes", "accepted") {
        let input = text(&entry["text"]);
        let parsed = Prefix::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.org().as_str(), text(&entry["org"]), "{input}");
        assert_eq!(
            parsed.partition().to_string(),
            text(&entry["partition"]),
            "{input}"
        );
        let segments: Vec<&str> = parsed
            .segments()
            .iter()
            .map(|segment| segment.as_str())
            .collect();
        let expected: Vec<&str> = entry["segments"]
            .as_array()
            .expect("segments")
            .iter()
            .map(text)
            .collect();
        assert_eq!(segments, expected, "{input}");
        assert_eq!(parsed.to_string(), input);
        for (list, covered) in [("covers", true), ("covers_not", false)] {
            for identifier in entry[list].as_array().expect("a list") {
                let identifier =
                    Identifier::parse(text(identifier)).unwrap_or_else(|error| panic!("{error}"));
                assert_eq!(
                    parsed.covers(&identifier),
                    covered,
                    "{input} and {identifier}"
                );
            }
        }
    }
}

#[test]
fn the_refused_prefixes_are_refused_invalid_argument() {
    refused("prefixes", Prefix::parse);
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
    for entry in entries(&vectors, "identifiers", "accepted") {
        let input = text(&entry["text"]);
        assert!(Prefix::parse(input).is_err(), "{input}");
        assert!(Reference::parse(input).is_err(), "{input}");
    }
    for entry in entries(&vectors, "prefixes", "accepted") {
        let input = text(&entry["text"]);
        assert!(Identifier::parse(input).is_err(), "{input}");
        assert!(Reference::parse(input).is_err(), "{input}");
    }
    for entry in entries(&vectors, "references", "accepted") {
        let input = text(&entry["text"]);
        assert!(Identifier::parse(input).is_err(), "{input}");
        assert!(Prefix::parse(input).is_err(), "{input}");
    }
}

#[test]
fn each_kind_owns_the_port_and_naming_of_the_vectors() {
    let vectors = vectors();
    let kinds = vectors["kinds"].as_array().expect("kinds");
    assert_eq!(kinds.len(), Kind::ALL.len());
    for entry in kinds {
        let name = text(&entry["kind"]);
        let kind = Kind::ALL
            .into_iter()
            .find(|kind| kind.as_str() == name)
            .unwrap_or_else(|| panic!("{name} is a kind"));
        let port = entry["port"]
            .as_u64()
            .map(|port| u16::try_from(port).expect("a port"));
        assert_eq!(kind.port(), port, "{name}");
        let naming = match kind.naming() {
            Naming::Always => "always",
            Naming::Never => "never",
            Naming::Successor => "successor",
        };
        assert_eq!(naming, text(&entry["naming"]), "{name}");
        assert_eq!(
            Some(kind.platform_only()),
            entry["platform_only"].as_bool(),
            "{name}"
        );
    }
    let object_kinds: Vec<&str> = vectors["object_kinds"]
        .as_array()
        .expect("object kinds")
        .iter()
        .map(text)
        .collect();
    assert_eq!(
        object_kinds,
        ObjectKind::ALL.map(ObjectKind::as_str).to_vec(),
        "the object kinds the parser knows"
    );
    assert_eq!(
        vectors["max_bytes"].as_u64(),
        u64::try_from(permguard_core::identifier::MAX_BYTES).ok()
    );
}
