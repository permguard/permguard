// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identifier vectors (`contracts/vectors/identifiers.json`), computed by an independent
//! generator, read here by `permguard-id` (D-025): every accepted name, identifier and prefix with
//! its parts, written back unchanged and carried by serde as its text; every refused one refused
//! `invalid_argument` for the reason the vector names; every identifier's SPIFFE ID both ways; and
//! every construction. The references below a Plane are `permguard-core`'s, read by
//! `crates/permguard-conformance/tests/identifier_vectors.rs`; the SDKs read the same file.

#![allow(clippy::expect_used)]

use permguard_id::{
    Expected, INVALID_ARGUMENT, Kind, MAX_BYTES, Name, Naming, ObjectKind, Org, ParseError,
    Partition, PermguardId, PermguardIdPrefix, Scope, Segment, Tenant,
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

/// Every refused text of `section` is refused by `parse` as `expected`, `invalid_argument`, for the
/// reason the vector names.
fn refused<T: std::fmt::Debug>(
    section: &str,
    expected: Expected,
    parse: impl Fn(&str) -> Result<T, ParseError>,
) {
    let vectors = vectors();
    for entry in entries(&vectors, section, "refused") {
        let input = text(&entry["text"]);
        let error = parse(input).expect_err(&format!("refused: {input} ({})", entry["why"]));
        assert_eq!(text(&entry["code"]), INVALID_ARGUMENT, "{input}");
        assert_eq!(error.code(), INVALID_ARGUMENT, "{input}");
        assert_eq!(error.expected(), expected, "{input}");
        assert_eq!(
            error.reason().as_str(),
            text(&entry["reason"]),
            "{input} ({})",
            entry["why"]
        );
    }
}

#[test]
fn every_kind_owns_the_naming_port_and_tenants_of_the_vectors() {
    let vectors = vectors();
    let kinds = vectors["kinds"].as_array().expect("kinds");
    assert_eq!(kinds.len(), Kind::ALL.len());
    for entry in kinds {
        let name = text(&entry["kind"]);
        let kind = Kind::parse(name).unwrap_or_else(|| panic!("{name} is a kind"));
        let naming = match kind.naming() {
            Naming::Always => "always",
            Naming::Never => "never",
        };
        assert_eq!(naming, text(&entry["naming"]), "{name}");
        let port = entry["port"]
            .as_u64()
            .map(|port| u16::try_from(port).expect("a port"));
        assert_eq!(kind.port(), port, "{name}");
        assert_eq!(
            Some(kind.platform_only()),
            entry["platform_only"].as_bool(),
            "{name}"
        );
    }
    let listed = |field: &str| -> Vec<String> {
        vectors[field]
            .as_array()
            .expect("a list")
            .iter()
            .map(|kind| text(kind).to_owned())
            .collect()
    };
    let all: Vec<String> = ObjectKind::ALL
        .map(|kind| kind.as_str().to_owned())
        .to_vec();
    assert_eq!(listed("object_kinds"), all, "every object kind of req2");
    let community: Vec<String> = ObjectKind::ALL
        .into_iter()
        .filter(|kind| kind.is_served_by_community())
        .map(|kind| kind.as_str().to_owned())
        .collect();
    assert_eq!(listed("community_object_kinds"), community);
    assert_eq!(vectors["max_bytes"].as_u64(), u64::try_from(MAX_BYTES).ok());
}

#[test]
fn the_accepted_names_read_in_their_form_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "names", "accepted") {
        let input = text(&entry["text"]);
        let name = Name::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(Some(name.is_uuid()), entry["uuid"].as_bool(), "{input}");
        assert_eq!(name.to_string(), input);
        let json = serde_json::to_string(&name).expect("written");
        assert_eq!(serde_json::from_str::<Name>(&json).expect("read"), name);
    }
}

#[test]
fn the_refused_names_are_refused_for_their_reason() {
    refused("names", Expected::Name, Name::parse);
    let vectors = vectors();
    for entry in entries(&vectors, "names", "refused") {
        let json = serde_json::to_string(text(&entry["text"])).expect("written");
        assert!(serde_json::from_str::<Name>(&json).is_err(), "{json}");
    }
}

#[test]
fn the_accepted_identifiers_read_as_the_generator_reads_them_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "identifiers", "accepted") {
        let input = text(&entry["text"]);
        let parsed = PermguardId::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.org().as_str(), text(&entry["org"]), "{input}");
        assert_eq!(
            parsed.partition().to_string(),
            text(&entry["partition"]),
            "{input}"
        );
        assert_eq!(parsed.region().as_str(), text(&entry["region"]), "{input}");
        assert_eq!(
            parsed.tenant().to_string(),
            text(&entry["tenant"]),
            "{input}"
        );
        assert_eq!(parsed.kind().as_str(), text(&entry["kind"]), "{input}");
        assert_eq!(
            parsed.name().map(Name::to_string),
            part(entry, "name"),
            "{input}"
        );
        assert_eq!(
            parsed.pool().map(Name::to_string),
            part(entry, "pool"),
            "{input}"
        );
        assert_eq!(
            parsed.object_kind().map(|kind| kind.as_str().to_owned()),
            part(entry, "object_kind"),
            "{input}"
        );
        assert_eq!(
            parsed.object_id().map(Name::to_string),
            part(entry, "object_id"),
            "{input}"
        );
        assert_eq!(
            parsed.parent().map(|parent| parent.to_string()),
            part(entry, "parent"),
            "{input}"
        );
        assert_eq!(parsed.to_string(), input);
        assert_eq!(input.parse::<PermguardId>().as_ref(), Ok(&parsed));
        let json = serde_json::to_string(&parsed).expect("written");
        assert_eq!(json, serde_json::to_string(input).expect("a string"));
        assert_eq!(
            serde_json::from_str::<PermguardId>(&json).expect("read"),
            parsed
        );
        // The SPIFFE ID, both ways.
        let spiffe = text(&entry["spiffe"]);
        assert_eq!(parsed.to_spiffe(), spiffe, "{input}");
        assert_eq!(
            PermguardId::from_spiffe(spiffe).as_ref(),
            Ok(&parsed),
            "{spiffe}"
        );
    }
}

#[test]
fn the_refused_identifiers_are_refused_for_their_reason() {
    refused("identifiers", Expected::Identifier, PermguardId::parse);
    let vectors = vectors();
    for entry in entries(&vectors, "identifiers", "refused") {
        let json = serde_json::to_string(text(&entry["text"])).expect("written");
        assert!(
            serde_json::from_str::<PermguardId>(&json).is_err(),
            "{json}"
        );
    }
}

#[test]
fn the_accepted_prefixes_cover_exactly_what_the_generator_says_and_write_back_unchanged() {
    let vectors = vectors();
    for entry in entries(&vectors, "prefixes", "accepted") {
        let input = text(&entry["text"]);
        let parsed = PermguardIdPrefix::parse(input).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(parsed.org().as_str(), text(&entry["org"]), "{input}");
        assert_eq!(
            parsed.partition().to_string(),
            text(&entry["partition"]),
            "{input}"
        );
        // Its parts, read through the typed accessors, are the segments the generator splits.
        let segments: Vec<String> = [
            parsed.region().map(Segment::to_string),
            parsed.tenant().map(|tenant| tenant.to_string()),
            parsed.kind().map(|kind| kind.to_string()),
            parsed.pool().map(|pool| pool.to_string()),
            parsed
                .object_kind()
                .map(|object_kind| object_kind.to_string()),
        ]
        .into_iter()
        .flatten()
        .collect();
        let expected: Vec<&str> = entry["segments"]
            .as_array()
            .expect("segments")
            .iter()
            .map(text)
            .collect();
        assert_eq!(segments, expected, "{input}");
        assert_eq!(parsed.depth(), expected.len(), "{input}");
        assert_eq!(parsed.to_string(), input);
        let json = serde_json::to_string(&parsed).expect("written");
        assert_eq!(
            serde_json::from_str::<PermguardIdPrefix>(&json).expect("read"),
            parsed
        );
        for (list, covered) in [("covers", true), ("covers_not", false)] {
            for identifier in entry[list].as_array().expect("a list") {
                let identifier =
                    PermguardId::parse(text(identifier)).unwrap_or_else(|error| panic!("{error}"));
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
fn the_refused_prefixes_are_refused_for_their_reason() {
    refused("prefixes", Expected::Prefix, PermguardIdPrefix::parse);
}

/// An identifier is never a prefix, nor the reverse; nor is a reference either of them.
#[test]
fn each_form_refuses_the_texts_of_the_others() {
    let vectors = vectors();
    for entry in entries(&vectors, "identifiers", "accepted") {
        let input = text(&entry["text"]);
        assert!(PermguardIdPrefix::parse(input).is_err(), "{input}");
    }
    for entry in entries(&vectors, "prefixes", "accepted") {
        let input = text(&entry["text"]);
        assert!(PermguardId::parse(input).is_err(), "{input}");
    }
    for entry in entries(&vectors, "references", "accepted") {
        let input = text(&entry["text"]);
        assert!(PermguardId::parse(input).is_err(), "{input}");
        assert!(PermguardIdPrefix::parse(input).is_err(), "{input}");
    }
}

#[test]
fn the_refused_spiffe_ids_are_refused_for_their_reason() {
    refused("spiffe", Expected::SpiffeId, PermguardId::from_spiffe);
}

/// The parts of a construction vector, read with the parsers of the parts.
struct Parts<'a> {
    entry: &'a Value,
}

impl Parts<'_> {
    fn tenant(&self) -> Tenant {
        Tenant::parse(self.entry["tenant"].as_str().unwrap_or("platform")).expect("a tenant")
    }

    fn kind(&self) -> Kind {
        Kind::parse(text(&self.entry["kind"])).expect("a kind")
    }

    fn name(&self, field: &str) -> Name {
        Name::parse(text(&self.entry[field])).expect("a name")
    }

    fn object_kind(&self) -> ObjectKind {
        ObjectKind::parse(text(&self.entry["object_kind"])).expect("an object kind")
    }

    /// What the constructor the vector names makes of its parts.
    fn construct(&self, scope: &Scope) -> Result<PermguardId, ParseError> {
        match text(&self.entry["constructor"]) {
            "singleton" => PermguardId::singleton(scope, self.kind()),
            "instance" => {
                PermguardId::instance(scope, self.tenant(), self.kind(), &self.name("name"))
            }
            "identity_pool" => Ok(PermguardId::identity_pool(
                scope,
                self.tenant(),
                &self.name("pool"),
            )),
            "pool_object" => Ok(PermguardId::pool_object(
                scope,
                self.tenant(),
                &self.name("pool"),
                self.object_kind(),
                &self.name("id"),
            )),
            other => panic!("{other} is no constructor"),
        }
    }
}

#[test]
fn a_constructor_makes_what_the_parser_reads_and_refuses_what_it_refuses() {
    let vectors = vectors();
    let scope = &vectors["construction"]["scope"];
    let scope = Scope::new(
        Org::parse(text(&scope["org"])).expect("an org"),
        Partition::parse(text(&scope["partition"])).expect("a partition"),
        Segment::parse(text(&scope["region"])).expect("a region"),
    );
    for entry in entries(&vectors, "construction", "accepted") {
        let made = Parts { entry }
            .construct(&scope)
            .unwrap_or_else(|error| panic!("{entry}: {error}"));
        assert_eq!(made.to_string(), text(&entry["text"]), "{entry}");
        assert_eq!(PermguardId::parse(text(&entry["text"])).as_ref(), Ok(&made));
    }
    for entry in entries(&vectors, "construction", "refused") {
        let error = Parts { entry }
            .construct(&scope)
            .expect_err(&format!("refused: {entry}"));
        assert_eq!(error.code(), text(&entry["code"]), "{entry}");
        assert_eq!(error.reason().as_str(), text(&entry["reason"]), "{entry}");
        assert_eq!(error.expected(), Expected::Identifier, "{entry}");
    }
}

/// The construction vectors' scope.
fn scope_of(vectors: &Value, section: &str) -> Scope {
    let scope = &vectors[section]["scope"];
    Scope::new(
        Org::parse(text(&scope["org"])).expect("an org"),
        Partition::parse(text(&scope["partition"])).expect("a partition"),
        Segment::parse(text(&scope["region"])).expect("a region"),
    )
}

impl Parts<'_> {
    /// What the prefix constructor the vector names makes of its parts.
    fn construct_prefix(&self, scope: &Scope) -> Result<PermguardIdPrefix, ParseError> {
        match text(&self.entry["constructor"]) {
            "for_scope" => Ok(PermguardIdPrefix::for_scope(scope)),
            "for_tenant" => Ok(PermguardIdPrefix::for_tenant(scope, self.tenant())),
            "for_instances" => PermguardIdPrefix::for_instances(scope, self.tenant(), self.kind()),
            "for_pool" => Ok(PermguardIdPrefix::for_pool(
                scope,
                self.tenant(),
                &self.name("pool"),
            )),
            "for_pool_objects" => Ok(PermguardIdPrefix::for_pool_objects(
                scope,
                self.tenant(),
                &self.name("pool"),
                self.object_kind(),
            )),
            other => panic!("{other} is no prefix constructor"),
        }
    }
}

/// WP-11 (fresh eyes 4 and 9): a prefix constructor makes what the parser reads as a prefix, and
/// `for_instances` refuses a singleton's kind and a kind only `platform` has under an Account ID,
/// for the reason the vector names.
#[test]
fn a_prefix_constructor_makes_what_the_parser_reads_and_refuses_what_it_refuses() {
    let vectors = vectors();
    let scope = scope_of(&vectors, "prefix_construction");
    for entry in entries(&vectors, "prefix_construction", "accepted") {
        let made = Parts { entry }
            .construct_prefix(&scope)
            .unwrap_or_else(|error| panic!("{entry}: {error}"));
        assert_eq!(made.to_string(), text(&entry["text"]), "{entry}");
        assert_eq!(
            PermguardIdPrefix::parse(text(&entry["text"])).as_ref(),
            Ok(&made)
        );
    }
    for entry in entries(&vectors, "prefix_construction", "refused") {
        let error = Parts { entry }
            .construct_prefix(&scope)
            .expect_err(&format!("refused: {entry}"));
        assert_eq!(error.code(), text(&entry["code"]), "{entry}");
        assert_eq!(error.reason().as_str(), text(&entry["reason"]), "{entry}");
        assert_eq!(error.expected(), Expected::Prefix, "{entry}");
    }
}

/// WP-11 (fresh eyes 9): `Name::generate_v7` lays out a time in milliseconds and ten random bytes
/// exactly as the vectors' independent generator does, version 7 and the RFC variant, so every
/// implementation's generator writes the same text, a name its own parser reads.
#[test]
fn a_generated_name_is_the_uuid_v7_of_its_time_and_random_bytes() {
    let vectors = vectors();
    let cases = vectors["uuid_v7"].as_array().expect("uuid_v7 is a list");
    assert!(!cases.is_empty(), "uuid_v7 holds vectors");
    for case in cases {
        let unix_millis = case["unix_millis"]
            .as_u64()
            .expect("a time in milliseconds");
        let hex = text(&case["random"]);
        let random: [u8; 10] = (0..10)
            .map(|at| u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).expect("hex"))
            .collect::<Vec<_>>()
            .try_into()
            .expect("ten bytes");
        let name = Name::generate_v7(unix_millis, random);
        assert_eq!(name.as_str(), text(&case["text"]), "{case}");
        assert!(name.is_uuid(), "{case}");
        assert_eq!(Name::parse(name.as_str()).as_ref(), Ok(&name), "{case}");
    }
}
