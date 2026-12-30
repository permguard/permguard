// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of `GetRingStatement` (`contracts/vectors/ring-statement.json`, iteration
//! 06, D9), computed by an independent generator: the Rust codecs reproduce the records, and
//! the client verifies them under the pinned Host identity, or refuses them.

#![allow(clippy::expect_used)]

use base64::Engine as _;
use permguard_client::verify::{key_set_digest_of, verify_anchor};
use permguard_host::membership::record::RingStatement;
use permguard_host::session::record::Presentation;
use permguard_objects::digest::Digest;
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/ring-statement.json"
    ))
    .expect("the vectors read");
    serde_json::from_str(&text).expect("the vectors parse")
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex text");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().expect("text")
}

fn at(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

#[test]
fn the_records_are_the_bytes_the_independent_generator_computed() {
    let vectors = vectors();
    let presentation = hex(&vectors["presentation"]);
    let statement = hex(&vectors["statement"]);

    let decoded = Presentation::decode(&presentation).expect("the presentation decodes");
    assert_eq!(decoded.successions.len(), 1, "the identity rotated once");
    assert_eq!(
        decoded.first_public_key,
        hex(&vectors["identity"]["epoch_1"]["public_key"])
    );
    assert_eq!(decoded.encode().expect("it encodes"), presentation);

    let decoded = RingStatement::decode(&statement).expect("the statement decodes");
    assert_eq!(decoded.ring, text(&vectors["ring"]));
    assert_eq!(decoded.epoch, 1);
    assert_eq!(decoded.keys, vec![text(&vectors["jwk"]).to_owned()]);
    assert_eq!(decoded.binding, hex(&vectors["binding"]["cose_sign1"]));
    assert_eq!(decoded.encode().expect("it encodes"), statement);

    // The REST document carries the same bytes, base64url without padding.
    let rest: Value = serde_json::from_str(text(&vectors["rest"])).expect("the document parses");
    let decode = |name: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text(&rest[name]))
            .expect("base64url")
    };
    assert_eq!(decode("presentation"), presentation);
    assert_eq!(decode("statement"), statement);
}

/// D9 and D10: the ring verifies under the epoch-1 pin, the identity's rotation followed through
/// its succession, and its keys are the set a head statement names.
#[test]
fn the_ring_verifies_under_the_pinned_identity_through_its_rotation() {
    let vectors = vectors();
    let anchor = verify_anchor(
        &hex(&vectors["presentation"]),
        &hex(&vectors["statement"]),
        Some(text(&vectors["pin"])),
        at(&vectors["verify_at"]),
    )
    .expect("the ring verifies");
    assert_eq!(anchor.first_fingerprint, text(&vectors["pin"]));
    assert_eq!(anchor.fingerprint, text(&vectors["fingerprint"]));
    assert_eq!(anchor.host_id.as_bytes().to_vec(), hex(&vectors["host_id"]));
    assert_eq!(anchor.epoch, 1);
    let digest: [u8; 32] = hex(&vectors["key_set_digest"])
        .try_into()
        .expect("32 bytes");
    assert_eq!(anchor.key_set_digest, Digest::from_raw(digest));
    assert_eq!(
        key_set_digest_of(&anchor.jwks, anchor.epoch).expect("the set digests"),
        anchor.key_set_digest
    );
    let jwks: Value = serde_json::from_slice(&anchor.jwks).expect("a JWKS");
    assert_eq!(jwks["keys"][0]["kid"], vectors["kid"]);
}

/// D8: a first contact verifies the chain and shows the fingerprint to confirm; it trusts no pin.
#[test]
fn a_first_contact_shows_the_fingerprint_to_pin() {
    let vectors = vectors();
    let anchor = verify_anchor(
        &hex(&vectors["presentation"]),
        &hex(&vectors["statement"]),
        None,
        at(&vectors["verify_at"]),
    )
    .expect("the chain verifies");
    assert_eq!(anchor.first_fingerprint, text(&vectors["pin"]));
}

/// D10: an identity whose chain starts at another key, a reset, is refused until it is pinned;
/// the current key is never a pin.
#[test]
fn another_pin_is_refused() {
    let vectors = vectors();
    let refused = verify_anchor(
        &hex(&vectors["presentation"]),
        &hex(&vectors["statement"]),
        Some(text(&vectors["fingerprint"])),
        at(&vectors["verify_at"]),
    )
    .expect_err("the current key is not the pin");
    assert!(refused.contains("not the pinned"), "{refused}");
}

#[test]
fn a_binding_past_its_validity_is_refused() {
    let vectors = vectors();
    let refused = verify_anchor(
        &hex(&vectors["presentation"]),
        &hex(&vectors["statement"]),
        Some(text(&vectors["pin"])),
        at(&vectors["binding"]["not_after"]) + 86_400,
    )
    .expect_err("the binding has expired");
    assert!(refused.contains("does not verify"), "{refused}");
}

/// A statement is only trusted as its binding vouches for it: another ring, another epoch or
/// another key set under the same binding is refused.
#[test]
fn a_statement_its_binding_does_not_vouch_for_is_refused() {
    let vectors = vectors();
    let presentation = hex(&vectors["presentation"]);
    let statement =
        RingStatement::decode(&hex(&vectors["statement"])).expect("the statement decodes");
    let now = at(&vectors["verify_at"]);
    let pin = text(&vectors["pin"]);

    let mut other = statement.clone();
    other.ring = "data.attest".to_owned();
    let refused = verify_anchor(
        &presentation,
        &other.encode().expect("encodes"),
        Some(pin),
        now,
    )
    .expect_err("another ring");
    assert!(refused.contains("not `control.attest`"), "{refused}");

    let mut other = statement.clone();
    other.epoch = 2;
    verify_anchor(
        &presentation,
        &other.encode().expect("encodes"),
        Some(pin),
        now,
    )
    .expect_err("another epoch");

    let mut other = statement;
    other.keys.clear();
    verify_anchor(
        &presentation,
        &other.encode().expect("encodes"),
        Some(pin),
        now,
    )
    .expect_err("another key set");
}

#[test]
fn bytes_that_are_not_the_records_are_refused() {
    let vectors = vectors();
    let presentation = hex(&vectors["presentation"]);
    let statement = hex(&vectors["statement"]);
    let now = at(&vectors["verify_at"]);
    verify_anchor(&statement, &presentation, None, now).expect_err("swapped");
    verify_anchor(b"", &statement, None, now).expect_err("no presentation");
    verify_anchor(&presentation, b"\xa0", None, now).expect_err("an empty map");
}
