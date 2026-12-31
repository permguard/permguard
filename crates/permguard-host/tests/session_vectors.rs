// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership session's golden vectors (`contracts/vectors/session.json`, version 2), computed
//! by an independent generator and reproduced here byte for byte by the Rust codecs; the `open`
//! frames a coordinator must refuse before it admits anything are refused.

#![allow(clippy::expect_used)]

use permguard_core::assurance::AssuranceProfile;
use permguard_host::session::record::{Open, Operation, Proved, VERSION};
use permguard_host_core::published::Presentation;
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/session.json"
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

fn text(value: &Value) -> String {
    value.as_str().expect("text").to_owned()
}

#[test]
fn every_open_is_the_bytes_the_independent_generator_computed() {
    let vectors = vectors();
    let challenge = text(&vectors["challenge"]);
    let membership = Some("0198f2aa-0000-7000-8000-0000000000aa".to_owned());
    for (name, open) in [
        (
            "open_prove",
            Open {
                version: VERSION,
                operation: Operation::Prove,
                membership_id: None,
                task: None,
                challenge: challenge.clone(),
                declared_assurance: AssuranceProfile::Production,
            },
        ),
        (
            "open_enroll",
            Open {
                version: VERSION,
                operation: Operation::Enroll,
                membership_id: None,
                task: None,
                challenge: challenge.clone(),
                declared_assurance: AssuranceProfile::Development,
            },
        ),
        (
            "open_membership",
            Open {
                version: VERSION,
                operation: Operation::Membership,
                membership_id: membership.clone(),
                task: None,
                challenge: challenge.clone(),
                declared_assurance: AssuranceProfile::Production,
            },
        ),
        (
            "open_task",
            Open {
                version: VERSION,
                operation: Operation::Task,
                membership_id: membership.clone(),
                task: Some("policy-mirror".to_owned()),
                challenge: challenge.clone(),
                declared_assurance: AssuranceProfile::Regulated,
            },
        ),
    ] {
        let bytes = hex(&vectors[name]);
        assert_eq!(open.encode().expect("encodes"), bytes, "{name}");
        assert_eq!(Open::decode(&bytes).expect("decodes"), open, "{name}");
    }
}

#[test]
fn the_proved_answer_is_the_bytes_the_independent_generator_computed() {
    let vectors = vectors();
    let presentation = hex(&vectors["presentation"]);
    let statement = hex(&vectors["statement"]);
    let decoded = Presentation::decode(&presentation).expect("the presentation decodes");
    assert_eq!(decoded.encode().expect("encodes"), presentation);
    let proved = Proved {
        proof: text(&vectors["proof"]),
        presentation,
        statement: statement.clone(),
        attest: hex(&vectors["attest"]),
    };
    let bytes = hex(&vectors["proved"]);
    assert_eq!(proved.encode().expect("encodes"), bytes);
    assert_eq!(Proved::decode(&bytes).expect("decodes"), proved);
    // The digest the proof's `key_ring` claim names for the statement presented beside it.
    assert_eq!(
        permguard_host::first_contact::ring_digest(&statement),
        text(&vectors["key_ring"])
    );
}

#[test]
fn every_refused_open_is_refused() {
    let vectors = vectors();
    let refused = vectors["refused"].as_array().expect("cases");
    assert_eq!(refused.len(), 8);
    for case in refused {
        assert!(
            Open::decode(&hex(&case["bytes"])).is_err(),
            "{} is refused",
            text(&case["case"])
        );
    }
}
