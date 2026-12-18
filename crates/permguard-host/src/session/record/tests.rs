// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_objects::cbor;

use super::*;

fn open() -> Open {
    Open {
        version: VERSION,
        operation: Operation::Task,
        membership_id: Some("m-1".to_owned()),
        task: Some("replicate".to_owned()),
        challenge: crate::first_contact::challenge().expect("a challenge"),
        declared_assurance: AssuranceProfile::Production,
    }
}

/// `bytes` with one more label: a closed map refuses it.
fn with_extra_label(bytes: &[u8]) -> Vec<u8> {
    let Value::Map(mut pairs) = cbor::decode_canonical(bytes).expect("decoded") else {
        panic!("a map")
    };
    pairs.push((Value::Int(99), Value::Int(0)));
    cbor::encode(&Value::Map(pairs)).expect("encoded")
}

fn labels(bytes: &[u8]) -> Vec<i64> {
    let Value::Map(pairs) = cbor::decode_canonical(bytes).expect("decoded") else {
        panic!("a map")
    };
    pairs
        .iter()
        .map(|(key, _)| match key {
            Value::Int(label) => *label,
            _ => panic!("integer labels"),
        })
        .collect()
}

#[test]
fn every_message_round_trips_and_refuses_an_unknown_label() {
    let open = open();
    let bytes = open.encode().expect("encoded");
    assert_eq!(Open::decode(&bytes).expect("decoded"), open);
    assert!(Open::decode(&with_extra_label(&bytes)).is_err());

    let proved = Proved {
        proof: "a.b.c".to_owned(),
        presentation: vec![1, 2],
        statement: vec![3],
        attest: vec![4],
    };
    let bytes = proved.encode().expect("encoded");
    assert_eq!(Proved::decode(&bytes).expect("decoded"), proved);
    assert!(Proved::decode(&with_extra_label(&bytes)).is_err());

    let presentation = Presentation {
        document: vec![1, 2],
        successions: vec![vec![3], vec![4, 5]],
        first_public_key: vec![6; 32],
    };
    let bytes = presentation.encode().expect("encoded");
    assert_eq!(Presentation::decode(&bytes).expect("decoded"), presentation);
    assert!(Presentation::decode(&with_extra_label(&bytes)).is_err());
}

#[test]
fn an_absent_optional_member_is_omitted_never_null() {
    let prove = Open {
        operation: Operation::Prove,
        membership_id: None,
        task: None,
        ..open()
    };
    assert_eq!(labels(&prove.encode().expect("encoded")), vec![1, 2, 5, 6]);
    assert_eq!(
        labels(&open().encode().expect("encoded")),
        vec![1, 2, 3, 4, 5, 6]
    );
}

#[test]
fn an_open_out_of_its_bounds_is_refused() {
    let refused = |open: Open| {
        let bytes = open.encode().expect("encoded");
        Open::decode(&bytes).expect_err("refused")
    };
    refused(Open {
        version: 1,
        ..open()
    });
    refused(Open {
        task: Some("t".repeat(MAX_NAME_BYTES + 1)),
        ..open()
    });
    refused(Open {
        membership_id: Some(String::new()),
        ..open()
    });
    refused(Open {
        challenge: "not a challenge".to_owned(),
        ..open()
    });
    // Each operation names exactly what it takes.
    refused(Open {
        operation: Operation::Prove,
        ..open()
    });
    refused(Open {
        operation: Operation::Enroll,
        ..open()
    });
    refused(Open {
        operation: Operation::Membership,
        ..open()
    });
    refused(Open {
        task: None,
        ..open()
    });
    assert!("hello".parse::<Operation>().is_err());
}
