// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::super::tests::Host;
use super::*;
use crate::composition::Payload as _;
use crate::keys::ring::Ring;
use crate::tasks::import::tests::checkpoint;
use crate::tasks::import::{Checkpoint, MAX_ORIGINS, Origin};
use crate::tasks::member::VerifiedRing;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::statement::RingStatement;

fn ring<'a>(host: &'a Host, id: &str) -> &'a Ring {
    host.rings
        .iter()
        .find(|ring| ring.id() == id || permguard_host_core::rings::of_kind(ring.id(), id))
        .expect("the ring")
}

/// `statement` as a member holds it once its session verified it: its set, epoch and keys.
fn verified(statement: &RingStatement) -> VerifiedRing {
    let payload = Sign1::decode(&statement.binding).expect("a binding");
    let binding = permguard_host_core::statement::Binding::decode(payload.payload_unverified())
        .expect("read");
    VerifiedRing {
        epoch: statement.epoch,
        key_set_digest: binding.key_set_digest,
        binding: statement.binding.clone(),
        keys: statement.keys.clone(),
    }
}

#[test]
fn a_request_reads_back_and_refuses_what_is_not_one() {
    for request in [
        Request::Origins,
        Request::Batch {
            host_id: HostId::from_bytes([1; 16]),
            run: [2; 16],
            seq: 3,
        },
    ] {
        assert_eq!(
            Request::decode(&request.encode().expect("encodes")).expect("decodes"),
            request
        );
    }
    let zero = encode(vec![
        (Value::Int(1), Value::Text(BATCH.to_owned())),
        (Value::Int(2), Value::Bytes(vec![1; 16])),
        (Value::Int(3), Value::Bytes(vec![2; 16])),
        (Value::Int(4), Value::Int(0)),
    ])
    .expect("encodes");
    assert!(Request::decode(&zero).is_err(), "sequences start at 1");
    let unknown =
        encode(vec![(Value::Int(1), Value::Text("everything".to_owned()))]).expect("encodes");
    assert!(Request::decode(&unknown).is_err());
    let extra = encode(vec![
        (Value::Int(1), Value::Text(ORIGINS.to_owned())),
        (Value::Int(9), Value::Int(1)),
    ])
    .expect("encodes");
    assert!(Request::decode(&extra).is_err(), "an unknown label");
    assert!(Request::decode(&vec![0; MAX_REQUEST_BYTES + 1]).is_err());
}

#[test]
fn origins_read_back_by_host_each_once() {
    let origin = |host: u8| Origin {
        host_id: HostId::from_bytes([host; 16]),
        membership_id: [host + 1; 16],
        manifest: vec![host; 8],
    };
    let answer = Origins {
        checkpoint: vec![9; 4],
        origins: vec![origin(1), origin(3)],
    };
    assert_eq!(
        Origins::decode(&answer.encode().expect("encodes")).expect("decodes"),
        answer
    );
    let unordered = Origins {
        checkpoint: Vec::new(),
        origins: vec![origin(3), origin(1)],
    };
    assert!(Origins::decode(&unordered.encode().expect("encodes")).is_err());
    let twice = Origins {
        checkpoint: Vec::new(),
        origins: vec![origin(1), origin(1)],
    };
    assert!(Origins::decode(&twice.encode().expect("encodes")).is_err());
    let many = Origins {
        checkpoint: Vec::new(),
        origins: (0..=MAX_ORIGINS as u8).map(origin).collect(),
    };
    assert!(Origins::decode(&many.encode().expect("encodes")).is_err());
}

#[test]
fn a_signed_checkpoint_verifies_under_the_coordinators_control_attest_and_nothing_else() {
    let host = Host::new("import-checkpoint");
    let control = ring(&host, CONTROL_ATTEST);
    let signed = checkpoint().sign_with(control).expect("signed");
    let statement = host.statement(CONTROL_ATTEST);
    let ring_held = verified(&statement);
    let read = verify_checkpoint(&signed, &ring_held).expect("it verifies");
    assert_eq!(read.origins, checkpoint().origins);
    assert_eq!(
        read.ring_epoch, ring_held.epoch,
        "the signer binds its ring's epoch"
    );
    assert_eq!(read.key_set_digest, ring_held.key_set_digest);

    // Another ring's set, another Host's set.
    let operations = host.statement(HOST_OPERATIONS);
    assert!(verify_checkpoint(&signed, &verified(&operations)).is_err());
    let other = Host::new("import-checkpoint-other");
    let foreign = other.statement(CONTROL_ATTEST);
    assert!(
        verify_checkpoint(&signed, &verified(&foreign)).is_err(),
        "signed under another set"
    );
    // The same keys at another epoch: the checkpoint names the epoch it was signed at.
    let mut later = ring_held.clone();
    later.epoch += 1;
    assert!(
        verify_checkpoint(&signed, &later).is_err(),
        "signed at another epoch"
    );
    // Signed by another ring of the same Host, under the right content type.
    let forged = checkpoint()
        .sign_with(ring(&host, HOST_OPERATIONS))
        .expect("signed");
    assert!(verify_checkpoint(&forged, &ring_held).is_err());
    // Its claims changed after the signature.
    let Value::Array(mut parts) = permguard_objects::cbor::decode_canonical(&signed).expect("cbor")
    else {
        panic!("an envelope is an array");
    };
    let mut claims = Checkpoint::decode(&match &parts[2] {
        Value::Bytes(bytes) => bytes.clone(),
        _ => panic!("a payload"),
    })
    .expect("claims");
    claims.issued_at += 1;
    parts[2] = Value::Bytes(claims.encode().expect("encodes"));
    let tampered = permguard_objects::cbor::encode(&Value::Array(parts)).expect("encodes");
    assert!(verify_checkpoint(&tampered, &ring_held).is_err());
}

#[test]
fn the_revision_moves_with_the_origin_set_and_not_with_its_order() {
    let a = (HostId::from_bytes([1; 16]), [2; 16]);
    let b = (HostId::from_bytes([4; 16]), [5; 16]);
    let both = revision(&[a, b]).expect("a revision");
    assert_eq!(both, revision(&[b, a]).expect("a revision"));
    assert_ne!(both, revision(&[a]).expect("a revision"), "a member left");
    assert_ne!(
        both,
        revision(&[a, (HostId::from_bytes([4; 16]), [6; 16])]).expect("a revision"),
        "the same Host under another membership"
    );
}
