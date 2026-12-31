// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::super::tests::Host;
use super::*;
use crate::composition::Payload as _;
use crate::keys::ring::Ring;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::statement::RingStatement;

fn checkpoint() -> Checkpoint {
    Checkpoint {
        coordinator: HostId::from_bytes([1; 16]),
        resource: "plane/data/tenant/platform/profile/native/zone/z/ledger/l".to_owned(),
        revision: [2; 32],
        origins: vec![
            CheckpointOrigin {
                host_id: HostId::from_bytes([3; 16]),
                runs: vec![
                    CheckpointRun {
                        run: [4; 16],
                        acked: 9,
                        oldest_retained: 1,
                        admitted_at: Some(1_700_000_000),
                        anchor: None,
                    },
                    CheckpointRun {
                        run: [5; 16],
                        acked: 0,
                        oldest_retained: 1,
                        admitted_at: None,
                        anchor: None,
                    },
                ],
                keys: vec![data_key(1)],
            },
            // A required origin with nothing shipped yet.
            CheckpointOrigin {
                host_id: HostId::from_bytes([6; 16]),
                runs: Vec::new(),
                keys: Vec::new(),
            },
        ],
        issued_at: 1_700_000_100,
        channel_binding: [7; 32],
        ring_epoch: 0,
        key_set_digest: [0; 32],
    }
}

/// A `data.attest` key of an origin, an Ed25519 public key.
fn data_key(n: u8) -> Vec<u8> {
    vec![n; 32]
}

fn ring<'a>(host: &'a Host, id: &str) -> &'a Ring {
    host.rings
        .iter()
        .find(|ring| ring.id() == id || permguard_host_core::rings::of_kind(ring.id(), id))
        .expect("the ring")
}

/// `statement` as a member holds it once its session verified it: its set, epoch and keys.
fn verified(statement: &RingStatement) -> crate::composition::VerifiedRing {
    let payload = Sign1::decode(&statement.binding).expect("a binding");
    let binding = permguard_host_core::statement::Binding::decode(payload.payload_unverified())
        .expect("read");
    crate::composition::VerifiedRing {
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
fn a_checkpoint_reads_back_and_refuses_an_impossible_run() {
    let held = checkpoint();
    assert_eq!(
        Checkpoint::decode(&held.encode().expect("encodes")).expect("decodes"),
        held
    );
    for (acked, oldest) in [(3, 0), (3, 5)] {
        let mut broken = checkpoint();
        broken.origins[0].runs[0].acked = acked;
        broken.origins[0].runs[0].oldest_retained = oldest;
        assert!(
            Checkpoint::decode(&broken.encode().expect("encodes")).is_err(),
            "acked {acked}, oldest retained {oldest}"
        );
    }
    // A run whose whole prefix went holds from past what it acknowledged.
    let mut gone = checkpoint();
    gone.origins[0].runs[0].oldest_retained = 10;
    assert!(Checkpoint::decode(&gone.encode().expect("encodes")).is_ok());
    let mut unordered = checkpoint();
    unordered.origins.reverse();
    assert!(Checkpoint::decode(&unordered.encode().expect("encodes")).is_err());
    let mut runs_unordered = checkpoint();
    runs_unordered.origins[0].runs.reverse();
    assert!(Checkpoint::decode(&runs_unordered.encode().expect("encodes")).is_err());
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

#[test]
fn a_checkpoint_out_of_its_bounds_does_not_read() {
    for resource in [String::new(), "r".repeat(513)] {
        let mut held = checkpoint();
        held.resource = resource;
        assert!(Checkpoint::decode(&held.encode().expect("encodes")).is_err());
    }
    let mut at_bound = checkpoint();
    at_bound.resource = "r".repeat(512);
    assert!(Checkpoint::decode(&at_bound.encode().expect("encodes")).is_ok());
    let origin = |host: usize| CheckpointOrigin {
        host_id: HostId::from_bytes((host as u128).to_be_bytes()),
        runs: Vec::new(),
        keys: Vec::new(),
    };
    let mut many = checkpoint();
    many.origins = (0..=MAX_ORIGINS).map(origin).collect();
    assert!(Checkpoint::decode(&many.encode().expect("encodes")).is_err());
    many.origins.pop();
    assert!(Checkpoint::decode(&many.encode().expect("encodes")).is_ok());
    let run = |at: usize| CheckpointRun {
        run: (at as u128).to_be_bytes(),
        acked: 1,
        oldest_retained: 1,
        admitted_at: None,
        anchor: None,
    };
    let mut runs = checkpoint();
    runs.origins = vec![
        CheckpointOrigin {
            host_id: HostId::from_bytes([1; 16]),
            runs: (0..MAX_CHECKPOINT_RUNS / 2).map(run).collect(),
            keys: Vec::new(),
        },
        CheckpointOrigin {
            host_id: HostId::from_bytes([2; 16]),
            runs: (0..=MAX_CHECKPOINT_RUNS / 2).map(run).collect(),
            keys: Vec::new(),
        },
    ];
    assert!(
        Checkpoint::decode(&runs.encode().expect("encodes")).is_err(),
        "the run bound counts over every origin"
    );
    runs.origins[1].runs.pop();
    assert!(Checkpoint::decode(&runs.encode().expect("encodes")).is_ok());
}

fn state() -> State {
    State {
        membership_id: [1; 16],
        revision: [2; 32],
        checkpoint: vec![3; 4],
        verified_at: 1_800_000_000,
        gaps: Vec::new(),
    }
}

fn gap(origin: u8, run: u8, from: u64) -> Gap {
    Gap {
        origin: HostId::from_bytes([origin; 16]),
        run: [run; 16],
        from,
        through: None,
        reason: RETENTION.to_owned(),
        detected_at: 1_800_000_001,
        revision: [2; 32],
        accepted_at: None,
        accepted_by: None,
    }
}

#[test]
fn a_state_keeps_each_gap_once_in_order_and_reads_back() {
    let mut held = state();
    assert!(held.keep_gap(gap(2, 1, 5)));
    assert!(held.keep_gap(gap(1, 1, 9)));
    assert!(!held.keep_gap(gap(2, 1, 5)), "found again");
    assert!(!held.keep_gap(gap(2, 1, 7)), "inside one already held");
    assert!(
        held.keep_gap(gap(2, 1, 3)),
        "an earlier hole of the same run"
    );
    assert_eq!(
        held.gapped_from(&HostId::from_bytes([2; 16]), &[1; 16]),
        Some(3)
    );
    assert_eq!(
        held.gapped_from(&HostId::from_bytes([2; 16]), &[9; 16]),
        None
    );
    let order: Vec<(HostId, u64)> = held.gaps.iter().map(|gap| (gap.origin, gap.from)).collect();
    assert_eq!(
        order,
        [(1, 9), (2, 3), (2, 5)].map(|(host, from)| (HostId::from_bytes([host; 16]), from))
    );
    assert_eq!(
        State::decode(&held.encode().expect("encodes")).expect("decodes"),
        held
    );
}

#[test]
fn a_state_refuses_a_gap_out_of_its_rules() {
    for broken in [
        Gap {
            from: 0,
            ..gap(1, 1, 1)
        },
        Gap {
            through: Some(2),
            ..gap(1, 1, 3)
        },
        Gap {
            reason: "forgot".to_owned(),
            ..gap(1, 1, 1)
        },
    ] {
        let mut held = state();
        held.gaps = vec![broken];
        assert!(State::decode(&held.encode().expect("encodes")).is_err());
    }
    let mut unordered = state();
    unordered.gaps = vec![gap(2, 1, 1), gap(1, 1, 1)];
    assert!(State::decode(&unordered.encode().expect("encodes")).is_err());
    let mut many = state();
    many.gaps = (0..=MAX_GAPS as u64).map(|at| gap(1, 1, at + 1)).collect();
    assert!(many.encode().is_err(), "never written past its bound");
    let mut written = state().encode().expect("encodes");
    let gaps = many
        .gaps
        .iter()
        .map(|gap| {
            Value::Map(vec![
                (Value::Int(1), Value::Bytes(gap.origin.as_bytes().to_vec())),
                (Value::Int(2), Value::Bytes(gap.run.to_vec())),
                (Value::Int(3), Value::Int(gap.from as i64)),
                (Value::Int(5), Value::Text(gap.reason.clone())),
                (Value::Int(6), Value::Int(gap.detected_at as i64)),
                (Value::Int(7), Value::Bytes(gap.revision.to_vec())),
            ])
        })
        .collect();
    let Value::Map(mut pairs) = permguard_objects::cbor::decode_canonical(&written).expect("cbor")
    else {
        panic!("a map");
    };
    pairs[4].1 = Value::Array(gaps);
    written = permguard_objects::cbor::encode(&Value::Map(pairs)).expect("encodes");
    assert!(State::decode(&written).is_err(), "nor read past it");
    many.gaps.pop();
    assert!(State::decode(&many.encode().expect("encodes")).is_ok());
}

#[test]
fn a_checkpoint_names_each_origins_registered_keys_within_their_bounds() {
    let mut held = checkpoint();
    held.origins[0].keys = vec![data_key(1), data_key(2)];
    assert_eq!(
        Checkpoint::decode(&held.encode().expect("encodes")).expect("decodes"),
        held
    );
    let mut too_long = checkpoint();
    too_long.origins[0].keys = vec![vec![1; 66]];
    assert!(Checkpoint::decode(&too_long.encode().expect("encodes")).is_err());
    let mut many = checkpoint();
    many.origins[0].keys = (0..=MAX_KEYS as u8).map(data_key).collect();
    assert!(Checkpoint::decode(&many.encode().expect("encodes")).is_err());
}
