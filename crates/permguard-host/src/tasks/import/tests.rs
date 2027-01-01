// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;

/// A checkpoint over one origin with two runs and one with nothing shipped yet.
pub(crate) fn checkpoint() -> Checkpoint {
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
