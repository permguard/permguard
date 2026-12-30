// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every NOTP message is a closed envelope: a label the reader does not know is refused, never
//! skipped, so a field a later version adds cannot be dropped by a reader that cannot honour it.

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_notp::pull::*;
use permguard_notp::push::*;
use permguard_notp::{ExpectedRef, LedgerIds, MirrorOperation, MirrorRequest, TransferId};
use permguard_objects::cbor::{self, Value};
use permguard_objects::digest::Digest;

fn digest() -> Digest {
    Digest::compute(b"x")
}

fn expected() -> Option<ExpectedRef> {
    Some(ExpectedRef {
        counter: 1,
        digest: digest(),
    })
}

const TRANSFER: TransferId = [7; 16];

/// The zone and the ledger whose ids end in `zone` and in `ledger`.
fn ids(zone: u64, ledger: u64) -> LedgerIds {
    let bytes = |at: u64| {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&at.to_be_bytes());
        id
    };
    LedgerIds {
        zone_id: ZoneId::from_bytes(bytes(zone)),
        ledger_id: LedgerId::from_bytes(bytes(ledger)),
    }
}

/// The same bytes with one more top-level label, `99`, re-encoded canonically.
fn with_unknown_label(bytes: &[u8]) -> Vec<u8> {
    let Value::Map(mut pairs) = cbor::decode_canonical(bytes).expect("a message decodes") else {
        panic!("a message is a map");
    };
    pairs.push((Value::Int(99), Value::Int(1)));
    cbor::encode(&Value::Map(pairs)).expect("the extended message encodes")
}

macro_rules! closed {
    ($($message:expr => $kind:ty),* $(,)?) => {{
        $(
            let bytes = $message.encode().expect("the message encodes");
            assert!(<$kind>::decode(&bytes).is_ok(), "{} decodes as written", stringify!($kind));
            assert!(
                <$kind>::decode(&with_unknown_label(&bytes)).is_err(),
                "{} accepted an unknown label",
                stringify!($kind)
            );
        )*
    }};
}

#[test]
fn test_every_message_refuses_an_unknown_label() {
    closed! {
        NegotiatePushRequest {
            r#ref: "main".to_owned(),
            new_head: digest(),
            expected_ref: expected(),
            closure: vec![ObjectClaim { digest: digest(), size: 1 }],
            request_id: "push-1".to_owned(),
        } => NegotiatePushRequest,
        NegotiatePushResponse {
            missing: vec![digest()],
            max_batch_bytes: 1,
            max_batch_objects: 1,
            compression: Some("deflate".to_owned()),
            transfer_id: TRANSFER,
            reservation: 10,
            expiry: 20,
        } => NegotiatePushResponse,
        UploadObjectsRequest { objects: vec![vec![1]], compression: None, transfer_id: TRANSFER }
            => UploadObjectsRequest,
        UploadObjectsResponse { received: vec![digest()], remaining: 1 } => UploadObjectsResponse,
        CommitPushRequest {
            r#ref: "main".to_owned(),
            new_head: digest(),
            expected_ref: None,
            transfer_id: TRANSFER,
            request_id: "commit-1".to_owned(),
        } => CommitPushRequest,
        CommitPushResponse { head: digest(), counter: 1, statement: vec![1], ref_digest: digest() }
            => CommitPushResponse,
        GetRefResponse { head: digest(), counter: 1, statement: vec![1], ref_digest: digest() }
            => GetRefResponse,
        GetRefRequest { r#ref: "main".to_owned() } => GetRefRequest,
        MirrorRequest {
            operation: MirrorOperation::NegotiatePull,
            zone: "zone".to_owned(),
            ledger: "ledger".to_owned(),
            body: vec![1],
        } => MirrorRequest,
        NegotiatePullRequest {
            r#ref: "main".to_owned(),
            at: Some(digest()),
            have: vec![],
            checkpoint: expected(),
        } => NegotiatePullRequest,
        NegotiatePullResponse {
            head: digest(),
            counter: 1,
            statement: vec![1],
            missing: vec![],
            max_batch_bytes: 1,
            max_batch_objects: 1,
            compression: None,
            transfer_id: TRANSFER,
            ref_digest: digest(),
            expiry: 20,
        } => NegotiatePullResponse,
        FetchObjectsRequest { digests: vec![digest()], accept_compression: None, transfer_id: TRANSFER }
            => FetchObjectsRequest,
        FetchObjectsResponse { objects: vec![vec![1]], compression: None, expiry: 20 }
            => FetchObjectsResponse,
    }
}

/// An unknown label inside a closure entry or an expected ref is refused too: closed at every
/// level.
#[test]
fn test_a_closure_entry_or_an_expected_ref_refuses_an_unknown_label() {
    let request = NegotiatePushRequest {
        r#ref: "main".to_owned(),
        new_head: digest(),
        expected_ref: expected(),
        closure: vec![ObjectClaim {
            digest: digest(),
            size: 1,
        }],
        request_id: "push-1".to_owned(),
    };
    for label in [4, 5] {
        let Value::Map(mut pairs) =
            cbor::decode_canonical(&request.encode().expect("encodes")).expect("decodes")
        else {
            panic!("a map");
        };
        for (key, value) in &mut pairs {
            if *key != Value::Int(label) {
                continue;
            }
            match value {
                Value::Array(entries) => {
                    if let Some(Value::Map(entry)) = entries.first_mut() {
                        entry.push((Value::Int(99), Value::Int(1)));
                    }
                }
                Value::Map(entry) => entry.push((Value::Int(99), Value::Int(1))),
                _ => {}
            }
        }
        let bytes = cbor::encode(&Value::Map(pairs)).expect("encodes");
        assert!(
            NegotiatePushRequest::decode(&bytes).is_err(),
            "label {label}"
        );
    }
}

/// Today's `expected_old`, label 3 of a negotiation and a commit, is retired: refused.
#[test]
fn test_the_retired_expected_old_is_refused() {
    let commit = CommitPushRequest {
        r#ref: "main".to_owned(),
        new_head: digest(),
        expected_ref: None,
        transfer_id: TRANSFER,
        request_id: "commit-1".to_owned(),
    };
    let Value::Map(mut pairs) =
        cbor::decode_canonical(&commit.encode().expect("encodes")).expect("decodes")
    else {
        panic!("a map");
    };
    pairs.push((Value::Int(3), Value::Text(digest().to_string())));
    let bytes = cbor::encode(&Value::Map(pairs)).expect("encodes");
    assert!(CommitPushRequest::decode(&bytes).is_err());
}

/// A request id outside its grammar and a transfer id of another length are refused.
#[test]
fn test_request_and_transfer_ids_are_held_to_their_form() {
    let commit = CommitPushRequest {
        r#ref: "main".to_owned(),
        new_head: digest(),
        expected_ref: None,
        transfer_id: TRANSFER,
        request_id: String::new(),
    };
    assert!(CommitPushRequest::decode(&commit.encode().expect("encodes")).is_err());
    let long = CommitPushRequest {
        request_id: "x".repeat(129),
        ..commit.clone()
    };
    assert!(CommitPushRequest::decode(&long.encode().expect("encodes")).is_err());
    let Value::Map(mut pairs) = cbor::decode_canonical(
        &CommitPushRequest {
            request_id: "ok".to_owned(),
            ..commit
        }
        .encode()
        .expect("encodes"),
    )
    .expect("decodes") else {
        panic!("a map");
    };
    for (key, value) in &mut pairs {
        if *key == Value::Int(5) {
            *value = Value::Bytes(vec![1; 15]);
        }
    }
    let bytes = cbor::encode(&Value::Map(pairs)).expect("encodes");
    assert!(CommitPushRequest::decode(&bytes).is_err());
}

/// WP-7.12: a `policy.mirror` message names one of the four reads and its ledger; each round
/// trips, an operation outside them is refused, and the key ring is asked with an empty body.
/// WP-7.2a: the fifth, the listing, names no ledger and carries no body.
#[test]
fn test_a_mirror_message_names_one_of_its_reads() {
    for operation in [
        MirrorOperation::GetRef,
        MirrorOperation::NegotiatePull,
        MirrorOperation::FetchObjects,
        MirrorOperation::KeyRing,
        MirrorOperation::ListLedgers,
    ] {
        let listing = operation == MirrorOperation::ListLedgers;
        let message = MirrorRequest {
            operation,
            zone: if listing { "" } else { "zone" }.to_owned(),
            ledger: if listing { "" } else { "ledger" }.to_owned(),
            body: if matches!(
                operation,
                MirrorOperation::KeyRing | MirrorOperation::ListLedgers
            ) {
                Vec::new()
            } else {
                vec![0xa0]
            },
        };
        assert_eq!(
            MirrorRequest::decode(&message.encode().expect("encodes")).expect("decodes"),
            message
        );
    }
    let outside = cbor::encode(&Value::Map(vec![
        (Value::Int(1), Value::Int(6)),
        (Value::Int(2), Value::Text("zone".to_owned())),
        (Value::Int(3), Value::Text("ledger".to_owned())),
        (Value::Int(4), Value::Bytes(Vec::new())),
    ]))
    .expect("encodes");
    assert!(MirrorRequest::decode(&outside).is_err());
    let keys_with_body = MirrorRequest {
        operation: MirrorOperation::KeyRing,
        zone: "zone".to_owned(),
        ledger: "ledger".to_owned(),
        body: vec![1],
    };
    assert!(MirrorRequest::decode(&keys_with_body.encode().expect("encodes")).is_err());
    for (zone, ledger, body) in [
        ("zone", "", vec![]),
        ("", "ledger", vec![]),
        ("", "", vec![1]),
    ] {
        let listing = MirrorRequest {
            operation: MirrorOperation::ListLedgers,
            zone: zone.to_owned(),
            ledger: ledger.to_owned(),
            body,
        };
        assert!(
            MirrorRequest::decode(&listing.encode().expect("encodes")).is_err(),
            "a listing names nothing"
        );
    }
}

/// WP-7.2a: a listing round trips, sorted and each ledger once, and says whether it is complete;
/// an unsorted or repeated listing, or one past the bound, is refused.
#[test]
fn test_a_ledger_listing_is_sorted_bounded_and_says_whether_it_is_complete() {
    use permguard_notp::{ListLedgersAnswer, ListedLedger, MAX_LISTED_LEDGERS};

    let ledger = |zone: u64, ledger: u64| {
        let ids = ids(zone, ledger);
        ListedLedger {
            zone_id: ids.zone_id,
            zone_name: format!("{zone}-name"),
            ledger_id: ids.ledger_id,
            ledger_name: format!("{ledger}-name"),
            tenant: permguard_core::identifier::Tenant::Platform,
        }
    };
    for complete in [true, false] {
        let answer = ListLedgersAnswer {
            ledgers: vec![ledger(1, 1), ledger(1, 2), ledger(2, 1)],
            complete,
            deleted: None,
            fences: None,
        };
        assert_eq!(
            ListLedgersAnswer::decode(&answer.encode().expect("encodes")).expect("decodes"),
            answer
        );
    }
    for ledgers in [
        vec![ledger(2, 1), ledger(1, 1)],
        vec![ledger(1, 1), ledger(1, 1)],
        (0..=MAX_LISTED_LEDGERS)
            .map(|at| ledger(1, at as u64))
            .collect(),
    ] {
        let answer = ListLedgersAnswer {
            ledgers,
            complete: true,
            deleted: None,
            fences: None,
        };
        assert!(ListLedgersAnswer::decode(&answer.encode().expect("encodes")).is_err());
    }
}

/// BUG-0192: a listing may name the ledgers a member mirrors, and its answer those of them the
/// coordinator deleted; an answer to an empty body carries no `deleted`, so a member that
/// predates it reads it; the ids are sorted, each once, bounded.
#[test]
fn a_listing_names_the_mirrored_ledgers_and_its_answer_the_deleted_ones() {
    use permguard_notp::{
        ListLedgersAnswer, ListLedgersRequest, MAX_LISTED_LEDGERS, MirrorOperation, MirrorRequest,
    };

    let request = ListLedgersRequest {
        held: vec![ids(1, 1), ids(1, 2)],
        after: None,
        round: None,
    };
    let body = request.encode().expect("encodes");
    assert_eq!(ListLedgersRequest::decode(&body).expect("decodes"), request);
    // BUG-0446, BUG-0448: a page past the first names the last ledger it was given; a first page
    // carries no cursor, so a coordinator that predates paging reads it.
    let paged = ListLedgersRequest {
        held: Vec::new(),
        after: Some(ids(1, 2)),
        round: None,
    };
    assert_eq!(
        ListLedgersRequest::decode(&paged.encode().expect("encodes")).expect("decodes"),
        paged
    );
    assert_eq!(
        body,
        permguard_objects::cbor::encode(&permguard_objects::cbor::Value::Map(vec![(
            permguard_objects::cbor::Value::Int(1),
            permguard_objects::cbor::Value::Array(
                request
                    .held
                    .iter()
                    .map(|held| permguard_objects::cbor::Value::Map(vec![
                        (
                            permguard_objects::cbor::Value::Int(1),
                            permguard_objects::cbor::Value::Text(held.zone_id.to_string())
                        ),
                        (
                            permguard_objects::cbor::Value::Int(2),
                            permguard_objects::cbor::Value::Text(held.ledger_id.to_string())
                        ),
                    ]))
                    .collect()
            )
        )]))
        .expect("encodes"),
        "a first page is the body BUG-0192 defined"
    );
    let message = MirrorRequest {
        operation: MirrorOperation::ListLedgers,
        zone: String::new(),
        ledger: String::new(),
        body: body.clone(),
    };
    assert_eq!(
        MirrorRequest::decode(&message.encode().expect("encodes")).expect("a listing with a body"),
        message
    );
    let garbage = MirrorRequest {
        body: b"not cbor".to_vec(),
        ..message.clone()
    };
    assert!(MirrorRequest::decode(&garbage.encode().expect("encodes")).is_err());
    let named = MirrorRequest {
        zone: "a".to_owned(),
        ..message
    };
    assert!(MirrorRequest::decode(&named.encode().expect("encodes")).is_err());
    for held in [
        vec![ids(1, 2), ids(1, 1)],
        vec![ids(1, 1), ids(1, 1)],
        (0..=MAX_LISTED_LEDGERS)
            .map(|at| ids(1, at as u64))
            .collect(),
    ] {
        let request = ListLedgersRequest {
            held,
            after: None,
            round: None,
        };
        assert!(ListLedgersRequest::decode(&request.encode().expect("encodes")).is_err());
    }

    let answer = ListLedgersAnswer {
        ledgers: Vec::new(),
        complete: true,
        deleted: Some(vec![ids(1, 1)]),
        fences: None,
    };
    assert_eq!(
        ListLedgersAnswer::decode(&answer.encode().expect("encodes")).expect("decodes"),
        answer
    );
    let without = ListLedgersAnswer {
        deleted: None,
        ..answer
    };
    let encoded = without.encode().expect("encodes");
    assert_eq!(
        ListLedgersAnswer::decode(&encoded)
            .expect("decodes")
            .deleted,
        None
    );
}

/// Tenants: a round's first listing carries what the replica reports, the Data Plane, its space,
/// its `expire_after` and the fences it holds, and its answer the fences of the tenants the
/// session reaches; each ledger names its zone's tenant. Unsorted, repeated or malformed fences
/// are refused.
#[test]
fn a_round_reports_its_fences_and_its_answer_carries_them() {
    use permguard_core::fence::FenceState;
    use permguard_core::identifier::Tenant;
    use permguard_notp::{
        Acknowledged, ListLedgersAnswer, ListLedgersRequest, ListedLedger, MirroredFence, Round,
    };

    let other = Tenant::parse("1048293746102938").expect("a tenant");
    let round = Round {
        data_plane: "permguard://cluster.local/global/local-region/platform/data-plane/dp-01"
            .to_owned(),
        plane_id: "0198f2aa-0000-7000-8000-000000000002".to_owned(),
        expire_after: Some(300),
        fences: vec![
            Acknowledged {
                tenant: Tenant::Platform,
                generation: 3,
                cleaned: false,
            },
            Acknowledged {
                tenant: other,
                generation: 1,
                cleaned: true,
            },
        ],
    };
    let request = ListLedgersRequest {
        held: Vec::new(),
        after: None,
        round: Some(round.clone()),
    };
    assert_eq!(
        ListLedgersRequest::decode(&request.encode().expect("encodes")).expect("decodes"),
        request
    );
    let without = ListLedgersRequest {
        round: Some(Round {
            expire_after: None,
            ..round.clone()
        }),
        ..request.clone()
    };
    assert_eq!(
        ListLedgersRequest::decode(&without.encode().expect("encodes")).expect("decodes"),
        without
    );
    let unsorted = ListLedgersRequest {
        round: Some(Round {
            fences: round.fences.iter().rev().cloned().collect(),
            ..round
        }),
        ..request
    };
    assert!(ListLedgersRequest::decode(&unsorted.encode().expect("encodes")).is_err());

    let answer = ListLedgersAnswer {
        ledgers: vec![ListedLedger {
            zone_id: ids(1, 1).zone_id,
            zone_name: "billing".to_owned(),
            ledger_id: ids(1, 1).ledger_id,
            ledger_name: "main".to_owned(),
            tenant: other,
        }],
        complete: true,
        deleted: None,
        fences: Some(vec![
            MirroredFence {
                tenant: Tenant::Platform,
                state: FenceState::Open,
                generation: 2,
            },
            MirroredFence {
                tenant: other,
                state: FenceState::Deleting,
                generation: 1,
            },
        ]),
    };
    assert_eq!(
        ListLedgersAnswer::decode(&answer.encode().expect("encodes")).expect("decodes"),
        answer
    );
}

/// A zone and a ledger are named by their ids in lower case with hyphens, and by nothing else.
#[test]
fn a_ledger_is_named_by_its_ids() {
    use permguard_notp::ListLedgersRequest;

    let held = ids(1, 1);
    let listing = |zone: &str, ledger: &str| {
        let ids = Value::Map(vec![
            (Value::Int(1), Value::Text(zone.to_owned())),
            (Value::Int(2), Value::Text(ledger.to_owned())),
        ]);
        cbor::encode(&Value::Map(vec![(Value::Int(1), Value::Array(vec![ids]))])).expect("encodes")
    };
    let (zone, ledger) = (held.zone_id.to_string(), held.ledger_id.to_string());
    assert_eq!(
        ListLedgersRequest::decode(&listing(&zone, &ledger))
            .expect("two ids")
            .held,
        vec![held]
    );
    for (zone, ledger) in [
        ("acme", ledger.as_str()),
        (zone.as_str(), "main"),
        ("00000000000000000000000000000001", ledger.as_str()),
        (zone.as_str(), "00000000-0000-0000-0000-00000000000A"),
    ] {
        assert!(
            ListLedgersRequest::decode(&listing(zone, ledger)).is_err(),
            "{zone} {ledger}"
        );
    }
}
