// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a producer writes while a backup is taken: a record is made durable, sealed and shipped
//! outside the mutation transaction, so the backup's barrier does not hold it, and its verification
//! tells what came past the prepare by this one list (`req-005-plane-isolation.md`, D-056, D-058).
//!
//! | Kept of a stream               | Told as      | Why                                              |
//! | ------------------------------ | ------------ | ------------------------------------------------ |
//! | `STATE`                        | refreshed    | replaced at each batch; the records say the rest |
//! | `STATE` of a stream forked     | a difference | it takes no record until its operator acts       |
//! | `signers.cbor`                 | refreshed    | replaced when the key that seals changes         |
//! | `subscriptions/<…>.cbor`       | refreshed    | replaced at each acknowledgement                 |
//! | the same, stopped              | a difference | its coordinator refused the stream               |
//! | a batch                        | started      | published once, never written again              |
//! | `PRUNED`, `ANCHOR`             | a difference | a collection waits for the barrier               |
//! | a carry, what was not shipped  | a difference | a membership left the stream, which is no cadence |
//!
//! The records are a journal, which grows past the prepare as any writer's outside the barrier.

use permguard_core::identifier::{HostId, read_hex};
use permguard_host::spaces::rules::{Meanwhile, Told, Written};

use super::super::consumer::meanwhile::names_a_batch;
use super::super::consumer::store::{reserves, view_at};
use super::super::state::State;
use super::seal::SIGNERS;
use super::ship::{BATCHES, SUBSCRIPTIONS, file_name};
use super::{RESERVE_FILE, STATE_FILE, Spans, Subscription, SubscriptionState};

/// The streams a space produces.
pub const PRODUCED: Meanwhile = Meanwhile {
    below: "streams/",
    told,
};

fn told(written: &Written<'_>) -> Option<Told> {
    let parts: Vec<&str> = written.path.split('/').collect();
    let [_, _, "producer", _, producer, rest @ ..] = parts.as_slice() else {
        return None;
    };
    HostId::parse_hex(producer)?;
    let refreshed = match rest {
        // The room a rollover's writes take: it says nothing.
        [RESERVE_FILE] => return reserves(written.at).then_some(Told::Started),
        [BATCHES, run, name] => {
            return (read_hex(run).is_some() && names_a_batch(name)).then_some(Told::Started);
        }
        [STATE_FILE] => {
            State::decode(&view_at(written.at)?).is_ok_and(|state| state.forked_at_seq.is_none())
        }
        [SIGNERS] => Spans::decode(&view_at(written.at)?).is_ok(),
        [SUBSCRIPTIONS, name] => {
            Subscription::decode(&view_at(written.at)?).is_ok_and(|subscription| {
                subscription.state == SubscriptionState::Active
                    && file_name(&subscription.membership_id, &subscription.task_id)
                        .is_ok_and(|named| named == *name)
            })
        }
        _ => false,
    };
    refreshed.then_some(Told::Refreshed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::encoding::hex;
    use permguard_host_core::storage::write::replace_view;
    use permguard_host_core::storage::{Dir, format};

    use super::super::super::anchor::ANCHOR;
    use super::super::seal::PRUNED;
    use super::super::{RESERVE_BYTES, Span, canonical_jwk};
    use super::*;

    const MEMBERSHIP: [u8; 16] = [7; 16];

    fn state(forked_at_seq: Option<u64>) -> Vec<u8> {
        State {
            run_id: [1; 16],
            run_statement_digest: [2; 32],
            next_seq: 4,
            durable_seq: 3,
            signed_seq: 3,
            acknowledged_seq: 2,
            oldest_retained_seq: 1,
            pending_successor: None,
            forked_at_seq,
            unshipped: None,
            base: None,
        }
        .encode()
        .expect("encodes")
    }

    fn subscription(state: SubscriptionState) -> Vec<u8> {
        Subscription {
            membership_id: MEMBERSHIP,
            task_id: "decisions".to_owned(),
            required: true,
            runs: vec![([1; 16], 2)],
            boots: Vec::new(),
            points: Vec::new(),
            state,
        }
        .encode()
        .expect("encodes")
    }

    fn signers() -> Vec<u8> {
        let jwk = permguard_core::keys::Jwk::okp("k1", "Ed25519", "EdDSA", "A".repeat(43));
        Spans {
            runs: vec![(
                [1; 16],
                vec![Span {
                    from_seq: 1,
                    kid: "k1".to_owned(),
                    jwk: canonical_jwk(&jwk).expect("canonical"),
                }],
            )],
        }
        .encode()
        .expect("encodes")
    }

    /// D-058 (SEC-042): what a producer writes while a backup is taken, told by name and by what it
    /// reads as; a fork, a coordinator's refusal, a collection and a carry are not.
    #[test]
    fn sec_042_what_a_stream_spools_while_a_backup_is_taken_is_told() {
        let root = std::env::temp_dir().join(format!(
            "permguard-stream-spooled-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let host = HostId::from_bytes([4; 16]).hex();
        let spool = format!("decisions/1/producer/{}/{host}", hex(&[3; 32]));
        let run = hex(&[1; 16]);
        let held = file_name(&MEMBERSHIP, "decisions").expect("a name");
        let other = file_name(&[8; 16], "decisions").expect("a name");
        let told = |path: &str, bytes: Option<&[u8]>| {
            let at = root.join(path);
            if let Some(bytes) = bytes {
                let parent = at.parent().expect("a parent");
                std::fs::create_dir_all(parent).expect("dirs");
                let name = at.file_name().and_then(|name| name.to_str());
                replace_view(
                    &Dir::open(parent).expect("opens"),
                    name.expect("UTF-8"),
                    format::VIEW,
                    bytes,
                )
                .expect("written");
            }
            super::told(&Written {
                path,
                at: &at,
                since: 1,
            })
        };

        let active = subscription(SubscriptionState::Active);
        let stopped = subscription(SubscriptionState::Stopped {
            reason: "fork".to_owned(),
        });
        let refreshed = Some(Told::Refreshed);
        for (what, below, bytes, expected) in [
            ("a state", STATE_FILE.to_owned(), state(None), refreshed),
            ("one forked", STATE_FILE.to_owned(), state(Some(3)), None),
            ("no state", STATE_FILE.to_owned(), b"no".to_vec(), None),
            ("signers", SIGNERS.to_owned(), signers(), refreshed),
            ("no signers", SIGNERS.to_owned(), b"no".to_vec(), None),
            (
                "a subscription",
                format!("{SUBSCRIPTIONS}/{held}"),
                active.clone(),
                refreshed,
            ),
            (
                "one stopped",
                format!("{SUBSCRIPTIONS}/{held}"),
                stopped,
                None,
            ),
            (
                "another membership's",
                format!("{SUBSCRIPTIONS}/{other}"),
                active,
                None,
            ),
            (
                "what was deleted",
                format!("{BATCHES}/{run}/{PRUNED}"),
                state(None),
                None,
            ),
            (
                "its anchor",
                format!("{BATCHES}/{run}/{ANCHOR}"),
                state(None),
                None,
            ),
            ("a carry", "CARRY".to_owned(), state(None), None),
            ("what was refused", "REFUSED".to_owned(), state(None), None),
        ] {
            assert_eq!(
                told(&format!("{spool}/{below}"), Some(&bytes)),
                expected,
                "{what}"
            );
        }
        for (path, expected) in [
            (format!("{spool}/{BATCHES}/{run}/4-6.jws"), true),
            (format!("{spool}/{BATCHES}/{run}/6-4.jws"), false),
            (format!("{spool}/{BATCHES}/a-run/4-6.jws"), false),
        ] {
            let started = expected.then_some(Told::Started);
            assert_eq!(told(&path, None), started, "{path}");
        }
        let elsewhere = [
            format!("decisions/1/producer/{}/a-host/{STATE_FILE}", hex(&[3; 32])),
            format!("decisions/1/consumer/{}/{host}/{STATE_FILE}", hex(&[3; 32])),
        ];
        for path in elsewhere {
            assert_eq!(told(&path, Some(&state(None))), None, "{path}");
        }

        let reserve = format!("{spool}/{RESERVE_FILE}");
        for (bytes, expected) in [(RESERVE_BYTES, Some(Told::Started)), (9, None)] {
            std::fs::write(
                root.join(&reserve),
                vec![0; usize::try_from(bytes).expect("fits")],
            )
            .expect("written");
            assert_eq!(told(&reserve, None), expected);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
