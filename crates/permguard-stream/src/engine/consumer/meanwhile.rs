// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a consumer writes while a backup is taken: a batch is ingested outside the mutation
//! transaction, so the backup's barrier does not hold it, and its verification tells what came past
//! the prepare by this one list on every backend (`req-005-plane-isolation.md`, D-056).
//!
//! | Kept of a run                     | Told as      | Why                                              |
//! | --------------------------------- | ------------ | ------------------------------------------------ |
//! | `STATE`                           | refreshed    | replaced at each batch; the records say `acked`  |
//! | `signers.cbor`                    | refreshed    | replaced when the producer's key changes         |
//! | a batch, a ring statement         | started      | published once, never written again              |
//! | `START`, `ANCHOR`                 | a difference | where the run starts, and what was deleted of it |
//! | a producer's `FORKED`             | a difference | every later batch of the producer is refused     |
//!
//! The records are a journal, which grows past the prepare as any writer's outside the barrier.

use permguard_core::identifier::{HostId, read_hex};
use permguard_host::spaces::rules::{Meanwhile, Told, Written};

use super::super::producer::Spans;
use super::store::{RESERVE_FILE, TENANTS, reserves, view_at};
use super::{BATCHES, ConsumerState, SIGNERS, STATE, STATEMENTS};

/// The streams a space receives, in files.
pub const RECEIVED: Meanwhile = Meanwhile {
    below: "streams/",
    told,
};

/// Whether `bytes` are a later state of the view `name` of the run `run`.
pub fn refreshed(run: &str, name: &str, bytes: &[u8]) -> bool {
    let Some(run) = read_hex(run) else {
        return false;
    };
    match name {
        STATE => ConsumerState::decode(bytes).is_ok(),
        SIGNERS => {
            Spans::decode(bytes).is_ok_and(|spans| spans.runs.iter().all(|(of, _)| *of == run))
        }
        _ => false,
    }
}

/// Whether `name` is a batch's, `<first>-<last>.jws`, here as in a producer's spool.
pub(in crate::engine) fn names_a_batch(name: &str) -> bool {
    name.strip_suffix(".jws")
        .and_then(|range| range.split_once('-'))
        .and_then(|(first, last)| Some((first.parse::<u64>().ok()?, last.parse().ok()?)))
        .is_some_and(|(first, last)| {
            0 < first && first <= last && name == format!("{first}-{last}.jws")
        })
}

/// Whether `name` is one this consumer gives a file of `shelf`.
fn shelved(shelf: &str, name: &str) -> bool {
    match shelf {
        BATCHES => names_a_batch(name),
        STATEMENTS => name.strip_suffix(".cbor").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        }),
        _ => false,
    }
}

fn told(written: &Written<'_>) -> Option<Told> {
    let parts: Vec<&str> = written.path.split('/').collect();
    let [_, _, "consumer", TENANTS, _, _, producer, rest @ ..] = parts.as_slice() else {
        return None;
    };
    HostId::parse_hex(producer)?;
    match rest {
        // The room a deletion's writes take, kept beside a producer's first run: it says nothing.
        [RESERVE_FILE] => reserves(written.at).then_some(Told::Started),
        [run, name] => {
            let bytes = view_at(written.at)?;
            refreshed(run, name, &bytes).then_some(Told::Refreshed)
        }
        [run, shelf, name] => {
            (read_hex(run).is_some() && shelved(shelf, name)).then_some(Told::Started)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::encoding::hex;
    use permguard_host_core::storage::write::replace_view;
    use permguard_host_core::storage::{Dir, format};

    use super::super::{FORKED, START};
    use super::*;
    use crate::engine::anchor::ANCHOR;
    use crate::engine::producer::{Span, canonical_jwk};

    /// D-056 (SEC-042): what a consumer writes while a backup is taken, told by name and by what it
    /// reads as; what says where a run starts, what was deleted of it or that it forked is not.
    #[test]
    fn sec_042_what_a_stream_receives_while_a_backup_is_taken_is_told() {
        let root = std::env::temp_dir().join(format!(
            "permguard-stream-meanwhile-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let (run, other) = (hex(&[1; 16]), hex(&[2; 16]));
        let producer = format!(
            "decisions/1/consumer/tenants/platform/{}/{}",
            hex(&[3; 32]),
            HostId::from_bytes([4; 16]).hex()
        );
        let keep = |path: &str, bytes: &[u8]| {
            let at = root.join(path);
            let parent = at.parent().expect("a parent");
            std::fs::create_dir_all(parent).expect("dirs");
            let dir = Dir::open(parent).expect("opens");
            let name = at
                .file_name()
                .and_then(|name| name.to_str())
                .expect("UTF-8");
            replace_view(&dir, name, format::VIEW, bytes).expect("written");
        };
        let told = |path: &str| {
            super::told(&Written {
                path,
                at: &root.join(path),
                since: 1,
            })
        };
        let state = ConsumerState {
            acked: 3,
            oldest_retained: 1,
            opened: Some(1),
        }
        .encode()
        .expect("encodes");
        let signers = |runs: Vec<[u8; 16]>| {
            Spans {
                runs: runs.into_iter().map(|run| (run, vec![span()])).collect(),
            }
            .encode()
            .expect("encodes")
        };

        let view = |name: &str| format!("{producer}/{run}/{name}");
        keep(&view(STATE), &state);
        keep(&view(SIGNERS), &signers(vec![[1; 16]]));
        assert_eq!(told(&view(STATE)), Some(Told::Refreshed));
        assert_eq!(told(&view(SIGNERS)), Some(Told::Refreshed));
        for (what, path, bytes) in [
            ("a state that does not decode", view(STATE), b"no".to_vec()),
            ("signers that do not", view(SIGNERS), b"no".to_vec()),
            (
                "another run's",
                view(SIGNERS),
                signers(vec![[1; 16], [2; 16]]),
            ),
            ("a start", view(START), state.clone()),
            ("an anchor", view(ANCHOR), state.clone()),
            ("a fork", format!("{producer}/{FORKED}"), state.clone()),
            ("no run", format!("{producer}/a-run/{STATE}"), state.clone()),
            (
                "a producer's own spool",
                format!("decisions/1/producer/{}/{other}/{STATE}", hex(&[3; 32])),
                state.clone(),
            ),
        ] {
            keep(&path, &bytes);
            assert_eq!(told(&path), None, "{what}");
        }
        // A view written in no frame: its checksum is what says it is whole.
        std::fs::write(root.join(view(STATE)), &state).expect("written");
        assert_eq!(told(&view(STATE)), None);

        let digest = hex(&[5; 32]);
        for (shelf, name, started) in [
            (BATCHES, "4-6.jws".to_owned(), true),
            (BATCHES, "6-4.jws".to_owned(), false),
            (BATCHES, "0-4.jws".to_owned(), false),
            (BATCHES, "04-6.jws".to_owned(), false),
            (BATCHES, "4-6.txt".to_owned(), false),
            (STATEMENTS, format!("{digest}.cbor"), true),
            (STATEMENTS, format!("{}.cbor", &digest[2..]), false),
            ("shelf", "4-6.jws".to_owned(), false),
        ] {
            assert_eq!(
                told(&view(&format!("{shelf}/{name}"))),
                started.then_some(Told::Started),
                "{shelf}/{name}"
            );
        }
        let reserve = format!("{producer}/{RESERVE_FILE}");
        std::fs::write(root.join(&reserve), vec![0; 64 * 1024]).expect("written");
        assert_eq!(told(&reserve), Some(Told::Started));
        std::fs::write(root.join(&reserve), b"something").expect("written");
        assert_eq!(told(&reserve), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A span of a key of its own.
    fn span() -> Span {
        let jwk = permguard_core::keys::Jwk::okp("k1", "Ed25519", "EdDSA", "A".repeat(43));
        Span {
            from_seq: 1,
            kid: "k1".to_owned(),
            jwk: canonical_jwk(&jwk).expect("canonical"),
        }
    }
}
