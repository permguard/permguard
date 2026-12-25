// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`HeldStore`]: what every backend of the contract does the same way
//! (`1-architecture/8` Store contracts).
//!
//! [`run`] takes how a backend makes one empty store and runs every case on a store of its own.
//! A case panics with what it expected, as a test does. The suite's tokens are plain text: the
//! store keeps what it is given and trusts none of it, and `verify` here reads the name a token
//! was written with. A backend proves what only it can, that what it keeps survives its own
//! restart, in its own tests.
//!
//! | Case                              | Rule of the contract                                    |
//! | --------------------------------- | ------------------------------------------------------- |
//! | `nothing_is_kept`                 | no key set, no list                                     |
//! | `a_key_set_replaces_the_one_kept` | the last one kept is the one read                       |
//! | `key_sets_never_go_back`          | no keep goes back from the key sets or Identity Sources kept |
//! | `another_identity_only_by_trust`  | key sets of another Host identity are never kept; a trusted identity drops the sets of the one before |
//! | `key_sets_together_keep_the_last` | key sets that arrive late never replace later ones      |
//! | `a_list_is_kept_and_restored`     | every list kept is restored once, as it was given       |
//! | `an_older_list_is_not_kept`       | a list not newer than the one kept changes nothing      |
//! | `what_does_not_verify_is_dropped` | a restore keeps only what `verify` names as it is kept  |
//! | `a_list_is_dropped`               | and a newer or an older one is kept after it            |
//! | `lists_together_keep_the_newest`  | a list that arrives late never replaces a newer one     |

#![allow(clippy::expect_used)]

use std::sync::{Arc, Barrier};

use super::{HeldStore, KeptIdentitySources, KeptKeys, KeptSet, KeptSets, Named};

const ISSUER: &str = "https://authority.example";
const OTHER: &str = "https://other.example";

fn named(issuer: &str, list: &str, iat: u64) -> Named {
    Named {
        issuer: issuer.to_owned(),
        uri: format!("{issuer}/authority/v1/status-lists/{list}"),
        iat,
    }
}

/// The token the suite keeps for `named`: its name, in text.
fn token(named: &Named) -> String {
    format!("{}|{}|{}", named.issuer, named.uri, named.iat)
}

/// What a token of the suite names.
fn verify(token: &str) -> Option<Named> {
    let mut parts = token.split('|');
    Some(Named {
        issuer: parts.next()?.to_owned(),
        uri: parts.next()?.to_owned(),
        iat: parts.next()?.parse().ok()?,
    })
}

fn keep<S: HeldStore + ?Sized>(store: &S, named: &Named) -> bool {
    store.keep_list(named, &token(named)).expect("answered")
}

/// The lists the store holds, as a restore reads them, in order.
fn restored<S: HeldStore + ?Sized>(store: &S) -> Vec<Named> {
    let mut lists: Vec<Named> = store
        .restore(&verify)
        .expect("restored")
        .iter()
        .map(|token| verify(token).expect("a token of the suite"))
        .collect();
    lists.sort_by(|a, b| (&a.issuer, &a.uri).cmp(&(&b.issuer, &b.uri)));
    lists
}

/// Runs every case, each on a store `make` has just made empty.
pub fn run<S: HeldStore + ?Sized>(make: &dyn Fn() -> Arc<S>) {
    nothing_is_kept(&*make());
    a_key_set_replaces_the_one_kept(&*make());
    key_sets_never_go_back(&*make());
    another_identity_only_by_trust(&*make());
    key_sets_together_keep_the_last(&*make());
    a_list_is_kept_and_restored(&*make());
    an_older_list_is_not_kept(&*make());
    what_does_not_verify_is_dropped(&*make());
    a_list_is_dropped(&*make());
    lists_together_keep_the_newest(&*make());
}

fn nothing_is_kept<S: HeldStore + ?Sized>(store: &S) {
    assert_eq!(store.keys().expect("reads"), None);
    assert!(restored(store).is_empty());
    store
        .drop_list(ISSUER, "a list never kept")
        .expect("nothing to drop is no error");
}

/// Key sets of `issuer` bound to `identity`, each set at `epoch` with the digest `digest`, the
/// Identity Sources at `(revision, issued_at)` when given.
fn sets(
    issuer: &str,
    identity: &str,
    epochs: (u64, u64),
    digest: &str,
    identity_sources: Option<(u64, u64, &str)>,
) -> KeptKeys {
    KeptKeys {
        issuer: issuer.to_owned(),
        identity: identity.to_owned(),
        sets: Some(KeptSets {
            tokens: KeptSet {
                epoch: epochs.0,
                digest: digest.to_owned(),
            },
            trust: KeptSet {
                epoch: epochs.1,
                digest: digest.to_owned(),
            },
            keys: serde_json::json!({"keys": [{"kid": format!("k{}", epochs.0), "kty": "OKP"}]}),
            identity_sources: identity_sources.map(|(revision, issued_at, digest)| {
                KeptIdentitySources {
                    revision,
                    issued_at,
                    digest: digest.to_owned(),
                    token: format!("{revision}|{issued_at}"),
                }
            }),
        }),
    }
}

fn a_key_set_replaces_the_one_kept<S: HeldStore + ?Sized>(store: &S) {
    let first = sets(ISSUER, "sha256:a", (1, 1), "d1", None);
    assert!(store.keep_keys(&first).expect("kept"));
    assert_eq!(store.keys().expect("reads"), Some(first));
    let second = sets(ISSUER, "sha256:a", (2, 2), "d2", Some((4, 100, "r4")));
    assert!(store.keep_keys(&second).expect("kept"));
    assert_eq!(store.keys().expect("reads"), Some(second));
    // Another issuer's, the same Host identity's: a new URL reaching the same installation.
    let moved = sets(OTHER, "sha256:a", (3, 3), "d3", Some((5, 200, "r5")));
    assert!(store.keep_keys(&moved).expect("kept"));
    assert_eq!(store.keys().expect("reads"), Some(moved));
}

fn another_identity_only_by_trust<S: HeldStore + ?Sized>(store: &S) {
    let held = sets(ISSUER, "sha256:a", (3, 3), "d", Some((7, 100, "r7")));
    assert!(store.keep_keys(&held).expect("kept"));
    // Another installation's sets, whatever their epochs, are never kept over the one trusted.
    let other = sets(ISSUER, "sha256:b", (9, 9), "e", Some((9, 900, "r9")));
    assert!(!store.keep_keys(&other).expect("answered"));
    assert_eq!(store.keys().expect("reads"), Some(held.clone()));
    // An operator trusts it: the sets of the one before are dropped, and the new identity's are
    // kept from any epoch.
    assert!(store.trust_identity("sha256:b", OTHER).expect("trusted"));
    assert!(
        !store
            .trust_identity("sha256:b", OTHER)
            .expect("the same again")
    );
    let trusted = store.keys().expect("reads").expect("kept");
    assert_eq!(
        (
            trusted.identity.as_str(),
            trusted.issuer.as_str(),
            trusted.sets
        ),
        ("sha256:b", OTHER, None)
    );
    assert!(!store.keep_keys(&held).expect("answered"), "the one before");
    let first = sets(OTHER, "sha256:b", (1, 1), "f", None);
    assert!(store.keep_keys(&first).expect("kept"));
    assert_eq!(store.keys().expect("reads"), Some(first));
}

fn key_sets_never_go_back<S: HeldStore + ?Sized>(store: &S) {
    let held = sets(ISSUER, "sha256:a", (3, 2), "d", Some((7, 100, "r7")));
    assert!(store.keep_keys(&held).expect("kept"));
    for (offered, why) in [
        (
            sets(ISSUER, "sha256:a", (2, 2), "d", Some((7, 100, "r7"))),
            "a lower tokens epoch",
        ),
        (
            sets(ISSUER, "sha256:a", (3, 1), "d", Some((7, 100, "r7"))),
            "a lower trust epoch",
        ),
        (
            sets(ISSUER, "sha256:a", (3, 2), "x", Some((7, 100, "r7"))),
            "another set at an epoch",
        ),
        (
            sets(ISSUER, "sha256:a", (3, 2), "d", Some((6, 900, "r6"))),
            "a lower revision",
        ),
        (
            sets(ISSUER, "sha256:a", (3, 2), "d", Some((7, 99, "r7"))),
            "issued earlier",
        ),
        (
            sets(ISSUER, "sha256:a", (3, 2), "d", Some((7, 101, "x7"))),
            "another digest at it",
        ),
    ] {
        assert!(!store.keep_keys(&offered).expect("answered"), "{why}");
        assert_eq!(store.keys().expect("reads"), Some(held.clone()), "{why}");
    }
    // The same again, a refresh, a later epoch: kept.
    assert!(store.keep_keys(&held).expect("kept"));
    let refreshed = sets(ISSUER, "sha256:a", (3, 2), "d", Some((7, 160, "r7")));
    assert!(store.keep_keys(&refreshed).expect("kept"));
    let later = sets(ISSUER, "sha256:a", (4, 3), "e", Some((8, 170, "r8")));
    assert!(store.keep_keys(&later).expect("kept"));
    assert_eq!(store.keys().expect("reads"), Some(later));
}

fn key_sets_together_keep_the_last<S: HeldStore + ?Sized>(store: &S) {
    const THREADS: u64 = 8;
    let together = Barrier::new(THREADS as usize);
    std::thread::scope(|scope| {
        for epoch in 1..=THREADS {
            let together = &together;
            scope.spawn(move || {
                together.wait();
                store
                    .keep_keys(&sets(
                        ISSUER,
                        "sha256:a",
                        (epoch, epoch),
                        &format!("d{epoch}"),
                        None,
                    ))
                    .expect("answered");
            });
        }
    });
    assert_eq!(
        store
            .keys()
            .expect("reads")
            .and_then(|kept| kept.sets)
            .map(|sets| sets.tokens.epoch),
        Some(THREADS),
        "the last epoch is the one kept"
    );
}

fn a_list_is_kept_and_restored<S: HeldStore + ?Sized>(store: &S) {
    let first = named(ISSUER, "l1", 10);
    let second = named(ISSUER, "l2", 10);
    // The same list of another issuer is another list.
    let foreign = named(OTHER, "l1", 10);
    for list in [&first, &second, &foreign] {
        assert!(keep(store, list));
    }
    assert_eq!(
        restored(store),
        vec![first.clone(), second.clone(), foreign.clone()]
    );
    assert_eq!(
        restored(store),
        vec![first, second, foreign],
        "a restore reads, and keeps what it read"
    );
}

fn an_older_list_is_not_kept<S: HeldStore + ?Sized>(store: &S) {
    assert!(keep(store, &named(ISSUER, "l1", 10)));
    assert!(keep(store, &named(ISSUER, "l1", 20)), "a newer one");
    assert!(!keep(store, &named(ISSUER, "l1", 20)), "the same again");
    assert!(!keep(store, &named(ISSUER, "l1", 15)), "an older one");
    assert_eq!(restored(store), vec![named(ISSUER, "l1", 20)]);
    // What a restore read is what a later list is held against.
    assert!(!keep(store, &named(ISSUER, "l1", 19)));
    assert!(keep(store, &named(ISSUER, "l1", 21)));
    assert_eq!(restored(store), vec![named(ISSUER, "l1", 21)]);
}

fn what_does_not_verify_is_dropped<S: HeldStore + ?Sized>(store: &S) {
    let stays = named(ISSUER, "l1", 10);
    let expired = named(ISSUER, "l2", 10);
    let renamed = named(ISSUER, "l3", 10);
    for list in [&stays, &expired, &renamed] {
        assert!(keep(store, list));
    }
    // One no longer verifies; one verifies as another list than the one it is kept as.
    let tokens = store
        .restore(&|token| {
            let read = verify(token)?;
            if read.uri == expired.uri {
                None
            } else if read.uri == renamed.uri {
                Some(named(ISSUER, "l9", 10))
            } else {
                Some(read)
            }
        })
        .expect("restored");
    assert_eq!(tokens, vec![token(&stays)]);
    assert_eq!(restored(store), vec![stays], "what was dropped is gone");
    // A list dropped is held against nothing: the same one is kept again.
    assert!(keep(store, &expired));
}

fn a_list_is_dropped<S: HeldStore + ?Sized>(store: &S) {
    let dropped = named(ISSUER, "l1", 20);
    let stays = named(ISSUER, "l2", 20);
    assert!(keep(store, &dropped));
    assert!(keep(store, &stays));
    store.drop_list(ISSUER, &dropped.uri).expect("dropped");
    store.drop_list(ISSUER, &dropped.uri).expect("twice");
    assert_eq!(restored(store), vec![stays]);
    assert!(
        keep(store, &named(ISSUER, "l1", 5)),
        "nothing is kept of it: an older one is the only one"
    );
}

fn lists_together_keep_the_newest<S: HeldStore + ?Sized>(store: &S) {
    const THREADS: u64 = 8;
    const ROUNDS: u64 = 6;
    for round in 1..=ROUNDS {
        let list = format!("together-{round}");
        let together = Barrier::new(THREADS as usize);
        std::thread::scope(|scope| {
            for iat in 1..=THREADS {
                let (list, together) = (&list, &together);
                scope.spawn(move || {
                    together.wait();
                    keep(store, &named(ISSUER, list, iat));
                });
            }
        });
        assert!(
            restored(store).contains(&named(ISSUER, &list, THREADS)),
            "the newest list is the one kept"
        );
    }
}
