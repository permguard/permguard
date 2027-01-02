// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`MemberStore`]: what every backend of the contract does the same
//! way (`1-architecture/8` Store contracts).
//!
//! [`run`] takes how a backend makes one empty store and runs every case on a store of its own.
//! A case panics with what it expected, as a test does. The suite's records are plain bytes: the
//! store keeps what it is given and trusts none of it, and what an entry or a document must be
//! is [`Store`](super::Store)'s, proven by its own tests on a store that passes this suite. A
//! backend proves what only it can, that what it keeps survives its own restart and what it
//! cuts of an entry half written, in its own tests.
//!
//! | Case                              | Rule of the contract                                     |
//! | --------------------------------- | -------------------------------------------------------- |
//! | `nothing_is_kept`                 | no entry, no document, nothing listed                    |
//! | `entries_are_added_in_sequence`   | oldest first; one out of sequence is refused             |
//! | `views_are_kept`                  | a summary and a manifest are written                     |
//! | `a_document_is_kept_whole`        | read as it was kept, replaced whole, each kind apart     |
//! | `a_document_is_changed_in_place`  | given as it stands; what the change answers is kept      |
//! | `a_document_is_removed`           | and none is kept after it                                |
//! | `documents_are_listed`            | of one kind and one task or membership, by name          |
//! | `entries_together_add_one`        | of the transitions that read one store, one is added     |
//! | `changes_together_lose_none`      | each is given what the one before it kept                |
//!
//! [`apart`] takes how a backend makes the side of a space, by its plane id, two spaces of one Host
//! on one backend: each keeps its own side, and none reads, lists or changes the other's
//! (`req1-iam-community.md` Host Space Capabilities, Membership sides; SEC-018, SEC-042).

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use permguard_core::identifier::HostId;
use permguard_objects::cbor::{self, Value};

use super::MembershipError;
use super::store::{Doc, Listing, MemberStore};

const M: [u8; 16] = [0x0a; 16];
const OTHER: HostId = HostId::from_bytes([0x0b; 16]);
const OTHER_M: [u8; 16] = [0x0b; 16];
const TASK: &str = "decisions.ship";

fn item(n: i64) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::Int(n),
        Value::Text("entry".to_owned()),
    ]))
    .expect("an item encodes")
}

fn entries<S: MemberStore + ?Sized>(store: &S) -> Vec<Vec<u8>> {
    store
        .entries()
        .expect("the entries read")
        .iter()
        .map(|value| cbor::encode(value).expect("encodes"))
        .collect()
}

fn held<S: MemberStore + ?Sized>(store: &S, doc: &Doc<'_>) -> Option<Vec<u8>> {
    store.doc(doc).expect("the document reads")
}

/// One document of every kind, of the membership `membership`.
fn every_kind(membership: &[u8; 16]) -> Vec<Doc<'_>> {
    vec![
        Doc::Lease {
            membership,
            task: TASK,
        },
        Doc::Progress {
            membership,
            task: TASK,
        },
        Doc::Session {
            membership,
            task: TASK,
        },
        Doc::ZoneReceipt {
            membership,
            task: TASK,
            resource: "plane/control/tenant/platform/profile/native/zone/z1",
        },
        Doc::ReplaySlot {
            membership,
            task: TASK,
            slot: 7,
        },
        Doc::Verification { membership },
        Doc::VerificationResult {
            operation: membership,
        },
    ]
}

/// Runs every case, each on a store `make` has just made empty.
pub fn run<S: MemberStore + ?Sized>(make: &dyn Fn() -> Arc<S>) {
    nothing_is_kept(&*make());
    entries_are_added_in_sequence(&*make());
    views_are_kept(&*make());
    a_document_is_kept_whole(&*make());
    a_document_is_changed_in_place(&*make());
    a_document_is_removed(&*make());
    documents_are_listed(&*make());
    entries_together_add_one(&*make());
    changes_together_lose_none(&*make());
}

/// How a backend runs one operation of the membership domain, each store call `work` makes inside
/// it.
pub type Operate<'a> = &'a dyn Fn(&mut dyn FnMut(&crate::operations::mutation::Applying<'_>));

/// A coordinator's record of a Host the Authority Plane revoked survives its restart on every
/// backend (`req1-iam-community.md` Revocation, Host compromised; SEC-003, SEC-042): `open` opens
/// the side's store as a start does, over what the backend keeps, and `operate` runs one operation
/// of the membership domain. Recorded once, the Host is revoked in the side opened again, before
/// any reading of the revocations, and recording it again adds nothing.
pub fn revoked_hosts_survive_a_restart(
    open: &dyn Fn() -> Arc<dyn MemberStore>,
    operate: Operate<'_>,
) {
    const REVOKED: HostId = HostId::from_bytes([0x0c; 16]);
    let side = super::Store::open_in(
        open(),
        Arc::new(crate::membership::contracts::testing::known()),
        None,
    )
    .expect("the side opens");
    assert!(!side.host_revoked(&REVOKED));
    let mut recorded = Vec::new();
    operate(&mut |applying| {
        recorded.push(
            side.record_revoked_host(applying, &REVOKED, 1_797_000_000)
                .expect("recorded"),
        );
    });
    assert_eq!(recorded.last(), Some(&true));
    let restarted = super::Store::open_in(
        open(),
        Arc::new(crate::membership::contracts::testing::known()),
        None,
    )
    .expect("the side opens again");
    assert!(
        restarted.host_revoked(&REVOKED),
        "revoked from what the backend keeps, before any reading"
    );
    assert!(!restarted.host_revoked(&OTHER));
    let mut again = Vec::new();
    operate(&mut |applying| {
        again.push(
            restarted
                .record_revoked_host(applying, &REVOKED, 1_797_000_001)
                .expect("read"),
        );
    });
    assert_eq!(again.last(), Some(&false), "recorded once");
}

/// Two spaces of one Host on one backend, `side` making each's store by its plane id: what one
/// keeps, the other neither holds, lists nor changes, its entries counted from its own first.
pub fn apart<S: MemberStore + ?Sized>(side: &dyn Fn(permguard_host_core::ids::PlaneId) -> Arc<S>) {
    let billing = side(permguard_host_core::ids::PlaneId::from_bytes([0xb1; 16]));
    let payments = side(permguard_host_core::ids::PlaneId::from_bytes([0xb2; 16]));
    billing
        .append(1, &item(1))
        .expect("added to billing's side");
    assert_eq!(entries(&*billing), vec![item(1)]);
    assert!(
        entries(&*payments).is_empty(),
        "payments' side holds billing's entry"
    );
    // Each side's sequence is its own: payments' first entry is its 1.
    payments
        .append(1, &item(2))
        .expect("added to payments' side");
    assert_eq!(entries(&*billing), vec![item(1)]);
    assert_eq!(entries(&*payments), vec![item(2)]);
    let lease = Doc::Lease {
        membership: &M,
        task: TASK,
    };
    billing.keep(&lease, b"billing's lease").expect("kept");
    assert_eq!(held(&*payments, &lease), None);
    assert!(!payments.remove(&lease).expect("removes"));
    assert_eq!(
        held(&*billing, &lease).as_deref(),
        Some(&b"billing's lease"[..])
    );
    let slot = Doc::ReplaySlot {
        membership: &M,
        task: TASK,
        slot: 1,
    };
    billing.keep(&slot, b"answered").expect("kept");
    assert!(
        payments
            .list(&Listing::ReplaySlots {
                membership: &M,
                task: TASK,
            })
            .expect("lists")
            .is_empty()
    );
}

fn nothing_is_kept<S: MemberStore + ?Sized>(store: &S) {
    assert!(entries(store).is_empty());
    for doc in every_kind(&M) {
        assert_eq!(held(store, &doc), None, "{doc:?}");
        assert!(!store.remove(&doc).expect("removes"), "{doc:?}");
    }
    for listing in [
        Listing::ZoneReceipts {
            membership: &M,
            task: TASK,
        },
        Listing::ReplaySlots {
            membership: &M,
            task: TASK,
        },
    ] {
        assert!(
            store.list(&listing).expect("lists").is_empty(),
            "{listing:?}"
        );
    }
}

fn entries_are_added_in_sequence<S: MemberStore + ?Sized>(store: &S) {
    for n in 1..=4 {
        store.append(n as u64, &item(n)).expect("added");
    }
    assert_eq!(entries(store), vec![item(1), item(2), item(3), item(4)]);
    for seq in [4, 6, 0, 1] {
        assert!(
            matches!(
                store.append(seq, &item(99)),
                Err(MembershipError::Conflict { current: 4, .. })
            ),
            "the entry {seq} does not follow the fourth"
        );
    }
    assert_eq!(entries(store).len(), 4, "a refusal adds nothing");
    store.append(5, &item(5)).expect("the next one");
    assert_eq!(entries(store).len(), 5);
}

fn views_are_kept<S: MemberStore + ?Sized>(store: &S) {
    store.replace_summary(b"at entry 1").expect("written");
    store
        .replace_summary(b"at entry 2, longer")
        .expect("replaced");
    store
        .keep_manifest(&M, 1, "aa11", b"the manifest of epoch 1")
        .expect("kept");
    store
        .keep_manifest(&M, 2, "bb22", b"the manifest of epoch 2")
        .expect("its successor");
    store
        .keep_manifest(&M, 2, "bb22", b"the manifest of epoch 2")
        .expect("the same again");
    // A view is no document and no entry.
    assert!(entries(store).is_empty());
    for doc in every_kind(&M) {
        assert_eq!(held(store, &doc), None, "{doc:?}");
    }
}

fn a_document_is_kept_whole<S: MemberStore + ?Sized>(store: &S) {
    // Every kind beside every other, of two memberships: each reads what it was kept as.
    let kinds = every_kind(&M);
    for (n, doc) in kinds.iter().enumerate() {
        store
            .keep(doc, format!("{n} of the first").as_bytes())
            .expect("kept");
    }
    for (n, doc) in every_kind(&OTHER_M).iter().enumerate() {
        store
            .keep(doc, format!("{n} of the other").as_bytes())
            .expect("kept");
    }
    for (n, doc) in kinds.iter().enumerate() {
        assert_eq!(
            held(store, doc),
            Some(format!("{n} of the first").into_bytes()),
            "{doc:?}"
        );
    }
    // Replaced whole, by a shorter one and by a longer one.
    let doc = Doc::Progress {
        membership: &M,
        task: TASK,
    };
    store.keep(&doc, b"x").expect("replaced");
    assert_eq!(held(store, &doc).as_deref(), Some(&b"x"[..]));
    store.keep(&doc, &[7; 4096]).expect("replaced");
    assert_eq!(held(store, &doc), Some(vec![7; 4096]));
    // Another task's, another resource's and another slot's are other documents.
    assert_eq!(
        held(
            store,
            &Doc::Progress {
                membership: &M,
                task: "events.ship"
            }
        ),
        None
    );
    assert_eq!(
        held(
            store,
            &Doc::ZoneReceipt {
                membership: &M,
                task: TASK,
                resource: "plane/control/tenant/platform/profile/native/zone/z2"
            }
        ),
        None
    );
    assert_eq!(
        held(
            store,
            &Doc::ReplaySlot {
                membership: &M,
                task: TASK,
                slot: 8
            }
        ),
        None
    );
}

fn a_document_is_changed_in_place<S: MemberStore + ?Sized>(store: &S) {
    let doc = Doc::Session {
        membership: &M,
        task: TASK,
    };
    // Given none, and what it answers is kept.
    store
        .change(&doc, &mut |held| {
            assert_eq!(held, None);
            Ok(Some(b"epoch 1".to_vec()))
        })
        .expect("changed");
    assert_eq!(held(store, &doc).as_deref(), Some(&b"epoch 1"[..]));
    // Given what is kept; answering none leaves it.
    store
        .change(&doc, &mut |held| {
            assert_eq!(held, Some(&b"epoch 1"[..]));
            Ok(None)
        })
        .expect("left");
    assert_eq!(held(store, &doc).as_deref(), Some(&b"epoch 1"[..]));
    // An error of the change is answered, and nothing is kept.
    let refused = store.change(&doc, &mut |_| {
        Err(MembershipError::OutOfOrder(
            "not above the one held".to_owned(),
        ))
    });
    assert!(matches!(refused, Err(MembershipError::OutOfOrder(_))));
    assert_eq!(held(store, &doc).as_deref(), Some(&b"epoch 1"[..]));
    store
        .change(&doc, &mut |_| Ok(Some(b"epoch 2".to_vec())))
        .expect("changed");
    assert_eq!(held(store, &doc).as_deref(), Some(&b"epoch 2"[..]));
    // A change may keep and read other documents: a lease is kept with its task's progress.
    let progress = Doc::Progress {
        membership: &M,
        task: TASK,
    };
    let lease = Doc::Lease {
        membership: &M,
        task: TASK,
    };
    store
        .change(&progress, &mut |_| {
            assert_eq!(store.doc(&lease)?, None);
            store.keep(&lease, b"the lease")?;
            Ok(Some(b"one report".to_vec()))
        })
        .expect("changed");
    assert_eq!(held(store, &lease).as_deref(), Some(&b"the lease"[..]));
    assert_eq!(held(store, &progress).as_deref(), Some(&b"one report"[..]));
}

fn a_document_is_removed<S: MemberStore + ?Sized>(store: &S) {
    let asked = Doc::Verification { membership: &M };
    let stays = Doc::Verification {
        membership: &OTHER_M,
    };
    store.keep(&asked, b"asked").expect("kept");
    store.keep(&stays, b"asked too").expect("kept");
    assert!(store.remove(&asked).expect("removed"));
    assert!(!store.remove(&asked).expect("twice"), "none is kept");
    assert_eq!(held(store, &asked), None);
    assert_eq!(held(store, &stays).as_deref(), Some(&b"asked too"[..]));
    // Removed, it is a document never kept.
    store.keep(&asked, b"asked again").expect("kept");
    assert_eq!(held(store, &asked).as_deref(), Some(&b"asked again"[..]));
}

fn documents_are_listed<S: MemberStore + ?Sized>(store: &S) {
    let receipt = |membership, task, resource| Doc::ZoneReceipt {
        membership,
        task,
        resource,
    };
    store
        .keep(&receipt(&M, TASK, "zone/b"), b"b")
        .expect("kept");
    store
        .keep(&receipt(&M, TASK, "zone/a"), b"a")
        .expect("kept");
    store
        .keep(&receipt(&M, "events.ship", "zone/a"), b"another task's")
        .expect("kept");
    store
        .keep(&receipt(&OTHER_M, TASK, "zone/a"), b"another membership's")
        .expect("kept");
    // Beside the receipts, the other documents of the task are not receipts.
    store
        .keep(
            &Doc::Progress {
                membership: &M,
                task: TASK,
            },
            b"a report",
        )
        .expect("kept");
    let mut receipts: Vec<Vec<u8>> = store
        .list(&Listing::ZoneReceipts {
            membership: &M,
            task: TASK,
        })
        .expect("lists")
        .into_iter()
        .map(|listed| listed.bytes.expect("reads"))
        .collect();
    receipts.sort();
    assert_eq!(receipts, vec![b"a".to_vec(), b"b".to_vec()]);

    for slot in [3, 11] {
        store
            .keep(
                &Doc::ReplaySlot {
                    membership: &M,
                    task: TASK,
                    slot,
                },
                format!("answer {slot}").as_bytes(),
            )
            .expect("kept");
    }
    let mut slots: Vec<(String, Vec<u8>)> = store
        .list(&Listing::ReplaySlots {
            membership: &M,
            task: TASK,
        })
        .expect("lists")
        .into_iter()
        .map(|listed| (listed.name, listed.bytes.expect("reads")))
        .collect();
    slots.sort();
    assert_eq!(
        slots,
        vec![
            ("11".to_owned(), b"answer 11".to_vec()),
            ("3".to_owned(), b"answer 3".to_vec()),
        ],
        "each slot by its number"
    );
}

fn entries_together_add_one<S: MemberStore + ?Sized>(store: &S) {
    const THREADS: i64 = 8;
    const ROUNDS: u64 = 6;
    for seq in 1..=ROUNDS {
        let added = AtomicUsize::new(0);
        let together = Barrier::new(THREADS as usize);
        std::thread::scope(|scope| {
            for thread in 1..=THREADS {
                let (added, together) = (&added, &together);
                scope.spawn(move || {
                    together.wait();
                    match store.append(seq, &item(thread)) {
                        Ok(()) => {
                            added.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(MembershipError::Conflict { .. }) => {}
                        Err(other) => panic!("an entry answered {other}"),
                    }
                });
            }
        });
        assert_eq!(
            added.load(Ordering::Relaxed),
            1,
            "one transition adds the entry {seq}, the others learn the store moved"
        );
        assert_eq!(entries(store).len() as u64, seq);
    }
}

fn changes_together_lose_none<S: MemberStore + ?Sized>(store: &S) {
    const THREADS: u64 = 8;
    const EACH: u64 = 12;
    let doc = Doc::Progress {
        membership: &M,
        task: TASK,
    };
    let together = Barrier::new(THREADS as usize);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            let together = &together;
            scope.spawn(move || {
                together.wait();
                for _ in 0..EACH {
                    store
                        .change(&doc, &mut |held| {
                            let count = held.map_or(0, |bytes| {
                                u64::from_be_bytes(bytes.try_into().expect("eight bytes"))
                            });
                            Ok(Some((count + 1).to_be_bytes().to_vec()))
                        })
                        .expect("changed");
                }
            });
        }
    });
    assert_eq!(
        held(store, &doc),
        Some((THREADS * EACH).to_be_bytes().to_vec()),
        "every change was given what the one before it kept"
    );
}

/// What the verification of a snapshot answers of a membership side, on any backend.
#[derive(Debug, Default)]
pub struct Told {
    /// What differs from the manifest: none for a consistent snapshot.
    pub differences: Vec<String>,
    /// What was told as refreshed.
    pub refreshed: Vec<String>,
}

/// A document a Host keeps while its members are at work.
struct AtWork {
    kind: &'static str,
    doc: Doc<'static>,
    first: Vec<u8>,
    later: Vec<u8>,
    /// Bytes that do not read as this document: another task's record of the kind, where the record
    /// names one.
    foreign: Option<Vec<u8>>,
}

/// The task of the documents, as a manifest names one.
const GRANTED: &str = "decisions";
const ZONE: &str =
    "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-00000000000a";

/// One document of each kind a Host writes outside the mutation engine, of the membership
/// `membership`.
fn at_work(membership: &'static [u8; 16]) -> Vec<AtWork> {
    use super::record::{KeptProgress, LastSession, ReplayEntry, TaskProgress};
    use super::zone::{Receipt, Tuple};
    use permguard_core::identifier::ZoneId;

    let session = |at| {
        LastSession {
            at,
            member_boot_id: [1; 16],
        }
        .encode()
        .expect("encodes")
    };
    let progress = |task: &str, report_seq| {
        KeptProgress {
            report: TaskProgress {
                membership_id: *membership,
                task_id: task.to_owned(),
                manifest_epoch: 1,
                member_boot_id: [1; 16],
                report_seq,
                reported_at: 1,
                resources: Vec::new(),
            }
            .encode()
            .expect("encodes"),
            received_at: report_seq,
        }
        .encode()
        .expect("encodes")
    };
    let receipt = |resource: &str, confirmed_at| {
        let zone = ZoneId::parse("0198f2aa-0000-7000-8000-00000000000a").expect("a zone");
        Receipt {
            epoch: 1,
            confirmed_at,
            transcript_digest: [2; 32],
            tuples: vec![Tuple {
                purpose: crate::secrets::ZonePurpose::AuditPseudonym,
                zone,
                scope: zone.uuid(),
                version: 1,
            }],
            resource: resource.to_owned(),
        }
        .encode()
        .expect("encodes")
    };
    let slot = |seq, request: &str| {
        ReplayEntry {
            task_id: GRANTED.to_owned(),
            request_id: request.to_owned(),
            message_digest: [3; 32],
            answer: b"answered".to_vec(),
            seq,
        }
        .encode()
        .expect("encodes")
    };
    vec![
        AtWork {
            kind: "session",
            doc: Doc::Session {
                membership,
                task: GRANTED,
            },
            first: session(1),
            later: session(2),
            foreign: None,
        },
        AtWork {
            kind: "progress",
            doc: Doc::Progress {
                membership,
                task: GRANTED,
            },
            first: progress(GRANTED, 1),
            later: progress(GRANTED, 2),
            foreign: Some(progress("events", 2)),
        },
        AtWork {
            kind: "zone receipt",
            doc: Doc::ZoneReceipt {
                membership,
                task: GRANTED,
                resource: ZONE,
            },
            first: receipt(ZONE, 1),
            later: receipt(ZONE, 2),
            foreign: Some(receipt(
                "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-00000000000b",
                2,
            )),
        },
        AtWork {
            kind: "replay slot",
            doc: Doc::ReplaySlot {
                membership,
                task: GRANTED,
                slot: 7,
            },
            first: slot(7, "r-1"),
            later: slot(7 + super::replay::WINDOW, "r-2"),
            foreign: Some(slot(8, "r-2")),
        },
    ]
}

/// The documents of `membership` the barrier holds, or that wait for it to lower.
fn held_by_the_barrier(membership: &'static [u8; 16]) -> [(&'static str, Doc<'static>); 3] {
    [
        (
            "lease",
            Doc::Lease {
                membership,
                task: GRANTED,
            },
        ),
        ("verification", Doc::Verification { membership }),
        (
            "verification result",
            Doc::VerificationResult {
                operation: membership,
            },
        ),
    ]
}

/// The verification of a backup reads the same documents the same way on every backend (SEC-042;
/// `req-005-plane-isolation.md`, D-055): one a Host keeps while its members are at work, changed or new past the prepare, is told as
/// refreshed when it reads as that document, and is a difference when it does not or is missing. Any
/// other document, the memberships' entries and their views are differences.
///
/// `before` is the store as the backup finds it; `prepared` takes the backup and answers the store
/// its snapshot holds and how the snapshot verifies.
#[allow(clippy::type_complexity)]
pub fn a_backup_tells_what_members_at_work_wrote<'a>(
    before: &dyn MemberStore,
    prepared: impl FnOnce() -> (Arc<dyn MemberStore>, Box<dyn Fn() -> Told + 'a>),
) {
    let keep = |store: &dyn MemberStore, doc: &Doc<'_>, bytes: &[u8]| {
        store.keep(doc, bytes).expect("kept");
    };
    before.append(1, &item(1)).expect("added");
    before.replace_summary(b"a summary").expect("kept");
    for AtWork { doc, first, .. } in &at_work(&M) {
        keep(before, doc, first);
    }
    for (_, doc) in &held_by_the_barrier(&M) {
        keep(before, doc, &1_u64.to_be_bytes());
    }

    let (snapshot, verify) = prepared();
    let snapshot = &*snapshot;
    let idle = verify();
    assert!(idle.differences.is_empty(), "{idle:?}");
    // What one change alone is told as, the snapshot then as it was.
    let told = |what: &str, change: &dyn Fn(), back: &dyn Fn()| {
        change();
        let told = verify();
        back();
        let after = verify();
        assert!(after.differences.is_empty(), "{what}, undone: {after:?}");
        let refreshed: Vec<String> = told
            .refreshed
            .into_iter()
            .filter(|path| !idle.refreshed.contains(path))
            .collect();
        (told.differences, refreshed)
    };
    let refreshed = |what: &str, change: &dyn Fn(), back: &dyn Fn()| {
        let (differences, refreshed) = told(what, change, back);
        assert!(differences.is_empty(), "{what}: {differences:?}");
        assert_eq!(refreshed.len(), 1, "{what}: {refreshed:?}");
    };
    let differs = |what: &str, change: &dyn Fn(), back: &dyn Fn()| {
        let (differences, refreshed) = told(what, change, back);
        assert_eq!(differences.len(), 1, "{what}: {differences:?}");
        assert!(refreshed.is_empty(), "{what}: {refreshed:?}");
    };

    for AtWork {
        kind,
        doc,
        first,
        later,
        foreign,
    } in &at_work(&M)
    {
        let back = || keep(snapshot, doc, first);
        refreshed(
            &format!("a {kind} changed"),
            &|| keep(snapshot, doc, later),
            &back,
        );
        let unread = [Some(b"no record".to_vec()), foreign.clone()];
        for bytes in unread.iter().flatten() {
            differs(
                &format!("a {kind} that does not read as one"),
                &|| keep(snapshot, doc, bytes),
                &back,
            );
        }
        differs(
            &format!("a {kind} missing"),
            &|| assert!(snapshot.remove(doc).expect("removed")),
            &back,
        );
    }
    for AtWork {
        kind,
        doc,
        later,
        foreign,
        ..
    } in &at_work(&OTHER_M)
    {
        let gone = || assert!(snapshot.remove(doc).expect("removed"));
        refreshed(
            &format!("a new {kind}"),
            &|| keep(snapshot, doc, later),
            &gone,
        );
        let unread = [Some(b"no record".to_vec()), foreign.clone()];
        for bytes in unread.iter().flatten() {
            differs(
                &format!("a new {kind} that does not read as one"),
                &|| keep(snapshot, doc, bytes),
                &gone,
            );
        }
    }
    for (kind, doc) in &held_by_the_barrier(&M) {
        let back = || keep(snapshot, doc, &1_u64.to_be_bytes());
        differs(
            &format!("a {kind} changed"),
            &|| keep(snapshot, doc, &2_u64.to_be_bytes()),
            &back,
        );
        differs(
            &format!("a {kind} missing"),
            &|| assert!(snapshot.remove(doc).expect("removed")),
            &back,
        );
    }
    for (kind, doc) in &held_by_the_barrier(&OTHER_M) {
        differs(
            &format!("a new {kind}"),
            &|| keep(snapshot, doc, &2_u64.to_be_bytes()),
            &|| assert!(snapshot.remove(doc).expect("removed")),
        );
    }

    // The memberships themselves: their summary, a manifest and an entry, none of which is undone.
    differs(
        "the summary changed",
        &|| {
            snapshot.replace_summary(b"another summary").expect("kept");
        },
        &|| snapshot.replace_summary(b"a summary").expect("kept"),
    );
    snapshot
        .keep_manifest(&M, 2, "0b", b"a manifest")
        .expect("kept");
    let with_a_manifest = verify();
    assert!(!with_a_manifest.differences.is_empty(), "a new manifest");
    snapshot.append(2, &item(2)).expect("added");
    let with_an_entry = verify();
    assert_eq!(
        with_an_entry.differences.len(),
        with_a_manifest.differences.len() + 1,
        "an entry added: {with_an_entry:?}"
    );
    assert_eq!(with_an_entry.refreshed, idle.refreshed);
}
