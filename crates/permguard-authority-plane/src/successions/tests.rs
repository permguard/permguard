// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use permguard_core::platform::{AuthorityPlane, Predecessor, SharedPlane};

const PLANES: &str = "permguard://acme.com/global/eu-west-1/platform";
const T: u64 = 1_797_096_425;
const SKEW: u64 = 30;

fn id(path: &str) -> PermguardId {
    PermguardId::parse(&format!("{PLANES}/{path}")).expect("an identifier")
}

fn record(audit: &str, history: &[&str]) -> PlatformRecord {
    let shared = |active: &str, history: &[&str]| SharedPlane {
        identifier: id(active),
        peer: "https://peer.acme.internal:5445".to_owned(),
        url: "https://read.acme.com".to_owned(),
        history: history
            .iter()
            .map(|before| Predecessor {
                identifier: id(before),
                url: "https://old.acme.com".to_owned(),
            })
            .collect(),
    };
    PlatformRecord::new(
        PlatformRecord::VERSION,
        id("platform-plane"),
        permguard_core::platform::development_infrastructure(),
        AuthorityPlane {
            identifier: id("authority-plane"),
            url: "https://ap.acme.com:8443".to_owned(),
            issuer: "https://ap.acme.com:8443".to_owned(),
        },
        shared(audit, history),
        shared("inventory-plane/default", &[]),
        format!("sha256:{}", "0".repeat(64)),
    )
    .expect("a record")
}

fn detail(actions: &[&str]) -> AuthorizationDetail {
    AuthorizationDetail {
        actions: actions.iter().map(|action| (*action).to_owned()).collect(),
        selector: permguard_core::authz::Selector::parse("plane/audit/*").expect("a selector"),
    }
}

fn judge(
    held: &[Held],
    record: &PlatformRecord,
    now: u64,
    destination: &str,
    actions: &[&str],
) -> Result<(), String> {
    check(
        &Standing {
            held,
            record: Some(record),
            restored: None,
            now,
            max_clock_skew: SKEW,
        },
        &id(destination),
        &[detail(actions)],
    )
}

const WRITE: &[&str] = &["audit.ship", "members.join"];
const READ: &[&str] = &["audit.read"];

/// SEC-047, the succession row and the cutover barrier at the Authority Plane
/// (`req1-iam-community.md` Changing the Audit Plane, step 4): the first record read names the
/// active Planes, with no barrier; a succession records one row from the Plane the state holds,
/// T; no write token toward the old one from T, none toward the new one before the barrier;
/// reads toward the old one stay; another Audit Plane gets none.
#[test]
fn sec_047_one_audit_plane_accepts_writes_through_the_cutover_barrier() {
    let first = record("audit-plane/default", &[]);
    let mut held = plan(&[], &first, T - 3600).expect("the first rows");
    assert_eq!(held.len(), 2, "one for each kind");
    assert!(plan(&held, &first, T).expect("nothing new").is_empty());
    judge(&held, &first, T, "audit-plane/default", WRITE).expect("the first one: no barrier");
    assert!(judge(&held, &first, T, "audit-plane/2027", WRITE).is_err());

    let second = record("audit-plane/2027", &["audit-plane/default"]);
    let rows = plan(&held, &second, T).expect("a succession");
    assert_eq!(
        rows,
        [Held::Succession(Box::new(Succession {
            kind: "audit-plane".to_owned(),
            from: Some(id("audit-plane/default")),
            to: id("audit-plane/2027"),
            at: T,
        }))]
    );
    held.extend(rows);
    let barrier = barrier(T, SKEW);
    assert_eq!(barrier, T + 600 + 60 + SKEW);
    // No write token toward the old one from T, whatever record a replica holds.
    for record in [&first, &second] {
        let refused =
            judge(&held, record, T, "audit-plane/default", WRITE).expect_err("old, from T");
        assert!(
            refused.contains("read only")
                || refused.contains("not the")
                || refused.contains("does not list"),
            "{refused}"
        );
    }
    judge(&held, &second, T, "audit-plane/default", READ).expect("reads toward the old one stay");
    // None toward the new one before the barrier; from it, the new one alone.
    let refused =
        judge(&held, &second, barrier - 1, "audit-plane/2027", WRITE).expect_err("before");
    assert!(refused.contains("cutover barrier"), "{refused}");
    judge(&held, &second, barrier - 1, "audit-plane/2027", READ).expect("reads at once");
    judge(&held, &second, barrier, "audit-plane/2027", WRITE).expect("past the barrier");
    assert!(judge(&held, &second, barrier, "audit-plane/2028", READ).is_err());
}

/// An Authority Plane that reads a document two successions on records one row from the Plane its
/// state holds; one whose history does not list it records nothing.
#[test]
fn sec_047_a_document_several_successions_on_records_one_row() {
    let held = plan(&[], &record("audit-plane/default", &[]), T - 3600).expect("the first rows");
    let two = record(
        "audit-plane/2028",
        &["audit-plane/2027", "audit-plane/default"],
    );
    let rows = plan(&held, &two, T).expect("one row");
    assert_eq!(
        rows,
        [Held::Succession(Box::new(Succession {
            kind: "audit-plane".to_owned(),
            from: Some(id("audit-plane/default")),
            to: id("audit-plane/2028"),
            at: T,
        }))]
    );
    let mut after = held.clone();
    after.extend(rows);
    // The Plane between, which the state never held active, gets no write token ever.
    assert!(judge(&after, &two, T + 7200, "audit-plane/2027", WRITE).is_err());
    judge(&after, &two, T + 7200, "audit-plane/2027", READ).expect("read only");

    let next = record(
        "audit-plane/2029",
        &[
            "audit-plane/2028",
            "audit-plane/2027",
            "audit-plane/default",
        ],
    );
    let mut moved = after.clone();
    moved.extend(plan(&after, &next, T + 10).expect("the next succession"));
    let elsewhere = record("audit-plane/2030", &["audit-plane/default"]);
    let refused = plan(&moved, &elsewhere, T + 20).expect_err("no succession of this state");
    assert!(refused.contains("does not list"), "{refused}");
}

/// A first record and its succession followed within one second: the active Plane is the one the
/// succession leads to, whichever name sorts first.
#[test]
fn a_succession_in_the_second_of_the_first_record_is_the_active_one() {
    for (first, next) in [
        ("audit-plane/default", "audit-plane/2027"),
        ("audit-plane/2027", "audit-plane/default"),
    ] {
        let mut held = plan(&[], &record(first, &[]), T).expect("the first rows");
        let succession = record(next, &[first]);
        held.extend(plan(&held, &succession, T).expect("the succession"));
        held.sort_by_key(Item::key);
        let (active, before, _) = active(&held, Kind::AuditPlane).expect("an active Plane");
        assert_eq!(*active, id(next), "{first} then {next}");
        assert_eq!(before, Some(&id(first)));
    }
}

/// D-367: a record whose `history` does not list the active Plane the state holds is no succession
/// of it: the state records nothing and keeps its active Plane, and no write token toward that
/// kind is issued, toward the active Plane, the named one or any other, while reads toward the
/// active one stay and the other kind is untouched; a record that declares the succession again
/// gives the write tokens back.
#[test]
fn sec_047_a_record_that_is_no_succession_stops_write_tokens_toward_its_kind() {
    let first = record("audit-plane/default", &[]);
    let mut held = plan(&[], &first, T - 3600).expect("the first rows");
    held.extend(
        plan(
            &held,
            &record("audit-plane/2027", &["audit-plane/default"]),
            T,
        )
        .expect("a row"),
    );
    let past = barrier(T, SKEW) + 1;
    let elsewhere = record("audit-plane/2030", &["audit-plane/default"]);
    assert!(plan(&held, &elsewhere, past).is_err(), "nothing recorded");
    for destination in [
        "audit-plane/2027",
        "audit-plane/2030",
        "audit-plane/default",
    ] {
        let refused =
            judge(&held, &elsewhere, past, destination, WRITE).expect_err("no write token");
        assert!(
            refused.contains("does not list") || refused.contains("not the"),
            "{destination}: {refused}"
        );
    }
    judge(&held, &elsewhere, past, "audit-plane/2027", READ).expect("reads toward the active one");
    judge(&held, &elsewhere, past, "inventory-plane/default", WRITE)
        .expect("the other kind is untouched");
    let declared = record("audit-plane/2027", &["audit-plane/default"]);
    judge(&held, &declared, past, "audit-plane/2027", WRITE).expect("the succession declared");
}

/// A restored Authority Plane issues no token toward an Audit or Inventory Plane until it has read
/// the document again: a read recorded for an earlier restore does not count.
#[test]
fn sec_047_a_restored_authority_plane_waits_for_the_document() {
    let first = record("audit-plane/default", &[]);
    let mut held = plan(&[], &first, T - 3600).expect("the first rows");
    let judged = |held: &[Held], restored: Option<u64>| {
        check(
            &Standing {
                held,
                record: Some(&first),
                restored,
                now: T,
                max_clock_skew: SKEW,
            },
            &id("audit-plane/default"),
            &[detail(READ)],
        )
    };
    judged(&held, None).expect("never restored");
    held.push(Held::Read {
        generation: 3,
        digest: first.digest().to_owned(),
        at: T,
    });
    assert!(judged(&held, Some(4)).is_err(), "restored again since");
    judged(&held, Some(3)).expect("read after the restore");
    let control = check(
        &Standing {
            held: &[],
            record: None,
            restored: Some(9),
            now: T,
            max_clock_skew: SKEW,
        },
        &id("control-plane/billing"),
        &[detail(WRITE)],
    );
    assert!(control.is_ok(), "no other kind is gated");
}

#[test]
fn a_row_reads_back_as_it_was_written() {
    let held = plan(
        &[],
        &record("audit-plane/2027", &["audit-plane/default"]),
        T,
    )
    .expect("rows");
    for row in held {
        let text = serde_json::to_string(&row).expect("encoded");
        assert_eq!(serde_json::from_str::<Held>(&text).expect("decoded"), row);
    }
}
