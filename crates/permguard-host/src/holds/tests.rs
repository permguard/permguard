// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use permguard_core::AuditEvent;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::HostId;

use super::files::{FileHolds, INDEX, VolumeTrail};
use super::*;
use crate::operations::mutation::{Mutations, Projection};
use crate::time::{ManualClock, ManualMonotonic, TimeGuard};
use permguard_host_core::storage::volume::Volume;

const NOW: u64 = 1_800_000_000;
const ZONE: &str = "01a00000-0000-7000-8000-00000000000a";
const LEDGER: &str = "01a00000-0000-7000-8000-00000000000b";
const OTHER: &str = "01a00000-0000-7000-8000-00000000000c";

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-holds-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// One projected record: action, phase, target, and the whole event.
type Projected = (String, &'static str, Option<String>, String);

/// Every record the transaction projects.
#[derive(Default)]
struct Trail(Mutex<Vec<Projected>>);

impl Projection for Trail {
    fn registry(&self) -> &[crate::audit::ActionSchema] {
        crate::audit::REGISTRY
    }

    fn project(&self, event: &AuditEvent<'_>) -> Result<(), String> {
        let (_, phase) = event.operation().expect("every record names its operation");
        self.0.lock().expect("lock").push((
            event.action().to_owned(),
            phase.as_str(),
            event.target().map(str::to_owned),
            format!("{event:?}"),
        ));
        Ok(())
    }
}

fn open(tag: &str) -> (Volume, FileHolds, Mutations, Arc<Trail>) {
    let volume =
        Volume::claim(&scratch(tag), AssuranceProfile::Development).expect("a test volume");
    let store = FileHolds::open(&volume).expect("the holds open");
    let trail = Arc::new(Trail::default());
    let time = Arc::new(TimeGuard::new(
        Arc::new(ManualClock::at(NOW as i64)),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    let mutations = Mutations::open(&volume, Arc::clone(&trail) as Arc<dyn Projection>, time)
        .expect("the journal opens");
    (volume, store, mutations, trail)
}

fn zone_id(text: &str) -> ZoneId {
    ZoneId::parse(text).expect("a zone's id")
}

fn ledger_id(text: &str) -> LedgerId {
    LedgerId::parse(text).expect("a ledger's id")
}

fn ledger() -> String {
    format!("plane/control/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}")
}

fn new_hold(resource: String, deadline: Deadline) -> NewHold {
    NewHold {
        resource,
        owner: "legal@acme".to_owned(),
        reason: "litigation 2026-17".to_owned(),
        deadline,
    }
}

/// WP-7.3c, owner decisions of 2026-10-21: a hold is a file of its own under `host/holds/`,
/// listed and read back by its id, and its release removes it.
#[test]
fn a_hold_is_written_listed_and_released() {
    let (volume, store, mutations, _) = open("lifecycle");
    let added = add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold(ledger(), Deadline::Review(NOW + 86_400)),
        NOW,
    )
    .expect("added");
    assert!(Uuid::parse(&added.id).is_some());
    assert_eq!(
        (added.review_at, added.expires_at),
        (Some(NOW + 86_400), None)
    );
    assert!(
        volume
            .host()
            .path()
            .join(DIRECTORY)
            .join(format!("{}.json", added.id))
            .is_file()
    );
    assert_eq!(store.list().expect("lists"), vec![added.clone()]);
    assert_eq!(store.get(&added.id).expect("reads"), Some(added.clone()));
    assert!(
        store
            .keeps(zone_id(ZONE), ledger_id(LEDGER), NOW)
            .expect("reads")
    );
    assert!(
        !store
            .keeps(zone_id(ZONE), ledger_id(OTHER), NOW)
            .expect("reads")
    );

    let released = release(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        &added.id,
    )
    .expect("released");
    assert_eq!(released.id, added.id);
    assert!(store.list().expect("lists").is_empty());
    assert!(matches!(
        release(
            &mutations,
            &store,
            Initiator::System("cli".to_owned()),
            &added.id
        ),
        Err(MutationError::Refused(HoldError::NotFound(_)))
    ));
    // A name or a path is no id: it forms no file name.
    assert_eq!(store.get("../x").expect("reads"), None);
}

/// WP-7.3c, owner decision of 2026-10-21: a hold names a zone or a ledger of the Control Plane
/// by ids, an owner and a reason, and exactly one deadline, in the future.
#[test]
fn a_hold_names_ids_and_exactly_one_deadline() {
    let later = Deadline::Expires(NOW + 1);
    assert!(validate(&new_hold(ledger(), later), NOW).is_ok());
    assert!(
        validate(
            &new_hold(
                format!("plane/control/tenant/platform/profile/native/zone/{ZONE}"),
                later
            ),
            NOW
        )
        .is_ok()
    );
    for resource in [
        "plane/control/tenant/platform/profile/native/zone/delivery/ledger/policies".to_owned(),
        format!("plane/data/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}"),
        "plane/control".to_owned(),
        "host".to_owned(),
        format!("plane/control/tenant/platform/profile/native/zone/{ZONE}/ledger/../x"),
        // The catalog mints lowercase ids, and a hold compares them byte for byte (after the
        // review): an upper-case one would hold nothing.
        format!(
            "plane/control/tenant/platform/profile/native/zone/{}/ledger/{LEDGER}",
            ZONE.to_uppercase()
        ),
    ] {
        assert!(
            matches!(
                validate(&new_hold(resource.clone(), later), NOW),
                Err(HoldError::Invalid(_))
            ),
            "{resource}"
        );
    }
    for (owner, reason) in [
        ("", "why"),
        ("who", "   "),
        ("who", "line\nbreak"),
        ("who", &*"x".repeat(MAX_TEXT + 1)),
        ("who\u{202e}", "why"),
        ("who", "zero\u{200b}width"),
    ] {
        let mut hold = new_hold(ledger(), later);
        hold.owner = owner.to_owned();
        hold.reason = reason.to_owned();
        assert!(validate(&hold, NOW).is_err(), "{owner:?} {reason:?}");
    }
    for past in [
        Deadline::Expires(NOW),
        Deadline::Review(NOW - 1),
        Deadline::Expires(253_402_300_800),
    ] {
        assert!(
            validate(&new_hold(ledger(), past), NOW).is_err(),
            "{past:?}"
        );
    }
}

/// WP-7.3c, after the review: a hold's file is read whole or refused, whatever wrote it: closed,
/// bounded, by lowercase ids, with exactly one deadline.
#[test]
fn a_hold_file_that_breaks_the_rules_does_not_read() {
    let (volume, store, _, _) = open("rules");
    let path = volume
        .host()
        .path()
        .join(DIRECTORY)
        .join(format!("{OTHER}.json"));
    let hold = |extra: serde_json::Value| {
        let mut hold = serde_json::json!({
            "id": OTHER, "resource": ledger(), "owner": "o", "reason": "r", "created_at": NOW,
        });
        for (key, value) in extra.as_object().expect("an object") {
            hold[key] = value.clone();
        }
        hold.to_string()
    };
    std::fs::write(&path, hold(serde_json::json!({"review_at": NOW + 1}))).expect("written");
    assert_eq!(store.list().expect("a sound hold reads").len(), 1);
    for broken in [
        hold(serde_json::json!({"review_at": NOW + 1, "expires_at": NOW + 1})),
        hold(serde_json::json!({})),
        hold(serde_json::json!({"review_at": NOW + 1, "extra": 1})),
        hold(
            serde_json::json!({"review_at": NOW + 1, "resource": "plane/control/tenant/platform/profile/native/zone/delivery"}),
        ),
        hold(serde_json::json!({"review_at": NOW + 1, "owner": "\u{202e}"})),
        hold(serde_json::json!({"review_at": u64::MAX})),
        hold(serde_json::json!({"review_at": NOW + 1, "reason": "x".repeat(9 * 1024)})),
    ] {
        std::fs::write(&path, &broken).expect("written");
        assert!(
            matches!(store.list(), Err(HoldError::Record(_))),
            "{broken}"
        );
    }
    // A sound hold, padded past the bound: refused for its size alone.
    let padded = format!(
        "{}{}",
        hold(serde_json::json!({"review_at": NOW + 1})),
        " ".repeat(9 * 1024)
    );
    std::fs::write(&path, &padded).expect("written");
    assert!(matches!(store.list(), Err(HoldError::Record(_))), "padded");
}

/// WP-7.3c, owner decision of 2026-10-21: past `expires_at` a hold keeps nothing; past
/// `review_at` it keeps and is due for review; a zone's hold keeps every ledger of the zone.
#[test]
fn an_expired_hold_keeps_nothing_and_one_past_review_still_keeps() {
    let hold = |resource: String, expires_at, review_at| Hold {
        id: OTHER.to_owned(),
        resource,
        owner: "o".to_owned(),
        reason: "r".to_owned(),
        created_at: NOW,
        expires_at,
        review_at,
        operation: None,
    };
    let expiring = hold(ledger(), Some(NOW + 10), None);
    assert_eq!(expiring.status(NOW), Status::Active);
    assert!(expiring.keeps(zone_id(ZONE), ledger_id(LEDGER), NOW + 9));
    assert_eq!(expiring.status(NOW + 10), Status::Expired);
    assert!(!expiring.keeps(zone_id(ZONE), ledger_id(LEDGER), NOW + 10));

    let reviewed = hold(ledger(), None, Some(NOW + 10));
    assert_eq!(reviewed.status(NOW + 10), Status::ReviewDue);
    assert!(reviewed.keeps(zone_id(ZONE), ledger_id(LEDGER), NOW + 1_000_000));
    assert!(!reviewed.keeps(zone_id(ZONE), ledger_id(OTHER), NOW));

    let zone = hold(
        format!("plane/control/tenant/platform/profile/native/zone/{ZONE}"),
        None,
        Some(NOW + 10),
    );
    assert!(zone.keeps(zone_id(ZONE), ledger_id(LEDGER), NOW));
    assert!(zone.keeps(zone_id(ZONE), ledger_id(OTHER), NOW));
    assert!(!zone.keeps(zone_id(OTHER), ledger_id(LEDGER), NOW));
    assert_eq!(Status::ReviewDue.as_str(), "review_due");
}

/// WP-7.3c, owner decision of 2026-10-21: adding and releasing a hold are operations of the
/// transaction, an intent then an applied record under the phased actions, naming the hold's id
/// and resource and never its owner or reason. An add also records, inside its operation, its
/// deadline and the digest of the hold as written, and no free text either (BUG-0365).
#[test]
fn a_hold_change_is_an_operation_of_the_transaction_and_names_no_free_text() {
    let (volume, store, mutations, trail) = open("trail");
    let added = add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold(ledger(), Deadline::Expires(NOW + 60)),
        NOW,
    )
    .expect("added");
    release(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        &added.id,
    )
    .expect("released");

    let records = trail.0.lock().expect("lock").clone();
    let phases: Vec<(&str, &str)> = records
        .iter()
        .map(|(action, phase, _, _)| (action.as_str(), *phase))
        .collect();
    assert_eq!(
        phases,
        vec![
            (AUDIT_ADDED, "intent"),
            (AUDIT_ADDED, "intent"),
            (AUDIT_ADDED, "applied"),
            (AUDIT_RELEASED, "intent"),
            (AUDIT_RELEASED, "applied"),
        ]
    );
    let digest = digest_of(&added).expect("a digest");
    let facts = &records[1].3;
    assert!(
        facts.contains(FACT_EXPIRES_AT)
            && facts.contains(&(NOW + 60).to_string())
            && facts.contains(&digest),
        "{facts}"
    );
    for (_, _, target, event) in &records {
        let target = target.as_deref().expect("a target");
        assert!(
            target.contains(&added.id) && target.contains(&ledger()),
            "{target}"
        );
        assert!(
            !event.contains("legal@acme") && !event.contains("litigation"),
            "{event}"
        );
    }
    // Nor does the transaction's journal: the hold is released, and no file of the Host's part
    // of the volume holds its free text (after the review).
    fn walk(dir: &std::path::Path, seen: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("lists").flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, seen);
            } else {
                seen.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(volume.host().path(), &mut files);
    for path in files {
        let bytes = permguard_host_core::storage::testing::read_held(&path).expect("reads");
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("legal@acme") && !text.contains("litigation"),
            "{} keeps the free text",
            path.display()
        );
    }
    // A refused hold begins no operation.
    let refused = add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold("host".to_owned(), Deadline::Expires(NOW + 60)),
        NOW,
    );
    assert!(matches!(
        refused,
        Err(MutationError::Refused(HoldError::Invalid(_)))
    ));
    assert_eq!(trail.0.lock().expect("lock").len(), 5);
}

/// WP-7.3c, owner decision of 2026-10-21: a hold's file that does not read is an error, never
/// skipped, so nothing is decided on fewer holds than there are.
#[test]
fn a_hold_that_does_not_read_is_an_error_never_skipped() {
    let (volume, store, _, _) = open("unreadable");
    std::fs::write(
        volume
            .host()
            .path()
            .join(DIRECTORY)
            .join(format!("{OTHER}.json")),
        b"{ not a hold",
    )
    .expect("a broken hold");
    assert!(matches!(store.list(), Err(HoldError::Record(_))));
    assert!(store.keeps(zone_id(ZONE), ledger_id(LEDGER), NOW).is_err());
}

/// WP-7.3c: recovery shows an add when the hold's file names the operation, and a release when
/// the file is gone.
#[test]
fn recovery_reads_an_add_from_its_file_and_a_release_from_its_absence() {
    let (_volume, store, mutations, _) = open("recovery");
    let added = add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold(ledger(), Deadline::Expires(NOW + 60)),
        NOW,
    )
    .expect("added");
    let operation: [u8; 16] = {
        let text = added.operation.clone().expect("the operation");
        let mut bytes = [0u8; 16];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).expect("hex");
        }
        bytes
    };
    let domain = Holds(&store);
    let id = OperationId::from_bytes(operation);
    let target = format!("hold/{}/{}", added.id, ledger());
    assert!(
        domain
            .observe(&id, Some(&target))
            .expect("the domain answers")
            .is_some()
    );
    assert!(
        domain
            .observe(&OperationId::from_bytes([0; 16]), Some(&target))
            .expect("the domain answers")
            .is_none(),
        "another operation's hold"
    );
    let released = format!("released/{}/{}", added.id, ledger());
    assert!(
        domain
            .observe(&id, Some(&released))
            .expect("the domain answers")
            .is_none(),
        "still there"
    );
    release(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        &added.id,
    )
    .expect("released");
    assert!(
        domain
            .observe(&id, Some(&released))
            .expect("the domain answers")
            .is_some()
    );
}

/// BUG-0172: a hold removed or edited on the volume, outside an operation, is never lost
/// silently. The index the operations keep names it: the listing refuses, so the garbage
/// collection sweeps nothing, and the verification reports it. A released hold leaves no finding;
/// a file the index lacks still keeps and is reported until an operation records it.
#[test]
fn a_hold_removed_or_edited_outside_an_operation_is_detected() {
    let (volume, store, mutations, _) = open("tampered");
    let holds = volume.host().path().join(DIRECTORY);
    let added = |resource: String| {
        add(
            &mutations,
            &store,
            Initiator::System("cli".to_owned()),
            new_hold(resource, Deadline::Expires(NOW + 86_400)),
            NOW,
        )
        .expect("added")
    };
    let removed = added(ledger());
    let edited = added(format!(
        "plane/control/tenant/platform/profile/native/zone/{ZONE}"
    ));
    let released = added(format!(
        "plane/control/tenant/platform/profile/native/zone/{OTHER}"
    ));
    release(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        &released.id,
    )
    .expect("released");
    assert_eq!(store.list().expect("sound").len(), 2);
    assert!(store.verify().expect("verified").is_empty());

    // Removed without a release: the listing refuses naming it, the sweep keeps everything.
    let file = holds.join(format!("{}.json", removed.id));
    let kept = std::fs::read(&file).expect("read");
    std::fs::remove_file(&file).expect("removed");
    let refused = store.list().expect_err("a recorded hold is gone");
    assert!(
        refused.to_string().contains(&removed.id) && refused.to_string().contains("gone"),
        "{refused}"
    );
    assert!(store.keeps(zone_id(ZONE), ledger_id(LEDGER), NOW).is_err());
    let findings = store.verify().expect("verified");
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains(&removed.id) && finding.contains("gone")),
        "{findings:?}"
    );
    std::fs::write(&file, &kept).expect("restored");
    assert!(store.verify().expect("verified").is_empty());

    // Edited in place, a valid hold still: refused as changed outside an operation.
    let file = holds.join(format!("{}.json", edited.id));
    let mut hold: Hold =
        serde_json::from_slice(&std::fs::read(&file).expect("read")).expect("a hold");
    hold.expires_at = Some(NOW + 1);
    std::fs::write(&file, serde_json::to_vec_pretty(&hold).expect("json")).expect("edited");
    let refused = store.list().expect_err("a recorded hold changed");
    assert!(
        refused.to_string().contains(&edited.id) && refused.to_string().contains("changed"),
        "{refused}"
    );
    // An operation does not launder it: the change stays named after the next add.
    added(ledger());
    assert!(store.list().is_err(), "an add never repairs a changed hold");
}

/// BUG-0172: a hold file the index lacks keeps what it names and is reported until an
/// operation records it; an index removed beside hold files makes them unreadable until a
/// writable open indexes them again, which it says.
#[test]
fn a_file_the_index_lacks_keeps_and_a_missing_index_is_refused() {
    let (volume, store, mutations, _) = open("unindexed");
    let holds = volume.host().path().join(DIRECTORY);
    let planted = serde_json::json!({
        "id": OTHER, "resource": ledger(), "owner": "o", "reason": "r",
        "created_at": NOW, "review_at": NOW + 1,
    });
    std::fs::write(holds.join(format!("{OTHER}.json")), planted.to_string()).expect("written");
    assert!(
        store
            .keeps(zone_id(ZONE), ledger_id(LEDGER), NOW)
            .expect("listed"),
        "it keeps"
    );
    let findings = store.verify().expect("verified");
    assert!(
        findings
            .iter()
            .any(|finding| finding.contains(OTHER) && finding.contains("does not record")),
        "{findings:?}"
    );
    add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold(
            format!("plane/control/tenant/platform/profile/native/zone/{ZONE}"),
            Deadline::Expires(NOW + 86_400),
        ),
        NOW,
    )
    .expect("added");
    assert!(
        store.verify().expect("verified").is_empty(),
        "the add recorded it"
    );

    std::fs::remove_file(holds.join(INDEX)).expect("removed");
    assert!(matches!(store.list(), Err(HoldError::Record(_))));
    assert!(!store.verify().expect("verified").is_empty());
    let reopened = FileHolds::open(&volume).expect("a writable open indexes them");
    assert_eq!(reopened.list().expect("indexed").len(), 2);
    assert!(reopened.verify().expect("verified").is_empty());
}

/// The file backend passes the contract's suite, each case on holds of its own and every change
/// inside an operation the engine built.
#[test]
fn the_file_backend_keeps_the_contract() {
    let made = std::sync::atomic::AtomicUsize::new(0);
    let engine_volume =
        Volume::claim(&scratch("suite-engine"), AssuranceProfile::Development).expect("a volume");
    let mutations = Mutations::open_offline(&engine_volume, crate::audit::REGISTRY, "suite")
        .expect("the engine opens");
    let next = std::sync::atomic::AtomicU64::new(1);
    // The volumes stay claimed while their stores are used.
    let volumes = Mutex::new(Vec::new());
    suite::run(
        &|| {
            let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let volume = Volume::claim(
                &scratch(&format!("suite-{case}")),
                AssuranceProfile::Development,
            )
            .expect("a volume");
            let store = Arc::new(FileHolds::open(&volume).expect("the holds open"));
            volumes.lock().expect("lock").push(volume);
            store
        },
        &|work| {
            let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            mutations
                .run(
                    Begin {
                        domain: DOMAIN,
                        operation: "suite.operation",
                        action: AUDIT_ADDED,
                        initiator: Initiator::System("suite".to_owned()),
                        request: None,
                        target: Some(format!("suite-{at}")),
                    },
                    |applying| {
                        work(applying);
                        Ok::<_, Failure<String>>(Applied {
                            revision: at,
                            target: None,
                            value: (),
                        })
                    },
                )
                .expect("the operation runs");
        },
    );
}

/// A volume whose transaction writes its own security trail, as the offline commands' does, its
/// holds, and that trail read in place (BUG-0365).
fn open_trailed(tag: &str) -> (Volume, Arc<FileHolds>, Mutations, Arc<VolumeTrail>) {
    let volume =
        Volume::claim(&scratch(tag), AssuranceProfile::Development).expect("a test volume");
    let store = Arc::new(FileHolds::open(&volume).expect("the holds open"));
    let mutations = Mutations::open_offline(&volume, crate::audit::REGISTRY, "test")
        .expect("the transaction opens");
    let trail = Arc::new(VolumeTrail::open(&volume).expect("the trail opens"));
    (volume, store, mutations, trail)
}

fn checked(store: &Arc<FileHolds>, trail: &Arc<VolumeTrail>) -> trail::TrailChecked {
    trail::TrailChecked::new(
        Arc::clone(store) as Arc<dyn HoldStore>,
        Arc::clone(trail) as Arc<dyn trail::SecurityTrail>,
    )
}

/// Removes the hold `id` and its entry in the index, as someone who can write the volume would.
fn remove_with_its_entry(volume: &Volume, id: &str) {
    let holds = volume.host().path().join(DIRECTORY);
    std::fs::remove_file(holds.join(format!("{id}.json"))).expect("removed");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(holds.join(INDEX)).expect("read")).expect("json");
    index["holds"]
        .as_object_mut()
        .expect("the entries")
        .remove(id)
        .expect("its entry");
    std::fs::write(
        holds.join(INDEX),
        serde_json::to_vec_pretty(&index).expect("json"),
    )
    .expect("rewritten");
}

/// BUG-0365: a hold removed with its entry in the index, or whose expiry is moved into the past
/// with its digest rewritten there, reads as sound against the index alone; against the security
/// trail that recorded its add it does not. The listing refuses naming it, so the garbage
/// collection sweeps nothing, `keeps` refuses, and the verification names each.
#[test]
fn a_hold_lifted_with_its_index_rewritten_is_named_by_the_trail() {
    let (volume, store, mutations, trail) = open_trailed("lifted");
    let added = |resource: String, deadline: Deadline| {
        add(
            &mutations,
            &*store,
            Initiator::System("cli".to_owned()),
            new_hold(resource, deadline),
            NOW,
        )
        .expect("added")
    };
    let removed = added(ledger(), Deadline::Review(NOW + 86_400));
    let expired = added(
        format!("plane/control/tenant/platform/profile/native/zone/{ZONE}"),
        Deadline::Expires(NOW + 86_400),
    );
    let checked = checked(&store, &trail);
    assert_eq!(checked.list().expect("sound").len(), 2);
    assert!(checked.verify().expect("verified").is_empty());

    remove_with_its_entry(&volume, &removed.id);
    let mut moved = expired.clone();
    moved.expires_at = Some(1);
    store.rewrite_for_tests(&moved).expect("rewritten");

    // The index agrees with the files, and alone it reads the zone's hold as expired.
    assert_eq!(store.list().expect("the index agrees"), vec![moved.clone()]);
    assert!(store.verify().expect("verified").is_empty());
    assert!(
        !store
            .keeps(zone_id(ZONE), ledger_id(OTHER), NOW)
            .expect("read")
    );

    let refused = checked.list().expect_err("a recorded hold is gone");
    assert!(
        matches!(&refused, HoldError::Record(why) if why.contains(&removed.id) && why.contains("removed without a release")),
        "{refused}"
    );
    assert!(checked.keeps(zone_id(ZONE), ledger_id(OTHER), NOW).is_err());
    let findings = checked.verify().expect("verified");
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(
        findings[0].contains(&removed.id) && findings[0].contains("not held"),
        "{findings:?}"
    );
    assert!(
        findings[1].contains(&expired.id) && findings[1].contains("changed outside"),
        "{findings:?}"
    );

    // The hold with only its expiry moved, the other one put back as it was added: named alone.
    store
        .rewrite_for_tests(&removed)
        .expect("put back with its entry");
    let refused = checked.list().expect_err("a recorded hold changed");
    assert!(
        matches!(&refused, HoldError::Record(why) if why.contains(&expired.id) && why.contains("changed outside")),
        "{refused}"
    );
    // Put back as added, it agrees; any other field changed, its digest no longer does.
    store.rewrite_for_tests(&expired).expect("put back");
    assert_eq!(checked.list().expect("sound").len(), 2);
    let mut owned = expired.clone();
    owned.owner = "someone else".to_owned();
    store.rewrite_for_tests(&owned).expect("rewritten");
    assert!(
        matches!(checked.list(), Err(HoldError::Record(why)) if why.contains(&expired.id)),
        "another owner"
    );
    // A volume whose holds are gone whole is read against its trail too.
    std::fs::remove_dir_all(volume.host().path().join(DIRECTORY)).expect("removed");
    let mut fold = trail::Fold::default();
    fold.read(&*trail).expect("the trail reads");
    assert_eq!(fold.live().len(), 2);
    assert!(trail::list(None, &fold).is_err());
    assert_eq!(trail::verify(None, &fold).expect("verified").len(), 2);
}

/// BUG-0365: a hold ended by its release, and a hold added again, still agree with the trail,
/// read by one checked store that folds the trail from where it stopped at each read.
#[test]
fn a_hold_released_or_added_again_agrees_with_the_trail() {
    let (_volume, store, mutations, trail) = open_trailed("released");
    let checked = checked(&store, &trail);
    let added = || {
        add(
            &mutations,
            &*store,
            Initiator::System("cli".to_owned()),
            new_hold(ledger(), Deadline::Expires(NOW + 86_400)),
            NOW,
        )
        .expect("added")
    };
    let first = added();
    assert!(
        checked
            .keeps(zone_id(ZONE), ledger_id(LEDGER), NOW)
            .expect("read")
    );
    release(
        &mutations,
        &*store,
        Initiator::System("cli".to_owned()),
        &first.id,
    )
    .expect("released");
    assert!(checked.list().expect("sound").is_empty());
    assert!(
        !checked
            .keeps(zone_id(ZONE), ledger_id(LEDGER), NOW)
            .expect("read")
    );
    let again = added();
    assert_eq!(checked.list().expect("sound"), vec![again.clone()]);
    assert!(checked.verify().expect("verified").is_empty());

    let mut fold = trail::Fold::default();
    fold.read(&*trail).expect("the trail reads");
    let recorded = fold.live().get(&again.id).expect("recorded");
    assert_eq!(
        (recorded.expires_at, recorded.review_at),
        (Some(NOW + 86_400), None)
    );
    assert_eq!(
        recorded.digest.as_deref(),
        Some(digest_of(&again).expect("a digest").as_str())
    );
    assert!(!fold.live().contains_key(&first.id));
}

/// BUG-0365: an add recorded before adds recorded their deadline and digest, by an earlier
/// release, still verifies: it is checked for its presence and its resource only.
#[test]
fn an_add_recorded_without_its_facts_is_checked_for_presence_and_resource() {
    let (volume, store, mutations, trail) = open_trailed("earlier");
    // What an earlier release's add left in the trail: the phases, and no record of facts.
    let id = "01a00000-0000-7000-8000-0000000000aa";
    let target = format!("hold/{id}/{}", ledger());
    let hold = mutations
        .run(
            Begin {
                domain: DOMAIN,
                operation: ADD,
                action: AUDIT_ADDED,
                initiator: Initiator::System("cli".to_owned()),
                request: None,
                target: Some(target.clone()),
            },
            |applying| {
                let hold = Hold {
                    id: id.to_owned(),
                    resource: ledger(),
                    owner: "legal@acme".to_owned(),
                    reason: "litigation 2026-17".to_owned(),
                    created_at: NOW,
                    expires_at: Some(NOW + 86_400),
                    review_at: None,
                    operation: Some(applying.operation_id().to_string()),
                };
                store.add(applying, &hold).map_err(failure)?;
                Ok(Applied {
                    revision: 1,
                    target: Some(target.clone()),
                    value: hold,
                })
            },
        )
        .expect("added");
    let Outcome::Applied(hold) = hold else {
        unreachable!("applied now")
    };
    let checked = checked(&store, &trail);
    let mut fold = trail::Fold::default();
    fold.read(&*trail).expect("the trail reads");
    assert_eq!(
        fold.live().get(id),
        Some(&trail::Recorded {
            resource: ledger(),
            expires_at: None,
            review_at: None,
            digest: None,
        })
    );
    assert!(checked.verify().expect("verified").is_empty());

    // Its deadline is not recorded, so a new one is not a finding of the trail.
    let mut moved = hold.clone();
    moved.expires_at = Some(NOW + 1);
    store.rewrite_for_tests(&moved).expect("rewritten");
    assert_eq!(checked.list().expect("sound"), vec![moved]);
    // Its resource is.
    let mut widened = hold.clone();
    widened.resource = format!("plane/control/tenant/platform/profile/native/zone/{ZONE}");
    store.rewrite_for_tests(&widened).expect("rewritten");
    assert!(checked.list().is_err(), "another resource");
    // And so is its presence.
    remove_with_its_entry(&volume, id);
    let findings = checked.verify().expect("verified");
    assert!(
        findings.len() == 1 && findings[0].contains(id) && findings[0].contains("not held"),
        "{findings:?}"
    );
}

/// A trail that takes every record but one that carries facts.
#[derive(Default)]
struct RefusingFacts(Trail);

impl Projection for RefusingFacts {
    fn registry(&self) -> &[crate::audit::ActionSchema] {
        crate::audit::REGISTRY
    }

    fn project(&self, event: &AuditEvent<'_>) -> Result<(), String> {
        if !event.facts().is_empty() {
            return Err("the trail is full".to_owned());
        }
        self.0.project(event)
    }
}

/// BUG-0365: an add whose record of its deadline and digest the trail does not take is refused,
/// nothing written: no hold is held that the trail cannot check.
#[test]
fn an_add_the_trail_does_not_record_is_refused() {
    let volume =
        Volume::claim(&scratch("unrecorded"), AssuranceProfile::Development).expect("a volume");
    let store = FileHolds::open(&volume).expect("the holds open");
    let time = Arc::new(TimeGuard::new(
        Arc::new(ManualClock::at(NOW as i64)),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    let mutations = Mutations::open(
        &volume,
        Arc::new(RefusingFacts::default()) as Arc<dyn Projection>,
        time,
    )
    .expect("the journal opens");
    let refused = add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold(ledger(), Deadline::Expires(NOW + 60)),
        NOW,
    );
    assert!(
        matches!(
            &refused,
            Err(MutationError::Refused(HoldError::Unavailable(error))) if error.to_string().contains("the trail is full")
        ),
        "{refused:?}"
    );
    assert!(store.list().expect("lists").is_empty());
}

/// Every file below `root`, whatever its depth.
fn every_file(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("lists").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

/// SEC-048 and ARCH-010 on a volume (`req1-iam-community.md` Resource profile; Release gate): a
/// resource persisted in a hold, its audit record and the mutation's journal keeps the canonical
/// `profile/native` segment as text, no file or directory of the volume is a profile, and a
/// resource with no profile, or another, is refused before anything is written. The same on
/// `postgresql-s3`: `permguard-cli` `tests/shared_profile.rs`.
#[test]
fn sec_048_arch_010_a_persisted_resource_keeps_profile_native_and_no_path_is_a_profile_on_a_volume()
{
    let root = scratch("profile");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("a test volume");
    let store = FileHolds::open(&volume).expect("the holds open");
    let time = Arc::new(TimeGuard::new(
        Arc::new(ManualClock::at(NOW as i64)),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    let stamp = crate::audit::Stamp {
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        build: "9.9.9".to_owned(),
        config_revision: permguard_objects::digest::Digest::compute(b"settings"),
    };
    let audit = Arc::new(
        crate::audit::Engine::open(
            &volume,
            crate::audit::REGISTRY,
            stamp,
            Arc::clone(&time),
            None,
        )
        .expect("opens"),
    );
    let mutations = Mutations::open(&volume, Arc::clone(&audit) as Arc<dyn Projection>, time)
        .expect("the journal opens");
    let added = add(
        &mutations,
        &store,
        Initiator::System("cli".to_owned()),
        new_hold(ledger(), Deadline::Expires(NOW + 60)),
        NOW,
    )
    .expect("added");
    assert_eq!(added.resource, ledger());

    let files = every_file(&root);
    let written = files.len();
    let mut kept = Vec::new();
    for path in &files {
        let relative = path.strip_prefix(&root).expect("below the volume");
        assert!(
            relative
                .components()
                .all(|part| !matches!(part.as_os_str().to_str(), Some("profile" | "native"))),
            "a profile dimension: {}",
            relative.display()
        );
        let text = String::from_utf8_lossy(
            &permguard_host_core::storage::testing::read_held(path).expect("reads"),
        )
        .into_owned();
        assert!(
            !text.contains(&format!("tenant/platform/zone/{ZONE}")),
            "{} keeps a zone without its profile",
            relative.display()
        );
        if text.contains(&ledger()) {
            kept.push(relative.to_path_buf());
        }
    }
    let kept_in = |part: &str| {
        kept.iter()
            .any(|path| path.components().any(|piece| piece.as_os_str() == part))
    };
    assert!(
        kept_in(DIRECTORY),
        "the hold keeps its resource whole: {kept:?}"
    );
    assert!(
        kept_in("trails"),
        "its audit record keeps it whole: {kept:?}"
    );

    // No profile where a zone follows, another profile, or `profile/*`: refused, nothing written.
    for refused in [
        format!("plane/control/tenant/platform/zone/{ZONE}/ledger/{LEDGER}"),
        format!("plane/control/tenant/platform/profile/iam/zone/{ZONE}/ledger/{LEDGER}"),
        "plane/control/tenant/platform/profile/*".to_owned(),
    ] {
        let answer = add(
            &mutations,
            &store,
            Initiator::System("cli".to_owned()),
            new_hold(refused.clone(), Deadline::Expires(NOW + 60)),
            NOW,
        );
        assert!(
            matches!(answer, Err(MutationError::Refused(HoldError::Invalid(_)))),
            "{refused}: {answer:?}"
        );
    }
    assert_eq!(
        every_file(&root).len(),
        written,
        "a refused hold writes nothing"
    );
    assert_eq!(store.list().expect("lists"), vec![added]);
    let _ = std::fs::remove_dir_all(root);
}
