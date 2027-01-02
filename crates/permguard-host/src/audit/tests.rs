// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

#[cfg(test)]
mod backlog;
#[cfg(test)]
mod memory;

use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};

use super::trail::{self, Trail};
use super::*;
use crate::time::{ManualClock, ManualMonotonic, TimeGuard};

const START: i64 = 1_800_000_000;

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-audit-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn stamp() -> Stamp {
    Stamp {
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
    }
}

fn guard() -> (Arc<ManualClock>, Arc<TimeGuard>) {
    let wall = Arc::new(ManualClock::at(START));
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    (wall, time)
}

fn open_engine(volume: &Volume, time: Arc<TimeGuard>) -> Engine {
    Engine::open(volume, crate::audit::REGISTRY, stamp(), time, None).expect("the engine opens")
}

/// A registry with the shapes the process's registry does not use yet.
const TEST_REGISTRY: &[ActionSchema] = &[
    action("zone.created", Class::Security, CONTROL),
    action("server.start", Class::Operations, HOST),
    action("authz.decision", Class::Access, DATA),
    ActionSchema {
        action: "audit.access_dropped",
        class: Class::Access,
        root: HOST,
        facts: &[("dropped", FactType::Uint)],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "grants.mutate",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("reason", FactType::Text(64)),
            ("count", FactType::Uint),
            ("forced", FactType::Bool),
        ],
        max_bytes: 1024,
        phases: true,
    },
];

#[test]
fn the_registry_is_well_formed_and_refuses_a_forbidden_fact() {
    check_registry(REGISTRY).expect("the process's registry");
    const BAD: &[ActionSchema] = &[ActionSchema {
        action: "keys.rotated",
        class: Class::Security,
        root: HOST,
        facts: &[("signing_key", FactType::Text(64))],
        max_bytes: 1024,
        phases: false,
    }];
    let refused = check_registry(BAD).expect_err("a key is never a fact");
    assert!(refused.contains("signing_key"), "{refused}");
    const TWICE: &[ActionSchema] = &[
        action("server.start", Class::Operations, HOST),
        action("server.start", Class::Security, HOST),
    ];
    assert!(check_registry(TWICE).is_err(), "one class per action");
    const NUMBERED: &[ActionSchema] = &[ActionSchema {
        facts: &[("security_number", FactType::Uint)],
        ..action("server.start", Class::Operations, HOST)
    }];
    assert!(
        check_registry(NUMBERED).is_err(),
        "a number is looked for in the `security` trails alone"
    );
    const HUGE: &[ActionSchema] = &[ActionSchema {
        max_bytes: record::MAX_RECORD_BYTES + 1,
        ..action("server.start", Class::Operations, HOST)
    }];
    assert!(check_registry(HUGE).is_err(), "no schema outgrows a record");
}

/// The Host refuses an unregistered action, which would fail the mutation it records: the
/// bootstrap commitment's and the Authority Plane's mutations are registered, as `security`
/// actions recorded at each phase.
#[test]
fn every_action_the_host_records_is_registered() {
    for (action, root) in [
        (crate::operations::grants::AUDIT_COMMITTED, HOST),
        ("authority.identities.created", AUTHORITY),
        ("authority.identities.credential_created", AUTHORITY),
        ("authority.token.revoked", AUTHORITY),
    ] {
        let schema = REGISTRY
            .iter()
            .find(|schema| schema.action == action)
            .unwrap_or_else(|| panic!("`{action}` is not registered"));
        assert_eq!(
            (schema.class, schema.root, schema.phases),
            (Class::Security, root, true),
            "{action}: a security mutation, recorded at each phase"
        );
    }
    for action in [
        "server.start",
        "server.stop",
        "service.start",
        "service.stop",
        "host.clock_anomaly",
        "host.clock_restored",
    ] {
        assert!(
            REGISTRY.iter().any(|schema| schema.action == action),
            "`{action}` is not registered"
        );
    }
    let mark = REGISTRY
        .iter()
        .find(|schema| schema.action == "audit.access_dropped")
        .expect("the gap mark");
    assert_eq!((mark.class, mark.root), (Class::Access, HOST));
}

#[test]
fn a_trail_chains_and_continues_its_sequence_across_days_and_restarts() {
    let root = scratch("chain");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let first = open_engine(&volume, Arc::clone(&time));
    for zone in ["z1", "z2"] {
        first
            .append(
                &AuditEvent::new("zone.created", Subject::System("catalog")).on(zone),
                None,
            )
            .expect("a security record");
    }
    drop(first);
    // The next day, another process.
    wall.jump(86_400);
    let second = open_engine(&volume, Arc::clone(&time));
    second
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")).on("z3"),
            None,
        )
        .expect("a security record");
    let dir = second
        .trail_dir(Class::Security, CONTROL)
        .expect("the trail");
    assert_eq!(trail::verify(&dir).expect("the chain verifies"), 3);
    assert_eq!(
        trail::days(&dir).expect("listed").len(),
        2,
        "one file a day"
    );
    let records = trail::read_day(&dir, &trail::days(&dir).expect("listed")[1]).expect("read");
    assert_eq!(
        records[0].seq, 2,
        "the sequence continues across the restart"
    );
    assert_eq!(records[0].trail, "security:plane/control");
    assert_eq!(records[0].component, "control-plane");
    assert_eq!(records[0].outcome, "ok");
    assert_eq!(records[0].at, START as u64 + 86_400);
    assert!(dir.exists(trail::META).expect("looked"));
    assert!(dir.subdir(trail::CHECKPOINTS, false).is_ok());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_altered_record_breaks_the_chain() {
    let root = scratch("altered");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    for target in ["a", "b"] {
        engine
            .append(
                &AuditEvent::new("zone.created", Subject::System("catalog")).on(target),
                None,
            )
            .expect("appended");
    }
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let day = trail::days(&dir).expect("listed").remove(0);
    let path = dir.child_path(&day);
    let mut bytes = std::fs::read(&path).expect("read");
    // The first `a` of the file, in the first record's `trail` text, becomes `x`: same length,
    // still canonical, and that record's digest changes.
    let at = bytes.iter().position(|b| *b == b'a').expect("a letter a");
    bytes[at] = b'x';
    std::fs::write(&path, bytes).expect("altered");
    let refused = trail::verify(&dir).expect_err("the chain is broken");
    assert!(refused.to_string().contains("does not chain"), "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_unregistered_action_an_undeclared_fact_or_a_wrong_resource_appends_nothing() {
    let root = scratch("refused");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Engine::with_registry(&volume, TEST_REGISTRY, stamp(), time, None).expect("opens");
    let id = [7u8; 16];
    let long = "t".repeat(2048);
    let cases: Vec<(AuditEvent<'_>, &str)> = vec![
        (
            AuditEvent::new("zone.vanished", Subject::System("catalog")),
            "not a registered",
        ),
        (
            AuditEvent::new("zone.created", Subject::System("catalog"))
                .with_facts(&[("note", Fact::Text("x"))]),
            "declares no fact",
        ),
        (
            AuditEvent::new("grants.mutate", Subject::System("host"))
                .in_operation(&id, AuditPhase::Intent)
                .with_facts(&[("count", Fact::Text("1"))]),
            "declared type",
        ),
        (
            AuditEvent::new("grants.mutate", Subject::System("host"))
                .in_operation(&id, AuditPhase::Intent)
                .with_facts(&[("reason", Fact::Text("Bearer abcdefgh.ijklmnop.qrstuvwx"))]),
            "shaped like a token",
        ),
        (
            AuditEvent::new("grants.mutate", Subject::System("host"))
                .in_operation(&id, AuditPhase::Intent)
                .with_facts(&[("reason", Fact::Text("eyJhbGciOi.eyJzdWIiOiJ.c2lnbmF0dXJl"))]),
            "shaped like a token",
        ),
        (
            AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_resource("plane/data/tenant/platform/profile/native/zone/z1"),
            "not below it",
        ),
        (
            AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_resource("plane/controlled"),
            "not below it",
        ),
        (
            AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_resource("plane/control/../data"),
            "not below it",
        ),
        (
            AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_resource("plane/control/tenant/platform/profile/native/zone//z1"),
            "not below it",
        ),
        (
            AuditEvent::new("grants.mutate", Subject::System("host")),
            "names none",
        ),
        (
            AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_operation(&id, AuditPhase::Applied),
            "simple observation",
        ),
        (
            AuditEvent::new("grants.mutate", Subject::System("host"))
                .in_operation(&id, AuditPhase::Intent)
                .on(&long),
            "more than its schema allows",
        ),
    ];
    for (event, says) in cases {
        let refused = engine.append(&event, None).expect_err(says);
        assert!(refused.to_string().contains(says), "{says}: {refused}");
        assert!(
            refused.to_string().contains("nothing was appended"),
            "{refused}"
        );
    }
    let trails = root.join("host/audit/trails");
    assert!(
        std::fs::read_dir(&trails).expect("listed").next().is_none(),
        "no trail was even opened"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_narrower_resource_has_its_own_trail_and_facts_and_phases_are_recorded() {
    let root = scratch("narrow");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Engine::with_registry(&volume, TEST_REGISTRY, stamp(), time, None).expect("opens");
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_resource("plane/control/tenant/platform/profile/native/zone/z1"),
            None,
        )
        .expect("narrowed below the root");
    let id = [7u8; 16];
    engine
        .append(
            &AuditEvent::new("grants.mutate", Subject::System("host"))
                .in_operation(&id, AuditPhase::Applied)
                .with_outcome(AuditOutcome::Failed)
                .with_facts(&[
                    ("reason", Fact::Text("quota")),
                    ("count", Fact::Uint(3)),
                    ("forced", Fact::Bool(false)),
                ]),
            None,
        )
        .expect("a mutation's phase");
    let narrowed = engine
        .trail_dir(
            Class::Security,
            "plane/control/tenant/platform/profile/native/zone/z1",
        )
        .expect("its own trail");
    assert_eq!(trail::verify(&narrowed).expect("verifies"), 1);
    let host = engine.trail_dir(Class::Security, HOST).expect("trail");
    let record = trail::read_day(&host, &trail::days(&host).expect("listed")[0])
        .expect("read")
        .remove(0);
    assert_eq!(record.operation_id, Some(id));
    assert_eq!(record.phase.as_deref(), Some("applied"));
    assert_eq!(record.outcome, "failed");
    assert_eq!(record.facts["count"], record::FactValue::Uint(3));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_security_failure_is_answered_and_an_operations_failure_is_counted_and_degrades_readiness() {
    let root = scratch("failure");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    let health = Health::new();
    engine.observe(health.clone());
    let failing = permguard_core::fault::inject(
        root.join("host/audit/trails"),
        permguard_core::fault::Fault::Fsync,
    );
    let refused = engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")),
            None,
        )
        .expect_err("a security record that is not durable fails its caller");
    assert!(matches!(refused, Refused::Storage(_)), "{refused}");
    engine
        .append(
            &AuditEvent::new("server.start", Subject::System("host")),
            None,
        )
        .expect("an operations record that is lost does not stop the operation");
    assert_eq!(engine.lost(), 1);
    let report = health.lifecycle().report(permguard_core::lifecycle::HOST);
    assert!(
        report.degraded.iter().any(|d| d.capability == CAPABILITY),
        "{:?}",
        report.degraded
    );
    drop(failing);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn access_records_are_queued_and_a_drop_is_counted_and_marked_in_its_trail() {
    let root = scratch("access");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Engine::with_queue(&volume, TEST_REGISTRY, stamp(), time, None, 1).expect("opens");
    {
        // The writer cannot reach any trail: at most one record in its hands and one queued.
        let _held = engine.files().creating("plane/data");
        for _ in 0..5 {
            engine
                .append(
                    &AuditEvent::new("authz.decision", Subject::Principal("alice")),
                    None,
                )
                .expect("an access record never fails its caller");
        }
    }
    engine.close();
    let dropped = engine.dropped();
    assert!(dropped >= 3, "{dropped}");
    let access = engine.trail_dir(Class::Access, DATA).expect("trail");
    let records =
        trail::read_day(&access, &trail::days(&access).expect("listed")[0]).expect("read");
    let marked: u64 = records
        .iter()
        .filter(|record| record.action == "audit.access_dropped")
        .map(|record| match record.facts["dropped"] {
            record::FactValue::Uint(count) => count,
            ref other => panic!("{other:?}"),
        })
        .sum();
    assert_eq!(
        marked, dropped,
        "every drop is marked in the trail that has the gap"
    );
    assert!(
        records
            .iter()
            .all(|record| record.component == "data-plane"),
        "the mark names the component of the records it stands for"
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record.action == "authz.decision")
            .count() as u64,
        5 - dropped
    );
    assert_eq!(
        trail::verify(&access).expect("verifies"),
        records.len() as u64
    );
    // Closed: a late access record is written where it is asked, not dropped.
    engine
        .append(
            &AuditEvent::new("authz.decision", Subject::Principal("bob")),
            None,
        )
        .expect("written");
    assert_eq!(engine.dropped(), dropped);
    assert_eq!(
        trail::verify(&access).expect("verifies"),
        records.len() as u64 + 1
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The marks of a gap in the access trail of `resource` that the trails directory `trails` keeps,
/// with how many records each one counts.
fn marks(trails: &Dir, resource: &str) -> Vec<(AuditRecord, u64)> {
    let access = trail::directory(trails, Class::Access, resource, false).expect("the trail");
    trail::verify(&access).expect("the trail verifies");
    trail::days(&access)
        .expect("listed")
        .iter()
        .flat_map(|day| trail::read_day(&access, day).expect("read"))
        .filter(|record| record.action == "audit.access_dropped")
        .map(|record| match record.facts["dropped"] {
            record::FactValue::Uint(count) => (record, count),
            ref other => panic!("{other:?}"),
        })
        .collect()
}

/// The Host records in its own access trail each Operations API call a token allowed: a gap in it
/// is marked in it, as in a Plane's, and a reader is told of it. Before, the mark was refused as
/// one of the Data Plane's, and counted as a record lost.
#[test]
fn a_gap_in_the_hosts_own_access_trail_is_marked_in_it() {
    let root = scratch("host-access");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Engine::with_queue(&volume, REGISTRY, stamp(), time, None, 1).expect("opens");
    {
        // The writer cannot reach the trail: at most one record in its hands and one queued.
        let _held = engine.files().creating(HOST);
        for _ in 0..5 {
            engine
                .append(
                    &AuditEvent::new(AUTHZ_TOKEN, Subject::Principal("alice")),
                    None,
                )
                .expect("an access record never fails its caller");
        }
    }
    engine.close();
    let dropped = engine.dropped();
    assert!(dropped >= 3, "{dropped}");
    assert_eq!(engine.lost(), 0, "the mark is no record lost");

    let marks = marks(engine.files().root(HOST), HOST);
    assert_eq!(
        marks.iter().map(|(_, count)| count).sum::<u64>(),
        dropped,
        "every drop is marked in the Host's trail"
    );
    for (mark, _) in &marks {
        assert_eq!(
            (mark.component.as_str(), mark.plane_id),
            ("host", None),
            "the mark is of the Host, as the records it stands for"
        );
    }
    let told: u64 = engine
        .read(Class::Access, HOST, &query::Query::default())
        .expect("the trail reads")
        .gaps
        .iter()
        .map(|gap| match gap {
            query::Gap::Dropped { count, .. } => *count,
            other => panic!("{other:?}"),
        })
        .sum();
    assert_eq!(told, dropped, "a reader of the trail is told of the gap");
    let _ = std::fs::remove_dir_all(root);
}

/// Two Data Planes of one Host keep a trail each: the gap of one is marked in its own trail, with
/// its plane id, and never in the Host's.
#[test]
fn a_gap_of_a_plane_beside_another_of_its_kind_is_marked_in_its_own_trail() {
    let root = scratch("apart-access");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identifiers = ["billing", "payments"].map(|name| {
        permguard_core::identifier::PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/data-plane/{name}"
        ))
        .expect("an identifier")
    });
    let opened = crate::spaces::open(
        &crate::spaces::VolumeSpaces::new(&volume),
        &identifiers,
        1_800_000_000_000,
    )
    .expect("the registry");
    let spaces = identifiers
        .each_ref()
        .map(|identifier| opened.spaces.of(identifier).expect("its space").clone());
    let (_, time) = guard();
    let engine = Engine::with_queue(&volume, TEST_REGISTRY, stamp(), time, None, 1).expect("opens");
    {
        // The writer stands at the Host's trail of the same resource: what is recorded meanwhile
        // is queued once, and then dropped.
        let _held = engine.files().creating(DATA);
        engine
            .append(
                &AuditEvent::new("authz.decision", Subject::Principal("alice")),
                None,
            )
            .expect("a record naming no space");
        for space in &spaces {
            for _ in 0..4 {
                engine
                    .append(
                        &AuditEvent::new("authz.decision", Subject::Principal("alice"))
                            .in_space(*space.plane_id().as_bytes()),
                        None,
                    )
                    .expect("an access record never fails its caller");
            }
        }
    }
    engine.close();
    assert!(engine.dropped() >= 6, "{}", engine.dropped());
    assert_eq!(engine.lost(), 0);

    let mut told = 0;
    for space in &spaces {
        let trails = Dir::open(&root.join(space.directory()).join(DIRECTORY).join(TRAILS))
            .expect("the space's trails");
        let marks = marks(&trails, DATA);
        let counted: u64 = marks.iter().map(|(_, count)| count).sum();
        assert!(counted >= 2, "{space:?}: its own gap is marked: {counted}");
        told += counted;
        for (mark, _) in &marks {
            assert_eq!(
                (mark.component.as_str(), mark.plane_id),
                ("data-plane", Some(*space.plane_id().as_bytes())),
                "{space:?}: the mark is of the Plane whose records it stands for"
            );
        }
    }
    assert_eq!(told, engine.dropped(), "every drop is marked once");
    assert!(
        marks(engine.files().root(DATA), DATA).is_empty(),
        "no gap of theirs is in the Host's trail"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_failed_append_leaves_nothing_and_the_chain_continues() {
    let root = scratch("failed-append");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    let created = |target: &str| {
        engine.append(
            &AuditEvent::new("zone.created", Subject::System("catalog")).on(target),
            None,
        )
    };
    created("a").expect("appended");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let day = dir.child_path(&trail::days(&dir).expect("listed")[0]);
    let before = std::fs::read(&day).expect("read");
    {
        // The record's own flush fails; the cut that follows it flushes.
        let _failing = permguard_core::fault::inject(
            root.join("host/audit/trails"),
            permguard_core::fault::Fault::FsyncTimes { remaining: 1 },
        );
        created("b").expect_err("not durable");
    }
    assert_eq!(
        std::fs::read(&day).expect("read"),
        before,
        "the bytes were cut"
    );
    created("c").expect("appended");
    assert_eq!(
        trail::verify(&dir).expect("the chain verifies"),
        2,
        "a, then c"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// A record whose fields the trail sets, at `at`.
fn bare(at: u64) -> record::AuditRecord {
    record::AuditRecord {
        trail: "operations:host".to_owned(),
        seq: 0,
        operation_id: None,
        phase: None,
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        plane_id: None,
        component: "host".to_owned(),
        action: "server.start".to_owned(),
        principal: "host".to_owned(),
        issuer: None,
        resource: HOST.to_owned(),
        target: None,
        outcome: "ok".to_owned(),
        facts: std::collections::BTreeMap::new(),
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
        at,
        monotonic_offset: 0,
        previous: Digest::compute(b""),
        audit_plane: None,
        key: None,
    }
}

fn trails_of(volume: &Volume) -> Dir {
    volume
        .host()
        .subdir(DIRECTORY, true)
        .and_then(|dir| dir.subdir(TRAILS, true))
        .expect("trails")
}

/// TD-3, found by the Compose lab: a trail's directory exists a moment before its `META.cbor`;
/// a listing taken between the two waits for the trail to be created rather than reading it as a
/// trail whose `META.cbor` cannot be read.
#[test]
fn a_listing_waits_for_a_trail_being_created() {
    let root = scratch("creating");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    let trails = trails_of(&volume);
    std::thread::scope(|scope| {
        // What `Inner::trail` holds while it creates one: the directory first, then its META.
        let creating = engine.files().creating(CONTROL);
        trail::directory(&trails, Class::Security, CONTROL, true).expect("the directory");
        let listing = scope.spawn(|| engine.trails_held());
        std::thread::sleep(Duration::from_millis(300));
        Trail::open(&trails, Class::Security, CONTROL, None).expect("its META");
        drop(creating);
        let listed = listing
            .join()
            .expect("the listing")
            .expect("no unreadable trail");
        assert!(
            listed.contains(&(Class::Security, CONTROL.to_owned())),
            "{listed:?}"
        );
    });
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_clock_stepped_back_across_midnight_does_not_write_to_an_earlier_day() {
    let root = scratch("step-back");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let trails = trails_of(&volume);
    let midnight = (START as u64 / 86_400 + 1) * 86_400;
    let mut opened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    opened.append(bare(midnight + 10)).expect("after midnight");
    opened
        .append(bare(midnight - 10))
        .expect("the clock stepped back");
    let dir = trail::directory(&trails, Class::Operations, HOST, false).expect("trail");
    assert_eq!(
        trail::days(&dir).expect("listed"),
        vec![trail::day_name(midnight)],
        "both records in the later day"
    );
    // Reopened, the trail still writes no earlier than its last day.
    drop(opened);
    let mut reopened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    reopened.append(bare(midnight - 20)).expect("still back");
    assert_eq!(trail::days(&dir).expect("listed").len(), 1);
    assert_eq!(trail::verify(&dir).expect("verifies"), 3);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_trail_reopened_after_an_empty_last_day_continues_from_the_day_before() {
    let root = scratch("empty-day");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let trails = trails_of(&volume);
    let day = 86_400;
    let mut opened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    opened.append(bare(START as u64)).expect("appended");
    opened.append(bare(START as u64)).expect("appended");
    drop(opened);
    let dir = trail::directory(&trails, Class::Operations, HOST, false).expect("trail");
    // A crash after the next day's file was created and before its first record was whole.
    std::fs::write(
        dir.child_path(&trail::day_name(START as u64 + day)),
        &bare(START as u64 + day).encode().expect("encoded")[..10],
    )
    .expect("torn");
    let mut reopened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    assert_eq!(reopened.next_seq(), 2);
    reopened.append(bare(START as u64 + day)).expect("appended");
    assert_eq!(trail::verify(&dir).expect("verifies"), 3);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn without_a_pseudonym_root_a_principal_is_masked_in_the_trail() {
    let root = scratch("masked");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::Principal("alice@example.com")),
            None,
        )
        .expect("appended");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let day = dir.child_path(&trail::days(&dir).expect("listed")[0]);
    let bytes = std::fs::read(day).expect("read");
    assert!(
        !bytes.windows(5).any(|window| window == b"alice"),
        "the identifier reached the trail in clear"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_torn_final_record_is_cut_at_open_and_a_damaged_one_is_refused() {
    let root = scratch("torn");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    {
        let engine = open_engine(&volume, Arc::clone(&time));
        for target in ["a", "b"] {
            engine
                .append(
                    &AuditEvent::new("zone.created", Subject::System("catalog")).on(target),
                    None,
                )
                .expect("appended");
        }
    }
    let dir = trail::directory(
        &volume
            .host()
            .subdir(DIRECTORY, false)
            .expect("audit")
            .subdir(TRAILS, false)
            .expect("trails"),
        Class::Security,
        CONTROL,
        false,
    )
    .expect("trail");
    let day = trail::days(&dir).expect("listed").remove(0);
    let path = dir.child_path(&day);
    let whole = std::fs::read(&path).expect("read");
    std::fs::write(&path, &whole[..whole.len() - 5]).expect("torn");
    let engine = open_engine(&volume, Arc::clone(&time));
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")).on("c"),
            None,
        )
        .expect("the torn record is cut and the trail continues");
    assert_eq!(
        trail::verify(&dir).expect("verifies"),
        2,
        "a, then c in b's place"
    );
    drop(engine);
    // A complete item that is not a record: corruption, and the trail refuses.
    let mut damaged = std::fs::read(&path).expect("read");
    damaged.extend_from_slice(&[0xa1, 0x63, b'x', b'y', b'z', 0x01]);
    std::fs::write(&path, &damaged).expect("damaged");
    let engine = open_engine(&volume, time);
    let refused = engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")).on("d"),
            None,
        )
        .expect_err("a damaged trail refuses");
    assert!(refused.to_string().contains("does not read"), "{refused}");
    drop(engine);
    // An item whose damaged length runs past the end, with more bytes after it than any record
    // takes: corruption, not a torn write, and nothing is cut.
    let mut damaged = vec![0x5a, 0x7f, 0xff, 0xff, 0xff];
    damaged.resize(record::MAX_RECORD_BYTES + 16, 0);
    std::fs::write(&path, &damaged).expect("damaged");
    let refused = Trail::open(&trails_of(&volume), Class::Security, CONTROL, None)
        .expect_err("a damaged length refuses");
    assert!(refused.to_string().contains("not a record"), "{refused}");
    assert_eq!(
        std::fs::read(&path).expect("read"),
        damaged,
        "nothing was cut"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_text_shaped_like_a_secret_is_refused_and_an_ordinary_one_is_not() {
    for secret in [
        "Bearer abcdefgh",
        "basic dXNlcjpwYXNz",
        "Negotiate YIIBhwYGKwYBBQUCoII",
        "-----BEGIN PRIVATE KEY-----",
        "v4.public.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "v2.local.QAxIpVe-ECVNI1z4xQbm_qQYomyT3h8FtV8bxkz8pBJWkT8f7HtlOpbroPDEZUKop_vaglyp76CzYy375cHmKCW8e1CCkV0Lflu4GTDyXMqQdpZMM1E6OaoQW27gaRSvWBrR3IgbFIa0AkuUFw.UGFyYWdvbiBJbml0aWF0aXZlIEVudGVycHJpc2Vz",
        "ghp_0123456789abcdefghij",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-0123456789abcdefghij",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
        "eyJhbGciOiJIUzI1NiJ9..c2lnbmF0dXJl",
        "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
        "eyJhbGciOiJSU0EtT0FFUCJ9.a2V5.aXY.Y2lwaGVy.dGFn",
        "aBcDeFgH12.iJkLmNoP34.qRsTuVwX56",
    ] {
        assert!(looks_secret(secret), "{secret}");
    }
    for ordinary in [
        "controlplane.permguard.internal",
        "abcdefgh.ijklmnop.qrstuvwx",
        "zone/z1",
        "quota",
        "grant/0198f4cc",
        "bearer",
        "v4.json",
        "sk-1",
    ] {
        assert!(!looks_secret(ordinary), "{ordinary}");
    }
}

/// The Host-local `audit.pseudonym` root of these tests, at `v1`, owned by the stamp's Host.
fn local_pseudonyms() -> crate::secrets::HostLocal {
    crate::secrets::HostLocal::new(
        crate::secrets::Root::from_material(&[9u8; 32], "v1".parse().expect("v1")).expect("a root"),
        stamp().host_id,
    )
}

#[test]
fn a_principal_is_pseudonymised_per_resource() {
    let pseudonyms = pseudonym::ResourcePseudonyms::new(local_pseudonyms());
    let control = pseudonyms
        .pseudonym(CONTROL, "principal", "alice")
        .expect("derived");
    let data = pseudonyms.pseudonym(DATA, "principal", "alice");
    assert_ne!(
        Some(control.clone()),
        data,
        "tenant-scoped: no correlation across resources"
    );
    assert_eq!(
        Some(control.clone()),
        pseudonyms.pseudonym(CONTROL, "principal", " alice ")
    );
    assert!(
        control.starts_with("v1:") && control.len() == 3 + 32,
        "{control}"
    );
    // Golden vector, computed apart from this code (`contracts/vectors/secrets.py`'s functions):
    // `derive_host_local(root, owner, "audit.pseudonym", owner, "plane/control", 1)`, then
    // HMAC-SHA256(key, domain ‖ det-CBOR(["principal", "alice"]))[0..16] (WP-3.3).
    assert_eq!(control, "v1:ab18ff52a8b800fe04ceeeaced2af862");

    let root = scratch("pseudonym");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Engine::open(
        &volume,
        crate::audit::REGISTRY,
        stamp(),
        time,
        Some(pseudonym::ResourcePseudonyms::new(local_pseudonyms())),
    )
    .expect("opens");
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::Principal("alice")),
            None,
        )
        .expect("appended");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let record = trail::read_day(&dir, &trail::days(&dir).expect("listed")[0])
        .expect("read")
        .remove(0);
    assert_eq!(record.principal, control);
    assert!(!format!("{record:?}").contains("alice"));
    let _ = std::fs::remove_dir_all(root);
}

/// CL Core: an audit subject carries the issuer beside the identifier, in a field of its own and
/// in clear, while the identifier stays pseudonymised; a subject no token named carries none.
#[test]
fn a_principal_s_issuer_is_recorded_beside_it_and_survives_the_round_trip() {
    let root = scratch("issuer");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = Engine::open(
        &volume,
        crate::audit::REGISTRY,
        stamp(),
        time,
        Some(pseudonym::ResourcePseudonyms::new(local_pseudonyms())),
    )
    .expect("opens");
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::Principal("alice"))
                .issued_by(Some("https://ap.acme.com:8443")),
            None,
        )
        .expect("appended");
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::Principal("bob")),
            None,
        )
        .expect("appended");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let records = trail::read_day(&dir, &trail::days(&dir).expect("listed")[0]).expect("read");
    assert_eq!(
        records[0].issuer.as_deref(),
        Some("https://ap.acme.com:8443")
    );
    assert!(
        records[0].principal.starts_with("v1:"),
        "still pseudonymised"
    );
    assert_eq!(records[1].issuer, None, "no token named bob");
    let decoded =
        record::AuditRecord::decode(&records[0].encode().expect("encodes")).expect("decodes");
    assert_eq!(decoded, records[0]);
    let _ = std::fs::remove_dir_all(root);
}

// Checkpoints, anchors, reads and verification (WP-3.7).

const DAY: i64 = 86_400;

/// The volume's `host.operations` ring on `time`, with its first key.
fn operations_ring(volume: &Volume, time: Arc<TimeGuard>) -> Arc<crate::keys::ring::Ring> {
    operations_ring_rotating(volume, time, 3650)
}

/// [`operations_ring`], its key rotated every `days` days.
fn operations_ring_rotating(
    volume: &Volume,
    time: Arc<TimeGuard>,
    days: u64,
) -> Arc<crate::keys::ring::Ring> {
    use crate::keys::ring::{Policy, Ring};
    use permguard_core::KeyManager as _;
    use permguard_host_core::rings::HOST_OPERATIONS;
    let ring = Arc::new(
        Ring::open(
            volume,
            HOST_OPERATIONS,
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(days * 86_400),
                retain: Duration::from_secs(3650 * 86_400),
            },
            time,
        )
        .expect("the ring opens"),
    );
    ring.maintain().expect("the first key");
    ring
}

/// The keys `keys export` prints for the volume's `host.operations` ring.
fn keys_of(volume: &Volume) -> checkpoint::Keys {
    let dir = crate::keys::ring::directory(volume, permguard_host_core::rings::HOST_OPERATIONS)
        .expect("the ring directory");
    let document = crate::keys::ring::export(dir.path()).expect("exported");
    checkpoint::Keys::from_document(&document).expect("the keys read")
}

/// An engine sealing under the volume's `host.operations` ring.
fn sealing(volume: &Volume, time: Arc<TimeGuard>) -> (Engine, Arc<crate::keys::ring::Ring>) {
    let engine = open_engine(volume, Arc::clone(&time));
    let ring = operations_ring(volume, time);
    engine.seal_with(ring.clone());
    (engine, ring)
}

fn zone(engine: &Engine, target: &str) {
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")).on(target),
            None,
        )
        .expect("a security record");
}

fn start(engine: &Engine) {
    engine
        .append(
            &AuditEvent::new("server.start", Subject::System("host")),
            None,
        )
        .expect("an operations record");
}

fn period(offset: i64) -> String {
    trail::period_of(&trail::day_name((START + offset) as u64))
}

fn checkpoint_names(dir: &Dir) -> Vec<String> {
    checkpoint::ordered(
        dir.subdir(trail::CHECKPOINTS, false)
            .expect("checkpoints")
            .names()
            .expect("listed"),
    )
}

fn envelope(dir: &Dir, name: &str) -> Vec<u8> {
    dir.subdir(trail::CHECKPOINTS, false)
        .expect("checkpoints")
        .read(name)
        .expect("read")
        .expect("present")
}

fn report(dir: &Dir, class: Class, resource: &str, keys: &checkpoint::Keys) -> verify::TrailReport {
    verify::verify_trail(dir, class, &trail::resource_digest(resource), keys)
}

#[test]
fn a_new_day_seals_the_previous_one() {
    let root = scratch("seal-day");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, ring) = sealing(&volume, time);
    zone(&engine, "a");
    zone(&engine, "b");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    assert!(checkpoint_names(&dir).is_empty(), "the day has not ended");
    wall.jump(DAY);
    zone(&engine, "c");
    let names = checkpoint_names(&dir);
    assert_eq!(names, vec![format!("{}.cose", period(0))]);
    let keys = keys_of(&volume);
    let sealed = keys
        .verify(&envelope(&dir, &names[0]))
        .expect("verifies")
        .checkpoint;
    let first_day = trail::read_day(&dir, &trail::day_name(START as u64)).expect("read");
    assert_eq!(sealed.trail, "security:plane/control");
    assert_eq!(sealed.period, period(0));
    assert_eq!((sealed.first_seq, sealed.last_seq), (0, 1));
    assert_eq!(sealed.head_digest, first_day[1].digest().expect("digest"));
    assert_eq!(sealed.previous_checkpoint, checkpoint::no_checkpoint());
    assert_eq!(sealed.host_id, stamp().host_id);
    assert_eq!(sealed.key_set_epoch, ring.epoch());
    assert_eq!(sealed.created_at, (START + DAY) as u64);
    let found = report(&dir, Class::Security, CONTROL, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!(found.sealed_through, Some(period(0)));
    assert_eq!(found.unsealed, vec![period(DAY)]);
    assert_eq!((found.records, found.checkpoints), (3, 1));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_sweep_seals_a_day_that_ended_without_records() {
    let root = scratch("sweep");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let first = open_engine(&volume, Arc::clone(&time));
    zone(&first, "a");
    start(&first);
    drop(first);
    // The day ends with the process stopped; the next one sweeps at its start.
    wall.jump(DAY);
    let (engine, _ring) = sealing(&volume, time);
    let mut written = engine.sweep().expect("swept");
    written.sort();
    assert_eq!(written, vec![format!("{}.cose", period(0)); 2]);
    // Sealed once: the next interval, with nothing recorded, seals a silent checkpoint of each.
    let again = engine.sweep().expect("swept again");
    assert_eq!(again.len(), 2);
    assert!(
        again
            .iter()
            .all(|name| checkpoint::silent_at(name) == Some((START + DAY) as u64)),
        "{again:?}"
    );
    let keys = keys_of(&volume);
    for (class, resource) in [(Class::Security, CONTROL), (Class::Operations, HOST)] {
        let dir = engine.trail_dir(class, resource).expect("trail");
        let names = checkpoint_names(&dir);
        assert_eq!(names[0], format!("{}.cose", period(0)));
        assert_eq!(names.len(), 2, "{names:?}");
        let found = report(&dir, class, resource, &keys);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
        assert!(found.unsealed.is_empty());
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_on_demand_checkpoint_is_extended_by_the_days_seal() {
    let root = scratch("on-demand");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    zone(&engine, "a");
    zone(&engine, "b");
    let on_demand = engine
        .checkpoint(Class::Security, CONTROL)
        .expect("checkpointed")
        .expect("a checkpoint");
    assert_eq!(on_demand, format!("{}.1.cose", period(0)));
    assert_eq!(
        engine
            .checkpoint(Class::Security, CONTROL)
            .expect("checkpointed")
            .as_deref(),
        Some(on_demand.as_str()),
        "nothing new: the same checkpoint"
    );
    zone(&engine, "c");
    wall.jump(DAY);
    zone(&engine, "d");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let names = checkpoint_names(&dir);
    assert_eq!(
        names,
        vec![on_demand.clone(), format!("{}.cose", period(0))]
    );
    let keys = keys_of(&volume);
    let held = envelope(&dir, &on_demand);
    let seal = keys
        .verify(&envelope(&dir, &names[1]))
        .expect("verifies")
        .checkpoint;
    assert_eq!((seal.first_seq, seal.last_seq), (0, 2));
    assert_eq!(seal.previous_checkpoint, checkpoint::envelope_digest(&held));
    let found = report(&dir, Class::Security, CONTROL, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!(verify::verify_from(&dir, &held), Ok(3));
    assert!(
        engine.checkpoint(Class::Access, DATA).is_err(),
        "a trail that does not exist"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_rewritten_prefix_is_detected_from_an_older_checkpoint_alone() {
    let root = scratch("rewritten");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let ring = operations_ring(&volume, Arc::clone(&time));
    let history = |wall: &crate::time::ManualClock, time: Arc<TimeGuard>, targets: [&str; 3]| {
        let engine = open_engine(&volume, time);
        engine.seal_with(ring.clone());
        zone(&engine, targets[0]);
        zone(&engine, targets[1]);
        wall.jump(DAY);
        zone(&engine, targets[2]);
        wall.jump(DAY);
        zone(&engine, "d");
        engine
    };
    let engine = history(&wall, time, ["a", "b", "c"]);
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    // A verifier keeps the first day's seal outside the volume.
    let held = envelope(&dir, &format!("{}.cose", period(0)));
    assert_eq!(verify::verify_from(&dir, &held), Ok(3));
    drop(engine);

    // Someone holding the volume and its key rewrites the first day and everything after it:
    // a consistent chain, sealed again under the same key.
    std::fs::remove_dir_all(dir.path()).expect("the trail removed");
    let (rewall, retime) = guard();
    let rewritten = history(&rewall, retime, ["a", "x", "c"]);
    let dir = rewritten
        .trail_dir(Class::Security, CONTROL)
        .expect("trail");
    let keys = keys_of(&volume);
    let found = report(&dir, Class::Security, CONTROL, &keys);
    assert!(
        found.problems.is_empty(),
        "the volume alone cannot tell: {:?}",
        found.problems
    );
    let refused = verify::verify_from(&dir, &held).expect_err("the older checkpoint tells");
    assert!(refused.contains("rewritten"), "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// A witness that co-signs while it answers.
struct Witness {
    answering: std::sync::atomic::AtomicBool,
    asked: std::sync::atomic::AtomicUsize,
}

impl Witness {
    fn new(answering: bool) -> Arc<Self> {
        Arc::new(Self {
            answering: std::sync::atomic::AtomicBool::new(answering),
            asked: std::sync::atomic::AtomicUsize::new(0),
        })
    }
}

impl checkpoint::CheckpointWitness for Witness {
    fn cosign(&self, envelope: &[u8]) -> Result<Vec<u8>, String> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.answering.load(Ordering::SeqCst) {
            Ok(format!("witnessed {}", checkpoint::envelope_digest(envelope)).into_bytes())
        } else {
            Err("the witness did not answer in time".to_owned())
        }
    }
}

#[test]
fn a_witness_cosigns_each_checkpoint() {
    let root = scratch("witness");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    let witness = Witness::new(true);
    engine.witness_with(witness.clone());
    zone(&engine, "a");
    wall.jump(DAY);
    zone(&engine, "b");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let seal = format!("{}.cose", period(0));
    assert_eq!(
        witness.asked.load(Ordering::SeqCst),
        0,
        "never asked under the trail's lock"
    );
    engine.sweep().expect("swept");
    let held = dir.subdir(trail::CHECKPOINTS, false).expect("checkpoints");
    assert_eq!(
        held.read(&checkpoint::witness_name(&seal)).expect("read"),
        Some(
            format!(
                "witnessed {}",
                checkpoint::envelope_digest(&envelope(&dir, &seal))
            )
            .into_bytes()
        )
    );
    let on_demand = engine
        .checkpoint(Class::Security, CONTROL)
        .expect("checkpointed")
        .expect("a checkpoint");
    assert!(
        held.exists(&checkpoint::witness_name(&on_demand))
            .expect("looked"),
        "asked on demand at once"
    );
    let found = report(&dir, Class::Security, CONTROL, &keys_of(&volume));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!((found.checkpoints, found.witnessed), (2, 2));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_unanswered_witness_degrades_and_never_skips_the_checkpoint() {
    let root = scratch("witness-silent");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    let health = Health::new();
    engine.observe(health.clone());
    let witness = Witness::new(false);
    engine.witness_with(witness.clone());
    zone(&engine, "a");
    wall.jump(DAY);
    zone(&engine, "b");
    engine.sweep().expect("swept");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let seal = format!("{}.cose", period(0));
    assert_eq!(
        checkpoint_names(&dir),
        vec![seal.clone(), format!("{}.1.cose", period(DAY))],
        "sealed anyway, the interval's checkpoint of the open day beside it"
    );
    let held = dir.subdir(trail::CHECKPOINTS, false).expect("checkpoints");
    assert!(
        !held
            .exists(&checkpoint::witness_name(&seal))
            .expect("looked")
    );
    let degraded = |health: &Health| {
        health
            .lifecycle()
            .report(permguard_core::lifecycle::HOST)
            .degraded
            .iter()
            .any(|d| d.capability == WITNESS_CAPABILITY)
    };
    assert!(degraded(&health));
    witness.answering.store(true, Ordering::SeqCst);
    engine.sweep().expect("swept");
    assert!(
        held.exists(&checkpoint::witness_name(&seal))
            .expect("looked")
    );
    assert!(!degraded(&health), "restored once it answers");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn retention_deletes_only_sealed_days() {
    // Without a signer nothing is sealed, so nothing is deleted.
    let root = scratch("retention-unsealed");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let engine = open_engine(&volume, time);
    engine.retain_for(Duration::from_secs(2 * 86_400));
    for jump in [0, DAY, 4 * DAY] {
        wall.jump(jump);
        start(&engine);
    }
    let operations = engine.trail_dir(Class::Operations, HOST).expect("trail");
    assert_eq!(trail::days(&operations).expect("listed").len(), 3);
    assert_eq!(trail::anchor(&operations).expect("read"), None);
    drop(engine);
    let _ = std::fs::remove_dir_all(root);

    // Sealed, the days past the retention go, a `security` trail keeping every day.
    let root = scratch("retention-sealed");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    engine.retain_for(Duration::from_secs(2 * 86_400));
    for jump in [0, DAY, 4 * DAY] {
        wall.jump(jump);
        start(&engine);
        start(&engine);
        zone(&engine, "z");
    }
    let operations = engine.trail_dir(Class::Operations, HOST).expect("trail");
    let security = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    assert_eq!(
        trail::days(&operations).expect("listed"),
        vec![trail::day_name((START + 5 * DAY) as u64)]
    );
    assert_eq!(trail::days(&security).expect("listed").len(), 3);
    assert_eq!(
        checkpoint_names(&operations).len(),
        2,
        "checkpoints are never deleted"
    );
    let keys = keys_of(&volume);
    let found = report(&operations, Class::Operations, HOST, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!(found.first_seq, Some(4));
    assert_eq!(found.anchor.map(|anchor| anchor.low_watermark), Some(4));
    let found = report(&security, Class::Security, CONTROL, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_security_trail_is_kept_unless_its_retention_is_set() {
    let root = scratch("retention-security");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    engine.retain_security_for(Duration::from_secs(2 * 86_400));
    for jump in [0, DAY, 4 * DAY] {
        wall.jump(jump);
        zone(&engine, "z");
    }
    let security = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    assert_eq!(trail::days(&security).expect("listed").len(), 1);
    let anchor = trail::anchor(&security).expect("read").expect("an anchor");
    assert_eq!((anchor.low_watermark, anchor.through), (2, period(DAY)));
    let found = report(&security, Class::Security, CONTROL, &keys_of(&volume));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_anchor_is_written_before_a_prefix_goes_and_verifies() {
    let root = scratch("anchor");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let ring = operations_ring(&volume, time);
    let trails = trails_of(&volume);
    let mut opened = Trail::open(
        &trails,
        Class::Operations,
        HOST,
        Some(Duration::from_secs(2 * 86_400)),
    )
    .expect("opens");
    for offset in [0, 0, DAY, DAY, 5 * DAY] {
        opened
            .append(bare((START + offset) as u64))
            .expect("appended");
    }
    let today = trail::day_name((START + 5 * DAY) as u64);
    opened
        .seal_before(
            &today,
            ring.as_ref(),
            HostId::from_bytes([1; 16]),
            (START + 5 * DAY) as u64,
        )
        .expect("sealed");
    let dir = trail::directory(&trails, Class::Operations, HOST, false).expect("trail");
    // The anchor cannot be written: nothing goes.
    {
        let _failing =
            permguard_core::fault::inject(dir.path(), permguard_core::fault::Fault::WriteFails);
        assert!(opened.prune(&today, None).is_err());
    }
    assert_eq!(trail::days(&dir).expect("listed").len(), 3);
    assert_eq!(trail::anchor(&dir).expect("read"), None);
    // The anchor alone cannot be replaced, the day files still could be deleted: nothing goes
    // before the anchor stands.
    let blocked = dir.child_path(checkpoint::ANCHOR);
    std::fs::create_dir(&blocked).expect("a directory where the anchor goes");
    assert!(opened.prune(&today, None).is_err());
    assert_eq!(trail::days(&dir).expect("listed").len(), 3);
    std::fs::remove_dir(&blocked).expect("removed");
    let anchor = opened
        .prune(&today, None)
        .expect("pruned")
        .expect("an anchor");
    assert_eq!(trail::anchor(&dir).expect("read"), Some(anchor.clone()));
    assert_eq!(trail::days(&dir).expect("listed"), vec![today]);
    let seal = envelope(&dir, &format!("{}.cose", period(DAY)));
    assert_eq!(anchor.checkpoint, checkpoint::envelope_digest(&seal));
    assert_eq!((anchor.low_watermark, anchor.through), (4, period(DAY)));
    let keys = keys_of(&volume);
    let found = report(&dir, Class::Operations, HOST, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // The seal it names is gone: the anchor no longer verifies.
    std::fs::remove_file(
        dir.subdir(trail::CHECKPOINTS, false)
            .expect("checkpoints")
            .child_path(&format!("{}.cose", period(DAY))),
    )
    .expect("removed");
    let found = report(&dir, Class::Operations, HOST, &keys);
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains("anchor names a checkpoint")),
        "{:?}",
        found.problems
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_sealed_day_takes_no_record_when_the_clock_steps_back() {
    let root = scratch("sealed-closed");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let ring = operations_ring(&volume, time);
    let trails = trails_of(&volume);
    let mut opened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    opened.append(bare(START as u64)).expect("appended");
    let tomorrow = trail::day_name((START + DAY) as u64);
    opened
        .seal_before(
            &tomorrow,
            ring.as_ref(),
            HostId::from_bytes([1; 16]),
            (START + DAY) as u64,
        )
        .expect("sealed");
    opened.append(bare(START as u64 + 10)).expect("appended");
    let dir = trail::directory(&trails, Class::Operations, HOST, false).expect("trail");
    assert_eq!(
        trail::days(&dir).expect("listed"),
        vec![trail::day_name(START as u64), tomorrow],
        "the record goes to the day after the seal"
    );
    // Reopened, the trail still knows the day is closed.
    drop(opened);
    let mut reopened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    reopened.append(bare(START as u64 + 20)).expect("appended");
    assert_eq!(trail::days(&dir).expect("listed").len(), 2);
    let found = report(&dir, Class::Operations, HOST, &keys_of(&volume));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_sealed_day_that_goes_or_a_cut_tail_fails_verification_and_no_sequence_is_reused() {
    let root = scratch("sealed-gone");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, Arc::clone(&time));
    zone(&engine, "a");
    zone(&engine, "b");
    wall.jump(DAY);
    zone(&engine, "c");
    let on_demand = engine
        .checkpoint(Class::Security, CONTROL)
        .expect("checkpointed")
        .expect("a checkpoint");
    drop(engine);
    let dir =
        trail::directory(&trails_of(&volume), Class::Security, CONTROL, false).expect("trail");
    let keys = keys_of(&volume);
    // The last day, which an on-demand checkpoint covers, is deleted.
    std::fs::remove_file(dir.child_path(&trail::day_name((START + DAY) as u64))).expect("removed");
    let found = report(&dir, Class::Security, CONTROL, &keys);
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains(&on_demand) && problem.contains("gone")),
        "{:?}",
        found.problems
    );
    // Reopened, the trail continues after what its checkpoints sealed.
    let reopened = open_engine(&volume, Arc::clone(&time));
    zone(&reopened, "d");
    let last = trail::read_day(&dir, &trail::day_name((START + DAY) as u64)).expect("read");
    assert_eq!(last[0].seq, 3, "sequence 2 was sealed and is never reused");
    drop(reopened);
    // The first day, which its seal covers, is deleted.
    std::fs::remove_file(dir.child_path(&trail::day_name(START as u64))).expect("removed");
    let found = report(&dir, Class::Security, CONTROL, &keys);
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains("no anchor")),
        "{:?}",
        found.problems
    );
    let _ = std::fs::remove_dir_all(root);
}

/// An `operations` trail on a volume whose first two days retention deleted: records 0 to 3
/// gone, 4 and 5 kept on the sixth day.
fn pruned(tag: &str) -> (std::path::PathBuf, Engine, Arc<crate::time::ManualClock>) {
    let root = scratch(tag);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let engine = open_engine(&volume, Arc::clone(&time));
    engine.seal_with(operations_ring(&volume, time));
    engine.retain_for(Duration::from_secs(2 * 86_400));
    for jump in [0, DAY, 4 * DAY] {
        wall.jump(jump);
        start(&engine);
        start(&engine);
    }
    (root, engine, wall)
}

#[test]
fn a_read_states_the_retention_gap() {
    let (root, engine, _) = pruned("read-gap");
    let page = engine
        .read(Class::Operations, HOST, &query::Query::default())
        .expect("read");
    assert_eq!(
        page.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![4, 5]
    );
    assert_eq!(
        page.gaps,
        vec![query::Gap::Retention {
            below: 4,
            through: period(DAY)
        }]
    );
    assert_eq!((page.frontier, page.next), (6, None));
    // A read from the sixth day onwards does not reach the gap.
    let later = engine
        .read(
            Class::Operations,
            HOST,
            &query::Query {
                from: Some((START + 5 * DAY) as u64),
                ..query::Query::default()
            },
        )
        .expect("read");
    assert!(later.gaps.is_empty(), "{:?}", later.gaps);
    assert_eq!(later.records.len(), 2);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_export_states_the_retention_gap() {
    let (root, engine, _) = pruned("export-gap");
    let page = engine
        .export(Class::Operations, HOST, &query::Query::default())
        .expect("exported");
    assert_eq!(page.records.len(), 2);
    assert!(
        page.gaps.contains(&query::Gap::Retention {
            below: 4,
            through: period(DAY)
        }),
        "{:?}",
        page.gaps
    );
    assert_eq!(page.anchor.map(|anchor| anchor.low_watermark), Some(4));
    let held = engine
        .checkpoints(Class::Operations, HOST, None)
        .expect("listed");
    assert_eq!(
        held.files
            .iter()
            .map(|c| c.name.clone())
            .collect::<Vec<_>>(),
        vec![
            format!("{}.cose", period(0)),
            format!("{}.cose", period(DAY))
        ]
    );
    let one_day = engine
        .checkpoints(Class::Operations, HOST, Some(&period(DAY)))
        .expect("listed");
    assert_eq!((one_day.files.len(), one_day.omitted), (1, 0));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_export_keeps_its_frontier_while_records_arrive() {
    let root = scratch("frontier");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    for _ in 0..3 {
        start(&engine);
    }
    let one = |cursor: Option<String>| query::Query {
        limit: Some(1),
        cursor,
        ..query::Query::default()
    };
    let first = engine
        .export(Class::Operations, HOST, &one(None))
        .expect("exported");
    assert_eq!((first.records[0].seq, first.frontier), (0, 3));
    for _ in 0..2 {
        start(&engine);
    }
    let second = engine
        .export(Class::Operations, HOST, &one(first.next.clone()))
        .expect("exported");
    let third = engine
        .export(Class::Operations, HOST, &one(second.next.clone()))
        .expect("exported");
    assert_eq!(
        (second.records[0].seq, third.records[0].seq, third.frontier),
        (1, 2, 3)
    );
    assert_eq!(third.next, None, "the frontier holds");
    // A cursor altered, or issued for another query, is refused.
    let cursor = first.next.expect("a cursor");
    let mut altered = cursor.clone().into_bytes();
    altered[2] ^= 1;
    let altered = String::from_utf8(altered).expect("text");
    for refused in [
        engine.export(Class::Operations, HOST, &one(Some(altered))),
        engine.read(Class::Operations, HOST, &one(Some(cursor.clone()))),
        engine.export(Class::Security, HOST, &one(Some(cursor))),
    ] {
        assert!(
            matches!(refused, Err(query::QueryError::Cursor(_))),
            "{refused:?}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// WP-28.6: the next page of a query reaches another instance of the Host. Under a key drawn for
/// the process the other refuses the cursor; under the key a root every instance holds derives,
/// it answers the next page.
#[test]
fn a_cursor_opens_at_another_instance_under_the_shared_root() {
    let root = scratch("shared-cursors");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let one = |cursor: Option<String>| query::Query {
        limit: Some(1),
        cursor,
        ..query::Query::default()
    };
    let first = {
        let engine = open_engine(&volume, Arc::clone(&time));
        for _ in 0..3 {
            start(&engine);
        }
        engine
            .export(Class::Operations, HOST, &one(None))
            .expect("exported")
    };
    let other = open_engine(&volume, Arc::clone(&time));
    assert!(
        matches!(
            other.export(Class::Operations, HOST, &one(first.next.clone())),
            Err(query::QueryError::Cursor(_))
        ),
        "a key drawn for each process"
    );
    let shared_root = [7u8; 32];
    let issued = {
        let engine = open_engine(&volume, Arc::clone(&time));
        engine.cursors_from_root(&shared_root).expect("keyed");
        engine
            .export(Class::Operations, HOST, &one(None))
            .expect("exported")
    };
    let other = open_engine(&volume, Arc::clone(&time));
    other.cursors_from_root(&shared_root).expect("keyed");
    let next = other
        .export(Class::Operations, HOST, &one(issued.next.clone()))
        .expect("the next page, at the other instance");
    assert_eq!(next.records[0].seq, issued.records[0].seq + 1);
    // Another root is another key: its cursors open nowhere else.
    let elsewhere = open_engine(&volume, time);
    elsewhere.cursors_from_root(&[8u8; 32]).expect("keyed");
    assert!(matches!(
        elsewhere.export(Class::Operations, HOST, &one(issued.next)),
        Err(query::QueryError::Cursor(_))
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_read_states_records_missing_from_the_day_files() {
    let root = scratch("missing");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let engine = open_engine(&volume, time);
    for jump in [0, DAY, DAY] {
        wall.jump(jump);
        start(&engine);
    }
    let dir = engine.trail_dir(Class::Operations, HOST).expect("trail");
    std::fs::remove_file(dir.child_path(&trail::day_name((START + DAY) as u64))).expect("removed");
    let page = engine
        .read(Class::Operations, HOST, &query::Query::default())
        .expect("read");
    assert_eq!(page.gaps, vec![query::Gap::Missing { from: 1, to: 1 }]);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_read_skips_a_record_still_being_appended() {
    let root = scratch("read-race");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    start(&engine);
    start(&engine);
    let dir = engine.trail_dir(Class::Operations, HOST).expect("trail");
    // What a concurrent append has written so far: the first bytes of the next record.
    let day = trail::day_name(START as u64);
    let mut bytes = std::fs::read(dir.child_path(&day)).expect("read");
    bytes.extend_from_slice(&bare(START as u64).encode().expect("encoded")[..10]);
    std::fs::write(dir.child_path(&day), bytes).expect("written");
    let page = engine
        .read(Class::Operations, HOST, &query::Query::default())
        .expect("a live trail reads");
    assert_eq!(page.records.len(), 2);
    assert!(page.gaps.is_empty(), "{:?}", page.gaps);
    let _ = std::fs::remove_dir_all(root);
}

/// A signer that refuses the trail `refused` names while `refusing` holds.
struct Refusing {
    ring: Arc<crate::keys::ring::Ring>,
    refused: &'static str,
    refusing: std::sync::atomic::AtomicBool,
}

impl checkpoint::CheckpointSigner for Refusing {
    fn seal(&self, checkpoint: &mut checkpoint::Checkpoint) -> Result<Vec<u8>, String> {
        if self.refusing.load(Ordering::SeqCst) && checkpoint.trail == self.refused {
            return Err("the custody did not answer".to_owned());
        }
        self.ring.seal(checkpoint)
    }

    fn key_set_epoch(&self) -> u64 {
        self.ring.key_set_epoch()
    }
}

/// A Host's first start: the `host.operations` ring is open and registered as the signer before
/// the key service gives it its first key. Until then the engine awaits that key, which the sweep
/// at start waits for rather than log a seal that could not be made; once the ring holds a key,
/// the sweep seals what was recorded meanwhile.
#[test]
fn a_ring_without_its_first_key_is_awaited_not_failed() {
    use crate::keys::ring::{Policy, Ring};
    use permguard_core::KeyManager as _;
    use permguard_host_core::rings::HOST_OPERATIONS;
    let root = scratch("first-key");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, Arc::clone(&time));
    assert!(!engine.awaits_first_key(), "no signer, nothing awaited");
    let ring = Arc::new(
        Ring::open(
            &volume,
            HOST_OPERATIONS,
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3650 * 86_400),
                retain: Duration::from_secs(3650 * 86_400),
            },
            time,
        )
        .expect("the ring opens"),
    );
    engine.seal_with(ring.clone());
    start(&engine);
    assert!(engine.awaits_first_key(), "the ring has no key yet");

    ring.maintain().expect("the first key");
    assert!(!engine.awaits_first_key(), "the ring holds its first key");
    let written = engine.sweep().expect("swept");
    assert!(
        !written.is_empty(),
        "what was recorded before the first key is sealed"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_trail_that_seals_does_not_clear_another_ones_failure() {
    let root = scratch("seal-degraded");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let engine = open_engine(&volume, Arc::clone(&time));
    let signer = Arc::new(Refusing {
        ring: operations_ring(&volume, time),
        refused: "security:plane/control",
        refusing: std::sync::atomic::AtomicBool::new(true),
    });
    engine.seal_with(signer.clone());
    let health = Health::new();
    engine.observe(health.clone());
    let degraded = |health: &Health| {
        health
            .lifecycle()
            .report(permguard_core::lifecycle::HOST)
            .degraded
            .iter()
            .any(|d| d.capability == CHECKPOINT_CAPABILITY)
    };
    zone(&engine, "a");
    start(&engine);
    wall.jump(DAY);
    zone(&engine, "b");
    assert!(degraded(&health), "the security trail did not seal");
    start(&engine);
    assert!(
        degraded(&health),
        "the operations trail sealed, and the security one still has not"
    );
    signer.refusing.store(false, Ordering::SeqCst);
    engine.sweep().expect("swept");
    assert!(!degraded(&health), "restored once every trail sealed");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_checkpoint_by_a_revoked_key_stands_only_where_a_later_one_covers_it() {
    let root = scratch("revoked");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let other_root = scratch("revoked-other");
    let other = Volume::claim(&other_root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let first = operations_ring(&volume, Arc::clone(&time));
    let second = operations_ring(&other, time);
    let document = |volume: &Volume| -> serde_json::Value {
        let dir = crate::keys::ring::directory(volume, permguard_host_core::rings::HOST_OPERATIONS)
            .expect("the ring directory");
        serde_json::from_str(&crate::keys::ring::export(dir.path()).expect("exported"))
            .expect("json")
    };
    let (one, two) = (document(&volume), document(&other));
    let revoked_kid = one["keys"][0]["kid"].as_str().expect("kid").to_owned();
    let mut keys: Vec<serde_json::Value> = one["keys"].as_array().expect("keys").clone();
    keys.extend(two["keys"].as_array().expect("keys").iter().cloned());
    let keys = checkpoint::Keys::from_document(
        &serde_json::json!({ "keys": keys, "revoked": [{ "kid": revoked_kid }] }).to_string(),
    )
    .expect("the keys read");

    let trails = trails_of(&volume);
    let mut opened = Trail::open(&trails, Class::Operations, HOST, None).expect("opens");
    let day = |offset: i64| trail::day_name((START + offset) as u64);
    opened.append(bare(START as u64)).expect("appended");
    opened.append(bare((START + DAY) as u64)).expect("appended");
    opened
        .seal_before(
            &day(DAY),
            first.as_ref(),
            HostId::from_bytes([1; 16]),
            (START + DAY) as u64,
        )
        .expect("sealed by the key revoked later");
    let dir = trail::directory(&trails, Class::Operations, HOST, false).expect("trail");
    // Nothing by a key that is not revoked covers it yet.
    let found = report(&dir, Class::Operations, HOST, &keys);
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains("revoked since, and no checkpoint")),
        "{:?}",
        found.problems
    );
    // A later checkpoint by another key chains over it: a warning, no longer a failure.
    opened
        .append(bare((START + 2 * DAY) as u64))
        .expect("appended");
    opened
        .seal_before(
            &day(2 * DAY),
            second.as_ref(),
            HostId::from_bytes([1; 16]),
            (START + 2 * DAY) as u64,
        )
        .expect("sealed by a key that is not revoked");
    let found = report(&dir, Class::Operations, HOST, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!(found.warnings.len(), 1, "{:?}", found.warnings);
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(other_root);
}

#[test]
fn an_ended_day_whose_seal_is_gone_fails_verification() {
    let root = scratch("seal-gone");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    for jump in [0, DAY, DAY] {
        wall.jump(jump);
        start(&engine);
    }
    let dir = engine.trail_dir(Class::Operations, HOST).expect("trail");
    let keys = keys_of(&volume);
    let found = report(&dir, Class::Operations, HOST, &keys);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert_eq!(found.unsealed, vec![period(2 * DAY)], "only the last day");
    // The newest seal goes: the day it sealed has ended and now reads as unsealed.
    std::fs::remove_file(
        dir.subdir(trail::CHECKPOINTS, false)
            .expect("checkpoints")
            .child_path(&format!("{}.cose", period(DAY))),
    )
    .expect("removed");
    let found = report(&dir, Class::Operations, HOST, &keys);
    assert!(
        found
            .problems
            .iter()
            .any(|problem| problem.contains(&period(DAY)) && problem.contains("not sealed")),
        "{:?}",
        found.problems
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_prefix_rewritten_below_the_held_head_is_detected() {
    let root = scratch("prefix-below");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    zone(&engine, "a");
    zone(&engine, "b");
    wall.jump(DAY);
    zone(&engine, "c");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let held = envelope(&dir, &format!("{}.cose", period(0)));
    assert_eq!(verify::verify_from(&dir, &held), Ok(2));
    // Record 0 changes and record 1, the head the held checkpoint sealed, stays as it was.
    let path = dir.child_path(&trail::day_name(START as u64));
    let mut bytes = std::fs::read(&path).expect("read");
    let at = bytes.iter().position(|b| *b == b'a').expect("a letter a");
    bytes[at] = b'x';
    std::fs::write(&path, bytes).expect("altered");
    let refused = verify::verify_from(&dir, &held).expect_err("the chain into the head breaks");
    assert!(refused.contains("rewritten"), "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn every_trail_is_checkpointed_at_once_and_one_that_cannot_be_read_refuses_it() {
    let root = scratch("checkpoint-all");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_wall, time) = guard();
    assert!(
        !open_engine(&volume, Arc::clone(&time)).seals(),
        "no signer: nothing sealed"
    );
    let (engine, _ring) = sealing(&volume, time);
    assert!(engine.seals());
    assert_eq!(
        engine.checkpoint_all().expect("nothing to seal"),
        Vec::<String>::new()
    );
    zone(&engine, "a");
    start(&engine);
    let sealed = engine.checkpoint_all().expect("checkpointed");
    assert_eq!(sealed.len(), 2, "one per trail: {sealed:?}");
    let keys = keys_of(&volume);
    for (class, resource) in [(Class::Security, CONTROL), (Class::Operations, HOST)] {
        let dir = engine.trail_dir(class, resource).expect("trail");
        let names = checkpoint_names(&dir);
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with(&period(0)), "today's: {names:?}");
        assert!(sealed.contains(&names[0]), "{sealed:?} {names:?}");
        let found = report(&dir, class, resource, &keys);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
    }

    // A trail whose META.cbor does not read is never skipped: the sweep logs it, this refuses.
    let broken = trails_of(&volume)
        .path()
        .join("security")
        .join("0".repeat(64));
    std::fs::create_dir_all(&broken).expect("a trail directory");
    std::fs::write(broken.join(trail::META), b"not cbor").expect("written");
    assert!(engine.sweep().is_ok(), "the sweep goes on");
    let refused = engine.checkpoint_all().expect_err("an unreadable trail");
    assert!(refused.to_string().contains(&"0".repeat(64)), "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// An export floor a test sets: what the coordinator acknowledged of `operations:host`.
#[derive(Default)]
struct Floor(std::sync::Mutex<Option<Option<String>>>);

impl EgressFloor for Floor {
    fn acknowledged(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
    ) -> Option<Option<String>> {
        if space.is_some() || (class, resource) != (Class::Operations, HOST) {
            return None;
        }
        self.0.lock().expect("the floor").clone()
    }
}

/// WP-5.9: while a required task exports a trail, retention deletes a day only once the seal
/// that closes it is acknowledged; with nothing acknowledged nothing goes, and a trail no task
/// exports follows its retention alone.
#[test]
fn retention_waits_for_the_acknowledged_seal_of_an_exported_trail() {
    let root = scratch("retention-egress");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    let floor = Arc::new(Floor::default());
    *floor.0.lock().expect("the floor") = Some(None);
    engine.gate_retention_with(Arc::clone(&floor) as Arc<dyn EgressFloor>);
    engine.retain_for(Duration::from_secs(2 * 86_400));
    for jump in [0, DAY, 4 * DAY] {
        wall.jump(jump);
        start(&engine);
    }
    let operations = engine.trail_dir(Class::Operations, HOST).expect("trail");
    assert_eq!(
        trail::days(&operations).expect("listed").len(),
        3,
        "nothing acknowledged: nothing goes, past its retention or not"
    );

    // The first day's seal acknowledged: that day goes, the next waits.
    *floor.0.lock().expect("the floor") = Some(Some(format!("{}.cose", period(0))));
    engine.sweep().expect("swept");
    assert_eq!(
        trail::days(&operations).expect("listed"),
        vec![
            trail::day_name((START + DAY) as u64),
            trail::day_name((START + 5 * DAY) as u64)
        ]
    );

    // Exported by no required task: the retention alone.
    *floor.0.lock().expect("the floor") = None;
    engine.sweep().expect("swept");
    assert_eq!(
        trail::days(&operations).expect("listed"),
        vec![trail::day_name((START + 5 * DAY) as u64)]
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The `audit verify` report of the volume at `root`, with the keys the volume holds.
fn verified(root: &std::path::Path) -> verify::Report {
    verify::verify_directory(root, None, None).expect("verified")
}

/// BUG-0156: a trail removed whole, its sealed days, checkpoints and `META.cbor` with it, passed
/// verification where removing one of its days failed, and the Host recreated it at seq 0 without
/// a word.
#[test]
fn a_trail_deleted_whole_fails_verification_and_the_next_start_records_its_loss() {
    let root = scratch("deleted-whole");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, Arc::clone(&time));
    zone(&engine, "a");
    start(&engine);
    wall.jump(DAY);
    zone(&engine, "b");
    drop(engine);
    let before = verified(&root);
    assert!(before.sound(), "{}", before.render());
    assert!(before.warnings.is_empty(), "{}", before.render());

    let dir =
        trail::directory(&trails_of(&volume), Class::Security, CONTROL, false).expect("trail");
    std::fs::remove_dir_all(dir.path()).expect("removed");
    let after = verified(&root);
    assert!(!after.sound(), "{}", after.render());
    assert!(
        after.render().contains("deleted whole"),
        "{}",
        after.render()
    );

    // The next start says so in the Host's own security trail.
    let reopened = open_engine(&volume, Arc::clone(&time));
    let host =
        trail::directory(&trails_of(&volume), Class::Security, HOST, false).expect("security:host");
    let records = trail::read_day(&host, &trail::day_name((START + DAY) as u64)).expect("read");
    assert!(
        records
            .iter()
            .any(|record| record.action == AUDIT_TRAIL_LOST
                && record.target.as_deref() == Some("security:plane/control")),
        "{records:?}"
    );
    // The trail recreated at seq 0 does not bring back what was deleted.
    zone(&reopened, "c");
    drop(reopened);
    let recreated = verified(&root);
    assert!(!recreated.sound(), "{}", recreated.render());
    assert!(
        recreated
            .render()
            .contains("a Host found this trail deleted whole"),
        "{}",
        recreated.render()
    );
    // Found once: a later start records nothing more.
    drop(open_engine(&volume, Arc::clone(&time)));
    let again = trail::read_day(&host, &trail::day_name((START + DAY) as u64)).expect("read");
    assert_eq!(
        again
            .iter()
            .filter(|record| record.action == AUDIT_TRAIL_LOST)
            .count(),
        1
    );
    let _ = std::fs::remove_dir_all(root);
}

/// BUG-0156: the provisioning of a Host identity is the first record of `security:host`, so a
/// volume with an identity and without that trail lost it; a volume with no index is said to have
/// none.
#[test]
fn a_host_identity_without_its_security_trail_fails_verification() {
    let root = scratch("identity-no-trail");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let (engine, _ring) = sealing(&volume, Arc::clone(&time));
    start(&engine);
    drop(engine);
    let identity = volume
        .host()
        .subdir(crate::identity::DIRECTORY, true)
        .expect("identity");
    std::fs::write(identity.child_path(crate::identity::INIT), b"init").expect("written");
    std::fs::remove_dir_all(
        volume
            .host()
            .subdir(DIRECTORY, false)
            .and_then(|dir| dir.subdir(index::DIRECTORY, false))
            .expect("the index")
            .path(),
    )
    .expect("removed");
    let report = verified(&root);
    assert!(!report.sound(), "{}", report.render());
    let rendered = report.render();
    assert!(rendered.contains("holds a Host identity"), "{rendered}");
    assert!(
        rendered.contains("keeps no index of its trails"),
        "{rendered}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// BUG-0356: a creation killed between a trail's directory and its `META.cbor` leaves a directory
/// holding nothing, or only that file's temporary. The next start removes it, so the verifier
/// does not fail on a trail that never held a record; a directory holding anything else is left
/// for the verifier to report.
#[test]
fn a_start_removes_a_trail_whose_creation_stopped_before_its_meta() {
    let root = scratch("creation-stopped");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let (engine, _ring) = sealing(&volume, Arc::clone(&time));
    zone(&engine, "a");
    start(&engine);
    drop(engine);
    let security = trails_of(&volume).path().join("security");
    let empty = security.join("1".repeat(64));
    let temporary = security.join("2".repeat(64));
    let kept = security.join("3".repeat(64));
    for dir in [&empty, &temporary, &kept] {
        std::fs::create_dir_all(dir).expect("a trail directory");
    }
    std::fs::write(temporary.join(".tmp-0f"), b"half a META.cbor").expect("written");
    std::fs::write(kept.join("seg-00000000000000000001.pgj"), b"a record").expect("written");
    let before = verified(&root);
    assert!(!before.sound(), "{}", before.render());

    drop(open_engine(&volume, Arc::clone(&time)));
    assert!(!empty.exists(), "an empty trail directory is removed");
    assert!(
        !temporary.exists(),
        "one holding only a temporary is removed"
    );
    assert!(kept.exists(), "one holding anything else is kept");
    let after = verified(&root);
    let rendered = after.render();
    assert!(rendered.contains(&"3".repeat(64)), "{rendered}");
    assert!(!rendered.contains(&"1".repeat(64)), "{rendered}");
    assert!(!rendered.contains(&"2".repeat(64)), "{rendered}");

    std::fs::remove_dir_all(&kept).expect("removed");
    assert!(verified(&root).sound(), "{}", verified(&root).render());
    let _ = std::fs::remove_dir_all(root);
}

/// BUG-0078: a `META.cbor` really missing is said to be missing, not undecodable.
#[test]
fn a_missing_meta_is_reported_missing() {
    let root = scratch("meta-missing");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    zone(&engine, "a");
    let dir =
        trail::directory(&trails_of(&volume), Class::Security, CONTROL, false).expect("trail");
    std::fs::remove_file(dir.child_path(trail::META)).expect("removed");
    let error = engine.trails_held().expect_err("refused").to_string();
    assert!(error.contains("META.cbor is missing"), "{error}");
    assert!(!error.contains("CBOR:"), "{error}");
    drop(engine);
    let _ = std::fs::remove_dir_all(root);
}

/// BUG-0107: after an identity reset the checkpoints sealed before it are signed by the retired
/// ring's keys, which a verification with the volume's keys reads too, saying which ring signed.
#[test]
fn the_volume_keys_include_the_rings_an_identity_reset_retired() {
    let root = scratch("retired-ring");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, ring) = sealing(&volume, Arc::clone(&time));
    zone(&engine, "a");
    wall.jump(DAY);
    zone(&engine, "b");
    drop(engine);
    drop(ring);
    // What a reset does to the ring: it moves under `retired/<old host id>/`.
    let keys = volume
        .host()
        .subdir(crate::keys::ring::DIRECTORY, false)
        .expect("keys");
    let retired = keys
        .path()
        .join(crate::keys::ring::RETIRED)
        .join("old-host");
    std::fs::create_dir_all(&retired).expect("retired");
    std::fs::rename(
        keys.path().join(permguard_host_core::rings::set_of(
            permguard_host_core::rings::HOST_OPERATIONS,
        )),
        retired.join(permguard_host_core::rings::HOST_OPERATIONS),
    )
    .expect("moved");
    let (engine, _ring) = sealing(&volume, Arc::clone(&time));
    wall.jump(DAY);
    zone(&engine, "c");
    drop(engine);
    let report = verified(&root);
    assert!(report.sound(), "{}", report.render());
    let rendered = report.render();
    assert!(
        rendered.contains("(the ring retired with host old-host)"),
        "{rendered}"
    );
    assert!(rendered.contains("(this Host's ring)"), "{rendered}");
    let _ = std::fs::remove_dir_all(root);
}

/// BUG-0082: the last day file of a quiet trail was reported unsealed whatever its date, so its
/// seal could go and its records be rewritten. Once the day ended, its seal or a checkpoint up to
/// its last record must cover it.
#[test]
fn an_ended_last_day_without_its_seal_fails_verification() {
    let root = scratch("ended-last-day");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (_, time) = guard();
    let (engine, _ring) = sealing(&volume, Arc::clone(&time));
    zone(&engine, "a");
    let dir =
        trail::directory(&trails_of(&volume), Class::Security, CONTROL, false).expect("trail");
    let keys = keys_of(&volume);
    let digest = trail::resource_digest(CONTROL);
    let on = |today: &str| verify::verify_trail_on(&dir, Class::Security, &digest, &keys, today);

    // Today the day is open: unsealed, not failed.
    let open = on(&period(0));
    assert!(open.problems.is_empty(), "{:?}", open.problems);
    assert_eq!(open.unsealed, vec![period(0)]);

    // Ended, with nothing covering it: failed.
    let ended = on(&period(DAY));
    assert!(
        ended
            .problems
            .iter()
            .any(|problem| problem.contains("ended and nothing seals it")),
        "{:?}",
        ended.problems
    );

    // The checkpoint a stopping Host takes covers it up to its last record.
    engine.seal_on_stop();
    let stopped = on(&period(DAY));
    assert!(stopped.problems.is_empty(), "{:?}", stopped.problems);

    // That checkpoint deleted, the ended day fails again.
    for name in checkpoint_names(&dir) {
        std::fs::remove_file(
            dir.subdir(trail::CHECKPOINTS, false)
                .expect("checkpoints")
                .child_path(&name),
        )
        .expect("removed");
    }
    assert!(!on(&period(DAY)).problems.is_empty());
    drop(engine);
    let _ = std::fs::remove_dir_all(root);
}

/// Host Space Capabilities, Files on the volume: each space keeps its own trails under
/// `spaces/<plane_id>/audit/`, every record of a Plane naming its space's plane id, the Host's
/// own under `host/audit/` naming none; reads, listings and checkpoints reach each where it is,
/// and a space's trail deleted whole is found by that space's index.
#[test]
fn sec_023_each_space_keeps_its_own_trails_and_every_record_names_its_space() {
    let root = scratch("spaces");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let control = permguard_core::identifier::PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/billing",
    )
    .expect("an identifier");
    let opened = crate::spaces::open(
        &crate::spaces::VolumeSpaces::new(&volume),
        std::slice::from_ref(&control),
        1_800_000_000_000,
    )
    .expect("the registry");
    let space = opened.spaces.of(&control).expect("its space").clone();
    let (_, time) = guard();
    let engine = Engine::with_registry(&volume, TEST_REGISTRY, stamp(), Arc::clone(&time), None)
        .expect("opens");
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")),
            None,
        )
        .expect("a Plane's record");
    engine
        .append(
            &AuditEvent::new("server.start", Subject::System("host")),
            None,
        )
        .expect("the Host's record");
    let in_space = root
        .join(space.directory())
        .join(DIRECTORY)
        .join(TRAILS)
        .join("security")
        .join(trail::resource_digest(CONTROL));
    assert!(in_space.is_dir(), "the Plane's trail is in its space");
    assert!(
        !root
            .join("host/audit/trails/security")
            .join(trail::resource_digest(CONTROL))
            .exists(),
        "and nowhere else"
    );
    assert!(
        root.join("host/audit/trails/operations")
            .join(trail::resource_digest(HOST))
            .is_dir(),
        "the Host's own trail stays the Host's"
    );
    let page = engine
        .read(Class::Security, CONTROL, &query::Query::default())
        .expect("read where it is");
    assert_eq!(page.records.len(), 1);
    assert_eq!(
        page.records[0].plane_id,
        Some(*space.plane_id().as_bytes()),
        "the record names its space"
    );
    let host = engine
        .read(Class::Operations, HOST, &query::Query::default())
        .expect("read");
    assert_eq!(host.records[0].plane_id, None, "the Host's own names none");
    let mut held = engine.trails_held().expect("listed");
    held.sort();
    assert_eq!(
        held,
        vec![
            (Class::Security, CONTROL.to_owned()),
            (Class::Operations, HOST.to_owned()),
        ]
    );
    drop(engine);

    // A space's trail deleted whole: its space's index says so at the next start.
    std::fs::remove_dir_all(&in_space).expect("deleted");
    let reopened =
        Engine::with_registry(&volume, TEST_REGISTRY, stamp(), time, None).expect("reopens");
    assert_eq!(reopened.found_lost, vec![format!("security:{CONTROL}")]);
    let _ = std::fs::remove_dir_all(root);
}

/// Audit Plane ("The Host's trail: kept apart from each space's trail"; "One per Host": "but not
/// the Audit Plane's own space"): a coordinating space's registration record, an action the Host
/// records for whichever space does it, is kept in that space's own trail under its Plane's root,
/// naming its plane id, never in the Host's trail; one naming another space's Plane, no Plane or
/// no space is refused. The Audit Plane's own space keeps its trail, never shipped: the Host
/// ships its own trail and every other space's.
#[test]
fn a_coordinating_spaces_registration_is_recorded_in_its_own_trail_never_the_hosts() {
    let root = scratch("space-root");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identifier = |path: &str| {
        permguard_core::identifier::PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/{path}"
        ))
        .expect("an identifier")
    };
    let (control, audit) = (
        identifier("control-plane/billing"),
        identifier("audit-plane/default"),
    );
    let opened = crate::spaces::open(
        &crate::spaces::VolumeSpaces::new(&volume),
        &[control.clone(), audit.clone()],
        1_800_000_000_000,
    )
    .expect("the registry");
    let control = *opened
        .spaces
        .of(&control)
        .expect("its space")
        .plane_id()
        .as_bytes();
    let audit = *opened
        .spaces
        .of(&audit)
        .expect("its space")
        .plane_id()
        .as_bytes();
    let (_, time) = guard();
    let engine = open_engine(&volume, time);
    let recorded = |space: Option<[u8; 16]>, resource: Option<&str>| {
        let facts = [
            ("change", Fact::Text("registered")),
            ("after", Fact::Text("{}")),
            ("security_epoch", Fact::Uint(1)),
            ("security_number", Fact::Uint(1)),
        ];
        let mut event = AuditEvent::new(
            crate::registration::registrar::AUDIT_RECORDED,
            Subject::System("registrar"),
        )
        .in_operation(&[7; 16], AuditPhase::Intent)
        .with_facts(&facts);
        if let Some(space) = space {
            event = event.in_space(space);
        }
        if let Some(resource) = resource {
            event = event.in_resource(resource);
        }
        engine.record(&event, None)
    };
    let kept = recorded(Some(control), Some(CONTROL))
        .expect("kept in the Control Plane's space")
        .expect("a security record");
    assert_eq!(kept.trail, format!("security:{CONTROL}"));
    recorded(Some(audit), Some("plane/audit")).expect("kept in the Audit Plane's space");
    // A phase names its space and no resource: its space's own root.
    let phase = recorded(Some(control), None)
        .expect("kept under its space's root")
        .expect("a security record");
    assert_eq!(phase.trail, format!("security:{CONTROL}"));
    for (space, resource) in [
        (Some(control), Some("plane/audit")),
        (Some(audit), Some(CONTROL)),
        (Some(control), Some(HOST)),
        (Some(control), Some("plane/control/tenant/platform")),
        (Some([0x77; 16]), None),
        (None, Some(CONTROL)),
    ] {
        assert!(
            matches!(recorded(space, resource), Err(Refused::Resource(_))),
            "{space:?} {resource:?}: refused"
        );
    }
    // A mutation run in no space is the Host's own: it names no plane id, in the Host's trail.
    let own = recorded(None, None)
        .expect("the Host's own")
        .expect("a security record");
    assert_eq!(own.trail, format!("security:{HOST}"));
    let page = engine
        .read(Class::Security, CONTROL, &query::Query::default())
        .expect("read where it is");
    assert_eq!(page.records.len(), 2);
    assert_eq!(
        page.records[0].plane_id,
        Some(control),
        "it names its space"
    );
    assert_eq!(page.records[0].component, "control-plane");
    let host = engine
        .read(Class::Security, HOST, &query::Query::default())
        .expect("read");
    assert!(
        host.records.iter().all(|record| record.plane_id.is_none()),
        "the Host's trail holds no space's record"
    );
    engine
        .append(
            &AuditEvent::new("server.start", Subject::System("host")),
            None,
        )
        .expect("the Host's own record");
    engine.keep_unshipped(audit);
    let mut shipped: Vec<(Option<[u8; 16]>, String)> = engine
        .shipped_trails()
        .expect("listed")
        .held
        .into_iter()
        .map(|(apart, class, resource)| {
            (
                apart.or_else(|| engine.space_of(&resource)),
                format!("{}:{resource}", class.as_str()),
            )
        })
        .collect();
    shipped.sort();
    assert_eq!(
        shipped,
        vec![
            (None, format!("operations:{HOST}")),
            (None, format!("security:{HOST}")),
            (Some(control), format!("security:{CONTROL}")),
        ],
        "the Host's trails and the Control Plane's ship; the Audit Plane's own stays"
    );
    assert_eq!(engine.every_trail().expect("listed").len(), 4);
    // A space the trails do not run, of a Plane they run no space for, is kept under its Plane's
    // root where every record of that Plane is, the Host's own trail, naming its plane id; the
    // same space naming a Plane the trails keep for another space stays refused.
    let unrun = recorded(Some([0x77; 16]), Some("plane/data"))
        .expect("kept under its Plane's root")
        .expect("a security record");
    assert_eq!(unrun.trail, "security:plane/data");
    let kept = engine
        .read(Class::Security, "plane/data", &query::Query::default())
        .expect("read where it is");
    assert_eq!(kept.records.len(), 1);
    assert_eq!(
        kept.records[0].plane_id,
        Some([0x77; 16]),
        "it names its space"
    );
    assert!(matches!(
        recorded(Some([0x77; 16]), Some(CONTROL)),
        Err(Refused::Resource(_))
    ));
    drop(engine);
    let _ = std::fs::remove_dir_all(root);
}

/// Host Space Capabilities, Audit (`req1-iam-community.md`): two Planes of one kind on one Host,
/// `control-plane/billing` and `control-plane/payments`, each keep their own trails in their own
/// space, reached by the plane id their records name, since their resources, `plane/control/…`,
/// are the same; two Planes never share a trail. A record of the kind naming no space is the
/// Host's own, never one of theirs; a sweep and the checkpoints of the stop reach every trail.
#[test]
fn sec_018_two_planes_of_one_kind_keep_their_own_trails_by_plane_id() {
    let root = scratch("two-of-a-kind");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let identifier = |name: &str| {
        permguard_core::identifier::PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/control-plane/{name}"
        ))
        .expect("an identifier")
    };
    let (billing, payments) = (identifier("billing"), identifier("payments"));
    let opened = crate::spaces::open(
        &crate::spaces::VolumeSpaces::new(&volume),
        &[billing.clone(), payments.clone()],
        1_800_000_000_000,
    )
    .expect("the registry");
    let billing = opened.spaces.of(&billing).expect("its space").clone();
    let payments = opened.spaces.of(&payments).expect("its space").clone();
    let (_, time) = guard();
    let engine = Engine::with_registry(&volume, TEST_REGISTRY, stamp(), Arc::clone(&time), None)
        .expect("two spaces of one kind open");
    for space in [&billing, &payments] {
        engine
            .append(
                &AuditEvent::new("zone.created", Subject::System("catalog"))
                    .in_space(*space.plane_id().as_bytes()),
                None,
            )
            .expect("a Plane's record, in its space");
    }
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog")),
            None,
        )
        .expect("a record naming no space");
    let trail_in = |space: &crate::spaces::Space| {
        root.join(space.directory())
            .join(DIRECTORY)
            .join(TRAILS)
            .join("security")
            .join(trail::resource_digest(CONTROL))
    };
    let records_in = |space: &crate::spaces::Space| {
        Trail::open(
            &permguard_host_core::storage::Dir::open(
                &root.join(space.directory()).join(DIRECTORY).join(TRAILS),
            )
            .expect("the space's trails"),
            Class::Security,
            CONTROL,
            None,
        )
        .expect("its trail")
        .next_seq()
    };
    for space in [&billing, &payments] {
        assert!(trail_in(space).is_dir(), "{space:?}: its own trail");
        assert_eq!(records_in(space), 1, "{space:?}: its own record alone");
    }
    assert!(
        root.join("host/audit/trails/security")
            .join(trail::resource_digest(CONTROL))
            .is_dir(),
        "a record naming no space is the Host's own"
    );
    let page = engine
        .read(Class::Security, CONTROL, &query::Query::default())
        .expect("the Host's trail of the resource");
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].plane_id, None, "it names no space");
    assert_eq!(
        engine.trails_held().expect("listed"),
        vec![(Class::Security, CONTROL.to_owned())],
        "a class and a resource reach the Host's trail, never a space's kept apart"
    );
    engine
        .sweep()
        .expect("every trail swept, each space's included");
    drop(engine);

    let reopened = Engine::with_registry(&volume, TEST_REGISTRY, stamp(), time, None)
        .expect("reopens with both spaces");
    assert!(reopened.found_lost.is_empty(), "{:?}", reopened.found_lost);
    let _ = std::fs::remove_dir_all(root);
}

// Checkpoints at a fixed interval, and shipping to the Audit Plane (`req1-iam-community.md` Audit
// Plane; WP-19).

const HOUR: i64 = 3_600;

/// Audit Plane, Never silent: at every interval the sweep checkpoints every trail, one with
/// nothing recorded since its newest checkpoint with a silent checkpoint repeating its head; the
/// trail still verifies, and a reader sees one checkpoint per interval, so a missing one shows.
#[test]
fn a_trail_with_nothing_to_record_is_sealed_at_every_interval_and_still_verifies() {
    let root = scratch("interval");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, _ring) = sealing(&volume, time);
    zone(&engine, "a");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    // The first interval checkpoints the record.
    engine.sweep().expect("swept");
    assert_eq!(
        checkpoint_names(&dir),
        vec![format!("{}.0.cose", period(0))]
    );
    // Nothing recorded: every interval still seals one, silent, chained after it.
    wall.jump(HOUR);
    engine.sweep().expect("swept");
    wall.jump(HOUR);
    engine.sweep().expect("swept");
    let names = checkpoint_names(&dir);
    assert_eq!(names.len(), 3, "one checkpoint per interval: {names:?}");
    for (name, offset) in names[1..].iter().zip([HOUR, 2 * HOUR]) {
        assert_eq!(
            checkpoint::silent_at(name),
            Some((START + offset) as u64),
            "{name} is silent, sealed at its interval"
        );
        let silent = checkpoint::read_unverified(&envelope(&dir, name)).expect("reads");
        assert_eq!(
            (silent.first_seq, silent.last_seq),
            (0, 0),
            "it repeats the head"
        );
    }
    // A record after them is checkpointed as before, and a day that ends is sealed.
    zone(&engine, "b");
    engine.sweep().expect("swept");
    wall.jump(DAY);
    engine.sweep().expect("swept");
    let names = checkpoint_names(&dir);
    assert!(
        names.contains(&format!("{}.1.cose", period(0))),
        "{names:?}"
    );
    assert_eq!(
        names.last(),
        Some(&format!("{}.cose", period(0))),
        "the day's seal is that interval's checkpoint"
    );
    // The next interval, with nothing recorded, gets its silent checkpoint, of the new day.
    wall.jump(HOUR);
    engine.sweep().expect("swept");
    let names = checkpoint_names(&dir);
    let silent = names.last().expect("a checkpoint");
    assert_eq!(
        checkpoint::silent_at(silent),
        Some((START + 3 * HOUR + DAY) as u64),
        "{names:?}"
    );
    assert_eq!(
        checkpoint::parse_name(silent).map(|(day, _)| day),
        Some(period(DAY))
    );
    let verified = report(&dir, Class::Security, CONTROL, &keys_of(&volume));
    assert!(verified.problems.is_empty(), "{:?}", verified.problems);
    assert_eq!(verified.checkpoints, names.len());
    // Reopened, the trail continues from its newest checkpoint, the silent one.
    drop(engine);
    let reopened = open_engine(&volume, guard().1);
    reopened.seal_with(operations_ring(&volume, guard().1));
    zone(&reopened, "c");
    let verified = report(&dir, Class::Security, CONTROL, &keys_of(&volume));
    assert!(verified.problems.is_empty(), "{:?}", verified.problems);
    let _ = std::fs::remove_dir_all(root);
}

/// A silent checkpoint that does not repeat the head of the one before it is a problem: a
/// suppressed record cannot hide behind one.
#[test]
fn a_silent_checkpoint_that_skips_records_does_not_verify() {
    let root = scratch("interval-forged");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let (engine, ring) = sealing(&volume, time);
    zone(&engine, "a");
    engine.sweep().expect("swept");
    zone(&engine, "b");
    let dir = engine.trail_dir(Class::Security, CONTROL).expect("trail");
    let names = checkpoint_names(&dir);
    let newest = checkpoint::read_unverified(&envelope(&dir, &names[0])).expect("reads");
    // A checkpoint named silent and claiming the record 1 as its head.
    wall.jump(HOUR);
    let mut forged = checkpoint::Checkpoint {
        last_seq: 1,
        first_seq: 1,
        previous_checkpoint: checkpoint::envelope_digest(&envelope(&dir, &names[0])),
        created_at: (START + HOUR) as u64,
        ..newest
    };
    let sealed = checkpoint::CheckpointSigner::seal(ring.as_ref(), &mut forged).expect("signed");
    std::fs::write(
        dir.subdir(trail::CHECKPOINTS, false)
            .expect("checkpoints")
            .child_path(&checkpoint::silent_name(
                &period(HOUR),
                1,
                (START + HOUR) as u64,
            )),
        &sealed,
    )
    .expect("written");
    let verified = report(&dir, Class::Security, CONTROL, &keys_of(&volume));
    assert!(
        verified
            .problems
            .iter()
            .any(|problem| problem.contains("is silent and does not repeat the head")),
        "{:?}",
        verified.problems
    );
    let _ = std::fs::remove_dir_all(root);
}

mod shipping {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use permguard_core::BoxFuture;
    use permguard_core::identifier::PermguardId;
    use permguard_core::platform::{PlatformRecord, Predecessor, SharedPlane};

    use super::*;
    use crate::audit::ship::{
        Ack, AuditPlane, Batch, Destination, Shipped, ShippedFloor, ShippedStore, Shipper,
        Shipping, VolumeShipped,
    };
    use crate::refusal::Refusal;

    pub(super) const ZONE_ONE: &str = "plane/control/tenant/platform/profile/native/zone/z1";
    pub(super) const ZONE_TWO: &str = "plane/control/tenant/platform/profile/native/zone/z2";

    /// D-023: every `audit.ship` message names its Audit Plane by a typed identifier, spelled on
    /// the wire as before; a decode refuses one that is unnamed, of another kind or malformed. A
    /// batch the Audit Plane keeps names none, written as an empty text, and reads back as none.
    #[test]
    fn an_audit_ship_message_names_an_audit_plane_or_is_refused() {
        let named = "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        let batch = |audit_plane: Option<PermguardId>| Batch {
            audit_plane,
            trail: "operations:host".to_owned(),
            host_id: HostId::from_bytes([1; 16]),
            plane_id: None,
            tenant: "platform".to_owned(),
            zone: None,
            records: Vec::new(),
            seals: Vec::new(),
            anchor: None,
            handover: None,
        };
        let shipped = batch(Some(PermguardId::parse(named).expect("named")));
        let bytes = shipped.encode().expect("encodes");
        assert!(
            bytes
                .windows(named.len())
                .any(|window| window == named.as_bytes()),
            "the wire spelling is the canonical text"
        );
        assert_eq!(Batch::decode(&bytes).expect("decodes"), shipped);
        let kept = batch(None);
        assert_eq!(
            Batch::decode(&kept.encode().expect("encodes")).expect("decodes"),
            kept
        );
        let ack = |audit_plane: &str| {
            let good = Ack {
                audit_plane: PermguardId::parse(named).expect("named"),
                trail: "operations:host".to_owned(),
                through: None,
                seal: None,
                received_at: 1,
            }
            .encode()
            .expect("encodes");
            // The same bytes, the identifier's text replaced, padded to its length with spaces: a
            // CBOR text of the same length keeps the encoding valid.
            let at = good
                .windows(named.len())
                .position(|window| window == named.as_bytes())
                .expect("written");
            let mut bytes = good.clone();
            let padded = format!("{audit_plane:<width$}", width = named.len());
            bytes[at..at + named.len()].copy_from_slice(padded.as_bytes());
            Ack::decode(&bytes)
        };
        assert!(ack(named).is_ok());
        for refused in [
            "permguard://cluster.local/global/local-region/platform/audit-plane",
            "permguard://cluster.local/global/local-region/platform/data-plane/default",
            "permguard://cluster.local/global/local-region/platform/audit-plane/Default",
        ] {
            let error = ack(refused).expect_err(refused);
            assert!(
                error.0.contains("not an Audit Plane's identifier"),
                "{refused}: {}",
                error.0
            );
        }
    }

    /// The registry of these tests: a numbered security mutation of the Control Plane, as the
    /// process's numbered actions are, an ordinary one, and the Host's own.
    pub(super) const REGISTRY: &[ActionSchema] = &[
        ActionSchema {
            action: "assignments.changed",
            class: Class::Security,
            root: CONTROL,
            facts: &[
                ("plane_id", FactType::Text(36)),
                ("security_epoch", FactType::Uint),
                ("security_number", FactType::Uint),
            ],
            max_bytes: 8 * 1024,
            phases: false,
        },
        action("zone.created", Class::Security, CONTROL),
        action("server.start", Class::Operations, HOST),
        ActionSchema {
            action: crate::restore::reconcile::HANDOVER,
            class: Class::Security,
            root: CONTROL,
            facts: &[
                ("audit_plane", FactType::Text(2048)),
                ("checkpoint", FactType::Text(80)),
            ],
            max_bytes: 8 * 1024,
            phases: false,
        },
        ActionSchema {
            action: "assignments.crossed",
            class: Class::Security,
            root: CONTROL,
            facts: &[
                ("plane_id", FactType::Text(36)),
                ("security_epoch", FactType::Uint),
                ("security_number", FactType::Uint),
                ("crossed_epoch", FactType::Uint),
                ("crossed_number", FactType::Uint),
            ],
            max_bytes: 8 * 1024,
            phases: false,
        },
        ActionSchema {
            action: crate::restore::AUDIT_RISK_ACCEPTED,
            class: Class::Security,
            root: SPACE,
            facts: &[
                ("plane_id", FactType::Text(36)),
                ("security_epoch", FactType::Uint),
                ("security_number", FactType::Uint),
                ("crossed_epoch", FactType::Uint),
                ("crossed_number", FactType::Uint),
                ("reason", FactType::Text(512)),
            ],
            max_bytes: 8 * 1024,
            phases: false,
        },
        ActionSchema {
            action: crate::restore::AUDIT_EPOCH_OPENED,
            class: Class::Security,
            root: SPACE,
            facts: &[
                ("plane_id", FactType::Text(36)),
                ("security_epoch", FactType::Uint),
                ("security_number", FactType::Uint),
                ("crossed_epoch", FactType::Uint),
                ("crossed_number", FactType::Uint),
            ],
            max_bytes: 8 * 1024,
            phases: false,
        },
        // A mutation as its operation writes it: whole before it is made, then how it ended.
        ActionSchema {
            action: "scopes.recorded",
            class: Class::Security,
            root: CONTROL,
            facts: &[
                ("plane_id", FactType::Text(36)),
                ("security_epoch", FactType::Uint),
                ("security_number", FactType::Uint),
            ],
            max_bytes: 8 * 1024,
            phases: true,
        },
        super::super::mutation("scopes.changed", CONTROL),
    ];

    /// A trail as an Audit Plane keeps it: by the space that wrote it, and its name.
    type KeptKey = (Option<[u8; 16]>, String);

    /// What an Audit Plane keeps of one trail.
    #[derive(Default)]
    pub(super) struct Kept {
        through: Option<u64>,
        head: Option<Digest>,
        seal: Option<Digest>,
        pub(super) records: Vec<record::AuditRecord>,
        pub(super) seals: usize,
        sealed: Vec<Digest>,
        /// The handover the trail started with here, when it was handed over.
        pub(super) handover: Option<record::AuditRecord>,
    }

    /// An Audit Plane that follows the `audit.ship` contract of `contracts/cbor/audit.json`: it
    /// reads every batch from the bytes the contract gives it, refuses one naming another Audit
    /// Plane, keeps each trail's records in order, chained, and its seals verified under the
    /// Host's `host.operations` keys and chained, before it acknowledges; a batch it kept already
    /// is acknowledged again, a record that does not continue the trail is a fork.
    pub(super) struct StandIn {
        identifier: String,
        keys: checkpoint::Keys,
        pub(super) refusing: Mutex<Option<&'static str>>,
        pub(super) kept: Mutex<BTreeMap<KeptKey, Kept>>,
        received: Mutex<Vec<(Shipper, Batch)>>,
    }

    impl StandIn {
        pub(super) fn new(identifier: &str, keys: checkpoint::Keys) -> Self {
            Self {
                identifier: identifier.to_owned(),
                keys,
                refusing: Mutex::new(None),
                kept: Mutex::new(BTreeMap::new()),
                received: Mutex::new(Vec::new()),
            }
        }

        pub(super) fn received(&self) -> Vec<(Shipper, Batch)> {
            self.received.lock().expect("held").clone()
        }

        pub(super) fn kept_records(&self, plane_id: Option<[u8; 16]>, trail: &str) -> Vec<u64> {
            self.kept
                .lock()
                .expect("held")
                .get(&(plane_id, trail.to_owned()))
                .map(|kept| kept.records.iter().map(|record| record.seq).collect())
                .unwrap_or_default()
        }

        fn keep(
            &self,
            destination: &Destination,
            shipper: Shipper,
            sent: &Batch,
        ) -> Result<Ack, Refusal> {
            let refused = |code: &'static str, reason: String| Refusal { code, reason };
            let invalid =
                |reason: String| refused(permguard_core::codes::common::INVALID_ARGUMENT, reason);
            if let Some(code) = *self.refusing.lock().expect("held") {
                return Err(refused(code, "the Audit Plane refuses for now".to_owned()));
            }
            // What reaches the Audit Plane is the contract's bytes.
            let bytes = sent.encode().map_err(|error| invalid(error.0))?;
            let batch = Batch::decode(&bytes).map_err(|error| invalid(error.0))?;
            self.received
                .lock()
                .expect("held")
                .push((shipper, batch.clone()));
            if batch.audit_plane.as_ref().map(PermguardId::as_str) != Some(self.identifier.as_str())
                || destination.audit_plane.to_string() != self.identifier
            {
                return Err(refused(
                    permguard_core::codes::iam::INFRASTRUCTURE_MISMATCH,
                    format!("a batch for {:?}", batch.audit_plane),
                ));
            }
            let expected_space = match shipper {
                Shipper::Host => None,
                Shipper::Space(plane_id) => Some(plane_id),
            };
            if batch.plane_id != expected_space {
                return Err(invalid("a trail shipped by another space".to_owned()));
            }
            let (_, resource) = batch.trail.split_once(':').expect("class:resource");
            let parsed = permguard_core::authz::Resource::parse(resource).expect("a resource");
            let tenant = parsed.filed_under().to_string();
            if batch.tenant != tenant || batch.zone.as_deref() != parsed.zone_id() {
                return Err(invalid("the batch names another tenant or zone".to_owned()));
            }
            let mut kept = self.kept.lock().expect("held");
            let trail = kept
                .entry((batch.plane_id, batch.trail.clone()))
                .or_default();
            let first = batch
                .records
                .first()
                .map(|first| record::AuditRecord::decode(first))
                .transpose()
                .map_err(|e| invalid(e.to_string()))?;
            // A batch that carries nothing, of a trail it keeps nothing of, is a gap too.
            if trail.head.is_none() && first.is_none() {
                return Err(refused(
                    permguard_core::codes::common::CONFLICT,
                    "nothing of the trail is kept".to_owned(),
                ));
            }
            // A trail handed over starts with the record after the checkpoint its handover names:
            // the one the batch carries, or its first record.
            let handover = match &batch.handover {
                Some(handover) => Some(
                    record::AuditRecord::decode(handover).map_err(|e| invalid(e.to_string()))?,
                ),
                None => first
                    .clone()
                    .filter(|first| first.action == crate::audit::HANDOVER),
            };
            if trail.head.is_none()
                && let (Some(handover), Some(first)) = (handover, first)
            {
                let Some(record::FactValue::Text(checkpoint)) =
                    handover.facts.get(crate::audit::HANDOVER_CHECKPOINT)
                else {
                    return Err(invalid("a handover without its checkpoint".to_owned()));
                };
                trail.through = first.seq.checked_sub(1);
                trail.head = Some(first.previous.clone());
                trail.seal = Some(Digest::parse(checkpoint).map_err(|e| invalid(e.to_string()))?);
                trail.handover = Some(handover);
            }
            for bytes in &batch.records {
                let record =
                    record::AuditRecord::decode(bytes).map_err(|e| invalid(e.to_string()))?;
                if record.trail != batch.trail
                    || record.host_id != batch.host_id
                    || record.plane_id != batch.plane_id
                {
                    return Err(invalid("a record of another trail".to_owned()));
                }
                let next = trail.through.map_or(0, |through| through + 1);
                if record.seq < next {
                    continue;
                }
                // A batch past what it keeps is a gap, as the Audit Plane answers one.
                if record.seq > next {
                    return Err(refused(
                        permguard_core::codes::common::CONFLICT,
                        format!("the records {next} to {} are not kept", record.seq - 1),
                    ));
                }
                let continues = match &trail.head {
                    Some(head) => record.previous == *head,
                    None => record.seq == 0 && record.previous == record::genesis(),
                };
                if record.seq != next || !continues {
                    return Err(refused(
                        permguard_core::codes::stream::FORK,
                        format!("record {} does not continue the trail", record.seq),
                    ));
                }
                trail.head = Some(record.digest().map_err(|e| invalid(e.to_string()))?);
                trail.through = Some(record.seq);
                trail.records.push(record);
            }
            let mut last_seal = trail.seal.as_ref().map(|digest| *digest.raw());
            for envelope in &batch.seals {
                let digest = checkpoint::envelope_digest(envelope);
                last_seal = Some(*digest.raw());
                if trail.seal.as_ref() == Some(&digest) || trail.sealed.contains(&digest) {
                    continue;
                }
                let signed = self.keys.verify(envelope).map_err(invalid)?;
                let previous = trail.seal.clone().unwrap_or_else(checkpoint::no_checkpoint);
                if signed.checkpoint.trail != batch.trail
                    || signed.checkpoint.previous_checkpoint != previous
                    || trail
                        .through
                        .is_none_or(|through| signed.checkpoint.last_seq > through)
                {
                    return Err(refused(
                        permguard_core::codes::stream::FORK,
                        "a seal that does not continue the trail".to_owned(),
                    ));
                }
                trail.sealed.push(digest.clone());
                trail.seal = Some(digest);
                trail.seals += 1;
            }
            Ok(Ack {
                audit_plane: PermguardId::parse(&self.identifier).expect("an Audit Plane"),
                trail: batch.trail,
                through: trail.through,
                seal: last_seal,
                received_at: 0,
            })
        }
    }

    impl AuditPlane for StandIn {
        fn ship<'a>(
            &'a self,
            destination: &'a Destination,
            shipper: Shipper,
            batch: &'a Batch,
        ) -> BoxFuture<'a, Result<Ack, Refusal>> {
            Box::pin(async move { self.keep(destination, shipper, batch) })
        }

        fn heartbeat<'a>(
            &'a self,
            _destination: &'a Destination,
            heartbeat: &'a crate::audit::ship::Heartbeat,
        ) -> BoxFuture<'a, Result<crate::audit::ship::HeartbeatAck, Refusal>> {
            Box::pin(async move {
                Ok(crate::audit::ship::HeartbeatAck {
                    audit_plane: PermguardId::parse(&self.identifier).expect("an Audit Plane"),
                    host_id: heartbeat.host_id,
                    received_at: 0,
                    kept: Vec::new(),
                })
            })
        }
    }

    pub(super) fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
            .block_on(future)
    }

    fn identifier(path: &str) -> PermguardId {
        PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/{path}"
        ))
        .expect("parses")
    }

    /// The partition's record, its active Audit Plane `audit` after the ones `history` lists.
    pub(super) fn record_naming(audit: &str, history: &[&str]) -> PlatformRecord {
        let base = crate::platform::testing::record("https://localhost:8443").expect("a record");
        crate::platform::document::sealed(
            identifier("platform-plane"),
            permguard_core::platform::development_infrastructure(),
            base.authority().clone(),
            SharedPlane {
                identifier: identifier(audit),
                peer: "https://localhost:5445".to_owned(),
                url: "https://localhost:9443".to_owned(),
                history: history
                    .iter()
                    .map(|path| Predecessor {
                        identifier: identifier(path),
                        url: "https://localhost:9443".to_owned(),
                    })
                    .collect(),
            },
            base.inventory().clone(),
        )
        .expect("sealed")
    }

    struct Fixture {
        root: std::path::PathBuf,
        volume: Volume,
        wall: Arc<crate::time::ManualClock>,
        engine: Arc<Engine>,
        shipped: Arc<VolumeShipped>,
        shipping: Shipping,
        space: [u8; 16],
    }

    /// A Host running the Control Plane `billing` in its space, sealing under its
    /// `host.operations` ring.
    fn fixture(tag: &str) -> Fixture {
        let root = scratch(tag);
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let control = identifier("control-plane/billing");
        let opened = crate::spaces::open(
            &crate::spaces::VolumeSpaces::new(&volume),
            std::slice::from_ref(&control),
            1_800_000_000_000,
        )
        .expect("the registry");
        let space = *opened
            .spaces
            .of(&control)
            .expect("its space")
            .plane_id()
            .as_bytes();
        let (wall, time) = guard();
        let engine = Arc::new(
            Engine::with_registry(&volume, REGISTRY, stamp(), Arc::clone(&time), None)
                .expect("opens"),
        );
        engine.seal_with(operations_ring(&volume, time));
        let shipped = Arc::new(VolumeShipped::new(&root));
        let shipping = Shipping::new(
            Arc::clone(&engine),
            Arc::clone(&shipped) as Arc<dyn ShippedStore>,
            stamp().host_id,
        );
        Fixture {
            root,
            volume,
            wall,
            engine,
            shipped,
            shipping,
            space,
        }
    }

    pub(super) fn numbered(engine: &Engine, resource: &str, number: u64) {
        let number_text = number.to_string();
        let facts = [
            (
                "plane_id",
                Fact::Text("0198f2aa-0000-7000-8000-000000000002"),
            ),
            ("security_epoch", Fact::Uint(0)),
            ("security_number", Fact::Uint(number)),
        ];
        engine
            .append(
                &AuditEvent::new("assignments.changed", Subject::System("authority"))
                    .in_resource(resource)
                    .on(&number_text)
                    .with_facts(&facts),
                None,
            )
            .expect("a numbered record");
    }

    pub(super) fn plain(engine: &Engine, resource: &str) {
        engine
            .append(
                &AuditEvent::new("zone.created", Subject::System("catalog")).in_resource(resource),
                None,
            )
            .expect("a record");
    }

    /// Audit Plane, ordered: a record the Host wrote before its trail signed names no key, which
    /// the Audit Plane keeps past a batch's last seal only when a key it registered verifies it;
    /// the shipper holds such a record back, seals the trail once it signs, and sends the record
    /// with the seal that covers it, never a batch the Audit Plane would refuse `forged`.
    #[test]
    fn a_record_that_names_no_key_leaves_only_with_the_seal_that_covers_it() {
        const AUDIT: &str =
            "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        let root = scratch("ship-keyless");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let control = identifier("control-plane/billing");
        let opened = crate::spaces::open(
            &crate::spaces::VolumeSpaces::new(&volume),
            std::slice::from_ref(&control),
            1_800_000_000_000,
        )
        .expect("the registry");
        let space = *opened
            .spaces
            .of(&control)
            .expect("its space")
            .plane_id()
            .as_bytes();
        let (_, time) = guard();
        let engine = Arc::new(
            Engine::with_registry(&volume, REGISTRY, stamp(), Arc::clone(&time), None)
                .expect("opens"),
        );
        let shipping = Shipping::new(
            Arc::clone(&engine),
            Arc::new(VolumeShipped::new(&root)) as Arc<dyn ShippedStore>,
            stamp().host_id,
        );
        let ring = operations_ring(&volume, Arc::clone(&time));
        let record = record_naming("audit-plane/default", &[]);
        let trail = format!("security:{ZONE_ONE}");
        // Written before the trail signs: no key.
        plain(&engine, ZONE_ONE);
        let audit = StandIn::new(AUDIT, keys_of(&volume));
        block_on(shipping.pass(&record, &audit)).expect("a pass");
        assert!(
            audit
                .received()
                .iter()
                .all(|(_, batch)| batch.trail != trail),
            "a record no key verifies waits for its seal"
        );
        // The trail signs: the pass that holds the record back seals it, and the next one sends
        // it with the seal covering it.
        engine.seal_with(ring);
        block_on(shipping.pass(&record, &audit)).expect("a pass");
        assert!(
            audit
                .received()
                .iter()
                .all(|(_, batch)| batch.trail != trail),
            "held back until its seal is written"
        );
        block_on(shipping.pass(&record, &audit)).expect("a pass");
        let sent: Vec<Batch> = audit
            .received()
            .into_iter()
            .filter(|(_, batch)| batch.trail == trail)
            .map(|(_, batch)| batch)
            .collect();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].records.len(), 1);
        assert_eq!(sent[0].seals.len(), 1, "its seal leaves with it");
        assert_eq!(audit.kept_records(Some(space), &trail), vec![0]);
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Restore and clone (`audit_rollback`): an Audit Plane restored from an older backup refuses
    /// as a gap the batch right after what it acknowledged, and answers a heartbeat keeping less
    /// than it acknowledged; the Host finds the trail rolled back, with what was acknowledged, and
    /// keeps that acknowledgement: the loss is reported, never rebuilt.
    #[test]
    fn an_audit_plane_that_keeps_less_than_it_acknowledged_is_found_rolled_back() {
        const AUDIT: &str =
            "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        let f = fixture("ship-rollback");
        let record = record_naming("audit-plane/default", &[]);
        let trail = format!("security:{ZONE_ONE}");
        plain(&f.engine, ZONE_ONE);
        let first = StandIn::new(AUDIT, keys_of(&f.volume));
        let pass = block_on(f.shipping.pass(&record, &first)).expect("a pass");
        assert!(pass.rolled_back.is_empty(), "{pass:?}");
        assert!(
            pass.acknowledged.contains(&(Some(f.space), trail.clone())),
            "{pass:?}"
        );

        // The same Audit Plane, restored from a backup taken before it kept anything.
        let restored = StandIn::new(AUDIT, keys_of(&f.volume));
        plain(&f.engine, ZONE_ONE);
        let pass = block_on(f.shipping.pass(&record, &restored)).expect("a pass");
        let rolled = pass
            .rolled_back
            .iter()
            .find(|rolled| rolled.trail == trail)
            .expect("the zone's trail found rolled back");
        assert_eq!(rolled.plane_id, Some(f.space));
        assert_eq!(rolled.acknowledged, Some(0), "what it acknowledged before");
        let kept = |through| crate::audit::ship::HeartbeatAck {
            audit_plane: permguard_core::identifier::PermguardId::parse(AUDIT)
                .expect("an Audit Plane"),
            host_id: stamp().host_id,
            received_at: 0,
            kept: vec![crate::audit::ship::TrailKept {
                trail: trail.clone(),
                plane_id: Some(f.space),
                through,
            }],
        };
        let found = f.shipping.rolled_back(&kept(None)).expect("read");
        assert_eq!(
            found.len(),
            1,
            "a heartbeat's answer keeping none: {found:?}"
        );
        assert_eq!((found[0].acknowledged, found[0].kept), (Some(0), None));
        assert!(
            f.shipping
                .rolled_back(&kept(Some(0)))
                .expect("read")
                .is_empty(),
            "kept as acknowledged"
        );
        assert!(
            f.shipping
                .rolled_back(&crate::audit::ship::HeartbeatAck {
                    audit_plane: permguard_core::identifier::PermguardId::parse(
                        "permguard://cluster.local/global/local-region/platform/audit-plane/2027",
                    )
                    .expect("an Audit Plane"),
                    ..kept(None)
                })
                .expect("read")
                .is_empty(),
            "another Audit Plane acknowledged nothing of it"
        );
        // Never rebuilt: the acknowledgement stays what the Audit Plane said before.
        let held = f.shipped.load().expect("kept");
        assert_eq!(
            held.of(Shipper::Space(f.space), &trail)
                .and_then(|acked| acked.through),
            Some(0)
        );
    }

    /// Audit Plane (One per Host, One trail, Kept first, Message): every trail, the Host's own
    /// and each space's, goes to the Audit Plane the platform record names, by the space that
    /// wrote it or by the Host, each batch one trail with its tenant and zone, records and seals
    /// in order; the Host keeps what the Audit Plane acknowledged and ships from there.
    #[test]
    fn every_trail_goes_to_the_audit_plane_the_record_names_by_whoever_wrote_it() {
        let f = fixture("ship-every");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        plain(&f.engine, ZONE_ONE);
        start(&f.engine);
        f.engine.sweep().expect("sealed");
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!(
            (pass.shipped, pass.behind, pass.waiting),
            (2, 0, 0),
            "{pass:?}"
        );
        let received = audit.received();
        let zone_batch = received
            .iter()
            .find(|(_, batch)| batch.trail == format!("security:{ZONE_ONE}"))
            .expect("the zone's trail");
        assert_eq!(
            zone_batch.0,
            Shipper::Space(f.space),
            "by the space that wrote it"
        );
        assert_eq!(zone_batch.1.plane_id, Some(f.space));
        assert_eq!(zone_batch.1.tenant, "platform");
        assert_eq!(zone_batch.1.zone.as_deref(), Some("z1"));
        assert_eq!(
            (zone_batch.1.records.len(), zone_batch.1.seals.len()),
            (1, 1)
        );
        let host_batch = received
            .iter()
            .find(|(_, batch)| batch.trail == format!("operations:{HOST}"))
            .expect("the Host's own trail");
        assert_eq!(host_batch.0, Shipper::Host, "the Host's own, by the Host");
        assert_eq!(host_batch.1.plane_id, None);
        assert_eq!(host_batch.1.tenant, "platform");
        assert_eq!(host_batch.1.zone, None);
        // Kept: the next pass ships what came since, and nothing twice.
        let kept = f.shipped.load().expect("kept");
        let acked = kept
            .of(Shipper::Space(f.space), &format!("security:{ZONE_ONE}"))
            .expect("acknowledged");
        assert_eq!(
            acked.audit_plane.as_str(),
            "permguard://cluster.local/global/local-region/platform/audit-plane/default"
        );
        assert_eq!(acked.through, Some(0));
        plain(&f.engine, ZONE_ONE);
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!(pass.shipped, 1);
        let last = audit.received().last().cloned().expect("a batch");
        assert_eq!(last.1.records.len(), 1, "only the record not acknowledged");
        assert_eq!(last.1.seals.len(), 0, "no seal covers it yet");
        assert_eq!(
            audit.kept_records(Some(f.space), &format!("security:{ZONE_ONE}")),
            vec![0, 1]
        );
        // The interval seals it, and the seal follows.
        f.wall.jump(HOUR);
        f.engine.sweep().expect("sealed");
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert!(pass.shipped >= 1, "{pass:?}");
        assert!(
            audit
                .received()
                .iter()
                .rev()
                .any(|(_, batch)| batch.trail == format!("security:{ZONE_ONE}")
                    && batch.seals.len() == 1)
        );
        // Nothing new beyond the silent seals: they leave too, and nothing is sent twice.
        let before = audit.received().len();
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.shipped, pass.behind), (0, 0), "{pass:?}");
        assert_eq!(audit.received().len(), before);
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// A trail whose `META.cbor` does not read is named by its digest, unmeasured and shipped no
    /// further; the other trails ship and are measured, but for the security numbers, one of which
    /// it may hold.
    #[test]
    fn a_trail_that_does_not_say_what_it_is_of_stops_no_other() {
        let f = fixture("ship-unnamed");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        plain(&f.engine, ZONE_ONE);
        plain(&f.engine, ZONE_TWO);
        numbered(&f.engine, ZONE_TWO, 1);
        start(&f.engine);
        let digest = trail::resource_digest(ZONE_ONE);
        let audit_dir = f.volume.root().join(format!(
            "spaces/{}/audit/trails/security/{digest}/META.cbor",
            permguard_host_core::ids::PlaneId::from_bytes(f.space)
        ));
        let meta = std::fs::read(&audit_dir).expect("its META.cbor");
        std::fs::write(&audit_dir, b"damaged").expect("damaged");

        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.behind, pass.stuck), (2, 2), "{pass:?}");
        assert_eq!(pass.unreadable.len(), 1, "{pass:?}");
        assert_eq!(pass.unreadable[0].trail, format!("security:{digest}"));
        assert_eq!(
            audit.kept_records(Some(f.space), &format!("security:{ZONE_TWO}")),
            [0],
            "the ordinary record leaves, the number waits"
        );
        assert_eq!(
            audit.kept_records(None, &format!("operations:{HOST}")),
            [0],
            "the Host's own ships"
        );
        let lag = crate::audit::lag::ShipLag::new(
            Arc::clone(&f.engine),
            Arc::clone(&f.shipped) as Arc<dyn ShippedStore>,
            START as u64,
        );
        let lags = lag.measure(START as u64 + 4);
        assert_eq!(lags.ingestion, Some(4), "the number's: {lags:?}");
        assert_eq!(lags.unmeasured.len(), 1, "{lags:?}");

        std::fs::write(&audit_dir, meta).expect("put back");
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.behind, pass.unreadable.len()), (0, 0), "{pass:?}");
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// The audit objectives' measures (CL Memberships: Audit Plane ingestion, acknowledgement and
    /// silence): a record or a seal no Audit Plane acknowledged is behind by its age, none once the
    /// Audit Plane keeps it; the silence counts from the start until the shipper tells an
    /// acknowledgement, then from it.
    #[test]
    fn the_trails_are_measured_against_what_the_audit_plane_acknowledged() {
        let f = fixture("ship-lag");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        let started = u64::try_from(START).expect("positive");
        let lag = crate::audit::lag::ShipLag::new(
            Arc::clone(&f.engine),
            Arc::clone(&f.shipped) as Arc<dyn ShippedStore>,
            started,
        );
        plain(&f.engine, ZONE_ONE);
        start(&f.engine);
        f.engine.sweep().expect("sealed");
        let behind = lag.measure(started + 100);
        assert_eq!(
            behind.ingestion,
            Some(100),
            "the first record, written at the start"
        );
        assert_eq!(
            behind.acknowledgement,
            Some(100),
            "its seal, made at the start"
        );
        assert_eq!(behind.silence, 100, "silent since the start");

        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!(pass.behind, 0, "{pass:?}");
        lag.acknowledged(started + 120);
        let caught_up = lag.measure(started + 130);
        assert_eq!(
            (
                caught_up.ingestion,
                caught_up.acknowledgement,
                caught_up.silence
            ),
            (None, None, 10)
        );

        // A record written later and not shipped is behind by its own age.
        f.wall.jump(HOUR);
        plain(&f.engine, ZONE_ONE);
        let now = started + u64::try_from(HOUR).expect("positive") + 5;
        let later = lag.measure(now);
        assert_eq!(later.ingestion, Some(5));
        assert_eq!(later.acknowledgement, None, "no seal covers it yet");
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// Restore and clone (the batch cut), across a space's trails: a security record leaves only
    /// once every number below it is acknowledged or earlier in its batch, the ordinary records
    /// after the cut waiting with it; the lowest number not acknowledged always leaves, so the
    /// pass ends with every trail caught up.
    #[test]
    fn sec_027_a_security_record_leaves_only_after_every_lower_number_of_its_space() {
        let f = fixture("ship-order");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        // Zone two holds 1 and 3, zone one holds 2: listed first, zone one waits for 1.
        numbered(&f.engine, ZONE_TWO, 1);
        numbered(&f.engine, ZONE_ONE, 2);
        plain(&f.engine, ZONE_ONE);
        numbered(&f.engine, ZONE_TWO, 3);
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!(pass.behind, 0, "{pass:?}");
        // The order the Audit Plane received the numbers in.
        let mut arrived = Vec::new();
        for (_, batch) in audit.received() {
            for bytes in &batch.records {
                let record = record::AuditRecord::decode(bytes).expect("a record");
                if let Some(FactValue::Uint(number)) = record.facts.get("security_number") {
                    arrived.push(*number);
                }
            }
        }
        assert_eq!(
            arrived,
            vec![1, 2, 3],
            "never a number before the ones below it"
        );
        let zone_one = format!("security:{ZONE_ONE}");
        let first_of_zone_one = audit
            .received()
            .into_iter()
            .find(|(_, batch)| batch.trail == zone_one)
            .expect("zone one shipped");
        assert_eq!(
            first_of_zone_one.1.records.len(),
            2,
            "the ordinary record after 2 left with it"
        );
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// Audit Plane (Backpressure, Kept by the Host): a batch refused or unanswered is never
    /// dropped: the trail is behind, and the next pass sends it again; an Audit Plane that is not
    /// the one named refuses it `infrastructure_mismatch`.
    #[test]
    fn a_refused_batch_is_kept_and_sent_again_at_the_next_pass() {
        let f = fixture("ship-refused");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        plain(&f.engine, ZONE_ONE);
        *audit.refusing.lock().expect("held") = Some(permguard_core::codes::common::UNAVAILABLE);
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.shipped, pass.behind), (0, 1), "{pass:?}");
        assert_eq!(pass.stuck, 0, "not reached: {pass:?}");
        assert_eq!(
            pass.refused[0].1.code,
            permguard_core::codes::common::UNAVAILABLE
        );
        // Refused by an Audit Plane that answers, it may be for ever: the Host is still heard.
        *audit.refusing.lock().expect("held") = Some(permguard_core::codes::stream::STREAM_FORKED);
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.behind, pass.stuck), (1, 1), "{pass:?}");
        assert_eq!(
            f.shipped.load().expect("kept"),
            Shipped::default(),
            "nothing acknowledged"
        );
        *audit.refusing.lock().expect("held") = None;
        let pass = block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.shipped, pass.behind), (1, 0), "{pass:?}");
        assert_eq!(
            audit.kept_records(Some(f.space), &format!("security:{ZONE_ONE}")),
            vec![0]
        );
        // An Audit Plane the record does not name refuses what is shipped toward the named one.
        let other = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/other",
            keys_of(&f.volume),
        );
        plain(&f.engine, ZONE_ONE);
        let pass = block_on(f.shipping.pass(&record, &other)).expect("a pass");
        assert_eq!(
            pass.refused[0].1.code,
            permguard_core::codes::iam::INFRASTRUCTURE_MISMATCH
        );
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// Changing the Audit Plane, as a Host sees it: once its record names a successor, nothing
    /// more goes to the Audit Plane before it, now in `history`; a trail that one acknowledged is
    /// handed over to the active one, its handover record written in the trail and carried by its
    /// first batch there, with everything after the checkpoint the old one acknowledged; a trail it
    /// never shipped starts at the active one from its first record; once every trail is the
    /// active one's, the old one is released.
    #[test]
    fn sec_047_nothing_more_goes_to_an_audit_plane_in_the_history_and_its_trails_are_handed_over() {
        let f = fixture("ship-succession");
        let old = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        plain(&f.engine, ZONE_ONE);
        let pass = block_on(
            f.shipping
                .pass(&record_naming("audit-plane/default", &[]), &old),
        )
        .expect("a pass");
        assert_eq!(pass.shipped, 1);
        // The successor is named, the old one moved to the head of `history`.
        let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
        let new = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/2027",
            keys_of(&f.volume),
        );
        plain(&f.engine, ZONE_ONE);
        start(&f.engine);
        let before = old.received().len();
        // During the barrier the active one is not reached: nothing ships, nothing is lost.
        *new.refusing.lock().expect("held") = Some(permguard_core::codes::common::UNAVAILABLE);
        let pass = block_on(f.shipping.pass(&succession, &new)).expect("a pass");
        assert_eq!(pass.waiting, 1, "the trail handed over waits: {pass:?}");
        assert!(pass.released.is_empty(), "{pass:?}");
        *new.refusing.lock().expect("held") = None;
        let pass = block_on(f.shipping.pass(&succession, &new)).expect("a pass");
        assert_eq!(old.received().len(), before, "nothing more to the old one");
        assert_eq!(pass.waiting, 0, "{pass:?}");
        assert_eq!(
            pass.released,
            vec![
                "permguard://cluster.local/global/local-region/platform/audit-plane/default"
                    .to_owned()
            ],
            "every trail is the active one's: the old one is released"
        );
        let mut new_trails: Vec<(String, bool)> = new
            .received()
            .into_iter()
            .map(|(_, batch)| {
                assert_eq!(
                    batch.audit_plane.as_ref().map(|id| id.as_str()),
                    Some("permguard://cluster.local/global/local-region/platform/audit-plane/2027")
                );
                (batch.trail, batch.handover.is_some())
            })
            .collect();
        new_trails.sort();
        assert_eq!(
            new_trails,
            vec![
                (format!("operations:{HOST}"), false),
                (format!("security:{ZONE_ONE}"), true),
            ],
            "a trail never shipped starts from its first record, the other from its handover"
        );
        // The old one acknowledged no seal: the trail is handed over from its first record, the
        // handover naming the old Audit Plane and no checkpoint, written once in the trail.
        let handover = new
            .kept
            .lock()
            .expect("held")
            .get(&(Some(f.space), format!("security:{ZONE_ONE}")))
            .and_then(|kept| kept.handover.clone())
            .expect("the handover");
        assert_eq!(
            handover.facts.get(crate::audit::HANDOVER_AUDIT_PLANE),
            Some(&record::FactValue::Text(
                "permguard://cluster.local/global/local-region/platform/audit-plane/default"
                    .to_owned()
            ))
        );
        assert_eq!(
            handover.facts.get(crate::audit::HANDOVER_CHECKPOINT),
            Some(&record::FactValue::Text(
                checkpoint::no_checkpoint().to_string()
            ))
        );
        assert_eq!(
            new.kept_records(Some(f.space), &format!("security:{ZONE_ONE}")),
            vec![0, 1, 2],
            "every record of the trail, the handover last, is at the new one"
        );
        let page = f
            .engine
            .read(Class::Security, ZONE_ONE, &query::Query::default())
            .expect("read");
        assert_eq!(
            page.records
                .iter()
                .filter(|record| record.action == crate::audit::HANDOVER)
                .count(),
            1,
            "one handover, written once"
        );
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// Audit Plane (Retention): a day goes only once the seal that closes it is acknowledged,
    /// and nothing while none is.
    #[test]
    fn a_day_is_deleted_only_once_its_seal_is_acknowledged() {
        let f = fixture("ship-retention");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        f.engine
            .retain_security_for(std::time::Duration::from_secs(DAY as u64));
        f.engine.gate_retention_with(Arc::new(ShippedFloor(
            Arc::clone(&f.shipped) as Arc<dyn ShippedStore>
        )));
        plain(&f.engine, ZONE_ONE);
        let dir = f
            .engine
            .trail_dir(Class::Security, ZONE_ONE)
            .expect("trail");
        let first_day = trail::day_name(START as u64);
        // Three days later the first is past its retention and sealed, and not acknowledged.
        f.wall.jump(3 * DAY);
        plain(&f.engine, ZONE_ONE);
        f.engine.sweep().expect("swept");
        assert!(
            trail::days(&dir).expect("days").contains(&first_day),
            "kept while its seal is not acknowledged"
        );
        let pass = block_on(
            f.shipping
                .pass(&record_naming("audit-plane/default", &[]), &audit),
        )
        .expect("a pass");
        assert_eq!(pass.behind, 0, "{pass:?}");
        f.engine.sweep().expect("swept");
        assert!(
            !trail::days(&dir).expect("days").contains(&first_day),
            "deleted once acknowledged"
        );
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// Host Space Capabilities and Audit Plane (One per Host): two Planes of one kind on one Host,
    /// `control-plane/billing` and `control-plane/payments`, keep their trails of one resource
    /// apart, and each ships its own, by its space, with its own records; the Host's trail of
    /// that resource goes by the Host. What each acknowledged is what retention reads for its
    /// trail alone.
    #[test]
    fn sec_018_two_planes_of_one_kind_ship_each_its_own_trail_by_its_space() {
        let root = scratch("ship-apart");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let (billing, payments) = (
            identifier("control-plane/billing"),
            identifier("control-plane/payments"),
        );
        let opened = crate::spaces::open(
            &crate::spaces::VolumeSpaces::new(&volume),
            &[billing.clone(), payments.clone()],
            1_800_000_000_000,
        )
        .expect("the registry");
        let space_of = |identifier: &PermguardId| {
            *opened
                .spaces
                .of(identifier)
                .expect("its space")
                .plane_id()
                .as_bytes()
        };
        let (billing, payments) = (space_of(&billing), space_of(&payments));
        let (_, time) = guard();
        let engine = Arc::new(
            Engine::with_registry(&volume, REGISTRY, stamp(), Arc::clone(&time), None)
                .expect("opens"),
        );
        engine.seal_with(operations_ring(&volume, time));
        let shipped = Arc::new(VolumeShipped::new(&root));
        let shipping = Shipping::new(
            Arc::clone(&engine),
            Arc::clone(&shipped) as Arc<dyn ShippedStore>,
            stamp().host_id,
        );
        for (space, records) in [(billing, 1), (payments, 2)] {
            for _ in 0..records {
                engine
                    .append(
                        &AuditEvent::new("zone.created", Subject::System("catalog"))
                            .in_resource(ZONE_ONE)
                            .in_space(space),
                        None,
                    )
                    .expect("a Plane's record, in its space");
            }
        }
        plain(&engine, ZONE_ONE);
        engine.sweep().expect("sealed");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&volume),
        );
        let pass = block_on(shipping.pass(&record_naming("audit-plane/default", &[]), &audit))
            .expect("a pass");
        assert_eq!((pass.behind, pass.waiting), (0, 0), "{pass:?}");
        let trail = format!("security:{ZONE_ONE}");
        for (shipper, plane_id, records) in [
            (Shipper::Space(billing), Some(billing), vec![0]),
            (Shipper::Space(payments), Some(payments), vec![0, 1]),
            (Shipper::Host, None, vec![0]),
        ] {
            let batch = audit
                .received()
                .into_iter()
                .find(|(by, batch)| *by == shipper && batch.trail == trail)
                .unwrap_or_else(|| panic!("{shipper:?} ships its own trail"));
            assert_eq!(batch.1.plane_id, plane_id, "{shipper:?}");
            assert_eq!(audit.kept_records(plane_id, &trail), records, "{shipper:?}");
        }
        let floor = ShippedFloor(Arc::clone(&shipped) as Arc<dyn ShippedStore>);
        let kept = shipped.load().expect("kept");
        for space in [billing, payments] {
            let sealed = kept
                .of(Shipper::Space(space), &trail)
                .and_then(|acked| acked.seal.as_ref().map(|(name, _)| name.clone()));
            assert!(sealed.is_some(), "its seal acknowledged");
            assert_eq!(
                floor.acknowledged(Some(space), Class::Security, ZONE_ONE),
                Some(sealed),
                "retention reads what its own space's trail acknowledged"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A trail whose `META.cbor` does not read, kept apart in its space, holds back the numbers of
    /// that space alone: those of the Plane of its kind beside it leave.
    #[test]
    fn sec_027_an_unreadable_trail_of_a_known_space_holds_back_no_number_of_another() {
        let root = scratch("ship-unnamed-apart");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let planes = [
            identifier("control-plane/billing"),
            identifier("control-plane/payments"),
        ];
        let opened = crate::spaces::open(
            &crate::spaces::VolumeSpaces::new(&volume),
            &planes,
            1_800_000_000_000,
        )
        .expect("the registry");
        let [billing, payments] = planes.map(|plane| {
            let space = opened.spaces.of(&plane).expect("its space");
            *space.plane_id().as_bytes()
        });
        let (_, time) = guard();
        let engine = Arc::new(
            Engine::with_registry(&volume, REGISTRY, stamp(), Arc::clone(&time), None)
                .expect("opens"),
        );
        engine.seal_with(operations_ring(&volume, time));
        let shipping = Shipping::new(
            Arc::clone(&engine),
            Arc::new(VolumeShipped::new(&root)) as Arc<dyn ShippedStore>,
            stamp().host_id,
        );
        for space in [billing, payments] {
            let plane_id = permguard_host_core::ids::PlaneId::from_bytes(space).to_string();
            for resource in [ZONE_ONE, ZONE_TWO] {
                let facts = [
                    ("plane_id", Fact::Text(plane_id.as_str())),
                    ("security_epoch", Fact::Uint(0)),
                    (
                        "security_number",
                        Fact::Uint(1 + u64::from(resource == ZONE_TWO)),
                    ),
                ];
                engine
                    .append(
                        &AuditEvent::new("assignments.changed", Subject::System("authority"))
                            .in_resource(resource)
                            .in_space(space)
                            .with_facts(&facts),
                        None,
                    )
                    .expect("a numbered record");
            }
        }
        std::fs::write(
            root.join(format!(
                "spaces/{}/audit/trails/security/{}/META.cbor",
                permguard_host_core::ids::PlaneId::from_bytes(billing),
                trail::resource_digest(ZONE_ONE)
            )),
            b"damaged",
        )
        .expect("damaged");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&volume),
        );
        let pass = block_on(shipping.pass(&record_naming("audit-plane/default", &[]), &audit))
            .expect("a pass");
        assert_eq!((pass.behind, pass.stuck), (2, 2), "{pass:?}");
        assert_eq!(pass.unreadable[0].plane_id, Some(billing), "{pass:?}");
        let kept = |space| audit.kept_records(Some(space), &format!("security:{ZONE_TWO}"));
        assert_eq!(kept(payments), [0], "the other space's numbers leave");
        assert!(kept(billing).is_empty(), "its own wait");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-027: a trail that does not say what it is of is of the space it is kept in, one Plane of
    /// each kind as well: it holds back the numbers of its own space alone, and the witness of no
    /// other. The Audit Plane's own, never shipped, holds back nothing and is not said.
    #[test]
    fn sec_027_an_unreadable_trail_holds_back_its_own_space_with_one_plane_of_each_kind() {
        const AUTHORITY: &str = "plane/authority";
        const TENANT: &str = "plane/authority/tenant/acme";
        const AUDIT: &str = "plane/audit";
        const fn numbered_in(action: &'static str, root: &'static str) -> ActionSchema {
            ActionSchema {
                action,
                class: Class::Security,
                root,
                facts: &[
                    ("security_epoch", FactType::Uint),
                    ("security_number", FactType::Uint),
                ],
                max_bytes: 8 * 1024,
                phases: false,
            }
        }
        const PLANES: &[ActionSchema] = &[
            numbered_in("assignments.changed", CONTROL),
            numbered_in("grants.changed", AUTHORITY),
            numbered_in("registrations.changed", SPACE),
        ];
        let root = scratch("ship-unnamed-of-its-space");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let planes = [
            identifier("control-plane/default"),
            identifier("authority-plane"),
            identifier("audit-plane/default"),
        ];
        let opened = crate::spaces::open(
            &crate::spaces::VolumeSpaces::new(&volume),
            &planes,
            1_800_000_000_000,
        )
        .expect("the registry");
        let [control, authority, audit_plane] = planes.map(|plane| {
            let space = opened.spaces.of(&plane).expect("its space");
            *space.plane_id().as_bytes()
        });
        let (_, time) = guard();
        let engine = Arc::new(
            Engine::with_registry(&volume, PLANES, stamp(), Arc::clone(&time), None)
                .expect("opens"),
        );
        engine.seal_with(operations_ring(&volume, time));
        engine.keep_unshipped(audit_plane);
        let shipped = Arc::new(VolumeShipped::new(&root)) as Arc<dyn ShippedStore>;
        let shipping = Shipping::new(Arc::clone(&engine), Arc::clone(&shipped), stamp().host_id);
        for (action, resource, number) in [
            ("assignments.changed", CONTROL, 1),
            ("grants.changed", AUTHORITY, 1),
            ("grants.changed", TENANT, 2),
            ("registrations.changed", AUDIT, 1),
        ] {
            let space = match resource {
                CONTROL => control,
                AUDIT => audit_plane,
                _ => authority,
            };
            let facts = [
                ("security_epoch", Fact::Uint(0)),
                ("security_number", Fact::Uint(number)),
            ];
            engine
                .append(
                    &AuditEvent::new(action, Subject::System("a plane"))
                        .in_resource(resource)
                        .in_space(space)
                        .with_facts(&facts),
                    None,
                )
                .expect("a numbered record");
        }
        for (space, resource) in [(authority, AUTHORITY), (audit_plane, AUDIT)] {
            let meta = root.join(format!(
                "spaces/{}/audit/trails/security/{}/META.cbor",
                permguard_host_core::ids::PlaneId::from_bytes(space),
                trail::resource_digest(resource)
            ));
            std::fs::write(meta, b"damaged").expect("damaged");
        }

        let audit = StandIn::new(identifier("audit-plane/default").as_str(), keys_of(&volume));
        let record = record_naming("audit-plane/default", &[]);
        let witness = witness_of(&engine, &shipped, &record);
        assert!(witness.mark(Shipper::Space(control)).is_some());
        assert!(witness.mark(Shipper::Space(authority)).is_none());
        let pass = block_on(shipping.pass(&record, &audit)).expect("a pass");
        let named: Vec<_> = pass.unreadable.iter().map(|one| one.plane_id).collect();
        assert_eq!(named, [Some(authority)], "{pass:?}");
        assert_eq!((pass.behind, pass.stuck), (2, 2), "{pass:?}");
        let kept = |space, resource: &str| {
            audit.kept_records(Some(space), &format!("security:{resource}"))
        };
        assert_eq!(kept(control, CONTROL), [0], "another space's leave");
        assert!(kept(authority, TENANT).is_empty(), "its own wait");
        let lag = crate::audit::lag::ShipLag::new(Arc::clone(&engine), shipped, START as u64);
        let unmeasured = lag.measure(START as u64).unmeasured;
        assert_eq!(unmeasured.len(), 1, "readiness judges by the shipped alone");

        // A stop seals every trail that reads, whatever the others.
        for (action, resource) in [("assignments.changed", CONTROL), ("grants.changed", TENANT)] {
            engine
                .append(
                    &AuditEvent::new(action, Subject::System("a plane")).in_resource(resource),
                    None,
                )
                .expect("a record");
        }
        engine.seal_on_stop();
        for resource in [CONTROL, TENANT] {
            let held = (None, Class::Security, resource.to_owned());
            let state = engine.trail_state(&held).expect("read").expect("held");
            let sealed = state.last_checkpoint.expect("sealed").last_seq;
            assert_eq!(sealed + 1, state.next_seq, "{resource}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The witness of a `regulated` Host whose Audit Plane is on another, no one waking its shipper.
    fn witness_of(
        engine: &Arc<Engine>,
        shipped: &Arc<dyn ShippedStore>,
        record: &PlatformRecord,
    ) -> Arc<crate::audit::witness::Witness> {
        crate::audit::witness::testing::witness(
            Arc::clone(engine),
            Arc::clone(shipped),
            record.clone(),
            true,
            Vec::new(),
            false,
            Duration::ZERO,
        )
        .0
    }

    /// The seal of a pass covers the records from the head the trail holds in memory, the day not read
    /// again, when this process wrote or read all of it; the hourly and the closing seal read and
    /// verify the day, and so does the first of a process that did neither.
    #[test]
    fn the_seal_of_a_pass_reads_the_day_only_when_this_process_did_not() {
        use crate::audit::trail::{Unsealed, day_name, resource_digest};
        const ZONE: &str = "plane/control/tenant/platform/profile/native/zone/z1";
        let f = fixture("unread-seal");
        let day = f
            .root
            .join("spaces")
            .join(permguard_host_core::ids::PlaneId::from_bytes(f.space).to_string())
            .join("audit/trails/security")
            .join(resource_digest(ZONE))
            .join(day_name(guard().1.now_secs()));
        for number in 1..=3 {
            numbered(&f.engine, ZONE, number);
        }
        let whole = std::fs::read(&day).expect("the day");
        let mut damaged = whole.clone();
        damaged[whole.len() / 2] ^= 0xff;
        let seal = |engine: &Engine, verify| engine.seal_in(None, Class::Security, ZONE, verify);

        std::fs::write(&day, &damaged).expect("damaged");
        let sealed = seal(&f.engine, false).expect("sealed from the head");
        let newest = sealed.last_checkpoint.expect("a seal");
        assert_eq!((newest.last_seq, newest.head), (2, sealed.previous));
        numbered(&f.engine, ZONE, 4);
        let read = seal(&f.engine, true).expect_err("the day is read");
        assert!(matches!(read, Unsealed::Trail(_)), "{read:?}");

        // Another process: what it did not write it reads first, and only then holds.
        let mut bytes = std::fs::read(&day).expect("the day");
        let fourth = bytes.split_off(whole.len());
        std::fs::write(&day, [whole, fourth].concat()).expect("whole");
        let (_, time) = guard();
        let engine = Engine::with_registry(&f.volume, REGISTRY, stamp(), Arc::clone(&time), None)
            .expect("opens");
        engine.seal_with(operations_ring(&f.volume, time));
        numbered(&engine, ZONE, 5);
        let mut whole = std::fs::read(&day).expect("the day");
        let middle = whole.len() / 2;
        whole[middle] ^= 0xff;
        std::fs::write(&day, &whole).expect("damaged");
        seal(&engine, false).expect_err("a day it did not write whole is read");
        whole[middle] ^= 0xff;
        std::fs::write(&day, &whole).expect("whole");
        seal(&engine, false).expect("read whole");
        numbered(&engine, ZONE, 6);
        let mut bytes = std::fs::read(&day).expect("the day");
        bytes[middle] ^= 0xff;
        std::fs::write(&day, &bytes).expect("damaged");
        let sealed = seal(&engine, false).expect("known whole since");
        assert_eq!(sealed.last_checkpoint.expect("a seal").last_seq, 5);
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// Audit Plane, Heartbeat: a trail the Host cannot read is stated so, with nothing else said of
    /// it; one stated both unreadable and read is refused.
    #[test]
    fn a_heartbeat_states_an_unreadable_trail_and_nothing_else_of_it() {
        let head = |last_seq| crate::audit::ship::TrailHead {
            trail: "security:host".to_owned(),
            plane_id: None,
            last_seq,
            last_record: None,
            checkpoint: None,
            unreadable: true,
        };
        let heartbeat = |head| crate::audit::ship::Heartbeat {
            audit_plane: PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            )
            .expect("an identifier"),
            host_id: permguard_core::identifier::HostId::from_bytes([1; 16]),
            boot_id: [2; 16],
            generation: crate::registration::record::Generation::Claim(1),
            trails: vec![head],
            audit_rollback: Vec::new(),
            stopping: false,
            restored_at: Some(7),
        };
        let read = |heartbeat: &crate::audit::ship::Heartbeat| {
            crate::audit::ship::Heartbeat::decode(&heartbeat.encode().expect("encodes"))
        };
        let stated = heartbeat(head(None));
        assert_eq!(read(&stated).expect("decodes"), stated);
        let refused = read(&heartbeat(head(Some(3)))).expect_err("both");
        assert!(refused.0.contains("cannot read"), "{refused:?}");
    }

    /// SEC-027: a pass seals first a trail that carries a number no seal covers, once whatever it
    /// carries, so the record and its seal leave together; one that carries none waits for the
    /// interval.
    #[test]
    fn sec_027_a_pass_seals_first_what_carries_a_number() {
        let f = fixture("ship-seals-numbers");
        let audit = StandIn::new(
            identifier("audit-plane/default").as_str(),
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        let mut last = 0;
        // The records and seals of each batch of a pass, and the seals the trail then holds.
        let mut passed = || {
            block_on(f.shipping.pass(&record, &audit)).expect("a pass");
            let received = audit.received();
            let batches: Vec<(usize, usize)> = received[last..]
                .iter()
                .map(|(_, batch)| (batch.records.len(), batch.seals.len()))
                .collect();
            last = received.len();
            let view = f.engine.trail_view(Class::Security, ZONE_ONE);
            let view = view.expect("read").expect("held");
            (batches, view.checkpoint_names().expect("its seals").len())
        };
        plain(&f.engine, ZONE_ONE);
        assert_eq!(passed(), (vec![(1, 0)], 0), "an ordinary record");
        numbered(&f.engine, ZONE_ONE, 1);
        numbered(&f.engine, ZONE_ONE, 2);
        plain(&f.engine, ZONE_ONE);
        assert_eq!(passed(), (vec![(3, 1)], 1), "two mutations, one seal");
        assert_eq!(passed(), (vec![], 1), "nothing new");
        plain(&f.engine, ZONE_ONE);
        assert_eq!(passed(), (vec![(1, 0)], 1), "an ordinary record");
        numbered(&f.engine, ZONE_ONE, 3);
        assert_eq!(passed(), (vec![(1, 1)], 2), "a mutation");
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// SEC-027, and `witnessed` under `regulated`: a custody that does not answer stops no
    /// evidence, is reported, and leaves the mutation not witnessed; once it answers, the next pass
    /// ships the seal, and the mutation is witnessed, whatever ordinary records follow it.
    #[test]
    fn sec_027_a_mutation_is_witnessed_only_under_a_seal_acknowledged() {
        let f = fixture("ship-unsealed-numbers");
        let (_, time) = guard();
        let engine = Arc::new(
            Engine::with_registry(&f.volume, REGISTRY, stamp(), Arc::clone(&time), None)
                .expect("opens"),
        );
        let health = permguard_core::server::Health::new();
        engine.observe(health.clone());
        let unsealed = || {
            health
                .lifecycle()
                .component(permguard_core::lifecycle::HOST)
                .is_some_and(|host| {
                    host.degraded
                        .iter()
                        .any(|held| held.capability == CHECKPOINT_CAPABILITY)
                })
        };
        let signer = Arc::new(Refusing {
            ring: operations_ring(&f.volume, time),
            refused: "security:plane/control/tenant/platform/profile/native/zone/z1",
            refusing: true.into(),
        });
        engine.seal_with(Arc::clone(&signer) as Arc<dyn checkpoint::CheckpointSigner>);
        let shipped = Arc::clone(&f.shipped) as Arc<dyn ShippedStore>;
        let shipping = Shipping::new(Arc::clone(&engine), Arc::clone(&shipped), stamp().host_id);
        let audit = StandIn::new(
            identifier("audit-plane/default").as_str(),
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        let witness = witness_of(&engine, &shipped, &record);
        let mark = || witness.mark(Shipper::Space(f.space)).expect("a mark");
        numbered(&engine, ZONE_ONE, 1);
        let mutation = mark();
        let pass = block_on(shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.shipped, pass.behind), (1, 0), "{pass:?}");
        assert!(unsealed(), "said");
        assert!(!witness.witnessed(&mutation), "no seal covers it");

        signer.refusing.store(false, Ordering::SeqCst);
        let pass = block_on(shipping.pass(&record, &audit)).expect("a pass");
        assert_eq!((pass.shipped, pass.behind), (1, 0), "its seal: {pass:?}");
        assert!(!unsealed());
        assert!(witness.witnessed(&mutation));
        plain(&engine, ZONE_ONE);
        let ordinary = mark();
        block_on(shipping.pass(&record, &audit)).expect("a pass");
        assert!(witness.witnessed(&ordinary), "it needs no seal");
        let _ = std::fs::remove_dir_all(&f.root);
    }

    /// SEC-042: the acknowledgements a Host on a volume keeps, `host/shipped.cbor`, keep the
    /// contract `postgresql-s3` keeps too (`crate::audit::suite::shipped`).
    #[test]
    fn sec_042_the_acknowledgements_keep_their_contract_on_a_volume() {
        let root = super::scratch("shipped-suite");
        std::fs::create_dir_all(root.join(permguard_host_core::storage::volume::HOST))
            .expect("host/");
        crate::audit::suite::shipped(&|| {
            Arc::new(VolumeShipped::new(&root)) as Arc<dyn ShippedStore>
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The acknowledgements the Host keeps read back as written, and refuse what `encode` never
    /// writes.
    #[test]
    fn the_acknowledgements_kept_read_back_and_refuse_another_form() {
        let mut shipped = Shipped::default();
        shipped.0.insert(
            (Shipper::Host, "operations:host".to_owned()),
            crate::audit::ship::Acked {
                audit_plane: permguard_core::identifier::PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/audit-plane/default",
                )
                .expect("an Audit Plane"),
                through: Some(4),
                seal: Some(("2027-01-15.4.cose".to_owned(), [3; 32])),
            },
        );
        shipped.0.insert(
            (Shipper::Space([7; 16]), "security:plane/control".to_owned()),
            crate::audit::ship::Acked {
                audit_plane: permguard_core::identifier::PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/audit-plane/default",
                )
                .expect("an Audit Plane"),
                through: None,
                seal: None,
            },
        );
        let bytes = shipped.encode().expect("encodes");
        assert_eq!(Shipped::decode(&bytes).expect("decodes"), shipped);
        assert!(Shipped::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    /// Audit Plane (Bound): every record names the Audit Plane the record held named when it was
    /// written, and the purpose and epoch of the key set that seals its trail; `audit verify`
    /// finds the trail sound, and a record naming none after one that named it is a problem.
    #[test]
    fn every_record_names_its_audit_plane_key_purpose_and_epoch() {
        let f = fixture("ship-bound");
        let audit = StandIn::new(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default",
            keys_of(&f.volume),
        );
        let record = record_naming("audit-plane/default", &[]);
        f.engine.name_audit_plane(
            "permguard://cluster.local/global/local-region/platform/audit-plane/default".to_owned(),
        );
        plain(&f.engine, ZONE_ONE);
        f.engine.sweep().expect("sealed");
        block_on(f.shipping.pass(&record, &audit)).expect("a pass");
        let batch = audit
            .received()
            .into_iter()
            .find(|(_, batch)| batch.trail == format!("security:{ZONE_ONE}"))
            .expect("the zone's trail")
            .1;
        let shipped = record::AuditRecord::decode(&batch.records[0]).expect("a record");
        assert_eq!(
            shipped.audit_plane.as_deref(),
            Some("permguard://cluster.local/global/local-region/platform/audit-plane/default")
        );
        let key = shipped.key.expect("the sealing key");
        assert_eq!(key.purpose, permguard_host_core::rings::HOST_OPERATIONS);
        let sealed = checkpoint::read_unverified(&batch.seals[0]).expect("a seal");
        assert!(key.epoch <= sealed.key_set_epoch, "{key:?} {sealed:?}");
        let dir = f
            .engine
            .trail_dir(Class::Security, ZONE_ONE)
            .expect("the trail");
        let found = report(&dir, Class::Security, ZONE_ONE, &keys_of(&f.volume));
        assert!(found.problems.is_empty(), "{:?}", found.problems);
    }

    /// `restore reconcile` (`req1-iam-community.md` Restore and clone): what the Audit Plane holds
    /// of a space's trails, read as their exports, judged against the snapshot.
    mod reconcile {
        use super::*;
        use crate::restore::reconcile::{
            self, Answers, Exported, Finding, Found, Known, Outcome, Segment, Shortfall, Snapshot,
            Standing,
        };
        use permguard_core::security::SecuritySeq;

        const AUDIT: &str =
            "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        const OLD_AUDIT: &str =
            "permguard://cluster.local/global/local-region/platform/audit-plane/2026";

        /// A security mutation of the space numbered `(epoch, number)`, in the trail of `resource`.
        fn mutation(f: &Fixture, resource: &str, epoch: u64, number: u64) {
            let space = permguard_host_core::ids::PlaneId::from_bytes(f.space).to_string();
            let facts = [
                ("plane_id", Fact::Text(&space)),
                ("security_epoch", Fact::Uint(epoch)),
                ("security_number", Fact::Uint(number)),
            ];
            f.engine
                .append(
                    &AuditEvent::new("assignments.changed", Subject::System("authority"))
                        .in_resource(resource)
                        .with_facts(&facts),
                    None,
                )
                .expect("a numbered record");
        }

        /// The mutation `number` recorded whole in the trail of `resource` by the operation `id`,
        /// before it is made.
        fn begun(f: &Fixture, resource: &str, id: [u8; 16], number: u64) {
            let space = permguard_host_core::ids::PlaneId::from_bytes(f.space).to_string();
            let facts = [
                ("plane_id", Fact::Text(&space)),
                ("security_epoch", Fact::Uint(0)),
                ("security_number", Fact::Uint(number)),
            ];
            let event = AuditEvent::new("scopes.recorded", Subject::System("authority"))
                .in_resource(resource)
                .in_operation(&id, AuditPhase::Intent)
                .with_facts(&facts);
            f.engine.append(&event, None).expect("a numbered record");
        }

        /// How the operation `id` ended, in the trail of the Plane as a whole.
        fn ended(f: &Fixture, id: [u8; 16], phase: AuditPhase) {
            let event = AuditEvent::new("scopes.changed", Subject::System("authority"))
                .in_operation(&id, phase);
            f.engine.append(&event, None).expect("the operation's end");
        }

        /// Seals every trail and ships it whole to `audit`.
        fn sealed_and_shipped(f: &Fixture, audit: &StandIn) {
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            let pass = block_on(
                f.shipping
                    .pass(&record_naming("audit-plane/default", &[]), audit),
            )
            .expect("a pass");
            assert_eq!(pass.behind, 0, "{pass:?}");
        }

        /// Every trail `audit` received, as one segment each, read as its export answers it.
        fn exported(audit: &StandIn, from: &str) -> Vec<Exported> {
            let mut trails: BTreeMap<String, Segment> = BTreeMap::new();
            for (_, batch) in audit.received() {
                let segment = trails.entry(batch.trail.clone()).or_insert(Segment {
                    audit_plane: from.to_owned(),
                    records: Vec::new(),
                    seals: Vec::new(),
                });
                segment.records.extend(batch.records);
                segment.seals.extend(batch.seals);
            }
            trails
                .into_iter()
                .map(|(name, segment)| Exported {
                    name,
                    segments: vec![segment],
                })
                .collect()
        }

        fn space(f: &Fixture) -> permguard_host_core::ids::PlaneId {
            permguard_host_core::ids::PlaneId::from_bytes(f.space)
        }

        /// What reconcile answers of the space of `f`, the snapshot's own trails read from what `f`
        /// holds.
        fn judge(
            f: &Fixture,
            host_id: HostId,
            last: Option<SecuritySeq>,
            known: &[Known],
            exported: &[Exported],
            shortfalls: &[Shortfall],
            keys: &checkpoint::Keys,
        ) -> Outcome {
            let snapshot = Snapshot {
                last,
                known: Some(known),
                record: &|known, seq| reconcile::snapshot_record(&f.engine, space(f), known, seq),
            };
            let audit_planes = answering(exported);
            let answers = Answers {
                audit_planes: &audit_planes,
                exported,
                shortfalls,
            };
            reconcile::reconcile(space(f), host_id, &snapshot, &answers, keys)
        }

        /// The Audit Planes that show `exported`.
        fn answering(exported: &[Exported]) -> Vec<String> {
            let segments = exported.iter().flat_map(|trail| &trail.segments);
            segments
                .map(|segment| segment.audit_plane.clone())
                .collect()
        }

        /// What the Host's volume holds now of the space's trails, as `restore run` reads it.
        fn known(f: &Fixture) -> Vec<Known> {
            let shipped = f.shipped.load().expect("the acknowledgements");
            reconcile::known_trails(&f.engine, space(f), &shipped).expect("known")
        }

        fn numbers(outcome: &Outcome) -> Vec<(u64, u64)> {
            match outcome {
                Outcome::Proved { mutations, .. } => mutations
                    .iter()
                    .map(|mutation| (mutation.seq.epoch(), mutation.seq.number()))
                    .collect(),
                other => panic!("not proved: {other:?}"),
            }
        }

        /// SEC-027: every number past the snapshot's, in `security_seq` order across the space's
        /// trails, each in a sealed record whose chain verifies; run twice, the same answer. One past
        /// its trail's last seal is never dropped in silence: uncertain, naming the trail and it.
        #[test]
        fn sec_027_reconcile_takes_every_number_past_the_snapshot_in_order_across_trails() {
            let f = fixture("reconcile-order");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_TWO, 0, 1);
            let snapshot = known(&f);
            mutation(&f, ZONE_ONE, 0, 2);
            plain(&f.engine, ZONE_ONE);
            mutation(&f, ZONE_TWO, 0, 3);
            sealed_and_shipped(&f, &audit);
            let trails = exported(&audit, AUDIT);
            let at_three = known(&f);
            let keys = keys_of(&f.volume);
            let last = SecuritySeq::new(0, 1);
            let host_id = stamp().host_id;
            mutation(&f, ZONE_ONE, 0, 4);
            let further = block_on(
                f.shipping
                    .pass(&record_naming("audit-plane/default", &[]), &audit),
            );
            assert!(further.is_ok());
            let mut further = exported(&audit, AUDIT);
            let sealed = judge(&f, host_id, last, &snapshot, &further, &[], &keys);
            assert_eq!(numbers(&sealed), vec![(0, 2), (0, 3), (0, 4)]);
            let zone_one = format!("security:{ZONE_ONE}");
            // Without its seal, whatever the snapshot's number; a trail with no seal at all alike.
            for unsealed in ["0.4", "0.2"] {
                for trail in further.iter_mut().filter(|trail| trail.name == zone_one) {
                    trail.segments[0].seals.pop();
                }
                let outcome = judge(&f, host_id, last, &snapshot, &further, &[], &keys);
                assert!(
                    matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. }
                        if why.contains(&zone_one) && why.contains(unsealed)),
                    "{unsealed}: {outcome:?}"
                );
            }
            let settled = SecuritySeq::new(0, 4);
            let outcome = judge(&f, host_id, settled, &known(&f), &further, &[], &keys);
            assert_eq!(numbers(&outcome), vec![], "the snapshot holds them all");
            let outcome = judge(&f, host_id, last, &snapshot, &trails, &[], &keys);
            assert_eq!(numbers(&outcome), vec![(0, 2), (0, 3)]);
            let Outcome::Proved { watermark, .. } = &outcome else {
                unreachable!()
            };
            assert_eq!(
                *watermark,
                SecuritySeq::new(0, 3),
                "the sealed numbers only"
            );
            assert_eq!(
                judge(&f, host_id, last, &snapshot, &trails, &[], &keys),
                outcome,
                "run twice, nothing changes"
            );
            // Past the watermark only: from 3, nothing more is proved.
            let again = judge(
                &f,
                host_id,
                SecuritySeq::new(0, 3),
                &at_three,
                &trails,
                &[],
                &keys,
            );
            assert_eq!(numbers(&again), Vec::<(u64, u64)>::new());
            // The facts a decoder reads: the mutation's, never its place.
            let Outcome::Proved { mutations, .. } = &outcome else {
                unreachable!()
            };
            let bytes = reconcile::replay_bytes(&mutations[0].records[0]);
            let facts: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
            assert!(facts.get("security_number").is_none() && facts.get("plane_id").is_none());
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// SEC-027: a mutation is recorded whole before it is made, and takes its number only once it
        /// is. One whose operation failed was not made: it is not replayed, alone or before the
        /// mutation that took the same number after it, in a trail that verifies or in one that
        /// proves nothing. A failure no seal covers tells nothing, and the space is uncertain.
        #[test]
        fn sec_027_a_mutation_whose_operation_failed_was_not_made() {
            let f = fixture("reconcile-failed");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let host_id = stamp().host_id;
            let keys = keys_of(&f.volume);
            let first = SecuritySeq::new(0, 1);
            mutation(&f, ZONE_ONE, 0, 1);
            let snapshot = known(&f);
            begun(&f, ZONE_ONE, [1; 16], 2);
            ended(&f, [1; 16], AuditPhase::Failed);
            sealed_and_shipped(&f, &audit);
            let trails = exported(&audit, AUDIT);
            let alone = judge(&f, host_id, first, &snapshot, &trails, &[], &keys);
            assert_eq!(numbers(&alone), Vec::<(u64, u64)>::new(), "it failed");

            // The next one takes the number again, and is made.
            begun(&f, ZONE_ONE, [2; 16], 2);
            ended(&f, [2; 16], AuditPhase::Applied);
            begun(&f, ZONE_TWO, [3; 16], 3);
            ended(&f, [3; 16], AuditPhase::Reconciled);
            sealed_and_shipped(&f, &audit);
            let trails = exported(&audit, AUDIT);
            let after = judge(&f, host_id, first, &snapshot, &trails, &[], &keys);
            assert_eq!(numbers(&after), vec![(0, 2), (0, 3)]);
            let Outcome::Proved { mutations, .. } = &after else {
                unreachable!()
            };
            assert_eq!(
                mutations[0].records[0].operation_id,
                Some([2; 16]),
                "the one that was made"
            );
            // The snapshot's trails not known: none proves anything, and the failure still stands.
            let unknown = Snapshot {
                last: first,
                known: None,
                record: &|_, _| Ok(None),
            };
            let audit_planes = answering(&trails);
            let answers = Answers {
                audit_planes: &audit_planes,
                exported: &trails,
                shortfalls: &[],
            };
            let Outcome::Uncertain { mutations, .. } =
                reconcile::reconcile(space(&f), host_id, &unknown, &answers, &keys)
            else {
                panic!("proved with no snapshot's trail known")
            };
            let held: Vec<_> = mutations
                .iter()
                .flat_map(|held| &held.records)
                .filter_map(|record| record.operation_id)
                .collect();
            assert!(!held.contains(&[1; 16]), "{held:?}");
            assert!(held.contains(&[2; 16]), "{held:?}");

            // Sealed as it is shipped, and its failure not yet.
            begun(&f, ZONE_ONE, [4; 16], 4);
            sealed_and_shipped(&f, &audit);
            ended(&f, [4; 16], AuditPhase::Failed);
            let pass = block_on(
                f.shipping
                    .pass(&record_naming("audit-plane/default", &[]), &audit),
            );
            assert!(pass.is_ok());
            let trails = exported(&audit, AUDIT);
            let outcome = judge(&f, host_id, first, &snapshot, &trails, &[], &keys);
            let Outcome::Uncertain { found, proved, .. } = &outcome else {
                panic!("{outcome:?}")
            };
            assert_eq!(found.finding, Finding::NumberUnsealed, "{}", found.why);
            assert!(found.why.contains("0.4"), "{}", found.why);
            assert_eq!(*proved, SecuritySeq::new(0, 3));
            sealed_and_shipped(&f, &audit);
            let trails = exported(&audit, AUDIT);
            let sealed = judge(&f, host_id, first, &snapshot, &trails, &[], &keys);
            assert_eq!(numbers(&sealed), vec![(0, 2), (0, 3)], "once it is sealed");
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// SEC-027, `recovery_uncertain`: the numbers of a trail that ends early show no hole, so what
        /// an Audit Plane shows missing of a `security` trail leaves the space uncertain, until the
        /// very record it names is held: another at its sequence, or none named, covers nothing, and
        /// nothing covers a fork. An ordinary trail carries no number, and a missing
        /// number is said first.
        #[test]
        fn sec_027_a_trail_shown_short_is_uncertain_until_what_is_held_covers_it() {
            let f = fixture("reconcile-short");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_ONE, 0, 2);
            sealed_and_shipped(&f, &audit);
            // The record 2 of the trail, past its last seal, carries no number.
            plain(&f.engine, ZONE_ONE);
            let shipped = record_naming("audit-plane/default", &[]);
            let pass = block_on(f.shipping.pass(&shipped, &audit)).expect("a pass");
            assert_eq!(pass.behind, 0);
            let trails = exported(&audit, AUDIT);
            let zone_one = format!("security:{ZONE_ONE}");
            let shown = |trail: Option<&str>, through: Option<u64>| Shortfall {
                trail: trail.map(str::to_owned),
                through,
                record: trails
                    .iter()
                    .find(|held| Some(held.name.as_str()) == trail)
                    .and_then(|held| {
                        let records = &held.segments[0].records;
                        records.get(usize::try_from(through?).expect("a place"))
                    })
                    .map(|record| crate::audit::record::digest_of(record)),
                finding: Finding::TrailBehind,
                shown: "shown short".to_owned(),
            };
            let of = |record, finding| Shortfall {
                record,
                finding,
                ..shown(Some(&zone_one), Some(1))
            };
            let judged = |trails: &[Exported], shortfall: Shortfall| {
                judge(
                    &f,
                    stamp().host_id,
                    None,
                    &[],
                    trails,
                    &[shortfall],
                    &keys_of(&f.volume),
                )
            };
            let zone = Some(zone_one.as_str());
            let ordinary = format!("operations:{ZONE_ONE}");
            for (covered, shortfall) in [
                (true, shown(zone, Some(1))),
                // A Host stopped before the seal of an ordinary record left lost no mutation.
                (true, shown(zone, Some(2))),
                (true, shown(Some(&ordinary), Some(9))),
                (false, shown(zone, Some(3))),
                (false, shown(zone, None)),
                (false, shown(None, Some(0))),
                (false, shown(Some("security:plane/control"), Some(0))),
                (false, of(None, Finding::TrailGap)),
                (false, of(shown(zone, Some(2)).record, Finding::TrailGap)),
                (false, of(None, Finding::TrailForked)),
            ] {
                let outcome = judged(&trails, shortfall.clone());
                if covered {
                    assert_eq!(numbers(&outcome), vec![(0, 1), (0, 2)], "{shortfall:?}");
                } else {
                    assert!(
                        matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. }
                            if why == "shown short: mutations after 0.2 may be missing"),
                        "{shortfall:?}: {outcome:?}"
                    );
                }
            }

            let past = shown(zone, Some(9));
            let mut holed = trails;
            for trail in &mut holed {
                if trail.name == zone_one {
                    trail.segments[0].records.remove(0);
                }
            }
            let gap = judged(&holed, past);
            assert!(
                matches!(&gap, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("0.1 is missing")),
                "{gap:?}"
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// SEC-027: a missing number, a trail that was acknowledged and that the Audit Plane lacks,
        /// and a trail that nothing shows to be the snapshot's are each uncertain: never reconciled,
        /// and the operator's to accept.
        #[test]
        fn sec_027_a_missing_number_a_missing_trail_or_checkpoint_is_uncertain() {
            let f = fixture("reconcile-gap");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_TWO, 0, 1);
            mutation(&f, ZONE_ONE, 0, 2);
            mutation(&f, ZONE_TWO, 0, 3);
            sealed_and_shipped(&f, &audit);
            let keys = keys_of(&f.volume);
            let host_id = stamp().host_id;
            let mut trails = exported(&audit, AUDIT);
            let zone_one = format!("security:{ZONE_ONE}");
            trails.retain(|trail| trail.name != zone_one);
            let gap = judge(&f, host_id, None, &[], &trails, &[], &keys);
            assert!(
                matches!(&gap, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("0.2 is missing")),
                "{gap:?}"
            );
            let known = known(&f);
            assert!(known.iter().any(|trail| trail.name == zone_one));
            let lacking = judge(&f, host_id, None, &known, &trails, &[], &keys);
            assert!(
                matches!(&lacking, Outcome::Uncertain { found: Found { why, .. }, .. }
                    if why.contains("audit_rollback") && why.contains(&zone_one)),
                "{lacking:?}"
            );
            // What could not be read is not lost, and every trail it may be of is not known past it,
            // whatever else is found.
            let unread = |trail: Option<&str>| Shortfall {
                trail: trail.map(str::to_owned),
                through: None,
                record: None,
                finding: Finding::AuditPlaneUnavailable,
                shown: "it did not answer".to_owned(),
            };
            for trail in [Some(zone_one.as_str()), None] {
                let outcome = judge(&f, host_id, None, &known, &trails, &[unread(trail)], &keys);
                assert_eq!(uncertain(&outcome).0, "audit_plane_unavailable");
                let outcome = judge(&f, host_id, None, &[], &trails, &[unread(trail)], &keys);
                assert!(
                    matches!(&outcome, Outcome::Uncertain { found, .. }
                        if found.finding == Finding::NumberMissing
                            && found.why.contains("0.2 is missing")
                            && found.why.contains("it did not answer")),
                    "{outcome:?}"
                );
            }
            let zone_two = format!("security:{ZONE_TWO}");
            let others = [unread(Some(&zone_two))];
            let outcome = judge(&f, host_id, None, &known, &trails, &others, &keys);
            assert_eq!(uncertain(&outcome).0, "audit_rollback");
            // The snapshot sealed a checkpoint the Audit Plane does not hold, and its last record
            // does not read.
            let all = exported(&audit, AUDIT);
            let mut forged = known.clone();
            for trail in &mut forged {
                trail.checkpoint = Some(crate::audit::record::digest_of(b"another checkpoint"));
                trail.last = None;
            }
            let checkpoint = judge(&f, host_id, None, &forged, &all, &[], &keys);
            assert!(
                matches!(&checkpoint, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("checkpoint")),
                "{checkpoint:?}"
            );
            // With the snapshot's own checkpoints, every number is proved.
            assert_eq!(
                numbers(&judge(&f, host_id, None, &known, &all, &[], &keys)),
                vec![(0, 1), (0, 2), (0, 3)]
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// SEC-027: a trail whose record changed at the Audit Plane, or whose seal no key given
        /// verifies, proves nothing.
        #[test]
        fn sec_027_a_forged_record_or_seal_is_uncertain() {
            let f = fixture("reconcile-fork");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_ONE, 0, 2);
            sealed_and_shipped(&f, &audit);
            let keys = keys_of(&f.volume);
            let host_id = stamp().host_id;
            let mut trails = exported(&audit, AUDIT);
            let trail = trails
                .iter_mut()
                .find(|trail| trail.name == format!("security:{ZONE_ONE}"))
                .expect("zone one");
            let mut record =
                record::AuditRecord::decode(&trail.segments[0].records[0]).expect("a record");
            record
                .facts
                .insert("security_number".to_owned(), FactValue::Uint(7));
            trail.segments[0].records[0] = record.encode().expect("bytes");
            let fork = judge(&f, host_id, None, &[], &trails, &[], &keys);
            assert!(matches!(fork, Outcome::Uncertain { .. }), "{fork:?}");
            let mut unsigned = exported(&audit, AUDIT);
            for trail in &mut unsigned {
                for seal in &mut trail.segments[0].seals {
                    let last = seal.len() - 1;
                    seal[last] ^= 0x01;
                }
            }
            let forged = judge(&f, host_id, None, &[], &unsigned, &[], &keys);
            assert!(
                matches!(&forged, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("--keys")),
                "{forged:?}"
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone, a snapshot ahead of the Audit Plane: a Host stopped before its last
        /// pass, or lost between a seal and the next one, left the Audit Plane the start of a trail,
        /// or nothing of it. The last record both hold is the same one, so nothing of that trail is
        /// to replay, whatever a Host started since wrote after it; the later mutations another trail
        /// holds are. Nothing else shows it: not a position, not a record that is another one.
        #[test]
        fn sec_027_a_snapshot_ahead_of_the_audit_plane_is_reconciled_by_the_record_both_hold() {
            let f = fixture("reconcile-ahead");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let zone_one = format!("security:{ZONE_ONE}");
            mutation(&f, ZONE_ONE, 0, 1);
            plain(&f.engine, ZONE_ONE);
            sealed_and_shipped(&f, &audit);
            let start = exported(&audit, AUDIT);
            // The tail of one trail and the whole of another, sealed and never shipped.
            mutation(&f, ZONE_ONE, 0, 2);
            plain(&f.engine, ZONE_ONE);
            mutation(&f, ZONE_TWO, 0, 3);
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            let known = known(&f);
            let judged = |last: u64, known: &[Known], trails: &[Exported], shown: &[Shortfall]| {
                let snapshot = Snapshot {
                    last: SecuritySeq::new(0, last),
                    known: Some(known),
                    record: &|known, seq| {
                        reconcile::snapshot_record(&f.engine, space(&f), known, seq)
                    },
                };
                let answers = Answers {
                    exported: trails,
                    shortfalls: shown,
                    ..Answers::default()
                };
                reconcile::reconcile(space(&f), host_id, &snapshot, &answers, &keys)
            };
            let whole = |outcome: &Outcome| {
                assert_eq!(numbers(outcome), vec![], "nothing past the snapshot");
                let Outcome::Proved { watermark, .. } = outcome else {
                    unreachable!()
                };
                assert_eq!(*watermark, SecuritySeq::new(0, 3), "the snapshot's");
            };
            whole(&judged(3, &known, &start, &[]));
            // Nothing of the space acknowledged, nothing of it at the Audit Plane: all is here.
            let unacknowledged: Vec<Known> = known
                .iter()
                .cloned()
                .map(|known| Known {
                    acknowledged: None,
                    ..known
                })
                .collect();
            whole(&judged(3, &unacknowledged, &[], &[]));

            // What the Host stated and never shipped, the snapshot holds; what it wrote since, not.
            let own = known
                .iter()
                .find(|known| known.name == zone_one)
                .expect("known");
            let (seq, record) = own.last.clone().expect("its last record");
            let stated = |through, record: &Digest| Shortfall {
                trail: Some(zone_one.clone()),
                through: Some(through),
                record: Some(record.clone()),
                finding: Finding::TrailBehind,
                shown: "stated".to_owned(),
            };
            whole(&judged(3, &known, &start, &[stated(seq, &record)]));
            mutation(&f, ZONE_ONE, 0, 4);
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            let since = self::known(&f);
            let since = since
                .iter()
                .find(|known| known.name == zone_one)
                .expect("known");
            let (later, another) = since.last.clone().expect("its last record");
            whole(&judged(3, &known, &start, &[]));
            for lost in [stated(later, &another), stated(seq, &another)] {
                let outcome = judged(3, &known, &start, std::slice::from_ref(&lost));
                assert!(
                    matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("after 0.3")),
                    "{lost:?}: {outcome:?}"
                );
            }

            // Another trail holds a later mutation: it is replayed, and only it.
            mutation(&f, ZONE_TWO, 0, 4);
            sealed_and_shipped(&f, &audit);
            let mut later = exported(&audit, AUDIT);
            later.retain(|trail| trail.name != zone_one);
            later.extend(start.iter().filter(|trail| trail.name == zone_one).cloned());
            assert_eq!(numbers(&judged(3, &known, &later, &[])), vec![(0, 4)]);

            // The last record shows it where the snapshot had sealed nothing; each of the others,
            // nothing.
            let changed = |change: &dyn Fn(&mut Known)| {
                let mut known = known.clone();
                change(
                    known
                        .iter_mut()
                        .find(|known| known.name == zone_one)
                        .expect("known"),
                );
                known
            };
            let unsealed = changed(&|known| known.checkpoint = None);
            whole(&judged(3, &unsealed, &start, &[]));
            for (what, known) in [
                (
                    "another life never sealed",
                    changed(&|known| {
                        known.checkpoint = None;
                        known.last = Some((seq, another.clone()));
                    }),
                ),
                (
                    "another last record",
                    changed(&|known| known.last = Some((seq, another.clone()))),
                ),
                ("no last record", changed(&|known| known.last = None)),
                (
                    "a place alone",
                    changed(&|known| known.last = Some((1, another.clone()))),
                ),
                ("a rollback", changed(&|known| known.acknowledged = Some(2))),
            ] {
                let outcome = judged(3, &known, &start, &[]);
                assert!(
                    matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains(&zone_one)),
                    "{what}: {outcome:?}"
                );
            }
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: a trail that does not say what it is of refuses what the snapshot knew
        /// of its space, and of no other.
        #[test]
        fn a_trail_that_does_not_read_leaves_its_space_alone_unknown() {
            let f = fixture("reconcile-unread");
            mutation(&f, ZONE_ONE, 0, 1);
            plain(&f.engine, ZONE_TWO);
            let dir = f
                .engine
                .trail_dir(Class::Security, ZONE_ONE)
                .expect("the trail");
            std::fs::write(dir.path().join(trail::META), b"\xff").expect("damaged");
            let known = |space| reconcile::known_trails(&f.engine, space, &Shipped::default());
            assert!(known(space(&f)).is_err());
            assert!(known(permguard_host_core::ids::PlaneId::HOST).is_ok());
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// The Audit Plane before a change, and its successor, the active one after it.
        const BEFORE: &str =
            "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        const SUCCESSOR: &str =
            "permguard://cluster.local/global/local-region/platform/audit-plane/2027";

        /// The trails `audit` and `old`, the Audit Plane before it, each received, one segment per
        /// Audit Plane, as `restore reconcile` reads them at each.
        fn exported_across(old: &StandIn, audit: &StandIn) -> Vec<Exported> {
            let mut trails: BTreeMap<String, Exported> = BTreeMap::new();
            for (from, plane) in [(BEFORE, old), (SUCCESSOR, audit)] {
                for trail in exported(plane, from) {
                    trails
                        .entry(trail.name.clone())
                        .or_insert(Exported {
                            name: trail.name,
                            segments: Vec::new(),
                        })
                        .segments
                        .extend(trail.segments);
                }
            }
            trails.into_values().collect()
        }

        /// SEC-027, through a handover (Changing the Audit Plane): a trail shipped to the Audit
        /// Plane before, now in the record's `history`, continues at the active one from its
        /// handover; `restore reconcile` reads before the handover at the old one and after it
        /// at the new one, and replays every number of both sides once, in `security_seq` order,
        /// its watermark the last, where the counter continues; the new one's part alone starts
        /// with a handover whose old Audit Plane does not answer: `recovery_uncertain`.
        #[test]
        fn sec_027_reconcile_reads_before_a_handover_at_the_old_audit_plane() {
            let f = fixture("reconcile-handover");
            let old = StandIn::new(BEFORE, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_TWO, 0, 2);
            mutation(&f, ZONE_ONE, 0, 3);
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            let before = record_naming("audit-plane/default", &[]);
            let pass = block_on(f.shipping.pass(&before, &old)).expect("a pass");
            assert_eq!(pass.behind, 0, "{pass:?}");

            // The successor is named, the one before at the head of `history`.
            let audit = StandIn::new(SUCCESSOR, keys_of(&f.volume));
            let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
            let shipped_before = old.received().len();
            mutation(&f, ZONE_TWO, 0, 4);
            mutation(&f, ZONE_ONE, 0, 5);
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            let pass = block_on(f.shipping.pass(&succession, &audit)).expect("a pass");
            assert_eq!((pass.behind, pass.waiting), (0, 0), "{pass:?}");
            assert_eq!(
                old.received().len(),
                shipped_before,
                "nothing more to the old one"
            );
            let zone_one = format!("security:{ZONE_ONE}");
            assert!(
                audit
                    .received()
                    .iter()
                    .any(|(_, batch)| batch.trail == zone_one && batch.handover.is_some()),
                "the trail starts at the new one with its handover"
            );

            let keys = keys_of(&f.volume);
            let host_id = stamp().host_id;
            let across = exported_across(&old, &audit);
            let outcome = judge(&f, host_id, None, &[], &across, &[], &keys);
            assert_eq!(
                numbers(&outcome),
                vec![(0, 1), (0, 2), (0, 3), (0, 4), (0, 5)],
                "both sides of the handover, once each, in order"
            );
            let Outcome::Proved { watermark, .. } = &outcome else {
                unreachable!()
            };
            assert_eq!(
                *watermark,
                SecuritySeq::new(0, 5),
                "the counter continues from it"
            );
            assert_eq!(
                judge(&f, host_id, None, &[], &across, &[], &keys),
                outcome,
                "run twice, nothing changes"
            );
            // From a snapshot taken before the handover, only what came after it.
            assert_eq!(
                numbers(&judge(
                    &f,
                    host_id,
                    SecuritySeq::new(0, 3),
                    &known(&f),
                    &across,
                    &[],
                    &keys
                )),
                vec![(0, 4), (0, 5)]
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// SEC-027 and Changing the Audit Plane: when the Audit Plane before a handover cannot
        /// answer, what the trail holds before the handover is unproved: `recovery_uncertain`,
        /// never reconciled.
        #[test]
        fn sec_027_an_old_audit_plane_that_does_not_answer_leaves_the_space_recovery_uncertain() {
            let f = fixture("reconcile-handover-gone");
            let old = StandIn::new(BEFORE, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            block_on(
                f.shipping
                    .pass(&record_naming("audit-plane/default", &[]), &old),
            )
            .expect("a pass");
            let audit = StandIn::new(SUCCESSOR, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 2);
            f.wall.jump(HOUR);
            f.engine.sweep().expect("sealed");
            block_on(f.shipping.pass(
                &record_naming("audit-plane/2027", &["audit-plane/default"]),
                &audit,
            ))
            .expect("a pass");
            let keys = keys_of(&f.volume);
            let host_id = stamp().host_id;
            // Only the active Audit Plane answers.
            let outcome = judge(
                &f,
                host_id,
                None,
                &[],
                &exported(&audit, SUCCESSOR),
                &[],
                &keys,
            );
            assert!(
                matches!(&outcome, Outcome::Uncertain { .. }),
                "never reconciled: {outcome:?}"
            );
            // Judged while both answered, what stands before the handover is not asked again.
            let snapshot = Snapshot {
                last: None,
                known: Some(&[]),
                record: &|_, _| Ok(None),
            };
            let active = exported(&audit, SUCCESSOR);
            let judged = |exported: &[Exported]| {
                let answers = Answers {
                    exported,
                    ..Answers::default()
                };
                reconcile::judged(host_id, &snapshot, &answers, &keys)
            };
            assert!(judged(&active).is_empty());
            let judged = judged(&exported_across(&old, &audit));
            let known = after(&[], &judged);
            let last = SecuritySeq::new(0, 2);
            let outcome = judge(&f, host_id, last, &known, &active, &[], &keys);
            assert_eq!(numbers(&outcome), vec![]);
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// SEC-010: an Audit Plane that no longer holds what it acknowledged to the Host was
        /// restored from before it, and an Audit Plane a handover names that does not answer
        /// leaves what came before unproved: completeness is uncertain, never reconciled.
        #[test]
        fn sec_010_an_audit_plane_restored_or_gone_leaves_the_restore_uncertain() {
            let f = fixture("reconcile-uncertain");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            sealed_and_shipped(&f, &audit);
            let keys = keys_of(&f.volume);
            let host_id = stamp().host_id;
            let mut known = known(&f);
            let zone_one = format!("security:{ZONE_ONE}");
            let trail = known
                .iter_mut()
                .find(|trail| trail.name == zone_one)
                .expect("zone one");
            assert_eq!(trail.acknowledged, Some(0), "what the Host kept of its ack");
            trail.acknowledged = Some(5);
            let rollback = judge(
                &f,
                host_id,
                None,
                &known,
                &exported(&audit, AUDIT),
                &[],
                &keys,
            );
            assert!(
                matches!(&rollback, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("audit_rollback")),
                "{rollback:?}"
            );
            // A handover from an Audit Plane that did not answer.
            f.engine
                .append(
                    &AuditEvent::new(reconcile::HANDOVER, Subject::System("audit"))
                        .in_resource(ZONE_ONE)
                        .with_facts(&[
                            ("audit_plane", Fact::Text(OLD_AUDIT)),
                            ("checkpoint", Fact::Text("sha256:00")),
                        ]),
                    None,
                )
                .expect("a handover");
            sealed_and_shipped(&f, &audit);
            let gone = judge(&f, host_id, None, &[], &exported(&audit, AUDIT), &[], &keys);
            assert!(matches!(gone, Outcome::Uncertain { .. }), "{gone:?}");
            // Read at the Audit Plane before it too, the chain is whole again.
            let mut both = exported(&audit, AUDIT);
            for trail in &mut both {
                let mut old = trail.segments[0].clone();
                old.audit_plane = OLD_AUDIT.to_owned();
                trail.segments.push(old);
            }
            assert_eq!(
                numbers(&judge(&f, host_id, None, &[], &both, &[], &keys)),
                vec![(0, 1)]
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// The numbers `outcome` holds, with what may be done of each, its finding and the last
        /// one proved.
        fn uncertain(outcome: &Outcome) -> (&'static str, Option<String>, Vec<(String, Standing)>) {
            let Outcome::Uncertain {
                found,
                proved,
                mutations,
            } = outcome
            else {
                panic!("proved: {outcome:?}");
            };
            (
                found.finding.as_str(),
                proved.map(|seq| seq.to_string()),
                standings(mutations),
            )
        }

        fn standings(mutations: &[reconcile::Numbered]) -> Vec<(String, Standing)> {
            mutations
                .iter()
                .map(|held| (held.seq.to_string(), held.standing))
                .collect()
        }

        /// Restore and clone, what accepting a risk gives up (SEC-010): the numbers before the first
        /// one missing are proved, in order; past it a number a seal covers is held apart from one no
        /// seal does.
        #[test]
        fn sec_010_an_uncertain_space_says_what_is_proved_and_what_is_held_past_it() {
            use Standing::{Past, Proved, Unsealed};

            let f = fixture("reconcile-prefix");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_TWO, 0, 2);
            mutation(&f, ZONE_ONE, 0, 4);
            sealed_and_shipped(&f, &audit);
            mutation(&f, ZONE_ONE, 0, 5);
            sealed_and_shipped(&f, &audit);
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let mut trails = exported(&audit, AUDIT);
            let zone_one = format!("security:{ZONE_ONE}");
            let one = trails.iter().position(|trail| trail.name == zone_one);
            let one = one.expect("zone one");
            trails[one].segments[0].seals.pop();
            let judged = |trails: &[Exported]| judge(&f, host_id, None, &[], trails, &[], &keys);
            let of = |numbers: &[(&str, Standing)]| -> Vec<(String, Standing)> {
                let named = numbers.iter();
                named
                    .map(|(seq, held)| ((*seq).to_owned(), *held))
                    .collect()
            };
            let held = [
                ("0.1", Proved),
                ("0.2", Proved),
                ("0.4", Past),
                ("0.5", Unsealed),
            ];
            assert_eq!(
                uncertain(&judged(&trails)),
                ("number_missing", Some("0.2".to_owned()), of(&held))
            );

            // A trail that proves nothing still says what it holds sealed: by the chain back from
            // each seal, whatever is missing between.
            let mut holed = exported(&audit, AUDIT);
            holed[one].segments[0].records.remove(1);
            let (finding, proved, held) = uncertain(&judged(&holed));
            assert_eq!((finding, proved), ("trail_gap", None));
            assert_eq!(held, of(&[("0.1", Unsealed), ("0.2", Past), ("0.5", Past)]));
            // A record whose bytes no seal covers breaks no other: the seal before it still reaches
            // all it sealed.
            let mut forged = exported(&audit, AUDIT);
            let mut record =
                record::AuditRecord::decode(&forged[one].segments[0].records[2]).expect("a record");
            record.principal = "someone else".to_owned();
            forged[one].segments[0].records[2] = record.encode().expect("bytes");
            let (finding, proved, held) = uncertain(&judged(&forged));
            assert_eq!((finding, proved), ("trail_forked", None));
            let past = [
                ("0.1", Past),
                ("0.2", Past),
                ("0.4", Past),
                ("0.5", Unsealed),
            ];
            assert_eq!(held, of(&past));

            // Nothing known of the snapshot's trails: what is held past it is past what is proved, all
            // of it, and what it may hold itself is named and never applied.
            let snapshot = Snapshot {
                last: SecuritySeq::new(0, 1),
                known: None,
                record: &|_, _| Ok(None),
            };
            let whole = exported(&audit, AUDIT);
            let answers = Answers {
                exported: &whole,
                ..Answers::default()
            };
            let unknown = reconcile::reconcile(space(&f), host_id, &snapshot, &answers, &keys);
            assert_eq!(
                uncertain(&unknown),
                (
                    "snapshot_unknown",
                    Some("0.1".to_owned()),
                    of(&[
                        ("0.1", Standing::Reached),
                        ("0.2", Past),
                        ("0.4", Past),
                        ("0.5", Past)
                    ])
                )
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: at a number the snapshot reached, a record it does not say whether it
        /// holds, its own trail not reading there, is named, never passed over nor applied; one it
        /// says it holds is its own.
        #[test]
        fn sec_027_a_record_the_snapshot_does_not_say_it_holds_is_named() {
            let f = fixture("reconcile-untold");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            sealed_and_shipped(&f, &audit);
            let mut before = known(&f);
            mutation(&f, ZONE_ONE, 0, 2);
            let whole = known(&f);
            mutation(&f, ZONE_ONE, 0, 3);
            sealed_and_shipped(&f, &audit);
            let trails = exported(&audit, AUDIT);
            let keys = keys_of(&f.volume);
            let from = |known: &[Known]| {
                let last = SecuritySeq::new(0, 2);
                judge(&f, stamp().host_id, last, known, &trails, &[], &keys)
            };
            assert_eq!(numbers(&from(&whole)), vec![(0, 3)]);
            // The seal both hold stands, and the snapshot's last record does not read.
            let zone_one = format!("security:{ZONE_ONE}");
            for known in before.iter_mut().filter(|known| known.name == zone_one) {
                assert!(known.checkpoint.is_some());
                known.last = None;
            }
            let outcome = from(&before);
            let (finding, proved, held) = uncertain(&outcome);
            assert_eq!(
                (finding, proved.as_deref()),
                ("trail_not_shown", Some("0.2"))
            );
            let of = |seq: &str, held| (seq.to_owned(), held);
            assert_eq!(
                held,
                [of("0.2", Standing::Reached), of("0.3", Standing::Past)]
            );
            // The same when the trail proves nothing, another seal the last of the snapshot's.
            let mut apart = before.clone();
            for known in &mut apart {
                known.checkpoint = Some(Digest::compute(b"another seal"));
            }
            let (_, _, held) = uncertain(&from(&apart));
            assert_eq!(
                held,
                [
                    of("0.1", Standing::Reached),
                    of("0.2", Standing::Reached),
                    of("0.3", Standing::Past)
                ]
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone, a restore after a risk was accepted: from a snapshot older than the
        /// settlement every number is proved through the epoch it opened, and what was given up then
        /// is held in its place as past, never a gap; a newer one goes on from the new epoch; one of
        /// the life given up is of another history. A settlement a crash stopped left an opening of
        /// its own: the one after it gives that up too.
        #[test]
        fn sec_027_a_restore_after_an_accepted_risk_crosses_what_was_given_up() {
            use Standing::{Past, Proved};

            let f = fixture("reconcile-given-up");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            for (zone, number) in [(ZONE_ONE, 1), (ZONE_ONE, 2), (ZONE_TWO, 4)] {
                mutation(&f, zone, 0, number);
            }
            let opening = |epoch: u64| {
                let space = space(&f).to_string();
                f.engine
                    .append(
                        &AuditEvent::new(
                            crate::restore::AUDIT_RISK_ACCEPTED,
                            Subject::System("restore"),
                        )
                        .in_space(f.space)
                        .with_facts(&[
                            ("plane_id", Fact::Text(&space)),
                            ("security_epoch", Fact::Uint(epoch)),
                            ("security_number", Fact::Uint(1)),
                            (reconcile::CROSSED_EPOCH, Fact::Uint(0)),
                            (reconcile::CROSSED_NUMBER, Fact::Uint(2)),
                            ("reason", Fact::Text("a disk was lost")),
                        ]),
                        None,
                    )
                    .expect("an opening");
            };
            opening(1);
            let last_opened = |known: Option<&[Known]>| {
                reconcile::last_opened(&f.engine, space(&f), known).expect("read")
            };
            assert_eq!(last_opened(Some(&[])), SecuritySeq::new(1, 1));
            assert_eq!(last_opened(None), SecuritySeq::new(1, 1));
            let snapshot = known(&f);
            assert_eq!(last_opened(Some(&snapshot)), None, "the snapshot's own");
            opening(2);
            assert_eq!(last_opened(Some(&snapshot)), SecuritySeq::new(2, 1));
            mutation(&f, ZONE_ONE, 2, 2);
            sealed_and_shipped(&f, &audit);
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let trails = exported(&audit, AUDIT);
            let from = |epoch, number| {
                let last = SecuritySeq::new(epoch, number);
                judge(&f, host_id, last, &known(&f), &trails, &[], &keys)
            };
            let of = |numbers: &[(&str, Standing)]| -> Vec<(String, Standing)> {
                let named = numbers.iter();
                named
                    .map(|(seq, held)| ((*seq).to_owned(), *held))
                    .collect()
            };
            let Outcome::Proved {
                mutations,
                watermark,
            } = from(0, 1)
            else {
                panic!("not proved: {:?}", from(0, 1));
            };
            assert_eq!(watermark, SecuritySeq::new(2, 2));
            assert_eq!(
                standings(&mutations),
                of(&[
                    ("0.2", Proved),
                    ("0.4", Past),
                    ("1.1", Past),
                    ("2.1", Proved),
                    ("2.2", Proved)
                ])
            );
            // The trail of what was given up proves nothing: no number past the opening is in doubt.
            let mut apart = known(&f);
            let zone_two = format!("security:{ZONE_TWO}");
            let trail = apart.iter_mut().find(|trail| trail.name == zone_two);
            let trail = trail.expect("zone two");
            trail.checkpoint = Some(Digest::compute(b"another checkpoint"));
            trail.last = None;
            let last = SecuritySeq::new(0, 1);
            let doubtful = judge(&f, host_id, last, &apart, &trails, &[], &keys);
            let (finding, proved, _) = uncertain(&doubtful);
            assert_eq!(
                (finding, proved),
                ("trail_not_shown", Some("2.2".to_owned()))
            );
            assert_eq!(numbers(&from(2, 1)), vec![(2, 2)], "a newer snapshot");
            assert_eq!(numbers(&from(2, 2)), vec![]);
            let (finding, proved, held) = uncertain(&from(0, 4));
            assert_eq!((finding, proved), ("trail_forked", Some("0.4".to_owned())));
            assert_eq!(held, of(&[("1.1", Past), ("2.1", Past), ("2.2", Past)]));
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone, a settlement a crash stopped: the epoch it opened is found again, and a
        /// trail that does not read is refused, never taken for one that opened none.
        #[test]
        fn sec_027_an_opening_that_does_not_read_is_never_taken_for_none() {
            let f = fixture("reconcile-unread-opening");
            mutation(&f, ZONE_ONE, 0, 1);
            let snapshot = known(&f);
            let space_id = space(&f).to_string();
            f.engine
                .append(
                    &AuditEvent::new(
                        crate::restore::AUDIT_RISK_ACCEPTED,
                        Subject::System("restore"),
                    )
                    .in_space(f.space)
                    .with_facts(&[
                        ("plane_id", Fact::Text(&space_id)),
                        ("security_epoch", Fact::Uint(1)),
                        ("security_number", Fact::Uint(1)),
                        ("reason", Fact::Text("a disk was lost")),
                    ]),
                    None,
                )
                .expect("an opening");
            let last_opened = || reconcile::last_opened(&f.engine, space(&f), Some(&snapshot));
            assert_eq!(last_opened(), Ok(SecuritySeq::new(1, 1)));

            let day = holding(&f.root, crate::restore::AUDIT_RISK_ACCEPTED.as_bytes());
            let whole = std::fs::read(&day).expect("read");
            std::fs::write(&day, &whole[..whole.len() - 5]).expect("cut");
            assert!(last_opened().is_err(), "a day file cut inside a record");

            std::fs::write(&day, vec![0xff; whole.len()]).expect("damaged");
            assert!(last_opened().is_err(), "a day file that does not read");

            std::fs::remove_file(&day).expect("removed");
            assert!(
                last_opened().is_err(),
                "a day no anchor says retention took"
            );

            std::fs::write(&day, &whole).expect("put back");
            assert_eq!(last_opened(), Ok(SecuritySeq::new(1, 1)));

            // A trail read past its end now, by a process that did not write it.
            let after = known(&f);
            std::fs::remove_file(&day).expect("removed");
            let (_, time) = guard();
            let reopened = Engine::with_registry(&f.volume, REGISTRY, stamp(), time, None);
            let reopened = reopened.expect("opens");
            assert!(reconcile::last_opened(&reopened, space(&f), Some(&after)).is_err());

            // The trail that no longer says what it is of, and the one gone whole.
            let trail = day.parent().expect("a trail").to_path_buf();
            let named = trail.join("META.cbor");
            let meta = std::fs::read(&named).expect("read");
            std::fs::write(&named, [0xff; 8]).expect("damaged");
            for known in [Some(&snapshot[..]), Some(&after[..]), None] {
                let unread = reconcile::last_opened(&reopened, space(&f), known);
                let why = unread.expect_err("a trail that does not say what it is of");
                assert!(why.contains("the trail `security:plane/control`"), "{why}");
            }
            std::fs::write(&named, meta).expect("put back");
            std::fs::remove_dir_all(&trail).expect("removed");
            let gone = reconcile::last_opened(&reopened, space(&f), Some(&after));
            assert!(gone.expect_err("gone").contains("it is gone"));
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: no opening is ever written in a zone's trail, so one that does not read
        /// refuses nothing, whether or not the snapshot said where it ended.
        #[test]
        fn sec_027_a_zone_s_trail_that_does_not_read_hides_no_opening() {
            let f = fixture("reconcile-unread-zone");
            mutation(&f, ZONE_ONE, 0, 1);
            let snapshot = known(&f);
            let day = holding(&f.root, ZONE_ONE.as_bytes());
            std::fs::write(&day, [0xff; 64]).expect("damaged");
            for known in [Some(&snapshot[..]), None] {
                assert_eq!(
                    reconcile::last_opened(&f.engine, space(&f), known),
                    Ok(None)
                );
            }
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// The one day file under `directory` that holds `text`.
        fn holding(directory: &std::path::Path, text: &[u8]) -> std::path::PathBuf {
            let mut found = Vec::new();
            let mut left = vec![directory.to_path_buf()];
            while let Some(path) = left.pop() {
                if path.is_dir() {
                    let entries = std::fs::read_dir(&path).expect("listed");
                    left.extend(entries.map(|entry| entry.expect("an entry").path()));
                } else if path.to_string_lossy().ends_with(trail::DAY_SUFFIX)
                    && std::fs::read(&path)
                        .expect("read")
                        .windows(text.len())
                        .any(|held| held == text)
                {
                    found.push(path);
                }
            }
            assert_eq!(found.len(), 1, "{found:?}");
            found.remove(0)
        }

        /// Restore and clone: a trail that proves nothing still shows which numbers are of another
        /// history, and none from the first of them on is proved, whichever trail holds it.
        #[test]
        fn sec_027_a_number_of_another_history_stops_the_proof_in_every_trail() {
            use Standing::{Past, Proved};

            let f = fixture("reconcile-other-life");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_ONE, 0, 2);
            mutation(&f, ZONE_TWO, 0, 3);
            for zone in [ZONE_ONE, ZONE_TWO] {
                mutation(&f, zone, 0, 4);
            }
            mutation(&f, ZONE_TWO, 0, 5);
            sealed_and_shipped(&f, &audit);
            let zone_one = format!("security:{ZONE_ONE}");
            let other = Digest::compute(b"another life's");
            // The snapshot knows ZONE_ONE alone, up to its record `end`, of another life.
            let judged = |last: u64, end: u64| {
                let known = [Known {
                    name: zone_one.clone(),
                    checkpoint: Some(Digest::compute(b"a seal the Audit Plane never kept")),
                    acknowledged: None,
                    last: Some((end, other.clone())),
                    judged: None,
                }];
                let snapshot = Snapshot {
                    last: SecuritySeq::new(0, last),
                    known: Some(&known),
                    record: &|_, seq| {
                        let own = exported(&audit, AUDIT)
                            .into_iter()
                            .find(|trail| trail.name == zone_one)
                            .map(|trail| {
                                crate::audit::record::digest_of(
                                    &trail.segments[0].records
                                        [usize::try_from(seq).expect("a place")],
                                )
                            });
                        Ok(if seq < end { own } else { Some(other.clone()) })
                    },
                };
                uncertain(&reconcile::reconcile(
                    space(&f),
                    stamp().host_id,
                    &snapshot,
                    &Answers {
                        exported: &exported(&audit, AUDIT),
                        ..Answers::default()
                    },
                    &keys_of(&f.volume),
                ))
            };
            let of = |numbers: &[(&str, Standing)]| -> Vec<(String, Standing)> {
                let named = numbers.iter();
                named
                    .map(|(seq, held)| ((*seq).to_owned(), *held))
                    .collect()
            };
            // 0.2 is another record in the snapshot, which reached it.
            let (_, proved, held) = judged(2, 1);
            assert_eq!(proved.as_deref(), Some("0.2"));
            assert_eq!(
                held,
                of(&[
                    ("0.2", Past),
                    ("0.3", Past),
                    ("0.4", Past),
                    ("0.4", Past),
                    ("0.5", Past)
                ])
            );
            // 0.4 is the first number held apart: 0.3 is proved before it, and neither the 0.4 of the
            // other trail nor 0.5.
            let (_, proved, held) = judged(2, 2);
            assert_eq!(proved.as_deref(), Some("0.3"));
            assert_eq!(
                held,
                of(&[("0.3", Proved), ("0.4", Past), ("0.4", Past), ("0.5", Past)])
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: what an operator accepts follows the numbers, one no seal covers included,
        /// whatever trail holds the later ones.
        #[test]
        fn sec_010_what_is_held_past_a_missing_number_is_in_order() {
            use Standing::{Past, Proved, Unsealed};

            let f = fixture("reconcile-in-order");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_TWO, 0, 4);
            sealed_and_shipped(&f, &audit);
            mutation(&f, ZONE_ONE, 0, 3);
            sealed_and_shipped(&f, &audit);
            let mut trails = exported(&audit, AUDIT);
            let zone_one = format!("security:{ZONE_ONE}");
            for trail in trails.iter_mut().filter(|trail| trail.name == zone_one) {
                trail.segments[0].seals.pop();
            }
            let keys = keys_of(&f.volume);
            let outcome = judge(&f, stamp().host_id, None, &[], &trails, &[], &keys);
            let held = [("0.1", Proved), ("0.3", Unsealed), ("0.4", Past)]
                .map(|(seq, held)| (seq.to_owned(), held));
            assert_eq!(
                uncertain(&outcome),
                ("number_missing", Some("0.1".to_owned()), held.to_vec())
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// What `restore run` makes of `known`, the snapshot's own trails, and of what the settlement
        /// its marker records judged.
        fn after(known: &[Known], judged: &BTreeMap<String, reconcile::Judged>) -> Vec<Known> {
            let mut known = known.to_vec();
            for (name, place) in judged {
                match known.iter_mut().find(|known| known.name == *name) {
                    Some(known) => known.judged = Some(place.clone()),
                    None => known.push(Known {
                        name: name.clone(),
                        checkpoint: None,
                        acknowledged: None,
                        last: None,
                        judged: Some(place.clone()),
                    }),
                }
            }
            known
        }

        fn judged_at(audit_plane: &str, place: reconcile::Place) -> reconcile::Judged {
            reconcile::Judged {
                place,
                audit_plane: audit_plane.to_owned(),
            }
        }

        /// SEC-010 (Restore and clone): an Audit Plane that showed the last record a settlement judged,
        /// answers, and no longer reaches it was restored from before it: `audit_rollback`, and what was
        /// judged stays lacking at each later restore. Nothing is said of it where the trail reaches that
        /// record, or where the one that showed it was replaced or does not answer, whole or of that
        /// trail.
        #[test]
        fn sec_010_an_audit_plane_restored_from_before_what_was_judged_is_a_rollback() {
            let f = fixture("reconcile-judged-lost");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let (zone_one, zone_two) = (
                format!("security:{ZONE_ONE}"),
                format!("security:{ZONE_TWO}"),
            );
            mutation(&f, ZONE_ONE, 0, 1);
            sealed_and_shipped(&f, &audit);
            let shorter = exported(&audit, AUDIT);
            mutation(&f, ZONE_ONE, 0, 2);
            mutation(&f, ZONE_TWO, 0, 3);
            sealed_and_shipped(&f, &audit);
            let whole = exported(&audit, AUDIT);

            let of =
                |known: &[Known], planes: &[&str], trails: &[Exported], unread: &[Shortfall]| {
                    let planes: Vec<String> =
                        planes.iter().map(|name| (*name).to_owned()).collect();
                    let snapshot = Snapshot {
                        last: SecuritySeq::new(0, 3),
                        known: Some(known),
                        record: &|_, _| Ok(None),
                    };
                    let answers = Answers {
                        audit_planes: &planes,
                        exported: trails,
                        shortfalls: unread,
                    };
                    (
                        reconcile::reconcile(space(&f), host_id, &snapshot, &answers, &keys),
                        reconcile::judged(host_id, &snapshot, &answers, &keys),
                    )
                };
            let (_, judged) = of(&[], &[AUDIT], &whole, &[]);
            assert_eq!(judged[&zone_one].audit_plane, AUDIT);
            // Of several, the newest that holds that record.
            for (newest, shown) in [(&shorter, AUDIT), (&whole, SUCCESSOR)] {
                let segments = [(SUCCESSOR, newest), (AUDIT, &whole)].map(|(plane, trails)| {
                    let mut held = trails.iter().filter(|trail| trail.name == zone_one);
                    let held = &held.next().expect("held").segments[0];
                    Segment {
                        audit_plane: plane.to_owned(),
                        ..held.clone()
                    }
                });
                let trails = [Exported {
                    name: zone_one.clone(),
                    segments: segments.into(),
                }];
                let (_, judged) = of(&[], &[SUCCESSOR, AUDIT], &trails, &[]);
                assert_eq!(judged[&zone_one].audit_plane, shown);
            }
            let second = after(&[], &judged);
            let without = |trails: &[Exported], name: &str| -> Vec<Exported> {
                let kept = trails.iter().filter(|trail| trail.name != name);
                kept.cloned().collect()
            };
            let absent = without(&whole, &zone_two);
            let short: Vec<Exported> = shorter
                .iter()
                .cloned()
                .chain(whole.iter().filter(|trail| trail.name == zone_two).cloned())
                .collect();

            // Exactly as far as what was judged, and further.
            assert_eq!(numbers(&of(&second, &[AUDIT], &whole, &[]).0), vec![]);
            for (what, name, trails) in [
                ("absent", &zone_two, &absent),
                ("shorter", &zone_one, &short),
                ("nothing held", &zone_one, &Vec::new()),
            ] {
                for planes in [&[AUDIT][..], &[SUCCESSOR, AUDIT]] {
                    let (outcome, kept) = of(&second, planes, trails, &[]);
                    let (finding, proved, _) = uncertain(&outcome);
                    assert_eq!(finding, "audit_rollback", "{what}: {outcome:?}");
                    assert_eq!(proved.as_deref(), Some("0.3"), "{what}");
                    let Outcome::Uncertain { found, .. } = &outcome else {
                        unreachable!()
                    };
                    assert!(found.why.contains(name.as_str()) && found.why.contains(AUDIT));
                    // Accepted, it is still what the Audit Plane lacks.
                    assert_eq!(kept, judged, "{what}");
                }
                // Another Audit Plane that does not answer hides none of it; what this one could not
                // read of the trail is not lost.
                let unread = |trail: Option<&str>| Shortfall {
                    trail: trail.map(ToOwned::to_owned),
                    through: None,
                    record: None,
                    finding: Finding::AuditPlaneUnavailable,
                    shown: "it did not answer".to_owned(),
                };
                let finding = |unread| uncertain(&of(&second, &[AUDIT], trails, &[unread]).0).0;
                assert_eq!(finding(unread(None)), "audit_rollback", "{what}");
                if what != "nothing held" {
                    let read = finding(unread(Some(name)));
                    assert_ne!(read, "audit_rollback", "{what}");
                }
            }
            // Replaced, or not answering: what shows it is not asked.
            for planes in [&[][..], &[SUCCESSOR]] {
                assert_eq!(numbers(&of(&second, planes, &absent, &[]).0), vec![]);
            }

            // Two settlements merged, each trail by the Audit Plane that showed it: the first alone is
            // rolled back.
            let mut merged = judged.clone();
            let moved = judged_at(SUCCESSOR, judged[&zone_two].place.clone());
            merged.insert(zone_two.clone(), moved);
            let merged = after(&[], &merged);
            for (planes, trails, rolled_back) in [
                (&[AUDIT][..], &absent, false),
                (&[SUCCESSOR], &absent, true),
                (&[SUCCESSOR], &without(&whole, &zone_one), false),
                (&[AUDIT], &without(&whole, &zone_one), true),
            ] {
                let (outcome, _) = of(&merged, planes, trails, &[]);
                let found = matches!(&outcome, Outcome::Uncertain { found, .. }
                    if found.finding == Finding::AuditRollback);
                assert_eq!(found, rolled_back, "{planes:?}: {outcome:?}");
            }
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: the records a settlement judged are at the Audit Plane and in no trail
        /// of the space, so a snapshot taken after it says how far each was judged. What a trail holds
        /// up to there is not in doubt at the next restore, nor at the one after it, and what is made
        /// past it is proved. A snapshot older than the settlement, a trail not read or not verified
        /// at it, a record sealed only after it, or another one at that place, is judged as if for the
        /// first time.
        #[test]
        fn sec_027_what_a_settlement_judged_is_judged_once() {
            let f = fixture("reconcile-judged");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let (zone_one, zone_two) = (
                format!("security:{ZONE_ONE}"),
                format!("security:{ZONE_TWO}"),
            );
            mutation(&f, ZONE_ONE, 0, 1);
            sealed_and_shipped(&f, &audit);
            let first = known(&f);
            mutation(&f, ZONE_ONE, 0, 2);
            mutation(&f, ZONE_TWO, 0, 3);
            sealed_and_shipped(&f, &audit);
            let trails = exported(&audit, AUDIT);
            let from = |last: u64, known: &[Known], trails: &[Exported]| {
                let last = SecuritySeq::new(0, last);
                judge(&f, host_id, last, known, trails, &[], &keys)
            };
            let settled = |known: &[Known], trails: &[Exported]| {
                let snapshot = Snapshot {
                    last: None,
                    known: Some(known),
                    record: &|known, seq| {
                        reconcile::snapshot_record(&f.engine, space(&f), known, seq)
                    },
                };
                let answers = Answers {
                    exported: trails,
                    ..Answers::default()
                };
                reconcile::judged(host_id, &snapshot, &answers, &keys)
            };
            let place = |trail: &str, seq: u64| {
                let held = trails.iter().find(|held| held.name == trail).expect("held");
                let at = usize::try_from(seq).expect("a place");
                let record = &held.segments[0].records[at];
                let place = (seq, record::digest_of(record));
                (trail.to_owned(), judged_at(AUDIT, place))
            };
            assert_eq!(numbers(&from(1, &first, &trails)), vec![(0, 2), (0, 3)]);
            let judged = settled(&first, &trails);
            let places = BTreeMap::from([place(&zone_one, 1), place(&zone_two, 0)]);
            assert_eq!(judged, places);

            // The second snapshot: the numbers in its counter, their records in none of its trails.
            assert_eq!(uncertain(&from(3, &first, &trails)).0, "trail_forked");
            let second = after(&first, &judged);
            assert_eq!(numbers(&from(3, &second, &trails)), vec![]);
            // What is made after it is proved, in another trail and in one judged so far.
            mutation(&f, "plane/control", 0, 4);
            mutation(&f, ZONE_ONE, 0, 5);
            sealed_and_shipped(&f, &audit);
            let later = exported(&audit, AUDIT);
            assert_eq!(numbers(&from(3, &second, &later)), vec![(0, 4), (0, 5)]);
            // The settlement of that restore keeps what the one before it judged of a trail it does
            // not read, and goes further in the others.
            let without: Vec<Exported> = later
                .iter()
                .filter(|trail| trail.name != zone_two)
                .cloned()
                .collect();
            let again = settled(&second, &without);
            assert_eq!(again.len(), 3);
            assert_eq!(again[&zone_two], judged[&zone_two]);
            assert_eq!(again[&zone_one].place.0, 2);
            assert_eq!(numbers(&from(5, &after(&first, &again), &later)), vec![]);

            // What no settlement judged stays in doubt.
            let without = |trails: &[Exported], name: &str| -> Vec<Exported> {
                let kept = trails.iter().filter(|trail| trail.name != name);
                kept.cloned().collect()
            };
            let changed = |name: &str, change: &dyn Fn(&mut Segment)| {
                let mut trails = trails.clone();
                for trail in trails.iter_mut().filter(|trail| trail.name == name) {
                    change(&mut trail.segments[0]);
                }
                trails
            };
            let forged = |segment: &mut Segment| {
                let seal = segment.seals.last_mut().expect("a seal");
                let last = seal.len() - 1;
                seal[last] ^= 1;
            };
            for (what, at, expected) in [
                ("not read", without(&trails, &zone_two), None),
                ("not verified", changed(&zone_two, &forged), None),
                (
                    "under no seal",
                    changed(&zone_two, &|segment| segment.seals.clear()),
                    None,
                ),
                (
                    "sealed further since",
                    changed(&zone_one, &|segment| drop(segment.seals.pop())),
                    Some(place(&zone_one, 0).1),
                ),
            ] {
                let judged = settled(&first, &at);
                let name = if expected.is_some() {
                    &zone_one
                } else {
                    &zone_two
                };
                assert_eq!(judged.get(name), expected.as_ref(), "{what}");
                let (finding, proved, _) = uncertain(&from(3, &after(&first, &judged), &trails));
                assert_eq!(
                    (finding, proved.as_deref()),
                    ("trail_forked", Some("0.3")),
                    "{what}"
                );
            }
            for another in [
                (0, Digest::compute(b"another")),
                (1, judged[&zone_two].place.1.clone()),
            ] {
                let mut other = judged.clone();
                other.insert(zone_two.clone(), judged_at(OLD_AUDIT, another));
                let outcome = from(3, &after(&first, &other), &trails);
                assert_eq!(
                    uncertain(&outcome).0,
                    "trail_forked",
                    "another record there"
                );
            }
            // A trail answered without its start is judged only where the snapshot shows what it was.
            let mut headless = later.clone();
            for trail in headless.iter_mut().filter(|trail| trail.name == zone_one) {
                trail.segments[0].records.remove(0);
                trail.segments[0].seals.remove(0);
            }
            assert_eq!(settled(&second, &headless)[&zone_one].place.0, 2);
            assert!(!settled(&[], &headless).contains_key(&zone_one));

            // The restored Host wrote and sealed in the place of what was replayed: the trail was judged
            // whole, and nothing is taken of what stands after it, which is not the Host's.
            let mut apart = second.clone();
            for known in apart.iter_mut().filter(|known| known.name == zone_one) {
                known.checkpoint = Some(Digest::compute(b"a seal of its own"));
                known.last = Some((1, Digest::compute(b"a record of its own")));
            }
            assert_eq!(numbers(&from(3, &apart, &trails)), vec![]);
            let (finding, proved, held) = uncertain(&from(3, &apart, &later));
            assert_eq!(
                (finding, proved.as_deref()),
                ("trail_not_shown", Some("0.4"))
            );
            let of = |seq: &str, held| (seq.to_owned(), held);
            assert_eq!(
                held,
                [of("0.4", Standing::Proved), of("0.5", Standing::Past)]
            );
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: a Host lost or stopped before its next seal leaves the
        /// Audit Plane ordinary records no seal ever covers. They are no doubt at the restores after the
        /// settlement that judged the trail through its last seal, though the restored Host wrote in the
        /// place of what it judged. A `security_seq` past that seal is, and so are a record sealed since
        /// and another record where the one judged stood.
        #[test]
        fn sec_027_a_tail_never_sealed_past_what_was_judged_is_in_doubt_only_with_a_number() {
            let f = fixture("reconcile-judged-tail");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let zone_one = format!("security:{ZONE_ONE}");
            let shipped = |f: &Fixture| {
                let toward = record_naming("audit-plane/default", &[]);
                let pass = block_on(f.shipping.pass(&toward, &audit)).expect("a pass");
                assert_eq!(pass.behind, 0, "{pass:?}");
                exported(&audit, AUDIT)
            };
            mutation(&f, ZONE_ONE, 0, 1);
            sealed_and_shipped(&f, &audit);
            let first = known(&f);
            mutation(&f, ZONE_ONE, 0, 2);
            sealed_and_shipped(&f, &audit);
            let whole = exported(&audit, AUDIT);
            plain(&f.engine, ZONE_ONE);
            plain(&f.engine, ZONE_ONE);
            let tailed = shipped(&f);

            let judged_from = |known: &[Known], trails: &[Exported]| {
                let snapshot = Snapshot {
                    last: SecuritySeq::new(0, 1),
                    known: Some(known),
                    record: &|known, seq| {
                        reconcile::snapshot_record(&f.engine, space(&f), known, seq)
                    },
                };
                let answers = Answers {
                    exported: trails,
                    ..Answers::default()
                };
                reconcile::judged(host_id, &snapshot, &answers, &keys)
            };
            let judged = judged_from(&first, &tailed);
            assert_eq!(judged[&zone_one].place.0, 1, "through its last seal");
            let of_zone_one = |trails: &[Exported]| {
                let mut trails = trails.iter();
                let trail = trails.find(|trail| trail.name == zone_one).expect("held");
                trail.segments[0].records.len()
            };
            assert_eq!((of_zone_one(&whole), of_zone_one(&tailed)), (2, 4));

            // The snapshot after the settlement: the restored Host wrote and sealed in the place of
            // what was replayed.
            let mut second = after(&first, &judged);
            for known in second.iter_mut().filter(|known| known.name == zone_one) {
                known.checkpoint = Some(Digest::compute(b"a seal of its own"));
                known.last = Some((1, Digest::compute(b"a record of its own")));
            }
            let from = |known: &[Known], trails: &[Exported]| {
                let last = SecuritySeq::new(0, 2);
                judge(&f, host_id, last, known, trails, &[], &keys)
            };
            assert_eq!(numbers(&from(&second, &tailed)), vec![]);
            assert_eq!(
                numbers(&from(&second, &whole)),
                vec![],
                "the tail not there"
            );
            assert_eq!(
                judged_from(&second, &tailed),
                judged,
                "nor at the one after"
            );

            // Another record where the one judged stood.
            let mut other = second.clone();
            for known in other.iter_mut().filter(|known| known.name == zone_one) {
                known.judged = Some(judged_at(AUDIT, (1, Digest::compute(b"another"))));
            }
            assert_eq!(uncertain(&from(&other, &tailed)).0, "trail_not_shown");

            // A number in the tail, one the snapshot reached or past its last, sealed or not: the pass
            // seals what carries one, so the seal is taken off.
            for number in [2, 3] {
                mutation(&f, ZONE_ONE, 0, number);
                let mut numbered = shipped(&f);
                for (sealed, standing) in [(true, Standing::Past), (false, Standing::Unsealed)] {
                    if !sealed {
                        for trail in numbered.iter_mut().filter(|trail| trail.name == zone_one) {
                            trail.segments[0].seals.truncate(2);
                        }
                    }
                    let (finding, proved, held) = uncertain(&from(&second, &numbered));
                    assert_eq!(finding, "trail_not_shown", "0.{number}, {sealed}");
                    assert_eq!(proved.as_deref(), Some("0.2"));
                    let of_number = (format!("0.{number}"), standing);
                    assert!(held.contains(&of_number), "{held:?}: {of_number:?}");
                }
            }
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// The same, the tail sealed since the settlement: judged as if for the first time.
        #[test]
        fn sec_027_a_tail_sealed_since_what_was_judged_is_in_doubt() {
            let f = fixture("reconcile-judged-tail-sealed");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let zone_one = format!("security:{ZONE_ONE}");
            mutation(&f, ZONE_ONE, 0, 1);
            sealed_and_shipped(&f, &audit);
            let before = exported(&audit, AUDIT);
            let held = before.iter().find(|trail| trail.name == zone_one);
            let record = &held.expect("held").segments[0].records[0];
            let place = (0, record::digest_of(record));
            plain(&f.engine, ZONE_ONE);
            sealed_and_shipped(&f, &audit);
            let known = [Known {
                name: zone_one.clone(),
                checkpoint: Some(Digest::compute(b"a seal of its own")),
                acknowledged: None,
                last: Some((0, Digest::compute(b"a record of its own"))),
                judged: Some(judged_at(AUDIT, place)),
            }];
            let last = SecuritySeq::new(0, 1);
            let from = |trails| judge(&f, host_id, last, &known, trails, &[], &keys);
            assert_eq!(numbers(&from(&before)), vec![]);
            let outcome = from(&exported(&audit, AUDIT));
            assert_eq!(uncertain(&outcome).0, "trail_not_shown");
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// Restore and clone: a trail the Audit Plane holds with no seal at all when a settlement
        /// judges it, read whole and with no `security_seq`, leaves nothing to judge up to its last
        /// record, whose digest pins every one before it. So it is no doubt at the restores after it,
        /// though the restored Host wrote in the place of it, and a seal through what was judged confirms
        /// those very bytes. A record sealed past it, a number past it, another record there and a trail
        /// that no longer reaches it are each in doubt, and a trail that holds a number no seal covers is
        /// never recorded.
        #[test]
        fn sec_027_a_trail_judged_with_no_seal_and_no_number_is_judged_once() {
            let f = fixture("reconcile-judged-never-sealed");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            let (keys, host_id) = (keys_of(&f.volume), stamp().host_id);
            let zone_one = format!("security:{ZONE_ONE}");
            let planes = [AUDIT.to_owned()];
            let shipped = |f: &Fixture| {
                let toward = record_naming("audit-plane/default", &[]);
                let pass = block_on(f.shipping.pass(&toward, &audit)).expect("a pass");
                assert_eq!(pass.behind, 0, "{pass:?}");
                exported(&audit, AUDIT)
            };
            let under = |keys: &checkpoint::Keys, known: &[Known], trails: &[Exported]| {
                let snapshot = Snapshot {
                    last: SecuritySeq::new(0, 1),
                    known: Some(known),
                    record: &|_, _| Ok(None),
                };
                let answers = Answers {
                    audit_planes: &planes,
                    exported: trails,
                    shortfalls: &[],
                };
                (
                    reconcile::reconcile(space(&f), host_id, &snapshot, &answers, keys),
                    reconcile::judged(host_id, &snapshot, &answers, keys),
                )
            };
            let from = |known: &[Known], trails: &[Exported]| under(&keys, known, trails);
            // The snapshot after a settlement: the restored Host wrote and sealed in the place of what
            // was judged.
            let second = |judged: &BTreeMap<String, reconcile::Judged>| {
                [Known {
                    name: zone_one.clone(),
                    checkpoint: Some(Digest::compute(b"a seal of its own")),
                    acknowledged: None,
                    last: Some((0, Digest::compute(b"a record of its own"))),
                    judged: judged.get(&zone_one).cloned(),
                }]
            };
            let changed = |trails: &[Exported], change: &dyn Fn(&mut Segment)| {
                let mut trails = trails.to_vec();
                for trail in trails.iter_mut().filter(|trail| trail.name == zone_one) {
                    change(&mut trail.segments[0]);
                }
                trails
            };
            let unsealed = |trails: &[Exported]| changed(trails, &|held| held.seals.clear());

            plain(&f.engine, ZONE_ONE);
            plain(&f.engine, ZONE_ONE);
            let never_sealed = shipped(&f);
            let held = &never_sealed.iter().find(|trail| trail.name == zone_one);
            let held = &held.expect("held").segments[0];
            assert_eq!((held.records.len(), held.seals.len()), (2, 0));
            let (_, judged) = from(&[], &never_sealed);
            let second_backup = second(&judged);
            let (outcome, again) = from(&second_backup, &never_sealed);
            assert_eq!(numbers(&outcome), vec![], "judged at the settlement");
            let last = (1, record::digest_of(&held.records[1]));
            assert_eq!(judged[&zone_one], judged_at(AUDIT, last), "its last record");
            assert_eq!(again, judged, "nor at the one after");

            // A seal through it, then an ordinary record past that seal, then without any.
            sealed_and_shipped(&f, &audit);
            let confirmed = exported(&audit, AUDIT);
            assert_eq!(numbers(&from(&second_backup, &confirmed).0), vec![]);
            plain(&f.engine, ZONE_ONE);
            let tailed = shipped(&f);
            for trails in [&tailed, &unsealed(&tailed)] {
                assert_eq!(numbers(&from(&second_backup, trails).0), vec![]);
            }

            // Sealed past it.
            sealed_and_shipped(&f, &audit);
            let further = exported(&audit, AUDIT);
            let finding = |trails: &[Exported]| {
                let (outcome, _) = from(&second_backup, trails);
                uncertain(&outcome).0
            };
            assert_eq!(finding(&further), "trail_not_shown");

            // A number past it, sealed or not, and no settlement records a trail that holds one no seal
            // covers.
            mutation(&f, ZONE_ONE, 0, 2);
            let numbered = shipped(&f);
            for (trails, standing) in [
                (&numbered, Standing::Past),
                (&unsealed(&numbered), Standing::Unsealed),
            ] {
                let (outcome, _) = from(&second_backup, trails);
                let (finding, _, held) = uncertain(&outcome);
                assert_eq!(finding, "trail_not_shown");
                assert_eq!(held, [("0.2".to_owned(), standing)]);
            }
            assert!(!from(&[], &unsealed(&numbered)).1.contains_key(&zone_one));
            // Right past it too.
            let (_, up_to_it) = from(&[], &unsealed(&tailed));
            assert_eq!(up_to_it[&zone_one].place.0, 2);
            for trails in [&numbered, &unsealed(&numbered)] {
                let (outcome, _) = from(&second(&up_to_it), trails);
                assert_eq!(uncertain(&outcome).0, "trail_not_shown");
            }
            // Its number taken off by the Audit Plane that showed it, and shown whole later.
            let stripped = changed(&unsealed(&numbered), &|held| {
                let last = held.records.last_mut().expect("a record");
                let mut record = record::AuditRecord::decode(last).expect("a record");
                record.facts.remove("security_number");
                *last = record.encode().expect("bytes");
            });
            let (_, of_stripped) = from(&[], &stripped);
            assert_eq!(of_stripped[&zone_one].place.0, 3);
            for trails in [&numbered, &unsealed(&numbered)] {
                let (outcome, _) = from(&second(&of_stripped), trails);
                assert_eq!(uncertain(&outcome).0, "trail_not_shown");
            }

            // A seal by a key revoked since covers nothing until another stands over it: the same.
            let ring = crate::keys::ring::directory(
                &f.volume,
                permguard_host_core::rings::HOST_OPERATIONS,
            )
            .expect("the ring directory");
            let document = crate::keys::ring::export(ring.path()).expect("exported");
            let mut document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
            let kid = document["keys"][0]["kid"].clone();
            document["revoked"] = serde_json::json!([{ "kid": kid }]);
            let revoked = checkpoint::Keys::from_document(&document.to_string()).expect("keys");
            let (_, of_revoked) = under(&revoked, &[], &further);
            assert_eq!(of_revoked[&zone_one].place.0, 2);
            let (outcome, _) = under(&revoked, &second(&of_revoked), &further);
            assert_eq!(numbers(&outcome), vec![]);
            assert_eq!(
                uncertain(&from(&second(&of_revoked), &numbered).0).0,
                "trail_not_shown"
            );
            let (_, of_numbered) = under(&revoked, &[], &numbered);
            assert!(!of_numbered.contains_key(&zone_one));

            // Cut short, or gone; and one answered without its start is not recorded.
            let cut = changed(&never_sealed, &|held| drop(held.records.pop()));
            assert_eq!(finding(&cut), "audit_rollback");
            assert_eq!(finding(&[]), "audit_rollback");
            let headless = changed(&never_sealed, &|held| drop(held.records.remove(0)));
            assert!(from(&[], &headless).1.is_empty());
            let _ = std::fs::remove_dir_all(&f.root);
        }

        /// What reconcile found keeps a stable code, and words no record refuses: bounded, and never
        /// of a secret's shape. The numbers not applied are named in ranges, each of them counted
        /// when they are too many to name.
        #[test]
        fn what_reconcile_found_is_recorded_whatever_its_words() {
            for finding in Finding::ALL {
                assert_eq!(Finding::parse(finding.as_str()), Some(finding));
            }
            assert_eq!(Finding::parse("lost"), None);
            let long = Found::new(Finding::TrailGap, "é".repeat(reconcile::MAX_WORDS));
            assert!(long.why.len() <= reconcile::MAX_WORDS && long.why.ends_with('…'));
            let secret = Found::new(Finding::TrailGap, "Bearer abcdefghijklmnop");
            assert!(!secret.why.contains("abcdef"), "{secret:?}");

            let number = |epoch, number| SecuritySeq::new(epoch, number).expect("a number");
            let named = [(0, 9), (0, 11), (0, 12), (0, 14), (1, 1)].map(|(e, n)| number(e, n));
            assert_eq!(reconcile::in_ranges(&named), "0.9, 0.11-0.12, 0.14, 1.1");
            assert_eq!(reconcile::in_ranges(&[]), "");
            let many: Vec<_> = (1..=20_000).map(|n| number(0, 2 * n)).collect();
            let text = reconcile::in_ranges(&many);
            assert!(text.len() <= reconcile::MAX_NOT_APPLIED);
            let rest = text.rsplit(", ").next().expect("the rest");
            let named = text.split(", ").count() - 1;
            assert_eq!(
                rest,
                format!("{} of 0.{}-0.40000", 20_000 - named, 2 * (named + 1))
            );
        }

        /// Restore and clone (`risk_accepted`): a new epoch's first record crosses where it names
        /// the last number of the epoch before; one that names another is a gap.
        #[test]
        fn sec_027_reconcile_crosses_an_epoch_only_where_its_first_record_says() {
            let f = fixture("reconcile-epoch");
            let audit = StandIn::new(AUDIT, keys_of(&f.volume));
            mutation(&f, ZONE_ONE, 0, 1);
            mutation(&f, ZONE_ONE, 0, 2);
            let crossing = |crossed: u64| {
                let space = space(&f).to_string();
                f.engine
                    .append(
                        &AuditEvent::new("assignments.crossed", Subject::System("authority"))
                            .in_resource(ZONE_TWO)
                            .with_facts(&[
                                ("plane_id", Fact::Text(&space)),
                                ("security_epoch", Fact::Uint(1)),
                                ("security_number", Fact::Uint(1)),
                                ("crossed_epoch", Fact::Uint(0)),
                                ("crossed_number", Fact::Uint(crossed)),
                            ]),
                        None,
                    )
                    .expect("a crossing record");
            };
            crossing(2);
            sealed_and_shipped(&f, &audit);
            let keys = keys_of(&f.volume);
            let host_id = stamp().host_id;
            let trails = exported(&audit, AUDIT);
            let outcome = judge(&f, host_id, None, &[], &trails, &[], &keys);
            assert_eq!(numbers(&outcome), vec![(0, 1), (0, 2), (1, 1)]);
            // Without number 2, the crossing names a number the trails lack: a gap.
            let mut without: Vec<Exported> = trails.clone();
            without.retain(|trail| trail.name != format!("security:{ZONE_ONE}"));
            let gap = judge(
                &f,
                host_id,
                SecuritySeq::new(0, 0),
                &[],
                &without,
                &[],
                &keys,
            );
            assert!(matches!(gap, Outcome::Uncertain { .. }), "{gap:?}");
            let _ = std::fs::remove_dir_all(&f.root);
        }
    }
}

/// A ring transition of a space's key set is recorded (`req1-iam-community.md` Keys; D-WP24b-1):
/// the set is named `<plane_id>.<kind>`, longer than a ring named by its kind alone, and the
/// `operations` record of its transition takes it whole.
#[test]
fn a_space_rings_transition_is_recorded_whole() {
    let schema = REGISTRY
        .iter()
        .find(|schema| schema.action == crate::keys::ring::AUDIT_TRANSITION)
        .expect("the transition's schema");
    let ring = permguard_host_core::rings::in_space(
        permguard_host_core::ids::PlaneId::from_bytes([0x01; 16]),
        permguard_host_core::rings::AUTHORITY_TRUST,
    );
    let facts = facts_of(
        schema,
        &[
            ("ring", Fact::Text(ring)),
            ("kind", Fact::Text("activated")),
            ("epoch", Fact::Uint(2)),
        ],
    )
    .expect("the space's set is taken whole");
    assert_eq!(
        facts.get("ring"),
        Some(&FactValue::Text(ring.to_owned())),
        "{facts:?}"
    );
}
