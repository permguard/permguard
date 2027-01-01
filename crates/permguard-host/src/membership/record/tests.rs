// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use crate::membership::contracts::DECISIONS_SHIP;
use crate::tasks::MAX_BODY_BYTES;
use crate::tasks::contracts::{Capability, ContractRole};
use crate::tasks::progress::{MAX_PROGRESS_RESOURCES, ProgressResource};
use crate::tasks::watch::WatchHint;
use permguard_host_core::manifest::{Role, TaskType};
use permguard_objects::cbor::{self, Value};
use permguard_objects::crypto::suite::Suite;

use super::*;

fn host(byte: u8) -> SpaceRef {
    let mut host_id = [byte; 16];
    host_id[6] = (host_id[6] & 0x0F) | 0x70;
    host_id[8] = (host_id[8] & 0x3F) | 0x80;
    SpaceRef {
        identifier: crate::membership::sides::testing::space()
            .identifier()
            .clone(),
        plane_id: *crate::membership::sides::testing::SPACE.as_bytes(),
        host_id: HostId::from_bytes(host_id),
        epoch: 1,
        fingerprint: format!("sha256:{}", "ab".repeat(32)),
    }
}

fn limits() -> Limits {
    Limits {
        max_body_bytes: 1024,
        max_concurrency: 2,
        max_rate_per_minute: 60,
        max_batch_records: 10,
        retention_seconds: 3600,
    }
}

pub(crate) fn task(id: &str, task_type: TaskType, selector: &str) -> Task {
    Task {
        task_id: id.to_owned(),
        limits: limits(),
        ..crate::membership::tests::granting(task_type, selector)
    }
}

/// Adds the label 99 to the top-level map of `bytes`.
fn foreign(bytes: &[u8]) -> Vec<u8> {
    let mut value = cbor::decode_canonical(bytes).expect("canonical");
    if let Value::Map(pairs) = &mut value {
        pairs.push((Value::Int(99), Value::Int(0)));
    }
    cbor::encode(&value).expect("encodes")
}

#[test]
fn every_record_reads_back_and_refuses_a_foreign_label() {
    let statement = RingStatement {
        ring: "data.attest".to_owned(),
        epoch: 1,
        suite: Suite::Ed25519Sha256V1,
        keys: vec!["{}".to_owned()],
        binding: vec![0x80],
    };
    let pending = Pending {
        capabilities: crate::membership::tests::member_capabilities(),
        membership_id: *host(0x44).host_id.as_bytes(),
        grant_id: *host(0x33).host_id.as_bytes(),
        coordinator: host(0x11),
        member: host(0x22),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task("decisions", DECISIONS_SHIP.task_type, "plane/data/*")],
        member_assurance: AssuranceProfile::Production,
        requested_at: 5,
        coordinator_address: Some("https://coordinator:7443".to_owned()),
        identity: Some(vec![0xA0]),
        groups: None,
        name: None,
        authority: None,
    };
    let request = EnrollRequest {
        endpoints: None,
        capabilities: crate::membership::tests::member_capabilities(),
        member: host(0x22),
        authority: None,
    };
    let grant = Grant {
        grant_id: *host(0x33).host_id.as_bytes(),
        parent: Some(*host(0x55).host_id.as_bytes()),
        admits: Admits::parse("permguard://cluster.local/global/local-region/platform/data-plane/")
            .expect("a prefix"),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task("decisions", DECISIONS_SHIP.task_type, "plane/data/*")],
        approval: Approval::Automatic,
        auto_approve_limit: Some(4),
        max_instances: None,
        max_depth: 1,
        expires: Some(9),
        min_assurance: Some(AssuranceProfile::Production),
        created_at: 1,
        created_by: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario".to_owned(),
        issuer: Some("permguard://cluster.local/global/local-region/platform/authority-plane".to_owned()),
    };
    let entry = Entry {
        seq: 1,
        kind: Kind::Orphaned,
        subject: *host(0x44).host_id.as_bytes(),
        epoch: Some(2),
        at: 3,
        operation_id: Some([5; 16]),
        previous: chain(None),
        detail: None,
        statements: Vec::new(),
    };
    let membership = MembershipRequest {
        endpoints: None,
        action: Action::Revoke,
        membership_id: *host(0x44).host_id.as_bytes(),
        held_epoch: Some(3),
        authority: None,
    };
    let answer = MembershipAnswer {
        status: Status::Suspended,
        manifests: vec![vec![0x80]],
        ring_statements: vec![statement],
        authority: None,
    };
    let enroll_answer = EnrollAnswer {
        joined: vec![Joined {
            membership_id: *host(0x44).host_id.as_bytes(),
            grant_id: *host(0x33).host_id.as_bytes(),
            status: Status::Pending,
            selector: Selector::parse("plane/data/*").expect("a selector"),
            tasks: vec![task("decisions", DECISIONS_SHIP.task_type, "plane/data/*")],
        }],
        coordinator: host(0x11),
    };

    assert_eq!(
        Pending::decode(&pending.encode().expect("e")).expect("d"),
        pending
    );
    assert_eq!(
        EnrollRequest::decode(&request.encode().expect("e")).expect("d"),
        request
    );
    assert_eq!(
        Grant::decode(&grant.encode().expect("e")).expect("d"),
        grant
    );
    assert_eq!(
        Entry::decode(&entry.encode().expect("e")).expect("d"),
        entry
    );
    assert_eq!(
        MembershipRequest::decode(&membership.encode().expect("e")).expect("d"),
        membership
    );
    assert_eq!(
        MembershipAnswer::decode(&answer.encode().expect("e")).expect("d"),
        answer
    );
    assert_eq!(
        EnrollAnswer::decode(&enroll_answer.encode().expect("e")).expect("d"),
        enroll_answer
    );

    assert!(Pending::decode(&foreign(&pending.encode().expect("e"))).is_err());
    assert!(EnrollRequest::decode(&foreign(&request.encode().expect("e"))).is_err());
    assert!(Grant::decode(&foreign(&grant.encode().expect("e"))).is_err());
    // An automatic grant is bounded: a limit and an expiry.
    let unbounded = Grant {
        expires: None,
        ..grant.clone()
    };
    assert!(Grant::decode(&unbounded.encode().expect("e")).is_err());
    assert!(Entry::decode(&foreign(&entry.encode().expect("e"))).is_err());
    assert!(MembershipRequest::decode(&foreign(&membership.encode().expect("e"))).is_err());
    assert!(MembershipAnswer::decode(&foreign(&answer.encode().expect("e"))).is_err());
    assert!(EnrollAnswer::decode(&foreign(&enroll_answer.encode().expect("e"))).is_err());
}

/// An operator approval's reason is printable and bounded.
#[test]
fn a_reason_is_printable_and_bounded() {
    assert!(check_reason("ticket 42").is_ok());
    for reason in ["", "  ", "a\nb", &"x".repeat(MAX_REASON_BYTES + 1)] {
        assert!(check_reason(reason).is_err(), "{reason:?}");
    }
}

/// WP-4.3: the task session's records read back, and refuse what they bound or forbid.
#[test]
fn the_task_session_records_read_back_and_refuse_what_they_forbid() {
    let request = LeaseRequest {
        membership_id: *host(0x44).host_id.as_bytes(),
        task_id: "decisions".to_owned(),
        epoch: 1,
        resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
        member_boot_id: [0xB1; 16],
        evidence: vec![("tpm-quote".to_owned(), vec![0xEE; 8])],
    };
    let bytes = request.encode().expect("encodes");
    assert_eq!(LeaseRequest::decode(&bytes).expect("reads back"), request);
    assert!(LeaseRequest::decode(&foreign(&bytes)).is_err());
    for refused in [
        LeaseRequest {
            epoch: 0,
            ..request.clone()
        },
        LeaseRequest {
            task_id: "Decisions".to_owned(),
            ..request.clone()
        },
        LeaseRequest {
            resource: "nowhere".to_owned(),
            ..request.clone()
        },
        LeaseRequest {
            evidence: vec![("tpm-quote".to_owned(), vec![0xEE]); 5],
            ..request.clone()
        },
    ] {
        let bytes = refused.encode().expect("encodes");
        assert!(LeaseRequest::decode(&bytes).is_err(), "{refused:?}");
    }
    // An empty evidence array is written by nobody and read by nothing.
    let mut value = cbor::decode_canonical(&bytes).expect("canonical");
    if let Value::Map(pairs) = &mut value {
        for (key, item) in pairs.iter_mut() {
            if *key == Value::Int(6) {
                *item = Value::Array(Vec::new());
            }
        }
    }
    assert!(LeaseRequest::decode(&cbor::encode(&value).expect("encodes")).is_err());

    let lease = Lease {
        membership_id: *host(0x44).host_id.as_bytes(),
        task_id: "decisions".to_owned(),
        epoch: 1,
        coordinator: host(0x11).host_id,
        member: host(0x22).host_id,
        coordinator_plane_id: [0xA0; 16],
        member_plane_id: [0xA1; 16],
        coordinator_boot_id: [0xB0; 16],
        member_boot_id: [0xB1; 16],
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
        limits: limits(),
        issued_at: 10,
        expires_at: 20,
        channel_binding: [0xC1; 32],
        binding_digest: Some(Digest::compute(b"binding")),
    };
    let bytes = lease.encode().expect("encodes");
    assert_eq!(Lease::decode(&bytes).expect("reads back"), lease);
    assert!(Lease::decode(&foreign(&bytes)).is_err());
    for refused in [
        Lease {
            expires_at: 10,
            ..lease.clone()
        },
        Lease {
            epoch: 0,
            ..lease.clone()
        },
    ] {
        assert!(Lease::decode(&refused.encode().expect("encodes")).is_err());
    }

    let message = TaskMessage {
        kind: MessageKind::Handler,
        membership_id: *host(0x44).host_id.as_bytes(),
        task_id: "decisions".to_owned(),
        epoch: 1,
        request_id: "r-1".to_owned(),
        body: b"hello".to_vec(),
    };
    let bytes = message.encode().expect("encodes");
    assert_eq!(TaskMessage::decode(&bytes).expect("reads back"), message);
    assert!(TaskMessage::decode(&foreign(&bytes)).is_err());
    for refused in [
        TaskMessage {
            request_id: String::new(),
            ..message.clone()
        },
        TaskMessage {
            request_id: "r".repeat(MAX_REQUEST_ID_BYTES + 1),
            ..message.clone()
        },
    ] {
        assert!(TaskMessage::decode(&refused.encode().expect("encodes")).is_err());
    }
    // A body past the bound is refused as it is encoded, as it is read: never sent to a peer that
    // would drop its frame (BUG-0258).
    assert!(
        TaskMessage {
            body: vec![0; MAX_BODY_BYTES + 1],
            ..message.clone()
        }
        .encode()
        .is_err()
    );
    assert!(
        TaskAnswer {
            request_id: "r-1".to_owned(),
            body: vec![0; MAX_BODY_BYTES + 1],
        }
        .encode()
        .is_err()
    );
    // One peer frame carries the largest message.
    let largest = TaskMessage {
        body: vec![0; MAX_BODY_BYTES],
        ..message.clone()
    }
    .encode()
    .expect("encodes");
    assert!(largest.len() <= crate::session::record::MAX_FRAME_BYTES);
    let answer = TaskAnswer {
        request_id: "r-1".to_owned(),
        body: b"echo".to_vec(),
    };
    let bytes = answer.encode().expect("encodes");
    assert_eq!(TaskAnswer::decode(&bytes).expect("reads back"), answer);
    assert!(TaskAnswer::decode(&foreign(&bytes)).is_err());
    let answer = LeaseAnswer {
        lease: vec![0x84],
        manifest: Some(vec![0x84]),
    };
    let bytes = answer.encode().expect("encodes");
    assert_eq!(LeaseAnswer::decode(&bytes).expect("reads back"), answer);
    assert!(LeaseAnswer::decode(&foreign(&bytes)).is_err());
}

fn report() -> TaskProgress {
    TaskProgress {
        membership_id: *host(0x44).host_id.as_bytes(),
        task_id: "decisions".to_owned(),
        manifest_epoch: 1,
        member_boot_id: [0xB1; 16],
        report_seq: 7,
        reported_at: 1_800_000_040,
        resources: vec![ProgressResource {
            resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
            state: "serving".to_owned(),
            frontier: Some("42".to_owned()),
            checkpoint_digest: Some(Digest::compute(b"checkpoint")),
            verified_at: Some(1_800_000_039),
            reason: Some("verified".to_owned()),
        }],
    }
}

/// WP-4.4: a progress report, its answer and what the coordinator keeps read back, refuse a
/// foreign label, an unknown message kind, and a report out of its bounds.
#[test]
fn a_progress_report_round_trips_and_refuses_what_it_does_not_name() {
    let report = report();
    let bytes = report.encode().expect("encodes");
    assert_eq!(TaskProgress::decode(&bytes).expect("reads back"), report);
    assert!(TaskProgress::decode(&foreign(&bytes)).is_err());
    for refused in [
        TaskProgress {
            task_id: "Decisions".to_owned(),
            ..report.clone()
        },
        TaskProgress {
            resources: vec![ProgressResource {
                state: String::new(),
                ..report.resources[0].clone()
            }],
            ..report.clone()
        },
        TaskProgress {
            resources: vec![ProgressResource {
                resource: "not a resource".to_owned(),
                ..report.resources[0].clone()
            }],
            ..report.clone()
        },
    ] {
        let encoded = refused.encode().expect("encodes");
        assert!(TaskProgress::decode(&encoded).is_err(), "{refused:?}");
    }
    let answer = ProgressAnswer {
        report_seq: 7,
        received_at: 1_800_000_041,
    };
    let encoded = answer.encode().expect("encodes");
    assert_eq!(
        ProgressAnswer::decode(&encoded).expect("reads back"),
        answer
    );
    assert!(ProgressAnswer::decode(&foreign(&encoded)).is_err());
    let kept = KeptProgress {
        report: bytes.clone(),
        received_at: 1_800_000_041,
    };
    let encoded = kept.encode().expect("encodes");
    assert_eq!(KeptProgress::decode(&encoded).expect("reads back"), kept);
    // What is kept is a report, or nothing reads back.
    assert!(
        KeptProgress::decode(
            &KeptProgress {
                report: b"not a report".to_vec(),
                received_at: 1,
            }
            .encode()
            .expect("encodes")
        )
        .is_err()
    );
    // A message names its kind only when it is not the handler's, and only a known one.
    let message = TaskMessage {
        kind: MessageKind::Progress,
        membership_id: report.membership_id,
        task_id: "decisions".to_owned(),
        epoch: 1,
        request_id: "progress-7".to_owned(),
        body: bytes,
    };
    let encoded = message.encode().expect("encodes");
    assert_eq!(TaskMessage::decode(&encoded).expect("reads back"), message);
    let Value::Map(mut pairs) = cbor::decode_canonical(&encoded).expect("cbor") else {
        panic!("a map")
    };
    for (label, value) in &mut pairs {
        if *label == Value::Int(6) {
            *value = Value::Text("handler".to_owned());
        }
    }
    assert!(
        TaskMessage::decode(&cbor::encode(&Value::Map(pairs)).expect("encodes")).is_err(),
        "the handler's kind is the absent label, never spelled"
    );
}

/// WP-4.4: a report takes at most 256 resources and 64 KiB, each refused before it is parsed.
#[test]
fn a_progress_report_over_its_bound_is_refused() {
    let resource = report().resources[0].clone();
    let many = TaskProgress {
        resources: vec![resource; MAX_PROGRESS_RESOURCES + 1],
        ..report()
    };
    assert!(many.encode().is_err(), "the encoder refuses it too");
    assert!(TaskProgress::decode(&vec![0xA0; MAX_PROGRESS_BYTES + 1]).is_err());
    let at_bound = TaskProgress {
        resources: vec![report().resources[0].clone(); MAX_PROGRESS_RESOURCES],
        ..report()
    };
    let encoded = at_bound.encode().expect("within its bounds");
    assert!(encoded.len() <= MAX_PROGRESS_BYTES);
    assert_eq!(
        TaskProgress::decode(&encoded).expect("reads back"),
        at_bound
    );
}

/// WP-4.4: a watch's request and events read back in key order, refuse keys out of order or
/// twice, and a heartbeat is an event without hints.
#[test]
fn a_watch_request_and_its_hints_round_trip() {
    let request = WatchRequest {
        positions: vec![("a".to_owned(), 1), ("b".to_owned(), 2)],
    };
    let encoded = request.encode().expect("encodes");
    assert_eq!(WatchRequest::decode(&encoded).expect("reads back"), request);
    assert!(WatchRequest::decode(&foreign(&encoded)).is_err());
    let event = WatchEvent {
        hints: vec![WatchHint {
            key: "a".to_owned(),
            head: "h".to_owned(),
            counter: 3,
        }],
    };
    let encoded = event.encode().expect("encodes");
    assert_eq!(WatchEvent::decode(&encoded).expect("reads back"), event);
    let heartbeat = WatchEvent { hints: Vec::new() };
    assert_eq!(
        WatchEvent::decode(&heartbeat.encode().expect("encodes")).expect("reads back"),
        heartbeat
    );
    // Keys out of order, or twice, are refused: one encoding.
    let unordered = Value::Map(vec![(
        Value::Int(1),
        Value::Array(vec![
            Value::Map(vec![
                (Value::Int(1), Value::Text("b".to_owned())),
                (Value::Int(2), Value::Int(1)),
            ]),
            Value::Map(vec![
                (Value::Int(1), Value::Text("a".to_owned())),
                (Value::Int(2), Value::Int(1)),
            ]),
        ]),
    )]);
    assert!(WatchRequest::decode(&cbor::encode(&unordered).expect("encodes")).is_err());
    assert!(WatchRequest::decode(&vec![0xA0; MAX_BODY_BYTES + 1]).is_err());
}

/// WP-4.4: a Host's capabilities are listed in order, each once, at a version from 1.
#[test]
fn capabilities_are_listed_in_order_and_each_once() {
    let capability = |version| Capability {
        task_type: DECISIONS_SHIP.task_type,
        version,
        role: ContractRole::Provider,
    };
    let encoded =
        capabilities_value(&[capability(2), capability(1), capability(1)]).expect("encodes");
    let Value::Array(values) = encoded.clone() else {
        panic!("an array")
    };
    assert_eq!(
        read_capabilities(values).expect("reads back"),
        vec![capability(1), capability(2)],
        "sorted, the duplicate gone"
    );
    let Value::Array(mut values) = encoded else {
        panic!("an array")
    };
    values.reverse();
    assert!(read_capabilities(values).is_err(), "out of order");
    assert!(read_capability(capability_value(&capability(0)).expect("encodes")).is_err());
    assert_eq!(
        ContractRole::of(Role::Coordinator, Role::Coordinator),
        ContractRole::Provider
    );
    assert_eq!(
        ContractRole::of(Role::Member, Role::Coordinator),
        ContractRole::Consumer
    );
}

/// C8 and I6: a member reports an endpoint only when a peer can dial it, and a coordinator
/// refuses a request reporting one that is not an `http` or `https` URL of at most 512 bytes
/// (iteration 05, WP-38.4).
#[test]
fn an_endpoint_is_reported_only_when_a_peer_can_dial_it() {
    let reported = Endpoints::dialable(
        Some("https://ops.acme.example:5444".to_owned()),
        Some("http://0.0.0.0:5443".to_owned()),
    );
    assert_eq!(
        reported,
        Endpoints {
            admin: Some("https://ops.acme.example:5444".to_owned()),
            telemetry: None,
        },
        "a bind on every interface is dialable by nobody"
    );
    for refused in [
        "ftp://ops.acme.example".to_owned(),
        "https://".to_owned(),
        "https://ops acme".to_owned(),
        format!("https://{}", "a".repeat(ENDPOINT_MAX_BYTES)),
        "https://[::]:5444".to_owned(),
        "https://0.0.0.0:5444/host".to_owned(),
    ] {
        assert_eq!(
            Endpoints::dialable(Some(refused.clone()), None),
            Endpoints::default(),
            "{refused}"
        );
    }

    let request = |endpoints: Endpoints| MembershipRequest {
        action: Action::Fetch,
        membership_id: [7; 16],
        held_epoch: Some(1),
        authority: None,
        endpoints: Some(endpoints),
    };
    let sent = request(reported.clone());
    assert_eq!(
        MembershipRequest::decode(&sent.encode().expect("encodes")).expect("decodes"),
        sent
    );
    let forged = request(Endpoints {
        admin: Some("javascript:alert(1)".to_owned()),
        telemetry: None,
    });
    MembershipRequest::decode(&forged.encode().expect("encodes")).expect_err("not an endpoint");
}

/// ISO-007: capabilities are signed in the order of their tasks, so Permguard's five keep the order
/// the records in force have, and any other comes after them by its name.
#[test]
fn permguards_own_tasks_come_first_in_the_order_the_records_have() {
    let ordered = [
        "policy.mirror",
        "decisions.ship",
        "events.ship",
        "events.import",
        "zone.secrets",
        "acme.audit",
        "fixture.report",
    ]
    .map(|task| Capability {
        task_type: TaskType::named(task),
        version: 1,
        role: ContractRole::Provider,
    });
    let mut listed = ordered;
    listed.sort_unstable();
    assert_ne!(listed, ordered, "by name they stand otherwise");
    let value = |capabilities: &[Capability]| {
        let Value::Array(values) = capabilities_value(capabilities).expect("encodes") else {
            panic!("an array")
        };
        values
    };
    assert_eq!(
        read_capabilities(value(&listed)).expect("reads back"),
        ordered
    );
    let mut swapped = value(&listed);
    swapped.swap(0, 1);
    assert!(read_capabilities(swapped).is_err(), "out of order");
}
