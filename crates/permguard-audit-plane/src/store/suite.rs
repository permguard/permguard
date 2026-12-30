// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of the store contract: what every backend keeps the same
//! (`req1-iam-community.md` One semantics on both backends).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use permguard_core::identifier::{HostId, Tenant};
use permguard_host::audit::record::{AuditRecord, digest_of, genesis};
use permguard_host::audit::ship::Batch;
use permguard_objects::digest::Digest;

use super::{
    Keep, Position, Quarantined, Query, Quota, Reach, Reason, Registered, Session, Stated,
    StatedHead, StatedRollback, Store, StoreError,
};
use crate::trail::{KeptRecord, Start, Trail, TrailKey};

/// A UUID v7, as every `host_id` is, so the Host's identifier below reads.
pub(crate) const HOST: HostId = HostId::from_bytes([
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x71, 0x01, 0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
]);
const OTHER_HOST: HostId = HostId::from_bytes([3; 16]);
const SPACE: [u8; 16] = [2; 16];
const ZONE: &str = "plane/control/tenant/platform/profile/native/zone/z1";
const ACCOUNT_ZONE: &str = "plane/control/tenant/1048293746102938/profile/native/zone/z9";

/// A record of `name` at `seq` and `at`, chained to `previous`.
fn record(name: &str, resource: &str, seq: u64, at: u64, previous: Digest) -> KeptRecord {
    let record = AuditRecord {
        trail: name.to_owned(),
        seq,
        operation_id: None,
        phase: None,
        host_id: HOST,
        boot_id: [9; 16],
        plane_id: Some(SPACE),
        component: "catalog".to_owned(),
        action: "zone.created".to_owned(),
        principal: "system:catalog".to_owned(),
        issuer: None,
        resource: resource.to_owned(),
        target: None,
        outcome: "ok".to_owned(),
        facts: BTreeMap::new(),
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
        at,
        monotonic_offset: 0,
        previous,
        audit_plane: None,
        key: None,
    };
    let bytes = record.encode().unwrap();
    KeptRecord {
        seq,
        at,
        digest: digest_of(&bytes).to_string(),
        bytes,
        security_seq: None,
        handover: None,
    }
}

/// One entry for each life of a trail refused at a fork or a gap: a gap's goes as far as the longest
/// batch refused for it, past any quota and its bytes the first's, and the batch of another life,
/// or another record refused at the same fork, is evidence of its own.
fn a_life_of_a_trail_is_one_entry(store: &dyn Store, name: &str) {
    let host_id = HostId::from_bytes([0x44; 16]);
    let life = |at: u64| {
        let mut previous = genesis();
        let mut records = Vec::new();
        for seq in 4..8 {
            let kept = record(name, ZONE, seq, at + seq, previous);
            previous = Digest::parse(&kept.digest).unwrap();
            records.push(kept);
        }
        records
    };
    let entry = |records: &[KeptRecord], arrived_at: u64, reason: Reason| {
        let batch = Batch {
            audit_plane: None,
            trail: name.to_owned(),
            host_id,
            plane_id: Some(SPACE),
            tenant: "platform".to_owned(),
            zone: None,
            records: records.iter().map(|record| record.bytes.clone()).collect(),
            seals: Vec::new(),
            anchor: None,
            handover: None,
        };
        let bytes = batch.encode().unwrap();
        Quarantined {
            host_id,
            digest: Digest::compute(&bytes).to_string(),
            size: bytes.len() as u64,
            arrived_at,
            reason,
            bytes: Some(bytes),
        }
    };
    let gap = |records: &[KeptRecord], arrived_at: u64| {
        let last = records.last().unwrap();
        let reason = Reason::Gap {
            trail: name.to_owned(),
            space: Some(SPACE),
            from_seq: 2,
            to_seq: 3,
            to_record: Some(genesis().to_string()),
            through: Some((last.seq, last.digest.clone())),
        };
        entry(records, arrived_at, reason)
    };
    let (one, other) = (life(1000), life(2000));
    let first = gap(&one[..1], 1);
    let quota = Quota {
        host: first.size + gap(&other[..3], 1).size,
        total: 1 << 20,
    };
    let kept = |refused: Quarantined| {
        assert!(store.quarantine(&refused, quota).unwrap());
        store.quarantined(&host_id).unwrap()
    };
    let shown = |entry: &Quarantined, reason: Reason| Quarantined {
        reason,
        bytes: None,
        ..entry.clone()
    };
    assert_eq!(kept(first.clone()), [shown(&first, first.reason.clone())]);
    let longer = gap(&one[..3], 2);
    let raised = shown(&first, longer.reason.clone());
    assert_eq!(kept(longer.clone()), std::slice::from_ref(&raised));
    assert_eq!(kept(longer), std::slice::from_ref(&raised));
    // Another life of the trail past the same gap: neither goes as far as the other.
    let second = gap(&other[..3], 3);
    assert_eq!(
        kept(second.clone()),
        [raised.clone(), shown(&second, second.reason.clone())]
    );
    let longest = gap(&other, 4);
    let both = [raised, shown(&second, longest.reason.clone())];
    assert_eq!(kept(longest), both);
    assert_eq!(store.expire_quarantine(5, &|_, _| false).unwrap(), 2);

    let fork = |records: &[KeptRecord], arrived_at: u64| {
        let reason = Reason::Fork {
            trail: name.to_owned(),
            space: Some(SPACE),
            at_seq: 4,
            record: Some(records[0].digest.clone()),
        };
        entry(records, arrived_at, reason)
    };
    assert_eq!(kept(fork(&one[..1], 5)).len(), 3);
    assert_eq!(kept(fork(&other[..1], 6)).len(), 4, "another life");
    assert_eq!(kept(fork(&one[..2], 7)).len(), 4);
    assert_eq!(kept(fork(&other[..2], 8)).len(), 4);
    assert_eq!(store.expire_quarantine(9, &|_, _| false).unwrap(), 2);
}

/// A trail of `resource` holding `count` records from `at`, and its keep.
fn trail(resource: &str, count: u64, at: u64) -> Keep {
    let name = format!("security:{resource}");
    let (key, tenant, zone) = TrailKey::parse(HOST, Some(SPACE), &name).unwrap();
    let mut previous = genesis();
    let mut records = Vec::new();
    for seq in 0..count {
        let kept = record(&name, resource, seq, at + seq, previous.clone());
        previous = Digest::parse(&kept.digest).unwrap();
        records.push(kept);
    }
    Keep {
        trail: Trail {
            key,
            tenant,
            zone,
            start: Start::First,
            first_seq: 0,
            last_seq: count - 1,
            last_record: previous.to_string(),
            last_seal: None,
            seals: 0,
            bound: false,
        },
        expected: None,
        records,
        seals: Vec::new(),
    }
}

fn kept(store: &dyn Store, keep: &Keep) {
    store
        .keep(keep, &|| Ok(()))
        .expect("the store answers")
        .expect("kept");
}

/// Every rule of the contract, on `store`, empty.
pub fn the_store_keeps_the_contract(store: &dyn Store) {
    // A batch is kept whole, its records read back in order, by its trail's digest.
    let zone = trail(ZONE, 3, 1_000);
    let digest = zone.trail.digest();
    kept(store, &zone);
    assert_eq!(store.trail(&digest).unwrap(), Some(zone.trail.clone()));
    let read = store.records(&digest, 0, 10).unwrap();
    assert_eq!(
        read.iter().map(|record| record.seq).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    assert_eq!(read[1], zone.records[1]);
    assert_eq!(
        store.records(&digest, 1, 1).unwrap(),
        [zone.records[1].clone()]
    );
    assert_eq!(
        store.record(&digest, 2).unwrap(),
        Some(zone.records[2].clone())
    );

    // A trail read as other than what the batch was judged on is not written over.
    let mut stale = trail(ZONE, 4, 1_000);
    stale.records.drain(..3);
    stale.expected = None;
    assert!(matches!(
        store.keep(&stale, &|| Ok(())),
        Err(StoreError::Moved)
    ));
    stale.expected = Some((2, 0));
    // A refusal of the commit keeps nothing.
    let refusal =
        permguard_core::Refusal::Denied(permguard_core::AccessDenial::unauthenticated("expired"));
    let refused = store.keep(&stale, &|| Err(refusal.clone())).unwrap();
    assert!(refused.is_err());
    assert_eq!(store.trail(&digest).unwrap().unwrap().last_seq, 2);
    kept(store, &stale);
    assert_eq!(store.trail(&digest).unwrap().unwrap().last_seq, 3);

    // The trails of a tenant, and no other's: the Host's, whose resource names no tenant, filed
    // under `platform` and opened only to a read of every trail filed there (D-007).
    let host = trail("host", 2, 500);
    kept(store, &host);
    let account = trail(ACCOUNT_ZONE, 1, 2_000);
    kept(store, &account);
    let account_id = Tenant::parse("1048293746102938").unwrap();
    assert_eq!(host.trail.tenant, Tenant::Platform);
    let named = store
        .trails(&Tenant::Platform, Reach::Named, None, 10)
        .unwrap();
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].digest(), digest);
    let filed = store
        .trails(&Tenant::Platform, Reach::Filed, None, 10)
        .unwrap();
    let mut both = vec![digest.clone(), host.trail.digest()];
    both.sort();
    assert_eq!(filed.iter().map(Trail::digest).collect::<Vec<_>>(), both);
    for reach in [Reach::Named, Reach::Filed] {
        let of_account = store.trails(&account_id, reach, None, 10).unwrap();
        assert_eq!(
            of_account,
            std::slice::from_ref(&account.trail),
            "{reach:?}"
        );
    }
    assert_eq!(store.host_trails(&HOST).unwrap().len(), 3);
    assert!(store.host_trails(&OTHER_HOST).unwrap().is_empty());

    // The query across a tenant's trails: by time, then trail and sequence, after a position.
    let all = store
        .query(
            &Tenant::Platform,
            Reach::Named,
            &Query::default(),
            None,
            100,
        )
        .unwrap();
    assert_eq!(all.len(), 4);
    assert!(all.iter().all(|(trail, _)| trail.digest() == digest));
    let ats: Vec<u64> = all.iter().map(|(_, record)| record.at).collect();
    assert!(ats.windows(2).all(|pair| pair[0] <= pair[1]), "{ats:?}");
    let every = store
        .query(
            &Tenant::Platform,
            Reach::Filed,
            &Query::default(),
            None,
            100,
        )
        .unwrap();
    assert_eq!(every.len(), 6);
    assert_eq!(every[0].0.digest(), host.trail.digest());
    assert_eq!(
        store
            .query(&account_id, Reach::Named, &Query::default(), None, 100)
            .unwrap()
            .len(),
        1
    );
    let after = Position {
        at: all[1].1.at,
        trail: digest.clone(),
        seq: all[1].1.seq,
    };
    let rest = store
        .query(
            &Tenant::Platform,
            Reach::Named,
            &Query::default(),
            Some(&after),
            100,
        )
        .unwrap();
    assert_eq!(rest.len(), 2);
    let timed = store
        .query(
            &Tenant::Platform,
            Reach::Named,
            &Query {
                from: Some(1_001),
                to: Some(1_002),
                ..Query::default()
            },
            None,
            100,
        )
        .unwrap();
    assert_eq!(timed.len(), 2);
    assert!(
        store
            .query(
                &Tenant::Platform,
                Reach::Filed,
                &Query {
                    zone: Some("z2".to_owned()),
                    ..Query::default()
                },
                None,
                100
            )
            .unwrap()
            .is_empty()
    );

    // The quarantine: kept within each Host's quota and the whole's, its bytes dropped past
    // retention, its digest, size and arrival kept.
    let entry = |host_id: HostId, arrived_at: u64, size: u64| Quarantined {
        host_id,
        digest: format!("sha256:{arrived_at:064}"),
        size,
        arrived_at,
        reason: Reason::Fork {
            trail: zone.trail.key.name.clone(),
            space: Some(SPACE),
            at_seq: arrived_at,
            record: Some(format!("sha256:{arrived_at:064}")),
        },
        bytes: Some(vec![7; usize::try_from(size).unwrap()]),
    };
    let quota = Quota {
        host: 100,
        total: 150,
    };
    assert!(store.quarantine(&entry(HOST, 10, 60), quota).unwrap());
    assert!(
        !store.quarantine(&entry(HOST, 11, 60), quota).unwrap(),
        "past the Host's"
    );
    assert!(store.quarantine(&entry(OTHER_HOST, 12, 80), quota).unwrap());
    assert!(
        !store.quarantine(&entry(OTHER_HOST, 13, 20), quota).unwrap(),
        "past the whole"
    );
    assert_eq!(store.quarantine_usage(&HOST).unwrap(), (60, 140));
    let held = store.quarantined(&HOST).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].size, held[0].arrived_at), (60, 10));
    assert_eq!(held[0].bytes, None);
    // One entry for one fork or gap of a Host's: a later batch refused for it is not kept again,
    // whatever its bytes and past any quota; another Host's is, and so is one that does not verify.
    let again = |host_id: HostId, arrived_at: u64, reason: &Reason| Quarantined {
        reason: reason.clone(),
        ..entry(host_id, arrived_at, 60)
    };
    let fork = entry(HOST, 10, 60).reason;
    assert!(store.quarantine(&again(HOST, 11, &fork), quota).unwrap());
    assert_eq!(store.quarantined(&HOST).unwrap(), held);
    assert_eq!(store.quarantine_usage(&HOST).unwrap(), (60, 140));
    assert!(
        !store
            .quarantine(&again(OTHER_HOST, 13, &fork), quota)
            .unwrap()
    );
    let gap = |to_seq| Reason::Gap {
        trail: zone.trail.key.name.clone(),
        space: Some(SPACE),
        from_seq: 2,
        to_seq,
        to_record: Some(format!("sha256:{to_seq:064}")),
        through: None,
    };
    let unverified = Reason::Unverified {
        trail: zone.trail.key.name.clone(),
        detail: "its digest".to_owned(),
    };
    let kept = |arrived_at, reason: &Reason| {
        let elsewhere = HostId::from_bytes([0x33; 16]);
        let entry = Quarantined {
            size: 1,
            bytes: Some(vec![7]),
            ..again(elsewhere, arrived_at, reason)
        };
        assert!(store.quarantine(&entry, quota).unwrap());
        store.quarantined(&elsewhere).unwrap().len()
    };
    assert_eq!(
        (kept(1, &gap(3)), kept(2, &gap(3)), kept(3, &gap(4))),
        (1, 1, 2)
    );
    assert_eq!((kept(4, &unverified), kept(5, &unverified)), (3, 4));
    assert_eq!(store.expire_quarantine(6, &|_, _| false).unwrap(), 4);
    a_life_of_a_trail_is_one_entry(store, &zone.trail.key.name);
    // A batch a hold keeps keeps its bytes past its retention; once released, it loses them at
    // the next pass, as every other batch past it.
    let held_batch = |host_id: HostId, digest: String| {
        move |host: &HostId, held: &str| *host == host_id && held == digest
    };
    let host_batch = held_batch(HOST, entry(HOST, 10, 60).digest);
    assert_eq!(store.expire_quarantine(11, &host_batch).unwrap(), 0);
    assert_eq!(store.quarantine_usage(&HOST).unwrap(), (60, 140), "held");
    let other_batch = held_batch(OTHER_HOST, entry(OTHER_HOST, 12, 80).digest);
    assert_eq!(store.expire_quarantine(13, &other_batch).unwrap(), 1);
    assert_eq!(store.quarantine_usage(&HOST).unwrap(), (0, 80));
    assert_eq!(
        store.quarantined(&HOST).unwrap().len(),
        1,
        "its digest stays"
    );
    assert_eq!(
        store.quarantine_usage(&OTHER_HOST).unwrap(),
        (80, 80),
        "the batch held keeps its bytes"
    );
    assert_eq!(store.expire_quarantine(13, &|_, _| false).unwrap(), 1);
    assert_eq!(store.quarantine_usage(&OTHER_HOST).unwrap(), (0, 0));
    assert_eq!(
        store.quarantined(&OTHER_HOST).unwrap()[0].digest,
        entry(OTHER_HOST, 12, 80).digest,
        "released, its digest stays"
    );

    // Contacts: the latest kept, by Host, a page after another.
    store.contact(&HOST, 20).unwrap();
    store.contact(&HOST, 15).unwrap();
    store.contact(&OTHER_HOST, 30).unwrap();
    assert_eq!(store.contact_of(&HOST).unwrap(), Some(20));
    assert_eq!(
        store.contacts(None, 10).unwrap(),
        [(HOST, 20), (OTHER_HOST, 30)]
    );
    assert_eq!(store.contacts(Some(&HOST), 10).unwrap(), [(OTHER_HOST, 30)]);

    // Registrations: the Host's and each space's, replaced by the next, found by space.
    let registered = |plane_id: Option<[u8; 16]>, generation: u64| {
        Registered {
        identifier: permguard_core::identifier::PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/host/01010101-0101-7101-8101-010101010101",
        )
        .expect("a Host's identifier"),
        host_id: HOST,
        host_key: "thumbprint".to_owned(),
        credential_key: "thumbprint".to_owned(),
        plane_id,
        boot_id: [4; 16],
        generation,
        operations: None,
        epoch: 0,
        earlier: None,
        at: 40,
    }
    };
    store
        .register(&registered(None, 1), &|| Ok(()))
        .unwrap()
        .unwrap();
    store
        .register(&registered(Some(SPACE), 1), &|| Ok(()))
        .unwrap()
        .unwrap();
    store
        .register(&registered(None, 2), &|| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(
        store.registered(&HOST, None).unwrap().unwrap().generation,
        2
    );
    assert_eq!(
        store.registered_plane(&SPACE).unwrap(),
        Some(registered(Some(SPACE), 1))
    );
    assert!(
        store
            .register(&registered(None, 3), &|| Err(refusal.clone()))
            .unwrap()
            .is_err()
    );
    assert_eq!(
        store.registered(&HOST, None).unwrap().unwrap().generation,
        2
    );

    // A live session is read by its space and boot, whichever Host's: the latest `exp` of a boot
    // kept, an older one never lowering it; another space or boot reads none.
    let boot_a = [0xa1; 16];
    let boot_b = [0xb2; 16];
    let session = |host_id, space, boot_id, expires_at| Session {
        host_id,
        space,
        boot_id,
        expires_at,
    };
    store
        .open_session(&session(HOST, SPACE, boot_a, 5_000), 1_000)
        .unwrap();
    store
        .open_session(&session(HOST, SPACE, boot_a, 4_000), 1_000)
        .unwrap();
    assert_eq!(store.session(&SPACE, &boot_a).unwrap(), Some(5_000));
    assert_eq!(store.session(&SPACE, &boot_b).unwrap(), None);
    assert_eq!(store.session(&[0; 16], &boot_a).unwrap(), None);
    // The Host's own space, the nil plane id, of two Hosts: each under its own boot.
    store
        .open_session(&session(HOST, [0; 16], boot_a, 6_000), 1_000)
        .unwrap();
    store
        .open_session(&session(OTHER_HOST, [0; 16], boot_b, 7_000), 1_000)
        .unwrap();
    assert_eq!(store.session(&[0; 16], &boot_a).unwrap(), Some(6_000));
    assert_eq!(store.session(&[0; 16], &boot_b).unwrap(), Some(7_000));
    // A new boot of the space forgets the boots whose tokens had expired, never a live one.
    store
        .open_session(&session(HOST, SPACE, boot_b, 9_000), 4_000)
        .unwrap();
    assert_eq!(store.session(&SPACE, &boot_a).unwrap(), Some(5_000));
    store
        .open_session(&session(HOST, SPACE, boot_b, 9_500), 5_100)
        .unwrap();
    assert_eq!(store.session(&SPACE, &boot_a).unwrap(), None);
    assert_eq!(store.session(&SPACE, &boot_b).unwrap(), Some(9_500));

    // A boot that stops ends its sessions, the Host's own and its spaces', and no other boot's.
    store
        .open_session(&session(HOST, [0; 16], boot_b, 9_500), 5_100)
        .unwrap();
    assert_eq!(store.close_sessions(&HOST, &boot_b).unwrap(), 2);
    assert_eq!(store.session(&SPACE, &boot_b).unwrap(), None);
    assert_eq!(
        store.session(&[0; 16], &boot_b).unwrap(),
        Some(7_000),
        "another Host's own space under that boot stays"
    );
    assert_eq!(store.close_sessions(&HOST, &boot_b).unwrap(), 0);
    store
        .open_session(&session(HOST, SPACE, boot_b, 9_500), 5_100)
        .unwrap();

    // A heartbeat's statement is kept once its commit agrees, in place of what it states again.
    let head = |plane_id, trail: &str, last_seq| StatedHead {
        trail: trail.to_owned(),
        plane_id,
        last_seq: Some(last_seq),
        last_record: Some(format!("sha256:{}", "1".repeat(64))),
        checkpoint: Some(format!("sha256:{}", "0".repeat(64))),
        unreadable: false,
        at: None,
        restored_at: None,
    };
    // What the Host reported this Audit Plane keeping less of than it acknowledged.
    let rolled = |plane_id, trail: &str, kept| StatedRollback {
        trail: trail.to_owned(),
        plane_id,
        acknowledged: Some(kept + 1),
        kept: Some(kept),
        at: None,
        restored_at: None,
    };
    let stated = |at, heads, audit_rollback| Stated {
        host_id: HOST,
        boot_id: boot_a,
        at,
        heads,
        audit_rollback,
    };
    let heard = |stated: &Stated| store.heard(stated, &|| Ok(())).unwrap().unwrap();
    let own = |seq| {
        (
            head(None, "security:host", seq),
            rolled(None, "security:host", seq),
        )
    };
    assert_eq!(store.stated(&HOST).unwrap(), None);
    heard(&stated(7, vec![own(7).0], vec![own(7).1]));
    let last = stated(8, vec![own(8).0], vec![own(8).1]);
    heard(&last);
    let refused = stated(9, vec![own(9).0], Vec::new());
    assert!(
        store
            .heard(&refused, &|| Err(refusal.clone()))
            .unwrap()
            .is_err()
    );
    assert_eq!(store.stated(&HOST).unwrap(), Some(last));

    // What it says nothing of stays as it was last stated, with its time: another space's trail of
    // the same name is another trail.
    const CONTROL: &str = "security:plane/control";
    let (space, other) = (Some(SPACE), Some([0x7e; 16]));
    let of = |plane_id, seq| (head(plane_id, CONTROL, seq), rolled(plane_id, CONTROL, seq));
    heard(&stated(
        10,
        vec![of(space, 5).0, of(other, 6).0],
        vec![of(space, 5).1, of(other, 6).1],
    ));
    heard(&stated(11, vec![own(11).0, of(other, 7).0], Vec::new()));
    let kept = |seq| {
        let (mut head, mut rolled) = of(space, seq);
        (head.at, rolled.at) = (Some(10), Some(10));
        (head, rolled)
    };
    let expected = stated(
        11,
        vec![own(11).0, kept(5).0, of(other, 7).0],
        vec![kept(5).1],
    );
    assert_eq!(store.stated(&HOST).unwrap(), Some(expected));

    // A trail the Host could not read keeps what was last known of it, whether it is named by its
    // resource or by its digest alone, until a heartbeat reads it.
    let digest = permguard_host::audit::trail::resource_digest("plane/control");
    for (at, name) in [(12, CONTROL.to_owned()), (13, format!("security:{digest}"))] {
        heard(&stated(
            at,
            vec![StatedHead {
                last_seq: None,
                checkpoint: None,
                unreadable: true,
                ..head(space, &name, 0)
            }],
            Vec::new(),
        ));
        let held = store.stated(&HOST).unwrap().unwrap();
        let found: Vec<&StatedHead> = held
            .heads
            .iter()
            .filter(|head| head.plane_id == space)
            .collect();
        let unread = StatedHead {
            unreadable: true,
            ..of(space, 5).0
        };
        assert_eq!(found, [&unread], "{name}");
        assert_eq!(held.audit_rollback, [kept(5).1], "{name}");
    }
    heard(&stated(14, Vec::new(), Vec::new()));
    let held = store.stated(&HOST).unwrap().unwrap();
    assert!(
        held.heads
            .iter()
            .any(|head| head.unreadable && head.at == Some(13))
    );
    let read = stated(
        15,
        vec![own(15).0, of(space, 4).0, of(other, 8).0],
        Vec::new(),
    );
    heard(&read);
    assert_eq!(
        store.stated(&HOST).unwrap(),
        Some(read),
        "nothing older left"
    );
    // One never read before, named by its digest alone, goes once its trail is read.
    let unread = StatedHead {
        last_seq: None,
        checkpoint: None,
        unreadable: true,
        ..head(space, &format!("operations:{digest}"), 0)
    };
    heard(&stated(16, vec![unread], Vec::new()));
    heard(&stated(
        17,
        vec![head(space, "operations:plane/control", 1)],
        Vec::new(),
    ));
    let held = store.stated(&HOST).unwrap().unwrap();
    assert!(held.heads.iter().all(|head| !head.unreadable), "{held:?}");

    // A Host restored: what it stated of a space before stands until it states the space again,
    // then a trail it no longer holds is not waited for.
    heard(&stated(
        18,
        vec![of(space, 9).0, of(other, 9).0],
        vec![of(space, 9).1, of(other, 9).1],
    ));
    let restored = |mut head: StatedHead| {
        head.restored_at = Some(900);
        head
    };
    let of_space = |held: &Stated, plane_id| {
        let heads = held.heads.iter().filter(|head| head.plane_id == plane_id);
        let rolled = held.audit_rollback.iter();
        (
            heads
                .map(|head| (head.trail.clone(), head.last_seq))
                .collect::<Vec<_>>(),
            rolled.filter(|rolled| rolled.plane_id == plane_id).count(),
        )
    };
    let before = store.stated(&HOST).unwrap().unwrap();
    assert_eq!(of_space(&before, space).0.len(), 2, "{before:?}");
    heard(&stated(19, vec![restored(own(1).0)], Vec::new()));
    let held = store.stated(&HOST).unwrap().unwrap();
    assert_eq!(of_space(&held, space), of_space(&before, space));
    assert_eq!(
        of_space(&held, None).0,
        [("security:host".to_owned(), Some(1))]
    );
    let anew = "security:plane/control/tenant/platform";
    heard(&stated(
        20,
        vec![restored(head(space, anew, 0))],
        Vec::new(),
    ));
    let held = store.stated(&HOST).unwrap().unwrap();
    assert_eq!(
        of_space(&held, space),
        (vec![(anew.to_owned(), Some(0))], 0)
    );
    assert_eq!(of_space(&held, other), of_space(&before, other));
    // From then on, it is again what it says of each trail.
    heard(&stated(21, vec![restored(of(space, 1).0)], Vec::new()));
    let held = store.stated(&HOST).unwrap().unwrap();
    assert_eq!(of_space(&held, space).0.len(), 2, "{held:?}");
    assert_eq!(store.stated(&OTHER_HOST).unwrap(), None);
}
