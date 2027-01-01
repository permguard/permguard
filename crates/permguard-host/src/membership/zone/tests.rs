// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use crate::membership::contracts::{DECISIONS_SHIP, ZONE_SECRETS};
use crate::tasks::handler::{TaskContext, TaskHandler};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::authz::Selector;

use super::*;
use crate::membership::member::Connector;
use crate::membership::task::TaskHandlers;
use crate::membership::tests::protocol::{Loopback, Side, joined_under, move_to, target_of};
use crate::membership::tests::{Host, offered_nothing};
use crate::operations::mutation::Applying;
use crate::secrets::{Coordinator, Root};
use permguard_host_core::manifest::{Limits, Role, Status};

const ZONE: ZoneId = ZoneId::from_bytes([
    0x01, 0xa3, 0x18, 0x5c, 0x50, 0x00, 0x73, 0x33, 0xb3, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
]);
const LEDGER: LedgerId = LedgerId::from_bytes([
    0x01, 0xa3, 0x18, 0x5c, 0x50, 0x00, 0x74, 0x44, 0xc4, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
]);
const TASK: &str = "zone-keys";
const PSEUDONYM: &str = permguard_core::domains::kdf::AUDIT_PSEUDONYM;
const TAGS: &str = permguard_core::domains::kdf::DECISION_COMMITMENT;

fn who() -> Initiator {
    Initiator::named("spiffe://acme/operators/member".to_owned())
}

fn loopback<'a>(m: &'a Side, c: &'a Side) -> Loopback<'a> {
    Loopback {
        member: m,
        coordinator: c,
        tamper: false,
    }
}

fn zone_resource() -> String {
    format!("plane/data/tenant/platform/profile/native/zone/{}", ZONE)
}

fn ledger_resource() -> String {
    format!("{}/ledger/{}", zone_resource(), LEDGER)
}

/// A `zone.secrets` task over the zone and its ledgers, granting `purposes`.
fn zone_task(purposes: &[&str]) -> Task {
    Task {
        version: 1,
        task_id: TASK.to_owned(),
        task_type: ZONE_SECRETS.task_type,
        provider: Role::Coordinator,
        selector: Selector::parse(&format!("{}/*", zone_resource())).expect("a selector"),
        resource_types: purposes
            .iter()
            .map(|purpose| (*purpose).to_owned())
            .collect(),
        required: true,
        limits: Limits {
            max_body_bytes: 64 * 1024,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1,
            retention_seconds: 86_400,
        },
        assurance_requirements: Vec::new(),
    }
}

/// The member side of `side` as a server builds it: the Host's own contracts, both sides.
fn hosting<'a>(side: &'a Side, connector: &'a dyn Connector) -> Member<'a> {
    Member {
        space: Box::leak(Box::new(side.host.data_space())),
        store: &side.host.store,
        mutations: side.mutations.as_ref(),
        identity: &side.host.identity,
        contracts: Box::leak(Box::new(crate::membership::contracts::contracts())),
        connector,
        declared_assurance: permguard_core::assurance::AssuranceProfile::Production,
        time: &side.context.time,
        shipping: None,
    }
}

/// The tenant the zone belongs to.
const TENANT: Tenant = Tenant::Platform;

/// The space a member keeps the keys it is delivered in.
const MEMBER_SPACE: permguard_host_core::ids::PlaneId =
    permguard_host_core::ids::PlaneId::from_bytes([
        0x01, 0x98, 0xf2, 0xaa, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
    ]);

/// A coordinator of `host` whose tenants' zone roots are one known root, at version 1.
fn coordinator_of(host: &Host) -> Coordinator {
    Coordinator::of_root(
        Root::from_material(&[0x42; 32], KeyVersion::new(1).expect("a version")).expect("a root"),
        host.identity.host_id(),
    )
}

/// A coordinator serving `zone.secrets` from its root.
fn serving(tag: &str) -> Side {
    let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
    Side::handling(Host::new(tag), true, time, |host, time| {
        TaskHandlers::default()
            .register(
                ZONE_SECRETS.task_type,
                VERSION,
                Arc::new(ZoneSecrets {
                    coordinator: coordinator_of(host),
                    store: Arc::clone(&host.store),
                    time: Arc::clone(time),
                    fences: Arc::default(),
                }),
            )
            .expect("one handler")
    })
}

/// A membership of `m` with `c` granting `task`, approved under the Host's own contracts and
/// synced: active on both sides.
async fn zoned(c: &Side, m: &Side, task: Task) -> [u8; 16] {
    zoned_with(c, m, vec![task]).await
}

/// A membership of `m` with `c` granting `tasks`, approved and synced as [`zoned`]'s.
async fn zoned_with(c: &Side, m: &Side, tasks: Vec<Task>) -> [u8; 16] {
    let now = permguard_core::time::unix_now();
    let grant = crate::membership::tests::grant_with(
        &c.host,
        crate::membership::grants::NewGrant {
            min_assurance: None,
            ..crate::membership::tests::new_grant(tasks)
        },
    );
    let connector = loopback(m, c);
    let joining = hosting(m, &connector);
    let id = joined_under(
        &joining.join(who(), target_of(c)).await.expect("joined"),
        &grant,
    );
    let (manifest, _) = c
        .host
        .store
        .check_approve(
            &c.host.coordinator(),
            &crate::membership::contracts::contracts(),
            &id,
            None,
            None,
            &offered_nothing(),
            None,
            now,
        )
        .expect("approvable");
    c.host
        .store
        .approve(
            &Applying::for_tests(43),
            &c.host.coordinator(),
            &manifest,
            now,
        )
        .expect("approved");
    joining.sync(who(), &id).await.expect("synced");
    id
}

/// The context of a task message on `zone.secrets` of `id`, on a connection bound by `nonce`.
fn context(c: &Side, id: &[u8; 16], resource: &str, nonce: [u8; 32]) -> TaskContext {
    let held = c.host.store.membership(id).expect("held");
    TaskContext {
        selector: permguard_core::authz::Selector::under(permguard_core::authz::Resource::host()),
        membership_id: *id,
        task_id: TASK.to_owned(),
        task_type: ZONE_SECRETS.task_type,
        version: VERSION,
        epoch: held.epoch(),
        resource: resource.to_owned(),
        member: held.request.member.host_id,
        member_plane_id: [0x5a; 16],
        request_id: "r-1".to_owned(),
        limits: zone_task(&[]).limits,
        channel_binding: nonce,
    }
}

fn handler(c: &Side) -> ZoneSecrets {
    ZoneSecrets {
        coordinator: coordinator_of(&c.host),
        store: Arc::clone(&c.host.store),
        time: Arc::clone(&c.context.time),
        fences: Arc::default(),
    }
}

/// WP-4.7, owner decision: a zone resource grants the zone's shared pseudonym key, a ledger
/// resource that ledger's input-tag key, each only when the task's `resource_types` name its
/// purpose; nothing else is granted.
#[test]
fn a_member_receives_only_the_keys_its_task_and_resource_grant() {
    let both = zone_task(&[PSEUDONYM, TAGS]);
    let zone = Resource::parse(&zone_resource()).expect("a resource");
    let ledger = Resource::parse(&ledger_resource()).expect("a resource");
    assert_eq!(
        grant(&both, &zone, 1).expect("granted"),
        vec![Tuple {
            purpose: ZonePurpose::AuditPseudonym,
            zone: ZONE,
            scope: ZONE.uuid(),
            version: 1,
        }]
    );
    assert_eq!(
        grant(&both, &ledger, 2).expect("granted"),
        vec![Tuple {
            purpose: ZonePurpose::DecisionCommitment,
            zone: ZONE,
            scope: LEDGER.uuid(),
            version: 2,
        }]
    );
    // A purpose the task does not name is never granted.
    assert!(grant(&zone_task(&[TAGS]), &zone, 1).is_err());
    assert!(grant(&zone_task(&[PSEUDONYM]), &ledger, 1).is_err());
    // Neither another resource level, nor an id that is no UUID, nor another task type.
    assert!(grant(&both, &Resource::plane("data"), 1).is_err());
    assert!(
        grant(
            &both,
            &Resource::parse("plane/data/tenant/platform/profile/native/zone/acme")
                .expect("a resource"),
            1
        )
        .is_err()
    );
    let mut other = both.clone();
    other.task_type = DECISIONS_SHIP.task_type;
    other.provider = Role::Member;
    assert!(grant(&other, &zone, 1).is_err());
}

/// WP-4.7: a member asks, stores what it receives witnessed per tuple, confirms it on the same
/// session, and both sides keep the same receipt; its keys are the coordinator's derivation, and
/// the session resolves to the Host's handler.
#[tokio::test]
async fn a_member_stores_its_keys_then_confirms_them() {
    let (c, m) = (serving("zone-c"), Side::new("zone-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM, TAGS])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    let acting = hosting(&m, &connector);
    for (resource, purpose, scope) in [
        (zone_resource(), ZonePurpose::AuditPseudonym, ZONE.uuid()),
        (
            ledger_resource(),
            ZonePurpose::DecisionCommitment,
            LEDGER.uuid(),
        ),
    ] {
        let receipt = acting
            .receive_zone_keys(who(), &id, TASK, &resource, &keys)
            .await
            .expect("received");
        let tuple = Tuple {
            purpose,
            zone: ZONE,
            scope,
            version: 1,
        };
        assert_eq!(receipt.tuples, vec![tuple]);
        assert_eq!(receipt.epoch, 1);
        let stored = keys
            .load(
                &tuple
                    .stored(TENANT, c.host.identity.host_id())
                    .expect("a tuple"),
            )
            .expect("read")
            .expect("stored");
        let derived = coordinator_of(&c.host)
            .distributed(TENANT, purpose, &ZONE, &scope)
            .expect("derived");
        assert_eq!(&stored[..], &derived[..], "the coordinator's derivation");
        assert_eq!(receipt.resource, resource);
        assert_eq!(
            c.host
                .store
                .zone_receipt(&id, TASK, &resource)
                .expect("read"),
            Some(receipt.clone()),
            "the coordinator keeps the receipt"
        );
        assert_eq!(
            m.host
                .store
                .zone_receipt(&id, TASK, &resource)
                .expect("read"),
            Some(receipt),
            "the member keeps the same"
        );
    }
    // One receipt per resource: the ledger's did not replace the zone's (owner decision).
    for store in [&c.host.store, &m.host.store] {
        let receipts = store.zone_receipts(&id, TASK).expect("read");
        assert_eq!(
            receipts
                .iter()
                .map(|receipt| receipt.resource.clone())
                .collect::<Vec<_>>(),
            vec![zone_resource(), ledger_resource()]
        );
    }
}

/// WP-4.7, owner decision: the keys travel on the session alone; the coordinator writes them
/// nowhere, not in the replay window, its receipts or its trail.
#[tokio::test]
async fn a_delivered_key_is_kept_nowhere_at_the_coordinator() {
    let (c, m) = (serving("nowhere-c"), Side::new("nowhere-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    hosting(&m, &connector)
        .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
        .await
        .expect("received");
    let key = coordinator_of(&c.host)
        .distributed(TENANT, ZonePurpose::AuditPseudonym, &ZONE, &ZONE.uuid())
        .expect("derived");
    let mut files = vec![c.host.volume().host().path().to_path_buf()];
    let mut seen = 0;
    while let Some(path) = files.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).expect("a directory") {
                files.push(entry.expect("an entry").path());
            }
        } else if let Ok(bytes) = std::fs::read(&path) {
            seen += 1;
            assert!(
                !bytes.windows(KEY_LEN).any(|window| window == &key[..]),
                "{} holds a delivered key",
                path.display()
            );
        }
    }
    assert!(seen > 0, "the coordinator's volume was read");
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    for (_, facts) in c.trail.facts.lock().expect("lock").iter() {
        assert!(facts.iter().all(|(_, value)| !value.contains(&hex)));
    }
}

/// WP-4.7, owner decision: the confirmation's nonce is the channel binding of the session's
/// lease, so a confirmation made on one connection is refused on another and keeps nothing.
#[tokio::test]
async fn a_confirmation_cannot_be_replayed_in_another_session() {
    let (c, m) = (serving("replay-c"), Side::new("replay-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let handler = handler(&c);
    let first = context(&c, &id, &zone_resource(), [1; 32]);
    let delivery = Delivery::decode(
        &handler
            .handle(&first, &Request::Deliver.encode().expect("encodes"))
            .expect("delivered"),
    )
    .expect("a delivery");
    let (tuple, key) = &delivery.keys[0];
    let session = Session {
        authority: c.host.identity.host_id(),
        membership_id: id,
        task_id: TASK,
        epoch: first.epoch,
        nonce: first.channel_binding,
    };
    let confirm = Request::Confirm(vec![Confirmation {
        tuple: *tuple,
        mac: confirmation(key, &session, tuple).expect("a MAC"),
    }])
    .encode()
    .expect("encodes");
    let other = context(&c, &id, &zone_resource(), [2; 32]);
    let refused = handler
        .handle(&other, &confirm)
        .expect_err("another session");
    assert_eq!(refused.code, codes::common::INVALID_ARGUMENT);
    assert_eq!(
        c.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read"),
        None
    );
    let receipt = Receipt::decode(&handler.handle(&first, &confirm).expect("its own session"))
        .expect("a receipt");
    assert_eq!(
        receipt.transcript_digest,
        transcript_digest(
            &session,
            &[Confirmation {
                tuple: *tuple,
                mac: confirmation(key, &session, tuple).expect("a MAC"),
            }]
        )
        .expect("a digest")
    );
}

/// WP-4.7: a MAC under another key, a tuple the task does not grant, or a confirmation of only
/// part of the grant is refused, and no receipt is kept.
#[tokio::test]
async fn a_wrong_confirmation_is_refused_and_nothing_kept() {
    let (c, m) = (serving("wrong-c"), Side::new("wrong-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let handler = handler(&c);
    let at = context(&c, &id, &zone_resource(), [3; 32]);
    let session = Session {
        authority: c.host.identity.host_id(),
        membership_id: id,
        task_id: TASK,
        epoch: at.epoch,
        nonce: at.channel_binding,
    };
    let granted = Tuple {
        purpose: ZonePurpose::AuditPseudonym,
        zone: ZONE,
        scope: ZONE.uuid(),
        version: 1,
    };
    let other_zone = Tuple {
        zone: ZoneId::from_uuid(LEDGER.uuid()),
        scope: LEDGER.uuid(),
        ..granted
    };
    for confirmations in [
        vec![Confirmation {
            tuple: granted,
            mac: confirmation(&[9; KEY_LEN], &session, &granted).expect("a MAC"),
        }],
        vec![Confirmation {
            tuple: other_zone,
            mac: [0; 32],
        }],
        Vec::new(),
    ] {
        let refused = handler
            .handle(
                &at,
                &Request::Confirm(confirmations).encode().expect("encodes"),
            )
            .expect_err("refused");
        assert_eq!(refused.code, codes::common::INVALID_ARGUMENT);
    }
    assert_eq!(
        c.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read"),
        None
    );
}

/// WP-4.7: the member's witness refuses another key under a tuple it holds; such a key is never
/// confirmed, and the coordinator keeps no receipt.
#[tokio::test]
async fn a_changed_key_under_a_held_tuple_is_refused_and_not_confirmed() {
    let (c, m) = (serving("changed-c"), Side::new("changed-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let tuple = Tuple {
        purpose: ZonePurpose::AuditPseudonym,
        zone: ZONE,
        scope: ZONE.uuid(),
        version: 1,
    };
    keys.store(
        &tuple
            .stored(TENANT, c.host.identity.host_id())
            .expect("a tuple"),
        &[0x77; KEY_LEN],
    )
    .expect("another key held");
    let connector = loopback(&m, &c);
    let refused = hosting(&m, &connector)
        .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
        .await
        .expect_err("changed");
    assert!(
        matches!(refused, MembershipError::Storage(_)),
        "{refused:?}"
    );
    assert_eq!(
        c.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read"),
        None
    );
    assert_eq!(
        m.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read"),
        None
    );
}

/// WP-4.7: a revoked membership's `zone.secrets` task is fenced at once: no key is delivered.
#[tokio::test]
async fn a_revoked_member_receives_no_key() {
    let (c, m) = (serving("revoked-c"), Side::new("revoked-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    move_to(&c, &id, Status::Revoked, 61);
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    let refused = hosting(&m, &connector)
        .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
        .await
        .expect_err("revoked");
    // The coordinator refuses the lease at the member's stale epoch; the member syncs, adopts
    // the revocation, and asks no key.
    assert!(
        matches!(
            &refused,
            MembershipError::Transition {
                from: Status::Revoked,
                ..
            }
        ),
        "{refused:?}"
    );
    let tuple = Tuple {
        purpose: ZonePurpose::AuditPseudonym,
        zone: ZONE,
        scope: ZONE.uuid(),
        version: 1,
    };
    assert_eq!(
        keys.load(
            &tuple
                .stored(TENANT, c.host.identity.host_id())
                .expect("a tuple")
        )
        .expect("read"),
        None
    );
    assert_eq!(
        c.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read"),
        None
    );
}

/// WP-4.7: the member's pass receives the keys of each task whose receipt is not of the
/// manifest's epoch, once; a new epoch asks again.
#[tokio::test]
async fn the_pass_receives_once_per_epoch() {
    let (c, m) = (serving("pass-c"), Side::new("pass-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    let acting = hosting(&m, &connector);
    assert_eq!(acting.zone_due(who(), &keys).await, 1);
    assert_eq!(
        acting.zone_due(who(), &keys).await,
        0,
        "the receipt is current"
    );
    move_to(&c, &id, Status::Active, 62);
    acting.sync(who(), &id).await.expect("synced");
    assert_eq!(acting.zone_due(who(), &keys).await, 1, "a new epoch");
    assert_eq!(
        m.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read")
            .expect("kept")
            .epoch,
        2
    );
}

/// WP-4.7: the coordinator's member view shows a task's receipt, the versions confirmed and the
/// transcript digest, never a key.
#[tokio::test]
async fn the_member_view_shows_receipts_never_keys() {
    let (c, m) = (serving("view-c"), Side::new("view-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    let receipt = hosting(&m, &connector)
        .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
        .await
        .expect("received");
    let manifest = c
        .host
        .store
        .membership(&id)
        .expect("held")
        .manifest
        .expect("a manifest")
        .0;
    let observed = c
        .host
        .store
        .observed(&manifest, c.context.time.now_secs())
        .expect("observed");
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].zone_receipts, vec![receipt]);
    assert_eq!(manifest.member.host_id, m.host.identity.host_id());
    assert_eq!(
        c.host.store.membership(&id).expect("held").role,
        Role::Coordinator
    );
}

/// The records' shapes: what decodes encodes back, and the bounds are the decoders'.
#[test]
fn the_zone_records_read_back_and_refuse_what_they_forbid() {
    let tuple = Tuple {
        purpose: ZonePurpose::DecisionCommitment,
        zone: ZONE,
        scope: LEDGER.uuid(),
        version: 1,
    };
    let confirm = Request::Confirm(vec![Confirmation {
        tuple,
        mac: [1; 32],
    }]);
    assert_eq!(
        Request::decode(&confirm.encode().expect("encodes")).expect("decodes"),
        confirm
    );
    let receipt = Receipt {
        epoch: 2,
        confirmed_at: 1_800_000_000,
        transcript_digest: [2; 32],
        tuples: vec![tuple],
        resource: ledger_resource(),
    };
    assert_eq!(
        Receipt::decode(&receipt.encode().expect("encodes")).expect("decodes"),
        receipt
    );
    let delivery = Delivery::of([(tuple, [3; KEY_LEN])]);
    let bytes = delivery.encode().expect("encodes");
    assert_eq!(Delivery::decode(&bytes).expect("decodes").keys[0].0, tuple);
    assert_eq!(
        format!("{delivery:?}"),
        format!("{:?}", [tuple]),
        "the tuples only, never a key"
    );
    // A pseudonym key whose scope is not its zone, a version 0, an unknown action, two tuples
    // out of order.
    let bad_scope = Receipt {
        tuples: vec![Tuple {
            purpose: ZonePurpose::AuditPseudonym,
            ..tuple
        }],
        ..receipt.clone()
    };
    assert!(Receipt::decode(&bad_scope.encode().expect("encodes")).is_err());
    let zero = Receipt {
        tuples: vec![Tuple {
            version: 0,
            ..tuple
        }],
        ..receipt.clone()
    };
    assert!(Receipt::decode(&zero.encode().expect("encodes")).is_err());
    let loose = Receipt {
        resource: format!("{}/", zone_resource()),
        ..receipt.clone()
    };
    assert!(Receipt::decode(&loose.encode().expect("encodes")).is_err());
    assert!(
        Request::decode(
            &encode(vec![(Value::Int(1), Value::Text("steal".to_owned()))]).expect("encodes")
        )
        .is_err()
    );
    let second = Tuple {
        purpose: ZonePurpose::AuditPseudonym,
        zone: ZONE,
        scope: ZONE.uuid(),
        version: 1,
    };
    let unordered = encode(vec![
        (Value::Int(1), uint(2).expect("a uint")),
        (Value::Int(2), uint(1).expect("a uint")),
        (Value::Int(3), Value::Bytes(vec![2; 32])),
        (
            Value::Int(4),
            Value::Array(vec![
                tuple.value().expect("a value"),
                second.value().expect("a value"),
            ]),
        ),
    ])
    .expect("encodes");
    assert!(Receipt::decode(&unordered).is_err());
}

/// A coordinator's handler that answers what its task does not grant, or a receipt of another
/// transcript.
struct Tampering {
    inner: ZoneSecrets,
    mode: Tamper,
}

/// What a tampering coordinator alters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tamper {
    /// A key the task does not grant, in the delivery.
    ExtraKey,
    /// The receipt's transcript digest.
    Digest,
    /// The receipt's resource.
    Resource,
}

impl TaskHandler for Tampering {
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let answer = self.inner.handle(context, body)?;
        match Request::decode(body).expect("a request") {
            Request::Deliver if self.mode == Tamper::ExtraKey => {
                let mut delivery = Delivery::decode(&answer).expect("a delivery");
                delivery.keys.push((
                    Tuple {
                        purpose: ZonePurpose::DecisionCommitment,
                        zone: ZONE,
                        scope: LEDGER.uuid(),
                        version: 1,
                    },
                    Zeroizing::new([0x66; KEY_LEN]),
                ));
                Ok(delivery.encode().expect("encodes").to_vec())
            }
            Request::Confirm(_) if self.mode != Tamper::ExtraKey => {
                let mut receipt = Receipt::decode(&answer).expect("a receipt");
                if self.mode == Tamper::Digest {
                    receipt.transcript_digest = [0; 32];
                } else {
                    receipt.resource = ledger_resource();
                }
                Ok(receipt.encode().expect("encodes"))
            }
            _ => Ok(answer),
        }
    }

    fn keeps_answers(&self) -> bool {
        false
    }
}

/// WP-4.7: the member checks what it receives against its own grant and its own transcript: a
/// key the task does not grant is refused before anything is stored, and a receipt of another
/// transcript is never kept.
#[tokio::test]
async fn a_member_refuses_an_ungranted_key_and_a_receipt_of_another_transcript() {
    for mode in [Tamper::ExtraKey, Tamper::Digest, Tamper::Resource] {
        let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
        let c = Side::handling(Host::new("tamper-c"), true, time, |host, time| {
            TaskHandlers::default()
                .register(
                    ZONE_SECRETS.task_type,
                    VERSION,
                    Arc::new(Tampering {
                        inner: ZoneSecrets {
                            coordinator: coordinator_of(host),
                            store: Arc::clone(&host.store),
                            time: Arc::clone(time),
                            fences: Arc::default(),
                        },
                        mode,
                    }),
                )
                .expect("one handler")
        });
        let m = Side::new("tamper-m", false);
        let id = zoned(&c, &m, zone_task(&[PSEUDONYM, TAGS])).await;
        let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
        let connector = loopback(&m, &c);
        let refused = hosting(&m, &connector)
            .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
            .await
            .expect_err("tampered");
        let tuple = Tuple {
            purpose: ZonePurpose::AuditPseudonym,
            zone: ZONE,
            scope: ZONE.uuid(),
            version: 1,
        };
        let held = keys
            .load(
                &tuple
                    .stored(TENANT, c.host.identity.host_id())
                    .expect("a tuple"),
            )
            .expect("read");
        if mode == Tamper::ExtraKey {
            assert!(
                matches!(refused, MembershipError::Invalid(_)),
                "{refused:?}"
            );
            assert_eq!(held, None, "nothing stored before the grant is checked");
        } else {
            assert!(
                matches!(refused, MembershipError::Unverified(_)),
                "{refused:?}"
            );
        }
        assert_eq!(
            m.host
                .store
                .zone_receipt(&id, TASK, &zone_resource())
                .expect("read"),
            None
        );
    }
}

/// WP-4.7, end to end: each task connection reports its own exporter, so a confirmation captured
/// on one session is refused on the next and nothing is kept.
#[tokio::test]
async fn a_confirmation_captured_on_one_connection_is_refused_on_the_next() {
    let (c, m) = (serving("capture-c"), Side::new("capture-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let connector = loopback(&m, &c);
    let acting = hosting(&m, &connector);
    let resource = zone_resource();
    let open = |exporter: [u8; 32]| {
        crate::membership::tests::TASK_EXPORTER.with(|cell| cell.set(Some(exporter)));
        acting.open_task(who(), &id, TASK, &resource, Vec::new())
    };
    let mut first = open([0xA1; 32]).await.expect("leased");
    let delivery = Delivery::decode(
        &first
            .send("deliver", Request::Deliver.encode().expect("encodes"))
            .await
            .expect("delivered"),
    )
    .expect("a delivery");
    let (tuple, key) = &delivery.keys[0];
    let session = Session {
        authority: c.host.identity.host_id(),
        membership_id: id,
        task_id: TASK,
        epoch: first.lease.epoch,
        nonce: first.lease.channel_binding,
    };
    let captured = Request::Confirm(vec![Confirmation {
        tuple: *tuple,
        mac: confirmation(key, &session, tuple).expect("a MAC"),
    }])
    .encode()
    .expect("encodes");
    drop(first);
    let mut second = open([0xA2; 32]).await.expect("leased again");
    crate::membership::tests::TASK_EXPORTER.with(|cell| cell.set(None));
    assert_ne!(
        second.lease.channel_binding, session.nonce,
        "another connection"
    );
    let refused = second
        .send("confirm", captured)
        .await
        .expect_err("replayed");
    assert!(
        matches!(&refused, MembershipError::Remote { code, .. } if code == codes::common::INVALID_ARGUMENT),
        "{refused:?}"
    );
    assert_eq!(
        c.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read"),
        None
    );
}

/// WP-4.7: one handler per contract: a second registration of `zone.secrets` version 1 is
/// refused rather than replacing the first.
#[test]
fn a_contract_takes_one_handler() {
    let host = Host::new("one-handler");
    let handler = || {
        Arc::new(ZoneSecrets {
            coordinator: coordinator_of(&host),
            store: Arc::clone(&host.store),
            time: Arc::new(TimeGuard::system(Duration::from_secs(30))),
            fences: Arc::default(),
        })
    };
    let handlers = TaskHandlers::default()
        .register(ZONE_SECRETS.task_type, VERSION, handler())
        .expect("the first");
    assert!(handlers.serves(ZONE_SECRETS.task_type, VERSION));
    assert!(!handlers.serves(ZONE_SECRETS.task_type, 2));
    assert!(
        handlers
            .register(ZONE_SECRETS.task_type, VERSION, handler())
            .is_err()
    );
}

/// WP-4.7, owner decision after the review: the keys a member received become, at start, one
/// handle per purpose at the highest version its receipts confirm, which MACs as the
/// coordinator's own; a purpose received from two coordinators gets no handle.
#[tokio::test]
async fn the_keys_received_become_a_planes_handle_and_an_ignored_coordinators_never_do() {
    let (c, m) = (serving("handle-c"), Side::new("handle-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    assert!(
        m.host
            .store
            .delivered_handles(&keys)
            .expect("read")
            .is_empty(),
        "nothing received yet"
    );
    let connector = loopback(&m, &c);
    hosting(&m, &connector)
        .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
        .await
        .expect("received");
    let handles = m.host.store.delivered_handles(&keys).expect("read");
    assert_eq!(handles.len(), 1);
    assert_eq!(handles[0].purpose(), ZonePurpose::AuditPseudonym);
    assert_eq!(handles[0].version().get(), 1);
    let coordinated =
        secrets::ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator_of(&c.host));
    assert_eq!(
        handles[0].mac(TENANT, &ZONE, &ZONE.uuid(), &[b"alice"]),
        coordinated.mac(TENANT, &ZONE, &ZONE.uuid(), &[b"alice"]),
        "the member MACs as its coordinator"
    );
    assert!(
        handles[0]
            .mac(
                TENANT,
                &ZoneId::from_uuid(LEDGER.uuid()),
                &LEDGER.uuid(),
                &[b"alice"]
            )
            .is_none()
    );
    // A second coordinator, as a build before the `control` rule let it (iteration 05): the
    // membership of the lower id is in force, and the other's keys are neither asked nor used.
    m.host.store.join_as_before_the_rule();
    let other = serving("handle-c2");
    let second = zoned(&other, &m, zone_task(&[PSEUDONYM])).await;
    let connector = loopback(&m, &other);
    let received = hosting(&m, &connector)
        .receive_zone_keys(who(), &second, TASK, &zone_resource(), &keys)
        .await;
    let handles = m.host.store.delivered_handles(&keys).expect("read");
    assert_eq!(handles.len(), 1);
    let in_force = if id < second {
        assert!(
            matches!(&received, Err(MembershipError::MembershipConflict(_))),
            "{:?}",
            received.as_ref().err()
        );
        coordinated
    } else {
        received.expect("in force");
        secrets::ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator_of(&other.host))
    };
    assert_eq!(
        handles[0].mac(TENANT, &ZONE, &ZONE.uuid(), &[b"alice"]),
        in_force.mac(TENANT, &ZONE, &ZONE.uuid(), &[b"alice"]),
        "the member MACs as the coordinator in force"
    );
}

/// BUG-0344, DEC-0035: a member holding a coordinator root of its own keys with the zone keys its
/// coordinator delivered, purpose by purpose, so its pseudonyms and their fingerprint are its
/// coordinator's; a purpose nothing delivered stays under its own root.
#[tokio::test]
async fn a_member_with_a_root_of_its_own_keys_with_what_its_coordinator_delivered() {
    let (c, m) = (serving("own-c"), Side::new("own-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let own = coordinator_of(&m.host);
    let theirs = |purpose| secrets::ZoneHandle::coordinated(purpose, coordinator_of(&c.host));
    let mine = |purpose| secrets::ZoneHandle::coordinated(purpose, own.clone());
    let keyring = secrets::ZoneKeyring::default();
    let held = |purpose| keyring.get(purpose).expect("held");
    // Nothing delivered yet: both purposes under its own root, which is not its coordinator's
    // key although both are `v1`.
    m.host
        .store
        .reload_zone_keys(&keys, &keyring, Some(&own))
        .expect("loaded");
    for purpose in [ZonePurpose::AuditPseudonym, ZonePurpose::DecisionCommitment] {
        assert_eq!(
            held(purpose).fingerprint(TENANT, &ZONE, &ZONE.uuid()),
            mine(purpose).fingerprint(TENANT, &ZONE, &ZONE.uuid())
        );
    }
    assert_eq!(held(ZonePurpose::AuditPseudonym).version().get(), 1);
    assert_ne!(
        held(ZonePurpose::AuditPseudonym).fingerprint(TENANT, &ZONE, &ZONE.uuid()),
        theirs(ZonePurpose::AuditPseudonym).fingerprint(TENANT, &ZONE, &ZONE.uuid()),
        "two keys under one version label"
    );

    let connector = loopback(&m, &c);
    hosting(&m, &connector)
        .receive_zone_keys(who(), &id, TASK, &zone_resource(), &keys)
        .await
        .expect("received");
    m.host
        .store
        .reload_zone_keys(&keys, &keyring, Some(&own))
        .expect("reloaded");
    let pseudonyms = held(ZonePurpose::AuditPseudonym);
    assert_eq!(
        pseudonyms.fingerprint(TENANT, &ZONE, &ZONE.uuid()),
        theirs(ZonePurpose::AuditPseudonym).fingerprint(TENANT, &ZONE, &ZONE.uuid()),
        "the coordinator's key, named by the coordinator's fingerprint"
    );
    assert_eq!(
        pseudonyms.pseudonym(TENANT, &ZONE, "user", "alice"),
        theirs(ZonePurpose::AuditPseudonym).pseudonym(TENANT, &ZONE, "user", "alice"),
        "a pseudonym comparable with the coordinator's"
    );
    assert_eq!(
        held(ZonePurpose::DecisionCommitment).fingerprint(TENANT, &ZONE, &LEDGER.uuid()),
        mine(ZonePurpose::DecisionCommitment).fingerprint(TENANT, &ZONE, &LEDGER.uuid()),
        "what was not delivered stays under its own root"
    );
}

/// Iteration 05, decision C11: the keyring a member's Planes read follows its receipts. A zone
/// whose keys arrive after the start, here through a second `zone.secrets` task, signs and
/// pseudonymizes at the next reload, beside the zone held from the start: no restart.
#[tokio::test]
async fn a_zone_added_after_the_start_signs_and_pseudonymizes_without_a_restart() {
    const ADDED: [u8; 16] = [
        0x01, 0xa3, 0x18, 0x5c, 0x50, 0x00, 0x75, 0x55, 0xb5, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55,
    ];
    const ADDED_LEDGER: [u8; 16] = [
        0x01, 0xa3, 0x18, 0x5c, 0x50, 0x00, 0x76, 0x66, 0xb6, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66,
    ];
    const ADDED_TASK: &str = "zone-keys-added";
    let added_zone = format!(
        "plane/data/tenant/platform/profile/native/zone/{}",
        Uuid::from_bytes(ADDED)
    );
    let added_ledger = format!("{added_zone}/ledger/{}", Uuid::from_bytes(ADDED_LEDGER));
    let added = Task {
        task_id: ADDED_TASK.to_owned(),
        selector: Selector::parse(&format!("{added_zone}/*")).expect("a selector"),
        ..zone_task(&[PSEUDONYM, TAGS])
    };
    let (c, m) = (serving("added-c"), Side::new("added-m", false));
    let id = zoned_with(&c, &m, vec![zone_task(&[PSEUDONYM, TAGS]), added]).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    let acting = hosting(&m, &connector);
    for resource in [zone_resource(), ledger_resource()] {
        acting
            .receive_zone_keys(who(), &id, TASK, &resource, &keys)
            .await
            .expect("received");
    }
    // The start: the keyring holds the first zone's keys, and nothing of the other.
    let keyring = secrets::ZoneKeyring::default();
    m.host
        .store
        .reload_zone_keys(&keys, &keyring, None)
        .expect("loaded");
    let coordinated = |purpose| secrets::ZoneHandle::coordinated(purpose, coordinator_of(&c.host));
    let pseudonyms = || keyring.get(ZonePurpose::AuditPseudonym).expect("held");
    let tags = || keyring.get(ZonePurpose::DecisionCommitment).expect("held");
    assert!(
        pseudonyms()
            .pseudonym(TENANT, &ZONE, "user", "alice")
            .is_some()
    );
    assert!(
        pseudonyms()
            .pseudonym(TENANT, &ZoneId::from_bytes(ADDED), "user", "alice")
            .is_none(),
        "not received yet"
    );
    assert!(
        tags()
            .mac(
                TENANT,
                &ZoneId::from_bytes(ADDED),
                &Uuid::from_bytes(ADDED_LEDGER),
                &[b"input"]
            )
            .is_none()
    );

    // The added zone's keys arrive; the pass reloads the same keyring, which signs and
    // pseudonymizes the added zone as its coordinator does.
    for resource in [added_zone.clone(), added_ledger.clone()] {
        acting
            .receive_zone_keys(who(), &id, ADDED_TASK, &resource, &keys)
            .await
            .expect("received");
    }
    m.host
        .store
        .reload_zone_keys(&keys, &keyring, None)
        .expect("reloaded");
    let pseudonym = pseudonyms().pseudonym(TENANT, &ZoneId::from_bytes(ADDED), "user", "alice");
    assert!(pseudonym.is_some(), "the added zone pseudonymizes");
    assert_eq!(
        pseudonym,
        coordinated(ZonePurpose::AuditPseudonym).pseudonym(
            TENANT,
            &ZoneId::from_bytes(ADDED),
            "user",
            "alice"
        )
    );
    let tag = tags().mac(
        TENANT,
        &ZoneId::from_bytes(ADDED),
        &Uuid::from_bytes(ADDED_LEDGER),
        &[b"input"],
    );
    assert!(tag.is_some(), "the added zone's ledger signs");
    assert_eq!(
        tag,
        coordinated(ZonePurpose::DecisionCommitment).mac(
            TENANT,
            &ZoneId::from_bytes(ADDED),
            &Uuid::from_bytes(ADDED_LEDGER),
            &[b"input"]
        )
    );
    assert_eq!(
        pseudonyms().pseudonym(TENANT, &ZONE, "user", "alice"),
        coordinated(ZonePurpose::AuditPseudonym).pseudonym(TENANT, &ZONE, "user", "alice"),
        "the first zone still"
    );
    assert!(m.host.store.zone_keys_ambiguous().is_empty());
}

/// BUG-0096, DEC-0013 option A: a `zone.secrets` task that could never deliver is refused when
/// it is offered: a selector neither a zone nor a ledger, ids that are not UUIDs, `*`, or a
/// purpose its resource does not take; the purpose its resource takes passes.
#[test]
fn a_zone_task_that_could_never_deliver_is_refused_when_offered() {
    assert!(check_offer(&zone_task(&[PSEUDONYM])).is_ok());
    for (task, said) in [
        (zone_task(&["*"]), "`*`"),
        (zone_task(&[TAGS]), PSEUDONYM),
        (zone_task(&[PSEUDONYM, TAGS]), PSEUDONYM),
        (zone_task(&[]), PSEUDONYM),
        (
            Task {
                selector: Selector::parse("host/*").expect("a selector"),
                ..zone_task(&[PSEUDONYM])
            },
            "neither",
        ),
        (
            Task {
                selector: Selector::parse("plane/data/tenant/platform/profile/native/zone/acme/*")
                    .expect("a selector"),
                ..zone_task(&[PSEUDONYM])
            },
            "UUID",
        ),
    ] {
        let refused = check_offer(&task).expect_err("refused");
        assert!(
            refused.contains(said),
            "{:?}: {refused}",
            task.resource_types
        );
    }
}

/// A coordinator root that moves from version 1 to version 2 when `moved` is set: what an operator
/// rotating `operations.secrets` and restarting the coordinator does.
struct Rotating {
    first: ZoneSecrets,
    second: ZoneSecrets,
    moved: Arc<std::sync::atomic::AtomicBool>,
}

impl TaskHandler for Rotating {
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        if self.moved.load(std::sync::atomic::Ordering::SeqCst) {
            self.second.handle(context, body)
        } else {
            self.first.handle(context, body)
        }
    }

    fn keeps_answers(&self) -> bool {
        false
    }
}

fn coordinator_at(host: &Host, version: u64) -> Coordinator {
    Coordinator::of_root(
        Root::from_material(&[0x42; 32], KeyVersion::new(version).expect("a version"))
            .expect("a root"),
        host.identity.host_id(),
    )
}

/// BUG-0097, BUG-0098, DEC-0013 option A: a member whose receipt is current still asks the
/// coordinator's root version every pass: that contact keeps it alive, and a root moved to a new
/// version reaches it within one pass, with no new manifest.
#[tokio::test]
async fn a_current_member_is_alive_and_receives_a_moved_root_within_one_pass() {
    let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let switch = Arc::clone(&moved);
    let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
    let c = Side::handling(Host::new("rotating-c"), true, time, move |host, time| {
        let secrets = |version| ZoneSecrets {
            coordinator: coordinator_at(host, version),
            store: Arc::clone(&host.store),
            time: Arc::clone(time),
            fences: Arc::default(),
        };
        TaskHandlers::default()
            .register(
                ZONE_SECRETS.task_type,
                VERSION,
                Arc::new(Rotating {
                    first: secrets(1),
                    second: secrets(2),
                    moved: switch,
                }),
            )
            .expect("one handler")
    });
    let m = Side::new("rotating-m", false);
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let keys = ZoneKeys::open(m.host.volume(), MEMBER_SPACE).expect("the store");
    let connector = loopback(&m, &c);
    let acting = hosting(&m, &connector);
    let version = |m: &Side| {
        m.host
            .store
            .zone_receipt(&id, TASK, &zone_resource())
            .expect("read")
            .expect("kept")
            .tuples[0]
            .version
    };

    assert_eq!(acting.zone_due(who(), &keys).await, 1);
    assert_eq!(version(&m), 1);
    let first = c
        .host
        .store
        .last_session(&id, TASK)
        .expect("read")
        .expect("a session")
        .at;

    // Current, and still in contact: the coordinator records the session, so a reachable member
    // is never silent for dormancy.
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(acting.zone_due(who(), &keys).await, 0, "nothing to receive");
    let second = c
        .host
        .store
        .last_session(&id, TASK)
        .expect("read")
        .expect("a session")
        .at;
    assert!(
        second > first,
        "the pass was a contact: {first} then {second}"
    );

    // The root moves: the next pass receives it, under the same manifest.
    moved.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(acting.zone_due(who(), &keys).await, 1);
    assert_eq!(version(&m), 2);
}

/// The fence of the tenant `platform`, as a test sets it.
struct ApplicationFence(std::sync::Mutex<permguard_core::fence::FenceState>);

impl crate::composition::TenantFences for ApplicationFence {
    fn state(
        &self,
        tenant: permguard_core::identifier::Tenant,
    ) -> Result<permguard_core::fence::FenceState, String> {
        assert_eq!(tenant, permguard_core::identifier::Tenant::Platform);
        Ok(*self.0.lock().expect("held"))
    }
}

/// SEC-038 (D-261): a `zone.secrets` session is a call on the zone it names, held to its
/// tenant's fence: an `open` tenant's keys are delivered; under `suspended` and `deleting` neither
/// a delivery nor the current version is answered, `tenant_fenced`, whatever the task grants.
#[tokio::test]
async fn sec_038_a_zone_secrets_session_delivers_no_key_of_a_fenced_tenant() {
    use permguard_core::fence::FenceState;

    let (c, m) = (serving("fenced-c"), Side::new("fenced-m", false));
    let id = zoned(&c, &m, zone_task(&[PSEUDONYM])).await;
    let fence = Arc::new(ApplicationFence(std::sync::Mutex::new(FenceState::Open)));
    let gate = Arc::new(crate::composition::FenceGate::default());
    gate.fill(Arc::clone(&fence) as Arc<dyn crate::composition::TenantFences>)
        .expect("filled");
    let handler = ZoneSecrets {
        fences: gate,
        ..handler(&c)
    };
    let at = context(&c, &id, &zone_resource(), [4; 32]);
    let ask = |request: Request| handler.handle(&at, &request.encode().expect("encodes"));
    ask(Request::Deliver).expect("an open tenant's keys are delivered");
    for state in [FenceState::Suspended, FenceState::Deleting] {
        *fence.0.lock().expect("held") = state;
        for request in [Request::Deliver, Request::Current] {
            assert_eq!(
                ask(request).expect_err("fenced").code,
                codes::iam::TENANT_FENCED,
                "under `{state}`"
            );
        }
    }
}
