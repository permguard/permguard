// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used, clippy::unwrap_used)]

//! The Audit Plane against a real Host: its audit engine writes and seals trails under its
//! `host.operations` ring, and its shipper (`permguard_host::audit::ship`) ships them through the
//! contract's bytes to the Audit Plane, which judges every batch against the token of its call.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector, TenantClaim,
    TokenGrant,
};
use permguard_core::codes;
use permguard_core::identifier::{Identifier, Tenant, TenantType};
use permguard_core::platform::{PlatformRecord, Predecessor, SharedPlane};
use permguard_core::{AuditEvent, BoxFuture, Subject};
use permguard_host::audit::ship::{
    Ack, AuditPlane as Link, Batch, Destination, ShippedStore, Shipper, Shipping, VolumeShipped,
};
use permguard_host::audit::{ActionSchema, Class, Engine, Stamp};
use permguard_host::authz::Authorization;
use permguard_host::identity::record::uuid_text;
use permguard_host::keys::ring::{HOST_OPERATIONS, Policy, Ring};
use permguard_host::platform::HeldPlatform;
use permguard_host::session::Refusal as LinkRefusal;
use permguard_host::storage::volume::Volume;
use permguard_host::time::{ManualClock, ManualMonotonic, TimeGuard};
use permguard_objects::digest::Digest;

use crate::ingest::Registration;
use crate::plane::{AuditPlane, Settings, liveness};
use crate::reads::{QueryArgs, RecordsArgs};
use crate::store::files::FileStore;
use crate::store::{Quota, Store};
use crate::{Refusal, Standing};

const START: i64 = 1_800_000_000;
const HOST_ID: [u8; 16] = [1; 16];
const ZONE: &str = "plane/control/tenant/application/profile/native/zone/z1";
const AUDIT: &str = "permguard://localhost/global/local/audit-plane";
const SUCCESSOR: &str = "permguard://localhost/global/local/audit-plane/2027";
const ISSUER: &str = "permguard://localhost/global/local/authority-plane";

const REGISTRY: &[ActionSchema] = &[
    ActionSchema {
        action: "zone.created",
        class: Class::Security,
        root: permguard_host::audit::CONTROL,
        facts: &[],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "server.start",
        class: Class::Operations,
        root: permguard_host::audit::HOST,
        facts: &[],
        max_bytes: 8 * 1024,
        phases: false,
    },
];

fn identifier(path: &str) -> Identifier {
    Identifier::parse(&format!("permguard://localhost/global/local/{path}")).expect("parses")
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-audit-plane-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(future)
}

/// The partition's record: the active Audit Plane `audit` after those `history` lists.
fn record_naming(audit: &str, history: &[&str]) -> PlatformRecord {
    let base =
        permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
    permguard_host::platform::document::sealed(
        identifier("platform-plane"),
        base.authority().clone(),
        SharedPlane {
            identifier: Identifier::parse(audit).expect("parses"),
            peer: "https://localhost:5445".to_owned(),
            url: "https://localhost:9443".to_owned(),
            history: history
                .iter()
                .map(|former| Predecessor {
                    identifier: Identifier::parse(former).expect("parses"),
                    url: "https://localhost:9443".to_owned(),
                })
                .collect(),
        },
        base.inventory().clone(),
    )
    .expect("sealed")
}

/// A token's call: `subject` holding `operations` on `selector`, expiring at `expires_at`.
fn actor(subject: &str, operations: &[&str], selector: &str, expires_at: u64) -> Actor {
    let principal = Principal::of_subject(ISSUER, subject).expect("a principal");
    let tenant = subject
        .split("/authority-plane/tenants/")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .and_then(Tenant::parse)
        .map(|id| TenantClaim {
            id,
            r#type: if id == Tenant::Administration {
                TenantType::Administration
            } else {
                TenantType::Application
            },
        });
    Actor::Authenticated(ActorContext::of_token(
        principal,
        TokenGrant {
            details: vec![AuthorizationDetail {
                selector: Selector::parse(selector).expect("a selector"),
                actions: operations.iter().map(|op| (*op).to_owned()).collect(),
            }],
            tenant,
            audience: AUDIT.to_owned(),
            confirmation: Confirmation::Bearer,
            expires_at,
            degraded: false,
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

fn host_subject() -> String {
    format!(
        "permguard://localhost/global/local/host/{}",
        uuid_text(&HOST_ID)
    )
}

fn space_subject() -> String {
    "permguard://localhost/global/local/control-plane/billing".to_owned()
}

/// An administrator reading every tenant's records and the Hosts.
fn auditor() -> Actor {
    actor(
        "permguard://localhost/global/local/authority-plane/tenants/administration/identity/mario",
        &["audit.read"],
        "plane/audit/*",
        u64::MAX,
    )
}

/// A Host and the Audit Plane it ships to, both on volumes of their own.
struct World {
    volume: Volume,
    wall: Arc<ManualClock>,
    time: Arc<TimeGuard>,
    engine: Arc<Engine>,
    ring: Arc<Ring>,
    shipping: Shipping,
    space: [u8; 16],
    platform: Arc<HeldPlatform>,
    plane: Arc<AuditPlane>,
    /// The token's expiry every call of the link carries.
    expires_at: Mutex<u64>,
}

fn world(tag: &str, own: &str, record: PlatformRecord) -> World {
    world_with(tag, own, record, |store| store)
}

fn world_with(
    tag: &str,
    own: &str,
    record: PlatformRecord,
    wrap: impl FnOnce(Arc<dyn Store>) -> Arc<dyn Store>,
) -> World {
    let root = scratch(tag);
    let volume = Volume::claim(&root.join("host"), AssuranceProfile::Development).expect("claimed");
    let billing = identifier("control-plane/billing");
    let opened = permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(&volume),
        std::slice::from_ref(&billing),
        1_800_000_000_000,
    )
    .expect("the registry");
    let space = *opened
        .spaces
        .of(&billing)
        .expect("its space")
        .plane_id()
        .as_bytes();
    let wall = Arc::new(ManualClock::at(START));
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        Arc::new(ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    let engine = Arc::new(
        Engine::with_registry(
            &volume,
            REGISTRY,
            Stamp {
                host_id: HOST_ID,
                boot_id: [2; 16],
                build: "9.9.9".to_owned(),
                config_revision: Digest::compute(b"settings"),
            },
            Arc::clone(&time),
            None,
        )
        .expect("opens"),
    );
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
            Arc::clone(&time),
        )
        .expect("the ring opens"),
    );
    permguard_core::KeyManager::maintain(ring.as_ref()).expect("the first key");
    engine.seal_with(
        Arc::clone(&ring) as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>
    );
    engine.name_audit_plane(record.audit().identifier.to_string());
    let shipped = Arc::new(VolumeShipped::new(&root.join("host")));
    let shipping = Shipping::new(
        Arc::clone(&engine),
        Arc::clone(&shipped) as Arc<dyn ShippedStore>,
        HOST_ID,
    );
    let platform = Arc::new(HeldPlatform::in_memory(identifier("platform-plane")));
    platform.offer(record);
    let data = permguard_host::storage::Dir::create_root(&root.join("audit-plane")).expect("dir");
    let store: Arc<dyn Store> = Arc::new(
        FileStore::open(data, permguard_host::storage::journal::Options::default())
            .expect("the store opens"),
    );
    let plane = Arc::new(AuditPlane::new(
        Identifier::parse(own).expect("parses"),
        Some([7; 16]),
        wrap(store),
        Arc::clone(&platform),
        Arc::new(Authorization::closed()),
        Arc::clone(&time),
        Settings {
            ship_interval: 60,
            host_dead_after: 900,
            quarantine_retention: 30 * 86_400,
            quota: Quota {
                host: 1 << 30,
                total: 20 << 30,
            },
            regulated: false,
        },
        permguard_host::membership::registration::testing::registrar_on(
            &root.join("coordinator"),
            permguard_host::spaces::PlaneId::from_bytes([0xa0; 16]),
        ),
    ));
    World {
        volume,
        wall,
        time,
        engine,
        ring,
        shipping,
        space,
        platform,
        plane,
        expires_at: Mutex::new(START as u64 + 600),
    }
}

impl World {
    fn now(&self) -> u64 {
        self.time.now_secs()
    }

    fn keys_document(&self) -> String {
        let dir = permguard_host::keys::ring::directory(&self.volume, HOST_OPERATIONS)
            .expect("the ring directory");
        permguard_host::keys::ring::export(dir.path()).expect("exported")
    }

    /// The Host's registration, then its space's, each with its own token.
    fn register(&self) {
        let expires = *self.expires_at.lock().unwrap();
        self.plane
            .register(
                &actor(&host_subject(), &["members.join"], "plane/audit/*", expires),
                &Registration {
                    identifier: Identifier::parse(&host_subject()).unwrap(),
                    host_id: HOST_ID,
                    host_key: "host-identity".to_owned(),
                    plane_id: None,
                    boot_id: [2; 16],
                    generation: 1,
                    operations: Some((self.keys_document(), self.ring.epoch())),
                },
            )
            .expect("the Host registers");
        self.plane
            .register(
                &actor(
                    &space_subject(),
                    &["members.join"],
                    "plane/audit/*",
                    expires,
                ),
                &Registration {
                    identifier: Identifier::parse(&space_subject()).unwrap(),
                    host_id: HOST_ID,
                    host_key: "host-identity".to_owned(),
                    plane_id: Some(self.space),
                    boot_id: [2; 16],
                    generation: 1,
                    operations: None,
                },
            )
            .expect("the space registers");
    }

    fn write(&self) {
        self.engine
            .append(
                &AuditEvent::new("zone.created", Subject::System("catalog")).in_resource(ZONE),
                None,
            )
            .expect("a record");
        self.engine
            .append(
                &AuditEvent::new("server.start", Subject::System("host")),
                None,
            )
            .expect("a record");
        self.engine.sweep().expect("sealed");
    }

    fn pass(&self, record: &PlatformRecord) -> permguard_host::audit::ship::Pass {
        block_on(self.shipping.pass(record, self)).expect("a pass")
    }
}

/// The `audit.ship` link of these tests: each batch on a stream of its own, opened with the
/// shipper's token, the batch read from the contract's bytes.
impl Link for World {
    fn ship<'a>(
        &'a self,
        _destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, LinkRefusal>> {
        Box::pin(async move {
            let subject = match shipper {
                Shipper::Host => host_subject(),
                Shipper::Space(_) => space_subject(),
            };
            let expires = *self.expires_at.lock().unwrap();
            let batch = Batch::decode(&batch.encode().expect("encodes")).expect("decodes");
            self.plane
                .stream(&actor(&subject, &["audit.ship"], "plane/audit/*", expires))
                .and_then(|stream| stream.accept(&batch))
                .map_err(|refusal| LinkRefusal {
                    code: refusal.code(),
                    reason: refusal.to_string(),
                })
        })
    }
}

fn code_of<T: std::fmt::Debug>(answer: Result<T, Refusal>) -> &'static str {
    answer.expect_err("refused").code()
}

#[test]
fn the_file_store_keeps_the_contract() {
    let root = scratch("files-suite");
    let data = permguard_host::storage::Dir::create_root(&root).expect("dir");
    let store =
        FileStore::open(data, permguard_host::storage::journal::Options::default()).expect("opens");
    crate::store::suite::the_store_keeps_the_contract(&store);
    // What it kept reads back after a restart.
    let reopened = FileStore::open(
        permguard_host::storage::Dir::create_root(&root).expect("dir"),
        permguard_host::storage::journal::Options::default(),
    )
    .expect("reopens");
    assert_eq!(
        reopened
            .trails(&Tenant::Application, None, 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(reopened.contact_of(&[1; 16]).unwrap(), Some(20));
}

#[test]
fn the_store_on_postgresql_keeps_the_contract() {
    let Some(server) = permguard_postgres::testing::server("the_store_on_postgresql") else {
        return;
    };
    let scratch = permguard_postgres::testing::scratch(&server);
    let store = crate::store::postgres::PostgresStore::new(
        (*scratch.database).clone(),
        permguard_host::spaces::PlaneId::from_bytes([0xa7; 16]),
    );
    crate::store::suite::the_store_keeps_the_contract(&store);
    // Another space of the same database holds none of it.
    let other = crate::store::postgres::PostgresStore::new(
        (*scratch.database).clone(),
        permguard_host::spaces::PlaneId::from_bytes([0xa8; 16]),
    );
    assert!(
        other
            .trails(&Tenant::Application, None, 10)
            .unwrap()
            .is_empty()
    );
    assert!(other.contacts(None, 10).unwrap().is_empty());
}

/// SEC-047, the Audit Plane's part: the active Audit Plane the record names receives every trail
/// of a Host, its own and each space's, each from the shipper bound to it, keeps it before it
/// acknowledges, acknowledges a batch kept again, and answers it whole by tenant.
#[test]
fn sec_047_the_active_audit_plane_keeps_every_trail_and_answers_it_by_tenant() {
    let record = record_naming(AUDIT, &[]);
    let w = world("active", AUDIT, record.clone());
    assert_eq!(w.plane.standing(), Standing::Active);
    w.register();
    w.write();
    let pass = w.pass(&record);
    assert_eq!((pass.shipped, pass.behind), (2, 0), "{pass:?}");
    // Nothing twice: the next pass ships what came since, here nothing.
    assert_eq!(w.pass(&record).shipped, 0);

    let page = w
        .plane
        .trails(&auditor(), "application", None, None)
        .expect("read");
    assert_eq!(page.trails.len(), 1);
    let trail = &page.trails[0];
    assert_eq!(trail.resource, ZONE);
    assert_eq!(
        trail.plane_id.as_deref(),
        Some(uuid_text(&w.space).as_str())
    );
    assert!(trail.last_checkpoint.is_some(), "sealed");
    let host = w
        .plane
        .trails(&auditor(), "administration", None, None)
        .expect("read");
    assert_eq!(host.trails.len(), 1);
    assert_eq!(host.trails[0].plane_id, None, "the Host's own");

    let records = w
        .plane
        .trail_records(
            &auditor(),
            "application",
            &trail.digest,
            &RecordsArgs::default(),
        )
        .expect("read");
    assert_eq!(records.records.len(), 1);
    assert_eq!(records.records[0].tenant, "application");
    assert_eq!(records.records[0].zone.as_deref(), Some("z1"));
    // The export verifies on its own: every seal under the keys the Host registered, chained.
    let export = w
        .plane
        .export(&auditor(), "application", &trail.digest)
        .expect("exported");
    let keys = permguard_host::audit::checkpoint::Keys::from_document(&w.keys_document()).unwrap();
    use base64::Engine as _;
    for checkpoint in &export.checkpoints {
        let envelope = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&checkpoint.envelope)
            .unwrap();
        keys.verify(&envelope).expect("the seal verifies");
    }
    // A trail of another tenant is not found under this one.
    assert_eq!(
        code_of(w.plane.export(&auditor(), "administration", &trail.digest)),
        codes::common::NOT_FOUND
    );
    // The query across the tenant's trails, and the Hosts' liveness.
    let query = w
        .plane
        .query(&auditor(), "application", &QueryArgs::default())
        .expect("queried");
    assert_eq!(query.records.len(), 1);
    let hosts = w.plane.hosts(&auditor(), None, None).expect("read");
    assert_eq!(hosts.hosts.len(), 1);
    assert_eq!(hosts.hosts[0].state, "live");
    assert_eq!(hosts.hosts[0].trails.len(), 2);
}

/// SEC-022 at the Audit Plane: a principal of `application` reads its own tenant's records, never
/// another's, and never the Hosts, which only administrators read.
#[test]
fn a_tenants_principal_reads_its_own_records_only() {
    let record = record_naming(AUDIT, &[]);
    let w = world("tenant", AUDIT, record.clone());
    w.register();
    w.write();
    w.pass(&record);
    let lucia = actor(
        "permguard://localhost/global/local/authority-plane/tenants/application/identity/lucia",
        &["audit.read"],
        "plane/audit/tenant/application/*",
        u64::MAX,
    );
    assert_eq!(
        w.plane
            .trails(&lucia, "application", None, None)
            .expect("read")
            .trails
            .len(),
        1
    );
    assert_eq!(
        code_of(w.plane.trails(&lucia, "administration", None, None)),
        codes::common::FORBIDDEN
    );
    assert_eq!(
        code_of(w.plane.hosts(&lucia, None, None)),
        codes::common::FORBIDDEN
    );
}

/// SEC-047: an Audit Plane in the record's `history` answers reads of what it holds and refuses
/// every batch and registration `infrastructure_mismatch`; one the record does not name is not
/// ready and serves nothing.
#[test]
fn sec_047_one_in_history_serves_reads_only_and_one_not_named_serves_nothing() {
    let record = record_naming(AUDIT, &[]);
    let w = world("history", AUDIT, record.clone());
    w.register();
    w.write();
    w.pass(&record);
    // The partition moves to a successor: this Audit Plane is in the history.
    let succession = record_naming(SUCCESSOR, &[AUDIT]);
    w.platform.offer(succession);
    assert_eq!(w.plane.standing(), Standing::ReadOnly);
    assert_eq!(
        w.plane
            .trails(&auditor(), "application", None, None)
            .unwrap()
            .trails
            .len(),
        1
    );
    let ship = actor(&host_subject(), &["audit.ship"], "plane/audit/*", u64::MAX);
    assert_eq!(
        code_of(w.plane.stream(&ship).map(|_| ())),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
    assert_eq!(
        code_of(w.plane.register(
            &actor(
                &host_subject(),
                &["members.join"],
                "plane/audit/*",
                u64::MAX
            ),
            &Registration {
                identifier: Identifier::parse(&host_subject()).unwrap(),
                host_id: HOST_ID,
                host_key: "host-identity".to_owned(),
                plane_id: None,
                boot_id: [2; 16],
                generation: 2,
                operations: Some((w.keys_document(), w.ring.epoch())),
            },
        )),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );

    let other = world("not-named", SUCCESSOR, record_naming(AUDIT, &[]));
    assert_eq!(other.plane.standing(), Standing::NotNamed);
    assert_eq!(
        code_of(other.plane.trails(&auditor(), "application", None, None)),
        codes::common::PLANE_NOT_READY
    );
    assert_eq!(
        code_of(other.plane.stream(&ship).map(|_| ())),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
}

/// SEC-047, the cutover: a batch is checked against the token of its call at acceptance and
/// again in the commit, so a write begun under a valid token that would commit past its expiry
/// is refused and sent again; a stream whose token expired is closed.
#[test]
fn sec_047_no_batch_is_kept_past_the_expiry_of_its_token_and_the_stream_closes() {
    let record = record_naming(AUDIT, &[]);
    // A store whose write takes the clock past the token's expiry before it commits.
    let late: Arc<Mutex<Option<Arc<ManualClock>>>> = Arc::new(Mutex::new(None));
    let clock_for_store = Arc::clone(&late);
    let w = world_with("expiry", AUDIT, record.clone(), move |store| {
        Arc::new(Slow {
            inner: store,
            clock: clock_for_store,
        })
    });
    w.register();
    w.write();
    *late.lock().unwrap() = Some(Arc::clone(&w.wall));
    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    assert!(
        pass.refused
            .iter()
            .all(|(_, refusal)| refusal.code == codes::common::UNAUTHENTICATED),
        "{pass:?}"
    );
    assert!(
        w.plane
            .trails(&auditor(), "application", None, None)
            .unwrap()
            .trails
            .is_empty(),
        "nothing committed past the token's expiry"
    );

    // A stream opened under a token that then expires is closed, and stays closed.
    let fresh = world("stream", AUDIT, record.clone());
    fresh.register();
    let expires = fresh.now() + 10;
    let stream = fresh
        .plane
        .stream(&actor(
            &host_subject(),
            &["audit.ship"],
            "plane/audit/*",
            expires,
        ))
        .expect("opened");
    fresh.wall.jump(10 + 60);
    let batch = Batch {
        audit_plane: AUDIT.to_owned(),
        trail: format!("operations:{}", permguard_host::audit::HOST),
        host_id: HOST_ID,
        plane_id: None,
        tenant: "administration".to_owned(),
        zone: None,
        records: Vec::new(),
        seals: Vec::new(),
        anchor: None,
    };
    assert_eq!(
        code_of(stream.accept(&batch)),
        codes::common::UNAUTHENTICATED
    );
    assert!(stream.closed());
}

/// The store of [`sec_047_no_batch_is_kept_past_the_expiry_of_its_token_and_the_stream_closes`]:
/// once armed, each write moves the clock past every token before it asks its commit.
struct Slow {
    inner: Arc<dyn Store>,
    clock: Arc<Mutex<Option<Arc<ManualClock>>>>,
}

impl Store for Slow {
    fn trail(&self, digest: &str) -> Result<Option<crate::trail::Trail>, crate::store::StoreError> {
        self.inner.trail(digest)
    }
    fn trails(
        &self,
        tenant: &Tenant,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::trail::Trail>, crate::store::StoreError> {
        self.inner.trails(tenant, after, limit)
    }
    fn host_trails(
        &self,
        host_id: &[u8; 16],
    ) -> Result<Vec<crate::trail::Trail>, crate::store::StoreError> {
        self.inner.host_trails(host_id)
    }
    fn record(
        &self,
        digest: &str,
        seq: u64,
    ) -> Result<Option<crate::trail::KeptRecord>, crate::store::StoreError> {
        self.inner.record(digest, seq)
    }
    fn records(
        &self,
        digest: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<crate::trail::KeptRecord>, crate::store::StoreError> {
        self.inner.records(digest, from_seq, limit)
    }
    fn seals(&self, digest: &str) -> Result<Vec<crate::trail::KeptSeal>, crate::store::StoreError> {
        self.inner.seals(digest)
    }
    fn query(
        &self,
        tenant: &Tenant,
        query: &crate::store::Query,
        after: Option<&crate::store::Position>,
        limit: usize,
    ) -> Result<Vec<(crate::trail::Trail, crate::trail::KeptRecord)>, crate::store::StoreError>
    {
        self.inner.query(tenant, query, after, limit)
    }
    fn keep(
        &self,
        keep: &crate::store::Keep,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, crate::store::StoreError> {
        if let Some(clock) = self.clock.lock().unwrap().as_ref() {
            clock.jump(3600);
        }
        self.inner.keep(keep, commit)
    }
    fn quarantine(
        &self,
        entry: &crate::store::Quarantined,
        quota: Quota,
    ) -> Result<bool, crate::store::StoreError> {
        self.inner.quarantine(entry, quota)
    }
    fn quarantine_usage(&self, host_id: &[u8; 16]) -> Result<(u64, u64), crate::store::StoreError> {
        self.inner.quarantine_usage(host_id)
    }
    fn quarantined(
        &self,
        host_id: &[u8; 16],
    ) -> Result<Vec<crate::store::Quarantined>, crate::store::StoreError> {
        self.inner.quarantined(host_id)
    }
    fn expire_quarantine(
        &self,
        before: u64,
        held: &dyn Fn(&[u8; 16], &str) -> bool,
    ) -> Result<u64, crate::store::StoreError> {
        self.inner.expire_quarantine(before, held)
    }
    fn contact(&self, host_id: &[u8; 16], at: u64) -> Result<(), crate::store::StoreError> {
        self.inner.contact(host_id, at)
    }
    fn contacts(
        &self,
        after: Option<&[u8; 16]>,
        limit: usize,
    ) -> Result<Vec<([u8; 16], u64)>, crate::store::StoreError> {
        self.inner.contacts(after, limit)
    }
    fn contact_of(&self, host_id: &[u8; 16]) -> Result<Option<u64>, crate::store::StoreError> {
        self.inner.contact_of(host_id)
    }
    fn registered(
        &self,
        host_id: &[u8; 16],
        plane_id: Option<&[u8; 16]>,
    ) -> Result<Option<crate::store::Registered>, crate::store::StoreError> {
        self.inner.registered(host_id, plane_id)
    }
    fn registered_plane(
        &self,
        plane_id: &[u8; 16],
    ) -> Result<Option<crate::store::Registered>, crate::store::StoreError> {
        self.inner.registered_plane(plane_id)
    }
    fn register(
        &self,
        registered: &crate::store::Registered,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, crate::store::StoreError> {
        self.inner.register(registered, commit)
    }
}

/// Bound: a record written for another Audit Plane is refused, and a batch is shipped only by
/// the Host or the space its trail is bound to.
#[test]
fn a_record_for_another_audit_plane_or_a_batch_from_another_shipper_is_refused() {
    let record = record_naming(AUDIT, &[]);
    let w = world("bound", AUDIT, record.clone());
    w.register();
    w.engine.name_audit_plane(SUCCESSOR.to_owned());
    w.write();
    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 0);
    assert!(
        pass.refused
            .iter()
            .all(|(_, refusal)| refusal.code == codes::iam::INFRASTRUCTURE_MISMATCH),
        "{pass:?}"
    );

    // A space's token for the Host's own trail.
    let fresh = world("shipper", AUDIT, record.clone());
    fresh.register();
    let stream = fresh
        .plane
        .stream(&actor(
            &space_subject(),
            &["audit.ship"],
            "plane/audit/*",
            u64::MAX,
        ))
        .expect("opened");
    let batch = Batch {
        audit_plane: AUDIT.to_owned(),
        trail: format!("operations:{}", permguard_host::audit::HOST),
        host_id: HOST_ID,
        plane_id: None,
        tenant: "administration".to_owned(),
        zone: None,
        records: Vec::new(),
        seals: Vec::new(),
        anchor: None,
    };
    assert_eq!(code_of(stream.accept(&batch)), codes::common::FORBIDDEN);
}

/// Verified and Fork: a seal no registered key verifies, and a batch that does not continue the
/// trail kept, are refused and kept in the quarantine as evidence; the fork shows on the Host.
#[test]
fn an_unverified_batch_and_a_fork_go_to_the_quarantine() {
    let record = record_naming(AUDIT, &[]);
    let w = world("quarantine", AUDIT, record.clone());
    // The Host registers keys of another ring: its seals verify under none.
    let stranger = world("stranger", AUDIT, record.clone());
    let expires = *w.expires_at.lock().unwrap();
    w.plane
        .register(
            &actor(&host_subject(), &["members.join"], "plane/audit/*", expires),
            &Registration {
                identifier: Identifier::parse(&host_subject()).unwrap(),
                host_id: HOST_ID,
                host_key: "host-identity".to_owned(),
                plane_id: None,
                boot_id: [2; 16],
                generation: 1,
                operations: Some((stranger.keys_document(), stranger.ring.epoch())),
            },
        )
        .expect("registered");
    w.write();
    let pass = w.pass(&record);
    assert!(
        pass.refused
            .iter()
            .any(|(_, refusal)| refusal.code == codes::common::FORGED),
        "{pass:?}"
    );
    assert!(!w.plane.store().quarantined(&HOST_ID).unwrap().is_empty());

    // A batch whose record forks the trail kept.
    let fork = world("fork", AUDIT, record.clone());
    fork.register();
    fork.write();
    fork.pass(&record);
    let page = fork
        .plane
        .trails(&auditor(), "administration", None, None)
        .unwrap();
    let kept = fork
        .plane
        .export(&auditor(), "administration", &page.trails[0].digest)
        .unwrap();
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&kept.records[0].record)
        .unwrap();
    let mut forged = permguard_host::audit::record::AuditRecord::decode(&bytes).unwrap();
    forged.principal = "system:another".to_owned();
    let stream = fork
        .plane
        .stream(&actor(
            &host_subject(),
            &["audit.ship"],
            "plane/audit/*",
            u64::MAX,
        ))
        .unwrap();
    let refused = stream.accept(&Batch {
        audit_plane: AUDIT.to_owned(),
        trail: forged.trail.clone(),
        host_id: HOST_ID,
        plane_id: None,
        tenant: "administration".to_owned(),
        zone: None,
        records: vec![forged.encode().unwrap()],
        seals: Vec::new(),
        anchor: None,
    });
    assert_eq!(code_of(refused), codes::stream::STREAM_FORKED);
    let host = fork.plane.host(&auditor(), &uuid_text(&HOST_ID)).unwrap();
    assert_eq!(host.forks.len(), 1);
    assert_eq!(host.forks[0].at_seq, forged.seq);
}

/// Registrations: each bound to the token of its call; a space only on a Host registered first;
/// under `regulated`, never a space of the Audit Plane's own Host.
#[test]
fn a_registration_is_its_callers_own_and_a_space_follows_its_host() {
    let record = record_naming(AUDIT, &[]);
    let w = world("registrations", AUDIT, record);
    let space = Registration {
        identifier: Identifier::parse(&space_subject()).unwrap(),
        host_id: HOST_ID,
        host_key: "host-identity".to_owned(),
        plane_id: Some(w.space),
        boot_id: [2; 16],
        generation: 1,
        operations: None,
    };
    let as_space = actor(
        &space_subject(),
        &["members.join"],
        "plane/audit/*",
        u64::MAX,
    );
    assert_eq!(
        code_of(w.plane.register(&as_space, &space)),
        codes::common::FORBIDDEN,
        "the Host first"
    );
    let as_host = actor(
        &host_subject(),
        &["members.join"],
        "plane/audit/*",
        u64::MAX,
    );
    assert_eq!(
        code_of(w.plane.register(&as_host, &space)),
        codes::common::FORBIDDEN,
        "the subject registers only itself"
    );
    let expired = actor(
        &host_subject(),
        &["members.join"],
        "plane/audit/*",
        w.now() - 61,
    );
    assert_eq!(
        code_of(w.plane.register(
            &expired,
            &Registration {
                identifier: Identifier::parse(&host_subject()).unwrap(),
                plane_id: None,
                operations: Some((w.keys_document(), w.ring.epoch())),
                ..space.clone()
            }
        )),
        codes::common::UNAUTHENTICATED
    );
    let no_join = actor(&host_subject(), &["audit.ship"], "plane/audit/*", u64::MAX);
    assert_eq!(
        code_of(w.plane.register(&no_join, &space)),
        codes::common::FORBIDDEN
    );
}

#[test]
fn a_host_is_live_then_stale_then_dead() {
    let settings = Settings {
        ship_interval: 60,
        host_dead_after: 900,
        quarantine_retention: 0,
        quota: Quota { host: 0, total: 0 },
        regulated: false,
    };
    assert_eq!(liveness(&settings, 1_000, 1_180), "live");
    assert_eq!(liveness(&settings, 1_000, 1_181), "stale");
    assert_eq!(liveness(&settings, 1_000, 1_901), "dead");
}

/// A Host record of `trail` at `seq`, chained to `previous`, written for `audit_plane` under the
/// ring's key set: `facts` its facts.
fn written(
    w: &World,
    seq: u64,
    previous: Digest,
    action: &str,
    facts: &[(&str, &str)],
) -> permguard_host::audit::record::AuditRecord {
    permguard_host::audit::record::AuditRecord {
        trail: format!("operations:{}", permguard_host::audit::HOST),
        seq,
        operation_id: None,
        phase: None,
        host_id: HOST_ID,
        boot_id: [2; 16],
        plane_id: None,
        component: "host".to_owned(),
        action: action.to_owned(),
        principal: "system:host".to_owned(),
        issuer: None,
        resource: permguard_host::audit::HOST.to_owned(),
        target: None,
        outcome: "ok".to_owned(),
        facts: facts
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    permguard_host::audit::record::FactValue::Text((*value).to_owned()),
                )
            })
            .collect(),
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
        at: w.now(),
        monotonic_offset: 0,
        previous,
        audit_plane: Some(SUCCESSOR.to_owned()),
        key: Some(permguard_host::audit::record::RecordKey {
            purpose: HOST_OPERATIONS.to_owned(),
            epoch: w.ring.epoch(),
        }),
    }
}

/// A batch of the Host's own trail starting with a handover from `from`, its records and the
/// seal over them chained to `checkpoint`.
fn handed_over(w: &World, from: &str, checkpoint: &Digest, handover: bool) -> Batch {
    use permguard_host::audit::checkpoint::{Checkpoint, CheckpointSigner as _};
    let checkpoint_text = checkpoint.to_string();
    let first = if handover {
        written(
            w,
            5,
            Digest::compute(b"the record 4 the old Audit Plane holds"),
            crate::trail::HANDOVER_ACTION,
            &[
                (crate::trail::HANDOVER_AUDIT_PLANE, from),
                (crate::trail::HANDOVER_CHECKPOINT, &checkpoint_text),
            ],
        )
    } else {
        written(
            w,
            5,
            Digest::compute(b"the record 4 the old Audit Plane holds"),
            "server.start",
            &[],
        )
    };
    let first_bytes = first.encode().unwrap();
    let second = written(
        w,
        6,
        permguard_host::audit::record::digest_of(&first_bytes),
        "server.start",
        &[],
    );
    let second_bytes = second.encode().unwrap();
    let mut sealed = Checkpoint {
        trail: second.trail.clone(),
        period: "2027-01-15".to_owned(),
        first_seq: 5,
        last_seq: 6,
        head_digest: permguard_host::audit::record::digest_of(&second_bytes),
        previous_checkpoint: checkpoint.clone(),
        host_id: HOST_ID,
        key_set_epoch: 0,
        created_at: w.now(),
    };
    let seal = w.ring.seal(&mut sealed).expect("sealed");
    Batch {
        audit_plane: SUCCESSOR.to_owned(),
        trail: second.trail,
        host_id: HOST_ID,
        plane_id: None,
        tenant: "administration".to_owned(),
        zone: None,
        records: vec![first_bytes, second_bytes],
        seals: vec![seal],
        anchor: None,
    }
}

/// Changing the Audit Plane: a trail at the new Audit Plane that starts with a handover from one
/// before it is complete, its first seal chained to the checkpoint the old one acknowledged; one
/// that starts with neither its first record nor a handover is a gap, and a handover from an Audit
/// Plane the record does not list is refused.
#[test]
fn sec_047_a_trail_starts_at_the_new_audit_plane_with_its_handover() {
    let record = record_naming(SUCCESSOR, &[AUDIT]);
    let checkpoint = Digest::compute(b"the last checkpoint the old Audit Plane acknowledged");
    let ship = || actor(&host_subject(), &["audit.ship"], "plane/audit/*", u64::MAX);

    let w = world("handover", SUCCESSOR, record.clone());
    w.register();
    let stream = w.plane.stream(&ship()).expect("opened");
    let ack = stream
        .accept(&handed_over(&w, AUDIT, &checkpoint, true))
        .expect("kept");
    assert_eq!(ack.through, Some(6));
    let trail = &w
        .plane
        .trails(&auditor(), "administration", None, None)
        .unwrap()
        .trails[0];
    let page = w
        .plane
        .trail_records(
            &auditor(),
            "administration",
            &trail.digest,
            &RecordsArgs::default(),
        )
        .unwrap();
    let handover = page.records[0].handover.as_ref().expect("the handover");
    assert_eq!(handover.audit_plane, AUDIT);
    assert_eq!(handover.checkpoint, checkpoint.to_string());

    let gap = world("handover-gap", SUCCESSOR, record.clone());
    gap.register();
    let refused =
        gap.plane
            .stream(&ship())
            .unwrap()
            .accept(&handed_over(&gap, AUDIT, &checkpoint, false));
    assert_eq!(code_of(refused), codes::common::CONFLICT);
    let host = gap.plane.host(&auditor(), &uuid_text(&HOST_ID)).unwrap();
    assert_eq!(host.gaps.len(), 1);
    assert_eq!((host.gaps[0].from_seq, host.gaps[0].to_seq), (0, 4));

    let stranger = world("handover-stranger", SUCCESSOR, record);
    stranger.register();
    let refused = stranger.plane.stream(&ship()).unwrap().accept(&handed_over(
        &stranger,
        "permguard://localhost/global/local/audit-plane/elsewhere",
        &checkpoint,
        true,
    ));
    assert_eq!(code_of(refused), codes::iam::INFRASTRUCTURE_MISMATCH);
}

/// A batch held past its retention, with the Host's holds `holds` changed through `mutations`:
/// it keeps its bytes while a hold names it, and loses them at the first pass once released;
/// another batch past its retention loses them at once (`req1-iam-community.md` Audit Plane,
/// Hold).
fn a_hold_keeps_a_quarantined_batch_past_its_retention(
    w: &World,
    holds: &dyn permguard_host::holds::HoldStore,
    mutations: &dyn permguard_host::operations::mutation::Engine,
) {
    use permguard_host::holds::{self, Deadline, NewHold};
    use permguard_host::operations::journal::Initiator;

    let quarantined = |byte: u8| crate::store::Quarantined {
        host_id: HOST_ID,
        digest: Digest::compute(&[byte; 32]).to_string(),
        size: 32,
        arrived_at: w.now(),
        reason: crate::store::Reason::Unverified {
            trail: format!("operations:{}", permguard_host::audit::HOST),
            detail: "a seal no registered key verifies".to_owned(),
        },
        bytes: Some(vec![byte; 32]),
    };
    let (held, other) = (quarantined(1), quarantined(2));
    let quota = w.plane.settings().quota;
    assert!(w.plane.store().quarantine(&held, quota).unwrap());
    assert!(w.plane.store().quarantine(&other, quota).unwrap());
    let hold = holds::add(
        mutations,
        holds,
        Initiator::System("test".to_owned()),
        NewHold {
            resource: holds::quarantined_batch(&uuid_text(&HOST_ID), &held.digest),
            owner: "security@acme".to_owned(),
            reason: "incident 42".to_owned(),
            deadline: Deadline::Review(w.now() + 3_600),
        },
        w.now(),
    )
    .expect("held");

    w.wall.jump(31 * 86_400);
    assert_eq!(w.plane.expire_quarantine(holds).unwrap(), 1, "the other");
    assert_eq!(
        w.plane.store().quarantine_usage(&HOST_ID).unwrap(),
        (32, 32),
        "the batch held keeps its bytes past its retention, its review due or not"
    );
    assert_eq!(w.plane.expire_quarantine(holds).unwrap(), 0);

    holds::release(
        mutations,
        holds,
        Initiator::System("test".to_owned()),
        &hold.id,
    )
    .expect("released");
    assert_eq!(w.plane.expire_quarantine(holds).unwrap(), 1, "released");
    assert_eq!(w.plane.store().quarantine_usage(&HOST_ID).unwrap(), (0, 0));
    let kept = w.plane.store().quarantined(&HOST_ID).unwrap();
    assert_eq!(kept.len(), 2, "each batch's digest, size and arrival stay");
}

#[test]
fn a_hold_keeps_a_quarantined_batch_past_its_retention_on_a_volume() {
    use permguard_host::holds::files::{FileHolds, VolumeTrail};

    let w = world("hold", AUDIT, record_naming(AUDIT, &[]));
    // The holds as a running Host hands them: read against the security trail that recorded them.
    let holds = permguard_host::holds::trail::TrailChecked::new(
        Arc::new(FileHolds::open(&w.volume).expect("the holds")),
        Arc::new(VolumeTrail::open(&w.volume).expect("the trail")),
    );
    let mutations =
        permguard_host::operations::mutation::Mutations::open_offline(&w.volume, "test")
            .expect("the transaction");
    a_hold_keeps_a_quarantined_batch_past_its_retention(&w, &holds, &mutations);
}

#[test]
fn a_hold_keeps_a_quarantined_batch_past_its_retention_on_postgresql() {
    let Some(server) = permguard_postgres::testing::server("a_hold_keeps_a_quarantined_batch")
    else {
        return;
    };
    let scratch = permguard_postgres::testing::scratch(&server);
    let database = (*scratch.database).clone();
    let store = Arc::new(crate::store::postgres::PostgresStore::new(
        database.clone(),
        permguard_host::spaces::PlaneId::from_bytes([0xa9; 16]),
    ));
    let w = world_with("hold-postgresql", AUDIT, record_naming(AUDIT, &[]), |_| {
        store as Arc<dyn Store>
    });
    let holds = permguard_postgres::holds::PostgresHolds::new(database.clone());
    let mutations = permguard_postgres::testing::engine(database);
    a_hold_keeps_a_quarantined_batch_past_its_retention(&w, &holds, &mutations);
}

/// A hold names a quarantined batch by its Host's id and its digest, as `permguard audit hosts`
/// prints them, and keeps no other batch.
#[test]
fn a_hold_names_a_quarantined_batch_by_its_hosts_id_and_its_digest() {
    use permguard_host::holds::{Deadline, Hold, NewHold, quarantined_batch, validate};

    let host_id = uuid_text(&[0xab; 16]);
    let digest = Digest::compute(b"a batch").to_string();
    let resource = quarantined_batch(&host_id, &digest);
    assert_eq!(
        resource,
        format!("plane/audit/quarantine/{host_id}/{digest}")
    );
    let new = |resource: &str| NewHold {
        resource: resource.to_owned(),
        owner: "security@acme".to_owned(),
        reason: "incident 42".to_owned(),
        deadline: Deadline::Expires(2_000),
    };
    validate(&new(&resource), 1_000).expect("a batch by its Host's id and its digest");
    for refused in [
        format!("plane/audit/quarantine/{host_id}/{}", digest.to_uppercase()),
        format!("plane/audit/quarantine/{}/{digest}", host_id.to_uppercase()),
        format!("plane/audit/quarantine/{host_id}"),
        format!("plane/audit/quarantine/{host_id}/{digest}/more"),
        format!("plane/audit/quarantine/billing/{digest}"),
        "plane/audit".to_owned(),
    ] {
        validate(&new(&refused), 1_000).expect_err(&refused);
    }
    let hold = Hold {
        id: "01a2b3c4-0000-7000-8000-000000000001".to_owned(),
        resource,
        owner: "security@acme".to_owned(),
        reason: "incident 42".to_owned(),
        created_at: 1_000,
        expires_at: Some(2_000),
        review_at: None,
        operation: None,
    };
    assert!(hold.keeps_batch(&host_id, &digest, 1_999));
    assert!(!hold.keeps_batch(&host_id, &digest, 2_000), "expired");
    assert!(!hold.keeps_batch(&host_id, &Digest::compute(b"another").to_string(), 1_999));
    assert!(!hold.keeps_batch(&uuid_text(&[3; 16]), &digest, 1_999));
    assert!(!hold.keeps("z1", "l1", 1_999), "never a ledger");
}

/// SEC-019, SEC-002 and SEC-007 at the Audit Plane (Key registration; Audit Plane, 2. keys): a
/// space registers only on a Host enrolled there with its own credential; the Host registers its
/// `host.operations` key with its own space, which every seal is verified with; what the Audit
/// Plane keeps is fed only from a registration WP-21's registrar verified (D-WP22-2): one signed
/// for another key than the call proves is refused, the same one again is answered as held, and
/// another boot beside a live `audit.ship` stream of the space is a clone.
#[test]
fn sec_019_a_space_registers_at_the_audit_plane_only_on_a_host_enrolled_with_its_own_credential() {
    use permguard_host::membership::registration::host::{RegisteringKey, RingKey};
    use permguard_host::membership::registration::record::{Enrollment, Generation};
    use permguard_host::membership::registration::testing::{TestHost, TestSpace, body, signed};
    use permguard_host::spaces::PlaneId;

    let world = world("sec-019-register", AUDIT, record_naming(AUDIT, &[]));
    let host = TestHost::of(
        scratch("sec-019-host"),
        "permguard://localhost/global/local",
    );
    let now = world.now();
    let expires = now + 600;
    let host_identifier = host.host_identifier();
    let host_actor = actor(
        &host_identifier.to_string(),
        &["hosts.enroll", "members.join", "audit.ship"],
        "plane/audit/*",
        expires,
    );
    let (attesting, key) = host.attest("host", &host_identifier.to_string());
    let host_space = TestSpace {
        identifier: host_identifier.clone(),
        plane_id: PlaneId::HOST,
        attesting,
        key,
    };
    let data_uri = "permguard://localhost/global/local/data-plane/billing-dp-01";
    let (attesting, key) = host.attest("data-plane", data_uri);
    let data = TestSpace {
        identifier: Identifier::parse(data_uri).unwrap(),
        plane_id: PlaneId::from_bytes([2; 16]),
        attesting,
        key,
    };
    let data_actor = actor(
        data_uri,
        &["members.join", "audit.ship"],
        "plane/audit/*",
        expires,
    );
    let operations = RingKey(Arc::clone(&host.operations));
    let attest = RingKey(Arc::clone(&host.data));
    let make = |space: &TestSpace,
                caller: &Actor,
                keys: &[&dyn RegisteringKey],
                previous,
                boot: Option<[u8; 16]>,
                generation: u64| {
        let challenge = world.plane.challenge(caller).expect("a challenge");
        let (mut made, signers) = body(
            &host,
            space,
            keys,
            Generation::Claim(generation),
            previous,
            challenge,
        );
        made.issued_at = now;
        made.expires_at = now + 3600;
        if let Some(boot) = boot {
            made.boot_id = boot;
        }
        signed(&host, space, made, &signers)
    };

    let early = make(&data, &data_actor, &[&attest], None, None, 1);
    let refused = world
        .plane
        .register_keys(&data_actor, &data.key, early.bytes())
        .expect_err("a space of a Host not enrolled is refused");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);

    let challenge = world.plane.challenge(&host_actor).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, now).expect("signed");
    let refused = world
        .plane
        .enroll(&data_actor, enrollment.bytes())
        .expect_err("a Plane's token enrolls no Host");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);
    world
        .plane
        .enroll(&host_actor, enrollment.bytes())
        .expect("the Host enrolls itself");

    let own = make(&host_space, &host_actor, &[&operations], None, None, 1);
    let digest = world
        .plane
        .register_keys(&host_actor, &host_space.key, own.bytes())
        .expect("the Host registers its own space");
    assert_eq!(digest, own.digest().to_string());
    let held = world
        .plane
        .store()
        .registered(&host.identity.host_id(), None)
        .unwrap()
        .expect("kept");
    let document = held.operations.expect("its `host.operations` keys");
    let kid = {
        use permguard_core::keys::Sign as _;
        host.operations.active_key_id().expect("its key")
    };
    assert!(
        document.contains(kid.as_str()),
        "the key it registered verifies its seals"
    );
    permguard_host::audit::checkpoint::Keys::from_document(&document).expect("reads");
    assert_eq!(
        world
            .plane
            .register_keys(&host_actor, &host_space.key, own.bytes())
            .expect("the same registration again"),
        digest,
        "answered as held"
    );

    let wrong = make(&data, &data_actor, &[&attest], None, None, 1);
    let refused = world
        .plane
        .register_keys(&data_actor, &host_space.key, wrong.bytes())
        .expect_err("a registration of another key than the call proves");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);
    let registration = make(&data, &data_actor, &[&attest], None, None, 1);
    let held = world
        .plane
        .register_keys(&data_actor, &data.key, registration.bytes())
        .expect("the space registers on its enrolled Host");
    let bound = world
        .plane
        .store()
        .registered_plane(&[2; 16])
        .unwrap()
        .expect("bound");
    assert_eq!(bound.host_id, host.identity.host_id());
    assert_eq!(bound.identifier, data_uri);

    // A live `audit.ship` stream of the space under the boot it registered with: another boot
    // beside it is a clone.
    world
        .plane
        .streams()
        .opened([2; 16], host.identity.boot_id(), expires);
    let clone = make(
        &data,
        &data_actor,
        &[&attest],
        Some(permguard_objects::digest::Digest::parse(&held).expect("a digest")),
        Some([9; 16]),
        2,
    );
    let refused = world
        .plane
        .register_keys(&data_actor, &data.key, clone.bytes())
        .expect_err("a clone");
    assert_eq!(refused.code(), codes::iam::REGISTRATION_CLONE);
}

/// SEC-003 at the Audit Plane (Revocation, Host compromised; D-WP21-6): a Host the Authority
/// Plane's revocations list, enrolled here, is revoked here once: it registers nothing more, and
/// every attestation key a registration of it proved, the Inventory Plane's keyless one included,
/// is pending a report until the Authority Plane acknowledges it. A Host of another partition, or
/// never enrolled here, changes nothing.
#[test]
fn sec_003_a_host_the_authority_plane_revoked_registers_nothing_more_and_its_keys_are_reported() {
    use permguard_host::membership::registration::host::{RegisteringKey, RingKey};
    use permguard_host::membership::registration::record::{Enrollment, Generation};
    use permguard_host::membership::registration::report::{self, KeyReport, KeyReports};
    use permguard_host::membership::registration::testing::{TestHost, TestSpace, body, signed};
    use permguard_host::spaces::PlaneId;

    let world = world("sec-003-revoked", AUDIT, record_naming(AUDIT, &[]));
    let host = TestHost::of(
        scratch("sec-003-host"),
        "permguard://localhost/global/local",
    );
    let now = world.now();
    let expires = now + 600;
    let host_identifier = host.host_identifier();
    let host_actor = actor(
        &host_identifier.to_string(),
        &["hosts.enroll", "members.join", "audit.ship"],
        "plane/audit/*",
        expires,
    );
    let (attesting, key) = host.attest("host", &host_identifier.to_string());
    let host_space = TestSpace {
        identifier: host_identifier.clone(),
        plane_id: PlaneId::HOST,
        attesting,
        key,
    };
    let inventory_uri = "permguard://localhost/global/local/inventory-plane";
    let (attesting, key) = host.attest("inventory-plane", inventory_uri);
    let inventory = TestSpace {
        identifier: Identifier::parse(inventory_uri).unwrap(),
        plane_id: PlaneId::from_bytes([4; 16]),
        attesting,
        key,
    };
    let inventory_actor = actor(
        inventory_uri,
        &["members.join", "audit.ship"],
        "plane/audit/*",
        expires,
    );
    let operations = RingKey(Arc::clone(&host.operations));
    let make = |space: &TestSpace, caller: &Actor, keys: &[&dyn RegisteringKey]| {
        let challenge = world.plane.challenge(caller).expect("a challenge");
        let (mut made, signers) = body(&host, space, keys, Generation::Claim(1), None, challenge);
        made.issued_at = now;
        made.expires_at = now + 3600;
        signed(&host, space, made, &signers)
    };
    let challenge = world.plane.challenge(&host_actor).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, now).expect("signed");
    world
        .plane
        .enroll(&host_actor, enrollment.bytes())
        .expect("the Host enrolls itself");
    let own = make(&host_space, &host_actor, &[&operations]);
    world
        .plane
        .register_keys(&host_actor, &host_space.key, own.bytes())
        .expect("the Host's own space");
    // A space that holds no key set of its own registers with none: its space is bound to the
    // Host, so its trail ships.
    let keyless = make(&inventory, &inventory_actor, &[]);
    world
        .plane
        .register_keys(&inventory_actor, &inventory.key, keyless.bytes())
        .expect("the Inventory Plane's space, keyless");
    assert!(
        world
            .plane
            .store()
            .registered_plane(&[4; 16])
            .unwrap()
            .is_some()
    );

    let initiator = Principal::of_subject(ISSUER, AUDIT).expect("the Audit Plane");
    let elsewhere = Identifier::parse(&format!(
        "permguard://acme.com/global/eu-west-1/host/{}",
        host.identity.host_id_text()
    ))
    .unwrap();
    let stranger = Identifier::parse(
        "permguard://localhost/global/local/host/0198f2aa-0000-7000-8000-0000000000ff",
    )
    .unwrap();
    assert_eq!(
        world
            .plane
            .hosts_revoked(
                &[elsewhere.clone(), stranger.clone(), host_identifier.clone()],
                &initiator
            )
            .expect("learnt"),
        1,
        "the Host enrolled here, alone"
    );
    assert_eq!(
        world
            .plane
            .hosts_revoked(&[elsewhere, stranger, host_identifier.clone()], &initiator)
            .expect("learnt again"),
        0,
        "revoked once"
    );
    let refused = world
        .plane
        .register_keys(
            &host_actor,
            &host_space.key,
            make(&host_space, &host_actor, &[&operations]).bytes(),
        )
        .expect_err("a revoked Host registers nothing");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);

    let pending = world.plane.registrar().pending_reports().expect("read");
    assert_eq!(pending.len(), 1);
    let (_, held) = &pending[0];
    assert_eq!(held.host, host_identifier.to_string());
    assert_eq!(
        held.registrations.len(),
        2,
        "every attestation key a registration proved"
    );
    report::verify(held).expect("a report the Authority Plane verifies");

    /// The Authority Plane as a test stands it: refused once, then acknowledged.
    struct Acknowledging(Mutex<Vec<String>>);
    impl KeyReports for Acknowledging {
        fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), LinkRefusal>> {
            Box::pin(async move {
                let mut seen = self.0.lock().unwrap();
                seen.push(report.host.clone());
                if seen.len() == 1 {
                    return Err(LinkRefusal {
                        code: codes::common::UNAVAILABLE,
                        reason: "unanswered".to_owned(),
                    });
                }
                Ok(())
            })
        }
    }
    let link = Acknowledging(Mutex::new(Vec::new()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let send = || runtime.block_on(report::send(world.plane.registrar(), &link, &initiator));
    assert_eq!(send().expect("sent"), 0, "unanswered: still pending");
    assert_eq!(send().expect("sent"), 1, "acknowledged");
    assert_eq!(send().expect("sent"), 0, "nothing pending");
    let registry = world.plane.registrar().registry().expect("read");
    let enrolled = &registry.hosts[&host.identity.host_id_text()];
    assert!(enrolled.revoked_at.is_some() && enrolled.reported);
}
