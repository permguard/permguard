// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used, clippy::unwrap_used)]

//! The Audit Plane against a real Host: its audit engine writes and seals trails under its
//! `host.operations` ring, and its shipper (`permguard_host::audit::ship`) ships them through the
//! contract's bytes to the Audit Plane, which judges every batch against the token of its call.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector, TenantClaim,
    TokenGrant,
};
use permguard_core::codes;
use permguard_core::identifier::{HostId, LedgerId, PermguardId, Tenant, TenantType, Uuid, ZoneId};
use permguard_core::platform::{PlatformRecord, Predecessor, SharedPlane};
use permguard_core::{AuditEvent, BoxFuture, Refusal, Subject};
use permguard_host::audit::ship::{
    Ack, AuditPlane as Link, Batch, Destination, Heartbeat, HeartbeatAck, ShippedStore, Shipper,
    Shipping, TrailHead, VolumeShipped,
};
use permguard_host::audit::{ActionSchema, Class, Engine, Stamp};
use permguard_host::authz::Authorization;
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host::platform::HeldPlatform;
use permguard_host::restore::reconcile::Found;
use permguard_host::session::Refusal as LinkRefusal;
use permguard_host::time::{ManualClock, ManualMonotonic, TimeGuard};
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;
use permguard_objects::digest::Digest;

use permguard_host::membership::registration::host::{RegisteringKey, RingKey};
use permguard_host::membership::registration::keys::CredentialKey;
use permguard_host::membership::registration::record::Generation;
use permguard_host::membership::registration::registrar::space_key;
use permguard_host::membership::registration::revocations::Revoked;
use permguard_host::membership::registration::testing::{
    TestHost, TestSpace, body as registration_body, signed,
};

use crate::Standing;
use crate::plane::{AuditPlane, Settings, liveness};
use crate::reads::{QueryArgs, RecordsArgs};
use crate::store::files::FileStore;
use crate::store::{Quota, Reach, Session, Store};

const START: i64 = 1_800_000_000;
const ZONE: &str = "plane/control/tenant/platform/profile/native/zone/z1";
const AUDIT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/default";

/// `text`, an Audit Plane's identifier, as a message carries it.
fn audit_id(text: &str) -> permguard_core::identifier::PermguardId {
    permguard_core::identifier::PermguardId::parse(text).expect("an Audit Plane's identifier")
}
const SUCCESSOR: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
const ISSUER: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";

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
    // A security mutation of the space, numbered by its `security_seq`, as `restore reconcile`
    // replays it.
    ActionSchema {
        action: "zone.fenced",
        class: Class::Security,
        root: permguard_host::audit::CONTROL,
        facts: &[
            ("plane_id", permguard_host::audit::FactType::Text(36)),
            ("security_epoch", permguard_host::audit::FactType::Uint),
            ("security_number", permguard_host::audit::FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
];

fn identifier(path: &str) -> PermguardId {
    PermguardId::parse(&format!(
        "permguard://cluster.local/global/local-region/platform/{path}"
    ))
    .expect("parses")
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let path = scratch_path(tag);
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// Where `scratch(tag)` is, left as it is.
fn scratch_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "permguard-audit-plane-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ))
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
        permguard_core::platform::development_infrastructure(),
        base.authority().clone(),
        SharedPlane {
            identifier: PermguardId::parse(audit).expect("parses"),
            peer: "https://localhost:5445".to_owned(),
            url: "https://localhost:9443".to_owned(),
            history: history
                .iter()
                .map(|former| Predecessor {
                    identifier: PermguardId::parse(former).expect("parses"),
                    url: "https://localhost:9443".to_owned(),
                })
                .collect(),
        },
        base.inventory().clone(),
    )
    .expect("sealed")
}

/// mario, an administrator: a person of type `administration` in the pool `default` of `platform`.
const MARIO: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario";
/// lucia, a person of type `application` in the pool `default` of `platform`.
const LUCIA: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/lucia";

/// The `permguard_tenant` the Authority Plane issues `subject`, as step 7 requires it: the tenant
/// of a pool object's `sub` and its record's type, here each person's; none for a Host or a Plane.
fn claim_of(subject: &str) -> Option<TenantClaim> {
    let identifier = PermguardId::parse(subject).expect("parses");
    TenantClaim::required_for(&identifier)
        .expect("a caller")
        .map(|id| TenantClaim {
            id,
            r#type: match subject {
                MARIO => TenantType::Administration,
                LUCIA => TenantType::Application,
                other => panic!("no record gives `{other}` a type"),
            },
        })
}

/// A token's call: `subject` holding `operations` on `selector`, expiring at `expires_at`.
fn actor(subject: &str, operations: &[&str], selector: &str, expires_at: u64) -> Actor {
    actor_at(subject, operations, selector, expires_at, 0)
}

/// The same, the token at `list_index` of its status list.
fn actor_at(
    subject: &str,
    operations: &[&str],
    selector: &str,
    expires_at: u64,
    list_index: u64,
) -> Actor {
    let principal = Principal::of_subject(ISSUER, subject).expect("a principal");
    let tenant = claim_of(subject);
    Actor::Authenticated(ActorContext::of_token(
        principal,
        TokenGrant {
            details: vec![AuthorizationDetail {
                selector: Selector::parse(selector).expect("a selector"),
                actions: operations.iter().map(|op| (*op).to_owned()).collect(),
            }],
            tenant,
            audience: AUDIT.to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            expires_at,
            degraded: false,
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index,
        },
    ))
}

fn space_subject() -> String {
    "permguard://cluster.local/global/local-region/platform/control-plane/billing".to_owned()
}

/// An administrator reading every tenant's records and the Hosts.
fn auditor() -> Actor {
    actor(MARIO, &["audit.read"], "plane/audit/*", u64::MAX)
}

/// What the Audit Plane acts as when it learns the revocations.
fn initiator() -> Principal {
    Principal::of_subject(ISSUER, AUDIT).expect("the Audit Plane")
}

/// The settings of a test's Audit Plane.
fn settings() -> Settings {
    Settings {
        ship_interval: 60,
        host_dead_after: 900,
        quarantine_retention: 30 * 86_400,
        quota: Quota {
            host: 1 << 30,
            total: 20 << 30,
        },
        regulated: false,
        revocation_max_staleness: 300,
    }
}

/// A Host and the Audit Plane it ships to, both on volumes of their own: the Host with its real
/// identity, its `host.operations` ring and a credential for itself and its space.
struct World {
    volume: Volume,
    wall: Arc<ManualClock>,
    time: Arc<TimeGuard>,
    engine: Arc<Engine>,
    ring: Arc<Ring>,
    shipping: Shipping,
    /// The Host as it enrolls and registers: its identity, and its credentials.
    host: TestHost,
    host_id: HostId,
    /// The Host's own space, `…/host/<host_id>`, as it registers and ships.
    own: TestSpace,
    /// The space `control-plane/billing`, as it registers and ships.
    billing: TestSpace,
    space: [u8; 16],
    platform: Arc<HeldPlatform>,
    plane: Arc<AuditPlane>,
    /// The engine of the Audit Plane's coordinator: the backup barrier its writes hold with.
    barrier: Arc<permguard_host::operations::mutation::Mutations>,
    /// The token's expiry every call of the link carries.
    expires_at: Mutex<u64>,
}

thread_local! {
    /// The database every world of a test run on `postgresql-s3` keeps its Audit Plane's store in,
    /// and the plane ids taken so far, each world its own space; none on a volume.
    static ON_POSTGRESQL: std::cell::RefCell<Option<(permguard_postgres::Database, u8)>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs the test `body` with the store of every world it makes on PostgreSQL, a schema of its own
/// (SEC-042: every security test on a volume and on `postgresql-s3` alike); nothing, with a line
/// saying so, when the run names no server.
fn on_postgresql(test: &str, body: fn()) {
    let Some(server) = permguard_host_postgres::testing::server(test) else {
        return;
    };
    let scratch =
        permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
    ON_POSTGRESQL.with(|held| *held.borrow_mut() = Some(((*scratch.database).clone(), 0)));
    body();
    ON_POSTGRESQL.with(|held| *held.borrow_mut() = None);
}

/// The store of a world's Audit Plane: on its volume at `data`, or in the database of
/// [`on_postgresql`] under a space of its own.
fn store_at(data: permguard_host_core::storage::Dir) -> Arc<dyn Store> {
    let shared = ON_POSTGRESQL.with(|held| {
        held.borrow_mut().as_mut().map(|(database, taken)| {
            *taken += 1;
            (database.clone(), *taken)
        })
    });
    match shared {
        Some((database, taken)) => Arc::new(crate::store::postgres::PostgresStore::new(
            database,
            permguard_host_core::ids::PlaneId::from_bytes([taken; 16]),
        )),
        None => Arc::new(
            FileStore::open(
                data,
                permguard_host_core::storage::journal::Options::default(),
            )
            .expect("the store opens"),
        ),
    }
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
    world_of(tag, own, record, Options::default(), wrap)
}

/// What a world's Audit Plane is composed with beyond its store.
struct Options {
    settings: Settings,
    authorization: Authorization,
    /// Where its coordinator's records go: what a test that acts inside a registration's commit
    /// hooks.
    projection: Arc<dyn permguard_host::operations::mutation::Projection>,
    /// Whether it runs on the Host's own volume, as a composition runs it: its store in its space
    /// and its coordinator's changes in the Host's mutation transaction.
    on_the_host: bool,
    /// Whether it runs on the Host that registers at it, the same `host_id`, rather than another.
    on_the_registrants_host: bool,
    /// The recovery principals it admits for a restored Authority Plane's export (D-892).
    recovery: Vec<permguard_core::planes::settings::RecoveryPrincipal>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            settings: settings(),
            authorization: Authorization::closed(),
            projection: Arc::new(permguard_host::membership::registration::testing::Discarding),
            on_the_host: false,
            on_the_registrants_host: false,
            recovery: Vec::new(),
        }
    }
}

fn world_of(
    tag: &str,
    own: &str,
    record: PlatformRecord,
    options: Options,
    wrap: impl FnOnce(Arc<dyn Store>) -> Arc<dyn Store>,
) -> World {
    let root = scratch(tag);
    let host = TestHost::of(
        root.join("registrant"),
        "permguard://cluster.local/global/local-region",
    );
    let host_id = host.identity.host_id();
    let volume = Volume::claim(&root.join("host"), AssuranceProfile::Development).expect("claimed");
    let billing_identifier = identifier("control-plane/billing");
    let opened = permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(&volume),
        std::slice::from_ref(&billing_identifier),
        1_800_000_000_000,
    )
    .expect("the registry");
    let space = *opened
        .spaces
        .of(&billing_identifier)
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
                host_id,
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
        host_id,
    );
    let platform = Arc::new(HeldPlatform::in_memory(identifier("platform-plane")));
    platform.offer(record);
    let coordinating = permguard_host_core::ids::PlaneId::from_bytes([0xa0; 16]);
    let (data, (registrar, barrier)) = if options.on_the_host {
        (
            root.join("host")
                .join(permguard_host::spaces::DIRECTORY)
                .join(coordinating.to_string())
                .join(permguard_host::spaces::DATA),
            permguard_host::membership::registration::testing::coordinator_in(
                &volume,
                coordinating,
                options.projection,
            ),
        )
    } else {
        (
            root.join("audit-plane"),
            permguard_host::membership::registration::testing::coordinator_with(
                &root.join("coordinator"),
                coordinating,
                options.projection,
            ),
        )
    };
    let data = permguard_host_core::storage::Dir::create_root(&data).expect("dir");
    let store = store_at(data);
    let plane = Arc::new(
        AuditPlane::new(
            PermguardId::parse(own).expect("parses"),
            Some(if options.on_the_registrants_host {
                host_id
            } else {
                HostId::from_bytes([7; 16])
            }),
            wrap(store),
            Arc::clone(&platform),
            Arc::new(options.authorization),
            Arc::clone(&time),
            options.settings,
            registrar,
        )
        .recovering_for(options.recovery),
    );
    let host_identifier = host.host_identifier();
    let (credential, key) = host.issue("host", &host_identifier.to_string());
    let own_space = TestSpace {
        identifier: host_identifier,
        plane_id: permguard_host_core::ids::PlaneId::HOST,
        credential,
        key,
    };
    let (credential, key) = host.issue("billing", &space_subject());
    let billing = TestSpace {
        identifier: billing_identifier,
        plane_id: permguard_host_core::ids::PlaneId::from_bytes(space),
        credential,
        key,
    };
    let w = World {
        volume,
        wall,
        time,
        engine,
        ring,
        shipping,
        host,
        host_id,
        own: own_space,
        billing,
        space,
        platform,
        plane,
        barrier,
        expires_at: Mutex::new(START as u64 + 600),
    };
    // The Authority Plane's revocations read once: the Audit Plane is not degraded.
    w.plane
        .learn(&Revoked::default(), &initiator())
        .expect("learnt");
    w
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

    /// The Host's own identifier, `…/host/<host_id>`.
    fn host_subject(&self) -> String {
        format!(
            "permguard://cluster.local/global/local-region/platform/host/{}",
            self.host_id.hyphenated()
        )
    }

    /// The call of `subject` holding `operations`, its token expiring when the link's does.
    fn call(&self, subject: &str, operations: &[&str]) -> Actor {
        actor(
            subject,
            operations,
            "plane/audit/*",
            *self.expires_at.lock().unwrap(),
        )
    }

    /// The Host enrolled here with its own token: what every registration of it follows.
    fn enroll(&self) {
        self.enroll_at(&self.plane);
    }

    /// The Host enrolled at `plane` with its own token.
    fn enroll_at(&self, plane: &AuditPlane) {
        let host = self.call(&self.host_subject(), &["hosts.enroll"]);
        let challenge = plane.challenge(&host).expect("a challenge");
        let enrollment = permguard_host::membership::registration::record::Enrollment::sign(
            &self.host.identity,
            &challenge,
            self.now(),
        )
        .expect("signed");
        plane
            .enroll(&host, enrollment.bytes())
            .expect("the Host enrolls");
    }

    /// `space`'s registration of `keys`, after `previous`, under `generation`, its challenge
    /// asked with its own token: the bytes, signed by the Host's identity, its credential and
    /// each key.
    fn registration(
        &self,
        space: &TestSpace,
        keys: &[&dyn RegisteringKey],
        previous: Option<Digest>,
        generation: u64,
    ) -> permguard_host::membership::registration::record::Registration {
        self.registration_at(&self.plane, space, keys, previous, generation)
    }

    /// [`World::registration`] at `plane`.
    fn registration_at(
        &self,
        plane: &AuditPlane,
        space: &TestSpace,
        keys: &[&dyn RegisteringKey],
        previous: Option<Digest>,
        generation: u64,
    ) -> permguard_host::membership::registration::record::Registration {
        let caller = self.call(&space.identifier.to_string(), &["members.join"]);
        let challenge = plane.challenge(&caller).expect("a challenge");
        let (mut made, signers) = registration_body(
            &self.host,
            space,
            keys,
            Generation::Claim(generation),
            previous,
            challenge,
        );
        made.issued_at = self.now();
        made.expires_at = self.now() + 3600;
        signed(&self.host, space, made, &signers)
    }

    /// The Host enrolled, then its own space with its `host.operations` key and the space
    /// `control-plane/billing`, keyless, each registered with its own token on a call proving its
    /// own credential.
    fn register(&self) {
        self.register_at(&self.plane);
    }

    /// [`World::register`] at `plane`.
    fn register_at(&self, plane: &AuditPlane) {
        self.enroll_at(plane);
        let operations = RingKey(
            Arc::clone(&self.ring),
            permguard_host::composition::HOST_OPERATIONS.as_str(),
        );
        let own = self.registration_at(plane, &self.own, &[&operations], None, 1);
        plane
            .register_keys(
                &self.call(&self.host_subject(), &["members.join"]),
                &self.own.key,
                own.bytes(),
            )
            .expect("the Host registers");
        let billing = self.registration_at(plane, &self.billing, &[], None, 1);
        plane
            .register_keys(
                &self.call(&space_subject(), &["members.join"]),
                &self.billing.key,
                billing.bytes(),
            )
            .expect("the space registers");
    }

    /// Who ships the trails of `shipper`: its subject and the credential key its call proves.
    fn shipper(&self, shipper: Shipper) -> (String, &CredentialKey) {
        match shipper {
            Shipper::Host => (self.host_subject(), &self.own.key),
            Shipper::Space(_) => (space_subject(), &self.billing.key),
        }
    }

    /// `batch` shipped on a stream of `shipper`'s, on a call of its own.
    fn ship_as(&self, shipper: Shipper, batch: &Batch) -> Result<Ack, Refusal> {
        let (subject, key) = self.shipper(shipper);
        let call = self.call(&subject, &["audit.ship"]);
        self.plane
            .stream(&call)
            .and_then(|stream| stream.accept(&call, key, batch))
    }

    /// `heartbeat` sent with the Host's own token, on a call proving its own credential.
    fn heartbeat_as(&self, heartbeat: &Heartbeat) -> Result<HeartbeatAck, Refusal> {
        let call = self.call(&self.host_subject(), &["audit.ship"]);
        self.plane.heartbeat(&call, &self.own.key, heartbeat)
    }

    /// A heartbeat of this Host's boot and generation 1, for `audit_plane`, stating `trails`.
    fn heartbeat_of(&self, audit_plane: &str, trails: Vec<TrailHead>) -> Heartbeat {
        Heartbeat {
            audit_plane: audit_id(audit_plane),
            host_id: self.host_id,
            boot_id: self.host.identity.boot_id(),
            generation: Generation::Claim(1),
            trails,
            audit_rollback: Vec::new(),
            stopping: false,
            restored_at: None,
        }
    }

    /// A record of the zone's trail that carries no number.
    fn unnumbered(&self) {
        self.engine
            .append(
                &AuditEvent::new("zone.created", Subject::System("catalog")).in_resource(ZONE),
                None,
            )
            .expect("a record");
    }

    fn write(&self) {
        self.unnumbered();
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
/// shipper's token, the batch read from the contract's bytes and sent on a call of its own, the
/// shipper's token and the credential key it proves.
impl Link for World {
    fn ship<'a>(
        &'a self,
        _destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, LinkRefusal>> {
        Box::pin(async move {
            let batch = Batch::decode(&batch.encode().expect("encodes")).expect("decodes");
            self.ship_as(shipper, &batch)
                .map_err(|refusal| LinkRefusal {
                    code: refusal.code(),
                    reason: refusal.to_string(),
                })
        })
    }

    fn heartbeat<'a>(
        &'a self,
        _destination: &'a Destination,
        heartbeat: &'a Heartbeat,
    ) -> BoxFuture<'a, Result<HeartbeatAck, LinkRefusal>> {
        Box::pin(async move {
            let heartbeat =
                Heartbeat::decode(&heartbeat.encode().expect("encodes")).expect("decodes");
            self.heartbeat_as(&heartbeat)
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
    let data = permguard_host_core::storage::Dir::create_root(&root).expect("dir");
    let store = FileStore::open(
        data,
        permguard_host_core::storage::journal::Options::default(),
    )
    .expect("opens");
    crate::store::suite::the_store_keeps_the_contract(&store);
    // What it kept reads back after a restart.
    let reopened = FileStore::open(
        permguard_host_core::storage::Dir::create_root(&root).expect("dir"),
        permguard_host_core::storage::journal::Options::default(),
    )
    .expect("reopens");
    assert_eq!(
        reopened
            .trails(&Tenant::Platform, Reach::Named, None, 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        reopened.contact_of(&crate::store::suite::HOST).unwrap(),
        Some(20)
    );
}

#[test]
fn the_store_on_postgresql_keeps_the_contract() {
    let Some(server) = permguard_host_postgres::testing::server("the_store_on_postgresql") else {
        return;
    };
    let scratch =
        permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
    let store = crate::store::postgres::PostgresStore::new(
        (*scratch.database).clone(),
        permguard_host_core::ids::PlaneId::from_bytes([0xa7; 16]),
    );
    crate::store::suite::the_store_keeps_the_contract(&store);
    // Another space of the same database holds none of it.
    let other = crate::store::postgres::PostgresStore::new(
        (*scratch.database).clone(),
        permguard_host_core::ids::PlaneId::from_bytes([0xa8; 16]),
    );
    assert!(
        other
            .trails(&Tenant::Platform, Reach::Filed, None, 10)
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

    // Both trails are filed under `platform`: the zone's, and the Host's own, whose resource
    // names no tenant (D-007); an administrator reads both.
    let page = w
        .plane
        .trails(&auditor(), "platform", None, None)
        .expect("read");
    assert_eq!(page.trails.len(), 2);
    let trail = page
        .trails
        .iter()
        .find(|trail| trail.resource == ZONE)
        .expect("the zone's trail");
    assert_eq!(
        trail.plane_id.as_deref(),
        Some(Uuid::from_bytes(w.space).to_string().as_str())
    );
    assert!(trail.last_checkpoint.is_some(), "sealed");
    let host = page
        .trails
        .iter()
        .find(|trail| trail.plane_id.is_none())
        .expect("the Host's own");
    assert_eq!(host.resource, permguard_host::audit::HOST);

    let records = w
        .plane
        .trail_records(
            &auditor(),
            "platform",
            &trail.digest,
            &RecordsArgs::default(),
        )
        .expect("read");
    assert_eq!(records.records.len(), 1);
    assert_eq!(records.records[0].tenant, "platform");
    assert_eq!(records.records[0].zone.as_deref(), Some("z1"));
    // The export verifies on its own: every seal under the keys the Host registered, chained.
    let export = w
        .plane
        .export(&auditor(), "platform", &trail.digest)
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
        code_of(
            w.plane
                .export(&auditor(), "1048293746102938", &trail.digest)
        ),
        codes::common::NOT_FOUND
    );
    assert!(
        w.plane
            .trails(&auditor(), "1048293746102938", None, None)
            .expect("read")
            .trails
            .is_empty()
    );
    // A tenant is `platform` or an Account ID: the tenants of before are refused before anything
    // is read.
    for before in [
        "administration",
        "application",
        "0198f2aa-0000-7000-8000-000000000010",
    ] {
        assert_eq!(
            code_of(w.plane.trails(&auditor(), before, None, None)),
            codes::common::INVALID_ARGUMENT,
            "{before}"
        );
    }
    // The query across the tenant's trails, and the Hosts' liveness.
    let query = w
        .plane
        .query(&auditor(), "platform", &QueryArgs::default())
        .expect("queried");
    assert_eq!(
        query
            .records
            .iter()
            .filter(|record| record.trail == trail.digest)
            .count(),
        1
    );
    assert!(
        query
            .records
            .iter()
            .any(|record| record.trail == host.digest),
        "the Host's records, to an administrator"
    );
    let hosts = w.plane.hosts(&auditor(), None, None).expect("read");
    assert_eq!(hosts.hosts.len(), 1);
    assert_eq!(hosts.hosts[0].state, "live");
    assert_eq!(hosts.hosts[0].trails.len(), 2);
}

/// SEC-022 at the Audit Plane, D-007: a principal of type `application` reads its own tenant's
/// records, never another's, and never the Hosts, which only administrators read. With
/// `audit.read` on `plane/audit/tenant/platform/*` it reads what a tenant's principal read
/// before: the zone's trail, and nothing of the Host's or a Plane's, though they are filed under
/// `platform` too. They are read with `audit.read` on `plane/audit` itself, the platform read: an
/// administrator holding only the tenant's selector reads what lucia reads, one holding
/// `plane/audit/*` both.
#[test]
fn a_tenants_principal_reads_its_own_records_only() {
    let record = record_naming(AUDIT, &[]);
    let w = world("tenant", AUDIT, record.clone());
    w.register();
    w.write();
    w.pass(&record);
    let lucia = actor(
        LUCIA,
        &["audit.read"],
        "plane/audit/tenant/platform/*",
        u64::MAX,
    );
    let own = w
        .plane
        .trails(&lucia, "platform", None, None)
        .expect("read")
        .trails;
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].resource, ZONE);
    let mario = actor(
        MARIO,
        &["audit.read"],
        "plane/audit/tenant/platform/*",
        u64::MAX,
    );
    assert_eq!(
        w.plane
            .trails(&mario, "platform", None, None)
            .expect("read")
            .trails,
        own,
        "the tenant's selector reaches the tenant's trails, whatever the type"
    );
    let every = w
        .plane
        .trails(&auditor(), "platform", None, None)
        .expect("read")
        .trails;
    assert_eq!(every.len(), 2);
    let host = every
        .iter()
        .find(|trail| trail.plane_id.is_none())
        .expect("the Host's own trail");
    // lucia holding `plane/audit/*` still reads no record without a tenant.
    let wide = actor(LUCIA, &["audit.read"], "plane/audit/*", u64::MAX);
    assert_eq!(
        w.plane
            .trails(&wide, "platform", None, None)
            .expect("read")
            .trails,
        own
    );
    assert_eq!(
        code_of(w.plane.export(&wide, "platform", &host.digest)),
        codes::common::NOT_FOUND
    );

    // The Host's trail is not found for lucia, by any read, and no page of hers names it.
    assert_eq!(
        code_of(
            w.plane
                .trail_records(&lucia, "platform", &host.digest, &RecordsArgs::default())
        ),
        codes::common::NOT_FOUND
    );
    assert_eq!(
        code_of(w.plane.export(&lucia, "platform", &host.digest)),
        codes::common::NOT_FOUND
    );
    let queried = w
        .plane
        .query(&lucia, "platform", &QueryArgs::default())
        .expect("queried")
        .records;
    assert_eq!(queried.len(), 1);
    assert!(queried.iter().all(|record| record.trail == own[0].digest));
    let as_host = w
        .plane
        .query(
            &lucia,
            "platform",
            &QueryArgs {
                host_id: Some(w.host_id.hyphenated()),
                ..QueryArgs::default()
            },
        )
        .expect("queried")
        .records;
    assert!(as_host.iter().all(|record| record.trail != host.digest));
    // A page at a time, the same: one trail, no token to more.
    let paged = w
        .plane
        .trails(&lucia, "platform", Some(1), None)
        .expect("read");
    assert_eq!(paged.trails.len(), 1);
    assert_eq!(paged.trails[0].resource, ZONE);
    assert!(paged.next_page_token.is_empty());
    // mario holding only the tenant's selector does not either; with `plane/audit/*` he reads the
    // Host's trail whole.
    assert_eq!(
        code_of(w.plane.export(&mario, "platform", &host.digest)),
        codes::common::NOT_FOUND
    );
    assert!(
        !w.plane
            .export(&auditor(), "platform", &host.digest)
            .expect("exported")
            .records
            .is_empty()
    );

    // Another tenant's, and the Hosts, are refused her.
    assert_eq!(
        code_of(w.plane.trails(&lucia, "1048293746102938", None, None)),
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
    // The Host's next registration, asked while this Audit Plane is still the active one.
    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let held = w
        .plane
        .registrar()
        .registry()
        .unwrap()
        .spaces
        .get(&permguard_host_core::ids::PlaneId::HOST.to_string())
        .map(|held| Digest::parse(&held.digest).unwrap());
    let again = w.registration(&w.own, &[&operations], held, 2);
    // The partition moves to a successor: this Audit Plane is in the history.
    let succession = record_naming(SUCCESSOR, &[AUDIT]);
    w.platform.offer(succession);
    assert_eq!(w.plane.standing(), Standing::ReadOnly);
    assert_eq!(
        w.plane
            .trails(&auditor(), "platform", None, None)
            .unwrap()
            .trails
            .len(),
        2,
        "the zone's trail and the Host's own"
    );
    let ship = actor(
        &w.host_subject(),
        &["audit.ship"],
        "plane/audit/*",
        u64::MAX,
    );
    assert_eq!(
        code_of(w.plane.stream(&ship).map(|_| ())),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
    assert_eq!(
        code_of(w.plane.register_keys(
            &w.call(&w.host_subject(), &["members.join"]),
            &w.own.key,
            again.bytes(),
        )),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );

    let other = world("not-named", SUCCESSOR, record_naming(AUDIT, &[]));
    assert_eq!(other.plane.standing(), Standing::NotNamed);
    assert_eq!(
        code_of(other.plane.trails(&auditor(), "platform", None, None)),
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
            unread: Arc::default(),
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
            .trails(&auditor(), "platform", None, None)
            .unwrap()
            .trails
            .is_empty(),
        "nothing committed past the token's expiry"
    );

    // A stream opened under a token that then expires is closed, and stays closed.
    let fresh = world("stream", AUDIT, record.clone());
    fresh.register();
    let expires = fresh.now() + 10;
    let opening = actor(
        &fresh.host_subject(),
        &["audit.ship"],
        "plane/audit/*",
        expires,
    );
    let stream = fresh.plane.stream(&opening).expect("opened");
    fresh.wall.jump(10 + 60);
    let batch = Batch {
        audit_plane: Some(audit_id(AUDIT)),
        trail: format!("operations:{}", permguard_host::audit::HOST),
        host_id: fresh.host_id,
        plane_id: None,
        tenant: "platform".to_owned(),
        zone: None,
        records: Vec::new(),
        seals: Vec::new(),
        anchor: None,
        handover: None,
    };
    // Even with a call of its own whose token stands, a stream whose own token expired is closed.
    let later = actor(
        &fresh.host_subject(),
        &["audit.ship"],
        "plane/audit/*",
        u64::MAX,
    );
    assert_eq!(
        code_of(stream.accept(&later, &fresh.own.key, &batch)),
        codes::common::UNAUTHENTICATED
    );
    assert!(stream.closed());
}

/// The store of [`sec_047_no_batch_is_kept_past_the_expiry_of_its_token_and_the_stream_closes`]:
/// once armed, each write moves the clock past every token before it asks its commit. Once
/// `unread`, what the Hosts stated and the quarantine do not read.
struct Slow {
    inner: Arc<dyn Store>,
    clock: Arc<Mutex<Option<Arc<ManualClock>>>>,
    unread: Arc<Mutex<Option<&'static str>>>,
}

impl Slow {
    fn reads(&self, what: &'static str) -> Result<(), crate::store::StoreError> {
        match *self.unread.lock().unwrap() {
            Some(unread) if unread == what => Err(crate::store::StoreError::Unavailable(format!(
                "{what} does not read"
            ))),
            _ => Ok(()),
        }
    }
}

impl Store for Slow {
    fn trail(&self, digest: &str) -> Result<Option<crate::trail::Trail>, crate::store::StoreError> {
        self.inner.trail(digest)
    }
    fn trails(
        &self,
        tenant: &Tenant,
        reach: Reach,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::trail::Trail>, crate::store::StoreError> {
        self.inner.trails(tenant, reach, after, limit)
    }
    fn host_trails(
        &self,
        host_id: &HostId,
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
        reach: Reach,
        query: &crate::store::Query,
        after: Option<&crate::store::Position>,
        limit: usize,
    ) -> Result<Vec<(crate::trail::Trail, crate::trail::KeptRecord)>, crate::store::StoreError>
    {
        self.inner.query(tenant, reach, query, after, limit)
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
    fn quarantine_usage(&self, host_id: &HostId) -> Result<(u64, u64), crate::store::StoreError> {
        self.inner.quarantine_usage(host_id)
    }
    fn quarantined(
        &self,
        host_id: &HostId,
    ) -> Result<Vec<crate::store::Quarantined>, crate::store::StoreError> {
        self.reads("quarantined")?;
        self.inner.quarantined(host_id)
    }
    fn expire_quarantine(
        &self,
        before: u64,
        held: &dyn Fn(&HostId, &str) -> bool,
    ) -> Result<u64, crate::store::StoreError> {
        self.inner.expire_quarantine(before, held)
    }
    fn contact(&self, host_id: &HostId, at: u64) -> Result<(), crate::store::StoreError> {
        self.inner.contact(host_id, at)
    }
    fn contacts(
        &self,
        after: Option<&HostId>,
        limit: usize,
    ) -> Result<Vec<(HostId, u64)>, crate::store::StoreError> {
        self.inner.contacts(after, limit)
    }
    fn contact_of(&self, host_id: &HostId) -> Result<Option<u64>, crate::store::StoreError> {
        self.inner.contact_of(host_id)
    }
    fn registered(
        &self,
        host_id: &HostId,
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
    fn open_session(
        &self,
        session: &crate::store::Session,
        now: u64,
    ) -> Result<(), crate::store::StoreError> {
        self.inner.open_session(session, now)
    }
    fn session(
        &self,
        space: &[u8; 16],
        boot_id: &[u8; 16],
    ) -> Result<Option<u64>, crate::store::StoreError> {
        self.inner.session(space, boot_id)
    }
    fn close_sessions(
        &self,
        host_id: &HostId,
        boot_id: &[u8; 16],
    ) -> Result<usize, crate::store::StoreError> {
        self.inner.close_sessions(host_id, boot_id)
    }
    fn heard(
        &self,
        stated: &crate::store::Stated,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, crate::store::StoreError> {
        self.inner.heard(stated, commit)
    }
    fn stated(
        &self,
        host_id: &HostId,
    ) -> Result<Option<crate::store::Stated>, crate::store::StoreError> {
        self.reads("stated")?;
        self.inner.stated(host_id)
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
    let as_space = actor(&space_subject(), &["audit.ship"], "plane/audit/*", u64::MAX);
    let stream = fresh.plane.stream(&as_space).expect("opened");
    let batch = Batch {
        audit_plane: Some(audit_id(AUDIT)),
        trail: format!("operations:{}", permguard_host::audit::HOST),
        host_id: fresh.host_id,
        plane_id: None,
        tenant: "platform".to_owned(),
        zone: None,
        records: Vec::new(),
        seals: Vec::new(),
        anchor: None,
        handover: None,
    };
    assert_eq!(
        code_of(stream.accept(&as_space, &fresh.billing.key, &batch)),
        codes::common::FORBIDDEN
    );
}

/// Verified and Fork: a seal no registered key verifies, and a batch that does not continue the
/// trail kept, are refused and kept in the quarantine as evidence; the fork shows on the Host.
#[test]
fn an_unverified_batch_and_a_fork_go_to_the_quarantine() {
    let record = record_naming(AUDIT, &[]);
    let w = world("quarantine", AUDIT, record.clone());
    // The Host registers keys of another ring: its seals verify under none.
    let stranger = world("stranger", AUDIT, record.clone());
    w.enroll();
    let other = RingKey(
        Arc::clone(&stranger.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let own = w.registration(&w.own, &[&other], None, 1);
    w.plane
        .register_keys(
            &w.call(&w.host_subject(), &["members.join"]),
            &w.own.key,
            own.bytes(),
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
    assert!(!w.plane.store().quarantined(&w.host_id).unwrap().is_empty());

    // A batch whose record forks the trail kept.
    let fork = world("fork", AUDIT, record.clone());
    fork.register();
    fork.write();
    fork.pass(&record);
    let page = fork
        .plane
        .trails(&auditor(), "platform", None, None)
        .unwrap();
    let own = page
        .trails
        .iter()
        .find(|trail| trail.plane_id.is_none())
        .expect("the Host's own trail");
    let kept = fork
        .plane
        .export(&auditor(), "platform", &own.digest)
        .unwrap();
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&kept.records[0].record)
        .unwrap();
    let mut forged = permguard_host::audit::record::AuditRecord::decode(&bytes).unwrap();
    forged.principal = "system:another".to_owned();
    let refused = fork.ship_as(
        Shipper::Host,
        &Batch {
            audit_plane: Some(audit_id(AUDIT)),
            trail: forged.trail.clone(),
            host_id: fork.host_id,
            plane_id: None,
            tenant: "platform".to_owned(),
            zone: None,
            records: vec![forged.encode().unwrap()],
            seals: Vec::new(),
            anchor: None,
            handover: None,
        },
    );
    assert_eq!(code_of(refused), codes::stream::STREAM_FORKED);
    let host = fork
        .plane
        .host(&auditor(), &fork.host_id.hyphenated())
        .unwrap();
    assert_eq!(host.forks.len(), 1);
    assert_eq!(host.forks[0].at_seq, forged.seq);
}

/// A gap, and `audit_rollback`: a Host that lost a day it had not shipped sends what it holds after
/// it, which is refused and kept in the quarantine as the evidence, once; nothing of it enters the
/// trail kept, the Host's other trail ships, and its heartbeat states the loss, which shows on the
/// Host.
#[test]
fn a_day_the_host_lost_goes_to_the_quarantine_as_a_gap_and_its_heartbeat_states_it() {
    let record = record_naming(AUDIT, &[]);
    let w = world("lost-day", AUDIT, record.clone());
    w.register();
    w.write();
    assert_eq!(w.pass(&record).behind, 0);
    let mut written = Vec::new();
    for _ in 0..2 {
        w.wall.jump(86_400);
        w.write();
        let own = (None, Class::Operations, "host".to_owned());
        let state = w.engine.trail_state(&own).unwrap().expect("written");
        written.push(state.previous.to_string());
    }
    w.plane
        .learn(&Revoked::default(), &initiator())
        .expect("learnt");
    *w.expires_at.lock().unwrap() = w.now() + 600;
    let own = "operations:host".to_owned();
    let trails = w.volume.root().join("host/audit/trails/operations");
    let dir = std::fs::read_dir(trails).unwrap().next().unwrap().unwrap();
    let lost = dir
        .path()
        .join(permguard_host::audit::trail::day_name(w.now() - 86_400));
    std::fs::remove_file(lost).expect("the day is lost");

    let gaps = |w: &World| -> Vec<crate::store::Reason> {
        w.plane
            .store()
            .quarantined(&w.host_id)
            .unwrap()
            .into_iter()
            .map(|quarantined| quarantined.reason)
            .collect()
    };
    let expected = [crate::store::Reason::Gap {
        trail: own.clone(),
        space: Some([0; 16]),
        from_seq: 1,
        to_seq: 1,
        to_record: Some(written[0].clone()),
        through: Some((2, written[1].clone())),
    }];
    let pass = w.pass(&record);
    assert_eq!((pass.behind, pass.stuck), (1, 1), "{pass:?}");
    assert_eq!(gaps(&w), expected);
    let again = w.pass(&record);
    assert_eq!((again.shipped, again.stuck), (0, 1), "{again:?}");
    assert_eq!(gaps(&w), expected, "the evidence arrives once");
    assert_eq!(again.rolled_back.len(), 1, "{again:?}");
    assert_eq!(again.rolled_back[0].trail, own);
    assert_eq!(again.rolled_back[0].acknowledged, Some(0));

    let head = TrailHead {
        trail: own.clone(),
        plane_id: None,
        last_seq: Some(2),
        last_record: None,
        unreadable: false,
        checkpoint: None,
    };
    w.heartbeat_as(&Heartbeat {
        audit_rollback: again.rolled_back,
        ..w.heartbeat_of(AUDIT, vec![head])
    })
    .expect("heard");
    let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
    assert_eq!(host.audit_rollback.len(), 1, "{host:?}");
    assert_eq!(host.gaps.len(), 1, "{host:?}");
    assert_eq!(host.behind.len(), 1, "{host:?}");
    let kept: Vec<(String, u64)> = host
        .trails
        .iter()
        .map(|trail| (trail.class.clone(), trail.last_seq))
        .collect();
    assert!(kept.contains(&("operations".to_owned(), 0)), "{kept:?}");
    assert!(kept.contains(&("security".to_owned(), 2)), "{kept:?}");
}

/// Registrations: each bound to the token of its call, through the registrar's own path; a space
/// only on a Host registered first, and only by itself. Under `regulated`, never a space of the
/// Audit Plane's own Host: see `under_regulated_a_space_of_the_audit_planes_own_host_is_refused`.
#[test]
fn a_registration_is_its_callers_own_and_a_space_follows_its_host() {
    let record = record_naming(AUDIT, &[]);
    let w = world("registrations", AUDIT, record);
    let space = w.registration(&w.billing, &[], None, 1);
    let as_space = actor(
        &space_subject(),
        &["members.join"],
        "plane/audit/*",
        u64::MAX,
    );
    assert_eq!(
        code_of(
            w.plane
                .register_keys(&as_space, &w.billing.key, space.bytes())
        ),
        codes::common::FORBIDDEN,
        "the Host first"
    );
    w.enroll();
    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let own = w.registration(&w.own, &[&operations], None, 1);
    let expired = actor(
        &w.host_subject(),
        &["members.join"],
        "plane/audit/*",
        w.now() - 61,
    );
    assert_eq!(
        code_of(w.plane.register_keys(&expired, &w.own.key, own.bytes())),
        codes::common::UNAUTHENTICATED
    );
    let no_join = actor(
        &w.host_subject(),
        &["audit.ship"],
        "plane/audit/*",
        u64::MAX,
    );
    assert_eq!(
        code_of(w.plane.register_keys(&no_join, &w.own.key, own.bytes())),
        codes::common::FORBIDDEN
    );
    let as_host = actor(
        &w.host_subject(),
        &["members.join"],
        "plane/audit/*",
        u64::MAX,
    );
    w.plane
        .register_keys(&as_host, &w.own.key, own.bytes())
        .expect("the Host registers itself");
    let space = w.registration(&w.billing, &[], None, 1);
    assert_eq!(
        code_of(
            w.plane
                .register_keys(&as_host, &w.billing.key, space.bytes())
        ),
        codes::common::FORBIDDEN,
        "the subject registers only itself"
    );
    w.plane
        .register_keys(&as_space, &w.billing.key, space.bytes())
        .expect("the space registers on its Host");
}

/// Witnessed means another failure domain (`req1-iam-community.md` Restore and clone): under
/// `regulated` the Audit Plane refuses the registration of a space on its own Host, whose Host
/// itself registers; another Host's space registers, and outside `regulated` its own Host's too.
#[test]
fn under_regulated_a_space_of_the_audit_planes_own_host_is_refused() {
    let as_space = actor(
        &space_subject(),
        &["members.join"],
        "plane/audit/*",
        u64::MAX,
    );
    for (tag, on_the_registrants_host, regulated, refused) in [
        ("regulated-own-host", true, true, true),
        ("regulated-other-host", false, true, false),
        ("development-own-host", true, false, false),
    ] {
        let w = world_of(
            tag,
            AUDIT,
            record_naming(AUDIT, &[]),
            Options {
                settings: Settings {
                    regulated,
                    ..settings()
                },
                on_the_registrants_host,
                ..Options::default()
            },
            |store| store,
        );
        w.enroll();
        let operations = RingKey(
            Arc::clone(&w.ring),
            permguard_host::composition::HOST_OPERATIONS.as_str(),
        );
        let own = w.registration(&w.own, &[&operations], None, 1);
        let as_host = actor(
            &w.host_subject(),
            &["members.join"],
            "plane/audit/*",
            u64::MAX,
        );
        w.plane
            .register_keys(&as_host, &w.own.key, own.bytes())
            .expect("the Host registers itself, on its own Host or another");
        let space = w.registration(&w.billing, &[], None, 1);
        let answer = w
            .plane
            .register_keys(&as_space, &w.billing.key, space.bytes());
        if refused {
            let refusal = answer.expect_err("a space of the Audit Plane's own Host");
            assert_eq!(refusal.code(), codes::common::FORBIDDEN, "{tag}");
            assert!(
                format!("{refusal:?}").contains("own Host"),
                "{tag}: {refusal:?}"
            );
        } else {
            answer.expect(tag);
        }
    }
}

#[test]
fn a_host_is_live_then_stale_then_dead() {
    let settings = Settings {
        ship_interval: 60,
        host_dead_after: 900,
        quarantine_retention: 0,
        quota: Quota { host: 0, total: 0 },
        regulated: false,
        revocation_max_staleness: 300,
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
        host_id: w.host_id,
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
        host_id: w.host_id,
        key_set_epoch: 0,
        created_at: w.now(),
    };
    let seal = w.ring.seal(&mut sealed).expect("sealed");
    Batch {
        audit_plane: Some(audit_id(SUCCESSOR)),
        trail: second.trail,
        host_id: w.host_id,
        plane_id: None,
        tenant: "platform".to_owned(),
        zone: None,
        records: vec![first_bytes, second_bytes],
        seals: vec![seal],
        anchor: None,
        handover: None,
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
    let w = world("handover", SUCCESSOR, record.clone());
    w.register();
    let ack = w
        .ship_as(Shipper::Host, &handed_over(&w, AUDIT, &checkpoint, true))
        .expect("kept");
    assert_eq!(ack.through, Some(6));
    let trail = &w
        .plane
        .trails(&auditor(), "platform", None, None)
        .unwrap()
        .trails[0];
    let page = w
        .plane
        .trail_records(
            &auditor(),
            "platform",
            &trail.digest,
            &RecordsArgs::default(),
        )
        .unwrap();
    let handover = page.records[0].handover.as_ref().expect("the handover");
    assert_eq!(handover.audit_plane, AUDIT);
    assert_eq!(handover.checkpoint, checkpoint.to_string());

    let gap = world("handover-gap", SUCCESSOR, record.clone());
    gap.register();
    let refused = gap.ship_as(Shipper::Host, &handed_over(&gap, AUDIT, &checkpoint, false));
    assert_eq!(code_of(refused), codes::common::CONFLICT);
    let host = gap
        .plane
        .host(&auditor(), &gap.host_id.hyphenated())
        .unwrap();
    assert_eq!(host.gaps.len(), 1);
    assert_eq!((host.gaps[0].from_seq, host.gaps[0].to_seq), (0, 4));

    let stranger = world("handover-stranger", SUCCESSOR, record);
    stranger.register();
    let refused = stranger.ship_as(
        Shipper::Host,
        &handed_over(
            &stranger,
            "permguard://cluster.local/global/local-region/platform/audit-plane/elsewhere",
            &checkpoint,
            true,
        ),
    );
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
        host_id: w.host_id,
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
            resource: holds::quarantined_batch(w.host_id, &held.digest),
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
        w.plane.store().quarantine_usage(&w.host_id).unwrap(),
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
    assert_eq!(
        w.plane.store().quarantine_usage(&w.host_id).unwrap(),
        (0, 0)
    );
    let kept = w.plane.store().quarantined(&w.host_id).unwrap();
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
    let Some(server) = permguard_host_postgres::testing::server("a_hold_keeps_a_quarantined_batch")
    else {
        return;
    };
    let scratch =
        permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
    let database = (*scratch.database).clone();
    let store = Arc::new(crate::store::postgres::PostgresStore::new(
        database.clone(),
        permguard_host_core::ids::PlaneId::from_bytes([0xa9; 16]),
    ));
    let w = world_with("hold-postgresql", AUDIT, record_naming(AUDIT, &[]), |_| {
        store as Arc<dyn Store>
    });
    let holds = permguard_host_postgres::holds::PostgresHolds::new(database.clone());
    let mutations = permguard_host_postgres::testing::engine(database);
    a_hold_keeps_a_quarantined_batch_past_its_retention(&w, &holds, &mutations);
}

/// A hold names a quarantined batch by its Host's id and its digest, as `permguard audit hosts`
/// prints them, and keeps no other batch.
#[test]
fn a_hold_names_a_quarantined_batch_by_its_hosts_id_and_its_digest() {
    use permguard_host::holds::{Deadline, Hold, NewHold, quarantined_batch, validate};

    let host = HostId::from_bytes([0xab; 16]);
    let host_id = host.hyphenated();
    let digest = Digest::compute(b"a batch").to_string();
    let resource = quarantined_batch(host, &digest);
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
    assert!(hold.keeps_batch(host, &digest, 1_999));
    assert!(!hold.keeps_batch(host, &digest, 2_000), "expired");
    assert!(!hold.keeps_batch(host, &Digest::compute(b"another").to_string(), 1_999));
    assert!(!hold.keeps_batch(HostId::from_bytes([3; 16]), &digest, 1_999));
    assert!(
        !hold.keeps(
            ZoneId::from_bytes([1; 16]),
            LedgerId::from_bytes([2; 16]),
            1_999
        ),
        "never a ledger"
    );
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
    use permguard_host_core::ids::PlaneId;

    let world = world("sec-019-register", AUDIT, record_naming(AUDIT, &[]));
    let host = TestHost::of(
        scratch("sec-019-host"),
        "permguard://cluster.local/global/local-region",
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
    let (credential, key) = host.issue("host", &host_identifier.to_string());
    let host_space = TestSpace {
        identifier: host_identifier.clone(),
        plane_id: PlaneId::HOST,
        credential,
        key,
    };
    let data_uri =
        "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01";
    let (credential, key) = host.issue("data-plane", data_uri);
    let data = TestSpace {
        identifier: PermguardId::parse(data_uri).unwrap(),
        plane_id: PlaneId::from_bytes([2; 16]),
        credential,
        key,
    };
    let data_actor = actor(
        data_uri,
        &["members.join", "audit.ship"],
        "plane/audit/*",
        expires,
    );
    let operations = RingKey(
        Arc::clone(&host.operations),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let attest = RingKey(
        Arc::clone(&host.data),
        permguard_host::composition::DATA_ATTEST.as_str(),
    );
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
        .expect("the Host registers its own space")
        .digest;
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
            .expect("the same registration again")
            .digest,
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
        .expect("the space registers on its enrolled Host")
        .digest;
    let bound = world
        .plane
        .store()
        .registered_plane(&[2; 16])
        .unwrap()
        .expect("bound");
    assert_eq!(bound.host_id, host.identity.host_id());
    assert_eq!(bound.identifier.as_str(), data_uri);

    // A live `audit.ship` stream of the space under the boot it registered with: another boot
    // beside it is a clone.
    world
        .plane
        .store()
        .open_session(
            &crate::store::Session {
                host_id: host.identity.host_id(),
                space: [2; 16],
                boot_id: host.identity.boot_id(),
                expires_at: expires,
            },
            world.now(),
        )
        .unwrap();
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
/// every credential key a registration of it proved, the Inventory Plane's keyless one included,
/// is pending a report until the Authority Plane acknowledges it. A Host of another partition, or
/// never enrolled here, changes nothing.
#[test]
fn sec_003_a_host_the_authority_plane_revoked_registers_nothing_more_and_its_keys_are_reported() {
    use permguard_host::membership::registration::host::{RegisteringKey, RingKey};
    use permguard_host::membership::registration::record::{Enrollment, Generation};
    use permguard_host::membership::registration::report::{self, KeyReport, KeyReports};
    use permguard_host::membership::registration::testing::{TestHost, TestSpace, body, signed};
    use permguard_host_core::ids::PlaneId;

    let world = world("sec-003-revoked", AUDIT, record_naming(AUDIT, &[]));
    let host = TestHost::of(
        scratch("sec-003-host"),
        "permguard://cluster.local/global/local-region",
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
    let (credential, key) = host.issue("host", &host_identifier.to_string());
    let host_space = TestSpace {
        identifier: host_identifier.clone(),
        plane_id: PlaneId::HOST,
        credential,
        key,
    };
    let inventory_uri =
        "permguard://cluster.local/global/local-region/platform/inventory-plane/default";
    let (credential, key) = host.issue("inventory-plane", inventory_uri);
    let inventory = TestSpace {
        identifier: PermguardId::parse(inventory_uri).unwrap(),
        plane_id: PlaneId::from_bytes([4; 16]),
        credential,
        key,
    };
    let inventory_actor = actor(
        inventory_uri,
        &["members.join", "audit.ship"],
        "plane/audit/*",
        expires,
    );
    let operations = RingKey(
        Arc::clone(&host.operations),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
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

    let initiator = initiator();
    let elsewhere = PermguardId::parse(&format!(
        "permguard://acme.com/global/eu-west-1/platform/host/{}",
        host.identity.host_id().hyphenated()
    ))
    .unwrap();
    let stranger = PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/host/0198f2aa-0000-7000-8000-0000000000ff",
    )
    .unwrap();
    let revoked = Revoked {
        hosts: vec![elsewhere, stranger, host_identifier.clone()],
        keys: Vec::new(),
    };
    assert_eq!(
        world
            .plane
            .learn(&revoked, &initiator)
            .expect("learnt")
            .hosts,
        1,
        "the Host enrolled here, alone"
    );
    assert_eq!(
        world
            .plane
            .learn(&revoked, &initiator)
            .expect("learnt again")
            .hosts,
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
    assert_eq!(held.host, host_identifier);
    assert_eq!(
        held.registrations.len(),
        2,
        "every credential key a registration proved"
    );
    report::verify(held).expect("a report the Authority Plane verifies");

    /// The Authority Plane as a test stands it: refused once, then acknowledged.
    struct Acknowledging(Mutex<Vec<String>>);
    impl KeyReports for Acknowledging {
        fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), LinkRefusal>> {
            Box::pin(async move {
                let mut seen = self.0.lock().unwrap();
                seen.push(report.host.to_string());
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
    let enrolled = &registry.hosts[&host.identity.host_id()];
    assert!(enrolled.revoked_at.is_some() && enrolled.reported);
}

/// The first record of the Host's own trail, written for this Audit Plane, naming the trail's key
/// when `keyed`, alone in a batch: no seal covers it yet.
fn first_record(w: &World, keyed: bool) -> Batch {
    let mut record = written(
        w,
        0,
        permguard_host::audit::record::genesis(),
        "server.start",
        &[],
    );
    record.audit_plane = Some(AUDIT.to_owned());
    if !keyed {
        record.key = None;
    }
    Batch {
        audit_plane: Some(audit_id(AUDIT)),
        trail: record.trail.clone(),
        host_id: w.host_id,
        plane_id: None,
        tenant: "platform".to_owned(),
        zone: None,
        records: vec![record.encode().unwrap()],
        seals: Vec::new(),
        anchor: None,
        handover: None,
    }
}

/// `batch` on a stream opened by `opening`, sent on a call of `call`'s proving `key`.
fn shipped_on(
    w: &World,
    opening: &Actor,
    call: &Actor,
    key: &CredentialKey,
    batch: &Batch,
) -> Result<Ack, Refusal> {
    w.plane
        .stream(opening)
        .and_then(|stream| stream.accept(call, key, batch))
}

/// SEC-003 at the Audit Plane (Revocation, Host compromised: "refuse … every call proving a key it
/// registered"): once the Authority Plane's revocations name the Host, nothing it or a space of it
/// registered ships here, and nothing of its trails is kept.
#[test]
fn sec_003_a_revoked_host_and_its_spaces_ship_nothing_more() {
    let record = record_naming(AUDIT, &[]);
    let w = world("revoked-ships", AUDIT, record.clone());
    w.register();
    w.write();
    let learnt = w
        .plane
        .learn(
            &Revoked {
                hosts: vec![w.host.host_identifier()],
                keys: Vec::new(),
            },
            &initiator(),
        )
        .expect("learnt");
    assert_eq!(learnt.hosts, 1);
    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    assert_eq!(
        pass.refused.len(),
        2,
        "the Host's trail and its space's: {pass:?}"
    );
    assert!(
        pass.refused
            .iter()
            .all(|(_, refusal)| refusal.code == codes::common::FORBIDDEN),
        "{pass:?}"
    );
    for tenant in ["platform", "1048293746102938"] {
        assert!(
            w.plane
                .trails(&auditor(), tenant, None, None)
                .unwrap()
                .trails
                .is_empty(),
            "nothing of {tenant}'s kept"
        );
    }
}

/// A projection that, once armed, moves the clock past every token when the coordinator records a
/// change's intent: between the acceptance of an enrollment or a registration and its commit.
#[derive(Default)]
struct Late(Mutex<Option<Arc<ManualClock>>>);

impl permguard_host::operations::mutation::Projection for Late {
    fn project(&self, _event: &AuditEvent<'_>) -> Result<(), String> {
        if let Some(clock) = self.0.lock().unwrap().take() {
            clock.jump(3600);
        }
        Ok(())
    }
}

/// SEC-047 (Changing the Audit Plane: "checks each … registration against the token of its own
/// call … and again in the transaction that commits the write"): an enrollment and a
/// registration whose token runs out between their acceptance and their commit are refused in the
/// commit, and nothing of them is kept; sent again with a new token, each is taken.
#[test]
fn sec_047_no_registration_or_enrollment_commits_past_the_expiry_of_its_token() {
    let record = record_naming(AUDIT, &[]);
    let late = Arc::new(Late::default());
    let w = world_of(
        "registration-expiry",
        AUDIT,
        record,
        Options {
            projection: Arc::clone(&late)
                as Arc<dyn permguard_host::operations::mutation::Projection>,
            ..Options::default()
        },
        |store| store,
    );
    let renew = |w: &World| {
        *w.expires_at.lock().unwrap() = w.now() + 600;
        w.plane
            .learn(&Revoked::default(), &initiator())
            .expect("learnt");
    };
    let host = w.call(&w.host_subject(), &["hosts.enroll"]);
    let challenge = w.plane.challenge(&host).expect("a challenge");
    let enrollment = permguard_host::membership::registration::record::Enrollment::sign(
        &w.host.identity,
        &challenge,
        w.now(),
    )
    .unwrap();
    *late.0.lock().unwrap() = Some(Arc::clone(&w.wall));
    assert_eq!(
        code_of(w.plane.enroll(&host, enrollment.bytes())),
        codes::common::UNAUTHENTICATED
    );
    assert!(
        w.plane.registrar().registry().unwrap().hosts.is_empty(),
        "nothing enrolled past the token's expiry"
    );
    renew(&w);
    w.enroll();

    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let own = w.registration(&w.own, &[&operations], None, 1);
    *late.0.lock().unwrap() = Some(Arc::clone(&w.wall));
    assert_eq!(
        code_of(w.plane.register_keys(
            &w.call(&w.host_subject(), &["members.join"]),
            &w.own.key,
            own.bytes(),
        )),
        codes::common::UNAUTHENTICATED
    );
    assert!(
        w.plane.registrar().registry().unwrap().spaces.is_empty(),
        "nothing registered past the token's expiry"
    );
    assert!(
        w.plane
            .store()
            .registered(&w.host_id, None)
            .unwrap()
            .is_none()
    );
    renew(&w);
    let own = w.registration(&w.own, &[&operations], None, 1);
    w.plane
        .register_keys(
            &w.call(&w.host_subject(), &["members.join"]),
            &w.own.key,
            own.bytes(),
        )
        .expect("sent again with a new token");
}

/// The quarantine's Quota (Audit Plane: "a Host over its quota has its next batches refused, never
/// another Host's"): another Host's quarantine full refuses nothing of this one; its own full, its
/// next batches are refused `quota_exhausted`, retryably, and nothing of them is kept.
#[test]
fn a_host_over_its_quarantine_quota_has_its_next_batches_refused_never_another_hosts() {
    let record = record_naming(AUDIT, &[]);
    let mut options = Options::default();
    options.settings.quota = Quota {
        host: 64,
        total: 1 << 30,
    };
    let w = world_of("quota", AUDIT, record.clone(), options, |store| store);
    w.register();
    let entry = |host_id: HostId, byte: u8| crate::store::Quarantined {
        host_id,
        digest: Digest::compute(&[byte; 64]).to_string(),
        size: 64,
        arrived_at: w.now(),
        reason: crate::store::Reason::Unverified {
            trail: format!("operations:{}", permguard_host::audit::HOST),
            detail: "evidence".to_owned(),
        },
        bytes: Some(vec![byte; 64]),
    };
    let roomy = Quota {
        host: 1 << 30,
        total: 1 << 30,
    };
    assert!(
        w.plane
            .store()
            .quarantine(&entry(HostId::from_bytes([9; 16]), 1), roomy)
            .unwrap()
    );
    w.write();
    let pass = w.pass(&record);
    assert_eq!((pass.shipped, pass.behind), (2, 0), "{pass:?}");

    assert!(
        w.plane
            .store()
            .quarantine(&entry(w.host_id, 2), roomy)
            .unwrap()
    );
    w.write();
    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    assert!(
        !pass.refused.is_empty()
            && pass
                .refused
                .iter()
                .all(|(_, refusal)| refusal.code == codes::stream::QUOTA_EXHAUSTED),
        "{pass:?}"
    );
    let page = w.plane.trails(&auditor(), "platform", None, None).unwrap();
    let zone = page
        .trails
        .iter()
        .find(|trail| trail.resource == ZONE)
        .expect("the zone's trail");
    let records = w
        .plane
        .trail_records(
            &auditor(),
            "platform",
            &zone.digest,
            &RecordsArgs::default(),
        )
        .unwrap();
    assert_eq!(records.records.len(), 1, "the refused batches kept nothing");

    // Measured: the one Host that shipped here, live, and the quarantine's bytes, every Host's.
    let gauges = Arc::new(Gauges::default());
    w.plane
        .measure(&permguard_core::Metrics::new(
            Arc::clone(&gauges) as Arc<dyn permguard_core::Recorder>
        ))
        .unwrap();
    assert_eq!(gauges.get(crate::plane::HOSTS.name(), "live"), Some(1.0));
    assert_eq!(gauges.get(crate::plane::HOSTS.name(), "stale"), Some(0.0));
    assert_eq!(gauges.get(crate::plane::HOSTS.name(), "dead"), Some(0.0));
    assert_eq!(
        gauges.get(crate::plane::QUARANTINE_BYTES.name(), ""),
        Some(128.0)
    );
}

/// The last value of each gauge, by its name and its one label's value.
#[derive(Debug, Default)]
struct Gauges(Mutex<std::collections::HashMap<(&'static str, String), f64>>);

impl Gauges {
    fn get(&self, metric: &str, label: &str) -> Option<f64> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|((name, value), _)| *name == metric && value == label)
            .map(|(_, reading)| *reading)
    }
}

impl permguard_core::Recorder for Gauges {
    fn record(
        &self,
        metric: &permguard_core::Metric,
        labels: &[permguard_core::Label<'_>],
        value: f64,
    ) {
        let label = labels
            .first()
            .map(|(_, value)| (*value).to_owned())
            .unwrap_or_default();
        self.0.lock().unwrap().insert((metric.name(), label), value);
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// A status list as a test stands it: one index revoked, and degraded or not.
#[derive(Default)]
struct Lists {
    revoked: Mutex<Option<u64>>,
    degraded: std::sync::atomic::AtomicBool,
}

impl permguard_host::authz::access_tokens::TokenStanding for Lists {
    fn standing(&self, _uri: &str, index: u64, _now: u64) -> Option<bool> {
        Some(*self.revoked.lock().unwrap() != Some(index))
    }

    fn degraded(&self, _uri: &str, _now: u64) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// SEC-008 and SEC-047 (Changing the Audit Plane: "against the token of its own call, never only
/// the one that opened a stream"; Revocation, Long sessions): every batch on a stream is checked
/// against the token of its own call as a unary call is: one without `audit.ship`, one revoked in
/// its status list, one expired and one while the Plane's lists are degraded are each refused,
/// while the stream's own token stands.
#[test]
fn sec_008_each_batch_on_a_stream_stands_on_the_token_of_its_own_call() {
    let record = record_naming(AUDIT, &[]);
    let lists = Arc::new(Lists::default());
    let w = world_of(
        "own-call",
        AUDIT,
        record,
        Options {
            authorization: Authorization::closed().with_standing(
                Arc::clone(&lists) as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
                Arc::new(TimeGuard::system(Duration::from_secs(30))),
            ),
            ..Options::default()
        },
        |store| store,
    );
    w.register();
    let opening = actor_at(
        &w.host_subject(),
        &["audit.ship"],
        "plane/audit/*",
        u64::MAX,
        0,
    );
    let stream = w.plane.stream(&opening).expect("opened");
    let batch = first_record(&w, true);
    let call = |operations: &[&str], expires_at: u64, list_index: u64| {
        actor_at(
            &w.host_subject(),
            operations,
            "plane/audit/*",
            expires_at,
            list_index,
        )
    };

    assert_eq!(
        code_of(stream.accept(&call(&["members.join"], u64::MAX, 1), &w.own.key, &batch)),
        codes::common::FORBIDDEN,
        "no `audit.ship` in its own token"
    );
    assert_eq!(
        code_of(stream.accept(&call(&["audit.ship"], w.now() - 61, 1), &w.own.key, &batch)),
        codes::common::UNAUTHENTICATED,
        "its own token expired"
    );
    *lists.revoked.lock().unwrap() = Some(1);
    assert_eq!(
        code_of(stream.accept(&call(&["audit.ship"], u64::MAX, 1), &w.own.key, &batch)),
        codes::common::UNAUTHENTICATED,
        "its own token revoked in its status list"
    );
    lists
        .degraded
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        code_of(stream.accept(&call(&["audit.ship"], u64::MAX, 2), &w.own.key, &batch)),
        codes::common::UNAVAILABLE,
        "the Plane's lists degraded"
    );
    lists
        .degraded
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let ack = stream
        .accept(&call(&["audit.ship"], u64::MAX, 2), &w.own.key, &batch)
        .expect("its own token stands");
    assert_eq!(ack.through, Some(0));
    assert!(!stream.closed());
}

/// SEC-003 and SEC-008 (Revocation: Host compromised, `revocation.max_staleness`): an Audit Plane
/// that has not read the Authority Plane's revocations within `revocation.max_staleness` is
/// degraded: it refuses every batch, enrollment and registration `unavailable`, retryably, and
/// takes them again once a read succeeds.
#[test]
fn sec_003_an_audit_plane_past_max_staleness_without_the_revocations_accepts_no_write() {
    let record = record_naming(AUDIT, &[]);
    let w = world("degraded", AUDIT, record);
    w.register();
    let batch = first_record(&w, true);
    let call = w.call(
        &w.host_subject(),
        &["audit.ship", "hosts.enroll", "members.join"],
    );
    w.wall.jump(301);
    assert!(w.plane.degraded());
    assert_eq!(
        code_of(shipped_on(&w, &call, &call, &w.own.key, &batch)),
        codes::common::UNAVAILABLE
    );
    let challenge = w.plane.challenge(&call).expect("a challenge");
    let enrollment = permguard_host::membership::registration::record::Enrollment::sign(
        &w.host.identity,
        &challenge,
        w.now(),
    )
    .unwrap();
    assert_eq!(
        code_of(w.plane.enroll(&call, enrollment.bytes())),
        codes::common::UNAVAILABLE
    );
    assert!(
        w.plane
            .trails(&auditor(), "platform", None, None)
            .unwrap()
            .trails
            .is_empty(),
        "nothing kept while degraded"
    );
    w.plane
        .learn(&Revoked::default(), &initiator())
        .expect("read again");
    assert!(!w.plane.degraded());
    shipped_on(&w, &call, &call, &w.own.key, &batch).expect("taken once read");
}

/// SEC-002 (Audit Plane, Bound and Verified; Key registration, step 3): a trail ships only on a
/// call proving the credential key its registration here proved, so a replica on another Host,
/// with the identifier's token but its own key, appends nothing; and a record past the trail's
/// last seal is kept only when it names a key the Host registered here, else it is refused and
/// kept in the quarantine.
#[test]
fn sec_002_a_trail_ships_only_under_the_key_its_registration_proved_and_unsealed_records_name_a_registered_key()
 {
    let record = record_naming(AUDIT, &[]);
    let w = world("bound-key", AUDIT, record);
    w.register();
    let call = w.call(&w.host_subject(), &["audit.ship"]);
    let (_, elsewhere) = w.host.issue("host-elsewhere", &w.host_subject());
    assert_eq!(
        code_of(shipped_on(
            &w,
            &call,
            &call,
            &elsewhere,
            &first_record(&w, true)
        )),
        codes::common::FORBIDDEN,
        "another key than the registration's"
    );
    assert_eq!(
        code_of(shipped_on(
            &w,
            &call,
            &call,
            &w.billing.key,
            &first_record(&w, true)
        )),
        codes::common::FORBIDDEN,
        "the space's key for the Host's trail"
    );
    assert!(w.plane.store().quarantined(&w.host_id).unwrap().is_empty());

    assert_eq!(
        code_of(shipped_on(
            &w,
            &call,
            &call,
            &w.own.key,
            &first_record(&w, false)
        )),
        codes::common::FORGED,
        "a record past the last seal naming no key"
    );
    let quarantined = w.plane.store().quarantined(&w.host_id).unwrap();
    assert_eq!(quarantined.len(), 1);
    assert!(
        matches!(&quarantined[0].reason, crate::store::Reason::Unverified { detail, .. } if detail.contains("past the trail's last seal")),
        "{quarantined:?}"
    );
    let ack = shipped_on(&w, &call, &call, &w.own.key, &first_record(&w, true))
        .expect("kept, naming its registered key");
    assert_eq!(ack.through, Some(0));
}

/// Revocation, Key of a replica revoked ("Its registration revoked; batches under that key not
/// yet acknowledged go to quarantine … At the next batch"): once the Authority Plane's
/// revocations list the key a space's registration proved, that registration is revoked, its
/// batches refused and kept in the quarantine, the Host's other trails ship on, no registration
/// is taken under that key again, and one under a new key is.
#[test]
fn a_replicas_key_revoked_revokes_its_registration_and_quarantines_its_batches() {
    let record = record_naming(AUDIT, &[]);
    let w = world("key-revoked", AUDIT, record.clone());
    w.register();
    w.write();
    let revoked = Revoked {
        hosts: Vec::new(),
        keys: vec![w.billing.key.thumbprint().to_owned(), "unknown".to_owned()],
    };
    let learnt = w.plane.learn(&revoked, &initiator()).expect("learnt");
    assert_eq!(
        (learnt.hosts, learnt.keys),
        (0, 1),
        "the key registered here, alone"
    );
    assert_eq!(
        w.plane.learn(&revoked, &initiator()).expect("again").keys,
        0,
        "revoked once"
    );
    let registry = w.plane.registrar().registry().unwrap();
    assert!(registry.revoked(&w.host_id, &w.space).unwrap());
    assert!(
        !registry
            .revoked(
                &w.host_id,
                permguard_host_core::ids::PlaneId::HOST.as_bytes()
            )
            .unwrap()
    );

    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 1, "the Host's own trail: {pass:?}");
    assert_eq!(pass.refused.len(), 1, "{pass:?}");
    assert_eq!(pass.refused[0].1.code, codes::common::FORBIDDEN);
    let quarantined = w.plane.store().quarantined(&w.host_id).unwrap();
    assert_eq!(quarantined.len(), 1, "the space's batch, as evidence");

    let held =
        Digest::parse(&registry.spaces[&Uuid::from_bytes(w.space).to_string()].digest).unwrap();
    let again = w.registration(&w.billing, &[], Some(held.clone()), 1);
    assert_eq!(
        code_of(w.plane.register_keys(
            &w.call(&space_subject(), &["members.join"]),
            &w.billing.key,
            again.bytes(),
        )),
        codes::common::FORBIDDEN,
        "no registration under a revoked key"
    );
    let (credential, key) = w.host.issue("billing-renewed", &space_subject());
    let renewed = TestSpace {
        identifier: w.billing.identifier.clone(),
        plane_id: w.billing.plane_id,
        credential,
        key,
    };
    let next = w.registration(&renewed, &[], Some(held), 1);
    w.plane
        .register_keys(
            &w.call(&space_subject(), &["members.join"]),
            &renewed.key,
            next.bytes(),
        )
        .expect("a new key registers");
    assert!(
        !w.plane
            .registrar()
            .registry()
            .unwrap()
            .revoked(&w.host_id, &w.space)
            .unwrap()
    );
}

/// Audit Plane, Storage ("backup, restore and holds work as for the other Planes"): the Audit
/// Plane's writes hold with the Host's backup barrier as a mutation does: while it holds, a batch
/// and a registration are refused retryably and nothing of them is written, so a snapshot holds
/// none half; once lowered, the same batches are taken.
#[test]
fn the_audit_planes_writes_hold_with_the_backup_barrier() {
    let record = record_naming(AUDIT, &[]);
    let w = world("barrier", AUDIT, record.clone());
    w.register();
    w.write();
    let before = w.plane.hosts(&auditor(), None, None).unwrap().hosts.len();
    w.barrier
        .quiesce(
            std::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .expect("the barrier");
    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    assert!(
        !pass.refused.is_empty()
            && pass
                .refused
                .iter()
                .all(|(_, refusal)| refusal.code == codes::common::UNAVAILABLE),
        "{pass:?}"
    );
    for tenant in ["platform", "1048293746102938"] {
        assert!(
            w.plane
                .trails(&auditor(), tenant, None, None)
                .unwrap()
                .trails
                .is_empty()
        );
    }
    assert_eq!(
        w.plane.hosts(&auditor(), None, None).unwrap().hosts.len(),
        before,
        "not even a contact"
    );
    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let held = w.plane.registrar().registry().unwrap().spaces[&space_key(
        &w.host_id,
        &permguard_host_core::ids::PlaneId::HOST.to_string(),
    )]
        .digest
        .clone();
    w.barrier.release();
    let next = w.registration(&w.own, &[&operations], Digest::parse(&held).ok(), 1);
    w.barrier
        .quiesce(
            std::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .expect("the barrier");
    assert_eq!(
        code_of(w.plane.register_keys(
            &w.call(&w.host_subject(), &["members.join"]),
            &w.own.key,
            next.bytes(),
        )),
        codes::common::UNAVAILABLE
    );
    w.barrier.release();
    let pass = w.pass(&record);
    assert_eq!((pass.shipped, pass.behind), (2, 0), "{pass:?}");
}

/// Audit Plane, Storage ("backup, restore and holds work as for the other Planes"; D-WP88-4): a
/// backup prepared on the Host while it ships holds the Audit Plane's writes as it holds a
/// mutation's: the batches sent under the barrier are refused retryably and write nothing, so
/// every file of the Audit Plane's space is in the snapshot as the prepare inventoried it, never
/// half a batch; once the backup is finalized, the same batches are taken.
#[test]
fn a_backup_taken_while_a_host_ships_holds_the_audit_planes_space_quiesced() {
    use permguard_host::operations::backup::{self, Backups, Signing};
    use permguard_host::operations::journal::Initiator;

    let record = record_naming(AUDIT, &[]);
    let w = world_of(
        "backup-shipping",
        AUDIT,
        record.clone(),
        Options {
            on_the_host: true,
            ..Options::default()
        },
        |store| store,
    );
    w.register();
    w.write();
    assert_eq!(w.pass(&record).shipped, 2);
    w.write();

    let spaces = |root: &std::path::Path| -> Vec<backup::Entry> {
        backup::inventory(root, &Default::default())
            .expect("the inventory")
            .into_iter()
            .filter(|entry| entry.path.starts_with("spaces/"))
            .collect()
    };
    let backups = Backups::open(&w.volume, Default::default()).expect("the backups");
    let prepared = backups
        .prepare(
            &w.barrier,
            Initiator::System("test".to_owned()),
            &Signing {
                ring: &w.ring,
                host_id: w.host_id,
                recovery_key_id: None,
                encryption_profile: None,
            },
            w.now(),
        )
        .expect("prepared");
    let inventoried = spaces(w.volume.root());
    assert!(
        inventoried
            .iter()
            .any(|entry| entry.path.contains("/batches/")),
        "the trails kept are inventoried"
    );

    // Shipping goes on while the barrier holds: refused, retryably, and nothing written.
    let pass = w.pass(&record);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    assert!(
        !pass.refused.is_empty()
            && pass
                .refused
                .iter()
                .all(|(_, refusal)| refusal.code == codes::common::UNAVAILABLE),
        "{pass:?}"
    );
    assert_eq!(
        spaces(w.volume.root()),
        inventoried,
        "the space as the prepare inventoried it"
    );
    backups
        .finalize(
            &w.barrier,
            Initiator::System("test".to_owned()),
            &prepared.token,
            "copy:shipping",
            w.now(),
        )
        .expect("finalized");

    let pass = w.pass(&record);
    assert_eq!((pass.shipped, pass.behind), (2, 0), "{pass:?}");
    assert_ne!(spaces(w.volume.root()), inventoried, "taken once lowered");
}

/// Audit Plane, Heartbeat and Liveness: with nothing to ship the Host sends `audit.ship` with no
/// batch, its own token on a call proving its own credential; the Audit Plane hears it, keeps the
/// Host live, then stale after three intervals and dead after `audit.host_dead_after` with nothing
/// heard, live again at its next contact, and shows a trail whose records or checkpoint the Host
/// states beyond what it keeps: a trail that stopped.
#[test]
fn sec_047_a_heartbeat_keeps_a_host_live_and_shows_a_trail_that_stopped() {
    let record = record_naming(AUDIT, &[]);
    let w = world("heartbeat", AUDIT, record.clone());
    w.register();
    w.write();
    w.pass(&record);
    let host_id = w.host_id.hyphenated();
    let kept = w.plane.host(&auditor(), &host_id).unwrap();
    let shipped = &kept.trails[0];
    // Every trail as the Audit Plane keeps it: nothing behind.
    let caught_up: Vec<TrailHead> = kept
        .trails
        .iter()
        .map(|trail| TrailHead {
            trail: format!("{}:{}", trail.class, trail.resource),
            plane_id: trail.plane_id.as_ref().map(|_| w.space),
            last_seq: Some(trail.last_seq),
            last_record: None,
            unreadable: false,
            checkpoint: trail
                .last_checkpoint
                .as_ref()
                .map(|digest| *Digest::parse(digest).unwrap().raw()),
        })
        .collect();
    let mut trails = caught_up.clone();
    trails.sort_by(|a, b| (a.plane_id, &a.trail).cmp(&(b.plane_id, &b.trail)));
    let ack = w
        .heartbeat_as(&w.heartbeat_of(AUDIT, trails.clone()))
        .expect("heard");
    assert_eq!((ack.audit_plane.as_str(), ack.host_id), (AUDIT, w.host_id));
    let heard = w.plane.host(&auditor(), &host_id).unwrap();
    assert_eq!(heard.state, "live");
    assert!(heard.behind.is_empty(), "{:?}", heard.behind);

    // The Host states records it has not shipped: the trail shows behind.
    let stopped = trails
        .iter()
        .position(|head| head.trail == format!("{}:{}", shipped.class, shipped.resource))
        .expect("the trail stated");
    // One it cannot read is not known to be complete, whatever is kept of it, until it is read.
    let mut unread = trails.clone();
    unread[stopped] = TrailHead {
        last_seq: None,
        last_record: None,
        checkpoint: None,
        unreadable: true,
        ..unread[stopped].clone()
    };
    w.heartbeat_as(&w.heartbeat_of(AUDIT, unread))
        .expect("heard");
    let behind = w.plane.host(&auditor(), &host_id).unwrap().behind;
    assert_eq!(behind.len(), 1, "{behind:?}");
    assert!(behind[0].unreadable && behind[0].trail == shipped.digest);
    assert_eq!(behind[0].host_last_seq, behind[0].kept_last_seq);
    w.heartbeat_as(&w.heartbeat_of(AUDIT, trails.clone()))
        .expect("heard");
    let read = w.plane.host(&auditor(), &host_id).unwrap().behind;
    assert!(read.is_empty(), "{read:?}");

    trails[stopped].last_seq = Some(shipped.last_seq + 5);
    w.wall.jump(61);
    w.heartbeat_as(&w.heartbeat_of(AUDIT, trails.clone()))
        .expect("heard");
    let behind = w.plane.host(&auditor(), &host_id).unwrap().behind;
    assert_eq!(behind.len(), 1, "{behind:?}");
    assert_eq!(behind[0].trail, shipped.digest);
    assert_eq!(behind[0].host_last_seq, Some(shipped.last_seq + 5));
    assert_eq!(behind[0].kept_last_seq, Some(shipped.last_seq));

    // Three intervals with nothing heard: stale; past `audit.host_dead_after`: dead; heard again:
    // live.
    w.wall.jump(181);
    assert_eq!(w.plane.host(&auditor(), &host_id).unwrap().state, "stale");
    w.wall.jump(900);
    assert_eq!(w.plane.host(&auditor(), &host_id).unwrap().state, "dead");
    w.plane
        .learn(&Revoked::default(), &initiator())
        .expect("learnt");
    *w.expires_at.lock().unwrap() = w.now() + 600;
    w.heartbeat_as(&w.heartbeat_of(AUDIT, caught_up_sorted(caught_up)))
        .expect("heard");
    let back = w.plane.host(&auditor(), &host_id).unwrap();
    assert_eq!(back.state, "live");
    assert!(back.behind.is_empty(), "{:?}", back.behind);

    // A trail stated further than it is kept, which the Host no longer holds once restored: it is
    // waited for until the Host states the space again.
    w.heartbeat_as(&w.heartbeat_of(AUDIT, vec![trails[stopped].clone()]))
        .expect("heard");
    let anew = TrailHead {
        trail: "security:plane/anew".to_owned(),
        last_seq: None,
        last_record: None,
        checkpoint: None,
        ..trails[stopped].clone()
    };
    for (restored_at, behind) in [(None, 1), (Some(7), 0)] {
        w.heartbeat_as(&Heartbeat {
            restored_at,
            ..w.heartbeat_of(AUDIT, vec![anew.clone()])
        })
        .expect("heard");
        let shown = w.plane.host(&auditor(), &host_id).unwrap().behind;
        assert_eq!(shown.len(), behind, "{shown:?}");
    }
}

/// A trail stated with another last record than the one kept at its sequence stands behind, the last
/// kept or one before it, and with the very one does not; one stated without it is told by its
/// position, as a Host that does not state it writes.
#[test]
fn a_trail_whose_last_record_is_another_stands_behind() {
    let record = record_naming(AUDIT, &[]);
    let w = world("another-record", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    assert_eq!(w.pass(&record).behind, 0);
    let (trail, records, _) = w.kept_at(&w.plane);
    for (seq, bytes) in (0..).zip(&records) {
        let own = *permguard_host::audit::record::digest_of(bytes).raw();
        for (last_record, behind) in [(Some(own), 0), (Some([9; 32]), 1), (None, 0)] {
            let head = TrailHead {
                trail: trail.key.name.clone(),
                plane_id: Some(w.space),
                last_seq: Some(seq),
                last_record,
                unreadable: false,
                checkpoint: None,
            };
            w.heartbeat_as(&w.heartbeat_of(AUDIT, vec![head]))
                .expect("heard");
            let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
            assert_eq!(host.behind.len(), behind, "{seq}: {:?}", host.behind);
        }
    }
}

fn caught_up_sorted(mut trails: Vec<TrailHead>) -> Vec<TrailHead> {
    trails.sort_by(|a, b| (a.plane_id, &a.trail).cmp(&(b.plane_id, &b.trail)));
    trails
}

/// SEC-047 for a heartbeat: one naming another Audit Plane is refused `infrastructure_mismatch`
/// and the Host's record read again; one sent to an Audit Plane in the record's `history`
/// likewise; one with a space's token, or proving another key than the Host's registration, is
/// refused `forbidden`; one of a Host not registered here `forbidden`; one of another boot than
/// the registration held `registration_stale`, so the Host registers its boot first.
#[test]
fn sec_047_a_heartbeat_is_the_hosts_own_for_the_active_audit_plane_under_its_registration() {
    let record = record_naming(AUDIT, &[]);
    let unregistered = world("heartbeat-unregistered", AUDIT, record.clone());
    assert_eq!(
        code_of(unregistered.heartbeat_as(&unregistered.heartbeat_of(AUDIT, Vec::new()))),
        codes::common::FORBIDDEN
    );

    let w = world("heartbeat-refused", AUDIT, record.clone());
    w.register();
    assert_eq!(
        code_of(w.heartbeat_as(&w.heartbeat_of(SUCCESSOR, Vec::new()))),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
    assert!(w.platform.take_wanted(), "the record is read again at once");
    let space = w.call(&space_subject(), &["audit.ship"]);
    assert_eq!(
        code_of(
            w.plane
                .heartbeat(&space, &w.billing.key, &w.heartbeat_of(AUDIT, Vec::new()))
        ),
        codes::common::FORBIDDEN
    );
    let host = w.call(&w.host_subject(), &["audit.ship"]);
    assert_eq!(
        code_of(
            w.plane
                .heartbeat(&host, &w.billing.key, &w.heartbeat_of(AUDIT, Vec::new()))
        ),
        codes::common::FORBIDDEN
    );
    let mut other_boot = w.heartbeat_of(AUDIT, Vec::new());
    other_boot.boot_id = [0xee; 16];
    assert_eq!(
        code_of(w.heartbeat_as(&other_boot)),
        codes::iam::REGISTRATION_STALE
    );
    let no_ship = w.call(&w.host_subject(), &["members.join"]);
    assert_eq!(
        code_of(
            w.plane
                .heartbeat(&no_ship, &w.own.key, &w.heartbeat_of(AUDIT, Vec::new()))
        ),
        codes::common::FORBIDDEN
    );
    w.heartbeat_as(&w.heartbeat_of(AUDIT, Vec::new()))
        .expect("the Host's own heartbeat is heard");

    // The partition moves on: this Audit Plane, in the history, hears nothing more.
    w.platform.offer(record_naming(SUCCESSOR, &[AUDIT]));
    assert_eq!(
        code_of(w.heartbeat_as(&w.heartbeat_of(AUDIT, Vec::new()))),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
}

/// SEC-007 and SEC-042 (D-720): a space's live `audit.ship` session is kept in the Audit Plane's
/// store, so another instance, or this one started again, sees it: another boot of the space
/// registering beside it at the generation held is refused `registration_clone`; once the
/// session's token has expired the new boot registers, the claim generation held continuing.
fn sec_007_a_live_session_kept_in_the_store_refuses_a_clone(
    w: &World,
    record: &PlatformRecord,
    another_instance: &dyn Fn() -> Arc<dyn Store>,
) {
    w.enroll();
    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let own = w.registration(&w.own, &[&operations], None, 1);
    w.plane
        .register_keys(
            &w.call(&w.host_subject(), &["members.join"]),
            &w.own.key,
            own.bytes(),
        )
        .expect("the Host registers");
    let billing = w.registration(&w.billing, &[], None, 1);
    let held = w
        .plane
        .register_keys(
            &w.call(&space_subject(), &["members.join"]),
            &w.billing.key,
            billing.bytes(),
        )
        .expect("the space registers")
        .digest;
    w.write();
    let pass = w.pass(record);
    assert!(pass.shipped > 0, "{pass:?}");
    let boot = w.host.identity.boot_id();
    assert!(
        another_instance()
            .session(&w.space, &boot)
            .unwrap()
            .is_some_and(|expires_at| expires_at >= w.now()),
        "the session is the store's, read by an instance that did not serve it"
    );

    // Another boot of the space, under the generation held: a clone while the session lives.
    let clone = |previous: &str| {
        let caller = w.call(&space_subject(), &["members.join"]);
        let challenge = w.plane.challenge(&caller).expect("a challenge");
        let (mut made, signers) = registration_body(
            &w.host,
            &w.billing,
            &[],
            Generation::Claim(1),
            Some(Digest::parse(previous).unwrap()),
            challenge,
        );
        made.boot_id = [0xc1; 16];
        made.issued_at = w.now();
        made.expires_at = w.now() + 3600;
        signed(&w.host, &w.billing, made, &signers)
    };
    let refused = w.plane.register_keys(
        &w.call(&space_subject(), &["members.join"]),
        &w.billing.key,
        clone(&held).bytes(),
    );
    assert_eq!(code_of(refused), codes::iam::REGISTRATION_CLONE);

    // The session's token expired, with the tolerance a token's expiry is given: the space's new
    // boot registers.
    w.wall.jump(600 + 61);
    w.plane
        .learn(&Revoked::default(), &initiator())
        .expect("learnt");
    *w.expires_at.lock().unwrap() = w.now() + 600;
    w.plane
        .register_keys(
            &w.call(&space_subject(), &["members.join"]),
            &w.billing.key,
            clone(&held).bytes(),
        )
        .expect("the new boot registers once the session ended");
}

#[test]
fn sec_007_a_live_session_kept_in_the_store_refuses_a_clone_on_a_volume() {
    let record = record_naming(AUDIT, &[]);
    let w = world("clone-volume", AUDIT, record.clone());
    // The Audit Plane's directory opened again, as a process started again opens it.
    let reopened = || -> Arc<dyn Store> {
        let root = scratch_path("clone-volume").join("audit-plane");
        Arc::new(
            FileStore::open(
                permguard_host_core::storage::Dir::create_root(&root).expect("dir"),
                permguard_host_core::storage::journal::Options::default(),
            )
            .expect("reopens"),
        )
    };
    sec_007_a_live_session_kept_in_the_store_refuses_a_clone(&w, &record, &reopened);
}

#[test]
fn sec_007_sec_042_a_live_session_kept_in_the_store_refuses_a_clone_on_postgresql() {
    let Some(server) = permguard_host_postgres::testing::server("a_live_session_refuses_a_clone")
    else {
        return;
    };
    let scratch =
        permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
    let database = (*scratch.database).clone();
    let plane = permguard_host_core::ids::PlaneId::from_bytes([0xab; 16]);
    let store = Arc::new(crate::store::postgres::PostgresStore::new(
        database.clone(),
        plane,
    ));
    let w = world_with("clone-postgresql", AUDIT, record_naming(AUDIT, &[]), |_| {
        store as Arc<dyn Store>
    });
    // Another instance of the shared Audit Plane: its own handle on the same database.
    let another = || -> Arc<dyn Store> {
        Arc::new(crate::store::postgres::PostgresStore::new(
            database.clone(),
            plane,
        ))
    };
    sec_007_a_live_session_kept_in_the_store_refuses_a_clone(
        &w,
        &record_naming(AUDIT, &[]),
        &another,
    );
}

// ---- Changing the Audit Plane: the Host hands its trails over ---------------------------------

/// The Audit Plane `own` beside `w`'s, on a volume and a coordinator of its own, reading the same
/// platform record and clock, the Authority Plane's revocations read once.
fn second_plane(w: &World, tag: &str, own: &str) -> Arc<AuditPlane> {
    let root = scratch(tag);
    let (registrar, _) = permguard_host::membership::registration::testing::coordinator_with(
        &root.join("coordinator"),
        permguard_host_core::ids::PlaneId::from_bytes([0xa1; 16]),
        Arc::new(permguard_host::membership::registration::testing::Discarding),
    );
    let data =
        permguard_host_core::storage::Dir::create_root(&root.join("audit-plane")).expect("dir");
    let store = store_at(data);
    let plane = Arc::new(AuditPlane::new(
        PermguardId::parse(own).expect("parses"),
        Some(HostId::from_bytes([8; 16])),
        store,
        Arc::clone(&w.platform),
        Arc::new(Authorization::closed()),
        Arc::clone(&w.time),
        settings(),
        registrar,
    ));
    plane
        .learn(&Revoked::default(), &initiator())
        .expect("learnt");
    plane
}

/// The `audit.ship` link toward two Audit Planes, the world's and `next`, each batch to the one
/// its destination names: toward `next`, refused while `barrier` holds, as no token toward it is
/// issued before the cutover barrier.
struct Two<'a> {
    w: &'a World,
    next: &'a Arc<AuditPlane>,
    barrier: std::sync::atomic::AtomicBool,
    /// The batches `next` acknowledged, and whether each carried a handover.
    handed: Mutex<Vec<bool>>,
}

impl<'a> Two<'a> {
    fn new(w: &'a World, next: &'a Arc<AuditPlane>) -> Self {
        Self {
            w,
            next,
            barrier: std::sync::atomic::AtomicBool::new(true),
            handed: Mutex::new(Vec::new()),
        }
    }

    fn pass(&self, record: &PlatformRecord) -> permguard_host::audit::ship::Pass {
        block_on(self.w.shipping.pass(record, self)).expect("a pass")
    }
}

impl Link for Two<'_> {
    fn ship<'a>(
        &'a self,
        destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, LinkRefusal>> {
        Box::pin(async move {
            let batch = Batch::decode(&batch.encode().expect("encodes")).expect("decodes");
            let toward_next = destination.audit_plane == *self.next.identifier();
            if toward_next && self.barrier.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(LinkRefusal {
                    code: codes::common::UNAVAILABLE,
                    reason: "no token toward the new Audit Plane before the barrier".to_owned(),
                });
            }
            let plane = if toward_next {
                self.next
            } else {
                &self.w.plane
            };
            let (subject, key) = self.w.shipper(shipper);
            let call = self.w.call(&subject, &["audit.ship"]);
            let answer = plane
                .stream(&call)
                .and_then(|stream| stream.accept(&call, key, &batch));
            if toward_next && answer.is_ok() {
                self.handed.lock().unwrap().push(batch.handover.is_some());
            }
            answer.map_err(|refusal| LinkRefusal {
                code: refusal.code(),
                reason: refusal.to_string(),
            })
        })
    }

    fn heartbeat<'a>(
        &'a self,
        _destination: &'a Destination,
        _heartbeat: &'a Heartbeat,
    ) -> BoxFuture<'a, Result<HeartbeatAck, LinkRefusal>> {
        Box::pin(async move {
            Err(LinkRefusal {
                code: codes::common::UNAVAILABLE,
                reason: "these tests send no heartbeat".to_owned(),
            })
        })
    }
}

impl World {
    /// The security mutations `numbers` of the space `control-plane/billing`, recorded in its
    /// zone's trail as a numbered mutation's record is, unsealed.
    fn numbered(&self, numbers: std::ops::RangeInclusive<u64>) {
        for number in numbers {
            self.numbered_in(ZONE, number);
        }
    }

    /// The security mutation `number` of the space, in the trail of `zone`.
    fn numbered_in(&self, zone: &str, number: u64) {
        let space = permguard_host_core::ids::PlaneId::from_bytes(self.space).to_string();
        let facts = [
            ("plane_id", permguard_core::Fact::Text(&space)),
            ("security_epoch", permguard_core::Fact::Uint(0)),
            ("security_number", permguard_core::Fact::Uint(number)),
        ];
        self.engine
            .append(
                &AuditEvent::new("zone.fenced", Subject::System("catalog"))
                    .in_resource(zone)
                    .with_facts(&facts),
                None,
            )
            .expect("a record");
    }

    /// The zone's trail as `plane` keeps it: its record, and its records' and seals' bytes.
    fn kept_at(&self, plane: &AuditPlane) -> (crate::trail::Trail, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let key = crate::trail::TrailKey {
            host_id: self.host_id,
            plane_id: Some(self.space),
            name: format!("security:{ZONE}"),
        };
        let trail = plane
            .store()
            .trail(&key.digest())
            .unwrap()
            .expect("the trail");
        let records = plane
            .store()
            .records(&key.digest(), trail.first_seq, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|record| record.bytes)
            .collect();
        let seals = plane
            .store()
            .seals(&key.digest())
            .unwrap()
            .into_iter()
            .map(|seal| seal.envelope)
            .collect();
        (trail, records, seals)
    }

    /// What `restore reconcile` proves of the space `control-plane/billing` from the zone's trail
    /// at `planes`, each its segment.
    fn reconciled(
        &self,
        planes: &[&Arc<AuditPlane>],
    ) -> permguard_host::restore::reconcile::Outcome {
        self.reconciled_with(planes, &[])
    }

    /// [`World::reconciled`], the Audit Planes showing `shortfalls` of the trail.
    fn reconciled_with(
        &self,
        planes: &[&Arc<AuditPlane>],
        shortfalls: &[permguard_host::restore::reconcile::Shortfall],
    ) -> permguard_host::restore::reconcile::Outcome {
        self.judged(planes, None, &[], shortfalls)
    }

    /// [`World::reconciled_with`], the snapshot holding `last` and knowing `known`.
    fn judged(
        &self,
        planes: &[&Arc<AuditPlane>],
        last: Option<permguard_core::security::SecuritySeq>,
        known: &[permguard_host::restore::reconcile::Known],
        shortfalls: &[permguard_host::restore::reconcile::Shortfall],
    ) -> permguard_host::restore::reconcile::Outcome {
        use permguard_host::restore::reconcile::{
            Answers, Exported, Segment, Snapshot, reconcile, snapshot_record,
        };
        let segments = planes
            .iter()
            .map(|plane| {
                let (_, records, seals) = self.kept_at(plane);
                Segment {
                    audit_plane: plane.identifier().to_string(),
                    records,
                    seals,
                }
            })
            .collect();
        let keys = permguard_host::audit::checkpoint::Keys::from_document(&self.keys_document())
            .expect("the keys");
        let space = permguard_host_core::ids::PlaneId::from_bytes(self.space);
        reconcile(
            space,
            self.host_id,
            &Snapshot {
                last,
                known: Some(known),
                record: &|known, seq| snapshot_record(&self.engine, space, known, seq),
            },
            &Answers {
                exported: &[Exported {
                    name: format!("security:{ZONE}"),
                    segments,
                }],
                shortfalls,
                ..Answers::default()
            },
            &keys,
        )
    }

    /// The day file `day` of the zone's trail on the Host.
    fn day_of_the_zone(&self, day: u64) -> std::path::PathBuf {
        use permguard_host::audit::trail::{day_name, resource_digest};
        self.volume
            .root()
            .join("spaces")
            .join(permguard_host_core::ids::PlaneId::from_bytes(self.space).to_string())
            .join("audit/trails/security")
            .join(resource_digest(ZONE))
            .join(day_name(day))
    }

    /// A day later, the calls' tokens standing and the revocations read again.
    fn next_day(&self) {
        self.wall.jump(86_400);
        *self.expires_at.lock().unwrap() = self.now() + 600;
        self.plane
            .learn(&Revoked::default(), &initiator())
            .expect("learnt");
    }
}

/// The watermark `outcome` proves, every number from 1 to it in order.
fn proved(outcome: permguard_host::restore::reconcile::Outcome) -> (u64, u64) {
    match outcome {
        permguard_host::restore::reconcile::Outcome::Proved {
            mutations,
            watermark,
        } => {
            for (at, mutation) in mutations.iter().enumerate() {
                assert_eq!(mutation.seq.number(), at as u64 + 1);
            }
            let watermark = watermark.expect("a watermark");
            (watermark.epoch(), watermark.number())
        }
        other => panic!("not proved: {other:?}"),
    }
}

/// Changing the Audit Plane, end to end on the Host's side: the old Audit Plane keeps the trail up
/// to the last checkpoint it acknowledged and refuses every write once its record lists it in
/// `history`; for the barrier's length nothing ships and nothing is lost, the records written
/// meanwhile kept by the Host; once the new one is reached, the trail is handed over from that
/// checkpoint, its handover record carried by its first batch, every record after it there,
/// acknowledged by the old one or not; the old one is released; `restore reconcile` reads every
/// security mutation, in order, across the two.
#[test]
fn sec_047_sec_027_a_trail_is_handed_over_from_the_last_checkpoint_the_old_one_acknowledged() {
    let record = record_naming(AUDIT, &[]);
    let w = world("handover-one", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    w.write();
    let pass = w.pass(&record);
    assert_eq!(pass.behind, 0, "{pass:?}");
    // Records past the checkpoint: the numbered ones leave under a seal of their own, the one after
    // them carries no number, and the old one acknowledges it unsealed.
    w.numbered(4..=5);
    assert_eq!(w.pass(&record).behind, 0);
    w.unnumbered();
    let pass = w.pass(&record);
    assert_eq!(pass.behind, 0, "{pass:?}");
    let (old_trail, ..) = w.kept_at(&w.plane);
    let sealed_at_old = w
        .kept_at(&w.plane)
        .2
        .last()
        .map(|seal| permguard_host::audit::checkpoint::read_unverified(seal).unwrap())
        .expect("a seal at the old one");
    assert!(old_trail.last_seq > sealed_at_old.last_seq);

    // The successor is named, the old one moved to the head of `history`.
    let next = second_plane(&w, "handover-one-next", SUCCESSOR);
    let succession = record_naming(SUCCESSOR, &[AUDIT]);
    w.platform.offer(succession.clone());
    w.engine.name_audit_plane(SUCCESSOR.to_owned());
    let link = Two::new(&w, &next);
    // The barrier: no token toward the new one yet. Nothing ships, nothing is lost.
    w.numbered(6..=6);
    let pass = link.pass(&succession);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    assert!(pass.waiting > 0 && pass.released.is_empty(), "{pass:?}");
    assert_eq!(
        w.kept_at(&w.plane).0.last_seq,
        old_trail.last_seq,
        "nothing more to the old one"
    );
    // The old one refuses every write, whatever a Host sends it.
    assert_eq!(
        code_of(w.ship_as(Shipper::Host, &first_record(&w, true))),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );

    // Past the barrier: the Host registers at the new one and hands its trails over.
    link.barrier
        .store(false, std::sync::atomic::Ordering::SeqCst);
    w.register_at(&next);
    w.numbered(7..=7);
    w.write();
    let pass = link.pass(&succession);
    assert_eq!((pass.behind, pass.waiting), (0, 0), "{pass:?}");
    assert_eq!(pass.released, vec![AUDIT.to_owned()]);
    let (handed, records, _) = w.kept_at(&next);
    assert_eq!(
        handed.first_seq,
        sealed_at_old.last_seq + 1,
        "the new one holds the trail from the record after the old one's last checkpoint"
    );
    assert!(matches!(
        &handed.start,
        crate::trail::Start::Handover { audit_plane, checkpoint, record: Some(_) }
            if audit_plane.as_str() == AUDIT && *checkpoint == w.kept_at(&w.plane).2.last().map(|seal| {
                permguard_host::audit::checkpoint::envelope_digest(seal).to_string()
            }).unwrap()
    ));
    let handovers = records
        .iter()
        .map(|bytes| permguard_host::audit::record::AuditRecord::decode(bytes).unwrap())
        .filter(|record| record.action == permguard_host::audit::HANDOVER)
        .count();
    assert_eq!(handovers, 1);
    // Every security mutation, from both Audit Planes, in order, through the handover.
    assert_eq!(proved(w.reconciled(&[&next, &w.plane])), (0, 7));
    // The new one alone cannot prove what came before the handover.
    assert!(matches!(
        w.reconciled(&[&next]),
        permguard_host::restore::reconcile::Outcome::Uncertain { .. }
    ));
}

/// A trail with more records between the old one's checkpoint and the handover than one batch
/// carries: the first batch at the new one carries the handover, which binds them all; the
/// handover's own record, met later in the trail's order, is the one the first batch announced.
#[test]
fn sec_047_a_trail_handed_over_with_several_batches_past_the_checkpoint() {
    let record = record_naming(AUDIT, &[]);
    let w = world("handover-many", AUDIT, record.clone());
    w.register();
    w.numbered(1..=1);
    w.write();
    assert_eq!(w.pass(&record).behind, 0);
    let next = second_plane(&w, "handover-many-next", SUCCESSOR);
    let succession = record_naming(SUCCESSOR, &[AUDIT]);
    w.platform.offer(succession.clone());
    w.engine.name_audit_plane(SUCCESSOR.to_owned());
    // More than a batch's records, written during the barrier.
    w.numbered(2..=1_205);
    let link = Two::new(&w, &next);
    let pass = link.pass(&succession);
    assert_eq!(pass.shipped, 0, "{pass:?}");
    link.barrier
        .store(false, std::sync::atomic::Ordering::SeqCst);
    w.register_at(&next);
    w.write();
    let pass = link.pass(&succession);
    assert_eq!((pass.behind, pass.waiting), (0, 0), "{pass:?}");
    // The zone's trail and the Host's own, each handed over once; the zone's in several batches.
    let handed = link.handed.lock().unwrap().clone();
    assert_eq!(
        handed.len(),
        3,
        "the zone's trail in two batches: {handed:?}"
    );
    assert_eq!(
        handed.iter().filter(|carried| **carried).count(),
        2,
        "{handed:?}"
    );
    assert_eq!(proved(w.reconciled(&[&w.plane, &next])), (0, 1_205));
}

/// A Host that missed two successions hands over from the last checkpoint its own Audit Plane
/// acknowledged straight to the active one: the Plane between holds nothing of its trails, and the
/// records it wrote for that one are bound by the handover too.
#[test]
fn sec_047_a_host_that_missed_two_successions_hands_over_to_the_active_one() {
    const BETWEEN: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    const ACTIVE: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2028";
    let record = record_naming(AUDIT, &[]);
    let w = world("handover-two", AUDIT, record.clone());
    w.register();
    w.numbered(1..=2);
    w.write();
    assert_eq!(w.pass(&record).behind, 0);
    // The Host follows the first succession, writes for that Audit Plane, and never reaches it.
    w.platform.offer(record_naming(BETWEEN, &[AUDIT]));
    w.engine.name_audit_plane(BETWEEN.to_owned());
    w.numbered(3..=3);
    // Then a second: the active one is two successions on.
    let active = second_plane(&w, "handover-two-active", ACTIVE);
    let twice = record_naming(ACTIVE, &[BETWEEN, AUDIT]);
    w.platform.offer(twice.clone());
    w.engine.name_audit_plane(ACTIVE.to_owned());
    w.numbered(4..=4);
    let link = Two::new(&w, &active);
    link.barrier
        .store(false, std::sync::atomic::Ordering::SeqCst);
    w.register_at(&active);
    w.write();
    let pass = link.pass(&twice);
    assert_eq!((pass.behind, pass.waiting), (0, 0), "{pass:?}");
    assert_eq!(pass.released, vec![BETWEEN.to_owned(), AUDIT.to_owned()]);
    assert!(matches!(
        &w.kept_at(&active).0.start,
        crate::trail::Start::Handover { audit_plane, .. } if audit_plane.as_str() == AUDIT
    ));
    assert_eq!(proved(w.reconciled(&[&active, &w.plane])), (0, 4));
}

/// SEC-048 on shipping (Resource profile; Audit Plane, Tenant: "a trail's resource names one
/// tenant"): a batch's tenant and zone are its trail's, read from the trail's resource in its one
/// canonical form. A batch naming another tenant or another zone than its trail's resource, or a
/// trail whose resource names another profile, none or `profile/*`, is refused before anything is
/// read, and nothing of it is kept or quarantined.
#[test]
fn sec_048_a_batch_whose_tenant_or_zone_is_not_its_trails_is_refused() {
    let record = record_naming(AUDIT, &[]);
    let w = world("sec-048", AUDIT, record);
    w.register();
    let call = w.call(&w.host_subject(), &["audit.ship"]);
    let refused = |batch: &Batch, why: &str| {
        let refusal = shipped_on(&w, &call, &call, &w.own.key, batch).expect_err(why);
        assert_eq!(
            refusal.code(),
            codes::common::INVALID_ARGUMENT,
            "{why}: {refusal:?}"
        );
    };

    // The Host's trail is filed under `platform`: an Account ID, or a tenant of before, is not it.
    for tenant in ["1048293746102938", "administration", "application"] {
        let mut other_tenant = first_record(&w, true);
        other_tenant.tenant = tenant.to_owned();
        refused(
            &other_tenant,
            "another tenant than the trail's resource names",
        );
    }

    let mut other_zone = first_record(&w, true);
    other_zone.zone = Some("01a1a166-5743-7014-b7bf-197ed0437363".to_owned());
    refused(&other_zone, "a zone the trail's resource does not name");

    let zone = "plane/control/tenant/platform/profile/native/zone/z1";
    for resource in [
        zone.replace("profile/native", "profile/other"),
        zone.replace("profile/native/", ""),
        zone.replace("profile/native", "profile/*"),
    ] {
        let mut batch = first_record(&w, true);
        batch.trail = format!("security:{resource}");
        batch.tenant = "platform".to_owned();
        batch.zone = Some("z1".to_owned());
        refused(&batch, &resource);
    }

    assert!(w.plane.store().host_trails(&w.host_id).unwrap().is_empty());
    assert!(w.plane.store().quarantined(&w.host_id).unwrap().is_empty());
}

/// Restore and clone (`audit_rollback`, D-943): a heartbeat's answer says what this Audit Plane
/// keeps of every trail stated, which the Host compares with what it was acknowledged; the trails
/// the Host reports rolled back show on its `audit hosts` view, with what was acknowledged and what
/// is kept.
#[test]
fn a_heartbeats_answer_says_what_is_kept_and_a_reported_rollback_shows_on_the_host() {
    let record = record_naming(AUDIT, &[]);
    let w = world("heartbeat-rollback", AUDIT, record.clone());
    w.register();
    w.write();
    w.pass(&record);
    let host_id = w.host_id.hyphenated();
    let kept = w.plane.host(&auditor(), &host_id).unwrap();
    let mut heads: Vec<TrailHead> = kept
        .trails
        .iter()
        .map(|trail| TrailHead {
            trail: format!("{}:{}", trail.class, trail.resource),
            plane_id: trail.plane_id.as_ref().map(|_| w.space),
            last_seq: Some(trail.last_seq),
            last_record: None,
            unreadable: false,
            checkpoint: None,
        })
        .collect();
    heads.push(TrailHead {
        trail: "operations:plane/control/tenant/platform".to_owned(),
        plane_id: Some(w.space),
        last_seq: Some(3),
        last_record: None,
        unreadable: false,
        checkpoint: None,
    });
    let heads = caught_up_sorted(heads);
    let ack = w
        .heartbeat_as(&w.heartbeat_of(AUDIT, heads.clone()))
        .expect("heard");
    assert_eq!(ack.kept.len(), heads.len(), "every trail stated: {ack:?}");
    for (head, kept) in heads.iter().zip(&ack.kept) {
        assert_eq!((&kept.trail, kept.plane_id), (&head.trail, head.plane_id));
        let expected = (head.last_seq != Some(3))
            .then_some(head.last_seq)
            .flatten();
        assert_eq!(kept.through, expected, "{}", head.trail);
    }
    assert!(
        w.plane
            .host(&auditor(), &host_id)
            .unwrap()
            .audit_rollback
            .is_empty()
    );

    let rolled = permguard_host::audit::ship::RolledBack {
        trail: heads[0].trail.clone(),
        plane_id: heads[0].plane_id,
        acknowledged: Some(9),
        kept: heads[0].last_seq,
    };
    w.heartbeat_as(&Heartbeat {
        audit_rollback: vec![rolled.clone()],
        ..w.heartbeat_of(AUDIT, heads.clone())
    })
    .expect("heard");
    let shown = w.plane.host(&auditor(), &host_id).unwrap().audit_rollback;
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert_eq!(
        (shown[0].acknowledged, shown[0].kept),
        (Some(9), rolled.kept)
    );
    assert_eq!(
        format!("{}:{}", shown[0].class, shown[0].resource),
        rolled.trail
    );
}

/// Key registration ("once the last holder's session has ended, closed or past its lease"),
/// D-941: a Host stopping gracefully sends its last heartbeat `stopping`, which ends every
/// `audit.ship` session of its boot here, its own and its spaces', so the next boot's registration
/// is no clone; another Host's sessions stay.
#[test]
fn a_host_stopping_gracefully_ends_the_sessions_of_its_boot() {
    let record = record_naming(AUDIT, &[]);
    let w = world("heartbeat-stopping", AUDIT, record.clone());
    w.register();
    w.write();
    let pass = w.pass(&record);
    assert!(pass.shipped > 0, "{pass:?}");
    let boot = w.host.identity.boot_id();
    let host_space = *permguard_host_core::ids::PlaneId::HOST.as_bytes();
    let store = w.plane.store();
    assert!(store.session(&w.space, &boot).unwrap().is_some());
    assert!(store.session(&host_space, &boot).unwrap().is_some());
    let other = Session {
        host_id: HostId::from_bytes([0x77; 16]),
        space: host_space,
        boot_id: [0x78; 16],
        expires_at: w.now() + 600,
    };
    store.open_session(&other, w.now()).unwrap();

    w.heartbeat_as(&Heartbeat {
        stopping: true,
        ..w.heartbeat_of(AUDIT, Vec::new())
    })
    .expect("heard");
    assert_eq!(store.session(&w.space, &boot).unwrap(), None);
    assert_eq!(store.session(&host_space, &boot).unwrap(), None);
    assert_eq!(
        store.session(&host_space, &other.boot_id).unwrap(),
        Some(other.expires_at),
        "another Host's session stays"
    );
}

/// An earlier `host.operations` key the Host no longer signs with, at `epoch`: a fresh key, and
/// what its Host's own registration carries of it (D-942), the identity of `binder` binding the
/// set at that epoch that `bound` publishes.
fn earlier_epoch(
    w: &World,
    epoch: u64,
    binder: &permguard_host::identity::Identity,
    bound: Option<&[u8]>,
) -> (
    permguard_host::membership::registration::record::EarlierEpoch,
    permguard_objects::crypto::suite::SigningKey,
) {
    use permguard_objects::crypto::suite::{SigningKey, Suite};
    let suite = Suite::Ed25519Sha256V1;
    let key = SigningKey::from_pkcs8(suite, &SigningKey::generate_pkcs8(suite).unwrap()).unwrap();
    let public = key.public_key().to_vec();
    let print =
        permguard_objects::crypto::thumbprint::jwk_thumbprint(suite, bound.unwrap_or(&public))
            .unwrap();
    let binding = permguard_host_core::statement::Binding {
        host_id: w.host_id,
        ring: HOST_OPERATIONS.to_owned(),
        epoch,
        key_set_digest: permguard_host::keys::ring::key_set_digest(
            HOST_OPERATIONS,
            epoch,
            suite,
            &[print.as_str()],
        )
        .unwrap(),
        suite,
        not_before: w.now(),
        not_after: w.now() + 86_400,
    };
    let envelope = binder
        .sign(
            permguard_core::domains::protected::HOST_RING_BINDING,
            binding.encode().unwrap(),
        )
        .unwrap();
    (
        permguard_host::membership::registration::record::EarlierEpoch {
            epoch,
            suite,
            keys: vec![public],
            binding: envelope,
        },
        key,
    )
}

/// The Host enrolled, then its own space registered with its `host.operations` key and `earlier`.
fn register_carrying(
    w: &World,
    earlier: Vec<permguard_host::membership::registration::record::EarlierEpoch>,
) -> Result<permguard_host::membership::registration::registrar::Registered, Refusal> {
    w.enroll();
    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let caller = w.call(&w.host_subject(), &["members.join"]);
    let challenge = w.plane.challenge(&caller).expect("a challenge");
    let (mut made, signers) = registration_body(
        &w.host,
        &w.own,
        &[&operations],
        Generation::Claim(1),
        None,
        challenge,
    );
    made.issued_at = w.now();
    made.expires_at = w.now() + 3600;
    made.earlier = earlier;
    let registration = signed(&w.host, &w.own, made, &signers);
    w.plane
        .register_keys(&caller, &w.own.key, registration.bytes())
}

/// A record of the Host's own trail at `seq` after `previous`, written for `audit_plane` under
/// the `host.operations` key of `epoch`.
fn own_record(
    w: &World,
    seq: u64,
    previous: Digest,
    facts: &[(&str, &str)],
    audit_plane: &str,
    epoch: u64,
) -> Vec<u8> {
    let action = if facts.is_empty() {
        "server.start"
    } else {
        crate::trail::HANDOVER_ACTION
    };
    let mut record = written(w, seq, previous, action, facts);
    record.audit_plane = Some(audit_plane.to_owned());
    record.key = Some(permguard_host::audit::record::RecordKey {
        purpose: HOST_OPERATIONS.to_owned(),
        epoch,
    });
    record.encode().unwrap()
}

/// The seal of the Host's own trail over `first..=last`, its last record `head`, after
/// `previous`, signed by `key` at `epoch`.
fn sealed_by(
    w: &World,
    key: &permguard_objects::crypto::suite::SigningKey,
    epoch: u64,
    (first, last): (u64, u64),
    head: &[u8],
    previous: Digest,
) -> Vec<u8> {
    let checkpoint = permguard_host::audit::checkpoint::Checkpoint {
        trail: format!("operations:{}", permguard_host::audit::HOST),
        period: "2027-01-15".to_owned(),
        first_seq: first,
        last_seq: last,
        head_digest: permguard_host::audit::record::digest_of(head),
        previous_checkpoint: previous,
        host_id: w.host_id,
        key_set_epoch: epoch,
        created_at: w.now(),
    };
    let print =
        permguard_objects::crypto::thumbprint::jwk_thumbprint(key.suite(), key.public_key())
            .unwrap();
    let kid = permguard_objects::crypto::thumbprint::kid(HOST_OPERATIONS, &print);
    permguard_objects::cose::Sign1::sign_with(
        key.suite(),
        permguard_core::domains::protected::AUDIT_CHECKPOINT,
        kid.as_bytes(),
        checkpoint.encode().unwrap(),
        |bytes| {
            key.sign(bytes)
                .map(|signature| signature.to_vec())
                .map_err(|e| e.to_string())
        },
    )
    .unwrap()
    .encode()
    .unwrap()
}

/// What the new Audit Plane receives of the Host's own trail handed over to it across a rotation:
/// records 3 and 4 past the old one's last checkpoint `checkpoint`, written under the earlier
/// epoch `old` and sealed by `old_key`; the handover, record 5; record 6 under the epoch signing
/// now; and the seal over 5 and 6, by `late` at `late_epoch`.
fn across_a_rotation(
    w: &World,
    checkpoint: &Digest,
    (old_key, old): (&permguard_objects::crypto::suite::SigningKey, u64),
    late: Option<(&permguard_objects::crypto::suite::SigningKey, u64)>,
) -> Batch {
    let now = w.ring.epoch();
    let checkpoint_text = checkpoint.to_string();
    let three = own_record(
        w,
        3,
        Digest::compute(b"the record 2 the old Audit Plane holds"),
        &[],
        AUDIT,
        old,
    );
    let four = own_record(
        w,
        4,
        permguard_host::audit::record::digest_of(&three),
        &[],
        AUDIT,
        old,
    );
    let before = sealed_by(w, old_key, old, (3, 4), &four, checkpoint.clone());
    let handover = own_record(
        w,
        5,
        permguard_host::audit::record::digest_of(&four),
        &[
            (crate::trail::HANDOVER_AUDIT_PLANE, AUDIT),
            (crate::trail::HANDOVER_CHECKPOINT, &checkpoint_text),
        ],
        SUCCESSOR,
        now,
    );
    let six = own_record(
        w,
        6,
        permguard_host::audit::record::digest_of(&handover),
        &[],
        SUCCESSOR,
        now,
    );
    let after = match late {
        Some((key, epoch)) => sealed_by(
            w,
            key,
            epoch,
            (5, 6),
            &six,
            permguard_host::audit::checkpoint::envelope_digest(&before),
        ),
        None => {
            use permguard_host::audit::checkpoint::CheckpointSigner as _;
            let mut checkpoint = permguard_host::audit::checkpoint::Checkpoint {
                trail: format!("operations:{}", permguard_host::audit::HOST),
                period: "2027-01-15".to_owned(),
                first_seq: 5,
                last_seq: 6,
                head_digest: permguard_host::audit::record::digest_of(&six),
                previous_checkpoint: permguard_host::audit::checkpoint::envelope_digest(&before),
                host_id: w.host_id,
                key_set_epoch: 0,
                created_at: w.now(),
            };
            w.ring.seal(&mut checkpoint).expect("sealed")
        }
    };
    Batch {
        audit_plane: Some(audit_id(SUCCESSOR)),
        trail: format!("operations:{}", permguard_host::audit::HOST),
        host_id: w.host_id,
        plane_id: None,
        tenant: "platform".to_owned(),
        zone: None,
        records: vec![three, four, handover.clone(), six],
        seals: vec![before, after],
        anchor: None,
        handover: Some(handover),
    }
}

/// D-942: across a rotation, the new Audit Plane receives seals and records of an earlier
/// `host.operations` epoch past the old one's last checkpoint. The Host's own registration
/// carries that epoch, proved by its identity's binding of it: they verify, and the trail is kept.
/// Without it they go to the quarantine; and the carried key verifies nothing after the handover,
/// a seal of it past the handover quarantined: it never signs anything new.
#[test]
fn sec_047_a_handover_across_a_rotation_carries_the_earlier_epoch_to_verify_what_it_sealed() {
    let record = record_naming(SUCCESSOR, &[AUDIT]);
    let checkpoint = Digest::compute(b"the last checkpoint the old Audit Plane acknowledged");
    let w = world("earlier", SUCCESSOR, record.clone());
    let now = w.ring.epoch();
    assert!(now >= 1, "a ring signs from its first epoch");
    let old = now - 1;
    let (carried, old_key) = earlier_epoch(&w, old, &w.host.identity, None);
    register_carrying(&w, vec![carried]).expect("the Host registers, carrying the earlier epoch");
    let ack = w
        .ship_as(
            Shipper::Host,
            &across_a_rotation(&w, &checkpoint, (&old_key, old), None),
        )
        .expect("the earlier epoch verifies what it sealed before the handover");
    assert_eq!(ack.through, Some(6));
    let trail = &w
        .plane
        .trails(&auditor(), "platform", None, None)
        .unwrap()
        .trails[0];
    let export = w
        .plane
        .export(&auditor(), "platform", &trail.digest)
        .unwrap();
    assert_eq!(export.records.len(), 4);
    assert_eq!(export.checkpoints.len(), 2);

    // The carried key seals nothing after the handover.
    let late = world("earlier-late", SUCCESSOR, record.clone());
    let (carried, old_key) = earlier_epoch(&late, old, &late.host.identity, None);
    register_carrying(&late, vec![carried]).expect("registers");
    let refused = late.ship_as(
        Shipper::Host,
        &across_a_rotation(&late, &checkpoint, (&old_key, old), Some((&old_key, old))),
    );
    assert_eq!(code_of(refused), codes::common::FORGED);

    // Not carried: the earlier epoch's seal verifies under no key registered here.
    let bare = world("earlier-bare", SUCCESSOR, record);
    let (_, old_key) = earlier_epoch(&bare, old, &bare.host.identity, None);
    register_carrying(&bare, Vec::new()).expect("registers");
    let refused = bare.ship_as(
        Shipper::Host,
        &across_a_rotation(&bare, &checkpoint, (&old_key, old), None),
    );
    assert_eq!(code_of(refused), codes::common::FORGED);
}

/// D-942: an earlier epoch is proved by the identity the Host enrolled with, over the very keys it
/// carries: one bound by another identity, or a binding over another set, is refused, nothing
/// registered; and an earlier epoch is carried by the Host's own space alone, below the epoch it
/// signs with now.
#[test]
fn a_forged_binding_of_an_earlier_epoch_is_refused() {
    let record = record_naming(SUCCESSOR, &[AUDIT]);
    let w = world("earlier-forged", SUCCESSOR, record);
    let old = w.ring.epoch() - 1;
    let stranger = permguard_host::membership::registration::testing::TestHost::of(
        scratch("earlier-stranger"),
        "permguard://cluster.local/global/local-region",
    );
    let (by_another, _) = earlier_epoch(&w, old, &stranger.identity, None);
    assert_eq!(
        code_of(register_carrying(&w, vec![by_another])),
        codes::common::FORBIDDEN
    );
    let (other, _) = earlier_epoch(&w, old, &w.host.identity, None);
    let (mut swapped, _) = earlier_epoch(&w, old, &w.host.identity, None);
    swapped.keys = other.keys;
    assert_eq!(
        code_of(register_carrying(&w, vec![swapped])),
        codes::common::FORBIDDEN
    );
    assert!(
        w.plane
            .store()
            .registered(&w.host_id, None)
            .unwrap()
            .is_none(),
        "nothing registered"
    );
    // Below the epoch signing now, and the Host's own space alone: refused by every reader, the
    // coordinator's decoding included.
    let operations = RingKey(
        Arc::clone(&w.ring),
        permguard_host::composition::HOST_OPERATIONS.as_str(),
    );
    let (ahead, _) = earlier_epoch(&w, w.ring.epoch(), &w.host.identity, None);
    let (mut made, signers) = registration_body(
        &w.host,
        &w.own,
        &[&operations],
        Generation::Claim(1),
        None,
        "c".repeat(43),
    );
    made.earlier = vec![ahead];
    let signers: Vec<&dyn permguard_host::membership::registration::record::Countersigner> =
        signers.iter().map(AsRef::as_ref).collect();
    let refused = permguard_host::membership::registration::record::Registration::sign(
        made,
        &w.host.identity,
        &permguard_host::membership::registration::testing::Countersigning(
            &w.own.credential,
            w.own.key.thumbprint().to_owned(),
        ),
        &signers,
    )
    .expect_err("an earlier epoch is below the one signing now");
    assert!(refused.0.contains("below"), "{}", refused.0);
    let (carried, _) = earlier_epoch(&w, old, &w.host.identity, None);
    let (mut made, signers) = registration_body(
        &w.host,
        &w.billing,
        &[],
        Generation::Claim(1),
        None,
        "c".repeat(43),
    );
    made.earlier = vec![carried];
    let signers: Vec<&dyn permguard_host::membership::registration::record::Countersigner> =
        signers.iter().map(AsRef::as_ref).collect();
    let refused = permguard_host::membership::registration::record::Registration::sign(
        made,
        &w.host.identity,
        &permguard_host::membership::registration::testing::Countersigning(
            &w.billing.credential,
            w.billing.key.thumbprint().to_owned(),
        ),
        &signers,
    )
    .expect_err("only the Host's own space carries earlier epochs");
    assert!(refused.0.contains("own space"), "{}", refused.0);
}

/// D-892: a restored Authority Plane's export is read by the recovery principal
/// `auditPlane.recovery` names for its Host, by its certificate and no token: the trails of that
/// Host's Authority Plane space alone. No certificate, another certificate, or the recovery
/// principal of another Host is refused; a Host with no Authority Plane registered here has
/// nothing to read.
#[test]
fn a_restored_authority_planes_export_is_read_by_its_recovery_principal_alone() {
    let fingerprint = "ab".repeat(32);
    let host = |host_id: &HostId| {
        PermguardId::parse(&format!(
            "permguard://cluster.local/global/local-region/platform/host/{}",
            host_id.hyphenated()
        ))
        .unwrap()
    };
    let probe = world("recovery-probe", AUDIT, record_naming(AUDIT, &[]));
    let w = world_of(
        "recovery",
        AUDIT,
        record_naming(AUDIT, &[]),
        Options {
            recovery: vec![
                permguard_core::planes::settings::RecoveryPrincipal {
                    host: host(&probe.host_id),
                    fingerprint: "cd".repeat(32),
                },
                permguard_core::planes::settings::RecoveryPrincipal {
                    // Another Host, never registered here: a UUID v7 like every `host_id`.
                    host: host(&HostId::from_bytes([
                        0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x11,
                    ])),
                    fingerprint: fingerprint.clone(),
                },
            ],
            ..Options::default()
        },
        |store| store,
    );
    let host_id = w.host_id.hyphenated();
    assert_eq!(
        code_of(w.plane.recovering(None, &host_id)),
        codes::common::UNAUTHENTICATED,
        "no certificate shown"
    );
    assert_eq!(
        code_of(w.plane.recovering(Some(&"ef".repeat(32)), &host_id)),
        codes::common::UNAUTHENTICATED,
        "a certificate no recovery principal holds"
    );
    assert_eq!(
        code_of(w.plane.recovering(Some(&fingerprint), &host_id)),
        codes::common::FORBIDDEN,
        "the recovery principal of another Host"
    );
    let w = world_of(
        "recovery-own",
        AUDIT,
        record_naming(AUDIT, &[]),
        Options {
            recovery: vec![permguard_core::planes::settings::RecoveryPrincipal {
                host: host(&probe.host_id),
                fingerprint: fingerprint.clone(),
            }],
            ..Options::default()
        },
        |store| store,
    );
    // Another world is another Host: its recovery principal reads its own Host only.
    assert_eq!(
        code_of(
            w.plane
                .recovering(Some(&fingerprint.to_uppercase()), &host_id)
        ),
        codes::common::FORBIDDEN
    );
    let recovering = w
        .plane
        .recovering(
            Some(&fingerprint.to_uppercase()),
            &probe.host_id.hyphenated(),
        )
        .expect("the recovery principal of the Host named");
    assert_eq!(
        code_of(w.plane.recovery_export(&recovering)),
        codes::common::NOT_FOUND,
        "a Host with no Authority Plane registered here"
    );
}

/// SEC-027, `recovery_uncertain` (`req1-iam-community.md` Restore and clone): a Host that lost a day
/// not shipped leaves the numbers of its space ending early at the Audit Plane, no number missing.
/// What the Audit Plane shows, the gap in its quarantine, the trail behind what the Host stated, and
/// the rollback it reported, each leaves the space uncertain; the day put back, and its trail whole
/// at the Audit Plane, the space reconciles through its last number, the gap kept as evidence.
#[test]
fn sec_027_a_space_whose_trail_lost_its_last_days_is_uncertain_until_it_is_whole() {
    use permguard_host::restore::reconcile::Outcome;
    let record = record_naming(AUDIT, &[]);
    let w = world("reconcile-short", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    w.engine.sweep().expect("sealed");
    assert_eq!(w.pass(&record).behind, 0);
    let mut lost = std::path::PathBuf::new();
    for number in 4..=5 {
        w.next_day();
        w.numbered(number..=number);
        w.engine.sweep().expect("sealed");
        if number == 4 {
            lost = w.day_of_the_zone(w.now());
        }
    }
    let day = std::fs::read(&lost).expect("the day of number 4");
    std::fs::remove_file(&lost).expect("the day is lost");
    let pass = w.pass(&record);
    assert_eq!((pass.shipped, pass.stuck), (0, 1), "{pass:?}");
    let zone = format!("security:{ZONE}");
    let head = TrailHead {
        trail: zone.clone(),
        plane_id: Some(w.space),
        last_seq: Some(4),
        last_record: Some(*w.zone_state().previous.raw()),
        unreadable: false,
        checkpoint: None,
    };
    w.heartbeat_as(&Heartbeat {
        audit_rollback: pass.rolled_back,
        ..w.heartbeat_of(AUDIT, vec![head.clone()])
    })
    .expect("heard");
    assert_eq!(
        proved(w.reconciled(&[&w.plane])),
        (0, 3),
        "from the records alone, nothing shows that 4 and 5 were made"
    );
    let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
    let digest = w.kept_at(&w.plane).0.digest();
    assert_eq!(host.gaps.len(), 1, "{host:?}");
    assert_eq!(host.gaps[0].trail, digest);
    assert_eq!((host.gaps[0].from_seq, host.gaps[0].to_seq), (3, 3));
    assert_eq!(host.behind.len(), 1, "{host:?}");
    assert_eq!(host.behind[0].host_last_seq, Some(4));
    assert_eq!(host.audit_rollback.len(), 1, "{host:?}");
    assert_eq!(host.audit_rollback[0].acknowledged, Some(2));
    let shown = w.shown();
    assert_eq!(shown.len(), 3, "{shown:?}");
    for shown in shown {
        let outcome = w.reconciled_with(&[&w.plane], std::slice::from_ref(&shown));
        assert!(
            matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("0.3")),
            "{shown:?}: {outcome:?}"
        );
    }

    std::fs::write(&lost, day).expect("put back");
    while w.pass(&record).shipped > 0 {}
    w.heartbeat_as(&w.heartbeat_of(AUDIT, vec![head]))
        .expect("heard");
    let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
    assert!(
        host.behind.is_empty() && host.audit_rollback.is_empty(),
        "{host:?}"
    );
    assert_eq!(host.gaps.len(), 1, "the evidence stays: {host:?}");
    assert_eq!(
        proved(w.reconciled_with(&[&w.plane], &w.shown())),
        (0, 5),
        "the last record of the batch refused for the gap is held"
    );
    // The same gap of which nothing says the record: what stands there may be another one.
    let mut unnamed = w.shown();
    unnamed[0].record = None;
    let outcome = w.reconciled_with(&[&w.plane], &unnamed);
    assert!(matches!(outcome, Outcome::Uncertain { .. }), "{outcome:?}");
}

/// What a backup of the Host's volume holds of its audit: the trails and the acknowledgements.
struct Backup {
    aside: std::path::PathBuf,
    /// The last number of the space, and its trail, as the snapshot knows them.
    last: u64,
    known: Vec<permguard_host::restore::reconcile::Known>,
}

const HELD: [&str; 3] = ["host/audit", "spaces", "host/shipped.cbor"];

fn copied(from: &std::path::Path, to: &std::path::Path) {
    if from.is_dir() {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            copied(&entry.path(), &to.join(entry.file_name()));
        }
    } else if from.is_file() {
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, to).unwrap();
    }
}

impl World {
    /// The zone's trail as the Host holds it.
    fn zone_state(&self) -> permguard_host::audit::trail::State {
        self.engine
            .trail_state(&(None, Class::Security, ZONE.to_owned()))
            .expect("read")
            .expect("written")
    }

    /// A backup of the Host taken now, `last` the last number of its space.
    fn backup(&self, name: &str, last: u64) -> Backup {
        let aside = scratch(name);
        for held in HELD {
            copied(&self.volume.root().join(held), &aside.join(held));
        }
        let state = self.zone_state();
        Backup {
            aside,
            last,
            known: vec![permguard_host::restore::reconcile::Known {
                name: format!("security:{ZONE}"),
                checkpoint: state.last_checkpoint.map(|seal| seal.digest),
                acknowledged: None,
                last: Some((state.next_seq - 1, state.previous)),
                judged: None,
            }],
        }
    }

    /// The Host restored from `backup` and started again.
    fn restore(&mut self, backup: &Backup, record: &PlatformRecord) {
        for held in HELD {
            let held = self.volume.root().join(held);
            if held.is_dir() {
                std::fs::remove_dir_all(held).unwrap();
            } else if held.is_file() {
                std::fs::remove_file(held).unwrap();
            }
        }
        for held in HELD {
            copied(&backup.aside.join(held), &self.volume.root().join(held));
        }
        self.start(record);
    }

    /// The Host's audit opened again, as a start opens it.
    fn start(&mut self, record: &PlatformRecord) {
        self.engine = Arc::new(
            Engine::with_registry(
                &self.volume,
                REGISTRY,
                Stamp {
                    host_id: self.host_id,
                    boot_id: [3; 16],
                    build: "9.9.9".to_owned(),
                    config_revision: Digest::compute(b"settings"),
                },
                Arc::clone(&self.time),
                None,
            )
            .expect("opens"),
        );
        self.engine
            .seal_with(Arc::clone(&self.ring)
                as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
        self.engine
            .name_audit_plane(record.audit().identifier.to_string());
        self.shipping = self.shipping_now();
    }

    /// The shipping of the Host as its volume stands.
    fn shipping_now(&self) -> Shipping {
        Shipping::new(
            Arc::clone(&self.engine),
            Arc::new(VolumeShipped::new(self.volume.root())) as Arc<dyn ShippedStore>,
            self.host_id,
        )
    }

    /// A pass, then the heartbeat that follows it: every trail as the pass read it.
    fn pass_and_state(
        &self,
        record: &PlatformRecord,
        restored_at: Option<u64>,
    ) -> permguard_host::audit::ship::Pass {
        let pass = self.pass(record);
        self.heartbeat_as(&Heartbeat {
            restored_at,
            ..self.heartbeat_of(AUDIT, pass.heads.clone())
        })
        .expect("heard");
        pass
    }

    /// What the Audit Plane shows missing of the zone's trail, as `restore reconcile` reads it from
    /// the Host's view.
    fn shown(&self) -> Vec<permguard_host::restore::reconcile::Shortfall> {
        use permguard_host::restore::reconcile::{Finding, Shortfall};
        let host = self
            .plane
            .host(&auditor(), &self.host_id.hyphenated())
            .unwrap();
        let zone = self.kept_at(&self.plane).0.digest();
        let shown = |through, record: Option<&String>, finding, shown: String| Shortfall {
            trail: Some(format!("security:{ZONE}")),
            through,
            record: record.map(|record| Digest::parse(record).unwrap()),
            finding,
            shown,
        };
        let gaps = host.gaps.iter().filter(|gap| gap.trail == zone);
        let forks = host.forks.iter().filter(|fork| fork.trail == zone);
        let behind = host.behind.iter().filter(|behind| behind.trail == zone);
        let rolled = host.audit_rollback.iter().filter(|of| of.resource == ZONE);
        gaps.map(|gap| {
            shown(
                gap.through_seq,
                gap.through_record.as_ref(),
                Finding::TrailGap,
                format!("{gap:?}"),
            )
        })
        .chain(forks.map(|fork| shown(None, None, Finding::TrailForked, format!("{fork:?}"))))
        .chain(behind.map(|behind| {
            shown(
                behind.host_last_seq,
                behind.host_last_record.as_ref(),
                Finding::TrailBehind,
                format!("{behind:?}"),
            )
        }))
        .chain(
            rolled.map(|rolled| shown(None, None, Finding::AuditRollback, format!("{rolled:?}"))),
        )
        .collect()
    }

    /// What `restore reconcile` answers for the Host restored from `backup`, the Audit Plane
    /// showing `shortfalls`.
    fn reconciled_from(
        &self,
        backup: &Backup,
        shortfalls: &[permguard_host::restore::reconcile::Shortfall],
    ) -> permguard_host::restore::reconcile::Outcome {
        self.judged(
            &[&self.plane],
            permguard_core::security::SecuritySeq::new(0, backup.last),
            &backup.known,
            shortfalls,
        )
    }
}

/// Restore and clone: a Host restored twice from one backup. The mutation made between the two is
/// refused as a fork of the first life, which goes on past it; lost with the volume, it is never
/// answered `reconciled`, whether the second life was shorter than the first or longer, by what the
/// Host stated last alone and by the fork alone.
#[test]
fn a_mutation_made_between_two_restores_from_one_backup_is_never_reconciled_away() {
    use permguard_host::restore::reconcile::Outcome;
    let record = record_naming(AUDIT, &[]);
    for longer in [false, true] {
        let mut w = world(&format!("restored-twice-{longer}"), AUDIT, record.clone());
        w.register();
        w.numbered(1..=3);
        assert_eq!(w.pass_and_state(&record, None).behind, 0);
        let backup = w.backup(&format!("restored-twice-{longer}-backup"), 3);
        w.numbered(4..=5);
        w.unnumbered();
        assert_eq!(w.pass_and_state(&record, None).behind, 0);

        w.restore(&backup, &record);
        assert!(
            matches!(
                w.reconciled_from(&backup, &w.shown()),
                Outcome::Proved { ref mutations, .. } if mutations.len() == 2
            ),
            "the first restore reconciles to 5"
        );
        // Settled, the Host serves again, and what it writes is refused as a fork.
        w.numbered(6..=6);
        for _ in 0..if longer { 5 } else { 0 } {
            w.unnumbered();
        }
        let pass = w.pass_and_state(&record, Some(START as u64 + 1));
        assert_eq!((pass.shipped, pass.stuck), (0, 1), "{pass:?}");

        w.restore(&backup, &record);
        let shown = w.shown();
        assert_eq!(
            shown.len(),
            2,
            "the fork, and what the Host stated: {shown:?}"
        );
        for shown in shown {
            let outcome = w.reconciled_from(&backup, std::slice::from_ref(&shown));
            assert!(
                matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("0.5")),
                "{shown:?}: {outcome:?}"
            );
        }
    }
}

/// A backup taken after a forked life holds a checkpoint the Audit Plane never kept: `Uncertain`,
/// naming the trail and the fork, for the operator to settle, and the trail alone when no fork is
/// shown. What the first life wrote past the fork, sealed, is held past what is proved, numbers the
/// snapshot's own records took included.
#[test]
fn a_backup_taken_after_a_forked_life_is_uncertain_and_names_the_fork() {
    use permguard_host::restore::reconcile::{Finding, Outcome, Standing};
    let record = record_naming(AUDIT, &[]);
    let mut w = world("forked-life", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    assert_eq!(w.pass_and_state(&record, None).behind, 0);
    let first = w.backup("forked-life-first", 3);
    w.numbered(4..=5);
    assert_eq!(w.pass_and_state(&record, None).behind, 0);
    w.restore(&first, &record);
    w.numbered(6..=6);
    assert_eq!(w.pass_and_state(&record, Some(START as u64 + 1)).stuck, 1);
    let second = w.backup("forked-life-second", 6);
    w.restore(&second, &record);

    let shown = w.shown();
    let outcome = w.reconciled_from(&second, &shown);
    assert!(
        matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. }
            if why.contains(&format!("security:{ZONE}")) && why.contains("ForkView")),
        "{outcome:?}"
    );
    let Outcome::Uncertain {
        found,
        proved,
        mutations,
    } = outcome
    else {
        unreachable!()
    };
    assert_eq!(found.finding, Finding::TrailForked);
    assert_eq!(proved.map(|seq| seq.number()), Some(6));
    let held = mutations.iter();
    assert_eq!(
        held.map(|held| (held.seq.number(), held.standing))
            .collect::<Vec<_>>(),
        [(4, Standing::Past), (5, Standing::Past)]
    );
    let others: Vec<_> = shown
        .into_iter()
        .filter(|shown| shown.finding != Finding::TrailForked)
        .collect();
    let outcome = w.reconciled_from(&second, &others);
    assert!(
        matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. }
            if why.contains(&format!("security:{ZONE}")) && !why.contains("ForkView")),
        "{outcome:?}"
    );
}

/// Restore and clone: a backup of a second life taken before its next seal holds the newest
/// checkpoint the Audit Plane holds too, and numbers it took itself. What the first life recorded
/// at those numbers is of another history: uncertain, each named, nothing after them proved.
#[test]
fn sec_027_a_number_the_snapshot_reached_and_does_not_hold_is_never_passed_over() {
    use permguard_host::restore::reconcile::{Finding, Outcome, Standing};
    let record = record_naming(AUDIT, &[]);
    let mut w = world("reached-number", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    assert_eq!(w.pass_and_state(&record, None).behind, 0);
    let first = w.backup("reached-number-first", 3);
    w.numbered(4..=5);
    assert_eq!(w.pass_and_state(&record, None).behind, 0);
    w.restore(&first, &record);
    w.numbered(4..=4);
    let second = w.backup("reached-number-second", 4);
    w.restore(&second, &record);

    let outcome = w.reconciled_from(&second, &w.shown());
    let Outcome::Uncertain {
        found,
        proved,
        mutations,
    } = outcome
    else {
        panic!("not uncertain: {outcome:?}")
    };
    assert_eq!(found.finding, Finding::TrailForked, "{found:?}");
    assert!(found.why.contains("0.4"), "{found:?}");
    assert_eq!(proved.map(|seq| seq.number()), Some(4));
    let held: Vec<_> = mutations
        .iter()
        .map(|held| (held.seq.number(), held.standing))
        .collect();
    assert_eq!(held, [(4, Standing::Past), (5, Standing::Past)]);

    // The first life's own snapshot at the same number is proved to its end.
    w.restore(&first, &record);
    let outcome = w.reconciled_from(&first, &w.shown());
    assert!(
        matches!(&outcome, Outcome::Proved { mutations, .. } if mutations.len() == 2),
        "{outcome:?}"
    );
}

/// Restore and clone: a space restored and not reconciled ships nothing and is stated by no
/// heartbeat, so nothing it writes covers what the Audit Plane was told of it before, the Host's
/// other space and its own trail going on; once settled, everything it holds ships.
#[test]
fn a_space_not_reconciled_ships_nothing_that_would_cover_what_it_lost() {
    use permguard_host::restore::reconcile::Outcome;
    let record = record_naming(AUDIT, &[]);
    for settling in [Shipper::Space([0; 16]), Shipper::Host] {
        let own = settling == Shipper::Host;
        let mut w = world(&format!("unreconciled-{own}"), AUDIT, record.clone());
        let settling = if own {
            settling
        } else {
            Shipper::Space(w.space)
        };
        w.register();
        w.numbered(1..=3);
        w.write();
        assert_eq!(w.pass_and_state(&record, None).behind, 0);
        let backup = w.backup(&format!("unreconciled-{own}-backup"), 3);
        // Number 4 is stated and never kept: the Audit Plane was down, and the volume is lost.
        w.numbered(4..=4);
        w.heartbeat_as(&w.heartbeat_of(AUDIT, w.shipping.heads().expect("the heads")))
            .expect("heard");
        w.restore(&backup, &record);
        w.shipping = w.shipping_now().unreconciled(BTreeSet::from([settling]));
        // Started before its reconcile, it writes more than what was lost, and a day passes.
        w.next_day();
        w.unnumbered();
        w.write();
        let pass = w.pass_and_state(&record, Some(START as u64 + 1));
        assert_eq!(pass.behind, 0, "{pass:?}");
        let went: BTreeSet<Shipper> = pass
            .acknowledged
            .iter()
            .map(|(space, _)| space.map_or(Shipper::Host, Shipper::Space))
            .collect();
        let all = BTreeSet::from([Shipper::Host, Shipper::Space(w.space)]);
        let others: BTreeSet<Shipper> = all.iter().copied().filter(|of| *of != settling).collect();
        assert_eq!(went, others, "{pass:?}");
        assert!(
            pass.heads
                .iter()
                .all(|head| head.plane_id.map_or(Shipper::Host, Shipper::Space) != settling),
            "{pass:?}"
        );
        if !own {
            let outcome = w.reconciled_from(&backup, &w.shown());
            assert!(
                matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("0.3")),
                "{outcome:?}"
            );
        }

        w.start(&record);
        let pass = w.pass(&record);
        assert_eq!(pass.behind, 0, "settled, it ships: {pass:?}");
        let went: Vec<bool> = pass
            .acknowledged
            .iter()
            .map(|(space, _)| space.map_or(Shipper::Host, Shipper::Space) == settling)
            .collect();
        assert!(
            !went.is_empty() && went.iter().all(|settled| *settled),
            "{pass:?}"
        );
    }
}

/// Audit Plane, Heartbeat: what the Host writes and seals while a pass runs is not in what the
/// heartbeat after it states, so nothing shows missing of a Host that shipped all it had, nor
/// while the next pass has shipped it and its heartbeat is not heard yet.
#[test]
fn a_record_or_a_seal_made_during_a_pass_leaves_nothing_behind() {
    let record = record_naming(AUDIT, &[]);
    let w = world("busy", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    let pass = w.pass(&record);
    assert_eq!(pass.behind, 0, "{pass:?}");
    w.unnumbered();
    w.engine.sweep().expect("sealed");
    let state = |heads: Vec<TrailHead>| {
        w.heartbeat_as(&w.heartbeat_of(AUDIT, heads))
            .expect("heard");
    };
    state(pass.heads);
    assert_eq!(proved(w.reconciled_with(&[&w.plane], &w.shown())), (0, 3));

    // The next pass ships them, and its heartbeat is not heard yet.
    let pass = w.pass(&record);
    assert!(pass.shipped > 0 && pass.behind == 0, "{pass:?}");
    assert_eq!(proved(w.reconciled_with(&[&w.plane], &w.shown())), (0, 3));
    state(pass.heads);

    // What the Host holds and has not shipped, stated as it is, is what the test above excludes.
    w.unnumbered();
    state(w.shipping.heads().expect("the heads"));
    let shown = w.shown();
    assert_eq!(shown.len(), 1, "{shown:?}");
}

/// The numbers a pass ships are sealed in every trail that reads: a trail whose day is damaged
/// stops the sealing of none of the others, in a pass and as the process stops.
#[test]
fn a_damaged_trail_stops_the_sealing_of_no_other() {
    const OTHER: &str = "plane/control/tenant/platform/profile/native/zone/z2";
    let record = record_naming(AUDIT, &[]);
    for (at, damaged) in [ZONE, OTHER].into_iter().enumerate() {
        for stopping in [false, true] {
            let w = world(&format!("damaged-{at}-{stopping}"), AUDIT, record.clone());
            w.register();
            w.numbered_in(ZONE, 1);
            w.numbered_in(OTHER, 2);
            assert_eq!(w.pass(&record).behind, 0);
            let digest = permguard_host::audit::trail::resource_digest(damaged);
            let day = w.day_of_the_zone(w.now());
            let day = day
                .parent()
                .and_then(std::path::Path::parent)
                .unwrap()
                .join(digest)
                .join(day.file_name().unwrap());
            let mut bytes = std::fs::read(&day).expect("the day");
            bytes[0] ^= 0xff;
            std::fs::write(&day, bytes).expect("damaged");
            let whole = if damaged == ZONE { OTHER } else { ZONE };
            w.numbered_in(ZONE, 3);
            w.numbered_in(OTHER, 4);
            if stopping {
                w.engine.seal_on_stop();
            } else {
                w.pass(&record);
            }
            let state = w
                .engine
                .trail_state(&(None, Class::Security, whole.to_owned()))
                .expect("read")
                .expect("written");
            let sealed = state.last_checkpoint.expect("sealed").last_seq;
            assert_eq!(sealed + 1, state.next_seq, "{damaged} {stopping}");
        }
    }
}

/// A trail refused at one fork is sent again, and longer, at every pass: the quarantine keeps the
/// first batch of it, so the Host's quota is left to its other trails, and every later one is
/// refused the same way.
#[test]
fn a_forked_trail_leaves_one_entry_in_the_quarantine() {
    let record = record_naming(AUDIT, &[]);
    let mut w = world("one-fork", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    assert_eq!(w.pass(&record).behind, 0);
    let backup = w.backup("one-fork-backup", 3);
    w.numbered(4..=5);
    assert_eq!(w.pass(&record).behind, 0);
    w.restore(&backup, &record);
    for _ in 0..4 {
        w.unnumbered();
        w.wall.jump(10);
        let pass = w.pass(&record);
        let codes: Vec<&str> = pass
            .refused
            .iter()
            .map(|(_, refusal)| refusal.code)
            .collect();
        assert_eq!(codes, [codes::stream::STREAM_FORKED]);
    }
    let kept = w.plane.store().quarantined(&w.host_id).unwrap();
    assert_eq!(kept.len(), 1, "{kept:?}");
}

/// Two lives of a Host restored twice from one backup fork from the trail kept at one sequence: the
/// quarantine keeps the first batch of each.
#[test]
fn two_lives_forking_at_one_sequence_leave_an_entry_each() {
    let record = record_naming(AUDIT, &[]);
    let mut w = world("two-forks", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    assert_eq!(w.pass(&record).behind, 0);
    let backup = w.backup("two-forks-backup", 3);
    w.numbered(4..=5);
    assert_eq!(w.pass(&record).behind, 0);
    for life in 1..=2 {
        w.restore(&backup, &record);
        for _ in 0..3 {
            w.wall.jump(10);
            w.unnumbered();
            assert_eq!(w.pass(&record).stuck, 1);
        }
        let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
        assert!(host.forks.iter().all(|fork| fork.at_seq == 3), "{host:?}");
        assert_eq!(host.forks.len(), life, "{host:?}");
    }
}

/// A gap is covered by the last record the trail was seen to go to, not by the one before the batch
/// refused: the days lost and shipped again on their own leave what followed them missing.
#[test]
fn a_gap_is_covered_by_the_last_record_shown_past_it() {
    use permguard_host::restore::reconcile::Outcome;
    let record = record_naming(AUDIT, &[]);
    let mut w = world("gap-through", AUDIT, record.clone());
    w.register();
    w.numbered(1..=3);
    assert_eq!(w.pass(&record).behind, 0);
    w.next_day();
    w.numbered(4..=4);
    w.engine.sweep().expect("sealed");
    let lost = w.day_of_the_zone(w.now());
    let day = std::fs::read(&lost).expect("the day of number 4");
    std::fs::remove_file(&lost).expect("the day is lost");
    w.next_day();
    let mut after = Vec::new();
    for number in 5..=6 {
        w.numbered(number..=number);
        w.engine.sweep().expect("sealed");
        after.push(w.zone_state().previous.to_string());
        // A process sends what follows a loss once: each started again shows how far it goes now.
        w.start(&record);
        assert_eq!(w.pass(&record).stuck, 1);
        let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
        assert_eq!(host.gaps.len(), 1, "one entry, the longest: {host:?}");
        assert_eq!(host.gaps[0].through_record.as_ref(), after.last());
    }

    // The Host lost what followed, and ships the day put back alone.
    let followed = w.day_of_the_zone(w.now());
    let rest = std::fs::read(&followed).expect("the day of 5 and 6");
    std::fs::remove_file(&followed).expect("lost");
    std::fs::write(&lost, day).expect("put back");
    while w.pass(&record).shipped > 0 {}
    let outcome = w.reconciled_with(&[&w.plane], &w.shown());
    assert!(
        matches!(&outcome, Outcome::Uncertain { found: Found { why, .. }, .. } if why.contains("0.4")),
        "{outcome:?}"
    );
    std::fs::write(&followed, rest).expect("put back");
    while w.pass(&record).shipped > 0 {}
    assert_eq!(proved(w.reconciled_with(&[&w.plane], &w.shown())), (0, 6));
}

/// A Host that lost the first day of a trail nothing was ever acknowledged of sends its evidence
/// alone, once: the Audit Plane that holds nothing of the trail keeps one gap, not one for the
/// question it never needed too.
#[test]
fn the_first_day_lost_leaves_one_gap_in_the_quarantine() {
    let record = record_naming(AUDIT, &[]);
    let w = world("lost-first", AUDIT, record.clone());
    w.register();
    w.numbered(1..=1);
    w.engine.sweep().expect("sealed");
    let first = w.zone_state().previous;
    std::fs::remove_file({
        let lost = w.day_of_the_zone(w.now());
        w.next_day();
        w.numbered(2..=2);
        w.engine.sweep().expect("sealed");
        lost
    })
    .expect("the day is lost");
    for _ in 0..3 {
        w.pass(&record);
    }
    let kept: Vec<crate::store::Reason> = w
        .plane
        .store()
        .quarantined(&w.host_id)
        .unwrap()
        .into_iter()
        .map(|quarantined| quarantined.reason)
        .collect();
    assert_eq!(
        kept,
        [crate::store::Reason::Gap {
            trail: format!("security:{ZONE}"),
            space: Some(w.space),
            from_seq: 0,
            to_seq: 0,
            to_record: Some(first.to_string()),
            through: Some((1, w.zone_state().previous.to_string())),
        }]
    );
}

/// D-892, the `completeness` of a restored Authority Plane's export: the gaps, the trails behind
/// and the rollbacks of its own space, as the Host's view shows them, and nothing of another
/// space of the Host or of the Host's own trails; a gap whose batch is gone is of the space its
/// entry names, and one whose entry was kept before entries named one is every space's. A space the
/// Host never stated says so. An export that cannot say it is refused.
#[test]
fn a_recovery_export_shows_what_is_missing_of_its_own_space_and_of_no_other() {
    use crate::store::{Quarantined, Reason, Stated, StatedHead, StatedRollback};
    let unread = Arc::new(Mutex::new(None));
    let unread_by_store = Arc::clone(&unread);
    let w = world_with(
        "recovery-completeness",
        AUDIT,
        record_naming(AUDIT, &[]),
        |inner| {
            Arc::new(Slow {
                inner,
                clock: Arc::default(),
                unread: unread_by_store,
            })
        },
    );
    w.register();
    let identifier = identifier("authority-plane");
    let (credential, key) = w.host.issue("authority", &identifier.to_string());
    let authority = TestSpace {
        identifier,
        plane_id: permguard_host_core::ids::PlaneId::from_bytes([
            0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x22,
        ]),
        credential,
        key,
    };
    let registration = w.registration(&authority, &[], None, 1);
    w.plane
        .register_keys(
            &w.call(&authority.identifier.to_string(), &["members.join"]),
            &authority.key,
            registration.bytes(),
        )
        .expect("the Authority Plane registers");
    let of_authority = Some(*authority.plane_id.as_bytes());
    let of_control = Some(w.space);

    // The gaps of three spaces, each by its batch; then one of each Plane whose batch is gone.
    let quota = Quota {
        host: 1 << 20,
        total: 1 << 20,
    };
    let zone = format!("security:{ZONE}");
    let gaps = [
        (of_authority, "security:plane/authority", 4, true),
        (of_control, zone.as_str(), 5, true),
        (None, "security:host", 6, true),
        (of_authority, "security:plane/authority", 7, false),
        (of_control, "security:plane/control", 8, false),
        (None, "security:host", 9, false),
    ];
    for (plane_id, trail, at, held) in gaps {
        let batch = Batch {
            audit_plane: Some(audit_id(AUDIT)),
            trail: trail.to_owned(),
            host_id: w.host_id,
            plane_id,
            tenant: "platform".to_owned(),
            zone: None,
            records: Vec::new(),
            seals: Vec::new(),
            anchor: None,
            handover: None,
        }
        .encode()
        .expect("encodes");
        let entry = Quarantined {
            host_id: w.host_id,
            digest: Digest::compute(&[at]).to_string(),
            size: batch.len() as u64,
            arrived_at: w.now(),
            reason: Reason::Gap {
                trail: trail.to_owned(),
                space: Some(plane_id.unwrap_or_default()),
                from_seq: u64::from(at),
                to_seq: u64::from(at),
                to_record: None,
                through: None,
            },
            bytes: held.then_some(batch),
        };
        assert!(w.plane.store().quarantine(&entry, quota).unwrap());
    }
    let stated = Stated {
        host_id: w.host_id,
        boot_id: w.host.identity.boot_id(),
        at: w.now(),
        heads: gaps[..3]
            .iter()
            .map(|(plane_id, trail, ..)| StatedHead {
                trail: (*trail).to_owned(),
                plane_id: *plane_id,
                last_seq: Some(9),
                last_record: None,
                checkpoint: None,
                unreadable: false,
                at: None,
                restored_at: None,
            })
            .collect(),
        audit_rollback: gaps[..3]
            .iter()
            .map(|(plane_id, trail, ..)| StatedRollback {
                trail: (*trail).to_owned(),
                plane_id: *plane_id,
                acknowledged: Some(3),
                kept: None,
                at: None,
                restored_at: None,
            })
            .collect(),
    };
    let recovering = crate::recovery::Recovering {
        fingerprint: "ab".repeat(32),
        host_id: w.host_id,
    };
    let export = w.plane.recovery_export(&recovering).expect("the export");
    assert_eq!(export.completeness.stated_at, None, "never stated");
    assert_eq!(export.completeness.behind, []);

    assert!(w.plane.store().heard(&stated, &|| Ok(())).unwrap().is_ok());
    let export = w.plane.recovery_export(&recovering).expect("the export");
    let shown = &export.completeness;
    assert!(shown.stated_at.is_some(), "{shown:?}");
    let at: Vec<u64> = shown.gaps.iter().map(|gap| gap.from_seq).collect();
    assert_eq!(at, [4, 7], "{shown:?}");
    let own = Some(authority.plane_id.to_string());
    assert_eq!(shown.behind.len(), 1, "{shown:?}");
    assert_eq!(shown.behind[0].plane_id, own);
    assert_eq!(shown.audit_rollback.len(), 1, "{shown:?}");
    assert_eq!(shown.audit_rollback[0].plane_id, own);

    // What the Host's view shows of the space, digests included; of the others, it alone.
    w.plane.store().contact(&w.host_id, w.now()).unwrap();
    let host = w.plane.host(&auditor(), &w.host_id.hyphenated()).unwrap();
    assert_eq!((host.behind.len(), host.audit_rollback.len()), (3, 3));
    assert!(host.behind.contains(&shown.behind[0]));
    assert!(host.audit_rollback.contains(&shown.audit_rollback[0]));
    assert_eq!(host.gaps.len(), 6);
    assert!(shown.gaps.iter().all(|gap| host.gaps.contains(gap)));
    assert_eq!(shown.gaps[0].trail, shown.behind[0].trail);
    let zone_shown = host
        .behind
        .iter()
        .find(|behind| behind.resource == ZONE)
        .expect("the zone's trail");
    assert!(
        host.gaps
            .iter()
            .any(|gap| gap.from_seq == 5 && gap.trail == zone_shown.trail),
        "each gap in the trail of its own space: {host:?}"
    );

    // An entry kept before entries named their space: any space may be the one with the gap.
    let unnamed = Quarantined {
        host_id: w.host_id,
        digest: Digest::compute(b"unnamed").to_string(),
        size: 1,
        arrived_at: w.now(),
        reason: serde_json::from_value(serde_json::json!({
            "Gap": { "trail": "security:plane/control", "from_seq": 10, "to_seq": 10 }
        }))
        .expect("an entry kept by an older Audit Plane"),
        bytes: None,
    };
    assert!(w.plane.store().quarantine(&unnamed, quota).unwrap());
    // And the trail, no longer readable on the Host, is not complete whatever is kept of it.
    let mut unreadable = stated.clone();
    unreadable.audit_rollback.clear();
    for head in &mut unreadable.heads {
        (head.unreadable, head.last_seq) = (true, None);
    }
    assert!(
        w.plane
            .store()
            .heard(&unreadable, &|| Ok(()))
            .unwrap()
            .is_ok()
    );
    let shown = w
        .plane
        .recovery_export(&recovering)
        .expect("the export")
        .completeness;
    assert!(shown.gaps.iter().any(|gap| gap.from_seq == 10), "{shown:?}");
    assert_eq!(shown.behind.len(), 1, "{shown:?}");
    assert!(shown.behind[0].unreadable);
    assert_eq!(shown.behind[0].host_last_seq, Some(9), "as stated before");

    for what in ["quarantined", "stated"] {
        *unread.lock().unwrap() = Some(what);
        assert_eq!(
            code_of(w.plane.recovery_export(&recovering)),
            codes::common::UNAVAILABLE,
            "{what} not read"
        );
    }
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): the Audit Plane's security
/// tests again with its store on `postgresql-s3`, each a schema of its own, unchanged.
mod sec_042_on_postgresql {
    #[test]
    fn sec_047_the_active_audit_plane_keeps_every_trail_and_answers_it_by_tenant_on_postgresql() {
        super::on_postgresql(
            "sec_047_the_active_audit_plane_keeps_every_trail_and_answers_it_by_tenant_on_postgresql",
            super::sec_047_the_active_audit_plane_keeps_every_trail_and_answers_it_by_tenant,
        );
    }

    #[test]
    fn sec_047_one_in_history_serves_reads_only_and_one_not_named_serves_nothing_on_postgresql() {
        super::on_postgresql(
            "sec_047_one_in_history_serves_reads_only_and_one_not_named_serves_nothing_on_postgresql",
            super::sec_047_one_in_history_serves_reads_only_and_one_not_named_serves_nothing,
        );
    }

    #[test]
    fn sec_047_no_batch_is_kept_past_the_expiry_of_its_token_and_the_stream_closes_on_postgresql() {
        super::on_postgresql(
            "sec_047_no_batch_is_kept_past_the_expiry_of_its_token_and_the_stream_closes_on_postgresql",
            super::sec_047_no_batch_is_kept_past_the_expiry_of_its_token_and_the_stream_closes,
        );
    }

    #[test]
    fn sec_047_a_trail_starts_at_the_new_audit_plane_with_its_handover_on_postgresql() {
        super::on_postgresql(
            "sec_047_a_trail_starts_at_the_new_audit_plane_with_its_handover_on_postgresql",
            super::sec_047_a_trail_starts_at_the_new_audit_plane_with_its_handover,
        );
    }

    #[test]
    fn sec_019_a_space_registers_at_the_audit_plane_only_on_a_host_enrolled_with_its_own_credential_on_postgresql()
     {
        super::on_postgresql("sec_019_a_space_registers_at_the_audit_plane_only_on_a_host_enrolled_with_its_own_credential_on_postgresql", super::sec_019_a_space_registers_at_the_audit_plane_only_on_a_host_enrolled_with_its_own_credential);
    }

    #[test]
    fn sec_003_a_host_the_authority_plane_revoked_registers_nothing_more_and_its_keys_are_reported_on_postgresql()
     {
        super::on_postgresql("sec_003_a_host_the_authority_plane_revoked_registers_nothing_more_and_its_keys_are_reported_on_postgresql", super::sec_003_a_host_the_authority_plane_revoked_registers_nothing_more_and_its_keys_are_reported);
    }

    #[test]
    fn sec_003_a_revoked_host_and_its_spaces_ship_nothing_more_on_postgresql() {
        super::on_postgresql(
            "sec_003_a_revoked_host_and_its_spaces_ship_nothing_more_on_postgresql",
            super::sec_003_a_revoked_host_and_its_spaces_ship_nothing_more,
        );
    }

    #[test]
    fn sec_047_no_registration_or_enrollment_commits_past_the_expiry_of_its_token_on_postgresql() {
        super::on_postgresql(
            "sec_047_no_registration_or_enrollment_commits_past_the_expiry_of_its_token_on_postgresql",
            super::sec_047_no_registration_or_enrollment_commits_past_the_expiry_of_its_token,
        );
    }

    #[test]
    fn sec_008_each_batch_on_a_stream_stands_on_the_token_of_its_own_call_on_postgresql() {
        super::on_postgresql(
            "sec_008_each_batch_on_a_stream_stands_on_the_token_of_its_own_call_on_postgresql",
            super::sec_008_each_batch_on_a_stream_stands_on_the_token_of_its_own_call,
        );
    }

    #[test]
    fn sec_003_an_audit_plane_past_max_staleness_without_the_revocations_accepts_no_write_on_postgresql()
     {
        super::on_postgresql("sec_003_an_audit_plane_past_max_staleness_without_the_revocations_accepts_no_write_on_postgresql", super::sec_003_an_audit_plane_past_max_staleness_without_the_revocations_accepts_no_write);
    }

    #[test]
    fn sec_002_a_trail_ships_only_under_the_key_its_registration_proved_and_unsealed_records_name_a_registered_key_on_postgresql()
     {
        super::on_postgresql("sec_002_a_trail_ships_only_under_the_key_its_registration_proved_and_unsealed_records_name_a_registered_key_on_postgresql", super::sec_002_a_trail_ships_only_under_the_key_its_registration_proved_and_unsealed_records_name_a_registered_key);
    }

    #[test]
    fn sec_027_a_space_whose_trail_lost_its_last_days_is_uncertain_until_it_is_whole_on_postgresql()
    {
        super::on_postgresql(
            "sec_027_a_space_whose_trail_lost_its_last_days_is_uncertain_until_it_is_whole_on_postgresql",
            super::sec_027_a_space_whose_trail_lost_its_last_days_is_uncertain_until_it_is_whole,
        );
    }

    #[test]
    fn a_recovery_export_shows_what_is_missing_of_its_own_space_and_of_no_other_on_postgresql() {
        super::on_postgresql(
            "a_recovery_export_shows_what_is_missing_of_its_own_space_and_of_no_other_on_postgresql",
            super::a_recovery_export_shows_what_is_missing_of_its_own_space_and_of_no_other,
        );
    }

    #[test]
    fn a_day_the_host_lost_goes_to_the_quarantine_as_a_gap_and_its_heartbeat_states_it_on_postgresql()
     {
        super::on_postgresql(
            "a_day_the_host_lost_goes_to_the_quarantine_as_a_gap_and_its_heartbeat_states_it_on_postgresql",
            super::a_day_the_host_lost_goes_to_the_quarantine_as_a_gap_and_its_heartbeat_states_it,
        );
    }

    #[test]
    fn sec_047_a_heartbeat_keeps_a_host_live_and_shows_a_trail_that_stopped_on_postgresql() {
        super::on_postgresql(
            "sec_047_a_heartbeat_keeps_a_host_live_and_shows_a_trail_that_stopped_on_postgresql",
            super::sec_047_a_heartbeat_keeps_a_host_live_and_shows_a_trail_that_stopped,
        );
    }

    #[test]
    fn sec_047_a_heartbeat_is_the_hosts_own_for_the_active_audit_plane_under_its_registration_on_postgresql()
     {
        super::on_postgresql("sec_047_a_heartbeat_is_the_hosts_own_for_the_active_audit_plane_under_its_registration_on_postgresql", super::sec_047_a_heartbeat_is_the_hosts_own_for_the_active_audit_plane_under_its_registration);
    }

    #[test]
    fn sec_047_sec_027_a_trail_is_handed_over_from_the_last_checkpoint_the_old_one_acknowledged_on_postgresql()
     {
        super::on_postgresql("sec_047_sec_027_a_trail_is_handed_over_from_the_last_checkpoint_the_old_one_acknowledged_on_postgresql", super::sec_047_sec_027_a_trail_is_handed_over_from_the_last_checkpoint_the_old_one_acknowledged);
    }

    #[test]
    fn sec_047_a_trail_handed_over_with_several_batches_past_the_checkpoint_on_postgresql() {
        super::on_postgresql(
            "sec_047_a_trail_handed_over_with_several_batches_past_the_checkpoint_on_postgresql",
            super::sec_047_a_trail_handed_over_with_several_batches_past_the_checkpoint,
        );
    }

    #[test]
    fn sec_047_a_host_that_missed_two_successions_hands_over_to_the_active_one_on_postgresql() {
        super::on_postgresql(
            "sec_047_a_host_that_missed_two_successions_hands_over_to_the_active_one_on_postgresql",
            super::sec_047_a_host_that_missed_two_successions_hands_over_to_the_active_one,
        );
    }

    #[test]
    fn sec_048_a_batch_whose_tenant_or_zone_is_not_its_trails_is_refused_on_postgresql() {
        super::on_postgresql(
            "sec_048_a_batch_whose_tenant_or_zone_is_not_its_trails_is_refused_on_postgresql",
            super::sec_048_a_batch_whose_tenant_or_zone_is_not_its_trails_is_refused,
        );
    }
}
