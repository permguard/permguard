// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration on PostgreSQL (`req1-iam-community.md` Key registration, Instances, One
//! semantics on both backends): the registrations' two stores pass the suite a volume passes, and
//! the coordinator's checks hold across two instances of one coordinator over one database, each
//! with its own registrar, as they hold on a volume (SEC-042).
//!
//! The tests need a server, as `foundations.rs` says, and are skipped without one.

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::{PermguardId, Uuid};
use permguard_host::composition::MutationHandle;
use permguard_host::jobs::SingleJobs as _;
use permguard_host::membership::registration::host::{
    Coordinator, RegisteredStore, Registering, Registrant, RingKey, Space,
};
use permguard_host::membership::registration::record::{Generation, Registration};
use permguard_host::membership::registration::registrar::{Caller, DOMAIN, Registrar};
use permguard_host::membership::registration::suite;
use permguard_host::membership::registration::testing::{
    DATA_PLANE, Live, NOW, TestHost, TestSpace, asker, body, data_space, enroll, principal,
    register, scratch, signed,
};
use permguard_host::session::Refusal;
use permguard_host::spaces::SecurityCounter;
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::host_state::HOST_LEASE;
use permguard_host_postgres::jobs::PostgresJobs;
use permguard_host_postgres::registrations::{PostgresRegistrations, SharedRegistered};
use permguard_host_postgres::testing::{Cases, engine, server};
use permguard_postgres::{Database, lease};

/// The coordinating space both instances serve.
const SPACE: PlaneId = PlaneId::from_bytes([9; 16]);
/// The single job a shared Host's registrations run as (`permguard-runtime` `registering.rs`).
const JOB: &str = "host-registrations";

/// One instance of a coordinator over `database`: its own mutation engine and its own registrar,
/// the registry and the space's `security_seq` the database's.
fn instance(database: &Database) -> Registrar {
    let engine = Arc::new(engine(Database::clone(database)));
    let handle = MutationHandle::over(Arc::clone(&engine) as Arc<_>, DOMAIN)
        .numbered_by(SecurityCounter::new(engine, SPACE));
    Registrar::open(
        SPACE,
        Arc::new(PostgresRegistrations::new(Database::clone(database), SPACE)),
        handle,
    )
    .expect("the registrar opens")
}

#[test]
fn the_registrations_keep_their_contract_on_postgresql() {
    let Some(server) = server("the_registrations_keep_their_contract_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    suite::registrations(&|space| {
        Arc::new(PostgresRegistrations::new(
            Database::clone(&database),
            space,
        ))
    });

    // The Host's own state: each handle another instance, each write under the Host's lease,
    // taken for it and released, so the next instance writes without waiting.
    let database = cases.next();
    let instances = AtomicUsize::new(0);
    suite::registered(&|| {
        let named = instances.fetch_add(1, Ordering::Relaxed);
        Arc::new(SharedRegistered::new(
            Database::clone(&database),
            format!("instance-{named}"),
        ))
    });

    // While another instance holds the Host's lease, nothing is written.
    let holding = lease::acquire(&database, HOST_LEASE, "holder", Duration::from_secs(30))
        .expect("the database answers")
        .expect("the lease is free");
    let kept = SharedRegistered::new(Database::clone(&database), "late").load();
    let refused = SharedRegistered::new(Database::clone(&database), "late")
        .store(&Default::default())
        .expect_err("another instance holds the Host's lease");
    assert!(refused.contains("lease"), "{refused}");
    assert_eq!(
        SharedRegistered::new(Database::clone(&database), "late").load(),
        kept,
        "nothing written"
    );
    lease::release(&database, &holding).expect("released");
}

/// SEC-042 and SEC-007 (`req1-iam-community.md` One semantics on both backends, Restore and clone,
/// Key registration): on `postgresql-s3` as on a volume, a copied volume never takes over by
/// itself: another boot beside a live session of the registration held is refused as a clone,
/// whichever instance of the coordinator it reaches, the registration having been held through the
/// other.
#[test]
fn sec_042_sec_007_a_live_clone_is_refused_by_every_instance_of_the_coordinator() {
    let Some(server) = server("sec_042_sec_007_a_live_clone_is_refused_by_every_instance") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let (first_instance, second_instance) = (instance(&database), instance(&database));
    let root = scratch("sec-042-clone");
    let host = TestHost::new(root.join("host"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        permguard_host::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&first_instance, &host);

    // A challenge one instance issued is used at the other: one registry.
    let challenge = second_instance
        .challenge(
            &permguard_host::membership::registration::testing::asker(),
            NOW,
        )
        .expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(4),
        None,
        challenge,
    );
    let first = signed(&host, &space, first, &signers);
    register(&first_instance, &space, &first, &live, NOW).expect("registered");
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((*space.plane_id.as_bytes(), host.identity.boot_id()));

    // A copy of the volume: another boot, a higher claim generation, the chain continued.
    let challenge = first_instance
        .challenge(
            &permguard_host::membership::registration::testing::asker(),
            NOW,
        )
        .expect("a challenge");
    let (mut copy, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(5),
        Some(first.digest()),
        challenge,
    );
    copy.boot_id = [0xb2; 16];
    let copy = signed(&host, &space, copy, &signers);
    for (at, instance) in [("second", &second_instance), ("first", &first_instance)] {
        let refused = register(instance, &space, &copy, &live, NOW).expect_err(at);
        assert_eq!(
            refused.code,
            codes::iam::REGISTRATION_CLONE,
            "at the {at} instance: {refused}"
        );
    }

    // Once the held boot's session has ended, the copy is the next boot and takes over, at
    // either instance.
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let held = register(&second_instance, &space, &copy, &live, NOW).expect("the next boot");
    assert_eq!(held.digest, copy.digest().to_string());
    assert_eq!(
        first_instance
            .registry()
            .expect("the registry")
            .spaces
            .get(&space.plane_id.to_string())
            .map(|held| held.boot_id.clone()),
        Some(Uuid::from_bytes([0xb2; 16]).to_string()),
        "the other instance reads the registration the first held"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends, Key registration): a stale
/// registration is refused whichever instance of the coordinator it reaches: a challenge used at
/// one is replayed at the other, a new boot under a lower generation or one of the other kind,
/// and a registration forking the chain the other instance moved.
#[test]
fn sec_042_a_stale_registration_is_refused_by_every_instance_of_the_coordinator() {
    let Some(server) = server("sec_042_a_stale_registration_is_refused_by_every_instance") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let (first_instance, second_instance) = (instance(&database), instance(&database));
    let root = scratch("sec-042-stale");
    let host = TestHost::new(root.join("host"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        permguard_host::composition::DATA_ATTEST.as_str(),
    );
    let live = Live::default();
    enroll(&second_instance, &host);

    let challenge = first_instance
        .challenge(
            &permguard_host::membership::registration::testing::asker(),
            NOW,
        )
        .expect("a challenge");
    let (first, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(4),
        None,
        challenge.clone(),
    );
    let first = signed(&host, &space, first, &signers);
    register(&first_instance, &space, &first, &live, NOW).expect("registered");

    // Its challenge, used at the first instance, replayed at the second in another body.
    let (mut replayed, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Claim(4),
        Some(first.digest()),
        challenge,
    );
    replayed.issued_at = NOW + 1;
    let replayed = signed(&host, &space, replayed, &signers);
    let refused = register(&second_instance, &space, &replayed, &live, NOW).expect_err("a replay");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");

    // A new boot, no session live, under a claim below the one held, or under a lease.
    let next = |instance: &Registrar, generation, previous| {
        let challenge = instance
            .challenge(
                &permguard_host::membership::registration::testing::asker(),
                NOW,
            )
            .expect("a challenge");
        let (mut next, signers) = body(&host, &space, &[&data], generation, previous, challenge);
        next.boot_id = [0xb3; 16];
        signed(&host, &space, next, &signers)
    };
    for (lower, what) in [
        (Generation::Claim(3), "a lower claim under another boot"),
        (Generation::Lease(4), "a lease after a claim"),
    ] {
        let refused = register(
            &second_instance,
            &space,
            &next(&second_instance, lower, Some(first.digest())),
            &live,
            NOW,
        )
        .expect_err(what);
        assert_eq!(
            refused.code,
            codes::iam::REGISTRATION_STALE,
            "{what}: {refused}"
        );
    }

    // The second instance takes the next registration; the first then refuses one that forks
    // the chain from the registration it held before.
    register(
        &second_instance,
        &space,
        &next(&second_instance, Generation::Claim(5), Some(first.digest())),
        &live,
        NOW,
    )
    .expect("the next in the chain");
    let refused = register(
        &first_instance,
        &space,
        &next(&first_instance, Generation::Claim(6), Some(first.digest())),
        &live,
        NOW,
    )
    .expect_err("a fork of the chain");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    let _ = std::fs::remove_dir_all(root);
}

/// A token of `subject` toward `audience`, holding `operation` on `selector`.
fn token(
    subject: &str,
    audience: &str,
    operation: &str,
    selector: &str,
) -> permguard_core::authz::Actor {
    use permguard_core::authz::{
        Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector, TokenGrant,
    };
    Actor::Authenticated(ActorContext::of_token(
        Principal::of_subject(
            permguard_host::membership::registration::testing::ISSUER,
            subject,
        )
        .expect("a principal"),
        TokenGrant {
            details: vec![AuthorizationDetail {
                selector: Selector::parse(selector).expect("a selector"),
                actions: [operation.to_owned()].into(),
            }],
            tenant: None,
            audience: audience.to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            expires_at: NOW + 600,
            degraded: false,
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// SEC-042, with SEC-019 and SEC-003 (`req1-iam-community.md` Memberships, step 3; Key
/// registration; Revocation): a Control Plane's registrations on `postgresql-s3` as on a volume.
/// The Host enrolls with its own token at one instance, its Data Plane registers with its own at
/// the other, both over the one registry; once the Host is revoked, neither instance takes a
/// registration of it, and its keys are pending a report.
#[test]
fn sec_042_a_control_planes_registrations_hold_across_its_instances_on_postgresql() {
    use permguard_host::authz::Authorization;
    use permguard_host::membership::registration::control::{ControlRegistrations, ENROLL, JOIN};
    use permguard_host::membership::registration::record::Enrollment;
    use permguard_host::membership::registration::revocations::Revoked;
    use permguard_host::membership::registration::testing::{DATA_PLANE, Live, identifier};
    use permguard_host::time::TimeGuard;

    const CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    const ZONE: &str =
        "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let Some(server) = server("sec_042_a_control_planes_registrations_hold_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let control = || {
        ControlRegistrations::new(
            identifier(CONTROL_PLANE),
            instance(&database),
            Arc::new(Live::default()),
            Arc::new(Authorization::closed()),
            Arc::new(TimeGuard::fixed(NOW)),
            Duration::from_secs(300),
        )
    };
    let (first_instance, second_instance) = (control(), control());
    let reporter = permguard_core::authz::Principal::identified(
        permguard_host::membership::registration::testing::ISSUER.to_owned(),
        identifier(CONTROL_PLANE),
    );
    // Each instance's pass reads the revocations at once after its start: until then neither
    // admits anything (D-WP84-1).
    for instance in [&first_instance, &second_instance] {
        instance
            .learn(&Revoked::default(), &reporter)
            .expect("the first read");
    }
    let root = scratch("sec-042-control");
    let host = TestHost::new(root.join("host"));
    let space = data_space(&host);
    let data = RingKey(
        Arc::clone(&host.data),
        permguard_host::composition::DATA_ATTEST.as_str(),
    );
    let host_token = token(
        &host.host_identifier().to_string(),
        CONTROL_PLANE,
        ENROLL,
        "plane/control/*",
    );
    let space_token = token(DATA_PLANE, CONTROL_PLANE, JOIN, ZONE);

    let challenge = first_instance.challenge(&host_token).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
    second_instance
        .enroll(&host_token, enrollment.bytes())
        .expect("enrolled at the other instance, on the one registry");
    let challenge = second_instance
        .challenge(&space_token)
        .expect("a challenge");
    let (held, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Lease(3),
        None,
        challenge,
    );
    let registration = signed(&host, &space, held, &signers);
    let registered = first_instance
        .register(&space_token, Some(&space.key), registration.bytes())
        .expect("registered");
    assert_eq!(registered.digest, registration.digest().to_string());
    let registry = second_instance.registrar().registry().expect("read");
    assert_eq!(
        registry.spaces[&space.plane_id.to_string()].digest,
        registered.digest
    );

    first_instance
        .learn(
            &Revoked {
                hosts: vec![host.host_identifier()],
                keys: Vec::new(),
            },
            &reporter,
        )
        .expect("learnt");
    let challenge = second_instance
        .challenge(&space_token)
        .expect("a challenge");
    let (next, signers) = body(
        &host,
        &space,
        &[&data],
        Generation::Lease(3),
        Some(registration.digest()),
        challenge,
    );
    let next = signed(&host, &space, next, &signers);
    assert!(
        second_instance
            .register(&space_token, Some(&space.key), next.bytes())
            .is_err(),
        "a revoked Host's space registers at no instance"
    );
    assert_eq!(
        second_instance
            .registrar()
            .pending_reports()
            .expect("read")
            .len(),
        1,
        "its keys pending a report"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The coordinator as a Host reaches it: the real registrar over PostgreSQL, each call made with
/// the credential its registrant proves.
struct Link<'a> {
    registrar: &'a Registrar,
    name: PermguardId,
    host: PermguardId,
    space: &'a TestSpace,
    live: &'a Live,
}

impl Coordinator for Link<'_> {
    fn identifier(&self) -> &PermguardId {
        &self.name
    }

    fn challenge(&self, _registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
        Box::pin(async move { self.registrar.challenge(&asker(), NOW) })
    }

    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            self.registrar
                .enroll(
                    Caller {
                        principal: &principal(&self.host.to_string()),
                        credential: None,
                        stands: None,
                    },
                    enrollment,
                    NOW,
                )
                .map(|_| ())
        })
    }

    fn register<'a>(
        &'a self,
        _registrant: Registrant,
        registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>> {
        Box::pin(async move {
            self.registrar
                .register(
                    Caller {
                        principal: &principal(&self.space.identifier.to_string()),
                        credential: Some(&self.space.key),
                        stands: None,
                    },
                    registration,
                    self.live,
                    NOW,
                )
                .map(|registered| registered.digest)
        })
    }
}

/// SEC-042, SEC-007 and SEC-002 (`req1-iam-community.md` Instances, Key registration, One semantics
/// on both backends): a shared Host on `postgresql-s3` registers under the generation of the
/// lease it holds. Started again, its new boot holds the lease anew, at a higher generation, and
/// registers again, the chain continued, then rotates under that holding; another boot under the
/// same lease generation is refused, as a clone beside the live session of the boot held, and as
/// stale once that session ended.
#[tokio::test]
async fn sec_042_sec_007_a_restarted_shared_host_registers_again_under_its_lease_and_a_clone_is_refused()
 {
    let Some(server) = server("sec_042_sec_007_a_restarted_shared_host_registers_again") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let coordinator = instance(&database);
    let root = scratch("sec-042-restart");
    let host = TestHost::new(root.join("host"));
    let space = data_space(&host);
    let live = Live::default();
    let link = Link {
        registrar: &coordinator,
        name: PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
        )
        .expect("an identifier"),
        host: host.host_identifier(),
        space: &space,
        live: &live,
    };
    // The Host's own state is a row of the shared state, whichever instance writes it.
    let store = SharedRegistered::new(Database::clone(&database), "instance-a");

    // The job's lease, as the Host's pass holds it: the generation its holding gives.
    let under_lease = |jobs: &PostgresJobs| {
        let mut holding = None;
        assert!(
            jobs.run_fenced(JOB, Duration::from_secs(60), &mut |generation| {
                holding = generation;
                true
            })
            .expect("the database answers"),
            "the job is this instance's"
        );
        holding.expect("a shared Host's job gives its lease generation")
    };
    let register_space = async |host: &TestHost, generation: u64, credential| {
        let data = RingKey(
            Arc::clone(&host.data),
            permguard_host::composition::DATA_ATTEST.as_str(),
        );
        let registering = Registering::new(&host.identity, &store, Generation::Lease(generation));
        registering
            .register(
                &link,
                &Space {
                    registrant: Registrant::Space(space.plane_id),
                    identifier: space.identifier.clone(),
                    credential,
                    keys: vec![&data],
                    earlier: Vec::new(),
                },
                NOW,
            )
            .await
    };

    let first_instance = PostgresJobs::new(Database::clone(&database), "instance-a");
    let first_lease = under_lease(&first_instance);
    let first = register_space(&host, first_lease, &space.credential)
        .await
        .expect("registered")
        .expect("a registration");
    let before = host.identity.boot_id();

    // The instance stops; its holding ends (released here, as its expiry would, so the test need
    // not wait out the hold). Started again: a new boot, a new holder, the lease held anew.
    lease::release(
        &database,
        &lease::Lease {
            name: format!("job/{JOB}"),
            holder: "instance-a".to_owned(),
            generation: i64::try_from(first_lease).expect("a generation"),
        },
    )
    .expect("released");
    let host = host.restart();
    assert_ne!(host.identity.boot_id(), before, "a new boot");
    let restarted = PostgresJobs::new(Database::clone(&database), "instance-a-restarted");
    let lease = under_lease(&restarted);
    assert!(
        lease > first_lease,
        "a new holding rises: {lease} after {first_lease}"
    );
    let again = register_space(&host, lease, &space.credential)
        .await
        .expect("the restart registers again")
        .expect("a registration");
    let held =
        coordinator.registry().expect("the registry").spaces[&space.plane_id.to_string()].clone();
    assert_eq!(held.digest, again);
    assert_eq!(
        held.boot_id,
        Uuid::from_bytes(host.identity.boot_id()).to_string()
    );
    assert_eq!(
        (held.generation_kind.as_str(), held.generation),
        ("lease", lease)
    );
    // What the registration held names as its `previous`.
    let previous = || {
        let held = coordinator.registry().expect("the registry").spaces
            [&space.plane_id.to_string()]
            .bytes()
            .expect("held");
        Registration::decode(&held)
            .expect("reads")
            .body()
            .previous
            .as_ref()
            .map(ToString::to_string)
    };
    assert_eq!(previous(), Some(first), "the chain continued");

    // A rotation under the same holding, a renewed certificate, is the next in the chain.
    let (renewed, key) = host.issue("data-plane", DATA_PLANE);
    let renewed_space = TestSpace {
        identifier: space.identifier.clone(),
        plane_id: space.plane_id,
        credential: permguard_host::first_contact::SigningCredential::at(
            host.root.join("data-plane.pem"),
            host.root.join("data-plane.key"),
        ),
        key,
    };
    let link = Link {
        space: &renewed_space,
        ..link
    };
    let data = RingKey(
        Arc::clone(&host.data),
        permguard_host::composition::DATA_ATTEST.as_str(),
    );
    let rotated = Registering::new(&host.identity, &store, Generation::Lease(lease))
        .register(
            &link,
            &Space {
                registrant: Registrant::Space(space.plane_id),
                identifier: space.identifier.clone(),
                credential: &renewed,
                keys: vec![&data],
                earlier: Vec::new(),
            },
            NOW,
        )
        .await
        .expect("the rotation registers")
        .expect("a registration");
    assert_eq!(previous(), Some(again), "the next in the chain");

    // Another boot under the same lease generation: beside the live session of the boot held a
    // clone, and once that session ended still no holder of that lease.
    let copy = || {
        let challenge = coordinator.challenge(&asker(), NOW).expect("a challenge");
        let (mut copy, signers) = body(
            &host,
            &renewed_space,
            &[&data],
            Generation::Lease(lease),
            Some(permguard_objects::digest::Digest::parse(&rotated).expect("a digest")),
            challenge,
        );
        copy.boot_id = [0xc2; 16];
        signed(&host, &renewed_space, copy, &signers)
    };
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((*space.plane_id.as_bytes(), host.identity.boot_id()));
    let refused =
        register(&coordinator, &renewed_space, &copy(), &live, NOW).expect_err("a live clone");
    assert_eq!(refused.code, codes::iam::REGISTRATION_CLONE, "{refused}");
    live.0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let refused = register(&coordinator, &renewed_space, &copy(), &live, NOW)
        .expect_err("the same lease generation under another boot");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");
    assert_eq!(
        coordinator.registry().expect("the registry").spaces[&space.plane_id.to_string()].digest,
        rotated,
        "the registration held stays the restarted instance's"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-002, SEC-018, SEC-042 (its PostgreSQL half; `permguard-host` proves the same on a volume):
/// a coordinator verifies a member's batches with the keys the member's registrations registered,
/// the same at every instance of the coordinator over one database: a key its registration holds,
/// a rotation's key once its registration is acknowledged and the key it replaced; never a key of
/// a revoked registration or Host, nor a stranger's.
#[test]
fn sec_002_sec_018_sec_042_a_members_batches_verify_under_the_keys_its_registrations_registered_on_postgresql()
 {
    let test = "sec_002_sec_018_sec_042_a_members_batches_verify_under_the_keys_its_registrations_registered_on_postgresql";
    let Some(server) = server(test) else {
        return;
    };
    // The cases live through the test: dropping them drops their databases.
    let cases = Cases::new(server);
    let database = cases.next();
    let (first, second) = (instance(&database), instance(&database));
    let root = scratch("member-keys-postgresql");
    permguard_host::membership::registration::testing::member_keys(&first, &root);
    // The other instance reads the same registry: every key the first registered, and what it
    // revoked.
    let registry = second.registry().expect("read");
    assert_eq!(
        registry.keys.len(),
        3,
        "the chain's two keys and the stranger's"
    );
    assert!(!registry.revoked_keys.is_empty());
    let _ = std::fs::remove_dir_all(root);
}
