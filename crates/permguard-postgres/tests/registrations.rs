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

use permguard_core::codes;
use permguard_host::composition::MutationHandle;
use permguard_host::membership::registration::host::{RegisteredStore, RingKey};
use permguard_host::membership::registration::record::Generation;
use permguard_host::membership::registration::registrar::{DOMAIN, Registrar};
use permguard_host::membership::registration::suite;
use permguard_host::membership::registration::testing::{
    Live, NOW, TestHost, body, data_space, enroll, register, scratch, signed,
};
use permguard_host::spaces::{PlaneId, SecurityCounter};
use permguard_postgres::host_state::HOST_LEASE;
use permguard_postgres::registrations::{PostgresRegistrations, SharedRegistered};
use permguard_postgres::testing::{Cases, engine, server};
use permguard_postgres::{Database, lease};

/// The coordinating space both instances serve.
const SPACE: PlaneId = PlaneId::from_bytes([9; 16]);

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
        Some(permguard_host::identity::record::uuid_text(&[0xb2; 16])),
        "the other instance reads the registration the first held"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends, Key registration): a stale
/// registration is refused whichever instance of the coordinator it reaches: a challenge used at
/// one is replayed at the other, a new boot under a generation that does not rise, and a
/// registration forking the chain the other instance moved.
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

    // A new boot, no session live, under the generation held: it does not rise.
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
    let refused = register(
        &second_instance,
        &space,
        &next(&second_instance, Generation::Claim(4), Some(first.digest())),
        &live,
        NOW,
    )
    .expect_err("the same generation under another boot");
    assert_eq!(refused.code, codes::iam::REGISTRATION_STALE, "{refused}");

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
            confirmation: Confirmation::Bearer,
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
    use permguard_host::membership::registration::testing::{DATA_PLANE, identifier};
    use permguard_host::time::TimeGuard;

    const CONTROL_PLANE: &str = "permguard://acme.com/global/eu-west-1/control-plane/billing";
    const ZONE: &str = "plane/control/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let Some(server) = server("sec_042_a_control_planes_registrations_hold_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let control = || {
        ControlRegistrations::new(
            identifier(CONTROL_PLANE),
            instance(&database),
            Arc::new(Authorization::closed()),
            Arc::new(TimeGuard::fixed(NOW)),
            Duration::from_secs(300),
        )
    };
    let (first_instance, second_instance) = (control(), control());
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

    let reporter = permguard_core::authz::Principal::identified(
        permguard_host::membership::registration::testing::ISSUER.to_owned(),
        identifier(CONTROL_PLANE),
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
}
