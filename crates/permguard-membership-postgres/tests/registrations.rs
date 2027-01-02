// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Control Plane's registrations on PostgreSQL (`req1-iam-community.md` Key registration,
//! Instances, One semantics on both backends): the coordinator's checks hold across two instances
//! over one database, as they hold on a volume (SEC-042).
//!
//! The tests need a server, as `permguard_host_postgres::testing` says, and are skipped without one.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_host::composition::MutationHandle;
use permguard_host::registration::host::RingKey;
use permguard_host::registration::record::Generation;
use permguard_host::registration::registrar::{DOMAIN, Registrar};
use permguard_host::registration::testing::{NOW, TestHost, body, data_space, scratch, signed};
use permguard_host::spaces::SecurityCounter;
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::registrations::PostgresRegistrations;
use permguard_host_postgres::testing::{Cases, engine, server};
use permguard_membership_postgres::SCHEMA;
use permguard_postgres::Database;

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
        Principal::of_subject(permguard_host::registration::testing::ISSUER, subject)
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
    use permguard_host::membership::registrations::{ControlRegistrations, ENROLL, JOIN};
    use permguard_host::registration::record::Enrollment;
    use permguard_host::registration::revocations::Revoked;
    use permguard_host::registration::testing::{DATA_PLANE, Live, identifier};
    use permguard_host::time::TimeGuard;

    const CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    const ZONE: &str =
        "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let Some(server) = server("sec_042_a_control_planes_registrations_hold_on_postgresql") else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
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
        permguard_host::registration::testing::ISSUER.to_owned(),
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
            .pending_reports(&Revoked::default())
            .expect("read")
            .len(),
        1,
        "its keys pending a report"
    );
    let _ = std::fs::remove_dir_all(root);
}
