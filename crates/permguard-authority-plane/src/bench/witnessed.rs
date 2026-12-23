// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `witnessed` on a whole Authority (`req1-iam-community.md` Restore and clone, `regulated`;
//! Management APIs): a change of the identities applies at once, and is answered witnessed only
//! once the Audit Plane, on another Host, acknowledged its record.

#![allow(clippy::expect_used)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::operations;
use permguard_host::audit::ship::Shipper;
use permguard_host::audit::witness::{SpaceWitness, testing};
use permguard_host::authz::Authorization;

use super::*;
use crate::authority::AttachPermission;

const ADMIN: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/admin";

/// A bench under `profile`, its answers witnessed by a witness over its trails whose nudge
/// acknowledges when `acknowledging`, its active Audit Plane one of this Host's spaces when
/// `own`: the change's answer, and how many times the shipper was nudged.
fn answered(tag: &str, profile: AssuranceProfile, acknowledging: bool, own: bool) -> (bool, usize) {
    let mut bench = bench_with(tag, profile, Authorization::permissive());
    let record =
        permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
    let own = if own {
        vec![record.audit().identifier.clone()]
    } else {
        Vec::new()
    };
    let (witness, nudges) = testing::witness(
        Arc::clone(&bench.trail),
        {
            let shipped = bench.root.join("shipped");
            std::fs::create_dir_all(shipped.join("host")).expect("a directory");
            Arc::new(permguard_host::audit::ship::VolumeShipped::new(&shipped))
        },
        record,
        profile == AssuranceProfile::Regulated,
        own,
        acknowledging,
        Duration::from_millis(300),
    );
    bench.authority.witness_with(SpaceWitness {
        witness,
        shipper: Shipper::Host,
    });
    let giver = |subject: &str| {
        bearer(
            subject,
            &[(
                &[operations::IDENTITIES_READ, operations::IDENTITIES_WRITE],
                "plane/authority",
            )],
        )
    };
    let attach = |resource: &str, assignment: &str| AttachPermission {
        idempotency: permguard_core::idempotency::Idempotency::none(),
        resource: resource.to_owned(),
        assignments: vec![assignment.to_owned()],
        expected_revision: None,
        barrier: None,
        expire_after: None,
        max_session: None,
        plan: None,
    };
    bench.seed(crate::identities::admin(&identifier(AP), 1).expect("admin"));
    bench.seed(entry(MARIO, &[]));
    bench.seed(entry(LUCIA, &[]));
    let mario = name_of(&crate::key::Key::parse(MARIO).expect("a key"));
    let lucia = name_of(&crate::key::Key::parse(LUCIA).expect("a key"));
    // The first administrator, as `bootstrap` gives it.
    bench
        .authority
        .attach_permission(
            &giver(ADMIN),
            Tenant::Administration,
            &mario,
            attach(AP, "authority-admin@plane/authority"),
        )
        .expect("mario");
    let answer = bench
        .authority
        .attach_permission(
            &giver(MARIO),
            Tenant::Application,
            &lucia,
            attach(
                CP,
                "ledger-reader@plane/control/tenant/application/profile/native/*",
            ),
        )
        .expect("attached");
    (answer.answer.witnessed, nudges.load(Ordering::SeqCst))
}

/// Under `regulated` a change is answered witnessed once the Audit Plane acknowledged it: the
/// answer nudges the shipper and waits for it.
#[test]
fn under_regulated_a_change_is_witnessed_once_the_audit_plane_acknowledged_it() {
    let (witnessed, nudges) = answered("witnessed", AssuranceProfile::Regulated, true, false);
    assert!(witnessed);
    assert!(nudges > 0);
}

/// An Audit Plane that does not acknowledge within the bound: the change applied, answered not
/// witnessed, never a claim it cannot prove.
#[test]
fn under_regulated_a_change_the_audit_plane_did_not_acknowledge_is_not_witnessed() {
    let (witnessed, nudges) = answered("unwitnessed", AssuranceProfile::Regulated, false, false);
    assert!(!witnessed);
    assert!(nudges > 0);
}

/// Witnessed means another failure domain: an Audit Plane that runs on the space's own Host
/// witnesses nothing; and outside `regulated` nothing is answered witnessed, nor waited for.
#[test]
fn an_audit_plane_on_its_own_host_or_outside_regulated_witnesses_nothing() {
    assert_eq!(
        answered("own-host", AssuranceProfile::Regulated, true, true),
        (false, 0)
    );
    assert_eq!(
        answered("production", AssuranceProfile::Production, true, false),
        (false, 0)
    );
}
