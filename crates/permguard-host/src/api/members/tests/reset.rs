// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an identity reset settles of the memberships, and how a member ends one its coordinator no
//! longer acknowledges.

use super::*;
use crate::api::testing::sealing;
use permguard_core::identifier::Uuid;
use permguard_host_core::operations::host::{
    IdentityResetPlan, PlanIdentityReset, RunIdentityReset,
};

fn plan(request_id: &str, mode: &str) -> PlanIdentityReset {
    PlanIdentityReset {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        mode: mode.to_owned(),
        reason: "the identity key is believed compromised".to_owned(),
    }
}

fn run(request_id: &str, planned: &IdentityResetPlan) -> RunIdentityReset {
    RunIdentityReset {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        receipt: planned.receipt.clone(),
    }
}

/// A membership this facade's Host is a member of, its coordinator `coordinator`, which nobody
/// reaches: the facade composes no peer client.
fn joined(api: &MembershipsApi, coordinator: &Host) -> [u8; 16] {
    let identity = api.host.identity.as_deref().expect("an identity");
    let mut membership_id = [0x5c; 16];
    membership_id[6] = 0x70 | (membership_id[6] & 0x0F);
    membership_id[8] = 0x80 | (membership_id[8] & 0x3F);
    let _: TaskView = task_view();
    api.sides
        .first()
        .map(AsRef::as_ref)
        .expect("memberships")
        .store
        .join(
            &Applying::for_tests(80),
            &Pending {
                capabilities: crate::membership::tests::member_capabilities(),
                membership_id,
                grant_id: [0x6c; 16],
                coordinator: coordinator.coordinator_ref(),
                member: permguard_host_core::manifest::SpaceRef {
                    identifier: crate::membership::sides::testing::space()
                        .identifier()
                        .clone(),
                    plane_id: *crate::membership::sides::testing::SPACE.as_bytes(),
                    host_id: identity.host_id(),
                    epoch: identity.epoch(),
                    fingerprint: identity.first_fingerprint().to_owned(),
                },
                selector: permguard_core::authz::Selector::parse("plane/data/*")
                    .expect("a selector"),
                tasks: vec![decisions("plane/data/*")],
                member_assurance: permguard_core::assurance::AssuranceProfile::Production,
                requested_at: permguard_core::time::unix_now(),
                coordinator_address: Some("https://coordinator.invalid:7443".to_owned()),
                identity: None,
                groups: None,
                name: None,
                authority: None,
            },
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    membership_id
}

#[tokio::test]
async fn a_normal_reset_refuses_while_a_coordinator_is_unreached_and_an_emergency_one_completes() {
    let root = scratch("reset");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(host_mut(&mut api), &volume, crate::membership::registry());
    let old = api.host.identity.as_deref().expect("an identity").host_id();

    // What this Host coordinates: one active membership, one pending; and one it is a member of.
    let active = Host::new("reset-active");
    let (active_id, _) = enrolled(&api, &active, "enrol-1").await;
    let revision = api.member(&admin(), &active_id).expect("read").revision;
    api.approve_member(
        &admin(),
        &active_id,
        ApproveMember {
            idempotency: permguard_core::idempotency::Idempotency::keyed("approve-1".to_owned()),
            expected_revision: revision,
            narrow: None,
            lease_policy: None,
            assurance: None,
            groups: None,
            name: None,
        },
    )
    .await
    .expect("approved");
    let waiting = Host::new("reset-pending");
    let (pending_id, _) = enrolled(&api, &waiting, "enrol-2").await;
    let coordinator = Host::new("reset-coordinator");
    let member_id = Uuid::from_bytes(joined(&api, &coordinator)).to_string();

    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-1", "normal"))
        .await
        .expect("planned");
    let steps: Vec<(&str, &str)> = planned
        .memberships
        .iter()
        .map(|held| (held.membership_id.as_str(), held.step.as_str()))
        .collect();
    for (id, step) in [
        (active_id.as_str(), "revoke_local"),
        (pending_id.as_str(), "reject_local"),
        (member_id.as_str(), "revoke_remote"),
    ] {
        assert!(steps.contains(&(id, step)), "{id} {step}: {steps:?}");
    }

    // Normal: the coordinator nobody reaches is named, and nothing changed.
    let refused = api
        .host
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("a coordinator did not acknowledge");
    assert_eq!(code(&refused), codes::host::IDENTITY_RESET_INCOMPLETE);
    assert!(
        !api.sides
            .first()
            .map(AsRef::as_ref)
            .expect("memberships")
            .store
            .is_fenced(),
        "a reset refused before anything irreversible lifts its fence"
    );
    let message = refused.error().expect("an error").to_string();
    assert!(
        message.contains(&coordinator.identity.host_id().hyphenated()),
        "{message}"
    );
    assert!(
        !api.host
            .identity
            .as_deref()
            .expect("an identity")
            .is_retired()
    );
    assert_eq!(
        api.member(&admin(), &active_id).expect("read").status,
        "active"
    );

    // A plan the memberships moved past is refused.
    let stale = api
        .host
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned");
    let late = Host::new("reset-late");
    enrolled(&api, &late, "enrol-3").await;
    let moved = api
        .host
        .run_identity_reset(&admin(), run("run-2", &stale))
        .await
        .expect_err("the memberships moved");
    assert_eq!(code(&moved), codes::host::REVISION_MISMATCH);

    // Emergency: the unreached membership orphaned and named, the coordinated ones ended here,
    // the identity reset.
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-3", "emergency"))
        .await
        .expect("planned");
    let done = api
        .host
        .run_identity_reset(&admin(), run("run-3", &planned))
        .await
        .expect("reset");
    assert_eq!(done.old_host_id, old);
    assert_ne!(done.host_id, old);
    assert!(done.restart_required);
    assert_eq!(done.orphaned.len(), 1);
    assert_eq!(done.orphaned[0].membership_id, member_id);
    assert_eq!(
        done.orphaned[0].coordinator.host_id,
        coordinator.identity.host_id()
    );
    let ended: Vec<(&str, &str)> = done
        .ended
        .iter()
        .map(|held| (held.membership_id.as_str(), held.status.as_str()))
        .collect();
    assert!(
        ended.contains(&(active_id.as_str(), "revoked")),
        "{ended:?}"
    );
    assert!(
        ended.contains(&(pending_id.as_str(), "rejected")),
        "{ended:?}"
    );
    assert_eq!(ended.len(), 3, "the late pending one too: {ended:?}");

    // The retry answers what the run answered; the process signs and serves nothing more.
    let again = api
        .host
        .run_identity_reset(&admin(), run("run-3", &planned))
        .await
        .expect("replayed");
    assert_eq!(again, done);
    assert!(
        api.host
            .identity
            .as_deref()
            .expect("an identity")
            .is_retired()
    );
    assert_eq!(
        code(&api.host.identity(&admin()).expect_err("retired")),
        codes::host::IDENTITY_UNAVAILABLE
    );
    assert_eq!(
        code(
            &api.host
                .plan_identity_reset(&admin(), plan("plan-4", "normal"))
                .await
                .expect_err("retired")
        ),
        codes::host::IDENTITY_UNAVAILABLE
    );
    let listed = api.members(&admin(), None, None, None).expect("listed");
    assert!(
        listed
            .members
            .iter()
            .all(|held| matches!(held.status.as_str(), "revoked" | "rejected" | "orphaned")),
        "every membership ended"
    );
}

/// BUG-0164: a membership this Host holds as a member whose coordinator does not acknowledge its
/// revocation, unreachable or answering as another Host after its own identity reset, is ended on
/// this Host by the operator's revoke plan and run: recorded `orphaned`, so its subscriptions are
/// dropped and a new membership takes its streams; it stays active at its coordinator until
/// revoked there. A coordinator answering as another Host is refused naming the way out.
#[tokio::test]
async fn a_member_ends_a_membership_its_coordinator_no_longer_acknowledges() {
    use permguard_host_core::operations::membership::{PlanMemberRevoke, RunMemberRevoke};

    let root = scratch("member-orphan");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let coordinator = Host::new("member-orphan-c");
    let id = Uuid::from_bytes(joined(&api, &coordinator)).to_string();
    let planned = api
        .plan_member_revoke(
            &admin(),
            &id,
            PlanMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "orphan-plan".to_owned(),
                ),
                reason: "the coordinator was reset".to_owned(),
                expected_revision: None,
            },
        )
        .await
        .expect("a member may plan to end its membership");
    let ended = api
        .run_member_revoke(
            &admin(),
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "orphan-run".to_owned(),
                ),
                receipt: planned.receipt.clone(),
            },
        )
        .await
        .expect("ended here, as the coordinator did not acknowledge it");
    assert_eq!(ended.status, "orphaned");
    assert_eq!(api.member(&admin(), &id).expect("read").status, "orphaned");
    let again = api
        .plan_member_revoke(
            &admin(),
            &id,
            PlanMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "orphan-plan-2".to_owned(),
                ),
                reason: "again".to_owned(),
                expected_revision: None,
            },
        )
        .await
        .expect_err("an ended membership");
    assert_eq!(code(&again), codes::host::MEMBERSHIP_TRANSITION_REFUSED);

    // What the member is told when its coordinator answers as another Host.
    let refused = crate::api::members::refusal_of(crate::membership::MembershipError::Remote {
        code: codes::host::SESSION_REFUSED.to_owned(),
        reason: crate::session::ANOTHER_HOST.to_owned(),
    });
    let error = refused.error().expect("an API error");
    assert_eq!(
        (error.class(), error.code()),
        (ErrorClass::Conflict, codes::host::SESSION_REFUSED)
    );
    assert!(
        error
            .disclosed_message(permguard_core::api::Disclosure::Minimal)
            .contains("revoke plan"),
        "{error:?}"
    );
    assert!(!crate::api::members::retryable(&refused));
}

/// WP-4.9: a reset that fails past its first irreversible step leaves the memberships fenced, and a
/// later run refused early lifts no fence it did not take.
#[tokio::test]
async fn a_reset_that_fails_past_its_first_irreversible_step_leaves_the_memberships_fenced() {
    let root = scratch("reset-fenced");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(host_mut(&mut api), &volume, crate::membership::registry());
    let fenced = |api: &MembershipsApi| api.sides.first().expect("a side").store.is_fenced();
    let broken = root
        .join("host")
        .join(crate::audit::DIRECTORY)
        .join(crate::audit::TRAILS)
        .join("security")
        .join("0".repeat(64));
    std::fs::create_dir_all(&broken).expect("a trail directory");
    std::fs::write(broken.join("META.cbor"), b"not cbor").expect("written");
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    assert!(!fenced(&api), "a plan fences nothing");
    let refused = api
        .host
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("a trail cannot be checkpointed");
    assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE);
    assert!(fenced(&api), "what is past cannot be taken back");

    let unknown = RunIdentityReset {
        receipt: "AAAA".to_owned(),
        ..run("run-early", &planned)
    };
    api.host
        .run_identity_reset(&admin(), unknown)
        .await
        .expect_err("no such receipt");
    assert!(fenced(&api), "the fence of the earlier run");
}
