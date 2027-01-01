// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_host_core::operations::host::{
    IdentityResetPlan, PlanIdentityReset, RunIdentityReset,
};
use std::sync::Arc;

use super::*;
use crate::api::members::MembershipsApi;
use crate::api::members::testing::{change_side, host_mut, reopen, reopen_with};
use crate::api::members::tests::{enrolled, task_view};
use crate::api::testing::{admin, scratch};
use crate::membership::record::Pending;
use crate::membership::tests::{Host, decisions};
use crate::operations::mutation::Applying;
use permguard_core::identifier::Uuid;
use permguard_host_core::operations::membership::{ApproveMember, TaskView};
use permguard_host_core::rings::HOST_OPERATIONS;

fn code(refusal: &Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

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
    sealing(&mut api, &volume);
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

#[tokio::test]
async fn a_reset_plan_is_refused_without_its_grant_or_with_an_unknown_mode() {
    let root = scratch("reset-gates");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(&mut api, &volume);
    assert!(matches!(
        api.host
            .plan_identity_reset(
                &crate::api::testing::actor("spiffe://acme/stranger"),
                plan("p", "normal")
            )
            .await,
        Err(Refusal::Denied(_))
    ));
    assert_eq!(
        code(
            &api.host
                .plan_identity_reset(&admin(), plan("p", "gentle"))
                .await
                .expect_err("no such mode")
        ),
        codes::common::INVALID_ARGUMENT
    );
    let unknown = api
        .host
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("r".to_owned()),
                receipt: crate::api::testing::unknown_receipt(),
            },
        )
        .await
        .expect_err("no such plan");
    assert_eq!(code(&unknown), codes::host::PLAN_UNKNOWN);
}

/// Under dual control a reset runs once another holder of `identity.admin` approved its plan
/// (WP-3.9).
#[tokio::test]
async fn under_dual_control_a_reset_runs_once_another_operator_approved_it() {
    use permguard_host_core::operations::host::ApprovePlan;

    const SECOND: &str = "spiffe://acme/operators/second";
    let root = scratch("reset-dual");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(&mut api, &volume);
    host_mut(&mut api).assurance.profile = "regulated".to_owned();
    let old = api.host.identity.as_deref().expect("an identity").host_id();

    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    assert_eq!(planned.approvals_required, 1);
    let refused = api
        .host
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("not approved");
    assert_eq!(code(&refused), codes::host::PLAN_APPROVALS_MISSING);

    crate::api::testing::grant_to(
        SECOND,
        &[permguard_core::authz::operations::IDENTITY_ADMIN],
        &permguard_core::authz::Selector::under(permguard_core::authz::Resource::host())
            .to_string(),
    );
    let approved = api
        .host
        .approve_plan(
            &crate::api::testing::actor(SECOND),
            &planned.plan_id,
            ApprovePlan {
                idempotency: permguard_core::idempotency::Idempotency::keyed("a-1".to_owned()),
            },
        )
        .await
        .expect("approved");
    assert_eq!(approved.plan.status, "ready");

    let done = api
        .host
        .run_identity_reset(&admin(), run("run-2", &planned))
        .await
        .expect("reset once approved");
    assert_eq!(done.old_host_id, old);
    assert_ne!(done.host_id, old);
}

/// An audit engine on `volume` sealing under the facade's `host.operations` ring, holding one
/// operations record: what a composed server hands the facade.
fn sealing(
    api: &mut MembershipsApi,
    volume: &permguard_host_core::storage::volume::Volume,
) -> Arc<crate::audit::Engine> {
    let identity = api.host.identity.as_deref().expect("an identity");
    let engine = Arc::new(
        crate::audit::Engine::open(
            volume,
            crate::membership::registry(),
            crate::audit::Stamp {
                host_id: identity.host_id(),
                boot_id: identity.boot_id(),
                build: "test".to_owned(),
                config_revision: crate::audit::config_revision(std::iter::empty()),
            },
            Arc::clone(&api.host.time),
            None,
        )
        .expect("the audit engine opens"),
    );
    let ring = api
        .host
        .keys
        .rings()
        .iter()
        .find(|ring| ring.id() == HOST_OPERATIONS)
        .cloned()
        .expect("the operations ring");
    engine.seal_with(ring);
    engine
        .append(
            &permguard_core::AuditEvent::new(
                "server.start",
                permguard_core::Subject::System("host"),
            ),
            None,
        )
        .expect("an operations record");
    host_mut(api).audit = Some(Arc::clone(&engine));
    engine
}

fn checkpoints(engine: &crate::audit::Engine) -> usize {
    engine
        .checkpoints(crate::audit::Class::Operations, crate::audit::HOST, None)
        .expect("listed")
        .files
        .len()
}

/// WP-4.9: the reset checkpoints every audit trail before the ring that signs the checkpoints
/// retires with the identity.
#[tokio::test]
async fn a_reset_checkpoints_the_audit_trails_before_its_rings_retire() {
    let root = scratch("reset-sealed");
    let trail = Arc::new(crate::api::testing::Recording::default());
    let (mut api, _, volume) = reopen_with(&root, vec![HOST_OPERATIONS], Arc::clone(&trail));
    let engine = sealing(&mut api, &volume);
    assert_eq!(checkpoints(&engine), 0);
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    api.host
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect("reset");
    assert!(
        api.host
            .identity
            .as_deref()
            .expect("an identity")
            .is_retired()
    );
    assert_eq!(
        checkpoints(&engine),
        1,
        "sealed while the operations ring was active"
    );
    // SEC-027: the reset is a security mutation of the Host's space, its outcome record
    // carrying the first number of its `security_seq`; its plan takes none.
    let numbered: Vec<Vec<(String, String)>> = trail
        .facts
        .lock()
        .expect("the trail")
        .iter()
        .filter(|(action, facts)| {
            facts.iter().any(|(name, _)| name == "security_number")
                && [AUDIT_RESET, AUDIT_RESET_PLANNED].contains(&action.as_str())
        })
        .map(|(action, facts)| {
            assert_eq!(action, AUDIT_RESET, "a plan takes no number");
            facts.clone()
        })
        .collect();
    let host = permguard_host_core::ids::PlaneId::HOST.to_string();
    assert_eq!(
        numbered,
        [vec![
            ("plane_id".to_owned(), host),
            ("security_epoch".to_owned(), "0".to_owned()),
            ("security_number".to_owned(), "1".to_owned()),
        ]]
    );
}

/// WP-4.9: a trail that cannot be checkpointed refuses the reset, the identity unchanged; once it
/// can, the reset planned again runs.
#[tokio::test]
async fn a_checkpoint_that_fails_refuses_the_reset_and_leaves_the_identity() {
    let root = scratch("reset-unsealed");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let engine = sealing(&mut api, &volume);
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
    let refused = api
        .host
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("a trail cannot be checkpointed");
    assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE);
    assert!(
        !api.host
            .identity
            .as_deref()
            .expect("an identity")
            .is_retired()
    );
    assert!(
        api.sides
            .first()
            .map(AsRef::as_ref)
            .expect("memberships")
            .store
            .is_fenced(),
        "past its first irreversible step the fence holds"
    );
    // A later run refused early never lifts a fence it did not take.
    let early = api
        .host
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "run-early".to_owned(),
                ),
                receipt: "AAAA".to_owned(),
            },
        )
        .await
        .expect_err("no such receipt");
    assert_ne!(code(&early), codes::host::AUDIT_UNAVAILABLE);
    assert!(
        api.sides
            .first()
            .map(AsRef::as_ref)
            .expect("memberships")
            .store
            .is_fenced(),
        "the fence an earlier run held is still held"
    );

    std::fs::remove_dir_all(&broken).expect("removed");
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned again");
    api.host
        .run_identity_reset(&admin(), run("run-2", &planned))
        .await
        .expect("reset");
    assert!(
        api.host
            .identity
            .as_deref()
            .expect("an identity")
            .is_retired()
    );
    assert!(checkpoints(&engine) >= 1);
}

/// WP-4.9: a reset requires a recovery audit checkpoint, so a process that seals no trail is
/// refused before it fences or changes anything.
#[tokio::test]
async fn a_process_that_seals_no_trail_refuses_the_reset_before_anything_changes() {
    let root = scratch("reset-no-signer");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    // No audit engine, then an engine composed without a signer: each refused alike.
    for (case, request_id) in [("no engine", "run-1"), ("no signer", "run-2")] {
        if case == "no signer" {
            let identity = api.host.identity.as_deref().expect("an identity");
            let engine = Arc::new(
                crate::audit::Engine::open(
                    &volume,
                    crate::membership::registry(),
                    crate::audit::Stamp {
                        host_id: identity.host_id(),
                        boot_id: identity.boot_id(),
                        build: "test".to_owned(),
                        config_revision: crate::audit::config_revision(std::iter::empty()),
                    },
                    Arc::clone(&api.host.time),
                    None,
                )
                .expect("the audit engine opens"),
            );
            host_mut(&mut api).audit = Some(engine);
        }
        let refused = api
            .host
            .run_identity_reset(&admin(), run(request_id, &planned))
            .await
            .expect_err(case);
        assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE, "{case}");
        assert!(
            !api.host
                .identity
                .as_deref()
                .expect("an identity")
                .is_retired(),
            "{case}"
        );
        assert!(
            !api.sides
                .first()
                .map(AsRef::as_ref)
                .expect("memberships")
                .store
                .is_fenced(),
            "{case}: refused before the fence"
        );
    }
}

/// A stream engine that says when it was closed, or refuses to be.
#[derive(Default)]
struct Closing {
    closed: std::sync::atomic::AtomicUsize,
    fails: bool,
}

impl crate::composition::StreamShipping for Closing {
    fn due(&self, _: &crate::composition::Subscribed<'_>) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn next(
        &self,
        _: &crate::composition::Subscribed<'_>,
        _: &str,
        _: u64,
        _: u64,
    ) -> Result<Option<crate::composition::Shipment>, String> {
        Ok(None)
    }

    fn answered(
        &self,
        _: &crate::composition::Subscribed<'_>,
        _: &str,
        _: &crate::composition::Shipment,
        _: &[u8],
    ) -> Result<bool, String> {
        Ok(false)
    }

    fn deferred(&self, _: &crate::composition::Subscribed<'_>, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn retain(&self, _: &[u8; 16], _: &[String]) -> Result<(), String> {
        Ok(())
    }

    fn refused(&self) -> Result<Vec<crate::composition::RefusedShipping>, String> {
        Ok(Vec::new())
    }

    fn close(&self) -> Result<usize, String> {
        self.closed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fails {
            return Err("a stream could not be sealed".to_owned());
        }
        Ok(3)
    }
}

fn with_streams(api: &mut MembershipsApi, engine: &Arc<Closing>) {
    change_side(api, 0, |side| {
        side.shipping = Some(Arc::clone(engine) as Arc<dyn crate::composition::StreamShipping>);
    });
    // Every stream the Host ships, what a reset seals and closes.
    host_mut(api).shipping =
        Some(Arc::clone(engine) as Arc<dyn crate::composition::StreamShipping>);
}

/// BUG-0163: an online reset seals and closes the streams before the rings that sign them retire,
/// so a decision the log requires is refused from there until the restart, never journaled into a
/// run its identity can no longer seal; streams that cannot be sealed refuse the reset, the
/// identity unchanged. After the reset the drain ships nothing: the identity is retired.
#[tokio::test]
async fn a_reset_seals_and_closes_the_streams_before_its_rings_retire() {
    let root = scratch("reset-streams");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(&mut api, &volume);
    let refusing = Arc::new(Closing {
        fails: true,
        ..Closing::default()
    });
    with_streams(&mut api, &refusing);
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    let refused = api
        .host
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("the streams cannot be sealed");
    assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE);
    assert!(!api.host.identity_retired(), "the identity unchanged");

    let closing = Arc::new(Closing::default());
    with_streams(&mut api, &closing);
    let planned = api
        .host
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned again");
    api.host
        .run_identity_reset(&admin(), run("run-2", &planned))
        .await
        .expect("reset");
    assert_eq!(
        closing.closed.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "sealed and closed once, before the identity retired"
    );
    assert!(api.host.identity_retired());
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
