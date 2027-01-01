// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_host_core::operations::host::{
    IdentityResetPlan, PlanIdentityReset, RunIdentityReset,
};
use std::sync::Arc;

use super::*;
use crate::api::Answers;
use crate::api::testing::{admin, reopen, reopen_with, scratch, sealing};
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

#[tokio::test]
async fn a_reset_plan_is_refused_without_its_grant_or_with_an_unknown_mode() {
    let root = scratch("reset-gates");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(&mut api, &volume, crate::audit::REGISTRY);
    assert!(matches!(
        api.plan_identity_reset(
            &crate::api::testing::actor("spiffe://acme/stranger"),
            plan("p", "normal")
        )
        .await,
        Err(Refusal::Denied(_))
    ));
    assert_eq!(
        code(
            &api.plan_identity_reset(&admin(), plan("p", "gentle"))
                .await
                .expect_err("no such mode")
        ),
        codes::common::INVALID_ARGUMENT
    );
    let unknown = api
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
    sealing(&mut api, &volume, crate::audit::REGISTRY);
    api.assurance.profile = "regulated".to_owned();
    let old = api.identity.as_deref().expect("an identity").host_id();

    let planned = api
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    assert_eq!(planned.approvals_required, 1);
    let refused = api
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
        .run_identity_reset(&admin(), run("run-2", &planned))
        .await
        .expect("reset once approved");
    assert_eq!(done.old_host_id, old);
    assert_ne!(done.host_id, old);
}

/// What a part of the Host holds under its identity: nothing to settle, and a fence that says
/// whether it stands.
#[derive(Default)]
struct Held {
    fenced: std::sync::atomic::AtomicBool,
}

impl Held {
    /// Asked by `api` before its identity goes.
    fn of(api: &HostApi) -> Arc<Self> {
        let held = Arc::new(Self::default());
        api.with_parts(vec![Answers {
            reset: Some(Arc::clone(&held) as Arc<dyn ResetPart>),
            ..Answers::default()
        }])
        .expect("nothing else settles a reset");
        held
    }

    fn is_fenced(&self) -> bool {
        self.fenced.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl ResetPart for Held {
    fn catch_up(&self) {}

    fn planned(&self) -> ResetPlanned {
        NothingHeld.planned()
    }

    fn fence(&self) -> Result<Box<dyn ResetFence + '_>, Refusal> {
        let stood = self.fenced.swap(true, std::sync::atomic::Ordering::SeqCst);
        Ok(Box::new(HeldFence {
            held: self,
            stays: stood,
        }))
    }
}

/// The fence of one run, lifted with it unless it was held, then or by an earlier run.
struct HeldFence<'a> {
    held: &'a Held,
    stays: bool,
}

impl Drop for HeldFence<'_> {
    fn drop(&mut self) {
        if !self.stays {
            self.held
                .fenced
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl ResetFence for HeldFence<'_> {
    fn plan(&mut self) -> String {
        NothingHeld.plan()
    }

    fn preflight(&self, now: u64) -> Result<(), Refusal> {
        NothingHeld.preflight(now)
    }

    fn holds(&self) -> Result<(), Refusal> {
        NothingHeld.holds()
    }

    fn revoke_remote<'a>(
        &'a mut self,
        _mutations: &'a dyn Engine,
        _initiator: &'a Initiator,
    ) -> BoxFuture<'a, Result<Vec<ResetOrphaned>, Refusal>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn hold(&mut self) {
        self.stays = true;
    }

    fn end(
        &mut self,
        mutations: &dyn Engine,
        initiator: &Initiator,
        now: u64,
    ) -> Result<(Vec<ResetEnded>, Vec<ResetOrphaned>), Refusal> {
        NothingHeld.end(mutations, initiator, now)
    }

    fn release(&self) {}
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
    let engine = sealing(&mut api, &volume, crate::audit::REGISTRY);
    assert_eq!(checkpoints(&engine), 0);
    let planned = api
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    api.run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect("reset");
    assert!(api.identity.as_deref().expect("an identity").is_retired());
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
    let held = Held::of(&api);
    let engine = sealing(&mut api, &volume, crate::audit::REGISTRY);
    let broken = root
        .join("host")
        .join(crate::audit::DIRECTORY)
        .join(crate::audit::TRAILS)
        .join("security")
        .join("0".repeat(64));
    std::fs::create_dir_all(&broken).expect("a trail directory");
    std::fs::write(broken.join("META.cbor"), b"not cbor").expect("written");
    let planned = api
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    let refused = api
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("a trail cannot be checkpointed");
    assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE);
    assert!(!api.identity.as_deref().expect("an identity").is_retired());
    assert!(
        held.is_fenced(),
        "past its first irreversible step the fence holds"
    );
    // A later run refused early never lifts a fence it did not take.
    let early = api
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
        held.is_fenced(),
        "the fence an earlier run held is still held"
    );

    std::fs::remove_dir_all(&broken).expect("removed");
    let planned = api
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned again");
    api.run_identity_reset(&admin(), run("run-2", &planned))
        .await
        .expect("reset");
    assert!(api.identity.as_deref().expect("an identity").is_retired());
    assert!(checkpoints(&engine) >= 1);
}

/// WP-4.9: a reset requires a recovery audit checkpoint, so a process that seals no trail is
/// refused before it fences or changes anything.
#[tokio::test]
async fn a_process_that_seals_no_trail_refuses_the_reset_before_anything_changes() {
    let root = scratch("reset-no-signer");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let held = Held::of(&api);
    let planned = api
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    // No audit engine, then an engine composed without a signer: each refused alike.
    for (case, request_id) in [("no engine", "run-1"), ("no signer", "run-2")] {
        if case == "no signer" {
            let identity = api.identity.as_deref().expect("an identity");
            let engine = Arc::new(
                crate::audit::Engine::open(
                    &volume,
                    crate::audit::REGISTRY,
                    crate::audit::Stamp {
                        host_id: identity.host_id(),
                        boot_id: identity.boot_id(),
                        build: "test".to_owned(),
                        config_revision: crate::audit::config_revision(std::iter::empty()),
                    },
                    Arc::clone(&api.time),
                    None,
                )
                .expect("the audit engine opens"),
            );
            api.audit = Some(engine);
        }
        let refused = api
            .run_identity_reset(&admin(), run(request_id, &planned))
            .await
            .expect_err(case);
        assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE, "{case}");
        assert!(
            !api.identity.as_deref().expect("an identity").is_retired(),
            "{case}"
        );
        assert!(!held.is_fenced(), "{case}: refused before the fence");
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

fn with_streams(api: &mut HostApi, engine: &Arc<Closing>) {
    // Every stream the Host ships, what a reset seals and closes.
    api.shipping = Some(Arc::clone(engine) as Arc<dyn crate::composition::StreamShipping>);
}

/// BUG-0163: an online reset seals and closes the streams before the rings that sign them retire,
/// so a decision the log requires is refused from there until the restart, never journaled into a
/// run its identity can no longer seal; streams that cannot be sealed refuse the reset, the
/// identity unchanged. After the reset the drain ships nothing: the identity is retired.
#[tokio::test]
async fn a_reset_seals_and_closes_the_streams_before_its_rings_retire() {
    let root = scratch("reset-streams");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    sealing(&mut api, &volume, crate::audit::REGISTRY);
    let refusing = Arc::new(Closing {
        fails: true,
        ..Closing::default()
    });
    with_streams(&mut api, &refusing);
    let planned = api
        .plan_identity_reset(&admin(), plan("plan-1", "emergency"))
        .await
        .expect("planned");
    let refused = api
        .run_identity_reset(&admin(), run("run-1", &planned))
        .await
        .expect_err("the streams cannot be sealed");
    assert_eq!(code(&refused), codes::host::AUDIT_UNAVAILABLE);
    assert!(!api.identity_retired(), "the identity unchanged");

    let closing = Arc::new(Closing::default());
    with_streams(&mut api, &closing);
    let planned = api
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned again");
    api.run_identity_reset(&admin(), run("run-2", &planned))
        .await
        .expect("reset");
    assert_eq!(
        closing.closed.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "sealed and closed once, before the identity retired"
    );
    assert!(api.identity_retired());
}
