// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The fences of a Control Plane: transitions, acknowledgements by replica, participants kept,
//! exclusions on their own barrier, and the check on a call's resource (SEC-038, ARCH-003,
//! ARCH-005).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector, TenantClaim,
    TokenGrant, operations,
};
use permguard_core::fence::{Barrier, FenceState, FencedCall};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{Tenant, TenantType};
use permguard_core::{Refusal, codes};
use permguard_host::composition::{Authorization, MutationHandle};

use super::*;

fn scratch(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "permguard-fences-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("created");
    root
}

fn host(at: u8) -> HostId {
    HostId::from_bytes([at; 16])
}

/// The fences under `root`, changed through a mutation transaction of their own.
fn fences(root: &std::path::Path) -> Arc<Fences> {
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root.join("volume"),
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("a test volume");
    let engine = permguard_host::operations::mutation::Mutations::open_offline(
        &volume,
        permguard_host::audit::REGISTRY,
        "test",
    )
    .expect("a mutation transaction");
    Fences::testing(
        root.join("fences"),
        Arc::new(Authorization::closed()),
        Some(MutationHandle::new(Arc::new(engine), DOMAIN)),
    )
}

/// A principal of `tenant`, of type `kind`, holding `operations` on `selector`.
fn principal(tenant: Tenant, kind: TenantType, operations: &[&str], selector: &str) -> Actor {
    named("mario", tenant, kind, operations, selector)
}

/// [`principal`], named `name`.
fn named(
    name: &str,
    tenant: Tenant,
    kind: TenantType,
    operations: &[&str],
    selector: &str,
) -> Actor {
    pool_object("identity", name, tenant, kind, operations, selector)
}

/// The object `object_kind`/`name` of `tenant`'s pool `default`, of type `kind`, holding
/// `operations` on `selector`.
fn pool_object(
    object_kind: &str,
    name: &str,
    tenant: Tenant,
    kind: TenantType,
    operations: &[&str],
    selector: &str,
) -> Actor {
    Actor::Authenticated(ActorContext::of_token(
        Principal::of_subject(
            "https://authority.test",
            &format!(
                "permguard://cluster.local/global/local-region/{tenant}/identity-pool/default/{object_kind}/{name}"
            ),
        )
        .expect("a principal"),
        TokenGrant {
            tenant: Some(TenantClaim {
                id: tenant,
                r#type: kind,
            }),
            expires_at: u64::MAX,
            degraded: false,
            audience: "permguard".to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            details: vec![AuthorizationDetail {
                actions: operations.iter().map(|op| (*op).to_owned()).collect(),
                selector: Selector::parse(selector).expect("a selector"),
            }],
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// An administrator holding `tenants.fence` on the whole Control Plane.
fn administrator() -> Actor {
    principal(
        Tenant::Platform,
        TenantType::Administration,
        &[operations::TENANTS_FENCE],
        "plane/control/*",
    )
}

fn code(refusal: Refusal) -> &'static str {
    refusal.code()
}

fn report(plane_id: &str, acknowledged: Vec<(Tenant, u64, bool)>) -> Report {
    Report {
        data_plane: "permguard://cluster.local/global/local-region/platform/data-plane/dp-01"
            .to_owned(),
        plane_id: plane_id.to_owned(),
        expire_after: Some(600),
        acknowledged,
    }
}

fn application() -> BTreeSet<Tenant> {
    std::iter::once(Tenant::Platform).collect()
}

/// SEC-038: `open` and `suspended` go to each other, either to `deleting`, which is final; a
/// change on a generation no longer live is `revision_conflict`; each change raises the
/// generation; `tenants.fence` is asked on the tenant.
#[test]
fn sec_038_a_fence_moves_only_between_its_states_and_its_generation_rises() {
    let root = scratch("transitions");
    let fences = fences(&root);
    let admin = administrator();
    let key = |key: &str| Idempotency::keyed(key);

    let suspended = fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Suspended,
            Some(0),
            &key("1"),
        )
        .expect("open to suspended");
    assert_eq!(
        (suspended.record.state, suspended.record.generation),
        (FenceState::Suspended, 1)
    );
    assert_eq!(suspended.answer().revision, 1);
    assert_eq!(
        suspended.answer().propagation,
        "complete",
        "no participant yet"
    );

    let stale = fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Open,
            Some(0),
            &key("2"),
        )
        .expect_err("a generation no longer live");
    assert_eq!(code(stale), codes::catalog::REVISION_CONFLICT);
    let same = fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Suspended,
            None,
            &key("3"),
        )
        .expect_err("no change");
    assert_eq!(code(same), codes::iam::FENCE_TRANSITION);
    fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Open,
            Some(1),
            &key("4"),
        )
        .expect("suspended to open");
    let deleting = fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Deleting,
            None,
            &key("5"),
        )
        .expect("open to deleting");
    assert_eq!(deleting.record.generation, 3);
    for state in [FenceState::Open, FenceState::Suspended] {
        let refused = fences
            .set(&admin, Tenant::Platform, state, None, &key(state.as_str()))
            .expect_err("deleting is final");
        assert_eq!(code(refused), codes::iam::FENCE_TRANSITION);
    }

    // A retry with its key learns the first answer and changes nothing.
    let again = fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Deleting,
            None,
            &key("5"),
        )
        .expect("replayed");
    assert_eq!(again.record.generation, 3);

    // Another tenant's principal holds nothing on this tenant.
    let other = Tenant::parse("2000000000000170").expect("a tenant");
    let outsider = principal(
        other,
        TenantType::Application,
        &[operations::TENANTS_FENCE],
        &format!("plane/control/tenant/{other}/*"),
    );
    let refused = fences
        .set(
            &outsider,
            Tenant::Platform,
            FenceState::Suspended,
            None,
            &key("6"),
        )
        .expect_err("another tenant");
    assert!(matches!(refused, Refusal::Denied(_)));
}

/// SEC-038: a fence is acknowledged by replica, never by Data Plane: one replica's
/// acknowledgement never counts for another of the same identifier; a participant stays listed
/// whatever happens to its sessions; the fence is in force once every participant acknowledged.
#[test]
fn sec_038_each_replica_acknowledges_for_itself_and_stays_a_participant() {
    let root = scratch("replicas");
    let fences = fences(&root);
    let admin = administrator();
    // Two replicas of one Data Plane mirror a zone of the tenant: both are participants.
    fences
        .round(host(1), &report("p1", Vec::new()), &application())
        .expect("a round");
    fences
        .round(host(2), &report("p2", Vec::new()), &application())
        .expect("a round");
    let changed = fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Suspended,
            None,
            &Idempotency::keyed("s"),
        )
        .expect("suspended");
    assert_eq!(changed.record.participants.len(), 2);
    assert!(!changed.record.in_force());
    assert_eq!(changed.answer().propagation, "pending");

    // The first replica acknowledges in a round of its own session: the second still has not.
    let answered = fences
        .round(
            host(1),
            &report("p1", vec![(Tenant::Platform, 1, false)]),
            &application(),
        )
        .expect("a round");
    assert_eq!(answered[0].generation, 1);
    assert_eq!(answered[0].state, FenceState::Suspended);
    let record = fences.record(Tenant::Platform).expect("read");
    assert!(
        !record.in_force(),
        "one replica's acknowledgement is not another's"
    );
    // A replica acknowledging a generation it was never given counts only up to the live one.
    fences
        .round(
            host(2),
            &report("p2", vec![(Tenant::Platform, 9, false)]),
            &application(),
        )
        .expect("a round");
    let record = fences.record(Tenant::Platform).expect("read");
    assert!(record.in_force());
    assert!(record.participants.iter().all(|p| p.acknowledged == 1));

    // A round that no longer lists the tenant, a closed session, removes no participant.
    fences
        .round(host(1), &report("p1", Vec::new()), &BTreeSet::new())
        .expect("a round");
    assert_eq!(
        fences
            .record(Tenant::Platform)
            .expect("read")
            .participants
            .len(),
        2
    );
}

/// D-058 (SEC-038): on a restored Control Plane a replica's round may be older than the last it ran
/// with the one it replaces, so an `expired` barrier counts from no sooner than it serves; a round run
/// since counts from itself, and a replica that reported no `expire_after` is not excluded for it.
#[test]
fn sec_038_an_expired_barrier_counts_from_when_a_restored_control_plane_serves() {
    let root = scratch("restored");
    let unrestored = fences(&root);
    let admin = administrator();
    let dp = "permguard://cluster.local/global/local-region/platform/data-plane/dp-01";
    let tenant = Tenant::parse("2000000000000170").expect("a tenant");
    let reached: BTreeSet<Tenant> = std::iter::once(tenant).collect();
    unrestored
        .round(host(1), &report("p1", Vec::new()), &reached)
        .expect("a round");
    unrestored
        .set(
            &admin,
            tenant,
            FenceState::Deleting,
            None,
            &Idempotency::keyed("d"),
        )
        .expect("deleting");
    let ran = |at: u64, expire_after: Option<u64>| {
        unrestored
            .store
            .record_round(&Round {
                host_id: host(1),
                plane_id: "p1".to_owned(),
                data_plane: dp.to_owned(),
                at,
                expire_after,
            })
            .expect("kept");
    };
    let excluded = |since: Option<u64>, key: &str| {
        let fences = Fences {
            restored: since,
            ..(*unrestored).clone()
        };
        fences.exclude(
            &admin,
            tenant,
            dp,
            None,
            Barrier::Expired,
            None,
            &Idempotency::keyed(key),
        )
    };
    let now = permguard_core::time::unix_now();

    // `time.max_clock_skew` is 30 seconds here.
    for (key, since, at, expire_after) in [
        ("just restored", now, 1_000, Some(600)),
        ("inside the bound since", now - 500, 1_000, Some(600)),
        ("a round since", now - 10_000, now, Some(600)),
        ("no bound reported", now - 10_000, 1_000, None),
    ] {
        ran(at, expire_after);
        let unmet = excluded(Some(since), key).expect_err(key);
        assert_eq!(code(unmet), codes::iam::BARRIER_UNMET, "{key}");
    }
    ran(1_000, Some(600));
    excluded(Some(now - 700), "past the bound since").expect("expired");
    let _ = std::fs::remove_dir_all(&root);
}

/// SEC-038: under `deleting` a replica's cleanup is recorded from its own round; one that does
/// not acknowledge is excluded only on its own barrier: `expired` past the `expire_after` it
/// reported plus `time.max_clock_skew`, never without one; `stopped` as stated, recorded with
/// the caller; no exclusion before `deleting`.
#[test]
fn sec_038_a_replica_is_excluded_only_on_its_own_barrier() {
    let root = scratch("exclusions");
    let fences = fences(&root);
    let admin = administrator();
    let dp = "permguard://cluster.local/global/local-region/platform/data-plane/dp-01";
    let other = Tenant::parse("2000000000000170").expect("a tenant");
    let reached: BTreeSet<Tenant> = std::iter::once(other).collect();
    for (at, plane) in [(1, "p1"), (2, "p2"), (3, "p3")] {
        fences
            .round(host(at), &report(plane, Vec::new()), &reached)
            .expect("a round");
    }
    let refused = fences
        .exclude(
            &admin,
            other,
            dp,
            Some(&host(1).hyphenated()),
            Barrier::Stopped,
            None,
            &Idempotency::keyed("e0"),
        )
        .expect_err("not deleting");
    assert_eq!(code(refused), codes::iam::FENCE_TRANSITION);
    fences
        .set(
            &admin,
            other,
            FenceState::Deleting,
            None,
            &Idempotency::keyed("d"),
        )
        .expect("deleting");

    // The first replica cleans up and acknowledges in its round.
    fences
        .round(host(1), &report("p1", vec![(other, 1, true)]), &reached)
        .expect("a round");
    let record = fences.record(other).expect("read");
    assert_eq!(record.deletion(), Some("pending"));
    assert_eq!(record.cleanup(&record.participants[0]), Some("cleaned"));

    // The second ran its last round just now: `expired` does not hold yet.
    let unmet = fences
        .exclude(
            &admin,
            other,
            dp,
            Some(&host(2).hyphenated()),
            Barrier::Expired,
            None,
            &Idempotency::keyed("e1"),
        )
        .expect_err("its mirrors have not expired");
    assert_eq!(code(unmet), codes::iam::BARRIER_UNMET);
    // Its last round long ago, with the `expire_after` it reported: `expired` holds.
    fences
        .store
        .record_round(&Round {
            host_id: host(2),
            plane_id: "p2".to_owned(),
            data_plane: dp.to_owned(),
            at: 1_000,
            expire_after: Some(600),
        })
        .expect("kept");
    fences
        .exclude(
            &admin,
            other,
            dp,
            Some(&host(2).hyphenated()),
            Barrier::Expired,
            None,
            &Idempotency::keyed("e2"),
        )
        .expect("expired");
    // A replica that reported no `expire_after` is excluded only as `stopped`.
    fences
        .store
        .record_round(&Round {
            host_id: host(3),
            plane_id: "p3".to_owned(),
            data_plane: dp.to_owned(),
            at: 1_000,
            expire_after: None,
        })
        .expect("kept");
    let unmet = fences
        .exclude(
            &admin,
            other,
            dp,
            Some(&host(3).hyphenated()),
            Barrier::Expired,
            None,
            &Idempotency::keyed("e3"),
        )
        .expect_err("no expire_after");
    assert_eq!(code(unmet), codes::iam::BARRIER_UNMET);
    let excluded = fences
        .exclude(
            &admin,
            other,
            dp,
            Some(&host(3).hyphenated()),
            Barrier::Stopped,
            None,
            &Idempotency::keyed("e4"),
        )
        .expect("stopped");
    let record = excluded.record;
    let stopped = record
        .participants
        .iter()
        .find(|p| p.host_id == host(3))
        .and_then(|p| p.exclusion.clone())
        .expect("excluded");
    assert_eq!(stopped.barrier, Barrier::Stopped);
    assert!(stopped.stated_by.contains("identity/mario"));
    assert_eq!(record.deletion(), Some("out_of_service"));
    assert!(
        record.in_force(),
        "under deleting, an excluded replica is in force"
    );
    // Nobody pending is left: an exclusion names no replica.
    let none = fences
        .exclude(
            &admin,
            other,
            dp,
            None,
            Barrier::Stopped,
            None,
            &Idempotency::keyed("e5"),
        )
        .expect_err("nothing pending");
    assert_eq!(code(none), codes::common::NOT_FOUND);
}

/// Tenants, `--barrier stopped` under `operations.dual_control` (D-WP97-3): one operator alone is
/// refused, the exclusion planned and nothing excluded; the planner cannot approve its own plan,
/// nor run it before another principal holding `tenants.fence` approved it; another principal
/// cannot run it, and the plan runs only for the exclusion it was made for; once approved, the
/// planner's exclusion runs, consumes the plan and records it whole.
#[test]
fn sec_038_a_stopped_barrier_under_dual_control_takes_a_second_principal() {
    let root = scratch("dual-control");
    let mut fences = (*fences(&root)).clone();
    fences.dual_control = true;
    let mario = administrator();
    let lucia = named(
        "lucia",
        Tenant::Platform,
        TenantType::Administration,
        &[operations::TENANTS_FENCE],
        "plane/control/*",
    );
    let dp = "permguard://cluster.local/global/local-region/platform/data-plane/dp-01";
    let tenant = Tenant::parse("2000000000000187").expect("a tenant");
    let reached: BTreeSet<Tenant> = std::iter::once(tenant).collect();
    for (at, plane) in [(1, "p1"), (2, "p2")] {
        fences
            .round(host(at), &report(plane, Vec::new()), &reached)
            .expect("a round");
    }
    fences
        .set(
            &mario,
            tenant,
            FenceState::Deleting,
            None,
            &Idempotency::keyed("d"),
        )
        .expect("deleting");
    let exclude = |actor: &Actor, at: u8, plan: Option<&str>, key: &str| {
        fences.exclude(
            actor,
            tenant,
            dp,
            Some(&host(at).hyphenated()),
            Barrier::Stopped,
            plan,
            &Idempotency::keyed(key),
        )
    };

    // One operator alone: planned, refused, nothing excluded.
    let alone = exclude(&mario, 1, None, "x1").expect_err("one operator alone");
    assert_eq!(code(alone), codes::host::PLAN_APPROVALS_MISSING);
    let record = fences.record(tenant).expect("read");
    assert!(record.participants.iter().all(|p| p.exclusion.is_none()));
    let [held] = record.plans.as_slice() else {
        panic!("one plan: {:?}", record.plans);
    };
    let plan_id = held.plan.plan_id.clone();
    assert!(held.plan.principal.ends_with("identity/mario"));
    assert_eq!(held.request["data_plane"], dp);

    // The planner neither approves nor runs it alone.
    let own = fences
        .approve(&mario, tenant, &plan_id, &Idempotency::keyed("a0"))
        .expect_err("self-approval");
    assert_eq!(code(own), codes::host::PLAN_SELF_APPROVAL);
    let early = exclude(&mario, 1, Some(&plan_id), "x2").expect_err("not approved yet");
    assert_eq!(code(early), codes::host::PLAN_APPROVALS_MISSING);

    // A distinct principal approves; it cannot run the planner's plan itself.
    let approved = fences
        .approve(&lucia, tenant, &plan_id, &Idempotency::keyed("a1"))
        .expect("approved");
    let approval = &approved.record.plans[0].plan.approvals[0];
    assert!(approval.principal.ends_with("identity/lucia"));
    assert_eq!(approval.operation_id, approved.operation_id);
    let twice = fences
        .approve(&lucia, tenant, &plan_id, &Idempotency::keyed("a2"))
        .expect_err("once each");
    assert_eq!(code(twice), codes::host::PLAN_APPROVAL_REFUSED);
    let stranger = exclude(&lucia, 1, Some(&plan_id), "x3").expect_err("not lucia's plan");
    assert_eq!(code(stranger), codes::host::PLAN_UNKNOWN);
    let other = exclude(&mario, 2, Some(&plan_id), "x4").expect_err("another exclusion");
    assert_eq!(code(other), codes::host::PLAN_DIGEST_MISMATCH);

    // The planner runs it: excluded, the plan consumed and recorded whole.
    let excluded = exclude(&mario, 1, Some(&plan_id), "x5").expect("excluded");
    let exclusion = excluded
        .record
        .participants
        .iter()
        .find(|p| p.host_id == host(1))
        .and_then(|p| p.exclusion.clone())
        .expect("excluded");
    let recorded = exclusion.approval.expect("the plan recorded");
    assert_eq!(recorded.plan_id, plan_id);
    assert!(recorded.planned_by.ends_with("identity/mario"));
    assert_eq!(recorded.approved_by.len(), 1);
    assert!(recorded.approved_by[0].ends_with("identity/lucia"));
    assert!(excluded.record.plans.is_empty(), "consumed");
    let again = exclude(&mario, 1, Some(&plan_id), "x6").expect_err("run once");
    assert_eq!(code(again), codes::host::PLAN_UNKNOWN);
    // `expired` is not dual-controlled: no plan is asked of it.
    let expired = fences
        .exclude(
            &mario,
            tenant,
            dp,
            Some(&host(2).hyphenated()),
            Barrier::Expired,
            None,
            &Idempotency::keyed("x7"),
        )
        .expect_err("its mirrors have not expired");
    assert_eq!(code(expired), codes::iam::BARRIER_UNMET);
}

/// SEC-038: a fence is checked against the resource a call names: a selector over the whole
/// Plane reaches a suspended tenant no further than its fence serves, reads by an identity or a
/// workload of type `administration` (D-001), audit reads, collection and `tenants.fence` only.
#[test]
fn sec_038_a_fence_serves_a_call_by_what_it_is_never_by_the_selector() {
    let root = scratch("check");
    let fences = fences(&root);
    let admin = administrator();
    fences
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Suspended,
            None,
            &Idempotency::keyed("s"),
        )
        .expect("suspended");
    let workload = Actor::Anonymous;
    for (actor, operation, served) in [
        (&admin, operations::CATALOG_READ, true),
        (&admin, operations::CATALOG_WRITE, false),
        (&workload, operations::CATALOG_READ, false),
        (&workload, operations::AUDIT_READ, true),
        (&workload, operations::GC_MANAGE, true),
        (&workload, operations::TENANTS_FENCE, true),
        (&workload, operations::POLICY_PUSH, false),
    ] {
        let answer = fences.serves(actor, operation, Tenant::Platform);
        assert_eq!(answer.is_ok(), served, "{operation}");
        if let Err(refused) = answer {
            assert_eq!(code(refused), codes::iam::TENANT_FENCED);
        }
    }
    // D-001: the reads a suspended tenant serves are an identity's or a workload's of type
    // `administration`; an application of that type is never that principal, nor is an identity
    // of type `application`.
    let operator = pool_object(
        "workload",
        "operator",
        Tenant::Platform,
        TenantType::Administration,
        &[operations::CATALOG_READ],
        "plane/control/*",
    );
    let pipeline = pool_object(
        "application",
        "pipeline",
        Tenant::Platform,
        TenantType::Administration,
        &[operations::CATALOG_READ],
        "plane/control/*",
    );
    let lucia = named(
        "lucia",
        Tenant::Platform,
        TenantType::Application,
        &[operations::CATALOG_READ],
        "plane/control/tenant/platform/profile/native/*",
    );
    assert!(
        fences
            .serves(&operator, operations::CATALOG_READ, Tenant::Platform)
            .is_ok()
    );
    for refused in [&pipeline, &lucia] {
        let answer = fences.serves(refused, operations::CATALOG_READ, Tenant::Platform);
        assert_eq!(
            code(answer.expect_err("not an administration principal")),
            codes::iam::TENANT_FENCED
        );
    }
    // Another tenant is not fenced by this one's fence.
    let other = Tenant::parse("2000000000000170").expect("a tenant");
    assert!(
        fences
            .serves(&workload, operations::POLICY_PUSH, other)
            .is_ok()
    );
    assert!(
        fences
            .check(Tenant::Platform, FencedCall::Deletion)
            .is_err()
    );
}

/// ARCH-003 (the Control Plane's part), ARCH-005: a fence changed through its API takes effect
/// at the next call, with no restart, and another composition over the same state reads the same
/// fence, generation and participants: nothing of them is held in the process.
#[test]
fn arch_003_arch_005_a_fence_is_state_read_the_same_by_another_composition() {
    let root = scratch("state");
    let first = fences(&root);
    first
        .round(host(7), &report("p7", Vec::new()), &application())
        .expect("a round");
    first
        .set(
            &administrator(),
            Tenant::Platform,
            FenceState::Suspended,
            None,
            &Idempotency::keyed("s"),
        )
        .expect("suspended");
    assert!(first.check(Tenant::Platform, FencedCall::Other).is_err());
    let second = Fences::testing(root.join("fences"), Arc::new(Authorization::closed()), None);
    assert_eq!(
        second.record(Tenant::Platform).expect("read"),
        first.record(Tenant::Platform).expect("read")
    );
    assert!(second.check(Tenant::Platform, FencedCall::Other).is_err());
}

/// What the trail of a test receives: each record's action and target.
#[derive(Default)]
struct Trail(std::sync::Mutex<Vec<(String, String)>>);

impl permguard_core::AuditSink for Trail {
    fn name(&self) -> &'static str {
        "trail"
    }

    fn record<'a>(
        &'a self,
        event: &'a permguard_core::AuditEvent<'a>,
        _policy: Option<&'a dyn permguard_core::Pseudonymizer>,
    ) -> permguard_core::BoxFuture<'a, Result<(), permguard_core::AuditError>> {
        self.0.lock().expect("the trail").push((
            event.action().to_owned(),
            event.target().unwrap_or_default().to_owned(),
        ));
        Box::pin(std::future::ready(Ok(())))
    }
}

/// How many times `permguard_fence_unacknowledged_total` was counted.
#[derive(Debug, Default)]
struct Late(std::sync::atomic::AtomicU64);

impl permguard_core::Recorder for Late {
    fn record(&self, metric: &Metric, _labels: &[permguard_core::Label<'_>], value: f64) {
        if metric.name() == "permguard_fence_unacknowledged_total" {
            // A counter is counted by one at a time.
            assert!((value - 1.0).abs() < f64::EPSILON, "counted by one");
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// SEC-038, Tenants: a participant replica that has not acknowledged a fence's generation within
/// `tenants.fence.ack_timeout` is listed by the status, `overdue` at that generation, counted and
/// recorded in the trail, once a generation: a second read does neither again, a replica that
/// acknowledged is never listed, and within the timeout nobody is.
#[tokio::test]
async fn sec_038_a_replica_late_past_ack_timeout_is_listed_counted_and_recorded_once() {
    let root = scratch("late");
    let patient = fences(&root);
    let admin = administrator();
    for (at, plane) in [(1, "p1"), (2, "p2")] {
        patient
            .round(host(at), &report(plane, Vec::new()), &application())
            .expect("a round");
    }
    patient
        .set(
            &admin,
            Tenant::Platform,
            FenceState::Suspended,
            None,
            &Idempotency::keyed("late"),
        )
        .expect("suspended");
    patient
        .round(
            host(1),
            &report("p1", vec![(Tenant::Platform, 1, false)]),
            &application(),
        )
        .expect("p1 acknowledges");

    // Within `tenants.fence.ack_timeout`, five minutes by default, nobody is late.
    let within = patient
        .status(&admin, Tenant::Platform)
        .await
        .expect("the status");
    assert!(within.record.participants.iter().all(|p| p.overdue == 0));

    // The same fences, read once the timeout has passed.
    let trail = Arc::new(Trail::default());
    let late = Arc::new(Late::default());
    let past = Arc::new(Fences {
        store: Arc::clone(&patient.store),
        ack_timeout: std::time::Duration::ZERO,
        max_clock_skew: patient.max_clock_skew,
        restored: None,
        dual_control: false,
        metrics: permguard_core::Metrics::new(
            Arc::clone(&late) as Arc<dyn permguard_core::Recorder>
        ),
        recorder: Some(crate::handles::audit_for_tests(
            permguard_core::AuditRecorder::new(
                Arc::clone(&trail) as Arc<dyn permguard_core::AuditSink>
            ),
        )),
        mutations: None,
        authorization: Arc::clone(&patient.authorization),
        catalog: None,
    });
    let overdue = |status: &FenceStatus, plane: &str| {
        status
            .record
            .participants
            .iter()
            .find(|participant| participant.plane_id == plane)
            .expect("a participant")
            .overdue
    };
    let listed = past
        .status(&admin, Tenant::Platform)
        .await
        .expect("the status");
    assert_eq!(
        overdue(&listed, "p2"),
        1,
        "listed at the generation it missed"
    );
    assert_eq!(overdue(&listed, "p1"), 0, "it acknowledged");
    assert_eq!(late.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    let recorded = trail.0.lock().expect("the trail").clone();
    assert_eq!(
        recorded,
        vec![(
            UNACKNOWLEDGED.to_owned(),
            format!(
                "fence/platform/permguard://cluster.local/global/local-region/platform/data-plane/dp-01 {}/p2",
                host(2).hyphenated()
            )
        )]
    );
    // Kept with the fence: a later read lists it again, and neither counts nor records it again.
    let again = past
        .status(&admin, Tenant::Platform)
        .await
        .expect("the status");
    assert_eq!(overdue(&again, "p2"), 1);
    assert_eq!(late.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(trail.0.lock().expect("the trail").len(), 1);

    // Once it acknowledges, the fence is in force and nothing more is noted.
    past.round(
        host(2),
        &report("p2", vec![(Tenant::Platform, 1, false)]),
        &application(),
    )
    .expect("p2 acknowledges");
    let acknowledged = past
        .status(&admin, Tenant::Platform)
        .await
        .expect("the status");
    assert!(acknowledged.record.in_force());
    assert_eq!(late.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(trail.0.lock().expect("the trail").len(), 1);
}
