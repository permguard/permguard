// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

// Said here too: the checks of the sources read a file as test code by what loads it.
#[cfg(test)]
mod reset;
#[cfg(test)]
mod verification;

use super::testing::{change_side, give_sides, host_mut, reopen, reopen_with};
use super::*;
use crate::api::testing::{actor, admin, scratch};
use crate::membership::Enrolling;
use crate::membership::contracts::{DECISIONS_SHIP, EVENTS_IMPORT, ZONE_SECRETS};
use crate::membership::record::{EnrollRequest, Pending};
use crate::membership::tests::{Host, decisions, granting};
use crate::operations::mutation::Applying;
use permguard_core::identifier::ZoneId;
use permguard_host_core::manifest::{MAX_BOUND, Task};
use permguard_host_core::operations::membership::{
    AppraiseMember, ApprovalView, ApproveMember, AssuranceOffer, ChangeMember, ClaimView,
    EvidenceView, LeasePolicyView, LimitsView, MemberEndpointsView, MemberVerification, NarrowView,
    PlanMemberRevoke, RequirementView, RevokeBinding, RunMemberRevoke, SessionView, SyncMembership,
    TaskLeaseView, TaskView, VerifyMember,
};
use permguard_host_core::operations::membership::{
    ChangeGrant, CreateGrant, ReleaseControl, ReplaceControl,
};
use permguard_host_core::published::verify_published;
use permguard_host_core::rings::HOST_OPERATIONS;

fn json_of(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).expect("serializes")
}

fn code(refusal: &Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

pub(crate) fn task_view() -> TaskView {
    TaskView::from(&decisions("plane/data/*"))
}

/// A grant of decisions under `plane/data/*` to every Data Plane of the partition, approved by
/// an operator, for Hosts declaring `production` at least.
fn create(request_id: &str) -> CreateGrant {
    CreateGrant {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        parent: None,
        prefix: "permguard://cluster.local/global/local-region/platform/data-plane/".to_owned(),
        selector: "plane/data/*".to_owned(),
        tasks: vec![task_view()],
        approval: "manual".to_owned(),
        auto_approve_limit: None,
        max_instances: None,
        max_depth: None,
        expires: None,
        min_assurance: Some("production".to_owned()),
    }
}

fn change(request_id: &str, expected_revision: u64) -> ChangeMember {
    ChangeMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        expected_revision,
        reason: None,
    }
}

/// Invites `member` through the facade and enrolls it as the coordinator's session would: the
/// pending membership's id, and the request the member's store records.
pub(crate) async fn enrolled(
    api: &MembershipsApi,
    member: &Host,
    request_id: &str,
) -> (String, Pending) {
    enrolled_requiring(api, member, request_id, &[]).await
}

#[derive(Default)]
struct DownConnector {
    calls: std::sync::atomic::AtomicUsize,
}

impl DownConnector {
    fn down<T>(&self) -> permguard_core::BoxFuture<'_, Result<T, crate::refusal::Refusal>>
    where
        T: Send + 'static,
    {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(std::future::ready(Err(crate::refusal::Refusal {
            code: codes::common::UNAVAILABLE,
            reason: "the coordinator is down".to_owned(),
        })))
    }
}

impl Connector for DownConnector {
    fn prove(
        &self,
        _target: crate::membership::member::Target,
    ) -> permguard_core::BoxFuture<
        '_,
        Result<crate::identity::prover::ProvedPeer, crate::refusal::Refusal>,
    > {
        self.down()
    }

    fn open_task(
        &self,
        _target: crate::membership::member::Target,
        _open: crate::membership::member::TaskOpen,
    ) -> permguard_core::BoxFuture<
        '_,
        Result<crate::membership::member::TaskOpened, crate::refusal::Refusal>,
    > {
        self.down()
    }

    fn exchange(
        &self,
        _target: crate::membership::member::Target,
        _exchange: crate::membership::member::Exchange,
    ) -> permguard_core::BoxFuture<
        '_,
        Result<crate::membership::member::Exchanged, crate::refusal::Refusal>,
    > {
        self.down()
    }
}

#[tokio::test]
async fn member_verification_replays_and_validates_the_request_before_contacting_the_coordinator() {
    let root = scratch("member-verify-preflight");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("member-verify-preflight-member");
    let (id, pending) = enrolled(&api, &member, "member-verify-enroll").await;
    let (other_id, other_pending) = enrolled(&api, &member, "member-verify-enroll-other").await;
    // Two memberships of one coordinator granting one task, as a build before the `control`
    // rule held them (iteration 05): what is verified here is the request, not the rule.
    member.store.join_as_before_the_rule();
    member
        .store
        .join(
            &Applying::for_tests(80),
            &Pending {
                coordinator_address: Some("https://coordinator:7443".to_owned()),
                ..pending
            },
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    member
        .store
        .join(
            &Applying::for_tests(81),
            &Pending {
                coordinator_address: Some("https://coordinator:7443".to_owned()),
                ..other_pending
            },
            permguard_core::time::unix_now(),
        )
        .expect("joined twice");
    let down = Arc::new(DownConnector::default());
    change_side(&mut api, 0, |service| {
        service.store = Arc::clone(&member.store);
        service.connector = Some(down.clone());
    });
    let memberships = Arc::clone(api.sides.first().expect("memberships"));

    let verify = VerifyMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed("member-verify-1".to_owned()),
    };
    let membership_id = id_of(&id).expect("an id");
    let held = member.store.membership(&membership_id).expect("held");
    let principal = permguard_core::authz::Principal::of_subject(
        "https://authority.test",
        crate::api::testing::ADMIN,
    )
    .expect("an administrator principal");
    let first = api
        .host
        .transact(
            DOMAIN,
            &principal,
            VERIFY,
            AUDIT_VERIFIED,
            &Mutation {
                idempotency: verify.idempotency.clone(),
                expected_revision: None,
            },
            &(&id, &verify),
            Some(id.clone()),
            || Ok(()),
            |applying| {
                let value = MemberVerification {
                    receipt: api.host.receipt(applying.operation_id(), held.revision),
                    membership_id: id.clone(),
                    status: "proved".to_owned(),
                    scheduled_at: None,
                    member: member_view(&held, &api.viewing(&memberships)),
                };
                member
                    .store
                    .record_verification_result(applying, &membership_id, held.revision, &value)
                    .map_err(failure)?;
                Ok(Applied {
                    revision: held.revision,
                    target: Some(id.clone()),
                    value,
                })
            },
            |_, _, _| unreachable!("the seeded operation is new"),
        )
        .expect("the first proof is recorded");

    let replayed = api
        .verify_member(&admin(), &id, verify.clone())
        .await
        .expect("a retry answers while its coordinator is down");
    assert_eq!(replayed, first);
    let reused = api
        .verify_member(&admin(), &other_id, verify)
        .await
        .expect_err("the same request id cannot name another member");
    assert_eq!(code(&reused), codes::iam::IDEMPOTENCY_CONFLICT);
    assert_eq!(down.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn coordinator_verification_is_durable_across_restart_and_replay() {
    let root = scratch("members-verify");
    let member = Host::new("members-verify-member");
    let (api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let (id, _) = enrolled(&api, &member, "verify-enroll").await;
    let other = Host::new("members-verify-other");
    let (other_id, _) = enrolled(&api, &other, "verify-enroll-other").await;
    let first = api
        .verify_member(
            &admin(),
            &id,
            VerifyMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("verify-1".to_owned()),
            },
        )
        .await
        .expect("scheduled");
    assert_eq!(first.status, "scheduled");
    assert!(first.scheduled_at.is_some());
    assert_eq!(first.receipt.revision, first.member.revision);
    assert!(
        api.sides
            .first()
            .expect("memberships")
            .store
            .satisfy_verification(&id_of(&id).expect("an id"), &member.member())
            .expect("consumed")
    );
    let consumed_replay = api
        .verify_member(
            &admin(),
            &id,
            VerifyMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("verify-1".to_owned()),
            },
        )
        .await
        .expect("the consumed schedule still replays its receipt");
    assert_eq!(consumed_replay, first);
    drop(api);
    drop(volume);

    let (reopened, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let replayed = reopened
        .verify_member(
            &admin(),
            &id,
            VerifyMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("verify-1".to_owned()),
            },
        )
        .await
        .expect("the consumed schedule and receipt replay after restart");
    assert_eq!(replayed, first);
    let reused = reopened
        .verify_member(
            &admin(),
            &other_id,
            VerifyMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("verify-1".to_owned()),
            },
        )
        .await
        .expect_err("one request id cannot verify another target");
    assert_eq!(code(&reused), codes::iam::IDEMPOTENCY_CONFLICT);
}

/// [`enrolled`], the task requiring `controls` (WP-4.2).
pub(crate) async fn enrolled_requiring(
    api: &MembershipsApi,
    member: &Host,
    request_id: &str,
    controls: &[&str],
) -> (String, Pending) {
    let mut task = decisions("plane/data/*");
    task.assurance_requirements = controls.iter().map(|name| (*name).to_owned()).collect();
    enrolled_asking(api, member, request_id, task).await
}

/// Grants `offered` through the facade and joins `member` under it, as the coordinator's session
/// would.
async fn enrolled_asking(
    api: &MembershipsApi,
    member: &Host,
    request_id: &str,
    offered: Task,
) -> (String, Pending) {
    let created = api
        .create_grant(
            &admin(),
            CreateGrant {
                tasks: vec![TaskView::from(&offered)],
                ..create(request_id)
            },
        )
        .await
        .expect("granted");
    let identity = api.host.identity.as_deref().expect("an identity");
    let coordinator = Coordinator {
        identity,
        rings: api.host.keys.rings(),
    };
    let request = EnrollRequest {
        endpoints: None,
        capabilities: crate::membership::tests::member_capabilities(),
        member: member.host_ref(),
        authority: None,
    };
    let store = &api
        .sides
        .first()
        .map(AsRef::as_ref)
        .expect("memberships")
        .store;
    let (pending, _) = store
        .check_join(
            &coordinator,
            &Enrolling {
                member: &member.member(),
                space: &crate::membership::sides::testing::space(),
                peer: &member.verified(),
                presentation: &member.presentation(),
                declared_assurance: AssuranceProfile::Production,
            },
            &request,
            permguard_core::time::unix_now(),
        )
        .expect("the join checks")
        .new
        .into_iter()
        .find(|(pending, _)| {
            Uuid::from_bytes(pending.grant_id).to_string() == created.grant.grant_id
        })
        .expect("a membership under the grant");
    store
        .enroll(
            &Applying::for_tests(70),
            std::slice::from_ref(&pending),
            permguard_core::time::unix_now(),
        )
        .expect("enrolled");
    (Uuid::from_bytes(pending.membership_id).to_string(), pending)
}

/// Grants and delegation (`grants list`, `get`: `membership.read` on the space's selector): a
/// grant is read only under `membership.read` on its whole selector, never on the Host's own.
#[tokio::test]
async fn a_grant_is_read_under_membership_read_on_its_selector() {
    use crate::api::testing::{HOST, bearer_toward};
    use permguard_core::authz::{AuthorizationDetail, Resource, Selector, operations};

    let root = scratch("members-grants-read");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let created = api
        .create_grant(&admin(), create("grant-read"))
        .await
        .expect("granted");
    let id = created.grant.grant_id;
    let reading = |name: &str, selector: Selector| {
        bearer_toward(
            name,
            vec![AuthorizationDetail {
                actions: [operations::MEMBERSHIP_READ.to_owned()].into(),
                selector,
            }],
            HOST,
        )
    };
    let on_host = reading("host-reader", Selector::under(Resource::host()));
    assert!(api.grants(&on_host, None, None, None).is_err());
    assert!(api.grant(&on_host, &id).is_err());
    let other_tree = reading(
        "control-reader",
        Selector::parse("plane/control/*").expect("a selector"),
    );
    assert!(
        api.grants(&other_tree, None, None, None)
            .expect("a list")
            .grants
            .is_empty(),
        "a grant on `plane/data/*` is not listed under `plane/control/*`"
    );
    assert!(api.grant(&other_tree, &id).is_err());
    let reader = reading(
        "data-reader",
        Selector::parse("plane/data/*").expect("a selector"),
    );
    let listed = api.grants(&reader, None, None, None).expect("a list");
    assert_eq!(listed.grants.len(), 1);
    assert_eq!(api.grant(&reader, &id).expect("read").grant_id, id);
}

/// ARCH-006 (Management APIs): the memberships keep the contract of every management API, as the
/// grants do: the list is paginated by id, `page_size` 100 by default and at most 1 000, with
/// `page_token`; every change answers how far it went, `committed` and `complete` at commit, its
/// revision the membership's, and a retry with its key the same answer.
#[tokio::test]
async fn arch_006_the_memberships_keep_the_management_api_contract() {
    let root = scratch("members-contract");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let mut ids = Vec::new();
    for n in 1..=3 {
        let member = Host::new(&format!("api-contract-member-{n}"));
        ids.push(enrolled(&api, &member, &format!("contract-{n}")).await.0);
    }
    ids.sort();

    let first = api.members(&admin(), None, Some(2), None).expect("a page");
    let listed: Vec<&str> = first
        .members
        .iter()
        .map(|view| view.membership_id.as_str())
        .collect();
    assert_eq!(listed, [ids[0].as_str(), ids[1].as_str()]);
    assert_eq!(first.next_page_token, ids[1]);
    let last = api
        .members(&admin(), None, Some(2), Some(&first.next_page_token))
        .expect("the next page");
    assert_eq!(last.members.len(), 1);
    assert_eq!(last.members[0].membership_id, ids[2]);
    assert!(last.next_page_token.is_empty(), "the last page");
    let whole = api
        .members(&admin(), None, None, None)
        .expect("a page of 100");
    assert_eq!(whole.members.len(), 3);
    assert!(whole.next_page_token.is_empty());
    assert_eq!(
        code(
            &api.members(&admin(), None, Some(1_001), None)
                .expect_err("past 1 000")
        ),
        codes::common::INVALID_ARGUMENT
    );

    let revision = api.member(&admin(), &ids[0]).expect("read").revision;
    let approve = |key: &str| ApproveMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(key.to_owned()),
        expected_revision: revision,
        narrow: None,
        lease_policy: None,
        assurance: None,
        groups: None,
        name: None,
    };
    let approved = api
        .approve_member(&admin(), &ids[0], approve("contract-approve"))
        .await
        .expect("approved");
    let held = api.member(&admin(), &ids[0]).expect("read");
    assert_eq!(
        (
            approved.answer.state.as_str(),
            approved.answer.propagation.as_str(),
            approved.answer.bounded_at.as_deref(),
            approved.answer.revision,
            approved.answer.tokens_revoked,
            approved.answer.witnessed,
        ),
        ("committed", "complete", None, held.revision, 0, false)
    );
    assert!(!approved.answer.operation_id.is_empty());
    let again = api
        .approve_member(&admin(), &ids[0], approve("contract-approve"))
        .await
        .expect("answered from the replay window");
    assert_eq!(again.answer, approved.answer);

    let suspended = api
        .suspend_member(&admin(), &ids[0], change("contract-suspend", held.revision))
        .await
        .expect("suspended");
    assert_eq!(
        (
            suspended.answer.state.as_str(),
            suspended.answer.propagation.as_str(),
            suspended.answer.revision,
        ),
        (
            "committed",
            "complete",
            api.member(&admin(), &ids[0]).expect("read").revision
        )
    );
    assert_ne!(suspended.answer.operation_id, approved.answer.operation_id);
}

/// ARCH-006 (Management APIs): the grants keep the contract of every management API: a create
/// answers `committed`, its propagation `complete` at commit, and a retry with its key the same
/// answer; a list is paginated; a change names the revision it read and is refused another;
/// what the change reached is answered.
#[tokio::test]
async fn arch_006_the_grants_keep_the_management_api_contract() {
    let root = scratch("members-grants");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let created = api
        .create_grant(&admin(), create("grant-1"))
        .await
        .expect("granted");
    assert_eq!(created.answer.state, "committed");
    assert_eq!(created.answer.propagation, "complete");
    assert_eq!(created.answer.revision, 1);
    assert_eq!(created.grant.status, "active");
    assert_eq!(created.grant.max_depth, 1);
    assert_eq!(created.grant.created_by, crate::api::testing::ADMIN);
    let again = api
        .create_grant(&admin(), create("grant-1"))
        .await
        .expect("answered from the replay window");
    assert_eq!(again.grant.grant_id, created.grant.grant_id);
    assert_eq!(again.answer.operation_id, created.answer.operation_id);
    for n in 2..=3 {
        api.create_grant(&admin(), create(&format!("grant-{n}")))
            .await
            .expect("granted");
    }
    let first = api.grants(&admin(), None, Some(2), None).expect("a page");
    assert_eq!(first.grants.len(), 2);
    assert!(!first.next_page_token.is_empty());
    let rest = api
        .grants(&admin(), None, Some(2), Some(&first.next_page_token))
        .expect("the next page");
    assert_eq!(rest.grants.len(), 1);
    assert!(rest.next_page_token.is_empty());
    assert_eq!(
        api.grant(&admin(), &created.grant.grant_id).expect("read"),
        created.grant
    );
    let change = |key: &str, revision: Option<u64>| ChangeGrant {
        idempotency: permguard_core::idempotency::Idempotency::keyed(key.to_owned()),
        expected_revision: revision,
    };
    let stale = api
        .change_grant(
            &admin(),
            &created.grant.grant_id,
            crate::membership::grants::GrantChange::Suspend,
            change("suspend-stale", Some(7)),
        )
        .await
        .expect_err("another revision");
    assert_eq!(code(&stale), codes::host::REVISION_MISMATCH);
    let suspended = api
        .change_grant(
            &admin(),
            &created.grant.grant_id,
            crate::membership::grants::GrantChange::Suspend,
            change("suspend", Some(1)),
        )
        .await
        .expect("suspended");
    assert_eq!(suspended.grant.status, "suspended");
    assert_eq!(suspended.answer.revision, 2);
    assert_eq!(
        api.grants(&admin(), Some("suspended"), None, None)
            .expect("listed")
            .grants
            .len(),
        1
    );
    let revoked = api
        .change_grant(
            &admin(),
            &created.grant.grant_id,
            crate::membership::grants::GrantChange::Revoke,
            change("revoke", Some(2)),
        )
        .await
        .expect("revoked");
    assert_eq!(revoked.grant.status, "revoked");
    let terminal = api
        .change_grant(
            &admin(),
            &created.grant.grant_id,
            crate::membership::grants::GrantChange::Resume,
            change("resume", None),
        )
        .await
        .expect_err("revoked for good");
    assert_eq!(code(&terminal), codes::host::GRANT_TERMINAL);
    let unknown = api
        .grant(&admin(), &Uuid::from_bytes([0x11; 16]).to_string())
        .expect_err("no such grant");
    assert_eq!(code(&unknown), codes::host::GRANT_UNKNOWN);
}

/// Grants and delegation (`members.grant`): a grant with no parent lies inside the selector of
/// its maker's own right; one whose selector reaches past it is refused, and so is a caller
/// holding `membership.admin` alone.
#[tokio::test]
async fn a_grant_lies_inside_its_makers_own_members_grant() {
    let root = scratch("members-grant-right");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let zone = "plane/data/tenant/platform/profile/native/zone/z1/*";
    let narrow = crate::api::testing::bearer_toward(
        "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/mario",
        vec![permguard_core::authz::AuthorizationDetail {
            actions: [operations::MEMBERS_GRANT.to_owned()].into(),
            selector: Selector::parse(zone).expect("a selector"),
        }],
        crate::api::testing::HOST,
    );
    let inside = CreateGrant {
        selector: zone.to_owned(),
        tasks: vec![TaskView::from(&decisions(zone))],
        ..create("inside")
    };
    api.create_grant(&narrow, inside)
        .await
        .expect("inside the right");
    let outside = api
        .create_grant(&narrow, create("outside"))
        .await
        .expect_err("past the right");
    assert!(matches!(outside, Refusal::Denied(_)), "{outside:?}");
}

/// BUG-0361: a limit the signed record cannot carry is refused naming it, before anything is
/// journaled, so the next mutation is applied as usual.
#[tokio::test]
async fn a_limit_beyond_what_is_signed_is_refused_and_stops_no_later_mutation() {
    let root = scratch("members-grant-bound");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let mut task = task_view();
    task.limits.retention_seconds = MAX_BOUND + 1;
    let refused = api
        .create_grant(
            &admin(),
            CreateGrant {
                tasks: vec![task],
                ..create("grant-1")
            },
        )
        .await
        .expect_err("beyond the signed range");
    assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT);
    let message = refused.error().expect("a domain refusal").to_string();
    assert!(message.contains("retention_seconds"), "{message}");

    api.create_grant(&admin(), create("grant-2"))
        .await
        .expect("the next mutation is applied");
    assert_eq!(
        api.grants(&admin(), None, None, None)
            .expect("listed")
            .grants
            .len(),
        1
    );
}

#[tokio::test]
async fn a_membership_walks_its_lifecycle_and_every_manifest_verifies_at_the_member() {
    let root = scratch("members-lifecycle");
    let trail = std::sync::Arc::new(crate::api::testing::Recording::default());
    let (api, _, _volume) =
        reopen_with(&root, vec![HOST_OPERATIONS], std::sync::Arc::clone(&trail));
    let member = Host::new("api-lifecycle-member");
    let (id, pending) = enrolled(&api, &member, "life-1").await;

    let listed = api.members(&admin(), None, None, None).expect("listed");
    assert_eq!(listed.members.len(), 1);
    let view = &listed.members[0];
    assert_eq!(
        (view.status.as_str(), view.role.as_str(), view.epoch),
        ("pending", "coordinator", 0)
    );
    assert!(view.manifest.is_none() && view.lease_policy.is_none());
    let revision = view.revision;

    // A lost race names the current revision.
    match api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-2".to_owned()),
                expected_revision: revision + 1,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
    {
        Err(Refusal::Conflict {
            revision: current, ..
        }) => assert_eq!(current, revision),
        other => panic!("a conflict, not {other:?}"),
    }
    // An approval never widens the request.
    let widened = api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-3".to_owned()),
                expected_revision: revision,
                narrow: Some(NarrowView {
                    selector: "plane/data/*".to_owned(),
                    tasks: vec![TaskView {
                        limits: LimitsView {
                            max_concurrency: 1000,
                            ..task_view().limits
                        },
                        ..task_view()
                    }],
                }),
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect_err("wider than the request");
    assert_eq!(code(&widened), codes::host::MEMBERSHIP_WIDENED);

    let approved = api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-4".to_owned()),
                expected_revision: revision,
                narrow: None,
                lease_policy: Some(LeasePolicyView {
                    max_session_seconds: 1800,
                    offline_grace_seconds: 300,
                    clock_skew_seconds: 30,
                    dormant_after_seconds: 3600,
                    revoke_after_seconds: 7200,
                }),
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    assert_eq!((approved.status.as_str(), approved.epoch), ("active", 1));
    let view = api.member(&admin(), &id).expect("read");
    assert_eq!(view.lease_policy.expect("signed").max_session_seconds, 1800);
    assert_eq!(view.manifest.as_deref(), Some(approved.manifest.as_str()));

    // A reason is recorded in the audit trail: one shaped like a secret is refused up front.
    let secret = api
        .suspend_member(
            &admin(),
            &id,
            ChangeMember {
                reason: Some("Bearer abc.def.ghi".to_owned()),
                ..change("life-5s", view.revision)
            },
        )
        .await
        .expect_err("a secret-shaped reason");
    assert_eq!(code(&secret), codes::common::INVALID_ARGUMENT);
    let suspended = api
        .suspend_member(
            &admin(),
            &id,
            ChangeMember {
                reason: Some("h7-suspend-reason".to_owned()),
                ..change("life-5", view.revision)
            },
        )
        .await
        .expect("suspended");
    assert_eq!(
        (suspended.status.as_str(), suspended.epoch),
        ("suspended", 2)
    );
    let fenced = api
        .fence_member(&admin(), &id, change("life-6", suspended.answer.revision))
        .await
        .expect_err("a suspended membership is not fenced");
    assert_eq!(code(&fenced), codes::host::MEMBERSHIP_TRANSITION_REFUSED);
    let resumed = api
        .resume_member(&admin(), &id, change("life-7", suspended.answer.revision))
        .await
        .expect("resumed");
    assert_eq!((resumed.status.as_str(), resumed.epoch), ("active", 3));
    let fenced = api
        .fence_member(&admin(), &id, change("life-8", resumed.answer.revision))
        .await
        .expect("fenced");
    assert_eq!((fenced.status.as_str(), fenced.epoch), ("active", 4));
    let again = api
        .resume_member(&admin(), &id, change("life-9", fenced.answer.revision))
        .await
        .expect_err("an active membership is not resumed");
    assert_eq!(code(&again), codes::host::MEMBERSHIP_TRANSITION_REFUSED);

    // The revocation is planned, then run with the plan's digest.
    let planned = api
        .plan_member_revoke(
            &admin(),
            &id,
            PlanMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-10".to_owned()),
                reason: "decommissioned".to_owned(),
                expected_revision: Some(fenced.answer.revision),
            },
        )
        .await
        .expect("planned");
    let mismatch = api
        .run_member_revoke(
            &admin(),
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-11".to_owned()),
                receipt: crate::api::testing::tampered(&planned.receipt),
            },
        )
        .await
        .expect_err("another digest");
    assert_eq!(code(&mismatch), codes::host::PLAN_DIGEST_MISMATCH);
    let revoked = api
        .run_member_revoke(
            &admin(),
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-12".to_owned()),
                receipt: planned.receipt.clone(),
            },
        )
        .await
        .expect("revoked");
    assert_eq!((revoked.status.as_str(), revoked.epoch), ("revoked", 5));
    // BUG-0153: each change's reason is in its own audit record, inside its operation.
    let facts = trail.facts.lock().expect("lock").clone();
    let reason_of = |wanted: &str| {
        facts
            .iter()
            .filter(|(action, _)| action == wanted)
            .flat_map(|(_, recorded)| recorded.iter())
            .find(|(fact, _)| fact == "reason")
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        reason_of(AUDIT_SUSPENDED).as_deref(),
        Some("h7-suspend-reason")
    );
    assert_eq!(
        reason_of(AUDIT_REVOKE_PLANNED).as_deref(),
        Some("decommissioned")
    );
    assert_eq!(reason_of(AUDIT_REVOKED).as_deref(), Some("decommissioned"));
    let twice = api
        .run_member_revoke(
            &admin(),
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("life-13".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect_err("a plan runs once");
    assert_eq!(code(&twice), codes::host::PLAN_EXPIRED);

    assert_eq!(
        api.members(&admin(), Some("revoked"), None, None)
            .expect("listed")
            .members
            .len(),
        1
    );
    assert!(
        api.members(&admin(), Some("active"), None, None)
            .expect("listed")
            .members
            .is_empty()
    );
    let bogus = api
        .members(&admin(), Some("gone"), None, None)
        .expect_err("not a status");
    assert_eq!(code(&bogus), codes::common::INVALID_ARGUMENT);

    // The member accepts every manifest the facade issued, each the successor of the last.
    member
        .store
        .join(
            &Applying::for_tests(71),
            &Pending {
                coordinator_address: Some("https://coordinator:7443".to_owned()),
                ..pending
            },
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    let identity = api.host.identity.as_deref().expect("an identity");
    let coordinator = Coordinator {
        identity,
        rings: api.host.keys.rings(),
    };
    let membership_id = id_of(&id).expect("an id");
    let answer = api
        .sides
        .first()
        .map(AsRef::as_ref)
        .expect("memberships")
        .store
        .answer(
            &coordinator,
            &membership_id,
            &member.member(),
            Some(0),
            None,
        )
        .expect("answered");
    let verified = verify_published(
        &identity.document(),
        &identity.successions(),
        identity.first_public_key(),
    )
    .expect("the coordinator verifies");
    let accepted = member
        .store
        .check_sync(
            &membership_id,
            &verified,
            &answer,
            permguard_core::time::unix_now(),
        )
        .expect("every manifest verifies");
    assert_eq!(accepted.len(), 5);
    for (manifest, envelope, digest) in accepted {
        member
            .store
            .accept(
                &Applying::for_tests(72),
                &manifest,
                &envelope,
                &digest,
                permguard_core::time::unix_now(),
            )
            .expect("accepted");
    }
    assert_eq!(
        member
            .store
            .membership(&membership_id)
            .expect("held")
            .status,
        Status::Revoked
    );
}

#[tokio::test]
async fn a_pending_membership_is_rejected_by_a_genesis_and_is_never_resumed_into_activity() {
    let root = scratch("members-reject");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("api-reject-member");
    let (id, _) = enrolled(&api, &member, "reject-1").await;
    let revision = api.member(&admin(), &id).expect("read").revision;

    for refused in [
        api.resume_member(&admin(), &id, change("reject-2", revision))
            .await
            .expect_err("a pending membership is approved, never resumed"),
        api.fence_member(&admin(), &id, change("reject-3", revision))
            .await
            .expect_err("a pending membership has no epoch to fence"),
        api.suspend_member(&admin(), &id, change("reject-4", revision))
            .await
            .expect_err("a pending membership is not suspended"),
    ] {
        assert_eq!(code(&refused), codes::host::MEMBERSHIP_TRANSITION_REFUSED);
    }
    let rejected = api
        .reject_member(&admin(), &id, change("reject-5", revision))
        .await
        .expect("rejected");
    assert_eq!((rejected.status.as_str(), rejected.epoch), ("rejected", 1));
    let after = api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("reject-6".to_owned()),
                expected_revision: rejected.answer.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect_err("a rejected membership stays rejected");
    assert_eq!(code(&after), codes::host::MEMBERSHIP_TRANSITION_REFUSED);
}

#[tokio::test]
async fn the_routes_are_gated_and_the_member_side_needs_a_connector() {
    let root = scratch("members-gates");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let stranger = actor("spiffe://acme/operators/stranger");
    assert!(matches!(
        api.grants(&stranger, None, None, None),
        Err(Refusal::Denied(_))
    ));
    assert!(matches!(
        api.members(&stranger, None, None, None),
        Err(Refusal::Denied(_))
    ));
    assert!(matches!(
        api.create_grant(&stranger, create("gate-1")).await,
        Err(Refusal::Denied(_))
    ));
    assert!(
        api.grants(&admin(), None, None, None)
            .expect("listed")
            .grants
            .is_empty()
    );

    let malformed = api.member(&admin(), "not-an-id").expect_err("not an id");
    assert_eq!(code(&malformed), codes::common::INVALID_ARGUMENT);
    let unknown = api
        .member(&admin(), &Uuid::from_bytes([0x22; 16]).to_string())
        .expect_err("no such membership");
    assert_eq!(code(&unknown), codes::host::MEMBERSHIP_UNKNOWN);
    assert_eq!(
        code(&api.enroll_over_rest()),
        codes::host::PEER_SESSIONS_UNSERVEABLE
    );

    let unconfigured = api
        .join_followed(crate::membership::sides::testing::SPACE)
        .await
        .expect_err("no outbound client");
    assert_eq!(code(&unconfigured), codes::host::PEER_CLIENT_UNCONFIGURED);
}

#[test]
fn a_task_view_refuses_roles_its_type_does_not_have() {
    let mut view = task_view();
    assert_eq!(view.provider_role.as_deref(), Some("member"));
    assert_eq!(
        task_of(&view, &crate::membership::contracts::testing::known()).expect("reads"),
        decisions("plane/data/*")
    );
    view.provider_role = Some("coordinator".to_owned());
    assert_eq!(
        code(
            &task_of(&view, &crate::membership::contracts::testing::known())
                .expect_err("swapped roles")
        ),
        codes::common::INVALID_ARGUMENT
    );
    // ISO-007: the task of a Plane this Host does not run is not served; what is no task's name
    // is malformed.
    for (named, refused_as) in [
        ("fixture.report", codes::host::TASK_UNSERVED),
        ("Policy.Push", codes::common::INVALID_ARGUMENT),
    ] {
        let mut unknown = task_view();
        unknown.task_type = named.to_owned();
        let refused = task_of(&unknown, &crate::membership::contracts::testing::known())
            .expect_err("no contract of this Host");
        assert_eq!(code(&refused), refused_as);
        assert!(
            refused
                .error()
                .expect("a domain refusal")
                .message()
                .contains(named),
            "{refused:?}"
        );
    }
    assert!(id_of("0190a5c3-0000-7000-8000-00000000000G").is_err());
    let id = [0x5a; 16];
    assert_eq!(
        id_of(&Uuid::from_bytes(id).to_string()).expect("reads back"),
        id
    );
}

/// Every item of the bundle for `resource`, one page, with its manifest.
fn bundle_of(api: &MembershipsApi, resource: &str) -> (Vec<u8>, Vec<Vec<u8>>) {
    let page = api
        .host
        .key_bundle(
            &admin(),
            &permguard_host_core::operations::host::KeyBundleQuery {
                resource: resource.to_owned(),
                frontier: None,
                cursor: None,
                limit: Some(500),
            },
        )
        .expect("the bundle reads");
    assert!(page.next_cursor.is_none(), "one page");
    (
        URL_SAFE_NO_PAD.decode(&page.manifest).expect("base64url"),
        page.items
            .iter()
            .map(|item| URL_SAFE_NO_PAD.decode(item).expect("base64url"))
            .collect(),
    )
}

/// WP-4.1: a bundle for a resource an active membership's task covers carries its member's
/// manifest and identity, verified offline from this Host's pin alone; the member's keys are its
/// registration's (`req1-iam-community.md` Key registration).
#[tokio::test]
async fn one_bundle_verifies_the_coordinator_and_its_member() {
    use permguard_core::keys::Sign as _;

    use crate::keys::bundle::{self, BundleError, Item};

    let root = scratch("members-bundle");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    // The bundles of the Planes' resources are read under grants on them.
    for selector in ["plane/data/*", "plane/control/*"] {
        crate::api::testing::grant_to(
            crate::api::testing::ADMIN,
            &[permguard_core::authz::operations::KEYS_READ],
            selector,
        );
    }
    let member = Host::new("api-bundle-member");
    let (id, _) = enrolled(&api, &member, "bundle-1").await;
    let pin = api
        .host
        .identity
        .as_deref()
        .expect("an identity")
        .first_fingerprint()
        .to_owned();

    // Pending: no peer yet.
    let (manifest, items) = bundle_of(&api, "plane/data");
    let verified = bundle::verify(&manifest, &items, &pin, "plane/data").expect("verifies");
    assert!(verified.peers.is_empty());

    let revision = api.member(&admin(), &id).expect("read").revision;
    api.approve_member(
        &admin(),
        &id,
        ApproveMember {
            idempotency: permguard_core::idempotency::Idempotency::keyed("bundle-2".to_owned()),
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

    let (manifest, items) = bundle_of(&api, "plane/data");
    let verified = bundle::verify(&manifest, &items, &pin, "plane/data").expect("verifies");
    assert_eq!(verified.peers.len(), 1);
    let peer = &verified.peers[0];
    assert_eq!(Uuid::from_bytes(peer.membership_id).to_string(), id);
    assert_eq!(peer.identity.host_id, member.identity.host_id());
    // A bundle for a resource no task covers carries no peer.
    let (manifest, items) = bundle_of(&api, "plane/control");
    let verified = bundle::verify(&manifest, &items, &pin, "plane/control").expect("verifies");
    assert!(verified.peers.is_empty());

    // Forged bundles, their manifest signed again by this Host's operations key, so each reaches
    // the peer checks and nothing else refuses it first.
    let (manifest, items) = bundle_of(&api, "plane/data");
    let base = bundle::Manifest::decode(
        permguard_objects::cose::Sign1::decode(&manifest)
            .expect("cose")
            .payload_unverified(),
    )
    .expect("a manifest");
    let ring = api
        .host
        .keys
        .ring(HOST_OPERATIONS)
        .expect("the operations ring");
    let resign = |mut forged: Vec<Vec<u8>>| -> (Vec<u8>, Vec<Vec<u8>>) {
        forged.sort_by_key(|bytes| bundle::item_digest(bytes));
        let digests: Vec<[u8; 32]> = forged
            .iter()
            .map(|bytes| bundle::item_digest(bytes))
            .collect();
        let built = bundle::Built {
            manifest: bundle::Manifest {
                items: forged.len() as u64,
                bundle_digest: bundle::bundle_digest(&digests),
                ..base.clone()
            },
            items: forged.clone(),
            signer: Some(ring.active_key_id().expect("active").as_str().to_owned()),
        };
        (bundle::sign(ring, &built).expect("signed"), forged)
    };
    let edit = |change: &dyn Fn(Item) -> Option<Item>| -> Vec<Vec<u8>> {
        items
            .iter()
            .filter_map(|bytes| match Item::decode(bytes).expect("an item") {
                item @ (Item::Peer { .. } | Item::Peers { .. }) => {
                    change(item).map(|item| item.encode().expect("encodes"))
                }
                _ => Some(bytes.clone()),
            })
            .collect()
    };
    let refused = |forged: Vec<Vec<u8>>| {
        let (manifest, forged) = resign(forged);
        bundle::verify(&manifest, &forged, &pin, "plane/data").expect_err("forged")
    };
    // The unchanged items, signed again, still verify: the forgeries below fail for what they
    // change and nothing else.
    let (again, kept) = resign(items.clone());
    assert_eq!(
        bundle::verify(&again, &kept, &pin, "plane/data")
            .expect("verifies")
            .peers
            .len(),
        1
    );
    // A peer left out of the list the frontier names.
    assert!(matches!(
        refused(edit(&|item| match item {
            Item::Peer { .. } => None,
            other => Some(other),
        })),
        BundleError::Digest(_)
    ));
    // The list changed under the frontier's digest.
    assert!(matches!(
        refused(edit(&|item| match item {
            Item::Peers { mut entries } => {
                entries[0].epoch += 1;
                Some(Item::Peers { entries })
            }
            other => Some(other),
        })),
        BundleError::Digest(_)
    ));
    // Another Host's identity presented for the member.
    let impostor = Host::new("api-bundle-impostor").presentation();
    assert!(matches!(
        refused(edit(&|item| match item {
            Item::Peer {
                manifest,
                coordinator,
                ..
            } => Some(Item::Peer {
                manifest,
                presentation: impostor.clone(),
                coordinator,
            }),
            other => Some(other),
        })),
        BundleError::Anchor(_)
    ));
    let other = Host::new("api-bundle-other");
    let other_statement = other.statement(HOST_OPERATIONS);

    // The coordinator's operations statement left out: the signer's set is not shown.
    assert!(matches!(
        refused(edit(&|item| match item {
            Item::Peer {
                manifest,
                presentation,
                coordinator,
            } => Some(Item::Peer {
                manifest,
                presentation,
                coordinator: coordinator
                    .into_iter()
                    .filter(|statement| statement.ring != HOST_OPERATIONS)
                    .chain(std::iter::once(other_statement.clone()))
                    .collect(),
            }),
            other => Some(other),
        })),
        BundleError::Unbound(_)
    ));
    // The signer's set under another Host's binding: not this Host's set.
    assert!(matches!(
        refused(edit(&|item| match item {
            Item::Peer {
                manifest,
                presentation,
                mut coordinator,
            } => {
                for statement in &mut coordinator {
                    if statement.ring == HOST_OPERATIONS {
                        statement.binding = other_statement.binding.clone();
                    }
                }
                Some(Item::Peer {
                    manifest,
                    presentation,
                    coordinator,
                })
            }
            other => Some(other),
        })),
        BundleError::Signature(_)
    ));

    // Suspended, the membership projects no peer: a new frontier carries none.
    let revision = api.member(&admin(), &id).expect("read").revision;
    api.suspend_member(&admin(), &id, change("bundle-3", revision))
        .await
        .expect("suspended");
    let (manifest, items) = bundle_of(&api, "plane/data");
    assert!(
        bundle::verify(&manifest, &items, &pin, "plane/data")
            .expect("verifies")
            .peers
            .is_empty()
    );
}

#[tokio::test]
async fn every_admin_route_is_denied_without_its_right() {
    let root = scratch("members-denied");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("api-denied-member");
    let (id, _) = enrolled(&api, &member, "denied-1").await;
    const READER: &str = "spiffe://acme/operators/reader";
    crate::api::testing::grant_to(
        READER,
        &[permguard_core::authz::operations::MEMBERSHIP_READ],
        "host",
    );
    // The grants are read on the space's selector (Grants and delegation).
    crate::api::testing::grant_to(
        READER,
        &[permguard_core::authz::operations::MEMBERSHIP_READ],
        "plane/data/*",
    );
    let reader = actor(READER);
    // The reader reads.
    assert_eq!(
        api.members(&reader, None, None, None)
            .expect("listed")
            .members
            .len(),
        1
    );
    api.member(&reader, &id).expect("read");
    api.grants(&reader, None, None, None).expect("listed");
    for who in [reader, actor("spiffe://acme/operators/stranger")] {
        let denied = |result: Result<(), Refusal>| {
            assert!(matches!(result, Err(Refusal::Denied(_))), "{result:?}");
        };
        denied(
            api.approve_member(
                &who,
                &id,
                ApproveMember {
                    idempotency: permguard_core::idempotency::Idempotency::keyed("x".to_owned()),
                    expected_revision: 1,
                    narrow: None,
                    lease_policy: None,
                    assurance: None,
                    groups: None,
                    name: None,
                },
            )
            .await
            .map(|_| ()),
        );
        denied(
            api.reject_member(&who, &id, change("x", 1))
                .await
                .map(|_| ()),
        );
        denied(
            api.suspend_member(&who, &id, change("x", 1))
                .await
                .map(|_| ()),
        );
        denied(
            api.resume_member(&who, &id, change("x", 1))
                .await
                .map(|_| ()),
        );
        denied(
            api.fence_member(&who, &id, change("x", 1))
                .await
                .map(|_| ()),
        );
        denied(
            api.plan_member_revoke(
                &who,
                &id,
                PlanMemberRevoke {
                    idempotency: permguard_core::idempotency::Idempotency::keyed("x".to_owned()),
                    reason: "r".to_owned(),
                    expected_revision: None,
                },
            )
            .await
            .map(|_| ()),
        );
        denied(
            api.run_member_revoke(
                &who,
                &id,
                RunMemberRevoke {
                    idempotency: permguard_core::idempotency::Idempotency::keyed("x".to_owned()),
                    receipt: crate::api::testing::unknown_receipt(),
                },
            )
            .await
            .map(|_| ()),
        );
        denied(api.create_grant(&who, create("x")).await.map(|_| ()));
        denied(
            api.sync_membership(
                &who,
                &id,
                SyncMembership {
                    idempotency: permguard_core::idempotency::Idempotency::keyed("x".to_owned()),
                },
            )
            .await
            .map(|_| ()),
        );
    }
    // `verify` asks `membership.read` (Grants and delegation): the stranger is denied it.
    let verify = |key: &str| VerifyMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(key.to_owned()),
    };
    assert!(matches!(
        api.verify_member(&actor("spiffe://acme/operators/stranger"), &id, verify("x"))
            .await,
        Err(Refusal::Denied(_))
    ));
    // Nothing moved.
    assert_eq!(api.member(&admin(), &id).expect("read").status, "pending");
}

/// Grants and delegation (the operation each `host members` command asks, on the space's
/// selector): a membership this Host coordinates is read under `membership.read`, approved under
/// `members.approve` and suspended under `members.revoke`, each on its selector, the permissions a
/// token for the space carries; `membership.admin` on the Host alone reaches none of it.
#[tokio::test]
async fn a_coordinated_membership_is_managed_under_its_operation_on_its_selector() {
    use permguard_core::authz::operations;
    let root = scratch("members-target-operations");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("api-target-operations-member");
    let (id, _) = enrolled(&api, &member, "target-1").await;
    const OPERATOR: &str = "spiffe://acme/operators/host-wide";
    crate::api::testing::grant_to(
        OPERATOR,
        &[operations::MEMBERSHIP_ADMIN, operations::MEMBERSHIP_READ],
        "host",
    );
    let operator = actor(OPERATOR);
    assert!(
        api.members(&operator, None, None, None)
            .expect("listed")
            .members
            .is_empty(),
        "a coordinated membership is listed only where its selector is read"
    );
    assert!(matches!(
        api.member(&operator, &id),
        Err(Refusal::Denied(_))
    ));
    let approve = |key: &str| ApproveMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(key.to_owned()),
        expected_revision: 1,
        narrow: None,
        lease_policy: None,
        assurance: None,
        groups: None,
        name: None,
    };
    assert!(matches!(
        api.approve_member(&operator, &id, approve("target-2"))
            .await,
        Err(Refusal::Denied(_))
    ));

    const MANAGER: &str = "spiffe://acme/operators/membership-manager";
    crate::api::testing::grant_to(
        MANAGER,
        &[
            operations::MEMBERS_APPROVE,
            operations::MEMBERS_REVOKE,
            operations::MEMBERSHIP_READ,
        ],
        "plane/data/*",
    );
    let manager = actor(MANAGER);
    assert_eq!(
        api.members(&manager, None, None, None)
            .expect("listed")
            .members
            .len(),
        1
    );
    let approved = api
        .approve_member(&manager, &id, approve("target-3"))
        .await
        .expect("approved under members.approve on its selector");
    assert_eq!(approved.status, "active");
    // Approving is not revoking: a manager of approvals only suspends nothing.
    const APPROVER: &str = "spiffe://acme/operators/approver";
    crate::api::testing::grant_to(APPROVER, &[operations::MEMBERS_APPROVE], "plane/data/*");
    let revision = api.member(&manager, &id).expect("read").revision;
    assert!(matches!(
        api.suspend_member(&actor(APPROVER), &id, change("target-4", revision))
            .await,
        Err(Refusal::Denied(_))
    ));
    let suspended = api
        .suspend_member(&manager, &id, change("target-5", revision))
        .await
        .expect("suspended under members.revoke on its selector");
    assert_eq!(suspended.status, "suspended");
}

/// A later page rebuilds the frontier's peers whatever the memberships did since: the one it
/// projected suspended and another enrolled between the pages change nothing it carries.
#[tokio::test]
async fn a_later_page_rebuilds_the_same_peers_after_the_memberships_moved() {
    use crate::keys::bundle;

    let root = scratch("members-pages");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    crate::api::testing::grant_to(
        crate::api::testing::ADMIN,
        &[permguard_core::authz::operations::KEYS_READ],
        "plane/data/*",
    );
    let member = Host::new("api-pages-member");
    let (id, _) = enrolled(&api, &member, "pages-1").await;
    let revision = api.member(&admin(), &id).expect("read").revision;
    api.approve_member(
        &admin(),
        &id,
        ApproveMember {
            idempotency: permguard_core::idempotency::Idempotency::keyed("pages-2".to_owned()),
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
    let query = |frontier: Option<&str>, cursor: Option<&str>| {
        permguard_host_core::operations::host::KeyBundleQuery {
            resource: "plane/data".to_owned(),
            frontier: frontier.map(str::to_owned),
            cursor: cursor.map(str::to_owned),
            limit: Some(2),
        }
    };
    let first = api
        .host
        .key_bundle(&admin(), &query(None, None))
        .expect("the first page");
    assert!(first.next_cursor.is_some(), "more than one page");
    // Between the pages: the projected membership suspended, another enrolled.
    let revision = api.member(&admin(), &id).expect("read").revision;
    api.suspend_member(&admin(), &id, change("pages-3", revision))
        .await
        .expect("suspended");
    let later = Host::new("api-pages-later");
    enrolled(&api, &later, "pages-4").await;
    let mut items = first.items.clone();
    let mut cursor = first.next_cursor.clone();
    while let Some(next) = cursor {
        let page = api
            .host
            .key_bundle(&admin(), &query(Some(&first.manifest), Some(&next)))
            .expect("a later page");
        assert_eq!(
            page.manifest, first.manifest,
            "one manifest, the same bytes"
        );
        items.extend(page.items);
        cursor = page.next_cursor;
    }
    let items: Vec<Vec<u8>> = items
        .iter()
        .map(|item| URL_SAFE_NO_PAD.decode(item).expect("base64url"))
        .collect();
    let manifest = URL_SAFE_NO_PAD.decode(&first.manifest).expect("base64url");
    let pin = api
        .host
        .identity
        .as_deref()
        .expect("an identity")
        .first_fingerprint()
        .to_owned();
    let verified = bundle::verify(&manifest, &items, &pin, "plane/data").expect("verifies");
    assert_eq!(verified.peers.len(), 1, "the frontier's peer, as it stood");
    assert_eq!(
        Uuid::from_bytes(verified.peers[0].membership_id).to_string(),
        id
    );
}

/// WP-4.2: an approval of a task requiring a control stands only on the evidence the policy
/// wants, refused and audited otherwise; the operator's approval is audited whole and signed by
/// digest; the member view shows the binding and the appraisal state; `appraise` renews and
/// revokes, each a new epoch.
#[tokio::test]
async fn an_approval_without_the_evidence_its_tasks_need_is_refused_and_audited() {
    let root = scratch("members-assurance");
    let trail = std::sync::Arc::new(crate::api::testing::Recording::default());
    let (api, _, _volume) =
        reopen_with(&root, vec![HOST_OPERATIONS], std::sync::Arc::clone(&trail));
    let member = Host::new("assurance-api-m");
    let (id, _) = enrolled_requiring(
        &api,
        &member,
        "enrol-1",
        &[permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL],
    )
    .await;

    // Pending: the appraisal state names what the policy wants and that the declaration falls
    // short, and the nonce evidence would bind to.
    let pending = api.member(&admin(), &id).expect("read");
    let appraisal = pending.appraisal.clone().expect("an appraisal state");
    assert_eq!(
        appraisal.requirements,
        [RequirementView {
            control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
            wants: Some("operator-approved".to_owned()),
            declared: false,
        }]
    );
    assert_eq!(
        appraisal.policy_revision,
        crate::membership::appraisal::tests::policy()
            .revision()
            .to_string()
    );
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(&appraisal.nonce)
            .expect("base64url")
            .len(),
        32
    );
    assert!(pending.assurance.is_none());

    let approve = |request_id: &str, assurance: Option<AssuranceOffer>| ApproveMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        expected_revision: pending.revision,
        narrow: None,
        lease_policy: None,
        assurance,
        groups: None,
        name: None,
    };
    // A control's name is spelled exactly.
    let spaced = api
        .approve_member(
            &admin(),
            &id,
            approve(
                "approve-0",
                Some(AssuranceOffer {
                    approvals: vec![ApprovalView {
                        control: format!(
                            " {}",
                            permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL
                        ),
                        reason: "spaced".to_owned(),
                        expires_at: rfc3339(permguard_core::time::unix_now() + 600),
                    }],
                    evidence: Vec::new(),
                }),
            ),
        )
        .await
        .expect_err("not a control's name");
    assert_eq!(code(&spaced), codes::common::INVALID_ARGUMENT);
    let refused = api
        .approve_member(&admin(), &id, approve("approve-1", None))
        .await
        .expect_err("no approval of the control");
    assert_eq!(code(&refused), codes::host::ASSURANCE_REFUSED);
    let failed: Vec<_> = trail
        .events
        .lock()
        .expect("lock")
        .iter()
        .filter(|(action, ..)| action == AUDIT_APPROVED)
        .map(|(_, _, _, phase)| *phase)
        .collect();
    assert_eq!(
        failed,
        [Some("intent"), Some("failed")],
        "refused and audited"
    );

    let reason = "dual control witnessed under change ticket 42";
    let expires = permguard_core::time::unix_now() + 7 * 86_400;
    let approved = api
        .approve_member(
            &admin(),
            &id,
            approve(
                "approve-2",
                Some(AssuranceOffer {
                    approvals: vec![ApprovalView {
                        control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL
                            .to_owned(),
                        reason: reason.to_owned(),
                        expires_at: rfc3339(expires),
                    }],
                    evidence: Vec::new(),
                }),
            ),
        )
        .await
        .expect("approved");
    assert_eq!(approved.epoch, 1);
    // The operator's approval in the audit: principal, scope, reason and expiry, inside the
    // operation, before its change.
    let facts = trail.facts.lock().expect("lock").clone();
    let (_, recorded) = facts
        .iter()
        .find(|(action, _)| action == AUDIT_ASSURANCE_APPROVED)
        .expect("the approval is audited");
    let fact = |name: &str| {
        recorded
            .iter()
            .find(|(fact, _)| fact == name)
            .map(|(_, value)| value.clone())
            .expect(name)
    };
    assert_eq!(
        fact("control"),
        permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL
    );
    assert_eq!(fact("tasks"), "decisions");
    assert_eq!(fact("reason"), reason);
    assert_eq!(fact("expires_at"), expires.to_string());
    let events = trail.events.lock().expect("lock").clone();
    let at = events
        .iter()
        .position(|(action, ..)| action == AUDIT_ASSURANCE_APPROVED)
        .expect("recorded");
    assert_eq!(
        events[at].1,
        format!("principal:{}", crate::api::testing::ADMIN)
    );
    assert_eq!(events[at].2.as_deref(), Some(id.as_str()));
    assert_eq!(events[at + 1].0, AUDIT_APPROVED);
    assert_eq!(events[at + 1].3, Some("applied"));

    // The manifest signs the binding; the member view shows it, and the record by digest only.
    let active = api.member(&admin(), &id).expect("read");
    let assurance = active.assurance.clone().expect("a binding");
    assert_eq!(assurance.verdict, "accepted");
    assert!(assurance.current);
    assert_eq!(assurance.task_ids, ["decisions"]);
    assert_eq!(
        assurance.claims,
        [ClaimView {
            control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
            class: "operator-approved".to_owned(),
            by: crate::api::testing::ADMIN.to_owned(),
        }]
    );
    assert_eq!(assurance.expires_at, rfc3339(expires));
    assert!(!json_of(&active).contains(reason));
    let manifest = URL_SAFE_NO_PAD
        .decode(active.manifest.as_deref().expect("a manifest"))
        .expect("base64url");
    let payload = Sign1::decode(&manifest).expect("COSE");
    let signed = Manifest::decode(payload.payload_unverified()).expect("decodes");
    let binding = signed.assurance_binding.expect("signed in the manifest");
    assert_eq!(
        assurance.binding_digest,
        binding.digest().expect("digested").to_string()
    );
    // Still appraisable while active: the nonce is now the manifest's.
    let nonce = active.appraisal.clone().expect("an appraisal state").nonce;
    assert_ne!(nonce, appraisal.nonce, "another revision, another nonce");

    // Renewed by an appraisal: a new epoch.
    let renewed = api
        .appraise_member(
            &admin(),
            &id,
            AppraiseMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "appraise-1".to_owned(),
                ),
                expected_revision: active.revision,
                approvals: vec![ApprovalView {
                    control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
                    reason: "renewed".to_owned(),
                    expires_at: rfc3339(expires + 86_400),
                }],
                evidence: Vec::new(),
                revoke: None,
            },
        )
        .await
        .expect("renewed");
    assert_eq!(renewed.epoch, 2);
    let after = api.member(&admin(), &id).expect("read");
    assert_eq!(
        after.assurance.as_ref().expect("a binding").expires_at,
        rfc3339(expires + 86_400)
    );

    // An appraisal bringing nothing the policy accepts changes nothing.
    let short = api
        .appraise_member(
            &admin(),
            &id,
            AppraiseMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "appraise-2".to_owned(),
                ),
                expected_revision: after.revision,
                approvals: Vec::new(),
                evidence: Vec::new(),
                revoke: None,
            },
        )
        .await
        .expect_err("nothing offered");
    assert_eq!(code(&short), codes::host::ASSURANCE_REFUSED);
    assert_eq!(api.member(&admin(), &id).expect("read").epoch, 2);

    // Revoked: a new epoch, the binding admits nothing.
    let revoked = api
        .appraise_member(
            &admin(),
            &id,
            AppraiseMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "appraise-3".to_owned(),
                ),
                expected_revision: after.revision,
                approvals: Vec::new(),
                evidence: Vec::new(),
                revoke: Some(RevokeBinding {
                    reason: "the HSM was decommissioned".to_owned(),
                }),
            },
        )
        .await
        .expect("revoked");
    assert_eq!(revoked.epoch, 3);
    // The revocation in the audit: its principal, its reason and the controls it revoked.
    let facts = trail.facts.lock().expect("lock").clone();
    let (_, recorded) = facts
        .iter()
        .find(|(action, _)| action == AUDIT_ASSURANCE_REVOKED)
        .expect("the revocation is audited");
    assert!(recorded.contains(&("reason".to_owned(), "the HSM was decommissioned".to_owned())));
    assert!(recorded.contains(&(
        "controls".to_owned(),
        permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned()
    )));
    let events = trail.events.lock().expect("lock").clone();
    let at = events
        .iter()
        .position(|(action, ..)| action == AUDIT_ASSURANCE_REVOKED)
        .expect("recorded");
    assert_eq!(
        events[at].1,
        format!("principal:{}", crate::api::testing::ADMIN)
    );
    let assurance = api
        .member(&admin(), &id)
        .expect("read")
        .assurance
        .expect("a binding");
    assert_eq!(assurance.verdict, "revoked");
    assert!(!assurance.current);

    // A suspended membership is not appraised: an appraisal would otherwise resume it.
    let current = api.member(&admin(), &id).expect("read");
    api.suspend_member(&admin(), &id, change("suspend-1", current.revision))
        .await
        .expect("suspended");
    let suspended = api.member(&admin(), &id).expect("read");
    let refused = api
        .appraise_member(
            &admin(),
            &id,
            AppraiseMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "appraise-4".to_owned(),
                ),
                expected_revision: suspended.revision,
                approvals: vec![ApprovalView {
                    control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
                    reason: "while suspended".to_owned(),
                    expires_at: rfc3339(expires),
                }],
                evidence: Vec::new(),
                revoke: None,
            },
        )
        .await
        .expect_err("not while suspended");
    assert_eq!(code(&refused), codes::host::MEMBERSHIP_TRANSITION_REFUSED);
    assert_eq!(api.member(&admin(), &id).expect("read").status, "suspended");
}

/// WP-4.2: evidence names a registered verifier and is bound to the revision's nonce; a verifier
/// the Host does not know is `assurance_unavailable`.
#[tokio::test]
async fn attested_evidence_is_appraised_against_the_nonce_the_member_view_shows() {
    let root = scratch("members-attested");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("attested-api-m");
    let (id, _) = enrolled_requiring(
        &api,
        &member,
        "enrol-1",
        &[permguard_core::domains::assurance::CUSTODY_HSM],
    )
    .await;
    let pending = api.member(&admin(), &id).expect("read");
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&pending.appraisal.expect("an appraisal state").nonce)
        .expect("base64url")
        .try_into()
        .expect("32 bytes");
    let offer = |verifier: &str, nonce: &[u8; 32]| AssuranceOffer {
        approvals: Vec::new(),
        evidence: vec![EvidenceView {
            verifier: verifier.to_owned(),
            evidence: URL_SAFE_NO_PAD.encode(crate::membership::appraisal::tests::evidence(
                nonce,
                &[Control::CustodyHsm],
            )),
        }],
    };
    let approve = |request_id: &str, assurance: AssuranceOffer| ApproveMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        expected_revision: pending.revision,
        narrow: None,
        lease_policy: None,
        assurance: Some(assurance),
        groups: None,
        name: None,
    };
    let unknown = api
        .approve_member(&admin(), &id, approve("a-1", offer("tpm", &nonce)))
        .await
        .expect_err("no such verifier");
    assert_eq!(code(&unknown), codes::host::ASSURANCE_UNAVAILABLE);
    let verifier = crate::membership::appraisal::tests::VERIFIER;
    let stale = api
        .approve_member(&admin(), &id, approve("a-2", offer(verifier, &[0; 32])))
        .await
        .expect_err("another nonce");
    assert_eq!(code(&stale), codes::host::ASSURANCE_REFUSED);
    api.approve_member(&admin(), &id, approve("a-3", offer(verifier, &nonce)))
        .await
        .expect("approved on fresh evidence");
    let assurance = api
        .member(&admin(), &id)
        .expect("read")
        .assurance
        .expect("a binding");
    assert_eq!(assurance.claims[0].class, "attested");
    assert_eq!(assurance.claims[0].by, verifier);
}

/// WP-4.3: the open task sessions of a membership this Host coordinates, with the boot ids of
/// both incarnations; read under `membership.read`.
#[tokio::test]
async fn the_live_sessions_of_a_membership_name_their_boot_ids() {
    let root = scratch("members-sessions");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("sessions-api-m");
    let (id, pending) = enrolled(&api, &member, "enrol-1").await;
    let memberships = api.sides.first().map(AsRef::as_ref).expect("memberships");
    assert!(
        api.member_sessions(&admin(), &id)
            .expect("listed")
            .sessions
            .is_empty()
    );
    let opened = memberships
        .live
        .open(
            pending.membership_id,
            crate::membership::task::Live {
                task_id: "decisions".to_owned(),
                epoch: 1,
                member_plane_id: [0x24; 16],
                member_boot_id: [0xB1; 16],
                coordinator_boot_id: [0xB0; 16],
                opened_at: 1_800_000_000,
                expires_at: 1_800_003_600,
            },
            1_800_000_000,
            u64::MAX,
        )
        .expect("opened");
    let listed = api.member_sessions(&admin(), &id).expect("listed").sessions;
    assert_eq!(
        listed,
        [SessionView {
            task_id: "decisions".to_owned(),
            epoch: 1,
            member_boot_id: "b1".repeat(16),
            coordinator_boot_id: "b0".repeat(16),
            opened_at: rfc3339(1_800_000_000),
            expires_at: rfc3339(1_800_003_600),
        }]
    );
    drop(opened);
    assert!(
        api.member_sessions(&admin(), &id)
            .expect("listed")
            .sessions
            .is_empty()
    );
    // A connection whose lease ran out serves nothing: not listed.
    let _stale = memberships
        .live
        .open(
            pending.membership_id,
            crate::membership::task::Live {
                task_id: "decisions".to_owned(),
                epoch: 1,
                member_plane_id: [0x24; 16],
                member_boot_id: [0xB2; 16],
                coordinator_boot_id: [0xB0; 16],
                opened_at: 1_000,
                expires_at: 2_000,
            },
            1_000,
            u64::MAX,
        )
        .expect("opened");
    assert!(
        api.member_sessions(&admin(), &id)
            .expect("listed")
            .sessions
            .is_empty()
    );
    // Under `membership.read`, and only for a membership held.
    assert!(matches!(
        api.member_sessions(&actor("spiffe://acme/strangers/x"), &id),
        Err(Refusal::Denied(_))
    ));
    assert_eq!(
        code(
            &api.member_sessions(&admin(), "0190a5c3-0000-7000-8000-000000000099")
                .expect_err("unknown")
        ),
        codes::host::MEMBERSHIP_UNKNOWN
    );
}

/// WP-4.3: a membership held for review shows the epoch it was held at.
#[tokio::test]
async fn a_held_membership_shows_the_epoch_it_was_held_at() {
    let root = scratch("members-held");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("held-api-m");
    let (id, pending) = enrolled(&api, &member, "enrol-1").await;
    let revision = api.member(&admin(), &id).expect("read").revision;
    api.approve_member(
        &admin(),
        &id,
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
    assert_eq!(api.member(&admin(), &id).expect("read").held_epoch, None);
    api.sides
        .first()
        .map(AsRef::as_ref)
        .expect("memberships")
        .store
        .hold(
            &Applying::for_tests(74),
            &pending.membership_id,
            4,
            permguard_core::time::unix_now(),
        )
        .expect("held");
    let view = api.member(&admin(), &id).expect("read");
    assert_eq!(view.held_epoch, Some(4));
    assert_eq!(view.status, "active", "held, not suspended by a manifest");
}

/// WP-4.4: what a coordinator observed of each task shows beside the membership, the member's
/// report apart from its receipt; a ledger the mirror task covers names the member serving it.
#[tokio::test]
async fn the_member_view_shows_member_reported_progress_apart_from_receipt() {
    use crate::keys::ring::testing::CONTROL_ATTEST;
    use crate::membership::record::{LastSession, TaskProgress};
    use crate::tasks::progress::ProgressResource;

    let root = scratch("members-progress");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS, CONTROL_ATTEST]);
    let member = Host::new("progress-api-m");
    let mut mirror = granting(POLICY_MIRROR.task_type, "plane/data/*");
    mirror.task_id = "mirror".to_owned();
    mirror.resource_types = vec!["ledger".to_owned()];
    let (id, pending) = enrolled_asking(&api, &member, "enrol-1", mirror).await;
    let memberships = api.sides.first().map(AsRef::as_ref).expect("memberships");
    let revision = api.member(&admin(), &id).expect("read").revision;
    api.approve_member(
        &admin(),
        &id,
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

    // Nothing observed yet: no session, no report.
    let view = api.member(&admin(), &id).expect("read");
    assert_eq!(view.task_progress.len(), 1);
    assert!(view.last_session_at.is_none());
    assert!(view.task_progress[0].member_reported.is_none() && !view.task_progress[0].stale);

    let at = api.host.time.now_secs();
    memberships
        .store
        .keep_last_session(
            &pending.membership_id,
            "mirror",
            &LastSession {
                at,
                member_boot_id: [0xB1; 16],
            },
        )
        .expect("kept");
    let report = TaskProgress {
        membership_id: pending.membership_id,
        task_id: "mirror".to_owned(),
        manifest_epoch: 1,
        member_boot_id: [0xB1; 16],
        report_seq: 1,
        reported_at: at - 30,
        resources: vec![ProgressResource {
            resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
            state: "serving".to_owned(),
            frontier: None,
            checkpoint_digest: Some(permguard_objects::digest::Digest::compute(b"head")),
            verified_at: Some(at - 40),
            reason: None,
        }],
    };
    memberships
        .store
        .keep_progress(&report, &report.encode().expect("encodes"), at)
        .expect("kept");
    let view = api.member(&admin(), &id).expect("read");
    let observed = &view.task_progress[0];
    assert_eq!(observed.task_id, "mirror");
    assert_eq!(observed.last_session_at, Some(rfc3339(at)));
    assert_eq!(view.last_session_at, Some(rfc3339(at)));
    let reported = observed.member_reported.as_ref().expect("reported");
    assert_eq!(reported.report_seq, 1);
    assert_eq!(reported.reported_at, rfc3339(at - 30), "the member's time");
    assert_eq!(reported.received_at, rfc3339(at), "the coordinator's");
    assert_eq!(
        reported.resources[0].verified_at,
        Some(rfc3339(at - 40)),
        "never rewritten as the receipt"
    );
    assert!(!observed.stale);

    // The ledger the mirror task covers names its member, member-reported.
    let ledger =
        permguard_core::authz::Resource::parse("plane/data/tenant/platform/profile/native/zone/z1")
            .expect("a resource");
    let serving = api.serving_members(&ledger);
    assert_eq!(serving.len(), 1);
    let one = &serving[0];
    assert_eq!(one.membership_id, id);
    assert_eq!(one.task_id, "mirror");
    assert_eq!(one.host_id, member.identity.host_id());
    assert_eq!(one.declared_assurance, "production");
    assert!(one.assurance_binding_status.is_none());
    assert_eq!(one.lease_state, "none", "no session open");
    assert_eq!(one.last_session_at, Some(rfc3339(at)));
    let progress = one.progress.as_ref().expect("reported");
    assert_eq!(progress.state.as_deref(), Some("serving"));
    assert_eq!(
        progress.checkpoint_digest,
        Some(permguard_objects::digest::Digest::compute(b"head").to_string())
    );
    // Outside the task's selector, nobody serves it.
    let elsewhere = permguard_core::authz::Resource::parse(
        "plane/control/tenant/platform/profile/native/zone/z1",
    )
    .expect("a resource");
    assert!(api.serving_members(&elsewhere).is_empty());

    // A `zone.secrets` receipt shows its coordinates, the epoch and the transcript digest: the
    // member view's projection of what the store keeps, never a key (WP-4.7).
    let zone = ZoneId::from_bytes([7; 16]);
    memberships
        .store
        .keep_zone_receipt(
            &pending.membership_id,
            "mirror",
            &crate::membership::zone::Receipt {
                epoch: 1,
                confirmed_at: at,
                transcript_digest: [0xAB; 32],
                tuples: vec![crate::membership::zone::Tuple {
                    purpose: crate::secrets::ZonePurpose::AuditPseudonym,
                    zone,
                    scope: zone.uuid(),
                    version: 2,
                }],
                resource: format!("plane/data/tenant/platform/profile/native/zone/{}", zone),
            },
        )
        .expect("kept");
    let view = api.member(&admin(), &id).expect("read");
    let receipts = &view.task_progress[0].zone_receipts;
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0].resource,
        format!("plane/data/tenant/platform/profile/native/zone/{}", zone)
    );
    assert_eq!(receipts[0].manifest_epoch, 1);
    assert_eq!(receipts[0].confirmed_at, rfc3339(at));
    assert_eq!(
        receipts[0].transcript_digest,
        format!("sha256:{}", "ab".repeat(32))
    );
    assert_eq!(
        receipts[0].keys,
        vec![permguard_host_core::operations::membership::ZoneTupleView {
            purpose: permguard_core::domains::kdf::AUDIT_PSEUDONYM.to_owned(),
            zone_id: zone,
            scope: zone.uuid(),
            version: 2,
        }]
    );
    let json = serde_json::to_value(&view).expect("serializes");
    assert!(
        json["task_progress"][0]["zone_receipts"][0]
            .get("key")
            .is_none()
    );
}

/// `member` enrolled with an `events.ship` task over `plane/data/*`, pending approval.
async fn shipping_events(api: &MembershipsApi, member: &Host, request_id: &str) -> Pending {
    let mut events = decisions("plane/data/*");
    events.task_id = "events".to_owned();
    events.task_type = EVENTS_SHIP.task_type;
    events.resource_types = vec!["ledger".to_owned()];
    enrolled_asking(api, member, request_id, events).await.1
}

/// Approves the pending membership `id`.
async fn approved(api: &MembershipsApi, id: &str, request_id: &str) {
    let revision = api.member(&admin(), id).expect("read").revision;
    api.approve_member(
        &admin(),
        id,
        ApproveMember {
            idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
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
}

/// WP-6.2c1 (owner decision of 2026-10-19): the required origins of a resource are the active
/// members whose `events.ship` covers it, each with its manifest in force; the revision moves when
/// one leaves the set.
#[tokio::test]
async fn the_import_origins_are_the_active_members_shipping_events_over_the_resource() {
    let root = scratch("members-import-origins");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("import-origins-m");
    let pending = shipping_events(&api, &member, "origins-1").await;
    let id = Uuid::from_bytes(pending.membership_id).to_string();
    let ledger = permguard_core::authz::Resource::parse(
        "plane/data/tenant/platform/profile/native/zone/z1/ledger/l1",
    )
    .expect("a resource");

    // Pending: not an origin yet.
    let none = api.import_origins(&ledger).expect("read");
    assert!(none.origins.is_empty());

    approved(&api, &id, "origins-2").await;
    let active = api.import_origins(&ledger).expect("read");
    assert_eq!(active.origins.len(), 1);
    let origin = &active.origins[0];
    assert_eq!(origin.host_id, member.identity.host_id());
    assert_eq!(origin.membership_id, pending.membership_id);
    let view = api.member(&admin(), &id).expect("read");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(&origin.manifest),
        view.manifest.expect("signed"),
        "the manifest in force, as signed"
    );
    assert_ne!(active.revision, none.revision);
    // Its space, whose registered `data.attest` keys the checkpoint signs for it.
    assert_eq!(
        active.spaces,
        [(member.identity.host_id(), pending.member.plane_id)]
    );
    // Outside the task's selector, no origin is required.
    let elsewhere = permguard_core::authz::Resource::parse(
        "plane/control/tenant/platform/profile/native/zone/z1",
    )
    .expect("a resource");
    assert!(
        api.import_origins(&elsewhere)
            .expect("read")
            .origins
            .is_empty()
    );

    // Suspended, it leaves the set, and the revision moves again.
    api.suspend_member(&admin(), &id, change("origins-3", view.revision))
        .await
        .expect("suspended");
    let suspended = api.import_origins(&ledger).expect("read");
    assert!(suspended.origins.is_empty());
    assert_eq!(
        suspended.revision, none.revision,
        "the empty set's revision"
    );
}

/// After the review: a membership held for review is no origin, and a Host holding two active
/// memberships over the resource is refused rather than named twice.
#[tokio::test]
async fn a_held_member_is_no_origin_and_one_host_is_never_two() {
    let root = scratch("members-import-held");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("import-held-m");
    let ledger = permguard_core::authz::Resource::parse(
        "plane/data/tenant/platform/profile/native/zone/z1/ledger/l1",
    )
    .expect("a resource");
    let first = shipping_events(&api, &member, "held-1").await;
    approved(
        &api,
        &Uuid::from_bytes(first.membership_id).to_string(),
        "held-2",
    )
    .await;
    assert_eq!(api.import_origins(&ledger).expect("read").origins.len(), 1);
    api.sides
        .first()
        .map(AsRef::as_ref)
        .expect("memberships")
        .store
        .hold(
            &Applying::for_tests(74),
            &first.membership_id,
            4,
            permguard_core::time::unix_now(),
        )
        .expect("held");
    assert!(
        api.import_origins(&ledger)
            .expect("read")
            .origins
            .is_empty()
    );

    let other = Host::new("import-held-twice");
    let one = shipping_events(&api, &other, "twice-1").await;
    approved(
        &api,
        &Uuid::from_bytes(one.membership_id).to_string(),
        "twice-2",
    )
    .await;
    let two = shipping_events(&api, &other, "twice-3").await;
    approved(
        &api,
        &Uuid::from_bytes(two.membership_id).to_string(),
        "twice-4",
    )
    .await;
    assert!(api.import_origins(&ledger).is_err());
}

/// A stream engine whose subscriptions the coordinator refused, as a test sets them, and whose
/// streams in the second field are behind them, or one of whose cannot be read, as the third says.
#[derive(Default)]
struct Refusing(
    std::sync::Mutex<Vec<crate::composition::RefusedShipping>>,
    Vec<crate::composition::Unshipped>,
    Option<&'static str>,
);

impl crate::composition::StreamShipping for Refusing {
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
        Ok(self.0.lock().expect("lock").clone())
    }

    fn behind(&self) -> Result<Vec<crate::composition::Unshipped>, String> {
        match self.2 {
            Some(unread) => Err(unread.to_owned()),
            None => Ok(self.1.clone()),
        }
    }
}

/// F-08: a subscription the coordinator refused keeps the Host `degraded: evidence_shipping`,
/// naming the stream, its resource, its task and why, for as long as it does not ship; once it
/// ships again the next pass restores the capability. Shipping never stops silently.
#[tokio::test]
async fn a_refused_subscription_is_named_on_health_until_it_ships_again() {
    let root = scratch("members-refused-shipping");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let engine = Arc::new(Refusing::default());
    change_side(&mut api, 0, |service| {
        service.shipping = Some(Arc::clone(&engine) as Arc<dyn crate::composition::StreamShipping>);
    });
    host_mut(&mut api).shipping =
        Some(Arc::clone(&engine) as Arc<dyn crate::composition::StreamShipping>);
    let degraded = |api: &MembershipsApi| {
        api.host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == EVIDENCE_SHIPPING)
    };

    api.ship_due().await;
    assert!(degraded(&api).is_none(), "nothing refused, nothing named");

    *engine.0.lock().expect("lock") = vec![crate::composition::RefusedShipping {
        membership_id: [0x5a; 16],
        stream: "data/decisions".to_owned(),
        resource: "plane/data/tenant/platform/profile/native/zone/acme/ledger/main".to_owned(),
        task_id: "decisions".to_owned(),
        state: "paused at epoch 1".to_owned(),
    }];
    api.ship_due().await;
    let named = degraded(&api).expect("the refusal is named");
    for part in [
        "5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a",
        "data/decisions",
        "plane/data/tenant/platform/profile/native/zone/acme/ledger/main",
        "decisions",
        "paused at epoch 1",
    ] {
        assert!(named.reason.contains(part), "{part} in {}", named.reason);
    }
    // BUG-0441: what holds a stream back is said by each entry, not blamed on the coordinator.
    assert!(
        named.reason.starts_with("streams not shipped: "),
        "{}",
        named.reason
    );

    // Approved: the subscription ships again, and the next pass restores the capability.
    engine.0.lock().expect("lock").clear();
    api.ship_due().await;
    assert!(degraded(&api).is_none(), "restored once it ships");
}

/// BUG-0164: a membership with a ship task whose coordinator answers as another Host keeps the
/// Host `degraded: evidence_shipping`, naming it, its tasks and the way out, beside what the
/// engine refused; restored once its coordinator answers again.
#[tokio::test]
async fn a_membership_whose_coordinator_answers_as_another_host_is_named_on_health() {
    let root = scratch("members-changed");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let engine = Arc::new(Refusing::default());
    let (c, member) = (
        Host::new("members-changed-c"),
        Host::new("members-changed-m"),
    );
    let pending =
        crate::membership::tests::pending_of(0x43, &c, &member, vec![decisions("plane/data/*")]);
    member
        .store
        .join(
            &Applying::for_tests(0x43),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    change_side(&mut api, 0, |service| {
        service.shipping = Some(Arc::clone(&engine) as Arc<dyn crate::composition::StreamShipping>);
        service.store = Arc::clone(&member.store);
    });
    host_mut(&mut api).shipping =
        Some(Arc::clone(&engine) as Arc<dyn crate::composition::StreamShipping>);
    let degraded = |api: &MembershipsApi| {
        api.host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == EVIDENCE_SHIPPING)
    };
    api.ship_due().await;
    assert!(degraded(&api).is_none());

    member
        .store
        .note_coordinator_changed(&pending.membership_id, true);
    api.ship_due().await;
    let named = degraded(&api).expect("named");
    for part in [
        Uuid::from_bytes(pending.membership_id).to_string().as_str(),
        "answers as another Host",
        "revoke plan",
    ] {
        assert!(named.reason.contains(part), "{part} in {}", named.reason);
    }

    member
        .store
        .note_coordinator_changed(&pending.membership_id, false);
    api.ship_due().await;
    assert!(degraded(&api).is_none(), "restored once it answers again");
}

/// BUG-0164, on a Host where two spaces each follow their own Control Plane: the health names the
/// membership whose coordinator answers as another Host whichever space holds it, both when both
/// do, and is restored once neither does.
#[tokio::test]
async fn a_changed_coordinator_is_named_on_health_for_every_space_of_the_host() {
    const SHOP: &str = "permguard://cluster.local/global/local-region/platform/data-plane/shop";

    let root = scratch("members-changed-sides");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let engine = Arc::new(Refusing::default()) as Arc<dyn crate::composition::StreamShipping>;
    let data = Arc::clone(&api.sides[0]);
    let now = permguard_core::time::unix_now();
    let held: Vec<(Host, [u8; 16])> = [0x44, 0x45]
        .into_iter()
        .map(|id| {
            let coordinator = Host::new(&format!("members-changed-sides-c{id}"));
            let member = Host::new(&format!("members-changed-sides-m{id}"));
            let pending = crate::membership::tests::pending_of(
                id,
                &coordinator,
                &member,
                vec![decisions("plane/data/*")],
            );
            member
                .store
                .join(&Applying::for_tests(id), &pending, now)
                .expect("joined");
            (member, pending.membership_id)
        })
        .collect();
    give_sides(
        &mut api,
        held.iter()
            .zip([(0x31, crate::api::testing::DATA_PLANE), (0x32, SHOP)])
            .map(|((member, _), (plane, identifier))| {
                Arc::new(MembershipService {
                    space: crate::spaces::Space::new(
                        permguard_host_core::ids::PlaneId::from_bytes([plane; 16]),
                        permguard_core::identifier::PermguardId::parse(identifier)
                            .expect("an identifier"),
                    )
                    .expect("a space"),
                    store: Arc::clone(&member.store),
                    contracts: Arc::clone(&data.contracts),
                    connector: None,
                    control: None,
                    appraisal: crate::membership::appraisal::tests::appraisal(),
                    live: Arc::default(),
                    shipping: Some(Arc::clone(&engine)),
                    importing: None,
                })
            })
            .collect(),
    );
    host_mut(&mut api).shipping = Some(engine);

    for changed in [[false, true], [true, true], [true, false], [false, false]] {
        for ((member, id), changed) in held.iter().zip(changed) {
            member.store.note_coordinator_changed(id, changed);
        }
        api.ship_due().await;
        let reason = api
            .host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == EVIDENCE_SHIPPING)
            .map(|held| held.reason)
            .unwrap_or_default();
        for ((_, id), changed) in held.iter().zip(changed) {
            assert_eq!(
                reason.contains(&Uuid::from_bytes(*id).to_string()),
                changed,
                "{changed}: {reason}"
            );
        }
    }
}

/// Iteration 05, decision C6: a `control` membership the Host ignores is named on health with
/// its coordinator, `degraded: membership_conflict`, and its mirrors are said to end; a Host
/// running a Control Plane names every remote one; restored once none is held.
#[tokio::test]
async fn an_ignored_control_membership_is_named_on_health_until_none_is_held() {
    let root = scratch("members-ignored");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let (c, o, member) = (
        Host::new("members-ignored-c"),
        Host::new("members-ignored-o"),
        Host::new("members-ignored-m"),
    );
    // Two coordinators, as a build before the `control` rule held them.
    member.store.join_as_before_the_rule();
    for (id, coordinator) in [(0x41, &c), (0x42, &o)] {
        member
            .store
            .join(
                &Applying::for_tests(id),
                &crate::membership::tests::pending_of(
                    id,
                    coordinator,
                    &member,
                    vec![decisions("plane/data/*")],
                ),
                permguard_core::time::unix_now(),
            )
            .expect("joined");
    }
    let set_store = |api: &mut MembershipsApi, store: &Arc<crate::membership::Store>| {
        change_side(api, 0, |side| side.store = Arc::clone(store));
    };
    set_store(&mut api, &member.store);
    let degraded = |api: &MembershipsApi| {
        api.host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == MEMBERSHIP_CONFLICT)
    };

    let (oldest, newest) = ([0x41; 16], [0x42; 16]);
    assert_eq!(
        api.check_memberships(),
        vec![(newest, o.identity.host_id())]
    );
    let named = degraded(&api).expect("the ignored membership is named");
    assert!(
        named.reason.contains(&Uuid::from_bytes(newest).to_string())
            && named.reason.contains(&o.identity.host_id().hyphenated())
            && !named.reason.contains(&Uuid::from_bytes(oldest).to_string()),
        "{}",
        named.reason
    );
    assert_eq!(
        api.ignored_memberships(),
        vec![Uuid::from_bytes(newest).to_string()]
    );

    // A Host running a Control Plane is its own coordinator: both are ignored.
    member.store.hold_control_plane(true);
    assert_eq!(api.check_memberships().len(), 2);

    // None held: restored.
    let fresh = Host::new("members-ignored-fresh");
    set_store(&mut api, &fresh.store);
    assert!(api.check_memberships().is_empty());
    assert!(degraded(&api).is_none(), "restored once none is held");
}

/// Iteration 05, decision C11: zone keys of one purpose last found received from several
/// coordinators, an invariant failure of the `control` rule, are named on health with the purpose
/// and the coordinators, `degraded: membership_conflict`, until a reading finds one.
#[tokio::test]
async fn zone_keys_received_from_several_coordinators_are_named_on_health() {
    let root = scratch("members-zone-ambiguous");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let member = Host::new("members-zone-ambiguous-m");
    change_side(&mut api, 0, |side| side.store = Arc::clone(&member.store));
    let degraded = |api: &MembershipsApi| {
        api.host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == MEMBERSHIP_CONFLICT)
    };
    assert!(api.check_memberships().is_empty());
    assert!(degraded(&api).is_none());

    let (one, two) = (
        HostId::from_bytes([0x61; 16]),
        HostId::from_bytes([0x62; 16]),
    );
    member
        .store
        .note_zone_ambiguity(std::collections::BTreeMap::from([(
            crate::secrets::ZonePurpose::AuditPseudonym,
            vec![one, two],
        )]));
    assert!(
        api.check_memberships().is_empty(),
        "no membership is ignored"
    );
    let named = degraded(&api).expect("the purpose is named");
    assert!(
        named
            .reason
            .contains(crate::secrets::ZonePurpose::AuditPseudonym.as_str())
            && named.reason.contains(&one.hyphenated())
            && named.reason.contains(&two.hyphenated()),
        "{}",
        named.reason
    );

    member
        .store
        .note_zone_ambiguity(std::collections::BTreeMap::new());
    assert!(api.check_memberships().is_empty());
    assert!(
        degraded(&api).is_none(),
        "restored once one coordinator delivers"
    );
}

/// Iteration 05, decision C7: a membership whose two Hosts trust different Authority Planes is
/// named on health with both pairs, `degraded: authority_mismatch`, until a pass finds them
/// equal.
#[tokio::test]
async fn a_drift_of_the_authority_plane_is_named_on_health_until_it_is_corrected() {
    let root = scratch("members-authority");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let (c, member) = (
        Host::new("members-authority-c"),
        Host::new("members-authority-m"),
    );
    member
        .store
        .hold_authority(Arc::new(crate::authz::AuthorityTrust::in_memory(Some(
            "https://authority.acme",
        ))));
    member
        .store
        .join(
            &Applying::for_tests(0x51),
            &crate::membership::tests::pending_of(
                0x51,
                &c,
                &member,
                vec![decisions("plane/data/*")],
            ),
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    change_side(&mut api, 0, |side| side.store = Arc::clone(&member.store));
    let degraded = |api: &MembershipsApi| {
        api.host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == permguard_core::codes::host::AUTHORITY_MISMATCH)
    };
    let id = [0x51; 16];
    assert!(api.check_authority().is_empty());
    assert!(degraded(&api).is_none());

    let other = crate::membership::record::Authority::new(Some("https://authority.other"));
    member.store.note_authority(&id, Some(&other));
    assert_eq!(api.check_authority().len(), 1);
    let named = degraded(&api).expect("the membership is named");
    assert!(
        named.reason.contains(&Uuid::from_bytes(id).to_string())
            && named.reason.contains("https://authority.acme")
            && named.reason.contains("https://authority.other"),
        "{}",
        named.reason
    );

    let same = crate::membership::record::Authority::new(Some("https://authority.acme/"));
    member.store.note_authority(&id, Some(&same));
    assert!(api.check_authority().is_empty());
    assert!(degraded(&api).is_none(), "restored once the two agree");
}

/// Iteration 05, WP-38.4: on a member the view shows each membership's kind, its `control`
/// state, the address the member dials and the Authority Planes' difference; on a coordinator,
/// where the member said it is reached.
#[tokio::test]
async fn the_membership_view_shows_the_kind_the_control_state_and_where_a_member_is_reached() {
    let root = scratch("members-view-05");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);

    // A coordinator's view: where its member said it is reached.
    let member_host = Host::new("members-view-member");
    let (id, _) = enrolled(&api, &member_host, "view-enroll").await;
    let reported = crate::membership::record::Endpoints::dialable(
        Some("https://member.acme.example:5444".to_owned()),
        None,
    );
    let raw = id_of(&id).expect("an id");
    let store = Arc::clone(
        &api.sides
            .first()
            .map(AsRef::as_ref)
            .expect("memberships")
            .store,
    );
    store.note_endpoints(&raw, Some(&reported), 1_800_000_000);
    let view = api.member(&admin(), &id).expect("the view");
    assert_eq!(view.kind.as_deref(), Some("control"));
    assert_eq!(
        view.control_state, None,
        "a coordinator holds no control state"
    );
    assert_eq!(view.coordinator_address, None);
    assert_eq!(
        view.member_endpoints,
        Some(MemberEndpointsView {
            admin: Some("https://member.acme.example:5444".to_owned()),
            telemetry: None,
            reported_at: "2027-01-15T08:00:00Z".to_owned(),
        })
    );

    // A member's view: two coordinators held from before the rule.
    let (c, o, member) = (
        Host::new("members-view-c"),
        Host::new("members-view-o"),
        Host::new("members-view-m"),
    );
    member.store.join_as_before_the_rule();
    for (id, coordinator, task) in [
        (0x61, &c, decisions("plane/data/*")),
        (0x62, &o, decisions("plane/data/*")),
    ] {
        member
            .store
            .join(
                &Applying::for_tests(id),
                &crate::membership::tests::pending_of(id, coordinator, &member, vec![task]),
                permguard_core::time::unix_now(),
            )
            .expect("joined");
    }
    member
        .store
        .hold_authority(Arc::new(crate::authz::AuthorityTrust::in_memory(Some(
            "https://authority.acme",
        ))));
    member.store.note_authority(
        &[0x61; 16],
        Some(&crate::membership::record::Authority::new(Some(
            "https://authority.other",
        ))),
    );
    change_side(&mut api, 0, |side| side.store = Arc::clone(&member.store));
    let views = api
        .members(&admin(), None, None, None)
        .expect("listed")
        .members;
    let of = |byte: u8| {
        views
            .iter()
            .find(|view| view.membership_id == Uuid::from_bytes([byte; 16]).to_string())
            .expect("listed")
    };
    let (in_force, ignored) = (of(0x61), of(0x62));
    assert_eq!(in_force.control_state.as_deref(), Some("in_force"));
    assert_eq!(ignored.control_state.as_deref(), Some("ignored"));
    assert_eq!(
        in_force.coordinator_address.as_deref(),
        Some("https://coordinator:7443")
    );
    assert!(
        in_force
            .authority_mismatch
            .as_deref()
            .is_some_and(|why| why.contains("https://authority.other")),
        "{:?}",
        in_force.authority_mismatch
    );
    assert_eq!(ignored.authority_mismatch, None);
    assert_eq!(
        in_force.member_endpoints, None,
        "a member keeps no endpoints"
    );
}

/// TS-10: a join is asked again only when nothing but the transport, or a coordinator that could
/// not take it now, refused it; a refused session, a pin that does not hold or a coordinator's own
/// refusal is final, and so is a Host with no client to reach a coordinator with.
#[test]
fn only_a_transient_refusal_is_retried() {
    use crate::membership::MembershipError;

    let remote = |code: &str| {
        super::refusal_of(MembershipError::Remote {
            code: code.to_owned(),
            reason: "said".to_owned(),
        })
    };
    assert!(super::retryable(&remote(
        permguard_core::codes::common::UNAVAILABLE
    )));
    assert!(super::retryable(&remote(
        permguard_core::codes::common::PLANE_NOT_READY
    )));
    assert_eq!(
        super::peer_code(&remote(permguard_core::codes::host::SESSION_REFUSED)),
        Some(permguard_core::codes::host::SESSION_REFUSED)
    );
    for final_code in [
        permguard_core::codes::host::SESSION_REFUSED,
        permguard_core::codes::host::TASK_UNSERVED,
        permguard_core::codes::host::ASSURANCE_REFUSED,
        permguard_core::codes::host::ENROLLMENT_REFUSED,
        permguard_core::codes::host::PEER_CLIENT_UNCONFIGURED,
    ] {
        assert!(!super::retryable(&remote(final_code)), "{final_code}");
    }
}

/// BUG-0097: a receipt of keys older than the root the coordinator delivers at now is shown
/// `behind`; one of the current version, or with no root held, is not.
#[test]
fn a_receipt_older_than_the_root_is_shown_behind() {
    use crate::membership::zone::{Receipt, Tuple};
    use crate::secrets::ZonePurpose;

    let receipt = Receipt {
        epoch: 1,
        confirmed_at: 1_700_000_000,
        transcript_digest: [0; 32],
        tuples: vec![Tuple {
            purpose: ZonePurpose::AuditPseudonym,
            zone: ZoneId::from_bytes([1; 16]),
            scope: Uuid::from_bytes([1; 16]),
            version: 1,
        }],
        resource: "plane/data/tenant/platform/profile/native/zone/z".to_owned(),
    };
    assert!(super::zone_receipt_view(&receipt, Some(2)).behind);
    assert!(!super::zone_receipt_view(&receipt, Some(1)).behind);
    assert!(!super::zone_receipt_view(&receipt, None).behind);
}

/// BUG-0096: a Host that serves no `zone.secrets` as a coordinator, one holding no coordinator
/// root, refuses to invite for it `task_unserved`; a `zone.secrets` task that could never deliver
/// is refused `invalid_argument` whoever offers it.
#[tokio::test]
async fn a_zone_secrets_task_is_offered_only_when_it_can_be_served() {
    let root = scratch("zone-offer");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let zone = "01a3185c-5000-7333-b333-333333333333";
    let zone_task = |resource_types: &[&str]| TaskView {
        task_id: "zone-keys".to_owned(),
        task_type: "zone.secrets".to_owned(),
        provider_role: Some("coordinator".to_owned()),
        consumer_role: Some("member".to_owned()),
        selector: format!("plane/data/tenant/platform/profile/native/zone/{zone}/*"),
        resource_types: resource_types
            .iter()
            .map(|named| (*named).to_owned())
            .collect(),
        ..task_view()
    };
    let invite = |task: TaskView, request_id: &str| CreateGrant {
        selector: format!("plane/data/tenant/platform/profile/native/zone/{zone}/*"),
        tasks: vec![task],
        ..create(request_id)
    };
    let refused = api
        .create_grant(&admin(), invite(zone_task(&["*"]), "star"))
        .await
        .expect_err("`*` grants nothing");
    assert_eq!(
        code(&refused),
        codes::common::INVALID_ARGUMENT,
        "{refused:?}"
    );
    let refused = api
        .create_grant(
            &admin(),
            invite(
                zone_task(&[permguard_core::domains::kdf::AUDIT_PSEUDONYM]),
                "no-root",
            ),
        )
        .await
        .expect_err("no coordinator root here");
    assert_eq!(code(&refused), codes::host::TASK_UNSERVED, "{refused:?}");
}

/// BUG-0437: a member's view shows each task as the last lease this incarnation kept for it
/// stands, live, then in its offline grace, then offline, and `host status` names a required task
/// offline until a lease ends it.
#[tokio::test]
async fn a_members_tasks_stand_live_then_in_grace_then_offline_and_offline_is_named_on_health() {
    use crate::membership::tests::protocol::{Side, active};
    let root = scratch("members-task-leases");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let (c, m) = (
        Side::new("members-leases-c", true),
        Side::new("members-leases-m", false),
    );
    let policy = LeasePolicy {
        max_session_seconds: 30,
        offline_grace_seconds: 60,
        clock_skew_seconds: 5,
        dormant_after_seconds: 600,
        revoke_after_seconds: 1200,
    };
    let raw = active(&c, &m, Some(policy)).await;
    let id = Uuid::from_bytes(raw).to_string();
    let boot_id = api.host.host_identity().expect("an identity").boot_id();
    let (manifest, ..) = m
        .host
        .store
        .membership(&raw)
        .and_then(|held| held.manifest)
        .expect("active");
    // The lease of `decisions` this Host kept, issued at `issued_at` for the signed session.
    let keep = |issued_at: u64| {
        let task = &manifest.tasks[0];
        let lease = crate::membership::record::Lease {
            membership_id: raw,
            task_id: task.task_id.clone(),
            epoch: manifest.epoch,
            coordinator: manifest.coordinator.host_id,
            member: manifest.member.host_id,
            coordinator_plane_id: manifest.coordinator.plane_id,
            member_plane_id: manifest.member.plane_id,
            coordinator_boot_id: [0x0c; 16],
            member_boot_id: boot_id,
            selector: task.selector.clone(),
            resource: task.selector.resource().expect("a resource").to_string(),
            limits: task.limits,
            issued_at,
            expires_at: issued_at + 30,
            channel_binding: [0; 32],
            binding_digest: None,
        };
        let envelope = permguard_objects::cose::Sign1::sign_with(
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            permguard_core::domains::protected::MEMBERSHIP_LEASE,
            b"host.operations:test",
            lease.encode().expect("encodes"),
            |_| Ok(vec![0; 64]),
        )
        .expect("an envelope")
        .encode()
        .expect("encodes");
        m.host
            .store
            .keep_lease(&raw, &task.task_id, &envelope)
            .expect("kept");
    };
    change_side(&mut api, 0, |side| side.store = Arc::clone(&m.host.store));
    let standing = |api: &MembershipsApi| {
        let view = api.member(&admin(), &id).expect("the view");
        let listed = api
            .members(&admin(), None, None, None)
            .expect("listed")
            .members
            .into_iter()
            .find(|listed| listed.membership_id == id)
            .expect("listed");
        assert_eq!(listed.task_leases, view.task_leases, "list and get agree");
        let [lease] = <[TaskLeaseView; 1]>::try_from(view.task_leases).expect("one task");
        lease
    };
    let offline = |api: &MembershipsApi| {
        api.host
            .status(&admin())
            .expect("the status")
            .degraded
            .into_iter()
            .find(|held| held.capability == format!("membership.{id}.decisions"))
    };

    // Never leased by this incarnation: nothing bounds it, nothing is named.
    let lease = standing(&api);
    assert_eq!(lease.task_id, "decisions");
    assert_eq!(lease.state, "unleased");
    assert_eq!((lease.lease_expires_at, lease.grace_until), (None, None));
    assert!(offline(&api).is_none());

    let now = permguard_core::time::unix_now();
    for (issued_at, state) in [
        (now - 10, "live"),
        (now - 40, "grace"),
        (now - 100, "offline"),
    ] {
        keep(issued_at);
        let lease = standing(&api);
        assert_eq!(lease.state, state, "issued {} s ago", now - issued_at);
        assert_eq!(
            lease.lease_expires_at.as_deref(),
            Some(rfc3339(issued_at + 30).as_str())
        );
        assert_eq!(
            lease.grace_until.as_deref(),
            Some(rfc3339(issued_at + 60).as_str())
        );
        assert_eq!(offline(&api).is_some(), state == "offline", "{state}");
    }
    let named = offline(&api).expect("the offline task is named");
    for part in [
        "`decisions`",
        "decisions.ship",
        id.as_str(),
        rfc3339(now - 40).as_str(),
        "`offline_grace_seconds` 60",
    ] {
        assert!(named.reason.contains(part), "{part} in {}", named.reason);
    }

    // The coordinator reached again: the next lease ends the offline state.
    keep(now);
    assert_eq!(standing(&api).state, "live");
    assert!(offline(&api).is_none(), "cleared by the lease");
}

/// BUG-0441: a grant and an approval refuse a ship task whose `max_body_bytes`
/// cannot carry one batch, `invalid_argument` naming the task, the bound and the floor; a task at
/// the floor is taken, and a task that ships no stream has none.
#[tokio::test]
async fn a_ship_task_that_cannot_carry_one_batch_is_refused_at_grant_and_approval() {
    use crate::membership::contracts::smallest_body;
    let root = scratch("members-ship-floor");
    let (api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let floor = smallest_body(DECISIONS_SHIP.task_type).expect("a floor");
    assert_eq!(
        smallest_body(EVENTS_SHIP.task_type),
        Some(floor),
        "one record bound"
    );
    for task in [
        POLICY_MIRROR.task_type,
        EVENTS_IMPORT.task_type,
        ZONE_SECRETS.task_type,
    ] {
        assert_eq!(
            smallest_body(task),
            None,
            "{} ships no stream",
            task.as_str()
        );
    }
    assert!(
        floor > permguard_core::config::DECISIONS_STREAM_MAX_RECORD_BYTES
            && floor <= crate::tasks::MAX_BODY_BYTES as u64,
        "{floor}"
    );
    let bounded = |max_body_bytes: u64| {
        let mut task = decisions("plane/data/*");
        task.limits.max_body_bytes = max_body_bytes;
        task
    };
    let named = |refused: &Refusal| {
        assert_eq!(
            code(refused),
            codes::common::INVALID_ARGUMENT,
            "{refused:?}"
        );
        let said = format!("{refused:?}");
        for part in [
            "`decisions.ship`".to_owned(),
            "`decisions`".to_owned(),
            "`max_body_bytes`".to_owned(),
            (floor - 1).to_string(),
            floor.to_string(),
        ] {
            assert!(said.contains(&part), "{part} in {said}");
        }
    };

    // The grant.
    let refused = api
        .create_grant(
            &admin(),
            CreateGrant {
                tasks: vec![TaskView::from(&bounded(floor - 1))],
                ..create("floor-grant-short")
            },
        )
        .await
        .expect_err("below the floor");
    named(&refused);

    // The approval: a membership made under a grant at the floor, narrowed below it, is refused
    // before anything is signed.
    let member = Host::new("members-ship-floor-member");
    let (id, _) = enrolled_asking(&api, &member, "floor-enroll", bounded(floor)).await;
    let revision = api.member(&admin(), &id).expect("read").revision;
    let approve = |request_id: &str, narrow: Option<NarrowView>| ApproveMember {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        expected_revision: revision,
        narrow,
        lease_policy: None,
        assurance: None,
        groups: None,
        name: None,
    };
    named(
        &api.approve_member(
            &admin(),
            &id,
            approve(
                "floor-approve-narrow",
                Some(NarrowView {
                    selector: "plane/data/*".to_owned(),
                    tasks: vec![TaskView::from(&bounded(floor - 1))],
                }),
            ),
        )
        .await
        .expect_err("narrowed below the floor"),
    );
    assert_eq!(
        api.member(&admin(), &id).expect("read").status,
        "pending",
        "nothing was signed"
    );
    api.approve_member(&admin(), &id, approve("floor-approve", None))
        .await
        .expect("at the floor");
}

/// SEC-048 (Resource profile, task selectors): a task file's selector is read in the native form
/// alone. `mirror.json` of the specification, its zone under `profile/native`, is a task; the same
/// zone with no profile, another profile, or `profile/*` is refused `invalid_selector` and never
/// read as native.
#[test]
fn sec_048_a_task_selector_is_read_in_the_native_form_alone() {
    let task = |selector: &str| {
        task_of(
            &serde_json::from_value::<TaskView>(serde_json::json!({
                "version": 1,
                "task_id": "policy-mirror",
                "type": "policy.mirror",
                "provider_role": "coordinator",
                "consumer_role": "member",
                "selector": selector,
                "resource_types": ["policy"],
                "required": true,
                "limits": {
                    "max_body_bytes": 1_048_576,
                    "max_concurrency": 4,
                    "max_rate_per_minute": 600,
                    "max_batch_records": 1000,
                    "retention_seconds": 86_400
                },
                "assurance_requirements": []
            }))
            .expect("a task view"),
            &crate::membership::contracts::testing::known(),
        )
    };
    let zone = "0198f2aa-0000-7000-8000-000000000010";
    let native = format!("plane/control/tenant/platform/profile/native/zone/{zone}/*");
    assert_eq!(
        task(&native).expect("the native form").selector.to_string(),
        native
    );
    for refused in [
        format!("plane/control/tenant/platform/zone/{zone}/*"),
        format!("plane/control/tenant/platform/profile/iam/zone/{zone}/*"),
        "plane/control/tenant/platform/profile/*".to_owned(),
        format!("plane/control/zone/{zone}/*"),
    ] {
        match task(&refused) {
            Err(Refusal::Api(error)) => assert_eq!(
                error.code(),
                permguard_core::codes::host::INVALID_SELECTOR,
                "{refused}"
            ),
            other => panic!("`{refused}` is refused invalid_selector, not {other:?}"),
        }
    }
}

/// APIs (`req1-iam-community.md`: "A call to the Operations API carries a token for what it is
/// about: the space, for its memberships and grants"; D-600): with two sides on one Host, a
/// membership call is served by the side whose space is its token's audience and by no other; a
/// token for a space this Host does not run is answered `not_found`; a token for the Host, which
/// names no side, is refused `invalid_argument` naming the spaces, and nothing is written.
#[tokio::test]
async fn sec_018_a_membership_call_is_served_by_the_side_its_token_is_for() {
    use crate::api::testing::{DATA_PLANE, admin_toward};
    const BILLING: &str =
        "permguard://cluster.local/global/local-region/platform/control-plane/billing";
    const ELSEWHERE: &str =
        "permguard://cluster.local/global/local-region/platform/control-plane/elsewhere";

    let root = scratch("members-by-space");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let billing_space = crate::spaces::Space::new(
        permguard_host_core::ids::PlaneId::from_bytes([0x25; 16]),
        permguard_core::identifier::PermguardId::parse(BILLING).expect("an identifier"),
    )
    .expect("a space");
    let billing_store = crate::membership::Store::open(
        &volume,
        billing_space.plane_id(),
        Arc::new(crate::membership::contracts::testing::known()),
    )
    .expect("billing's side opens");
    let data = Arc::clone(&api.sides[0]);
    let mut sides = api.sides.clone();
    sides.push(Arc::new(MembershipService {
        space: billing_space,
        store: Arc::clone(&billing_store),
        contracts: Arc::clone(&data.contracts),
        connector: None,
        control: None,
        appraisal: crate::membership::appraisal::tests::appraisal(),
        live: Arc::default(),
        shipping: None,
        importing: None,
    }));
    give_sides(&mut api, sides);

    // The Host's token names no side of two: refused, naming both, nothing written.
    let several = api
        .create_grant(&admin(), create("by-space-host"))
        .await
        .expect_err("which side?");
    assert_eq!(code(&several), codes::common::INVALID_ARGUMENT);
    let said = format!("{several:?}");
    assert!(
        said.contains(BILLING) && said.contains(DATA_PLANE),
        "{said}"
    );
    assert_eq!(
        code(
            &api.grants(&admin(), None, None, None)
                .expect_err("which side?")
        ),
        codes::common::INVALID_ARGUMENT
    );

    // A token for billing's space acts on billing's side alone.
    api.create_grant(&admin_toward(BILLING), create("by-space-billing"))
        .await
        .expect("billing's grant");
    assert_eq!(
        api.grants(&admin_toward(BILLING), None, None, None)
            .expect("listed")
            .grants
            .len(),
        1
    );
    assert!(
        api.grants(&admin_toward(DATA_PLANE), None, None, None)
            .expect("listed")
            .grants
            .is_empty(),
        "the other side holds none"
    );
    assert!(data.store.grants().is_empty());
    assert_eq!(billing_store.grants().len(), 1);

    // A token for a space this Host does not run reaches no side.
    let elsewhere = api
        .grants(&admin_toward(ELSEWHERE), None, None, None)
        .expect_err("no such space here");
    assert_eq!(code(&elsewhere), codes::common::NOT_FOUND);
    assert_eq!(
        code(
            &api.members(&admin_toward(ELSEWHERE), None, None, None)
                .expect_err("no such space here")
        ),
        codes::common::NOT_FOUND
    );
    drop(volume);
}

/// SEC-040, Moving a Data Plane to another cluster (step 5), CL Memberships ("a space whose
/// `control.identifier` changes drops the mirrors and zone keys of its old Control Plane before it
/// joins the new one"): a Data Plane's space that still holds memberships of a Control Plane other
/// than the one its configuration now names drops everything of the old cluster, its data by
/// tenant, its mirrors' fences and its secrets, and ends those memberships here `orphaned`; a
/// membership of the Control Plane it follows, and what is not the cluster's, stay. A start after
/// it drops nothing, so nothing the new Control Plane brings is lost; a side that follows no
/// Control Plane drops nothing.
#[tokio::test]
async fn sec_040_a_space_whose_control_plane_changed_drops_the_old_cluster_before_it_joins() {
    let root = scratch("members-cluster-left");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let (old, new, member) = (
        Host::new("cluster-left-old"),
        Host::new("cluster-left-new"),
        Host::new("cluster-left-m"),
    );
    member.store.join_as_before_the_rule();
    for (id, coordinator) in [(0x41, &old), (0x42, &new)] {
        member
            .store
            .join(
                &Applying::for_tests(id),
                &crate::membership::tests::pending_of(
                    id,
                    coordinator,
                    &member,
                    vec![decisions("plane/data/*")],
                ),
                permguard_core::time::unix_now(),
            )
            .expect("joined");
    }
    change_side(&mut api, 0, |side| {
        side.store = Arc::clone(&member.store);
        // The configuration now names the new Control Plane.
        side.control = Some(permguard_core::planes::settings::FollowedControl {
            url: "https://new-coordinator:7443".to_owned(),
            identifier: new.control_space().identifier().clone(),
        });
    });
    let space = api.sides[0].space.clone();
    let dir = root
        .join(crate::spaces::DIRECTORY)
        .join(space.plane_id().to_string());
    let planted = [
        "data/tenants/platform/zones/z1/ledgers/l1/LEDGER",
        "data/tenants/platform/ZONE_KEYS",
        "data/fences/0123/fences.json",
        "secrets/tenants/platform/zone-root/1",
    ];
    let kept = "data/temporal/journal";
    for file in planted.iter().chain([&kept]) {
        let path = dir.join(file);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("created");
        std::fs::write(&path, b"x").expect("written");
    }
    let secrets: Arc<dyn crate::secrets::SpaceSecrets> = Arc::new(
        crate::secrets::files::FileSpaceSecrets::open(&volume, space.plane_id())
            .expect("the space's secrets"),
    );
    let cluster = crate::composition::ClusterData {
        tenants: crate::composition::TenantData::of_space(
            Some(root.clone()),
            space.clone(),
            Some(secrets),
        ),
        consumers: Vec::new(),
    };

    let left = api
        .leave_other_cluster(space.plane_id(), &cluster)
        .expect("left")
        .expect("the old cluster's state");
    assert_eq!(left.control, *new.control_space().identifier());
    assert_eq!(
        left.orphaned,
        vec![Uuid::from_bytes([0x41; 16]).to_string()]
    );
    assert!(left.dropped);
    for file in planted {
        assert!(!dir.join(file).exists(), "{file} dropped");
    }
    assert!(dir.join(kept).exists(), "what is not the cluster's stays");
    let status = |id: u8| member.store.membership(&[id; 16]).expect("held").status;
    assert_eq!(status(0x41), Status::Orphaned);
    assert_eq!(status(0x42), Status::Pending, "the followed one is kept");

    // Started again: nothing left of another cluster, so what the new one brought stays.
    let brought = dir.join(planted[0]);
    std::fs::create_dir_all(brought.parent().expect("a parent")).expect("created");
    std::fs::write(&brought, b"x").expect("written");
    assert_eq!(
        api.leave_other_cluster(space.plane_id(), &cluster)
            .expect("read"),
        None
    );
    assert!(brought.exists());

    // A side that follows no Control Plane drops nothing.
    change_side(&mut api, 0, |side| side.control = None);
    assert_eq!(
        api.leave_other_cluster(space.plane_id(), &cluster)
            .expect("read"),
        None
    );
    drop(volume);
}

/// Memberships, Membership sides: on a Host that runs both sides of one membership, a Control
/// Plane and the Data Plane that follows it, the coordinator's side holds the same membership and
/// never acts as its member: the member's task sessions, its sync and its own revocation are the
/// member side's, whatever order the sides are composed in.
#[tokio::test]
async fn a_membership_held_on_both_sides_of_one_host_acts_from_its_member_side() {
    let root = scratch("members-both-sides");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    use crate::membership::tests::{enrolling, maker, new_grant, request};
    let (coordinator, member) = (Host::new("both-sides-c"), Host::new("both-sides-m"));
    member.store.join_as_before_the_rule();
    let now = permguard_core::time::unix_now();
    let grant = coordinator
        .store
        .check_grant(
            &coordinator.control_space(),
            new_grant(vec![decisions("plane/data/*")]),
            &maker(),
            now,
        )
        .expect("the grant checks");
    coordinator
        .store
        .record_grant(&Applying::for_tests(0x50), &grant, now)
        .expect("granted");
    let (verified, registered, space, presentation) = (
        member.verified(),
        member.member(),
        coordinator.control_space(),
        member.presentation(),
    );
    let (pending, _) = coordinator
        .store
        .check_join(
            &coordinator.coordinator(),
            &enrolling(&registered, &space, &verified, &presentation),
            &request(&member),
            now,
        )
        .expect("the join checks")
        .new
        .remove(0);
    coordinator
        .store
        .enroll(
            &Applying::for_tests(0x52),
            std::slice::from_ref(&pending),
            now,
        )
        .expect("enrolled as its coordinator");
    member
        .store
        .join(&Applying::for_tests(0x51), &pending, now)
        .expect("joined as its member");
    let id = pending.membership_id;
    let data = Arc::clone(&api.sides[0]);
    let side = |store: &Arc<crate::membership::Store>, plane: u8| {
        Arc::new(MembershipService {
            space: crate::spaces::Space::new(
                permguard_host_core::ids::PlaneId::from_bytes([plane; 16]),
                data.space.identifier().clone(),
            )
            .expect("a space"),
            store: Arc::clone(store),
            contracts: Arc::clone(&data.contracts),
            connector: None,
            control: None,
            appraisal: crate::membership::appraisal::tests::appraisal(),
            live: Arc::default(),
            shipping: None,
            importing: None,
        })
    };
    // The coordinator's side first, which holds the membership too.
    give_sides(
        &mut api,
        vec![side(&coordinator.store, 0x61), side(&member.store, 0x62)],
    );
    assert_eq!(
        api.sides()
            .find(|side| side.store.membership(&id).is_some())
            .expect("held")
            .space
            .plane_id(),
        permguard_host_core::ids::PlaneId::from_bytes([0x61; 16])
    );
    assert_eq!(
        api.holding_as_member(&id)
            .expect("followed")
            .space
            .plane_id(),
        permguard_host_core::ids::PlaneId::from_bytes([0x62; 16]),
        "the member's side, never the coordinator's"
    );
    drop(volume);
}

/// On a Host that keeps the memberships of several spaces, its own Data Plane's beside its Control
/// Plane's, every change a coordinator makes to one with a token for its space is made and
/// answered: none is applied and then refused.
#[tokio::test]
async fn a_coordinators_changes_are_answered_on_a_host_of_several_spaces() {
    use crate::api::testing::{DATA_PLANE, admin_toward};
    const SHOP: &str = "permguard://cluster.local/global/local-region/platform/data-plane/shop";

    let root = scratch("members-changes-several");
    let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let coordinating = Arc::clone(&api.sides[0]);
    let members: Vec<Host> = (0..2)
        .map(|at| Host::new(&format!("api-changes-several-{at}")))
        .collect();
    let (id, _) = enrolled(&api, &members[0], "several-1").await;
    let (declined, _) = enrolled(&api, &members[1], "several-2").await;
    let other = crate::spaces::Space::new(
        permguard_host_core::ids::PlaneId::from_bytes([0x25; 16]),
        permguard_core::identifier::PermguardId::parse(SHOP).expect("an identifier"),
    )
    .expect("a space");
    let mut sides = api.sides.clone();
    sides.insert(
        0,
        Arc::new(MembershipService {
            store: crate::membership::Store::open(
                &volume,
                other.plane_id(),
                Arc::new(crate::membership::contracts::testing::known()),
            )
            .expect("the other side opens"),
            space: other,
            contracts: Arc::clone(&coordinating.contracts),
            connector: None,
            control: None,
            appraisal: crate::membership::appraisal::tests::appraisal(),
            live: Arc::default(),
            shipping: None,
            importing: None,
        }),
    );
    give_sides(&mut api, sides);
    let operator = admin_toward(DATA_PLANE);
    let revision = |id: &str| api.member(&operator, id).expect("read").revision;

    let approved = api
        .approve_member(
            &operator,
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::default(),
                expected_revision: revision(&id),
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    assert_eq!(approved.status, "active");
    assert_eq!(approved.answer.revision, revision(&id));
    let suspended = api
        .suspend_member(&operator, &id, change("several-3", revision(&id)))
        .await
        .expect("suspended");
    assert_eq!(suspended.status, "suspended");
    let resumed = api
        .resume_member(&operator, &id, change("several-4", revision(&id)))
        .await
        .expect("resumed");
    assert_eq!(resumed.status, "active");
    api.fence_member(&operator, &id, change("several-5", revision(&id)))
        .await
        .expect("fenced");
    let rejected = api
        .reject_member(
            &operator,
            &declined,
            change("several-6", revision(&declined)),
        )
        .await
        .expect("rejected");
    assert_eq!(rejected.status, "rejected");
    let planned = api
        .plan_member_revoke(
            &operator,
            &id,
            PlanMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::default(),
                reason: "retired".to_owned(),
                expected_revision: None,
            },
        )
        .await
        .expect("planned");
    let revoked = api
        .run_member_revoke(
            &operator,
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::default(),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("revoked");
    assert_eq!(revoked.status, "revoked");
    assert_eq!(revoked.answer.revision, revision(&id));
}

/// A revocation asks what the side it ends asks: `members.revoke` on the membership's selector
/// where this Host coordinates it, `membership.admin` on the Host where it is its member, as
/// `control release` does. Neither is taken for the other, by a token or by the recovery
/// principal's certificate, in the plan and in the run; and on a Host that holds both sides of one
/// membership each caller ends the side it may, whatever order they are composed in.
#[tokio::test]
async fn a_revocation_asks_each_side_its_own_operation() {
    use crate::api::testing::{DATA_PLANE, bearer, bearer_toward};
    use permguard_core::authz::{ActorContext, Authentication, AuthorizationDetail, Resource};
    const SHOP: &str = "permguard://cluster.local/global/local-region/platform/data-plane/shop";

    let root = scratch("members-revoke-sides");
    let (mut api, _, _volume) = reopen(&root, vec![HOST_OPERATIONS]);
    let recovery = permguard_core::authz::Principal::bootstrap(&"ab".repeat(32)).expect("one");
    host_mut(&mut api).authorization =
        Arc::new(crate::authz::Authorization::closed().with_bootstrap(Some(recovery.clone())));
    let certificate = Actor::Authenticated(ActorContext::new(
        recovery,
        Authentication::Certificate,
        None,
    ));
    let operator = bearer(
        "revoke-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    // What the permission `membership-manager` gives toward one space.
    let manager = |space: &str| {
        bearer_toward(
            "revoke-manager",
            vec![AuthorizationDetail {
                actions: [operations::MEMBERS_REVOKE.to_owned()].into(),
                selector: Selector::parse("plane/data/*").expect("a selector"),
            }],
            space,
        )
    };

    let coordinating = Arc::clone(&api.sides[0]);
    let following = |member: &Host| {
        Arc::new(MembershipService {
            space: crate::spaces::Space::new(
                permguard_host_core::ids::PlaneId::from_bytes([0x62; 16]),
                permguard_core::identifier::PermguardId::parse(SHOP).expect("an identifier"),
            )
            .expect("a space"),
            store: Arc::clone(&member.store),
            contracts: Arc::clone(&coordinating.contracts),
            connector: None,
            control: None,
            appraisal: crate::membership::appraisal::tests::appraisal(),
            live: Arc::default(),
            shipping: None,
            importing: None,
        })
    };
    let plan = || PlanMemberRevoke {
        idempotency: permguard_core::idempotency::Idempotency::default(),
        reason: "retired".to_owned(),
        expected_revision: None,
    };
    let run = |receipt: &str| RunMemberRevoke {
        idempotency: permguard_core::idempotency::Idempotency::default(),
        receipt: receipt.to_owned(),
    };
    let denied = |refused: Refusal| assert!(matches!(refused, Refusal::Denied(_)), "{refused:?}");

    // Whether the Host holds both sides, the member's first, and who ends the member's.
    for (at, both, member_side_first, ends_the_member_side) in [
        (0u8, false, false, &operator),
        (1, false, false, &certificate),
        (2, true, false, &operator),
        (3, true, false, &certificate),
        (4, true, true, &operator),
    ] {
        let member = Host::new(&format!("api-revoke-sides-{at}"));
        give_sides(&mut api, vec![Arc::clone(&coordinating)]);
        let (id, pending) = enrolled(&api, &member, &format!("sides-{at}")).await;
        approved(&api, &id, &format!("sides-approve-{at}")).await;
        member
            .store
            .join(
                &Applying::for_tests(0x80 + at),
                &pending,
                permguard_core::time::unix_now(),
            )
            .expect("joined");
        let followed = following(&member);
        let on_coordinator = || {
            coordinating
                .store
                .membership(&pending.membership_id)
                .expect("held")
                .status
        };
        let on_member = || {
            member
                .store
                .membership(&pending.membership_id)
                .expect("held")
                .status
        };

        if !both {
            // Where this Host coordinates it, what reaches the Host alone ends nothing.
            for refused in [&operator, &certificate] {
                denied(
                    api.plan_member_revoke(refused, &id, plan())
                        .await
                        .expect_err("the Host's own operation"),
                );
                denied(
                    api.run_member_revoke(
                        refused,
                        &id,
                        run(&crate::api::testing::unknown_receipt()),
                    )
                    .await
                    .expect_err("the Host's own operation"),
                );
            }
            // Where it is its member, what a space's token carries ends nothing.
            give_sides(&mut api, vec![Arc::clone(&followed)]);
            denied(
                api.plan_member_revoke(&manager(SHOP), &id, plan())
                    .await
                    .expect_err("a space's operation"),
            );
            denied(
                api.run_member_revoke(
                    &manager(SHOP),
                    &id,
                    run(&crate::api::testing::unknown_receipt()),
                )
                .await
                .expect_err("a space's operation"),
            );
        } else if member_side_first {
            give_sides(
                &mut api,
                vec![Arc::clone(&followed), Arc::clone(&coordinating)],
            );
        } else {
            give_sides(
                &mut api,
                vec![Arc::clone(&coordinating), Arc::clone(&followed)],
            );
        }
        assert_eq!(
            (on_coordinator(), on_member()),
            (Status::Active, Status::Pending)
        );

        // The member's side: the coordinator, not reachable from here, acknowledges nothing.
        let planned = api
            .plan_member_revoke(ends_the_member_side, &id, plan())
            .await
            .expect("planned on the member's side");
        let ended = api
            .run_member_revoke(ends_the_member_side, &id, run(&planned.receipt))
            .await
            .expect("ended on the member's side");
        assert_eq!(ended.status, "orphaned");
        assert_eq!(
            (on_coordinator(), on_member()),
            (Status::Active, Status::Orphaned)
        );

        // The coordinator's side.
        if !both {
            give_sides(&mut api, vec![Arc::clone(&coordinating)]);
        }
        let planned = api
            .plan_member_revoke(&manager(DATA_PLANE), &id, plan())
            .await
            .expect("planned at its coordinator");
        let ended = api
            .run_member_revoke(&manager(DATA_PLANE), &id, run(&planned.receipt))
            .await
            .expect("revoked at its coordinator");
        assert_eq!(ended.status, "revoked");
        assert_eq!(on_coordinator(), Status::Revoked);
    }
}

const SHOP: &str = "permguard://cluster.local/global/local-region/platform/data-plane/shop";
const IDLE: &str = "permguard://cluster.local/global/local-region/platform/control-plane/idle";

/// A Host of three spaces: a Control Plane that follows nobody, and two Data Planes, `DATA_PLANE`
/// and `SHOP`, that each follow their own Control Plane, under the memberships `71…` and `72…`,
/// the second with a stream that does not ship.
struct TwoFollowers {
    api: MembershipsApi,
    volume: permguard_host_core::storage::volume::Volume,
    /// What keeps the membership `71…`.
    one: Host,
    /// What keeps the membership `72…`.
    two: Host,
    _coordinators: [Host; 2],
    stuck: crate::composition::Unshipped,
}

fn two_followers(tag: &str) -> TwoFollowers {
    two_followers_recorded(tag, Arc::default())
}

/// [`two_followers`], the Host's audit trail recorded in `trail`.
fn two_followers_recorded(tag: &str, trail: Arc<crate::api::testing::Recording>) -> TwoFollowers {
    use crate::api::testing::DATA_PLANE;

    let root = scratch(&format!("members-control-{tag}"));
    let (mut api, _, volume) = reopen_with(&root, vec![HOST_OPERATIONS], trail);
    let (first, second) = (
        Host::new(&format!("{tag}-c1")),
        Host::new(&format!("{tag}-c2")),
    );
    let (one, two) = (
        Host::new(&format!("{tag}-m1")),
        Host::new(&format!("{tag}-m2")),
    );
    for (id, coordinator, member) in [(0x71, &first, &one), (0x72, &second, &two)] {
        member
            .store
            .join(
                &Applying::for_tests(id),
                &crate::membership::tests::pending_of(
                    id,
                    coordinator,
                    member,
                    vec![decisions("plane/data/*")],
                ),
                permguard_core::time::unix_now(),
            )
            .expect("joined");
    }
    let data = Arc::clone(&api.sides[0]);
    let side = |plane: u8,
                identifier: &str,
                store: &Arc<crate::membership::Store>,
                follows: Option<&Host>,
                behind: Vec<crate::composition::Unshipped>| {
        Arc::new(MembershipService {
            space: crate::spaces::Space::new(
                permguard_host_core::ids::PlaneId::from_bytes([plane; 16]),
                permguard_core::identifier::PermguardId::parse(identifier).expect("an identifier"),
            )
            .expect("a space"),
            store: Arc::clone(store),
            contracts: Arc::clone(&data.contracts),
            connector: None,
            control: follows.map(
                |control| permguard_core::planes::settings::FollowedControl {
                    url: "https://coordinator:7443".to_owned(),
                    identifier: control.control_space().identifier().clone(),
                },
            ),
            appraisal: crate::membership::appraisal::tests::appraisal(),
            live: Arc::default(),
            shipping: Some(
                Arc::new(Refusing(std::sync::Mutex::default(), behind, None))
                    as Arc<dyn crate::composition::StreamShipping>,
            ),
            importing: None,
        })
    };
    let stuck = crate::composition::Unshipped {
        stream: "data/decisions".to_owned(),
        resource: "plane/data/tenant/platform/profile/native/zone/acme/ledger/main".to_owned(),
        tail: 10,
        truncate_safe: 4,
    };
    give_sides(
        &mut api,
        vec![
            side(0x31, IDLE, &data.store, None, Vec::new()),
            side(0x32, DATA_PLANE, &one.store, Some(&first), Vec::new()),
            side(0x33, SHOP, &two.store, Some(&second), vec![stuck.clone()]),
        ],
    );
    TwoFollowers {
        api,
        volume,
        one,
        two,
        _coordinators: [first, second],
        stuck,
    }
}

/// `req1-iam-community.md` Grants and delegation (`list`, `pending` and `sessions` of what the Host
/// holds as a member, under `membership.read` on the Host): on a Host of several spaces the Host's
/// token lists what each space holds as a member, in one order of ids and a page at a time, and
/// none that a space coordinates, even where the Host holds both sides of one membership.
#[tokio::test]
async fn a_hosts_token_lists_what_every_space_of_it_holds_as_a_member() {
    use crate::api::testing::{DATA_PLANE, admin_toward, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let TwoFollowers {
        mut api,
        volume: _volume,
        one,
        two,
        _coordinators: [first, second],
        stuck: _stuck,
    } = two_followers("two-listed");
    // The pages cross the two sides: `70…` and `72…` are of one, `71…` and `73…` of the other.
    let events = granting(
        crate::membership::contracts::EVENTS_SHIP.task_type,
        "plane/data/*",
    );
    for (id, coordinator, member) in [(0x70, &second, &two), (0x73, &first, &one)] {
        member
            .store
            .join(
                &Applying::for_tests(id),
                &crate::membership::tests::pending_of(
                    id,
                    coordinator,
                    member,
                    vec![events.clone()],
                ),
                permguard_core::time::unix_now(),
            )
            .expect("joined");
    }
    let reader = bearer(
        "host-reader",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_READ.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let ids = |members: &[MemberView]| -> Vec<String> {
        members
            .iter()
            .map(|row| row.membership_id.clone())
            .collect()
    };
    let uuid = |byte: u8| Uuid::from_bytes([byte; 16]).to_string();
    let every = [0x70, 0x71, 0x72, 0x73].map(uuid);

    let listed = api.members(&reader, None, None, None).expect("listed");
    assert_eq!(ids(&listed.members), every);
    assert_eq!(listed.next_page_token, "");
    for (row, member) in listed.members.iter().zip([&two, &one, &two, &one]) {
        assert_eq!(row.role, "member");
        assert_eq!(row.member, (&member.host_ref()).into(), "its own space");
        // The same row a read by its id gives.
        assert_eq!(api.member(&reader, &row.membership_id).expect("read"), *row);
        assert!(
            api.member_sessions(&reader, &row.membership_id)
                .expect("its sessions")
                .sessions
                .is_empty()
        );
    }

    // A page at a time, no row lost or repeated.
    for size in 1..=4 {
        let mut read = Vec::new();
        let mut token = String::new();
        loop {
            let page = api
                .members(&reader, None, Some(size), Some(&token))
                .expect("a page");
            assert!(page.members.len() <= size);
            read.extend(ids(&page.members));
            if page.next_page_token.is_empty() {
                break;
            }
            token = page.next_page_token;
        }
        assert_eq!(read, every, "pages of {size}");
    }

    // By status.
    let of_status = |api: &MembershipsApi, status: &str| {
        ids(&api
            .members(&reader, Some(status), None, None)
            .expect("listed")
            .members)
    };
    assert_eq!(of_status(&api, "pending"), every);
    assert!(of_status(&api, "active").is_empty());

    // A token for a space lists that space's alone, under what it carries there.
    assert!(
        api.members(&admin_toward(DATA_PLANE), None, None, None)
            .is_ok_and(|listed| ids(&listed.members) == [uuid(0x71), uuid(0x73)])
    );
    // Without `membership.read` on the Host nothing is listed, and a caller that holds it on a
    // selector alone is still asked which space it means.
    crate::api::testing::grant_to("no-host", &[operations::MEMBERSHIP_READ], "plane/data/*");
    let refused = api
        .members(&actor("no-host"), None, None, None)
        .expect_err("which space?");
    assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT);
    for space in [IDLE, DATA_PLANE, SHOP] {
        assert!(format!("{refused:?}").contains(space), "{refused:?}");
    }
    let refused = api
        .members(&actor("nobody"), None, None, None)
        .expect_err("no right");
    assert!(matches!(refused, Refusal::Denied(_)), "{refused:?}");

    // Both sides of one membership on this Host: the member's row alone, whatever the caller may
    // read of the coordinator's.
    let coordinating = Arc::clone(&api.sides[0]);
    let third = Host::new("two-listed-m3");
    let following = Arc::new(MembershipService {
        space: api.sides[1].space.clone(),
        store: Arc::clone(&third.store),
        contracts: Arc::clone(&coordinating.contracts),
        connector: None,
        control: None,
        appraisal: crate::membership::appraisal::tests::appraisal(),
        live: Arc::default(),
        shipping: None,
        importing: None,
    });
    give_sides(&mut api, vec![Arc::clone(&coordinating)]);
    let (id, pending) = enrolled(&api, &third, "two-listed-both").await;
    third
        .store
        .join(
            &Applying::for_tests(0x74),
            &pending,
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    give_sides(&mut api, vec![coordinating, following]);
    let both = api
        .members(&admin(), None, None, None)
        .expect("listed")
        .members;
    assert_eq!(ids(&both), std::slice::from_ref(&id));
    assert_eq!(both[0].role, "member");
    let at_its_coordinator = api
        .members(&admin_toward(IDLE), None, None, None)
        .expect("listed")
        .members;
    assert_eq!(ids(&at_its_coordinator), [id]);
    assert_eq!(at_its_coordinator[0].role, "coordinator");
}

/// `req1-iam-community.md` Operations API (`membership.admin` on the Host), on a Host where two
/// Data Planes each follow their own Control Plane: the Host's token is what a replace and a
/// release ask, and a token for a space carries neither. A replace is told which space it is
/// about, refused `invalid_argument` naming those that follow a coordinator when it is not, and
/// waits for that space's streams alone; a release ends the coordinators of both.
#[tokio::test]
async fn a_host_of_two_followers_replaces_one_coordinator_by_name_and_releases_them_all() {
    use crate::api::testing::{DATA_PLANE, admin_toward, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let TwoFollowers {
        api,
        volume: _volume,
        one,
        two,
        _coordinators,
        stuck,
    } = two_followers("two-control");

    // What a token carries: the Host's own operation, toward the Host.
    let operator = bearer(
        "two-control-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let replace = |space: Option<&str>| ReplaceControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed("two-replace".to_owned()),
        reason: "moved".to_owned(),
        drain_timeout_seconds: Some(1),
        abandon_unshipped: false,
        space: space.map(str::to_owned),
    };
    let release = || ReleaseControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed("two-release".to_owned()),
        reason: "decommissioned".to_owned(),
    };
    let status = |member: &Host, id: u8| member.store.membership(&[id; 16]).expect("held").status;

    // A token for a space, whatever it carries, is none for the Host.
    for refused in [
        api.replace_control(&admin_toward(SHOP), replace(Some(SHOP)))
            .await
            .map(drop)
            .expect_err("a space's token"),
        api.release_control(&admin_toward(SHOP), release())
            .await
            .map(drop)
            .expect_err("a space's token"),
    ] {
        assert!(matches!(refused, Refusal::Denied(_)), "{refused:?}");
    }

    // Which coordinator is not guessed, and a space that follows none is not one.
    for unnamed in [None, Some(IDLE), Some("shop")] {
        let refused = api
            .replace_control(&operator, replace(unnamed))
            .await
            .expect_err("which space?");
        assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT);
        let said = format!("{refused:?}");
        assert!(said.contains(DATA_PLANE) && said.contains(SHOP), "{said}");
    }
    for space in [DATA_PLANE, SHOP] {
        let named = api.replaced_side(Some(space)).expect("it follows one");
        assert_eq!(named.space.identifier().to_string(), space);
    }
    // The other space's stuck stream neither holds this one back nor is abandoned by it.
    assert_eq!(
        api.drain_shipping(&api.sides[1], std::time::Duration::ZERO)
            .await
            .expect("judged"),
        Vec::new()
    );
    assert_eq!(
        api.drain_shipping(&api.sides[2], std::time::Duration::ZERO)
            .await
            .expect("judged"),
        vec![stuck]
    );
    assert_eq!(status(&one, 0x71), Status::Pending, "nothing ended yet");
    assert_eq!(status(&two, 0x72), Status::Pending, "nothing ended yet");

    // Released: both, each `orphaned` as no coordinator can be asked from here.
    let released = api
        .release_control(&operator, release())
        .await
        .expect("released");
    let ended: Vec<&str> = released
        .ended
        .iter()
        .map(|ended| ended.membership_id.as_str())
        .collect();
    assert_eq!(
        ended,
        [
            Uuid::from_bytes([0x71; 16]).to_string(),
            Uuid::from_bytes([0x72; 16]).to_string()
        ]
    );
    assert_eq!(status(&one, 0x71), Status::Orphaned);
    assert_eq!(status(&two, 0x72), Status::Orphaned);
}

/// A release goes through every side of the Host: one whose membership cannot be ended keeps no
/// other in force, and the refusal names which did not end and which did. Asked again with the
/// same key, it ends what is left.
#[tokio::test]
async fn a_release_ends_what_it_can_and_names_what_it_could_not() {
    use crate::api::testing::{DATA_PLANE, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let held = two_followers("half-released");
    let operator = bearer(
        "half-released-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let release = || ReleaseControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed("half-release".to_owned()),
        reason: "decommissioned".to_owned(),
    };
    let status = |member: &Host, id: u8| member.store.membership(&[id; 16]).expect("held").status;

    // The end of the first is in flight, asked with the same key: it is refused before anything.
    let (left, ended) = (
        Uuid::from_bytes([0x71; 16]).to_string(),
        Uuid::from_bytes([0x72; 16]).to_string(),
    );
    let key = crate::operations::journal::RequestKey::of(
        &control::ending_of(&release().idempotency, &left),
        REVOKE_RUN,
        &(),
    )
    .expect("a key")
    .expect("given");
    let in_flight = held
        .api
        .host
        .replay
        .begin(&operator.principal().expect("known"), &key.request_id)
        .expect("the first to ask");
    let refused = held
        .api
        .release_control(&operator, release())
        .await
        .expect_err("one did not end");
    assert_eq!(code(&refused), codes::host::REQUEST_IN_FLIGHT);
    assert_eq!(
        refused.message(),
        format!(
            "1 of 2 `control` memberships are not known to have ended: `{left}` of \
             `{DATA_PLANE}`, pending, a mutation with this idempotency key is in flight; retry \
             once it has answered. Ended: `{ended}`, orphaned"
        )
    );
    assert_eq!(status(&held.one, 0x71), Status::Pending);
    assert_eq!(status(&held.two, 0x72), Status::Orphaned);
    drop(in_flight);

    let released = held
        .api
        .release_control(&operator, release())
        .await
        .expect("the rest");
    assert_eq!(released.ended.len(), 1, "{released:?}");
    assert_eq!(released.ended[0].membership_id, left);
    assert_eq!(status(&held.one, 0x71), Status::Orphaned);
}

/// A coordinator that is down, and before it says so the membership `id` of `store` ends by
/// itself, as one another call, or its coordinator, ended.
struct EndsMeanwhile {
    store: Arc<crate::membership::Store>,
    id: u8,
    down: DownConnector,
}

impl EndsMeanwhile {
    fn end(&self) {
        // Once: the other memberships asked through this connector end as they are asked to.
        if self
            .store
            .membership(&[self.id; 16])
            .is_some_and(|held| !held.status.is_terminal())
        {
            self.store
                .orphan(
                    &Applying::for_tests(0xe0),
                    &[self.id; 16],
                    permguard_core::time::unix_now(),
                )
                .expect("orphaned");
        }
    }
}

impl Connector for EndsMeanwhile {
    fn prove(
        &self,
        target: crate::membership::member::Target,
    ) -> permguard_core::BoxFuture<
        '_,
        Result<crate::identity::prover::ProvedPeer, crate::refusal::Refusal>,
    > {
        self.end();
        self.down.prove(target)
    }

    fn open_task(
        &self,
        target: crate::membership::member::Target,
        open: crate::membership::member::TaskOpen,
    ) -> permguard_core::BoxFuture<
        '_,
        Result<crate::membership::member::TaskOpened, crate::refusal::Refusal>,
    > {
        self.end();
        self.down.open_task(target, open)
    }

    fn exchange(
        &self,
        target: crate::membership::member::Target,
        exchange: crate::membership::member::Exchange,
    ) -> permguard_core::BoxFuture<
        '_,
        Result<crate::membership::member::Exchanged, crate::refusal::Refusal>,
    > {
        self.end();
        self.down.exchange(target, exchange)
    }
}

/// The side `at` of `api` again, with `connector`, and following `control` when given.
fn with_connector(
    api: &mut MembershipsApi,
    at: usize,
    connector: Arc<dyn Connector>,
    control: Option<permguard_core::planes::settings::FollowedControl>,
) {
    change_side(api, at, |side| {
        side.connector = Some(connector);
        side.control = control.or_else(|| side.control.clone());
    });
}

/// A membership that ended by itself between a release reading it and ending it is over: what the
/// operator asked of it is so, the release is not refused for it, and a refusal for another names
/// it among those that ended.
#[tokio::test]
async fn a_membership_that_ended_by_itself_meanwhile_is_no_failure_of_a_release() {
    use crate::api::testing::bearer;
    use permguard_core::authz::{AuthorizationDetail, Resource};

    for other_in_flight in [false, true] {
        let mut held = two_followers(&format!("ended-meanwhile-{other_in_flight}"));
        let connector = Arc::new(EndsMeanwhile {
            store: Arc::clone(&held.one.store),
            id: 0x71,
            down: DownConnector::default(),
        });
        with_connector(&mut held.api, 1, connector, None);
        let operator = bearer(
            "ended-meanwhile-operator",
            vec![AuthorizationDetail {
                actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
                selector: Selector::under(Resource::host()),
            }],
        );
        let release = ReleaseControl {
            idempotency: permguard_core::idempotency::Idempotency::keyed(
                "ended-meanwhile".to_owned(),
            ),
            reason: "decommissioned".to_owned(),
        };
        let (by_itself, other) = (
            Uuid::from_bytes([0x71; 16]).to_string(),
            Uuid::from_bytes([0x72; 16]).to_string(),
        );
        let key = crate::operations::journal::RequestKey::of(
            &control::ending_of(&release.idempotency, &other),
            REVOKE_RUN,
            &(),
        )
        .expect("a key")
        .expect("given");
        let in_flight = other_in_flight.then(|| {
            held.api
                .host
                .replay
                .begin(&operator.principal().expect("known"), &key.request_id)
                .expect("the first to ask")
        });
        let answered = held.api.release_control(&operator, release).await;
        drop(in_flight);
        if other_in_flight {
            let refused = answered.expect_err("the other did not end");
            assert_eq!(code(&refused), codes::host::REQUEST_IN_FLIGHT);
            let said = refused.message();
            assert!(
                said.starts_with(&format!(
                    "1 of 2 `control` memberships are not known to have ended: `{other}` of "
                )) && said.ends_with(&format!("Ended: `{by_itself}`, orphaned")),
                "{said}"
            );
        } else {
            let released = answered.expect("nothing is left in force");
            let ended: Vec<&str> = released
                .ended
                .iter()
                .map(|one| one.membership_id.as_str())
                .collect();
            assert_eq!(ended, [other.as_str()], "what the release ended");
        }
    }
}

/// A replace that ends one membership of the coordinator left and not another is refused naming
/// both, as a release is, and joins nothing; asked again, it ends what is left.
#[tokio::test]
async fn a_replace_that_ended_one_membership_and_not_another_names_both() {
    use crate::api::testing::{DATA_PLANE, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let mut held = two_followers("half-replaced");
    let first = &held._coordinators[0];
    held.one
        .store
        .join(
            &Applying::for_tests(0x73),
            &crate::membership::tests::pending_of(
                0x73,
                first,
                &held.one,
                vec![crate::membership::tests::granting(
                    EVENTS_SHIP.task_type,
                    "plane/data/*",
                )],
            ),
            permguard_core::time::unix_now(),
        )
        .expect("joined");
    let second = permguard_core::planes::settings::FollowedControl {
        url: "https://coordinator:7443".to_owned(),
        identifier: held._coordinators[1].control_space().identifier().clone(),
    };
    let connector = Arc::new(DownConnector::default());
    with_connector(&mut held.api, 1, connector, Some(second));
    let operator = bearer(
        "half-replaced-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let replace = || ReplaceControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed("half-replace".to_owned()),
        reason: "moved".to_owned(),
        drain_timeout_seconds: Some(1),
        abandon_unshipped: false,
        space: Some(DATA_PLANE.to_owned()),
    };
    let (ended, left) = (
        Uuid::from_bytes([0x71; 16]).to_string(),
        Uuid::from_bytes([0x73; 16]).to_string(),
    );
    let key = crate::operations::journal::RequestKey::of(
        &control::ending_of(&replace().idempotency, &left),
        REVOKE_RUN,
        &(),
    )
    .expect("a key")
    .expect("given");
    let in_flight = held
        .api
        .host
        .replay
        .begin(&operator.principal().expect("known"), &key.request_id)
        .expect("the first to ask");
    let refused = held
        .api
        .replace_control(&operator, replace())
        .await
        .expect_err("one did not end");
    assert_eq!(code(&refused), codes::host::REQUEST_IN_FLIGHT);
    let said = refused.message();
    assert!(
        said.starts_with(&format!(
            "1 of 2 `control` memberships are not known to have ended: `{left}` of `{DATA_PLANE}`, \
             pending, "
        )) && said.ends_with(&format!("Ended: `{ended}`, orphaned")),
        "{said}"
    );
    drop(in_flight);

    // Asked again: what is left ends, and the join is the next step, refused by a coordinator down.
    let refused = held
        .api
        .replace_control(&operator, replace())
        .await
        .expect_err("the new coordinator is down");
    assert!(
        refused
            .message()
            .contains(&format!("memberships {left} were ended first")),
        "{}",
        refused.message()
    );
}

/// Two followers whose next end is applied and not recorded: the disk of the mutation journal is
/// full from its audit record of the intent on, for as long as what it answers second is held.
#[allow(clippy::type_complexity)]
fn with_an_end_unrecorded(
    tag: &str,
) -> (
    TwoFollowers,
    Arc<std::sync::Mutex<Option<permguard_core::fault::Injected>>>,
) {
    use permguard_core::fault::{Fault, inject};

    let trail = Arc::new(crate::api::testing::Recording::default());
    let held = two_followers_recorded(tag, Arc::clone(&trail));
    let journal = held
        .volume
        .host()
        .path()
        .join(crate::audit::DIRECTORY)
        .join(crate::operations::mutation::DIRECTORY);
    let full = Arc::new(std::sync::Mutex::new(None));
    let holder = Arc::clone(&full);
    *trail.on_intent.lock().expect("lock") = Some(Box::new(move || {
        *holder.lock().expect("lock") =
            Some(inject(&journal, Fault::DiskFull { remaining_bytes: 0 }));
    }));
    (held, full)
}

/// An end that was applied and could not be recorded is no end known: the release is refused,
/// naming it with the status it has now, terminal as it is, beside one the full disk kept from
/// ending at all.
#[tokio::test]
async fn a_release_whose_end_could_not_be_recorded_is_refused_naming_it() {
    use crate::api::testing::{DATA_PLANE, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let (held, full) = with_an_end_unrecorded("release-unrecorded");
    let operator = bearer(
        "release-unrecorded-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let refused = held
        .api
        .release_control(
            &operator,
            ReleaseControl {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "release-unrecorded".to_owned(),
                ),
                reason: "decommissioned".to_owned(),
            },
        )
        .await
        .expect_err("no end was recorded");
    drop(full.lock().expect("lock").take());
    assert_eq!(code(&refused), codes::host::MUTATION_UNRECORDED);
    let (unrecorded, untouched) = (
        Uuid::from_bytes([0x71; 16]).to_string(),
        Uuid::from_bytes([0x72; 16]).to_string(),
    );
    let said = refused.message();
    assert!(
        said.starts_with(&format!(
            "2 of 2 `control` memberships are not known to have ended: `{unrecorded}` of \
             `{DATA_PLANE}`, orphaned, "
        )) && said.contains(&format!("; `{untouched}` of `{SHOP}`, pending, "))
            && said.ends_with("Ended: none"),
        "{said}"
    );
}

/// A replace whose only end was applied and could not be recorded is refused naming it with its
/// status, and joins nothing: the new coordinator is not asked.
#[tokio::test]
async fn a_replace_whose_end_could_not_be_recorded_is_refused_and_joins_nothing() {
    use crate::api::testing::{DATA_PLANE, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let (mut held, full) = with_an_end_unrecorded("replace-unrecorded");
    let second = permguard_core::planes::settings::FollowedControl {
        url: "https://coordinator:7443".to_owned(),
        identifier: held._coordinators[1].control_space().identifier().clone(),
    };
    with_connector(
        &mut held.api,
        1,
        Arc::new(DownConnector::default()),
        Some(second),
    );
    let operator = bearer(
        "replace-unrecorded-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let refused = held
        .api
        .replace_control(
            &operator,
            ReplaceControl {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "replace-unrecorded".to_owned(),
                ),
                reason: "moved".to_owned(),
                drain_timeout_seconds: Some(1),
                abandon_unshipped: false,
                space: Some(DATA_PLANE.to_owned()),
            },
        )
        .await
        .expect_err("its end was not recorded");
    drop(full.lock().expect("lock").take());
    assert_eq!(code(&refused), codes::host::MUTATION_UNRECORDED);
    let said = refused.message();
    assert!(
        said.starts_with(&format!(
            "1 of 1 `control` memberships are not known to have ended: `{}` of `{DATA_PLANE}`, \
             orphaned, ",
            Uuid::from_bytes([0x71; 16])
        )) && said.ends_with("Ended: none"),
        "{said}"
    );
    assert_eq!(
        held.one.store.memberships().len(),
        1,
        "nothing was joined after it"
    );
}

/// A stream that cannot be read keeps a replace from leaving its coordinator, whatever it is asked
/// to abandon, as nobody knows what it would abandon; a release waits for no stream and ends the
/// membership, which is how the space leaves then.
#[tokio::test]
async fn a_stream_that_cannot_be_read_refuses_a_replace_and_not_a_release() {
    use crate::api::testing::{DATA_PLANE, bearer};
    use permguard_core::authz::{AuthorizationDetail, Resource};

    let mut held = two_followers("unread");
    let second = permguard_core::planes::settings::FollowedControl {
        url: "https://coordinator:7443".to_owned(),
        identifier: held._coordinators[1].control_space().identifier().clone(),
    };
    with_connector(
        &mut held.api,
        1,
        Arc::new(DownConnector::default()),
        Some(second),
    );
    change_side(&mut held.api, 1, |side| {
        side.shipping = Some(Arc::new(Refusing(
            std::sync::Mutex::default(),
            Vec::new(),
            Some("a file shorter than its header"),
        )))
    });
    let operator = bearer(
        "unread-operator",
        vec![AuthorizationDetail {
            actions: [operations::MEMBERSHIP_ADMIN.to_owned()].into(),
            selector: Selector::under(Resource::host()),
        }],
    );
    let status = |held: &TwoFollowers| held.one.store.membership(&[0x71; 16]).expect("held").status;
    for abandon_unshipped in [false, true] {
        let refused = held
            .api
            .replace_control(
                &operator,
                ReplaceControl {
                    idempotency: permguard_core::idempotency::Idempotency::keyed(format!(
                        "unread-{abandon_unshipped}"
                    )),
                    reason: "moved".to_owned(),
                    drain_timeout_seconds: Some(1),
                    abandon_unshipped,
                    space: Some(DATA_PLANE.to_owned()),
                },
            )
            .await
            .expect_err("what is unshipped is not known");
        assert_eq!(code(&refused), codes::common::UNAVAILABLE);
        assert_eq!(status(&held), Status::Pending, "nothing was ended");
    }
    held.api
        .release_control(
            &operator,
            ReleaseControl {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "unread-release".to_owned(),
                ),
                reason: "moved".to_owned(),
            },
        )
        .await
        .expect("a release waits for no stream");
    assert_eq!(status(&held), Status::Orphaned);
}
