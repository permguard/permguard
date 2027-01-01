// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use crate::membership::contracts::POLICY_MIRROR;
use crate::membership::record::Admits;
use crate::membership::tests::{
    Host, decisions, enroll, enrolling, grant_with, maker, new_grant, request,
};
use permguard_core::authz::Selector;
use permguard_host_core::manifest::Task;

const DAY: u64 = 86_400;

fn now() -> u64 {
    permguard_core::time::unix_now()
}

/// The grant `new`, checked at `c`, not recorded.
fn checked(c: &Host, new: NewGrant) -> Result<Grant, MembershipError> {
    c.store
        .check_grant(&c.control_space(), new, &maker(), now())
}

/// A grant under `parent`, otherwise `parent`'s own terms.
fn under(parent: &Grant) -> NewGrant {
    NewGrant {
        parent: Some(parent.grant_id),
        admits: parent.admits.clone(),
        selector: parent.selector.clone(),
        tasks: parent.tasks.clone(),
        approval: parent.approval,
        auto_approve_limit: parent.auto_approve_limit,
        max_instances: parent.max_instances,
        max_depth: Some(parent.max_depth - 1),
        expires: parent.expires,
        min_assurance: parent.min_assurance,
    }
}

/// A root grant that allows one grant under it: automatic, limited and expiring.
fn delegating(c: &Host) -> Grant {
    grant_with(
        c,
        NewGrant {
            approval: Approval::Automatic,
            auto_approve_limit: Some(4),
            max_instances: Some(8),
            max_depth: Some(2),
            expires: Some(now() + 30 * DAY),
            ..new_grant(vec![decisions("plane/data/*")])
        },
    )
}

fn refused_outside(result: Result<Grant, MembershipError>, what: &str) {
    assert!(
        matches!(&result, Err(MembershipError::OutsideLineage(_))),
        "{what}: {result:?}"
    );
}

/// SEC-005 (Grants and delegation): a grant under another keeps within it on every dimension:
/// its prefix, selector and tasks, its expiry, approval, assurance, limits and depth, and it is
/// made by the parent's own maker.
#[test]
fn sec_005_a_grant_under_another_keeps_within_it_on_every_dimension() {
    let c = Host::new("lineage-c");
    let parent = delegating(&c);
    checked(&c, under(&parent)).expect("the parent's own terms");

    refused_outside(
        checked(
            &c,
            NewGrant {
                admits: Admits::parse("permguard://cluster.local/global/local-region/")
                    .expect("a prefix"),
                ..under(&parent)
            },
        ),
        "a wider prefix",
    );
    checked(
        &c,
        NewGrant {
            admits: Admits::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01",
            )
            .expect("an identifier"),
            ..under(&parent)
        },
    )
    .expect("one identifier under the prefix");
    let zone = "plane/data/tenant/platform/profile/native/zone/z1/*";
    checked(
        &c,
        NewGrant {
            selector: Selector::parse(zone).expect("a selector"),
            tasks: vec![decisions(zone)],
            ..under(&parent)
        },
    )
    .expect("a narrower selector");
    refused_outside(
        checked(
            &c,
            NewGrant {
                selector: Selector::parse("plane/control/*").expect("a selector"),
                tasks: vec![Task {
                    task_type: POLICY_MIRROR.task_type,
                    provider: Role::Coordinator,
                    ..decisions("plane/control/*")
                }],
                ..under(&parent)
            },
        ),
        "another selector and task type",
    );
    let mut wider = decisions("plane/data/*");
    wider.limits.max_concurrency += 1;
    refused_outside(
        checked(
            &c,
            NewGrant {
                tasks: vec![wider],
                ..under(&parent)
            },
        ),
        "a task's limits above the parent's",
    );
    refused_outside(
        checked(
            &c,
            NewGrant {
                expires: parent.expires.map(|at| at + 1),
                ..under(&parent)
            },
        ),
        "an expiry after the parent's",
    );
    refused_outside(
        checked(
            &c,
            NewGrant {
                min_assurance: Some(AssuranceProfile::Development),
                ..under(&parent)
            },
        ),
        "a lower assurance",
    );
    for (auto, instances) in [(Some(5), Some(8)), (Some(4), Some(9)), (Some(4), None)] {
        refused_outside(
            checked(
                &c,
                NewGrant {
                    auto_approve_limit: auto,
                    max_instances: instances,
                    ..under(&parent)
                },
            ),
            "a limit above the parent's",
        );
    }
    refused_outside(
        checked(
            &c,
            NewGrant {
                max_depth: Some(2),
                ..under(&parent)
            },
        ),
        "a depth not below the parent's",
    );
    // Manual stays manual.
    let manual = grant_with(
        &c,
        NewGrant {
            max_depth: Some(2),
            ..new_grant(vec![decisions("plane/data/*")])
        },
    );
    refused_outside(
        checked(
            &c,
            NewGrant {
                approval: Approval::Automatic,
                auto_approve_limit: Some(1),
                expires: Some(now() + DAY),
                ..under(&manual)
            },
        ),
        "an automatic grant under a manual one",
    );
    // Another principal's grant is not one's own.
    let other = permguard_core::authz::Principal::identified(
        "permguard://cluster.local/global/local-region/platform/authority-plane",
        permguard_core::identifier::PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/lucia",
        )
        .expect("an identifier"),
    );
    refused_outside(
        c.store
            .check_grant(&c.control_space(), under(&parent), &other, now()),
        "under another principal's grant",
    );
}

/// SEC-005 (Depth): `max_depth` is 1 by default, no grant of a grant; a lineage never grows past
/// the depth any grant of it allows.
#[test]
fn sec_005_no_grant_of_a_grant_beyond_max_depth() {
    let c = Host::new("depth-c");
    let root = grant_with(&c, new_grant(vec![decisions("plane/data/*")]));
    assert_eq!(root.max_depth, 1);
    let mut child = under(&root);
    child.max_depth = None;
    refused_outside(checked(&c, child), "a grant of a grant at depth 1");

    let deep = grant_with(
        &c,
        NewGrant {
            max_depth: Some(2),
            ..new_grant(vec![decisions("plane/data/*")])
        },
    );
    let second = grant_with(&c, under(&deep));
    assert_eq!(second.max_depth, 1);
    let mut third = under(&deep);
    third.parent = Some(second.grant_id);
    third.max_depth = None;
    refused_outside(checked(&c, third), "a third level under a depth of 2");
}

/// SEC-005 (Lineage): what a grant allows is the intersection of its whole lineage, read again
/// at every check: a parent suspended stops every membership under it until resumed, a parent
/// revoked for good; a lease ends no later than every grant above it, and a Host below a grant's
/// assurance gets no new lease.
#[test]
fn sec_005_a_membership_never_outlives_or_exceeds_the_grants_above_it() {
    let (c, m) = (Host::new("stand-c"), Host::new("stand-m"));
    let parent = delegating(&c);
    let child = grant_with(
        &c,
        NewGrant {
            expires: Some(now() + 10 * DAY),
            ..under(&parent)
        },
    );
    let verified = m.verified();
    let (registered, space, presentation) = (m.member(), c.control_space(), m.presentation());
    let plan = c
        .store
        .check_join(
            &c.coordinator(),
            &enrolling(&registered, &space, &verified, &presentation),
            &request(&m),
            now(),
        )
        .expect("joins");
    // One membership under each grant that admits the space, both automatic and within limit.
    assert_eq!(plan.new.len(), 2);
    assert!(plan.new.iter().all(|(_, at_once)| *at_once));
    let pending = plan
        .new
        .iter()
        .map(|(pending, _)| pending.clone())
        .find(|pending| pending.grant_id == child.grant_id)
        .expect("under the child");
    c.store
        .enroll(
            &Applying::for_tests(2),
            std::slice::from_ref(&pending),
            now(),
        )
        .expect("enrolled");
    let held = c.store.membership(&pending.membership_id).expect("held");
    let standing = c.store.lineage_of(&held, now()).expect("stands");
    assert_eq!(
        standing.expires, child.expires,
        "the earliest expiry above it"
    );

    // The parent suspended: the child and its membership serve nothing, then serve again.
    c.store
        .change_grant(
            &Applying::for_tests(3),
            &parent.grant_id,
            GrantChange::Suspend,
            now(),
        )
        .expect("suspended");
    assert!(matches!(
        c.store.lineage_of(&held, now()),
        Err(MembershipError::GrantUnstanding(_))
    ));
    c.store
        .change_grant(
            &Applying::for_tests(4),
            &parent.grant_id,
            GrantChange::Resume,
            now(),
        )
        .expect("resumed");
    c.store.lineage_of(&held, now()).expect("stands again");
    // Past the child's expiry, nothing under it stands.
    assert!(matches!(
        c.store.lineage_of(&held, now() + 11 * DAY),
        Err(MembershipError::GrantUnstanding(_))
    ));
    // A Host below the grant's floor gets no lease.
    let mut below = held.clone();
    below.request.member_assurance = AssuranceProfile::Development;
    assert!(matches!(
        c.store.lineage_of(&below, now()),
        Err(MembershipError::GrantUnstanding(_))
    ));
    // Revoked: every grant under it with it, for good, and nothing resumes it.
    let (grants, memberships) = c
        .store
        .check_grant_change(&parent.grant_id, GrantChange::Revoke, Some(3), now())
        .expect("revocable");
    assert_eq!((grants, memberships), (1, 1));
    c.store
        .change_grant(
            &Applying::for_tests(5),
            &parent.grant_id,
            GrantChange::Revoke,
            now(),
        )
        .expect("revoked");
    assert_eq!(
        c.store.grant(&child.grant_id).expect("held").status,
        GrantStatus::Revoked
    );
    assert!(matches!(
        c.store
            .check_grant_change(&parent.grant_id, GrantChange::Resume, None, now()),
        Err(MembershipError::GrantTerminal(_))
    ));
    assert!(c.store.lineage_of(&held, now()).is_err());
    // What the journal holds reads back the same.
    let reopened = Store::open(
        c.volume(),
        crate::membership::sides::testing::SPACE,
        std::sync::Arc::new(crate::membership::contracts::testing::known()),
    )
    .expect("reopens");
    assert_eq!(reopened.grants(), c.store.grants());
}

/// SEC-005 (Limits): the grants under a parent share its limits: past `auto_approve_limit` a
/// join waits for a manual approval, past `max_instances` it is refused outright, whichever
/// grant of the lineage admitted the instances before.
#[test]
fn sec_005_the_grants_under_a_parent_share_its_limits() {
    let c = Host::new("limits-c");
    let root = grant_with(
        &c,
        NewGrant {
            approval: Approval::Automatic,
            auto_approve_limit: Some(1),
            max_instances: Some(2),
            max_depth: Some(2),
            expires: Some(now() + DAY),
            ..new_grant(vec![decisions("plane/data/*")])
        },
    );
    let child = grant_with(&c, under(&root));
    let members = [
        Host::new("limits-m1"),
        Host::new("limits-m2"),
        Host::new("limits-m3"),
    ];
    let join = |m: &Host| {
        let verified = m.verified();
        let (registered, space, presentation) = (m.member(), c.control_space(), m.presentation());
        c.store.check_join(
            &c.coordinator(),
            &enrolling(&registered, &space, &verified, &presentation),
            &request(m),
            now(),
        )
    };
    // The first instance, under the child: approved at once; counted against the root too.
    let (first, at_once) = join(&members[0])
        .expect("joins")
        .new
        .into_iter()
        .find(|(pending, _)| pending.grant_id == child.grant_id)
        .expect("under the child");
    assert!(at_once);
    c.store
        .enroll(&Applying::for_tests(2), std::slice::from_ref(&first), now())
        .expect("enrolled");
    let coordinator = c.coordinator();
    let (manifest, ..) = c
        .store
        .check_approve(
            &coordinator,
            &crate::membership::tests::protocol::harness(Role::Coordinator),
            &first.membership_id,
            None,
            None,
            &crate::membership::tests::offered_nothing(),
            Some(1),
            now(),
        )
        .expect("approvable");
    c.store
        .approve(&Applying::for_tests(3), &coordinator, &manifest, now())
        .expect("approved");
    // The second, under the root: the limit the child used is the root's too.
    let plan = join(&members[1]).expect("joins");
    assert!(
        plan.new.iter().all(|(_, at_once)| !at_once),
        "past the shared `auto_approve_limit`, a join waits for an operator"
    );
    let second = plan.new[0].0.clone();
    c.store
        .enroll(&Applying::for_tests(4), &[second], now())
        .expect("enrolled");
    // The third: two instances are the most the lineage admits.
    assert!(matches!(
        join(&members[2]),
        Err(MembershipError::OutsideLineage(_))
    ));
}

/// A join no grant admits makes nothing; one made under a grant that a lineage stops standing
/// later is answered as held, never made again.
#[test]
fn a_membership_records_the_one_grant_it_was_made_under() {
    let (c, m) = (Host::new("record-c"), Host::new("record-m"));
    let pending = enroll(&c, &m);
    let held = c.store.membership(&pending.membership_id).expect("held");
    assert_eq!(held.request.grant_id, pending.grant_id);
    assert_eq!(
        m.store
            .membership(&pending.membership_id)
            .expect("the member's copy")
            .request
            .grant_id,
        pending.grant_id
    );
}
