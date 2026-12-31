// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::testing::DECISIONS_SHIP_2;
use super::*;
use crate::membership::tests::granting;

/// A Plane of another repository: its own task, which makes no kind of membership.
static REPORT: Contract = Contract {
    task_type: TaskType::named("fixture.report"),
    version: 1,
    provider: Role::Member,
    kind: None,
    ring: crate::composition::HOST_OPERATIONS,
    messages: "this test",
};

/// WP-4.7, ISO-007: Permguard's own five tasks have one contract each at version 1, whose
/// provider is the membership model's and whose kind is `control`.
#[test]
fn every_task_of_permguard_has_one_contract_with_its_provider_and_kind() {
    let stated: Vec<(&str, u64, Role, Option<MembershipKind>)> = PERMGUARD
        .iter()
        .map(|contract| {
            (
                contract.task_type.as_str(),
                contract.version,
                contract.provider,
                contract.kind,
            )
        })
        .collect();
    let control = Some(MembershipKind::Control);
    assert_eq!(
        stated,
        [
            ("policy.mirror", 1, Role::Coordinator, control),
            ("decisions.ship", 1, Role::Member, control),
            ("events.ship", 1, Role::Member, control),
            ("events.import", 1, Role::Coordinator, control),
            ("zone.secrets", 1, Role::Coordinator, control),
        ]
    );
    for contract in PERMGUARD {
        for role in [Role::Coordinator, Role::Member] {
            assert_eq!(contract.role_of(contract.side_of(role)), role);
        }
        assert_eq!(contract.side_of(contract.provider), ContractRole::Provider);
        assert_eq!(
            Contracts::default().known(contract.task_type, 1),
            Some(contract)
        );
    }
    assert!(Contracts::default().taken().is_empty());
}

/// WP-4.7, WP-6.2c1 (owner decision of 2026-10-19): the Host takes both sides of `zone.secrets`
/// and consumes `events.import`; a Host no space of which derives zone keys provides none
/// (BUG-0096).
#[test]
fn the_host_takes_the_sides_it_serves_itself() {
    let side = |task_type, role| Capability {
        task_type,
        version: 1,
        role,
    };
    let consumed = [
        side(TaskType::EVENTS_IMPORT, ContractRole::Consumer),
        side(TaskType::ZONE_SECRETS, ContractRole::Consumer),
    ];
    let mut both = consumed.to_vec();
    both.push(side(TaskType::ZONE_SECRETS, ContractRole::Provider));
    both.sort();
    let host = Contracts::of_the_host();
    assert_eq!(host.taken(), both);
    assert_eq!(host.without_zone_keys().taken(), consumed);
    for contract in PERMGUARD {
        for role in [ContractRole::Provider, ContractRole::Consumer] {
            assert_eq!(
                of_the_host(contract.task_type, role),
                both.contains(&side(contract.task_type, role)),
                "{} {}",
                contract.task_type.as_str(),
                role.as_str()
            );
        }
    }
}

/// ISO-007: the contracts of a Host come from the Planes it runs. A task of a Plane of another
/// repository is unknown until its declaration brings the contract, and then is taken on the side
/// it declared alone.
#[test]
fn a_plane_brings_the_contract_of_its_own_task() {
    let report = granting(REPORT.task_type, "plane/fixture");
    let own = granting(TaskType::DECISIONS_SHIP, "plane/data/*");
    let tasks = [own, report.clone()];
    let host = Contracts::of_the_host();
    assert_eq!(
        host.followed(&report).expect_err("no Plane brings it"),
        unserved(REPORT.task_type, 1)
    );
    assert_eq!(host.followed(&tasks[0]), Ok(&DECISIONS_SHIP));
    assert!(!host.acts(&report, Role::Coordinator));

    let served = host
        .with_declared(
            &crate::composition::Declaration::new("fixture").task(&REPORT, ContractRole::Consumer),
        )
        .expect("a contract of its own");
    assert_eq!(served.followed(&report), Ok(&REPORT));
    assert!(served.acts(&report, Role::Coordinator));
    assert!(!served.acts(&report, Role::Member));
    // It makes no kind: alone the membership has none, beside a task of `control` it is one.
    assert_eq!(served.kind_of(std::slice::from_ref(&report)), None);
    assert_eq!(served.kind_of(&tasks), Some(MembershipKind::Control));

    // A record that swaps its roles is not the task the contract states.
    let swapped = Task {
        provider: Role::Coordinator,
        ..report
    };
    assert!(!served.acts(&swapped, Role::Member));
    assert_eq!(
        served.followed(&swapped).expect_err("the other role"),
        "this Host does not serve `fixture.report` version 1 provided by the coordinator: the \
         task's contract has the member provide it"
    );
}

/// A side is taken at its exact version, while the kind and the provider hold at every one.
#[test]
fn a_side_is_taken_at_its_version_and_a_task_is_known_at_any() {
    let contracts = testing::acting([(TaskType::DECISIONS_SHIP, Role::Coordinator)]);
    let second = Task {
        version: 2,
        ..granting(TaskType::DECISIONS_SHIP, "plane/data/*")
    };
    assert!(!contracts.acts(&second, Role::Coordinator));
    assert_eq!(contracts.followed(&second), Ok(&DECISIONS_SHIP));
    assert_eq!(
        contracts.kind_of(std::slice::from_ref(&second)),
        Some(MembershipKind::Control)
    );
    let both = contracts
        .with(&DECISIONS_SHIP_2, ContractRole::Consumer)
        .expect("the versions agree");
    assert!(both.acts(&second, Role::Coordinator));
    assert_eq!(
        both.known(TaskType::DECISIONS_SHIP, 2),
        Some(&DECISIONS_SHIP_2)
    );
}

/// Two contracts of one task agree on who provides it and on its kind, and state a version once.
#[test]
fn two_contracts_that_state_a_task_differently_are_refused() {
    static OTHER_PROVIDER: Contract = Contract {
        version: 2,
        provider: Role::Coordinator,
        ..DECISIONS_SHIP
    };
    static OTHER_KIND: Contract = Contract {
        version: 2,
        kind: None,
        ..DECISIONS_SHIP
    };
    static OTHER_MESSAGES: Contract = Contract {
        messages: "elsewhere",
        ..DECISIONS_SHIP
    };
    for other in [&OTHER_PROVIDER, &OTHER_KIND, &OTHER_MESSAGES] {
        let refused = Contracts::default()
            .with(other, ContractRole::Consumer)
            .expect_err("states the task otherwise");
        assert_eq!(
            refused.to_string(),
            format!(
                "two contracts state `decisions.ship` differently at version {}",
                other.version
            )
        );
    }
    // The other side of the same contract is no second statement.
    let both = Contracts::default()
        .with(&DECISIONS_SHIP, ContractRole::Consumer)
        .and_then(|held| held.with(&DECISIONS_SHIP, ContractRole::Provider))
        .expect("one contract");
    assert_eq!(both.taken().len(), 2);
}
