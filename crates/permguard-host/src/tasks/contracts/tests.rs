// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_core::authz::Selector;
use permguard_host_core::manifest::Limits;

use super::*;

/// A task every Host of these tests knows, as the memberships state theirs.
static SHIP: Contract = Contract {
    task_type: TaskType::named("known.ship"),
    version: 1,
    provider: Role::Member,
    kind: Some(MembershipKind::PERMGUARD),
    messages: "this test",
};
static SHIP_2: Contract = Contract { version: 2, ..SHIP };

/// A task of `task_type` as its contract's provider offers it over `selector`.
fn granting(task_type: TaskType, selector: &str) -> Task {
    Task {
        task_id: "task".to_owned(),
        task_type,
        provider: Role::Member,
        selector: Selector::parse(selector).expect("a selector"),
        resource_types: Vec::new(),
        required: true,
        limits: Limits {
            max_body_bytes: 1024,
            max_concurrency: 1,
            max_rate_per_minute: 60,
            max_batch_records: 100,
            retention_seconds: 60,
        },
        assurance_requirements: Vec::new(),
        version: 1,
    }
}

/// A Plane of another repository: its own task, which makes no kind of membership.
static REPORT: Contract = Contract {
    task_type: TaskType::named("fixture.report"),
    version: 1,
    provider: Role::Member,
    kind: None,
    messages: "this test",
};

/// ISO-007: the contracts of a Host come from the Planes it runs. A task of a Plane of another
/// repository is unknown until its declaration brings the contract, and then is taken on the side
/// it declared alone.
#[test]
fn a_plane_brings_the_contract_of_its_own_task() {
    let report = granting(REPORT.task_type, "plane/fixture");
    let own = granting(SHIP.task_type, "plane/data/*");
    let tasks = [own, report.clone()];
    let host = Contracts::knowing([&SHIP]);
    assert_eq!(
        host.followed(&report).expect_err("no Plane brings it"),
        unserved(REPORT.task_type, 1)
    );
    assert_eq!(host.followed(&tasks[0]), Ok(&SHIP));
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
    let contracts = Contracts::knowing([&SHIP]).taking([(&SHIP, ContractRole::Consumer)]);
    let second = Task {
        version: 2,
        ..granting(SHIP.task_type, "plane/data/*")
    };
    assert!(!contracts.acts(&second, Role::Coordinator));
    assert_eq!(contracts.followed(&second), Ok(&SHIP));
    assert_eq!(
        contracts.kind_of(std::slice::from_ref(&second)),
        Some(MembershipKind::Control)
    );
    let both = contracts
        .with(&SHIP_2, ContractRole::Consumer)
        .expect("the versions agree");
    assert!(both.acts(&second, Role::Coordinator));
    assert_eq!(both.known(SHIP.task_type, 2), Some(&SHIP_2));
}

/// Two contracts of one task agree on who provides it and on its kind, and state a version once.
#[test]
fn two_contracts_that_state_a_task_differently_are_refused() {
    static OTHER_PROVIDER: Contract = Contract {
        version: 2,
        provider: Role::Coordinator,
        ..SHIP
    };
    static OTHER_KIND: Contract = Contract {
        version: 2,
        kind: None,
        ..SHIP
    };
    static OTHER_MESSAGES: Contract = Contract {
        messages: "elsewhere",
        ..SHIP
    };
    for other in [&OTHER_PROVIDER, &OTHER_KIND, &OTHER_MESSAGES] {
        let refused = Contracts::knowing([&SHIP])
            .with(other, ContractRole::Consumer)
            .expect_err("states the task otherwise");
        assert_eq!(
            refused.to_string(),
            format!(
                "two contracts state `known.ship` differently at version {}",
                other.version
            )
        );
    }
    // The other side of the same contract is no second statement.
    let both = Contracts::knowing([&SHIP])
        .with(&SHIP, ContractRole::Consumer)
        .and_then(|held| held.with(&SHIP, ContractRole::Provider))
        .expect("one contract");
    assert_eq!(both.taken().len(), 2);
}

/// A Host given no contract knows no task; one given a contract knows it at any version, takes the
/// sides it was given alone, and gives one up when nothing can serve it.
#[test]
fn a_host_knows_the_contracts_it_is_given_and_no_other() {
    assert!(!Contracts::default().states(SHIP.task_type));
    let held = Contracts::knowing([&SHIP, &SHIP_2]).taking([(&SHIP, ContractRole::Consumer)]);
    assert!(held.states(SHIP.task_type));
    assert!(!held.states(REPORT.task_type));
    assert!(held.takes(SHIP.task_type, ContractRole::Consumer));
    assert!(!held.takes(SHIP.task_type, ContractRole::Provider));
    let gone = held.without(&SHIP, ContractRole::Consumer);
    assert!(gone.taken().is_empty());
    assert!(gone.states(SHIP.task_type), "the task is known still");
}

/// What a part of the Host brings is joined with what the Planes declare: every contract of the two
/// is known and every side taken; two that state one task differently are refused.
#[test]
fn the_contracts_of_two_sources_are_one_set() {
    let planes = Contracts::knowing([&SHIP]).taking([(&SHIP, ContractRole::Consumer)]);
    let part = Contracts::knowing([&SHIP_2, &REPORT]).taking([(&SHIP_2, ContractRole::Provider)]);
    let both = planes.clone().and(part).expect("they agree");
    assert!(both.states(REPORT.task_type));
    assert!(both.takes(SHIP.task_type, ContractRole::Consumer));
    assert!(both.takes(SHIP_2.task_type, ContractRole::Provider));
    assert!(!both.takes(REPORT.task_type, ContractRole::Provider));
    assert_eq!(both.taken().len(), 2);

    static ELSEWHERE: Contract = Contract {
        messages: "elsewhere",
        ..SHIP
    };
    let refused = planes
        .and(Contracts::knowing([&ELSEWHERE]))
        .expect_err("the two state the task otherwise");
    assert_eq!(
        refused.to_string(),
        "two contracts state `known.ship` differently at version 1"
    );
}
