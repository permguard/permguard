// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use crate::tasks::contracts::Capability;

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
        assert_eq!(contracts().known(contract.task_type, 1), Some(contract));
    }
    assert!(Contracts::knowing(PERMGUARD).taken().is_empty());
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
        side(EVENTS_IMPORT.task_type, ContractRole::Consumer),
        side(ZONE_SECRETS.task_type, ContractRole::Consumer),
    ];
    let mut both = consumed.to_vec();
    both.push(side(ZONE_SECRETS.task_type, ContractRole::Provider));
    both.sort();
    let host = contracts();
    assert_eq!(host.taken(), both);
    assert_eq!(
        host.clone()
            .without(&ZONE_SECRETS, ContractRole::Provider)
            .taken(),
        consumed
    );
    for contract in PERMGUARD {
        for role in [ContractRole::Provider, ContractRole::Consumer] {
            assert_eq!(
                host.takes(contract.task_type, role),
                both.contains(&side(contract.task_type, role)),
                "{} {}",
                contract.task_type.as_str(),
                role.as_str()
            );
        }
    }
}

/// BUG-0441: the floor of a ship task, as the contract and the refusal state it, is the
/// largest ring statement, the batch's envelope, signature and framing, and one record at
/// the stream's 256 KiB bound, base64url and quoted; it fits in one peer frame.
#[test]
fn a_ship_tasks_floor_is_the_one_the_contract_states() {
    let floor = smallest_body(DECISIONS_SHIP.task_type).expect("a floor");
    assert_eq!(smallest_body(EVENTS_SHIP.task_type), Some(floor));
    assert_eq!(floor, ship_floor(DATA_ATTEST.as_str(), 256 * 1024));
    assert_eq!(floor, 374_643, "the documented floor");
    assert!(floor <= crate::tasks::MAX_BODY_BYTES as u64);
    for other in [&POLICY_MIRROR, &EVENTS_IMPORT, &ZONE_SECRETS] {
        assert_eq!(smallest_body(other.task_type), None, "it ships no stream");
    }
}
