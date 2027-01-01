// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The contract of a task is stated by each capability that serves it and by the memberships that
//! read it in a grant, and every statement is the same (ISO-007). The Host refuses at registration
//! a Plane whose statement differs; here a difference fails the build. It lives beside the one
//! composition that links them all.

use permguard_host::membership::contracts;
use permguard_host::tasks::contracts::Contract;

/// Who states a contract beside the memberships; nobody states `zone.secrets`, which the Host's
/// memberships serve on both sides.
fn statements(task: &str) -> Vec<(&'static str, &'static Contract)> {
    match task {
        "policy.mirror" => vec![
            (
                "permguard-control-plane",
                &permguard_control_plane::handles::POLICY_MIRROR,
            ),
            ("permguard-sync", &permguard_sync::POLICY_MIRROR),
        ],
        "decisions.ship" => vec![(
            "permguard-decisions",
            &permguard_decisions::stream::DECISIONS_SHIP,
        )],
        "events.ship" => vec![("permguard-events", &permguard_events::stream::EVENTS_SHIP)],
        "events.import" => vec![("permguard-events", &permguard_events::stream::EVENTS_IMPORT)],
        "zone.secrets" => Vec::new(),
        other => panic!("say who states the contract of `{other}`"),
    }
}

#[test]
fn every_statement_of_a_tasks_contract_is_the_memberships_own() {
    for held in contracts::PERMGUARD {
        for (stated_by, contract) in statements(held.task_type.as_str()) {
            assert_eq!(
                contract,
                held,
                "{stated_by} states `{}` otherwise than the memberships that grant it",
                held.task_type.as_str()
            );
        }
    }
}
