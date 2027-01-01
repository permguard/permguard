// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The audit actions of the memberships and of their sessions, which every engine that may record
//! one is opened with beside the Host's own ([`registry`]): a server's, and an offline command's,
//! whose mutation engine ends what a stopped server left open.

use std::sync::Arc;

use crate::audit::{ActionSchema, Class, FactType, HOST, SPACE, mutation, mutation_with_reason};

/// Every action the memberships record, with its class.
pub const ACTIONS: &[ActionSchema] = &[
    // The memberships (WP-4.1): every change of a grant or a membership a mutation, on either
    // side; no token, proof or key is ever a fact.
    mutation("host.membership.granted", HOST),
    mutation("host.membership.grant_suspended", HOST),
    mutation("host.membership.grant_resumed", HOST),
    mutation("host.membership.grant_revoked", HOST),
    mutation("host.membership.enrolled", HOST),
    mutation("host.membership.approved", HOST),
    mutation_with_reason("host.membership.rejected", HOST),
    mutation_with_reason("host.membership.suspended", HOST),
    // Dormancy (WP-4.6): a membership silent past its `dormant_after`, suspended by the system.
    mutation("host.membership.dormant", HOST),
    // A Host the Authority Plane revoked, recorded by its coordinator (Revocation, Host
    // compromised).
    mutation("host.membership.host_revoked", HOST),
    mutation_with_reason("host.membership.resumed", HOST),
    mutation_with_reason("host.membership.fenced", HOST),
    // A member renamed or regrouped (iteration 02, WP-10.3).
    mutation("host.membership.member_record", HOST),
    mutation_with_reason("host.membership.revoke_planned", HOST),
    mutation_with_reason("host.membership.revoked", HOST),
    mutation("host.membership.joined", HOST),
    mutation("host.membership.synced", HOST),
    // A restored coordinator's re-anchoring manifest adopted (BUG-0199).
    mutation("host.membership.reanchored", HOST),
    // An operator's acceptance of a gap in imported history (BUG-0128).
    mutation_with_reason("host.imports.gap_accepted", HOST),
    mutation("host.membership.verified", HOST),
    mutation("host.membership.orphaned", HOST),
    // Every operation of a coordinating side, its journal entries whole, with the space's
    // `security_seq`, in that space's own trail, never the Host's, so `restore reconcile` replays
    // it with the space's other records (`req1-iam-community.md` Restore and clone; Audit Plane,
    // "kept apart from each space's trail").
    ActionSchema {
        action: super::security::AUDIT_RECORDED,
        class: Class::Security,
        root: SPACE,
        facts: &[
            ("change", FactType::Text(16)),
            ("after", FactType::Text(48 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    // Task sessions (WP-4.3): every lease issued, every epoch refused, every clone alarm, each
    // a security record of the coordinator; a hold for review a mutation.
    ActionSchema {
        action: "host.membership.lease_issued",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("epoch", FactType::Uint),
            ("resource", FactType::Text(512)),
            ("member_boot_id", FactType::Text(32)),
            ("coordinator_boot_id", FactType::Text(32)),
            ("expires_at", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.membership.epoch_stale",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("presented", FactType::Uint),
            ("current", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.membership.epoch_unknown",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("presented", FactType::Uint),
            ("current", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.membership.clone_alarm",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("open_boot_id", FactType::Text(32)),
            ("new_boot_id", FactType::Text(32)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    mutation("host.membership.held", HOST),
    // Assurance appraisal (WP-4.2): an appraisal a mutation; each operator approval it takes a
    // record of its own inside that operation, with its principal, scope, reason and expiry; no
    // evidence is ever a fact.
    mutation("host.membership.appraised", HOST),
    ActionSchema {
        action: "host.membership.assurance_revoked",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("controls", FactType::Text(1200)),
            ("reason", FactType::Text(512)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    ActionSchema {
        action: "host.membership.assurance_approved",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("control", FactType::Text(64)),
            ("tasks", FactType::Text(4200)),
            ("reason", FactType::Text(512)),
            ("expires_at", FactType::Uint),
            ("record", FactType::Text(80)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    // Peer Host sessions (WP-2.3): each one established or refused.
    ActionSchema {
        action: "host.session.established",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("role", FactType::Text(16)),
            ("epoch", FactType::Uint),
            ("operation", FactType::Text(16)),
            ("declared_assurance", FactType::Text(16)),
            // The member's registration the session resolved (Key registration): its Host and
            // its space.
            ("host_id", FactType::Text(36)),
            ("plane_id", FactType::Text(36)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.session.refused",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("role", FactType::Text(16)),
            ("code", FactType::Text(64)),
            ("reason", FactType::Text(512)),
            ("epoch", FactType::Uint),
            ("operation", FactType::Text(16)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
];

/// The Host's registry with the memberships' actions.
pub fn registry() -> Arc<[ActionSchema]> {
    crate::audit::registry_with(ACTIONS.iter().copied())
}

#[cfg(test)]
mod tests;
