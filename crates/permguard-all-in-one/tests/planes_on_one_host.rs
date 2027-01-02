// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control and the Data Plane registered on one Host, as the all-in-one registers them (WP-2.1,
//! P1): neither collides with the other, and each gets the handles it declared and none of the
//! other's.

#![allow(clippy::expect_used)]

use permguard_host::membership::contracts::{EVENTS_IMPORT, POLICY_MIRROR};
use std::sync::Arc;

use permguard_host::composition::{
    CompositionError, DATA_ATTEST, DecisionBatchV1, Declaration, HOST_OPERATIONS, HeadStatementV1,
    Host,
};

#[path = "../../permguard-control-plane-server/tests/support/host.rs"]
mod support;

use support::{Ring, config, host};

#[test]
fn both_planes_register_on_one_host_without_colliding() {
    let host = host();
    let config = config();
    host.register(permguard_control_plane_server::module().declaration(&config))
        .expect("the control plane registers");
    host.register(permguard_data_plane::plane::declaration(&config))
        .expect("the data plane registers beside it");
}

/// D-044: the two Planes whose spaces hold memberships and streams bring what serves them, and the
/// other four, which follow no Control Plane, admit no member and write no stream, bring nothing.
#[test]
fn only_the_planes_that_hold_memberships_and_streams_bring_them() {
    let brought = [
        permguard_platform_plane_server::module(),
        permguard_authority_plane_server::module(),
        permguard_audit_plane_server::module(),
        permguard_control_plane_server::module(),
        permguard_data_plane_server::module(),
        permguard_inventory_plane_server::module(),
    ]
    .map(|plane| {
        let parts: Vec<_> = plane
            .host_surfaces()
            .iter()
            .map(|surface| surface.part())
            .collect();
        let reads = parts
            .iter()
            .any(|part| Arc::ptr_eq(part, &permguard_stream_server::surface().part()));
        let memberships = parts
            .iter()
            .any(|part| Arc::ptr_eq(part, &permguard_membership::part()));
        (plane.id(), parts.len(), reads, memberships)
    });

    assert_eq!(
        brought,
        [
            ("platform", 0, false, false),
            ("authority", 0, false, false),
            ("audit", 0, false, false),
            ("control", 2, true, true),
            ("data", 2, true, true),
            ("inventory", 0, false, false),
        ]
    );
}

#[test]
fn the_control_plane_gets_what_it_declared_and_nothing_else() {
    let registration = host()
        .register(permguard_control_plane_server::module().declaration(&config()))
        .expect("registers");

    let signer = registration
        .signer::<HeadStatementV1>()
        .expect("declared")
        .expect("the ring is composed");
    assert_eq!(signer.active_key_id().expect("a key").as_str(), "control");
    registration
        .public_keys(DATA_ATTEST)
        .expect("declared")
        .expect("composed");

    for refused in [
        registration.signer::<DecisionBatchV1>().map(|_| ()),
        registration.public_keys(HOST_OPERATIONS).map(|_| ()),
        registration
            .audit::<permguard_data_plane::handles::DataPlaneAudit>()
            .map(|_| ()),
    ] {
        assert!(
            matches!(refused, Err(CompositionError::Undeclared { .. })),
            "{refused:?}"
        );
    }
}

/// The membership store's answer a test fixes, as the Operations API would give it.
struct Members;

impl permguard_host::tasks::serving::ServingMembers for Members {
    fn serving_members(
        &self,
        _: &permguard_core::authz::Resource,
    ) -> Vec<permguard_host_core::operations::membership::ServingMemberView> {
        Vec::new()
    }

    fn import_origins(
        &self,
        _: &permguard_core::authz::Resource,
    ) -> Result<permguard_host::tasks::import::OriginSet, String> {
        Ok(permguard_host::tasks::import::OriginSet {
            revision: [3; 32],
            origins: Vec::new(),
            spaces: Vec::new(),
        })
    }
}

/// WP-6.2c1: the control plane provides `events.import`, so it signs its checkpoints and reads the
/// required origins; the data plane does neither, and no plane may claim the side the member's Host
/// serves.
#[test]
fn the_import_provider_reads_the_origins_and_signs_checkpoints_and_nothing_else_does() {
    use permguard_host::composition::ImportCheckpointV1;

    let host = Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .ring(
            permguard_host::composition::CONTROL_ATTEST,
            Arc::new(Ring("control")),
        )
        .ring(DATA_ATTEST, Arc::new(Ring("data")))
        .memberships(Arc::new(Members))
        .build();
    let config = config();
    let control = host
        .register(permguard_control_plane_server::module().declaration(&config))
        .expect("the control plane registers");
    let ledger = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    control
        .signer::<ImportCheckpointV1>()
        .expect("declared")
        .expect("the ring is composed");
    assert_eq!(
        control
            .import_origins(EVENTS_IMPORT.task_type, &ledger)
            .expect("the provider of events.import")
            .expect("read")
            .revision,
        [3; 32]
    );
    let data = host
        .register(permguard_data_plane::plane::declaration(&config))
        .expect("the data plane registers");
    assert!(
        data.import_origins(EVENTS_IMPORT.task_type, &ledger)
            .is_none(),
        "not its task"
    );
    assert!(
        data.serving_members(POLICY_MIRROR.task_type, &ledger)
            .is_empty()
    );
    assert!(matches!(
        data.signer::<ImportCheckpointV1>(),
        Err(CompositionError::Undeclared { .. })
    ));
    let claiming = host
        .register(Declaration::new("rival").task(
            &permguard_host::membership::contracts::EVENTS_IMPORT,
            permguard_host::tasks::contracts::ContractRole::Consumer,
        ))
        .expect_err("the member's Host consumes events.import");
    assert!(
        matches!(&claiming, CompositionError::Collision { first, .. } if first == "host"),
        "{claiming}"
    );
}
