// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_core::catalog::{ReplayedZone, Selector, TenantTombstone, Tombstone};
use permguard_core::fence::{Barrier, FenceState};
use permguard_core::identifier::Tenant;
use permguard_core::security::{Gap, MutationRegistry};
use permguard_std::catalog::FileCatalog;

use super::{Fence, Mutation, State, apply, register};
use crate::fences::{Exclusion, FileFences, Participant};

fn tenant() -> Tenant {
    Tenant::parse("0198f2aa-0000-7000-8000-0000000000aa").expect("a tenant")
}

fn state(tag: &str) -> State {
    let root = std::env::temp_dir().join(format!(
        "permguard-control-replay-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    State {
        catalog: Arc::new(FileCatalog::new(root.join("data"))),
        fences: Arc::new(FileFences::new(root.join("data").join("fences"))),
    }
}

fn replica(plane: u8, acknowledged: u64) -> Participant {
    Participant {
        data_plane: "permguard://cluster.local/global/default/data-plane/dp".to_owned(),
        host_id: "01a26437-4af8-7cdf-a862-9ef8d58f9abf".to_owned(),
        plane_id: format!("0198f2aa-0000-7000-8000-0000000000{plane:02x}"),
        acknowledged,
        cleaned: false,
        exclusion: None,
        overdue: 0,
    }
}

fn decoded(action: &str, change: &str, after: &str) -> Result<Mutation, Gap> {
    let mut registry = MutationRegistry::default();
    register(&mut registry).expect("registered");
    let facts = serde_json::json!({ "change": change, "after": after }).to_string();
    registry.decode(action, 1, facts.as_bytes())
}

/// Restore and clone: "A zone's creation replays as an empty zone, and its deletion as a deletion,
/// its ledgers with it". A zone the snapshot held with a ledger, deleted after it, is deleted with
/// its ledger, each leaving its tombstone, and a replay run again writes nothing new.
#[test]
fn sec_027_a_zone_deleted_after_the_snapshot_replays_as_a_deletion_its_ledgers_with_it() {
    let state = state("deleted");
    let zone = state
        .catalog
        .create_zone("payroll", tenant())
        .expect("held by the snapshot");
    let ledger = state
        .catalog
        .create_ledger(tenant(), &Selector::Id(zone.id.clone()), "main")
        .expect("held by the snapshot");
    let deleted = Mutation::Zone(ReplayedZone::Deleted(Tombstone {
        id: zone.id.clone(),
        zone_id: None,
        name: zone.name.clone(),
        deleted_at: zone.created_at + 10,
        revision: zone.revision,
        operation: None,
        tenant: tenant(),
    }));
    for _ in 0..2 {
        apply(&state, &deleted, "reconcile").expect("replayed");
        assert!(
            state
                .catalog
                .get_zone(tenant(), &Selector::Id(zone.id.clone()))
                .is_err()
        );
        let buried = state
            .catalog
            .ledger_tombstone(tenant(), &zone.id, &ledger.id)
            .expect("read")
            .expect("the ledger went with its zone");
        assert_eq!(buried.deleted_at, zone.created_at + 10);
        assert!(
            state
                .catalog
                .zone_tombstone(tenant(), &zone.id)
                .expect("read")
                .is_some()
        );
    }
    // A zone created after the snapshot comes back empty, under its own id; one whose name another
    // zone holds is refused, never merged into it.
    let created = permguard_core::catalog::Zone {
        id: "0198f2aa-0000-7000-8000-0000000000c1".to_owned(),
        name: "billing".to_owned(),
        tenant: tenant(),
        created_at: 5,
        updated_at: 5,
        revision: 1,
        operation: None,
    };
    apply(
        &state,
        &Mutation::Zone(ReplayedZone::Created(created.clone())),
        "reconcile",
    )
    .expect("an empty zone");
    let held = state
        .catalog
        .get_zone(tenant(), &Selector::Name("billing".to_owned()))
        .expect("held");
    assert_eq!(
        (held.id.as_str(), held.created_at),
        (created.id.as_str(), 5)
    );
    assert!(
        state
            .catalog
            .list_ledgers(tenant(), &Selector::Id(created.id.clone()))
            .expect("listed")
            .is_empty()
    );
    let clash = permguard_core::catalog::Zone {
        id: "0198f2aa-0000-7000-8000-0000000000c2".to_owned(),
        ..created
    };
    assert!(
        apply(
            &state,
            &Mutation::Zone(ReplayedZone::Created(clash)),
            "reconcile"
        )
        .is_err()
    );
}

/// SEC-039 (the restore part): a fence replayed from its record rises to the record's generation
/// and keeps every participant the restored state held or the record names, each with the most it
/// acknowledged, its cleanup and its exclusion: no participant is dropped. A tenant's tombstone
/// replays as the tombstone, so the tenant never comes back by a new zone.
#[test]
fn sec_039_a_replayed_fence_drops_no_participant_and_a_replayed_tombstone_refuses_the_tenant() {
    let state = state("fence");
    state
        .fences
        .update(tenant(), &mut |record| {
            record.state = FenceState::Suspended;
            record.generation = 1;
            record.participants = vec![replica(1, 1), replica(2, 1)];
            Ok(true)
        })
        .expect("held by the snapshot");
    let mut excluded = replica(2, 1);
    excluded.exclusion = Some(Exclusion {
        barrier: Barrier::Stopped,
        stated_by: "mario".to_owned(),
        at: 9,
        approval: None,
    });
    let fence = Fence {
        tenant: tenant(),
        state: FenceState::Deleting,
        generation: 3,
        changed_at: 8,
        participants: vec![excluded, replica(3, 3)],
    };
    let mutation = decoded(
        super::FENCES,
        "excluded",
        &serde_json::to_string(&fence).expect("encoded"),
    )
    .expect("decoded");
    for _ in 0..2 {
        apply(&state, &mutation, "reconcile").expect("replayed");
        let held = state.fences.get(tenant()).expect("read").expect("held");
        assert_eq!((held.state, held.generation), (FenceState::Deleting, 3));
        let planes: Vec<(&str, u64, bool)> = held
            .participants
            .iter()
            .map(|participant| {
                (
                    participant.plane_id.as_str(),
                    participant.acknowledged,
                    participant.exclusion.is_some(),
                )
            })
            .collect();
        assert_eq!(
            planes,
            [
                ("0198f2aa-0000-7000-8000-000000000001", 1, false),
                ("0198f2aa-0000-7000-8000-000000000002", 1, true),
                ("0198f2aa-0000-7000-8000-000000000003", 3, false),
            ]
        );
    }
    // A record of an older generation never lowers it.
    let older = Fence {
        generation: 2,
        state: FenceState::Open,
        ..fence
    };
    apply(&state, &Mutation::Fence(older), "reconcile").expect("replayed");
    assert_eq!(
        state
            .fences
            .get(tenant())
            .expect("read")
            .expect("held")
            .generation,
        3
    );

    let tombstone = TenantTombstone {
        tenant: tenant(),
        deleted_at: 10,
        generation: 3,
        participants: "[]".to_owned(),
        operation: None,
    };
    let mutation = decoded(
        super::TENANTS,
        "deleted",
        &serde_json::to_string(&tombstone).expect("encoded"),
    )
    .expect("decoded");
    apply(&state, &mutation, "reconcile").expect("replayed");
    assert!(matches!(
        state.catalog.create_zone("payroll", tenant()),
        Err(permguard_core::catalog::CatalogError::TenantDeleted { .. })
    ));
}

/// A record a Control Plane never writes is a gap, never replayed: a fixed tenant's tombstone, a
/// zone of `administration`, a change of another kind, a fence with a field it never carries.
#[test]
fn sec_027_a_record_the_control_plane_never_writes_is_a_gap() {
    let fixed = TenantTombstone {
        tenant: Tenant::Application,
        deleted_at: 1,
        generation: 1,
        participants: "[]".to_owned(),
        operation: None,
    };
    assert!(matches!(
        decoded(
            super::TENANTS,
            "deleted",
            &serde_json::to_string(&fixed).expect("encoded")
        ),
        Err(Gap::Undecodable { .. })
    ));
    let platform = permguard_core::catalog::Zone {
        id: "0198f2aa-0000-7000-8000-0000000000c1".to_owned(),
        name: "platform".to_owned(),
        tenant: Tenant::Administration,
        created_at: 1,
        updated_at: 1,
        revision: 1,
        operation: None,
    };
    let text = serde_json::to_string(&platform).expect("encoded");
    assert!(decoded(super::ZONES, "created", &text).is_err());
    assert!(decoded(super::ZONES, "archived", &text).is_err());
    assert!(
        decoded(
            super::FENCES,
            "set",
            r#"{"tenant":"application","state":"open","generation":1,"changed_at":1,"participants":[],"plans":[]}"#
        )
        .is_err()
    );
    assert!(matches!(
        decoded("catalog.zone.created", "created", &text),
        Err(Gap::Unregistered { .. })
    ));
}
