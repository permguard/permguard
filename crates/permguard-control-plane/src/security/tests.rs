// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::Arc;

use crate::catalog::files::FileCatalog;
use crate::catalog::{ReplayedZone, TenantTombstone};
use permguard_core::catalog::{Selector, Tombstone};
use permguard_core::fence::{Barrier, FenceState};
use permguard_core::identifier::{HostId, Tenant, ZoneId};
use permguard_core::security::{Gap, MutationRegistry, Taken};

use super::{Fence, Mutation, State, apply, register, take};
use crate::fences::{Exclusion, FileFences, Participant};

fn tenant() -> Tenant {
    Tenant::parse("2000000000000170").expect("a tenant")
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
        data_plane: "permguard://cluster.local/global/local-region/platform/data-plane/dp"
            .to_owned(),
        host_id: HostId::parse_hyphenated("01a26437-4af8-7cdf-a862-9ef8d58f9abf")
            .expect("a host's id"),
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
        .create_ledger(tenant(), &Selector::Id(zone.id), "main")
        .expect("held by the snapshot");
    let deleted = Mutation::Zone(ReplayedZone::Deleted(Tombstone {
        id: zone.id.uuid(),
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
                .get_zone(tenant(), &Selector::Id(zone.id))
                .is_err()
        );
        let buried = state
            .catalog
            .ledger_tombstone(tenant(), zone.id, ledger.id)
            .expect("read")
            .expect("the ledger went with its zone");
        assert_eq!(buried.deleted_at, zone.created_at + 10);
        assert!(
            state
                .catalog
                .zone_tombstone(tenant(), zone.id)
                .expect("read")
                .is_some()
        );
    }
    // A zone created after the snapshot comes back empty, under its own id; one whose name another
    // zone holds is refused, never merged into it.
    let created = permguard_core::catalog::Zone {
        id: ZoneId::parse("0198f2aa-0000-7000-8000-0000000000c1").expect("a zone's id"),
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
    assert_eq!((held.id, held.created_at), (created.id, 5));
    assert!(
        state
            .catalog
            .list_ledgers(tenant(), &Selector::Id(created.id))
            .expect("listed")
            .is_empty()
    );
    let clash = permguard_core::catalog::Zone {
        id: ZoneId::parse("0198f2aa-0000-7000-8000-0000000000c2").expect("a zone's id"),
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
        Err(crate::catalog::CatalogError::TenantDeleted { .. })
    ));
}

/// SEC-010, SEC-039: past the last number proved a tenant's fence only tightens, at a generation no
/// replica has acknowledged, and nothing a replica said of the state given up counts: no
/// acknowledgement, no exclusion. A fence opened, a zone made or deleted, and a tenant's deletion
/// are not applied: the deleted tenant is fenced `deleting`.
#[test]
fn sec_010_past_what_is_proved_a_fence_only_tightens() {
    let state = state("take");
    let zone = state.catalog.create_zone("payroll", tenant());
    let zone = zone.expect("held by the snapshot");
    state
        .fences
        .update(tenant(), &mut |record| {
            record.generation = 4;
            record.participants = vec![replica(1, 4)];
            Ok(true)
        })
        .expect("held by the snapshot");
    let fence = |state, generation, participants| {
        Mutation::Fence(Fence {
            tenant: tenant(),
            state,
            generation,
            changed_at: 8,
            participants,
        })
    };
    let held = || {
        let held = state.fences.get(tenant()).expect("read").expect("held");
        let acknowledged = |of: &Participant| (of.acknowledged, of.exclusion.is_some());
        let participants: Vec<_> = held.participants.iter().map(acknowledged).collect();
        (held.state, held.generation, participants)
    };

    // A generation of the life given up may be one the restored state already used.
    let suspended = fence(FenceState::Suspended, 3, vec![replica(1, 3), replica(2, 3)]);
    for _ in 0..2 {
        assert_eq!(take(&state, &suspended), Ok(Taken::Applied(None)));
        let expected = (FenceState::Suspended, 5, vec![(4, false), (0, false)]);
        assert_eq!(held(), expected, "again, nothing more");
    }
    let open = fence(FenceState::Open, 9, vec![]);
    assert_eq!(take(&state, &open), Ok(Taken::Left(None)));
    assert_eq!(held().0, FenceState::Suspended);

    let mut excluded = replica(2, 3);
    excluded.exclusion = Some(Exclusion {
        barrier: Barrier::Stopped,
        stated_by: "mario".to_owned(),
        at: 9,
        approval: None,
    });
    let deleting = take(&state, &fence(FenceState::Deleting, 9, vec![excluded]));
    assert!(
        matches!(&deleting, Ok(Taken::Left(Some(note))) if note.contains("exclude it again")),
        "{deleting:?}"
    );
    assert_eq!(
        held(),
        (FenceState::Deleting, 9, vec![(4, false), (0, false)])
    );

    let deleted = Mutation::Zone(ReplayedZone::Deleted(Tombstone {
        id: zone.id.uuid(),
        zone_id: None,
        name: zone.name.clone(),
        deleted_at: 10,
        revision: zone.revision,
        operation: None,
        tenant: tenant(),
    }));
    assert_eq!(take(&state, &deleted), Ok(Taken::Left(None)));
    let selector = Selector::Id(zone.id);
    assert!(state.catalog.get_zone(tenant(), &selector).is_ok());

    let other = Tenant::parse("2000000000000171").expect("a tenant");
    let buried = Mutation::Tombstone(TenantTombstone {
        tenant: other,
        deleted_at: 10,
        generation: 3,
        participants: "[]".to_owned(),
        operation: None,
    });
    let buried = take(&state, &buried);
    assert!(
        matches!(&buried, Ok(Taken::Left(Some(note))) if note.contains("deleted again")),
        "{buried:?}"
    );
    let fenced = state.fences.get(other).expect("read").expect("fenced");
    assert_eq!((fenced.state, fenced.generation), (FenceState::Deleting, 3));
}

/// A record a Control Plane never writes is a gap, never replayed: a fixed tenant's tombstone, a
/// zone by an id it never mints, a change of another kind, a fence with a field it never carries.
#[test]
fn sec_027_a_record_the_control_plane_never_writes_is_a_gap() {
    let fixed = TenantTombstone {
        tenant: Tenant::Platform,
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
        id: ZoneId::from_bytes([0xa9; 16]),
        name: "billing".to_owned(),
        tenant: Tenant::Platform,
        created_at: 1,
        updated_at: 1,
        revision: 1,
        operation: None,
    };
    let text = serde_json::to_string(&platform).expect("encoded");
    assert!(decoded(super::ZONES, "created", &text).is_ok());
    let never_minted = text.replace(&platform.id.to_string(), "billing");
    assert_ne!(never_minted, text);
    assert!(decoded(super::ZONES, "created", &never_minted).is_err());
    assert!(decoded(super::ZONES, "archived", &text).is_err());
    assert!(
        decoded(
            super::FENCES,
            "set",
            r#"{"tenant":"platform","state":"open","generation":1,"changed_at":1,"participants":[],"plans":[]}"#
        )
        .is_err()
    );
    assert!(matches!(
        decoded("catalog.zone.created", "created", &text),
        Err(Gap::Unregistered { .. })
    ));
}
