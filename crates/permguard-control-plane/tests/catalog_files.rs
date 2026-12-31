#![cfg(feature = "catalog")]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the file catalog promises: uniqueness under race, referable both ways, durable on disk.

use std::sync::Arc;
use std::thread;

use permguard_control_plane::catalog::Catalog;
use permguard_control_plane::catalog::CatalogError;
use permguard_control_plane::catalog::files::FileCatalog;
use permguard_core::catalog::Selector;
use permguard_core::identifier::{LedgerId, ZoneId};

fn scratch(name: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("permguard-catalog-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// The file backend passes the contract's suite, each case on a root of its own.
#[test]
fn the_file_backend_keeps_the_contract() {
    let made = std::sync::atomic::AtomicUsize::new(0);
    permguard_control_plane::catalog::suite::run(&|| {
        let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Arc::new(FileCatalog::new(scratch(&format!("suite-{case}"))))
    });
}

#[test]
fn test_a_zone_lives_from_creation_to_deletion() {
    let catalog = FileCatalog::new(scratch("lifecycle"));

    let zone = catalog
        .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
        .expect("a zone is created");
    assert_eq!(zone.name, "delivery");
    assert_eq!(zone.id.to_string().len(), 36, "the id is a guid");

    // Referable by name and by id, and both answers are the same zone.
    let by_name = catalog
        .get_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("delivery"),
        )
        .expect("found by name");
    let by_id = catalog
        .get_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse(&zone.id.to_string()),
        )
        .expect("found by id");
    assert_eq!(by_name, by_id);

    let renamed = catalog
        .rename_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("delivery"),
            "delivery-eu",
        )
        .expect("renamed");
    assert_eq!(
        renamed.id, zone.id,
        "the id never changes: that is what it is for"
    );

    let deleted = catalog
        .delete_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("delivery-eu"),
        )
        .expect("deleted");
    assert_eq!(deleted.id, zone.id);
    assert!(
        catalog
            .get_zone(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone.id.to_string())
            )
            .is_err()
    );
}

#[test]
fn test_names_are_unique_where_they_claim_to_be() {
    let catalog = FileCatalog::new(scratch("uniqueness"));

    let one = catalog
        .create_zone("alpha", permguard_core::identifier::Tenant::Platform)
        .expect("first zone");
    let two = catalog
        .create_zone("beta", permguard_core::identifier::Tenant::Platform)
        .expect("second zone");

    // Zone names: unique across the deployment.
    assert!(matches!(
        catalog.create_zone("alpha", permguard_core::identifier::Tenant::Platform),
        Err(CatalogError::NameTaken { .. })
    ));

    // Ledger names: unique inside a zone, free across zones.
    catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("alpha"),
            "policies",
        )
        .expect("a ledger in alpha");
    assert!(matches!(
        catalog.create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("alpha"),
            "policies"
        ),
        Err(CatalogError::NameTaken { .. })
    ));
    catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("beta"),
            "policies",
        )
        .expect("the same name in another zone is another ledger");

    let _ = (one, two);
}

#[test]
fn test_a_zone_holding_ledgers_refuses_to_die() {
    let catalog = FileCatalog::new(scratch("not-empty"));

    catalog
        .create_zone("keeper", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("keeper"),
            "held",
        )
        .expect("a ledger");

    assert!(matches!(
        catalog.delete_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("keeper")
        ),
        Err(CatalogError::NotEmpty { ledgers: 1, .. })
    ));

    catalog
        .delete_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("keeper"),
            &Selector::parse("held"),
        )
        .expect("the ledger goes first");
    catalog
        .delete_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("keeper"),
        )
        .expect("then the zone");
}

/// The reason mutations take a lock at all: two racers for one name, exactly one winner.
#[test]
fn test_two_racers_for_one_name_produce_exactly_one_zone() {
    let catalog = Arc::new(FileCatalog::new(scratch("race")));
    let racers: Vec<_> = (0..8)
        .map(|_| {
            let catalog = Arc::clone(&catalog);
            thread::spawn(move || {
                catalog
                    .create_zone("contested", permguard_core::identifier::Tenant::Platform)
                    .is_ok()
            })
        })
        .collect();

    let winners = racers
        .into_iter()
        .map(|racer| racer.join().unwrap_or(false))
        .filter(|won| *won)
        .count();

    assert_eq!(winners, 1, "one name, one zone, whatever the interleaving");
    assert_eq!(
        catalog
            .list_zones(permguard_core::identifier::Tenant::Platform)
            .expect("listable")
            .len(),
        1
    );
}

/// What survives a restart is what is on disk: a second catalog over the same root sees everything.
#[test]
fn test_the_catalog_is_the_disk_and_not_the_process() {
    let root = scratch("durability");

    {
        let catalog = FileCatalog::new(&root);
        catalog
            .create_zone("persistent", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse("persistent"),
                "kept",
            )
            .expect("a ledger");
    }

    let reopened = FileCatalog::new(&root);
    let zones = reopened
        .list_zones(permguard_core::identifier::Tenant::Platform)
        .expect("zones survive");
    assert_eq!(zones.len(), 1);

    let ledgers = reopened
        .list_ledgers(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("persistent"),
        )
        .expect("ledgers survive");
    assert_eq!(ledgers.len(), 1);
    assert_eq!(ledgers[0].name, "kept");

    // And the ledger's future home exists on disk, addressed by ids that never change.
    let home = permguard_control_plane::catalog::files::zone_directory(
        &root,
        permguard_core::identifier::Tenant::Platform,
        zones[0].id,
    )
    .join("ledgers")
    .join(ledgers[0].id.to_string());
    assert!(home.is_dir(), "{} is not a directory", home.display());
}

#[test]
fn test_ids_mint_in_creation_order() {
    let catalog = FileCatalog::new(scratch("ordering"));

    let first = catalog
        .create_zone("first", permguard_core::identifier::Tenant::Platform)
        .expect("first");
    std::thread::sleep(std::time::Duration::from_millis(3));
    let second = catalog
        .create_zone("second", permguard_core::identifier::Tenant::Platform)
        .expect("second");

    // UUIDv7: the timestamp leads, so ids sort by age.
    assert!(first.id < second.id, "{} !< {}", first.id, second.id);
}

/// WP-7.3a: a record is born at revision 1, each mutation moves it by one and keeps the operation
/// that wrote it.
#[test]
fn a_record_starts_at_revision_1_and_moves_by_one() {
    use permguard_control_plane::catalog::Write;

    let catalog = FileCatalog::new(scratch("revisions"));
    let zone = catalog
        .create_zone_with(
            "delivery",
            permguard_core::identifier::Tenant::Platform,
            &Write {
                expected_revision: None,
                operation: Some("op-1"),
                provenance: None,
                fence: None,
            },
        )
        .expect("created");
    assert_eq!(
        (zone.revision, zone.operation.as_deref()),
        (1, Some("op-1"))
    );
    let renamed = catalog
        .rename_zone_with(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "delivery-eu",
            &Write {
                expected_revision: Some(1),
                operation: Some("op-2"),
                provenance: None,
                fence: None,
            },
        )
        .expect("renamed");
    assert_eq!(
        (renamed.revision, renamed.operation.as_deref()),
        (2, Some("op-2"))
    );
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "main-ledger",
        )
        .expect("a ledger");
    assert_eq!(ledger.revision, 1);
    let ledger = catalog
        .rename_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            &Selector::Id(ledger.id),
            "audit",
            &Write {
                expected_revision: Some(1),
                operation: Some("op-3"),
                provenance: None,
                fence: None,
            },
        )
        .expect("renamed");
    assert_eq!(ledger.revision, 2);
    // Durable: a store opened again reads the same revisions and operations.
    let again = FileCatalog::new(scratch_kept("revisions"));
    let read = again
        .get_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
        )
        .expect("read");
    assert_eq!(
        (read.revision, read.operation.as_deref()),
        (2, Some("op-2"))
    );
    // Never on the wire.
    assert!(
        !serde_json::to_string(&read.public())
            .expect("JSON")
            .contains("operation")
    );
}

/// WP-7.3a: a change that expected another revision is refused and applies nothing.
#[test]
fn a_stale_revision_is_a_conflict_and_changes_nothing() {
    use permguard_control_plane::catalog::Write;

    let catalog = FileCatalog::new(scratch("conflict"));
    let zone = catalog
        .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "main-ledger",
        )
        .expect("a ledger");
    let stale = Write {
        expected_revision: Some(7),
        operation: Some("op-x"),
        provenance: None,
        fence: None,
    };
    let zone_id = Selector::Id(zone.id);
    let ledger_id = Selector::Id(ledger.id);
    for refused in [
        catalog
            .rename_zone_with(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                "elsewhere",
                &stale,
            )
            .err(),
        catalog
            .delete_zone_with(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                &stale,
            )
            .err(),
    ] {
        assert!(
            matches!(
                refused,
                Some(CatalogError::RevisionConflict {
                    kind: "zone",
                    current: 1,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
    for refused in [
        catalog
            .rename_ledger_with(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                &ledger_id,
                "audit",
                &stale,
            )
            .err(),
        catalog
            .delete_ledger_with(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                &ledger_id,
                &stale,
            )
            .err(),
    ] {
        assert!(
            matches!(
                refused,
                Some(CatalogError::RevisionConflict {
                    kind: "ledger",
                    current: 1,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
    assert_eq!(
        catalog
            .get_zone(permguard_core::identifier::Tenant::Platform, &zone_id)
            .expect("kept"),
        zone
    );
    assert_eq!(
        catalog
            .get_ledger(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                &ledger_id
            )
            .expect("kept"),
        ledger
    );
}

/// WP-7.3a: a record written before revisions existed reads as revision 1 and no operation; a
/// record that names no tenant is refused, never read as anyone's (Iteration 3, Permguard IDs).
#[test]
fn a_record_written_before_reads_as_revision_1() {
    let root = scratch("before");
    let tenant = root.join("tenants").join("platform");
    std::fs::create_dir_all(&tenant).expect("created");
    std::fs::write(
        tenant.join("zones.json"),
        br#"{"version":1,"zones":[{"id":"0b1f8c5e-6b7a-4e3d-9c2a-1f0e5d4c3b2a","name":"delivery","created_at":1,"updated_at":1}]}"#,
    )
    .expect("written");
    let catalog = FileCatalog::new(&root);
    assert!(
        catalog
            .get_zone(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse("delivery"),
            )
            .is_err(),
        "a record that names no tenant"
    );
    std::fs::write(
        tenant.join("zones.json"),
        br#"{"version":1,"zones":[{"id":"0b1f8c5e-6b7a-4e3d-9c2a-1f0e5d4c3b2a","name":"delivery","tenant":"platform","created_at":1,"updated_at":1}]}"#,
    )
    .expect("written");
    let catalog = FileCatalog::new(root);
    let zone = catalog
        .get_zone(
            permguard_core::identifier::Tenant::Platform,
            &Selector::parse("delivery"),
        )
        .expect("read");
    assert_eq!((zone.revision, zone.operation), (1, None));
    assert_eq!(zone.tenant, permguard_core::identifier::Tenant::Platform);
}

/// The directory a test wrote before, kept as it is.
fn scratch_kept(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("permguard-catalog-{name}-{}", std::process::id()))
}

/// WP-7.3b, owner decisions of 2026-10-20 and 2026-10-21: a deleted ledger leaves a tombstone of
/// its id, with its name, revision and the operation that deleted it, and is gone from listing
/// and lookup; what it held stays on disk.
#[test]
fn a_deleted_ledger_leaves_a_tombstone_and_its_directory() {
    use permguard_control_plane::catalog::Write;

    let root = scratch("ledger-tombstone");
    let catalog = FileCatalog::new(&root);
    let zone = catalog
        .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "policies",
        )
        .expect("a ledger");
    let held = permguard_control_plane::catalog::files::zone_directory(
        &root,
        permguard_core::identifier::Tenant::Platform,
        zone.id,
    )
    .join("ledgers")
    .join(ledger.id.to_string())
    .join("objects");
    std::fs::create_dir_all(&held).expect("the ledger's objects");
    std::fs::write(held.join("ab"), b"an object").expect("an object");
    assert_eq!(
        catalog
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                ledger.id
            )
            .expect("reads"),
        None
    );

    let deleted = catalog
        .delete_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            &Selector::Name("policies".to_owned()),
            &Write {
                expected_revision: Some(1),
                operation: Some("op-delete"),
                provenance: None,
                fence: None,
            },
        )
        .expect("deleted");
    assert_eq!(deleted.id, ledger.id);

    let tombstone = catalog
        .ledger_tombstone(
            permguard_core::identifier::Tenant::Platform,
            zone.id,
            ledger.id,
        )
        .expect("reads")
        .expect("a tombstone");
    assert_eq!(tombstone.id, ledger.id.uuid());
    assert_eq!(tombstone.zone_id, Some(zone.id));
    assert_eq!(tombstone.name, "policies");
    assert_eq!(tombstone.revision, 1);
    assert_eq!(tombstone.operation.as_deref(), Some("op-delete"));
    assert!(matches!(
        catalog.get_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            &Selector::Id(ledger.id)
        ),
        Err(CatalogError::NotFound { .. })
    ));
    assert!(
        catalog
            .list_ledgers(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone.id)
            )
            .expect("lists")
            .is_empty()
    );
    assert_eq!(
        std::fs::read(held.join("ab")).expect("still there"),
        b"an object",
        "a delete destroys nothing"
    );
    // An id nothing was deleted under has none; a name or a malformed id is not one, by its type.
    assert_eq!(
        catalog
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                LedgerId::from_bytes([0xee; 16])
            )
            .expect("reads"),
        None
    );
    assert_eq!(
        catalog
            .zone_tombstone(
                permguard_core::identifier::Tenant::Platform,
                ZoneId::from_bytes([0xee; 16])
            )
            .expect("reads"),
        None
    );

    // The name is free again, under a new id.
    let again = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "policies",
        )
        .expect("recreated");
    assert_ne!(again.id, ledger.id);
}

/// WP-7.3b: a zone whose ledgers were all deleted is empty and can be deleted; it leaves its own
/// tombstone, and its directory stays with what its ledgers held.
#[test]
fn a_deleted_zone_leaves_a_tombstone_and_its_directory() {
    let root = scratch("zone-tombstone");
    let catalog = FileCatalog::new(&root);
    let zone = catalog
        .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let id = Selector::Id(zone.id);
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &id,
            "policies",
        )
        .expect("a ledger");
    assert!(matches!(
        catalog.delete_zone(permguard_core::identifier::Tenant::Platform, &id),
        Err(CatalogError::NotEmpty { .. })
    ));
    catalog
        .delete_ledger(
            permguard_core::identifier::Tenant::Platform,
            &id,
            &Selector::Id(ledger.id),
        )
        .expect("the ledger deleted");

    catalog
        .delete_zone(permguard_core::identifier::Tenant::Platform, &id)
        .expect("an emptied zone is deleted");
    let tombstone = catalog
        .zone_tombstone(permguard_core::identifier::Tenant::Platform, zone.id)
        .expect("reads")
        .expect("a tombstone");
    assert_eq!(
        (tombstone.name.as_str(), tombstone.zone_id),
        ("delivery", None)
    );
    assert!(
        catalog
            .get_zone(permguard_core::identifier::Tenant::Platform, &id)
            .is_err()
    );
    assert!(
        permguard_control_plane::catalog::files::zone_directory(
            &root,
            permguard_core::identifier::Tenant::Platform,
            zone.id
        )
        .join("ledgers")
        .join(ledger.id.to_string())
        .is_dir(),
        "the deleted ledger's directory stays"
    );
    assert!(
        catalog
            .ledger_tombstone(
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                ledger.id
            )
            .expect("reads")
            .is_some()
    );
}

/// WP-7.3b, owner decision of 2026-10-21: a ledger is archived and restored, the revision moving
/// each time, held to the revision expected; a record written before reads as active.
#[test]
fn a_ledger_is_archived_and_restored_in_the_store() {
    use permguard_control_plane::catalog::Write;
    use permguard_core::catalog::LedgerState;

    let catalog = FileCatalog::new(scratch("ledger-state"));
    let zone = catalog
        .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let (zone, ledger) = (Selector::Id(zone.id), Selector::Name("policies".to_owned()));
    let created = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            "policies",
        )
        .expect("a ledger");
    assert_eq!(created.state, LedgerState::Active);
    let at = |revision| Write {
        expected_revision: Some(revision),
        operation: None,
        provenance: None,
        fence: None,
    };

    let archived = catalog
        .set_ledger_state_with(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            &ledger,
            LedgerState::Archived,
            &at(1),
        )
        .expect("archived");
    assert_eq!(
        (archived.state, archived.revision),
        (LedgerState::Archived, 2)
    );
    assert!(matches!(
        catalog.set_ledger_state_with(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            &ledger,
            LedgerState::Active,
            &at(1)
        ),
        Err(CatalogError::RevisionConflict { current: 2, .. })
    ));
    let read = catalog
        .get_ledger(permguard_core::identifier::Tenant::Platform, &zone, &ledger)
        .expect("read");
    assert_eq!(
        read.state,
        LedgerState::Archived,
        "unchanged by the conflict"
    );
    let restored = catalog
        .set_ledger_state_with(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            &ledger,
            LedgerState::Active,
            &at(2),
        )
        .expect("restored");
    assert_eq!(
        (restored.state, restored.revision),
        (LedgerState::Active, 3)
    );

    let old: permguard_core::catalog::Ledger = serde_json::from_str(
        r#"{"id":"01a00000-0000-7000-8000-000000000002","zone_id":"01a00000-0000-7000-8000-000000000001","name":"n","created_at":1,"updated_at":1}"#,
    )
    .expect("an old record");
    assert_eq!(old.state, LedgerState::Active);
}

/// WP-7.3b: a tombstone whose id is still indexed is what a delete interrupted between its two
/// writes left; the record stays live, listed and found, and the next delete replaces it.
#[test]
fn a_tombstone_an_interrupted_delete_left_leaves_the_record_live() {
    use permguard_control_plane::catalog::Write;

    let root = scratch("stray-tombstone");
    let catalog = FileCatalog::new(&root);
    let zone = catalog
        .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let id = Selector::Id(zone.id);
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &id,
            "policies",
        )
        .expect("a ledger");
    let stray = permguard_control_plane::catalog::files::zone_directory(
        &root,
        permguard_core::identifier::Tenant::Platform,
        zone.id,
    )
    .join("tombstones")
    .join(format!("{}.json", ledger.id));
    std::fs::create_dir_all(stray.parent().expect("a parent")).expect("the directory");
    std::fs::write(
        &stray,
        serde_json::json!({
            "id": ledger.id, "zone_id": zone.id, "name": "policies",
            "deleted_at": 1, "revision": 1, "operation": "op-interrupted",
        })
        .to_string(),
    )
    .expect("a stray tombstone");

    let live = Selector::Id(ledger.id);
    assert_eq!(
        catalog
            .get_ledger(permguard_core::identifier::Tenant::Platform, &id, &live)
            .expect("still found")
            .id,
        ledger.id
    );
    assert_eq!(
        catalog
            .list_ledgers(permguard_core::identifier::Tenant::Platform, &id)
            .expect("lists")
            .len(),
        1
    );
    catalog
        .delete_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &id,
            &live,
            &Write {
                expected_revision: Some(1),
                operation: Some("op-delete"),
                provenance: None,
                fence: None,
            },
        )
        .expect("deleted");
    let tombstone = catalog
        .ledger_tombstone(
            permguard_core::identifier::Tenant::Platform,
            zone.id,
            ledger.id,
        )
        .expect("reads")
        .expect("a tombstone");
    assert_eq!(
        tombstone.operation.as_deref(),
        Some("op-delete"),
        "replaced"
    );
    assert!(
        catalog
            .get_ledger(permguard_core::identifier::Tenant::Platform, &id, &live)
            .is_err()
    );
}

/// BUG-0146: a record created under a name another record held starts above every revision that
/// record reached under it, so a change carrying a revision read from a deleted or renamed record
/// is a conflict, never applied to its successor; for zones and ledgers, on a reopened catalog
/// too.
#[test]
fn a_revision_read_from_a_deleted_record_never_matches_its_successor() {
    use permguard_control_plane::catalog::Write;

    let root = scratch("successor");
    let catalog = FileCatalog::new(&root);
    let stale = |revision| Write {
        expected_revision: Some(revision),
        operation: None,
        provenance: None,
        fence: None,
    };
    let zone = catalog
        .create_zone("zonea", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let zone_id = Selector::Id(zone.id);

    // A ledger read at revision 1, deleted, and another created under its name.
    let first = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            "payments",
        )
        .expect("a ledger");
    assert_eq!(first.revision, 1);
    catalog
        .delete_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            &Selector::Id(first.id),
            &stale(1),
        )
        .expect("deleted");
    let catalog = FileCatalog::new(&root);
    let second = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            "payments",
        )
        .expect("recreated");
    assert!(second.revision > first.revision, "{second:?}");
    let by_name = Selector::Name("payments".to_owned());
    for refused in [
        catalog
            .rename_ledger_with(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                &by_name,
                "other",
                &stale(1),
            )
            .err(),
        catalog
            .delete_ledger_with(
                permguard_core::identifier::Tenant::Platform,
                &zone_id,
                &by_name,
                &stale(1),
            )
            .err(),
    ] {
        assert!(
            matches!(
                refused,
                Some(CatalogError::RevisionConflict { kind: "ledger", .. })
            ),
            "{refused:?}"
        );
    }

    // A ledger renamed away, read before the rename, and another created under the old name.
    let moved = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            "billing",
        )
        .expect("a ledger");
    catalog
        .rename_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            &Selector::Id(moved.id),
            "invoices",
            &stale(moved.revision),
        )
        .expect("renamed away");
    let successor = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            "billing",
        )
        .expect("the name reused");
    assert!(successor.revision > moved.revision, "{successor:?}");
    let refused = catalog
        .delete_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            &Selector::Name("billing".to_owned()),
            &stale(moved.revision),
        )
        .err();
    assert!(
        matches!(
            refused,
            Some(CatalogError::RevisionConflict { kind: "ledger", .. })
        ),
        "{refused:?}"
    );

    // A record renamed onto a name another record held lands above it too.
    let onto = catalog
        .rename_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            &Selector::Id(successor.id),
            "payments-old",
            &stale(successor.revision),
        )
        .expect("renamed");
    assert!(onto.revision > successor.revision);

    // The same for zones.
    let other = catalog
        .create_zone("zoneb", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    assert_eq!(other.revision, 1);
    catalog
        .delete_zone_with(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(other.id),
            &stale(1),
        )
        .expect("deleted");
    let again = catalog
        .create_zone("zoneb", permguard_core::identifier::Tenant::Platform)
        .expect("recreated");
    assert!(again.revision > 1, "{again:?}");
    let refused = catalog
        .rename_zone_with(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Name("zoneb".to_owned()),
            "zonec",
            &stale(1),
        )
        .err();
    assert!(
        matches!(
            refused,
            Some(CatalogError::RevisionConflict { kind: "zone", .. })
        ),
        "{refused:?}"
    );
}

/// BUG-0146, through the zone: a ledger created in a zone that was deleted and recreated, or that
/// took the name of a zone renamed away, starts above every revision a ledger reached under the
/// same `<zone>/<ledger>` path, so a change read from the old ledger is a conflict there too; on a
/// reopened catalog as well.
#[test]
fn a_revision_read_through_a_recreated_zone_never_matches_its_successor() {
    use permguard_control_plane::catalog::Write;

    let root = scratch("successor-through-zone");
    let catalog = FileCatalog::new(&root);
    let stale = |revision| Write {
        expected_revision: Some(revision),
        operation: None,
        provenance: None,
        fence: None,
    };
    let refused_stale = |catalog: &FileCatalog, zone: &str, ledger: &str, revision: u64| {
        let refused = catalog
            .delete_ledger_with(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Name(zone.to_owned()),
                &Selector::Name(ledger.to_owned()),
                &stale(revision),
            )
            .err();
        assert!(
            matches!(
                refused,
                Some(CatalogError::RevisionConflict { kind: "ledger", .. })
            ),
            "{zone}/{ledger} at {revision}: {refused:?}"
        );
    };

    // A zone deleted with its ledger, and both recreated under the same names.
    let zone = catalog
        .create_zone("acme", permguard_core::identifier::Tenant::Platform)
        .expect("a zone");
    let zone_id = Selector::Id(zone.id);
    let first = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            "payments",
        )
        .expect("a ledger");
    catalog
        .delete_ledger_with(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            &Selector::Id(first.id),
            &stale(first.revision),
        )
        .expect("the ledger deleted");
    catalog
        .delete_zone_with(
            permguard_core::identifier::Tenant::Platform,
            &zone_id,
            &stale(zone.revision),
        )
        .expect("the zone deleted");
    let catalog = FileCatalog::new(&root);
    let zone = catalog
        .create_zone("acme", permguard_core::identifier::Tenant::Platform)
        .expect("the zone recreated");
    let second = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "payments",
        )
        .expect("the ledger recreated");
    assert!(second.revision > first.revision, "{second:?}");
    refused_stale(&catalog, "acme", "payments", first.revision);

    // A zone renamed away with its ledger, and a new zone taking its name.
    let moved = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "billing",
        )
        .expect("a ledger");
    catalog
        .rename_zone_with(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(zone.id),
            "acme-old",
            &stale(zone.revision),
        )
        .expect("the zone renamed away");
    let taken = catalog
        .create_zone("acme", permguard_core::identifier::Tenant::Platform)
        .expect("the name reused");
    let successor = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Selector::Id(taken.id),
            "billing",
        )
        .expect("a ledger under the old path");
    assert!(successor.revision > moved.revision, "{successor:?}");
    refused_stale(&catalog, "acme", "billing", moved.revision);
}

/// Every file below `root`, relative to it.
fn files_below(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("listed") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path.strip_prefix(root).expect("below").to_path_buf());
            }
        }
    }
    found.sort();
    found
}

/// SEC-023 (`req1-iam-community.md`, Tenants on the volume, At rest, by directory): each tenant's
/// zones, ledgers and tombstones are kept under its own `tenants/<tenant>/`, and a read or a
/// listing for a tenant opens that directory alone: with another tenant's directory unreadable, the
/// first tenant is still served whole, and the other's reads fail rather than reach into it.
#[cfg(unix)]
#[test]
fn sec_023_a_tenants_reads_open_only_its_own_directory() {
    use permguard_core::identifier::Tenant;
    use std::os::unix::fs::PermissionsExt as _;

    let root = scratch("sec-023");
    let catalog = FileCatalog::new(&root);
    let other = Tenant::parse("2048293746102938").expect("a tenant");
    let mine = catalog
        .create_zone("billing", Tenant::Platform)
        .expect("a zone");
    let ledger = catalog
        .create_ledger(Tenant::Platform, &Selector::Id(mine.id), "orders")
        .expect("a ledger");
    let theirs = catalog.create_zone("payroll", other).expect("a zone");
    let gone = catalog
        .create_ledger(other, &Selector::Id(theirs.id), "salaries")
        .expect("a ledger");
    catalog
        .delete_ledger(other, &Selector::Id(theirs.id), &Selector::Id(gone.id))
        .expect("deleted");

    // Every record of a tenant is below its own directory.
    for file in files_below(&root) {
        let mut parts = file
            .components()
            .map(|part| part.as_os_str().to_string_lossy());
        assert_eq!(
            parts.next().as_deref(),
            Some("tenants"),
            "{}",
            file.display()
        );
        let tenant = parts.next().expect("a tenant");
        assert!(
            tenant == "platform" || tenant == other.to_string(),
            "{}",
            file.display()
        );
    }

    // The other tenant's directory closed: this tenant is still read and listed whole.
    let closed = permguard_host::spaces::tenants::tenant_directory(&root, other);
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
    let listed = catalog.list_zones(Tenant::Platform).expect("listed");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, mine.id);
    let found = catalog
        .get_ledger(
            Tenant::Platform,
            &Selector::parse("billing"),
            &Selector::parse("orders"),
        )
        .expect("read");
    assert_eq!(found.id, ledger.id);
    // A call for the other tenant reads its directory, never this one's in its place.
    let refused = catalog.get_zone(other, &Selector::Id(theirs.id));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("opened");
    assert!(
        matches!(refused, Err(CatalogError::Backend { .. })),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// ARCH-010 (`req1-iam-community.md`, Resource profile): the resource profile is no storage
/// dimension: no directory of the catalog's layout is a profile's.
#[test]
fn arch_010_no_directory_is_a_profile() {
    use permguard_core::identifier::Tenant;

    let root = scratch("arch-010");
    let catalog = FileCatalog::new(&root);
    let zone = catalog
        .create_zone("billing", Tenant::Platform)
        .expect("a zone");
    catalog
        .create_ledger(Tenant::Platform, &Selector::Id(zone.id), "orders")
        .expect("a ledger");
    for file in files_below(&root) {
        assert!(
            file.components()
                .all(|part| !matches!(part.as_os_str().to_str(), Some("profile" | "native"))),
            "{}",
            file.display()
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// A zone's directory or a tombstone's file named by no id is a corrupt record: the export and the
/// listing that meet it are refused, naming it, and never pass over what it holds.
#[test]
fn a_record_named_by_no_id_is_refused() {
    use permguard_core::identifier::Tenant;

    let root = scratch("named-by-no-id");
    let catalog = FileCatalog::new(&root);
    let zone = catalog
        .create_zone("delivery", Tenant::Platform)
        .expect("a zone");
    catalog.export().expect("exports");
    let tenant = permguard_control_plane::catalog::files::tenant_directory(&root, Tenant::Platform);

    let directory = tenant.join("zones").join("delivery");
    std::fs::create_dir_all(&directory).expect("the directory");
    let refused = catalog.export().expect_err("a zone's directory of no id");
    let named = directory.display().to_string();
    assert!(refused.to_string().contains(&named), "{refused}");
    std::fs::remove_dir(&directory).expect("removed");

    catalog
        .delete_zone(Tenant::Platform, &Selector::Id(zone.id))
        .expect("deleted");
    let tombstones = tenant.join("tombstones").join("zones");
    let kept = tombstones.join(format!("{}.json", zone.id));
    std::fs::rename(&kept, tombstones.join("delivery.json")).expect("renamed");
    for refused in [
        catalog.export().map(|_| ()),
        catalog.zone_tombstones(Tenant::Platform).map(|_| ()),
    ] {
        let refused = refused.expect_err("a tombstone of no id");
        assert!(refused.to_string().contains("delivery.json"), "{refused}");
    }
    let _ = std::fs::remove_dir_all(root);
}
