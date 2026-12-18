// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`Catalog`]: what every backend of the contract does the same way
//! (`1-architecture/8` Store contracts).
//!
//! [`run`] takes how a backend makes one empty catalog and runs every case on a catalog of its
//! own. A case panics with what it expected, as a test does. A backend proves what only it can,
//! that its records survive its own restart and what it does of a record damaged at rest, in its
//! own tests.
//!
//! | Case                                   | Rule of the contract                                        |
//! | -------------------------------------- | ----------------------------------------------------------- |
//! | `an_empty_catalog`                     | no zone listed, none found                                  |
//! | `a_zone_lives_and_keeps_its_id`        | found by name and by id; a rename keeps the id              |
//! | `a_zone_keeps_its_tenant`              | its tenant, read back; another tenant's call finds none     |
//! | `names_are_unique_in_their_scope`      | a zone name once; a ledger name once a zone                 |
//! | `a_zone_name_is_its_tenants`           | a zone name once a tenant; no revision tells another's      |
//! | `a_zone_holding_ledgers_is_kept`       | a zone is deleted only once it holds no ledger              |
//! | `records_are_listed_as_created`        | zones and ledgers are listed in the order they were created |
//! | `a_revision_starts_at_1_and_moves`     | each change moves it by one and keeps its operation         |
//! | `a_stale_revision_changes_nothing`     | a change held to another revision is refused                |
//! | `a_deleted_ledger_leaves_a_tombstone`  | gone from listing and lookup; its name free, its id not     |
//! | `a_deleted_zone_leaves_a_tombstone`    | as a ledger's, and its ledgers' tombstones stay             |
//! | `a_ledger_is_archived_and_restored`    | a change of state moves the revision; no change moves none  |
//! | `a_provenance_is_kept_from_creation`   | what a re-homed ledger was created with is read back        |
//! | `zones_created_together_are_one`       | of the creations of one zone name at once, one succeeds     |
//! | `ledgers_created_together_are_one`     | of the creations of one ledger name at once, one succeeds   |
//! | `changes_together_apply_once`          | of the changes held to one revision at once, one succeeds   |
//! | `a_replayed_zone_states_its_result`    | a replay writes the zone empty, renamed, deleted with its ledgers; again, nothing new |

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Barrier};

use super::{
    Catalog, CatalogError, FIRST_REVISION, ImportedHead, LedgerState, Provenance, ReplayedZone,
    Selector, Tombstone, Write, Zone,
};
use crate::identifier::Tenant;

/// How many callers a concurrency case releases at once.
const TOGETHER: usize = 8;

/// Runs every case, each on a catalog `make` made empty for it.
pub fn run(make: &dyn Fn() -> Arc<dyn Catalog>) {
    an_empty_catalog(make().as_ref());
    a_zone_lives_and_keeps_its_id(make().as_ref());
    a_zone_keeps_its_tenant(make().as_ref());
    names_are_unique_in_their_scope(make().as_ref());
    a_zone_name_is_its_tenants(make().as_ref());
    a_zone_holding_ledgers_is_kept(make().as_ref());
    holdings_count_what_is_held(make().as_ref());
    records_are_listed_as_created(make().as_ref());
    a_revision_starts_at_1_and_moves(make().as_ref());
    a_stale_revision_changes_nothing(make().as_ref());
    a_zone_renamed_onto_a_deleted_zones_name_raises_its_ledgers(make().as_ref());
    a_deleted_ledger_leaves_a_tombstone(make().as_ref());
    a_deleted_zone_leaves_a_tombstone(make().as_ref());
    a_ledger_is_archived_and_restored(make().as_ref());
    a_provenance_is_kept_from_creation(make().as_ref());
    zones_created_together_are_one(&make());
    ledgers_created_together_are_one(&make());
    changes_together_apply_once(&make());
    a_replayed_zone_states_its_result(make().as_ref());
}

/// `restore reconcile` (Restore and clone): a creation replays as an empty zone under its recorded
/// id, a rename as the zone it left, a deletion as a deletion, its ledgers with it; each write
/// states the result, so a replay run again writes nothing new; a name another zone holds refuses.
fn a_replayed_zone_states_its_result(catalog: &dyn Catalog) {
    let write = Write {
        operation: Some("reconcile"),
        ..Write::default()
    };
    let created = Zone {
        id: "0198f2aa-0000-7000-8000-0000000000c1".to_owned(),
        name: "payroll".to_owned(),
        tenant: Tenant::Application,
        created_at: 10,
        updated_at: 10,
        revision: 1,
        operation: None,
    };
    let renamed = Zone {
        name: "payroll-eu".to_owned(),
        updated_at: 11,
        revision: 2,
        ..created.clone()
    };
    for _ in 0..2 {
        catalog
            .replay_zone(&ReplayedZone::Created(created.clone()), &write)
            .expect("an empty zone");
        catalog
            .replay_zone(&ReplayedZone::Renamed(renamed.clone()), &write)
            .expect("renamed");
    }
    let held = catalog
        .get_zone(Tenant::Application, &Selector::Id(created.id.clone()))
        .expect("held under its own id");
    assert_eq!(
        (held.name.as_str(), held.created_at, held.revision),
        ("payroll-eu", 10, 2)
    );
    let ledger = catalog
        .create_ledger(
            Tenant::Application,
            &Selector::Id(created.id.clone()),
            "main",
        )
        .expect("a ledger");
    let clash = Zone {
        id: "0198f2aa-0000-7000-8000-0000000000c2".to_owned(),
        ..renamed.clone()
    };
    assert!(
        catalog
            .replay_zone(&ReplayedZone::Created(clash), &write)
            .is_err(),
        "a name another zone holds refuses"
    );
    let deleted = Tombstone {
        id: created.id.clone(),
        zone_id: None,
        name: renamed.name.clone(),
        deleted_at: 12,
        revision: 2,
        operation: None,
        tenant: Tenant::Application,
    };
    for _ in 0..2 {
        catalog
            .replay_zone(&ReplayedZone::Deleted(deleted.clone()), &write)
            .expect("deleted");
        // A creation of a zone deleted since writes nothing.
        catalog
            .replay_zone(&ReplayedZone::Created(created.clone()), &write)
            .expect("nothing written");
    }
    assert!(
        catalog
            .list_zones(Tenant::Application)
            .expect("listed")
            .is_empty()
    );
    assert!(
        catalog
            .zone_tombstone(Tenant::Application, &created.id)
            .expect("read")
            .is_some_and(|tombstone| tombstone.deleted_at == 12)
    );
    assert!(
        catalog
            .ledger_tombstone(Tenant::Application, &created.id, &ledger.id)
            .expect("read")
            .is_some(),
        "its ledger went with it"
    );
}

/// A write held to `revision`, by the operation `operation`.
fn at<'a>(revision: u64, operation: &'a str) -> Write<'a> {
    Write {
        expected_revision: Some(revision),
        operation: Some(operation),
        provenance: None,
        fence: None,
    }
}

/// What each of `TOGETHER` callers, released at once, was answered by `call`.
fn together<T: Send + 'static>(call: impl Fn(usize) -> T + Send + Sync + 'static) -> Vec<T> {
    let call = Arc::new(call);
    let barrier = Arc::new(Barrier::new(TOGETHER));
    let callers: Vec<_> = (0..TOGETHER)
        .map(|caller| {
            let (call, barrier) = (Arc::clone(&call), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                call(caller)
            })
        })
        .collect();
    callers
        .into_iter()
        .map(|caller| caller.join().expect("a caller finished"))
        .collect()
}

fn an_empty_catalog(catalog: &dyn Catalog) {
    assert!(
        catalog
            .list_zones(Tenant::Application)
            .expect("listed")
            .is_empty()
    );
    assert!(matches!(
        catalog.get_zone(Tenant::Application, &Selector::parse("delivery")),
        Err(CatalogError::NotFound { .. })
    ));
}

fn a_zone_keeps_its_tenant(catalog: &dyn Catalog) {
    let other = Tenant::parse("0198f2aa-0000-7000-8000-0000000000aa").expect("a tenant");
    let created = catalog.create_zone("payroll", other).expect("created");
    assert_eq!(created.tenant, other);
    let delivery = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("another");
    // Another tenant's name names no zone of this one (`a_zone_name_is_its_tenants`).
    assert!(matches!(
        catalog.get_zone(Tenant::Application, &Selector::parse("payroll")),
        Err(CatalogError::NotFound { .. })
    ));
    let renamed = catalog
        .rename_zone(other, &Selector::parse("payroll"), "payroll-eu")
        .expect("renamed");
    assert_eq!(renamed.tenant, other, "a rename keeps the tenant");
    let found = catalog
        .get_zone(other, &Selector::Id(created.id.clone()))
        .expect("found");
    assert_eq!(found.tenant, other);
    // Another tenant's zone is, to a call naming this tenant, one that does not exist.
    for selector in [
        Selector::Id(created.id.clone()),
        Selector::parse("payroll-eu"),
    ] {
        assert!(matches!(
            catalog.get_zone(Tenant::Application, &selector),
            Err(CatalogError::NotFound { .. })
        ));
    }
    assert!(matches!(
        catalog.create_ledger(
            Tenant::Application,
            &Selector::Id(created.id.clone()),
            "main"
        ),
        Err(CatalogError::NotFound { .. })
    ));
    let listed = |tenant| -> Vec<String> {
        catalog
            .list_zones(tenant)
            .expect("listed")
            .into_iter()
            .map(|zone| zone.id)
            .collect()
    };
    assert_eq!(
        listed(other),
        std::slice::from_ref(&created.id),
        "a tenant lists its own zones"
    );
    assert_eq!(
        listed(Tenant::Application),
        std::slice::from_ref(&delivery.id)
    );
    let mut tenants = catalog.tenants().expect("the tenants");
    tenants.sort();
    let mut expected = vec![other, Tenant::Application];
    expected.sort();
    assert_eq!(tenants, expected);
    let mut every: Vec<(String, Tenant)> = catalog
        .all_zones()
        .expect("listed")
        .into_iter()
        .map(|zone| (zone.id, zone.tenant))
        .collect();
    every.sort();
    let mut both = vec![(created.id, other), (delivery.id, Tenant::Application)];
    both.sort();
    assert_eq!(every, both, "every tenant's zones");
}

fn a_zone_lives_and_keeps_its_id(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("created");
    assert_eq!(zone.name, "delivery");
    assert_eq!(zone.tenant, Tenant::Application);
    assert!(super::is_guid_shaped(&zone.id), "the id is a GUID");
    let by_name = catalog
        .get_zone(Tenant::Application, &Selector::parse("delivery"))
        .expect("found by name");
    let by_id = catalog
        .get_zone(Tenant::Application, &Selector::parse(&zone.id))
        .expect("found by id");
    assert_eq!(by_name, by_id);

    let renamed = catalog
        .rename_zone(
            Tenant::Application,
            &Selector::parse("delivery"),
            "delivery-eu",
        )
        .expect("renamed");
    assert_eq!(renamed.id, zone.id, "a rename keeps the id");
    assert!(matches!(
        catalog.get_zone(Tenant::Application, &Selector::parse("delivery")),
        Err(CatalogError::NotFound { .. })
    ));

    let deleted = catalog
        .delete_zone(Tenant::Application, &Selector::parse("delivery-eu"))
        .expect("deleted");
    assert_eq!(deleted.id, zone.id);
    assert!(matches!(
        catalog.get_zone(Tenant::Application, &Selector::parse(&zone.id)),
        Err(CatalogError::NotFound { .. })
    ));
    assert!(
        catalog
            .list_zones(Tenant::Application)
            .expect("listed")
            .is_empty()
    );
}

/// SEC-023, Management APIs (Create: a stable name, unique within its owner): a zone's name is
/// unique within its tenant, so two tenants each hold a zone of one name, neither refused by the
/// other's; and a name a tenant takes starts at the first revision, whatever another tenant's zone
/// of that name reached, so no answer tells one tenant of another's zones.
fn a_zone_name_is_its_tenants(catalog: &dyn Catalog) {
    let theirs = Tenant::parse("0198f2aa-0000-7000-8000-0000000000aa").expect("a tenant");
    let mine = catalog
        .create_zone("payroll", Tenant::Application)
        .expect("a zone");
    // Their zone of that name moves through revisions, and is deleted.
    let held = catalog.create_zone("payroll", theirs).expect("their own");
    assert_ne!(held.id, mine.id);
    let renamed = catalog
        .rename_zone(theirs, &Selector::Id(held.id.clone()), "payroll-eu")
        .expect("renamed");
    catalog
        .rename_zone(theirs, &Selector::Id(renamed.id.clone()), "payroll")
        .expect("renamed back");
    assert!(matches!(
        catalog.create_zone("payroll", theirs),
        Err(CatalogError::NameTaken { .. })
    ));
    catalog
        .rename_zone(Tenant::Application, &Selector::parse("payroll"), "payroll")
        .expect("a rename to its own name, in its own tenant");
    let other = catalog
        .create_zone("billing", Tenant::Application)
        .expect("another of mine");
    catalog
        .rename_zone(
            Tenant::Application,
            &Selector::Id(other.id.clone()),
            "payroll-eu",
        )
        .expect("a name another tenant held is free in mine");
    // A name only another tenant ever held starts at the first revision.
    let fresh = catalog
        .create_zone(
            "payroll",
            Tenant::parse("0198f2aa-0000-7000-8000-0000000000bb").expect("a tenant"),
        )
        .expect("a third tenant's");
    assert_eq!(fresh.revision, FIRST_REVISION);
    assert_eq!(
        catalog
            .get_zone(theirs, &Selector::parse("payroll"))
            .expect("found by its name in its tenant")
            .id,
        held.id
    );
    assert_eq!(
        catalog
            .get_zone(Tenant::Application, &Selector::parse("payroll"))
            .expect("found by its name in its tenant")
            .id,
        mine.id
    );
}

fn names_are_unique_in_their_scope(catalog: &dyn Catalog) {
    catalog
        .create_zone("alpha", Tenant::Application)
        .expect("a zone");
    catalog
        .create_zone("beta", Tenant::Application)
        .expect("another");
    assert!(matches!(
        catalog.create_zone("alpha", Tenant::Application),
        Err(CatalogError::NameTaken { .. })
    ));
    assert!(matches!(
        catalog.rename_zone(Tenant::Application, &Selector::parse("beta"), "alpha"),
        Err(CatalogError::NameTaken { .. })
    ));
    let alpha = Selector::parse("alpha");
    catalog
        .create_ledger(Tenant::Application, &alpha, "policies")
        .expect("a ledger in alpha");
    assert!(matches!(
        catalog.create_ledger(Tenant::Application, &alpha, "policies"),
        Err(CatalogError::NameTaken { .. })
    ));
    catalog
        .create_ledger(Tenant::Application, &Selector::parse("beta"), "policies")
        .expect("the same name in another zone is another ledger");
    catalog
        .create_ledger(Tenant::Application, &alpha, "rules")
        .expect("a second");
    assert!(matches!(
        catalog.rename_ledger(
            Tenant::Application,
            &alpha,
            &Selector::parse("rules"),
            "policies"
        ),
        Err(CatalogError::NameTaken { .. })
    ));
    assert_eq!(
        catalog
            .list_zones(Tenant::Application)
            .expect("listed")
            .len(),
        2
    );
    assert_eq!(
        catalog
            .list_ledgers(Tenant::Application, &alpha)
            .expect("listed")
            .len(),
        2
    );
}

fn a_zone_holding_ledgers_is_kept(catalog: &dyn Catalog) {
    let zone = Selector::parse("keeper");
    catalog
        .create_zone("keeper", Tenant::Application)
        .expect("a zone");
    catalog
        .create_ledger(Tenant::Application, &zone, "held")
        .expect("a ledger");
    assert!(matches!(
        catalog.delete_zone(Tenant::Application, &zone),
        Err(CatalogError::NotEmpty { ledgers: 1, .. })
    ));
    catalog
        .get_zone(Tenant::Application, &zone)
        .expect("the zone is kept");
    catalog
        .delete_ledger(Tenant::Application, &zone, &Selector::parse("held"))
        .expect("the ledger goes first");
    catalog
        .delete_zone(Tenant::Application, &zone)
        .expect("then the zone");
}

/// BUG-0484: the holdings are the zones and ledgers the lists name, a deletion included.
fn holdings_count_what_is_held(catalog: &dyn Catalog) {
    assert_eq!(catalog.holdings().expect("counted"), (0, 0));
    for (zone, ledgers) in [("north", 3), ("south", 0), ("east", 2)] {
        catalog
            .create_zone(zone, Tenant::Application)
            .expect("a zone");
        for at in 0..ledgers {
            catalog
                .create_ledger(
                    Tenant::Application,
                    &Selector::parse(zone),
                    &format!("ledger-{at}"),
                )
                .expect("a ledger");
        }
    }
    assert_eq!(catalog.holdings().expect("counted"), (3, 5));
    catalog
        .delete_ledger(
            Tenant::Application,
            &Selector::parse("north"),
            &Selector::parse("ledger-0"),
        )
        .expect("deleted");
    catalog
        .delete_zone(Tenant::Application, &Selector::parse("south"))
        .expect("deleted");
    assert_eq!(catalog.holdings().expect("counted"), (2, 4));
}

fn records_are_listed_as_created(catalog: &dyn Catalog) {
    for name in ["first", "second", "third"] {
        catalog
            .create_zone(name, Tenant::Application)
            .expect("a zone");
    }
    let listed: Vec<String> = catalog
        .list_zones(Tenant::Application)
        .expect("listed")
        .into_iter()
        .map(|zone| zone.name)
        .collect();
    assert_eq!(listed, ["first", "second", "third"]);
    let zone = Selector::parse("second");
    for name in ["policies", "rules", "audit"] {
        catalog
            .create_ledger(Tenant::Application, &zone, name)
            .expect("a ledger");
    }
    let listed: Vec<String> = catalog
        .list_ledgers(Tenant::Application, &zone)
        .expect("listed")
        .into_iter()
        .map(|ledger| ledger.name)
        .collect();
    assert_eq!(listed, ["policies", "rules", "audit"]);
    assert!(
        catalog
            .list_ledgers(Tenant::Application, &Selector::parse("first"))
            .expect("listed")
            .is_empty(),
        "a zone lists its own ledgers"
    );
}

fn a_revision_starts_at_1_and_moves(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone_with(
            "delivery",
            Tenant::Application,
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
        (FIRST_REVISION, Some("op-1"))
    );
    let id = Selector::Id(zone.id.clone());
    let renamed = catalog
        .rename_zone_with(Tenant::Application, &id, "delivery-eu", &at(1, "op-2"))
        .expect("renamed");
    assert_eq!(
        (renamed.revision, renamed.operation.as_deref()),
        (2, Some("op-2"))
    );
    let ledger = catalog
        .create_ledger(Tenant::Application, &id, "policies")
        .expect("a ledger");
    assert_eq!((ledger.revision, ledger.operation), (FIRST_REVISION, None));
    let ledger = catalog
        .rename_ledger_with(
            Tenant::Application,
            &id,
            &Selector::Id(ledger.id),
            "audit",
            &at(1, "op-3"),
        )
        .expect("renamed");
    assert_eq!(
        (ledger.revision, ledger.operation.as_deref()),
        (2, Some("op-3"))
    );
    // What a change answered is what is read afterwards.
    assert_eq!(
        catalog.get_zone(Tenant::Application, &id).expect("read"),
        renamed
    );
    assert_eq!(
        catalog
            .get_ledger(Tenant::Application, &id, &Selector::parse("audit"))
            .expect("read"),
        ledger
    );
}

fn a_stale_revision_changes_nothing(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("a zone");
    let zone_id = Selector::Id(zone.id.clone());
    let ledger = catalog
        .create_ledger(Tenant::Application, &zone_id, "policies")
        .expect("a ledger");
    let ledger_id = Selector::Id(ledger.id.clone());
    let stale = at(7, "op-x");
    for refused in [
        catalog
            .rename_zone_with(Tenant::Application, &zone_id, "elsewhere", &stale)
            .err(),
        catalog
            .delete_zone_with(Tenant::Application, &zone_id, &stale)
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
            .rename_ledger_with(Tenant::Application, &zone_id, &ledger_id, "audit", &stale)
            .err(),
        catalog
            .delete_ledger_with(Tenant::Application, &zone_id, &ledger_id, &stale)
            .err(),
        catalog
            .set_ledger_state_with(
                Tenant::Application,
                &zone_id,
                &ledger_id,
                LedgerState::Archived,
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
            .get_zone(Tenant::Application, &zone_id)
            .expect("kept"),
        zone
    );
    assert_eq!(
        catalog
            .get_ledger(Tenant::Application, &zone_id, &ledger_id)
            .expect("kept"),
        ledger
    );
}

/// BUG-0146: a zone renamed onto the name of a deleted zone takes its ledgers' paths above every
/// revision a ledger reached under them, so a change read from a deleted ledger, addressed by the
/// names, is a conflict on the ledger that now holds them, never applied to it.
fn a_zone_renamed_onto_a_deleted_zones_name_raises_its_ledgers(catalog: &dyn Catalog) {
    let gone = catalog
        .create_zone("north", Tenant::Application)
        .expect("a zone");
    let gone_id = Selector::Id(gone.id.clone());
    let read = catalog
        .create_ledger(Tenant::Application, &gone_id, "payments")
        .expect("a ledger");
    catalog
        .delete_ledger_with(
            Tenant::Application,
            &gone_id,
            &Selector::Id(read.id.clone()),
            &at(1, "op-1"),
        )
        .expect("the ledger deleted");
    catalog
        .delete_zone_with(Tenant::Application, &gone_id, &at(gone.revision, "op-2"))
        .expect("the zone deleted");
    let zone = catalog
        .create_zone("south", Tenant::Application)
        .expect("another zone");
    let zone_id = Selector::Id(zone.id.clone());
    let held = catalog
        .create_ledger(Tenant::Application, &zone_id, "payments")
        .expect("its ledger");
    let untouched = catalog
        .create_ledger(Tenant::Application, &zone_id, "billing")
        .expect("another");
    catalog
        .rename_zone_with(
            Tenant::Application,
            &zone_id,
            "north",
            &at(zone.revision, "op-3"),
        )
        .expect("renamed onto the deleted zone's name");
    let refused = catalog
        .set_ledger_state_with(
            Tenant::Application,
            &Selector::Name("north".to_owned()),
            &Selector::Name("payments".to_owned()),
            LedgerState::Archived,
            &at(read.revision, "op-4"),
        )
        .err();
    assert!(
        matches!(
            refused,
            Some(CatalogError::RevisionConflict { kind: "ledger", .. })
        ),
        "{refused:?}"
    );
    let moved = catalog
        .get_ledger(
            Tenant::Application,
            &zone_id,
            &Selector::Id(held.id.clone()),
        )
        .expect("kept");
    assert!(moved.revision > read.revision, "{moved:?}");
    assert_eq!(moved.state, LedgerState::Active);
    assert_eq!(
        catalog
            .get_ledger(
                Tenant::Application,
                &zone_id,
                &Selector::Id(untouched.id.clone())
            )
            .expect("kept")
            .revision,
        untouched.revision,
        "a path no ledger held keeps its revision"
    );
}

fn a_deleted_ledger_leaves_a_tombstone(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("a zone");
    let zone_id = Selector::Id(zone.id.clone());
    let ledger = catalog
        .create_ledger(Tenant::Application, &zone_id, "policies")
        .expect("a ledger");
    assert_eq!(
        catalog
            .ledger_tombstone(Tenant::Application, &zone.id, &ledger.id)
            .expect("read"),
        None
    );
    let deleted = catalog
        .delete_ledger_with(
            Tenant::Application,
            &zone_id,
            &Selector::Name("policies".to_owned()),
            &at(1, "op-delete"),
        )
        .expect("deleted");
    assert_eq!(deleted.id, ledger.id);

    let tombstone = catalog
        .ledger_tombstone(Tenant::Application, &zone.id, &ledger.id)
        .expect("read")
        .expect("a tombstone");
    assert_eq!(tombstone.id, ledger.id);
    assert_eq!(tombstone.zone_id.as_deref(), Some(zone.id.as_str()));
    assert_eq!(tombstone.name, "policies");
    assert_eq!(tombstone.revision, 1);
    assert_eq!(tombstone.operation.as_deref(), Some("op-delete"));
    assert!(matches!(
        catalog.get_ledger(
            Tenant::Application,
            &zone_id,
            &Selector::Id(ledger.id.clone())
        ),
        Err(CatalogError::NotFound { .. })
    ));
    assert!(
        catalog
            .list_ledgers(Tenant::Application, &zone_id)
            .expect("listed")
            .is_empty()
    );
    // What is no id names no tombstone.
    assert_eq!(
        catalog
            .ledger_tombstone(Tenant::Application, &zone.id, "../x")
            .expect("read"),
        None
    );
    assert_eq!(
        catalog
            .zone_tombstone(Tenant::Application, "delivery")
            .expect("read"),
        None
    );

    // The name is free again, under an id that is not the deleted one.
    let again = catalog
        .create_ledger(Tenant::Application, &zone_id, "policies")
        .expect("created again");
    assert_ne!(again.id, ledger.id);
    assert!(
        catalog
            .ledger_tombstone(Tenant::Application, &zone.id, &ledger.id)
            .expect("read")
            .is_some(),
        "the tombstone stays"
    );
}

fn a_deleted_zone_leaves_a_tombstone(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("a zone");
    let id = Selector::Id(zone.id.clone());
    let ledger = catalog
        .create_ledger(Tenant::Application, &id, "policies")
        .expect("a ledger");
    catalog
        .delete_ledger(Tenant::Application, &id, &Selector::Id(ledger.id.clone()))
        .expect("the ledger deleted");
    assert_eq!(
        catalog
            .zone_tombstone(Tenant::Application, &zone.id)
            .expect("read"),
        None
    );
    catalog
        .delete_zone_with(Tenant::Application, &id, &at(1, "op-delete"))
        .expect("an emptied zone is deleted");
    let tombstone = catalog
        .zone_tombstone(Tenant::Application, &zone.id)
        .expect("read")
        .expect("a tombstone");
    assert_eq!(
        (
            tombstone.id.as_str(),
            tombstone.name.as_str(),
            tombstone.zone_id,
            tombstone.operation.as_deref()
        ),
        (zone.id.as_str(), "delivery", None, Some("op-delete"))
    );
    assert!(matches!(
        catalog.get_zone(Tenant::Application, &id),
        Err(CatalogError::NotFound { .. })
    ));
    assert!(
        catalog
            .ledger_tombstone(Tenant::Application, &zone.id, &ledger.id)
            .expect("read")
            .is_some(),
        "its ledgers' tombstones stay"
    );
    let again = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("created again");
    assert_ne!(again.id, zone.id);
}

fn a_ledger_is_archived_and_restored(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("a zone");
    let (zone, ledger) = (Selector::Id(zone.id), Selector::Name("policies".to_owned()));
    let created = catalog
        .create_ledger(Tenant::Application, &zone, "policies")
        .expect("a ledger");
    assert_eq!(created.state, LedgerState::Active);
    let archived = catalog
        .set_ledger_state_with(
            Tenant::Application,
            &zone,
            &ledger,
            LedgerState::Archived,
            &at(1, "op-1"),
        )
        .expect("archived");
    assert_eq!(
        (archived.state, archived.revision),
        (LedgerState::Archived, 2)
    );
    assert!(matches!(
        catalog.set_ledger_state_with(
            Tenant::Application,
            &zone,
            &ledger,
            LedgerState::Active,
            &at(1, "op-2")
        ),
        Err(CatalogError::RevisionConflict { current: 2, .. })
    ));
    assert_eq!(
        catalog
            .get_ledger(Tenant::Application, &zone, &ledger)
            .expect("read"),
        archived,
        "unchanged by the conflict"
    );
    // A state it is already in changes nothing: no revision moves.
    let again = catalog
        .set_ledger_state_with(
            Tenant::Application,
            &zone,
            &ledger,
            LedgerState::Archived,
            &at(2, "op-3"),
        )
        .expect("archived already");
    assert_eq!(again, archived);
    let restored = catalog
        .set_ledger_state_with(
            Tenant::Application,
            &zone,
            &ledger,
            LedgerState::Active,
            &at(2, "op-4"),
        )
        .expect("restored");
    assert_eq!(
        (restored.state, restored.revision),
        (LedgerState::Active, 3)
    );
}

fn a_provenance_is_kept_from_creation(catalog: &dyn Catalog) {
    let zone = catalog
        .create_zone("target", Tenant::Application)
        .expect("a zone");
    let zone = Selector::Id(zone.id);
    let provenance = Provenance {
        manifest_digest: format!("sha256:{}", "ab".repeat(32)),
        source_host_id: "11".repeat(16),
        source_zone_id: "01a00000-0000-7000-8000-00000000000a".to_owned(),
        source_ledger_id: "01a00000-0000-7000-8000-00000000000b".to_owned(),
        exported_at: 1_800_000_000,
        heads: vec![ImportedHead {
            r#ref: "main".to_owned(),
            head: format!("sha256:{}", "cd".repeat(32)),
        }],
    };
    let created = catalog
        .create_ledger_with(
            Tenant::Application,
            &zone,
            "release",
            &Write {
                expected_revision: None,
                operation: Some("op-import"),
                provenance: Some(&provenance),
                fence: None,
            },
        )
        .expect("created");
    assert_eq!(created.provenance.as_ref(), Some(&provenance));
    let renamed = catalog
        .rename_ledger(
            Tenant::Application,
            &zone,
            &Selector::Id(created.id.clone()),
            "release-eu",
        )
        .expect("renamed");
    assert_eq!(
        renamed.provenance.as_ref(),
        Some(&provenance),
        "a change keeps it"
    );
    assert_eq!(
        catalog
            .get_ledger(Tenant::Application, &zone, &Selector::Id(created.id))
            .expect("read")
            .provenance,
        Some(provenance)
    );
    let plain = catalog
        .create_ledger(Tenant::Application, &zone, "policies")
        .expect("created");
    assert_eq!(plain.provenance, None);
}

fn zones_created_together_are_one(catalog: &Arc<dyn Catalog>) {
    let racing = Arc::clone(catalog);
    let answers = together(move |_| racing.create_zone("contested", Tenant::Application));
    let created: Vec<_> = answers
        .iter()
        .filter_map(|answer| answer.as_ref().ok())
        .collect();
    assert_eq!(created.len(), 1, "one name, one zone: {answers:?}");
    for answer in &answers {
        assert!(
            matches!(answer, Ok(_) | Err(CatalogError::NameTaken { .. })),
            "{answer:?}"
        );
    }
    let listed = catalog.list_zones(Tenant::Application).expect("listed");
    assert_eq!(listed.len(), 1);
    assert_eq!(&listed[0], created[0]);
}

fn ledgers_created_together_are_one(catalog: &Arc<dyn Catalog>) {
    let zone = Selector::Id(
        catalog
            .create_zone("delivery", Tenant::Application)
            .expect("a zone")
            .id,
    );
    let (racing, within) = (Arc::clone(catalog), zone.clone());
    let answers =
        together(move |_| racing.create_ledger(Tenant::Application, &within, "contested"));
    let created: Vec<_> = answers
        .iter()
        .filter_map(|answer| answer.as_ref().ok())
        .collect();
    assert_eq!(created.len(), 1, "one name, one ledger: {answers:?}");
    for answer in &answers {
        assert!(
            matches!(answer, Ok(_) | Err(CatalogError::NameTaken { .. })),
            "{answer:?}"
        );
    }
    let listed = catalog
        .list_ledgers(Tenant::Application, &zone)
        .expect("listed");
    assert_eq!(listed.len(), 1);
    assert_eq!(&listed[0], created[0]);
}

fn changes_together_apply_once(catalog: &Arc<dyn Catalog>) {
    let zone = catalog
        .create_zone("delivery", Tenant::Application)
        .expect("a zone");
    let id = Selector::Id(zone.id);
    let (racing, held) = (Arc::clone(catalog), id.clone());
    let answers = together(move |caller| {
        racing.rename_zone_with(
            Tenant::Application,
            &held,
            &format!("delivery-{caller}"),
            &Write {
                expected_revision: Some(FIRST_REVISION),
                operation: None,
                provenance: None,
                fence: None,
            },
        )
    });
    let applied: Vec<_> = answers
        .iter()
        .filter_map(|answer| answer.as_ref().ok())
        .collect();
    assert_eq!(applied.len(), 1, "one revision, one change: {answers:?}");
    for answer in &answers {
        assert!(
            matches!(
                answer,
                Ok(_) | Err(CatalogError::RevisionConflict { current: 2, .. })
            ),
            "{answer:?}"
        );
    }
    assert_eq!(
        &catalog.get_zone(Tenant::Application, &id).expect("read"),
        applied[0]
    );
    assert_eq!(applied[0].revision, 2);
}
