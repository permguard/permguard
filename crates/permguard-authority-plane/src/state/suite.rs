// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`Table`]: every backend passes it, for both kinds of table
//! (`1-architecture/8` Store contracts).

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_core::identifier::Tenant;

use super::{Item, StateError, Table, Written};

/// An item of the suite.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Thing {
    pub key: String,
    pub tenant: Option<Tenant>,
    pub terms: Vec<String>,
}

impl Thing {
    pub fn new(key: &str, tenant: Option<Tenant>, terms: &[&str]) -> Self {
        Self {
            key: key.to_owned(),
            tenant,
            terms: terms.iter().map(|term| (*term).to_owned()).collect(),
        }
    }
}

impl Item for Thing {
    fn key(&self) -> String {
        self.key.clone()
    }

    fn tenant(&self) -> Option<Tenant> {
        self.tenant
    }

    fn terms(&self) -> Vec<String> {
        self.terms.clone()
    }
}

const ADMINISTRATION: Option<Tenant> = Some(Tenant::Administration);
const APPLICATION: Option<Tenant> = Some(Tenant::Application);

/// Runs the suite on tables `tenants` and `space` make, each empty: a table of the tenants' data
/// and one of the space's own state.
pub fn run(tenants: &dyn Fn() -> Arc<dyn Table<Thing>>, space: &dyn Fn() -> Arc<dyn Table<Thing>>) {
    revisions_rise_with_every_change(&*tenants());
    items_are_found_by_their_terms(&*tenants(), ADMINISTRATION);
    items_are_found_by_their_terms(&*space(), None);
    a_removal_forgets_the_item(&*tenants(), APPLICATION);
    a_removal_forgets_the_item(&*space(), None);
    each_tenant_reads_its_own(&*tenants());
    an_item_stays_in_its_kind_and_its_tenant(&*tenants(), &*space());
    a_tenant_removed_takes_its_data_never_the_revision(&*tenants(), &*space());
}

fn revisions_rise_with_every_change(table: &dyn Table<Thing>) {
    assert_eq!(table.revision().expect("read"), 0);
    assert_eq!(
        table.tenant_revision(Tenant::Administration).expect("read"),
        0
    );
    let revised = table
        .change(
            None,
            vec![
                Written::put(Thing::new("a", ADMINISTRATION, &["x"])),
                Written::put(Thing::new("b", APPLICATION, &["y"])),
            ],
            "suite",
            10,
        )
        .expect("one change");
    assert_eq!(revised.revision, 1, "one change, one revision");
    assert_eq!(
        table.tenant_revision(Tenant::Administration).expect("read"),
        1
    );
    assert_eq!(table.tenant_revision(Tenant::Application).expect("read"), 1);
    table
        .change(
            None,
            vec![Written::put(Thing::new("a", ADMINISTRATION, &["z"]))],
            "suite",
            11,
        )
        .expect("a second change");
    assert_eq!(table.revision().expect("read"), 2);
    assert_eq!(
        table.tenant_revision(Tenant::Administration).expect("read"),
        2
    );
    assert_eq!(
        table.tenant_revision(Tenant::Application).expect("read"),
        1,
        "a tenant the change does not touch keeps its revision"
    );
    assert!(matches!(
        table.change(None, Vec::new(), "suite", 12),
        Err(StateError::Invalid(_))
    ));
    assert_eq!(table.revision().expect("read"), 2);
}

fn items_are_found_by_their_terms(table: &dyn Table<Thing>, tenant: Option<Tenant>) {
    table
        .change(
            None,
            vec![
                Written::put(Thing::new("a", tenant, &["x", "y"])),
                Written::put(Thing::new("b", tenant, &["y"])),
                Written::put(Thing::new("c", tenant, &["z"])),
            ],
            "suite",
            10,
        )
        .expect("written");
    let mut found: Vec<String> = table
        .matching(&["y".to_owned()])
        .expect("read")
        .into_iter()
        .map(|thing| thing.key)
        .collect();
    found.sort();
    assert_eq!(found, vec!["a", "b"]);
    assert!(table.matching(&["w".to_owned()]).expect("read").is_empty());
    assert_eq!(table.all().expect("read").len(), 3);
    assert_eq!(
        table.get("c").expect("read"),
        Some(Thing::new("c", tenant, &["z"]))
    );
}

fn a_removal_forgets_the_item(table: &dyn Table<Thing>, tenant: Option<Tenant>) {
    table
        .change(
            None,
            vec![Written::put(Thing::new("a", tenant, &["x"]))],
            "suite",
            10,
        )
        .expect("written");
    table
        .change(None, vec![Written::removed("a", tenant)], "suite", 11)
        .expect("removed");
    assert_eq!(table.get("a").expect("read"), None);
    assert!(table.matching(&["x".to_owned()]).expect("read").is_empty());
    assert_eq!(table.revision().expect("read"), 2);
}

fn each_tenant_reads_its_own(table: &dyn Table<Thing>) {
    table
        .change(
            None,
            vec![
                Written::put(Thing::new("a", ADMINISTRATION, &["x"])),
                Written::put(Thing::new("b", APPLICATION, &["x"])),
                Written::put(Thing::new("c", APPLICATION, &[])),
            ],
            "suite",
            10,
        )
        .expect("written");
    let keys = |tenant| -> Vec<String> {
        table
            .of_tenant(tenant)
            .expect("read")
            .into_iter()
            .map(|thing| thing.key)
            .collect()
    };
    assert_eq!(keys(Tenant::Administration), ["a"]);
    assert_eq!(keys(Tenant::Application), ["b", "c"]);
}

fn an_item_stays_in_its_kind_and_its_tenant(tenants: &dyn Table<Thing>, space: &dyn Table<Thing>) {
    let refused = |table: &dyn Table<Thing>, items| {
        assert!(
            matches!(
                table.change(None, items, "suite", 10),
                Err(StateError::Invalid(_))
            ),
            "refused"
        );
    };
    refused(tenants, vec![Written::put(Thing::new("a", None, &[]))]);
    refused(
        space,
        vec![Written::put(Thing::new("a", ADMINISTRATION, &[]))],
    );
    tenants
        .change(
            None,
            vec![Written::put(Thing::new("a", ADMINISTRATION, &[]))],
            "suite",
            10,
        )
        .expect("written");
    refused(
        tenants,
        vec![Written::put(Thing::new("a", APPLICATION, &[]))],
    );
    refused(tenants, vec![Written::removed("a", APPLICATION)]);
    assert_eq!(
        tenants.revision().expect("read"),
        1,
        "a refusal changes nothing"
    );
    assert_eq!(
        tenants.get("a").expect("read"),
        Some(Thing::new("a", ADMINISTRATION, &[]))
    );
}

/// A tenant removed takes its items and nothing of another's; no revision goes back, the next
/// change rises past it, and a table of the space's own state holds no tenant to remove.
fn a_tenant_removed_takes_its_data_never_the_revision(
    tenants: &dyn Table<Thing>,
    space: &dyn Table<Thing>,
) {
    tenants
        .change(
            None,
            vec![
                Written::put(Thing::new("gone", APPLICATION, &["one"])),
                Written::put(Thing::new("kept", ADMINISTRATION, &["one"])),
            ],
            "suite",
            1,
        )
        .expect("written");
    let revision = tenants.revision().expect("read");
    assert!(tenants.remove_tenant(Tenant::Application).expect("removed"));
    assert_eq!(tenants.get("gone").expect("read"), None);
    assert!(
        tenants
            .of_tenant(Tenant::Application)
            .expect("read")
            .is_empty()
    );
    assert_eq!(
        tenants.matching(&["one".to_owned()]).expect("read"),
        [Thing::new("kept", ADMINISTRATION, &["one"])]
    );
    assert_eq!(tenants.revision().expect("read"), revision);
    assert!(
        !tenants
            .remove_tenant(Tenant::Application)
            .expect("nothing left")
    );
    let next = tenants
        .change(
            None,
            vec![Written::put(Thing::new("again", APPLICATION, &[]))],
            "suite",
            2,
        )
        .expect("written");
    assert_eq!(next.revision, revision + 1);
    assert!(matches!(
        space.remove_tenant(Tenant::Application),
        Err(StateError::Invalid(_))
    ));
}
