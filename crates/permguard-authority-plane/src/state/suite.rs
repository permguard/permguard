// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`Table`]: every backend passes it (`1-architecture/8` Store
//! contracts).

#![allow(clippy::expect_used)]

use std::sync::Arc;

use super::{Item, Table, Written};

/// An item of the suite.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Thing {
    pub key: String,
    pub owner: String,
    pub terms: Vec<String>,
}

impl Thing {
    pub fn new(key: &str, owner: &str, terms: &[&str]) -> Self {
        Self {
            key: key.to_owned(),
            owner: owner.to_owned(),
            terms: terms.iter().map(|term| (*term).to_owned()).collect(),
        }
    }
}

impl Item for Thing {
    fn key(&self) -> String {
        self.key.clone()
    }

    fn owner(&self) -> String {
        self.owner.clone()
    }

    fn terms(&self) -> Vec<String> {
        self.terms.clone()
    }
}

/// Runs the suite on tables `fresh` makes, each empty.
pub fn run(fresh: &dyn Fn() -> Arc<dyn Table<Thing>>) {
    revisions_rise_with_every_change(&*fresh());
    items_are_found_by_their_terms(&*fresh());
    a_removal_forgets_the_item(&*fresh());
}

fn revisions_rise_with_every_change(table: &dyn Table<Thing>) {
    assert_eq!(table.revision().expect("read"), 0);
    assert_eq!(table.owner_revision("platform").expect("read"), 0);
    let revised = table
        .change(
            None,
            vec![
                Written::put(Thing::new("a", "platform", &["x"])),
                Written::put(Thing::new("b", "application", &["y"])),
            ],
            "suite",
            10,
        )
        .expect("one change");
    assert_eq!(revised.revision, 1, "one change, one revision");
    assert_eq!(table.owner_revision("platform").expect("read"), 1);
    assert_eq!(table.owner_revision("application").expect("read"), 1);
    table
        .change(
            None,
            vec![Written::put(Thing::new("a", "platform", &["z"]))],
            "suite",
            11,
        )
        .expect("a second change");
    assert_eq!(table.revision().expect("read"), 2);
    assert_eq!(table.owner_revision("platform").expect("read"), 2);
    assert_eq!(
        table.owner_revision("application").expect("read"),
        1,
        "an owner the change does not touch keeps its revision"
    );
    assert!(table.change(None, Vec::new(), "suite", 12).is_err());
    assert_eq!(table.revision().expect("read"), 2);
}

fn items_are_found_by_their_terms(table: &dyn Table<Thing>) {
    table
        .change(
            None,
            vec![
                Written::put(Thing::new("a", "platform", &["x", "y"])),
                Written::put(Thing::new("b", "platform", &["y"])),
                Written::put(Thing::new("c", "platform", &["z"])),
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
        Some(Thing::new("c", "platform", &["z"]))
    );
}

fn a_removal_forgets_the_item(table: &dyn Table<Thing>) {
    table
        .change(
            None,
            vec![Written::put(Thing::new("a", "platform", &["x"]))],
            "suite",
            10,
        )
        .expect("written");
    table
        .change(
            None,
            vec![Written {
                key: "a".to_owned(),
                owner: "platform".to_owned(),
                item: None,
            }],
            "suite",
            11,
        )
        .expect("removed");
    assert_eq!(table.get("a").expect("read"), None);
    assert!(table.matching(&["x".to_owned()]).expect("read").is_empty());
    assert_eq!(table.revision().expect("read"), 2);
}
