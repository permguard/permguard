// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The highest number each thing a removed space published had reached, which a space added since
//! publishes above.
//!
//! Every Host keeps the epoch of each key set of its Authority Plane, and the revision of the
//! document it published, and refuses a lower one as a rollback, and the same one with another
//! content as a conflict. It keeps them by the name of the set or of the document, under the
//! identity of the Host that publishes: a plane id is no part of it. So a space removed and another
//! added in its place begin no number again.
//!
//! | A name                                  | Its number           |
//! | --------------------------------------- | -------------------- |
//! | the kind of a ring, `authority.tokens`  | the ring's epoch     |
//! | a document, `identity-sources`          | its `revision`       |
//!
//! They are kept with the registry of the spaces, in the write that takes the space out of it, and
//! recorded with the removal, so `restore reconcile` puts them back. A clone is another Host and
//! has none of them.

use std::collections::BTreeMap;

use permguard_host_core::records::{Labelled, uint};
use permguard_objects::cbor::Value;

/// The longest name.
const MAX_NAME_BYTES: usize = 64;

/// The highest number published under each name by the spaces the Host removed: never 0, a name
/// that is not here having none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Floors(BTreeMap<String, u64>);

impl Floors {
    /// The highest number published under `name`, 0 for none.
    pub fn of(&self, name: &str) -> u64 {
        self.0.get(name).copied().unwrap_or_default()
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every name with its number, in the order of the names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0
            .iter()
            .map(|(name, highest)| (name.as_str(), *highest))
    }

    /// Notes that `highest` was published under `name`: the greater of it and what is held stays.
    pub fn raise(&mut self, name: &str, highest: u64) {
        if highest > self.of(name) {
            self.0.insert(name.to_owned(), highest);
        }
    }

    /// Notes everything `others` hold.
    pub fn merge(&mut self, others: &Self) {
        for (name, highest) in others.iter() {
            self.raise(name, highest);
        }
    }

    /// Adds `name` as a store read it back: refused when it is no name, is held already or has no
    /// number, which [`Floors::raise`] never leaves.
    pub fn read(&mut self, name: String, highest: u64) -> Result<(), String> {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || highest == 0 {
            return Err(format!(
                "`{name}` was published at {highest}, which no space does"
            ));
        }
        match self.0.insert(name, highest) {
            None => Ok(()),
            Some(_) => Err("a name has two highest numbers".to_owned()),
        }
    }

    /// The text a record carries them as: a JSON object, a name and its number.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(&self.0).map_err(|error| error.to_string())
    }

    /// Reads what [`Floors::to_json`] wrote.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let read: BTreeMap<String, u64> =
            serde_json::from_str(text).map_err(|error| error.to_string())?;
        let mut floors = Self::default();
        for (name, highest) in read {
            floors.read(name, highest)?;
        }
        Ok(floors)
    }

    /// The entry of the registry's file they are kept in.
    pub(super) fn encode(&self) -> Result<Value, String> {
        self.iter()
            .map(|(name, highest)| {
                let highest = uint(highest).map_err(|error| error.to_string())?;
                Ok(Value::Map(vec![
                    (Value::Int(1), Value::Text(name.to_owned())),
                    (Value::Int(2), highest),
                ]))
            })
            .collect::<Result<Vec<_>, String>>()
            .map(Value::Array)
    }

    /// Reads the entry [`Floors::encode`] made, refusing any other form: none, or names in another
    /// order.
    pub(super) fn decode(items: Vec<Value>) -> Result<Self, String> {
        let corrupt = |error: permguard_host_core::records::RecordError| error.to_string();
        let mut floors = Self::default();
        for item in items {
            let mut entry = Labelled::from_value(item, "a published number").map_err(corrupt)?;
            let name = entry.text(1).map_err(corrupt)?;
            let highest = entry.uint(2).map_err(corrupt)?;
            entry.finish().map_err(corrupt)?;
            if floors
                .0
                .keys()
                .next_back()
                .is_some_and(|last| *last >= name)
            {
                return Err(format!(
                    "the published number of `{name}` is out of its order"
                ));
            }
            floors.read(name, highest)?;
        }
        if floors.is_empty() {
            return Err("the registry holds an empty list of published numbers".to_owned());
        }
        Ok(floors)
    }
}
