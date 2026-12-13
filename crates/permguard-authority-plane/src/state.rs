// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's runtime governance (`req1-iam-community.md` Configuration and runtime
//! state): the rights table and the trusted authorities, each a table of items keyed by text,
//! with a revision that rises with every change and a revision per owner.
//!
//! | Here             | What                                                                  |
//! | ---------------- | --------------------------------------------------------------------- |
//! | [`Item`]         | what a table holds: its key, its owner, the terms it is found by     |
//! | [`Table`]        | the contract every backend keeps                                      |
//! | [`files`]        | the file backend: one journal on the volume, one frame a change       |
//! | [`postgres`]     | the PostgreSQL backend: a row an item, a row a term                   |
//! | [`suite`]        | the conformance suite both backends pass                              |
//!
//! | Rule of the contract                                       | Where              |
//! | ---------------------------------------------------------- | ------------------ |
//! | one change is all of its items or none of them             | [`Table::change`]  |
//! | the revision rises by one with every change, never else    | [`Table::change`]  |
//! | the revision of each owner a change touches rises by one   | [`Table::change`]  |
//! | an item is found by every term it names, and by no other   | [`Table::matching`] |
//!
//! No file decides what lives here: only the Authority Plane's API, and the offline bootstrap,
//! change a table.

use std::collections::BTreeMap;

use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::{Applying, Domain, Observed};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub mod files;
pub mod postgres;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

/// The owner of what the platform holds, beside each tenant.
pub const PLATFORM: &str = "platform";

/// What a table holds.
pub trait Item: Clone + Serialize + DeserializeOwned + Send + Sync + std::fmt::Debug {
    /// The key it is held under: one item a key.
    fn key(&self) -> String;
    /// Its owner: [`PLATFORM`] or a tenant.
    fn owner(&self) -> String;
    /// The terms it is found by: its key for an entry, its prefixes for an authority.
    fn terms(&self) -> Vec<String>;
}

/// What a store refuses, and what it could not do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// What the change would write is not valid.
    Invalid(String),
    /// The store did not answer, or what it holds does not read: nothing is known of the change.
    Unavailable(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(detail) | Self::Unavailable(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for StateError {}

/// One item a change writes, or removes.
#[derive(Debug, Clone)]
pub struct Written<T> {
    pub key: String,
    pub owner: String,
    /// `None` removes the item.
    pub item: Option<T>,
}

impl<T: Item> Written<T> {
    /// `item`, written under its key.
    pub fn put(item: T) -> Self {
        Self {
            key: item.key(),
            owner: item.owner(),
            item: Some(item),
        }
    }
}

/// Everything a table holds, as an import carries it to another backend at rest (iteration 03,
/// WP-27.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported<T> {
    pub revision: u64,
    /// Each owner's revision.
    pub owners: BTreeMap<String, u64>,
    pub items: Vec<T>,
    /// The revision each operation produced and what it named.
    pub operations: Vec<(OperationId, u64, String)>,
}

/// The revisions a change left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revised {
    /// The table's revision after it.
    pub revision: u64,
}

/// One table of the Authority Plane's state.
///
/// A read answers what a committed change left. On PostgreSQL a call inside a unit of work of
/// its thread is part of it: the token's transaction reads the table it holds the revision row
/// for, and a change writes in the operation's.
pub trait Table<T: Item>: Send + Sync + std::fmt::Debug {
    /// The table's revision: zero before its first change.
    fn revision(&self) -> Result<u64, StateError>;

    /// The revision of `owner`: zero before its first change.
    fn owner_revision(&self, owner: &str) -> Result<u64, StateError>;

    /// Every item, by key.
    fn all(&self) -> Result<Vec<T>, StateError>;

    /// The item under `key`.
    fn get(&self, key: &str) -> Result<Option<T>, StateError>;

    /// Every item that names one of `terms`.
    fn matching(&self, terms: &[String]) -> Result<Vec<T>, StateError>;

    /// Writes `items` in one change, inside the operation `applying` names when one does: the
    /// table's revision rises by one, and the revision of each owner it touches by one. Answers
    /// the revisions it left.
    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        items: Vec<Written<T>>,
        by: &str,
        now: u64,
    ) -> Result<Revised, StateError>;

    /// The revision `operation_id` produced and what it named, when the table holds it: what
    /// recovery of the mutation journal reads.
    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, StateError>;
}

/// A table, as recovery of the mutation journal sees it.
pub struct Recovering<'a, T: Item> {
    pub domain: &'static str,
    pub table: &'a dyn Table<T>,
}

impl<T: Item> Domain for Recovering<'_, T> {
    fn name(&self) -> &'static str {
        self.domain
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        _target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        Ok(self
            .table
            .operation(operation_id)
            .map_err(|error| error.to_string())?
            .map(|(revision, named)| Observed {
                revision,
                target: Some(named),
            }))
    }
}

/// The owners a change touches, each once.
fn owners<T>(items: &[Written<T>]) -> Vec<String> {
    items
        .iter()
        .map(|written| written.owner.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// What a change names, for recovery: its first key.
fn named<T>(items: &[Written<T>]) -> String {
    items
        .first()
        .map(|written| written.key.clone())
        .unwrap_or_default()
}

/// The items `held` holds, after `items` are written.
fn applied<T: Clone>(held: &mut BTreeMap<String, T>, items: &[Written<T>]) {
    for written in items {
        match &written.item {
            Some(item) => {
                held.insert(written.key.clone(), item.clone());
            }
            None => {
                held.remove(&written.key);
            }
        }
    }
}
