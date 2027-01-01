// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's runtime governance (`req1-iam-community.md` Configuration and runtime
//! state, Tenants on the volume): its tables, each of items keyed by text, with a revision that
//! rises with every change and a revision per tenant.
//!
//! | Here         | What                                                              |
//! | ------------ | ----------------------------------------------------------------- |
//! | [`Item`]     | what a table holds: its key, its tenant, the terms it is found by |
//! | [`Table`]    | the contract every backend keeps                                  |
//! | [`files`]    | the file backend: journals on the volume, one frame a change      |
//! | [`postgres`] | the PostgreSQL backend: a row an item, its terms beside it        |
//! | [`suite`]    | the conformance suite both backends pass                          |
//!
//! A table is of one of two kinds, fixed when it is opened:
//!
//! | Kind            | Holds                                       | On a volume, below `data/`          | On PostgreSQL                          |
//! | --------------- | ------------------------------------------- | ----------------------------------- | -------------------------------------- |
//! | the space's own | items of no tenant, [`Item::tenant`] `None` | `<group>/<table>/journal/`          | `permguard_authority_state`, by store  |
//! | the tenants'    | each item under its tenant                  | `tenants/<tenant>/<table>/journal/` | a table of `0001`, `tenant` in its key |
//!
//! | Rule of the contract                                          | Where               |
//! | ------------------------------------------------------------- | ------------------- |
//! | one change is all of its items or none of them                | [`Table::change`]   |
//! | the revision rises by one with every change, never else       | [`Table::change`]   |
//! | the revision of each tenant a change touches rises by one     | [`Table::change`]   |
//! | an item is filed under its tenant, and never moves to another | [`Table::change`]   |
//! | an item is found by every term it names, and by no other      | [`Table::matching`] |
//! | a tenant's data is removed whole, never the revision          | [`Table::remove_tenant`] |
//!
//! No file decides what lives here: only the Authority Plane's API, and the offline bootstrap,
//! change a table.

use std::collections::BTreeMap;

use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::{Applying, Domain, Observed};
use permguard_host_core::ids::OperationId;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::ports::Heavy;

pub mod files;
pub mod postgres;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

/// What a table holds.
pub trait Item: Clone + Serialize + DeserializeOwned + Send + Sync + std::fmt::Debug {
    /// The key it is held under: one item a key, whatever its tenant.
    fn key(&self) -> String;
    /// The tenant whose data it is, filed under `tenants/<tenant>/`; `None` for the space's own
    /// state, kept at the space's root.
    fn tenant(&self) -> Option<Tenant>;
    /// The terms it is found by.
    fn terms(&self) -> Vec<String>;
    /// Its type, `administration` or `application`, for an identity in a pool or a source of
    /// `platform`: a column of its row on PostgreSQL beside the item stored whole; none for any
    /// other item.
    fn tenant_type(&self) -> Option<permguard_core::identifier::TenantType> {
        None
    }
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
    /// The item's tenant: `None` in a table of the space's own state.
    pub tenant: Option<Tenant>,
    /// `None` removes the item.
    pub item: Option<T>,
}

impl<T: Item> Written<T> {
    /// `item`, written under its key.
    pub fn put(item: T) -> Self {
        Self {
            key: item.key(),
            tenant: item.tenant(),
            item: Some(item),
        }
    }

    /// The item under `key` of `tenant`, removed.
    pub fn removed(key: impl Into<String>, tenant: Option<Tenant>) -> Self {
        Self {
            key: key.into(),
            tenant,
            item: None,
        }
    }
}

/// Everything a table holds, as an import carries it to another backend at rest (iteration 03,
/// WP-27.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported<T> {
    pub revision: u64,
    /// Each tenant's revision.
    pub tenants: BTreeMap<Tenant, u64>,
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
/// its thread is part of it: a token reads in its own transaction, and a change writes in the
/// operation's, each in its turn ([`crate::issuing`]).
pub trait Table<T: Item>: Send + Sync + std::fmt::Debug {
    /// The table's revision: zero before its first change.
    fn revision(&self) -> Result<u64, StateError>;

    /// The revision of `tenant`'s items: zero before their first change, and always in a table of
    /// the space's own state.
    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, StateError>;

    /// Every item, by key.
    fn all(&self) -> Result<Vec<T>, StateError>;

    /// Every item of `tenant`, by key: a read of one tenant reads no other's.
    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<T>, StateError>;

    /// The item under `key`.
    fn get(&self, key: &str) -> Result<Option<T>, StateError>;

    /// Every item that names one of `terms`.
    fn matching(&self, terms: &[String]) -> Result<Vec<T>, StateError>;

    /// Writes `items` in one change, inside the operation `applying` names when one does: the
    /// table's revision rises by one, and the revision of each tenant it touches by one. An item
    /// of the kind the table does not hold, of a tenant in a table of the space's own state or of
    /// none in a table of the tenants', or under a key another tenant holds, refuses the change.
    /// Answers the revisions it left.
    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        items: Vec<Written<T>>,
        by: &str,
        now: u64,
    ) -> Result<Revised, StateError>;

    /// Whether the table takes `items` in one change: none, or what they weigh and the most it
    /// takes. Only a volume bounds one, by the frame it journals.
    fn past_one_change(&self, items: &[Written<T>]) -> Result<Option<Heavy>, StateError> {
        let _ = items;
        Ok(None)
    }

    /// The revision `operation_id` produced and what it named, when the table holds it: what
    /// recovery of the mutation journal reads.
    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, StateError>;

    /// Removes `tenant`'s data whole, its items with it, once a deletion of the tenant has removed
    /// or retired them (`req1-iam-community.md` Tenants on the volume, deleting a tenant): its
    /// directory on a volume, its rows on PostgreSQL. No revision goes back. Answers whether the
    /// table held anything of the tenant; a table of the space's own state holds no tenant's.
    fn remove_tenant(&self, tenant: Tenant) -> Result<bool, StateError>;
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

/// The tenants a change touches, each once.
fn tenants<T>(items: &[Written<T>]) -> Vec<Tenant> {
    items
        .iter()
        .filter_map(|written| written.tenant)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Refuses a change that writes nothing, or an item of the kind the table does not hold: of a
/// tenant in a table of the space's own state (`of_tenants` false), of none in a table of the
/// tenants', or whose tenant is not the one it is written under.
fn placed<T: Item>(items: &[Written<T>], of_tenants: bool) -> Result<(), StateError> {
    if items.is_empty() {
        return Err(StateError::Invalid(
            "a change writes at least one item".into(),
        ));
    }
    for written in items {
        if written.tenant.is_some() != of_tenants {
            return Err(StateError::Invalid(format!(
                "`{}` is {}: this table holds {}",
                written.key,
                if written.tenant.is_some() {
                    "a tenant's"
                } else {
                    "the space's own"
                },
                if of_tenants {
                    "each tenant's items"
                } else {
                    "the space's own items"
                }
            )));
        }
        if let Some(item) = &written.item
            && (item.tenant() != written.tenant || item.key() != written.key)
        {
            return Err(StateError::Invalid(format!(
                "`{}` is written under another key or tenant than its own",
                written.key
            )));
        }
    }
    Ok(())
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
