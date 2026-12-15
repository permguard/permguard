// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A table on the file backend: one journal on the volume, one frame a change.
//!
//! ```text
//! spaces/<plane_id>/data/rights/journal/                the rights table
//! spaces/<plane_id>/data/rights/moves/journal/          the moves recorded against it
//! spaces/<plane_id>/data/trust/authorities/journal/     the trusted authorities
//! spaces/<plane_id>/data/trust/published/journal/       the published authorities' document
//! spaces/<plane_id>/data/trust/plans/journal/           the plans dual control approves
//! spaces/<plane_id>/data/trust/revocations/journal/     the Hosts revoked and the keys denied
//! spaces/<plane_id>/data/trust/successions/journal/     the Audit and Inventory Planes' successions
//! ```
//!
//! The space's own state is grouped as `req1-iam-community.md` Files on the volume names it:
//! `data/{rights, lists, trust}`, each table a directory below its group.
//!
//! A frame is a closed CBOR map with integer labels (`contracts/cbor/authority.json`):
//!
//! | Label | Member         | Type                                                     |
//! | ----- | -------------- | -------------------------------------------------------- |
//! | 1     | `revision`     | uint: the table's revision the change leaves             |
//! | 2     | `at`           | uint, seconds                                            |
//! | 3     | `by`           | text: who made it                                        |
//! | 4     | `operation_id` | bytes, 16, optional: the security mutation that made it  |
//! | 5     | `items`        | array of `{1 key, 2 owner, 3? value}`, `value` the item's JSON, absent for a removal |
//!
//! The journal is the truth and is replayed whole at open; every rule is judged and written
//! under the journal's lock, so the memory never holds what the journal does not.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_host::storage::dir::Dir;
use permguard_host::storage::journal::{Journal, Options, Recovery};
use permguard_objects::cbor::Value;

use super::{Item, Revised, StateError, Table, Written, applied, named, owners};
use crate::cbor::{self, RecordError};

const JOURNAL: &str = "journal";
const FRAME_CHANGE: u16 = 1;

impl From<RecordError> for StateError {
    fn from(error: RecordError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<permguard_host::storage::StorageError> for StateError {
    fn from(error: permguard_host::storage::StorageError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// One journaled change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub revision: u64,
    pub at: u64,
    pub by: String,
    pub operation_id: Option<OperationId>,
    /// `(key, owner, value)`, the value absent for a removal.
    pub items: Vec<(String, String, Option<Vec<u8>>)>,
}

impl Change {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let items = self
            .items
            .iter()
            .map(|(key, owner, value)| {
                cbor::map(vec![
                    (1, Some(Value::Text(key.clone()))),
                    (2, Some(Value::Text(owner.clone()))),
                    (3, value.clone().map(Value::Bytes)),
                ])
            })
            .collect();
        cbor::encode(&cbor::map(vec![
            (1, Some(cbor::uint(self.revision)?)),
            (2, Some(cbor::uint(self.at)?)),
            (3, Some(Value::Text(self.by.clone()))),
            (
                4,
                self.operation_id
                    .map(|id| Value::Bytes(id.as_bytes().to_vec())),
            ),
            (5, Some(Value::Array(items))),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut read = cbor::decode(bytes, 5)?;
        let change = Self {
            revision: read.uint(1)?,
            at: read.uint(2)?,
            by: read.text(3)?,
            operation_id: read.optional_operation_id(4)?,
            items: read.array(5, |value| {
                let mut item = cbor::Labelled::new(value, 3)?;
                let key = item.text(1)?;
                let owner = item.text(2)?;
                let value = item.optional_bytes(3)?;
                item.finish()?;
                Ok((key, owner, value))
            })?,
        };
        read.finish()?;
        Ok(change)
    }
}

struct State<T> {
    revision: u64,
    owners: BTreeMap<String, u64>,
    items: BTreeMap<String, T>,
    operations: BTreeMap<OperationId, (u64, String)>,
}

impl<T> Default for State<T> {
    fn default() -> Self {
        Self {
            revision: 0,
            owners: BTreeMap::new(),
            items: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }
}

fn replay<T: Item>(state: &mut State<T>, change: &Change) -> Result<(), StateError> {
    if change.revision != state.revision + 1 {
        return Err(StateError::Unavailable(format!(
            "the journal at revision {} follows revision {}",
            change.revision, state.revision
        )));
    }
    let mut written = Vec::with_capacity(change.items.len());
    for (key, owner, value) in &change.items {
        let item = value
            .as_deref()
            .map(serde_json::from_slice::<T>)
            .transpose()
            .map_err(|error| {
                StateError::Unavailable(format!("an item of the journal does not read: {error}"))
            })?;
        written.push(Written {
            key: key.clone(),
            owner: owner.clone(),
            item,
        });
    }
    for owner in owners(&written) {
        *state.owners.entry(owner).or_default() += 1;
    }
    applied(&mut state.items, &written);
    state.revision = change.revision;
    if let Some(id) = change.operation_id {
        state
            .operations
            .insert(id, (change.revision, named(&written)));
    }
    Ok(())
}

/// A table of one Authority Plane, on its volume.
pub struct FileTable<T> {
    journal: Mutex<Journal>,
    state: RwLock<State<T>>,
    item: PhantomData<T>,
}

impl<T: Item> std::fmt::Debug for FileTable<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTable")
            .field("revision", &self.read().revision)
            .finish_non_exhaustive()
    }
}

impl<T: Item> FileTable<T> {
    /// Opens the table kept under `directory`, below `dir`, the plane's directory, replaying its
    /// journal. A frame the replay cannot apply is corruption, never skipped.
    pub fn open(
        dir: &Dir,
        directory: &str,
        options: Options,
    ) -> Result<(Arc<Self>, Recovery), StateError> {
        // A table's directory is its group's, then its own: `trust/authorities`.
        let mut table_dir = None::<Dir>;
        for part in directory.split('/') {
            table_dir = Some(match &table_dir {
                Some(at) => at.subdir(part, true)?,
                None => dir.subdir(part, true)?,
            });
        }
        let table_dir = table_dir.ok_or_else(|| {
            StateError::Unavailable("a table is named by its directory".to_owned())
        })?;
        let journal_dir = table_dir.subdir(JOURNAL, true)?;
        let (journal, recovery) = Journal::open(journal_dir, options)?;
        let mut state = State::default();
        for frame in journal.frames()? {
            if frame.kind != FRAME_CHANGE {
                return Err(StateError::Unavailable(format!(
                    "the journal holds a frame of kind {}",
                    frame.kind
                )));
            }
            replay(&mut state, &Change::decode(&frame.payload)?)?;
        }
        Ok((
            Arc::new(Self {
                journal: Mutex::new(journal),
                state: RwLock::new(state),
                item: PhantomData,
            }),
            recovery,
        ))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State<T>> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything held, as the journal leaves it: what an import carries to another backend.
    pub fn export(&self) -> super::Exported<T> {
        let state = self.read();
        super::Exported {
            revision: state.revision,
            owners: state.owners.clone(),
            items: state.items.values().cloned().collect(),
            operations: state
                .operations
                .iter()
                .map(|(id, (revision, named))| (*id, *revision, named.clone()))
                .collect(),
        }
    }
}

impl<T: Item> Table<T> for FileTable<T> {
    fn revision(&self) -> Result<u64, StateError> {
        Ok(self.read().revision)
    }

    fn owner_revision(&self, owner: &str) -> Result<u64, StateError> {
        Ok(self.read().owners.get(owner).copied().unwrap_or(0))
    }

    fn all(&self) -> Result<Vec<T>, StateError> {
        Ok(self.read().items.values().cloned().collect())
    }

    fn get(&self, key: &str) -> Result<Option<T>, StateError> {
        Ok(self.read().items.get(key).cloned())
    }

    fn matching(&self, terms: &[String]) -> Result<Vec<T>, StateError> {
        Ok(self
            .read()
            .items
            .values()
            .filter(|item| item.terms().iter().any(|term| terms.contains(term)))
            .cloned()
            .collect())
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        items: Vec<Written<T>>,
        by: &str,
        now: u64,
    ) -> Result<Revised, StateError> {
        if items.is_empty() {
            return Err(StateError::Invalid(
                "a change writes at least one item".into(),
            ));
        }
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(id) = applying.map(Applying::operation_id)
            && state.operations.contains_key(&id)
        {
            return Err(StateError::Invalid(
                "this operation already changed the table".to_owned(),
            ));
        }
        let mut encoded = Vec::with_capacity(items.len());
        for written in &items {
            let value = written
                .item
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()
                .map_err(|error| StateError::Invalid(error.to_string()))?;
            encoded.push((written.key.clone(), written.owner.clone(), value));
        }
        let change = Change {
            revision: state.revision + 1,
            at: now,
            by: by.to_owned(),
            operation_id: applying.map(Applying::operation_id),
            items: encoded,
        };
        journal.append(FRAME_CHANGE, &change.encode()?)?;
        replay(&mut state, &change)?;
        Ok(Revised {
            revision: state.revision,
        })
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, StateError> {
        Ok(self.read().operations.get(operation_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn scratch(tag: &str) -> Dir {
        let root =
            std::env::temp_dir().join(format!("pg-authority-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        Dir::open(&root).expect("a directory")
    }

    /// The file backend keeps the contract's suite.
    #[test]
    fn the_file_backend_keeps_the_contract() {
        let made = std::sync::atomic::AtomicUsize::new(0);
        super::super::suite::run(&|| {
            let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = scratch(&format!("suite-{case}"));
            FileTable::open(&dir, "table", Options::default())
                .expect("opens")
                .0 as Arc<dyn Table<super::super::suite::Thing>>
        });
    }

    /// The journal is the truth: a table opened again holds what was written, revisions too.
    #[test]
    fn a_table_survives_a_reopen() {
        use super::super::suite::Thing;
        let dir = scratch("reopen");
        let (table, _) =
            FileTable::<Thing>::open(&dir, "table", Options::default()).expect("opens");
        table
            .change(
                None,
                vec![Written::put(Thing::new("a", "platform", &["x"]))],
                "t",
                1,
            )
            .expect("written");
        drop(table);
        let (table, _) =
            FileTable::<Thing>::open(&dir, "table", Options::default()).expect("again");
        assert_eq!(table.revision().expect("a revision"), 1);
        assert_eq!(table.owner_revision("platform").expect("a revision"), 1);
        assert!(table.get("a").expect("read").is_some());
    }
}
