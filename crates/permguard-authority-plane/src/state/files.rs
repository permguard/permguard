// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A table on the file backend: journals on the volume, one frame a change, below the space's
//! `spaces/<plane_id>/data/` (`req1-iam-community.md` Files on the volume, Tenants on the volume).
//!
//! ```text
//! <group>/<table>/journal/                  a table of the space's own state: every change
//! tenants/<tenant>/<table>/journal/         a table of the tenants': each change's items of the tenant
//! trust/<table>/journal/                    a table of the tenants': each change's commit
//! ```
//!
//! A table of the space's own state, its plans or its revocations, keeps one journal, a frame a
//! change. A table of the tenants' keeps each tenant's items in a journal of that tenant's, so a
//! tenant's data is a directory a deletion removes whole, and each change's commit at the space's
//! root: what the change's revision is, and which tenants' journals hold its items. A change is
//! written to each tenant's journal first and committed last, so a change a crash interrupted is
//! never replayed, and a tenant's directory removed takes its items and nothing else; the revision
//! is the last commit's, which no removal lowers.
//!
//! A frame is a closed CBOR map with integer labels (`contracts/cbor/authority.json`):
//!
//! | Label | Member         | Type                                                                        |
//! | ----- | -------------- | --------------------------------------------------------------------------- |
//! | 1     | `revision`     | uint: the table's revision the change leaves                                |
//! | 2     | `at`           | uint, seconds                                                               |
//! | 3     | `by`           | text: who made it                                                           |
//! | 4     | `operation_id` | bytes, 16, optional: the security mutation that made it                     |
//! | 5     | `items`        | array of `{1 key, 2? value}`, `value` the item's JSON, absent for a removal |
//!
//! A commit is `{1 revision, 2 tenants}`, the tenants an array of their names.
//!
//! The journals are the truth and are replayed whole at open; every rule is judged and written
//! under the journals' lock, so the memory never holds what the journals do not.

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;
use permguard_host_core::storage::dir::Dir;
use permguard_host_core::storage::journal::{Frame, Journal, Options, Recovery, read_frames};
use permguard_objects::cbor::Value;

use super::{Item, Revised, StateError, Table, Written, applied, named, placed, tenants};
use crate::cbor::{self, RecordError};
use crate::ports::Heavy;
use crate::tenants::{TenantJournals, merge};

const JOURNAL: &str = "journal";
// A record is one frame of the table's journal: the bound of the one is the other's.
const _: () =
    assert!(cbor::MAX_RECORD_BYTES == permguard_host_core::storage::journal::FRAME_LIMIT as usize);
const FRAME_CHANGE: u16 = 1;
const FRAME_COMMIT: u16 = 2;

impl From<RecordError> for StateError {
    fn from(error: RecordError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// The bytes of a frame around its items at most: its revision, its time, its operation and who
/// made it, an identifier.
const AROUND_ITEMS: usize = 1024;

impl From<permguard_host_core::storage::StorageError> for StateError {
    fn from(error: permguard_host_core::storage::StorageError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// An item as a frame keeps it: its key, and its value, absent for a removal.
pub type Framed = (String, Option<Vec<u8>>);

/// One journaled change, or a tenant's part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub revision: u64,
    pub at: u64,
    pub by: String,
    pub operation_id: Option<OperationId>,
    pub items: Vec<Framed>,
}

impl Change {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let items = self
            .items
            .iter()
            .map(|(key, value)| {
                cbor::map(vec![
                    (1, Some(Value::Text(key.clone()))),
                    (2, value.clone().map(Value::Bytes)),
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
                let mut item = cbor::Labelled::new(value, 2)?;
                let key = item.text(1)?;
                let value = item.optional_bytes(2)?;
                item.finish()?;
                Ok((key, value))
            })?,
        };
        read.finish()?;
        Ok(change)
    }
}

/// The commit of one change of a table of the tenants': its revision, and the tenants whose
/// journals hold its items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub revision: u64,
    pub tenants: Vec<Tenant>,
}

impl Commit {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let tenants: Vec<String> = self.tenants.iter().map(ToString::to_string).collect();
        cbor::encode(&cbor::map(vec![
            (1, Some(cbor::uint(self.revision)?)),
            (2, Some(cbor::texts(&tenants))),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut read = cbor::decode(bytes, 2)?;
        let commit = Self {
            revision: read.uint(1)?,
            tenants: read.array(2, |value| {
                let name = cbor::text_of(value)?;
                Tenant::parse(&name)
                    .ok_or_else(|| RecordError::Malformed(format!("`{name}` is not a tenant")))
            })?,
        };
        read.finish()?;
        Ok(commit)
    }
}

struct State<T> {
    revision: u64,
    /// The last revision a change took, committed or not: never taken again.
    drawn: u64,
    tenants: BTreeMap<Tenant, u64>,
    items: BTreeMap<String, T>,
    operations: BTreeMap<OperationId, (u64, String)>,
}

impl<T> Default for State<T> {
    fn default() -> Self {
        Self {
            revision: 0,
            drawn: 0,
            tenants: BTreeMap::new(),
            items: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }
}

/// The items of `change`, read back, each under `tenant`.
fn read_items<T: Item>(
    change: &Change,
    tenant: Option<Tenant>,
) -> Result<Vec<Written<T>>, StateError> {
    change
        .items
        .iter()
        .map(|(key, value)| {
            let item = value
                .as_deref()
                .map(serde_json::from_slice::<T>)
                .transpose()
                .map_err(|error| {
                    StateError::Unavailable(format!(
                        "an item of the journal does not read: {error}"
                    ))
                })?;
            if item
                .as_ref()
                .is_some_and(|item| item.tenant() != tenant || &item.key() != key)
            {
                return Err(StateError::Unavailable(format!(
                    "the item `{key}` of the journal is not filed under its tenant and key"
                )));
            }
            Ok(Written {
                key: key.clone(),
                tenant,
                item,
            })
        })
        .collect()
}

/// Applies one committed change, `written` its items of every tenant it touched.
fn replay<T: Item>(
    state: &mut State<T>,
    revision: u64,
    operation_id: Option<OperationId>,
    touched: &[Tenant],
    written: &[Written<T>],
) {
    for tenant in touched {
        *state.tenants.entry(*tenant).or_default() += 1;
    }
    applied(&mut state.items, written);
    state.revision = revision;
    state.drawn = state.drawn.max(revision);
    if let Some(id) = operation_id {
        state.operations.insert(id, (revision, named(written)));
    }
}

/// Where a table's journals are.
enum Journals {
    /// The space's own: one journal.
    Space(Journal),
    /// The tenants': a journal each, and the commits at the space's root.
    Tenants {
        tenants: TenantJournals,
        commits: Journal,
    },
}

/// A table of one Authority Plane, on its volume.
pub struct FileTable<T> {
    journals: Mutex<Journals>,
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

/// The directory `path` names below `dir`, made where it is not: `trust/plans` is its group's,
/// then its own.
fn below(dir: &Dir, path: &str) -> Result<Dir, StateError> {
    let mut at = None::<Dir>;
    for part in path.split('/') {
        at = Some(match &at {
            Some(at) => at.subdir(part, true)?,
            None => dir.subdir(part, true)?,
        });
    }
    at.ok_or_else(|| StateError::Unavailable("a table is named by its directory".to_owned()))
}

/// The table of the space's own state `frames` hold, its journal's.
fn of_the_space<T: Item>(frames: Vec<Frame>) -> Result<State<T>, StateError> {
    let mut state = State::default();
    for frame in frames {
        if frame.kind != FRAME_CHANGE {
            return Err(StateError::Unavailable(format!(
                "the journal holds a frame of kind {}",
                frame.kind
            )));
        }
        let change = Change::decode(&frame.payload)?;
        if change.revision != state.revision + 1 {
            return Err(StateError::Unavailable(format!(
                "the journal at revision {} follows revision {}",
                change.revision, state.revision
            )));
        }
        let written = read_items(&change, None)?;
        replay(
            &mut state,
            change.revision,
            change.operation_id,
            &[],
            &written,
        );
    }
    Ok(state)
}

impl<T: Item> FileTable<T> {
    /// Opens the table of the space's own state kept under `directory`, below `dir`, the space's
    /// `data/`, replaying its journal. A frame the replay cannot apply is corruption, never
    /// skipped.
    pub fn open(
        dir: &Dir,
        directory: &str,
        options: Options,
    ) -> Result<(Arc<Self>, Recovery), StateError> {
        let (journal, recovery) =
            Journal::open(below(dir, directory)?.subdir(JOURNAL, true)?, options)?;
        let state = of_the_space(journal.frames()?)?;
        Ok((Self::held(Journals::Space(journal), state), recovery))
    }

    /// Every item of the table of the space's own state kept under `directory`, below `data`, the
    /// space's `data/`, as its journal says: none where the table never was. Nothing is made and
    /// nothing repaired.
    pub fn held_in(data: &std::path::Path, directory: &str) -> Result<Vec<T>, StateError> {
        let mut dir = Dir::open(data)?;
        for part in directory.split('/').chain([JOURNAL]) {
            if !dir.subdirs()?.iter().any(|name| name == part) {
                return Ok(Vec::new());
            }
            dir = dir.subdir(part, false)?;
        }
        let frames = read_frames(&dir)?;
        Ok(of_the_space::<T>(frames)?.items.into_values().collect())
    }

    /// Opens the table of the tenants' data `directory`, below `dir`, the space's `data/`: each
    /// tenant's journal below `tenants/<tenant>/<directory>/`, the commits below
    /// `trust/<directory>/`. A change committed is replayed from the journals of the tenants it
    /// names that are still there; a tenant's part of a change no commit names was never
    /// committed, and is not replayed.
    pub fn of_tenants(
        dir: &Dir,
        directory: &'static str,
        options: Options,
    ) -> Result<(Arc<Self>, Recovery), StateError> {
        let (commits, mut recovery) = Journal::open(
            below(dir, &format!("{}/{directory}", crate::layout::TRUST))?.subdir(JOURNAL, true)?,
            options,
        )?;
        let (tenants, repaired) = TenantJournals::open(dir, directory, options)?;
        merge(&mut recovery, repaired);
        let mut parts = BTreeMap::<(u64, Tenant), Change>::new();
        let mut drawn = 0;
        for (tenant, frame) in tenants.frames()? {
            if frame.kind != FRAME_CHANGE {
                return Err(StateError::Unavailable(format!(
                    "the journal of {tenant} holds a frame of kind {}",
                    frame.kind
                )));
            }
            let change = Change::decode(&frame.payload)?;
            drawn = drawn.max(change.revision);
            if parts.insert((change.revision, tenant), change).is_some() {
                return Err(StateError::Unavailable(format!(
                    "the journal of {tenant} holds two changes of one revision"
                )));
            }
        }
        let held: BTreeSet<Tenant> = tenants.tenants().into_iter().collect();
        let mut state = State::default();
        for frame in commits.frames()? {
            if frame.kind != FRAME_COMMIT {
                return Err(StateError::Unavailable(format!(
                    "the commits hold a frame of kind {}",
                    frame.kind
                )));
            }
            let commit = Commit::decode(&frame.payload)?;
            if commit.revision <= state.revision {
                return Err(StateError::Unavailable(format!(
                    "the commit of revision {} follows revision {}",
                    commit.revision, state.revision
                )));
            }
            let mut written = Vec::new();
            let mut operation_id = None;
            for tenant in &commit.tenants {
                match parts.remove(&(commit.revision, *tenant)) {
                    Some(part) => {
                        operation_id = operation_id.or(part.operation_id);
                        written.extend(read_items(&part, Some(*tenant))?);
                    }
                    // The tenant's directory was removed, its items with it.
                    None if !held.contains(tenant) => {}
                    None => {
                        return Err(StateError::Unavailable(format!(
                            "the change of revision {} names {tenant}, whose journal does not \
                             hold it",
                            commit.revision
                        )));
                    }
                }
            }
            replay(
                &mut state,
                commit.revision,
                operation_id,
                &commit.tenants,
                &written,
            );
        }
        state.drawn = state.drawn.max(drawn);
        Ok((
            Self::held(Journals::Tenants { tenants, commits }, state),
            recovery,
        ))
    }

    fn held(journals: Journals, state: State<T>) -> Arc<Self> {
        Arc::new(Self {
            journals: Mutex::new(journals),
            state: RwLock::new(state),
            item: PhantomData,
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State<T>> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything held, as the journals leave it: what an import carries to another backend.
    pub fn export(&self) -> super::Exported<T> {
        let state = self.read();
        super::Exported {
            revision: state.revision,
            tenants: state.tenants.clone(),
            items: state.items.values().cloned().collect(),
            operations: state
                .operations
                .iter()
                .map(|(id, (revision, named))| (*id, *revision, named.clone()))
                .collect(),
        }
    }
}

/// A change of `bytes` bytes, past what one frame takes.
fn heavy(bytes: usize) -> Heavy {
    Heavy {
        bytes,
        most: cbor::MAX_RECORD_BYTES,
    }
}

/// The items of `items` that are `tenant`'s.
fn of<T>(items: &[Written<T>], tenant: Tenant) -> Vec<&Written<T>> {
    items
        .iter()
        .filter(|written| written.tenant == Some(tenant))
        .collect()
}

/// The value of each item of `items`, as a frame keeps it.
fn encoded<T: Item>(items: &[&Written<T>]) -> Result<Vec<Framed>, StateError> {
    items
        .iter()
        .map(|written| {
            let value = written
                .item
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()
                .map_err(|error| StateError::Invalid(error.to_string()))?;
            Ok((written.key.clone(), value))
        })
        .collect()
}

impl<T: Item> Table<T> for FileTable<T> {
    fn revision(&self) -> Result<u64, StateError> {
        Ok(self.read().revision)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, StateError> {
        Ok(self.read().tenants.get(&tenant).copied().unwrap_or(0))
    }

    fn all(&self) -> Result<Vec<T>, StateError> {
        Ok(self.read().items.values().cloned().collect())
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<T>, StateError> {
        Ok(self
            .read()
            .items
            .values()
            .filter(|item| item.tenant() == Some(tenant))
            .cloned()
            .collect())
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
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        placed(&items, matches!(*journals, Journals::Tenants { .. }))?;
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let operation_id = applying.map(Applying::operation_id);
        if let Some(id) = operation_id
            && state.operations.contains_key(&id)
        {
            return Err(StateError::Invalid(
                "this operation already changed the table".to_owned(),
            ));
        }
        for written in &items {
            if let Some(held) = state.items.get(&written.key)
                && held.tenant() != written.tenant
            {
                return Err(StateError::Invalid(format!(
                    "`{}` is held under another tenant: an item never moves to another",
                    written.key
                )));
            }
        }
        // Taken now, so a change that fails part way leaves its revision drawn and never taken
        // again: what it wrote of itself is never replayed.
        let revision = state.drawn + 1;
        state.drawn = revision;
        let touched = tenants(&items);
        let frame = |of: &[&Written<T>]| -> Result<Vec<u8>, StateError> {
            let change = Change {
                revision,
                at: now,
                by: by.to_owned(),
                operation_id,
                items: encoded(of)?,
            };
            change.encode().map_err(|error| match error {
                // Refused, never in doubt: no frame of the change is appended before each encodes.
                RecordError::TooLarge(bytes) => StateError::Invalid(heavy(bytes).to_string()),
                error => error.into(),
            })
        };
        match &mut *journals {
            Journals::Space(journal) => {
                journal.append(FRAME_CHANGE, &frame(&items.iter().collect::<Vec<_>>())?)?;
            }
            Journals::Tenants { tenants, commits } => {
                let frames = touched
                    .iter()
                    .map(|tenant| Ok((*tenant, frame(&of(&items, *tenant))?)))
                    .collect::<Result<Vec<_>, StateError>>()?;
                for (tenant, frame) in frames {
                    tenants.append(tenant, FRAME_CHANGE, &frame)?;
                }
                commits.append(
                    FRAME_COMMIT,
                    &Commit {
                        revision,
                        tenants: touched.clone(),
                    }
                    .encode()?,
                )?;
            }
        }
        replay(&mut state, revision, operation_id, &touched, &items);
        Ok(Revised {
            revision: state.revision,
        })
    }

    fn past_one_change(&self, items: &[Written<T>]) -> Result<Option<Heavy>, StateError> {
        let parts: Vec<Vec<&Written<T>>> =
            match &*self.journals.lock().unwrap_or_else(PoisonError::into_inner) {
                Journals::Space(_) => vec![items.iter().collect()],
                Journals::Tenants { .. } => tenants(items)
                    .into_iter()
                    .map(|tenant| of(items, tenant))
                    .collect(),
            };
        for part in parts {
            let change = Change {
                revision: 0,
                at: 0,
                by: "-".repeat(AROUND_ITEMS),
                operation_id: None,
                items: encoded(&part)?,
            };
            match change.encode() {
                Ok(_) => {}
                Err(RecordError::TooLarge(bytes)) => return Ok(Some(heavy(bytes))),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, StateError> {
        Ok(self.read().operations.get(operation_id).cloned())
    }

    /// The tenant's journal of the table removed, its directory with it once it holds nothing
    /// else; the commits that name it stay, and are read again as a removed tenant's.
    fn remove_tenant(&self, tenant: Tenant) -> Result<bool, StateError> {
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let Journals::Tenants { tenants, .. } = &mut *journals else {
            return Err(StateError::Invalid(
                "a table of the space's own state holds no tenant's data".to_owned(),
            ));
        };
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = tenants.remove(tenant)?;
        state.items.retain(|_, item| item.tenant() != Some(tenant));
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::state::suite::Thing;

    fn scratch(tag: &str) -> Dir {
        let root =
            std::env::temp_dir().join(format!("pg-authority-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        Dir::open(&root).expect("a directory")
    }

    /// D-039: the revision of the Identity Sources last published is read from a stopped volume
    /// with nothing made there, and refused when their journal does not read.
    #[test]
    fn the_last_document_is_read_from_a_stopped_volume() {
        use crate::authority::{PUBLISHED_DIRECTORY, PUBLISHED_DOCUMENT, Published};

        let data = scratch("last-document");
        let last = || (PUBLISHED_DOCUMENT.last)(data.path());
        assert_eq!(last(), Ok(0), "none was published");
        assert!(data.subdirs().expect("read").is_empty(), "nothing was made");

        let (table, _) =
            FileTable::<Published>::open(&data, PUBLISHED_DIRECTORY, Options::default())
                .expect("opens");
        for revision in [3, 9] {
            table
                .change(
                    None,
                    vec![Written::put(Published {
                        revision,
                        issued_at: 1,
                        compact: "signed".to_owned(),
                    })],
                    "test",
                    1,
                )
                .expect("published");
        }
        assert_eq!(
            crate::authority::last_published(table.as_ref()).expect("read"),
            9
        );
        drop(table);
        assert_eq!(last(), Ok(9));

        let journal = data.path().join(PUBLISHED_DIRECTORY).join(JOURNAL);
        let segment = std::fs::read_dir(&journal)
            .expect("read")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .max_by_key(|path| std::fs::metadata(path).map_or(0, |held| held.len()))
            .expect("a segment");
        let mut bytes = std::fs::read(&segment).expect("read");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&segment, bytes).expect("written");
        last().expect_err("a journal that does not read");
    }

    /// The file backend keeps the contract's suite, both kinds of table.
    #[test]
    fn the_file_backend_keeps_the_contract() {
        let made = std::sync::atomic::AtomicUsize::new(0);
        let fresh = |tag: &str| {
            let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            scratch(&format!("suite-{tag}-{case}"))
        };
        super::super::suite::run(
            &|| {
                FileTable::of_tenants(&fresh("tenants"), "things", Options::default())
                    .expect("opens")
                    .0 as Arc<dyn Table<Thing>>
            },
            &|| {
                FileTable::open(&fresh("space"), "trust/things", Options::default())
                    .expect("opens")
                    .0 as Arc<dyn Table<Thing>>
            },
        );
    }

    /// The journals are the truth: a table opened again holds what was written, revisions too,
    /// each tenant's items below its own directory.
    #[test]
    fn a_table_survives_a_reopen() {
        let dir = scratch("reopen");
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("opens");
        table
            .change(
                None,
                vec![
                    Written::put(Thing::new("a", Some(Tenant::Platform), &["x"])),
                    Written::put(Thing::new("b", Some(crate::test_account()), &["y"])),
                ],
                "t",
                1,
            )
            .expect("written");
        drop(table);
        assert!(dir.path().join("tenants/platform/things/journal").is_dir());
        assert!(
            dir.path()
                .join("tenants/1048293746102938/things/journal")
                .is_dir()
        );
        assert!(dir.path().join("trust/things/journal").is_dir());
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("again");
        assert_eq!(table.revision().expect("a revision"), 1);
        assert_eq!(
            table.tenant_revision(Tenant::Platform).expect("a revision"),
            1
        );
        assert!(table.get("a").expect("read").is_some());
        assert_eq!(
            table.of_tenant(crate::test_account()).expect("read").len(),
            1
        );
    }

    /// A tenant's directory removed takes its items and nothing else: the other tenants' items
    /// stay, and the revision is the last commit's, never lower.
    #[test]
    fn a_tenant_removed_takes_its_items_and_never_the_revision() {
        let dir = scratch("removed");
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("opens");
        table
            .change(
                None,
                vec![Written::put(Thing::new("a", Some(Tenant::Platform), &[]))],
                "t",
                1,
            )
            .expect("written");
        table
            .change(
                None,
                vec![
                    Written::put(Thing::new("b", Some(crate::test_account()), &[])),
                    Written::put(Thing::new("c", Some(Tenant::Platform), &[])),
                ],
                "t",
                2,
            )
            .expect("written");
        drop(table);
        std::fs::remove_dir_all(dir.path().join("tenants/1048293746102938")).expect("removed");
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("again");
        assert_eq!(table.revision().expect("read"), 2);
        let mut kept: Vec<String> = table
            .all()
            .expect("read")
            .into_iter()
            .map(|thing| thing.key)
            .collect();
        kept.sort();
        assert_eq!(kept, ["a", "c"]);
        let revised = table
            .change(
                None,
                vec![Written::put(Thing::new("d", Some(Tenant::Platform), &[]))],
                "t",
                3,
            )
            .expect("written");
        assert_eq!(revised.revision, 3);
    }

    /// D-050: a change past what one frame takes is refused, never in doubt, whichever tenant's part
    /// is the heavy one: no frame of it is appended, and the table says so before it is asked.
    #[test]
    fn a_change_past_one_frame_is_refused_and_appends_nothing() {
        let dir = scratch("past-one-frame");
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("opens");
        let heavy = "x".repeat(cbor::MAX_RECORD_BYTES);
        let light = || Written::put(Thing::new("a", Some(Tenant::Platform), &[]));
        let change = || {
            vec![
                light(),
                Written::put(Thing::new("b", Some(crate::test_account()), &[&heavy])),
            ]
        };
        assert_eq!(table.past_one_change(&[light()]).expect("read"), None);
        let past = table
            .past_one_change(&change())
            .expect("read")
            .expect("past it");
        assert!(past.bytes > past.most && past.most == cbor::MAX_RECORD_BYTES);
        let refused = table.change(None, change(), "t", 1);
        assert!(
            matches!(&refused, Err(StateError::Invalid(why)) if why.contains("in two")),
            "{refused:?}"
        );
        assert_eq!(table.revision().expect("read"), 0);
        drop(table);
        let (journals, _) =
            TenantJournals::open(&dir, "things", Options::default()).expect("opens");
        assert!(journals.frames().expect("read").is_empty());
    }

    /// A change a crash interrupted, its items in a tenant's journal and no commit, is never
    /// replayed, and its revision is never taken again.
    #[test]
    fn a_change_never_committed_is_never_replayed() {
        let dir = scratch("uncommitted");
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("opens");
        table
            .change(
                None,
                vec![Written::put(Thing::new("a", Some(Tenant::Platform), &[]))],
                "t",
                1,
            )
            .expect("written");
        drop(table);
        // What a crash between the tenant's frame and the commit leaves.
        let (mut journals, _) =
            TenantJournals::open(&dir, "things", Options::default()).expect("opens");
        let orphan = Change {
            revision: 2,
            at: 2,
            by: "t".to_owned(),
            operation_id: None,
            items: vec![(
                "b".to_owned(),
                Some(
                    serde_json::to_vec(&Thing::new("b", Some(crate::test_account()), &[]))
                        .expect("JSON"),
                ),
            )],
        };
        journals
            .append(
                crate::test_account(),
                FRAME_CHANGE,
                &orphan.encode().expect("encodes"),
            )
            .expect("appended");
        drop(journals);
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("again");
        assert_eq!(table.revision().expect("read"), 1);
        assert_eq!(table.get("b").expect("read"), None);
        assert_eq!(
            table.tenant_revision(crate::test_account()).expect("read"),
            0
        );
        let revised = table
            .change(
                None,
                vec![Written::put(Thing::new(
                    "c",
                    Some(crate::test_account()),
                    &[],
                ))],
                "t",
                3,
            )
            .expect("written");
        assert_eq!(revised.revision, 3, "revision 2 is never taken again");
        drop(table);
        let (table, _) =
            FileTable::<Thing>::of_tenants(&dir, "things", Options::default()).expect("again");
        assert_eq!(table.get("b").expect("read"), None);
        assert!(table.get("c").expect("read").is_some());
    }

    /// Frames and commits round-trip through their canonical bytes, and an unknown label is
    /// refused.
    #[test]
    fn frames_and_commits_round_trip() {
        let change = Change {
            revision: 3,
            at: 9,
            by: "mario".to_owned(),
            operation_id: Some(OperationId::from_bytes([7; 16])),
            items: vec![
                ("k".to_owned(), Some(b"{}".to_vec())),
                ("r".to_owned(), None),
            ],
        };
        assert_eq!(
            Change::decode(&change.encode().expect("encodes")).expect("decodes"),
            change
        );
        let commit = Commit {
            revision: 3,
            tenants: vec![Tenant::Platform, crate::test_account()],
        };
        assert_eq!(
            Commit::decode(&commit.encode().expect("encodes")).expect("decodes"),
            commit
        );
        let extra = cbor::encode(&cbor::map(vec![
            (1, Some(Value::Int(3))),
            (2, Some(Value::Array(Vec::new()))),
            (3, Some(Value::Int(1))),
        ]))
        .expect("encodes");
        assert!(Commit::decode(&extra).is_err());
    }

    /// A record without its array, even an empty one, is refused rather than read as empty: its
    /// writer always writes the array, so the map without it is a second encoding of the record.
    /// `{1: 0}` is the commit the fuzzer found read back as one that re-encodes to `{1: 0, 2: []}`.
    #[test]
    fn a_record_without_its_array_is_refused() {
        assert!(Commit::decode(&[0xa1, 0x01, 0x00]).is_err());
        let empty = Commit {
            revision: 0,
            tenants: Vec::new(),
        };
        let bytes = empty.encode().expect("encodes");
        assert_eq!(bytes, [0xa2, 0x01, 0x00, 0x02, 0x80]);
        assert_eq!(Commit::decode(&bytes).expect("decodes"), empty);
        let no_items = cbor::encode(&cbor::map(vec![
            (1, Some(Value::Int(1))),
            (2, Some(Value::Int(9))),
            (3, Some(Value::Text("mario".to_owned()))),
        ]))
        .expect("encodes");
        assert!(Change::decode(&no_items).is_err());
    }
}
