// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The persistent index that keeps a temporal evaluation bounded.
//!
//! # Why an index is not an optimisation here
//!
//! A temporal policy asks a question of the form *did this principal do X in the last hour*. The
//! obvious implementation reads the ledger's history and filters it, and that implementation is
//! wrong in a way that only shows up in production: its cost grows with everything ever retained,
//! so a deployment that is fast on day one is unusable on day ninety, with no code change in
//! between. Worse, the growth is invisible in a test suite whose fixtures hold ten events.
//!
//! So the index is part of the contract, not a later optimisation. A decision reads only the
//! records matching its pin, action, kind and time range, and `max_window` bounds how far that
//! range can reach — it is a ceiling on the *question*, never a licence to read everything under
//! the ceiling when a leaf asks for a smaller interval.
//!
//! # What it maps
//!
//! ```text
//! (event_type, history key, action, kind, occurred_at, seq) -> (segment, offset, length)
//! ```
//!
//! The key is ordered so a range scan answers the query shape directly: fix the type and the
//! history key, fix the action and kind if the leaf names them, and the remainder is a contiguous
//! run ordered by time. Nothing is scanned that could not have matched.
//!
//! # Why it may be thrown away
//!
//! The stream's records are authoritative; the index is derived. It is persisted so a restart does
//! not pay to rebuild, and it is *rebuildable*, by its caller from the Host's stream, so a corrupt
//! or absent index is an inconvenience rather than data loss. That asymmetry is deliberate: an
//! index that could disagree with the stream and win would be a second source of truth about
//! history, and there can only be one.
//!
//! An append becomes visible to evaluation only after its index entry is durable. A record that is
//! on the stream but not in the index would be invisible to the policy that needed it — which is a
//! wrong answer, not a slow one.

use permguard_host::storage::Dir;
use permguard_host::storage::write::replace_bytes;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};

use permguard_core::fault;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The error an index answers with.
pub use crate::journal::JournalError;

/// The file the index is kept in, in its directory.
pub const INDEX_FILE: &str = "INDEX";

/// Where one record lives, and what it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Located {
    /// The stream sequence — what the record is called.
    pub seq: u64,
    /// The first sequence of the segment holding it, which is that segment's name.
    pub segment: u64,
    /// Its byte offset inside that segment.
    pub offset: u64,
    /// Its length in bytes, so a reader takes exactly one record.
    pub length: u64,
}

/// The ordered part of an index entry.
///
/// Field order is the scan order, and it is chosen to match the question a temporal leaf asks:
/// everything a query fixes comes before everything it ranges over.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key {
    /// The registered event type. Fixed by every query: a subscription reads the types it asked
    /// for, and reading one must not decode the others retained beside it.
    pub event_type: String,
    /// The derived history key's digest, or an empty string for a partition with global history.
    pub history: String,
    /// The qualified action.
    pub action: String,
    /// The runtime's own kind — `request`, `response`, `error`.
    pub kind: String,
    /// When the occurrence happened, as epoch seconds. The dimension a window ranges over.
    pub occurred_at: i64,
    /// The sequence, last, so entries with identical coordinates still order deterministically.
    pub seq: u64,
}

/// What a query fixes and what it ranges over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub event_type: String,
    /// The history key to scan. Empty scans the global partition.
    pub history: String,
    /// The action, when the leaf names one.
    pub action: Option<String>,
    /// The kind, when the leaf names one.
    pub kind: Option<String>,
    /// The inclusive lower bound of the window.
    pub from: i64,
    /// The inclusive upper bound of the window.
    pub until: i64,
}

/// A local, rebuildable index over one stream's segments.
pub struct Index {
    directory: PathBuf,
    entries: BTreeMap<Key, Located>,
}

impl Index {
    /// Opens the index kept in `directory`, loading what was persisted.
    ///
    /// The records are the stream's, never this index's: the Host's producer holds this plane's
    /// own, its consumer what it imports. So the rebuild is the caller's, from whichever of them
    /// it indexes. `false` means nothing was loaded and the caller must rebuild; `true` means the
    /// index is what was persisted.
    pub fn detached(directory: impl AsRef<Path>) -> Result<(Self, bool), JournalError> {
        let mut index = Self {
            directory: directory.as_ref().to_path_buf(),
            entries: BTreeMap::new(),
        };
        match index.load() {
            Ok(()) => Ok((index, true)),
            Err(_) => {
                index.entries.clear();

                Ok((index, false))
            }
        }
    }

    /// Forgets everything indexed and removes the persisted file, before a rebuild.
    pub fn reset(&mut self) -> Result<(), JournalError> {
        self.entries.clear();
        let path = self.directory.join(INDEX_FILE);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(JournalError::Io(error.to_string())),
        }
    }

    /// Every entry, in key order: what a caller deriving something per position walks.
    pub fn entries(&self) -> impl Iterator<Item = (&Key, &Located)> {
        self.entries.iter()
    }

    /// How many records are indexed.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is indexed.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The highest sequence this index covers.
    ///
    /// Recovery indexes the durable records beyond this, so a crash between an append and its
    /// index entry loses neither the record nor its visibility.
    pub fn covered_through(&self) -> u64 {
        self.entries
            .values()
            .map(|located| located.seq)
            .max()
            .unwrap_or(0)
    }

    /// Records one record's coordinates **without** flushing.
    ///
    /// The entry is written and visible in memory, and [`Index::sync`] is what makes it durable:
    /// a batch of entries pays one disk barrier, not one per record. An entry is durable before
    /// the caller may treat its record as observable: an entry that is only in memory would vanish
    /// on a restart and take the record's visibility with it.
    pub fn stage(&mut self, key: Key, located: Located) -> Result<(), JournalError> {
        let line = serde_json::to_vec(&(&key, &located))
            .map_err(|error| JournalError::Malformed(error.to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.directory.join(INDEX_FILE))
            .map_err(|error| JournalError::Io(error.to_string()))?;
        fault::write(&self.directory, line.len() + 1, || {
            file.write_all(&line)?;
            file.write_all(b"\n")
        })
        .map_err(|error| JournalError::Io(error.to_string()))?;

        self.entries.insert(key, located);

        Ok(())
    }

    /// Flushes whatever [`Index::stage`] wrote.
    ///
    /// Called once — and never before — the stream's flush covers the records: an index entry
    /// durable before its record would make a record visible that a crash then took away, which
    /// for a temporal engine is a history that answers differently before and after the
    /// restart.
    pub fn sync(&mut self) -> Result<(), JournalError> {
        let path = self.directory.join(INDEX_FILE);
        if !path.exists() {
            return Ok(());
        }
        // Flushed by name through the storage library (WP-1.11).
        Dir::open(&self.directory)
            .and_then(|dir| dir.sync_file(INDEX_FILE))
            .map_err(|error| JournalError::Io(error.to_string()))?;

        Ok(())
    }

    /// The records matching a query, in key order.
    ///
    /// A range scan over the ordered key, not a filter over everything. Precisely what that buys:
    /// the walk is bounded by the **history partition** — the two most significant fields of the
    /// key are the event type and the history, so entries belonging to any other are never
    /// examined — and what is *returned*, and therefore read off disk, is bounded by the window as
    /// well. For a schema that pins the caller, that is one caller's entries walked and one
    /// window's records read, rather than a ledger.
    ///
    /// `action` and `kind` narrow the range further when a leaf names them. When it does not they
    /// range with the rest, and the time bound is applied as the entries are walked: the entries of
    /// one history partition are small and the records are not, so bounding the read is where the
    /// cost is.
    pub fn scan(&self, query: &Query) -> Vec<&Located> {
        let low = Key {
            event_type: query.event_type.clone(),
            history: query.history.clone(),
            action: query.action.clone().unwrap_or_default(),
            kind: query.kind.clone().unwrap_or_default(),
            occurred_at: query.from,
            seq: 0,
        };

        self.entries
            .range(low..)
            .take_while(|(key, _)| {
                key.event_type == query.event_type && key.history == query.history
            })
            .filter(|(key, _)| {
                query
                    .action
                    .as_ref()
                    .is_none_or(|action| &key.action == action)
                    && query.kind.as_ref().is_none_or(|kind| &key.kind == kind)
                    && key.occurred_at >= query.from
                    && key.occurred_at <= query.until
            })
            .map(|(_, located)| located)
            .collect()
    }

    /// Drops entries for records that no longer exist, after eviction.
    pub fn forget_below(&mut self, oldest_retained: u64) -> Result<usize, JournalError> {
        let before = self.entries.len();
        self.entries
            .retain(|_, located| located.seq >= oldest_retained);
        let dropped = before - self.entries.len();
        if dropped > 0 {
            // Rewritten rather than appended to: an append-only index cannot express a deletion,
            // and a compaction that left tombstones would grow without bound.
            self.persist()?;
        }

        Ok(dropped)
    }

    fn load(&mut self) -> Result<(), JournalError> {
        let path = self.directory.join(INDEX_FILE);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(JournalError::Corrupt("no index yet".to_owned()));
            }
            Err(error) => return Err(JournalError::Io(error.to_string())),
        };
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|error| JournalError::Io(error.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            let (key, located): (Key, Located) = serde_json::from_str(&line)
                .map_err(|error| JournalError::Corrupt(error.to_string()))?;
            self.entries.insert(key, located);
        }

        Ok(())
    }

    fn persist(&self) -> Result<(), JournalError> {
        let mut bytes = Vec::new();
        for (key, located) in &self.entries {
            let line = serde_json::to_vec(&(key, located))
                .map_err(|error| JournalError::Malformed(error.to_string()))?;
            bytes.extend_from_slice(&line);
            bytes.push(b'\n');
        }
        // The storage library's replacement (WP-1.11): a flushed temporary renamed over the
        // index, and the directory flushed; the lines are the same as before.
        Dir::open(&self.directory)
            .and_then(|dir| replace_bytes(&dir, INDEX_FILE, &bytes))
            .map_err(|error| JournalError::Io(error.to_string()))?;

        Ok(())
    }
}

/// The index entry one record produces, or `None` for a record this build cannot place.
///
/// A record missing the fields an index is built from is not silently bucketed somewhere: it is
/// left unindexed, and the record's own validation is what stops such a record being written in
/// the first place.
pub fn entry_of(record: &Value, segment: u64, offset: u64, length: u64) -> Option<(Key, Located)> {
    let seq = record.get("seq")?.as_u64()?;
    let event_type = record.get("event_type")?.as_str()?.to_owned();
    let kind = record.get("kind")?.as_str()?.to_owned();
    let history = record
        .get("history_key")
        .and_then(|key| key.get("digest"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let action = record
        .get("event")
        .and_then(|event| event.get("action"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let occurred_at = record
        .get("occurred_at")
        .and_then(Value::as_str)
        .and_then(epoch_seconds)?;

    Some((
        Key {
            event_type,
            history,
            action,
            kind,
            occurred_at,
            seq,
        },
        Located {
            seq,
            segment,
            offset,
            length,
        },
    ))
}

/// The canonical instant of the temporal protocol, read and rendered: `permguard-canonical`'s.
pub use permguard_canonical::time::{epoch_seconds, render_epoch_seconds};

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A fresh index in `directory`: nothing persisted yet.
    fn fresh(directory: &Path) -> Index {
        let (index, loaded) = Index::detached(directory).expect("it opens");
        assert!(!loaded, "nothing was persisted");
        index
    }

    /// Stages `key` and makes it durable.
    fn insert(index: &mut Index, key: Key, located: Located) {
        index.stage(key, located).expect("it stages");
        index.sync().expect("it syncs");
    }

    fn located(seq: u64) -> Located {
        Located {
            seq,
            segment: 1,
            offset: seq * 100,
            length: 100,
        }
    }

    fn key(history: &str, action: &str, kind: &str, at: i64, seq: u64) -> Key {
        Key {
            event_type: "permguard.dogwood.event.v1".to_owned(),
            history: history.to_owned(),
            action: action.to_owned(),
            kind: kind.to_owned(),
            occurred_at: at,
            seq,
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "permguard-index-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("the directory is created");

        path
    }

    /// The scan reads a range, not everything: entries outside the pin are never examined.
    #[test]
    fn a_scan_returns_only_the_pin_action_kind_and_window_it_asked_for() {
        let directory = scratch("scan");
        let mut index = fresh(&directory);

        // Two history partitions, so the wrong one being returned would be visible.
        insert(
            &mut index,
            key("alice", "Read", "request", 100, 1),
            located(1),
        );
        insert(
            &mut index,
            key("alice", "Login", "response", 50, 2),
            located(2),
        );
        insert(
            &mut index,
            key("alice", "Read", "request", 5_000, 3),
            located(3),
        );
        insert(
            &mut index,
            key("bob", "Read", "request", 100, 4),
            located(4),
        );

        let found = index.scan(&Query {
            event_type: "permguard.dogwood.event.v1".to_owned(),
            history: "alice".to_owned(),
            action: Some("Read".to_owned()),
            kind: Some("request".to_owned()),
            from: 0,
            until: 1_000,
        });

        assert_eq!(
            found.len(),
            1,
            "one record matches the pin, action, kind and window"
        );
        assert_eq!(found[0].seq, 1);
    }

    /// A leaf that names no action ranges over them, still inside its pin and window.
    #[test]
    fn a_query_that_fixes_less_still_never_leaves_its_history_partition() {
        let directory = scratch("unfixed");
        let mut index = fresh(&directory);
        insert(
            &mut index,
            key("alice", "Read", "request", 100, 1),
            located(1),
        );
        insert(
            &mut index,
            key("alice", "Login", "response", 50, 2),
            located(2),
        );
        insert(
            &mut index,
            key("bob", "Read", "request", 100, 3),
            located(3),
        );

        let found = index.scan(&Query {
            event_type: "permguard.dogwood.event.v1".to_owned(),
            history: "alice".to_owned(),
            action: None,
            kind: None,
            from: 0,
            until: 1_000,
        });

        assert_eq!(found.len(), 2, "both of alice's, neither of bob's");
    }

    /// Reading one registered type must not return another retained beside it.
    #[test]
    fn a_scan_of_one_event_type_returns_no_other() {
        let directory = scratch("types");
        let mut index = fresh(&directory);
        insert(
            &mut index,
            key("alice", "Read", "request", 100, 1),
            located(1),
        );
        let mut other = key("alice", "Read", "request", 100, 2);
        other.event_type = "permguard.future.event.v1".to_owned();
        insert(&mut index, other, located(2));

        let found = index.scan(&Query {
            event_type: "permguard.dogwood.event.v1".to_owned(),
            history: "alice".to_owned(),
            action: None,
            kind: None,
            from: 0,
            until: 1_000,
        });

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].seq, 1);
    }

    #[test]
    fn an_index_survives_a_restart() {
        let directory = scratch("restart");
        {
            let mut index = fresh(&directory);
            insert(
                &mut index,
                key("alice", "Read", "request", 100, 1),
                located(1),
            );
        }
        let (reopened, loaded) = Index::detached(&directory).expect("it reopens");

        assert!(loaded, "what was persisted is loaded");
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.covered_through(), 1);
    }

    /// A damaged index is an inconvenience, not data loss: it is not loaded, and its caller
    /// rebuilds it from the stream, the authority, after a reset that forgets what was there.
    #[test]
    fn a_damaged_index_is_not_loaded_and_is_reset_for_its_rebuild() {
        let directory = scratch("damaged");
        std::fs::write(directory.join(INDEX_FILE), b"this index is rubbish\n").expect("it writes");

        let (mut index, loaded) =
            Index::detached(&directory).expect("a damaged index is not fatal");
        assert!(!loaded, "a damaged index is never read as the history");
        assert!(index.is_empty());
        index.reset().expect("it resets");
        assert!(
            !directory.join(INDEX_FILE).exists(),
            "the damaged file is gone"
        );
        insert(
            &mut index,
            key("alice", "Read", "request", 100, 1),
            located(1),
        );
        let (reopened, loaded) = Index::detached(&directory).expect("it reopens");
        assert!(loaded);
        assert_eq!(reopened.covered_through(), 1);
    }

    #[test]
    fn entries_below_the_retained_beginning_are_forgotten_after_eviction() {
        let directory = scratch("forget");
        let mut index = fresh(&directory);
        for seq in 1..=4 {
            insert(
                &mut index,
                key("alice", "Read", "request", seq as i64, seq),
                located(seq),
            );
        }

        assert_eq!(index.forget_below(3).expect("it forgets"), 2);
        assert_eq!(index.len(), 2);
        assert_eq!(
            Index::detached(&directory).expect("it reopens").0.len(),
            2,
            "and the forgetting is durable"
        );
    }
}
