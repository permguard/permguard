// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The application-consistent snapshot (WP-7.8, `1-architecture/8-architecture-storage-operations.md`
//! application-consistent snapshot, P9).
//!
//! ```text
//! prepare   authorize ─▶ barrier: new mutations refused, those in flight end
//!           ─▶ intent (`host.backup.prepared`) ─▶ inventory of host/, operations/, spaces/
//!           ─▶ MANIFEST.cose signed under `host.operations` ─▶ roots flushed ─▶ token, once
//! (the storage driver snapshots the volume, bound to the token)
//! finalize  token + snapshot id ─▶ `host.backup.finalized` ─▶ barrier lowered
//! abort     token, or the barrier's expiry ─▶ `host.backup.aborted` ─▶ barrier lowered
//! ```
//!
//! What the barrier stops is the mutation transaction: every Host domain, the catalog, the refs
//! and the collections. Reads and decisions go on, and so do the writers outside the transaction —
//! the audit trail, the stream engine's journals and views, the decision spool, the mirrors —
//! which the barrier does not pause. The key rings' maintenance waits for the barrier to lower
//! (BUG-0207), so does the writing of the leases a member is granted, which it reads from memory
//! meanwhile (BUG-0475), and a push or an archive import is refused before it writes anything
//! (BUG-0208).
//! Verification, not the barrier, decides whether a snapshot is application-consistent: a journal
//! of a writer outside the barrier grown past the inventory is a prefix and passes, and the clock's
//! high-water mark may have been refreshed (BUG-0206), as may the documents a coordinator keeps of
//! its members at work, a replay slot for every request it answers among them, and what the Plane of
//! a space declares it writes meanwhile ([`StorageRules::meanwhile`]); a journal of a store
//! the barrier holds — grants, key rings, identity, holds, memberships, the catalog, the Authority
//! Plane's identities — must be exactly as inventoried (BUG-0184), and a view one of the outside writers replaced, or a
//! file it created, makes the snapshot crash-consistent only, and it must pass normal recovery. On
//! an idle Host a snapshot inside the barrier verifies.
//!
//! The inventory reads every byte below the roots while mutations are held; one that outlasts the
//! barrier aborts the backup rather than answering it.
//!
//! ```text
//! host/backups/<operation>/
//! ├── INVENTORY.cborseq   one item per file below the roots, in path order
//! ├── MANIFEST.cose       COSE_Sign1 `permguard.snapshot.manifest.v1` under `host.operations`
//! └── STATE               view {1 v: 1, 2 state, 3 at, 4? snapshot_id}
//! ```
//!
//! | Label | Manifest field       | What it binds                                                  |
//! | ----- | -------------------- | -------------------------------------------------------------- |
//! | 1     | `v`                  | `1`                                                            |
//! | 2     | `operation_id`       | 16 bytes, the prepare's operation                              |
//! | 3     | `volume_id`          | 16 bytes, `host/VOLUME_ID`                                     |
//! | 4     | `host_id`            | 16 bytes, the Host                                             |
//! | 5     | `revisions`          | `{text: uint}`: `mutations`, the transaction's next intent     |
//! | 6     | `roots`              | `[{1 name, 2 files, 3 bytes, 4 digest}]`, `host`, `operations`, `spaces` |
//! | 7     | `at`                 | seconds                                                        |
//! | 8     | `inventory_digest`   | 32 bytes, the whole inventory                                  |
//! | 9     | `recovery_key_id`    | optional, the recovery key's fingerprint or provider key id    |
//! | 10    | `encryption_profile` | optional, the backups' encryption profile                      |
//!
//! An inventory item is `{1 path, 2 length, 3 sha256 of the content, 4 append}`; a root's digest
//! and the inventory digest are SHA-256 of [`digest::SNAPSHOT_INVENTORY`] and the items' bytes in
//! order. `append` marks a storage journal segment and a CBOR sequence, which a snapshot may hold
//! longer than the inventory, never different.

use permguard_core::encoding::hex;
use permguard_core::identifier::HostId;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use sha2::{Digest as _, Sha256};

use permguard_core::domains::{digest, magic, protected};
use permguard_core::keys::{Jwk, Sign as _};
use permguard_objects::cbor::{self, Value};
use permguard_objects::cose::Sign1;

use super::journal::Initiator;
use super::mutation::{
    Applied, BARRIER_DOMAIN, Begin, Domain, Failure, Mutations, Observed, Outcome,
};
use crate::keys::ring::Ring;
use crate::membership;
use crate::spaces::rules::{PlaneRules, SpaceRules, StorageRules, Told, Written};
use permguard_host_core::ids::OperationId;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{Dir, StorageError, format, sequence, write};

/// The domain the backup's operations carry, the one the barrier lets through.
pub const DOMAIN: &str = BARRIER_DOMAIN;
/// The directory below `host/`.
pub const DIRECTORY: &str = "backups";
/// The inventory sidecar.
pub const INVENTORY: &str = "INVENTORY.cborseq";
/// The signed manifest.
pub const MANIFEST: &str = "MANIFEST.cose";
/// The backup's state view.
pub const STATE: &str = "STATE";
/// The roots the inventory covers, below the volume (`req1-iam-community.md` Files on the volume:
/// backup roots become `host`, `spaces` and `operations`): `host` the Host's own space, `spaces`
/// every Plane's space, each tenant's directories with it, and `operations` the Host's operational
/// state. A manifest names the roots it bound, and is verified on those; one that names another,
/// `data` of an earlier layout among them, is refused.
pub const ROOTS: [&str; 3] = ["host", "operations", "spaces"];

/// The stores the barrier holds: their journals never grow outside the mutation transaction, so a
/// snapshot must hold them exactly as inventoried, never a prefix with frames past it (BUG-0184).
const HELD_BY_THE_BARRIER: [&str; 4] =
    ["host/authz/", "host/keys/", "host/identity/", "host/holds/"];
/// The same, below `spaces/<plane_id>/`: each space's key sets, whose maintenance waits for the
/// barrier as the Host's rings' does, and the journal of its side of its memberships.
const HELD_BY_THE_BARRIER_IN_A_SPACE: [&str; 2] = ["keys/", "members/journal.cborseq"];

/// The space of a file at `path` below the volume, by its plane id, and its path below it:
/// `spaces/<plane_id>/<rest>`.
fn space_of(path: &str) -> Option<(&str, &str)> {
    path.strip_prefix(crate::spaces::DIRECTORY)?
        .strip_prefix('/')?
        .split_once('/')
}

/// The path below its space of a file at `path` below the volume.
fn in_a_space(path: &str) -> Option<&str> {
    space_of(path).map(|(_, rest)| rest)
}

/// What the Plane of the space `path` is in declares of it, strict for one that declares nothing.
fn declared(path: &str, rules: &SpaceRules) -> StorageRules {
    space_of(path)
        .map(|(plane_id, _)| rules.of(plane_id))
        .unwrap_or_default()
}

/// The path below its tenant of a file at `path` below the volume,
/// `spaces/<plane_id>/data/tenants/<tenant>/<rest>`.
fn in_a_tenant(path: &str) -> Option<&str> {
    in_a_space(path)?
        .strip_prefix(crate::spaces::DATA)?
        .strip_prefix('/')?
        .strip_prefix(crate::spaces::tenants::TENANTS)?
        .strip_prefix('/')?
        .split_once('/')
        .map(|(_, rest)| rest)
}

/// Views a writer outside the barrier replaces with a later value, never another state: the
/// clock's high-water mark, the status lists the Host holds of the issuer, and what the Plane of a
/// space signs again on a cadence for the same state (BUG-0206). One that changed is information,
/// never a difference.
fn refreshes(path: &str, rules: &SpaceRules) -> bool {
    path == "host/state/CLOCK"
        || in_a_space(path).is_some_and(|rest| declared(path, rules).signed_again.contains(&rest))
        || (path.starts_with("host/authority/lists/") && path.ends_with(".jwt"))
}

/// Whether the file at `at`, at `path` below the volume, is a document a Host keeps of a membership
/// while its members are at work, later than the inventory: a closed list of kinds, each read as what
/// it says it is, and never the memberships themselves ([`Doc::refreshed_as`]).
///
/// [`Doc::refreshed_as`]: crate::membership::store::Doc::refreshed_as
fn refreshed_by_members(path: &str, at: &Path) -> bool {
    in_a_space(path)
        .and_then(|rest| {
            rest.strip_prefix(membership::files::DIRECTORY)?
                .strip_prefix('/')
        })
        .is_some_and(|below| membership::files::refreshed(at, below))
}

/// What the file at `at`, at `path` below the volume, which the inventory of a backup prepared at
/// `since` does not bind as it is, was written past the prepare as: a document of a membership, or
/// what its Plane declares ([`StorageRules::meanwhile`]). `None` is a difference.
fn meanwhile(path: &str, at: &Path, rules: &SpaceRules, since: u64) -> Option<Told> {
    if refreshed_by_members(path, at) {
        return Some(Told::Refreshed);
    }
    let rest = in_a_space(path)?;
    declared(path, rules)
        .meanwhile
        .iter()
        .find_map(|rule| {
            let path = rest.strip_prefix(rule.below)?;
            Some((rule.told)(&Written { path, at, since }))
        })
        .flatten()
}

/// The stores of a writer the barrier does not pause that may start a file past the prepare: the
/// audit, the Host's and each space's, whose writer opens a trail, its index entry and its day on
/// a resource's first record.
const STARTED_OUTSIDE_THE_BARRIER: [&str; 1] = ["host/audit/"];
/// The same, below `spaces/<plane_id>/`.
const STARTED_OUTSIDE_THE_BARRIER_IN_A_SPACE: [&str; 1] = ["audit/"];

/// Whether the file at `path` below the volume may grow past its inventory in a snapshot: an
/// append-only file of a writer the barrier does not pause. A store of a tenant is written only
/// inside the mutation transaction, so the barrier holds it, but for those its Plane declares.
fn grows_outside_the_barrier(path: &str, rules: &SpaceRules) -> bool {
    let held_in = |path: &str, held: &[&str]| {
        held.iter()
            .any(|held| path == *held || (held.ends_with('/') && path.starts_with(held)))
    };
    !held_in(path, &HELD_BY_THE_BARRIER)
        && in_a_space(path).is_none_or(|rest| !held_in(rest, &HELD_BY_THE_BARRIER_IN_A_SPACE))
        && in_a_tenant(path).is_none_or(|rest| {
            held_in(
                rest,
                declared(path, rules).issued_outside_the_barrier_in_a_tenant,
            )
        })
}
/// How long a barrier holds at most before it aborts and mutations resume.
pub const LIFETIME: Duration = Duration::from_secs(10 * 60);
/// How long a prepare waits for the operations already in flight.
pub const DRAIN: Duration = Duration::from_secs(30);
/// The record version this build writes and reads.
const VERSION: i64 = 1;
/// The largest inventory item: a path and a few numbers.
pub const MAX_ITEM: usize = 64 * 1024;
/// The largest manifest envelope.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// The operations and their audit actions.
pub const PREPARE: &str = super::mutation::BARRIER_OPERATIONS[0];
pub const FINALIZE: &str = super::mutation::BARRIER_OPERATIONS[1];
pub const ABORT: &str = super::mutation::BARRIER_OPERATIONS[2];
pub const PREPARED_ACTION: &str = "host.backup.prepared";
pub const FINALIZED_ACTION: &str = "host.backup.finalized";
pub const ABORTED_ACTION: &str = "host.backup.aborted";

/// A backup's state.
pub const PREPARED: &str = "prepared";
pub const FINALIZED: &str = "finalized";
pub const ABORTED: &str = "aborted";

fn storage(error: impl std::fmt::Display) -> String {
    format!("the backups: {error}")
}

pub(super) fn uint(value: u64, what: &str) -> Result<Value, String> {
    i64::try_from(value)
        .map(Value::Int)
        .map_err(|_| format!("{what} is out of range"))
}

/// A canonical map's members, closed to labels `1..=highest`, in order.
pub(super) fn labelled(
    bytes: &[u8],
    what: &str,
    highest: i64,
) -> Result<BTreeMap<i64, Value>, String> {
    let value = cbor::decode_canonical(bytes).map_err(|error| format!("{what}: {error}"))?;
    labelled_value(value, what, highest)
}

pub(super) fn labelled_value(
    value: Value,
    what: &str,
    highest: i64,
) -> Result<BTreeMap<i64, Value>, String> {
    let Value::Map(pairs) = value else {
        return Err(format!("{what} is a map"));
    };
    let mut held = BTreeMap::new();
    for (key, value) in pairs {
        match key {
            Value::Int(label) if (1..=highest).contains(&label) => {
                held.insert(label, value);
            }
            _ => return Err(format!("{what} holds an unknown label")),
        }
    }
    match held.get(&1) {
        Some(Value::Int(version)) if *version != VERSION => Err(format!(
            "{what} of version {version}, which this build does not read"
        )),
        _ => Ok(held),
    }
}

pub(super) fn take_uint(
    held: &mut BTreeMap<i64, Value>,
    label: i64,
    what: &str,
) -> Result<u64, String> {
    match held.remove(&label) {
        Some(Value::Int(value)) if value >= 0 => Ok(value as u64),
        _ => Err(format!("{what} is an unsigned integer")),
    }
}

pub(super) fn take_text(
    held: &mut BTreeMap<i64, Value>,
    label: i64,
    what: &str,
) -> Result<String, String> {
    match held.remove(&label) {
        Some(Value::Text(text)) => Ok(text),
        _ => Err(format!("{what} is text")),
    }
}

fn take_optional_text(
    held: &mut BTreeMap<i64, Value>,
    label: i64,
    what: &str,
) -> Result<Option<String>, String> {
    match held.remove(&label) {
        None => Ok(None),
        Some(Value::Text(text)) => Ok(Some(text)),
        Some(_) => Err(format!("{what} is text")),
    }
}

pub(super) fn take_bytes<const N: usize>(
    held: &mut BTreeMap<i64, Value>,
    label: i64,
    what: &str,
) -> Result<[u8; N], String> {
    match held.remove(&label) {
        Some(Value::Bytes(bytes)) => bytes.try_into().map_err(|_| format!("{what} is {N} bytes")),
        _ => Err(format!("{what} is {N} bytes")),
    }
}

pub(super) fn finish(held: BTreeMap<i64, Value>, what: &str) -> Result<(), String> {
    match held.keys().next() {
        None => Ok(()),
        Some(label) => Err(format!("{what} holds the unexpected label {label}")),
    }
}

/// One root of the volume as the manifest binds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub name: String,
    pub files: u64,
    pub bytes: u64,
    pub digest: [u8; 32],
}

/// The snapshot manifest's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub operation_id: [u8; 16],
    pub volume_id: [u8; 16],
    pub host_id: HostId,
    pub revisions: BTreeMap<String, u64>,
    pub roots: Vec<Root>,
    pub at: u64,
    pub inventory_digest: [u8; 32],
    pub recovery_key_id: Option<String>,
    pub encryption_profile: Option<String>,
}

impl SnapshotManifest {
    /// The canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut pairs = vec![
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::Bytes(self.operation_id.to_vec())),
            (Value::Int(3), Value::Bytes(self.volume_id.to_vec())),
            (
                Value::Int(4),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (
                Value::Int(5),
                Value::Map(
                    self.revisions
                        .iter()
                        .map(|(name, revision)| {
                            Ok((Value::Text(name.clone()), uint(*revision, "a revision")?))
                        })
                        .collect::<Result<_, String>>()?,
                ),
            ),
            (
                Value::Int(6),
                Value::Array(
                    self.roots
                        .iter()
                        .map(|root| {
                            Ok(Value::Map(vec![
                                (Value::Int(1), Value::Text(root.name.clone())),
                                (Value::Int(2), uint(root.files, "a root's files")?),
                                (Value::Int(3), uint(root.bytes, "a root's bytes")?),
                                (Value::Int(4), Value::Bytes(root.digest.to_vec())),
                            ]))
                        })
                        .collect::<Result<_, String>>()?,
                ),
            ),
            (Value::Int(7), uint(self.at, "the manifest's time")?),
            (Value::Int(8), Value::Bytes(self.inventory_digest.to_vec())),
        ];
        if let Some(id) = &self.recovery_key_id {
            pairs.push((Value::Int(9), Value::Text(id.clone())));
        }
        if let Some(profile) = &self.encryption_profile {
            pairs.push((Value::Int(10), Value::Text(profile.clone())));
        }
        cbor::encode(&Value::Map(pairs)).map_err(|error| error.to_string())
    }

    /// Reads the canonical bytes, closed: labels 1 to 8 required, 9 and 10 optional, none other.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        const WHAT: &str = "a snapshot manifest";
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(format!("{WHAT} takes at most {MAX_MANIFEST_BYTES} bytes"));
        }
        let mut held = labelled(bytes, WHAT, 10)?;
        if !held.contains_key(&1) {
            return Err(format!("{WHAT} names no version"));
        }
        held.remove(&1);
        let operation_id = take_bytes::<16>(&mut held, 2, "the operation id")?;
        let volume_id = take_bytes::<16>(&mut held, 3, "the volume id")?;
        let host_id = HostId::from_bytes(take_bytes::<16>(&mut held, 4, "the host id")?);
        let revisions = match held.remove(&5) {
            Some(Value::Map(pairs)) => pairs
                .into_iter()
                .map(|(name, revision)| match (name, revision) {
                    (Value::Text(name), Value::Int(revision)) if revision >= 0 => {
                        Ok((name, revision as u64))
                    }
                    _ => Err("a revision is text and an unsigned integer".to_owned()),
                })
                .collect::<Result<_, _>>()?,
            _ => return Err("the revisions are a map".to_owned()),
        };
        let roots = match held.remove(&6) {
            Some(Value::Array(roots)) => roots
                .into_iter()
                .map(|root| {
                    let mut root = labelled_value(root, "a root", 4)?;
                    let read = Root {
                        name: take_text(&mut root, 1, "a root's name")?,
                        files: take_uint(&mut root, 2, "a root's files")?,
                        bytes: take_uint(&mut root, 3, "a root's bytes")?,
                        digest: take_bytes::<32>(&mut root, 4, "a root's digest")?,
                    };
                    finish(root, "a root")?;
                    Ok(read)
                })
                .collect::<Result<_, String>>()?,
            _ => return Err("the roots are an array".to_owned()),
        };
        let at = take_uint(&mut held, 7, "the manifest's time")?;
        let inventory_digest = take_bytes::<32>(&mut held, 8, "the inventory digest")?;
        let recovery_key_id = take_optional_text(&mut held, 9, "the recovery-key id")?;
        let encryption_profile = take_optional_text(&mut held, 10, "the encryption profile")?;
        finish(held, WHAT)?;
        Ok(Self {
            operation_id,
            volume_id,
            host_id,
            revisions,
            roots,
            at,
            inventory_digest,
            recovery_key_id,
            encryption_profile,
        })
    }
}

/// One file the inventory binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Below the volume, `/`-separated, starting with its root.
    pub path: String,
    pub length: u64,
    pub digest: [u8; 32],
    /// A journal segment or a CBOR sequence: a snapshot may hold it longer, never different.
    pub append: bool,
}

impl Entry {
    /// The canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        cbor::encode(&Value::Map(vec![
            (Value::Int(1), Value::Text(self.path.clone())),
            (Value::Int(2), uint(self.length, "a file's length")?),
            (Value::Int(3), Value::Bytes(self.digest.to_vec())),
            (Value::Int(4), Value::Bool(self.append)),
        ]))
        .map_err(|error| error.to_string())
    }

    /// One inventory item, closed, its path below one of `roots`.
    fn read(value: Value, roots: &[&str]) -> Result<Self, String> {
        let Value::Map(pairs) = value else {
            return Err("an inventory item is a map".to_owned());
        };
        let mut held = BTreeMap::new();
        for (key, value) in pairs {
            match key {
                Value::Int(label) if (1..=4).contains(&label) => {
                    held.insert(label, value);
                }
                _ => return Err("an inventory item holds an unknown label".to_owned()),
            }
        }
        let entry = Self {
            path: take_text(&mut held, 1, "a file's path").and_then(|path| {
                below_a_root(&path, roots)
                    .then_some(path)
                    .ok_or_else(|| "a file's path is not below a root".to_owned())
            })?,
            length: take_uint(&mut held, 2, "a file's length")?,
            digest: take_bytes::<32>(&mut held, 3, "a file's digest")?,
            append: match held.remove(&4) {
                Some(Value::Bool(append)) => append,
                _ => return Err("a file's kind is a boolean".to_owned()),
            },
        };
        finish(held, "an inventory item")?;
        Ok(entry)
    }
}

// conformance: boundary
/// The inventory `bytes` hold, as a backend keeps it beside its manifest: the items' canonical
/// bytes one after the other, each at most [`MAX_ITEM`] bytes, read before it is parsed, and closed,
/// its path below one of `roots`.
pub fn decode_inventory(bytes: &[u8], roots: &[&str]) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let window = &bytes[at..bytes.len().min(at + MAX_ITEM)];
        let (item, taken) = cbor::decode_canonical_prefix(window)
            .map_err(|error| format!("an inventory item: {error}"))?;
        entries.push(Entry::read(item, roots)?);
        at += taken;
    }
    Ok(entries)
}

/// SHA-256 of the inventory domain and `items`' canonical bytes, in order.
pub fn inventory_digest<'a>(
    items: impl IntoIterator<Item = &'a Entry>,
) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(digest::SNAPSHOT_INVENTORY.as_bytes());
    for item in items {
        hasher.update(item.encode()?);
    }
    Ok(hasher.finalize().into())
}

/// SHA-256 of `path`'s first `limit` bytes (all of them when `None`), and how many it read.
fn file_digest(path: &Path, limit: Option<u64>) -> Result<([u8; 32], u64), String> {
    let file = std::fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut reader: Box<dyn std::io::Read> = match limit {
        Some(limit) => Box::new(file.take(limit)),
        None => Box::new(file),
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut read = 0u64;
    loop {
        let taken = reader
            .read(&mut buffer)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if taken == 0 {
            break;
        }
        hasher.update(&buffer[..taken]);
        read += taken as u64;
    }
    Ok((hasher.finalize().into(), read))
}

/// Whether the file at `path`, named `name`, at `below` under the volume, only ever grows past the
/// barrier: a storage journal segment or a CBOR sequence of a writer the barrier does not pause.
fn appends(below: &str, path: &Path, name: &str, rules: &SpaceRules) -> bool {
    if !grows_outside_the_barrier(below, rules) {
        return false;
    }
    if name.ends_with(".cborseq") {
        return true;
    }
    let mut head = [0u8; 8];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .is_ok_and(|()| head == *magic::JOURNAL_SEGMENT.as_bytes())
}

/// Whether the file at `path`, named `name`, at `below` under the volume, which the inventory does
/// not bind, was started past the prepare by a writer the barrier does not pause: an append-only
/// file, or a file of the audit's store.
fn started(below: &str, path: &Path, name: &str, rules: &SpaceRules) -> bool {
    appends(below, path, name, rules)
        || (grows_outside_the_barrier(below, rules)
            && (STARTED_OUTSIDE_THE_BARRIER
                .iter()
                .any(|store| below.starts_with(store))
                || in_a_space(below).is_some_and(|rest| {
                    STARTED_OUTSIDE_THE_BARRIER_IN_A_SPACE
                        .iter()
                        .any(|store| rest.starts_with(store))
                })))
}

/// Every regular file below the roots of the volume at `root`, as `(path below the volume, where
/// it is, its name)`: `host/backups/`, temporaries and `LOCK` files left out, no symbolic link
/// followed, a name that is not UTF-8 refused rather than bound under another. A `LOCK` file says
/// which process holds a volume, a journal or a spool, not what they hold, and a Windows lock is
/// mandatory: the running Host cannot read its own (8-architecture-storage-operations, Backup).
fn files(root: &Path) -> Result<Vec<(String, PathBuf, String)>, String> {
    files_below(root, &ROOTS)
}

/// [`files`] below the roots `roots` alone: those a manifest bound.
fn files_below(root: &Path, roots: &[&str]) -> Result<Vec<(String, PathBuf, String)>, String> {
    let mut found = Vec::new();
    for &name in roots {
        let base = root.join(name);
        if std::fs::symlink_metadata(&base).is_ok_and(|metadata| metadata.is_dir()) {
            walk(&base, name, &mut found)?;
        }
    }
    found.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(found)
}

fn walk(
    dir: &Path,
    relative: &str,
    found: &mut Vec<(String, PathBuf, String)>,
) -> Result<(), String> {
    if relative == format!("host/{DIRECTORY}") {
        return Ok(());
    }
    let listed = std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for entry in listed {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let name = entry.file_name().into_string().map_err(|name| {
            format!(
                "{relative}/{}: a file name that is not UTF-8",
                name.to_string_lossy()
            )
        })?;
        if name.starts_with(permguard_host_core::storage::dir::TEMP_PREFIX) {
            continue;
        }
        let path = entry.path();
        let child = format!("{relative}/{name}");
        if name == permguard_host_core::storage::volume::LOCK && !path.is_dir() {
            continue;
        }
        let metadata =
            std::fs::symlink_metadata(&path).map_err(|error| format!("{child}: {error}"))?;
        if metadata.is_dir() {
            walk(&path, &child, found)?;
        } else if metadata.is_file() {
            found.push((child, path, name));
        }
    }
    Ok(())
}

/// The inventory of the volume at `root`: every file `files` finds, in path order, each with
/// its length and digest. `planes` says which stores of its space each Plane writes past the
/// barrier.
pub fn inventory(root: &Path, planes: &PlaneRules) -> Result<Vec<Entry>, String> {
    let rules = planes.at(root)?;
    files(root)?
        .into_iter()
        .map(|(child, path, name)| {
            let (digest, length) = file_digest(&path, None)?;
            Ok(Entry {
                append: appends(&child, &path, &name, &rules),
                path: child,
                length,
                digest,
            })
        })
        .collect()
}

/// Whether `path` names a file below one of `roots`: its root first, then non-empty segments,
/// none of them `.` or `..`.
fn below_a_root(path: &str, roots: &[&str]) -> bool {
    let mut segments = path.split('/');
    segments.next().is_some_and(|root| roots.contains(&root))
        && path.contains('/')
        && segments.all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// The roots the manifest binds, from `entries` in path order.
pub fn roots_of(entries: &[Entry]) -> Result<Vec<Root>, String> {
    roots_named(entries, &ROOTS)
}

/// The roots `names` bind, from `entries` in path order.
pub fn roots_named(entries: &[Entry], names: &[&str]) -> Result<Vec<Root>, String> {
    names
        .iter()
        .map(|name| {
            let prefix = format!("{name}/");
            let held: Vec<&Entry> = entries
                .iter()
                .filter(|entry| entry.path.starts_with(&prefix))
                .collect();
            Ok(Root {
                name: (*name).to_owned(),
                files: held.len() as u64,
                bytes: held.iter().map(|entry| entry.length).sum(),
                digest: inventory_digest(held.iter().copied())?,
            })
        })
        .collect()
}

/// A backup's state, as its view holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// `prepared`, `finalized` or `aborted`.
    pub state: String,
    /// When it entered that state, seconds.
    pub at: u64,
    /// The storage driver's snapshot id, once finalized.
    pub snapshot_id: Option<String>,
}

impl State {
    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut pairs = vec![
            (Value::Int(1), Value::Int(VERSION)),
            (Value::Int(2), Value::Text(self.state.clone())),
            (Value::Int(3), uint(self.at, "the state's time")?),
        ];
        if let Some(id) = &self.snapshot_id {
            pairs.push((Value::Int(4), Value::Text(id.clone())));
        }
        cbor::encode(&Value::Map(pairs)).map_err(|error| error.to_string())
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        const WHAT: &str = "a backup's state";
        let mut held = labelled(bytes, WHAT, 4)?;
        if held.remove(&1).is_none() {
            return Err(format!("{WHAT} names no version"));
        }
        let state = Self {
            state: take_text(&mut held, 2, "the state")?,
            at: take_uint(&mut held, 3, "the state's time")?,
            snapshot_id: take_optional_text(&mut held, 4, "the snapshot id")?,
        };
        finish(held, WHAT)?;
        if ![PREPARED, FINALIZED, ABORTED].contains(&state.state.as_str()) {
            return Err(format!("`{}` is not a backup's state", state.state));
        }
        Ok(state)
    }
}

/// The barrier in force: which backup holds it, the digest of its token, until when.
#[derive(Clone)]
struct Held {
    operation_id: OperationId,
    token_digest: [u8; 32],
    expires_at: u64,
    until: Instant,
}

/// What a prepare answers: the token is answered here and nowhere else.
#[derive(Clone)]
pub struct Prepared {
    pub operation_id: OperationId,
    pub revision: u64,
    pub manifest: Vec<u8>,
    pub token: String,
    pub expires_at: u64,
}

/// The token is a secret: never in a `Debug`.
impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("operation_id", &self.operation_id)
            .field("revision", &self.revision)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What a finalize or an abort answers: the backup it ended, and its own operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub backup: OperationId,
    pub operation_id: OperationId,
    pub revision: u64,
}

/// One backup the Host knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub operation_id: String,
    /// When it was prepared, seconds.
    pub at: u64,
    pub state: String,
    pub snapshot_id: Option<String>,
    /// When it was finalized or aborted, seconds.
    pub ended_at: Option<u64>,
    /// Its signed manifest, as the prepare wrote it.
    pub manifest: Option<Vec<u8>>,
}

/// Why a backup operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// A backup is already prepared.
    Busy,
    /// No prepared backup answers to the token.
    Unknown,
    /// The snapshot id is not one.
    InvalidSnapshotId(String),
    /// The barrier, the signing ring or the volume could not serve it.
    Unavailable(String),
    /// A credential was cut off while the backup was prepared: it is aborted (BUG-0389).
    Spoiled,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("a backup is already prepared: finalize or abort it first"),
            Self::Unknown => f.write_str("no prepared backup answers to this token"),
            Self::InvalidSnapshotId(detail) => write!(f, "the snapshot id: {detail}"),
            Self::Unavailable(detail) => f.write_str(detail),
            Self::Spoiled => f.write_str(
                "a credential was cut off while the backup was prepared, and the snapshot may not \
                 hold it: the backup is aborted, prepare it again",
            ),
        }
    }
}

/// What names the backup an ending ends.
#[derive(Clone, Copy)]
enum Ending<'a> {
    /// The token its prepare answered.
    Token(&'a str),
    /// Its operation, once its barrier expired.
    Expired(OperationId),
}

/// What a backup signs with and binds.
pub struct Signing<'a> {
    pub ring: &'a Ring,
    pub host_id: HostId,
    pub recovery_key_id: Option<String>,
    pub encryption_profile: Option<String>,
}

/// The Host's backups on one volume.
pub struct Backups {
    root: PathBuf,
    volume_id: [u8; 16],
    /// What the Planes of this Host declare of their spaces.
    planes: PlaneRules,
    dir: Dir,
    held: Mutex<Option<Held>>,
    lifetime: Duration,
    /// Whether the one timer thread that aborts expired barriers runs.
    timer: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for Backups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backups")
            .field("dir", &self.dir.path())
            .finish_non_exhaustive()
    }
}

/// Two digests compared in time that does not depend on where they differ.
fn same(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
        == 0
}

impl Backups {
    /// Opens `host/backups/` on `volume`, changing nothing: the transaction's recovery meets its
    /// operations before [`Backups::cut`] judges what a restart left prepared. `planes` are the
    /// rules the Planes of this Host declare of their spaces.
    pub fn open(volume: &Volume, planes: PlaneRules) -> Result<Self, StorageError> {
        let dir = volume.host().subdir(DIRECTORY, true)?;
        dir.sweep_temps()?;
        Ok(Self {
            root: volume.root().to_path_buf(),
            volume_id: volume.id(),
            planes,
            dir,
            held: Mutex::new(None),
            lifetime: LIFETIME,
            timer: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// A backup still `prepared` after recovery was cut short by a restart, whose barrier went
    /// with the process: it is recorded `aborted`, and answered so the caller audits it. Called
    /// after `Mutations::recover`, so an ending a crash left open is judged on the state its own
    /// write left, never on this one.
    pub fn cut(&self, now: u64) -> Result<Vec<String>, StorageError> {
        let mut cut = Vec::new();
        for name in self.dir.subdirs()? {
            let operation = self.dir.subdir(&name, false)?;
            let Some(state) = read_state(&operation)? else {
                continue;
            };
            if state.state == PREPARED {
                write_state(
                    &operation,
                    &State {
                        state: ABORTED.to_owned(),
                        at: now,
                        snapshot_id: None,
                    },
                )?;
                cut.push(name);
            }
        }
        Ok(cut)
    }

    /// Records, through the transaction, the abort of every backup a restart cut short — `cut`, as
    /// [`Backups::cut`] answered it — so the trail says how each ended. Answers how many were
    /// recorded; one that cannot be is logged, its state already `aborted` on the volume.
    pub fn record_cut(&self, mutations: &Mutations, cut: &[String], now: u64) -> usize {
        let mut recorded = 0;
        for name in cut {
            let operation = match self.dir.subdir(name, false) {
                Ok(operation) => operation,
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.backup_cut_unrecorded",
                        component = "host",
                        backup = name.as_str(),
                        error = %error,
                        "a backup a restart cut short is aborted and its record could not be written"
                    );
                    continue;
                }
            };
            let revision = mutations.order();
            let answered = mutations.run(
                Begin {
                    domain: DOMAIN,
                    operation: ABORT,
                    action: ABORTED_ACTION,
                    initiator: Initiator::System("backup".to_owned()),
                    request: None,
                    target: Some(name.clone()),
                },
                |applying| {
                    write_state(
                        &operation,
                        &State {
                            state: ABORTED.to_owned(),
                            at: now,
                            snapshot_id: None,
                        },
                    )
                    .map(|()| Applied {
                        revision,
                        target: Some(name.clone()),
                        value: applying.operation_id().to_string(),
                    })
                    .map_err(|error| Failure::Indeterminate(storage(error)))
                },
            );
            match answered {
                Ok(_) => recorded += 1,
                Err(error) => tracing::warn!(
                    event.name = "host.backup_cut_unrecorded",
                    component = "host",
                    backup = name.as_str(),
                    error = %error,
                    "a backup a restart cut short is aborted and its record could not be written"
                ),
            }
        }
        recorded
    }

    /// This store with barriers lasting `lifetime`: for a test that watches one expire.
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// The volume this store's backups snapshot.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Prepares a backup (WP-7.8): raises the barrier, then, as one operation of the transaction,
    /// takes the inventory, signs the manifest under `host.operations`, writes both beside its
    /// state and flushes the roots. The token is answered here once; the Host keeps its digest.
    pub fn prepare(
        &self,
        mutations: &Mutations,
        initiator: Initiator,
        signing: &Signing<'_>,
        now: u64,
    ) -> Result<Prepared, Refused> {
        // A barrier past its deadline is recorded aborted before another is raised.
        self.expire(mutations, now);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.is_some() {
            return Err(Refused::Busy);
        }
        let (token, token_digest) = mint_token()?;
        let until = Instant::now() + self.lifetime;
        mutations
            .quiesce(until, DRAIN)
            .map_err(Refused::Unavailable)?;
        let revision = mutations.order();
        let answered = mutations.run(
            Begin {
                domain: DOMAIN,
                operation: PREPARE,
                action: PREPARED_ACTION,
                initiator,
                request: None,
                target: None,
            },
            |applying| {
                let operation_id = applying.operation_id();
                self.snapshot(&operation_id, revision, signing, now)
                    .map(|manifest| Applied {
                        revision,
                        target: Some(operation_id.to_string()),
                        value: (operation_id.to_string(), B64.encode(manifest)),
                    })
                    .map_err(Failure::Refused)
            },
        );
        let (operation_id, manifest) = match answered {
            Ok(Outcome::Applied((id, manifest)) | Outcome::Replayed((id, manifest))) => {
                match parse_operation(&id) {
                    Some(operation_id) => (operation_id, manifest),
                    None => {
                        mutations.release();
                        return Err(Refused::Unavailable("an operation id".to_owned()));
                    }
                }
            }
            Ok(Outcome::Reconciled { .. }) => {
                mutations.release();
                return Err(Refused::Unavailable(
                    "the prepare was reconciled by recovery: prepare again".to_owned(),
                ));
            }
            Err(error) => {
                mutations.release();
                return Err(Refused::Unavailable(error.to_string()));
            }
        };
        let expires_at = now + self.lifetime.as_secs();
        *held = Some(Held {
            operation_id,
            token_digest,
            expires_at,
            until,
        });
        // An inventory that outlasted the barrier was taken while mutations had resumed: the
        // backup is aborted rather than answered as if it held.
        if Instant::now() >= until {
            drop(held);
            let _ = self.end(
                mutations,
                Initiator::System("backup".to_owned()),
                Ending::Expired(operation_id),
                ABORT,
                ABORTED_ACTION,
                State {
                    state: ABORTED.to_owned(),
                    at: now,
                    snapshot_id: None,
                },
            );
            return Err(Refused::Unavailable(
                "the inventory outlasted the barrier: the backup is aborted".to_owned(),
            ));
        }
        Ok(Prepared {
            operation_id,
            revision,
            manifest: B64
                .decode(manifest)
                .map_err(|error| Refused::Unavailable(error.to_string()))?,
            token,
            expires_at,
        })
    }

    /// The inventory, the signed manifest and the `prepared` state of `operation_id`, every root
    /// flushed after; answers the manifest's bytes.
    fn snapshot(
        &self,
        operation_id: &OperationId,
        revision: u64,
        signing: &Signing<'_>,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        let entries = inventory(&self.root, &self.planes)?;
        let manifest = SnapshotManifest {
            operation_id: *operation_id.as_bytes(),
            volume_id: self.volume_id,
            host_id: signing.host_id,
            revisions: BTreeMap::from([("mutations".to_owned(), revision)]),
            roots: roots_of(&entries)?,
            at: now,
            inventory_digest: inventory_digest(&entries)?,
            recovery_key_id: signing.recovery_key_id.clone(),
            encryption_profile: signing.encryption_profile.clone(),
        };
        let signed = sign(signing.ring, &manifest)?;
        let operation = self
            .dir
            .subdir(&operation_id.to_string(), true)
            .map_err(storage)?;
        let mut items = Vec::new();
        for entry in &entries {
            items.extend(entry.encode()?);
        }
        write::replace_bytes(&operation, INVENTORY, &items).map_err(storage)?;
        write::replace_bytes(&operation, MANIFEST, &signed).map_err(storage)?;
        write_state(
            &operation,
            &State {
                state: PREPARED.to_owned(),
                at: now,
                snapshot_id: None,
            },
        )
        .map_err(storage)?;
        // Every root flushed: what the storage driver snapshots next is what the manifest names.
        for name in ROOTS {
            if let Err(error) = sync_tree(&self.root.join(name)) {
                // The prepare is refused, so the operation is not left `prepared` with no barrier
                // behind it: it is aborted as a restart would cut it, which is also what cuts it
                // should this write fail too. The refused PREPARE the transaction records is its
                // trail: no separate abort is journaled for an operation that never answered.
                let _ = write_state(
                    &operation,
                    &State {
                        state: ABORTED.to_owned(),
                        at: now,
                        snapshot_id: None,
                    },
                );
                return Err(error);
            }
        }
        Ok(signed)
    }

    /// Finalizes the backup `token` names (WP-7.8): binds the storage driver's `snapshot_id` to
    /// it, records it and lowers the barrier.
    pub fn finalize(
        &self,
        mutations: &Mutations,
        initiator: Initiator,
        token: &str,
        snapshot_id: &str,
        now: u64,
    ) -> Result<Ended, Refused> {
        check_snapshot_id(snapshot_id)?;
        // A cut-off that passed the barrier may be in the snapshot or not: the backup is aborted.
        if mutations.barrier_spoiled() {
            self.end(
                mutations,
                initiator,
                Ending::Token(token),
                ABORT,
                ABORTED_ACTION,
                State {
                    state: ABORTED.to_owned(),
                    at: now,
                    snapshot_id: None,
                },
            )?;
            return Err(Refused::Spoiled);
        }
        self.end(
            mutations,
            initiator,
            Ending::Token(token),
            FINALIZE,
            FINALIZED_ACTION,
            State {
                state: FINALIZED.to_owned(),
                at: now,
                snapshot_id: Some(snapshot_id.to_owned()),
            },
        )
    }

    /// Aborts the backup `token` names: records it and lowers the barrier.
    pub fn abort(
        &self,
        mutations: &Mutations,
        initiator: Initiator,
        token: &str,
        now: u64,
    ) -> Result<Ended, Refused> {
        self.end(
            mutations,
            initiator,
            Ending::Token(token),
            ABORT,
            ABORTED_ACTION,
            State {
                state: ABORTED.to_owned(),
                at: now,
                snapshot_id: None,
            },
        )
    }

    /// Aborts the backup whose barrier has expired, if one has: what a timer and every later
    /// call do, so a prepare nobody ends never holds mutations past its lifetime.
    pub fn expire(&self, mutations: &Mutations, now: u64) -> Option<Ended> {
        let expired = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|held| Instant::now() >= held.until)
            .map(|held| held.operation_id)?;
        self.end(
            mutations,
            Initiator::System("backup".to_owned()),
            Ending::Expired(expired),
            ABORT,
            ABORTED_ACTION,
            State {
                state: ABORTED.to_owned(),
                at: now,
                snapshot_id: None,
            },
        )
        .ok()
    }

    /// Ends the held backup as `state`, when `ending` names it — its token, or its operation once
    /// its barrier expired — checked under the lock, so an expiry never ends a backup prepared
    /// after it: through the transaction, then the barrier lowered.
    fn end(
        &self,
        mutations: &Mutations,
        initiator: Initiator,
        ending: Ending<'_>,
        operation: &'static str,
        action: &'static str,
        state: State,
    ) -> Result<Ended, Refused> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let current = held.clone().ok_or(Refused::Unknown)?;
        match ending {
            Ending::Token(token) => {
                let presented = token_digest(token).ok_or(Refused::Unknown)?;
                if !same(&presented, &current.token_digest) {
                    return Err(Refused::Unknown);
                }
            }
            Ending::Expired(operation_id) => {
                if current.operation_id != operation_id || Instant::now() < current.until {
                    return Err(Refused::Unknown);
                }
            }
        }
        let target = current.operation_id.to_string();
        let operation_dir = self
            .dir
            .subdir(&target, false)
            .map_err(|error| Refused::Unavailable(storage(error)))?;
        let revision = mutations.order();
        let answered = mutations.run(
            Begin {
                domain: DOMAIN,
                operation,
                action,
                initiator,
                request: None,
                target: Some(target.clone()),
            },
            |applying| {
                write_state(&operation_dir, &state)
                    .map(|()| Applied {
                        revision,
                        target: Some(target.clone()),
                        value: applying.operation_id().to_string(),
                    })
                    .map_err(|error| Failure::Indeterminate(storage(error)))
            },
        );
        // Whatever the record came to, the backup is over: the barrier goes, never left holding
        // mutations behind a failed record.
        *held = None;
        mutations.release();
        match answered {
            Ok(Outcome::Applied(id) | Outcome::Replayed(id)) => Ok(Ended {
                backup: current.operation_id,
                operation_id: parse_operation(&id)
                    .ok_or_else(|| Refused::Unavailable("an operation id".to_owned()))?,
                revision,
            }),
            Ok(Outcome::Reconciled { operation_id, .. }) => Ok(Ended {
                backup: current.operation_id,
                operation_id,
                revision,
            }),
            Err(error) => Err(Refused::Unavailable(error.to_string())),
        }
    }

    /// Starts the one timer that aborts a barrier once it expired, unless it runs: it sleeps until
    /// the barrier held ends, aborts it, and stops when none is held. Every backup call expires a
    /// barrier too; the timer records the abort of one nobody calls about.
    pub fn watch(
        self: &std::sync::Arc<Self>,
        mutations: std::sync::Arc<Mutations>,
        now: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> std::io::Result<()> {
        use std::sync::atomic::Ordering;
        if self.timer.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let backups = std::sync::Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("backup-barrier".to_owned())
            .spawn(move || {
                loop {
                    while let Some(until) = backups.held_until() {
                        let left = until.saturating_duration_since(Instant::now());
                        std::thread::sleep(left + Duration::from_millis(10));
                        backups.expire(&mutations, now());
                    }
                    backups.timer.store(false, Ordering::SeqCst);
                    // A prepare between the last look and the flag: this thread takes it on.
                    if backups.held_until().is_none() || backups.timer.swap(true, Ordering::SeqCst)
                    {
                        break;
                    }
                }
            });
        if spawned.is_err() {
            self.timer.store(false, Ordering::SeqCst);
        }
        spawned.map(|_| ())
    }

    /// Until when the held barrier holds, if one is held.
    fn held_until(&self) -> Option<Instant> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|held| held.until)
    }

    /// When the held barrier ends, unix seconds, if one is held.
    pub fn expires_at(&self) -> Option<u64> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|held| held.expires_at)
    }

    /// Every backup this Host knows, newest first, the transaction's order telling apart two of one
    /// second.
    pub fn list(&self) -> Result<Vec<Listed>, String> {
        let mut listed = Vec::new();
        let mut ordered = Vec::new();
        for name in self.dir.subdirs().map_err(storage)? {
            let operation = self.dir.subdir(&name, false).map_err(storage)?;
            let Some(state) = read_state(&operation).map_err(storage)? else {
                continue;
            };
            let manifest = operation.read(MANIFEST).map_err(storage)?;
            let read = manifest
                .as_deref()
                .and_then(|bytes| Sign1::decode(bytes).ok())
                .and_then(|envelope| SnapshotManifest::decode(envelope.payload_unverified()).ok());
            let at = read.as_ref().map_or(state.at, |manifest| manifest.at);
            // The transaction's order at the prepare: what tells two backups of one second apart.
            let order = read
                .as_ref()
                .and_then(|manifest| manifest.revisions.get("mutations").copied())
                .unwrap_or_default();
            ordered.push(order);
            listed.push(Listed {
                operation_id: name,
                at,
                ended_at: (state.state != PREPARED).then_some(state.at),
                state: state.state,
                snapshot_id: state.snapshot_id,
                manifest,
            });
        }
        let mut paired: Vec<(u64, Listed)> = ordered.into_iter().zip(listed).collect();
        paired.sort_by(|(left_order, left), (right_order, right)| {
            (right.at, right_order, &right.operation_id).cmp(&(
                left.at,
                left_order,
                &left.operation_id,
            ))
        });
        Ok(paired.into_iter().map(|(_, listed)| listed).collect())
    }
}

/// The Host's backups on whichever backend keeps its state (`req1-iam-community.md` One semantics
/// on both backends; Storage backends: backup as on a volume): a volume's, [`OnVolume`], or the
/// shared backend's, with one prepare, finalize, abort, expiry and listing, so the Operations API
/// serves both the same way.
pub trait BackupStore: Send + Sync {
    /// Raises the barrier, binds what the snapshot must hold in a manifest signed as `signing`
    /// says, and answers the token once.
    fn prepare(
        &self,
        initiator: Initiator,
        signing: &Signing<'_>,
        now: u64,
    ) -> Result<Prepared, Refused>;

    /// Binds the storage driver's `snapshot_id` to the backup `token` names and lowers its
    /// barrier.
    fn finalize(
        &self,
        initiator: Initiator,
        token: &str,
        snapshot_id: &str,
        now: u64,
    ) -> Result<Ended, Refused>;

    /// Ends the backup `token` names and lowers its barrier.
    fn abort(&self, initiator: Initiator, token: &str, now: u64) -> Result<Ended, Refused>;

    /// Aborts a backup whose barrier has expired, if one has: what every call does first.
    fn expire(&self, now: u64) -> Option<Ended>;

    /// Starts what aborts a barrier once it expired, for a backup nobody calls about.
    fn watch(&self, now: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>) -> std::io::Result<()>;

    /// Every backup this Host knows, newest first.
    fn list(&self) -> Result<Vec<Listed>, String>;
}

/// The backups of a volume, [`Backups`], with the file engine whose barrier they raise.
pub struct OnVolume {
    backups: std::sync::Arc<Backups>,
    mutations: std::sync::Arc<Mutations>,
}

impl OnVolume {
    pub fn new(backups: std::sync::Arc<Backups>, mutations: std::sync::Arc<Mutations>) -> Self {
        Self { backups, mutations }
    }
}

impl BackupStore for OnVolume {
    fn prepare(
        &self,
        initiator: Initiator,
        signing: &Signing<'_>,
        now: u64,
    ) -> Result<Prepared, Refused> {
        self.backups
            .prepare(&self.mutations, initiator, signing, now)
    }

    fn finalize(
        &self,
        initiator: Initiator,
        token: &str,
        snapshot_id: &str,
        now: u64,
    ) -> Result<Ended, Refused> {
        self.backups
            .finalize(&self.mutations, initiator, token, snapshot_id, now)
    }

    fn abort(&self, initiator: Initiator, token: &str, now: u64) -> Result<Ended, Refused> {
        self.backups.abort(&self.mutations, initiator, token, now)
    }

    fn expire(&self, now: u64) -> Option<Ended> {
        self.backups.expire(&self.mutations, now)
    }

    fn watch(&self, now: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>) -> std::io::Result<()> {
        self.backups
            .watch(std::sync::Arc::clone(&self.mutations), now)
    }

    fn list(&self) -> Result<Vec<Listed>, String> {
        self.backups.list()
    }
}

/// The backups as the transaction's recovery meets them: an operation shows when its backup's
/// directory holds a state.
impl Domain for Backups {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    /// A prepare (no target) shows once its backup's state exists; a finalize or an abort (the
    /// backup as its target) only once that state is no longer `prepared`, so a crash before its
    /// write is failed, never reconciled as applied. The revision is unknown after a restart: 0.
    fn observe(
        &self,
        operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        let unread = |error: StorageError| error.to_string();
        let name = target.map_or_else(|| operation_id.to_string(), str::to_owned);
        // No directory and no state are answers; a directory or a state that does not read
        // stops the recovery.
        if !self.dir.subdirs().map_err(unread)?.contains(&name) {
            return Ok(None);
        }
        let operation = self.dir.subdir(&name, false).map_err(unread)?;
        let Some(state) = read_state(&operation).map_err(unread)? else {
            return Ok(None);
        };
        if target.is_some() && state.state == PREPARED {
            return Ok(None);
        }
        Ok(Some(Observed {
            revision: 0,
            target: Some(name),
        }))
    }
}

/// The operation id `text`, as its 32 hexadecimal digits print it.
pub fn parse_operation(text: &str) -> Option<OperationId> {
    if text.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    Some(OperationId::from_bytes(bytes))
}

/// A new snapshot token, as a prepare answers it once, base64url, and the digest the Host keeps
/// of it instead: 32 random bytes, so a token is never guessed and never told by its digest.
pub fn mint_token() -> Result<(String, [u8; 32]), Refused> {
    use ring::rand::SecureRandom as _;
    let mut token = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut token)
        .map_err(|_| Refused::Unavailable("the OS random source refused a token".to_owned()))?;
    Ok((B64.encode(token), Sha256::digest(token).into()))
}

/// The digest the Host keeps of the snapshot token `token`; `None` for a text that is no token.
pub fn token_digest(token: &str) -> Option<[u8; 32]> {
    B64.decode(token.trim())
        .ok()
        .map(|bytes| Sha256::digest(bytes).into())
}

/// A storage driver's snapshot id: 1 to 512 printable ASCII characters.
pub fn check_snapshot_id(snapshot_id: &str) -> Result<(), Refused> {
    if snapshot_id.is_empty()
        || snapshot_id.len() > 512
        || !snapshot_id.chars().all(|held| held.is_ascii_graphic())
    {
        return Err(Refused::InvalidSnapshotId(
            "1 to 512 printable ASCII characters, no space".to_owned(),
        ));
    }
    Ok(())
}

fn read_state(dir: &Dir) -> Result<Option<State>, StorageError> {
    write::read_view(dir, STATE, format::VIEW)?
        .map(|bytes| State::decode(&bytes).map_err(StorageError::Corruption))
        .transpose()
}

/// Replaces the state view of the backup in `dir`: the backup's own transitions, and a drill or a
/// test that lays out a snapshot taken inside the barrier.
pub fn write_state(dir: &Dir, state: &State) -> Result<(), StorageError> {
    let body = state.encode().map_err(StorageError::Corruption)?;
    write::replace_view(dir, STATE, format::VIEW, &body)
}

/// Flushes every directory below `path`.
fn sync_tree(path: &Path) -> Result<(), String> {
    if !std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()) {
        return Ok(());
    }
    let dir = Dir::open(path).map_err(storage)?;
    dir.sync().map_err(storage)?;
    for entry in std::fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", path.display()))?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            sync_tree(&entry.path())?;
        }
    }
    Ok(())
}

/// The id of a recovery key (TS-5): `sha256:` and the unpadded base64url SHA-256 of
/// [`digest::BACKUP_RECOVERY_KEY`] and the key's bytes. A fingerprint, so the id is never chosen: a
/// manifest that binds it names exactly one key, and the key proves it holds the id.
pub fn recovery_key_id(key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(digest::BACKUP_RECOVERY_KEY.as_bytes());
    hasher.update(key);
    format!("sha256:{}", B64.encode(hasher.finalize()))
}

/// The snapshot manifest of the barrier a restored volume was snapshotted in (TS-5): the newest
/// backup still `prepared` on it, since the storage driver snapshots the volume between the prepare
/// and its finalize. Read only — nothing is created, swept or replaced — and unverified: the
/// restore trusts the volume as far as its fence and scan let it, and this tells it which recovery
/// key the snapshot was bound to. `None` when the volume holds no prepared backup: a snapshot taken
/// without the barrier, crash-consistent only.
pub fn snapshot_manifest(volume: &Volume) -> Result<Option<SnapshotManifest>, String> {
    let dir = match volume.host().subdir(DIRECTORY, false) {
        Ok(dir) => dir,
        Err(StorageError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(storage(error)),
    };
    let mut newest: Option<(u64, u64, String, SnapshotManifest)> = None;
    for name in dir.subdirs().map_err(storage)? {
        let operation = dir.subdir(&name, false).map_err(storage)?;
        let Some(state) = read_state(&operation).map_err(storage)? else {
            continue;
        };
        if state.state != PREPARED {
            continue;
        }
        let Some(bytes) = operation.read(MANIFEST).map_err(storage)? else {
            continue;
        };
        let envelope = Sign1::decode(&bytes)
            .map_err(|error| format!("the snapshot manifest of {name}: {error}"))?;
        let manifest = SnapshotManifest::decode(envelope.payload_unverified())
            .map_err(|error| format!("the snapshot manifest of {name}: {error}"))?;
        let order = manifest
            .revisions
            .get("mutations")
            .copied()
            .unwrap_or_default();
        let key = (manifest.at, order, name.clone());
        if newest
            .as_ref()
            .is_none_or(|(at, held, held_name, _)| key > (*at, *held, held_name.clone()))
        {
            newest = Some((manifest.at, order, name, manifest));
        }
    }
    Ok(newest.map(|(_, _, _, manifest)| manifest))
}

/// Why a restore does not proceed with the recovery key it was given (TS-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRefused {
    pub code: &'static str,
    pub detail: String,
}

impl std::fmt::Display for KeyRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

/// Whether a restore may proceed (TS-5), before any writable transition: `snapshot` is what
/// [`snapshot_manifest`] found, `configured` the id of the recovery key the operator's
/// configuration resolves — a key's fingerprint, or a qualified provider's key id.
///
/// | Snapshot                         | Configured key       | Below `production` | From `production`        |
/// | -------------------------------- | -------------------- | ------------------ | ------------------------ |
/// | any                              | not resolved here    | as below           | refused                  |
/// | binds a key id                   | the same id          | proceeds           | proceeds                 |
/// | binds a key id                   | another, or none     | refused            | refused                  |
/// | binds none                       | any                  | proceeds           | refused                  |
/// | no manifest found                | any                  | proceeds           | proceeds                 |
///
/// A volume without a prepared backup is a storage snapshot taken without the barrier: only
/// crash-consistent, it passes normal recovery, and it was never bound to a key to verify.
pub fn check_recovery_key(
    snapshot: Option<&SnapshotManifest>,
    configured: Option<&str>,
    resolved: bool,
    profile: permguard_core::assurance::AssuranceProfile,
) -> Result<(), KeyRefused> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::codes::storage;

    let production = profile.at_least(AssuranceProfile::Production);
    let bound = snapshot.and_then(|manifest| manifest.recovery_key_id.as_deref());
    // From `production` the restore holds the key itself, crash-consistent snapshot or not: a
    // provider's id is a string, and a string proves no key.
    if production && !resolved {
        return Err(KeyRefused {
            code: storage::RECOVERY_KEY_MISSING,
            detail: "from `production` a restore resolves the recovery key itself: set \
                     `operations.backup.recovery_key` in `--server-config`"
                .to_owned(),
        });
    }
    match (snapshot, bound, configured) {
        (_, Some(bound), Some(configured)) if bound == configured => Ok(()),
        (_, Some(bound), Some(configured)) => Err(KeyRefused {
            code: storage::RECOVERY_KEY_MISMATCH,
            detail: format!(
                "the snapshot is bound to the recovery key `{bound}`, and the configuration \
                 resolves `{configured}`: restore with the key the backup was encrypted under"
            ),
        }),
        (_, Some(bound), None) => Err(KeyRefused {
            code: storage::RECOVERY_KEY_MISSING,
            detail: format!(
                "the snapshot is bound to the recovery key `{bound}`, and the configuration names \
                 none: set `operations.backup.recovery_key` (or the provider's \
                 `recovery_key_id`) in `--server-config`"
            ),
        }),
        (Some(_), None, _) if production => Err(KeyRefused {
            code: storage::SNAPSHOT_UNBOUND,
            detail: "the snapshot's manifest binds no recovery key, and from `production` every \
                     backup is encrypted under one"
                .to_owned(),
        }),
        _ => Ok(()),
    }
}

/// The COSE_Sign1 `permguard.snapshot.manifest.v1` over `manifest` by the active
/// `host.operations` key, under its kid.
pub fn sign(ring: &Ring, manifest: &SnapshotManifest) -> Result<Vec<u8>, String> {
    if ring.id() != HOST_OPERATIONS {
        return Err(format!(
            "a snapshot manifest is signed under `{HOST_OPERATIONS}`, not `{}`",
            ring.id()
        ));
    }
    let kid = ring.active_key_id().map_err(|error| error.to_string())?;
    let envelope = Sign1::sign_with(
        ring.suite(),
        protected::SNAPSHOT_MANIFEST,
        kid.as_str().as_bytes(),
        manifest.encode()?,
        |bytes| {
            let signature =
                permguard_core::keys::Sign::sign(ring, bytes).map_err(|error| error.to_string())?;
            if signature.key_id() != &kid {
                return Err("the signing key rotated mid-signature".to_owned());
            }
            Ok(signature.bytes().to_vec())
        },
    )
    .map_err(|error| error.to_string())?;
    envelope.encode().map_err(|error| error.to_string())
}

/// What verification found of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consistency {
    /// Every file the manifest binds is in the snapshot as the inventory has it.
    ApplicationConsistent,
    /// The snapshot differs from the manifest: only crash-consistent, it must pass normal
    /// recovery. Each difference, by path.
    CrashConsistent(Vec<String>),
}

/// A snapshot verified against its manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub manifest: SnapshotManifest,
    pub consistency: Consistency,
    /// The append-only files the snapshot holds longer than the inventory: grown past the
    /// prepare, the prefix it bound intact. Information, never a difference.
    pub grown: Vec<String>,
    /// The files the snapshot holds and the inventory does not, started past the prepare by a
    /// writer the barrier does not pause: a journal, a CBOR sequence, an audit trail's files.
    /// Information, never a difference.
    pub started: Vec<String>,
    /// The views a writer outside the barrier replaced with a later value, the clock's high-water
    /// mark (BUG-0206), the documents a coordinator keeps of its members at work and what the Plane of
    /// a space declares, changed or new. Information, never a difference.
    pub refreshed: Vec<String>,
}

/// The payload of `envelope`, a COSE_Sign1 of `protected_type` by the `host.operations` key it
/// names, as the keys bundle `verified` holds it, a revoked key refused (WP-7.8, WP-7.10).
/// `remedy` says how to get a bundle holding the key, when this one does not.
pub fn operations_payload(
    verified: &crate::keys::bundle::Verified,
    envelope: &[u8],
    protected_type: &str,
    remedy: &str,
) -> Result<Vec<u8>, String> {
    use crate::keys::bundle;

    let envelope = Sign1::decode(envelope).map_err(|error| format!("the manifest: {error}"))?;
    let header = envelope
        .header()
        .map_err(|error| format!("the manifest: {error}"))?;
    let kid = String::from_utf8(header.kid.clone())
        .map_err(|_| "the manifest's kid is not text".to_owned())?;
    let revoked = verified.items.iter().any(|item| {
        matches!(item, bundle::Item::Revocation { ring, kid: revoked, .. }
            if ring == HOST_OPERATIONS && *revoked == kid)
    });
    if revoked {
        return Err(format!("the manifest's key `{kid}` is revoked"));
    }
    let (suite, public_key) = verified
        .items
        .iter()
        .find_map(|item| match item {
            bundle::Item::Key {
                ring,
                kid: held,
                jwk,
                ..
            } if ring == HOST_OPERATIONS && *held == kid => serde_json::from_str::<Jwk>(jwk)
                .ok()
                .and_then(|jwk| bundle::public_of(&jwk)),
            _ => None,
        })
        .ok_or_else(|| format!("the bundle holds no `{HOST_OPERATIONS}` key `{kid}`: {remedy}"))?;
    envelope
        .verify(suite, &public_key, protected_type)
        .map(<[u8]>::to_vec)
        .map_err(|error| format!("the manifest's signature: {error}"))
}

/// The manifest `envelope`, verified as the snapshot's (WP-7.8): the keys bundle the operator
/// kept, verified from the identity `pin` for resource `host`; the manifest under that bundle's
/// `host.operations` key it names, for that bundle's Host, a revoked key refused. What every
/// backend's verification starts with.
pub fn verified_manifest(
    envelope: &[u8],
    bundle_manifest: &[u8],
    bundle_items: &[Vec<u8>],
    pin: &str,
) -> Result<SnapshotManifest, String> {
    use crate::keys::bundle;

    if envelope.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "a snapshot manifest takes at most {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    let verified = bundle::verify(bundle_manifest, bundle_items, pin, "host")
        .map_err(|error| format!("the verification bundle: {error}"))?;
    let payload = operations_payload(
        &verified,
        envelope,
        protected::SNAPSHOT_MANIFEST,
        "export it after the prepare",
    )?;
    let manifest = SnapshotManifest::decode(&payload)?;
    if manifest.host_id != verified.identity.host_id {
        return Err("the manifest names another Host than the bundle".to_owned());
    }
    Ok(manifest)
}

/// Whether `entries` are the inventory `manifest` binds, whole and root by root, over roots of
/// `known` alone; answers the roots it bound. A manifest made before a root joined them is
/// verified on the roots it named (BUG-0335).
pub fn bound<'a>(
    manifest: &'a SnapshotManifest,
    entries: &[Entry],
    known: &[&str],
) -> Result<Vec<&'a str>, String> {
    if !same(&inventory_digest(entries)?, &manifest.inventory_digest) {
        return Err("the inventory is not the one the manifest binds".to_owned());
    }
    let names: Vec<&str> = manifest
        .roots
        .iter()
        .map(|root| root.name.as_str())
        .collect();
    if let Some(unknown) = names.iter().find(|name| !known.contains(name)) {
        return Err(format!(
            "the manifest binds a root `{unknown}` this build does not know"
        ));
    }
    if roots_named(entries, &names)? != manifest.roots {
        return Err("the inventory's roots are not the manifest's".to_owned());
    }
    Ok(names)
}

/// Verifies the snapshot at `volume` offline (WP-7.8), from nothing in the snapshot but its files:
///
/// 1. the keys bundle the operator kept, verified from the identity `pin` for resource `host`;
/// 2. the manifest under that bundle's `host.operations` key it names, for that bundle's Host, a
///    revoked key refused;
/// 3. the snapshot's `VOLUME_ID` is the manifest's;
/// 4. the inventory beside the manifest against the manifest's digest and each root's;
/// 5. every file: the same bytes, or for an append-only one the same prefix.
///
/// `planes` are the rules of the Planes this process knows, each held to its own spaces: a space of
/// another is read strictly, so what its Plane wrote past the barrier is a difference.
///
/// A bundle, a signature, a volume or an inventory that does not verify is refused, never
/// labelled; a file that differs labels the snapshot crash-consistent.
pub fn verify(
    volume: &Path,
    planes: &PlaneRules,
    manifest: &[u8],
    bundle_manifest: &[u8],
    bundle_items: &[Vec<u8>],
    pin: &str,
) -> Result<Verdict, String> {
    let manifest = verified_manifest(manifest, bundle_manifest, bundle_items, pin)?;
    let held_id = std::fs::read(volume.join("host").join("VOLUME_ID"))
        .ok()
        .and_then(|bytes| {
            format::decode_file(&bytes, format::VIEW)
                .ok()
                .map(|(_, body)| body.to_vec())
        })
        .ok_or_else(|| "the snapshot holds no readable VOLUME_ID".to_owned())?;
    if held_id != manifest.volume_id {
        return Err("the snapshot is of another volume than the manifest's".to_owned());
    }

    let operation = hex(&manifest.operation_id);
    let inventory_path = volume
        .join("host")
        .join(DIRECTORY)
        .join(&operation)
        .join(INVENTORY);
    let dir = Dir::open(inventory_path.parent().unwrap_or(volume))
        .map_err(|error| format!("the snapshot's inventory: {error}"))?;
    let entries: Vec<Entry> = sequence::read(&dir, INVENTORY, MAX_ITEM)
        .map_err(|error| format!("the snapshot's inventory: {error}"))?
        .items
        .into_iter()
        .map(|item| Entry::read(item, &ROOTS))
        .collect::<Result<_, _>>()?;
    let names = bound(&manifest, &entries, &ROOTS)?;
    // A registry that does not read is a file the inventory binds, so a difference of its own: every
    // space is held to the strict reading then.
    let rules = planes.at(volume).unwrap_or_default();

    let mut differences = Vec::new();
    let mut grown = Vec::new();
    let mut refreshed = Vec::new();
    let mut started_past = Vec::new();
    // A file the snapshot holds and the inventory does not is state past the barrier: a
    // difference, unless a writer the barrier does not pause started it.
    let bound: std::collections::BTreeSet<&str> =
        entries.iter().map(|entry| entry.path.as_str()).collect();
    for (path, at, name) in files_below(volume, &names)? {
        if bound.contains(path.as_str()) {
            continue;
        }
        if started(&path, &at, &name, &rules) {
            started_past.push(path);
            continue;
        }
        match meanwhile(&path, &at, &rules, manifest.at) {
            Some(Told::Started) => started_past.push(path),
            Some(Told::Refreshed) => refreshed.push(path),
            None => differences.push(format!("{path}: not in the manifest")),
        }
    }
    for entry in &entries {
        let path = volume.join(&entry.path);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            differences.push(format!("{}: missing", entry.path));
            continue;
        };
        if !metadata.is_file() {
            differences.push(format!("{}: not a regular file", entry.path));
            continue;
        }
        let refreshes = || {
            refreshes(&entry.path, &rules)
                || meanwhile(&entry.path, &path, &rules, manifest.at) == Some(Told::Refreshed)
        };
        // Whatever the inventory marked, a store the barrier holds never grows: an inventory
        // made before that rule is read under it (BUG-0184).
        let append = entry.append && grows_outside_the_barrier(&entry.path, &rules);
        let shorter = metadata.len() < entry.length;
        let longer = metadata.len() > entry.length;
        if (shorter || longer) && refreshes() {
            refreshed.push(entry.path.clone());
            continue;
        }
        if shorter || (longer && !append) {
            differences.push(format!(
                "{}: {} bytes, the manifest's {}",
                entry.path,
                metadata.len(),
                entry.length
            ));
            continue;
        }
        let (digest, _) = file_digest(&path, Some(entry.length))?;
        if !same(&digest, &entry.digest) {
            if refreshes() {
                refreshed.push(entry.path.clone());
            } else {
                differences.push(format!("{}: other bytes", entry.path));
            }
        } else if longer {
            grown.push(entry.path.clone());
        }
    }
    differences.sort();
    Ok(Verdict {
        grown,
        started: started_past,
        refreshed,
        manifest,
        consistency: if differences.is_empty() {
            Consistency::ApplicationConsistent
        } else {
            Consistency::CrashConsistent(differences)
        },
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    #[test]
    fn the_lock_files_are_held_not_backed_up() {
        let root = std::env::temp_dir().join(format!("pg-backup-locks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (path, bytes) in [
            ("host/LOCK", ""),
            ("host/VOLUME_ID", "id"),
            (
                "spaces/0198f2aa-0000-7000-8000-000000000001/events/LOCK",
                "",
            ),
            (
                "spaces/0198f2aa-0000-7000-8000-000000000001/events/journal",
                "records",
            ),
        ] {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a parent")).expect("a folder");
            std::fs::write(file, bytes).expect("written");
        }
        let bound: Vec<String> = files(&root)
            .expect("the files")
            .into_iter()
            .map(|(path, _, _)| path)
            .collect();
        assert_eq!(
            bound,
            [
                "host/VOLUME_ID",
                "spaces/0198f2aa-0000-7000-8000-000000000001/events/journal"
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    use permguard_core::assurance::AssuranceProfile;

    use super::*;
    use permguard_core::identifier::{Uuid, ZoneId};

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-host-backup-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        dir
    }

    fn manifest() -> SnapshotManifest {
        SnapshotManifest {
            operation_id: [1; 16],
            volume_id: [2; 16],
            host_id: HostId::from_bytes([3; 16]),
            revisions: BTreeMap::from([("mutations".to_owned(), 7)]),
            roots: vec![Root {
                name: "host".to_owned(),
                files: 2,
                bytes: 10,
                digest: [4; 32],
            }],
            at: 1_800_000_000,
            inventory_digest: [5; 32],
            recovery_key_id: Some("kms:recovery".to_owned()),
            encryption_profile: None,
        }
    }

    /// WP-7.8: a manifest round trips, its optional labels absent or present, and is closed: an
    /// unknown label, a missing one or another version is refused.
    #[test]
    fn a_manifest_round_trips_and_is_closed() {
        let held = manifest();
        assert_eq!(
            SnapshotManifest::decode(&held.encode().expect("encodes")).expect("decodes"),
            held
        );
        let bare = SnapshotManifest {
            recovery_key_id: None,
            ..manifest()
        };
        assert_eq!(
            SnapshotManifest::decode(&bare.encode().expect("encodes")).expect("decodes"),
            bare
        );
        let Value::Map(pairs) =
            cbor::decode_canonical(&held.encode().expect("encodes")).expect("canonical")
        else {
            panic!("a map");
        };
        let encode =
            |pairs: Vec<(Value, Value)>| cbor::encode(&Value::Map(pairs)).expect("encodes");
        let mut unknown = pairs.clone();
        unknown.push((Value::Int(11), Value::Int(0)));
        assert!(SnapshotManifest::decode(&encode(unknown)).is_err());
        let mut missing = pairs.clone();
        missing.retain(|(key, _)| *key != Value::Int(8));
        assert!(SnapshotManifest::decode(&encode(missing)).is_err());
        let mut other = pairs;
        other[0].1 = Value::Int(2);
        let refused = SnapshotManifest::decode(&encode(other)).expect_err("another version");
        assert!(refused.contains("version 2"), "{refused}");
    }

    /// WP-7.8: the inventory walks the three roots in path order, leaves out `host/backups/` and
    /// temporaries, marks journal segments and CBOR sequences append-only, and digests each root
    /// and the whole under the inventory domain.
    #[test]
    fn the_inventory_binds_every_file_of_the_roots() {
        let root = scratch("inventory");
        for (path, bytes) in [
            ("host/VOLUME_ID", b"id".as_slice()),
            ("host/backups/x/STATE", b"left out"),
            ("host/.tmp-0123", b"left out"),
            (
                "spaces/0198f2aa-0000-7000-8000-000000000001/data/tenants/platform/zones/z/journal.cborseq",
                b"\xa0",
            ),
            ("operations/audit/seg-1.pgj", b"PGJRNSEG-and-frames"),
            ("operations/keys/key", b"wrapped"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("dirs");
            std::fs::write(path, bytes).expect("written");
        }
        let entries = inventory(&root, &PlaneRules::default()).expect("the inventory");
        let paths: Vec<(&str, bool)> = entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry.append))
            .collect();
        assert_eq!(
            paths,
            vec![
                ("host/VOLUME_ID", false),
                ("operations/audit/seg-1.pgj", true),
                ("operations/keys/key", false),
                // A tenant's catalog is a store the barrier holds: bound exactly (BUG-0184).
                (
                    "spaces/0198f2aa-0000-7000-8000-000000000001/data/tenants/platform/zones/z/journal.cborseq",
                    false
                ),
            ]
        );
        assert_eq!(entries[0].length, 2);
        assert_eq!(entries[0].digest, <[u8; 32]>::from(Sha256::digest(b"id")));
        let roots = roots_of(&entries).expect("roots");
        assert_eq!(
            roots
                .iter()
                .map(|root| (root.name.as_str(), root.files, root.bytes))
                .collect::<Vec<_>>(),
            vec![("host", 1, 2), ("operations", 2, 26), ("spaces", 1, 1)]
        );
        let mut expected = Sha256::new();
        expected.update(b"permguard.snapshot.inventory.v1\n");
        for entry in &entries {
            expected.update(entry.encode().expect("encodes"));
        }
        assert_eq!(
            inventory_digest(&entries).expect("digest"),
            <[u8; 32]>::from(expected.finalize())
        );
        assert_ne!(roots[0].digest, roots[1].digest);
    }

    /// D-617 (`req1-iam-community.md` Restore and clone: the backup manifest and the scan cover
    /// every space and its tenants): the zone root a Control Plane's space minted for a tenant and
    /// the zone key a member space was delivered are files of `spaces`, bound exactly by the
    /// inventory, never as growing, and the restore's scan finds their tenants' directories sound.
    #[test]
    fn the_inventory_binds_each_spaces_zone_roots_and_delivered_keys() {
        use crate::secrets::{Coordinator, KeyVersion, ZoneKeys, ZonePurpose, files};
        use permguard_host_core::ids::PlaneId;
        let root = scratch("zone-secrets");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let (control, data) = (
            PlaneId::from_bytes([0x01; 16]),
            PlaneId::from_bytes([0x02; 16]),
        );
        let tenant = permguard_core::identifier::Tenant::Platform;
        let coordinator = Coordinator::new(
            std::sync::Arc::new(files::FileSpaceSecrets::open(&volume, control).expect("opens")),
            HostId::from_bytes([9; 16]),
            KeyVersion::new(1).expect("v1"),
        );
        let keys = ZoneKeys::open(&volume, data).expect("opens");
        coordinator
            .deliver(
                &keys,
                tenant,
                ZonePurpose::AuditPseudonym,
                &ZoneId::from_bytes([3; 16]),
                &Uuid::from_bytes([3; 16]),
            )
            .expect("delivered");
        let entries = inventory(&root, &PlaneRules::default()).expect("the inventory");
        let bound = |prefix: String| {
            entries
                .iter()
                .filter(|entry| entry.path.starts_with(&prefix))
                .map(|entry| (entry.length, entry.append))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            bound(format!(
                "spaces/{control}/secrets/tenants/{tenant}/zone-root/v1"
            )),
            vec![(32, false)],
            "the tenant's zone root, bound exactly"
        );
        assert_eq!(
            bound(format!("spaces/{data}/secrets/tenants/{tenant}/zone-use/")),
            vec![(32, false)],
            "the key delivered to the member space, bound exactly"
        );
        assert!(
            crate::restore::layout_findings(&root).is_empty(),
            "{:?}",
            crate::restore::layout_findings(&root)
        );
    }

    /// WP-7.8: a backup a restart cut short while prepared is recorded aborted at the next open,
    /// and answered so the caller audits it; one already ended is left as it was.
    #[test]
    fn a_backup_a_restart_cut_short_is_recorded_aborted() {
        let root = scratch("restart");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let backups = Backups::open(&volume, PlaneRules::default()).expect("opens");
        let cut = backups.cut(10).expect("cut");
        assert!(cut.is_empty());
        for (name, state) in [("a".repeat(32), PREPARED), ("b".repeat(32), FINALIZED)] {
            let dir = backups.dir.subdir(&name, true).expect("a backup");
            write_state(
                &dir,
                &State {
                    state: state.to_owned(),
                    at: 5,
                    snapshot_id: None,
                },
            )
            .expect("written");
        }
        drop(backups);
        let backups = Backups::open(&volume, PlaneRules::default()).expect("reopens");
        let cut = backups.cut(20).expect("cut");
        assert_eq!(cut, vec!["a".repeat(32)]);
        let listed = backups.list().expect("listed");
        let states: Vec<(&str, &str, Option<u64>)> = listed
            .iter()
            .map(|listed| {
                (
                    listed.operation_id.as_str(),
                    listed.state.as_str(),
                    listed.ended_at,
                )
            })
            .collect();
        assert!(
            states.contains(&(&*"a".repeat(32), ABORTED, Some(20))),
            "{states:?}"
        );
        assert!(
            states.contains(&(&*"b".repeat(32), FINALIZED, Some(5))),
            "{states:?}"
        );
        assert!(
            backups
                .observe(&OperationId::from_bytes([0xaa; 16]), None)
                .expect("the domain answers")
                .is_some()
        );
        assert!(
            backups
                .observe(&OperationId::from_bytes([0xcc; 16]), None)
                .expect("the domain answers")
                .is_none()
        );
    }

    /// WP-7.8: a snapshot id is 1 to 512 printable ASCII characters, no space, no control.
    #[test]
    fn a_snapshot_id_is_bounded_and_printable() {
        assert!(check_snapshot_id(&"s".repeat(512)).is_ok());
        for refused in [
            String::new(),
            "s".repeat(513),
            "a\tb".to_owned(),
            "a b".to_owned(),
        ] {
            assert!(check_snapshot_id(&refused).is_err(), "`{refused}`");
        }
    }

    /// WP-7.8: a state view names one of the three states, and nothing else.
    #[test]
    fn a_state_is_one_of_three() {
        let held = State {
            state: "held".to_owned(),
            at: 1,
            snapshot_id: None,
        };
        let refused = State::decode(&held.encode().expect("encodes")).expect_err("not a state");
        assert!(refused.contains("not a backup's state"), "{refused}");
        for state in [PREPARED, FINALIZED, ABORTED] {
            let held = State {
                state: state.to_owned(),
                ..held.clone()
            };
            assert_eq!(
                State::decode(&held.encode().expect("encodes")).expect("reads"),
                held
            );
        }
    }

    /// WP-7.8: an inventory item is closed and names a file below a root, nothing outside it.
    #[test]
    fn an_inventory_item_names_a_file_below_a_root() {
        let item = |path: &str| Entry {
            path: path.to_owned(),
            length: 1,
            digest: [0; 32],
            append: false,
        };
        let read = |entry: &Entry| {
            Entry::read(
                cbor::decode_canonical(&entry.encode().expect("encodes")).expect("cbor"),
                &ROOTS,
            )
        };
        assert_eq!(
            read(&item("spaces/a/b")).expect("below a root"),
            item("spaces/a/b")
        );
        for path in [
            "host",
            "other/x",
            "data/x",
            "host/../x",
            "host//x",
            "host/./x",
            "/host/x",
            "host/x/",
        ] {
            assert!(read(&item(path)).is_err(), "`{path}`");
        }
        let Value::Map(mut pairs) =
            cbor::decode_canonical(&item("host/x").encode().expect("encodes")).expect("cbor")
        else {
            panic!("a map");
        };
        pairs.push((Value::Int(5), Value::Int(0)));
        assert!(Entry::read(Value::Map(pairs), &ROOTS).is_err(), "closed");
    }

    /// WP-7.8: an expiry ends only the backup it saw expire, and only past its deadline; a
    /// finalize or an abort shows to recovery only once the state moved on from `prepared`.
    #[test]
    fn an_ending_ends_only_what_it_names() {
        use crate::operations::mutation::Projection;

        struct Silent;
        impl Projection for Silent {
            fn registry(&self) -> &[crate::audit::ActionSchema] {
                crate::audit::REGISTRY
            }

            fn project(&self, _: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
                Ok(())
            }
        }
        let root = scratch("ending");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let mutations = Mutations::open(
            &volume,
            std::sync::Arc::new(Silent),
            std::sync::Arc::new(crate::time::TimeGuard::system(Duration::from_secs(30))),
        )
        .expect("the transaction");
        let backups = Backups::open(&volume, PlaneRules::default()).expect("opens");
        let held = OperationId::from_bytes([0xaa; 16]);
        let name = held.to_string();
        let dir = backups.dir.subdir(&name, true).expect("a backup");
        write_state(
            &dir,
            &State {
                state: PREPARED.to_owned(),
                at: 1,
                snapshot_id: None,
            },
        )
        .expect("prepared");
        assert!(
            backups
                .observe(&held, None)
                .expect("the domain answers")
                .is_some(),
            "its prepare shows"
        );
        assert!(
            backups
                .observe(&OperationId::from_bytes([1; 16]), Some(&name))
                .expect("the domain answers")
                .is_none(),
            "an ending does not show while the backup is prepared"
        );
        let hold = |until: Instant| {
            *backups.held.lock().expect("held") = Some(Held {
                operation_id: held,
                token_digest: [0; 32],
                expires_at: 0,
                until,
            });
        };
        let aborted = || State {
            state: ABORTED.to_owned(),
            at: 2,
            snapshot_id: None,
        };
        let system = || Initiator::System("backup".to_owned());
        hold(Instant::now() + Duration::from_secs(60));
        assert_eq!(
            backups.end(
                &mutations,
                system(),
                Ending::Expired(held),
                ABORT,
                ABORTED_ACTION,
                aborted()
            ),
            Err(Refused::Unknown),
            "not yet expired"
        );
        hold(Instant::now());
        assert_eq!(
            backups.end(
                &mutations,
                system(),
                Ending::Expired(OperationId::from_bytes([0xbb; 16])),
                ABORT,
                ABORTED_ACTION,
                aborted()
            ),
            Err(Refused::Unknown),
            "another backup"
        );
        let ended = backups
            .end(
                &mutations,
                system(),
                Ending::Expired(held),
                ABORT,
                ABORTED_ACTION,
                aborted(),
            )
            .expect("the expired one ends");
        assert_eq!(ended.backup, held);
        assert!(
            backups
                .observe(&ended.operation_id, Some(&name))
                .expect("the domain answers")
                .is_some(),
            "its ending shows once the state moved on"
        );
        assert_eq!(
            read_state(&dir).expect("reads").expect("a state").state,
            ABORTED
        );
    }

    /// WP-7.8b review: a finalize a crash left between its intent and its write is failed by
    /// recovery, never reconciled as applied, because recovery runs before the cut; then the backup
    /// still prepared is cut to `aborted`, and the abort recorded.
    #[test]
    fn an_ending_a_crash_left_open_is_failed_before_the_cut() {
        use crate::operations::mutation::Projection;

        struct Silent;
        impl Projection for Silent {
            fn registry(&self) -> &[crate::audit::ActionSchema] {
                crate::audit::REGISTRY
            }

            fn project(&self, _: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
                Ok(())
            }
        }
        let root = scratch("crash-ending");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let open = || {
            Mutations::open(
                &volume,
                std::sync::Arc::new(Silent),
                std::sync::Arc::new(crate::time::TimeGuard::system(Duration::from_secs(30))),
            )
            .expect("the transaction")
        };
        let backup = OperationId::from_bytes([0xaa; 16]).to_string();
        {
            let mutations = open();
            let backups = Backups::open(&volume, PlaneRules::default()).expect("opens");
            let dir = backups.dir.subdir(&backup, true).expect("a backup");
            write_state(
                &dir,
                &State {
                    state: PREPARED.to_owned(),
                    at: 1,
                    snapshot_id: None,
                },
            )
            .expect("prepared");
            // The finalize's intent is written; its own write never lands, as a crash would leave it.
            let interrupted = mutations.run(
                Begin {
                    domain: DOMAIN,
                    operation: FINALIZE,
                    action: FINALIZED_ACTION,
                    initiator: Initiator::System("test".to_owned()),
                    request: None,
                    target: Some(backup.clone()),
                },
                |_| -> Result<Applied<String>, Failure<String>> {
                    Err(Failure::Indeterminate("the process died".to_owned()))
                },
            );
            assert!(interrupted.is_err());
        }
        let mutations = open();
        let backups = Backups::open(&volume, PlaneRules::default()).expect("reopens");
        let recovered = mutations.recover(&backups).expect("recovered");
        assert!(
            recovered.reconciled.is_empty(),
            "never reconciled as applied"
        );
        assert_eq!(recovered.failed.len(), 1, "the finalize is failed");
        assert_eq!(backups.cut(5).expect("cut"), vec![backup.clone()]);
        assert_eq!(
            backups.record_cut(&mutations, std::slice::from_ref(&backup), 5),
            1
        );
        let listed = backups.list().expect("listed");
        assert_eq!(listed[0].state, ABORTED);
        assert_eq!(listed[0].snapshot_id, None);
    }

    /// TS-5: the id is the key's fingerprint, domain-separated, so two keys never share one.
    #[test]
    fn a_recovery_key_id_is_its_fingerprint() {
        let id = recovery_key_id(b"one key");
        assert!(id.starts_with("sha256:"), "{id}");
        assert_eq!(id.len(), "sha256:".len() + 43);
        assert_eq!(id, recovery_key_id(b"one key"));
        assert_ne!(id, recovery_key_id(b"another key"));
        let mut plain = Sha256::new();
        plain.update(b"one key");
        assert_ne!(
            id,
            format!("sha256:{}", B64.encode(plain.finalize())),
            "domain-separated"
        );
    }

    /// TS-5: a missing or wrong recovery key refuses the restore under every profile; a snapshot
    /// that binds none, or no manifest at all, only from `production`.
    #[test]
    fn a_restore_proceeds_only_with_the_key_the_snapshot_binds() {
        use permguard_core::codes::storage;

        let bound = SnapshotManifest {
            recovery_key_id: Some("sha256:right".to_owned()),
            ..manifest()
        };
        let unbound = SnapshotManifest {
            recovery_key_id: None,
            ..manifest()
        };
        for profile in [
            AssuranceProfile::Development,
            AssuranceProfile::Production,
            AssuranceProfile::Regulated,
        ] {
            let production = profile.at_least(AssuranceProfile::Production);
            assert_eq!(
                check_recovery_key(Some(&bound), Some("sha256:right"), true, profile),
                Ok(())
            );
            assert_eq!(
                check_recovery_key(Some(&bound), Some("sha256:wrong"), true, profile)
                    .expect_err("the wrong key")
                    .code,
                storage::RECOVERY_KEY_MISMATCH
            );
            assert_eq!(
                check_recovery_key(Some(&bound), None, true, profile)
                    .expect_err("no key")
                    .code,
                storage::RECOVERY_KEY_MISSING
            );
            let checked = check_recovery_key(Some(&unbound), Some("sha256:right"), true, profile);
            if production {
                assert_eq!(
                    checked.expect_err("unbound").code,
                    storage::SNAPSHOT_UNBOUND
                );
            } else {
                assert_eq!(checked, Ok(()));
            }
            // From `production` the key is resolved by the restore itself: an id alone is refused.
            let id_only = check_recovery_key(Some(&bound), Some("sha256:right"), false, profile);
            if production {
                assert_eq!(
                    id_only.expect_err("an id alone").code,
                    storage::RECOVERY_KEY_MISSING
                );
                assert_eq!(
                    check_recovery_key(None, None, false, profile)
                        .expect_err("no key at all")
                        .code,
                    storage::RECOVERY_KEY_MISSING
                );
            } else {
                assert_eq!(id_only, Ok(()));
            }
            // A crash-consistent snapshot, without the barrier: nothing was bound.
            assert_eq!(check_recovery_key(None, None, true, profile), Ok(()));
            assert_eq!(
                check_recovery_key(None, Some("sha256:right"), true, profile),
                Ok(())
            );
        }
    }

    /// TS-5: the snapshot a restored volume holds is the newest backup still `prepared`; a
    /// finalized or aborted one is a backup taken before, and a volume without backups has none.
    #[test]
    fn the_snapshot_manifest_is_the_newest_prepared_backup() {
        use permguard_host_core::storage::volume::Volume;

        let root = scratch("snapshot-of");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claims");
        assert_eq!(snapshot_manifest(&volume), Ok(None), "no backups directory");
        assert!(
            !volume.host().path().join(DIRECTORY).exists(),
            "reading created nothing"
        );
        let backups = volume.host().subdir(DIRECTORY, true).expect("creates");
        let write = |name: &str, state: &str, at: u64, key: &str| {
            let dir = backups.subdir(name, true).expect("creates");
            let body = SnapshotManifest {
                at,
                recovery_key_id: Some(key.to_owned()),
                ..manifest()
            }
            .encode()
            .expect("encodes");
            // Read unverified: any signature bytes do.
            let envelope = Sign1::sign_with(
                permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
                protected::SNAPSHOT_MANIFEST,
                b"kid",
                body,
                |_| Ok(vec![0; 64]),
            )
            .expect("signs")
            .encode()
            .expect("encodes");
            write::replace_bytes(&dir, MANIFEST, &envelope).expect("writes");
            write_state(
                &dir,
                &State {
                    state: state.to_owned(),
                    at,
                    snapshot_id: None,
                },
            )
            .expect("writes");
        };
        write("a", FINALIZED, 300, "sha256:finalized");
        write("b", PREPARED, 100, "sha256:older");
        write("c", PREPARED, 200, "sha256:snapshot");
        write("d", ABORTED, 400, "sha256:aborted");
        let found = snapshot_manifest(&volume)
            .expect("reads")
            .expect("a prepared backup");
        assert_eq!(found.recovery_key_id.as_deref(), Some("sha256:snapshot"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
