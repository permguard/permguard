// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One trail: `trails/<class>/<resource digest>/`, below `host/audit/` for the Host's own and
//! below `spaces/<plane_id>/audit/` for a space's.
//!
//! | File                 | Content                                                               |
//! | -------------------- | --------------------------------------------------------------------- |
//! | `META.cbor`          | the class and the structured resource the digest path stands for      |
//! | `YYYY-MM-DD.cborseq` | the records of one UTC day, a CBOR sequence, each record one item     |
//! | `checkpoints/`       | the signed checkpoints ([`super::checkpoint`]), never deleted         |
//! | `ANCHOR.cbor`        | what retention deleted: the first sequence kept and the seal before it |
//!
//! A record is appended and flushed through the storage library before the append returns; an
//! append that fails cuts its own bytes back off. At open the newest day files are read: an
//! incomplete final item shorter than any record can be is a torn write and is cut with the
//! library's `write::truncate`; anything else that does not read is corruption and the trail
//! refuses to open (owner decision of 2026-10-07). The sequence and the chain continue across
//! days and restarts from the last record found, and a record never goes to a day file earlier
//! than the trail's last one, whatever the wall clock says.
//!
//! A day is sealed by a checkpoint once it ended (WP-3.7, owner decisions of 2026-10-11): the
//! engine seals every ended day when a record starts a new one, at its sweeps and on demand. A
//! sealed day is closed: no record goes to it again, whatever the wall clock says, the next one
//! going to the day after. Retention deletes whole sealed days older than the trail's retention
//! only, writing `ANCHOR.cbor` first, through the storage library's tombstones; a trail without
//! a retention keeps every day.

use permguard_core::encoding::hex;
use permguard_core::identifier::HostId;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::time::Duration;

use permguard_objects::cbor::{self, CborError};
use permguard_objects::digest::Digest;

use permguard_host_core::storage::write::{self, Published, publish_immutable};
use permguard_host_core::storage::{Dir, Result as StorageResult, StorageError, tombstone};

use super::Class;
use super::checkpoint::{
    ANCHOR, Anchor, Checkpoint, CheckpointSigner, envelope_digest, file_name, no_checkpoint,
    order_of, ordered, parse_name, read_unverified, silent_name,
};
use super::record::{AuditRecord, MAX_RECORD_BYTES, TrailMeta, digest_of, genesis};

/// The file holding the trail's class and resource.
pub const META: &str = "META.cbor";
/// The directory the checkpoints are published in.
pub const CHECKPOINTS: &str = "checkpoints";
/// The ending of a day file.
pub const DAY_SUFFIX: &str = ".cborseq";
/// The most bytes of a day file read at once by whoever goes through its records one by one.
pub const CHUNK_BYTES: usize = 4 * MAX_RECORD_BYTES;

/// The trail directory of `(class, resource)` below `trails`, created when asked.
pub fn directory(trails: &Dir, class: Class, resource: &str, create: bool) -> StorageResult<Dir> {
    trails
        .subdir(class.as_str(), create)?
        .subdir(&resource_digest(resource), create)
}

/// The directory name a resource is kept under: the SHA-256 of its text, in hex.
pub fn resource_digest(resource: &str) -> String {
    hex(Digest::compute(resource.as_bytes()).raw())
}

/// Where a record starts in its day file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Place {
    /// The record's sequence, or a lower one when only the start of the day is known.
    pub seq: u64,
    /// The bytes of the day file before the record.
    pub offset: u64,
}

/// What one trail is kept in (iteration 03, decision E33): its day files, its checkpoints, its
/// anchor. Everything a trail is, where a record goes, what a seal covers and what retention
/// may delete, is [`Trail`]'s and the same on every backend; this is only where the bytes rest.
///
/// | Backend                   | Keeps a trail in                                                          |
/// | ------------------------- | ------------------------------------------------------------------------- |
/// | [`Dir`], the file backend | `trails/<class>/<resource digest>/` of `host/audit/` or a space's `audit/` |
pub trait TrailStore: Send {
    /// How a message names the trail, or what it keeps under `name`; the trail itself when
    /// `name` is empty.
    fn place(&self, name: &str) -> String;

    /// Makes the trail ready to continue: what an interrupted write left is completed or
    /// removed, and `meta`, the class and the resource the trail is of, is published once.
    fn prepare(&self, meta: &[u8]) -> StorageResult<()>;

    /// The day files held, oldest first.
    fn days(&self) -> StorageResult<Vec<String>>;

    /// The bytes of the day file `name`, whole; none when it holds nothing.
    fn day(&self, name: &str) -> StorageResult<Vec<u8>>;

    /// The bytes of the day file `name` from the record at `from` on, at most `most` of them,
    /// which is never less than [`MAX_RECORD_BYTES`]; none past its last record. A backend may
    /// stop at the last whole record that fits, or cut the one after it.
    fn day_from(&self, name: &str, from: Place, most: usize) -> StorageResult<Vec<u8>>;

    /// Adds `record`, the record `seq`, at the end of the day file `name`, durably. An append
    /// that fails leaves the day file as it found it.
    fn append(&self, name: &str, seq: u64, record: &[u8]) -> StorageResult<()>;

    /// Cuts the day file `name` to its first `to` bytes: what removes a torn final record.
    fn cut(&self, name: &str, to: u64) -> StorageResult<()>;

    /// Removes the day file `name`.
    fn remove_day(&self, name: &str) -> StorageResult<()>;

    /// The names of the checkpoints and of their co-signatures.
    fn checkpoint_names(&self) -> StorageResult<Vec<String>>;

    /// The checkpoint, or the co-signature, `name`.
    fn checkpoint(&self, name: &str) -> StorageResult<Option<Vec<u8>>>;

    /// Publishes `envelope` as the checkpoint, or the co-signature, `name`, once: the same
    /// again is the first, another is refused.
    fn publish_checkpoint(&self, name: &str, envelope: &[u8]) -> StorageResult<()>;

    /// The anchor, when retention deleted a prefix.
    fn anchor(&self) -> StorageResult<Option<Vec<u8>>>;

    /// Replaces the anchor.
    fn replace_anchor(&self, anchor: &[u8]) -> StorageResult<()>;
}

/// Whether `error` says the thing asked for is not there.
fn absent(error: &StorageError) -> bool {
    matches!(error, StorageError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

impl TrailStore for Dir {
    fn place(&self, name: &str) -> String {
        if name.is_empty() {
            self.path().display().to_string()
        } else {
            self.child_path(name).display().to_string()
        }
    }

    fn prepare(&self, meta: &[u8]) -> StorageResult<()> {
        self.sweep_temps()?;
        tombstone::complete(self)?;
        let same = |held: &[u8]| held == meta;
        match publish_immutable(self, META, meta, &same, &same)? {
            Published::Written | Published::AlreadyThere => {}
        }
        self.subdir(CHECKPOINTS, true)?.sweep_temps()?;
        Ok(())
    }

    fn days(&self) -> StorageResult<Vec<String>> {
        let mut names: Vec<String> = self
            .names()?
            .into_iter()
            .filter(|name| name.ends_with(DAY_SUFFIX))
            .collect();
        names.sort();
        Ok(names)
    }

    fn day(&self, name: &str) -> StorageResult<Vec<u8>> {
        Ok(self.read(name)?.unwrap_or_default())
    }

    fn day_from(&self, name: &str, from: Place, most: usize) -> StorageResult<Vec<u8>> {
        let Some(mut file) = self.open_read(name)? else {
            return Ok(Vec::new());
        };
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(from.offset))
            .and_then(|_| file.take(most as u64).read_to_end(&mut bytes))
            .map_err(|source| StorageError::Io {
                what: format!("reading {}", self.child_path(name).display()),
                source,
            })?;
        Ok(bytes)
    }

    fn append(&self, name: &str, _seq: u64, record: &[u8]) -> StorageResult<()> {
        let mut file = match self.open_write(name) {
            Ok(file) => file,
            Err(error) if absent(&error) => {
                let file = self.create_exclusive(name)?;
                self.sync()?;
                file
            }
            Err(error) => return Err(error),
        };
        let end = file
            .metadata()
            .map_err(|source| StorageError::Io {
                what: format!("measuring {}", self.child_path(name).display()),
                source,
            })?
            .len();
        let written = (|| {
            file.seek(SeekFrom::Start(end))
                .map_err(|source| StorageError::Io {
                    what: format!("seeking {}", self.child_path(name).display()),
                    source,
                })?;
            permguard_core::fault::write(&self.child_path(name), record.len(), || {
                file.write_all(record)
            })
            .map_err(|source| StorageError::Io {
                what: format!("appending to {}", self.child_path(name).display()),
                source,
            })?;
            write::flush(self, name, &file)
        })();
        if let Err(error) = written {
            // Whatever part of the record reached the file is cut back off, so the next record
            // starts where this one would have. If the cut fails too, the caller reopens the
            // trail, and opening cuts a torn final item.
            let _ = write::truncate(self, name, &file, end);
            return Err(error);
        }
        Ok(())
    }

    fn cut(&self, name: &str, to: u64) -> StorageResult<()> {
        let file = self.open_write(name)?;
        write::truncate(self, name, &file, to)
    }

    fn remove_day(&self, name: &str) -> StorageResult<()> {
        tombstone::delete(self, name)
    }

    fn checkpoint_names(&self) -> StorageResult<Vec<String>> {
        match self.subdir(CHECKPOINTS, false) {
            Ok(held) => held.names(),
            Err(error) if absent(&error) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    fn checkpoint(&self, name: &str) -> StorageResult<Option<Vec<u8>>> {
        match self.subdir(CHECKPOINTS, false) {
            Ok(held) => held.read(name),
            Err(error) if absent(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn publish_checkpoint(&self, name: &str, envelope: &[u8]) -> StorageResult<()> {
        let held = self.subdir(CHECKPOINTS, true)?;
        let same = |kept: &[u8]| kept == envelope;
        match publish_immutable(&held, name, envelope, &same, &same)? {
            Published::Written | Published::AlreadyThere => Ok(()),
        }
    }

    fn anchor(&self) -> StorageResult<Option<Vec<u8>>> {
        self.read(ANCHOR)
    }

    fn replace_anchor(&self, anchor: &[u8]) -> StorageResult<()> {
        write::replace_bytes(self, ANCHOR, anchor)
    }
}

/// An open trail: where it continues.
pub struct Trail {
    store: Box<dyn TrailStore>,
    /// `<class>:<resource>`.
    name: String,
    next_seq: u64,
    previous: Digest,
    /// The newest day file, which no record goes before.
    last_day: Option<String>,
    retention: Option<Duration>,
    /// The newest checkpoint, which the next one chains to.
    last_checkpoint: Option<Sealed>,
    /// The newest day a seal closed, `YYYY-MM-DD`.
    sealed: Option<String>,
}

impl std::fmt::Debug for Trail {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Trail")
            .field("name", &self.name)
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

/// Why a trail was not sealed: what follows differs, for the signer is every trail's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsealed {
    /// The signer did not answer, or there is none.
    Signer(String),
    /// This trail does not read, or its checkpoint could not be kept.
    Trail(String),
}

impl std::fmt::Display for Unsealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Signer(why) | Self::Trail(why)) = self;
        f.write_str(why)
    }
}

impl From<StorageError> for Unsealed {
    fn from(error: StorageError) -> Self {
        Self::Trail(error.to_string())
    }
}

/// A checkpoint as the trail continues from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub name: String,
    pub digest: Digest,
    pub last_seq: u64,
    pub head: Digest,
}

/// Where a trail continues: what [`Trail::over`] finds by reading the trail, and what a backend
/// that keeps it beside the trail hands [`Trail::resume`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The sequence the next record gets.
    pub next_seq: u64,
    /// The digest the next record chains to.
    pub previous: Digest,
    /// The newest day file, which no record goes before.
    pub last_day: Option<String>,
    /// The newest checkpoint, which the next one chains to.
    pub last_checkpoint: Option<Sealed>,
    /// The newest day a seal closed, `YYYY-MM-DD`.
    pub sealed: Option<String>,
}

impl State {
    /// A trail that holds nothing yet.
    pub fn new() -> Self {
        Self {
            next_seq: 0,
            previous: genesis(),
            last_day: None,
            last_checkpoint: None,
            sealed: None,
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl Trail {
    /// Opens, or creates, the trail of `(class, resource)` below `trails`; `retention` bounds
    /// how long its day files are kept, `None` for ever.
    pub fn open(
        trails: &Dir,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
    ) -> StorageResult<Self> {
        Self::over(
            Box::new(directory(trails, class, resource, true)?),
            class,
            resource,
            retention,
        )
    }

    /// The trail of `(class, resource)` kept in `store`, continued from what the store holds:
    /// its last record, its newest checkpoint, its anchor.
    pub fn over(
        store: Box<dyn TrailStore>,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
    ) -> StorageResult<Self> {
        let meta = TrailMeta {
            class: class.as_str().to_owned(),
            resource: resource.to_owned(),
        }
        .encode()
        .map_err(|error| StorageError::Corruption(error.to_string()))?;
        store.prepare(&meta)?;
        // The newest day's torn final record, which only an open repairs, is cut first.
        let days = days(store.as_ref())?;
        if let Some(last) = days.last() {
            recover(store.as_ref(), last)?;
        }
        let state = state_of(store.as_ref())?;
        Ok(Self::resume(store, class, resource, retention, state))
    }

    /// The trail of `(class, resource)` kept in `store`, continued from `state`: for a backend
    /// that keeps where the trail continues beside it, and reads it with the trail held.
    pub fn resume(
        store: Box<dyn TrailStore>,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
        state: State,
    ) -> Self {
        Self {
            store,
            name: format!("{}:{resource}", class.as_str()),
            next_seq: state.next_seq,
            previous: state.previous,
            last_day: state.last_day,
            retention,
            last_checkpoint: state.last_checkpoint,
            sealed: state.sealed,
        }
    }

    /// Where the trail continues now.
    pub fn state(&self) -> State {
        State {
            next_seq: self.next_seq,
            previous: self.previous.clone(),
            last_day: self.last_day.clone(),
            last_checkpoint: self.last_checkpoint.clone(),
            sealed: self.sealed.clone(),
        }
    }

    /// What the trail is kept in.
    pub fn store(&self) -> &dyn TrailStore {
        self.store.as_ref()
    }

    /// The name of the newest checkpoint.
    pub fn newest_checkpoint(&self) -> Option<&str> {
        self.last_checkpoint
            .as_ref()
            .map(|sealed| sealed.name.as_str())
    }

    /// The newest day file.
    pub fn last_day(&self) -> Option<&str> {
        self.last_day.as_deref()
    }

    /// The sequence the next record gets.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// The digest of the last record appended, the one the next record chains to.
    pub fn head(&self) -> &Digest {
        &self.previous
    }

    /// Appends `record`, giving it its sequence and the previous record's digest, and flushes the
    /// day file before returning. An append that fails leaves the day file as it found it.
    /// Answers whether the record started a new day file.
    pub fn append(&mut self, mut record: AuditRecord) -> StorageResult<bool> {
        record.seq = self.next_seq;
        record.previous = self.previous.clone();
        let bytes = record
            .encode()
            .map_err(|error| StorageError::Corruption(error.to_string()))?;
        let by_clock = day_name(record.at);
        let mut name = match &self.last_day {
            Some(last) if *last > by_clock => last.clone(),
            _ => by_clock,
        };
        if let Some(sealed) = &self.sealed
            && name <= format!("{sealed}{DAY_SUFFIX}")
        {
            // A sealed day is closed: the record goes to the day after it.
            name = day_after(sealed).ok_or_else(|| {
                StorageError::Corruption(format!("the sealed day `{sealed}` has no day after"))
            })?;
        }
        let new_day = self.last_day.as_deref() != Some(name.as_str());
        self.store.append(&name, record.seq, &bytes)?;
        self.previous = digest_of(&bytes);
        self.next_seq += 1;
        self.last_day = Some(name);
        Ok(new_day)
    }

    /// Seals every day file before the day file `before` that no seal closed yet, oldest first,
    /// and answers the checkpoints written. A day without a record is left as it is.
    pub fn seal_before(
        &mut self,
        before: &str,
        signer: &dyn CheckpointSigner,
        host_id: HostId,
        now: u64,
    ) -> Result<Vec<String>, Unsealed> {
        let mut written = Vec::new();
        for day in days(self.store.as_ref())? {
            if day.as_str() >= before {
                break;
            }
            let period = period_of(&day);
            if self
                .sealed
                .as_deref()
                .is_some_and(|sealed| period.as_str() <= sealed)
            {
                continue;
            }
            let ends = self.read_ends(&day)?;
            written.extend(self.write_checkpoint(&day, ends, true, signer, host_id, now)?);
        }
        Ok(written)
    }

    /// Seals every ended day before the day file `today`, then checkpoints the trail's last day
    /// up to its last record when no checkpoint covers that record yet (`YYYY-MM-DD.<seq>.cose`).
    pub fn checkpoint_now(
        &mut self,
        today: &str,
        signer: &dyn CheckpointSigner,
        host_id: HostId,
        now: u64,
    ) -> Result<Vec<String>, Unsealed> {
        self.checkpoint_last(today, true, signer, host_id, now)
    }

    /// [`Trail::checkpoint_now`], the last day not read again: checkpointed at the record the trail
    /// continues from, for a caller that wrote or read whole every record of that day.
    pub fn checkpoint_unread(
        &mut self,
        today: &str,
        signer: &dyn CheckpointSigner,
        host_id: HostId,
        now: u64,
    ) -> Result<Vec<String>, Unsealed> {
        self.checkpoint_last(today, false, signer, host_id, now)
    }

    fn checkpoint_last(
        &mut self,
        today: &str,
        read: bool,
        signer: &dyn CheckpointSigner,
        host_id: HostId,
        now: u64,
    ) -> Result<Vec<String>, Unsealed> {
        let mut written = self.seal_before(today, signer, host_id, now)?;
        if let Some(last) = self.last_day.clone()
            && last.as_str() >= today
            && !self
                .sealed
                .as_deref()
                .is_some_and(|sealed| period_of(&last).as_str() <= sealed)
        {
            let ends = if read {
                self.read_ends(&last)?
            } else {
                self.held_ends(&last)?
            };
            written.extend(self.write_checkpoint(&last, ends, false, signer, host_id, now)?);
        }
        Ok(written)
    }

    /// The first and the last record of the day file `day`, every one between them read.
    fn read_ends(&self, day: &str) -> StorageResult<Option<Ends>> {
        let mut records = DayRecords::of(self.store.as_ref(), day);
        let ends = records.ends()?;
        records.whole()?;
        Ok(ends)
    }

    /// The first record of the last day file, `day`, and the one the trail continues from.
    fn held_ends(&self, day: &str) -> StorageResult<Option<Ends>> {
        let first = DayRecords::of(self.store.as_ref(), day)
            .next()
            .transpose()?;
        Ok(first
            .zip(self.next_seq.checked_sub(1))
            .map(|(first, last_seq)| Ends {
                first_seq: first.record.seq,
                last_seq,
                head: self.previous.clone(),
            }))
    }

    /// The checkpoint of the interval (`audit.checkpoint_interval`, `req1-iam-community.md` Audit
    /// Plane, Never silent): what [`Trail::checkpoint_now`] writes, and when it writes nothing
    /// because no record came since the newest checkpoint, a silent checkpoint of the day file
    /// `today` repeating the head that one sealed. Answers the checkpoints written; a trail no
    /// checkpoint covers yet and holding no record writes none.
    pub fn seal_interval(
        &mut self,
        today: &str,
        signer: &dyn CheckpointSigner,
        host_id: HostId,
        now: u64,
    ) -> Result<Vec<String>, Unsealed> {
        let written = self.checkpoint_now(today, signer, host_id, now)?;
        if !written.is_empty() {
            return Ok(written);
        }
        let Some(newest) = self.last_checkpoint.clone() else {
            return Ok(written);
        };
        let period = period_of(today);
        let name = silent_name(&period, newest.last_seq, now);
        if newest.name == name {
            // Two intervals within one second: the one sealed stands for both.
            return Ok(written);
        }
        let mut checkpoint = Checkpoint {
            trail: self.name.clone(),
            period,
            first_seq: newest.last_seq,
            last_seq: newest.last_seq,
            head_digest: newest.head.clone(),
            previous_checkpoint: newest.digest.clone(),
            host_id,
            key_set_epoch: 0,
            created_at: now,
        };
        let envelope = signer.seal(&mut checkpoint).map_err(Unsealed::Signer)?;
        self.store.publish_checkpoint(&name, &envelope)?;
        self.last_checkpoint = Some(Sealed {
            name: name.clone(),
            digest: envelope_digest(&envelope),
            last_seq: checkpoint.last_seq,
            head: checkpoint.head_digest,
        });
        Ok(vec![name])
    }

    /// Writes the checkpoint of the day file `day` up to its last record, `ends` its first and last,
    /// none for a day without a record: its seal, or an on-demand checkpoint, which is skipped when
    /// the newest checkpoint already covers that record.
    fn write_checkpoint(
        &mut self,
        day: &str,
        ends: Option<Ends>,
        seal: bool,
        signer: &dyn CheckpointSigner,
        host_id: HostId,
        now: u64,
    ) -> Result<Option<String>, Unsealed> {
        let Some(ends) = ends else {
            return Ok(None);
        };
        if !seal
            && self
                .last_checkpoint
                .as_ref()
                .is_some_and(|newest| newest.last_seq >= ends.last_seq)
        {
            return Ok(None);
        }
        let period = period_of(day);
        let name = file_name(&period, (!seal).then_some(ends.last_seq));
        let mut checkpoint = Checkpoint {
            trail: self.name.clone(),
            period: period.clone(),
            first_seq: ends.first_seq,
            last_seq: ends.last_seq,
            head_digest: ends.head,
            previous_checkpoint: self
                .last_checkpoint
                .as_ref()
                .map_or_else(no_checkpoint, |newest| newest.digest.clone()),
            host_id,
            key_set_epoch: 0,
            created_at: now,
        };
        let envelope = signer.seal(&mut checkpoint).map_err(Unsealed::Signer)?;
        self.store.publish_checkpoint(&name, &envelope)?;
        self.last_checkpoint = Some(Sealed {
            name: name.clone(),
            digest: envelope_digest(&envelope),
            last_seq: checkpoint.last_seq,
            head: checkpoint.head_digest,
        });
        if seal {
            self.sealed = Some(period);
        }
        Ok(Some(name))
    }

    /// Deletes the sealed day files older than the retention, counted back from the day file
    /// `today`, writing `ANCHOR.cbor` before the first goes; answers the anchor written. The
    /// newest such day with a seal bounds the deletion, so the anchor always names a seal.
    ///
    /// `egress` is what the Audit Plane's acknowledgements allow (`req1-iam-community.md` Audit
    /// Plane, Retention): `None` when nothing gates the trail; otherwise only the days whose seal
    /// is at or before the acknowledged checkpoint it names go, and none while nothing is
    /// acknowledged.
    pub fn prune(
        &self,
        today: &str,
        egress: Option<Option<&str>>,
    ) -> StorageResult<Option<Anchor>> {
        let (Some(retention), Some(sealed)) = (self.retention, &self.sealed) else {
            return Ok(None);
        };
        let Some(cutoff) = cutoff(today, retention) else {
            return Ok(None);
        };
        let acknowledged = match egress {
            None => None,
            Some(None) => return Ok(None),
            Some(Some(name)) => Some(order_of(name).ok_or_else(|| {
                StorageError::Corruption(format!("`{name}` names no checkpoint"))
            })?),
        };
        let sealed_day = format!("{sealed}{DAY_SUFFIX}");
        let doomed: Vec<String> = days(self.store.as_ref())?
            .into_iter()
            .filter(|day| *day < cutoff && day.as_str() != today && *day <= sealed_day)
            // A day goes only once the seal that closes it left the volume.
            .filter(|day| {
                acknowledged
                    .as_ref()
                    .is_none_or(|acknowledged| (period_of(day), u64::MAX, 0) <= *acknowledged)
            })
            .collect();
        let Some((through, envelope)) = doomed
            .iter()
            .rev()
            .map(|day| {
                let period = period_of(day);
                self.store
                    .checkpoint(&file_name(&period, None))
                    .map(|held| held.map(|envelope| (day.clone(), envelope)))
            })
            .find_map(Result::transpose)
            .transpose()?
        else {
            return Ok(None);
        };
        let seal = read_unverified(&envelope).map_err(|error| {
            StorageError::Corruption(format!("the seal of {through} does not read: {error}"))
        })?;
        let anchor = Anchor {
            trail: self.name.clone(),
            low_watermark: seal.last_seq + 1,
            through: period_of(&through),
            checkpoint: envelope_digest(&envelope),
        };
        let bytes = anchor
            .encode()
            .map_err(|error| StorageError::Corruption(error.to_string()))?;
        self.store.replace_anchor(&bytes)?;
        for day in doomed.iter().filter(|day| **day <= through) {
            self.store.remove_day(day)?;
        }
        Ok(Some(anchor))
    }
}

/// Where the trail `store` holds continues: its last record, its newest checkpoint and seal, and
/// what retention left. Nothing is written: a torn final record is left out, not cut.
pub fn state_of(store: &dyn TrailStore) -> StorageResult<State> {
    let dir = store;
    let names = ordered(store.checkpoint_names()?);
    let last_checkpoint = match names.last() {
        None => None,
        Some(name) => {
            let envelope = store.checkpoint(name)?.unwrap_or_default();
            let checkpoint = read_unverified(&envelope).map_err(|error| {
                StorageError::Corruption(format!(
                    "the checkpoint {name} of {} does not read: {error}",
                    store.place("")
                ))
            })?;
            Some(Sealed {
                name: name.clone(),
                digest: envelope_digest(&envelope),
                last_seq: checkpoint.last_seq,
                head: checkpoint.head_digest,
            })
        }
    };
    let sealed = names.iter().rev().find_map(|name| match parse_name(name) {
        Some((period, None)) => Some(period),
        _ => None,
    });

    let days = days(dir)?;
    let mut continued = None;
    // From the newest day back, past days a crash left empty or holding a torn item only.
    for (index, day) in days.iter().enumerate().rev() {
        // The newest day may end in a record still being written, which is left out; any other
        // day is read whole, and one that ends inside a record is corruption.
        let mut records = DayRecords::of(dir, day);
        let ends = records.ends()?;
        if index + 1 != days.len() {
            records.whole()?;
        }
        if ends.is_some() {
            continued = ends;
            break;
        }
    }
    let (mut next_seq, mut previous) =
        continued.map_or_else(|| (0, genesis()), |ends| (ends.last_seq + 1, ends.head));
    if let Some(checkpoint) = &last_checkpoint
        && checkpoint.last_seq >= next_seq
    {
        // Records a checkpoint covers are gone from the day files: the trail continues after
        // the checkpoint, never reusing a sequence it sealed. Retention explains it when the
        // anchor keeps records from right after that checkpoint; anything else verification
        // reports as records missing.
        let retained =
            anchor(dir)?.is_some_and(|anchor| anchor.low_watermark == checkpoint.last_seq + 1);
        if !retained {
            tracing::error!(
            event.name = "audit.sealed_records_missing",
            component = "host",
            trail = %store.place(""),
            last_found = next_seq.checked_sub(1),
            last_sealed = checkpoint.last_seq,
            "records an audit checkpoint covers are missing from the trail"
            );
        }
        next_seq = checkpoint.last_seq + 1;
        previous = checkpoint.head.clone();
    }
    let last_day = days.last().cloned();
    Ok(State {
        next_seq,
        previous,
        last_day,
        last_checkpoint,
        sealed,
    })
}

/// Copies the trail `from` holds into the directory `into`, as the file backend lays a trail
/// out: its `META.cbor` from `meta`, its day files, its checkpoints and their co-signatures, its
/// anchor. What verifies a trail on files then verifies it, whatever backend kept it. Answers how
/// many day files it copied.
pub fn copy_into(from: &dyn TrailStore, meta: &[u8], into: &Dir) -> StorageResult<usize> {
    let same = |held: &[u8]| held == meta;
    match publish_immutable(into, META, meta, &same, &same)? {
        Published::Written | Published::AlreadyThere => {}
    }
    let days = from.days()?;
    for day in &days {
        write::replace_bytes(into, day, &from.day(day)?)?;
    }
    for name in from.checkpoint_names()? {
        if let Some(envelope) = from.checkpoint(&name)? {
            into.publish_checkpoint(&name, &envelope)?;
        }
    }
    if let Some(anchor) = from.anchor()? {
        into.replace_anchor(&anchor)?;
    }
    Ok(days.len())
}

/// The period of a day file: `YYYY-MM-DD`.
pub fn period_of(day: &str) -> String {
    day.strip_suffix(DAY_SUFFIX).unwrap_or(day).to_owned()
}

/// The day file of the day after the period `period`.
fn day_after(period: &str) -> Option<String> {
    let date = permguard_core::time::Date::from_iso(period)?;
    let next = permguard_core::time::days_of(date).checked_add(1)?;
    Some(format!(
        "{}{DAY_SUFFIX}",
        permguard_core::time::date_of(next).to_iso()
    ))
}

/// The anchor of the trail in `dir`, when retention deleted a prefix.
pub fn anchor(dir: &dyn TrailStore) -> StorageResult<Option<Anchor>> {
    dir.anchor()?
        .map(|bytes| {
            Anchor::decode(&bytes).map_err(|error| {
                StorageError::Corruption(format!("{} does not read: {error}", dir.place(ANCHOR)))
            })
        })
        .transpose()
}

/// The day file name before which files are older than `retention`, counted from `today`.
fn cutoff(today: &str, retention: Duration) -> Option<String> {
    let date = permguard_core::time::Date::from_iso(today.strip_suffix(DAY_SUFFIX)?)?;
    let days = permguard_core::time::days_of(date);
    let keep = i64::try_from(retention.as_secs() / 86_400).unwrap_or(i64::MAX);
    Some(format!(
        "{}{DAY_SUFFIX}",
        permguard_core::time::date_of(days.saturating_sub(keep)).to_iso()
    ))
}

/// The day file a record written at `at` (seconds) belongs to.
pub fn day_name(at: u64) -> String {
    let day = permguard_core::time::day_of(i64::try_from(at).unwrap_or(i64::MAX));
    format!(
        "{}{DAY_SUFFIX}",
        permguard_core::time::date_of(day).to_iso()
    )
}

/// The day files of a trail, oldest first.
pub fn days(dir: &dyn TrailStore) -> StorageResult<Vec<String>> {
    dir.days()
}

/// Every record of the day file `name`, in order; a torn final item is an error here, since only
/// [`Trail::open`] repairs.
pub fn read_day(dir: &dyn TrailStore, name: &str) -> StorageResult<Vec<AuditRecord>> {
    let bytes = dir.day(name)?;
    let (records, complete) = parse(dir, name, &bytes)?;
    if complete != bytes.len() {
        return Err(StorageError::Corruption(format!(
            "{} ends inside a record",
            dir.place(name)
        )));
    }
    Ok(records)
}

/// Every whole record of the day file `name`, in order, leaving out a final item still being
/// written: what a read of a live trail sees, the trail's append holding no lock against it.
pub fn read_written(dir: &dyn TrailStore, name: &str) -> StorageResult<Vec<AuditRecord>> {
    let bytes = dir.day(name)?;
    Ok(parse(dir, name, &bytes)?.0)
}

/// Reads the last day file and cuts a torn final item.
fn recover(dir: &dyn TrailStore, name: &str) -> StorageResult<()> {
    let mut records = DayRecords::of(dir, name);
    records.ends()?;
    if records.torn > 0 {
        dir.cut(name, records.place.offset)?;
        tracing::warn!(
            event.name = "audit.torn_record_cut",
            component = "host",
            bytes = records.torn,
            "a torn audit record was cut from the end of a day file"
        );
    }
    Ok(())
}

/// One record as its day file holds it.
#[derive(Debug, Clone)]
pub struct Stored {
    /// Its canonical bytes, which its digest is of.
    pub bytes: Vec<u8>,
    pub record: AuditRecord,
}

/// The first and the last record of a day file.
struct Ends {
    first_seq: u64,
    last_seq: u64,
    /// The digest of the last one.
    head: Digest,
}

/// The records of one day file in order, read a chunk at a time: what goes through a day of any
/// size in the memory of one chunk. It stops, as [`read_written`] does, before a final item that
/// ends early and is shorter than any record can be, which [`DayRecords::whole`] refuses; anything
/// else that does not read is corruption.
pub struct DayRecords<'a> {
    store: &'a dyn TrailStore,
    day: String,
    most: usize,
    /// Where the next record starts.
    place: Place,
    chunk: Vec<u8>,
    /// How much of the chunk was handed on.
    taken: usize,
    /// The bytes of the final item that ends early.
    torn: usize,
}

impl<'a> DayRecords<'a> {
    /// The records of the day file `day`.
    pub fn of(store: &'a dyn TrailStore, day: &str) -> Self {
        Self::from(store, day, Place::default(), CHUNK_BYTES)
    }

    /// The records of the day file `day` from `place` on, at most `most` bytes read at once.
    pub fn from(store: &'a dyn TrailStore, day: &str, place: Place, most: usize) -> Self {
        Self {
            store,
            day: day.to_owned(),
            most: most.max(MAX_RECORD_BYTES),
            place,
            chunk: Vec::new(),
            taken: 0,
            torn: 0,
        }
    }

    /// The day file read.
    pub fn day(&self) -> &str {
        &self.day
    }

    /// Where the next record starts.
    pub fn place(&self) -> Place {
        self.place
    }

    /// Refuses a day that ended inside a record.
    pub fn whole(&self) -> StorageResult<()> {
        if self.torn == 0 {
            return Ok(());
        }
        Err(StorageError::Corruption(format!(
            "{} ends inside a record",
            self.store.place(&self.day)
        )))
    }

    /// Reads every record left, and answers the first and the last of them.
    fn ends(&mut self) -> StorageResult<Option<Ends>> {
        let mut ends: Option<Ends> = None;
        for stored in self {
            let stored = stored?;
            let (seq, head) = (stored.record.seq, digest_of(&stored.bytes));
            match &mut ends {
                Some(ends) => (ends.last_seq, ends.head) = (seq, head),
                None => {
                    ends = Some(Ends {
                        first_seq: seq,
                        last_seq: seq,
                        head,
                    });
                }
            }
        }
        Ok(ends)
    }

    fn read_next(&mut self) -> StorageResult<Option<Stored>> {
        loop {
            if self.taken == self.chunk.len() {
                self.chunk = self.store.day_from(&self.day, self.place, self.most)?;
                self.taken = 0;
                if self.chunk.is_empty() {
                    return Ok(None);
                }
            }
            let rest = &self.chunk[self.taken..];
            match cbor::decode_canonical_prefix(rest) {
                Ok((value, taken)) => {
                    let stored = Stored {
                        bytes: rest[..taken].to_vec(),
                        record: AuditRecord::from_value(value).map_err(|error| {
                            StorageError::Corruption(format!(
                                "{} holds a record that does not read: {error}",
                                self.store.place(&self.day)
                            ))
                        })?,
                    };
                    self.taken += taken;
                    self.place = Place {
                        seq: stored.record.seq + 1,
                        offset: self.place.offset + taken as u64,
                    };
                    return Ok(Some(stored));
                }
                // The chunk ends inside this record: the next one starts with it.
                Err(CborError::Truncated) if self.taken > 0 => self.taken = self.chunk.len(),
                Err(CborError::Truncated) if rest.len() < MAX_RECORD_BYTES => {
                    self.torn = rest.len();
                    return Ok(None);
                }
                Err(error) => {
                    return Err(StorageError::Corruption(format!(
                        "{} holds bytes that are not a record at offset {}: {error}",
                        self.store.place(&self.day),
                        self.place.offset
                    )));
                }
            }
        }
    }
}

impl Iterator for DayRecords<'_> {
    type Item = StorageResult<Stored>;

    fn next(&mut self) -> Option<Self::Item> {
        self.read_next().transpose()
    }
}

/// The records of `bytes` and how many bytes the whole ones take: a final item that ends early
/// and is shorter than any record can be stops the reading as a torn write; anything else that
/// does not read is corruption, a damaged length that runs past the end included.
fn parse(
    dir: &dyn TrailStore,
    name: &str,
    bytes: &[u8],
) -> StorageResult<(Vec<AuditRecord>, usize)> {
    let mut records = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match cbor::decode_canonical_prefix(&bytes[at..]) {
            Ok((value, taken)) => {
                let record = AuditRecord::from_value(value).map_err(|error| {
                    StorageError::Corruption(format!(
                        "{} holds a record that does not read: {error}",
                        dir.place(name)
                    ))
                })?;
                records.push(record);
                at += taken;
            }
            Err(CborError::Truncated) if bytes.len() - at < MAX_RECORD_BYTES => break,
            Err(error) => {
                return Err(StorageError::Corruption(format!(
                    "{} holds bytes that are not a record at offset {at}: {error}",
                    dir.place(name)
                )));
            }
        }
    }
    Ok((records, at))
}

/// Checks a whole trail: every record reads, the sequence has no gap or repeat, and every
/// `previous` is the digest of the record before it. The first record kept starts the check: a
/// trail whose oldest days retention dropped begins mid-sequence. Answers how many records it
/// checked.
pub fn verify(dir: &dyn TrailStore) -> StorageResult<u64> {
    let mut expected: Option<(u64, Digest)> = None;
    let mut checked = 0;
    for day in days(dir)? {
        for record in read_day(dir, &day)? {
            let (seq, previous) = expected
                .clone()
                .unwrap_or_else(|| (record.seq, record.previous.clone()));
            if expected.is_none() && record.seq == 0 && record.previous != genesis() {
                return Err(StorageError::Corruption(format!(
                    "the first record of {} does not start the chain",
                    dir.place("")
                )));
            }
            if record.seq != seq {
                return Err(StorageError::Corruption(format!(
                    "record {} of {} follows record {}",
                    record.seq,
                    dir.place(""),
                    seq.saturating_sub(1)
                )));
            }
            if record.previous != previous {
                return Err(StorageError::Corruption(format!(
                    "record {} of {} does not chain to the record before it",
                    record.seq,
                    dir.place("")
                )));
            }
            let digest = record
                .digest()
                .map_err(|error| StorageError::Corruption(error.to_string()))?;
            expected = Some((record.seq + 1, digest));
            checked += 1;
        }
    }
    Ok(checked)
}
