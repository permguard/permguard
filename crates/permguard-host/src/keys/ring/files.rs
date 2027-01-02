// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The file backend of [`RingStore`]: a ring's directory on the volume, in the space whose set it
//! is (`req1-iam-community.md` Files on the volume): `host/keys/<set>/` for the Host's own,
//! `spaces/<plane_id>/keys/<set>/` for a Plane's.
//!
//! ```text
//! host/keys/<set>/  spaces/<plane_id>/keys/<set>/
//! ├── journal.cborseq          lifecycle and epoch transitions; authoritative
//! ├── ring.cbor                the materialized public view, rebuilt from the journal
//! ├── binding.cose             the identity-signed binding of the current set
//! ├── bindings/<seq>.cose      every binding issued, by its `bound` journal entry (WP-3.4)
//! ├── public/<thumbprint>.jwk  every key the ring ever published, kept for good
//! └── private/<thumbprint>.key through the key provider, 0600; destroyed at retirement
//! host/keys/retired/<old host_id>/<ring>/   a retired ring's public records
//! ```
//!
//! What takes a [`Volume`] or a directory here is the file backend's way in: a ring of a volume
//! opened, or a ring directory of a stopped volume read.

use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::identifier::HostId;
use permguard_objects::cbor::Value;
use permguard_objects::crypto::suite::Suite;

use super::store::{Exported, Records, RingStore};
use super::{Policy, Ring, RingError};
use crate::keys::FileKeyProvider;
use crate::keys::record::{Entry, MAX_ENTRY_BYTES};
use crate::keys::registry::Stores;
use crate::keys::slots::files::FileSlots;
use crate::operations::mutation::Applying;
use crate::spaces::{Floors, SpaceStore as _};
use crate::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::keys::KeyProvider;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::write::{
    Published, publish_immutable, read_view, replace_bytes, replace_view,
};
use permguard_host_core::storage::{Dir, StorageError, crash, format, sequence, tombstone};

/// The directory below `host/`.
pub const DIRECTORY: &str = "keys";
/// The ring's journal.
pub const JOURNAL: &str = "journal.cborseq";
/// The materialized view.
pub const VIEW: &str = "ring.cbor";
/// The identity-signed binding.
pub const BINDING: &str = "binding.cose";
/// Every binding issued, by the sequence of its `bound` journal entry, kept for the verification
/// bundle (WP-3.4, owner decisions of 2026-10-09).
pub const BINDINGS: &str = "bindings";
/// The public halves.
pub const PUBLIC: &str = "public";
/// The private halves, through the key provider.
pub const PRIVATE: &str = "private";
/// The directory a reset keeps a retired ring's public records in, below `host/keys/`.
pub const RETIRED: &str = "retired";

impl From<StorageError> for RingError {
    fn from(error: StorageError) -> Self {
        Self::Unavailable(Box::new(error))
    }
}

/// The directory of `ring` below `volume`, created when absent: `host/keys/<set>` for the Host's
/// own ring, `spaces/<plane_id>/keys/<set>` for a space's.
pub fn directory(volume: &Volume, ring: &str) -> Result<Dir, StorageError> {
    let keys = match permguard_host_core::rings::space_of(ring) {
        Some(space) => Dir::open(volume.root())?
            .subdir(crate::spaces::DIRECTORY, true)?
            .subdir(&space.to_string(), true)?
            .subdir(DIRECTORY, true)?,
        None => volume.host().subdir(DIRECTORY, true)?,
    };
    keys.subdir(permguard_host_core::rings::set_of(ring), true)
}

/// Where `ring` is kept, relative to the volume root: `host/keys/<set>` or
/// `spaces/<plane_id>/keys/<set>`.
pub fn relative(ring: &str) -> String {
    match permguard_host_core::rings::space_of(ring) {
        Some(space) => format!(
            "{}/{space}/{DIRECTORY}/{}",
            crate::spaces::DIRECTORY,
            permguard_host_core::rings::set_of(ring)
        ),
        None => format!(
            "{}/{DIRECTORY}/{}",
            permguard_host_core::storage::volume::HOST,
            permguard_host_core::rings::set_of(ring)
        ),
    }
}

/// Whether `volume` holds the ring `ring`: whether a start, under whatever configuration, laid it
/// out. Read without creating anything.
pub fn held(volume: &Volume, ring: &str) -> bool {
    volume.root().join(relative(ring)).is_dir()
}

/// The records of one ring's directory.
pub struct FileRing {
    dir: Dir,
    /// The ring's own name: the directory its retired records are kept under.
    ring: String,
    /// How many entries are held, from the read that counted them to the write that adds one;
    /// `None` when the records were opened to read, and take no entry.
    held: Option<Mutex<u64>>,
}

impl std::fmt::Debug for FileRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileRing")
            .field("dir", &self.dir.path())
            .finish()
    }
}

impl FileRing {
    /// The records of `ring` in `dir`, its directory on a claimed volume: an entry a process that
    /// stopped left half written is cut.
    pub fn open(dir: Dir, ring: &str) -> Result<Self, StorageError> {
        let held = sequence::recover(&dir, JOURNAL, MAX_ENTRY_BYTES)?
            .items
            .len() as u64;
        Ok(Self {
            dir,
            ring: ring.to_owned(),
            held: Some(Mutex::new(held)),
        })
    }

    /// The records of the ring directory `dir`, to read: nothing is written, not even to cut a
    /// torn entry. What an export of a stopped volume reads.
    pub fn to_read(dir: Dir) -> Self {
        Self {
            dir,
            ring: String::new(),
            held: None,
        }
    }

    /// The directory `name` of the ring, made when absent: what a write goes to. A ring's
    /// records opened to read take no write.
    fn sub(&self, name: &str) -> Result<Dir, RingError> {
        self.writable()?;
        Ok(self.dir.subdir(name, true)?)
    }

    /// The directory `name` of the ring, when it exists: what a read looks in, creating nothing.
    fn existing(&self, name: &str) -> Result<Option<Dir>, RingError> {
        if !self.dir.subdirs()?.iter().any(|held| held == name) {
            return Ok(None);
        }
        Ok(Some(self.dir.subdir(name, false)?))
    }

    fn writable(&self) -> Result<(), RingError> {
        if self.held.is_none() {
            return Err(RingError::Refused(
                "a ring's records opened to read take no write".to_owned(),
            ));
        }
        Ok(())
    }
}

impl FileRing {
    /// What this ring holds, and what a reset kept of it, read without writing: what an import
    /// carries to another backend (iteration 03, WP-27.6). The ring is one opened with its name.
    pub fn export(&self) -> Result<Exported, RingError> {
        let mut retired = Vec::new();
        let keys = Dir::open(
            self.dir
                .path()
                .parent()
                .ok_or_else(|| RingError::Corrupt("a ring directory has no parent".to_owned()))?,
        )?;
        if !self.ring.is_empty() && keys.subdirs()?.iter().any(|name| name == RETIRED) {
            let hosts = keys.subdir(RETIRED, false)?;
            for host_id in hosts.subdirs()? {
                let host = hosts.subdir(&host_id, false)?;
                if host.subdirs()?.contains(&self.ring) {
                    let kept = Self::to_read(host.subdir(&self.ring, false)?);
                    retired.push((host_id, kept.records()?));
                }
            }
        }
        Ok(Exported {
            current: self.records()?,
            retired,
        })
    }

    /// The records of this ring's directory, as its store answers them.
    fn records(&self) -> Result<Records, RingError> {
        let entries = sequence::read(&self.dir, JOURNAL, MAX_ENTRY_BYTES)?
            .items
            .iter()
            .map(|item| {
                permguard_objects::cbor::encode(item).map_err(|error| {
                    RingError::Corrupt(format!("an entry does not encode: {error:?}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut kept_bindings = Vec::new();
        if let Some(dir) = self.existing(BINDINGS)? {
            for name in dir.names()? {
                let Some(seq) = name
                    .strip_suffix(".cose")
                    .and_then(|stem| stem.parse::<u64>().ok())
                    .filter(|seq| name == format!("{seq}.cose"))
                else {
                    continue;
                };
                // As the store reads them: what does not read as a kept binding is none.
                if let Ok(Some(bytes)) = read_view(&dir, &name, format::VIEW) {
                    kept_bindings.push((seq, bytes));
                }
            }
        }
        kept_bindings.sort();
        let mut public_keys = Vec::new();
        if let Some(dir) = self.existing(PUBLIC)? {
            for name in dir.names()? {
                let Some(thumbprint) = name.strip_suffix(".jwk") else {
                    continue;
                };
                if let Some(jwk) = dir.read(&name)? {
                    public_keys.push((thumbprint.to_owned(), jwk));
                }
            }
        }
        public_keys.sort();
        Ok(Records {
            entries,
            view: self.view()?,
            binding: self.binding()?,
            kept_bindings,
            public_keys,
        })
    }
}

impl RingStore for FileRing {
    fn entries(&self) -> Result<Vec<Value>, RingError> {
        // Counted under the same hold as an entry is added: a ring that reads its entries again
        // adds the next one after what it read.
        let mut held = self
            .held
            .as_ref()
            .map(|held| held.lock().unwrap_or_else(PoisonError::into_inner));
        let items = sequence::read(&self.dir, JOURNAL, MAX_ENTRY_BYTES)?.items;
        if let Some(held) = held.as_mut() {
            **held = items.len() as u64;
        }
        Ok(items)
    }

    fn append(&self, seq: u64, entry: &[u8]) -> Result<(), RingError> {
        self.writable()?;
        let Some(held) = &self.held else {
            return Ok(());
        };
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        if seq != held.saturating_add(1) {
            return Err(RingError::Refused(format!(
                "the entry {seq} does not follow the {} the ring holds: the ring moved",
                *held
            )));
        }
        sequence::append(&self.dir, JOURNAL, entry)?;
        *held = seq;
        crash::point("ring.entry_added");
        Ok(())
    }

    fn view(&self) -> Result<Option<Vec<u8>>, RingError> {
        Ok(read_view(&self.dir, VIEW, format::VIEW)?)
    }

    fn replace_view(&self, view: &[u8]) -> Result<(), RingError> {
        self.writable()?;
        Ok(replace_view(&self.dir, VIEW, format::VIEW, view)?)
    }

    fn binding(&self) -> Result<Option<Vec<u8>>, RingError> {
        Ok(read_view(&self.dir, BINDING, format::VIEW)?)
    }

    fn replace_binding(&self, envelope: &[u8]) -> Result<(), RingError> {
        self.writable()?;
        Ok(replace_view(&self.dir, BINDING, format::VIEW, envelope)?)
    }

    fn keep_binding(&self, seq: u64, envelope: &[u8]) -> Result<(), RingError> {
        Ok(replace_view(
            &self.sub(BINDINGS)?,
            &format!("{seq}.cose"),
            format::VIEW,
            envelope,
        )?)
    }

    fn kept_binding(&self, seq: u64) -> Result<Option<Vec<u8>>, RingError> {
        let Some(dir) = self.existing(BINDINGS)? else {
            return Ok(None);
        };
        Ok(read_view(&dir, &format!("{seq}.cose"), format::VIEW)?)
    }

    fn kept_bindings(&self) -> Result<Vec<Vec<u8>>, RingError> {
        let Some(dir) = self.existing(BINDINGS)? else {
            return Ok(Vec::new());
        };
        let mut kept = Vec::new();
        for name in dir.names()? {
            // What does not read as a kept binding is none: a temporary file a write that
            // stopped left, a file damaged at rest. It never makes the others unreadable.
            if let Ok(Some(bytes)) = read_view(&dir, &name, format::VIEW) {
                kept.push(bytes);
            }
        }
        Ok(kept)
    }

    fn public(&self, thumbprint: &str) -> Result<Option<Vec<u8>>, RingError> {
        let Some(dir) = self.existing(PUBLIC)? else {
            return Ok(None);
        };
        Ok(dir.read(&format!("{thumbprint}.jwk"))?)
    }

    fn publish_public(&self, thumbprint: &str, jwk: &[u8]) -> Result<(), RingError> {
        let same = |bytes: &[u8]| bytes == jwk;
        match publish_immutable(
            &self.sub(PUBLIC)?,
            &format!("{thumbprint}.jwk"),
            jwk,
            &same,
            &same,
        )? {
            Published::Written => crash::point("ring.public_published"),
            Published::AlreadyThere => {}
        }
        Ok(())
    }

    fn retire(&self, _applying: &Applying<'_>, old_host_id: &HostId) -> Result<(), RingError> {
        self.writable()?;
        let keys = Dir::open(
            self.dir
                .path()
                .parent()
                .ok_or_else(|| RingError::Corrupt("a ring directory has no parent".to_owned()))?,
        )?;
        let kept = keys
            .subdir(RETIRED, true)?
            .subdir(&old_host_id.hyphenated(), true)?
            .subdir(&self.ring, true)?;
        for name in [JOURNAL, VIEW, BINDING] {
            if let Some(bytes) = self.dir.read(name)? {
                replace_bytes(&kept, name, &bytes)?;
            }
        }
        for sub in [BINDINGS, PUBLIC] {
            let from = self.sub(sub)?;
            let to = kept.subdir(sub, true)?;
            for name in from.names()? {
                if let Some(bytes) = from.read(&name)? {
                    replace_bytes(&to, &name, &bytes)?;
                }
            }
        }
        Ok(())
    }

    fn forget_entries(&self) -> Result<(), RingError> {
        self.writable()?;
        // Held across the removal: an entry is not added to a journal that is going.
        let mut held = self
            .held
            .as_ref()
            .map(|held| held.lock().unwrap_or_else(PoisonError::into_inner));
        if self.dir.read(JOURNAL)?.is_some() {
            tombstone::delete(&self.dir, JOURNAL)?;
        }
        if let Some(held) = held.as_mut() {
            **held = 0;
        }
        crash::point("ring.entries_forgotten");
        Ok(())
    }

    fn clear(&self) -> Result<(), RingError> {
        self.writable()?;
        for name in [VIEW, BINDING] {
            if self.dir.read(name)?.is_some() {
                tombstone::delete(&self.dir, name)?;
            }
        }
        for sub in [BINDINGS, PUBLIC] {
            let dir = self.sub(sub)?;
            for name in dir.names()? {
                tombstone::delete(&dir, &name)?;
            }
        }
        Ok(())
    }
}

/// The stores of `ring` on `volume`: its records and the slots of its private keys, and the epoch a
/// space removed published a ring of its kind at.
pub fn stores(volume: &Volume, ring: &str) -> Result<Stores, StorageError> {
    let dir = directory(volume, ring)?;
    dir.subdir(PUBLIC, true)?;
    let private = dir.subdir(PRIVATE, true)?;
    let above = match permguard_host_core::rings::space_of(ring) {
        Some(_) => crate::spaces::VolumeSpaces::new(volume)
            .load()
            .map_err(StorageError::Corruption)?
            .unwrap_or_default()
            .floors()
            .of(permguard_host_core::rings::kind_of(ring)),
        None => 0,
    };
    Ok(Stores {
        ring: Arc::new(FileRing::open(dir, ring)?),
        slots: Arc::new(FileSlots::new(private)),
        above,
    })
}

/// The highest epoch each ring of the space `plane_id` was published at, by the ring's kind, as the
/// journals below `root`, its volume's, say. Reads only.
pub fn published_in(root: &std::path::Path, plane_id: PlaneId) -> Result<Floors, RingError> {
    let mut floors = Floors::default();
    let mut dir = Dir::open(root)?;
    for name in [crate::spaces::DIRECTORY, &plane_id.to_string(), DIRECTORY] {
        if !dir.subdirs()?.iter().any(|held| held == name) {
            return Ok(floors);
        }
        dir = dir.subdir(name, false)?;
    }
    for set in dir.subdirs()? {
        let set = dir.subdir(&set, false)?;
        if let (Some(ring), Some(last)) = (name_in(&set)?, journal_entries(&set)?.last()) {
            floors.raise(permguard_host_core::rings::kind_of(&ring), last.epoch);
        }
    }
    Ok(floors)
}

impl Ring {
    /// Opens `ring` on `volume`, its private keys in the clear below its own directory: the
    /// plaintext custody of the file backend.
    pub fn open(
        volume: &Volume,
        ring: &'static str,
        suite: Suite,
        policy: Policy,
        time: Arc<TimeGuard>,
    ) -> Result<Self, RingError> {
        Self::registered(ring)?;
        let Stores {
            ring: store,
            slots,
            above,
        } = stores(volume, ring)?;
        let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::over(slots));
        Ok(Self::open_with(store, provider, ring, suite, policy, time)?.above(above))
    }
}

/// What `keys export --directory` prints for a ring directory on a stopped volume (WP-3.4, owner
/// decisions of 2026-10-09), from its journal alone, no private half read.
pub fn export(directory: &std::path::Path) -> Result<String, RingError> {
    super::export_of(
        &FileRing::to_read(Dir::open(directory)?),
        &directory.display().to_string(),
    )
}

/// The name of the ring whose directory is `dir`, read from the keys its journal records: a
/// space's directory names only its set, the name its plane id and kind. `None` for a ring that
/// recorded no key yet.
pub fn name_in(dir: &Dir) -> Result<Option<String>, RingError> {
    Ok(journal_entries(dir)?.into_iter().find_map(|entry| {
        permguard_objects::crypto::thumbprint::split_kid(&entry.kid)
            .map(|(ring, _)| ring.to_owned())
    }))
}

/// Decodes `journal.cborseq`'s entries, for the tests and an offline reader.
pub fn journal_entries(dir: &Dir) -> Result<Vec<Entry>, RingError> {
    sequence::read(dir, JOURNAL, MAX_ENTRY_BYTES)?
        .items
        .into_iter()
        .map(|item| Entry::decode(item).map_err(RingError::Record))
        .collect()
}
