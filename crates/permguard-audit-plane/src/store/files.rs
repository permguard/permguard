// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The store on a volume (`req1-iam-community.md` Tenants on the volume, the Audit Plane's row),
//! below the space's `data/`, one writer: the volume's `LOCK` and its claim generation.
//!
//! ```text
//! data/tenants/<tenant>/hosts/<host_id>/<plane_id or host>/trails/<class>/<resource digest>/
//!     TRAIL                   the trail: its key, start and head, and where each batch begins
//!     batches/<n>.batch       each batch kept, as `audit.ship` carried it: its new records and seals
//! data/quarantine/<host_id>/<arrived_at>-<digest>.batch   a refused batch, until its retention
//! data/quarantine/<host_id>/INDEX                         every refused batch: digest, size, arrival, reason
//! data/hosts                  each Host's last contact
//! data/registrations          each registration accepted
//! ```
//!
//! A batch is written first, then the trail's `TRAIL` that names it: a batch a crash left past
//! what `TRAIL` names was never acknowledged, and is removed at open. Every file is a whole file of
//! the storage library, its length and checksum with it, so a restore's scan finds one damaged
//! (`req1-iam-community.md` Restore and clone: the scan covers every space).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use permguard_core::Refusal;
use permguard_core::identifier::{HostId, Tenant, Uuid};
use permguard_host::audit::record::AuditRecord;
use permguard_host::audit::ship::Batch;
use permguard_host_core::storage::dir::Dir;
use permguard_host_core::storage::journal::Options;
use permguard_host_core::storage::{format, write};

use super::{
    Keep, Position, Quarantined, Query, Quota, Reach, Registered, Session, Stated, Store,
    StoreError,
};
use crate::trail::{KeptRecord, KeptSeal, Trail};

const TENANTS: &str = "tenants";
const HOSTS: &str = "hosts";
const TRAILS: &str = "trails";
const TRAIL: &str = "TRAIL";
const BATCHES: &str = "batches";
const BATCH_SUFFIX: &str = ".batch";
const QUARANTINE: &str = "quarantine";
const INDEX: &str = "INDEX";
const CONTACTS: &str = "hosts";
const REGISTRATIONS: &str = "registrations";
const SESSIONS: &str = "sessions";
const STATED: &str = "stated";

fn unreadable(what: &str, error: impl std::fmt::Display) -> StoreError {
    StoreError::Unavailable(format!("{what} does not read: {error}"))
}

/// A trail as `TRAIL` keeps it: the trail, how many batches it kept, and the first sequence of
/// each batch that carried records.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Held {
    trail: Trail,
    batches: u64,
    /// `(first sequence, batch number)` of every batch with records, in order.
    index: Vec<(u64, u64)>,
}

/// What a quarantine's `INDEX` keeps of each batch, its bytes apart.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    quarantined: Quarantined,
    /// The file holding its bytes, until its retention passes.
    file: Option<String>,
}

#[derive(Default)]
struct State {
    /// Every trail by its digest, with the directory it is kept in.
    trails: BTreeMap<String, (Held, PathBuf)>,
    contacts: BTreeMap<HostId, u64>,
    registrations: Vec<Registered>,
    quarantine: BTreeMap<HostId, Vec<Entry>>,
    sessions: Vec<Session>,
    stated: BTreeMap<HostId, Stated>,
}

/// The Audit Plane's store on a volume.
pub struct FileStore {
    root: Dir,
    state: Mutex<State>,
}

/// The subdirectory `name` of `dir`, when there is one.
fn existing(dir: &Dir, name: &str) -> Result<Option<Dir>, StoreError> {
    if dir.subdirs()?.iter().any(|held| held == name) {
        Ok(Some(dir.subdir(name, false)?))
    } else {
        Ok(None)
    }
}

fn view<T: serde::de::DeserializeOwned>(dir: &Dir, name: &str) -> Result<Option<T>, StoreError> {
    write::read_view(dir, name, format::VIEW)?
        .map(|body| serde_json::from_slice(&body).map_err(|error| unreadable(name, error)))
        .transpose()
}

fn keep_view<T: Serialize>(dir: &Dir, name: &str, value: &T) -> Result<(), StoreError> {
    let body = serde_json::to_vec(value).map_err(|error| unreadable(name, error))?;
    write::replace_view(dir, name, format::VIEW, &body).map_err(StoreError::from)
}

fn batch_name(number: u64) -> String {
    format!("{number:020}{BATCH_SUFFIX}")
}

/// Publishes `bytes`, a batch, as the immutable file `name` below `dir`: a whole file of the
/// storage library, its checksum with it.
fn publish_batch(dir: &Dir, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
    let file = format::encode_file(format::VIEW, 0, bytes);
    write::publish_immutable(
        dir,
        name,
        &file,
        &|written| written == file.as_slice(),
        &|there| there == file.as_slice(),
    )?;
    Ok(())
}

/// The records and seals one kept batch holds, read back.
fn read_batch(dir: &Dir, number: u64) -> Result<(Vec<KeptRecord>, Vec<Vec<u8>>), StoreError> {
    let batches = dir.subdir(BATCHES, false)?;
    let file = batches
        .read(&batch_name(number))?
        .ok_or_else(|| StoreError::Unavailable(format!("the batch {number} is missing")))?;
    let (_, bytes) = format::decode_file(&file, format::VIEW)?;
    let batch = Batch::decode(bytes).map_err(|error| unreadable("a batch kept", error.0))?;
    let mut records = Vec::with_capacity(batch.records.len());
    for bytes in batch.records {
        records.push(kept_record(bytes)?);
    }
    Ok((records, batch.seals))
}

/// A record kept, read again from its bytes.
pub(crate) fn kept_record(bytes: Vec<u8>) -> Result<KeptRecord, StoreError> {
    let record = AuditRecord::decode(&bytes).map_err(|error| unreadable("a record kept", error))?;
    Ok(KeptRecord {
        seq: record.seq,
        at: record.at,
        digest: permguard_host::audit::record::digest_of(&bytes).to_string(),
        security_seq: match (
            record.facts.get("security_epoch"),
            record.facts.get("security_number"),
        ) {
            (
                Some(permguard_host::audit::record::FactValue::Uint(epoch)),
                Some(permguard_host::audit::record::FactValue::Uint(number)),
            ) => Some((*epoch, *number)),
            _ => None,
        },
        handover: (record.action == crate::trail::HANDOVER_ACTION)
            .then(|| {
                match (
                    record.facts.get(crate::trail::HANDOVER_AUDIT_PLANE),
                    record.facts.get(crate::trail::HANDOVER_CHECKPOINT),
                ) {
                    (
                        Some(permguard_host::audit::record::FactValue::Text(plane)),
                        Some(permguard_host::audit::record::FactValue::Text(checkpoint)),
                    ) => Some((plane.clone(), checkpoint.clone())),
                    _ => None,
                }
            })
            .flatten(),
        bytes,
    })
}

impl FileStore {
    /// The store below the space's `data` directory `root`, read whole: a batch a crash left past
    /// what its trail names is removed.
    pub fn open(root: Dir, _options: Options) -> Result<Self, StoreError> {
        let mut state = State::default();
        if let Some(tenants) = existing(&root, TENANTS)? {
            for tenant in tenants.subdirs()? {
                let hosts = tenants.subdir(&tenant, false)?.subdir(HOSTS, false)?;
                for host in hosts.subdirs()? {
                    let host_dir = hosts.subdir(&host, false)?;
                    for space in host_dir.subdirs()? {
                        let Some(trails) = existing(&host_dir.subdir(&space, false)?, TRAILS)?
                        else {
                            continue;
                        };
                        for class in trails.subdirs()? {
                            let class_dir = trails.subdir(&class, false)?;
                            for resource in class_dir.subdirs()? {
                                let dir = class_dir.subdir(&resource, false)?;
                                let Some(held) = view::<Held>(&dir, TRAIL)? else {
                                    continue;
                                };
                                if let Some(batches) = existing(&dir, BATCHES)? {
                                    for name in batches.names()? {
                                        let number = name
                                            .strip_suffix(BATCH_SUFFIX)
                                            .and_then(|number| number.parse::<u64>().ok());
                                        if number.is_some_and(|number| number >= held.batches) {
                                            batches.unlink(&name)?;
                                        }
                                    }
                                }
                                state
                                    .trails
                                    .insert(held.trail.digest(), (held, dir.path().to_path_buf()));
                            }
                        }
                    }
                }
            }
        }
        if let Some(contacts) = view::<Vec<([u8; 16], u64)>>(&root, CONTACTS)? {
            state.contacts = contacts
                .into_iter()
                .map(|(host_id, at)| (HostId::from_bytes(host_id), at))
                .collect();
        }
        state.registrations = view(&root, REGISTRATIONS)?.unwrap_or_default();
        state.sessions = view(&root, SESSIONS)?.unwrap_or_default();
        state.stated = view::<Vec<Stated>>(&root, STATED)?
            .unwrap_or_default()
            .into_iter()
            .map(|stated| (stated.host_id, stated))
            .collect();
        if let Some(quarantine) = existing(&root, QUARANTINE)? {
            for host in quarantine.subdirs()? {
                let dir = quarantine.subdir(&host, false)?;
                let entries: Vec<Entry> = view(&dir, INDEX)?.unwrap_or_default();
                if let Some(first) = entries.first() {
                    state.quarantine.insert(first.quarantined.host_id, entries);
                }
            }
        }
        Ok(Self {
            root,
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The directory a trail is kept in, below its tenant, its Host and its space.
    fn trail_dir(&self, trail: &Trail) -> Result<Dir, StoreError> {
        let space = trail.key.plane_id.map_or_else(
            || "host".to_owned(),
            |space| Uuid::from_bytes(space).to_string(),
        );
        Ok(self
            .root
            .subdir(TENANTS, true)?
            .subdir(&trail.tenant.to_string(), true)?
            .subdir(HOSTS, true)?
            .subdir(&trail.key.host_id.hyphenated(), true)?
            .subdir(&space, true)?
            .subdir(TRAILS, true)?
            .subdir(trail.key.class(), true)?
            .subdir(
                &permguard_host::audit::trail::resource_digest(trail.key.resource()),
                true,
            )?)
    }

    fn records_of(
        held: &Held,
        dir: &Path,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<KeptRecord>, StoreError> {
        let start = held
            .index
            .iter()
            .rposition(|(first, _)| *first <= from_seq)
            .unwrap_or(0);
        let dir = Dir::open(dir)?;
        let mut found = Vec::new();
        for (_, number) in held.index.iter().skip(start) {
            let (records, _) = read_batch(&dir, *number)?;
            for record in records {
                if record.seq < from_seq {
                    continue;
                }
                if found.len() == limit {
                    return Ok(found);
                }
                found.push(record);
            }
        }
        Ok(found)
    }

    fn save_quarantine(&self, host_id: &HostId, entries: &[Entry]) -> Result<(), StoreError> {
        let dir = self
            .root
            .subdir(QUARANTINE, true)?
            .subdir(&host_id.hyphenated(), true)?;
        keep_view(&dir, INDEX, &entries)
    }
}

/// The quarantine's bytes held: of `host_id` and in all.
fn usage(state: &State, host_id: &HostId) -> (u64, u64) {
    let held = |entries: &Vec<Entry>| -> u64 {
        entries
            .iter()
            .filter(|entry| entry.file.is_some())
            .map(|entry| entry.quarantined.size)
            .sum()
    };
    (
        state.quarantine.get(host_id).map_or(0, held),
        state.quarantine.values().map(held).sum(),
    )
}

impl Store for FileStore {
    fn trail(&self, digest: &str) -> Result<Option<Trail>, StoreError> {
        Ok(self
            .state()
            .trails
            .get(digest)
            .map(|(held, _)| held.trail.clone()))
    }

    fn trails(
        &self,
        tenant: &Tenant,
        reach: Reach,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Trail>, StoreError> {
        Ok(self
            .state()
            .trails
            .iter()
            .filter(|(digest, (held, _))| {
                &held.trail.tenant == tenant
                    && reach.admits(&held.trail)
                    && after.is_none_or(|after| digest.as_str() > after)
            })
            .take(limit)
            .map(|(_, (held, _))| held.trail.clone())
            .collect())
    }

    fn host_trails(&self, host_id: &HostId) -> Result<Vec<Trail>, StoreError> {
        Ok(self
            .state()
            .trails
            .values()
            .filter(|(held, _)| &held.trail.key.host_id == host_id)
            .map(|(held, _)| held.trail.clone())
            .collect())
    }

    fn record(&self, digest: &str, seq: u64) -> Result<Option<KeptRecord>, StoreError> {
        Ok(self
            .records(digest, seq, 1)?
            .into_iter()
            .find(|record| record.seq == seq))
    }

    fn records(
        &self,
        digest: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<KeptRecord>, StoreError> {
        let state = self.state();
        let Some((held, dir)) = state.trails.get(digest) else {
            return Ok(Vec::new());
        };
        Self::records_of(held, dir, from_seq, limit)
    }

    fn seals(&self, digest: &str) -> Result<Vec<KeptSeal>, StoreError> {
        let state = self.state();
        let Some((held, dir)) = state.trails.get(digest) else {
            return Ok(Vec::new());
        };
        let dir = Dir::open(dir)?;
        let mut seals = Vec::new();
        for number in 0..held.batches {
            let (_, envelopes) = read_batch(&dir, number)?;
            for envelope in envelopes {
                let digest = permguard_host::audit::checkpoint::envelope_digest(&envelope);
                seals.push(KeptSeal {
                    ordinal: seals.len() as u64,
                    last_seq: crate::ingest::seal_last_seq(&envelope).unwrap_or_default(),
                    digest: digest.to_string(),
                    envelope,
                });
            }
        }
        Ok(seals)
    }

    fn query(
        &self,
        tenant: &Tenant,
        reach: Reach,
        query: &Query,
        after: Option<&Position>,
        limit: usize,
    ) -> Result<Vec<(Trail, KeptRecord)>, StoreError> {
        let state = self.state();
        let mut found = Vec::new();
        for (digest, (held, dir)) in &state.trails {
            if &held.trail.tenant != tenant
                || !reach.admits(&held.trail)
                || !query.admits_trail(&held.trail)
            {
                continue;
            }
            for record in Self::records_of(held, dir, held.trail.first_seq, usize::MAX)? {
                let position = Position {
                    at: record.at,
                    trail: digest.clone(),
                    seq: record.seq,
                };
                if query.admits_time(record.at) && after.is_none_or(|after| &position > after) {
                    found.push((position, held.trail.clone(), record));
                }
            }
        }
        found.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(found
            .into_iter()
            .take(limit)
            .map(|(_, trail, record)| (trail, record))
            .collect())
    }

    fn keep(
        &self,
        keep: &Keep,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError> {
        let mut state = self.state();
        let digest = keep.trail.digest();
        let (mut held, dir) = match state.trails.get(&digest) {
            Some((held, dir)) => {
                if keep.expected != Some((held.trail.last_seq, held.trail.seals)) {
                    return Err(StoreError::Moved);
                }
                (held.clone(), dir.clone())
            }
            None => {
                if keep.expected.is_some() {
                    return Err(StoreError::Moved);
                }
                (
                    Held {
                        trail: keep.trail.clone(),
                        batches: 0,
                        index: Vec::new(),
                    },
                    self.trail_dir(&keep.trail)?.path().to_path_buf(),
                )
            }
        };
        let dir = Dir::open(&dir)?;
        if let Err(refusal) = commit() {
            return Ok(Err(refusal));
        }
        let batch = Batch {
            audit_plane: None,
            trail: keep.trail.key.name.clone(),
            host_id: keep.trail.key.host_id,
            plane_id: keep.trail.key.plane_id,
            tenant: keep.trail.tenant.to_string(),
            zone: keep.trail.zone.clone(),
            records: keep
                .records
                .iter()
                .map(|record| record.bytes.clone())
                .collect(),
            seals: keep
                .seals
                .iter()
                .map(|seal| seal.envelope.clone())
                .collect(),
            anchor: None,
            handover: None,
        };
        let bytes = batch
            .encode()
            .map_err(|error| unreadable("the batch to keep", error.0))?;
        let number = held.batches;
        publish_batch(&dir.subdir(BATCHES, true)?, &batch_name(number), &bytes)?;
        if let Some(first) = keep.records.first() {
            held.index.push((first.seq, number));
        }
        held.batches += 1;
        held.trail = keep.trail.clone();
        keep_view(&dir, TRAIL, &held)?;
        state
            .trails
            .insert(digest, (held, dir.path().to_path_buf()));
        Ok(Ok(()))
    }

    fn quarantine(&self, entry: &Quarantined, quota: Quota) -> Result<bool, StoreError> {
        let mut state = self.state();
        let mut entries = state
            .quarantine
            .get(&entry.host_id)
            .cloned()
            .unwrap_or_default();
        for at in 0..entries.len() {
            let kept = &mut entries[at].quarantined.reason;
            let Some(reason) = kept.standing_for(entry) else {
                continue;
            };
            if *kept != reason {
                *kept = reason;
                self.save_quarantine(&entry.host_id, &entries)?;
                state.quarantine.insert(entry.host_id, entries);
            }
            return Ok(true);
        }
        let (host, total) = usage(&state, &entry.host_id);
        if host.saturating_add(entry.size) > quota.host
            || total.saturating_add(entry.size) > quota.total
        {
            return Ok(false);
        }
        let dir = self
            .root
            .subdir(QUARANTINE, true)?
            .subdir(&entry.host_id.hyphenated(), true)?;
        let file = format!(
            "{}-{}{BATCH_SUFFIX}",
            entry.arrived_at,
            entry.digest.trim_start_matches("sha256:")
        );
        if let Some(bytes) = &entry.bytes {
            publish_batch(&dir, &file, bytes)?;
        }
        entries.push(Entry {
            quarantined: Quarantined {
                bytes: None,
                ..entry.clone()
            },
            file: entry.bytes.as_ref().map(|_| file),
        });
        self.save_quarantine(&entry.host_id, &entries)?;
        state.quarantine.insert(entry.host_id, entries);
        Ok(true)
    }

    fn quarantine_usage(&self, host_id: &HostId) -> Result<(u64, u64), StoreError> {
        Ok(usage(&self.state(), host_id))
    }

    fn quarantined(&self, host_id: &HostId) -> Result<Vec<Quarantined>, StoreError> {
        Ok(self
            .state()
            .quarantine
            .get(host_id)
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| entry.quarantined.clone())
                    .collect()
            })
            .unwrap_or_default())
    }

    fn expire_quarantine(
        &self,
        before: u64,
        held: &dyn Fn(&HostId, &str) -> bool,
    ) -> Result<u64, StoreError> {
        let mut state = self.state();
        let mut expired = 0;
        let hosts: Vec<HostId> = state.quarantine.keys().copied().collect();
        for host_id in hosts {
            let mut entries = state.quarantine.get(&host_id).cloned().unwrap_or_default();
            let mut changed = false;
            let dir = self
                .root
                .subdir(QUARANTINE, true)?
                .subdir(&host_id.hyphenated(), true)?;
            for entry in &mut entries {
                if entry.quarantined.arrived_at < before
                    && !held(&host_id, &entry.quarantined.digest)
                    && let Some(file) = entry.file.take()
                {
                    dir.unlink(&file)?;
                    expired += 1;
                    changed = true;
                }
            }
            if changed {
                self.save_quarantine(&host_id, &entries)?;
                state.quarantine.insert(host_id, entries);
            }
        }
        Ok(expired)
    }

    fn contact(&self, host_id: &HostId, at: u64) -> Result<(), StoreError> {
        let mut state = self.state();
        let mut contacts = state.contacts.clone();
        let last = contacts.entry(*host_id).or_insert(at);
        *last = (*last).max(at);
        let listed: Vec<([u8; 16], u64)> = contacts
            .iter()
            .map(|(id, at)| (*id.as_bytes(), *at))
            .collect();
        keep_view(&self.root, CONTACTS, &listed)?;
        state.contacts = contacts;
        Ok(())
    }

    fn contacts(
        &self,
        after: Option<&HostId>,
        limit: usize,
    ) -> Result<Vec<(HostId, u64)>, StoreError> {
        Ok(self
            .state()
            .contacts
            .iter()
            .filter(|(id, _)| after.is_none_or(|after| *id > after))
            .take(limit)
            .map(|(id, at)| (*id, *at))
            .collect())
    }

    fn contact_of(&self, host_id: &HostId) -> Result<Option<u64>, StoreError> {
        Ok(self.state().contacts.get(host_id).copied())
    }

    fn registered(
        &self,
        host_id: &HostId,
        plane_id: Option<&[u8; 16]>,
    ) -> Result<Option<Registered>, StoreError> {
        Ok(self
            .state()
            .registrations
            .iter()
            .find(|held| &held.host_id == host_id && held.plane_id.as_ref() == plane_id)
            .cloned())
    }

    fn registered_plane(&self, plane_id: &[u8; 16]) -> Result<Option<Registered>, StoreError> {
        Ok(self
            .state()
            .registrations
            .iter()
            .find(|held| held.plane_id.as_ref() == Some(plane_id))
            .cloned())
    }

    fn register(
        &self,
        registered: &Registered,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError> {
        let mut state = self.state();
        let mut registrations: Vec<Registered> = state
            .registrations
            .iter()
            .filter(|held| {
                !(held.host_id == registered.host_id && held.plane_id == registered.plane_id)
            })
            .cloned()
            .collect();
        registrations.push(registered.clone());
        if let Err(refusal) = commit() {
            return Ok(Err(refusal));
        }
        keep_view(&self.root, REGISTRATIONS, &registrations)?;
        state.registrations = registrations;
        Ok(Ok(()))
    }

    fn open_session(&self, session: &Session, now: u64) -> Result<(), StoreError> {
        let mut state = self.state();
        let mut sessions: Vec<Session> = state
            .sessions
            .iter()
            .filter(|held| {
                let same_space = held.host_id == session.host_id && held.space == session.space;
                !(same_space
                    && (held.boot_id == session.boot_id
                        || crate::ingest::Call::expired_at(held.expires_at, now)))
            })
            .copied()
            .collect();
        let latest = state
            .sessions
            .iter()
            .filter(|held| {
                held.host_id == session.host_id
                    && held.space == session.space
                    && held.boot_id == session.boot_id
            })
            .map(|held| held.expires_at)
            .max()
            .unwrap_or(0);
        sessions.push(Session {
            expires_at: latest.max(session.expires_at),
            ..*session
        });
        keep_view(&self.root, SESSIONS, &sessions)?;
        state.sessions = sessions;
        Ok(())
    }

    fn session(&self, space: &[u8; 16], boot_id: &[u8; 16]) -> Result<Option<u64>, StoreError> {
        Ok(self
            .state()
            .sessions
            .iter()
            .filter(|held| &held.space == space && &held.boot_id == boot_id)
            .map(|held| held.expires_at)
            .max())
    }

    fn close_sessions(&self, host_id: &HostId, boot_id: &[u8; 16]) -> Result<usize, StoreError> {
        let mut state = self.state();
        let sessions: Vec<Session> = state
            .sessions
            .iter()
            .filter(|held| !(&held.host_id == host_id && &held.boot_id == boot_id))
            .copied()
            .collect();
        let ended = state.sessions.len() - sessions.len();
        if ended > 0 {
            keep_view(&self.root, SESSIONS, &sessions)?;
            state.sessions = sessions;
        }
        Ok(ended)
    }

    fn heard(
        &self,
        stated: &Stated,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError> {
        let mut state = self.state();
        let mut held = state.stated.clone();
        let before = held.remove(&stated.host_id);
        held.insert(stated.host_id, stated.clone().after(before));
        if let Err(refusal) = commit() {
            return Ok(Err(refusal));
        }
        let listed: Vec<&Stated> = held.values().collect();
        keep_view(&self.root, STATED, &listed)?;
        state.stated = held;
        Ok(Ok(()))
    }

    fn stated(&self, host_id: &HostId) -> Result<Option<Stated>, StoreError> {
        Ok(self.state().stated.get(host_id).cloned())
    }
}
