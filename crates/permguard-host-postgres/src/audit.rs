// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of the audit engine's storage: [`Trails`] and the [`TrailStore`] of
//! each trail (`1-architecture/5` Stores).
//!
//! | Kept                    | In                                                             |
//! | ----------------------- | -------------------------------------------------------------- |
//! | where a trail continues | `permguard_audit_trails`, a row a trail                        |
//! | a record                | `permguard_audit_records`, a row a record, by its sequence     |
//! | a day                   | `permguard_audit_days`, a row a day file of the trail          |
//! | a checkpoint            | `permguard_audit_checkpoints`, with the co-signatures          |
//! | the anchor              | the trail's row                                                |
//!
//! | Rule of the contract                         | Kept by                                          |
//! | -------------------------------------------- | ------------------------------------------------ |
//! | one holder of a trail at a time              | the trail's row, locked for the holder's transaction |
//! | a sequence is given once                     | the key of the records' table                    |
//! | a record and where the trail continues agree | written in one transaction                       |
//! | a checkpoint is published once               | the key of the checkpoints' table                |
//!
//! A trail is held inside the transaction of whoever holds it. Held from inside a mutation, it
//! is held in the mutation's own transaction: the change and its audit record are kept
//! together or not at all (iteration 03, decision E24). Nothing of a trail is kept in the
//! process: every instance continues a trail from its row.
//!
//! A record is the canonical bytes the file backend writes, and a day read from here is the
//! bytes of the day file it would be.
//!
//! Every row names the space its trail is kept in, as a volume keeps each space's trails under
//! `spaces/<plane_id>/audit/`: the plane id of the Plane its resource names, as the Host's space
//! registry holds it, and the nil plane id for the Host's own (`req1-iam-community.md` Host Space
//! Capabilities, Tenants on the volume). The spaces of a kind the Host runs several Planes of are
//! kept apart, each by its plane id ([`Trails::apart`]), as `FileTrails` keeps them: a resource
//! names a kind, never which of its Planes acted.
//!
//! A sealed day takes no record again, and is settled: its bytes are published to the object
//! store under `audit/trails/<class>/<resource digest>/<day>` for the Host's own trails and
//! `<plane_id>/audit/trails/<class>/<resource digest>/<day>` for a space's, the bytes of its day
//! file, and
//! only then are its rows removed and the day marked kept there. The object is the confirmation's
//! precondition, so a settlement that stops anywhere leaves the day readable, from its rows or
//! from its object. A day retention deletes once it is settled is removed with its trail's hold,
//! and its object is named for removal; the object goes after, so a hold that is not kept never
//! loses one. Settling runs at the engine's sweeps, outside every trail's hold and every
//! mutation's transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_host::audit::Class;
use permguard_host::audit::record::{TrailMeta, genesis};
use permguard_host::audit::store::{Listed, Trails};
use permguard_host::audit::trail::{self, Place, Sealed, State, Trail, TrailStore};
use permguard_host_core::storage::{Result as StorageResult, StorageError};
use permguard_objects::digest::Digest;

use permguard_postgres::database::{Database, DbError, Failure, Unit};

/// Where the sealed days of the trails rest once they are settled: an object store, reached
/// through this and nothing else. This package reaches no network client itself, so the
/// package that composes the two implements it over the bucket (`permguard-host-postgres-s3`).
pub trait Objects: Send + Sync + std::fmt::Debug {
    /// Publishes `bytes` under `key` where the key holds nothing; answers whether it wrote.
    fn put_new(&self, key: &str, bytes: &[u8]) -> Result<bool, String>;
    /// The object under `key`, whole; `None` when the key holds none.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String>;
    /// The object under `key` from the byte `from` on, at most `most` bytes of it, none past its
    /// end; `None` when the key holds none.
    fn get_from(&self, key: &str, from: u64, most: usize) -> Result<Option<Vec<u8>>, String>;
    /// Removes the object under `key`; nothing when the key holds none.
    fn delete(&self, key: &str) -> Result<(), String>;
}

/// The most rows read at once of a day read a chunk at a time.
const CHUNK_ROWS: i64 = 1000;

/// The plane id of the Host's own trails: the nil UUID, which no space is.
const HOST: [u8; 16] = [0; 16];

/// The audit trails of the Host of one database, each in the space whose record it holds, as on
/// a volume (`req1-iam-community.md` Host Space Capabilities, Tenants on the volume): a record's
/// resource names the Plane that acted, `plane/<plane>/…`, and its trail is kept under that
/// Plane's plane id, as the Host's space registry names it; a resource of no space the Host runs
/// is the Host's own, under the nil plane id.
#[derive(Debug, Clone)]
pub struct PostgresTrails {
    database: Database,
    /// Where the sealed days are settled; none, and they stay in their rows.
    objects: Option<Arc<dyn Objects>>,
    /// The one space every trail of these is kept in, when these are the trails a space keeps
    /// apart beside another Plane of its kind ([`Trails::apart`]).
    pinned: Option<[u8; 16]>,
    /// The spaces of the registry a kind has one of, by the Plane their resources name, as last
    /// read: the registry only grows, so a Plane found once keeps its space.
    spaces: Arc<Mutex<BTreeMap<String, [u8; 16]>>>,
}

/// The Host's space registry as the trails read it: the space of each kind it runs one Plane of,
/// by the Plane its resources name, and the spaces of the kinds it runs several of.
struct Registry {
    single: BTreeMap<String, [u8; 16]>,
    several: BTreeSet<[u8; 16]>,
}

/// The key a settled day is kept under: the Host's below `audit/`, a space's below its plane id.
fn day_key(plane_id: &[u8; 16], class: &str, digest: &str, day: &str) -> String {
    if *plane_id == HOST {
        format!("audit/trails/{class}/{digest}/{day}")
    } else {
        format!(
            "{}/audit/trails/{class}/{digest}/{day}",
            permguard_host_core::ids::PlaneId::from_bytes(*plane_id)
        )
    }
}

/// The Plane a resource names, `plane/<plane>/…`.
fn plane_of(resource: &str) -> Option<&str> {
    resource.strip_prefix("plane/")?.split('/').next()
}

fn failed(what: &str, error: impl std::fmt::Display) -> StorageError {
    StorageError::Io {
        what: what.to_owned(),
        source: std::io::Error::other(error.to_string()),
    }
}

fn corrupt(detail: &str) -> Failure<StorageError> {
    Failure::Refused(StorageError::Corruption(detail.to_owned()))
}

fn digest(bytes: Option<Vec<u8>>, what: &str) -> Result<Option<Digest>, Failure<StorageError>> {
    bytes
        .map(|bytes| {
            <[u8; 32]>::try_from(bytes)
                .map(Digest::from_raw)
                .map_err(|_| corrupt(&format!("{what} held is no digest")))
        })
        .transpose()
}

fn sequence(seq: u64) -> Result<i64, Failure<StorageError>> {
    i64::try_from(seq).map_err(|_| corrupt("a sequence past what the store keeps"))
}

impl PostgresTrails {
    /// The trails kept in `database`, whose schema is this build's, every day in its rows.
    pub fn new(database: Database) -> Self {
        Self {
            database,
            objects: None,
            pinned: None,
            spaces: Arc::default(),
        }
    }

    /// These trails, their sealed days settled to `objects`.
    #[must_use]
    pub fn with_objects(mut self, objects: Arc<dyn Objects>) -> Self {
        self.objects = Some(objects);
        self
    }

    /// The Host's space registry, as it is now.
    fn registry(&self) -> Result<Registry, String> {
        let rows = self
            .database
            .write(|unit| unit.query("SELECT plane_id, kind FROM permguard_spaces", &[]))
            .map_err(|error| error.to_string())?;
        let mut by_kind: BTreeMap<String, Vec<[u8; 16]>> = BTreeMap::new();
        for row in &rows {
            let kind: &str = row.get(1);
            let Some(named) = kind.strip_suffix("-plane") else {
                continue;
            };
            let plane_id: [u8; 16] = row
                .get::<_, Vec<u8>>(0)
                .try_into()
                .map_err(|_| "the space registry holds a plane id of another length".to_owned())?;
            by_kind.entry(named.to_owned()).or_default().push(plane_id);
        }
        let mut registry = Registry {
            single: BTreeMap::new(),
            several: BTreeSet::new(),
        };
        for (plane, spaces) in by_kind {
            match spaces.as_slice() {
                [one] => {
                    registry.single.insert(plane, *one);
                }
                several => registry.several.extend(several.iter().copied()),
            }
        }
        Ok(registry)
    }

    /// The plane id the trails of `resource` are kept under: these trails' own space when they are
    /// a space's kept apart; else its Plane's space, when the Host runs one Plane of its kind, or
    /// the Host's. A record of a kind the Host runs several Planes of is kept apart by the plane id
    /// it names ([`Trails::apart`]), never by its resource.
    fn space(&self, resource: &str) -> Result<[u8; 16], String> {
        if let Some(pinned) = self.pinned {
            return Ok(pinned);
        }
        let Some(plane) = plane_of(resource) else {
            return Ok(HOST);
        };
        if let Some(found) = self
            .spaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(plane)
        {
            return Ok(*found);
        }
        let spaces = self.registry()?.single;
        let found = spaces.get(plane).copied().unwrap_or(HOST);
        *self.spaces.lock().unwrap_or_else(PoisonError::into_inner) = spaces;
        Ok(found)
    }

    /// Whether the rows of the space `plane_id` are these trails': the one space of trails kept
    /// apart; else every space but those kept apart.
    fn keeps(&self, plane_id: &[u8; 16], several: &BTreeSet<[u8; 16]>) -> bool {
        match self.pinned {
            Some(pinned) => *plane_id == pinned,
            None => !several.contains(plane_id),
        }
    }

    /// The spaces kept apart, read now: none for the trails of one space.
    fn several(&self) -> Result<BTreeSet<[u8; 16]>, String> {
        if self.pinned.is_some() {
            return Ok(BTreeSet::new());
        }
        Ok(self.registry()?.several)
    }

    fn of(&self, class: Class, resource: &str) -> Result<PostgresTrail, String> {
        Ok(PostgresTrail {
            database: self.database.clone(),
            objects: self.objects.clone(),
            plane_id: self.space(resource)?,
            class: class.as_str(),
            digest: trail::resource_digest(resource),
        })
    }

    /// Settles the sealed day `day` of the trail `(class, digest)` of the space `plane_id`: its
    /// bytes published, then its rows removed and the day marked settled.
    fn settle_day(
        &self,
        objects: &dyn Objects,
        plane_id: [u8; 16],
        class: &str,
        digest: &str,
        day: &str,
    ) -> Result<(), String> {
        let trail = PostgresTrail {
            database: self.database.clone(),
            objects: None,
            plane_id,
            class: Class::parse(class)
                .ok_or_else(|| format!("`{class}` names no class"))?
                .as_str(),
            digest: digest.to_owned(),
        };
        let bytes = trail.day(day).map_err(|error| error.to_string())?;
        let key = day_key(&plane_id, class, digest, day);
        if !objects.put_new(&key, &bytes)? {
            // A settlement that stopped before its rows went: the object must be these bytes.
            if objects.get(&key)?.as_deref() != Some(bytes.as_slice()) {
                return Err(format!(
                    "{key} holds other bytes than the sealed day; it is left as it was"
                ));
            }
        }
        let plane = plane_id.as_slice();
        self.database
            .write(|unit| {
                let marked = unit.execute(
                    "UPDATE permguard_audit_days SET archived = true
                     WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3
                       AND NOT archived",
                    &[&class, &digest, &day, &plane],
                )?;
                if marked == 1 {
                    unit.execute(
                        "DELETE FROM permguard_audit_records
                         WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3",
                        &[&class, &digest, &day, &plane],
                    )?;
                }
                Ok(())
            })
            .map_err(|error| error.to_string())
    }
}

/// Where a trail continues and the resource it is of, from its row: what [`state_of`] reads.
const STATE: &str = "SELECT next_seq, previous, last_day, sealed, checkpoint_name,
                            checkpoint_digest, checkpoint_last_seq, checkpoint_head, resource
                     FROM permguard_audit_trails
                     WHERE plane_id = $3 AND class = $1 AND digest = $2";

/// Where the trail of `row` continues.
fn state_of(row: &permguard_postgres::Row) -> Result<State, Failure<StorageError>> {
    let last_checkpoint = match row.get::<_, Option<String>>(4) {
        None => None,
        Some(name) => Some(Sealed {
            name,
            digest: digest(row.get(5), "a checkpoint's digest")?
                .ok_or_else(|| corrupt("a checkpoint held has no digest"))?,
            last_seq: u64::try_from(row.get::<_, Option<i64>>(6).unwrap_or(-1))
                .map_err(|_| corrupt("a checkpoint held covers no sequence"))?,
            head: digest(row.get(7), "a checkpoint's head")?
                .ok_or_else(|| corrupt("a checkpoint held has no head"))?,
        }),
    };
    Ok(State {
        next_seq: u64::try_from(row.get::<_, i64>(0))
            .map_err(|_| corrupt("a trail's next sequence held is none"))?,
        previous: digest(Some(row.get(1)), "a trail's head")?
            .ok_or_else(|| corrupt("a trail held has no head"))?,
        last_day: row.get(2),
        last_checkpoint,
        sealed: row.get(3),
    })
}

impl PostgresTrails {
    /// Writes the trail of `(class, resource)` that `from` holds, as it is: its records, their
    /// sequences and chain, its days, its checkpoints and their co-signatures, its anchor, and
    /// where it continues. What the import of a volume does, into a database that holds no such
    /// trail; `from` is only read. `space` is the plane id of the space the volume keeps it in,
    /// none for the Host's own, as [`Trails::space_of`] of the volume's trails answers.
    pub fn import(
        &self,
        class: Class,
        resource: &str,
        space: Option<[u8; 16]>,
        from: &dyn TrailStore,
    ) -> Result<usize, String> {
        let plane_id = space.unwrap_or(HOST);
        let plane = plane_id.as_slice();
        let state = trail::state_of(from).map_err(|error| error.to_string())?;
        let meta = TrailMeta {
            class: class.as_str().to_owned(),
            resource: resource.to_owned(),
        }
        .encode()
        .map_err(|error| error.to_string())?;
        let digest = trail::resource_digest(resource);
        let days = from.days().map_err(|error| error.to_string())?;
        let mut held = Vec::new();
        for (index, day) in days.iter().enumerate() {
            let records = if index + 1 == days.len() {
                trail::read_written(from, day)
            } else {
                trail::read_day(from, day)
            }
            .map_err(|error| error.to_string())?;
            for record in records {
                let bytes = record.encode().map_err(|error| error.to_string())?;
                held.push((day.clone(), record.seq, bytes));
            }
        }
        let mut checkpoints = Vec::new();
        for name in from.checkpoint_names().map_err(|error| error.to_string())? {
            if let Some(envelope) = from.checkpoint(&name).map_err(|error| error.to_string())? {
                checkpoints.push((name, envelope));
            }
        }
        let anchor = from.anchor().map_err(|error| error.to_string())?;
        let class = class.as_str();
        let sealed = state.last_checkpoint.as_ref();
        self.database
            .transaction(|unit| {
                unit.execute(
                    "INSERT INTO permguard_audit_trails
                         (class, digest, resource, meta, next_seq, previous, last_day, sealed,
                          checkpoint_name, checkpoint_digest, checkpoint_last_seq, checkpoint_head,
                          anchor, plane_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                    &[
                        &class,
                        &digest,
                        &resource,
                        &meta,
                        &sequence(state.next_seq)?,
                        &state.previous.raw().as_slice(),
                        &state.last_day,
                        &state.sealed,
                        &sealed.map(|sealed| sealed.name.as_str()),
                        &sealed.map(|sealed| sealed.digest.raw().as_slice()),
                        &sealed.map(|sealed| sequence(sealed.last_seq)).transpose()?,
                        &sealed.map(|sealed| sealed.head.raw().as_slice()),
                        &anchor,
                        &plane,
                    ],
                )?;
                for day in &days {
                    unit.execute(
                        "INSERT INTO permguard_audit_days (class, digest, day, plane_id)
                         VALUES ($1, $2, $3, $4)",
                        &[&class, &digest, day, &plane],
                    )?;
                }
                for (day, seq, bytes) in &held {
                    unit.execute(
                        "INSERT INTO permguard_audit_records
                             (class, digest, seq, day, record, plane_id)
                         VALUES ($1, $2, $3, $4, $5, $6)",
                        &[&class, &digest, &sequence(*seq)?, day, bytes, &plane],
                    )?;
                }
                for (name, envelope) in &checkpoints {
                    unit.execute(
                        "INSERT INTO permguard_audit_checkpoints
                             (class, digest, name, envelope, plane_id)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[&class, &digest, name, envelope, &plane],
                    )?;
                }
                Ok(held.len())
            })
            .map_err(|error| error.to_string())?
            .map_err(|error: StorageError| error.to_string())
    }
}

impl Trails for PostgresTrails {
    fn hold(
        &self,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
        work: &mut dyn FnMut(&mut Trail) -> bool,
    ) -> Result<(), String> {
        let store = self.of(class, resource)?;
        let plane = store.plane_id;
        let meta = TrailMeta {
            class: class.as_str().to_owned(),
            resource: resource.to_owned(),
        }
        .encode()
        .map_err(|error| error.to_string())?;
        // Every holder of a trail writes its one row, on every instance: held alone, holders
        // take their turn under the trail's scope rather than race and run again until they
        // give up (BUG-0433). Inside a unit of work it joins the unit, which the database
        // serializes, and is run again with it.
        let work = std::cell::RefCell::new(work);
        let hold = |unit: &Unit| -> Result<(), Failure<StorageError>> {
            // The trail's row is its name in the listing, written before any record of it.
            unit.execute(
                "INSERT INTO permguard_audit_trails
                     (class, digest, resource, meta, next_seq, previous, plane_id)
                 VALUES ($1, $2, $3, $4, 0, $5, $6)
                 ON CONFLICT (plane_id, class, digest) DO NOTHING",
                &[
                    &store.class,
                    &store.digest,
                    &resource,
                    &meta,
                    &genesis().raw().as_slice(),
                    &plane.as_slice(),
                ],
            )?;
            // Locked until the holder's transaction ends: the next holder, on any instance,
            // reads the trail as this one left it.
            let row = unit.query_one(
                &format!("{STATE} FOR UPDATE"),
                &[&store.class, &store.digest, &plane.as_slice()],
            )?;
            if row.get::<_, &str>(8) != resource {
                return Err(corrupt(
                    "the trail kept under this digest is of another resource",
                ));
            }
            let before = state_of(&row)?;
            let mut trail = Trail::resume(
                Box::new(store.clone()),
                class,
                resource,
                retention,
                before.clone(),
            );
            if !(*work.borrow_mut())(&mut trail) {
                // What the work did is not kept: the trail stays as it was held.
                return Err(Failure::Refused(StorageError::Corruption(String::new())));
            }
            let after = trail.state();
            if after != before {
                let sealed = after.last_checkpoint.as_ref();
                unit.execute(
                    "UPDATE permguard_audit_trails
                     SET next_seq = $3, previous = $4, last_day = $5, sealed = $6,
                         checkpoint_name = $7, checkpoint_digest = $8,
                         checkpoint_last_seq = $9, checkpoint_head = $10
                     WHERE plane_id = $11 AND class = $1 AND digest = $2",
                    &[
                        &store.class,
                        &store.digest,
                        &sequence(after.next_seq)?,
                        &after.previous.raw().as_slice(),
                        &after.last_day,
                        &after.sealed,
                        &sealed.map(|sealed| sealed.name.as_str()),
                        &sealed.map(|sealed| sealed.digest.raw().as_slice()),
                        &sealed.map(|sealed| sequence(sealed.last_seq)).transpose()?,
                        &sealed.map(|sealed| sealed.head.raw().as_slice()),
                        &plane.as_slice(),
                    ],
                )?;
            }
            Ok(())
        };
        let held = if self.database.inside() {
            self.database.transaction(hold)
        } else {
            self.database.under_scope(
                &format!(
                    "audit-trail/{}/{}/{}",
                    permguard_host_core::ids::PlaneId::from_bytes(plane),
                    store.class,
                    store.digest
                ),
                hold,
            )
        };
        match held {
            Ok(Ok(())) => Ok(()),
            // The work said the trail is not as it says: nothing of it was kept.
            Ok(Err(StorageError::Corruption(detail))) if detail.is_empty() => Ok(()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(error) => Err(error.to_string()),
        }
    }

    fn view(&self, class: Class, resource: &str) -> Result<Option<Box<dyn TrailStore>>, String> {
        let store = self.of(class, resource)?;
        let held = self
            .database
            .write(|unit| {
                unit.query_opt(
                    "SELECT 1 FROM permguard_audit_trails
                     WHERE plane_id = $3 AND class = $1 AND digest = $2",
                    &[&store.class, &store.digest, &store.plane_id.as_slice()],
                )
            })
            .map_err(|error| error.to_string())?;
        Ok(held.map(|_| Box::new(store) as Box<dyn TrailStore>))
    }

    /// Read from the trail's row, which no holder is waited for.
    fn state(
        &self,
        class: Class,
        resource: &str,
        _retention: Option<Duration>,
    ) -> Result<Option<State>, String> {
        let store = self.of(class, resource)?;
        store
            .unit("reading where a trail continues", |unit| {
                unit.query_opt(
                    STATE,
                    &[&store.class, &store.digest, &store.plane_id.as_slice()],
                )?
                .map(|row| {
                    if row.get::<_, &str>(8) == resource {
                        state_of(&row)
                    } else {
                        Err(corrupt(
                            "the trail kept under this digest is of another resource",
                        ))
                    }
                })
                .transpose()
            })
            .map_err(|error| error.to_string())
    }

    fn settle(&self) -> Result<usize, String> {
        let Some(objects) = self.objects.as_deref() else {
            return Ok(0);
        };
        // The days no record goes to again: those a seal closed.
        let sealed = self
            .database
            .write(|unit| {
                unit.query(
                    "SELECT day.class, day.digest, day.day, day.plane_id
                     FROM permguard_audit_days AS day
                     JOIN permguard_audit_trails AS trail USING (plane_id, class, digest)
                     WHERE NOT day.archived AND trail.sealed IS NOT NULL
                       AND day.day COLLATE \"C\" <= (trail.sealed || '.cborseq') COLLATE \"C\"
                     ORDER BY day.plane_id, day.class, day.digest, day.day",
                    &[],
                )
            })
            .map_err(|error| error.to_string())?;
        let several = self.several()?;
        let mut settled = 0;
        for row in &sealed {
            let plane_id: [u8; 16] = row
                .get::<_, Vec<u8>>(3)
                .try_into()
                .map_err(|_| "a day held names a plane id of another length".to_owned())?;
            if !self.keeps(&plane_id, &several) {
                continue;
            }
            self.settle_day(objects, plane_id, row.get(0), row.get(1), row.get(2))?;
            settled += 1;
        }
        // The objects retention named for removal are every space's: the Host's trails take them.
        if self.pinned.is_some() {
            return Ok(settled);
        }
        // The objects of the days retention deleted, now that no hold keeps their rows.
        let doomed = self
            .database
            .write(|unit| unit.query("SELECT key FROM permguard_audit_doomed ORDER BY key", &[]))
            .map_err(|error| error.to_string())?;
        for row in &doomed {
            let key: &str = row.get(0);
            objects.delete(key)?;
            self.database
                .write(|unit| {
                    unit.execute("DELETE FROM permguard_audit_doomed WHERE key = $1", &[&key])
                })
                .map_err(|error| error.to_string())?;
            settled += 1;
        }
        Ok(settled)
    }

    fn held(&self) -> Result<Vec<Listed>, String> {
        let several = self.several()?;
        let rows = self
            .database
            .write(|unit| {
                unit.query(
                    "SELECT class, digest, resource, plane_id FROM permguard_audit_trails
                     ORDER BY plane_id, class, digest",
                    &[],
                )
            })
            .map_err(|error| error.to_string())?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let plane_id = <[u8; 16]>::try_from(row.get::<_, Vec<u8>>(3)).ok()?;
                if !self.keeps(&plane_id, &several) {
                    return None;
                }
                let class = Class::parse(row.get(0))?;
                let digest: String = row.get(1);
                let resource: String = row.get(2);
                // A row naming a resource kept under another digest would open another trail.
                let resource = if trail::resource_digest(&resource) == digest {
                    Ok(resource)
                } else {
                    Err("its row names a resource kept under another digest".to_owned())
                };
                Some(Listed {
                    class,
                    digest,
                    space: (plane_id != HOST).then_some(plane_id),
                    resource,
                })
            })
            .collect())
    }

    fn space_of(&self, resource: &str) -> Option<[u8; 16]> {
        self.space(resource)
            .ok()
            .filter(|plane_id| *plane_id != HOST)
    }

    fn root_of(&self, plane_id: &[u8; 16]) -> Option<String> {
        let rows = self
            .database
            .write(|unit| {
                unit.query(
                    "SELECT kind FROM permguard_spaces WHERE plane_id = $1",
                    &[&plane_id.to_vec()],
                )
            })
            .ok()?;
        let kind: String = rows.first()?.get(0);
        kind.strip_suffix("-plane")
            .map(|plane| format!("plane/{plane}"))
    }

    fn apart(&self) -> Result<BTreeMap<[u8; 16], Arc<dyn Trails>>, String> {
        if self.pinned.is_some() {
            return Ok(BTreeMap::new());
        }
        Ok(self
            .registry()?
            .several
            .into_iter()
            .map(|plane_id| {
                let trails: Arc<dyn Trails> = Arc::new(Self {
                    database: self.database.clone(),
                    objects: self.objects.clone(),
                    pinned: Some(plane_id),
                    spaces: Arc::default(),
                });
                (plane_id, trails)
            })
            .collect())
    }
}

/// One trail: its records, its days, its checkpoints and its anchor, as rows; its settled days
/// as objects.
#[derive(Debug, Clone)]
struct PostgresTrail {
    database: Database,
    objects: Option<Arc<dyn Objects>>,
    /// The space it is kept in, the nil plane id for the Host's own.
    plane_id: [u8; 16],
    class: &'static str,
    digest: String,
}

impl PostgresTrail {
    fn unit<T>(
        &self,
        what: &str,
        work: impl Fn(&Unit) -> Result<T, Failure<StorageError>>,
    ) -> StorageResult<T> {
        self.database
            .transaction(work)
            .map_err(|error: DbError| failed(what, error))?
    }

    /// The records of the day file `name` that `rows` reads, one after the other; `None` once the
    /// day is settled and its rows are gone. Both are read at one moment: a day settled between the
    /// two would read as holding nothing.
    fn unsettled(
        &self,
        name: &str,
        rows: impl Fn(&Unit) -> Result<Vec<permguard_postgres::Row>, Failure<StorageError>>,
    ) -> StorageResult<Option<Vec<u8>>> {
        self.unit("reading a day", |unit| {
            let settled = unit
                .query_opt(
                    "SELECT archived FROM permguard_audit_days
                     WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3",
                    &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
                )?
                .is_some_and(|row| row.get::<_, bool>(0));
            if settled {
                return Ok(None);
            }
            let mut bytes = Vec::new();
            for row in rows(unit)? {
                bytes.extend_from_slice(row.get(0));
            }
            Ok(Some(bytes))
        })
    }

    /// The object of the settled day file `name`, as `read` reads it under its key.
    fn settled(
        &self,
        name: &str,
        read: impl Fn(&dyn Objects, &str) -> Result<Option<Vec<u8>>, String>,
    ) -> StorageResult<Vec<u8>> {
        let key = day_key(&self.plane_id, self.class, &self.digest, name);
        let objects = self.objects.as_deref().ok_or_else(|| {
            failed(
                "reading a settled day",
                "no object store is composed to read it from",
            )
        })?;
        read(objects, &key)
            .map_err(|error| failed("reading a settled day", error))?
            .ok_or_else(|| {
                StorageError::Corruption(format!("{key} is settled and its object is gone"))
            })
    }
}

impl TrailStore for PostgresTrail {
    fn place(&self, name: &str) -> String {
        if name.is_empty() {
            format!("the audit trail {}/{}", self.class, self.digest)
        } else {
            format!("{name} of the audit trail {}/{}", self.class, self.digest)
        }
    }

    /// A trail's row is written when it is first held, with its class and resource: there is
    /// nothing an interrupted write leaves here.
    fn prepare(&self, _meta: &[u8]) -> StorageResult<()> {
        Ok(())
    }

    fn days(&self) -> StorageResult<Vec<String>> {
        self.unit("listing the days", |unit| {
            Ok(unit
                .query(
                    "SELECT day FROM permguard_audit_days
                     WHERE plane_id = $3 AND class = $1 AND digest = $2
                     ORDER BY day COLLATE \"C\"",
                    &[&self.class, &self.digest, &self.plane_id.as_slice()],
                )?
                .into_iter()
                .map(|row| row.get(0))
                .collect())
        })
    }

    fn day(&self, name: &str) -> StorageResult<Vec<u8>> {
        let rows = self.unsettled(name, |unit| {
            Ok(unit.query(
                "SELECT record FROM permguard_audit_records
                 WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3 ORDER BY seq",
                &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
            )?)
        })?;
        match rows {
            Some(bytes) => Ok(bytes),
            None => self.settled(name, |objects, key| objects.get(key)),
        }
    }

    /// Whole records from its rows, whatever part of the last one from its object.
    fn day_from(&self, name: &str, from: Place, most: usize) -> StorageResult<Vec<u8>> {
        let rows = self.unsettled(name, |unit| {
            Ok(unit.query(
                "SELECT record FROM (
                     SELECT seq, record, sum(octet_length(record)) OVER (ORDER BY seq) AS bytes
                     FROM (
                         SELECT seq, record FROM permguard_audit_records
                         WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3
                           AND seq >= $5
                         ORDER BY seq LIMIT $6
                     ) AS next
                 ) AS chunk
                 WHERE bytes <= $7 ORDER BY seq",
                &[
                    &self.class,
                    &self.digest,
                    &name,
                    &self.plane_id.as_slice(),
                    &sequence(from.seq)?,
                    &CHUNK_ROWS,
                    &i64::try_from(most).unwrap_or(i64::MAX),
                ],
            )?)
        })?;
        match rows {
            Some(bytes) => Ok(bytes),
            None => self.settled(name, |objects, key| {
                objects.get_from(key, from.offset, most)
            }),
        }
    }

    fn append(&self, name: &str, seq: u64, record: &[u8]) -> StorageResult<()> {
        self.unit("appending a record", |unit| {
            unit.execute(
                "INSERT INTO permguard_audit_days (class, digest, day, plane_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (plane_id, class, digest, day) DO NOTHING",
                &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
            )?;
            // A sequence is given once: a second record under it is refused by the key.
            unit.execute(
                "INSERT INTO permguard_audit_records (class, digest, seq, day, record, plane_id)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &self.class,
                    &self.digest,
                    &sequence(seq)?,
                    &name,
                    &record,
                    &self.plane_id.as_slice(),
                ],
            )?;
            Ok(())
        })
    }

    /// A record is a row, whole or absent: there is never a torn one to cut.
    fn cut(&self, _name: &str, _to: u64) -> StorageResult<()> {
        Ok(())
    }

    fn remove_day(&self, name: &str) -> StorageResult<()> {
        self.unit("removing a day", |unit| {
            // A settled day's object goes after the hold that removes the day is kept.
            unit.execute(
                "INSERT INTO permguard_audit_doomed (key)
                 SELECT $4 FROM permguard_audit_days
                 WHERE plane_id = $5 AND class = $1 AND digest = $2 AND day = $3 AND archived
                 ON CONFLICT (key) DO NOTHING",
                &[
                    &self.class,
                    &self.digest,
                    &name,
                    &day_key(&self.plane_id, self.class, &self.digest, name),
                    &self.plane_id.as_slice(),
                ],
            )?;
            unit.execute(
                "DELETE FROM permguard_audit_records
                 WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3",
                &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
            )?;
            unit.execute(
                "DELETE FROM permguard_audit_days
                 WHERE plane_id = $4 AND class = $1 AND digest = $2 AND day = $3",
                &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
            )?;
            Ok(())
        })
    }

    fn checkpoint_names(&self) -> StorageResult<Vec<String>> {
        self.unit("listing the checkpoints", |unit| {
            Ok(unit
                .query(
                    "SELECT name FROM permguard_audit_checkpoints
                     WHERE plane_id = $3 AND class = $1 AND digest = $2
                     ORDER BY name COLLATE \"C\"",
                    &[&self.class, &self.digest, &self.plane_id.as_slice()],
                )?
                .into_iter()
                .map(|row| row.get(0))
                .collect())
        })
    }

    fn checkpoint(&self, name: &str) -> StorageResult<Option<Vec<u8>>> {
        self.unit("reading a checkpoint", |unit| {
            Ok(unit
                .query_opt(
                    "SELECT envelope FROM permguard_audit_checkpoints
                     WHERE plane_id = $4 AND class = $1 AND digest = $2 AND name = $3",
                    &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
                )?
                .map(|row| row.get(0)))
        })
    }

    fn publish_checkpoint(&self, name: &str, envelope: &[u8]) -> StorageResult<()> {
        self.unit("publishing a checkpoint", |unit| {
            // Published once: of the envelopes that arrive together under a name one is kept,
            // and every other caller is judged against it.
            unit.execute(
                "INSERT INTO permguard_audit_checkpoints (class, digest, name, envelope, plane_id)
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (plane_id, class, digest, name) DO NOTHING",
                &[
                    &self.class,
                    &self.digest,
                    &name,
                    &envelope,
                    &self.plane_id.as_slice(),
                ],
            )?;
            let held: Vec<u8> = unit
                .query_one(
                    "SELECT envelope FROM permguard_audit_checkpoints
                     WHERE plane_id = $4 AND class = $1 AND digest = $2 AND name = $3",
                    &[&self.class, &self.digest, &name, &self.plane_id.as_slice()],
                )?
                .get(0);
            if held == envelope {
                Ok(())
            } else {
                Err(corrupt(&format!(
                    "{} already holds another envelope; it is left as it was",
                    self.place(name)
                )))
            }
        })
    }

    fn anchor(&self) -> StorageResult<Option<Vec<u8>>> {
        self.unit("reading the anchor", |unit| {
            Ok(unit
                .query_opt(
                    "SELECT anchor FROM permguard_audit_trails
                     WHERE plane_id = $3 AND class = $1 AND digest = $2",
                    &[&self.class, &self.digest, &self.plane_id.as_slice()],
                )?
                .and_then(|row| row.get(0)))
        })
    }

    fn replace_anchor(&self, anchor: &[u8]) -> StorageResult<()> {
        self.unit("replacing the anchor", |unit| {
            unit.execute(
                "UPDATE permguard_audit_trails SET anchor = $3
                 WHERE plane_id = $4 AND class = $1 AND digest = $2",
                &[
                    &self.class,
                    &self.digest,
                    &anchor,
                    &self.plane_id.as_slice(),
                ],
            )?;
            Ok(())
        })
    }
}
