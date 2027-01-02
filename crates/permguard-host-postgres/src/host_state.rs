// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's shared state (`req1-iam-community.md` Configuration and runtime state, Platform
//! Plane, One semantics on both backends): what a Host on a volume keeps under `host/`, kept here
//! for every instance of a shared Host, each written under the Host's lease.
//!
//! | On a volume           | Here                                                              |
//! | --------------------- | ----------------------------------------------------------------- |
//! | `host/spaces.cbor`    | [`SharedSpaces`]: `permguard_spaces`, a row a space, and `permguard_floors`, the highest number each name may have been published at before |
//! | `host/platform.cbor`  | [`SharedPlatform`]: `permguard_platform`, the document, one row   |
//! | `host/RESTORE`        | [`SharedRestore`]: `permguard_restore`, the marker, one row       |
//! | `host/RESTORE-SPENT`  | [`SharedRestore`]: `permguard_restore_spent`, a `clone` run's spent receipt, one row |
//! | `host/shipped.cbor`   | [`SharedShipped`]: `permguard_shipped`, what the Audit Plane acknowledged, one row |
//! | `host/registered`     | [`crate::registrations::SharedRegistered`]: `permguard_registered`, one row |
//! | the volume's `LOCK`   | the lease [`HOST_LEASE`], checked in the transaction of each write |
//!
//! A write made under the lease checks it in its own transaction, so an instance that lost the
//! lease, and does not know yet, writes nothing (`lease::held`).
//!
//! An offline restore of the shared backend (`req1-iam-community.md` Restore and clone) holds the
//! same lease as its fence, as a volume's restore holds `LOCK` and proves its claim: taken at the
//! plan by a holder of the restore's own ([`take_fence`]), its generation bound in the plan and
//! held to the end of the run, every write of the run checked against it.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use std::collections::BTreeMap;

use permguard_core::identifier::{PermguardId, Tenant};
use permguard_core::platform::PlatformRecord;
use permguard_core::security::SecuritySeq;
use permguard_host::restore::{Marker, RestoreStore, Spent};
use permguard_host::spaces::{Floors, Lease as Held, Space, SpaceStore, Spaces};
use permguard_host_core::ids::PlaneId;

use permguard_postgres::database::{ATTEMPTS, Database, DbError, Failure, pause};
use permguard_postgres::lease::{self, Lease};

/// The lease of the Host's shared state: the instance holding it writes the space registry and the
/// platform record, the work a shared Host does once.
pub const HOST_LEASE: &str = "host";
/// How long a holding lasts unless released: the time a crashed holder keeps others waiting.
const TTL: Duration = Duration::from_secs(30);

/// The lease written under could not be taken or was lost before the write committed.
const NOT_HELD: &str = "another instance holds the Host's lease";

pub(crate) fn said(error: DbError) -> String {
    error.to_string()
}

/// Runs `work` in one transaction that holds the Host's lease `held` from its first statement to
/// its commit: a holder that lost it meanwhile writes nothing.
fn under(
    database: &Database,
    held: &Lease,
    work: impl Fn(&permguard_postgres::Unit) -> Result<(), permguard_postgres::SqlError>,
) -> Result<(), String> {
    database
        .transaction(|unit| {
            lease::held(unit, held, NOT_HELD)?;
            work(unit).map_err(Failure::from)
        })
        .map_err(said)?
        .map_err(str::to_owned)
}

/// The space registry of a shared Host: `permguard_spaces`, written at start by the instance that
/// holds the Host's lease, which [`SpaceStore::lease`] asks for once and the store keeps until it
/// is dropped, so the registry an instance read is the one it adds to.
pub struct SharedSpaces {
    database: Database,
    holder: String,
    held: Mutex<Option<Lease>>,
}

impl SharedSpaces {
    /// The registry of `database`, asked for by the instance `holder`.
    pub fn new(database: Database, holder: impl Into<String>) -> Self {
        Self {
            database,
            holder: holder.into(),
            held: Mutex::new(None),
        }
    }

    /// The registry as it is: what an offline command reads, with every instance stopped.
    pub fn read(database: &Database) -> Result<Spaces, String> {
        let rows = database
            .write(|unit| {
                unit.query(
                    "SELECT plane_id, kind, identifier FROM permguard_spaces ORDER BY plane_id",
                    &[],
                )
            })
            .map_err(said)?;
        let spaces = rows
            .iter()
            .map(|row| {
                let plane_id: Vec<u8> = row.get(0);
                let kind: String = row.get(1);
                let text: String = row.get(2);
                let plane_id = <[u8; 16]>::try_from(plane_id)
                    .map(PlaneId::from_bytes)
                    .map_err(|_| {
                        format!("the space `{text}` holds a plane id of another length")
                    })?;
                let identifier = PermguardId::parse(&text)
                    .map_err(|error| format!("the space {plane_id} names `{text}`: {error}"))?;
                if identifier.kind().as_str() != kind {
                    return Err(format!(
                        "the space {plane_id} is recorded as `{kind}` and names `{identifier}`"
                    ));
                }
                Space::new(plane_id, identifier)
                    .ok_or_else(|| format!("the space {plane_id} names `{text}`, no Plane"))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Spaces::from_spaces(spaces)?.above(&floors(database)?))
    }
}

impl SharedSpaces {
    /// Deletes every row of the space `plane_id`, the keys and the records of its rings and its
    /// registry row with them, in one transaction under the Host's lease this store holds (`req1-iam-community.md` Configuration
    /// and runtime state: `permguard host spaces remove`): what removing a space deletes of the
    /// database. The bucket's objects of the space, which no row names any longer, are the
    /// caller's to remove.
    pub fn retire(&self, plane_id: PlaneId) -> Result<(), String> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let held = held.as_ref().ok_or(NOT_HELD)?;
        retire_space(&self.database, held, plane_id, &Floors::default()).map(drop)
    }
}

impl SpaceStore for SharedSpaces {
    fn load(&self) -> Result<Option<Spaces>, String> {
        let spaces = Self::read(&self.database)?;
        Ok((spaces != Spaces::default()).then_some(spaces))
    }

    fn store(&self, spaces: &Spaces) -> Result<(), String> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let held = held.as_ref().ok_or(NOT_HELD)?;
        under(&self.database, held, |unit| {
            // The registry only grows: a space keeps its plane id and identifier for life, so a
            // row held is never changed, and a space of `spaces` the table lacks is added.
            for space in spaces.iter() {
                unit.execute(
                    "INSERT INTO permguard_spaces (plane_id, kind, identifier) VALUES ($1, $2, $3)
                     ON CONFLICT (plane_id) DO NOTHING",
                    &[
                        &space.plane_id().as_bytes().as_slice(),
                        &space.kind().as_str(),
                        &space.identifier().to_string(),
                    ],
                )?;
            }
            raise(unit, spaces.floors())
        })
    }

    fn lease(&self) -> Held {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.is_none() {
            *held = lease::acquire(&self.database, HOST_LEASE, &self.holder, TTL)
                .ok()
                .flatten();
        }
        if held.is_some() {
            Held::Held
        } else {
            Held::NotHeld
        }
    }
}

impl Drop for SharedSpaces {
    fn drop(&mut self) {
        let held = self.held.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = held.take() {
            // Released at once, so the next instance to start adds its spaces without waiting
            // for the holding to expire; one not released expires with it.
            let _ = lease::release(&self.database, &held);
        }
    }
}

/// The platform record of a shared Host: `permguard_platform`, the document as the Platform Plane
/// served it, in its canonical form, read again and checked whole at every start. Every instance
/// reads it; a write takes the Host's lease for itself, waiting a bounded time for a holder of the
/// moment, and releases it.
pub struct SharedPlatform {
    database: Database,
    holder: String,
}

impl SharedPlatform {
    /// The record of `database`, written by the instance `holder`.
    pub fn new(database: Database, holder: impl Into<String>) -> Self {
        Self {
            database,
            holder: holder.into(),
        }
    }
}

/// The Host's lease of `database`, taken by `holder` for one write: `None` when another instance
/// still holds it after the attempts a unit of work is given.
fn take(database: &Database, holder: &str) -> Result<Option<Lease>, String> {
    for attempt in 1..=ATTEMPTS {
        if let Some(held) = lease::acquire(database, HOST_LEASE, holder, TTL).map_err(said)? {
            return Ok(Some(held));
        }
        std::thread::sleep(pause(attempt));
    }
    Ok(None)
}

/// Runs `work` under the Host's lease of `database`, taken by `holder` for it and released after.
pub(crate) fn under_lease(
    database: &Database,
    holder: &str,
    work: impl Fn(&permguard_postgres::Unit) -> Result<(), permguard_postgres::SqlError>,
) -> Result<(), String> {
    let held = take(database, holder)?.ok_or(NOT_HELD)?;
    let written = under(database, &held, work);
    let _ = lease::release(database, &held);
    written
}

impl permguard_host::platform::PlatformStore for SharedPlatform {
    fn load(&self) -> Result<Option<PlatformRecord>, String> {
        let document: Option<Vec<u8>> = self
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt("SELECT document FROM permguard_platform", &[])?
                    .map(|row| row.get(0)))
            })
            .map_err(said)?;
        document
            .map(|document| {
                permguard_host::platform::document::decode(&document)
                    .map_err(|error| format!("the platform record: {error}"))
            })
            .transpose()
    }

    fn store(&self, record: &PlatformRecord) -> Result<(), String> {
        let document = permguard_host::platform::document::encode(record)?;
        under_lease(&self.database, &self.holder, |unit| {
            unit.execute(
                "INSERT INTO permguard_platform (document) VALUES ($1)
                 ON CONFLICT (only_one) DO UPDATE SET document = EXCLUDED.document",
                &[&document],
            )
            .map(|_| ())
        })
    }
}

/// What the Audit Plane acknowledged of a shared Host's trails: `permguard_shipped`, one row every
/// instance reads, as a Host on a volume keeps `host/shipped.cbor` (`req1-iam-community.md` Audit
/// Plane, Kept first: "the Host keeps the acknowledgement"). Written under the Host's lease, which
/// a write takes for itself and releases, as the Host's registrations are: an instance that lost
/// it writes nothing.
pub struct SharedShipped {
    database: Database,
    holder: String,
}

impl SharedShipped {
    /// The acknowledgements of `database`, written by `holder`.
    pub fn new(database: Database, holder: impl Into<String>) -> Self {
        Self {
            database,
            holder: holder.into(),
        }
    }
}

impl permguard_host::audit::ship::ShippedStore for SharedShipped {
    fn load(&self) -> Result<permguard_host::audit::ship::Shipped, String> {
        let held: Option<Vec<u8>> = self
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt("SELECT shipped FROM permguard_shipped", &[])?
                    .map(|row| row.get(0)))
            })
            .map_err(said)?;
        held.map_or_else(
            || Ok(permguard_host::audit::ship::Shipped::default()),
            |held| {
                permguard_host::audit::ship::Shipped::decode(&held)
                    .map_err(|error| format!("the Host's audit.ship acknowledgements: {error}"))
            },
        )
    }

    fn store(&self, shipped: &permguard_host::audit::ship::Shipped) -> Result<(), String> {
        let body = shipped.encode().map_err(|error| error.to_string())?;
        under_lease(&self.database, &self.holder, |unit| {
            unit.execute(
                "INSERT INTO permguard_shipped (shipped) VALUES ($1)
                 ON CONFLICT (only_one) DO UPDATE SET shipped = EXCLUDED.shipped",
                &[&body],
            )
            .map(|_| ())
        })
    }
}

/// The restore marker of a shared Host: `permguard_restore`, the marker a restore of the shared
/// backend leaves, as a volume's `host/RESTORE` (`req1-iam-community.md` Restore and clone). Every
/// instance reads it at start; a restore writes it under the Host's lease: the restore's own
/// holding, its fence, or one taken for the write and released.
pub struct SharedRestore {
    database: Database,
    writer: Writer,
}

/// How a marker is written under the Host's lease.
enum Writer {
    /// By the instance named, which takes the lease for the write.
    Takes(String),
    /// Under the holding a restore already has, kept after the write.
    Holds(Lease),
}

impl SharedRestore {
    /// The marker of `database`, written by `holder`.
    pub fn new(database: Database, holder: impl Into<String>) -> Self {
        Self {
            database,
            writer: Writer::Takes(holder.into()),
        }
    }

    /// The marker of `database`, written under `held`, the Host's lease a restore holds as its
    /// fence: a restore that lost it writes no marker.
    pub fn under(database: Database, held: Lease) -> Self {
        Self {
            database,
            writer: Writer::Holds(held),
        }
    }
}

impl RestoreStore for SharedRestore {
    fn load(&self) -> Result<Option<Marker>, String> {
        let marker: Option<Vec<u8>> = self
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt("SELECT marker FROM permguard_restore", &[])?
                    .map(|row| row.get(0)))
            })
            .map_err(said)?;
        marker
            .map(|marker| {
                Marker::decode(&marker).map_err(|error| format!("the restore marker: {error}"))
            })
            .transpose()
    }

    fn store(&self, marker: &Marker) -> Result<(), String> {
        let body = marker.encode()?;
        self.write(
            "INSERT INTO permguard_restore (marker) VALUES ($1)
             ON CONFLICT (only_one) DO UPDATE SET marker = EXCLUDED.marker",
            &body,
        )
    }

    fn spent(&self) -> Result<Option<Spent>, String> {
        let spent: Option<Vec<u8>> = self
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt("SELECT spent FROM permguard_restore_spent", &[])?
                    .map(|row| row.get(0)))
            })
            .map_err(said)?;
        spent
            .map(|spent| {
                Spent::decode(&spent).map_err(|error| format!("the spent restore receipt: {error}"))
            })
            .transpose()
    }

    fn keep_spent(&self, spent: &Spent) -> Result<(), String> {
        let body = spent.encode()?;
        self.write(
            "INSERT INTO permguard_restore_spent (spent) VALUES ($1)
             ON CONFLICT (only_one) DO UPDATE SET spent = EXCLUDED.spent",
            &body,
        )
    }
}

impl SharedRestore {
    /// Runs the one-row upsert `statement` of `body` under the Host's lease, as its writer holds
    /// it.
    fn write(&self, statement: &str, body: &[u8]) -> Result<(), String> {
        let write = |unit: &permguard_postgres::Unit| unit.execute(statement, &[&body]).map(|_| ());
        match &self.writer {
            Writer::Takes(holder) => under_lease(&self.database, holder, write),
            Writer::Holds(held) => under(&self.database, held, write),
        }
    }
}

/// Takes the Host's lease for an offline restore, as `holder`, for `ttl`: a new holding at the
/// next generation, or the one `holder` already has, extended. `None` while another holds it: an
/// instance of the Host is working under it, or a restore planned under another holder has not
/// expired.
pub fn take_fence(
    database: &Database,
    holder: &str,
    ttl: Duration,
) -> Result<Option<Lease>, String> {
    lease::acquire(database, HOST_LEASE, holder, ttl).map_err(said)
}

/// Ends the restore's holding `held` now, so the next start takes the Host's lease at once.
pub fn release_fence(database: &Database, held: &Lease) -> Result<(), String> {
    lease::release(database, held).map_err(said)
}

/// The last number each space took of its `security_seq`, as `permguard_security_seq` holds it:
/// what a `dr` restore leaves its Authority and Control Planes awaiting reconcile after.
pub fn security_seqs(database: &Database) -> Result<BTreeMap<PlaneId, SecuritySeq>, String> {
    let rows = database
        .write(|unit| {
            unit.query(
                "SELECT plane_id, epoch, number FROM permguard_security_seq",
                &[],
            )
        })
        .map_err(said)?;
    let mut taken = BTreeMap::new();
    for row in rows {
        let plane_id: Vec<u8> = row.get(0);
        let (epoch, number): (i64, i64) = (row.get(1), row.get(2));
        let plane_id = <[u8; 16]>::try_from(plane_id)
            .map(PlaneId::from_bytes)
            .map_err(|_| "a `security_seq` row holds a plane id of another length".to_owned())?;
        let seq = u64::try_from(epoch)
            .ok()
            .zip(u64::try_from(number).ok())
            .and_then(|(epoch, number)| SecuritySeq::new(epoch, number));
        if let Some(seq) = seq {
            taken.insert(plane_id, seq);
        }
    }
    Ok(taken)
}

/// The tables of the database's schema keyed by a space, those with a `plane_id` column of bytes,
/// each with whether it keeps a tenant's data, a `tenant` column beside it.
fn keyed_by_space(
    unit: &permguard_postgres::Unit,
) -> Result<Vec<(String, bool)>, permguard_postgres::SqlError> {
    Ok(unit
        .query(
            "SELECT c.table_name,
                    EXISTS (SELECT 1 FROM information_schema.columns t
                            WHERE t.table_schema = c.table_schema
                              AND t.table_name = c.table_name AND t.column_name = 'tenant')
             FROM information_schema.columns c
             JOIN information_schema.tables k
               ON k.table_schema = c.table_schema AND k.table_name = c.table_name
             WHERE c.table_schema = current_schema() AND c.column_name = 'plane_id'
               AND c.data_type = 'bytea' AND k.table_type = 'BASE TABLE'
             ORDER BY c.table_name",
            &[],
        )?
        .iter()
        .map(|row| (row.get::<_, String>(0), row.get::<_, bool>(1)))
        .collect())
}

/// A table's name as a statement names it.
fn quoted(table: &str) -> String {
    format!("\"{}\"", table.replace('"', "\"\""))
}

/// What the scan of a restore finds in the layout of the shared state (`req1-iam-community.md`
/// Restore and clone: the scan covers every space and its tenants), as a volume's layout scan
/// finds it in `spaces/`: a registry that does not read, a space the registry names under the
/// Host's own plane id, and a row of a tenant's data keyed by a text that names no tenant, which
/// would make a read for one tenant open another's or none. Reads only.
pub fn layout_findings(database: &Database) -> Result<Vec<String>, String> {
    let mut findings = Vec::new();
    match SharedSpaces::read(database) {
        Err(error) => findings.push(format!("the space registry does not read: {error}")),
        Ok(spaces) => {
            if spaces.get(PlaneId::HOST).is_some() {
                findings.push(format!(
                    "the space registry names a space under the Host's own plane id {}",
                    PlaneId::HOST
                ));
            }
        }
    }
    let tenants = database
        .write(|unit| {
            let mut held = Vec::new();
            for (table, _) in keyed_by_space(unit)?
                .into_iter()
                .filter(|(_, by_tenant)| *by_tenant)
            {
                for row in unit.query(
                    &format!("SELECT DISTINCT tenant::text FROM {}", quoted(&table)),
                    &[],
                )? {
                    held.push((table.clone(), row.get::<_, String>(0)));
                }
            }
            Ok(held)
        })
        .map_err(said)?;
    for (table, tenant) in tenants {
        if Tenant::parse(&tenant).is_none_or(|parsed| parsed.to_string() != tenant) {
            findings.push(format!(
                "{table}: a row keyed by the tenant `{tenant}`, which names no tenant"
            ));
        }
    }
    Ok(findings)
}

/// What a `clone` restore does to the snapshot's spaces in the shared state (`req1-iam-community.md`
/// Restore and clone: `clone` starts no copied space), as a volume's removes every directory of
/// `spaces/`: in one transaction under the restore's holding `held`, every row of every table keyed
/// by a space but the Host's own, whoever keeps it, the registry's with them, and every key and
/// record of their rings. The rows that reference others go first. The bucket's objects of those spaces, which no row names any longer,
/// are the caller's to remove. What the spaces removed before had published goes too: it was the
/// other Host's.
pub fn retire_spaces(database: &Database, held: &Lease) -> Result<(), String> {
    under(database, held, |unit| {
        delete_keyed(unit, "plane_id <> $1", PlaneId::HOST)?;
        delete_rings(unit, |space| space != PlaneId::HOST)?;
        unit.execute("DELETE FROM permguard_floors", &[]).map(drop)
    })
}

/// Deletes every row of the space `plane_id`, the keys and the records of its rings and its registry
/// row with them, in one transaction under `held`: what removing a space deletes of the database, and
/// what `restore reconcile` does again when it replays a removal. The registry holds what the space
/// had `published` from then on. Answers whether it held the space.
pub fn retire_space(
    database: &Database,
    held: &Lease,
    plane_id: PlaneId,
    published: &Floors,
) -> Result<bool, String> {
    let found = std::cell::Cell::new(false);
    under(database, held, |unit| {
        found.set(
            unit.query_opt(
                "SELECT 1 FROM permguard_spaces WHERE plane_id = $1",
                &[&plane_id.as_bytes().as_slice()],
            )?
            .is_some(),
        );
        delete_keyed(unit, "plane_id = $1", plane_id)?;
        delete_rings(unit, |space| space == plane_id)?;
        raise(unit, published)
    })?;
    Ok(found.get())
}

/// Keeps `floors` in the registry, the greater number of each name, under `held`: what the Host
/// publishes from then on is above each.
pub fn publish_above(database: &Database, held: &Lease, floors: &Floors) -> Result<(), String> {
    under(database, held, |unit| raise(unit, floors))
}

/// The highest number each name may have been published at before what publishes it now.
fn floors(database: &Database) -> Result<Floors, String> {
    let rows = database
        .write(|unit| unit.query("SELECT name, highest FROM permguard_floors", &[]))
        .map_err(said)?;
    let mut floors = Floors::default();
    for row in &rows {
        floors.read(
            row.get(0),
            u64::try_from(row.get::<_, i64>(1)).unwrap_or_default(),
        )?;
    }
    Ok(floors)
}

/// Keeps `floors`, the greater number of each name.
fn raise(
    unit: &permguard_postgres::Unit,
    floors: &Floors,
) -> Result<(), permguard_postgres::SqlError> {
    for (name, highest) in floors.iter() {
        unit.execute(
            "INSERT INTO permguard_floors (name, highest) VALUES ($1, $2)
             ON CONFLICT (name) DO UPDATE
             SET highest = GREATEST(permguard_floors.highest, EXCLUDED.highest)",
            &[&name, &i64::try_from(highest).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// Whether the Host recorded that it removed the space `plane_id`: the operation that did, committed
/// with the space's rows, before the objects it kept in the bucket go.
pub fn removal_recorded(database: &Database, plane_id: PlaneId) -> Result<bool, String> {
    database
        .write(|unit| {
            unit.query_opt(
                "SELECT 1 FROM permguard_mutations
                 WHERE domain = $1 AND operation = $2 AND target = $3 AND state = 'applied'
                 LIMIT 1",
                &[
                    &permguard_host::spaces::DOMAIN,
                    &permguard_host::spaces::REMOVE,
                    &plane_id.to_string(),
                ],
            )
        })
        .map(|recorded| recorded.is_some())
        .map_err(said)
}

/// The tables keyed by the name of a ring, and the column that holds it: a space's ring is named by
/// its plane id and its kind, `<plane_id>.<kind>`. The evidence of a retired Host's rings,
/// `permguard_ring_evidence`, is not among them: it is kept for good.
const BY_RING: [(&str, &str); 5] = [
    ("permguard_key_slots", "scope"),
    ("permguard_ring_entries", "ring"),
    ("permguard_ring_records", "ring"),
    ("permguard_ring_kept_bindings", "ring"),
    ("permguard_ring_public_keys", "ring"),
];

/// Deletes the keys and the records of every ring of the spaces `removed` names.
fn delete_rings(
    unit: &permguard_postgres::Unit,
    removed: impl Fn(PlaneId) -> bool,
) -> Result<(), permguard_postgres::SqlError> {
    for (table, column) in BY_RING {
        for row in unit.query(&format!("SELECT DISTINCT {column} FROM {table}"), &[])? {
            let ring: String = row.get(0);
            if permguard_host_core::rings::space_of(&ring).is_some_and(&removed) {
                unit.execute(
                    &format!("DELETE FROM {table} WHERE {column} = $1"),
                    &[&ring],
                )?;
            }
        }
    }
    Ok(())
}

/// Deletes the rows of every table keyed by a space whose `plane_id` meets `filter`, `$1` being
/// `plane_id`: the rows that reference others first.
fn delete_keyed(
    unit: &permguard_postgres::Unit,
    filter: &str,
    plane_id: PlaneId,
) -> Result<(), permguard_postgres::SqlError> {
    let mut tables: Vec<String> = keyed_by_space(unit)?
        .into_iter()
        .map(|(table, _)| table)
        .collect();
    // Which keyed table references which: a referencing table's rows go before the ones they
    // reference.
    let references: Vec<(String, String)> = unit
        .query(
            "SELECT child.relname::text, parent.relname::text FROM pg_constraint k
             JOIN pg_class child ON child.oid = k.conrelid
             JOIN pg_class parent ON parent.oid = k.confrelid
             JOIN pg_namespace n ON n.oid = child.relnamespace
             WHERE k.contype = 'f' AND n.nspname = current_schema()
               AND child.oid <> parent.oid",
            &[],
        )?
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let plane_id = plane_id.as_bytes().as_slice();
    while !tables.is_empty() {
        let referenced = |table: &String| {
            references
                .iter()
                .any(|(child, parent)| parent == table && tables.contains(child))
        };
        let (now, later): (Vec<String>, Vec<String>) =
            tables.iter().cloned().partition(|table| !referenced(table));
        if now.is_empty() {
            // References in a cycle: each table's rows go in the order of their names, the
            // database refusing any that another still references.
            for table in &later {
                unit.execute(
                    &format!("DELETE FROM {} WHERE {filter}", quoted(table)),
                    &[&plane_id],
                )?;
            }
            break;
        }
        for table in &now {
            unit.execute(
                &format!("DELETE FROM {} WHERE {filter}", quoted(table)),
                &[&plane_id],
            )?;
        }
        tables = later;
    }
    Ok(())
}

/// Writes what a volume's Host keeps under `host/` into the shared state of `database`, which
/// holds none: the space registry `spaces`, the platform record when the Host held one, the
/// last `security_seq` each space took, and what the Audit Plane acknowledged of its trails when
/// it acknowledged anything. What the import of a volume does, offline, with no instance running
/// and so under no lease.
pub fn import(
    database: &Database,
    spaces: &Spaces,
    platform: Option<&PlatformRecord>,
    counters: &[(PlaneId, permguard_core::security::SecuritySeq)],
    shipped: Option<&permguard_host::audit::ship::Shipped>,
) -> Result<(), String> {
    let document = platform
        .map(permguard_host::platform::document::encode)
        .transpose()?;
    let shipped = shipped
        .map(|shipped| shipped.encode().map_err(|error| error.to_string()))
        .transpose()?;
    database
        .write(|unit| {
            for space in spaces.iter() {
                unit.execute(
                    "INSERT INTO permguard_spaces (plane_id, kind, identifier) VALUES ($1, $2, $3)",
                    &[
                        &space.plane_id().as_bytes().as_slice(),
                        &space.kind().as_str(),
                        &space.identifier().to_string(),
                    ],
                )?;
            }
            raise(unit, spaces.floors())?;
            if let Some(document) = &document {
                unit.execute(
                    "INSERT INTO permguard_platform (document) VALUES ($1)",
                    &[document],
                )?;
            }
            for (space, taken) in counters {
                let (epoch, number) = (
                    i64::try_from(taken.epoch()).unwrap_or(i64::MAX),
                    i64::try_from(taken.number()).unwrap_or(i64::MAX),
                );
                unit.execute(
                    "INSERT INTO permguard_security_seq (plane_id, epoch, number)
                     VALUES ($1, $2, $3)",
                    &[&space.as_bytes().as_slice(), &epoch, &number],
                )?;
            }
            if let Some(shipped) = &shipped {
                unit.execute(
                    "INSERT INTO permguard_shipped (shipped) VALUES ($1)",
                    &[shipped],
                )?;
            }
            Ok(())
        })
        .map_err(said)
}
