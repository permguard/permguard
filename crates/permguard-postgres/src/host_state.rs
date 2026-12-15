// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's shared state (`req1-iam-community.md` Configuration and runtime state, Platform
//! Plane, One semantics on both backends): what a Host on a volume keeps under `host/`, kept here
//! for every instance of a shared Host, each written under the Host's lease.
//!
//! | On a volume           | Here                                                              |
//! | --------------------- | ----------------------------------------------------------------- |
//! | `host/spaces.cbor`    | [`SharedSpaces`]: `permguard_spaces`, a row a space                |
//! | `host/platform.cbor`  | [`SharedPlatform`]: `permguard_platform`, the document, one row   |
//! | `host/RESTORE`        | [`SharedRestore`]: `permguard_restore`, the marker, one row       |
//! | `host/registered`     | [`crate::registrations::SharedRegistered`]: `permguard_registered`, one row |
//! | the volume's `LOCK`   | the lease [`HOST_LEASE`], checked in the transaction of each write |
//!
//! A write made under the lease checks it in its own transaction, so an instance that lost the
//! lease, and does not know yet, writes nothing (`lease::held`).

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use permguard_core::identifier::Identifier;
use permguard_core::platform::PlatformRecord;
use permguard_host::restore::{Marker, RestoreStore};
use permguard_host::spaces::{Lease as Held, PlaneId, Space, SpaceStore, Spaces};

use crate::database::{ATTEMPTS, Database, DbError, Failure, pause};
use crate::lease::{self, Lease};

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
    work: impl Fn(&crate::Unit) -> Result<(), crate::SqlError>,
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
                let identifier = Identifier::parse(&text)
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
        Spaces::from_spaces(spaces)
    }
}

impl SpaceStore for SharedSpaces {
    fn load(&self) -> Result<Option<Spaces>, String> {
        let spaces = Self::read(&self.database)?;
        Ok((!spaces.is_empty()).then_some(spaces))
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
            Ok(())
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
    work: impl Fn(&crate::Unit) -> Result<(), crate::SqlError>,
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

/// The restore marker of a shared Host: `permguard_restore`, the marker a restore of the shared
/// backend leaves, as a volume's `host/RESTORE` (`req1-iam-community.md` Restore and clone). Every
/// instance reads it at start; a restore writes it under the Host's lease, which it takes for the
/// write and releases.
pub struct SharedRestore {
    database: Database,
    holder: String,
}

impl SharedRestore {
    /// The marker of `database`, written by `holder`.
    pub fn new(database: Database, holder: impl Into<String>) -> Self {
        Self {
            database,
            holder: holder.into(),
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
        under_lease(&self.database, &self.holder, |unit| {
            unit.execute(
                "INSERT INTO permguard_restore (marker) VALUES ($1)
                 ON CONFLICT (only_one) DO UPDATE SET marker = EXCLUDED.marker",
                &[&body],
            )
            .map(|_| ())
        })
    }
}

/// Writes what a volume's Host keeps under `host/` into the shared state of `database`, which
/// holds none: the space registry `spaces`, the platform record when the Host held one, and the
/// last `security_seq` each space took. What the import of a volume does, offline, with no
/// instance running and so under no lease.
pub fn import(
    database: &Database,
    spaces: &Spaces,
    platform: Option<&PlatformRecord>,
    counters: &[(PlaneId, permguard_core::security::SecuritySeq)],
) -> Result<(), String> {
    let document = platform
        .map(permguard_host::platform::document::encode)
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
            Ok(())
        })
        .map_err(said)
}
