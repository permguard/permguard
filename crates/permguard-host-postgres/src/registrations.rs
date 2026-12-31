// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration on PostgreSQL (`req1-iam-community.md` Key registration, Instances, One
//! semantics on both backends): what a volume keeps of registrations, on both sides, kept here for
//! every instance of a shared Host and of a coordinator.
//!
//! | Side            | On a volume                                | Here                                                         |
//! | --------------- | ------------------------------------------ | ------------------------------------------------------------ |
//! | the coordinator | `spaces/<plane_id>/members/registrations`  | [`PostgresRegistrations`]: `permguard_registrations`, a row a coordinating space |
//! | the Host        | `host/registered`                          | [`SharedRegistered`]: `permguard_registered`, one row of the Host's shared state |
//!
//! A registry is written in one `SERIALIZABLE` transaction that refuses it when another instance
//! moved its revision since it was read, so any instance of a coordinator answers and none writes
//! over another's change. Inside an operation of the mutation engine it is the operation's
//! transaction: the registry commits with the record of its change and the space's `security_seq`,
//! or not at all. The Host's own state is written under the Host's lease, as the space registry and
//! the platform record are (`host_state`).

use permguard_host::membership::registration::host::{Registered, RegisteredStore};
use permguard_host::membership::registration::registrar::{RegistrationStore, Registry};
use permguard_host::membership::registration::store::MAX_BYTES;
use permguard_host_core::ids::PlaneId;

use crate::host_state::{said, under_lease};
use permguard_postgres::database::{Database, Failure};

/// The body a row keeps, the state as JSON, refused past the bound a volume's view has.
fn bounded(body: Result<String, serde_json::Error>, what: &str) -> Result<String, String> {
    let body = body.map_err(|error| error.to_string())?;
    if body.len() > MAX_BYTES {
        return Err(format!("{what} are out of their bound"));
    }
    Ok(body)
}

/// The registry of the coordinating space `plane_id`: `permguard_registrations`.
pub struct PostgresRegistrations {
    database: Database,
    plane_id: PlaneId,
}

impl PostgresRegistrations {
    /// The registry of `plane_id` in `database`, whose schema is this build's.
    pub fn new(database: Database, plane_id: PlaneId) -> Self {
        Self { database, plane_id }
    }
}

impl RegistrationStore for PostgresRegistrations {
    fn load(&self) -> Result<Registry, String> {
        let plane = self.plane_id.as_bytes().as_slice();
        let held: Option<String> = self
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt(
                        "SELECT registry FROM permguard_registrations WHERE plane_id = $1",
                        &[&plane],
                    )?
                    .map(|row| row.get(0)))
            })
            .map_err(said)?;
        held.map_or_else(
            || Ok(Registry::default()),
            |held| {
                serde_json::from_str(&held)
                    .map_err(|error| format!("the registrations held: {error}"))
            },
        )
    }

    fn store(&self, expected: u64, registry: &Registry) -> Result<(), String> {
        let body = bounded(serde_json::to_string(registry), "the registrations")?;
        let revision = i64::try_from(registry.revision)
            .map_err(|_| "the registrations' revision is past what the store keeps".to_owned())?;
        let plane = self.plane_id.as_bytes().as_slice();
        self.database
            .transaction(|unit| {
                let held = unit
                    .query_opt(
                        "SELECT revision FROM permguard_registrations WHERE plane_id = $1",
                        &[&plane],
                    )?
                    .map_or(0, |row| row.get::<_, i64>(0));
                if u64::try_from(held).ok() != Some(expected) {
                    return Err(Failure::Refused(format!(
                        "the registrations moved to revision {held} since they were read at \
                         {expected}"
                    )));
                }
                unit.execute(
                    "INSERT INTO permguard_registrations (plane_id, revision, registry)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (plane_id) DO UPDATE
                         SET revision = EXCLUDED.revision, registry = EXCLUDED.registry",
                    &[&plane, &revision, &body],
                )?;
                Ok(())
            })
            .map_err(said)?
    }
}

/// What a shared Host keeps of its enrollments and registrations: `permguard_registered`, one row
/// every instance reads, written under the Host's lease, which a write takes for itself, waiting a
/// bounded time for a holder of the moment, and releases.
pub struct SharedRegistered {
    database: Database,
    holder: String,
}

impl SharedRegistered {
    /// The Host's state in `database`, written by the instance `holder`.
    pub fn new(database: Database, holder: impl Into<String>) -> Self {
        Self {
            database,
            holder: holder.into(),
        }
    }
}

impl RegisteredStore for SharedRegistered {
    fn load(&self) -> Result<Registered, String> {
        let held: Option<String> = self
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt("SELECT registered FROM permguard_registered", &[])?
                    .map(|row| row.get(0)))
            })
            .map_err(said)?;
        held.map_or_else(
            || Ok(Registered::default()),
            |held| {
                serde_json::from_str(&held)
                    .map_err(|error| format!("the Host's registrations: {error}"))
            },
        )
    }

    fn store(&self, registered: &Registered) -> Result<(), String> {
        let body = bounded(
            serde_json::to_string(registered),
            "the Host's registrations",
        )?;
        under_lease(&self.database, &self.holder, |unit| {
            unit.execute(
                "INSERT INTO permguard_registered (registered) VALUES ($1)
                 ON CONFLICT (only_one) DO UPDATE SET registered = EXCLUDED.registered",
                &[&body],
            )
            .map(|_| ())
        })
    }
}

/// Imports what a volume kept of registrations into `database`, which holds none: each
/// coordinating space's registry under its plane id, at the revision the volume reached, and the
/// Host's own state when it keeps one. Answers how many it carried. An import is the one writer of
/// a database that holds nothing, so it takes no lease; a row already there refuses it.
pub fn import(
    database: &Database,
    registries: &[(PlaneId, Registry)],
    registered: Option<&Registered>,
) -> Result<usize, String> {
    let mut rows = Vec::with_capacity(registries.len());
    for (plane_id, registry) in registries {
        let revision = i64::try_from(registry.revision)
            .map_err(|_| "the registrations' revision is past what the store keeps".to_owned())?;
        rows.push((
            plane_id.as_bytes().to_vec(),
            revision,
            bounded(serde_json::to_string(registry), "the registrations")?,
        ));
    }
    let registered = registered
        .map(|registered| {
            bounded(
                serde_json::to_string(registered),
                "the Host's registrations",
            )
        })
        .transpose()?;
    database
        .transaction(|unit| -> Result<usize, Failure<String>> {
            for (plane, revision, body) in &rows {
                unit.execute(
                    "INSERT INTO permguard_registrations (plane_id, revision, registry)
                     VALUES ($1, $2, $3)",
                    &[&plane.as_slice(), revision, body],
                )?;
            }
            if let Some(body) = &registered {
                unit.execute(
                    "INSERT INTO permguard_registered (registered) VALUES ($1)",
                    &[body],
                )?;
            }
            Ok(rows.len() + usize::from(registered.is_some()))
        })
        .map_err(said)?
}
