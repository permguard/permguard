// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every store of a Host over one connection.

use std::sync::Arc;

use anyhow::{Context, Result};

use permguard_host::backend::Shared;
use permguard_host::standing::SharedEntries;
use permguard_host_postgres::audit::PostgresTrails;
use permguard_postgres::Database;

use crate::days::SettledDays;
use crate::{Connected, Handle, Owner, claim_home, drawn};

/// The scope the Host's clock mark is kept under.
pub(crate) const CLOCK_MARK: &str = "host";

/// Every store of the Host over `connected`, and those each of `owners` adds.
pub fn shared(connected: &Connected, owners: &[Owner]) -> Result<Shared> {
    let database = connected.database.clone();
    let home = claim_home(&database, &connected.bucket)?;
    let mutations = database.clone();
    let outage = permguard_host::backend::Outage::default();
    let held_off = outage.clone();
    // This instance, as the Host's lease names it while it writes the Host's shared state.
    let instance = drawn()?;
    let mut handles = handles(connected, &instance)?;
    let mut host_handles = host_handles(connected, &instance);
    for owner in owners {
        let stores = (owner.stores)(connected, &outage)
            .with_context(|| format!("opening the stores of `{}`", owner.schema.scope))?;
        handles.extend(stores.planes);
        host_handles.extend(stores.host);
    }
    // No owner here keeps what a space holds with another Host: a Plane whose spaces may hold any
    // needs the owner that does, so the spaces of this Host hold none.
    if !host_handles
        .iter()
        .any(|handle| handle.is::<SharedEntries>())
    {
        host_handles.push(Arc::new(SharedEntries(Box::new(|_| Ok(Vec::new())))));
    }
    Ok(Shared {
        backend: permguard_core::volume::Backend::PostgresqlS3.as_str(),
        home,
        clock_mark: Arc::new(permguard_host_postgres::time::PostgresClockMark::new(
            Arc::new(database.clone()),
            CLOCK_MARK,
        )),
        identity: Arc::new(permguard_host_postgres::identity::PostgresIdentity::new(
            database.clone(),
        )),
        identity_slots: Arc::new(permguard_host_postgres::slots::PostgresSlots::new(
            database.clone(),
            permguard_host_core::rings::HOST_IDENTITY,
        )),
        rings: Arc::new(PostgresRings::new(database.clone())),
        witnesses: Arc::new(permguard_host_postgres::witnesses::PostgresWitnesses::new(
            database.clone(),
        )),
        versions: Arc::new(
            permguard_host_postgres::witnesses::PostgresVersionWitnesses::new(database.clone()),
        ),
        held: Arc::new(permguard_host_postgres::held::PostgresHeld::new(
            database.clone(),
        )),
        bootstrap: Arc::new(permguard_host_postgres::bootstrap::PostgresBootstrap::new(
            database.clone(),
        )),
        holds: Arc::new(permguard_host_postgres::holds::PostgresHolds::new(
            database.clone(),
        )),
        plans: Arc::new(permguard_host_postgres::replay::PostgresReplay::new(
            database.clone(),
        )),
        trails: Arc::new(trails(connected)),
        audit_cursor_root: {
            let database = database.clone();
            Box::new(move |sealer| {
                permguard_host_postgres::audit_cursors::AuditCursorRoot::new(
                    database.clone(),
                    sealer,
                )
                .root()
            })
        },
        ready: {
            let (database, bucket) = (database.clone(), connected.bucket.clone());
            Arc::new(move || {
                database
                    .ready()
                    .map_err(|error| format!("PostgreSQL: {error}"))?;
                bucket.ready().map_err(|error| format!("S3: {error}"))
            })
        },
        outage: outage.clone(),
        mutations: Box::new(move |projection| {
            Arc::new(
                permguard_host_postgres::mutations::PostgresMutations::new(
                    mutations.clone(),
                    projection,
                )
                .with_outage(held_off.clone()),
            )
        }),
        spaces: {
            let (database, instance) = (database.clone(), instance.clone());
            Box::new(move || {
                Box::new(permguard_host_postgres::host_state::SharedSpaces::new(
                    database.clone(),
                    instance.clone(),
                ))
            })
        },
        platform: Arc::new(permguard_host_postgres::host_state::SharedPlatform::new(
            database.clone(),
            instance.clone(),
        )),
        restore: Arc::new(permguard_host_postgres::host_state::SharedRestore::new(
            database.clone(),
            instance.clone(),
        )),
        // The Host's backups: the barrier every instance's mutation holds with, and the manifest
        // of the database's rows and the bucket's objects (CL Storage backends).
        backups: {
            let (connected, owners) = (connected.clone(), owners.to_vec());
            Box::new(move |engine| {
                Arc::new(crate::backup::SharedBackups::new(
                    connected.clone(),
                    &owners,
                    home,
                    engine,
                )) as _
            })
        },
        handles,
        host_handles,
    })
}

/// The Host's audit trails, their settled days in the bucket.
pub fn trails(connected: &Connected) -> PostgresTrails {
    PostgresTrails::new(connected.database.clone())
        .with_objects(Arc::new(SettledDays(connected.bucket.clone())))
}

/// What the stores of the Planes, whichever it runs, are made of over `connected`, each found by its
/// type; `instance` names this process in the leases it holds.
fn handles(connected: &Connected, instance: &str) -> Result<Vec<Handle>> {
    let database = connected.database.clone();
    let instance = instance.to_owned();
    Ok(vec![
        // The single jobs of this instance, each run by the holder of its lease (WP-28.2).
        Arc::new(permguard_host::jobs::Jobs(Arc::new(
            permguard_host_postgres::jobs::PostgresJobs::new(database.clone(), drawn()?),
        ))),
        // The registrations: a coordinating space's registry, a row of its plane id, and the
        // Host's own enrollments and registrations, written under the Host's lease.
        Arc::new(permguard_host::registration::store::SharedRegistrations {
            space: {
                let database = database.clone();
                Box::new(move |plane| {
                    Ok(Arc::new(
                        permguard_host_postgres::registrations::PostgresRegistrations::new(
                            database.clone(),
                            plane,
                        ),
                    )
                        as Arc<
                            dyn permguard_host::registration::registrar::RegistrationStore,
                        >)
                })
            },
            host: Arc::new(
                permguard_host_postgres::registrations::SharedRegistered::new(
                    database.clone(),
                    instance,
                ),
            ),
        }),
    ])
}

/// What the Host and its offline commands alone are given over `connected`, each found by its type:
/// the connection itself among them. `instance` names this process in the leases it holds.
fn host_handles(connected: &Connected, instance: &str) -> Vec<Handle> {
    vec![
        Arc::new(connected.clone()),
        // What the Audit Plane acknowledged of the Host's trails, one row every instance
        // reads, written under the Host's lease (Audit Plane, Kept first).
        Arc::new(permguard_host::audit::ship::ShippedState(Arc::new(
            permguard_host_postgres::host_state::SharedShipped::new(
                connected.database.clone(),
                instance.to_owned(),
            ),
        ))),
    ]
}

/// What the offline verification of the trails reads (decision X101): the Host's trails, their
/// settled days in the bucket, and the records of `host.operations`, whose keys sign their
/// checkpoints. Opened apart from [`shared`], so the database is read as it is: no deployment is
/// minted in one that holds none.
pub fn audit(
    connected: &Connected,
) -> (
    Arc<dyn permguard_host::audit::store::Trails>,
    Arc<dyn permguard_host::keys::ring::store::RingStore>,
) {
    (
        Arc::new(trails(connected)),
        Arc::new(permguard_host_postgres::ring::PostgresRing::new(
            connected.database.clone(),
            permguard_host_core::rings::HOST_OPERATIONS,
        )),
    )
}

/// Where a Host's rings are kept in one database: a ring's records and the slots of its private
/// keys, each under the ring's name (iteration 03, WP-28.1).
#[derive(Debug, Clone)]
struct PostgresRings {
    database: Database,
}

impl PostgresRings {
    /// The rings of `database`, whose schema is this build's.
    fn new(database: Database) -> Self {
        Self { database }
    }
}

impl permguard_host::keys::registry::Home for PostgresRings {
    fn stores(
        &self,
        ring: &'static str,
    ) -> Result<permguard_host::keys::registry::Stores, permguard_host::keys::registry::OpenError>
    {
        let above = match permguard_host_core::rings::space_of(ring) {
            Some(_) => permguard_host_postgres::host_state::SharedSpaces::read(&self.database)
                .map_err(|error| permguard_host::keys::registry::OpenError::Layout(error.into()))?
                .floors()
                .of(permguard_host_core::rings::kind_of(ring)),
            None => 0,
        };
        Ok(permguard_host::keys::registry::Stores {
            above,
            ring: Arc::new(permguard_host_postgres::ring::PostgresRing::new(
                self.database.clone(),
                ring,
            )),
            slots: Arc::new(permguard_host_postgres::slots::PostgresSlots::new(
                self.database.clone(),
                ring,
            )),
        })
    }
}
