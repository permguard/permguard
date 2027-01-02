// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every store of a Host over one connection.

use std::sync::Arc;

use anyhow::Result;

use permguard_host::backend::Shared;
use permguard_host_postgres::audit::PostgresTrails;
use permguard_postgres::Database;

use crate::arrivals::PostgresArrivals;
use crate::days::SettledDays;
use crate::hints::PostgresRelay;
use crate::streams::PostgresRuns;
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
    for owner in owners {
        handles.extend((owner.stores)(connected, &outage));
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
            let connected = connected.clone();
            Box::new(move |engine| {
                Arc::new(crate::backup::SharedBackups::new(
                    connected.clone(),
                    home,
                    engine,
                )) as _
            })
        },
        handles,
        host_handles: host_handles(connected, &instance)?,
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
        Arc::new(consumer_runs(connected)),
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

/// What the Host, its parts and its offline commands alone are given over `connected`, each found by
/// its type: the connection itself and every space's memberships among them. `instance` names this
/// process in the leases it holds.
fn host_handles(connected: &Connected, instance: &str) -> Result<Vec<Handle>> {
    let database = connected.database.clone();
    let instance = instance.to_owned();
    Ok(vec![
        Arc::new(connected.clone()),
        // Each space's side of its memberships, made for its plane id.
        Arc::new(permguard_host::membership::store::SharedMembers {
            space: {
                let database = database.clone();
                Box::new(move |plane_id| {
                    Arc::new(permguard_host_postgres::members::PostgresMembers::new(
                        database.clone(),
                        plane_id,
                    ))
                })
            },
        }),
        // The same entries, for a Host that composes nothing that reads its memberships.
        Arc::new(permguard_host::standing::SharedEntries({
            use permguard_host::membership::store::MemberStore as _;
            let database = database.clone();
            Box::new(move |plane_id| {
                permguard_host_postgres::members::PostgresMembers::new(database.clone(), plane_id)
                    .entries()
                    .map_err(|error| error.to_string())
            })
        })),
        // The task sessions every instance holds, for the clone alarm (WP-28.4).
        Arc::new(permguard_host::membership::task::SharedSessions(Arc::new(
            {
                let database = database.clone();
                move |plane_id| {
                    Arc::new(permguard_host_postgres::sessions::PostgresSessions::new(
                        database.clone(),
                        plane_id,
                    )) as _
                }
            },
        ))),
        // Each space's secrets, its tenants' zone roots and delivered keys, sealed for this Host.
        Arc::new(permguard_host::secrets::SharedSecrets {
            space: {
                let database = database.clone();
                Box::new(move |sealer, plane_id| {
                    Arc::new(
                        permguard_host_postgres::space_secrets::PostgresSpaceSecrets::new(
                            database.clone(),
                            sealer,
                            plane_id,
                        ),
                    )
                })
            },
        }),
        // What the Audit Plane acknowledged of the Host's trails, one row every instance
        // reads, written under the Host's lease (Audit Plane, Kept first).
        Arc::new(permguard_host::audit::ship::ShippedState(Arc::new(
            permguard_host_postgres::host_state::SharedShipped::new(
                database.clone(),
                instance.clone(),
            ),
        ))),
        // The hints this instance publishes reach the watches the others hold (WP-28.4).
        Arc::new(permguard_host::tasks::watch::Relayed(Arc::new(
            PostgresRelay {
                database: database.clone(),
                origin: drawn()?,
            },
        ))),
        // A consumer's acknowledged batches reach the tails waiting on the others (iteration 04,
        // WP-33.2).
        Arc::new(permguard_host::composition::ArrivalsRelayed(Arc::new(
            PostgresArrivals::new(database.clone(), drawn()?),
        ))),
    ])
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

/// The runs of each stream consumer, kept under the plane id of the space it lives in, never under
/// its kind, and the name its stream has there.
fn consumer_runs(connected: &Connected) -> permguard_stream::engine::consumer::store::ConsumerRuns {
    let connected = connected.clone();
    permguard_stream::engine::consumer::store::ConsumerRuns(Box::new(move |place, descriptor| {
        Arc::new(PostgresRuns::new(
            connected.database.clone(),
            connected.bucket.clone(),
            place.plane_id(),
            &place.name_of(&descriptor.stream_type, &descriptor.version.to_string()),
        ))
    }))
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
        Ok(permguard_host::keys::registry::Stores {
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
