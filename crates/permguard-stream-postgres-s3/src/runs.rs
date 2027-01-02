// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A stream consumer's runs on PostgreSQL and S3 (iteration 03, WP-27.4): the batches and the
//! ring statements, the signed evidence exactly as its producer sent it, in the bucket; each
//! run's journal, its views and its place in the listing, in the database. Every row names the
//! consumer's space, `plane_id`, and the tenant its run is filed under, and every file is under
//! `<plane_id>/tenants/<tenant>/streams/`, as a volume files them under
//! `spaces/<plane_id>/streams/<type>/<version>/consumer/tenants/<tenant>/`
//! (`req1-iam-community.md`, Tenants on the volume): a tenant's runs are read and removed apart.
//!
//! | Kept                                   | In                                                   |
//! | -------------------------------------- | ---------------------------------------------------- |
//! | a run, where its journal starts and ends | `permguard_stream_runs`, a row a run               |
//! | a frame of a run's journal             | `permguard_stream_frames`, a row a frame             |
//! | a view of a run, a producer, a resource | `permguard_stream_views`                            |
//! | a batch, a ring statement              | S3, named in `permguard_stream_shelves`              |
//!
//! A run is opened for one holder at a time, on any instance: the holder takes the run's scope
//! on a connection of its own and every statement of the hold runs on that connection, so a
//! holder that lost its connection lost the scope and writes nothing. A file of a shelf is
//! published to the bucket first and named in its row after, and a file is unlinked from its
//! row first and from the bucket after: a row never names bytes the bucket lacks, and bytes no
//! row names are read by nothing.

use permguard_core::identifier::HostId;
use permguard_host::listed::Listed;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::StorageError;
use permguard_host_core::storage::journal::Frame;
use permguard_postgres::{Database, Hold, Row, ToSql};
use permguard_s3::{Bucket, Put};
use permguard_stream::engine::StreamError;
use permguard_stream::engine::consumer::store::{
    Exported, RunFiles, RunStore, Runs, TENANTS, producers_named,
};

/// The most bytes a batch or a statement read back may hold.
const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

type Parameters<'a> = &'a [&'a (dyn ToSql + Sync)];

fn failed(what: &str, error: impl std::fmt::Display) -> StreamError {
    StreamError::Storage(StorageError::Io {
        what: what.to_owned(),
        source: std::io::Error::other(error.to_string()),
    })
}

fn index(value: i64) -> Result<u64, StreamError> {
    u64::try_from(value)
        .map_err(|_| StreamError::Corruption("a frame index held is no index".to_owned()))
}

fn stored(value: u64) -> Result<i64, StreamError> {
    i64::try_from(value)
        .map_err(|_| StreamError::Corruption("an index past what the store keeps".to_owned()))
}

/// Where a run's statements run: the holder's own connection, or the pool for a read that takes
/// no hold.
enum Connection {
    Held(Box<Hold>),
    Pool(Database),
}

impl Connection {
    fn query(
        &self,
        what: &str,
        statement: &str,
        parameters: Parameters<'_>,
    ) -> Result<Vec<Row>, StreamError> {
        match self {
            Self::Held(hold) => hold
                .query(statement, parameters)
                .map_err(|error| failed(what, error)),
            Self::Pool(database) => database
                .write(|unit| unit.query(statement, parameters))
                .map_err(|error| failed(what, error)),
        }
    }

    fn execute(
        &self,
        what: &str,
        statement: &str,
        parameters: Parameters<'_>,
    ) -> Result<u64, StreamError> {
        match self {
            Self::Held(hold) => hold
                .execute(statement, parameters)
                .map_err(|error| failed(what, error)),
            Self::Pool(database) => database
                .write(|unit| unit.execute(statement, parameters))
                .map_err(|error| failed(what, error)),
        }
    }
}

/// The runs of one consumer, named `type/version`, of one space, in one database and one bucket.
#[derive(Debug, Clone)]
pub struct PostgresRuns {
    database: Database,
    bucket: Bucket,
    space: PlaneId,
    consumer: String,
}

/// Whether `row` of `permguard_stream_views` is a later state of a run's view
/// ([`permguard_stream::engine::consumer::meanwhile::refreshed`]).
pub(crate) fn refreshed(row: &Row, _prepared: u64) -> bool {
    let read = || -> Option<(String, String, Vec<u8>)> {
        Some((
            row.try_get("run").ok()?,
            row.try_get("name").ok()?,
            row.try_get("bytes").ok()?,
        ))
    };
    read().is_some_and(|(run, name, bytes)| {
        permguard_stream::engine::consumer::meanwhile::refreshed(&run, &name, &bytes)
    })
}

/// The tenant a component names: a consumer files every run under `tenants/<tenant>/<resource>`
/// (`req1-iam-community.md`, Tenants on the volume, At rest, by directory), the tenant read from
/// the run's resource; a component that names none is not one of its.
fn tenant_in(component: &str) -> Result<String, StreamError> {
    filed_under(component).ok_or_else(|| {
        StreamError::Corruption(format!(
            "`{component}` names no tenant: a run is filed under `{TENANTS}/<tenant>/`"
        ))
    })
}

/// The tenant `component` is filed under, when it names one.
fn filed_under(component: &str) -> Option<String> {
    component
        .strip_prefix(TENANTS)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(tenant, resource)| {
            (permguard_core::identifier::Tenant::parse(tenant).is_some() && !resource.is_empty())
                .then(|| tenant.to_owned())
        })
}

/// What a component names below its tenant: the digest of the run's resource.
fn resource_of(component: &str) -> &str {
    component
        .strip_prefix(TENANTS)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .map_or(component, |(_, resource)| resource)
}

/// Where the bucket keeps `tenant`'s files of the consumer `consumer` of the space `space`.
fn consumer_objects(space: PlaneId, tenant: &str, consumer: &str) -> String {
    format!("{space}/{TENANTS}/{tenant}/streams/{consumer}/")
}

impl PostgresRuns {
    /// The runs of the consumer `consumer`, `type/version`, of the space `space`, kept in
    /// `database`, whose schema is this build's, and in `bucket`.
    pub fn new(database: Database, bucket: Bucket, space: PlaneId, consumer: &str) -> Self {
        Self {
            database,
            bucket,
            space,
            consumer: consumer.to_owned(),
        }
    }

    fn space(&self) -> &[u8] {
        self.space.as_bytes()
    }

    fn run(
        &self,
        connection: Connection,
        component: &str,
        producer: HostId,
        run: &str,
    ) -> Result<PostgresRun, StreamError> {
        Ok(PostgresRun {
            connection,
            bucket: self.bucket.clone(),
            space: self.space,
            tenant: tenant_in(component)?,
            consumer: self.consumer.clone(),
            component: component.to_owned(),
            producer: producer.hex(),
            run: run.to_owned(),
            first: 0,
            next: 0,
        })
    }

    fn view_at(
        &self,
        component: &str,
        producer: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, StreamError> {
        // A component that names no tenant holds nothing.
        let Some(tenant) = filed_under(component) else {
            return Ok(None);
        };
        let pool = Connection::Pool(self.database.clone());
        Ok(pool
            .query(
                "reading a view",
                "SELECT bytes FROM permguard_stream_views
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = '' AND name = $6",
                &[
                    &self.space(),
                    &tenant,
                    &self.consumer,
                    &component,
                    &producer,
                    &name,
                ],
            )?
            .pop()
            .map(|row| row.get(0)))
    }

    fn replace_view_at(
        &self,
        component: &str,
        producer: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), StreamError> {
        let tenant = tenant_in(component)?;
        Connection::Pool(self.database.clone()).execute(
            "replacing a view",
            "INSERT INTO permguard_stream_views (plane_id, tenant, consumer, component, producer, run, name, bytes)
             VALUES ($1, $2, $3, $4, $5, '', $6, $7)
             ON CONFLICT (plane_id, tenant, consumer, component, producer, run, name) DO UPDATE SET bytes = EXCLUDED.bytes",
            &[
                &self.space(),
                &tenant,
                &self.consumer,
                &component,
                &producer,
                &name,
                &bytes,
            ],
        )?;
        Ok(())
    }

    fn list(
        &self,
        statement: &str,
        parameters: Parameters<'_>,
    ) -> Result<Vec<String>, StreamError> {
        Ok(Connection::Pool(self.database.clone())
            .query("listing the runs", statement, parameters)?
            .into_iter()
            .map(|row| row.get(0))
            .collect())
    }
}

impl PostgresRuns {
    /// Writes `exported`, as another backend held it: the import of a volume (iteration 03,
    /// WP-27.6), into a database and a bucket no server is using. The files of the shelves are
    /// published first, then every row in one transaction: each run keeps where its journal
    /// starts and ends and each frame its index, so a position a reader holds names the same
    /// record after. A run already held refuses.
    pub fn import(&self, exported: &Exported) -> Result<(), StreamError> {
        for run in &exported.runs {
            let held = self.run(
                Connection::Pool(self.database.clone()),
                &run.component,
                run.producer,
                &run.run,
            )?;
            for (shelf, name, bytes) in &run.shelves {
                let key = held.key(shelf, name);
                if self
                    .bucket
                    .put_new(&key, bytes)
                    .map_err(|error| failed("publishing a file of a shelf", error))?
                    == Put::Exists
                {
                    let kept = self
                        .bucket
                        .get(&key, MAX_FILE_BYTES)
                        .map_err(|error| failed("reading a file of a shelf", error))?;
                    if kept.as_deref() != Some(&bytes[..]) {
                        return Err(StreamError::Corruption(format!(
                            "{key} already holds different content; it is left as it was"
                        )));
                    }
                }
            }
        }
        self.database
            .transaction(|unit| {
                let tenant = |component: &str| {
                    tenant_in(component).map_err(permguard_postgres::Failure::Refused)
                };
                for run in &exported.runs {
                    let at = [&run.component, &run.producer.hex(), &run.run];
                    let tenant = tenant(&run.component)?;
                    unit.execute(
                        "INSERT INTO permguard_stream_runs
                             (plane_id, tenant, consumer, component, producer, run, first_index, next_index)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &[
                            &self.space(),
                            &tenant,
                            &self.consumer,
                            at[0],
                            at[1],
                            at[2],
                            &stored(run.first_index)
                                .map_err(permguard_postgres::Failure::Refused)?,
                            &stored(run.next_index)
                                .map_err(permguard_postgres::Failure::Refused)?,
                        ],
                    )?;
                    for frame in &run.frames {
                        unit.execute(
                            "INSERT INTO permguard_stream_frames
                                 (plane_id, tenant, consumer, component, producer, run, idx, kind, payload)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                            &[
                                &self.space(),
                                &tenant,
                                &self.consumer,
                                at[0],
                                at[1],
                                at[2],
                                &stored(frame.index)
                                    .map_err(permguard_postgres::Failure::Refused)?,
                                &i32::from(frame.kind),
                                &frame.payload,
                            ],
                        )?;
                    }
                    for (name, bytes) in &run.views {
                        unit.execute(
                            "INSERT INTO permguard_stream_views
                                 (plane_id, tenant, consumer, component, producer, run, name, bytes)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                            &[
                                &self.space(),
                                &tenant,
                                &self.consumer,
                                at[0],
                                at[1],
                                at[2],
                                name,
                                bytes,
                            ],
                        )?;
                    }
                    for (shelf, name, _) in &run.shelves {
                        unit.execute(
                            "INSERT INTO permguard_stream_shelves
                                 (plane_id, tenant, consumer, component, producer, run, shelf, name)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                            &[
                                &self.space(),
                                &tenant,
                                &self.consumer,
                                at[0],
                                at[1],
                                at[2],
                                shelf,
                                name,
                            ],
                        )?;
                    }
                }
                let views = exported
                    .producer_views
                    .iter()
                    .map(|(component, producer, name, bytes)| (component, producer.hex(), name, bytes))
                    .chain(
                        exported
                            .resource_views
                            .iter()
                            .map(|(component, name, bytes)| (component, String::new(), name, bytes)),
                    );
                for (component, producer, name, bytes) in views {
                    let tenant = tenant(component)?;
                    unit.execute(
                        "INSERT INTO permguard_stream_views
                             (plane_id, tenant, consumer, component, producer, run, name, bytes)
                         VALUES ($1, $2, $3, $4, $5, '', $6, $7)",
                        &[
                            &self.space(),
                            &tenant,
                            &self.consumer,
                            component,
                            &producer,
                            name,
                            bytes,
                        ],
                    )?;
                }
                Ok(())
            })
            .map_err(|error| failed("importing the runs", error))?
    }
}

impl Runs for PostgresRuns {
    fn kept_open(&self) -> bool {
        false
    }

    fn open(
        &self,
        component: &str,
        producer: HostId,
        run: &str,
        create: bool,
    ) -> Result<Option<Box<dyn RunStore>>, StreamError> {
        let row = producer.hex();
        // A component that names no tenant holds no run, and none is made under it.
        let tenant = match (filed_under(component), create) {
            (Some(tenant), _) => tenant,
            (None, false) => return Ok(None),
            (None, true) => tenant_in(component)?,
        };
        let hold = self
            .database
            .hold(&format!(
                "stream-run/{}/{}/{component}/{row}/{run}",
                self.space, self.consumer
            ))
            .map_err(|error| failed("holding a run", error))?;
        let mut held = self.run(Connection::Held(Box::new(hold)), component, producer, run)?;
        if create {
            held.connection.execute(
                "opening a run",
                "INSERT INTO permguard_stream_runs (plane_id, tenant, consumer, component, producer, run, first_index, next_index)
                 VALUES ($1, $2, $3, $4, $5, $6, 0, 0) ON CONFLICT DO NOTHING",
                &[
                    &self.space(),
                    &tenant,
                    &self.consumer,
                    &component,
                    &row,
                    &run,
                ],
            )?;
        }
        let Some(row) = held
            .connection
            .query(
                "opening a run",
                "SELECT first_index, next_index FROM permguard_stream_runs
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6",
                &[
                    &self.space(),
                    &tenant,
                    &self.consumer,
                    &component,
                    &row,
                    &run,
                ],
            )?
            .pop()
        else {
            return Ok(None);
        };
        held.first = index(row.get(0))?;
        held.next = index(row.get(1))?;
        Ok(Some(Box::new(held)))
    }

    fn peek(
        &self,
        component: &str,
        producer: HostId,
        run: &str,
    ) -> Result<Option<Box<dyn RunFiles>>, StreamError> {
        let Some(tenant) = filed_under(component) else {
            return Ok(None);
        };
        let row = producer.hex();
        let exists = !self
            .list(
                "SELECT run FROM permguard_stream_runs
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6",
                &[
                    &self.space(),
                    &tenant,
                    &self.consumer,
                    &component,
                    &row,
                    &run,
                ],
            )?
            .is_empty();
        if !exists {
            return Ok(None);
        }
        Ok(Some(Box::new(self.run(
            Connection::Pool(self.database.clone()),
            component,
            producer,
            run,
        )?)))
    }

    fn producer_view(
        &self,
        component: &str,
        producer: HostId,
        name: &str,
    ) -> Result<Option<Vec<u8>>, StreamError> {
        self.view_at(component, &producer.hex(), name)
    }

    fn replace_producer_view(
        &self,
        component: &str,
        producer: HostId,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), StreamError> {
        self.replace_view_at(component, &producer.hex(), name, bytes)
    }

    fn resource_view(&self, component: &str, name: &str) -> Result<Option<Vec<u8>>, StreamError> {
        self.view_at(component, "", name)
    }

    fn replace_resource_view(
        &self,
        component: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), StreamError> {
        self.replace_view_at(component, "", name, bytes)
    }

    fn components(&self) -> Result<Vec<String>, StreamError> {
        self.list(
            "SELECT DISTINCT component FROM permguard_stream_runs
             WHERE plane_id = $1 AND consumer = $2 ORDER BY component",
            &[&self.space(), &self.consumer],
        )
    }

    fn components_of(&self, tenant: &str) -> Result<Vec<String>, StreamError> {
        self.list(
            "SELECT DISTINCT component FROM permguard_stream_runs
             WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 ORDER BY component",
            &[&self.space(), &tenant, &self.consumer],
        )
    }

    fn producers(&self, component: &str) -> Result<Listed<HostId>, StreamError> {
        let Some(tenant) = filed_under(component) else {
            return Ok(Listed::default());
        };
        let names = self.list(
            "SELECT DISTINCT producer FROM permguard_stream_runs
             WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 ORDER BY producer",
            &[&self.space(), &tenant, &self.consumer, &component],
        )?;
        Ok(producers_named(component, names))
    }

    fn runs(&self, component: &str, producer: HostId) -> Result<Vec<String>, StreamError> {
        let Some(tenant) = filed_under(component) else {
            return Ok(Vec::new());
        };
        self.list(
            "SELECT run FROM permguard_stream_runs
             WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 ORDER BY run",
            &[
                &self.space(),
                &tenant,
                &self.consumer,
                &component,
                &producer.hex(),
            ],
        )
    }

    /// The database keeps no room aside: a write it cannot make is refused, whole.
    fn release_reserve(&self, _component: &str, _producer: HostId) -> Result<(), StreamError> {
        Ok(())
    }

    fn keep_reserve(&self, _component: &str, _producer: HostId) {}

    /// The tenant's rows of this space first, in one unit: once they are gone no row names the
    /// bytes, which are unlinked from the bucket after, as a run's files are.
    fn remove_tenant(&self, tenant: &str) -> Result<bool, StreamError> {
        let removed = self
            .database
            .write(|unit| {
                let mut removed = 0;
                for table in [
                    "permguard_stream_views",
                    "permguard_stream_frames",
                    "permguard_stream_shelves",
                    "permguard_stream_runs",
                ] {
                    removed += unit.execute(
                        &format!(
                            "DELETE FROM {table} WHERE plane_id = $1 AND tenant = $2 AND consumer = $3"
                        ),
                        &[&self.space(), &tenant, &self.consumer],
                    )?;
                }
                Ok(removed)
            })
            .map_err(|error| failed("removing a tenant's runs", error))?;
        for listed in self
            .bucket
            .list(&consumer_objects(self.space, tenant, &self.consumer))
            .map_err(|error| failed("listing a tenant's files", error))?
        {
            self.bucket
                .delete(&listed.key)
                .map_err(|error| failed("removing a tenant's file", error))?;
        }
        Ok(removed > 0)
    }
}

/// One run: its journal and views in rows, its shelves in the bucket.
struct PostgresRun {
    connection: Connection,
    bucket: Bucket,
    space: PlaneId,
    tenant: String,
    consumer: String,
    component: String,
    /// The producer as its rows and keys name it: its `host_id` in hex.
    producer: String,
    run: String,
    first: u64,
    next: u64,
}

impl PostgresRun {
    fn space(&self) -> &[u8] {
        self.space.as_bytes()
    }

    /// Where the file `name` of the shelf `shelf` is, in the bucket: below the tenant's objects of
    /// the space, `<plane_id>/tenants/<tenant>/streams/<type>/<version>/<resource>/…`.
    fn key(&self, shelf: &str, name: &str) -> String {
        format!(
            "{}/{}/{}/{shelf}/{name}",
            consumer_objects(self.space, &self.tenant, &self.consumer)
                + resource_of(&self.component),
            self.producer,
            self.run
        )
    }

    fn named(&self, shelf: &str, name: &str) -> Result<bool, StreamError> {
        Ok(!self
            .connection
            .query(
                "reading a shelf",
                "SELECT 1 FROM permguard_stream_shelves
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6
                   AND shelf = $7 AND name = $8",
                &[
                    &self.space(),
                    &self.tenant,
                    &self.consumer,
                    &self.component,
                    &self.producer,
                    &self.run,
                    &shelf,
                    &name,
                ],
            )?
            .is_empty())
    }
}

impl RunFiles for PostgresRun {
    fn view(&self, name: &str) -> Result<Option<Vec<u8>>, StreamError> {
        Ok(self
            .connection
            .query(
                "reading a view",
                "SELECT bytes FROM permguard_stream_views
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6
                   AND name = $7",
                &[
                    &self.space(),
                    &self.tenant,
                    &self.consumer,
                    &self.component,
                    &self.producer,
                    &self.run,
                    &name,
                ],
            )?
            .pop()
            .map(|row| row.get(0)))
    }

    fn read(&self, shelf: &str, name: &str) -> Result<Option<Vec<u8>>, StreamError> {
        // Bytes no row names are no file.
        if !self.named(shelf, name)? {
            return Ok(None);
        }
        let key = self.key(shelf, name);
        self.bucket
            .get(&key, MAX_FILE_BYTES)
            .map_err(|error| failed("reading a file of a shelf", error))?
            .map(Some)
            .ok_or_else(|| StreamError::Corruption(format!("{key} is named and gone")))
    }

    fn names(&self, shelf: &str) -> Result<Vec<String>, StreamError> {
        Ok(self
            .connection
            .query(
                "listing a shelf",
                "SELECT name FROM permguard_stream_shelves
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6
                   AND shelf = $7 ORDER BY name",
                &[
                    &self.space(),
                    &self.tenant,
                    &self.consumer,
                    &self.component,
                    &self.producer,
                    &self.run,
                    &shelf,
                ],
            )?
            .into_iter()
            .map(|row| row.get(0))
            .collect())
    }
}

impl RunStore for PostgresRun {
    fn frames(&self) -> Result<Vec<Frame>, StreamError> {
        self.frames_from(self.first)
    }

    fn frames_from(&self, from: u64) -> Result<Vec<Frame>, StreamError> {
        let from = stored(from.max(self.first))?;
        self.connection
            .query(
                "reading the journal",
                "SELECT idx, kind, payload FROM permguard_stream_frames
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6
                   AND idx >= $7 ORDER BY idx",
                &[
                    &self.space(),
                    &self.tenant,
                    &self.consumer,
                    &self.component,
                    &self.producer,
                    &self.run,
                    &from,
                ],
            )?
            .into_iter()
            .map(|row| {
                Ok(Frame {
                    index: index(row.get(0))?,
                    kind: u16::try_from(row.get::<_, i32>(1)).map_err(|_| {
                        StreamError::Corruption("a frame kind held is none".to_owned())
                    })?,
                    claim: 0,
                    payload: row.get(2),
                })
            })
            .collect()
    }

    fn first_index(&self) -> u64 {
        self.first
    }

    fn next_index(&self) -> u64 {
        self.next
    }

    /// Every frame is a place a prefix deletion may end.
    fn segment_starts(&self) -> Vec<u64> {
        (self.first..self.next).collect()
    }

    fn append(&mut self, kind: u16, payload: &[u8]) -> Result<u64, StreamError> {
        // The index and the frame in one statement: the run's next index rises with the frame
        // it gave, or neither.
        let row = self
            .connection
            .query(
                "appending to the journal",
                "WITH given AS (
                     UPDATE permguard_stream_runs SET next_index = next_index + 1
                     WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6
                     RETURNING next_index - 1 AS idx
                 )
                 INSERT INTO permguard_stream_frames
                     (plane_id, tenant, consumer, component, producer, run, idx, kind, payload)
                 SELECT $1, $2, $3, $4, $5, $6, given.idx, $7, $8 FROM given
                 RETURNING idx",
                &[
                    &self.space(),
                    &self.tenant,
                    &self.consumer,
                    &self.component,
                    &self.producer,
                    &self.run,
                    &i32::from(kind),
                    &payload,
                ],
            )?
            .pop()
            .ok_or_else(|| StreamError::Corruption("a run held has no row".to_owned()))?;
        let given = index(row.get(0))?;
        self.next = given + 1;
        Ok(given)
    }

    fn drop_prefix(&mut self, below: u64) -> Result<u64, StreamError> {
        if below <= self.first {
            return Ok(self.first);
        }
        let below = below.min(self.next);
        // Where the journal starts first: frames left below it are read by nothing, and the
        // next deletion removes them.
        self.connection.execute(
            "dropping a prefix",
            "UPDATE permguard_stream_runs SET first_index = $7
             WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6",
            &[
                &self.space(),
                &self.tenant,
                &self.consumer,
                &self.component,
                &self.producer,
                &self.run,
                &stored(below)?,
            ],
        )?;
        self.first = below;
        self.connection.execute(
            "dropping a prefix",
            "DELETE FROM permguard_stream_frames
             WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6 AND idx < $7",
            &[
                &self.space(),
                &self.tenant,
                &self.consumer,
                &self.component,
                &self.producer,
                &self.run,
                &stored(below)?,
            ],
        )?;
        Ok(below)
    }

    fn replace_view(&self, name: &str, bytes: &[u8]) -> Result<(), StreamError> {
        self.connection.execute(
            "replacing a view",
            "INSERT INTO permguard_stream_views (plane_id, tenant, consumer, component, producer, run, name, bytes)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (plane_id, tenant, consumer, component, producer, run, name) DO UPDATE SET bytes = EXCLUDED.bytes",
            &[&self.space(), &self.tenant, &self.consumer, &self.component, &self.producer, &self.run, &name, &bytes],
        )?;
        Ok(())
    }

    fn publish(&self, shelf: &str, name: &str, bytes: &[u8]) -> Result<(), StreamError> {
        let key = self.key(shelf, name);
        // The bytes first: a row never names bytes the bucket lacks.
        let put = self
            .bucket
            .put_new(&key, bytes)
            .map_err(|error| failed("publishing a file of a shelf", error))?;
        if put == Put::Exists {
            let held = self
                .bucket
                .get(&key, MAX_FILE_BYTES)
                .map_err(|error| failed("reading a file of a shelf", error))?;
            if held.as_deref() != Some(bytes) {
                return Err(StreamError::Corruption(format!(
                    "{key} already holds different content under the same name; it is left as it was"
                )));
            }
        }
        self.connection.execute(
            "naming a file of a shelf",
            "INSERT INTO permguard_stream_shelves (plane_id, tenant, consumer, component, producer, run, shelf, name)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
            &[
                &self.space(),
                &self.tenant,
                &self.consumer,
                &self.component,
                &self.producer,
                &self.run,
                &shelf,
                &name,
            ],
        )?;
        Ok(())
    }

    fn unlink(&self, shelf: &str, names: &[String]) -> Result<(), StreamError> {
        for name in names {
            // The row first: bytes no row names are read by nothing.
            self.connection.execute(
                "unlinking a file of a shelf",
                "DELETE FROM permguard_stream_shelves
                 WHERE plane_id = $1 AND tenant = $2 AND consumer = $3 AND component = $4 AND producer = $5 AND run = $6
                   AND shelf = $7 AND name = $8",
                &[
                    &self.space(),
                    &self.tenant,
                    &self.consumer,
                    &self.component,
                    &self.producer,
                    &self.run,
                    &shelf,
                    name,
                ],
            )?;
            self.bucket
                .delete(&self.key(shelf, name))
                .map_err(|error| failed("removing a file of a shelf", error))?;
        }
        Ok(())
    }
}
