// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `postgresql-s3` backend as a build selects it (iteration 03, WP-28.1): one database and
//! one bucket a process, opened from the configuration, and every store of the Host over them.
//!
//! The runtime links neither: a build hands it [`connect`] and [`shared`], as it hands it the
//! KMS custody, and the runtime composes the Host from the [`Shared`] they answer. A Plane's
//! server reads the [`Connected`] the Host was given and composes its own stores over it.
//!
//! | Step     | What it does                                                                         |
//! | -------- | ------------------------------------------------------------------------------------ |
//! | database | TLS verified against the CA named, or the system's roots; every owner's tables checked ([`OWNERS`]) |
//! | bucket   | TLS likewise; the store must refuse a replacement before it is used (decision X112) |
//! | secrets  | the database's password and the bucket's keys resolved from the secret store, by reference |

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use permguard_core::Config;
use permguard_core::secrets::{SecretRef, SecretStore};
use permguard_database::schema::{self, Mode, Schema};
use permguard_host::backend::Shared;
use permguard_postgres::Database;

use crate::{Bucket, Encryption, Put};

/// The Planes whose tables share the deployment's schema with the Host's, in the order a start
/// checks them.
pub const PLANES: &[Schema] = &[
    permguard_authority_plane::database::SCHEMA,
    permguard_control_plane::database::SCHEMA,
    permguard_audit_plane::database::SCHEMA,
    permguard_inventory_plane::database::SCHEMA,
];

/// Every owner of the deployment's schema, the Host first (`1-architecture/8` The schema, by
/// owner): what a start checks, and what `permguard migrate` reports and brings to this build's.
pub const OWNERS: &[Schema] = &[
    permguard_host_postgres::SCHEMA,
    permguard_authority_plane::database::SCHEMA,
    permguard_control_plane::database::SCHEMA,
    permguard_audit_plane::database::SCHEMA,
    permguard_inventory_plane::database::SCHEMA,
];

/// Who brings the tables to this build's versions under `config`: the one it names at
/// `storage.postgresql.migrations`, or the assurance profile's, `auto` in development alone.
pub fn mode(config: &Config) -> Result<Mode> {
    const KEY: &str = "storage.postgresql.migrations";
    let said = config
        .storage_connection()
        .postgresql_migrations
        .as_deref()
        .map(|text| Mode::parse(text, KEY))
        .transpose()?;
    Mode::resolve(said, config.assurance().profile(), KEY)
}

/// How long a connection to the database is waited for.
const DATABASE_WAIT: Duration = Duration::from_secs(10);
/// How long one request to the bucket may take.
const BUCKET_TIMEOUT: Duration = Duration::from_secs(30);

/// The scope the Host's clock mark is kept under.
pub(crate) const CLOCK_MARK: &str = "host";

/// The name a stream consumer's runs are kept under in its space: its descriptor's
/// `type/version`, the space keyed by its plane id, never by its kind.
pub(crate) fn consumer(stream_type: &str, version: &str) -> String {
    format!("{stream_type}/{version}")
}

/// The one database and the one bucket of a process.
#[derive(Debug, Clone)]
pub struct Connected {
    pub database: Database,
    pub bucket: Bucket,
}

/// The roots a server is verified against: the CA bundle at `ca`, or the system's.
fn roots(ca: Option<&std::path::Path>, what: &str) -> Result<Arc<rustls::RootCertStore>> {
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    match ca {
        Some(path) => {
            let pem = std::fs::read(path)
                .with_context(|| format!("reading the {what} CA at {}", path.display()))?;
            for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                let certificate = certificate
                    .map_err(|error| anyhow::anyhow!("reading the {what} CA: {error:?}"))?;
                roots
                    .add(certificate)
                    .with_context(|| format!("adding the {what} CA"))?;
            }
        }
        None => {
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(certificate);
            }
        }
    }
    if roots.is_empty() {
        bail!("no root verifies the {what}: name its CA");
    }
    Ok(Arc::new(roots))
}

/// The text a secret reference resolves to.
fn resolved(
    secrets: Option<&dyn SecretStore>,
    reference: &SecretRef,
    what: &str,
) -> Result<Zeroizing<String>> {
    let secrets = secrets.with_context(|| {
        format!(
            "the {what} is resolved from the secret store, and this build resolved none: set \
             `operations.secrets.provider`"
        )
    })?;
    let secret = secrets
        .resolve(reference)
        .with_context(|| format!("resolving the {what} `{}`", reference.name()))?;
    Ok(Zeroizing::new(
        std::str::from_utf8(secret.expose())
            .with_context(|| format!("the {what} is text"))?
            .trim()
            .to_owned(),
    ))
}

/// Opens the backend `config` names and makes every store over it: what a build registers as
/// its shared backend.
pub fn open(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Shared> {
    shared(&connect(config, secrets)?)
}

/// The database `config` names, connected and not yet checked: what [`connect`] checks at start,
/// and what `permguard migrate` reports on and brings to this build's.
pub fn database(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Database> {
    let connection = config.storage_connection();
    let named = |value: &Option<String>, what: &str| {
        value
            .clone()
            .with_context(|| format!("the `postgresql-s3` backend names no {what}"))
    };
    Database::connect(permguard_postgres::Config {
        host: named(&connection.postgresql_host, "database host")?,
        port: connection.postgresql_port(),
        database: named(&connection.postgresql_database, "database")?,
        user: named(&connection.postgresql_user, "database user")?,
        password: connection
            .postgresql_password_ref
            .as_ref()
            .map(|reference| resolved(secrets, reference, "database password"))
            .transpose()?
            .map(|password| password.as_str().to_owned()),
        schema: connection.postgresql_schema.clone(),
        tls: if connection.postgresql_tls {
            permguard_postgres::Tls::Verified(roots(
                config.storage_postgresql_ca().as_deref(),
                "database",
            )?)
        } else {
            permguard_postgres::Tls::Disabled
        },
        pool: connection.postgresql_pool(),
        wait: DATABASE_WAIT,
        scope_wait: permguard_postgres::database::DEFAULT_SCOPE_WAIT,
    })
    .context("connecting to the database")
}

/// Opens the database and the bucket `config` names, every owner's tables checked against this
/// build's ([`mode`]) and the bucket proven to refuse a replacement. Refused, before anything is
/// written, when either is unreachable, misconfigured, or a store that would overwrite in silence.
pub fn connect(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Connected> {
    let connection = config.storage_connection();
    let database = database(config, secrets)?;
    let mode = mode(config)?;
    let applied = schema::check_all(&database, OWNERS, mode)
        .context("checking the database's tables against this build's")?;
    for (scope, versions) in applied.iter().filter(|(_, versions)| !versions.is_empty()) {
        tracing::info!(
            event.name = "storage.database_migrated",
            component = "host",
            owner = scope,
            versions = ?versions,
            "the start brought an owner's tables to this build's"
        );
    }
    tracing::info!(
        event.name = "storage.database_ready",
        component = "host",
        migrations = mode.as_str(),
        "the database's tables are at this build's"
    );

    let named = |value: &Option<String>, what: &str| {
        value
            .clone()
            .with_context(|| format!("the `postgresql-s3` backend names no {what}"))
    };
    let endpoint = named(&connection.s3_endpoint, "bucket endpoint")?;
    let (scheme, address) = endpoint
        .split_once("://")
        .with_context(|| format!("`{endpoint}` is no endpoint: `https://host:port`"))?;
    let address = address.trim_end_matches('/');
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) => (
            host.to_owned(),
            port.parse::<u16>()
                .with_context(|| format!("`{endpoint}` names no port"))?,
        ),
        None => (address.to_owned(), if scheme == "https" { 443 } else { 80 }),
    };
    let tls = match scheme {
        "https" => crate::Tls::Verified(roots(config.storage_s3_ca().as_deref(), "bucket")?),
        "http" => crate::Tls::Disabled,
        other => bail!("`{other}` is no scheme of an object store: `https://host:port`"),
    };
    let encryption = match connection.s3_encryption.as_str() {
        "managed" => Some(Encryption::Managed),
        "none" => None,
        other => Some(Encryption::Kms(
            other
                .strip_prefix("kms:")
                .with_context(|| format!("`{other}` is no encryption of a bucket"))?
                .to_owned(),
        )),
    };
    let bucket = Bucket::connect(crate::Config {
        host,
        port,
        tls,
        region: named(&connection.s3_region, "bucket region")?,
        bucket: named(&connection.s3_bucket, "bucket")?,
        prefix: connection.s3_prefix.clone().unwrap_or_default(),
        access_key: named(&connection.s3_access_key, "bucket access key")?,
        secret: resolved(
            secrets,
            connection
                .s3_secret_ref
                .as_ref()
                .context("the `postgresql-s3` backend names no bucket secret")?,
            "bucket secret",
        )?,
        session_token: connection
            .s3_session_token_ref
            .as_ref()
            .map(|reference| resolved(secrets, reference, "bucket session token"))
            .transpose()?,
        encryption,
        timeout: BUCKET_TIMEOUT,
    })
    .context("reaching the bucket")?;
    refuses_a_replacement(&bucket)?;
    Ok(Connected { database, bucket })
}

/// Whether the bucket refuses to replace what a key holds (decision X112): a ledger's objects,
/// an archive and a batch are published once, and a store that ignores `If-None-Match` would
/// overwrite them in silence. A probe key is published twice, and the second must be refused.
fn refuses_a_replacement(bucket: &Bucket) -> Result<()> {
    let mut random = [0_u8; 16];
    getrandom(&mut random)?;
    let key = format!(
        "probes/{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    bucket
        .put_new(&key, b"probe")
        .context("publishing a probe to the bucket")?;
    let second = bucket
        .put_new(&key, b"replacement")
        .context("publishing a probe to the bucket again");
    let removed = bucket.delete(&key);
    if second? != Put::Exists {
        bail!(
            "the bucket replaced what a key held: a store that ignores `If-None-Match` would \
             overwrite a ledger's objects in silence, and is not used"
        );
    }
    removed.context("removing the probe from the bucket")?;
    Ok(())
}

/// The object under the prefix that names the deployment the prefix is (iteration 05, WP-37.4).
pub const DEPLOYMENT_MARKER: &str = "deployment";
/// The keys of the probes a start publishes and removes: never a deployment's objects.
const PROBES: &str = "probes/";

/// Claims the bucket's prefix for the deployment `id` (iteration 05, decision C14): a prefix is
/// one deployment's, named by its `deployment` object.
///
/// | The prefix holds                     | The start                                  |
/// | ------------------------------------ | ------------------------------------------ |
/// | `deployment` naming `id`             | goes on                                    |
/// | `deployment` naming another id       | is refused: another deployment's prefix    |
/// | nothing                              | writes `deployment`                        |
/// | objects, a deployment that claimed   | writes `deployment`, adopting them         |
/// | objects, a new deployment            | is refused: another's, or a broken import  |
///
/// The objects a deployment that claimed its prefix before finds are its own, as are those of
/// one kept from a build before the `deployment` object; those a new deployment finds, one that
/// never claimed a prefix, are another's, or those of an import that did not complete.
/// Of the instances that write the object together, one is written and the others read it and
/// compare.
pub fn claim_prefix(bucket: &Bucket, id: &[u8; 16], new: bool) -> Result<()> {
    let ours = permguard_core::encoding::hex(id);
    if let Some(named) = deployment_named(bucket)? {
        return same_deployment(&named, &ours);
    }
    let holds_objects = bucket
        .list("")
        .context("listing the bucket's prefix")?
        .iter()
        .any(|object| object.key != DEPLOYMENT_MARKER && !object.key.starts_with(PROBES));
    if holds_objects && new {
        bail!(
            "the bucket's prefix holds objects and no `{DEPLOYMENT_MARKER}` object, and this \
             deployment is new: they are another deployment's, or an import's that did not \
             complete; empty the prefix or name another"
        );
    }
    match bucket
        .put_new(DEPLOYMENT_MARKER, ours.as_bytes())
        .context("writing the prefix's deployment object")?
    {
        Put::Written => {
            if holds_objects {
                tracing::warn!(
                    event.name = "storage.prefix_adopted",
                    component = "host",
                    deployment = %ours,
                    "the bucket's prefix held objects and no deployment object: the deployment \
                     that claimed it before, or kept from a build before, adopted them"
                );
            }
            Ok(())
        }
        Put::Exists => {
            let named = deployment_named(bucket)?
                .context("the prefix's deployment object was written and is gone")?;
            same_deployment(&named, &ours)
        }
    }
}

/// The deployment id the prefix's `deployment` object names, when it holds one.
fn deployment_named(bucket: &Bucket) -> Result<Option<String>> {
    let Some(bytes) = bucket
        .get(DEPLOYMENT_MARKER, 64)
        .context("reading the prefix's deployment object")?
    else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(|named| Some(named.trim().to_owned()))
        .map_err(|_| anyhow::anyhow!("the prefix's deployment object is not text"))
}

fn same_deployment(named: &str, ours: &str) -> Result<()> {
    if named == ours {
        Ok(())
    } else {
        bail!(
            "the bucket's prefix is the deployment {named}'s, not this one's ({ours}): two \
             deployments in one prefix would read and collect each other's objects; name another \
             prefix"
        )
    }
}

/// The channel the hints of the watches travel on between instances.
const HINTS: &str = "permguard_hints";

/// The hints of one instance to the others, over the database's notifications (iteration 03,
/// WP-28.4, decision E9): a hint published on one instance reaches a watch another holds. A
/// notification is sent when the unit of work it is made in commits, and not at all when it is
/// undone.
struct PostgresRelay {
    database: Database,
    /// This instance: what it sent itself is not delivered twice.
    origin: String,
}

impl permguard_host::membership::watch::Relay for PostgresRelay {
    fn send(
        &self,
        task_type: permguard_host::membership::record::TaskType,
        resource: &permguard_core::authz::Resource,
        hint: &permguard_host::membership::record::WatchHint,
    ) {
        let payload = hint_payload(&self.origin, task_type, resource, hint);
        let sent = self.database.write(|unit| {
            unit.execute("SELECT pg_notify($1, $2)", &[&HINTS, &payload])
                .map(|_| ())
        });
        if let Err(error) = sent {
            tracing::warn!(
                event.name = "host.membership.hint_unrelayed",
                component = "host",
                error = %error,
                "a hint did not reach the other instances: their members run their ordinary round"
            );
        }
    }

    fn listen(
        &self,
        hub: std::sync::Weak<permguard_host::membership::watch::Hub>,
    ) -> Box<dyn std::any::Any + Send + Sync> {
        let origin = self.origin.clone();
        let heard = move |payload: &str| {
            if let Some((task_type, resource, hint)) = hint_of(payload, &origin)
                && let Some(hub) = hub.upgrade()
            {
                hub.deliver(task_type, &resource, &hint);
            }
        };
        let lost = |error: &permguard_postgres::DbError| {
            tracing::warn!(
                event.name = "host.membership.hints_unheard",
                component = "host",
                error = %error,
                "the other instances' hints are not heard: listening again"
            );
        };
        match self.database.listen(HINTS, Box::new(heard), Box::new(lost)) {
            Ok(listening) => Box::new(listening),
            Err(error) => {
                tracing::warn!(
                    event.name = "host.membership.hints_unheard",
                    component = "host",
                    error = %error,
                    "the other instances' hints are not heard: members run their ordinary round"
                );
                Box::new(())
            }
        }
    }
}

/// What a hint travels as between instances: JSON, with the instance that sent it.
fn hint_payload(
    origin: &str,
    task_type: permguard_host::membership::record::TaskType,
    resource: &permguard_core::authz::Resource,
    hint: &permguard_host::membership::record::WatchHint,
) -> String {
    serde_json::json!({
        "origin": origin,
        "task": task_type.as_str(),
        "resource": resource.to_string(),
        "key": hint.key,
        "head": hint.head,
        "counter": hint.counter,
    })
    .to_string()
}

/// The hint `payload` carries, unless this instance, `origin`, sent it or it does not read.
fn hint_of(
    payload: &str,
    origin: &str,
) -> Option<(
    permguard_host::membership::record::TaskType,
    permguard_core::authz::Resource,
    permguard_host::membership::record::WatchHint,
)> {
    use permguard_host::membership::record::{TaskType, WatchHint};

    let hint = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    if hint["origin"].as_str() == Some(origin) {
        return None;
    }
    Some((
        TaskType::ALL
            .into_iter()
            .find(|task| Some(task.as_str()) == hint["task"].as_str())?,
        permguard_core::authz::Resource::parse(hint["resource"].as_str()?).ok()?,
        WatchHint {
            key: hint["key"].as_str()?.to_owned(),
            head: hint["head"].as_str()?.to_owned(),
            counter: hint["counter"].as_u64()?,
        },
    ))
}

/// The channel a consumer's acknowledged batches are announced on between instances.
const ARRIVALS: &str = "permguard_arrivals";

/// A consumer's acknowledged batches, told by one instance to the others over the database's
/// notifications (iteration 04, WP-33.2): a tail waiting on another instance reads again.
///
/// The ingest that acknowledged a batch only queues its stream: a thread of the relay sends the
/// notifications, the streams queued while one is in flight sent once each after it, so the
/// acknowledgement of a member never waits on the database.
struct PostgresArrivals {
    database: Database,
    /// This instance: what it sent itself is not heard back.
    origin: String,
    /// The relay's thread, started with it, ended when the relay is dropped.
    queued: std::sync::mpsc::Sender<String>,
}

impl PostgresArrivals {
    fn new(database: Database, origin: String) -> Self {
        let (queue, queued) = std::sync::mpsc::channel::<String>();
        let (sending, from) = (database.clone(), origin.clone());
        let started = std::thread::Builder::new()
            .name("permguard-arrivals".to_owned())
            .spawn(move || {
                while let Ok(first) = queued.recv() {
                    let mut streams = std::collections::BTreeSet::from([first]);
                    while let Ok(next) = queued.try_recv() {
                        streams.insert(next);
                    }
                    for stream in streams {
                        notify(&sending, &from, &stream);
                    }
                }
            });
        if let Err(error) = started {
            tracing::warn!(
                event.name = "host.stream.arrival_unrelayed",
                component = "host",
                error = %error,
                "the arrivals relay did not start: waiting reads on the other instances answer at \
                 their deadline"
            );
        }
        Self {
            database,
            origin,
            queued: queue,
        }
    }
}

/// One stream's arrival announced on [`ARRIVALS`].
fn notify(database: &Database, origin: &str, stream: &str) {
    let payload = serde_json::json!({"origin": origin, "stream": stream}).to_string();
    let sent = database.write(|unit| {
        unit.execute("SELECT pg_notify($1, $2)", &[&ARRIVALS, &payload])
            .map(|_| ())
    });
    if let Err(error) = sent {
        tracing::warn!(
            event.name = "host.stream.arrival_unrelayed",
            component = "host",
            error = %error,
            "an acknowledged batch was not announced to the other instances: their waiting \
             reads answer at their deadline"
        );
    }
}

impl permguard_host::composition::ArrivalRelay for PostgresArrivals {
    /// Queues the stream and returns: the relay's thread sends it.
    fn send(&self, stream: &str) {
        // A relay whose thread did not start announces nothing; its waiting reads end at their
        // deadline, as the warning said.
        let _ = self.queued.send(stream.to_owned());
    }

    fn listen(
        &self,
        heard: Box<dyn Fn(&str) + Send + Sync>,
    ) -> Box<dyn std::any::Any + Send + Sync> {
        let origin = self.origin.clone();
        let hear = move |payload: &str| {
            let Ok(arrival) = serde_json::from_str::<serde_json::Value>(payload) else {
                return;
            };
            if arrival["origin"].as_str() != Some(origin.as_str())
                && let Some(stream) = arrival["stream"].as_str()
            {
                heard(stream);
            }
        };
        let lost = |error: &permguard_postgres::DbError| {
            tracing::warn!(
                event.name = "host.stream.arrivals_unheard",
                component = "host",
                error = %error,
                "the other instances' arrivals are not heard: listening again"
            );
        };
        match self
            .database
            .listen(ARRIVALS, Box::new(hear), Box::new(lost))
        {
            Ok(listening) => Box::new(listening),
            Err(error) => {
                tracing::warn!(
                    event.name = "host.stream.arrivals_unheard",
                    component = "host",
                    error = %error,
                    "the other instances' arrivals are not heard: waiting reads answer at their \
                     deadline"
                );
                Box::new(())
            }
        }
    }
}

/// This instance, as the leases it holds name it: drawn once a process.
fn holder() -> Result<String> {
    let mut drawn = [0_u8; 16];
    getrandom(&mut drawn)?;
    Ok(drawn.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn getrandom(bytes: &mut [u8]) -> Result<()> {
    use ring::rand::SecureRandom as _;
    ring::rand::SystemRandom::new()
        .fill(bytes)
        .map_err(|_| anyhow::anyhow!("the system's random source refused"))
}

/// The deployment the database keeps, its bucket prefix claimed: a deployment that never
/// claimed one is new, and refused a prefix holding objects at every start, not only the first,
/// until the prefix is emptied or another is named (BUG-0483).
pub fn claim_home(database: &permguard_postgres::Database, bucket: &Bucket) -> Result<[u8; 16]> {
    let deployment = permguard_host_postgres::deployment::home(database)
        .context("reading the deployment's id")?;
    if deployment.importing {
        bail!(
            "the import of a volume began on this database and did not complete: no start serves \
             what it left; empty the database's schema and the bucket's prefix, then import again"
        );
    }
    claim_prefix(bucket, &deployment.id, !deployment.claimed)?;
    if !deployment.claimed {
        permguard_host_postgres::deployment::record_claim(database)
            .context("recording the deployment's claim")?;
    }
    Ok(deployment.id)
}

/// Every store of the Host over `connected`.
pub fn shared(connected: &Connected) -> Result<Shared> {
    let database = connected.database.clone();
    let home = claim_home(&database, &connected.bucket)?;
    let secrets = database.clone();
    let mutations = database.clone();
    let outage = permguard_host::backend::Outage::default();
    let held_off = outage.clone();
    // This instance, as the Host's lease names it while it writes the Host's shared state.
    let instance = holder()?;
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
            permguard_host::keys::ring::HOST_IDENTITY,
        )),
        rings: Arc::new(PostgresRings::new(database.clone())),
        members: {
            let database = database.clone();
            Box::new(move |plane_id| {
                Arc::new(permguard_host_postgres::members::PostgresMembers::new(
                    database.clone(),
                    plane_id,
                ))
            })
        },
        witnesses: Arc::new(permguard_host_postgres::witnesses::PostgresWitnesses::new(
            database.clone(),
        )),
        secrets: Box::new(move |sealer, plane_id| {
            Arc::new(
                permguard_host_postgres::space_secrets::PostgresSpaceSecrets::new(
                    secrets.clone(),
                    sealer,
                    plane_id,
                ),
            )
        }),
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
        trails: Arc::new(
            permguard_host_postgres::audit::PostgresTrails::new(database.clone())
                .with_objects(Arc::new(connected.bucket.clone())),
        ),
        audit_cursor_root: {
            let database = database.clone();
            Box::new(move |sealer| {
                use permguard_control_plane::decisions::cursorkey::CursorRoots as _;
                // The Host's own, under its plane id: no Plane's space.
                permguard_control_plane::decisions::cursorkey::postgres::PostgresCursorRoots::new(
                    database.clone(),
                    sealer,
                    permguard_host::spaces::PlaneId::HOST,
                    permguard_host::audit::QUERY_CURSORS,
                )
                .roots()
                .map(|roots| roots.issuing)
                .map_err(|error| error.to_string())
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
        // A Control Plane's catalog in its space, every write held to its tenant's fence in its own
        // transaction (Tenants).
        catalog: {
            let database = database.clone();
            Box::new(move |space| {
                Arc::new(
                    permguard_control_plane::catalog::postgres::PostgresCatalog::new(
                        database.clone(),
                        space,
                    )
                    .with_fences(Arc::new(
                        crate::control_plane::PostgresFences::new(database.clone(), space),
                    )),
                )
            })
        },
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
        handles: vec![
            Arc::new(connected.clone()),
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
            // What the Audit Plane acknowledged of the Host's trails, one row every instance
            // reads, written under the Host's lease (Audit Plane, Kept first).
            Arc::new(permguard_host::audit::ship::ShippedState(Arc::new(
                permguard_host_postgres::host_state::SharedShipped::new(
                    database.clone(),
                    instance.clone(),
                ),
            ))),
            // The hints this instance publishes reach the watches the others hold (WP-28.4).
            Arc::new(permguard_host::membership::watch::Relayed(Arc::new(
                PostgresRelay {
                    database: database.clone(),
                    origin: holder()?,
                },
            ))),
            // A consumer's acknowledged batches reach the tails waiting on the others (iteration 04,
            // WP-33.2).
            Arc::new(permguard_host::composition::ArrivalsRelayed(Arc::new(
                PostgresArrivals::new(database.clone(), holder()?),
            ))),
            // The single jobs of this instance, each run by the holder of its lease (WP-28.2).
            Arc::new(permguard_host::jobs::Jobs(Arc::new(
                permguard_host_postgres::jobs::PostgresJobs::new(database.clone(), holder()?),
            ))),
            Arc::new(consumer_runs(connected)),
            Arc::new(zone_stores(connected)),
            Arc::new(evidence(&database)),
            // The Audit Plane's store, opened for its space by its plane id.
            Arc::new(permguard_audit_plane::AuditStores {
                space: {
                    let database = database.clone();
                    Box::new(move |plane| {
                        Ok(
                            Arc::new(permguard_audit_plane::store::postgres::PostgresStore::new(
                                database.clone(),
                                plane,
                            ))
                                as Arc<dyn permguard_audit_plane::store::Store>,
                        )
                    })
                },
            }),
            // The Authority Plane's state, each store opened for its space by its plane id.
            Arc::new(permguard_authority_plane::plane::AuthorityStores {
                space: {
                    let connected = connected.clone();
                    Box::new(move |plane| authority_space(&connected, plane))
                },
                database: database.clone(),
                outage: outage.clone(),
            }),
            // The Inventory Plane's Hosts, a row each of its space by its plane id.
            Arc::new(permguard_inventory_plane::plane::InventoryStores {
                space: {
                    let database = database.clone();
                    Box::new(move |plane| {
                        Ok(Arc::new(
                            permguard_inventory_plane::hosts::postgres::PostgresHosts::new(
                                database.clone(),
                                plane,
                            ),
                        )
                            as Arc<dyn permguard_inventory_plane::hosts::HostStore>)
                    })
                },
            }),
            // The registrations: a coordinating space's registry, a row of its plane id, and the
            // Host's own enrollments and registrations, written under the Host's lease.
            Arc::new(
                permguard_host::membership::registration::store::SharedRegistrations {
                    space: {
                        let database = database.clone();
                        Box::new(move |plane| {
                            Ok(Arc::new(permguard_host_postgres::registrations::PostgresRegistrations::new(
                                database.clone(),
                                plane,
                            ))
                                as Arc<
                                    dyn permguard_host::membership::registration::registrar::RegistrationStore,
                                >)
                        })
                    },
                    host: Arc::new(
                        permguard_host_postgres::registrations::SharedRegistered::new(
                            database.clone(),
                            instance,
                        ),
                    ),
                },
            ),
        ],
    })
}

/// The stores of the Authority Plane's space `plane` in `connected`, each keyed by its plane id,
/// served only at this build's layout ([`authority_layout`]), its revision rows made where it has
/// none yet.
fn authority_space(
    connected: &Connected,
    plane: permguard_host::spaces::PlaneId,
) -> std::result::Result<
    permguard_authority_plane::plane::SpaceStores,
    permguard_authority_plane::layout::Unserved,
> {
    use permguard_authority_plane::layout::{self, Unserved};
    use permguard_authority_plane::state::postgres::{PostgresTable, open_space};
    use permguard_authority_plane::{authority, identities, identity_sources, revocations};
    use permguard_authority_plane::{successions, tokens};

    authority_layout(connected, plane, permguard_core::time::unix_now())?;
    let database = &connected.database;
    open_space(database, &plane).map_err(|error| Unserved::Unavailable(error.to_string()))?;
    Ok(permguard_authority_plane::plane::SpaceStores {
        tokens: Arc::new(tokens::postgres::PostgresTokens::new(
            database.clone(),
            plane,
        )),
        marks: Arc::new(tokens::postgres::PostgresMarks::new(
            database.clone(),
            plane,
        )),
        identities: Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                plane,
                identities::STORE,
                layout::tables::IDENTITIES,
            )
            .map_err(|error| Unserved::Unavailable(error.to_string()))?,
        ),
        moves: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            identities::MOVES,
        )),
        identity_sources: Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                plane,
                identity_sources::STORE,
                layout::tables::IDENTITY_SOURCES,
            )
            .map_err(|error| Unserved::Unavailable(error.to_string()))?,
        ),
        published: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            authority::PUBLISHED_STORE,
        )),
        plans: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            authority::PLANS_STORE,
        )),
        revocations: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            revocations::STORE,
        )),
        successions: Arc::new(PostgresTable::new(
            database.clone(),
            plane,
            successions::STORE,
        )),
    })
}

/// The key of the Authority Plane's layout manifest in the bucket: below the Host's own prefix,
/// as `host/layout/authority/MANIFEST` is below a volume's `host/` (`req1-iam-community.md`
/// Files on the volume).
pub fn authority_manifest_key() -> String {
    format!(
        "{}/{}/{}/{}",
        permguard_host::spaces::PlaneId::HOST,
        permguard_host::storage::layout::LAYOUT,
        permguard_authority_plane::layout::SUBSYSTEM,
        permguard_host::storage::layout::MANIFEST
    )
}

/// Serves the Authority Plane's store of the space `plane` only at this build's layout (SEC-055):
/// the manifest is read before anything else of it; a store that holds nothing is laid out, the
/// manifest written first; a manifest of another version, or a store holding anything without
/// one, is refused. A database whose `0001` another release set up was refused before, when the
/// backend opened (`permguard-database`, `Changed`).
pub fn authority_layout(
    connected: &Connected,
    plane: permguard_host::spaces::PlaneId,
    now: u64,
) -> std::result::Result<(), permguard_authority_plane::layout::Unserved> {
    use permguard_authority_plane::layout::{self, Unserved};
    use permguard_host::storage::layout::{LayoutManifest, MAX_RECORD_BYTES};

    let unavailable = |error: &dyn std::fmt::Display| Unserved::Unavailable(error.to_string());
    let key = authority_manifest_key();
    let read = || -> std::result::Result<Option<u16>, Unserved> {
        connected
            .bucket
            .get(&key, MAX_RECORD_BYTES)
            .map_err(|error| unavailable(&error))?
            .map(|bytes| {
                LayoutManifest::decode(&bytes)
                    .map(|manifest| manifest.version)
                    .map_err(|error| unavailable(&format!("{key} does not read: {error}")))
            })
            .transpose()
    };
    let manifest = read()?;
    // What the Authority Plane keeps of the space: a row of any store's revision raised, or a list
    // of its tokens.
    let holds_anything = || -> std::result::Result<bool, Unserved> {
        connected
            .database
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM permguard_authority_revisions
                                        WHERE plane_id = $1 AND revision > 0)
                             OR EXISTS (SELECT 1 FROM permguard_authority_lists
                                        WHERE plane_id = $1)",
                        &[&plane.as_bytes().as_slice()],
                    )?
                    .get::<_, bool>(0))
            })
            .map_err(|error| unavailable(&error))
    };
    let holds = match manifest {
        Some(_) => true,
        None => holds_anything()?,
    };
    if layout::judge(manifest, holds)? == layout::Judged::Served {
        return Ok(());
    }
    let declared = LayoutManifest {
        subsystem: layout::SUBSYSTEM.to_owned(),
        version: layout::VERSION,
        declared_at: now,
    };
    let bytes = declared.encode().map_err(|error| unavailable(&error))?;
    match connected.bucket.put_new(&key, &bytes) {
        Ok(Put::Written) => Ok(()),
        // Another instance laid it out first: what it wrote is judged as any manifest.
        Ok(Put::Exists) => layout::judge(read()?, true).map(|_| ()),
        Err(error) => Err(unavailable(&error)),
    }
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
        Arc::new(
            permguard_host_postgres::audit::PostgresTrails::new(connected.database.clone())
                .with_objects(Arc::new(connected.bucket.clone())),
        ),
        Arc::new(permguard_host_postgres::ring::PostgresRing::new(
            connected.database.clone(),
            permguard_host::keys::ring::HOST_OPERATIONS,
        )),
    )
}

/// Rotates the cursor root of the evidence store `store`, `decisions` or `events` (decision
/// X110): the issuing root becomes the previous, and the next ask mints another. Answers whether
/// the store held a root to rotate. An instance reads the roots at its start, so the servers are
/// stopped while it runs.
pub fn rotate_cursor_root(connected: &Connected, store: &str) -> Result<bool> {
    use permguard_control_plane::plane::{DECISIONS_API, EVENTS_API};

    if store != DECISIONS_API && store != EVENTS_API {
        bail!("`{store}` is no evidence store: `{DECISIONS_API}` or `{EVENTS_API}`");
    }
    // Every Control Plane space the Host's registry holds keeps its own.
    let spaces = permguard_host_postgres::host_state::SharedSpaces::read(&connected.database)
        .map_err(anyhow::Error::msg)
        .context("reading the Host's spaces")?;
    let mut rotated = false;
    for space in spaces
        .iter()
        .filter(|space| space.kind() == permguard_core::identifier::Kind::ControlPlane)
    {
        rotated |= permguard_control_plane::decisions::cursorkey::postgres::rotate(
            &connected.database,
            space.plane_id(),
            store,
        )?;
    }
    Ok(rotated)
}

/// The Control Plane's zone stores of each space it runs in: its ledgers and their archives in
/// the bucket and the database, every ref update held to its tenant's fence in its own transaction
/// (Tenants), and the fences, each under the space's plane id.
fn zone_stores(connected: &Connected) -> permguard_control_plane::plane::SharedZoneStores {
    let connected = connected.clone();
    permguard_control_plane::plane::SharedZoneStores(Box::new(move |space| {
        let (database, bucket) = (connected.database.clone(), connected.bucket.clone());
        let fences = Arc::new(crate::control_plane::PostgresFences::new(
            database.clone(),
            space,
        ));
        permguard_control_plane::plane::ZoneStores {
            ledgers: Arc::new(
                crate::control_plane::PostgresLedgers::new(database.clone(), bucket.clone(), space)
                    .with_fences(fences.clone()),
            ),
            archives: Arc::new(crate::control_plane::PostgresArchives::new(
                database, bucket, space,
            )),
            fences,
        }
    }))
}

/// The runs of each stream consumer, kept under the plane id of the space it lives in and its
/// descriptor's `type/version`.
fn consumer_runs(connected: &Connected) -> permguard_stream::engine::consumer::store::ConsumerRuns {
    let connected = connected.clone();
    permguard_stream::engine::consumer::store::ConsumerRuns(Box::new(move |space, descriptor| {
        Arc::new(crate::streams::PostgresRuns::new(
            connected.database.clone(),
            connected.bucket.clone(),
            space,
            &consumer(&descriptor.stream_type, &descriptor.version.to_string()),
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

/// The Control Plane's evidence over `database`: the cursor roots of each evidence store of its
/// space, a row each, sealed.
fn evidence(database: &Database) -> permguard_control_plane::plane::SharedEvidence {
    let database = database.clone();
    permguard_control_plane::plane::SharedEvidence {
        cursor_roots: Box::new(move |sealer, space, store| {
            Arc::new(
                permguard_control_plane::decisions::cursorkey::postgres::PostgresCursorRoots::new(
                    database.clone(),
                    sealer,
                    space,
                    store,
                ),
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_host::membership::record::{TaskType, WatchHint};

    /// A hint read back as it was sent, by another instance; the one that sent it reads nothing.
    #[test]
    fn a_hint_travels_whole_to_the_other_instances() {
        let resource = permguard_core::authz::Resource::parse(
            "plane/control/tenant/application/profile/native/zone/z1",
        )
        .expect("a resource");
        let hint = WatchHint {
            key: "ledger/l1".to_owned(),
            head: "sha256:ab".to_owned(),
            counter: 7,
        };
        let payload = hint_payload("one", TaskType::PolicyMirror, &resource, &hint);
        assert_eq!(
            hint_of(&payload, "other"),
            Some((TaskType::PolicyMirror, resource, hint))
        );
        assert_eq!(hint_of(&payload, "one"), None);
        assert_eq!(hint_of("not json", "other"), None);
    }

    /// An arrival one instance acknowledged reaches the others, sent by the relay's thread and not
    /// by the ingest that queued it; the instance that sent it hears nothing back (iteration 04,
    /// WP-33.2).
    #[test]
    fn an_arrival_reaches_the_other_instances_and_not_its_own_on_postgresql() {
        use permguard_host::composition::ArrivalRelay as _;

        let Some(server) = permguard_host_postgres::testing::server(
            "an_arrival_reaches_the_other_instances_and_not_its_own_on_postgresql",
        ) else {
            return;
        };
        let connect = || {
            Database::connect(permguard_host_postgres::testing::config(&server, None, 2))
                .expect("connects")
        };
        let one = PostgresArrivals::new(connect(), "one".to_owned());
        let other = PostgresArrivals::new(connect(), "other".to_owned());
        let hearing = |who: &PostgresArrivals| {
            let (sender, heard) = std::sync::mpsc::channel::<String>();
            let sender = std::sync::Mutex::new(sender);
            let listening = who.listen(Box::new(move |stream| {
                let _ = sender.lock().expect("held").send(stream.to_owned());
            }));
            (listening, heard)
        };
        let (_one_listening, one_heard) = hearing(&one);
        let (_other_listening, other_heard) = hearing(&other);
        // The listeners need a moment to be listening.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let started = std::time::Instant::now();
            one.send("data/decisions/ready");
            assert!(
                started.elapsed() < Duration::from_millis(50),
                "the send only queues: {:?}",
                started.elapsed()
            );
            if let Ok(stream) = other_heard.recv_timeout(Duration::from_millis(200)) {
                assert_eq!(stream, "data/decisions/ready");
                break;
            }
            assert!(std::time::Instant::now() < deadline, "never heard");
        }
        while other_heard.try_recv().is_ok() {}
        for stream in ["s1", "s2", "s1", "s3"] {
            one.send(stream);
        }
        let mut heard = std::collections::BTreeSet::new();
        while heard.len() < 3 {
            heard.insert(
                other_heard
                    .recv_timeout(Duration::from_secs(10))
                    .expect("every stream heard"),
            );
        }
        assert_eq!(
            heard,
            ["s1", "s2", "s3"].map(str::to_owned).into_iter().collect()
        );
        assert!(
            one_heard.recv_timeout(Duration::from_millis(300)).is_err(),
            "an instance does not hear itself"
        );
    }
}
