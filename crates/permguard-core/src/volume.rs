// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's storage volume as configuration states it: the top-level `storage` section.
//!
//! | Key                                 | Meaning                                                                                    |
//! | ----------------------------------- | ------------------------------------------------------------------------------------------ |
//! | `storage.backend`                   | where the process keeps its state: `files`, the default, or `postgresql-s3`                |
//! | `storage.postgresql`, `storage.s3`  | where a process on `postgresql-s3` finds its database and its bucket                       |
//! | `storage.volume.storage_class`      | the storage class the volume comes from, declared by the operator                          |
//! | `storage.volume.driver`             | the driver or provider that attaches it, declared by the operator                          |
//! | `storage.qualified`                 | the qualified tuples: the tuple, evidence, encryption mechanism, revision and `expires_at` |
//! | `storage.compatibility_mode`        | the published compatibility mode below `production`; relaxes nothing from it (TS-5)        |
//! | `storage.floors.free_bytes`         | the free bytes below which the volume is unsupported; 64 MiB by default                    |
//! | `storage.floors.free_inodes`        | the free inodes below which the volume is unsupported; 1,000 by default                    |
//! | `storage.floors.maintenance_bytes`  | within the floor, the bytes only GC and retention may use; 16 MiB, or the floor if smaller |
//! | `storage.floors.maintenance_inodes` | within the floor, the inodes only GC and retention may use; 100, or the floor if smaller   |
//! | `storage.quotas.host`               | the Host's bytes and inodes; absent is unlimited                                           |
//! | `storage.quotas.planes.<id>`        | one Plane's bytes and inodes, by Plane id; absent is unlimited                             |
//!
//! The filesystem and its version are never configured: the probe detects them. Configuration
//! states only what the process cannot see, and the qualified tuples it is compared with.

/// Where a process on `postgresql-s3` finds its database and its bucket (iteration 03, WP-28.1).
/// Secrets are named by reference, never held: the whole may be printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub postgresql_host: Option<String>,
    pub postgresql_port: Option<u16>,
    pub postgresql_database: Option<String>,
    pub postgresql_user: Option<String>,
    pub postgresql_password_ref: Option<crate::secrets::SecretRef>,
    pub postgresql_schema: Option<String>,
    /// The roots the server is verified against, as written: resolved by the configuration.
    pub postgresql_ca: Option<String>,
    pub postgresql_pool: Option<usize>,
    /// Who brings the tables to this build's versions, `auto` or `manual`, as written: by the
    /// assurance profile when not said.
    pub postgresql_migrations: Option<String>,
    /// TLS to the database, `true` unless stated `disabled`.
    pub postgresql_tls: bool,
    /// `https://host:port`, or `http://` to a loopback address in development.
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_prefix: Option<String>,
    pub s3_access_key: Option<String>,
    pub s3_secret_ref: Option<crate::secrets::SecretRef>,
    pub s3_session_token_ref: Option<crate::secrets::SecretRef>,
    pub s3_ca: Option<String>,
    /// `managed`, `kms:<key>` or `none`.
    pub s3_encryption: String,
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            postgresql_host: None,
            postgresql_port: None,
            postgresql_database: None,
            postgresql_user: None,
            postgresql_password_ref: None,
            postgresql_schema: None,
            postgresql_ca: None,
            postgresql_pool: None,
            postgresql_migrations: None,
            postgresql_tls: true,
            s3_endpoint: None,
            s3_region: None,
            s3_bucket: None,
            s3_prefix: None,
            s3_access_key: None,
            s3_secret_ref: None,
            s3_session_token_ref: None,
            s3_ca: None,
            s3_encryption: "managed".to_owned(),
        }
    }
}

impl Connection {
    /// The database's port: `5432` when none is said.
    pub fn postgresql_port(&self) -> u16 {
        self.postgresql_port.unwrap_or(5432)
    }

    /// The connections kept open at most: `16` when none is said.
    pub fn postgresql_pool(&self) -> usize {
        self.postgresql_pool.unwrap_or(16)
    }
}

/// Where a process keeps its durable state (iteration 03, decisions E1 and E7): chosen per
/// process, files when nothing is said. The Planes of one process share it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Backend {
    /// The volume of this document: the file backend.
    #[default]
    Files,
    /// PostgreSQL and S3 together: the records in the database, the objects and the evidence
    /// in the bucket. Its name says both, since it needs both.
    PostgresqlS3,
}

impl Backend {
    /// The name a configuration writes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::PostgresqlS3 => "postgresql-s3",
        }
    }

    /// Whether the process keeps a volume: what a claim, a probe, a quota measured from
    /// directories, a backup, a restore and a migration act on.
    pub fn has_volume(self) -> bool {
        self == Self::Files
    }
}

impl std::str::FromStr for Backend {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "files" => Ok(Self::Files),
            "postgresql-s3" => Ok(Self::PostgresqlS3),
            other => Err(format!(
                "`{other}` is no storage backend: it is `files` or `postgresql-s3`"
            )),
        }
    }
}

/// Why an operation that acts on a volume is refused by a process whose backend keeps none
/// (decisions E5 and E19), answered with [`crate::codes::storage::BACKEND_UNSUPPORTED`]: `what`
/// names the operation, as `a backup`.
pub fn unsupported(backend: Backend, what: &str) -> String {
    format!(
        "{what} acts on a volume, and this process keeps its state on the `{}` backend, which \
         has none: the database's and the bucket's own mechanisms are the procedure",
        backend.as_str()
    )
}

/// [`unsupported`], as a command says it: the stable code first.
pub fn unsupported_command(backend: Backend, what: &str) -> String {
    format!(
        "{}: {}",
        crate::codes::storage::BACKEND_UNSUPPORTED,
        unsupported(backend, what)
    )
}

/// The free bytes below which a volume is unsupported, unless configuration says otherwise.
pub const DEFAULT_FREE_BYTES: u64 = 64 * 1024 * 1024;

/// The free inodes below which a volume is unsupported, unless configuration says otherwise.
pub const DEFAULT_FREE_INODES: u64 = 1_000;

/// Within the floor, the bytes only maintenance writers may use, unless configuration says
/// otherwise.
pub const DEFAULT_MAINTENANCE_BYTES: u64 = 16 * 1024 * 1024;

/// Within the floor, the inodes only maintenance writers may use, unless configuration says
/// otherwise.
pub const DEFAULT_MAINTENANCE_INODES: u64 = 100;

/// A storage class, driver, filesystem and version: what a qualification is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Tuple {
    pub storage_class: String,
    pub driver: String,
    pub filesystem: String,
    pub version: String,
}

/// A tuple whose crash and forced-takeover tests are recorded as deployment evidence.
///
/// From `production` the record also proves encryption at rest (TS-5): the mechanism, the
/// evidence's revision and when the evidence expires are required, and an expired record is stale.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QualifiedTuple {
    pub tuple: Tuple,
    /// Where the evidence is recorded: a document, a ticket, a report.
    pub evidence: String,
    /// The encryption-at-rest mechanism the evidence proves: a provider's KMS, dm-crypt, a
    /// self-encrypting drive.
    pub encryption: Option<String>,
    /// The evidence's revision.
    pub revision: Option<String>,
    /// When the evidence stops proving anything, in seconds since the epoch.
    pub expires_at: Option<i64>,
}

/// The safety floors of the volume.
///
/// Ordinary writers never take free space below `free_bytes` and `free_inodes`, the emergency
/// floor. Maintenance writers — garbage collection, retention, the audit of their own action — may
/// use the floor down to `maintenance_bytes` and `maintenance_inodes`, which stay free whatever
/// happens, so a deletion can always write its anchor and its audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floors {
    pub free_bytes: u64,
    pub free_inodes: u64,
    pub maintenance_bytes: u64,
    pub maintenance_inodes: u64,
}

impl Default for Floors {
    fn default() -> Self {
        Self {
            free_bytes: DEFAULT_FREE_BYTES,
            free_inodes: DEFAULT_FREE_INODES,
            maintenance_bytes: DEFAULT_MAINTENANCE_BYTES,
            maintenance_inodes: DEFAULT_MAINTENANCE_INODES,
        }
    }
}

/// A quota: the bytes and inodes a scope may hold; `None` is unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limit {
    pub bytes: Option<u64>,
    pub inodes: Option<u64>,
}

/// The quotas configuration states: the Host's and each Plane's. Resource, stream and upload
/// session quotas come from the subsystem that owns them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quotas {
    pub host: Limit,
    pub planes: std::collections::BTreeMap<String, Limit>,
}

/// The `storage` section, read and validated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VolumeConfig {
    /// The storage class the operator declares, when it does.
    pub storage_class: Option<String>,
    /// The driver the operator declares, when it does.
    pub driver: Option<String>,
    pub qualified: Vec<QualifiedTuple>,
    /// Published by discovery and `host status` whenever it is on.
    pub compatibility_mode: bool,
    pub floors: Floors,
    pub quotas: Quotas,
}

/// What discovery and `host status` publish of the volume (TS-5): the qualification and the
/// evidence id, and nothing else — never the provider, the mechanism or anything secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageReport {
    /// `qualified`, `compatibility_mode` or `unqualified`.
    pub qualification: String,
    /// The evidence id of a qualified volume.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub evidence: Option<String>,
}
