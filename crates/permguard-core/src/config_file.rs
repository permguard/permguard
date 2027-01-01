// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! ConfigFile class: reads and parses the YAML configuration file named on the command line.
//!
//! The binary never looks for a configuration file on its own. The path always arrives as the
//! positional argument of the invocation, so a container or orchestrator supplies its own default
//! through the command it runs.
//!
//! Sections this crate does not know about are kept, not rejected: a build that adds capabilities
//! claims its own sections by name and reads them back with [`ConfigFile::section`]. Whatever nobody
//! claims is reported by [`ConfigFile::reject_unknown_sections`], so a typo is still an error.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_norway::Value;

use crate::config::experimental_setting_key;
use crate::config::{
    DEFAULT_TELEMETRY_ADDR, SETTING_ADMIN_ADDR, SETTING_ADMIN_PEER_SESSIONS,
    SETTING_ADMIN_PUBLIC_URL, SETTING_ADMIN_TLS_CERT, SETTING_ADMIN_TLS_CLIENT_AUTH,
    SETTING_ADMIN_TLS_KEY, SETTING_ADMIN_TLS_MIN_VERSION, SETTING_ASSURANCE_ADDED_CONTROLS,
    SETTING_ASSURANCE_PROFILE, SETTING_AUDIT_CHECKPOINTS_MAX_LAG, SETTING_AUDIT_PSEUDONYM_ENABLED,
    SETTING_AUDIT_PSEUDONYM_KEY_REF, SETTING_AUDIT_PSEUDONYM_KEY_VERSION, SETTING_AUDIT_REFUSALS,
    SETTING_AUDIT_RETENTION, SETTING_AUDIT_RETENTION_SECURITY, SETTING_AUDIT_SHIP_MAX_LAG,
    SETTING_AUDIT_SINK, SETTING_AUTOGENERATE, SETTING_BACKUP_DESTRUCTION,
    SETTING_BACKUP_ENCRYPTION_PROFILE, SETTING_BACKUP_RECOVERY_KEY, SETTING_BACKUP_RECOVERY_KEY_ID,
    SETTING_BACKUP_RETENTION, SETTING_DEVELOPMENT_MODE, SETTING_DUAL_CONTROL_APPROVAL_TTL,
    SETTING_HOST_COORDINATOR_ENDPOINTS, SETTING_HOST_IDENTITY_SUITE, SETTING_HOST_IDENTITY_WITNESS,
    SETTING_HOST_IDENTITY_WITNESS_FILE, SETTING_HOST_NAMESPACE, SETTING_HOST_TRUST, SETTING_ISSUER,
    SETTING_KEYS_CUSTODY, SETTING_KEYS_ENABLED, SETTING_KEYS_IDENTITY_CUSTODY,
    SETTING_KEYS_KEK_PROVIDER, SETTING_KEYS_KEK_REF, SETTING_KEYS_KEK_VERSION,
    SETTING_KEYS_KMS_ADDRESS, SETTING_KEYS_KMS_CA, SETTING_KEYS_KMS_MOUNT,
    SETTING_KEYS_KMS_TOKEN_REF, SETTING_KEYS_MAINTENANCE_INTERVAL, SETTING_KEYS_OPERATIONS_CUSTODY,
    SETTING_KEYS_PKCS11_MODULE, SETTING_KEYS_PKCS11_PIN_REF, SETTING_KEYS_PKCS11_TOKEN_LABEL,
    SETTING_KEYS_PREVIOUS_KEK_REF, SETTING_KEYS_PREVIOUS_KEK_VERSION, SETTING_KEYS_PUBLISH_AHEAD,
    SETTING_KEYS_RETAIN, SETTING_KEYS_ROTATE_EVERY, SETTING_KEYS_TOKENS_CUSTODY,
    SETTING_LIMITS_BODY_BYTES, SETTING_LIMITS_CONCURRENT_REQUESTS,
    SETTING_LIMITS_CONNECTION_LIFETIME, SETTING_LIMITS_CONNECTIONS,
    SETTING_LIMITS_CONNECTIONS_PER_PEER, SETTING_LIMITS_HANDSHAKE_TIMEOUT,
    SETTING_LIMITS_HEADER_BYTES, SETTING_LIMITS_HEADER_FIELDS, SETTING_LIMITS_HEADER_TIMEOUT,
    SETTING_LIMITS_INFLIGHT_BODY_BYTES, SETTING_LIMITS_PEER_EXEMPT, SETTING_LIMITS_REQUEST_TIMEOUT,
    SETTING_LIMITS_WRITE_STALL_TIMEOUT, SETTING_LOG_FORMAT, SETTING_LOG_LEVEL,
    SETTING_MEMBERSHIP_APPRAISAL_CONTROLS, SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING,
    SETTING_NOTP_COMPRESSION, SETTING_NOTP_LEDGER_QUOTA_BYTES, SETTING_NOTP_MAX_BATCH_BYTES,
    SETTING_NOTP_MAX_BATCH_OBJECTS, SETTING_NOTP_MAX_PUSH_BYTES, SETTING_NOTP_MAX_PUSH_OBJECTS,
    SETTING_NOTP_TRANSFER_TTL, SETTING_OTEL_ENABLED, SETTING_OTEL_ENDPOINT,
    SETTING_OTEL_HEADERS_REF, SETTING_OTEL_SAMPLE_RATE, SETTING_OTEL_TLS_CA, SETTING_OTEL_TLS_CERT,
    SETTING_OTEL_TLS_KEY, SETTING_PUBLIC_DISCLOSE_BUILD, SETTING_PUBLIC_ERROR_DETAIL,
    SETTING_PUBLIC_GRPC_ADDR, SETTING_PUBLIC_GRPC_ENABLED, SETTING_PUBLIC_HTTP_ADDR,
    SETTING_PUBLIC_HTTP_ENABLED, SETTING_PUBLIC_PATH_PREFIX, SETTING_PUBLIC_TLS_CERT,
    SETTING_PUBLIC_TLS_CLIENT_AUTH, SETTING_PUBLIC_TLS_KEY, SETTING_PUBLIC_TLS_MIN_VERSION,
    SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM, SETTING_PUBLIC_TRUSTED_PROXIES,
    SETTING_SECRETS_COORDINATOR_ROOT_REF, SETTING_SECRETS_DIRECTORY, SETTING_SECRETS_ENV_PREFIX,
    SETTING_SECRETS_PROVIDER, SETTING_SECRETS_ZONE_KEY_VERSION, SETTING_SHUTDOWN_DEREGISTER_DELAY,
    SETTING_SHUTDOWN_DRAIN_TIMEOUT, SETTING_SHUTDOWN_RECOVER_DRAIN, SETTING_SHUTDOWN_TIMEOUT,
    SETTING_STREAM_ACKNOWLEDGED_RETENTION, SETTING_STREAM_CURSOR_TTL, SETTING_STREAM_SHIP_LINGER,
    SETTING_TELEMETRY_ADDR, SETTING_TELEMETRY_PUBLIC_URL, SETTING_TELEMETRY_TLS_CERT,
    SETTING_TELEMETRY_TLS_KEY, SETTING_TELEMETRY_TLS_MIN_VERSION, SETTING_TIME_MAX_CLOCK_SKEW,
    SETTING_TLS_RELOAD, SETTING_TLS_RELOAD_INTERVAL, SETTING_WORKING_DIR,
};
use crate::config::{
    HOST_CREDENTIAL, SETTING_AUDIT_CHECKPOINT_INTERVAL, SETTING_AUDIT_HOST_DEAD_AFTER,
    SETTING_AUDIT_QUARANTINE_HOST_QUOTA, SETTING_AUDIT_QUARANTINE_QUOTA,
    SETTING_AUDIT_QUARANTINE_RETENTION, SETTING_AUDIT_SHIP_INTERVAL, SETTING_DPOP_JTI_CACHE,
    SETTING_DPOP_JTI_PER_PRINCIPAL, SETTING_DPOP_NONCE_LIFETIME, SETTING_INVENTORY_HOST_DEAD_AFTER,
    SETTING_INVENTORY_REPORT_INTERVAL, SETTING_PEER_ADDR, SETTING_PEER_PUBLIC_URL,
    SETTING_PLATFORM_ANCHOR, SETTING_PLATFORM_IDENTIFIER, SETTING_PLATFORM_REFRESH,
    SETTING_PLATFORM_URL, SETTING_REVOCATION_MAX_STALENESS, SETTING_REVOCATION_REFRESH,
    SETTING_TENANTS_FENCE_ACK_TIMEOUT,
};

/// The section names this crate parses into typed settings.
const KNOWN_SECTIONS: [&str; 21] = [
    "public",
    "host",
    "telemetry",
    "admin",
    "tls",
    "limits",
    "log",
    "shutdown",
    "time",
    "assurance",
    "operations",
    "notp",
    "experimental",
    "platform",
    "credential",
    "peer",
    "revocation",
    "dpop",
    "tenants",
    "audit",
    "inventory",
];

/// The parsed contents of a Permguard configuration file.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
pub struct ConfigFile {
    /// The directory relative paths resolve against. Defaults to the process's working directory.
    #[serde(default)]
    working_dir: Option<String>,
    /// Whether the server may create material it was not given. False unless said otherwise.
    #[serde(default)]
    autogenerate: Option<String>,
    /// Whether this deployment is somebody's laptop. False unless said otherwise.
    #[serde(default)]
    development_mode: Option<String>,
    #[serde(default)]
    public: PublicSection,
    /// The Server Host operations surface. `host` is the name; `telemetry` is accepted as the
    /// older spelling of the same section, because a file that predates the rename is a file
    /// somebody still has.
    #[serde(default, alias = "telemetry")]
    host: TelemetrySection,
    #[serde(default)]
    admin: AdminSection,
    #[serde(default)]
    tls: TransportSection,
    #[serde(default)]
    limits: LimitsSection,
    #[serde(default)]
    log: LogSection,
    #[serde(default)]
    shutdown: ShutdownSection,
    #[serde(default)]
    time: TimeSection,
    /// The assurance profile and the higher controls switched on (WP-2.8).
    #[serde(default)]
    assurance: AssuranceSection,
    /// What this Host asks of the members it coordinates (WP-4.2).
    #[serde(default)]
    membership: MembershipSection,
    /// The record-keeping subsystem — the keys that seal a trail, the trail itself, and the secret
    /// that pseudonymises it: the server's own.
    #[serde(default)]
    operations: OperationsSection,
    /// The NOTP transfer bounds of the git-like store the control plane serves.
    #[serde(default)]
    notp: NotpSection,
    /// Contracts this build carries whose wire and replication shapes have not yet proven stable.
    ///
    /// A block rather than scattered flags, so what is provisional is visible in one place and a
    /// deployment can see everything it has opted into at once.
    #[serde(default)]
    experimental: ExperimentalSection,
    /// The partition's Platform Plane, the one every space of this Host reads (target).
    #[serde(default)]
    platform: PlatformSection,
    /// The Host's own credential (target).
    #[serde(default)]
    credential: crate::credential::CredentialSection,
    /// The Host's Peer API listener (target).
    #[serde(default)]
    peer: PeerSection,
    /// How fresh the status lists and keys a Plane holds stay (target).
    #[serde(default)]
    revocation: RevocationSection,
    /// The DPoP proofs a replica accepts on its TLS listeners (target).
    #[serde(default)]
    dpop: DpopSection,
    /// A Control Plane's tenant fences (target).
    #[serde(default)]
    tenants: TenantsSection,
    /// Shipping to the Audit Plane, and the Audit Plane's own bounds (target).
    #[serde(default)]
    audit: AuditPlaneSection,
    /// Reporting to the Inventory Plane, and the Inventory Plane's own bounds (target).
    #[serde(default)]
    inventory: InventoryPlaneSection,
    /// The Host's storage volume: what the operator declares about it, the qualified tuples, the
    /// compatibility mode and the safety floors. Structured, so carried from the file only; read
    /// with [`ConfigFile::volume`].
    #[serde(default)]
    storage: StorageSection,
    /// The service objectives the deployment declares (TS-5): structured, carried from the file
    /// only, read with [`ConfigFile::objectives`].
    #[serde(default)]
    objectives: crate::objectives::ObjectivesSection,
    /// Sections outside the typed ones, kept verbatim for whoever claims them.
    #[serde(flatten)]
    sections: BTreeMap<String, Value>,
}

/// The top-level `storage` section, as the file writes it.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageSection {
    /// `files` or `postgresql-s3`; absent means `files`.
    #[serde(default)]
    backend: Option<String>,
    #[serde(default)]
    volume: VolumeSection,
    #[serde(default)]
    qualified: Vec<QualifiedSection>,
    #[serde(default, alias = "compatibilityMode")]
    compatibility_mode: Option<String>,
    #[serde(default)]
    floors: FloorsSection,
    #[serde(default)]
    quotas: QuotasSection,
    /// Where a process on `postgresql-s3` finds its database (iteration 03, WP-28.1).
    #[serde(default)]
    postgresql: PostgresqlSection,
    /// Where a process on `postgresql-s3` finds its bucket (iteration 03, WP-28.1).
    #[serde(default)]
    s3: S3Section,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PostgresqlSection {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<NumberValue>,
    #[serde(default)]
    database: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    password_ref: Option<String>,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    ca: Option<String>,
    #[serde(default)]
    pool: Option<NumberValue>,
    #[serde(default)]
    migrations: Option<String>,
    #[serde(default)]
    tls: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct S3Section {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    access_key: Option<String>,
    #[serde(default)]
    secret_ref: Option<String>,
    #[serde(default)]
    session_token_ref: Option<String>,
    #[serde(default)]
    ca: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
}

/// A number the file may write bare or quoted.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum NumberValue {
    Number(u64),
    Text(String),
}

impl NumberValue {
    fn as_setting_value(&self) -> String {
        match self {
            Self::Number(value) => value.to_string(),
            Self::Text(value) => value.clone(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotasSection {
    #[serde(default)]
    host: LimitSection,
    #[serde(default)]
    planes: BTreeMap<String, LimitSection>,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitSection {
    #[serde(default)]
    bytes: Option<String>,
    #[serde(default)]
    inodes: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeSection {
    #[serde(default, alias = "storageClass")]
    storage_class: Option<String>,
    #[serde(default)]
    driver: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct QualifiedSection {
    #[serde(alias = "storageClass")]
    storage_class: String,
    driver: String,
    filesystem: String,
    version: String,
    evidence: String,
    /// The encryption-at-rest mechanism the evidence proves (TS-5).
    #[serde(default)]
    encryption: Option<String>,
    /// The evidence's revision (TS-5).
    #[serde(default)]
    revision: Option<String>,
    /// When the evidence stops proving anything, RFC 3339 (TS-5).
    #[serde(default, alias = "expiresAt")]
    expires_at: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct FloorsSection {
    #[serde(default, alias = "freeBytes")]
    free_bytes: Option<String>,
    #[serde(default, alias = "freeInodes")]
    free_inodes: Option<String>,
    #[serde(default, alias = "maintenanceBytes")]
    maintenance_bytes: Option<String>,
    #[serde(default, alias = "maintenanceInodes")]
    maintenance_inodes: Option<String>,
}

/// Listener addresses for the user-facing public surface.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicSection {
    #[serde(default)]
    http: Option<EndpointSection>,
    #[serde(default)]
    grpc: Option<EndpointSection>,
    /// Whether `/version` and gRPC `GetInfo` say which build this is. On by default; a deployment
    /// that would rather not hand fingerprinting material to whoever can open a socket says false.
    #[serde(default)]
    disclose_build: Option<String>,
    /// How much an error says about the inside: `full` or `minimal`. Unset, development mode decides.
    #[serde(default)]
    error_detail: Option<String>,
    /// The public URL this deployment is reached at. Stated, never inferred from a proxy header.
    /// When it carries a path, it is what the surface's mount prefix is derived from. The server issues nothing, so this is
    /// a public *address*, not a token issuer.
    #[serde(default)]
    url: Option<String>,
    /// Where the surface is mounted. Empty — the root — unless a proxy forwards a path unstripped.
    #[serde(default)]
    path_prefix: Option<String>,
    /// The proxies a public listener reads a forwarded client from, in CIDR notation
    /// (Iteration 06, D12).
    #[serde(default)]
    trusted_proxies: Option<Vec<String>>,
    #[serde(default)]
    tls: TlsSection,
}

/// One public protocol surface. A bare string is the legacy spelling for `addr`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum EndpointSection {
    Addr(String),
    Settings(EndpointSettings),
}

impl EndpointSection {
    fn enabled(&self) -> Option<String> {
        match self {
            Self::Addr(_) => None,
            Self::Settings(settings) => settings
                .enabled
                .as_ref()
                .map(EndpointValue::as_setting_value),
        }
    }

    fn addr(&self) -> Option<String> {
        match self {
            Self::Addr(addr) => Some(addr.clone()),
            Self::Settings(settings) => settings.addr.clone(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointSettings {
    #[serde(default)]
    enabled: Option<EndpointValue>,
    #[serde(default)]
    addr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum EndpointValue {
    Bool(bool),
    Text(String),
}

impl EndpointValue {
    fn as_setting_value(&self) -> String {
        match self {
            Self::Bool(value) => value.to_string(),
            Self::Text(value) => value.clone(),
        }
    }
}

/// The certificate a surface presents, and whether it demands one back.
///
/// `client_auth: credential` is the line that turns TLS into mTLS (`req1-iam-community.md`
/// Configure a listener). It is offered on the surfaces where a client has a key to prove, and left
/// out of the telemetry section entirely: a scrape and a kubelet probe have none.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSection {
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
    /// `none` (TLS, the default) or `credential` (mTLS).
    #[serde(default)]
    client_auth: Option<String>,
    #[serde(default)]
    min_version: Option<String>,
    /// An ingress or a mesh sidecar terminates TLS in front of the surface (WP-2.11): read on the
    /// public surface only; the Operations API never serves behind one.
    #[serde(default)]
    terminated_upstream: Option<String>,
}

/// How transport material is treated while the server runs, across every surface at once.
///
/// Not per surface, because the cadence at which files are re-read is a property of the deployment
/// rather than of any one listener, and three copies of it would only ever be three chances to set
/// two of them.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransportSection {
    #[serde(default)]
    reload: Option<String>,
    #[serde(default)]
    reload_interval: Option<String>,
}

/// What a surface refuses to spend on any one client.
///
/// Values are kept as text and read as types by `Config`, so an unreadable one is reported the same
/// way whether it came from here, the environment or the command line.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsSection {
    #[serde(default)]
    connections: Option<String>,
    #[serde(default)]
    connections_per_peer: Option<String>,
    #[serde(default)]
    peer_exempt: Option<Vec<String>>,
    #[serde(default)]
    connection_lifetime: Option<String>,
    #[serde(default)]
    write_stall_timeout: Option<String>,
    #[serde(default)]
    concurrent_requests: Option<String>,
    #[serde(default)]
    request_timeout: Option<String>,
    #[serde(default)]
    handshake_timeout: Option<String>,
    #[serde(default)]
    header_timeout: Option<String>,
    #[serde(default)]
    header_bytes: Option<String>,
    #[serde(default)]
    header_fields: Option<String>,
    #[serde(default)]
    body_bytes: Option<String>,
    /// How many body bytes one surface holds in flight at once (BUG-0056).
    #[serde(default)]
    inflight_body_bytes: Option<String>,
}

/// The record-keeping subsystem: the ring that seals a trail, the trail, and the pseudonym secret.
///
/// One block at the top level, the server's own.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationsSection {
    #[serde(default)]
    keys: KeysSection,
    #[serde(default)]
    audit: AuditSection,
    #[serde(default)]
    secrets: SecretsSection,
    /// The Host's evidence streams (WP-5.5).
    #[serde(default)]
    streams: StreamsSection,
    /// What every snapshot manifest binds of the deployment's backups (WP-7.8).
    #[serde(default)]
    backup: BackupSection,
    /// The two-person rule on the Host's plans (BUG-0099).
    #[serde(default)]
    dual_control: DualControlSection,
}

/// The two-person rule on the Host's plans (BUG-0099).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct DualControlSection {
    /// How long an approval stands before the run needs a fresh one.
    #[serde(default)]
    approval_ttl: Option<String>,
}

/// What every snapshot manifest binds of the deployment's backups (WP-7.8): non-secret labels.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupSection {
    /// The id of the recovery key backups are encrypted under.
    #[serde(default)]
    recovery_key_id: Option<String>,
    /// The backups' encryption profile.
    #[serde(default)]
    encryption_profile: Option<String>,
    /// The recovery key, by secret reference (TS-5).
    #[serde(default)]
    recovery_key: Option<String>,
    /// How long a backup is kept (TS-5).
    #[serde(default)]
    retention: Option<String>,
    /// The evidence id of the tested destruction procedure (TS-5).
    #[serde(default)]
    destruction: Option<String>,
}

/// The Host's evidence streams (WP-5.5).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamsSection {
    /// How long a read cursor is valid after it is issued.
    #[serde(default)]
    cursor_ttl: Option<String>,
    /// How long a producer keeps a batch after every required coordinator acknowledged it
    /// (WP-7.9b).
    #[serde(default)]
    acknowledged_retention: Option<String>,
    /// How long the shipper lingers after an append before it ships (iteration 04).
    #[serde(default)]
    ship_linger: Option<String>,
}

/// The keys this deployment signs with and publishes.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysSection {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    publish_ahead: Option<String>,
    #[serde(default)]
    rotate_every: Option<String>,
    #[serde(default)]
    retain: Option<String>,
    #[serde(default)]
    maintenance_interval: Option<String>,
    /// Where the rings' private keys are held (WP-3.2).
    #[serde(default)]
    custody: Option<String>,
    /// What holds the key-encryption key of the `file` custody.
    #[serde(default)]
    kek_provider: Option<String>,
    #[serde(default)]
    kek_ref: Option<String>,
    #[serde(default)]
    kek_version: Option<String>,
    #[serde(default)]
    previous_kek_ref: Option<String>,
    #[serde(default)]
    previous_kek_version: Option<String>,
    /// A ring's custody when it differs: `host.identity` and `host.operations`.
    #[serde(default)]
    rings: RingsSection,
    #[serde(default)]
    kms: KmsSection,
    #[serde(default)]
    pkcs11: Pkcs11Section,
}

/// The rings whose custody may differ from the Host's (WP-3.2).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RingsSection {
    #[serde(default, rename = "host.identity")]
    identity: RingCustodySection,
    #[serde(default, rename = "host.operations")]
    operations: RingCustodySection,
    #[serde(default, rename = "authority.tokens")]
    tokens: RingCustodySection,
}

/// One ring's custody.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RingCustodySection {
    #[serde(default)]
    custody: Option<String>,
}

/// The Vault Transit the `kms` custody reaches (WP-3.2).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct KmsSection {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    mount: Option<String>,
    #[serde(default)]
    token_ref: Option<String>,
    #[serde(default)]
    ca: Option<String>,
}

/// The PKCS#11 token the `pkcs11` custody uses (WP-3.2).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pkcs11Section {
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    token_label: Option<String>,
    #[serde(default)]
    pin_ref: Option<String>,
}

/// The certificate the telemetry surface presents. No client authority, on purpose.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryTlsSection {
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    min_version: Option<String>,
}

/// The Host identity (WP-2.2).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentitySection {
    /// The suite a newly provisioned identity key takes.
    #[serde(default)]
    suite: Option<String>,
    /// The external witness `permguard host identity provision` printed.
    #[serde(default)]
    witness: Option<String>,
    /// A file holding that witness, read at start.
    #[serde(default)]
    witness_file: Option<String>,
}

/// One `host.coordinator_endpoints[]` entry (WP-28.7): where a coordinator is reached besides
/// the address its memberships name.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct CoordinatorEndpointsSection {
    host_id: String,
    endpoints: Vec<String>,
}

/// Listener address for the telemetry surface.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetrySection {
    #[serde(default)]
    addr: Option<String>,
    /// What the Host is, `federated` or `unfederated` (`req1-iam-community.md` Trust: federated or
    /// unfederated).
    #[serde(default)]
    trust: Option<String>,
    /// The org, partition and region an unfederated Host runs in.
    #[serde(default)]
    namespace: Option<String>,
    /// Where the Host surface is reachable from outside, when that is not where it binds.
    #[serde(default)]
    public_url: Option<String>,
    /// The Host identity: its key's suite and its external witness (WP-2.2).
    #[serde(default)]
    identity: IdentitySection,
    /// Where each coordinator is reached besides its memberships' address (WP-28.7).
    #[serde(default)]
    coordinator_endpoints: Vec<CoordinatorEndpointsSection>,
    #[serde(default)]
    tls: TelemetryTlsSection,
    /// OTLP trace export: off unless the file says otherwise.
    #[serde(default)]
    otel: OtelSection,
    /// The grants anybody holds without a token, declared here and never journaled; read with
    /// [`ConfigFile::host_auth`].
    #[serde(default)]
    authz: AuthzSection,
}

/// The `host.authz` block: the public grants.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthzSection {
    #[serde(default)]
    public: Vec<PublicGrantSection>,
}

/// One `host.authz.public[]` entry.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicGrantSection {
    operations: Vec<String>,
    selector: String,
    #[serde(default)]
    resource_types: Vec<String>,
}

/// Where spans go, when they go anywhere.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct OtelSection {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    sample_rate: Option<String>,
    /// How an `https://` collector is verified, and the certificate shown to it.
    #[serde(default)]
    tls: OtelTlsSection,
    /// The reference, in the secret store, of the headers sent to the collector.
    #[serde(default)]
    headers_ref: Option<String>,
}

/// The `host.otel.tls` block (`req4-egress-proxy-otlp-tls.md` Part 1): the collector's CA
/// certificates, alone, and a client certificate with its key.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct OtelTlsSection {
    #[serde(default)]
    ca: Option<String>,
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

/// Listener address for the administrative surface.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminSection {
    #[serde(default)]
    addr: Option<String>,
    /// Where the Operations API is reachable from outside, when that is not where it binds.
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    tls: TlsSection,
    /// Removed: read only so a file that still names it is refused at start with what replaces
    /// it, the Peer API's own listener, `peer.addr`.
    #[serde(default)]
    peer_sessions: Option<String>,
}

/// How much the build says, and in what shape.
///
/// The values are kept as text here and read as types by `Config`, so an unreadable one is reported
/// with the same wording whether it came from this file, the environment, or the command line.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogSection {
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

/// Where secret material is resolved from.
///
/// Nothing in this section is itself a secret: it says where to look, and the store says what is
/// there.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretsSection {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    directory: Option<String>,
    #[serde(default)]
    env_prefix: Option<String>,
    /// Removed: read only so a file that still names it is refused at start with what replaces
    /// it, each Control Plane's space minting the zone root of each tenant.
    #[serde(default)]
    coordinator_root_ref: Option<String>,
    /// The version of the zone keys, `vN` (WP-3.3).
    #[serde(default)]
    zone_key_version: Option<String>,
}

/// The assurance profile (WP-2.8).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssuranceSection {
    /// `development`, `production` or `regulated`; absent means `production`.
    #[serde(default)]
    profile: Option<String>,
    /// Controls of a higher profile switched on, by name.
    #[serde(default)]
    added_controls: Vec<String>,
}

/// What this Host asks of the members it coordinates.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipSection {
    #[serde(default)]
    appraisal: AppraisalSection,
}

/// The appraisal policy (WP-4.2): the least evidence class each control needs, and the longest a
/// binding lasts.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppraisalSection {
    /// Control name to evidence class: `declared`, `operator-approved` or `attested`.
    #[serde(default)]
    controls: BTreeMap<String, String>,
    #[serde(default)]
    max_binding: Option<String>,
}

/// How long the server is given to put itself away.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShutdownSection {
    #[serde(default)]
    timeout: Option<String>,
    /// How long the drain may take inside `timeout` (WP-2.7).
    #[serde(default)]
    drain_timeout: Option<String>,
    /// How long the listeners keep serving after readiness goes false, inside `drain_timeout`.
    #[serde(default)]
    deregister_delay: Option<String>,
    /// A recovery drain run (TD-2).
    #[serde(default)]
    recover_drain: Option<String>,
}

/// The Host's `platform` block (target): the Platform Plane every space reads.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformSection {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    anchor: Option<String>,
    #[serde(default)]
    refresh: Option<String>,
}

/// The Host's Peer API listener (target): other Hosts and their Planes reach every space there.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerSection {
    #[serde(default)]
    addr: Option<String>,
    #[serde(default)]
    public_url: Option<String>,
}

/// The revocation bounds every Plane keeps (target).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationSection {
    #[serde(default)]
    refresh: Option<String>,
    #[serde(default)]
    max_staleness: Option<String>,
}

/// The DPoP bounds of a replica (target).
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct DpopSection {
    #[serde(default)]
    nonce_lifetime: Option<String>,
    #[serde(default)]
    jti_cache: Option<NumberValue>,
    #[serde(default)]
    jti_per_principal: Option<NumberValue>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantsSection {
    #[serde(default)]
    fence: FenceSection,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceSection {
    #[serde(default)]
    ack_timeout: Option<String>,
}

/// `audit` (target): how a Host ships to its Audit Plane, and the bounds an Audit Plane keeps.
/// Which Audit Plane is never here: the Platform Plane names it, so any other member, an address
/// or an identifier, is refused naming `platform` ([`ConfigFile::check_shape`]).
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
struct AuditPlaneSection {
    #[serde(default)]
    ship_interval: Option<String>,
    #[serde(default)]
    checkpoint_interval: Option<String>,
    #[serde(default)]
    host_dead_after: Option<String>,
    #[serde(default)]
    quarantine: QuarantineSection,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineSection {
    #[serde(default)]
    retention: Option<String>,
    #[serde(default)]
    host_quota: Option<String>,
    #[serde(default)]
    quota: Option<String>,
}

/// `inventory` (target): how a Host reports to its Inventory Plane, and when the Inventory Plane
/// holds a Host dead. Which Inventory Plane is never here, as for `audit`.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
struct InventoryPlaneSection {
    #[serde(default)]
    report_interval: Option<String>,
    #[serde(default)]
    host_dead_after: Option<String>,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

/// The Host's clock guard (WP-2.12).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeSection {
    /// The largest backward step of the wall clock tolerated before a clock anomaly.
    #[serde(default)]
    max_clock_skew: Option<String>,
}

/// Contracts whose wire and replication shapes have not yet proven stable, by runtime name.
///
/// A map rather than a field per runtime. Which runtimes are provisional is decided by the
/// languages a build carries — each declares itself — so a struct naming them here would have to be
/// edited whenever one is added or graduated, and a deployment opting into a runtime this file did
/// not know about would be refused for the wrong reason.
///
/// A name this build does not carry is not rejected here: the file layer only reads. The startup
/// check reports it, where the list of compiled-in languages is actually available.
type ExperimentalSection = std::collections::BTreeMap<String, ExperimentalRuntimeSection>;

/// Whether this deployment serves one experimental runtime's partitions.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExperimentalRuntimeSection {
    #[serde(default)]
    enabled: Option<String>,
}

/// The NOTP transfer bounds: batch sizes advertised per negotiate, push
/// delta caps, and the per-ledger storage quota.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotpSection {
    #[serde(default)]
    max_batch_bytes: Option<String>,
    #[serde(default)]
    max_batch_objects: Option<String>,
    #[serde(default)]
    max_push_objects: Option<String>,
    #[serde(default)]
    max_push_bytes: Option<String>,
    #[serde(default)]
    ledger_quota_bytes: Option<String>,
    /// How long a transfer session stays open: `15m` by default, at most `1h`.
    #[serde(default)]
    transfer_ttl: Option<String>,
    /// Wire compression of NOTP batches: `deflate` (default) or `none`.
    #[serde(default)]
    compression: Option<String>,
}

/// How the audit trail treats the people it records.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSection {
    /// Where the trail is written: into the log stream, or into files of its own.
    #[serde(default)]
    sink: Option<String>,
    #[serde(default)]
    retention: Option<String>,
    /// How long sealed `security` days are kept; unset, for ever.
    #[serde(default)]
    retention_security: Option<String>,
    /// Removed with the task `audit.checkpoints`: read only so a file that still names it is
    /// refused at start with what replaces it, `ship`.
    #[serde(default)]
    checkpoints: AuditCheckpointsSection,
    /// How far the trails may stand behind the Audit Plane.
    #[serde(default)]
    ship: AuditShipSection,
    /// Whether refused operations are recorded in the trail as well as the log.
    #[serde(default)]
    refusals: Option<String>,
    #[serde(default)]
    pseudonym: PseudonymSection,
}

/// Which secret the pseudonymisation key is, and the version every token names.
///
/// The key itself is not here and never will be: this names it, and the secret store resolves it.
/// The removed `operations.audit.checkpoints`, refused at start.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditCheckpointsSection {
    #[serde(default)]
    max_lag: Option<String>,
}

/// How far the Host's trails may stand behind its Audit Plane (`req1-iam-community.md` Audit
/// Plane).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditShipSection {
    /// The oldest record or seal not acknowledged, and the silence since the last acknowledgement.
    #[serde(default)]
    max_lag: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PseudonymSection {
    #[serde(default)]
    enabled: Option<String>,
    /// The *name* of the key in the secret store. Never the key.
    #[serde(default)]
    key_ref: Option<String>,
    #[serde(default)]
    key_version: Option<String>,
}

impl ConfigFile {
    /// Reads the file at `path` and parses it as YAML.
    ///
    /// Both a missing file and malformed YAML are reported to the caller; neither is recovered from
    /// by falling back to another location.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading the configuration file {}", path.display()))?;

        Self::parse(&text)
            .with_context(|| format!("parsing the configuration file {}", path.display()))
    }

    /// Parses configuration-file text.
    pub fn parse(text: &str) -> Result<Self> {
        let value: Value = serde_norway::from_str(text)?;
        // No Host names its Authority Plane (`req1-iam-community.md` Run a Plane with its
        // credential): the Platform Plane names it for every space.
        if value.get("authority").is_some() {
            anyhow::bail!(
                "`authority` is no setting of a Host: the Platform Plane names the partition's \
                 Authority Plane for every space, so name the Platform Plane in `platform` \
                 (`url`, `identifier`, `anchor`); the Authority Plane's own operations list is \
                 `authorityPlane.operations`"
            );
        }
        // Hosts pin nothing any more (`req1-iam-community.md` What goes away, Host pins), and join
        // from no invitation (Memberships).
        for path in ["host.peers", "host.join.pin_fingerprint", "host.join"] {
            let held = path
                .split('.')
                .try_fold(&value, |value, member| value.get(member));
            if held.is_some()
                && let Some(replaced) = crate::config::retired_member_setting(path)
            {
                anyhow::bail!("`{path}` is not a setting: {replaced}");
            }
        }
        refuse_advertised_url(&value, "")?;
        refuse_retired_listener_settings(&value, "")?;
        let file: Self = serde_norway::from_str(text)?;
        file.check_shape()?;
        Ok(file)
    }

    /// Members the file may spell but no surface reads, refused by name rather than ignored.
    fn check_shape(&self) -> Result<()> {
        // No Host names its Audit or Inventory Plane: the Platform Plane `platform` names does.
        for (section, other, known) in [
            (
                "audit",
                &self.audit.other,
                "ship_interval, checkpoint_interval, host_dead_after and quarantine",
            ),
            (
                "inventory",
                &self.inventory.other,
                "report_interval and host_dead_after",
            ),
        ] {
            if let Some(member) = other.keys().next() {
                bail!(
                    "`{section}.{member}` is not a setting: no Host names its {section} Plane, the \
                     Platform Plane that `platform` names does. `{section}` holds {known}"
                );
            }
        }
        if self.admin.tls.terminated_upstream.is_some() {
            anyhow::bail!(
                "`admin.tls.terminated_upstream` is refused: a peer session signs the exporter of \
                 this process's own TLS connection, so the Operations API (`admin`) never serves \
                 behind a proxy or sidecar that terminates TLS"
            );
        }
        // Each of these travels as one word of a line of words (BUG-0357): a value holding a space
        // or a line break would be read as more endpoints, coordinators or pins than the file has.
        for (at, coordinator) in self.host.coordinator_endpoints.iter().enumerate() {
            one_word(
                &format!("host.coordinator_endpoints[{at}].host_id"),
                &coordinator.host_id,
            )?;
            for (endpoint, value) in coordinator.endpoints.iter().enumerate() {
                one_word(
                    &format!("host.coordinator_endpoints[{at}].endpoints[{endpoint}]"),
                    value,
                )?;
            }
        }

        Ok(())
    }

    /// The settings this file actually defines, as the configuration-file layer.
    ///
    /// Absent keys are omitted so that they never overwrite a value an earlier layer supplied.
    pub fn settings(&self) -> Vec<(String, String)> {
        // A list is one setting whose value happens to have lines in it, so it travels through the
        // same precedence layers as everything else instead of needing a mechanism of its own.
        let coordinator_endpoints = (!self.host.coordinator_endpoints.is_empty()).then(|| {
            self.host
                .coordinator_endpoints
                .iter()
                .map(|coordinator| {
                    format!(
                        "{} {}",
                        coordinator.host_id,
                        coordinator.endpoints.join(" ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        });
        let added_controls = (!self.assurance.added_controls.is_empty())
            .then(|| self.assurance.added_controls.join(","));
        let appraisal_controls = (!self.membership.appraisal.controls.is_empty()).then(|| {
            self.membership
                .appraisal
                .controls
                .iter()
                .map(|(control, class)| format!("{control}={class}"))
                .collect::<Vec<_>>()
                .join(",")
        });
        let trusted_proxies = self
            .public
            .trusted_proxies
            .as_ref()
            .filter(|entries| !entries.is_empty())
            .map(|entries| entries.join(","));
        let exempt_peers = self
            .limits
            .peer_exempt
            .as_ref()
            .filter(|entries| !entries.is_empty())
            .map(|entries| entries.join(","));

        let candidates = [
            (SETTING_WORKING_DIR, self.working_dir.as_ref()),
            (SETTING_AUTOGENERATE, self.autogenerate.as_ref()),
            (SETTING_DEVELOPMENT_MODE, self.development_mode.as_ref()),
            (SETTING_ISSUER, self.public.url.as_ref()),
            (
                SETTING_HOST_COORDINATOR_ENDPOINTS,
                coordinator_endpoints.as_ref(),
            ),
            (
                SETTING_ADMIN_PEER_SESSIONS,
                self.admin.peer_sessions.as_ref(),
            ),
            (SETTING_TLS_RELOAD, self.tls.reload.as_ref()),
            (
                SETTING_TLS_RELOAD_INTERVAL,
                self.tls.reload_interval.as_ref(),
            ),
            (SETTING_LIMITS_CONNECTIONS, self.limits.connections.as_ref()),
            (
                SETTING_LIMITS_CONNECTIONS_PER_PEER,
                self.limits.connections_per_peer.as_ref(),
            ),
            (SETTING_LIMITS_PEER_EXEMPT, exempt_peers.as_ref()),
            (
                SETTING_LIMITS_CONNECTION_LIFETIME,
                self.limits.connection_lifetime.as_ref(),
            ),
            (
                SETTING_LIMITS_WRITE_STALL_TIMEOUT,
                self.limits.write_stall_timeout.as_ref(),
            ),
            (
                SETTING_LIMITS_CONCURRENT_REQUESTS,
                self.limits.concurrent_requests.as_ref(),
            ),
            (
                SETTING_LIMITS_REQUEST_TIMEOUT,
                self.limits.request_timeout.as_ref(),
            ),
            (
                SETTING_LIMITS_HANDSHAKE_TIMEOUT,
                self.limits.handshake_timeout.as_ref(),
            ),
            (
                SETTING_LIMITS_HEADER_TIMEOUT,
                self.limits.header_timeout.as_ref(),
            ),
            (
                SETTING_LIMITS_HEADER_BYTES,
                self.limits.header_bytes.as_ref(),
            ),
            (
                SETTING_LIMITS_HEADER_FIELDS,
                self.limits.header_fields.as_ref(),
            ),
            (SETTING_LIMITS_BODY_BYTES, self.limits.body_bytes.as_ref()),
            (
                SETTING_LIMITS_INFLIGHT_BODY_BYTES,
                self.limits.inflight_body_bytes.as_ref(),
            ),
            (
                SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM,
                self.public.tls.terminated_upstream.as_ref(),
            ),
            (SETTING_PUBLIC_TRUSTED_PROXIES, trusted_proxies.as_ref()),
            (
                SETTING_PUBLIC_DISCLOSE_BUILD,
                self.public.disclose_build.as_ref(),
            ),
            (
                SETTING_PUBLIC_ERROR_DETAIL,
                self.public.error_detail.as_ref(),
            ),
            (
                SETTING_NOTP_MAX_BATCH_BYTES,
                self.notp.max_batch_bytes.as_ref(),
            ),
            (
                SETTING_NOTP_MAX_BATCH_OBJECTS,
                self.notp.max_batch_objects.as_ref(),
            ),
            (
                SETTING_NOTP_MAX_PUSH_OBJECTS,
                self.notp.max_push_objects.as_ref(),
            ),
            (
                SETTING_NOTP_MAX_PUSH_BYTES,
                self.notp.max_push_bytes.as_ref(),
            ),
            (
                SETTING_NOTP_LEDGER_QUOTA_BYTES,
                self.notp.ledger_quota_bytes.as_ref(),
            ),
            (SETTING_NOTP_TRANSFER_TTL, self.notp.transfer_ttl.as_ref()),
            (SETTING_NOTP_COMPRESSION, self.notp.compression.as_ref()),
            (SETTING_OTEL_ENABLED, self.host.otel.enabled.as_ref()),
            (SETTING_OTEL_ENDPOINT, self.host.otel.endpoint.as_ref()),
            (
                SETTING_OTEL_SAMPLE_RATE,
                self.host.otel.sample_rate.as_ref(),
            ),
            (SETTING_OTEL_TLS_CA, self.host.otel.tls.ca.as_ref()),
            (SETTING_OTEL_TLS_CERT, self.host.otel.tls.cert.as_ref()),
            (SETTING_OTEL_TLS_KEY, self.host.otel.tls.key.as_ref()),
            (
                SETTING_OTEL_HEADERS_REF,
                self.host.otel.headers_ref.as_ref(),
            ),
            (SETTING_AUDIT_SINK, self.operations.audit.sink.as_ref()),
            (
                SETTING_AUDIT_REFUSALS,
                self.operations.audit.refusals.as_ref(),
            ),
            (
                SETTING_AUDIT_RETENTION,
                self.operations.audit.retention.as_ref(),
            ),
            (
                SETTING_AUDIT_RETENTION_SECURITY,
                self.operations.audit.retention_security.as_ref(),
            ),
            (
                SETTING_AUDIT_CHECKPOINTS_MAX_LAG,
                self.operations.audit.checkpoints.max_lag.as_ref(),
            ),
            (
                SETTING_AUDIT_SHIP_MAX_LAG,
                self.operations.audit.ship.max_lag.as_ref(),
            ),
            (
                SETTING_STREAM_CURSOR_TTL,
                self.operations.streams.cursor_ttl.as_ref(),
            ),
            (
                SETTING_DUAL_CONTROL_APPROVAL_TTL,
                self.operations.dual_control.approval_ttl.as_ref(),
            ),
            (
                SETTING_STREAM_ACKNOWLEDGED_RETENTION,
                self.operations.streams.acknowledged_retention.as_ref(),
            ),
            (
                SETTING_STREAM_SHIP_LINGER,
                self.operations.streams.ship_linger.as_ref(),
            ),
            (
                SETTING_BACKUP_RECOVERY_KEY_ID,
                self.operations.backup.recovery_key_id.as_ref(),
            ),
            (
                SETTING_BACKUP_ENCRYPTION_PROFILE,
                self.operations.backup.encryption_profile.as_ref(),
            ),
            (
                SETTING_BACKUP_RECOVERY_KEY,
                self.operations.backup.recovery_key.as_ref(),
            ),
            (
                SETTING_BACKUP_RETENTION,
                self.operations.backup.retention.as_ref(),
            ),
            (
                SETTING_BACKUP_DESTRUCTION,
                self.operations.backup.destruction.as_ref(),
            ),
            (SETTING_KEYS_ENABLED, self.operations.keys.enabled.as_ref()),
            (
                SETTING_KEYS_PUBLISH_AHEAD,
                self.operations.keys.publish_ahead.as_ref(),
            ),
            (
                SETTING_KEYS_ROTATE_EVERY,
                self.operations.keys.rotate_every.as_ref(),
            ),
            (SETTING_KEYS_RETAIN, self.operations.keys.retain.as_ref()),
            (
                SETTING_KEYS_MAINTENANCE_INTERVAL,
                self.operations.keys.maintenance_interval.as_ref(),
            ),
            (SETTING_KEYS_CUSTODY, self.operations.keys.custody.as_ref()),
            (
                SETTING_KEYS_IDENTITY_CUSTODY,
                self.operations.keys.rings.identity.custody.as_ref(),
            ),
            (
                SETTING_KEYS_OPERATIONS_CUSTODY,
                self.operations.keys.rings.operations.custody.as_ref(),
            ),
            (
                SETTING_KEYS_TOKENS_CUSTODY,
                self.operations.keys.rings.tokens.custody.as_ref(),
            ),
            (
                SETTING_KEYS_KEK_PROVIDER,
                self.operations.keys.kek_provider.as_ref(),
            ),
            (SETTING_KEYS_KEK_REF, self.operations.keys.kek_ref.as_ref()),
            (
                SETTING_KEYS_KEK_VERSION,
                self.operations.keys.kek_version.as_ref(),
            ),
            (
                SETTING_KEYS_PREVIOUS_KEK_REF,
                self.operations.keys.previous_kek_ref.as_ref(),
            ),
            (
                SETTING_KEYS_PREVIOUS_KEK_VERSION,
                self.operations.keys.previous_kek_version.as_ref(),
            ),
            (
                SETTING_KEYS_KMS_ADDRESS,
                self.operations.keys.kms.address.as_ref(),
            ),
            (
                SETTING_KEYS_KMS_MOUNT,
                self.operations.keys.kms.mount.as_ref(),
            ),
            (
                SETTING_KEYS_KMS_TOKEN_REF,
                self.operations.keys.kms.token_ref.as_ref(),
            ),
            (SETTING_KEYS_KMS_CA, self.operations.keys.kms.ca.as_ref()),
            (
                SETTING_KEYS_PKCS11_MODULE,
                self.operations.keys.pkcs11.module.as_ref(),
            ),
            (
                SETTING_KEYS_PKCS11_TOKEN_LABEL,
                self.operations.keys.pkcs11.token_label.as_ref(),
            ),
            (
                SETTING_KEYS_PKCS11_PIN_REF,
                self.operations.keys.pkcs11.pin_ref.as_ref(),
            ),
            (SETTING_PUBLIC_PATH_PREFIX, self.public.path_prefix.as_ref()),
            (SETTING_TELEMETRY_ADDR, self.host.addr.as_ref()),
            (SETTING_HOST_TRUST, self.host.trust.as_ref()),
            (SETTING_HOST_NAMESPACE, self.host.namespace.as_ref()),
            (SETTING_TELEMETRY_PUBLIC_URL, self.host.public_url.as_ref()),
            (
                SETTING_HOST_IDENTITY_SUITE,
                self.host.identity.suite.as_ref(),
            ),
            (
                SETTING_HOST_IDENTITY_WITNESS,
                self.host.identity.witness.as_ref(),
            ),
            (
                SETTING_HOST_IDENTITY_WITNESS_FILE,
                self.host.identity.witness_file.as_ref(),
            ),
            (SETTING_ADMIN_ADDR, self.admin.addr.as_ref()),
            (SETTING_ADMIN_PUBLIC_URL, self.admin.public_url.as_ref()),
            (SETTING_LOG_LEVEL, self.log.level.as_ref()),
            (SETTING_PUBLIC_TLS_CERT, self.public.tls.cert.as_ref()),
            (SETTING_PUBLIC_TLS_KEY, self.public.tls.key.as_ref()),
            (
                SETTING_PUBLIC_TLS_CLIENT_AUTH,
                self.public.tls.client_auth.as_ref(),
            ),
            (
                SETTING_PUBLIC_TLS_MIN_VERSION,
                self.public.tls.min_version.as_ref(),
            ),
            (SETTING_ADMIN_TLS_CERT, self.admin.tls.cert.as_ref()),
            (SETTING_ADMIN_TLS_KEY, self.admin.tls.key.as_ref()),
            (
                SETTING_ADMIN_TLS_CLIENT_AUTH,
                self.admin.tls.client_auth.as_ref(),
            ),
            (
                SETTING_ADMIN_TLS_MIN_VERSION,
                self.admin.tls.min_version.as_ref(),
            ),
            (SETTING_TELEMETRY_TLS_CERT, self.host.tls.cert.as_ref()),
            (SETTING_TELEMETRY_TLS_KEY, self.host.tls.key.as_ref()),
            (
                SETTING_TELEMETRY_TLS_MIN_VERSION,
                self.host.tls.min_version.as_ref(),
            ),
            (SETTING_LOG_FORMAT, self.log.format.as_ref()),
            (SETTING_ASSURANCE_PROFILE, self.assurance.profile.as_ref()),
            (
                crate::config::SETTING_STORAGE_BACKEND,
                self.storage.backend.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_HOST,
                self.storage.postgresql.host.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_DATABASE,
                self.storage.postgresql.database.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_USER,
                self.storage.postgresql.user.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_PASSWORD_REF,
                self.storage.postgresql.password_ref.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_SCHEMA,
                self.storage.postgresql.schema.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_CA,
                self.storage.postgresql.ca.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_MIGRATIONS,
                self.storage.postgresql.migrations.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_TLS,
                self.storage.postgresql.tls.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_ENDPOINT,
                self.storage.s3.endpoint.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_REGION,
                self.storage.s3.region.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_BUCKET,
                self.storage.s3.bucket.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_PREFIX,
                self.storage.s3.prefix.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_ACCESS_KEY,
                self.storage.s3.access_key.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_SECRET_REF,
                self.storage.s3.secret_ref.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_SESSION_TOKEN_REF,
                self.storage.s3.session_token_ref.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_CA,
                self.storage.s3.ca.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_S3_ENCRYPTION,
                self.storage.s3.encryption.as_ref(),
            ),
            (SETTING_ASSURANCE_ADDED_CONTROLS, added_controls.as_ref()),
            (
                SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
                appraisal_controls.as_ref(),
            ),
            (
                SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING,
                self.membership.appraisal.max_binding.as_ref(),
            ),
            (SETTING_SHUTDOWN_TIMEOUT, self.shutdown.timeout.as_ref()),
            (
                SETTING_SHUTDOWN_DRAIN_TIMEOUT,
                self.shutdown.drain_timeout.as_ref(),
            ),
            (
                SETTING_SHUTDOWN_DEREGISTER_DELAY,
                self.shutdown.deregister_delay.as_ref(),
            ),
            (
                SETTING_SHUTDOWN_RECOVER_DRAIN,
                self.shutdown.recover_drain.as_ref(),
            ),
            (
                SETTING_TIME_MAX_CLOCK_SKEW,
                self.time.max_clock_skew.as_ref(),
            ),
            (
                SETTING_SECRETS_PROVIDER,
                self.operations.secrets.provider.as_ref(),
            ),
            (
                SETTING_SECRETS_DIRECTORY,
                self.operations.secrets.directory.as_ref(),
            ),
            (
                SETTING_SECRETS_ENV_PREFIX,
                self.operations.secrets.env_prefix.as_ref(),
            ),
            (
                SETTING_SECRETS_COORDINATOR_ROOT_REF,
                self.operations.secrets.coordinator_root_ref.as_ref(),
            ),
            (
                SETTING_SECRETS_ZONE_KEY_VERSION,
                self.operations.secrets.zone_key_version.as_ref(),
            ),
            (
                SETTING_AUDIT_PSEUDONYM_ENABLED,
                self.operations.audit.pseudonym.enabled.as_ref(),
            ),
            (
                SETTING_AUDIT_PSEUDONYM_KEY_REF,
                self.operations.audit.pseudonym.key_ref.as_ref(),
            ),
            (
                SETTING_AUDIT_PSEUDONYM_KEY_VERSION,
                self.operations.audit.pseudonym.key_version.as_ref(),
            ),
        ];

        let mut settings = Vec::new();

        push_endpoint_settings(
            &mut settings,
            SETTING_PUBLIC_HTTP_ENABLED,
            SETTING_PUBLIC_HTTP_ADDR,
            self.public.http.as_ref(),
        );
        push_endpoint_settings(
            &mut settings,
            SETTING_PUBLIC_GRPC_ENABLED,
            SETTING_PUBLIC_GRPC_ADDR,
            self.public.grpc.as_ref(),
        );

        if matches!(self.public.http, Some(EndpointSection::Addr(_)))
            && self.public.grpc.is_none()
            && let Some(addr) = self.public.http.as_ref().and_then(EndpointSection::addr)
        {
            settings.push((SETTING_PUBLIC_GRPC_ADDR.to_owned(), addr));
        }

        settings.extend(
            candidates
                .into_iter()
                .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.clone()))),
        );
        settings.extend(
            [
                (SETTING_PLATFORM_URL, self.platform.url.as_ref()),
                (
                    SETTING_PLATFORM_IDENTIFIER,
                    self.platform.identifier.as_ref(),
                ),
                (SETTING_PLATFORM_ANCHOR, self.platform.anchor.as_ref()),
                (SETTING_PLATFORM_REFRESH, self.platform.refresh.as_ref()),
                (SETTING_PEER_ADDR, self.peer.addr.as_ref()),
                (SETTING_PEER_PUBLIC_URL, self.peer.public_url.as_ref()),
                (SETTING_REVOCATION_REFRESH, self.revocation.refresh.as_ref()),
                (
                    SETTING_REVOCATION_MAX_STALENESS,
                    self.revocation.max_staleness.as_ref(),
                ),
                (
                    SETTING_DPOP_NONCE_LIFETIME,
                    self.dpop.nonce_lifetime.as_ref(),
                ),
                (
                    SETTING_TENANTS_FENCE_ACK_TIMEOUT,
                    self.tenants.fence.ack_timeout.as_ref(),
                ),
                (
                    SETTING_AUDIT_SHIP_INTERVAL,
                    self.audit.ship_interval.as_ref(),
                ),
                (
                    SETTING_AUDIT_CHECKPOINT_INTERVAL,
                    self.audit.checkpoint_interval.as_ref(),
                ),
                (
                    SETTING_AUDIT_HOST_DEAD_AFTER,
                    self.audit.host_dead_after.as_ref(),
                ),
                (
                    SETTING_AUDIT_QUARANTINE_RETENTION,
                    self.audit.quarantine.retention.as_ref(),
                ),
                (
                    SETTING_AUDIT_QUARANTINE_HOST_QUOTA,
                    self.audit.quarantine.host_quota.as_ref(),
                ),
                (
                    SETTING_AUDIT_QUARANTINE_QUOTA,
                    self.audit.quarantine.quota.as_ref(),
                ),
                (
                    SETTING_INVENTORY_REPORT_INTERVAL,
                    self.inventory.report_interval.as_ref(),
                ),
                (
                    SETTING_INVENTORY_HOST_DEAD_AFTER,
                    self.inventory.host_dead_after.as_ref(),
                ),
            ]
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.clone()))),
        );
        for (key, value) in [
            (SETTING_DPOP_JTI_CACHE, self.dpop.jti_cache.as_ref()),
            (
                SETTING_DPOP_JTI_PER_PRINCIPAL,
                self.dpop.jti_per_principal.as_ref(),
            ),
        ] {
            if let Some(value) = value {
                settings.push((key.to_owned(), value.as_setting_value()));
            }
        }
        settings.extend(self.credential.settings(HOST_CREDENTIAL));
        for (key, value) in [
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_PORT,
                self.storage.postgresql.port.as_ref(),
            ),
            (
                crate::config::SETTING_STORAGE_POSTGRESQL_POOL,
                self.storage.postgresql.pool.as_ref(),
            ),
        ] {
            if let Some(value) = value {
                settings.push((key.to_owned(), value.as_setting_value()));
            }
        }

        // `experimental.<name>.enabled`, one key per runtime the file names. Generated rather than
        // listed, so a build that grows a new provisional runtime needs no edit here.
        settings.extend(self.experimental.iter().filter_map(|(name, section)| {
            section
                .enabled
                .as_ref()
                .map(|enabled| (experimental_setting_key(name), enabled.clone()))
        }));

        // The Server Host operations surface is the one interface every deployment exposes
        // identically, so a file that says nothing about it gets the role port rather than no
        // surface. Only a file that was actually loaded carries the default — a config assembled
        // in code keeps saying exactly what it says — and a later layer (the environment, the
        // command line) still overrides it like any other file value. Opting out is explicit:
        // `host.addr: off`.
        if self.host.addr.is_none() {
            settings.push((
                SETTING_TELEMETRY_ADDR.to_owned(),
                DEFAULT_TELEMETRY_ADDR.to_owned(),
            ));
        }

        settings
    }

    /// Returns a section this crate does not parse, for whoever declared it.
    pub fn section(&self, name: &str) -> Option<&Value> {
        self.sections.get(name)
    }

    /// This file with the section `name` given as `value`: the file one Plane of a kind reads, its
    /// kind's section, a list in the file, the entry of its own space.
    #[must_use]
    pub fn with_section(&self, name: &str, value: Value) -> Self {
        let mut file = self.clone();
        file.sections.insert(name.to_owned(), value);

        file
    }

    /// The configuration of each Plane the section `name` runs when it is a list, in its order: one
    /// per entry, each what `resolve` answers of this file, read at `path`, with the section that
    /// entry alone. `None` when the section is a mapping or absent, the Plane's configuration then
    /// being the process's own.
    ///
    /// Whoever reads a list reads it here, the start of a server and an offline command of the
    /// same configuration alike.
    pub fn each_of_a_list<T>(
        &self,
        path: &Path,
        name: &str,
        resolve: impl Fn(&Self) -> Result<T>,
    ) -> Result<Option<Vec<T>>> {
        let Some(Value::Sequence(entries)) = self.section(name) else {
            return Ok(None);
        };
        if entries.is_empty() {
            bail!(
                "in the configuration file {}: `{name}` is an empty list, which runs no Plane: give \
                 one entry per space, or leave the section out",
                path.display()
            );
        }
        entries
            .iter()
            .enumerate()
            .map(|(at, entry)| {
                resolve(&self.with_section(name, entry.clone())).with_context(|| {
                    format!("in entry {at} of `{name}`, the configuration of one space")
                })
            })
            .collect::<Result<_>>()
            .map(Some)
    }

    /// Returns the `storage` section, validated: every qualified tuple names all four parts and its
    /// evidence, no tuple is listed twice, and the floors read as sizes and counts.
    /// The `host.authz.public[]` grants, typed and checked: a public grant names registered
    /// operations and types and a selector that parses.
    pub fn host_auth(&self) -> Result<crate::authz::HostAuth> {
        self.host_auth_knowing(&crate::authz::operations::Known::default())
    }

    /// [`ConfigFile::host_auth`] for a process whose Planes declared operations of their own
    /// (HX-6): a grant names an operation `known` holds, and is classed as `known` says.
    pub fn host_auth_knowing(
        &self,
        known: &crate::authz::operations::Known,
    ) -> Result<crate::authz::HostAuth> {
        use crate::authz::{PublicGrantRule, Selector};
        use crate::authz::{operation_fits, operations, resource_types};

        let mut public = Vec::new();
        for (position, grant) in self.host.authz.public.iter().enumerate() {
            let at = format!("host.authz.public[{position}]");
            if grant.operations.is_empty() {
                bail!("{at}.operations names at least one operation");
            }
            if let Some(unknown) = grant
                .operations
                .iter()
                .find(|operation| !known.contains(operation))
            {
                let declared = known.planes().iter().map(|operation| operation.name);
                bail!(
                    "{at}.operations names `{unknown}`, which is not a registered operation or one \
                     a Plane of this process declares ({})",
                    operations::ALL
                        .iter()
                        .copied()
                        .chain(declared)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            // Who may call, and the Host's custody, are never anybody's to change: identities, tokens,
            // the identity, the key rings, the memberships, the backups and the collection are
            // administered by an authenticated principal, never by a public grant, whatever the
            // profile (`2-security/6`, BUG-0202).
            if let Some(administrative) = grant
                .operations
                .iter()
                .find(|operation| known.never_public(operation))
            {
                bail!(
                    "{at}.operations names `{administrative}`, an administrative operation, which \
                     is never public: grant it to an authenticated principal"
                );
            }
            let resource_types = if grant.resource_types.is_empty() {
                vec![resource_types::ANY.to_owned()]
            } else {
                grant.resource_types.clone()
            };
            if let Some(unknown) = resource_types
                .iter()
                .find(|resource_type| !resource_types::is_registered(resource_type))
            {
                bail!(
                    "{at}.resource_types names `{unknown}`, which is not a registered type ({})",
                    resource_types::ALL.join(", ")
                );
            }
            let selector = Selector::parse(grant.selector.trim())
                .map_err(|error| anyhow::anyhow!("{at}.selector: {error}"))?;
            // `members.revoke` on the Host once ended the memberships it follows, which asks
            // `membership.admin` now: refused, rather than kept as a grant that allows nothing.
            if grant
                .operations
                .iter()
                .any(|operation| operation == operations::MEMBERS_REVOKE)
                && !operation_fits(operations::MEMBERS_REVOKE, &selector)
            {
                bail!(
                    "{at} grants `{}` on `{selector}`, where it allows nothing: it is asked on a \
                     membership's selector, at its coordinator, and ending a membership this Host \
                     follows asks an administrative operation on the Host, which is never public",
                    operations::MEMBERS_REVOKE
                );
            }
            public.push(PublicGrantRule {
                operations: grant.operations.clone(),
                selector,
                resource_types,
            });
        }
        Ok(crate::authz::HostAuth {
            public,
            known: known.clone(),
        })
    }

    /// The service objectives the file declares (TS-5), every value read and bounded.
    pub fn objectives(&self) -> Result<crate::objectives::Objectives> {
        self.objectives.read()
    }

    pub fn volume(&self) -> Result<crate::volume::VolumeConfig> {
        use crate::volume::{Floors, Limit, QualifiedTuple, Quotas, Tuple, VolumeConfig};

        let section = &self.storage;
        let declared = |value: &Option<String>, key: &str| -> Result<Option<String>> {
            match value.as_deref().map(str::trim) {
                Some("") => bail!("storage.volume.{key} is empty: state it or leave it out"),
                other => Ok(other.map(str::to_owned)),
            }
        };
        let mut qualified: Vec<QualifiedTuple> = Vec::new();
        for (position, entry) in section.qualified.iter().enumerate() {
            let part = |value: &str, key: &str| -> Result<String> {
                let value = value.trim();
                if value.is_empty() {
                    bail!("storage.qualified[{position}].{key} is empty");
                }
                Ok(value.to_owned())
            };
            let tuple = Tuple {
                storage_class: part(&entry.storage_class, "storage_class")?,
                driver: part(&entry.driver, "driver")?,
                filesystem: part(&entry.filesystem, "filesystem")?,
                version: part(&entry.version, "version")?,
            };
            if qualified.iter().any(|known| known.tuple == tuple) {
                bail!("storage.qualified[{position}] repeats a tuple listed before it");
            }
            let optional = |value: &Option<String>, key: &str| -> Result<Option<String>> {
                value.as_deref().map(|value| part(value, key)).transpose()
            };
            let expires_at = optional(&entry.expires_at, "expires_at")?
                .map(|text| {
                    crate::time::from_rfc3339(&text).ok_or_else(|| {
                        anyhow::anyhow!(
                            "storage.qualified[{position}].expires_at: `{text}` is not an RFC 3339 \
                             time"
                        )
                    })
                })
                .transpose()?;
            qualified.push(QualifiedTuple {
                tuple,
                evidence: part(&entry.evidence, "evidence")?,
                encryption: optional(&entry.encryption, "encryption")?,
                revision: optional(&entry.revision, "revision")?,
                expires_at,
            });
        }
        let compatibility_mode = match &section.compatibility_mode {
            Some(value) => crate::config::parse_bool(value)
                .with_context(|| "reading storage.compatibility_mode".to_owned())?,
            None => false,
        };
        let mut floors = Floors::default();
        if let Some(value) = &section.floors.free_bytes {
            floors.free_bytes = crate::config::parse_bytes(value)
                .with_context(|| "reading storage.floors.free_bytes".to_owned())?;
        }
        if let Some(value) = &section.floors.free_inodes {
            floors.free_inodes = match value.trim().parse::<u64>() {
                Ok(count) if count > 0 => count,
                _ => bail!(
                    "reading storage.floors.free_inodes: `{value}` is not a count of inodes \
                     above zero"
                ),
            };
        }
        // Unset, the reserve is its default within the floor: a small floor an operator set
        // before the reserve existed keeps loading. Set, it is checked: above zero, and within the
        // floor it is the last of.
        floors.maintenance_bytes = match &section.floors.maintenance_bytes {
            Some(value) => match crate::config::parse_bytes(value)
                .with_context(|| "reading storage.floors.maintenance_bytes".to_owned())?
            {
                0 => bail!(
                    "storage.floors.maintenance_bytes is zero: the reserve keeps the last \
                            bytes free, and cannot be empty"
                ),
                bytes => bytes,
            },
            None => floors.maintenance_bytes.min(floors.free_bytes),
        };
        floors.maintenance_inodes = match &section.floors.maintenance_inodes {
            Some(value) => match value.trim().parse::<u64>() {
                Ok(count) if count > 0 => count,
                _ => bail!(
                    "reading storage.floors.maintenance_inodes: `{value}` is not a count of \
                     inodes above zero"
                ),
            },
            None => floors.maintenance_inodes.min(floors.free_inodes),
        };
        if floors.maintenance_bytes > floors.free_bytes
            || floors.maintenance_inodes > floors.free_inodes
        {
            bail!(
                "storage.floors: the maintenance reserve ({} bytes, {} inodes) is part of the \
                 floor and cannot exceed it ({} bytes, {} inodes)",
                floors.maintenance_bytes,
                floors.maintenance_inodes,
                floors.free_bytes,
                floors.free_inodes
            );
        }
        let limit = |section: &LimitSection, key: &str| -> Result<Limit> {
            let bytes = section
                .bytes
                .as_deref()
                .map(crate::config::parse_bytes)
                .transpose()
                .with_context(|| format!("reading storage.quotas.{key}.bytes"))?;
            let inodes = section
                .inodes
                .as_deref()
                .map(|value| match value.trim().parse::<u64>() {
                    Ok(0) => Err(anyhow::anyhow!(
                        "reading storage.quotas.{key}.inodes: a count of zero accepts no file at all"
                    )),
                    Ok(count) => Ok(count),
                    Err(_) => Err(anyhow::anyhow!(
                        "reading storage.quotas.{key}.inodes: `{value}` is not a count of inodes"
                    )),
                })
                .transpose()?;
            Ok(Limit { bytes, inodes })
        };
        let quotas = Quotas {
            host: limit(&section.quotas.host, "host")?,
            ..Quotas::default()
        };
        // A Plane keeps no directory of its own on the volume, so a quota of its own could be
        // neither measured nor enforced: refused rather than accepted and ignored (BUG-0062,
        // owner decision of 2026-11-20). The Host's quota bounds every Plane it serves.
        if let Some(plane) = section.quotas.planes.keys().next() {
            bail!(
                "storage.quotas.planes.{plane}: a Plane keeps no directory of its own on the \
                 volume, so its quota can be neither measured nor enforced; bound the volume with \
                 storage.quotas.host"
            );
        }
        Ok(VolumeConfig {
            storage_class: declared(&section.volume.storage_class, "storage_class")?,
            driver: declared(&section.volume.driver, "driver")?,
            qualified,
            compatibility_mode,
            floors,
            quotas,
        })
    }

    /// Returns every section outside the typed ones, in file-independent order.
    pub fn extra_sections(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.sections
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// Fails when the file declares a section neither this crate nor `claimed` accounts for.
    ///
    /// This is what keeps a misspelled top-level section an error instead of a silently ignored one.
    pub fn reject_unknown_sections<'a, I>(&self, claimed: I) -> Result<()>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let claimed: Vec<&str> = claimed.into_iter().collect();

        let unknown: Vec<&str> = self
            .sections
            .keys()
            .map(String::as_str)
            .filter(|name| !claimed.contains(name))
            .collect();

        if unknown.is_empty() {
            return Ok(());
        }

        let known = KNOWN_SECTIONS
            .iter()
            .copied()
            .chain(claimed)
            .collect::<Vec<_>>()
            .join(", ");

        // One section moved, and a file that predates the move is a file somebody
        // still has: say where it went rather than only that it is unknown.
        let moved = if unknown.contains(&"sync") {
            " `sync` moved under `dataPlane`: mirroring is the data plane's own business, and a \
             control plane has nothing to mirror."
        } else {
            ""
        };

        bail!(
            "the configuration file declares unknown section(s): {}. Known sections: {known}.{moved}",
            unknown.join(", ")
        );
    }
}

fn push_endpoint_settings(
    settings: &mut Vec<(String, String)>,
    enabled_key: &str,
    addr_key: &str,
    endpoint: Option<&EndpointSection>,
) {
    let Some(endpoint) = endpoint else {
        return;
    };

    if let Some(enabled) = endpoint.enabled() {
        settings.push((enabled_key.to_owned(), enabled));
    }

    if let Some(addr) = endpoint.addr() {
        settings.push((addr_key.to_owned(), addr));
    }
}

/// The YAML key of `text` (a configuration file's contents) that sets the setting `env` to `value`,
/// when one leaf answers both: its value is `value`, and its path names the setting's words
/// (`dataPlane.decisions.log.spool.bytes` for `PERMGUARD_DECISIONS_LOG_SPOOL_BYTES`). What lets a
/// value refused from the file be reported by the key the operator wrote, not by an environment
/// variable they never set (BUG-0121). A list of scalars is a leaf too, standing for its entries one
/// per line or comma-separated, the two ways the file layer carries a list (BUG-0422). `None` when no
/// leaf, or more than one, answers.
pub fn yaml_key_of(text: &str, env: &str, value: &str) -> Option<String> {
    fn words(name: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut current = String::new();
        for character in name.chars() {
            if character == '_' || character == '-' || character == '.' {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
                continue;
            }
            if character.is_ascii_uppercase() && !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            current.push(character.to_ascii_lowercase());
        }
        if !current.is_empty() {
            words.push(current);
        }
        words
    }
    fn scalar(value: &serde_norway::Value) -> Option<String> {
        match value {
            serde_norway::Value::String(text) => Some(text.clone()),
            serde_norway::Value::Number(number) => Some(number.to_string()),
            serde_norway::Value::Bool(flag) => Some(flag.to_string()),
            _ => None,
        }
    }
    fn walk(
        value: &serde_norway::Value,
        path: &mut Vec<String>,
        leaves: &mut Vec<(Vec<String>, Vec<String>)>,
    ) {
        match value {
            serde_norway::Value::Mapping(mapping) => {
                for (key, held) in mapping {
                    let Some(key) = key.as_str() else {
                        continue;
                    };
                    path.push(key.to_owned());
                    walk(held, path, leaves);
                    path.pop();
                }
            }
            serde_norway::Value::Sequence(items) => {
                let entries: Option<Vec<String>> = items.iter().map(scalar).collect();
                if let Some(entries) = entries {
                    leaves.push((path.clone(), vec![entries.join("\n"), entries.join(",")]));
                }
            }
            other => {
                if let Some(text) = scalar(other) {
                    leaves.push((path.clone(), vec![text]));
                }
            }
        }
    }
    let document: serde_norway::Value = serde_norway::from_str(text).ok()?;
    let wanted = words(
        &env.strip_prefix("PERMGUARD_")
            .unwrap_or(env)
            .to_ascii_lowercase(),
    );
    let mut leaves = Vec::new();
    walk(&document, &mut Vec::new(), &mut leaves);
    let mut best: Vec<(usize, String)> = leaves
        .into_iter()
        .filter(|(_, held)| held.iter().any(|text| text == value))
        .filter_map(|(path, _)| {
            let last = path.last()?;
            if !words(last).iter().all(|word| wanted.contains(word)) {
                return None;
            }
            let score = path
                .iter()
                .flat_map(|segment| words(segment))
                .filter(|word| wanted.contains(word))
                .count();
            Some((score, path.join(".")))
        })
        .collect();
    best.sort();
    match best.as_slice() {
        [] => None,
        [.., (top, key)] if best.iter().filter(|(score, _)| score == top).count() == 1 => {
            Some(key.clone())
        }
        _ => None,
    }
}

/// Refuses a value that is not one word: empty, or holding whitespace (BUG-0357).
fn one_word(key: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        anyhow::bail!(
            "`{key}` is {value:?}: it holds exactly one value, with no space or line break"
        );
    }
    Ok(())
}

/// Refuses `advertised_url` wherever the file writes it, by its path: a listener's address from
/// outside is `public_url`, and the old name is no alias of it.
fn refuse_advertised_url(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::Mapping(members) => {
            for (key, member) in members {
                let key = key.as_str().unwrap_or_default();
                let at = if path.is_empty() {
                    key.to_owned()
                } else {
                    format!("{path}.{key}")
                };
                if key == "advertised_url" {
                    let replaced = at.trim_end_matches("advertised_url");
                    bail!(
                        "`{at}` is not a setting: where a listener is reached from outside is \
                         `{replaced}public_url`"
                    );
                }
                refuse_advertised_url(member, &at)?;
            }
        }
        Value::Sequence(items) => {
            for (at, item) in items.iter().enumerate() {
                refuse_advertised_url(item, &format!("{path}[{at}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}
/// Refuses a listener's `client_ca`, `allow` and `crl` wherever the file writes them, and
/// `admin.allow`, by their path, naming what replaces each (`req1-iam-community.md` Configure a
/// listener, What goes away): no alias, and never ignored.
fn refuse_retired_listener_settings(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::Mapping(members) => {
            for (key, member) in members {
                let key = key.as_str().unwrap_or_default();
                let at = if path.is_empty() {
                    key.to_owned()
                } else {
                    format!("{path}.{key}")
                };
                let listener_member = path.ends_with("tls") || path == "admin";
                let retired = if path == "admin" && key != "allow" {
                    None
                } else {
                    crate::tls::retired_listener_setting(key).filter(|_| listener_member)
                };
                if let Some(replaced) = retired {
                    bail!("`{at}` is not a setting: {replaced}");
                }
                refuse_retired_listener_settings(member, &at)?;
            }
        }
        Value::Sequence(items) => {
            for (at, item) in items.iter().enumerate() {
                refuse_retired_listener_settings(item, &format!("{path}[{at}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const FULL: &str = "public:\n  http: 0.0.0.0:5556\ntelemetry:\n  addr: 0.0.0.0:5558\nadmin:\n  addr: 127.0.0.1:5557\n";

    fn settings_of(text: &str) -> Vec<(String, String)> {
        ConfigFile::parse(text).expect("the file parses").settings()
    }

    /// Iteration 03, WP-28.1: where a process on `postgresql-s3` finds its database and its
    /// bucket, a port and a pool written bare or quoted.
    #[test]
    fn test_the_storage_connection_maps_to_its_settings() {
        let settings = settings_of(
            "storage:\n  backend: postgresql-s3\n  postgresql:\n    host: db.internal\n    port: 6432\n    database: permguard\n    user: permguard\n    password_ref: postgres-password\n    schema: tenant_a\n    ca: db-ca.pem\n    pool: \"8\"\n    tls: verified\n  s3:\n    endpoint: https://s3.internal:9000\n    region: eu-west-1\n    bucket: permguard\n    prefix: tenant-a/\n    access_key: AKIA\n    secret_ref: s3-secret\n    session_token_ref: s3-session\n    ca: s3-ca.pem\n    encryption: kms:permguard\n",
        );
        for (key, value) in [
            ("PERMGUARD_STORAGE_POSTGRESQL_HOST", "db.internal"),
            ("PERMGUARD_STORAGE_POSTGRESQL_PORT", "6432"),
            ("PERMGUARD_STORAGE_POSTGRESQL_DATABASE", "permguard"),
            ("PERMGUARD_STORAGE_POSTGRESQL_USER", "permguard"),
            (
                "PERMGUARD_STORAGE_POSTGRESQL_PASSWORD_REF",
                "postgres-password",
            ),
            ("PERMGUARD_STORAGE_POSTGRESQL_SCHEMA", "tenant_a"),
            ("PERMGUARD_STORAGE_POSTGRESQL_CA", "db-ca.pem"),
            ("PERMGUARD_STORAGE_POSTGRESQL_POOL", "8"),
            ("PERMGUARD_STORAGE_POSTGRESQL_TLS", "verified"),
            ("PERMGUARD_STORAGE_S3_ENDPOINT", "https://s3.internal:9000"),
            ("PERMGUARD_STORAGE_S3_REGION", "eu-west-1"),
            ("PERMGUARD_STORAGE_S3_BUCKET", "permguard"),
            ("PERMGUARD_STORAGE_S3_PREFIX", "tenant-a/"),
            ("PERMGUARD_STORAGE_S3_ACCESS_KEY", "AKIA"),
            ("PERMGUARD_STORAGE_S3_SECRET_REF", "s3-secret"),
            ("PERMGUARD_STORAGE_S3_SESSION_TOKEN_REF", "s3-session"),
            ("PERMGUARD_STORAGE_S3_CA", "s3-ca.pem"),
            ("PERMGUARD_STORAGE_S3_ENCRYPTION", "kms:permguard"),
        ] {
            assert!(
                settings.contains(&(key.to_owned(), value.to_owned())),
                "{key} = {value} in {settings:?}"
            );
        }
        assert!(
            ConfigFile::parse("storage:\n  s3:\n    secret: in-the-file\n").is_err(),
            "a secret is given by reference, never written in the file"
        );
    }

    /// `req4-egress-proxy-otlp-tls.md` Part 1, Settings: the collector's TLS and headers in the
    /// file, beside its endpoint; anything else in the block is refused, as in every block.
    #[test]
    fn test_the_collectors_tls_and_headers_map_to_their_settings() {
        let settings = settings_of(
            "host:\n  otel:\n    enabled: \"true\"\n    endpoint: https://otel-collector.observability.svc:4317\n    tls:\n      ca: trust/collector-ca.pem\n      cert: trust/collector-client.pem\n      key: trust/collector-client.key\n    headers_ref: otel-collector-headers\n",
        );
        for (key, value) in [
            ("PERMGUARD_OTEL_ENABLED", "true"),
            (
                "PERMGUARD_OTEL_ENDPOINT",
                "https://otel-collector.observability.svc:4317",
            ),
            ("PERMGUARD_OTEL_TLS_CA", "trust/collector-ca.pem"),
            ("PERMGUARD_OTEL_TLS_CERT", "trust/collector-client.pem"),
            ("PERMGUARD_OTEL_TLS_KEY", "trust/collector-client.key"),
            ("PERMGUARD_OTEL_HEADERS_REF", "otel-collector-headers"),
        ] {
            assert!(
                settings.contains(&(key.to_owned(), value.to_owned())),
                "{key} = {value} in {settings:?}"
            );
        }
        for refused in [
            "host:\n  otel:\n    headers: authorization=Bearer x\n",
            "host:\n  otel:\n    tls:\n      skip_verify: \"true\"\n",
        ] {
            assert!(ConfigFile::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn test_parse_reads_every_documented_section() {
        let file = ConfigFile::parse(FULL).expect("the file parses");

        assert_eq!(
            file.public.http.as_ref().and_then(EndpointSection::addr),
            Some("0.0.0.0:5556".to_owned())
        );
        assert_eq!(file.host.addr.as_deref(), Some("0.0.0.0:5558"));
        assert_eq!(file.admin.addr.as_deref(), Some("127.0.0.1:5557"));
    }

    #[test]
    fn test_settings_yield_one_pair_per_declared_value() {
        assert_eq!(
            settings_of(FULL),
            vec![
                (
                    SETTING_PUBLIC_HTTP_ADDR.to_owned(),
                    "0.0.0.0:5556".to_owned()
                ),
                (
                    SETTING_PUBLIC_GRPC_ADDR.to_owned(),
                    "0.0.0.0:5556".to_owned()
                ),
                (SETTING_TELEMETRY_ADDR.to_owned(), "0.0.0.0:5558".to_owned()),
                (SETTING_ADMIN_ADDR.to_owned(), "127.0.0.1:5557".to_owned()),
            ]
        );
    }

    #[test]
    fn test_absent_sections_yield_no_settings_except_the_host_default() {
        // The Server Host surface is the one setting a silent file still carries: every other
        // absent key stays absent, so it can never overwrite an earlier layer.
        assert!(
            settings_of("public:\n  http: 0.0.0.0:5556\n")
                .iter()
                .all(|(key, _)| key == SETTING_PUBLIC_HTTP_ADDR
                    || key == SETTING_PUBLIC_GRPC_ADDR
                    || key == SETTING_TELEMETRY_ADDR)
        );
        assert_eq!(
            settings_of("{}"),
            vec![(
                SETTING_TELEMETRY_ADDR.to_owned(),
                DEFAULT_TELEMETRY_ADDR.to_owned()
            )]
        );
    }

    #[test]
    fn test_a_silent_file_gets_the_host_role_port() {
        let settings = settings_of("public:\n  http: 0.0.0.0:5556\n");
        assert!(
            settings.contains(&(
                SETTING_TELEMETRY_ADDR.to_owned(),
                DEFAULT_TELEMETRY_ADDR.to_owned()
            )),
            "a file that says nothing about the Host surface serves it on the role port"
        );
    }

    #[test]
    fn test_the_host_surface_opt_out_is_explicit_and_carried() {
        // `off` travels as written; `Config::telemetry_addr` is what reads it back as no address.
        let settings = settings_of("host:\n  addr: off\n");
        assert!(
            settings.contains(&(SETTING_TELEMETRY_ADDR.to_owned(), "off".to_owned())),
            "{settings:?}"
        );
        assert_eq!(
            settings
                .iter()
                .filter(|(key, _)| key == SETTING_TELEMETRY_ADDR)
                .count(),
            1,
            "an explicit value suppresses the default"
        );
    }

    #[test]
    fn test_the_host_section_is_the_telemetry_section() {
        // Same section, two spellings: `host` is the name, `telemetry` the accepted older one.
        let renamed = settings_of("host:\n  addr: 0.0.0.0:6000\n");
        let dated = settings_of("telemetry:\n  addr: 0.0.0.0:6000\n");
        assert_eq!(renamed, dated);
    }

    #[test]
    fn test_the_drain_timeout_is_carried() {
        let settings = settings_of("shutdown:\n  timeout: 40s\n  drain_timeout: 30s\n");
        assert!(settings.contains(&(SETTING_SHUTDOWN_DRAIN_TIMEOUT.to_owned(), "30s".to_owned())));
        assert!(settings.contains(&(SETTING_SHUTDOWN_TIMEOUT.to_owned(), "40s".to_owned())));
    }

    #[test]
    fn test_the_admin_public_url_is_carried() {
        let settings = settings_of(
            "admin:\n  addr: 0.0.0.0:5444\n  public_url: https://ops.example.com:5444\n",
        );
        assert!(settings.contains(&(
            SETTING_ADMIN_PUBLIC_URL.to_owned(),
            "https://ops.example.com:5444".to_owned()
        )));
    }

    #[test]
    fn test_the_host_public_url_is_carried() {
        let settings =
            settings_of("host:\n  addr: 0.0.0.0:5443\n  public_url: https://ops.example.com\n");
        assert!(settings.contains(&(
            SETTING_TELEMETRY_PUBLIC_URL.to_owned(),
            "https://ops.example.com".to_owned()
        )));
    }

    #[test]
    fn test_public_protocol_surfaces_can_be_configured_independently() {
        assert_eq!(
            settings_of(
                "public:\n  http:\n    enabled: false\n  grpc:\n    enabled: true\n    addr: 0.0.0.0:5557\n"
            ),
            vec![
                (SETTING_PUBLIC_HTTP_ENABLED.to_owned(), "false".to_owned()),
                (SETTING_PUBLIC_GRPC_ENABLED.to_owned(), "true".to_owned()),
                (
                    SETTING_PUBLIC_GRPC_ADDR.to_owned(),
                    "0.0.0.0:5557".to_owned()
                ),
                (
                    SETTING_TELEMETRY_ADDR.to_owned(),
                    DEFAULT_TELEMETRY_ADDR.to_owned()
                ),
            ]
        );
    }

    #[test]
    fn test_host_auth_reads_public_grants_and_refuses_what_is_never_public() {
        let file = ConfigFile::parse(
            "host:\n  authz:\n    public:\n      - operations: [catalog.read]\n        selector: plane/control/*\n",
        )
        .expect("the file parses");
        let auth = file.host_auth().expect("the auth section reads");
        assert_eq!(auth.public.len(), 1);
        assert_eq!(auth.public[0].resource_types, vec!["*"]);

        let admin = ConfigFile::parse(
            "host:\n  authz:\n    public:\n      - operations: [identities.write]\n        selector: plane/authority\n",
        )
        .expect("the file parses");
        let error = admin.host_auth().expect_err("never public").to_string();
        assert!(error.contains("never public"), "{error}");

        // Nor any other administrative operation (BUG-0202): who may call and the Host's custody
        // are administered by an authenticated principal, whatever the profile.
        for administrative in [
            "keys.admin",
            "identity.admin",
            "membership.admin",
            "backup.manage",
            "gc.manage",
            "identities.read",
            "tokens.read",
            "tokens.revoke",
        ] {
            let file = ConfigFile::parse(&format!(
                "host:\n  authz:\n    public:\n      - operations: [catalog.read, {administrative}]\n        selector: host\n"
            ))
            .expect("the file parses");
            let error = file.host_auth().expect_err(administrative).to_string();
            assert!(
                error.contains("host.authz.public[0]") && error.contains(administrative),
                "{error}"
            );
        }

        // Ending a membership this Host follows asks `membership.admin`: `members.revoke` on the
        // Host is asked of nothing, and is refused rather than kept.
        let revoking = |selector: &str| {
            ConfigFile::parse(&format!(
                "host:\n  authz:\n    public:\n      - operations: [members.revoke]\n        selector: {selector}\n"
            ))
            .expect("the file parses")
            .host_auth()
        };
        for nothing in ["host", "host/*", "plane/authority"] {
            let error = revoking(nothing).expect_err(nothing).to_string();
            for part in ["host.authz.public[0]", "members.revoke", "administrative"] {
                assert!(error.contains(part), "{error}");
            }
        }
        for coordinated in ["plane/control/*", "plane/data/*"] {
            assert!(revoking(coordinated).is_ok(), "{coordinated}");
        }

        // The credential rules, the sign-in and the setup are gone with the IAM Host: the
        // Authority Plane issues every token.
        for removed in ["principals: []", "authentication: {}", "setup: {}"] {
            assert!(
                ConfigFile::parse(&format!("host:\n  {removed}\n")).is_err(),
                "{removed}"
            );
        }

        let unknown = ConfigFile::parse(
            "host:\n  authz:\n    public:\n      - operations: [catalog.delete]\n        selector: host\n",
        )
        .expect("the file parses");
        assert!(unknown.host_auth().is_err(), "an unregistered operation");
    }

    /// HX-6: a public grant names a Plane's own operation only in a process whose Plane declared
    /// it, and never an administrative one.
    #[test]
    fn test_host_auth_reads_a_plane_s_own_operation_only_where_the_plane_declared_it() {
        use crate::authz::operations::{Class, Known, PlaneOperation};

        let known = Known::new([
            PlaneOperation::new("edge.rules.read", Class::Read),
            PlaneOperation::new("edge.keys.admin", Class::Administrative),
        ]);
        let grant = |operation: &str| {
            ConfigFile::parse(&format!(
                "host:\n  authz:\n    public:\n      - operations: [{operation}]\n        selector: plane/edge/*\n"
            ))
            .expect("the file parses")
        };
        let auth = grant("edge.rules.read")
            .host_auth_knowing(&known)
            .expect("declared");
        assert_eq!(auth.known, known);
        let error = grant("edge.rules.read")
            .host_auth()
            .expect_err("no Plane declared it")
            .to_string();
        assert!(error.contains("edge.rules.read"), "{error}");
        let error = grant("edge.rules.write")
            .host_auth_knowing(&known)
            .expect_err("not declared")
            .to_string();
        assert!(
            error.contains("edge.rules.read"),
            "the declared ones listed: {error}"
        );
        let error = grant("edge.keys.admin")
            .host_auth_knowing(&known)
            .expect_err("administrative")
            .to_string();
        assert!(error.contains("never public"), "{error}");
    }

    #[test]
    fn test_the_removed_peer_session_mode_reaches_its_setting_and_a_pin_is_refused_with_what_replaces_it()
     {
        let settings = settings_of("admin:\n  peer_sessions: disabled\n");
        assert!(settings.contains(&(
            SETTING_ADMIN_PEER_SESSIONS.to_owned(),
            "disabled".to_owned()
        )));
        // What goes away, Host pins: refused at start, naming what replaces each, never ignored.
        for (file, path) in [
            (
                "host:\n  peers:\n    - host_id: 0198f2aa-0000-7000-8000-000000000001\n      fingerprint: \"sha256:aa\"\n",
                "host.peers",
            ),
            (
                "host:\n  join:\n    invitation_file: /run/invitation\n    pin_fingerprint: sha256:ab\n",
                "host.join.pin_fingerprint",
            ),
        ] {
            let error = ConfigFile::parse(file).expect_err("refused").to_string();
            assert!(
                error.contains(&format!("`{path}` is not a setting")),
                "{error}"
            );
            assert!(error.contains("dataPlane.control.identifier"), "{error}");
        }
        // Memberships: a Host joins at start inside a grant, from no invitation file.
        let error = ConfigFile::parse("host:\n  join:\n    invitation_file: /run/invitation\n")
            .expect_err("refused")
            .to_string();
        assert!(
            error.contains("`host.join` is not a setting")
                && error.contains("host members grants create"),
            "{error}"
        );
    }

    #[test]
    fn test_the_coordinator_endpoints_reach_their_setting() {
        // WP-28.7: `host.coordinator_endpoints[]` as lines `<host_id> <endpoint> ...`.
        let settings = settings_of(
            "host:\n  coordinator_endpoints:\n    - host_id: 0198f2aa-0000-7000-8000-000000000001\n      endpoints: [\"https://cp-1:5444\", \"https://cp-2:5444\"]\n",
        );
        assert_eq!(
            settings
                .iter()
                .find(|(name, _)| name == SETTING_HOST_COORDINATOR_ENDPOINTS)
                .map(|(_, value)| value.as_str()),
            Some("0198f2aa-0000-7000-8000-000000000001 https://cp-1:5444 https://cp-2:5444")
        );
        assert!(
            ConfigFile::parse(
                "host:\n  coordinator_endpoints:\n    - host_id: x\n      address: y\n"
            )
            .is_err(),
            "an entry has exactly its two members"
        );
    }

    #[test]
    fn test_the_realm_settings_are_refused_by_name() {
        // A realm was an issuer this server hosted; the Authority Plane issues every token now,
        // and a file that still declares realms stops naming the section.
        for (setting, file) in [
            ("realms", "realms:\n  - name: acme\n"),
            ("realms_from", "realms_from: realms.d\n"),
            ("realmsFrom", "realmsFrom: realms.d\n"),
        ] {
            let error = ConfigFile::parse(file)
                .and_then(|file| file.reject_unknown_sections([]))
                .expect_err("a removed setting is refused")
                .to_string();
            assert!(error.contains(setting), "{setting}: {error}");
        }
    }

    #[test]
    fn test_unknown_key_is_rejected() {
        let unknown_section = ConfigFile::parse("public:\n  http: 0.0.0.0:5556\nnope: 1\n")
            .expect("an unclaimed section still parses");
        assert!(unknown_section.reject_unknown_sections([]).is_err());

        assert!(ConfigFile::parse("public:\n  htpp: 0.0.0.0:5556\n").is_err());
    }

    #[test]
    fn test_tls_material_is_read_from_the_section_of_the_surface_it_belongs_to() {
        let settings = settings_of(
            "public:\n  http: 0.0.0.0:5556\n  tls:\n    cert: /tls/public.pem\n    key: /tls/public.key\n\
             admin:\n  addr: 127.0.0.1:5557\n  tls:\n    cert: /tls/admin.pem\n    key: /tls/admin.key\n    client_auth: credential\n",
        );

        assert!(settings.contains(&(
            SETTING_PUBLIC_TLS_CERT.to_owned(),
            "/tls/public.pem".to_owned()
        )));
        assert!(settings.contains(&(
            SETTING_ADMIN_TLS_CLIENT_AUTH.to_owned(),
            "credential".to_owned()
        )));
    }

    #[test]
    fn test_the_telemetry_section_offers_no_client_authority() {
        // `client_ca` under telemetry is a typo or a misunderstanding; either way the file is refused
        // rather than quietly serving without the mutual authentication somebody thought they asked
        // for.
        assert!(
            ConfigFile::parse(
                "telemetry:\n  addr: 0.0.0.0:5558\n  tls:\n    client_ca: /tls/clients.pem\n"
            )
            .is_err()
        );
    }

    /// `req1-iam-community.md` Configure a listener, What goes away: a listener's `client_ca`,
    /// `allow` and `crl`, and `admin.allow`, are refused at start by their path, each naming what
    /// replaces it; `authorityPlane.egress.allow` is no listener's and stays.
    #[test]
    fn test_a_listener_client_authority_allow_list_or_crl_is_refused_naming_what_replaces_it() {
        for (file, at, replaced) in [
            (
                "public:\n  tls:\n    cert: c\n    key: k\n    client_ca: ca.pem\n",
                "public.tls.client_ca",
                "client_auth: credential",
            ),
            (
                "admin:\n  tls:\n    crl: ca.crl\n",
                "admin.tls.crl",
                "permguard authority identity-sources",
            ),
            (
                "admin:\n  allow: [\"cn:ops\"]\n",
                "admin.allow",
                "authorization_details",
            ),
            (
                "dataPlane:\n  public:\n    grpc:\n      tls:\n        allow: [\"cn:ops\"]\n",
                "dataPlane.public.grpc.tls.allow",
                "authorization_details",
            ),
        ] {
            let refused = ConfigFile::parse(file)
                .expect_err("a retired listener setting")
                .to_string();
            assert!(
                refused.contains(&format!("`{at}`")) && refused.contains(replaced),
                "{refused}"
            );
        }
        ConfigFile::parse("authorityPlane:\n  egress:\n    allow: [10.0.0.0/8]\n")
            .expect("the trust fetcher's egress is no listener's");
        let retired = ConfigFile::parse(
            "public:\n  tls:\n    cert: c\n    key: k\n    client_auth: optional\n",
        )
        .expect("read as text")
        .settings();
        assert!(retired.contains(&(
            SETTING_PUBLIC_TLS_CLIENT_AUTH.to_owned(),
            "optional".to_owned()
        )));
    }

    #[test]
    fn test_malformed_yaml_is_rejected() {
        assert!(ConfigFile::parse("public: [unclosed\n").is_err());
    }

    #[test]
    fn test_a_claimed_section_is_kept_and_readable() {
        let file =
            ConfigFile::parse("public:\n  http: 0.0.0.0:5556\nsso:\n  issuer: https://idp\n")
                .expect("the file parses");

        assert!(file.reject_unknown_sections(["sso"]).is_ok());
        assert!(file.section("sso").is_some());
        assert_eq!(
            file.extra_sections()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            vec!["sso"]
        );
        // Claiming a section does not change the typed settings the file contributes.
        assert_eq!(
            file.settings(),
            vec![
                (
                    SETTING_PUBLIC_HTTP_ADDR.to_owned(),
                    "0.0.0.0:5556".to_owned()
                ),
                (
                    SETTING_PUBLIC_GRPC_ADDR.to_owned(),
                    "0.0.0.0:5556".to_owned()
                ),
                (
                    SETTING_TELEMETRY_ADDR.to_owned(),
                    DEFAULT_TELEMETRY_ADDR.to_owned()
                ),
            ]
        );
    }

    #[test]
    fn test_an_unclaimed_section_is_named_in_the_error() {
        let file = ConfigFile::parse("sso:\n  issuer: https://idp\n").expect("the file parses");

        let error = file
            .reject_unknown_sections([])
            .expect_err("nobody claimed the section");
        assert!(format!("{error}").contains("sso"));
    }

    #[test]
    fn test_load_reports_a_missing_file_instead_of_falling_back() {
        let error = ConfigFile::load(Path::new("/nonexistent/permguard/config.yml"))
            .expect_err("a missing file is an error");

        assert!(format!("{error:#}").contains("/nonexistent/permguard/config.yml"));
    }

    #[test]
    fn test_the_storage_section_reads_declared_values_tuples_and_floors() {
        let file = ConfigFile::parse(
            "storage:\n  volume:\n    storage_class: fast-ssd\n    driver: ebs.csi.aws.com\n  qualified:\n    - storage_class: fast-ssd\n      driver: ebs.csi.aws.com\n      filesystem: ext4\n      version: 6.8.0\n      evidence: QUAL-2026-01\n      encryption: aws-kms\n      revision: \"3\"\n      expires_at: 2027-07-01T00:00:00Z\n  compatibility_mode: \"true\"\n  floors:\n    free_bytes: 2G\n    free_inodes: \"50000\"\n",
        )
        .expect("the file parses");
        let volume = file.volume().expect("the section is valid");
        assert_eq!(volume.storage_class.as_deref(), Some("fast-ssd"));
        assert_eq!(volume.driver.as_deref(), Some("ebs.csi.aws.com"));
        assert_eq!(volume.qualified.len(), 1);
        assert_eq!(volume.qualified[0].tuple.filesystem, "ext4");
        assert_eq!(volume.qualified[0].evidence, "QUAL-2026-01");
        assert_eq!(
            (
                volume.qualified[0].encryption.as_deref(),
                volume.qualified[0].revision.as_deref(),
                volume.qualified[0].expires_at
            ),
            (Some("aws-kms"), Some("3"), Some(1_814_400_000))
        );
        assert!(volume.compatibility_mode);
        assert_eq!(volume.floors.free_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(volume.floors.free_inodes, 50_000);
        assert_eq!(
            volume.floors.maintenance_bytes,
            crate::volume::DEFAULT_MAINTENANCE_BYTES
        );
    }

    #[test]
    fn test_the_storage_section_reads_the_maintenance_reserve_and_the_quotas() {
        let file = ConfigFile::parse(
            "storage:\n  floors:\n    free_bytes: 1G\n    maintenance_bytes: 32M\n    maintenance_inodes: \"200\"\n  quotas:\n    host:\n      bytes: 100G\n",
        )
        .expect("the file parses");
        let volume = file.volume().expect("the section is valid");
        assert_eq!(volume.floors.maintenance_bytes, 32 * 1024 * 1024);
        assert_eq!(volume.floors.maintenance_inodes, 200);
        assert_eq!(volume.quotas.host.bytes, Some(100 * 1024 * 1024 * 1024));
        assert_eq!(volume.quotas.host.inodes, None, "absent is unlimited");
        assert!(volume.quotas.planes.is_empty());
    }

    #[test]
    fn test_a_small_floor_set_alone_keeps_a_reserve_within_it() {
        let volume =
            ConfigFile::parse("storage:\n  floors:\n    free_bytes: 8M\n    free_inodes: \"50\"\n")
                .expect("the file parses")
                .volume()
                .expect("a floor set before the reserve existed still loads");
        assert_eq!(volume.floors.maintenance_bytes, 8 * 1024 * 1024);
        assert_eq!(volume.floors.maintenance_inodes, 50);
    }

    #[test]
    fn test_an_absent_storage_section_is_the_defaults() {
        let volume = ConfigFile::parse(FULL)
            .expect("the file parses")
            .volume()
            .expect("valid");
        assert_eq!(volume, crate::volume::VolumeConfig::default());
        assert!(!volume.compatibility_mode);
        assert_eq!(volume.floors, crate::volume::Floors::default());
    }

    #[test]
    fn test_a_malformed_storage_section_is_refused() {
        let tuple = "    - storage_class: a\n      driver: b\n      filesystem: ext4\n      version: 6\n      evidence: e\n";
        for (text, why) in [
            ("storage:\n  qualified:\n".to_owned() + tuple + tuple, "a repeated tuple"),
            (
                "storage:\n  qualified:\n    - storage_class: a\n      driver: b\n      filesystem: ext4\n      version: 6\n      evidence: \"\"\n".to_owned(),
                "empty evidence",
            ),
            ("storage:\n  compatibility_mode: perhaps\n".to_owned(), "not a boolean"),
            (
                "storage:\n  qualified:\n    - storage_class: a\n      driver: b\n      filesystem: ext4\n      version: 6\n      evidence: e\n      expires_at: soon\n".to_owned(),
                "an expiry that is no time",
            ),
            (
                "storage:\n  qualified:\n    - storage_class: a\n      driver: b\n      filesystem: ext4\n      version: 6\n      evidence: e\n      encryption: \" \"\n".to_owned(),
                "an empty encryption mechanism",
            ),
            ("storage:\n  floors:\n    free_bytes: lots\n".to_owned(), "not a size"),
            ("storage:\n  floors:\n    free_inodes: \"0\"\n".to_owned(), "zero inodes"),
            (
                "storage:\n  floors:\n    free_bytes: 8M\n    maintenance_bytes: 9M\n".to_owned(),
                "a reserve beyond the floor",
            ),
            (
                "storage:\n  floors:\n    maintenance_bytes: \"0\"\n".to_owned(),
                "an empty reserve",
            ),
            ("storage:\n  quotas:\n    host:\n      bytes: lots\n".to_owned(), "a quota that is not a size"),
            (
                "storage:\n  quotas:\n    planes:\n      control:\n        inodes: many\n".to_owned(),
                "a quota that is not a count",
            ),
            (
                "storage:\n  quotas:\n    host:\n      inodes: \"0\"\n".to_owned(),
                "a quota of zero inodes",
            ),
            (
                "storage:\n  quotas:\n    planes:\n      ghostplane:\n        bytes: 512M\n".to_owned(),
                "a quota for a Plane that does not exist",
            ),
            (
                "storage:\n  quotas:\n    planes:\n      control:\n        bytes: 40G\n".to_owned(),
                "a Plane's quota, which no directory of its own measures (BUG-0062)",
            ),
            ("storage:\n  volume:\n    driver: \" \"\n".to_owned(), "an empty driver"),
        ] {
            let refused = ConfigFile::parse(&text)
                .expect("the file parses: the section is refused by validation")
                .volume()
                .expect_err(why)
                .to_string();
            assert!(refused.contains("storage"), "{why}: {refused}");
        }
        assert!(
            ConfigFile::parse("storage:\n  qualifed: []\n").is_err(),
            "a misspelled key is refused"
        );
    }
}
