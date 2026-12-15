// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! ConfigFile class: reads and parses the YAML configuration file named on the command line.
//!
//! The binary never looks for a configuration file on its own. The path always arrives as the
//! positional argument of the invocation, so a container or orchestrator supplies its own default
//! through the command it runs. The file may in turn name a directory of one-realm files
//! (`realms_from`); those are read here too, as part of loading the file that named them.
//!
//! Sections this crate does not know about are kept, not rejected: a build that adds capabilities
//! claims its own sections by name and reads them back with [`ConfigFile::section`]. Whatever nobody
//! claims is reported by [`ConfigFile::reject_unknown_sections`], so a typo is still an error.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_norway::Value;

use crate::config::experimental_setting_key;
use crate::config::{
    DEFAULT_TELEMETRY_ADDR, SETTING_ADMIN_ADDR, SETTING_ADMIN_PEER_SESSIONS,
    SETTING_ADMIN_PUBLIC_URL, SETTING_ADMIN_TLS_CERT, SETTING_ADMIN_TLS_CLIENT_AUTH,
    SETTING_ADMIN_TLS_KEY, SETTING_ADMIN_TLS_MIN_VERSION, SETTING_ASSURANCE_ADDED_CONTROLS,
    SETTING_ASSURANCE_PROFILE, SETTING_AUDIT_CHECKPOINTS_MAX_LAG, SETTING_AUDIT_DIRECTORY,
    SETTING_AUDIT_PSEUDONYM_ENABLED, SETTING_AUDIT_PSEUDONYM_KEY_REF,
    SETTING_AUDIT_PSEUDONYM_KEY_VERSION, SETTING_AUDIT_REFUSALS, SETTING_AUDIT_RETENTION,
    SETTING_AUDIT_RETENTION_SECURITY, SETTING_AUDIT_SINK, SETTING_AUTOGENERATE,
    SETTING_BACKUP_DESTRUCTION, SETTING_BACKUP_ENCRYPTION_PROFILE, SETTING_BACKUP_RECOVERY_KEY,
    SETTING_BACKUP_RECOVERY_KEY_ID, SETTING_BACKUP_RETENTION, SETTING_DEVELOPMENT_MODE,
    SETTING_DUAL_CONTROL_APPROVAL_TTL, SETTING_HOST_COORDINATOR_ENDPOINTS,
    SETTING_HOST_IDENTITY_SUITE, SETTING_HOST_IDENTITY_WITNESS, SETTING_HOST_IDENTITY_WITNESS_FILE,
    SETTING_HOST_JOIN_GROUPS, SETTING_HOST_JOIN_INVITATION_FILE, SETTING_HOST_JOIN_NAME,
    SETTING_HOST_JOIN_PIN_FINGERPRINT, SETTING_HOST_PEERS, SETTING_ISSUER, SETTING_KEYS_CUSTODY,
    SETTING_KEYS_DIRECTORY, SETTING_KEYS_ENABLED, SETTING_KEYS_IDENTITY_CUSTODY,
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
    SETTING_OTEL_SAMPLE_RATE, SETTING_PUBLIC_DISCLOSE_BUILD, SETTING_PUBLIC_ERROR_DETAIL,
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
    HOST_ATTESTATION, SETTING_AUDIT_CHECKPOINT_INTERVAL, SETTING_AUDIT_HOST_DEAD_AFTER,
    SETTING_AUDIT_QUARANTINE_HOST_QUOTA, SETTING_AUDIT_QUARANTINE_QUOTA,
    SETTING_AUDIT_QUARANTINE_RETENTION, SETTING_AUDIT_SHIP_INTERVAL, SETTING_DPOP_JTI_CACHE,
    SETTING_DPOP_JTI_PER_PRINCIPAL, SETTING_DPOP_NONCE_LIFETIME, SETTING_INVENTORY_HOST_DEAD_AFTER,
    SETTING_INVENTORY_REPORT_INTERVAL, SETTING_PEER_ADDR, SETTING_PEER_PUBLIC_URL,
    SETTING_PLATFORM_ANCHOR, SETTING_PLATFORM_IDENTIFIER, SETTING_PLATFORM_REFRESH,
    SETTING_PLATFORM_URL, SETTING_REVOCATION_MAX_STALENESS, SETTING_REVOCATION_REFRESH,
    SETTING_TENANTS_FENCE_ACK_TIMEOUT,
};
use crate::realm::{
    ClaimMapping, ExchangeProfileClaims, ExchangeProfileConfig, ExchangeProfilePrivileges,
    ExchangeProfileSource, ExchangeTokenValidation, PrivilegeEmit, PrivilegeRule, RealmInput,
    TrustedAttesterConfig,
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
    "attestation",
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
    /// that pseudonymises it. These are the server's own, and the defaults every realm inherits.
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
    /// The Host's own attestation (target).
    #[serde(default)]
    attestation: crate::attestation::AttestationSection,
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
    /// compatibility mode and the safety floors. Structured, so carried from the file only, like
    /// `realms`; read with [`ConfigFile::volume`].
    #[serde(default)]
    storage: StorageSection,
    /// The service objectives the deployment declares (TS-5): structured, carried from the file
    /// only, read with [`ConfigFile::objectives`].
    #[serde(default)]
    objectives: crate::objectives::ObjectivesSection,
    /// The issuers this deployment hosts. A list, not a flat setting, so it is carried as structured
    /// configuration rather than through the layered key/value pipeline — realms come from the file
    /// (and, later, a database), never from a single environment variable.
    #[serde(default)]
    realms: Vec<RealmSection>,
    /// A directory of one-realm files, loaded after the list above. File-only for the same reason
    /// `realms` is: which issuers exist is structured configuration, never an environment variable.
    /// The path resolves against this file's own directory — realm files are configuration, and they
    /// travel with the file that names them.
    #[serde(default, alias = "realmsFrom")]
    realms_from: Option<String>,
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

/// One realm as the file declares it, before resolution.
///
/// `name` has no default: a realm without a name is a realm nothing can be routed to, and serde
/// refuses the file rather than inventing one. Every other field — and every nested block — is
/// optional: what a realm does not state, it inherits from the server. The blocks mirror the
/// server's own sections, so a realm overriding its rotation reads exactly like the server setting it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmSection {
    name: String,
    /// How long the PIC Tokens this realm issues stay valid, e.g. `1h`, `30m`.
    #[serde(default, alias = "tokenLifetime")]
    token_lifetime: Option<String>,
    /// Which expiration wins at OAuth-to-PIC initialization: `later`, `pic`, or `oauth`.
    #[serde(default, alias = "tokenInitialExpiryPolicy")]
    token_initial_expiry_policy: Option<String>,
    /// How long cached IdP/attester JWKS remain usable after refresh starts failing.
    #[serde(default, alias = "keyCacheStaleFor")]
    key_cache_stale_for: Option<String>,
    /// Which algorithm this realm signs with: `EdDSA` (default) or `ES256`.
    #[serde(default, alias = "tokenSigningAlgorithm")]
    token_signing_algorithm: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    /// Whether this realm appears in the server's public catalogue. Absent means no.
    #[serde(default)]
    listed: Option<String>,
    /// The realm's token-signing keys — what it signs the tokens it issues with. Its own ring.
    #[serde(default)]
    keys: RealmKeysSection,
    /// The realm's override of the shared `operations` block: the keys that seal its trail, the trail
    /// itself, and its pseudonymisation. Any field absent inherits the server's `operations`.
    #[serde(default)]
    operations: RealmOperationsSection,
    /// Realm-scoped OAuth/PIC Exchange Profiles. Each realm owns its own mappings.
    #[serde(default)]
    exchange_profiles: Vec<ExchangeProfileSection>,
    /// Realm-scoped trusted Proof-of-Relationship attestation issuers.
    #[serde(default)]
    attesters: Vec<TrustedAttesterSection>,
}

/// One Exchange Profile exactly as the file declares it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeProfileSection {
    id: String,
    source: ExchangeProfileSourceSection,
    claims: ExchangeProfileClaimsSection,
    privileges: ExchangeProfilePrivilegesSection,
    #[serde(default, alias = "onUnmatchedScope")]
    on_unmatched_scope: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeProfileSourceSection {
    #[serde(alias = "tokenType")]
    token_type: String,
    format: String,
    issuer: String,
    /// Optional: where to reach the provider's discovery document when that address differs from
    /// the issuer identity.
    #[serde(default, alias = "discoveryUrl")]
    discovery_url: Option<String>,
    audience: String,
    #[serde(default)]
    validation: ExchangeTokenValidationSection,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeTokenValidationSection {
    #[serde(default, alias = "allowedAlgorithms")]
    allowed_algorithms: Vec<String>,
    #[serde(default, alias = "requireExpiration")]
    require_expiration: Option<bool>,
    #[serde(default, alias = "requireTokenType")]
    require_token_type: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeProfileClaimsSection {
    #[serde(default)]
    identity_context: BTreeMap<String, ClaimMappingSection>,
    scopes: ClaimMappingSection,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimMappingSection {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default, rename = "type")]
    value_type: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeProfilePrivilegesSection {
    source: String,
    #[serde(default)]
    rules: Vec<PrivilegeRuleSection>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivilegeRuleSection {
    name: String,
    priority: i32,
    pattern: String,
    emit: PrivilegeEmitSection,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivilegeEmitSection {
    scope: String,
    operation: String,
    #[serde(alias = "resourceType")]
    resource_type: String,
    #[serde(alias = "resourceId")]
    resource_id: String,
}

/// One trusted attestation issuer exactly as the file declares it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedAttesterSection {
    id: String,
    issuer: String,
    jwks_uri: String,
    #[serde(default)]
    proof_types: Vec<String>,
    #[serde(default)]
    formats: Vec<String>,
}

impl TrustedAttesterSection {
    fn to_input(&self) -> TrustedAttesterConfig {
        TrustedAttesterConfig {
            id: self.id.clone(),
            issuer: self.issuer.clone(),
            jwks_uri: self.jwks_uri.clone(),
            proof_types: self.proof_types.clone(),
            formats: self.formats.clone(),
        }
    }
}

impl ExchangeProfileSection {
    fn to_input(&self) -> ExchangeProfileConfig {
        ExchangeProfileConfig {
            id: self.id.clone(),
            source: ExchangeProfileSource {
                token_type: self.source.token_type.clone(),
                format: self.source.format.clone(),
                issuer: self.source.issuer.clone(),
                discovery_url: self.source.discovery_url.clone(),
                audience: self.source.audience.clone(),
                validation: ExchangeTokenValidation {
                    allowed_algorithms: self.source.validation.allowed_algorithms.clone(),
                    require_expiration: self.source.validation.require_expiration.unwrap_or(false),
                    require_token_type: self.source.validation.require_token_type.clone(),
                },
            },
            claims: ExchangeProfileClaims {
                identity_context: self
                    .claims
                    .identity_context
                    .iter()
                    .map(|(key, mapping)| (key.clone(), mapping.to_input()))
                    .collect(),
                scopes: self.claims.scopes.to_input(),
            },
            privileges: ExchangeProfilePrivileges {
                source: self.privileges.source.clone(),
                rules: self
                    .privileges
                    .rules
                    .iter()
                    .map(PrivilegeRuleSection::to_input)
                    .collect(),
            },
            on_unmatched_scope: self
                .on_unmatched_scope
                .clone()
                .unwrap_or_else(|| "reject".to_owned()),
        }
    }
}

impl ClaimMappingSection {
    fn to_input(&self) -> ClaimMapping {
        ClaimMapping {
            from: self.from.clone(),
            value: self.value.clone(),
            value_type: self.value_type.clone(),
            encoding: self.encoding.clone(),
        }
    }
}

impl PrivilegeRuleSection {
    fn to_input(&self) -> PrivilegeRule {
        PrivilegeRule {
            name: self.name.clone(),
            priority: self.priority,
            pattern: self.pattern.clone(),
            emit: PrivilegeEmit {
                scope: self.emit.scope.clone(),
                operation: self.emit.operation.clone(),
                resource_type: self.emit.resource_type.clone(),
                resource_id: self.emit.resource_id.clone(),
            },
        }
    }
}

/// A realm's override of the shared `operations` block. Each sub-block mirrors the server's, so a
/// realm overriding its audit retention reads exactly like the server setting it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmOperationsSection {
    #[serde(default)]
    keys: RealmKeysSection,
    #[serde(default)]
    audit: RealmAuditSection,
    #[serde(default)]
    secrets: RealmSecretsSection,
}

/// A realm's override of the signing-key lifecycle. Any field absent inherits the server's.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmKeysSection {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    publish_ahead: Option<String>,
    #[serde(default)]
    rotate_every: Option<String>,
    #[serde(default)]
    retain: Option<String>,
}

/// A realm's override of its audit trail. Any field absent inherits the server's.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmAuditSection {
    #[serde(default)]
    sink: Option<String>,
    #[serde(default)]
    retention: Option<String>,
    #[serde(default)]
    pseudonym: RealmPseudonymSection,
}

/// A realm's override of how audit subjects are pseudonymised.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmPseudonymSection {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    key_ref: Option<String>,
    #[serde(default)]
    key_version: Option<String>,
}

/// A realm's override of where its secrets come from. Any field absent inherits the server's.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmSecretsSection {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    env_prefix: Option<String>,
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
    /// The public URL this deployment is reached at. Stated, never inferred from a proxy header. It
    /// is the base a realm's `issuer` defaults to (`{url}/realms/<name>`) and, when it carries
    /// a path, what the surface's mount prefix is derived from. The server issues nothing, so this is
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
/// `client_auth: attestation` is the line that turns TLS into mTLS (`req1-iam-community.md`
/// Configure a listener). It is offered on the surfaces where a client has a key to prove, and left
/// out of the telemetry section entirely: a scrape and a kubelet probe have none.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSection {
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
    /// `none` (TLS, the default) or `attestation` (mTLS).
    #[serde(default)]
    client_auth: Option<String>,
    #[serde(default)]
    min_version: Option<String>,
    /// An ingress or a mesh sidecar terminates TLS in front of the surface (WP-2.11): read on the
    /// public surface only; the Host listener never serves behind one.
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
/// One block at the top level is the server's own and the default every realm inherits; a realm's
/// `operations` override has the same shape.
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
    directory: Option<String>,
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

/// One `host.peers[]` entry (WP-2.3): a peer Host pinned by its first identity fingerprint.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerPinSection {
    host_id: String,
    fingerprint: String,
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
    /// Where the Host surface is reachable from outside, when that is not where it binds.
    #[serde(default)]
    public_url: Option<String>,
    /// The Host identity: its key's suite and its external witness (WP-2.2).
    #[serde(default)]
    identity: IdentitySection,
    /// The peer Hosts this one opens sessions with (WP-2.3).
    #[serde(default)]
    peers: Vec<PeerPinSection>,
    /// Where each coordinator is reached besides its memberships' address (WP-28.7).
    #[serde(default)]
    coordinator_endpoints: Vec<CoordinatorEndpointsSection>,
    /// The join a Data Plane Host makes by itself at start (TD-5).
    #[serde(default)]
    join: JoinSection,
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

/// `host.join` (TD-5): what `PERMGUARD_HOST_JOIN_*` say, as the file says it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinSection {
    #[serde(default)]
    invitation_file: Option<String>,
    #[serde(default)]
    pin_fingerprint: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    groups: Option<Vec<String>>,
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
}

/// Listener address for the administrative surface.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminSection {
    #[serde(default)]
    addr: Option<String>,
    /// Where the Host listener is reachable from outside, when that is not where it binds.
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    tls: TlsSection,
    /// Whether the listener serves peer Host sessions: `end_to_end` or `disabled` (WP-2.3).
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
    directory: Option<String>,
    #[serde(default)]
    retention: Option<String>,
    /// How long sealed `security` days are kept; unset, for ever.
    #[serde(default)]
    retention_security: Option<String>,
    /// How the checkpoints leave the volume (WP-5.9).
    #[serde(default)]
    checkpoints: AuditCheckpointsSection,
    /// Whether refused operations are recorded in the trail as well as the log.
    #[serde(default)]
    refusals: Option<String>,
    #[serde(default)]
    pseudonym: PseudonymSection,
}

/// Which secret the pseudonymisation key is, and the version every token names.
///
/// The key itself is not here and never will be: this names it, and the secret store resolves it.
/// How the audit checkpoints leave the volume (WP-5.9).
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditCheckpointsSection {
    /// How long a checkpoint may wait for a coordinator's acknowledgement.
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

        let mut file = Self::parse(&text)
            .with_context(|| format!("parsing the configuration file {}", path.display()))?;
        file.gather_realms_from(path)?;

        Ok(file)
    }

    /// Parses configuration-file text.
    pub fn parse(text: &str) -> Result<Self> {
        let value: Value = serde_norway::from_str(text)?;
        // No Host names its Authority Plane (`req1-iam-community.md` Run a Plane with its
        // attestation): the Platform Plane names it for every space.
        if value.get("authority").is_some() {
            anyhow::bail!(
                "`authority` is no setting of a Host: the Platform Plane names the partition's \
                 Authority Plane for every space, so name the Platform Plane in `platform` \
                 (`url`, `identifier`, `anchor`); the Authority Plane's own operations list is \
                 `authorityPlane.operations`"
            );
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
                 this process's own TLS connection, so the Host listener never serves behind a \
                 proxy or sidecar that terminates TLS"
            );
        }
        // Each of these travels as one word of a line of words (BUG-0357): a value holding a space
        // or a line break would be read as more endpoints, coordinators or pins than the file has.
        for (at, peer) in self.host.peers.iter().enumerate() {
            one_word(&format!("host.peers[{at}].host_id"), &peer.host_id)?;
            one_word(&format!("host.peers[{at}].fingerprint"), &peer.fingerprint)?;
        }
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

    /// Reads the one-realm files in the directory `realms_from` names, appending each to `realms`.
    ///
    /// Every file is one complete realm — the same shape as one `realms:` entry — and is named after
    /// it, so the directory listing is the realm listing. Files load in name order, after the realms
    /// declared inline. Anything surprising refuses to start naming the culprit: a directory that is
    /// not there, a file that does not parse, a file named one thing declaring another, a name
    /// already taken, or a visible entry that is not a realm file at all. Hidden entries are the one
    /// exception — editors and file managers drop them everywhere — and are ignored.
    fn gather_realms_from(&mut self, config_path: &Path) -> Result<()> {
        let Some(named) = self.realms_from.clone() else {
            return Ok(());
        };

        // Relative to the configuration file, not the working directory: realm files are
        // configuration, and they travel with the file that names them.
        let directory = match config_path.parent() {
            Some(parent) if parent != Path::new("") => parent.join(&named),
            _ => PathBuf::from(&named),
        };

        let entries = fs::read_dir(&directory)
            .with_context(|| format!("reading the realms directory {}", directory.display()))?;

        let mut files = Vec::new();
        for entry in entries {
            let entry = entry
                .with_context(|| format!("reading the realms directory {}", directory.display()))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();

            if name.starts_with('.') {
                continue;
            }

            let path = entry.path();
            let is_realm_file = path.is_file()
                && matches!(
                    path.extension().and_then(|extension| extension.to_str()),
                    Some("yml" | "yaml")
                );
            if !is_realm_file {
                bail!(
                    "the realms directory {} contains `{name}`, which is not a realm file: every \
                     visible entry is one realm, `<name>.yml`",
                    directory.display()
                );
            }

            files.push(path);
        }

        // Name order, so the directory contributes realms the way its listing reads.
        files.sort();

        for path in files {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("reading the realm file {}", path.display()))?;
            let realm: RealmSection = serde_norway::from_str(&text)
                .with_context(|| format!("parsing the realm file {}", path.display()))?;

            let stem = path
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_default();
            if realm.name != stem {
                bail!(
                    "the realm file {} declares a realm named `{}`: a realm file is named after its \
                     realm, so the directory listing is the realm listing",
                    path.display(),
                    realm.name
                );
            }

            if self
                .realms
                .iter()
                .any(|existing| existing.name == realm.name)
            {
                bail!(
                    "the realm file {} declares `{}` again: a realm name has to be unique, because \
                     it is what decides whose keys sign and whose trail records",
                    path.display(),
                    realm.name
                );
            }

            self.realms.push(realm);
        }

        Ok(())
    }

    /// The settings this file actually defines, as the configuration-file layer.
    ///
    /// Absent keys are omitted so that they never overwrite a value an earlier layer supplied.
    pub fn settings(&self) -> Vec<(String, String)> {
        // A list is one setting whose value happens to have lines in it, so it travels through the
        // same precedence layers as everything else instead of needing a mechanism of its own.
        let peers = (!self.host.peers.is_empty()).then(|| {
            self.host
                .peers
                .iter()
                .map(|peer| format!("{} {}", peer.host_id, peer.fingerprint))
                .collect::<Vec<_>>()
                .join("\n")
        });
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

        let join_groups = self
            .host
            .join
            .groups
            .as_ref()
            .filter(|groups| !groups.is_empty())
            .map(|groups| groups.join("\n"));

        let candidates = [
            (SETTING_WORKING_DIR, self.working_dir.as_ref()),
            (
                SETTING_HOST_JOIN_INVITATION_FILE,
                self.host.join.invitation_file.as_ref(),
            ),
            (
                SETTING_HOST_JOIN_PIN_FINGERPRINT,
                self.host.join.pin_fingerprint.as_ref(),
            ),
            (SETTING_HOST_JOIN_NAME, self.host.join.name.as_ref()),
            (SETTING_HOST_JOIN_GROUPS, join_groups.as_ref()),
            (SETTING_AUTOGENERATE, self.autogenerate.as_ref()),
            (SETTING_DEVELOPMENT_MODE, self.development_mode.as_ref()),
            (SETTING_ISSUER, self.public.url.as_ref()),
            (SETTING_HOST_PEERS, peers.as_ref()),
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
            (SETTING_AUDIT_SINK, self.operations.audit.sink.as_ref()),
            (
                SETTING_AUDIT_REFUSALS,
                self.operations.audit.refusals.as_ref(),
            ),
            (
                SETTING_AUDIT_DIRECTORY,
                self.operations.audit.directory.as_ref(),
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
                SETTING_KEYS_DIRECTORY,
                self.operations.keys.directory.as_ref(),
            ),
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
        settings.extend(self.attestation.settings(HOST_ATTESTATION));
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
        use crate::authz::{operations, resource_types};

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
            // Who may call, and the Host's custody, are never anybody's to change: accounts, tokens,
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

    /// Returns the realms this file declares, as raw overrides to be resolved against the server.
    ///
    /// No value is parsed here — a duration or a boolean is read by the same rules the server uses,
    /// which live where the server configuration is resolved. This only carries what the file said,
    /// in the file's order, so the catalogue and the log list realms the way an operator wrote them.
    pub fn realms(&self) -> Vec<RealmInput> {
        self.realms
            .iter()
            .map(|realm| RealmInput {
                token_lifetime: realm.token_lifetime.clone(),
                token_initial_expiry_policy: realm.token_initial_expiry_policy.clone(),
                key_cache_stale_for: realm.key_cache_stale_for.clone(),
                token_signing_algorithm: realm.token_signing_algorithm.clone(),
                name: realm.name.clone(),
                issuer: realm.issuer.clone(),
                listed: realm.listed.clone(),
                token_keys_enabled: realm.keys.enabled.clone(),
                token_keys_publish_ahead: realm.keys.publish_ahead.clone(),
                token_keys_rotate_every: realm.keys.rotate_every.clone(),
                token_keys_retain: realm.keys.retain.clone(),
                operations_keys_enabled: realm.operations.keys.enabled.clone(),
                operations_keys_publish_ahead: realm.operations.keys.publish_ahead.clone(),
                operations_keys_rotate_every: realm.operations.keys.rotate_every.clone(),
                operations_keys_retain: realm.operations.keys.retain.clone(),
                audit_sink: realm.operations.audit.sink.clone(),
                audit_retention: realm.operations.audit.retention.clone(),
                audit_pseudonym_enabled: realm.operations.audit.pseudonym.enabled.clone(),
                audit_pseudonym_key_ref: realm.operations.audit.pseudonym.key_ref.clone(),
                audit_pseudonym_key_version: realm.operations.audit.pseudonym.key_version.clone(),
                secrets_provider: realm.operations.secrets.provider.clone(),
                secrets_env_prefix: realm.operations.secrets.env_prefix.clone(),
                exchange_profiles: realm
                    .exchange_profiles
                    .iter()
                    .map(ExchangeProfileSection::to_input)
                    .collect(),
                trusted_attesters: realm
                    .attesters
                    .iter()
                    .map(TrustedAttesterSection::to_input)
                    .collect(),
            })
            .collect()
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
    fn test_the_host_join_is_carried_from_the_file() {
        let settings = settings_of(
            "host:\n  join:\n    invitation_file: /var/run/permguard/join/invitation\n    pin_fingerprint: sha256:ab\n    name: dp-a\n    groups: [eu, payments]\n",
        );
        for (key, value) in [
            (
                SETTING_HOST_JOIN_INVITATION_FILE,
                "/var/run/permguard/join/invitation",
            ),
            (SETTING_HOST_JOIN_PIN_FINGERPRINT, "sha256:ab"),
            (SETTING_HOST_JOIN_NAME, "dp-a"),
            (SETTING_HOST_JOIN_GROUPS, "eu\npayments"),
        ] {
            assert!(
                settings.contains(&(key.to_owned(), value.to_owned())),
                "{key}: {settings:?}"
            );
        }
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
            "host:\n  authz:\n    public:\n      - operations: [accounts.write]\n        selector: plane/authority\n",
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
            "accounts.read",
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
    fn test_the_pinned_peers_and_the_peer_session_mode_reach_their_settings() {
        // WP-2.3: `host.peers[]` as lines `<host_id> <fingerprint>`, `admin.peer_sessions` as is.
        let settings = settings_of(
            "host:\n  peers:\n    - host_id: 0198f2aa-0000-7000-8000-000000000001\n      fingerprint: \"sha256:aa\"\n    - host_id: 0198f2aa-0000-7000-8000-000000000002\n      fingerprint: \"sha256:bb\"\nadmin:\n  peer_sessions: disabled\n",
        );
        let find = |key: &str| {
            settings
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(
            find(SETTING_HOST_PEERS).as_deref(),
            Some(
                "0198f2aa-0000-7000-8000-000000000001 sha256:aa\n0198f2aa-0000-7000-8000-000000000002 sha256:bb"
            )
        );
        assert_eq!(
            find(SETTING_ADMIN_PEER_SESSIONS).as_deref(),
            Some("disabled")
        );
        assert!(
            ConfigFile::parse("host:\n  peers:\n    - host_id: x\n      key: y\n").is_err(),
            "a pin has exactly its two members"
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
    fn test_realm_key_cache_stale_window_is_read() {
        let file = ConfigFile::parse(
            "realms:\n  - name: acme\n    tokenLifetime: 1h\n    tokenInitialExpiryPolicy: oauth\n    keyCacheStaleFor: 10m\n",
        )
        .expect("the file parses");

        assert_eq!(
            file.realms()[0].token_initial_expiry_policy.as_deref(),
            Some("oauth")
        );
        assert_eq!(file.realms()[0].key_cache_stale_for.as_deref(), Some("10m"));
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
             admin:\n  addr: 127.0.0.1:5557\n  tls:\n    cert: /tls/admin.pem\n    key: /tls/admin.key\n    client_auth: attestation\n",
        );

        assert!(settings.contains(&(
            SETTING_PUBLIC_TLS_CERT.to_owned(),
            "/tls/public.pem".to_owned()
        )));
        assert!(settings.contains(&(
            SETTING_ADMIN_TLS_CLIENT_AUTH.to_owned(),
            "attestation".to_owned()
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
                "client_auth: attestation",
            ),
            (
                "admin:\n  tls:\n    crl: ca.crl\n",
                "admin.tls.crl",
                "permguard authority attestations",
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

    /// A scratch root of this test's own, never shared with a previous run.
    ///
    /// Unique per call, deliberately: a deterministic path is a path a killed
    /// run leaves behind — sometimes as something that is not a directory —
    /// and the next run then fails on the leftover rather than on the code
    /// under test. Uniqueness costs nothing and removes the whole class.
    fn scratch_root(case: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or_default();
        let root = std::env::temp_dir().join(format!(
            "permguard-realms-from-{case}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("creating the scratch root");

        root
    }

    /// Writes a configuration naming `realms_from: realms.d`, plus one file per `(name, text)` in
    /// that directory, in a scratch root of its own. Returns the configuration file's path.
    fn realms_from_fixture(case: &str, realm_files: &[(&str, &str)], config_body: &str) -> PathBuf {
        let root = scratch_root(case);
        fs::create_dir_all(root.join("realms.d")).expect("creating the realms directory");

        for (name, text) in realm_files {
            fs::write(root.join("realms.d").join(name), text).expect("writing a realm file");
        }

        let config = root.join("config.yml");
        fs::write(&config, format!("realms_from: realms.d\n{config_body}"))
            .expect("writing the configuration under test");

        config
    }

    #[test]
    fn test_realm_files_load_in_name_order_after_the_inline_realms() {
        // Two spellings, one list: the inline realms first, then the directory's in name order —
        // deterministic, so the catalogue never depends on what order a filesystem feels like.
        let config = realms_from_fixture(
            "order",
            &[
                ("beta.yml", "name: beta\n"),
                ("alpha.yml", "name: alpha\ntoken_lifetime: 2h\n"),
            ],
            "realms:\n  - name: acme\n",
        );

        let realms = ConfigFile::load(&config).expect("the file loads").realms();

        let names: Vec<&str> = realms.iter().map(|realm| realm.name.as_str()).collect();
        assert_eq!(names, ["acme", "alpha", "beta"]);
        assert_eq!(realms[1].token_lifetime.as_deref(), Some("2h"));
    }

    #[test]
    fn test_a_realm_file_is_named_after_the_realm_it_declares() {
        // The directory listing is the realm listing. A file named one thing declaring another
        // makes the listing lie, so it is refused rather than trusted.
        let config = realms_from_fixture("misnamed", &[("acme.yml", "name: globex\n")], "");

        let error = ConfigFile::load(&config).expect_err("the mismatch is an error");

        let message = format!("{error:#}");
        assert!(message.contains("acme.yml"), "{message}");
        assert!(message.contains("globex"), "{message}");
    }

    #[test]
    fn test_a_realm_declared_inline_and_as_a_file_is_refused() {
        let config = realms_from_fixture(
            "duplicate",
            &[("acme.yml", "name: acme\n")],
            "realms:\n  - name: acme\n",
        );

        let error = ConfigFile::load(&config).expect_err("the duplicate is an error");

        let message = format!("{error:#}");
        assert!(message.contains("acme"), "{message}");
        assert!(message.contains("unique"), "{message}");
    }

    #[test]
    fn test_a_missing_realms_directory_is_an_error() {
        // The file names a directory that is not there: the configuration lies about the
        // deployment, and a lie is refused rather than quietly shrugged into zero realms.
        let root = scratch_root("missing");
        let config = root.join("config.yml");
        fs::write(&config, "realms_from: realms.d\n").expect("writing the configuration");

        let error = ConfigFile::load(&config).expect_err("the missing directory is an error");

        assert!(format!("{error:#}").contains("realms.d"));
    }

    #[test]
    fn test_a_realm_file_that_does_not_parse_is_named_in_the_error() {
        let config = realms_from_fixture(
            "unparsable",
            &[("acme.yml", "name: acme\nno_such_field: 1\n")],
            "",
        );

        let error = ConfigFile::load(&config).expect_err("the unknown field is an error");

        assert!(format!("{error:#}").contains("acme.yml"));
    }

    #[test]
    fn test_a_stray_file_in_the_realms_directory_is_refused() {
        // A visible entry that is not a realm file would be a realm the listing shows and the
        // server ignores — the silent kind of wrong. Refused, naming it.
        let config = realms_from_fixture(
            "stray",
            &[("acme.yml", "name: acme\n"), ("notes.txt", "scratch\n")],
            "",
        );

        let error = ConfigFile::load(&config).expect_err("the stray file is an error");

        assert!(format!("{error:#}").contains("notes.txt"));
    }

    #[test]
    fn test_hidden_entries_in_the_realms_directory_are_ignored() {
        // Editors and file managers drop hidden files everywhere; a lab that refuses to start over
        // a .DS_Store is not strict, it is broken.
        let config = realms_from_fixture(
            "hidden",
            &[("acme.yml", "name: acme\n"), (".DS_Store", "junk")],
            "",
        );

        let realms = ConfigFile::load(&config).expect("the file loads").realms();

        assert_eq!(realms.len(), 1);
        assert_eq!(realms[0].name, "acme");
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
