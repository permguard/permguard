// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Config class: typed runtime settings assembled from layered inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::api::Disclosure;
use crate::audit::AuditDestination;
use crate::config_section::{AnyConfigSection, ConfigSection};
use crate::keys::KEY_SET_MAX_AGE;
use crate::limits::{Limits, PeerBlock};
use crate::logging::{LogFormat, LogLevel};
use crate::peer::{
    AllowedPeer, CoordinatorEndpoints, PeerSessions, PeerSessionsReport, PinnedPeer,
};
use crate::realm::{
    EXCHANGE_ON_UNMATCHED_SCOPE_REJECT, EXCHANGE_SOURCE_FORMAT_JWT,
    EXCHANGE_SOURCE_OAUTH_ACCESS_TOKEN, ExchangeProfileConfig, RealmConfig, RealmInput,
    TokenInitialExpiryPolicy, TrustedAttesterConfig,
};
use crate::secrets::{SecretProvider, SecretRef};
use crate::tls::TlsSettings;

/// Runtime setting key for the product version.
pub const SETTING_VERSION: &str = "PERMGUARD_VERSION";

/// Runtime setting key for the banner copyright year.
pub const SETTING_COPYRIGHT_YEAR: &str = "PERMGUARD_COPYRIGHT_YEAR";

/// Runtime setting key for the banner copyright holder.
pub const SETTING_COPYRIGHT_HOLDER: &str = "PERMGUARD_COPYRIGHT_HOLDER";

/// Runtime setting key for the directory this deployment keeps everything in.
///
/// This is the volume: secrets, transport material and whatever the server writes all live inside
/// it, and every relative path in the configuration resolves against it. A container points it at a
/// mount; a developer leaves it at the default and finds `.volume` beside the repository.
///
/// One setting instead of three, because the three were never independent: a deployment that moved
/// its secrets somewhere else moved all of it.
pub const SETTING_WORKING_DIR: &str = "PERMGUARD_WORKING_DIR";

/// Runtime setting key for whether the server may create material it was not given.
pub const SETTING_AUTOGENERATE: &str = "PERMGUARD_AUTOGENERATE";

/// Runtime setting key for whether this deployment is somebody's laptop.
///
/// One switch, stated once, that every other relaxation has to be justified against. Without it a
/// build ends up with a handful of individually reasonable conveniences — generate what is missing,
/// accept any client the authority signed, warn instead of refuse — each of which is right in
/// development and none of which is right in production, and no single place to read which of the
/// two you are looking at.
pub const SETTING_DEVELOPMENT_MODE: &str = "PERMGUARD_DEVELOPMENT_MODE";

/// Runtime setting key for the public URL this deployment is reached at.
pub const SETTING_ISSUER: &str = "PERMGUARD_ISSUER";

/// Runtime setting key for the path the public surface is mounted under.
pub const SETTING_PUBLIC_PATH_PREFIX: &str = "PERMGUARD_PUBLIC_PATH_PREFIX";

/// Runtime setting key for the public HTTP listen address.
pub const SETTING_PUBLIC_HTTP_ADDR: &str = "PERMGUARD_PUBLIC_HTTP_ADDR";

/// Runtime setting key for whether the public HTTP routes are served.
pub const SETTING_PUBLIC_HTTP_ENABLED: &str = "PERMGUARD_PUBLIC_HTTP_ENABLED";

/// Runtime setting key for the public gRPC listen address.
pub const SETTING_PUBLIC_GRPC_ADDR: &str = "PERMGUARD_PUBLIC_GRPC_ADDR";

/// Runtime setting key for whether the public gRPC routes are served.
pub const SETTING_PUBLIC_GRPC_ENABLED: &str = "PERMGUARD_PUBLIC_GRPC_ENABLED";

/// Runtime setting key for the telemetry listen address.
///
/// # Access, retention and privacy
///
/// The listener is authenticated or network-scoped: bind it to loopback, give it TLS with
/// `PERMGUARD_TELEMETRY_TLS_CERT` and `PERMGUARD_TELEMETRY_TLS_KEY`, or restrict who reaches it at
/// the network (the Helm chart's `networkPolicy.telemetry.from`). A listener reachable beyond the
/// host without TLS is reported at startup.
///
/// What it serves holds no tenant data by construction: metric labels come from a closed registry
/// with no tenant, resource, principal, request, stream or policy identifier, and the series are
/// aggregates. The process keeps current values only, in memory, and holds no history; retention
/// is the scraper's, and a deployment sets it in its monitoring system. Logs carry zone and ledger
/// ids, never their names, and never payloads, credentials, proofs or policy text.
pub const SETTING_TELEMETRY_ADDR: &str = "PERMGUARD_TELEMETRY_ADDR";

/// Runtime setting key for the URL the Server Host operations surface advertises.
///
/// A listener binds an address; a document publishes one. Behind a Kubernetes Service, an Ingress
/// or a load balancer they are not the same string, so a deployment may say what to publish. The
/// process-level well-known document and the Host `jwks_uri` are built from this when it is set.
pub const SETTING_TELEMETRY_PUBLIC_URL: &str = "PERMGUARD_TELEMETRY_PUBLIC_URL";

/// Runtime setting key for the Host identity key's suite, used when the identity is provisioned
/// (WP-2.2): `pg-ed25519-sha256-v1` (the default) or `pg-p256-sha256-v1`.
pub const SETTING_HOST_IDENTITY_SUITE: &str = "PERMGUARD_HOST_IDENTITY_SUITE";

/// Runtime setting key for the Host identity's external witness, `sha256:<hex>`, kept outside
/// the volume and required from the `production` profile up (WP-2.2).
pub const SETTING_HOST_IDENTITY_WITNESS: &str = "PERMGUARD_HOST_IDENTITY_WITNESS";

/// Runtime setting key for a file holding that witness, read at start: what a replica that reads
/// its own witness names, its orchestrator mounting one per replica (TS-10).
pub const SETTING_HOST_IDENTITY_WITNESS_FILE: &str = "PERMGUARD_HOST_IDENTITY_WITNESS_FILE";

/// Runtime setting key for the peer Hosts this one opens sessions with (WP-2.3): one
/// `<host_id> sha256:<first fingerprint>` per line, each pinned out of band.
pub const SETTING_HOST_PEERS: &str = "PERMGUARD_HOST_PEERS";

/// Runtime setting key for where a member reaches each of its coordinators besides the address
/// its memberships name (iteration 03, WP-28.7): one `<host_id> <endpoint> [<endpoint> ...]` per
/// line, the instances of one Control Plane; a session opens on one and moves to the next when it
/// cannot connect.
pub const SETTING_HOST_COORDINATOR_ENDPOINTS: &str = "PERMGUARD_HOST_COORDINATOR_ENDPOINTS";

/// The Server Host role port every deployment answers on unless told otherwise.
///
/// The Host surface is the one interface every Permguard process exposes identically —
/// discovery, health, readiness, version, and metrics — so a configuration file that says
/// nothing about it gets this address rather than no surface. A deployment that genuinely
/// wants no Host surface must say so: `host.addr: off`.
pub const DEFAULT_TELEMETRY_ADDR: &str = "0.0.0.0:5443";

/// The value that turns the Server Host operations surface off explicitly.
///
/// Case-insensitive. One spelling, on purpose: a family of synonyms is a family of typos that
/// silently bind the default instead of disabling it.
pub const TELEMETRY_ADDR_OFF: &str = "off";

/// Runtime setting key for OTLP trace export: off unless said otherwise.
///
/// When on, spans leave over OTLP/gRPC from a dedicated background thread with a bounded queue:
/// a collector that is down means dropped spans and a warning, never a slower or failing request.
pub const SETTING_OTEL_ENABLED: &str = "PERMGUARD_OTEL_ENABLED";

/// Runtime setting key for the OTLP collector endpoint.
pub const SETTING_OTEL_ENDPOINT: &str = "PERMGUARD_OTEL_ENDPOINT";

/// Runtime setting key for the trace sampling ratio, `0.0`..=`1.0`.
pub const SETTING_OTEL_SAMPLE_RATE: &str = "PERMGUARD_OTEL_SAMPLE_RATE";

/// Runtime setting key for the admin listen address.
pub const SETTING_ADMIN_ADDR: &str = "PERMGUARD_ADMIN_ADDR";
/// Where the Host listener is reached from outside, when that is not where it binds: what the
/// registry's `jwks_uri` and the telemetry listener's redirect name (WP-2.5).
pub const SETTING_ADMIN_PUBLIC_URL: &str = "PERMGUARD_ADMIN_PUBLIC_URL";

/// The invitation handoffs a Data Plane Host joins its coordinator with by itself, at start
/// (iteration 02, TD-5): files mounted from a secret, comma or line separated, one per
/// membership of the replica (its Control Plane tree's and its own).
pub const SETTING_HOST_JOIN_INVITATION_FILE: &str = "PERMGUARD_HOST_JOIN_INVITATION_FILE";
/// The coordinator's fingerprint, stated apart from the invitation: the handoff must name it.
pub const SETTING_HOST_JOIN_PIN_FINGERPRINT: &str = "PERMGUARD_HOST_JOIN_PIN_FINGERPRINT";
/// The member name a join asks for, when the invitation leaves it open.
pub const SETTING_HOST_JOIN_NAME: &str = "PERMGUARD_HOST_JOIN_NAME";
/// The groups a join asks for, comma or line separated, when the invitation leaves them open.
pub const SETTING_HOST_JOIN_GROUPS: &str = "PERMGUARD_HOST_JOIN_GROUPS";
/// The most groups a member belongs to, as a membership records them.
pub const HOST_JOIN_MAX_GROUPS: usize = 16;

/// Runtime setting keys for the TLS material of each surface.
///
/// Three surfaces, three sets, because they answer different questions. The public one and the
/// administrative one can demand a client certificate; telemetry cannot, and that is deliberate — it
/// is scraped by a collector and probed by a kubelet, neither of which should need a client identity
/// to ask whether the process is alive.
pub const SETTING_PUBLIC_TLS_CERT: &str = "PERMGUARD_PUBLIC_TLS_CERT";
/// Private key of [`SETTING_PUBLIC_TLS_CERT`].
pub const SETTING_PUBLIC_TLS_KEY: &str = "PERMGUARD_PUBLIC_TLS_KEY";
/// Authority client certificates on the public surface must be signed by.
pub const SETTING_PUBLIC_TLS_CLIENT_CA: &str = "PERMGUARD_PUBLIC_TLS_CLIENT_CA";
/// `required` (the default) or `optional`: whether the public surface admits a connection without
/// a client certificate, its requests then authenticated by a bearer token (WP-8.1).
pub const SETTING_PUBLIC_TLS_CLIENT_AUTH: &str = "PERMGUARD_PUBLIC_TLS_CLIENT_AUTH";
/// Revocation list client certificates on the public surface are checked against.
pub const SETTING_PUBLIC_TLS_CRL: &str = "PERMGUARD_PUBLIC_TLS_CRL";
/// Lowest protocol version the public surface accepts.
pub const SETTING_PUBLIC_TLS_MIN_VERSION: &str = "PERMGUARD_PUBLIC_TLS_MIN_VERSION";
/// Which peers the public surface answers, of everybody the client authority signed.
///
/// Entries as `cn:name`, `dn:subject` or `sha256:<hex>`, one per line — a `dn:` contains commas,
/// so a comma cannot separate entries. Setting it
/// requires [`SETTING_PUBLIC_TLS_CLIENT_CA`]: without a demanded certificate there is no identity to
/// check, and a list nothing can satisfy is a misconfiguration, not a policy.
pub const SETTING_PUBLIC_TLS_ALLOW: &str = "PERMGUARD_PUBLIC_TLS_ALLOW";
/// Whether an ingress or a mesh sidecar terminates TLS in front of the public surface, which then
/// serves in the clear (WP-2.11, owner decision of 2026-10-10). Without it, from `production` up a
/// Plane public listener in the clear on a bind that is not loopback is refused at Bootstrap. It
/// is the relaxation `tls.terminated_upstream`, which `regulated` refuses, and is published as
/// the listener's `upstream_tls` authentication. Never beside TLS the process serves itself.
pub const SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM: &str = "PERMGUARD_PUBLIC_TLS_TERMINATED_UPSTREAM";
/// The proxies in front of the public listeners, as networks in CIDR notation separated by commas
/// (Iteration 06, D12 to D14). A connection from one of them has its client read from `Forwarded`,
/// or `X-Forwarded-For` without it: the right-most hop the list does not name. A connection from
/// anywhere else is its own client, whatever it forwards. From `production` up, a declared
/// upstream TLS termination without this list is refused at Bootstrap: every client would share
/// the proxy's address. A sidecar on the same pod is `127.0.0.1/32,::1/128`.
pub const SETTING_PUBLIC_TRUSTED_PROXIES: &str = "PERMGUARD_PUBLIC_TRUSTED_PROXIES";
/// Whether the public surface discloses the build it is: version and commit on `/version` and in
/// gRPC `GetInfo`. On by default — `permguard inspect` is built on it — and a deployment that would
/// rather not hand fingerprinting material to whoever can open a socket turns it off; the plane and
/// product names stay, so `inspect` still identifies what answered.
pub const SETTING_PUBLIC_DISCLOSE_BUILD: &str = "PERMGUARD_PUBLIC_DISCLOSE_BUILD";
/// How much an error on the public surface says about the inside: `full` or `minimal`.
///
/// Left unset, `development_mode` decides — full on a workstation, minimal everywhere else — so the
/// safe posture is the one a deployment gets by saying nothing.
pub const SETTING_PUBLIC_ERROR_DETAIL: &str = "PERMGUARD_PUBLIC_ERROR_DETAIL";

/// Certificate chain the administrative surface presents.
pub const SETTING_ADMIN_TLS_CERT: &str = "PERMGUARD_ADMIN_TLS_CERT";
/// Private key of [`SETTING_ADMIN_TLS_CERT`].
pub const SETTING_ADMIN_TLS_KEY: &str = "PERMGUARD_ADMIN_TLS_KEY";
/// Authority client certificates on the administrative surface must be signed by.
pub const SETTING_ADMIN_TLS_CLIENT_CA: &str = "PERMGUARD_ADMIN_TLS_CLIENT_CA";
/// `required` (the default) or `optional`, for the Host listener (WP-8.1).
pub const SETTING_ADMIN_TLS_CLIENT_AUTH: &str = "PERMGUARD_ADMIN_TLS_CLIENT_AUTH";
/// Revocation list client certificates on the administrative surface are checked against.
pub const SETTING_ADMIN_TLS_CRL: &str = "PERMGUARD_ADMIN_TLS_CRL";
/// Lowest protocol version the administrative surface accepts.
pub const SETTING_ADMIN_TLS_MIN_VERSION: &str = "PERMGUARD_ADMIN_TLS_MIN_VERSION";

/// Runtime setting key for the peers the administrative surface answers.
///
/// One entry per line — see [`AllowedPeer`] for the forms. A newline
/// rather than a comma because a distinguished name contains commas, and a separator that appears
/// inside the values it separates is a parser waiting to split somebody's identity in half.
pub const SETTING_ADMIN_ALLOW: &str = "PERMGUARD_ADMIN_ALLOW";

/// Runtime setting key for whether the Host listener serves peer Host sessions (WP-2.3):
/// `end_to_end`, the default on a mutual-TLS listener, or `disabled`, the default otherwise and
/// what a deployment behind a TLS-terminating proxy or sidecar states.
pub const SETTING_ADMIN_PEER_SESSIONS: &str = "PERMGUARD_ADMIN_PEER_SESSIONS";

/// Certificate chain the telemetry surface presents.
pub const SETTING_TELEMETRY_TLS_CERT: &str = "PERMGUARD_TELEMETRY_TLS_CERT";
/// Private key of [`SETTING_TELEMETRY_TLS_CERT`].
pub const SETTING_TELEMETRY_TLS_KEY: &str = "PERMGUARD_TELEMETRY_TLS_KEY";
/// Lowest protocol version the telemetry surface accepts.
pub const SETTING_TELEMETRY_TLS_MIN_VERSION: &str = "PERMGUARD_TELEMETRY_TLS_MIN_VERSION";

/// Runtime setting key for whether transport material is re-read while the server runs.
///
/// On by default. Certificates are renewed on a schedule nobody controls from inside the process,
/// and the alternative to noticing is a restart — which means either an outage every ninety days or,
/// far more often, a certificate that quietly expires because nobody wanted the outage.
pub const SETTING_TLS_RELOAD: &str = "PERMGUARD_TLS_RELOAD";

/// Runtime setting key for how often transport material is re-read.
pub const SETTING_TLS_RELOAD_INTERVAL: &str = "PERMGUARD_TLS_RELOAD_INTERVAL";

/// Runtime setting keys for what a surface refuses to spend on any one client.
///
/// One set for every surface — see [`Limits`] for why, and for what each of them stops.
pub const SETTING_LIMITS_CONNECTIONS: &str = "PERMGUARD_LIMITS_CONNECTIONS";
/// How many of one surface's sockets a single address may hold. Zero disables the bound.
pub const SETTING_LIMITS_CONNECTIONS_PER_PEER: &str = "PERMGUARD_LIMITS_CONNECTIONS_PER_PEER";
/// Addresses exempt from the per-address bound, comma-separated: `10.0.0.1, 192.168.0.0/16, ::1`.
pub const SETTING_LIMITS_PEER_EXEMPT: &str = "PERMGUARD_LIMITS_PEER_EXEMPT";
/// How long one connection may exist. Zero leaves it unbounded, which is the default.
pub const SETTING_LIMITS_CONNECTION_LIFETIME: &str = "PERMGUARD_LIMITS_CONNECTION_LIFETIME";
/// How long a response write may make no progress before the client is given up on.
pub const SETTING_LIMITS_WRITE_STALL_TIMEOUT: &str = "PERMGUARD_LIMITS_WRITE_STALL_TIMEOUT";
/// How many bytes one request head may carry.
pub const SETTING_LIMITS_HEADER_BYTES: &str = "PERMGUARD_LIMITS_HEADER_BYTES";
pub const SETTING_LIMITS_HEADER_FIELDS: &str = "PERMGUARD_LIMITS_HEADER_FIELDS";
/// How many requests one surface has in flight at once.
pub const SETTING_LIMITS_CONCURRENT_REQUESTS: &str = "PERMGUARD_LIMITS_CONCURRENT_REQUESTS";
/// How long one request may take before it is given up on.
pub const SETTING_LIMITS_REQUEST_TIMEOUT: &str = "PERMGUARD_LIMITS_REQUEST_TIMEOUT";
/// How long a client has to finish a TLS handshake.
pub const SETTING_LIMITS_HANDSHAKE_TIMEOUT: &str = "PERMGUARD_LIMITS_HANDSHAKE_TIMEOUT";
/// How long a client has to send a complete request head.
pub const SETTING_LIMITS_HEADER_TIMEOUT: &str = "PERMGUARD_LIMITS_HEADER_TIMEOUT";
/// How many bytes one request body may carry.
pub const SETTING_LIMITS_BODY_BYTES: &str = "PERMGUARD_LIMITS_BODY_BYTES";
/// How many body bytes one surface holds in flight at once (BUG-0056).
pub const SETTING_LIMITS_INFLIGHT_BODY_BYTES: &str = "PERMGUARD_LIMITS_INFLIGHT_BODY_BYTES";

/// Runtime setting key for how much the build says.
pub const SETTING_LOG_LEVEL: &str = "PERMGUARD_LOG_LEVEL";

/// Runtime setting key for the shape records are written in.
pub const SETTING_LOG_FORMAT: &str = "PERMGUARD_LOG_FORMAT";

/// Runtime setting key for the assurance profile: `development`, `production` or `regulated`
/// (WP-2.8). Absent means `production` (owner decision, 2026-10-06).
pub const SETTING_ASSURANCE_PROFILE: &str = "PERMGUARD_ASSURANCE_PROFILE";

/// Runtime setting key for the controls of a higher profile a deployment switches on, by name,
/// comma- or line-separated (the ratchet: added, never removed).
pub const SETTING_ASSURANCE_ADDED_CONTROLS: &str = "PERMGUARD_ASSURANCE_ADDED_CONTROLS";

/// Runtime setting key for how long shutdown is given before the process exits anyway.
pub const SETTING_SHUTDOWN_TIMEOUT: &str = "PERMGUARD_SHUTDOWN_TIMEOUT";

/// Runtime setting key for how long a drain may take inside the shutdown budget: intake stops,
/// in-flight requests finish and every service's drain hook reports, within this (WP-2.7, owner
/// decision of 2026-10-06).
pub const SETTING_SHUTDOWN_DRAIN_TIMEOUT: &str = "PERMGUARD_SHUTDOWN_DRAIN_TIMEOUT";

/// Runtime setting key for how long the listeners keep serving after readiness goes false, before
/// intake stops: the time an orchestrator takes to remove the endpoint, inside the drain budget.
pub const SETTING_SHUTDOWN_DEREGISTER_DELAY: &str = "PERMGUARD_SHUTDOWN_DEREGISTER_DELAY";

/// Runtime setting key for a recovery drain run (TD-2): the process stops as soon as it has
/// started — Load having resumed the streams a drain left — and a drain that completes prints its
/// signed drain receipt and the Host's verification bundle. What the drain controller's Job sets.
pub const SETTING_SHUTDOWN_RECOVER_DRAIN: &str = "PERMGUARD_SHUTDOWN_RECOVER_DRAIN";

/// Runtime setting key for the largest backward step of the wall clock the Host tolerates: beyond
/// it the clock is in anomaly, and new leases and time-sensitive signatures refuse until wall time
/// passes the highest one observed (WP-2.12, owner decisions of 2026-10-07).
pub const SETTING_TIME_MAX_CLOCK_SKEW: &str = "PERMGUARD_TIME_MAX_CLOCK_SKEW";

/// Where the Host reaches the partition's Platform Plane, `https` (target): `platform.url`. The
/// Platform Plane names the Authority, Audit and Inventory Plane of every space of the Host.
pub const SETTING_PLATFORM_URL: &str = "PERMGUARD_PLATFORM_URL";
/// Who must answer at `platform.url`: the Platform Plane's identifier, a `platform-plane` of the
/// Host's own org and partition (target).
pub const SETTING_PLATFORM_IDENTIFIER: &str = "PERMGUARD_PLATFORM_IDENTIFIER";
/// The certificate of the authority that attests the Platform Plane and the Authority Plane, a
/// file (target): every Host roots its trust in the platform there.
pub const SETTING_PLATFORM_ANCHOR: &str = "PERMGUARD_PLATFORM_ANCHOR";
/// How often the Host reads the Platform Plane's document again: 5 minutes unless stated (target).
pub const SETTING_PLATFORM_REFRESH: &str = "PERMGUARD_PLATFORM_REFRESH";

/// The Host's own attestation (target): its certificate, whose URI SAN is `…/host/<host_id>`.
pub const SETTING_ATTESTATION_CERT: &str = "PERMGUARD_ATTESTATION_CERT";
/// The private key of the Host's attestation certificate.
pub const SETTING_ATTESTATION_KEY: &str = "PERMGUARD_ATTESTATION_KEY";
/// The chain sent with the Host's attestation certificate.
pub const SETTING_ATTESTATION_CHAIN: &str = "PERMGUARD_ATTESTATION_CHAIN";
/// The SPIFFE Workload API the Host reads its X.509-SVID from, in place of files.
pub const SETTING_ATTESTATION_SPIFFE_SOCKET: &str = "PERMGUARD_ATTESTATION_SPIFFE_SOCKET";
/// The SPIFFE ID of the one SVID the Host takes from the Workload API.
pub const SETTING_ATTESTATION_SPIFFE_ID: &str = "PERMGUARD_ATTESTATION_SPIFFE_ID";

/// The settings of the Host's own `attestation`.
pub const HOST_ATTESTATION: crate::attestation::AttestationKeys =
    crate::attestation::AttestationKeys {
        cert: SETTING_ATTESTATION_CERT,
        key: SETTING_ATTESTATION_KEY,
        chain: SETTING_ATTESTATION_CHAIN,
        spiffe_socket: SETTING_ATTESTATION_SPIFFE_SOCKET,
        spiffe_id: SETTING_ATTESTATION_SPIFFE_ID,
    };

/// Where the Host's Peer API binds (target): one listener for every space, other Hosts and their
/// Planes its callers, possibly over the internet; `5445` by convention, beside the Operations
/// API's `admin` on `5444`. No listener unless stated: a Host whose spaces open every connection
/// themselves needs none.
pub const SETTING_PEER_ADDR: &str = "PERMGUARD_PEER_ADDR";
/// Where the Peer API is reached from outside, when that is not where it binds: `https`.
pub const SETTING_PEER_PUBLIC_URL: &str = "PERMGUARD_PEER_PUBLIC_URL";

/// How often a Plane reads the Authority Plane's status lists and keys: 30 seconds unless stated
/// (target).
pub const SETTING_REVOCATION_REFRESH: &str = "PERMGUARD_REVOCATION_REFRESH";
/// How old the status lists a Plane holds may grow before it runs in degraded mode: 5 minutes
/// unless stated (target).
pub const SETTING_REVOCATION_MAX_STALENESS: &str = "PERMGUARD_REVOCATION_MAX_STALENESS";

/// How long a replica's `DPoP-Nonce` lives: 5 minutes unless stated, and a new one at every start
/// (target).
pub const SETTING_DPOP_NONCE_LIFETIME: &str = "PERMGUARD_DPOP_NONCE_LIFETIME";
/// The DPoP proofs' `jti` a replica remembers at most: 100 000 unless stated (target).
pub const SETTING_DPOP_JTI_CACHE: &str = "PERMGUARD_DPOP_JTI_CACHE";
/// The share of the `jti` cache one principal may hold: 1 000 unless stated (target).
pub const SETTING_DPOP_JTI_PER_PRINCIPAL: &str = "PERMGUARD_DPOP_JTI_PER_PRINCIPAL";

/// How long a Control Plane waits for a participant replica to acknowledge a tenant's fence before
/// listing it, counting it and recording it: 5 minutes unless stated (target).
pub const SETTING_TENANTS_FENCE_ACK_TIMEOUT: &str = "PERMGUARD_TENANTS_FENCE_ACK_TIMEOUT";

/// How often a Host ships what its Audit Plane has not acknowledged, or else a heartbeat: 60
/// seconds unless stated (target).
pub const SETTING_AUDIT_SHIP_INTERVAL: &str = "PERMGUARD_AUDIT_SHIP_INTERVAL";
/// How often a Host seals a checkpoint of each trail, even with nothing to record: 1 hour unless
/// stated (target).
pub const SETTING_AUDIT_CHECKPOINT_INTERVAL: &str = "PERMGUARD_AUDIT_CHECKPOINT_INTERVAL";
/// How long an Audit Plane hears nothing from a Host before it holds it `dead`: 15 minutes unless
/// stated (target). It is `stale` after three ship intervals.
pub const SETTING_AUDIT_HOST_DEAD_AFTER: &str = "PERMGUARD_AUDIT_HOST_DEAD_AFTER";
/// How long an Audit Plane keeps a quarantined batch whole: 30 days unless stated (target).
pub const SETTING_AUDIT_QUARANTINE_RETENTION: &str = "PERMGUARD_AUDIT_QUARANTINE_RETENTION";
/// The quarantine one Host may fill at an Audit Plane: 1 GiB unless stated (target).
pub const SETTING_AUDIT_QUARANTINE_HOST_QUOTA: &str = "PERMGUARD_AUDIT_QUARANTINE_HOST_QUOTA";
/// The quarantine of an Audit Plane in all: 20 GiB unless stated (target).
pub const SETTING_AUDIT_QUARANTINE_QUOTA: &str = "PERMGUARD_AUDIT_QUARANTINE_QUOTA";

/// How often a Host sends its Inventory Plane what changed, or else a heartbeat: 60 seconds unless
/// stated (target).
pub const SETTING_INVENTORY_REPORT_INTERVAL: &str = "PERMGUARD_INVENTORY_REPORT_INTERVAL";
/// How long an Inventory Plane hears nothing from a Host before it holds it `dead`: 15 minutes
/// unless stated (target). It is `stale` after three report intervals.
pub const SETTING_INVENTORY_HOST_DEAD_AFTER: &str = "PERMGUARD_INVENTORY_HOST_DEAD_AFTER";

/// Runtime setting key for the coordinator's appraisal policy: for each assurance control a task
/// may require, the least evidence class that satisfies it, as `control=class` pairs, comma- or
/// line-separated (WP-4.2, owner decisions of 2026-10-10). A control it does not name makes a task
/// requiring it unapprovable.
pub const SETTING_MEMBERSHIP_APPRAISAL_CONTROLS: &str = "PERMGUARD_MEMBERSHIP_APPRAISAL_CONTROLS";

/// Runtime setting key for the longest an assurance binding lasts: an operator approval or a
/// verifier result expiring sooner cuts it shorter (WP-4.2).
pub const SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING: &str =
    "PERMGUARD_MEMBERSHIP_APPRAISAL_MAX_BINDING";

/// Runtime setting key for where secrets are resolved from.
pub const SETTING_SECRETS_PROVIDER: &str = "PERMGUARD_SECRETS_PROVIDER";

/// Runtime setting key for the directory the `directory` provider reads.
pub const SETTING_SECRETS_DIRECTORY: &str = "PERMGUARD_SECRETS_DIRECTORY";

/// Runtime setting key for the variable prefix the `environment` provider reads.
pub const SETTING_SECRETS_ENV_PREFIX: &str = "PERMGUARD_SECRETS_ENV_PREFIX";

/// Runtime setting key for the coordinator root (WP-3.3): the secret zone roots, and the keys
/// distributed per zone, purpose and scope, are derived from. Optional: a Host without one
/// coordinates no zone.
pub const SETTING_SECRETS_COORDINATOR_ROOT_REF: &str = "PERMGUARD_SECRETS_COORDINATOR_ROOT_REF";

/// Runtime setting key for the version of the zone keys this Host derives or uses, `vN`
/// (WP-3.3): the decision input tags and the zone's shared pseudonyms carry it.
pub const SETTING_SECRETS_ZONE_KEY_VERSION: &str = "PERMGUARD_SECRETS_ZONE_KEY_VERSION";

/// Runtime setting key for whether audit subjects are pseudonymised.
pub const SETTING_AUDIT_PSEUDONYM_ENABLED: &str = "PERMGUARD_AUDIT_PSEUDONYM_ENABLED";

/// Runtime setting key for the secret the pseudonymisation key is resolved from.
///
/// A *reference*, not the key. A configuration file that carries key material is a file that has to
/// be protected like a key — encrypted at rest, kept out of version control, redacted in every bug
/// report — and every deployment gets that wrong eventually. Naming the secret instead means the file
/// carries nothing worth stealing, the same file works against a directory in development and a vault
/// in production, and rotating happens where keys live rather than by editing YAML.
pub const SETTING_AUDIT_PSEUDONYM_KEY_REF: &str = "PERMGUARD_AUDIT_PSEUDONYM_KEY_REF";

/// Runtime setting key for the version every pseudonym names.
pub const SETTING_AUDIT_PSEUDONYM_KEY_VERSION: &str = "PERMGUARD_AUDIT_PSEUDONYM_KEY_VERSION";

/// Runtime setting key for where the audit trail is written.
pub const SETTING_AUDIT_SINK: &str = "PERMGUARD_AUDIT_SINK";

/// Runtime setting key for the directory the file sink writes to.
pub const SETTING_AUDIT_DIRECTORY: &str = "PERMGUARD_AUDIT_DIRECTORY";

/// Runtime setting key for how long a sealed day of `access` and `operations` audit records is
/// kept (WP-3.5, WP-3.7).
pub const SETTING_AUDIT_RETENTION: &str = "PERMGUARD_AUDIT_RETENTION";
/// Runtime setting key for how long a sealed day of `security` audit records is kept; unset, for
/// ever (WP-3.7, owner decision of 2026-10-11).
pub const SETTING_AUDIT_RETENTION_SECURITY: &str = "PERMGUARD_AUDIT_RETENTION_SECURITY";
/// Runtime setting key for how long a checkpoint may wait for a coordinator's acknowledgement
/// before the Host is `degraded: audit_egress` from `production` up (WP-5.9, owner decision of
/// 2026-10-16).
pub const SETTING_AUDIT_CHECKPOINTS_MAX_LAG: &str = "PERMGUARD_AUDIT_CHECKPOINTS_MAX_LAG";
/// Runtime setting key for how long a read cursor is valid after it is issued (WP-5.5, owner
/// decision of 2026-10-16).
pub const SETTING_STREAM_CURSOR_TTL: &str = "PERMGUARD_STREAM_CURSOR_TTL";
/// Runtime setting key for how long an approval of a plan under `operations.dual_control` stands
/// (BUG-0099, owner decision of 2026-11-20).
pub const SETTING_DUAL_CONTROL_APPROVAL_TTL: &str = "PERMGUARD_DUAL_CONTROL_APPROVAL_TTL";
/// Runtime setting key for how long a producer keeps a batch after every required coordinator
/// acknowledged it (WP-7.9b): the coordinators' snapshot interval plus their recovery time, so a
/// coordinator restored from a snapshot is resent what it lost. `0s` deletes at once.
pub const SETTING_STREAM_ACKNOWLEDGED_RETENTION: &str = "PERMGUARD_STREAM_ACKNOWLEDGED_RETENTION";

/// How long the shipper lingers after an append before it ships, so what is appended meanwhile
/// leaves in the same batch (iteration 04, `1-architecture/6` Shipping): 200 ms by default, from 0
/// to 5 s.
pub const SETTING_STREAM_SHIP_LINGER: &str = "PERMGUARD_STREAM_SHIP_LINGER";
/// The default linger, and the longest a configuration may state.
pub const DEFAULT_SHIP_LINGER: Duration = Duration::from_millis(200);
pub const MAX_SHIP_LINGER: Duration = Duration::from_secs(5);
/// The non-secret id of the recovery key the deployment encrypts its backups under, bound in every
/// snapshot manifest (WP-7.8, `8-architecture-storage-operations.md` permissions and encryption).
/// Unset: the manifest names none.
pub const SETTING_BACKUP_RECOVERY_KEY_ID: &str = "PERMGUARD_BACKUP_RECOVERY_KEY_ID";
/// The encryption profile of the deployment's backups, bound in every snapshot manifest beside the
/// recovery-key id (WP-7.8). Unset: the manifest names none.
pub const SETTING_BACKUP_ENCRYPTION_PROFILE: &str = "PERMGUARD_BACKUP_ENCRYPTION_PROFILE";
/// The secret reference of the recovery key backups are encrypted under (TS-5): its id is the key's
/// fingerprint, which every snapshot manifest binds and a restore verifies before it writes.
pub const SETTING_BACKUP_RECOVERY_KEY: &str = "PERMGUARD_BACKUP_RECOVERY_KEY";
/// How long a backup is kept before it is destroyed (TS-5); required from `production`.
pub const SETTING_BACKUP_RETENTION: &str = "PERMGUARD_BACKUP_RETENTION";
/// The evidence id of the tested procedure that destroys an expired backup (TS-5); required from
/// `production`.
pub const SETTING_BACKUP_DESTRUCTION: &str = "PERMGUARD_BACKUP_DESTRUCTION";
/// Whether refused operations are recorded in the audit trail as well as the log.
///
/// Off by default: the trail records what changed the world, and a caller's mistakes change
/// nothing — recording them would let anybody inflate the evidentiary record with bad requests.
/// A deployment that wants denied attempts on the record — a compliance regime that asks for
/// them, an exposed surface under watch — turns it on and gets `<operation>.refused` records.
pub const SETTING_AUDIT_REFUSALS: &str = "PERMGUARD_AUDIT_REFUSALS";

/// Runtime setting key for the largest NOTP transfer batch, in bytes.
///
/// Advertised in every negotiate response for the transport the request arrived on. It must
/// exceed the largest legal object (5 MB) plus framing overhead, and the matching transport
/// message limits must be configured above it — objects are never chunked.
pub const SETTING_NOTP_MAX_BATCH_BYTES: &str = "PERMGUARD_NOTP_MAX_BATCH_BYTES";

/// Runtime setting key for the most objects one NOTP batch may carry.
pub const SETTING_NOTP_MAX_BATCH_OBJECTS: &str = "PERMGUARD_NOTP_MAX_BATCH_OBJECTS";

/// Runtime setting key for the most objects one push delta may declare.
///
/// A preflight at negotiate and re-enforced at commit on actual state: the bound that stops an
/// authorized-but-compromised writer from declaring the world.
pub const SETTING_NOTP_MAX_PUSH_OBJECTS: &str = "PERMGUARD_NOTP_MAX_PUSH_OBJECTS";

/// Runtime setting key for the most bytes one push delta may declare.
pub const SETTING_NOTP_MAX_PUSH_BYTES: &str = "PERMGUARD_NOTP_MAX_PUSH_BYTES";

/// Runtime setting key for the storage quota of one ledger's objects, in bytes.
///
/// Checked at upload: valid orphans from abandoned pushes cost disk until collection, and this is
/// the ceiling that keeps them from costing the volume.
pub const SETTING_NOTP_LEDGER_QUOTA_BYTES: &str = "PERMGUARD_NOTP_LEDGER_QUOTA_BYTES";

/// Runtime setting key for how long a NOTP transfer session stays open (WP-7.12): a push that
/// has not committed by then is closed `expired` and its reservation released, its pins and
/// answer kept for `storage.gc.grace`; a pull not fetched by then ends.
pub const SETTING_NOTP_TRANSFER_TTL: &str = "PERMGUARD_NOTP_TRANSFER_TTL";

/// Runtime setting keys for a mirroring plane's synchronization loop.
///
/// The *servers* it follows are a structured record and come from the configuration file (see
/// [`crate::mirrors`]); everything measurable about the loop is a flat setting, so a deployment can
/// tune a cadence from the environment without rewriting a file.
pub const SETTING_MIRRORS_ENABLED: &str = "PERMGUARD_MIRRORS_ENABLED";

/// How often the loop runs. A tick that arrives while the previous one is still working is skipped,
/// so this is a *cadence*, not a promise.
pub const SETTING_MIRRORS_INTERVAL: &str = "PERMGUARD_MIRRORS_INTERVAL";

/// How long one ledger may take before it is abandoned for this round.
///
/// Per ledger, deliberately: a ledger that cannot be reached must not consume the budget of every
/// other ledger, and a mirror that is one round stale is worth far more than a loop that stalls.
pub const SETTING_MIRRORS_TIMEOUT: &str = "PERMGUARD_MIRRORS_TIMEOUT";

/// How many ledgers are mirrored at once.
pub const SETTING_MIRRORS_PARALLELISM: &str = "PERMGUARD_MIRRORS_PARALLELISM";

/// The fraction of the interval spread randomly across ticks, `0.0`..=`0.5`.
///
/// Each round waits `interval × (1 + jitter × u)`, `u` drawn in `[-1, 1]` again every round (F-20)
/// — so `0.1` means ±10% of the interval, and a fleet that happens to align on its first tick does
/// not stay aligned.
///
/// Without it, every replica of a plane wakes at the same instant and asks one control plane for
/// everything at once — the thundering herd that turns a rollout into an incident.
pub const SETTING_MIRRORS_JITTER: &str = "PERMGUARD_MIRRORS_JITTER";

/// How old a mirror's last verified synchronization may grow before the plane alarms.
///
/// The freshness half of the consistency model: authenticity and no-rollback are enforced before a
/// checkpoint moves, and this is the bound on *how long* a verified state stays trusted. `stale`
/// still serves — the alarm is the point — because refusing is a separate, harder decision that
/// [`SETTING_MIRRORS_EXPIRE_AFTER`] makes. Unset (or `0s`) means no bound, which is the right
/// default for many deployments; having no way to set one is not.
pub const SETTING_MIRRORS_STALE_AFTER: &str = "PERMGUARD_MIRRORS_STALE_AFTER";

/// How old a mirror's last verified synchronization may grow before the plane refuses to answer
/// from it (`503`), rather than keep deciding on a state that may have revoked somebody since.
///
/// The right number is a risk decision nobody can make centrally — a revocation that matters makes
/// "indefinitely" wrong, and a flaky link makes "minutes" wrong. Unset (or `0s`) means no bound,
/// which a Data Plane under `regulated` is refused at start (`check_plane_settings`).
pub const SETTING_MIRRORS_EXPIRE_AFTER: &str = "PERMGUARD_MIRRORS_EXPIRE_AFTER";

/// Whether a plane that mirrors is ready while it holds no mirror it can answer from: none yet
/// because no coordinator has answered, or every one past `mirrors.expire_after` (BUG-0046,
/// DEC-0009). Off by default: a plane that cannot answer any request is not ready. A plane whose
/// coordinator answered with nothing to mirror is ready either way.
pub const SETTING_MIRRORS_READY_WITHOUT_MIRRORS: &str = "PERMGUARD_MIRRORS_READY_WITHOUT_MIRRORS";

/// How long a membership mirror its task's complete listing no longer names is kept before it is
/// reaped (WP-7.2d): the absence must be seen again, by a later complete listing at least this
/// long after the first. `0s` still needs the two listings.
pub const SETTING_MIRRORS_REAP_GRACE: &str = "PERMGUARD_MIRRORS_REAP_GRACE";

/// The revocation propagation objective this deployment declares (WP-7.2d): how soon a revocation
/// reaches this plane. With a watch it is the time a round takes to verify and checkpoint; without
/// one — a watch can always be lost — the polling bound `interval × (1 + jitter)`, which must
/// therefore not exceed it. Unset (or `0s`) declares none.
pub const SETTING_MIRRORS_REVOCATION_OBJECTIVE: &str = "PERMGUARD_MIRRORS_REVOCATION_OBJECTIVE";

/// Runtime setting keys for the store's own maintenance: reclaiming objects nothing references.
///
/// A content-addressed store only ever adds. Objects are uploaded before the commit that references
/// them, so a push that never commits — a client that lost its connection, a conflict that was not
/// retried — leaves objects nothing will ever reach. Left alone they are a slow leak of the one
/// resource an operator cannot get back without downtime: disk.
pub const SETTING_GC_ENABLED: &str = "PERMGUARD_STORAGE_GC_ENABLED";

/// How often the store is swept.
pub const SETTING_GC_INTERVAL: &str = "PERMGUARD_STORAGE_GC_INTERVAL";

/// How old an unreachable object must be before it may be removed.
///
/// **This is the safety property, not a tuning knob.** During a push, objects are legitimately
/// unreachable for as long as the transfer takes: a sweep that ignored their age would delete the
/// upload of every push in flight. The window has to comfortably exceed the slowest legitimate
/// push, which is why the default is a day and not a minute.
pub const SETTING_GC_GRACE: &str = "PERMGUARD_STORAGE_GC_GRACE";

/// Runtime setting key for the storage backend of the process: `files`, the default, or
/// `postgresql-s3` (iteration 03, decisions E1 and E7).
pub const SETTING_STORAGE_BACKEND: &str = "PERMGUARD_STORAGE_BACKEND";

/// On `postgresql-s3`, the database's host (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_HOST: &str = "PERMGUARD_STORAGE_POSTGRESQL_HOST";

/// On `postgresql-s3`, the database's port, 5432 when none is said (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_PORT: &str = "PERMGUARD_STORAGE_POSTGRESQL_PORT";

/// On `postgresql-s3`, the database (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_DATABASE: &str = "PERMGUARD_STORAGE_POSTGRESQL_DATABASE";

/// On `postgresql-s3`, the role the process connects as (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_USER: &str = "PERMGUARD_STORAGE_POSTGRESQL_USER";

/// On `postgresql-s3`, a secret reference to the role's password (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_PASSWORD_REF: &str =
    "PERMGUARD_STORAGE_POSTGRESQL_PASSWORD_REF";

/// On `postgresql-s3`, the schema the tables live in (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_SCHEMA: &str = "PERMGUARD_STORAGE_POSTGRESQL_SCHEMA";

/// On `postgresql-s3`, the roots the database's certificate is verified against (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_CA: &str = "PERMGUARD_STORAGE_POSTGRESQL_CA";

/// On `postgresql-s3`, the connections kept open at most, 16 when none is said (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_POOL: &str = "PERMGUARD_STORAGE_POSTGRESQL_POOL";

/// On `postgresql-s3`, `verified`, the default, or `disabled`: a database in the clear, only in
/// development and only on a loopback address (iteration 03, WP-28.1).
pub const SETTING_STORAGE_POSTGRESQL_TLS: &str = "PERMGUARD_STORAGE_POSTGRESQL_TLS";

/// On `postgresql-s3`, the object store, `https://host:port` (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_ENDPOINT: &str = "PERMGUARD_STORAGE_S3_ENDPOINT";

/// On `postgresql-s3`, the region the object store's signatures name (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_REGION: &str = "PERMGUARD_STORAGE_S3_REGION";

/// On `postgresql-s3`, the bucket (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_BUCKET: &str = "PERMGUARD_STORAGE_S3_BUCKET";

/// On `postgresql-s3`, what every key of the bucket starts with (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_PREFIX: &str = "PERMGUARD_STORAGE_S3_PREFIX";

/// On `postgresql-s3`, the object store's access key id (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_ACCESS_KEY: &str = "PERMGUARD_STORAGE_S3_ACCESS_KEY";

/// On `postgresql-s3`, a secret reference to the object store's secret access key (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_SECRET_REF: &str = "PERMGUARD_STORAGE_S3_SECRET_REF";

/// On `postgresql-s3`, a secret reference to the session token of temporary credentials (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_SESSION_TOKEN_REF: &str = "PERMGUARD_STORAGE_S3_SESSION_TOKEN_REF";

/// On `postgresql-s3`, the roots the object store's certificate is verified against (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_CA: &str = "PERMGUARD_STORAGE_S3_CA";

/// On `postgresql-s3`, how the bucket encrypts what it is given: `managed`, the default, with its
/// own keys, `kms:<key>` with a key of its key management service, or `none` under
/// `development_mode` (iteration 03, WP-28.1).
pub const SETTING_STORAGE_S3_ENCRYPTION: &str = "PERMGUARD_STORAGE_S3_ENCRYPTION";

/// How many objects one sweep removes at most (WP-7.11): a pass that reaches it stops, and the
/// next resumes where it stopped, so the work of a tick stays bounded however much is due.
pub const SETTING_GC_MAX_REMOVALS: &str = "PERMGUARD_STORAGE_GC_MAX_REMOVALS";

/// Runtime setting keys for the decision path: what a data plane keeps in memory so an
/// authorization check never touches a disk.
///
/// A compiled partition — every policy parsed, the engine's own program built, the schema
/// checked — is what answers a request. Building one costs milliseconds and reading the objects
/// costs a disk; keeping it costs memory. These are the two bounds that decide how much.
pub const SETTING_AUTHZ_CACHE_PARTITIONS: &str = "PERMGUARD_AUTHZ_CACHE_PARTITIONS";

/// How many bytes of compiled partitions may be held before the least recently used are dropped.
///
/// Sizes accept `k`/`M`/`G`. A ledger with a large policy set is heavy: this is the bound that
/// keeps a PDP inside its container limit instead of discovering it at the OOM killer.
pub const SETTING_AUTHZ_CACHE_BYTES: &str = "PERMGUARD_AUTHZ_CACHE_BYTES";

/// How many compiled partitions one zone may keep, of the whole cache's.
///
/// The cache's tenant is the zone: a zone over this bound evicts its own least recently used
/// partitions first and never another zone's, so one zone with a large or churning policy set
/// cannot empty the cache for every other. Defaults to a quarter of the whole cache's bound.
pub const SETTING_AUTHZ_CACHE_ZONE_PARTITIONS: &str = "PERMGUARD_AUTHZ_CACHE_ZONE_PARTITIONS";

/// How many bytes of compiled partitions one zone may hold, of the whole cache's. Sizes accept
/// `k`/`M`/`G`; defaults to a quarter of the whole cache's bound.
pub const SETTING_AUTHZ_CACHE_ZONE_BYTES: &str = "PERMGUARD_AUTHZ_CACHE_ZONE_BYTES";

/// The most evaluations one boxcarred request may carry.
///
/// A caller who asks for ten thousand decisions in one payload is either confused or hostile, and
/// either way the answer is a refusal rather than a stalled worker.
pub const SETTING_AUTHZ_MAX_EVALUATIONS: &str = "PERMGUARD_AUTHZ_MAX_EVALUATIONS";

/// How many consecutive overruns of its deadline take a profile out of service, 1 to 100
/// (BUG-0256): `dataPlane.authz.quarantine.overruns`, 3 unless set.
pub const SETTING_AUTHZ_QUARANTINE_OVERRUNS: &str = "PERMGUARD_AUTHZ_QUARANTINE_OVERRUNS";

/// How long a profile taken out of service stays out before one request tests it, 1s to 1h
/// (BUG-0256): `dataPlane.authz.quarantine.cooldown`, 30s unless set.
pub const SETTING_AUTHZ_QUARANTINE_COOLDOWN: &str = "PERMGUARD_AUTHZ_QUARANTINE_COOLDOWN";

/// How many pieces of storage work of each kind this plane may have in flight at once.
///
/// Loading a ledger, replaying temporal history and writing a decision record wait on a disk, and
/// none of it may run on a runtime worker. Loads and replay run on one pool, decision records and
/// the group flush they wait on on another, and this is the size of each: reached, the
/// plane refuses immediately rather than queueing behind work it cannot bound. It is the number
/// that decides whether a stalled disk shows up as refusals while the plane can still produce them,
/// or as a plane that accumulates until memory decides, so it is worth being able to set. Policy
/// evaluation runs on a pool of its own, [`SETTING_EVALUATION_CONCURRENCY`] (TS-3).
pub const SETTING_MAX_BLOCKING: &str = "PERMGUARD_MAX_BLOCKING";

/// How many policy evaluations run at once (TS-3, P5 separate pools).
///
/// Evaluation is CPU work that does not yield: more of it running at once than there are cores only
/// makes each slower. It therefore runs on a pool of its own, apart from the disk work
/// [`SETTING_MAX_BLOCKING`] bounds, so that a stalled disk cannot take the evaluation's capacity
/// and a hung evaluation cannot take the disk's. Unset, it is the Host's logical cores, read at
/// start: a number derived from the machine, never one measured elsewhere.
///
/// The partitions of one request fan out on a pool that holds no more workers than this, and none
/// when it is `1`: a deployment that asks for one evaluation at a time gets one evaluating thread,
/// its partitions decided one after another, with the same answers.
pub const SETTING_EVALUATION_CONCURRENCY: &str = "PERMGUARD_EVALUATION_CONCURRENCY";

/// How many evaluations may wait for one of the [`SETTING_EVALUATION_CONCURRENCY`] slots.
///
/// A burst wider than the cores waits here, each request no longer than its own deadline; past
/// this many the plane refuses at once, typed, rather than queueing work it cannot bound.
pub const SETTING_EVALUATION_QUEUE: &str = "PERMGUARD_EVALUATION_QUEUE";

/// Runtime setting keys for the decision log: what a plane records about what it decided, and
/// where it sends it.
///
/// Off by default. A decision log is a security control and a data-protection surface at the same
/// time, and neither is something to switch on for a deployment that did not ask for it.
pub const SETTING_LOG_ENABLED: &str = "PERMGUARD_DECISIONS_LOG_ENABLED";

/// Retired (WP-6.1): the decision stream is named by the Host's `host_id` and run, so a
/// configuration that still names the plane is refused.
pub const SETTING_LOG_PDP_ID: &str = "PERMGUARD_DECISIONS_LOG_PDP_ID";

/// What the decision log promises before an answer (WP-6.1): `required` (every answered decision
/// has a durable record, and one that cannot be recorded is refused `unavailable`) or `disabled`.
///
/// Unset, it follows [`SETTING_LOG_ENABLED`]. `best-effort` is refused until its `loss` record is
/// defined.
pub const SETTING_LOG_MODE: &str = "PERMGUARD_DECISIONS_LOG_MODE";

/// The decision log's assurance mode (WP-6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionLogMode {
    /// Every answered decision has a durable record; one that cannot be recorded is refused.
    Required,
    /// No record is promised.
    Disabled,
}

impl DecisionLogMode {
    /// The word configuration spells it with.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Disabled => "disabled",
        }
    }
}

/// Where the durable local record lives, under the working directory.
///
/// Distinct from where a control plane *keeps* what it receives
/// (`SETTING_DECISION_STORE_DIRECTORY`), and that is not a style choice: in the
/// all-in-one both planes share one volume, and a spool writing its segments
/// into the store's directory would put a producer's private working state
/// among the records an auditor reads.
pub const SETTING_LOG_SPOOL_DIRECTORY: &str = "PERMGUARD_DECISIONS_LOG_SPOOL_DIRECTORY";

/// How many bytes of **decision records** the spool may hold. Accepts `k`/`M`/`G`.
///
/// The terminal record that ends a stream is reserved outside this bound, because a producer that
/// cannot write its last record cannot legally discard anything and cannot continue at all.
pub const SETTING_LOG_SPOOL_BYTES: &str = "PERMGUARD_DECISIONS_LOG_SPOOL_BYTES";

// ─── The temporal event journal ──────────────────────────────────────────────
//
// Its own settings, not the decision log's, because the two are not the same
// subject wearing different names. A decision record is evidence: once shipped
// and acknowledged the producer may forget it. An event record is evidence
// **and** an input — it is the history a temporal policy reads — so its
// retention is decided by what the loaded policies still look at, and there is
// no `on_full: open` for it at all.

/// Whether this plane serves the temporal interface.
///
/// Off unless a deployment says otherwise, like every other subsystem that
/// writes to disk: a plane that keeps a durable history should be a plane
/// somebody chose to run.
pub const SETTING_EVENTS_ENABLED: &str = "PERMGUARD_EVENTS_ENABLED";

/// Retired (WP-6.2a): the event stream is named by the Host's `host_id` and run, so a
/// configuration that still names the plane is refused.
pub const SETTING_EVENTS_PRODUCER_ID: &str = "PERMGUARD_EVENTS_PRODUCER_ID";

/// Where the journals live, under the volume.
pub const SETTING_EVENTS_DIRECTORY: &str = "PERMGUARD_EVENTS_DIRECTORY";

/// The bound on one ledger's event records, excluding the reserve.
pub const SETTING_EVENTS_MAX_BYTES: &str = "PERMGUARD_EVENTS_MAX_BYTES";

/// When a segment is closed and a new one started.
pub const SETTING_EVENTS_SEGMENT_BYTES: &str = "PERMGUARD_EVENTS_SEGMENT_BYTES";

/// The largest single event record a journal accepts.
pub const SETTING_EVENTS_MAX_RECORD_BYTES: &str = "PERMGUARD_EVENTS_MAX_RECORD_BYTES";

/// The shortest history this deployment promises to keep.
///
/// A floor, not the answer: the requirement is this plus what the loaded
/// policies' longest `max_window` asks for, and a configuration shorter than
/// that is refused rather than quietly serving policies whose windows have
/// been emptied underneath them.
pub const SETTING_EVENTS_RETENTION_MINIMUM: &str = "PERMGUARD_EVENTS_RETENTION_MINIMUM";

/// How late an occurrence may arrive and still be recorded.
pub const SETTING_EVENTS_ALLOWED_LATENESS: &str = "PERMGUARD_EVENTS_ALLOWED_LATENESS";

/// How far a caller's clock may run ahead of this one.
pub const SETTING_EVENTS_CLOCK_SKEW: &str = "PERMGUARD_EVENTS_CLOCK_SKEW";

/// How long a group commit may wait to amortise an `fsync` across a batch.
///
/// A latency budget, never a durability one: a receipt is still withheld until the record is on
/// disk. What this buys is that ten submissions arriving together cost one flush rather than ten.
pub const SETTING_EVENTS_GROUP_COMMIT_DELAY: &str = "PERMGUARD_EVENTS_GROUP_COMMIT_MAX_DELAY";

/// The bytes every warm temporal history of this Host may hold (`events.warm.bytes`, TL-5).
///
/// A warm history is an engine holding a lowered policy set and the events it observed: disposable
/// derived state the journal rebuilds, bounded by bytes rather than by a count of histories.
pub const SETTING_EVENTS_WARM_BYTES: &str = "PERMGUARD_EVENTS_WARM_BYTES";
/// The bytes the warm histories of one zone may hold (`events.warm.zone_bytes`).
pub const SETTING_EVENTS_WARM_ZONE_BYTES: &str = "PERMGUARD_EVENTS_WARM_ZONE_BYTES";
/// The bytes the warm histories of one compiled partition may hold (`events.warm.partition_bytes`).
pub const SETTING_EVENTS_WARM_PARTITION_BYTES: &str = "PERMGUARD_EVENTS_WARM_PARTITION_BYTES";
/// The most records one cold history's replay may read (`events.replay.max_records`).
pub const SETTING_EVENTS_REPLAY_MAX_RECORDS: &str = "PERMGUARD_EVENTS_REPLAY_MAX_RECORDS";
/// The most bytes one cold history's replay may read (`events.replay.max_bytes`).
pub const SETTING_EVENTS_REPLAY_MAX_BYTES: &str = "PERMGUARD_EVENTS_REPLAY_MAX_BYTES";
/// How long one submission's replay may run before its partitions answer `E`
/// (`events.replay.timeout`).
pub const SETTING_EVENTS_REPLAY_TIMEOUT: &str = "PERMGUARD_EVENTS_REPLAY_TIMEOUT";
/// How many cold replays may run at once before a submission needing another is turned away
/// (`events.replay.concurrency`).
pub const SETTING_EVENTS_REPLAY_CONCURRENCY: &str = "PERMGUARD_EVENTS_REPLAY_CONCURRENCY";
/// How many recently used histories of each ledger are replayed in the background after load
/// (`events.replay.prewarm`), under the replay plan and its concurrency; `0` turns prewarm off.
pub const SETTING_EVENTS_REPLAY_PREWARM: &str = "PERMGUARD_EVENTS_REPLAY_PREWARM";

/// Whether this deployment will serve Dogwood partitions.
///
/// The language is compiled in either way — a language is a build, not a deployment action, so
/// what interprets policy is exactly what was reviewed, signed and shipped. What this gates is
/// whether a *ledger* that names it will be served, and it is off by default because Dogwood's
/// wire and replication contracts are `v1alpha1`: a deployment should adopt them deliberately.
///
/// A manifest naming Dogwood on a plane that has not turned this on is refused at load, by name,
/// rather than served and then discovered to behave differently after an upgrade.
pub const SETTING_EXPERIMENTAL_DOGWOOD: &str = "PERMGUARD_EXPERIMENTAL_DOGWOOD_ENABLED";

/// The prefix and suffix an `experimental.<name>.enabled` setting is spelled with.
///
/// Kept as a pattern rather than a list of constants because the set of provisional runtimes is not
/// this crate's to know: a language declares itself experimental, and the deployment opts in by
/// name. A new one must not require a new constant here — that is precisely the coupling that made
/// the previous single `dogwood` flag impossible to extend.
/// The name Dogwood registers itself under, for the one convenience accessor that names it.
///
/// The gate itself never uses this: it asks each language whether it is experimental and what it is
/// called. This exists so the temporal event path — which is Dogwood's and nothing else's today —
/// can ask its question without spelling the string at four call sites.
pub const EXPERIMENTAL_DOGWOOD: &str = "dogwood";

pub const SETTING_EXPERIMENTAL_PREFIX: &str = "PERMGUARD_EXPERIMENTAL_";
pub const SETTING_EXPERIMENTAL_SUFFIX: &str = "_ENABLED";

/// The setting key that opts a deployment into the experimental runtime `name`.
pub fn experimental_setting_key(name: &str) -> String {
    format!(
        "{SETTING_EXPERIMENTAL_PREFIX}{}{SETTING_EXPERIMENTAL_SUFFIX}",
        name.to_ascii_uppercase().replace('-', "_")
    )
}

/// The runtime name an `experimental.<name>.enabled` key opts into, when a key is one.
pub fn experimental_setting_name(key: &str) -> Option<String> {
    key.strip_prefix(SETTING_EXPERIMENTAL_PREFIX)?
        .strip_suffix(SETTING_EXPERIMENTAL_SUFFIX)
        .filter(|name| !name.is_empty())
        .map(|name| name.to_ascii_lowercase().replace('_', "-"))
}

/// Which history a decision ranges over: `local`, `shared-eventual` or `shared-bounded`.
///
/// `local` unless a deployment says otherwise, and deliberately: a plane that silently began
/// deciding against another plane's events would change what its policies mean without anybody
/// choosing that.
pub const SETTING_EVENTS_PULL_MODE: &str = "PERMGUARD_EVENTS_PULL_MODE";

/// How often the pull worker asks the control plane for more.
pub const SETTING_EVENTS_PULL_INTERVAL: &str = "PERMGUARD_EVENTS_PULL_INTERVAL";

/// How stale imported history may be before `shared-bounded` fails decisions closed.
pub const SETTING_EVENTS_PULL_MAX_STALENESS: &str = "PERMGUARD_EVENTS_PULL_MAX_STALENESS";

/// How old the oldest unshipped record may be before the stream must end.
pub const SETTING_LOG_SPOOL_AGE: &str = "PERMGUARD_DECISIONS_LOG_SPOOL_AGE";

/// How large a batch may grow before it is shipped.
pub const SETTING_LOG_BATCH_BYTES: &str = "PERMGUARD_DECISIONS_LOG_BATCH_BYTES";

/// How long a batch may wait before it is shipped anyway.
pub const SETTING_LOG_BATCH_INTERVAL: &str = "PERMGUARD_DECISIONS_LOG_BATCH_INTERVAL";

/// What a full spool means. Only `closed` is accepted (WP-6.1): the decision log refuses rather
/// than decides unrecorded, which is [`SETTING_LOG_MODE`] `required`; `open` is refused.
pub const SETTING_LOG_ON_FULL: &str = "PERMGUARD_DECISIONS_LOG_ON_FULL";

/// The rate at which permits are recorded, between `0.0` and `1.0`.
///
/// Denies and errors are never sampled, whatever this says: a log that drops refusals is not an
/// audit trail. Below `1.0` only under a mode that answers a decision it did not record, which
/// `required` is not (WP-6.6): every answer it gives is durable.
pub const SETTING_LOG_SAMPLE_PERMITS: &str = "PERMGUARD_DECISIONS_LOG_SAMPLE_PERMITS";

/// Whether this plane signs a native decision response a request asks a signature for (WP-6.6b).
/// Absent, it follows whether the plane composes its `data.attest` ring; on with no ring
/// composed, discovery says `disabled` and a request for a signature is refused.
pub const SETTING_RESPONSE_SIGNING_ENABLED: &str = "PERMGUARD_DECISIONS_RESPONSE_SIGNING_ENABLED";

/// How long a signed decision response is valid: what discovery publishes as `validity_seconds`
/// and the distance between `issued_at` and `expires_at`. Whole seconds, at most an hour.
pub const SETTING_RESPONSE_SIGNING_VALIDITY: &str = "PERMGUARD_DECISIONS_RESPONSE_SIGNING_VALIDITY";

/// The clock skew a verifier allows a signed decision response, published as
/// `clock_skew_seconds`. Whole seconds, at most five minutes.
pub const SETTING_RESPONSE_SIGNING_CLOCK_SKEW: &str =
    "PERMGUARD_DECISIONS_RESPONSE_SIGNING_CLOCK_SKEW";

/// Retired (WP-3.3): input tags are keyed by the per-ledger zone key derived from
/// [`SETTING_SECRETS_COORDINATOR_ROOT_REF`]; a configuration that still sets this is refused.
pub const SETTING_LOG_COMMITMENT_KEY_REF: &str = "PERMGUARD_DECISIONS_LOG_COMMITMENT_KEY_REF";

/// Retired with [`SETTING_LOG_COMMITMENT_KEY_REF`]: the version is
/// [`SETTING_SECRETS_ZONE_KEY_VERSION`].
pub const SETTING_LOG_COMMITMENT_KEY_VERSION: &str =
    "PERMGUARD_DECISIONS_LOG_COMMITMENT_KEY_VERSION";

/// Runtime setting keys for the decision-log store: where a control plane keeps what data planes
/// ship it.
///
/// Off by default, like the producer half: a plane that receives nothing should not create a
/// store, and a deployment that has not decided its retention should not be given one by accident.
pub const SETTING_DECISION_STORE_ENABLED: &str = "PERMGUARD_DECISIONS_STORE_ENABLED";

/// Where the segments live, under the working directory.
pub const SETTING_DECISION_STORE_DIRECTORY: &str = "PERMGUARD_DECISIONS_STORE_DIRECTORY";

/// Whether this control plane receives and serves an event store.
///
/// Off by default, like the decision store: a plane that receives nothing should not create one,
/// and a deployment that has not decided its retention should not be given one by accident.
pub const SETTING_EVENT_STORE_ENABLED: &str = "PERMGUARD_EVENTS_STORE_ENABLED";

/// Where the event store's segments live, under the working directory.
pub const SETTING_EVENT_STORE_DIRECTORY: &str = "PERMGUARD_EVENTS_STORE_DIRECTORY";

/// How long a tenant's events are kept before sealed segments are dropped.
///
/// A ceiling on the store rather than on any one policy: the *plane that decides* keeps what its
/// own `max_window` requires, and this is how long the whole history stays available to read,
/// export and verify.
pub const SETTING_EVENT_STORE_RETENTION: &str = "PERMGUARD_EVENTS_STORE_RETENTION";

/// How long records are kept before their segments leave.
///
/// This is the bound on how far behind a reader may fall, and it is stated rather than defaulted
/// to forever: a decision log that never forgets is a data-protection liability, and one that
/// forgets without saying so makes a consumer report a clean run it did not have.
pub const SETTING_DECISION_STORE_RETENTION: &str = "PERMGUARD_DECISIONS_STORE_RETENTION";

/// Runtime setting key for NOTP batch compression: `deflate` (default) or `none`.
///
/// Advertised in every negotiate response; a client that cannot speak it sends and asks for
/// raw batches — the algorithm is negotiated, never assumed. Objects at rest are always
/// compressed; this governs only the wire.
pub const SETTING_NOTP_COMPRESSION: &str = "PERMGUARD_NOTP_COMPRESSION";

/// Runtime setting key for whether the control plane composes its signing ring — the ring that
/// signs what the control plane serves (git-like head statements today). Absent, it follows
/// `keys.enabled`. Deliberately not the operations ring that seals the audit trail.
pub const SETTING_CONTROL_KEYS_ENABLED: &str = "PERMGUARD_CONTROL_KEYS_ENABLED";

/// Runtime setting key for where the control plane's signing ring lives.
pub const SETTING_CONTROL_KEYS_DIRECTORY: &str = "PERMGUARD_CONTROL_KEYS_DIRECTORY";

/// Runtime setting key for whether the data plane composes its signing ring — the ring that will
/// sign the decision responses it returns. Absent, it follows `keys.enabled`: the signing rings
/// are part of the model on every plane, not an option bolted onto one.
pub const SETTING_DATA_KEYS_ENABLED: &str = "PERMGUARD_DATA_KEYS_ENABLED";

/// Runtime setting key for where the data plane's signing ring lives.
pub const SETTING_DATA_KEYS_DIRECTORY: &str = "PERMGUARD_DATA_KEYS_DIRECTORY";

/// Runtime setting key for the comma-separated list of planes to host in this process; absent,
/// every plane. Defined here because whether the data plane runs decides a published relaxation
/// (WP-7.5b).
pub const SETTING_RUNTIME_PLANES: &str = "PERMGUARD_RUNTIME_PLANES";

/// Runtime setting key for whether the data plane's gRPC listener is on. Defined here, beside
/// the address, because whether it serves the evaluation interfaces is a published relaxation
/// (WP-7.5b).
pub const SETTING_DATA_GRPC_ENABLED: &str = "PERMGUARD_DATA_GRPC_ENABLED";

/// Runtime setting key for the data plane's gRPC listener address: the listener exists only
/// when it is set.
pub const SETTING_DATA_GRPC_ADDR: &str = "PERMGUARD_DATA_GRPC_ADDR";

/// Runtime setting key for whether this deployment publishes signing keys at all.
pub const SETTING_KEYS_ENABLED: &str = "PERMGUARD_KEYS_ENABLED";

/// Runtime setting key for the directory the key ring lives in.
pub const SETTING_KEYS_DIRECTORY: &str = "PERMGUARD_KEYS_DIRECTORY";

/// Runtime setting key for how long a new key is published before it starts signing.
///
/// This is the one setting an operator gets wrong in the direction that causes an outage: it has to
/// be longer than the longest cache a verifier might be holding, because a signature naming a key
/// that a verifier has not fetched yet fails for exactly as long as that cache lasts.
pub const SETTING_KEYS_PUBLISH_AHEAD: &str = "PERMGUARD_KEYS_PUBLISH_AHEAD";

/// Runtime setting key for how long a key signs before it is replaced.
pub const SETTING_KEYS_ROTATE_EVERY: &str = "PERMGUARD_KEYS_ROTATE_EVERY";

/// Runtime setting key for how long a retired key stays published.
///
/// The answer to "how far back must a signature still verify". A key dropped sooner than that makes
/// perfectly good signatures unverifiable, which is indistinguishable from forgery to whoever is
/// holding one.
pub const SETTING_KEYS_RETAIN: &str = "PERMGUARD_KEYS_RETAIN";

/// Runtime setting key for how often the key lifecycle is advanced.
///
/// One loop maintains every ring — the server's and each realm's — so this is one server-wide cadence,
/// not something a realm sets. A realm's `rotate_every` cannot take effect faster than this: the loop
/// only acts when it runs. A minute in production; development lowers it to watch a rotation happen.
pub const SETTING_KEYS_MAINTENANCE_INTERVAL: &str = "PERMGUARD_KEYS_MAINTENANCE_INTERVAL";

/// Runtime setting key for where the Host keeps its rings' private keys (WP-3.2):
/// `development`, `file`, `pkcs11` or `kms`; `development` under the development profile and
/// `file` otherwise when absent.
pub const SETTING_KEYS_CUSTODY: &str = "PERMGUARD_KEYS_CUSTODY";
/// Runtime setting key for the custody of the `host.identity` ring, when it differs.
pub const SETTING_KEYS_IDENTITY_CUSTODY: &str = "PERMGUARD_KEYS_IDENTITY_CUSTODY";
/// Runtime setting key for the custody of the `host.operations` ring, when it differs.
pub const SETTING_KEYS_OPERATIONS_CUSTODY: &str = "PERMGUARD_KEYS_OPERATIONS_CUSTODY";
/// Runtime setting key for the custody of the Authority Plane's `authority.tokens` ring, when it
/// differs.
pub const SETTING_KEYS_TOKENS_CUSTODY: &str = "PERMGUARD_KEYS_TOKENS_CUSTODY";
/// Runtime setting key for what holds the key-encryption key of the `file` custody: `secret`
/// (the secret store), `pkcs11` or `kms`.
pub const SETTING_KEYS_KEK_PROVIDER: &str = "PERMGUARD_KEYS_KEK_PROVIDER";
/// Runtime setting key for the reference of the key-encryption key.
pub const SETTING_KEYS_KEK_REF: &str = "PERMGUARD_KEYS_KEK_REF";
/// Runtime setting key for the version of the key-encryption key, `vN`.
pub const SETTING_KEYS_KEK_VERSION: &str = "PERMGUARD_KEYS_KEK_VERSION";
/// Runtime setting key for the key-encryption key a rotation leaves behind: blobs under it are
/// rewrapped at the start.
pub const SETTING_KEYS_PREVIOUS_KEK_REF: &str = "PERMGUARD_KEYS_PREVIOUS_KEK_REF";
/// Runtime setting key for the version of the previous key-encryption key, `vN`.
pub const SETTING_KEYS_PREVIOUS_KEK_VERSION: &str = "PERMGUARD_KEYS_PREVIOUS_KEK_VERSION";
/// Runtime setting key for the Vault (or OpenBao) the `kms` custody reaches, `https://…`.
pub const SETTING_KEYS_KMS_ADDRESS: &str = "PERMGUARD_KEYS_KMS_ADDRESS";
/// Runtime setting key for the Transit mount, `transit` when absent.
pub const SETTING_KEYS_KMS_MOUNT: &str = "PERMGUARD_KEYS_KMS_MOUNT";
/// Runtime setting key for the reference of the Vault token in the secret store.
pub const SETTING_KEYS_KMS_TOKEN_REF: &str = "PERMGUARD_KEYS_KMS_TOKEN_REF";
/// Runtime setting key for the CA bundle the Vault's certificate is checked against.
pub const SETTING_KEYS_KMS_CA: &str = "PERMGUARD_KEYS_KMS_CA";
/// Runtime setting key for the PKCS#11 module, the library's path.
pub const SETTING_KEYS_PKCS11_MODULE: &str = "PERMGUARD_KEYS_PKCS11_MODULE";
/// Runtime setting key for the label of the PKCS#11 token.
pub const SETTING_KEYS_PKCS11_TOKEN_LABEL: &str = "PERMGUARD_KEYS_PKCS11_TOKEN_LABEL";
/// Runtime setting key for the reference of the token PIN in the secret store.
pub const SETTING_KEYS_PKCS11_PIN_REF: &str = "PERMGUARD_KEYS_PKCS11_PIN_REF";

/// Where a ring's private keys are held (WP-3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCustody {
    /// Plaintext files on the volume: the `custody.plaintext` relaxation.
    Development,
    /// Envelope-encrypted files on the volume, one DEK per blob under the KEK.
    File,
    /// Non-exportable keys in a PKCS#11 token.
    Pkcs11,
    /// Non-exportable keys in a remote KMS (Vault Transit).
    Kms,
}

impl KeyCustody {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::File => "file",
            Self::Pkcs11 => "pkcs11",
            Self::Kms => "kms",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text.trim() {
            "development" => Self::Development,
            "file" => Self::File,
            "pkcs11" => Self::Pkcs11,
            "kms" => Self::Kms,
            _ => return None,
        })
    }
}

/// What holds the key-encryption key of the `file` custody (WP-3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KekProvider {
    /// A 32-byte secret in the secret store, wrapping with AES-256-GCM.
    Secret,
    /// A non-extractable AES key in the PKCS#11 token.
    Pkcs11,
    /// A Transit key in the KMS.
    Kms,
}

impl KekProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Pkcs11 => "pkcs11",
            Self::Kms => "kms",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text.trim() {
            "secret" => Self::Secret,
            "pkcs11" => Self::Pkcs11,
            "kms" => Self::Kms,
            _ => return None,
        })
    }
}

/// The key version a deployment that never rotated is on.
const DEFAULT_KEY_VERSION: &str = "v1";

/// How often transport material is re-read when nothing says otherwise.
///
/// Thirty seconds is short enough that a renewal is picked up before a monitoring system notices,
/// and long enough that four `stat` calls at that cadence are not worth measuring.
const DEFAULT_TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// How long a new key waits in the key set before it signs anything.
const DEFAULT_KEYS_PUBLISH_AHEAD: Duration = Duration::from_secs(60 * 60);

/// How long a key signs before it is replaced.
const DEFAULT_KEYS_ROTATE_EVERY: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How often the key lifecycle is advanced when nothing says otherwise.
///
/// A minute: the pass is a small file read that changes nothing almost every time, and a cadence tied
/// to the rotation windows would mean a deployment with a one-hour `publish_ahead` could be up to an
/// hour late to honour it.
const DEFAULT_KEYS_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// How long a retired key stays published.
///
/// A year, which is longer than most products would choose and deliberately so: Permguard is about
/// authority that continues, and a signature that stops verifying because the key ring was tidied is
/// the failure this product exists to prevent.
const DEFAULT_KEYS_RETAIN: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// How long a day of audit records is kept when nothing says otherwise.
const DEFAULT_AUDIT_RETENTION: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// How long a checkpoint may wait for its acknowledgement: two sweeps (WP-5.9).
const DEFAULT_AUDIT_CHECKPOINTS_MAX_LAG: Duration = Duration::from_secs(2 * 60 * 60);
/// How long a read cursor is valid after it is issued (WP-5.5).
const DEFAULT_STREAM_CURSOR_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest a read cursor may be valid: a year, so its expiry stays an interoperable JSON
/// integer (WP-5.5).
const MAXIMUM_STREAM_CURSOR_TTL: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// How long an approval of a plan stands: an hour (BUG-0099, owner decision of 2026-11-20).
const DEFAULT_DUAL_CONTROL_APPROVAL_TTL: Duration = Duration::from_secs(60 * 60);
/// The longest an approval may stand: a plan that requires approvals lives a day.
const MAXIMUM_DUAL_CONTROL_APPROVAL_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// NOTP transfer bounds: a batch comfortably above the 5 MB object ceiling, deltas sized for
/// policy ledgers (hundreds of small objects), and a ledger quota an order above that.
const DEFAULT_NOTP_MAX_BATCH_BYTES: u64 = 8 * 1024 * 1024;
/// Batches ride compressed unless a deployment turns it off: policy text deflates well.
const DEFAULT_NOTP_COMPRESSION: bool = true;

/// Synchronization defaults: a cadence a PDP can hold without noticing, a per-ledger budget wide
/// enough for a first mirror of a real ledger, and enough spread that replicas do not stampede.
const DEFAULT_MIRRORS_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_MIRRORS_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MIRRORS_PARALLELISM: usize = 4;
const DEFAULT_MIRRORS_JITTER: f64 = 0.1;
const DEFAULT_MIRRORS_REAP_GRACE: Duration = Duration::from_secs(3600);

/// Maintenance defaults: sweep four times a day, and never touch anything younger than a day.
/// The interval is about how promptly space returns; the grace period is about correctness, and it
/// is deliberately far wider than any push this protocol can take.
/// The shortest grace period this server will accept.
///
/// A floor rather than a warning, because the failure it prevents is silent and unrecoverable:
/// below it, a sweep can delete the objects of a push that is still uploading, and the client will
/// only find out when its commit is refused for a missing object it successfully sent.
const MINIMUM_GC_GRACE: Duration = Duration::from_secs(15 * 60);
const DEFAULT_GC_ENABLED: bool = true;
const DEFAULT_GC_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const DEFAULT_GC_GRACE: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_GC_MAX_REMOVALS: u32 = 10_000;

/// Decision-path defaults: enough compiled partitions for a plane that serves a handful of
/// ledgers, and a memory bound a small container can hold. Both are meant to be raised by a
/// deployment that knows its ledgers.
const DEFAULT_AUTHZ_CACHE_PARTITIONS: usize = 64;
const DEFAULT_AUTHZ_CACHE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_AUTHZ_MAX_EVALUATIONS: usize = 256;
const DEFAULT_AUTHZ_QUARANTINE_OVERRUNS: u32 = 3;
const MAX_AUTHZ_QUARANTINE_OVERRUNS: u32 = 100;
const DEFAULT_AUTHZ_QUARANTINE_COOLDOWN: Duration = Duration::from_secs(30);
const MIN_AUTHZ_QUARANTINE_COOLDOWN: Duration = Duration::from_secs(1);
const MAX_AUTHZ_QUARANTINE_COOLDOWN: Duration = Duration::from_secs(3600);

/// The default bound on concurrent blocking work.
///
/// High enough that a plane answering ordinary traffic never meets it, low enough that work which
/// has stopped returning cannot take the process with it.
const DEFAULT_MAX_BLOCKING: usize = 64;

/// The default burst of evaluations that may wait for a core: as many as the storage pool may run,
/// so the default plane admits as much evaluation work at once as it did before the pools were
/// separated. A protective bound, not a capacity promise: a deployment sizes it from its own
/// benchmark report.
const DEFAULT_EVALUATION_QUEUE: usize = DEFAULT_MAX_BLOCKING;

/// The most threads the runtime lends blocking work (Tokio's default). The two pools take theirs
/// from it, so together they may not ask for more: a pool whose permits outnumber the threads
/// would queue invisibly behind the other, which is the starvation the separation exists to end.
pub const RUNTIME_BLOCKING_THREADS: usize = 512;

/// The Host's logical cores, read once: the evaluation pool's default size.
pub fn host_cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// The default bound, for a component built before a configuration is read.
pub fn default_max_blocking() -> usize {
    DEFAULT_MAX_BLOCKING
}

/// Decision-log defaults. Off, because a decision log is a security control and a
/// data-protection surface at once, and neither is switched on for a deployment that did not ask.
/// The rest are the shape a deployment that *does* ask almost always wants: half a gigabyte of
/// spool and a day of it, a batch every second or every quarter megabyte, every permit recorded,
/// and a full spool that keeps answering rather than refusing.
const DEFAULT_LOG_SPOOL_DIRECTORY: &str = "data/decisions/spool";

/// Where the temporal event journals live, under the volume.
pub const DEFAULT_EVENTS_DIRECTORY: &str = "data/events";
/// Where the control plane's event store lives, under the volume: beside the legacy event history,
/// never inside it, so neither its archive nor `migrate finalize` takes it for the history's
/// (BUG-0122, BUG-0124).
pub const DEFAULT_EVENT_STORE_DIRECTORY: &str = "data/event-store";
/// Where releases before kept the control plane's event store by default, inside
/// [`DEFAULT_EVENTS_DIRECTORY`]: a store found there is moved to [`DEFAULT_EVENT_STORE_DIRECTORY`]
/// at start when the configuration names the default.
pub const LEGACY_EVENT_STORE_DIRECTORY: &str = "data/events/store";
/// How long a control plane keeps a tenant's events before dropping sealed segments.
///
/// Thirty days: long enough that an investigation into something noticed a week later still has
/// the evidence, and short enough that a deployment which never thought about it does not
/// accumulate history for ever.
pub const DEFAULT_EVENT_STORE_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The bound on one ledger's event records, excluding the reserve.
pub const DEFAULT_EVENTS_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// When a journal segment is closed and a new one started.
pub const DEFAULT_EVENTS_SEGMENT_BYTES: u64 = 32 * 1024 * 1024;
/// The largest event record the Host's event stream carries, its descriptor's bound: what a
/// Data Plane ships and a coordinator verifies, the same on both sides of every membership.
pub const EVENTS_STREAM_MAX_RECORD_BYTES: u64 = 256 * 1024;
/// The largest decision record the Host's decision stream carries, its descriptor's bound: what a
/// Data Plane ships and a coordinator verifies, and what a `decisions.ship` task's smallest
/// `max_body_bytes` counts one of (BUG-0441).
pub const DECISIONS_STREAM_MAX_RECORD_BYTES: u64 = 256 * 1024;
/// The largest single event record a Data Plane accepts: the stream's own bound, never more, so a
/// valid event is never accepted by the configuration and refused by the stream (BUG-0160).
pub const DEFAULT_EVENTS_MAX_RECORD_BYTES: u64 = EVENTS_STREAM_MAX_RECORD_BYTES;
/// The shortest history a deployment promises to keep, before the policies' own requirement.
///
/// Two days, which comfortably covers Dogwood's own 24-hour default `max_window` plus the lateness
/// and skew a journal has to allow on top of it. A deployment whose policies look further back
/// raises this, and one that does not is refused rather than silently emptying their windows.
pub const DEFAULT_EVENTS_RETENTION_MINIMUM: Duration = Duration::from_secs(48 * 60 * 60);
/// How late an occurrence may arrive and still be recorded.
pub const DEFAULT_EVENTS_ALLOWED_LATENESS: Duration = Duration::from_secs(5 * 60);
/// How far a caller's clock may run ahead of this one.
pub const DEFAULT_EVENTS_CLOCK_SKEW: Duration = Duration::from_secs(30);
/// How long a group commit may wait to amortise an `fsync`.
pub const DEFAULT_EVENTS_GROUP_COMMIT_DELAY: Duration = Duration::from_millis(5);
/// The Host's bound on warm temporal state; a zone's defaults to a quarter of it.
pub const DEFAULT_EVENTS_WARM_BYTES: u64 = 256 * 1024 * 1024;
/// One compiled partition's bound on warm temporal state.
pub const DEFAULT_EVENTS_WARM_PARTITION_BYTES: u64 = 64 * 1024 * 1024;
/// The most records one cold history's replay reads.
pub const DEFAULT_EVENTS_REPLAY_MAX_RECORDS: u64 = 100_000;
/// The most bytes one cold history's replay reads.
pub const DEFAULT_EVENTS_REPLAY_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// How long one submission's replay may run.
pub const DEFAULT_EVENTS_REPLAY_TIMEOUT: Duration = Duration::from_secs(2);
/// How many cold replays run at once.
pub const DEFAULT_EVENTS_REPLAY_CONCURRENCY: usize = 4;
/// How stale imported history may be before `shared-bounded` fails decisions closed.
pub const DEFAULT_EVENTS_PULL_MAX_STALENESS: Duration = Duration::from_secs(10);

/// One ledger a plane imports history from, and the types it will import.
///
/// Structured rather than a scalar, because a subscription is three facts that must travel
/// together: a scalar form would be a string somebody has to parse, and a parse is a place two
/// spellings become two subscriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullSubscription {
    pub zone: String,
    pub ledger: String,
    /// The registered event types. Part of the canonical filter set the read cursor is bound to,
    /// so widening it starts a new read rather than quietly widening one already in progress.
    pub event_types: Vec<String>,
}

/// Which history a decision ranges over.
///
/// The three are not degrees of the same thing: `local` decides against what this plane recorded,
/// and the other two decide against a history assembled from several planes. That is a different
/// answer to the same request, so it is a deployment's explicit choice rather than a default that
/// changes when a second plane appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consistency {
    /// Only what this plane recorded. The default.
    Local,
    /// Also whatever imported history has arrived, at the local watermark.
    ///
    /// Not strong consistency and never described as it: replication is asynchronous, so a
    /// decision ranges over what had arrived when it was made, and the response says which
    /// watermark that was.
    SharedEventual,
    /// As above, and decision events fail closed when the imported history is too stale.
    SharedBounded,
}

impl Consistency {
    /// The name a configuration writes, and a decision reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::SharedEventual => "shared-eventual",
            Self::SharedBounded => "shared-bounded",
        }
    }

    /// Whether this mode reads history other planes recorded.
    pub fn is_shared(self) -> bool {
        !matches!(self, Self::Local)
    }

    /// The mode a name spells, or `None` for one nobody defined.
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "local" => Some(Self::Local),
            "shared-eventual" => Some(Self::SharedEventual),
            "shared-bounded" => Some(Self::SharedBounded),
            _ => None,
        }
    }
}
const DEFAULT_LOG_SPOOL_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_LOG_SPOOL_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_LOG_SAMPLE_PERMITS: f64 = 1.0;
const DEFAULT_RESPONSE_SIGNING_VALIDITY: Duration = Duration::from_secs(300);
const MAX_RESPONSE_SIGNING_VALIDITY: Duration = Duration::from_secs(3600);
const DEFAULT_RESPONSE_SIGNING_CLOCK_SKEW: Duration = Duration::from_secs(30);
const MAX_RESPONSE_SIGNING_CLOCK_SKEW: Duration = Duration::from_secs(300);

/// Ninety days: long enough for the investigation that starts a quarter late, short enough that
/// nobody keeps personal data indefinitely by not choosing.
const DEFAULT_DECISION_STORE_DIRECTORY: &str = "data/decisions/store";
const DEFAULT_DECISION_STORE_RETENTION: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// The conventional local OTLP/gRPC collector endpoint.
const DEFAULT_OTEL_ENDPOINT: &str = "http://127.0.0.1:4317";
/// Everything, until somebody says otherwise: sampling is a scale decision.
const DEFAULT_OTEL_SAMPLE_RATE: f64 = 1.0;
const DEFAULT_NOTP_MAX_BATCH_OBJECTS: u64 = 1_000;
const DEFAULT_NOTP_MAX_PUSH_OBJECTS: u64 = 10_000;
const DEFAULT_NOTP_MAX_PUSH_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_NOTP_LEDGER_QUOTA_BYTES: u64 = 1024 * 1024 * 1024;
/// Fifteen minutes: a push that takes longer negotiates again (owner decision, 2026-10-14).
const DEFAULT_NOTP_TRANSFER_TTL: Duration = Duration::from_secs(15 * 60);
/// A session's expiry is bounded: one hour at most.
const MAXIMUM_NOTP_TRANSFER_TTL: Duration = Duration::from_secs(60 * 60);

/// Where the key ring lives inside the volume when nothing says otherwise.
///
/// Under `operations/`: this is the ring that signs the system trail's seals, an internal duty whose
/// public keys are never served over HTTP. It sits beside the trail it protects and the secret that
/// pseudonymises it, so the whole record-keeping subsystem backs up as one unit. A realm issuing
/// tokens keeps those keys separately, at `realms/<name>/keys` — see [`Config::realm_token_keys_directory`].
const DEFAULT_KEYS_SUBDIRECTORY: &str = "operations/keys";

/// Where the audit trail is written inside the volume when nothing says otherwise.
const DEFAULT_AUDIT_SUBDIRECTORY: &str = "operations/audit";

/// How long shutdown gets before the process exits regardless.
///
/// Thirty seconds is what Kubernetes gives a pod by default between SIGTERM and SIGKILL, so a longer
/// budget here would be a budget the orchestrator never honours.
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Five seconds short of the budget: what is left after the drain seals the trail, releases the
/// store and gives up the volume lock, which a drain that took the whole budget would never reach.
const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(25);

/// None by default: a process with no orchestrator in front of it has no endpoint to wait out. A
/// chart sets one.
const DEFAULT_SHUTDOWN_DEREGISTER_DELAY: Duration = Duration::ZERO;

/// Thirty seconds, as the event journal's own skew allowance: an NTP step stays inside it, a clock
/// set back by hand does not.
pub const DEFAULT_TIME_MAX_CLOCK_SKEW: Duration = Duration::from_secs(30);

/// The status lists and keys read every 30 seconds.
pub const DEFAULT_REVOCATION_REFRESH: Duration = Duration::from_secs(30);
/// Degraded mode past 5 minutes without fresh status lists.
pub const DEFAULT_REVOCATION_MAX_STALENESS: Duration = Duration::from_secs(5 * 60);
/// A replica's DPoP nonce, renewed every 5 minutes.
pub const DEFAULT_DPOP_NONCE_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// 100 000 `jti` a replica.
pub const DEFAULT_DPOP_JTI_CACHE: u32 = 100_000;
/// 1 000 `jti` a principal.
pub const DEFAULT_DPOP_JTI_PER_PRINCIPAL: u32 = 1_000;
/// A fence not acknowledged within 5 minutes is listed.
pub const DEFAULT_TENANTS_FENCE_ACK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// A batch or a heartbeat every 60 seconds.
pub const DEFAULT_AUDIT_SHIP_INTERVAL: Duration = Duration::from_secs(60);
/// A checkpoint every hour, as today's sweep.
pub const DEFAULT_AUDIT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// A Host silent for 15 minutes is dead, at the Audit Plane and at the Inventory Plane alike.
pub const DEFAULT_HOST_DEAD_AFTER: Duration = Duration::from_secs(15 * 60);
/// A quarantined batch kept whole for 30 days.
pub const DEFAULT_AUDIT_QUARANTINE_RETENTION: Duration = Duration::from_secs(30 * 86_400);
/// 1 GiB of quarantine a Host.
pub const DEFAULT_AUDIT_QUARANTINE_HOST_QUOTA: u64 = 1024 * 1024 * 1024;
/// 20 GiB of quarantine in all.
pub const DEFAULT_AUDIT_QUARANTINE_QUOTA: u64 = 20 * 1024 * 1024 * 1024;
/// A report or a heartbeat every 60 seconds.
pub const DEFAULT_INVENTORY_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// How many intervals without a contact make a Host `stale`, at the Audit and Inventory Plane: a
/// Host is held `dead` only after it is stale.
const STALE_AFTER_INTERVALS: u32 = 3;

/// Thirty days: the longest an assurance binding lasts when the configuration says nothing (owner
/// decision of 2026-10-10).
pub const DEFAULT_MEMBERSHIP_APPRAISAL_MAX_BINDING: Duration = Duration::from_secs(30 * 86_400);

/// A year: the longest an assurance binding may be configured to last (owner decision of
/// 2026-10-10).
pub const MAX_MEMBERSHIP_APPRAISAL_MAX_BINDING: Duration = Duration::from_secs(365 * 86_400);

/// The least of the budget the drain must leave: sealing the trail, releasing the store and the
/// volume lock are not instant, and a drain that left nothing would leave them to the orchestrator's
/// kill.
const MIN_SHUTDOWN_RELEASE: Duration = Duration::from_secs(1);

/// Where a deployment that says nothing keeps everything.
///
/// Relative on purpose: it resolves beside whatever started the process, which for a developer is the
/// repository and for a container is the working directory the image sets.
const DEFAULT_WORKING_DIR: &str = ".volume";

/// Where secrets live inside the volume when nothing says otherwise.
///
/// Under `operations/`: the pseudonymisation key is part of protecting the record, so it lives with
/// the trail and the keys that seal it.
const DEFAULT_SECRETS_SUBDIRECTORY: &str = "operations/secrets";

const DEFAULT_VERSION: &str = "0.0.0";
const DEFAULT_COPYRIGHT_YEAR: &str = "0000";
const DEFAULT_COPYRIGHT_HOLDER: &str = "Permguard";

/// The inputs a configuration is assembled from, in the order they overwrite one another.
///
/// A struct with names rather than three arguments of the same type in a row. Three lists of
/// `(String, String)` as positional parameters are three chances to swap two of them, and a swap
/// here compiles, runs, passes every test that does not set the same key twice, and quietly decides
/// that a file baked into an image outranks what the deployment said. Naming them makes that
/// particular mistake unwritable.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Layers {
    /// What the configuration file named on the command line declares.
    pub file: Vec<(String, String)>,
    /// What the process environment declares. Overwrites the file — see [`Config::from_layers`].
    pub environment: Vec<(String, String)>,
    /// What the invocation passed as flags. The last word.
    pub command_line: Vec<(String, String)>,
}

impl Layers {
    /// Builds an empty set of layers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds what the configuration file declares.
    pub fn with_file<I>(mut self, inputs: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.file = inputs.into_iter().collect();

        self
    }

    /// Adds what the environment declares.
    pub fn with_environment<I>(mut self, inputs: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.environment = inputs.into_iter().collect();

        self
    }

    /// Adds what the invocation passed as flags.
    pub fn with_command_line<I>(mut self, inputs: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.command_line = inputs.into_iter().collect();

        self
    }
}

/// Build-time values that participate in runtime configuration.
///
/// Every value is `&'static str`: these come from the compiled binary, and the command-line parser
/// needs the version string to outlive the parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildSettings {
    version: &'static str,
    commit: &'static str,
    copyright_year: &'static str,
    copyright_holder: &'static str,
}

impl BuildSettings {
    /// Builds the configuration layer supplied by the compiled binary.
    pub fn new(
        version: &'static str,
        copyright_year: &'static str,
        copyright_holder: &'static str,
    ) -> Self {
        Self {
            version,
            // What a build that states nothing says — the same word build.rs falls back to when
            // neither the environment nor a repository can answer.
            commit: "unknown",
            copyright_year,
            copyright_holder,
        }
    }

    /// Names the commit this binary was built from.
    pub fn with_commit(mut self, commit: &'static str) -> Self {
        self.commit = commit;
        self
    }

    /// Returns the version the binary was compiled with.
    pub fn version(&self) -> &'static str {
        self.version
    }

    /// Returns the commit the binary was built from, or `unknown`.
    pub fn commit(&self) -> &'static str {
        self.commit
    }
}

/// Runtime settings combined from defaults, build metadata, environment, config files, and CLI.
///
/// Listen addresses have no built-in default: they come from the configuration file the command
/// names, optionally overridden by a command-line flag. Logging does have defaults, and they are the
/// production ones.
///
/// Beyond the typed settings, a binary can declare additional setting keys it understands. Declared
/// keys travel through the same precedence layers and are read back with [`Config::setting`]. An
/// undeclared key is discarded at every layer, so no ambient environment variable can ever reach the
/// configuration of a build that does not ask for it.
///
/// Beyond both of those, a build can add whole typed sections of its own — see
/// [`ConfigSection`] — which is how configuration that this
/// crate has never heard of travels to the code that understands it.
///
/// The type is deliberately not `PartialEq`: it carries sections whose types it does not know, and
/// comparing two configurations by equality would either be a lie or a comparison of pointers.
#[derive(Debug, Clone)]
pub struct Config {
    version: String,
    commit: String,
    copyright_year: String,
    copyright_holder: String,
    working_dir: Option<String>,
    autogenerate: bool,
    development_mode: bool,
    issuer: Option<String>,
    public_path_prefix: String,
    public_http_enabled: bool,
    public_http_addr: Option<String>,
    public_grpc_enabled: bool,
    public_grpc_addr: Option<String>,
    telemetry_addr: Option<String>,
    telemetry_public_url: Option<String>,
    admin_public_url: Option<String>,
    host_join: Option<HostJoin>,
    host_join_parts: HostJoinParts,
    host_identity_suite: Option<String>,
    host_identity_witness: Option<String>,
    host_identity_witness_file: Option<PathBuf>,
    host_peers: Vec<PinnedPeer>,
    host_coordinator_endpoints: Vec<CoordinatorEndpoints>,
    admin_peer_sessions: Option<PeerSessions>,
    /// Relaxations the Host's own state imposes, added at start (WP-2.2).
    host_relaxations: Vec<crate::assurance::Relaxation>,
    admin_addr: Option<String>,
    admin_allow: Vec<AllowedPeer>,
    disclose_build: bool,
    public_tls_terminated_upstream: bool,
    public_trusted_proxies: crate::proxies::TrustedProxies,
    error_detail: Option<Disclosure>,
    log_level: LogLevel,
    log_format: LogFormat,
    public_tls: Option<TlsSettings>,
    admin_tls: Option<TlsSettings>,
    telemetry_tls: Option<TlsSettings>,
    tls_reload: bool,
    tls_reload_interval: Duration,
    limits: Limits,
    shutdown_timeout: Duration,
    shutdown_drain_timeout: Duration,
    shutdown_deregister_delay: Duration,
    shutdown_recover_drain: bool,
    ship_linger: Duration,
    time_max_clock_skew: Duration,
    platform: Option<crate::platform::Platform>,
    platform_refresh: Duration,
    attestation: Option<crate::attestation::Attestation>,
    peer_addr: Option<String>,
    peer_public_url: Option<String>,
    revocation_refresh: Duration,
    revocation_max_staleness: Duration,
    dpop_nonce_lifetime: Duration,
    dpop_jti_cache: u32,
    dpop_jti_per_principal: u32,
    tenants_fence_ack_timeout: Duration,
    audit_ship_interval: Duration,
    audit_checkpoint_interval: Duration,
    audit_host_dead_after: Duration,
    audit_quarantine_retention: Duration,
    audit_quarantine_host_quota: u64,
    audit_quarantine_quota: u64,
    inventory_report_interval: Duration,
    inventory_host_dead_after: Duration,
    assurance_profile: crate::assurance::AssuranceProfile,
    assurance_added: Vec<crate::assurance::Control>,
    membership_appraisal_controls:
        BTreeMap<crate::assurance::Control, crate::assurance::EvidenceClass>,
    membership_appraisal_max_binding: Duration,
    secrets_provider: SecretProvider,
    secrets_directory: Option<String>,
    secrets_env_prefix: String,
    secrets_coordinator_root_ref: Option<SecretRef>,
    secrets_zone_key_version: String,
    audit_destination: AuditDestination,
    audit_refusals: bool,
    notp_max_batch_bytes: u64,
    gc_enabled: bool,
    gc_interval: Duration,
    gc_grace: Duration,
    gc_max_removals: u32,
    storage_backend: crate::volume::Backend,
    storage_connection: crate::volume::Connection,
    authz_cache_partitions: usize,
    authz_cache_bytes: u64,
    authz_cache_zone_partitions: Option<usize>,
    authz_cache_zone_bytes: Option<u64>,
    authz_max_evaluations: usize,
    authz_quarantine_overruns: u32,
    authz_quarantine_cooldown: Duration,
    max_blocking: usize,
    /// `None`: the Host's cores.
    evaluation_concurrency: Option<usize>,
    evaluation_queue: usize,
    log_enabled: bool,
    /// `log.enabled` and `log.mode` as some layer stated them, so a contradiction between two
    /// layers is refused like one within a layer (WP-6.1).
    log_enabled_stated: Option<bool>,
    log_mode_stated: Option<bool>,
    log_spool_directory: String,
    log_spool_bytes: u64,
    events_enabled: bool,
    events_directory: String,
    events_max_bytes: u64,
    events_segment_bytes: u64,
    events_max_record_bytes: u64,
    events_retention_minimum: Duration,
    events_allowed_lateness: Duration,
    events_clock_skew: Duration,
    events_group_commit_delay: Duration,
    events_warm_bytes: u64,
    events_warm_zone_bytes: Option<u64>,
    events_warm_partition_bytes: Option<u64>,
    events_replay_max_records: u64,
    events_replay_max_bytes: u64,
    events_replay_timeout: Duration,
    events_replay_concurrency: usize,
    events_replay_prewarm: usize,
    events_pull_mode: Consistency,
    events_pull_max_staleness: Duration,
    /// What this deployment has opted into, by runtime name.
    ///
    /// A map rather than a field per runtime: which runtimes are provisional is decided by the
    /// languages this build carries, and a configuration type that had to name them would have to
    /// be edited every time one was added or graduated.
    experimental: BTreeMap<String, bool>,
    events_pull_ledgers: Vec<PullSubscription>,
    events_pull_producer_keys: Vec<crate::decisions::EventProducerSource>,
    log_spool_age: Duration,
    log_sample_permits: f64,
    response_signing_enabled: Option<bool>,
    response_signing_validity: Duration,
    response_signing_clock_skew: Duration,
    log_destination: Option<crate::decisions::LogDestination>,
    events_destination: Option<crate::decisions::EventDestination>,
    log_include: crate::decisions::IncludeSection,
    decision_store_enabled: bool,
    decision_store_directory: String,
    event_store_enabled: bool,
    event_store_directory: String,
    event_store_retention: Duration,
    decision_store_retention: Duration,
    decision_producer_keys: Vec<crate::decisions::DecisionProducerSource>,
    decision_accept: Option<crate::decisions::IncludeSection>,
    /// The published key sets of the producers this plane accepts *event* records from.
    ///
    /// Separate from the decision one because they are separate trust decisions: a deployment may
    /// receive decisions from planes it does not receive events from, and saying so should not
    /// require saying it twice everywhere else.
    event_producer_keys: Vec<crate::decisions::EventProducerSource>,
    notp_compression: bool,
    mirrors_enabled: bool,
    mirrors_ready_without_mirrors: bool,
    mirrors_interval: Duration,
    mirrors_timeout: Duration,
    mirrors_parallelism: usize,
    mirrors_jitter: f64,
    mirrors_stale_after: Option<Duration>,
    mirrors_expire_after: Option<Duration>,
    mirrors_reap_grace: Duration,
    mirrors_revocation_objective: Option<Duration>,
    mirror_local: Option<crate::mirrors::MirrorLocal>,
    storage_report: Option<crate::volume::StorageReport>,
    /// Whether this process is embedded in an application: reached by it, never by a listener.
    embedded: bool,
    objectives_report: Option<crate::objectives::ObjectivesReport>,
    mirror_task_selections: Vec<crate::mirrors::MirrorTaskSelection>,
    mirror_aliases: Vec<crate::mirrors::MirrorAlias>,
    otel_enabled: bool,
    otel_endpoint: String,
    otel_sample_rate: f64,
    notp_max_batch_objects: u64,
    notp_max_push_objects: u64,
    notp_max_push_bytes: u64,
    notp_ledger_quota_bytes: u64,
    notp_transfer_ttl: Duration,
    audit_directory: Option<String>,
    audit_retention: Duration,
    audit_retention_security: Option<Duration>,
    audit_checkpoints_max_lag: Duration,
    stream_cursor_ttl: Duration,
    stream_acknowledged_retention: Duration,
    dual_control_approval_ttl: Duration,
    backup_recovery_key_id: Option<String>,
    backup_encryption_profile: Option<String>,
    backup_recovery_key: Option<SecretRef>,
    backup_retention: Option<Duration>,
    backup_destruction: Option<String>,
    audit_pseudonym_enabled: bool,
    audit_pseudonym_key_ref: Option<SecretRef>,
    audit_pseudonym_key_version: String,
    keys_enabled: bool,
    keys_directory: Option<String>,
    control_keys_enabled: Option<bool>,
    control_keys_directory: Option<String>,
    data_keys_enabled: Option<bool>,
    data_keys_directory: Option<String>,
    keys_publish_ahead: Duration,
    keys_rotate_every: Duration,
    keys_retain: Duration,
    keys_maintenance_interval: Duration,
    keys_custody: Option<KeyCustody>,
    keys_identity_custody: Option<KeyCustody>,
    keys_tokens_custody: Option<KeyCustody>,
    keys_operations_custody: Option<KeyCustody>,
    keys_kek_provider: KekProvider,
    keys_kek_ref: Option<SecretRef>,
    keys_kek_version: String,
    keys_previous_kek_ref: Option<SecretRef>,
    keys_previous_kek_version: Option<String>,
    keys_kms_address: Option<String>,
    keys_kms_mount: String,
    keys_kms_token_ref: Option<SecretRef>,
    keys_kms_ca: Option<String>,
    keys_pkcs11_module: Option<String>,
    keys_pkcs11_token_label: Option<String>,
    keys_pkcs11_pin_ref: Option<SecretRef>,
    // The operations-keys lifecycle settings some layer explicitly declared, as opposed to defaulted.
    // Signing policy is security: `validate` refuses an enabled ring whose lifecycle was only defaulted,
    // and the typed `keys_*` fields alone cannot tell a stated value apart from the default it matches.
    keys_lifecycle_declared: BTreeSet<&'static str>,
    realms: Vec<RealmConfig>,
    declared: BTreeSet<String>,
    declared_values: BTreeMap<String, String>,
    // Which layer each effective setting came from, for the effective-configuration document the
    // Host API answers (WP-2.5): the last layer that supplied a non-empty value wins, as in
    // `from_layers`.
    origins: BTreeMap<String, (String, SettingOrigin)>,
    sections: BTreeMap<&'static str, Arc<dyn AnyConfigSection>>,
    /// The planes this process registered, sorted by id: what discovery publishes and what a plane
    /// id is looked up in (HX-1).
    planes: Vec<crate::planes::discovery::PlaneDescriptor>,
}

/// The layer an effective setting came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingOrigin {
    /// The configuration file named on the command line.
    File,
    /// The process environment.
    Environment,
    /// A command-line flag.
    CommandLine,
}

impl SettingOrigin {
    /// The word the effective-configuration document uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Environment => "environment",
            Self::CommandLine => "command_line",
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: DEFAULT_VERSION.to_owned(),
            commit: "unknown".to_owned(),
            copyright_year: DEFAULT_COPYRIGHT_YEAR.to_owned(),
            copyright_holder: DEFAULT_COPYRIGHT_HOLDER.to_owned(),
            working_dir: None,
            autogenerate: false,
            development_mode: false,
            issuer: None,
            public_path_prefix: String::new(),
            public_http_enabled: true,
            public_http_addr: None,
            public_grpc_enabled: true,
            public_grpc_addr: None,
            telemetry_addr: None,
            telemetry_public_url: None,
            admin_public_url: None,
            host_join: None,
            host_join_parts: HostJoinParts::default(),
            host_identity_suite: None,
            host_identity_witness: None,
            host_identity_witness_file: None,
            host_peers: Vec::new(),
            host_coordinator_endpoints: Vec::new(),
            admin_peer_sessions: None,
            host_relaxations: Vec::new(),
            admin_addr: None,
            admin_allow: Vec::new(),
            disclose_build: true,
            public_tls_terminated_upstream: false,
            public_trusted_proxies: crate::proxies::TrustedProxies::default(),
            error_detail: None,
            log_level: LogLevel::default(),
            log_format: LogFormat::default(),
            public_tls: None,
            admin_tls: None,
            telemetry_tls: None,
            tls_reload: true,
            tls_reload_interval: DEFAULT_TLS_RELOAD_INTERVAL,
            limits: Limits::default(),
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            shutdown_drain_timeout: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT,
            shutdown_deregister_delay: DEFAULT_SHUTDOWN_DEREGISTER_DELAY,
            shutdown_recover_drain: false,
            ship_linger: DEFAULT_SHIP_LINGER,
            time_max_clock_skew: DEFAULT_TIME_MAX_CLOCK_SKEW,
            platform: None,
            platform_refresh: crate::platform::DEFAULT_PLATFORM_REFRESH,
            attestation: None,
            peer_addr: None,
            peer_public_url: None,
            revocation_refresh: DEFAULT_REVOCATION_REFRESH,
            revocation_max_staleness: DEFAULT_REVOCATION_MAX_STALENESS,
            dpop_nonce_lifetime: DEFAULT_DPOP_NONCE_LIFETIME,
            dpop_jti_cache: DEFAULT_DPOP_JTI_CACHE,
            dpop_jti_per_principal: DEFAULT_DPOP_JTI_PER_PRINCIPAL,
            tenants_fence_ack_timeout: DEFAULT_TENANTS_FENCE_ACK_TIMEOUT,
            audit_ship_interval: DEFAULT_AUDIT_SHIP_INTERVAL,
            audit_checkpoint_interval: DEFAULT_AUDIT_CHECKPOINT_INTERVAL,
            audit_host_dead_after: DEFAULT_HOST_DEAD_AFTER,
            audit_quarantine_retention: DEFAULT_AUDIT_QUARANTINE_RETENTION,
            audit_quarantine_host_quota: DEFAULT_AUDIT_QUARANTINE_HOST_QUOTA,
            audit_quarantine_quota: DEFAULT_AUDIT_QUARANTINE_QUOTA,
            inventory_report_interval: DEFAULT_INVENTORY_REPORT_INTERVAL,
            inventory_host_dead_after: DEFAULT_HOST_DEAD_AFTER,
            assurance_profile: crate::assurance::AssuranceProfile::Production,
            assurance_added: Vec::new(),
            membership_appraisal_controls: BTreeMap::new(),
            membership_appraisal_max_binding: DEFAULT_MEMBERSHIP_APPRAISAL_MAX_BINDING,
            secrets_provider: SecretProvider::None,
            secrets_directory: None,
            secrets_env_prefix: "PERMGUARD_SECRET".to_owned(),
            secrets_coordinator_root_ref: None,
            secrets_zone_key_version: DEFAULT_KEY_VERSION.to_owned(),
            audit_destination: AuditDestination::default(),
            audit_refusals: false,
            notp_max_batch_bytes: DEFAULT_NOTP_MAX_BATCH_BYTES,
            notp_compression: DEFAULT_NOTP_COMPRESSION,
            mirrors_enabled: false,
            mirrors_ready_without_mirrors: false,
            gc_enabled: DEFAULT_GC_ENABLED,
            gc_interval: DEFAULT_GC_INTERVAL,
            gc_grace: DEFAULT_GC_GRACE,
            gc_max_removals: DEFAULT_GC_MAX_REMOVALS,
            storage_backend: crate::volume::Backend::Files,
            storage_connection: crate::volume::Connection::default(),
            authz_cache_partitions: DEFAULT_AUTHZ_CACHE_PARTITIONS,
            authz_cache_bytes: DEFAULT_AUTHZ_CACHE_BYTES,
            authz_cache_zone_partitions: None,
            authz_cache_zone_bytes: None,
            authz_max_evaluations: DEFAULT_AUTHZ_MAX_EVALUATIONS,
            authz_quarantine_overruns: DEFAULT_AUTHZ_QUARANTINE_OVERRUNS,
            authz_quarantine_cooldown: DEFAULT_AUTHZ_QUARANTINE_COOLDOWN,
            max_blocking: DEFAULT_MAX_BLOCKING,
            evaluation_concurrency: None,
            evaluation_queue: DEFAULT_EVALUATION_QUEUE,
            log_enabled: false,
            log_enabled_stated: None,
            log_mode_stated: None,
            log_spool_directory: DEFAULT_LOG_SPOOL_DIRECTORY.to_owned(),
            log_spool_bytes: DEFAULT_LOG_SPOOL_BYTES,
            events_enabled: false,
            events_directory: DEFAULT_EVENTS_DIRECTORY.to_owned(),
            events_max_bytes: DEFAULT_EVENTS_MAX_BYTES,
            events_segment_bytes: DEFAULT_EVENTS_SEGMENT_BYTES,
            events_max_record_bytes: DEFAULT_EVENTS_MAX_RECORD_BYTES,
            events_retention_minimum: DEFAULT_EVENTS_RETENTION_MINIMUM,
            events_allowed_lateness: DEFAULT_EVENTS_ALLOWED_LATENESS,
            events_clock_skew: DEFAULT_EVENTS_CLOCK_SKEW,
            events_group_commit_delay: DEFAULT_EVENTS_GROUP_COMMIT_DELAY,
            events_warm_bytes: DEFAULT_EVENTS_WARM_BYTES,
            events_warm_zone_bytes: None,
            events_warm_partition_bytes: None,
            events_replay_max_records: DEFAULT_EVENTS_REPLAY_MAX_RECORDS,
            events_replay_max_bytes: DEFAULT_EVENTS_REPLAY_MAX_BYTES,
            events_replay_timeout: DEFAULT_EVENTS_REPLAY_TIMEOUT,
            events_replay_concurrency: DEFAULT_EVENTS_REPLAY_CONCURRENCY,
            events_replay_prewarm: 0,
            events_pull_mode: Consistency::Local,
            events_pull_max_staleness: DEFAULT_EVENTS_PULL_MAX_STALENESS,
            experimental: BTreeMap::new(),
            events_pull_ledgers: Vec::new(),
            events_pull_producer_keys: Vec::new(),
            log_spool_age: DEFAULT_LOG_SPOOL_AGE,
            log_sample_permits: DEFAULT_LOG_SAMPLE_PERMITS,
            response_signing_enabled: None,
            response_signing_validity: DEFAULT_RESPONSE_SIGNING_VALIDITY,
            response_signing_clock_skew: DEFAULT_RESPONSE_SIGNING_CLOCK_SKEW,
            log_destination: None,
            events_destination: None,
            log_include: crate::decisions::IncludeSection::default(),
            decision_store_enabled: false,
            decision_store_directory: DEFAULT_DECISION_STORE_DIRECTORY.to_owned(),
            event_store_enabled: false,
            event_store_directory: DEFAULT_EVENT_STORE_DIRECTORY.to_owned(),
            event_store_retention: DEFAULT_EVENT_STORE_RETENTION,
            decision_store_retention: DEFAULT_DECISION_STORE_RETENTION,
            decision_producer_keys: Vec::new(),
            decision_accept: None,
            event_producer_keys: Vec::new(),
            mirrors_interval: DEFAULT_MIRRORS_INTERVAL,
            mirrors_timeout: DEFAULT_MIRRORS_TIMEOUT,
            mirrors_parallelism: DEFAULT_MIRRORS_PARALLELISM,
            mirrors_jitter: DEFAULT_MIRRORS_JITTER,
            mirrors_stale_after: None,
            mirrors_expire_after: None,
            mirrors_reap_grace: DEFAULT_MIRRORS_REAP_GRACE,
            mirrors_revocation_objective: None,
            mirror_local: None,
            storage_report: None,
            embedded: false,
            objectives_report: None,
            mirror_task_selections: Vec::new(),
            mirror_aliases: Vec::new(),
            otel_enabled: false,
            otel_endpoint: DEFAULT_OTEL_ENDPOINT.to_owned(),
            otel_sample_rate: DEFAULT_OTEL_SAMPLE_RATE,
            notp_max_batch_objects: DEFAULT_NOTP_MAX_BATCH_OBJECTS,
            notp_max_push_objects: DEFAULT_NOTP_MAX_PUSH_OBJECTS,
            notp_max_push_bytes: DEFAULT_NOTP_MAX_PUSH_BYTES,
            notp_ledger_quota_bytes: DEFAULT_NOTP_LEDGER_QUOTA_BYTES,
            notp_transfer_ttl: DEFAULT_NOTP_TRANSFER_TTL,
            audit_directory: None,
            audit_retention: DEFAULT_AUDIT_RETENTION,
            audit_retention_security: None,
            audit_checkpoints_max_lag: DEFAULT_AUDIT_CHECKPOINTS_MAX_LAG,
            stream_cursor_ttl: DEFAULT_STREAM_CURSOR_TTL,
            dual_control_approval_ttl: DEFAULT_DUAL_CONTROL_APPROVAL_TTL,
            stream_acknowledged_retention: Duration::ZERO,
            backup_recovery_key_id: None,
            backup_encryption_profile: None,
            backup_recovery_key: None,
            backup_retention: None,
            backup_destruction: None,
            audit_pseudonym_enabled: false,
            audit_pseudonym_key_ref: None,
            audit_pseudonym_key_version: DEFAULT_KEY_VERSION.to_owned(),
            keys_enabled: false,
            keys_directory: None,
            control_keys_enabled: None,
            control_keys_directory: None,
            data_keys_enabled: None,
            data_keys_directory: None,
            keys_publish_ahead: DEFAULT_KEYS_PUBLISH_AHEAD,
            keys_rotate_every: DEFAULT_KEYS_ROTATE_EVERY,
            keys_retain: DEFAULT_KEYS_RETAIN,
            keys_maintenance_interval: DEFAULT_KEYS_MAINTENANCE_INTERVAL,
            keys_custody: None,
            keys_identity_custody: None,
            keys_tokens_custody: None,
            keys_operations_custody: None,
            keys_kek_provider: KekProvider::Secret,
            keys_kek_ref: None,
            keys_kek_version: DEFAULT_KEY_VERSION.to_owned(),
            keys_previous_kek_ref: None,
            keys_previous_kek_version: None,
            keys_kms_address: None,
            keys_kms_mount: "transit".to_owned(),
            keys_kms_token_ref: None,
            keys_kms_ca: None,
            keys_pkcs11_module: None,
            keys_pkcs11_token_label: None,
            keys_pkcs11_pin_ref: None,
            keys_lifecycle_declared: BTreeSet::new(),
            realms: Vec::new(),
            declared: BTreeSet::new(),
            declared_values: BTreeMap::new(),
            origins: BTreeMap::new(),
            sections: BTreeMap::new(),
            planes: crate::planes::discovery::PlaneDescriptor::first_party(),
        }
    }
}

impl Config {
    /// Builds the config from all precedence layers.
    ///
    /// Later layers overwrite only settings they actually contain:
    ///
    /// 1. typed defaults;
    /// 2. build metadata;
    /// 3. the configuration file;
    /// 4. the runtime environment;
    /// 5. command-line inputs.
    ///
    /// # Why the environment beats the file
    ///
    /// Because of where each one comes from. A configuration file is written once and travels with
    /// the build — baked into a container image, checked into a chart, copied between environments —
    /// so it describes the *product*. The environment is set by whoever is running this particular
    /// instance, so it describes the *deployment*. When the two disagree, the deployment is the one
    /// that knows something the file could not.
    ///
    /// It is also what every other tool does, and being the exception costs more than it is worth:
    /// an operator who sets `PERMGUARD_LOG_LEVEL` and sees no change does not think "interesting
    /// precedence choice", they think the setting is broken.
    ///
    /// `declared_settings` names the extra keys this build understands on top of the typed ones.
    ///
    /// A value a layer cannot be read as its type is an error rather than a silent fallback: a build
    /// asked for `debug` and given `verbose` should say so, not quietly log less than it was told to.
    ///
    /// The layers are merged key by key before any value is read (BUG-0416, BUG-0351): a value a
    /// later layer overrides is never read, so it can never refuse the start; and the keys of one
    /// block, a listener's TLS, combine whichever layer states each, which is what the origins
    /// report shows.
    pub fn from_layers<D, S>(
        build_settings: BuildSettings,
        declared_settings: D,
        layers: Layers,
    ) -> Result<Self>
    where
        D: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut config = Self {
            declared: declared_settings.into_iter().map(Into::into).collect(),
            ..Self::default()
        };

        config.apply_build_settings(build_settings);
        let mut merged: BTreeMap<String, String> = BTreeMap::new();
        for (origin, pairs) in [
            (SettingOrigin::File, layers.file),
            (SettingOrigin::Environment, layers.environment),
            (SettingOrigin::CommandLine, layers.command_line),
        ] {
            for (key, value) in pairs {
                // An empty value is a setting not supplied (see `apply_pairs`): it overrides nothing.
                if value.is_empty() {
                    continue;
                }
                if is_known_setting(&key, &config.declared)
                    || experimental_setting_name(&key).is_some()
                {
                    config.origins.insert(key.clone(), (value.clone(), origin));
                }
                merged.insert(key, value);
            }
        }
        config.apply_pairs(merged)?;
        config.check_cache_bounds()?;
        config.check_target_bounds()?;
        config.check_host_join()?;

        Ok(config)
    }

    /// The Host's `platform` block and its own `attestation` (target): `url`, `identifier` and
    /// `anchor` name the Platform Plane together, or not at all.
    fn apply_platform(&mut self, settings: &BTreeMap<String, String>) -> Result<()> {
        let value = |key: &str| {
            settings
                .get(key)
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
        };
        let named = [
            SETTING_PLATFORM_URL,
            SETTING_PLATFORM_IDENTIFIER,
            SETTING_PLATFORM_ANCHOR,
        ]
        .map(|key| (key, value(key)));
        match named {
            [(_, Some(url)), (_, Some(identifier)), (_, Some(anchor))] => {
                self.platform = Some(crate::platform::Platform::new(url, identifier, anchor)?);
            }
            [(_, None), (_, None), (_, None)] => {}
            _ => {
                let missing: Vec<&str> = named
                    .iter()
                    .filter(|(_, value)| value.is_none())
                    .map(|(key, _)| *key)
                    .collect();
                bail!(
                    "`platform` names the Platform Plane by its url, its identifier and the anchor \
                     its attestation chains to, together: missing {}",
                    missing.join(" and ")
                );
            }
        }
        if let Some(value) = settings.get(SETTING_PLATFORM_REFRESH) {
            self.platform_refresh = parse_duration(value)
                .with_context(|| format!("reading {SETTING_PLATFORM_REFRESH}"))?;
        }
        self.attestation = crate::attestation::Attestation::stated(HOST_ATTESTATION, |key| {
            settings.get(key).map(String::as_str)
        })?;
        Ok(())
    }

    /// The bounds of revocation, DPoP, the quarantine and liveness against each other, once every
    /// layer has applied.
    fn check_target_bounds(&self) -> Result<()> {
        if self.revocation_refresh >= self.revocation_max_staleness {
            bail!(
                "{SETTING_REVOCATION_REFRESH} ({:?}) is not shorter than \
                 {SETTING_REVOCATION_MAX_STALENESS} ({:?}): a Plane would run degraded between \
                 two reads of the status lists",
                self.revocation_refresh,
                self.revocation_max_staleness
            );
        }
        if self.dpop_jti_per_principal > self.dpop_jti_cache {
            bail!(
                "{SETTING_DPOP_JTI_PER_PRINCIPAL} ({}) is larger than {SETTING_DPOP_JTI_CACHE} \
                 ({}): one principal's share could never be reached, and the setting would bound \
                 nothing",
                self.dpop_jti_per_principal,
                self.dpop_jti_cache
            );
        }
        if self.audit_quarantine_host_quota > self.audit_quarantine_quota {
            bail!(
                "{SETTING_AUDIT_QUARANTINE_HOST_QUOTA} ({}) is larger than \
                 {SETTING_AUDIT_QUARANTINE_QUOTA} ({}): one Host's quota could never be reached, \
                 and the setting would bound nothing",
                self.audit_quarantine_host_quota,
                self.audit_quarantine_quota
            );
        }
        for (dead_key, dead_after, interval_key, interval) in [
            (
                SETTING_AUDIT_HOST_DEAD_AFTER,
                self.audit_host_dead_after,
                SETTING_AUDIT_SHIP_INTERVAL,
                self.audit_ship_interval,
            ),
            (
                SETTING_INVENTORY_HOST_DEAD_AFTER,
                self.inventory_host_dead_after,
                SETTING_INVENTORY_REPORT_INTERVAL,
                self.inventory_report_interval,
            ),
        ] {
            if dead_after <= interval.saturating_mul(STALE_AFTER_INTERVALS) {
                bail!(
                    "{dead_key} ({dead_after:?}) is not longer than three {interval_key} \
                     ({interval:?}): a Host is stale after three intervals without a contact, and \
                     dead only after that"
                );
            }
        }
        Ok(())
    }

    /// The zone's cache bounds against the whole cache's, once every layer has applied: a file may
    /// set a small cache that the command line then raises, and only the result is the bound.
    fn check_cache_bounds(&self) -> anyhow::Result<()> {
        // Only a bound someone set can be wrong: a default follows the bound above it (BUG-0177).
        if self.events_warm_zone_bytes.is_some()
            && self.events_warm_zone_bytes() > self.events_warm_bytes
        {
            anyhow::bail!(
                "a zone's warm-state bound ({SETTING_EVENTS_WARM_ZONE_BYTES}, {}) is larger than the \
                 Host's ({SETTING_EVENTS_WARM_BYTES}, {}): it could never be reached, and the \
                 setting would bound nothing",
                self.events_warm_zone_bytes(),
                self.events_warm_bytes
            );
        }
        if self.events_warm_partition_bytes.is_some()
            && self.events_warm_partition_bytes() > self.events_warm_zone_bytes()
        {
            anyhow::bail!(
                "a partition's warm-state bound ({SETTING_EVENTS_WARM_PARTITION_BYTES}, {}) is \
                 larger than its zone's ({SETTING_EVENTS_WARM_ZONE_BYTES}, {}): it could never be \
                 reached, and the setting would bound nothing",
                self.events_warm_partition_bytes(),
                self.events_warm_zone_bytes()
            );
        }
        if self.authz_cache_zone_partitions() > self.authz_cache_partitions
            || self.authz_cache_zone_bytes() > self.authz_cache_bytes
        {
            anyhow::bail!(
                "a zone's cache bound ({SETTING_AUTHZ_CACHE_ZONE_PARTITIONS}, \
                 {SETTING_AUTHZ_CACHE_ZONE_BYTES}) is larger than the whole cache's \
                 ({SETTING_AUTHZ_CACHE_PARTITIONS}, {SETTING_AUTHZ_CACHE_BYTES}): one zone could \
                 never reach it, and the setting would bound nothing"
            );
        }

        Ok(())
    }

    /// Says this process is embedded in an application, which reaches it through typed calls: it
    /// binds no listener, so the rule that a server defines at least one listen address does not
    /// hold for it. Stated by the composition that embeds, never by a setting: a server cannot be
    /// configured out of being reachable.
    pub fn embedded(mut self) -> Self {
        self.embedded = true;
        self
    }

    /// Whether this process is embedded in an application and binds no listener.
    pub fn is_embedded(&self) -> bool {
        self.embedded
    }

    /// Attaches where the volume stands, as Bootstrap qualified it (TS-5): what discovery
    /// publishes of the storage.
    pub fn with_storage_report(mut self, report: crate::volume::StorageReport) -> Self {
        self.storage_report = Some(report);
        self
    }

    /// Attaches the local task's narrowing (WP-7.7), as the file declared it: patterns are
    /// compiled by the plane that mirrors, where a broken one is refused at startup.
    pub fn with_mirror_local(mut self, local: Option<crate::mirrors::MirrorLocal>) -> Self {
        self.mirror_local = local;
        self
    }

    /// Attaches the `policy.mirror` tasks this plane narrows (WP-7.2a), as the file declared them:
    /// each names a membership and a task, and a selection naming either twice is refused.
    pub fn with_mirror_task_selections(
        mut self,
        selections: impl IntoIterator<Item = crate::mirrors::MirrorTaskSelection>,
    ) -> Result<Self> {
        self.mirror_task_selections = selections.into_iter().collect();
        let mut seen = std::collections::BTreeSet::new();
        for selection in &self.mirror_task_selections {
            if selection.membership.is_empty() || selection.task.is_empty() {
                anyhow::bail!("a mirrored task names its membership and its task");
            }
            let dashed = selection.membership.len() == 36
                && selection
                    .membership
                    .char_indices()
                    .all(|(at, held)| match at {
                        8 | 13 | 18 | 23 => held == '-',
                        _ => held.is_ascii_hexdigit(),
                    });
            if !dashed {
                anyhow::bail!(
                    "the mirrored task `{}` names the membership `{}`: write its id as `host \
                     members list` shows it, a dashed UUID",
                    selection.task,
                    selection.membership
                );
            }
            if !seen.insert((selection.membership.clone(), selection.task.clone())) {
                anyhow::bail!(
                    "the task `{}` of membership `{}` is narrowed twice",
                    selection.task,
                    selection.membership
                );
            }
        }

        Ok(self)
    }

    /// Attaches the aliases the file assigns (WP-7.2d, F-17): each pair of names resolves to one
    /// authority, a dashed UUID; a pair assigned twice is refused, since no order may choose.
    pub fn with_mirror_aliases(
        mut self,
        aliases: impl IntoIterator<Item = crate::mirrors::MirrorAlias>,
    ) -> Result<Self> {
        self.mirror_aliases = aliases.into_iter().collect();
        let mut seen = std::collections::BTreeSet::new();
        for alias in &self.mirror_aliases {
            crate::mirrors::check_alias(alias)?;
            if !seen.insert((alias.zone.clone(), alias.ledger.clone())) {
                anyhow::bail!(
                    "the alias `{}/{}` is assigned twice: an alias names one ledger, and no order \
                     chooses between two",
                    alias.zone,
                    alias.ledger
                );
            }
        }

        Ok(self)
    }

    /// Attaches the realms this deployment hosts, resolved from the configuration file.
    ///
    /// Separate from the layered settings above on purpose: a realm is a structured record, not a
    /// flat key, and it comes only from the file (and, later, a database). There is no sensible way to
    /// set an array of realms from a single environment variable, so it does not ride that pipeline.
    pub fn with_realms(mut self, realms: impl IntoIterator<Item = RealmInput>) -> Result<Self> {
        self.realms = realms
            .into_iter()
            .map(|input| self.resolve_realm(input))
            .collect::<Result<Vec<_>>>()?;

        Ok(self)
    }

    /// Resolves one realm's declared overrides against the server's values.
    ///
    /// This is the one place base ⊕ override happens: every field the realm did not state takes the
    /// server's, parsed with the very same rules the server settings use — so `90d` means the same
    /// thing in a realm as it does at the top level, and an unreadable value is refused here rather
    /// than surprising something downstream. Every field it *did* state is parsed and takes over.
    fn resolve_realm(&self, input: RealmInput) -> Result<RealmConfig> {
        let name = input.name;
        let mount_path = format!("/realms/{name}");

        let listed = match input.listed {
            Some(value) => parse_bool(&value)
                .with_context(|| format!("reading `listed` for the realm `{name}`"))?,
            None => false,
        };

        let inherit_bool = |value: Option<String>, server: bool, field: &str| -> Result<bool> {
            match value {
                Some(value) => parse_bool(&value)
                    .with_context(|| format!("reading `{field}` for the realm `{name}`")),
                None => Ok(server),
            }
        };
        let inherit_duration =
            |value: Option<String>, server: Duration, field: &str| -> Result<Duration> {
                match value {
                    Some(value) => parse_duration(&value)
                        .with_context(|| format!("reading `{field}` for the realm `{name}`")),
                    None => Ok(server),
                }
            };

        let secrets_provider = match input.secrets_provider {
            Some(value) => value
                .parse()
                .with_context(|| format!("reading the secrets provider for the realm `{name}`"))?,
            None => self.secrets_provider,
        };
        let audit_destination = match input.audit_sink {
            Some(value) => value
                .parse()
                .with_context(|| format!("reading the audit sink for the realm `{name}`"))?,
            None => self.audit_destination,
        };

        // A realm's issuer defaults to the deployment's public base plus its path; an explicit issuer
        // on the realm overrides. With no base configured it stays `None`, and URLs fall back to the
        // realm's mount path.
        let issuer = input.issuer.or_else(|| {
            self.issuer()
                .map(|base| format!("{}/realms/{name}", base.trim_end_matches('/')))
        });

        // The token ring is on by default — a realm is an issuer — but its lifecycle is **not**
        // inherited from anything: signing-key policy is security, so a realm that signs tokens must
        // state its own `keys` block explicitly. It does not borrow the operations cadence, which
        // rotates a *different* key for a *different* purpose.
        let token_keys_enabled = match input.token_keys_enabled {
            Some(value) => parse_bool(&value)
                .with_context(|| format!("reading `keys.enabled` for the realm `{name}`"))?,
            None => true,
        };
        let require_token = |value: Option<String>, field: &str| -> Result<Duration> {
            match value {
                Some(value) => parse_duration(&value)
                    .with_context(|| format!("reading `keys.{field}` for the realm `{name}`")),
                None if !token_keys_enabled => Ok(Duration::ZERO),
                None => bail!(
                    "the realm `{name}` signs tokens but declares no `keys.{field}`: a signing-key \
                     lifecycle has to be stated, this build does not default one. Set the realm's \
                     `keys.publish_ahead`, `keys.rotate_every` and `keys.retain`, or `keys.enabled: \
                     false` if it issues nothing"
                ),
            }
        };
        let token_keys_publish_ahead =
            require_token(input.token_keys_publish_ahead, "publish_ahead")?;
        let token_keys_rotate_every = require_token(input.token_keys_rotate_every, "rotate_every")?;
        let token_keys_retain = require_token(input.token_keys_retain, "retain")?;
        // The lifetime of the authority a realm hands out is not something to default quietly: a
        // realm that issues tokens states it, or the deployment does not start.
        let token_lifetime = match input.token_lifetime {
            Some(value) => parse_duration(&value)
                .with_context(|| format!("the realm `{name}` has an invalid `token_lifetime`"))?,
            None if !token_keys_enabled => Duration::ZERO,
            None => bail!(
                "the realm `{name}` issues tokens but declares no `token_lifetime`: how long issued authority stays valid is a deployment decision, and this build does not default one. Set the realm's `token_lifetime`, or `keys.enabled: false` if it issues nothing"
            ),
        };
        let token_initial_expiry_policy = match input.token_initial_expiry_policy {
            Some(value) => parse_token_initial_expiry_policy(&value).with_context(|| {
                format!("the realm `{name}` has an invalid `token_initial_expiry_policy`")
            })?,
            None => TokenInitialExpiryPolicy::Later,
        };
        let key_cache_stale_for = match input.key_cache_stale_for {
            Some(value) => parse_duration_allow_zero(&value).with_context(|| {
                format!("the realm `{name}` has an invalid `key_cache_stale_for`")
            })?,
            None => Duration::from_secs(3_600),
        };

        // Only the algorithms this build can actually sign with are accepted, and the check happens
        // at startup: a realm that names one it cannot produce would otherwise fail at the first
        // token it is asked for.
        let token_signing_algorithm = match input.token_signing_algorithm.as_deref() {
            None => "EdDSA".to_owned(),
            Some("EdDSA") => "EdDSA".to_owned(),
            Some("ES256") => "ES256".to_owned(),
            Some(other) => bail!(
                "the realm `{name}` names the signing algorithm `{other}`, which this build cannot \
produce: use `EdDSA` or `ES256`"
            ),
        };

        Ok(RealmConfig {
            token_signing_algorithm,
            mount_path,
            issuer,
            listed,
            token_keys_enabled,
            token_keys_publish_ahead,
            token_keys_rotate_every,
            token_keys_retain,
            token_lifetime,
            token_initial_expiry_policy,
            key_cache_stale_for,
            // The operations ring inherits the shared `operations` block unless the realm overrides it.
            operations_keys_enabled: inherit_bool(
                input.operations_keys_enabled,
                self.keys_enabled,
                "operations.keys.enabled",
            )?,
            operations_keys_publish_ahead: inherit_duration(
                input.operations_keys_publish_ahead,
                self.keys_publish_ahead,
                "operations.keys.publish_ahead",
            )?,
            operations_keys_rotate_every: inherit_duration(
                input.operations_keys_rotate_every,
                self.keys_rotate_every,
                "operations.keys.rotate_every",
            )?,
            operations_keys_retain: inherit_duration(
                input.operations_keys_retain,
                self.keys_retain,
                "operations.keys.retain",
            )?,
            audit_destination,
            audit_retention: inherit_duration(
                input.audit_retention,
                self.audit_retention,
                "audit.retention",
            )?,
            audit_pseudonym_enabled: inherit_bool(
                input.audit_pseudonym_enabled,
                self.audit_pseudonym_enabled,
                "audit.pseudonym.enabled",
            )?,
            audit_pseudonym_key_ref: input
                .audit_pseudonym_key_ref
                .map(SecretRef::new)
                .or_else(|| self.audit_pseudonym_key_ref.clone()),
            audit_pseudonym_key_version: {
                let version = input
                    .audit_pseudonym_key_version
                    .unwrap_or_else(|| self.audit_pseudonym_key_version.clone());
                // The same `vN` every key version is (WP-3.3).
                if !is_key_version(&version) {
                    bail!(
                        "the realm `{name}` names the pseudonym key version `{version}`: a key \
                         version is `v` and an integer of at least 1, as `v1`"
                    );
                }
                version
            },
            secrets_provider,
            secrets_env_prefix: input.secrets_env_prefix.unwrap_or_else(|| {
                // A per-realm environment prefix defaults to the server's, suffixed with the realm, so
                // two realms resolving from the environment cannot collide on the same variable.
                format!(
                    "{}_{}",
                    self.secrets_env_prefix,
                    name.to_uppercase().replace('-', "_")
                )
            }),
            exchange_profiles: input.exchange_profiles,
            trusted_attesters: input.trusted_attesters,
            name,
        })
    }

    /// Checks that the assembled config can actually start a server.
    ///
    /// Validation runs after every layer has been applied, so a command-line override can satisfy a
    /// requirement the configuration file left out.
    pub fn validate(&self) -> Result<()> {
        self.validate_for(true)
    }

    /// Checks the assembled config as an offline command reads it (BUG-0085): every check
    /// [`Self::validate`] makes but the one that a process listens somewhere, since an offline
    /// command on a stopped volume binds nothing.
    pub fn validate_offline(&self) -> Result<()> {
        self.validate_for(false)
    }

    fn validate_for(&self, listening: bool) -> Result<()> {
        // First of all: every refusal below that development mode lifts would otherwise be lifted
        // under a profile that promises it is drawn (BUG-0488).
        self.validate_development_profile()?;

        // Before anything that touches the filesystem: this is a mistake in the configuration's
        // shape, and the message should name it rather than whichever file check fires first.
        if let Some(tls) = self.public_tls.as_ref()
            && !tls.allow().is_empty()
            && tls.client_ca().is_none()
        {
            bail!(
                "the public surface names peers it answers but demands no client certificate: an \
                 allow list with no identity to check is a list nothing can satisfy — set \
                 `public.tls.client_ca`, or remove `public.tls.allow`"
            );
        }

        // The same kind of mistake: two statements about the public surface that contradict each
        // other (WP-2.11).
        if self.public_tls_terminated_upstream && self.public_tls.is_some() {
            bail!(
                "`public.tls.terminated_upstream` says an ingress or a sidecar terminates TLS in \
                 front of the public surface, and `public.tls.cert` makes it serve TLS itself: \
                 state one of them"
            );
        }

        let declared_addresses = self.declared_addresses()?;

        // A process serving only the Server Host operations surface, or only the Host listener
        // (WP-2.5), is a legal deployment — it answers its operational contract and authorizes
        // nothing a plane would. What is refused is a process with no listener at all: nothing
        // could ever reach it, so starting it can only be a mistake.
        // An embedded process is the one exception, and says so itself: its application reaches
        // it, and it binds none of the addresses a configuration may still name.
        if listening
            && !self.embedded
            && self.public_http_addr().is_none()
            && self.public_grpc_addr().is_none()
            && self.declared_extra_addresses()?.is_empty()
            && self.telemetry_addr().is_none()
            && self.admin_addr().is_none()
        {
            bail!(
                "the configuration defines no listen address at all: set `public.http.addr` or \
                 `public.grpc.addr`, configure a plane public address, pass --public-http-addr, \
                 keep the Server Host surface (`host.addr`, default {DEFAULT_TELEMETRY_ADDR}), or \
                 bind the Host listener (`admin.addr`)"
            );
        }

        for (label, addr) in declared_addresses {
            if addr.trim().is_empty() {
                bail!("the {label} listen address is empty");
            }
        }

        if let Some(issuer) = self.issuer() {
            self.require_public_https(issuer, "issuer")?;
        }

        if !self.public_path_prefix.is_empty() && !self.public_path_prefix.starts_with('/') {
            bail!(
                "the public path prefix {} does not start with a slash",
                self.public_path_prefix
            );
        }

        for (surface, tls) in [
            ("public", self.public_tls.as_ref()),
            ("admin", self.admin_tls.as_ref()),
            ("telemetry", self.telemetry_tls.as_ref()),
        ] {
            if let Some(tls) = tls {
                tls.validate_in(self.working_dir())
                    .with_context(|| format!("validating the {surface} TLS material"))?;
            }
        }

        self.validate_development()?;
        self.validate_shutdown()?;
        self.validate_pools()?;
        self.validate_admin_public_url()?;
        self.validate_host_identity()?;
        self.validate_admin_access()?;
        self.validate_listener_classes()?;
        self.validate_key_lifecycle()?;
        self.validate_custody()?;
        self.validate_storage_connection()?;
        self.validate_realms()?;
        // Last of the rules: a configuration a specific rule refuses says that rule's reason first,
        // and the profile then judges what the remaining values amount to (WP-2.8).
        self.validate_assurance()?;

        // Turning pseudonymisation on and leaving the key out is a misconfiguration, not a reason to
        // record less carefully than the deployment asked for. It stops the start.
        if self.audit_pseudonym_enabled {
            if self.secrets_provider == SecretProvider::None {
                bail!(
                    "audit pseudonymisation is enabled but no secret provider is configured: the key \
                     is named by `audit.pseudonym.key_ref` and has to be resolved from somewhere"
                );
            }

            if self.audit_pseudonym_key_ref.is_none() {
                bail!(
                    "audit pseudonymisation is enabled but names no secret: set \
                     `audit.pseudonym.key_ref` to the name of the key in the secret store"
                );
            }

            if !is_key_version(&self.audit_pseudonym_key_version) {
                bail!(
                    "the audit pseudonymisation key version is `{}`: a key version is `v` and an \
                     integer of at least 1, as `v1`",
                    self.audit_pseudonym_key_version
                );
            }
        }

        if !is_key_version(&self.secrets_zone_key_version) {
            bail!(
                "`secrets.zone_key_version` is `{}`: a key version is `v` and an integer of at \
                 least 1, as `v1`",
                self.secrets_zone_key_version
            );
        }

        Ok(())
    }

    /// Refuses the conveniences of development to a deployment that has not said it is one.
    ///
    /// A server that mints its own certificate authority is trusted by nobody but itself. That is
    /// exactly right on a laptop and never right anywhere else, and the difference must not be one
    /// variable away from being wrong — so it takes two, and the second one is the one an operator
    /// reads in the log and in the banner.
    /// Bootstrap against the assurance profile (WP-2.8): every relaxation the values in force amount
    /// to must be one the profile permits, and an experimental runtime is never opted into where
    /// `runtime.experimental_forbidden` is in force. Refused, never warned.
    fn validate_assurance(&self) -> Result<()> {
        use crate::assurance::Control;

        let assurance = self.assurance();
        if let Some(control) = self.assurance_added.iter().find(|control| {
            !assurance.profile().at_least(control.floor()) && !control.enforceable_when_added()
        }) {
            bail!(
                "`assurance.added_controls` names `{control}`, which this build enforces only from \
                 the `{}` profile, at {}: it cannot be added below it without being listed as in \
                 force while nothing enforces it",
                control.floor(),
                control.enforced_at()
            );
        }
        assurance
            .check(&self.relaxations_in_force())
            .map_err(|refusal| anyhow!(refusal))?;
        // Behind a terminator every connection comes from the proxy: without the list that says
        // which peers name their client, every client shares one source, and a per-source bound
        // either locks everybody out or nobody (Iteration 06, D13).
        if assurance
            .profile()
            .at_least(crate::assurance::AssuranceProfile::Production)
            && self.terminated_upstream_declared()
            && self.public_trusted_proxies.is_empty()
        {
            bail!(
                "an ingress or a sidecar terminates TLS in front of a public listener \
                 (`tls.terminated_upstream`), and the `{}` profile needs the proxies it reads the \
                 client from: set `public.trusted_proxies` ({SETTING_PUBLIC_TRUSTED_PROXIES}), \
                 `127.0.0.1/32,::1/128` for a sidecar",
                assurance.profile()
            );
        }
        if assurance.requires(Control::RuntimeExperimentalForbidden)
            && let Some(name) = self.experimental_enabled_names().next()
        {
            bail!(
                "the experimental runtime `{name}` is opted into, and the `{}` assurance profile \
                 never serves experimental runtimes (`{}` is in force)",
                assurance.profile(),
                Control::RuntimeExperimentalForbidden
            );
        }
        Ok(())
    }

    /// The drain runs inside the shutdown budget and must leave part of it: sealing the trail,
    /// releasing the store and the volume lock come after it, and a drain allowed the whole budget
    /// would leave the orchestrator to kill the process before any of that.
    fn validate_shutdown(&self) -> Result<()> {
        if self.shutdown_drain_timeout + MIN_SHUTDOWN_RELEASE > self.shutdown_timeout {
            bail!(
                "`shutdown.drain_timeout` ({:?}) leaves less than {:?} of `shutdown.timeout` ({:?}): \
                 the drain runs inside the shutdown budget and has to leave time to seal and release",
                self.shutdown_drain_timeout,
                MIN_SHUTDOWN_RELEASE,
                self.shutdown_timeout
            );
        }
        if self.shutdown_deregister_delay >= self.shutdown_drain_timeout {
            bail!(
                "`shutdown.deregister_delay` ({:?}) is not shorter than `shutdown.drain_timeout` \
                 ({:?}): the listeners serve through it inside the drain, which needs time after it",
                self.shutdown_deregister_delay,
                self.shutdown_drain_timeout
            );
        }
        Ok(())
    }

    /// The blocking pools draw on one runtime's threads: together they may not ask for more than it
    /// lends (TS-3). The evaluation pool's slots, and `max_blocking` twice — once for loads and
    /// replay, once for decision records. Necessary, not sufficient: the runtime's other blocking
    /// work (file reads, the mirror loop, audit sinks) takes threads too, so a configuration near
    /// the ceiling can still wait on them.
    fn validate_pools(&self) -> Result<()> {
        let asked = self.evaluation_concurrency() + 2 * self.max_blocking;
        if asked > RUNTIME_BLOCKING_THREADS {
            bail!(
                "{SETTING_EVALUATION_CONCURRENCY} ({}) and twice {SETTING_MAX_BLOCKING} ({}, for \
                 loads and for decision records) together ask for {asked} blocking threads, more \
                 than the runtime's {RUNTIME_BLOCKING_THREADS}: one pool would wait invisibly \
                 behind another",
                self.evaluation_concurrency(),
                self.max_blocking
            );
        }
        Ok(())
    }

    /// Refuses development mode under a profile from `production` up (BUG-0488).
    ///
    /// Development mode turns refusals into acceptances: plain S3 and PostgreSQL on loopback, an
    /// unencrypted bucket, keys retained less than the audit, a key published inside the cache
    /// horizon. A `production` or `regulated` profile promises those refusals, and discovery would
    /// publish it with none of them drawn and no relaxation named. Somebody's laptop says so with
    /// `assurance.profile: development`.
    fn validate_development_profile(&self) -> Result<()> {
        if self.development_mode
            && self
                .assurance_profile
                .at_least(crate::assurance::AssuranceProfile::Production)
        {
            bail!(
                "`development_mode` ({SETTING_DEVELOPMENT_MODE}) is on under the `{}` assurance \
                 profile ({SETTING_ASSURANCE_PROFILE}), whose refusals it would lift: set \
                 `assurance.profile: development` if this is somebody's laptop, or turn \
                 development mode off",
                self.assurance_profile
            );
        }

        Ok(())
    }

    fn validate_development(&self) -> Result<()> {
        if self.autogenerate && !self.development_mode {
            bail!(
                "generating missing material is only offered in development: set \
                 `development_mode: true` if this is one, or supply the material this deployment is \
                 missing"
            );
        }

        Ok(())
    }

    /// The listener classes this configuration decides alone (WP-2.11, owner decisions of
    /// 2026-10-10): from `production` up, the telemetry listener in the clear on a public IP
    /// literal. The Plane public listeners are checked where their endpoints resolve, by the
    /// server's startup check.
    fn validate_listener_classes(&self) -> Result<()> {
        let production = self
            .assurance_profile
            .at_least(crate::assurance::AssuranceProfile::Production);
        if production
            && self.telemetry_tls.is_none()
            && let Some(address) = self.telemetry_addr()
            && crate::listener::ip_literal(address).is_some_and(crate::listener::is_public_ip)
        {
            bail!(
                "the telemetry listener is bound to {address}, a public address, in the clear: \
                 bind it to loopback, a private address or every interface behind the \
                 deployment's network policy, or set `host.tls.cert`; from the `production` \
                 profile up nothing outside that trust reaches it unencrypted"
            );
        }
        Ok(())
    }

    /// The listeners this configuration states alone, the Host listener and telemetry, as
    /// discovery and `GET /host/v1/status` publish them (WP-2.11); the server adds each Plane's.
    pub fn core_listeners(&self) -> Vec<crate::listener::ListenerReport> {
        use crate::listener::{HOST_LISTENER, ListenerClass, ListenerReport, TELEMETRY_LISTENER};

        let mut listeners = Vec::new();
        if self.admin_addr().is_some() {
            listeners.push(ListenerReport::of(
                HOST_LISTENER,
                ListenerClass::Host,
                self.admin_tls.as_ref(),
                false,
                !self.admin_allow.is_empty(),
            ));
        }
        if self.telemetry_addr().is_some() {
            listeners.push(ListenerReport::of(
                TELEMETRY_LISTENER,
                ListenerClass::Telemetry,
                self.telemetry_tls.as_ref(),
                false,
                false,
            ));
        }
        listeners
    }

    /// Refuses an administrative surface that anybody can reach and nobody has been named for.
    ///
    /// Mutual TLS answers *was this signed by an authority we trust*. It does not answer *may this
    /// client administer this deployment*, and a surface that stops at the first question hands
    /// administration to every client that authority ever signed — which, for the authority that
    /// also issues ordinary service certificates, is usually all of them.
    ///
    /// The surface is the Host listener (WP-2.5, owner decision of 2026-10-06): TLS is required,
    /// and a client CA with it, unless the deployment is in development *and* the bind is a
    /// loopback address — both, because either alone is a laptop convention that a cluster copies.
    fn validate_admin_access(&self) -> Result<()> {
        let Some(address) = self.admin_addr() else {
            return Ok(());
        };

        let Some(tls) = self.admin_tls.as_ref() else {
            bail!(
                "the Host listener is bound to {address} without TLS: set `admin.tls.cert` and \
                 `admin.tls.key`, because grants and keys are administered over it and nothing \
                 administrative travels in the clear"
            );
        };

        if !tls.is_mutual() {
            if is_loopback(address) && self.development_mode {
                return Ok(());
            }

            bail!(
                "the Host listener is bound to {address} and demands no client certificate: set \
                 `admin.tls.client_ca`; only a loopback bind under `development_mode: true` may \
                 serve it over plain TLS"
            );
        }

        Ok(())
    }

    /// The identity settings are what they claim to be: a suite this build signs with, a witness
    /// in the form `permguard host identity provision` prints.
    fn validate_host_identity(&self) -> Result<()> {
        if let Some(suite) = self.host_identity_suite()
            && !["pg-ed25519-sha256-v1", "pg-p256-sha256-v1"].contains(&suite)
        {
            bail!(
                "`host.identity.suite` is `{suite}`: the Host identity key is \
                 `pg-ed25519-sha256-v1` or `pg-p256-sha256-v1`"
            );
        }
        if self.host_identity_witness.is_some() && self.host_identity_witness_file.is_some() {
            bail!(
                "`host.identity.witness` and `host.identity.witness_file` both name the witness: \
                 state one"
            );
        }
        if let Some(witness) = self.host_identity_witness() {
            let hex = witness.strip_prefix("sha256:").unwrap_or_default();
            if hex.len() != 64
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                bail!(
                    "`host.identity.witness` is not a witness: `sha256:` and 64 lowercase hex \
                     characters, as `permguard host identity provision` prints it"
                );
            }
        }
        let mut pinned = BTreeSet::new();
        for peer in &self.host_peers {
            if !pinned.insert(peer.host_id()) {
                bail!("`host.peers` pins the Host `{peer}` twice: one pin per Host");
            }
        }
        let mut named = BTreeSet::new();
        for coordinator in &self.host_coordinator_endpoints {
            if !named.insert(coordinator.host_id()) {
                bail!(
                    "`host.coordinator_endpoints` names the coordinator of `{coordinator}` twice: \
                     one line per coordinator"
                );
            }
        }
        if self.admin_peer_sessions == Some(PeerSessions::EndToEnd)
            && !self.admin_tls.as_ref().is_some_and(TlsSettings::is_mutual)
        {
            bail!(
                "`admin.peer_sessions` is `end_to_end` and the Host listener demands no client \
                 certificate: peer sessions need `admin.tls.client_ca`"
            );
        }
        Ok(())
    }

    /// Where the Host listener says it is reached, when the deployment states it: the URL the
    /// keys redirect and the registry's `jwks_uri` name while the listener serves plain TLS, and
    /// what the Host's documents will name once it has an identity (WP-2.2). Reached over TLS,
    /// so `https`. Not required: behind mutual TLS nothing names the listener to a stranger yet,
    /// and a bind on every interface is advertised by whatever fronts it.
    fn validate_admin_public_url(&self) -> Result<()> {
        if let Some(url) = self.admin_public_url()
            && !url.starts_with("https://")
        {
            bail!(
                "`admin.public_url` is `{url}`: the Host listener is reached over TLS, so it \
                 is an https URL"
            );
        }

        Ok(())
    }

    /// Refuses a client-facing URL that is not https, outside development.
    ///
    /// An issuer — the server's, and each realm's — is a public identity: it is what a relying party
    /// is told to trust and fetches keys from, and RFC 8414 requires it to use `https`. A plaintext
    /// one is refused rather than warned about, because a downgraded issuer is invisible right up to
    /// the moment a token travels over it in the clear. `development_mode` is the single switch that
    /// relaxes it — the same one every other relaxation is justified against — and loopback is *not*
    /// special-cased: nobody advertises a loopback issuer to real clients, and a local run says
    /// `development_mode: true` anyway.
    ///
    /// The listener is a separate question. A deployment behind an ingress or a service mesh that
    /// terminates TLS serves this issuer over plain http on the wire and is right to — which is why
    /// this checks the URL clients are *told*, never the address the process binds.
    fn require_public_https(&self, url: &str, field: &str) -> Result<()> {
        if self.development_mode || url.starts_with("https://") {
            return Ok(());
        }

        bail!(
            "the {field} {url} is not https: it is a public identity clients are told to trust and \
             fetch their verification keys from, so it must use https (RFC 8414). Put it behind \
             something that terminates TLS and state the https URL here, or say \
             `development_mode: true` for a local run"
        );
    }

    /// Refuses a key lifecycle whose windows do not overlap.
    ///
    /// Both mistakes here are silent for weeks and then break everything at once, which is why they
    /// are checked at startup rather than discovered at the first rotation.
    fn validate_key_lifecycle(&self) -> Result<()> {
        // Retention deletes whole sealed days: a bound under one day would delete every sealed
        // day before today (WP-3.7).
        if let Some(retention) = self.audit_retention_security
            && retention < Duration::from_secs(86_400)
        {
            bail!(
                "`audit.retention_security` ({retention:?}) is under one day: retention deletes \
                 whole sealed days, so it would delete every `security` day before today"
            );
        }

        if !self.keys_enabled {
            return Ok(());
        }

        // Signing-key policy is security, so it must be stated, not defaulted: with the operations
        // ring enabled, its lifecycle has to have been declared by some layer.
        for (setting, field) in [
            (SETTING_KEYS_PUBLISH_AHEAD, "publish_ahead"),
            (SETTING_KEYS_ROTATE_EVERY, "rotate_every"),
            (SETTING_KEYS_RETAIN, "retain"),
        ] {
            if !self.keys_lifecycle_declared.contains(setting) {
                bail!(
                    "the operations keys are enabled but `operations.keys.{field}` is not set: a \
                     signing-key lifecycle has to be stated, this build does not default one"
                );
            }
        }

        self.check_key_lifecycle(
            self.keys_publish_ahead,
            self.keys_rotate_every,
            self.keys_retain,
            "the server",
        )?;

        // The Host's rings keep a retired key in the published set for `retain`, then archive it
        // out of every key set (WP-3.1, owner decision of 2026-10-08): `retain` has to cover the
        // longest retention, or a sealed record outlives the published key that verifies it.
        if self.keys_retain < self.audit_retention && !self.development_mode {
            bail!(
                "a retired key leaves the published set after `operations.keys.retain` \
                 ({:?}), but the audit trail is kept for `audit.retention` ({:?}): a seal would \
                 outlive the key that verifies it. Keep keys at least as long as the trail",
                self.keys_retain,
                self.audit_retention
            );
        }

        Ok(())
    }

    /// Where a process on `postgresql-s3` finds its database and its bucket (iteration 03,
    /// WP-28.1): everything it needs is stated, and a connection is in the clear only in
    /// development and only to a loopback address. On `files` the settings are not read.
    fn validate_storage_connection(&self) -> Result<()> {
        if self.storage_backend != crate::volume::Backend::PostgresqlS3 {
            return Ok(());
        }
        let connection = &self.storage_connection;
        // Each by its key in the configuration file and by its variable: a setting nobody stated
        // was written in neither, and the operator may use either (BUG-0379).
        for (key, setting, stated) in [
            (
                "storage.postgresql.host",
                SETTING_STORAGE_POSTGRESQL_HOST,
                connection.postgresql_host.is_some(),
            ),
            (
                "storage.postgresql.database",
                SETTING_STORAGE_POSTGRESQL_DATABASE,
                connection.postgresql_database.is_some(),
            ),
            (
                "storage.postgresql.user",
                SETTING_STORAGE_POSTGRESQL_USER,
                connection.postgresql_user.is_some(),
            ),
            (
                "storage.s3.endpoint",
                SETTING_STORAGE_S3_ENDPOINT,
                connection.s3_endpoint.is_some(),
            ),
            (
                "storage.s3.region",
                SETTING_STORAGE_S3_REGION,
                connection.s3_region.is_some(),
            ),
            (
                "storage.s3.bucket",
                SETTING_STORAGE_S3_BUCKET,
                connection.s3_bucket.is_some(),
            ),
            (
                "storage.s3.access_key",
                SETTING_STORAGE_S3_ACCESS_KEY,
                connection.s3_access_key.is_some(),
            ),
            (
                "storage.s3.secret_ref",
                SETTING_STORAGE_S3_SECRET_REF,
                connection.s3_secret_ref.is_some(),
            ),
        ] {
            if !stated {
                bail!(
                    "the `postgresql-s3` storage backend needs `{key}` in the configuration file \
                     or {setting} in the environment, and neither is stated"
                );
            }
        }
        let endpoint = connection.s3_endpoint.as_deref().unwrap_or_default();
        let (in_the_clear, rest) = match endpoint.split_once("://") {
            Some(("https", rest)) if !rest.is_empty() => (false, rest),
            Some(("http", rest)) if !rest.is_empty() => (true, rest),
            _ => bail!("{SETTING_STORAGE_S3_ENDPOINT} is `https://host:port`, not `{endpoint}`"),
        };
        if in_the_clear {
            // The host the client connects to: the URL's authority before its path, after any
            // user information, which names no host (`http://localhost:1@10.0.0.1`, BUG-0358).
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let host = authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host);
            if !(self.development_mode && is_loopback(host)) {
                bail!(
                    "{SETTING_STORAGE_S3_ENDPOINT} is `http://`: a bucket is reached in the clear \
                     only in development and only on a loopback address"
                );
            }
        }
        match connection.s3_encryption.as_str() {
            "managed" => {}
            "none" if self.development_mode => {}
            "none" => bail!(
                "{SETTING_STORAGE_S3_ENCRYPTION} is `none`: a bucket keeps what it is given \
                 unencrypted only under development_mode"
            ),
            other
                if other
                    .strip_prefix("kms:")
                    .is_some_and(|key| !key.is_empty()) => {}
            other => bail!(
                "{SETTING_STORAGE_S3_ENCRYPTION} is `managed`, `kms:<key>` or, in development, \
                 `none`, not `{other}`"
            ),
        }
        if !connection.postgresql_tls
            && !(self.development_mode
                && connection
                    .postgresql_host
                    .as_deref()
                    .is_some_and(is_loopback))
        {
            bail!(
                "{SETTING_STORAGE_POSTGRESQL_TLS} is `disabled`: a database is reached in the clear \
                 only in development and only on a loopback address"
            );
        }
        Ok(())
    }

    /// The custody rules (WP-3.2, owner decisions of 2026-10-08): what each custody needs stated,
    /// remote KMS kept off the decision path, and `regulated` keeping the identity and operations
    /// keys in a token or a KMS.
    fn validate_custody(&self) -> Result<()> {
        let custodies = self.keys_custodies();
        // On the shared backend a key is never kept in the clear: a key of the `development`
        // custody would be a row of the database, read by every instance and every backup of it
        // (iteration 03, WP-27.5).
        if self.storage_backend == crate::volume::Backend::PostgresqlS3
            && let Some((ring, _)) = custodies
                .iter()
                .find(|(_, custody)| *custody == KeyCustody::Development)
        {
            bail!(
                "the `postgresql-s3` storage backend keeps no key in the clear, and `{ring}` is in the \
                 `development` custody: keep it `file`, sealed under a key-encryption key held \
                 outside the database, or in a PKCS#11 token or a KMS ({SETTING_KEYS_CUSTODY})"
            );
        }
        let uses = |custody: KeyCustody| custodies.iter().any(|(_, held)| *held == custody);
        // The Planes' rings sign while a request waits — a decision batch, a head statement — and
        // a call to a remote KMS would hold a request worker for as long as the KMS takes.
        if let Some((ring, _)) = custodies.iter().find(|(ring, custody)| {
            matches!(*ring, "data.attest" | "control.attest") && *custody == KeyCustody::Kms
        }) {
            bail!(
                "`{ring}` signs while a request waits, and a remote KMS is not allowed there: \
                 keep it `file` or `pkcs11` ({SETTING_KEYS_CUSTODY}), and put `host.identity` or \
                 `host.operations` on `kms` alone"
            );
        }
        // `host.operations` signs the statement that opens a stream's run, and a decision log or a
        // temporal journal opens one on the first record it appends — while a decision waits.
        // The no-network decision invariant keeps a remote KMS off that path, and the decision
        // path now refuses the call (TS-4): refused here, at start, rather than on the first
        // decision of every ledger.
        if (self.log_enabled() || self.events_enabled())
            && self.keys_custody_of("host.operations") == KeyCustody::Kms
        {
            bail!(
                "`host.operations` signs the run a decision record or a temporal event opens, while \
                 the decision waits, and a remote KMS is not allowed on the decision path: keep \
                 `host.operations` `file` or `pkcs11` ({SETTING_KEYS_OPERATIONS_CUSTODY}, or \
                 {SETTING_KEYS_CUSTODY} for every ring) where the decision log or temporal events \
                 are on"
            );
        }
        if self.assurance_profile == crate::assurance::AssuranceProfile::Regulated {
            for ring in ["host.identity", "host.operations"] {
                let custody = self.keys_custody_of(ring);
                // `development` is the plaintext relaxation, which the profile refuses by name.
                if custody == KeyCustody::File {
                    bail!(
                        "the `regulated` profile keeps `{ring}` in a PKCS#11 token or a KMS, and \
                         its custody is `{}`",
                        custody.as_str()
                    );
                }
            }
        }
        let wraps_with =
            |provider: KekProvider| uses(KeyCustody::File) && self.keys_kek_provider == provider;
        // The key-encryption key itself is resolved at Bootstrap, which refuses the start without
        // one: a configuration is checked for its shape here.
        if !is_key_version(&self.keys_kek_version) {
            bail!(
                "{SETTING_KEYS_KEK_VERSION} is `vN`: `{}` is not",
                self.keys_kek_version
            );
        }
        match (&self.keys_previous_kek_ref, &self.keys_previous_kek_version) {
            (None, None) => {}
            (Some(_), Some(version)) if is_key_version(version) => {
                if self.keys_previous_kek_ref == self.keys_kek_ref
                    && Some(version) == Some(&self.keys_kek_version)
                {
                    bail!("the previous key-encryption key is the current one");
                }
            }
            _ => bail!(
                "a key-encryption key rotation states both {SETTING_KEYS_PREVIOUS_KEK_REF} and \
                 {SETTING_KEYS_PREVIOUS_KEK_VERSION} (`vN`)"
            ),
        }
        if uses(KeyCustody::Kms) || wraps_with(KekProvider::Kms) {
            let Some(address) = &self.keys_kms_address else {
                bail!(
                    "the `kms` custody reaches a Vault, and {SETTING_KEYS_KMS_ADDRESS} names none"
                );
            };
            if !address.starts_with("https://")
                && !(self.development_mode && address.starts_with("http://"))
            {
                bail!(
                    "{SETTING_KEYS_KMS_ADDRESS} is `https://`: a token and wrapped keys never cross \
                     plain HTTP outside development"
                );
            }
            if self.keys_kms_token_ref.is_none() {
                bail!(
                    "the `kms` custody authenticates with a token, and {SETTING_KEYS_KMS_TOKEN_REF} names none"
                );
            }
            if self.keys_kms_mount.is_empty() || self.keys_kms_mount.contains(['/', '?', '#']) {
                bail!("{SETTING_KEYS_KMS_MOUNT} is one path segment");
            }
        }
        if uses(KeyCustody::Pkcs11) || wraps_with(KekProvider::Pkcs11) {
            for (setting, value) in [
                (
                    SETTING_KEYS_PKCS11_MODULE,
                    self.keys_pkcs11_module.is_some(),
                ),
                (
                    SETTING_KEYS_PKCS11_TOKEN_LABEL,
                    self.keys_pkcs11_token_label.is_some(),
                ),
                (
                    SETTING_KEYS_PKCS11_PIN_REF,
                    self.keys_pkcs11_pin_ref.is_some(),
                ),
            ] {
                if !value {
                    bail!("the PKCS#11 custody needs {setting}");
                }
            }
        }
        Ok(())
    }

    /// The overlap rules a key lifecycle has to satisfy, for whoever owns it — the server or a realm.
    ///
    /// One place, so a realm's rotation is held to exactly the same arithmetic as the server's; both
    /// mistakes here are silent for weeks and then break everything at once.
    fn check_key_lifecycle(
        &self,
        publish_ahead: Duration,
        rotate_every: Duration,
        retain: Duration,
        who: &str,
    ) -> Result<()> {
        if publish_ahead >= rotate_every {
            bail!(
                "for {who}, a key would be replaced after {rotate_every:?} but is only published \
                 {publish_ahead:?} before it signs: it would never get a turn"
            );
        }

        if retain < rotate_every {
            bail!(
                "for {who}, a retired key is kept for {retain:?} but keys are replaced every \
                 {rotate_every:?}, which leaves signatures made in between with no published key to \
                 verify against"
            );
        }

        // The half of the pair that is easy to miss: a verifier is told it may keep the key set for
        // `KEY_SET_MAX_AGE`, so a key that starts signing sooner than that is verified against a set
        // that does not contain it. Development wants short windows to watch a rotation happen, and
        // has no verifiers to break.
        // A verifier's clock may also run `time.max_clock_skew` behind (WP-3.1): the window is
        // the cache horizon plus the skew.
        let horizon = KEY_SET_MAX_AGE.saturating_add(self.time_max_clock_skew);
        if publish_ahead < horizon && !self.development_mode {
            bail!(
                "for {who}, a key would start signing {publish_ahead:?} after it is published, but \
                 the key set is served with a cache of {KEY_SET_MAX_AGE:?} and clocks may differ by \
                 {:?}: every verifier holding a cached copy would reject the signatures made in \
                 between. Publish it at least {horizon:?} ahead",
                self.time_max_clock_skew
            );
        }

        Ok(())
    }

    /// Refuses a set of realms that cannot be told apart or safely mounted.
    ///
    /// A realm's name becomes a URL path segment and a directory on disk, so it is checked against
    /// both roles at once: lowercase letters, digits and internal hyphens, nothing that could climb
    /// out of the volume (`..`, a slash) or produce a surprising URL. And two realms with the same
    /// name are refused rather than silently collapsed into one — which key would sign, which trail
    /// would record, is not a question to answer by insertion order.
    fn validate_realms(&self) -> Result<()> {
        let mut seen = BTreeSet::new();

        for realm in &self.realms {
            let name = realm.name();

            if !seen.insert(name.to_owned()) {
                bail!(
                    "two realms are named `{name}`: a realm name has to be unique, because it is what \
                     decides whose keys sign and whose trail records"
                );
            }

            let shaped = !name.is_empty()
                && name.len() <= 40
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && !name.starts_with('-')
                && !name.ends_with('-');

            if !shaped {
                bail!(
                    "the realm name `{name}` is not usable: a name becomes a URL path and a directory, \
                     so it must be 1 to 40 characters of lowercase letters, digits and internal \
                     hyphens — nothing else"
                );
            }

            // A realm's issuer is a public identity too — an explicit one it set for its own host,
            // or one derived from the deployment's public URL — so it is held to the same https rule.
            if let Some(issuer) = realm.issuer() {
                self.require_public_https(issuer, &format!("issuer of the realm `{name}`"))?;
            }

            // Both of a realm's rings are held to the same overlap rules as the server's — an override
            // does not buy an exemption from arithmetic that would strand its own signatures.
            if realm.operations_keys_enabled {
                self.check_key_lifecycle(
                    realm.operations_keys_publish_ahead,
                    realm.operations_keys_rotate_every,
                    realm.operations_keys_retain,
                    &format!("the operations ring of the realm `{name}`"),
                )?;
            }
            if realm.token_keys_enabled {
                self.check_key_lifecycle(
                    realm.token_keys_publish_ahead,
                    realm.token_keys_rotate_every,
                    realm.token_keys_retain,
                    &format!("the token ring of the realm `{name}`"),
                )?;
            }

            // Pseudonymisation a realm turned on has to have somewhere to resolve its key from and a
            // name to resolve — the same requirement the server has, checked per realm because a
            // realm can enable it when the server did not.
            if realm.audit_pseudonym_enabled {
                if realm.secrets_provider == SecretProvider::None {
                    bail!(
                        "the realm `{name}` enables audit pseudonymisation but resolves secrets from \
                         nowhere: give it a `secrets.provider`, or turn its pseudonymisation off"
                    );
                }

                if realm.audit_pseudonym_key_ref.is_none() {
                    bail!(
                        "the realm `{name}` enables audit pseudonymisation but names no secret: set \
                         `audit.pseudonym.key_ref`"
                    );
                }
            }

            self.validate_exchange_profiles(realm.exchange_profiles(), name)?;
            self.validate_trusted_attesters(realm.trusted_attesters(), name)?;
        }

        Ok(())
    }

    /// Refuses attestation issuer metadata that cannot be published or used safely later.
    fn validate_trusted_attesters(
        &self,
        attesters: &[TrustedAttesterConfig],
        realm: &str,
    ) -> Result<()> {
        let mut seen = BTreeSet::new();

        for attester in attesters {
            let id = attester.id.trim();
            if id.is_empty() {
                bail!("the realm `{realm}` declares an attester with an empty id");
            }
            if !seen.insert(id.to_owned()) {
                bail!("the realm `{realm}` declares the attester `{id}` twice");
            }
            if attester.issuer.trim().is_empty() {
                bail!("the attester `{id}` in realm `{realm}` has an empty issuer");
            }
            if attester.jwks_uri.trim().is_empty() {
                bail!("the attester `{id}` in realm `{realm}` has an empty jwks_uri");
            }
            self.require_public_https(
                &attester.issuer,
                &format!("issuer of attester `{id}` in realm `{realm}`"),
            )?;
            self.require_public_https(
                &attester.jwks_uri,
                &format!("jwks_uri of attester `{id}` in realm `{realm}`"),
            )?;
            if attester.proof_types.is_empty() {
                bail!("the attester `{id}` in realm `{realm}` declares no proof types");
            }
            if !attester.proof_types.iter().any(|value| value == "sd-jwt") {
                bail!(
                    "the attester `{id}` in realm `{realm}` does not support Profile 0.2 proof type `sd-jwt`"
                );
            }
            if attester.formats.is_empty() {
                bail!("the attester `{id}` in realm `{realm}` declares no formats");
            }
            if !attester.formats.iter().any(|value| value == "sd-jwt") {
                bail!(
                    "the attester `{id}` in realm `{realm}` does not publish Profile 0.2 format `sd-jwt`"
                );
            }
        }

        Ok(())
    }

    /// Refuses Exchange Profiles whose stated validation or mapping cannot be applied safely.
    fn validate_exchange_profiles(
        &self,
        profiles: &[ExchangeProfileConfig],
        realm: &str,
    ) -> Result<()> {
        let mut seen = BTreeSet::new();

        for profile in profiles {
            let id = profile.id.trim();
            if id.is_empty() {
                bail!("the realm `{realm}` declares an exchange profile with an empty id");
            }
            if !seen.insert(id.to_owned()) {
                bail!("the realm `{realm}` declares the exchange profile `{id}` twice");
            }

            if profile.source.token_type != EXCHANGE_SOURCE_OAUTH_ACCESS_TOKEN {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` has unsupported source token \
                     type `{}`; this build supports `{EXCHANGE_SOURCE_OAUTH_ACCESS_TOKEN}` for \
                     initialization",
                    profile.source.token_type
                );
            }
            if profile.source.format != EXCHANGE_SOURCE_FORMAT_JWT {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` has unsupported source format \
                     `{}`; this build supports `{EXCHANGE_SOURCE_FORMAT_JWT}`",
                    profile.source.format
                );
            }
            if profile.source.issuer.trim().is_empty() {
                bail!("the exchange profile `{id}` in realm `{realm}` has an empty source issuer");
            }
            if profile.source.audience.trim().is_empty() {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` has an empty source audience"
                );
            }
            if profile.source.validation.allowed_algorithms.is_empty() {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` declares no allowed source JWT \
                     algorithms"
                );
            }
            if !profile.source.validation.require_expiration {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` must require expiration on \
                     incoming access tokens"
                );
            }
            if profile
                .source
                .validation
                .require_token_type
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
            {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` must require an explicit source \
                     JWT `typ`"
                );
            }

            for (claim, mapping) in &profile.claims.identity_context {
                let has_from = mapping
                    .from
                    .as_ref()
                    .is_some_and(|value| !value.trim().is_empty());
                let has_value = mapping
                    .value
                    .as_ref()
                    .is_some_and(|value| !value.trim().is_empty());
                if has_from == has_value {
                    bail!(
                        "the identity-context mapping `{claim}` in exchange profile `{id}` of realm \
                         `{realm}` must declare exactly one of `from` or `value`"
                    );
                }
            }

            if profile
                .claims
                .scopes
                .from
                .as_deref()
                .is_none_or(|value| value.is_empty())
            {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` must map `claims.scopes.from`"
                );
            }
            if profile.claims.scopes.value_type.as_deref() != Some("set") {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` must map `claims.scopes.type: set`"
                );
            }
            if profile.privileges.source != "scopes" {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` has unsupported privileges source \
                     `{}`; use `scopes`",
                    profile.privileges.source
                );
            }
            if profile.privileges.rules.is_empty() {
                bail!("the exchange profile `{id}` in realm `{realm}` declares no privilege rules");
            }

            let mut priorities = BTreeSet::new();
            let mut names = BTreeSet::new();
            for rule in &profile.privileges.rules {
                if rule.name.trim().is_empty() {
                    bail!(
                        "an exchange profile rule in `{id}` of realm `{realm}` has an empty name"
                    );
                }
                if !names.insert(rule.name.as_str()) {
                    bail!(
                        "the exchange profile `{id}` in realm `{realm}` declares rule `{}` twice",
                        rule.name
                    );
                }
                if !priorities.insert(rule.priority) {
                    bail!(
                        "the exchange profile `{id}` in realm `{realm}` reuses priority {}; rules \
                         with equal priority have unspecified order",
                        rule.priority
                    );
                }
                if rule.pattern.trim().is_empty() {
                    bail!(
                        "the exchange profile `{id}` in realm `{realm}` has an empty pattern for \
                         rule `{}`",
                        rule.name
                    );
                }
                for (field, template) in [
                    ("scope", &rule.emit.scope),
                    ("operation", &rule.emit.operation),
                    ("resource_type", &rule.emit.resource_type),
                    ("resource_id", &rule.emit.resource_id),
                ] {
                    if template.trim().is_empty() {
                        bail!(
                            "the exchange profile `{id}` in realm `{realm}` emits an empty `{field}` \
                             from rule `{}`",
                            rule.name
                        );
                    }
                }
            }

            if profile.on_unmatched_scope != EXCHANGE_ON_UNMATCHED_SCOPE_REJECT {
                bail!(
                    "the exchange profile `{id}` in realm `{realm}` has unsupported \
                     on_unmatched_scope `{}`; use `{EXCHANGE_ON_UNMATCHED_SCOPE_REJECT}`",
                    profile.on_unmatched_scope
                );
            }
        }

        Ok(())
    }

    /// Returns the effective product version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the commit the running binary was built from, or `unknown`.
    pub fn commit(&self) -> &str {
        &self.commit
    }

    /// Returns the effective copyright year.
    pub fn copyright_year(&self) -> &str {
        &self.copyright_year
    }

    /// Returns the effective copyright holder.
    pub fn copyright_holder(&self) -> &str {
        &self.copyright_holder
    }

    /// Returns the directory this deployment keeps everything in.
    pub fn working_dir(&self) -> &Path {
        self.working_dir
            .as_deref()
            .map_or_else(|| Path::new(DEFAULT_WORKING_DIR), Path::new)
    }

    /// Resolves `path` against the working directory, leaving absolute paths alone.
    pub fn resolve(&self, path: impl AsRef<Path>) -> PathBuf {
        let path = path.as_ref();

        if path.is_absolute() {
            return path.to_path_buf();
        }

        self.working_dir().join(path)
    }

    /// Reports whether the server may create material it was not given.
    ///
    /// False unless a deployment says otherwise, and deliberately so. A server that can mint its own
    /// certificate authority is a server whose trust nobody vouched for, and the difference between
    /// development and production must not be one variable away from being wrong. Development turns
    /// it on explicitly; nothing turns it on by accident.
    pub fn autogenerate(&self) -> bool {
        self.autogenerate
    }

    /// Reports whether this deployment has said it is somebody's laptop.
    ///
    /// Nothing reads this to decide whether something is *possible*. It decides whether a
    /// configuration that would be indefensible in production is refused or merely complained about
    /// — and every place that consults it says so in its own message, so an operator reading a log
    /// can tell which of the two they are running.
    pub fn development_mode(&self) -> bool {
        self.development_mode
    }

    /// Returns the peers the administrative surface answers, in the order they were listed.
    ///
    /// Empty is a real answer and not a missing one: it means nobody is on the list, which
    /// [`Config::validate`] refuses outside development because mutual TLS on its own authorises
    /// every client the authority ever signed.
    pub fn admin_allow(&self) -> &[AllowedPeer] {
        &self.admin_allow
    }

    /// Returns whether the public surface says which build it is.
    pub fn disclose_build(&self) -> bool {
        self.disclose_build
    }

    /// Returns how much an error on the wire says about the inside.
    ///
    /// Explicit configuration wins; without one, a development workstation gets the detail and
    /// everything else gets the safe minimum.
    pub fn error_detail(&self) -> Disclosure {
        self.error_detail.unwrap_or(if self.development_mode {
            Disclosure::Full
        } else {
            Disclosure::Minimal
        })
    }

    /// Reports whether transport material is re-read while the server runs.
    pub fn tls_reload(&self) -> bool {
        self.tls_reload
    }

    /// Returns how often transport material is re-read.
    pub fn tls_reload_interval(&self) -> Duration {
        self.tls_reload_interval
    }

    /// Returns what every surface refuses to spend on any one client.
    pub fn limits(&self) -> Limits {
        self.limits.clone()
    }

    /// Returns the public URL this deployment is reached at, when one is configured.
    ///
    /// This is what clients are told, not what the process binds. A deployment behind a reverse proxy
    /// is reached at a name and possibly a path that the process itself never sees, and no header a
    /// proxy sets is trustworthy enough to derive it from — so it is stated, not inferred.
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Returns the path the public surface is mounted under, empty when it is mounted at the root.
    ///
    /// Almost always empty. A proxy that serves this deployment under a path strips that path before
    /// forwarding, which is one line of proxy configuration and leaves the process serving the root.
    /// This exists for the proxies that do not strip, and setting it is a deliberate act.
    pub fn public_path_prefix(&self) -> &str {
        &self.public_path_prefix
    }

    /// Returns the absolute URL a client should use for `path`, when an issuer says what that is.
    ///
    /// Without an issuer the answer is the path itself: a deployment nobody told the public name of
    /// cannot invent one, and a relative reference is at least never wrong.
    pub fn public_url(&self, path: &str) -> String {
        match self.issuer() {
            Some(issuer) => format!("{}{path}", issuer.trim_end_matches('/')),
            None => path.to_owned(),
        }
    }

    /// Returns the effective public HTTP listen address, when one is configured.
    pub fn public_http_addr(&self) -> Option<&str> {
        self.public_http_enabled
            .then_some(self.public_http_addr.as_deref())
            .flatten()
    }

    /// Returns the effective public gRPC listen address, when one is configured.
    pub fn public_grpc_addr(&self) -> Option<&str> {
        self.public_grpc_enabled
            .then_some({
                self.public_grpc_addr
                    .as_deref()
                    .or(self.public_http_addr.as_deref())
            })
            .flatten()
    }

    /// Returns the effective telemetry listen address, when one is configured.
    ///
    /// The explicit `off` reads back as no address at all: the opt-out is a statement about the
    /// surface, and nothing downstream should have to know the spelling of it.
    pub fn telemetry_addr(&self) -> Option<&str> {
        self.telemetry_addr
            .as_deref()
            .filter(|addr| !addr.eq_ignore_ascii_case(TELEMETRY_ADDR_OFF))
    }

    /// Returns the URL the Server Host operations surface advertises, when one is configured.
    ///
    /// A trailing slash is trimmed: every caller appends a path, and `…//metrics` is not the
    /// address anybody meant.
    pub fn telemetry_public_url(&self) -> Option<&str> {
        self.telemetry_public_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(|url| url.trim_end_matches('/'))
    }

    /// Returns the effective admin listen address, when one is configured.
    pub fn admin_addr(&self) -> Option<&str> {
        self.admin_addr.as_deref()
    }

    /// The suite a newly provisioned Host identity key takes, when stated.
    pub fn host_identity_suite(&self) -> Option<&str> {
        self.host_identity_suite.as_deref()
    }

    /// The configuration with `relaxation` in force because of what no flat setting carries: the
    /// Host's own state, the identity key held in plaintext until the custody providers (WP-2.2,
    /// WP-3.2), or a structured section, the public grants of `host.authz.public` (BUG-0318). It
    /// is published and checked like the others.
    pub fn with_host_relaxation(mut self, relaxation: crate::assurance::Relaxation) -> Self {
        if !self.host_relaxations.contains(&relaxation) {
            self.host_relaxations.push(relaxation);
        }
        self
    }

    /// The external witness of the Host identity, when stated (WP-2.2).
    pub fn host_identity_witness(&self) -> Option<&str> {
        self.host_identity_witness.as_deref()
    }

    /// The file holding the external witness, read at start, when stated in place of it.
    pub fn host_identity_witness_file(&self) -> Option<&Path> {
        self.host_identity_witness_file.as_deref()
    }

    /// The peer Hosts this one opens sessions with, pinned by their first fingerprint (WP-2.3).
    pub fn host_peers(&self) -> &[PinnedPeer] {
        &self.host_peers
    }

    /// Where this Host reaches each of its coordinators besides the address its memberships
    /// name (WP-28.7).
    pub fn host_coordinator_endpoints(&self) -> &[CoordinatorEndpoints] {
        &self.host_coordinator_endpoints
    }

    /// Whether the Host listener serves peer sessions, as stated or by default: `end_to_end` on
    /// a mutual-TLS listener, `disabled` otherwise (WP-2.3).
    pub fn admin_peer_sessions(&self) -> PeerSessions {
        self.admin_peer_sessions.unwrap_or_else(|| {
            if self.admin_tls.as_ref().is_some_and(TlsSettings::is_mutual) {
                PeerSessions::EndToEnd
            } else {
                PeerSessions::Disabled
            }
        })
    }

    /// What discovery says about peer sessions: served only on a Host listener with mutual TLS
    /// whose deployment states its connections end to end, and then on TLS 1.3 only (WP-2.3).
    pub fn peer_sessions(&self) -> PeerSessionsReport {
        let refused = |reason| PeerSessionsReport {
            served: false,
            reason: Some(reason),
        };
        let Some(tls) = self.admin_addr().and(self.admin_tls.as_ref()) else {
            return refused(PeerSessionsReport::NO_LISTENER);
        };
        if self.admin_peer_sessions() == PeerSessions::Disabled {
            return refused(PeerSessionsReport::DISABLED);
        }
        if !tls.is_mutual() {
            return refused(PeerSessionsReport::NO_CLIENT_CERTIFICATE);
        }
        PeerSessionsReport {
            served: true,
            reason: (tls.min_version() < crate::tls::TlsVersion::V1_3)
                .then_some(PeerSessionsReport::TLS_1_2_REFUSED),
        }
    }

    /// The join a Data Plane Host makes by itself at start, when configured (TD-5).
    pub fn host_join(&self) -> Option<&HostJoin> {
        self.host_join.as_ref()
    }

    /// Where the Host listener is reached from outside, trimmed of a trailing slash, when stated.
    pub fn admin_public_url(&self) -> Option<&str> {
        self.admin_public_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(|url| url.trim_end_matches('/'))
    }

    /// Whether the Host listener may serve plain TLS, without a client CA: only a loopback bind
    /// under `development_mode` (owner decision, 2026-10-06). The listener re-checks this where
    /// it binds, so a composition that skipped validation decides the same.
    pub fn admin_plain_tls_allowed(&self) -> bool {
        self.admin_addr()
            .is_some_and(|address| is_loopback(address) && self.development_mode)
    }

    /// Returns how much this build says.
    pub fn log_level(&self) -> LogLevel {
        self.log_level
    }

    /// Returns the shape this build writes its records in.
    pub fn log_format(&self) -> LogFormat {
        self.log_format
    }

    /// Whether TLS is terminated in front of the public surface (WP-2.11).
    pub fn public_tls_terminated_upstream(&self) -> bool {
        self.public_tls_terminated_upstream
    }

    /// The proxies a public listener reads a forwarded client from (Iteration 06, D12).
    pub fn public_trusted_proxies(&self) -> &crate::proxies::TrustedProxies {
        &self.public_trusted_proxies
    }

    /// Whether an upstream TLS termination is declared, the process's or a Plane endpoint's
    /// (WP-2.11): stated, so in force whether or not its listener is bound.
    fn terminated_upstream_declared(&self) -> bool {
        self.public_tls_terminated_upstream
            || self.declared_values.iter().any(|(key, value)| {
                // A value that does not read as false counts: erring toward publishing and refusing.
                key.ends_with("_TLS_TERMINATED_UPSTREAM") && !matches!(parse_bool(value), Ok(false))
            })
    }

    /// Returns the TLS material of the public surface, with its paths already resolved.
    pub fn public_tls(&self) -> Option<TlsSettings> {
        self.resolved_tls(self.public_tls.as_ref())
    }

    /// Returns the TLS material of the administrative surface, with its paths already resolved.
    pub fn admin_tls(&self) -> Option<TlsSettings> {
        self.resolved_tls(self.admin_tls.as_ref())
    }

    /// Returns the TLS material of the telemetry surface, with its paths already resolved.
    pub fn telemetry_tls(&self) -> Option<TlsSettings> {
        self.resolved_tls(self.telemetry_tls.as_ref())
    }

    /// Resolves whatever paths a surface's material names against the volume, and attaches the
    /// reload policy the deployment asked for.
    ///
    /// Both happen here so that no surface has to remember either. A listener that resolved its own
    /// paths would find them relative to whatever directory the process started in, and one that had
    /// to opt into reloading would be one renewal away from serving an expired certificate.
    fn resolved_tls(&self, settings: Option<&TlsSettings>) -> Option<TlsSettings> {
        settings.map(|settings| {
            let resolved = settings.resolved_in(self.working_dir());

            if self.tls_reload {
                resolved.with_reload(self.tls_reload_interval)
            } else {
                resolved.without_reload()
            }
        })
    }

    /// Returns how long shutdown is given before the process exits anyway: the one total budget,
    /// to be aligned with the orchestrator's grace period.
    pub fn shutdown_timeout(&self) -> Duration {
        self.shutdown_timeout
    }

    /// The assurance profile in force with the controls the deployment added (WP-2.8).
    pub fn assurance(&self) -> crate::assurance::Assurance {
        crate::assurance::Assurance::new(self.assurance_profile, self.assurance_added.clone())
    }

    /// The relaxations the values in force amount to, derived rather than declared (owner
    /// decision, 2026-10-06): a TLS minimum of 1.2 on any listener is `tls.1_2_compat`; a declared
    /// upstream TLS termination is `tls.terminated_upstream` (WP-2.11); an enabled
    /// key ring is `custody.plaintext`, every key manager of this build keeping plaintext files
    /// until the custody providers of WP-3.2. `TODO(WP-3.2)`: a custody provider names its own.
    /// The evidence modes, the Rego input schema and the gRPC decoders publish theirs with the
    /// packages that serve them.
    pub fn relaxations_in_force(&self) -> Vec<crate::assurance::Relaxation> {
        use crate::assurance::Relaxation;
        use crate::tls::TlsVersion;

        let mut in_force = Vec::new();
        let core_tls = [&self.public_tls, &self.admin_tls, &self.telemetry_tls]
            .into_iter()
            .flatten()
            .any(|tls| tls.min_version() == TlsVersion::V1_2);
        // A declared minimum counts even when its listener's TLS is off: the value is stated, and
        // reading it as in force errs toward publishing (and refusing) rather than hiding it.
        let declared_tls = self.declared_values.iter().any(|(key, value)| {
            key.ends_with("_TLS_MIN_VERSION")
                && value.parse::<TlsVersion>().ok() == Some(TlsVersion::V1_2)
        });
        if core_tls || declared_tls {
            in_force.push(Relaxation::Tls12Compat);
        }
        if self.terminated_upstream_declared() {
            in_force.push(Relaxation::TlsTerminatedUpstream);
        }
        // Every ring this build can configure: the operations ring, the two Plane signing rings,
        // and each realm's token and operations rings (a realm's token ring is on by default).
        let realm_rings = self
            .realms
            .iter()
            .any(|realm| realm.token_keys_enabled || realm.operations_keys_enabled);
        // A Host ring under the `development` custody, or a realm's ring, which keeps its keys
        // in plaintext files (WP-3.2).
        let plaintext_ring = self
            .keys_custodies()
            .iter()
            .any(|(_, custody)| *custody == KeyCustody::Development);
        if plaintext_ring || realm_rings {
            in_force.push(Relaxation::CustodyPlaintext);
        }
        // The Data Plane's evaluation interfaces over gRPC (WP-7.5b, IFACE-06): served with the
        // lossless scalar subset, by a protobuf decoder that cannot see an unknown field, so
        // their parity with REST is partial. Where the strict decoder is required they are not
        // served at all, and nothing is relaxed.
        if self.grpc_evaluation_served() {
            in_force.push(Relaxation::GrpcTransportParityPartial);
        }
        // A decision log that keeps every member a caller sends in clear, or a decision store that
        // accepts every one: `["*"]`, stated, so in force whether or not the plane is hosted.
        if self.log_include.includes_every()
            || self
                .decision_accept
                .as_ref()
                .is_some_and(crate::decisions::IncludeSection::includes_every)
        {
            in_force.push(Relaxation::DecisionsIncludeAll);
        }
        // What the Host's own state imposes rather than any setting: the identity key's custody.
        in_force.extend(self.host_relaxations.iter().copied());
        in_force
    }

    /// Whether the Data Plane serves its evaluation interfaces over gRPC (WP-7.5b): the process
    /// hosts the data plane, its gRPC listener has an address and is not switched off, and
    /// [`Self::grpc_evaluation_permitted`]. An enabled value that is not a boolean counts as on,
    /// erring toward publishing; the listener refuses it at Bootstrap anyway.
    pub fn grpc_evaluation_served(&self) -> bool {
        let hosted = self.setting(SETTING_RUNTIME_PLANES).is_none_or(|planes| {
            planes
                .split(',')
                .map(str::trim)
                .any(|plane| plane == "data")
        });
        let listening = self
            .setting(SETTING_DATA_GRPC_ADDR)
            .is_some_and(|address| !address.trim().is_empty())
            && !self
                .setting(SETTING_DATA_GRPC_ENABLED)
                .is_some_and(|enabled| matches!(parse_bool(enabled), Ok(false)));
        hosted && listening && self.grpc_evaluation_permitted()
    }

    /// Whether the evaluation interfaces may be served over gRPC at all: not where the assurance
    /// in force requires the strict protobuf decoder this build does not have (`regulated`, or
    /// the control added). The one predicate the Data Plane mounts its gRPC services by.
    pub fn grpc_evaluation_permitted(&self) -> bool {
        !self
            .assurance()
            .requires(crate::assurance::Control::GrpcStrictDecoder)
    }

    /// Returns how long the drain may take inside [`Config::shutdown_timeout`]: intake stopped,
    /// in-flight requests finished, every drain hook reported. Strictly shorter than the budget.
    pub fn shutdown_drain_timeout(&self) -> Duration {
        self.shutdown_drain_timeout
    }

    /// Returns how long the shipper lingers after an append before it ships (iteration 04).
    pub fn ship_linger(&self) -> Duration {
        self.ship_linger
    }

    /// Returns how long the listeners keep serving after readiness goes false, before intake
    /// stops: inside [`Config::shutdown_drain_timeout`], and zero unless a deployment sets it.
    pub fn shutdown_deregister_delay(&self) -> Duration {
        self.shutdown_deregister_delay
    }

    /// Whether this run is a recovery drain (TD-2): stop once started, and print the signed drain
    /// receipt when the drain completes.
    pub fn shutdown_recover_drain(&self) -> bool {
        self.shutdown_recover_drain
    }

    /// Returns the largest backward step of the wall clock the Host tolerates before it declares
    /// a clock anomaly. Never zero.
    pub fn time_max_clock_skew(&self) -> Duration {
        self.time_max_clock_skew
    }

    /// The Platform Plane every space of this Host reads, when `platform` names one (target).
    pub fn platform(&self) -> Option<&crate::platform::Platform> {
        self.platform.as_ref()
    }

    /// How often the Host reads the Platform Plane's document again. Never zero.
    pub fn platform_refresh(&self) -> Duration {
        self.platform_refresh
    }

    /// The Host's own attestation, when `attestation` states one (target).
    pub fn attestation(&self) -> Option<&crate::attestation::Attestation> {
        self.attestation.as_ref()
    }

    /// Where the Host's Peer API binds, when stated (target).
    pub fn peer_addr(&self) -> Option<&str> {
        self.peer_addr.as_deref()
    }

    /// Where the Peer API is reached from outside: the public URL, else `https://` and the
    /// bound address; `None` without a Peer API.
    pub fn peer_public_url(&self) -> Option<String> {
        let addr = self.peer_addr()?;
        Some(
            self.peer_public_url
                .as_deref()
                .map(|url| url.trim_end_matches('/').to_owned())
                .unwrap_or_else(|| format!("https://{addr}")),
        )
    }

    /// How often a Plane reads the status lists and the keys. Never zero.
    pub fn revocation_refresh(&self) -> Duration {
        self.revocation_refresh
    }

    /// How old the status lists may grow before the Plane runs degraded. Above the refresh.
    pub fn revocation_max_staleness(&self) -> Duration {
        self.revocation_max_staleness
    }

    /// How long a replica's DPoP nonce lives. Never zero.
    pub fn dpop_nonce_lifetime(&self) -> Duration {
        self.dpop_nonce_lifetime
    }

    /// How many DPoP `jti` a replica remembers at most. Never zero.
    pub fn dpop_jti_cache(&self) -> u32 {
        self.dpop_jti_cache
    }

    /// How many of those one principal may hold. At most the cache.
    pub fn dpop_jti_per_principal(&self) -> u32 {
        self.dpop_jti_per_principal
    }

    /// How long a fence waits for a replica's acknowledgement before the replica is listed.
    pub fn tenants_fence_ack_timeout(&self) -> Duration {
        self.tenants_fence_ack_timeout
    }

    /// How often a Host ships to its Audit Plane, a batch or a heartbeat.
    pub fn audit_ship_interval(&self) -> Duration {
        self.audit_ship_interval
    }

    /// How often a Host seals a checkpoint of each trail.
    pub fn audit_checkpoint_interval(&self) -> Duration {
        self.audit_checkpoint_interval
    }

    /// How long an Audit Plane hears nothing from a Host before it is `dead`.
    pub fn audit_host_dead_after(&self) -> Duration {
        self.audit_host_dead_after
    }

    /// How long an Audit Plane keeps a quarantined batch whole.
    pub fn audit_quarantine_retention(&self) -> Duration {
        self.audit_quarantine_retention
    }

    /// The quarantine one Host may fill, in bytes. At most the whole quarantine.
    pub fn audit_quarantine_host_quota(&self) -> u64 {
        self.audit_quarantine_host_quota
    }

    /// The whole quarantine, in bytes.
    pub fn audit_quarantine_quota(&self) -> u64 {
        self.audit_quarantine_quota
    }

    /// How often a Host reports to its Inventory Plane, a report or a heartbeat.
    pub fn inventory_report_interval(&self) -> Duration {
        self.inventory_report_interval
    }

    /// How long an Inventory Plane hears nothing from a Host before it is `dead`.
    pub fn inventory_host_dead_after(&self) -> Duration {
        self.inventory_host_dead_after
    }

    /// Returns the coordinator's appraisal policy: for each control, the least evidence class
    /// that satisfies it (WP-4.2). Empty unless configured: then no task requiring a control is
    /// approvable.
    pub fn membership_appraisal_controls(
        &self,
    ) -> &BTreeMap<crate::assurance::Control, crate::assurance::EvidenceClass> {
        &self.membership_appraisal_controls
    }

    /// Returns the longest an assurance binding lasts (WP-4.2). Never zero.
    pub fn membership_appraisal_max_binding(&self) -> Duration {
        self.membership_appraisal_max_binding
    }

    /// Keeps a parsed section a build added, replacing any section of the same type.
    ///
    /// Validation is the caller's business and happens before this point, so a config that holds a
    /// section holds one that was already found to make sense.
    pub fn with_section<T: ConfigSection>(mut self, section: T) -> Self {
        self.sections.insert(T::NAME, Arc::new(section));

        self
    }

    /// Returns the section of type `T`, when the configuration file declared one.
    ///
    /// Reads back as `None` for a build that registered the section but a file that did not declare
    /// it, which is what lets a capability decide whether it was asked for at all.
    pub fn section<T: ConfigSection>(&self) -> Option<&T> {
        self.sections
            .get(T::NAME)
            .and_then(|section| section.as_any().downcast_ref::<T>())
    }

    /// Returns the names of the sections this configuration is carrying.
    pub fn section_names(&self) -> impl Iterator<Item = &'static str> {
        self.sections.keys().copied()
    }

    /// Replaces the planes this process serves with the ones a server registered.
    ///
    /// Kept sorted by id, so every document that lists them lists them in one order, whatever
    /// order the program registered them in. A configuration nobody gave planes holds the three
    /// first-party ones.
    pub fn with_planes(
        mut self,
        planes: impl IntoIterator<Item = crate::planes::discovery::PlaneDescriptor>,
    ) -> Self {
        let mut planes: Vec<_> = planes.into_iter().collect();
        planes.sort_by_key(|plane| plane.id().as_str());
        self.planes = planes;

        self
    }

    /// The planes this process registered, sorted by id.
    pub fn planes(&self) -> &[crate::planes::discovery::PlaneDescriptor] {
        &self.planes
    }

    /// The registered plane named `id`, or `None` when this process registered none by that name.
    pub fn plane(&self, id: &str) -> Option<&crate::planes::discovery::PlaneDescriptor> {
        self.planes.iter().find(|plane| plane.id().as_str() == id)
    }

    /// Returns where secrets are resolved from.
    pub fn secrets_provider(&self) -> SecretProvider {
        self.secrets_provider
    }

    /// Returns the directory the `directory` provider reads.
    ///
    /// Relative to the volume unless a deployment names an absolute path, and `secrets` inside it
    /// when nothing is said — which is where provisioning puts them.
    pub fn secrets_directory(&self) -> PathBuf {
        self.resolve(
            self.secrets_directory
                .as_deref()
                .unwrap_or(DEFAULT_SECRETS_SUBDIRECTORY),
        )
    }

    /// Returns the variable prefix the `environment` provider reads.
    pub fn secrets_env_prefix(&self) -> &str {
        &self.secrets_env_prefix
    }

    /// The coordinator root, when this Host coordinates zones (WP-3.3).
    pub fn secrets_coordinator_root_ref(&self) -> Option<&SecretRef> {
        self.secrets_coordinator_root_ref.as_ref()
    }

    /// The version of the zone keys this Host derives or uses, `vN` (WP-3.3).
    pub fn secrets_zone_key_version(&self) -> &str {
        &self.secrets_zone_key_version
    }

    /// Reports whether audit subjects are pseudonymised.
    pub fn audit_pseudonym_enabled(&self) -> bool {
        self.audit_pseudonym_enabled
    }

    /// Returns the secret the pseudonymisation key is resolved from.
    ///
    /// A reference is not sensitive: it names the material without carrying it, so unlike the key it
    /// replaced it may appear in a log, a diagnostic, or a bug report.
    pub fn audit_pseudonym_key_ref(&self) -> Option<&SecretRef> {
        self.audit_pseudonym_key_ref.as_ref()
    }

    /// Returns the key version every pseudonym names.
    ///
    /// Rotating means changing the key and this version together: the version is what lets a later
    /// question about an older record know which key to recompute with.
    pub fn audit_pseudonym_key_version(&self) -> &str {
        &self.audit_pseudonym_key_version
    }

    /// Returns where the audit trail is written.
    /// Reports whether refused operations are recorded in the trail as well as the log.
    pub fn audit_refusals(&self) -> bool {
        self.audit_refusals
    }

    pub fn audit_destination(&self) -> AuditDestination {
        self.audit_destination
    }

    /// Returns the directory the file sink writes to, resolved against the volume.
    pub fn audit_directory(&self) -> PathBuf {
        self.resolve(
            self.audit_directory
                .as_deref()
                .unwrap_or(DEFAULT_AUDIT_SUBDIRECTORY),
        )
    }

    /// Returns how long a sealed day of `access` and `operations` audit records is kept.
    pub fn audit_retention(&self) -> Duration {
        self.audit_retention
    }

    /// Returns how long a sealed day of `security` audit records is kept; `None`, for ever.
    pub fn audit_retention_security(&self) -> Option<Duration> {
        self.audit_retention_security
    }

    /// Returns how long a checkpoint may wait for a coordinator's acknowledgement before the Host
    /// is `degraded: audit_egress`, from `production` up (WP-5.9).
    pub fn audit_checkpoints_max_lag(&self) -> Duration {
        self.audit_checkpoints_max_lag
    }

    /// Returns how long a read cursor is valid after it is issued (WP-5.5).
    pub fn stream_cursor_ttl(&self) -> Duration {
        self.stream_cursor_ttl
    }

    /// Returns how long an approval of a plan stands under `operations.dual_control` (BUG-0099).
    pub fn dual_control_approval_ttl(&self) -> Duration {
        self.dual_control_approval_ttl
    }

    /// Returns how long a producer keeps a batch after every required coordinator acknowledged
    /// it (WP-7.9b); zero deletes at once.
    pub fn stream_acknowledged_retention(&self) -> Duration {
        self.stream_acknowledged_retention
    }

    /// The recovery-key id every snapshot manifest binds (WP-7.8). `None`: none declared.
    pub fn backup_recovery_key_id(&self) -> Option<&str> {
        self.backup_recovery_key_id.as_deref()
    }

    /// The backup encryption profile every snapshot manifest binds (WP-7.8). `None`: none.
    pub fn backup_encryption_profile(&self) -> Option<&str> {
        self.backup_encryption_profile.as_deref()
    }

    /// The recovery key backups are encrypted under, by reference (TS-5). `None`: none declared.
    pub fn backup_recovery_key(&self) -> Option<&SecretRef> {
        self.backup_recovery_key.as_ref()
    }

    /// How long a backup is kept before it is destroyed (TS-5). `None`: none declared.
    pub fn backup_retention(&self) -> Option<Duration> {
        self.backup_retention
    }

    /// The evidence id of the tested destruction procedure (TS-5). `None`: none declared.
    pub fn backup_destruction(&self) -> Option<&str> {
        self.backup_destruction.as_deref()
    }

    /// Binds the recovery-key id Bootstrap derived from the key itself (TS-5): what every snapshot
    /// manifest names from then on.
    pub fn with_backup_recovery_key_id(mut self, id: String) -> Self {
        self.backup_recovery_key_id = Some(id);
        self
    }

    /// Returns the largest NOTP transfer batch, in bytes.
    pub fn notp_max_batch_bytes(&self) -> u64 {
        self.notp_max_batch_bytes
    }

    /// Whether NOTP batches are deflate-compressed on the wire.
    pub fn notp_compression(&self) -> bool {
        self.notp_compression
    }

    /// Whether this plane mirrors ledgers at all.
    pub fn mirrors_enabled(&self) -> bool {
        self.mirrors_enabled
    }

    /// Whether the plane is ready while it holds no mirror it can answer from (BUG-0046).
    pub fn mirrors_ready_without_mirrors(&self) -> bool {
        self.mirrors_ready_without_mirrors
    }

    /// Whether the store sweeps objects nothing references.
    pub fn gc_enabled(&self) -> bool {
        self.gc_enabled
    }

    /// How often it sweeps.
    pub fn gc_interval(&self) -> Duration {
        self.gc_interval
    }

    /// How old an unreachable object must be before it may be removed.
    pub fn gc_grace(&self) -> Duration {
        self.gc_grace
    }

    /// How many objects one sweep removes at most (WP-7.11).
    pub fn gc_max_removals(&self) -> u32 {
        self.gc_max_removals
    }

    /// Where this process keeps its durable state: files unless the configuration says otherwise.
    pub fn storage_backend(&self) -> crate::volume::Backend {
        self.storage_backend
    }

    /// Where a process on `postgresql-s3` finds its database and its bucket (WP-28.1).
    pub fn storage_connection(&self) -> &crate::volume::Connection {
        &self.storage_connection
    }

    /// The roots the database's certificate is verified against, resolved; the system's when
    /// `None`.
    pub fn storage_postgresql_ca(&self) -> Option<PathBuf> {
        self.storage_connection
            .postgresql_ca
            .as_deref()
            .map(|path| self.resolve(path))
    }

    /// The roots the object store's certificate is verified against, resolved; the system's
    /// when `None`.
    pub fn storage_s3_ca(&self) -> Option<PathBuf> {
        self.storage_connection
            .s3_ca
            .as_deref()
            .map(|path| self.resolve(path))
    }

    /// Whether this plane records the decisions it answers.
    pub fn log_enabled(&self) -> bool {
        self.log_enabled
    }

    /// What the decision log promises before an answer (WP-6.1).
    pub fn log_mode(&self) -> DecisionLogMode {
        if self.log_enabled {
            DecisionLogMode::Required
        } else {
            DecisionLogMode::Disabled
        }
    }

    /// Where the durable local record lives, under the working directory.
    pub fn log_spool_directory(&self) -> &str {
        &self.log_spool_directory
    }

    /// How many bytes of decision records the spool may hold.
    pub fn log_spool_bytes(&self) -> u64 {
        self.log_spool_bytes
    }

    /// Whether this plane serves the temporal interface at all.
    pub fn events_enabled(&self) -> bool {
        self.events_enabled
    }

    /// Whether this control plane receives and serves an event store.
    pub fn event_store_enabled(&self) -> bool {
        self.event_store_enabled
    }

    /// Where the event store keeps what it receives.
    pub fn event_store_directory(&self) -> PathBuf {
        self.working_dir().join(&self.event_store_directory)
    }

    /// Whether the control plane's event store is where it is by default, not where the
    /// configuration put it.
    pub fn event_store_directory_is_default(&self) -> bool {
        self.event_store_directory == DEFAULT_EVENT_STORE_DIRECTORY
    }

    /// How long a tenant's events are kept before sealed segments are dropped.
    pub fn event_store_retention(&self) -> Duration {
        self.event_store_retention
    }

    /// Where this plane keeps its event journals: `<volume>/data/events` unless told otherwise.
    pub fn events_directory(&self) -> PathBuf {
        self.working_dir().join(&self.events_directory)
    }

    /// The bound on one ledger's event records.
    pub fn events_max_bytes(&self) -> u64 {
        self.events_max_bytes
    }

    /// When a journal segment is closed and a new one started.
    pub fn events_segment_bytes(&self) -> u64 {
        self.events_segment_bytes
    }

    /// The largest single event record a journal accepts.
    pub fn events_max_record_bytes(&self) -> u64 {
        self.events_max_record_bytes
    }

    /// The shortest history this deployment promises, before the policies' own requirement.
    pub fn events_retention_minimum(&self) -> Duration {
        self.events_retention_minimum
    }

    /// How late an occurrence may arrive and still be recorded.
    pub fn events_allowed_lateness(&self) -> Duration {
        self.events_allowed_lateness
    }

    /// How far a caller's clock may run ahead of this one.
    pub fn events_clock_skew(&self) -> Duration {
        self.events_clock_skew
    }

    /// How long a group commit may wait to amortise an `fsync` across a batch.
    pub fn events_group_commit_delay(&self) -> Duration {
        self.events_group_commit_delay
    }

    /// The bytes every warm temporal history of this Host may hold.
    pub fn events_warm_bytes(&self) -> u64 {
        self.events_warm_bytes
    }

    /// The bytes the warm histories of one zone may hold: as configured, or a quarter of the
    /// Host's.
    pub fn events_warm_zone_bytes(&self) -> u64 {
        self.events_warm_zone_bytes
            .unwrap_or(self.events_warm_bytes / 4)
            .max(1)
    }

    /// The bytes the warm histories of one compiled partition may hold: as configured, or 64 MiB
    /// bounded by the zone's, so lowering the Host's bound alone never leaves a default above it
    /// (BUG-0177).
    pub fn events_warm_partition_bytes(&self) -> u64 {
        self.events_warm_partition_bytes.unwrap_or_else(|| {
            DEFAULT_EVENTS_WARM_PARTITION_BYTES.min(self.events_warm_zone_bytes())
        })
    }

    /// The most records one cold history's replay reads.
    pub fn events_replay_max_records(&self) -> u64 {
        self.events_replay_max_records
    }

    /// The most bytes one cold history's replay reads.
    pub fn events_replay_max_bytes(&self) -> u64 {
        self.events_replay_max_bytes
    }

    /// How long one submission's replay may run.
    pub fn events_replay_timeout(&self) -> Duration {
        self.events_replay_timeout
    }

    /// How many cold replays run at once.
    pub fn events_replay_concurrency(&self) -> usize {
        self.events_replay_concurrency
    }

    /// How many recently used histories of each ledger are replayed after load; `0` is off.
    pub fn events_replay_prewarm(&self) -> usize {
        self.events_replay_prewarm
    }

    /// Which history this plane's decisions range over.
    pub fn events_pull_mode(&self) -> Consistency {
        self.events_pull_mode
    }

    /// How stale imported history may be before `shared-bounded` fails decisions closed.
    pub fn events_pull_max_staleness(&self) -> Duration {
        self.events_pull_max_staleness
    }

    /// Whether this deployment has opted into the experimental runtime `name`.
    ///
    /// Absent means no. A provisional runtime is served because a deployment said so, never because
    /// the build happens to carry it.
    pub fn experimental_enabled(&self, name: &str) -> bool {
        self.experimental.get(name).copied().unwrap_or(false)
    }

    /// Every experimental runtime this deployment has turned on, by name.
    pub fn experimental_enabled_names(&self) -> impl Iterator<Item = &str> {
        self.experimental
            .iter()
            .filter(|(_, on)| **on)
            .map(|(name, _)| name.as_str())
    }

    /// Every `experimental.<name>` this configuration mentions, on or off.
    ///
    /// What a deployment *named*, which is not what it enabled: naming a runtime this build does
    /// not carry is a typo worth reporting, and the startup check needs to see it to report it.
    pub fn experimental_named(&self) -> impl Iterator<Item = (&str, bool)> {
        self.experimental
            .iter()
            .map(|(name, on)| (name.as_str(), *on))
    }

    /// Whether this deployment will serve Dogwood partitions.
    pub fn experimental_dogwood(&self) -> bool {
        self.experimental_enabled(EXPERIMENTAL_DOGWOOD)
    }

    /// The ledgers this plane imports history from.
    pub fn events_pull_ledgers(&self) -> &[PullSubscription] {
        &self.events_pull_ledgers
    }

    /// Producer keys accepted on history imported by this data plane.
    pub fn events_pull_producer_keys(&self) -> &[crate::decisions::EventProducerSource] {
        &self.events_pull_producer_keys
    }

    /// Whether the configuration names any key file of the retired HTTP pull (WP-6.2c2b2): the
    /// imported history arrives over `events.import`, verified under the membership's pins.
    pub fn events_pull_producer_keys_declared(&self) -> bool {
        !self.events_pull_producer_keys.is_empty()
    }

    /// Records which ledgers this plane subscribes to.
    ///
    /// Structured, so it comes from the file rather than the layered pipeline — a list of
    /// three-part subscriptions has no single-variable form that is not a parser.
    pub fn with_pull_ledgers(mut self, ledgers: Vec<PullSubscription>) -> Self {
        self.events_pull_ledgers = ledgers;

        self
    }

    pub fn with_pull_producer_keys(
        mut self,
        keys: impl IntoIterator<Item = crate::decisions::EventProducerSource>,
    ) -> Self {
        self.events_pull_producer_keys = keys.into_iter().collect();

        self
    }

    /// How old the oldest unshipped record may be.
    pub fn log_spool_age(&self) -> Duration {
        self.log_spool_age
    }

    /// The rate at which permits are recorded. Denies and errors always are.
    pub fn log_sample_permits(&self) -> f64 {
        self.log_sample_permits
    }

    /// Whether native decision responses are signed on request (WP-6.6b): as configured, else
    /// whether the plane composes its signing ring.
    pub fn response_signing_enabled(&self) -> bool {
        self.response_signing_enabled
            .unwrap_or_else(|| self.data_signing_keys_enabled())
    }

    /// How long a signed decision response is valid.
    pub fn response_signing_validity(&self) -> Duration {
        self.response_signing_validity
    }

    /// The clock skew a verifier allows a signed decision response.
    pub fn response_signing_clock_skew(&self) -> Duration {
        self.response_signing_clock_skew
    }

    /// Where records are shipped, when the file names a server.
    pub fn log_destination(&self) -> Option<&crate::decisions::LogDestination> {
        self.log_destination.as_ref()
    }

    /// Where event records are shipped and shared history is read from, when named separately.
    pub fn events_destination(&self) -> Option<&crate::decisions::EventDestination> {
        self.events_destination.as_ref()
    }

    /// Which caller-supplied attributes this plane may record.
    pub fn log_include(&self) -> &crate::decisions::IncludeSection {
        &self.log_include
    }

    /// Records where decisions are shipped and what may be recorded of a caller.
    ///
    /// Structured, so it comes from the file rather than the layered pipeline —
    /// a server with its trust material has no single-variable form.
    pub fn with_log_destination(
        mut self,
        destination: Option<crate::decisions::LogDestination>,
        include: crate::decisions::IncludeSection,
    ) -> Result<Self> {
        // A URL that is not a URL is a configuration mistake, and a deployment
        // should hear about it before it starts deciding.
        if let Some(destination) = &destination {
            crate::mirrors::check_server(&destination.url, &destination.tls)
                .context("reading the decision log's server")?;
        }
        include
            .check("dataPlane.decisions.log.include")
            .map_err(|refusal| anyhow!(refusal))?;
        self.log_destination = destination;
        self.log_include = include;

        Ok(self)
    }

    /// Records the event store endpoint and validates its transport at startup.
    pub fn with_events_destination(
        mut self,
        destination: Option<crate::decisions::EventDestination>,
    ) -> Result<Self> {
        if let Some(destination) = &destination {
            crate::mirrors::check_server(&destination.url, &destination.tls)
                .context("reading the event store's server")?;

            let scheme = destination
                .url
                .split_once("://")
                .map(|(scheme, _)| scheme)
                .unwrap_or_default();
            let matches = match destination.transport.as_str() {
                "http" => matches!(scheme, "http" | "https"),
                "grpc" => matches!(scheme, "grpc" | "grpcs"),
                other => anyhow::bail!(
                    "reading the event store's server: `{other}` is not a transport; use `http` \
                     or `grpc`"
                ),
            };
            if !matches {
                anyhow::bail!(
                    "reading the event store's server: transport `{}` disagrees with URL scheme \
                     `{scheme}`",
                    destination.transport
                );
            }
        }
        self.events_destination = destination;

        Ok(self)
    }

    /// Whether this plane receives and keeps decision records.
    pub fn decision_store_enabled(&self) -> bool {
        self.decision_store_enabled
    }

    /// Where it keeps them, under the working directory.
    pub fn decision_store_directory(&self) -> &str {
        &self.decision_store_directory
    }

    /// How long it keeps them.
    pub fn decision_store_retention(&self) -> Duration {
        self.decision_store_retention
    }

    /// The published key sets of the producers this plane accepts records from, each bound to
    /// one exact producer identity.
    pub fn decision_producer_keys(&self) -> &[crate::decisions::DecisionProducerSource] {
        &self.decision_producer_keys
    }

    /// Records where a control plane's producers publish their keys, and who each set signs for.
    ///
    /// Structured, so it comes from the file: a binding of path to producer has no sensible
    /// single-variable form.
    pub fn with_decision_producer_keys(
        mut self,
        keys: impl IntoIterator<Item = crate::decisions::DecisionProducerSource>,
    ) -> Self {
        self.decision_producer_keys = keys.into_iter().collect();

        self
    }

    /// What a decision record may carry in clear to be kept here, as `controlPlane.decisions.accept`
    /// declares it: `None` when it declares nothing.
    pub fn decision_accept(&self) -> Option<&crate::decisions::IncludeSection> {
        self.decision_accept.as_ref()
    }

    /// The ceiling this store holds every producer to: the declared one; under `regulated`,
    /// nothing in clear when none is declared; otherwise `None`, the producers' own inclusion.
    pub fn decision_ceiling(&self) -> Option<crate::decisions::IncludeSection> {
        match &self.decision_accept {
            Some(accept) => Some(accept.clone()),
            None if self.assurance_profile == crate::assurance::AssuranceProfile::Regulated => {
                Some(crate::decisions::IncludeSection::default())
            }
            None => None,
        }
    }

    /// Records the ceiling on what a decision record may carry in clear.
    ///
    /// Structured, so it comes from the file: three lists of names have no single-variable form.
    pub fn with_decision_accept(
        mut self,
        accept: Option<crate::decisions::IncludeSection>,
    ) -> Result<Self> {
        if let Some(accept) = &accept {
            accept
                .check("controlPlane.decisions.accept")
                .map_err(|refusal| anyhow!(refusal))?;
        }
        self.decision_accept = accept;

        Ok(self)
    }

    /// The published key sets of the producers this plane accepts *event* records from.
    ///
    /// Each source binds key material to a producer and an allowed zone/ledger scope. Event
    /// evidence never falls back to the unbound decision-key list.
    pub fn event_producer_keys(&self) -> &[crate::decisions::EventProducerSource] {
        &self.event_producer_keys
    }

    /// Whether the event producers were named in their own right.
    pub fn event_producer_keys_declared(&self) -> bool {
        !self.event_producer_keys.is_empty()
    }

    /// Records where a control plane's *event* producers publish their keys.
    pub fn with_event_producer_keys(
        mut self,
        keys: impl IntoIterator<Item = crate::decisions::EventProducerSource>,
    ) -> Self {
        self.event_producer_keys = keys.into_iter().collect();

        self
    }

    /// How many compiled partitions a data plane keeps in memory.
    pub fn authz_cache_partitions(&self) -> usize {
        self.authz_cache_partitions
    }

    /// How many bytes of compiled partitions it may hold before pruning.
    pub fn authz_cache_bytes(&self) -> u64 {
        self.authz_cache_bytes
    }

    /// How many compiled partitions one zone may keep: as configured, or a quarter of the whole
    /// cache's bound — never below 4 unless the whole cache holds fewer, so a deployment with one
    /// zone and a small cache does not evict its own partitions on every request.
    pub fn authz_cache_zone_partitions(&self) -> usize {
        self.authz_cache_zone_partitions.unwrap_or_else(|| {
            (self.authz_cache_partitions / 4).max(self.authz_cache_partitions.min(4))
        })
    }

    /// How many bytes of compiled partitions one zone may hold: as configured, or a quarter of the
    /// whole cache's bound — never below 64 MiB unless the whole cache holds less.
    pub fn authz_cache_zone_bytes(&self) -> u64 {
        const FLOOR: u64 = 64 * 1024 * 1024;

        self.authz_cache_zone_bytes
            .unwrap_or_else(|| (self.authz_cache_bytes / 4).max(self.authz_cache_bytes.min(FLOOR)))
    }

    /// The most evaluations one boxcarred request may carry.
    pub fn authz_max_evaluations(&self) -> usize {
        self.authz_max_evaluations
    }

    /// How many consecutive overruns take a profile out of service.
    pub fn authz_quarantine_overruns(&self) -> u32 {
        self.authz_quarantine_overruns
    }

    /// How long a profile taken out of service stays out before one request tests it.
    pub fn authz_quarantine_cooldown(&self) -> Duration {
        self.authz_quarantine_cooldown
    }

    /// How many pieces of blocking work may run at once — see [`SETTING_MAX_BLOCKING`].
    pub fn max_blocking(&self) -> usize {
        self.max_blocking
    }

    /// How many evaluations run at once — see [`SETTING_EVALUATION_CONCURRENCY`].
    pub fn evaluation_concurrency(&self) -> usize {
        self.evaluation_concurrency.unwrap_or_else(host_cores)
    }

    /// How many evaluations may wait for a slot — see [`SETTING_EVALUATION_QUEUE`].
    pub fn evaluation_queue(&self) -> usize {
        self.evaluation_queue
    }

    /// How often the synchronization loop runs.
    pub fn mirrors_interval(&self) -> Duration {
        self.mirrors_interval
    }

    /// How long one ledger may take before this round abandons it.
    pub fn mirrors_timeout(&self) -> Duration {
        self.mirrors_timeout
    }

    /// How many ledgers are mirrored at once.
    pub fn mirrors_parallelism(&self) -> usize {
        self.mirrors_parallelism
    }

    /// The fraction of the interval spread randomly across ticks.
    pub fn mirrors_jitter(&self) -> f64 {
        self.mirrors_jitter
    }

    /// How old a mirror's last verified synchronization may grow before the plane alarms.
    /// `None` means no bound.
    pub fn mirrors_stale_after(&self) -> Option<Duration> {
        self.mirrors_stale_after
    }

    /// How old it may grow before the plane refuses to answer from it. `None` means no bound.
    pub fn mirrors_expire_after(&self) -> Option<Duration> {
        self.mirrors_expire_after
    }

    /// How long a membership mirror no longer listed is kept before it is reaped (WP-7.2d).
    pub fn mirrors_reap_grace(&self) -> Duration {
        self.mirrors_reap_grace
    }

    /// The revocation propagation objective this deployment declares (WP-7.2d). `None`: none.
    pub fn mirrors_revocation_objective(&self) -> Option<Duration> {
        self.mirrors_revocation_objective
    }

    /// The aliases the configuration file assigns (WP-7.2d, F-17): each names the one authority a
    /// pair of names resolves to.
    pub fn mirror_aliases(&self) -> &[crate::mirrors::MirrorAlias] {
        &self.mirror_aliases
    }

    /// The `policy.mirror` tasks this plane narrows, as the configuration file declared them
    /// (WP-7.2a): empty, every task of this Host's memberships is followed whole.
    pub fn mirror_task_selections(&self) -> &[crate::mirrors::MirrorTaskSelection] {
        &self.mirror_task_selections
    }

    /// How the local task of a process hosting both Planes is narrowed (WP-7.7): `None`, it
    /// follows every zone and ledger of its own Control Plane.
    pub fn mirror_local(&self) -> Option<&crate::mirrors::MirrorLocal> {
        self.mirror_local.as_ref()
    }

    /// Where the volume stands, once Bootstrap qualified it (TS-5); `None` before.
    pub fn storage_report(&self) -> Option<&crate::volume::StorageReport> {
        self.storage_report.as_ref()
    }

    /// The service objectives Bootstrap validated (TS-5); `None` before.
    pub fn objectives_report(&self) -> Option<&crate::objectives::ObjectivesReport> {
        self.objectives_report.as_ref()
    }

    /// Attaches the service objectives Bootstrap validated (TS-5): what discovery publishes.
    pub fn with_objectives_report(mut self, report: crate::objectives::ObjectivesReport) -> Self {
        self.objectives_report = Some(report);
        self
    }

    /// Whether spans leave the process over OTLP.
    pub fn otel_enabled(&self) -> bool {
        self.otel_enabled
    }

    /// Where they go: the OTLP/gRPC collector endpoint.
    pub fn otel_endpoint(&self) -> &str {
        &self.otel_endpoint
    }

    /// What fraction of traces is kept, `0.0`..=`1.0`.
    pub fn otel_sample_rate(&self) -> f64 {
        self.otel_sample_rate
    }

    /// Returns the most objects one NOTP batch may carry.
    pub fn notp_max_batch_objects(&self) -> u64 {
        self.notp_max_batch_objects
    }

    /// Returns the most objects one push delta may declare.
    pub fn notp_max_push_objects(&self) -> u64 {
        self.notp_max_push_objects
    }

    /// Returns the most bytes one push delta may declare.
    pub fn notp_max_push_bytes(&self) -> u64 {
        self.notp_max_push_bytes
    }

    /// Returns the storage quota of one ledger's objects, in bytes.
    pub fn notp_ledger_quota_bytes(&self) -> u64 {
        self.notp_ledger_quota_bytes
    }

    /// Returns how long a NOTP transfer session stays open.
    pub fn notp_transfer_ttl(&self) -> Duration {
        self.notp_transfer_ttl
    }

    /// Reports whether this deployment publishes signing keys.
    pub fn keys_enabled(&self) -> bool {
        self.keys_enabled
    }

    /// Returns where everything this server **keeps** lives: `<volume>/data`.
    ///
    /// One rule decides what goes here rather than beside it: `data/` is what a restore has to
    /// bring back, and `operations/` is how the server runs itself — its rings, its trail, its
    /// secrets, its state. A volume laid out by *duty* stays readable when a deployment adds a
    /// second plane to it, which is exactly when a flat root stops being readable.
    ///
    /// ```text
    /// <volume>/data/zones/<zone>/<ledger>/    the ledgers          (control plane)
    /// <volume>/data/mirrors/<zone>/<ledger>/  verified copies      (data plane)
    /// <volume>/data/decisions/store/          the decision log     (control plane)
    /// <volume>/data/decisions/spool/          records not yet shipped (data plane)
    /// ```
    pub fn data_directory(&self) -> PathBuf {
        self.working_dir().join("data")
    }

    /// Returns where the catalog of zones — and inside them, the ledgers' git-like stores — lives:
    /// `<volume>/data/zones`. One expression, used by everything that touches that layout, so the
    /// catalog and the object store can never disagree about where a ledger is.
    pub fn zones_directory(&self) -> PathBuf {
        self.data_directory().join("zones")
    }

    /// Returns where a data plane keeps its verified copies of ledgers:
    /// `<volume>/data/mirrors`.
    ///
    /// Beside `zones` rather than at the root, and the reason is the same one: a mirror **is** a
    /// ledger — the same objects, the same refs, verified before the checkpoint moved — so an
    /// operator who has seen one has seen both. The all-in-one holds the two side by side and the
    /// symmetry is the point.
    pub fn mirrors_directory(&self) -> PathBuf {
        self.data_directory().join("mirrors")
    }

    /// Returns where the **operations** ring lives — the ring that seals the audit trail:
    /// `<keys>/operations`. Its own directory beside the plane rings, so the three rings this
    /// server rotates are three sibling folders and nothing lives ambiguously at the root.
    pub fn operations_keys_directory(&self) -> PathBuf {
        self.keys_directory().join("operations")
    }

    /// Reports whether the control plane composes its signing ring — the ring that signs what the
    /// control plane serves (git-like head statements today). Absent an explicit choice it follows
    /// `keys.enabled`, because a deployment that signs anything signs what it serves too.
    pub fn control_signing_keys_enabled(&self) -> bool {
        self.control_keys_enabled.unwrap_or(self.keys_enabled)
    }

    /// Returns where the control plane's signing ring lives: `<volume>/keys/control` unless said
    /// otherwise. Deliberately not the operations ring that seals the audit trail: different duty,
    /// different rotation, different blast radius when compromised.
    pub fn control_signing_keys_directory(&self) -> PathBuf {
        match &self.control_keys_directory {
            Some(directory) => self.resolve(directory),
            None => self.keys_directory().join("control"),
        }
    }

    /// Reports whether the data plane composes its signing ring — the ring that will sign the
    /// decision responses it returns. Absent an explicit choice it follows `keys.enabled`, like
    /// the control plane's: the signing rings are part of the model on every plane.
    pub fn data_signing_keys_enabled(&self) -> bool {
        self.data_keys_enabled.unwrap_or(self.keys_enabled)
    }

    /// Returns where the data plane's signing ring lives: `<volume>/keys/data` unless said otherwise.
    pub fn data_signing_keys_directory(&self) -> PathBuf {
        match &self.data_keys_directory {
            Some(directory) => self.resolve(directory),
            None => self.keys_directory().join("data"),
        }
    }

    /// Returns the directory the key ring lives in, resolved against the volume.
    pub fn keys_directory(&self) -> PathBuf {
        self.resolve(
            self.keys_directory
                .as_deref()
                .unwrap_or(DEFAULT_KEYS_SUBDIRECTORY),
        )
    }

    /// Returns the realms this deployment hosts, in a stable order.
    ///
    /// Empty is the ordinary single-issuer deployment: a server that hosts no separate realm and
    /// serves everything under its own root. Adding realms is additive.
    pub fn realms(&self) -> &[RealmConfig] {
        &self.realms
    }

    /// Returns where `realm`'s operations key ring lives: `<volume>/realms/<name>/operations/keys`.
    ///
    /// The ring that signs *this realm's* trail — an internal duty, like the server's own, so it sits
    /// under `operations/` beside the trail it seals and never appears on the public key set. The keys
    /// a realm signs *tokens* with are a different ring at [`Config::realm_token_keys_directory`].
    ///
    /// The convention is here, in one place, so the service that rotates a realm's keys and the sink
    /// that seals with them cannot disagree about where they are.
    pub fn realm_keys_directory(&self, realm: &str) -> PathBuf {
        self.resolve(format!("realms/{realm}/operations/keys"))
    }

    /// Returns where `realm`'s token-signing key ring lives: `<volume>/realms/<name>/keys`.
    ///
    /// A realm's reason to exist: the keys it signs the tokens it issues with, published at its
    /// `jwks_uri` for relying parties. Kept at the realm's top level — for a realm, *these* are "its
    /// keys" — and separate from the operations ring, because a token key and an audit-sealing key
    /// need opposite lifetimes. Reserved: nothing writes here until token issuance exists.
    pub fn realm_token_keys_directory(&self, realm: &str) -> PathBuf {
        self.resolve(format!("realms/{realm}/keys"))
    }

    /// Returns where `realm`'s audit trail lives: `<volume>/realms/<name>/operations/audit`.
    pub fn realm_audit_directory(&self, realm: &str) -> PathBuf {
        self.resolve(format!("realms/{realm}/operations/audit"))
    }

    /// Returns where `realm`'s secret material is resolved from:
    /// `<volume>/realms/<name>/operations/secrets`.
    pub fn realm_secrets_directory(&self, realm: &str) -> PathBuf {
        self.resolve(format!("realms/{realm}/operations/secrets"))
    }

    /// Returns how long a new key is published before it starts signing.
    pub fn keys_publish_ahead(&self) -> Duration {
        self.keys_publish_ahead
    }

    /// Returns how long a key signs before it is replaced.
    pub fn keys_rotate_every(&self) -> Duration {
        self.keys_rotate_every
    }

    /// Returns how long a retired key stays published.
    pub fn keys_retain(&self) -> Duration {
        self.keys_retain
    }

    /// Returns how often the key lifecycle is advanced — one cadence for every ring in the process.
    pub fn keys_maintenance_interval(&self) -> Duration {
        self.keys_maintenance_interval
    }

    /// The custody of the Host's rings (WP-3.2): the stated one, or `development` under the
    /// development profile and `file` otherwise.
    pub fn keys_custody(&self) -> KeyCustody {
        self.keys_custody.unwrap_or(
            if self.assurance_profile == crate::assurance::AssuranceProfile::Development {
                KeyCustody::Development
            } else {
                KeyCustody::File
            },
        )
    }

    /// The custody of `ring`: `host.identity`, `host.operations` and `authority.tokens` may override the
    /// Host's.
    pub fn keys_custody_of(&self, ring: &str) -> KeyCustody {
        let overridden = match ring {
            "host.identity" => self.keys_identity_custody,
            "host.operations" => self.keys_operations_custody,
            "authority.tokens" => self.keys_tokens_custody,
            _ => None,
        };
        overridden.unwrap_or_else(|| self.keys_custody())
    }

    /// What holds the key-encryption key of the `file` custody.
    pub fn keys_kek_provider(&self) -> KekProvider {
        self.keys_kek_provider
    }

    /// The key-encryption key's reference, when one is stated.
    pub fn keys_kek_ref(&self) -> Option<&SecretRef> {
        self.keys_kek_ref.as_ref()
    }

    /// The key-encryption key's version, `vN`.
    pub fn keys_kek_version(&self) -> &str {
        &self.keys_kek_version
    }

    /// The key-encryption key a rotation leaves behind, with its version.
    pub fn keys_previous_kek(&self) -> Option<(&SecretRef, &str)> {
        self.keys_previous_kek_ref
            .as_ref()
            .zip(self.keys_previous_kek_version.as_deref())
    }

    /// The Vault the `kms` custody reaches.
    pub fn keys_kms_address(&self) -> Option<&str> {
        self.keys_kms_address.as_deref()
    }

    /// The Transit mount.
    pub fn keys_kms_mount(&self) -> &str {
        &self.keys_kms_mount
    }

    /// The Vault token's reference.
    pub fn keys_kms_token_ref(&self) -> Option<&SecretRef> {
        self.keys_kms_token_ref.as_ref()
    }

    /// The CA bundle the Vault is checked against, resolved against the working directory.
    pub fn keys_kms_ca(&self) -> Option<PathBuf> {
        self.keys_kms_ca.as_deref().map(|path| self.resolve(path))
    }

    /// The PKCS#11 module's path.
    pub fn keys_pkcs11_module(&self) -> Option<&str> {
        self.keys_pkcs11_module.as_deref()
    }

    /// The PKCS#11 token's label.
    pub fn keys_pkcs11_token_label(&self) -> Option<&str> {
        self.keys_pkcs11_token_label.as_deref()
    }

    /// The token PIN's reference.
    pub fn keys_pkcs11_pin_ref(&self) -> Option<&SecretRef> {
        self.keys_pkcs11_pin_ref.as_ref()
    }

    /// The Host rings this configuration holds keys for, with their custody: what discovery and
    /// `host status` publish (WP-3.2).
    pub fn keys_custodies(&self) -> Vec<(&'static str, KeyCustody)> {
        let mut rings = vec![("host.identity", self.keys_custody_of("host.identity"))];
        if self.keys_enabled {
            rings.push(("host.operations", self.keys_custody_of("host.operations")));
        }
        if self.control_signing_keys_enabled() {
            rings.push(("control.attest", self.keys_custody_of("control.attest")));
        }
        if self.data_signing_keys_enabled() {
            rings.push(("data.attest", self.keys_custody_of("data.attest")));
        }
        // The Authority Plane's ring, when its custody is stated: whether this Host runs it is
        // the composition's to know, which checks the ring's custody where it opens it.
        if self.keys_tokens_custody.is_some() {
            rings.push(("authority.tokens", self.keys_custody_of("authority.tokens")));
        }
        rings
    }

    /// Whether the custody of the `authority.tokens` ring was stated apart from the Host's.
    pub fn keys_tokens_custody_stated(&self) -> bool {
        self.keys_tokens_custody.is_some()
    }

    /// Returns the effective value of a declared setting, when any layer supplied one.
    ///
    /// A key this build never declared reads back as `None` even when the environment defines it.
    pub fn setting(&self, key: &str) -> Option<&str> {
        self.declared_values.get(key).map(String::as_str)
    }

    /// Returns the extra setting keys this build declared.
    pub fn declared_settings(&self) -> impl Iterator<Item = &str> {
        self.declared.iter().map(String::as_str)
    }

    /// Every setting this build reads, in force (WP-2.9, owner decision of 2026-10-07): a
    /// supplied one with its value and origin, the others with the image default rendered; a
    /// setting a build declared and no layer supplied carries no value, its default being the
    /// declaring crate's. The caller masks what is secret.
    pub fn effective_settings(&self) -> Vec<EffectiveSetting> {
        let mut keys: BTreeSet<&str> = CORE_SETTINGS.iter().copied().collect();
        keys.extend(self.declared.iter().map(String::as_str));
        keys.extend(self.origins.keys().map(String::as_str));
        keys.into_iter()
            .map(|key| {
                let supplied = self.origins.get(key);
                EffectiveSetting {
                    key: key.to_owned(),
                    value: supplied
                        .map(|(value, _)| value.clone())
                        .or_else(|| self.setting_in_force(key)),
                    origin: supplied.map(|(_, origin)| *origin),
                    class: setting_class(key),
                }
            })
            .collect()
    }

    /// The value in force of one setting of the Host's `attestation`.
    fn attestation_setting(&self, key: &str) -> Option<String> {
        use crate::attestation::Attestation;
        let path = |path: &Path| Some(path.display().to_string());
        match (self.attestation.as_ref()?, key) {
            (Attestation::Files { cert, .. }, SETTING_ATTESTATION_CERT) => path(cert),
            (Attestation::Files { key: file, .. }, SETTING_ATTESTATION_KEY) => path(file),
            (Attestation::Files { chain, .. }, SETTING_ATTESTATION_CHAIN) => {
                chain.as_deref().and_then(path)
            }
            (Attestation::Spiffe { socket, .. }, SETTING_ATTESTATION_SPIFFE_SOCKET) => {
                Some(socket.clone())
            }
            (Attestation::Spiffe { id, .. }, SETTING_ATTESTATION_SPIFFE_ID) => Some(id.clone()),
            _ => None,
        }
    }

    /// The value in force of core setting `key`, rendered as a configuration writes it.
    fn setting_in_force(&self, key: &str) -> Option<String> {
        fn b(value: bool) -> Option<String> {
            Some(value.to_string())
        }
        fn n(value: impl ToString) -> Option<String> {
            Some(value.to_string())
        }
        fn d(value: Duration) -> Option<String> {
            Some(if value.subsec_nanos() == 0 {
                format!("{}s", value.as_secs())
            } else {
                format!("{}ms", value.as_millis())
            })
        }
        fn list(values: impl Iterator<Item = String>) -> Option<String> {
            let values: Vec<String> = values.collect();
            (!values.is_empty()).then(|| values.join(","))
        }
        // An allow list is one peer per line: a subject's DN carries commas.
        fn lines(values: impl Iterator<Item = String>) -> Option<String> {
            let values: Vec<String> = values.collect();
            (!values.is_empty()).then(|| values.join("\n"))
        }
        if let Some(name) = experimental_setting_name(key) {
            return b(self.experimental_enabled(&name));
        }
        match key {
            SETTING_VERSION => Some(self.version.clone()),
            SETTING_COPYRIGHT_YEAR => Some(self.copyright_year.clone()),
            SETTING_COPYRIGHT_HOLDER => Some(self.copyright_holder.clone()),
            SETTING_WORKING_DIR => Some(self.working_dir().display().to_string()),
            SETTING_AUTOGENERATE => b(self.autogenerate),
            SETTING_DEVELOPMENT_MODE => b(self.development_mode),
            SETTING_ISSUER => self.issuer.clone(),
            SETTING_PUBLIC_PATH_PREFIX => Some(self.public_path_prefix.clone()),
            SETTING_PUBLIC_HTTP_ENABLED => b(self.public_http_enabled),
            SETTING_PUBLIC_HTTP_ADDR => self.public_http_addr.clone(),
            SETTING_PUBLIC_GRPC_ENABLED => b(self.public_grpc_enabled),
            SETTING_PUBLIC_GRPC_ADDR => self.public_grpc_addr.clone(),
            SETTING_TELEMETRY_ADDR => self.telemetry_addr.clone(),
            SETTING_TELEMETRY_PUBLIC_URL => self.telemetry_public_url.clone(),
            SETTING_ADMIN_ADDR => self.admin_addr.clone(),
            SETTING_ADMIN_PUBLIC_URL => self.admin_public_url.clone(),
            SETTING_HOST_JOIN_INVITATION_FILE => self.host_join.as_ref().and_then(|join| {
                lines(
                    join.invitation_files
                        .iter()
                        .map(|file| file.display().to_string()),
                )
            }),
            SETTING_HOST_JOIN_PIN_FINGERPRINT => self
                .host_join
                .as_ref()
                .map(|join| join.pin_fingerprint.clone()),
            SETTING_HOST_JOIN_NAME => self.host_join.as_ref().and_then(|join| join.name.clone()),
            SETTING_HOST_JOIN_GROUPS => self
                .host_join
                .as_ref()
                .and_then(|join| lines(join.groups.iter().cloned())),
            SETTING_HOST_IDENTITY_SUITE => self.host_identity_suite.clone(),
            SETTING_HOST_IDENTITY_WITNESS => self.host_identity_witness.clone(),
            SETTING_HOST_IDENTITY_WITNESS_FILE => self
                .host_identity_witness_file
                .as_ref()
                .map(|path| path.display().to_string()),
            SETTING_HOST_PEERS => lines(self.host_peers.iter().map(ToString::to_string)),
            SETTING_HOST_COORDINATOR_ENDPOINTS => lines(
                self.host_coordinator_endpoints
                    .iter()
                    .map(ToString::to_string),
            ),
            SETTING_ADMIN_PEER_SESSIONS => Some(self.admin_peer_sessions().as_str().to_owned()),
            SETTING_ADMIN_ALLOW => lines(self.admin_allow.iter().map(ToString::to_string)),
            SETTING_PUBLIC_DISCLOSE_BUILD => b(self.disclose_build),
            SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM => b(self.public_tls_terminated_upstream),
            SETTING_PUBLIC_TRUSTED_PROXIES => (!self.public_trusted_proxies.is_empty())
                .then(|| self.public_trusted_proxies.to_string()),
            SETTING_PUBLIC_ERROR_DETAIL => Some(self.error_detail().as_str().to_owned()),
            SETTING_LOG_LEVEL => Some(self.log_level.as_str().to_owned()),
            SETTING_LOG_FORMAT => Some(self.log_format.as_str().to_owned()),
            SETTING_PUBLIC_TLS_CERT => self
                .public_tls
                .as_ref()
                .map(|tls| tls.certificate().display().to_string()),
            SETTING_PUBLIC_TLS_KEY => self
                .public_tls
                .as_ref()
                .map(|tls| tls.key().display().to_string()),
            SETTING_PUBLIC_TLS_CLIENT_CA => self
                .public_tls
                .as_ref()
                .and_then(|tls| tls.client_ca().map(|p| p.display().to_string())),
            SETTING_PUBLIC_TLS_CLIENT_AUTH => self
                .public_tls
                .as_ref()
                .filter(|tls| tls.is_mutual())
                .map(|tls| tls.client_auth().as_str().to_owned()),
            SETTING_PUBLIC_TLS_CRL => self
                .public_tls
                .as_ref()
                .and_then(|tls| tls.crl().map(|p| p.display().to_string())),
            SETTING_PUBLIC_TLS_MIN_VERSION => self
                .public_tls
                .as_ref()
                .map(|tls| tls.min_version().as_str().to_owned()),
            SETTING_PUBLIC_TLS_ALLOW => self
                .public_tls
                .as_ref()
                .and_then(|tls| lines(tls.allow().iter().map(ToString::to_string))),
            SETTING_ADMIN_TLS_CERT => self
                .admin_tls
                .as_ref()
                .map(|tls| tls.certificate().display().to_string()),
            SETTING_ADMIN_TLS_KEY => self
                .admin_tls
                .as_ref()
                .map(|tls| tls.key().display().to_string()),
            SETTING_ADMIN_TLS_CLIENT_CA => self
                .admin_tls
                .as_ref()
                .and_then(|tls| tls.client_ca().map(|p| p.display().to_string())),
            SETTING_ADMIN_TLS_CLIENT_AUTH => self
                .admin_tls
                .as_ref()
                .filter(|tls| tls.is_mutual())
                .map(|tls| tls.client_auth().as_str().to_owned()),
            SETTING_ADMIN_TLS_CRL => self
                .admin_tls
                .as_ref()
                .and_then(|tls| tls.crl().map(|p| p.display().to_string())),
            SETTING_ADMIN_TLS_MIN_VERSION => self
                .admin_tls
                .as_ref()
                .map(|tls| tls.min_version().as_str().to_owned()),
            SETTING_TELEMETRY_TLS_CERT => self
                .telemetry_tls
                .as_ref()
                .map(|tls| tls.certificate().display().to_string()),
            SETTING_TELEMETRY_TLS_KEY => self
                .telemetry_tls
                .as_ref()
                .map(|tls| tls.key().display().to_string()),
            SETTING_TELEMETRY_TLS_MIN_VERSION => self
                .telemetry_tls
                .as_ref()
                .map(|tls| tls.min_version().as_str().to_owned()),
            SETTING_TLS_RELOAD => b(self.tls_reload),
            SETTING_TLS_RELOAD_INTERVAL => d(self.tls_reload_interval),
            SETTING_LIMITS_CONNECTIONS => n(self.limits.connections()),
            SETTING_LIMITS_CONNECTIONS_PER_PEER => n(self.limits.connections_per_peer()),
            SETTING_LIMITS_PEER_EXEMPT => {
                list(self.limits.peer_exempt().iter().map(ToString::to_string))
            }
            SETTING_LIMITS_CONNECTION_LIFETIME => self.limits.connection_lifetime().and_then(d),
            SETTING_LIMITS_WRITE_STALL_TIMEOUT => d(self.limits.write_stall_timeout()),
            SETTING_LIMITS_HEADER_BYTES => n(self.limits.header_bytes()),
            SETTING_LIMITS_HEADER_FIELDS => n(self.limits.header_fields()),
            SETTING_LIMITS_CONCURRENT_REQUESTS => n(self.limits.concurrent_requests()),
            SETTING_LIMITS_REQUEST_TIMEOUT => d(self.limits.request_timeout()),
            SETTING_LIMITS_HANDSHAKE_TIMEOUT => d(self.limits.handshake_timeout()),
            SETTING_LIMITS_HEADER_TIMEOUT => d(self.limits.header_timeout()),
            SETTING_LIMITS_BODY_BYTES => n(self.limits.body_bytes()),
            SETTING_LIMITS_INFLIGHT_BODY_BYTES => n(self.limits.inflight_body_bytes()),
            SETTING_SHUTDOWN_TIMEOUT => d(self.shutdown_timeout),
            SETTING_SHUTDOWN_DRAIN_TIMEOUT => d(self.shutdown_drain_timeout),
            SETTING_STREAM_SHIP_LINGER => d(self.ship_linger),
            SETTING_SHUTDOWN_DEREGISTER_DELAY => d(self.shutdown_deregister_delay),
            SETTING_SHUTDOWN_RECOVER_DRAIN => Some(self.shutdown_recover_drain.to_string()),
            SETTING_TIME_MAX_CLOCK_SKEW => d(self.time_max_clock_skew),
            SETTING_PLATFORM_URL => self.platform.as_ref().map(|held| held.url().to_owned()),
            SETTING_PLATFORM_IDENTIFIER => self
                .platform
                .as_ref()
                .map(|held| held.identifier().to_string()),
            SETTING_PLATFORM_ANCHOR => self
                .platform
                .as_ref()
                .map(|held| held.anchor().display().to_string()),
            SETTING_PLATFORM_REFRESH => d(self.platform_refresh),
            SETTING_ATTESTATION_CERT
            | SETTING_ATTESTATION_KEY
            | SETTING_ATTESTATION_CHAIN
            | SETTING_ATTESTATION_SPIFFE_SOCKET
            | SETTING_ATTESTATION_SPIFFE_ID => self.attestation_setting(key),
            SETTING_PEER_ADDR => self.peer_addr.clone(),
            SETTING_PEER_PUBLIC_URL => self.peer_public_url.clone(),
            SETTING_REVOCATION_REFRESH => d(self.revocation_refresh),
            SETTING_REVOCATION_MAX_STALENESS => d(self.revocation_max_staleness),
            SETTING_DPOP_NONCE_LIFETIME => d(self.dpop_nonce_lifetime),
            SETTING_DPOP_JTI_CACHE => n(self.dpop_jti_cache),
            SETTING_DPOP_JTI_PER_PRINCIPAL => n(self.dpop_jti_per_principal),
            SETTING_TENANTS_FENCE_ACK_TIMEOUT => d(self.tenants_fence_ack_timeout),
            SETTING_AUDIT_SHIP_INTERVAL => d(self.audit_ship_interval),
            SETTING_AUDIT_CHECKPOINT_INTERVAL => d(self.audit_checkpoint_interval),
            SETTING_AUDIT_HOST_DEAD_AFTER => d(self.audit_host_dead_after),
            SETTING_AUDIT_QUARANTINE_RETENTION => d(self.audit_quarantine_retention),
            SETTING_AUDIT_QUARANTINE_HOST_QUOTA => n(self.audit_quarantine_host_quota),
            SETTING_AUDIT_QUARANTINE_QUOTA => n(self.audit_quarantine_quota),
            SETTING_INVENTORY_REPORT_INTERVAL => d(self.inventory_report_interval),
            SETTING_INVENTORY_HOST_DEAD_AFTER => d(self.inventory_host_dead_after),
            SETTING_ASSURANCE_PROFILE => Some(self.assurance_profile.as_str().to_owned()),
            SETTING_ASSURANCE_ADDED_CONTROLS => {
                list(self.assurance_added.iter().map(ToString::to_string))
            }
            SETTING_MEMBERSHIP_APPRAISAL_CONTROLS => list(
                self.membership_appraisal_controls
                    .iter()
                    .map(|(control, class)| format!("{control}={class}")),
            ),
            SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING => d(self.membership_appraisal_max_binding),
            SETTING_SECRETS_PROVIDER => Some(self.secrets_provider.as_str().to_owned()),
            SETTING_SECRETS_DIRECTORY => Some(self.secrets_directory().display().to_string()),
            SETTING_SECRETS_ENV_PREFIX => Some(self.secrets_env_prefix.clone()),
            SETTING_SECRETS_COORDINATOR_ROOT_REF => self
                .secrets_coordinator_root_ref
                .as_ref()
                .map(|reference| reference.name().to_owned()),
            SETTING_SECRETS_ZONE_KEY_VERSION => Some(self.secrets_zone_key_version.clone()),
            SETTING_AUDIT_PSEUDONYM_ENABLED => b(self.audit_pseudonym_enabled),
            SETTING_AUDIT_PSEUDONYM_KEY_REF => self
                .audit_pseudonym_key_ref
                .as_ref()
                .map(|r| r.name().to_owned()),
            SETTING_AUDIT_PSEUDONYM_KEY_VERSION => Some(self.audit_pseudonym_key_version.clone()),
            SETTING_AUDIT_SINK => Some(self.audit_destination.as_str().to_owned()),
            SETTING_AUDIT_DIRECTORY => Some(self.audit_directory().display().to_string()),
            SETTING_AUDIT_RETENTION => d(self.audit_retention),
            SETTING_AUDIT_RETENTION_SECURITY => self.audit_retention_security.and_then(d),
            SETTING_AUDIT_CHECKPOINTS_MAX_LAG => d(self.audit_checkpoints_max_lag),
            SETTING_STREAM_CURSOR_TTL => d(self.stream_cursor_ttl),
            SETTING_DUAL_CONTROL_APPROVAL_TTL => d(self.dual_control_approval_ttl),
            SETTING_STREAM_ACKNOWLEDGED_RETENTION => d(self.stream_acknowledged_retention),
            SETTING_BACKUP_RECOVERY_KEY_ID => self.backup_recovery_key_id.clone(),
            SETTING_BACKUP_ENCRYPTION_PROFILE => self.backup_encryption_profile.clone(),
            SETTING_BACKUP_RECOVERY_KEY => self
                .backup_recovery_key
                .as_ref()
                .map(|reference| reference.name().to_owned()),
            SETTING_BACKUP_RETENTION => self.backup_retention.and_then(d),
            SETTING_BACKUP_DESTRUCTION => self.backup_destruction.clone(),
            SETTING_AUDIT_REFUSALS => b(self.audit_refusals),
            SETTING_NOTP_MAX_BATCH_BYTES => n(self.notp_max_batch_bytes),
            SETTING_NOTP_MAX_BATCH_OBJECTS => n(self.notp_max_batch_objects),
            SETTING_NOTP_MAX_PUSH_OBJECTS => n(self.notp_max_push_objects),
            SETTING_NOTP_MAX_PUSH_BYTES => n(self.notp_max_push_bytes),
            SETTING_NOTP_LEDGER_QUOTA_BYTES => n(self.notp_ledger_quota_bytes),
            SETTING_NOTP_TRANSFER_TTL => d(self.notp_transfer_ttl),
            SETTING_NOTP_COMPRESSION => b(self.notp_compression),
            SETTING_MIRRORS_ENABLED => b(self.mirrors_enabled),
            SETTING_MIRRORS_READY_WITHOUT_MIRRORS => b(self.mirrors_ready_without_mirrors),
            SETTING_MIRRORS_INTERVAL => d(self.mirrors_interval),
            SETTING_MIRRORS_TIMEOUT => d(self.mirrors_timeout),
            SETTING_MIRRORS_PARALLELISM => n(self.mirrors_parallelism),
            SETTING_MIRRORS_JITTER => n(self.mirrors_jitter),
            SETTING_MIRRORS_STALE_AFTER => self.mirrors_stale_after.and_then(d),
            SETTING_MIRRORS_EXPIRE_AFTER => self.mirrors_expire_after.and_then(d),
            SETTING_MIRRORS_REAP_GRACE => d(self.mirrors_reap_grace),
            SETTING_MIRRORS_REVOCATION_OBJECTIVE => self.mirrors_revocation_objective.and_then(d),
            SETTING_GC_ENABLED => b(self.gc_enabled),
            SETTING_GC_INTERVAL => d(self.gc_interval),
            SETTING_GC_GRACE => d(self.gc_grace),
            SETTING_GC_MAX_REMOVALS => Some(self.gc_max_removals.to_string()),
            SETTING_STORAGE_BACKEND => Some(self.storage_backend.as_str().to_owned()),
            SETTING_STORAGE_POSTGRESQL_HOST => self.storage_connection.postgresql_host.clone(),
            SETTING_STORAGE_POSTGRESQL_PORT => {
                Some(self.storage_connection.postgresql_port().to_string())
            }
            SETTING_STORAGE_POSTGRESQL_DATABASE => {
                self.storage_connection.postgresql_database.clone()
            }
            SETTING_STORAGE_POSTGRESQL_USER => self.storage_connection.postgresql_user.clone(),
            SETTING_STORAGE_POSTGRESQL_PASSWORD_REF => self
                .storage_connection
                .postgresql_password_ref
                .as_ref()
                .map(|reference| reference.name().to_owned()),
            SETTING_STORAGE_POSTGRESQL_SCHEMA => self.storage_connection.postgresql_schema.clone(),
            SETTING_STORAGE_POSTGRESQL_CA => self
                .storage_postgresql_ca()
                .map(|path| path.display().to_string()),
            SETTING_STORAGE_POSTGRESQL_POOL => {
                Some(self.storage_connection.postgresql_pool().to_string())
            }
            SETTING_STORAGE_POSTGRESQL_TLS => Some(
                if self.storage_connection.postgresql_tls {
                    "verified"
                } else {
                    "disabled"
                }
                .to_owned(),
            ),
            SETTING_STORAGE_S3_ENDPOINT => self.storage_connection.s3_endpoint.clone(),
            SETTING_STORAGE_S3_REGION => self.storage_connection.s3_region.clone(),
            SETTING_STORAGE_S3_BUCKET => self.storage_connection.s3_bucket.clone(),
            SETTING_STORAGE_S3_PREFIX => self.storage_connection.s3_prefix.clone(),
            SETTING_STORAGE_S3_ACCESS_KEY => self.storage_connection.s3_access_key.clone(),
            SETTING_STORAGE_S3_SECRET_REF => self
                .storage_connection
                .s3_secret_ref
                .as_ref()
                .map(|reference| reference.name().to_owned()),
            SETTING_STORAGE_S3_SESSION_TOKEN_REF => self
                .storage_connection
                .s3_session_token_ref
                .as_ref()
                .map(|reference| reference.name().to_owned()),
            SETTING_STORAGE_S3_CA => self.storage_s3_ca().map(|path| path.display().to_string()),
            SETTING_STORAGE_S3_ENCRYPTION => Some(self.storage_connection.s3_encryption.clone()),
            SETTING_AUTHZ_CACHE_PARTITIONS => n(self.authz_cache_partitions),
            SETTING_AUTHZ_CACHE_BYTES => n(self.authz_cache_bytes),
            SETTING_AUTHZ_CACHE_ZONE_PARTITIONS => n(self.authz_cache_zone_partitions()),
            SETTING_AUTHZ_CACHE_ZONE_BYTES => n(self.authz_cache_zone_bytes()),
            SETTING_AUTHZ_MAX_EVALUATIONS => n(self.authz_max_evaluations),
            SETTING_AUTHZ_QUARANTINE_OVERRUNS => Some(self.authz_quarantine_overruns.to_string()),
            SETTING_AUTHZ_QUARANTINE_COOLDOWN => d(self.authz_quarantine_cooldown),
            SETTING_MAX_BLOCKING => n(self.max_blocking),
            SETTING_EVALUATION_CONCURRENCY => n(self.evaluation_concurrency()),
            SETTING_EVALUATION_QUEUE => n(self.evaluation_queue),
            SETTING_LOG_ENABLED => b(self.log_enabled),
            SETTING_LOG_MODE => Some(self.log_mode().as_str().to_owned()),
            SETTING_LOG_SPOOL_DIRECTORY => Some(self.log_spool_directory.clone()),
            SETTING_LOG_SPOOL_BYTES => n(self.log_spool_bytes),
            SETTING_LOG_SPOOL_AGE => d(self.log_spool_age),
            SETTING_LOG_ON_FULL => Some("closed".to_owned()),
            SETTING_LOG_SAMPLE_PERMITS => n(self.log_sample_permits),
            SETTING_RESPONSE_SIGNING_ENABLED => b(self.response_signing_enabled()),
            SETTING_RESPONSE_SIGNING_VALIDITY => d(self.response_signing_validity),
            SETTING_RESPONSE_SIGNING_CLOCK_SKEW => d(self.response_signing_clock_skew),
            SETTING_EVENTS_ENABLED => b(self.events_enabled),
            SETTING_EVENTS_DIRECTORY => Some(self.events_directory().display().to_string()),
            SETTING_EVENTS_MAX_BYTES => n(self.events_max_bytes),
            SETTING_EVENTS_SEGMENT_BYTES => n(self.events_segment_bytes),
            SETTING_EVENTS_MAX_RECORD_BYTES => n(self.events_max_record_bytes),
            SETTING_EVENTS_RETENTION_MINIMUM => d(self.events_retention_minimum),
            SETTING_EVENTS_ALLOWED_LATENESS => d(self.events_allowed_lateness),
            SETTING_EVENTS_CLOCK_SKEW => d(self.events_clock_skew),
            SETTING_EVENTS_GROUP_COMMIT_DELAY => d(self.events_group_commit_delay),
            SETTING_EVENTS_WARM_BYTES => n(self.events_warm_bytes),
            SETTING_EVENTS_WARM_ZONE_BYTES => n(self.events_warm_zone_bytes()),
            SETTING_EVENTS_WARM_PARTITION_BYTES => n(self.events_warm_partition_bytes()),
            SETTING_EVENTS_REPLAY_MAX_RECORDS => n(self.events_replay_max_records),
            SETTING_EVENTS_REPLAY_MAX_BYTES => n(self.events_replay_max_bytes),
            SETTING_EVENTS_REPLAY_TIMEOUT => d(self.events_replay_timeout),
            SETTING_EVENTS_REPLAY_CONCURRENCY => n(self.events_replay_concurrency),
            SETTING_EVENTS_REPLAY_PREWARM => n(self.events_replay_prewarm),
            SETTING_EVENTS_PULL_MODE => Some(self.events_pull_mode.as_str().to_owned()),
            SETTING_EVENTS_PULL_MAX_STALENESS => d(self.events_pull_max_staleness),
            SETTING_EXPERIMENTAL_DOGWOOD => b(self.experimental_dogwood()),
            SETTING_DECISION_STORE_ENABLED => b(self.decision_store_enabled),
            SETTING_DECISION_STORE_DIRECTORY => Some(self.decision_store_directory.clone()),
            SETTING_DECISION_STORE_RETENTION => d(self.decision_store_retention),
            SETTING_EVENT_STORE_ENABLED => b(self.event_store_enabled),
            SETTING_EVENT_STORE_DIRECTORY => {
                Some(self.event_store_directory().display().to_string())
            }
            SETTING_EVENT_STORE_RETENTION => d(self.event_store_retention),
            SETTING_KEYS_ENABLED => b(self.keys_enabled),
            SETTING_KEYS_DIRECTORY => Some(self.keys_directory().display().to_string()),
            SETTING_CONTROL_KEYS_ENABLED => b(self.control_signing_keys_enabled()),
            SETTING_CONTROL_KEYS_DIRECTORY => {
                Some(self.control_signing_keys_directory().display().to_string())
            }
            SETTING_DATA_KEYS_ENABLED => b(self.data_signing_keys_enabled()),
            SETTING_DATA_KEYS_DIRECTORY => {
                Some(self.data_signing_keys_directory().display().to_string())
            }
            SETTING_KEYS_PUBLISH_AHEAD => d(self.keys_publish_ahead),
            SETTING_KEYS_ROTATE_EVERY => d(self.keys_rotate_every),
            SETTING_KEYS_RETAIN => d(self.keys_retain),
            SETTING_KEYS_MAINTENANCE_INTERVAL => d(self.keys_maintenance_interval),
            SETTING_KEYS_CUSTODY => Some(self.keys_custody().as_str().to_owned()),
            SETTING_KEYS_IDENTITY_CUSTODY => {
                Some(self.keys_custody_of("host.identity").as_str().to_owned())
            }
            SETTING_KEYS_OPERATIONS_CUSTODY => {
                Some(self.keys_custody_of("host.operations").as_str().to_owned())
            }
            SETTING_KEYS_TOKENS_CUSTODY => {
                Some(self.keys_custody_of("authority.tokens").as_str().to_owned())
            }
            SETTING_KEYS_KEK_PROVIDER => Some(self.keys_kek_provider.as_str().to_owned()),
            SETTING_KEYS_KEK_REF => self.keys_kek_ref.as_ref().map(|r| r.name().to_owned()),
            SETTING_KEYS_KEK_VERSION => Some(self.keys_kek_version.clone()),
            SETTING_KEYS_PREVIOUS_KEK_REF => self
                .keys_previous_kek_ref
                .as_ref()
                .map(|r| r.name().to_owned()),
            SETTING_KEYS_PREVIOUS_KEK_VERSION => self.keys_previous_kek_version.clone(),
            SETTING_KEYS_KMS_ADDRESS => self.keys_kms_address.clone(),
            SETTING_KEYS_KMS_MOUNT => Some(self.keys_kms_mount.clone()),
            SETTING_KEYS_KMS_TOKEN_REF => self
                .keys_kms_token_ref
                .as_ref()
                .map(|r| r.name().to_owned()),
            SETTING_KEYS_KMS_CA => self.keys_kms_ca().map(|path| path.display().to_string()),
            SETTING_KEYS_PKCS11_MODULE => self.keys_pkcs11_module.clone(),
            SETTING_KEYS_PKCS11_TOKEN_LABEL => self.keys_pkcs11_token_label.clone(),
            SETTING_KEYS_PKCS11_PIN_REF => self
                .keys_pkcs11_pin_ref
                .as_ref()
                .map(|r| r.name().to_owned()),
            SETTING_OTEL_ENABLED => b(self.otel_enabled),
            SETTING_OTEL_ENDPOINT => Some(self.otel_endpoint.clone()),
            SETTING_OTEL_SAMPLE_RATE => n(self.otel_sample_rate),
            _ => self.declared_values.get(key).cloned(),
        }
    }

    /// Refuses an environment variable that looks like a setting and is not one (WP-2.9, owner
    /// decision of 2026-10-07): a typo or a retired name fails startup by name instead of being
    /// ignored. The image's build variables are not settings and pass, and so do the variables the
    /// `environment` secret provider resolves, under the server's prefix or a realm's, and the
    /// variables Permguard's own clients read ([`CLIENT_VARIABLES`]): call it once the realms are
    /// attached.
    pub fn check_environment<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Result<()> {
        let secret_prefixes: Vec<String> = std::iter::once(self.secrets_env_prefix())
            .chain(self.realms.iter().map(RealmConfig::secrets_env_prefix))
            .map(|prefix| format!("{prefix}_"))
            .collect();
        for name in names {
            if !name.starts_with("PERMGUARD_")
                || BUILD_VARIABLES
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
                || secret_prefixes
                    .iter()
                    .any(|prefix| name.starts_with(prefix.as_str()))
                || experimental_setting_name(name).is_some()
                || is_known_setting(name, &self.declared)
                || CLIENT_VARIABLES.contains(&name)
            {
                continue;
            }
            if let Some(listener) = name.strip_suffix("_ADVERTISED_URL") {
                bail!(
                    "the environment sets `{name}`, which is not a setting: where a listener is \
                     reached from outside is `{listener}_PUBLIC_URL`, its `public_url`"
                );
            }
            bail!(
                "the environment sets `{name}`, which is not a setting of this build: a misspelt or \
                 retired name would otherwise be ignored without a word"
            );
        }
        Ok(())
    }

    /// Every setting this build reads that a layer supplied, with the layer it came from: the
    /// effective configuration as the Host API reports it, values included. A pair no setting
    /// reads — the rest of the process environment — is not here. The caller masks what is secret.
    pub fn supplied_settings(&self) -> impl Iterator<Item = (&str, &str, SettingOrigin)> {
        self.origins
            .iter()
            .map(|(key, (value, origin))| (key.as_str(), value.as_str(), *origin))
    }

    /// The listen addresses the assembled config actually declares, labelled for diagnostics.
    fn declared_addresses(&self) -> Result<Vec<(String, &str)>> {
        let mut addresses = [
            ("public.http", self.public_http_addr()),
            ("public.grpc", self.public_grpc_addr()),
            ("telemetry", self.telemetry_addr()),
            ("admin", self.admin_addr()),
        ]
        .into_iter()
        .filter_map(|(label, addr)| addr.map(|addr| (label.to_owned(), addr)))
        .collect::<Vec<_>>();

        addresses.extend(self.declared_extra_addresses()?);

        Ok(addresses)
    }

    fn declared_extra_addresses(&self) -> Result<Vec<(String, &str)>> {
        let mut addresses = Vec::new();

        for (key, value) in &self.declared_values {
            if !is_declared_listen_address(key) {
                continue;
            }

            let enabled_key = format!("{}_ENABLED", key.trim_end_matches("_ADDR"));
            if let Some(enabled) = self.declared_values.get(&enabled_key)
                && !parse_bool(enabled).with_context(|| format!("reading {enabled_key}"))?
            {
                continue;
            }

            addresses.push((setting_label(key), value.as_str()));
        }

        Ok(addresses)
    }

    /// `host.join` (TD-5): what one layer states of it, each part over what an earlier layer said.
    fn apply_host_join(&mut self, settings: &BTreeMap<String, String>) {
        let text = |key: &str| {
            settings
                .get(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let parts = &mut self.host_join_parts;
        if let Some(file) = text(SETTING_HOST_JOIN_INVITATION_FILE) {
            parts.invitation_file = Some(file);
        }
        if let Some(pin) = text(SETTING_HOST_JOIN_PIN_FINGERPRINT) {
            parts.pin_fingerprint = Some(pin);
        }
        if let Some(name) = text(SETTING_HOST_JOIN_NAME) {
            parts.name = Some(name);
        }
        if let Some(groups) = text(SETTING_HOST_JOIN_GROUPS) {
            parts.groups = groups
                .split([',', '\n'])
                .map(str::trim)
                .filter(|group| !group.is_empty())
                .map(str::to_owned)
                .collect();
        }
    }

    /// `host.join` once every layer applied: the invitation file and the coordinator's pin, both
    /// or neither, the name and groups only beside them.
    fn check_host_join(&mut self) -> Result<()> {
        let parts = self.host_join_parts.clone();
        match (parts.invitation_file, parts.pin_fingerprint) {
            (None, None) if parts.name.is_none() && parts.groups.is_empty() => {}
            (None, None) => bail!(
                "{SETTING_HOST_JOIN_NAME} and {SETTING_HOST_JOIN_GROUPS} are a join's: name its \
                 invitation file and its coordinator's pin too"
            ),
            (Some(file), Some(pin)) => {
                let digest = pin.strip_prefix("sha256:").unwrap_or_default();
                if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    bail!(
                        "{SETTING_HOST_JOIN_PIN_FINGERPRINT} is the coordinator's fingerprint, \
                         `sha256:<64 hex>`"
                    );
                }
                // A member's name and groups as a membership records them: each 1 to 63 of
                // a-z, 0-9, `-`, `_`, `.`; the groups sorted, each once. Refused at start, never
                // at the first join.
                let valid = |name: &str| {
                    (1..=63).contains(&name.len())
                        && name.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'-' | b'_' | b'.')
                        })
                };
                if let Some(name) = parts.name.as_deref().filter(|name| !valid(name)) {
                    bail!(
                        "{SETTING_HOST_JOIN_NAME} `{name}` is not a member name: 1 to 63 of a-z, \
                         0-9, `-`, `_`, `.`"
                    );
                }
                let mut groups = parts.groups;
                if let Some(group) = groups.iter().find(|group| !valid(group)) {
                    bail!(
                        "{SETTING_HOST_JOIN_GROUPS} names `{group}`, not a group name: 1 to 63 of \
                         a-z, 0-9, `-`, `_`, `.`"
                    );
                }
                groups.sort();
                groups.dedup();
                if groups.len() > HOST_JOIN_MAX_GROUPS {
                    bail!(
                        "{SETTING_HOST_JOIN_GROUPS} names a member's groups: at most \
                         {HOST_JOIN_MAX_GROUPS}"
                    );
                }
                self.host_join = Some(HostJoin {
                    invitation_files: file
                        .split([',', '\n'])
                        .map(str::trim)
                        .filter(|file| !file.is_empty())
                        .map(PathBuf::from)
                        .collect(),
                    pin_fingerprint: pin.to_ascii_lowercase(),
                    name: parts.name,
                    groups,
                });
            }
            (Some(_), None) => bail!(
                "a join from {SETTING_HOST_JOIN_INVITATION_FILE} pins its coordinator: set \
                 {SETTING_HOST_JOIN_PIN_FINGERPRINT}, stated apart from the invitation"
            ),
            (None, Some(_)) => bail!(
                "{SETTING_HOST_JOIN_PIN_FINGERPRINT} pins a join: name its invitation in \
                 {SETTING_HOST_JOIN_INVITATION_FILE}"
            ),
        }
        Ok(())
    }

    fn apply_build_settings(&mut self, build_settings: BuildSettings) {
        self.version = build_settings.version.to_owned();
        self.commit = build_settings.commit.to_owned();
        self.copyright_year = build_settings.copyright_year.to_owned();
        self.copyright_holder = build_settings.copyright_holder.to_owned();
    }

    fn apply_pairs<I>(&mut self, inputs: I) -> Result<()>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        // An empty value means the setting was not supplied. Every tool that composes an environment
        // — a shell, a Taskfile, a container runtime, a Kubernetes manifest — expresses "leave this
        // alone" by setting the variable to nothing, and reading that as a configured empty path is
        // how a deployment ends up refusing to start over a certificate nobody asked for.
        //
        // Whitespace is *not* empty: `"   "` as an address is a typo, and silently treating it as
        // absent would hide the typo instead of reporting it.
        let settings: BTreeMap<String, String> = inputs
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .collect();

        if let Some(value) = settings.get(SETTING_VERSION) {
            self.version.clone_from(value);
        }

        if let Some(value) = settings.get(SETTING_COPYRIGHT_YEAR) {
            self.copyright_year.clone_from(value);
        }

        if let Some(value) = settings.get(SETTING_COPYRIGHT_HOLDER) {
            self.copyright_holder.clone_from(value);
        }

        if let Some(value) = settings.get(SETTING_WORKING_DIR) {
            self.working_dir = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_AUTOGENERATE) {
            self.autogenerate =
                parse_bool(value).with_context(|| format!("reading {SETTING_AUTOGENERATE}"))?;
        }

        if let Some(value) = settings.get(SETTING_DEVELOPMENT_MODE) {
            self.development_mode =
                parse_bool(value).with_context(|| format!("reading {SETTING_DEVELOPMENT_MODE}"))?;
        }

        if let Some(value) = settings.get(SETTING_ISSUER) {
            self.issuer = Some(value.trim_end_matches('/').to_owned());
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_PATH_PREFIX) {
            self.public_path_prefix = value.trim_end_matches('/').to_owned();
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_HTTP_ENABLED) {
            self.public_http_enabled = parse_bool(value)
                .with_context(|| format!("reading {SETTING_PUBLIC_HTTP_ENABLED}"))?;
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_HTTP_ADDR) {
            self.public_http_addr = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_GRPC_ENABLED) {
            self.public_grpc_enabled = parse_bool(value)
                .with_context(|| format!("reading {SETTING_PUBLIC_GRPC_ENABLED}"))?;
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_GRPC_ADDR) {
            self.public_grpc_addr = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_TELEMETRY_ADDR) {
            self.telemetry_addr = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_TELEMETRY_PUBLIC_URL) {
            self.telemetry_public_url = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_ADMIN_PUBLIC_URL) {
            self.admin_public_url = Some(value.clone());
        }

        self.apply_host_join(&settings);

        if let Some(value) = settings.get(SETTING_HOST_IDENTITY_SUITE) {
            self.host_identity_suite = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_HOST_IDENTITY_WITNESS) {
            self.host_identity_witness = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_HOST_IDENTITY_WITNESS_FILE) {
            self.host_identity_witness_file = Some(PathBuf::from(value.trim()));
        }

        if let Some(value) = settings.get(SETTING_ADMIN_ADDR) {
            self.admin_addr = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_HOST_PEERS) {
            self.host_peers = value
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::parse)
                .collect::<Result<_>>()
                .with_context(|| format!("reading {SETTING_HOST_PEERS}"))?;
        }

        if let Some(value) = settings.get(SETTING_HOST_COORDINATOR_ENDPOINTS) {
            self.host_coordinator_endpoints = value
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::parse)
                .collect::<Result<_>>()
                .with_context(|| format!("reading {SETTING_HOST_COORDINATOR_ENDPOINTS}"))?;
        }

        if let Some(value) = settings.get(SETTING_ADMIN_PEER_SESSIONS) {
            self.admin_peer_sessions = Some(
                value
                    .parse()
                    .with_context(|| format!("reading {SETTING_ADMIN_PEER_SESSIONS}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_DISCLOSE_BUILD) {
            self.disclose_build = parse_bool(value)
                .with_context(|| format!("reading {SETTING_PUBLIC_DISCLOSE_BUILD}"))?;
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM) {
            self.public_tls_terminated_upstream = parse_bool(value)
                .with_context(|| format!("reading {SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM}"))?;
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_TRUSTED_PROXIES) {
            self.public_trusted_proxies = crate::proxies::TrustedProxies::parse(value)
                .map_err(|error| anyhow!(error))
                .with_context(|| format!("reading {SETTING_PUBLIC_TRUSTED_PROXIES}"))?;
        }

        if let Some(value) = settings.get(SETTING_PUBLIC_ERROR_DETAIL) {
            self.error_detail = Some(value.parse().map_err(|error: String| anyhow!(error))?);
        }

        if let Some(value) = settings.get(SETTING_ADMIN_ALLOW) {
            self.admin_allow =
                parse_allowed(value).with_context(|| format!("reading {SETTING_ADMIN_ALLOW}"))?;
        }

        if let Some(value) = settings.get(SETTING_LOG_LEVEL) {
            self.log_level = value
                .parse()
                .with_context(|| format!("reading {SETTING_LOG_LEVEL}"))?;
        }

        if let Some(value) = settings.get(SETTING_LOG_FORMAT) {
            self.log_format = value
                .parse()
                .with_context(|| format!("reading {SETTING_LOG_FORMAT}"))?;
        }

        self.public_tls = tls_of(
            &settings,
            SETTING_PUBLIC_TLS_CERT,
            SETTING_PUBLIC_TLS_KEY,
            TlsKeys {
                client_ca: Some(SETTING_PUBLIC_TLS_CLIENT_CA),
                client_auth: Some(SETTING_PUBLIC_TLS_CLIENT_AUTH),
                crl: Some(SETTING_PUBLIC_TLS_CRL),
                allow: Some(SETTING_PUBLIC_TLS_ALLOW),
                min_version: SETTING_PUBLIC_TLS_MIN_VERSION,
            },
        )?;

        self.admin_tls = tls_of(
            &settings,
            SETTING_ADMIN_TLS_CERT,
            SETTING_ADMIN_TLS_KEY,
            TlsKeys {
                client_ca: Some(SETTING_ADMIN_TLS_CLIENT_CA),
                client_auth: Some(SETTING_ADMIN_TLS_CLIENT_AUTH),
                crl: Some(SETTING_ADMIN_TLS_CRL),
                // The administrative surface's peers are `admin.allow`, kept beside its address
                // rather than inside its TLS block.
                allow: None,
                min_version: SETTING_ADMIN_TLS_MIN_VERSION,
            },
        )?;

        self.telemetry_tls = tls_of(
            &settings,
            SETTING_TELEMETRY_TLS_CERT,
            SETTING_TELEMETRY_TLS_KEY,
            TlsKeys {
                // Telemetry never demands a certificate, so there is neither an authority to name
                // nor a list to check against.
                client_ca: None,
                client_auth: None,
                crl: None,
                allow: None,
                min_version: SETTING_TELEMETRY_TLS_MIN_VERSION,
            },
        )?;

        if let Some(value) = settings.get(SETTING_TLS_RELOAD) {
            self.tls_reload =
                parse_bool(value).with_context(|| format!("reading {SETTING_TLS_RELOAD}"))?;
        }

        if let Some(value) = settings.get(SETTING_TLS_RELOAD_INTERVAL) {
            self.tls_reload_interval = parse_duration(value)
                .with_context(|| format!("reading {SETTING_TLS_RELOAD_INTERVAL}"))?;
        }

        if let Some(value) = settings.get(SETTING_LIMITS_CONNECTIONS) {
            self.limits = self.limits.clone().with_connections(
                parse_count(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_CONNECTIONS}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_LIMITS_CONNECTIONS_PER_PEER) {
            // `parse_count` refuses zero because a pool of zero accepts nothing; here zero is the
            // documented way to switch the bound off, so it is read as a plain number.
            let count: u32 = value.trim().parse().map_err(|_| {
                anyhow!("reading {SETTING_LIMITS_CONNECTIONS_PER_PEER}: `{value}` is not a count")
            })?;

            self.limits = self.limits.clone().with_connections_per_peer(count);
        }

        if let Some(value) = settings.get(SETTING_LIMITS_PEER_EXEMPT) {
            let exempt = value
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(|entry| {
                    entry
                        .parse::<PeerBlock>()
                        .map_err(|error| anyhow!("reading {SETTING_LIMITS_PEER_EXEMPT}: {error}"))
                })
                .collect::<Result<Vec<_>>>()?;

            self.limits = self.limits.clone().with_peer_exempt(exempt);
        }

        if let Some(value) = settings.get(SETTING_LIMITS_CONNECTION_LIFETIME) {
            let lifetime = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_LIMITS_CONNECTION_LIFETIME}"))?;

            self.limits = self
                .limits
                .clone()
                .with_connection_lifetime((!lifetime.is_zero()).then_some(lifetime));
        }

        if let Some(value) = settings.get(SETTING_LIMITS_WRITE_STALL_TIMEOUT) {
            self.limits =
                self.limits
                    .clone()
                    .with_write_stall_timeout(parse_duration(value).with_context(|| {
                        format!("reading {SETTING_LIMITS_WRITE_STALL_TIMEOUT}")
                    })?);
        }

        if let Some(value) = settings.get(SETTING_LIMITS_CONCURRENT_REQUESTS) {
            self.limits =
                self.limits
                    .clone()
                    .with_concurrent_requests(parse_count(value).with_context(|| {
                        format!("reading {SETTING_LIMITS_CONCURRENT_REQUESTS}")
                    })?);
        }

        if let Some(value) = settings.get(SETTING_LIMITS_REQUEST_TIMEOUT) {
            self.limits = self.limits.clone().with_request_timeout(
                parse_duration(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_REQUEST_TIMEOUT}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_LIMITS_HANDSHAKE_TIMEOUT) {
            self.limits = self.limits.clone().with_handshake_timeout(
                parse_duration(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_HANDSHAKE_TIMEOUT}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_LIMITS_HEADER_TIMEOUT) {
            self.limits = self.limits.clone().with_header_timeout(
                parse_duration(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_HEADER_TIMEOUT}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_LIMITS_HEADER_BYTES) {
            let bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_LIMITS_HEADER_BYTES}"))?
                as usize;
            if bytes < crate::limits::MIN_HEADER_BYTES {
                bail!(
                    "reading {SETTING_LIMITS_HEADER_BYTES}: `{value}` is below {} bytes (8k), the \
                     smallest request head the HTTP/1 server can be bounded to",
                    crate::limits::MIN_HEADER_BYTES
                );
            }
            self.limits = self.limits.clone().with_header_bytes(bytes);
        }

        if let Some(value) = settings.get(SETTING_LIMITS_HEADER_FIELDS) {
            self.limits = self.limits.clone().with_header_fields(
                parse_count(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_HEADER_FIELDS}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_LIMITS_BODY_BYTES) {
            self.limits = self.limits.clone().with_body_bytes(
                parse_bytes(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_BODY_BYTES}"))?
                    as usize,
            );
        }

        if let Some(value) = settings.get(SETTING_LIMITS_INFLIGHT_BODY_BYTES) {
            self.limits = self.limits.clone().with_inflight_body_bytes(
                parse_bytes(value)
                    .with_context(|| format!("reading {SETTING_LIMITS_INFLIGHT_BODY_BYTES}"))?
                    as usize,
            );
        }

        if let Some(value) = settings.get(SETTING_SHUTDOWN_TIMEOUT) {
            self.shutdown_timeout = parse_duration(value)
                .with_context(|| format!("reading {SETTING_SHUTDOWN_TIMEOUT}"))?;
        }

        if let Some(value) = settings.get(SETTING_ASSURANCE_PROFILE) {
            self.assurance_profile = value
                .parse()
                .map_err(|error: String| anyhow!(error))
                .with_context(|| format!("reading {SETTING_ASSURANCE_PROFILE}"))?;
        }

        if let Some(value) = settings.get(SETTING_ASSURANCE_ADDED_CONTROLS) {
            self.assurance_added = value
                .split([',', '\n'])
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(|name| name.parse().map_err(|error: String| anyhow!(error)))
                .collect::<Result<_>>()
                .with_context(|| format!("reading {SETTING_ASSURANCE_ADDED_CONTROLS}"))?;
        }

        if let Some(value) = settings.get(SETTING_SHUTDOWN_DRAIN_TIMEOUT) {
            self.shutdown_drain_timeout = parse_duration(value)
                .with_context(|| format!("reading {SETTING_SHUTDOWN_DRAIN_TIMEOUT}"))?;
        }

        if let Some(value) = settings.get(SETTING_STREAM_SHIP_LINGER) {
            self.ship_linger = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_STREAM_SHIP_LINGER}"))?;
            if self.ship_linger > MAX_SHIP_LINGER {
                bail!(
                    "reading {SETTING_STREAM_SHIP_LINGER}: a linger of {:?} holds every \
                     record back longer than the freshness it serves; at most 5s",
                    self.ship_linger
                );
            }
        }

        if let Some(value) = settings.get(SETTING_SHUTDOWN_DEREGISTER_DELAY) {
            self.shutdown_deregister_delay = parse_duration(value)
                .with_context(|| format!("reading {SETTING_SHUTDOWN_DEREGISTER_DELAY}"))?;
        }

        if let Some(value) = settings.get(SETTING_SHUTDOWN_RECOVER_DRAIN) {
            self.shutdown_recover_drain = parse_bool(value)
                .with_context(|| format!("reading {SETTING_SHUTDOWN_RECOVER_DRAIN}"))?;
        }

        if let Some(value) = settings.get(SETTING_MEMBERSHIP_APPRAISAL_CONTROLS) {
            let mut controls = BTreeMap::new();
            for pair in value
                .split([',', '\n'])
                .map(str::trim)
                .filter(|pair| !pair.is_empty())
            {
                let (control, class) = pair
                    .split_once('=')
                    .ok_or_else(|| anyhow!("`{pair}` is not `control=class`"))
                    .and_then(|(control, class)| {
                        Ok((
                            control.parse().map_err(|error: String| anyhow!(error))?,
                            class.parse().map_err(|error: String| anyhow!(error))?,
                        ))
                    })
                    .with_context(|| format!("reading {SETTING_MEMBERSHIP_APPRAISAL_CONTROLS}"))?;
                if controls.insert(control, class).is_some() {
                    bail!("{SETTING_MEMBERSHIP_APPRAISAL_CONTROLS} names `{control}` twice");
                }
            }
            self.membership_appraisal_controls = controls;
        }

        if let Some(value) = settings.get(SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING) {
            // A zero is refused by the reading: a binding that expired when issued serves nothing.
            let longest = parse_duration(value)
                .with_context(|| format!("reading {SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING}"))?;
            // At most a year, as a manifest lasts (owner decision of 2026-10-10).
            if longest > MAX_MEMBERSHIP_APPRAISAL_MAX_BINDING {
                bail!(
                    "{SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING} is longer than 365 days: an \
                     assurance binding is appraised again at least once a year"
                );
            }
            self.membership_appraisal_max_binding = longest;
        }

        if let Some(value) = settings.get(SETTING_TIME_MAX_CLOCK_SKEW) {
            let skew = parse_duration(value)
                .with_context(|| format!("reading {SETTING_TIME_MAX_CLOCK_SKEW}"))?;
            if skew.is_zero() {
                bail!(
                    "{SETTING_TIME_MAX_CLOCK_SKEW} is zero: every reading of the wall clock would \
                     be an anomaly"
                );
            }
            self.time_max_clock_skew = skew;
        }

        self.apply_platform(&settings)?;

        if let Some(value) = settings.get(SETTING_PEER_ADDR) {
            check_listen_address(value).with_context(|| format!("reading {SETTING_PEER_ADDR}"))?;
            self.peer_addr = Some(value.trim().to_owned());
        }
        if let Some(value) = settings.get(SETTING_PEER_PUBLIC_URL) {
            crate::authz::check_service_url(value.trim(), false)
                .map_err(|why| anyhow!("reading {SETTING_PEER_PUBLIC_URL}: {why}"))?;
            self.peer_public_url = Some(value.trim().to_owned());
        }

        for (key, held) in [
            (SETTING_REVOCATION_REFRESH, &mut self.revocation_refresh),
            (
                SETTING_REVOCATION_MAX_STALENESS,
                &mut self.revocation_max_staleness,
            ),
            (SETTING_DPOP_NONCE_LIFETIME, &mut self.dpop_nonce_lifetime),
            (
                SETTING_TENANTS_FENCE_ACK_TIMEOUT,
                &mut self.tenants_fence_ack_timeout,
            ),
            (SETTING_AUDIT_SHIP_INTERVAL, &mut self.audit_ship_interval),
            (
                SETTING_AUDIT_CHECKPOINT_INTERVAL,
                &mut self.audit_checkpoint_interval,
            ),
            (
                SETTING_AUDIT_HOST_DEAD_AFTER,
                &mut self.audit_host_dead_after,
            ),
            (
                SETTING_AUDIT_QUARANTINE_RETENTION,
                &mut self.audit_quarantine_retention,
            ),
            (
                SETTING_INVENTORY_REPORT_INTERVAL,
                &mut self.inventory_report_interval,
            ),
            (
                SETTING_INVENTORY_HOST_DEAD_AFTER,
                &mut self.inventory_host_dead_after,
            ),
        ] {
            if let Some(value) = settings.get(key) {
                *held = parse_duration(value).with_context(|| format!("reading {key}"))?;
            }
        }
        for (key, held) in [
            (SETTING_DPOP_JTI_CACHE, &mut self.dpop_jti_cache),
            (
                SETTING_DPOP_JTI_PER_PRINCIPAL,
                &mut self.dpop_jti_per_principal,
            ),
        ] {
            if let Some(value) = settings.get(key) {
                *held = parse_count(value).with_context(|| format!("reading {key}"))?;
            }
        }
        for (key, held) in [
            (
                SETTING_AUDIT_QUARANTINE_HOST_QUOTA,
                &mut self.audit_quarantine_host_quota,
            ),
            (
                SETTING_AUDIT_QUARANTINE_QUOTA,
                &mut self.audit_quarantine_quota,
            ),
        ] {
            if let Some(value) = settings.get(key) {
                *held = parse_bytes(value).with_context(|| format!("reading {key}"))?;
            }
        }

        if let Some(value) = settings.get(SETTING_SECRETS_PROVIDER) {
            self.secrets_provider = value
                .parse()
                .with_context(|| format!("reading {SETTING_SECRETS_PROVIDER}"))?;
        }

        if let Some(value) = settings.get(SETTING_SECRETS_DIRECTORY) {
            self.secrets_directory = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_SECRETS_ENV_PREFIX) {
            self.secrets_env_prefix.clone_from(value);
        }

        if let Some(value) = settings.get(SETTING_SECRETS_COORDINATOR_ROOT_REF) {
            self.secrets_coordinator_root_ref = Some(SecretRef::new(value.clone()));
        }

        if let Some(value) = settings.get(SETTING_SECRETS_ZONE_KEY_VERSION) {
            self.secrets_zone_key_version = value.trim().to_owned();
        }

        if let Some(value) = settings.get(SETTING_AUDIT_PSEUDONYM_ENABLED) {
            self.audit_pseudonym_enabled = parse_bool(value)
                .with_context(|| format!("reading {SETTING_AUDIT_PSEUDONYM_ENABLED}"))?;
        }

        if let Some(value) = settings.get(SETTING_AUDIT_PSEUDONYM_KEY_REF) {
            self.audit_pseudonym_key_ref = Some(SecretRef::new(value.clone()));
        }

        if let Some(value) = settings.get(SETTING_AUDIT_PSEUDONYM_KEY_VERSION) {
            self.audit_pseudonym_key_version.clone_from(value);
        }

        if let Some(value) = settings.get(SETTING_AUDIT_SINK) {
            self.audit_destination = value
                .parse()
                .with_context(|| format!("reading {SETTING_AUDIT_SINK}"))?;
        }

        if let Some(value) = settings.get(SETTING_AUDIT_DIRECTORY) {
            self.audit_directory = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_AUDIT_REFUSALS) {
            self.audit_refusals =
                parse_bool(value).with_context(|| format!("reading {SETTING_AUDIT_REFUSALS}"))?;
        }

        if let Some(value) = settings.get(SETTING_GC_ENABLED) {
            self.gc_enabled =
                parse_bool(value).with_context(|| format!("reading {SETTING_GC_ENABLED}"))?;
        }
        if let Some(value) = settings.get(SETTING_GC_INTERVAL) {
            self.gc_interval =
                parse_duration(value).with_context(|| format!("reading {SETTING_GC_INTERVAL}"))?;
            if self.gc_interval.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_GC_INTERVAL}: a sweep every no-time is a sweep that never \
                     stops sweeping"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_GC_GRACE) {
            self.gc_grace =
                parse_duration(value).with_context(|| format!("reading {SETTING_GC_GRACE}"))?;
            if self.gc_grace < MINIMUM_GC_GRACE {
                anyhow::bail!(
                    "reading {SETTING_GC_GRACE}: `{value}` is shorter than {}s, which is the \
                     shortest window that cannot delete the uploads of a push in flight",
                    MINIMUM_GC_GRACE.as_secs()
                );
            }
        }
        if let Some(value) = settings.get(SETTING_GC_MAX_REMOVALS) {
            // `parse_count` refuses zero: a sweep that may remove nothing is not a sweep.
            self.gc_max_removals =
                parse_count(value).with_context(|| format!("reading {SETTING_GC_MAX_REMOVALS}"))?;
        }
        if let Some(value) = settings.get(SETTING_STORAGE_BACKEND) {
            self.storage_backend = value
                .parse()
                .map_err(|error: String| anyhow!(error))
                .with_context(|| format!("reading {SETTING_STORAGE_BACKEND}"))?;
        }
        let connection = &mut self.storage_connection;
        for (setting, field) in [
            (
                SETTING_STORAGE_POSTGRESQL_HOST,
                &mut connection.postgresql_host,
            ),
            (
                SETTING_STORAGE_POSTGRESQL_DATABASE,
                &mut connection.postgresql_database,
            ),
            (
                SETTING_STORAGE_POSTGRESQL_USER,
                &mut connection.postgresql_user,
            ),
            (
                SETTING_STORAGE_POSTGRESQL_SCHEMA,
                &mut connection.postgresql_schema,
            ),
            (SETTING_STORAGE_POSTGRESQL_CA, &mut connection.postgresql_ca),
            (SETTING_STORAGE_S3_ENDPOINT, &mut connection.s3_endpoint),
            (SETTING_STORAGE_S3_REGION, &mut connection.s3_region),
            (SETTING_STORAGE_S3_BUCKET, &mut connection.s3_bucket),
            (SETTING_STORAGE_S3_PREFIX, &mut connection.s3_prefix),
            (SETTING_STORAGE_S3_ACCESS_KEY, &mut connection.s3_access_key),
            (SETTING_STORAGE_S3_CA, &mut connection.s3_ca),
        ] {
            if let Some(value) = settings.get(setting) {
                *field = Some(value.trim().to_owned()).filter(|value| !value.is_empty());
            }
        }
        for (setting, field) in [
            (
                SETTING_STORAGE_POSTGRESQL_PASSWORD_REF,
                &mut connection.postgresql_password_ref,
            ),
            (SETTING_STORAGE_S3_SECRET_REF, &mut connection.s3_secret_ref),
            (
                SETTING_STORAGE_S3_SESSION_TOKEN_REF,
                &mut connection.s3_session_token_ref,
            ),
        ] {
            if let Some(value) = settings.get(setting) {
                *field = Some(SecretRef::new(value.trim()));
            }
        }
        if let Some(value) = settings.get(SETTING_STORAGE_POSTGRESQL_PORT) {
            connection.postgresql_port = Some(
                value
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or_else(|| anyhow!("`{value}` is no port"))
                    .with_context(|| format!("reading {SETTING_STORAGE_POSTGRESQL_PORT}"))?,
            );
        }
        if let Some(value) = settings.get(SETTING_STORAGE_S3_ENCRYPTION) {
            connection.s3_encryption = value.trim().to_owned();
        }
        if let Some(value) = settings.get(SETTING_STORAGE_POSTGRESQL_TLS) {
            connection.postgresql_tls = match value.trim() {
                "verified" => true,
                "disabled" => false,
                other => bail!(
                    "reading {SETTING_STORAGE_POSTGRESQL_TLS}: `{other}` is not `verified` or \
                     `disabled`"
                ),
            };
        }
        if let Some(value) = settings.get(SETTING_STORAGE_POSTGRESQL_POOL) {
            connection.postgresql_pool = Some(
                parse_count(value)
                    .with_context(|| format!("reading {SETTING_STORAGE_POSTGRESQL_POOL}"))?
                    as usize,
            );
        }
        if let Some(value) = settings.get(SETTING_LOG_ENABLED) {
            self.log_enabled_stated =
                Some(parse_bool(value).with_context(|| format!("reading {SETTING_LOG_ENABLED}"))?);
        }
        // The mode decides when it is set (WP-6.1); an explicit `enabled` saying otherwise is a
        // contradiction a deployment resolves, not one guessed here.
        if let Some(value) = settings.get(SETTING_LOG_MODE) {
            let required = match value.trim() {
                "required" => true,
                "disabled" => false,
                "best-effort" => anyhow::bail!(
                    "reading {SETTING_LOG_MODE}: `best-effort` is not available yet: its `loss` \
                     record is not defined, so the log is `required` or `disabled`"
                ),
                other => anyhow::bail!(
                    "reading {SETTING_LOG_MODE}: `{other}` is neither `required` (every answered \
                     decision has a durable record) nor `disabled` (no record is promised)"
                ),
            };
            self.log_mode_stated = Some(required);
        }
        // Whichever layers stated them: one saying the log is on and another off is refused.
        if let (Some(enabled), Some(required)) = (self.log_enabled_stated, self.log_mode_stated)
            && enabled != required
        {
            anyhow::bail!(
                "{SETTING_LOG_MODE} is `{}` and {SETTING_LOG_ENABLED} says the log is {}: set one \
                 of them",
                if required { "required" } else { "disabled" },
                if enabled { "on" } else { "off" }
            );
        }
        if let Some(on) = self.log_mode_stated.or(self.log_enabled_stated) {
            self.log_enabled = on;
        }
        if let Some(value) = settings.get(SETTING_LOG_SPOOL_DIRECTORY) {
            self.log_spool_directory = value.trim().to_owned();
            if self.log_spool_directory.is_empty() {
                anyhow::bail!(
                    "reading {SETTING_LOG_SPOOL_DIRECTORY}: the spool needs a directory of its own"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENT_STORE_ENABLED) {
            self.event_store_enabled = parse_bool(value)
                .with_context(|| format!("reading {SETTING_EVENT_STORE_ENABLED}"))?;
        }
        if let Some(value) = settings.get(SETTING_EVENT_STORE_DIRECTORY) {
            self.event_store_directory = value.trim().to_owned();
            if self.event_store_directory.is_empty() {
                anyhow::bail!(
                    "reading {SETTING_EVENT_STORE_DIRECTORY}: the event store needs a directory of \
                     its own"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENT_STORE_RETENTION) {
            self.event_store_retention = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENT_STORE_RETENTION}"))?;
            if self.event_store_retention.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_EVENT_STORE_RETENTION}: a store that keeps nothing is not a \
                     store, and a plane that received events and dropped them immediately would \
                     acknowledge history it did not keep"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENTS_ENABLED) {
            self.events_enabled =
                parse_bool(value).with_context(|| format!("reading {SETTING_EVENTS_ENABLED}"))?;
        }
        if let Some(value) = settings.get(SETTING_EVENTS_DIRECTORY) {
            self.events_directory = value.trim().to_owned();
            if self.events_directory.is_empty() {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_DIRECTORY}: the event journals need a directory of \
                     their own"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENTS_MAX_BYTES) {
            self.events_max_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_EVENTS_MAX_BYTES}"))?;
            if self.events_max_bytes == 0 {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_MAX_BYTES}: a journal of no bytes refuses the first \
                     event, and a refused event is a decision not made"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENTS_SEGMENT_BYTES) {
            self.events_segment_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_EVENTS_SEGMENT_BYTES}"))?;
            if self.events_segment_bytes == 0 {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_SEGMENT_BYTES}: a segment of no bytes holds no records"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENTS_MAX_RECORD_BYTES) {
            self.events_max_record_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_EVENTS_MAX_RECORD_BYTES}"))?;
            if self.events_max_record_bytes == 0 {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_MAX_RECORD_BYTES}: no record fits in no bytes"
                );
            }
            // A setting the stream cannot honour is refused, never capped in silence: a larger
            // event would be accepted here and refused by the Host's stream (BUG-0160).
            if self.events_max_record_bytes > EVENTS_STREAM_MAX_RECORD_BYTES {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_MAX_RECORD_BYTES}: the Host's event stream carries \
                     records of up to {EVENTS_STREAM_MAX_RECORD_BYTES} bytes (256K), so a larger \
                     bound would accept events it can never record; set it to 256K or less"
                );
            }
            if self.events_max_record_bytes > self.events_segment_bytes {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_MAX_RECORD_BYTES}: a record larger than a segment \
                     ({}) can never be written, so every submission would be refused",
                    self.events_segment_bytes
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENTS_RETENTION_MINIMUM) {
            self.events_retention_minimum = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENTS_RETENTION_MINIMUM}"))?;
            if self.events_retention_minimum.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_RETENTION_MINIMUM}: a history kept for no time is a \
                     history every temporal policy reads as empty"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVENTS_ALLOWED_LATENESS) {
            self.events_allowed_lateness = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENTS_ALLOWED_LATENESS}"))?;
        }
        if let Some(value) = settings.get(SETTING_EVENTS_CLOCK_SKEW) {
            self.events_clock_skew = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENTS_CLOCK_SKEW}"))?;
        }
        // Every `experimental.<name>.enabled`, by pattern: the runtimes are named by the languages
        // this build carries, not by a list kept here, so the reader must not need one either.
        for (key, value) in &settings {
            let Some(name) = experimental_setting_name(key) else {
                continue;
            };
            let on = parse_bool(value).with_context(|| format!("reading {key}"))?;
            self.experimental.insert(name, on);
        }
        if let Some(value) = settings.get(SETTING_EVENTS_GROUP_COMMIT_DELAY) {
            self.events_group_commit_delay = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENTS_GROUP_COMMIT_DELAY}"))?;
        }
        // The warm-state budgets and the replay plan (TL-5): every bound positive, since a bound
        // of nothing holds or replays nothing and every temporal decision would answer `E`.
        let positive_bytes = |key: &str| -> anyhow::Result<Option<u64>> {
            let Some(value) = settings.get(key) else {
                return Ok(None);
            };
            // `parse_bytes` refuses zero itself.
            parse_bytes(value)
                .map(Some)
                .with_context(|| format!("reading {key}"))
        };
        let positive_count = |key: &str| -> anyhow::Result<Option<u64>> {
            let Some(value) = settings.get(key) else {
                return Ok(None);
            };
            let count: u64 = value.parse().with_context(|| format!("reading {key}"))?;
            if count == 0 {
                anyhow::bail!("reading {key}: a bound of nothing admits nothing");
            }
            Ok(Some(count))
        };
        if let Some(bytes) = positive_bytes(SETTING_EVENTS_WARM_BYTES)? {
            self.events_warm_bytes = bytes;
        }
        if let Some(bytes) = positive_bytes(SETTING_EVENTS_WARM_ZONE_BYTES)? {
            self.events_warm_zone_bytes = Some(bytes);
        }
        if let Some(bytes) = positive_bytes(SETTING_EVENTS_WARM_PARTITION_BYTES)? {
            self.events_warm_partition_bytes = Some(bytes);
        }
        if let Some(count) = positive_count(SETTING_EVENTS_REPLAY_MAX_RECORDS)? {
            self.events_replay_max_records = count;
        }
        if let Some(bytes) = positive_bytes(SETTING_EVENTS_REPLAY_MAX_BYTES)? {
            self.events_replay_max_bytes = bytes;
        }
        if let Some(value) = settings.get(SETTING_EVENTS_REPLAY_TIMEOUT) {
            self.events_replay_timeout = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENTS_REPLAY_TIMEOUT}"))?;
            if self.events_replay_timeout.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_REPLAY_TIMEOUT}: a replay given no time replays \
                     nothing"
                );
            }
        }
        if let Some(count) = positive_count(SETTING_EVENTS_REPLAY_CONCURRENCY)? {
            self.events_replay_concurrency = usize::try_from(count).unwrap_or(usize::MAX);
        }
        if let Some(value) = settings.get(SETTING_EVENTS_REPLAY_PREWARM) {
            self.events_replay_prewarm = value
                .parse()
                .with_context(|| format!("reading {SETTING_EVENTS_REPLAY_PREWARM}"))?;
        }
        if let Some(value) = settings.get(SETTING_EVENTS_PULL_MODE) {
            self.events_pull_mode = Consistency::parse(value).ok_or_else(|| {
                anyhow!(
                    "reading {SETTING_EVENTS_PULL_MODE}: `{value}` is not a consistency mode; \
                     they are `local`, `shared-eventual` and `shared-bounded`"
                )
            })?;
        }
        // Retired (WP-6.2c2b2, BUG-0133, DEC-0006): the Host imports a ledger's whole history on
        // its membership pass, and no worker polls. Refused, so no deployment believes it tunes
        // anything.
        if settings.contains_key(SETTING_EVENTS_PULL_INTERVAL) {
            anyhow::bail!(
                "{SETTING_EVENTS_PULL_INTERVAL} (`dataPlane.events.pull.interval`) is retired: the \
                 Host imports each subscribed ledger's history over `events.import` on its \
                 membership pass, and nothing polls. Remove it"
            );
        }
        if let Some(value) = settings.get(SETTING_EVENTS_PULL_MAX_STALENESS) {
            self.events_pull_max_staleness = parse_duration(value)
                .with_context(|| format!("reading {SETTING_EVENTS_PULL_MAX_STALENESS}"))?;
            if self.events_pull_max_staleness.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_EVENTS_PULL_MAX_STALENESS}: a staleness bound of zero fails \
                     every decision closed, because replication is never instantaneous"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_LOG_SPOOL_BYTES) {
            self.log_spool_bytes =
                parse_bytes(value).with_context(|| format!("reading {SETTING_LOG_SPOOL_BYTES}"))?;
            if self.log_spool_bytes == 0 {
                anyhow::bail!(
                    "reading {SETTING_LOG_SPOOL_BYTES}: a spool of no bytes ends its stream on the \
                     first decision"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_LOG_SPOOL_AGE) {
            self.log_spool_age = parse_duration(value)
                .with_context(|| format!("reading {SETTING_LOG_SPOOL_AGE}"))?;
            if self.log_spool_age.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_LOG_SPOOL_AGE}: a record that expires immediately is a record \
                     that is never shipped"
                );
            }
        }
        // Retired (iteration 02, WP-10.4): the Host's engine seals and ships the stream; the
        // plane batches nothing. A configuration still naming the bounds is refused, so no
        // deployment believes they are in force.
        for retired in [SETTING_LOG_BATCH_BYTES, SETTING_LOG_BATCH_INTERVAL] {
            if settings.contains_key(retired) {
                anyhow::bail!(
                    "{retired} (`decisions.log.batch`) is retired: the Host's engine seals and \
                     ships the decision stream over `decisions.ship`. Remove it"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_LOG_ON_FULL) {
            match value.trim() {
                "closed" => {}
                "open" => anyhow::bail!(
                    "reading {SETTING_LOG_ON_FULL}: `open` is retired: a decision that cannot be \
                     recorded is refused, which is {SETTING_LOG_MODE} `required`; set \
                     {SETTING_LOG_MODE} `disabled` to keep no log"
                ),
                other => anyhow::bail!(
                    "reading {SETTING_LOG_ON_FULL}: `{other}` is not `closed`, the only value it \
                     takes"
                ),
            }
        }
        if let Some(value) = settings.get(SETTING_LOG_SAMPLE_PERMITS) {
            self.log_sample_permits = value
                .parse()
                .with_context(|| format!("reading {SETTING_LOG_SAMPLE_PERMITS}"))?;
            if !(0.0..=1.0).contains(&self.log_sample_permits) {
                anyhow::bail!(
                    "reading {SETTING_LOG_SAMPLE_PERMITS}: `{value}` is not a rate between 0.0 and \
                     1.0"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_RESPONSE_SIGNING_ENABLED) {
            self.response_signing_enabled = Some(
                parse_bool(value)
                    .with_context(|| format!("reading {SETTING_RESPONSE_SIGNING_ENABLED}"))?,
            );
        }
        // Whole seconds, positive and bounded (WP-6.6b): discovery publishes them as integers,
        // and a lifetime the server does not actually emit would be an unenforced promise.
        for (key, held, bound) in [
            (
                SETTING_RESPONSE_SIGNING_VALIDITY,
                &mut self.response_signing_validity,
                MAX_RESPONSE_SIGNING_VALIDITY,
            ),
            (
                SETTING_RESPONSE_SIGNING_CLOCK_SKEW,
                &mut self.response_signing_clock_skew,
                MAX_RESPONSE_SIGNING_CLOCK_SKEW,
            ),
        ] {
            if let Some(value) = settings.get(key) {
                let read = parse_duration(value).with_context(|| format!("reading {key}"))?;
                if read.is_zero() || read.subsec_nanos() != 0 || read > bound {
                    anyhow::bail!(
                        "reading {key}: `{value}` is not a whole number of seconds between 1s \
                         and {}s",
                        bound.as_secs()
                    );
                }
                *held = read;
            }
        }
        // `required` answers only what is durable (WP-6.6): a permit sampled out would be an
        // answer with no record, under the mode that promises one for each.
        if self.log_enabled && self.log_sample_permits < 1.0 {
            anyhow::bail!(
                "{SETTING_LOG_SAMPLE_PERMITS} is `{}` and {SETTING_LOG_MODE} is `required`, which \
                 records every decision it answers: permit sampling needs a mode that answers \
                 decisions it did not record, and none is available yet. Set it to `1.0`",
                self.log_sample_permits
            );
        }
        // Retired (WP-3.3): input tags are keyed per ledger by the zone keys the coordinator root
        // derives. A configuration still naming its own commitment key is refused, so nothing
        // keeps committing under a key the deployment believes is in use.
        for retired in [
            SETTING_LOG_COMMITMENT_KEY_REF,
            SETTING_LOG_COMMITMENT_KEY_VERSION,
        ] {
            if settings.contains_key(retired) {
                anyhow::bail!(
                    "{retired} (`decisions.log.commitment`) is retired: decision input tags are \
                     keyed per ledger by the zone keys derived from \
                     `operations.secrets.coordinator_root_ref`, at \
                     `operations.secrets.zone_key_version`"
                );
            }
        }
        // Input tags and the subjects' pseudonyms are keyed per zone and ledger by the zone keys
        // the Host holds: derived from `operations.secrets.coordinator_root_ref`, or delivered by
        // its coordinator over `zone.secrets`, which a member holding no root receives after it
        // started (BUG-0344, DEC-0035). Nothing is ever committed under a public key: without the
        // zone's keys the plane records no decision, answers none, and holds its readiness.

        // The decision log records who asked. Every record leaves this plane and is kept for as
        // long as the retention says, so an identifier in clear is a personal identifier in an
        // audit store — which is a decision a deployment makes deliberately or not at all.
        if self.log_enabled && !self.audit_pseudonym_enabled {
            anyhow::bail!(
                "the decision log is on and `operations.audit.pseudonym` is off: subjects would \
                 reach the control plane as raw identifiers. Turn pseudonymisation on, or turn \
                 the decision log off"
            );
        }

        // Retired (WP-6.1): the stream is the Host's `host_id` and run. A configuration still
        // naming the plane is refused, so no deployment believes its records carry that name.
        if settings.contains_key(SETTING_LOG_PDP_ID) {
            anyhow::bail!(
                "{SETTING_LOG_PDP_ID} (`decisions.log.pdp_id`) is retired: decision records are \
                 named by this Host's `host_id` and the run of its stream"
            );
        }
        // Retired (WP-6.2a) the same way: the event stream is the Host's too.
        if settings.contains_key(SETTING_EVENTS_PRODUCER_ID) {
            anyhow::bail!(
                "{SETTING_EVENTS_PRODUCER_ID} (`events.producer_id`) is retired: event records are \
                 named by this Host's `host_id` and the run of its stream"
            );
        }

        if let Some(value) = settings.get(SETTING_DECISION_STORE_ENABLED) {
            self.decision_store_enabled = parse_bool(value)
                .with_context(|| format!("reading {SETTING_DECISION_STORE_ENABLED}"))?;
        }
        if let Some(value) = settings.get(SETTING_DECISION_STORE_DIRECTORY) {
            self.decision_store_directory = value.trim().to_owned();
            if self.decision_store_directory.is_empty() {
                anyhow::bail!(
                    "reading {SETTING_DECISION_STORE_DIRECTORY}: the store needs a directory of \
                     its own"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_DECISION_STORE_RETENTION) {
            self.decision_store_retention = parse_duration(value)
                .with_context(|| format!("reading {SETTING_DECISION_STORE_RETENTION}"))?;
            if self.decision_store_retention.is_zero() {
                anyhow::bail!(
                    "reading {SETTING_DECISION_STORE_RETENTION}: a record that is kept for no time \
                     is a record that was never worth receiving"
                );
            }
        }

        if let Some(value) = settings.get(SETTING_AUTHZ_CACHE_PARTITIONS) {
            self.authz_cache_partitions = value
                .parse()
                .with_context(|| format!("reading {SETTING_AUTHZ_CACHE_PARTITIONS}"))?;
            if self.authz_cache_partitions == 0 {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_CACHE_PARTITIONS}: a cache that holds nothing would \
                     compile every partition on every request"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_AUTHZ_CACHE_BYTES) {
            self.authz_cache_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_AUTHZ_CACHE_BYTES}"))?;
            if self.authz_cache_bytes == 0 {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_CACHE_BYTES}: a cache of no bytes holds nothing"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_AUTHZ_CACHE_ZONE_PARTITIONS) {
            let zone: usize = value
                .parse()
                .with_context(|| format!("reading {SETTING_AUTHZ_CACHE_ZONE_PARTITIONS}"))?;
            if zone == 0 {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_CACHE_ZONE_PARTITIONS}: a zone that may keep nothing \
                     would compile its partitions on every request"
                );
            }
            self.authz_cache_zone_partitions = Some(zone);
        }
        if let Some(value) = settings.get(SETTING_AUTHZ_CACHE_ZONE_BYTES) {
            let zone = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_AUTHZ_CACHE_ZONE_BYTES}"))?;
            if zone == 0 {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_CACHE_ZONE_BYTES}: a zone of no bytes holds nothing"
                );
            }
            self.authz_cache_zone_bytes = Some(zone);
        }
        if let Some(value) = settings.get(SETTING_MAX_BLOCKING) {
            self.max_blocking = value
                .parse()
                .with_context(|| format!("reading {SETTING_MAX_BLOCKING}"))?;
            if self.max_blocking == 0 {
                anyhow::bail!(
                    "reading {SETTING_MAX_BLOCKING}: a bound of zero would refuse every request \
                     that has to touch a disk or evaluate a policy, which is every request"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_EVALUATION_CONCURRENCY) {
            let concurrency: usize = value
                .parse()
                .with_context(|| format!("reading {SETTING_EVALUATION_CONCURRENCY}"))?;
            if concurrency == 0 {
                anyhow::bail!(
                    "reading {SETTING_EVALUATION_CONCURRENCY}: no evaluation slot means no request \
                     can ever be decided"
                );
            }
            self.evaluation_concurrency = Some(concurrency);
        }
        if let Some(value) = settings.get(SETTING_EVALUATION_QUEUE) {
            self.evaluation_queue = value
                .parse()
                .with_context(|| format!("reading {SETTING_EVALUATION_QUEUE}"))?;
        }
        if let Some(value) = settings.get(SETTING_AUTHZ_MAX_EVALUATIONS) {
            self.authz_max_evaluations = value
                .parse()
                .with_context(|| format!("reading {SETTING_AUTHZ_MAX_EVALUATIONS}"))?;
            if self.authz_max_evaluations == 0 {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_MAX_EVALUATIONS}: zero evaluations means no request \
                     can ever be answered"
                );
            }
        }
        if let Some(value) = settings.get(SETTING_AUTHZ_QUARANTINE_OVERRUNS) {
            let overruns: u32 = value
                .parse()
                .with_context(|| format!("reading {SETTING_AUTHZ_QUARANTINE_OVERRUNS}"))?;
            if !(1..=MAX_AUTHZ_QUARANTINE_OVERRUNS).contains(&overruns) {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_QUARANTINE_OVERRUNS}: {overruns} overruns; a profile \
                     is taken out of service after 1 to {MAX_AUTHZ_QUARANTINE_OVERRUNS}"
                );
            }
            self.authz_quarantine_overruns = overruns;
        }
        if let Some(value) = settings.get(SETTING_AUTHZ_QUARANTINE_COOLDOWN) {
            let cooldown = parse_duration(value)
                .with_context(|| format!("reading {SETTING_AUTHZ_QUARANTINE_COOLDOWN}"))?;
            if !(MIN_AUTHZ_QUARANTINE_COOLDOWN..=MAX_AUTHZ_QUARANTINE_COOLDOWN).contains(&cooldown)
            {
                anyhow::bail!(
                    "reading {SETTING_AUTHZ_QUARANTINE_COOLDOWN}: a cooldown is 1s to 1h"
                );
            }
            self.authz_quarantine_cooldown = cooldown;
        }
        if let Some(value) = settings.get(SETTING_MIRRORS_ENABLED) {
            self.mirrors_enabled =
                parse_bool(value).with_context(|| format!("reading {SETTING_MIRRORS_ENABLED}"))?;
        }
        if let Some(value) = settings.get(SETTING_MIRRORS_READY_WITHOUT_MIRRORS) {
            self.mirrors_ready_without_mirrors = parse_bool(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_READY_WITHOUT_MIRRORS}"))?;
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_INTERVAL) {
            self.mirrors_interval = parse_duration(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_INTERVAL}"))?;
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_TIMEOUT) {
            self.mirrors_timeout = parse_duration(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_TIMEOUT}"))?;
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_PARALLELISM) {
            let parallelism: usize = value
                .parse()
                .with_context(|| format!("reading {SETTING_MIRRORS_PARALLELISM}"))?;
            if parallelism == 0 {
                anyhow::bail!(
                    "reading {SETTING_MIRRORS_PARALLELISM}: zero mirrors at once means nothing is ever mirrored"
                );
            }
            self.mirrors_parallelism = parallelism;
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_JITTER) {
            let jitter: f64 = value
                .parse()
                .with_context(|| format!("reading {SETTING_MIRRORS_JITTER}"))?;
            if !(0.0..=0.5).contains(&jitter) {
                anyhow::bail!(
                    "reading {SETTING_MIRRORS_JITTER}: `{value}` is not within 0.0..=0.5 of the interval"
                );
            }
            self.mirrors_jitter = jitter;
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_STALE_AFTER) {
            // Zero means no bound, exactly as `limits.connection_lifetime`
            // reads it: the explicit way to write the default down.
            let bound = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_STALE_AFTER}"))?;
            self.mirrors_stale_after = (!bound.is_zero()).then_some(bound);
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_EXPIRE_AFTER) {
            let bound = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_EXPIRE_AFTER}"))?;
            self.mirrors_expire_after = (!bound.is_zero()).then_some(bound);
        }

        if let (Some(stale), Some(expire)) = (self.mirrors_stale_after, self.mirrors_expire_after)
            && expire < stale
        {
            anyhow::bail!(
                "reading {SETTING_MIRRORS_EXPIRE_AFTER}: a mirror cannot expire before it is \
                 stale — expire_after must be at least stale_after"
            );
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_REAP_GRACE) {
            self.mirrors_reap_grace = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_REAP_GRACE}"))?;
        }

        if let Some(value) = settings.get(SETTING_MIRRORS_REVOCATION_OBJECTIVE) {
            let objective = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_MIRRORS_REVOCATION_OBJECTIVE}"))?;
            self.mirrors_revocation_objective = (!objective.is_zero()).then_some(objective);
        }

        // A watch can always be lost, and polling is then what bounds revocation: a declared
        // objective the polling bound cannot meet is a promise this plane would not keep.
        if let Some(objective) = self.mirrors_revocation_objective {
            let polling = self.mirrors_interval.mul_f64(1.0 + self.mirrors_jitter);
            if polling > objective {
                anyhow::bail!(
                    "reading {SETTING_MIRRORS_REVOCATION_OBJECTIVE}: the objective is {}s, and \
                     polling — what a lost watch falls back to — may take {}s (`interval × (1 + \
                     jitter)`): shorten the interval or declare the objective it can meet",
                    objective.as_secs_f64(),
                    polling.as_secs_f64()
                );
            }
        }

        if let Some(value) = settings.get(SETTING_OTEL_ENABLED) {
            self.otel_enabled =
                parse_bool(value).with_context(|| format!("reading {SETTING_OTEL_ENABLED}"))?;
        }

        if let Some(value) = settings.get(SETTING_OTEL_ENDPOINT) {
            self.otel_endpoint = value.clone();
        }

        if let Some(value) = settings.get(SETTING_OTEL_SAMPLE_RATE) {
            let rate: f64 = value
                .parse()
                .with_context(|| format!("reading {SETTING_OTEL_SAMPLE_RATE}"))?;
            if !(0.0..=1.0).contains(&rate) {
                anyhow::bail!(
                    "reading {SETTING_OTEL_SAMPLE_RATE}: `{value}` is not within 0.0..=1.0"
                );
            }
            self.otel_sample_rate = rate;
        }

        if let Some(value) = settings.get(SETTING_NOTP_COMPRESSION) {
            self.notp_compression = match value.as_str() {
                "deflate" => true,
                "none" => false,
                other => anyhow::bail!(
                    "reading {SETTING_NOTP_COMPRESSION}: `{other}` is neither `deflate` nor `none`"
                ),
            };
        }

        if let Some(value) = settings.get(SETTING_NOTP_MAX_BATCH_BYTES) {
            self.notp_max_batch_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_NOTP_MAX_BATCH_BYTES}"))?;
        }

        if let Some(value) = settings.get(SETTING_NOTP_MAX_BATCH_OBJECTS) {
            self.notp_max_batch_objects = value
                .parse()
                .with_context(|| format!("reading {SETTING_NOTP_MAX_BATCH_OBJECTS}"))?;
        }

        if let Some(value) = settings.get(SETTING_NOTP_MAX_PUSH_OBJECTS) {
            self.notp_max_push_objects = value
                .parse()
                .with_context(|| format!("reading {SETTING_NOTP_MAX_PUSH_OBJECTS}"))?;
        }

        if let Some(value) = settings.get(SETTING_NOTP_MAX_PUSH_BYTES) {
            self.notp_max_push_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_NOTP_MAX_PUSH_BYTES}"))?;
        }

        if let Some(value) = settings.get(SETTING_NOTP_LEDGER_QUOTA_BYTES) {
            self.notp_ledger_quota_bytes = parse_bytes(value)
                .with_context(|| format!("reading {SETTING_NOTP_LEDGER_QUOTA_BYTES}"))?;
        }

        if let Some(value) = settings.get(SETTING_NOTP_TRANSFER_TTL) {
            self.notp_transfer_ttl = parse_duration(value)
                .with_context(|| format!("reading {SETTING_NOTP_TRANSFER_TTL}"))?;
            if self.notp_transfer_ttl > MAXIMUM_NOTP_TRANSFER_TTL {
                bail!(
                    "reading {SETTING_NOTP_TRANSFER_TTL}: `{value}` is longer than {}s, the \
                     longest a transfer session may stay open",
                    MAXIMUM_NOTP_TRANSFER_TTL.as_secs()
                );
            }
        }

        if let Some(value) = settings.get(SETTING_AUDIT_RETENTION) {
            self.audit_retention = parse_duration(value)
                .with_context(|| format!("reading {SETTING_AUDIT_RETENTION}"))?;
        }

        if let Some(value) = settings.get(SETTING_AUDIT_RETENTION_SECURITY) {
            self.audit_retention_security = Some(
                parse_duration(value)
                    .with_context(|| format!("reading {SETTING_AUDIT_RETENTION_SECURITY}"))?,
            );
        }

        for (key, held) in [
            (
                SETTING_BACKUP_RECOVERY_KEY_ID,
                &mut self.backup_recovery_key_id,
            ),
            (
                SETTING_BACKUP_ENCRYPTION_PROFILE,
                &mut self.backup_encryption_profile,
            ),
            (SETTING_BACKUP_DESTRUCTION, &mut self.backup_destruction),
        ] {
            if let Some(value) = settings.get(key) {
                *held = Some(backup_label(key, value)?);
            }
        }
        if let Some(value) = settings.get(SETTING_BACKUP_RECOVERY_KEY) {
            self.backup_recovery_key = Some(SecretRef::new(backup_label(
                SETTING_BACKUP_RECOVERY_KEY,
                value,
            )?));
        }
        if let Some(value) = settings.get(SETTING_BACKUP_RETENTION) {
            let retention = parse_duration(value)
                .with_context(|| format!("reading {SETTING_BACKUP_RETENTION}"))?;
            if retention.is_zero() {
                bail!("reading {SETTING_BACKUP_RETENTION}: a backup is kept for some time");
            }
            self.backup_retention = Some(retention);
        }

        if let Some(value) = settings.get(SETTING_DUAL_CONTROL_APPROVAL_TTL) {
            let ttl = parse_duration(value)
                .with_context(|| format!("reading {SETTING_DUAL_CONTROL_APPROVAL_TTL}"))?;
            if ttl.is_zero() {
                bail!(
                    "reading {SETTING_DUAL_CONTROL_APPROVAL_TTL}: an approval stands for some time"
                );
            }
            if ttl > MAXIMUM_DUAL_CONTROL_APPROVAL_TTL {
                bail!(
                    "reading {SETTING_DUAL_CONTROL_APPROVAL_TTL}: `{value}` is longer than {}s, \
                     the longest a plan that requires approvals lives",
                    MAXIMUM_DUAL_CONTROL_APPROVAL_TTL.as_secs()
                );
            }
            self.dual_control_approval_ttl = ttl;
        }

        if let Some(value) = settings.get(SETTING_STREAM_CURSOR_TTL) {
            self.stream_cursor_ttl = parse_duration(value)
                .with_context(|| format!("reading {SETTING_STREAM_CURSOR_TTL}"))?;
            if self.stream_cursor_ttl > MAXIMUM_STREAM_CURSOR_TTL {
                bail!(
                    "reading {SETTING_STREAM_CURSOR_TTL}: `{value}` is longer than {}s, the \
                     longest a read cursor may stay valid",
                    MAXIMUM_STREAM_CURSOR_TTL.as_secs()
                );
            }
        }

        if let Some(value) = settings.get(SETTING_STREAM_ACKNOWLEDGED_RETENTION) {
            self.stream_acknowledged_retention = parse_duration_allow_zero(value)
                .with_context(|| format!("reading {SETTING_STREAM_ACKNOWLEDGED_RETENTION}"))?;
        }

        if let Some(value) = settings.get(SETTING_AUDIT_CHECKPOINTS_MAX_LAG) {
            self.audit_checkpoints_max_lag = parse_duration(value)
                .with_context(|| format!("reading {SETTING_AUDIT_CHECKPOINTS_MAX_LAG}"))?;
        }

        if let Some(value) = settings.get(SETTING_CONTROL_KEYS_ENABLED) {
            self.control_keys_enabled = Some(
                parse_bool(value)
                    .with_context(|| format!("reading {SETTING_CONTROL_KEYS_ENABLED}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_CONTROL_KEYS_DIRECTORY) {
            self.control_keys_directory = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_DATA_KEYS_ENABLED) {
            self.data_keys_enabled = Some(
                parse_bool(value)
                    .with_context(|| format!("reading {SETTING_DATA_KEYS_ENABLED}"))?,
            );
        }

        if let Some(value) = settings.get(SETTING_DATA_KEYS_DIRECTORY) {
            self.data_keys_directory = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_KEYS_ENABLED) {
            self.keys_enabled =
                parse_bool(value).with_context(|| format!("reading {SETTING_KEYS_ENABLED}"))?;
        }

        if let Some(value) = settings.get(SETTING_KEYS_DIRECTORY) {
            self.keys_directory = Some(value.clone());
        }

        if let Some(value) = settings.get(SETTING_KEYS_PUBLISH_AHEAD) {
            self.keys_publish_ahead = parse_duration(value)
                .with_context(|| format!("reading {SETTING_KEYS_PUBLISH_AHEAD}"))?;
            self.keys_lifecycle_declared
                .insert(SETTING_KEYS_PUBLISH_AHEAD);
        }

        if let Some(value) = settings.get(SETTING_KEYS_ROTATE_EVERY) {
            self.keys_rotate_every = parse_duration(value)
                .with_context(|| format!("reading {SETTING_KEYS_ROTATE_EVERY}"))?;
            self.keys_lifecycle_declared
                .insert(SETTING_KEYS_ROTATE_EVERY);
        }

        if let Some(value) = settings.get(SETTING_KEYS_RETAIN) {
            self.keys_retain =
                parse_duration(value).with_context(|| format!("reading {SETTING_KEYS_RETAIN}"))?;
            self.keys_lifecycle_declared.insert(SETTING_KEYS_RETAIN);
        }

        if let Some(value) = settings.get(SETTING_KEYS_MAINTENANCE_INTERVAL) {
            self.keys_maintenance_interval = parse_duration(value)
                .with_context(|| format!("reading {SETTING_KEYS_MAINTENANCE_INTERVAL}"))?;
        }

        for (setting, field) in [
            (SETTING_KEYS_CUSTODY, &mut self.keys_custody),
            (
                SETTING_KEYS_IDENTITY_CUSTODY,
                &mut self.keys_identity_custody,
            ),
            (
                SETTING_KEYS_OPERATIONS_CUSTODY,
                &mut self.keys_operations_custody,
            ),
            (SETTING_KEYS_TOKENS_CUSTODY, &mut self.keys_tokens_custody),
        ] {
            if let Some(value) = settings.get(setting) {
                *field = Some(KeyCustody::parse(value).with_context(|| {
                    format!(
                        "reading {setting}: `{value}` is not `development`, `file`, `pkcs11` or `kms`"
                    )
                })?);
            }
        }
        if let Some(value) = settings.get(SETTING_KEYS_KEK_PROVIDER) {
            self.keys_kek_provider = KekProvider::parse(value).with_context(|| {
                format!(
                    "reading {SETTING_KEYS_KEK_PROVIDER}: `{value}` is not `secret`, `pkcs11` or `kms`"
                )
            })?;
        }
        for (setting, field) in [
            (SETTING_KEYS_KEK_REF, &mut self.keys_kek_ref),
            (
                SETTING_KEYS_PREVIOUS_KEK_REF,
                &mut self.keys_previous_kek_ref,
            ),
            (SETTING_KEYS_KMS_TOKEN_REF, &mut self.keys_kms_token_ref),
            (SETTING_KEYS_PKCS11_PIN_REF, &mut self.keys_pkcs11_pin_ref),
        ] {
            if let Some(value) = settings.get(setting) {
                *field = Some(SecretRef::new(value.clone()));
            }
        }
        if let Some(value) = settings.get(SETTING_KEYS_KEK_VERSION) {
            self.keys_kek_version = value.trim().to_owned();
        }
        if let Some(value) = settings.get(SETTING_KEYS_PREVIOUS_KEK_VERSION) {
            self.keys_previous_kek_version = Some(value.trim().to_owned());
        }
        if let Some(value) = settings.get(SETTING_KEYS_KMS_MOUNT) {
            self.keys_kms_mount = value.trim().to_owned();
        }
        for (setting, field) in [
            (SETTING_KEYS_KMS_ADDRESS, &mut self.keys_kms_address),
            (SETTING_KEYS_KMS_CA, &mut self.keys_kms_ca),
            (SETTING_KEYS_PKCS11_MODULE, &mut self.keys_pkcs11_module),
            (
                SETTING_KEYS_PKCS11_TOKEN_LABEL,
                &mut self.keys_pkcs11_token_label,
            ),
        ] {
            if let Some(value) = settings.get(setting) {
                *field = Some(value.trim().to_owned());
            }
        }

        for key in &self.declared {
            if let Some(value) = settings.get(key) {
                self.declared_values.insert(key.clone(), value.clone());
            }
        }

        Ok(())
    }
}

/// The setting names one surface's TLS block reads, beyond the certificate and key every one has.
struct TlsKeys<'a> {
    client_ca: Option<&'a str>,
    client_auth: Option<&'a str>,
    crl: Option<&'a str>,
    allow: Option<&'a str>,
    min_version: &'a str,
}

/// Assembles the TLS material of one surface out of the flat settings that describe it, every layer
/// already merged key by key, so a block split across the file and the environment is one block
/// (BUG-0416).
///
/// A certificate without its key — or a key without its certificate — is refused rather than ignored:
/// it is always a half-finished configuration change, and serving in the clear because one line was
/// missing is the failure mode this check exists to prevent.
fn tls_of(
    settings: &BTreeMap<String, String>,
    cert_key: &str,
    key_key: &str,
    keys: TlsKeys<'_>,
) -> Result<Option<TlsSettings>> {
    let TlsKeys {
        client_ca: client_ca_key,
        client_auth: client_auth_key,
        crl: crl_key,
        allow: allow_key,
        min_version: min_version_key,
    } = keys;

    let certificate = settings.get(cert_key);
    let key = settings.get(key_key);

    let mut tls = match (certificate, key) {
        (Some(certificate), Some(key)) => TlsSettings::new(certificate, key),
        (None, None) => return Ok(None),
        (Some(_), None) => bail!("{cert_key} is set but {key_key} is not"),
        (None, Some(_)) => bail!("{key_key} is set but {cert_key} is not"),
    };

    if let Some(client_ca_key) = client_ca_key
        && let Some(client_ca) = settings.get(client_ca_key)
    {
        tls = tls.with_client_ca(client_ca);
    }

    if let Some(crl_key) = crl_key
        && let Some(crl) = settings.get(crl_key)
    {
        tls = tls.with_crl(crl);
    }

    if let Some(allow_key) = allow_key
        && let Some(value) = settings.get(allow_key)
    {
        tls = tls.with_allow(parse_allowed(value).with_context(|| format!("reading {allow_key}"))?);
    }

    if let Some(value) = settings.get(min_version_key) {
        tls = tls.with_min_version(
            value
                .parse()
                .with_context(|| format!("reading {min_version_key}"))?,
        );
    }

    if let Some(client_auth_key) = client_auth_key
        && let Some(value) = settings.get(client_auth_key)
    {
        tls = tls.with_client_auth(
            value
                .parse()
                .with_context(|| format!("reading {client_auth_key}"))?,
        );
    }
    check_client_auth(&tls, client_auth_key.unwrap_or("client_auth"))?;

    Ok(Some(tls))
}

/// `optional` admits a connection without a certificate, so it needs an authority to verify the
/// ones presented, and contradicts an allow list, which names a certificate every request shows.
pub fn check_client_auth(tls: &TlsSettings, key: &str) -> Result<()> {
    if tls.client_auth() != crate::ClientAuth::Optional {
        return Ok(());
    }
    if !tls.is_mutual() {
        bail!(
            "{key} is optional and no client_ca names the authority a presented certificate is verified against"
        );
    }
    if !tls.allow().is_empty() {
        bail!(
            "{key} is optional beside an allow list: the list names a certificate every request must show"
        );
    }
    Ok(())
}

/// Reads a setting written as a duration: a plain number of seconds, or one suffixed `ms`, `s`,
/// `m`, `h` or `d`.
///
/// # Why `ms` is one of them
///
/// Most budgets here are human-scale and a second is the smallest unit worth spelling. Group
/// commit is not: it trades a few milliseconds of latency for one `fsync` across a batch, and its
/// own default is [`DEFAULT_EVENTS_GROUP_COMMIT_DELAY`] — five milliseconds. Without `ms` that
/// default could not be written down in the file that configures it, and the shipped configuration
/// saying `5ms` was refused at startup by the parser reading it.
///
/// Zero is refused rather than accepted as "no budget": a shutdown budget of nothing would mean the
/// process kills itself before anything can be released, which nobody configures on purpose.
pub fn parse_duration(value: &str) -> Result<Duration> {
    const MILLISECOND: u64 = 1;
    const SECOND: u64 = 1_000;
    const MINUTE: u64 = 60 * SECOND;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;

    let value = value.trim();
    // `ms` is tested before `s`, and it has to be: stripping `s` first turns `5ms` into `5m`, which
    // is not a number, and the refusal then quotes a value the author never wrote.
    let millis = value
        .len()
        .checked_sub(2)
        .filter(|at| value.is_char_boundary(*at) && value[*at..].eq_ignore_ascii_case("ms"))
        .map(|at| &value[..at]);
    let (digits, multiplier) = match millis {
        Some(digits) => (digits, MILLISECOND),
        None => match value.strip_suffix(['s', 'S']) {
            Some(digits) => (digits, SECOND),
            None => match value.strip_suffix(['m', 'M']) {
                Some(digits) => (digits, MINUTE),
                None => match value.strip_suffix(['h', 'H']) {
                    Some(digits) => (digits, HOUR),
                    None => match value.strip_suffix(['d', 'D']) {
                        Some(digits) => (digits, DAY),
                        None => (value, SECOND),
                    },
                },
            },
        },
    };

    let amount: u64 = digits.trim().parse().map_err(|_| {
        anyhow!("`{value}` is not a duration: expected something like 5ms, 30s, 2m, 1h or 90d")
    })?;

    if amount == 0 {
        bail!("a duration of zero leaves no budget at all");
    }

    // A retention of a thousand years is a typo — almost always a value in milliseconds that landed
    // in a field counting seconds — and it is worth saying so rather than silently never expiring.
    amount
        .checked_mul(multiplier)
        .map(Duration::from_millis)
        .ok_or_else(|| anyhow!("`{value}` is longer than any deployment outlives"))
}

/// A non-secret backup label (WP-7.8): a recovery-key id or an encryption profile, as a manifest
/// binds it — 1 to 256 bytes of letters, digits and `.`, `_`, `:`, `/`, `-`.
fn backup_label(key: &str, value: &str) -> Result<String> {
    let value = value.trim();
    let allowed = |held: char| held.is_ascii_alphanumeric() || "._:/-".contains(held);
    if value.is_empty() || value.len() > 256 || !value.chars().all(allowed) {
        bail!(
            "reading {key}: `{value}` is not a label of 1 to 256 letters, digits, `.`, `_`, `:`, \
             `/` or `-`"
        );
    }
    Ok(value.to_owned())
}

fn parse_duration_allow_zero(value: &str) -> Result<Duration> {
    let trimmed = value.trim();
    if matches!(
        trimmed,
        "0" | "0s" | "0S" | "0ms" | "0MS" | "0Ms" | "0mS" | "0m" | "0M" | "0h" | "0H" | "0d" | "0D"
    ) {
        return Ok(Duration::ZERO);
    }
    parse_duration(trimmed)
}

fn parse_token_initial_expiry_policy(value: &str) -> Result<TokenInitialExpiryPolicy> {
    match value.trim() {
        "later" => Ok(TokenInitialExpiryPolicy::Later),
        "pic" => Ok(TokenInitialExpiryPolicy::Pic),
        "oauth" => Ok(TokenInitialExpiryPolicy::OAuth),
        other => {
            bail!("`{other}` is not an initial token expiry policy: expected later, pic or oauth")
        }
    }
}

/// Refuses a listen address that is not a host and a port: the Peer API's and the Platform Plane's.
pub(crate) fn check_listen_address(addr: &str) -> Result<()> {
    let port = addr
        .trim()
        .rsplit_once(':')
        .filter(|(host, _)| !host.is_empty())
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .filter(|port| *port != 0);
    if port.is_none() {
        bail!("`{addr}` is not a host and a port, such as `0.0.0.0:11443`");
    }
    Ok(())
}

/// Reads a setting written as a count, refusing zero.
///
/// A limit of zero would mean a surface that accepts nothing, which nobody configures on purpose and
/// which looks identical to a typo.
fn parse_count(value: &str) -> Result<u32> {
    let count: u32 = value
        .trim()
        .parse()
        .map_err(|_| anyhow!("`{value}` is not a count"))?;

    if count == 0 {
        bail!("a limit of zero accepts nothing at all");
    }

    Ok(count)
}

/// Reads a setting written as a size: a plain number of bytes, or one suffixed `k`, `M` or `G`.
pub(crate) fn parse_bytes(value: &str) -> Result<u64> {
    const KIB: u64 = 1024;

    let value = value.trim();
    let (digits, multiplier) = match value.strip_suffix(['k', 'K']) {
        Some(digits) => (digits, KIB),
        None => match value.strip_suffix(['m', 'M']) {
            Some(digits) => (digits, KIB * KIB),
            None => match value.strip_suffix(['g', 'G']) {
                Some(digits) => (digits, KIB * KIB * KIB),
                None => (value, 1),
            },
        },
    };

    let amount: u64 = digits
        .trim()
        .trim_end_matches(['b', 'B'])
        .trim()
        .parse()
        .map_err(|_| {
            anyhow!("`{value}` is not a size: expected something like 1M, 512k or 4096")
        })?;

    if amount == 0 {
        bail!("a size of zero accepts no request at all");
    }

    amount
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow!("`{value}` is larger than any machine has"))
}

/// Reads the list of peers a surface answers, one entry per line.
///
/// Blank lines are skipped, because a YAML list rendered into a block of text ends with one and
/// refusing it would make a correct configuration file an error.
/// Reads an allow list, one entry per line. A blank line between entries is no entry, but a list
/// that names no peer at all is refused (BUG-0418): read as no list, it would answer every
/// certificate the client CA signed.
pub(crate) fn parse_allowed(value: &str) -> Result<Vec<AllowedPeer>> {
    let allow: Vec<AllowedPeer> = value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::parse)
        .collect::<Result<_>>()?;
    if allow.is_empty() {
        bail!(
            "the list names no peer: an empty allow list would answer every certificate the client CA signed"
        );
    }
    Ok(allow)
}

/// Reports whether an address can only be reached from this host: `localhost`, or a loopback IP
/// address written literally (`127.0.0.0/8`, `::1`), a port or brackets aside.
///
/// The question being asked — *did the deployment write something only this machine can reach* —
/// is answered by what was written, and a host name other than `localhost` is whatever DNS says:
/// `127.example.invalid` is not a loopback address however it starts (BUG-0358). Anything
/// unrecognised is treated as reachable, which is the safe direction to be wrong in.
pub(crate) fn is_loopback(address: &str) -> bool {
    let address = address.trim();
    let host = match address.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => address,
    };
    host.eq_ignore_ascii_case("localhost")
        || crate::listener::ip_literal(address).is_some_and(|ip| ip.is_loopback())
}

/// Whether `text` is a key version: `v` and an integer of at least 1 without leading zeros, in
/// the signed 64-bit range (WP-3.3).
pub fn is_key_version(text: &str) -> bool {
    text.strip_prefix('v').is_some_and(|digits| {
        !digits.is_empty()
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.parse::<i64>().is_ok()
    })
}

/// Reads a setting written as a boolean.
pub(crate) fn parse_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        // Every spelling it takes, named (BUG-0218).
        other => bail!(
            "`{other}` is not a boolean: expected true or false (yes, on and 1 also read as true; \
             no, off and 0 as false)"
        ),
    }
}

/// The join a Data Plane Host makes by itself at start, from an invitation mounted as a file
/// (iteration 02, TD-5; `1-architecture/11` Join from an invitation file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostJoin {
    /// The invitation handoffs, version 1, as `host members invite create` prints them: one per
    /// membership, each joined once.
    pub invitation_files: Vec<PathBuf>,
    /// The coordinator's fingerprint, `sha256:<hex>`, stated apart from the invitation.
    pub pin_fingerprint: String,
    pub name: Option<String>,
    pub groups: Vec<String>,
}

/// What the layers state of `host.join`, before it is checked whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct HostJoinParts {
    invitation_file: Option<String>,
    pin_fingerprint: Option<String>,
    name: Option<String>,
    groups: Vec<String>,
}

/// Every setting this crate reads: the inventory the effective-configuration document is
/// restricted to, so a layer's stray pair — the process environment is a layer — is never
/// recorded as a setting (WP-2.5). A build's extra settings are declared beside them.
const CORE_SETTINGS: &[&str] = &[
    SETTING_HOST_COORDINATOR_ENDPOINTS,
    SETTING_HOST_JOIN_INVITATION_FILE,
    SETTING_HOST_JOIN_PIN_FINGERPRINT,
    SETTING_HOST_JOIN_NAME,
    SETTING_HOST_JOIN_GROUPS,
    SETTING_STREAM_SHIP_LINGER,
    SETTING_HOST_IDENTITY_SUITE,
    SETTING_HOST_IDENTITY_WITNESS,
    SETTING_HOST_IDENTITY_WITNESS_FILE,
    SETTING_HOST_PEERS,
    SETTING_ADMIN_PEER_SESSIONS,
    SETTING_ADMIN_ADDR,
    SETTING_ADMIN_PUBLIC_URL,
    SETTING_ADMIN_ALLOW,
    SETTING_ADMIN_TLS_CERT,
    SETTING_ADMIN_TLS_CLIENT_AUTH,
    SETTING_ADMIN_TLS_CLIENT_CA,
    SETTING_ADMIN_TLS_CRL,
    SETTING_ADMIN_TLS_KEY,
    SETTING_ADMIN_TLS_MIN_VERSION,
    SETTING_ASSURANCE_ADDED_CONTROLS,
    SETTING_ASSURANCE_PROFILE,
    SETTING_AUDIT_DIRECTORY,
    SETTING_AUDIT_PSEUDONYM_ENABLED,
    SETTING_AUDIT_PSEUDONYM_KEY_REF,
    SETTING_AUDIT_PSEUDONYM_KEY_VERSION,
    SETTING_AUDIT_REFUSALS,
    SETTING_AUDIT_RETENTION,
    SETTING_AUDIT_RETENTION_SECURITY,
    SETTING_AUDIT_CHECKPOINTS_MAX_LAG,
    SETTING_STREAM_CURSOR_TTL,
    SETTING_STREAM_ACKNOWLEDGED_RETENTION,
    SETTING_DUAL_CONTROL_APPROVAL_TTL,
    SETTING_BACKUP_RECOVERY_KEY_ID,
    SETTING_BACKUP_ENCRYPTION_PROFILE,
    SETTING_BACKUP_RECOVERY_KEY,
    SETTING_BACKUP_RETENTION,
    SETTING_BACKUP_DESTRUCTION,
    SETTING_AUDIT_SINK,
    SETTING_AUTHZ_CACHE_BYTES,
    SETTING_AUTHZ_CACHE_PARTITIONS,
    SETTING_AUTHZ_CACHE_ZONE_BYTES,
    SETTING_AUTHZ_CACHE_ZONE_PARTITIONS,
    SETTING_AUTHZ_MAX_EVALUATIONS,
    SETTING_AUTHZ_QUARANTINE_COOLDOWN,
    SETTING_AUTHZ_QUARANTINE_OVERRUNS,
    SETTING_AUTOGENERATE,
    SETTING_CONTROL_KEYS_DIRECTORY,
    SETTING_CONTROL_KEYS_ENABLED,
    SETTING_COPYRIGHT_HOLDER,
    SETTING_COPYRIGHT_YEAR,
    SETTING_DATA_KEYS_DIRECTORY,
    SETTING_DATA_KEYS_ENABLED,
    SETTING_DECISION_STORE_DIRECTORY,
    SETTING_DECISION_STORE_ENABLED,
    SETTING_DECISION_STORE_RETENTION,
    SETTING_DEVELOPMENT_MODE,
    SETTING_EVENTS_ALLOWED_LATENESS,
    SETTING_EVENTS_CLOCK_SKEW,
    SETTING_EVENTS_DIRECTORY,
    SETTING_EVENTS_ENABLED,
    SETTING_EVENTS_GROUP_COMMIT_DELAY,
    SETTING_EVENTS_MAX_BYTES,
    SETTING_EVENTS_MAX_RECORD_BYTES,
    SETTING_EVENTS_PULL_MAX_STALENESS,
    SETTING_EVENTS_PULL_MODE,
    SETTING_EVENTS_REPLAY_CONCURRENCY,
    SETTING_EVENTS_REPLAY_MAX_BYTES,
    SETTING_EVENTS_REPLAY_MAX_RECORDS,
    SETTING_EVENTS_REPLAY_PREWARM,
    SETTING_EVENTS_REPLAY_TIMEOUT,
    SETTING_EVENTS_RETENTION_MINIMUM,
    SETTING_EVENTS_SEGMENT_BYTES,
    SETTING_EVENTS_WARM_BYTES,
    SETTING_EVENTS_WARM_PARTITION_BYTES,
    SETTING_EVENTS_WARM_ZONE_BYTES,
    SETTING_EVENT_STORE_DIRECTORY,
    SETTING_EVENT_STORE_ENABLED,
    SETTING_EVENT_STORE_RETENTION,
    SETTING_EXPERIMENTAL_DOGWOOD,
    SETTING_GC_ENABLED,
    SETTING_GC_GRACE,
    SETTING_GC_MAX_REMOVALS,
    SETTING_GC_INTERVAL,
    SETTING_STORAGE_BACKEND,
    SETTING_STORAGE_POSTGRESQL_HOST,
    SETTING_STORAGE_POSTGRESQL_PORT,
    SETTING_STORAGE_POSTGRESQL_DATABASE,
    SETTING_STORAGE_POSTGRESQL_USER,
    SETTING_STORAGE_POSTGRESQL_PASSWORD_REF,
    SETTING_STORAGE_POSTGRESQL_SCHEMA,
    SETTING_STORAGE_POSTGRESQL_CA,
    SETTING_STORAGE_POSTGRESQL_POOL,
    SETTING_STORAGE_POSTGRESQL_TLS,
    SETTING_STORAGE_S3_ENDPOINT,
    SETTING_STORAGE_S3_REGION,
    SETTING_STORAGE_S3_BUCKET,
    SETTING_STORAGE_S3_PREFIX,
    SETTING_STORAGE_S3_ACCESS_KEY,
    SETTING_STORAGE_S3_SECRET_REF,
    SETTING_STORAGE_S3_SESSION_TOKEN_REF,
    SETTING_STORAGE_S3_CA,
    SETTING_STORAGE_S3_ENCRYPTION,
    SETTING_ISSUER,
    SETTING_KEYS_CUSTODY,
    SETTING_KEYS_DIRECTORY,
    SETTING_KEYS_ENABLED,
    SETTING_KEYS_IDENTITY_CUSTODY,
    SETTING_KEYS_TOKENS_CUSTODY,
    SETTING_KEYS_KEK_PROVIDER,
    SETTING_KEYS_KEK_REF,
    SETTING_KEYS_KEK_VERSION,
    SETTING_KEYS_KMS_ADDRESS,
    SETTING_KEYS_KMS_CA,
    SETTING_KEYS_KMS_MOUNT,
    SETTING_KEYS_KMS_TOKEN_REF,
    SETTING_KEYS_MAINTENANCE_INTERVAL,
    SETTING_KEYS_OPERATIONS_CUSTODY,
    SETTING_KEYS_PKCS11_MODULE,
    SETTING_KEYS_PKCS11_PIN_REF,
    SETTING_KEYS_PKCS11_TOKEN_LABEL,
    SETTING_KEYS_PREVIOUS_KEK_REF,
    SETTING_KEYS_PREVIOUS_KEK_VERSION,
    SETTING_KEYS_PUBLISH_AHEAD,
    SETTING_KEYS_RETAIN,
    SETTING_KEYS_ROTATE_EVERY,
    SETTING_LIMITS_BODY_BYTES,
    SETTING_LIMITS_INFLIGHT_BODY_BYTES,
    SETTING_LIMITS_CONCURRENT_REQUESTS,
    SETTING_LIMITS_CONNECTIONS,
    SETTING_LIMITS_CONNECTIONS_PER_PEER,
    SETTING_LIMITS_CONNECTION_LIFETIME,
    SETTING_LIMITS_HANDSHAKE_TIMEOUT,
    SETTING_LIMITS_HEADER_BYTES,
    SETTING_LIMITS_HEADER_FIELDS,
    SETTING_LIMITS_HEADER_TIMEOUT,
    SETTING_LIMITS_PEER_EXEMPT,
    SETTING_LIMITS_REQUEST_TIMEOUT,
    SETTING_LIMITS_WRITE_STALL_TIMEOUT,
    SETTING_LOG_ENABLED,
    SETTING_LOG_FORMAT,
    SETTING_LOG_LEVEL,
    SETTING_LOG_MODE,
    SETTING_LOG_ON_FULL,
    SETTING_LOG_SAMPLE_PERMITS,
    SETTING_LOG_SPOOL_AGE,
    SETTING_LOG_SPOOL_BYTES,
    SETTING_LOG_SPOOL_DIRECTORY,
    SETTING_MAX_BLOCKING,
    SETTING_EVALUATION_CONCURRENCY,
    SETTING_EVALUATION_QUEUE,
    SETTING_RESPONSE_SIGNING_CLOCK_SKEW,
    SETTING_RESPONSE_SIGNING_ENABLED,
    SETTING_RESPONSE_SIGNING_VALIDITY,
    SETTING_MEMBERSHIP_APPRAISAL_CONTROLS,
    SETTING_MEMBERSHIP_APPRAISAL_MAX_BINDING,
    SETTING_MIRRORS_ENABLED,
    SETTING_MIRRORS_EXPIRE_AFTER,
    SETTING_MIRRORS_READY_WITHOUT_MIRRORS,
    SETTING_MIRRORS_INTERVAL,
    SETTING_MIRRORS_JITTER,
    SETTING_MIRRORS_PARALLELISM,
    SETTING_MIRRORS_REAP_GRACE,
    SETTING_MIRRORS_REVOCATION_OBJECTIVE,
    SETTING_MIRRORS_STALE_AFTER,
    SETTING_MIRRORS_TIMEOUT,
    SETTING_NOTP_COMPRESSION,
    SETTING_NOTP_LEDGER_QUOTA_BYTES,
    SETTING_NOTP_MAX_BATCH_BYTES,
    SETTING_NOTP_MAX_BATCH_OBJECTS,
    SETTING_NOTP_MAX_PUSH_BYTES,
    SETTING_NOTP_MAX_PUSH_OBJECTS,
    SETTING_NOTP_TRANSFER_TTL,
    SETTING_OTEL_ENABLED,
    SETTING_OTEL_ENDPOINT,
    SETTING_OTEL_SAMPLE_RATE,
    SETTING_PUBLIC_DISCLOSE_BUILD,
    SETTING_PUBLIC_ERROR_DETAIL,
    SETTING_PUBLIC_GRPC_ADDR,
    SETTING_PUBLIC_GRPC_ENABLED,
    SETTING_PUBLIC_HTTP_ADDR,
    SETTING_PUBLIC_HTTP_ENABLED,
    SETTING_PUBLIC_PATH_PREFIX,
    SETTING_PUBLIC_TLS_ALLOW,
    SETTING_PUBLIC_TLS_CERT,
    SETTING_PUBLIC_TLS_CLIENT_AUTH,
    SETTING_PUBLIC_TLS_CLIENT_CA,
    SETTING_PUBLIC_TLS_CRL,
    SETTING_PUBLIC_TLS_KEY,
    SETTING_PUBLIC_TLS_MIN_VERSION,
    SETTING_PUBLIC_TLS_TERMINATED_UPSTREAM,
    SETTING_PUBLIC_TRUSTED_PROXIES,
    SETTING_SECRETS_DIRECTORY,
    SETTING_SECRETS_ENV_PREFIX,
    SETTING_SECRETS_COORDINATOR_ROOT_REF,
    SETTING_SECRETS_ZONE_KEY_VERSION,
    SETTING_SECRETS_PROVIDER,
    SETTING_SHUTDOWN_DEREGISTER_DELAY,
    SETTING_SHUTDOWN_DRAIN_TIMEOUT,
    SETTING_SHUTDOWN_RECOVER_DRAIN,
    SETTING_SHUTDOWN_TIMEOUT,
    SETTING_TELEMETRY_ADDR,
    SETTING_TELEMETRY_PUBLIC_URL,
    SETTING_TELEMETRY_TLS_CERT,
    SETTING_TELEMETRY_TLS_KEY,
    SETTING_TELEMETRY_TLS_MIN_VERSION,
    SETTING_TIME_MAX_CLOCK_SKEW,
    SETTING_PLATFORM_URL,
    SETTING_PLATFORM_IDENTIFIER,
    SETTING_PLATFORM_ANCHOR,
    SETTING_PLATFORM_REFRESH,
    SETTING_ATTESTATION_CERT,
    SETTING_ATTESTATION_KEY,
    SETTING_ATTESTATION_CHAIN,
    SETTING_ATTESTATION_SPIFFE_SOCKET,
    SETTING_ATTESTATION_SPIFFE_ID,
    SETTING_PEER_ADDR,
    SETTING_PEER_PUBLIC_URL,
    SETTING_REVOCATION_REFRESH,
    SETTING_REVOCATION_MAX_STALENESS,
    SETTING_DPOP_NONCE_LIFETIME,
    SETTING_DPOP_JTI_CACHE,
    SETTING_DPOP_JTI_PER_PRINCIPAL,
    SETTING_TENANTS_FENCE_ACK_TIMEOUT,
    SETTING_AUDIT_SHIP_INTERVAL,
    SETTING_AUDIT_CHECKPOINT_INTERVAL,
    SETTING_AUDIT_HOST_DEAD_AFTER,
    SETTING_AUDIT_QUARANTINE_RETENTION,
    SETTING_AUDIT_QUARANTINE_HOST_QUOTA,
    SETTING_AUDIT_QUARANTINE_QUOTA,
    SETTING_INVENTORY_REPORT_INTERVAL,
    SETTING_INVENTORY_HOST_DEAD_AFTER,
    SETTING_TLS_RELOAD,
    SETTING_TLS_RELOAD_INTERVAL,
    SETTING_VERSION,
    SETTING_WORKING_DIR,
];

/// The class of a setting (WP-2.9, owner decision of 2026-10-07): what may vary between two
/// instances that share one static file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingClass {
    /// Varies per instance at startup: listener binds and advertised addresses, volume paths,
    /// TLS bootstrap material, secret references and per-instance identifiers.
    Startup,
    /// The same for every instance of a deployment: one static file.
    Static,
}

impl SettingClass {
    /// The word `config/effective` publishes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Static => "static",
        }
    }
}

/// The core settings of class [`SettingClass::Startup`].
const STARTUP_SETTINGS: &[&str] = &[
    SETTING_WORKING_DIR,
    SETTING_HOST_JOIN_INVITATION_FILE,
    SETTING_HOST_JOIN_PIN_FINGERPRINT,
    SETTING_HOST_JOIN_NAME,
    SETTING_HOST_JOIN_GROUPS,
    SETTING_STREAM_SHIP_LINGER,
    SETTING_HOST_IDENTITY_SUITE,
    SETTING_HOST_IDENTITY_WITNESS,
    SETTING_HOST_IDENTITY_WITNESS_FILE,
    SETTING_PUBLIC_HTTP_ADDR,
    SETTING_PUBLIC_GRPC_ADDR,
    SETTING_TELEMETRY_ADDR,
    SETTING_TELEMETRY_PUBLIC_URL,
    SETTING_ADMIN_ADDR,
    SETTING_ADMIN_PUBLIC_URL,
    SETTING_AUDIT_DIRECTORY,
    SETTING_SECRETS_DIRECTORY,
    SETTING_EVENTS_DIRECTORY,
    SETTING_EVENT_STORE_DIRECTORY,
    SETTING_DECISION_STORE_DIRECTORY,
    SETTING_LOG_SPOOL_DIRECTORY,
    SETTING_KEYS_DIRECTORY,
    SETTING_CONTROL_KEYS_DIRECTORY,
    SETTING_DATA_KEYS_DIRECTORY,
    SETTING_AUDIT_PSEUDONYM_KEY_REF,
    SETTING_SECRETS_COORDINATOR_ROOT_REF,
    SETTING_KEYS_KEK_REF,
    SETTING_KEYS_PREVIOUS_KEK_REF,
    SETTING_KEYS_KMS_TOKEN_REF,
    SETTING_KEYS_KMS_CA,
    SETTING_KEYS_PKCS11_MODULE,
    SETTING_KEYS_PKCS11_PIN_REF,
    SETTING_PUBLIC_TLS_CERT,
    SETTING_PUBLIC_TLS_KEY,
    SETTING_PUBLIC_TLS_CLIENT_CA,
    SETTING_PUBLIC_TLS_CLIENT_AUTH,
    SETTING_PUBLIC_TLS_CRL,
    SETTING_ADMIN_TLS_CERT,
    SETTING_ADMIN_TLS_KEY,
    SETTING_ADMIN_TLS_CLIENT_CA,
    SETTING_ADMIN_TLS_CLIENT_AUTH,
    SETTING_ADMIN_TLS_CRL,
    SETTING_TELEMETRY_TLS_CERT,
    SETTING_TELEMETRY_TLS_KEY,
    SETTING_PLATFORM_ANCHOR,
    SETTING_ATTESTATION_CERT,
    SETTING_ATTESTATION_KEY,
    SETTING_ATTESTATION_CHAIN,
    SETTING_ATTESTATION_SPIFFE_SOCKET,
    SETTING_ATTESTATION_SPIFFE_ID,
    SETTING_PEER_ADDR,
    SETTING_PEER_PUBLIC_URL,
];

/// The name endings of a startup setting: binds, public URLs, paths, key references, TLS
/// material.
const STARTUP_SHAPES: &[&str] = &[
    "_ADDR",
    "_PUBLIC_URL",
    "_DIRECTORY",
    "_KEY_REF",
    "_TLS_CERT",
    "_TLS_KEY",
    "_TLS_CLIENT_CA",
    "_TLS_CLIENT_AUTH",
    "_TLS_CRL",
];

/// The class of `key`: a core setting by the list above; a setting a build declares by its
/// shape (`*_ADDR`, `*_PUBLIC_URL`, `*_DIRECTORY`, `*_KEY_REF` and TLS material are startup).
pub fn setting_class(key: &str) -> SettingClass {
    if STARTUP_SETTINGS.contains(&key)
        || (!CORE_SETTINGS.contains(&key)
            && STARTUP_SHAPES.iter().any(|suffix| key.ends_with(suffix)))
    {
        SettingClass::Startup
    } else {
        SettingClass::Static
    }
}

/// The variables of the image's build that share the `PERMGUARD_` prefix and are not settings.
const BUILD_VARIABLES: &[&str] = &["PERMGUARD_BUILD_", "PERMGUARD_COPYRIGHT_"];

/// The `PERMGUARD_*` variables Permguard's own clients read — the CLI, the SDKs and the bench —
/// named exactly, which the server passes over (BUG-0069). One environment shared by a server and
/// its clients is the usual developer shell, CI job and compose file; a misspelt or retired name of
/// a server setting is none of these, and still fails startup by name. The CLI's test
/// `every_client_variable_is_known_to_the_server` keeps this list whole.
pub const CLIENT_VARIABLES: &[&str] = &[
    // The CLI.
    "PERMGUARD_ACCESS_KEY",
    "PERMGUARD_AUTHOR",
    "PERMGUARD_AUTHORITY_ENDPOINT",
    "PERMGUARD_AUTHORITY_TLS_CA_FILE",
    "PERMGUARD_AUTHORITY_TLS_SERVER_NAME",
    "PERMGUARD_CLIENT_SCOPE",
    "PERMGUARD_CONFIG",
    "PERMGUARD_CONTROL_PLANE_ENDPOINT",
    "PERMGUARD_DATA_PLANE_ENDPOINT",
    "PERMGUARD_HOST_ENDPOINT",
    "PERMGUARD_SECRET_KEY_FILE",
    "PERMGUARD_TLS_CA_FILE",
    "PERMGUARD_TLS_CERT_FILE",
    "PERMGUARD_TLS_KEY_FILE",
    "PERMGUARD_TLS_KEY_REF",
    "PERMGUARD_TLS_SERVER_NAME",
    "PERMGUARD_TLS_SKIP_VERIFY",
    "PERMGUARD_TOKEN_FILE",
    "PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE",
    // The SDKs.
    "PERMGUARD_PDP_URL",
    // The bench.
    "PERMGUARD_GRPC_ADDR",
    "PERMGUARD_LEDGER",
    "PERMGUARD_PROFILE",
    "PERMGUARD_TEMPORAL_LEDGER",
    "PERMGUARD_TEMPORAL_PROFILE",
    "PERMGUARD_TEMPORAL_RUN_ID",
    "PERMGUARD_TEMPORAL_ZONE",
    "PERMGUARD_URL",
    "PERMGUARD_ZONE",
];

/// One setting in force, as `config/effective` reports it: its value (or the image default
/// rendered, when no layer supplied it), the layer it came from and its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSetting {
    pub key: String,
    /// `None` when the setting is unset and has no default: an optional value nobody stated.
    pub value: Option<String>,
    /// `None` when no layer supplied it: the image default.
    pub origin: Option<SettingOrigin>,
    pub class: SettingClass,
}

/// Whether `key` is a setting this build reads: one of [`CORE_SETTINGS`] or a declared extra.
fn is_known_setting(key: &str, declared: &BTreeSet<String>) -> bool {
    key.starts_with("PERMGUARD_") && (CORE_SETTINGS.contains(&key) || declared.contains(key))
}

fn is_declared_listen_address(key: &str) -> bool {
    key.strip_prefix("PERMGUARD_")
        .is_some_and(|key| key.ends_with("_HTTP_ADDR") || key.ends_with("_GRPC_ADDR"))
}

fn setting_label(key: &str) -> String {
    key.strip_prefix("PERMGUARD_")
        .unwrap_or(key)
        .to_ascii_lowercase()
        .replace('_', ".")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// BUG-0358: a loopback address is `localhost` or a loopback IP written literally, never a host
    /// name that merely starts like one.
    #[test]
    fn only_localhost_and_a_literal_loopback_address_are_loopback() {
        for loopback in [
            "localhost",
            "LOCALHOST",
            "localhost:9000",
            "127.0.0.1",
            "127.0.0.1:5432",
            "127.8.9.10",
            "::1",
            "[::1]",
            "[::1]:9000",
        ] {
            assert!(is_loopback(loopback), "{loopback}");
        }
        for reachable in [
            "127.example.invalid",
            "127.example.invalid:9000",
            "localhost.example.com",
            "localhost:1@10.0.0.1",
            "10.0.0.1",
            "10.0.0.1:9000",
            "0.0.0.0:5443",
            "[::]:5443",
            "::ffff:10.0.0.1",
            "",
        ] {
            assert!(!is_loopback(reachable), "{reachable}");
        }
    }

    /// BUG-0218: a refused boolean names every spelling that is read.
    #[test]
    fn a_refused_boolean_names_every_spelling_read() {
        for (spelled, read) in [
            ("yes", true),
            ("On", true),
            ("1", true),
            ("no", false),
            ("OFF", false),
            ("0", false),
        ] {
            assert_eq!(parse_bool(spelled).expect(spelled), read, "{spelled}");
        }
        let refused = parse_bool("maybe").expect_err("not a boolean").to_string();
        for spelling in ["true", "false", "yes", "on", "1", "no", "off", "0"] {
            assert!(refused.contains(spelling), "{spelling}: {refused}");
        }
    }

    /// WP-8.1: `client_auth: optional` needs an authority for the certificates presented, and
    /// cannot stand beside an allow list; `required` and a plain TLS listener pass unchecked.
    #[test]
    fn an_optional_client_certificate_needs_an_authority_and_no_allow_list() {
        let optional = TlsSettings::new("c", "k").with_client_auth(crate::ClientAuth::Optional);
        assert!(check_client_auth(&optional, "x").is_err(), "no authority");
        assert!(check_client_auth(&optional.clone().with_client_ca("ca"), "x").is_ok());
        let listed = optional
            .with_client_ca("ca")
            .with_allow(vec!["cn:ops".parse().expect("an entry")]);
        assert!(
            check_client_auth(&listed, "x").is_err(),
            "beside an allow list"
        );
        assert!(check_client_auth(&TlsSettings::new("c", "k"), "x").is_ok());
        assert_eq!(
            "optional".parse::<crate::ClientAuth>().expect("a word"),
            crate::ClientAuth::Optional
        );
        assert!("sometimes".parse::<crate::ClientAuth>().is_err());
    }

    /// The startup list is the registry's, and a core setting shaped like a bind, a path, a
    /// reference or TLS material is in it: a new one added to [`CORE_SETTINGS`] alone would be
    /// published as `static` and fail here instead.
    #[test]
    fn every_startup_shaped_core_setting_is_listed_as_startup() {
        for key in STARTUP_SETTINGS {
            assert!(CORE_SETTINGS.contains(key), "{key} is not a core setting");
        }
        for key in CORE_SETTINGS {
            if STARTUP_SHAPES.iter().any(|suffix| key.ends_with(suffix)) {
                assert_eq!(setting_class(key), SettingClass::Startup, "{key}");
            }
        }
    }
}
