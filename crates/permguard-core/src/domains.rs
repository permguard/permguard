// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every string that names a Permguard artifact on a wire or under a hash, written once.
//!
//! A domain string is part of what a signature or a digest means: `SHA-256("permguard.decision.v1\n"
//! || bytes)` and `SHA-256("permguard.event.record.v1\n" || bytes)` can never collide, because the
//! prefix is different, and a decision batch can never be replayed as an event batch, because the
//! protected `typ` is different. That property holds only while every crate spells each string the
//! same way, so the strings live here and nowhere else. A test in this crate scans the workspace
//! for a domain literal outside this module and fails the build when it finds one.
//!
//! The registry is append-only within a major protocol version. A retired string stays here, marked
//! as legacy, so that evidence written under it remains verifiable for its retention lifetime.
//!
//! # Families
//!
//! * [`digest`] — prefixes of digests and MACs. Each ends with `\n` so that concatenation is never
//!   ambiguous; the terminal byte is part of the constant.
//! * [`protected`] — protected `typ` and COSE content-type values of signed containers.
//! * [`interface`] — evaluation interfaces and service contracts, as manifests and discovery spell
//!   them.
//! * [`media`] — media types of ledger objects and transfer bodies.
//! * [`record`] — envelope names of evidence records.
//! * [`artifact`], [`input`], [`event`], [`producer`] — the registered type names a manifest, a request
//!   or a stream record asserts.
//! * [`capability`] — capability URNs a discovery document lists.
//! * [`annotation`] — tree-entry annotations of the object model.
//! * [`format`] — format labels of files the Host writes.
//! * [`kdf`] — labels inside HKDF `info` tuples.
//! * [`grpc`] — the gRPC services the lifecycle gate names: the planes' own, open in every phase,
//!   and those with a discovery or key method open before Ready.

/// Prefixes of digests and MACs. Every value ends with `\n`.
pub mod digest {
    /// A ring's public-set digest.
    pub const KEY_SET: &str = "permguard.key-set.v1\n";
    /// The closure a mirror verified, as its checkpoint names it: the sorted digests of every
    /// object reachable from the head (WP-7.2c).
    pub const MIRROR_CLOSURE: &str = "permguard.mirror.closure.v1\n";
    /// A snapshot's inventory, and each of its roots: the files the snapshot manifest binds
    /// (WP-7.8).
    pub const SNAPSHOT_INVENTORY: &str = "permguard.snapshot.inventory.v1\n";
    /// A backup recovery key's id: its fingerprint (TS-5).
    pub const BACKUP_RECOVERY_KEY: &str = "permguard.backup.recovery-key.v1\n";
    /// A ledger or zone export's bundle, as its manifest binds it (WP-7.10).
    pub const LEDGER_EXPORT_BUNDLE: &str = "permguard.ledger.export.bundle.v1\n";
    /// An audit record.
    pub const AUDIT_RECORD: &str = "permguard.audit.record.v1\n";
    /// The associated data of a local user's sealed second factor (WP-8.1).
    pub const FACTOR_SEAL: &str = "permguard.factor.seal.v1\n";
    /// An audit pseudonym.
    pub const AUDIT_PSEUDONYM: &str = "permguard.audit.pseudonym.v1\n";
    /// An audit checkpoint envelope, as the next checkpoint and an anchor cite it (WP-3.7).
    pub const AUDIT_CHECKPOINT: &str = "permguard.audit.checkpoint.v1\n";
    /// The MAC of an audit read's cursor, under a key of the process (WP-3.7).
    pub const AUDIT_CURSOR: &str = "permguard.audit.cursor.v1\n";
    /// The name of a trail at the Audit Plane: its Host, its space and its class and resource
    /// (`req1-iam-community.md` Audit reads, `{trail}`).
    pub const AUDIT_PLANE_TRAIL: &str = "permguard.audit-plane.trail.v1\n";
    /// What a plan changes: its operation, target, revision and parameters, as its receipt and
    /// each approval name them (WP-3.9).
    pub const OPERATION_PLAN_BODY: &str = "permguard.operation.plan-body.v1\n";
    /// The external witness of a Host identity: over `INIT`, `VOLUME_ID` and the first identity
    /// fingerprint (WP-2.2).
    pub const HOST_IDENTITY_WITNESS: &str = "permguard.host.identity.witness.v1\n";
    /// A Host succession record, as the next record and the identity document cite it (WP-2.2).
    pub const HOST_SUCCESSION: &str = "permguard.host.succession.v1\n";
    /// A session `hello`, as the transcript cites it (WP-2.3).
    pub const HOST_SESSION_HELLO: &str = "permguard.host.session.hello.v1\n";
    /// A session `challenge`, as the transcript cites it (WP-2.3).
    pub const HOST_SESSION_CHALLENGE: &str = "permguard.host.session.challenge.v1\n";
    /// An enrollment request, as the session `hello` and transcript cite it (WP-4.1).
    pub const MEMBERSHIP_REQUEST: &str = "permguard.membership.request.v1\n";
    /// What an enrollment's token signature signs, before both Host ids and the exporter (WP-4.1).
    pub const MEMBERSHIP_ENROLL: &str = "permguard.membership.enroll.v1\n";
    /// The seed of an invitation's Ed25519 key pair, derived from its token (WP-4.1).
    pub const MEMBERSHIP_TOKEN_KEY: &str = "permguard.membership.token-key.v1\n";
    /// A signed membership manifest, as its successor and the history cite it (WP-4.1).
    pub const MEMBERSHIP_MANIFEST: &str = "permguard.membership.manifest.v1\n";
    /// The hash chain of the membership journal (WP-4.1).
    pub const MEMBERSHIP_JOURNAL: &str = "permguard.membership.journal.v1\n";
    /// A signed stream run statement, as STATE and its successor's predecessor cite it (WP-5.1).
    pub const STREAM_RUN: &str = "permguard.stream.run.v1\n";
    /// The transcript of a `zone.secrets` delivery: the tuples, the session nonce and the
    /// confirmation MACs, never a key (WP-4.7).
    pub const MEMBERSHIP_ZONE_TRANSCRIPT: &str = "permguard.membership.zone-transcript.v1\n";
    /// A coordinator's appraisal policy, as an assurance binding names its revision (WP-4.2).
    pub const MEMBERSHIP_APPRAISAL_POLICY: &str = "permguard.membership.appraisal-policy.v1\n";
    /// The nonce attestation evidence is bound to: one coordinator, membership and state (WP-4.2).
    pub const MEMBERSHIP_ASSURANCE_NONCE: &str = "permguard.membership.assurance-nonce.v1\n";
    /// One piece of attestation evidence, kept by this digest alone (WP-4.2).
    pub const MEMBERSHIP_ASSURANCE_EVIDENCE: &str = "permguard.membership.assurance-evidence.v1\n";
    /// An operator's approval of one control, kept in the audit and cited by this digest (WP-4.2).
    pub const MEMBERSHIP_OPERATOR_APPROVAL: &str = "permguard.membership.operator-approval.v1\n";
    /// The result of an appraisal: the member, the tasks, the policy and the claims (WP-4.2).
    pub const MEMBERSHIP_ASSURANCE_RESULT: &str = "permguard.membership.assurance-result.v1\n";
    /// An assurance binding, as a task admission answers it (WP-4.2).
    pub const MEMBERSHIP_ASSURANCE_BINDING: &str = "permguard.membership.assurance-binding.v1\n";
    /// The connection a task session's lease binds: the digest of its RFC 9266 exporter (WP-4.3).
    pub const MEMBERSHIP_LEASE_CHANNEL: &str = "permguard.membership.lease-channel.v1\n";
    /// The witness of a secret at one version, and of a delivered zone key (WP-3.3).
    pub const SECRET_WITNESS: &str = "permguard.secret.witness.v1\n";
    /// A decision record.
    pub const DECISION_RECORD: &str = "permguard.decision.v1\n";
    /// A normalized evaluation request, as a signed decision response cites it.
    pub const DECISION_REQUEST: &str = "permguard.decision.request.v1\n";
    /// An unsigned decision-response body, as a signed decision response cites it.
    pub const DECISION_RESPONSE_BODY: &str = "permguard.decision.response-body.v1\n";
    /// An event record.
    pub const EVENT_RECORD: &str = "permguard.event.record.v1\n";
    /// The caller's occurrence, before stream fields are added.
    pub const EVENT_OCCURRENCE: &str = "permguard.event.occurrence.v1\n";
    /// A history key over ordered pin values.
    pub const EVENT_HISTORY: &str = "permguard.event.history.v1\n";
    /// A keyed decision-input tag.
    pub const INPUT_TAG: &str = "permguard.input.v1\n";
    /// The fingerprint of a key: the first 16 bytes of HMAC-SHA256 under the key of this label
    /// alone, which names the key without revealing it (BUG-0344).
    pub const KEY_FINGERPRINT: &str = "permguard.key-fingerprint.v1\n";
    /// The v1 cursor MAC; legacy, verified only by the v1 codec.
    pub const STREAM_CURSOR_V1: &str = "permguard.stream.cursor.v1\n";
    /// The v2 cursor MAC, carrying key id and expiry.
    pub const STREAM_CURSOR_V2: &str = "permguard.stream.cursor.v2\n";
    /// The MAC of a sealed watermark, a page's `high_watermark` an export echoes as `until`
    /// (BUG-0490).
    pub const STREAM_WATERMARK_V1: &str = "permguard.stream.watermark.v1\n";
    /// The digest of a normalized filter set bound into a cursor.
    pub const STREAM_FILTERS: &str = "permguard.stream.filters.v1\n";
    /// A NOTP ref-state digest.
    pub const NOTP_REF_STATE: &str = "permguard.notp.ref-state.v1\n";
    /// A language descriptor, over its RFC 8785 canonical JSON.
    pub const LANGUAGE_DESCRIPTOR: &str = "permguard.language.descriptor.v1\n";
    /// Content-derived policy identity. No terminal byte: the input is authored bytes of fixed length.
    pub const POLICY_ID: &str = "permguard.policy.id.v1";
}

/// Protected `typ` values and COSE content types of signed containers.
pub mod protected {
    pub const HOST_IDENTITY: &str = "permguard.host.identity.v1";
    pub const HOST_PROOF: &str = "permguard.host.proof.v1";
    pub const HOST_SESSION: &str = "permguard.host.session.v1";
    pub const HOST_SUCCESSION: &str = "permguard.host.succession.v1";
    pub const HOST_RING_BINDING: &str = "permguard.host.ring-binding.v1";
    /// A Host's enrollment at a coordinator: its identity key, bound to its `host_id`, and the
    /// coordinator's challenge, signed by that key (`req1-iam-community.md` Key registration).
    pub const HOST_ENROLLMENT: &str = "permguard.host.enrollment.v1";
    /// A space's key registration: one COSE_Sign by the Host's identity key, the attestation key
    /// and every key it registers (`req1-iam-community.md` Key registration).
    pub const HOST_KEY_REGISTRATION: &str = "permguard.host.key-registration.v1";
    /// The manifest of a verification bundle, under `host.operations` (WP-3.4).
    pub const KEYS_BUNDLE: &str = "permguard.keys.bundle.v1";
    pub const HOST_GRANT: &str = "permguard.host.grant.v1";
    pub const MEMBERSHIP_MANIFEST: &str = "permguard.membership.manifest.v1";
    pub const MEMBERSHIP_LEASE: &str = "permguard.membership.lease.v1";
    pub const OPERATION_PLAN: &str = "permguard.operation.plan.v1";
    /// The Host's attestation of one principal's approval of a plan (WP-3.9).
    pub const OPERATION_APPROVAL: &str = "permguard.operation.approval.v1";
    pub const SNAPSHOT_MANIFEST: &str = "permguard.snapshot.manifest.v1";
    /// A member Host's statement that its drain completed, under `host.operations` (TD-2).
    pub const DRAIN_RECEIPT: &str = "permguard.drain.receipt.v1";
    pub const LEDGER_EXPORT: &str = "permguard.ledger.export.v1";
    pub const STREAM_RUN: &str = "permguard.stream.run.v1";
    pub const AUDIT_CHECKPOINT: &str = "permguard.audit.checkpoint.v1";
    pub const DECISION_BATCH: &str = "permguard.decision.batch.v1";
    pub const EVENT_BATCH: &str = "permguard.event.batch.v1";
    /// The coordinator's observation checkpoint of an `events.import` resource, under
    /// `control.attest` (WP-6.2c).
    pub const EVENT_IMPORT_CHECKPOINT: &str = "permguard.event.import-checkpoint.v1";
    pub const DECISION_RESPONSE: &str = "permguard.decision.response.v1";
    /// The NOTP head statement, a COSE content type rather than a bare name.
    pub const NOTP_HEAD: &str = "application/vnd.permguard.head.v1+cbor";
}

/// Record-type names carried inside evidence records, distinct from the digest prefixes.
pub mod record {
    /// The envelope name of a decision record.
    pub const DECISION_V1: &str = "permguard.decision.v1";
    /// The envelope name of an event record.
    pub const EVENT_V1: &str = "permguard.event.record.v1";
}

/// Evaluation interfaces and service contracts.
pub mod interface {
    /// The stateless decision interface.
    pub const PDP_NATIVE_V1: &str = "permguard.api.pdp.native.v1";
    /// The temporal decision interface.
    pub const PDP_TEMPORAL_V1ALPHA1: &str = "permguard.api.pdp.temporal.v1alpha1";
    /// The legacy spelling of [`PDP_NATIVE_V1`]: accepted in manifests, never generated.
    pub const PDP_V1_LEGACY: &str = "permguard.pdp.v1";
    /// Decision evidence shipping and reads.
    pub const DECISIONS_NATIVE_V1: &str = "permguard.api.decisions.native.v1";
    /// Event evidence shipping, import and reads.
    pub const EVENTS_NATIVE_V1ALPHA1: &str = "permguard.api.events.native.v1alpha1";
    /// The archive format `events export` writes.
    pub const EVENTS_EXPORT_V1ALPHA1: &str = "permguard.events.export.v1alpha1";
    /// The archive format `decisions export` writes (WP-6.3b, owner decision of 2026-10-20): a
    /// format identifier, never a record or signature domain.
    pub const DECISIONS_EXPORT_V1: &str = "permguard.decisions.export.v1";
    /// The languages model's conformance gate, as discovery names the record of each runtime
    /// (TL-6): a contract identifier, never a record or signature domain.
    pub const LANGUAGE_CONFORMANCE_V1: &str = "permguard.language.conformance.v1";
}

/// Media types of ledger objects and transfer bodies.
pub mod media {
    pub const NOTP_V1_CBOR: &str = "application/vnd.permguard.notp.v1+cbor";
    pub const MANIFEST_V1_CBOR: &str = "application/vnd.permguard.manifest.v1+cbor";
    /// The prefix every policy media type shares.
    pub const POLICY_PREFIX: &str = "application/vnd.permguard.policy.";
    pub const POLICY_CEDAR: &str = "application/vnd.permguard.policy.cedar";
    pub const POLICY_REGO: &str = "application/vnd.permguard.policy.rego";
    pub const POLICY_DOGWOOD: &str = "application/vnd.permguard.policy.dogwood";
    pub const SCHEMA_CEDAR: &str = "application/vnd.permguard.schema.cedar";
    pub const SCHEMA_REGO_JSON: &str = "application/vnd.permguard.schema.rego+json";
    /// The whole-input Rego schema, `permguard.rego.schema.v2`, authored as `.regoinput`.
    pub const SCHEMA_REGO_INPUT_JSON: &str = "application/vnd.permguard.schema.rego.input+json";
    pub const DOGWOOD_ACTION_SCHEMA: &str = "application/vnd.permguard.dogwood.action-schema";
    pub const DOGWOOD_EVENT_SCHEMA: &str = "application/vnd.permguard.dogwood.event-schema";
    pub const DOGWOOD_MACROS: &str = "application/vnd.permguard.dogwood.macros";
    pub const DOGWOOD_PROVIDERS: &str = "application/vnd.permguard.dogwood.providers";
    pub const DOGWOOD_PROJECTIONS: &str = "application/vnd.permguard.dogwood.projections";
    pub const DOGWOOD_PROVIDER_RHAI: &str = "application/vnd.permguard.dogwood.provider.rhai";
}

/// Registered artifact types a partition declares.
pub mod artifact {
    pub const CEDAR_SCHEMA_V1: &str = "permguard.cedar.schema.v1";
    pub const REGO_SCHEMA_V1: &str = "permguard.rego.schema.v1";
    /// The whole-input Rego schema the `regulated` profile requires.
    pub const REGO_SCHEMA_V2: &str = "permguard.rego.schema.v2";
    pub const DOGWOOD_ACTION_SCHEMA_V1: &str = "permguard.dogwood.action-schema.v1";
    pub const DOGWOOD_EVENT_SCHEMA_V1: &str = "permguard.dogwood.event-schema.v1";
    pub const DOGWOOD_MACROS_V1: &str = "permguard.dogwood.macros.v1";
    pub const DOGWOOD_PROVIDERS_V1: &str = "permguard.dogwood.providers.v1";
    pub const DOGWOOD_PROVIDER_RHAI_V1: &str = "permguard.dogwood.provider.rhai.v1";
    /// The fields a version 2 partition projects to one side only (TL-5c).
    pub const DOGWOOD_PROJECTIONS_V1: &str = "permguard.dogwood.projections.v1";
}

/// Registered partition-input types a request asserts.
pub mod input {
    pub const CEDAR_ENTITIES_V1: &str = "permguard.cedar.entities.v1";
    pub const REGO_DATA_V1: &str = "permguard.rego.data.v1";
}

/// Registered event types a temporal occurrence carries.
pub mod event {
    pub const DOGWOOD_V1: &str = "permguard.dogwood.event.v1";
    /// One canonical field map, projected by the server (TL-5c, owner decision of 2026-10-21).
    pub const DOGWOOD_V2: &str = "permguard.dogwood.event.v2";
}

/// Registered producer classes of event streams.
pub mod producer {
    pub const DATA_PLANE_V1: &str = "permguard.event.producer.data-plane.v1";
}

/// The URN prefixes of subjects.
pub mod subject {
    /// A Host: `urn:permguard:host:v1:<host_id>` (WP-2.2).
    pub const HOST_V1_PREFIX: &str = "urn:permguard:host:v1:";
}

/// The JWT `typ` values the standards fix, which carry no version of Permguard's: the standard is
/// the version.
pub mod jwt {
    /// An access token, RFC 9068 (iteration 02, WP-11.4).
    pub const ACCESS_TOKEN: &str = "at+jwt";
    /// A token status list, `draft-ietf-oauth-status-list-21` (iteration 02, WP-11.5).
    pub const STATUS_LIST_TOKEN: &str = "statuslist+jwt";
    /// The authorities the Authority Plane publishes, one document signed with its `trust` key
    /// set (`req1-iam-community.md` Who the server is): Permguard's own profile of a JWS.
    pub const AUTHORITIES: &str = "authorities+jwt";
}

/// Capability URNs listed by discovery documents.
pub mod capability {
    pub const PDP_V1_PREFIX: &str = "urn:permguard:pdp:v1:";
    pub const PDP_V1_STORE_IN_PAYLOAD: &str = "urn:permguard:pdp:v1:store-in-payload";
    pub const PDP_V1_PROFILE_SELECTION: &str = "urn:permguard:pdp:v1:profile-selection";
    pub const PDP_V1_PARTITION_INPUTS: &str = "urn:permguard:pdp:v1:partition-inputs";
    pub const PDP_V1_PRINCIPAL: &str = "urn:permguard:pdp:v1:principal";
    pub const PDP_V1_STRUCTURED_REASONS: &str = "urn:permguard:pdp:v1:structured-reasons";
    pub const PDP_V1_BOXCARRING: &str = "urn:permguard:pdp:v1:boxcarring";
    /// A request may ask for a response signed under `data.attest` (WP-6.6b): listed exactly
    /// when signing is enabled.
    pub const PDP_V1_SIGNED_RESPONSE: &str = "urn:permguard:pdp:v1:signed-response";
    pub const TEMPORAL_V1ALPHA1_STORE_IN_PAYLOAD: &str =
        "urn:permguard:pdp:temporal:v1alpha1:store-in-payload";
    pub const TEMPORAL_V1ALPHA1_TYPED_EVENTS: &str =
        "urn:permguard:pdp:temporal:v1alpha1:typed-events";
    pub const TEMPORAL_V1ALPHA1_SCHEMA_DERIVED_PINS: &str =
        "urn:permguard:pdp:temporal:v1alpha1:schema-derived-pins";
    pub const TEMPORAL_V1ALPHA1_HISTORY_RECEIPTS: &str =
        "urn:permguard:pdp:temporal:v1alpha1:history-receipts";
    pub const TEMPORAL_V1ALPHA1_DURABLE_BEFORE_DECIDED: &str =
        "urn:permguard:pdp:temporal:v1alpha1:durable-before-decided";
}

/// Tree-entry annotations of the object model.
pub mod annotation {
    pub const POLICY_ID: &str = "permguard.policy.id";
    pub const POLICY_ALIAS: &str = "permguard.policy.alias";
    pub const POLICY_KIND: &str = "permguard.policy.kind";
}

/// The controls of the assurance profiles and the relaxations a profile may permit, as discovery
/// and `GET /host/v1/status` publish them (WP-2.8, owner decision of 2026-10-06).
pub mod assurance {
    pub const EVIDENCE_REQUIRED: &str = "evidence.required";
    pub const SCHEMA_PARTITION: &str = "schema.partition";
    pub const SCHEMA_WARNINGS_AS_ERRORS: &str = "schema.warnings_as_errors";
    pub const SCHEMA_REGO_INPUT: &str = "schema.rego_input";
    pub const INTERFACES_EXPLICIT: &str = "interfaces.explicit";
    pub const ENGINE_BOUNDED: &str = "engine.bounded";
    pub const RUNTIME_EXPERIMENTAL_GATED: &str = "runtime.experimental_gated";
    pub const RUNTIME_EXPERIMENTAL_FORBIDDEN: &str = "runtime.experimental_forbidden";
    pub const PROVIDER_SUPERVISED: &str = "provider.supervised";
    pub const GRPC_LOSSLESS_SUBSET: &str = "grpc.lossless_subset";
    pub const GRPC_STRICT_DECODER: &str = "grpc.strict_decoder";
    pub const CUSTODY_ENCRYPTED: &str = "custody.encrypted";
    pub const CUSTODY_HSM: &str = "custody.hsm";
    pub const AUDIT_EXTERNAL_CHECKPOINTS: &str = "audit.external_checkpoints";
    pub const IDENTITY_WITNESS: &str = "identity.witness";
    pub const OPERATIONS_DUAL_CONTROL: &str = "operations.dual_control";
    pub const TLS_1_3_ONLY: &str = "tls.1_3_only";
    pub const DECISIONS_INCLUDE_NAMED: &str = "decisions.include_named";
    pub const AUTHZ_PUBLIC_READ_ONLY: &str = "authz.public_read_only";
    pub const AUTHZ_PUBLIC_NONE: &str = "authz.public_none";
    pub const RELAX_EVIDENCE_BEST_EFFORT: &str = "evidence.best_effort";
    pub const RELAX_SCHEMA_REGO_INPUT_ABSENT: &str = "schema.rego_input_absent";
    pub const RELAX_GRPC_TRANSPORT_PARITY_PARTIAL: &str = "grpc.transport_parity_partial";
    pub const RELAX_TLS_1_2_COMPAT: &str = "tls.1_2_compat";
    pub const RELAX_CUSTODY_PLAINTEXT: &str = "custody.plaintext";
    pub const RELAX_TLS_TERMINATED_UPSTREAM: &str = "tls.terminated_upstream";
    pub const RELAX_DECISIONS_INCLUDE_ALL: &str = "decisions.include_all";
    pub const RELAX_AUTHZ_PUBLIC: &str = "authz.public";
    pub const RELAX_AUTHZ_PUBLIC_WRITE: &str = "authz.public_write";
}

/// Format labels of files the Host writes, bound into their associated data.
pub mod format {
    /// A private key sealed at rest under envelope encryption.
    pub const SEALED_KEY_V1: &str = "permguard.sealed-key.v1";
    /// A 256-bit secret sealed at rest by a key-encryption key held outside the store that keeps
    /// it: a delivered zone key, a cursor root (iteration 03, WP-27.5).
    pub const SEALED_SECRET_V1: &str = "permguard.sealed-secret.v1";
    /// The source marker of the grant store's snapshot (`permguard_host::authz::store`).
    pub const AUTHZ_SNAPSHOT_V1: &str = "permguard.host.authz.snapshot.v1";
    /// The kind of the plan file an offline identity reset writes and its run confirms (WP-4.1).
    pub const IDENTITY_RESET_PLAN_V1: &str = "permguard.host.identity.reset.offline.v1";
    /// The kind of the plan file `host roles apply plan` writes and its run confirms (WP-8.1).
    pub const ROLES_APPLY_PLAN_V1: &str = "permguard.roles.apply.plan.v1";
    /// The wrapping algorithm of a key-encryption key held in the secret store (WP-3.2):
    /// AES-256-GCM, `nonce ‖ ciphertext ‖ tag`, the wrap context as associated data.
    pub const SECRET_KEK_WRAP_V1: &str = "permguard.local-kek.aes-256-gcm.v1";
    /// The wrapping algorithm of a key-encryption key in Vault Transit (WP-3.2): the Transit
    /// ciphertext of a derived key, the wrap context as its derivation context.
    pub const TRANSIT_KEK_WRAP_V1: &str = "permguard.vault-transit.v1";
    /// The wrapping algorithm of a key-encryption key in a PKCS#11 token (WP-3.2): AES-GCM in
    /// the token, `iv ‖ ciphertext ‖ tag`, the wrap context as associated data.
    pub const PKCS11_KEK_WRAP_V1: &str = "permguard.pkcs11-aes-gcm.v1";
    /// The release benchmark's report (TS-3): a document `permguard-bench` writes and a release
    /// publishes, not a file the Host writes or a signature domain.
    pub const BENCH_REPORT_V1: &str = "permguard.bench.report.v1";
}

/// The 8-byte magics opening every file the storage library writes (`permguard_host::storage`).
pub mod magic {
    /// A journal segment: its header, the header's checksum, then frames.
    pub const JOURNAL_SEGMENT: &str = "PGJRNSEG";
    /// A replaceable view: a whole file replaced atomically.
    pub const VIEW: &str = "PGSVIEW\0";
    /// A snapshot cache, rebuilt from its authoritative journal.
    pub const SNAPSHOT: &str = "PGSSNAP\0";
    /// A tombstone: a deletion in progress, durable before the file is removed.
    pub const TOMBSTONE: &str = "PGSTOMB\0";
}

/// The gRPC services a plane answers in every lifecycle phase (P2): info, health and discovery,
/// which are how a client finds out when to come back. Every other service is a domain route,
/// refused with `plane_not_ready` until the plane is Ready.
pub mod grpc {
    pub const CONTROL_PLANE: &str = "permguard.control.v1.ControlPlane";
    pub const DATA_PLANE: &str = "permguard.data.v1.DataPlane";
    /// The other services with a discovery or key method open before Ready, named with it.
    pub const GIT_LIKE_STORE: &str = "permguard.control.v1.GitLikeStore";
    pub const EVENT_LOG: &str = "permguard.control.v1.EventLog";
    pub const DECISION_LOG: &str = "permguard.control.v1.DecisionLog";
    pub const POLICY_DECISION_POINT: &str = "permguard.data.v1.PolicyDecisionPoint";
    pub const TEMPORAL_POLICY_DECISION_POINT: &str =
        "permguard.data.v1.TemporalPolicyDecisionPoint";
    /// The Host API services the Host listener serves (WP-2.5); membership and evidence arrive
    /// with their packages.
    pub const HOST_IDENTITY_SERVICE: &str = "permguard.host.v1.IdentityService";
    pub const HOST_KEY_SERVICE: &str = "permguard.host.v1.KeyService";
    pub const HOST_OPERATIONS_SERVICE: &str = "permguard.host.v1.OperationsService";
    /// The Authority Plane's services (`2-security/8`).
    pub const AUTHORITY_PLANE: &str = "permguard.authority.v1.AuthorityPlane";
    pub const AUTHORITY_TOKEN_SERVICE: &str = "permguard.authority.v1.TokenService";
    pub const AUTHORITY_SERVICE_ACCOUNT_SERVICE: &str =
        "permguard.authority.v1.ServiceAccountService";
    /// The gRPC Health Checking Protocol, on every Plane's gRPC surface.
    pub const HEALTH: &str = "grpc.health.v1.Health";
}

/// Labels inside HKDF `info` tuples.
pub mod kdf {
    /// The first element of every info tuple.
    pub const LABEL: &str = "permguard.kdf.v1";
    pub const HOST_LOCAL: &str = "host-local";
    pub const ZONE_ROOT: &str = "zone-root";
    pub const ZONE_USE: &str = "zone-use";
    /// The key a member confirms a delivered zone key with, derived from that key (WP-4.7).
    pub const ZONE_CONFIRM: &str = "zone-confirm";
    /// The purpose of audit pseudonyms: Host-local, or a zone's shared user pseudonyms (WP-3.3).
    pub const AUDIT_PSEUDONYM: &str = "audit.pseudonym";
    /// The purpose of decision input tags, distributed per ledger (WP-3.3).
    pub const DECISION_COMMITMENT: &str = "decision.commitment";
    /// The purpose of read-offset MACs, Host-local per API (WP-3.3).
    pub const STREAM_CURSOR: &str = "stream.cursor";
    /// The purpose of the key a local user's second factor is sealed with, Host-local per user
    /// (WP-8.1).
    pub const MFA_SEAL: &str = "mfa.seal";
}

/// Every constant of this module as `(name, value)`, for vectors and lints.
///
/// The name is the path below `domains`, so `digest::DECISION_RECORD` is `"digest.DECISION_RECORD"`.
pub fn all() -> Vec<(&'static str, &'static str)> {
    vec![
        ("digest.KEY_SET", digest::KEY_SET),
        ("digest.MIRROR_CLOSURE", digest::MIRROR_CLOSURE),
        ("digest.SNAPSHOT_INVENTORY", digest::SNAPSHOT_INVENTORY),
        ("digest.BACKUP_RECOVERY_KEY", digest::BACKUP_RECOVERY_KEY),
        ("digest.LEDGER_EXPORT_BUNDLE", digest::LEDGER_EXPORT_BUNDLE),
        ("digest.AUDIT_RECORD", digest::AUDIT_RECORD),
        ("digest.FACTOR_SEAL", digest::FACTOR_SEAL),
        ("digest.AUDIT_PSEUDONYM", digest::AUDIT_PSEUDONYM),
        ("digest.AUDIT_CHECKPOINT", digest::AUDIT_CHECKPOINT),
        ("digest.AUDIT_CURSOR", digest::AUDIT_CURSOR),
        ("digest.AUDIT_PLANE_TRAIL", digest::AUDIT_PLANE_TRAIL),
        ("digest.OPERATION_PLAN_BODY", digest::OPERATION_PLAN_BODY),
        (
            "digest.HOST_IDENTITY_WITNESS",
            digest::HOST_IDENTITY_WITNESS,
        ),
        ("digest.HOST_SUCCESSION", digest::HOST_SUCCESSION),
        ("digest.HOST_SESSION_HELLO", digest::HOST_SESSION_HELLO),
        (
            "digest.HOST_SESSION_CHALLENGE",
            digest::HOST_SESSION_CHALLENGE,
        ),
        ("digest.MEMBERSHIP_REQUEST", digest::MEMBERSHIP_REQUEST),
        ("digest.MEMBERSHIP_ENROLL", digest::MEMBERSHIP_ENROLL),
        ("digest.MEMBERSHIP_TOKEN_KEY", digest::MEMBERSHIP_TOKEN_KEY),
        ("digest.MEMBERSHIP_MANIFEST", digest::MEMBERSHIP_MANIFEST),
        ("digest.MEMBERSHIP_JOURNAL", digest::MEMBERSHIP_JOURNAL),
        ("digest.STREAM_RUN", digest::STREAM_RUN),
        (
            "digest.MEMBERSHIP_ZONE_TRANSCRIPT",
            digest::MEMBERSHIP_ZONE_TRANSCRIPT,
        ),
        (
            "digest.MEMBERSHIP_APPRAISAL_POLICY",
            digest::MEMBERSHIP_APPRAISAL_POLICY,
        ),
        (
            "digest.MEMBERSHIP_ASSURANCE_NONCE",
            digest::MEMBERSHIP_ASSURANCE_NONCE,
        ),
        (
            "digest.MEMBERSHIP_ASSURANCE_EVIDENCE",
            digest::MEMBERSHIP_ASSURANCE_EVIDENCE,
        ),
        (
            "digest.MEMBERSHIP_OPERATOR_APPROVAL",
            digest::MEMBERSHIP_OPERATOR_APPROVAL,
        ),
        (
            "digest.MEMBERSHIP_ASSURANCE_RESULT",
            digest::MEMBERSHIP_ASSURANCE_RESULT,
        ),
        (
            "digest.MEMBERSHIP_ASSURANCE_BINDING",
            digest::MEMBERSHIP_ASSURANCE_BINDING,
        ),
        (
            "digest.MEMBERSHIP_LEASE_CHANNEL",
            digest::MEMBERSHIP_LEASE_CHANNEL,
        ),
        ("digest.SECRET_WITNESS", digest::SECRET_WITNESS),
        ("digest.DECISION_RECORD", digest::DECISION_RECORD),
        ("digest.DECISION_REQUEST", digest::DECISION_REQUEST),
        (
            "digest.DECISION_RESPONSE_BODY",
            digest::DECISION_RESPONSE_BODY,
        ),
        ("digest.EVENT_RECORD", digest::EVENT_RECORD),
        ("digest.EVENT_OCCURRENCE", digest::EVENT_OCCURRENCE),
        ("digest.EVENT_HISTORY", digest::EVENT_HISTORY),
        ("digest.INPUT_TAG", digest::INPUT_TAG),
        ("digest.KEY_FINGERPRINT", digest::KEY_FINGERPRINT),
        ("digest.STREAM_CURSOR_V1", digest::STREAM_CURSOR_V1),
        ("digest.STREAM_CURSOR_V2", digest::STREAM_CURSOR_V2),
        ("digest.STREAM_WATERMARK_V1", digest::STREAM_WATERMARK_V1),
        ("digest.STREAM_FILTERS", digest::STREAM_FILTERS),
        ("digest.NOTP_REF_STATE", digest::NOTP_REF_STATE),
        ("digest.LANGUAGE_DESCRIPTOR", digest::LANGUAGE_DESCRIPTOR),
        ("digest.POLICY_ID", digest::POLICY_ID),
        ("protected.HOST_IDENTITY", protected::HOST_IDENTITY),
        ("protected.HOST_PROOF", protected::HOST_PROOF),
        ("protected.HOST_SESSION", protected::HOST_SESSION),
        ("protected.HOST_SUCCESSION", protected::HOST_SUCCESSION),
        ("protected.HOST_RING_BINDING", protected::HOST_RING_BINDING),
        ("protected.HOST_ENROLLMENT", protected::HOST_ENROLLMENT),
        (
            "protected.HOST_KEY_REGISTRATION",
            protected::HOST_KEY_REGISTRATION,
        ),
        ("protected.KEYS_BUNDLE", protected::KEYS_BUNDLE),
        ("protected.HOST_GRANT", protected::HOST_GRANT),
        (
            "protected.MEMBERSHIP_MANIFEST",
            protected::MEMBERSHIP_MANIFEST,
        ),
        ("protected.MEMBERSHIP_LEASE", protected::MEMBERSHIP_LEASE),
        ("protected.OPERATION_PLAN", protected::OPERATION_PLAN),
        (
            "protected.OPERATION_APPROVAL",
            protected::OPERATION_APPROVAL,
        ),
        ("protected.SNAPSHOT_MANIFEST", protected::SNAPSHOT_MANIFEST),
        ("protected.DRAIN_RECEIPT", protected::DRAIN_RECEIPT),
        ("protected.LEDGER_EXPORT", protected::LEDGER_EXPORT),
        ("protected.STREAM_RUN", protected::STREAM_RUN),
        ("protected.AUDIT_CHECKPOINT", protected::AUDIT_CHECKPOINT),
        ("protected.DECISION_BATCH", protected::DECISION_BATCH),
        ("protected.EVENT_BATCH", protected::EVENT_BATCH),
        (
            "protected.EVENT_IMPORT_CHECKPOINT",
            protected::EVENT_IMPORT_CHECKPOINT,
        ),
        ("protected.DECISION_RESPONSE", protected::DECISION_RESPONSE),
        ("protected.NOTP_HEAD", protected::NOTP_HEAD),
        ("record.DECISION_V1", record::DECISION_V1),
        ("record.EVENT_V1", record::EVENT_V1),
        ("interface.PDP_NATIVE_V1", interface::PDP_NATIVE_V1),
        (
            "interface.PDP_TEMPORAL_V1ALPHA1",
            interface::PDP_TEMPORAL_V1ALPHA1,
        ),
        ("interface.PDP_V1_LEGACY", interface::PDP_V1_LEGACY),
        (
            "interface.DECISIONS_NATIVE_V1",
            interface::DECISIONS_NATIVE_V1,
        ),
        (
            "interface.EVENTS_NATIVE_V1ALPHA1",
            interface::EVENTS_NATIVE_V1ALPHA1,
        ),
        (
            "interface.EVENTS_EXPORT_V1ALPHA1",
            interface::EVENTS_EXPORT_V1ALPHA1,
        ),
        (
            "interface.DECISIONS_EXPORT_V1",
            interface::DECISIONS_EXPORT_V1,
        ),
        (
            "interface.LANGUAGE_CONFORMANCE_V1",
            interface::LANGUAGE_CONFORMANCE_V1,
        ),
        ("media.NOTP_V1_CBOR", media::NOTP_V1_CBOR),
        ("media.MANIFEST_V1_CBOR", media::MANIFEST_V1_CBOR),
        ("media.POLICY_PREFIX", media::POLICY_PREFIX),
        ("media.POLICY_CEDAR", media::POLICY_CEDAR),
        ("media.POLICY_REGO", media::POLICY_REGO),
        ("media.POLICY_DOGWOOD", media::POLICY_DOGWOOD),
        ("media.SCHEMA_CEDAR", media::SCHEMA_CEDAR),
        ("media.SCHEMA_REGO_JSON", media::SCHEMA_REGO_JSON),
        (
            "media.SCHEMA_REGO_INPUT_JSON",
            media::SCHEMA_REGO_INPUT_JSON,
        ),
        ("media.DOGWOOD_ACTION_SCHEMA", media::DOGWOOD_ACTION_SCHEMA),
        ("media.DOGWOOD_EVENT_SCHEMA", media::DOGWOOD_EVENT_SCHEMA),
        ("media.DOGWOOD_MACROS", media::DOGWOOD_MACROS),
        ("media.DOGWOOD_PROVIDERS", media::DOGWOOD_PROVIDERS),
        ("media.DOGWOOD_PROJECTIONS", media::DOGWOOD_PROJECTIONS),
        ("media.DOGWOOD_PROVIDER_RHAI", media::DOGWOOD_PROVIDER_RHAI),
        ("artifact.CEDAR_SCHEMA_V1", artifact::CEDAR_SCHEMA_V1),
        ("artifact.REGO_SCHEMA_V1", artifact::REGO_SCHEMA_V1),
        ("artifact.REGO_SCHEMA_V2", artifact::REGO_SCHEMA_V2),
        (
            "artifact.DOGWOOD_ACTION_SCHEMA_V1",
            artifact::DOGWOOD_ACTION_SCHEMA_V1,
        ),
        (
            "artifact.DOGWOOD_EVENT_SCHEMA_V1",
            artifact::DOGWOOD_EVENT_SCHEMA_V1,
        ),
        ("artifact.DOGWOOD_MACROS_V1", artifact::DOGWOOD_MACROS_V1),
        (
            "artifact.DOGWOOD_PROVIDERS_V1",
            artifact::DOGWOOD_PROVIDERS_V1,
        ),
        (
            "artifact.DOGWOOD_PROVIDER_RHAI_V1",
            artifact::DOGWOOD_PROVIDER_RHAI_V1,
        ),
        (
            "artifact.DOGWOOD_PROJECTIONS_V1",
            artifact::DOGWOOD_PROJECTIONS_V1,
        ),
        ("input.CEDAR_ENTITIES_V1", input::CEDAR_ENTITIES_V1),
        ("input.REGO_DATA_V1", input::REGO_DATA_V1),
        ("event.DOGWOOD_V1", event::DOGWOOD_V1),
        ("event.DOGWOOD_V2", event::DOGWOOD_V2),
        ("producer.DATA_PLANE_V1", producer::DATA_PLANE_V1),
        ("subject.HOST_V1_PREFIX", subject::HOST_V1_PREFIX),
        ("jwt.ACCESS_TOKEN", jwt::ACCESS_TOKEN),
        ("jwt.STATUS_LIST_TOKEN", jwt::STATUS_LIST_TOKEN),
        ("jwt.AUTHORITIES", jwt::AUTHORITIES),
        ("capability.PDP_V1_PREFIX", capability::PDP_V1_PREFIX),
        (
            "capability.PDP_V1_STORE_IN_PAYLOAD",
            capability::PDP_V1_STORE_IN_PAYLOAD,
        ),
        (
            "capability.PDP_V1_PROFILE_SELECTION",
            capability::PDP_V1_PROFILE_SELECTION,
        ),
        (
            "capability.PDP_V1_PARTITION_INPUTS",
            capability::PDP_V1_PARTITION_INPUTS,
        ),
        ("capability.PDP_V1_PRINCIPAL", capability::PDP_V1_PRINCIPAL),
        (
            "capability.PDP_V1_STRUCTURED_REASONS",
            capability::PDP_V1_STRUCTURED_REASONS,
        ),
        (
            "capability.PDP_V1_BOXCARRING",
            capability::PDP_V1_BOXCARRING,
        ),
        (
            "capability.PDP_V1_SIGNED_RESPONSE",
            capability::PDP_V1_SIGNED_RESPONSE,
        ),
        (
            "capability.TEMPORAL_V1ALPHA1_STORE_IN_PAYLOAD",
            capability::TEMPORAL_V1ALPHA1_STORE_IN_PAYLOAD,
        ),
        (
            "capability.TEMPORAL_V1ALPHA1_TYPED_EVENTS",
            capability::TEMPORAL_V1ALPHA1_TYPED_EVENTS,
        ),
        (
            "capability.TEMPORAL_V1ALPHA1_SCHEMA_DERIVED_PINS",
            capability::TEMPORAL_V1ALPHA1_SCHEMA_DERIVED_PINS,
        ),
        (
            "capability.TEMPORAL_V1ALPHA1_HISTORY_RECEIPTS",
            capability::TEMPORAL_V1ALPHA1_HISTORY_RECEIPTS,
        ),
        (
            "capability.TEMPORAL_V1ALPHA1_DURABLE_BEFORE_DECIDED",
            capability::TEMPORAL_V1ALPHA1_DURABLE_BEFORE_DECIDED,
        ),
        ("annotation.POLICY_ID", annotation::POLICY_ID),
        ("annotation.POLICY_ALIAS", annotation::POLICY_ALIAS),
        ("annotation.POLICY_KIND", annotation::POLICY_KIND),
        ("assurance.EVIDENCE_REQUIRED", assurance::EVIDENCE_REQUIRED),
        ("assurance.SCHEMA_PARTITION", assurance::SCHEMA_PARTITION),
        (
            "assurance.SCHEMA_WARNINGS_AS_ERRORS",
            assurance::SCHEMA_WARNINGS_AS_ERRORS,
        ),
        ("assurance.SCHEMA_REGO_INPUT", assurance::SCHEMA_REGO_INPUT),
        (
            "assurance.INTERFACES_EXPLICIT",
            assurance::INTERFACES_EXPLICIT,
        ),
        ("assurance.ENGINE_BOUNDED", assurance::ENGINE_BOUNDED),
        (
            "assurance.RUNTIME_EXPERIMENTAL_GATED",
            assurance::RUNTIME_EXPERIMENTAL_GATED,
        ),
        (
            "assurance.RUNTIME_EXPERIMENTAL_FORBIDDEN",
            assurance::RUNTIME_EXPERIMENTAL_FORBIDDEN,
        ),
        (
            "assurance.PROVIDER_SUPERVISED",
            assurance::PROVIDER_SUPERVISED,
        ),
        (
            "assurance.GRPC_LOSSLESS_SUBSET",
            assurance::GRPC_LOSSLESS_SUBSET,
        ),
        (
            "assurance.GRPC_STRICT_DECODER",
            assurance::GRPC_STRICT_DECODER,
        ),
        ("assurance.CUSTODY_ENCRYPTED", assurance::CUSTODY_ENCRYPTED),
        ("assurance.CUSTODY_HSM", assurance::CUSTODY_HSM),
        (
            "assurance.AUDIT_EXTERNAL_CHECKPOINTS",
            assurance::AUDIT_EXTERNAL_CHECKPOINTS,
        ),
        ("assurance.IDENTITY_WITNESS", assurance::IDENTITY_WITNESS),
        (
            "assurance.AUTHZ_PUBLIC_READ_ONLY",
            assurance::AUTHZ_PUBLIC_READ_ONLY,
        ),
        ("assurance.AUTHZ_PUBLIC_NONE", assurance::AUTHZ_PUBLIC_NONE),
        (
            "assurance.OPERATIONS_DUAL_CONTROL",
            assurance::OPERATIONS_DUAL_CONTROL,
        ),
        ("assurance.TLS_1_3_ONLY", assurance::TLS_1_3_ONLY),
        (
            "assurance.DECISIONS_INCLUDE_NAMED",
            assurance::DECISIONS_INCLUDE_NAMED,
        ),
        (
            "assurance.RELAX_EVIDENCE_BEST_EFFORT",
            assurance::RELAX_EVIDENCE_BEST_EFFORT,
        ),
        (
            "assurance.RELAX_SCHEMA_REGO_INPUT_ABSENT",
            assurance::RELAX_SCHEMA_REGO_INPUT_ABSENT,
        ),
        (
            "assurance.RELAX_GRPC_TRANSPORT_PARITY_PARTIAL",
            assurance::RELAX_GRPC_TRANSPORT_PARITY_PARTIAL,
        ),
        (
            "assurance.RELAX_TLS_1_2_COMPAT",
            assurance::RELAX_TLS_1_2_COMPAT,
        ),
        (
            "assurance.RELAX_CUSTODY_PLAINTEXT",
            assurance::RELAX_CUSTODY_PLAINTEXT,
        ),
        (
            "assurance.RELAX_TLS_TERMINATED_UPSTREAM",
            assurance::RELAX_TLS_TERMINATED_UPSTREAM,
        ),
        (
            "assurance.RELAX_AUTHZ_PUBLIC",
            assurance::RELAX_AUTHZ_PUBLIC,
        ),
        (
            "assurance.RELAX_AUTHZ_PUBLIC_WRITE",
            assurance::RELAX_AUTHZ_PUBLIC_WRITE,
        ),
        (
            "assurance.RELAX_DECISIONS_INCLUDE_ALL",
            assurance::RELAX_DECISIONS_INCLUDE_ALL,
        ),
        ("format.SEALED_KEY_V1", format::SEALED_KEY_V1),
        ("format.AUTHZ_SNAPSHOT_V1", format::AUTHZ_SNAPSHOT_V1),
        (
            "format.IDENTITY_RESET_PLAN_V1",
            format::IDENTITY_RESET_PLAN_V1,
        ),
        ("format.ROLES_APPLY_PLAN_V1", format::ROLES_APPLY_PLAN_V1),
        ("format.SECRET_KEK_WRAP_V1", format::SECRET_KEK_WRAP_V1),
        ("format.SEALED_SECRET_V1", format::SEALED_SECRET_V1),
        ("format.TRANSIT_KEK_WRAP_V1", format::TRANSIT_KEK_WRAP_V1),
        ("format.PKCS11_KEK_WRAP_V1", format::PKCS11_KEK_WRAP_V1),
        ("format.BENCH_REPORT_V1", format::BENCH_REPORT_V1),
        ("magic.JOURNAL_SEGMENT", magic::JOURNAL_SEGMENT),
        ("magic.SNAPSHOT", magic::SNAPSHOT),
        ("magic.TOMBSTONE", magic::TOMBSTONE),
        ("magic.VIEW", magic::VIEW),
        ("kdf.LABEL", kdf::LABEL),
        ("kdf.HOST_LOCAL", kdf::HOST_LOCAL),
        ("kdf.ZONE_ROOT", kdf::ZONE_ROOT),
        ("kdf.ZONE_USE", kdf::ZONE_USE),
        ("kdf.ZONE_CONFIRM", kdf::ZONE_CONFIRM),
        ("kdf.AUDIT_PSEUDONYM", kdf::AUDIT_PSEUDONYM),
        ("kdf.DECISION_COMMITMENT", kdf::DECISION_COMMITMENT),
        ("kdf.STREAM_CURSOR", kdf::STREAM_CURSOR),
        ("kdf.MFA_SEAL", kdf::MFA_SEAL),
        ("grpc.CONTROL_PLANE", grpc::CONTROL_PLANE),
        ("grpc.DATA_PLANE", grpc::DATA_PLANE),
        ("grpc.AUTHORITY_PLANE", grpc::AUTHORITY_PLANE),
        (
            "grpc.AUTHORITY_TOKEN_SERVICE",
            grpc::AUTHORITY_TOKEN_SERVICE,
        ),
        (
            "grpc.AUTHORITY_SERVICE_ACCOUNT_SERVICE",
            grpc::AUTHORITY_SERVICE_ACCOUNT_SERVICE,
        ),
        ("grpc.HEALTH", grpc::HEALTH),
        ("grpc.GIT_LIKE_STORE", grpc::GIT_LIKE_STORE),
        ("grpc.EVENT_LOG", grpc::EVENT_LOG),
        ("grpc.DECISION_LOG", grpc::DECISION_LOG),
        ("grpc.POLICY_DECISION_POINT", grpc::POLICY_DECISION_POINT),
        (
            "grpc.TEMPORAL_POLICY_DECISION_POINT",
            grpc::TEMPORAL_POLICY_DECISION_POINT,
        ),
        ("grpc.HOST_IDENTITY_SERVICE", grpc::HOST_IDENTITY_SERVICE),
        ("grpc.HOST_KEY_SERVICE", grpc::HOST_KEY_SERVICE),
        (
            "grpc.HOST_OPERATIONS_SERVICE",
            grpc::HOST_OPERATIONS_SERVICE,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_every_digest_prefix_ends_with_the_terminal_byte_except_policy_id() {
        for (name, value) in all() {
            if name.starts_with("digest.") && name != "digest.POLICY_ID" {
                assert!(value.ends_with('\n'), "{name} lacks its terminal byte");
            } else {
                assert!(!value.ends_with('\n'), "{name} must not end with a newline");
            }
        }
    }

    #[test]
    fn test_no_two_names_share_a_value_and_no_two_values_share_a_name() {
        let entries = all();
        for (index, (name, value)) in entries.iter().enumerate() {
            for (other_name, other_value) in &entries[index + 1..] {
                assert_ne!(name, other_name, "duplicate name");
                assert_ne!(value, other_value, "{name} and {other_name} share a value");
            }
        }
    }
}
