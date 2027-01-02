// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The stable codes a refusal carries, written once.
//!
//! A [`crate::ApiError`] names the exact condition with a `code`: the string a script, an SDK or a
//! runbook branches on. The class decides the transport status; the code decides what the caller
//! does next. A code is therefore a contract, and a contract is spelled in one place. A test in this
//! crate scans the workspace for a code literal that this module does not list and fails when it
//! finds one, so a new condition is registered before it is answered.
//!
//! Codes are grouped by the contract that names them. A code that no contract document names yet is
//! kept under [`legacy`] until the document that owns it is written; it is never silently renamed,
//! because a client may already branch on it.

/// Codes every surface may answer.
pub mod common {
    /// The request named something that does not exist here.
    pub const NOT_FOUND: &str = "not_found";
    /// The caller is sound and the service failed.
    pub const INTERNAL: &str = "internal";
    /// The service cannot answer right now and a retry is reasonable.
    pub const UNAVAILABLE: &str = "unavailable";
    /// A well-formed request the world disagrees with, when no finer code applies.
    pub const CONFLICT: &str = "conflict";
    /// A request the transport could not even parse as the contract's shape.
    pub const INVALID_ARGUMENT: &str = "invalid_argument";
    /// A bound of the service was reached.
    pub const EXHAUSTED: &str = "exhausted";
    /// A contract id that was retired; a manifest or request naming it is refused.
    pub const INTERFACE_RETIRED: &str = "interface_retired";
    /// Required credentials are absent or invalid.
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    /// An authenticated principal has no grant covering the resource.
    pub const FORBIDDEN: &str = "forbidden";
    /// A cursor that was edited or issued under another key.
    pub const FORGED: &str = "forged";
    /// A path no route of the plane serves.
    pub const ROUTE_UNKNOWN: &str = "route_unknown";
    /// A request head with more fields than `limits.header_fields` (BUG-0329): `431`.
    pub const HEADER_FIELDS_EXCEEDED: &str = "header_fields_exceeded";
    /// A request body larger than `limits.body_bytes` (BUG-0160): `413`, as JSON like every other
    /// refusal of the surface.
    pub const BODY_TOO_LARGE: &str = "body_too_large";
    /// A domain route asked of a Plane that has not reached Ready, or has left it; the phase
    /// travels beside the code.
    pub const PLANE_NOT_READY: &str = "plane_not_ready";
}

/// The catalog of zones and ledgers.
pub mod catalog {
    pub const NAME_TAKEN: &str = "name_taken";
    /// A zone that still holds ledgers cannot be deleted.
    pub const ZONE_NOT_EMPTY: &str = "zone_not_empty";
    pub const INVALID_NAME: &str = "invalid_name";
    pub const CATALOG_FAILED: &str = "catalog_failed";
    /// A mutation expected another revision than the record's (WP-7.3a, owner decision).
    pub const REVISION_CONFLICT: &str = "revision_conflict";
    /// A push to an archived ledger (WP-7.3b, owner decision of 2026-10-21).
    pub const LEDGER_ARCHIVED: &str = "ledger_archived";
    /// A ref, a pull, a fetch or a push of a re-homed ledger its re-home has not filled yet: a
    /// head its provenance names is not kept as a root (BUG-0390).
    pub const IMPORT_INCOMPLETE: &str = "import_incomplete";
}

/// `permguard.api.pdp.native.v1`.
pub mod pdp_native {
    pub const ZONE_REQUIRED: &str = "zone_required";
    pub const LEDGER_REQUIRED: &str = "ledger_required";
    pub const PARTITION_UNKNOWN: &str = "partition_unknown";
    pub const PARTITION_INPUT_REQUIRED: &str = "partition_input_required";
    pub const PARTITION_INPUT_TYPE_REQUIRED: &str = "partition_input_type_required";
    pub const PARTITION_INPUT_TYPE_UNKNOWN: &str = "partition_input_type_unknown";
    pub const PARTITION_INPUT_TYPE_MISMATCH: &str = "partition_input_type_mismatch";
    pub const PARTITION_INPUT_TYPE_INCOMPATIBLE: &str = "partition_input_type_incompatible";
    pub const PARTITION_INPUT_MALFORMED: &str = "partition_input_malformed";
    pub const PARTITION_INPUT_SCHEMA: &str = "partition_input_schema";
    pub const PARTITION_INPUT_TOO_LARGE: &str = "partition_input_too_large";
    pub const PARTITION_INPUT_UNSUPPORTED: &str = "partition_input_unsupported";
    pub const REQUEST_ID_REPEATED: &str = "request_id_repeated";
    /// A `request_nonce` asked for a signed response and no permitted signer is available.
    pub const RESPONSE_SIGNING_UNAVAILABLE: &str = "response_signing_unavailable";
    pub const EVALUATIONS_SEMANTIC: &str = "evaluations_semantic";
    pub const FIELD_REQUIRED: &str = "field_required";
    pub const FIELD_UNSUPPORTED: &str = "field_unsupported";
    pub const FIELD_REMOVED: &str = "field_removed";
    pub const FIELD_RESERVED: &str = "field_reserved";
    pub const TOO_MANY_EVALUATIONS: &str = "too_many_evaluations";
    /// The profile's result is `indeterminate`: a partition result `E` and no explicit deny. The
    /// refusal a PDP answers with, in place of a decision.
    pub const EVALUATION_INDETERMINATE: &str = "evaluation_indeterminate";
    /// A partition result `E`: the decision's deadline passed before or while the partition ran.
    pub const EVALUATION_DEADLINE_EXCEEDED: &str = "evaluation_deadline_exceeded";
    /// A partition result `E`: the engine panicked, or its job was lost by the evaluation pool.
    pub const EVALUATION_PANICKED: &str = "evaluation_panicked";
    /// A partition result `E`: the engine reported errors — a diagnostic beside an `Allow`, an
    /// interpreter error, a non-boolean rule, a conflict.
    pub const EVALUATION_FAILED: &str = "evaluation_failed";
    /// A partition result `E`: the engine could not represent the request — an entity, a context
    /// or an interface its runtime does not take.
    pub const EVALUATION_INPUT_REJECTED: &str = "evaluation_input_rejected";
    pub const LEDGER_EMPTY: &str = "ledger_empty";
    pub const LEDGER_DAMAGED: &str = "ledger_damaged";
    pub const PROFILE_UNKNOWN: &str = "profile_unknown";
    /// A load found the storage pool full. The load runs on every request — it reads the ledger's
    /// ref, so a synchronization is visible at once — and under `required` evidence the decision
    /// records waiting for their flush hold the same pool, so this is the code a plane past its
    /// storage capacity answers most (TS-3).
    pub const LOAD_AT_CAPACITY: &str = "load_at_capacity";
    /// A cold load of the ledger failed.
    pub const LOAD_FAILED: &str = "load_failed";
    pub const DECISION_FAILED: &str = "decision_failed";
    pub const DECISION_UNRECORDABLE: &str = "decision_unrecordable";
    pub const EVALUATION_AT_CAPACITY: &str = "evaluation_at_capacity";
    pub const EVALUATION_QUARANTINED: &str = "evaluation_quarantined";
    pub const LEDGER_EXPIRED: &str = "ledger_expired";
    /// The coordinator presented a history the mirror does not continue: a head below the one
    /// held, another head at its counter, or one that does not descend from it (BUG-0445).
    pub const LEDGER_DIVERGED: &str = "ledger_diverged";
    pub const LEDGER_INCOMPATIBLE: &str = "ledger_incompatible";
    pub const LEDGER_NOT_SERVED: &str = "ledger_not_served";
    /// A ledger this plane follows and has not mirrored yet: no round verified a head of it nor
    /// confirmed with its coordinator that it has no history (BUG-0435). Retryable, and never
    /// `ledger_empty`, which says the ledger was mirrored and is empty.
    pub const LEDGER_NOT_MIRRORED: &str = "ledger_not_mirrored";
}

/// `permguard.api.pdp.temporal.v1alpha1`.
pub mod pdp_temporal {
    pub const EVENT_REQUIRED: &str = "event_required";
    pub const EVENT_MALFORMED: &str = "event_malformed";
    pub const EVENT_NOT_CANONICAL: &str = "event_not_canonical";
    pub const EVENT_TYPE_UNSUPPORTED: &str = "event_type_unsupported";
    pub const EVENT_VALUE_UNREPRESENTABLE: &str = "event_value_unrepresentable";
    pub const EVENT_ACTION_MALFORMED: &str = "event_action_malformed";
    pub const EVENT_ACTION_UNQUALIFIED: &str = "event_action_unqualified";
    pub const EVENT_ACTION_UNDECLARED: &str = "event_action_undeclared";
    pub const EVENT_KIND_UNDECLARED: &str = "event_kind_undeclared";
    pub const EVENT_KIND_DISAGREES: &str = "event_kind_disagrees";
    pub const EVENT_FIELD_UNDECLARED: &str = "event_field_undeclared";
    pub const EVENT_FIELD_MISTYPED: &str = "event_field_mistyped";
    pub const EVENT_FIELD_NOT_CARRIABLE: &str = "event_field_not_carriable";
    pub const EVENT_BAG_NOT_GROUPED: &str = "event_bag_not_grouped";
    pub const EVENT_BAGS_DISAGREE: &str = "event_bags_disagree";
    pub const EVENT_PIN_CONTRADICTED: &str = "event_pin_contradicted";
    pub const EVENT_PIN_SOURCE_ABSENT: &str = "event_pin_source_absent";
    pub const EVENT_PRINCIPAL_NOT_ADMITTED: &str = "event_principal_not_admitted";
    pub const EVENT_RESOURCE_NOT_ADMITTED: &str = "event_resource_not_admitted";
    pub const EVENT_ENTITIES_REJECTED: &str = "event_entities_rejected";
    pub const EVENT_ENTITY_MALFORMED: &str = "event_entity_malformed";
    pub const EVENT_TIME_NOT_CANONICAL: &str = "event_time_not_canonical";
    pub const EVENT_AHEAD_OF_CLOCK: &str = "event_ahead_of_clock";
    pub const EVENT_TOO_LATE: &str = "event_too_late";
    /// An event whose record is larger than the Host's event stream takes (BUG-0160): `413`, a
    /// permanent refusal of that submission alone, never a retryable `503`.
    pub const EVENT_TOO_LARGE: &str = "event_too_large";
    pub const EVENT_ID_CONFLICT: &str = "event_id_conflict";
    pub const EVENT_ROUTING_CONFLICT: &str = "event_routing_conflict";
    pub const EVENT_HISTORY_DISAGREES: &str = "event_history_disagrees";
    pub const EVENT_NOT_DURABLE: &str = "event_not_durable";
    pub const EVENT_OUTCOME_NOT_DURABLE: &str = "event_outcome_not_durable";
    pub const EVENT_SUBMISSION_AT_CAPACITY: &str = "event_submission_at_capacity";
    pub const EVENT_APPLICATION_INCOMPLETE: &str = "event_application_incomplete";
    pub const EVENT_OUT_OF_ORDER: &str = "event_out_of_order";
    pub const STORE_REQUIRED: &str = "store_required";
    /// Outcome reasons of a temporal response: a policy permitted the occurrence.
    pub const PERMITTED: &str = "permitted";
    /// A policy refused the occurrence.
    pub const DENIED: &str = "denied";
    /// No policy permitted the occurrence.
    pub const NOT_PERMITTED: &str = "not_permitted";
    /// A partition whose compiled history cannot be rebuilt from its retained events.
    pub const PARTITION_NOT_REBUILDABLE: &str = "partition_not_rebuildable";
    /// Retained history a partition cannot replay.
    pub const HISTORY_NOT_REPLAYABLE: &str = "history_not_replayable";
    /// A partition whose in-memory history was poisoned by a panic; it is rebuilt before it answers again.
    pub const PARTITION_POISONED: &str = "partition_poisoned";
    pub const CLOCK_UNUSABLE: &str = "clock_unusable";
    pub const DECISION_ID_NOT_DURABLE: &str = "decision_id_not_durable";
    pub const EVENT_OUTCOME_UNREADABLE: &str = "event_outcome_unreadable";
    pub const EVENT_OUTCOME_UNRENDERABLE: &str = "event_outcome_unrenderable";
    pub const EVENT_RECORD_INVALID: &str = "event_record_invalid";
    pub const EVENT_RECORD_UNREADABLE: &str = "event_record_unreadable";
    pub const EVENT_RECOVERY_COMMIT_UNAVAILABLE: &str = "event_recovery_commit_unavailable";
    pub const HISTORY_CONFLICTED: &str = "history_conflicted";
    pub const HISTORY_CONTRACT_INCOMPATIBLE: &str = "history_contract_incompatible";
    pub const HISTORY_INCOMPLETE: &str = "history_incomplete";
    pub const HISTORY_KEY_NOT_CANONICAL: &str = "history_key_not_canonical";
    pub const HISTORY_LOCK_POISONED: &str = "history_lock_poisoned";
    pub const HISTORY_RETENTION_INSUFFICIENT: &str = "history_retention_insufficient";
    pub const HISTORY_STALE: &str = "history_stale";
    pub const HISTORY_UNORDERABLE: &str = "history_unorderable";
    pub const HISTORY_UNREADABLE: &str = "history_unreadable";
    pub const HISTORY_WINDOW_INVALID: &str = "history_window_invalid";
    pub const IMPORTED_HISTORY_UNREADABLE: &str = "imported_history_unreadable";
    pub const JOURNAL_FULL: &str = "journal_full";
    pub const JOURNAL_UNAVAILABLE: &str = "journal_unavailable";
    pub const PARTITION_NOT_TEMPORAL: &str = "partition_not_temporal";
    pub const PROFILE_EMPTY: &str = "profile_empty";
    pub const PROFILE_NOT_TEMPORAL: &str = "profile_not_temporal";
    pub const PROFILE_VANISHED: &str = "profile_vanished";
    pub const RECORD_NOT_CANONICAL: &str = "record_not_canonical";
}

/// Evidence streams: shipping, ingest and reads.
pub mod stream {
    pub const BATCH_UNATTRIBUTABLE: &str = "batch_unattributable";
    pub const BATCH_UNVERIFIABLE: &str = "batch_unverifiable";
    pub const BATCH_UNREGISTERED: &str = "batch_unregistered";
    pub const BATCH_REJECTED: &str = "batch_rejected";
    /// A batch whose records carry in clear what the receiving store does not accept
    /// (`controlPlane.decisions.accept`): refused whole, never trimmed, since the records are
    /// chained and the batch is signed.
    pub const BATCH_NOT_ACCEPTED: &str = "batch_not_accepted";
    pub const MALFORMED_BATCH: &str = "malformed_batch";
    pub const STREAM_FORKED: &str = "stream_forked";
    pub const STREAM_CONFLICT: &str = "stream_conflict";
    pub const STREAM_CLOSED: &str = "stream_closed";
    pub const STREAM_REQUIRED: &str = "stream_required";
    pub const SCOPE_REQUIRED: &str = "scope_required";
    pub const SCOPE_UNKNOWN: &str = "scope_unknown";
    pub const STORE_UNKNOWN: &str = "store_unknown";
    pub const STORE_UNAVAILABLE: &str = "store_unavailable";
    pub const EVENT_STORE_UNAVAILABLE: &str = "event_store_unavailable";
    pub const KEYS_UNAVAILABLE: &str = "keys_unavailable";
    pub const SIGNER_MALFORMED: &str = "signer_malformed";
    pub const LEDGER_NOT_HELD: &str = "ledger_not_held";
    pub const OFFSET_EXPIRED: &str = "offset_expired";
    pub const OFFSET_INVALID: &str = "offset_invalid";
    pub const SEARCH_EXHAUSTED: &str = "search_exhausted";
    pub const GONE: &str = "gone";
    pub const DEFERRED: &str = "deferred";
    pub const FORK: &str = "fork";
    pub const UNVERIFIABLE: &str = "unverifiable";
    pub const UNSUPPORTED: &str = "unsupported";
    pub const CLOSED: &str = "closed";
    pub const ACK_AHEAD: &str = "ack_ahead";
    /// A consumer acknowledged less than it had: its durable store lost acknowledged records, an
    /// incident; the subscription stops (WP-5.4).
    pub const ACK_BEHIND: &str = "ack_behind";
    pub const UNSHIPPABLE: &str = "unshippable";
    /// A stream behind its required subscriptions whose acknowledgement has not moved past the
    /// shipping watch's bound: the Host is `degraded: shipping` until it moves (logged).
    pub const SHIPPING_STALLED: &str = "shipping_stalled";
    /// A coordinator restored from a snapshot needs records the producer already deleted: a
    /// durable producer gap, nothing reconstructed; the subscription stops (WP-7.9b).
    pub const PRODUCER_GAP: &str = "producer_gap";
    pub const DECISION_NOT_FOUND: &str = "decision_not_found";
    pub const EVENT_NOT_FOUND: &str = "event_not_found";
    pub const QUOTA_EXHAUSTED: &str = "quota_exhausted";
    /// The acknowledgement for a batch ahead of the store: resend from `expected_seq`.
    pub const OUT_OF_ORDER: &str = "out_of_order";
    /// A decision stream ended because its spool reached its byte bound: a discontinuity reason.
    pub const SPOOL_FULL: &str = "spool_full";
    /// A decision stream ended because its oldest record outlived the age bound: a discontinuity reason.
    pub const AGE_EXPIRY: &str = "age_expiry";
    /// A decision answered while its audit queue was full: the audit record is dropped and logged.
    pub const QUEUE_FULL: &str = "queue_full";
    /// A decision answered after the audit worker stopped: the audit record is dropped and logged.
    pub const WORKER_STOPPED: &str = "worker_stopped";
    pub const BOUND_MALFORMED: &str = "bound_malformed";
    pub const CURSOR_MALFORMED: &str = "cursor_malformed";
    pub const SCOPE_MISMATCH: &str = "scope_mismatch";
    pub const SIGNER_RANGE_TOO_WIDE: &str = "signer_range_too_wide";
    pub const STREAM_MALFORMED: &str = "stream_malformed";
    pub const STREAM_UNKNOWN: &str = "stream_unknown";
}

/// Ledger objects and NOTP.
pub mod notp {
    pub const NOT_FAST_FORWARD: &str = "not_fast_forward";
    pub const NOT_A_ROOT: &str = "not_a_root";
    pub const NOT_REACHABLE: &str = "not_reachable";
    pub const OBJECT_REJECTED: &str = "object_rejected";
    pub const COMMIT_REJECTED: &str = "commit_rejected";
    pub const MANIFEST_MISSING: &str = "manifest_missing";
    pub const MANIFEST_REJECTED: &str = "manifest_rejected";
    pub const POLICY_ID_MISMATCH: &str = "policy_id_mismatch";
    pub const POLICY_ID_REJECTED: &str = "policy_id_rejected";
    pub const POLICY_ALIAS_REJECTED: &str = "policy_alias_rejected";
    pub const MEDIA_TYPE_UNREGISTERED: &str = "media_type_unregistered";
    pub const PAYLOAD_MALFORMED: &str = "payload_malformed";
    pub const FIELD_UNKNOWN: &str = "field_unknown";
    pub const GRAMMAR: &str = "grammar";
    pub const KIND_MISMATCH: &str = "kind_mismatch";
    pub const LIMIT: &str = "limit";
    pub const RUNTIME_GATE: &str = "runtime_gate";
    pub const SCHEMA_MISSING: &str = "schema_missing";
    pub const SCHEMA_UNSATISFIED: &str = "schema_unsatisfied";
    pub const VALUE_UNREPRESENTABLE: &str = "value_unrepresentable";
    /// The ref moved between negotiation and commit: negotiate again from the current head.
    pub const REF_CONFLICT: &str = "ref_conflict";
    /// The manifest a commit names is not the one its root tree carries.
    pub const MANIFEST_MISMATCH: &str = "manifest_mismatch";
    /// A blob its registered media type or artifact validation refuses.
    pub const BLOB_REJECTED: &str = "blob_rejected";
    pub const ARTIFACT_AMBIGUOUS: &str = "artifact_ambiguous";
    pub const ARTIFACT_MISSING: &str = "artifact_missing";
    pub const BODY_REJECTED: &str = "body_rejected";
    pub const MEDIA_TYPE_NOT_ALLOWED: &str = "media_type_not_allowed";
    pub const NOTP_FAILED: &str = "notp_failed";
    pub const PARTITION_MISSING: &str = "partition_missing";
    pub const PARTITION_REJECTED: &str = "partition_rejected";
    pub const PARTITION_UNDECLARED: &str = "partition_undeclared";
    pub const POLICY_ALIAS_MISMATCH: &str = "policy_alias_mismatch";
    pub const POLICY_ID_MISSING: &str = "policy_id_missing";
    pub const POLICY_KIND_MISSING: &str = "policy_kind_missing";
    pub const SCHEMA_AMBIGUOUS: &str = "schema_ambiguous";
    /// No transfer session of this ledger has the id a message names (WP-7.12).
    pub const TRANSFER_UNKNOWN: &str = "transfer_unknown";
    /// The transfer session expired, or ended: negotiate again.
    pub const TRANSFER_EXPIRED: &str = "transfer_expired";
    /// The message does not match the session's binding: another caller, direction, ref,
    /// request or parameters.
    pub const TRANSFER_MISMATCH: &str = "transfer_mismatch";
}

/// Codes the command line and the client answer for their own failures.
pub mod client {
    pub const USAGE: &str = "usage";
    pub const TRANSPORT_FAILED: &str = "transport_failed";
    pub const CONNECT_FAILED: &str = "connect_failed";
    pub const CONNECTION_REFUSED: &str = "connection_refused";
    pub const RESOLVE_FAILED: &str = "resolve_failed";
    pub const MALFORMED_RESPONSE: &str = "malformed_response";
    pub const DECISION_LOG_UNREACHABLE: &str = "decision_log_unreachable";
    pub const EVENT_STORE_UNREACHABLE: &str = "event_store_unreachable";
    pub const TLS_UNSUPPORTED: &str = "tls_unsupported";
    pub const TLS_EXPECTED: &str = "tls_expected";
    /// A TLS endpoint reached a listener that answers in plain HTTP (BUG-0253).
    pub const PLAINTEXT_EXPECTED: &str = "plaintext_expected";
    pub const TLS_SERVER_NAME_INVALID: &str = "tls_server_name_invalid";
    pub const TLS_NO_TRUST_ANCHORS: &str = "tls_no_trust_anchors";
    pub const TLS_MATERIAL_UNREADABLE: &str = "tls_material_unreadable";
    pub const TLS_HANDSHAKE_FAILED: &str = "tls_handshake_failed";
    pub const TLS_CLIENT_IDENTITY_REJECTED: &str = "tls_client_identity_rejected";
    pub const TLS_CLIENT_IDENTITY_INCOMPLETE: &str = "tls_client_identity_incomplete";
    pub const TLS_CLIENT_CERTIFICATE_REQUIRED: &str = "tls_client_certificate_required";
    /// A management command toward an Authority Plane whose discovery declares no management:
    /// nothing is sent, and the answer names where it is managed (`req1-iam-community.md` The
    /// contract of an Authority Plane, SEC-056).
    pub const MANAGEMENT_EXTERNAL: &str = "management_external";
    /// A decision export file that cannot be read, does not parse, declares another format, or
    /// ends before its last page (WP-6.3b, owner decision of 2026-10-20).
    pub const DECISION_EXPORT_MALFORMED: &str = "decision_export_malformed";
    pub const DECISION_EXPORT_TRUNCATED: &str = "decision_export_truncated";
    pub const DECISION_EXPORT_TYPE_UNSUPPORTED: &str = "decision_export_type_unsupported";
    pub const DECISION_EXPORT_UNREADABLE: &str = "decision_export_unreadable";
    /// An object of the local store is damaged at rest: exit 65 (BUG-0065).
    pub const OBJECT_CORRUPT: &str = "object_corrupt";
    /// The ledger holds a file this platform cannot hold, a name Windows reserves for a device:
    /// exit 65, and nothing is written (BUG-0427).
    pub const NAME_UNPORTABLE: &str = "name_unportable";
    /// Another live permguard command holds the workspace's lock (BUG-0212).
    pub const WORKSPACE_LOCKED: &str = "workspace_locked";
    /// A remote pinned to no Host identity, on a run that neither asks nor names one with
    /// `--accept-identity` (iteration 06, D8).
    pub const IDENTITY_UNPINNED: &str = "identity_unpinned";
    /// A remote that presents another Host identity than the one pinned, or one whose ring does not
    /// verify under it (iteration 06, D8 to D10).
    pub const IDENTITY_MISMATCH: &str = "identity_mismatch";
    pub const EVENT_EXPORT_MALFORMED: &str = "event_export_malformed";
    pub const EVENT_EXPORT_TRUNCATED: &str = "event_export_truncated";
    pub const EVENT_EXPORT_TYPE_UNSUPPORTED: &str = "event_export_type_unsupported";
    pub const EVENT_EXPORT_UNREADABLE: &str = "event_export_unreadable";
    pub const EVENT_KEYS_REQUIRED: &str = "event_keys_required";
    pub const EVENTS_UNVERIFIED: &str = "events_unverified";
    /// `host holds verify` found a hold file, the index of the holds, or the security trail that
    /// recorded them disagreeing (BUG-0172, BUG-0365): the check ran and its subject did not pass,
    /// exit 2.
    pub const HOLDS_UNVERIFIED: &str = "holds_unverified";
    /// A decision read with `--verify` whose chain or signatures did not hold (TC-1): the read
    /// completed and its subject did not pass, exit 2.
    pub const DECISIONS_UNVERIFIED: &str = "decisions_unverified";
    /// A workspace head statement or local closure that did not verify (TC-1): exit 2.
    pub const HEAD_UNVERIFIED: &str = "head_unverified";
    /// A snapshot that differs from its signed manifest, only crash-consistent (TC-3): exit 2.
    pub const BACKUP_UNVERIFIED: &str = "backup_unverified";
    /// Hosts of an exported file the other Authority Plane refused to revoke, the rest revoked
    /// (Carry the revoked Hosts to another Authority Plane): exit 2.
    pub const REVOCATIONS_REFUSED: &str = "revocations_refused";
    /// A plan to accept a restored space's risk that no longer says what `restore reconcile` finds,
    /// or never said it: planned again, never approved (Restore and clone).
    pub const RISK_PLAN_STALE: &str = "risk_plan_stale";
    pub const EXPORT_TRUNCATED: &str = "export_truncated";
    pub const KEYS_EMPTY: &str = "keys_empty";
    pub const KEYS_MALFORMED: &str = "keys_malformed";
    pub const KEYS_UNREADABLE: &str = "keys_unreadable";
    pub const DECODE_FAILED: &str = "decode_failed";
    pub const ENCODE_FAILED: &str = "encode_failed";
    pub const ANSWER_MALFORMED: &str = "answer_malformed";
    pub const HEALTH_UNREADABLE: &str = "health_unreadable";
    pub const HTTP_STATUS: &str = "http_status";
    pub const NOT_LIVE: &str = "not_live";
    pub const NOT_READY: &str = "not_ready";
    /// The target did not answer within the client's deadline.
    pub const TIMEOUT: &str = "timeout";
}

/// The storage library's fencing incidents: the evidence a volume's recovery reports instead of
/// replaying what a superseded or misrecorded claim wrote.
pub mod storage {
    /// A frame carries a lower claim generation than one before it: a stale writer.
    pub const STALE_WRITER: &str = "storage_stale_writer";
    /// A frame carries a claim generation above the volume's claim.
    pub const CLAIM_BEHIND_DATA: &str = "storage_claim_behind_data";
    /// A volume entry owned by another user than the process's (TS-5).
    pub const OWNER: &str = "storage_owner";
    /// A volume entry the group or others may reach: not `0700` or `0600` (TS-5).
    pub const MODE: &str = "storage_mode";
    /// A symbolic link on the volume, or a volume root reached through one (TS-5).
    pub const LINK: &str = "storage_link";
    /// A volume entry that is neither a directory nor a regular file (TS-5).
    pub const FILE_KIND: &str = "storage_file_kind";
    /// A directory of the volume on another filesystem: a mount inside it (TS-5).
    pub const PATH_ESCAPE: &str = "storage_path_escape";
    /// The process runs as root, not as a dedicated user (TS-5).
    pub const RUN_AS_ROOT: &str = "storage_run_as_root";
    /// Core dumps could not be disabled, or were found enabled (TS-5).
    pub const CORE_DUMPS: &str = "storage_core_dumps";
    /// The startup probe could not create, rename, remove or flush a file or directory.
    pub const PROBE_FLUSH: &str = "storage_probe_flush";
    /// A file the probe created owner-only did not read back owner-only.
    pub const PROBE_PERMISSIONS: &str = "storage_probe_permissions";
    /// The probe's exclusive advisory lock was refused, or granted twice.
    pub const PROBE_LOCK: &str = "storage_probe_lock";
    /// The probe's rename did not replace its target and remove its source.
    pub const PROBE_RENAME: &str = "storage_probe_rename";
    /// A file did not keep its identity across the probe's rename or link.
    pub const PROBE_IDENTITY: &str = "storage_probe_identity";
    /// The probe's hard link was refused, or replaced an existing name.
    pub const PROBE_HARD_LINK: &str = "storage_probe_hard_link";
    /// Truncating a flushed file changed the bytes before the cut.
    pub const PROBE_TORN_APPEND: &str = "storage_probe_torn_append";
    /// The probe could not reserve blocks a stream declared.
    pub const PROBE_RESERVATION: &str = "storage_probe_reservation";
    /// Fewer free bytes than the configured floor.
    pub const FREE_BYTES: &str = "storage_free_bytes";
    /// Fewer free inodes than the configured floor.
    pub const FREE_INODES: &str = "storage_free_inodes";
    /// The volume holds as much as `storage.quotas.host` allows, or more (BUG-0062).
    pub const QUOTA_EXCEEDED: &str = "storage_quota_exceeded";
    /// The volume's tuple is not qualified for the profile in force.
    pub const UNQUALIFIED: &str = "storage_unqualified";
    /// The qualified entry names no encryption mechanism, revision or expiry (TS-5).
    pub const QUALIFICATION_INCOMPLETE: &str = "storage_qualification_incomplete";
    /// The qualified entry is past its expiry (TS-5).
    pub const QUALIFICATION_STALE: &str = "storage_qualification_stale";
    /// From `production`, the recovery key, encryption profile, retention or destruction procedure of the backups is not declared (TS-5).
    pub const BACKUP_POLICY_INCOMPLETE: &str = "backup_policy_incomplete";
    /// The recovery key the configuration resolves is not the one the snapshot or the configuration binds (TS-5).
    pub const RECOVERY_KEY_MISMATCH: &str = "recovery_key_mismatch";
    /// The snapshot binds a recovery key and the configuration names none (TS-5).
    pub const RECOVERY_KEY_MISSING: &str = "recovery_key_missing";
    /// From `production`, the restored snapshot has no manifest binding its recovery key (TS-5).
    pub const SNAPSHOT_UNBOUND: &str = "snapshot_unbound";
    /// The recovery key holds fewer than 16 bytes (TS-5).
    pub const RECOVERY_KEY_WEAK: &str = "recovery_key_weak";
    /// The recovery key is a secret another key of the deployment also names (TS-5).
    pub const RECOVERY_KEY_SHARED: &str = "recovery_key_shared";
    /// From `production`, a service objective is not declared (TS-5).
    pub const OBJECTIVES_INCOMPLETE: &str = "objectives_incomplete";
    /// A service objective contradicts a subsystem bound or the volume's quota (TS-5).
    pub const OBJECTIVES_INCONSISTENT: &str = "objectives_inconsistent";
    /// A measured lag or headroom crossed its objective's margin: readiness is held (TS-5).
    pub const OBJECTIVE_MARGIN: &str = "objective_margin";
    /// The process's storage backend has nothing this operation acts on: a backup or a restore
    /// of a volume asked of a backend that is not files (iteration 03, decision E5).
    pub const BACKEND_UNSUPPORTED: &str = "storage_backend_unsupported";
}

/// The Operations API, `/host/v1` and its gRPC packages (WP-2.5): what the common envelope refuses
/// beyond the shared codes.
pub mod host {
    /// A request id a principal already used for a different mutation inside the replay window.
    pub const REQUEST_ID_REUSED: &str = "request_id_reused";
    /// The same request id is in flight: retry once it has answered (BUG-0169).
    pub const REQUEST_IN_FLIGHT: &str = "request_in_flight";
    /// The expected revision a mutation stated is not the current one; the answer carries it.
    pub const REVISION_MISMATCH: &str = "revision_mismatch";
    /// No grant has the id named.
    pub const GRANT_UNKNOWN: &str = "grant_unknown";
    /// The grant named is revoked or expired: a terminal status nothing moves.
    pub const GRANT_TERMINAL: &str = "grant_terminal";
    /// No plan has the id named for this principal and target.
    pub const PLAN_UNKNOWN: &str = "plan_unknown";
    /// The plan digest presented is not the one the plan step answered.
    pub const PLAN_DIGEST_MISMATCH: &str = "plan_digest_mismatch";
    /// The plan has passed its expiry, or was already run.
    pub const PLAN_EXPIRED: &str = "plan_expired";
    /// A run below the approvals its plan requires (WP-3.9).
    pub const PLAN_APPROVALS_MISSING: &str = "plan_approvals_missing";
    /// The planner approving its own plan (WP-3.9).
    pub const PLAN_SELF_APPROVAL: &str = "plan_self_approval";
    /// An approval the plan holds already, or does not need (WP-3.9).
    pub const PLAN_APPROVAL_REFUSED: &str = "plan_approval_refused";
    /// The principal has more requests in flight, or arriving faster, than its bound allows.
    pub const PRINCIPAL_BOUND_EXCEEDED: &str = "principal_bound_exceeded";
    /// The grant store is not open on this process: no volume holds one.
    pub const GRANT_STORE_UNAVAILABLE: &str = "grant_store_unavailable";
    /// The replay journal could not be read before the mutation: nothing is applied.
    pub const REPLAY_UNAVAILABLE: &str = "replay_unavailable";
    /// The mutation was applied, or may have been, and its commit or its audit record could not
    /// be written (WP-3.6): the caller reads the state before it retries. The catalog and NOTP
    /// answer it too, for a change whose `security` record failed.
    pub const MUTATION_UNRECORDED: &str = "mutation_unrecorded";
    /// The audit trail cannot record a security mutation (WP-3.6): its intent record failed, or
    /// the outcome record of an earlier mutation still waits for the trail. Nothing is applied.
    pub const AUDIT_UNAVAILABLE: &str = "audit_unavailable";
    /// No Host identity is open on this process, or it could not rotate (WP-2.2).
    pub const IDENTITY_UNAVAILABLE: &str = "identity_unavailable";
    /// No key ring of that name is composed in this process.
    pub const RING_UNKNOWN: &str = "ring_unknown";
    /// The ring named could not be read.
    pub const RING_UNREADABLE: &str = "ring_unreadable";
    /// The ring named is not rotated or revoked through the key routes: `host.identity` rotates
    /// through the identity routes (WP-3.1).
    pub const RING_NOT_MUTABLE: &str = "ring_not_mutable";
    /// The ring holds no key of the `kid` named (WP-3.1).
    pub const KEY_UNKNOWN: &str = "key_unknown";
    /// The key named is revoked already: a terminal state (WP-3.1).
    pub const KEY_REVOKED: &str = "key_revoked";
    /// A successor is prepublished already and takes over once `publish_ahead` has passed: a
    /// second rotation waits for it (WP-3.1).
    pub const KEY_ROTATION_PENDING: &str = "key_rotation_pending";
    /// The verification bundle's frontier is not one this Host can rebuild: the identity rotated
    /// since it was fixed, or it names a ring or an entry the Host does not hold (WP-3.4). A
    /// bundle asked again without a frontier starts at a new one.
    pub const FRONTIER_UNREPRODUCIBLE: &str = "frontier_unreproducible";
    /// No membership of that id is held, or it names another peer (WP-4.1).
    pub const MEMBERSHIP_UNKNOWN: &str = "membership_unknown";
    /// The membership's status does not move to the one asked: the state table, or a terminal status (WP-4.1).
    pub const MEMBERSHIP_TRANSITION_REFUSED: &str = "membership_transition_refused";
    /// An approval asked for more than the request or its grant offered: it may narrow, never widen (WP-4.1).
    pub const MEMBERSHIP_WIDENED: &str = "membership_widened";
    /// No Plane of this Host acts in the task's role: the capability check at approval (WP-4.1, WP-4.4).
    pub const TASK_UNSERVED: &str = "task_unserved";
    /// A control the task depends on wants a verifier this Host has not registered, or names one it does not know (WP-4.2).
    pub const ASSURANCE_UNAVAILABLE: &str = "assurance_unavailable";
    /// A control a task depends on has no current accepted assurance binding: a declaration, an approval or a result short of what the appraisal policy wants, expired, revoked or under another policy (WP-4.2).
    pub const ASSURANCE_REFUSED: &str = "assurance_refused";
    /// A task message or lease request names an epoch older than the membership's, or a lease the membership has since been fenced past: rejected, audited, the session ended (WP-4.3).
    pub const EPOCH_STALE: &str = "epoch_stale";
    /// A task message or lease request names an epoch newer than any the coordinator holds: rejected, audited, the membership held for review (WP-4.3).
    pub const EPOCH_UNKNOWN: &str = "epoch_unknown";
    /// A task message after its session's lease expired: the remote task is unavailable until a new lease (WP-4.3).
    pub const LEASE_EXPIRED: &str = "lease_expired";
    /// Another incarnation of the member holds an open session of the membership: the membership is suspended with a clone alarm (WP-4.3).
    pub const CLONE_SUSPECTED: &str = "clone_suspected";
    /// The membership is held for review after a message from an epoch the coordinator never issued: no task, no fence and no resumption: only its revocation (WP-4.3).
    pub const MEMBERSHIP_HELD: &str = "membership_held";
    /// A member name another live member Host holds: refused at enrollment, approval or rename (iteration 02, WP-10.2).
    pub const MEMBER_NAME_TAKEN: &str = "member_name_taken";
    /// An operation would give one member Host two member records, or one record to two Hosts: refused, nothing written; read the members again and retry (iteration 02, WP-10.2).
    pub const MEMBER_RECORD_CONFLICT: &str = "member_record_conflict";
    /// A member's `control` membership beside the live ones it holds: another coordinator, or a
    /// task they grant over an overlapping selector; or a remote `control` coordinator of a Host
    /// that runs a Control Plane (iteration 05, Membership kinds).
    pub const MEMBERSHIP_CONFLICT: &str = "membership_conflict";
    /// A `control` membership whose two Hosts trust different Authority Planes, by normalized
    /// issuer or audience, at join, enrollment or approval (iteration 05, One Authority Plane per
    /// relationship).
    pub const AUTHORITY_MISMATCH: &str = "authority_mismatch";
    /// A `control` replace whose streams are still behind their subscriptions at its deadline:
    /// nothing was revoked (iteration 05, Replace and release).
    pub const CONTROL_NOT_DRAINED: &str = "control_not_drained";
    /// The task already holds as many open sessions as its signed `max_concurrency`: no lease until one closes (WP-4.4).
    pub const TASK_BUSY: &str = "task_busy";
    /// A grant whose selector contains no resource one of its operations applies to (iteration 02, WP-11.6, `2-security/6` Grant coherence).
    pub const INVALID_SELECTOR: &str = "invalid_selector";
    /// A task message over its task's signed `max_rate_per_minute`: refused, the session kept (WP-4.4).
    pub const RATE_LIMITED: &str = "rate_limited";
    /// A progress report whose `report_seq` is not above the one the coordinator holds: refused, the session kept (WP-4.4).
    pub const REPORT_OUT_OF_ORDER: &str = "report_out_of_order";
    /// A watch whose queue overflowed: the session ends, and the member runs an ordinary round (WP-4.4).
    pub const WATCH_OVERFLOW: &str = "watch_overflow";
    /// A join is refused: no grant admits the member, its Host is revoked, or its presentation is not the identity its session proved; the peer is told no more (WP-4.1).
    pub const ENROLLMENT_REFUSED: &str = "enrollment_refused";
    /// A membership manifest with the epoch held and another digest: equivocation (WP-4.1).
    pub const MANIFEST_EQUIVOCATION: &str = "manifest_equivocation";
    /// A membership manifest that is not the exact successor of the one held (WP-4.1).
    pub const MANIFEST_NOT_SUCCESSOR: &str = "manifest_not_successor";
    /// This Host cannot reach a coordinator: its Operations API has no TLS certificate or demands no client certificate, `client_auth: credential` (WP-4.1).
    pub const PEER_CLIENT_UNCONFIGURED: &str = "peer_client_unconfigured";
    /// A coordinator did not acknowledge the revocation: a normal identity reset does not complete; an emergency one marks those memberships orphaned (WP-4.1).
    pub const IDENTITY_RESET_INCOMPLETE: &str = "identity_reset_incomplete";
    /// The route exists in the contract and a later package serves it.
    pub const NOT_SERVED_YET: &str = "not_served_yet";
    /// This Host cannot serve a peer session: it has no Peer API listener (`peer.addr`), the
    /// connection shows no client certificate, is not TLS 1.3 or carries no channel binding, or
    /// the session was asked of a transport other than the `PeerChannel` stream.
    pub const PEER_SESSIONS_UNSERVEABLE: &str = "peer_sessions_unserveable";
    /// A membership session was refused: its `open` does not read or comes out of order, or, at the
    /// member, the coordinator's proof does not prove the Control Plane expected or binds another
    /// Host than the membership names; nothing more is said to the peer.
    pub const SESSION_REFUSED: &str = "session_refused";
}

/// Identity and access management, memberships and the shared Planes of the target
/// (`req1-iam-community.md`, Change list, Contracts): identities, permissions, Identity Sources,
/// credentials, tenants and their fences, the management APIs, key registrations, the Platform
/// Plane and restore. Each answers the HTTP status and gRPC code the specification's table gives
/// it.
pub mod iam {
    /// A principal of type `application` reaches outside its tenant, is given a permission the
    /// permission policy refuses, an application's identity a permission that is not a zone
    /// permission, an identity covers a tenant's pool objects from above its pool, or an identity
    /// is of a type its tenant does not admit. `403`.
    pub const TENANT_FORBIDDEN: &str = "tenant_forbidden";
    /// A tenant the Authority Plane's tenant directory does not hold, in a principal's identifier,
    /// at `identities create`, at `identities permissions attach` or at `/token`; a Plane never
    /// answers it. `400`.
    pub const TENANT_UNKNOWN: &str = "tenant_unknown";
    /// A permission or an operation the Authority Plane's catalogue does not define, in an
    /// assignment `identities permissions attach` or `identities apply` gives, or asked of
    /// `permissions get` (`req1-iam-community.md` Manage identities and permissions). `400`.
    pub const PERMISSION_UNKNOWN: &str = "permission_unknown";
    /// An identity that covers a Host or a Plane given a permission other than a member
    /// permission, or `key-reporter` toward another Plane than its Authority Plane; the management
    /// identity of `…/tenant-plane` given a permission or a selector outside its bounds; a prefix
    /// identity covering `…/workload/` given an `Administrative` operation in `production`. `403`.
    pub const PERMISSION_FORBIDDEN: &str = "permission_forbidden";
    /// A change of identities, of their assignments or of Identity Sources that would leave no
    /// identity of type `administration` under `…/platform/identity-pool/default/identity/` with
    /// `identities.write` on `plane/authority`, `active` and admitting an `active` source of kind
    /// `x509`. `409`.
    pub const ADMIN_LOCKOUT: &str = "admin_lockout";
    /// Removing an identity or an assignment would let a shorter identity or destination give an
    /// operation the removed one did not, and `allow_widen` was not given. `409`.
    pub const ASSIGNMENT_WIDENING: &str = "assignment_widening";
    /// A gift beyond the giver's ceiling, read from its identity's assignments as they stood
    /// before the change. `403`.
    pub const ASSIGNMENT_CEILING: &str = "assignment_ceiling";
    /// A change of an identity of a tenant the giver does not manage. `403`.
    pub const OWNER_FORBIDDEN: &str = "owner_forbidden";
    /// `identities permissions attach` or `apply` toward a second Control Plane destination for
    /// an identity that covers a Data Plane, a prefix one, or a swap in one `apply`. `409`.
    pub const CLUSTER_CONFLICT: &str = "cluster_conflict";
    /// `identities permissions attach` toward a Control Plane for a Data Plane whose move is
    /// recorded, `apply` toward a Control Plane for such a Data Plane, or `tenants fence exclude`
    /// for a replica, without a barrier that holds. `409`.
    pub const BARRIER_UNMET: &str = "barrier_unmet";
    /// An Account ID tenant's Identity Source given a mapping rule outside `…/<t>/identity-pool/`,
    /// or toward a Host's or a Plane's identifier; a `platform` source of type `application`
    /// mapping or admitted toward an identity of type `administration`, a Host's or a Plane's; an
    /// identity admitting a source of another tenant than its own and `platform`. `403`.
    pub const IDENTITY_SOURCE_FORBIDDEN: &str = "identity_source_forbidden";
    /// Removing an identity would let a source the removed identity did not admit prove an
    /// identifier it covered, through a shorter identity, and `allow_widen` was not given. `409`.
    pub const TRUST_WIDENING: &str = "trust_widening";
    /// An `export` of a tenant's Identity Sources or identities that its own `apply` would not
    /// read, past `limits.body_bytes`, or would not write at once: the document is not given.
    /// `409`.
    pub const EXPORT_TOO_LARGE: &str = "export_too_large";
    /// An exact identity of an `x509` or a `spiffe` source whose subject its source's rules do
    /// not map to its Permguard ID: the subject lies outside its source, the CA's domain or the
    /// trust domain (SEC-052), at `identities create` and `identities apply`. `400`.
    pub const SUBJECT_OUTSIDE_SOURCE: &str = "subject_outside_source";
    /// A destination of a shared Plane's kind other than the one the Platform Plane names; an
    /// Audit or Inventory Plane that is not the named one, or one in its `history` asked to write;
    /// an identity that covers a Host or a Plane admitting a source outside
    /// `infrastructure.sources`. `400`.
    pub const INFRASTRUCTURE_MISMATCH: &str = "infrastructure_mismatch";
    /// A `resource` that is not a destination of the caller's entry at `/token` (RFC 8707). `400`.
    pub const INVALID_TARGET: &str = "invalid_target";
    /// A token request whose `authorization_details` is malformed, of another `type` than the
    /// scope type, or asks a selector or an operation its assignments do not give (RFC 9396). `400`.
    pub const INVALID_AUTHORIZATION_DETAILS: &str = "invalid_authorization_details";
    /// A credential `/token` cannot prove: no Identity Source verifies it, its identity does not
    /// admit the source that does (SEC-053), a Host revoked or a key denied, or a client secret,
    /// which Permguard never holds (SEC-059); it names no source, identity or key (RFC 6749,
    /// section 5.2). `401`.
    pub const INVALID_CLIENT: &str = "invalid_client";
    /// A token request that asks an operation its assignments do not give toward the destination, or
    /// whose token would allow nothing (RFC 6749, section 5.2). `400`.
    pub const INVALID_SCOPE: &str = "invalid_scope";
    /// A token a Plane refuses: its signature, issuer, audience, times or status, a claim of
    /// `permguard_crit` it does not know, or a scope element with a field it does not define. The
    /// `error` of the `401`'s `WWW-Authenticate` challenge (RFC 6750, section 3.1; RFC 9449,
    /// section 7.1), [`crate::api::BEARER_CHALLENGE`] and [`crate::api::DPOP_TOKEN_CHALLENGE`],
    /// beside the body's `unauthenticated`, on which clients renew the token. `401`.
    pub const INVALID_TOKEN: &str = "invalid_token";
    /// An idempotency key used again by the same caller with another request: another method,
    /// path, query or canonical body. `409`.
    pub const IDEMPOTENCY_CONFLICT: &str = "idempotency_conflict";
    /// A call about a tenant its fence does not serve. `403`.
    pub const TENANT_FENCED: &str = "tenant_fenced";
    /// A fence change other than `open` and `suspended` to each other, or either to `deleting`.
    /// `409`.
    pub const FENCE_TRANSITION: &str = "fence_transition";
    /// `zones create` under a tenant whose tombstone the Control Plane holds. `409`.
    pub const TENANT_DELETED: &str = "tenant_deleted";
    /// `gc tenant run` before the tenant is fenced `deleting` with its fence in force, every
    /// participant replica cleaned or excluded, and no zone or hold left; never for `platform`,
    /// which is `invalid_argument`. `409`.
    pub const DELETION_INCOMPLETE: &str = "deletion_incomplete";
    /// At start, an instance whose configuration names other spaces than the Host's registry,
    /// without the lease or with a space removed or changed: the process stops, no API answers it.
    pub const SPACES_MISMATCH: &str = "spaces_mismatch";
    /// A Host whose Platform Plane publishes a document it does not follow, another Authority
    /// Plane or no succession of the record it holds: it keeps that record and reports this in its
    /// health and to the Inventory; no API answers it.
    pub const PLATFORM_CHANGED: &str = "platform_changed";
    /// A DPoP proof whose `jti` this replica has seen while its nonce is valid. `401`.
    pub const DPOP_PROOF_REPLAYED: &str = "dpop_proof_replayed";
    /// A DPoP proof without the replica's current nonce (RFC 9449, section 8): answered with
    /// `WWW-Authenticate: DPoP error="use_dpop_nonce"` and a fresh `DPoP-Nonce`; the client signs
    /// again with it, once. `401`.
    pub const USE_DPOP_NONCE: &str = "use_dpop_nonce";
    /// A DPoP proof that does not verify: its header, signature, `htm`, `htu`, `iat` or `ath`, or a
    /// key whose thumbprint is not the token's `cnf.jkt` (RFC 9449, section 7.1). `401`.
    pub const INVALID_DPOP_PROOF: &str = "invalid_dpop_proof";
    /// A key registration under another `boot_id` beside a live session of the registration held:
    /// two copies of one volume running at once. `409`.
    pub const REGISTRATION_CLONE: &str = "registration_clone";
    /// A key registration that does not continue the one held: a `previous` that skips or forks
    /// the history, a challenge used before, or a generation lower than the one held. `409`.
    pub const REGISTRATION_STALE: &str = "registration_stale";
    /// A grant or a request outside its parent on a dimension: operations, task types, selector,
    /// prefix, expiry, approval, assurance, limits or depth. `400`.
    pub const GRANT_OUTSIDE_LINEAGE: &str = "grant_outside_lineage";
    /// A restored Plane asked to serve before `restore reconcile` proved its security mutations, or
    /// an operator accepted the risk. `503`.
    pub const RESTORE_NOT_RECONCILED: &str = "restore_not_reconciled";
    /// Why `/token` refused a JWT of an `oidc` source, as the trail and the log record it; the wire
    /// answers `invalid_client`, naming no source (`req1-iam-community.md` Present the JWT at
    /// `/token`, SEC-063). Its `iss` is the issuer of no `active` `oidc` source.
    pub const ISSUER_UNKNOWN: &str = "issuer_unknown";
    /// The JWT is no compact JWS of an admitted algorithm naming a `kid`, or lacks `iss`, `aud`,
    /// `exp`, `jti` or its source's claim as a string.
    pub const ASSERTION_MALFORMED: &str = "assertion_malformed";
    /// The JWT's `aud` is not its source's `audience` alone.
    pub const ASSERTION_AUDIENCE: &str = "assertion_audience";
    /// The JWT's `exp` has passed, or lies past its source's `max_lifetime`; or its `nbf` or `iat`
    /// lies ahead.
    pub const ASSERTION_EXPIRED: &str = "assertion_expired";
    /// The JWT's `jti` was admitted before for its source.
    pub const ASSERTION_REPLAYED: &str = "assertion_replayed";
    /// The JWT's `kid` names no key of its source's JWKS in force of a type its algorithm needs, or
    /// its signature does not verify by it.
    pub const ASSERTION_SIGNATURE: &str = "assertion_signature";
    /// The JWT's source holds no JWKS read within its `jwks.max_age` (SEC-065).
    pub const JWKS_STALE: &str = "jwks_stale";
}

/// Codes in use that no contract document names yet.
///
/// Each one is kept until the document that owns it is written; renaming one is a contract change.
pub mod legacy {
    pub const REJECTED: &str = "rejected";
}

/// Every code of this module as `(name, value)`, for vectors and the registration lint.
pub fn all() -> Vec<(&'static str, &'static str)> {
    macro_rules! entries {
        ($($module:ident :: $name:ident),* $(,)?) => {
            vec![$((concat!(stringify!($module), ".", stringify!($name)), $module::$name)),*]
        };
    }

    entries![
        common::NOT_FOUND,
        common::INTERNAL,
        common::UNAVAILABLE,
        common::CONFLICT,
        common::INVALID_ARGUMENT,
        common::EXHAUSTED,
        common::INTERFACE_RETIRED,
        common::UNAUTHENTICATED,
        common::FORBIDDEN,
        common::FORGED,
        common::ROUTE_UNKNOWN,
        common::HEADER_FIELDS_EXCEEDED,
        common::BODY_TOO_LARGE,
        common::PLANE_NOT_READY,
        catalog::NAME_TAKEN,
        catalog::ZONE_NOT_EMPTY,
        catalog::INVALID_NAME,
        catalog::CATALOG_FAILED,
        catalog::REVISION_CONFLICT,
        catalog::LEDGER_ARCHIVED,
        catalog::IMPORT_INCOMPLETE,
        pdp_native::ZONE_REQUIRED,
        pdp_native::LEDGER_REQUIRED,
        pdp_native::PARTITION_UNKNOWN,
        pdp_native::PARTITION_INPUT_REQUIRED,
        pdp_native::PARTITION_INPUT_TYPE_REQUIRED,
        pdp_native::PARTITION_INPUT_TYPE_UNKNOWN,
        pdp_native::PARTITION_INPUT_TYPE_MISMATCH,
        pdp_native::PARTITION_INPUT_TYPE_INCOMPATIBLE,
        pdp_native::PARTITION_INPUT_MALFORMED,
        pdp_native::PARTITION_INPUT_SCHEMA,
        pdp_native::PARTITION_INPUT_TOO_LARGE,
        pdp_native::PARTITION_INPUT_UNSUPPORTED,
        pdp_native::REQUEST_ID_REPEATED,
        pdp_native::RESPONSE_SIGNING_UNAVAILABLE,
        pdp_native::EVALUATIONS_SEMANTIC,
        pdp_native::FIELD_REQUIRED,
        pdp_native::FIELD_UNSUPPORTED,
        pdp_native::FIELD_REMOVED,
        pdp_native::FIELD_RESERVED,
        pdp_native::TOO_MANY_EVALUATIONS,
        pdp_native::EVALUATION_INDETERMINATE,
        pdp_native::EVALUATION_DEADLINE_EXCEEDED,
        pdp_native::EVALUATION_PANICKED,
        pdp_native::EVALUATION_FAILED,
        pdp_native::EVALUATION_INPUT_REJECTED,
        pdp_native::LEDGER_EMPTY,
        pdp_native::LEDGER_DAMAGED,
        pdp_native::PROFILE_UNKNOWN,
        pdp_native::LOAD_AT_CAPACITY,
        pdp_native::LOAD_FAILED,
        pdp_native::DECISION_FAILED,
        pdp_native::DECISION_UNRECORDABLE,
        pdp_native::EVALUATION_AT_CAPACITY,
        pdp_native::EVALUATION_QUARANTINED,
        pdp_native::LEDGER_EXPIRED,
        pdp_native::LEDGER_DIVERGED,
        pdp_native::LEDGER_INCOMPATIBLE,
        pdp_native::LEDGER_NOT_SERVED,
        pdp_native::LEDGER_NOT_MIRRORED,
        pdp_temporal::EVENT_REQUIRED,
        pdp_temporal::EVENT_MALFORMED,
        pdp_temporal::EVENT_NOT_CANONICAL,
        pdp_temporal::EVENT_TYPE_UNSUPPORTED,
        pdp_temporal::EVENT_VALUE_UNREPRESENTABLE,
        pdp_temporal::EVENT_ACTION_MALFORMED,
        pdp_temporal::EVENT_ACTION_UNQUALIFIED,
        pdp_temporal::EVENT_ACTION_UNDECLARED,
        pdp_temporal::EVENT_KIND_UNDECLARED,
        pdp_temporal::EVENT_KIND_DISAGREES,
        pdp_temporal::EVENT_FIELD_UNDECLARED,
        pdp_temporal::EVENT_FIELD_MISTYPED,
        pdp_temporal::EVENT_FIELD_NOT_CARRIABLE,
        pdp_temporal::EVENT_BAG_NOT_GROUPED,
        pdp_temporal::EVENT_BAGS_DISAGREE,
        pdp_temporal::EVENT_PIN_CONTRADICTED,
        pdp_temporal::EVENT_PIN_SOURCE_ABSENT,
        pdp_temporal::EVENT_PRINCIPAL_NOT_ADMITTED,
        pdp_temporal::EVENT_RESOURCE_NOT_ADMITTED,
        pdp_temporal::EVENT_ENTITIES_REJECTED,
        pdp_temporal::EVENT_ENTITY_MALFORMED,
        pdp_temporal::EVENT_TIME_NOT_CANONICAL,
        pdp_temporal::EVENT_AHEAD_OF_CLOCK,
        pdp_temporal::EVENT_TOO_LATE,
        pdp_temporal::EVENT_TOO_LARGE,
        pdp_temporal::EVENT_ID_CONFLICT,
        pdp_temporal::EVENT_ROUTING_CONFLICT,
        pdp_temporal::EVENT_HISTORY_DISAGREES,
        pdp_temporal::EVENT_NOT_DURABLE,
        pdp_temporal::EVENT_OUTCOME_NOT_DURABLE,
        pdp_temporal::EVENT_SUBMISSION_AT_CAPACITY,
        pdp_temporal::EVENT_APPLICATION_INCOMPLETE,
        pdp_temporal::EVENT_OUT_OF_ORDER,
        pdp_temporal::STORE_REQUIRED,
        pdp_temporal::PERMITTED,
        pdp_temporal::DENIED,
        pdp_temporal::NOT_PERMITTED,
        pdp_temporal::PARTITION_NOT_REBUILDABLE,
        pdp_temporal::HISTORY_NOT_REPLAYABLE,
        pdp_temporal::PARTITION_POISONED,
        pdp_temporal::CLOCK_UNUSABLE,
        pdp_temporal::DECISION_ID_NOT_DURABLE,
        pdp_temporal::EVENT_OUTCOME_UNREADABLE,
        pdp_temporal::EVENT_OUTCOME_UNRENDERABLE,
        pdp_temporal::EVENT_RECORD_INVALID,
        pdp_temporal::EVENT_RECORD_UNREADABLE,
        pdp_temporal::EVENT_RECOVERY_COMMIT_UNAVAILABLE,
        pdp_temporal::HISTORY_CONFLICTED,
        pdp_temporal::HISTORY_CONTRACT_INCOMPATIBLE,
        pdp_temporal::HISTORY_INCOMPLETE,
        pdp_temporal::HISTORY_KEY_NOT_CANONICAL,
        pdp_temporal::HISTORY_LOCK_POISONED,
        pdp_temporal::HISTORY_RETENTION_INSUFFICIENT,
        pdp_temporal::HISTORY_STALE,
        pdp_temporal::HISTORY_UNORDERABLE,
        pdp_temporal::HISTORY_UNREADABLE,
        pdp_temporal::HISTORY_WINDOW_INVALID,
        pdp_temporal::IMPORTED_HISTORY_UNREADABLE,
        pdp_temporal::JOURNAL_FULL,
        pdp_temporal::JOURNAL_UNAVAILABLE,
        pdp_temporal::PARTITION_NOT_TEMPORAL,
        pdp_temporal::PROFILE_EMPTY,
        pdp_temporal::PROFILE_NOT_TEMPORAL,
        pdp_temporal::PROFILE_VANISHED,
        pdp_temporal::RECORD_NOT_CANONICAL,
        stream::BATCH_UNATTRIBUTABLE,
        stream::BATCH_UNVERIFIABLE,
        stream::BATCH_UNREGISTERED,
        stream::BATCH_REJECTED,
        stream::BATCH_NOT_ACCEPTED,
        stream::MALFORMED_BATCH,
        stream::STREAM_FORKED,
        stream::STREAM_CONFLICT,
        stream::STREAM_CLOSED,
        stream::STREAM_REQUIRED,
        stream::SCOPE_REQUIRED,
        stream::SCOPE_UNKNOWN,
        stream::STORE_UNKNOWN,
        stream::STORE_UNAVAILABLE,
        stream::EVENT_STORE_UNAVAILABLE,
        stream::KEYS_UNAVAILABLE,
        stream::SIGNER_MALFORMED,
        stream::LEDGER_NOT_HELD,
        stream::OFFSET_EXPIRED,
        stream::OFFSET_INVALID,
        stream::SEARCH_EXHAUSTED,
        stream::GONE,
        stream::DEFERRED,
        stream::FORK,
        stream::UNVERIFIABLE,
        stream::UNSUPPORTED,
        stream::CLOSED,
        stream::ACK_AHEAD,
        stream::ACK_BEHIND,
        stream::UNSHIPPABLE,
        stream::SHIPPING_STALLED,
        stream::PRODUCER_GAP,
        stream::DECISION_NOT_FOUND,
        stream::EVENT_NOT_FOUND,
        stream::QUOTA_EXHAUSTED,
        stream::OUT_OF_ORDER,
        stream::SPOOL_FULL,
        stream::AGE_EXPIRY,
        stream::QUEUE_FULL,
        stream::WORKER_STOPPED,
        stream::BOUND_MALFORMED,
        stream::CURSOR_MALFORMED,
        stream::SCOPE_MISMATCH,
        stream::SIGNER_RANGE_TOO_WIDE,
        stream::STREAM_MALFORMED,
        stream::STREAM_UNKNOWN,
        notp::NOT_FAST_FORWARD,
        notp::NOT_A_ROOT,
        notp::NOT_REACHABLE,
        notp::OBJECT_REJECTED,
        notp::COMMIT_REJECTED,
        notp::MANIFEST_MISSING,
        notp::MANIFEST_REJECTED,
        notp::POLICY_ID_MISMATCH,
        notp::POLICY_ID_REJECTED,
        notp::POLICY_ALIAS_REJECTED,
        notp::MEDIA_TYPE_UNREGISTERED,
        notp::PAYLOAD_MALFORMED,
        notp::FIELD_UNKNOWN,
        notp::GRAMMAR,
        notp::KIND_MISMATCH,
        notp::LIMIT,
        notp::RUNTIME_GATE,
        notp::SCHEMA_MISSING,
        notp::SCHEMA_UNSATISFIED,
        notp::VALUE_UNREPRESENTABLE,
        notp::REF_CONFLICT,
        notp::MANIFEST_MISMATCH,
        notp::BLOB_REJECTED,
        notp::ARTIFACT_AMBIGUOUS,
        notp::ARTIFACT_MISSING,
        notp::BODY_REJECTED,
        notp::MEDIA_TYPE_NOT_ALLOWED,
        notp::NOTP_FAILED,
        notp::PARTITION_MISSING,
        notp::PARTITION_REJECTED,
        notp::PARTITION_UNDECLARED,
        notp::POLICY_ALIAS_MISMATCH,
        notp::POLICY_ID_MISSING,
        notp::POLICY_KIND_MISSING,
        notp::SCHEMA_AMBIGUOUS,
        notp::TRANSFER_UNKNOWN,
        notp::TRANSFER_EXPIRED,
        notp::TRANSFER_MISMATCH,
        client::USAGE,
        client::TRANSPORT_FAILED,
        client::CONNECT_FAILED,
        client::CONNECTION_REFUSED,
        client::RESOLVE_FAILED,
        client::MALFORMED_RESPONSE,
        client::DECISION_LOG_UNREACHABLE,
        client::EVENT_STORE_UNREACHABLE,
        client::TLS_UNSUPPORTED,
        client::TLS_EXPECTED,
        client::PLAINTEXT_EXPECTED,
        client::TLS_SERVER_NAME_INVALID,
        client::TLS_NO_TRUST_ANCHORS,
        client::TLS_MATERIAL_UNREADABLE,
        client::TLS_HANDSHAKE_FAILED,
        client::TLS_CLIENT_IDENTITY_REJECTED,
        client::TLS_CLIENT_IDENTITY_INCOMPLETE,
        client::TLS_CLIENT_CERTIFICATE_REQUIRED,
        client::MANAGEMENT_EXTERNAL,
        client::DECISION_EXPORT_MALFORMED,
        client::DECISION_EXPORT_TRUNCATED,
        client::DECISION_EXPORT_TYPE_UNSUPPORTED,
        client::DECISION_EXPORT_UNREADABLE,
        client::WORKSPACE_LOCKED,
        client::IDENTITY_UNPINNED,
        client::IDENTITY_MISMATCH,
        client::OBJECT_CORRUPT,
        client::NAME_UNPORTABLE,
        client::EVENT_EXPORT_MALFORMED,
        client::EVENT_EXPORT_TRUNCATED,
        client::EVENT_EXPORT_TYPE_UNSUPPORTED,
        client::EVENT_EXPORT_UNREADABLE,
        client::EVENT_KEYS_REQUIRED,
        client::EVENTS_UNVERIFIED,
        client::HOLDS_UNVERIFIED,
        client::BACKUP_UNVERIFIED,
        client::REVOCATIONS_REFUSED,
        client::DECISIONS_UNVERIFIED,
        client::HEAD_UNVERIFIED,
        client::RISK_PLAN_STALE,
        client::EXPORT_TRUNCATED,
        client::KEYS_EMPTY,
        client::KEYS_MALFORMED,
        client::KEYS_UNREADABLE,
        client::DECODE_FAILED,
        client::ENCODE_FAILED,
        client::ANSWER_MALFORMED,
        client::HEALTH_UNREADABLE,
        client::HTTP_STATUS,
        client::NOT_LIVE,
        client::NOT_READY,
        client::TIMEOUT,
        storage::STALE_WRITER,
        storage::CLAIM_BEHIND_DATA,
        storage::OWNER,
        storage::MODE,
        storage::LINK,
        storage::FILE_KIND,
        storage::PATH_ESCAPE,
        storage::RUN_AS_ROOT,
        storage::CORE_DUMPS,
        storage::PROBE_FLUSH,
        storage::PROBE_PERMISSIONS,
        storage::PROBE_LOCK,
        storage::PROBE_RENAME,
        storage::PROBE_IDENTITY,
        storage::PROBE_HARD_LINK,
        storage::PROBE_TORN_APPEND,
        storage::PROBE_RESERVATION,
        storage::FREE_BYTES,
        storage::FREE_INODES,
        storage::QUOTA_EXCEEDED,
        storage::UNQUALIFIED,
        storage::QUALIFICATION_INCOMPLETE,
        storage::QUALIFICATION_STALE,
        storage::BACKUP_POLICY_INCOMPLETE,
        storage::RECOVERY_KEY_MISMATCH,
        storage::RECOVERY_KEY_MISSING,
        storage::SNAPSHOT_UNBOUND,
        storage::RECOVERY_KEY_WEAK,
        storage::RECOVERY_KEY_SHARED,
        storage::OBJECTIVES_INCOMPLETE,
        storage::OBJECTIVES_INCONSISTENT,
        storage::OBJECTIVE_MARGIN,
        storage::BACKEND_UNSUPPORTED,
        host::REQUEST_ID_REUSED,
        host::REQUEST_IN_FLIGHT,
        host::REVISION_MISMATCH,
        host::GRANT_UNKNOWN,
        host::GRANT_TERMINAL,
        host::PLAN_UNKNOWN,
        host::PLAN_DIGEST_MISMATCH,
        host::PLAN_EXPIRED,
        host::PLAN_APPROVALS_MISSING,
        host::PLAN_SELF_APPROVAL,
        host::PLAN_APPROVAL_REFUSED,
        host::PRINCIPAL_BOUND_EXCEEDED,
        host::GRANT_STORE_UNAVAILABLE,
        host::REPLAY_UNAVAILABLE,
        host::MUTATION_UNRECORDED,
        host::AUDIT_UNAVAILABLE,
        host::IDENTITY_UNAVAILABLE,
        host::RING_UNKNOWN,
        host::RING_UNREADABLE,
        host::RING_NOT_MUTABLE,
        host::KEY_UNKNOWN,
        host::KEY_REVOKED,
        host::KEY_ROTATION_PENDING,
        host::FRONTIER_UNREPRODUCIBLE,
        host::MEMBERSHIP_UNKNOWN,
        host::MEMBERSHIP_TRANSITION_REFUSED,
        host::MEMBERSHIP_WIDENED,
        host::TASK_UNSERVED,
        host::ASSURANCE_UNAVAILABLE,
        host::ASSURANCE_REFUSED,
        host::EPOCH_STALE,
        host::EPOCH_UNKNOWN,
        host::LEASE_EXPIRED,
        host::CLONE_SUSPECTED,
        host::MEMBERSHIP_HELD,
        host::MEMBER_NAME_TAKEN,
        host::MEMBER_RECORD_CONFLICT,
        host::MEMBERSHIP_CONFLICT,
        host::AUTHORITY_MISMATCH,
        host::CONTROL_NOT_DRAINED,
        host::TASK_BUSY,
        host::INVALID_SELECTOR,
        host::RATE_LIMITED,
        host::REPORT_OUT_OF_ORDER,
        host::WATCH_OVERFLOW,
        host::ENROLLMENT_REFUSED,
        host::MANIFEST_EQUIVOCATION,
        host::MANIFEST_NOT_SUCCESSOR,
        host::PEER_CLIENT_UNCONFIGURED,
        host::IDENTITY_RESET_INCOMPLETE,
        host::NOT_SERVED_YET,
        host::PEER_SESSIONS_UNSERVEABLE,
        host::SESSION_REFUSED,
        iam::TENANT_FORBIDDEN,
        iam::TENANT_UNKNOWN,
        iam::PERMISSION_UNKNOWN,
        iam::PERMISSION_FORBIDDEN,
        iam::ADMIN_LOCKOUT,
        iam::ASSIGNMENT_WIDENING,
        iam::ASSIGNMENT_CEILING,
        iam::OWNER_FORBIDDEN,
        iam::CLUSTER_CONFLICT,
        iam::BARRIER_UNMET,
        iam::IDENTITY_SOURCE_FORBIDDEN,
        iam::TRUST_WIDENING,
        iam::EXPORT_TOO_LARGE,
        iam::SUBJECT_OUTSIDE_SOURCE,
        iam::INFRASTRUCTURE_MISMATCH,
        iam::INVALID_TARGET,
        iam::INVALID_AUTHORIZATION_DETAILS,
        iam::INVALID_CLIENT,
        iam::INVALID_SCOPE,
        iam::INVALID_TOKEN,
        iam::IDEMPOTENCY_CONFLICT,
        iam::TENANT_FENCED,
        iam::FENCE_TRANSITION,
        iam::TENANT_DELETED,
        iam::DELETION_INCOMPLETE,
        iam::SPACES_MISMATCH,
        iam::PLATFORM_CHANGED,
        iam::DPOP_PROOF_REPLAYED,
        iam::USE_DPOP_NONCE,
        iam::INVALID_DPOP_PROOF,
        iam::REGISTRATION_CLONE,
        iam::REGISTRATION_STALE,
        iam::GRANT_OUTSIDE_LINEAGE,
        iam::RESTORE_NOT_RECONCILED,
        iam::ISSUER_UNKNOWN,
        iam::ASSERTION_MALFORMED,
        iam::ASSERTION_AUDIENCE,
        iam::ASSERTION_EXPIRED,
        iam::ASSERTION_REPLAYED,
        iam::ASSERTION_SIGNATURE,
        iam::JWKS_STALE,
        legacy::REJECTED,
    ]
}

/// Whether `code` is registered.
pub fn is_registered(code: &str) -> bool {
    all().iter().any(|(_, value)| *value == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codes_are_snake_case_and_unique() {
        let entries = all();
        for (index, (name, value)) in entries.iter().enumerate() {
            assert!(
                value
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{name} is not snake_case: {value}"
            );
            for (other, other_value) in &entries[index + 1..] {
                assert_ne!(value, other_value, "{name} and {other} share a code");
            }
        }
    }
}
