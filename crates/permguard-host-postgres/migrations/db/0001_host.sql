-- Copyright (c) 2022 Nitro Agility S.r.l.
-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE permguard_leases (
    name text PRIMARY KEY,
    holder text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    expires_at timestamptz NOT NULL
);
CREATE TABLE permguard_clock_marks (
    scope text PRIMARY KEY,
    mark bigint NOT NULL
);
CREATE TABLE permguard_mutations (
    operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
    domain text NOT NULL,
    operation text NOT NULL,
    action text NOT NULL,
    initiator_kind text NOT NULL CHECK (initiator_kind IN ('principal', 'system')),
    initiator text NOT NULL,
    request_id text,
    request_digest text,
    target text,
    state text NOT NULL CHECK (state IN ('applied', 'failed')),
    revision bigint CHECK (revision >= 0),
    result bytea,
    at timestamptz NOT NULL DEFAULT now(),
    initiator_issuer text,
    CHECK ((request_id IS NULL) = (request_digest IS NULL))
);
CREATE UNIQUE INDEX permguard_mutations_request
    ON permguard_mutations (initiator, request_id)
    WHERE request_id IS NOT NULL AND initiator_kind = 'principal' AND state = 'applied';
CREATE TABLE permguard_subsystems (
    name text PRIMARY KEY,
    turns bigint NOT NULL CHECK (turns > 0)
);
CREATE TABLE permguard_holds (
    id text PRIMARY KEY,
    resource text NOT NULL,
    owner text NOT NULL,
    reason text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint,
    review_at bigint,
    operation text
);
CREATE TABLE permguard_bootstrap (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    principal text NOT NULL,
    fingerprint text NOT NULL,
    created_at bigint NOT NULL
);
CREATE TABLE permguard_witnesses (
    name text PRIMARY KEY,
    witness bytea NOT NULL
);
CREATE TABLE permguard_version_witnesses (
    scope text NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    label text NOT NULL,
    witness text NOT NULL,
    PRIMARY KEY (scope, position)
);
CREATE TABLE permguard_held_keys (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    key_set text NOT NULL
);
CREATE TABLE permguard_held_lists (
    issuer text NOT NULL,
    uri text NOT NULL,
    iat bigint NOT NULL,
    token text NOT NULL,
    PRIMARY KEY (issuer, uri)
);
CREATE TABLE permguard_plans (
    principal text NOT NULL,
    plan_id text NOT NULL,
    record text NOT NULL,
    expires bigint NOT NULL,
    consumed boolean NOT NULL,
    PRIMARY KEY (principal, plan_id)
);
CREATE INDEX permguard_plans_id ON permguard_plans (plan_id);
CREATE TABLE permguard_identity_records (
    name text PRIMARY KEY CHECK (name IN ('init', 'document', 'start', 'resetting')),
    record bytea NOT NULL
);
CREATE TABLE permguard_identity_successions (
    position bigint PRIMARY KEY CHECK (position > 0),
    envelope bytea NOT NULL
);
CREATE TABLE permguard_identity_public_keys (
    epoch bigint PRIMARY KEY CHECK (epoch > 0),
    key bytea NOT NULL
);
CREATE TABLE permguard_identity_retired (
    host_id text PRIMARY KEY,
    reset bytea NOT NULL
);
CREATE TABLE permguard_identity_evidence (
    host_id text NOT NULL REFERENCES permguard_identity_retired (host_id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('init', 'document', 'succession', 'public')),
    position bigint NOT NULL,
    record bytea NOT NULL,
    PRIMARY KEY (host_id, kind, position)
);
CREATE TABLE permguard_ring_entries (
    ring text NOT NULL,
    seq bigint NOT NULL CHECK (seq > 0),
    entry bytea NOT NULL,
    PRIMARY KEY (ring, seq)
);
CREATE TABLE permguard_ring_records (
    ring text NOT NULL,
    name text NOT NULL CHECK (name IN ('view', 'binding')),
    record bytea NOT NULL,
    PRIMARY KEY (ring, name)
);
CREATE TABLE permguard_ring_kept_bindings (
    ring text NOT NULL,
    seq bigint NOT NULL,
    envelope bytea NOT NULL,
    PRIMARY KEY (ring, seq)
);
CREATE TABLE permguard_ring_public_keys (
    ring text NOT NULL,
    thumbprint text NOT NULL,
    jwk bytea NOT NULL,
    PRIMARY KEY (ring, thumbprint)
);
CREATE TABLE permguard_ring_evidence (
    ring text NOT NULL,
    host_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('entry', 'record', 'kept binding', 'public key')),
    name text NOT NULL,
    record bytea NOT NULL,
    PRIMARY KEY (ring, host_id, kind, name)
);
CREATE TABLE permguard_audit_trails (
    class text NOT NULL CHECK (class IN ('security', 'operations', 'access')),
    digest text NOT NULL,
    resource text NOT NULL,
    meta bytea NOT NULL,
    next_seq bigint NOT NULL CHECK (next_seq >= 0),
    previous bytea NOT NULL CHECK (octet_length(previous) = 32),
    last_day text,
    sealed text,
    checkpoint_name text,
    checkpoint_digest bytea CHECK (octet_length(checkpoint_digest) = 32),
    checkpoint_last_seq bigint,
    checkpoint_head bytea CHECK (octet_length(checkpoint_head) = 32),
    anchor bytea,
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    PRIMARY KEY (plane_id, class, digest),
    CHECK ((checkpoint_name IS NULL) = (checkpoint_digest IS NULL)),
    CHECK ((checkpoint_name IS NULL) = (checkpoint_last_seq IS NULL)),
    CHECK ((checkpoint_name IS NULL) = (checkpoint_head IS NULL))
);
CREATE TABLE permguard_audit_days (
    class text NOT NULL,
    digest text NOT NULL,
    day text NOT NULL,
    archived boolean NOT NULL DEFAULT false,
    plane_id bytea NOT NULL,
    PRIMARY KEY (plane_id, class, digest, day),
    FOREIGN KEY (plane_id, class, digest)
        REFERENCES permguard_audit_trails (plane_id, class, digest)
);
CREATE TABLE permguard_audit_records (
    class text NOT NULL,
    digest text NOT NULL,
    seq bigint NOT NULL CHECK (seq >= 0),
    day text NOT NULL,
    record bytea NOT NULL,
    plane_id bytea NOT NULL,
    PRIMARY KEY (plane_id, class, digest, seq),
    FOREIGN KEY (plane_id, class, digest, day)
        REFERENCES permguard_audit_days (plane_id, class, digest, day)
);
CREATE INDEX permguard_audit_records_day
    ON permguard_audit_records (plane_id, class, digest, day, seq);
CREATE TABLE permguard_audit_checkpoints (
    class text NOT NULL,
    digest text NOT NULL,
    name text NOT NULL,
    envelope bytea NOT NULL,
    archived boolean NOT NULL DEFAULT false,
    plane_id bytea NOT NULL,
    PRIMARY KEY (plane_id, class, digest, name),
    FOREIGN KEY (plane_id, class, digest)
        REFERENCES permguard_audit_trails (plane_id, class, digest)
);
CREATE TABLE permguard_audit_doomed (
    key text PRIMARY KEY
);
CREATE TABLE permguard_key_slots (
    scope text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('key', 'reference')),
    slot text NOT NULL,
    bytes bytea NOT NULL,
    PRIMARY KEY (scope, kind, slot)
);
CREATE TABLE permguard_deployment (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    id bytea NOT NULL CHECK (octet_length(id) = 16),
    layout bigint NOT NULL CHECK (layout > 0),
    importing boolean NOT NULL DEFAULT false,
    claimed boolean NOT NULL DEFAULT false
);
CREATE TABLE permguard_spaces (
    plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
    kind text NOT NULL,
    identifier text NOT NULL UNIQUE
);
CREATE TABLE permguard_floors (
    name text PRIMARY KEY,
    highest bigint NOT NULL CHECK (highest > 0)
);
CREATE TABLE permguard_platform (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    document bytea NOT NULL
);
CREATE TABLE permguard_security_seq (
    plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
    epoch bigint NOT NULL CHECK (epoch >= 0),
    number bigint NOT NULL CHECK (number >= 1)
);
CREATE TABLE permguard_restore (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    marker bytea NOT NULL
);
CREATE TABLE permguard_registrations (
    plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
    revision bigint NOT NULL CHECK (revision >= 1),
    registry text NOT NULL
);
CREATE TABLE permguard_registered (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    registered text NOT NULL
);
CREATE TABLE permguard_backup_barrier (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    operation_id bytea CHECK (octet_length(operation_id) = 16),
    raised_at timestamptz,
    held_until timestamptz,
    spoiled_at timestamptz
);
INSERT INTO permguard_backup_barrier DEFAULT VALUES;
CREATE TABLE permguard_backups (
    operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
    state text NOT NULL CHECK (state IN ('prepared', 'finalized', 'aborted')),
    at bigint NOT NULL CHECK (at >= 0),
    ended_at bigint CHECK (ended_at >= 0),
    snapshot_id text,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    manifest bytea NOT NULL,
    inventory bytea NOT NULL,
    CHECK ((state = 'prepared') = (ended_at IS NULL)),
    CHECK (snapshot_id IS NULL OR state = 'finalized')
);
CREATE TABLE permguard_shipped (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    shipped bytea NOT NULL
);
CREATE TABLE permguard_restore_spent (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    spent bytea NOT NULL
);

-- The root the cursors of the Host's audit queries are issued under: the Host's own, one row for
-- the identity it is sealed for, wherever no Control Plane keeps any table.
CREATE TABLE permguard_audit_cursor_roots (
    host_id bytea PRIMARY KEY CHECK (octet_length(host_id) = 16),
    kek_ref text NOT NULL,
    kek_version bigint NOT NULL,
    wrap_algorithm text NOT NULL,
    wrapped bytea NOT NULL
);
