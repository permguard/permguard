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
