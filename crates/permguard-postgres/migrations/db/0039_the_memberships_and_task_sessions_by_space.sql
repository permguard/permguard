DROP TABLE permguard_member_entries;
DROP TABLE permguard_member_views;
DROP TABLE permguard_member_documents;
DROP TABLE permguard_member_checkpoints;
DROP TABLE permguard_task_sessions;
CREATE TABLE permguard_member_entries (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    seq bigint NOT NULL CHECK (seq > 0),
    entry bytea NOT NULL,
    PRIMARY KEY (plane_id, seq)
);
CREATE TABLE permguard_member_views (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    kind text NOT NULL CHECK (kind IN ('summary', 'manifest', 'invitation')),
    name text NOT NULL,
    record bytea NOT NULL,
    PRIMARY KEY (plane_id, kind, name)
);
CREATE TABLE permguard_member_documents (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    kind text NOT NULL,
    owner bytea NOT NULL CHECK (octet_length(owner) = 16),
    scope text NOT NULL,
    name text NOT NULL,
    record bytea NOT NULL,
    PRIMARY KEY (plane_id, kind, owner, scope, name)
);
CREATE TABLE permguard_member_checkpoints (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    membership bytea NOT NULL CHECK (octet_length(membership) = 16),
    trail text NOT NULL,
    count bigint NOT NULL CHECK (count > 0),
    envelope bytea NOT NULL,
    PRIMARY KEY (plane_id, membership, trail, count)
);
CREATE TABLE permguard_task_sessions (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    membership bytea NOT NULL CHECK (octet_length(membership) = 16),
    session text NOT NULL,
    task_id text NOT NULL,
    epoch bigint NOT NULL,
    member_boot_id bytea NOT NULL CHECK (octet_length(member_boot_id) = 16),
    coordinator_boot_id bytea NOT NULL CHECK (octet_length(coordinator_boot_id) = 16),
    opened_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (plane_id, membership, session)
);
