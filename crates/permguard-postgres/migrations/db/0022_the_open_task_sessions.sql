CREATE TABLE permguard_task_sessions (
    membership bytea NOT NULL CHECK (octet_length(membership) = 16),
    session text NOT NULL,
    task_id text NOT NULL,
    epoch bigint NOT NULL,
    member_boot_id bytea NOT NULL CHECK (octet_length(member_boot_id) = 16),
    coordinator_boot_id bytea NOT NULL CHECK (octet_length(coordinator_boot_id) = 16),
    opened_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (membership, session)
);
