CREATE TABLE permguard_seen_peers (
    host_id bytea PRIMARY KEY CHECK (octet_length(host_id) = 16),
    epoch bigint NOT NULL CHECK (epoch > 0),
    fingerprint text NOT NULL,
    at bigint NOT NULL
);
CREATE TABLE permguard_bootstrap (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    principal text NOT NULL,
    fingerprint text NOT NULL,
    created_at bigint NOT NULL
);
