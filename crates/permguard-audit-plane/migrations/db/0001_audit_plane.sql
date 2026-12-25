CREATE TABLE permguard_audit_plane_trails (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    digest text NOT NULL,
    host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
    space bytea CHECK (octet_length(space) = 16),
    class text NOT NULL,
    zone text,
    last_seq bigint NOT NULL CHECK (last_seq >= 0),
    seals bigint NOT NULL CHECK (seals >= 0),
    trail text NOT NULL,
    names_tenant boolean NOT NULL,
    PRIMARY KEY (plane_id, tenant, digest)
);
CREATE UNIQUE INDEX permguard_audit_plane_trails_digest
    ON permguard_audit_plane_trails (plane_id, digest);
CREATE INDEX permguard_audit_plane_trails_host
    ON permguard_audit_plane_trails (plane_id, host_id);
CREATE TABLE permguard_audit_plane_records (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    trail text NOT NULL,
    seq bigint NOT NULL CHECK (seq >= 0),
    at bigint NOT NULL CHECK (at >= 0),
    record bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, trail, seq)
);
CREATE INDEX permguard_audit_plane_records_time
    ON permguard_audit_plane_records (plane_id, tenant, at, trail, seq);
CREATE TABLE permguard_audit_plane_seals (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    trail text NOT NULL,
    ordinal bigint NOT NULL CHECK (ordinal >= 0),
    envelope bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, trail, ordinal)
);
CREATE TABLE permguard_audit_plane_quarantine (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
    arrived_at bigint NOT NULL CHECK (arrived_at >= 0),
    digest text NOT NULL,
    size bigint NOT NULL CHECK (size >= 0),
    reason text NOT NULL,
    bytes bytea,
    PRIMARY KEY (plane_id, host_id, arrived_at, digest)
);
CREATE TABLE permguard_audit_plane_contacts (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
    last_contact bigint NOT NULL CHECK (last_contact >= 0),
    PRIMARY KEY (plane_id, host_id)
);
CREATE TABLE permguard_audit_plane_registrations (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
    space bytea NOT NULL CHECK (octet_length(space) = 16),
    registered text NOT NULL,
    PRIMARY KEY (plane_id, host_id, space)
);
CREATE TABLE permguard_audit_plane_sessions (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
    space bytea NOT NULL CHECK (octet_length(space) = 16),
    boot_id bytea NOT NULL CHECK (octet_length(boot_id) = 16),
    expires_at bigint NOT NULL CHECK (expires_at >= 0),
    PRIMARY KEY (plane_id, host_id, space, boot_id)
);
CREATE INDEX permguard_audit_plane_sessions_boot
    ON permguard_audit_plane_sessions (plane_id, space, boot_id);
CREATE TABLE permguard_audit_plane_stated (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
    stated text NOT NULL,
    PRIMARY KEY (plane_id, host_id)
);
