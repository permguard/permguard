-- Copyright (c) 2022 Nitro Agility S.r.l.
-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE permguard_member_entries (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    seq bigint NOT NULL CHECK (seq > 0),
    entry bytea NOT NULL,
    PRIMARY KEY (plane_id, seq)
);
CREATE TABLE permguard_member_views (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    kind text NOT NULL CHECK (kind IN ('summary', 'manifest')),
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
    member_plane_id bytea NOT NULL CHECK (octet_length(member_plane_id) = 16),
    PRIMARY KEY (plane_id, membership, session)
);
CREATE INDEX permguard_task_sessions_member
    ON permguard_task_sessions (plane_id, member_plane_id, member_boot_id);
CREATE TABLE permguard_zone_roots (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    version bigint NOT NULL CHECK (version >= 1),
    kek_ref text NOT NULL,
    kek_version bigint NOT NULL,
    wrap_algorithm text NOT NULL,
    wrapped bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, version)
);
CREATE TABLE permguard_delivered_keys (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    authority bytea NOT NULL CHECK (octet_length(authority) = 16),
    zone bytea NOT NULL CHECK (octet_length(zone) = 16),
    purpose text NOT NULL,
    scope bytea NOT NULL CHECK (octet_length(scope) = 16),
    version bigint NOT NULL CHECK (version >= 1),
    kek_ref text NOT NULL,
    kek_version bigint NOT NULL,
    wrap_algorithm text NOT NULL,
    wrapped bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, authority, zone, purpose, scope, version)
);
