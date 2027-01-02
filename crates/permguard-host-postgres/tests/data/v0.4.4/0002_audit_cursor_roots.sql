-- Copyright (c) 2022 Nitro Agility S.r.l.
-- SPDX-License-Identifier: Apache-2.0

-- The root the cursors of the Host's audit queries are issued under: the Host's own, one row for
-- the identity it is sealed for, wherever no Control Plane keeps any table.
CREATE TABLE permguard_audit_cursor_roots (
    host_id bytea PRIMARY KEY CHECK (octet_length(host_id) = 16),
    kek_ref text NOT NULL,
    kek_version bigint NOT NULL,
    wrap_algorithm text NOT NULL,
    wrapped bytea NOT NULL
);
