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
CREATE TABLE permguard_shipped (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    shipped bytea NOT NULL
);
DROP TABLE permguard_member_checkpoints;
DELETE FROM permguard_member_views WHERE kind = 'invitation';
ALTER TABLE permguard_member_views
    DROP CONSTRAINT permguard_member_views_kind_check,
    ADD CONSTRAINT permguard_member_views_kind_check
        CHECK (kind IN ('summary', 'manifest'));
