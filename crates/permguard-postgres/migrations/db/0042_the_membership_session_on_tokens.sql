DROP TABLE permguard_seen_peers;
DELETE FROM permguard_task_sessions;
ALTER TABLE permguard_task_sessions
    ADD COLUMN member_plane_id bytea NOT NULL CHECK (octet_length(member_plane_id) = 16);
CREATE INDEX permguard_task_sessions_member
    ON permguard_task_sessions (plane_id, member_plane_id, member_boot_id);
