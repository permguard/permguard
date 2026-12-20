CREATE TABLE permguard_inventory_hosts (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id text NOT NULL CHECK (char_length(host_id) = 36),
    kept bytea NOT NULL,
    PRIMARY KEY (plane_id, host_id)
);
