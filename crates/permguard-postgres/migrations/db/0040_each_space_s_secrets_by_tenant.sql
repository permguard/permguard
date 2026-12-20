DROP TABLE permguard_delivered_keys;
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
