CREATE TABLE permguard_zones (
    id text PRIMARY KEY,
    position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    name text NOT NULL UNIQUE,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    operation text
);
CREATE TABLE permguard_ledgers (
    id text PRIMARY KEY,
    position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    zone_id text NOT NULL REFERENCES permguard_zones (id),
    name text NOT NULL,
    default_ref text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    operation text,
    state text NOT NULL CHECK (state IN ('active', 'archived')),
    provenance text,
    UNIQUE (zone_id, name)
);
CREATE TABLE permguard_catalog_tombstones (
    id text PRIMARY KEY,
    zone_id text,
    name text NOT NULL,
    deleted_at bigint NOT NULL,
    revision bigint NOT NULL,
    operation text
);
CREATE TABLE permguard_catalog_marks (
    scope text NOT NULL,
    name text NOT NULL,
    reached bigint NOT NULL,
    PRIMARY KEY (scope, name)
);
