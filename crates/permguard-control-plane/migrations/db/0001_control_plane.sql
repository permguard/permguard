CREATE TABLE permguard_zones (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    id text NOT NULL,
    position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    name text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    operation text,
    PRIMARY KEY (plane_id, tenant, id),
    UNIQUE (plane_id, tenant, name)
);
CREATE TABLE permguard_ledgers (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    id text NOT NULL,
    position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    zone_id text NOT NULL,
    name text NOT NULL,
    default_ref text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    operation text,
    state text NOT NULL CHECK (state IN ('active', 'archived')),
    provenance text,
    PRIMARY KEY (plane_id, tenant, id),
    UNIQUE (plane_id, tenant, zone_id, name),
    FOREIGN KEY (plane_id, tenant, zone_id)
        REFERENCES permguard_zones (plane_id, tenant, id)
);
CREATE TABLE permguard_catalog_tombstones (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    id text NOT NULL,
    zone_id text,
    name text NOT NULL,
    deleted_at bigint NOT NULL,
    revision bigint NOT NULL,
    operation text,
    PRIMARY KEY (plane_id, tenant, id)
);
CREATE INDEX permguard_catalog_tombstones_id
    ON permguard_catalog_tombstones (plane_id, id);
CREATE TABLE permguard_catalog_marks (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    scope text NOT NULL,
    name text NOT NULL,
    reached bigint NOT NULL,
    PRIMARY KEY (plane_id, tenant, scope, name)
);
CREATE TABLE permguard_catalog_tenant_tombstones (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    deleted_at bigint NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 0),
    participants text NOT NULL,
    operation text,
    PRIMARY KEY (plane_id, tenant)
);
CREATE TABLE permguard_ledger_refs (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    zone text NOT NULL,
    ledger text NOT NULL,
    name text NOT NULL,
    head text NOT NULL,
    counter bigint NOT NULL CHECK (counter > 0),
    previous text,
    operation text,
    PRIMARY KEY (plane_id, tenant, zone, ledger, name)
);
CREATE TABLE permguard_ledger_statements (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    zone text NOT NULL,
    ledger text NOT NULL,
    name text NOT NULL,
    envelope bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, zone, ledger, name)
);
CREATE TABLE permguard_ledger_roots (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    zone text NOT NULL,
    ledger text NOT NULL,
    head text NOT NULL,
    PRIMARY KEY (plane_id, tenant, zone, ledger, head)
);
CREATE TABLE permguard_ledger_transfers (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    zone text NOT NULL,
    ledger text NOT NULL,
    transfer_id bytea NOT NULL CHECK (octet_length(transfer_id) = 16),
    record bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, zone, ledger, transfer_id)
);
CREATE TABLE permguard_archives (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    zone text NOT NULL,
    id text NOT NULL,
    name text NOT NULL,
    request_id text NOT NULL,
    record text NOT NULL,
    requested text NOT NULL,
    PRIMARY KEY (plane_id, tenant, zone, id),
    UNIQUE (plane_id, tenant, zone, name),
    UNIQUE (plane_id, tenant, zone, request_id)
);
CREATE TABLE permguard_fences (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 0),
    record text NOT NULL,
    PRIMARY KEY (plane_id, tenant)
);
CREATE TABLE permguard_fence_rounds (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    host_id text NOT NULL,
    replica text NOT NULL,
    record text NOT NULL,
    PRIMARY KEY (plane_id, host_id, replica)
);
CREATE TABLE permguard_cursor_roots (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    kek_ref text,
    kek_version bigint,
    wrap_algorithm text,
    wrapped bytea,
    previous_kek_ref text,
    previous_kek_version bigint,
    previous_wrap_algorithm text,
    previous_wrapped bytea,
    CHECK ((kek_ref IS NULL) = (wrapped IS NULL)),
    CHECK ((previous_kek_ref IS NULL) = (previous_wrapped IS NULL)),
    PRIMARY KEY (plane_id, store)
);
