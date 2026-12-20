DROP TABLE permguard_ledgers;
DROP TABLE permguard_zones;
DROP TABLE permguard_catalog_tombstones;
DROP TABLE permguard_catalog_marks;
DROP TABLE permguard_catalog_tenant_tombstones;
DROP TABLE permguard_ledger_refs;
DROP TABLE permguard_ledger_statements;
DROP TABLE permguard_ledger_roots;
DROP TABLE permguard_ledger_transfers;
DROP TABLE permguard_archives;
DROP TABLE permguard_fences;
DROP TABLE permguard_fence_rounds;
DROP TABLE permguard_stream_shelves;
DROP TABLE permguard_stream_views;
DROP TABLE permguard_stream_frames;
DROP TABLE permguard_stream_runs;
DROP TABLE permguard_cursor_roots;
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
CREATE TABLE permguard_stream_runs (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    consumer text NOT NULL,
    component text NOT NULL,
    producer text NOT NULL,
    run text NOT NULL,
    first_index bigint NOT NULL CHECK (first_index >= 0),
    next_index bigint NOT NULL CHECK (next_index >= first_index),
    PRIMARY KEY (plane_id, tenant, consumer, component, producer, run)
);
CREATE TABLE permguard_stream_frames (
    plane_id bytea NOT NULL,
    tenant text NOT NULL,
    consumer text NOT NULL,
    component text NOT NULL,
    producer text NOT NULL,
    run text NOT NULL,
    idx bigint NOT NULL CHECK (idx >= 0),
    kind integer NOT NULL CHECK (kind BETWEEN 0 AND 65535),
    payload bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, consumer, component, producer, run, idx),
    FOREIGN KEY (plane_id, tenant, consumer, component, producer, run)
        REFERENCES permguard_stream_runs (plane_id, tenant, consumer, component, producer, run)
);
CREATE TABLE permguard_stream_views (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    consumer text NOT NULL,
    component text NOT NULL,
    producer text NOT NULL,
    run text NOT NULL,
    name text NOT NULL,
    bytes bytea NOT NULL,
    PRIMARY KEY (plane_id, tenant, consumer, component, producer, run, name)
);
CREATE TABLE permguard_stream_shelves (
    plane_id bytea NOT NULL,
    tenant text NOT NULL,
    consumer text NOT NULL,
    component text NOT NULL,
    producer text NOT NULL,
    run text NOT NULL,
    shelf text NOT NULL,
    name text NOT NULL,
    PRIMARY KEY (plane_id, tenant, consumer, component, producer, run, shelf, name),
    FOREIGN KEY (plane_id, tenant, consumer, component, producer, run)
        REFERENCES permguard_stream_runs (plane_id, tenant, consumer, component, producer, run)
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
