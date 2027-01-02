-- Copyright (c) 2022 Nitro Agility S.r.l.
-- SPDX-License-Identifier: Apache-2.0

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
