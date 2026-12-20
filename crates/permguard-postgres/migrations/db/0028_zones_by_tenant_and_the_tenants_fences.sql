ALTER TABLE permguard_zones ADD COLUMN tenant text NOT NULL DEFAULT 'application';
ALTER TABLE permguard_zones ALTER COLUMN tenant DROP DEFAULT;
CREATE TABLE permguard_fences (
    tenant text PRIMARY KEY,
    generation bigint NOT NULL CHECK (generation >= 0),
    record text NOT NULL
);
CREATE TABLE permguard_fence_rounds (
    host_id text NOT NULL,
    plane_id text NOT NULL,
    record text NOT NULL,
    PRIMARY KEY (host_id, plane_id)
);
