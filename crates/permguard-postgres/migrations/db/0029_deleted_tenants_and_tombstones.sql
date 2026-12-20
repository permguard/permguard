ALTER TABLE permguard_catalog_tombstones
    ADD COLUMN tenant text NOT NULL DEFAULT 'application';
ALTER TABLE permguard_catalog_tombstones ALTER COLUMN tenant DROP DEFAULT;
CREATE TABLE permguard_catalog_tenant_tombstones (
    tenant text PRIMARY KEY,
    deleted_at bigint NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 0),
    participants text NOT NULL,
    operation text
);
