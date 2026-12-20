DROP TABLE permguard_authority_account_operations;
CREATE TABLE permguard_authority_account_operations (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    account text NOT NULL CHECK (starts_with(account, tenant || '/')),
    PRIMARY KEY (plane_id, tenant, operation_id),
    UNIQUE (plane_id, operation_id)
);
