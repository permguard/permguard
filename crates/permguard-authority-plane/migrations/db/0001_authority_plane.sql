CREATE TABLE permguard_authority_revisions (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 0),
    PRIMARY KEY (plane_id, store)
);
CREATE TABLE permguard_authority_owner_revisions (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    owner text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (plane_id, store, owner)
);
CREATE TABLE permguard_authority_tenant_revisions (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    tenant text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (plane_id, store, tenant)
);
CREATE TABLE permguard_authority_identity_sources (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    terms text[] NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (plane_id, tenant, key)
);
CREATE INDEX permguard_authority_identity_sources_terms
    ON permguard_authority_identity_sources USING gin (terms);
CREATE TABLE permguard_authority_identities (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    terms text[] NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (plane_id, tenant, key)
);
CREATE INDEX permguard_authority_identities_terms
    ON permguard_authority_identities USING gin (terms);
CREATE TABLE permguard_authority_credentials (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    terms text[] NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (plane_id, tenant, key)
);
CREATE INDEX permguard_authority_credentials_terms
    ON permguard_authority_credentials USING gin (terms);
CREATE TABLE permguard_authority_assignments (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    terms text[] NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (plane_id, tenant, key)
);
CREATE INDEX permguard_authority_assignments_terms
    ON permguard_authority_assignments USING gin (terms);
CREATE TABLE permguard_authority_accounts (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended')),
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by text NOT NULL,
    PRIMARY KEY (plane_id, tenant, name)
);
CREATE TABLE permguard_authority_access_keys (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    access_key text NOT NULL,
    account text NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    secret_hash text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint,
    PRIMARY KEY (plane_id, tenant, access_key),
    UNIQUE (plane_id, access_key),
    FOREIGN KEY (plane_id, tenant, account)
        REFERENCES permguard_authority_accounts (plane_id, tenant, name) ON DELETE CASCADE,
    UNIQUE (plane_id, tenant, account, position)
);
CREATE TABLE permguard_authority_lists (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    list_id bytea NOT NULL CHECK (octet_length(list_id) = 16),
    open boolean NOT NULL,
    drawn integer NOT NULL CHECK (drawn >= 0),
    latest_expiry bigint NOT NULL,
    changed_at bigint NOT NULL,
    PRIMARY KEY (plane_id, list_id)
);
CREATE TABLE permguard_authority_tokens (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    jti bytea NOT NULL CHECK (octet_length(jti) = 16),
    list_id bytea NOT NULL CHECK (octet_length(list_id) = 16),
    entry integer NOT NULL CHECK (entry >= 0),
    subject text NOT NULL,
    access_key text NOT NULL,
    audience text NOT NULL,
    authority text,
    anchor text,
    certificate text,
    key text,
    serial text,
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    status smallint NOT NULL CHECK (status IN (0, 1, 2)),
    spiffe_id text,
    PRIMARY KEY (plane_id, tenant, jti),
    UNIQUE (plane_id, jti),
    FOREIGN KEY (plane_id, list_id)
        REFERENCES permguard_authority_lists (plane_id, list_id) ON DELETE CASCADE,
    UNIQUE (plane_id, list_id, entry)
);
CREATE INDEX permguard_authority_tokens_access_key
    ON permguard_authority_tokens (plane_id, access_key);
CREATE INDEX permguard_authority_tokens_subject
    ON permguard_authority_tokens (plane_id, subject);
CREATE INDEX permguard_authority_tokens_key ON permguard_authority_tokens (plane_id, key);
CREATE TABLE permguard_authority_token_details (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    jti bytea NOT NULL CHECK (octet_length(jti) = 16),
    position integer NOT NULL CHECK (position >= 0),
    actions text[] NOT NULL,
    selector text NOT NULL,
    PRIMARY KEY (plane_id, tenant, jti, position),
    FOREIGN KEY (plane_id, tenant, jti)
        REFERENCES permguard_authority_tokens (plane_id, tenant, jti) ON DELETE CASCADE
);
CREATE TABLE permguard_authority_token_operations (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    named text NOT NULL,
    PRIMARY KEY (plane_id, operation_id)
);
CREATE TABLE permguard_authority_marks (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    list_id bytea NOT NULL CHECK (octet_length(list_id) = 16),
    mark bigint NOT NULL,
    PRIMARY KEY (plane_id, list_id)
);
CREATE TABLE permguard_authority_state (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    key text NOT NULL,
    owner text NOT NULL,
    value text NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (plane_id, store, key)
);
CREATE TABLE permguard_authority_state_terms (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    term text NOT NULL,
    key text NOT NULL,
    PRIMARY KEY (plane_id, store, term, key),
    FOREIGN KEY (plane_id, store, key)
        REFERENCES permguard_authority_state (plane_id, store, key) ON DELETE CASCADE
);
CREATE TABLE permguard_authority_state_operations (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    store text NOT NULL,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    named text NOT NULL,
    PRIMARY KEY (plane_id, store, operation_id)
);
CREATE TABLE permguard_authority_account_operations (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    tenant text NOT NULL,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    account text NOT NULL CHECK (starts_with(account, tenant || '/')),
    PRIMARY KEY (plane_id, tenant, operation_id),
    UNIQUE (plane_id, operation_id)
);
