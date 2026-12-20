DROP TABLE permguard_authority_token_scopes;
DROP TABLE permguard_authority_tokens;
DROP TABLE permguard_authority_lists;
DROP TABLE permguard_authority_token_operations;
DROP TABLE permguard_authority_scopes;
DROP TABLE permguard_authority_access_keys;
DROP TABLE permguard_authority_account_operations;
DROP TABLE permguard_authority_accounts;
UPDATE permguard_authority_revisions SET revision = 0;
CREATE TABLE permguard_authority_accounts (
    tenant text NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended')),
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by text NOT NULL,
    PRIMARY KEY (tenant, name)
);
CREATE TABLE permguard_authority_access_keys (
    access_key text PRIMARY KEY,
    tenant text NOT NULL,
    account text NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    secret_hash text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint,
    FOREIGN KEY (tenant, account)
        REFERENCES permguard_authority_accounts (tenant, name) ON DELETE CASCADE,
    UNIQUE (tenant, account, position)
);
CREATE TABLE permguard_authority_account_operations (
    operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    account text NOT NULL
);
CREATE TABLE permguard_authority_lists (
    list_id bytea PRIMARY KEY CHECK (octet_length(list_id) = 16),
    open boolean NOT NULL,
    drawn integer NOT NULL CHECK (drawn >= 0),
    latest_expiry bigint NOT NULL,
    changed_at bigint NOT NULL
);
CREATE TABLE permguard_authority_tokens (
    jti bytea PRIMARY KEY CHECK (octet_length(jti) = 16),
    list_id bytea NOT NULL REFERENCES permguard_authority_lists (list_id) ON DELETE CASCADE,
    entry integer NOT NULL CHECK (entry >= 0),
    subject text NOT NULL,
    access_key text NOT NULL,
    audience text NOT NULL,
    authority text,
    anchor text,
    certificate text,
    key text,
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    status smallint NOT NULL CHECK (status IN (0, 1, 2)),
    UNIQUE (list_id, entry)
);
CREATE INDEX permguard_authority_tokens_access_key
    ON permguard_authority_tokens (access_key);
CREATE INDEX permguard_authority_tokens_subject
    ON permguard_authority_tokens (subject);
CREATE TABLE permguard_authority_token_details (
    jti bytea NOT NULL REFERENCES permguard_authority_tokens (jti) ON DELETE CASCADE,
    position integer NOT NULL CHECK (position >= 0),
    actions text[] NOT NULL,
    selector text NOT NULL,
    PRIMARY KEY (jti, position)
);
CREATE TABLE permguard_authority_token_operations (
    operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    named text NOT NULL
);
INSERT INTO permguard_authority_revisions (store, revision)
    VALUES ('rights', 0), ('authorities', 0), ('issuing', 0);
CREATE TABLE permguard_authority_owner_revisions (
    store text NOT NULL,
    owner text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (store, owner)
);
CREATE TABLE permguard_authority_state (
    store text NOT NULL,
    key text NOT NULL,
    owner text NOT NULL,
    value text NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (store, key)
);
CREATE TABLE permguard_authority_state_terms (
    store text NOT NULL,
    term text NOT NULL,
    key text NOT NULL,
    PRIMARY KEY (store, term, key),
    FOREIGN KEY (store, key)
        REFERENCES permguard_authority_state (store, key) ON DELETE CASCADE
);
CREATE TABLE permguard_authority_state_operations (
    store text NOT NULL,
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    named text NOT NULL,
    PRIMARY KEY (store, operation_id)
);
