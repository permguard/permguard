CREATE TABLE permguard_authority_revisions (
    store text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision >= 0)
);
INSERT INTO permguard_authority_revisions (store, revision) VALUES ('accounts', 0);
CREATE TABLE permguard_authority_accounts (
    name text PRIMARY KEY,
    description text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended')),
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by text NOT NULL
);
CREATE TABLE permguard_authority_scopes (
    account text NOT NULL REFERENCES permguard_authority_accounts (name) ON DELETE CASCADE,
    position integer NOT NULL CHECK (position >= 0),
    operations text[] NOT NULL,
    selector text NOT NULL,
    PRIMARY KEY (account, position)
);
CREATE TABLE permguard_authority_access_keys (
    access_key text PRIMARY KEY,
    account text NOT NULL REFERENCES permguard_authority_accounts (name) ON DELETE CASCADE,
    position integer NOT NULL CHECK (position >= 0),
    secret_hash text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint,
    UNIQUE (account, position)
);
CREATE TABLE permguard_authority_account_operations (
    operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    account text NOT NULL
);
