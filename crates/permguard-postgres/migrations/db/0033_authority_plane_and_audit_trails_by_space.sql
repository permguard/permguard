DROP TABLE permguard_authority_token_details;
DROP TABLE permguard_authority_tokens;
DROP TABLE permguard_authority_lists;
DROP TABLE permguard_authority_token_operations;
DROP TABLE permguard_authority_marks;
DROP TABLE permguard_authority_access_keys;
DROP TABLE permguard_authority_account_operations;
DROP TABLE permguard_authority_accounts;
DROP TABLE permguard_authority_state_terms;
DROP TABLE permguard_authority_state_operations;
DROP TABLE permguard_authority_state;
DROP TABLE permguard_authority_owner_revisions;
DROP TABLE permguard_authority_revisions;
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
CREATE TABLE permguard_authority_account_operations (
    plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
    operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
    revision bigint NOT NULL,
    account text NOT NULL,
    PRIMARY KEY (plane_id, operation_id)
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

ALTER TABLE permguard_audit_checkpoints DROP CONSTRAINT permguard_audit_checkpoints_class_digest_fkey;
ALTER TABLE permguard_audit_records DROP CONSTRAINT permguard_audit_records_class_digest_day_fkey;
ALTER TABLE permguard_audit_days DROP CONSTRAINT permguard_audit_days_class_digest_fkey;
ALTER TABLE permguard_audit_trails ADD COLUMN plane_id bytea;
UPDATE permguard_audit_trails AS trail SET plane_id = COALESCE(
    (SELECT space.plane_id FROM permguard_spaces AS space
     WHERE split_part(trail.resource, '/', 1) = 'plane'
       AND space.kind = split_part(trail.resource, '/', 2) || '-plane'),
    '\x00000000000000000000000000000000'::bytea);
ALTER TABLE permguard_audit_days ADD COLUMN plane_id bytea;
UPDATE permguard_audit_days AS day SET plane_id = trail.plane_id
    FROM permguard_audit_trails AS trail
    WHERE trail.class = day.class AND trail.digest = day.digest;
ALTER TABLE permguard_audit_records ADD COLUMN plane_id bytea;
UPDATE permguard_audit_records AS record SET plane_id = trail.plane_id
    FROM permguard_audit_trails AS trail
    WHERE trail.class = record.class AND trail.digest = record.digest;
ALTER TABLE permguard_audit_checkpoints ADD COLUMN plane_id bytea;
UPDATE permguard_audit_checkpoints AS checkpoint SET plane_id = trail.plane_id
    FROM permguard_audit_trails AS trail
    WHERE trail.class = checkpoint.class AND trail.digest = checkpoint.digest;
ALTER TABLE permguard_audit_trails ALTER COLUMN plane_id SET NOT NULL,
    ADD CHECK (octet_length(plane_id) = 16),
    DROP CONSTRAINT permguard_audit_trails_pkey,
    ADD PRIMARY KEY (plane_id, class, digest);
ALTER TABLE permguard_audit_days ALTER COLUMN plane_id SET NOT NULL,
    DROP CONSTRAINT permguard_audit_days_pkey,
    ADD PRIMARY KEY (plane_id, class, digest, day),
    ADD FOREIGN KEY (plane_id, class, digest)
        REFERENCES permguard_audit_trails (plane_id, class, digest);
DROP INDEX permguard_audit_records_day;
ALTER TABLE permguard_audit_records ALTER COLUMN plane_id SET NOT NULL,
    DROP CONSTRAINT permguard_audit_records_pkey,
    ADD PRIMARY KEY (plane_id, class, digest, seq),
    ADD FOREIGN KEY (plane_id, class, digest, day)
        REFERENCES permguard_audit_days (plane_id, class, digest, day);
CREATE INDEX permguard_audit_records_day
    ON permguard_audit_records (plane_id, class, digest, day, seq);
ALTER TABLE permguard_audit_checkpoints ALTER COLUMN plane_id SET NOT NULL,
    DROP CONSTRAINT permguard_audit_checkpoints_pkey,
    ADD PRIMARY KEY (plane_id, class, digest, name),
    ADD FOREIGN KEY (plane_id, class, digest)
        REFERENCES permguard_audit_trails (plane_id, class, digest);

ALTER TABLE permguard_mutations ADD COLUMN initiator_issuer text;
