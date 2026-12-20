CREATE TABLE permguard_spaces (
    plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
    kind text NOT NULL,
    identifier text NOT NULL UNIQUE
);
CREATE TABLE permguard_platform (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    document bytea NOT NULL
);
CREATE TABLE permguard_security_seq (
    plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
    epoch bigint NOT NULL CHECK (epoch >= 0),
    number bigint NOT NULL CHECK (number >= 1)
);
DELETE FROM permguard_authority_state WHERE store = 'security';
DELETE FROM permguard_authority_state_operations WHERE store = 'security';
DELETE FROM permguard_authority_owner_revisions WHERE store = 'security';
DELETE FROM permguard_authority_revisions WHERE store = 'security';
