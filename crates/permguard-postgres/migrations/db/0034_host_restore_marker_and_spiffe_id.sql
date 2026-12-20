CREATE TABLE permguard_restore (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    marker bytea NOT NULL
);
ALTER TABLE permguard_authority_tokens ADD COLUMN spiffe_id text;
