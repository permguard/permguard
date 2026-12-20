CREATE TABLE permguard_witnesses (
    name text PRIMARY KEY,
    witness bytea NOT NULL
);
CREATE TABLE permguard_version_witnesses (
    scope text NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    label text NOT NULL,
    witness text NOT NULL,
    PRIMARY KEY (scope, position)
);
CREATE TABLE permguard_held_keys (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    key_set text NOT NULL
);
CREATE TABLE permguard_held_lists (
    issuer text NOT NULL,
    uri text NOT NULL,
    iat bigint NOT NULL,
    token text NOT NULL,
    PRIMARY KEY (issuer, uri)
);
