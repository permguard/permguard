CREATE TABLE permguard_key_slots (
    scope text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('key', 'reference')),
    slot text NOT NULL,
    bytes bytea NOT NULL,
    PRIMARY KEY (scope, kind, slot)
);
