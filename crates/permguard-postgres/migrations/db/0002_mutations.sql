CREATE TABLE permguard_mutations (
    operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
    domain text NOT NULL,
    operation text NOT NULL,
    action text NOT NULL,
    initiator_kind text NOT NULL CHECK (initiator_kind IN ('principal', 'system')),
    initiator text NOT NULL,
    request_id text,
    request_digest text,
    target text,
    state text NOT NULL CHECK (state IN ('applied', 'failed')),
    revision bigint CHECK (revision >= 0),
    result bytea,
    at timestamptz NOT NULL DEFAULT now(),
    CHECK ((request_id IS NULL) = (request_digest IS NULL))
);
CREATE UNIQUE INDEX permguard_mutations_request
    ON permguard_mutations (initiator, request_id)
    WHERE request_id IS NOT NULL AND initiator_kind = 'principal' AND state = 'applied';
CREATE TABLE permguard_mutation_audit (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    operation_id bytea NOT NULL REFERENCES permguard_mutations (operation_id),
    phase text NOT NULL CHECK (phase IN ('intent', 'applied', 'failed')),
    action text NOT NULL,
    subject_kind text NOT NULL CHECK (subject_kind IN ('principal', 'system')),
    subject text NOT NULL,
    target text,
    at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (operation_id, phase)
);
