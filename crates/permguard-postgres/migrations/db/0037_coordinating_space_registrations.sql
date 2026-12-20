CREATE TABLE permguard_registrations (
    plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
    revision bigint NOT NULL CHECK (revision >= 1),
    registry text NOT NULL
);
CREATE TABLE permguard_registered (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    registered text NOT NULL
);
