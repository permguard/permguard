CREATE TABLE permguard_deployment (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    id bytea NOT NULL CHECK (octet_length(id) = 16)
);
