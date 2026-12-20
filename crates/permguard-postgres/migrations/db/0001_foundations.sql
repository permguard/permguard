CREATE TABLE permguard_leases (
    name text PRIMARY KEY,
    holder text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    expires_at timestamptz NOT NULL
);
CREATE TABLE permguard_clock_marks (
    scope text PRIMARY KEY,
    mark bigint NOT NULL
);
