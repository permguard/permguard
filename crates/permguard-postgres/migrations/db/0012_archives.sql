CREATE TABLE permguard_archives (
    zone text NOT NULL,
    id text NOT NULL,
    name text NOT NULL,
    request_id text NOT NULL,
    record text NOT NULL,
    requested text NOT NULL,
    PRIMARY KEY (zone, id),
    UNIQUE (zone, name),
    UNIQUE (zone, request_id)
);
