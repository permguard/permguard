CREATE TABLE IF NOT EXISTS schema_migrations (
    scope text NOT NULL CHECK (scope ~ '^[a-z][a-z0-9_]*$'),
    version integer NOT NULL CHECK (version >= 0),
    name text NOT NULL,
    checksum text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    applied_by text NOT NULL,
    note text,
    PRIMARY KEY (scope, version)
);
