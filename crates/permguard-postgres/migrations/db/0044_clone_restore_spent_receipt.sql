CREATE TABLE permguard_restore_spent (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    spent bytea NOT NULL
);
