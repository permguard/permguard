CREATE TABLE permguard_ledger_refs (
    zone text NOT NULL,
    ledger text NOT NULL,
    name text NOT NULL,
    head text NOT NULL,
    counter bigint NOT NULL CHECK (counter > 0),
    previous text,
    operation text NOT NULL,
    PRIMARY KEY (zone, ledger, name)
);
CREATE TABLE permguard_ledger_statements (
    zone text NOT NULL,
    ledger text NOT NULL,
    name text NOT NULL,
    envelope bytea NOT NULL,
    PRIMARY KEY (zone, ledger, name)
);
CREATE TABLE permguard_ledger_roots (
    zone text NOT NULL,
    ledger text NOT NULL,
    head text NOT NULL,
    PRIMARY KEY (zone, ledger, head)
);
CREATE TABLE permguard_ledger_transfers (
    zone text NOT NULL,
    ledger text NOT NULL,
    transfer_id bytea NOT NULL CHECK (octet_length(transfer_id) = 16),
    record bytea NOT NULL,
    PRIMARY KEY (zone, ledger, transfer_id)
);
