// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The schema: versioned, forward only, checked at start (iteration 03, decision E29).
//!
//! A migration is a number, a name and the statements that take the schema from the version
//! before it. Migrations are applied in order, each recorded in `permguard_schema` in the
//! transaction that applies it, by whichever instance starts first: the others wait for it and
//! find nothing left to apply. A migration is never edited once released and none goes back.
//! A database whose schema is newer than this build knows is not served by it.

use crate::database::{Database, DbError, Failure, Unit};

/// One step of the schema.
pub struct Migration {
    pub version: i32,
    pub name: &'static str,
    pub statements: &'static str,
}

/// Every migration, oldest first, their versions counting from 1 with no gap.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "foundations",
        statements: "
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
    ",
    },
    Migration {
        version: 2,
        name: "mutations",
        statements: "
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
    ",
    },
    Migration {
        version: 3,
        name: "authority accounts",
        statements: "
        CREATE TABLE permguard_authority_revisions (
            store text PRIMARY KEY,
            revision bigint NOT NULL CHECK (revision >= 0)
        );
        INSERT INTO permguard_authority_revisions (store, revision) VALUES ('accounts', 0);
        CREATE TABLE permguard_authority_accounts (
            name text PRIMARY KEY,
            description text NOT NULL,
            status text NOT NULL CHECK (status IN ('active', 'suspended')),
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            updated_by text NOT NULL
        );
        CREATE TABLE permguard_authority_scopes (
            account text NOT NULL REFERENCES permguard_authority_accounts (name) ON DELETE CASCADE,
            position integer NOT NULL CHECK (position >= 0),
            operations text[] NOT NULL,
            selector text NOT NULL,
            PRIMARY KEY (account, position)
        );
        CREATE TABLE permguard_authority_access_keys (
            access_key text PRIMARY KEY,
            account text NOT NULL REFERENCES permguard_authority_accounts (name) ON DELETE CASCADE,
            position integer NOT NULL CHECK (position >= 0),
            secret_hash text NOT NULL,
            created_at bigint NOT NULL,
            expires_at bigint,
            UNIQUE (account, position)
        );
        CREATE TABLE permguard_authority_account_operations (
            operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            account text NOT NULL
        );
    ",
    },
    Migration {
        version: 4,
        name: "subsystems and authority tokens",
        statements: "
        CREATE TABLE permguard_subsystems (
            name text PRIMARY KEY,
            turns bigint NOT NULL CHECK (turns > 0)
        );
        INSERT INTO permguard_authority_revisions (store, revision) VALUES ('tokens', 0);
        CREATE TABLE permguard_authority_lists (
            list_id bytea PRIMARY KEY CHECK (octet_length(list_id) = 16),
            open boolean NOT NULL,
            drawn integer NOT NULL CHECK (drawn >= 0),
            latest_expiry bigint NOT NULL,
            changed_at bigint NOT NULL
        );
        CREATE UNIQUE INDEX permguard_authority_lists_open
            ON permguard_authority_lists (open) WHERE open;
        CREATE TABLE permguard_authority_tokens (
            jti bytea PRIMARY KEY CHECK (octet_length(jti) = 16),
            list_id bytea NOT NULL REFERENCES permguard_authority_lists (list_id) ON DELETE CASCADE,
            entry integer NOT NULL CHECK (entry >= 0),
            account text NOT NULL,
            access_key text NOT NULL,
            issued_at bigint NOT NULL,
            expires_at bigint NOT NULL,
            status smallint NOT NULL CHECK (status IN (0, 1, 2)),
            UNIQUE (list_id, entry)
        );
        CREATE INDEX permguard_authority_tokens_access_key
            ON permguard_authority_tokens (access_key);
        CREATE TABLE permguard_authority_token_scopes (
            jti bytea NOT NULL REFERENCES permguard_authority_tokens (jti) ON DELETE CASCADE,
            position integer NOT NULL CHECK (position >= 0),
            operations text[] NOT NULL,
            selector text NOT NULL,
            PRIMARY KEY (jti, position)
        );
        CREATE TABLE permguard_authority_token_operations (
            operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            named text NOT NULL
        );
        CREATE TABLE permguard_authority_marks (
            list_id bytea PRIMARY KEY CHECK (octet_length(list_id) = 16),
            mark bigint NOT NULL
        );
    ",
    },
    Migration {
        version: 5,
        name: "holds",
        statements: "
        CREATE TABLE permguard_holds (
            id text PRIMARY KEY,
            resource text NOT NULL,
            owner text NOT NULL,
            reason text NOT NULL,
            created_at bigint NOT NULL,
            expires_at bigint,
            review_at bigint,
            operation text
        );
    ",
    },
    Migration {
        version: 6,
        name: "seen peers and the bootstrap commitment",
        statements: "
        CREATE TABLE permguard_seen_peers (
            host_id bytea PRIMARY KEY CHECK (octet_length(host_id) = 16),
            epoch bigint NOT NULL CHECK (epoch > 0),
            fingerprint text NOT NULL,
            at bigint NOT NULL
        );
        CREATE TABLE permguard_bootstrap (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            principal text NOT NULL,
            fingerprint text NOT NULL,
            created_at bigint NOT NULL
        );
    ",
    },
    Migration {
        version: 7,
        name: "witnesses and what a Host holds of the Authority Plane",
        statements: "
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
    ",
    },
    Migration {
        version: 8,
        name: "plans",
        statements: "
        CREATE TABLE permguard_plans (
            principal text NOT NULL,
            plan_id text NOT NULL,
            record text NOT NULL,
            expires bigint NOT NULL,
            consumed boolean NOT NULL,
            PRIMARY KEY (principal, plan_id)
        );
        CREATE INDEX permguard_plans_id ON permguard_plans (plan_id);
    ",
    },
    Migration {
        version: 9,
        name: "identity, rings and memberships",
        statements: "
        CREATE TABLE permguard_identity_records (
            name text PRIMARY KEY CHECK (name IN ('init', 'document', 'start', 'resetting')),
            record bytea NOT NULL
        );
        CREATE TABLE permguard_identity_successions (
            position bigint PRIMARY KEY CHECK (position > 0),
            envelope bytea NOT NULL
        );
        CREATE TABLE permguard_identity_public_keys (
            epoch bigint PRIMARY KEY CHECK (epoch > 0),
            key bytea NOT NULL
        );
        CREATE TABLE permguard_identity_retired (
            host_id text PRIMARY KEY,
            reset bytea NOT NULL
        );
        CREATE TABLE permguard_identity_evidence (
            host_id text NOT NULL REFERENCES permguard_identity_retired (host_id) ON DELETE CASCADE,
            kind text NOT NULL CHECK (kind IN ('init', 'document', 'succession', 'public')),
            position bigint NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (host_id, kind, position)
        );
        CREATE TABLE permguard_ring_entries (
            ring text NOT NULL,
            seq bigint NOT NULL CHECK (seq > 0),
            entry bytea NOT NULL,
            PRIMARY KEY (ring, seq)
        );
        CREATE TABLE permguard_ring_records (
            ring text NOT NULL,
            name text NOT NULL CHECK (name IN ('view', 'binding')),
            record bytea NOT NULL,
            PRIMARY KEY (ring, name)
        );
        CREATE TABLE permguard_ring_kept_bindings (
            ring text NOT NULL,
            seq bigint NOT NULL,
            envelope bytea NOT NULL,
            PRIMARY KEY (ring, seq)
        );
        CREATE TABLE permguard_ring_public_keys (
            ring text NOT NULL,
            thumbprint text NOT NULL,
            jwk bytea NOT NULL,
            PRIMARY KEY (ring, thumbprint)
        );
        CREATE TABLE permguard_ring_evidence (
            ring text NOT NULL,
            host_id text NOT NULL,
            kind text NOT NULL CHECK (kind IN ('entry', 'record', 'kept binding', 'public key')),
            name text NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (ring, host_id, kind, name)
        );
        CREATE TABLE permguard_member_entries (
            seq bigint PRIMARY KEY CHECK (seq > 0),
            entry bytea NOT NULL
        );
        CREATE TABLE permguard_member_views (
            kind text NOT NULL CHECK (kind IN ('summary', 'manifest', 'invitation')),
            name text NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (kind, name)
        );
        CREATE TABLE permguard_member_documents (
            kind text NOT NULL,
            owner bytea NOT NULL CHECK (octet_length(owner) = 16),
            scope text NOT NULL,
            name text NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (kind, owner, scope, name)
        );
        CREATE TABLE permguard_member_checkpoints (
            membership bytea NOT NULL CHECK (octet_length(membership) = 16),
            trail text NOT NULL,
            count bigint NOT NULL CHECK (count > 0),
            envelope bytea NOT NULL,
            PRIMARY KEY (membership, trail, count)
        );
    ",
    },
    Migration {
        version: 10,
        name: "catalog",
        statements: "
        CREATE TABLE permguard_zones (
            id text PRIMARY KEY,
            position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
            name text NOT NULL UNIQUE,
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            operation text
        );
        CREATE TABLE permguard_ledgers (
            id text PRIMARY KEY,
            position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
            zone_id text NOT NULL REFERENCES permguard_zones (id),
            name text NOT NULL,
            default_ref text NOT NULL,
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            operation text,
            state text NOT NULL CHECK (state IN ('active', 'archived')),
            provenance text,
            UNIQUE (zone_id, name)
        );
        CREATE TABLE permguard_catalog_tombstones (
            id text PRIMARY KEY,
            zone_id text,
            name text NOT NULL,
            deleted_at bigint NOT NULL,
            revision bigint NOT NULL,
            operation text
        );
        CREATE TABLE permguard_catalog_marks (
            scope text NOT NULL,
            name text NOT NULL,
            reached bigint NOT NULL,
            PRIMARY KEY (scope, name)
        );
    ",
    },
    Migration {
        version: 11,
        name: "ledgers",
        statements: "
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
    ",
    },
    Migration {
        version: 12,
        name: "archives",
        statements: "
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
    ",
    },
    Migration {
        version: 13,
        name: "audit trails",
        statements: "
        CREATE TABLE permguard_audit_trails (
            class text NOT NULL CHECK (class IN ('security', 'operations', 'access')),
            digest text NOT NULL,
            resource text NOT NULL,
            meta bytea NOT NULL,
            next_seq bigint NOT NULL CHECK (next_seq >= 0),
            previous bytea NOT NULL CHECK (octet_length(previous) = 32),
            last_day text,
            sealed text,
            checkpoint_name text,
            checkpoint_digest bytea CHECK (octet_length(checkpoint_digest) = 32),
            checkpoint_last_seq bigint,
            checkpoint_head bytea CHECK (octet_length(checkpoint_head) = 32),
            anchor bytea,
            PRIMARY KEY (class, digest),
            CHECK ((checkpoint_name IS NULL) = (checkpoint_digest IS NULL)),
            CHECK ((checkpoint_name IS NULL) = (checkpoint_last_seq IS NULL)),
            CHECK ((checkpoint_name IS NULL) = (checkpoint_head IS NULL))
        );
        CREATE TABLE permguard_audit_days (
            class text NOT NULL,
            digest text NOT NULL,
            day text NOT NULL,
            archived boolean NOT NULL DEFAULT false,
            PRIMARY KEY (class, digest, day),
            FOREIGN KEY (class, digest) REFERENCES permguard_audit_trails (class, digest)
        );
        CREATE TABLE permguard_audit_records (
            class text NOT NULL,
            digest text NOT NULL,
            seq bigint NOT NULL CHECK (seq >= 0),
            day text NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (class, digest, seq),
            FOREIGN KEY (class, digest, day)
                REFERENCES permguard_audit_days (class, digest, day)
        );
        CREATE INDEX permguard_audit_records_day
            ON permguard_audit_records (class, digest, day, seq);
        CREATE TABLE permguard_audit_checkpoints (
            class text NOT NULL,
            digest text NOT NULL,
            name text NOT NULL,
            envelope bytea NOT NULL,
            archived boolean NOT NULL DEFAULT false,
            PRIMARY KEY (class, digest, name),
            FOREIGN KEY (class, digest) REFERENCES permguard_audit_trails (class, digest)
        );
    ",
    },
    Migration {
        version: 14,
        name: "the audit record of a mutation is in the trail",
        statements: "
        DROP TABLE permguard_mutation_audit;
    ",
    },
    Migration {
        version: 15,
        name: "settled audit days",
        statements: "
        CREATE TABLE permguard_audit_doomed (
            key text PRIMARY KEY
        );
    ",
    },
    Migration {
        version: 16,
        name: "stream consumers",
        statements: "
        CREATE TABLE permguard_stream_runs (
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            first_index bigint NOT NULL CHECK (first_index >= 0),
            next_index bigint NOT NULL CHECK (next_index >= first_index),
            PRIMARY KEY (consumer, component, producer, run)
        );
        CREATE TABLE permguard_stream_frames (
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            idx bigint NOT NULL CHECK (idx >= 0),
            kind integer NOT NULL CHECK (kind BETWEEN 0 AND 65535),
            payload bytea NOT NULL,
            PRIMARY KEY (consumer, component, producer, run, idx),
            FOREIGN KEY (consumer, component, producer, run)
                REFERENCES permguard_stream_runs (consumer, component, producer, run)
        );
        CREATE TABLE permguard_stream_views (
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            name text NOT NULL,
            bytes bytea NOT NULL,
            PRIMARY KEY (consumer, component, producer, run, name)
        );
        CREATE TABLE permguard_stream_shelves (
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            shelf text NOT NULL,
            name text NOT NULL,
            PRIMARY KEY (consumer, component, producer, run, shelf, name),
            FOREIGN KEY (consumer, component, producer, run)
                REFERENCES permguard_stream_runs (consumer, component, producer, run)
        );
    ",
    },
    Migration {
        version: 17,
        name: "key slots",
        statements: "
        CREATE TABLE permguard_key_slots (
            scope text NOT NULL,
            kind text NOT NULL CHECK (kind IN ('key', 'reference')),
            slot text NOT NULL,
            bytes bytea NOT NULL,
            PRIMARY KEY (scope, kind, slot)
        );
    ",
    },
    Migration {
        version: 18,
        name: "sealed secrets",
        statements: "
        CREATE TABLE permguard_delivered_keys (
            authority bytea NOT NULL CHECK (octet_length(authority) = 16),
            zone bytea NOT NULL CHECK (octet_length(zone) = 16),
            purpose text NOT NULL,
            scope bytea NOT NULL CHECK (octet_length(scope) = 16),
            version bigint NOT NULL CHECK (version >= 1),
            kek_ref text NOT NULL,
            kek_version bigint NOT NULL,
            wrap_algorithm text NOT NULL,
            wrapped bytea NOT NULL,
            PRIMARY KEY (authority, zone, purpose, scope, version)
        );
        CREATE TABLE permguard_cursor_roots (
            store text PRIMARY KEY,
            kek_ref text,
            kek_version bigint,
            wrap_algorithm text,
            wrapped bytea,
            previous_kek_ref text,
            previous_kek_version bigint,
            previous_wrap_algorithm text,
            previous_wrapped bytea,
            CHECK ((kek_ref IS NULL) = (wrapped IS NULL)),
            CHECK ((previous_kek_ref IS NULL) = (previous_wrapped IS NULL))
        );
    ",
    },
    Migration {
        version: 19,
        name: "refs written before the transaction",
        // A ref a build before WP-3.6 wrote names no operation, on files as here: an import
        // keeps it so (iteration 03, WP-27.6).
        statements: "
        ALTER TABLE permguard_ledger_refs ALTER COLUMN operation DROP NOT NULL;
    ",
    },
    Migration {
        version: 20,
        name: "the deployment",
        // The id the Host identity is provisioned and opened under, as a volume's id is on files
        // (iteration 03, WP-28.1): one row, minted once, or written by the import of a volume.
        statements: "
        CREATE TABLE permguard_deployment (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            id bytea NOT NULL CHECK (octet_length(id) = 16)
        );
    ",
    },
    Migration {
        version: 21,
        name: "an import under way",
        // The import of a volume writes the deployment first, as importing, and clears it last:
        // a start refuses a database an import did not complete (iteration 03, WP-28.1).
        statements: "
        ALTER TABLE permguard_deployment ADD COLUMN importing boolean NOT NULL DEFAULT false;
    ",
    },
    Migration {
        version: 22,
        name: "the open task sessions",
        // Every instance's open task sessions, so the clone alarm sees one another instance
        // holds (iteration 03, WP-28.4): a row a session, gone when it closes or past its lease.
        statements: "
        CREATE TABLE permguard_task_sessions (
            membership bytea NOT NULL CHECK (octet_length(membership) = 16),
            session text NOT NULL,
            task_id text NOT NULL,
            epoch bigint NOT NULL,
            member_boot_id bytea NOT NULL CHECK (octet_length(member_boot_id) = 16),
            coordinator_boot_id bytea NOT NULL CHECK (octet_length(coordinator_boot_id) = 16),
            opened_at bigint NOT NULL,
            expires_at bigint NOT NULL,
            PRIMARY KEY (membership, session)
        );
    ",
    },
    Migration {
        version: 23,
        name: "the deployment's claim",
        // Whether the deployment has claimed a bucket prefix (BUG-0483): a deployment kept from a
        // build before is taken to have, as it served on its prefix; one minted from here has
        // not until its first claim, so a refused claim is refused again at every start.
        statements: "
        ALTER TABLE permguard_deployment ADD COLUMN claimed boolean NOT NULL DEFAULT true;
        ALTER TABLE permguard_deployment ALTER COLUMN claimed SET DEFAULT false;
    ",
    },
    Migration {
        version: 24,
        name: "the authority plane by tenant, its rights and its authorities",
        // The release that brings identifiers, tenants, the rights table and the authorities at
        // runtime is a first setup (`req1-iam-community.md`, A structural change): the authority
        // tables are made again in their target form, nothing of before read. Accounts by tenant
        // with no scope; tokens with their identifier, destination and attestation, drawn from a
        // counter of several open lists; the rights and the authorities as items of the
        // Authority Plane's state, with a revision per table and per owner; the issuing row every
        // token takes in share mode and every change of what `/token` issues exclusively.
        statements: "
        DROP TABLE permguard_authority_token_scopes;
        DROP TABLE permguard_authority_tokens;
        DROP TABLE permguard_authority_lists;
        DROP TABLE permguard_authority_token_operations;
        DROP TABLE permguard_authority_scopes;
        DROP TABLE permguard_authority_access_keys;
        DROP TABLE permguard_authority_account_operations;
        DROP TABLE permguard_authority_accounts;
        UPDATE permguard_authority_revisions SET revision = 0;
        CREATE TABLE permguard_authority_accounts (
            tenant text NOT NULL,
            name text NOT NULL,
            description text NOT NULL,
            status text NOT NULL CHECK (status IN ('active', 'suspended')),
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            updated_by text NOT NULL,
            PRIMARY KEY (tenant, name)
        );
        CREATE TABLE permguard_authority_access_keys (
            access_key text PRIMARY KEY,
            tenant text NOT NULL,
            account text NOT NULL,
            position integer NOT NULL CHECK (position >= 0),
            secret_hash text NOT NULL,
            created_at bigint NOT NULL,
            expires_at bigint,
            FOREIGN KEY (tenant, account)
                REFERENCES permguard_authority_accounts (tenant, name) ON DELETE CASCADE,
            UNIQUE (tenant, account, position)
        );
        CREATE TABLE permguard_authority_account_operations (
            operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            account text NOT NULL
        );
        CREATE TABLE permguard_authority_lists (
            list_id bytea PRIMARY KEY CHECK (octet_length(list_id) = 16),
            open boolean NOT NULL,
            drawn integer NOT NULL CHECK (drawn >= 0),
            latest_expiry bigint NOT NULL,
            changed_at bigint NOT NULL
        );
        CREATE TABLE permguard_authority_tokens (
            jti bytea PRIMARY KEY CHECK (octet_length(jti) = 16),
            list_id bytea NOT NULL REFERENCES permguard_authority_lists (list_id) ON DELETE CASCADE,
            entry integer NOT NULL CHECK (entry >= 0),
            subject text NOT NULL,
            access_key text NOT NULL,
            audience text NOT NULL,
            authority text,
            anchor text,
            certificate text,
            key text,
            issued_at bigint NOT NULL,
            expires_at bigint NOT NULL,
            status smallint NOT NULL CHECK (status IN (0, 1, 2)),
            UNIQUE (list_id, entry)
        );
        CREATE INDEX permguard_authority_tokens_access_key
            ON permguard_authority_tokens (access_key);
        CREATE INDEX permguard_authority_tokens_subject
            ON permguard_authority_tokens (subject);
        CREATE TABLE permguard_authority_token_details (
            jti bytea NOT NULL REFERENCES permguard_authority_tokens (jti) ON DELETE CASCADE,
            position integer NOT NULL CHECK (position >= 0),
            actions text[] NOT NULL,
            selector text NOT NULL,
            PRIMARY KEY (jti, position)
        );
        CREATE TABLE permguard_authority_token_operations (
            operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            named text NOT NULL
        );
        INSERT INTO permguard_authority_revisions (store, revision)
            VALUES ('rights', 0), ('authorities', 0), ('issuing', 0);
        CREATE TABLE permguard_authority_owner_revisions (
            store text NOT NULL,
            owner text NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            PRIMARY KEY (store, owner)
        );
        CREATE TABLE permguard_authority_state (
            store text NOT NULL,
            key text NOT NULL,
            owner text NOT NULL,
            value text NOT NULL,
            updated_by text NOT NULL,
            updated_at bigint NOT NULL,
            PRIMARY KEY (store, key)
        );
        CREATE TABLE permguard_authority_state_terms (
            store text NOT NULL,
            term text NOT NULL,
            key text NOT NULL,
            PRIMARY KEY (store, term, key),
            FOREIGN KEY (store, key)
                REFERENCES permguard_authority_state (store, key) ON DELETE CASCADE
        );
        CREATE TABLE permguard_authority_state_operations (
            store text NOT NULL,
            operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            named text NOT NULL,
            PRIMARY KEY (store, operation_id)
        );
    ",
    },
    Migration {
        version: 25,
        name: "the moves of data planes and the authority plane's security_seq",
        // Two more tables of the Authority Plane's state (`req1-iam-community.md` Moving a Data
        // Plane to another cluster, Restore and clone): the moves a removed Control Plane
        // destination records, and the space's `security_seq` until the Host keeps its row.
        statements: "
        INSERT INTO permguard_authority_revisions (store, revision)
            VALUES ('moves', 0), ('security', 0);
    ",
    },
    Migration {
        version: 26,
        name: "the authority plane's published authorities and its dual control plans",
        // Two more tables of the Authority Plane's state (`req1-iam-community.md` Who the server
        // is, Trust the CA at the Authority Plane, Who): the one authorities' document every
        // replica serves, signed under its row, and the plans `operations.dual_control` holds
        // until a second principal approves them.
        statements: "
        INSERT INTO permguard_authority_revisions (store, revision)
            VALUES ('published', 0), ('plans', 0);
    ",
    },
    Migration {
        version: 27,
        name: "the authority plane's revocations and each token's certificate serial",
        // `req1-iam-community.md` Revocation: the Hosts revoked and the keys denied, a table of the
        // Authority Plane's state, and the serial of the certificate each token was obtained with,
        // which its authority's CRL names.
        statements: "
        INSERT INTO permguard_authority_revisions (store, revision) VALUES ('revocations', 0);
        ALTER TABLE permguard_authority_tokens ADD COLUMN serial text;
        CREATE INDEX permguard_authority_tokens_key ON permguard_authority_tokens (key);
    ",
    },
    Migration {
        version: 28,
        name: "zones by tenant and the tenants' fences",
        // A zone carries the tenant it was created under (`req1-iam-community.md`, Partitions and
        // tenants); every zone before it is `application`'s, as the specification moves them. A
        // tenant's fence on the Control Plane is one record a tenant, read in each call's
        // transaction, and a replica's last mirror round one record a replica (Tenants).
        statements: "
        ALTER TABLE permguard_zones ADD COLUMN tenant text NOT NULL DEFAULT 'application';
        ALTER TABLE permguard_zones ALTER COLUMN tenant DROP DEFAULT;
        CREATE TABLE permguard_fences (
            tenant text PRIMARY KEY,
            generation bigint NOT NULL CHECK (generation >= 0),
            record text NOT NULL
        );
        CREATE TABLE permguard_fence_rounds (
            host_id text NOT NULL,
            plane_id text NOT NULL,
            record text NOT NULL,
            PRIMARY KEY (host_id, plane_id)
        );
    ",
    },
    Migration {
        version: 29,
        name: "deleted tenants and the tenant of every tombstone",
        // `gc tenant run` leaves a tenant's tombstone in the catalog, which refuses every zone
        // created under it (`tenant_deleted`) and keeps the fence's last generation and every
        // participant's record; a deleted zone or ledger names its tenant, so the tenant's
        // deletion finds what it left (`req1-iam-community.md`, Tenants on the volume).
        statements: "
        ALTER TABLE permguard_catalog_tombstones
            ADD COLUMN tenant text NOT NULL DEFAULT 'application';
        ALTER TABLE permguard_catalog_tombstones ALTER COLUMN tenant DROP DEFAULT;
        CREATE TABLE permguard_catalog_tenant_tombstones (
            tenant text PRIMARY KEY,
            deleted_at bigint NOT NULL,
            generation bigint NOT NULL CHECK (generation >= 0),
            participants text NOT NULL,
            operation text
        );
    ",
    },
    Migration {
        version: 30,
        name: "zone names unique within their tenant",
        // A zone's name is unique within its owner, its tenant (`req1-iam-community.md`,
        // Management APIs), so no tenant learns another's zone names: the unique key moves from
        // the name to the tenant and the name, and the marks of zone names and ledger paths, the
        // revisions a name reached, are kept by tenant, each mark of today under the tenant of the
        // zone that holds the name, `application` when none does.
        statements: "
        ALTER TABLE permguard_zones DROP CONSTRAINT permguard_zones_name_key;
        ALTER TABLE permguard_zones ADD CONSTRAINT permguard_zones_tenant_name_key
            UNIQUE (tenant, name);
        UPDATE permguard_catalog_marks AS mark
            SET scope = 'zones/' || COALESCE(
                (SELECT zone.tenant FROM permguard_zones AS zone WHERE zone.name = mark.name),
                'application')
            WHERE mark.scope = 'zones';
        UPDATE permguard_catalog_marks AS mark
            SET scope = 'paths/' || COALESCE(
                (SELECT zone.tenant FROM permguard_zones AS zone
                 WHERE zone.name = split_part(mark.name, '/', 1)),
                'application')
            WHERE mark.scope = 'paths';
    ",
    },
    Migration {
        version: 31,
        name: "the host's shared state: its spaces, its platform record and each space's security_seq",
        // What a volume keeps under `host/` a shared Host keeps here (`req1-iam-community.md`
        // Configuration and runtime state, Platform Plane, Restore and clone, One semantics on
        // both backends): the space registry, a row a space, and the platform record, one row,
        // both written under the Host's lease; and each space's `security_seq`, a row raised in
        // the transaction of every security mutation of the space, never a database sequence.
        // The Authority Plane's interim counter, an item of its state, gives way to the row.
        statements: "
        CREATE TABLE permguard_spaces (
            plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
            kind text NOT NULL,
            identifier text NOT NULL UNIQUE
        );
        CREATE TABLE permguard_platform (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            document bytea NOT NULL
        );
        CREATE TABLE permguard_security_seq (
            plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
            epoch bigint NOT NULL CHECK (epoch >= 0),
            number bigint NOT NULL CHECK (number >= 1)
        );
        DELETE FROM permguard_authority_state WHERE store = 'security';
        DELETE FROM permguard_authority_state_operations WHERE store = 'security';
        DELETE FROM permguard_authority_owner_revisions WHERE store = 'security';
        DELETE FROM permguard_authority_revisions WHERE store = 'security';
    ",
    },
    Migration {
        version: 32,
        name: "the control plane's stores by space and tenant",
        // Every row the Control Plane keeps names its space, `plane_id`, and every row of a
        // tenant's data its tenant beside it, as a volume keeps them under
        // `spaces/<plane_id>/data/tenants/<tenant>/` (`req1-iam-community.md` Tenants on the
        // volume, Every backend; Change list, Storage backends): the catalog, the ledgers and
        // their archives, the fences and the mirror rounds, the stream consumers' runs and the
        // cursor roots. The release is a first setup (A structural change): the tables are made
        // again in their target form, nothing of before read, as the Authority Plane's were.
        statements: "
        DROP TABLE permguard_ledgers;
        DROP TABLE permguard_zones;
        DROP TABLE permguard_catalog_tombstones;
        DROP TABLE permguard_catalog_marks;
        DROP TABLE permguard_catalog_tenant_tombstones;
        DROP TABLE permguard_ledger_refs;
        DROP TABLE permguard_ledger_statements;
        DROP TABLE permguard_ledger_roots;
        DROP TABLE permguard_ledger_transfers;
        DROP TABLE permguard_archives;
        DROP TABLE permguard_fences;
        DROP TABLE permguard_fence_rounds;
        DROP TABLE permguard_stream_shelves;
        DROP TABLE permguard_stream_views;
        DROP TABLE permguard_stream_frames;
        DROP TABLE permguard_stream_runs;
        DROP TABLE permguard_cursor_roots;
        CREATE TABLE permguard_zones (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            id text NOT NULL,
            position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
            name text NOT NULL,
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            operation text,
            PRIMARY KEY (plane_id, tenant, id),
            UNIQUE (plane_id, tenant, name)
        );
        CREATE TABLE permguard_ledgers (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            id text NOT NULL,
            position bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
            zone_id text NOT NULL,
            name text NOT NULL,
            default_ref text NOT NULL,
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            operation text,
            state text NOT NULL CHECK (state IN ('active', 'archived')),
            provenance text,
            PRIMARY KEY (plane_id, tenant, id),
            UNIQUE (plane_id, tenant, zone_id, name),
            FOREIGN KEY (plane_id, tenant, zone_id)
                REFERENCES permguard_zones (plane_id, tenant, id)
        );
        CREATE TABLE permguard_catalog_tombstones (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            id text NOT NULL,
            zone_id text,
            name text NOT NULL,
            deleted_at bigint NOT NULL,
            revision bigint NOT NULL,
            operation text,
            PRIMARY KEY (plane_id, tenant, id)
        );
        CREATE INDEX permguard_catalog_tombstones_id
            ON permguard_catalog_tombstones (plane_id, id);
        CREATE TABLE permguard_catalog_marks (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            scope text NOT NULL,
            name text NOT NULL,
            reached bigint NOT NULL,
            PRIMARY KEY (plane_id, tenant, scope, name)
        );
        CREATE TABLE permguard_catalog_tenant_tombstones (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            deleted_at bigint NOT NULL,
            generation bigint NOT NULL CHECK (generation >= 0),
            participants text NOT NULL,
            operation text,
            PRIMARY KEY (plane_id, tenant)
        );
        CREATE TABLE permguard_ledger_refs (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            zone text NOT NULL,
            ledger text NOT NULL,
            name text NOT NULL,
            head text NOT NULL,
            counter bigint NOT NULL CHECK (counter > 0),
            previous text,
            operation text,
            PRIMARY KEY (plane_id, tenant, zone, ledger, name)
        );
        CREATE TABLE permguard_ledger_statements (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            zone text NOT NULL,
            ledger text NOT NULL,
            name text NOT NULL,
            envelope bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, zone, ledger, name)
        );
        CREATE TABLE permguard_ledger_roots (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            zone text NOT NULL,
            ledger text NOT NULL,
            head text NOT NULL,
            PRIMARY KEY (plane_id, tenant, zone, ledger, head)
        );
        CREATE TABLE permguard_ledger_transfers (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            zone text NOT NULL,
            ledger text NOT NULL,
            transfer_id bytea NOT NULL CHECK (octet_length(transfer_id) = 16),
            record bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, zone, ledger, transfer_id)
        );
        CREATE TABLE permguard_archives (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            zone text NOT NULL,
            id text NOT NULL,
            name text NOT NULL,
            request_id text NOT NULL,
            record text NOT NULL,
            requested text NOT NULL,
            PRIMARY KEY (plane_id, tenant, zone, id),
            UNIQUE (plane_id, tenant, zone, name),
            UNIQUE (plane_id, tenant, zone, request_id)
        );
        CREATE TABLE permguard_fences (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            generation bigint NOT NULL CHECK (generation >= 0),
            record text NOT NULL,
            PRIMARY KEY (plane_id, tenant)
        );
        CREATE TABLE permguard_fence_rounds (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id text NOT NULL,
            replica text NOT NULL,
            record text NOT NULL,
            PRIMARY KEY (plane_id, host_id, replica)
        );
        CREATE TABLE permguard_stream_runs (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            first_index bigint NOT NULL CHECK (first_index >= 0),
            next_index bigint NOT NULL CHECK (next_index >= first_index),
            PRIMARY KEY (plane_id, tenant, consumer, component, producer, run)
        );
        CREATE TABLE permguard_stream_frames (
            plane_id bytea NOT NULL,
            tenant text NOT NULL,
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            idx bigint NOT NULL CHECK (idx >= 0),
            kind integer NOT NULL CHECK (kind BETWEEN 0 AND 65535),
            payload bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, consumer, component, producer, run, idx),
            FOREIGN KEY (plane_id, tenant, consumer, component, producer, run)
                REFERENCES permguard_stream_runs (plane_id, tenant, consumer, component, producer, run)
        );
        CREATE TABLE permguard_stream_views (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            name text NOT NULL,
            bytes bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, consumer, component, producer, run, name)
        );
        CREATE TABLE permguard_stream_shelves (
            plane_id bytea NOT NULL,
            tenant text NOT NULL,
            consumer text NOT NULL,
            component text NOT NULL,
            producer text NOT NULL,
            run text NOT NULL,
            shelf text NOT NULL,
            name text NOT NULL,
            PRIMARY KEY (plane_id, tenant, consumer, component, producer, run, shelf, name),
            FOREIGN KEY (plane_id, tenant, consumer, component, producer, run)
                REFERENCES permguard_stream_runs (plane_id, tenant, consumer, component, producer, run)
        );
        CREATE TABLE permguard_cursor_roots (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            store text NOT NULL,
            kek_ref text,
            kek_version bigint,
            wrap_algorithm text,
            wrapped bytea,
            previous_kek_ref text,
            previous_kek_version bigint,
            previous_wrap_algorithm text,
            previous_wrapped bytea,
            CHECK ((kek_ref IS NULL) = (wrapped IS NULL)),
            CHECK ((previous_kek_ref IS NULL) = (previous_wrapped IS NULL)),
            PRIMARY KEY (plane_id, store)
        );
    ",
    },
    Migration {
        version: 33,
        name: "the authority plane and the audit trails by space, the issuer of each mutation",
        // Every Plane-owned row names its space, and every row of tenant data its tenant beside it
        // (`req1-iam-community.md` Tenants on the volume, Every backend; CL Storage backends), as
        // the volume keeps them under `spaces/<plane_id>/`: the Authority Plane's state at the
        // space's root, its accounts and tokens by tenant, each table's revision a row of the
        // space. A first setup (A structural change): the Authority Plane's tables are made again
        // in this form, nothing of before read. The audit trails are evidence and keep every
        // row: each trail moves, in place, to the space whose Plane its resource names, as the
        // volume's engine files it (`plane/<plane>/…`), and the Host's own to the nil plane id,
        // which no space is. A mutation keeps the issuer beside the principal that began it.
        statements: "
        DROP TABLE permguard_authority_token_details;
        DROP TABLE permguard_authority_tokens;
        DROP TABLE permguard_authority_lists;
        DROP TABLE permguard_authority_token_operations;
        DROP TABLE permguard_authority_marks;
        DROP TABLE permguard_authority_access_keys;
        DROP TABLE permguard_authority_account_operations;
        DROP TABLE permguard_authority_accounts;
        DROP TABLE permguard_authority_state_terms;
        DROP TABLE permguard_authority_state_operations;
        DROP TABLE permguard_authority_state;
        DROP TABLE permguard_authority_owner_revisions;
        DROP TABLE permguard_authority_revisions;
        CREATE TABLE permguard_authority_revisions (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            store text NOT NULL,
            revision bigint NOT NULL CHECK (revision >= 0),
            PRIMARY KEY (plane_id, store)
        );
        CREATE TABLE permguard_authority_owner_revisions (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            store text NOT NULL,
            owner text NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            PRIMARY KEY (plane_id, store, owner)
        );
        CREATE TABLE permguard_authority_accounts (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            name text NOT NULL,
            description text NOT NULL,
            status text NOT NULL CHECK (status IN ('active', 'suspended')),
            created_at bigint NOT NULL,
            updated_at bigint NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            updated_by text NOT NULL,
            PRIMARY KEY (plane_id, tenant, name)
        );
        CREATE TABLE permguard_authority_access_keys (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            access_key text NOT NULL,
            account text NOT NULL,
            position integer NOT NULL CHECK (position >= 0),
            secret_hash text NOT NULL,
            created_at bigint NOT NULL,
            expires_at bigint,
            PRIMARY KEY (plane_id, tenant, access_key),
            UNIQUE (plane_id, access_key),
            FOREIGN KEY (plane_id, tenant, account)
                REFERENCES permguard_authority_accounts (plane_id, tenant, name) ON DELETE CASCADE,
            UNIQUE (plane_id, tenant, account, position)
        );
        CREATE TABLE permguard_authority_account_operations (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            account text NOT NULL,
            PRIMARY KEY (plane_id, operation_id)
        );
        CREATE TABLE permguard_authority_lists (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            list_id bytea NOT NULL CHECK (octet_length(list_id) = 16),
            open boolean NOT NULL,
            drawn integer NOT NULL CHECK (drawn >= 0),
            latest_expiry bigint NOT NULL,
            changed_at bigint NOT NULL,
            PRIMARY KEY (plane_id, list_id)
        );
        CREATE TABLE permguard_authority_tokens (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            jti bytea NOT NULL CHECK (octet_length(jti) = 16),
            list_id bytea NOT NULL CHECK (octet_length(list_id) = 16),
            entry integer NOT NULL CHECK (entry >= 0),
            subject text NOT NULL,
            access_key text NOT NULL,
            audience text NOT NULL,
            authority text,
            anchor text,
            certificate text,
            key text,
            serial text,
            issued_at bigint NOT NULL,
            expires_at bigint NOT NULL,
            status smallint NOT NULL CHECK (status IN (0, 1, 2)),
            PRIMARY KEY (plane_id, tenant, jti),
            UNIQUE (plane_id, jti),
            FOREIGN KEY (plane_id, list_id)
                REFERENCES permguard_authority_lists (plane_id, list_id) ON DELETE CASCADE,
            UNIQUE (plane_id, list_id, entry)
        );
        CREATE INDEX permguard_authority_tokens_access_key
            ON permguard_authority_tokens (plane_id, access_key);
        CREATE INDEX permguard_authority_tokens_subject
            ON permguard_authority_tokens (plane_id, subject);
        CREATE INDEX permguard_authority_tokens_key ON permguard_authority_tokens (plane_id, key);
        CREATE TABLE permguard_authority_token_details (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            jti bytea NOT NULL CHECK (octet_length(jti) = 16),
            position integer NOT NULL CHECK (position >= 0),
            actions text[] NOT NULL,
            selector text NOT NULL,
            PRIMARY KEY (plane_id, tenant, jti, position),
            FOREIGN KEY (plane_id, tenant, jti)
                REFERENCES permguard_authority_tokens (plane_id, tenant, jti) ON DELETE CASCADE
        );
        CREATE TABLE permguard_authority_token_operations (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            named text NOT NULL,
            PRIMARY KEY (plane_id, operation_id)
        );
        CREATE TABLE permguard_authority_marks (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            list_id bytea NOT NULL CHECK (octet_length(list_id) = 16),
            mark bigint NOT NULL,
            PRIMARY KEY (plane_id, list_id)
        );
        CREATE TABLE permguard_authority_state (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            store text NOT NULL,
            key text NOT NULL,
            owner text NOT NULL,
            value text NOT NULL,
            updated_by text NOT NULL,
            updated_at bigint NOT NULL,
            PRIMARY KEY (plane_id, store, key)
        );
        CREATE TABLE permguard_authority_state_terms (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            store text NOT NULL,
            term text NOT NULL,
            key text NOT NULL,
            PRIMARY KEY (plane_id, store, term, key),
            FOREIGN KEY (plane_id, store, key)
                REFERENCES permguard_authority_state (plane_id, store, key) ON DELETE CASCADE
        );
        CREATE TABLE permguard_authority_state_operations (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            store text NOT NULL,
            operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            named text NOT NULL,
            PRIMARY KEY (plane_id, store, operation_id)
        );

        ALTER TABLE permguard_audit_checkpoints DROP CONSTRAINT permguard_audit_checkpoints_class_digest_fkey;
        ALTER TABLE permguard_audit_records DROP CONSTRAINT permguard_audit_records_class_digest_day_fkey;
        ALTER TABLE permguard_audit_days DROP CONSTRAINT permguard_audit_days_class_digest_fkey;
        ALTER TABLE permguard_audit_trails ADD COLUMN plane_id bytea;
        UPDATE permguard_audit_trails AS trail SET plane_id = COALESCE(
            (SELECT space.plane_id FROM permguard_spaces AS space
             WHERE split_part(trail.resource, '/', 1) = 'plane'
               AND space.kind = split_part(trail.resource, '/', 2) || '-plane'),
            '\\x00000000000000000000000000000000'::bytea);
        ALTER TABLE permguard_audit_days ADD COLUMN plane_id bytea;
        UPDATE permguard_audit_days AS day SET plane_id = trail.plane_id
            FROM permguard_audit_trails AS trail
            WHERE trail.class = day.class AND trail.digest = day.digest;
        ALTER TABLE permguard_audit_records ADD COLUMN plane_id bytea;
        UPDATE permguard_audit_records AS record SET plane_id = trail.plane_id
            FROM permguard_audit_trails AS trail
            WHERE trail.class = record.class AND trail.digest = record.digest;
        ALTER TABLE permguard_audit_checkpoints ADD COLUMN plane_id bytea;
        UPDATE permguard_audit_checkpoints AS checkpoint SET plane_id = trail.plane_id
            FROM permguard_audit_trails AS trail
            WHERE trail.class = checkpoint.class AND trail.digest = checkpoint.digest;
        ALTER TABLE permguard_audit_trails ALTER COLUMN plane_id SET NOT NULL,
            ADD CHECK (octet_length(plane_id) = 16),
            DROP CONSTRAINT permguard_audit_trails_pkey,
            ADD PRIMARY KEY (plane_id, class, digest);
        ALTER TABLE permguard_audit_days ALTER COLUMN plane_id SET NOT NULL,
            DROP CONSTRAINT permguard_audit_days_pkey,
            ADD PRIMARY KEY (plane_id, class, digest, day),
            ADD FOREIGN KEY (plane_id, class, digest)
                REFERENCES permguard_audit_trails (plane_id, class, digest);
        DROP INDEX permguard_audit_records_day;
        ALTER TABLE permguard_audit_records ALTER COLUMN plane_id SET NOT NULL,
            DROP CONSTRAINT permguard_audit_records_pkey,
            ADD PRIMARY KEY (plane_id, class, digest, seq),
            ADD FOREIGN KEY (plane_id, class, digest, day)
                REFERENCES permguard_audit_days (plane_id, class, digest, day);
        CREATE INDEX permguard_audit_records_day
            ON permguard_audit_records (plane_id, class, digest, day, seq);
        ALTER TABLE permguard_audit_checkpoints ALTER COLUMN plane_id SET NOT NULL,
            DROP CONSTRAINT permguard_audit_checkpoints_pkey,
            ADD PRIMARY KEY (plane_id, class, digest, name),
            ADD FOREIGN KEY (plane_id, class, digest)
                REFERENCES permguard_audit_trails (plane_id, class, digest);

        ALTER TABLE permguard_mutations ADD COLUMN initiator_issuer text;
    ",
    },
    Migration {
        version: 34,
        name: "the host's restore marker, and the SPIFFE ID a token was issued for",
        // The restore marker a volume keeps as `host/RESTORE`, one row of the Host's shared
        // state written under its lease (`req1-iam-community.md` Restore and clone, One semantics
        // on both backends); and beside each token the SPIFFE ID of the X.509-SVID it was obtained
        // with, so a change of an authority's rules revokes only the tokens whose SPIFFE ID now
        // maps elsewhere (Trust the CA at the Authority Plane, Revocation).
        statements: "
        CREATE TABLE permguard_restore (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            marker bytea NOT NULL
        );
        ALTER TABLE permguard_authority_tokens ADD COLUMN spiffe_id text;
    ",
    },
    Migration {
        version: 35,
        name: "the audit plane's trails, quarantine, contacts and registrations",
        // The Audit Plane on `postgresql-s3` (`req1-iam-community.md` Audit Plane, Storage;
        // Tenants on the volume, Every backend): each row keyed by the Audit Plane's space, a
        // trail's rows by its tenant too; a record's bytes in its row, committed with the head of
        // the trail it moves.
        statements: "
        CREATE TABLE permguard_audit_plane_trails (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            digest text NOT NULL,
            host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
            space bytea CHECK (octet_length(space) = 16),
            class text NOT NULL,
            zone text,
            last_seq bigint NOT NULL CHECK (last_seq >= 0),
            seals bigint NOT NULL CHECK (seals >= 0),
            trail text NOT NULL,
            PRIMARY KEY (plane_id, tenant, digest)
        );
        CREATE UNIQUE INDEX permguard_audit_plane_trails_digest
            ON permguard_audit_plane_trails (plane_id, digest);
        CREATE INDEX permguard_audit_plane_trails_host
            ON permguard_audit_plane_trails (plane_id, host_id);
        CREATE TABLE permguard_audit_plane_records (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            trail text NOT NULL,
            seq bigint NOT NULL CHECK (seq >= 0),
            at bigint NOT NULL CHECK (at >= 0),
            record bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, trail, seq)
        );
        CREATE INDEX permguard_audit_plane_records_time
            ON permguard_audit_plane_records (plane_id, tenant, at, trail, seq);
        CREATE TABLE permguard_audit_plane_seals (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            trail text NOT NULL,
            ordinal bigint NOT NULL CHECK (ordinal >= 0),
            envelope bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, trail, ordinal)
        );
        CREATE TABLE permguard_audit_plane_quarantine (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
            arrived_at bigint NOT NULL CHECK (arrived_at >= 0),
            digest text NOT NULL,
            size bigint NOT NULL CHECK (size >= 0),
            reason text NOT NULL,
            bytes bytea,
            PRIMARY KEY (plane_id, host_id, arrived_at, digest)
        );
        CREATE TABLE permguard_audit_plane_contacts (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
            last_contact bigint NOT NULL CHECK (last_contact >= 0),
            PRIMARY KEY (plane_id, host_id)
        );
        CREATE TABLE permguard_audit_plane_registrations (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
            space bytea NOT NULL CHECK (octet_length(space) = 16),
            registered text NOT NULL,
            PRIMARY KEY (plane_id, host_id, space)
        );
    ",
    },
    Migration {
        version: 36,
        name: "the inventory plane's hosts",
        // What a volume keeps under `spaces/<plane_id>/data/hosts/<host_id>/`
        // (`req1-iam-community.md` Tenants on the volume, the Inventory Plane's row): each Host's
        // last report, its contact and its history, a row a Host of the Inventory Plane's space,
        // never under a tenant, since a report is infrastructure.
        statements: "
        CREATE TABLE permguard_inventory_hosts (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id text NOT NULL CHECK (char_length(host_id) = 36),
            kept bytea NOT NULL,
            PRIMARY KEY (plane_id, host_id)
        );
    ",
    },
    Migration {
        version: 37,
        name: "the registrations: each coordinating space's registry, and the host's own side",
        // What a volume keeps of key registrations (`req1-iam-community.md` Key registration,
        // Instances, One semantics on both backends): a coordinating space's registry, a row by
        // its plane id whose revision fences every write, as `spaces/<plane_id>/members/
        // registrations` is; and the Host's enrollments and registrations by coordinator, one row
        // of the Host's shared state written under its lease, as `host/registered` is.
        statements: "
        CREATE TABLE permguard_registrations (
            plane_id bytea PRIMARY KEY CHECK (octet_length(plane_id) = 16),
            revision bigint NOT NULL CHECK (revision >= 1),
            registry text NOT NULL
        );
        CREATE TABLE permguard_registered (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            registered text NOT NULL
        );
    ",
    },
    Migration {
        version: 38,
        name: "the operations of the accounts by tenant",
        // The operation that changed an account is kept with the account's tenant in its key, as a
        // volume keeps it in that tenant's own journal of accounts (`req1-iam-community.md` Tenants
        // on the volume, Every backend: `tenant` beside `plane_id` in the key of every row of tenant
        // data): removing a tenant's rows removes its operations too. Made again, as a first setup
        // holds none (S-001); an operation is still found by its id alone, which recovery reads.
        statements: "
        DROP TABLE permguard_authority_account_operations;
        CREATE TABLE permguard_authority_account_operations (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            operation_id bytea NOT NULL CHECK (octet_length(operation_id) = 16),
            revision bigint NOT NULL,
            account text NOT NULL CHECK (starts_with(account, tenant || '/')),
            PRIMARY KEY (plane_id, tenant, operation_id),
            UNIQUE (plane_id, operation_id)
        );
    ",
    },
    Migration {
        version: 39,
        name: "the memberships and task sessions by space",
        // Each space keeps its own side of its memberships, as a volume keeps it under
        // `spaces/<plane_id>/members/` (`req1-iam-community.md` Files on the volume, Host Space
        // Capabilities: Membership sides; CL Storage backends: `plane_id` in every key of a
        // membership): its entries, views, documents and checkpoints, and a coordinating space its
        // open task sessions, each row naming the space first. Made again, as a first setup holds
        // none (S-001).
        statements: "
        DROP TABLE permguard_member_entries;
        DROP TABLE permguard_member_views;
        DROP TABLE permguard_member_documents;
        DROP TABLE permguard_member_checkpoints;
        DROP TABLE permguard_task_sessions;
        CREATE TABLE permguard_member_entries (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            seq bigint NOT NULL CHECK (seq > 0),
            entry bytea NOT NULL,
            PRIMARY KEY (plane_id, seq)
        );
        CREATE TABLE permguard_member_views (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            kind text NOT NULL CHECK (kind IN ('summary', 'manifest', 'invitation')),
            name text NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (plane_id, kind, name)
        );
        CREATE TABLE permguard_member_documents (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            kind text NOT NULL,
            owner bytea NOT NULL CHECK (octet_length(owner) = 16),
            scope text NOT NULL,
            name text NOT NULL,
            record bytea NOT NULL,
            PRIMARY KEY (plane_id, kind, owner, scope, name)
        );
        CREATE TABLE permguard_member_checkpoints (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            membership bytea NOT NULL CHECK (octet_length(membership) = 16),
            trail text NOT NULL,
            count bigint NOT NULL CHECK (count > 0),
            envelope bytea NOT NULL,
            PRIMARY KEY (plane_id, membership, trail, count)
        );
        CREATE TABLE permguard_task_sessions (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            membership bytea NOT NULL CHECK (octet_length(membership) = 16),
            session text NOT NULL,
            task_id text NOT NULL,
            epoch bigint NOT NULL,
            member_boot_id bytea NOT NULL CHECK (octet_length(member_boot_id) = 16),
            coordinator_boot_id bytea NOT NULL CHECK (octet_length(coordinator_boot_id) = 16),
            opened_at bigint NOT NULL,
            expires_at bigint NOT NULL,
            PRIMARY KEY (plane_id, membership, session)
        );
    ",
    },
    Migration {
        version: 40,
        name: "each space's secrets by tenant",
        // A space keeps its secrets by tenant, as a volume keeps them under
        // `spaces/<plane_id>/secrets/tenants/<tenant>/` (`req1-iam-community.md` Files on the
        // volume, Secrets; Tenants on the volume, Every backend): a Control Plane's space a zone
        // root per tenant and version, minted once and sealed; a member space the zone keys its
        // Control Plane delivered to it. Made again, as a first setup holds none (S-001).
        statements: "
        DROP TABLE permguard_delivered_keys;
        CREATE TABLE permguard_zone_roots (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            version bigint NOT NULL CHECK (version >= 1),
            kek_ref text NOT NULL,
            kek_version bigint NOT NULL,
            wrap_algorithm text NOT NULL,
            wrapped bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, version)
        );
        CREATE TABLE permguard_delivered_keys (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            tenant text NOT NULL,
            authority bytea NOT NULL CHECK (octet_length(authority) = 16),
            zone bytea NOT NULL CHECK (octet_length(zone) = 16),
            purpose text NOT NULL,
            scope bytea NOT NULL CHECK (octet_length(scope) = 16),
            version bigint NOT NULL CHECK (version >= 1),
            kek_ref text NOT NULL,
            kek_version bigint NOT NULL,
            wrap_algorithm text NOT NULL,
            wrapped bytea NOT NULL,
            PRIMARY KEY (plane_id, tenant, authority, zone, purpose, scope, version)
        );
    ",
    },
    Migration {
        version: 41,
        name: "the backups and their barrier",
        // The Host's application-consistent backups on `postgresql-s3`, as a volume keeps them
        // under `host/backups/` (`req1-iam-community.md` CL Storage backends: backup as on a
        // volume; One semantics on both backends): the barrier, one row every instance's mutation
        // reads in its own transaction, and each backup with its state, the digest of its token,
        // its signed manifest and the inventory the manifest binds.
        statements: "
        CREATE TABLE permguard_backup_barrier (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            operation_id bytea CHECK (octet_length(operation_id) = 16),
            raised_at timestamptz,
            held_until timestamptz,
            spoiled_at timestamptz
        );
        INSERT INTO permguard_backup_barrier DEFAULT VALUES;
        CREATE TABLE permguard_backups (
            operation_id bytea PRIMARY KEY CHECK (octet_length(operation_id) = 16),
            state text NOT NULL CHECK (state IN ('prepared', 'finalized', 'aborted')),
            at bigint NOT NULL CHECK (at >= 0),
            ended_at bigint CHECK (ended_at >= 0),
            snapshot_id text,
            token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
            manifest bytea NOT NULL,
            inventory bytea NOT NULL,
            CHECK ((state = 'prepared') = (ended_at IS NULL)),
            CHECK (snapshot_id IS NULL OR state = 'finalized')
        );
    ",
    },
    Migration {
        version: 42,
        name: "the membership session on tokens",
        // Hosts pin nothing and see no peer's epoch (`req1-iam-community.md` What goes away, Host
        // pins): a session carries the token of the space it acts for. Each open task session
        // names the member's space its registration names, beside its boot, so a coordinating
        // space's registrations tell a live session of a space from another boot of it (Key
        // registration, SEC-007). The open sessions are made again: they live as long as a
        // connection, and a first setup holds none (S-001).
        statements: "
        DROP TABLE permguard_seen_peers;
        DELETE FROM permguard_task_sessions;
        ALTER TABLE permguard_task_sessions
            ADD COLUMN member_plane_id bytea NOT NULL CHECK (octet_length(member_plane_id) = 16);
        CREATE INDEX permguard_task_sessions_member
            ON permguard_task_sessions (plane_id, member_plane_id, member_boot_id);
    ",
    },
    Migration {
        version: 43,
        name: "the Audit Plane's live sessions, and the Host's audit.ship acknowledgements",
        // The live `audit.ship` sessions every instance of a shared Audit Plane reads, so a
        // registration of another boot beside one is refused as a clone whichever instance served
        // its stream (`req1-iam-community.md` Key registration; Audit Plane, Heartbeat), and each
        // Host's trails as its last heartbeat stated them, so a trail that stopped shows. What the
        // Audit Plane acknowledged of a shared Host's trails, one row as a volume's
        // `host/shipped.cbor` (Audit Plane, Kept first), and the member checkpoints of the task
        // `audit.checkpoints`, which `audit.ship` replaces, dropped. A member view is no longer an
        // invitation: grants replaced them (Memberships), so the kind is narrowed to what is
        // written.
        statements: "
        CREATE TABLE permguard_audit_plane_sessions (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
            space bytea NOT NULL CHECK (octet_length(space) = 16),
            boot_id bytea NOT NULL CHECK (octet_length(boot_id) = 16),
            expires_at bigint NOT NULL CHECK (expires_at >= 0),
            PRIMARY KEY (plane_id, host_id, space, boot_id)
        );
        CREATE INDEX permguard_audit_plane_sessions_boot
            ON permguard_audit_plane_sessions (plane_id, space, boot_id);
        CREATE TABLE permguard_audit_plane_stated (
            plane_id bytea NOT NULL CHECK (octet_length(plane_id) = 16),
            host_id bytea NOT NULL CHECK (octet_length(host_id) = 16),
            stated text NOT NULL,
            PRIMARY KEY (plane_id, host_id)
        );
        CREATE TABLE permguard_shipped (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            shipped bytea NOT NULL
        );
        DROP TABLE permguard_member_checkpoints;
        DELETE FROM permguard_member_views WHERE kind = 'invitation';
        ALTER TABLE permguard_member_views
            DROP CONSTRAINT permguard_member_views_kind_check,
            ADD CONSTRAINT permguard_member_views_kind_check
                CHECK (kind IN ('summary', 'manifest'));
    ",
    },
    Migration {
        version: 44,
        name: "the receipt a clone restore spent, and its last step",
        // What a volume keeps as `host/RESTORE-SPENT`, one row of the Host's shared state written
        // under its lease (`req1-iam-community.md` Restore and clone; D-1166): the receipt a
        // `clone` run spent and the last durable step it reached, so a run a crash stopped is
        // completed by the same receipt, and no instance starts before.
        statements: "
        CREATE TABLE permguard_restore_spent (
            only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
            spent bytea NOT NULL
        );
    ",
    },
];

/// The version this build's schema is at.
pub fn known() -> i32 {
    MIGRATIONS.last().map_or(0, |migration| migration.version)
}

/// The version the database's schema is at; 0 for a database that holds none yet.
pub(crate) fn version(unit: &Unit) -> Result<i32, crate::database::SqlError> {
    unit.batch_execute(
        "CREATE TABLE IF NOT EXISTS permguard_schema (
            version integer PRIMARY KEY CHECK (version > 0),
            name text NOT NULL,
            applied_at timestamptz NOT NULL DEFAULT now()
        )",
    )?;
    Ok(unit
        .query_one(
            "SELECT COALESCE(MAX(version), 0) FROM permguard_schema",
            &[],
        )?
        .get(0))
}

/// Brings the database's schema to this build's, applying what is missing, and answers the
/// version it is at. One instance applies at a time. A schema newer than this build knows is
/// [`DbError::SchemaNewer`] and nothing is changed.
pub fn migrate(database: &Database) -> Result<i32, DbError> {
    database.under_scope("schema migrations", |transaction| {
        let found = version(transaction)?;
        if found > known() {
            return Err(Failure::Refused(DbError::SchemaNewer {
                found,
                known: known(),
            }));
        }
        for migration in MIGRATIONS.iter().filter(|step| step.version > found) {
            transaction.batch_execute(migration.statements)?;
            transaction.execute(
                "INSERT INTO permguard_schema (version, name) VALUES ($1, $2)",
                &[&migration.version, &migration.name],
            )?;
        }
        Ok(known())
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A migration released is never renumbered: versions count from 1 with no gap, so the
    /// highest version is how many were applied.
    #[test]
    fn the_migrations_are_numbered_from_1_with_no_gap() {
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            assert_eq!(migration.version, index as i32 + 1, "{}", migration.name);
            assert!(!migration.name.is_empty() && !migration.statements.trim().is_empty());
        }
        assert_eq!(known(), MIGRATIONS.len() as i32);
    }
}
