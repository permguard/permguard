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
        statements: include_str!("../migrations/db/0001_foundations.sql"),
    },
    Migration {
        version: 2,
        name: "mutations",
        statements: include_str!("../migrations/db/0002_mutations.sql"),
    },
    Migration {
        version: 3,
        name: "authority accounts",
        statements: include_str!("../migrations/db/0003_authority_accounts.sql"),
    },
    Migration {
        version: 4,
        name: "subsystems and authority tokens",
        statements: include_str!("../migrations/db/0004_subsystems_and_authority_tokens.sql"),
    },
    Migration {
        version: 5,
        name: "holds",
        statements: include_str!("../migrations/db/0005_holds.sql"),
    },
    Migration {
        version: 6,
        name: "seen peers and the bootstrap commitment",
        statements: include_str!(
            "../migrations/db/0006_seen_peers_and_the_bootstrap_commitment.sql"
        ),
    },
    Migration {
        version: 7,
        name: "witnesses and what a Host holds of the Authority Plane",
        statements: include_str!(
            "../migrations/db/0007_witnesses_and_what_a_host_holds_of_the_authority.sql"
        ),
    },
    Migration {
        version: 8,
        name: "plans",
        statements: include_str!("../migrations/db/0008_plans.sql"),
    },
    Migration {
        version: 9,
        name: "identity, rings and memberships",
        statements: include_str!("../migrations/db/0009_identity_rings_and_memberships.sql"),
    },
    Migration {
        version: 10,
        name: "catalog",
        statements: include_str!("../migrations/db/0010_catalog.sql"),
    },
    Migration {
        version: 11,
        name: "ledgers",
        statements: include_str!("../migrations/db/0011_ledgers.sql"),
    },
    Migration {
        version: 12,
        name: "archives",
        statements: include_str!("../migrations/db/0012_archives.sql"),
    },
    Migration {
        version: 13,
        name: "audit trails",
        statements: include_str!("../migrations/db/0013_audit_trails.sql"),
    },
    Migration {
        version: 14,
        name: "the audit record of a mutation is in the trail",
        statements: include_str!(
            "../migrations/db/0014_the_audit_record_of_a_mutation_is_in_the_trail.sql"
        ),
    },
    Migration {
        version: 15,
        name: "settled audit days",
        statements: include_str!("../migrations/db/0015_settled_audit_days.sql"),
    },
    Migration {
        version: 16,
        name: "stream consumers",
        statements: include_str!("../migrations/db/0016_stream_consumers.sql"),
    },
    Migration {
        version: 17,
        name: "key slots",
        statements: include_str!("../migrations/db/0017_key_slots.sql"),
    },
    Migration {
        version: 18,
        name: "sealed secrets",
        statements: include_str!("../migrations/db/0018_sealed_secrets.sql"),
    },
    Migration {
        version: 19,
        name: "refs written before the transaction",
        // A ref a build before WP-3.6 wrote names no operation, on files as here: an import
        // keeps it so (iteration 03, WP-27.6).
        statements: include_str!("../migrations/db/0019_refs_written_before_the_transaction.sql"),
    },
    Migration {
        version: 20,
        name: "the deployment",
        // The id the Host identity is provisioned and opened under, as a volume's id is on files
        // (iteration 03, WP-28.1): one row, minted once, or written by the import of a volume.
        statements: include_str!("../migrations/db/0020_the_deployment.sql"),
    },
    Migration {
        version: 21,
        name: "an import under way",
        // The import of a volume writes the deployment first, as importing, and clears it last:
        // a start refuses a database an import did not complete (iteration 03, WP-28.1).
        statements: include_str!("../migrations/db/0021_an_import_under_way.sql"),
    },
    Migration {
        version: 22,
        name: "the open task sessions",
        // Every instance's open task sessions, so the clone alarm sees one another instance
        // holds (iteration 03, WP-28.4): a row a session, gone when it closes or past its lease.
        statements: include_str!("../migrations/db/0022_the_open_task_sessions.sql"),
    },
    Migration {
        version: 23,
        name: "the deployment's claim",
        // Whether the deployment has claimed a bucket prefix (BUG-0483): a deployment kept from a
        // build before is taken to have, as it served on its prefix; one minted from here has
        // not until its first claim, so a refused claim is refused again at every start.
        statements: include_str!("../migrations/db/0023_the_deployment_s_claim.sql"),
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
        statements: include_str!(
            "../migrations/db/0024_the_authority_plane_by_tenant_its_rights_and_its.sql"
        ),
    },
    Migration {
        version: 25,
        name: "the moves of data planes and the authority plane's security_seq",
        // Two more tables of the Authority Plane's state (`req1-iam-community.md` Moving a Data
        // Plane to another cluster, Restore and clone): the moves a removed Control Plane
        // destination records, and the space's `security_seq` until the Host keeps its row.
        statements: include_str!(
            "../migrations/db/0025_the_moves_of_data_planes_and_the_authority_plane.sql"
        ),
    },
    Migration {
        version: 26,
        name: "the authority plane's published authorities and its dual control plans",
        // Two more tables of the Authority Plane's state (`req1-iam-community.md` Who the server
        // is, Trust the CA at the Authority Plane, Who): the one authorities' document every
        // replica serves, signed under its row, and the plans `operations.dual_control` holds
        // until a second principal approves them.
        statements: include_str!(
            "../migrations/db/0026_the_authority_plane_s_published_authorities_and.sql"
        ),
    },
    Migration {
        version: 27,
        name: "the authority plane's revocations and each token's certificate serial",
        // `req1-iam-community.md` Revocation: the Hosts revoked and the keys denied, a table of the
        // Authority Plane's state, and the serial of the certificate each token was obtained with,
        // which its authority's CRL names.
        statements: include_str!(
            "../migrations/db/0027_the_authority_plane_s_revocations_and_each_token.sql"
        ),
    },
    Migration {
        version: 28,
        name: "zones by tenant and the tenants' fences",
        // A zone carries the tenant it was created under (`req1-iam-community.md`, Partitions and
        // tenants); every zone before it is `application`'s, as the specification moves them. A
        // tenant's fence on the Control Plane is one record a tenant, read in each call's
        // transaction, and a replica's last mirror round one record a replica (Tenants).
        statements: include_str!(
            "../migrations/db/0028_zones_by_tenant_and_the_tenants_fences.sql"
        ),
    },
    Migration {
        version: 29,
        name: "deleted tenants and the tenant of every tombstone",
        // `gc tenant run` leaves a tenant's tombstone in the catalog, which refuses every zone
        // created under it (`tenant_deleted`) and keeps the fence's last generation and every
        // participant's record; a deleted zone or ledger names its tenant, so the tenant's
        // deletion finds what it left (`req1-iam-community.md`, Tenants on the volume).
        statements: include_str!("../migrations/db/0029_deleted_tenants_and_tombstones.sql"),
    },
    Migration {
        version: 30,
        name: "zone names unique within their tenant",
        // A zone's name is unique within its owner, its tenant (`req1-iam-community.md`,
        // Management APIs), so no tenant learns another's zone names: the unique key moves from
        // the name to the tenant and the name, and the marks of zone names and ledger paths, the
        // revisions a name reached, are kept by tenant, each mark of today under the tenant of the
        // zone that holds the name, `application` when none does.
        statements: include_str!("../migrations/db/0030_zone_names_unique_within_their_tenant.sql"),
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
        statements: include_str!(
            "../migrations/db/0031_the_host_s_shared_state_its_spaces_its_platform.sql"
        ),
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
        statements: include_str!(
            "../migrations/db/0032_the_control_plane_s_stores_by_space_and_tenant.sql"
        ),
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
        statements: include_str!(
            "../migrations/db/0033_authority_plane_and_audit_trails_by_space.sql"
        ),
    },
    Migration {
        version: 34,
        name: "the host's restore marker, and the SPIFFE ID a token was issued for",
        // The restore marker a volume keeps as `host/RESTORE`, one row of the Host's shared
        // state written under its lease (`req1-iam-community.md` Restore and clone, One semantics
        // on both backends); and beside each token the SPIFFE ID of the X.509-SVID it was obtained
        // with, so a change of an authority's rules revokes only the tokens whose SPIFFE ID now
        // maps elsewhere (Trust the CA at the Authority Plane, Revocation).
        statements: include_str!("../migrations/db/0034_host_restore_marker_and_spiffe_id.sql"),
    },
    Migration {
        version: 35,
        name: "the audit plane's trails, quarantine, contacts and registrations",
        // The Audit Plane on `postgresql-s3` (`req1-iam-community.md` Audit Plane, Storage;
        // Tenants on the volume, Every backend): each row keyed by the Audit Plane's space, a
        // trail's rows by its tenant too; a record's bytes in its row, committed with the head of
        // the trail it moves.
        statements: include_str!(
            "../migrations/db/0035_the_audit_plane_s_trails_quarantine_contacts_and.sql"
        ),
    },
    Migration {
        version: 36,
        name: "the inventory plane's hosts",
        // What a volume keeps under `spaces/<plane_id>/data/hosts/<host_id>/`
        // (`req1-iam-community.md` Tenants on the volume, the Inventory Plane's row): each Host's
        // last report, its contact and its history, a row a Host of the Inventory Plane's space,
        // never under a tenant, since a report is infrastructure.
        statements: include_str!("../migrations/db/0036_the_inventory_plane_s_hosts.sql"),
    },
    Migration {
        version: 37,
        name: "the registrations: each coordinating space's registry, and the host's own side",
        // What a volume keeps of key registrations (`req1-iam-community.md` Key registration,
        // Instances, One semantics on both backends): a coordinating space's registry, a row by
        // its plane id whose revision fences every write, as `spaces/<plane_id>/members/
        // registrations` is; and the Host's enrollments and registrations by coordinator, one row
        // of the Host's shared state written under its lease, as `host/registered` is.
        statements: include_str!("../migrations/db/0037_coordinating_space_registrations.sql"),
    },
    Migration {
        version: 38,
        name: "the operations of the accounts by tenant",
        // The operation that changed an account is kept with the account's tenant in its key, as a
        // volume keeps it in that tenant's own journal of accounts (`req1-iam-community.md` Tenants
        // on the volume, Every backend: `tenant` beside `plane_id` in the key of every row of tenant
        // data): removing a tenant's rows removes its operations too. Made again, as a first setup
        // holds none (S-001); an operation is still found by its id alone, which recovery reads.
        statements: include_str!(
            "../migrations/db/0038_the_operations_of_the_accounts_by_tenant.sql"
        ),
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
        statements: include_str!(
            "../migrations/db/0039_the_memberships_and_task_sessions_by_space.sql"
        ),
    },
    Migration {
        version: 40,
        name: "each space's secrets by tenant",
        // A space keeps its secrets by tenant, as a volume keeps them under
        // `spaces/<plane_id>/secrets/tenants/<tenant>/` (`req1-iam-community.md` Files on the
        // volume, Secrets; Tenants on the volume, Every backend): a Control Plane's space a zone
        // root per tenant and version, minted once and sealed; a member space the zone keys its
        // Control Plane delivered to it. Made again, as a first setup holds none (S-001).
        statements: include_str!("../migrations/db/0040_each_space_s_secrets_by_tenant.sql"),
    },
    Migration {
        version: 41,
        name: "the backups and their barrier",
        // The Host's application-consistent backups on `postgresql-s3`, as a volume keeps them
        // under `host/backups/` (`req1-iam-community.md` CL Storage backends: backup as on a
        // volume; One semantics on both backends): the barrier, one row every instance's mutation
        // reads in its own transaction, and each backup with its state, the digest of its token,
        // its signed manifest and the inventory the manifest binds.
        statements: include_str!("../migrations/db/0041_the_backups_and_their_barrier.sql"),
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
        statements: include_str!("../migrations/db/0042_the_membership_session_on_tokens.sql"),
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
        statements: include_str!(
            "../migrations/db/0043_audit_plane_live_sessions_and_ship_acks.sql"
        ),
    },
    Migration {
        version: 44,
        name: "the receipt a clone restore spent, and its last step",
        // What a volume keeps as `host/RESTORE-SPENT`, one row of the Host's shared state written
        // under its lease (`req1-iam-community.md` Restore and clone; D-1166): the receipt a
        // `clone` run spent and the last durable step it reached, so a run a crash stopped is
        // completed by the same receipt, and no instance starts before.
        statements: include_str!("../migrations/db/0044_clone_restore_spent_receipt.sql"),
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
