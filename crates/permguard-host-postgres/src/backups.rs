// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's application-consistent backups on PostgreSQL (`req1-iam-community.md` CL Storage
//! backends: backup as on a volume; One semantics on both backends): the barrier every instance's
//! mutation holds with, the rows a manifest binds, and the backups as a volume keeps them under
//! `host/backups/`.
//!
//! | On a volume                                    | Here                                              |
//! | ---------------------------------------------- | ------------------------------------------------- |
//! | the barrier, held in the engine's memory       | `permguard_backup_barrier`, one row, read by every mutation of every instance in its own transaction |
//! | the operations in flight, waited for           | the advisory scope [`SCOPE`]: a mutation holds it shared for its transaction, a raise alone |
//! | a barrier that goes with the process           | a barrier that expires at its own time: the Host's, not one instance's |
//! | every file below `host`, `operations`, `spaces` | every row of every table but those left out, [`LEFT_OUT`] and each owner's, one item each, its key's and its text's digests |
//! | `host/backups/<operation>/`                    | `permguard_backups`, a row a backup             |
//!
//! A raise takes the scope alone, waiting for the mutations in flight to end, and records the
//! barrier until its lifetime ends; a mutation that finds the scope taken, or the barrier held,
//! is refused before it writes anything, but one that cuts a credential off, which never waits:
//! it passes and marks the barrier spoiled, as the file engine does (BUG-0389).

use std::time::Duration;

use permguard_host::operations::backup::Entry;
use permguard_host::operations::mutation::{
    BARRIER_DOMAIN, BARRIER_OPERATIONS, Begin, CUT_OFF_OPERATIONS,
};

use permguard_postgres::database::{Database, DbError, SqlError, Unit, scope_key};

/// The advisory scope of the barrier: every mutation holds it shared for its transaction, a raise
/// alone while it waits for them.
pub const SCOPE: &str = "backup barrier";

/// The root of the rows an inventory binds.
pub const DATABASE: &str = "database";

/// The tables of the Host no inventory binds: the backups and their barrier, as a volume's
/// inventory leaves `host/backups/` out, and the leases, which say who holds a scope of work, not
/// what it holds, as a volume's `LOCK` files.
pub const LEFT_OUT: [&str; 3] = [
    "permguard_backup_barrier",
    "permguard_backups",
    "permguard_leases",
];

/// What refuses a mutation while a backup is prepared.
pub const HELD: &str =
    "a backup is being prepared: mutations resume when it is finalized or aborted";

/// Whether `begin` may run now, read in its transaction `unit` before it writes anything: `None`
/// when it may, the refusal when a barrier holds. The backup's own operations pass; one that cuts
/// a credential off passes too, and spoils the barrier.
pub(crate) fn admit(unit: &Unit, begin: &Begin) -> Result<Option<&'static str>, SqlError> {
    if begin.domain == BARRIER_DOMAIN && BARRIER_OPERATIONS.contains(&begin.operation) {
        return Ok(None);
    }
    let shared: bool = unit
        .query_one(
            &format!(
                "SELECT pg_try_advisory_xact_lock_shared({})",
                scope_key("$1")
            ),
            &[&SCOPE],
        )?
        .get(0);
    // Read under a row lock, so a raise committed after this transaction's snapshot is a
    // conflict that runs the mutation again, never a barrier it did not see.
    let held = shared
        && unit
            .query_one(
                "SELECT held_until IS NOT NULL AND held_until > now()
                 FROM permguard_backup_barrier FOR SHARE",
                &[],
            )?
            .get::<_, bool>(0);
    if shared && !held {
        return Ok(None);
    }
    if CUT_OFF_OPERATIONS.contains(&begin.operation) {
        // Marked at this instant of the database's clock, after the raise asked for the scope:
        // the barrier raised then is spoiled.
        unit.execute(
            "UPDATE permguard_backup_barrier SET spoiled_at = clock_timestamp()",
            &[],
        )?;
        return Ok(None);
    }
    Ok(Some(HELD))
}

/// The barrier as it stands: its backup, once a prepare bound it, and until when it holds, in
/// seconds; `None` when none holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Barrier {
    pub operation_id: Option<[u8; 16]>,
    pub until: u64,
}

/// The barrier that holds now, if one does.
pub fn barrier(database: &Database) -> Result<Option<Barrier>, DbError> {
    let row = database.write(|unit| {
        unit.query_opt(
            "SELECT operation_id, extract(epoch FROM held_until)::bigint
             FROM permguard_backup_barrier
             WHERE held_until IS NOT NULL AND held_until > now()",
            &[],
        )
    })?;
    row.map(|row| {
        let operation_id: Option<Vec<u8>> = row.get(0);
        let until: i64 = row.get(1);
        Ok(Barrier {
            operation_id: operation_id.map(sixteen).transpose()?,
            until: u64::try_from(until).unwrap_or(0),
        })
    })
    .transpose()
}

fn sixteen(bytes: Vec<u8>) -> Result<[u8; 16], DbError> {
    bytes
        .try_into()
        .map_err(|_| DbError::Unavailable("an operation id that is not 16 bytes".to_owned()))
}

/// Why a raise did not hold the barrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRaised {
    /// Another backup holds it.
    Busy,
    /// The mutations in flight did not end in time, or the database did not answer.
    Unavailable(String),
}

/// A barrier raised, until when it holds, in seconds of the database's clock. The instant the
/// raise asked for it is kept beside it: a cut-off marked at or after it spoils it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raised {
    pub until: u64,
}

/// Raises the barrier for `lifetime` (WP-7.8): refused while another holds it; then the scope
/// taken alone, which waits at most `drain` for the mutations of every instance that hold it
/// shared to end, while every new one is refused; then the barrier recorded, and the scope let
/// go. A raise left without its backup expires at its own time.
pub fn raise(
    database: &Database,
    lifetime: Duration,
    drain: Duration,
) -> Result<Raised, NotRaised> {
    permguard_postgres::database::blocking(|| raise_here(database, lifetime, drain))
}

fn raise_here(
    database: &Database,
    lifetime: Duration,
    drain: Duration,
) -> Result<Raised, NotRaised> {
    let unavailable = |error: DbError| NotRaised::Unavailable(error.to_string());
    if barrier(database).map_err(unavailable)?.is_some() {
        return Err(NotRaised::Busy);
    }
    // The instant of the ask, on the database's clock: a cut-off that finds the scope taken from
    // here marks a later one.
    let asked: std::time::SystemTime = database
        .write(|unit| Ok(unit.query_one("SELECT clock_timestamp()", &[])?.get(0)))
        .map_err(unavailable)?;
    let hold = database
        .hold_for(SCOPE, drain)
        .map_err(|error| match error {
            DbError::Unavailable(_) => NotRaised::Unavailable(format!(
                "operations were still running after {}s: the barrier is lowered",
                drain.as_secs()
            )),
            other => unavailable(other),
        })?;
    let seconds = lifetime.as_secs_f64();
    let raised = database
        .write(|unit| {
            unit.query_opt(
                "UPDATE permguard_backup_barrier
                 SET operation_id = NULL, raised_at = $1,
                     held_until = now() + make_interval(secs => $2)
                 WHERE held_until IS NULL OR held_until <= now()
                 RETURNING extract(epoch FROM held_until)::bigint",
                &[&asked, &seconds],
            )
        })
        .map_err(unavailable)?;
    drop(hold);
    match raised {
        Some(row) => Ok(Raised {
            until: u64::try_from(row.get::<_, i64>(0)).unwrap_or(0),
        }),
        None => Err(NotRaised::Busy),
    }
}

/// Binds the barrier raised last to the backup `operation_id`, in the prepare's transaction
/// `unit`: `false` when it no longer holds, the inventory having outlasted it, or another holds.
pub fn bind(unit: &Unit, operation_id: &[u8; 16]) -> Result<bool, SqlError> {
    Ok(unit.execute(
        "UPDATE permguard_backup_barrier SET operation_id = $1
         WHERE operation_id IS NULL AND held_until IS NOT NULL AND held_until > now()",
        &[&operation_id.as_slice()],
    )? == 1)
}

/// Lowers the barrier a raise left unbound, when its prepare was refused: mutations resume at once
/// rather than at its expiry.
pub fn lower_unbound(database: &Database) -> Result<(), DbError> {
    database.write(|unit| {
        unit.execute(
            "UPDATE permguard_backup_barrier SET held_until = NULL WHERE operation_id IS NULL",
            &[],
        )
    })?;
    Ok(())
}

/// Lowers whatever barrier the database holds: what a restore does to the one the snapshot was
/// taken in, which no instance of the restored Host prepared.
pub fn lower_any(database: &Database) -> Result<(), DbError> {
    database.write(|unit| {
        unit.execute(
            "UPDATE permguard_backup_barrier SET held_until = NULL WHERE held_until IS NOT NULL",
            &[],
        )
    })?;
    Ok(())
}

/// A backup as the database keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub operation_id: [u8; 16],
    pub state: String,
    pub at: u64,
    pub ended_at: Option<u64>,
    pub snapshot_id: Option<String>,
    pub manifest: Vec<u8>,
}

/// What a prepare keeps of its backup, in its transaction `unit`.
pub struct Prepared<'a> {
    pub operation_id: &'a [u8; 16],
    pub at: u64,
    pub token_digest: &'a [u8; 32],
    pub manifest: &'a [u8],
    pub inventory: &'a [u8],
}

/// Keeps the backup `prepared` describes, `prepared`, in its transaction `unit`.
pub fn keep(unit: &Unit, prepared: &Prepared<'_>) -> Result<(), SqlError> {
    let at = i64::try_from(prepared.at).unwrap_or(i64::MAX);
    unit.execute(
        "INSERT INTO permguard_backups
             (operation_id, state, at, token_digest, manifest, inventory)
         VALUES ($1, 'prepared', $2, $3, $4, $5)",
        &[
            &prepared.operation_id.as_slice(),
            &at,
            &prepared.token_digest.as_slice(),
            &prepared.manifest,
            &prepared.inventory,
        ],
    )?;
    Ok(())
}

/// The backup still prepared whose barrier holds now and whose token has the digest
/// `token_digest`, read in `unit` under the barrier's row lock: its operation id, and whether a
/// cut-off spoiled its barrier.
pub fn held_by_token(
    unit: &Unit,
    token_digest: &[u8; 32],
) -> Result<Option<([u8; 16], bool)>, SqlError> {
    let row = unit.query_opt(
        "SELECT b.operation_id, COALESCE(g.spoiled_at >= g.raised_at, false)
         FROM permguard_backups b
         JOIN permguard_backup_barrier g ON g.operation_id = b.operation_id
         WHERE b.token_digest = $1 AND b.state = 'prepared'
           AND g.held_until IS NOT NULL AND g.held_until > now()
         FOR SHARE OF g",
        &[&token_digest.as_slice()],
    )?;
    Ok(row.and_then(|row| {
        let operation_id: Vec<u8> = row.get(0);
        Some((operation_id.try_into().ok()?, row.get(1)))
    }))
}

/// The backups still prepared whose barrier no longer holds: expired, lowered by a restore, or
/// raised for another since.
pub fn expired(database: &Database) -> Result<Vec<[u8; 16]>, DbError> {
    let rows = database.write(|unit| {
        unit.query(
            "SELECT b.operation_id FROM permguard_backups b
             WHERE b.state = 'prepared' AND NOT EXISTS (
                 SELECT 1 FROM permguard_backup_barrier g
                 WHERE g.operation_id = b.operation_id
                   AND g.held_until IS NOT NULL AND g.held_until > now())
             ORDER BY b.at, b.operation_id",
            &[],
        )
    })?;
    rows.into_iter().map(|row| sixteen(row.get(0))).collect()
}

/// Whether the backup `operation_id` is still prepared with no barrier holding for it, read in
/// `unit`: what an expiry checks before it records the backup aborted.
pub fn still_expired(unit: &Unit, operation_id: &[u8; 16]) -> Result<bool, SqlError> {
    Ok(unit
        .query_one(
            "SELECT EXISTS (
                 SELECT 1 FROM permguard_backups b
                 WHERE b.operation_id = $1 AND b.state = 'prepared' AND NOT EXISTS (
                     SELECT 1 FROM permguard_backup_barrier g
                     WHERE g.operation_id = b.operation_id
                       AND g.held_until IS NOT NULL AND g.held_until > now()))",
            &[&operation_id.as_slice()],
        )?
        .get(0))
}

/// Ends the backup `operation_id` as `state`, binding `snapshot_id` when finalized, and lowers its
/// barrier, in the ending's transaction `unit`.
pub fn end(
    unit: &Unit,
    operation_id: &[u8; 16],
    state: &str,
    snapshot_id: Option<&str>,
    at: u64,
) -> Result<(), SqlError> {
    let at = i64::try_from(at).unwrap_or(i64::MAX);
    unit.execute(
        "UPDATE permguard_backups SET state = $2, snapshot_id = $3, ended_at = $4
         WHERE operation_id = $1 AND state = 'prepared'",
        &[&operation_id.as_slice(), &state, &snapshot_id, &at],
    )?;
    unit.execute(
        "UPDATE permguard_backup_barrier SET held_until = NULL WHERE operation_id = $1",
        &[&operation_id.as_slice()],
    )?;
    Ok(())
}

/// Every backup the database keeps.
pub fn kept(database: &Database) -> Result<Vec<Kept>, DbError> {
    let rows = database.write(|unit| {
        unit.query(
            "SELECT operation_id, state, at, ended_at, snapshot_id, manifest FROM permguard_backups",
            &[],
        )
    })?;
    rows.into_iter()
        .map(|row| {
            let (at, ended_at): (i64, Option<i64>) = (row.get(2), row.get(3));
            Ok(Kept {
                operation_id: sixteen(row.get(0))?,
                state: row.get(1),
                at: u64::try_from(at).unwrap_or(0),
                ended_at: ended_at.and_then(|at| u64::try_from(at).ok()),
                snapshot_id: row.get(4),
                manifest: row.get(5),
            })
        })
        .collect()
}

/// The inventory the backup `operation_id` bound, as its prepare kept it.
pub fn inventory_of(
    database: &Database,
    operation_id: &[u8; 16],
) -> Result<Option<Vec<u8>>, DbError> {
    database.write(|unit| {
        Ok(unit
            .query_opt(
                "SELECT inventory FROM permguard_backups WHERE operation_id = $1",
                &[&operation_id.as_slice()],
            )?
            .map(|row| row.get(0)))
    })
}

/// The id of the deployment the database keeps, read only: `None` when it keeps none.
pub fn deployment(database: &Database) -> Result<Option<[u8; 16]>, DbError> {
    let id: Option<Vec<u8>> = database.write(|unit| {
        Ok(unit
            .query_opt("SELECT id FROM permguard_deployment", &[])?
            .map(|row| row.get(0)))
    })?;
    id.map(sixteen).transpose()
}

/// What makes any session read the text of a row alike: UTC and ISO 8601.
const READ_ALIKE: &str = "SET LOCAL TimeZone = 'UTC'; SET LOCAL IntervalStyle = 'iso_8601'";

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The expression of the key an item names a row `t` of `table` by.
fn key_of(unit: &Unit, table: &str) -> Result<String, SqlError> {
    let columns: Vec<String> = unit
        .query(
            "SELECT a.attname::text FROM pg_index i
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
             WHERE i.indrelid = (quote_ident(current_schema()) || '.' || quote_ident($1))::regclass
               AND i.indisprimary
             ORDER BY array_position(i.indkey::smallint[], a.attnum)",
            &[&table],
        )?
        .iter()
        .map(|row| format!("t.{}", quoted(&row.get::<_, String>(0))))
        .collect();
    let text = if columns.is_empty() {
        "to_jsonb(t)::text".to_owned()
    } else {
        format!("jsonb_build_array({})::text", columns.join(", "))
    };
    Ok(format!("encode(sha256(convert_to({text}, 'UTF8')), 'hex')"))
}

/// Those of the items `keys` of `table`, each named as [`rows`] names it, whose row `told` says yes
/// to. The rows are read one at a time.
pub fn rows_told(
    database: &Database,
    table: &str,
    keys: &[String],
    told: &dyn Fn(&permguard_postgres::Row) -> bool,
) -> Result<Vec<String>, DbError> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    database.write(|unit| {
        unit.batch_execute(READ_ALIKE)?;
        let (quoted, key) = (quoted(table), key_of(unit, table)?);
        // Joined, and not `= ANY`: a PostgreSQL before 14 compares each row with every key.
        let found = unit.query(
            &format!(
                "SELECT named.key, t.ctid::text FROM {quoted} t
                 JOIN (SELECT DISTINCT unnest($1::text[]) AS key) AS named ON {key} = named.key"
            ),
            &[&keys],
        )?;
        let mut yes = Vec::new();
        for row in &found {
            let (key, at): (String, String) = (row.get(0), row.get(1));
            let held = unit.query_opt(
                &format!("SELECT * FROM {quoted} WHERE ctid = $1::text::tid"),
                &[&at],
            )?;
            if held.as_ref().is_some_and(told) {
                yes.push(key);
            }
        }
        Ok(yes)
    })
}

/// Every row of the database an inventory binds, as of one transaction, and how many operations
/// the mutation engine kept then: one item a row, `database/<table>/<key>`, `<key>` the SHA-256
/// of the row's primary key in its canonical JSON text, or of the whole row for a table that has
/// none, the item's length and digest those of the row's canonical JSON text. The text is the
/// database's own, `to_jsonb`, read in UTC and ISO 8601 so that any session reads it alike. The
/// tables `left_out` are not read: [`LEFT_OUT`], and what each owner leaves out.
pub fn rows(database: &Database, left_out: &[&str]) -> Result<(Vec<Entry>, u64), DbError> {
    database.write(|unit| {
        unit.batch_execute(READ_ALIKE)?;
        let tables: Vec<String> = unit
            .query(
                "SELECT table_name::text FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
                 ORDER BY table_name",
                &[],
            )?
            .iter()
            .map(|row| row.get(0))
            .filter(|table: &String| !left_out.contains(&table.as_str()))
            .collect();
        let mut entries = Vec::new();
        for table in &tables {
            let (quoted, key) = (quoted(table), key_of(unit, table)?);
            for row in unit.query(
                &format!(
                    "SELECT {key},
                            octet_length(convert_to(to_jsonb(t)::text, 'UTF8'))::bigint,
                            sha256(convert_to(to_jsonb(t)::text, 'UTF8'))
                     FROM {quoted} t"
                ),
                &[],
            )? {
                let (key, length, digest): (String, i64, Vec<u8>) =
                    (row.get(0), row.get(1), row.get(2));
                entries.push(Entry {
                    path: format!("{DATABASE}/{table}/{key}"),
                    length: u64::try_from(length).unwrap_or(0),
                    digest: digest.try_into().unwrap_or([0; 32]),
                    append: false,
                });
            }
        }
        Ok((entries, operations(unit)?))
    })
}

/// How many operations the mutation engine kept, read in `unit`: the order a backup's manifest
/// names, as a volume's names its transaction's next intent.
pub fn operations(unit: &Unit) -> Result<u64, SqlError> {
    let kept: i64 = unit
        .query_one("SELECT count(*) FROM permguard_mutations", &[])?
        .get(0);
    Ok(u64::try_from(kept).unwrap_or(0))
}
