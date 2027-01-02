// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's application-consistent backups on `postgresql-s3` (`req1-iam-community.md` CL
//! Storage backends: "Backup, restore, clone and reconciliation on these backends as on a
//! volume"; One semantics on both backends), with the same observable semantics as a volume's
//! (`permguard_host::operations::backup`).
//!
//! ```text
//! prepare   barrier raised on the database: every instance's new mutations refused, those in
//!           flight ended ─▶ the rows and the objects inventoried ─▶ `host.backup.prepared`: the
//!           manifest signed under `host.operations`, kept with the inventory and the token's
//!           digest, the barrier bound to it ─▶ the token, once
//! (the database's and the bucket's own mechanisms take the snapshot, bound to the token)
//! finalize  token + snapshot id ─▶ `host.backup.finalized`, the barrier lowered
//! abort     token, or the barrier's expiry ─▶ `host.backup.aborted`, the barrier lowered
//! ```
//!
//! | On a volume                                  | Here                                                 |
//! | -------------------------------------------- | ---------------------------------------------------- |
//! | the manifest's `volume_id`                   | the deployment's id, which the Host identity's home is |
//! | roots `host`, `operations`, `spaces`         | roots `bucket` and `database`                        |
//! | a file: its path, length and SHA-256         | a row: `database/<table>/<key digest>`, its canonical text's length and SHA-256 |
//! |                                              | an object: `bucket/<key>`, its length; never replaced (decision X112), so its key binds its bytes |
//! | the token's digest in the engine's memory    | in the backup's row: any instance finalizes or aborts it |
//! | a barrier that goes with the process         | a barrier the database keeps until its backup ends or it expires |
//!
//! Every write is one transaction of the database; between two of them a crash leaves a state the
//! next call or start resolves, which the crash points [`CRASH_POINTS`] prove: a barrier raised
//! with no backup expires at its own time, a backup prepared whose token went with the process is
//! aborted once its barrier expires, and an ending committed is the backup's end.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use permguard_core::encoding::hex;
use permguard_host::operations::backup::{
    self, BackupStore, Consistency, Ended, Entry, Listed, Prepared, Refused, Signing,
    SnapshotManifest, Verdict,
};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{
    Applied, Begin, Engine, Failure, MutationError, Outcome,
};
use permguard_host_core::ids::OperationId;
use permguard_host_core::storage::crash::point;
use permguard_postgres as pg;

use permguard_host_postgres::backups::{DATABASE, LEFT_OUT};

use crate::{Connected, Owner, Unpaused};

/// The root of the objects an inventory binds.
pub const BUCKET: &str = "bucket";
/// The roots a manifest of this backend binds, in the order of their paths.
pub const ROOTS: [&str; 2] = [BUCKET, DATABASE];

/// The crash points between the durable steps of a backup, in the order a backup reaches them.
pub const CRASH_POINTS: [&str; 3] = ["backup.barrier_raised", "backup.prepared", "backup.ended"];

/// The Host's tables the barrier does not pause, beside those each owner names of its own
/// ([`Owner::unpaused`]).
///
/// Started: the mutation engine's own log, the prepare's and a cut-off's operations among them, and
/// the audit trails. Refreshed: the clock's high-water mark, an audit trail's head and its days and
/// checkpoints archived, and what the Audit Plane acknowledged of the trails (BUG-0206).
const UNPAUSED: Unpaused = Unpaused {
    started: &[
        "permguard_mutations",
        "permguard_audit_trails",
        "permguard_audit_days",
        "permguard_audit_records",
        "permguard_audit_checkpoints",
        "permguard_audit_doomed",
    ],
    refreshed: &[
        "permguard_clock_marks",
        "permguard_audit_trails",
        "permguard_audit_days",
        "permguard_audit_checkpoints",
        "permguard_shipped",
    ],
    left_out: &LEFT_OUT,
    in_part: &[],
};

/// The tables no inventory binds: the Host's and those each of `owners` leaves out.
fn left_out(owners: &[Owner]) -> Vec<&'static str> {
    std::iter::once(&UNPAUSED)
        .chain(owners.iter().map(|owner| &owner.unpaused))
        .flat_map(|unpaused| unpaused.left_out.iter().copied())
        .collect()
}

/// The table of an item of the root `database`.
fn table_of(path: &str) -> Option<&str> {
    path.strip_prefix(DATABASE)?
        .strip_prefix('/')?
        .split('/')
        .next()
}

fn unavailable(error: impl std::fmt::Display) -> Refused {
    Refused::Unavailable(error.to_string())
}

/// The objects of the bucket's prefix, one item each.
fn objects(connected: &Connected) -> Result<Vec<Entry>, String> {
    Ok(connected
        .bucket
        .list("")
        .map_err(|error| format!("listing the bucket: {error}"))?
        .into_iter()
        .map(|object| Entry {
            digest: Sha256::digest(object.key.as_bytes()).into(),
            path: format!("{BUCKET}/{}", object.key),
            length: object.bytes,
            append: false,
        })
        .collect())
}

/// What the backend holds now below the roots `names`, in path order, but the rows of the tables
/// `left_out`, and how many operations the mutation engine kept.
fn inventory(
    connected: &Connected,
    names: &[&str],
    left_out: &[&str],
) -> Result<(Vec<Entry>, u64), String> {
    let (mut entries, operations) = if names.contains(&DATABASE) {
        permguard_host_postgres::backups::rows(&connected.database, left_out)
            .map_err(|error| error.to_string())?
    } else {
        (Vec::new(), 0)
    };
    if names.contains(&BUCKET) {
        entries.extend(objects(connected)?);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok((entries, operations))
}

/// The Host's backups on `postgresql-s3`, over the engine whose operations hold with their barrier
/// and record them.
#[derive(Clone)]
pub struct SharedBackups {
    inner: Arc<Inner>,
    /// How long a barrier holds at most before it expires and mutations resume.
    lifetime: Duration,
}

struct Inner {
    connected: Connected,
    engine: Arc<dyn Engine>,
    /// The deployment's id, which every manifest names as its volume's.
    deployment: [u8; 16],
    /// The tables no inventory of it binds.
    left_out: Vec<&'static str>,
    /// Whether this instance's timer that aborts an expired barrier runs.
    timer: AtomicBool,
}

impl SharedBackups {
    /// The backups of `connected`, the deployment `deployment` whose tables are the Host's and those
    /// of `owners`, recorded through `engine`.
    pub fn new(
        connected: Connected,
        owners: &[Owner],
        deployment: [u8; 16],
        engine: Arc<dyn Engine>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                connected,
                engine,
                deployment,
                left_out: left_out(owners),
                timer: AtomicBool::new(false),
            }),
            lifetime: backup::LIFETIME,
        }
    }

    /// These backups with barriers lasting `lifetime`: for a test that watches one expire.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }
}

impl Inner {
    fn database(&self) -> &pg::Database {
        &self.connected.database
    }

    /// The inventory, the signed manifest and the backup kept prepared, its barrier bound to it,
    /// in the prepare's operation; answers its id and its manifest.
    fn snapshot(
        &self,
        initiator: Initiator,
        signing: &Signing<'_>,
        token_digest: &[u8; 32],
        now: u64,
    ) -> Result<(OperationId, Vec<u8>, u64), Refused> {
        let (entries, operations) =
            inventory(&self.connected, &ROOTS, &self.left_out).map_err(Refused::Unavailable)?;
        let roots = backup::roots_named(&entries, &ROOTS).map_err(Refused::Unavailable)?;
        let inventory_digest = backup::inventory_digest(&entries).map_err(Refused::Unavailable)?;
        let mut items = Vec::new();
        for entry in &entries {
            items.extend(entry.encode().map_err(Refused::Unavailable)?);
        }
        let answered = self.engine.run(
            Begin {
                domain: backup::DOMAIN,
                operation: backup::PREPARE,
                action: backup::PREPARED_ACTION,
                initiator,
                request: None,
                target: None,
            },
            |applying| {
                let operation_id = applying.operation_id();
                let manifest = SnapshotManifest {
                    operation_id: *operation_id.as_bytes(),
                    volume_id: self.deployment,
                    host_id: signing.host_id,
                    revisions: std::collections::BTreeMap::from([(
                        "mutations".to_owned(),
                        operations,
                    )]),
                    roots: roots.clone(),
                    at: now,
                    inventory_digest,
                    recovery_key_id: signing.recovery_key_id.clone(),
                    encryption_profile: signing.encryption_profile.clone(),
                };
                let signed = backup::sign(signing.ring, &manifest)
                    .map_err(|error| Failure::Refused(Refused::Unavailable(error)))?;
                let unit = applying.unit::<pg::Unit>().ok_or_else(|| {
                    Failure::Refused(unavailable("the prepare is not applied by this backend"))
                })?;
                let written = (|| {
                    if !permguard_host_postgres::backups::bind(unit, operation_id.as_bytes())? {
                        return Ok(false);
                    }
                    permguard_host_postgres::backups::keep(
                        unit,
                        &permguard_host_postgres::backups::Prepared {
                            operation_id: operation_id.as_bytes(),
                            at: now,
                            token_digest,
                            manifest: &signed,
                            inventory: &items,
                        },
                    )?;
                    Ok::<_, pg::SqlError>(true)
                })();
                match written {
                    Ok(true) => Ok(Applied {
                        revision: operations,
                        target: Some(operation_id.to_string()),
                        value: (operation_id.to_string(), signed.clone()),
                    }),
                    // The inventory outlasted the barrier: taken while mutations may have resumed,
                    // the backup is not answered as if it held.
                    Ok(false) => Err(Failure::Refused(unavailable(
                        "the inventory outlasted the barrier: the backup is aborted",
                    ))),
                    Err(error) => Err(Failure::Refused(unavailable(error))),
                }
            },
        );
        match answered {
            Ok(Outcome::Applied((id, manifest)) | Outcome::Replayed((id, manifest))) => Ok((
                backup::parse_operation(&id).ok_or_else(|| unavailable("an operation id"))?,
                manifest,
                operations,
            )),
            Ok(Outcome::Reconciled { .. }) => {
                Err(unavailable("the prepare was reconciled: prepare again"))
            }
            Err(MutationError::Refused(refused)) => Err(refused),
            Err(error) => Err(unavailable(error)),
        }
    }

    /// Ends the backup the token `token` names, or `expired` names once its barrier expired, as
    /// `state`, through the operation `operation`; lowers its barrier. A finalize of a backup a
    /// cut-off spoiled is refused [`Refused::Spoiled`], ending nothing.
    fn end(
        &self,
        initiator: Initiator,
        named: Named,
        (operation, action, state): (&'static str, &'static str, &'static str),
        snapshot_id: Option<&str>,
        now: u64,
    ) -> Result<Ended, Refused> {
        let found = std::cell::Cell::new(None);
        let answered = self.engine.run_checked(
            Begin {
                domain: backup::DOMAIN,
                operation,
                action,
                initiator,
                request: None,
                target: match named {
                    Named::Expired(operation_id) => Some(hex(&operation_id)),
                    Named::Token(_) => None,
                },
            },
            || {
                let held = match named {
                    Named::Token(digest) => self
                        .database()
                        .write(|unit| {
                            permguard_host_postgres::backups::held_by_token(unit, &digest)
                        })
                        .map_err(unavailable)?,
                    Named::Expired(operation_id) => self
                        .database()
                        .write(|unit| {
                            permguard_host_postgres::backups::still_expired(unit, &operation_id)
                        })
                        .map_err(unavailable)?
                        .then_some((operation_id, false)),
                };
                let (operation_id, spoiled) = held.ok_or(Refused::Unknown)?;
                if spoiled && state == backup::FINALIZED {
                    return Err(Refused::Spoiled);
                }
                found.set(Some(operation_id));
                Ok(())
            },
            |applying| {
                let operation_id = found.get().ok_or(Failure::Refused(Refused::Unknown))?;
                let unit = applying.unit::<pg::Unit>().ok_or_else(|| {
                    Failure::Refused(unavailable("the ending is not applied by this backend"))
                })?;
                permguard_host_postgres::backups::end(unit, &operation_id, state, snapshot_id, now)
                    .map_err(|error| Failure::Refused(unavailable(error)))?;
                let revision = permguard_host_postgres::backups::operations(unit)
                    .map_err(|error| Failure::Refused(unavailable(error)))?;
                Ok(Applied {
                    revision,
                    target: Some(hex(&operation_id)),
                    value: (
                        hex(&operation_id),
                        applying.operation_id().to_string(),
                        revision,
                    ),
                })
            },
        );
        let (backup_id, ending, revision) = match answered {
            Ok(Outcome::Applied(value) | Outcome::Replayed(value)) => value,
            Ok(Outcome::Reconciled { .. }) => {
                return Err(unavailable("the ending was reconciled: list the backups"));
            }
            Err(MutationError::Refused(refused)) => return Err(refused),
            Err(error) => return Err(unavailable(error)),
        };
        point("backup.ended");
        Ok(Ended {
            backup: backup::parse_operation(&backup_id)
                .ok_or_else(|| unavailable("a backup id"))?,
            operation_id: backup::parse_operation(&ending)
                .ok_or_else(|| unavailable("an operation id"))?,
            revision,
        })
    }

    /// Aborts every backup still prepared whose barrier no longer holds; answers the last.
    fn expire(&self, now: u64) -> Option<Ended> {
        let expired = match permguard_host_postgres::backups::expired(self.database()) {
            Ok(expired) => expired,
            Err(error) => {
                tracing::warn!(
                    event.name = "host.backup_expiry_unread",
                    component = "host",
                    error = %error,
                    "the backups whose barrier expired could not be read: the next call reads them"
                );
                return None;
            }
        };
        let mut last = None;
        for operation_id in expired {
            match self.end(
                Initiator::System("backup".to_owned()),
                Named::Expired(operation_id),
                (backup::ABORT, backup::ABORTED_ACTION, backup::ABORTED),
                None,
                now,
            ) {
                Ok(ended) => last = Some(ended),
                // Another instance recorded it first.
                Err(Refused::Unknown) => {}
                Err(error) => tracing::warn!(
                    event.name = "host.backup_expiry_unrecorded",
                    component = "host",
                    backup = %hex(&operation_id),
                    error = %error,
                    "a backup whose barrier expired could not be recorded aborted: the next call \
                     records it"
                ),
            }
        }
        last
    }
}

/// What names the backup an ending ends.
#[derive(Clone, Copy)]
enum Named {
    /// The digest of the token its prepare answered.
    Token([u8; 32]),
    /// Its operation, once its barrier expired.
    Expired([u8; 16]),
}

impl BackupStore for SharedBackups {
    fn prepare(
        &self,
        initiator: Initiator,
        signing: &Signing<'_>,
        now: u64,
    ) -> Result<Prepared, Refused> {
        let inner = &self.inner;
        // A barrier past its deadline is recorded aborted before another is raised.
        inner.expire(now);
        let (token, token_digest) = backup::mint_token()?;
        let raised =
            permguard_host_postgres::backups::raise(inner.database(), self.lifetime, backup::DRAIN)
                .map_err(|refused| match refused {
                    permguard_host_postgres::backups::NotRaised::Busy => Refused::Busy,
                    permguard_host_postgres::backups::NotRaised::Unavailable(detail) => {
                        Refused::Unavailable(detail)
                    }
                })?;
        point("backup.barrier_raised");
        let prepared = inner.snapshot(initiator, signing, &token_digest, now);
        let (operation_id, manifest, revision) = match prepared {
            Ok(prepared) => prepared,
            Err(refused) => {
                // Mutations resume at once rather than at the barrier's expiry.
                let _ = permguard_host_postgres::backups::lower_unbound(inner.database());
                return Err(refused);
            }
        };
        point("backup.prepared");
        Ok(Prepared {
            operation_id,
            revision,
            manifest,
            token,
            expires_at: raised.until,
        })
    }

    fn finalize(
        &self,
        initiator: Initiator,
        token: &str,
        snapshot_id: &str,
        now: u64,
    ) -> Result<Ended, Refused> {
        backup::check_snapshot_id(snapshot_id)?;
        let digest = backup::token_digest(token).ok_or(Refused::Unknown)?;
        match self.inner.end(
            initiator.clone(),
            Named::Token(digest),
            (
                backup::FINALIZE,
                backup::FINALIZED_ACTION,
                backup::FINALIZED,
            ),
            Some(snapshot_id),
            now,
        ) {
            // A cut-off that passed the barrier may be in the snapshot or not: the backup is
            // aborted.
            Err(Refused::Spoiled) => {
                self.inner.end(
                    initiator,
                    Named::Token(digest),
                    (backup::ABORT, backup::ABORTED_ACTION, backup::ABORTED),
                    None,
                    now,
                )?;
                Err(Refused::Spoiled)
            }
            ended => ended,
        }
    }

    fn abort(&self, initiator: Initiator, token: &str, now: u64) -> Result<Ended, Refused> {
        let digest = backup::token_digest(token).ok_or(Refused::Unknown)?;
        self.inner.end(
            initiator,
            Named::Token(digest),
            (backup::ABORT, backup::ABORTED_ACTION, backup::ABORTED),
            None,
            now,
        )
    }

    fn expire(&self, now: u64) -> Option<Ended> {
        self.inner.expire(now)
    }

    /// One timer an instance: it sleeps until the barrier the database holds ends, aborts its
    /// backup, and stops when none holds; another instance's timer, or any call, does the same.
    fn watch(&self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> std::io::Result<()> {
        if self.inner.timer.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let inner = Arc::clone(&self.inner);
        let spawned = std::thread::Builder::new()
            .name("backup-barrier".to_owned())
            .spawn(move || {
                loop {
                    while let Ok(Some(held)) =
                        permguard_host_postgres::backups::barrier(inner.database())
                    {
                        let left = held.until.saturating_sub(now());
                        std::thread::sleep(Duration::from_secs(left) + Duration::from_millis(500));
                        inner.expire(now());
                    }
                    inner.expire(now());
                    inner.timer.store(false, Ordering::SeqCst);
                    // A prepare between the last look and the flag: this thread takes it on.
                    let held = permguard_host_postgres::backups::barrier(inner.database())
                        .is_ok_and(|held| held.is_some());
                    if !held || inner.timer.swap(true, Ordering::SeqCst) {
                        break;
                    }
                }
            });
        if spawned.is_err() {
            self.inner.timer.store(false, Ordering::SeqCst);
        }
        spawned.map(|_| ())
    }

    fn list(&self) -> Result<Vec<Listed>, String> {
        let mut listed: Vec<(u64, Listed)> =
            permguard_host_postgres::backups::kept(self.inner.database())
                .map_err(|error| error.to_string())?
                .into_iter()
                .map(|kept| {
                    let read = manifest_of(&kept.manifest);
                    (
                        read.as_ref()
                            .and_then(|manifest| manifest.revisions.get("mutations").copied())
                            .unwrap_or_default(),
                        Listed {
                            operation_id: hex(&kept.operation_id),
                            at: read.as_ref().map_or(kept.at, |manifest| manifest.at),
                            state: kept.state,
                            snapshot_id: kept.snapshot_id,
                            ended_at: kept.ended_at,
                            manifest: Some(kept.manifest),
                        },
                    )
                })
                .collect();
        listed.sort_by(|(left_order, left), (right_order, right)| {
            (right.at, right_order, &right.operation_id).cmp(&(
                left.at,
                left_order,
                &left.operation_id,
            ))
        });
        Ok(listed.into_iter().map(|(_, listed)| listed).collect())
    }
}

/// The manifest an envelope carries, unverified.
fn manifest_of(envelope: &[u8]) -> Option<SnapshotManifest> {
    permguard_objects::cose::Sign1::decode(envelope)
        .ok()
        .and_then(|envelope| SnapshotManifest::decode(envelope.payload_unverified()).ok())
}

/// The snapshot manifest of the barrier a restored backend was snapshotted in (TS-5), as
/// `permguard_host::operations::backup::snapshot_manifest` finds a volume's: the newest backup
/// still prepared in its database, since the snapshot was taken between the prepare and its
/// finalize. Read only and unverified: it tells the restore which recovery key the snapshot was
/// bound to. `None` when the database holds no prepared backup: a snapshot taken without the
/// barrier, crash-consistent only.
pub fn snapshot_manifest(connected: &Connected) -> Result<Option<SnapshotManifest>, String> {
    let mut newest: Option<((u64, u64, String), SnapshotManifest)> = None;
    for kept in permguard_host_postgres::backups::kept(&connected.database)
        .map_err(|error| error.to_string())?
    {
        if kept.state != backup::PREPARED {
            continue;
        }
        let name = hex(&kept.operation_id);
        let envelope = permguard_objects::cose::Sign1::decode(&kept.manifest)
            .map_err(|error| format!("the snapshot manifest of {name}: {error}"))?;
        let manifest = SnapshotManifest::decode(envelope.payload_unverified())
            .map_err(|error| format!("the snapshot manifest of {name}: {error}"))?;
        let order = manifest
            .revisions
            .get("mutations")
            .copied()
            .unwrap_or_default();
        let key = (manifest.at, order, name);
        if newest.as_ref().is_none_or(|(held, _)| key > *held) {
            newest = Some((key, manifest));
        }
    }
    Ok(newest.map(|(_, manifest)| manifest))
}

/// Verifies the backend `connected`, restored from a snapshot, against the manifest `envelope`,
/// offline, as `permguard_host::operations::backup::verify` verifies a volume:
///
/// 1. the keys bundle the operator kept, verified from the identity `pin`; the manifest under its
///    `host.operations` key, for its Host;
/// 2. the deployment the database keeps is the manifest's;
/// 3. the inventory the database keeps of that backup against the manifest's digest and each
///    root's;
/// 4. every row and object: the same, or one a writer the barrier does not pause added or
///    refreshed, which is information.
///
/// A bundle, a signature, a deployment or an inventory that does not verify is refused, never
/// labelled; a row or an object that differs labels the snapshot crash-consistent.
///
/// Every row of the schema is compared, whoever owns its table, but those of the tables that say
/// what runs now; `owners` say which those are, and which tables or rows a writer writes past the
/// barrier, so a row of an owner not given is a difference, never passed over.
pub fn verify(
    connected: &Connected,
    owners: &[Owner],
    envelope: &[u8],
    bundle_manifest: &[u8],
    bundle_items: &[Vec<u8>],
    pin: &str,
) -> Result<Verdict, String> {
    let manifest = backup::verified_manifest(envelope, bundle_manifest, bundle_items, pin)?;
    let deployment = permguard_host_postgres::backups::deployment(&connected.database)
        .map_err(|error| format!("reading the deployment: {error}"))?
        .ok_or("the snapshot's database keeps no deployment")?;
    if deployment != manifest.volume_id {
        return Err("the snapshot is of another deployment than the manifest's".to_owned());
    }
    let bytes =
        permguard_host_postgres::backups::inventory_of(&connected.database, &manifest.operation_id)
            .map_err(|error| format!("reading the inventory: {error}"))?
            .ok_or("the snapshot holds no inventory of the backup the manifest names")?;
    let entries = backup::decode_inventory(&bytes, &ROOTS)?;
    let names = backup::bound(&manifest, &entries, &ROOTS)?;
    let left_out = left_out(owners);
    let (held, _) = inventory(connected, &names, &left_out)?;
    let held: std::collections::BTreeMap<&str, &Entry> = held
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let unpaused = || std::iter::once(&UNPAUSED).chain(owners.iter().map(|owner| &owner.unpaused));
    let may_start = |path: &str| {
        table_of(path).is_some_and(|table| unpaused().any(|held| held.started.contains(&table)))
    };
    let may_refresh = |path: &str| {
        table_of(path).is_some_and(|table| unpaused().any(|held| held.refreshed.contains(&table)))
    };

    // The rows that are not as the manifest has them, of the tables the barrier holds in part: each
    // owner says which of its own were written past it.
    let as_bound: std::collections::BTreeMap<&str, &Entry> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let mut told = std::collections::BTreeSet::new();
    for part in unpaused().flat_map(|held| held.in_part) {
        let below = format!("{DATABASE}/{}/", part.table);
        let keys: Vec<String> = held
            .iter()
            .filter(|(path, found)| as_bound.get(*path).is_none_or(|bound| bound != *found))
            .filter_map(|(path, _)| path.strip_prefix(&below).map(str::to_owned))
            .collect();
        let yes = permguard_host_postgres::backups::rows_told(
            &connected.database,
            part.table,
            &keys,
            &|row| (part.refreshed)(row, manifest.at),
        )
        .map_err(|error| format!("reading `{}`: {error}", part.table))?;
        told.extend(yes.into_iter().map(|key| format!("{below}{key}")));
    }

    let mut differences = Vec::new();
    let mut started = Vec::new();
    let mut refreshed = Vec::new();
    // A server that no longer serves an owner knows none of its tables, so its backup binds the rows
    // an earlier start left in them.
    let binds =
        |entry: &&Entry| table_of(&entry.path).is_none_or(|table| !left_out.contains(&table));
    for entry in entries.iter().filter(binds) {
        match held.get(entry.path.as_str()) {
            None => differences.push(format!("{}: missing", entry.path)),
            Some(found) if found.length == entry.length && found.digest == entry.digest => {}
            Some(_) if may_refresh(&entry.path) || told.contains(&entry.path) => {
                refreshed.push(entry.path.clone());
            }
            Some(found) => differences.push(format!(
                "{}: {} bytes, the manifest's {}{}",
                entry.path,
                found.length,
                entry.length,
                if found.length == entry.length {
                    ", other bytes"
                } else {
                    ""
                }
            )),
        }
    }
    for path in held.keys().filter(|path| !as_bound.contains_key(*path)) {
        // An object no row names does not exist (Storage: an object counts once its row
        // commits); a row a writer outside the barrier added is past the prepare.
        if path.starts_with(&format!("{BUCKET}/")) || may_start(path) {
            started.push((*path).to_owned());
        } else if told.contains(*path) {
            refreshed.push((*path).to_owned());
        } else {
            differences.push(format!("{path}: not in the manifest"));
        }
    }
    differences.sort();
    Ok(Verdict {
        manifest,
        consistency: if differences.is_empty() {
            Consistency::ApplicationConsistent
        } else {
            Consistency::CrashConsistent(differences)
        },
        grown: Vec::new(),
        started,
        refreshed,
    })
}
