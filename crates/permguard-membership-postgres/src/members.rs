// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`MemberStore`]: a space's side of its memberships, on the Host of
//! one database (`req1-iam-community.md` Host Space Capabilities, Membership sides; CL Storage
//! backends: `plane_id` in every key of a membership).
//!
//! | Record     | Kept in                                                                    |
//! | ---------- | -------------------------------------------------------------------------- |
//! | entry      | `permguard_member_entries`, a row a space and sequence                     |
//! | view       | `permguard_member_views`: the summary and the manifests                    |
//! | document   | `permguard_member_documents`, a row a document, keyed by what names it     |
//!
//! Every row names the space it is of first, `plane_id`: two spaces of one Host keep their sides
//! apart, and one never reads, lists or changes the other's.
//!
//! An entry is the one after the last by the table's key: of the transitions that arrive
//! together, on any instance, one row is written and the others learn the memberships moved. A
//! document changed in place is written only where it still is what the change was given, so a
//! change is one step for every other writer of the document, alone or inside an operation.

use std::cell::RefCell;

use permguard_core::encoding::hex;
use permguard_host::membership::MembershipError;
use permguard_host::membership::store::{Change, Doc, Listed, Listing, MemberStore};
use permguard_host_core::ids::PlaneId;
use permguard_objects::cbor::{self, Value};

use permguard_postgres::Row;
use permguard_postgres::database::{Database, DbError, Failure, Unit, scope_key};

/// A database that did not answer, or answered what this store cannot read, as the contract
/// says it: the orphan rule keeps a `From` here, since neither type is this crate's.
fn unanswered(error: DbError) -> MembershipError {
    MembershipError::Storage(error.to_string())
}

type Step<T> = Result<T, Failure<MembershipError>>;

/// One space's side of its memberships, in one database.
#[derive(Debug, Clone)]
pub struct PostgresMembers {
    database: Database,
    /// The space whose side this is: every row read and written names it.
    plane_id: PlaneId,
    /// How long an identity reset waits to fence the memberships: [`FENCE_WAIT`].
    fence_wait: std::time::Duration,
}

/// What names a document: its kind, the membership or the operation it is of, and up to two
/// names within it. A part a kind does not have is empty.
struct Key<'a> {
    kind: &'static str,
    owner: &'a [u8; 16],
    scope: &'a str,
    name: String,
}

fn key<'a>(doc: &Doc<'a>) -> Key<'a> {
    let plain = |kind, owner, scope| Key {
        kind,
        owner,
        scope,
        name: String::new(),
    };
    match *doc {
        Doc::Lease { membership, task } => plain("lease", membership, task),
        Doc::Progress { membership, task } => plain("progress", membership, task),
        Doc::Session { membership, task } => plain("session", membership, task),
        Doc::ZoneReceipt {
            membership,
            task,
            resource,
        } => Key {
            kind: ZONE_RECEIPT,
            owner: membership,
            scope: task,
            name: resource.to_owned(),
        },
        Doc::ReplaySlot {
            membership,
            task,
            slot,
        } => Key {
            kind: REPLAY_SLOT,
            owner: membership,
            scope: task,
            name: slot.to_string(),
        },
        Doc::Verification { membership } => plain("verification", membership, ""),
        Doc::VerificationResult { operation } => plain("verification_result", operation, ""),
    }
}

/// The document a row names by its columns: `None` for one this build writes no such row of.
fn named<'a>(kind: &str, owner: &'a [u8; 16], scope: &'a str, name: &'a str) -> Option<Doc<'a>> {
    let doc = match kind {
        "lease" => Doc::Lease {
            membership: owner,
            task: scope,
        },
        "progress" => Doc::Progress {
            membership: owner,
            task: scope,
        },
        "session" => Doc::Session {
            membership: owner,
            task: scope,
        },
        ZONE_RECEIPT => Doc::ZoneReceipt {
            membership: owner,
            task: scope,
            resource: name,
        },
        REPLAY_SLOT => Doc::ReplaySlot {
            membership: owner,
            task: scope,
            slot: name.parse().ok()?,
        },
        "verification" => Doc::Verification { membership: owner },
        "verification_result" => Doc::VerificationResult { operation: owner },
        _ => return None,
    };
    let key = key(&doc);
    (key.scope == scope && key.name == name).then_some(doc)
}

/// Whether `row` of `permguard_member_documents` is a later state of a document a backup's barrier
/// does not hold ([`Doc::refreshed_as`]).
pub(crate) fn refreshed(row: &Row, _prepared: u64) -> bool {
    let read = || -> Option<bool> {
        let owner: [u8; 16] = row.try_get::<_, Vec<u8>>("owner").ok()?.try_into().ok()?;
        let (kind, scope, name): (String, String, String) = (
            row.try_get("kind").ok()?,
            row.try_get("scope").ok()?,
            row.try_get("name").ok()?,
        );
        let record: Vec<u8> = row.try_get("record").ok()?;
        Some(named(&kind, &owner, &scope, &name)?.refreshed_as(&record))
    };
    read().unwrap_or(false)
}

/// How many times a change is asked again on a document another writer moved under it.
const CHANGES: usize = 16;

const ZONE_RECEIPT: &str = "zone_receipt";
const REPLAY_SLOT: &str = "replay_slot";

fn number(value: u64) -> Step<i64> {
    i64::try_from(value).map_err(|_| {
        Failure::Refused(MembershipError::Invalid(
            "a number past what the store keeps".to_owned(),
        ))
    })
}

fn held(unit: &Unit, space: &[u8], key: &Key<'_>) -> Step<Option<Vec<u8>>> {
    Ok(unit
        .query_opt(
            "SELECT record FROM permguard_member_documents
             WHERE plane_id = $1 AND kind = $2 AND owner = $3 AND scope = $4 AND name = $5",
            &[
                &space,
                &key.kind,
                &key.owner.as_slice(),
                &key.scope,
                &key.name,
            ],
        )?
        .map(|row| row.get(0)))
}

fn kept(unit: &Unit, space: &[u8], key: &Key<'_>, bytes: &[u8]) -> Step<()> {
    unit.execute(
        "INSERT INTO permguard_member_documents (plane_id, kind, owner, scope, name, record)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (plane_id, kind, owner, scope, name) DO UPDATE SET record = EXCLUDED.record",
        &[
            &space,
            &key.kind,
            &key.owner.as_slice(),
            &key.scope,
            &key.name,
            &bytes,
        ],
    )?;
    Ok(())
}

impl PostgresMembers {
    /// The side of the space `plane_id` of its memberships in `database`, whose schema is this
    /// build's.
    pub fn new(database: Database, plane_id: PlaneId) -> Self {
        Self {
            database,
            plane_id,
            fence_wait: FENCE_WAIT,
        }
    }

    /// The scope of this side's fence.
    fn fence(&self) -> String {
        fence_scope(self.plane_id)
    }

    /// The plane id every row of this side names.
    fn space(&self) -> &[u8] {
        self.plane_id.as_bytes().as_slice()
    }

    /// These memberships, an identity reset waiting `wait` at most to fence them: what a test
    /// that waits on a fence held elsewhere bounds.
    #[must_use]
    pub fn with_fence_wait(mut self, wait: std::time::Duration) -> Self {
        self.fence_wait = wait;
        self
    }

    fn unit<T>(&self, work: impl Fn(&Unit) -> Step<T>) -> Result<T, MembershipError> {
        self.database.transaction(work).map_err(unanswered)?
    }

    fn view(&self, kind: &str, name: &str, bytes: &[u8]) -> Result<(), MembershipError> {
        let space = self.space();
        self.unit(|unit| {
            unit.execute(
                "INSERT INTO permguard_member_views (plane_id, kind, name, record)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (plane_id, kind, name) DO UPDATE SET record = EXCLUDED.record",
                &[&space, &kind, &name, &bytes],
            )?;
            Ok(())
        })
    }
}

/// The scope every instance's change of the memberships takes shared, and an identity reset takes
/// alone (iteration 03, X171), followed by the plane id of the side it fences.
pub const FENCE: &str = "permguard/membership/fence";
/// The scope of the fence of the side of the space `plane_id`: each space fenced on its own, so a
/// reset fences every side of its Host one after the other.
pub fn fence_scope(plane_id: PlaneId) -> String {
    format!("{FENCE}/{plane_id}")
}

/// How long a reset waits for the changes under way, and for a reset before it, by default.
pub const FENCE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The fence of an identity reset, held on a connection of its own.
struct Fenced(permguard_postgres::database::Hold);

impl permguard_host::membership::store::Fence for Fenced {
    fn held(&self) -> bool {
        self.0.held()
    }
}

impl MemberStore for PostgresMembers {
    fn shared(&self) -> bool {
        true
    }

    fn fence_all(
        &self,
    ) -> Result<Option<Box<dyn permguard_host::membership::store::Fence>>, MembershipError> {
        // Taken alone: it waits for every change under way that took it shared, and keeps every
        // change after it out until it is let go; a holder still there past the bound refuses.
        let hold = self
            .database
            .try_hold(&self.fence(), self.fence_wait)
            .map_err(|error| MembershipError::Storage(format!("fencing the memberships: {error}")))?
            .ok_or_else(|| {
                MembershipError::Storage(format!(
                    "the memberships could not be fenced within {:?}: another identity reset \
                     fences them, or a change holds on; try again",
                    self.fence_wait
                ))
            })?;
        Ok(Some(Box::new(Fenced(hold))))
    }

    fn fenced_elsewhere(&self) -> Result<bool, MembershipError> {
        // Taken shared for the unit of work the change runs in, and kept until it ends.
        self.unit(|unit| {
            let taken: bool = unit
                .query_one(
                    &format!(
                        "SELECT pg_try_advisory_xact_lock_shared({})",
                        scope_key("$1")
                    ),
                    &[&self.fence()],
                )?
                .get(0);
            Ok(!taken)
        })
    }

    fn entries_after(&self, seq: u64) -> Result<Vec<Value>, MembershipError> {
        let space = self.space();
        self.unit(|unit| {
            let after = number(seq)?;
            unit.query(
                "SELECT entry FROM permguard_member_entries
                 WHERE plane_id = $1 AND seq > $2 ORDER BY seq",
                &[&space, &after],
            )?
            .into_iter()
            .map(|row| {
                cbor::decode_canonical(&row.get::<_, Vec<u8>>(0)).map_err(|error| {
                    Failure::Refused(MembershipError::Storage(format!(
                        "an entry held does not read: {error:?}"
                    )))
                })
            })
            .collect()
        })
    }

    fn entries(&self) -> Result<Vec<Value>, MembershipError> {
        let space = self.space();
        self.unit(|unit| {
            unit.query(
                "SELECT entry FROM permguard_member_entries WHERE plane_id = $1 ORDER BY seq",
                &[&space],
            )?
            .into_iter()
            .map(|row| {
                cbor::decode_canonical(&row.get::<_, Vec<u8>>(0)).map_err(|error| {
                    Failure::Refused(MembershipError::Storage(format!(
                        "an entry held does not read: {error:?}"
                    )))
                })
            })
            .collect()
        })
    }

    fn append(&self, seq: u64, entry: &[u8]) -> Result<(), MembershipError> {
        let space = self.space();
        self.unit(|unit| {
            let last: i64 = unit
                .query_one(
                    "SELECT COALESCE(MAX(seq), 0) FROM permguard_member_entries
                     WHERE plane_id = $1",
                    &[&space],
                )?
                .get(0);
            let moved = |current: i64| {
                Failure::Refused(MembershipError::Conflict {
                    expected: seq.saturating_sub(1),
                    current: current.unsigned_abs(),
                })
            };
            if number(seq)? != last + 1 {
                return Err(moved(last));
            }
            // Another instance that read the same last entry writes the same key: one row is
            // written, and this unit of work, run again, reads the entries as they then stand.
            let added = unit.execute(
                "INSERT INTO permguard_member_entries (plane_id, seq, entry) VALUES ($1, $2, $3)
                 ON CONFLICT (plane_id, seq) DO NOTHING",
                &[&space, &(last + 1), &entry],
            )?;
            if added == 1 {
                Ok(())
            } else {
                Err(moved(last + 1))
            }
        })
    }

    fn replace_summary(&self, summary: &[u8]) -> Result<(), MembershipError> {
        self.view("summary", "", summary)
    }

    fn keep_manifest(
        &self,
        membership: &[u8; 16],
        epoch: u64,
        digest: &str,
        envelope: &[u8],
    ) -> Result<(), MembershipError> {
        // The manifest of an epoch is named by its digest; the current one is the one of the
        // highest epoch kept.
        self.view(
            "manifest",
            &format!("{}/{epoch:020}/{digest}", hex(membership)),
            envelope,
        )
    }

    fn doc(&self, doc: &Doc<'_>) -> Result<Option<Vec<u8>>, MembershipError> {
        let key = key(doc);
        let space = self.space();
        self.unit(|unit| held(unit, space, &key))
    }

    fn keep(&self, doc: &Doc<'_>, bytes: &[u8]) -> Result<(), MembershipError> {
        let key = key(doc);
        let space = self.space();
        self.unit(|unit| kept(unit, space, &key, bytes))
    }

    fn change(&self, doc: &Doc<'_>, change: Change<'_>) -> Result<(), MembershipError> {
        let key = key(doc);
        let space = self.space();
        // Asked again when its unit of work is: it is then given what the document holds then.
        let change = RefCell::new(change);
        let work = |unit: &Unit| {
            // The document is written only where it still is what the change was given: a
            // writer that got in between, on any instance and in whatever unit of work, is
            // seen, and the change is asked again on what that writer kept.
            for _ in 0..CHANGES {
                let before = held(unit, space, &key)?;
                let Some(after) =
                    (*change.borrow_mut())(before.as_deref()).map_err(Failure::Refused)?
                else {
                    return Ok(());
                };
                let owner = key.owner.as_slice();
                let written = match &before {
                    None => unit.execute(
                        "INSERT INTO permguard_member_documents
                             (plane_id, kind, owner, scope, name, record)
                         VALUES ($1, $2, $3, $4, $5, $6)
                         ON CONFLICT (plane_id, kind, owner, scope, name) DO NOTHING",
                        &[&space, &key.kind, &owner, &key.scope, &key.name, &after],
                    )?,
                    Some(before) => unit.execute(
                        "UPDATE permguard_member_documents SET record = $6
                         WHERE plane_id = $1 AND kind = $2 AND owner = $3 AND scope = $4
                           AND name = $5 AND record = $7",
                        &[
                            &space, &key.kind, &owner, &key.scope, &key.name, &after, before,
                        ],
                    )?,
                };
                if written == 1 {
                    return Ok(());
                }
            }
            Err(Failure::Refused(MembershipError::Storage(format!(
                "a document kept changing under {CHANGES} changes of it"
            ))))
        };
        // Inside an operation the change is part of its unit of work. Alone, it also waits its
        // turn on the document: many change one document at once, a progress report or an
        // acknowledgement, and asking each again and again would cost more than the wait.
        if self.database.inside() {
            return self.database.transaction(work).map_err(unanswered)?;
        }
        let scope = format!(
            "member-document/{}/{}/{}/{}/{}",
            self.plane_id,
            key.kind,
            hex(key.owner),
            key.scope,
            key.name
        );
        self.database
            .under_scope(&scope, work)
            .map_err(unanswered)?
    }

    fn remove(&self, doc: &Doc<'_>) -> Result<bool, MembershipError> {
        let key = key(doc);
        let space = self.space();
        self.unit(|unit| {
            Ok(unit.execute(
                "DELETE FROM permguard_member_documents
                 WHERE plane_id = $1 AND kind = $2 AND owner = $3 AND scope = $4 AND name = $5",
                &[
                    &space,
                    &key.kind,
                    &key.owner.as_slice(),
                    &key.scope,
                    &key.name,
                ],
            )? == 1)
        })
    }

    fn list(&self, listing: &Listing<'_>) -> Result<Vec<Listed>, MembershipError> {
        // A receipt is named by its resource and a slot by its number, within their task.
        let (kind, owner, scope, named) = match *listing {
            Listing::ZoneReceipts { membership, task } => {
                (ZONE_RECEIPT, membership, Some(task), "name")
            }
            Listing::ReplaySlots { membership, task } => {
                (REPLAY_SLOT, membership, Some(task), "name")
            }
        };
        let space = self.space();
        self.unit(|unit| {
            Ok(unit
                .query(
                    &format!(
                        "SELECT {named}, record FROM permguard_member_documents
                         WHERE plane_id = $1 AND kind = $2 AND owner = $3
                           AND ($4::text IS NULL OR scope = $4)
                         ORDER BY {named} COLLATE \"C\""
                    ),
                    &[&space, &kind, &owner.as_slice(), &scope],
                )?
                .into_iter()
                .map(|row| Listed {
                    name: row.get(0),
                    bytes: Ok(row.get(1)),
                })
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_names_the_document_it_was_written_for() {
        let membership = &[7; 16];
        let task = "decisions";
        for doc in [
            Doc::Lease { membership, task },
            Doc::Progress { membership, task },
            Doc::Session { membership, task },
            Doc::ZoneReceipt {
                membership,
                task,
                resource: "plane/data/tenant/platform",
            },
            Doc::ReplaySlot {
                membership,
                task,
                slot: 7,
            },
            Doc::Verification { membership },
            Doc::VerificationResult {
                operation: membership,
            },
        ] {
            let Key {
                kind,
                owner,
                scope,
                name,
            } = key(&doc);
            assert_eq!(named(kind, owner, scope, &name), Some(doc), "{kind}");
        }
        for (kind, scope, name) in [
            ("another", task, ""),
            ("session", task, "a name it has not"),
            (REPLAY_SLOT, task, "07"),
            (REPLAY_SLOT, task, "a slot"),
            ("verification", task, ""),
        ] {
            assert_eq!(named(kind, membership, scope, name), None, "{kind} {name}");
        }
    }
}
