// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Legal and incident holds (WP-7.3c, owner decisions of 2026-10-21).
//!
//! A hold is an explicit Host file that keeps what a ledger, or every ledger of a zone, holds
//! from the garbage collection, or a batch the Audit Plane quarantined past its retention
//! (`req1-iam-community.md` Audit Plane, Hold): `host/holds/<hold-id>.json`, naming the resource
//! by ids, never by names, with who owns it, why, and either when it expires or when it is due
//! for review.
//!
//! | Field        | Meaning                                                                   |
//! | ------------ | ------------------------------------------------------------------------- |
//! | `id`         | a UUIDv7, the file's name                                                 |
//! | `resource`   | `plane/control/tenant/<tenant>/profile/native/zone/<id>/ledger/<id>`, or `plane/control/tenant/<tenant>/profile/native/zone/<id>`, or a quarantined batch, `plane/audit/quarantine/<host_id>/sha256:<hex>` ([`quarantined_batch`]) |
//! | `owner`      | who answers for it, free text                                             |
//! | `reason`     | why, free text                                                            |
//! | `created_at` | seconds since the Unix epoch                                              |
//! | `expires_at` | from it on, the hold keeps nothing and is `expired`                       |
//! | `review_at`  | from it on, the hold still keeps and is `review_due`                      |
//!
//! Exactly one of `expires_at` and `review_at` is set. Adding and releasing a hold are operations
//! of the Host's security-mutation transaction (WP-3.6), domain `holds`, under the phased actions
//! `host.hold.added` and `host.hold.released`; their records name the hold's id and resource and
//! never its free text, and neither does the answer the transaction's journal commits. An add
//! also records, inside its operation and before its file is written, the hold's deadline
//! (`expires_at` or `review_at`) and the SHA-256 of the hold as its file holds it (`digest`,
//! [`digest_of`]): a time and a digest, never the text (BUG-0365). A release removes the file.
//!
//! A hold's file is read whole or refused: at most [`MAX_HOLD_BYTES`], closed, its ids lowercase
//! GUIDs of a Control Plane zone or ledger, or a Host's id and a batch's digest, exactly one
//! deadline, times no later than the year 9999. Recovery reads an add whose file lacks its
//! operation as failed, and stops at a hold that does not read: a hold that does not read is not
//! a hold that is not there, and a store that does not read keeps the garbage collection from
//! sweeping.
//!
//! Beside the files, `INDEX.json` records the SHA-256 of every hold's file, written by the same
//! operation that writes or removes it (BUG-0172): an add writes its file and then the index, a
//! release removes its entry and then the file. A hold the index records whose file is gone, or
//! whose file no longer has the recorded digest, makes the holds unreadable, so a listing refuses
//! naming it and the garbage collection sweeps nothing: a hold is never lost by removing or
//! editing its file outside an operation. A file the index lacks still keeps what it names, the
//! direction that can only keep more; an operation records it, and [`HoldStore::verify`] names it
//! until one does. An index that is missing beside hold files makes the holds unreadable too; a
//! volume written before the index existed is indexed by the first writable open.
//!
//! The index sits beside the holds, so whoever rewrites a hold can rewrite its entry too: the
//! holds are also read against the security trail that recorded them ([`trail`], BUG-0365). A
//! hold the trail records added and not released that is not held, or held with another
//! resource, deadline or digest than its add recorded, makes the holds unreadable as well.

use std::fmt;

use permguard_core::authz::Resource;
use permguard_core::catalog::is_guid_shaped;
use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};
use serde::{Deserialize, Serialize};

use crate::operations::journal::{Initiator, OperationId};
use crate::operations::mutation::{
    Applied, Applying, Begin, Domain, Failure, MutationError, Observed, Outcome,
};

pub mod files;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
pub mod trail;

pub use files::DIRECTORY;

/// The domain name intents carry.
pub const DOMAIN: &str = "holds";

/// The operations.
pub const ADD: &str = "holds.add";
pub const RELEASE: &str = "holds.release";

/// The `security` audit actions their records carry.
pub const AUDIT_ADDED: &str = "host.hold.added";
pub const AUDIT_RELEASED: &str = "host.hold.released";

/// The facts an add records of its hold (BUG-0365): its deadline, and the digest of the hold as
/// written.
pub const FACT_EXPIRES_AT: &str = "expires_at";
pub const FACT_REVIEW_AT: &str = "review_at";
pub const FACT_DIGEST: &str = "digest";

/// The Plane whose ledgers a hold keeps.
const PLANE: &str = "control";

/// What a hold of a quarantined batch names before the Host's id and the batch's digest: the
/// Audit Plane's quarantine, kept at its space's root, of no tenant (`req1-iam-community.md`
/// Tenants on the volume, the Audit Plane's row).
const QUARANTINE: &str = "plane/audit/quarantine/";

/// The longest `owner` or `reason`, in bytes.
pub const MAX_TEXT: usize = 1024;

/// The largest hold file read, in bytes: two texts at their longest and the rest, with room.
pub const MAX_HOLD_BYTES: u64 = 8 * 1024;

/// The latest time a hold carries: 9999-12-31T23:59:59Z.
pub(crate) const MAX_TIME: u64 = 253_402_300_799;

/// One hold, as its file holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    pub id: String,
    pub resource: String,
    pub owner: String,
    pub reason: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_at: Option<u64>,
    /// The operation that wrote it, for recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

/// When a new hold stops keeping, or is looked at again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deadline {
    Expires(u64),
    Review(u64),
}

/// What an operator asks to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHold {
    pub resource: String,
    pub owner: String,
    pub reason: String,
    pub deadline: Deadline,
}

/// Where a hold stands at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Active,
    ReviewDue,
    Expired,
}

impl Status {
    /// The word a report carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::ReviewDue => "review_due",
            Self::Expired => "expired",
        }
    }
}

impl Hold {
    /// Where the hold stands at `now`.
    pub fn status(&self, now: u64) -> Status {
        match (self.expires_at, self.review_at) {
            (Some(at), _) if now >= at => Status::Expired,
            (_, Some(at)) if now >= at => Status::ReviewDue,
            _ => Status::Active,
        }
    }

    /// Whether the hold keeps the ledger `zone_id`/`ledger_id` at `now`: one it names, or one of
    /// the zone it names, unless it expired.
    pub fn keeps(&self, zone_id: &str, ledger_id: &str, now: u64) -> bool {
        if self.status(now) == Status::Expired {
            return false;
        }
        match Resource::parse(&self.resource) {
            Ok(Resource::Zone {
                plane, zone_id: z, ..
            }) => plane == PLANE && z == zone_id,
            Ok(Resource::Ledger {
                plane,
                zone_id: z,
                ledger_id: l,
                ..
            }) => plane == PLANE && z == zone_id && l == ledger_id,
            _ => false,
        }
    }

    /// Whether the hold keeps the bytes of the batch `digest` the Audit Plane quarantined from the
    /// Host `host_id` at `now`, past their retention: the one it names, unless it expired.
    pub fn keeps_batch(&self, host_id: &str, digest: &str, now: u64) -> bool {
        self.status(now) != Status::Expired && batch_of(&self.resource) == Some((host_id, digest))
    }
}

/// The resource a hold names the batch `digest`, `sha256:<hex>`, the Audit Plane quarantined from
/// the Host `host_id` with: the two as `permguard audit hosts` prints them.
pub fn quarantined_batch(host_id: &str, digest: &str) -> String {
    format!("{QUARANTINE}{host_id}/{digest}")
}

/// The Host's id and the batch's digest a quarantined batch's resource names, when it is one.
fn batch_of(resource: &str) -> Option<(&str, &str)> {
    let (host_id, digest) = resource.strip_prefix(QUARANTINE)?.split_once('/')?;
    let hex = digest.strip_prefix("sha256:")?;
    let lowercase_hex = hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    (is_catalog_id(host_id) && lowercase_hex).then_some((host_id, digest))
}

/// Why a hold operation did not happen.
#[derive(Debug)]
pub enum HoldError {
    /// The hold asked for is not one this Host keeps.
    Invalid(String),
    /// No hold has this id.
    NotFound(String),
    /// The store did not answer, or could not be written: nothing is known of the change. It
    /// carries what the store said, as the store said it.
    Unavailable(Box<dyn std::error::Error + Send + Sync>),
    /// A hold's file does not read as one.
    Record(String),
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(detail) => write!(f, "not a hold this Host keeps: {detail}"),
            Self::NotFound(id) => write!(f, "no hold has the id `{id}`"),
            Self::Unavailable(error) => {
                write!(f, "the holds could not be read or written: {error}")
            }
            Self::Record(detail) => write!(f, "a hold does not read: {detail}"),
        }
    }
}

impl std::error::Error for HoldError {}

/// Whether `id` is an id as the catalog mints them: a GUID in lowercase hex, compared byte for
/// byte (after the review).
pub(crate) fn is_catalog_id(id: &str) -> bool {
    is_guid_shaped(id) && !id.chars().any(|c| c.is_ascii_uppercase())
}

/// An invisible formatting character: a soft hyphen, a zero-width or joining character, a
/// bidirectional control, a word joiner or a byte order mark; a report prints the text as it is.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// Whether a hold may name `resource`: a Control Plane zone or ledger named by catalog ids, or a
/// quarantined batch named by its Host's id and its digest.
pub(crate) fn holdable(resource: &str) -> bool {
    let ids = match Resource::parse(resource) {
        Ok(Resource::Zone { plane, zone_id, .. }) if plane == PLANE => vec![zone_id],
        Ok(Resource::Ledger {
            plane,
            zone_id,
            ledger_id,
            ..
        }) if plane == PLANE => vec![zone_id, ledger_id],
        _ => return batch_of(resource).is_some(),
    };
    ids.iter().all(|id| is_catalog_id(id))
}

/// Whether `text` is an owner or a reason a hold carries.
pub(crate) fn is_text(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= MAX_TEXT
        && !text.chars().any(|c| c.is_control() || is_format(c))
}

/// Refuses a hold this Host would never keep: a resource that is not a zone or a ledger of the
/// Control Plane by ids, nor a quarantined batch by its Host's id and its digest, an empty or
/// overlong owner or reason, or a deadline already past.
pub fn validate(new: &NewHold, now: u64) -> Result<(), HoldError> {
    let ids = match Resource::parse(&new.resource) {
        Ok(Resource::Zone { plane, zone_id, .. }) if plane == PLANE => Some(vec![zone_id]),
        Ok(Resource::Ledger {
            plane,
            zone_id,
            ledger_id,
            ..
        }) if plane == PLANE => Some(vec![zone_id, ledger_id]),
        _ if new.resource.starts_with(QUARANTINE) => None,
        _ => {
            return Err(HoldError::Invalid(format!(
                "`{}` is not `plane/control/tenant/<tenant>/profile/native/zone/<id>`, `plane/control/tenant/<tenant>/profile/native/zone/<id>/ledger/<id>` or `{QUARANTINE}<host_id>/sha256:<hex>`",
                new.resource
            )));
        }
    };
    match ids {
        Some(ids) if !ids.iter().all(|id| is_catalog_id(id)) => {
            return Err(HoldError::Invalid(
                "a hold names its zone and ledger by their ids, lowercase as the catalog mints \
                 them, never by names"
                    .to_owned(),
            ));
        }
        None if batch_of(&new.resource).is_none() => {
            return Err(HoldError::Invalid(
                "a hold names a quarantined batch by its Host's id and its digest, `sha256:<hex>`, \
                 lowercase as `permguard audit hosts` prints them"
                    .to_owned(),
            ));
        }
        _ => {}
    }
    for (what, text) in [("owner", &new.owner), ("reason", &new.reason)] {
        if !is_text(text) {
            return Err(HoldError::Invalid(format!(
                "the {what} is required, at most {MAX_TEXT} bytes and free of control and \
                 invisible formatting characters"
            )));
        }
    }
    let (Deadline::Expires(at) | Deadline::Review(at)) = new.deadline;
    if at <= now || at > MAX_TIME {
        return Err(HoldError::Invalid(
            "a hold's expiry or review date is in the future, no later than the year 9999"
                .to_owned(),
        ));
    }
    Ok(())
}

/// The SHA-256 of `hold` as its file holds it, `sha256:<hex>`: the bytes the file backend writes,
/// which an add records in the security trail (BUG-0365). Any backend digests a hold it reads the
/// same way, so a hold changed in any field no longer has the digest its add recorded.
pub fn digest_of(hold: &Hold) -> Result<String, HoldError> {
    let bytes =
        serde_json::to_vec_pretty(hold).map_err(|error| HoldError::Record(error.to_string()))?;
    Ok(files::digest(&bytes))
}

/// What the transaction's journal commits of a hold change: its id and resource, never its free
/// text (after the review); the caller answers the whole hold.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Committed {
    id: String,
    resource: String,
}

/// The holds of one Host: the only way its code reads and changes them (`1-architecture/8`
/// Store contracts).
///
/// A call holds one complete rule. A hold that does not read is an error, never skipped: what a
/// hold keeps is not guessed, and a store that does not read keeps the garbage collection from
/// sweeping.
pub trait HoldStore: Send + Sync {
    /// Every hold, by id.
    fn list(&self) -> Result<Vec<Hold>, HoldError>;

    /// The hold `id`, when there is one.
    fn get(&self, id: &str) -> Result<Option<Hold>, HoldError>;

    /// Whether any hold keeps the ledger `zone_id`/`ledger_id` at `now`.
    fn keeps(&self, zone_id: &str, ledger_id: &str, now: u64) -> Result<bool, HoldError> {
        Ok(self
            .list()?
            .iter()
            .any(|hold| hold.keeps(zone_id, ledger_id, now)))
    }

    /// What the store finds wrong with what it holds, one sentence each; empty when nothing is.
    /// Only a store that cannot be read at all is an error.
    fn verify(&self) -> Result<Vec<String>, HoldError>;

    /// Keeps `hold`, inside the operation `applying`; an id that is held is not kept twice.
    fn add(&self, applying: &Applying<'_>, hold: &Hold) -> Result<(), HoldError>;

    /// Releases the hold `id`, inside the operation `applying`, and answers the hold it was:
    /// read and removed as one step, so a hold that is no longer held is not found.
    fn release(&self, applying: &Applying<'_>, id: &str) -> Result<Hold, HoldError>;
}

/// The holds as recovery sees them: an add shows when its file names the operation; a release,
/// when the file is gone.
pub struct Holds<'a>(pub &'a dyn HoldStore);

impl Domain for Holds<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        let Some((target, verb, id)) = target.and_then(|target| {
            let (verb, rest) = target.split_once('/')?;
            Some((target, verb, rest.split('/').next()?))
        }) else {
            return Ok(None);
        };
        // A hold that does not read is not a hold that is not there: it stops the recovery.
        let held = self.0.get(id).map_err(|error| error.to_string())?;
        let shown = match verb {
            "hold" => held.is_some_and(|held| {
                held.operation.as_deref() == Some(operation_id.to_string().as_str())
            }),
            "released" => held.is_none(),
            _ => false,
        };
        Ok(shown.then(|| Observed {
            revision: 1,
            target: Some(target.to_owned()),
        }))
    }
}

/// A fresh hold id, a UUIDv7.
fn mint() -> Result<String, HoldError> {
    use ring::rand::SecureRandom as _;

    let mut random = [0u8; 10];
    ring::rand::SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| HoldError::Invalid("the OS random source refused a hold id".to_owned()))?;
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64);
    Ok(crate::identity::record::uuid_text(
        &crate::identity::record::uuid_v7(millis, random),
    ))
}

/// How a store error ends an operation: a write that failed may have landed.
fn failure(error: HoldError) -> Failure<HoldError> {
    match error {
        HoldError::Unavailable(_) => Failure::Indeterminate(error),
        other => Failure::Refused(other),
    }
}

/// The answer of an operation: the whole hold, which the journal never commits.
fn answered(
    outcome: Outcome<Committed>,
    answer: impl FnOnce() -> Result<Hold, HoldError>,
) -> Result<Hold, MutationError<HoldError>> {
    match outcome {
        Outcome::Applied(_) | Outcome::Replayed(_) | Outcome::Reconciled { .. } => {
            answer().map_err(MutationError::Refused)
        }
    }
}

/// Adds the hold `new` as `initiator` at `now`: refused before any operation when it is not one
/// this Host would keep.
pub fn add(
    mutations: &dyn crate::operations::mutation::Engine,
    store: &dyn HoldStore,
    initiator: Initiator,
    new: NewHold,
    now: u64,
) -> Result<Hold, MutationError<HoldError>> {
    validate(&new, now).map_err(MutationError::Refused)?;
    let id = mint().map_err(MutationError::Refused)?;
    let target = format!("hold/{id}/{}", new.resource);
    let (expires_at, review_at) = match new.deadline {
        Deadline::Expires(at) => (Some(at), None),
        Deadline::Review(at) => (None, Some(at)),
    };
    let subject = initiator.clone();
    let outcome = mutations.run(
        Begin {
            domain: DOMAIN,
            operation: ADD,
            action: AUDIT_ADDED,
            initiator,
            request: None,
            target: Some(target.clone()),
        },
        |applying| {
            let hold = Hold {
                id: id.clone(),
                resource: new.resource.clone(),
                owner: new.owner.clone(),
                reason: new.reason.clone(),
                created_at: now,
                expires_at,
                review_at,
                operation: Some(applying.operation_id().to_string()),
            };
            // What the hold is added with, recorded before its file is written (BUG-0365): an
            // add the trail records applied is checked against it, and a record that cannot be
            // written refuses the add, nothing written.
            let digest = digest_of(&hold).map_err(Failure::Refused)?;
            let deadline = match new.deadline {
                Deadline::Expires(at) => (FACT_EXPIRES_AT, Fact::Uint(at)),
                Deadline::Review(at) => (FACT_REVIEW_AT, Fact::Uint(at)),
            };
            let facts = [deadline, (FACT_DIGEST, Fact::Text(&digest))];
            let operation_id = applying.operation_id();
            mutations
                .project(
                    &AuditEvent::new(
                        AUDIT_ADDED,
                        match &subject {
                            Initiator::Principal { name, .. } => Subject::Principal(name),
                            Initiator::System(name) => Subject::System(name),
                        },
                    )
                    .in_operation(operation_id.as_bytes(), AuditPhase::Intent)
                    .with_outcome(AuditOutcome::Ok)
                    .on(&target)
                    .with_facts(&facts),
                )
                .map_err(|error| {
                    Failure::Refused(HoldError::Unavailable(
                        format!("the security trail did not take the hold's record: {error}")
                            .into(),
                    ))
                })?;
            store.add(applying, &hold).map_err(failure)?;
            Ok(Applied {
                revision: 1,
                target: Some(target.clone()),
                value: Committed {
                    id: hold.id,
                    resource: hold.resource,
                },
            })
        },
    )?;
    answered(outcome, || {
        store
            .get(&id)?
            .ok_or_else(|| HoldError::NotFound(id.clone()))
    })
}

/// Releases the hold `id` as `initiator`: its file is removed.
pub fn release(
    mutations: &dyn crate::operations::mutation::Engine,
    store: &dyn HoldStore,
    initiator: Initiator,
    id: &str,
) -> Result<Hold, MutationError<HoldError>> {
    let held = store
        .get(id)
        .map_err(MutationError::Refused)?
        .ok_or_else(|| MutationError::Refused(HoldError::NotFound(id.to_owned())))?;
    let target = format!("released/{}/{}", held.id, held.resource);
    let outcome = mutations.run(
        Begin {
            domain: DOMAIN,
            operation: RELEASE,
            action: AUDIT_RELEASED,
            initiator,
            request: None,
            target: Some(target.clone()),
        },
        |applying| {
            // Read again and removed as one step: a hold released meanwhile is not found, and
            // nothing is left half done for a second release to trip on.
            let released = store.release(applying, &held.id).map_err(failure)?;
            Ok(Applied {
                revision: 1,
                target: Some(target.clone()),
                value: Committed {
                    id: released.id,
                    resource: released.resource,
                },
            })
        },
    )?;
    answered(outcome, || Ok(held.clone()))
}

#[cfg(test)]
mod tests;
