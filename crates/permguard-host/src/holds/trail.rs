// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The holds read against the security trail that recorded them (BUG-0365).
//!
//! The index beside the holds (BUG-0172) sits where the holds do: whoever removes a hold's file,
//! or moves its expiry into the past, can rewrite its entry as well, and the holds then read as
//! sound. The security trail is not theirs to rewrite unseen: its records are chained and its
//! ended days sealed, which `audit verify` checks, and a trail deleted whole fails it
//! (BUG-0156). So the holds are also read against it.
//!
//! | `security:host` record                          | What the fold takes from it                     |
//! | ----------------------------------------------- | ----------------------------------------------- |
//! | `host.hold.added`, `intent`, with facts         | the deadline and the digest the add recorded    |
//! | `host.hold.added`, `applied` or `reconciled`    | the hold `hold/<id>/<resource>` is held         |
//! | `host.hold.added`, `failed`                     | nothing was added                               |
//! | `host.hold.released`, `applied` or `reconciled` | the hold `released/<id>/<resource>` is not held |
//!
//! A hold the trail records added and not released must be held, naming the resource its add
//! named; when its add recorded its deadline and digest, with that deadline and that digest. One
//! that is not makes the holds unreadable: a listing refuses naming it, the garbage collection
//! sweeps nothing, and a verification reports it. An add recorded by a release before these
//! facts existed is checked for its presence and its resource only. A hold the trail does not
//! record added, one whose add retention deleted with its sealed day, or one an add left open by
//! a crash, is left to the index: it keeps what it names, the direction that can only keep more.
//!
//! The trail is read before the holds, so an add is never seen applied before its file is
//! written. A release running meanwhile can make one read refuse, which keeps; the hold
//! commands run offline, on a stopped server's volume.

use permguard_core::identifier::Uuid;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{
    AUDIT_ADDED, AUDIT_RELEASED, FACT_DIGEST, FACT_EXPIRES_AT, FACT_REVIEW_AT, Hold, HoldError,
    HoldStore, digest_of, holdable,
};
use crate::audit::record::{AuditRecord, FactValue};
use crate::audit::trail::{self, TrailStore};
use crate::audit::{Class, Engine, HOST};
use crate::operations::mutation::Applying;

/// Where the `security` trail of `host`, the one that records the holds, is read: the Host's
/// audit [`Engine`] in a running process, [`super::files::VolumeTrail`] on a volume read offline.
pub trait SecurityTrail: Send + Sync {
    /// The trail, to read; `None` when the Host never wrote it.
    fn security_trail(&self) -> Result<Option<Box<dyn TrailStore>>, String>;
}

impl SecurityTrail for Engine {
    fn security_trail(&self) -> Result<Option<Box<dyn TrailStore>>, String> {
        self.trail_view(Class::Security, HOST)
    }
}

/// What the trail recorded of a hold it holds added and not released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub resource: String,
    /// What its add recorded, when it recorded it: a release before BUG-0365 recorded neither.
    pub expires_at: Option<u64>,
    pub review_at: Option<u64>,
    pub digest: Option<String>,
}

/// What an add recorded of its hold inside its operation, before its outcome.
#[derive(Debug, Clone, Default)]
struct Facts {
    expires_at: Option<u64>,
    review_at: Option<u64>,
    digest: Option<String>,
}

/// The hold records of the trail, folded from its first record on, and where the fold stopped:
/// the trail only grows, so a later read folds only what came after.
#[derive(Debug, Default)]
pub struct Fold {
    /// The day file and the sequence of the last record folded.
    through: Option<(String, u64)>,
    /// The facts of the adds whose outcome the fold has not met yet, by operation.
    pending: BTreeMap<[u8; 16], Facts>,
    /// Every hold added and not released, by id.
    live: BTreeMap<String, Recorded>,
}

/// The verb, the hold id and the resource of a hold record's target, when it is one.
fn target(record: &AuditRecord) -> Option<(&str, &str, &str)> {
    let (verb, rest) = record.target.as_deref()?.split_once('/')?;
    let (id, resource) = rest.split_once('/')?;
    (Uuid::parse(id).is_some() && holdable(resource)).then_some((verb, id, resource))
}

impl Fold {
    /// Folds what `source` recorded since the last read. A trail that does not read is an
    /// error: holds that cannot be told from what was recorded keep the sweep from running.
    pub fn read(&mut self, source: &dyn SecurityTrail) -> Result<(), HoldError> {
        let unreadable = |error: String| {
            HoldError::Unavailable(format!("the security trail does not read: {error}").into())
        };
        let Some(view) = source.security_trail().map_err(unreadable)? else {
            return Ok(());
        };
        let days = trail::days(view.as_ref()).map_err(|error| unreadable(error.to_string()))?;
        for day in days {
            if self
                .through
                .as_ref()
                .is_some_and(|(through, _)| day < *through)
            {
                continue;
            }
            for record in trail::read_written(view.as_ref(), &day)
                .map_err(|error| unreadable(error.to_string()))?
            {
                if self
                    .through
                    .as_ref()
                    .is_some_and(|(_, seq)| record.seq <= *seq)
                {
                    continue;
                }
                self.fold(&record);
                self.through = Some((day.clone(), record.seq));
            }
        }
        Ok(())
    }

    /// Folds one record of the trail.
    fn fold(&mut self, record: &AuditRecord) {
        let (Some(operation), Some(phase)) = (record.operation_id, record.phase.as_deref()) else {
            return;
        };
        let Some((verb, id, resource)) = target(record) else {
            return;
        };
        match (record.action.as_str(), verb, phase) {
            (AUDIT_ADDED, "hold", "intent") if !record.facts.is_empty() => {
                let uint = |name: &str| match record.facts.get(name) {
                    Some(FactValue::Uint(at)) => Some(*at),
                    _ => None,
                };
                self.pending.insert(
                    operation,
                    Facts {
                        expires_at: uint(FACT_EXPIRES_AT),
                        review_at: uint(FACT_REVIEW_AT),
                        digest: match record.facts.get(FACT_DIGEST) {
                            Some(FactValue::Text(digest)) => Some(digest.clone()),
                            _ => None,
                        },
                    },
                );
            }
            (AUDIT_ADDED, "hold", "applied" | "reconciled") => {
                let facts = self.pending.remove(&operation).unwrap_or_default();
                self.live.insert(
                    id.to_owned(),
                    Recorded {
                        resource: resource.to_owned(),
                        expires_at: facts.expires_at,
                        review_at: facts.review_at,
                        digest: facts.digest,
                    },
                );
            }
            (AUDIT_ADDED, "hold", "failed") => {
                self.pending.remove(&operation);
            }
            (AUDIT_RELEASED, "released", "applied" | "reconciled") => {
                self.live.remove(id);
            }
            _ => {}
        }
    }

    /// The holds the trail records added and not released, by id.
    pub fn live(&self) -> &BTreeMap<String, Recorded> {
        &self.live
    }

    /// What disagrees with the trail, one sentence a hold: each hold it records added and not
    /// released, looked up with `held`. A hold whose file does not read is the store's own
    /// finding, not repeated here.
    fn findings(
        &self,
        held: impl Fn(&str) -> Result<Option<Hold>, HoldError>,
    ) -> Result<Vec<String>, HoldError> {
        let mut findings = Vec::new();
        for (id, recorded) in &self.live {
            match held(id) {
                Ok(None) => findings.push(format!(
                    "the hold {id} is recorded added in the security trail, never released, and \
                     is not held: removed without a release"
                )),
                Ok(Some(hold)) if !agrees(recorded, &hold)? => findings.push(format!(
                    "the hold {id} is not what the security trail recorded when it was added: \
                     changed outside a hold operation"
                )),
                Ok(Some(_)) | Err(HoldError::Record(_)) => {}
                Err(other) => return Err(other),
            }
        }
        Ok(findings)
    }
}

/// Whether `hold` is what its add recorded: the resource always, the deadline and the digest
/// when the add recorded them.
fn agrees(recorded: &Recorded, hold: &Hold) -> Result<bool, HoldError> {
    if hold.resource != recorded.resource
        || recorded
            .expires_at
            .is_some_and(|at| hold.expires_at != Some(at))
        || recorded
            .review_at
            .is_some_and(|at| hold.review_at != Some(at))
    {
        return Ok(false);
    }
    match &recorded.digest {
        Some(digest) => Ok(digest_of(hold)? == *digest),
        None => Ok(true),
    }
}

/// Every hold of `store`, none when the volume never held one, refused naming the first that
/// disagrees with `fold`: a hold the trail records held that is not, or not as recorded.
pub fn list(store: Option<&dyn HoldStore>, fold: &Fold) -> Result<Vec<Hold>, HoldError> {
    let holds = match store {
        Some(store) => store.list()?,
        None => Vec::new(),
    };
    let findings = fold.findings(|id| Ok(holds.iter().find(|hold| hold.id == id).cloned()))?;
    match findings.into_iter().next() {
        Some(finding) => Err(HoldError::Record(finding)),
        None => Ok(holds),
    }
}

/// What `store` finds wrong with its holds, then what disagrees with `fold`; empty when
/// nothing does.
pub fn verify(store: Option<&dyn HoldStore>, fold: &Fold) -> Result<Vec<String>, HoldError> {
    let mut findings = match store {
        Some(store) => store.verify()?,
        None => Vec::new(),
    };
    findings.extend(fold.findings(|id| match store {
        Some(store) => store.get(id),
        None => Ok(None),
    })?);
    Ok(findings)
}

/// A hold store read against the security trail: what the garbage collection, and every other
/// reader of a running Host, is handed. A change goes to the store as it is; the trail records it
/// through the operation that makes it.
pub struct TrailChecked {
    store: Arc<dyn HoldStore>,
    trail: Arc<dyn SecurityTrail>,
    fold: Mutex<Fold>,
}

impl TrailChecked {
    /// `store`, read against the trail `trail` keeps.
    pub fn new(store: Arc<dyn HoldStore>, trail: Arc<dyn SecurityTrail>) -> Self {
        Self {
            store,
            trail,
            fold: Mutex::new(Fold::default()),
        }
    }

    /// The fold, brought up to the trail's last record.
    fn folded(&self) -> Result<MutexGuard<'_, Fold>, HoldError> {
        let mut fold = self.fold.lock().unwrap_or_else(PoisonError::into_inner);
        fold.read(self.trail.as_ref())?;
        Ok(fold)
    }
}

impl HoldStore for TrailChecked {
    fn list(&self) -> Result<Vec<Hold>, HoldError> {
        let fold = self.folded()?;
        list(Some(self.store.as_ref()), &fold)
    }

    fn get(&self, id: &str) -> Result<Option<Hold>, HoldError> {
        self.store.get(id)
    }

    fn verify(&self) -> Result<Vec<String>, HoldError> {
        let fold = self.folded()?;
        verify(Some(self.store.as_ref()), &fold)
    }

    fn add(&self, applying: &Applying<'_>, hold: &Hold) -> Result<(), HoldError> {
        self.store.add(applying, hold)
    }

    fn release(&self, applying: &Applying<'_>, id: &str) -> Result<Hold, HoldError> {
        self.store.release(applying, id)
    }
}
