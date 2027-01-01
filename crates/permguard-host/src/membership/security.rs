// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership changes of a coordinating side as security mutations (`req1-iam-community.md`
//! Restore and clone: Community registers every mutation under `members.grant`,
//! `members.approve`, `members.revoke` and `membership.admin`).
//!
//! On a Control Plane's side every operation that writes the journal takes the next number of the
//! space's `security_seq`, and one record of its own carries every entry it wrote, whole: the
//! grant, the pending membership, the signed manifest with the statements it was signed against.
//! `restore reconcile` writes them back into the stopped side's journal, each at the next
//! sequence and chained to the entry before, so a `dr` never brings back a grant or a membership
//! suspended or revoked after the snapshot.
//!
//! | Entry                                         | Written back unless the side holds           |
//! | --------------------------------------------- | -------------------------------------------- |
//! | `granted`                                     | the grant                                    |
//! | `grant_suspended`, `grant_resumed`, `grant_revoked` | the grant at the revision the entry left or later |
//! | `enrolled`                                    | the membership                               |
//! | `manifest`, `held`                            | the membership at the revision the entry left or later |
//! | `host_revoked`                                | the Host revoked                             |
//!
//! A replay states the result, never a step from the state before: run again from the snapshot's
//! watermark, after a crash between two writes, it leaves the same journal.
//!
//! Past the last number proved only what an entry takes away is written: a grant suspended or
//! revoked, a Host revoked, a membership held for review, and a manifest that ends or suspends its
//! membership. One whose chain the side lost cannot take a place in it: the membership is held for
//! review instead, which leases nothing until it is revoked or its chain re-anchored. A grant, an
//! enrollment, a resume and an active manifest give, and are left: no operation narrows an active
//! membership.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::identifier::HostId;
use permguard_core::security::Taken;
use permguard_objects::cose::Sign1;
use serde::{Deserialize, Serialize};

use super::grants::GrantStatus;
use super::record::{Entry, Kind, chain};
use super::store::MemberStore;
use super::{MembershipError, State, Succession, apply, replay, succession};
use permguard_host_core::manifest::{Manifest, Status, manifest_digest};

/// The record of every journal entry one operation of a coordinating side wrote, whole, with the
/// space's `security_seq`: what `restore reconcile` replays.
pub const AUDIT_RECORDED: &str = "host.membership.recorded";
/// The most bytes of the entries one record carries, in its `after` fact.
pub const MAX_AFTER_BYTES: usize = 48 * 1024;

/// One journal entry, whole, and the revision its subject held once it was written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedEntry {
    /// The entry's canonical bytes, base64url.
    pub entry: String,
    /// The revision of the grant or membership the entry is about once it applied; `1` for a
    /// Host recorded revoked.
    pub revision: u64,
}

impl RecordedEntry {
    /// The entry written as `bytes`, its subject at `revision` once it applied.
    pub(super) fn of(bytes: &[u8], revision: u64) -> Self {
        Self {
            entry: URL_SAFE_NO_PAD.encode(bytes),
            revision,
        }
    }

    pub(super) fn decoded(&self) -> Result<Entry, String> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.entry)
            .map_err(|error| format!("an entry recorded: {error}"))?;
        let entry = Entry::decode(&bytes).map_err(|error| error.0)?;
        if !coordinates(entry.kind) {
            return Err(format!(
                "`{}` is no entry of a side that coordinates",
                entry.kind.as_str()
            ));
        }
        Ok(entry)
    }
}

/// The entries of one operation, as its record carries them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    pub entries: Vec<RecordedEntry>,
}

/// Whether a side that coordinates writes an entry of `kind`: the member's own are never one.
fn coordinates(kind: Kind) -> bool {
    !matches!(kind, Kind::Joined | Kind::Orphaned)
}

/// What a `host.membership.recorded` record replays: its entries, each decoded and of a side that
/// coordinates, its facts as `restore reconcile` hands them
/// (`crate::restore::reconcile::replay_bytes`).
pub fn decode_recorded(record: &[u8]) -> Result<Recorded, String> {
    #[derive(Deserialize)]
    struct Facts {
        change: String,
        after: String,
    }
    let facts: Facts = serde_json::from_slice(record)
        .map_err(|error| format!("a membership record's facts: {error}"))?;
    let recorded: Recorded = serde_json::from_str(&facts.after)
        .map_err(|error| format!("the membership entries recorded: {error}"))?;
    let first = recorded
        .entries
        .first()
        .ok_or("a membership record carries at least one entry")?
        .decoded()?;
    if first.kind.as_str() != facts.change {
        return Err(format!(
            "the record names `{}`, its first entry is `{}`",
            facts.change,
            first.kind.as_str()
        ));
    }
    for entry in &recorded.entries {
        entry.decoded()?;
    }
    Ok(recorded)
}

/// Registers the memberships' security mutation type in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Recorded>,
) -> Result<(), permguard_core::security::RegistryError> {
    registry.register(permguard_core::security::MutationType {
        name: AUDIT_RECORDED,
        version: 1,
        decode: decode_recorded,
    })
}

/// The revision `entry`'s subject holds in `state`, `None` when it holds none.
fn held_revision(state: &State, entry: &Entry) -> Option<u64> {
    match entry.kind {
        Kind::Granted | Kind::GrantSuspended | Kind::GrantResumed | Kind::GrantRevoked => {
            state.grants.get(&entry.subject).map(|held| held.revision)
        }
        Kind::HostRevoked => state
            .revoked_hosts
            .contains(&HostId::from_bytes(entry.subject))
            .then_some(1),
        Kind::Enrolled | Kind::Manifest | Kind::Held | Kind::Joined | Kind::Orphaned => state
            .memberships
            .get(&entry.subject)
            .map(|held| held.revision),
    }
}

/// The revision `entry`'s subject holds once it applied to `state`.
pub(super) fn revision_after(state: &State, entry: &Entry) -> u64 {
    held_revision(state, entry).unwrap_or(1)
}

/// Writes `recorded`, in order, back into `store`, the journal of a stopped side that coordinates:
/// each entry its side does not hold yet, at the next sequence and chained to the entry before, the
/// history checked as a start reads it. Each says whether it is proved: of one that is not, only
/// what it takes away is written. Answers what became of each of those.
pub fn reconcile_recorded(
    store: &dyn MemberStore,
    recorded: &[(&Recorded, bool)],
) -> Result<Vec<Taken>, String> {
    let mut state = replay(store).map_err(|error| error.to_string())?;
    let mut taken = Vec::new();
    for (recorded, proved) in recorded {
        if *proved {
            write_back(store, &mut state, recorded)?;
        } else {
            taken.push(take(store, &mut state, recorded)?);
        }
    }
    Ok(taken)
}

/// Writes every entry of `recorded` the side does not hold yet.
fn write_back(
    store: &dyn MemberStore,
    state: &mut State,
    recorded: &Recorded,
) -> Result<(), String> {
    for entry in &recorded.entries {
        let decoded = entry.decoded()?;
        let held = held_revision(state, &decoded);
        let reflected = match decoded.kind {
            Kind::Granted | Kind::Enrolled | Kind::HostRevoked => held.is_some(),
            _ => held.is_some_and(|held| held >= entry.revision),
        };
        if !reflected {
            write(store, state, decoded)?;
        }
    }
    Ok(())
}

/// Writes `entry` at the next sequence of the journal, chained to the entry before.
fn write(store: &dyn MemberStore, state: &mut State, entry: Entry) -> Result<(), String> {
    let entry = Entry {
        seq: state.seq + 1,
        previous: chain(state.last.as_deref()),
        ..entry
    };
    let bytes = entry.encode().map_err(|error| error.0)?;
    apply(state, &entry, &bytes).map_err(|error| {
        format!(
            "the journal does not take the {} entry recorded: {error}",
            entry.kind.as_str()
        )
    })?;
    store
        .append(entry.seq, &bytes)
        .map_err(|error: MembershipError| error.to_string())
}

/// Writes what the entries of `recorded`, past the last number proved, take away.
fn take(store: &dyn MemberStore, state: &mut State, recorded: &Recorded) -> Result<Taken, String> {
    let mut whole = true;
    let mut notes = Vec::new();
    for entry in &recorded.entries {
        let entry = entry.decoded()?;
        let grant = state.grants.get(&entry.subject).map(|held| held.status);
        let written = match entry.kind {
            Kind::GrantSuspended => (grant == Some(GrantStatus::Active)).then_some(entry),
            Kind::GrantRevoked => grant
                .is_some_and(|status| status != GrantStatus::Revoked)
                .then_some(entry),
            Kind::HostRevoked => {
                let host_id = HostId::from_bytes(entry.subject);
                (!state.revoked_hosts.contains(&host_id)).then_some(entry)
            }
            Kind::Held => holding(state, &entry, entry.epoch.unwrap_or_default()),
            Kind::Manifest => {
                let sign1 = Sign1::decode(entry.detail.as_deref().unwrap_or_default())
                    .map_err(|error| format!("a manifest recorded: {error}"))?;
                let manifest = Manifest::decode(sign1.payload_unverified())
                    .map_err(|error| format!("a manifest recorded: {error}"))?;
                if matches!(manifest.status, Status::Active | Status::Pending) {
                    whole = false;
                    None
                } else {
                    let (written, taken) = ending(state, entry, &manifest);
                    whole &= matches!(taken, Taken::Applied(_));
                    let (Taken::Applied(note) | Taken::Left(note)) = taken;
                    notes.extend(note);
                    written
                }
            }
            Kind::Granted | Kind::GrantResumed | Kind::Enrolled | Kind::Joined | Kind::Orphaned => {
                whole = false;
                None
            }
        };
        if let Some(written) = written {
            write(store, state, written)?;
        }
    }
    let notes = (!notes.is_empty()).then(|| notes.join("; "));
    Ok(if whole {
        Taken::Applied(notes)
    } else {
        Taken::Left(notes)
    })
}

/// What is written of `entry`, the `manifest` that suspends or ends its membership, and what became
/// of it: the entry itself when it succeeds the manifest held, else a hold for review of the epoch
/// it names. Nothing of one the side does not hold or that ended already, nor of a revision of one
/// suspended already.
fn ending(state: &State, entry: Entry, manifest: &Manifest) -> (Option<Entry>, Taken) {
    let Some(held) = state.memberships.get(&entry.subject) else {
        return (None, Taken::Applied(None));
    };
    if held.status.is_terminal() {
        return (None, Taken::Applied(None));
    }
    let digest = manifest_digest(entry.detail.as_deref().unwrap_or_default());
    let id = permguard_core::identifier::Uuid::from_bytes(entry.subject);
    let status = manifest.status.as_str();
    let Some((current, _, current_digest)) = &held.manifest else {
        let note = format!("the membership {id} was {status}, and is pending: reject it");
        return (None, Taken::Left(Some(note)));
    };
    if held.status == manifest.status {
        let taken = match *current_digest == digest {
            true => Taken::Applied(None),
            false => Taken::Left(None),
        };
        return (None, taken);
    }
    if held.status.allows(manifest.status)
        && matches!(
            succession(Some((current.epoch, current_digest)), manifest, &digest),
            Ok(Succession::Successor)
        )
    {
        return (Some(entry), Taken::Applied(None));
    }
    let note = format!("the membership {id} was {status}: it is held for review, to be revoked");
    let hold = Entry {
        kind: Kind::Held,
        operation_id: None,
        detail: None,
        statements: Vec::new(),
        ..entry
    };
    let seen = manifest.epoch.max(held.epoch() + 1);
    (holding(state, &hold, seen), Taken::Applied(Some(note)))
}

/// `entry` as a hold for review of its membership at the epoch `seen`; `None` when the side holds no
/// membership to hold, or holds it already.
fn holding(state: &State, entry: &Entry, seen: u64) -> Option<Entry> {
    let held = state.memberships.get(&entry.subject)?;
    let already = held.held_epoch.unwrap_or_else(|| held.epoch());
    (held.manifest.is_some() && !held.status.is_terminal() && seen > already).then(|| Entry {
        epoch: Some(seen),
        ..entry.clone()
    })
}

/// What tests number a coordinating side with: an engine that applies through another, keeping
/// the record of every membership operation it projects as `restore reconcile` hands it to the
/// decoder.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::sync::{Arc, Mutex, PoisonError};

    use permguard_core::audit::{AuditEvent, Fact};
    use permguard_core::security::SecuritySeq;

    use crate::operations::mutation::{
        AppliedBytes, Applying, Begin, Declined, Domain, Ended, Engine, Recovered, Stopped,
        Subsystem,
    };
    use permguard_host_core::ids::OperationId;

    /// `inner`, its membership records kept, each with its number.
    pub struct Recording {
        inner: Arc<dyn Engine>,
        records: Mutex<Vec<(SecuritySeq, Vec<u8>)>>,
    }

    impl Recording {
        pub fn new(inner: Arc<dyn Engine>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                records: Mutex::new(Vec::new()),
            })
        }

        /// The records kept, in the order of their numbers, each its facts as JSON.
        pub fn records(&self) -> Vec<(SecuritySeq, Vec<u8>)> {
            let mut records = self
                .records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            records.sort_by_key(|(number, _)| *number);
            records
        }
    }

    impl Engine for Recording {
        fn run_bytes(
            &self,
            begin: Begin,
            check: &mut dyn FnMut() -> bool,
            apply: &mut dyn FnMut(&Applying<'_>) -> Result<AppliedBytes, Declined>,
        ) -> Result<Ended, Stopped> {
            self.inner.run_bytes(begin, check, apply)
        }

        fn replayed_bytes(&self, begin: &Begin) -> Result<Option<Ended>, Stopped> {
            self.inner.replayed_bytes(begin)
        }

        fn recover(&self, domain: &dyn Domain) -> Result<Recovered, String> {
            self.inner.recover(domain)
        }

        fn subsystem(&self, name: &str) -> Subsystem {
            self.inner.subsystem(name)
        }

        fn project(&self, event: &AuditEvent<'_>) -> Result<(), String> {
            if event.action() == super::AUDIT_RECORDED {
                let mut facts = serde_json::Map::new();
                let (mut epoch, mut number) = (0, 0);
                for (name, fact) in event.facts() {
                    match (*name, fact) {
                        ("security_epoch", Fact::Uint(value)) => epoch = *value,
                        ("security_number", Fact::Uint(value)) => number = *value,
                        (name, Fact::Text(text)) => {
                            facts.insert(name.to_owned(), (*text).into());
                        }
                        _ => {}
                    }
                }
                let number = SecuritySeq::new(epoch, number).ok_or("a record of no number")?;
                self.records
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((
                        number,
                        serde_json::Value::Object(facts).to_string().into_bytes(),
                    ));
            }
            self.inner.project(event)
        }

        fn intent_recorded(&self, operation_id: &OperationId) -> Option<crate::audit::Recorded> {
            self.inner.intent_recorded(operation_id)
        }

        fn security_seq(
            &self,
            applying: &Applying<'_>,
            space: &permguard_host_core::ids::PlaneId,
        ) -> Result<Option<SecuritySeq>, String> {
            self.inner.security_seq(applying, space)
        }
    }
}
