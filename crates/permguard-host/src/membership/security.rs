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

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::identifier::HostId;
use serde::{Deserialize, Serialize};

use super::record::{Entry, Kind, chain};
use super::store::MemberStore;
use super::{MembershipError, State, apply, replay};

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

/// Writes `recorded`, in order, back into `store`, the journal of a stopped side that
/// coordinates: each entry its side does not hold yet, at the next sequence and chained to the
/// entry before, the history checked as a start reads it. Answers how many it wrote.
pub fn replay_recorded(store: &dyn MemberStore, recorded: &[Recorded]) -> Result<usize, String> {
    let mut state = replay(store).map_err(|error| error.to_string())?;
    let mut written = 0;
    for entry in recorded.iter().flat_map(|recorded| &recorded.entries) {
        let decoded = entry.decoded()?;
        let held = held_revision(&state, &decoded);
        let reflected = match decoded.kind {
            Kind::Granted | Kind::Enrolled | Kind::HostRevoked => held.is_some(),
            _ => held.is_some_and(|held| held >= entry.revision),
        };
        if reflected {
            continue;
        }
        let entry = Entry {
            seq: state.seq + 1,
            previous: chain(state.last.as_deref()),
            ..decoded
        };
        let bytes = entry.encode().map_err(|error| error.0)?;
        apply(&mut state, &entry, &bytes).map_err(|error| {
            format!(
                "the journal does not take the {} entry recorded: {error}",
                entry.kind.as_str()
            )
        })?;
        store
            .append(entry.seq, &bytes)
            .map_err(|error: MembershipError| error.to_string())?;
        written += 1;
    }
    Ok(written)
}

/// What tests number a coordinating side with: an engine that applies through another, keeping
/// the record of every membership operation it projects as `restore reconcile` hands it to the
/// decoder.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::sync::{Arc, Mutex, PoisonError};

    use permguard_core::audit::{AuditEvent, Fact};
    use permguard_core::security::SecuritySeq;

    use crate::operations::journal::OperationId;
    use crate::operations::mutation::{
        AppliedBytes, Applying, Begin, Declined, Domain, Ended, Engine, Recovered, Stopped,
        Subsystem,
    };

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
            space: &crate::spaces::PlaneId,
        ) -> Result<Option<SecuritySeq>, String> {
            self.inner.security_seq(applying, space)
        }
    }
}
