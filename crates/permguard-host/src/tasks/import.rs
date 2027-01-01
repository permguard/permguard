// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A history one Host imports from another, as both ends keep it: the origins a resource requires,
//! the checkpoint their coordinator signed over them, and the state of the import with every gap
//! found in it.

use permguard_core::identifier::HostId;
use permguard_host_core::records::{Labelled, RecordError, encode, uint};
use permguard_objects::cbor::Value;

use super::MAX_BODY_BYTES;

/// The most required origins one answer names.
pub const MAX_ORIGINS: usize = 64;
/// The most runs one checkpoint names, over every origin.
pub const MAX_CHECKPOINT_RUNS: usize = 1024;
/// The longest resource a checkpoint names.
const MAX_RESOURCE_BYTES: usize = 512;
/// The most gaps a ledger's import state keeps: a ledger holding them is not imported further.
pub const MAX_GAPS: usize = 1024;
/// The most `data.attest` keys a checkpoint names for one origin, every one its registrations
/// registered at the coordinator.
pub const MAX_KEYS: usize = 64;
/// The most bytes one public key takes: an uncompressed P-256 point.
const MAX_KEY_BYTES: usize = 65;
/// The most bytes an import state takes.
pub const MAX_STATE_BYTES: usize = MAX_BODY_BYTES + 128 * 1024;
/// A gap the coordinator's retention opened: it no longer holds the next sequence.
pub const RETENTION: &str = "retention";
/// A gap a batch that did not verify opened: no frontier advance, an incident.
pub const UNVERIFIABLE: &str = "unverifiable";
/// A gap a batch that forked what the member holds opened.
pub const FORK: &str = "fork";

/// One required origin: a member of the coordinator's whose `events.ship` covers the resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub host_id: HostId,
    pub membership_id: [u8; 16],
    /// The manifest in force, its envelope as the coordinator signed it.
    pub manifest: Vec<u8>,
}

/// The required origins of a resource and their revision, as the coordinator's membership store
/// holds them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginSet {
    pub revision: [u8; 32],
    /// By `host_id`, each once.
    pub origins: Vec<Origin>,
    /// Each origin's space, by `host_id`: whose `data.attest` keys, registered at the
    /// coordinator, its batches verify under, one its rotation replaced included
    /// (`req1-iam-community.md` Key registration).
    pub spaces: Vec<(HostId, [u8; 16])>,
}

/// One run of an origin, as the coordinator's consumer holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRun {
    pub run: [u8; 16],
    /// The last sequence the coordinator admitted.
    pub acked: u64,
    /// The first sequence it still holds: below it, a gap of retention.
    pub oldest_retained: u64,
    /// The coordinator's own time it admitted the run's last batch, in seconds.
    pub admitted_at: Option<u64>,
    /// The digest of the record at `oldest_retained - 1`, as a batch envelope spells it, when the
    /// coordinator deleted a prefix: what the first batch it still holds chains from, so a member
    /// holding nothing of the run starts it there (BUG-0128).
    pub anchor: Option<String>,
}

/// One required origin's runs, and the `data.attest` keys its batches verify under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointOrigin {
    pub host_id: HostId,
    pub runs: Vec<CheckpointRun>,
    /// Every `data.attest` key its registrations registered at the coordinator, at most
    /// [`MAX_KEYS`], the suite's raw public keys: signed here, so a batch sealed under a key a
    /// rotation since replaced is verified as it was admitted.
    pub keys: Vec<Vec<u8>>,
}

/// The coordinator's observation checkpoint of a resource's required origins (owner decision of
/// 2026-10-18): what it held of each, at `issued_at`, for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub coordinator: HostId,
    pub resource: String,
    /// The digest of the required-origin set, [`revision`].
    pub revision: [u8; 32],
    /// By `host_id`, each once; every required origin, a new one with no run.
    pub origins: Vec<CheckpointOrigin>,
    /// The coordinator's time it signed the checkpoint, in seconds.
    pub issued_at: u64,
    /// The channel binding of the session's lease: a checkpoint answers one connection alone.
    pub channel_binding: [u8; 32],
    /// The `control.attest` epoch and key set it was signed under, filled by the signer.
    pub ring_epoch: u64,
    pub key_set_digest: [u8; 32],
}

impl Checkpoint {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut origins = Vec::with_capacity(self.origins.len());
        for origin in &self.origins {
            let mut runs = Vec::with_capacity(origin.runs.len());
            for run in &origin.runs {
                let mut fields = vec![
                    (Value::Int(1), Value::Bytes(run.run.to_vec())),
                    (Value::Int(2), uint(run.acked)?),
                    (Value::Int(3), uint(run.oldest_retained)?),
                ];
                if let Some(at) = run.admitted_at {
                    fields.push((Value::Int(4), uint(at)?));
                }
                if let Some(anchor) = &run.anchor {
                    fields.push((Value::Int(5), Value::Text(anchor.clone())));
                }
                runs.push(Value::Map(fields));
            }
            origins.push(Value::Map(vec![
                (
                    Value::Int(1),
                    Value::Bytes(origin.host_id.as_bytes().to_vec()),
                ),
                (Value::Int(2), Value::Array(runs)),
                (
                    Value::Int(3),
                    Value::Array(origin.keys.iter().cloned().map(Value::Bytes).collect()),
                ),
            ]));
        }
        encode(vec![
            (
                Value::Int(1),
                Value::Bytes(self.coordinator.as_bytes().to_vec()),
            ),
            (Value::Int(2), Value::Text(self.resource.clone())),
            (Value::Int(3), Value::Bytes(self.revision.to_vec())),
            (Value::Int(4), Value::Array(origins)),
            (Value::Int(5), uint(self.issued_at)?),
            (Value::Int(6), Value::Bytes(self.channel_binding.to_vec())),
            (Value::Int(7), uint(self.ring_epoch)?),
            (Value::Int(8), Value::Bytes(self.key_set_digest.to_vec())),
        ])
    }

    // conformance: boundary
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_BODY_BYTES {
            return Err(RecordError(
                "an import checkpoint is out of its bound".to_owned(),
            ));
        }
        let mut map = Labelled::read(bytes, "an import checkpoint")?;
        let coordinator = HostId::from_bytes(map.id(1)?);
        let resource = map.text(2)?;
        if resource.is_empty() || resource.len() > MAX_RESOURCE_BYTES {
            return Err(RecordError(format!(
                "an import checkpoint names a resource of 1 to {MAX_RESOURCE_BYTES} bytes"
            )));
        }
        let revision = map.fixed(3)?;
        let items = map.array(4)?;
        if items.len() > MAX_ORIGINS {
            return Err(RecordError(format!(
                "an import checkpoint names at most {MAX_ORIGINS} origins"
            )));
        }
        let mut origins = Vec::with_capacity(items.len());
        let mut runs_named = 0usize;
        for item in items {
            let mut origin = Labelled::from_value(item, "a checkpoint origin")?;
            let host_id = HostId::from_bytes(origin.id(1)?);
            let held = origin.array(2)?;
            runs_named += held.len();
            if runs_named > MAX_CHECKPOINT_RUNS {
                return Err(RecordError(format!(
                    "an import checkpoint names at most {MAX_CHECKPOINT_RUNS} runs"
                )));
            }
            let mut runs = Vec::with_capacity(held.len());
            for value in held {
                let mut run = Labelled::from_value(value, "a checkpoint run")?;
                let read = CheckpointRun {
                    run: run.id(1)?,
                    acked: run.uint(2)?,
                    oldest_retained: run.uint(3)?,
                    admitted_at: run.optional_uint(4)?,
                    anchor: run.optional_text(5)?,
                };
                run.finish()?;
                if let Some(anchor) = &read.anchor
                    && !(anchor.len() == 71
                        && anchor.strip_prefix("sha256:").is_some_and(|hex| {
                            hex.bytes()
                                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                        })
                        && read.oldest_retained > 1)
                {
                    return Err(RecordError(
                        "a checkpoint run's anchor is a record digest, below a deleted prefix"
                            .to_owned(),
                    ));
                }
                if read.oldest_retained == 0 || read.oldest_retained > read.acked + 1 {
                    return Err(RecordError(
                        "a checkpoint run holds from sequence 1 to past what it acknowledged"
                            .to_owned(),
                    ));
                }
                runs.push(read);
            }
            if !runs.windows(2).all(|pair| pair[0].run < pair[1].run) {
                return Err(RecordError(
                    "a checkpoint origin names its runs in order, each once".to_owned(),
                ));
            }
            let keys = origin.byte_strings(3)?;
            if keys.len() > MAX_KEYS || keys.iter().any(|key| key.len() > MAX_KEY_BYTES) {
                return Err(RecordError(format!(
                    "a checkpoint origin names at most {MAX_KEYS} keys, each a public key"
                )));
            }
            origin.finish()?;
            origins.push(CheckpointOrigin {
                host_id,
                runs,
                keys,
            });
        }
        if !origins
            .windows(2)
            .all(|pair| pair[0].host_id < pair[1].host_id)
        {
            return Err(RecordError(
                "an import checkpoint names its origins by host, each once".to_owned(),
            ));
        }
        let checkpoint = Self {
            coordinator,
            resource,
            revision,
            origins,
            issued_at: map.uint(5)?,
            channel_binding: map.fixed(6)?,
            ring_epoch: map.uint(7)?,
            key_set_digest: map.fixed(8)?,
        };
        map.finish()?;
        Ok(checkpoint)
    }
}

/// A durable hole in a ledger's imported history (`4-data-plane/5-data-plane-temporal.md`): never
/// removed by the importer; no means resolves one yet (BUG-0128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub origin: HostId,
    pub run: [u8; 16],
    /// The first sequence missing.
    pub from: u64,
    /// The last sequence missing, when known: below what the coordinator still holds.
    pub through: Option<u64>,
    /// [`RETENTION`], [`UNVERIFIABLE`] or [`FORK`].
    pub reason: String,
    /// The member's clock when it was first found.
    pub detected_at: u64,
    /// The origin set's revision it was found under.
    pub revision: [u8; 32],
    /// When an operator accepted it, by the member's clock, and who: an accepted gap no longer
    /// withholds `shared-bounded` decisions, and stays on the record (BUG-0128).
    pub accepted_at: Option<u64>,
    pub accepted_by: Option<String>,
}

/// What the member's Host keeps of one ledger's import (owner decision of 2026-10-19): the last
/// checkpoint it verified, when, under which origin set, and every gap found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The membership the checkpoint came over.
    pub membership_id: [u8; 16],
    pub revision: [u8; 32],
    /// The checkpoint as signed: a reader verifies it again with the coordinator's set.
    pub checkpoint: Vec<u8>,
    /// The member's clock when it verified the checkpoint: what freshness counts from.
    pub verified_at: u64,
    /// By `(origin, run, from)`, each once.
    pub gaps: Vec<Gap>,
}

impl State {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut gaps = Vec::with_capacity(self.gaps.len());
        for gap in &self.gaps {
            let mut fields = vec![
                (Value::Int(1), Value::Bytes(gap.origin.as_bytes().to_vec())),
                (Value::Int(2), Value::Bytes(gap.run.to_vec())),
                (Value::Int(3), uint(gap.from)?),
            ];
            if let Some(through) = gap.through {
                fields.push((Value::Int(4), uint(through)?));
            }
            fields.extend([
                (Value::Int(5), Value::Text(gap.reason.clone())),
                (Value::Int(6), uint(gap.detected_at)?),
                (Value::Int(7), Value::Bytes(gap.revision.to_vec())),
            ]);
            if let (Some(at), Some(by)) = (gap.accepted_at, &gap.accepted_by) {
                fields.push((Value::Int(8), uint(at)?));
                fields.push((Value::Int(9), Value::Text(by.clone())));
            }
            gaps.push(Value::Map(fields));
        }
        let bytes = encode(vec![
            (Value::Int(1), Value::Bytes(self.membership_id.to_vec())),
            (Value::Int(2), Value::Bytes(self.revision.to_vec())),
            (Value::Int(3), Value::Bytes(self.checkpoint.clone())),
            (Value::Int(4), uint(self.verified_at)?),
            (Value::Int(5), Value::Array(gaps)),
        ])?;
        if self.gaps.len() > MAX_GAPS || bytes.len() > MAX_STATE_BYTES {
            return Err(RecordError(
                "an import state is out of its bound".to_owned(),
            ));
        }
        Ok(bytes)
    }

    // conformance: boundary
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(RecordError(
                "an import state is out of its bound".to_owned(),
            ));
        }
        let mut map = Labelled::read(bytes, "an import state")?;
        let membership_id = map.id(1)?;
        let revision = map.fixed(2)?;
        let checkpoint = map.bytes(3)?;
        let verified_at = map.uint(4)?;
        let items = map.array(5)?;
        if items.len() > MAX_GAPS {
            return Err(RecordError(format!(
                "an import state keeps at most {MAX_GAPS} gaps"
            )));
        }
        let mut gaps = Vec::with_capacity(items.len());
        for item in items {
            let mut held = Labelled::from_value(item, "an import gap")?;
            let gap = Gap {
                origin: HostId::from_bytes(held.id(1)?),
                run: held.id(2)?,
                from: held.uint(3)?,
                through: held.optional_uint(4)?,
                reason: held.text(5)?,
                detected_at: held.uint(6)?,
                revision: held.fixed(7)?,
                accepted_at: held.optional_uint(8)?,
                accepted_by: held.optional_text(9)?,
            };
            held.finish()?;
            if gap.accepted_at.is_some() != gap.accepted_by.is_some()
                || gap
                    .accepted_by
                    .as_ref()
                    .is_some_and(|by| by.is_empty() || by.len() > 512)
            {
                return Err(RecordError(
                    "an accepted import gap names when and by whom".to_owned(),
                ));
            }
            if gap.from == 0
                || gap.through.is_some_and(|through| through < gap.from)
                || ![RETENTION, UNVERIFIABLE, FORK].contains(&gap.reason.as_str())
            {
                return Err(RecordError(
                    "an import gap names a range from 1 and a known reason".to_owned(),
                ));
            }
            gaps.push(gap);
        }
        if !gaps.windows(2).all(|pair| {
            (pair[0].origin, pair[0].run, pair[0].from)
                < (pair[1].origin, pair[1].run, pair[1].from)
        }) {
            return Err(RecordError(
                "an import state keeps its gaps in order, each once".to_owned(),
            ));
        }
        map.finish()?;
        Ok(Self {
            membership_id,
            revision,
            checkpoint,
            verified_at,
            gaps,
        })
    }

    /// How many gaps of `origin`'s run `run` are open: kept and not accepted.
    pub fn open_gaps(&self, origin: &HostId, run: &[u8; 16]) -> u64 {
        self.gaps
            .iter()
            .filter(|gap| gap.origin == *origin && gap.run == *run && gap.accepted_at.is_none())
            .count() as u64
    }

    /// Accepts every open gap of `origin`'s run `run`, at `at` by `by` (BUG-0128): answers how
    /// many. They stay kept, marked.
    pub fn accept_gaps(&mut self, origin: &HostId, run: &[u8; 16], at: u64, by: &str) -> u64 {
        let mut accepted = 0;
        for gap in &mut self.gaps {
            if gap.origin == *origin && gap.run == *run && gap.accepted_at.is_none() {
                gap.accepted_at = Some(at);
                gap.accepted_by = Some(by.to_owned());
                accepted += 1;
            }
        }
        accepted
    }

    /// Keeps `gap` unless one of the same run already starts at or before it: a gap is never
    /// removed, and one found again is not kept twice.
    pub fn keep_gap(&mut self, gap: Gap) -> bool {
        if self
            .gaps
            .iter()
            .any(|held| held.origin == gap.origin && held.run == gap.run && held.from <= gap.from)
        {
            return false;
        }
        self.gaps.push(gap);
        self.gaps.sort_by(|left, right| {
            (left.origin, left.run, left.from).cmp(&(right.origin, right.run, right.from))
        });
        true
    }

    /// The first sequence of `origin`'s run `run` a gap holds, when one does: the run is not
    /// imported past it.
    pub fn gapped_from(&self, origin: &HostId, run: &[u8; 16]) -> Option<u64> {
        self.gaps
            .iter()
            .filter(|gap| gap.origin == *origin && gap.run == *run)
            .map(|gap| gap.from)
            .min()
    }
}

#[cfg(test)]
pub(crate) mod tests;
