// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `events.import` task, contract version 1 (WP-6.2c; owner decisions of 2026-10-18 and
//! 2026-10-19).
//!
//! ```text
//! member       task session over a ledger resource, within the task's selector
//!   ─▶ { action: "origins" }
//! coordinator  every required origin of the resource, with its membership manifest, and one
//!              checkpoint over their runs, signed now by `control.attest`, bound to the session
//!   ─▶ { checkpoint, origins: [{ host_id, membership_id, manifest }] }
//! member       verifies the checkpoint under the `control.attest`, each manifest under the
//!              `host.operations`, the session's proof presented, then asks for each batch past
//!              what it holds, verified under the keys the checkpoint names for its origin
//!   ─▶ { action: "batch", host_id, run, seq }
//! coordinator  the batch covering `seq`, as the origin shipped it: the batch file and the ring
//!              statement it was verified under, the `ship_message` the origin sent
//! ```
//!
//! | Record             | Shape                                                                     |
//! | ------------------ | ------------------------------------------------------------------------- |
//! | import_request     | {1 action, 2? host_id, 3? run, 4? seq}                                    |
//! | import_origins     | {1 checkpoint, 2 origins}: each {1 host_id, 2 membership_id, 3 manifest}  |
//! | import_checkpoint  | {1 coordinator, 2 resource, 3 revision, 4 origins, 5 issued_at, 6 channel_binding, 7 ring_epoch, 8 key_set_digest}: each origin {1 host_id, 2 runs, 3 keys}, each run {1 run, 2 acked, 3 oldest_retained, 4? admitted_at} |
//! | import_state       | {1 membership_id, 2 revision, 3 checkpoint, 4 verified_at, 5 gaps}: what the member's Host keeps per ledger (WP-6.2c2a) |
//! | import_gap         | {1 origin, 2 run, 3 from, 4? through, 5 reason, 6 detected_at, 7 revision, |
//! |                    |  8? accepted_at, 9? accepted_by}                                           |
//!
//! The required origins are the coordinator's active members whose `events.ship` task covers the
//! resource (owner decision of 2026-10-19); their revision is the digest of each one's `host_id`
//! and membership, so a member joining or leaving moves it, and a manifest re-issued over the same
//! membership does not (after the review). A checkpoint is signed for every `origins` request, even when no origin has a new
//! record: its freshness is the member's age since it verified it, never an event's time.

use crate::membership::contracts::EVENTS_SHIP;
use crate::tasks::import::{Checkpoint, MAX_ORIGINS, Origin};
use permguard_core::identifier::HostId;
use sha2::{Digest as _, Sha256};

use permguard_core::domains::protected;
use permguard_objects::cbor::Value;
use permguard_objects::cose::Sign1;

use super::{MembershipError, public_of};
use permguard_host_core::manifest::{Manifest, Status};
use permguard_host_core::records::{Labelled, RecordError, encode, uint};
use permguard_host_core::rings::CONTROL_ATTEST;

/// The contract version this module speaks.
pub const VERSION: u64 = 1;
/// The request for the origins and their checkpoint.
pub const ORIGINS: &str = "origins";
/// The request for one batch of one origin's run.
pub const BATCH: &str = "batch";
/// The most bytes a request takes.
pub const MAX_REQUEST_BYTES: usize = 1024;

/// What a member asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The required origins, their manifests and a checkpoint signed now.
    Origins,
    /// The batch covering `seq` of `host_id`'s run `run`.
    Batch {
        host_id: HostId,
        run: [u8; 16],
        seq: u64,
    },
}

impl Request {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        match self {
            Self::Origins => encode(vec![(Value::Int(1), Value::Text(ORIGINS.to_owned()))]),
            Self::Batch { host_id, run, seq } => encode(vec![
                (Value::Int(1), Value::Text(BATCH.to_owned())),
                (Value::Int(2), Value::Bytes(host_id.as_bytes().to_vec())),
                (Value::Int(3), Value::Bytes(run.to_vec())),
                (Value::Int(4), uint(*seq)?),
            ]),
        }
    }

    // conformance: boundary
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(RecordError(
                "an import request is out of its bound".to_owned(),
            ));
        }
        let mut map = Labelled::read(bytes, "an import request")?;
        let action = map.text(1)?;
        let request = match action.as_str() {
            ORIGINS => Self::Origins,
            BATCH => {
                let seq = map.uint(4)?;
                if seq == 0 {
                    return Err(RecordError(
                        "an import request names a sequence from 1".to_owned(),
                    ));
                }
                Self::Batch {
                    host_id: HostId::from_bytes(map.id(2)?),
                    run: map.id(3)?,
                    seq,
                }
            }
            other => {
                return Err(RecordError(format!(
                    "`{other}` is not an import request action"
                )));
            }
        };
        map.finish()?;
        Ok(request)
    }
}

/// The coordinator's answer to [`Request::Origins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origins {
    /// The [`Checkpoint`], a COSE_Sign1 under the coordinator's `control.attest`.
    pub checkpoint: Vec<u8>,
    /// By `host_id`, each once.
    pub origins: Vec<Origin>,
}

impl Origins {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let bytes = encode(vec![
            (Value::Int(1), Value::Bytes(self.checkpoint.clone())),
            (
                Value::Int(2),
                Value::Array(
                    self.origins
                        .iter()
                        .map(|origin| {
                            Value::Map(vec![
                                (
                                    Value::Int(1),
                                    Value::Bytes(origin.host_id.as_bytes().to_vec()),
                                ),
                                (Value::Int(2), Value::Bytes(origin.membership_id.to_vec())),
                                (Value::Int(3), Value::Bytes(origin.manifest.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])?;
        bounded(bytes, "an import answer")
    }

    // conformance: boundary
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > crate::tasks::MAX_BODY_BYTES {
            return Err(RecordError(
                "an import answer is out of its bound".to_owned(),
            ));
        }
        let mut map = Labelled::read(bytes, "an import answer")?;
        let checkpoint = map.bytes(1)?;
        let items = map.array(2)?;
        if items.len() > MAX_ORIGINS {
            return Err(RecordError(format!(
                "an import answer names at most {MAX_ORIGINS} origins"
            )));
        }
        let mut origins = Vec::with_capacity(items.len());
        for item in items {
            let mut origin = Labelled::from_value(item, "an import origin")?;
            origins.push(Origin {
                host_id: HostId::from_bytes(origin.id(1)?),
                membership_id: origin.id(2)?,
                manifest: origin.bytes(3)?,
            });
            origin.finish()?;
        }
        if !origins
            .windows(2)
            .all(|pair| pair[0].host_id < pair[1].host_id)
        {
            return Err(RecordError(
                "an import answer names its origins by host, each once".to_owned(),
            ));
        }
        map.finish()?;
        Ok(Self {
            checkpoint,
            origins,
        })
    }
}

/// The revision of a required-origin set: SHA-256 over the canonical CBOR array of each origin's
/// `[host_id, membership_id]`, by `host_id`.
pub fn revision(origins: &[(HostId, [u8; 16])]) -> Result<[u8; 32], RecordError> {
    let mut sorted = origins.to_vec();
    sorted.sort();
    let mut items = Vec::with_capacity(sorted.len());
    for (host_id, membership_id) in sorted {
        items.push(Value::Array(vec![
            Value::Bytes(host_id.as_bytes().to_vec()),
            Value::Bytes(membership_id.to_vec()),
        ]));
    }
    let bytes = permguard_objects::cbor::encode(&Value::Array(items))
        .map_err(|error| RecordError(error.to_string()))?;
    Ok(Sha256::digest(bytes).into())
}

/// Verifies a checkpoint under `ring`, the coordinator's `control.attest` its session's proof
/// presented, bound to the Host identity it proved: the epoch and key set the checkpoint claims,
/// then the signature under the key its `kid` names. The claims are the caller's to check against
/// its session and resource.
pub fn verify_checkpoint(
    envelope: &[u8],
    ring: &crate::tasks::member::VerifiedRing,
) -> Result<Checkpoint, MembershipError> {
    let unverified = |detail: &str| MembershipError::Unverified(format!("a checkpoint: {detail}"));
    let sign1 = Sign1::decode(envelope).map_err(|error| unverified(&error.to_string()))?;
    let claimed = Checkpoint::decode(sign1.payload_unverified())
        .map_err(|error| unverified(&error.to_string()))?;
    if claimed.ring_epoch != ring.epoch || claimed.key_set_digest != ring.key_set_digest {
        return Err(unverified("signed under another `control.attest` set"));
    }
    let header = sign1
        .header()
        .map_err(|error| unverified(&error.to_string()))?;
    let (_, suite, public_key) = ring
        .keys
        .iter()
        .filter_map(|text| public_of(text))
        .find(|(kid, ..)| kid.as_bytes() == header.kid.as_slice())
        .ok_or_else(|| unverified("signed by no key of the coordinator's set"))?;
    let payload = sign1
        .verify(suite, &public_key, protected::EVENT_IMPORT_CHECKPOINT)
        .map_err(|error| unverified(&error.to_string()))?;
    Checkpoint::decode(payload).map_err(|error| unverified(&error.to_string()))
}

/// An `origins` answer the member verified: the checkpoint's claims and, for each origin other
/// than the member, its manifest and the keys the checkpoint names for it.
#[derive(Debug, Clone)]
pub struct VerifiedOrigins {
    pub checkpoint: Checkpoint,
    /// The required origins whose manifests verified, the member's own excluded.
    pub origins: Vec<(Origin, Manifest, Vec<Vec<u8>>)>,
    /// The origins whose manifests did not verify, by `host_id`: not imported this pass.
    pub unverified: Vec<HostId>,
}

/// Verifies an `origins` answer at the member (owner decision of 2026-10-18): the checkpoint
/// under `rings`, the coordinator's key sets the session's proof presented, `control.attest`; its
/// coordinator, ledger and channel the session's; its origin set the answer's, by revision. Then
/// each origin's manifest under the coordinator's `host.operations`, naming that origin, this
/// coordinator, its membership, `active`, and an `events.ship` task covering the ledger. A
/// manifest that does not verify leaves its origin out of the pass, never the whole answer.
pub fn verify_origins(
    answer: &Origins,
    coordinator: &permguard_host_core::published::Verified,
    rings: &crate::session::ProvedRings,
    member: &HostId,
    channel_binding: &[u8; 32],
    resource: &permguard_core::authz::Resource,
    now: u64,
) -> Result<VerifiedOrigins, MembershipError> {
    let unverified = |detail: &str| MembershipError::Unverified(format!("an import: {detail}"));
    let ring = super::verified_ring(&rings.attest, coordinator, CONTROL_ATTEST)?;
    let checkpoint = verify_checkpoint(&answer.checkpoint, &ring)?;
    if checkpoint.coordinator != coordinator.host_id {
        return Err(unverified("the checkpoint names another coordinator"));
    }
    if checkpoint.resource != resource.to_string() {
        return Err(unverified("the checkpoint names another ledger"));
    }
    if checkpoint.channel_binding != *channel_binding {
        return Err(unverified("the checkpoint answers another session"));
    }
    let named: Vec<(HostId, [u8; 16])> = answer
        .origins
        .iter()
        .map(|origin| (origin.host_id, origin.membership_id))
        .collect();
    let hosts: Vec<HostId> = answer.origins.iter().map(|origin| origin.host_id).collect();
    let checkpointed: Vec<HostId> = checkpoint
        .origins
        .iter()
        .map(|origin| origin.host_id)
        .collect();
    if hosts != checkpointed
        || revision(&named).map_err(|error| unverified(&error.to_string()))? != checkpoint.revision
    {
        return Err(unverified(
            "the origins answered are not the set the checkpoint signs",
        ));
    }
    let mut origins = Vec::new();
    let mut left_out = Vec::new();
    for origin in &answer.origins {
        if origin.host_id == *member {
            continue;
        }
        let verified = super::verify_manifest(
            &origin.manifest,
            coordinator,
            std::slice::from_ref(&rings.operations),
        )
        .ok()
        .map(|(held, _)| held)
        .filter(|held| {
            held.member.host_id == origin.host_id
                && held.membership_id == origin.membership_id
                && held.coordinator.host_id == coordinator.host_id
                && held.status == Status::Active
                && held.not_after > now
                && held.selector.contains(resource)
                && held.tasks.iter().any(|task| {
                    task.task_type == EVENTS_SHIP.task_type && task.selector.contains(resource)
                })
        });
        let keys = checkpoint
            .origins
            .iter()
            .find(|named| named.host_id == origin.host_id)
            .map(|named| named.keys.clone())
            .unwrap_or_default();
        match verified {
            Some(held) => origins.push((origin.clone(), held, keys)),
            None => left_out.push(origin.host_id),
        }
    }
    Ok(VerifiedOrigins {
        checkpoint,
        origins,
        unverified: left_out,
    })
}

fn bounded(bytes: Vec<u8>, what: &str) -> Result<Vec<u8>, RecordError> {
    if bytes.len() > crate::tasks::MAX_BODY_BYTES {
        return Err(RecordError(format!("{what} is out of its bound")));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
