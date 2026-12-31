// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host ships to its Audit Plane, the Host's side of `audit.ship`
//! (`req1-iam-community.md` Audit Plane): every trail it keeps, its own and each space's, records
//! and seals in the trail's order, to the one Audit Plane its platform record names.
//!
//! ```text
//! platform record ─▶ the active Audit Plane: its identifier, its Peer API (`peer`)
//! each trail      ─▶ its records and seals not yet acknowledged there, one batch at a time:
//!                    cut before a security record whose lower numbers are not acknowledged
//!                    (`order::shippable`), at most a batch's records and bytes
//!   ─▶ { audit_plane, trail, host_id, plane_id?, tenant, zone?, records, seals, anchor? }
//! Audit Plane     ─▶ kept first, then { audit_plane, trail, through?, seal?, received_at }
//! Host            ─▶ keeps the acknowledgement (`host/shipped.cbor`), and ships from there
//! ```
//!
//! | Rule        | Here                                                                                   |
//! | ----------- | -------------------------------------------------------------------------------------- |
//! | toward      | the Audit Plane the record names now: never one in its `history`, never another       |
//! | by whom     | a space's trail by that space ([`Shipper::Space`]), the Host's own by the Host ([`Shipper::Host`]), each with its own token |
//! | whole       | a trail's records and seals as the Host wrote them, never filtered: one trail, so one tenant, a batch |
//! | ordered     | a seal leaves once every record it covers left; a security record once every number below it is acknowledged or earlier in the batch; a record that names no key only with the seal covering it |
//! | sealed      | a trail holding a security record that carries a number and no seal covers is sealed as the pass starts, once, so both leave together and `restore reconcile` can replay it; if no key signs, or its day does not read, the record leaves all the same |
//! | kept        | nothing is dropped: a batch refused or unanswered is sent again at the next pass       |
//! | lost        | a trail that no longer holds the records after the last acknowledged sends the ones after them, once, for the Audit Plane to refuse as a gap and keep as evidence; asked first what it keeps, so none is ever taken for a continuation |
//! | unreadable  | a trail that lost records or cannot be read is named in [`Pass::unreadable`], and stops no other; the numbers of its space wait for it, since a lower one may be in it |
//! | restored    | a space restored and not reconciled ships nothing ([`Shipping::unreconciled`]): its own new records would stand where those the restore lost are missing |
//! | stated      | a heartbeat states each trail as the pass read it ([`Pass::heads`]): what was written since is the next pass's |
//! | bounded     | a pass reads one batch at a time, just before it leaves, and looks further only for what the batch depends on, [`LOOK_AHEAD`] records at most; [`PASS_BATCHES`] end it, and the next starts with the trail it stopped at |
//! | retention   | a day goes only once the seal that closes it is acknowledged ([`ShippedFloor`])        |
//!
//! A trail acknowledged by an Audit Plane the record no longer names is handed over to the active
//! one (Changing the Audit Plane): the Host writes in it the handover record, naming that Audit
//! Plane and the last checkpoint it acknowledged, and ships it from the record after that
//! checkpoint, the handover carried by the first batch, which binds every record past the
//! checkpoint to the active one. Until the active one acknowledges it, its records stay in the
//! Host's trails; an Audit Plane in the record's `history` that holds no trail any longer is
//! released ([`Pass::released`]). How a batch reaches the Audit Plane, the membership task on the
//! Peer API with the shipper's token, is [`AuditPlane`]'s.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::BoxFuture;
use permguard_core::authz::Resource;
use permguard_core::identifier::{HostId, Kind, PermguardId};
use permguard_core::platform::PlatformRecord;
use permguard_core::security::SecuritySeq;
use permguard_objects::cbor::Value;

use super::backlog::{
    HandedFrom, HandoverLook, Handovers, Lowest, Mark, Marks, Numbers, Records, Room, Unread,
    acknowledged_seal, envelope, sealed_past, seals_between, security_seq, view,
};
use super::checkpoint::{Anchor, envelope_digest, read_unverified};
use super::trail::{State, TrailStore, Unsealed};
use super::{Class, EgressFloor, Engine, HANDOVER, HeldTrail, ShippedTrails, trail_name};
use crate::session::Refusal;
use permguard_host_core::records::{Labelled, RecordError, encode, uint};
use permguard_host_core::storage::{Dir, format, write};

/// The contract version this module speaks.
pub const VERSION: u64 = 1;
/// The most records one batch carries: the task's `limits.max_batch_records` by default.
pub const MAX_BATCH_RECORDS: usize = 1000;
/// The most bytes one batch takes: the task's `limits.max_body_bytes` by default, 1 MiB.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;
/// What a batch's records leave of its bytes to the seals that cover them.
const SEAL_ROOM: usize = 32 * 1024;
/// The most batches one pass has acknowledged: a backlog leaves over as many passes as it takes.
pub const PASS_BATCHES: usize = 64;
/// The most records one pass reads looking through backlogs for what a batch depends on past it:
/// the lowest number of another trail, a handover record, the key epochs of a trail handed over.
pub const LOOK_AHEAD: usize = 50_000;
/// The most bytes an acknowledgement takes.
pub const MAX_ACK_BYTES: usize = 4096;
/// The most bytes the acknowledgements the Host keeps take.
pub const MAX_SHIPPED_BYTES: usize = 16 * 1024 * 1024;
/// The most trails the Host keeps an acknowledgement of.
const MAX_TRAILS: usize = 65_536;
/// The file below `host/` holding the acknowledgements.
pub const FILE: &str = "shipped.cbor";

/// Who ships a trail, with its own token toward the Audit Plane: the space that wrote it, with the
/// space's (`audit-member`), or the Host, its own trail, with the Host's (`host-member`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Shipper {
    Host,
    Space([u8; 16]),
}

impl Shipper {
    pub fn plane_id(self) -> Option<[u8; 16]> {
        match self {
            Self::Host => None,
            Self::Space(plane_id) => Some(plane_id),
        }
    }
}

/// Where the Host ships: the active Audit Plane of its platform record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub audit_plane: PermguardId,
    /// Its Peer API, where Hosts ship.
    pub peer: String,
}

impl Destination {
    /// The Audit Plane `record` names: the active one, never one of its `history`.
    pub fn of(record: &PlatformRecord) -> Self {
        Self {
            audit_plane: record.audit().identifier.clone(),
            peer: record.audit().peer.clone(),
        }
    }
}

/// One `audit.ship` batch: one trail's records and seals, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// The Audit Plane it is shipped to, which refuses a batch naming another; absent in a batch
    /// the Audit Plane keeps, written as an empty text.
    pub audit_plane: Option<PermguardId>,
    /// `<class>:<resource>`.
    pub trail: String,
    pub host_id: HostId,
    /// The space that wrote the trail; absent for the Host's own.
    pub plane_id: Option<[u8; 16]>,
    /// The tenant the trail is filed under: the one its resource names, `platform` for `host` and
    /// `plane/<plane>`, which name none.
    pub tenant: String,
    /// The zone the trail's resource names, only when it names one.
    pub zone: Option<String>,
    /// Each record's canonical CBOR, as the Host wrote and chained it, consecutive.
    pub records: Vec<Vec<u8>>,
    /// The checkpoints sealing them, COSE_Sign1 `permguard.audit.checkpoint.v1`, in order.
    pub seals: Vec<Vec<u8>>,
    /// The trail's `ANCHOR.cbor`, when retention deleted a prefix before the first batch.
    pub anchor: Option<Vec<u8>>,
    /// The trail's handover record, in the first batch a trail ships to an Audit Plane after
    /// another acknowledged it (Changing the Audit Plane): what binds the records past the
    /// checkpoint it names to the Audit Plane it is shipped to, the first of them included.
    pub handover: Option<Vec<u8>>,
}

/// An Audit Plane's identifier as a message carries it: `…/platform/audit-plane/<name>`, named, in
/// its canonical form; anything else, another kind or an unnamed one, is refused on read.
fn audit_plane(text: &str, what: &str) -> Result<PermguardId, RecordError> {
    PermguardId::parse(text)
        .ok()
        .filter(|identifier| identifier.kind() == Kind::AuditPlane)
        .ok_or_else(|| {
            RecordError(format!(
                "{what} names `{text}`, which is not an Audit Plane's identifier"
            ))
        })
}

fn bounded(bytes: &[u8], bound: usize, what: &str) -> Result<(), RecordError> {
    if bytes.len() > bound {
        return Err(RecordError(format!("{what} is out of its bound")));
    }
    Ok(())
}

fn byte_array(items: &[Vec<u8>]) -> Value {
    Value::Array(items.iter().cloned().map(Value::Bytes).collect())
}

impl Batch {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), uint(VERSION)?),
            (
                Value::Int(2),
                Value::Text(
                    self.audit_plane
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                ),
            ),
            (Value::Int(3), Value::Text(self.trail.clone())),
            (
                Value::Int(4),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
        ];
        if let Some(plane_id) = self.plane_id {
            pairs.push((Value::Int(5), Value::Bytes(plane_id.to_vec())));
        }
        pairs.push((Value::Int(6), Value::Text(self.tenant.clone())));
        if let Some(zone) = &self.zone {
            pairs.push((Value::Int(7), Value::Text(zone.clone())));
        }
        pairs.push((Value::Int(8), byte_array(&self.records)));
        pairs.push((Value::Int(9), byte_array(&self.seals)));
        if let Some(anchor) = &self.anchor {
            pairs.push((Value::Int(10), Value::Bytes(anchor.clone())));
        }
        if let Some(handover) = &self.handover {
            pairs.push((Value::Int(11), Value::Bytes(handover.clone())));
        }
        let bytes = encode(pairs)?;
        bounded(&bytes, MAX_BATCH_BYTES, "an audit.ship batch")?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes, MAX_BATCH_BYTES, "an audit.ship batch")?;
        let mut map = Labelled::read(bytes, "an audit.ship batch")?;
        let version = map.uint(1)?;
        if version != VERSION {
            return Err(RecordError(format!(
                "an audit.ship batch of version {version}; this build reads {VERSION}"
            )));
        }
        let named = map.text(2)?;
        let batch = Self {
            audit_plane: if named.is_empty() {
                None
            } else {
                Some(audit_plane(&named, "an audit.ship batch")?)
            },
            trail: map.text(3)?,
            host_id: HostId::from_bytes(map.id(4)?),
            plane_id: map.optional_id(5)?,
            tenant: map.text(6)?,
            zone: map.optional_text(7)?,
            records: map.byte_strings(8)?,
            seals: map.byte_strings(9)?,
            anchor: map.optional_bytes(10)?,
            handover: map.optional_bytes(11)?,
        };
        map.finish()?;
        if batch.records.len() > MAX_BATCH_RECORDS {
            return Err(RecordError(
                "an audit.ship batch carries too many records".to_owned(),
            ));
        }
        Ok(batch)
    }
}

/// What the Audit Plane answers: what it keeps of the trail now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub audit_plane: PermguardId,
    pub trail: String,
    /// The sequence of the last record kept; absent while it keeps none.
    pub through: Option<u64>,
    /// The digest of the last seal kept; absent while it keeps none.
    pub seal: Option<[u8; 32]>,
    /// The Audit Plane's clock, seconds.
    pub received_at: u64,
}

impl Ack {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), Value::Text(self.audit_plane.to_string())),
            (Value::Int(2), Value::Text(self.trail.clone())),
        ];
        if let Some(through) = self.through {
            pairs.push((Value::Int(3), uint(through)?));
        }
        if let Some(seal) = self.seal {
            pairs.push((Value::Int(4), Value::Bytes(seal.to_vec())));
        }
        pairs.push((Value::Int(5), uint(self.received_at)?));
        let bytes = encode(pairs)?;
        bounded(&bytes, MAX_ACK_BYTES, "an audit.ship acknowledgement")?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes, MAX_ACK_BYTES, "an audit.ship acknowledgement")?;
        let mut map = Labelled::read(bytes, "an audit.ship acknowledgement")?;
        let ack = Self {
            audit_plane: audit_plane(&map.text(1)?, "an audit.ship acknowledgement")?,
            trail: map.text(2)?,
            through: map.optional_uint(3)?,
            seal: map.optional_fixed(4)?,
            received_at: map.uint(5)?,
        };
        map.finish()?;
        Ok(ack)
    }
}

/// The most trails a heartbeat names: every trail the Host keeps an acknowledgement of.
pub const MAX_HEARTBEAT_TRAILS: usize = MAX_TRAILS;

/// One trail as a heartbeat states it: its last record and its last checkpoint on the Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailHead {
    /// `<class>:<resource>`.
    pub trail: String,
    /// The space that wrote it; absent for the Host's own.
    pub plane_id: Option<[u8; 16]>,
    /// The sequence of its last record; absent while it holds none.
    pub last_seq: Option<u64>,
    /// The digest of that record: which one it is, for another life of the trail may hold another at
    /// its sequence. Absent with `last_seq`, and from a Host that does not say it.
    pub last_record: Option<[u8; 32]>,
    /// The envelope digest of its last checkpoint; absent while it holds none.
    pub checkpoint: Option<[u8; 32]>,
    /// The Host cannot read the trail: named `<class>:<digest>` when it does not say what it is
    /// of, with neither a last record nor a checkpoint.
    pub unreadable: bool,
}

impl TrailHead {
    /// The head of `trail`, of the space `plane_id`, which stands at `state`; `None` when it could
    /// not be read.
    pub fn of(trail: String, plane_id: Option<[u8; 16]>, state: Option<&State>) -> Self {
        let last_seq = state.and_then(|state| state.next_seq.checked_sub(1));
        Self {
            trail,
            plane_id,
            last_seq,
            last_record: state
                .filter(|_| last_seq.is_some())
                .map(|state| *state.previous.raw()),
            checkpoint: state
                .and_then(|state| state.last_checkpoint.as_ref())
                .map(|sealed| *sealed.digest.raw()),
            unreadable: state.is_none(),
        }
    }
}

/// The head of a trail that does not say what it is of.
fn unread_head((_, unreadable): &(Class, Unreadable)) -> TrailHead {
    TrailHead::of(unreadable.trail.clone(), unreadable.plane_id, None)
}

/// `heads` as a heartbeat names them: each trail once, by space then trail.
fn in_order(mut heads: Vec<TrailHead>) -> Vec<TrailHead> {
    heads.sort_by(|left, right| (left.plane_id, &left.trail).cmp(&(right.plane_id, &right.trail)));
    heads.dedup_by(|left, right| (left.plane_id, &left.trail) == (right.plane_id, &right.trail));
    heads
}

/// `audit.ship` with no batch (`req1-iam-community.md` Audit Plane, Heartbeat): sent with the
/// Host's own token once a pass has nothing more to ship, so the Audit Plane hears from the Host
/// even when nothing happened, and sees a trail that stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    /// The Audit Plane it is sent to, which refuses one naming another.
    pub audit_plane: PermguardId,
    pub host_id: HostId,
    pub boot_id: [u8; 16],
    /// The claim generation on a volume, the lease generation on a shared Host.
    pub generation: crate::membership::registration::record::Generation,
    /// Each trail of the Host, its own and its spaces', in order, but those of a space restored and
    /// not reconciled yet: the Host has nothing true to say of them.
    pub trails: Vec<TrailHead>,
    /// The trails this Audit Plane keeps less of than it acknowledged before, in order
    /// (`req1-iam-community.md` Restore and clone, `audit_rollback`): empty while there is none.
    pub audit_rollback: Vec<RolledBack>,
    /// Sent by a Host that stops gracefully, its last: the Audit Plane ends every `audit.ship`
    /// session of this boot, so the next boot registers at once, never refused as a clone.
    pub stopping: bool,
    /// When the Host's storage was last restored, by its own clock; absent when it never was. What
    /// it stated of a space before that restore no longer stands once it states the space again: a
    /// trail made after the backup may be gone for good.
    pub restored_at: Option<u64>,
}

/// A trail whose Audit Plane keeps less than it acknowledged to the Host, or refuses as a gap what
/// follows it (`audit_rollback`): an Audit Plane restored from an older backup, or a Host that lost
/// the records in between. What only the Host's acknowledgement remembers is
/// reported, never rebuilt (`req1-iam-community.md` Restore and clone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolledBack {
    /// `<class>:<resource>`.
    pub trail: String,
    /// The space that wrote it; absent for the Host's own.
    pub plane_id: Option<[u8; 16]>,
    /// The last record the Audit Plane acknowledged to the Host.
    pub acknowledged: Option<u64>,
    /// The last record it keeps now; absent when it keeps none, or did not say.
    pub kept: Option<u64>,
}

/// A trail that cannot be shipped past a point: it lost records, or cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// `<class>:<resource>`, or `<class>:<digest>` when it does not say what it is of.
    pub trail: String,
    /// The space that wrote it; absent for the Host's own.
    pub plane_id: Option<[u8; 16]>,
    pub reason: String,
}

impl RolledBack {
    fn value(&self) -> Result<Value, RecordError> {
        let mut entry = vec![(Value::Int(1), Value::Text(self.trail.clone()))];
        if let Some(plane_id) = self.plane_id {
            entry.push((Value::Int(2), Value::Bytes(plane_id.to_vec())));
        }
        if let Some(acknowledged) = self.acknowledged {
            entry.push((Value::Int(3), uint(acknowledged)?));
        }
        if let Some(kept) = self.kept {
            entry.push((Value::Int(4), uint(kept)?));
        }
        Ok(Value::Map(entry))
    }

    fn read(entry: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(entry, "an audit_rollback trail")?;
        let rolled = Self {
            trail: map.text(1)?,
            plane_id: map.optional_id(2)?,
            acknowledged: map.optional_uint(3)?,
            kept: map.optional_uint(4)?,
        };
        map.finish()?;
        Ok(rolled)
    }
}

/// The member `label` of a heartbeat, present only as `true`: what does not hold is not said.
fn only_true(map: &mut Labelled, label: i64, name: &str) -> Result<bool, RecordError> {
    match map.optional_boolean(label)? {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => Err(RecordError(format!(
            "an audit.ship heartbeat says `{name}` only as true"
        ))),
    }
}

impl Heartbeat {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        use crate::membership::registration::record::Generation;
        if self.trails.len() > MAX_HEARTBEAT_TRAILS {
            return Err(RecordError(
                "an audit.ship heartbeat names too many trails".to_owned(),
            ));
        }
        let mut trails = Vec::with_capacity(self.trails.len());
        for head in &self.trails {
            let mut entry = vec![(Value::Int(1), Value::Text(head.trail.clone()))];
            if let Some(plane_id) = head.plane_id {
                entry.push((Value::Int(2), Value::Bytes(plane_id.to_vec())));
            }
            if let Some(last_seq) = head.last_seq {
                entry.push((Value::Int(3), uint(last_seq)?));
            }
            if let Some(checkpoint) = head.checkpoint {
                entry.push((Value::Int(4), Value::Bytes(checkpoint.to_vec())));
            }
            if head.unreadable {
                entry.push((Value::Int(5), Value::Bool(true)));
            }
            if let Some(last_record) = head.last_record {
                entry.push((Value::Int(6), Value::Bytes(last_record.to_vec())));
            }
            trails.push(Value::Map(entry));
        }
        let generation = match self.generation {
            Generation::Claim(value) => (Value::Int(5), uint(value)?),
            Generation::Lease(value) => (Value::Int(6), uint(value)?),
        };
        let mut pairs = vec![
            (Value::Int(1), uint(VERSION)?),
            (Value::Int(2), Value::Text(self.audit_plane.to_string())),
            (
                Value::Int(3),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(4), Value::Bytes(self.boot_id.to_vec())),
            generation,
            (Value::Int(7), Value::Array(trails)),
        ];
        if !self.audit_rollback.is_empty() {
            if self.audit_rollback.len() > MAX_HEARTBEAT_TRAILS {
                return Err(RecordError(
                    "an audit.ship heartbeat names too many trails rolled back".to_owned(),
                ));
            }
            pairs.push((
                Value::Int(8),
                Value::Array(
                    self.audit_rollback
                        .iter()
                        .map(RolledBack::value)
                        .collect::<Result<_, _>>()?,
                ),
            ));
        }
        if self.stopping {
            pairs.push((Value::Int(9), Value::Bool(true)));
        }
        if let Some(restored_at) = self.restored_at {
            pairs.push((Value::Int(10), uint(restored_at)?));
        }
        let bytes = encode(pairs)?;
        bounded(&bytes, MAX_BATCH_BYTES, "an audit.ship heartbeat")?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        use crate::membership::registration::record::Generation;
        bounded(bytes, MAX_BATCH_BYTES, "an audit.ship heartbeat")?;
        let mut map = Labelled::read(bytes, "an audit.ship heartbeat")?;
        let version = map.uint(1)?;
        if version != VERSION {
            return Err(RecordError(format!(
                "an audit.ship heartbeat of version {version}; this build reads {VERSION}"
            )));
        }
        let audit_plane = audit_plane(&map.text(2)?, "an audit.ship heartbeat")?;
        let host_id = HostId::from_bytes(map.id(3)?);
        let boot_id = map.id(4)?;
        let generation = match (map.optional_uint(5)?, map.optional_uint(6)?) {
            (Some(value), None) => Generation::Claim(value),
            (None, Some(value)) => Generation::Lease(value),
            _ => {
                return Err(RecordError(
                    "an audit.ship heartbeat names one generation: `claim_generation` on a volume \
                     or `lease_generation` on a shared Host"
                        .to_owned(),
                ));
            }
        };
        let entries = map.array(7)?;
        let rolled = map.optional_array(8)?.unwrap_or_default();
        let stopping = only_true(&mut map, 9, "stopping")?;
        let restored_at = map.optional_uint(10)?;
        map.finish()?;
        if entries.len() > MAX_HEARTBEAT_TRAILS || rolled.len() > MAX_HEARTBEAT_TRAILS {
            return Err(RecordError(
                "an audit.ship heartbeat names too many trails".to_owned(),
            ));
        }
        let mut audit_rollback: Vec<RolledBack> = Vec::with_capacity(rolled.len());
        for entry in rolled {
            let rolled = RolledBack::read(entry)?;
            if audit_rollback.last().is_some_and(|before| {
                (before.plane_id, &before.trail) >= (rolled.plane_id, &rolled.trail)
            }) {
                return Err(RecordError(
                    "an audit.ship heartbeat names each trail rolled back once, in order"
                        .to_owned(),
                ));
            }
            audit_rollback.push(rolled);
        }
        let mut trails: Vec<TrailHead> = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut map = Labelled::from_value(entry, "an audit.ship heartbeat trail")?;
            let head = TrailHead {
                trail: map.text(1)?,
                plane_id: map.optional_id(2)?,
                last_seq: map.optional_uint(3)?,
                checkpoint: map.optional_fixed(4)?,
                unreadable: only_true(&mut map, 5, "unreadable")?,
                last_record: map.optional_fixed(6)?,
            };
            map.finish()?;
            if head.last_record.is_some() && head.last_seq.is_none() {
                return Err(RecordError(
                    "an audit.ship heartbeat states the digest of a trail's last record without its \
                     sequence"
                        .to_owned(),
                ));
            }
            if head.unreadable && (head.last_seq.is_some() || head.checkpoint.is_some()) {
                return Err(RecordError(
                    "an audit.ship heartbeat states neither the last record nor the checkpoint of \
                     a trail it cannot read"
                        .to_owned(),
                ));
            }
            // Canonical: each trail once, by space then trail, as the Host keeps them.
            if trails.last().is_some_and(|before| {
                (before.plane_id, &before.trail) >= (head.plane_id, &head.trail)
            }) {
                return Err(RecordError(
                    "an audit.ship heartbeat names each trail once, in order".to_owned(),
                ));
            }
            trails.push(head);
        }
        Ok(Self {
            audit_plane,
            host_id,
            boot_id,
            generation,
            trails,
            audit_rollback,
            stopping,
            restored_at,
        })
    }
}

/// What the Audit Plane answers a heartbeat: that it heard the Host, by its clock, and what it
/// keeps of each trail the heartbeat states, so the Host tells an Audit Plane that keeps less than
/// it acknowledged (`audit_rollback`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatAck {
    pub audit_plane: PermguardId,
    pub host_id: HostId,
    /// The Audit Plane's clock, seconds.
    pub received_at: u64,
    /// Each trail the heartbeat states, in its order, with the last record kept here.
    pub kept: Vec<TrailKept>,
}

/// One trail as the Audit Plane keeps it, answered to a heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailKept {
    /// `<class>:<resource>`.
    pub trail: String,
    pub plane_id: Option<[u8; 16]>,
    /// The sequence of the last record kept; absent while it keeps none.
    pub through: Option<u64>,
}

/// The most bytes a heartbeat's acknowledgement takes: a heartbeat's, since it answers every
/// trail the heartbeat states.
pub const MAX_HEARTBEAT_ACK_BYTES: usize = MAX_BATCH_BYTES;

impl HeartbeatAck {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        if self.kept.len() > MAX_HEARTBEAT_TRAILS {
            return Err(RecordError(
                "an audit.ship heartbeat acknowledgement names too many trails".to_owned(),
            ));
        }
        let mut pairs = vec![
            (Value::Int(1), Value::Text(self.audit_plane.to_string())),
            (
                Value::Int(2),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(3), uint(self.received_at)?),
        ];
        if !self.kept.is_empty() {
            let mut kept = Vec::with_capacity(self.kept.len());
            for trail in &self.kept {
                let mut entry = vec![(Value::Int(1), Value::Text(trail.trail.clone()))];
                if let Some(plane_id) = trail.plane_id {
                    entry.push((Value::Int(2), Value::Bytes(plane_id.to_vec())));
                }
                if let Some(through) = trail.through {
                    entry.push((Value::Int(3), uint(through)?));
                }
                kept.push(Value::Map(entry));
            }
            pairs.push((Value::Int(4), Value::Array(kept)));
        }
        let bytes = encode(pairs)?;
        bounded(
            &bytes,
            MAX_HEARTBEAT_ACK_BYTES,
            "an audit.ship heartbeat acknowledgement",
        )?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(
            bytes,
            MAX_HEARTBEAT_ACK_BYTES,
            "an audit.ship heartbeat acknowledgement",
        )?;
        let mut map = Labelled::read(bytes, "an audit.ship heartbeat acknowledgement")?;
        let audit_plane = audit_plane(&map.text(1)?, "an audit.ship heartbeat acknowledgement")?;
        let host_id = HostId::from_bytes(map.id(2)?);
        let received_at = map.uint(3)?;
        let entries = map.optional_array(4)?.unwrap_or_default();
        map.finish()?;
        if entries.len() > MAX_HEARTBEAT_TRAILS {
            return Err(RecordError(
                "an audit.ship heartbeat acknowledgement names too many trails".to_owned(),
            ));
        }
        let mut kept = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut map = Labelled::from_value(entry, "a trail kept")?;
            kept.push(TrailKept {
                trail: map.text(1)?,
                plane_id: map.optional_id(2)?,
                through: map.optional_uint(3)?,
            });
            map.finish()?;
        }
        Ok(Self {
            audit_plane,
            host_id,
            received_at,
            kept,
        })
    }
}

/// What the Host keeps of one trail's acknowledgement: by which Audit Plane, the last record and
/// the last seal it kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acked {
    pub audit_plane: PermguardId,
    pub through: Option<u64>,
    /// The seal's file name in the trail, and its envelope's digest.
    pub seal: Option<(String, [u8; 32])>,
}

/// Every acknowledgement the Host keeps, by shipper and trail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shipped(pub BTreeMap<(Shipper, String), Acked>);

impl Shipped {
    /// The acknowledgement of `trail` shipped by `shipper`.
    pub fn of(&self, shipper: Shipper, trail: &str) -> Option<&Acked> {
        self.0.get(&(shipper, trail.to_owned()))
    }

    /// The trails `ack` shows its Audit Plane keeping less of than it acknowledged to this Host:
    /// a last record kept below the one acknowledged, or none kept of a trail it acknowledged
    /// records of (`req1-iam-community.md` Restore and clone, `audit_rollback`).
    pub fn rolled_back(&self, ack: &HeartbeatAck) -> Vec<RolledBack> {
        ack.kept
            .iter()
            .filter_map(|kept| {
                let shipper = kept.plane_id.map_or(Shipper::Host, Shipper::Space);
                let acked = self
                    .of(shipper, &kept.trail)
                    .filter(|acked| acked.audit_plane == ack.audit_plane)?;
                let acknowledged = acked.through?;
                kept.through
                    .is_none_or(|through| through < acknowledged)
                    .then(|| RolledBack {
                        trail: kept.trail.clone(),
                        plane_id: kept.plane_id,
                        acknowledged: Some(acknowledged),
                        kept: kept.through,
                    })
            })
            .collect()
    }

    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        if self.0.len() > MAX_TRAILS {
            return Err(RecordError(
                "the acknowledgements name too many trails".to_owned(),
            ));
        }
        let mut entries = Vec::with_capacity(self.0.len());
        for ((shipper, trail), acked) in &self.0 {
            let mut entry = vec![(Value::Int(1), Value::Text(trail.clone()))];
            if let Some(plane_id) = shipper.plane_id() {
                entry.push((Value::Int(2), Value::Bytes(plane_id.to_vec())));
            }
            entry.push((Value::Int(3), Value::Text(acked.audit_plane.to_string())));
            if let Some(through) = acked.through {
                entry.push((Value::Int(4), uint(through)?));
            }
            if let Some((name, digest)) = &acked.seal {
                entry.push((Value::Int(5), Value::Text(name.clone())));
                entry.push((Value::Int(6), Value::Bytes(digest.to_vec())));
            }
            entries.push(Value::Map(entry));
        }
        let bytes = encode(vec![
            (Value::Int(1), uint(VERSION)?),
            (Value::Int(2), Value::Array(entries)),
        ])?;
        bounded(&bytes, MAX_SHIPPED_BYTES, "the audit.ship acknowledgements")?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes, MAX_SHIPPED_BYTES, "the audit.ship acknowledgements")?;
        let mut map = Labelled::read(bytes, "the audit.ship acknowledgements")?;
        let version = map.uint(1)?;
        if version != VERSION {
            return Err(RecordError(format!(
                "the audit.ship acknowledgements are of version {version}; this build reads \
                 {VERSION}"
            )));
        }
        let entries = map.array(2)?;
        map.finish()?;
        if entries.len() > MAX_TRAILS {
            return Err(RecordError(
                "the acknowledgements name too many trails".to_owned(),
            ));
        }
        let mut held = BTreeMap::new();
        for entry in entries {
            let mut map = Labelled::from_value(entry, "an audit.ship acknowledgement kept")?;
            let trail = map.text(1)?;
            let shipper = map.optional_id(2)?.map_or(Shipper::Host, Shipper::Space);
            let audit_plane = audit_plane(&map.text(3)?, "an audit.ship acknowledgement kept")?;
            let through = map.optional_uint(4)?;
            let seal = match (map.optional_text(5)?, map.optional_fixed::<32>(6)?) {
                (None, None) => None,
                (Some(name), Some(digest)) => Some((name, digest)),
                _ => {
                    return Err(RecordError(
                        "an acknowledgement kept names a seal without its digest".to_owned(),
                    ));
                }
            };
            map.finish()?;
            let acked = Acked {
                audit_plane,
                through,
                seal,
            };
            // Canonical: each trail once, in order, as `encode` writes them.
            if held.keys().next_back() >= Some(&(shipper, trail.clone())) {
                return Err(RecordError(
                    "the acknowledgements name each trail once, in order".to_owned(),
                ));
            }
            held.insert((shipper, trail), acked);
        }
        Ok(Self(held))
    }
}

/// Where the Host keeps its acknowledgements: on a volume [`VolumeShipped`].
pub trait ShippedStore: Send + Sync {
    /// Every acknowledgement kept, none before the first.
    fn load(&self) -> Result<Shipped, String>;
    /// Replaces them, durably, before the call returns.
    fn store(&self, shipped: &Shipped) -> Result<(), String>;
}

/// The acknowledgements of a Host on a backend that is not a volume, as its composition hands them
/// to the runtime: one row of the Host's shared state on `postgresql-s3`.
pub struct ShippedState(pub Arc<dyn ShippedStore>);

/// The acknowledgements of a Host on a volume: `host/shipped.cbor`.
pub struct VolumeShipped {
    host: std::path::PathBuf,
}

impl VolumeShipped {
    /// The acknowledgements below the volume at `root`.
    pub fn new(root: &std::path::Path) -> Self {
        Self {
            host: root.join(permguard_host_core::storage::volume::HOST),
        }
    }

    fn dir(&self) -> Result<Dir, String> {
        Dir::open(&self.host).map_err(|error| error.to_string())
    }
}

impl ShippedStore for VolumeShipped {
    fn load(&self) -> Result<Shipped, String> {
        let body = write::read_view(&self.dir()?, FILE, format::VIEW)
            .map_err(|error| format!("reading host/{FILE}: {error}"))?;
        body.map_or_else(
            || Ok(Shipped::default()),
            |body| Shipped::decode(&body).map_err(|error| format!("host/{FILE}: {error}")),
        )
    }

    fn store(&self, shipped: &Shipped) -> Result<(), String> {
        let body = shipped.encode().map_err(|error| error.to_string())?;
        write::replace_view(&self.dir()?, FILE, format::VIEW, &body)
            .map_err(|error| format!("writing host/{FILE}: {error}"))
    }
}

/// How a batch reaches the Audit Plane: the `audit.ship` membership task on its Peer API, with
/// the shipper's own token toward it, or the facade of the Audit Plane this process runs, with the
/// same token verified by the process's authenticator. Answers what the Audit Plane keeps, or why
/// it refused.
pub trait AuditPlane: Send + Sync {
    /// Refuses `shipper` when it is known already, before anything is read of its trails, that no
    /// batch of its reaches the Audit Plane now.
    fn ready(&self, _destination: &Destination, _shipper: Shipper) -> Result<(), Refusal> {
        Ok(())
    }

    fn ship<'a>(
        &'a self,
        destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, Refusal>>;

    /// `audit.ship` with no batch, with the Host's own token.
    fn heartbeat<'a>(
        &'a self,
        destination: &'a Destination,
        heartbeat: &'a Heartbeat,
    ) -> BoxFuture<'a, Result<HeartbeatAck, Refusal>>;
}

/// What one pass shipped.
#[derive(Debug, Default)]
pub struct Pass {
    /// Batches the Audit Plane acknowledged.
    pub shipped: usize,
    /// Trails still behind: a batch refused or unanswered, sent again at the next pass.
    pub behind: usize,
    /// Trails acknowledged by an Audit Plane the record no longer names, handed over to the active
    /// one and not acknowledged there yet: their records stay in the Host's trails meanwhile.
    pub waiting: usize,
    /// The Audit Planes of the record's `history` that acknowledge none of the Host's trails any
    /// longer, every handover from them acknowledged by the active one: the Host's membership
    /// there ends ([`crate::membership::registration::host::release`]).
    pub released: Vec<String>,
    /// The refusals met, by trail: on `infrastructure_mismatch` the caller asks the Platform
    /// Plane's document again at once (Platform Plane, Refresh).
    pub refused: Vec<(String, Refusal)>,
    /// The trails whose next batch, right after what the Audit Plane acknowledged, it refused as
    /// a gap, in this pass or in one before it: it no longer keeps what it acknowledged, or the
    /// Host no longer holds what follows (`audit_rollback`).
    pub rolled_back: Vec<RolledBack>,
    /// The trails that lost records or cannot be read, found by this pass or by one before it.
    pub unreadable: Vec<Unreadable>,
    /// Every trail the Host ships as the pass read it, in a heartbeat's order: what one states. A
    /// pass acknowledged whole leaves the Audit Plane holding all of it, whatever the Host wrote
    /// meanwhile.
    pub heads: Vec<TrailHead>,
    /// How many of the trails behind no pass can move: refused, unreadable, or waiting for the
    /// `security_seq` one of those holds.
    pub stuck: usize,
    /// The trails a batch of which the Audit Plane acknowledged in this pass.
    pub acknowledged: BTreeSet<(Option<[u8; 16]>, String)>,
    /// Whether the pass ended at its own bound with more it could do: the next one goes on at
    /// once, not an interval later.
    pub more: bool,
    /// Whether a trail handed over waits for key epochs the Host's registration does not carry,
    /// not asked for before: the Host registers again at once.
    pub register: bool,
}

/// One trail's backlog as a pass goes through it: where it stands, never what it holds.
struct Due {
    shipper: Shipper,
    /// The trail: the space it is kept apart in, its class and its resource.
    held: HeldTrail,
    trail: String,
    /// The last record acknowledged, or the last one retention deleted before the first batch;
    /// for a trail handed over, the last record the checkpoint it is handed over from covers.
    through: Option<u64>,
    /// The sequence the pass ships the trail up to, left out: the trail's next when it started.
    end: u64,
    /// The last seal acknowledged, or the checkpoint the trail is handed over from.
    sealed: Option<String>,
    /// The trail's newest seal when the pass started.
    last_seal: Option<String>,
    anchor: Option<Vec<u8>>,
    /// Whether nothing was ever acknowledged: the first batch carries the anchor.
    first: bool,
    /// The handover record the trail's first batch to the active Audit Plane carries, while that
    /// Audit Plane has acknowledged nothing of it.
    handover: Option<Vec<u8>>,
    /// Whether it is handed over and the active Audit Plane acknowledged nothing of it yet.
    waiting: bool,
    /// Whether the pass ships no more of it.
    stopped: bool,
    /// Whether nothing of it may leave now, its numbers or a seal waited for.
    idle: bool,
    /// Whether the Audit Plane answered and refused it: what the next pass sends is the same.
    refused: bool,
    /// Whether it can be read where it goes on, or why not; `None` while the pass did not try.
    read: Option<Result<(), String>>,
}

impl Due {
    /// The first record not acknowledged.
    fn from(&self) -> u64 {
        self.through.map_or(0, |through| through + 1)
    }

    /// Whether a record or a seal of it is not acknowledged, or its handover is not.
    fn behind(&self) -> bool {
        self.waiting
            || self.from() < self.end
            || sealed_past(self.last_seal.as_deref(), self.sealed.as_deref())
    }

    /// The trail by the space that wrote it, and its name.
    fn key(&self) -> TrailKey {
        (self.shipper.plane_id(), self.trail.clone())
    }

    /// Whether it is behind and no pass can move it, whatever the other trails do.
    fn blocked(&self) -> bool {
        self.behind() && (self.refused || matches!(self.read, Some(Err(_))))
    }

    /// The Audit Plane refused as a gap what follows what it acknowledged: said in `pass`, unless
    /// it never acknowledged a record of the trail.
    fn refused_as_gap(&mut self, pass: &mut Pass) {
        if self.first || self.waiting || self.through.is_none() {
            return;
        }
        self.refused = true;
        pass.rolled_back.push(RolledBack {
            trail: self.trail.clone(),
            plane_id: self.shipper.plane_id(),
            acknowledged: self.through,
            kept: None,
        });
    }
}

/// A trail by the space that wrote it, the Host's own under `None`, and its name.
type TrailKey = (Option<[u8; 16]>, String);

/// A record of the next batch, and where the one after it starts.
struct Next {
    bytes: Vec<u8>,
    seq: u64,
    number: Option<SecuritySeq>,
    /// Whether it names no key.
    keyless: bool,
    hands_over: bool,
    after: Option<Mark>,
}

/// A batch ready to leave, and what stands once it is acknowledged.
struct Ready {
    batch: Batch,
    /// The last record it carries.
    through: Option<u64>,
    after: Option<Mark>,
    /// The last seal it carries: its name and its envelope's digest.
    seal: Option<(String, [u8; 32])>,
    /// The records before it the trail does not hold, when it is only the evidence of their loss.
    loss: Option<String>,
    /// Whether it starts with a handover record, which may start a trail an Audit Plane keeps
    /// nothing of.
    hands_over: bool,
}

/// What an Audit Plane answers it keeps of a trail that lost the records after those acknowledged.
enum Kept {
    /// Records past them, up to this one: their acknowledgement did not reach the Host.
    Past(u64),
    /// The trail, and no more of it than it acknowledged.
    NoMore,
    Nothing,
    /// It did not say.
    Unknown(Refusal),
}

fn another_batch() -> Refusal {
    Refusal {
        code: permguard_core::codes::common::INVALID_ARGUMENT,
        reason: "the Audit Plane acknowledged another batch".to_owned(),
    }
}

/// The tenant a trail of `resource` is filed under, and the zone it names: `platform` for `host`
/// and `plane/<plane>`, which name none ([`Resource::filed_under`]).
fn tenant_and_zone(resource: &str) -> Result<(String, Option<String>), String> {
    let parsed = Resource::parse(resource)
        .map_err(|error| format!("the trail's resource `{resource}`: {error}"))?;
    Ok((
        parsed.filed_under().to_string(),
        parsed.zone_id().map(ToOwned::to_owned),
    ))
}

/// Ships the Host's trails to its Audit Plane.
pub struct Shipping {
    engine: Arc<Engine>,
    shipped: Arc<dyn ShippedStore>,
    host_id: HostId,
    /// The spaces whose trails wait for their reconcile ([`Shipping::unreconciled`]).
    unreconciled: BTreeSet<Shipper>,
    /// Where the first record not acknowledged of each trail is.
    marks: Marks,
    /// The lowest `security_seq` of each trail's backlog.
    numbers: Numbers,
    /// The lowest `security_seq` no seal of each trail covers.
    unsealed: Numbers,
    /// What the trails handed over need.
    handovers: Handovers,
    /// The epochs [`Shipping::handed_over_epochs`] answered last: those the Host's registration at
    /// the active Audit Plane carries. `None` where nothing asks for them.
    registered: Mutex<Option<BTreeSet<u64>>>,
    /// The epochs each trail handed over asked a registration for: asked once.
    asked: Mutex<BTreeMap<HeldTrail, BTreeSet<u64>>>,
    /// The losses whose evidence an Audit Plane refused, by trail: that Audit Plane, and the first
    /// record lost.
    gaps: Mutex<BTreeMap<HeldTrail, (PermguardId, u64)>>,
    /// The trails that lost records or cannot be read, said once each, with why.
    unreadable: Mutex<BTreeMap<TrailKey, String>>,
    /// The trail the next pass starts with: the one after the last a pass reached before it ended,
    /// so no trail waits for the backlog of another.
    turn: AtomicUsize,
    /// What bounds a pass: [`PASS_BATCHES`] and [`LOOK_AHEAD`], unless a test says.
    batches: usize,
    look_ahead: usize,
}

impl Shipping {
    pub fn new(engine: Arc<Engine>, shipped: Arc<dyn ShippedStore>, host_id: HostId) -> Self {
        Self {
            engine,
            shipped,
            host_id,
            unreconciled: BTreeSet::new(),
            marks: Marks::default(),
            numbers: Numbers::default(),
            unsealed: Numbers::default(),
            handovers: Handovers::default(),
            registered: Mutex::new(None),
            asked: Mutex::default(),
            gaps: Mutex::default(),
            unreadable: Mutex::default(),
            turn: AtomicUsize::new(0),
            batches: PASS_BATCHES,
            look_ahead: LOOK_AHEAD,
        }
    }

    /// The same, the trails of `spaces` kept from the Audit Plane and stated to it by no heartbeat:
    /// restored and not reconciled, they go on from an older record than the Audit Plane may have
    /// been told of, and what they hold past it would cover what `restore reconcile` looks for.
    #[must_use]
    pub fn unreconciled(self, spaces: BTreeSet<Shipper>) -> Self {
        Self {
            unreconciled: spaces,
            ..self
        }
    }

    /// The trails the Host ships now.
    fn trails(&self) -> Result<ShippedTrails, String> {
        let mut trails = self
            .engine
            .shipped_trails()
            .map_err(|error| error.to_string())?;
        trails
            .held
            .retain(|held| !self.unreconciled.contains(&self.shipper_of(held)));
        trails.unreadable.retain(|(_, unreadable)| {
            !self
                .unreconciled
                .contains(&unreadable.plane_id.map_or(Shipper::Host, Shipper::Space))
        });
        Ok(trails)
    }

    /// Every trail the Host ships as it stands now, in a heartbeat's order: what the last heartbeat
    /// of a Host that stops states when no pass could run before it.
    pub fn heads(&self) -> Result<Vec<TrailHead>, String> {
        let trails = self.trails()?;
        let mut heads: Vec<TrailHead> = trails.unreadable.iter().map(unread_head).collect();
        for held in &trails.held {
            let state = self.engine.trail_state(held);
            if !matches!(state, Ok(None)) {
                heads.push(TrailHead::of(
                    trail_name(held.1, &held.2),
                    self.shipper_of(held).plane_id(),
                    state.ok().flatten().as_ref(),
                ));
            }
        }
        Ok(in_order(heads))
    }

    /// These trails shipped at most `batches` batches a pass, `look_ahead` records looked through.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn bounded(self, batches: usize, look_ahead: usize) -> Self {
        Self {
            batches,
            look_ahead,
            ..self
        }
    }

    /// Who ships the trail `held`: a trail a space keeps apart, beside another Plane of its kind,
    /// is that space's; any other is the space its resource names, or the Host's own.
    fn shipper_of(&self, held: &HeldTrail) -> Shipper {
        let (apart, _, resource) = held;
        apart
            .or_else(|| self.engine.space_of(resource))
            .map_or(Shipper::Host, Shipper::Space)
    }

    /// The `host.operations` epochs that signed what the Audit Plane `toward` receives of a trail
    /// another Audit Plane acknowledged before it (`req1-iam-community.md` Changing the Audit Plane,
    /// the Host's step 2: "registers there every key epoch that signs a record it will ship
    /// again"; D-942): the key epoch each record past the checkpoint it is handed over from names,
    /// and the key set epoch of each seal past it. The Host's registration there carries those
    /// below the epoch it signs with now, to verify them. A backlog too long for one call answers
    /// the epochs found so far; the trail ships once a call answered them all. A trail that cannot
    /// be read is left out, and said by the pass that ships it: the others are handed over.
    pub fn handed_over_epochs(&self, toward: &str) -> Result<BTreeSet<u64>, String> {
        let shipped = self.shipped.load()?;
        let mut room = Room::new(self.look_ahead);
        let mut epochs = BTreeSet::new();
        for held in self.trails()?.held {
            let trail = trail_name(held.1, &held.2);
            let Some(acked) = shipped
                .of(self.shipper_of(&held), &trail)
                .filter(|acked| acked.audit_plane.as_str() != toward)
            else {
                continue;
            };
            match self.handed_over_look(&held, acked, &mut room) {
                Ok(look) => epochs.extend(look.into_iter().flat_map(|look| look.epochs)),
                Err(error) => tracing::debug!(
                    event.name = "host.audit_handover_unread",
                    component = "host",
                    trail = %trail,
                    error = %error,
                    "the key epochs that sign a trail handed over could not be read"
                ),
            }
        }
        *self
            .registered
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(epochs.clone());
        Ok(epochs)
    }

    /// What was found so far of the trail `held`, handed over from `acked`; `None` when the Host
    /// no longer holds it.
    fn handed_over_look(
        &self,
        held: &HeldTrail,
        acked: &Acked,
        room: &mut Room,
    ) -> Result<Option<HandoverLook>, String> {
        let Some(state) = self.engine.trail_state(held)? else {
            return Ok(None);
        };
        let from = self.handed_from(held, acked)?;
        let last = state.last_checkpoint.map(|seal| seal.name);
        let (look, _) = self.handovers.look(
            &self.engine,
            held,
            &from,
            state.next_seq,
            last.as_deref(),
            room,
        )?;
        Ok(Some(look))
    }

    /// The trails `ack`, a heartbeat's answer, shows kept short of what its Audit Plane
    /// acknowledged ([`Shipped::rolled_back`]).
    pub fn rolled_back(&self, ack: &HeartbeatAck) -> Result<Vec<RolledBack>, String> {
        Ok(self.shipped.load()?.rolled_back(ack))
    }

    /// One pass: every trail's records and seals not yet acknowledged, to the Audit Plane
    /// `record` names, through `plane`, a batch of each trail in turn, until each is caught up,
    /// refused or waiting, or [`PASS_BATCHES`] were acknowledged: then [`Pass::more`] asks for
    /// another at once. What it reads and holds is bounded whatever the backlog: one batch at a
    /// time, read just before it leaves.
    pub async fn pass(
        &self,
        record: &PlatformRecord,
        plane: &dyn AuditPlane,
    ) -> Result<Pass, String> {
        let destination = Destination::of(record);
        let toward = destination.audit_plane.clone();
        let mut shipped = self.shipped.load()?;
        let mut pass = Pass::default();
        let mut room = Room::new(self.look_ahead);
        let mut backlog = self.backlog(&destination, &shipped, plane, &mut pass, &mut room)?;
        let first = self.turn.load(Ordering::Relaxed);
        // A trail cut before a number another trail holds goes on once that one is acknowledged.
        'pass: loop {
            let mut moved = false;
            for step in 0..backlog.trails.len() {
                let at = first.wrapping_add(step) % backlog.trails.len();
                if backlog.trails[at].stopped || !backlog.trails[at].behind() {
                    continue;
                }
                if pass.shipped == self.batches {
                    self.turn.store(at, Ordering::Relaxed);
                    pass.more = true;
                    break 'pass;
                }
                let ready = self.batch(&destination, &backlog, at, &mut room);
                let trail = &mut backlog.trails[at];
                trail.idle = matches!(ready, Ok(None));
                let ready = match ready {
                    Ok(Some(ready)) => ready,
                    Ok(None) => {
                        trail.read = Some(Ok(()));
                        continue;
                    }
                    Err(error) => {
                        if self.refused_already(trail, &toward) {
                            trail.refused_as_gap(&mut pass);
                        }
                        trail.read = Some(Err(error));
                        trail.stopped = true;
                        continue;
                    }
                };
                trail.read = Some(ready.loss.clone().map_or(Ok(()), Err));
                let kept = match &ready.loss {
                    Some(_) if trail.first && !ready.hands_over => Kept::Nothing,
                    // What it keeps, before the evidence of a loss leaves: an acknowledgement
                    // that was lost on its way is no loss of the trail's.
                    Some(_) => Self::kept(plane, &destination, trail, &ready.batch).await,
                    None => Kept::NoMore,
                };
                let answer = match kept {
                    Kept::Past(through) => {
                        trail.through = Some(through);
                        trail.read = Some(Ok(()));
                        self.acknowledge(&mut shipped, &toward, trail, None, &mut pass)?;
                        moved = true;
                        continue;
                    }
                    // Nothing it could refuse the evidence against: it would take it for the
                    // start of a trail handed over.
                    Kept::Nothing if trail.waiting || ready.hands_over => Err(Refusal {
                        code: permguard_core::codes::common::CONFLICT,
                        reason: "the Audit Plane keeps nothing of the trail".to_owned(),
                    }),
                    Kept::Nothing | Kept::NoMore => {
                        plane.ship(&destination, trail.shipper, &ready.batch).await
                    }
                    Kept::Unknown(refusal) => Err(refusal),
                };
                match answer {
                    Ok(ack) => {
                        let expected_seal = ready.seal.as_ref().map(|(_, digest)| *digest);
                        if ack.audit_plane != toward
                            || ack.trail != trail.trail
                            || (ready.through.is_some() && ack.through != ready.through)
                            || (expected_seal.is_some() && ack.seal != expected_seal)
                        {
                            pass.refused.push((trail.trail.clone(), another_batch()));
                            trail.stopped = true;
                            continue;
                        }
                        if ready.through.is_some() {
                            trail.through = ready.through;
                            self.marks.keep(&trail.held, ready.after);
                        }
                        self.acknowledge(&mut shipped, &toward, trail, ready.seal, &mut pass)?;
                        pass.shipped += 1;
                        moved = true;
                    }
                    Err(refusal) => {
                        trail.refused = refusal.code != permguard_core::codes::common::UNAVAILABLE;
                        // A gap refused right after what this very Audit Plane acknowledged: it
                        // no longer keeps it (Restore and clone, `audit_rollback`), or the Host
                        // no longer holds what follows, whose evidence it then keeps.
                        if refusal.code == permguard_core::codes::common::CONFLICT {
                            trail.refused_as_gap(&mut pass);
                            if ready.loss.is_some() {
                                self.gaps
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .insert(trail.held.clone(), (toward.clone(), trail.from()));
                            }
                        }
                        trail.stopped = true;
                        let (shipper, name) = (trail.shipper, trail.trail.clone());
                        // Not reached by this shipper: its other trails would not be either, and
                        // are not read to learn it.
                        if refusal.code == permguard_core::codes::common::UNAVAILABLE {
                            backlog.stop(shipper);
                        }
                        pass.refused.push((name, refusal));
                    }
                }
            }
            if !moved {
                break;
            }
        }
        pass.more |= room.ended;
        pass.behind += backlog.trails.iter().filter(|trail| trail.behind()).count();
        self.settle(backlog, &mut pass);
        // The Audit Planes before the active one that hold no trail of this Host's any longer.
        pass.released = record
            .audit()
            .history
            .iter()
            .map(|former| former.identifier.to_string())
            .filter(|former| {
                shipped
                    .0
                    .values()
                    .all(|acked| acked.audit_plane.as_str() != former)
            })
            .collect();
        Ok(pass)
    }

    /// What the Audit Plane keeps of `trail`, whose next batch is `batch`: asked with that batch,
    /// nothing in it.
    async fn kept(
        plane: &dyn AuditPlane,
        destination: &Destination,
        trail: &Due,
        batch: &Batch,
    ) -> Kept {
        let question = Self::question(batch);
        match plane.ship(destination, trail.shipper, &question).await {
            Ok(ack) if ack.audit_plane != destination.audit_plane || ack.trail != trail.trail => {
                Kept::Unknown(another_batch())
            }
            Ok(Ack {
                through: Some(through),
                ..
            }) if Some(through) > trail.through && through < trail.end => Kept::Past(through),
            Ok(_) => Kept::NoMore,
            Err(refusal) if refusal.code == permguard_core::codes::common::CONFLICT => {
                Kept::Nothing
            }
            Err(refusal) => Kept::Unknown(refusal),
        }
    }

    /// The Audit Plane `toward` acknowledged `trail` up to where it now stands, and `seal` when it
    /// is one more. A trail handed over is its own from then on: its seal stays the checkpoint the
    /// handover names until it acknowledges one more.
    fn acknowledge(
        &self,
        shipped: &mut Shipped,
        toward: &PermguardId,
        trail: &mut Due,
        seal: Option<(String, [u8; 32])>,
        pass: &mut Pass,
    ) -> Result<(), String> {
        if std::mem::take(&mut trail.waiting) {
            trail.handover = None;
            pass.waiting -= 1;
            self.handovers.forget(&trail.held);
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&trail.held);
        }
        let entry = shipped
            .0
            .entry((trail.shipper, trail.trail.clone()))
            .or_insert_with(|| Acked {
                audit_plane: toward.clone(),
                through: None,
                seal: None,
            });
        entry.audit_plane.clone_from(toward);
        entry.through = trail.through;
        if let Some(seal) = seal {
            trail.sealed = Some(seal.0.clone());
            entry.seal = Some(seal);
        }
        self.shipped.store(shipped)?;
        trail.first = false;
        pass.acknowledged.insert(trail.key());
        Ok(())
    }

    /// Says in `pass` the trails that cannot be read and how many no pass can move, and in the log
    /// those found, or readable again, since the pass before.
    fn settle(&self, backlog: Backlog, pass: &mut Pass) {
        let blocked: BTreeSet<Shipper> = backlog
            .trails
            .iter()
            .filter(|trail| trail.blocked())
            .map(|trail| trail.shipper)
            .chain(backlog.unread.iter().copied())
            .collect();
        let waits = |trail: &Due| trail.idle && trail.behind() && blocked.contains(&trail.shipper);
        pass.stuck += backlog
            .trails
            .iter()
            .filter(|trail| trail.blocked() || waits(trail))
            .count();
        let mut said = self
            .unreadable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut found = backlog.unreadable;
        for trail in &backlog.trails {
            let reason = match &trail.read {
                Some(Err(reason)) => Some(reason.clone()),
                // Not read by this pass, which reached nothing of its shipper: as before.
                None if trail.behind() => said.get(&trail.key()).cloned(),
                _ => None,
            };
            if let Some(reason) = reason {
                found.insert(trail.key(), reason);
            }
        }
        for ((_, trail), reason) in found
            .iter()
            .filter(|(key, why)| said.get(*key) != Some(*why))
        {
            tracing::warn!(
                event.name = "host.audit_ship_failed",
                component = "host",
                trail = %trail,
                error = %reason,
                "an audit trail lost records or cannot be read, and ships no further: every pass \
                 tries it again, and says it again only if this changes"
            );
        }
        for (_, trail) in said.keys().filter(|key| !found.contains_key(*key)) {
            tracing::info!(
                event.name = "host.audit_ship_readable",
                component = "host",
                trail = %trail,
                "an audit trail that could not be shipped past a point is read again"
            );
        }
        pass.unreadable = found
            .iter()
            .map(|((plane_id, trail), reason)| Unreadable {
                trail: trail.clone(),
                plane_id: *plane_id,
                reason: reason.clone(),
            })
            .collect();
        *said = found;
    }

    /// Whether `toward` refused already the evidence of the loss where `trail` goes on.
    fn refused_already(&self, trail: &Due, toward: &PermguardId) -> bool {
        self.gaps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&trail.held)
            .is_some_and(|(refused, from)| refused == toward && *from == trail.from())
    }

    /// `batch` with nothing in it: an Audit Plane answers it with what it keeps of the trail.
    fn question(batch: &Batch) -> Batch {
        Batch {
            audit_plane: batch.audit_plane.clone(),
            trail: batch.trail.clone(),
            host_id: batch.host_id,
            plane_id: batch.plane_id,
            tenant: batch.tenant.clone(),
            zone: batch.zone.clone(),
            records: Vec::new(),
            seals: Vec::new(),
            anchor: None,
            handover: None,
        }
    }

    /// Where each trail stands as the pass toward `destination` starts, read where the trail
    /// continues, never from its records but for a trail handed over. A trail that cannot be read
    /// is counted behind.
    fn backlog(
        &self,
        destination: &Destination,
        shipped: &Shipped,
        plane: &dyn AuditPlane,
        pass: &mut Pass,
        room: &mut Room,
    ) -> Result<Backlog, String> {
        let mut backlog = Backlog::default();
        let mut refusals: BTreeMap<Shipper, Option<Refusal>> = BTreeMap::new();
        let mut signs = self.engine.seals() && !self.engine.awaits_first_key();
        let trails = self.trails()?;
        let mut heads: Vec<TrailHead> = trails.unreadable.iter().map(unread_head).collect();
        for (class, unreadable) in trails.unreadable {
            if class == Class::Security {
                let shipper = unreadable.plane_id.map_or(Shipper::Host, Shipper::Space);
                backlog.unread.insert(shipper);
            }
            backlog
                .unreadable
                .insert((unreadable.plane_id, unreadable.trail), unreadable.reason);
        }
        for held in trails.held {
            let shipper = self.shipper_of(&held);
            let trail = trail_name(held.1, &held.2);
            let refusal = refusals
                .entry(shipper)
                .or_insert_with(|| plane.ready(destination, shipper).err());
            let acked = shipped.of(shipper, &trail);
            // Read once: what the pass ships of the trail ends there, and what is written since
            // waits for the next one, a number with its seal.
            let mut state = match self.engine.trail_state(&held) {
                Ok(Some(state)) if refusal.is_none() && signs => {
                    Ok(self.seal_numbers(&held, state, &mut signs, room))
                }
                Ok(Some(state)) => Ok(state),
                Ok(None) => continue,
                Err(error) => Err(error),
            };
            // A trail another Audit Plane acknowledged goes on at the active one from a handover
            // (Changing the Audit Plane): nothing more to the one before.
            let handed = acked.filter(|acked| acked.audit_plane != destination.audit_plane);
            let due = match (&mut state, handed) {
                (Err(error), _) => Err(error.clone()),
                (Ok(state), Some(acked)) => {
                    let ready = refusal.is_none();
                    self.handed_over(shipper, &held, &trail, acked, state, ready, pass, room)
                }
                (Ok(state), None) => self.due(shipper, &held, &trail, acked, state),
            };
            heads.push(TrailHead::of(
                trail.clone(),
                shipper.plane_id(),
                state.as_ref().ok(),
            ));
            match due {
                Ok(mut due) => {
                    // Nothing leaves for this shipper: nothing more is read of its trails, and
                    // the first one behind says why.
                    due.stopped |= refusal.is_some();
                    pass.waiting += usize::from(due.waiting);
                    if due.behind()
                        && let Some(refusal) = refusal
                        && backlog.said.insert(shipper)
                    {
                        pass.refused.push((trail, refusal.clone()));
                    }
                    backlog.trails.push(due);
                }
                Err(error) => {
                    backlog
                        .unreadable
                        .insert((shipper.plane_id(), trail), error);
                    if held.1 == Class::Security {
                        backlog.unread.insert(shipper);
                    }
                }
            }
        }
        pass.behind += backlog.unreadable.len();
        pass.stuck += backlog.unreadable.len();
        pass.heads = in_order(heads);
        Ok(backlog)
    }

    /// Where `trail`, at `state`, stands past `acked`, what the active Audit Plane acknowledged of it.
    fn due(
        &self,
        shipper: Shipper,
        held: &HeldTrail,
        trail: &str,
        acked: Option<&Acked>,
        state: &State,
    ) -> Result<Due, String> {
        let seal = acked.and_then(|acked| acked.seal.as_ref());
        if let Some((name, digest)) = seal {
            acknowledged_seal(view(&self.engine, held)?.as_ref(), name, digest)?;
        }
        let anchor = match acked {
            Some(_) => None,
            None => self.anchor(held)?,
        };
        let through = match (acked, &anchor) {
            (Some(acked), _) => acked.through,
            (None, Some(anchor)) => Anchor::decode(anchor)
                .map_err(|error| format!("the anchor of {trail}: {error}"))?
                .low_watermark
                .checked_sub(1),
            (None, None) => None,
        };
        Ok(Due {
            shipper,
            held: held.clone(),
            trail: trail.to_owned(),
            through,
            end: state.next_seq,
            sealed: seal.map(|(name, _)| name.clone()),
            last_seal: last_seal(state),
            anchor,
            first: acked.is_none(),
            handover: None,
            waiting: false,
            stopped: false,
            idle: false,
            refused: false,
            read: None,
        })
    }

    /// The `ANCHOR.cbor` of the trail `held`, when retention deleted a prefix.
    fn anchor(&self, held: &HeldTrail) -> Result<Option<Vec<u8>>, String> {
        let (apart, class, resource) = held;
        self.engine
            .anchor_bytes_in(*apart, *class, resource)
            .map_err(|error| error.to_string())
    }

    /// Where the trail `held` is handed over from: the last checkpoint `acked`'s Audit Plane
    /// acknowledged, or, when it acknowledged none, the trail's first record or its anchor.
    fn handed_from(&self, held: &HeldTrail, acked: &Acked) -> Result<HandedFrom, String> {
        let (checkpoint, through) = match (&acked.seal, self.anchor(held)?) {
            (Some((name, digest)), _) => {
                let (checkpoint, through) =
                    acknowledged_seal(view(&self.engine, held)?.as_ref(), name, digest)?;
                (checkpoint, Some(through))
            }
            (None, Some(anchor)) => {
                let anchor =
                    Anchor::decode(&anchor).map_err(|error| format!("its anchor: {error}"))?;
                (anchor.checkpoint, anchor.low_watermark.checked_sub(1))
            }
            (None, None) => (super::checkpoint::no_checkpoint(), None),
        };
        Ok(HandedFrom {
            audit_plane: acked.audit_plane.to_string(),
            checkpoint,
            through,
            seal: acked.seal.as_ref().map(|(name, _)| name.clone()),
        })
    }

    /// `trail`, at `state`, handed over to the active Audit Plane from `acked`, the acknowledgement of an
    /// Audit Plane before it (`req1-iam-community.md` Changing the Audit Plane, the Host's steps 1
    /// and 2): the last checkpoint that one acknowledged, the trail's handover record naming it
    /// (written now unless the trail holds it already), and everything after the checkpoint,
    /// acknowledged there or not, which the handover binds to the active one. A Host that missed
    /// several successions hands over from what its own Audit Plane acknowledged, straight to the
    /// active one.
    ///
    /// It ships once it was looked through whole, for the handover record and for the key epochs
    /// that sign it, and the Host's registration carries those epochs: a record or a seal of one it
    /// does not carry could not be verified. Until then it is stopped, [`Pass::more`] asking for
    /// another pass and [`Pass::register`], once for the same epochs, for the registration. `state`
    /// is where the trail stands then, the handover record written included.
    #[allow(clippy::too_many_arguments)]
    fn handed_over(
        &self,
        shipper: Shipper,
        held: &HeldTrail,
        trail: &str,
        acked: &Acked,
        state: &mut State,
        ready: bool,
        pass: &mut Pass,
        room: &mut Room,
    ) -> Result<Due, String> {
        let from = self.handed_from(held, acked)?;
        let looked = |state: &State, room: &mut Room| -> Result<_, String> {
            // Not reached, the trail stays as it is: the look goes on once it is.
            if !ready {
                return Ok(None);
            }
            self.handovers
                .look(
                    &self.engine,
                    held,
                    &from,
                    state.next_seq,
                    last_seal(state).as_deref(),
                    room,
                )
                .map(Some)
        };
        let mut look = looked(state, room)?;
        if let Some((found, true)) = &look
            && found.record.is_none()
        {
            let (apart, class, resource) = held;
            self.engine
                .hand_over(
                    *apart,
                    *class,
                    resource,
                    acked.audit_plane.as_str(),
                    &from.checkpoint.to_string(),
                )
                .map_err(|error| format!("the handover of {trail}: {error}"))?;
            *state = self
                .engine
                .trail_state(held)?
                .ok_or_else(|| "the Host no longer holds the trail".to_owned())?;
            look = looked(state, room)?;
        }
        let (handover, stopped) = match look {
            Some((found, true)) => {
                let handover = found
                    .record
                    .ok_or_else(|| format!("the handover of {trail} is not in the trail"))?;
                let carried = self.carried(&found.epochs);
                if !carried {
                    let asked = self
                        .asked
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(held.clone(), found.epochs.clone());
                    pass.register |= asked.as_ref() != Some(&found.epochs);
                }
                (Some(handover), !carried)
            }
            _ => (None, true),
        };
        Ok(Due {
            shipper,
            held: held.clone(),
            trail: trail.to_owned(),
            through: from.through,
            end: state.next_seq,
            sealed: from.seal,
            last_seal: last_seal(state),
            anchor: None,
            first: false,
            handover,
            waiting: true,
            stopped,
            idle: false,
            refused: false,
            read: None,
        })
    }

    /// Whether the Host's registration at the active Audit Plane carries every epoch of `epochs`:
    /// the one it signs with now, or those it was answered last. Nothing is asked where the Host
    /// registers none.
    fn carried(&self, epochs: &BTreeSet<u64>) -> bool {
        let signing = self.engine.signing_epoch();
        self.registered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_none_or(|registered| {
                epochs
                    .iter()
                    .all(|epoch| registered.contains(epoch) || signing == Some(*epoch))
            })
    }

    /// The next batch of the trail `at` of `backlog`; `None` when nothing may leave now.
    fn batch(
        &self,
        destination: &Destination,
        backlog: &Backlog,
        at: usize,
        room: &mut Room,
    ) -> Result<Option<Ready>, String> {
        let trail = &backlog.trails[at];
        let store = view(&self.engine, &trail.held)?;
        let (mut next, loss) =
            self.next_records(store.as_ref(), trail, &destination.audit_plane)?;
        // The evidence of a loss is refused whole: no number of it is kept before a lower one.
        if loss.is_none() {
            let numbers: Vec<Option<SecuritySeq>> =
                next.iter().map(|record| record.number).collect();
            next.truncate(self.shippable(backlog, at, &numbers, room));
        }
        // The last record acknowledged once this batch is: a seal leaves only after every record
        // it covers.
        let through = next.last().map(|record| record.seq).or(trail.through);
        let mut bytes: usize = next.iter().map(|record| record.bytes.len()).sum();
        let mut seals = Vec::new();
        let mut last_seal = None;
        let mut sealed_through = None;
        for name in seals_between(
            store.as_ref(),
            trail.sealed.as_deref(),
            trail.last_seal.as_deref(),
        )? {
            let envelope = envelope(store.as_ref(), &name)?;
            let covered = read_unverified(&envelope)
                .map_err(|error| format!("the seal {name} does not read: {error}"))?
                .last_seq;
            if through.is_none_or(|through| covered > through)
                || bytes + envelope.len() > MAX_BATCH_BYTES / 2
            {
                break;
            }
            bytes += envelope.len();
            last_seal = Some((name, *envelope_digest(&envelope).raw()));
            sealed_through = Some(covered);
            seals.push(envelope);
        }
        // A record written before the trail signed names no key: the Audit Plane keeps a record
        // past the batch's last seal only when a key it registered verifies it, so such a record
        // leaves with the seal that covers it, and the batch ends before it until then. Every seal
        // the batch carries covers less, so each still leaves after its records.
        let keyless = next.iter().position(|record| {
            record.keyless && sealed_through.is_none_or(|sealed| record.seq > sealed)
        });
        if let Some(keyless) = keyless.filter(|_| loss.is_none()) {
            next.truncate(keyless);
            self.seal_held(trail);
        }
        if next.is_empty() && seals.is_empty() {
            return Ok(None);
        }
        let (tenant, zone) = tenant_and_zone(&trail.held.2)?;
        Ok(Some(Ready {
            through: next.last().map(|record| record.seq),
            after: next.last_mut().and_then(|record| record.after.take()),
            seal: last_seal,
            loss,
            hands_over: next.first().is_some_and(|record| record.hands_over),
            batch: Batch {
                audit_plane: Some(destination.audit_plane.clone()),
                trail: trail.trail.clone(),
                host_id: self.host_id,
                plane_id: trail.shipper.plane_id(),
                tenant,
                zone,
                records: next.into_iter().map(|record| record.bytes).collect(),
                seals,
                anchor: if trail.first {
                    trail.anchor.clone()
                } else {
                    None
                },
                handover: trail.handover.clone(),
            },
        }))
    }

    /// The records of `trail` a batch may carry, the first not acknowledged on: within a batch's
    /// records and bytes, with room for its seals and the rest of the message.
    ///
    /// They end before a loss. One where the trail goes on is answered with the records after it,
    /// the evidence `toward` refuses as a gap; or it is the error, when there is nothing to show:
    /// no record follows, or `toward` refused its evidence already.
    fn next_records(
        &self,
        store: &dyn TrailStore,
        trail: &Due,
        toward: &PermguardId,
    ) -> Result<(Vec<Next>, Option<String>), String> {
        let near = self.marks.of(&trail.held);
        let mut records = Records::of(store, near.as_ref(), trail.from(), trail.end)?;
        let mut next = Vec::new();
        let mut bytes = 0;
        let mut loss = None;
        while next.len() < MAX_BATCH_RECORDS
            && let Some(read) = records.next()
        {
            let stored = match read {
                Ok(stored) => stored,
                // What was read before a loss, or as the evidence of one, leaves first.
                Err(Unread::Lost { .. }) if !next.is_empty() => break,
                Err(Unread::Failed(_)) if !next.is_empty() && loss.is_some() => break,
                Err(unread) => {
                    if loss.is_none() {
                        self.marks.keep(&trail.held, records.again());
                    }
                    let shows = matches!(unread, Unread::Lost { next: Some(_), .. })
                        && !self.refused_already(trail, toward);
                    if !shows {
                        return Err(unread.into());
                    }
                    loss = Some(unread.to_string());
                    continue;
                }
            };
            bytes += stored.bytes.len();
            if bytes > MAX_BATCH_BYTES / 2 - SEAL_ROOM && !next.is_empty() {
                break;
            }
            next.push(Next {
                seq: stored.record.seq,
                number: security_seq(&stored.record),
                keyless: stored.record.key.is_none(),
                hands_over: stored.record.action == HANDOVER,
                bytes: stored.bytes,
                after: records.mark(),
            });
        }
        Ok((next, loss))
    }

    /// How many of the next records of the trail `at`, whose `security_seq`s are `numbers`, may
    /// leave now ([`super::order::shippable`]), across the trails of its space.
    ///
    /// Only the lowest number of each other trail's backlog is asked for, looked for past any
    /// batch: a number below it is acknowledged, or in this trail. One lower than a number read
    /// here was given, and its record written, before that one, so before the pass started: the
    /// other trails, read as they are now, show it. While one of them was not looked through yet,
    /// or cannot be read, no number leaves; the ordinary records before the first one do. The
    /// lowest number of all waits for no other, so the space's trails never wait for each other.
    fn shippable(
        &self,
        backlog: &Backlog,
        at: usize,
        numbers: &[Option<SecuritySeq>],
        room: &mut Room,
    ) -> usize {
        let Some(first) = numbers.iter().position(Option::is_some) else {
            return numbers.len();
        };
        let shipper = backlog.trails[at].shipper;
        if backlog.unread.contains(&shipper) {
            return first;
        }
        let mut pending: BTreeSet<SecuritySeq> = numbers.iter().flatten().copied().collect();
        for (other, trail) in backlog.trails.iter().enumerate() {
            if other == at || trail.shipper != shipper || trail.held.1 != Class::Security {
                continue;
            }
            match self.lowest_number(trail, room) {
                Ok(Lowest::Number(number)) => {
                    pending.insert(number);
                }
                Ok(Lowest::None) => {}
                Ok(Lowest::Unknown) => return first,
                // Said by that trail's own reading, once it is there.
                Err(error) => {
                    tracing::debug!(
                        event.name = "host.audit_ship_number_unread",
                        component = "host",
                        trail = %trail.trail,
                        error = %error,
                        "the lowest number a trail holds back could not be read: no number of its \
                         space leaves"
                    );
                    return first;
                }
            }
        }
        super::order::shippable(numbers, &pending)
    }

    /// The lowest `security_seq` of `trail`'s backlog, as the trail is now.
    fn lowest_number(&self, trail: &Due, room: &mut Room) -> Result<Lowest, String> {
        let Some(state) = self.engine.trail_state(&trail.held)? else {
            return Ok(Lowest::None);
        };
        self.numbers.lowest(
            &self.engine,
            &trail.held,
            self.marks.of(&trail.held),
            trail.from(),
            state.next_seq,
            room,
        )
    }

    /// Seals the trail `held`, at `state`, when it carries a number no seal covers, so the record and
    /// its seal leave together: answers where the trail stands then. `signs` turns false when the
    /// signer does not answer: it is asked once a pass, and the evidence ships without it. A trail
    /// that does not read is its own trouble, said where its records are read: the next is sealed.
    fn seal_numbers(
        &self,
        held: &HeldTrail,
        state: State,
        signs: &mut bool,
        room: &mut Room,
    ) -> State {
        let (apart, class, resource) = held;
        if *class != Class::Security {
            return state;
        }
        let from = state
            .last_checkpoint
            .as_ref()
            .map_or(0, |seal| seal.last_seq + 1);
        let near = self.marks.of(held);
        let lowest = self
            .unsealed
            .lowest(&self.engine, held, near, from, state.next_seq, room);
        if matches!(lowest, Ok(Lowest::None) | Err(_)) {
            return state;
        }
        match self.engine.seal_in(*apart, *class, resource, false) {
            Ok(sealed) => sealed,
            Err(error) => {
                *signs = !matches!(error, Unsealed::Signer(_));
                tracing::debug!(
                    event.name = "host.audit_ship_numbers_unsealed",
                    component = "host",
                    trail = %trail_name(*class, resource),
                    error = %error,
                    "a security record leaves without the seal that proves it: the seal is tried \
                     again at the next pass"
                );
                state
            }
        }
    }

    /// Seals `trail` now, when a record it holds back names no key: written before the trail
    /// signed, as a first start writes before its ring holds an active key, it would wait for the
    /// next checkpoint, an interval away. The seal leaves at the next pass; while no key signs
    /// yet, the next pass tries again.
    fn seal_held(&self, trail: &Due) {
        if !self.engine.seals() {
            return;
        }
        let (apart, class, resource) = &trail.held;
        if let Err(error) = self.engine.checkpoint_in(*apart, *class, resource) {
            tracing::debug!(
                event.name = "host.audit_ship_unsealed",
                component = "host",
                trail = %trail.trail,
                error = %error,
                "a record that names no key waits for a seal the trail cannot write yet"
            );
        }
    }
}

/// The name of the newest checkpoint of a trail at `state`.
fn last_seal(state: &State) -> Option<String> {
    state
        .last_checkpoint
        .as_ref()
        .map(|newest| newest.name.clone())
}

/// The trails of a pass.
#[derive(Default)]
struct Backlog {
    trails: Vec<Due>,
    /// The shippers one of whose `security` trails could not be read: the numbers it holds are not
    /// known, so none of theirs leaves.
    unread: BTreeSet<Shipper>,
    /// The trails that could not be read as the pass started, with why.
    unreadable: BTreeMap<TrailKey, String>,
    /// The shippers whose refusal was said.
    said: BTreeSet<Shipper>,
}

impl Backlog {
    /// Ships no more of what `shipper` ships.
    fn stop(&mut self, shipper: Shipper) {
        for trail in &mut self.trails {
            if trail.shipper == shipper {
                trail.stopped = true;
            }
        }
    }
}

/// What the acknowledgements allow retention to delete: a day goes only once the seal that closes
/// it is acknowledged by an Audit Plane (Audit Plane, Retention), and nothing while none is.
pub struct ShippedFloor {
    pub engine: Arc<Engine>,
    pub shipped: Arc<dyn ShippedStore>,
}

impl EgressFloor for ShippedFloor {
    fn acknowledged(
        &self,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: &str,
    ) -> Option<Option<String>> {
        let shipper = apart
            .or_else(|| self.engine.space_of(resource))
            .map_or(Shipper::Host, Shipper::Space);
        let trail = format!("{}:{resource}", class.as_str());
        Some(self.shipped.load().ok().and_then(|shipped| {
            shipped
                .of(shipper, &trail)
                .and_then(|acked| acked.seal.as_ref().map(|(name, _)| name.clone()))
        }))
    }
}
