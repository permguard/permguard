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
//! | kept        | nothing is dropped: a batch refused or unanswered is sent again at the next pass       |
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
use std::sync::Arc;

use permguard_core::BoxFuture;
use permguard_core::authz::Resource;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::platform::PlatformRecord;
use permguard_core::security::SecuritySeq;
use permguard_objects::cbor::Value;

use super::checkpoint::{Anchor, envelope_digest, read_unverified};
use super::query::CheckpointFile;
use super::record::{AuditRecord, FactValue};
use super::{Class, EgressFloor, Engine, trail};
use crate::identity::record::{Labelled, RecordError, encode, uint};
use crate::session::Refusal;
use crate::storage::{Dir, format, write};

/// The contract version this module speaks.
pub const VERSION: u64 = 1;
/// The most records one batch carries: the task's `limits.max_batch_records` by default.
pub const MAX_BATCH_RECORDS: usize = 1000;
/// The most bytes one batch takes: the task's `limits.max_body_bytes` by default, 1 MiB.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;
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
    pub host_id: [u8; 16],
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
            (Value::Int(4), Value::Bytes(self.host_id.to_vec())),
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
            host_id: map.id(4)?,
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
    /// The envelope digest of its last checkpoint; absent while it holds none.
    pub checkpoint: Option<[u8; 32]>,
}

/// `audit.ship` with no batch (`req1-iam-community.md` Audit Plane, Heartbeat): sent with the
/// Host's own token at every `audit.ship_interval` with nothing to ship, so the Audit Plane hears
/// from the Host even when nothing happened, and sees a trail that stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    /// The Audit Plane it is sent to, which refuses one naming another.
    pub audit_plane: PermguardId,
    pub host_id: [u8; 16],
    pub boot_id: [u8; 16],
    /// The claim generation on a volume, the lease generation on a shared Host.
    pub generation: crate::membership::registration::record::Generation,
    /// Each trail of the Host, its own and its spaces', in order.
    pub trails: Vec<TrailHead>,
    /// The trails this Audit Plane keeps less of than it acknowledged before, in order
    /// (`req1-iam-community.md` Restore and clone, `audit_rollback`): empty while there is none.
    pub audit_rollback: Vec<RolledBack>,
    /// Sent by a Host that stops gracefully, its last: the Audit Plane ends every `audit.ship`
    /// session of this boot, so the next boot registers at once, never refused as a clone.
    pub stopping: bool,
}

/// A trail whose Audit Plane keeps less than it acknowledged to the Host (`audit_rollback`): an
/// Audit Plane restored from an older backup. What only the Host's acknowledgement remembers is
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
            trails.push(Value::Map(entry));
        }
        let generation = match self.generation {
            Generation::Claim(value) => (Value::Int(5), uint(value)?),
            Generation::Lease(value) => (Value::Int(6), uint(value)?),
        };
        let mut pairs = vec![
            (Value::Int(1), uint(VERSION)?),
            (Value::Int(2), Value::Text(self.audit_plane.to_string())),
            (Value::Int(3), Value::Bytes(self.host_id.to_vec())),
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
        let host_id = map.id(3)?;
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
        // Present only as `true`: a Host that does not stop says nothing.
        let stopping = match map.optional_boolean(9)? {
            None => false,
            Some(true) => true,
            Some(false) => {
                return Err(RecordError(
                    "an audit.ship heartbeat says `stopping` only as true".to_owned(),
                ));
            }
        };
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
            };
            map.finish()?;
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
        })
    }
}

/// What the Audit Plane answers a heartbeat: that it heard the Host, by its clock, and what it
/// keeps of each trail the heartbeat states, so the Host tells an Audit Plane that keeps less than
/// it acknowledged (`audit_rollback`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatAck {
    pub audit_plane: PermguardId,
    pub host_id: [u8; 16],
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
            (Value::Int(2), Value::Bytes(self.host_id.to_vec())),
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
        let host_id = map.id(2)?;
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
            host: root.join(crate::storage::volume::HOST),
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
    /// a gap: it no longer keeps what it acknowledged (`audit_rollback`).
    pub rolled_back: Vec<RolledBack>,
    /// The trails a batch of which the Audit Plane acknowledged in this pass.
    pub acknowledged: BTreeSet<(Option<[u8; 16]>, String)>,
}

/// One trail's records and seals not yet acknowledged.
struct Due {
    shipper: Shipper,
    /// The space the trail is kept apart in, and its class: where a seal of it is written.
    apart: Option<[u8; 16]>,
    class: Class,
    resource: String,
    trail: String,
    /// Each record's canonical bytes, its sequence and its `security_seq` when it has one.
    records: Vec<(Vec<u8>, u64, Option<SecuritySeq>)>,
    /// Each seal not yet acknowledged, with the last sequence it covers.
    seals: Vec<(CheckpointFile, u64)>,
    anchor: Option<Vec<u8>>,
    /// Whether nothing was ever acknowledged: the first batch carries the anchor.
    first: bool,
    /// The last record acknowledged, or the last one retention deleted before the first batch;
    /// for a trail handed over, the last record the checkpoint it is handed over from covers.
    through: Option<u64>,
    /// The handover record the trail's first batch to the active Audit Plane carries, while that
    /// Audit Plane has acknowledged nothing of it.
    handover: Option<Vec<u8>>,
}

/// The `security_seq` a record of a numbered security mutation carries.
fn security_seq(record: &AuditRecord) -> Option<SecuritySeq> {
    match (
        record.facts.get("security_epoch"),
        record.facts.get("security_number"),
    ) {
        (Some(FactValue::Uint(epoch)), Some(FactValue::Uint(number))) => {
            SecuritySeq::new(*epoch, *number)
        }
        _ => None,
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
    host_id: [u8; 16],
}

impl Shipping {
    pub fn new(engine: Arc<Engine>, shipped: Arc<dyn ShippedStore>, host_id: [u8; 16]) -> Self {
        Self {
            engine,
            shipped,
            host_id,
        }
    }

    /// The `host.operations` epochs that signed what the Audit Plane `toward` receives of a trail
    /// another Audit Plane acknowledged before it (`req1-iam-community.md` Changing the Audit Plane,
    /// the Host's step 2: "registers there every key epoch that signs a record it will ship
    /// again"; D-942): the key epoch each record past that acknowledgement names, and the key set
    /// epoch of each seal past it. The Host's registration there carries those below the epoch it
    /// signs with now, to verify them.
    pub fn handed_over_epochs(&self, toward: &str) -> Result<BTreeSet<u64>, String> {
        let shipped = self.shipped.load()?;
        let mut epochs = BTreeSet::new();
        for (apart, class, resource) in self
            .engine
            .shipped_trails()
            .map_err(|error| error.to_string())?
        {
            let shipper = apart
                .or_else(|| self.engine.space_of(&resource))
                .map_or(Shipper::Host, Shipper::Space);
            let trail = format!("{}:{resource}", class.as_str());
            let Some(acked) = shipped.of(shipper, &trail) else {
                continue;
            };
            if acked.audit_plane.as_str() == toward {
                continue;
            }
            let from = acked.through.map_or(0, |seq| seq + 1);
            for (.., record) in self.records_from(apart, class, &resource, from)? {
                if let Some(key) = record
                    .key
                    .filter(|key| key.purpose == crate::keys::ring::HOST_OPERATIONS)
                {
                    epochs.insert(key.epoch);
                }
            }
            for (file, ..) in
                self.seals_after(apart, class, &resource, &trail, acked.seal.as_ref())?
            {
                let sealed = read_unverified(&file.envelope)
                    .map_err(|error| format!("the seal {} of {trail}: {error}", file.name))?;
                epochs.insert(sealed.key_set_epoch);
            }
        }
        Ok(epochs)
    }

    /// The trails `ack`, a heartbeat's answer, shows kept short of what its Audit Plane
    /// acknowledged ([`Shipped::rolled_back`]).
    pub fn rolled_back(&self, ack: &HeartbeatAck) -> Result<Vec<RolledBack>, String> {
        Ok(self.shipped.load()?.rolled_back(ack))
    }

    /// One pass: every trail's records and seals not yet acknowledged, to the Audit Plane
    /// `record` names, through `plane`, until each trail is caught up, refused or waiting.
    pub async fn pass(
        &self,
        record: &PlatformRecord,
        plane: &dyn AuditPlane,
    ) -> Result<Pass, String> {
        let destination = Destination::of(record);
        let toward = destination.audit_plane.clone();
        let mut shipped = self.shipped.load()?;
        let mut pass = Pass::default();
        let mut due = Vec::new();
        for (apart, class, resource) in self
            .engine
            .shipped_trails()
            .map_err(|error| error.to_string())?
        {
            // A trail a space keeps apart, beside another Plane of its kind, is that space's; any
            // other is the space its resource names, or the Host's own.
            let shipper = apart
                .or_else(|| self.engine.space_of(&resource))
                .map_or(Shipper::Host, Shipper::Space);
            let trail = format!("{}:{resource}", class.as_str());
            let acked = shipped.of(shipper, &trail);
            // A trail another Audit Plane acknowledged goes on at the active one from a handover
            // (Changing the Audit Plane): nothing more to the one before.
            let held = match acked {
                Some(acked) if acked.audit_plane != toward => {
                    self.handed_over(shipper, apart, class, resource, trail.clone(), acked)
                }
                _ => self.due(shipper, apart, class, resource, trail.clone(), acked),
            };
            match held {
                Ok(held) => {
                    if held.handover.is_some() {
                        pass.waiting += 1;
                    }
                    due.push(held);
                }
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.audit_ship_failed",
                        component = "host",
                        trail = %trail,
                        error = %error,
                        "an audit trail could not be read for shipping: the next pass tries again"
                    );
                    pass.behind += 1;
                }
            }
        }
        // The numbers of each space written and not yet acknowledged, across its trails.
        let mut pending: BTreeMap<Shipper, BTreeSet<SecuritySeq>> = BTreeMap::new();
        for trail in &due {
            pending
                .entry(trail.shipper)
                .or_default()
                .extend(trail.records.iter().filter_map(|(_, _, seq)| *seq));
        }
        // A trail cut before a number another trail holds goes on once that one is acknowledged.
        let mut stopped = vec![false; due.len()];
        loop {
            let mut moved = false;
            for (at, trail) in due.iter_mut().enumerate() {
                if stopped[at] {
                    continue;
                }
                let numbers = pending.entry(trail.shipper).or_default();
                let (batch, last_seal) = match self.batch(&destination, trail, numbers) {
                    Ok(Some(next)) => next,
                    Ok(None) => continue,
                    Err(error) => {
                        tracing::warn!(
                            event.name = "host.audit_ship_failed",
                            component = "host",
                            trail = %trail.trail,
                            error = %error,
                            "an audit batch could not be built: the next pass tries again"
                        );
                        pass.behind += 1;
                        stopped[at] = true;
                        continue;
                    }
                };
                match plane.ship(&destination, trail.shipper, &batch).await {
                    Ok(ack) => {
                        let records = batch.records.len();
                        let expected_through = match records {
                            0 => None,
                            count => trail.records.get(count - 1).map(|(_, seq, _)| *seq),
                        };
                        let expected_seal = last_seal.as_ref().map(|(_, digest)| *digest);
                        if ack.audit_plane != toward
                            || ack.trail != trail.trail
                            || (records > 0 && ack.through != expected_through)
                            || (expected_seal.is_some() && ack.seal != expected_seal)
                        {
                            pass.behind += 1;
                            pass.refused.push((
                                trail.trail.clone(),
                                Refusal {
                                    code: permguard_core::codes::common::INVALID_ARGUMENT,
                                    reason: "the Audit Plane acknowledged another batch".to_owned(),
                                },
                            ));
                            stopped[at] = true;
                            continue;
                        }
                        let kept = shipped.0.entry((trail.shipper, trail.trail.clone()));
                        let entry = kept.or_insert_with(|| Acked {
                            audit_plane: toward.clone(),
                            through: None,
                            seal: None,
                        });
                        // A trail handed over is the active one's from its first acknowledgement
                        // there: its seal stays the checkpoint the handover names until the
                        // active one acknowledges one of its own.
                        if trail.handover.take().is_some() {
                            pass.waiting -= 1;
                        }
                        entry.audit_plane.clone_from(&toward);
                        if records > 0 {
                            entry.through = expected_through;
                            trail.through = expected_through;
                        }
                        if let Some(seal) = last_seal {
                            entry.seal = Some(seal);
                        }
                        self.shipped.store(&shipped)?;
                        for (_, _, number) in trail.records.drain(..records) {
                            if let Some(number) = number {
                                numbers.remove(&number);
                            }
                        }
                        let sent = batch.seals.len();
                        trail.seals.drain(..sent);
                        trail.first = false;
                        pass.acknowledged
                            .insert((trail.shipper.plane_id(), trail.trail.clone()));
                        pass.shipped += 1;
                        moved = true;
                    }
                    Err(refusal) => {
                        // A gap refused right after what this very Audit Plane acknowledged: it
                        // no longer keeps it (Restore and clone, `audit_rollback`).
                        if refusal.code == permguard_core::codes::common::CONFLICT
                            && !trail.first
                            && trail.handover.is_none()
                            && trail.through.is_some()
                        {
                            pass.rolled_back.push(RolledBack {
                                trail: trail.trail.clone(),
                                plane_id: trail.shipper.plane_id(),
                                acknowledged: trail.through,
                                kept: None,
                            });
                        }
                        pass.behind += 1;
                        pass.refused.push((trail.trail.clone(), refusal));
                        stopped[at] = true;
                    }
                }
            }
            if !moved {
                break;
            }
        }
        pass.behind += due
            .iter()
            .zip(&stopped)
            .filter(|(trail, stopped)| {
                !**stopped && (!trail.records.is_empty() || !trail.seals.is_empty())
            })
            .count();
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

    /// The records and seals of `trail` not yet acknowledged, read where it is kept: apart in the
    /// space `apart`, or with the Host's.
    fn due(
        &self,
        shipper: Shipper,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: String,
        trail: String,
        acked: Option<&Acked>,
    ) -> Result<Due, String> {
        let from = acked
            .and_then(|acked| acked.through)
            .map_or(0, |seq| seq + 1);
        let records = self.records_from(apart, class, &resource, from)?;
        let seals = self.seals_after(
            apart,
            class,
            &resource,
            &trail,
            acked.and_then(|acked| acked.seal.as_ref()),
        )?;
        let first = acked.is_none();
        let anchor = if first {
            self.engine
                .anchor_bytes_in(apart, class, &resource)
                .map_err(|error| error.to_string())?
        } else {
            None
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
            apart,
            class,
            resource,
            trail,
            records: records
                .into_iter()
                .map(|(bytes, seq, number, _)| (bytes, seq, number))
                .collect(),
            seals: seals
                .into_iter()
                .map(|(file, covered, _)| (file, covered))
                .collect(),
            anchor,
            first,
            through,
            handover: None,
        })
    }

    /// `trail` handed over to the active Audit Plane from `acked`, the acknowledgement of an
    /// Audit Plane before it (`req1-iam-community.md` Changing the Audit Plane, the Host's steps 1
    /// and 2): the last checkpoint that one acknowledged, the trail's handover record naming it
    /// (written now unless the trail holds it already), and everything after the checkpoint,
    /// acknowledged there or not, which the handover binds to the active one. A Host that missed
    /// several successions hands over from what its own Audit Plane acknowledged, straight to the
    /// active one.
    fn handed_over(
        &self,
        shipper: Shipper,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: String,
        trail: String,
        acked: &Acked,
    ) -> Result<Due, String> {
        let seals = self.seals_after(apart, class, &resource, &trail, None)?;
        // The checkpoint handed over from, and the last record it covers.
        let (checkpoint, through, start) = match &acked.seal {
            Some((name, digest)) => {
                let at = seals
                    .iter()
                    .position(|(file, _, held)| file.name == *name && held.raw() == digest)
                    .ok_or_else(|| {
                        format!(
                            "the seal of {trail} the Audit Plane acknowledged, {name}, is no \
                             longer the one the trail holds"
                        )
                    })?;
                (seals[at].2.clone(), Some(seals[at].1), at + 1)
            }
            // Nothing sealed was acknowledged: from the trail's first record, or its anchor.
            None => match self
                .engine
                .anchor_bytes_in(apart, class, &resource)
                .map_err(|error| error.to_string())?
            {
                Some(anchor) => {
                    let anchor = Anchor::decode(&anchor)
                        .map_err(|error| format!("the anchor of {trail}: {error}"))?;
                    (anchor.checkpoint, anchor.low_watermark.checked_sub(1), 0)
                }
                None => (super::checkpoint::no_checkpoint(), None, 0),
            },
        };
        let from = through.map_or(0, |seq| seq + 1);
        let checkpoint = checkpoint.to_string();
        let is_handover = |record: &AuditRecord| {
            record.action == super::HANDOVER
                && record.facts.get(super::HANDOVER_AUDIT_PLANE)
                    == Some(&FactValue::Text(acked.audit_plane.to_string()))
                && record.facts.get(super::HANDOVER_CHECKPOINT)
                    == Some(&FactValue::Text(checkpoint.clone()))
        };
        let mut records = self.records_from(apart, class, &resource, from)?;
        if !records.iter().any(|(_, _, _, record)| is_handover(record)) {
            self.engine
                .hand_over(
                    apart,
                    class,
                    &resource,
                    acked.audit_plane.as_str(),
                    &checkpoint,
                )
                .map_err(|error| format!("the handover of {trail}: {error}"))?;
            records = self.records_from(apart, class, &resource, from)?;
        }
        let handover = records
            .iter()
            .find(|(_, _, _, record)| is_handover(record))
            .map(|(bytes, ..)| bytes.clone())
            .ok_or_else(|| format!("the handover of {trail} is not in the trail"))?;
        Ok(Due {
            shipper,
            apart,
            class,
            resource,
            trail,
            records: records
                .into_iter()
                .map(|(bytes, seq, number, _)| (bytes, seq, number))
                .collect(),
            seals: seals
                .into_iter()
                .skip(start)
                .map(|(file, covered, _)| (file, covered))
                .collect(),
            anchor: None,
            first: false,
            through,
            handover: Some(handover),
        })
    }

    /// The records of the trail of `(class, resource)` from the sequence `from`, read where it is
    /// kept: each one's canonical bytes, sequence, `security_seq` and the record.
    #[allow(clippy::type_complexity)]
    fn records_from(
        &self,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        from: u64,
    ) -> Result<Vec<(Vec<u8>, u64, Option<SecuritySeq>, AuditRecord)>, String> {
        let mut records = Vec::new();
        if let Some(store) = self.engine.trail_view_in(apart, class, resource)? {
            // Newest day first, down to the first day holding a record not acknowledged.
            let mut days = Vec::new();
            for day in trail::days(store.as_ref())
                .map_err(|error| error.to_string())?
                .into_iter()
                .rev()
            {
                let held =
                    trail::read_day(store.as_ref(), &day).map_err(|error| error.to_string())?;
                let reached = held.first().is_none_or(|first| first.seq <= from);
                days.push(held);
                if reached {
                    break;
                }
            }
            for record in days.into_iter().rev().flatten() {
                if record.seq < from {
                    continue;
                }
                let bytes = record.encode().map_err(|error| error.to_string())?;
                let number = security_seq(&record);
                records.push((bytes, record.seq, number, record));
            }
        }
        Ok(records)
    }

    /// The seals of the trail of `(class, resource)` after `acked`, the last one acknowledged,
    /// every one when `None`: each with the last sequence it covers and its envelope's digest.
    fn seals_after(
        &self,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        trail: &str,
        acked: Option<&(String, [u8; 32])>,
    ) -> Result<Vec<(CheckpointFile, u64, permguard_objects::digest::Digest)>, String> {
        let listing = self
            .engine
            .checkpoints_in(apart, class, resource, None)
            .map_err(|error| format!("{error:?}"))?;
        let start = match acked {
            None if listing.omitted > 0 => {
                return Err(format!(
                    "{} older checkpoints of {trail} are left out of the listing and none was \
                     acknowledged",
                    listing.omitted
                ));
            }
            None => 0,
            Some((name, digest)) => {
                match listing.files.iter().position(|file| file.name == *name) {
                    Some(at) if envelope_digest(&listing.files[at].envelope).raw() == digest => {
                        at + 1
                    }
                    _ => {
                        return Err(format!(
                            "the seal of {trail} the Audit Plane acknowledged, {name}, is no longer \
                         the one the trail holds"
                        ));
                    }
                }
            }
        };
        let mut seals = Vec::new();
        for file in listing.files.into_iter().skip(start) {
            let covered = read_unverified(&file.envelope)
                .map_err(|error| format!("the seal {} of {trail}: {error}", file.name))?
                .last_seq;
            let digest = envelope_digest(&file.envelope);
            seals.push((file, covered, digest));
        }
        Ok(seals)
    }

    /// The next batch of `trail` and the last seal it carries; `None` when nothing may leave now.
    #[allow(clippy::type_complexity)]
    fn batch(
        &self,
        destination: &Destination,
        trail: &Due,
        pending: &BTreeSet<SecuritySeq>,
    ) -> Result<Option<(Batch, Option<(String, [u8; 32])>)>, String> {
        let numbers: Vec<Option<SecuritySeq>> = trail
            .records
            .iter()
            .take(MAX_BATCH_RECORDS)
            .map(|(_, _, seq)| *seq)
            .collect();
        let cut = super::order::shippable(&numbers, pending);
        // Within a batch's bytes, with room for its seals and the rest of the message.
        let mut records = Vec::new();
        let mut bytes = 0;
        for (record, ..) in trail.records.iter().take(cut) {
            if bytes + record.len() > MAX_BATCH_BYTES / 2 && !records.is_empty() {
                break;
            }
            bytes += record.len();
            records.push(record.clone());
        }
        // The last record acknowledged once this batch is: a seal leaves only after every record
        // it covers.
        let through = match records.len() {
            0 => trail.through,
            count => trail.records.get(count - 1).map(|(_, seq, _)| *seq),
        };
        let mut seals = Vec::new();
        let mut last_seal = None;
        let mut sealed_through = None;
        for (file, covered) in &trail.seals {
            if through.is_none_or(|through| *covered > through)
                || bytes + file.envelope.len() > MAX_BATCH_BYTES / 2
            {
                break;
            }
            bytes += file.envelope.len();
            seals.push(file.envelope.clone());
            last_seal = Some((file.name.clone(), *envelope_digest(&file.envelope).raw()));
            sealed_through = Some(*covered);
        }
        // A record written before the trail signed names no key: the Audit Plane keeps a record
        // past the batch's last seal only when a key it registered verifies it, so such a record
        // leaves with the seal that covers it, and the batch ends before it until then. Every seal
        // the batch carries covers less, so each still leaves after its records.
        let keyless = records
            .iter()
            .zip(&trail.records)
            .position(|(bytes, (_, seq, _))| {
                sealed_through.is_none_or(|sealed| *seq > sealed)
                    && AuditRecord::decode(bytes).is_ok_and(|record| record.key.is_none())
            });
        if let Some(keyless) = keyless {
            records.truncate(keyless);
            self.seal_held(trail);
        }
        if records.is_empty() && seals.is_empty() {
            return Ok(None);
        }
        let (tenant, zone) = tenant_and_zone(&trail.resource)?;
        let batch = Batch {
            audit_plane: Some(destination.audit_plane.clone()),
            trail: trail.trail.clone(),
            host_id: self.host_id,
            plane_id: trail.shipper.plane_id(),
            tenant,
            zone,
            records,
            seals,
            anchor: if trail.first {
                trail.anchor.clone()
            } else {
                None
            },
            handover: trail.handover.clone(),
        };
        Ok(Some((batch, last_seal)))
    }

    /// Seals `trail` now, when a record it holds back names no key: written before the trail
    /// signed, as a first start writes before its ring holds an active key, it would wait for the
    /// next checkpoint, an interval away. The seal leaves at the next pass; while no key signs
    /// yet, the next pass tries again.
    fn seal_held(&self, trail: &Due) {
        if !self.engine.seals() {
            return;
        }
        if let Err(error) = self
            .engine
            .checkpoint_in(trail.apart, trail.class, &trail.resource)
        {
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
