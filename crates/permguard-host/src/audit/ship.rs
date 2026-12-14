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
//! | ordered     | a seal leaves once every record it covers left; a security record once every number below it is acknowledged or earlier in the batch |
//! | kept        | nothing is dropped: a batch refused or unanswered is sent again at the next pass       |
//! | retention   | a day goes only once the seal that closes it is acknowledged ([`ShippedFloor`])        |
//!
//! A trail acknowledged by an Audit Plane the record no longer names waits: it goes on at the
//! active one only from a handover (Changing the Audit Plane), and until then its records stay in
//! the Host's trails. How a batch reaches the Audit Plane, the membership task on the Peer API
//! with the shipper's token, is [`AuditPlane`]'s.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use permguard_core::BoxFuture;
use permguard_core::authz::Resource;
use permguard_core::identifier::Identifier;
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
    fn plane_id(self) -> Option<[u8; 16]> {
        match self {
            Self::Host => None,
            Self::Space(plane_id) => Some(plane_id),
        }
    }
}

/// Where the Host ships: the active Audit Plane of its platform record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub audit_plane: Identifier,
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
    /// The Audit Plane it is shipped to, which refuses a batch naming another.
    pub audit_plane: String,
    /// `<class>:<resource>`.
    pub trail: String,
    pub host_id: [u8; 16],
    /// The space that wrote the trail; absent for the Host's own.
    pub plane_id: Option<[u8; 16]>,
    /// The tenant the trail's resource names, `administration` for `host` and `plane/<plane>`.
    pub tenant: String,
    /// The zone the trail's resource names, only when it names one.
    pub zone: Option<String>,
    /// Each record's canonical CBOR, as the Host wrote and chained it, consecutive.
    pub records: Vec<Vec<u8>>,
    /// The checkpoints sealing them, COSE_Sign1 `permguard.audit.checkpoint.v1`, in order.
    pub seals: Vec<Vec<u8>>,
    /// The trail's `ANCHOR.cbor`, when retention deleted a prefix before the first batch.
    pub anchor: Option<Vec<u8>>,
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
            (Value::Int(2), Value::Text(self.audit_plane.clone())),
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
        let batch = Self {
            audit_plane: map.text(2)?,
            trail: map.text(3)?,
            host_id: map.id(4)?,
            plane_id: map.optional_id(5)?,
            tenant: map.text(6)?,
            zone: map.optional_text(7)?,
            records: map.byte_strings(8)?,
            seals: map.byte_strings(9)?,
            anchor: map.optional_bytes(10)?,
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
    pub audit_plane: String,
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
            (Value::Int(1), Value::Text(self.audit_plane.clone())),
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
            audit_plane: map.text(1)?,
            trail: map.text(2)?,
            through: map.optional_uint(3)?,
            seal: map.optional_fixed(4)?,
            received_at: map.uint(5)?,
        };
        map.finish()?;
        Ok(ack)
    }
}

/// What the Host keeps of one trail's acknowledgement: by which Audit Plane, the last record and
/// the last seal it kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acked {
    pub audit_plane: String,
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
            entry.push((Value::Int(3), Value::Text(acked.audit_plane.clone())));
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
            let audit_plane = map.text(3)?;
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
/// the shipper's own token toward it. Answers what the Audit Plane keeps, or why it refused.
pub trait AuditPlane: Send + Sync {
    fn ship<'a>(
        &'a self,
        destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, Refusal>>;
}

/// What one pass shipped.
#[derive(Debug, Default)]
pub struct Pass {
    /// Batches the Audit Plane acknowledged.
    pub shipped: usize,
    /// Trails still behind: a batch refused or unanswered, sent again at the next pass.
    pub behind: usize,
    /// Trails acknowledged by an Audit Plane the record no longer names: they wait for their
    /// handover.
    pub waiting: usize,
    /// The refusals met, by trail: on `infrastructure_mismatch` the caller asks the Platform
    /// Plane's document again at once (Platform Plane, Refresh).
    pub refused: Vec<(String, Refusal)>,
}

/// One trail's records and seals not yet acknowledged.
struct Due {
    shipper: Shipper,
    resource: String,
    trail: String,
    /// Each record's canonical bytes, its sequence and its `security_seq` when it has one.
    records: Vec<(Vec<u8>, u64, Option<SecuritySeq>)>,
    /// Each seal not yet acknowledged, with the last sequence it covers.
    seals: Vec<(CheckpointFile, u64)>,
    anchor: Option<Vec<u8>>,
    /// Whether nothing was ever acknowledged: the first batch carries the anchor.
    first: bool,
    /// The last record acknowledged, or the last one retention deleted before the first batch.
    through: Option<u64>,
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

/// The tenant and the zone `resource` names: the tenant `administration` for `host` and
/// `plane/<plane>`, which name none.
fn tenant_and_zone(resource: &str) -> Result<(String, Option<String>), String> {
    let parsed = Resource::parse(resource)
        .map_err(|error| format!("the trail's resource `{resource}`: {error}"))?;
    let tenant = parsed
        .tenant()
        .unwrap_or(permguard_core::identifier::Tenant::Administration);
    Ok((tenant.to_string(), parsed.zone_id().map(ToOwned::to_owned)))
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

    /// One pass: every trail's records and seals not yet acknowledged, to the Audit Plane
    /// `record` names, through `plane`, until each trail is caught up, refused or waiting.
    pub async fn pass(
        &self,
        record: &PlatformRecord,
        plane: &dyn AuditPlane,
    ) -> Result<Pass, String> {
        let destination = Destination::of(record);
        let toward = destination.audit_plane.to_string();
        let mut shipped = self.shipped.load()?;
        let mut pass = Pass::default();
        let mut due = Vec::new();
        for (apart, class, resource) in self
            .engine
            .every_trail()
            .map_err(|error| error.to_string())?
        {
            // A trail a space keeps apart, beside another Plane of its kind, is that space's; any
            // other is the space its resource names, or the Host's own.
            let shipper = apart
                .or_else(|| self.engine.space_of(&resource))
                .map_or(Shipper::Host, Shipper::Space);
            let trail = format!("{}:{resource}", class.as_str());
            let acked = shipped.of(shipper, &trail);
            if acked.is_some_and(|acked| acked.audit_plane != toward) {
                pass.waiting += 1;
                continue;
            }
            match self.due(shipper, apart, class, resource, trail.clone(), acked) {
                Ok(held) => due.push(held),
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
                        pass.shipped += 1;
                        moved = true;
                    }
                    Err(refusal) => {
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
        let mut records = Vec::new();
        if let Some(store) = self.engine.trail_view_in(apart, class, &resource)? {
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
                records.push((bytes, record.seq, security_seq(&record)));
            }
        }
        let listing = self
            .engine
            .checkpoints_in(apart, class, &resource, None)
            .map_err(|error| format!("{error:?}"))?;
        let start = match acked.and_then(|acked| acked.seal.as_ref()) {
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
            seals.push((file, covered));
        }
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
            resource,
            trail,
            records,
            seals,
            anchor,
            first,
            through,
        })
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
        for (file, covered) in &trail.seals {
            if through.is_none_or(|through| *covered > through)
                || bytes + file.envelope.len() > MAX_BATCH_BYTES / 2
            {
                break;
            }
            bytes += file.envelope.len();
            seals.push(file.envelope.clone());
            last_seal = Some((file.name.clone(), *envelope_digest(&file.envelope).raw()));
        }
        if records.is_empty() && seals.is_empty() {
            return Ok(None);
        }
        let (tenant, zone) = tenant_and_zone(&trail.resource)?;
        let batch = Batch {
            audit_plane: destination.audit_plane.to_string(),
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
        };
        Ok(Some((batch, last_seal)))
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
