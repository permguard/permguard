// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host reports to its Inventory Plane, `inventory.report` (`req1-iam-community.md`
//! Inventory Plane): what it runs, where each part answers, and the tenants each space serves with
//! their usage; at every `inventory.report_interval` with no change, a heartbeat standing for the
//! report last acknowledged. The Host sends them, the Inventory Plane reads them: one codec for
//! both, as the Platform Plane's document is.
//!
//! ```text
//! Host            ─▶ Report { host, host_id, boot_id, generation, sequence, issued_at, peer?, spaces }
//!                    or Heartbeat { host_id, boot_id, generation, sequence, digest of the report }
//! Inventory Plane ─▶ Ack { inventory_plane, host_id, sequence, digest of the report it holds, received_at }
//! ```
//!
//! | Rule       | Here                                                                                |
//! | ---------- | ----------------------------------------------------------------------------------- |
//! | shape      | deterministic CBOR, integer labels, `contracts/cbor/inventory.json`; a label unknown refused |
//! | generation | one: `claim_generation` on a volume, `lease_generation` on a shared Host            |
//! | endpoints  | the Host's `peer` and each space's `endpoint`, each the `public_url` its listener is configured with, absent for a listener not reachable from outside; the Operations API never |
//! | tenants    | each space's, `zones` only when the space holds zones of that tenant                 |
//! | digest     | the SHA-256 of the report's bytes as sent: what a heartbeat and an acknowledgement name |
//!
//! Every member is read as it was written: what it means, an identifier of its kind, a tenant in
//! its canonical form, is the Inventory Plane's to check when it accepts the report.

use permguard_core::identifier::{HostId, ZoneId};
use permguard_objects::cbor::Value;
use sha2::{Digest as _, Sha256};

use permguard_host_core::records::{Labelled, RecordError, encode, uint};

/// The contract version this module speaks.
pub const VERSION: u64 = 1;
/// The most bytes one report takes: the task's `limits.max_body_bytes` by default, 1 MiB.
pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
/// The most spaces one report names.
pub const MAX_SPACES: usize = 1024;
/// The most bytes a heartbeat or an acknowledgement takes.
pub const MAX_SMALL_BYTES: usize = 1024;

/// What fences the Host that sent a report: the claim generation of its volume, or the generation
/// of the lease a shared Host reports under. A higher one wins (Inventory Plane, Ordered).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    Claim(u64),
    Lease(u64),
}

impl Generation {
    /// The number, whichever its kind.
    pub fn value(self) -> u64 {
        match self {
            Self::Claim(value) | Self::Lease(value) => value,
        }
    }

    fn pairs(self, claim: i64, lease: i64) -> Result<(Value, Value), RecordError> {
        Ok(match self {
            Self::Claim(value) => (Value::Int(claim), uint(value)?),
            Self::Lease(value) => (Value::Int(lease), uint(value)?),
        })
    }

    fn read(map: &mut Labelled, claim: i64, lease: i64) -> Result<Self, RecordError> {
        match (map.optional_uint(claim)?, map.optional_uint(lease)?) {
            (Some(value), None) => Ok(Self::Claim(value)),
            (None, Some(value)) => Ok(Self::Lease(value)),
            _ => Err(RecordError(
                "an inventory.report names one generation: `claim_generation` on a volume or \
                 `lease_generation` on a shared Host"
                    .to_owned(),
            )),
        }
    }
}

/// What one tenant uses in one space: `bytes`, what its `tenants/<tenant>/` holds there, and
/// `decisions` and `events`, counters that only rise within one `boot_id`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub bytes: u64,
    pub decisions: u64,
    pub events: u64,
}

impl Usage {
    fn value(self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), uint(self.bytes)?),
            (Value::Int(2), uint(self.decisions)?),
            (Value::Int(3), uint(self.events)?),
        ]))
    }

    fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an inventory.report usage")?;
        let usage = Self {
            bytes: map.uint(1)?,
            decisions: map.uint(2)?,
            events: map.uint(3)?,
        };
        map.finish()?;
        Ok(usage)
    }
}

/// A tenant one space serves: a Control Plane's, the tenants of the zones it holds; any other's,
/// those its memberships' selectors reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantServed {
    pub tenant: String,
    /// The zones of the tenant the space holds, by id; empty when it holds none, and then not
    /// written.
    pub zones: Vec<ZoneId>,
    pub usage: Usage,
}

impl TenantServed {
    fn value(&self) -> Result<Value, RecordError> {
        let mut pairs = vec![(Value::Int(1), Value::Text(self.tenant.clone()))];
        if !self.zones.is_empty() {
            pairs.push((
                Value::Int(2),
                Value::Array(
                    self.zones
                        .iter()
                        .map(|zone| Value::Text(zone.to_string()))
                        .collect(),
                ),
            ));
        }
        pairs.push((Value::Int(3), self.usage.value()?));
        Ok(Value::Map(pairs))
    }

    fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an inventory.report tenant")?;
        let tenant = map.text(1)?;
        let zones = match map.optional_array(2)? {
            None => Vec::new(),
            Some(items) if items.is_empty() => {
                return Err(RecordError(
                    "an inventory.report tenant names its zones only when it has some".to_owned(),
                ));
            }
            Some(items) => items
                .into_iter()
                .map(|item| match item {
                    Value::Text(zone) => ZoneId::parse(&zone).ok_or_else(|| {
                        RecordError("an inventory.report tenant's zones are ids".to_owned())
                    }),
                    _ => Err(RecordError(
                        "an inventory.report tenant's zones are text".to_owned(),
                    )),
                })
                .collect::<Result<_, _>>()?,
        };
        let usage = Usage::read(map.value(3)?)?;
        map.finish()?;
        Ok(Self {
            tenant,
            zones,
            usage,
        })
    }
}

/// One membership of a space, as the space holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// The coordinator's identifier: a Data Plane's Control Plane.
    pub with: String,
    pub state: String,
}

/// Whom each space of this Host follows, by its plane id: the memberships it holds as a member, each
/// with the selector it reaches.
pub type Followed = std::sync::Arc<
    dyn Fn(permguard_host_core::ids::PlaneId) -> Vec<(Membership, permguard_core::authz::Selector)>
        + Send
        + Sync,
>;

impl Membership {
    fn value(&self) -> Value {
        Value::Map(vec![
            (Value::Int(1), Value::Text(self.with.clone())),
            (Value::Int(2), Value::Text(self.state.clone())),
        ])
    }

    fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an inventory.report membership")?;
        let membership = Self {
            with: map.text(1)?,
            state: map.text(2)?,
        };
        map.finish()?;
        Ok(membership)
    }
}

/// One space of the Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceReport {
    pub plane_id: [u8; 16],
    pub identifier: String,
    /// The space's public listener, the `public_url` it is configured with; `None` for a listener
    /// not reachable from outside.
    pub endpoint: Option<String>,
    /// Its phase, as its health answers it: `ready` once it serves.
    pub state: String,
    pub tenants: Vec<TenantServed>,
    pub memberships: Vec<Membership>,
}

impl SpaceReport {
    fn value(&self) -> Result<Value, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), Value::Bytes(self.plane_id.to_vec())),
            (Value::Int(2), Value::Text(self.identifier.clone())),
        ];
        if let Some(endpoint) = &self.endpoint {
            pairs.push((Value::Int(3), Value::Text(endpoint.clone())));
        }
        pairs.push((Value::Int(4), Value::Text(self.state.clone())));
        pairs.push((
            Value::Int(5),
            Value::Array(
                self.tenants
                    .iter()
                    .map(TenantServed::value)
                    .collect::<Result<_, _>>()?,
            ),
        ));
        pairs.push((
            Value::Int(6),
            Value::Array(self.memberships.iter().map(Membership::value).collect()),
        ));
        Ok(Value::Map(pairs))
    }

    fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an inventory.report space")?;
        let space = Self {
            plane_id: map.id(1)?,
            identifier: map.text(2)?,
            endpoint: map.optional_text(3)?,
            state: map.text(4)?,
            tenants: map
                .array(5)?
                .into_iter()
                .map(TenantServed::read)
                .collect::<Result<_, _>>()?,
            memberships: map
                .array(6)?
                .into_iter()
                .map(Membership::read)
                .collect::<Result<_, _>>()?,
        };
        map.finish()?;
        Ok(space)
    }
}

/// How the Host stands toward its Platform Plane (`req1-iam-community.md` Platform Plane, Refresh
/// and Unreachable): the record it holds, and, when so, the document it does not follow
/// (`platform_changed`) or the Platform Plane not answering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformStanding {
    /// The digest of the platform record the Host holds.
    pub digest: String,
    /// Why the Host does not follow the document the Platform Plane publishes; `None` while it
    /// follows it.
    pub changed: Option<String>,
    /// Why the Platform Plane did not answer the Host's last read; `None` while it answers.
    pub unreachable: Option<String>,
}

impl PlatformStanding {
    fn value(&self) -> Value {
        let mut pairs = vec![(Value::Int(1), Value::Text(self.digest.clone()))];
        if let Some(changed) = &self.changed {
            pairs.push((Value::Int(2), Value::Text(changed.clone())));
        }
        if let Some(unreachable) = &self.unreachable {
            pairs.push((Value::Int(3), Value::Text(unreachable.clone())));
        }
        Value::Map(pairs)
    }

    fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an inventory.report platform")?;
        let standing = Self {
            digest: map.text(1)?,
            changed: map.optional_text(2)?,
            unreachable: map.optional_text(3)?,
        };
        map.finish()?;
        Ok(standing)
    }
}

/// A Host's report: sent whole at start and at every change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `…/host/<host_id>`, the token's `sub`.
    pub host: String,
    pub host_id: HostId,
    pub boot_id: [u8; 16],
    pub generation: Generation,
    /// Rises with every report and heartbeat of one boot.
    pub sequence: u64,
    /// The Host's clock, seconds.
    pub issued_at: u64,
    /// The Host's Peer API, the `public_url` its listener is configured with; `None` when it is
    /// not reachable from outside.
    pub peer: Option<String>,
    pub spaces: Vec<SpaceReport>,
    /// How the Host stands toward its Platform Plane.
    pub platform: PlatformStanding,
}

impl Report {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        if self.spaces.len() > MAX_SPACES {
            return Err(RecordError(
                "an inventory.report names too many spaces".to_owned(),
            ));
        }
        let mut pairs = vec![
            (Value::Int(1), uint(VERSION)?),
            (Value::Int(2), Value::Text(self.host.clone())),
            (
                Value::Int(3),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(4), Value::Bytes(self.boot_id.to_vec())),
            self.generation.pairs(5, 6)?,
            (Value::Int(7), uint(self.sequence)?),
            (Value::Int(8), uint(self.issued_at)?),
        ];
        if let Some(peer) = &self.peer {
            pairs.push((Value::Int(9), Value::Text(peer.clone())));
        }
        pairs.push((
            Value::Int(10),
            Value::Array(
                self.spaces
                    .iter()
                    .map(SpaceReport::value)
                    .collect::<Result<_, _>>()?,
            ),
        ));
        pairs.push((Value::Int(11), self.platform.value()));
        let bytes = encode(pairs)?;
        bounded(&bytes, MAX_REPORT_BYTES, "an inventory.report")?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes, MAX_REPORT_BYTES, "an inventory.report")?;
        let mut map = Labelled::read(bytes, "an inventory.report")?;
        version(&mut map, "an inventory.report")?;
        let host = map.text(2)?;
        let host_id = HostId::from_bytes(map.id(3)?);
        let boot_id = map.id(4)?;
        let generation = Generation::read(&mut map, 5, 6)?;
        let sequence = map.uint(7)?;
        let issued_at = map.uint(8)?;
        let peer = map.optional_text(9)?;
        let spaces = map.array(10)?;
        let platform = PlatformStanding::read(map.value(11)?)?;
        map.finish()?;
        if spaces.len() > MAX_SPACES {
            return Err(RecordError(
                "an inventory.report names too many spaces".to_owned(),
            ));
        }
        Ok(Self {
            host,
            host_id,
            boot_id,
            generation,
            sequence,
            issued_at,
            peer,
            spaces: spaces
                .into_iter()
                .map(SpaceReport::read)
                .collect::<Result<_, _>>()?,
            platform,
        })
    }
}

/// Where the Host reports: the active Inventory Plane of its platform record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub inventory_plane: permguard_core::identifier::PermguardId,
    /// Its Peer API, where Hosts report.
    pub peer: String,
}

impl Destination {
    /// The Inventory Plane `record` names: the active one, never one of its `history`.
    pub fn of(record: &permguard_core::platform::PlatformRecord) -> Self {
        Self {
            inventory_plane: record.inventory().identifier.clone(),
            peer: record.inventory().peer.clone(),
        }
    }
}

/// How a report reaches the Inventory Plane: the `inventory.report` membership task on its Peer
/// API, with the Host's own token toward it, or the facade of the Inventory Plane this process
/// runs, with the same token verified by the process's authenticator. Answers what the Inventory
/// Plane holds of the Host, or why it refused.
pub trait InventoryPlane: Send + Sync {
    /// A report whole, as encoded ([`Report::encode`]).
    fn report<'a>(
        &'a self,
        destination: &'a Destination,
        report: &'a [u8],
    ) -> permguard_core::BoxFuture<'a, Result<Ack, crate::refusal::Refusal>>;

    /// A heartbeat standing for the report last acknowledged.
    fn heartbeat<'a>(
        &'a self,
        destination: &'a Destination,
        heartbeat: &'a Heartbeat,
    ) -> permguard_core::BoxFuture<'a, Result<Ack, crate::refusal::Refusal>>;
}

/// The decisions evaluated and the events submitted in each space of this process, by tenant
/// (`req1-iam-community.md` Inventory Plane, Usage): counters that only rise within one
/// `boot_id`, kept in memory and read by each report. A context's extension, which the Planes that
/// decide and take events count into.
#[derive(Debug, Default)]
pub struct Counted(std::sync::Mutex<std::collections::BTreeMap<SpaceTenant, Usage>>);

/// A space, by its plane id, and a tenant it serves.
type SpaceTenant = ([u8; 16], String);

impl Counted {
    fn add(&self, plane_id: [u8; 16], tenant: &str, counter: fn(&mut Usage) -> &mut u64) {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counted = counter(held.entry((plane_id, tenant.to_owned())).or_default());
        *counted = counted.saturating_add(1);
    }

    /// One decision evaluated by the space `plane_id` for `tenant`.
    pub fn decision(&self, plane_id: [u8; 16], tenant: &str) {
        self.add(plane_id, tenant, |used| &mut used.decisions);
    }

    /// One event submitted to the space `plane_id` for `tenant`.
    pub fn event(&self, plane_id: [u8; 16], tenant: &str) {
        self.add(plane_id, tenant, |used| &mut used.events);
    }

    /// What the space `plane_id` counted since this process started, by tenant: its counters alone,
    /// no `bytes`, which its Plane measures.
    pub fn of(&self, plane_id: [u8; 16]) -> std::collections::BTreeMap<String, Usage> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((space, _), _)| *space == plane_id)
            .map(|((_, tenant), counted)| (tenant.clone(), *counted))
            .collect()
    }
}

/// What a space holds of one tenant (`req1-iam-community.md` Inventory Plane, Tenants and Usage):
/// the zones it holds of it, by id, and the bytes that tenant's data takes in the space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantHeld {
    pub zones: std::collections::BTreeSet<ZoneId>,
    pub bytes: u64,
}

/// What a space holds, by tenant: measured by the Plane that holds the data, through its own
/// stores, so the same report comes of a volume and of `postgresql-s3` (One semantics on both
/// backends).
pub trait Holdings: Send + Sync {
    /// Every tenant the space holds data of, with its zones and its bytes.
    fn by_tenant(&self) -> Result<std::collections::BTreeMap<String, TenantHeld>, String>;
}

/// A source measured at most once every `every`: what it answered last is answered again until
/// then, so a report pays for a measure at most at its own pace.
pub struct Measured {
    source: Box<dyn Holdings>,
    every: std::time::Duration,
    last: std::sync::Mutex<Option<(std::time::Instant, MeasuredHoldings)>>,
}

type MeasuredHoldings = std::collections::BTreeMap<String, TenantHeld>;

impl Measured {
    /// `source`, measured at most once every `every`.
    pub fn new(source: Box<dyn Holdings>, every: std::time::Duration) -> Self {
        Self {
            source,
            every,
            last: std::sync::Mutex::new(None),
        }
    }
}

impl Holdings for Measured {
    fn by_tenant(&self) -> Result<MeasuredHoldings, String> {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, held)) = last.as_ref()
            && at.elapsed() < self.every
        {
            return Ok(held.clone());
        }
        let held = self.source.by_tenant()?;
        *last = Some((std::time::Instant::now(), held.clone()));
        Ok(held)
    }
}

/// The holdings of each space of this process, each published by its Plane once composed and
/// read by each Inventory report: a context's extension.
#[derive(Default)]
pub struct SpaceHoldings(
    std::sync::Mutex<std::collections::BTreeMap<[u8; 16], std::sync::Arc<dyn Holdings>>>,
);

impl std::fmt::Debug for SpaceHoldings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceHoldings").finish_non_exhaustive()
    }
}

impl SpaceHoldings {
    /// What the space `plane_id` holds, as its Plane measures it.
    pub fn publish(&self, plane_id: [u8; 16], holdings: std::sync::Arc<dyn Holdings>) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(plane_id, holdings);
    }

    /// What the space `plane_id` holds, once its Plane published it.
    pub fn of(&self, plane_id: [u8; 16]) -> Option<std::sync::Arc<dyn Holdings>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&plane_id)
            .cloned()
    }
}

/// What a heartbeat and an acknowledgement name a report by: the SHA-256 of its bytes as sent.
pub fn digest(report: &[u8]) -> [u8; 32] {
    Sha256::digest(report).into()
}

/// At an interval with no change: the report it stands for, by its digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    pub host_id: HostId,
    pub boot_id: [u8; 16],
    pub generation: Generation,
    pub sequence: u64,
    /// The digest of the report last acknowledged ([`digest`]).
    pub digest: [u8; 32],
}

impl Heartbeat {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let bytes = encode(vec![
            (Value::Int(1), uint(VERSION)?),
            (
                Value::Int(2),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(3), Value::Bytes(self.boot_id.to_vec())),
            self.generation.pairs(4, 5)?,
            (Value::Int(6), uint(self.sequence)?),
            (Value::Int(7), Value::Bytes(self.digest.to_vec())),
        ])?;
        bounded(&bytes, MAX_SMALL_BYTES, "an inventory.report heartbeat")?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes, MAX_SMALL_BYTES, "an inventory.report heartbeat")?;
        let mut map = Labelled::read(bytes, "an inventory.report heartbeat")?;
        version(&mut map, "an inventory.report heartbeat")?;
        let heartbeat = Self {
            host_id: HostId::from_bytes(map.id(2)?),
            boot_id: map.id(3)?,
            generation: Generation::read(&mut map, 4, 5)?,
            sequence: map.uint(6)?,
            digest: map.fixed(7)?,
        };
        map.finish()?;
        Ok(heartbeat)
    }
}

/// What the Inventory Plane answers a report or a heartbeat: the report it holds of the Host now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub inventory_plane: String,
    pub host_id: HostId,
    /// The last report or heartbeat it took of the Host's boot.
    pub sequence: u64,
    /// The digest of the report it holds.
    pub digest: [u8; 32],
    /// The Inventory Plane's clock, seconds.
    pub received_at: u64,
}

impl Ack {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let bytes = encode(vec![
            (Value::Int(1), Value::Text(self.inventory_plane.clone())),
            (
                Value::Int(2),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(3), uint(self.sequence)?),
            (Value::Int(4), Value::Bytes(self.digest.to_vec())),
            (Value::Int(5), uint(self.received_at)?),
        ])?;
        bounded(
            &bytes,
            MAX_SMALL_BYTES,
            "an inventory.report acknowledgement",
        )?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(
            bytes,
            MAX_SMALL_BYTES,
            "an inventory.report acknowledgement",
        )?;
        let mut map = Labelled::read(bytes, "an inventory.report acknowledgement")?;
        let ack = Self {
            inventory_plane: map.text(1)?,
            host_id: HostId::from_bytes(map.id(2)?),
            sequence: map.uint(3)?,
            digest: map.fixed(4)?,
            received_at: map.uint(5)?,
        };
        map.finish()?;
        Ok(ack)
    }
}

fn bounded(bytes: &[u8], bound: usize, what: &str) -> Result<(), RecordError> {
    if bytes.len() > bound {
        return Err(RecordError(format!("{what} is out of its bound")));
    }
    Ok(())
}

fn version(map: &mut Labelled, what: &str) -> Result<(), RecordError> {
    let version = map.uint(1)?;
    if version != VERSION {
        return Err(RecordError(format!(
            "{what} of version {version}; this build reads {VERSION}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn report() -> Report {
        Report {
            host: "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                .to_owned(),
            host_id: HostId::from_bytes([0x01; 16]),
            boot_id: [0xb1; 16],
            generation: Generation::Claim(4),
            sequence: 118,
            issued_at: 1_797_096_425,
            peer: Some("https://h-01a26437.acme.internal:5445".to_owned()),
            spaces: vec![SpaceReport {
                plane_id: [0x02; 16],
                identifier: "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"
                    .to_owned(),
                endpoint: Some("https://dp01.billing.acme.internal:7443".to_owned()),
                state: "ready".to_owned(),
                tenants: vec![TenantServed {
                    tenant: "platform".to_owned(),
                    zones: vec![ZoneId::parse("0198f2aa-0000-7000-8000-000000000010").expect("a zone's id")],
                    usage: Usage {
                        bytes: 18_874_368,
                        decisions: 41_250,
                        events: 3_120,
                    },
                }],
                memberships: vec![Membership {
                    with: "permguard://acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
                    state: "active".to_owned(),
                }],
            }],
            platform: PlatformStanding {
                digest: "sha256:5b7e".to_owned(),
                changed: Some("a new Authority Plane is never followed".to_owned()),
                unreachable: Some("connection refused".to_owned()),
            },
        }
    }

    #[test]
    fn a_report_reads_back_as_it_was_written() {
        let report = report();
        let bytes = report.encode().expect("encoded");
        assert_eq!(Report::decode(&bytes).expect("decoded"), report);
        let mut private = report;
        private.peer = None;
        private.spaces[0].endpoint = None;
        private.spaces[0].tenants[0].zones.clear();
        private.generation = Generation::Lease(9);
        let bytes = private.encode().expect("encoded");
        assert_eq!(Report::decode(&bytes).expect("decoded"), private);
    }

    #[test]
    fn a_report_with_both_generations_or_an_unknown_label_is_refused() {
        let mut map =
            match permguard_objects::cbor::decode_canonical(&report().encode().expect("encoded"))
                .expect("canonical")
            {
                Value::Map(map) => map,
                _ => unreachable!("a report is a map"),
            };
        map.push((Value::Int(6), Value::Int(1)));
        map.sort_by(|left, right| {
            permguard_objects::cbor::encode(&left.0)
                .expect("a label")
                .cmp(&permguard_objects::cbor::encode(&right.0).expect("a label"))
        });
        let both = encode(map.clone()).expect("encoded");
        assert!(Report::decode(&both).is_err(), "one generation");
        map.retain(|(label, _)| *label != Value::Int(6));
        map.push((Value::Int(99), Value::Int(1)));
        let unknown = encode(map).expect("encoded");
        assert!(Report::decode(&unknown).is_err(), "no label unknown");
    }

    #[test]
    fn a_heartbeat_and_an_acknowledgement_read_back() {
        let bytes = report().encode().expect("encoded");
        let heartbeat = Heartbeat {
            host_id: HostId::from_bytes([0x01; 16]),
            boot_id: [0xb1; 16],
            generation: Generation::Claim(4),
            sequence: 119,
            digest: digest(&bytes),
        };
        assert_eq!(
            Heartbeat::decode(&heartbeat.encode().expect("encoded")).expect("decoded"),
            heartbeat
        );
        let ack = Ack {
            inventory_plane:
                "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default".to_owned(),
            host_id: HostId::from_bytes([0x01; 16]),
            sequence: 119,
            digest: digest(&bytes),
            received_at: 1_797_096_426,
        };
        assert_eq!(
            Ack::decode(&ack.encode().expect("encoded")).expect("decoded"),
            ack
        );
    }

    /// A source counting its measures, each answering one more byte.
    struct Counting(std::sync::atomic::AtomicU64);

    impl Holdings for Counting {
        fn by_tenant(&self) -> Result<std::collections::BTreeMap<String, TenantHeld>, String> {
            let bytes = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            Ok(std::collections::BTreeMap::from([(
                "platform".to_owned(),
                TenantHeld {
                    zones: std::collections::BTreeSet::new(),
                    bytes,
                },
            )]))
        }
    }

    /// Inventory Plane, Usage: a space is measured at most once an interval, what it answered last
    /// answered again until then; a space published is found by its plane id, another not.
    #[test]
    fn a_space_is_measured_at_most_once_an_interval() {
        let held = std::sync::Arc::new(SpaceHoldings::default());
        held.publish(
            [1; 16],
            std::sync::Arc::new(Measured::new(
                Box::new(Counting(std::sync::atomic::AtomicU64::new(0))),
                std::time::Duration::from_secs(3600),
            )),
        );
        assert!(held.of([2; 16]).is_none());
        let source = held.of([1; 16]).expect("published");
        let first = source.by_tenant().expect("measured");
        assert_eq!(first["platform"].bytes, 1);
        assert_eq!(source.by_tenant().expect("answered again"), first);

        let fresh = Measured::new(
            Box::new(Counting(std::sync::atomic::AtomicU64::new(0))),
            std::time::Duration::ZERO,
        );
        fresh.by_tenant().expect("measured");
        assert_eq!(
            fresh.by_tenant().expect("measured again")["platform"].bytes,
            2
        );
    }
}
