// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Inventory Plane answers (`req1-iam-community.md` Inventory reads, Which cluster): the
//! partition by region, cluster, Host and space, the infrastructure serving one tenant with its
//! usage, and one Host, each the schema of the same name in `contracts/openapi/inventory.json`.
//!
//! | View       | Built from                                                                      |
//! | ---------- | ------------------------------------------------------------------------------- |
//! | partition  | every Host's last report: a cluster is a Control Plane and the spaces whose memberships name it (`with`), never guessed; an identifier whose spaces name two Control Planes is `cluster_split` |
//! | tenant     | the spaces whose reports list the tenant, their zones, and its usage by space and in all |
//! | host       | one Host's last report, its endpoints, its last contact and its liveness        |
//!
//! Everything here is advisory and eventually consistent: no authorization reads it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use permguard_core::identifier::{HostId, Kind, PermguardId, Uuid, ZoneId, host_id};
use permguard_host::inventory::{Generation, Report};

use crate::hosts::Kept;

/// A Host's liveness: `live`; `stale` after three `inventory.report_interval` without a report or
/// a heartbeat; `dead` after `inventory.host_dead_after`. A dead Host stays listed with its last
/// report, and its next contact makes it live again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Liveness {
    Live,
    Stale,
    Dead,
}

impl Liveness {
    /// The liveness of a Host last heard from at `last_contact`, at `now`, seconds.
    pub fn of(last_contact: u64, now: u64, interval: Duration, dead_after: Duration) -> Self {
        let silent = now.saturating_sub(last_contact);
        if silent > dead_after.as_secs() {
            Self::Dead
        } else if silent > interval.as_secs().saturating_mul(3) {
            Self::Stale
        } else {
            Self::Live
        }
    }
}

/// What one tenant uses in one space, or in all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub bytes: u64,
    pub decisions: u64,
    pub events: u64,
}

impl Usage {
    fn add(&mut self, other: Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.decisions = self.decisions.saturating_add(other.decisions);
        self.events = self.events.saturating_add(other.events);
    }
}

/// A tenant one space serves, as its report states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantServed {
    pub tenant: String,
    pub zones: Vec<ZoneId>,
    pub usage: Usage,
}

/// One membership of a space, as its report states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipReport {
    /// The coordinator, a Plane's identifier.
    pub with: PermguardId,
    pub state: String,
}

/// One space of a Host, as its report states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceReport {
    pub plane_id: String,
    pub identifier: PermguardId,
    pub endpoint: Option<String>,
    pub state: String,
    pub tenants: Vec<TenantServed>,
    pub memberships: Vec<MembershipReport>,
}

/// How a Host stands toward its Platform Plane, as its report states it (`req1-iam-community.md`
/// Platform Plane, Refresh and Unreachable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformView {
    /// The digest of the platform record the Host holds.
    pub digest: String,
    /// Why the Host does not follow the document the Platform Plane publishes
    /// (`platform_changed`); absent while it follows it.
    pub changed: Option<String>,
    /// Why the Platform Plane did not answer the Host's last read; absent while it answers.
    pub unreachable: Option<String>,
}

/// A Host's report, as the Inventory Plane last kept it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportView {
    /// `…/host/<host_id>`, the reporting Host's identifier.
    pub host: PermguardId,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub boot_id: String,
    pub claim_generation: Option<u64>,
    pub lease_generation: Option<u64>,
    pub sequence: u64,
    pub issued_at: u64,
    pub peer: Option<String>,
    pub spaces: Vec<SpaceReport>,
    pub platform: PlatformView,
}

impl ReportView {
    /// The report as it is kept and read back, its identifiers read: refused, naming the member,
    /// when one is not a Permguard ID, which a report the Inventory Plane accepted never holds.
    pub fn of(report: &Report) -> Result<Self, String> {
        let (claim_generation, lease_generation) = match report.generation {
            Generation::Claim(value) => (Some(value), None),
            Generation::Lease(value) => (None, Some(value)),
        };
        let identifier = |text: &str, what: &str| {
            PermguardId::parse(text).map_err(|error| format!("{what} `{text}`: {error}"))
        };
        Ok(Self {
            host: identifier(&report.host, "the Host's `host`")?,
            host_id: report.host_id,
            boot_id: Uuid::from_bytes(report.boot_id).to_string(),
            claim_generation,
            lease_generation,
            sequence: report.sequence,
            issued_at: report.issued_at,
            peer: report.peer.clone(),
            spaces: report
                .spaces
                .iter()
                .map(|space| {
                    Ok(SpaceReport {
                        plane_id: Uuid::from_bytes(space.plane_id).to_string(),
                        identifier: identifier(&space.identifier, "a space's identifier")?,
                        endpoint: space.endpoint.clone(),
                        state: space.state.clone(),
                        tenants: space
                            .tenants
                            .iter()
                            .map(|served| TenantServed {
                                tenant: served.tenant.clone(),
                                zones: served.zones.clone(),
                                usage: Usage {
                                    bytes: served.usage.bytes,
                                    decisions: served.usage.decisions,
                                    events: served.usage.events,
                                },
                            })
                            .collect(),
                        memberships: space
                            .memberships
                            .iter()
                            .map(|membership| {
                                Ok(MembershipReport {
                                    with: identifier(&membership.with, "a membership's `with`")?,
                                    state: membership.state.clone(),
                                })
                            })
                            .collect::<Result<_, String>>()?,
                    })
                })
                .collect::<Result<_, String>>()?,
            platform: PlatformView {
                digest: report.platform.digest.clone(),
                changed: report.platform.changed.clone(),
                unreachable: report.platform.unreachable.clone(),
            },
        })
    }
}

/// One Host as the Inventory Plane holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostView {
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub state: Liveness,
    /// RFC 3339: the last report or heartbeat.
    pub last_contact: String,
    pub report: ReportView,
}

/// The zones of one tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantZones {
    pub tenant: String,
    pub zones: Vec<ZoneId>,
}

/// One space as the partition view shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceView {
    pub identifier: PermguardId,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub plane_id: String,
    pub endpoint: Option<String>,
    pub state: String,
    pub tenants: Vec<TenantZones>,
}

/// A cluster: a Control Plane and the spaces that follow it, read from the memberships each space
/// reports. The spaces that follow no Control Plane yet are shown under a cluster whose
/// `control_plane` is empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterView {
    /// The Control Plane; `None` for the spaces that follow none yet, written as an empty text.
    #[serde(with = "empty_when_none")]
    pub control_plane: Option<PermguardId>,
    pub tenants: Vec<TenantZones>,
    pub spaces: Vec<SpaceView>,
}

/// A Plane one per partition, under its region, never under a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedPlaneView {
    pub identifier: PermguardId,
    /// The `host_id`s of the Hosts that run it, UUIDs.
    #[serde(with = "host_id::hyphenated::list")]
    pub hosts: Vec<HostId>,
}

/// One region of the partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionView {
    pub region: String,
    pub shared: Vec<SharedPlaneView>,
    pub clusters: Vec<ClusterView>,
}

/// An identifier whose spaces report memberships with two Control Planes or more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSplit {
    pub identifier: PermguardId,
    pub control_planes: Vec<PermguardId>,
}

/// The partition, as its Hosts report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionView {
    pub partition: String,
    pub regions: Vec<RegionView>,
    pub splits: Vec<ClusterSplit>,
}

/// One space that holds or serves a tenant, with the tenant's usage there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantSpace {
    pub identifier: PermguardId,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub plane_id: String,
    pub zones: Vec<ZoneId>,
    pub usage: Usage,
}

/// The infrastructure serving one tenant, with its usage by space and in all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantView {
    pub tenant: String,
    pub spaces: Vec<TenantSpace>,
    pub total: Usage,
}

/// The Control Planes `space` follows, read from its memberships: those whose `with` names one.
fn followed(space: &SpaceReport) -> BTreeSet<PermguardId> {
    space
        .memberships
        .iter()
        .filter(|membership| membership.with.kind() == Kind::ControlPlane)
        .map(|membership| membership.with.clone())
        .collect()
}

fn tenants_of(space: &SpaceReport) -> Vec<TenantZones> {
    space
        .tenants
        .iter()
        .map(|served| TenantZones {
            tenant: served.tenant.clone(),
            zones: served.zones.clone(),
        })
        .collect()
}

/// The region segment of `identifier`.
fn region_of(identifier: &PermguardId) -> String {
    identifier.region().to_string()
}

/// Every identifier whose spaces, on any Host, report memberships with two Control Planes or more:
/// `cluster_split`, by identifier and the Control Planes named.
pub fn splits(hosts: &[Kept]) -> Vec<ClusterSplit> {
    let mut followed_by: BTreeMap<PermguardId, BTreeSet<PermguardId>> = BTreeMap::new();
    for kept in hosts {
        for space in &kept.report.spaces {
            followed_by
                .entry(space.identifier.clone())
                .or_default()
                .extend(followed(space));
        }
    }
    followed_by
        .into_iter()
        .filter(|(_, control_planes)| control_planes.len() > 1)
        .map(|(identifier, control_planes)| ClusterSplit {
            identifier,
            control_planes: control_planes.into_iter().collect(),
        })
        .collect()
}

/// The partition `partition` as `hosts` report it, by region, cluster, Host and space; only
/// `region`'s part when one is asked.
pub fn partition(partition: &str, hosts: &[Kept], region: Option<&str>) -> PartitionView {
    let mut shared: BTreeMap<String, BTreeMap<PermguardId, BTreeSet<HostId>>> = BTreeMap::new();
    // region → Control Plane, none for the spaces that follow none → spaces
    let mut clusters: BTreeMap<String, BTreeMap<Option<PermguardId>, Vec<SpaceView>>> =
        BTreeMap::new();
    for kept in hosts {
        for space in &kept.report.spaces {
            let kind = space.identifier.kind();
            if matches!(
                kind,
                Kind::PlatformPlane
                    | Kind::AuthorityPlane
                    | Kind::AuditPlane
                    | Kind::InventoryPlane
            ) {
                shared
                    .entry(region_of(&space.identifier))
                    .or_default()
                    .entry(space.identifier.clone())
                    .or_default()
                    .insert(kept.report.host_id);
                continue;
            }
            let view = SpaceView {
                identifier: space.identifier.clone(),
                host_id: kept.report.host_id,
                plane_id: space.plane_id.clone(),
                endpoint: space.endpoint.clone(),
                state: space.state.clone(),
                tenants: tenants_of(space),
            };
            // A Control Plane is its own cluster; any other space shows under each Control Plane
            // it follows, a split one under both, and under its own region with none.
            let mut control_planes = followed(space);
            if kind == Kind::ControlPlane {
                control_planes.insert(space.identifier.clone());
            }
            if control_planes.is_empty() {
                clusters
                    .entry(region_of(&space.identifier))
                    .or_default()
                    .entry(None)
                    .or_default()
                    .push(view);
                continue;
            }
            for control_plane in control_planes {
                clusters
                    .entry(region_of(&control_plane))
                    .or_default()
                    .entry(Some(control_plane))
                    .or_default()
                    .push(view.clone());
            }
        }
    }
    let regions: BTreeSet<String> = shared.keys().chain(clusters.keys()).cloned().collect();
    PartitionView {
        partition: partition.to_owned(),
        regions: regions
            .into_iter()
            .filter(|name| region.is_none_or(|asked| asked == name))
            .map(|name| RegionView {
                shared: shared
                    .remove(&name)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(identifier, hosts)| SharedPlaneView {
                        identifier,
                        hosts: hosts.into_iter().collect(),
                    })
                    .collect(),
                clusters: clusters
                    .remove(&name)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(control_plane, spaces)| ClusterView {
                        control_plane,
                        tenants: cluster_tenants(&spaces),
                        spaces,
                    })
                    .collect(),
                region: name,
            })
            .collect(),
        splits: splits(hosts),
    }
}

/// The tenants a cluster serves, with the zones its spaces hold.
fn cluster_tenants(spaces: &[SpaceView]) -> Vec<TenantZones> {
    let mut tenants: BTreeMap<String, BTreeSet<ZoneId>> = BTreeMap::new();
    for space in spaces {
        for served in &space.tenants {
            tenants
                .entry(served.tenant.clone())
                .or_default()
                .extend(served.zones.iter().copied());
        }
    }
    tenants
        .into_iter()
        .map(|(tenant, zones)| TenantZones {
            tenant,
            zones: zones.into_iter().collect(),
        })
        .collect()
}

/// The spaces that hold or serve `tenant`, with its usage in each and in all: `bytes` as each
/// space reported it last, `decisions` and `events` the differences between reports, summed.
pub fn tenant(tenant: &str, hosts: &[Kept]) -> TenantView {
    let mut spaces = Vec::new();
    let mut total = Usage::default();
    for kept in hosts {
        for space in &kept.report.spaces {
            let Some(served) = space.tenants.iter().find(|served| served.tenant == tenant) else {
                continue;
            };
            let counted = kept
                .usage
                .iter()
                .find(|counted| counted.plane_id == space.plane_id && counted.tenant == tenant);
            let usage = Usage {
                bytes: served.usage.bytes,
                decisions: counted.map_or(0, |counted| counted.decisions),
                events: counted.map_or(0, |counted| counted.events),
            };
            total.add(usage);
            spaces.push(TenantSpace {
                identifier: space.identifier.clone(),
                host_id: kept.report.host_id,
                plane_id: space.plane_id.clone(),
                zones: served.zones.clone(),
                usage,
            });
        }
    }
    TenantView {
        tenant: tenant.to_owned(),
        spaces,
        total,
    }
}

/// One Host, its liveness at `now`.
pub fn host(kept: &Kept, now: u64, interval: Duration, dead_after: Duration) -> HostView {
    HostView {
        host_id: kept.report.host_id,
        state: Liveness::of(kept.last_contact, now, interval, dead_after),
        last_contact: permguard_core::time::to_rfc3339(
            i64::try_from(kept.last_contact).unwrap_or(i64::MAX),
        ),
        report: kept.report.clone(),
    }
}

/// A view's optional identifier, written as an empty text when there is none: the shape the
/// contract serves, `""` for no Control Plane.
mod empty_when_none {
    use permguard_core::identifier::PermguardId;
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        value: &Option<PermguardId>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_ref().map_or("", PermguardId::as_str))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<PermguardId>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok(None);
        }
        PermguardId::parse(&text)
            .map(Some)
            .map_err(serde::de::Error::custom)
    }
}
