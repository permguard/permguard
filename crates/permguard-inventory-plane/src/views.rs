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

use permguard_core::identifier::{Kind, PermguardId};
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
    pub zones: Vec<String>,
    pub usage: Usage,
}

/// One membership of a space, as its report states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipReport {
    pub with: String,
    pub state: String,
}

/// One space of a Host, as its report states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceReport {
    pub plane_id: String,
    pub identifier: String,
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
    pub host: String,
    pub host_id: String,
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
    /// The report as it is kept and read back.
    pub fn of(report: &Report) -> Self {
        let (claim_generation, lease_generation) = match report.generation {
            Generation::Claim(value) => (Some(value), None),
            Generation::Lease(value) => (None, Some(value)),
        };
        Self {
            host: report.host.clone(),
            host_id: uuid(&report.host_id),
            boot_id: uuid(&report.boot_id),
            claim_generation,
            lease_generation,
            sequence: report.sequence,
            issued_at: report.issued_at,
            peer: report.peer.clone(),
            spaces: report
                .spaces
                .iter()
                .map(|space| SpaceReport {
                    plane_id: uuid(&space.plane_id),
                    identifier: space.identifier.clone(),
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
                        .map(|membership| MembershipReport {
                            with: membership.with.clone(),
                            state: membership.state.clone(),
                        })
                        .collect(),
                })
                .collect(),
            platform: PlatformView {
                digest: report.platform.digest.clone(),
                changed: report.platform.changed.clone(),
                unreachable: report.platform.unreachable.clone(),
            },
        }
    }
}

/// A 16-byte id in its UUID text.
pub fn uuid(id: &[u8; 16]) -> String {
    permguard_host::identity::record::uuid_text(id)
}

/// One Host as the Inventory Plane holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostView {
    pub host_id: String,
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
    pub zones: Vec<String>,
}

/// One space as the partition view shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceView {
    pub identifier: String,
    pub host_id: String,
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
    pub control_plane: String,
    pub tenants: Vec<TenantZones>,
    pub spaces: Vec<SpaceView>,
}

/// A Plane one per partition, under its region, never under a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedPlaneView {
    pub identifier: String,
    pub hosts: Vec<String>,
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
    pub identifier: String,
    pub control_planes: Vec<String>,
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
    pub identifier: String,
    pub host_id: String,
    pub plane_id: String,
    pub zones: Vec<String>,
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
fn followed(space: &SpaceReport) -> BTreeSet<String> {
    space
        .memberships
        .iter()
        .filter(|membership| {
            PermguardId::parse(&membership.with).is_ok_and(|with| with.kind() == Kind::ControlPlane)
        })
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

/// The region segment of `identifier`; empty for one that does not parse, which acceptance never
/// keeps.
fn region_of(identifier: &str) -> String {
    PermguardId::parse(identifier).map_or_else(|_| String::new(), |id| id.region().to_string())
}

/// Every identifier whose spaces, on any Host, report memberships with two Control Planes or more:
/// `cluster_split`, by identifier and the Control Planes named.
pub fn splits(hosts: &[Kept]) -> Vec<ClusterSplit> {
    let mut followed_by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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
    let mut shared: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    // region → Control Plane → spaces
    let mut clusters: BTreeMap<String, BTreeMap<String, Vec<SpaceView>>> = BTreeMap::new();
    for kept in hosts {
        for space in &kept.report.spaces {
            let kind = PermguardId::parse(&space.identifier)
                .ok()
                .map(|id| id.kind());
            if matches!(
                kind,
                Some(
                    Kind::PlatformPlane
                        | Kind::AuthorityPlane
                        | Kind::AuditPlane
                        | Kind::InventoryPlane
                )
            ) {
                shared
                    .entry(region_of(&space.identifier))
                    .or_default()
                    .entry(space.identifier.clone())
                    .or_default()
                    .insert(kept.report.host_id.clone());
                continue;
            }
            let view = SpaceView {
                identifier: space.identifier.clone(),
                host_id: kept.report.host_id.clone(),
                plane_id: space.plane_id.clone(),
                endpoint: space.endpoint.clone(),
                state: space.state.clone(),
                tenants: tenants_of(space),
            };
            // A Control Plane is its own cluster; any other space shows under each Control Plane
            // it follows, a split one under both, and under its own region with none.
            let mut control_planes = followed(space);
            if kind == Some(Kind::ControlPlane) {
                control_planes.insert(space.identifier.clone());
            }
            if control_planes.is_empty() {
                clusters
                    .entry(region_of(&space.identifier))
                    .or_default()
                    .entry(String::new())
                    .or_default()
                    .push(view);
                continue;
            }
            for control_plane in control_planes {
                clusters
                    .entry(region_of(&control_plane))
                    .or_default()
                    .entry(control_plane)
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
    let mut tenants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for space in spaces {
        for served in &space.tenants {
            tenants
                .entry(served.tenant.clone())
                .or_default()
                .extend(served.zones.iter().cloned());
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
                host_id: kept.report.host_id.clone(),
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
        host_id: kept.report.host_id.clone(),
        state: Liveness::of(kept.last_contact, now, interval, dead_after),
        last_contact: permguard_core::time::to_rfc3339(
            i64::try_from(kept.last_contact).unwrap_or(i64::MAX),
        ),
        report: kept.report.clone(),
    }
}
