// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's `inventory.report` (`req1-iam-community.md` Inventory Plane: the report, Tenants,
//! Usage, Endpoints, Heartbeat; Platform Plane, Refresh and Unreachable): at start and at every
//! `inventory.report_interval`, the report whole when it changed since the one the Inventory
//! Plane acknowledged, else a heartbeat standing for that one.
//!
//! ```text
//! the Host's state ─▶ Report { host, host_id, boot_id, generation, sequence, issued_at,
//!                              peer = the Peer API's public_url, spaces, platform }
//!   each space     ─▶ { plane_id, identifier, endpoint = its public listener's public_url,
//!                       state, tenants with their zones and usage, memberships }
//! unchanged        ─▶ Heartbeat { host_id, boot_id, generation, sequence, digest of the report }
//! ```
//!
//! | Rule        | Here                                                                         |
//! | ----------- | ---------------------------------------------------------------------------- |
//! | sequence    | rises with every report and heartbeat of this boot                           |
//! | endpoints   | each the `public_url` its listener is configured with, else `https://` and its address; the Operations API never |
//! | tenants     | by what its Plane declares it holds ([`TenantsHeld`]): the tenants of the zones it holds, with their zones; or every tenant it holds something of and those its memberships' selectors reach, its zones those it holds; or none, for a Plane that serves the whole partition |
//! | usage       | `bytes` what the space holds of the tenant, as its Plane measures it on either backend ([`SpaceHoldings`]); `decisions` and `events` the counters of this boot |
//! | a new Plane | an Inventory Plane other than the one that acknowledged gets the report whole |

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::authz::Selector;
use permguard_core::codes;
use permguard_core::identifier::{HostId, PermguardId, ZoneId};
use permguard_core::lifecycle::Lifecycle;
use permguard_core::metrics::labels::OUTCOME;
use permguard_core::metrics::{Metric, Metrics};
use permguard_core::platform::PlatformRecord;
use permguard_host::composition::TenantsHeld;
use permguard_host::inventory::{
    Counted, Destination, Generation, Heartbeat, InventoryPlane, Membership, PlatformStanding,
    Report, SpaceHoldings, SpaceReport, TenantServed, Usage,
};
use permguard_host::membership::Sides;
use permguard_host::membership::record::Role;
use permguard_host::platform::HeldPlatform;
use permguard_host_core::ids::PlaneId;

/// The reports and heartbeats sent, by outcome: `ok`, `refused`.
pub const REPORTS: Metric = Metric::counter(
    "permguard_inventory_reports_total",
    "inventory.report reports and heartbeats sent to the Inventory Plane, by outcome.",
);

/// One space of the Host, as it reports.
#[derive(Debug, Clone)]
pub struct Space {
    pub plane_id: PlaneId,
    pub identifier: PermguardId,
    /// Its public listener's `public_url`; `None` when it has none.
    pub endpoint: Option<String>,
    /// Its component on the Host's health.
    pub component: String,
    /// Which tenants it is reported with, as its Plane declares; `None` for a Plane that serves the
    /// whole partition, shown under its region and never under a tenant (Inventory Plane, Shared
    /// Planes).
    pub tenants: Option<TenantsHeld>,
}

/// What the reporter reads the Host's state from.
pub struct Reporting {
    /// `…/host/<host_id>`.
    pub host: PermguardId,
    pub host_id: HostId,
    pub boot_id: [u8; 16],
    /// The Host's Peer API `public_url`; `None` without one.
    pub peer: Option<String>,
    pub spaces: Vec<Space>,
    pub sides: Sides,
    pub counted: Arc<Counted>,
    pub health: Lifecycle,
    /// What each space holds, by tenant, as its Plane measures it.
    pub holdings: Arc<SpaceHoldings>,
    pub metrics: Metrics,
    held: Mutex<Held>,
}

/// What the reporter keeps of this boot.
#[derive(Default)]
struct Held {
    /// The last sequence sent.
    sequence: u64,
    /// The last report acknowledged, by which Inventory Plane, and its digest.
    acknowledged: Option<(String, Report, [u8; 32])>,
}

impl Reporting {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: PermguardId,
        host_id: HostId,
        boot_id: [u8; 16],
        peer: Option<String>,
        spaces: Vec<Space>,
        sides: Sides,
        counted: Arc<Counted>,
        health: Lifecycle,
        holdings: Arc<SpaceHoldings>,
        metrics: Metrics,
    ) -> Self {
        Self {
            host,
            host_id,
            boot_id,
            peer,
            spaces,
            sides,
            counted,
            health,
            holdings,
            metrics,
            held: Mutex::default(),
        }
    }

    /// The report of the Host now, under `generation`, the record held read from `platform`.
    pub fn report(
        &self,
        generation: Generation,
        record: &PlatformRecord,
        platform: &HeldPlatform,
        sequence: u64,
        now: u64,
    ) -> Report {
        Report {
            host: self.host.to_string(),
            host_id: self.host_id,
            boot_id: self.boot_id,
            generation,
            sequence,
            issued_at: now,
            peer: self.peer.clone(),
            spaces: self.spaces.iter().map(|space| self.space(space)).collect(),
            platform: PlatformStanding {
                digest: record.digest().to_owned(),
                changed: platform.changed(),
                unreachable: platform.unreachable_reason(),
            },
        }
    }

    fn space(&self, space: &Space) -> SpaceReport {
        let state = match self.health.phase(&space.component) {
            Some(phase) if phase.accepts_work() => "ready".to_owned(),
            Some(phase) => phase.as_str().to_owned(),
            None => "unknown".to_owned(),
        };
        let memberships: Vec<(PermguardId, String, Selector)> = self
            .sides
            .of(space.plane_id)
            .map(|side| {
                side.store
                    .memberships()
                    .into_iter()
                    .filter(|(_, held)| held.role == Role::Member)
                    .map(|(_, held)| {
                        (
                            held.request.coordinator.identifier.clone(),
                            held.status.as_str().to_owned(),
                            held.request.selector.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        SpaceReport {
            plane_id: *space.plane_id.as_bytes(),
            identifier: space.identifier.to_string(),
            endpoint: space.endpoint.clone(),
            state,
            tenants: self.tenants(space, &memberships),
            memberships: memberships
                .iter()
                .map(|(with, state, _)| Membership {
                    with: with.to_string(),
                    state: state.clone(),
                })
                .collect(),
        }
    }

    /// The tenants `space` serves, with the zones it holds of each and their usage.
    fn tenants(
        &self,
        space: &Space,
        memberships: &[(PermguardId, String, Selector)],
    ) -> Vec<TenantServed> {
        let Some(holds) = space.tenants else {
            return Vec::new();
        };
        let held = match self.holdings.of(*space.plane_id.as_bytes()) {
            Some(holdings) => holdings.by_tenant().unwrap_or_else(|error| {
                tracing::warn!(
                    event.name = "host.inventory_holdings_failed",
                    component = "host",
                    space = %space.identifier,
                    error = %error,
                    "what the space holds could not be measured: the report names its tenants \
                     without it"
                );
                BTreeMap::new()
            }),
            None => BTreeMap::new(),
        };
        let mut zones: BTreeMap<String, BTreeSet<ZoneId>> = held
            .iter()
            .filter(|(_, tenant)| holds == TenantsHeld::All || !tenant.zones.is_empty())
            .map(|(tenant, held)| (tenant.clone(), held.zones.clone()))
            .collect();
        if holds == TenantsHeld::All {
            // Those its memberships' selectors reach, zones or none.
            for (_, _, selector) in memberships {
                if let Some(tenant) = tenant_of(selector) {
                    zones.entry(tenant).or_default();
                }
            }
        }
        let counted = self.counted.of(*space.plane_id.as_bytes());
        zones
            .into_iter()
            .map(|(tenant, zoned)| {
                let (decisions, events) = counted.get(&tenant).copied().unwrap_or_default();
                TenantServed {
                    usage: Usage {
                        bytes: held.get(&tenant).map_or(0, |held| held.bytes),
                        decisions,
                        events,
                    },
                    zones: zoned.into_iter().collect(),
                    tenant,
                }
            })
            .collect()
    }

    /// One step toward the Inventory Plane `record` names, through `link`, under `generation`:
    /// the report whole when it changed since the one acknowledged, else a heartbeat; `platform`
    /// asked again at once on `infrastructure_mismatch`.
    pub async fn step(
        &self,
        record: &PlatformRecord,
        link: &dyn InventoryPlane,
        generation: Generation,
        platform: &HeldPlatform,
        now: u64,
    ) -> Result<(), String> {
        let destination = Destination::of(record);
        let toward = destination.inventory_plane.to_string();
        let (sequence, acknowledged) = {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            held.sequence += 1;
            (held.sequence, held.acknowledged.clone())
        };
        let report = self.report(generation, record, platform, sequence, now);
        // Unchanged: the same report but for its sequence and time, at the same Inventory Plane.
        let unchanged = acknowledged.as_ref().is_some_and(|(at, held, _)| {
            *at == toward
                && Report {
                    sequence: held.sequence,
                    issued_at: held.issued_at,
                    ..report.clone()
                } == *held
        });
        let answered = match (&acknowledged, unchanged) {
            (Some((_, _, digest)), true) => {
                let heartbeat = Heartbeat {
                    host_id: self.host_id,
                    boot_id: self.boot_id,
                    generation,
                    sequence,
                    digest: *digest,
                };
                link.heartbeat(&destination, &heartbeat)
                    .await
                    .map(|ack| (ack, None))
            }
            _ => {
                let bytes = report.encode().map_err(|error| error.0)?;
                link.report(&destination, &bytes)
                    .await
                    .map(|ack| (ack, Some(bytes)))
            }
        };
        match answered {
            Ok((ack, sent)) => {
                let held_digest = sent
                    .as_deref()
                    .map(permguard_host::inventory::digest)
                    .or_else(|| acknowledged.as_ref().map(|(_, _, digest)| *digest));
                if ack.inventory_plane != toward
                    || ack.host_id != self.host_id
                    || Some(ack.digest) != held_digest
                {
                    self.metrics.count(&REPORTS, &[(OUTCOME, "refused")]);
                    // It holds another report: the next step sends this one whole.
                    self.held
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .acknowledged = None;
                    return Err(format!(
                        "`{toward}` acknowledged another report than the one this Host sent"
                    ));
                }
                self.metrics.count(&REPORTS, &[(OUTCOME, "ok")]);
                if sent.is_some() {
                    self.held
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .acknowledged = Some((toward, report, ack.digest));
                }
                Ok(())
            }
            Err(refusal) => {
                self.metrics.count(&REPORTS, &[(OUTCOME, "refused")]);
                if refusal.code == codes::iam::INFRASTRUCTURE_MISMATCH {
                    platform.want();
                }
                // Whatever it was, the next step sends the report whole.
                self.held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .acknowledged = None;
                Err(format!(
                    "`{toward}` refused the report: {}: {}",
                    refusal.code, refusal.reason
                ))
            }
        }
    }
}

/// The tenant `selector` reaches, when it names one.
fn tenant_of(selector: &Selector) -> Option<String> {
    match selector {
        Selector::Exactly(resource) | Selector::Under(resource) => {
            resource.tenant().map(|tenant| tenant.to_string())
        }
        Selector::Native { tenant, .. } => Some(tenant.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;

    use permguard_core::BoxFuture;
    use permguard_host::inventory::{Ack, digest};
    use permguard_host::session::Refusal;

    use super::*;

    /// What the stand-in Inventory Plane received: a report's bytes, or a heartbeat.
    #[derive(Debug, Clone, PartialEq)]
    enum Received {
        Report(Report),
        Heartbeat(Heartbeat),
    }

    /// An Inventory Plane that holds the last report it took, as the Inventory Plane does.
    #[derive(Default)]
    struct StandIn {
        received: Mutex<Vec<Received>>,
        held: Mutex<Option<[u8; 32]>>,
        refusing: Mutex<Option<&'static str>>,
    }

    impl StandIn {
        fn ack(&self, sequence: u64, digest: [u8; 32]) -> Ack {
            Ack {
                inventory_plane:
                    "permguard://cluster.local/global/local-region/platform/inventory-plane/default"
                        .to_owned(),
                host_id: HostId::from_bytes([1; 16]),
                sequence,
                digest,
                received_at: 0,
            }
        }
    }

    impl InventoryPlane for StandIn {
        fn report<'a>(
            &'a self,
            _destination: &'a Destination,
            report: &'a [u8],
        ) -> BoxFuture<'a, Result<Ack, Refusal>> {
            Box::pin(async move {
                if let Some(code) = *self.refusing.lock().expect("held") {
                    return Err(Refusal {
                        code,
                        reason: "refused".to_owned(),
                    });
                }
                let decoded = Report::decode(report).expect("a report");
                *self.held.lock().expect("held") = Some(digest(report));
                self.received
                    .lock()
                    .expect("held")
                    .push(Received::Report(decoded.clone()));
                Ok(self.ack(decoded.sequence, digest(report)))
            })
        }

        fn heartbeat<'a>(
            &'a self,
            _destination: &'a Destination,
            heartbeat: &'a Heartbeat,
        ) -> BoxFuture<'a, Result<Ack, Refusal>> {
            Box::pin(async move {
                if let Some(code) = *self.refusing.lock().expect("held") {
                    return Err(Refusal {
                        code,
                        reason: "refused".to_owned(),
                    });
                }
                self.received
                    .lock()
                    .expect("held")
                    .push(Received::Heartbeat(*heartbeat));
                let held = self.held.lock().expect("held").expect("a report held");
                Ok(self.ack(heartbeat.sequence, held))
            })
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
            .block_on(future)
    }

    const CONTROL: PlaneId = PlaneId::from_bytes([0x0c; 16]);
    const ZONE: ZoneId = ZoneId::from_bytes([
        0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x10,
    ]);

    /// What a Control Plane says its space holds: the zone `ZONE` of `application`, 100 bytes, and
    /// a tenant whose zones are all deleted, which a Control Plane no longer serves.
    struct Held;

    impl permguard_host::inventory::Holdings for Held {
        fn by_tenant(
            &self,
        ) -> Result<BTreeMap<String, permguard_host::inventory::TenantHeld>, String> {
            Ok(BTreeMap::from([
                (
                    "platform".to_owned(),
                    permguard_host::inventory::TenantHeld {
                        zones: BTreeSet::from([ZONE]),
                        bytes: 100,
                    },
                ),
                (
                    "0198f2aa-0000-7000-8000-0000000000b1".to_owned(),
                    permguard_host::inventory::TenantHeld::default(),
                ),
            ]))
        }
    }

    /// A Host running a Control Plane whose space holds what [`Held`] says.
    fn reporting() -> Reporting {
        let holdings = Arc::new(SpaceHoldings::default());
        holdings.publish(*CONTROL.as_bytes(), Arc::new(Held));
        Reporting::new(
            PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            )
            .expect("an identifier"),
            HostId::from_bytes([1; 16]),
            [0xb1; 16],
            Some("https://host.example:5445".to_owned()),
            vec![Space {
                plane_id: CONTROL,
                identifier: PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/control-plane/billing",
                )
                .expect("an identifier"),
                endpoint: Some("https://cp.example:6443".to_owned()),
                component: "control".to_owned(),
                tenants: Some(TenantsHeld::WithZones),
            }],
            Sides::default(),
            Arc::new(Counted::default()),
            Lifecycle::default(),
            holdings,
            Metrics::none(),
        )
    }

    fn held_platform() -> (HeldPlatform, PlatformRecord) {
        let record =
            permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
        let platform = HeldPlatform::in_memory(record.platform().clone());
        platform.offer(record.clone());
        (platform, record)
    }

    fn step(
        reporting: &Reporting,
        link: &StandIn,
        platform: &HeldPlatform,
        record: &PlatformRecord,
    ) {
        block_on(reporting.step(record, link, Generation::Claim(1), platform, 1_800_000_000))
            .expect("acknowledged");
    }

    /// Inventory Plane, the report and Heartbeat: the report whole first, a heartbeat for it while
    /// nothing changes, the report whole again once a tenant's usage rises; the sequence rising
    /// with every report and heartbeat of the boot; the endpoints those configured; a Control
    /// Plane's tenant with the zone it holds and the bytes its Plane measured, a tenant with no
    /// zone left not named.
    #[test]
    fn a_report_is_sent_whole_on_a_change_and_a_heartbeat_stands_for_it_otherwise() {
        let reporting = reporting();
        let (platform, record) = held_platform();
        let link = StandIn::default();
        step(&reporting, &link, &platform, &record);
        step(&reporting, &link, &platform, &record);
        reporting.counted.decision(*CONTROL.as_bytes(), "platform");
        step(&reporting, &link, &platform, &record);
        let received = link.received.lock().expect("held").clone();

        let [
            Received::Report(first),
            Received::Heartbeat(heartbeat),
            Received::Report(changed),
        ] = received.as_slice()
        else {
            panic!("a report, a heartbeat, a report: {received:?}");
        };
        assert_eq!(
            (first.sequence, heartbeat.sequence, changed.sequence),
            (1, 2, 3)
        );
        assert_eq!(
            heartbeat.digest,
            digest(&first.encode().expect("encoded")),
            "the heartbeat stands for the report acknowledged"
        );
        assert_eq!(first.peer.as_deref(), Some("https://host.example:5445"));
        assert_eq!(first.platform.digest, record.digest());
        assert_eq!(first.platform.unreachable, None);
        let space = &first.spaces[0];
        assert_eq!(space.endpoint.as_deref(), Some("https://cp.example:6443"));
        assert_eq!(space.tenants.len(), 1);
        assert_eq!(space.tenants[0].tenant, "platform");
        assert_eq!(space.tenants[0].zones, vec![ZONE]);
        assert_eq!(space.tenants[0].usage.bytes, 100);
        assert_eq!(space.tenants[0].usage.decisions, 0);
        assert_eq!(changed.spaces[0].tenants[0].usage.decisions, 1);
    }

    /// WP-04: which tenants a space is reported with is what its Plane declares it holds, never its
    /// kind: those it holds a zone of, every one it holds something of, or none.
    #[test]
    fn a_space_is_reported_with_the_tenants_its_plane_declares_it_holds() {
        let named = |holds: Option<TenantsHeld>| -> Vec<String> {
            let mut reporting = reporting();
            reporting.spaces[0].tenants = holds;
            reporting
                .space(&reporting.spaces[0])
                .tenants
                .into_iter()
                .map(|tenant| tenant.tenant)
                .collect()
        };
        assert_eq!(named(Some(TenantsHeld::WithZones)), ["platform"]);
        assert_eq!(
            named(Some(TenantsHeld::All)),
            ["0198f2aa-0000-7000-8000-0000000000b1", "platform"]
        );
        assert!(named(None).is_empty());
    }

    /// A refused report is sent whole at the next step, and an Inventory Plane that refuses the
    /// Host's record has the Platform Plane's document asked again at once.
    #[test]
    fn a_refused_report_goes_whole_again_and_a_mismatch_asks_the_document_again() {
        let reporting = reporting();
        let (platform, record) = held_platform();
        let link = StandIn::default();
        step(&reporting, &link, &platform, &record);
        *link.refusing.lock().expect("held") = Some(codes::iam::INFRASTRUCTURE_MISMATCH);
        let refused = block_on(reporting.step(
            &record,
            &link,
            Generation::Claim(1),
            &platform,
            1_800_000_000,
        ));
        assert!(refused.is_err());
        assert!(platform.take_wanted(), "the document is asked again");
        *link.refusing.lock().expect("held") = None;
        step(&reporting, &link, &platform, &record);
        let received = link.received.lock().expect("held").clone();
        assert!(
            matches!(received.as_slice(), [Received::Report(_), Received::Report(again)] if again.sequence == 3),
            "{received:?}"
        );
    }
}
