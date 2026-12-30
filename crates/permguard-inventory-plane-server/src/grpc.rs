// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC binding of the Inventory Plane: `permguard.inventory.v1`, each rpc one call into the
//! same facade the REST routes call, answering the same views; and its own documents,
//! `permguard.inventory.v1.InventoryPlane`, the answers of `/`, `/health` and
//! `/.well-known/server-configuration`.

use std::sync::Arc;

use permguard_core::identifier::HostId;
use tonic::{Request, Response, Status};

use permguard_core::{Disclosure, Refusal};
use permguard_inventory_plane::Inventory;
use permguard_inventory_plane::views::{self, Liveness};

use crate::WIRE;
use crate::v1;

type Answer<T> = Result<Response<T>, Status>;

/// The Plane's own documents, as REST answers them.
pub(crate) struct Documents(pub(crate) Arc<crate::module::PlaneInfo>);

#[tonic::async_trait]
impl v1::inventory_plane_server::InventoryPlane for Documents {
    async fn get_info(&self, _request: Request<v1::GetInfoRequest>) -> Answer<v1::GetInfoResponse> {
        Ok(Response::new(v1::GetInfoResponse {
            plane: permguard_inventory_plane::PLANE.to_owned(),
            product: self.0.product.clone(),
            version: self.0.version.clone(),
            commit: self.0.commit.clone(),
        }))
    }

    async fn get_health(
        &self,
        _request: Request<v1::GetHealthRequest>,
    ) -> Answer<v1::GetHealthResponse> {
        let health = &self.0.health;
        let report = health.report();
        Ok(Response::new(v1::GetHealthResponse {
            live: health.is_live(),
            ready: health.is_ready(),
            state: report.state.to_owned(),
            degraded: report
                .degraded
                .into_iter()
                .map(|item| v1::Degraded {
                    capability: item.capability,
                    reason: item.reason,
                })
                .collect(),
            components: report
                .components
                .into_iter()
                .map(|component| v1::Component {
                    component: component.component,
                    kind: component.kind.to_owned(),
                    state: component.state.to_owned(),
                    required: component.required,
                    stalled_since: component.stalled_since,
                    last_success: component.last_success,
                    next_attempt: component.next_attempt,
                    reason: component.reason,
                })
                .collect(),
        }))
    }

    async fn get_server_configuration(
        &self,
        _request: Request<v1::GetServerConfigurationRequest>,
    ) -> Answer<v1::GetServerConfigurationResponse> {
        Ok(Response::new(v1::GetServerConfigurationResponse {
            document_json: self.0.document(),
        }))
    }
}

/// What every rpc reaches.
#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) inventory: Arc<Inventory>,
    pub(crate) disclosure: Disclosure,
    /// The Inventory Plane's store pool, its reads run in (req5 P8).
    pub(crate) pool: permguard_host::blocking::Blocking,
}

impl Served {
    async fn blocking<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Inventory) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Status> {
        self.pool
            .call(permguard_inventory_plane::COMPONENT, &self.inventory, call)
            .await
            .map_err(|refusal| WIRE.grpc_refusal(&refusal, self.disclosure))
    }
}

fn usage_out(usage: views::Usage) -> v1::Usage {
    v1::Usage {
        bytes: usage.bytes,
        decisions: usage.decisions,
        events: usage.events,
    }
}

fn zones_out(zones: Vec<views::TenantZones>) -> Vec<v1::TenantZones> {
    zones
        .into_iter()
        .map(|zones| v1::TenantZones {
            tenant: zones.tenant,
            zones: zones.zones.iter().map(ToString::to_string).collect(),
        })
        .collect()
}

fn partition_out(view: views::PartitionView) -> v1::PartitionView {
    v1::PartitionView {
        partition: view.partition,
        regions: view
            .regions
            .into_iter()
            .map(|region| v1::RegionView {
                region: region.region,
                shared: region
                    .shared
                    .into_iter()
                    .map(|shared| v1::SharedPlaneView {
                        identifier: shared.identifier.to_string(),
                        hosts: shared.hosts.into_iter().map(HostId::hyphenated).collect(),
                    })
                    .collect(),
                clusters: region
                    .clusters
                    .into_iter()
                    .map(|cluster| v1::ClusterView {
                        control_plane: cluster
                            .control_plane
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_default(),
                        tenants: zones_out(cluster.tenants),
                        spaces: cluster
                            .spaces
                            .into_iter()
                            .map(|space| v1::SpaceView {
                                identifier: space.identifier.to_string(),
                                host_id: space.host_id.hyphenated(),
                                plane_id: space.plane_id,
                                endpoint: space.endpoint,
                                state: space.state,
                                tenants: zones_out(space.tenants),
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect(),
        splits: view
            .splits
            .into_iter()
            .map(|split| v1::ClusterSplit {
                identifier: split.identifier.to_string(),
                control_planes: split
                    .control_planes
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            })
            .collect(),
    }
}

fn tenant_out(view: views::TenantView) -> v1::TenantView {
    v1::TenantView {
        tenant: view.tenant,
        spaces: view
            .spaces
            .into_iter()
            .map(|space| v1::TenantSpace {
                identifier: space.identifier.to_string(),
                host_id: space.host_id.hyphenated(),
                plane_id: space.plane_id,
                zones: space.zones.iter().map(ToString::to_string).collect(),
                usage: Some(usage_out(space.usage)),
            })
            .collect(),
        total: Some(usage_out(view.total)),
    }
}

fn report_out(report: views::ReportView) -> v1::Report {
    v1::Report {
        host: report.host.to_string(),
        host_id: report.host_id.hyphenated(),
        boot_id: report.boot_id,
        claim_generation: report.claim_generation,
        lease_generation: report.lease_generation,
        sequence: report.sequence,
        issued_at: report.issued_at,
        peer: report.peer,
        spaces: report
            .spaces
            .into_iter()
            .map(|space| v1::SpaceReport {
                plane_id: space.plane_id,
                identifier: space.identifier.to_string(),
                endpoint: space.endpoint,
                state: space.state,
                tenants: space
                    .tenants
                    .into_iter()
                    .map(|served| v1::TenantServed {
                        tenant: served.tenant,
                        zones: served.zones.iter().map(ToString::to_string).collect(),
                        usage: Some(usage_out(served.usage)),
                    })
                    .collect(),
                memberships: space
                    .memberships
                    .into_iter()
                    .map(|membership| v1::MembershipReport {
                        with: membership.with.to_string(),
                        state: membership.state,
                    })
                    .collect(),
            })
            .collect(),
        platform: Some(v1::PlatformStanding {
            digest: report.platform.digest,
            changed: report.platform.changed,
            unreachable: report.platform.unreachable,
        }),
    }
}

fn host_out(view: views::HostView) -> v1::HostView {
    v1::HostView {
        host_id: view.host_id.hyphenated(),
        state: match view.state {
            Liveness::Live => "live",
            Liveness::Stale => "stale",
            Liveness::Dead => "dead",
        }
        .to_owned(),
        last_contact: view.last_contact,
        report: Some(report_out(view.report)),
    }
}

#[tonic::async_trait]
impl v1::inventory_service_server::InventoryService for Served {
    async fn get_partition(
        &self,
        request: Request<v1::GetPartitionRequest>,
    ) -> Answer<v1::PartitionView> {
        let actor = permguard_transport::actor_of(request.extensions());
        let region = request.into_inner().region;
        self.blocking(move |inventory| inventory.partition(&actor, region.as_deref()))
            .await
            .map(|view| Response::new(partition_out(view)))
    }

    async fn get_tenant(&self, request: Request<v1::GetTenantRequest>) -> Answer<v1::TenantView> {
        let actor = permguard_transport::actor_of(request.extensions());
        let tenant = request.into_inner().tenant;
        self.blocking(move |inventory| inventory.tenant(&actor, &tenant))
            .await
            .map(|view| Response::new(tenant_out(view)))
    }

    async fn get_host(&self, request: Request<v1::GetHostRequest>) -> Answer<v1::HostView> {
        let actor = permguard_transport::actor_of(request.extensions());
        let host_id = request.into_inner().host_id;
        self.blocking(move |inventory| inventory.host(&actor, &host_id))
            .await
            .map(|view| Response::new(host_out(view)))
    }
}
