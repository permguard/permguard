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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use http_body_util::BodyExt as _;
    use permguard_core::authz::Actor;
    use permguard_core::identifier::HostId;
    use permguard_core::{Disclosure, GRPC_ERROR_CLASS, GRPC_ERROR_CODE, Refusal};
    use permguard_host::blocking::{Blocking, Store};
    use permguard_host::inventory::Ack;
    use permguard_host::listed::Listed;
    use permguard_inventory_plane::hosts::{Change, HostStore, Kept, StoreError};
    use serde_json::{Value, json};
    use tonic::{Request, Status};
    use tower::ServiceExt as _;

    use super::Served;
    use crate::http::{HOSTS_PATH, PARTITION_PATH, TENANTS_PATH};
    use crate::testing::{HOST_DEAD_AFTER, REPORT_INTERVAL, Volume};
    use crate::v1;
    use crate::v1::inventory_service_server::InventoryService as _;

    const ROOT: &str = "permguard://acme.com/global/eu-west-1/platform";
    const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
    const LIVE: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9ab1";
    const STALE: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9ab2";
    const DEAD: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9ab3";
    const UNHEARD: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";

    /// Hosts that reported before the test, read alone.
    struct Reported(Vec<Kept>);

    impl HostStore for Reported {
        fn change(
            &self,
            _host_id: HostId,
            _change: Change<'_>,
        ) -> Result<Result<Ack, Refusal>, StoreError> {
            Err(StoreError("read alone".to_owned()))
        }

        fn get(&self, host_id: HostId) -> Result<Option<Kept>, StoreError> {
            Ok(self
                .0
                .iter()
                .find(|kept| kept.report.host_id == host_id)
                .cloned())
        }

        fn all(&self) -> Result<Listed<Kept>, StoreError> {
            Ok(self.0.clone().into())
        }
    }

    fn space(path: &str, plane_id: &str, endpoint: Option<&str>, with: &[&str]) -> Value {
        json!({
            "plane_id": plane_id,
            "identifier": format!("{ROOT}/{path}"),
            "endpoint": endpoint,
            "state": "ready",
            "tenants": [{
                "tenant": "platform",
                "zones": [ZONE],
                "usage": { "bytes": 1024, "decisions": 11, "events": 12 },
            }],
            "memberships": with
                .iter()
                .map(|with| json!({ "with": format!("{ROOT}/{with}"), "state": "active" }))
                .collect::<Vec<_>>(),
        })
    }

    /// One Host as the store keeps it, last heard from `silent` seconds ago.
    fn kept(host_id: &str, silent: u64, generation: (&str, u64), spaces: &[Value]) -> Kept {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let boot_id = "b1b1b1b1-b1b1-41b1-b1b1-b1b1b1b1b1b1";
        let mut report = json!({
            "host": format!("{ROOT}/host/{host_id}"),
            "host_id": host_id,
            "boot_id": boot_id,
            "claim_generation": null,
            "lease_generation": null,
            "sequence": 7,
            "issued_at": 1_797_096_425,
            "peer": "https://h-01a26437.acme.internal:5445",
            "spaces": spaces,
            "platform": {
                "digest": "sha256:5b7e",
                "changed": "platform_changed",
                "unreachable": "the Platform Plane did not answer",
            },
        });
        report[generation.0] = generation.1.into();
        let usage: Vec<Value> = spaces
            .iter()
            .map(|space| {
                json!({
                    "plane_id": space["plane_id"],
                    "tenant": "platform",
                    "decisions": 21,
                    "events": 22,
                })
            })
            .collect();
        serde_json::from_value(json!({
            "version": permguard_inventory_plane::hosts::VERSION,
            "report": report,
            "digest": "5b7e",
            "generation": generation.1,
            "boot_id": boot_id,
            "sequence": 7,
            "last_contact": now - silent,
            "usage": usage,
            "history": [],
        }))
        .expect("a Host kept")
    }

    /// Three Hosts, one of each liveness: a Plane one per partition, two Control Planes, a Data
    /// Plane split between them, one that follows none and one with no endpoint.
    fn reported() -> Reported {
        Reported(vec![
            kept(
                LIVE,
                0,
                ("claim_generation", 4),
                &[
                    space(
                        "inventory-plane/default",
                        "00000000-0000-4000-8000-000000000001",
                        Some("https://inventory.acme.internal:10443"),
                        &[],
                    ),
                    space(
                        "control-plane/billing",
                        "00000000-0000-4000-8000-000000000002",
                        Some("https://billing.acme.internal:6443"),
                        &[],
                    ),
                ],
            ),
            kept(
                STALE,
                REPORT_INTERVAL.as_secs() * 3 + 60,
                ("lease_generation", 5),
                &[
                    space(
                        "control-plane/payments",
                        "00000000-0000-4000-8000-000000000003",
                        Some("https://payments.acme.internal:6443"),
                        &[],
                    ),
                    space(
                        "data-plane/split",
                        "00000000-0000-4000-8000-000000000004",
                        Some("https://split.acme.internal:7443"),
                        &["control-plane/billing", "control-plane/payments"],
                    ),
                ],
            ),
            kept(
                DEAD,
                HOST_DEAD_AFTER.as_secs() + 60,
                ("claim_generation", 6),
                &[space(
                    "data-plane/alone",
                    "00000000-0000-4000-8000-000000000005",
                    None,
                    &[],
                )],
            ),
        ])
    }

    /// Both transports over one facade, asked by the same caller.
    struct Bench {
        grpc: Served,
        rest: axum::Router,
        _volume: Volume,
    }

    impl Bench {
        fn new(test: &str) -> Self {
            let volume = Volume::new(test);
            let inventory = Arc::new(volume.inventory(Arc::new(reported())));
            let pool = Blocking::store(
                Store::InventoryPlane,
                3,
                permguard_core::metrics::Metrics::none(),
            );
            Self {
                grpc: Served {
                    inventory: Arc::clone(&inventory),
                    disclosure: Disclosure::default(),
                    pool: pool.clone(),
                },
                rest: crate::http::routes(crate::http::Served {
                    inventory,
                    disclosure: Disclosure::default(),
                    pool,
                })
                .into_router(),
                _volume: volume,
            }
        }

        /// What REST answers `path`: its status and its body.
        async fn rest(&self, actor: &Arc<Actor>, path: &str) -> (u16, Value) {
            let mut request = axum::http::Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .expect("a request");
            request.extensions_mut().insert(Arc::clone(actor));
            let answer = self.rest.clone().oneshot(request).await.expect("answered");
            let status = answer.status().as_u16();
            let body = answer
                .into_body()
                .collect()
                .await
                .expect("reads")
                .to_bytes();
            (status, serde_json::from_slice(&body).expect("JSON"))
        }

        /// What REST reads at `path`, answered.
        async fn read(&self, path: &str) -> Value {
            let (status, body) = self.rest(&anonymous(), path).await;
            assert_eq!(status, 200, "{path}: {body}");
            body
        }
    }

    fn anonymous() -> Arc<Actor> {
        Arc::new(Actor::Anonymous)
    }

    fn asked<T>(actor: &Arc<Actor>, message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.extensions_mut().insert(Arc::clone(actor));
        request
    }

    /// A gRPC answer as JSON, every member of its message in it.
    fn written<T: serde::Serialize>(answer: super::Answer<T>) -> Value {
        serde_json::to_value(answer.expect("answered").into_inner()).expect("JSON")
    }

    /// Every read answers over gRPC what REST answers, member by member: no field of a view is
    /// lost, renamed or read from another on its way into the contract's message.
    #[tokio::test]
    async fn every_read_answers_over_grpc_what_rest_answers() {
        let bench = Bench::new("grpc-reads");
        let caller = anonymous();

        for (region, regions, path) in [
            (None, 1, PARTITION_PATH.to_owned()),
            (
                Some("eu-west-1"),
                1,
                format!("{PARTITION_PATH}?region=eu-west-1"),
            ),
            (
                Some("us-east-1"),
                0,
                format!("{PARTITION_PATH}?region=us-east-1"),
            ),
        ] {
            let answer = written(
                bench
                    .grpc
                    .get_partition(asked(
                        &caller,
                        v1::GetPartitionRequest {
                            region: region.map(str::to_owned),
                        },
                    ))
                    .await,
            );
            assert_eq!(answer, bench.read(&path).await, "{path}");
            assert_eq!(answer["regions"].as_array().map(Vec::len), Some(regions));
            // The Data Plane that names two Control Planes is said, whatever the region.
            assert_eq!(
                answer["splits"],
                json!([{
                    "identifier": format!("{ROOT}/data-plane/split"),
                    "control_planes": [
                        format!("{ROOT}/control-plane/billing"),
                        format!("{ROOT}/control-plane/payments"),
                    ],
                }])
            );
        }

        let answer = written(
            bench
                .grpc
                .get_tenant(asked(
                    &caller,
                    v1::GetTenantRequest {
                        tenant: "platform".to_owned(),
                    },
                ))
                .await,
        );
        assert_eq!(
            answer,
            bench.read(&format!("{TENANTS_PATH}/platform")).await
        );
        // Five spaces, each 1024 bytes and the counters summed over its reports.
        assert_eq!(
            answer["total"],
            json!({ "bytes": 5 * 1024, "decisions": 5 * 21, "events": 5 * 22 })
        );

        for (host_id, state) in [(LIVE, "live"), (STALE, "stale"), (DEAD, "dead")] {
            let answer = written(
                bench
                    .grpc
                    .get_host(asked(
                        &caller,
                        v1::GetHostRequest {
                            host_id: host_id.to_owned(),
                        },
                    ))
                    .await,
            );
            assert_eq!(answer, bench.read(&format!("{HOSTS_PATH}/{host_id}")).await);
            assert_eq!(answer["host_id"], host_id);
            assert_eq!(answer["state"], state);
        }
    }

    fn metadata<'a>(status: &'a Status, name: &str) -> Option<&'a str> {
        status
            .metadata()
            .get(name)
            .map(|value| value.to_str().expect("text"))
    }

    /// A read refused is refused over gRPC with REST's code and REST's words, and a call no
    /// authentication boundary decided reads nothing.
    #[tokio::test]
    async fn every_refusal_carries_over_grpc_the_code_rest_answers() {
        let bench = Bench::new("grpc-refusals");
        let caller = anonymous();
        let undecided = Arc::new(Actor::Unmapped {
            reason: "no authentication boundary decided this request".to_owned(),
        });
        let host = |host_id: &str| v1::GetHostRequest {
            host_id: host_id.to_owned(),
        };
        let partition = |region: Option<&str>| v1::GetPartitionRequest {
            region: region.map(str::to_owned),
        };
        let tenant = |tenant: &str| v1::GetTenantRequest {
            tenant: tenant.to_owned(),
        };
        let grpc = &bench.grpc;
        let refused = [
            (
                grpc.get_host(asked(&caller, host(UNHEARD))).await.err(),
                (&caller, format!("{HOSTS_PATH}/{UNHEARD}")),
                (tonic::Code::NotFound, "not_found", Some("not_found")),
            ),
            (
                grpc.get_host(asked(&caller, host("h1"))).await.err(),
                (&caller, format!("{HOSTS_PATH}/h1")),
                (
                    tonic::Code::InvalidArgument,
                    "invalid_argument",
                    Some("validation"),
                ),
            ),
            (
                grpc.get_partition(asked(&caller, partition(Some("EU"))))
                    .await
                    .err(),
                (&caller, format!("{PARTITION_PATH}?region=EU")),
                (
                    tonic::Code::InvalidArgument,
                    "invalid_argument",
                    Some("validation"),
                ),
            ),
            (
                grpc.get_tenant(asked(&caller, tenant("nobody")))
                    .await
                    .err(),
                (&caller, format!("{TENANTS_PATH}/nobody")),
                (
                    tonic::Code::InvalidArgument,
                    "invalid_argument",
                    Some("validation"),
                ),
            ),
            (
                grpc.get_partition(asked(&undecided, partition(None)))
                    .await
                    .err(),
                (&undecided, PARTITION_PATH.to_owned()),
                (tonic::Code::Unauthenticated, "unauthenticated", None),
            ),
            (
                grpc.get_tenant(asked(&undecided, tenant("platform")))
                    .await
                    .err(),
                (&undecided, format!("{TENANTS_PATH}/platform")),
                (tonic::Code::Unauthenticated, "unauthenticated", None),
            ),
            (
                grpc.get_host(asked(&undecided, host(LIVE))).await.err(),
                (&undecided, format!("{HOSTS_PATH}/{LIVE}")),
                (tonic::Code::Unauthenticated, "unauthenticated", None),
            ),
        ];
        for (status, (actor, path), (code, named, class)) in refused {
            let status = status.expect(&path);
            assert_eq!(status.code(), code, "{path}: {status:?}");
            assert_eq!(metadata(&status, GRPC_ERROR_CODE), Some(named), "{path}");
            assert_eq!(metadata(&status, GRPC_ERROR_CLASS), class, "{path}");
            let (_, body) = bench.rest(actor, &path).await;
            assert_eq!(body["code"], named, "{path}: {body}");
            assert_eq!(body["message"], status.message(), "{path}: {body}");
        }
    }
}
