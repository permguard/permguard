// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane's module: its section, its listeners, its routes on both transports, the
//! documents every Plane serves, the coordinator it publishes to the Host of its own process
//! ([`crate::in_process`]), and the pass that learns the Hosts the Authority Plane revoked
//! ([`crate::revocations`]).

use std::sync::{Arc, OnceLock};

use axum::extract::State;
use axum::response::{IntoResponse as _, Response};

use permguard_core::PlaneContext;
use permguard_core::domains::grpc;
use permguard_core::planes::discovery::{PlaneName, grpc_planes, plane_http_base};
use permguard_core::planes::settings::PlaneSettingKeys;
use permguard_host::composition::Declaration;
use permguard_inventory_plane::plane::{self as domain, Composition};
use permguard_inventory_plane::{COMPONENT, Inventory, PLANE};
use permguard_server::PlaneModule;
use permguard_server::plane::routes::{GrpcServices, Routes, get};
use permguard_server::plane::{OpenRoute, PlaneSection};

/// What the documents of this Plane are built from.
pub(crate) struct PlaneInfo {
    pub(crate) product: String,
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) health: permguard_core::PlaneHealth,
    /// The discovery document, without its first two members.
    rest: String,
}

impl PlaneInfo {
    /// The discovery document: who the Plane is and its phase, then what it serves.
    pub(crate) fn document(&self) -> String {
        format!(
            "{{\"plane\":\"{COMPONENT}\",\"state\":\"{}\",{}",
            self.health.phase().as_str(),
            self.rest
        )
    }
}

/// What the discovery document says after `plane` and `state`: the identifier the Plane's
/// credential proves, the transports it serves, and, with an HTTP listener, where its reads are.
/// The Inventory Plane's store pool, one per process whichever transport asks
/// ([`permguard_host::blocking::store`]).
fn store_pool(context: &PlaneContext<'_>) -> permguard_host::blocking::Blocking {
    permguard_host::blocking::store(
        permguard_host::blocking::Store::InventoryPlane,
        context.config(),
        context.metrics(),
    )
}

fn document_rest(config: &permguard_core::Config, inventory: &Inventory) -> String {
    let grpc = grpc_planes(config)
        .iter()
        .any(|(id, _)| *id == PlaneName::INVENTORY.public_name());
    let base = plane_http_base(config, PlaneName::INVENTORY);
    let mut document = serde_json::json!({
        "identifier": inventory.own().to_string(),
        "transports": { "http": base.is_some(), "grpc": grpc },
    });
    if let (Some(base), Some(members)) = (base, document.as_object_mut()) {
        let reads = format!("{base}/inventory/v1");
        members.insert(
            "partition_endpoint".to_owned(),
            format!("{reads}/partition").into(),
        );
        members.insert(
            "tenants_endpoint".to_owned(),
            format!("{reads}/tenants/{{tenant}}").into(),
        );
        members.insert(
            "hosts_endpoint".to_owned(),
            format!("{reads}/hosts/{{host_id}}").into(),
        );
    }
    document.to_string().trim_start_matches('{').to_owned()
}

/// The Inventory Plane module.
#[derive(Default)]
pub struct InventoryPlaneModule {
    composition: Arc<Composition>,
    served: OnceLock<Option<(Arc<Inventory>, Arc<PlaneInfo>)>>,
}

/// The module every binary that runs the Inventory Plane registers.
pub fn module() -> Box<dyn PlaneModule> {
    Box::new(InventoryPlaneModule::default())
}

impl InventoryPlaneModule {
    fn served(&self, context: &PlaneContext<'_>) -> Option<(Arc<Inventory>, Arc<PlaneInfo>)> {
        self.served
            .get_or_init(|| {
                let inventory = self.composition.inventory(context)?;
                let disclose = context.config().disclose_build();
                let plane = Arc::new(PlaneInfo {
                    product: context.identity().product_name().to_owned(),
                    version: if disclose {
                        context.config().version().to_owned()
                    } else {
                        String::new()
                    },
                    commit: if disclose {
                        context.config().commit().to_owned()
                    } else {
                        String::new()
                    },
                    health: context.health(),
                    rest: document_rest(context.config(), &inventory),
                });
                Some((inventory, plane))
            })
            .clone()
    }
}

async fn info(State(plane): State<Arc<PlaneInfo>>) -> Response {
    axum::Json(serde_json::json!({
        "plane": PLANE,
        "product": plane.product,
        "version": plane.version,
        "commit": plane.commit,
    }))
    .into_response()
}

async fn health(State(plane): State<Arc<PlaneInfo>>) -> Response {
    let mut body = serde_json::to_value(plane.health.report()).unwrap_or_default();
    if let Some(object) = body.as_object_mut() {
        object.insert("live".to_owned(), plane.health.is_live().into());
        object.insert("ready".to_owned(), plane.health.is_ready().into());
    }
    axum::Json(body).into_response()
}

async fn configuration(State(plane): State<Arc<PlaneInfo>>) -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        plane.document(),
    )
        .into_response()
}

impl PlaneModule for InventoryPlaneModule {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn component(&self) -> &'static str {
        COMPONENT
    }

    fn description(&self) -> &'static str {
        "inventory plane"
    }

    /// Its Host answers for its streams as every server of Permguard does, and holds no membership:
    /// no space of it follows a Control Plane or coordinates members.
    fn host_parts(&self) -> Vec<Arc<dyn permguard_host::composition::HostPart>> {
        vec![permguard_server::plane::stream_reads()]
    }

    fn section(&self) -> Option<PlaneSection> {
        Some(PlaneSection {
            name: "inventoryPlane",
            keys: PlaneSettingKeys::INVENTORY,
        })
    }

    fn declaration(&self, config: &permguard_core::Config) -> Declaration {
        domain::declaration(config)
    }

    fn dormant(&self, config: &permguard_core::Config) -> bool {
        domain::dormant(config)
    }

    fn startup_check(&self, config: &permguard_core::Config) -> anyhow::Result<()> {
        domain::startup_check(config).map_err(anyhow::Error::msg)
    }

    fn services(&self) -> Vec<Box<dyn permguard_core::PlaneTask>> {
        vec![
            // The Host of this process enrolls here in process.
            Box::new(crate::in_process::Publish::new(Arc::clone(
                &self.composition,
            ))),
            // The revoked Hosts learnt.
            Box::new(crate::revocations::Revocations::new(Arc::clone(
                &self.composition,
            ))),
            // The Hosts measured by their liveness.
            Box::new(crate::measure::Measure::new(Arc::clone(&self.composition))),
        ]
    }

    fn http_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let Some((inventory, plane)) = self.served(context) else {
            return Routes::new();
        };
        crate::http::routes(crate::http::Served {
            inventory,
            disclosure: context.config().error_detail(),
            pool: store_pool(context),
        })
        .merge(
            Routes::new()
                .route("/", get(info))
                .route("/version", get(info))
                .route("/health", get(health))
                .route("/.well-known/server-configuration", get(configuration))
                .with_state(plane),
        )
    }

    fn contracts(&self) -> Vec<&'static str> {
        vec![include_str!("../../../contracts/openapi/inventory.json")]
    }

    fn open_routes(&self) -> Vec<OpenRoute> {
        vec![OpenRoute::Service(grpc::INVENTORY_PLANE)]
    }

    fn grpc_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let Some((inventory, plane)) = self.served(context) else {
            return Routes::new();
        };
        let mut grpc = GrpcServices::default();
        // The gRPC Health Checking Protocol, beside the plane's own services.
        grpc.add_service(permguard_server::plane::health::service(context));
        grpc.add_service(
            crate::v1::inventory_plane_server::InventoryPlaneServer::new(crate::grpc::Documents(
                plane,
            )),
        );
        grpc.add_service(
            crate::v1::inventory_service_server::InventoryServiceServer::new(crate::grpc::Served {
                inventory,
                disclosure: context.config().error_detail(),
                pool: store_pool(context),
            }),
        );
        grpc.routes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::time::SystemTime;

    use axum::extract::State;
    use axum::response::Response;
    use http_body_util::BodyExt as _;
    use permguard_core::lifecycle::{Kind, Phase, ServiceState};
    use permguard_core::{Health, PlaneHealth};
    use serde_json::{Value, json};
    use tonic::Request;

    use super::{PLANE, PlaneInfo};
    use crate::grpc::Documents;
    use crate::v1;
    use crate::v1::inventory_plane_server::InventoryPlane as _;

    async fn body(answer: Response) -> Value {
        assert_eq!(answer.status().as_u16(), 200);
        let bytes = answer
            .into_body()
            .collect()
            .await
            .expect("reads")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("JSON")
    }

    /// A gRPC message as REST writes it: a member that says nothing is absent, never `null`.
    fn written(message: impl serde::Serialize) -> Value {
        fn present(value: Value) -> Value {
            match value {
                Value::Object(members) => members
                    .into_iter()
                    .filter(|(_, value)| !value.is_null())
                    .map(|(name, value)| (name, present(value)))
                    .collect(),
                Value::Array(items) => items.into_iter().map(present).collect(),
                other => other,
            }
        }
        present(serde_json::to_value(message).expect("JSON"))
    }

    /// The Plane's own documents say over gRPC what REST says, a Plane that waits and is degraded
    /// included: a caller on either transport reads the same readiness, for the same reason.
    #[tokio::test]
    async fn the_documents_answer_over_grpc_what_rest_answers() {
        let health = Health::new();
        let lifecycle = health.lifecycle();
        lifecycle.enter(PLANE, Kind::Plane, true, Phase::Load);
        lifecycle.service(
            "inventory.revocations",
            ServiceState::Backoff,
            Some(SystemTime::now()),
            Some(SystemTime::now()),
            Some("the Authority Plane did not answer".to_owned()),
        );
        let plane = Arc::new(PlaneInfo {
            product: "Permguard".to_owned(),
            version: "1.2.3".to_owned(),
            commit: "abc1234".to_owned(),
            health: PlaneHealth::new(health.clone(), PLANE),
            rest: "\"transports\":{\"http\":true,\"grpc\":true}}".to_owned(),
        });
        plane.health.wait(
            "platform-record",
            "the Platform Plane did not answer",
            SystemTime::now(),
        );
        plane
            .health
            .degrade("reports", "the revocations are older than allowed");
        let documents = Documents(Arc::clone(&plane));

        let info = documents
            .get_info(Request::new(v1::GetInfoRequest {}))
            .await
            .expect("answered")
            .into_inner();
        assert_eq!(
            written(&info),
            body(super::info(State(plane.clone())).await).await
        );
        assert_eq!(info.plane, PLANE);

        let waiting = documents
            .get_health(Request::new(v1::GetHealthRequest {}))
            .await
            .expect("answered")
            .into_inner();
        assert_eq!(
            written(&waiting),
            body(super::health(State(plane.clone())).await).await
        );
        assert!(waiting.live && !waiting.ready, "{waiting:?}");
        assert!(
            waiting
                .degraded
                .iter()
                .any(|item| item.capability == "reports"),
            "{waiting:?}"
        );
        assert!(!waiting.components.is_empty(), "{waiting:?}");

        let configuration = documents
            .get_server_configuration(Request::new(v1::GetServerConfigurationRequest {}))
            .await
            .expect("answered")
            .into_inner();
        let document: Value =
            serde_json::from_str(&configuration.document_json).expect("a document");
        assert_eq!(
            document,
            body(super::configuration(State(plane)).await).await
        );
        assert_eq!(
            document["transports"],
            json!({ "http": true, "grpc": true })
        );
    }
}
