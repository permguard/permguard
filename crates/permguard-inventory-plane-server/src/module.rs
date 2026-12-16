// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane's module: its section, its listeners, its routes on both transports, the
//! documents every Plane serves, the coordinator it publishes to the Host of its own process
//! ([`crate::in_process`]), and the pass that learns the Hosts the Authority Plane revoked
//! ([`crate::revocations`]).

use std::sync::{Arc, OnceLock};

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use tonic::service::RoutesBuilder;

use permguard_core::PlaneContext;
use permguard_core::planes::settings::PlaneSettingKeys;
use permguard_host::composition::Declaration;
use permguard_inventory_plane::plane::{self as domain, Composition};
use permguard_inventory_plane::{COMPONENT, Inventory, PLANE};
use permguard_server::PlaneModule;
use permguard_server::plane::PlaneSection;

/// What the documents of this Plane are built from.
struct PlaneInfo {
    product: String,
    version: String,
    commit: String,
    health: permguard_core::PlaneHealth,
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

    fn http_routes(&self, context: &PlaneContext<'_>) -> Router {
        let Some((inventory, plane)) = self.served(context) else {
            return Router::new();
        };
        crate::http::routes(crate::http::Served {
            inventory,
            disclosure: context.config().error_detail(),
        })
        .merge(
            Router::new()
                .route("/", get(info))
                .route("/version", get(info))
                .route("/health", get(health))
                .with_state(plane),
        )
    }

    fn grpc_routes(&self, context: &PlaneContext<'_>) -> Router {
        let Some((inventory, _)) = self.served(context) else {
            return Router::new();
        };
        let mut grpc = RoutesBuilder::default();
        // The gRPC Health Checking Protocol, beside the plane's own service.
        grpc.add_service(permguard_server::plane::health::service(context));
        grpc.add_service(
            crate::v1::inventory_service_server::InventoryServiceServer::new(crate::grpc::Served {
                inventory,
                disclosure: context.config().error_detail(),
            }),
        );
        grpc.routes().into_axum_router()
    }
}
