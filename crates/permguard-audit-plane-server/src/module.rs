// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's module: its section, its listeners, its routes, and its passes: the one that
//! keeps its readiness on the platform record and its quarantine within its retention
//! ([`Upkeep`]), the coordinator it publishes to the Host of its own process
//! ([`crate::in_process`]), and the one that learns the Hosts the Authority Plane revoked and
//! reports their keys ([`crate::revocations`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use tonic::service::RoutesBuilder;

use permguard_audit_plane::{COMPONENT, Composition, PLANE, Upkeep};
use permguard_core::planes::discovery::{PlaneId, plane_http_base};
use permguard_core::planes::settings::PlaneSettingKeys;
use permguard_core::{PlaneContext, PlaneTask};
use permguard_server::PlaneModule;
use permguard_server::plane::PlaneSection;

/// What every answer about this Plane is built from.
struct Info {
    product: String,
    version: String,
    commit: String,
    health: permguard_core::PlaneHealth,
}

/// The Audit Plane module.
#[derive(Default)]
pub struct AuditPlaneModule {
    composition: Arc<Composition>,
}

/// The module every binary that runs the Audit Plane registers.
pub fn module() -> Box<dyn PlaneModule> {
    Box::new(AuditPlaneModule::default())
}

/// Whether the Audit Plane has a listener of its own: without one it is dormant, as every Plane
/// given no address is.
fn listening(config: &permguard_core::Config) -> bool {
    plane_http_base(config, PlaneId::AUDIT).is_some()
        || config
            .setting(PlaneSettingKeys::AUDIT.grpc().addr)
            .is_some_and(|address| !address.trim().is_empty())
}

fn info(context: &PlaneContext<'_>) -> Arc<Info> {
    let disclose = context.config().disclose_build();
    Arc::new(Info {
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
    })
}

async fn about(State(info): State<Arc<Info>>) -> Response {
    axum::Json(serde_json::json!({
        "plane": COMPONENT,
        "product": info.product,
        "version": info.version,
        "commit": info.commit,
    }))
    .into_response()
}

async fn health(State(info): State<Arc<Info>>) -> Response {
    let mut body = serde_json::to_value(info.health.report()).unwrap_or_default();
    if let Some(object) = body.as_object_mut() {
        object.insert("live".to_owned(), info.health.is_live().into());
        object.insert("ready".to_owned(), info.health.is_ready().into());
    }
    axum::Json(body).into_response()
}

impl PlaneModule for AuditPlaneModule {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn component(&self) -> &'static str {
        COMPONENT
    }

    fn description(&self) -> &'static str {
        "audit plane"
    }

    fn section(&self) -> Option<PlaneSection> {
        Some(PlaneSection {
            name: "auditPlane",
            keys: PlaneSettingKeys::AUDIT,
        })
    }

    fn declaration(
        &self,
        config: &permguard_core::Config,
    ) -> permguard_host::composition::Declaration {
        permguard_audit_plane::plane::declaration(config)
    }

    fn dormant(&self, config: &permguard_core::Config) -> bool {
        !listening(config)
    }

    /// Its documents and its gRPC health, which answer nobody in particular: the listener asks a
    /// certificate without requiring one when it admits a recovery principal, and refuses a caller
    /// with neither a certificate nor a token everywhere else.
    fn open_paths(&self) -> Vec<String> {
        vec![
            "/".to_owned(),
            "/version".to_owned(),
            "/health".to_owned(),
            "/grpc.health.v1.Health/".to_owned(),
        ]
    }

    /// A listener of an Audit Plane that admits recovery principals (`auditPlane.recovery`) asks a
    /// client certificate without requiring one, its key proved in the handshake, no authority
    /// checked: who it is, the recovery principal by its fingerprint, is decided by the one route
    /// that admits it, a restored Authority Plane's export (D-892); a token caller is unchanged.
    fn client_trust(
        &self,
        context: &PlaneContext<'_>,
    ) -> Option<Arc<dyn permguard_core::tls::ClientTrust>> {
        let admits = self
            .composition
            .plane(context)
            .is_some_and(|plane| !plane.recovery().is_empty());
        admits.then(|| {
            Arc::new(permguard_core::tls::ShownCertificate)
                as Arc<dyn permguard_core::tls::ClientTrust>
        })
    }

    fn startup_check(&self, config: &permguard_core::Config) -> anyhow::Result<()> {
        if !listening(config) {
            return Ok(());
        }
        if config.platform().is_none() {
            anyhow::bail!(
                "the Audit Plane reads which Audit Plane the partition uses from the platform \
                 record: name the Platform Plane (`platform`)"
            );
        }
        Ok(())
    }

    fn services(&self) -> Vec<Box<dyn PlaneTask>> {
        vec![
            Box::new(Upkeep::new(Arc::clone(&self.composition))),
            // The Host of this process registers here in process.
            Box::new(crate::in_process::Publish::new(Arc::clone(
                &self.composition,
            ))),
            // The revoked Hosts learnt, their keys reported.
            Box::new(crate::revocations::Revocations::new(Arc::clone(
                &self.composition,
            ))),
        ]
    }

    fn http_routes(&self, context: &PlaneContext<'_>) -> Router {
        let Some(plane) = self.composition.plane(context) else {
            return Router::new();
        };
        Router::new()
            .route("/", get(about))
            .route("/version", get(about))
            .route("/health", get(health))
            .with_state(info(context))
            .merge(crate::http::routes(crate::http::Served {
                plane,
                disclosure: context.config().error_detail(),
            }))
    }

    fn grpc_routes(&self, context: &PlaneContext<'_>) -> Router {
        let Some(plane) = self.composition.plane(context) else {
            return Router::new();
        };
        let mut grpc = RoutesBuilder::default();
        grpc.add_service(permguard_server::plane::health::service(context));
        grpc.add_service(
            permguard_contracts::audit::v1::audit_service_server::AuditServiceServer::new(
                crate::grpc::Served {
                    plane,
                    disclosure: context.config().error_detail(),
                },
            ),
        );
        grpc.routes().into_axum_router()
    }
}
