// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's module: its section, its listeners, its routes, and the pass that keeps its
//! readiness on the platform record and its quarantine within its retention.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use tonic::service::RoutesBuilder;

use permguard_audit_plane::{AuditPlane, COMPONENT, Composition, PLANE};
use permguard_core::planes::discovery::{PlaneId, plane_http_base};
use permguard_core::planes::settings::PlaneSettingKeys;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_server::PlaneModule;
use permguard_server::plane::PlaneSection;

/// How often the pass reads the platform record again for the Plane's readiness.
const STANDING_EVERY: Duration = Duration::from_secs(5);
/// How often the quarantine's retention is applied.
const QUARANTINE_EVERY: Duration = Duration::from_secs(3600);
/// The key and capability the Plane's readiness is held under while the record does not name it.
const NOT_NAMED: (&str, &str) = (
    "audit-plane.platform",
    permguard_core::codes::iam::INFRASTRUCTURE_MISMATCH,
);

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

/// Holds the Plane's readiness while the platform record names it neither active nor in its
/// `history`, and releases it once it does.
fn report(plane: &AuditPlane, health: &permguard_core::PlaneHealth) {
    match plane.standing().not_ready(plane.identifier()) {
        Some(reason) => health.hold(NOT_NAMED.0, NOT_NAMED.1, reason),
        None => health.release(NOT_NAMED.0, NOT_NAMED.1),
    }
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

    fn dormant(&self, config: &permguard_core::Config) -> bool {
        !listening(config)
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
        vec![Box::new(Standing {
            composition: Arc::clone(&self.composition),
            task: Mutex::new(None),
        })]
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

/// The pass beside the listeners: the Plane's readiness on the platform record, and the
/// quarantine's retention.
struct Standing {
    composition: Arc<Composition>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PlaneTask for Standing {
    fn name(&self) -> &'static str {
        "audit-plane-standing"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(plane) = self.composition.plane(context) else {
                return Ok(());
            };
            let health = context.health();
            report(&plane, &health);
            let task = tokio::spawn(async move {
                let mut standing = tokio::time::interval(STANDING_EVERY);
                let mut quarantine = tokio::time::interval(QUARANTINE_EVERY);
                loop {
                    tokio::select! {
                        _ = standing.tick() => report(&plane, &health),
                        _ = quarantine.tick() => {
                            let plane = Arc::clone(&plane);
                            let expired = tokio::task::spawn_blocking(move || {
                                plane.expire_quarantine()
                            })
                            .await;
                            match expired {
                                Ok(Ok(0)) => {}
                                Ok(Ok(expired)) => tracing::info!(
                                    event.name = "audit.quarantine_expired",
                                    component = COMPONENT,
                                    expired,
                                    "quarantined batches past their retention keep their digest only"
                                ),
                                Ok(Err(error)) => tracing::warn!(
                                    event.name = "audit.quarantine_expiry_failed",
                                    component = COMPONENT,
                                    error = %error,
                                    "the quarantine's retention could not be applied: the next pass tries again"
                                ),
                                Err(error) => tracing::warn!(
                                    event.name = "audit.quarantine_expiry_failed",
                                    component = COMPONENT,
                                    error = %error,
                                    "the quarantine's retention could not be applied: the next pass tries again"
                                ),
                            }
                        }
                    }
                }
            });
            *self.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            if let Some(task) = self
                .task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                task.abort();
            }
            Ok(())
        })
    }
}
