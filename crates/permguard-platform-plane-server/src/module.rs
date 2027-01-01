// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane's module: its section, read whole, its one listener and its routes.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse as _, Response};

use permguard_core::PlaneContext;
use permguard_core::planes::discovery::{PlaneName, plane_http_base};
use permguard_core::planes::settings::{PlaneSettingKeys, platform_plane_settings};
use permguard_core::platform::PlatformPlaneConfig;
use permguard_host::platform::document::{API_PATH, WELL_KNOWN_PATH};
use permguard_platform_plane::{COMPONENT, PLANE, Platform};
use permguard_server::PlaneModule;
use permguard_server::plane::PlaneSection;
use permguard_server::plane::routes::{Routes, get};

/// The path of a Plane's discovery document.
const SERVER_CONFIGURATION: &str = "/.well-known/server-configuration";

/// What every answer of this Plane is built from.
struct Served {
    platform: Platform,
    product: String,
    version: String,
    commit: String,
    health: permguard_core::PlaneHealth,
    /// Where its listener is reached, the base of the document it publishes.
    base: Option<String>,
}

/// The Platform Plane module.
#[derive(Default)]
pub struct PlatformPlaneModule {
    /// The `platformPlane` section of the configuration read last.
    section: Mutex<Option<PlatformPlaneConfig>>,
    served: OnceLock<Option<Arc<Served>>>,
}

/// The module every binary that runs the Platform Plane registers.
pub fn module() -> Box<dyn PlaneModule> {
    Box::new(PlatformPlaneModule::default())
}

impl PlatformPlaneModule {
    fn section(&self) -> Option<PlatformPlaneConfig> {
        self.section
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The document, composed once from the section and the credential: none, and nothing
    /// served, without a section, the Plane dormant, or when it cannot be, as the log says why.
    fn served(&self, context: &PlaneContext<'_>) -> Option<Arc<Served>> {
        self.served
            .get_or_init(|| {
                let config = context.config();
                let composed = Platform::compose(config, &self.section()?);
                let platform = match composed {
                    Ok(platform) => platform,
                    Err(error) => {
                        tracing::error!(
                            event.name = "platform.unserved",
                            component = COMPONENT,
                            error = %error,
                            "the Platform Plane serves nothing"
                        );
                        return None;
                    }
                };
                tracing::info!(
                    event.name = "platform.published",
                    component = COMPONENT,
                    platform = %platform.record().platform(),
                    digest = platform.record().digest(),
                    "the Platform Plane publishes the partition's Planes"
                );
                let disclose = config.disclose_build();
                Some(Arc::new(Served {
                    platform,
                    product: context.identity().product_name().to_owned(),
                    version: if disclose {
                        config.version().to_owned()
                    } else {
                        String::new()
                    },
                    commit: if disclose {
                        config.commit().to_owned()
                    } else {
                        String::new()
                    },
                    health: context.health(),
                    base: plane_http_base(config, PlaneName::PLATFORM),
                }))
            })
            .clone()
    }
}

/// The record this Plane publishes, handed to the Host it runs in when that Host follows this very
/// Platform Plane: its readiness waits for a record, and the address `platform.url` names may
/// answer only once the Host is ready, a Service that routes to ready pods alone, so reading its
/// own document through it would never end (D-WP35-18). The Host keeps reading the document at
/// `platform.url` as every Host does; a record it reads there follows this one or is refused.
fn hand_to_own_host(context: &PlaneContext<'_>, platform: &Platform) {
    let Some(held) = context.extension::<permguard_host::platform::HeldPlatform>() else {
        return;
    };
    if held.platform() != platform.record().platform() {
        return;
    }
    if let permguard_host::platform::Offered::Refused(reason) =
        held.offer(platform.record().clone())
    {
        tracing::warn!(
            event.name = "platform.own_record_refused",
            component = COMPONENT,
            reason = %reason,
            "the Host this Plane runs in keeps the record it holds"
        );
    }
}

/// The document, the same at both paths.
async fn document(State(served): State<Arc<Served>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        served.platform.document().to_vec(),
    )
        .into_response()
}

/// Its discovery document, as every Plane's: who it is and its phase, its transports, and where its
/// document is, so `discover` reaches it from the Host's registry or from its own address.
async fn configuration(State(served): State<Arc<Served>>) -> Response {
    let mut document = serde_json::json!({
        "plane": COMPONENT,
        "state": served.health.phase().as_str(),
        "identifier": served.platform.record().platform().to_string(),
        "transports": { "http": true, "grpc": false },
    });
    if let (Some(base), Some(members)) = (&served.base, document.as_object_mut()) {
        members.insert(
            "platform_endpoint".to_owned(),
            format!("{base}{WELL_KNOWN_PATH}").into(),
        );
    }
    axum::Json(document).into_response()
}

async fn info(State(served): State<Arc<Served>>) -> Response {
    axum::Json(serde_json::json!({
        "plane": PLANE,
        "product": served.product,
        "version": served.version,
        "commit": served.commit,
    }))
    .into_response()
}

async fn health(State(served): State<Arc<Served>>) -> Response {
    let mut body = serde_json::to_value(served.health.report()).unwrap_or_default();
    if let Some(object) = body.as_object_mut() {
        object.insert("live".to_owned(), served.health.is_live().into());
        object.insert("ready".to_owned(), served.health.is_ready().into());
    }
    axum::Json(body).into_response()
}

impl PlaneModule for PlatformPlaneModule {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn component(&self) -> &'static str {
        COMPONENT
    }

    fn description(&self) -> &'static str {
        "platform plane"
    }

    /// Its Host answers for its streams as every server of Permguard does, and holds no membership:
    /// no space of it follows a Control Plane or coordinates members.
    fn host_parts(&self) -> Vec<Arc<dyn permguard_host::composition::HostPart>> {
        vec![permguard_server::plane::stream_reads()]
    }

    fn section(&self) -> Option<PlaneSection> {
        Some(PlaneSection {
            name: "platformPlane",
            keys: PlaneSettingKeys::PLATFORM,
        })
    }

    /// The section is read whole: its listener and credential as settings, what it publishes
    /// kept by the module.
    fn section_settings(
        &self,
        value: &permguard_core::Value,
        _: PlaneSettingKeys,
    ) -> anyhow::Result<Vec<(String, String)>> {
        platform_plane_settings(value)
    }

    fn structured(
        &self,
        config: permguard_core::Config,
        section: &permguard_core::Value,
    ) -> anyhow::Result<permguard_core::Config> {
        *self.section.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(PlatformPlaneConfig::parse(section)?);
        Ok(config)
    }

    fn startup_check(&self, config: &permguard_core::Config) -> anyhow::Result<()> {
        permguard_platform_plane::startup_check(config, self.section().as_ref())
            .map_err(anyhow::Error::msg)
    }

    /// Served without a token, as discovery documents are, so a Host or a client finds the
    /// Authority Plane before it holds one.
    fn open_paths(&self) -> Vec<String> {
        vec![
            WELL_KNOWN_PATH.to_owned(),
            API_PATH.to_owned(),
            SERVER_CONFIGURATION.to_owned(),
        ]
    }

    fn http_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let Some(served) = self.served(context) else {
            return Routes::new();
        };
        hand_to_own_host(context, &served.platform);
        Routes::new()
            .route(WELL_KNOWN_PATH, get(document))
            .route(API_PATH, get(document))
            .route(SERVER_CONFIGURATION, get(configuration))
            .route("/", get(info))
            .route("/version", get(info))
            .route("/health", get(health))
            .with_state(served)
    }

    fn contracts(&self) -> Vec<&'static str> {
        vec![include_str!("../../../contracts/openapi/platform.json")]
    }

    /// No gRPC service: in Community the Platform Plane answers `GET` only.
    fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes {
        Routes::new()
    }
}
