// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane served: its module for the composition, the documents that describe it,
//! and its routes on both transports, over the facade the domain package composes.

use std::sync::{Arc, OnceLock};

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse as _, Response};

use permguard_authority_contract::discovery::{Discovery, IdentitySourceKind};
use permguard_authority_contract::paths;
use permguard_authority_plane::authority::Authority;
use permguard_authority_plane::discovery;
use permguard_authority_plane::plane::{self as domain, Composition};
use permguard_authority_plane::ports::Backends;
use permguard_core::domains::grpc;
use permguard_core::{PlaneContext, PlaneTask};
use permguard_host::composition::Declaration;
use permguard_server::PlaneModule;
use permguard_server::plane::OpenRoute;
use permguard_server::plane::routes::{GrpcServices, Routes, get};

/// The heaviest message a client of Permguard sends: what it reads of a file it applies, 64 MiB.
const HEAVIEST_MESSAGE: usize = 64 * 1024 * 1024;

/// What every answer about this plane is built from.
pub(crate) struct PlaneInfo {
    pub(crate) product: String,
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) health: permguard_core::PlaneHealth,
    issuer: String,
    /// Every Identity Source kind served, Community's and those the composition adds.
    kinds: Vec<IdentitySourceKind>,
}

impl PlaneInfo {
    fn of(context: &PlaneContext<'_>, issuer: &str, kinds: Vec<IdentitySourceKind>) -> Self {
        let disclose = context.config().disclose_build();
        Self {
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
            issuer: issuer.to_owned(),
            kinds,
        }
    }

    /// The discovery document: who the plane is and its phase, then what it serves, every kind
    /// of Identity Source among it.
    pub(crate) fn document(&self) -> Discovery {
        Discovery {
            identity_source_kinds: self.kinds.clone(),
            ..discovery::document(&self.issuer, self.health.phase().as_str())
        }
    }
}

/// The Authority Plane module.
#[derive(Default)]
pub struct AuthorityPlaneModule {
    composition: Arc<Composition>,
    served: OnceLock<Option<(Arc<Authority>, Arc<PlaneInfo>)>>,
}

/// The module every binary that runs the Authority Plane registers: Permguard's, over its local
/// store.
pub fn module() -> Box<dyn PlaneModule> {
    Box::new(AuthorityPlaneModule::default())
}

/// The same Authority Plane, its `/token`, its checks and its contract, over the backends a build
/// gives (`req1-iam-community.md` An Authority Plane of another product): the three ports' and
/// the Identity Source kinds it serves beside Community's, each declared in discovery with the
/// schema of its settings. A kind served twice, Community's included, refuses the start.
pub fn module_with(backends: Backends) -> Box<dyn PlaneModule> {
    Box::new(AuthorityPlaneModule {
        composition: Arc::new(Composition::with(backends)),
        served: OnceLock::new(),
    })
}

/// The Authority Plane's store pool, one per process whichever transport asks
/// ([`permguard_host::blocking::store`]).
fn store_pool(context: &PlaneContext<'_>) -> permguard_host::blocking::Blocking {
    permguard_host::blocking::store(
        permguard_host::blocking::Store::AuthorityPlane,
        context.config(),
        context.metrics(),
    )
}

impl AuthorityPlaneModule {
    fn authority(&self, context: &PlaneContext<'_>) -> Option<(Arc<Authority>, Arc<PlaneInfo>)> {
        self.served
            .get_or_init(|| {
                let authority = self.composition.authority(context)?;
                let plane = Arc::new(PlaneInfo::of(
                    context,
                    authority.issuer(),
                    discovery::served_kinds(self.composition.kinds()),
                ));
                Some((authority, plane))
            })
            .clone()
    }
}

async fn info(State(plane): State<Arc<PlaneInfo>>) -> Response {
    Json(serde_json::json!({
        "plane": crate::PLANE,
        "product": plane.product,
        "version": plane.version,
        "commit": plane.commit,
        "edition": permguard_authority_plane::authority::EDITION,
    }))
    .into_response()
}

async fn health(State(plane): State<Arc<PlaneInfo>>) -> Response {
    let mut body = serde_json::to_value(plane.health.report()).unwrap_or_default();
    if let Some(object) = body.as_object_mut() {
        object.insert("live".to_owned(), plane.health.is_live().into());
        object.insert("ready".to_owned(), plane.health.is_ready().into());
    }
    Json(body).into_response()
}

async fn configuration(State(plane): State<Arc<PlaneInfo>>) -> Response {
    Json(plane.document()).into_response()
}

impl PlaneModule for AuthorityPlaneModule {
    fn id(&self) -> &'static str {
        crate::PLANE
    }

    fn component(&self) -> &'static str {
        crate::COMPONENT
    }

    fn description(&self) -> &'static str {
        "authority plane"
    }

    /// It writes no stream and holds no membership: no space of its Host follows a Control Plane or
    /// coordinates members.
    fn host_surfaces(&self) -> Vec<Arc<dyn permguard_server::HostSurface>> {
        Vec::new()
    }

    fn section(&self) -> Option<permguard_server::plane::PlaneSection> {
        Some(permguard_server::plane::PlaneSection {
            name: "authorityPlane",
            keys: permguard_server::plane::PlaneSettingKeys::AUTHORITY,
        })
    }

    fn declaration(&self, config: &permguard_core::Config) -> Declaration {
        domain::declaration(config)
    }

    fn dormant(&self, config: &permguard_core::Config) -> bool {
        domain::dormant(config)
    }

    /// The token endpoint on both transports: the caller authenticates in the request itself, or
    /// with the credential its connection presents, so the listener, which refuses anonymous
    /// callers elsewhere, still lets it ask.
    fn client_authentication_paths(&self) -> Vec<String> {
        vec![
            paths::TOKEN.to_owned(),
            crate::grpc::ISSUE_TOKEN_PATH.to_owned(),
        ]
    }

    /// The key sets, the published Identity Sources and the status lists a Host verifying tokens in
    /// another process fetches with no credential (BUG-0487), and the plane's own documents over
    /// gRPC, as the discovery
    /// documents and probes are over HTTP: the listener asks for a certificate without requiring
    /// one, and refuses a caller with neither a certificate nor a token everywhere else.
    fn open_paths(&self) -> Vec<String> {
        vec![
            paths::KEYS.to_owned(),
            paths::IDENTITY_SOURCES.to_owned(),
            paths::STATUS_LISTS.to_owned(),
            format!("{}/", paths::STATUS_LISTS),
            crate::grpc::GET_KEYS_PATH.to_owned(),
            crate::grpc::GET_PUBLISHED_PATH.to_owned(),
            crate::grpc::LIST_STATUS_LISTS_PATH.to_owned(),
            crate::grpc::GET_STATUS_LIST_PATH.to_owned(),
            // The plane's own documents, its information, health and discovery document, every
            // method of its service: they answer nobody in particular, as `/`, `/health` and
            // `/.well-known/` do over HTTP.
            format!("/{}/", crate::v1::authority_plane_server::SERVICE_NAME),
            crate::grpc::GET_METADATA_PATH.to_owned(),
        ]
    }

    /// The token endpoint asks for a client certificate signed under any `x509` or `spiffe`
    /// Identity Source the Authority Plane holds, followed on each change (`req1-iam-community.md`
    /// The listener follows): `/token` then verifies it against the sources its identity admits.
    fn client_trust(
        &self,
        context: &PlaneContext<'_>,
    ) -> Option<Arc<dyn permguard_core::tls::ClientTrust>> {
        let (authority, _) = self.authority(context)?;
        Some(authority.listener_trust() as Arc<dyn permguard_core::tls::ClientTrust>)
    }

    fn startup_check(&self, config: &permguard_core::Config) -> anyhow::Result<()> {
        domain::startup_check(config)
    }

    fn services(&self) -> Vec<Box<dyn PlaneTask>> {
        domain::services(&self.composition, |egress, context| {
            Ok(
                Arc::new(crate::fetch::HttpFetch::configured(egress, context)?)
                    as Arc<dyn permguard_authority_plane::fetcher::Fetch>,
            )
        })
    }

    fn http_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let Some((authority, plane)) = self.authority(context) else {
            return Routes::new();
        };
        Routes::new()
            .route("/", get(info))
            .route("/version", get(info))
            .route("/health", get(health))
            .route("/.well-known/server-configuration", get(configuration))
            .with_state(plane)
            .merge(crate::http::routes(crate::http::Served {
                authority,
                disclosure: context.config().error_detail(),
                pool: store_pool(context),
                composition: Arc::clone(&self.composition),
                body_bytes: self.limits(context.config()).body_bytes(),
            }))
    }

    fn contracts(&self) -> Vec<&'static str> {
        vec![include_str!("../../../contracts/openapi/authority.json")]
    }

    /// The runtime documents a Host verifying tokens reads, the published Identity Sources and
    /// each status list among them.
    fn open_routes(&self) -> Vec<OpenRoute> {
        vec![
            OpenRoute::Path(paths::KEYS),
            OpenRoute::Path(paths::IDENTITY_SOURCES),
            OpenRoute::Path(paths::STATUS_LISTS),
            OpenRoute::Path(paths::STATUS_LIST),
            OpenRoute::Service(grpc::AUTHORITY_PLANE),
            OpenRoute::Method(grpc::AUTHORITY_TOKEN_SERVICE, "GetMetadata"),
            OpenRoute::Method(grpc::AUTHORITY_TOKEN_SERVICE, "GetKeys"),
            OpenRoute::Method(grpc::AUTHORITY_TOKEN_SERVICE, "ListStatusLists"),
            OpenRoute::Method(grpc::AUTHORITY_TOKEN_SERVICE, "GetStatusList"),
            OpenRoute::Method(grpc::AUTHORITY_IDENTITY_SOURCE_SERVICE, "GetPublished"),
        ]
    }

    fn grpc_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let Some((authority, plane)) = self.authority(context) else {
            return Routes::new();
        };
        let served = crate::grpc::Served {
            authority,
            disclosure: context.config().error_detail(),
            plane,
            pool: store_pool(context),
            composition: Arc::clone(&self.composition),
            body_bytes: self.limits(context.config()).body_bytes(),
        };
        // `limits.body_bytes` is the one bound of what the API reads, as over HTTP: the surface
        // counts a message as it is read, and refuses it in HTTP's words, which the codec does not.
        // So where a message may be heavy, and its caller is known before it is read, the codec
        // takes the most a client of Permguard sends; its own 4 MiB are enough elsewhere.
        let most = served.body_bytes.max(HEAVIEST_MESSAGE);
        let mut grpc = GrpcServices::default();
        // The gRPC Health Checking Protocol, beside the plane's own services.
        grpc.add_service(permguard_server::plane::health::service(context));
        grpc.add_service(
            crate::v1::authority_plane_server::AuthorityPlaneServer::new(served.clone()),
        );
        grpc.add_service(crate::v1::token_service_server::TokenServiceServer::new(
            served.clone(),
        ));
        grpc.add_service(
            crate::v1::identity_source_service_server::IdentitySourceServiceServer::new(
                served.clone(),
            )
            .max_decoding_message_size(most),
        );
        grpc.add_service(
            crate::v1::identity_service_server::IdentityServiceServer::new(served.clone())
                .max_decoding_message_size(most),
        );
        grpc.add_service(
            crate::v1::permission_service_server::PermissionServiceServer::new(served.clone()),
        );
        grpc.add_service(crate::v1::plan_service_server::PlanServiceServer::new(
            served.clone(),
        ));
        grpc.add_service(
            crate::v1::revocation_service_server::RevocationServiceServer::new(served)
                .max_decoding_message_size(most),
        );
        grpc.routes()
    }
}
