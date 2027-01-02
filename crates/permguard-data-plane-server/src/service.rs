// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use axum::{Json, extract::State};
use serde::Serialize;

use permguard_core::domains::grpc;
use permguard_core::{PlaneContext, PlaneHealth};
use permguard_server::plane::routes::{GrpcServices, Routes, get};
use permguard_server::plane::{OpenRoute, PlaneModule};

use crate::api::PlaneApi;
use crate::authz;
use crate::temporal;
use crate::v1::data_plane_server::DataPlaneServer;
use crate::v1::policy_decision_point_server::PolicyDecisionPointServer;
use crate::v1::temporal_policy_decision_point_server::TemporalPolicyDecisionPointServer;

use crate::{COMPONENT, PLANE};

#[derive(Clone)]
struct PlaneState {
    plane: &'static str,
    product: String,
    version: String,
    commit: String,
    health: PlaneHealth,
}

#[derive(Serialize)]
struct InfoBody {
    plane: &'static str,
    product: String,
    version: String,
    commit: String,
}

/// `GET /health`: the two booleans every reader knows, then the lifecycle (P2) — this plane's
/// phase, what it serves without, and every component the process hosts, a plane not yet Ready
/// listed with its phase rather than omitted.
#[derive(Serialize)]
struct HealthBody {
    live: bool,
    ready: bool,
    #[serde(flatten)]
    lifecycle: permguard_core::lifecycle::Report,
}

/// The service-config pattern, same shape on every plane: the well-known
/// document names what this process hosts; `/data-plane/v1/keys` is this plane's
/// `jwks_uri` — the data plane's own signing ring (`dataPlane.keys`), which
/// will sign the decision responses it returns. Until that ring is enabled
/// the key set is published empty: the endpoint exists from day one so the
/// pattern is uniform, and keys appear here the day this plane signs.
fn discovery_routes(context: &PlaneContext<'_>) -> Routes {
    permguard_server::plane::plane_discovery_routes(
        permguard_server::plane::PlaneName::DATA,
        data_plane_configuration(context),
        context.health(),
        crate::handles::public_keys(context),
        // The Data Plane keeps its ring on files (X111), read from memory: no store call.
        None,
    )
}

/// This plane's own discovery document: who it is, what it signs with, and **which interfaces it
/// exposes** — each with the address of its own configuration.
///
/// The link is the point. Discovery is layered — the process names its planes, a plane names its
/// interfaces, an interface describes itself — so a client holding only a plane's address can
/// reach the rest by following it.
///
/// That is for callers who need it: something generic, written against no particular version of
/// the interface, or an operator with an address and a question. Permguard's own client does not
/// walk this chain — it is a versioned client for `permguard.api.pdp.native.v1` and links against that
/// interface's constants directly, which is the same place these links are built from.
///
/// Composed as a value and serialized by the response type, never assembled as text: this used to
/// slice the closing brace off the generic document and concatenate, with a fallback that returned
/// the *unextended* document when the surgery did not find what it expected. A caller following a
/// link that silently was not there concludes the plane offers nothing.
fn data_plane_configuration(
    context: &PlaneContext<'_>,
) -> permguard_server::plane::PlaneConfiguration {
    // The same string the PDP's own document publishes, from the same function: a plane whose two
    // documents named different addresses would send a client following the link somewhere the
    // interface does not answer.
    let base = authz::base_url(context);
    let mut configuration = permguard_server::plane::plane_configuration(
        context.config(),
        permguard_server::plane::PlaneName::DATA,
    );
    // Every runtime this build carries, and what this deployment does with it: discovery reads the
    // conformance gate (TL-6), so a caller learns a runtime is not served here, and why, from the
    // document rather than from a refused load.
    configuration.languages = authz::languages(context.config());
    // The membership kinds it takes part in, from the contracts it declares (iteration 05, C9).
    configuration.memberships = permguard_data_plane::handles::memberships(context.config());
    if let Some(link) = permguard_server::plane::InterfaceLink::of(
        permguard_languages::request::INTERFACE,
        format!("{base}{}", permguard_languages::request::CONFIGURATION_PATH),
    ) {
        configuration
            .interfaces
            .insert(permguard_languages::request::INTERFACE.to_owned(), link);
    }
    // The second interface is listed only when it is served. A plane's discovery document is a
    // promise about what answers here, and listing an interface a caller then cannot reach is
    // exactly the failure the three-layer chain exists to prevent.
    if temporal::served(context.config())
        && let Some(link) = permguard_server::plane::InterfaceLink::of(
            permguard_languages::temporal::INTERFACE,
            format!("{base}{}", temporal::configuration::CONFIGURATION_PATH),
        )
    {
        configuration
            .interfaces
            .insert(permguard_languages::temporal::INTERFACE.to_owned(), link);
    }

    configuration
}

/// The temporal interface's routes, when this deployment serves it.
fn temporal_routes(context: &PlaneContext<'_>) -> Routes {
    let Some(submitter) = temporal::submitter(context) else {
        return Routes::new();
    };
    let base_url = authz::base_url(context);

    temporal::http::routes(temporal::http::Surface {
        submitter,
        disclosure: context.config().error_detail(),
        pdp: base_url.clone(),
        base_url,
        describer: permguard_core::stages::Describer::of_plane(context, "data-plane"),
        authorization: crate::handles::authorization(context),
    })
}

pub struct DataPlaneModule;

pub fn module() -> Box<dyn PlaneModule> {
    Box::new(DataPlaneModule)
}

/// The memberships of this Plane's Host, whose routes the server's kit answers.
struct Memberships;

impl permguard_server::HostSurface for Memberships {
    fn part(&self) -> std::sync::Arc<dyn permguard_host::composition::HostPart> {
        permguard_membership::part()
    }
}

impl PlaneModule for DataPlaneModule {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn declaration(
        &self,
        config: &permguard_core::Config,
    ) -> permguard_host::composition::Declaration {
        permguard_data_plane::plane::declaration(config)
    }

    fn open(
        &self,
        opening: &permguard_host::composition::Opening<'_>,
    ) -> anyhow::Result<permguard_host::composition::Opened> {
        permguard_data_plane::open::open(opening)
    }

    fn component(&self) -> &'static str {
        COMPONENT
    }

    fn description(&self) -> &'static str {
        "data plane"
    }

    /// It follows its Control Plane as a member of that Host.
    fn host_surfaces(&self) -> Vec<std::sync::Arc<dyn permguard_server::HostSurface>> {
        vec![
            permguard_server::plane::stream_reads(),
            std::sync::Arc::new(Memberships),
        ]
    }

    /// Another Data Plane, for another space of this Host: each decides from its own mirrors,
    /// records its own decisions and follows its own Control Plane through the memberships of its
    /// own space (`req1-iam-community.md` Host, Kinds: one Host may run Data Planes of different
    /// clusters, each in its own membership with its own Control Plane).
    fn another(&self) -> Option<Box<dyn PlaneModule>> {
        Some(module())
    }

    fn section(&self) -> Option<permguard_server::plane::PlaneSection> {
        Some(permguard_server::plane::PlaneSection {
            name: "dataPlane",
            keys: permguard_server::plane::PlaneSettingKeys::DATA,
        })
    }

    /// The mirrors, the ledgers it pulls, where it records decisions and events: lists and
    /// structures, attached once the layers are resolved.
    fn structured(
        &self,
        config: permguard_core::Config,
        section: &permguard_core::Value,
    ) -> anyhow::Result<permguard_core::Config> {
        permguard_data_plane::plane::section(config, section)
    }

    fn stream_verifier(&self) -> Option<Box<dyn permguard_host::streams::StreamVerifier>> {
        permguard_data_plane::plane::stream_verifier()
    }

    fn http_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let state = plane_state(context);

        Routes::new()
            .route("/", get(info))
            .route("/health", get(health))
            .route("/version", get(info))
            .with_state(state)
            .merge(permguard_server::plane::streams_route(
                permguard_data_plane::plane::streams(context.config()),
            ))
            .merge(discovery_routes(context))
            // The reason this plane exists: decisions, over HTTP.
            .merge(authz::http::routes(authz::http::Surface {
                decider: authz::decider(context),
                disclosure: context.config().error_detail(),
                base_url: authz::base_url(context),
                describer: permguard_core::stages::Describer::of_plane(context, "data-plane"),
                authorization: crate::handles::authorization(context),
            }))
            // The temporal interface, when this deployment serves one. Merged rather than always
            // mounted: a plane that keeps no history must not answer a submission route at all,
            // because a `404` says "not here" and a route that accepted and refused would say
            // "here, and broken".
            .merge(temporal_routes(context))
    }

    /// What this plane requires before it binds anything.
    fn startup_check(&self, config: &permguard_core::Config) -> anyhow::Result<()> {
        permguard_data_plane::plane::startup_check(config)
    }

    /// Loops about the volume rather than the request, each off by default: the mirroring loop
    /// keeps the policies current, the decision-log loop measures what this plane decided, and the
    /// event loop keeps the history's floors. A plane fed by other means, or one that records
    /// nothing, is a legitimate deployment.
    fn services(&self) -> Vec<Box<dyn permguard_core::PlaneTask>> {
        let mut services = permguard_data_plane::plane::services();
        // The Control Plane its space follows, published to its Host, which registers the space's
        // keys there (Memberships, step 3).
        services.push(Box::new(permguard_server::plane::following::Follow));
        services
    }

    fn contracts(&self) -> Vec<&'static str> {
        vec![
            include_str!("../../../contracts/openapi/pdp-native-v1.json"),
            include_str!("../../../contracts/openapi/pdp-temporal-v1alpha1.json"),
        ]
    }

    fn open_routes(&self) -> Vec<OpenRoute> {
        vec![
            OpenRoute::Path("/data-plane/v1/keys"),
            OpenRoute::Service(grpc::DATA_PLANE),
            OpenRoute::Method(grpc::POLICY_DECISION_POINT, "GetConfiguration"),
            OpenRoute::Method(
                grpc::TEMPORAL_POLICY_DECISION_POINT,
                "GetTemporalConfiguration",
            ),
        ]
    }

    fn grpc_routes(&self, context: &PlaneContext<'_>) -> Routes {
        let state = plane_state(context);
        let mut grpc = GrpcServices::default();
        // The gRPC Health Checking Protocol, beside the plane's own services.
        grpc.add_service(permguard_server::plane::health::service(context));
        grpc.add_service(DataPlaneServer::new(PlaneApi {
            plane: state.plane,
            product: state.product,
            version: state.version,
            commit: state.commit,
            health: state.health,
            configuration: data_plane_configuration(context),
            keys: crate::handles::public_keys(context),
            streams: permguard_server::plane::streams_document(
                &permguard_data_plane::plane::streams(context.config()),
            ),
        }));
        // The evaluation interfaces over gRPC are served only where their partial parity with
        // REST is permitted (WP-7.5b, IFACE-06): a profile that requires the strict protobuf
        // decoder, which this build does not have, gets them over REST alone. The plane's own
        // service above stays.
        if !evaluation_over_grpc(context) {
            tracing::warn!(
                event.name = "data_plane.grpc_evaluation_disabled",
                component = "data-plane",
                "the evaluation interfaces are not served over gRPC: the assurance in force \
                 requires a strict protobuf decoder, and this build has none"
            );
            return grpc.routes();
        }
        // The same contract as the HTTP surface, field for field: a deployment
        // picks a transport, not a set of semantics.
        grpc.add_service(PolicyDecisionPointServer::new(authz::grpc::PdpApi {
            decider: authz::decider(context),
            disclosure: context.config().error_detail(),
            base_url: authz::base_url(context),
            describer: permguard_core::stages::Describer::of_plane(context, "data-plane"),
            authorization: crate::handles::authorization(context),
        }));
        // And the temporal interface, on the same terms and only when it is served.
        if let Some(submitter) = temporal::submitter(context) {
            grpc.add_service(TemporalPolicyDecisionPointServer::new(
                temporal::grpc::TemporalPdpApi {
                    submitter,
                    disclosure: context.config().error_detail(),
                    base_url: authz::base_url(context),
                    describer: permguard_core::stages::Describer::of_plane(context, "data-plane"),
                    pdp: authz::base_url(context),
                    authorization: crate::handles::authorization(context),
                },
            ));
        }

        grpc.routes()
    }
}

/// Whether this plane serves its evaluation interfaces over gRPC: not where the assurance in
/// force requires the strict protobuf decoder (`regulated`, or the control added above
/// `production`).
pub(crate) fn evaluation_over_grpc(context: &PlaneContext<'_>) -> bool {
    context.config().grpc_evaluation_permitted()
}

/// What every answer about this plane is built from.
///
/// The build details follow `public.disclose_build`: a deployment that turned it off answers with
/// the plane and product — enough for `permguard inspect` to identify what it reached — and nothing
/// a fingerprinting pass can match an exploit against.
fn plane_state(context: &PlaneContext<'_>) -> PlaneState {
    let disclose = context.config().disclose_build();

    PlaneState {
        plane: PLANE,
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
    }
}

async fn info(State(state): State<PlaneState>) -> Json<InfoBody> {
    Json(InfoBody {
        plane: state.plane,
        product: state.product,
        version: state.version,
        commit: state.commit,
    })
}

async fn health(State(state): State<PlaneState>) -> Json<HealthBody> {
    Json(HealthBody {
        live: state.health.is_live(),
        ready: state.health.is_ready(),
        lifecycle: state.health.report(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The data plane's bodies against `contracts/openapi/health.json`, from the real types.
    ///
    /// Coverage of the document is asserted once, in the control plane's test, which sees every
    /// schema; this checks that nothing the data plane serializes falls outside it.
    #[test]
    fn test_the_data_plane_bodies_match_openapi_health() {
        let doc = permguard_conformance::schema::Document::load("health.json");

        doc.check(
            "InfoBody",
            &InfoBody {
                plane: PLANE,
                product: "Permguard".to_owned(),
                version: "1.2.3".to_owned(),
                commit: "abc1234".to_owned(),
            },
        );
        let health = permguard_core::Health::new();
        let lifecycle = health.lifecycle();
        lifecycle.enter(
            PLANE,
            permguard_core::lifecycle::Kind::Plane,
            true,
            permguard_core::lifecycle::Phase::Load,
        );
        let plane = PlaneHealth::new(health.clone(), PLANE);
        // In Load, stalled on a remote: the phase, the stall and the reason all travel.
        plane.wait(
            "mirrors:https://control.example",
            "the server did not answer",
            std::time::SystemTime::now(),
        );
        lifecycle.service(
            "sync",
            permguard_core::lifecycle::ServiceState::Backoff,
            None,
            Some(std::time::SystemTime::now()),
            Some("retrying".to_owned()),
        );
        doc.check(
            "DataHealthBody",
            &HealthBody {
                live: plane.is_live(),
                ready: plane.is_ready(),
                lifecycle: plane.report(),
            },
        );
        // Serving with a capability degraded.
        plane.satisfy("mirrors:https://control.example");
        lifecycle.settle(PLANE);
        health.set_ready(true);
        plane.wait(
            "mirrors:https://control.example",
            "older than `mirrors.expire_after`",
            std::time::SystemTime::now(),
        );
        let body = HealthBody {
            live: plane.is_live(),
            ready: plane.is_ready(),
            lifecycle: plane.report(),
        };
        assert!(body.ready);
        assert_eq!(body.lifecycle.state, "serving");
        assert_eq!(body.lifecycle.degraded.len(), 1);
        doc.check("DataHealthBody", &body);
    }
}
