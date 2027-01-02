// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who may ask each route of a surface, read from the contracts of what it serves: the server's own
//! and those each Plane brings. Every operation of an OpenAPI document names the Plane that serves
//! it, the credential it takes, the operation it requires and the resource it applies to
//! (`x-permguard-endpoint`); the transport refuses, before the route runs, a caller holding that
//! operation nowhere under that resource's Plane ([`permguard_transport::AdmissionLayer`]).
//!
//! What a contract leaves unsaid closes, but for one thing the server cannot see. A document that
//! names no credential, one this module does not know, or a Plane other than its own stops the
//! start; so does a route, or a gRPC service, no contract states. The generated code names a gRPC
//! service and none of its methods, so a method no contract states cannot be told at the start: it
//! is refused when it is asked, as not served, before its handler.
//!
//! The thing it cannot see is a custom method, `{name}:verb`, that a handler reads from its
//! parameter and no contract states. The route is its parameter's, and an identifier may hold a
//! colon, so where a contract states the parameter alone with the same method, the request is asked
//! under that statement: its handler alone refuses the verb, or asks for the operation it takes.
//! Where the contract states the parameter with custom methods only, another is refused.
//!
//! The telemetry listener is not one of these surfaces. No Plane adds to it: it serves the paths
//! `permguard_telemetry` writes itself, the probes, the metrics and the discovery of the process,
//! each stated `every surface` and open in the server's own contracts, which
//! `permguard-conformance/tests/api_layout.rs` holds it to.

use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use axum::Router;
use http::Method;
use permguard_core::authz::{Admission, Resource};
use permguard_transport::{AdmissionLayer, covers};
pub use permguard_transport::{AdmittedRoute, OpenedRoute, Requirement};

use super::PlaneModule;
use super::open::OpenRoutes;
use super::routes::{Routes, Served};

/// The contracts of what the server itself serves, on the Host's own surfaces and on every
/// Plane's: each Plane brings its own ([`PlaneModule::contracts`]), and with a part of the Host the
/// contracts of what it answers ([`HostSurface::contracts`](crate::HostSurface::contracts)).
pub const CONTRACTS: [&str; 3] = [
    include_str!("../../../../contracts/openapi/host.json"),
    include_str!("../../../../contracts/openapi/health.json"),
    include_str!("../../../../contracts/openapi/discovery.json"),
];

/// The credential of a route the transport admits by a token's standing.
const ACCESS_TOKEN: &str = "access token";

/// The credentials of the routes the transport lets anyone ask: `no` for one open to all, the
/// others for one whose handler tells its caller by a proof that is not a token's.
const OPENED_TO: [&str; 4] = ["no", "certificate", "peer session", "recovery certificate"];

/// The `plane` of an operation every surface answers, health, version, discovery: the server's own
/// contracts write it, a Plane's never.
const EVERY_SURFACE: &str = "every surface";

/// What the contracts state of one surface.
#[derive(Debug, Clone)]
pub struct Stated {
    /// The routes asked by a token's standing.
    admitted: Vec<AdmittedRoute>,
    /// The routes anyone may ask, those every surface answers among them.
    opened: Vec<OpenedRoute>,
    /// The paths open to a caller without a token.
    open: Vec<String>,
    /// The routes answered in every phase.
    always: OpenRoutes,
}

impl Stated {
    /// What the server's contracts and those `module` brings state of its surface.
    ///
    /// # Errors
    ///
    /// Refuses a document that is not JSON, and names the operation that says no credential this
    /// server knows, that a document of the module gives to anyone but the module, or that takes a
    /// token and states no operation or target: nothing would say who may ask it.
    pub fn of(module: &dyn PlaneModule) -> Result<Self> {
        Self::read(module.id(), module.contracts(), OpenRoutes::of(module))
    }

    /// What the contracts state of the Host's own two APIs: the server's, and `brought`, those of
    /// what the Planes bring to them ([`HostSurface::contracts`](crate::host_api::HostSurface)).
    ///
    /// # Errors
    ///
    /// Those of [`Stated::of`].
    pub fn of_the_host(brought: Vec<&str>) -> Result<Self> {
        Self::read("host", brought, OpenRoutes::of_the_host())
    }

    /// Reads what the server's contracts and `brought`, the Plane's own, each an OpenAPI document,
    /// state of the surface of `plane`.
    fn read(plane: &str, brought: Vec<&str>, always: OpenRoutes) -> Result<Self> {
        let mut stated = Self {
            admitted: Vec::new(),
            opened: Vec::new(),
            open: Vec::new(),
            always,
        };
        let documents = CONTRACTS
            .into_iter()
            .map(|text| (text, Author::Server))
            .chain(brought.into_iter().map(|text| (text, Author::Plane)));
        for (text, author) in documents {
            let document: serde_json::Value = serde_json::from_str(text)
                .with_context(|| format!("a contract of the {plane} surface is not JSON"))?;
            stated.add(plane, author, &document).with_context(|| {
                let title = document["info"]["title"].as_str().unwrap_or("untitled");
                format!("reading the contract `{title}`")
            })?;
        }
        // The gRPC health protocol, a contract of its own the server answers on every surface.
        stated.opened.push(OpenedRoute::Service(
            permguard_core::domains::grpc::HEALTH.to_owned(),
        ));
        stated.open.sort();
        stated.open.dedup();

        Ok(stated)
    }

    fn add(&mut self, plane: &str, author: Author, document: &serde_json::Value) -> Result<()> {
        // The gRPC methods no operation of the document names.
        for unmapped in document["x-grpc-unmapped-rpcs"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(rpc) = unmapped["rpc"].as_str() else {
                bail!("an entry of `x-grpc-unmapped-rpcs` names no `rpc`");
            };
            let endpoint = Endpoint::read(&unmapped["x-permguard-endpoint"], author, plane)
                .with_context(|| format!("the gRPC method {rpc}"))?;
            if endpoint.of(plane) {
                self.keep(None, Some(rpc), &endpoint);
            }
        }
        for (path, operations) in document["paths"].as_object().into_iter().flatten() {
            for (key, operation) in operations.as_object().into_iter().flatten() {
                // A path carries more than its operations, its `parameters` one.
                let Some(method) = method_of(key) else {
                    continue;
                };
                let endpoint = Endpoint::read(&operation["x-permguard-endpoint"], author, plane)
                    .with_context(|| format!("{method} {path}"))?;
                if endpoint.of(plane) {
                    let rpc = operation["x-grpc-rpc"].as_str();
                    self.keep(Some((method, path)), rpc, &endpoint);
                }
            }
        }

        Ok(())
    }

    /// Keeps what `endpoint` states of an HTTP route, of a gRPC method, or of both.
    fn keep(&mut self, http: Option<(Method, &str)>, rpc: Option<&str>, endpoint: &Endpoint) {
        let rpc = rpc.map(|rpc| format!("/{rpc}"));
        if let Some(standing) = &endpoint.standing {
            let row = |method, path| AdmittedRoute {
                method,
                path,
                requires: standing.requires.clone(),
                scopes: standing.scopes.clone(),
                own_token: standing.own_token,
            };
            self.admitted
                .extend(http.map(|(method, path)| row(Some(method), path.to_owned())));
            self.admitted.extend(rpc.map(|rpc| row(None, rpc)));
            return;
        }
        // Served to a caller without a certificate too are the Plane's own open operations; a
        // templated path is open as the prefix before its first parameter: a closed route under
        // that prefix still asks its standing. What every surface answers has its own way in.
        if let (Some((_, path)), false) = (&http, endpoint.every_surface) {
            self.open
                .push(path.find('{').map_or(*path, |at| &path[..at]).to_owned());
            self.open.extend(rpc.clone());
        }
        self.opened
            .extend(http.map(|(method, path)| OpenedRoute::Http(method, path.to_owned())));
        self.opened.extend(rpc.map(OpenedRoute::Rpc));
    }

    /// The routes of the surface answered in every phase.
    pub(crate) fn always(&self) -> &OpenRoutes {
        &self.always
    }

    /// The routes asked by a token's standing, each HTTP route and its gRPC twin.
    pub fn admitted(&self) -> &[AdmittedRoute] {
        &self.admitted
    }

    /// Whether `served` is stated: an HTTP route by its method and template, whatever its
    /// parameters are called, a gRPC service by any of its methods. The service's other methods,
    /// if it has any, are refused when they are asked.
    fn names(&self, served: &Served) -> bool {
        match served {
            Served::Route(method, template) => {
                self.admitted.iter().any(|row| {
                    row.method.as_ref() == Some(method) && covers(template, &row.path)
                }) || self.opened.iter().any(|row| {
                    matches!(row, OpenedRoute::Http(of, path) if of == method && covers(template, path))
                })
            }
            Served::Service(name) => {
                let of_service = |rpc: &str| {
                    rpc.strip_prefix('/')
                        .and_then(|rpc| rpc.split_once('/'))
                        .is_some_and(|(service, _)| service == *name)
                };
                self.admitted
                    .iter()
                    .any(|row| row.method.is_none() && of_service(&row.path))
                    || self.opened.iter().any(|row| match row {
                        OpenedRoute::Http(..) => false,
                        OpenedRoute::Rpc(rpc) => of_service(rpc),
                        OpenedRoute::Service(service) => service == name,
                    })
            }
        }
    }

    /// The paths of the surface the contracts open to a caller without a token, served to one
    /// where a listener that asks a client certificate otherwise refuses it (BUG-0263): its open
    /// routes, its peer sessions, and their gRPC twins.
    pub fn open_paths(&self) -> &[String] {
        &self.open
    }
}

/// Whose a contract is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Author {
    /// The server's: it states what every surface answers, and what some of them do.
    Server,
    /// The Plane's: it states the Plane's own surface alone.
    Plane,
}

/// What a contract states of one operation (`x-permguard-endpoint`).
struct Endpoint {
    plane: String,
    every_surface: bool,
    /// What a token must hold to ask it; `None` for an operation anyone may ask.
    standing: Option<Standing>,
}

struct Standing {
    requires: Requirement,
    scopes: Vec<Resource>,
    /// The route may name the bearer's own token or identity, which any bearer may ask about.
    own_token: bool,
}

impl Endpoint {
    fn read(stated: &serde_json::Value, author: Author, plane: &str) -> Result<Self> {
        let Some(of) = stated["plane"].as_str() else {
            bail!(
                "states no `plane` in its `x-permguard-endpoint`, so nothing says who may ask it"
            );
        };
        if author == Author::Plane && of != plane {
            bail!(
                "is stated of `{of}`: the contracts a Plane brings state its own surface, `{plane}`"
            );
        }
        let Some(credential) = stated["credential"].as_str() else {
            bail!("states no `credential`, so nothing says who may ask it");
        };
        let standing = if credential == ACCESS_TOKEN {
            let operation = stated["operation"].as_str().unwrap_or_default();
            let scopes = scopes_of(stated["target"].as_str().unwrap_or_default());
            if operation.is_empty() || scopes.is_empty() {
                bail!("takes a token but names no operation or target");
            }
            Some(Standing {
                requires: Requirement::of(operation),
                scopes,
                own_token: stated["own_token"].as_bool().unwrap_or(false),
            })
        } else if OPENED_TO.contains(&credential) {
            None
        } else {
            bail!(
                "takes the credential `{credential}`, which is none of `{ACCESS_TOKEN}`, `{}`",
                OPENED_TO.join("`, `")
            );
        };

        Ok(Self {
            every_surface: of == EVERY_SURFACE,
            plane: of.to_owned(),
            standing,
        })
    }

    /// Whether the surface of `plane` answers it.
    fn of(&self, plane: &str) -> bool {
        self.every_surface || self.plane == plane
    }
}

/// The method of an operation, by its key under a path of an OpenAPI document; `None` for what a
/// path carries beside its operations.
fn method_of(key: &str) -> Option<Method> {
    Some(match key {
        "get" => Method::GET,
        "put" => Method::PUT,
        "post" => Method::POST,
        "delete" => Method::DELETE,
        "options" => Method::OPTIONS,
        "head" => Method::HEAD,
        "patch" => Method::PATCH,
        "trace" => Method::TRACE,
        _ => return None,
    })
}

/// The scopes a contract's `target` names: `host`, and each `plane/<name>`, an alternation
/// `plane/<data|control>` being each of them. A resource below a plane is the plane's: the
/// handler resolves it, this only asks whether the caller holds anything there.
fn scopes_of(target: &str) -> Vec<Resource> {
    let mut scopes = Vec::new();
    for part in target.split('|').map(str::trim) {
        if part.starts_with("host") {
            scopes.push(Resource::host());
        }
    }
    let mut rest = target;
    while let Some(at) = rest.find("plane/") {
        rest = &rest[at + "plane/".len()..];
        let planes: Vec<&str> = match rest.strip_prefix('<') {
            Some(inner) => inner
                .split_once('>')
                .map(|(names, _)| names.split('|').collect())
                .unwrap_or_default(),
            None => vec![
                rest.split(|c: char| !c.is_ascii_alphabetic())
                    .next()
                    .unwrap_or(""),
            ],
        };
        for plane in planes {
            let plane = plane.trim();
            if !plane.is_empty() && !plane.starts_with('<') {
                scopes.push(Resource::plane(plane));
            }
        }
    }
    scopes.sort_by_key(ToString::to_string);
    scopes.dedup();
    scopes
}

/// The router of `routes`, every closed route of `surface` asked only by a caller with standing
/// under it, and a gRPC method no contract states by nobody.
///
/// # Errors
///
/// Names what `surface` serves that no contract states: nothing says who may ask it, so nothing
/// would refuse anybody before its handler runs, and the surface does not start.
pub fn admitted(
    routes: Routes,
    surface: &str,
    stated: &Stated,
    admission: Arc<dyn Admission>,
) -> Result<Router> {
    let unstated: Vec<String> = routes
        .served()
        .iter()
        .filter(|served| !stated.names(served))
        .map(ToString::to_string)
        .collect();
    if !unstated.is_empty() {
        bail!(
            "the {surface} serves what no contract states, so nothing says who may ask it: {}. \
             State each in an OpenAPI document, its `x-permguard-endpoint` with it",
            unstated.join(", ")
        );
    }
    let router = routes.into_router();
    // A Plane that serves nothing over a transport hands in a router with no route: there is
    // nothing to admit to, and a layer over no route is refused by the router itself.
    if !router.has_routes() {
        return Ok(router);
    }

    Ok(router.route_layer(AdmissionLayer::new(
        admission,
        stated.admitted.clone(),
        stated.opened.clone(),
    )))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::plane::routes::{GrpcServices, get, post};

    /// A contract of a Plane that is none of Permguard's.
    const EXTERNAL: &str = r#"{
        "info": {"title": "External"},
        "x-grpc-unmapped-rpcs": [{
            "rpc": "external.v1.Ledger/Watch",
            "x-permguard-endpoint": {
                "plane": "external", "credential": "access token",
                "operation": "external.read", "target": "plane/external"
            }
        }],
        "paths": {
            "/external/v1/entries": {
                "get": {"x-permguard-endpoint": {"plane": "external", "credential": "no"}},
                "post": {"x-permguard-endpoint": {
                    "plane": "external", "credential": "access token",
                    "operation": "external.write", "target": "plane/external"
                }}
            },
            "/external/v1/entries/{id}:void": {
                "post": {"x-permguard-endpoint": {
                    "plane": "external", "credential": "access token",
                    "operation": "external.write", "target": "plane/external"
                }}
            }
        }
    }"#;

    fn external<const N: usize>(documents: [&str; N]) -> Result<Stated> {
        Stated::read("external", documents.to_vec(), OpenRoutes::of_the_host())
    }

    /// The surface of a Plane that is none of Permguard's, closed to every token.
    fn surface(routes: Routes) -> Router {
        let stated = external([EXTERNAL]).expect("it reads");
        let closed = Arc::new(permguard_host::composition::Authorization::closed());
        admitted(routes, "external plane", &stated, closed).expect("each is stated")
    }

    fn refused(routes: Routes) -> Option<String> {
        let stated = external([EXTERNAL]).expect("it reads");
        admitted(
            routes,
            "external plane",
            &stated,
            Arc::new(permguard_host::composition::Authorization::closed()),
        )
        .err()
        .map(|refused| refused.to_string())
    }

    #[test]
    fn iso_007_a_route_no_contract_states_is_refused_by_its_name() {
        let answer = || async { "served" };
        let served = Routes::new()
            .route("/external/v1/entries", get(answer).post(answer))
            .route("/external/v1/entries/{entry}", post(answer));
        assert_eq!(refused(served.clone()), None, "each is stated");

        for (added, named) in [
            (
                served.clone().route("/external/v1/export", get(answer)),
                "GET /external/v1/export",
            ),
            (
                served
                    .clone()
                    .merge(Routes::new().route("/external/v1/purge/{id}", post(answer))),
                "POST /external/v1/purge/{id}",
            ),
            (
                Routes::new().route("/external/v1/entries", get(answer).delete(answer)),
                "DELETE /external/v1/entries",
            ),
            (
                Routes::new().route("/external/v1/{any}", get(answer)),
                "GET /external/v1/{any}",
            ),
            (
                Routes::new().route("/external/{*any}", get(answer)),
                "GET /external/{*any}",
            ),
        ] {
            assert_eq!(
                refused(added),
                Some(format!(
                    "the external plane serves what no contract states, so nothing says who may \
                     ask it: {named}. State each in an OpenAPI document, its \
                     `x-permguard-endpoint` with it"
                ))
            );
        }
    }

    #[tokio::test]
    async fn iso_007_a_grpc_service_no_contract_states_is_refused_by_its_name() {
        use tower::ServiceExt as _;

        use permguard_contracts::health::v1::health_server::{Health, HealthServer};

        #[derive(Clone)]
        struct Named<const STATED: bool>;

        impl<const STATED: bool> tonic::server::NamedService for Named<STATED> {
            const NAME: &'static str = if STATED {
                "external.v1.Ledger"
            } else {
                "external.v1.Vault"
            };
        }

        impl<const STATED: bool> tower::Service<http::Request<tonic::body::Body>> for Named<STATED> {
            type Response = http::Response<tonic::body::Body>;
            type Error = std::convert::Infallible;
            type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

            fn poll_ready(
                &mut self,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), Self::Error>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn call(&mut self, _: http::Request<tonic::body::Body>) -> Self::Future {
                std::future::ready(Ok(http::Response::default()))
            }
        }

        /// The gRPC health protocol, which every surface answers and no OpenAPI document writes.
        struct Fine;

        #[tonic::async_trait]
        impl Health for Fine {
            async fn check(
                &self,
                _: tonic::Request<permguard_contracts::health::v1::HealthCheckRequest>,
            ) -> Result<
                tonic::Response<permguard_contracts::health::v1::HealthCheckResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("nothing asks it"))
            }
        }

        let mut services = GrpcServices::default();
        services
            .add_service(Named::<true>)
            .add_service(HealthServer::new(Fine));
        assert_eq!(refused(services.clone().routes()), None);

        // The start is told a service's name and not its methods: the one nothing states is
        // refused when it is asked, as a method nothing serves.
        let served = surface(services.clone().routes());
        for (method, status) in [
            ("/external.v1.Ledger/Watch", Some("16")),
            ("/external.v1.Ledger/Erase", Some("12")),
            // Reached: it is asked with no message.
            ("/grpc.health.v1.Health/Check", Some("13")),
        ] {
            let request = http::Request::builder()
                .method(Method::POST)
                .uri(method)
                .header("content-type", "application/grpc")
                .body(axum::body::Body::empty())
                .expect("a request");
            let response = served.clone().oneshot(request).await.expect("an answer");
            let answered = response.headers().get("grpc-status").cloned();
            assert_eq!(
                answered.as_ref().and_then(|status| status.to_str().ok()),
                status,
                "{method}"
            );
        }

        services.add_service(Named::<false>);
        assert!(
            refused(services.routes())
                .is_some_and(|refused| refused.contains("ask it: gRPC external.v1.Vault. "))
        );
    }

    /// What a contract leaves unsaid of an operation, or of a gRPC method it writes beside its
    /// operations, stops the start, and opens nothing.
    #[test]
    fn iso_007_a_contract_that_does_not_say_who_may_ask_is_refused() {
        let refused = external(["not json"]).expect_err("refused");
        assert!(
            format!("{refused:#}").contains("is not JSON"),
            "{refused:#}"
        );

        for (endpoint, why) in [
            (
                r#"{"plane": "external", "credential": "access token"}"#,
                "takes a token but names no operation or target",
            ),
            ("{}", "states no `plane` in its `x-permguard-endpoint`"),
            (r#"{"credential": "no"}"#, "states no `plane`"),
            (r#"{"plane": "external"}"#, "states no `credential`"),
            (
                r#"{"plane": "external", "credential": "access-token"}"#,
                "takes the credential `access-token`, which is none of `access token`, `no`, \
                 `certificate`, `peer session`, `recovery certificate`",
            ),
            (
                r#"{"plane": "every surface", "credential": "no"}"#,
                "is stated of `every surface`: the contracts a Plane brings state its own \
                 surface, `external`",
            ),
            (
                r#"{"plane": "extrenal", "credential": "access token",
                    "operation": "external.read", "target": "plane/external"}"#,
                "is stated of `extrenal`",
            ),
            (
                r#"{"plane": "host", "credential": "no"}"#,
                "is stated of `host`",
            ),
        ] {
            let operation = format!(
                r#"{{"info": {{"title": "Silent"}}, "paths": {{"/silent/v1/entries": {{"get":
                    {{"x-permguard-endpoint": {endpoint}}}}}}}}}"#
            );
            let method = format!(
                r#"{{"info": {{"title": "Silent"}}, "x-grpc-unmapped-rpcs": [
                    {{"rpc": "silent.v1.Entries/List", "x-permguard-endpoint": {endpoint}}}]}}"#
            );
            for (document, what) in [
                (&operation, "GET /silent/v1/entries"),
                (&method, "the gRPC method silent.v1.Entries/List"),
            ] {
                let refused = external([document]).expect_err("refused");
                let refused = format!("{refused:#}");
                assert!(
                    refused.contains(&format!("reading the contract `Silent`: {what}: {why}")),
                    "{refused}"
                );
            }
        }
        let bare = r#"{"paths": {"/silent/v1/entries": {"parameters": [], "get": {}}}}"#;
        let refused = format!("{:#}", external([bare]).expect_err("refused"));
        assert!(
            refused.contains("GET /silent/v1/entries: states no `plane`"),
            "{refused}"
        );
    }

    /// The Operations API's routes on a Plane's resources admit under that Plane too, those a
    /// capability of the Host brings among them.
    #[test]
    fn a_route_of_the_host_admits_under_the_planes_its_contract_names() {
        let brought = include_str!("../../../../contracts/openapi/streams.json");
        let host = Stated::of_the_host(vec![brought])
            .expect("the contracts read")
            .admitted;
        let streams = host
            .iter()
            .find(|route| route.path == "/host/v1/streams/{plane}/{stream_type}/records")
            .expect("a route on a plane's resource");
        assert_eq!(streams.requires, Requirement::of("streams.read"));
        assert_eq!(
            streams.scopes,
            vec![
                Resource::host(),
                Resource::plane("control"),
                Resource::plane("data")
            ]
        );
        // BUG-0391: the verification bundle is served under `keys.read` on its resource, a Plane's
        // included, so a caller holding it on a Plane, a zone or a ledger only is admitted.
        let bundle = host
            .iter()
            .find(|route| route.path == "/host/v1/keys/bundle")
            .expect("the bundle route");
        assert_eq!(bundle.requires, Requirement::of("keys.read"));
        assert_eq!(
            bundle.scopes,
            vec![
                Resource::host(),
                Resource::plane("authority"),
                Resource::plane("control"),
                Resource::plane("data")
            ]
        );
    }

    #[test]
    fn a_target_names_each_plane_of_an_alternation() {
        assert_eq!(
            scopes_of(
                "host | plane/<data|control>[/tenant/<tenant>/profile/native/zone/<zone_id>[/ledger/<ledger_id>]]"
            ),
            vec![
                Resource::host(),
                Resource::plane("control"),
                Resource::plane("data")
            ]
        );
        assert_eq!(
            scopes_of(
                "plane/control/tenant/<tenant>/profile/native/zone/<zone_id>/ledger/<ledger_id> | plane/control (a legacy stream)"
            ),
            vec![Resource::plane("control")]
        );
    }

    /// The Operations API's open routes, as its contract and that of the memberships state them,
    /// are what a listener asking a certificate still serves to a caller without one: the public
    /// rings and the peer sessions, never a route a token's standing admits.
    #[test]
    fn the_open_paths_are_the_contracts_routes_without_a_token() {
        let brought = include_str!("../../../../contracts/openapi/membership.json");
        let open = Stated::of_the_host(vec![brought])
            .expect("the contracts read")
            .open;
        for path in [
            "/host/v1/keys/",
            "/host/v1/members/enroll",
            "/host/v1/sessions/hello",
            "/host/v1/sessions/prove",
            "/host/v1/tasks/",
            "/permguard.host.v1.KeyService/GetKeyRing",
        ] {
            assert!(open.iter().any(|held| held == path), "{path} in {open:?}");
        }
        for closed in ["/host/v1/status", "/host/v1/keys", "/host/v1/backups"] {
            assert!(!open.iter().any(|held| held == closed), "{closed}");
        }
    }
}
