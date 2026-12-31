// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The routes each surface admits, read from the contracts the binary carries: every operation
//! of `contracts/openapi` names the Plane that serves it, the credential it takes, the operation
//! it requires and the resource it applies to (`x-permguard-endpoint`), and the transport refuses
//! a caller holding that operation nowhere under the resource's plane before the route runs
//! ([`permguard_transport::AdmissionLayer`]). One table for every surface, from the one source
//! the conformance tests check the code against: a route cannot be served without the standing
//! its contract states, and a contract cannot drift from what is served.

use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use axum::Router;
use http::Method;
use permguard_core::authz::{Admission, Resource};
use permguard_transport::{AdmissionLayer, AdmittedRoute, Requirement};

use super::routes::{Routes, Served};

/// The contracts carried, each a document of `contracts/openapi` with paths; the test below
/// holds the list to the directory.
pub const CONTRACTS: &[(&str, &str)] = &[
    (
        "audit.json",
        include_str!("../../../../contracts/openapi/audit.json"),
    ),
    (
        "authority.json",
        include_str!("../../../../contracts/openapi/authority.json"),
    ),
    (
        "catalog.json",
        include_str!("../../../../contracts/openapi/catalog.json"),
    ),
    (
        "discovery.json",
        include_str!("../../../../contracts/openapi/discovery.json"),
    ),
    (
        "evidence-decisions.json",
        include_str!("../../../../contracts/openapi/evidence-decisions.json"),
    ),
    (
        "evidence-events-v1alpha1.json",
        include_str!("../../../../contracts/openapi/evidence-events-v1alpha1.json"),
    ),
    (
        "health.json",
        include_str!("../../../../contracts/openapi/health.json"),
    ),
    (
        "host.json",
        include_str!("../../../../contracts/openapi/host.json"),
    ),
    (
        "inventory.json",
        include_str!("../../../../contracts/openapi/inventory.json"),
    ),
    (
        "notp.json",
        include_str!("../../../../contracts/openapi/notp.json"),
    ),
    (
        "pdp-native-v1.json",
        include_str!("../../../../contracts/openapi/pdp-native-v1.json"),
    ),
    (
        "pdp-temporal-v1alpha1.json",
        include_str!("../../../../contracts/openapi/pdp-temporal-v1alpha1.json"),
    ),
    (
        "platform.json",
        include_str!("../../../../contracts/openapi/platform.json"),
    ),
];

/// The credential of a route the transport admits by a token's standing: the other credentials
/// are open routes, the token endpoint's own proof, and peer sessions, each decided elsewhere.
const ACCESS_TOKEN: &str = "access token";

/// The `plane` of an operation every surface answers: health, version, discovery.
const EVERY_SURFACE: &str = "every surface";

/// What the contracts state of one surface.
#[derive(Debug, Clone, Default)]
pub struct Stated {
    /// The routes asked by a token's standing.
    admitted: Vec<AdmittedRoute>,
    /// Every HTTP route, whatever credential it takes.
    routes: Vec<(Method, String)>,
    /// Every gRPC method, `package.Service/Method`, those no HTTP route answers too.
    rpcs: Vec<String>,
    /// The paths open to a caller without a token.
    open: Vec<String>,
}

impl Stated {
    /// Reads what `documents`, each an OpenAPI document, state of the surface of
    /// `plane` and of every surface.
    ///
    /// # Errors
    ///
    /// Refuses a document that is not JSON, and names the route that takes a token and states no
    /// operation or target: nothing could be admitted by either.
    pub fn read<'d>(plane: &str, documents: impl IntoIterator<Item = &'d str>) -> Result<Self> {
        let mut stated = Self::default();
        for text in documents {
            let document: serde_json::Value = serde_json::from_str(text)
                .with_context(|| format!("a contract of the {plane} surface is not JSON"))?;
            stated.add(plane, &document).with_context(|| {
                let title = document["info"]["title"].as_str().unwrap_or("untitled");
                format!("reading the contract `{title}`")
            })?;
        }
        stated.open.sort();
        stated.open.dedup();

        Ok(stated)
    }

    /// What the contracts state of the Host's own two APIs.
    ///
    /// # Errors
    ///
    /// Those of [`Stated::read`].
    pub fn of_the_host() -> Result<Self> {
        Self::read("host", CONTRACTS.iter().map(|(_, text)| *text))
    }

    fn add(&mut self, plane: &str, document: &serde_json::Value) -> Result<()> {
        // The gRPC methods the document answers for without an operation of its own.
        let unmapped = document["x-grpc-unmapped-rpcs"].as_array();
        self.rpcs.extend(
            unmapped
                .into_iter()
                .flatten()
                .filter_map(|entry| entry["rpc"].as_str().map(str::to_owned)),
        );
        for (path, operations) in document["paths"].as_object().into_iter().flatten() {
            for (method, operation) in operations.as_object().into_iter().flatten() {
                let Ok(method) = Method::from_bytes(method.to_uppercase().as_bytes()) else {
                    continue;
                };
                let endpoint = &operation["x-permguard-endpoint"];
                let served = endpoint["plane"].as_str();
                if served != Some(plane) && served != Some(EVERY_SURFACE) {
                    continue;
                }
                let rpc = operation["x-grpc-rpc"].as_str();
                self.routes.push((method.clone(), path.clone()));
                self.rpcs.extend(rpc.map(str::to_owned));
                if served == Some(EVERY_SURFACE) {
                    continue;
                }
                if endpoint["credential"].as_str() == Some(ACCESS_TOKEN) {
                    self.admit(&method, path, endpoint, rpc)?;
                } else {
                    // A templated path is open as the prefix before its first parameter: a closed
                    // route under that prefix still asks its standing.
                    self.open.push(
                        path.find('{')
                            .map_or_else(|| path.clone(), |at| path[..at].to_owned()),
                    );
                    self.open.extend(rpc.map(|rpc| format!("/{rpc}")));
                }
            }
        }

        Ok(())
    }

    /// Keeps the HTTP route of an operation taking an access token and, when it has one, its gRPC
    /// twin.
    fn admit(
        &mut self,
        method: &Method,
        path: &str,
        endpoint: &serde_json::Value,
        rpc: Option<&str>,
    ) -> Result<()> {
        let operation = endpoint["operation"].as_str().unwrap_or_default();
        let scopes = scopes_of(endpoint["target"].as_str().unwrap_or_default());
        if operation.is_empty() || scopes.is_empty() {
            bail!("{method} {path} takes a token but names no operation or target");
        }
        let http = AdmittedRoute {
            method: Some(method.clone()),
            path: path.to_owned(),
            requires: Requirement::of(operation),
            scopes,
            // The route may name the bearer's own token or identity, which any bearer may ask
            // about.
            own_token: endpoint["own_token"].as_bool().unwrap_or(false),
        };
        let grpc = rpc.map(|rpc| AdmittedRoute {
            method: None,
            path: format!("/{rpc}"),
            ..http.clone()
        });
        self.admitted.push(http);
        self.admitted.extend(grpc);

        Ok(())
    }

    /// Whether a contract states `served`: an HTTP route by its method and template, whatever its
    /// parameters are called, a gRPC service by any of its methods.
    fn names(&self, served: &Served) -> bool {
        match served {
            Served::Route(method, template) => self
                .routes
                .iter()
                .any(|(stated, path)| stated == method && covers(template, path)),
            Served::Service(name) => self.rpcs.iter().any(|rpc| {
                rpc.split_once('/')
                    .is_some_and(|(service, _)| service == *name)
            }),
        }
    }

    /// The paths of the surface the contracts open to a caller without a token, served to one
    /// where a listener that asks a client certificate otherwise refuses it (BUG-0263): its open
    /// routes, its peer sessions, and their gRPC twins.
    pub fn open_paths(&self) -> &[String] {
        &self.open
    }
}

/// Whether the route `template` answers the path a contract states as `stated`. The names of the
/// parameters are each side's own, and a custom method (AIP-136), `{name}:verb`, is answered by
/// the route of its parameter, whose handler reads the verb.
fn covers(template: &str, stated: &str) -> bool {
    let mut held = template.split('/');
    let mut wanted = stated.split('/');
    loop {
        match (held.next(), wanted.next()) {
            (None, None) => return true,
            (Some(segment), Some(stated)) if segment.starts_with('{') && segment.ends_with('}') => {
                if !stated.starts_with('{') {
                    return false;
                }
            }
            (Some(segment), Some(stated)) if segment == stated => {}
            _ => return false,
        }
    }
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
/// under it.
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
        .filter(|served| !stated.names(served) && !super::open_service(served))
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

    Ok(router.route_layer(AdmissionLayer::new(admission, stated.admitted.clone())))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::plane::routes::{GrpcServices, get, post};

    fn stated(plane: &str) -> Stated {
        Stated::read(plane, CONTRACTS.iter().map(|(_, text)| *text)).expect("the contracts read")
    }

    fn routes_of(plane: &str) -> Vec<AdmittedRoute> {
        stated(plane).admitted
    }

    /// A contract of a Plane that is none of Permguard's.
    const EXTERNAL: &str = r#"{
        "info": {"title": "External"},
        "x-grpc-unmapped-rpcs": [{"rpc": "external.v1.Ledger/Watch"}],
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

    fn refused(routes: Routes) -> Option<String> {
        let stated = Stated::read("external", [EXTERNAL]).expect("it reads");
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

    #[test]
    fn iso_007_a_grpc_service_no_contract_states_is_refused_by_its_name() {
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
        services.add_service(Named::<false>);
        assert!(
            refused(services.routes())
                .is_some_and(|refused| refused.contains("ask it: gRPC external.v1.Vault. "))
        );
    }

    #[test]
    fn a_contract_that_admits_nothing_is_refused() {
        for (document, why) in [
            ("not json", "is not JSON"),
            (
                r#"{"info": {"title": "Silent"}, "paths": {"/silent/v1/entries": {"get": {
                    "x-permguard-endpoint": {"plane": "external", "credential": "access token"}
                }}}}"#,
                "`Silent`: GET /silent/v1/entries takes a token but names no operation or target",
            ),
        ] {
            let refused = Stated::read("external", [document]).expect_err("refused");
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
        }
    }

    /// The contracts carried are the contracts checked in: one with paths left out would leave
    /// its routes without the transport's admission.
    #[test]
    fn every_contract_with_paths_is_carried() {
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/openapi");
        let mut on_disk: Vec<String> = std::fs::read_dir(&directory)
            .expect("the contracts directory")
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let document: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                document["paths"]
                    .as_object()
                    .is_some_and(|paths| !paths.is_empty())
                    .then(|| path.file_name()?.to_str().map(str::to_owned))?
            })
            .collect();
        on_disk.sort();
        let carried: Vec<&str> = CONTRACTS.iter().map(|(name, _)| *name).collect();
        assert_eq!(carried, on_disk);
        for (name, text) in CONTRACTS {
            let checked_in = std::fs::read_to_string(directory.join(name)).expect(name);
            assert_eq!(text, &checked_in, "{name} is carried as checked in");
        }
    }

    /// Every Plane admits what its contract says, by the operation and the plane of the target;
    /// the Operations API's routes on a Plane's resources admit under that plane too.
    #[test]
    fn the_routes_are_the_contracts() {
        let authority = routes_of("authority");
        assert_eq!(
            authority.len(),
            36 + 36,
            "36 routes, each with its gRPC twin: the two ways to detach share `DetachPermission`"
        );
        // Every management method is served over gRPC, so each is admitted there too: a method the
        // table does not name passes the layer untouched.
        for rpc in [
            "IdentitySourceService/ListIdentitySources",
            "IdentitySourceService/CreateIdentitySource",
            "IdentitySourceService/DeleteIdentitySource",
            "IdentitySourceService/ApplyIdentitySources",
            "IdentityService/CreateIdentity",
            "IdentityService/ExplainIdentity",
            "IdentityService/Whoami",
            "IdentityService/AttachPermission",
            "IdentityService/DetachPermission",
            "IdentityService/ListIdentityTokens",
            "PermissionService/ListHolders",
        ] {
            let path = format!("/permguard.authority.v1.{rpc}");
            assert!(
                authority
                    .iter()
                    .any(|route| route.method.is_none() && route.path == path),
                "{path} is served, so it is admitted"
            );
        }
        // The caller's own identity and its own token: any bearer reaches the handler, which
        // serves its own and nothing else.
        let own: Vec<&str> = authority
            .iter()
            .filter(|route| route.own_token)
            .map(|route| route.path.as_str())
            .collect();
        assert_eq!(
            own,
            [
                "/authority/v1/tokens/{jti}:revoke",
                "/permguard.authority.v1.TokenService/RevokeToken",
                "/authority/v1/tenants/{tenant}/identities:whoami",
                "/permguard.authority.v1.IdentityService/Whoami",
            ]
        );
        let create = authority
            .iter()
            .find(|route| {
                route.method == Some(Method::POST)
                    && route.path == "/authority/v1/tenants/{tenant}/identities"
            })
            .expect("the create route");
        assert_eq!(create.requires, Requirement::of("identities.write"));
        assert_eq!(create.scopes, vec![Resource::plane("authority")]);
        let disable = authority
            .iter()
            .find(|route| {
                route.path == "/authority/v1/tenants/{tenant}/identity-sources/{name}:disable"
            })
            .expect("an action on an Identity Source");
        assert_eq!(disable.requires, Requirement::of("identity-sources.write"));
        assert_eq!(disable.scopes, vec![Resource::plane("authority")]);
        let tokens = authority
            .iter()
            .find(|route| route.path == "/authority/v1/tenants/{tenant}/identities/{name}/tokens")
            .expect("an identity's tokens");
        assert_eq!(tokens.requires, Requirement::of("tokens.read"));
        // The published document is the runtime's: open, admitted by nothing.
        assert!(
            !authority
                .iter()
                .any(|route| route.path.ends_with("/GetPublished"))
        );
        let host = routes_of("host");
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
        let import = routes_of("control")
            .into_iter()
            .find(|route| route.path == "/catalog/v1/zones/{zone}/import")
            .expect("the import route");
        assert_eq!(
            import.requires,
            Requirement::All(vec!["zones.write".to_owned(), "policy.push".to_owned()])
        );
        // A zone is the platform's to create, rename, delete and import into (`zone-manager`).
        let zones = routes_of("control");
        for (method, path) in [
            (Some(Method::POST), "/catalog/v1/zones"),
            (Some(Method::PATCH), "/catalog/v1/zones/{zone}"),
            (Some(Method::DELETE), "/catalog/v1/zones/{zone}"),
            (None, "/permguard.control.v1.ZoneCatalog/CreateZone"),
            (None, "/permguard.control.v1.ZoneCatalog/RenameZone"),
            (None, "/permguard.control.v1.ZoneCatalog/DeleteZone"),
        ] {
            let route = zones
                .iter()
                .find(|route| route.method == method && route.path == path)
                .unwrap_or_else(|| panic!("{path}"));
            assert_eq!(route.requires, Requirement::of("zones.write"), "{path}");
        }
        assert!(
            routes_of("every surface").is_empty(),
            "open routes are not admitted here"
        );
        assert!(
            routes_of("control")
                .iter()
                .all(|route| { route.scopes == vec![Resource::plane("control")] })
        );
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

    /// The Operations API's open routes, as its contract states them, are what a listener asking
    /// a certificate still serves to a caller without one: the public rings and the peer sessions,
    /// never a route a token's standing admits.
    #[test]
    fn the_open_paths_are_the_contracts_routes_without_a_token() {
        let open = Stated::of_the_host().expect("the contracts read").open;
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
