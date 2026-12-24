// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The routes each surface admits, read from the contracts the binary carries: every operation
//! of `contracts/openapi` names the Plane that serves it, the credential it takes, the operation
//! it requires and the resource it applies to (`x-permguard-endpoint`), and the transport refuses
//! a caller holding that operation nowhere under the resource's plane before the route runs
//! ([`permguard_transport::AdmissionLayer`]). One table for every surface, from the one source
//! the conformance tests check the code against: a route cannot be served without the standing
//! its contract states, and a contract cannot drift from what is served.

use std::sync::{Arc, OnceLock};

use axum::Router;
use http::Method;
use permguard_core::authz::{Admission, Resource};
use permguard_transport::{AdmissionLayer, AdmittedRoute, Requirement};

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

/// One contract row: the Plane serving it, and the route it admits.
struct Row {
    plane: String,
    route: AdmittedRoute,
}

fn rows() -> &'static [Row] {
    static ROWS: OnceLock<Vec<Row>> = OnceLock::new();
    ROWS.get_or_init(|| {
        CONTRACTS
            .iter()
            .flat_map(|(name, text)| {
                let document: serde_json::Value = serde_json::from_str(text)
                    .unwrap_or_else(|error| panic!("{name} is not JSON: {error}"));
                rows_of(&document)
            })
            .collect()
    })
}

/// The rows of one contract document: for each operation taking an access token, its HTTP route
/// and, when it has one, its gRPC twin.
fn rows_of(document: &serde_json::Value) -> Vec<Row> {
    let mut rows = Vec::new();
    let Some(paths) = document["paths"].as_object() else {
        return rows;
    };
    for (path, operations) in paths {
        let Some(operations) = operations.as_object() else {
            continue;
        };
        for (method, operation) in operations {
            let Ok(method) = Method::from_bytes(method.to_uppercase().as_bytes()) else {
                continue;
            };
            let endpoint = &operation["x-permguard-endpoint"];
            if endpoint["credential"].as_str() != Some(ACCESS_TOKEN) {
                continue;
            }
            let text = |field: &str| endpoint[field].as_str().unwrap_or_default().to_owned();
            let scopes = scopes_of(&text("target"));
            assert!(
                !text("operation").is_empty() && !scopes.is_empty(),
                "{method} {path} takes a token but names no operation or target"
            );
            let plane = text("plane");
            let requires = Requirement::of(&text("operation"));
            // The route may name the bearer's own token or identity, which any bearer may ask
            // about.
            let own_token = endpoint["own_token"].as_bool().unwrap_or(false);
            rows.push(Row {
                plane: plane.clone(),
                route: AdmittedRoute {
                    method: Some(method),
                    path: path.clone(),
                    requires: requires.clone(),
                    scopes: scopes.clone(),
                    own_token,
                },
            });
            if let Some(rpc) = operation["x-grpc-rpc"].as_str() {
                rows.push(Row {
                    plane,
                    route: AdmittedRoute {
                        method: None,
                        path: format!("/{rpc}"),
                        requires,
                        scopes,
                        own_token,
                    },
                });
            }
        }
    }
    rows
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

/// The routes a surface serving `plane` admits by a token's standing.
pub fn routes_of(plane: &str) -> Vec<AdmittedRoute> {
    rows()
        .iter()
        .filter(|row| row.plane == plane)
        .map(|row| row.route.clone())
        .collect()
}

/// The paths of `plane`'s routes the contracts open to a caller without a token, served to one
/// where a listener that asks a client certificate otherwise refuses it (BUG-0263): its open
/// routes, its peer sessions, and their gRPC twins. A templated path is opened as the prefix
/// before its first parameter; a closed route under that prefix still asks its standing.
pub fn open_paths_of(plane: &str) -> Vec<String> {
    let mut open = Vec::new();
    for (name, text) in CONTRACTS {
        let document: serde_json::Value = serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("{name} is not JSON: {error}"));
        let Some(paths) = document["paths"].as_object() else {
            continue;
        };
        for (path, operations) in paths {
            let Some(operations) = operations.as_object() else {
                continue;
            };
            for operation in operations.values() {
                let endpoint = &operation["x-permguard-endpoint"];
                if endpoint["plane"].as_str() != Some(plane)
                    || endpoint["credential"].as_str() == Some(ACCESS_TOKEN)
                {
                    continue;
                }
                open.push(
                    path.find('{')
                        .map_or_else(|| path.clone(), |at| path[..at].to_owned()),
                );
                if let Some(rpc) = operation["x-grpc-rpc"].as_str() {
                    open.push(format!("/{rpc}"));
                }
            }
        }
    }
    open.sort();
    open.dedup();
    open
}

/// `router`, every closed route of `plane` asked only by a caller with standing under it.
pub fn admitted(router: Router, plane: &str, admission: Arc<dyn Admission>) -> Router {
    // A Plane that serves nothing over a transport hands in a router with no route: there is
    // nothing to admit to, and a layer over no route is refused by the router itself.
    if !router.has_routes() {
        return router;
    }
    router.route_layer(AdmissionLayer::new(admission, routes_of(plane)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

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
        let open = open_paths_of("host");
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
