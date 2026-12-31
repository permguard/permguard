// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane's contract admits, and what it answers before it is ready.

#![allow(clippy::expect_used)]

use http::Method;
use permguard_core::authz::Resource;
use permguard_server::plane::OpenRoutes;
use permguard_server::plane::admission::{Requirement, Stated};

/// Every closed route is asked with the operation its contract names, over both transports.
#[test]
fn a_route_is_admitted_by_the_operation_its_contract_names() {
    let module = permguard_authority_plane_server::module();
    let stated = Stated::of(module.as_ref()).expect("the contracts read");
    let authority = stated.admitted();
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
}

/// The runtime documents a Host verifying tokens reads are answered in every phase, and neither
/// the token endpoint nor a management route is.
#[test]
fn the_runtime_documents_are_open_in_every_phase() {
    let module = permguard_authority_plane_server::module();
    let open = OpenRoutes::of(module.as_ref());
    for path in [
        "/health",
        "/authority/v1/keys",
        "/authority/v1/identity-sources",
        "/authority/v1/status-lists",
        "/authority/v1/status-lists/l0",
    ] {
        assert!(open.answers(path, false), "{path}");
    }
    for path in [
        "/authority/v1/token",
        "/authority/v1/status-lists/",
        "/authority/v1/status-lists/l0/more",
        "/authority/v1/tenants/platform/identities",
    ] {
        assert!(!open.answers(path, false), "{path}");
    }
    for method in [
        "/permguard.authority.v1.AuthorityPlane/GetHealth",
        "/permguard.authority.v1.TokenService/GetMetadata",
        "/permguard.authority.v1.TokenService/GetKeys",
        "/permguard.authority.v1.TokenService/ListStatusLists",
        "/permguard.authority.v1.TokenService/GetStatusList",
        "/permguard.authority.v1.IdentitySourceService/GetPublished",
    ] {
        assert!(open.answers(method, true), "{method}");
    }
    for method in [
        "/permguard.authority.v1.TokenService/IssueToken",
        "/permguard.authority.v1.IdentityService/ListIdentities",
        "/permguard.authority.v1.IdentitySourceService/ListIdentitySources",
    ] {
        assert!(!open.answers(method, true), "{method}");
    }
}
