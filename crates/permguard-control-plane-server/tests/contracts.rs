// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Control Plane's contracts admit, and what it answers before it is ready.

#![allow(clippy::expect_used, clippy::panic)]

use http::Method;
use permguard_core::authz::Resource;
use permguard_server::plane::OpenRoutes;
use permguard_server::plane::admission::{Requirement, Stated};

/// Every closed route is asked with the operation its contract names, under the Control Plane.
#[test]
fn a_route_is_admitted_by_the_operation_its_contract_names() {
    let module = permguard_control_plane_server::module();
    let stated = Stated::of(module.as_ref()).expect("the contracts read");
    let routes = stated.admitted();
    let import = routes
        .iter()
        .find(|route| route.path == "/catalog/v1/zones/{zone}/import")
        .expect("the import route");
    assert_eq!(
        import.requires,
        Requirement::All(vec!["zones.write".to_owned(), "policy.push".to_owned()])
    );
    // A zone is the platform's to create, rename, delete and import into (`zone-manager`).
    for (method, path) in [
        (Some(Method::POST), "/catalog/v1/zones"),
        (Some(Method::PATCH), "/catalog/v1/zones/{zone}"),
        (Some(Method::DELETE), "/catalog/v1/zones/{zone}"),
        (None, "/permguard.control.v1.ZoneCatalog/CreateZone"),
        (None, "/permguard.control.v1.ZoneCatalog/RenameZone"),
        (None, "/permguard.control.v1.ZoneCatalog/DeleteZone"),
    ] {
        let route = routes
            .iter()
            .find(|route| route.method == method && route.path == path)
            .unwrap_or_else(|| panic!("{path}"));
        assert_eq!(route.requires, Requirement::of("zones.write"), "{path}");
    }
    assert!(
        routes
            .iter()
            .all(|route| route.scopes == vec![Resource::plane("control")])
    );
}

/// What a client needs to come back is answered in every phase, and no domain route is.
#[test]
fn the_keys_and_the_signers_are_open_in_every_phase() {
    let module = permguard_control_plane_server::module();
    let open = OpenRoutes::of(module.as_ref());
    for path in [
        "/health",
        "/control-plane/v1/keys",
        "/control-plane/v1/ring-statement",
        "/decisions/v1/streams/p/i/signers",
        "/events/v1alpha1/zones/z/ledgers/l/signers",
    ] {
        assert!(open.answers(path, false), "{path}");
    }
    for path in [
        "/catalog/v1/zones",
        "/decisions/v1/batches",
        // A domain route whose last segment happens to read `keys` or `signers`.
        "/catalog/v1/zones/keys",
        "/events/v1alpha1/zones/z/ledgers/l/records/signers",
        "/decisions/v1/streams/p/signers",
        // Another Plane's.
        "/data-plane/v1/keys",
        "/authority/v1/keys",
    ] {
        assert!(!open.answers(path, false), "{path}");
    }
    for method in [
        "/grpc.health.v1.Health/Check",
        "/permguard.control.v1.ControlPlane/GetServerConfiguration",
        "/permguard.control.v1.GitLikeStore/GetKeyRing",
        "/permguard.control.v1.GitLikeStore/GetRingStatement",
        "/permguard.control.v1.EventLog/GetSigners",
        "/permguard.control.v1.EventLog/GetEventConfiguration",
        "/permguard.control.v1.DecisionLog/GetSigners",
    ] {
        assert!(open.answers(method, true), "{method}");
    }
    for method in [
        "/permguard.control.v1.ZoneCatalog/GetKeyRing",
        "/permguard.control.v1.DecisionLog/GetConfiguration",
        "/permguard.control.v1.GitLikeStore/GetRef",
    ] {
        assert!(!open.answers(method, true), "{method}");
    }
}
