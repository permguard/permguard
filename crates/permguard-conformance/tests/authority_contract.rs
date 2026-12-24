// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The runtime contract of an Authority Plane against `contracts/openapi/authority.json`
//! (`req1-iam-community.md` The contract of an Authority Plane): the permission catalogue, the
//! discovery document Permguard's Authority Plane serves, and the OAuth metadata, each as the
//! contract crate's types write it.

#![allow(clippy::expect_used)]

use permguard_authority_contract::discovery::Discovery;
use permguard_authority_contract::metadata::AuthorizationServerMetadata;
use permguard_authority_contract::permissions::{Catalog, CatalogError, catalog};
use permguard_conformance::schema::Document;
use serde_json::{Value, json};

const ISSUER: &str = "https://ap.acme.com:8443";

/// The catalogue as checked in, and as the contract crate reads it, is what its schema says; a
/// permission with a member the schema does not name, or of no class, is refused by both.
#[test]
fn the_permission_catalogue_matches_its_schema() {
    let doc = Document::load("authority.json");
    let path = permguard_conformance::contracts::root().join("permissions.json");
    let text = std::fs::read_to_string(&path).expect("contracts/permissions.json");
    let file: Value = serde_json::from_str(&text).expect("JSON");
    doc.check_json("PermissionCatalog", &file);
    doc.check("PermissionCatalog", catalog());
    assert_eq!(serde_json::to_value(catalog()).expect("written"), file);

    let mut widened = file.clone();
    widened["permissions"][0]["plane"] = json!("control");
    assert!(!doc.accepts_json("PermissionCatalog", &widened));
    let refused = Catalog::read(&widened.to_string()).expect_err("a Plane named");
    assert!(
        matches!(&refused, CatalogError::Form(detail) if detail.contains("unknown field `plane`")),
        "{refused}"
    );
    let mut classless = file;
    classless["permissions"][0]["class"] = json!("tenant");
    assert!(!doc.accepts_json("PermissionCatalog", &classless));
    let refused = Catalog::read(&classless.to_string()).expect_err("no class");
    assert!(
        matches!(&refused, CatalogError::Form(detail) if detail.contains("unknown variant `tenant`")),
        "{refused}"
    );
}

/// The discovery document of Permguard's Authority Plane is `AuthorityPlaneConfiguration`, one
/// of the documents `/.well-known/server-configuration` answers, in every phase.
#[test]
fn the_authority_plane_discovery_matches_its_schema() {
    let doc = Document::load("authority.json");
    for state in ["initialize", "ready", "serving", "draining"] {
        let discovery = permguard_authority_plane::discovery::document(ISSUER, state);
        doc.check("AuthorityPlaneConfiguration", &discovery);
    }
    let discovery = permguard_authority_plane::discovery::document(ISSUER, "ready");
    let mut written = serde_json::to_value(&discovery).expect("written");
    assert_eq!(
        serde_json::from_value::<Discovery>(written.clone()).expect("read"),
        discovery
    );
    // The members of the management level are not discovery's: `contract` says what is served.
    written["capabilities"] = json!(["identities"]);
    assert!(!doc.accepts_json("AuthorityPlaneConfiguration", &written));
    let mut unversioned = serde_json::to_value(&discovery).expect("written");
    unversioned["contract"]
        .as_object_mut()
        .expect("the contract")
        .remove("version");
    assert!(!doc.accepts_json("AuthorityPlaneConfiguration", &unversioned));

    let listing = Document::load("discovery.json");
    let answered = &listing.value()["paths"]["/.well-known/server-configuration"]["get"]["responses"]
        ["200"]["content"]["application/json"]["schema"]["oneOf"];
    assert!(
        answered
            .as_array()
            .expect("the documents answered")
            .contains(&json!({
                "$ref": "authority.json#/components/schemas/AuthorityPlaneConfiguration"
            })),
        "{answered}"
    );
}

/// The OAuth metadata, as the contract's type writes it, is what its schema says, closed.
#[test]
fn the_authorization_server_metadata_matches_its_schema() {
    let doc = Document::load("authority.json");
    let metadata = AuthorizationServerMetadata {
        issuer: ISSUER.to_owned(),
        token_endpoint: format!("{ISSUER}/authority/v1/token"),
        jwks_uri: format!("{ISSUER}/authority/v1/keys"),
        grant_types_supported: vec![
            permguard_authority_contract::token::CLIENT_CREDENTIALS.to_owned(),
        ],
        token_endpoint_auth_methods_supported: ["tls_client_auth"].map(str::to_owned).into(),
        tls_client_certificate_bound_access_tokens: true,
        dpop_signing_alg_values_supported: permguard_authority_contract::dpop::ALGORITHMS
            .map(str::to_owned)
            .into(),
        authorization_details_types_supported: vec![
            permguard_authority_contract::claims::SCOPE_TYPE.to_owned(),
        ],
        response_types_supported: Vec::new(),
        scopes_supported: vec!["catalog.read".to_owned()],
        permguard_edition: "community".to_owned(),
        permguard_status_lists: format!("{ISSUER}/authority/v1/status-lists"),
    };
    doc.check("AuthorizationServerMetadata", &metadata);
    let mut written = serde_json::to_value(&metadata).expect("written");
    written["grant_types_supported"] = json!(["authorization_code"]);
    assert!(!doc.accepts_json("AuthorizationServerMetadata", &written));
}

/// A token's `status` in the contract is the set of names the Authority Plane writes, and each
/// reads back as the value it names: a token is valid until it is revoked (D14).
#[test]
fn the_token_status_the_contract_allows_is_what_the_authority_plane_writes() {
    use permguard_authority_plane::tokens::status;

    let text = std::fs::read_to_string(
        permguard_conformance::contracts::root().join("openapi/authority.json"),
    )
    .expect("the contract");
    let contract: Value = serde_json::from_str(&text).expect("JSON");
    let allowed: Vec<&str> =
        contract["components"]["schemas"]["Token"]["properties"]["status"]["enum"]
            .as_array()
            .expect("the status enum")
            .iter()
            .map(|name| name.as_str().expect("a name"))
            .collect();
    let written: Vec<&str> = (0..=u8::MAX)
        .map(status::name)
        .filter(|name| *name != "unknown")
        .collect();
    assert_eq!(allowed, written);
    for name in allowed {
        let value = status::parse(name).expect("a status the plane reads");
        assert_eq!(status::name(value), name);
    }
    assert_eq!(status::parse("suspended"), None);
}
