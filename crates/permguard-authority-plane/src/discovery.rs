// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What this Authority Plane declares at `GET /.well-known/server-configuration`
//! (`req1-iam-community.md` The contract of an Authority Plane): where it serves the runtime
//! level, the contract's version and levels, the grants it serves, and every kind of Identity
//! Source with the JSON Schema (2020-12) of a source's settings, from which Permguard Admin draws
//! its form. Nothing about the Plane is read from anywhere else.
//!
//! | Kind        | Settings                                                                    |
//! | ----------- | --------------------------------------------------------------------------- |
//! | `x509`      | `anchor`, the CA certificates; `crl`, one CRL a CA; `map`, its rules        |
//! | `spiffe`    | `trust_domain`; `bundle`, its endpoint, or `anchor`, a fixed root; `map`    |
//! | `oidc`      | `issuer`; `audience`; `jwks`; `algorithms`; `claim`; `max_lifetime`; `map`  |
//!
//! Each schema is a file of the kinds' (`crate::identity_sources::kinds`), embedded when the crate
//! is built; the settings a source states are checked by the Plane when it is written, the schema
//! describes them.

use std::sync::LazyLock;

use permguard_authority_contract::discovery::{
    Contract, Discovery, IdentitySourceKind, Transports,
};
use permguard_authority_contract::paths;
use permguard_authority_contract::token::CLIENT_CREDENTIALS;

use crate::authority::EDITION;
use crate::identity_sources::kinds;

static KINDS: LazyLock<Vec<IdentitySourceKind>> = LazyLock::new(|| {
    kinds::community()
        .iter()
        .map(|kind| IdentitySourceKind {
            kind: kind.kind().to_owned(),
            settings_schema: kind.settings_schema().clone(),
        })
        .collect()
});

/// Every kind of Identity Source this Authority Plane serves, with its settings' schema.
pub fn identity_source_kinds() -> &'static [IdentitySourceKind] {
    &KINDS
}

/// Community's kinds, then each kind `added` composes in, with its settings' schema: what the
/// discovery document of an Authority Plane composed with them declares (`req1-iam-community.md`
/// An Authority Plane of another product, Discovery).
pub fn served_kinds(
    added: &[std::sync::Arc<dyn crate::identity_sources::IdentitySourceKind>],
) -> Vec<IdentitySourceKind> {
    identity_source_kinds()
        .iter()
        .cloned()
        .chain(added.iter().map(|kind| IdentitySourceKind {
            kind: kind.kind().to_owned(),
            settings_schema: kind.settings_schema().clone(),
        }))
        .collect()
}

/// The discovery document of the Authority Plane `issuer`, in the lifecycle phase `state`: it
/// serves both levels of the contract, the runtime and the management.
pub fn document(issuer: &str, state: &str) -> Discovery {
    Discovery {
        plane: crate::COMPONENT.to_owned(),
        state: state.to_owned(),
        edition: EDITION.to_owned(),
        issuer: issuer.to_owned(),
        jwks_uri: format!("{issuer}{}", paths::KEYS),
        token_endpoint: format!("{issuer}{}", paths::TOKEN),
        status_lists_endpoint: format!("{issuer}{}", paths::STATUS_LISTS),
        authorization_server_metadata: format!("{issuer}{}", paths::METADATA),
        grant_types_supported: vec![CLIENT_CREDENTIALS.to_owned()],
        contract: Contract::managed(),
        identity_source_kinds: identity_source_kinds().to_vec(),
        transports: Transports {
            http: true,
            grpc: true,
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_authority_contract::discovery::{JSON_SCHEMA_DIALECT, MANAGEMENT, RUNTIME};

    use super::*;
    use crate::identity_sources::{OIDC, SPIFFE, X509};

    const ISSUER: &str = "https://ap.acme.com:8443";

    /// The document declares the runtime endpoints under the issuer, both levels at the version
    /// this build writes, `client_credentials`, and what the reader of discovery checks passes.
    #[test]
    fn the_document_declares_both_levels_the_grant_and_the_endpoints() {
        let document = document(ISSUER, "ready");
        assert_eq!(document.plane, "authority-plane");
        assert_eq!(document.state, "ready");
        assert_eq!(document.edition, "community");
        assert_eq!(document.contract.version, "1.0");
        assert_eq!(document.contract.levels, [RUNTIME, MANAGEMENT]);
        assert_eq!(document.contract.managed_at, None);
        assert_eq!(document.grant_types_supported, ["client_credentials"]);
        assert_eq!(
            document.authorization_server_metadata,
            "https://ap.acme.com:8443/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            document.token_endpoint,
            "https://ap.acme.com:8443/authority/v1/token"
        );
        assert_eq!(document.check(), Ok(()));
        let written = serde_json::to_value(&document).expect("written");
        assert!(written["contract"].get("managed_at").is_none(), "{written}");
        let members: std::collections::BTreeSet<&str> = written
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            [
                "plane",
                "state",
                "edition",
                "issuer",
                "jwks_uri",
                "token_endpoint",
                "status_lists_endpoint",
                "authorization_server_metadata",
                "grant_types_supported",
                "contract",
                "identity_source_kinds",
                "transports",
            ]
            .into(),
            "the document's members, and no other: {written}"
        );
    }

    /// Community's kinds, in their order, each with an object schema of the dialect the contract
    /// names, closed to a member it does not name.
    #[test]
    fn community_s_kinds_are_served_each_with_an_object_schema_of_2020_12() {
        let kinds: Vec<&str> = identity_source_kinds()
            .iter()
            .map(|kind| kind.kind.as_str())
            .collect();
        assert_eq!(kinds, ["x509", "spiffe", "oidc"]);
        for kind in identity_source_kinds() {
            assert_eq!(kind.settings_schema["$schema"], JSON_SCHEMA_DIALECT);
            assert_eq!(kind.settings_schema["type"], "object");
            assert_eq!(kind.settings_schema["title"], kind.kind.as_str());
            assert_eq!(kind.settings_schema["additionalProperties"], false);
        }
    }

    /// Each schema names the settings the Plane reads of its kind today, and no other, with the
    /// limits the Plane checks.
    #[test]
    fn each_schema_names_the_settings_of_its_kind() {
        let document = document(ISSUER, "ready");
        let schema = |kind: &str| {
            &document
                .identity_source_kind(kind)
                .expect("served")
                .settings_schema
        };
        let members = |kind: &str| -> Vec<String> {
            let mut members: Vec<String> = schema(kind)["properties"]
                .as_object()
                .expect("properties")
                .keys()
                .cloned()
                .collect();
            members.sort();
            members
        };
        assert_eq!(members(X509), ["anchor", "crl", "map"]);
        assert_eq!(schema(X509)["properties"]["crl"]["type"], "array");
        assert_eq!(
            schema(X509)["properties"]["map"]["maxItems"],
            u64::try_from(permguard_host::rules::MAX_RULES).expect("a count")
        );
        assert_eq!(schema(X509)["required"], serde_json::json!(["anchor"]));
        assert_eq!(members(SPIFFE), ["anchor", "bundle", "map", "trust_domain"]);
        assert_eq!(
            schema(SPIFFE)["required"],
            serde_json::json!(["trust_domain", "map"])
        );
        assert_eq!(
            schema(SPIFFE)["properties"]["map"]["maxItems"],
            u64::try_from(permguard_host::rules::MAX_RULES).expect("a count")
        );
        assert_eq!(
            schema(SPIFFE)["properties"]["bundle"]["properties"]["profile"]["enum"],
            serde_json::json!(["https_web", "https_spiffe"])
        );
        assert_eq!(
            schema(SPIFFE)["properties"]["bundle"]["properties"]["max_age"]["minimum"],
            1
        );
        // Register an `oidc` issuer as an Identity Source: the settings the specification lists.
        assert_eq!(
            members(OIDC),
            [
                "algorithms",
                "audience",
                "claim",
                "issuer",
                "jwks",
                "map",
                "max_lifetime",
                "tls"
            ]
        );
        assert_eq!(
            schema(OIDC)["required"],
            serde_json::json!(["issuer", "audience", "algorithms", "map"])
        );
        assert_eq!(
            schema(OIDC)["properties"]["algorithms"]["items"]["enum"],
            serde_json::json!(crate::identity_sources::oidc::ALGORITHMS)
        );
        assert_eq!(schema(OIDC)["properties"]["algorithms"]["maxItems"], 9);
        // `req3-oidc-private-issuers.md`: `tls.anchor` is the `x509` kind's `anchor`, its shape
        // and its description, and nothing else is under `tls`.
        let tls = &schema(OIDC)["properties"]["tls"];
        assert_eq!(
            tls["properties"]["anchor"],
            schema(X509)["properties"]["anchor"]
        );
        assert_eq!(tls["required"], serde_json::json!(["anchor"]));
        assert_eq!(tls["additionalProperties"], false);
        assert_eq!(
            tls["properties"]
                .as_object()
                .expect("properties")
                .keys()
                .collect::<Vec<_>>(),
            ["anchor"]
        );
        assert_eq!(
            schema(OIDC)["properties"]["map"]["items"]["required"],
            serde_json::json!(["subject", "permguard"])
        );
        assert_eq!(
            schema(OIDC)["properties"]["map"]["maxItems"],
            u64::try_from(permguard_host::rules::MAX_RULES).expect("a count")
        );
    }

    /// The document written reads back the same through the contract's types.
    #[test]
    fn the_document_round_trips_through_the_contract() {
        let document = document(ISSUER, "serving");
        let written = serde_json::to_string(&document).expect("written");
        let read: Discovery = serde_json::from_str(&written).expect("read");
        assert_eq!(read, document);
        assert_eq!(read.check(), Ok(()));
    }
}
