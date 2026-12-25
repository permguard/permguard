// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The token's claims (`req1-iam-community.md` Permissions, In the token; Tenants): the names a
//! Plane reads, `permguard_crit`, and the one element of `authorization_details` Permguard defines.
//!
//! `permguard_crit` names a claim that constrains what a token allows, as `crit` names the header
//! parameters a JWS must understand (RFC 7515, section 4.1.11). A Plane ignores a claim it does not
//! know, but refuses a token that names one in `permguard_crit`: so Enterprise may add a claim a
//! Plane must enforce only once the Planes it reaches enforce it. Community names none.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The token's permissions (RFC 9396, section 9.1): one element per selector, with its operations,
/// and no permission. A Plane authorizes from it alone; `scope` is only its projection.
pub const AUTHORIZATION_DETAILS: &str = "authorization_details";

/// The tenant and the type of an `identity`, a `workload` or an `application` of an identity
/// pool: `{ "id": …, "type": … }`, `id` the tenant of its `sub`, `type` its identity record's,
/// `administration` or `application`. Required on such a token, refused on a Host's or a Plane's.
pub const TENANT: &str = "permguard_tenant";

/// How the token was obtained, [`IdentitySourceClaim`]: the Identity Source that proved the caller,
/// by its `tenant` and `name`, the `method`, and the `subject` when the source maps one.
/// Informational: a Plane never decides from it.
pub const IDENTITY_SOURCE: &str = "permguard_identity_source";

/// The claim that names the claims a Plane must enforce.
pub const CRIT: &str = "permguard_crit";

/// The claims a Community Plane verifies and enforces, and so the only ones `permguard_crit` may
/// name: the issuer, the subject and the audience, the times, the status, the confirmation, the
/// elements of `authorization_details` and the tenant of `permguard_tenant`. An informational
/// claim, `scope`, `jti`, `client_id`, `permguard_identity_source`, is never named there.
pub const ENFORCED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "status",
    "cnf",
    AUTHORIZATION_DETAILS,
    TENANT,
];

/// The claim [`IDENTITY_SOURCE`] (`req1-iam-community.md` Exchange a credential for a token): what
/// proved the caller at `/token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySourceClaim {
    /// The Identity Source's name within its tenant.
    pub name: String,
    /// The tenant the Identity Source is of.
    pub tenant: String,
    /// The client authentication that proved the caller: `tls_client_auth`, `private_key_jwt`,
    /// or the method a source kind declares.
    pub method: String,
    /// What the source vouched for, when it maps one: a SAN URI or a DNS name, a SPIFFE ID, or
    /// the value of an `oidc` source's claim; absent when it is the token's own `sub`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Why a token's `permguard_crit` refuses it: always `invalid_token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CritError {
    /// Not an array of strings.
    Form,
    /// An empty array: a list of what must be understood names something (RFC 7515, 4.1.11).
    Empty,
    /// A name of a claim the token does not hold.
    NotHeld(String),
    /// A name of a claim this Plane does not enforce.
    Unknown(String),
}

impl CritError {
    /// Why, for the refusal's log line: the claim it names is not quoted, since it is the caller's.
    pub fn sentence(&self) -> &'static str {
        match self {
            Self::Form => "its permguard_crit is not an array of claim names",
            Self::Empty => "its permguard_crit is empty",
            Self::NotHeld(_) => "its permguard_crit names a claim it does not hold",
            Self::Unknown(_) => "its permguard_crit names a claim this Plane does not enforce",
        }
    }
}

impl fmt::Display for CritError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.sentence())
    }
}

impl std::error::Error for CritError {}

/// Checks the names a token's `permguard_crit` holds, read as an array of strings: none empty,
/// each the name of a claim the token holds, as `holds` answers, and one this Plane enforces.
pub fn check_crit(names: &[&str], holds: impl Fn(&str) -> bool) -> Result<(), CritError> {
    if names.is_empty() {
        return Err(CritError::Empty);
    }
    for name in names {
        if !holds(name) {
            return Err(CritError::NotHeld((*name).to_owned()));
        }
        if !ENFORCED_CLAIMS.contains(name) {
            return Err(CritError::Unknown((*name).to_owned()));
        }
    }
    Ok(())
}

/// The `type` of the token's element Permguard defines: its profile of RFC 9396, a URI Permguard
/// controls, as RFC 9396 (section 2.1) recommends for an API deployed on many servers.
pub const SCOPE_TYPE: &str = "https://permguard.com/authorization-details/scope";

/// One element of a token's `authorization_details` as it is written (RFC 9396, section 9.1):
/// exactly `type`, `selector` and `actions`, `{ "type": SCOPE_TYPE, "selector": …, "actions":
/// [operations] }`. A Plane reads its selector and decides with its operations; a permission never
/// travels in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationDetail {
    /// [`SCOPE_TYPE`] for every element Permguard writes.
    #[serde(rename = "type")]
    pub detail_type: String,
    /// A selector of Partitions and tenants.
    pub selector: String,
    /// The operations on the selector.
    pub actions: Vec<String>,
}

impl AuthorizationDetail {
    /// The element of the scope type that gives `actions` on `selector`.
    pub fn scope(selector: impl Into<String>, actions: Vec<String>) -> Self {
        Self {
            detail_type: SCOPE_TYPE.to_owned(),
            selector: selector.into(),
            actions,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// `permguard_identity_source` names the source by its tenant and name, the method, and the
    /// subject only when the source maps one; a member it does not define is refused.
    #[test]
    fn the_identity_source_claim_names_the_source_the_method_and_the_subject() {
        let svid = IdentitySourceClaim {
            name: "acme-spire".to_owned(),
            tenant: "platform".to_owned(),
            method: "tls_client_auth".to_owned(),
            subject: Some("spiffe://acme.com/ns/checkout/sa/checkout".to_owned()),
        };
        assert_eq!(
            serde_json::to_value(&svid).expect("encodes"),
            serde_json::json!({
                "name": "acme-spire",
                "tenant": "platform",
                "method": "tls_client_auth",
                "subject": "spiffe://acme.com/ns/checkout/sa/checkout",
            })
        );
        let key: IdentitySourceClaim = serde_json::from_value(serde_json::json!({
            "name": "acme-ca", "tenant": "1048293746102938", "method": "tls_client_auth",
        }))
        .expect("reads");
        assert_eq!(key.subject, None);
        assert!(
            serde_json::from_value::<IdentitySourceClaim>(serde_json::json!({
                "authority": "acme-ca", "owner": "platform", "method": "tls_client_auth",
            }))
            .is_err()
        );
    }

    #[test]
    fn permguard_crit_names_only_claims_the_token_holds_and_the_plane_enforces() {
        let held = [
            "iss",
            "sub",
            "aud",
            "exp",
            AUTHORIZATION_DETAILS,
            "permguard_plan",
        ];
        let holds = |name: &str| held.contains(&name);
        assert_eq!(check_crit(&["aud", AUTHORIZATION_DETAILS], holds), Ok(()));
        assert_eq!(
            check_crit(&["permguard_plan"], holds),
            Err(CritError::Unknown("permguard_plan".to_owned()))
        );
        assert_eq!(
            check_crit(&["nbf"], holds),
            Err(CritError::NotHeld("nbf".to_owned()))
        );
        assert_eq!(check_crit(&[], holds), Err(CritError::Empty));
        for informational in ["scope", "jti", "client_id", IDENTITY_SOURCE] {
            assert!(!ENFORCED_CLAIMS.contains(&informational), "{informational}");
        }
    }

    #[test]
    fn an_element_is_written_with_exactly_its_type_selector_and_actions() {
        let element =
            AuthorizationDetail::scope("plane/data/*", vec!["decision.evaluate".to_owned()]);
        let written = serde_json::to_value(&element).expect("written");
        assert_eq!(
            written,
            serde_json::json!({
                "type": SCOPE_TYPE,
                "selector": "plane/data/*",
                "actions": ["decision.evaluate"],
            })
        );
        assert_eq!(
            serde_json::from_value::<AuthorizationDetail>(written).expect("read"),
            element
        );
        let refused = serde_json::json!({
            "type": SCOPE_TYPE,
            "selector": "plane/data/*",
            "actions": ["decision.evaluate"],
            "permission": "evaluator",
        });
        let error = serde_json::from_value::<AuthorizationDetail>(refused).expect_err("refused");
        assert!(
            error.to_string().contains("unknown field `permission`"),
            "{error}"
        );
    }
}
