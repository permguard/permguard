// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard_crit` (`req1-iam-community.md` Tenants): a claim that constrains what a token allows
//! is named there, as `crit` names the header parameters a JWS must understand (RFC 7515, section
//! 4.1.11). A Plane ignores a claim it does not know, but refuses a token that names one in
//! `permguard_crit`: so Enterprise may add a claim a Plane must enforce only once the Planes it
//! reaches enforce it. Community names none.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::identifier::{Tenant, TenantType};

/// The token's permissions (RFC 9396, section 9.1): one element per selector, with its operations,
/// and no role. A Plane authorizes from it alone; `scope` is only its projection.
pub const AUTHORIZATION_DETAILS: &str = "authorization_details";

/// The tenant of a principal or of a tenant's application: `{ "id": …, "type": … }`.
pub const TENANT: &str = "permguard_tenant";

/// How the token was obtained: the authority by `owner` and `id`, the SPIFFE `subject` when an
/// SVID came, and the `method`. Informational: a Plane never decides from it.
pub const ATTESTATION: &str = "permguard_attestation";

/// The value of `permguard_tenant`: the tenant its `sub` names, and that tenant's type, which
/// decides how far it reaches (`req1-iam-community.md` Tenants). A member a Plane does not know
/// inside it informs and constrains nothing, so it is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantClaim {
    pub id: Tenant,
    pub r#type: TenantType,
}

#[derive(Serialize, Deserialize)]
struct TenantClaimForm {
    id: String,
    #[serde(rename = "type")]
    kind: String,
}

impl Serialize for TenantClaim {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TenantClaimForm {
            id: self.id.to_string(),
            kind: self.r#type.as_str().to_owned(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TenantClaim {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let form = TenantClaimForm::deserialize(deserializer)?;
        let id = Tenant::parse(&form.id)
            .ok_or_else(|| serde::de::Error::custom("permguard_tenant.id is not a tenant"))?;
        let r#type = match form.kind.as_str() {
            "administration" => TenantType::Administration,
            "application" => TenantType::Application,
            _ => {
                return Err(serde::de::Error::custom(
                    "permguard_tenant.type is not administration or application",
                ));
            }
        };
        Ok(Self { id, r#type })
    }
}

/// The claim that names the claims a Plane must enforce.
pub const CRIT: &str = "permguard_crit";

/// The claims a Community Plane verifies and enforces, and so the only ones `permguard_crit` may
/// name: the issuer, the subject and the audience, the times, the status, the confirmation, the
/// elements of `authorization_details` and the tenant of `permguard_tenant`. An informational
/// claim, `scope`, `jti`, `client_id`, `permguard_attestation`, is never named there.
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn permguard_tenant_reads_and_writes_its_id_and_type_and_ignores_what_it_does_not_know() {
        let claim: TenantClaim = serde_json::from_value(serde_json::json!(
            { "id": "application", "type": "application", "plan": "gold" }
        ))
        .expect("a tenant claim");
        assert_eq!(claim.id, Tenant::Application);
        assert_eq!(claim.r#type, TenantType::Application);
        assert_eq!(
            serde_json::to_value(claim).expect("written"),
            serde_json::json!({ "id": "application", "type": "application" })
        );
        for refused in [
            serde_json::json!({ "id": "Application", "type": "application" }),
            serde_json::json!({ "id": "application", "type": "tenant" }),
            serde_json::json!({ "id": "application" }),
        ] {
            assert!(
                serde_json::from_value::<TenantClaim>(refused.clone()).is_err(),
                "{refused}"
            );
        }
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
        for informational in ["scope", "jti", "client_id", "permguard_attestation"] {
            assert!(!ENFORCED_CLAIMS.contains(&informational), "{informational}");
        }
    }
}
