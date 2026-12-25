// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! DPoP, part of the runtime contract as Permguard's Authority Plane builds it
//! (`req1-iam-community.md` The contract of an Authority Plane, DPoP; RFC 9449): what a client
//! signs a proof with, and the one confirmation a token carries, `cnf.jkt` bound at `/token` or
//! `cnf.x5t#S256` on mTLS. The proof, its nonce and the `jti` cache are checked by every Plane.

use serde::{Deserialize, Serialize};

/// The `typ` of a DPoP proof (RFC 9449, section 4.2).
pub const PROOF_TYPE: &str = "dpop+jwt";

/// The signature algorithms a proof may use: asymmetric, as RFC 9449 requires. The metadata lists
/// them in `dpop_signing_alg_values_supported`.
pub const ALGORITHMS: [&str; 5] = ["ES256", "ES384", "EdDSA", "RS256", "PS256"];

/// The `token_type` of a token bound to a DPoP key (RFC 9449, section 5).
pub const DPOP: &str = "DPoP";

/// The `token_type` of a bearer token, or of one bound to a certificate (RFC 8705).
pub const BEARER: &str = "Bearer";

/// A token's `cnf`: the one key it is bound to. No token carries both members, and a bearer
/// carries no `cnf` at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationClaim {
    /// The RFC 7638 thumbprint of the key a DPoP proof proved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jkt: Option<String>,
    /// The SHA-256 thumbprint of the certificate that proved the caller on mTLS (RFC 8705).
    #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
}

impl ConfirmationClaim {
    /// Bound to the key a DPoP proof proved.
    pub fn key(jkt: impl Into<String>) -> Self {
        Self {
            jkt: Some(jkt.into()),
            x5t_s256: None,
        }
    }

    /// Bound to the certificate that proved the caller.
    pub fn certificate(x5t_s256: impl Into<String>) -> Self {
        Self {
            jkt: None,
            x5t_s256: Some(x5t_s256.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_confirmation_writes_its_one_member() {
        assert_eq!(
            serde_json::to_value(ConfirmationClaim::key("abc")).expect("written"),
            serde_json::json!({ "jkt": "abc" })
        );
        assert_eq!(
            serde_json::to_value(ConfirmationClaim::certificate("def")).expect("written"),
            serde_json::json!({ "x5t#S256": "def" })
        );
        let read: ConfirmationClaim =
            serde_json::from_value(serde_json::json!({ "x5t#S256": "def" })).expect("read");
        assert_eq!(read, ConfirmationClaim::certificate("def"));
    }
}
