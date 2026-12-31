// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An access token as whoever holds it reads it, and the digests a DPoP proof names (RFC 9449).
//!
//! Nothing here verifies: what a token says of itself decides nothing. A Plane verifies it, in the
//! Host's `authz::access_tokens`, before it answers by it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_objects::crypto::thumbprint::JwkMembers;
use sha2::{Digest as _, Sha256};

/// The most bytes an access token takes, checked before it is split.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;

/// Whether `token` reads as a compact JWS whose header says `at+jwt`.
pub fn is_access_token(token: &str) -> bool {
    token.len() <= MAX_TOKEN_BYTES
        && token
            .split('.')
            .next()
            .and_then(|header| URL_SAFE_NO_PAD.decode(header).ok())
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|header| header.get("typ")?.as_str().map(str::to_owned))
            .is_some_and(|typ| typ == permguard_core::domains::jwt::ACCESS_TOKEN)
}

/// The claims a token carries, read without verifying anything: what a client shows of the token
/// it holds, never what a Plane decides by. `None` for anything that is not a compact JWS of at
/// most [`MAX_TOKEN_BYTES`] whose payload is an object.
pub fn claims_of(token: &str) -> Option<serde_json::Value> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let payload = token.trim().split('.').nth(1)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims.is_object().then_some(claims)
}

/// The `kid` a token's header names, read without verifying anything: what tells a Host that the
/// Authority Plane rotated to a key it does not hold yet.
pub fn key_id_of(token: &str) -> Option<String> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let header = token.split('.').next()?;
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    header.get("kid")?.as_str().map(str::to_owned)
}

/// The thumbprint (RFC 7638) of a public `jwk`: the SHA-256 of its required members, in that
/// order and with no spaces, in unpadded base64url. `None` for a key of no type this module reads.
pub fn thumbprint(jwk: &serde_json::Value) -> Option<String> {
    JwkMembers::of(jwk).map(|members| members.thumbprint())
}

/// The SHA-256 of an access token, as a proof's `ath` carries it.
pub fn token_hash(access_token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn token(header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let part = |value: &serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2lnbmF0dXJl", part(header), part(claims))
    }

    #[test]
    fn a_token_is_read_by_its_header_and_its_claims_and_nothing_else_is_one() {
        let access = token(
            &json!({"typ": "at+jwt", "kid": "authority.tokens:k1"}),
            &json!({"sub": "orders"}),
        );
        assert!(is_access_token(&access));
        assert_eq!(claims_of(&access), Some(json!({"sub": "orders"})));
        assert_eq!(key_id_of(&access).as_deref(), Some("authority.tokens:k1"));

        let other = token(&json!({"typ": "JWT"}), &json!(["not", "an", "object"]));
        assert!(!is_access_token(&other));
        assert_eq!(claims_of(&other), None);
        assert_eq!(key_id_of(&other), None);

        // Past its bound a token is not split at all.
        let long = format!("{access}{}", "x".repeat(MAX_TOKEN_BYTES));
        assert!(!is_access_token(&long));
        assert_eq!(claims_of(&long), None);
        assert_eq!(key_id_of(&long), None);
    }

    /// The vectors of RFC 7638, section 3.1, and of RFC 9449, section 7.1.
    #[test]
    fn a_key_and_a_token_have_the_digests_their_rfcs_give() {
        let rsa = json!({
            "kty": "RSA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        });
        assert_eq!(
            thumbprint(&rsa).as_deref(),
            Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
        assert_eq!(
            token_hash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
            "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
        );
    }
}
