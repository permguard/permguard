// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The key sets' document, `GET /authority/v1/keys` (`req1-iam-community.md` Who the server is):
//! a JWK set (RFC 7517) whose `keys` are the `tokens` set, what an OAuth client verifies a token
//! with, beside two members of Permguard's own, the statements the Host identity signs:
//! `permguard_host`, the Host's presentation, and `permguard_key_sets`, each set's ring statement,
//! its keys and the binding the Host identity signed of their set at its epoch.
//!
//! The members are carried here as written, base64url; verifying them, the Host identity walked
//! and each binding checked, is the Plane's.

use serde::{Deserialize, Serialize};

/// The member holding the Host's presentation, base64url.
pub const HOST: &str = "permguard_host";
/// The member holding each set's ring statement, base64url, by purpose.
pub const KEY_SETS: &str = "permguard_key_sets";

/// The key sets' document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysDocument {
    /// The `tokens` key set, each key a JWK.
    pub keys: Vec<serde_json::Value>,
    /// The Host's presentation: its identity document, its successions and its first public key.
    pub permguard_host: String,
    pub permguard_key_sets: KeySetStatements,
}

/// Each key set's ring statement, by purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySetStatements {
    /// What access tokens and status lists are verified with.
    pub tokens: String,
    /// What the published document of the sources is verified with: a key that signs tokens never
    /// vouches for a server.
    pub trust: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn the_document_writes_its_members_under_their_contract_names() {
        let document = KeysDocument {
            keys: vec![serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": "AA" })],
            permguard_host: "aG9zdA".to_owned(),
            permguard_key_sets: KeySetStatements {
                tokens: "dG9rZW5z".to_owned(),
                trust: "dHJ1c3Q".to_owned(),
            },
        };
        let written = serde_json::to_value(&document).expect("written");
        assert_eq!(written[HOST], "aG9zdA");
        assert_eq!(written[KEY_SETS]["trust"], "dHJ1c3Q");
        assert_eq!(
            serde_json::from_value::<KeysDocument>(written).expect("read"),
            document
        );
    }
}
