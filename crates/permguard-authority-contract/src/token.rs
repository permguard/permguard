// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The token endpoint, `POST /authority/v1/token` (`req1-iam-community.md` Exchange a credential
//! for a token): the grant it serves and what it answers.

use serde::{Deserialize, Serialize};

use crate::claims::AuthorizationDetail;

/// The grant the token endpoint serves: with an access key and its secret, or with a certificate
/// or an X.509-SVID on the connection (`tls_client_auth`, RFC 8705). The metadata lists it in
/// `grant_types_supported`.
pub const CLIENT_CREDENTIALS: &str = "client_credentials";

/// What the token endpoint answers (RFC 6749, section 5.1), with the elements it granted (RFC 9396,
/// section 7). `Debug` never shows the token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAnswer {
    pub access_token: String,
    /// `DPoP` for a token bound by a proof (`cnf.jkt`), `Bearer` otherwise.
    pub token_type: String,
    pub expires_in: u64,
    /// The operations of every element, space separated: only their projection, for OAuth tools.
    pub scope: String,
    #[serde(default)]
    pub authorization_details: Vec<AuthorizationDetail>,
}

impl std::fmt::Debug for TokenAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAnswer")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn an_answer_round_trips_and_its_debug_never_shows_the_token() {
        let answer = TokenAnswer {
            access_token: "eyJhbGciOiJFZERTQSJ9.secret.signature".to_owned(),
            token_type: "DPoP".to_owned(),
            expires_in: 600,
            scope: "decision.evaluate".to_owned(),
            authorization_details: vec![AuthorizationDetail::scope(
                "plane/data/*",
                vec!["decision.evaluate".to_owned()],
            )],
        };
        let written = serde_json::to_string(&answer).expect("written");
        assert_eq!(
            serde_json::from_str::<TokenAnswer>(&written).expect("read"),
            answer
        );
        let shown = format!("{answer:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("DPoP"), "{shown}");
    }
}
