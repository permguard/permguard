// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens the Authority Plane issued, as the management API lists and revokes them: never a
//! token itself.

use serde::{Deserialize, Serialize};

use super::ManagementAnswer;
use crate::claims::AuthorizationDetail;

/// One token the Authority Plane issued; never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub jti: String,
    /// Its `sub`.
    pub subject: String,
    /// The tenant its `sub` names, when it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Its `aud`.
    pub audience: String,
    pub authorization_details: Vec<AuthorizationDetail>,
    /// The Identity Source that proved its credential, `<tenant>/<name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_source: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    /// `valid` or `invalid`.
    pub status: String,
    pub status_list: String,
    pub index: u64,
}

/// One page of tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenList {
    pub tokens: Vec<Token>,
    #[serde(default)]
    pub next_page_token: String,
}

/// What a token's revocation answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRevoked {
    pub answer: ManagementAnswer,
    pub token: Token,
}
