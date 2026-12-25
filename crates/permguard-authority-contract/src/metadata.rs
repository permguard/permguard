// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The OAuth authorization server metadata, `GET /.well-known/oauth-authorization-server`
//! (RFC 8414; `req1-iam-community.md` The contract of an Authority Plane, DPoP): the grants it
//! serves, the client authentications, the DPoP algorithms and the element type it writes. A
//! member a reader does not know is ignored, as an unknown claim is.

use serde::{Deserialize, Serialize};

/// The RFC 8414 metadata, with Permguard's two members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// [`crate::token::CLIENT_CREDENTIALS`].
    pub grant_types_supported: Vec<String>,
    /// How a client proves itself at the token endpoint: `tls_client_auth`, and the methods a
    /// source kind declares; never a client secret.
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// RFC 8705: a token may be bound to the certificate that obtained it.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// [`crate::dpop::ALGORITHMS`].
    pub dpop_signing_alg_values_supported: Vec<String>,
    /// [`crate::claims::SCOPE_TYPE`].
    pub authorization_details_types_supported: Vec<String>,
    /// None: the token endpoint is the only one.
    pub response_types_supported: Vec<String>,
    /// The operations a token request may narrow to.
    pub scopes_supported: Vec<String>,
    /// The edition the Authority Plane serves.
    pub permguard_edition: String,
    /// Where its status lists are listed.
    pub permguard_status_lists: String,
}
