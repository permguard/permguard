// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's runtime level, what every Plane and client needs of it
//! (`req1-iam-community.md` The contract of an Authority Plane): the OAuth metadata, `/keys` and
//! `/token`, over REST and gRPC, the scheme of one URL deciding which (`https` or `grpcs`, `http`
//! or `grpc` on a loopback).
//!
//! Permguard keeps no secret of any identity: a token is asked with the credential the TLS options
//! present, and no answer carries a credential. The management level is `permguard-client`'s: no
//! server manages identities.

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use permguard_authority_contract::claims::AuthorizationDetail;
use permguard_authority_contract::metadata::AuthorizationServerMetadata;
#[cfg(feature = "http")]
use permguard_authority_contract::paths;
use permguard_authority_contract::token::{CLIENT_CREDENTIALS, JWT_BEARER, TokenAnswer};
#[cfg(feature = "grpc")]
use permguard_contracts::authority::v1 as proto;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::Endpoint;
use crate::failure::Failure;
#[cfg(feature = "grpc")]
use crate::grpc::GrpcChannel;
#[cfg(feature = "http")]
use crate::http::Client;
use crate::tls::TlsOptions;
#[cfg(feature = "http")]
use crate::token_source::usage;

/// What a token is asked with: the credential the TLS options present, `client_id` the Permguard
/// ID it proves, none when its Identity Source's rules map it, or an SVID's SPIFFE ID (RFC 8705);
/// or a JWT of an `oidc` source as a client assertion, with the DPoP proof the TLS options'
/// authorizer sends (RFC 7523, `private_key_jwt`).
#[derive(Clone, Default)]
pub struct TokenAsk {
    /// The Permguard ID the certificate proves, empty when it names none and the rules of its
    /// Identity Source map it; the SVID's SPIFFE ID. Sent only when not empty.
    pub client_id: String,
    /// Operations, space separated, narrowing what the identity's permissions give.
    pub scope: Option<String>,
    pub lifetime: Option<u64>,
    /// The destination's identifier (RFC 8707); the Authority Plane when `None`.
    pub resource: Option<String>,
    /// Elements of the scope type, as JSON (RFC 9396), narrowing what the permissions give.
    pub authorization_details: Option<String>,
    /// A JWT of an `oidc` source, sent as `client_assertion`; empty for any other credential.
    pub client_assertion: Zeroizing<String>,
}

impl std::fmt::Debug for TokenAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAsk")
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("lifetime", &self.lifetime)
            .field("resource", &self.resource)
            .field("assertion", &!self.client_assertion.is_empty())
            .finish_non_exhaustive()
    }
}

/// The runtime level every Authority Plane serves, what every Plane and client needs.
pub trait Authority {
    /// The RFC 8414 metadata: the issuer and what it serves.
    fn metadata(&self) -> Result<AuthorizationServerMetadata, Failure>;
    /// The `authority.tokens` key set.
    fn keys(&self) -> Result<serde_json::Value, Failure>;
    /// A token for one destination, for the credential the connection presents.
    fn issue_token(&self, ask: &TokenAsk) -> Result<TokenAnswer, Failure>;
}

/// The runtime level of the Authority Plane at `url`: REST for `https`/`http`, gRPC for
/// `grpcs`/`grpc`. The token endpoint is reached without the bearer the options carry: its proof
/// is the credential they present.
pub fn client(
    url: &str,
    tls: &TlsOptions,
    narrator: Box<dyn crate::narrate::Narrator>,
) -> Result<Box<dyn Authority + Send + Sync>, String> {
    let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
    if endpoint.is_grpc() {
        #[cfg(feature = "grpc")]
        return Ok(Box::new(GrpcAuthority(GrpcChannel::connect(
            url, tls, narrator,
        )?)));
        #[cfg(not(feature = "grpc"))]
        return Err(crate::transport::no_grpc(url));
    }
    #[cfg(feature = "http")]
    return Ok(Box::new(RestAuthority::new(endpoint, tls, narrator)?));
    #[cfg(not(feature = "http"))]
    return Err(crate::transport::no_http(url));
}

#[cfg(feature = "http")]
struct RestAuthority {
    client: Client,
    /// The TLS options without the bearer: the token endpoint's.
    bare: TlsOptions,
    endpoint: Endpoint,
}

#[cfg(feature = "http")]
impl RestAuthority {
    fn new(
        endpoint: Endpoint,
        tls: &TlsOptions,
        narrator: Box<dyn crate::narrate::Narrator>,
    ) -> Result<Self, String> {
        let client = Client::new(
            std::time::Duration::from_secs(30),
            tls.clone(),
            endpoint.is_tls(),
        )
        .map_err(|error| error.to_string())?
        .with_narrator(narrator);
        let mut bare = tls.clone();
        bare.token = None;
        Ok(Self {
            client,
            bare,
            endpoint,
        })
    }

    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<T, Failure> {
        crate::rest::call(&self.client, &self.endpoint, method, path, body)
    }
}

#[cfg(feature = "http")]
/// The token request as RFC 6749 encodes it, in the form: the credential's identifier, when it
/// names one, and what is asked; the credential itself is the certificate the connection presents.
fn token_form(ask: &TokenAsk) -> String {
    let form = crate::encode::value;
    let mut body = format!("grant_type={CLIENT_CREDENTIALS}");
    let given = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(form)
    };
    if let Some(scope) = given(&ask.scope) {
        body.push_str(&format!("&scope={scope}"));
    }
    if let Some(resource) = given(&ask.resource) {
        body.push_str(&format!("&resource={resource}"));
    }
    if let Some(details) = given(&ask.authorization_details) {
        body.push_str(&format!("&authorization_details={details}"));
    }
    if let Some(lifetime) = ask.lifetime {
        body.push_str(&format!("&requested_lifetime={lifetime}"));
    }
    if !ask.client_assertion.trim().is_empty() {
        body.push_str(&format!(
            "&client_assertion_type={}&client_assertion={}",
            form(JWT_BEARER),
            form(ask.client_assertion.trim())
        ));
    }
    if !ask.client_id.trim().is_empty() {
        body.push_str(&format!("&client_id={}", form(&ask.client_id)));
    }
    body
}

#[cfg(feature = "http")]
/// RFC 6749's refusal as a failure: the error and its description, never anything sent. A
/// refusal before the endpoint answers, in Permguard's envelope, keeps its code and message: an
/// Authority Plane not ready says why (`plane_not_ready`, `restore_not_reconciled`).
fn token_failure(status: u16, body: &[u8], ask: &TokenAsk) -> Failure {
    let parsed: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let error = parsed
        .as_ref()
        .and_then(|value| value["error"].as_str().or_else(|| value["code"].as_str()))
        .map_or_else(|| format!("http_{status}"), printable);
    let description = parsed
        .as_ref()
        .and_then(|value| {
            value["error_description"]
                .as_str()
                .or_else(|| value["message"].as_str())
        })
        .map(printable)
        .unwrap_or_default();
    Failure {
        class: match status {
            401 => "unauthenticated",
            400 | 403 => "validation",
            429 => "exhausted",
            _ => "unavailable",
        }
        .to_owned(),
        detail: refused_token(&error, &description, ask),
        reason: error,
        usage: false,
    }
}

/// At most 256 characters of `text`, without a control character.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(256).collect()
}

/// Why no token was issued, the error's code left to the failure's reason. `invalid_client`
/// never says which of its causes holds, so all are named, for the credential `ask` presented.
fn refused_token(error: &str, description: &str, ask: &TokenAsk) -> String {
    if error == permguard_core::codes::iam::INVALID_CLIENT {
        let client_id = &ask.client_id;
        if !ask.client_assertion.trim().is_empty() {
            return "the Authority Plane did not accept the JWT: a JWT is spent at the token \
                    endpoint once, so one already used is refused, as is one expired or of an \
                    issuer, audience or key the Authority Plane does not admit; replace it with a \
                    new one"
                .to_owned();
        }
        if client_id.trim().is_empty() {
            return "the Authority Plane did not accept the certificate: it chains to no active \
                    Identity Source whose rules map it to an identity that admits it, is outside \
                    its dates, or is revoked"
                .to_owned();
        }
        return format!(
            "the Authority Plane did not accept the credential of {client_id}: the certificate \
             chains to no active Identity Source its identity admits, is outside its dates, or is \
             revoked"
        );
    }
    if description.is_empty() {
        "the Authority Plane issued no token".to_owned()
    } else {
        format!("the Authority Plane issued no token: {description}")
    }
}

#[cfg(feature = "http")]
impl Authority for RestAuthority {
    fn metadata(&self) -> Result<AuthorizationServerMetadata, Failure> {
        self.call("GET", paths::METADATA, None)
    }

    fn keys(&self) -> Result<serde_json::Value, Failure> {
        self.call("GET", paths::KEYS, None)
    }

    fn issue_token(&self, ask: &TokenAsk) -> Result<TokenAnswer, Failure> {
        let body = token_form(ask);
        // The credential is the certificate the TLS options present, or the JWT the form carries.
        let client = Client::new(
            std::time::Duration::from_secs(30),
            self.bare.clone(),
            self.endpoint.is_tls(),
        )
        .map_err(|error| usage(error.to_string()))?;
        let answered = client
            .request_raw(
                &self.endpoint,
                "POST",
                paths::TOKEN,
                "application/x-www-form-urlencoded",
                Some(body.as_bytes()),
            )
            .map_err(|error| error.failure())?;
        if answered.status != 200 {
            return Err(token_failure(answered.status, &answered.body, ask));
        }
        serde_json::from_slice(&answered.body).map_err(|_| Failure {
            class: "unavailable".to_owned(),
            reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
            detail: "the Authority Plane answered something that is not a token answer".to_owned(),
            usage: false,
        })
    }
}

#[cfg(feature = "grpc")]
struct GrpcAuthority(GrpcChannel);

/// The token endpoint's own refusal, `error: description` as the plane writes it: its error is
/// the code, its description the sentence.
#[cfg(feature = "grpc")]
fn token_refused(status: &tonic::Status, ask: &TokenAsk) -> Failure {
    let (error, description) = status
        .message()
        .split_once(':')
        .unwrap_or((status.message(), ""));
    Failure {
        class: match status.code() {
            tonic::Code::Unauthenticated => "unauthenticated",
            tonic::Code::InvalidArgument | tonic::Code::PermissionDenied => "validation",
            tonic::Code::ResourceExhausted => "exhausted",
            _ => "unavailable",
        }
        .to_owned(),
        reason: printable(error),
        detail: refused_token(&printable(error), printable(description).trim(), ask),
        usage: false,
    }
}

#[cfg(feature = "grpc")]
/// An element of a grant, as the contract carries it.
pub fn authorization_detail(detail: proto::AuthorizationDetail) -> AuthorizationDetail {
    AuthorizationDetail {
        detail_type: detail.r#type,
        selector: detail.selector,
        actions: detail.actions,
    }
}

#[cfg(feature = "grpc")]
/// A document the Authority Plane answered as JSON in a field, read.
pub fn decoded<T: for<'de> Deserialize<'de>>(what: &str, text: &str) -> Result<T, Failure> {
    serde_json::from_str(text).map_err(|error| Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: format!("the {what} the Authority Plane answered does not read: {error}"),
        usage: false,
    })
}

#[cfg(feature = "grpc")]
impl GrpcAuthority {
    fn tokens_client(
        &self,
    ) -> proto::token_service_client::TokenServiceClient<crate::grpc::AuthChannel> {
        proto::token_service_client::TokenServiceClient::new(self.0.channel())
    }
}

#[cfg(feature = "grpc")]
impl Authority for GrpcAuthority {
    fn metadata(&self) -> Result<AuthorizationServerMetadata, Failure> {
        let mut client = self.tokens_client();
        let answer = self
            .0
            .run(
                "GetMetadata",
                client.get_metadata(proto::GetMetadataRequest {}),
            )
            .map_err(crate::grpc::failure_of)?;
        decoded("metadata", &answer.document_json)
    }

    fn keys(&self) -> Result<serde_json::Value, Failure> {
        let mut client = self.tokens_client();
        let answer = self
            .0
            .run("GetKeys", client.get_keys(proto::GetKeysRequest {}))
            .map_err(crate::grpc::failure_of)?;
        decoded("key set", &answer.jwks_json)
    }

    fn issue_token(&self, ask: &TokenAsk) -> Result<TokenAnswer, Failure> {
        let mut client = self.tokens_client();
        let answer = self
            .0
            .run(
                "IssueToken",
                client.issue_token(proto::IssueTokenRequest {
                    grant_type: CLIENT_CREDENTIALS.to_owned(),
                    client_id: ask.client_id.clone(),
                    scope: ask.scope.clone().unwrap_or_default(),
                    requested_lifetime: ask.lifetime,
                    resource: ask.resource.clone().unwrap_or_default(),
                    authorization_details: ask.authorization_details.clone().unwrap_or_default(),
                    client_assertion_type: if ask.client_assertion.trim().is_empty() {
                        String::new()
                    } else {
                        JWT_BEARER.to_owned()
                    },
                    client_assertion: ask.client_assertion.trim().to_owned(),
                }),
            )
            .map_err(|status| {
                // A failure the status names itself, a connection diagnosed as the operator's or
                // the world's or a refusal at the listener's gate, is read as every gRPC failure
                // is; only the token endpoint's own `error: description` is read as one
                // (BUG-0369), never a URL in a diagnosis cut at its colon.
                if status
                    .metadata()
                    .get(crate::grpc::GRPC_ERROR_CLASS)
                    .is_some()
                {
                    return crate::grpc::failure_of(status);
                }
                token_refused(&status, ask)
            })?;
        Ok(TokenAnswer {
            access_token: answer.access_token,
            token_type: answer.token_type,
            expires_in: answer.expires_in,
            scope: answer.scope,
            authorization_details: answer
                .authorization_details
                .into_iter()
                .map(authorization_detail)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-059: the token request carries the credential's identifier and what is asked, never a
    /// secret: the credential is the certificate the connection presents.
    #[test]
    fn the_token_form_names_the_credential_and_carries_no_secret() {
        let body = token_form(&TokenAsk {
            client_id: "permguard://acme.com/global/eu-west-1/platform/data-plane/dp".to_owned(),
            scope: Some("decision.evaluate event.submit".to_owned()),
            lifetime: Some(600),
            resource: Some(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/dp".to_owned(),
            ),
            authorization_details: None,
            client_assertion: Default::default(),
        });
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("scope=decision.evaluate"));
        assert!(body.contains("requested_lifetime=600"));
        assert!(body.contains("resource=permguard"));
        assert!(body.contains("client_id=permguard"), "{body}");
        assert!(!body.contains("secret"), "{body}");
        // A certificate an external PKI names by its own names sends no `client_id`.
        let unnamed = token_form(&TokenAsk {
            resource: Some(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/dp".to_owned(),
            ),
            ..TokenAsk::default()
        });
        assert!(!unnamed.contains("client_id"), "{unnamed}");
        let failure = token_failure(
            401,
            br#"{"error":"invalid_client","error_description":"x"}"#,
            &TokenAsk::default(),
        );
        assert!(
            failure
                .detail
                .starts_with("the Authority Plane did not accept the certificate: it chains"),
            "{}",
            failure.detail
        );
        let workload = TokenAsk {
            client_id: "permguard://acme.com/global/eu-west-1/platform/data-plane/dp".to_owned(),
            ..TokenAsk::default()
        };
        let failure = token_failure(
            401,
            br#"{"error":"invalid_client","error_description":"x"}"#,
            &workload,
        );
        assert_eq!(failure.reason, "invalid_client");
        assert_eq!(failure.class, "unauthenticated");
        assert!(
            failure.detail.contains("the credential of permguard://"),
            "{}",
            failure.detail
        );
        let failure = token_failure(
            400,
            br#"{"error":"invalid_target","error_description":"not a destination"}"#,
            &workload,
        );
        assert_eq!(failure.reason, "invalid_target");
        assert_eq!(
            failure.detail,
            "the Authority Plane issued no token: not a destination"
        );
        // An Authority Plane restored and not yet reconciled refuses before its endpoint answers.
        let failure = token_failure(
            503,
            br#"{"class":"unavailable","code":"restore_not_reconciled","message":"restored"}"#,
            &workload,
        );
        assert_eq!(failure.reason, "restore_not_reconciled");
        assert_eq!(failure.class, "unavailable");
        assert_eq!(
            failure.detail,
            "the Authority Plane issued no token: restored"
        );
    }
}
