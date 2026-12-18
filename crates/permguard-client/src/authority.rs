// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane, as a client sees it (`req1-iam-community.md` Authority Plane): the service
//! accounts of each tenant and their access keys, the tokens it issued, the trusted authorities,
//! and the token endpoint; one facade over REST and gRPC, the scheme of one URL deciding which
//! (`https` or `grpcs`, `http` or `grpc` on a loopback).
//!
//! The answers are the same views whichever transport carried them, and a refusal the same
//! `{class, code, message}`. A secret key is answered once, by the call that made it, and never
//! printed by `Debug`.

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[cfg(feature = "grpc")]
use crate::authority_v1 as proto;
use crate::endpoint::Endpoint;
use crate::failure::Failure;
#[cfg(feature = "grpc")]
use crate::grpc::GrpcChannel;
#[cfg(feature = "http")]
use crate::http::Client;
use crate::tls::TlsOptions;

/// The token endpoint's path.
pub const TOKEN_PATH: &str = "/authority/v1/token";

/// One element of a token's `authorization_details` (RFC 9396): a selector and its operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDetail {
    #[serde(rename = "type")]
    pub detail_type: String,
    pub selector: String,
    pub actions: Vec<String>,
}

/// One access key; never its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessKey {
    pub access_key: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    pub status: String,
}

/// One service account, of one tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub tenant: String,
    pub name: String,
    /// The `sub` of its tokens.
    pub identifier: String,
    pub description: String,
    pub status: String,
    pub keys: Vec<AccessKey>,
    pub administrator: bool,
    pub created_at: String,
    pub updated_at: String,
    pub revision: u64,
}

/// One token the Authority Plane issued; never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub jti: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub access_key: String,
    pub audience: String,
    pub authorization_details: Vec<AuthorizationDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub status: String,
    pub status_list: String,
    pub index: u64,
}

/// One page of service accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountList {
    pub accounts: Vec<ServiceAccount>,
    /// Empty on the last page.
    #[serde(default)]
    pub next_page_token: String,
}

/// What a change of a service account answers: how far it went, and the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAnswer {
    pub answer: ManagementAnswer,
    pub account: ServiceAccount,
}

/// One page of an account's access keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyList {
    pub keys: Vec<AccessKey>,
    #[serde(default)]
    pub next_page_token: String,
}

/// One page of tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenList {
    pub tokens: Vec<Token>,
    #[serde(default)]
    pub next_page_token: String,
}

/// A key made: the secret once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCreated {
    pub answer: ManagementAnswer,
    pub key: AccessKey,
    pub secret_key: String,
}

impl std::fmt::Debug for KeyCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCreated")
            .field("answer", &self.answer)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// What an account's deletion answers: what it revoked is in `answer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deleted {
    pub answer: ManagementAnswer,
    pub name: String,
}

/// What an access key's deletion answers: what it revoked is in `answer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyDeleted {
    pub answer: ManagementAnswer,
    pub access_key: String,
}

/// What a token's revocation answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRevoked {
    pub answer: ManagementAnswer,
    pub token: Token,
}

/// One approval of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproval {
    pub principal: String,
    pub approved_at: String,
    pub lapsed: bool,
}

/// A change `operations.dual_control` holds until a principal other than the one that asked it
/// approves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub plan_id: String,
    pub operation: String,
    pub approved_with: String,
    pub resource: String,
    pub target: String,
    pub request: serde_json::Value,
    pub principal: String,
    pub expires: String,
    pub approvals_required: u64,
    pub approvals: Vec<PlanApproval>,
    pub status: String,
}

/// A token, as the endpoint answers it, with the elements it carries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAnswer {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
    #[serde(default)]
    pub authorization_details: Vec<AuthorizationDetail>,
}

impl std::fmt::Debug for TokenAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAnswer")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// What a token is asked with: an access key and its secret key, or, with no secret, the
/// attestation the TLS options present, `client_id` the identifier it attests (RFC 8705).
#[derive(Clone, Default)]
pub struct TokenAsk {
    /// The access key, or the identifier the certificate attests.
    pub client_id: String,
    /// Empty for an attestation.
    pub secret_key: Zeroizing<String>,
    /// Operations, space separated, narrowing what the rights give.
    pub scope: Option<String>,
    pub lifetime: Option<u64>,
    /// The destination's identifier (RFC 8707); the Authority Plane when `None`.
    pub resource: Option<String>,
    /// Elements of the scope type, as JSON (RFC 9396), narrowing what the rights give.
    pub authorization_details: Option<String>,
}

impl std::fmt::Debug for TokenAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAsk")
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("lifetime", &self.lifetime)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// An authority's certificates, one PEM text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub pem: String,
}

/// An authority's CRL: a `url` the fetcher reads, or its `pem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

/// A SPIFFE trust domain's bundle endpoint (`req1-iam-community.md` Federation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub url: String,
    /// `https_web`, the default, or `https_spiffe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// With `https_spiffe`: the endpoint's SPIFFE ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_spiffe_id: Option<String>,
    /// With `https_spiffe`: the first bundle, handed over once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<String>,
    /// Seconds; 24 hours when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
}

/// One rule that maps a SPIFFE ID to an identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRule {
    pub spiffe: String,
    pub permguard: String,
}

/// One trusted authority, as the attestations API carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedAuthority {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// `x509` or `spiffe`.
    pub format: String,
    /// An `x509` authority's CA certificates, or a `spiffe` one's fixed root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Anchor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<Crl>,
    pub prefixes: Vec<String>,
    /// With `spiffe`: its trust domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// With `spiffe`: its bundle endpoint, unless a fixed root is its anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<Bundle>,
    /// With `spiffe`: the rules that map each SPIFFE ID to its identifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<MapRule>,
}

/// One page of authorities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityList {
    pub authorities: Vec<TrustedAuthority>,
    pub revision: u64,
    #[serde(default)]
    pub next_page_token: String,
}

/// One authority, with its owner's revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityGot {
    pub authority: TrustedAuthority,
    pub revision: u64,
}

/// What every change of a management API answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    pub state: String,
    pub revision: u64,
    pub tokens_revoked: u64,
    pub propagation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}

/// A prefix whose authority a change moves: `<owner>/<id>` before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixChange {
    pub prefix: String,
    pub before: String,
    pub after: String,
}

/// What a change of one authority answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityAnswer {
    pub answer: ManagementAnswer,
    pub authority: TrustedAuthority,
    pub prefixes: Vec<PrefixChange>,
}

/// One owner's authorities as `export` writes them and `apply` reads them: version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritiesDocument {
    pub version: u64,
    pub owner: String,
    pub revision: u64,
    pub authorities: Vec<TrustedAuthority>,
}

/// One authority an apply adds, changes or retires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityChange {
    pub id: String,
    pub action: String,
}

/// What an apply answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyAnswer {
    pub answer: ManagementAnswer,
    pub changes: Vec<AuthorityChange>,
    pub prefixes: Vec<PrefixChange>,
}

/// How an authority is changed: by whom it is owned, against which revision, and whether a
/// prefix taken away may pass to a shorter authority.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorityTerms {
    /// The tenant owning it; the platform when `None`.
    pub tenant: Option<String>,
    pub expected_revision: Option<u64>,
    pub allow_widen: bool,
    /// Under `operations.dual_control`, the plan another principal approved for the change.
    pub plan: Option<String>,
}

/// One destination of a rights entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsGrant {
    pub resource: String,
    pub scopes: Vec<String>,
}

/// One entry of the rights table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsEntry {
    pub identifier: String,
    pub grants: Vec<RightsGrant>,
}

/// One page of the rights table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsList {
    pub entries: Vec<RightsEntry>,
    pub revision: u64,
    #[serde(default)]
    pub next_page_token: String,
}

/// One entry, with its owner's revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsGot {
    pub entry: RightsEntry,
    pub revision: u64,
}

/// What `rights set` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSet {
    pub answer: ManagementAnswer,
    pub entry: RightsEntry,
}

/// One key a change adds, removes or changes toward one destination, before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsChange {
    pub action: String,
    pub identifier: String,
    pub resource: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    #[serde(default)]
    pub replaced_by: String,
}

/// What `rights delete` and `rights apply` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsAnswer {
    pub answer: ManagementAnswer,
    pub changes: Vec<RightsChange>,
}

/// An operation standing alone, and the built-in roles that give it alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRoles {
    pub operation: String,
    pub roles: Vec<String>,
}

/// Which entry and destination apply to an identifier, and what a token would carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explained {
    pub entry: String,
    pub destination: String,
    pub scopes: Vec<String>,
    pub authorization_details: Vec<AuthorizationDetail>,
    pub alternatives: Vec<OperationRoles>,
}

/// The rights table as `export` writes it and `apply` reads it: version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsDocument {
    pub version: u64,
    pub revision: u64,
    pub rights: Vec<RightsEntry>,
}

/// A built-in role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub name: String,
    pub operations: Vec<String>,
    pub class: String,
}

/// One page of the built-in roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleList {
    pub roles: Vec<Role>,
    #[serde(default)]
    pub next_page_token: String,
}

/// How a destination is set: against which revision, and for a moved Data Plane its barrier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantTerms {
    pub expected_revision: Option<u64>,
    /// `stopped` or `expired`.
    pub barrier: Option<String>,
    pub expire_after: Option<u64>,
    pub max_session: Option<u64>,
    /// With `stopped` under `operations.dual_control`, the plan another principal approved.
    pub plan: Option<String>,
}

/// Every call the Authority Plane answers.
pub trait Authority {
    /// The RFC 8414 metadata: the issuer, the edition and what it serves.
    fn metadata(&self) -> Result<serde_json::Value, Failure>;
    /// The `authority.tokens` key set.
    fn keys(&self) -> Result<serde_json::Value, Failure>;
    /// A token for one destination, for an access key or an attestation.
    fn issue_token(&self, ask: &TokenAsk) -> Result<TokenAnswer, Failure>;
    /// One page of one tenant's accounts, or of every tenant's the caller reads when `None`.
    fn service_accounts(
        &self,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<AccountList, Failure>;
    fn service_account(&self, tenant: &str, name: &str) -> Result<ServiceAccount, Failure>;
    fn create_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        description: &str,
    ) -> Result<AccountAnswer, Failure>;
    fn update_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        description: &str,
    ) -> Result<AccountAnswer, Failure>;
    fn delete_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
    ) -> Result<Deleted, Failure>;
    fn set_suspended(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        suspended: bool,
    ) -> Result<AccountAnswer, Failure>;
    fn access_keys(
        &self,
        tenant: &str,
        name: &str,
        page_token: Option<&str>,
    ) -> Result<KeyList, Failure>;
    fn create_access_key(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        expires_at: Option<&str>,
    ) -> Result<KeyCreated, Failure>;
    fn delete_access_key(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        access_key: &str,
    ) -> Result<KeyDeleted, Failure>;
    /// One page of one account's tokens, `(tenant, name)`, or of every token when `None`.
    fn tokens(
        &self,
        account: Option<(&str, &str)>,
        status: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Failure>;
    fn revoke_token(&self, idempotency_key: &str, jti: &str) -> Result<TokenRevoked, Failure>;
    /// A plan of a change under `operations.dual_control`.
    fn plan(&self, id: &str) -> Result<Plan, Failure>;
    /// Approves a plan: the caller is another principal than its planner.
    fn approve_plan(&self, idempotency_key: &str, id: &str) -> Result<Plan, Failure>;
    /// One page of one owner's authorities, or every owner's for a platform caller naming none.
    fn authorities(
        &self,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<AuthorityList, Failure>;
    fn authority(&self, id: &str, tenant: Option<&str>) -> Result<AuthorityGot, Failure>;
    fn set_authority(
        &self,
        idempotency_key: &str,
        authority: &TrustedAuthority,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure>;
    /// Disables the authority, or enables it again.
    fn set_authority_state(
        &self,
        idempotency_key: &str,
        id: &str,
        enable: bool,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure>;
    fn retire_authority(
        &self,
        idempotency_key: &str,
        id: &str,
        release: bool,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure>;
    fn export_authorities(&self, tenant: Option<&str>) -> Result<AuthoritiesDocument, Failure>;
    fn apply_authorities(
        &self,
        idempotency_key: &str,
        document: &AuthoritiesDocument,
        terms: &AuthorityTerms,
        prune: bool,
        dry_run: bool,
    ) -> Result<ApplyAnswer, Failure>;
    /// One page of the rights table; `identifier` keeps the entries that match it.
    fn rights(
        &self,
        identifier: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<RightsList, Failure>;
    fn rights_entry(&self, identifier: &str) -> Result<RightsGot, Failure>;
    fn set_grant(
        &self,
        idempotency_key: &str,
        identifier: &str,
        resource: &str,
        scopes: &[String],
        terms: &GrantTerms,
    ) -> Result<GrantSet, Failure>;
    fn delete_grant(
        &self,
        idempotency_key: &str,
        identifier: &str,
        resource: Option<&str>,
        expected_revision: Option<u64>,
        allow_widen: bool,
    ) -> Result<RightsAnswer, Failure>;
    fn explain_right(&self, identifier: &str, resource: &str) -> Result<Explained, Failure>;
    fn export_rights(&self) -> Result<RightsDocument, Failure>;
    fn apply_rights(
        &self,
        idempotency_key: &str,
        document: &RightsDocument,
        prune: bool,
        dry_run: bool,
        allow_widen: bool,
    ) -> Result<RightsAnswer, Failure>;
    fn roles(&self, page_token: Option<&str>) -> Result<RoleList, Failure>;
    fn role(&self, name: &str) -> Result<Role, Failure>;
}

#[cfg(feature = "http")]
fn usage(detail: impl Into<String>) -> Failure {
    Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::client::USAGE.to_owned(),
        detail: detail.into(),
        usage: true,
    }
}

/// The client of the Authority Plane at `url`: REST for `https`/`http`, gRPC for
/// `grpcs`/`grpc`. A bearer the options carry is sent on every call but the token endpoint's.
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
    {
        let client = Client::new(
            std::time::Duration::from_secs(30),
            tls.clone(),
            endpoint.is_tls(),
        )
        .map_err(|error| error.to_string())?
        .with_narrator(narrator);
        // The token endpoint is reached without the bearer: its proof is the access key's, or the
        // attestation the options present.
        let mut bare = tls.clone();
        bare.token = None;
        Ok(Box::new(RestAuthority {
            client,
            bare,
            endpoint,
        }))
    }
    #[cfg(not(feature = "http"))]
    return Err(crate::transport::no_http(url));
}

#[cfg(feature = "http")]
/// A path segment: refused when it would change the path.
fn segment(text: &str) -> Result<String, Failure> {
    if text.is_empty() || text.contains(['/', '?', '#', '%']) || text.chars().any(char::is_control)
    {
        return Err(usage(format!("`{text}` is not a name")));
    }
    Ok(crate::encode::value(text))
}

#[cfg(feature = "http")]
fn json(body: &impl Serialize) -> Result<String, Failure> {
    serde_json::to_string(body).map_err(|error| usage(error.to_string()))
}

/// `path` asking the page after `page_token`, when one is given.
#[cfg(feature = "http")]
fn paged(mut path: String, page_token: Option<&str>) -> String {
    if let Some(page) = page_token.filter(|page| !page.is_empty()) {
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str(&format!("page_token={}", crate::encode::value(page)));
    }
    path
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
    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<T, Failure> {
        crate::rest::call(&self.client, &self.endpoint, method, path, body)
    }

    /// A change, under its idempotency key (`Idempotency-Key`), none when empty.
    fn change<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: &str,
        idempotency_key: &str,
    ) -> Result<T, Failure> {
        crate::rest::call_keyed(
            &self.client,
            &self.endpoint,
            method,
            path,
            Some(body),
            idempotency_key,
        )
    }

    /// The path of `tenant`'s account `name`, and what follows it.
    fn account_path(tenant: &str, name: &str, rest: &str) -> Result<String, Failure> {
        Ok(format!(
            "/authority/v1/tenants/{}/service-accounts/{}{rest}",
            segment(tenant)?,
            segment(name)?
        ))
    }
}

/// `?tenant=…` when one is named.
#[cfg(feature = "http")]
fn tenant_query(tenant: Option<&str>) -> String {
    tenant.map_or_else(String::new, |tenant| {
        format!("?tenant={}", crate::encode::value(tenant))
    })
}

#[cfg(feature = "http")]
/// The token request as RFC 6749 encodes it: an access key's proof in Basic, an attestation's
/// identifier in the form; the rest in the form. The second member is the Basic header, none for
/// an attestation.
fn token_form(ask: &TokenAsk) -> (String, Option<String>) {
    use base64::Engine as _;
    let form = crate::encode::value;
    let mut body = "grant_type=client_credentials".to_owned();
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
    if ask.secret_key.trim().is_empty() {
        body.push_str(&format!("&client_id={}", form(&ask.client_id)));
        return (body, None);
    }
    let pair = Zeroizing::new(format!(
        "{}:{}",
        form(&ask.client_id),
        form(ask.secret_key.trim())
    ));
    (
        body,
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
        )),
    )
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
        if ask.secret_key.trim().is_empty() {
            return format!(
                "the Authority Plane did not accept the attestation of {client_id}: the \
                 certificate does not chain to the one active authority of its identifier's \
                 longest prefix, is outside its dates, or is revoked"
            );
        }
        return format!(
            "the Authority Plane did not accept the access key {client_id}: its secret key does \
             not match, the key is unknown, expired or deleted, or its account is suspended"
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
    fn metadata(&self) -> Result<serde_json::Value, Failure> {
        self.call("GET", "/.well-known/oauth-authorization-server", None)
    }

    fn keys(&self) -> Result<serde_json::Value, Failure> {
        self.call("GET", "/authority/v1/keys", None)
    }

    fn issue_token(&self, ask: &TokenAsk) -> Result<TokenAnswer, Failure> {
        let (body, basic) = token_form(ask);
        // A secret key crosses verified TLS only; an attestation is the certificate the TLS
        // options present.
        let client = Client::new(
            std::time::Duration::from_secs(30),
            self.bare.clone(),
            self.endpoint.is_tls(),
        )
        .and_then(|client| match &basic {
            Some(basic) => client.with_authorization(basic, self.endpoint.is_tls()),
            None => Ok(client),
        })
        .map_err(|error| usage(error.to_string()))?;
        let answered = client
            .request_raw(
                &self.endpoint,
                "POST",
                TOKEN_PATH,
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

    fn service_accounts(
        &self,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<AccountList, Failure> {
        let path = match tenant {
            Some(tenant) => format!(
                "/authority/v1/tenants/{}/service-accounts",
                segment(tenant)?
            ),
            None => "/authority/v1/service-accounts".to_owned(),
        };
        self.call("GET", &paged(path, page_token), None)
    }

    fn service_account(&self, tenant: &str, name: &str) -> Result<ServiceAccount, Failure> {
        self.call("GET", &Self::account_path(tenant, name, "")?, None)
    }

    fn create_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        description: &str,
    ) -> Result<AccountAnswer, Failure> {
        let body = json(&serde_json::json!({
            "name": name, "description": description,
        }))?;
        self.change(
            "POST",
            &format!(
                "/authority/v1/tenants/{}/service-accounts",
                segment(tenant)?
            ),
            &body,
            idempotency_key,
        )
    }

    fn update_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        description: &str,
    ) -> Result<AccountAnswer, Failure> {
        let body = json(&serde_json::json!({
            "description": description,
        }))?;
        self.change(
            "PATCH",
            &Self::account_path(tenant, name, "")?,
            &body,
            idempotency_key,
        )
    }

    fn delete_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
    ) -> Result<Deleted, Failure> {
        let body = json(&serde_json::json!({}))?;
        self.change(
            "DELETE",
            &Self::account_path(tenant, name, "")?,
            &body,
            idempotency_key,
        )
    }

    fn set_suspended(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        suspended: bool,
    ) -> Result<AccountAnswer, Failure> {
        let body = json(&serde_json::json!({}))?;
        let verb = if suspended { "/suspend" } else { "/resume" };
        self.change(
            "POST",
            &Self::account_path(tenant, name, verb)?,
            &body,
            idempotency_key,
        )
    }

    fn access_keys(
        &self,
        tenant: &str,
        name: &str,
        page_token: Option<&str>,
    ) -> Result<KeyList, Failure> {
        self.call(
            "GET",
            &paged(Self::account_path(tenant, name, "/keys")?, page_token),
            None,
        )
    }

    fn create_access_key(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        expires_at: Option<&str>,
    ) -> Result<KeyCreated, Failure> {
        let body = json(&serde_json::json!({
            "expires_at": expires_at,
        }))?;
        self.change(
            "POST",
            &Self::account_path(tenant, name, "/keys")?,
            &body,
            idempotency_key,
        )
    }

    fn delete_access_key(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        access_key: &str,
    ) -> Result<KeyDeleted, Failure> {
        let body = json(&serde_json::json!({}))?;
        self.change(
            "DELETE",
            &Self::account_path(tenant, name, &format!("/keys/{}", segment(access_key)?))?,
            &body,
            idempotency_key,
        )
    }

    fn tokens(
        &self,
        account: Option<(&str, &str)>,
        status: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Failure> {
        let mut path = match account {
            Some((tenant, name)) => Self::account_path(tenant, name, "/tokens")?,
            None => "/authority/v1/tokens".to_owned(),
        };
        if let Some(status) = status {
            path.push_str(&format!("?status={}", crate::encode::value(status)));
        }
        self.call("GET", &paged(path, page_token), None)
    }

    fn revoke_token(&self, idempotency_key: &str, jti: &str) -> Result<TokenRevoked, Failure> {
        let body = json(&serde_json::json!({}))?;
        self.change(
            "POST",
            &format!("/authority/v1/tokens/{}/revoke", segment(jti)?),
            &body,
            idempotency_key,
        )
    }

    fn plan(&self, id: &str) -> Result<Plan, Failure> {
        self.call(
            "GET",
            &format!("/authority/v1/plans/{}", segment(id)?),
            None,
        )
    }

    fn approve_plan(&self, idempotency_key: &str, id: &str) -> Result<Plan, Failure> {
        /// The plan an approval answers, beside how far the approval went.
        #[derive(Deserialize)]
        struct Approved {
            plan: Plan,
        }
        let body = json(&serde_json::json!({}))?;
        self.change::<Approved>(
            "POST",
            &format!("/authority/v1/plans/{}:approve", segment(id)?),
            &body,
            idempotency_key,
        )
        .map(|approved| approved.plan)
    }

    fn authorities(
        &self,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<AuthorityList, Failure> {
        let mut query = Vec::new();
        if let Some(tenant) = tenant {
            query.push(format!("tenant={}", crate::encode::value(tenant)));
        }
        if let Some(page) = page_token.filter(|page| !page.is_empty()) {
            query.push(format!("page_token={}", crate::encode::value(page)));
        }
        let path = if query.is_empty() {
            "/authority/v1/attestations".to_owned()
        } else {
            format!("/authority/v1/attestations?{}", query.join("&"))
        };
        self.call("GET", &path, None)
    }

    fn authority(&self, id: &str, tenant: Option<&str>) -> Result<AuthorityGot, Failure> {
        self.call(
            "GET",
            &format!(
                "/authority/v1/attestations/{}{}",
                segment(id)?,
                tenant_query(tenant)
            ),
            None,
        )
    }

    fn set_authority(
        &self,
        idempotency_key: &str,
        authority: &TrustedAuthority,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure> {
        let body = json(&serde_json::json!({
            "authority": authority,
            "tenant": terms.tenant,
            "expected_revision": terms.expected_revision,
            "allow_widen": terms.allow_widen,
            "plan": terms.plan,
        }))?;
        self.change(
            "PUT",
            &format!("/authority/v1/attestations/{}", segment(&authority.id)?),
            &body,
            idempotency_key,
        )
    }

    fn set_authority_state(
        &self,
        idempotency_key: &str,
        id: &str,
        enable: bool,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure> {
        let body = json(&serde_json::json!({
            "tenant": terms.tenant,
            "expected_revision": terms.expected_revision,
            "plan": terms.plan,
        }))?;
        let action = if enable { "enable" } else { "disable" };
        self.change(
            "POST",
            &format!("/authority/v1/attestations/{}:{action}", segment(id)?),
            &body,
            idempotency_key,
        )
    }

    fn retire_authority(
        &self,
        idempotency_key: &str,
        id: &str,
        release: bool,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure> {
        let body = json(&serde_json::json!({
            "tenant": terms.tenant,
            "release": release,
            "allow_widen": terms.allow_widen,
            "expected_revision": terms.expected_revision,
            "plan": terms.plan,
        }))?;
        self.change(
            "POST",
            &format!("/authority/v1/attestations/{}:retire", segment(id)?),
            &body,
            idempotency_key,
        )
    }

    fn export_authorities(&self, tenant: Option<&str>) -> Result<AuthoritiesDocument, Failure> {
        self.call(
            "GET",
            &format!("/authority/v1/attestations:export{}", tenant_query(tenant)),
            None,
        )
    }

    fn apply_authorities(
        &self,
        idempotency_key: &str,
        document: &AuthoritiesDocument,
        terms: &AuthorityTerms,
        prune: bool,
        dry_run: bool,
    ) -> Result<ApplyAnswer, Failure> {
        let body = json(&serde_json::json!({
            "document": document,
            "tenant": terms.tenant,
            "prune": prune,
            "dry_run": dry_run,
            "allow_widen": terms.allow_widen,
            "plan": terms.plan,
        }))?;
        self.change(
            "POST",
            "/authority/v1/attestations:apply",
            &body,
            idempotency_key,
        )
    }

    fn rights(
        &self,
        identifier: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<RightsList, Failure> {
        let mut query = Vec::new();
        if let Some(identifier) = identifier.filter(|text| !text.is_empty()) {
            query.push(format!("identifier={}", crate::encode::value(identifier)));
        }
        if let Some(page) = page_token.filter(|page| !page.is_empty()) {
            query.push(format!("page_token={}", crate::encode::value(page)));
        }
        let path = if query.is_empty() {
            "/authority/v1/rights".to_owned()
        } else {
            format!("/authority/v1/rights?{}", query.join("&"))
        };
        self.call("GET", &path, None)
    }

    fn rights_entry(&self, identifier: &str) -> Result<RightsGot, Failure> {
        self.call(
            "GET",
            &format!(
                "/authority/v1/rights/entry?identifier={}",
                crate::encode::value(identifier)
            ),
            None,
        )
    }

    fn set_grant(
        &self,
        idempotency_key: &str,
        identifier: &str,
        resource: &str,
        scopes: &[String],
        terms: &GrantTerms,
    ) -> Result<GrantSet, Failure> {
        let body = json(&serde_json::json!({
            "identifier": identifier,
            "resource": resource,
            "scopes": scopes,
            "expected_revision": terms.expected_revision,
            "barrier": terms.barrier,
            "expire_after": terms.expire_after,
            "max_session": terms.max_session,
            "plan": terms.plan,
        }))?;
        self.change("PUT", "/authority/v1/rights/entry", &body, idempotency_key)
    }

    fn delete_grant(
        &self,
        idempotency_key: &str,
        identifier: &str,
        resource: Option<&str>,
        expected_revision: Option<u64>,
        allow_widen: bool,
    ) -> Result<RightsAnswer, Failure> {
        let mut query = vec![format!("identifier={}", crate::encode::value(identifier))];
        if let Some(resource) = resource {
            query.push(format!("resource={}", crate::encode::value(resource)));
        }
        if let Some(revision) = expected_revision {
            query.push(format!("expected_revision={revision}"));
        }
        if allow_widen {
            query.push("allow_widen=true".to_owned());
        }
        crate::rest::call_keyed(
            &self.client,
            &self.endpoint,
            "DELETE",
            &format!("/authority/v1/rights/entry?{}", query.join("&")),
            None,
            idempotency_key,
        )
    }

    fn explain_right(&self, identifier: &str, resource: &str) -> Result<Explained, Failure> {
        self.call(
            "GET",
            &format!(
                "/authority/v1/rights/explain?identifier={}&resource={}",
                crate::encode::value(identifier),
                crate::encode::value(resource)
            ),
            None,
        )
    }

    fn export_rights(&self) -> Result<RightsDocument, Failure> {
        self.call("GET", "/authority/v1/rights/export", None)
    }

    fn apply_rights(
        &self,
        idempotency_key: &str,
        document: &RightsDocument,
        prune: bool,
        dry_run: bool,
        allow_widen: bool,
    ) -> Result<RightsAnswer, Failure> {
        let body = json(&serde_json::json!({
            "document": document,
            "prune": prune,
            "dry_run": dry_run,
            "allow_widen": allow_widen,
        }))?;
        self.change("POST", "/authority/v1/rights/apply", &body, idempotency_key)
    }

    fn roles(&self, page_token: Option<&str>) -> Result<RoleList, Failure> {
        let path = match page_token.filter(|page| !page.is_empty()) {
            Some(page) => format!(
                "/authority/v1/roles?page_token={}",
                crate::encode::value(page)
            ),
            None => "/authority/v1/roles".to_owned(),
        };
        self.call("GET", &path, None)
    }

    fn role(&self, name: &str) -> Result<Role, Failure> {
        self.call(
            "GET",
            &format!("/authority/v1/roles/{}", segment(name)?),
            None,
        )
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
fn detail_in(detail: proto::AuthorizationDetail) -> AuthorizationDetail {
    AuthorizationDetail {
        detail_type: detail.r#type,
        selector: detail.selector,
        actions: detail.actions,
    }
}

#[cfg(feature = "grpc")]
fn key_in(key: proto::AccessKey) -> AccessKey {
    AccessKey {
        access_key: key.access_key,
        created_at: key.created_at,
        expires_at: key.expires_at,
        last_used_at: key.last_used_at,
        status: key.status,
    }
}

#[cfg(feature = "grpc")]
fn missing(what: &str) -> Failure {
    Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: format!("the Authority Plane answered no {what}"),
        usage: false,
    }
}

#[cfg(feature = "grpc")]
fn account_in(account: Option<proto::ServiceAccount>) -> Result<ServiceAccount, Failure> {
    let account = account.ok_or_else(|| missing("account"))?;
    Ok(ServiceAccount {
        tenant: account.tenant,
        name: account.name,
        identifier: account.identifier,
        description: account.description,
        status: account.status,
        keys: account.keys.into_iter().map(key_in).collect(),
        administrator: account.administrator,
        created_at: account.created_at,
        updated_at: account.updated_at,
        revision: account.revision,
    })
}

#[cfg(feature = "grpc")]
fn token_in(token: proto::TokenSummary) -> Token {
    let given = |text: String| (!text.is_empty()).then_some(text);
    Token {
        jti: token.jti,
        subject: token.subject,
        tenant: given(token.tenant),
        access_key: token.access_key,
        audience: token.audience,
        authorization_details: token
            .authorization_details
            .into_iter()
            .map(detail_in)
            .collect(),
        authority: given(token.authority),
        issued_at: token.issued_at,
        expires_at: token.expires_at,
        status: token.status,
        status_list: token.status_list,
        index: token.index,
    }
}

#[cfg(feature = "grpc")]
fn authority_in(authority: Option<proto::Authority>) -> Result<TrustedAuthority, Failure> {
    let authority = authority.ok_or_else(|| missing("authority"))?;
    let given = |text: String| (!text.is_empty()).then_some(text);
    Ok(TrustedAuthority {
        id: authority.id,
        owner: given(authority.owner),
        state: given(authority.state),
        format: authority.format,
        anchor: authority.anchor.map(|anchor| Anchor { pem: anchor.pem }),
        crl: authority.crl.map(|crl| Crl {
            url: crl.url,
            pem: crl.pem,
        }),
        prefixes: authority.prefixes,
        trust_domain: authority.trust_domain,
        bundle: authority.bundle.map(|bundle| Bundle {
            url: bundle.url,
            profile: given(bundle.profile),
            endpoint_spiffe_id: bundle.endpoint_spiffe_id,
            initial: bundle.initial,
            max_age: bundle.max_age,
        }),
        map: authority
            .mappings
            .into_iter()
            .map(|rule| MapRule {
                spiffe: rule.spiffe,
                permguard: rule.permguard,
            })
            .collect(),
    })
}

#[cfg(feature = "grpc")]
fn authority_out(authority: &TrustedAuthority) -> proto::Authority {
    proto::Authority {
        id: authority.id.clone(),
        owner: authority.owner.clone().unwrap_or_default(),
        state: authority.state.clone().unwrap_or_default(),
        format: authority.format.clone(),
        anchor: authority
            .anchor
            .as_ref()
            .map(|anchor| proto::AuthorityAnchor {
                pem: anchor.pem.clone(),
            }),
        crl: authority.crl.as_ref().map(|crl| proto::AuthorityCrl {
            url: crl.url.clone(),
            pem: crl.pem.clone(),
        }),
        trust_domain: authority.trust_domain.clone(),
        bundle: authority
            .bundle
            .as_ref()
            .map(|bundle| proto::AuthorityBundle {
                url: bundle.url.clone(),
                profile: bundle.profile.clone().unwrap_or_default(),
                endpoint_spiffe_id: bundle.endpoint_spiffe_id.clone(),
                initial: bundle.initial.clone(),
                max_age: bundle.max_age,
            }),
        prefixes: authority.prefixes.clone(),
        mappings: authority
            .map
            .iter()
            .map(|rule| proto::SpiffeMapping {
                spiffe: rule.spiffe.clone(),
                permguard: rule.permguard.clone(),
            })
            .collect(),
    }
}

#[cfg(feature = "grpc")]
fn answer_in(answer: Option<proto::ManagementAnswer>) -> Result<ManagementAnswer, Failure> {
    let answer = answer.ok_or_else(|| missing("answer"))?;
    Ok(ManagementAnswer {
        operation_id: answer.operation_id,
        state: answer.state,
        revision: answer.revision,
        tokens_revoked: answer.tokens_revoked,
        propagation: answer.propagation,
        bounded_at: answer.bounded_at,
        witnessed: answer.witnessed,
    })
}

#[cfg(feature = "grpc")]
fn prefixes_in(prefixes: Vec<proto::PrefixChange>) -> Vec<PrefixChange> {
    prefixes
        .into_iter()
        .map(|change| PrefixChange {
            prefix: change.prefix,
            before: change.before,
            after: change.after,
        })
        .collect()
}

#[cfg(feature = "grpc")]
fn authority_answer_in(answer: proto::AuthorityResponse) -> Result<AuthorityAnswer, Failure> {
    Ok(AuthorityAnswer {
        answer: answer_in(answer.answer)?,
        authority: authority_in(answer.authority)?,
        prefixes: prefixes_in(answer.prefixes),
    })
}

#[cfg(feature = "grpc")]
fn decoded(what: &str, text: &str) -> Result<serde_json::Value, Failure> {
    serde_json::from_str(text).map_err(|error| Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: format!("the {what} the Authority Plane answered is not JSON: {error}"),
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

    fn accounts_client(
        &self,
    ) -> proto::service_account_service_client::ServiceAccountServiceClient<crate::grpc::AuthChannel>
    {
        proto::service_account_service_client::ServiceAccountServiceClient::new(self.0.channel())
    }

    fn attestations_client(
        &self,
    ) -> proto::attestation_service_client::AttestationServiceClient<crate::grpc::AuthChannel> {
        proto::attestation_service_client::AttestationServiceClient::new(self.0.channel())
    }

    fn rights_client(
        &self,
    ) -> proto::rights_service_client::RightsServiceClient<crate::grpc::AuthChannel> {
        proto::rights_service_client::RightsServiceClient::new(self.0.channel())
    }

    fn roles_client(
        &self,
    ) -> proto::roles_service_client::RolesServiceClient<crate::grpc::AuthChannel> {
        proto::roles_service_client::RolesServiceClient::new(self.0.channel())
    }

    fn account(
        &self,
        rpc: &str,
        future: impl std::future::Future<
            Output = Result<tonic::Response<proto::ServiceAccountResponse>, tonic::Status>,
        >,
    ) -> Result<AccountAnswer, Failure> {
        let answer = self.0.run(rpc, future).map_err(crate::grpc::failure_of)?;
        Ok(AccountAnswer {
            answer: answer_in(answer.answer)?,
            account: account_in(answer.account)?,
        })
    }

    fn plans_client(
        &self,
    ) -> proto::plan_service_client::PlanServiceClient<crate::grpc::AuthChannel> {
        proto::plan_service_client::PlanServiceClient::new(self.0.channel())
    }

    fn authority_change(
        &self,
        rpc: &str,
        future: impl std::future::Future<
            Output = Result<tonic::Response<proto::AuthorityResponse>, tonic::Status>,
        >,
    ) -> Result<AuthorityAnswer, Failure> {
        authority_answer_in(self.0.run(rpc, future).map_err(crate::grpc::failure_of)?)
    }
}

#[cfg(feature = "grpc")]
impl Authority for GrpcAuthority {
    fn metadata(&self) -> Result<serde_json::Value, Failure> {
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
                    grant_type: "client_credentials".to_owned(),
                    client_id: ask.client_id.clone(),
                    client_secret: ask.secret_key.trim().to_owned(),
                    scope: ask.scope.clone().unwrap_or_default(),
                    requested_lifetime: ask.lifetime,
                    resource: ask.resource.clone().unwrap_or_default(),
                    authorization_details: ask.authorization_details.clone().unwrap_or_default(),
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
                .map(detail_in)
                .collect(),
        })
    }

    fn service_accounts(
        &self,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<AccountList, Failure> {
        let mut client = self.accounts_client();
        let answer = self
            .0
            .run(
                "ListServiceAccounts",
                client.list_service_accounts(proto::ListServiceAccountsRequest {
                    tenant: tenant.unwrap_or_default().to_owned(),
                    page_size: 0,
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(AccountList {
            accounts: answer
                .accounts
                .into_iter()
                .map(|account| account_in(Some(account)))
                .collect::<Result<_, _>>()?,
            next_page_token: answer.next_page_token,
        })
    }

    fn service_account(&self, tenant: &str, name: &str) -> Result<ServiceAccount, Failure> {
        let mut client = self.accounts_client();
        let answer = self
            .0
            .run(
                "GetServiceAccount",
                client.get_service_account(proto::GetServiceAccountRequest {
                    tenant: tenant.to_owned(),
                    name: name.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        account_in(answer.account)
    }

    fn create_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        description: &str,
    ) -> Result<AccountAnswer, Failure> {
        let mut client = self.accounts_client();
        self.account(
            "CreateServiceAccount",
            client.create_service_account(proto::CreateServiceAccountRequest {
                idempotency_key: idempotency_key.to_owned(),
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                description: description.to_owned(),
            }),
        )
    }

    fn update_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        description: &str,
    ) -> Result<AccountAnswer, Failure> {
        let mut client = self.accounts_client();
        self.account(
            "UpdateServiceAccount",
            client.update_service_account(proto::UpdateServiceAccountRequest {
                idempotency_key: idempotency_key.to_owned(),
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                description: description.to_owned(),
                expected_revision: None,
            }),
        )
    }

    fn delete_service_account(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
    ) -> Result<Deleted, Failure> {
        let mut client = self.accounts_client();
        let answer = self
            .0
            .run(
                "DeleteServiceAccount",
                client.delete_service_account(proto::DeleteServiceAccountRequest {
                    idempotency_key: idempotency_key.to_owned(),
                    tenant: tenant.to_owned(),
                    name: name.to_owned(),
                    expected_revision: None,
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(Deleted {
            answer: answer_in(answer.answer)?,
            name: answer.name,
        })
    }

    fn set_suspended(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        suspended: bool,
    ) -> Result<AccountAnswer, Failure> {
        let mut client = self.accounts_client();
        let request = proto::ServiceAccountStatusRequest {
            idempotency_key: idempotency_key.to_owned(),
            tenant: tenant.to_owned(),
            name: name.to_owned(),
            expected_revision: None,
        };
        if suspended {
            self.account(
                "SuspendServiceAccount",
                client.suspend_service_account(request),
            )
        } else {
            self.account(
                "ResumeServiceAccount",
                client.resume_service_account(request),
            )
        }
    }

    fn access_keys(
        &self,
        tenant: &str,
        name: &str,
        page_token: Option<&str>,
    ) -> Result<KeyList, Failure> {
        let mut client = self.accounts_client();
        self.0
            .run(
                "ListAccessKeys",
                client.list_access_keys(proto::ListAccessKeysRequest {
                    tenant: tenant.to_owned(),
                    name: name.to_owned(),
                    page_size: 0,
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map(|answer| KeyList {
                keys: answer.keys.into_iter().map(key_in).collect(),
                next_page_token: answer.next_page_token,
            })
            .map_err(crate::grpc::failure_of)
    }

    fn create_access_key(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        expires_at: Option<&str>,
    ) -> Result<KeyCreated, Failure> {
        let mut client = self.accounts_client();
        let answer = self
            .0
            .run(
                "CreateAccessKey",
                client.create_access_key(proto::CreateAccessKeyRequest {
                    idempotency_key: idempotency_key.to_owned(),
                    tenant: tenant.to_owned(),
                    name: name.to_owned(),
                    expires_at: expires_at.map(str::to_owned),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        let key = answer.key.map(key_in).ok_or_else(|| missing("key"))?;
        Ok(KeyCreated {
            answer: answer_in(answer.answer)?,
            key,
            secret_key: answer.secret_key,
        })
    }

    fn delete_access_key(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        access_key: &str,
    ) -> Result<KeyDeleted, Failure> {
        let mut client = self.accounts_client();
        let answer = self
            .0
            .run(
                "DeleteAccessKey",
                client.delete_access_key(proto::DeleteAccessKeyRequest {
                    idempotency_key: idempotency_key.to_owned(),
                    tenant: tenant.to_owned(),
                    name: name.to_owned(),
                    access_key: access_key.to_owned(),
                    expected_revision: None,
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(KeyDeleted {
            answer: answer_in(answer.answer)?,
            access_key: answer.access_key,
        })
    }

    fn tokens(
        &self,
        account: Option<(&str, &str)>,
        status: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Failure> {
        let mut client = self.tokens_client();
        let (tenant, name) = account.unwrap_or_default();
        self.0
            .run(
                "ListTokens",
                client.list_tokens(proto::ListTokensRequest {
                    account: name.to_owned(),
                    status: status.unwrap_or_default().to_owned(),
                    tenant: tenant.to_owned(),
                    page_size: 0,
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map(|answer| TokenList {
                tokens: answer.tokens.into_iter().map(token_in).collect(),
                next_page_token: answer.next_page_token,
            })
            .map_err(crate::grpc::failure_of)
    }

    fn plan(&self, id: &str) -> Result<Plan, Failure> {
        let mut client = self.plans_client();
        let answer = self
            .0
            .run(
                "GetPlan",
                client.get_plan(proto::GetPlanRequest {
                    plan_id: id.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        plan_in(answer.plan)
    }

    fn approve_plan(&self, idempotency_key: &str, id: &str) -> Result<Plan, Failure> {
        let mut client = self.plans_client();
        let answer = self
            .0
            .run(
                "ApprovePlan",
                client.approve_plan(proto::ApprovePlanRequest {
                    idempotency_key: idempotency_key.to_owned(),
                    plan_id: id.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        plan_in(answer.plan)
    }

    fn revoke_token(&self, idempotency_key: &str, jti: &str) -> Result<TokenRevoked, Failure> {
        let mut client = self.tokens_client();
        let answer = self
            .0
            .run(
                "RevokeToken",
                client.revoke_token(proto::RevokeTokenRequest {
                    jti: jti.to_owned(),
                    idempotency_key: idempotency_key.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(TokenRevoked {
            answer: answer_in(answer.answer)?,
            token: answer.token.map(token_in).ok_or_else(|| missing("token"))?,
        })
    }

    fn authorities(
        &self,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<AuthorityList, Failure> {
        let mut client = self.attestations_client();
        let answer = self
            .0
            .run(
                "ListAuthorities",
                client.list_authorities(proto::ListAuthoritiesRequest {
                    tenant: tenant.unwrap_or_default().to_owned(),
                    page_size: 0,
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(AuthorityList {
            authorities: answer
                .authorities
                .into_iter()
                .map(|authority| authority_in(Some(authority)))
                .collect::<Result<_, _>>()?,
            revision: answer.revision,
            next_page_token: answer.next_page_token,
        })
    }

    fn authority(&self, id: &str, tenant: Option<&str>) -> Result<AuthorityGot, Failure> {
        let mut client = self.attestations_client();
        let answer = self
            .0
            .run(
                "GetAuthority",
                client.get_authority(proto::GetAuthorityRequest {
                    id: id.to_owned(),
                    tenant: tenant.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(AuthorityGot {
            authority: authority_in(answer.authority)?,
            revision: answer.revision,
        })
    }

    fn set_authority(
        &self,
        idempotency_key: &str,
        authority: &TrustedAuthority,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure> {
        let mut client = self.attestations_client();
        self.authority_change(
            "SetAuthority",
            client.set_authority(proto::SetAuthorityRequest {
                id: authority.id.clone(),
                authority: Some(authority_out(authority)),
                tenant: terms.tenant.clone().unwrap_or_default(),
                expected_revision: terms.expected_revision,
                allow_widen: terms.allow_widen,
                idempotency_key: idempotency_key.to_owned(),
                plan: terms.plan.clone().unwrap_or_default(),
            }),
        )
    }

    fn set_authority_state(
        &self,
        idempotency_key: &str,
        id: &str,
        enable: bool,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure> {
        let mut client = self.attestations_client();
        let request = proto::AuthorityStateRequest {
            id: id.to_owned(),
            tenant: terms.tenant.clone().unwrap_or_default(),
            expected_revision: terms.expected_revision,
            idempotency_key: idempotency_key.to_owned(),
            plan: terms.plan.clone().unwrap_or_default(),
        };
        if enable {
            self.authority_change("EnableAuthority", client.enable_authority(request))
        } else {
            self.authority_change("DisableAuthority", client.disable_authority(request))
        }
    }

    fn retire_authority(
        &self,
        idempotency_key: &str,
        id: &str,
        release: bool,
        terms: &AuthorityTerms,
    ) -> Result<AuthorityAnswer, Failure> {
        let mut client = self.attestations_client();
        self.authority_change(
            "RetireAuthority",
            client.retire_authority(proto::RetireAuthorityRequest {
                id: id.to_owned(),
                tenant: terms.tenant.clone().unwrap_or_default(),
                release,
                allow_widen: terms.allow_widen,
                expected_revision: terms.expected_revision,
                idempotency_key: idempotency_key.to_owned(),
                plan: terms.plan.clone().unwrap_or_default(),
            }),
        )
    }

    fn export_authorities(&self, tenant: Option<&str>) -> Result<AuthoritiesDocument, Failure> {
        let mut client = self.attestations_client();
        let answer = self
            .0
            .run(
                "ExportAuthorities",
                client.export_authorities(proto::ExportAuthoritiesRequest {
                    tenant: tenant.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(AuthoritiesDocument {
            version: answer.version,
            owner: answer.owner,
            revision: answer.revision,
            authorities: answer
                .authorities
                .into_iter()
                .map(|authority| authority_in(Some(authority)))
                .collect::<Result<_, _>>()?,
        })
    }

    fn apply_authorities(
        &self,
        idempotency_key: &str,
        document: &AuthoritiesDocument,
        terms: &AuthorityTerms,
        prune: bool,
        dry_run: bool,
    ) -> Result<ApplyAnswer, Failure> {
        let mut client = self.attestations_client();
        let answer = self
            .0
            .run(
                "ApplyAuthorities",
                client.apply_authorities(proto::ApplyAuthoritiesRequest {
                    document: Some(proto::AuthoritiesDocument {
                        version: document.version,
                        owner: document.owner.clone(),
                        revision: document.revision,
                        authorities: document.authorities.iter().map(authority_out).collect(),
                    }),
                    tenant: terms.tenant.clone().unwrap_or_default(),
                    prune,
                    dry_run,
                    allow_widen: terms.allow_widen,
                    idempotency_key: idempotency_key.to_owned(),
                    plan: terms.plan.clone().unwrap_or_default(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(ApplyAnswer {
            answer: answer_in(answer.answer)?,
            changes: answer
                .changes
                .into_iter()
                .map(|change| AuthorityChange {
                    id: change.id,
                    action: change.action,
                })
                .collect(),
            prefixes: prefixes_in(answer.prefixes),
        })
    }

    fn rights(
        &self,
        identifier: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<RightsList, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "ListRights",
                client.list_rights(proto::ListRightsRequest {
                    identifier: identifier.unwrap_or_default().to_owned(),
                    page_size: 0,
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(RightsList {
            entries: answer.entries.into_iter().map(entry_in).collect(),
            revision: answer.revision,
            next_page_token: answer.next_page_token,
        })
    }

    fn rights_entry(&self, identifier: &str) -> Result<RightsGot, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "GetRights",
                client.get_rights(proto::GetRightsRequest {
                    identifier: identifier.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(RightsGot {
            entry: entry_in(answer.entry.ok_or_else(|| missing("entry"))?),
            revision: answer.revision,
        })
    }

    fn set_grant(
        &self,
        idempotency_key: &str,
        identifier: &str,
        resource: &str,
        scopes: &[String],
        terms: &GrantTerms,
    ) -> Result<GrantSet, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "SetGrant",
                client.set_grant(proto::SetGrantRequest {
                    identifier: identifier.to_owned(),
                    resource: resource.to_owned(),
                    scopes: scopes.to_vec(),
                    expected_revision: terms.expected_revision,
                    barrier: terms.barrier.clone(),
                    expire_after: terms.expire_after,
                    max_session: terms.max_session,
                    idempotency_key: idempotency_key.to_owned(),
                    plan: terms.plan.clone().unwrap_or_default(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(GrantSet {
            answer: answer_in(answer.answer)?,
            entry: entry_in(answer.entry.ok_or_else(|| missing("entry"))?),
        })
    }

    fn delete_grant(
        &self,
        idempotency_key: &str,
        identifier: &str,
        resource: Option<&str>,
        expected_revision: Option<u64>,
        allow_widen: bool,
    ) -> Result<RightsAnswer, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "DeleteGrant",
                client.delete_grant(proto::DeleteGrantRequest {
                    identifier: identifier.to_owned(),
                    resource: resource.map(str::to_owned),
                    expected_revision,
                    allow_widen,
                    idempotency_key: idempotency_key.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(RightsAnswer {
            answer: answer_in(answer.answer)?,
            changes: answer.changes.into_iter().map(change_in).collect(),
        })
    }

    fn explain_right(&self, identifier: &str, resource: &str) -> Result<Explained, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "ExplainRight",
                client.explain_right(proto::ExplainRightRequest {
                    identifier: identifier.to_owned(),
                    resource: resource.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(Explained {
            entry: answer.entry,
            destination: answer.destination,
            scopes: answer.scopes,
            authorization_details: answer
                .authorization_details
                .into_iter()
                .map(detail_in)
                .collect(),
            alternatives: answer
                .alternatives
                .into_iter()
                .map(|alternative| OperationRoles {
                    operation: alternative.operation,
                    roles: alternative.roles,
                })
                .collect(),
        })
    }

    fn export_rights(&self) -> Result<RightsDocument, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "ExportRights",
                client.export_rights(proto::ExportRightsRequest {}),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(RightsDocument {
            version: answer.version,
            revision: answer.revision,
            rights: answer.rights.into_iter().map(entry_in).collect(),
        })
    }

    fn apply_rights(
        &self,
        idempotency_key: &str,
        document: &RightsDocument,
        prune: bool,
        dry_run: bool,
        allow_widen: bool,
    ) -> Result<RightsAnswer, Failure> {
        let mut client = self.rights_client();
        let answer = self
            .0
            .run(
                "ApplyRights",
                client.apply_rights(proto::ApplyRightsRequest {
                    document: Some(proto::RightsDocument {
                        version: document.version,
                        revision: document.revision,
                        rights: document.rights.iter().map(entry_out).collect(),
                    }),
                    prune,
                    dry_run,
                    allow_widen,
                    idempotency_key: idempotency_key.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(RightsAnswer {
            answer: answer_in(answer.answer)?,
            changes: answer.changes.into_iter().map(change_in).collect(),
        })
    }

    fn roles(&self, page_token: Option<&str>) -> Result<RoleList, Failure> {
        let mut client = self.roles_client();
        let answer = self
            .0
            .run(
                "ListRoles",
                client.list_roles(proto::ListRolesRequest {
                    page_size: 0,
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(RoleList {
            roles: answer.roles.into_iter().map(role_in).collect(),
            next_page_token: answer.next_page_token,
        })
    }

    fn role(&self, name: &str) -> Result<Role, Failure> {
        let mut client = self.roles_client();
        let answer = self
            .0
            .run(
                "GetRole",
                client.get_role(proto::GetRoleRequest {
                    role: name.to_owned(),
                }),
            )
            .map_err(crate::grpc::failure_of)?;
        Ok(role_in(answer.role.ok_or_else(|| missing("role"))?))
    }
}

#[cfg(feature = "grpc")]
fn plan_in(plan: Option<proto::Plan>) -> Result<Plan, Failure> {
    let plan = plan.ok_or_else(|| missing("plan"))?;
    Ok(Plan {
        request: decoded("plan's request", &plan.request)?,
        plan_id: plan.plan_id,
        operation: plan.operation,
        approved_with: plan.approved_with,
        resource: plan.resource,
        target: plan.target,
        principal: plan.principal,
        expires: plan.expires,
        approvals_required: plan.approvals_required,
        approvals: plan
            .approvals
            .into_iter()
            .map(|approval| PlanApproval {
                principal: approval.principal,
                approved_at: approval.approved_at,
                lapsed: approval.lapsed,
            })
            .collect(),
        status: plan.status,
    })
}

#[cfg(feature = "grpc")]
fn entry_in(entry: proto::RightsEntry) -> RightsEntry {
    RightsEntry {
        identifier: entry.identifier,
        grants: entry
            .grants
            .into_iter()
            .map(|grant| RightsGrant {
                resource: grant.resource,
                scopes: grant.scopes,
            })
            .collect(),
    }
}

#[cfg(feature = "grpc")]
fn entry_out(entry: &RightsEntry) -> proto::RightsEntry {
    proto::RightsEntry {
        identifier: entry.identifier.clone(),
        grants: entry
            .grants
            .iter()
            .map(|grant| proto::RightsGrant {
                resource: grant.resource.clone(),
                scopes: grant.scopes.clone(),
            })
            .collect(),
    }
}

#[cfg(feature = "grpc")]
fn change_in(change: proto::RightsChange) -> RightsChange {
    RightsChange {
        action: change.action,
        identifier: change.identifier,
        resource: change.resource,
        before: change.before,
        after: change.after,
        replaced_by: change.replaced_by,
    }
}

#[cfg(feature = "grpc")]
fn role_in(role: proto::Role) -> Role {
    Role {
        name: role.name,
        operations: role.operations,
        class: role.class,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_form_carries_the_proof_in_basic_and_never_in_the_body() {
        let (body, basic) = token_form(&TokenAsk {
            client_id: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
            secret_key: Zeroizing::new("pgsk_secret".to_owned()),
            scope: Some("decision.evaluate event.submit".to_owned()),
            lifetime: Some(600),
            resource: Some("permguard://acme.com/global/eu-west-1/data-plane/dp".to_owned()),
            authorization_details: None,
        });
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("scope=decision.evaluate"));
        assert!(body.contains("requested_lifetime=600"));
        assert!(body.contains("resource=permguard"));
        assert!(!body.contains("pgsk_"), "the secret travels in the header");
        assert!(!body.contains("client_id"), "so does the access key");
        assert!(basic.is_some_and(|basic| basic.starts_with("Basic ")));
        let (body, basic) = token_form(&TokenAsk {
            client_id: "permguard://acme.com/global/eu-west-1/data-plane/dp".to_owned(),
            ..TokenAsk::default()
        });
        assert!(basic.is_none(), "an attestation sends no secret");
        assert!(body.contains("client_id=permguard"), "{body}");
        assert!(segment("a/b").is_err());
        assert_eq!(segment("billing").ok().as_deref(), Some("billing"));
        let keyed = TokenAsk {
            client_id: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
            secret_key: Zeroizing::new("pgsk_secret".to_owned()),
            ..TokenAsk::default()
        };
        let failure = token_failure(
            401,
            br#"{"error":"invalid_client","error_description":"x"}"#,
            &keyed,
        );
        assert_eq!(failure.reason, "invalid_client");
        assert_eq!(failure.class, "unauthenticated");
        assert!(
            failure.detail.contains("the access key pgak_"),
            "{}",
            failure.detail
        );
        assert!(!failure.detail.contains("pgsk_"), "{}", failure.detail);
        let attested = TokenAsk {
            client_id: "permguard://acme.com/global/eu-west-1/data-plane/dp".to_owned(),
            ..TokenAsk::default()
        };
        let failure = token_failure(
            401,
            br#"{"error":"invalid_client","error_description":"x"}"#,
            &attested,
        );
        assert!(
            failure.detail.contains("the attestation of permguard://"),
            "{}",
            failure.detail
        );
        let failure = token_failure(
            400,
            br#"{"error":"invalid_target","error_description":"not a destination"}"#,
            &keyed,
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
            &keyed,
        );
        assert_eq!(failure.reason, "restore_not_reconciled");
        assert_eq!(failure.class, "unavailable");
        assert_eq!(
            failure.detail,
            "the Authority Plane issued no token: restored"
        );
    }
}
