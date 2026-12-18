// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's facade (`2-security/8`): every operation of `/authority/v1` and
//! `permguard.authority.v1`, defined once; the transports decode, hand the actor to it and map
//! its answer.
//!
//! | Part             | Here                                                                         |
//! | ---------------- | ---------------------------------------------------------------------------- |
//! | token endpoint   | an access key, or an attestation, for a token of one destination (`token`)   |
//! | keys and lists   | the `tokens` and `trust` key sets, bound to the Host identity; each list signed again on a change or its `ttl` |
//! | published        | the authorities, one document signed with `trust` (`publication`)          |
//! | trust            | the key set and every list handed to this Host in-process, after each change  |
//! | accounts         | by tenant; every change one mutation of `authority.accounts`, recorded whole as a security mutation (`authority.account.recorded`), tokens following |
//! | authorities      | owned, at runtime, one security mutation of `authority.authorities` each (`attestations`) |
//! | rights and roles | the rights table at runtime, one security mutation of `authority.rights` each (`rights`) |
//! | tokens           | listed and revoked, a revocation one mutation of `authority.tokens`           |
//! | revocations      | a Host revoked, keys denied; every revocation a security mutation (`revocations`) |

mod attestations;
mod credentials;
mod deletion;
mod fetched;
mod plans;
mod platform;
mod publication;
mod revocations;
mod rights;
mod token;

pub use attestations::{
    AnchorBody, ApplyAnswer, ApplyAuthorities, AuthoritiesDocument, AuthorityAnswer, AuthorityBody,
    AuthorityChange, AuthorityGot, AuthorityList, BundleBody, ManagementAnswer, PrefixChange,
    RetireAuthority, SetAuthority, StateChange,
};
pub use deletion::TenantRemoved;
pub use fetched::{Kept, merged};
pub use plans::{
    ApprovalView, ApprovePlan, DIRECTORY as PLANS_DIRECTORY, DOMAIN as PLANS_DOMAIN, HeldPlan,
    PlanApproved, PlanView, STORE as PLANS_STORE,
};
pub use publication::{
    DIRECTORY as PUBLISHED_DIRECTORY, Published, Publishing, STORE as PUBLISHED_STORE,
};
pub use revocations::{
    HostRevoked, KeysReported, ReportKeys, RevocationList, RevocationView, RevokeHost,
};
pub use rights::actions as rights_actions;
pub use rights::{
    ApplyRights, Bootstrapped, DEFAULT_MAX_SESSION, DeleteGrant, EntryBody, Explained, GrantBody,
    OperationRoles, RightsAnswer, RightsChange, RightsDocument, RightsGot, RightsList, RoleList,
    RoleView, SetAnswer, SetGrant,
};
pub use token::{DEFAULT_LIFETIME, WORKLOAD_LIFETIME, scope_words};

use permguard_core::idempotency::Idempotency;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{Actor, AuthorizationDetail, Resource, operations};
use permguard_core::extension::{Admission, CredentialVerifier, RolePolicy, TenantDirectory};
use permguard_core::identifier::{Identifier, Tenant};
use permguard_core::platform::PlatformRecord;
use permguard_core::{AccessDenial, ApiError, ErrorClass, Fact, Subject, codes};
use permguard_host::authz::{AuthorityTrust, Authorization};
use permguard_host::composition::{
    AccessTokenV1, AuditHandle, AuditSchema, Jws, MutationHandle, Signer, StatusListTokenV1,
};
use permguard_host::identity::record::uuid_text;
use permguard_host::operations::journal::{Initiator, RequestKey};
use permguard_host::operations::mutation::{
    Applied, Applying, Begin, Failure, MutationError, Outcome,
};
use permguard_host::time::TimeGuard;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::access_keys;
use crate::accounts::recorded::{AccountMutation, Verifier};
use crate::accounts::{self, AccessKey, Account, AccountStore, AccountsError, Status};
use crate::authorities::Trusted;
use crate::issuing::Issuing;
use crate::marks::MarkStore;
use crate::revocations::{Revocation, Revoked};
use crate::rights::{Move, Rights};
use crate::security::Counter;
use crate::state::Table;
use crate::tokens::{self, IssuedToken, TokenError, TokenStore, status};

/// The resource an operation of this plane on everything it holds is authorized on.
pub fn resource() -> Resource {
    Resource::plane(crate::PLANE)
}

/// The resource an operation on what `tenant` owns is authorized on: `plane/authority/tenant/<t>`,
/// which `plane/authority` covers.
pub fn tenant_resource(tenant: Tenant) -> Resource {
    Resource::plane_tenant(crate::PLANE, tenant)
}

/// Every action this plane records itself; its mutations are the engine's to record.
pub struct AuthorityAudit;

impl AuditSchema for AuthorityAudit {
    const NAME: &'static str = "authority-plane.v1";
    const ACTIONS: &'static [&'static str] = &[
        permguard_host::audit::AUDIT_TOKEN_ISSUED,
        permguard_host::audit::AUDIT_TOKEN_REFUSED,
        permguard_host::audit::AUDIT_ADMIN_KEY_OFFLINE,
        permguard_host::audit::AUDIT_TOKENS_COMPLETED,
    ];
}

/// The mutations' audit actions, registered by the Host.
pub mod actions {
    pub const CREATED: &str = "authority.service_account.created";
    pub const UPDATED: &str = "authority.service_account.updated";
    pub const SUSPENDED: &str = "authority.service_account.suspended";
    pub const RESUMED: &str = "authority.service_account.resumed";
    pub const DELETED: &str = "authority.service_account.deleted";
    pub const KEY_CREATED: &str = "authority.access_key.created";
    pub const KEY_DELETED: &str = "authority.access_key.deleted";
    pub const TOKEN_REVOKED: &str = "authority.token.revoked";
    pub const AUTHORITY_SET: &str = "authority.attestation.set";
    pub const AUTHORITY_DISABLED: &str = "authority.attestation.disabled";
    pub const AUTHORITY_ENABLED: &str = "authority.attestation.enabled";
    pub const AUTHORITY_RETIRED: &str = "authority.attestation.retired";
    pub const AUTHORITIES_APPLIED: &str = "authority.attestation.applied";
    /// What the trust fetcher read for an authority, stored.
    pub const AUTHORITY_FETCHED: &str = "authority.attestation.fetched";
    /// The whole authority after a change, in the trail beside the mutation's record.
    pub const AUTHORITY_RECORDED: &str = permguard_host::audit::AUDIT_AUTHORITY_RECORDED;
    /// A Host revoked: its tokens end, and it gets none again.
    pub const HOST_REVOKED: &str = "authority.host.revoked";
    /// A revoked Host's keys a coordinator reported, denied (`keys.report`).
    pub const KEYS_REPORTED: &str = "authority.keys.reported";
    /// Every revocation, whole, with its `security_seq`.
    pub const REVOCATION_RECORDED: &str = permguard_host::audit::AUDIT_REVOCATION_RECORDED;
    /// Every change under `accounts.write`, whole, with its `security_seq`.
    pub const ACCOUNT_RECORDED: &str = permguard_host::audit::AUDIT_ACCOUNT_RECORDED;
    /// What a platform record declares beyond the state, recorded.
    pub const PLATFORM_FOLLOWED: &str = "authority.platform.followed";
    /// Each succession of the partition's Audit or Inventory Plane, whole, with its T and its
    /// `security_seq`.
    pub const SUCCESSION_RECORDED: &str = permguard_host::audit::AUDIT_SUCCESSION_RECORDED;
}

/// How long a status list token is valid and how soon a fresher one is fetched, per profile
/// (`2-security/8` Profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListTiming {
    /// `exp - iat`.
    pub lifetime: u64,
    /// `ttl`.
    pub ttl: u64,
}

impl ListTiming {
    pub fn of(profile: AssuranceProfile) -> Self {
        match profile {
            AssuranceProfile::Development => Self {
                lifetime: 24 * 3_600,
                ttl: 30,
            },
            AssuranceProfile::Production => Self {
                lifetime: 3_600,
                ttl: 30,
            },
            AssuranceProfile::Regulated => Self {
                lifetime: 10 * 60,
                ttl: 30,
            },
        }
    }
}

/// The longest lifetime a token may be issued for under `profile`: an hour from `production` up
/// (iteration 06, D15), so a copied bearer token is worth an hour at most.
pub fn max_lifetime(profile: AssuranceProfile) -> u64 {
    match profile {
        AssuranceProfile::Development => 24 * 3_600,
        AssuranceProfile::Production | AssuranceProfile::Regulated => 3_600,
    }
}

/// The token requests per access key and per source within a minute.
pub const CLIENT_REQUESTS_PER_MINUTE: u32 = 60;
pub const SOURCE_REQUESTS_PER_MINUTE: u32 = 300;
/// How many Argon2id verifications run at once, every hashing route together.
pub const CONCURRENT_HASHES: usize = 4;
/// The most bytes a token takes.
pub const MAX_TOKEN_BYTES: usize = permguard_host::authz::access_tokens::MAX_TOKEN_BYTES;
/// The most bytes a list token takes.
pub const MAX_LIST_TOKEN_BYTES: usize = permguard_host::authz::status_lists::MAX_LIST_TOKEN_BYTES;
/// The only grant of the community edition: with an access key, or with an attestation
/// (`tls_client_auth`, RFC 8705).
pub const CLIENT_CREDENTIALS: &str = "client_credentials";
/// The edition this build serves.
pub const EDITION: &str = "community";

/// What a token request carries, its fields read once.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TokenRequest {
    pub grant_type: String,
    /// The access key, or the identifier a certificate attests.
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    /// Whether the secret came in `Authorization: Basic`.
    pub basic: bool,
    /// Operations, space separated, narrowing what the rights give.
    pub scope: Option<String>,
    /// Elements of the scope type, as JSON, narrowing what the rights give (RFC 9396).
    pub authorization_details: Option<String>,
    /// The destination's identifier (RFC 8707); the Authority Plane when left out.
    pub resource: Option<String>,
    pub requested_lifetime: Option<u64>,
    /// The certificate chain the request's TLS connection presented, end entity first, as the
    /// handshake proved its key; never one a proxy asserted.
    pub chain: Vec<Vec<u8>>,
    /// The DPoP proof the request carried (RFC 9449, section 5): the token is then bound to its
    /// key, `cnf.jkt`.
    pub dpop: Option<DpopProof>,
}

/// A DPoP proof sent to `/token`, and the URL its `htu` must name: the listener's public URL and
/// the token endpoint's path, never what the request says its host was.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DpopProof {
    pub proof: String,
    pub url: String,
}

impl std::fmt::Debug for DpopProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopProof")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenRequest")
            .field("grant_type", &self.grant_type)
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .field("requested_lifetime", &self.requested_lifetime)
            .field("certificates", &self.chain.len())
            .field("dpop", &self.dpop.is_some())
            .finish_non_exhaustive()
    }
}

/// What the token endpoint answers (RFC 6749 §5.1), with the elements it granted (RFC 9396 §7).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenAnswer {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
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

/// Why a token request was refused (RFC 6749 §5.2, RFC 8707, RFC 9396): a refusal says which rule
/// failed, never which key, account, secret or authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenRefusal {
    InvalidRequest(String),
    InvalidClient,
    InvalidScope(String),
    /// A `resource` the caller may not have (RFC 8707).
    InvalidTarget(String),
    /// `authorization_details` malformed, of another `type`, or beyond the rights (RFC 9396).
    InvalidAuthorizationDetails(String),
    UnsupportedGrantType(String),
    /// A principal's tenant the directory does not hold.
    TenantUnknown(String),
    /// An element outside the caller's tenant, or a role its policy refuses: the stored state
    /// broke tenant containment.
    TenantForbidden(String),
    /// A principal of a tenant that is suspended or being deleted.
    TenantFenced,
    /// Refused by the admission every `/token` call passes.
    Admission(String),
    /// The DPoP proof sent with the request refused (RFC 9449, sections 5 and 8).
    Dpop(permguard_host::authz::dpop::Refusal),
    /// Seconds until the minute ends.
    SlowDown(u64),
    Unavailable(String),
}

impl TokenRefusal {
    /// The `error` it answers.
    pub fn error(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidClient => codes::iam::INVALID_CLIENT,
            Self::InvalidScope(_) => codes::iam::INVALID_SCOPE,
            Self::InvalidTarget(_) => codes::iam::INVALID_TARGET,
            Self::InvalidAuthorizationDetails(_) => codes::iam::INVALID_AUTHORIZATION_DETAILS,
            Self::UnsupportedGrantType(_) => "unsupported_grant_type",
            Self::TenantUnknown(_) => codes::iam::TENANT_UNKNOWN,
            Self::TenantForbidden(_) => codes::iam::TENANT_FORBIDDEN,
            Self::TenantFenced => codes::iam::TENANT_FENCED,
            Self::Admission(_) => "access_denied",
            Self::Dpop(refusal) => refusal.code(),
            Self::SlowDown(_) => "slow_down",
            Self::Unavailable(_) => "temporarily_unavailable",
        }
    }

    /// The HTTP status it answers.
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidClient => 401,
            Self::TenantForbidden(_) | Self::TenantFenced | Self::Admission(_) => 403,
            Self::SlowDown(_) => 429,
            Self::Unavailable(_) => 503,
            _ => 400,
        }
    }

    /// What the caller is told; never the cause of an `invalid_client`.
    pub fn description(&self) -> String {
        match self {
            Self::InvalidRequest(detail)
            | Self::InvalidScope(detail)
            | Self::InvalidTarget(detail)
            | Self::InvalidAuthorizationDetails(detail)
            | Self::UnsupportedGrantType(detail)
            | Self::TenantUnknown(detail)
            | Self::TenantForbidden(detail)
            | Self::Admission(detail) => detail.clone(),
            Self::InvalidClient => "the client could not be authenticated".to_owned(),
            Self::Dpop(refusal) => refusal.sentence().to_owned(),
            Self::TenantFenced => "the caller's tenant is fenced: it gets no token".to_owned(),
            Self::SlowDown(_) => "too many token requests: slow down".to_owned(),
            Self::Unavailable(_) => "the token endpoint cannot answer now".to_owned(),
        }
    }
}

/// What the facade refuses with.
#[derive(Debug, Clone)]
pub enum Refusal {
    Api(ApiError),
    Denied(AccessDenial),
}

impl From<ApiError> for Refusal {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<AccessDenial> for Refusal {
    fn from(denial: AccessDenial) -> Self {
        Self::Denied(denial)
    }
}

fn refused(class: ErrorClass, code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::Api(ApiError::new(class, code, message))
}

fn invalid(message: impl Into<String>) -> Refusal {
    refused(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        message,
    )
}

/// The bearer's principal, when `jti` names the very token it presents; never for a token that
/// reads only its bearer's own entry, which reaches no other route (Rights, Its own entry).
fn own_token(actor: &Actor, jti: &str) -> Option<String> {
    let Actor::Authenticated(context) = actor else {
        return None;
    };
    let token = context.token()?;
    if permguard_core::authz::reads_only_its_own_entry(&token.details) {
        return None;
    }
    let presented = tokens::parse_id(&token.jti)?;
    (tokens::parse_id(jti)? == presented).then(|| context.authorization_principal().to_string())
}

fn not_found(message: impl Into<String>) -> Refusal {
    refused(ErrorClass::NotFound, codes::common::NOT_FOUND, message)
}

fn conflict(message: impl Into<String>) -> Refusal {
    refused(ErrorClass::Conflict, codes::common::CONFLICT, message)
}

/// The refusal of a state that could not be read or written, for a caller outside the facade.
pub fn unavailable_refusal(internal: impl std::fmt::Display) -> Refusal {
    unavailable(internal)
}

fn unavailable(internal: impl std::fmt::Display) -> Refusal {
    Refusal::Api(
        ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "the Authority Plane's state could not be read or written",
        )
        .with_internal(internal.to_string()),
    )
}

fn refusal_of(error: AccountsError) -> Refusal {
    match error {
        AccountsError::Refused(error) => Refusal::Api(error),
        AccountsError::Denied(denial) => Refusal::Denied(denial),
        AccountsError::Invalid(detail) => invalid(detail),
        AccountsError::NotFound(detail) => not_found(detail),
        AccountsError::Conflict(detail) => conflict(detail),
        other => unavailable(other),
    }
}

fn failure(error: AccountsError) -> Failure<AccountsError> {
    match error {
        AccountsError::Unavailable(_) => Failure::Indeterminate(error),
        other => Failure::Refused(other),
    }
}

fn token_failure(error: TokenError) -> Failure<AccountsError> {
    Failure::Indeterminate(AccountsError::Invalid(error.to_string()))
}

fn mutation_refusal(error: MutationError<AccountsError>) -> Refusal {
    match error {
        MutationError::Refused(error) => refusal_of(error),
        MutationError::IdempotencyConflict(detail) => refused(
            ErrorClass::Conflict,
            codes::iam::IDEMPOTENCY_CONFLICT,
            detail,
        ),
        MutationError::InFlight(detail) => refused(
            ErrorClass::Unavailable,
            codes::host::REQUEST_IN_FLIGHT,
            detail,
        ),
        MutationError::AuditUnavailable(detail) => Refusal::Api(
            ApiError::new(
                ErrorClass::Unavailable,
                codes::host::AUDIT_UNAVAILABLE,
                "the change was not made: its audit record could not be written",
            )
            .with_internal(detail),
        ),
        MutationError::Quiesced(detail) => {
            refused(ErrorClass::Unavailable, codes::common::UNAVAILABLE, detail)
        }
        MutationError::Unrecorded(detail) | MutationError::Unavailable(detail) => Refusal::Api(
            ApiError::new(
                ErrorClass::Internal,
                codes::host::MUTATION_UNRECORDED,
                "the change may have been made: read the state before retrying",
            )
            .with_internal(detail),
        ),
        MutationError::Indeterminate(error) => Refusal::Api(
            ApiError::new(
                ErrorClass::Internal,
                codes::host::MUTATION_UNRECORDED,
                "the change may have been made: read the state before retrying",
            )
            .with_internal(error.to_string()),
        ),
    }
}

/// One access key, as the API shows it: never its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyView {
    pub access_key: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// `active` or `expired`.
    pub status: String,
}

/// One service account, as the API shows it: of one tenant, named within it, its identifier the
/// `sub` of its tokens. What it may do is the rights table's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountView {
    pub tenant: String,
    pub name: String,
    pub identifier: String,
    pub description: String,
    /// `active` or `suspended`.
    pub status: String,
    pub keys: Vec<KeyView>,
    pub administrator: bool,
    pub created_at: String,
    pub updated_at: String,
    pub revision: u64,
}

/// One token, as the API shows it: never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenView {
    pub jti: String,
    /// Its `sub`.
    pub subject: String,
    /// The tenant its `sub` names, when it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// The access key it was obtained with; empty for an attestation.
    pub access_key: String,
    /// Its `aud`.
    pub audience: String,
    pub authorization_details: Vec<AuthorizationDetail>,
    /// The authority that attested its credential, `<owner>/<id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    /// `valid`, `invalid` or `suspended`.
    pub status: String,
    pub status_list: String,
    pub index: u64,
}

/// `POST /authority/v1/tenants/{tenant}/service-accounts`: an account and no scope, which only
/// `authority rights set` gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAccount {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub name: String,
    #[serde(default)]
    pub description: String,
}

/// `PATCH /authority/v1/tenants/{tenant}/service-accounts/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAccount {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub description: String,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// A change that carries nothing but its request: delete, suspend, resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// `POST /authority/v1/tenants/{tenant}/service-accounts/{name}/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKey {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// RFC 3339; never expires when absent.
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// What a key creation answers: the secret once, by the call that made it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCreated {
    pub answer: ManagementAnswer,
    pub key: KeyView,
    /// Empty on a retry answered from what the first attempt committed.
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

/// What a change of a service account answers (Management APIs): how far it went, and the account
/// as it left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAnswer {
    pub answer: ManagementAnswer,
    pub account: AccountView,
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
    pub token: TokenView,
}

/// `GET /authority/v1/service-accounts` and `…/tenants/{tenant}/service-accounts`: one page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountList {
    pub accounts: Vec<AccountView>,
    pub next_page_token: String,
}

/// `GET …/service-accounts/{name}/keys`: one page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyList {
    pub keys: Vec<KeyView>,
    pub next_page_token: String,
}

/// `GET /authority/v1/tokens` and `…/service-accounts/{name}/tokens`: one page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenList {
    pub tokens: Vec<TokenView>,
    pub next_page_token: String,
}

/// The most items a page of a list holds, and the page when none is asked (Management APIs, List).
pub(crate) const MAX_PAGE: usize = 1_000;
pub(crate) const DEFAULT_PAGE: usize = 100;

/// One page of `items`, in the order of `key`: those after `page_token`, at most `page_size`, and
/// the token of the next page, empty on the last.
fn page<T>(
    mut items: Vec<T>,
    key: impl Fn(&T) -> String,
    page_size: Option<usize>,
    page_token: Option<&str>,
) -> Result<(Vec<T>, String), Refusal> {
    let size = page_size.unwrap_or(DEFAULT_PAGE);
    if size == 0 || size > MAX_PAGE {
        return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
    }
    items.sort_by_key(|item| key(item));
    if let Some(after) = page_token.filter(|token| !token.is_empty()) {
        items.retain(|item| key(item).as_str() > after);
    }
    let next = if items.len() > size {
        items.truncate(size);
        items.last().map(&key).unwrap_or_default()
    } else {
        String::new()
    };
    Ok((items, next))
}

/// The tokens a change revoked: how many, and the end of the longest of them that allowed
/// `decision.evaluate`, which bounds a decision in `production` (Revocation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RevokedTokens {
    pub count: u64,
    pub longest: u64,
}

/// `POST /authority/v1/tokens/{jti}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeToken {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

fn rfc3339(seconds: u64) -> String {
    permguard_core::time::to_rfc3339(i64::try_from(seconds).unwrap_or(i64::MAX))
}

fn parse_time(text: &str, what: &str) -> Result<u64, Refusal> {
    permguard_core::time::from_rfc3339(text.trim())
        .and_then(|seconds| u64::try_from(seconds).ok())
        .ok_or_else(|| invalid(format!("`{what}` is an RFC 3339 time")))
}

/// A list token signed, and what it was signed over.
#[derive(Clone)]
struct SignedList {
    iat: u64,
    changed_at: u64,
    compact: String,
}

/// How far ahead the first list a process signs of a list it inherited is dated when the volume
/// holds no mark of what an earlier process signed: one written before the marks were kept. A
/// Plane refuses a list not after the one it holds.
pub const INHERITED_AHEAD: u64 = 60;

/// The `iat` the next list token of a list is signed at: past the one this process signed, past
/// the mark an earlier process left, and never before `now`; a list inherited with no mark is
/// dated the fixed lead ahead.
fn next_iat(held: Option<u64>, mark: Option<u64>, inherited: bool, now: u64) -> u64 {
    let past = held.max(mark).map(|iat| iat.saturating_add(1));
    match past {
        Some(past) => now.max(past),
        None if inherited => now.saturating_add(INHERITED_AHEAD),
        None => now,
    }
}

/// The token requests within the current minute, by key digest: a fixed size whatever a caller
/// claims.
#[derive(Default)]
struct Limiter {
    window: Mutex<(u64, HashMap<[u8; 16], u32>)>,
}

const MAX_WINDOW_KEYS: usize = 100_000;

impl Limiter {
    fn admit(&self, key: &str, limit: u32, now: u64) -> Result<(), TokenRefusal> {
        let digest = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest.as_ref()[..16]);
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let minute = now / 60;
        if window.0 != minute {
            *window = (minute, HashMap::new());
        }
        let wait = TokenRefusal::SlowDown(60 - now % 60);
        if !window.1.contains_key(&id) && window.1.len() >= MAX_WINDOW_KEYS {
            return Err(wait);
        }
        let count = window.1.entry(id).or_insert(0);
        if *count >= limit {
            return Err(wait);
        }
        *count += 1;
        Ok(())
    }
}

/// The source a request is counted as: its IPv4 address, or the /64 of its IPv6 address.
pub fn source_key(source: &str) -> String {
    match source.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(address)) if address.to_ipv4_mapped().is_none() => {
            let segments = address.segments();
            format!(
                "source:{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
        Ok(std::net::IpAddr::V6(address)) => format!(
            "source:{}",
            address
                .to_ipv4_mapped()
                .map_or_else(|| address.to_string(), |v4| v4.to_string())
        ),
        _ => format!("source:{source}"),
    }
}

/// What the facade is built from.
pub struct Parts {
    /// The Authority Plane's own identifier, read from its attestation: its trust domain and
    /// partition are everything it governs.
    pub own: Identifier,
    pub accounts: Arc<dyn AccountStore>,
    pub registry: Arc<dyn TokenStore>,
    pub rights: Arc<dyn Table<crate::rights::Entry>>,
    /// The moves of Data Planes to another cluster, beside the rights.
    pub moves: Arc<dyn Table<Move>>,
    pub authorities: Arc<dyn Table<Trusted>>,
    /// The space's `security_seq`.
    pub security: Counter,
    /// The plans of the changes `operations.dual_control` holds until a second principal approves.
    pub plans: Arc<dyn Table<plans::HeldPlan>>,
    /// The Hosts revoked and the keys denied: what bars a token beside the authorities.
    pub revocations: Arc<dyn Table<Revoked>>,
    /// The token endpoint's DPoP nonce and `jti` cache: a proof sent to `/token` is accepted
    /// once, with the nonce this replica gave.
    pub dpop: Arc<permguard_host::authz::dpop::Replica>,
    pub issuing: Issuing,
    pub tokens: Option<Signer<AccessTokenV1>>,
    pub lists: Option<Signer<StatusListTokenV1>>,
    /// What publishes the key sets and the authorities: none without a `trust` key set and a
    /// Host identity that presents both sets, and nothing is published.
    pub publishing: Option<Publishing>,
    pub issuer: String,
    pub profile: AssuranceProfile,
    pub authorization: Arc<Authorization>,
    pub mutations: Option<MutationHandle>,
    pub audit: Option<AuditHandle<AuthorityAudit>>,
    pub trust: Option<Arc<AuthorityTrust>>,
    pub time: Arc<TimeGuard>,
    /// Where the highest `iat` signed of each list is kept (BUG-0278); `None` keeps none.
    pub marks: Option<Arc<dyn MarkStore>>,
    /// The operations of Planes' own a Plane beside it declared, or `authorityPlane.operations`
    /// lists for Planes elsewhere (HX-6): what the metadata says a token may carry.
    pub plane_operations: BTreeSet<String>,
    /// The extension points `/token` and every write ask: Community's, unless composed with
    /// others.
    pub directory: Arc<dyn TenantDirectory>,
    pub policy: Arc<dyn RolePolicy>,
    pub admission: Arc<dyn Admission>,
    /// The credential verifiers `/token` asks after Community's own, access keys, certificates and
    /// SVIDs: the ones Enterprise adds, none in Community.
    pub credentials: Vec<Arc<dyn CredentialVerifier>>,
    /// The platform record the Authority Plane's Host holds: none on a Host that reads none, a
    /// test or an offline command, so no token toward an Audit or Inventory Plane.
    pub platform: Option<Arc<permguard_host::platform::HeldPlatform>>,
    /// The partition's Audit and Inventory Planes as this Authority Plane recorded them
    /// (`crate::successions`): none in an offline command, which issues no token.
    pub successions: Option<Arc<dyn Table<crate::successions::Held>>>,
    /// The restore generation of the volume, when it was restored: no token toward an Audit or
    /// Inventory Plane until the document is read again.
    pub restored: Option<u64>,
    /// `revocation.max_staleness`: what a change's `bounded_at` adds to its commit.
    pub max_staleness: u64,
    /// `time.max_clock_skew`, in seconds: what the `expired` barrier of a move adds.
    pub max_clock_skew: u64,
    /// Whether `operations.dual_control` is in force: required by `regulated`, or added.
    pub dual_control: bool,
}

/// The Authority Plane's facade: one per process, shared by both transports.
pub struct Authority {
    own: Identifier,
    accounts: Arc<dyn AccountStore>,
    registry: Arc<dyn TokenStore>,
    rights: Rights,
    moves: Arc<dyn Table<Move>>,
    authorities: Arc<dyn Table<Trusted>>,
    plans: Arc<dyn Table<plans::HeldPlan>>,
    revocations: Arc<dyn Table<Revoked>>,
    dpop: Arc<permguard_host::authz::dpop::Replica>,
    counter: Counter,
    /// What its own listener verifies a client certificate against: the authorities, followed.
    listener: Arc<crate::listener::ListenerTrust>,
    issuing: Issuing,
    tokens: Option<Signer<AccessTokenV1>>,
    lists: Option<Signer<StatusListTokenV1>>,
    publishing: Option<Publishing>,
    /// One publication of the authorities at a time in this process.
    publishing_order: Mutex<()>,
    issuer: String,
    profile: AssuranceProfile,
    timing: ListTiming,
    authorization: Arc<Authorization>,
    mutations: Option<MutationHandle>,
    audit: Option<AuditHandle<AuthorityAudit>>,
    trust: Option<Arc<AuthorityTrust>>,
    time: Arc<TimeGuard>,
    signed: Mutex<BTreeMap<[u8; 16], SignedList>>,
    inherited: BTreeSet<[u8; 16]>,
    /// The highest `iat` signed of each list, as the volume holds it, and where.
    marks: Mutex<BTreeMap<[u8; 16], u64>>,
    mark_store: Option<Arc<dyn MarkStore>>,
    plane_operations: BTreeSet<String>,
    directory: Arc<dyn TenantDirectory>,
    policy: Arc<dyn RolePolicy>,
    admission: Arc<dyn Admission>,
    /// Every credential verifier `/token` asks, in order: Community's, then those composed.
    credentials: Vec<Arc<dyn CredentialVerifier>>,
    platform: Option<Arc<permguard_host::platform::HeldPlatform>>,
    successions: Option<Arc<dyn Table<crate::successions::Held>>>,
    restored: Option<u64>,
    max_staleness: u64,
    max_clock_skew: u64,
    dual_control: bool,
    limiter: Limiter,
    /// Whether the shared backend does not answer: no token is issued while it does not
    /// (BUG-0383). `None` on a volume.
    outage: Option<permguard_host::backend::Outage>,
    /// What tells whether the Audit Plane witnessed a change of this space (`witnessed` under
    /// `regulated`); `None` when the Host composes no shipper, and then nothing is witnessed.
    witness: Option<permguard_host::audit::witness::SpaceWitness>,
    /// Every Argon2id verification, one bound.
    pub hashing: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("issuer", &self.issuer)
            .field("accounts", &self.accounts.count().ok())
            .finish_non_exhaustive()
    }
}

/// What a token issued is recorded with.
#[derive(Debug, Clone)]
pub struct Issued {
    pub answer: TokenAnswer,
    /// Its `sub`.
    pub subject: String,
    /// What the request named as its client: an access key, or an identifier.
    pub client_id: String,
    pub jti: String,
    pub expires_at: u64,
}

impl Authority {
    /// The facade over `parts`. The lists the store holds are read once: a list held before
    /// this process signed it is dated past whatever an earlier process signed.
    pub fn new(parts: Parts) -> Result<Self, TokenError> {
        let inherited = parts.registry.list_ids()?.into_iter().collect();
        let listener = Arc::new(crate::listener::ListenerTrust::default());
        let marks = parts
            .marks
            .as_ref()
            .map(|store| store.held())
            .unwrap_or_default();
        let mut credentials =
            credentials::community(&parts.own, &parts.accounts, &parts.authorities);
        credentials.extend(parts.credentials);
        Ok(Self {
            credentials,
            inherited,
            marks: Mutex::new(marks),
            mark_store: parts.marks,
            rights: Rights::new(parts.rights, parts.own.clone()),
            moves: parts.moves,
            counter: parts.security,
            own: parts.own,
            accounts: parts.accounts,
            registry: parts.registry,
            authorities: parts.authorities,
            plans: parts.plans,
            revocations: parts.revocations,
            dpop: parts.dpop,
            listener,
            issuing: parts.issuing,
            tokens: parts.tokens,
            lists: parts.lists,
            publishing: parts.publishing,
            publishing_order: Mutex::default(),
            issuer: permguard_host::authz::authority::normalized(&parts.issuer),
            timing: ListTiming::of(parts.profile),
            profile: parts.profile,
            authorization: parts.authorization,
            mutations: parts.mutations,
            audit: parts.audit,
            trust: parts.trust,
            time: parts.time,
            plane_operations: parts.plane_operations,
            directory: parts.directory,
            policy: parts.policy,
            admission: parts.admission,
            platform: parts.platform,
            successions: parts.successions,
            restored: parts.restored,
            max_staleness: parts.max_staleness,
            max_clock_skew: parts.max_clock_skew,
            dual_control: parts.dual_control,
            signed: Mutex::default(),
            limiter: Limiter::default(),
            outage: None,
            witness: None,
            hashing: Arc::new(tokio::sync::Semaphore::new(CONCURRENT_HASHES)),
        })
    }

    /// The platform record the Authority Plane's Host holds now.
    pub(crate) fn platform_record(&self) -> Option<PlatformRecord> {
        self.platform
            .as_ref()
            .and_then(|platform| platform.current())
    }

    /// Reads the platform record from `platform`: what a test composes the Host's record with.
    #[cfg(test)]
    pub(crate) fn read_platform(&mut self, platform: Arc<permguard_host::platform::HeldPlatform>) {
        self.platform = Some(platform);
    }

    /// Issues no token while `outage` is held (BUG-0383).
    #[must_use]
    pub fn with_outage(mut self, outage: permguard_host::backend::Outage) -> Self {
        self.outage = Some(outage);
        self
    }

    /// Answers a change `witnessed` as `witness` tells (Restore and clone, `regulated`).
    pub fn witness_with(&mut self, witness: permguard_host::audit::witness::SpaceWitness) {
        self.witness = Some(witness);
    }

    /// What the Authority Plane's own listener verifies a presented client certificate against
    /// (`req1-iam-community.md` The listener follows).
    pub fn listener_trust(&self) -> Arc<crate::listener::ListenerTrust> {
        Arc::clone(&self.listener)
    }

    /// Follows the authorities when their revision moved, here or on another replica: rebuilds
    /// the listener's trust and swaps it without dropping a connection, and publishes them again
    /// ([`Self::authorities_document`]), at least every 15 minutes whatever moved. A store that
    /// does not answer leaves what it had, and says so.
    pub fn follow_authorities(&self) {
        self.publish_authorities();
        match self.listener.follow(&*self.authorities) {
            Ok(true) => tracing::info!(
                event.name = "authority.listener_trust_rebuilt",
                component = crate::COMPONENT,
                revision = self.listener.revision().unwrap_or_default(),
                "the token listener's trust follows the authorities"
            ),
            Ok(false) => {}
            Err(error) => tracing::warn!(
                event.name = "authority.listener_trust_unread",
                component = crate::COMPONENT,
                error = %error,
                "the authorities did not read: the token listener keeps the trust it had"
            ),
        }
    }

    /// The issuer every token names.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The accounts.
    pub fn accounts(&self) -> &Arc<dyn AccountStore> {
        &self.accounts
    }

    /// The token registry.
    pub fn registry(&self) -> &Arc<dyn TokenStore> {
        &self.registry
    }

    /// The Authority Plane's own identifier.
    pub fn own(&self) -> &Identifier {
        &self.own
    }

    /// The rights table, as `/token` reads it.
    pub fn rights(&self) -> &Rights {
        &self.rights
    }

    /// The trusted authorities.
    pub fn authorities(&self) -> &Arc<dyn Table<Trusted>> {
        &self.authorities
    }

    /// The moves of Data Planes to another cluster.
    pub fn moves(&self) -> &Arc<dyn Table<Move>> {
        &self.moves
    }

    /// The plans of the changes under `operations.dual_control`.
    pub fn plans(&self) -> &Arc<dyn Table<HeldPlan>> {
        &self.plans
    }

    /// The Hosts revoked and the keys denied.
    pub fn revocations(&self) -> &Arc<dyn Table<Revoked>> {
        &self.revocations
    }

    /// The partition's Audit and Inventory Planes as this Authority Plane recorded them, when it
    /// keeps them.
    pub fn successions(&self) -> Option<&Arc<dyn Table<crate::successions::Held>>> {
        self.successions.as_ref()
    }

    /// The `DPoP-Nonce` the token endpoint's proofs carry now (RFC 9449, section 8): what every
    /// answer to a request with a proof gives, a `use_dpop_nonce` refusal among them.
    pub fn dpop_nonce(&self) -> Option<String> {
        self.dpop.nonce(self.now())
    }

    /// Projects a security record of the change `applying` makes into the trail of `tenant`, the
    /// owner's, `administration` for the platform's, before the change writes anything: a record
    /// the trail does not take refuses the change, nothing written.
    fn record_security(
        &self,
        applying: &Applying<'_>,
        action: &'static str,
        principal: &str,
        tenant: Tenant,
        target: &str,
        facts: &[(&str, Fact<'_>)],
    ) -> Result<(), Failure<AccountsError>> {
        let mutations = self.mutations.as_ref().ok_or_else(|| {
            Failure::Refused(AccountsError::Unavailable(
                "no mutation journal is open on this process: nothing was applied".to_owned(),
            ))
        })?;
        let resource = tenant_resource(tenant).to_string();
        let operation_id = applying.operation_id();
        let event = permguard_core::AuditEvent::new(action, Subject::Principal(principal))
            .in_operation(operation_id.as_bytes(), permguard_core::AuditPhase::Intent)
            .with_outcome(permguard_core::AuditOutcome::Ok)
            .on(target)
            .in_resource(&resource)
            .with_facts(facts);
        mutations.engine().project(&event).map_err(|error| {
            Failure::Refused(AccountsError::Unavailable(format!(
                "the security trail did not take the change's record: {error}"
            )))
        })
    }

    /// Records `change`, a security mutation under `accounts.write`, whole, with the space's next
    /// `security_seq`, in the trail of the account's tenant, before the change writes anything
    /// (Restore and clone).
    fn account_recorded(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        tenant: Tenant,
        change: &AccountMutation,
    ) -> Result<(), Failure<AccountsError>> {
        let taken = self
            .counter
            .next(applying)
            .map_err(attestations::state_failure)?;
        let after = serde_json::to_string(change).map_err(|error| {
            Failure::Refused(AccountsError::Invalid(format!(
                "the account's change did not encode: {error}"
            )))
        })?;
        let (_, account) = change.account();
        let facts = [
            ("change", Fact::Text(change.kind())),
            ("after", Fact::Text(&after)),
            ("security_epoch", Fact::Uint(taken.epoch())),
            ("security_number", Fact::Uint(taken.number())),
        ];
        self.record_security(
            applying,
            actions::ACCOUNT_RECORDED,
            principal,
            tenant,
            &accounts::key_of(tenant, account),
            &facts,
        )?;
        Ok(())
    }

    fn now(&self) -> u64 {
        self.time.now_secs()
    }

    /// Sets every live token `matches` picks to `value`, inside `applying` when given: what a
    /// change revokes, with the end of the longest of them that allowed `decision.evaluate`.
    pub(crate) fn revoke(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        value: u8,
        by: &str,
        now: u64,
    ) -> Result<RevokedTokens, Failure<AccountsError>> {
        let longest = std::cell::Cell::new(0_u64);
        let picked = |token: &IssuedToken| {
            let picked = matches(token);
            if picked
                && token
                    .details
                    .iter()
                    .any(|detail| detail.actions.contains(operations::DECISION_EVALUATE))
            {
                longest.set(longest.get().max(token.expires_at));
            }
            picked
        };
        let count = self
            .registry
            .set_status(applying, &picked, value, by, now)
            .map_err(token_failure)?;
        Ok(RevokedTokens {
            count: count as u64,
            longest: longest.get(),
        })
    }

    /// What every change of a management API answers (Management APIs): `bounded`, since no Plane
    /// acknowledges rights, authorities or service accounts, by the commit plus
    /// `revocation.max_staleness`, and in `production` by the end of the longest token it revoked
    /// that allowed `decision.evaluate`; Community claims no more.
    pub(crate) fn answer(
        &self,
        operation_id: String,
        revision: u64,
        revoked: RevokedTokens,
        now: u64,
        dry_run: bool,
    ) -> ManagementAnswer {
        let mut bounded = now.saturating_add(self.max_staleness);
        if self.profile.at_least(AssuranceProfile::Production) {
            bounded = bounded.max(revoked.longest);
        }
        ManagementAnswer {
            operation_id,
            state: if dry_run { "dry_run" } else { "committed" }.to_owned(),
            revision,
            tokens_revoked: revoked.count,
            propagation: "bounded".to_owned(),
            bounded_at: (!dry_run).then(|| rfc3339(bounded)),
            witnessed: false,
        }
    }

    // ---- keys, lists, metadata -------------------------------------------------------------

    /// The `uri` of the list `list_id` names.
    pub fn list_uri(&self, list_id: &[u8; 16]) -> String {
        format!(
            "{}/authority/v1/status-lists/{}",
            self.issuer,
            uuid_text(list_id)
        )
    }

    /// The methods the token endpoint proves a caller by: every composed verifier's, once each, in
    /// the order they are asked.
    fn methods(&self) -> Vec<&'static str> {
        let mut methods: Vec<&'static str> = Vec::new();
        for method in self
            .credentials
            .iter()
            .flat_map(|verifier| verifier.methods().iter().copied())
        {
            if !methods.contains(&method) {
                methods.push(method);
            }
        }
        methods
    }

    /// The RFC 8414 authorization server metadata.
    pub fn metadata(&self) -> serde_json::Value {
        serde_json::json!({
            "issuer": self.issuer,
            "token_endpoint": format!("{}/authority/v1/token", self.issuer),
            "jwks_uri": format!("{}/authority/v1/keys", self.issuer),
            "grant_types_supported": [CLIENT_CREDENTIALS],
            "token_endpoint_auth_methods_supported": self.methods(),
            "tls_client_certificate_bound_access_tokens": true,
            "dpop_signing_alg_values_supported": permguard_host::authz::dpop::ALGORITHMS,
            "authorization_details_types_supported": [permguard_core::authz::SCOPE_TYPE],
            "response_types_supported": [],
            "scopes_supported": operations::ALL
                .iter()
                .copied()
                .chain(self.plane_operations.iter().map(String::as_str))
                .collect::<Vec<_>>(),
            "permguard_edition": EDITION,
            "permguard_status_lists": format!("{}/authority/v1/status-lists", self.issuer),
        })
    }

    /// The id of every list a live token may name.
    pub fn list_ids(&self) -> Result<Vec<String>, Refusal> {
        Ok(self
            .registry
            .list_ids()
            .map_err(unavailable)?
            .iter()
            .map(uuid_text)
            .collect())
    }

    /// The signed list `id` names at `now`: the one already signed while the list has not changed
    /// and its `ttl` has not elapsed, a new one otherwise, its `iat` strictly after the previous
    /// one's, across a restart too.
    pub fn list_token(&self, id: &str) -> Result<String, Refusal> {
        let list_id =
            tokens::parse_id(id).ok_or_else(|| not_found(format!("no status list `{id}`")))?;
        self.signed_list(&list_id, self.now())?
            .ok_or_else(|| not_found(format!("no status list `{id}`")))
    }

    fn signed_list(&self, list_id: &[u8; 16], now: u64) -> Result<Option<String>, Refusal> {
        let Some(changed_at) = self.registry.changed_at(list_id).map_err(unavailable)? else {
            return Ok(None);
        };
        let signer = self.lists.as_ref().ok_or_else(|| {
            unavailable("no authority.tokens ring is composed in this deployment")
        })?;
        let mut signed = self.signed.lock().unwrap_or_else(PoisonError::into_inner);
        // A list the store no longer holds is forgotten; one it could not answer for is kept.
        signed.retain(|id, _| !matches!(self.registry.changed_at(id), Ok(None)));
        if let Some(held) = signed.get(list_id)
            && held.changed_at == changed_at
            && now < held.iat.saturating_add(self.timing.ttl)
        {
            return Ok(Some(held.compact.clone()));
        }
        // A change is signed at once, so a revocation holds here at once; `iat` grows strictly.
        let mut marks = self.marks.lock().unwrap_or_else(PoisonError::into_inner);
        // The marks as the store holds them now: another instance may have signed lists past
        // what this one read at its start, and keeping a mark below one of them would be refused
        // (X84). Each is taken where it is higher.
        if let Some(store) = &self.mark_store {
            for (id, kept) in store.held() {
                if marks.get(&id).is_none_or(|held| *held < kept) {
                    marks.insert(id, kept);
                }
            }
        }
        let iat = next_iat(
            signed.get(list_id).map(|held| held.iat),
            marks.get(list_id).copied(),
            self.inherited.contains(list_id),
            now,
        );
        // The mark is on the volume before the list leaves this process: a restart then signs
        // past it. A mark that cannot be kept is a list not signed, never one a restart could
        // date before (BUG-0278).
        if let Some(store) = &self.mark_store
            && marks.get(list_id).is_none_or(|held| *held < iat)
        {
            let previous = marks.insert(*list_id, iat);
            if let Err(error) = store.keep(&marks) {
                match previous {
                    Some(previous) => marks.insert(*list_id, previous),
                    None => marks.remove(list_id),
                };
                return Err(unavailable(format!(
                    "keeping the list's signed mark: {error}"
                )));
            }
        }
        drop(marks);
        // The list read once its mark is kept: an instance that signed it below that mark had
        // kept it first, and read the list before, so whatever it signed is in what is read now.
        let Some(view) = self.registry.list(list_id).map_err(unavailable)? else {
            return Ok(None);
        };
        let lst = view.list.encode().map_err(unavailable)?;
        let payload = serde_json::json!({
            "iss": self.issuer,
            "sub": self.list_uri(list_id),
            "iat": iat,
            "exp": iat.saturating_add(self.timing.lifetime),
            "ttl": self.timing.ttl,
            "status_list": {"bits": tokens::BITS, "lst": lst},
        });
        let bytes = serde_json::to_vec(&payload).map_err(unavailable)?;
        let parts = signer
            .sign(&Jws::<StatusListTokenV1>::new(&bytes))
            .map_err(|error| unavailable(format!("signing the list: {error}")))?;
        let compact = format!("{}.{}.{}", parts.protected, parts.payload, parts.signature);
        if compact.len() > MAX_LIST_TOKEN_BYTES {
            return Err(unavailable(format!(
                "the list token takes {} bytes, past {MAX_LIST_TOKEN_BYTES}",
                compact.len()
            )));
        }
        signed.insert(
            *list_id,
            SignedList {
                iat,
                changed_at: view.changed_at,
                compact: compact.clone(),
            },
        );
        Ok(Some(compact))
    }

    /// Whether a token asked this Host for a list or a key it does not hold since the last call:
    /// the feed is then due at once, as the refresh from a remote Authority Plane is (BUG-0336).
    /// On several instances a token another instance issued names a list it opened a moment ago,
    /// and this instance's feed hands it over within a quarter of a second (WP-28.7).
    pub fn trust_wanted(&self) -> bool {
        self.trust.as_ref().is_some_and(|trust| {
            let lists = trust.take_lists_wanted();
            let keys = trust.take_keys_wanted();
            lists || keys
        })
    }

    /// Hands this Host the key sets and every list as they stand: what a change or a tick of the
    /// plane calls, so the Planes in this process verify with what was just decided, through the
    /// checks a Host elsewhere makes of what it fetches.
    pub fn feed_trust(&self) {
        let Some(trust) = &self.trust else {
            return;
        };
        trust.announce(&self.issuer, &self.own);
        match self.keys_document() {
            Ok(jwks) => {
                if let Err(reason) = trust.accept_keys(
                    &jwks,
                    self.now(),
                    permguard_host::authz::authority::Contact::InProcess,
                ) {
                    tracing::warn!(
                        event.name = "authority.trust_keys_refused",
                        component = crate::COMPONENT,
                        reason = %reason,
                        "this Host did not take the Authority Plane's key set"
                    );
                }
            }
            Err(_) => return,
        }
        let now = self.now();
        // Without the lists' names nothing is fed: naming none would drop every list held.
        let ids = match self.registry.list_ids() {
            Ok(ids) => ids,
            Err(error) => {
                tracing::warn!(
                    event.name = "authority.lists_unread",
                    component = crate::COMPONENT,
                    reason = %error,
                    "the status lists could not be read: the ones held stay in use"
                );
                return;
            }
        };
        for list_id in &ids {
            match self.signed_list(list_id, now) {
                Ok(Some(token)) => {
                    let _ = trust.accept_list(&token, now);
                }
                Ok(None) => {}
                Err(refusal) => tracing::warn!(
                    event.name = "authority.list_unsigned",
                    component = crate::COMPONENT,
                    refusal = ?refusal,
                    "a status list could not be signed: the one held stays in use"
                ),
            }
        }
        trust.keep_named(&ids.iter().map(uuid_text).collect::<Vec<_>>());
    }

    /// Retires the lists whose tokens have all expired: the plane's periodic pass.
    pub fn retire_expired(&self) -> Result<usize, Refusal> {
        self.registry
            .retire_expired("authority", self.now())
            .map_err(unavailable)
    }

    /// Records a token issued, never the token.
    pub async fn record_issued(&self, issued: &Issued) {
        let Some(audit) = &self.audit else {
            return;
        };
        let principal = issued.subject.clone();
        let facts = [
            ("client_id", Fact::Text(&issued.client_id)),
            ("scope", Fact::Text(&issued.answer.scope)),
            ("jti", Fact::Text(&issued.jti)),
            ("expires_at", Fact::Uint(issued.expires_at)),
        ];
        let event = permguard_core::AuditEvent::new(
            permguard_host::audit::AUDIT_TOKEN_ISSUED,
            Subject::Principal(&principal),
        )
        .with_facts(&facts);
        if let Err(error) = audit.record_event(&event).await {
            tracing::warn!(
                event.name = "authority.token_unrecorded",
                component = crate::COMPONENT,
                error = %error,
                "a token issued could not be recorded in the audit trail"
            );
        }
    }

    /// Records a token request refused, by the reason's class: in the log with the source address,
    /// so a refusing source can be found and blocked at the network, and in the audit trail
    /// without it (`2-security/8` Token endpoint).
    pub async fn record_refused(&self, client_id: &str, source: &str, refusal: &TokenRefusal) {
        // What a caller claims is said only when it has the form of an access key or of an
        // identifier.
        let claimed =
            if access_keys::is_access_key(client_id) || Identifier::parse(client_id).is_ok() {
                client_id
            } else {
                "unknown"
            };
        tracing::info!(
            event.name = "authority.token_refused",
            component = crate::COMPONENT,
            reason = refusal.error(),
            client_id = claimed,
            source = source,
            "a token request was refused"
        );
        let Some(audit) = &self.audit else {
            return;
        };
        let facts = [
            ("client_id", Fact::Text(claimed)),
            ("reason", Fact::Text(refusal.error())),
        ];
        let event = permguard_core::AuditEvent::new(
            permguard_host::audit::AUDIT_TOKEN_REFUSED,
            Subject::System("token-endpoint"),
        )
        .with_facts(&facts);
        if let Err(error) = audit.record_event(&event).await {
            tracing::warn!(
                event.name = "authority.token_unrecorded",
                component = crate::COMPONENT,
                error = %error,
                "a refused token request could not be recorded in the audit trail"
            );
        }
    }

    // ---- reads -------------------------------------------------------------------------------

    /// Authorizes `operation` on `resource` for `actor`, and answers who it is.
    fn admit_on(
        &self,
        actor: &Actor,
        operation: &str,
        resource: &Resource,
    ) -> Result<String, Refusal> {
        self.authorization.authorize(actor, operation, resource)?;
        Ok(actor.principal()?.to_string())
    }

    /// The tenant `name` names, held by the tenant directory: `tenant_unknown` otherwise.
    pub fn tenant(&self, name: &str) -> Result<Tenant, Refusal> {
        let unknown = || {
            refused(
                ErrorClass::Validation,
                codes::iam::TENANT_UNKNOWN,
                format!("`{name}` is not a tenant of this Authority Plane"),
            )
        };
        let tenant = Tenant::parse(name.trim()).ok_or_else(unknown)?;
        self.directory.tenant(tenant).ok_or_else(unknown)?;
        Ok(tenant)
    }

    /// Asks the admission every management write passes, before the change.
    fn admitted(
        &self,
        actor: &Actor,
        tenant: Option<Tenant>,
        operation: &str,
    ) -> Result<(), Refusal> {
        let principal = actor.principal()?;
        self.admission
            .admit(&permguard_core::extension::AdmissionRequest {
                principal: &principal,
                tenant,
                operation: Some(operation),
            })
            .map_err(Refusal::Api)
    }

    fn view(&self, account: &Account) -> AccountView {
        let now = self.now();
        AccountView {
            tenant: account.tenant.to_string(),
            name: account.name.clone(),
            identifier: self.account_subject(account.tenant, &account.name),
            description: account.description.clone(),
            status: account.status.as_str().to_owned(),
            keys: account
                .keys
                .iter()
                .map(|key| self.key_view(key, now))
                .collect(),
            administrator: account.is_admin(),
            created_at: rfc3339(account.created_at),
            updated_at: rfc3339(account.updated_at),
            revision: account.revision,
        }
    }

    fn key_view(&self, key: &AccessKey, now: u64) -> KeyView {
        KeyView {
            access_key: key.access_key.clone(),
            created_at: rfc3339(key.created_at),
            expires_at: key.expires_at.map(rfc3339),
            // A view never fails for it: a store that cannot say shows no last use.
            last_used_at: self
                .registry
                .last_used(&key.access_key)
                .ok()
                .flatten()
                .map(rfc3339),
            status: if key.is_live(now) {
                "active"
            } else {
                "expired"
            }
            .to_owned(),
        }
    }

    fn token_view(&self, token: &IssuedToken) -> TokenView {
        TokenView {
            jti: token.jti_text(),
            subject: token.subject.clone(),
            tenant: token::tenant_of(&token.subject).map(|tenant| tenant.to_string()),
            access_key: token.access_key.clone(),
            audience: token.audience.clone(),
            authorization_details: token.details.clone(),
            authority: token.authority.clone(),
            issued_at: rfc3339(token.issued_at),
            expires_at: rfc3339(token.expires_at),
            status: status::name(token.status).to_owned(),
            status_list: self.list_uri(&token.list_id),
            index: token.index,
        }
    }

    fn held(&self, tenant: Tenant, name: &str) -> Result<Account, Refusal> {
        self.accounts
            .get(tenant, name)
            .map_err(refusal_of)?
            .ok_or_else(|| {
                not_found(format!(
                    "no service account `{name}` in the tenant `{tenant}`"
                ))
            })
    }

    /// The identifier of `tenant`'s account `name`: the `sub` of its tokens.
    fn account_subject(&self, tenant: Tenant, name: &str) -> String {
        accounts::identifier_of(&self.own, tenant, name)
            .map(|identifier| identifier.to_string())
            .unwrap_or_default()
    }

    /// `GET /authority/v1/service-accounts`: one page of every tenant's accounts the caller reads,
    /// by tenant.
    pub fn list_accounts(
        &self,
        actor: &Actor,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<AccountList, Refusal> {
        // One tenant at a time, only those the caller reads: a listing never opens a tenant the
        // caller does not reach (Tenants on the volume).
        let mut reachable: Vec<Account> = Vec::new();
        for tenant in self.accounts.tenants().map_err(refusal_of)? {
            if self
                .authorization
                .authorize(actor, operations::ACCOUNTS_READ, &tenant_resource(tenant))
                .is_ok()
            {
                reachable.extend(self.accounts.list(tenant).map_err(refusal_of)?);
            }
        }
        if reachable.is_empty() {
            // A caller that reads no tenant's accounts is refused as it would be on the Plane.
            self.admit_on(actor, operations::ACCOUNTS_READ, &resource())?;
        }
        let (accounts, next_page_token) = page(reachable, Account::held_as, page_size, page_token)?;
        Ok(AccountList {
            accounts: accounts.iter().map(|account| self.view(account)).collect(),
            next_page_token,
        })
    }

    /// `GET /authority/v1/tenants/{tenant}/service-accounts`.
    pub fn list_tenant_accounts(
        &self,
        actor: &Actor,
        tenant: Tenant,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<AccountList, Refusal> {
        self.admit_on(actor, operations::ACCOUNTS_READ, &tenant_resource(tenant))?;
        let held: Vec<Account> = self.accounts.list(tenant).map_err(refusal_of)?;
        let (accounts, next_page_token) = page(held, Account::held_as, page_size, page_token)?;
        Ok(AccountList {
            accounts: accounts.iter().map(|account| self.view(account)).collect(),
            next_page_token,
        })
    }

    /// `GET /authority/v1/tenants/{tenant}/service-accounts/{name}`.
    pub fn get_account(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
    ) -> Result<AccountView, Refusal> {
        self.admit_on(actor, operations::ACCOUNTS_READ, &tenant_resource(tenant))?;
        Ok(self.view(&self.held(tenant, name)?))
    }

    /// `GET /authority/v1/tenants/{tenant}/service-accounts/{name}/keys`.
    pub fn list_keys(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<KeyList, Refusal> {
        self.admit_on(actor, operations::ACCOUNTS_READ, &tenant_resource(tenant))?;
        let now = self.now();
        let (keys, next_page_token) = page(
            self.held(tenant, name)?.keys,
            |key| key.access_key.clone(),
            page_size,
            page_token,
        )?;
        Ok(KeyList {
            keys: keys.iter().map(|key| self.key_view(key, now)).collect(),
            next_page_token,
        })
    }

    /// `GET /authority/v1/tokens?status`, under `tokens.read` on `plane/authority`, or
    /// `GET /authority/v1/tenants/{tenant}/service-accounts/{name}/tokens` for one account's,
    /// on `plane/authority/tenant/<tenant>`.
    pub fn list_tokens(
        &self,
        actor: &Actor,
        account: Option<(Tenant, &str)>,
        wanted: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Refusal> {
        let subject = match account {
            Some((tenant, name)) => {
                self.admit_on(actor, operations::TOKENS_READ, &tenant_resource(tenant))?;
                Some(self.account_subject(tenant, name))
            }
            None => {
                self.admit_on(actor, operations::TOKENS_READ, &resource())?;
                None
            }
        };
        let wanted = wanted
            .filter(|wanted| !wanted.is_empty())
            .map(|wanted| {
                status::parse(wanted)
                    .ok_or_else(|| invalid("`status` is `valid`, `invalid` or `suspended`"))
            })
            .transpose()?;
        let live: Vec<IssuedToken> = self
            .registry
            .live_tokens(self.now())
            .map_err(unavailable)?
            .into_iter()
            .filter(|token| {
                subject
                    .as_ref()
                    .is_none_or(|subject| &token.subject == subject)
            })
            .filter(|token| wanted.is_none_or(|wanted| token.status == wanted))
            .collect();
        let (tokens, next_page_token) = page(live, IssuedToken::jti_text, page_size, page_token)?;
        Ok(TokenList {
            tokens: tokens.iter().map(|token| self.token_view(token)).collect(),
            next_page_token,
        })
    }

    // ---- changes -----------------------------------------------------------------------------

    /// Runs one change as `principal` through the transaction: once per `(principal, request
    /// id)` inside the window. `rebuild` answers an operation recovery committed without its
    /// answer, from the state. The change takes the tokens' revision row exclusively: it waits
    /// for every token being issued, and none is issued beside it.
    #[allow(clippy::too_many_arguments)]
    fn transact<T, R>(
        &self,
        principal: &str,
        domain: &'static str,
        operation: &'static str,
        action: &'static str,
        idempotency: &Idempotency,
        request: &R,
        target: &str,
        check: impl FnMut() -> Result<(), AccountsError>,
        mut apply: impl FnMut(&Applying<'_>) -> Result<Applied<T>, Failure<AccountsError>>,
        rebuild: impl FnOnce(String) -> Result<T, Refusal>,
    ) -> Result<(T, bool), Refusal>
    where
        T: Serialize + serde::de::DeserializeOwned + attestations::Answered,
        R: Serialize,
    {
        // Bound to the request line and to the change asked, the target with its body.
        let request = RequestKey::of(idempotency, operation, &(target, request))?;
        let mutations = self.mutations.as_ref().ok_or_else(|| {
            unavailable("no mutation journal is open on this process: nothing was applied")
        })?;
        // The engine's handle runs one domain; the others run on a handle of their own.
        let handle = if domain == mutations.domain() {
            mutations.clone()
        } else {
            mutations.for_domain(domain)
        };
        let exclusive = self.issuing.exclusive();
        let outcome = handle
            .run_checked(
                Begin {
                    domain,
                    operation,
                    action,
                    // Every principal this Plane admits with a token was vouched for by this
                    // Plane: its identifier is kept beside the principal's.
                    initiator: Initiator::Principal {
                        name: principal.to_owned(),
                        issuer: Identifier::parse(principal)
                            .ok()
                            .map(|_| self.own.to_string()),
                    },
                    request,
                    target: Some(target.to_owned()),
                },
                check,
                |applying| {
                    self.issuing.raise().map_err(|error| {
                        Failure::Indeterminate(AccountsError::Unavailable(error))
                    })?;
                    apply(applying)
                },
            )
            .map_err(mutation_refusal)?;
        drop(exclusive);
        let (mut answered, applied) = match outcome {
            Outcome::Applied(value) => (value, true),
            Outcome::Replayed(value) => (value, false),
            Outcome::Reconciled { operation_id, .. } => (rebuild(operation_id.to_string())?, false),
        };
        // Whatever changed, this Host's Planes verify with it now.
        self.feed_trust();
        // Under `regulated`, witnessed once the Audit Plane, on another Host, acknowledged it;
        // asked after the commit, a retry included, never inside the transaction.
        if let (Some(answer), Some(witness)) = (answered.answer(), &self.witness) {
            answer.witnessed = witness.witnessed();
        }
        Ok((answered, applied))
    }

    /// `POST /authority/v1/tenants/{tenant}/service-accounts`: an account of `tenant`, with no
    /// right until `authority rights set` gives it one.
    pub fn create_account(
        &self,
        actor: &Actor,
        tenant: Tenant,
        create: CreateAccount,
    ) -> Result<AccountAnswer, Refusal> {
        let principal =
            self.admit_on(actor, operations::ACCOUNTS_WRITE, &tenant_resource(tenant))?;
        self.admitted(actor, Some(tenant), operations::ACCOUNTS_WRITE)?;
        let name = create.name.trim().to_owned();
        let now = self.now();
        let account = Account::new(tenant, &name, &create.description, now);
        let key = account.held_as();
        let rebuilt = |operation_id: String| {
            self.held(tenant, &name).map(|account| {
                self.account_answer(operation_id, &account, RevokedTokens::default(), now)
            })
        };
        self.transact(
            &principal,
            accounts::DOMAIN,
            "authority.accounts.create",
            actions::CREATED,
            &create.idempotency,
            &(tenant.to_string(), &create),
            &key,
            || {
                accounts::check_name(&name).map_err(AccountsError::Invalid)?;
                if self.accounts.get(tenant, &name)?.is_some() {
                    return Err(AccountsError::Conflict(format!(
                        "the service account `{name}` of the tenant `{tenant}` exists"
                    )));
                }
                Ok(())
            },
            |applying| {
                self.account_recorded(
                    applying,
                    &principal,
                    tenant,
                    &AccountMutation::Created {
                        tenant: tenant.to_string(),
                        account: name.clone(),
                        description: account.description.clone(),
                        created_at: now,
                    },
                )?;
                let written = self
                    .accounts
                    .create(Some(applying), account.clone(), &principal, now)
                    .map_err(failure)?;
                Ok(Applied {
                    revision: written.revision,
                    target: Some(written.held_as()),
                    value: self.account_answer(
                        applying.operation_id().to_string(),
                        &written,
                        RevokedTokens::default(),
                        now,
                    ),
                })
            },
            rebuilt,
        )
        .map(|(answer, _)| answer)
    }

    /// The answer of a change of `account`, as the change left it.
    fn account_answer(
        &self,
        operation_id: String,
        account: &Account,
        revoked: RevokedTokens,
        now: u64,
    ) -> AccountAnswer {
        AccountAnswer {
            answer: self.answer(operation_id, account.revision, revoked, now, false),
            account: self.view(account),
        }
    }

    fn expect_revision(account: &Account, expected: Option<u64>) -> Result<(), AccountsError> {
        match expected {
            Some(expected) if expected != account.revision => {
                Err(AccountsError::Conflict(format!(
                    "the change expected revision {expected}, the account is at {}",
                    account.revision
                )))
            }
            _ => Ok(()),
        }
    }

    /// `PATCH /authority/v1/tenants/{tenant}/service-accounts/{name}`: the description.
    pub fn update_account(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        update: UpdateAccount,
    ) -> Result<AccountAnswer, Refusal> {
        let principal =
            self.admit_on(actor, operations::ACCOUNTS_WRITE, &tenant_resource(tenant))?;
        self.admitted(actor, Some(tenant), operations::ACCOUNTS_WRITE)?;
        let held = self.held(tenant, name)?;
        let key = held.held_as();
        let now = self.now();
        // Decided again on the account as it stands when the change is applied.
        let changed = |current: &Account| {
            Self::expect_revision(current, update.expected_revision)?;
            Ok(Account {
                description: update.description.clone(),
                ..current.clone()
            })
        };
        self.transact(
            &principal,
            accounts::DOMAIN,
            "authority.accounts.update",
            actions::UPDATED,
            &update.idempotency,
            &update,
            &key,
            || changed(&held).map(|_| ()),
            |applying| {
                self.account_recorded(
                    applying,
                    &principal,
                    tenant,
                    &AccountMutation::Updated {
                        tenant: tenant.to_string(),
                        account: name.to_owned(),
                        description: update.description.clone(),
                    },
                )?;
                let written = self
                    .accounts
                    .update(Some(applying), tenant, name, &changed, &principal, now)
                    .map_err(failure)?;
                Ok(Applied {
                    revision: written.revision,
                    target: Some(written.held_as()),
                    value: self.account_answer(
                        applying.operation_id().to_string(),
                        &written,
                        RevokedTokens::default(),
                        now,
                    ),
                })
            },
            |operation_id| {
                self.held(tenant, name).map(|account| {
                    self.account_answer(operation_id, &account, RevokedTokens::default(), now)
                })
            },
        )
        .map(|(answer, _)| answer)
    }

    /// `POST /authority/v1/tenants/{tenant}/service-accounts/{name}/suspend` and `/resume`: the
    /// account's live tokens are `SUSPENDED` while it is, and `INVALID` once it resumes, which
    /// obtains new ones.
    pub fn set_account_status(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        suspended: bool,
        change: Change,
    ) -> Result<AccountAnswer, Refusal> {
        let principal =
            self.admit_on(actor, operations::ACCOUNTS_WRITE, &tenant_resource(tenant))?;
        self.admitted(actor, Some(tenant), operations::ACCOUNTS_WRITE)?;
        let held = self.held(tenant, name)?;
        let key = held.held_as();
        let subject = self.account_subject(tenant, name);
        let now = self.now();
        let (operation, action, wanted, from, to, change_made) = if suspended {
            (
                "authority.accounts.suspend",
                actions::SUSPENDED,
                Status::Suspended,
                status::VALID,
                status::SUSPENDED,
                AccountMutation::Suspended {
                    tenant: tenant.to_string(),
                    account: name.to_owned(),
                },
            )
        } else {
            // A resumed account obtains new tokens; those it held when suspended end for good,
            // so a suspension is never undone for a token somebody may have taken meanwhile
            // (BUG-0340).
            (
                "authority.accounts.resume",
                actions::RESUMED,
                Status::Active,
                status::SUSPENDED,
                status::INVALID,
                AccountMutation::Resumed {
                    tenant: tenant.to_string(),
                    account: name.to_owned(),
                },
            )
        };
        // Decided again on the account as it stands when the change is applied.
        let changed = |current: &Account| {
            if current.is_admin() {
                return Err(AccountsError::Conflict(
                    "`admin` is never suspended: there is always one account that can repair \
                     the others"
                        .to_owned(),
                ));
            }
            Self::expect_revision(current, change.expected_revision)?;
            Ok(Account {
                status: wanted,
                ..current.clone()
            })
        };
        self.transact(
            &principal,
            accounts::DOMAIN,
            operation,
            action,
            &change.idempotency,
            &change,
            &key,
            || changed(&held).map(|_| ()),
            |applying| {
                self.account_recorded(applying, &principal, tenant, &change_made)?;
                let written = self
                    .accounts
                    .update(Some(applying), tenant, name, &changed, &principal, now)
                    .map_err(failure)?;
                let revoked = self.revoke(
                    None,
                    &|token: &IssuedToken| token.subject == subject && token.status == from,
                    to,
                    &principal,
                    now,
                )?;
                Ok(Applied {
                    revision: written.revision,
                    target: Some(written.held_as()),
                    value: self.account_answer(
                        applying.operation_id().to_string(),
                        &written,
                        revoked,
                        now,
                    ),
                })
            },
            |operation_id| {
                self.held(tenant, name).map(|account| {
                    self.account_answer(operation_id, &account, RevokedTokens::default(), now)
                })
            },
        )
        .map(|(answer, _)| answer)
    }

    /// `DELETE /authority/v1/tenants/{tenant}/service-accounts/{name}`: its keys with it, every
    /// live token of it `INVALID`.
    pub fn delete_account(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        change: Change,
    ) -> Result<Deleted, Refusal> {
        let principal =
            self.admit_on(actor, operations::ACCOUNTS_WRITE, &tenant_resource(tenant))?;
        self.admitted(actor, Some(tenant), operations::ACCOUNTS_WRITE)?;
        let now = self.now();
        let key = accounts::key_of(tenant, name);
        let subject = self.account_subject(tenant, name);
        let held = self.accounts.get(tenant, name).map_err(refusal_of)?;
        self.transact(
            &principal,
            accounts::DOMAIN,
            "authority.accounts.delete",
            actions::DELETED,
            &change.idempotency,
            &change,
            &key,
            || {
                let held = held.as_ref().ok_or_else(|| {
                    AccountsError::NotFound(format!(
                        "no service account `{name}` in the tenant `{tenant}`"
                    ))
                })?;
                if held.is_admin() {
                    return Err(AccountsError::Conflict(
                        "`admin` is never deleted: there is always one account that can repair \
                         the others"
                            .to_owned(),
                    ));
                }
                Self::expect_revision(held, change.expected_revision)
            },
            |applying| {
                self.account_recorded(
                    applying,
                    &principal,
                    tenant,
                    &AccountMutation::Deleted {
                        tenant: tenant.to_string(),
                        account: name.to_owned(),
                    },
                )?;
                // The revision the caller expects is the account's when it is deleted.
                self.accounts
                    .delete(
                        Some(applying),
                        tenant,
                        name,
                        &|current| Self::expect_revision(current, change.expected_revision),
                        &principal,
                        now,
                    )
                    .map_err(failure)?;
                let revoked = self.revoke(
                    None,
                    &|token: &IssuedToken| token.subject == subject,
                    status::INVALID,
                    &principal,
                    now,
                )?;
                let revision = self.accounts.revision().map_err(failure)?;
                Ok(Applied {
                    revision,
                    target: Some(key.clone()),
                    value: Deleted {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            revision,
                            revoked,
                            now,
                            false,
                        ),
                        name: name.to_owned(),
                    },
                })
            },
            |operation_id| {
                Ok(Deleted {
                    answer: self.answer(
                        operation_id,
                        self.accounts.revision().map_err(refusal_of)?,
                        RevokedTokens::default(),
                        now,
                        false,
                    ),
                    name: name.to_owned(),
                })
            },
        )
        .map(|(deleted, _)| deleted)
    }

    /// `POST /authority/v1/tenants/{tenant}/service-accounts/{name}/keys`: the secret key
    /// answered once, by the call that made it; the engine keeps the answer without it.
    pub fn create_key(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        create: CreateKey,
    ) -> Result<KeyCreated, Refusal> {
        let principal =
            self.admit_on(actor, operations::ACCOUNTS_WRITE, &tenant_resource(tenant))?;
        self.admitted(actor, Some(tenant), operations::ACCOUNTS_WRITE)?;
        let held = self.held(tenant, name)?;
        let account_key = held.held_as();
        let now = self.now();
        let expires_at = create
            .expires_at
            .as_deref()
            .map(|text| parse_time(text, "expires_at"))
            .transpose()?;
        if expires_at.is_some_and(|expires| expires <= now) {
            return Err(invalid("`expires_at` is in the future"));
        }
        let access_key = access_keys::draw_access_key().map_err(unavailable)?;
        let secret = access_keys::draw_secret_key().map_err(unavailable)?;
        let secret_hash = access_keys::hash(&secret).map_err(unavailable)?;
        let key = AccessKey {
            access_key: access_key.clone(),
            secret_hash,
            created_at: now,
            expires_at,
        };
        // Decided again on the account as it stands when the key is added: the keys it holds
        // then are the ones the new key joins.
        let with_key = |current: &Account| {
            if current.live_keys(now).count() >= accounts::MAX_LIVE_KEYS {
                return Err(AccountsError::Conflict(format!(
                    "`{name}` holds {} live access keys already: delete one first",
                    accounts::MAX_LIVE_KEYS
                )));
            }
            let mut keys = current.keys.clone();
            keys.push(key.clone());
            Ok(Account {
                keys,
                ..current.clone()
            })
        };
        let (view, applied) = self.transact(
            &principal,
            accounts::DOMAIN,
            "authority.keys.create",
            actions::KEY_CREATED,
            &create.idempotency,
            &create,
            &account_key,
            || with_key(&held).map(|_| ()),
            |applying| {
                self.account_recorded(
                    applying,
                    &principal,
                    tenant,
                    &AccountMutation::KeyCreated {
                        tenant: tenant.to_string(),
                        account: name.to_owned(),
                        access_key: key.access_key.clone(),
                        verifier: Verifier(key.secret_hash.clone()),
                        created_at: key.created_at,
                        expires_at: key.expires_at,
                    },
                )?;
                let written = self
                    .accounts
                    .update(Some(applying), tenant, name, &with_key, &principal, now)
                    .map_err(failure)?;
                Ok(Applied {
                    revision: written.revision,
                    target: Some(written.held_as()),
                    value: (
                        self.answer(
                            applying.operation_id().to_string(),
                            written.revision,
                            RevokedTokens::default(),
                            now,
                            false,
                        ),
                        self.key_view(&key, now),
                    ),
                })
            },
            |_| {
                Err(conflict(
                    "the key was made before a restart and its secret is gone: delete it and \
                     make another",
                ))
            },
        )?;
        let (answer, view) = view;
        Ok(KeyCreated {
            answer,
            key: view,
            secret_key: if applied {
                secret.to_string()
            } else {
                String::new()
            },
        })
    }

    /// `DELETE /authority/v1/tenants/{tenant}/service-accounts/{name}/keys/{access_key}`: every
    /// live token it obtained `INVALID`; `admin`'s last live key that does not expire is never
    /// deleted.
    pub fn delete_key(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        access_key: &str,
        change: Change,
    ) -> Result<KeyDeleted, Refusal> {
        let principal =
            self.admit_on(actor, operations::ACCOUNTS_WRITE, &tenant_resource(tenant))?;
        self.admitted(actor, Some(tenant), operations::ACCOUNTS_WRITE)?;
        let held = self.held(tenant, name)?;
        let account_key = held.held_as();
        let now = self.now();
        // Decided again on the account as it stands when the key is removed: `admin`'s last
        // live key that never expires is judged among the keys it holds then.
        let without_key = |current: &Account| {
            if current.key(access_key).is_none() {
                return Err(AccountsError::NotFound(format!(
                    "`{name}` holds no access key {access_key}"
                )));
            }
            if current.is_admin() && !current.keeps_a_lasting_key_without(access_key, now) {
                return Err(AccountsError::Conflict(
                    "`admin`'s last live access key that does not expire is never deleted: make \
                     another without `--expires` first"
                        .to_owned(),
                ));
            }
            Ok(Account {
                keys: current
                    .keys
                    .iter()
                    .filter(|key| key.access_key != access_key)
                    .cloned()
                    .collect(),
                ..current.clone()
            })
        };
        self.transact(
            &principal,
            accounts::DOMAIN,
            "authority.keys.delete",
            actions::KEY_DELETED,
            &change.idempotency,
            &(access_key, &change),
            &account_key,
            || without_key(&held).map(|_| ()),
            |applying| {
                self.account_recorded(
                    applying,
                    &principal,
                    tenant,
                    &AccountMutation::KeyDeleted {
                        tenant: tenant.to_string(),
                        account: name.to_owned(),
                        access_key: access_key.to_owned(),
                    },
                )?;
                let written = self
                    .accounts
                    .update(Some(applying), tenant, name, &without_key, &principal, now)
                    .map_err(failure)?;
                let revoked = self.revoke(
                    None,
                    &|token: &IssuedToken| token.access_key == access_key,
                    status::INVALID,
                    &principal,
                    now,
                )?;
                Ok(Applied {
                    revision: written.revision,
                    target: Some(written.held_as()),
                    value: KeyDeleted {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            written.revision,
                            revoked,
                            now,
                            false,
                        ),
                        access_key: access_key.to_owned(),
                    },
                })
            },
            |operation_id| {
                Ok(KeyDeleted {
                    answer: self.answer(
                        operation_id,
                        self.held(tenant, name)?.revision,
                        RevokedTokens::default(),
                        now,
                        false,
                    ),
                    access_key: access_key.to_owned(),
                })
            },
        )
        .map(|(deleted, _)| deleted)
    }

    /// `POST /authority/v1/tokens/{jti}/revoke`: `INVALID` in its list, at once here and on each
    /// Plane once it holds the list; under `tokens.revoke` on what its `sub`'s tenant owns, or
    /// by the token's own bearer.
    pub fn revoke_token(
        &self,
        actor: &Actor,
        jti: &str,
        revoke: RevokeToken,
    ) -> Result<TokenRevoked, Refusal> {
        let id = tokens::parse_id(jti).ok_or_else(|| not_found(format!("no token `{jti}`")))?;
        // A bearer may always end its own token: that widens nothing. Any other is
        // `tokens.revoke`'s, on the tenant the token's subject names.
        let principal = match own_token(actor, jti) {
            Some(principal) => principal,
            None => {
                let owner = self
                    .registry
                    .token(&id)
                    .map_err(unavailable)?
                    .and_then(|token| token::tenant_of(&token.subject))
                    .map_or_else(resource, tenant_resource);
                self.admit_on(actor, operations::TOKENS_REVOKE, &owner)?
            }
        };
        let now = self.now();
        let rebuild = |operation_id: String| {
            let token = self
                .registry
                .token(&id)
                .map_err(unavailable)?
                .ok_or_else(|| not_found(format!("no token `{jti}`")))?;
            Ok(TokenRevoked {
                answer: self.answer(
                    operation_id,
                    self.registry.revision().map_err(unavailable)?,
                    RevokedTokens::default(),
                    now,
                    false,
                ),
                token: self.token_view(&token),
            })
        };
        self.transact(
            &principal,
            tokens::DOMAIN,
            "authority.tokens.revoke",
            actions::TOKEN_REVOKED,
            &revoke.idempotency,
            &revoke,
            jti,
            || {
                let token = self
                    .registry
                    .token(&id)
                    .map_err(|error| AccountsError::Unavailable(error.to_string()))?
                    .ok_or_else(|| AccountsError::NotFound(format!("no token `{jti}`")))?;
                if token.status == status::INVALID {
                    return Err(AccountsError::Conflict(format!(
                        "the token `{jti}` is revoked already"
                    )));
                }
                Ok(())
            },
            |applying| {
                let tenant = self
                    .registry
                    .token(&id)
                    .map_err(token_failure)?
                    .and_then(|token| token::tenant_of(&token.subject))
                    .unwrap_or(Tenant::Administration);
                self.revocation_recorded(
                    applying,
                    &principal,
                    tenant,
                    &Revocation::Token {
                        jti: uuid_text(&id),
                    },
                )?;
                let revoked = self.revoke(
                    Some(applying),
                    &|token: &IssuedToken| token.jti == id,
                    status::INVALID,
                    &principal,
                    now,
                )?;
                let token = self
                    .registry
                    .token(&id)
                    .map_err(token_failure)?
                    .ok_or_else(|| failure(AccountsError::NotFound(format!("no token `{jti}`"))))?;
                let revision = self.registry.revision().map_err(token_failure)?;
                Ok(Applied {
                    revision,
                    target: Some(jti.to_owned()),
                    value: TokenRevoked {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            revision,
                            revoked,
                            now,
                            false,
                        ),
                        token: self.token_view(&token),
                    },
                })
            },
            rebuild,
        )
        .map(|(view, _)| view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_names_the_rule_never_the_cause() {
        assert_eq!(TokenRefusal::InvalidClient.status(), 401);
        assert_eq!(TokenRefusal::SlowDown(3).status(), 429);
        assert_eq!(
            TokenRefusal::InvalidTarget("x".to_owned()).error(),
            "invalid_target"
        );
        assert_eq!(
            TokenRefusal::InvalidAuthorizationDetails("x".to_owned()).error(),
            "invalid_authorization_details"
        );
        assert_eq!(TokenRefusal::TenantForbidden("x".to_owned()).status(), 403);
        assert_eq!(
            TokenRefusal::InvalidClient.description(),
            "the client could not be authenticated"
        );
        let limiter = Limiter::default();
        for _ in 0..3 {
            limiter
                .admit("k", 3, 60)
                .unwrap_or_else(|_| unreachable!("admitted"));
        }
        assert!(matches!(
            limiter.admit("k", 3, 61),
            Err(TokenRefusal::SlowDown(59))
        ));
        assert!(limiter.admit("k", 3, 120).is_ok(), "a new minute");
        assert_eq!(
            source_key("2001:db8:1:2:3:4:5:6"),
            "source:2001:db8:1:2::/64"
        );
    }

    /// A bearer names its own token by its `jti`, however it is spelt; any other `jti`, or a
    /// caller without a token, is left to `tokens.revoke`.
    #[test]
    fn a_bearer_may_revoke_its_own_token_only() {
        use permguard_core::authz::{ActorContext, Credential, Principal, Selector, TokenGrant};

        const SUB: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing";
        let jti = "0198f2aa-0000-7000-8000-000000000001";
        let bearer = Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject("https://authority.test", SUB)
                .unwrap_or_else(|_| unreachable!("a principal")),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard://acme.com/global/eu-west-1/authority-plane".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Bearer,
                details: vec![AuthorizationDetail {
                    actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                    selector: Selector::parse("plane/data/*")
                        .unwrap_or_else(|_| unreachable!("a selector")),
                }],
                jti: jti.to_owned(),
                list_uri: String::new(),
                list_iat: 0,
                list_digest: [0; 32],
                list_index: 0,
            },
        ));
        assert_eq!(own_token(&bearer, jti).as_deref(), Some(SUB));
        assert_eq!(
            own_token(&bearer, &jti.to_uppercase()).as_deref(),
            Some(SUB)
        );
        assert_eq!(
            own_token(&bearer, "0198f2aa-0000-7000-8000-000000000002"),
            None
        );
        assert_eq!(own_token(&bearer, "not-a-jti"), None);
        let certificate = Actor::Authenticated(ActorContext::new(
            Principal::bootstrap(&"ab".repeat(32)).unwrap_or_else(|_| unreachable!("a principal")),
            Credential::Certificate,
            None,
        ));
        assert_eq!(own_token(&certificate, jti), None);
        assert_eq!(own_token(&Actor::Anonymous, jti), None);
    }
}

#[cfg(test)]
mod signed_marks {
    #![allow(clippy::expect_used)]

    use permguard_host::storage::Dir;

    use super::*;
    use crate::marks::files::{FileMarks, SIGNED_MARKS};

    /// BUG-0278: 150 changes signed within a few seconds run `iat` ahead of the clock by about as
    /// many seconds; the mark kept on the volume makes the first list a restarted process signs
    /// strictly later than every list signed before, which a fixed lead did not.
    #[test]
    fn a_restarted_authority_signs_past_every_list_it_signed_before() {
        let root = std::env::temp_dir().join(format!(
            "permguard-authority-marks-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        let store = FileMarks::new(Dir::open(&root).expect("the directory"));
        let list = [7u8; 16];
        let start = 1_794_213_639;

        let mut held = None;
        let mut marks = BTreeMap::new();
        for change in 0..150 {
            let now = start + change / 40;
            let iat = next_iat(held, marks.get(&list).copied(), false, now);
            assert!(held.is_none_or(|before| iat > before), "strictly later");
            held = Some(iat);
            marks.insert(list, iat);
            store.keep(&marks).expect("kept");
        }
        let last = held.expect("signed");
        assert!(last >= start + 145, "ahead of the clock: {last}");

        // Restarted a second later: what the volume says, not the fixed lead.
        let reopened = store.held();
        assert_eq!(reopened.get(&list), Some(&last));
        let first = next_iat(None, reopened.get(&list).copied(), true, start + 5);
        assert!(first > last, "{first} after {last}");
        assert!(
            start + 5 + INHERITED_AHEAD < last,
            "the fixed lead alone would have dated it before"
        );

        // With no mark, the fixed lead still applies to an inherited list; a fresh list is now.
        assert_eq!(next_iat(None, None, true, 100), 100 + INHERITED_AHEAD);
        assert_eq!(next_iat(None, None, false, 100), 100);
        assert_eq!(next_iat(Some(250), None, false, 100), 251);
        assert_eq!(next_iat(Some(5), Some(300), true, 100), 301);

        // A file that does not read is no mark.
        std::fs::write(root.join(SIGNED_MARKS), b"not json").expect("written");
        assert!(store.held().is_empty());
    }
}
