// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's facade (`2-security/8`): every operation of `/authority/v1` and
//! `permguard.authority.v1`, defined once; the transports decode, hand the actor to it and map
//! its answer.
//!
//! | Part             | Here                                                                         |
//! | ---------------- | ---------------------------------------------------------------------------- |
//! | token endpoint   | a credential, proved by its Identity Source and admitted by its identity, for a token of one destination (`token`) |
//! | keys and lists   | the `tokens` and `trust` key sets, bound to the Host identity; each list signed again on a change or its `ttl` |
//! | published        | the Identity Sources, one document signed with `trust` (`publication`)     |
//! | trust            | the key set and every list handed to this Host in-process, after each change  |
//! | identity sources | of a tenant, at runtime, one security mutation of `authority.identity-sources` each (`identity_sources`); `/token`'s first step (`proved`), and a JWT's (`assertion`) |
//! | identities       | by tenant, their assignments with them, one security mutation of `authority.identities` each, recorded whole (`identities`); the permission catalogue, read-only |
//! | tokens           | listed and revoked, a revocation one mutation of `authority.tokens`           |
//! | revocations      | a Host revoked, keys denied; every revocation a security mutation (`revocations`) |

mod answers;
mod assertion;
mod deletion;
mod exports;
mod fetched;
mod identities;
mod identity_sources;
mod plans;
mod platform;
mod proved;
mod publication;
mod revocations;
mod token;

pub use deletion::TenantRemoved;
pub use exports::{Exported, fits_apply};
pub use fetched::{FirstJwks, Kept, NotKept, merged};
pub use identities::{
    ApplyIdentities, AttachPermission, Bootstrapped, ChangeIdentity, CreateIdentity,
    DEFAULT_MAX_SESSION, DetachPermission, IdentitiesDocument, IdentityDocument, UpdateIdentity,
};
pub use identity_sources::{
    ApplyIdentitySources, IdentitySourceAction, IdentitySourcesDocument, WriteIdentitySource,
};
pub use plans::{
    ApprovePlan, DIRECTORY as PLANS_DIRECTORY, DOMAIN as PLANS_DOMAIN, HeldPlan, PlanApproved,
    STORE as PLANS_STORE,
};
pub use publication::{
    DIRECTORY as PUBLISHED_DIRECTORY, PUBLISHED_DOCUMENT, Published, Publishing,
    STORE as PUBLISHED_STORE, last_published,
};
pub use revocations::{KeysReported, ReportKeys, RevokeHost};
pub use token::{DEFAULT_LIFETIME, WORKLOAD_LIFETIME, scope_words};

use permguard_core::idempotency::Idempotency;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_authority_contract::claims::SCOPE_TYPE;
use permguard_authority_contract::dpop;
use permguard_authority_contract::management::{ManagementAnswer, Token, TokenList, TokenRevoked};
use permguard_authority_contract::metadata::AuthorizationServerMetadata;
use permguard_authority_contract::status::{StatusList, StatusListClaims};
use permguard_authority_contract::token::{CLIENT_CREDENTIALS, TokenAnswer};
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{Actor, AuthorizationDetail, Resource, operations};
use permguard_core::extension::{Admission, PermissionPolicy, TenantDirectory};
use permguard_core::identifier::{PermguardId, Tenant, Uuid};
use permguard_core::platform::PlatformRecord;
use permguard_core::{AccessDenial, ApiError, ErrorClass, Fact, Refusal, Subject, codes};
use permguard_host::authz::{AuthorityTrust, Authorization};
use permguard_host::composition::{
    AccessTokenV1, AuditHandle, AuditSchema, Jws, MutationHandle, Signer, StatusListTokenV1,
};
use permguard_host::operations::journal::{Initiator, RequestKey};
use permguard_host::operations::mutation::{
    Applied, Applying, Begin, Failure, MutationError, Outcome,
};
use permguard_host::time::TimeGuard;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::identities::Move;
use crate::identity_sources::IdentitySourceKind;
use crate::issuing::Issuing;
use crate::marks::MarkStore;
use crate::ports::{IdentityDirectory, IdentitySourceRegistry, PermissionCatalog};
use crate::revocations::{Revocation, Revoked};
use crate::security::Counter;
use crate::state::Table;
use crate::tokens::{self, IssuedToken, TokenError, TokenStore, status};

/// Whether `identity` admitted `token`: one of its sources is the source that proved it (D-015,
/// at a key two identities share, the one that admitted the token's source applies).
fn admits_token(identity: &crate::identities::Identity, token: &IssuedToken) -> bool {
    token.identity_source.as_ref().is_some_and(|source| {
        identity
            .sources
            .iter()
            .any(|held| held.to_string() == *source)
    })
}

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
        permguard_host::audit::AUDIT_TOKENS_COMPLETED,
    ];
}

/// The mutations' audit actions, registered by the Host.
pub mod actions {
    pub const TOKEN_REVOKED: &str = "authority.token.revoked";
    /// A Host revoked: its tokens end, and it gets none again.
    pub const HOST_REVOKED: &str = "authority.host.revoked";
    /// A revoked Host's keys a coordinator reported, denied (`keys.report`).
    pub const KEYS_REPORTED: &str = "authority.keys.reported";
    /// Every revocation, whole, with its `security_seq`.
    pub const REVOCATION_RECORDED: &str = permguard_host::audit::AUDIT_REVOCATION_RECORDED;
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

/// The token requests per source within a minute.
pub const SOURCE_REQUESTS_PER_MINUTE: u32 = 300;
/// The most bytes a token takes.
pub const MAX_TOKEN_BYTES: usize = permguard_host_core::token::MAX_TOKEN_BYTES;
/// The most bytes a list token takes.
pub const MAX_LIST_TOKEN_BYTES: usize = permguard_host::authz::status_lists::MAX_LIST_TOKEN_BYTES;
/// The edition this build serves.
pub const EDITION: &str = "community";

/// What a token request carries, its fields read once.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TokenRequest {
    pub grant_type: String,
    /// The identifier a certificate attests, or an SVID's SPIFFE ID.
    pub client_id: String,
    /// Operations, space separated, narrowing what the assignments give.
    pub scope: Option<String>,
    /// Elements of the scope type, as JSON, narrowing what the assignments give (RFC 9396).
    pub authorization_details: Option<String>,
    /// The destination's identifier (RFC 8707); the Authority Plane when left out.
    pub resource: Option<String>,
    pub requested_lifetime: Option<u64>,
    /// The certificate chain the request's TLS connection presented, end entity first, as the
    /// handshake proved its key; never one a proxy asserted.
    pub chain: Vec<Vec<u8>>,
    /// `client_assertion_type`, when one came: [`permguard_authority_contract::token::JWT_BEARER`].
    pub client_assertion_type: Option<String>,
    /// `client_assertion`, a JWT of an `oidc` source (RFC 7523, section 2.2); empty when none came.
    pub client_assertion: Zeroizing<String>,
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
            .field("assertion", &!self.client_assertion.is_empty())
            .field("dpop", &self.dpop.is_some())
            .finish_non_exhaustive()
    }
}

/// What a caller is told when the source of its JWT holds as many spent `jti`s as it may.
pub const ASSERTIONS_HELD: &str = "too many client assertions are held unexpired: ask again later";
/// What a caller is told when the source of its certificate records as many as it may.
pub const CERTIFICATES_HELD: &str =
    "too many certificates are recorded until they end: ask again later";

/// The most certificates one `x509` source records, of the
/// [`crate::tokens::MAX_CERTIFICATES_PER_SOURCE`] it may: which source it is, no label says and
/// the log does.
pub const CERTIFICATES_RECORDED: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_authority_certificates_recorded",
    "Certificates not ended that the Identity Source nearest to its bound of 100000 records; at the bound a certificate not recorded yet gets no token.",
);
/// From how many certificates a source is said, in the log, to be near its bound: 80 % of it.
const CERTIFICATES_NEAR_BOUND: u64 = crate::tokens::MAX_CERTIFICATES_PER_SOURCE as u64 / 10 * 8;

/// Why a token request was refused (RFC 6749 §5.2, RFC 8707, RFC 9396): a refusal says which rule
/// failed, never which key or source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenRefusal {
    InvalidRequest(String),
    InvalidClient,
    /// A JWT of an `oidc` source refused: answered `invalid_client`, naming no source; the trail
    /// and the log record the reason, its code (`req1-iam-community.md` Present the JWT at
    /// `/token`, SEC-063).
    Assertion(&'static str),
    /// The source of a credential holds as many entries as it may, a JWT's spent `jti`s (SEC-064)
    /// or the certificates given a token: refused until entries end, never admitted unrecorded.
    /// Carries what the caller is told, [`ASSERTIONS_HELD`] or [`CERTIFICATES_HELD`].
    RateLimited(&'static str),
    InvalidScope(String),
    /// A `resource` the caller may not have (RFC 8707).
    InvalidTarget(String),
    /// `authorization_details` malformed, of another `type`, or beyond the assignments (RFC 9396).
    InvalidAuthorizationDetails(String),
    UnsupportedGrantType(String),
    /// A principal's tenant the directory does not hold.
    TenantUnknown(String),
    /// An element outside the caller's tenant, or a permission its policy refuses: the stored state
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
            Self::InvalidClient | Self::Assertion(_) => codes::iam::INVALID_CLIENT,
            Self::RateLimited(_) => codes::host::RATE_LIMITED,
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
            Self::InvalidClient | Self::Assertion(_) => 401,
            Self::TenantForbidden(_) | Self::TenantFenced | Self::Admission(_) => 403,
            Self::SlowDown(_) | Self::RateLimited(_) => 429,
            Self::Unavailable(_) => 503,
            _ => 400,
        }
    }

    /// Why it was refused, as the trail and the log record it: a refused JWT's reason, else the
    /// `error` it answers.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Assertion(reason) => reason,
            other => other.error(),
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
            Self::InvalidClient | Self::Assertion(_) => {
                "the client could not be authenticated".to_owned()
            }
            Self::RateLimited(held) => (*held).to_owned(),
            Self::Dpop(refusal) => refusal.sentence().to_owned(),
            Self::TenantFenced => "the caller's tenant is fenced: it gets no token".to_owned(),
            Self::SlowDown(_) => "too many token requests: slow down".to_owned(),
            Self::Unavailable(_) => "the token endpoint cannot answer now".to_owned(),
        }
    }
}

fn refused(class: ErrorClass, code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::new(class, code, message)
}

fn invalid(message: impl Into<String>) -> Refusal {
    refused(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        message,
    )
}

/// The bearer's principal, when `jti` names the very token it presents; never for a token that
/// reads only its bearer's own identity, which reaches no other route (Identities and permissions,
/// Its own identity).
fn own_token(actor: &Actor, jti: &str) -> Option<String> {
    let Actor::Authenticated(context) = actor else {
        return None;
    };
    let token = context.token()?;
    if permguard_core::authz::reads_only_its_own_identity(&token.details) {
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

/// What refuses a change of the Authority Plane's state, and what could not make it.
#[derive(Debug)]
pub enum ChangeError {
    /// A request the state would never hold.
    Invalid(String),
    /// What the change needs is not there.
    NotFound(String),
    /// What the change would make collides with what is there.
    Conflict(String),
    /// The state did not answer, or what it holds does not read: nothing is known of the change.
    Unavailable(String),
    /// A rule refused the change, with its stable code: what a change judged again on the state
    /// it applies to answers.
    Refused(ApiError),
    /// A rule denied the change: what a change judged on the state answers `403`.
    Denied(AccessDenial),
}

/// A rule's refusal, inside the change it is judged in.
impl From<Refusal> for ChangeError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => Self::Refused(error),
            Refusal::Denied(denial) => Self::Denied(denial),
        }
    }
}

impl std::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(detail)
            | Self::NotFound(detail)
            | Self::Conflict(detail)
            | Self::Unavailable(detail) => f.write_str(detail),
            Self::Refused(error) => f.write_str(error.message()),
            Self::Denied(denial) => f.write_str(denial.message()),
        }
    }
}

impl std::error::Error for ChangeError {}

impl From<crate::ports::BackendError> for ChangeError {
    fn from(error: crate::ports::BackendError) -> Self {
        match error {
            crate::ports::BackendError::Invalid(detail) => Self::Invalid(detail),
            crate::ports::BackendError::Unavailable(detail) => Self::Unavailable(detail),
        }
    }
}

fn refusal_of(error: ChangeError) -> Refusal {
    match error {
        ChangeError::Refused(error) => Refusal::Api(error),
        ChangeError::Denied(denial) => Refusal::Denied(denial),
        ChangeError::Invalid(detail) => invalid(detail),
        ChangeError::NotFound(detail) => not_found(detail),
        ChangeError::Conflict(detail) => conflict(detail),
        other => unavailable(other),
    }
}

fn failure(error: ChangeError) -> Failure<ChangeError> {
    match error {
        ChangeError::Unavailable(_) => Failure::Indeterminate(error),
        other => Failure::Refused(other),
    }
}

fn token_failure(error: TokenError) -> Failure<ChangeError> {
    Failure::Indeterminate(ChangeError::Invalid(error.to_string()))
}

fn mutation_refusal(error: MutationError<ChangeError>) -> Refusal {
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

/// `details` as an answer carries them, each in the contract's words.
fn written(
    details: &[AuthorizationDetail],
) -> Vec<permguard_authority_contract::claims::AuthorizationDetail> {
    details.iter().map(AuthorizationDetail::written).collect()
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

/// `POST /authority/v1/tokens/{jti}:revoke`.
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
    /// The Authority Plane's own identifier, read from its credential: its trust domain and
    /// partition are everything it governs.
    pub own: PermguardId,
    pub registry: Arc<dyn TokenStore>,
    /// The identities, each with its assignments and the sources it admits.
    pub identities: Arc<dyn IdentityDirectory>,
    /// The Identity Sources, each with its settings.
    pub identity_sources: Arc<dyn IdentitySourceRegistry>,
    /// The permission catalogue.
    pub permissions: Arc<dyn PermissionCatalog>,
    /// The moves of Data Planes to another cluster, beside the identities.
    pub moves: Arc<dyn Table<Move>>,
    /// The space's `security_seq`.
    pub security: Counter,
    /// The plans of the changes `operations.dual_control` holds until a second principal approves.
    pub plans: Arc<dyn Table<plans::HeldPlan>>,
    /// The Hosts revoked and the keys denied: what bars a token beside the Identity Sources.
    pub revocations: Arc<dyn Table<Revoked>>,
    /// The token endpoint's DPoP nonce and `jti` cache: a proof sent to `/token` is accepted
    /// once, with the nonce this replica gave.
    pub dpop: Arc<permguard_host::authz::dpop::Replica>,
    pub issuing: Issuing,
    pub tokens: Option<Signer<AccessTokenV1>>,
    pub lists: Option<Signer<StatusListTokenV1>>,
    /// What publishes the key sets and the Identity Sources: none without a `trust` key set and a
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
    pub policy: Arc<dyn PermissionPolicy>,
    pub admission: Arc<dyn Admission>,
    /// The kinds of Identity Source served beside Community's `x509`, `spiffe` and `oidc`, each
    /// composed in at build time: none in Community.
    pub kinds: Vec<Arc<dyn IdentitySourceKind>>,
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
    /// The CA certificates of `platform.anchor`, DER, as its Host's configuration names them:
    /// what the trust root's source `anchor` must hold. None in an offline command given no
    /// configuration, which then writes no `anchor`.
    pub platform_anchor: Option<Vec<Vec<u8>>>,
}

/// The Authority Plane's facade: one per process, shared by both transports.
pub struct Authority {
    own: PermguardId,
    registry: Arc<dyn TokenStore>,
    identities: Arc<dyn IdentityDirectory>,
    identity_sources: Arc<dyn IdentitySourceRegistry>,
    permissions: Arc<dyn PermissionCatalog>,
    moves: Arc<dyn Table<Move>>,
    plans: Arc<dyn Table<plans::HeldPlan>>,
    revocations: Arc<dyn Table<Revoked>>,
    dpop: Arc<permguard_host::authz::dpop::Replica>,
    counter: Counter,
    /// What its own listener verifies a client certificate against: the sources, followed.
    listener: Arc<crate::listener::ListenerTrust>,
    issuing: Issuing,
    tokens: Option<Signer<AccessTokenV1>>,
    lists: Option<Signer<StatusListTokenV1>>,
    publishing: Option<Publishing>,
    /// One publication of the Identity Sources at a time in this process.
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
    policy: Arc<dyn PermissionPolicy>,
    admission: Arc<dyn Admission>,
    /// Every kind of Identity Source served: Community's, then those composed.
    kinds: Vec<Arc<dyn IdentitySourceKind>>,
    platform: Option<Arc<permguard_host::platform::HeldPlatform>>,
    successions: Option<Arc<dyn Table<crate::successions::Held>>>,
    restored: Option<u64>,
    max_staleness: u64,
    max_clock_skew: u64,
    dual_control: bool,
    /// The CA certificates of `platform.anchor`, DER: what `anchor` must hold.
    platform_anchor: Option<Vec<Vec<u8>>>,
    limiter: Limiter,
    /// Whether the shared backend does not answer: no token is issued while it does not
    /// (BUG-0383). `None` on a volume.
    outage: Option<permguard_host::backend::Outage>,
    /// What tells whether the Audit Plane witnessed a change of this space (`witnessed` under
    /// `regulated`); `None` when the Host composes no shipper, and then nothing is witnessed.
    witness: Option<permguard_host::audit::witness::SpaceWitness>,
    /// The `oidc` sources whose JWKS a JWT found lacking its `kid`, by source: when the fetch was
    /// last asked, and whether the fetcher has yet to take it.
    jwks_wanted: Mutex<BTreeMap<String, (u64, bool)>>,
    /// The sources the log said are near the bound of their certificates, and that still are.
    near_bound: Mutex<BTreeSet<String>>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("issuer", &self.issuer)
            .field("identities", &self.identities.revision().ok())
            .finish_non_exhaustive()
    }
}

/// What a token issued is recorded with.
#[derive(Debug, Clone)]
pub struct Issued {
    pub answer: TokenAnswer,
    /// Its `sub`, a Permguard ID (D-023).
    pub subject: PermguardId,
    /// What the request named as its client, as written: the identifier its credential proves when
    /// it names none. A request may name its client otherwise, a SPIFFE ID for an SVID, so this is
    /// the request's text, recorded as it came, never read back as an identifier.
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
        let kinds =
            crate::identity_sources::kinds::served(&parts.kinds).map_err(TokenError::Invalid)?;
        // Every change is made in its turn among the tokens, whatever its domain.
        let mutations = parts
            .mutations
            .map(|handle| parts.issuing.ordering(handle))
            .transpose()
            .map_err(TokenError::Invalid)?;
        Ok(Self {
            kinds,
            inherited,
            marks: Mutex::new(marks),
            mark_store: parts.marks,
            moves: parts.moves,
            counter: parts.security,
            own: parts.own,
            registry: parts.registry,
            identities: parts.identities,
            identity_sources: parts.identity_sources,
            permissions: parts.permissions,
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
            mutations,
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
            platform_anchor: parts.platform_anchor,
            signed: Mutex::default(),
            limiter: Limiter::default(),
            outage: None,
            witness: None,
            jwks_wanted: Mutex::default(),
            near_bound: Mutex::default(),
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

    /// Follows the Identity Sources when their revision moved, here or on another replica:
    /// rebuilds the listener's trust and swaps it without dropping a connection, and publishes
    /// them again ([`Self::identity_sources_document`]), at least every 15 minutes whatever
    /// moved. A store that does not answer leaves what it had, and says so.
    pub fn follow_identity_sources(&self) {
        self.publish_identity_sources();
        match self.listener.follow(&*self.identity_sources) {
            Ok(true) => tracing::info!(
                event.name = "authority.listener_trust_rebuilt",
                component = crate::COMPONENT,
                revision = self.listener.revision().unwrap_or_default(),
                "the token listener's trust follows the Identity Sources"
            ),
            Ok(false) => {}
            Err(error) => tracing::warn!(
                event.name = "authority.listener_trust_unread",
                component = crate::COMPONENT,
                error = %error,
                "the Identity Sources did not read: the token listener keeps the trust it had"
            ),
        }
    }

    /// The issuer every token names.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The permission catalogue.
    pub fn permissions(&self) -> &Arc<dyn PermissionCatalog> {
        &self.permissions
    }

    /// The token registry.
    pub fn registry(&self) -> &Arc<dyn TokenStore> {
        &self.registry
    }

    /// The Authority Plane's own identifier.
    pub fn own(&self) -> &PermguardId {
        &self.own
    }

    /// The Identity Sources, through their port.
    pub fn identity_sources(&self) -> &Arc<dyn IdentitySourceRegistry> {
        &self.identity_sources
    }

    /// The identities, through their port.
    pub fn identities(&self) -> &Arc<dyn IdentityDirectory> {
        &self.identities
    }

    /// The kinds of Identity Source served, Community's first.
    pub fn kinds(&self) -> &[Arc<dyn IdentitySourceKind>] {
        &self.kinds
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

    /// Projects a security record of the change `applying` makes into the trail of `resource`, its
    /// owner's: `plane/authority/tenant/<t>` for a record of what a tenant's type `application`
    /// owns, `plane/authority` for one of type `administration`, a Host's or a Plane's, never
    /// filed under `tenant/platform` (D-007); before the change writes anything: a record the
    /// trail does not take refuses the change, nothing written.
    fn record_security(
        &self,
        applying: &Applying<'_>,
        action: &'static str,
        principal: &str,
        resource: &Resource,
        target: &str,
        facts: &[(&str, Fact<'_>)],
    ) -> Result<(), Failure<ChangeError>> {
        let mutations = self.mutations.as_ref().ok_or_else(|| {
            Failure::Refused(ChangeError::Unavailable(
                "no mutation journal is open on this process: nothing was applied".to_owned(),
            ))
        })?;
        let resource = resource.to_string();
        let operation_id = applying.operation_id();
        let event = permguard_core::AuditEvent::new(action, Subject::Principal(principal))
            .in_operation(operation_id.as_bytes(), permguard_core::AuditPhase::Intent)
            .with_outcome(permguard_core::AuditOutcome::Ok)
            .on(target)
            .in_resource(&resource)
            .with_facts(facts);
        mutations.engine().project(&event).map_err(|error| {
            Failure::Refused(ChangeError::Unavailable(format!(
                "the security trail did not take the change's record: {error}"
            )))
        })
    }

    /// Where the tokens and what changes them take their turns.
    #[cfg(test)]
    pub(crate) fn issuing(&self) -> &Issuing {
        &self.issuing
    }

    pub(crate) fn now(&self) -> u64 {
        self.time.now_secs()
    }

    /// Marks every live token `matches` picks `INVALID`, inside `applying` when given: what a
    /// change revokes, with the end of the longest of them that allowed `decision.evaluate`.
    pub(crate) fn revoke(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        by: &str,
        now: u64,
    ) -> Result<RevokedTokens, Failure<ChangeError>> {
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
            .invalidate(applying, &picked, by, now)
            .map_err(token_failure)?;
        Ok(RevokedTokens {
            count: count as u64,
            longest: longest.get(),
        })
    }

    /// What every change of a management API answers (Management APIs): `bounded`, since no Plane
    /// acknowledges identities, their permissions, or Identity Sources, by the commit plus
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
            Uuid::from_bytes(*list_id)
        )
    }

    /// The methods the token endpoint proves a caller by: every composed verifier's, once each, in
    /// the order they are asked.
    fn methods(&self) -> Vec<&'static str> {
        let mut methods: Vec<&'static str> = Vec::new();
        for method in self
            .kinds
            .iter()
            .flat_map(|kind| kind.methods().iter().copied())
        {
            if !methods.contains(&method) {
                methods.push(method);
            }
        }
        methods
    }

    /// The RFC 8414 authorization server metadata.
    pub fn metadata(&self) -> AuthorizationServerMetadata {
        AuthorizationServerMetadata {
            issuer: self.issuer.clone(),
            token_endpoint: format!("{}/authority/v1/token", self.issuer),
            jwks_uri: format!("{}/authority/v1/keys", self.issuer),
            grant_types_supported: vec![CLIENT_CREDENTIALS.to_owned()],
            token_endpoint_auth_methods_supported: self
                .methods()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            tls_client_certificate_bound_access_tokens: true,
            dpop_signing_alg_values_supported: dpop::ALGORITHMS.map(str::to_owned).into(),
            authorization_details_types_supported: vec![SCOPE_TYPE.to_owned()],
            response_types_supported: Vec::new(),
            scopes_supported: operations::ALL
                .iter()
                .copied()
                .chain(self.plane_operations.iter().map(String::as_str))
                .map(str::to_owned)
                .collect(),
            permguard_edition: EDITION.to_owned(),
            permguard_status_lists: format!("{}/authority/v1/status-lists", self.issuer),
        }
    }

    /// The id of every list a live token may name.
    pub fn list_ids(&self) -> Result<Vec<String>, Refusal> {
        Ok(self
            .registry
            .list_ids()
            .map_err(unavailable)?
            .into_iter()
            .map(|list_id| Uuid::from_bytes(list_id).to_string())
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
        let payload = StatusListClaims {
            iss: self.issuer.clone(),
            sub: self.list_uri(list_id),
            iat,
            exp: iat.saturating_add(self.timing.lifetime),
            ttl: self.timing.ttl,
            status_list: StatusList {
                bits: permguard_authority_contract::status::BITS,
                lst,
            },
        };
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
        trust.keep_named(
            &ids.iter()
                .map(|list_id| Uuid::from_bytes(*list_id).to_string())
                .collect::<Vec<_>>(),
        );
    }

    /// Retires the lists whose tokens have all expired: the plane's periodic pass.
    pub fn retire_expired(&self) -> Result<usize, Refusal> {
        self.registry
            .retire_expired(
                "authority",
                self.now(),
                crate::tokens::spent_kept(self.max_clock_skew),
            )
            .map_err(unavailable)
    }

    /// Measures how many certificates each source records at `now`: [`CERTIFICATES_RECORDED`] reads
    /// the most one of them does, and the log names a source that comes near its bound, once until
    /// it is below again. Each instance measures what its store holds.
    pub(crate) fn measure_certificates(&self, metrics: &permguard_core::Metrics, now: u64) {
        let recorded = match self.registry.certificates_recorded(now) {
            Ok(recorded) => recorded,
            Err(error) => {
                tracing::warn!(
                    event.name = "authority.certificates_unmeasured",
                    component = crate::COMPONENT,
                    error = %error,
                    "the certificates the Identity Sources record could not be counted"
                );
                return;
            }
        };
        let most = recorded.values().max().copied().unwrap_or_default();
        metrics.set(&CERTIFICATES_RECORDED, &[], most as f64);
        let mut said = self
            .near_bound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let near: BTreeSet<String> = recorded
            .iter()
            .filter(|(_, count)| **count >= CERTIFICATES_NEAR_BOUND)
            .map(|(source, _)| source.clone())
            .collect();
        for source in near.difference(&said) {
            tracing::warn!(
                event.name = "authority.certificates_near_bound",
                component = crate::COMPONENT,
                identity_source = %source,
                recorded = recorded.get(source).copied().unwrap_or_default(),
                most = crate::tokens::MAX_CERTIFICATES_PER_SOURCE,
                "an Identity Source records 80 % of the certificates it may: at the bound, one not \
                 recorded yet gets no token"
            );
        }
        *said = near;
    }

    /// Records a token issued, never the token.
    pub async fn record_issued(&self, issued: &Issued) {
        let Some(audit) = &self.audit else {
            return;
        };
        let principal = issued.subject.to_string();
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
        // What a caller claims is said only when it has the form of an identifier.
        let claimed = if PermguardId::parse(client_id).is_ok() {
            client_id
        } else {
            "unknown"
        };
        tracing::info!(
            event.name = "authority.token_refused",
            component = crate::COMPONENT,
            reason = refusal.reason(),
            client_id = claimed,
            source = source,
            "a token request was refused"
        );
        let Some(audit) = &self.audit else {
            return;
        };
        let facts = [
            ("client_id", Fact::Text(claimed)),
            ("reason", Fact::Text(refusal.reason())),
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
        let tenant = Tenant::parse(name).ok_or_else(unknown)?;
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

    /// The resource that owns `token`'s subject (Manage identities and permissions, Who): an
    /// Account's tenant resource; for `platform`, the resource of the identity that applies to
    /// the subject now, by its type, and `plane/authority` when none does, or for a Host or a
    /// Plane.
    fn token_owner(&self, token: &IssuedToken) -> Result<Resource, String> {
        let subject = &token.subject;
        let tenant = subject.tenant();
        if matches!(tenant, Tenant::Account(_)) {
            return Ok(tenant_resource(tenant));
        }
        let covering = self
            .identities
            .covering(subject)
            .map_err(|error| error.to_string())?;
        Ok(
            crate::identities::applying_for(&covering, subject, |identity| {
                admits_token(identity, token)
            })
            .map_or_else(resource, |identity| {
                crate::identities::check::identities_resource(identity.tenant, identity.r#type)
            }),
        )
    }

    fn token_view(&self, token: &IssuedToken) -> Token {
        Token {
            jti: token.jti_text(),
            subject: token.subject.to_string(),
            tenant: Some(token.subject.tenant().to_string()),
            audience: token.audience.to_string(),
            authorization_details: written(&token.details),
            identity_source: token.identity_source.clone(),
            issued_at: rfc3339(token.issued_at),
            expires_at: rfc3339(token.expires_at),
            status: status::name(token.status).to_owned(),
            status_list: self.list_uri(&token.list_id),
            index: token.index,
        }
    }

    /// `GET /authority/v1/tokens?status`, under `tokens.read` on `plane/authority`, or
    /// `GET /authority/v1/tenants/{tenant}/identities/{name}/tokens` for one identity's, the
    /// tokens whose `sub` it is the longest match for, on `plane/authority/tenant/<tenant>`.
    pub fn list_tokens(
        &self,
        actor: &Actor,
        identity: Option<(Tenant, &str)>,
        wanted: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Refusal> {
        let held = match identity {
            Some((tenant, name)) => Some(
                self.reached_identity(actor, operations::TOKENS_READ, tenant, name)?
                    .1,
            ),
            None => {
                self.admit_on(actor, operations::TOKENS_READ, &resource())?;
                None
            }
        };
        let identities = match &held {
            Some(_) => self.identities.all().map_err(unavailable)?,
            None => Vec::new(),
        };
        let wanted = wanted
            .filter(|wanted| !wanted.is_empty())
            .map(|wanted| {
                status::parse(wanted).ok_or_else(|| invalid("`status` is `valid` or `invalid`"))
            })
            .transpose()?;
        let live: Vec<IssuedToken> = self
            .registry
            .live_tokens(self.now())
            .map_err(unavailable)?
            .into_iter()
            .filter(|token| {
                held.as_ref().is_none_or(|held| {
                    crate::identities::applying_for(&identities, &token.subject, |identity| {
                        admits_token(identity, token)
                    })
                    .is_some_and(|applying| applying.reference() == held.reference())
                })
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
    /// answer, from the state. The change is made in its turn ([`crate::issuing`]): it waits for
    /// every token being issued, and none is issued beside it.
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
        check: impl FnMut() -> Result<(), ChangeError>,
        apply: impl FnMut(&Applying<'_>) -> Result<Applied<T>, Failure<ChangeError>>,
        rebuild: impl FnOnce(String) -> Result<T, Refusal>,
    ) -> Result<(T, bool), Refusal>
    where
        T: Serialize + serde::de::DeserializeOwned + answers::Answered,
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
                        issuer: PermguardId::parse(principal)
                            .ok()
                            .map(|_| self.own.to_string()),
                    },
                    request,
                    target: Some(target.to_owned()),
                },
                check,
                apply,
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
        // The published sources name the identities that admit them: a change of the identities
        // is published at once, as one of the sources is.
        if domain == crate::identities::DOMAIN {
            self.publish_identity_sources();
        }
        // Under `regulated`, witnessed once the Audit Plane, on another Host, acknowledged it;
        // asked after the commit, a retry included, never inside the transaction.
        if let (Some(answer), Some(witness)) = (answered.answer(), &self.witness) {
            answer.witnessed = witness.witnessed();
        }
        Ok((answered, applied))
    }

    /// `POST /authority/v1/tokens/{jti}:revoke`: `INVALID` in its list, at once here and on each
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
        // `tokens.revoke`'s, on what owns the token's subject: the resource of the identity that
        // applies to it now, by its tenant and type.
        let principal = match own_token(actor, jti) {
            Some(principal) => principal,
            None => {
                let owner = match self.registry.token(&id).map_err(unavailable)? {
                    Some(token) => self.token_owner(&token).map_err(unavailable)?,
                    None => resource(),
                };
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
                    .map_err(|error| ChangeError::Unavailable(error.to_string()))?
                    .ok_or_else(|| ChangeError::NotFound(format!("no token `{jti}`")))?;
                if token.status == status::INVALID {
                    return Err(ChangeError::Conflict(format!(
                        "the token `{jti}` is revoked already"
                    )));
                }
                Ok(())
            },
            |applying| {
                let owner = match self.registry.token(&id).map_err(token_failure)? {
                    Some(token) => self.token_owner(&token).map_err(|error| {
                        Failure::Refused(ChangeError::Unavailable(error.to_string()))
                    })?,
                    None => resource(),
                };
                self.revocation_recorded(
                    applying,
                    &principal,
                    &owner,
                    &Revocation::Token {
                        jti: Uuid::from_bytes(id).to_string(),
                    },
                )?;
                let revoked = self.revoke(
                    Some(applying),
                    &|token: &IssuedToken| token.jti == id,
                    &principal,
                    now,
                )?;
                let token = self
                    .registry
                    .token(&id)
                    .map_err(token_failure)?
                    .ok_or_else(|| failure(ChangeError::NotFound(format!("no token `{jti}`"))))?;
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
        use permguard_core::authz::{
            ActorContext, Authentication, Principal, Selector, TokenGrant,
        };

        const SUB: &str =
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
        let jti = "0198f2aa-0000-7000-8000-000000000001";
        let bearer = Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject("https://authority.test", SUB)
                .unwrap_or_else(|_| unreachable!("a principal")),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard://acme.com/global/eu-west-1/platform/authority-plane"
                    .to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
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
            Authentication::Certificate,
            None,
        ));
        assert_eq!(own_token(&certificate, jti), None);
        assert_eq!(own_token(&Actor::Anonymous, jti), None);
    }
}

#[cfg(test)]
mod signed_marks {
    #![allow(clippy::expect_used)]

    use permguard_host_core::storage::Dir;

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
