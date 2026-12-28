// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane, as a client sees it (`req1-iam-community.md` The contract of an Authority
//! Plane, Manage identities and permissions, Register the CA as an Identity Source): its two
//! levels, each a facade over REST and gRPC, the scheme of one URL deciding which (`https` or
//! `grpcs`, `http` or `grpc` on a loopback).
//!
//! | Level      | Facade         | Calls                                                                     |
//! | ---------- | -------------- | ------------------------------------------------------------------------- |
//! | runtime    | [`Authority`]  | the OAuth metadata, `/keys`, `/token`                                     |
//! | management | [`Management`] | identities with their permissions and tokens, Identity Sources, the permission catalogue, the tokens issued, the plans |
//!
//! Every resource of the management level is under its tenant, `/authority/v1/tenants/{tenant}/…`,
//! named by its name within it; an identifier, which holds `://` and `/`, goes in the query or the
//! body, never in the path; every action is a `:verb` method. The answers are the same views
//! whichever transport carried them, and a refusal the same `{class, code, message}`. Permguard
//! keeps no secret of any identity: a token is asked with the credential the TLS options present,
//! and no answer carries a credential.

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use permguard_authority_contract::claims::AuthorizationDetail;
use permguard_authority_contract::metadata::AuthorizationServerMetadata;
#[cfg(feature = "http")]
use permguard_authority_contract::paths;
use permguard_authority_contract::token::{CLIENT_CREDENTIALS, JWT_BEARER, TokenAnswer};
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

/// The tenant a list names to list every tenant the caller manages: never a tenant's name.
pub const EVERY_TENANT: &str = "-";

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

/// What every change of a management API answers (Management APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    /// `committed`, or `dry_run`.
    pub state: String,
    pub revision: u64,
    pub tokens_revoked: u64,
    pub propagation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}

// ---- Identity Sources -------------------------------------------------------------------------

/// One Identity Source as the API carries it: its `name`, its `kind`, its `state`, and the members
/// of its kind's settings, certificates whole, as the kind's schema in discovery describes them,
/// so a kind this client does not know is carried unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySource {
    /// Its name, the `{id}` of its identifier: left empty on a create, the Authority Plane gives it
    /// a UUID v7 and answers it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// `administration` or `application`, a source of `platform`'s: required at create, never
    /// changed; none for an Account ID tenant's, of type `application` by its tenant.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// `x509`, `spiffe`, `oidc`, or a kind the Authority Plane's discovery declares.
    pub kind: String,
    /// `active`, `disabled` or `retired`: answered, and read by `apply`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(flatten)]
    pub settings: serde_json::Map<String, serde_json::Value>,
}

/// One Identity Source listed, with its tenant and the identities that admit it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIdentitySource {
    pub tenant: String,
    /// The identities that admit it, of every tenant.
    pub identities: u64,
    #[serde(flatten)]
    pub identity_source: IdentitySource,
}

/// One page of a tenant's Identity Sources, with its revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceList {
    pub identity_sources: Vec<TenantIdentitySource>,
    pub revision: u64,
    /// Empty on the last page.
    #[serde(default)]
    pub next_page_token: String,
    /// On the first page, every two sources listed that hold together what one source alone may
    /// (One CA, one source), each pair once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlaps: Vec<IdentitySourceOverlap>,
}

/// Two Identity Sources that hold together what one source alone may: written before the rule
/// judged them as it does now, or read by the fetcher before it judged what it read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceOverlap {
    /// The two sources, each `<tenant>/<name>`.
    pub sources: Vec<String>,
    /// What they share: `trust_domain`, `issuer` (with its audience), a CA `certificate`, or the
    /// CAs of one `chain`.
    pub shared: String,
}

/// One Identity Source, with its tenant's revision, the identities that admit it, an `oidc`
/// source's JWKS in force, the last bundle the fetcher read and did not keep, and each of its
/// fetches that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceGot {
    pub identity_source: IdentitySource,
    pub revision: u64,
    /// The identities that admit it, of every tenant.
    pub identities: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Jwks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_material: Option<RefusedMaterial>,
    /// Each fetch of the source that failed, by the address it reads, while no fetch of that
    /// address since was kept or read again unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fetch_failed: Vec<FetchFailed>,
}

/// A fetch of a source that failed, the material held serving: the address it reads, why,
/// naming no source of another tenant and no credential, and since when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchFailed {
    pub url: String,
    /// When it first failed for this reason, seconds.
    pub at: u64,
    pub reason: String,
}

/// Material the fetcher read and did not keep, the material held serving: why, and since when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedMaterial {
    /// When it was first refused for this reason, seconds.
    pub at: u64,
    /// Why, naming no source of another tenant.
    pub reason: String,
}

/// An `oidc` source's JWKS as the Authority Plane holds it: where it is read, each key in force,
/// when it was read and until when it serves. Nothing of a JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Whether the URL came from the issuer's discovery document.
    pub from_discovery: bool,
    pub keys: Vec<JwksKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serves_until: Option<u64>,
    /// Whether it serves now: when not, no token is issued under the source.
    pub fresh: bool,
    /// Why the one fetch a create or an update tried read no JWKS, which the fetcher then reads
    /// on its schedule: none on `get`, and none once one is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_fetched: Option<String>,
}

/// One key of a JWKS in force: its `kid`, its type, and its RFC 7638 thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksKey {
    pub kid: String,
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    pub thumbprint: String,
}

/// What a change of one Identity Source answers: how far it went, the source, and an `oidc`
/// source's JWKS after its create or its update, what the one fetch tried read or why it read
/// none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceAnswer {
    pub answer: ManagementAnswer,
    pub identity_source: IdentitySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Jwks>,
}

/// What a source's `DELETE` answers: the source emptied, its name kept by its tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceDeleted {
    pub answer: ManagementAnswer,
    pub name: String,
}

/// One tenant's Identity Sources as `export` writes them and `apply` reads them: version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourcesDocument {
    pub version: u64,
    pub tenant: String,
    /// The type of `platform`'s sources it holds, each of them of it: required for `platform`,
    /// none for an Account ID tenant's.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// The tenant's revision at export, which `apply` compares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub identity_sources: Vec<IdentitySource>,
}

/// One source an apply adds, changes or retires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceChange {
    pub name: String,
    /// `added`, `changed` or `retired`.
    pub action: String,
}

/// What an apply of Identity Sources answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourcesApplied {
    pub answer: ManagementAnswer,
    pub changes: Vec<IdentitySourceChange>,
}

/// How an Identity Source is changed: against which revision of its tenant, and, under
/// `operations.dual_control`, the plan another principal approved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceTerms {
    pub expected_revision: Option<u64>,
    pub plan: Option<String>,
}

// ---- Identities ---------------------------------------------------------------------------------

/// One assignment: its id, a UUID kept until it is detached, and `<permission>@<selector>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    pub id: String,
    pub assignment: String,
}

/// The assignments of an identity toward one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub resource: String,
    pub assignments: Vec<Assignment>,
}

/// One identity: exact, its Permguard ID and the subject it maps from, or a prefix ending with
/// `/`; the sources it admits, its state and its permissions by destination. Never a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub tenant: String,
    pub name: String,
    /// `administration` or `application`, for an identity in an identity pool; none for a
    /// Host's or a Plane's.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// A bare name for its tenant's source, the source's identifier,
    /// `…/platform/identity-pool/default/identity-source/<name>`, for the platform's in an
    /// Account ID tenant's identity.
    pub sources: Vec<String>,
    /// `active` or `suspended`.
    pub state: String,
    pub description: String,
    pub permissions: Vec<Destination>,
    pub created_at: String,
    pub updated_at: String,
    /// Its tenant's revision.
    pub revision: u64,
}

/// One identity as a list shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub name: String,
    /// `administration` or `application`, for an identity in an identity pool; none for a
    /// Host's or a Plane's.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub identifier: String,
    pub sources: Vec<String>,
    pub state: String,
    pub assignments: usize,
    /// Asked by identifier: whether it is the longest match, the one that applies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub longest_match: bool,
}

/// The identities of one tenant, with its revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIdentities {
    pub tenant: String,
    pub revision: u64,
    pub identities: Vec<IdentitySummary>,
}

/// One page of identities, by tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityList {
    pub tenants: Vec<TenantIdentities>,
    /// Empty on the last page.
    #[serde(default)]
    pub next_page_token: String,
}

/// Which identities a list keeps: those that cover an identifier, longest first, and those that
/// admit a source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityFilter {
    pub identifier: Option<String>,
    pub source: Option<String>,
}

/// A new identity: its input by the kind of its source, `subject` for an exact identity, the
/// prefix `identifier` for a prefix one (Identities and permissions, One way to create).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewIdentity {
    pub name: String,
    /// `administration` or `application`: required for an identity whose identifier or prefix
    /// lies in an identity pool, refused for a Host's or a Plane's, never changed afterwards.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(default)]
    pub description: String,
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// A change of an identity: its description, the sources a prefix identity admits, against its
/// tenant's revision. Never its identifier, its subject or an exact identity's source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// What a change of one identity answers: how far it went, and the identity as it left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAnswer {
    pub answer: ManagementAnswer,
    pub identity: Identity,
}

/// One destination of one identity a change adds, removes or changes, before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityChange {
    pub action: String,
    pub identity: String,
    pub identifier: String,
    pub resource: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// What a shorter identity gives in its place, when one does (Widening).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub replaced_by: String,
}

/// What a change that removes, or applies a file, answers: how far it went, and each change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitiesAnswer {
    pub answer: ManagementAnswer,
    pub changes: Vec<IdentityChange>,
}

/// What a removal is taken against: the tenant's revision, and whether what a shorter identity
/// would reach in its place is let through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removal {
    pub expected_revision: Option<u64>,
    pub allow_widen: bool,
}

/// An identity's assignments by destination, each with its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentList {
    pub identity: String,
    pub identifier: String,
    pub permissions: Vec<Destination>,
    pub revision: u64,
}

/// Permissions attached toward `resource`, one assignment for each `<permission>@<selector>`; for
/// a moved Data Plane's new Control Plane, its barrier (Moving a Data Plane to another cluster).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attach {
    pub resource: String,
    pub assignments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    /// `stopped` or `expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier: Option<String>,
    /// With `expired`: seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_after: Option<u64>,
    /// Seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session: Option<u64>,
    /// Under `operations.dual_control`, the plan of a `stopped` barrier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

/// What attaching answers: the destination, the assignments the identity holds there and their
/// operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachAnswer {
    pub answer: ManagementAnswer,
    pub identity: String,
    pub identifier: String,
    pub resource: String,
    pub assignments: Vec<Assignment>,
    pub operations: Vec<String>,
}

/// What a detach takes away: one assignment by its id, or every assignment toward a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detached {
    Assignment(String),
    Destination(String),
}

/// An operation standing alone, and the permissions of the catalogue that give exactly it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Equivalent {
    pub operation: String,
    pub permissions: Vec<String>,
}

/// Which destination of an identity covers a resource, the permissions a token would carry and
/// their operations; changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explained {
    pub identity: String,
    /// `administration` or `application`, for an identity in an identity pool; none for a
    /// Host's or a Plane's.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub identifier: String,
    /// The longest destination that covers the resource; empty when none does.
    pub destination: String,
    pub permissions: Vec<String>,
    pub authorization_details: Vec<AuthorizationDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub equivalents: Vec<Equivalent>,
}

/// One destination of an identity in a file: `<permission>@<selector>` each.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationDocument {
    pub resource: String,
    pub assignments: Vec<String>,
}

/// One identity in a file, as `export` writes it and `apply` reads it: no credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDocument {
    pub name: String,
    /// Its type, for an identity in an identity pool: as `create` gave it, never changed by
    /// `apply`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<DestinationDocument>,
}

/// One tenant's identities in a file, version 1: `export` writes the tenant's revision, which
/// `apply` compares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitiesDocument {
    pub version: u32,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub identities: Vec<IdentityDocument>,
}

/// How a file is applied: with `prune` what the tenant holds and the file lacks is removed; with
/// `dry_run` the difference, nothing applied; `allow_widen` lets a shorter identity apply in a
/// removed one's place; `plan`, under `operations.dual_control`, for Identity Sources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyTerms {
    pub prune: bool,
    pub dry_run: bool,
    pub allow_widen: bool,
    pub plan: Option<String>,
}

// ---- Permissions ------------------------------------------------------------------------------

/// One permission of the catalogue: its class, `zone`, `member` or `platform`, its operations and
/// what it is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    pub name: String,
    pub class: String,
    pub operations: Vec<String>,
    pub description: String,
}

/// One page of the catalogue, with its version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionList {
    pub version: String,
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub next_page_token: String,
}

/// One identity whose assignments name a permission, toward one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    pub tenant: String,
    pub name: String,
    pub identifier: String,
    pub resource: String,
    pub assignment: String,
}

/// One page of a permission's holders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderList {
    pub permission: String,
    pub holders: Vec<Holder>,
    #[serde(default)]
    pub next_page_token: String,
}

// ---- Tokens and plans --------------------------------------------------------------------------

/// One token the Authority Plane issued; never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub jti: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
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

// ---- The two levels ---------------------------------------------------------------------------

/// The runtime level every Authority Plane serves, what every Plane and client needs.
pub trait Authority {
    /// The RFC 8414 metadata: the issuer and what it serves.
    fn metadata(&self) -> Result<AuthorizationServerMetadata, Failure>;
    /// The `authority.tokens` key set.
    fn keys(&self) -> Result<serde_json::Value, Failure>;
    /// A token for one destination, for the credential the connection presents.
    fn issue_token(&self, ask: &TokenAsk) -> Result<TokenAnswer, Failure>;
}

/// The management level, what Permguard Admin and the CLI use; an Authority Plane may leave it
/// out, and says so in discovery. A change takes its idempotency key, sent as `Idempotency-Key`,
/// none when empty.
pub trait Management {
    /// One page of `tenant`'s Identity Sources, or of every tenant's the caller manages for
    /// [`EVERY_TENANT`]; of `platform`'s, those of `source_type` alone when it names one.
    fn identity_sources(
        &self,
        tenant: &str,
        source_type: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<IdentitySourceList, Failure>;
    fn identity_source(&self, tenant: &str, name: &str) -> Result<IdentitySourceGot, Failure>;
    fn create_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        source: &IdentitySource,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure>;
    fn update_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        source: &IdentitySource,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure>;
    /// `:enable` when `enabled`, else `:disable`.
    fn set_identity_source_enabled(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        enabled: bool,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure>;
    fn retire_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure>;
    /// Empties a `retired` source no identity admits, its name kept by its tenant.
    fn delete_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceDeleted, Failure>;
    /// `tenant`'s sources in the format `apply` reads, of `source_type`, required for `platform`.
    fn export_identity_sources(
        &self,
        tenant: &str,
        source_type: Option<&str>,
    ) -> Result<IdentitySourcesDocument, Failure>;
    fn apply_identity_sources(
        &self,
        idempotency_key: &str,
        document: &IdentitySourcesDocument,
        terms: &ApplyTerms,
    ) -> Result<IdentitySourcesApplied, Failure>;

    /// One page of `tenant`'s identities, or of every tenant's the caller manages for
    /// [`EVERY_TENANT`], those `filter` keeps.
    fn identities(
        &self,
        tenant: &str,
        filter: &IdentityFilter,
        page_token: Option<&str>,
    ) -> Result<IdentityList, Failure>;
    fn identity(&self, tenant: &str, name: &str) -> Result<Identity, Failure>;
    fn create_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        identity: &NewIdentity,
    ) -> Result<IdentityAnswer, Failure>;
    fn update_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        update: &IdentityUpdate,
    ) -> Result<IdentityAnswer, Failure>;
    /// `:suspend` when `suspended`, else `:resume`.
    fn set_identity_suspended(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        suspended: bool,
        expected_revision: Option<u64>,
    ) -> Result<IdentityAnswer, Failure>;
    fn delete_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        removal: Removal,
    ) -> Result<IdentitiesAnswer, Failure>;
    /// Which destination of the identity covers `resource`, and what a token would carry.
    fn explain_identity(
        &self,
        tenant: &str,
        name: &str,
        resource: &str,
    ) -> Result<Explained, Failure>;
    /// The caller's own identity, of `tenant`, explained toward `resource`, the Authority Plane
    /// when `None`: what any bearer reads of itself without `identities.read`.
    fn whoami(&self, tenant: &str, resource: Option<&str>) -> Result<Explained, Failure>;
    fn assignments(&self, tenant: &str, name: &str) -> Result<AssignmentList, Failure>;
    fn attach_permission(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        attach: &Attach,
    ) -> Result<AttachAnswer, Failure>;
    fn detach_permission(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        detached: &Detached,
        removal: Removal,
    ) -> Result<IdentitiesAnswer, Failure>;
    /// One page of the tokens of the identity, those whose `sub` it is the longest match for.
    fn identity_tokens(
        &self,
        tenant: &str,
        name: &str,
        status: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Failure>;
    fn export_identities(&self, tenant: &str) -> Result<IdentitiesDocument, Failure>;
    fn apply_identities(
        &self,
        idempotency_key: &str,
        document: &IdentitiesDocument,
        terms: &ApplyTerms,
    ) -> Result<IdentitiesAnswer, Failure>;

    /// One page of the permission catalogue.
    fn permissions(&self, page_token: Option<&str>) -> Result<PermissionList, Failure>;
    fn permission(&self, name: &str) -> Result<Permission, Failure>;
    /// One page of the identities whose assignments name `name`, of `tenant` or of every tenant
    /// the caller manages.
    fn holders(
        &self,
        name: &str,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<HolderList, Failure>;

    /// One page of every token issued.
    fn tokens(&self, status: Option<&str>, page_token: Option<&str>) -> Result<TokenList, Failure>;
    fn revoke_token(&self, idempotency_key: &str, jti: &str) -> Result<TokenRevoked, Failure>;
    fn plan(&self, id: &str) -> Result<Plan, Failure>;
    fn approve_plan(&self, idempotency_key: &str, id: &str) -> Result<Plan, Failure>;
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

/// The management level of the Authority Plane at `url`: REST for `https`/`http`, gRPC for
/// `grpcs`/`grpc`, the bearer the options carry sent on every call.
pub fn management(
    url: &str,
    tls: &TlsOptions,
    narrator: Box<dyn crate::narrate::Narrator>,
) -> Result<Box<dyn Management + Send + Sync>, String> {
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

/// `rest` under `/authority/v1/tenants/{tenant}/`.
#[cfg(feature = "http")]
fn tenant_path(tenant: &str, rest: &str) -> Result<String, Failure> {
    Ok(format!("/authority/v1/tenants/{}/{rest}", segment(tenant)?))
}

/// `path` with `query`'s members that are given, each encoded.
#[cfg(feature = "http")]
fn queried(path: String, query: &[(&str, Option<String>)]) -> String {
    let members: Vec<String> = query
        .iter()
        .filter_map(|(name, value)| {
            value
                .as_deref()
                .filter(|value| !value.is_empty())
                .map(|value| format!("{name}={}", crate::encode::value(value)))
        })
        .collect();
    if members.is_empty() {
        path
    } else {
        format!("{path}?{}", members.join("&"))
    }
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

    /// A change, under its idempotency key (`Idempotency-Key`), none when empty.
    fn change<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: &impl Serialize,
        idempotency_key: &str,
    ) -> Result<T, Failure> {
        crate::rest::call_keyed(
            &self.client,
            &self.endpoint,
            method,
            path,
            Some(&json(body)?),
            idempotency_key,
        )
    }

    /// `tenant`'s Identity Source `name`, and what follows it.
    fn source_path(tenant: &str, name: &str, rest: &str) -> Result<String, Failure> {
        tenant_path(
            tenant,
            &format!("identity-sources/{}{rest}", segment(name)?),
        )
    }

    /// `tenant`'s identity `name`, and what follows it.
    fn identity_path(tenant: &str, name: &str, rest: &str) -> Result<String, Failure> {
        tenant_path(tenant, &format!("identities/{}{rest}", segment(name)?))
    }
}

/// The body of a change that carries its revision and, under dual control, its plan.
#[cfg(feature = "http")]
fn terms_body(terms: &SourceTerms) -> serde_json::Value {
    serde_json::json!({ "expected_revision": terms.expected_revision, "plan": terms.plan })
}

/// The query of a removal: its revision and whether it may widen.
#[cfg(feature = "http")]
fn removal_query(removal: Removal) -> Vec<(&'static str, Option<String>)> {
    vec![
        (
            "expected_revision",
            removal
                .expected_revision
                .map(|revision| revision.to_string()),
        ),
        (
            "allow_widen",
            removal.allow_widen.then(|| "true".to_owned()),
        ),
    ]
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

#[cfg(feature = "http")]
impl Management for RestAuthority {
    fn identity_sources(
        &self,
        tenant: &str,
        source_type: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<IdentitySourceList, Failure> {
        self.call(
            "GET",
            &paged(
                queried(
                    tenant_path(tenant, "identity-sources")?,
                    &[("type", source_type.map(str::to_owned))],
                ),
                page_token,
            ),
            None,
        )
    }

    fn identity_source(&self, tenant: &str, name: &str) -> Result<IdentitySourceGot, Failure> {
        self.call("GET", &Self::source_path(tenant, name, "")?, None)
    }

    fn create_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        source: &IdentitySource,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let mut body = terms_body(terms);
        body["identity_source"] =
            serde_json::to_value(source).map_err(|error| usage(error.to_string()))?;
        self.change(
            "POST",
            &tenant_path(tenant, "identity-sources")?,
            &body,
            idempotency_key,
        )
    }

    fn update_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        source: &IdentitySource,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let mut body = terms_body(terms);
        body["identity_source"] =
            serde_json::to_value(source).map_err(|error| usage(error.to_string()))?;
        self.change(
            "PATCH",
            &Self::source_path(tenant, &source.name, "")?,
            &body,
            idempotency_key,
        )
    }

    fn set_identity_source_enabled(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        enabled: bool,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let action = if enabled { ":enable" } else { ":disable" };
        self.change(
            "POST",
            &Self::source_path(tenant, name, action)?,
            &terms_body(terms),
            idempotency_key,
        )
    }

    fn retire_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        self.change(
            "POST",
            &Self::source_path(tenant, name, ":retire")?,
            &terms_body(terms),
            idempotency_key,
        )
    }

    fn delete_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceDeleted, Failure> {
        self.change(
            "DELETE",
            &Self::source_path(tenant, name, "")?,
            &terms_body(terms),
            idempotency_key,
        )
    }

    fn export_identity_sources(
        &self,
        tenant: &str,
        source_type: Option<&str>,
    ) -> Result<IdentitySourcesDocument, Failure> {
        self.call(
            "GET",
            &queried(
                tenant_path(tenant, "identity-sources:export")?,
                &[("type", source_type.map(str::to_owned))],
            ),
            None,
        )
    }

    fn apply_identity_sources(
        &self,
        idempotency_key: &str,
        document: &IdentitySourcesDocument,
        terms: &ApplyTerms,
    ) -> Result<IdentitySourcesApplied, Failure> {
        let body = serde_json::json!({
            "document": document,
            "prune": terms.prune,
            "dry_run": terms.dry_run,
            "plan": terms.plan,
        });
        self.change(
            "POST",
            &tenant_path(&document.tenant, "identity-sources:apply")?,
            &body,
            idempotency_key,
        )
    }

    fn identities(
        &self,
        tenant: &str,
        filter: &IdentityFilter,
        page_token: Option<&str>,
    ) -> Result<IdentityList, Failure> {
        let path = queried(
            tenant_path(tenant, "identities")?,
            &[
                ("identifier", filter.identifier.clone()),
                ("source", filter.source.clone()),
            ],
        );
        self.call("GET", &paged(path, page_token), None)
    }

    fn identity(&self, tenant: &str, name: &str) -> Result<Identity, Failure> {
        self.call("GET", &Self::identity_path(tenant, name, "")?, None)
    }

    fn create_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        identity: &NewIdentity,
    ) -> Result<IdentityAnswer, Failure> {
        self.change(
            "POST",
            &tenant_path(tenant, "identities")?,
            identity,
            idempotency_key,
        )
    }

    fn update_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        update: &IdentityUpdate,
    ) -> Result<IdentityAnswer, Failure> {
        self.change(
            "PATCH",
            &Self::identity_path(tenant, name, "")?,
            update,
            idempotency_key,
        )
    }

    fn set_identity_suspended(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        suspended: bool,
        expected_revision: Option<u64>,
    ) -> Result<IdentityAnswer, Failure> {
        let action = if suspended { ":suspend" } else { ":resume" };
        self.change(
            "POST",
            &Self::identity_path(tenant, name, action)?,
            &serde_json::json!({ "expected_revision": expected_revision }),
            idempotency_key,
        )
    }

    fn delete_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        removal: Removal,
    ) -> Result<IdentitiesAnswer, Failure> {
        let path = queried(
            Self::identity_path(tenant, name, "")?,
            &removal_query(removal),
        );
        crate::rest::call_keyed(
            &self.client,
            &self.endpoint,
            "DELETE",
            &path,
            None,
            idempotency_key,
        )
    }

    fn explain_identity(
        &self,
        tenant: &str,
        name: &str,
        resource: &str,
    ) -> Result<Explained, Failure> {
        let path = queried(
            Self::identity_path(tenant, name, ":explain")?,
            &[("resource", Some(resource.to_owned()))],
        );
        self.call("GET", &path, None)
    }

    fn whoami(&self, tenant: &str, resource: Option<&str>) -> Result<Explained, Failure> {
        let path = queried(
            tenant_path(tenant, "identities:whoami")?,
            &[("resource", resource.map(str::to_owned))],
        );
        self.call("GET", &path, None)
    }

    fn assignments(&self, tenant: &str, name: &str) -> Result<AssignmentList, Failure> {
        self.call(
            "GET",
            &Self::identity_path(tenant, name, "/permissions")?,
            None,
        )
    }

    fn attach_permission(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        attach: &Attach,
    ) -> Result<AttachAnswer, Failure> {
        self.change(
            "POST",
            &Self::identity_path(tenant, name, "/permissions")?,
            attach,
            idempotency_key,
        )
    }

    fn detach_permission(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        detached: &Detached,
        removal: Removal,
    ) -> Result<IdentitiesAnswer, Failure> {
        let mut query = removal_query(removal);
        let path = match detached {
            Detached::Assignment(id) => {
                Self::identity_path(tenant, name, &format!("/permissions/{}", segment(id)?))?
            }
            Detached::Destination(resource) => {
                query.insert(0, ("resource", Some(resource.clone())));
                Self::identity_path(tenant, name, "/permissions")?
            }
        };
        crate::rest::call_keyed(
            &self.client,
            &self.endpoint,
            "DELETE",
            &queried(path, &query),
            None,
            idempotency_key,
        )
    }

    fn identity_tokens(
        &self,
        tenant: &str,
        name: &str,
        status: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Failure> {
        let path = queried(
            Self::identity_path(tenant, name, "/tokens")?,
            &[("status", status.map(str::to_owned))],
        );
        self.call("GET", &paged(path, page_token), None)
    }

    fn export_identities(&self, tenant: &str) -> Result<IdentitiesDocument, Failure> {
        self.call("GET", &tenant_path(tenant, "identities:export")?, None)
    }

    fn apply_identities(
        &self,
        idempotency_key: &str,
        document: &IdentitiesDocument,
        terms: &ApplyTerms,
    ) -> Result<IdentitiesAnswer, Failure> {
        let body = serde_json::json!({
            "document": document,
            "prune": terms.prune,
            "dry_run": terms.dry_run,
            "allow_widen": terms.allow_widen,
        });
        self.change(
            "POST",
            &tenant_path(&document.tenant, "identities:apply")?,
            &body,
            idempotency_key,
        )
    }

    fn permissions(&self, page_token: Option<&str>) -> Result<PermissionList, Failure> {
        self.call(
            "GET",
            &paged("/authority/v1/permissions".to_owned(), page_token),
            None,
        )
    }

    fn permission(&self, name: &str) -> Result<Permission, Failure> {
        self.call(
            "GET",
            &format!("/authority/v1/permissions/{}", segment(name)?),
            None,
        )
    }

    fn holders(
        &self,
        name: &str,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<HolderList, Failure> {
        let path = queried(
            format!("/authority/v1/permissions/{}/holders", segment(name)?),
            &[("tenant", tenant.map(str::to_owned))],
        );
        self.call("GET", &paged(path, page_token), None)
    }

    fn tokens(&self, status: Option<&str>, page_token: Option<&str>) -> Result<TokenList, Failure> {
        let path = queried(
            "/authority/v1/tokens".to_owned(),
            &[("status", status.map(str::to_owned))],
        );
        self.call("GET", &paged(path, page_token), None)
    }

    fn revoke_token(&self, idempotency_key: &str, jti: &str) -> Result<TokenRevoked, Failure> {
        self.change(
            "POST",
            &format!("/authority/v1/tokens/{}:revoke", segment(jti)?),
            &serde_json::json!({}),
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
        self.change::<Approved>(
            "POST",
            &format!("/authority/v1/plans/{}:approve", segment(id)?),
            &serde_json::json!({}),
            idempotency_key,
        )
        .map(|approved| approved.plan)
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

/// An explanation as `ExplainIdentity` and `Whoami` answer it.
#[cfg(feature = "grpc")]
fn explained_in(answer: proto::ExplainIdentityResponse) -> Explained {
    Explained {
        identity: answer.identity,
        r#type: answer.r#type,
        identifier: answer.identifier,
        destination: answer.destination,
        permissions: answer.permissions,
        authorization_details: answer
            .authorization_details
            .into_iter()
            .map(detail_in)
            .collect(),
        equivalents: answer
            .equivalents
            .into_iter()
            .map(|equivalent| Equivalent {
                operation: equivalent.operation,
                permissions: equivalent.permissions,
            })
            .collect(),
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
fn decoded<T: for<'de> Deserialize<'de>>(what: &str, text: &str) -> Result<T, Failure> {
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
                .map(detail_in)
                .collect(),
        })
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
fn missing(what: &str) -> Failure {
    Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: format!("the Authority Plane answered no {what}"),
        usage: false,
    }
}

/// A source's settings as the service carries them, a JSON object.
#[cfg(feature = "grpc")]
fn settings_in(
    what: &str,
    text: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, Failure> {
    if text.trim().is_empty() {
        return Ok(serde_json::Map::new());
    }
    decoded(what, text)
}

#[cfg(feature = "grpc")]
fn settings_out(source: &IdentitySource) -> Result<String, Failure> {
    serde_json::to_string(&source.settings).map_err(|error| Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::client::USAGE.to_owned(),
        detail: error.to_string(),
        usage: true,
    })
}

#[cfg(feature = "grpc")]
fn given(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// An `oidc` source's JWKS as the wire carries it.
#[cfg(feature = "grpc")]
fn jwks_in(jwks: proto::Jwks) -> Jwks {
    Jwks {
        url: jwks.url,
        from_discovery: jwks.from_discovery,
        keys: jwks
            .keys
            .into_iter()
            .map(|key| JwksKey {
                kid: key.kid,
                kty: key.kty,
                crv: key.crv,
                thumbprint: key.thumbprint,
            })
            .collect(),
        fetched_at: jwks.fetched_at,
        serves_until: jwks.serves_until,
        fresh: jwks.fresh,
        not_fetched: jwks.not_fetched,
    }
}

#[cfg(feature = "grpc")]
fn source_in(source: Option<proto::IdentitySource>) -> Result<IdentitySource, Failure> {
    let source = source.ok_or_else(|| missing("Identity Source"))?;
    Ok(IdentitySource {
        settings: settings_in("Identity Source's settings", &source.settings_json)?,
        name: source.name,
        r#type: source.r#type,
        kind: source.kind,
        state: given(source.state),
    })
}

#[cfg(feature = "grpc")]
fn source_out(source: &IdentitySource) -> Result<proto::IdentitySource, Failure> {
    Ok(proto::IdentitySource {
        name: source.name.clone(),
        r#type: source.r#type.clone(),
        kind: source.kind.clone(),
        state: source.state.clone().unwrap_or_default(),
        settings_json: settings_out(source)?,
    })
}

#[cfg(feature = "grpc")]
fn sources_document_in(
    document: proto::IdentitySourcesDocument,
) -> Result<IdentitySourcesDocument, Failure> {
    Ok(IdentitySourcesDocument {
        version: document.version,
        tenant: document.tenant,
        r#type: document.r#type,
        revision: document.revision,
        identity_sources: document
            .identity_sources
            .into_iter()
            .map(|source| source_in(Some(source)))
            .collect::<Result<_, _>>()?,
    })
}

#[cfg(feature = "grpc")]
fn sources_document_out(
    document: &IdentitySourcesDocument,
) -> Result<proto::IdentitySourcesDocument, Failure> {
    Ok(proto::IdentitySourcesDocument {
        version: document.version,
        tenant: document.tenant.clone(),
        r#type: document.r#type.clone(),
        revision: document.revision,
        identity_sources: document
            .identity_sources
            .iter()
            .map(source_out)
            .collect::<Result<_, _>>()?,
    })
}

#[cfg(feature = "grpc")]
fn destinations_in(destinations: Vec<proto::Destination>) -> Vec<Destination> {
    destinations
        .into_iter()
        .map(|destination| Destination {
            resource: destination.resource,
            assignments: assignments_in(destination.assignments),
        })
        .collect()
}

#[cfg(feature = "grpc")]
fn assignments_in(assignments: Vec<proto::Assignment>) -> Vec<Assignment> {
    assignments
        .into_iter()
        .map(|assignment| Assignment {
            id: assignment.id,
            assignment: assignment.assignment,
        })
        .collect()
}

#[cfg(feature = "grpc")]
fn identity_in(identity: Option<proto::Identity>) -> Result<Identity, Failure> {
    let identity = identity.ok_or_else(|| missing("identity"))?;
    Ok(Identity {
        tenant: identity.tenant,
        name: identity.name,
        r#type: identity.r#type,
        identifier: identity.identifier,
        subject: identity.subject,
        sources: identity.sources,
        state: identity.state,
        description: identity.description,
        permissions: destinations_in(identity.permissions),
        created_at: identity.created_at,
        updated_at: identity.updated_at,
        revision: identity.revision,
    })
}

#[cfg(feature = "grpc")]
fn identity_answer_in(answer: proto::IdentityResponse) -> Result<IdentityAnswer, Failure> {
    Ok(IdentityAnswer {
        answer: answer_in(answer.answer)?,
        identity: identity_in(answer.identity)?,
    })
}

#[cfg(feature = "grpc")]
fn changes_in(answer: proto::IdentitiesChangeResponse) -> Result<IdentitiesAnswer, Failure> {
    Ok(IdentitiesAnswer {
        answer: answer_in(answer.answer)?,
        changes: answer
            .changes
            .into_iter()
            .map(|change| IdentityChange {
                action: change.action,
                identity: change.identity,
                identifier: change.identifier,
                resource: change.resource,
                before: change.before,
                after: change.after,
                replaced_by: change.replaced_by,
            })
            .collect(),
    })
}

#[cfg(feature = "grpc")]
fn identities_document_in(document: proto::IdentitiesDocument) -> IdentitiesDocument {
    IdentitiesDocument {
        version: u32::try_from(document.version).unwrap_or(u32::MAX),
        tenant: document.tenant,
        revision: document.revision,
        identities: document
            .identities
            .into_iter()
            .map(|identity| IdentityDocument {
                name: identity.name,
                r#type: identity.r#type,
                identifier: identity.identifier,
                subject: identity.subject,
                sources: identity.sources,
                state: identity.state,
                description: identity.description,
                permissions: identity
                    .permissions
                    .into_iter()
                    .map(|destination| DestinationDocument {
                        resource: destination.resource,
                        assignments: destination.assignments,
                    })
                    .collect(),
            })
            .collect(),
    }
}

#[cfg(feature = "grpc")]
fn identities_document_out(document: &IdentitiesDocument) -> proto::IdentitiesDocument {
    proto::IdentitiesDocument {
        version: u64::from(document.version),
        tenant: document.tenant.clone(),
        revision: document.revision,
        identities: document
            .identities
            .iter()
            .map(|identity| proto::IdentityDocument {
                name: identity.name.clone(),
                r#type: identity.r#type.clone(),
                identifier: identity.identifier.clone(),
                subject: identity.subject.clone(),
                sources: identity.sources.clone(),
                state: identity.state.clone(),
                description: identity.description.clone(),
                permissions: identity
                    .permissions
                    .iter()
                    .map(|destination| proto::DestinationDocument {
                        resource: destination.resource.clone(),
                        assignments: destination.assignments.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

#[cfg(feature = "grpc")]
fn permission_in(permission: proto::Permission) -> Permission {
    Permission {
        name: permission.name,
        class: permission.class,
        operations: permission.operations,
        description: permission.description,
    }
}

#[cfg(feature = "grpc")]
fn token_in(token: proto::TokenSummary) -> Token {
    Token {
        jti: token.jti,
        subject: token.subject,
        tenant: given(token.tenant),
        audience: token.audience,
        authorization_details: token
            .authorization_details
            .into_iter()
            .map(detail_in)
            .collect(),
        identity_source: given(token.identity_source),
        issued_at: token.issued_at,
        expires_at: token.expires_at,
        status: token.status,
        status_list: token.status_list,
        index: token.index,
    }
}

#[cfg(feature = "grpc")]
fn tokens_in(answer: proto::ListTokensResponse) -> TokenList {
    TokenList {
        tokens: answer.tokens.into_iter().map(token_in).collect(),
        next_page_token: answer.next_page_token,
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
impl GrpcAuthority {
    fn sources_client(
        &self,
    ) -> proto::identity_source_service_client::IdentitySourceServiceClient<crate::grpc::AuthChannel>
    {
        proto::identity_source_service_client::IdentitySourceServiceClient::new(self.0.channel())
    }

    fn identities_client(
        &self,
    ) -> proto::identity_service_client::IdentityServiceClient<crate::grpc::AuthChannel> {
        proto::identity_service_client::IdentityServiceClient::new(self.0.channel())
    }

    fn permissions_client(
        &self,
    ) -> proto::permission_service_client::PermissionServiceClient<crate::grpc::AuthChannel> {
        proto::permission_service_client::PermissionServiceClient::new(self.0.channel())
    }

    fn plans_client(
        &self,
    ) -> proto::plan_service_client::PlanServiceClient<crate::grpc::AuthChannel> {
        proto::plan_service_client::PlanServiceClient::new(self.0.channel())
    }

    /// One call, its answer or the failure its status says.
    fn run<T>(
        &self,
        rpc: &str,
        future: impl std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    ) -> Result<T, Failure> {
        self.0.run(rpc, future).map_err(crate::grpc::failure_of)
    }

    fn source_change(
        &self,
        rpc: &str,
        future: impl std::future::Future<
            Output = Result<tonic::Response<proto::IdentitySourceResponse>, tonic::Status>,
        >,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let answer = self.run(rpc, future)?;
        Ok(IdentitySourceAnswer {
            answer: answer_in(answer.answer)?,
            identity_source: source_in(answer.identity_source)?,
            jwks: answer.jwks.map(jwks_in),
        })
    }

    fn source_action(
        tenant: &str,
        name: &str,
        idempotency_key: &str,
        terms: &SourceTerms,
    ) -> proto::IdentitySourceActionRequest {
        proto::IdentitySourceActionRequest {
            tenant: tenant.to_owned(),
            name: name.to_owned(),
            expected_revision: terms.expected_revision,
            plan: terms.plan.clone().unwrap_or_default(),
            idempotency_key: idempotency_key.to_owned(),
        }
    }
}

#[cfg(feature = "grpc")]
impl Management for GrpcAuthority {
    fn identity_sources(
        &self,
        tenant: &str,
        source_type: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<IdentitySourceList, Failure> {
        let mut client = self.sources_client();
        let answer = self.run(
            "ListIdentitySources",
            client.list_identity_sources(proto::ListIdentitySourcesRequest {
                tenant: tenant.to_owned(),
                page_size: 0,
                page_token: page_token.unwrap_or_default().to_owned(),
                r#type: source_type.unwrap_or_default().to_owned(),
            }),
        )?;
        Ok(IdentitySourceList {
            identity_sources: answer
                .identity_sources
                .into_iter()
                .map(|listed| {
                    Ok(TenantIdentitySource {
                        identity_source: IdentitySource {
                            settings: settings_in(
                                "Identity Source's settings",
                                &listed.settings_json,
                            )?,
                            name: listed.name,
                            r#type: listed.r#type,
                            kind: listed.kind,
                            state: given(listed.state),
                        },
                        tenant: listed.tenant,
                        identities: listed.identities,
                    })
                })
                .collect::<Result<_, Failure>>()?,
            revision: answer.revision,
            next_page_token: answer.next_page_token,
            overlaps: answer
                .overlaps
                .into_iter()
                .map(|overlap| IdentitySourceOverlap {
                    sources: overlap.sources,
                    shared: overlap.shared,
                })
                .collect(),
        })
    }

    fn identity_source(&self, tenant: &str, name: &str) -> Result<IdentitySourceGot, Failure> {
        let mut client = self.sources_client();
        let answer = self.run(
            "GetIdentitySource",
            client.get_identity_source(proto::GetIdentitySourceRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
            }),
        )?;
        Ok(IdentitySourceGot {
            identity_source: source_in(answer.identity_source)?,
            revision: answer.revision,
            identities: answer.identities,
            jwks: answer.jwks.map(jwks_in),
            refused_material: answer.refused_material.map(|refused| RefusedMaterial {
                at: refused.at,
                reason: refused.reason,
            }),
            fetch_failed: answer
                .fetch_failed
                .into_iter()
                .map(|failed| FetchFailed {
                    url: failed.url,
                    at: failed.at,
                    reason: failed.reason,
                })
                .collect(),
        })
    }

    fn create_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        source: &IdentitySource,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let mut client = self.sources_client();
        let request = proto::CreateIdentitySourceRequest {
            tenant: tenant.to_owned(),
            identity_source: Some(source_out(source)?),
            expected_revision: terms.expected_revision,
            plan: terms.plan.clone().unwrap_or_default(),
            idempotency_key: idempotency_key.to_owned(),
        };
        self.source_change(
            "CreateIdentitySource",
            client.create_identity_source(request),
        )
    }

    fn update_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        source: &IdentitySource,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let mut client = self.sources_client();
        let request = proto::UpdateIdentitySourceRequest {
            tenant: tenant.to_owned(),
            name: source.name.clone(),
            identity_source: Some(source_out(source)?),
            expected_revision: terms.expected_revision,
            plan: terms.plan.clone().unwrap_or_default(),
            idempotency_key: idempotency_key.to_owned(),
        };
        self.source_change(
            "UpdateIdentitySource",
            client.update_identity_source(request),
        )
    }

    fn set_identity_source_enabled(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        enabled: bool,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let mut client = self.sources_client();
        let request = Self::source_action(tenant, name, idempotency_key, terms);
        if enabled {
            self.source_change(
                "EnableIdentitySource",
                client.enable_identity_source(request),
            )
        } else {
            self.source_change(
                "DisableIdentitySource",
                client.disable_identity_source(request),
            )
        }
    }

    fn retire_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceAnswer, Failure> {
        let mut client = self.sources_client();
        let request = Self::source_action(tenant, name, idempotency_key, terms);
        self.source_change(
            "RetireIdentitySource",
            client.retire_identity_source(request),
        )
    }

    fn delete_identity_source(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        terms: &SourceTerms,
    ) -> Result<IdentitySourceDeleted, Failure> {
        let mut client = self.sources_client();
        let request = Self::source_action(tenant, name, idempotency_key, terms);
        let answer = self.run(
            "DeleteIdentitySource",
            client.delete_identity_source(request),
        )?;
        Ok(IdentitySourceDeleted {
            answer: answer_in(answer.answer)?,
            name: answer.name,
        })
    }

    fn export_identity_sources(
        &self,
        tenant: &str,
        source_type: Option<&str>,
    ) -> Result<IdentitySourcesDocument, Failure> {
        let mut client = self.sources_client();
        sources_document_in(self.run(
            "ExportIdentitySources",
            client.export_identity_sources(proto::ExportIdentitySourcesRequest {
                tenant: tenant.to_owned(),
                r#type: source_type.unwrap_or_default().to_owned(),
            }),
        )?)
    }

    fn apply_identity_sources(
        &self,
        idempotency_key: &str,
        document: &IdentitySourcesDocument,
        terms: &ApplyTerms,
    ) -> Result<IdentitySourcesApplied, Failure> {
        let mut client = self.sources_client();
        let answer = self.run(
            "ApplyIdentitySources",
            client.apply_identity_sources(proto::ApplyIdentitySourcesRequest {
                tenant: document.tenant.clone(),
                document: Some(sources_document_out(document)?),
                prune: terms.prune,
                dry_run: terms.dry_run,
                plan: terms.plan.clone().unwrap_or_default(),
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?;
        Ok(IdentitySourcesApplied {
            answer: answer_in(answer.answer)?,
            changes: answer
                .changes
                .into_iter()
                .map(|change| IdentitySourceChange {
                    name: change.name,
                    action: change.action,
                })
                .collect(),
        })
    }

    fn identities(
        &self,
        tenant: &str,
        filter: &IdentityFilter,
        page_token: Option<&str>,
    ) -> Result<IdentityList, Failure> {
        let mut client = self.identities_client();
        let answer = self.run(
            "ListIdentities",
            client.list_identities(proto::ListIdentitiesRequest {
                tenant: tenant.to_owned(),
                identifier: filter.identifier.clone().unwrap_or_default(),
                source: filter.source.clone().unwrap_or_default(),
                page_size: 0,
                page_token: page_token.unwrap_or_default().to_owned(),
            }),
        )?;
        Ok(IdentityList {
            tenants: answer
                .tenants
                .into_iter()
                .map(|tenant| TenantIdentities {
                    tenant: tenant.tenant,
                    revision: tenant.revision,
                    identities: tenant
                        .identities
                        .into_iter()
                        .map(|identity| IdentitySummary {
                            name: identity.name,
                            r#type: identity.r#type,
                            identifier: identity.identifier,
                            sources: identity.sources,
                            state: identity.state,
                            assignments: usize::try_from(identity.assignments)
                                .unwrap_or(usize::MAX),
                            longest_match: identity.longest_match,
                        })
                        .collect(),
                })
                .collect(),
            next_page_token: answer.next_page_token,
        })
    }

    fn identity(&self, tenant: &str, name: &str) -> Result<Identity, Failure> {
        let mut client = self.identities_client();
        let answer = self.run(
            "GetIdentity",
            client.get_identity(proto::GetIdentityRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
            }),
        )?;
        identity_in(answer.identity)
    }

    fn create_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        identity: &NewIdentity,
    ) -> Result<IdentityAnswer, Failure> {
        let mut client = self.identities_client();
        identity_answer_in(self.run(
            "CreateIdentity",
            client.create_identity(proto::CreateIdentityRequest {
                tenant: tenant.to_owned(),
                name: identity.name.clone(),
                r#type: identity.r#type.clone(),
                description: identity.description.clone(),
                sources: identity.sources.clone(),
                subject: identity.subject.clone(),
                identifier: identity.identifier.clone(),
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?)
    }

    fn update_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        update: &IdentityUpdate,
    ) -> Result<IdentityAnswer, Failure> {
        let mut client = self.identities_client();
        identity_answer_in(self.run(
            "UpdateIdentity",
            client.update_identity(proto::UpdateIdentityRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                description: update.description.clone(),
                sources: update.sources.clone().unwrap_or_default(),
                expected_revision: update.expected_revision,
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?)
    }

    fn set_identity_suspended(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        suspended: bool,
        expected_revision: Option<u64>,
    ) -> Result<IdentityAnswer, Failure> {
        let mut client = self.identities_client();
        let request = proto::IdentityStateRequest {
            tenant: tenant.to_owned(),
            name: name.to_owned(),
            expected_revision,
            idempotency_key: idempotency_key.to_owned(),
        };
        identity_answer_in(if suspended {
            self.run("SuspendIdentity", client.suspend_identity(request))?
        } else {
            self.run("ResumeIdentity", client.resume_identity(request))?
        })
    }

    fn delete_identity(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        removal: Removal,
    ) -> Result<IdentitiesAnswer, Failure> {
        let mut client = self.identities_client();
        changes_in(self.run(
            "DeleteIdentity",
            client.delete_identity(proto::DeleteIdentityRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                expected_revision: removal.expected_revision,
                allow_widen: removal.allow_widen,
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?)
    }

    fn explain_identity(
        &self,
        tenant: &str,
        name: &str,
        resource: &str,
    ) -> Result<Explained, Failure> {
        let mut client = self.identities_client();
        let answer = self.run(
            "ExplainIdentity",
            client.explain_identity(proto::ExplainIdentityRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                resource: resource.to_owned(),
            }),
        )?;
        Ok(explained_in(answer))
    }

    fn whoami(&self, tenant: &str, resource: Option<&str>) -> Result<Explained, Failure> {
        let mut client = self.identities_client();
        let answer = self.run(
            "Whoami",
            client.whoami(proto::WhoamiRequest {
                tenant: tenant.to_owned(),
                resource: resource.unwrap_or_default().to_owned(),
            }),
        )?;
        Ok(explained_in(answer))
    }

    fn assignments(&self, tenant: &str, name: &str) -> Result<AssignmentList, Failure> {
        let mut client = self.identities_client();
        let answer = self.run(
            "ListAssignments",
            client.list_assignments(proto::ListAssignmentsRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
            }),
        )?;
        Ok(AssignmentList {
            identity: answer.identity,
            identifier: answer.identifier,
            permissions: destinations_in(answer.permissions),
            revision: answer.revision,
        })
    }

    fn attach_permission(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        attach: &Attach,
    ) -> Result<AttachAnswer, Failure> {
        let mut client = self.identities_client();
        let answer = self.run(
            "AttachPermission",
            client.attach_permission(proto::AttachPermissionRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                resource: attach.resource.clone(),
                assignments: attach.assignments.clone(),
                expected_revision: attach.expected_revision,
                barrier: attach.barrier.clone(),
                expire_after: attach.expire_after,
                max_session: attach.max_session,
                plan: attach.plan.clone().unwrap_or_default(),
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?;
        Ok(AttachAnswer {
            answer: answer_in(answer.answer)?,
            identity: answer.identity,
            identifier: answer.identifier,
            resource: answer.resource,
            assignments: assignments_in(answer.assignments),
            operations: answer.operations,
        })
    }

    fn detach_permission(
        &self,
        idempotency_key: &str,
        tenant: &str,
        name: &str,
        detached: &Detached,
        removal: Removal,
    ) -> Result<IdentitiesAnswer, Failure> {
        let mut client = self.identities_client();
        let (id, resource) = match detached {
            Detached::Assignment(id) => (Some(id.clone()), None),
            Detached::Destination(resource) => (None, Some(resource.clone())),
        };
        changes_in(self.run(
            "DetachPermission",
            client.detach_permission(proto::DetachPermissionRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                id,
                resource,
                expected_revision: removal.expected_revision,
                allow_widen: removal.allow_widen,
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?)
    }

    fn identity_tokens(
        &self,
        tenant: &str,
        name: &str,
        status: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<TokenList, Failure> {
        let mut client = self.identities_client();
        self.run(
            "ListIdentityTokens",
            client.list_identity_tokens(proto::ListIdentityTokensRequest {
                tenant: tenant.to_owned(),
                name: name.to_owned(),
                status: status.unwrap_or_default().to_owned(),
                page_size: 0,
                page_token: page_token.unwrap_or_default().to_owned(),
            }),
        )
        .map(tokens_in)
    }

    fn export_identities(&self, tenant: &str) -> Result<IdentitiesDocument, Failure> {
        let mut client = self.identities_client();
        self.run(
            "ExportIdentities",
            client.export_identities(proto::ExportIdentitiesRequest {
                tenant: tenant.to_owned(),
            }),
        )
        .map(identities_document_in)
    }

    fn apply_identities(
        &self,
        idempotency_key: &str,
        document: &IdentitiesDocument,
        terms: &ApplyTerms,
    ) -> Result<IdentitiesAnswer, Failure> {
        let mut client = self.identities_client();
        changes_in(self.run(
            "ApplyIdentities",
            client.apply_identities(proto::ApplyIdentitiesRequest {
                tenant: document.tenant.clone(),
                document: Some(identities_document_out(document)),
                prune: terms.prune,
                dry_run: terms.dry_run,
                allow_widen: terms.allow_widen,
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?)
    }

    fn permissions(&self, page_token: Option<&str>) -> Result<PermissionList, Failure> {
        let mut client = self.permissions_client();
        let answer = self.run(
            "ListPermissions",
            client.list_permissions(proto::ListPermissionsRequest {
                page_size: 0,
                page_token: page_token.unwrap_or_default().to_owned(),
            }),
        )?;
        Ok(PermissionList {
            version: answer.version,
            permissions: answer.permissions.into_iter().map(permission_in).collect(),
            next_page_token: answer.next_page_token,
        })
    }

    fn permission(&self, name: &str) -> Result<Permission, Failure> {
        let mut client = self.permissions_client();
        let answer = self.run(
            "GetPermission",
            client.get_permission(proto::GetPermissionRequest {
                name: name.to_owned(),
            }),
        )?;
        answer
            .permission
            .map(permission_in)
            .ok_or_else(|| missing("permission"))
    }

    fn holders(
        &self,
        name: &str,
        tenant: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<HolderList, Failure> {
        let mut client = self.permissions_client();
        let answer = self.run(
            "ListHolders",
            client.list_holders(proto::ListHoldersRequest {
                name: name.to_owned(),
                tenant: tenant.unwrap_or_default().to_owned(),
                page_size: 0,
                page_token: page_token.unwrap_or_default().to_owned(),
            }),
        )?;
        Ok(HolderList {
            permission: answer.permission,
            holders: answer
                .holders
                .into_iter()
                .map(|holder| Holder {
                    tenant: holder.tenant,
                    name: holder.name,
                    identifier: holder.identifier,
                    resource: holder.resource,
                    assignment: holder.assignment,
                })
                .collect(),
            next_page_token: answer.next_page_token,
        })
    }

    fn tokens(&self, status: Option<&str>, page_token: Option<&str>) -> Result<TokenList, Failure> {
        let mut client = self.tokens_client();
        self.run(
            "ListTokens",
            client.list_tokens(proto::ListTokensRequest {
                status: status.unwrap_or_default().to_owned(),
                page_size: 0,
                page_token: page_token.unwrap_or_default().to_owned(),
            }),
        )
        .map(tokens_in)
    }

    fn revoke_token(&self, idempotency_key: &str, jti: &str) -> Result<TokenRevoked, Failure> {
        let mut client = self.tokens_client();
        let answer = self.run(
            "RevokeToken",
            client.revoke_token(proto::RevokeTokenRequest {
                jti: jti.to_owned(),
                idempotency_key: idempotency_key.to_owned(),
            }),
        )?;
        Ok(TokenRevoked {
            answer: answer_in(answer.answer)?,
            token: answer.token.map(token_in).ok_or_else(|| missing("token"))?,
        })
    }

    fn plan(&self, id: &str) -> Result<Plan, Failure> {
        let mut client = self.plans_client();
        let answer = self.run(
            "GetPlan",
            client.get_plan(proto::GetPlanRequest {
                plan_id: id.to_owned(),
            }),
        )?;
        plan_in(answer.plan)
    }

    fn approve_plan(&self, idempotency_key: &str, id: &str) -> Result<Plan, Failure> {
        let mut client = self.plans_client();
        let answer = self.run(
            "ApprovePlan",
            client.approve_plan(proto::ApprovePlanRequest {
                idempotency_key: idempotency_key.to_owned(),
                plan_id: id.to_owned(),
            }),
        )?;
        plan_in(answer.plan)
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
        assert!(segment("a/b").is_err());
        assert_eq!(segment("billing").ok().as_deref(), Some("billing"));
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
