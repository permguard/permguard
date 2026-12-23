// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Identity Sources (`req1-iam-community.md` Register the CA as an Identity Source, An
//! external PKI, Authority Plane and SPIFFE): what authenticates. A source vouches for a subject,
//! the Authority Plane maps the subject to a Permguard ID by the source's rules, and the identity
//! of the longest match for that ID admits the source, or the credential gives no token. A source
//! never signs a token, and no Plane needs it.
//!
//! | Here                    | What                                                                       |
//! | ----------------------- | -------------------------------------------------------------------------- |
//! | [`IdentitySource`]      | one source of one tenant, as the state holds it                            |
//! | [`SourceRef`]           | a source by its tenant and its name                                        |
//! | [`SourceState`]         | `active` proves; `disabled` proves nothing; `retired` is disabled for good |
//! | [`IdentitySourceKind`]  | a kind, pluggable: a credential verified into the subjects it proves       |
//! | [`Verified`]            | what a kind verified of a credential, against one source                   |
//! | [`Proved`]              | what a credential proves at `/token`: its source and its Permguard ID      |
//! | [`DOMAIN`], [`actions`] | the domain the sources' changes run in, and their audit actions            |
//!
//! | Kind          | What it verifies                                                     | Subject               |
//! | ------------- | -------------------------------------------------------------------- | --------------------- |
//! | [`PERMGUARD`] | a service account's access key and its secret, one source per tenant | the access key        |
//! | [`X509`]      | a certificate over mTLS, chained to the source's anchors             | a SAN URI or DNS name |
//! | [`SPIFFE`]    | an X.509-SVID over mTLS, chained to the trust domain's bundle        | the SPIFFE ID         |
//!
//! A kind of another crate is composed in at build time, never loaded at run time, and the
//! discovery document declares it with the schema of its settings.

use permguard_core::extension::{CertificateProof, Presented, Unproved};
use permguard_core::identifier::{Identifier, Tenant};
use serde::{Deserialize, Serialize};

/// The built-in kind of every tenant's `permguard` source: the credentials Permguard gives its
/// service accounts.
pub const PERMGUARD: &str = "permguard";
/// A CA, private or of an external PKI: certificates chained to its anchors.
pub const X509: &str = "x509";
/// A SPIFFE trust domain: X.509-SVIDs chained to its bundle.
pub const SPIFFE: &str = "spiffe";

/// The name of every tenant's built-in source, of kind [`PERMGUARD`].
pub const BUILT_IN: &str = PERMGUARD;

/// The member of a source's settings that holds its rules, from a subject to a Permguard ID: 1 to
/// 64, each `{ spiffe | uri | dns: <pattern>, permguard: <pattern> }`, in the one form the
/// Authority Plane maps for every kind.
pub const MAP: &str = "map";

/// The domain the sources' changes run in: each change one mutation of it, recorded whole as a
/// security mutation.
pub const DOMAIN: &str = "authority.identity-sources";

/// The audit actions of the sources' changes: an action's parts are `[a-z0-9_]`, so the domain
/// `identity-sources` is written `identity_sources` there.
pub mod actions {
    pub const CREATED: &str = "authority.identity_sources.created";
    pub const UPDATED: &str = "authority.identity_sources.updated";
    pub const DISABLED: &str = "authority.identity_sources.disabled";
    pub const ENABLED: &str = "authority.identity_sources.enabled";
    pub const RETIRED: &str = "authority.identity_sources.retired";
    pub const DELETED: &str = "authority.identity_sources.deleted";
    pub const APPLIED: &str = "authority.identity_sources.applied";
    /// What the fetcher read for a source, a CRL or a bundle, its material, stored.
    pub const FETCHED: &str = "authority.identity_sources.fetched";
    /// The whole source after a change, its certificates whole, with its `security_seq`: what
    /// `restore reconcile` replays.
    pub const RECORDED: &str = "authority.identity_sources.recorded";
}

/// A source's settings: every member of it but `name`, `kind` and `state`, as the schema its kind
/// declares describes them.
pub type Settings = serde_json::Map<String, serde_json::Value>;

/// A source by its tenant and its name, `[a-z0-9-]`, 1 to 63 characters: two tenants may each
/// have a source of one name, and neither reaches the other's.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub tenant: Tenant,
    pub name: String,
}

impl std::fmt::Display for SourceRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.tenant, self.name)
    }
}

/// Whether a source proves anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceState {
    /// Proves.
    Active,
    /// Proves nothing; the identities that admit it keep it, so what only it proved is refused,
    /// never proved by another source. `enable` makes it `active` again.
    Disabled,
    /// Disabled for good: its tenant never uses its name again.
    Retired,
}

/// One Identity Source, as the state holds it: of one tenant, fixed when it is created, the
/// tenant of its route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySource {
    pub tenant: Tenant,
    pub name: String,
    /// [`PERMGUARD`], [`X509`], [`SPIFFE`], or a kind composed in: never changed.
    pub kind: String,
    pub state: SourceState,
    /// Its settings, as its kind's schema describes them, certificates whole, never a path.
    pub settings: Settings,
    /// What the fetcher last read for it, a CRL or a bundle, in its kind's form: its material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material: Option<serde_json::Value>,
}

/// What a subject is, and so how a source's rules map it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectForm {
    /// A SAN URI, mapped by a `uri:` rule segment by segment, or, by an `x509` source without
    /// rules, the Permguard ID itself.
    Uri,
    /// A SAN DNS name, mapped by a `dns:` rule label by label, in lower case.
    Dns,
    /// An SVID's SPIFFE ID, mapped by a `spiffe:` rule segment by segment.
    Spiffe,
    /// A service account's access key: the credential it names is its service account's.
    AccessKey,
}

/// One name a credential proves: of a certificate's SAN URIs and DNS names, exactly one is mapped,
/// by exactly one rule; the CN is never read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub form: SubjectForm,
    pub value: String,
}

/// What a kind verified of a credential, against one source: the subjects it proves, never a
/// Permguard ID, which the Authority Plane maps from them by the source's rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The method that proved the caller, as the token endpoint's metadata names it:
    /// `tls_client_auth`, `client_secret_basic` or `client_secret_post`.
    pub method: &'static str,
    pub subjects: Vec<Subject>,
    /// The certificate that proved the caller, when one did: what a revocation of it, its key or
    /// its anchor reaches every token issued on.
    pub certificate: Option<CertificateProof>,
    /// When the credential ends, seconds since the epoch: no token outlives it.
    pub not_after: Option<u64>,
}

/// A kind of Identity Source, pluggable (`req1-iam-community.md` An Authority Plane of another
/// product): it verifies a credential into a subject, and the Authority Plane maps the subject,
/// admits it and issues the token as for any kind. Community's kinds are [`PERMGUARD`], [`X509`]
/// and [`SPIFFE`]; another, `oidc` or any other, is added by a crate outside Permguard, composed at
/// build time.
pub trait IdentitySourceKind: Send + Sync {
    /// Its name, `[a-z0-9-]`: what a source's `kind` names and discovery declares.
    fn kind(&self) -> &'static str;

    /// The JSON Schema (2020-12) of a source's settings of this kind, which discovery declares and
    /// Permguard Admin draws its form from; `identity-sources create` refuses a kind it does not
    /// serve.
    fn settings_schema(&self) -> &serde_json::Value;

    /// The client authentications a credential of this kind comes in by at `/token`, as the
    /// metadata lists them (`token_endpoint_auth_methods_supported`).
    fn methods(&self) -> &'static [&'static str];

    /// Checks a source's settings before they are written, what its schema states and what it
    /// cannot, such as a certificate that does not read: the refusal, `invalid_argument`, names
    /// what is wrong and never a secret.
    fn check(&self, settings: &Settings) -> Result<(), String>;

    /// Whether `credential` is of the form this kind verifies.
    fn reads(&self, credential: &Presented<'_>) -> bool;

    /// What is checked once a request, before the token's transaction: the slow part, such as a
    /// secret's hash, which a transaction run again must not repeat.
    fn precheck(&self, credential: &Presented<'_>, now: u64) -> Result<(), Unproved>;

    /// Verifies `credential` against `source`, in the token's transaction, under the state read
    /// there: a credential the source no longer accepts gives no token, whatever connection
    /// carried it. A source not `active` verifies nothing.
    fn verify(
        &self,
        source: &IdentitySource,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Verified, Unproved>;
}

/// What a credential proves at `/token`, its first step: the source that verified it and the
/// Permguard ID its subject maps to, whose longest match must admit that source (SEC-053).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    pub source: SourceRef,
    /// The method that proved the caller, as `permguard_identity_source.method` names it.
    pub method: &'static str,
    /// The subject the source's rules mapped, when the source maps one: an access key is not.
    pub subject: Option<String>,
    /// The Permguard ID the subject maps to: the `sub` of the token, once its identity admits.
    pub identifier: Identifier,
    /// The access key that proved the caller: in `production` it holds no privileged operation,
    /// and its tokens are bound only to a key a DPoP proof proves.
    pub access_key: Option<String>,
    pub certificate: Option<CertificateProof>,
    pub not_after: Option<u64>,
}
