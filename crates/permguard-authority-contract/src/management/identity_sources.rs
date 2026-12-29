// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Identity Sources of a tenant, as the management API carries them: read, changed, exported
//! and applied.

use serde::{Deserialize, Serialize};

use super::ManagementAnswer;

/// One Identity Source as the API carries it: its `name`, its `kind`, its `state`, and the members
/// of its kind's settings, certificates whole, as the kind's schema in discovery describes them,
/// so a kind its reader does not know is carried unchanged. Its members are written in the order
/// below, which the digest of an idempotent change is taken over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySource {
    /// Its name, the `{id}` of its identifier: left empty on a create, the Authority Plane gives it
    /// a UUID v7 and answers it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// `x509`, `spiffe`, `oidc`, or a kind the Authority Plane's discovery declares.
    pub kind: String,
    /// `administration` or `application`, a source of `platform`'s: required at create, never
    /// changed; none for an Account ID tenant's, of type `application` by its tenant.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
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
    /// The revision of the tenant listed, or the sources' for every tenant.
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
    /// The two sources, each by its identifier,
    /// `…/<tenant>/identity-pool/default/identity-source/<name>`, in the order of their keys.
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
    /// The revision of its tenant.
    pub revision: u64,
    /// The identities that admit it, of every tenant.
    pub identities: u64,
    /// An `oidc` source's JWKS in force; none for any other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Jwks>,
    /// The last bundle the fetcher read and did not keep, while the one held serves.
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
    /// The address the fetch reads: a bundle endpoint, a CRL's `url`, a JWKS URL or an issuer's
    /// discovery document.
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
    /// The JWKS URL: the source's, or the one its issuer's discovery document gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Whether the URL came from the issuer's discovery document.
    pub from_discovery: bool,
    pub keys: Vec<JwksKey>,
    /// When the JWKS in force was read, seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<u64>,
    /// Until when it serves without a fresh one, `jwks.max_age` after it was read.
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
