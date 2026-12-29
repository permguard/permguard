// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identities of a tenant with the permissions attached to them, as the management API carries
//! them: read, changed, explained, exported and applied. None carries a credential.

use serde::{Deserialize, Serialize};

use super::ManagementAnswer;
use crate::claims::AuthorizationDetail;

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
