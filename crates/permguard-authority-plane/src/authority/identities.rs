// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identities at runtime (`req1-iam-community.md` Manage identities and permissions, Service
//! accounts): each identity of its tenant with its credentials and its assignments, the permission
//! catalogue read-only, and `authority bootstrap`. Reads under `identities.read`, changes under
//! `identities.write`, the catalogue under `permissions.read`: on `plane/authority` for
//! `administration`'s identities, on `plane/authority/tenant/<t>` for those t owns.
//!
//! | Rule                 | Where                                                                |
//! | -------------------- | -------------------------------------------------------------------- |
//! | One way to create    | [`Authority::create_identity`]: its input by the kind of its source  |
//! | Credentials          | a service account's only, shown once, a hash kept, at most two live  |
//! | One check            | [`check::check`], at commit, under the tokens' revision row          |
//! | Revision             | the tenant's, against `expected_revision`; the identities' rises too |
//! | `apply` and revision | the file's revision, its tenant's at export                          |
//! | Revocation           | every token whose identifier's longest match the change moves, or whose credential it removes |
//! | Moving a Data Plane  | the move recorded with T, the new Control Plane only through a barrier |
//! | Audit                | a security mutation, each identity whole before and after in its tenant's trail |

use std::collections::{BTreeMap, BTreeSet};

use permguard_authority_contract::permissions::Permission;
use permguard_core::authz::Principal as Caller;
use permguard_core::authz::{Actor, AuthorizationDetail};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{Identifier, Kind, Tenant};
use permguard_core::{AccessDenial, ApiError, ErrorClass, Fact, codes};
use permguard_host::operations::mutation::{Applied, Applying, Failure};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::plans::{self, Controlled};
use super::{
    Authority, ChangeError, DEFAULT_PAGE, MAX_PAGE, ManagementAnswer, Refusal, RevokedTokens,
    conflict, invalid, not_found, parse_time, refusal_of, rfc3339, unavailable,
};
use crate::identities::check::{self, Giver, Refused, Rules, identities_resource};
use crate::identities::{
    self, ADMIN, Assignment, Credential, Identity, IdentityRef, IdentityState,
    MAX_LIVE_CREDENTIALS, MAX_SERVICE_ACCOUNTS, Move, actions, credentials,
};
use crate::identity_sources::{self, IdentitySource, SourceRef};
use crate::key::Key;
use crate::ports::IdentitiesChange;
use crate::state;

/// The session lease of a moved Data Plane's memberships when the caller states none: an hour.
pub const DEFAULT_MAX_SESSION: u64 = 3_600;

/// The operations of the identities and of the catalogue.
mod op {
    pub const READ: &str = permguard_core::authz::operations::IDENTITIES_READ;
    pub const WRITE: &str = permguard_core::authz::operations::IDENTITIES_WRITE;
    pub const CATALOGUE: &str = permguard_core::authz::operations::PERMISSIONS_READ;
}

/// The operations the mutation journal names each change by.
mod journal {
    pub const CREATE: &str = "authority.identities.create";
    pub const UPDATE: &str = "authority.identities.update";
    pub const SUSPEND: &str = "authority.identities.suspend";
    pub const RESUME: &str = "authority.identities.resume";
    pub const DELETE: &str = "authority.identities.delete";
    pub const CREDENTIAL_CREATE: &str = "authority.identities.credentials.create";
    pub const CREDENTIAL_REVOKE: &str = "authority.identities.credentials.revoke";
    pub const ATTACH: &str = "authority.identities.permissions.attach";
    pub const DETACH: &str = "authority.identities.permissions.detach";
    pub const APPLY: &str = "authority.identities.apply";
    pub const BOOTSTRAP: &str = "authority.identities.bootstrap";
}

// ---- what the API carries --------------------------------------------------------------------

/// One assignment, as the API shows it: its id and `<permission>@<selector>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentView {
    pub id: String,
    pub assignment: String,
}

/// The assignments toward one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationView {
    pub resource: String,
    pub assignments: Vec<AssignmentView>,
}

/// One credential of a service account, as the API shows it: never its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialView {
    pub access_key: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// `active`, or `expired`.
    pub status: String,
}

/// One identity, as `get` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityView {
    pub tenant: String,
    pub name: String,
    /// Its Permguard ID, or its prefix ending with `/`.
    pub identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The sources it admits: a bare name for its tenant's, `administration/<name>` for the
    /// platform's in another tenant's identity.
    pub sources: Vec<String>,
    /// `active` or `suspended`.
    pub state: String,
    pub description: String,
    /// Whether it is a service account, an identity of the source `permguard`.
    pub service_account: bool,
    /// Whether it is the built-in `admin`.
    pub administrator: bool,
    pub permissions: Vec<DestinationView>,
    /// A service account's only, never a secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<CredentialView>,
    pub created_at: String,
    pub updated_at: String,
    /// Its tenant's revision.
    pub revision: u64,
}

/// One identity, as `list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub name: String,
    pub identifier: String,
    pub sources: Vec<String>,
    pub state: String,
    pub assignments: usize,
    /// With `identifier`: whether it is the longest match, the one that applies.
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

/// `GET …/identities`: one page, by tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityList {
    pub tenants: Vec<TenantIdentities>,
    pub next_page_token: String,
}

/// `POST …/tenants/{tenant}/identities`: the input depends on the kind of its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIdentity {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub sources: Vec<String>,
    /// An exact identity's subject, for a source that maps one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// A prefix identity's prefix, ending with `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// A credential just made: its secret, shown once, by the answer of the change that made it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialCreated {
    pub access_key: String,
    pub secret_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl std::fmt::Debug for CredentialCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialCreated")
            .field("access_key", &self.access_key)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What a change of one identity answers: how far it went, and the identity as it left it; a
/// service account's creation also its first credential, once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAnswer {
    pub answer: ManagementAnswer,
    pub identity: IdentityView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialCreated>,
}

/// `PATCH …/identities/{name}`: the description, and the sources a prefix identity admits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateIdentity {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<String>>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// A change that carries nothing but its request: `:suspend`, `:resume` and `DELETE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityChange {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// `DELETE` only: what a shorter identity would reach in its place is let through.
    #[serde(default)]
    pub allow_widen: bool,
}

/// One destination of one identity a change adds, removes or changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeView {
    pub action: String,
    pub identity: String,
    pub identifier: String,
    pub resource: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub replaced_by: String,
}

/// What a change that removes, or applies a file, answers: how far it went, and, for each
/// identity changed, the permissions before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitiesAnswer {
    pub answer: ManagementAnswer,
    pub changes: Vec<ChangeView>,
}

/// An operation standing for itself, and the permissions of the catalogue that give exactly it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Equivalent {
    pub operation: String,
    pub permissions: Vec<String>,
}

/// `GET …/identities/{name}:explain?resource=…`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explained {
    pub identity: String,
    pub identifier: String,
    /// The destination that covers the resource, the longest; empty when none does.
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
    pub identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<IdentityState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<DestinationDocument>,
}

/// The identities of one tenant in a file (`version: 1`): `export` writes it with the tenant's
/// revision; a file without `revision`, such as the bootstrap bundle, applies on the revision it
/// reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitiesDocument {
    pub version: u32,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub identities: Vec<IdentityDocument>,
}

/// `POST …/identities:apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyIdentities {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub document: IdentitiesDocument,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allow_widen: bool,
}

/// `GET …/identities/{name}/credentials`: one page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialList {
    pub credentials: Vec<CredentialView>,
    pub next_page_token: String,
}

/// `POST …/identities/{name}/credentials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCredential {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// RFC 3339; never expires when absent.
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// What a credential's creation answers: the secret once, by the call that made it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialAnswer {
    pub answer: ManagementAnswer,
    pub credential: CredentialCreated,
}

impl std::fmt::Debug for CredentialAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialAnswer")
            .field("answer", &self.answer)
            .field("credential", &self.credential)
            .finish()
    }
}

/// `DELETE …/identities/{name}/credentials/{access_key}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeCredential {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// `GET …/identities/{name}/permissions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentList {
    pub identity: String,
    pub identifier: String,
    pub permissions: Vec<DestinationView>,
    pub revision: u64,
}

/// `POST …/identities/{name}/permissions`: toward `resource`, one assignment for each of
/// `assignments`, beside those the identity holds; one held already is a success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachPermission {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    pub resource: String,
    pub assignments: Vec<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// For a moved Data Plane's new Control Plane: `stopped` or `expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier: Option<String>,
    /// With `expired`: seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_after: Option<u64>,
    /// Seconds; [`DEFAULT_MAX_SESSION`] when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session: Option<u64>,
    /// Under `operations.dual_control`, the plan of a `stopped` barrier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

/// What attaching answers: the identity, the destination, the assignments it holds there and
/// their operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachAnswer {
    pub answer: ManagementAnswer,
    pub identity: String,
    pub identifier: String,
    pub resource: String,
    pub assignments: Vec<AssignmentView>,
    pub operations: Vec<String>,
}

/// `DELETE …/identities/{name}/permissions/{id}`, or `…/permissions?resource=…`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachPermission {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// One assignment, by its id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Every assignment toward this destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    #[serde(default)]
    pub allow_widen: bool,
}

/// One permission of the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionView {
    pub name: String,
    /// `zone`, `member` or `platform`.
    pub class: String,
    pub operations: Vec<String>,
    pub description: String,
}

impl PermissionView {
    fn of(permission: &Permission) -> Self {
        Self {
            name: permission.name.clone(),
            class: permission.class.as_str().to_owned(),
            operations: permission.operations.clone(),
            description: permission.description.clone(),
        }
    }
}

/// `GET /authority/v1/permissions`: one page, with the catalogue's version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionList {
    pub version: String,
    pub permissions: Vec<PermissionView>,
    pub next_page_token: String,
}

/// One identity whose assignments name a permission, toward one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderView {
    pub tenant: String,
    pub name: String,
    pub identifier: String,
    pub resource: String,
    pub assignment: String,
}

/// `GET /authority/v1/permissions/{name}/holders`: one page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderList {
    pub permission: String,
    pub holders: Vec<HolderView>,
    pub next_page_token: String,
}

/// What `authority bootstrap` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootstrapped {
    /// The sources applied, `<tenant>/<name>`.
    pub sources: Vec<String>,
    /// The identities applied, by name.
    pub identities: Vec<String>,
    /// The identities' revision it left.
    pub revision: u64,
}

// ---- helpers ---------------------------------------------------------------------------------

/// A refusal of the one check, answered as the specification's table says.
fn refusal(refused: Refused) -> ChangeError {
    match refused {
        Refused::Invalid(code, message) => {
            ChangeError::Refused(ApiError::new(ErrorClass::Validation, code, message))
        }
        Refused::Conflict(code, message) => {
            ChangeError::Refused(ApiError::new(ErrorClass::Conflict, code, message))
        }
        Refused::Forbidden(code, message) => {
            ChangeError::Denied(AccessDenial::Forbidden { code, message })
        }
        Refused::Unavailable(detail) => ChangeError::Unavailable(detail),
    }
}

fn refused_with(class: ErrorClass, code: &'static str, message: impl Into<String>) -> ChangeError {
    ChangeError::Refused(ApiError::new(class, code, message))
}

fn backend_failure(error: crate::ports::BackendError) -> Failure<ChangeError> {
    match error {
        crate::ports::BackendError::Invalid(detail) => {
            Failure::Refused(ChangeError::Invalid(detail))
        }
        crate::ports::BackendError::Unavailable(detail) => {
            Failure::Indeterminate(ChangeError::Unavailable(detail))
        }
    }
}

fn state_failure(error: state::StateError) -> Failure<ChangeError> {
    match error {
        state::StateError::Invalid(detail) => Failure::Refused(ChangeError::Invalid(detail)),
        state::StateError::Unavailable(detail) => {
            Failure::Indeterminate(ChangeError::Unavailable(detail))
        }
    }
}

fn key_of(text: &str) -> Result<Key, Refusal> {
    Key::parse(text.trim())
        .map_err(|why| invalid(format!("`{text}` is not an identifier or a prefix: {why}")))
}

/// The views of the assignments toward each destination.
fn destination_views(identity: &Identity) -> Vec<DestinationView> {
    identity
        .destinations()
        .into_iter()
        .map(|(resource, assignments)| DestinationView {
            resource: resource.to_string(),
            assignments: assignments
                .into_iter()
                .map(|assignment| AssignmentView {
                    id: assignment.id.clone(),
                    assignment: assignment.written(),
                })
                .collect(),
        })
        .collect()
}

/// The sources an identity admits, as it names them: bare for its tenant's own,
/// `administration/<name>` for the platform's in another tenant's identity.
fn source_names(identity: &Identity) -> Vec<String> {
    identity
        .sources
        .iter()
        .map(|source| {
            if source.tenant == identity.tenant {
                source.name.clone()
            } else {
                source.to_string()
            }
        })
        .collect()
}

/// The written assignments of `document` toward one destination, read and kept as the state holds
/// them, each with the id `held` gave it when it stays, a new one otherwise.
fn assignments_of(
    destinations: &[DestinationDocument],
    held: &[Assignment],
    id: &mut dyn FnMut() -> Result<String, Refusal>,
) -> Result<Vec<Assignment>, Refusal> {
    let mut assignments: Vec<Assignment> = Vec::new();
    for destination in destinations {
        let resource = key_of(&destination.resource)?;
        if destination.assignments.is_empty() {
            return Err(invalid(format!(
                "{resource}: a destination takes at least one assignment"
            )));
        }
        for text in &destination.assignments {
            let read = permguard_core::authz::Assignment::parse(text.trim()).map_err(|error| {
                Refusal::Api(ApiError::new(
                    ErrorClass::Validation,
                    error.code(),
                    error.to_string(),
                ))
            })?;
            let (permission, selector) =
                (read.permission().to_owned(), read.selector().to_string());
            if assignments.iter().any(|assignment| {
                assignment.resource == resource
                    && assignment.permission == permission
                    && assignment.selector == selector
            }) {
                continue;
            }
            let kept = held.iter().find(|assignment| {
                assignment.resource == resource
                    && assignment.permission == permission
                    && assignment.selector == selector
            });
            assignments.push(Assignment {
                id: match kept {
                    Some(kept) => kept.id.clone(),
                    None => id()?,
                },
                resource: resource.clone(),
                permission,
                selector,
            });
        }
    }
    Ok(assignments)
}

/// What one change writes, decided under the tokens' revision row.
struct Plan {
    /// The identities after it.
    after: Vec<Identity>,
    /// The moves it records, or ends.
    recorded: Vec<Move>,
    ended: Vec<String>,
    /// What a barrier stated, for the record.
    barrier: Option<Barrier>,
}

/// A barrier an attach passed, as the operator stated it.
#[derive(Debug, Clone)]
struct Barrier {
    kind: String,
    expire_after: Option<u64>,
    max_session: Option<u64>,
}

/// What a write left.
struct Wrote {
    revision: u64,
    revoked: RevokedTokens,
}

fn views(checked: &check::Checked) -> Vec<ChangeView> {
    checked
        .changes
        .iter()
        .map(|change| ChangeView {
            action: change.action.to_owned(),
            identity: change.identity.clone(),
            identifier: change.identifier.clone(),
            resource: change.resource.clone(),
            before: change.before.clone(),
            after: change.after.clone(),
            replaced_by: change.replaced_by.clone(),
        })
        .collect()
}

/// The identity, without what changes no permission: what a token's revocation compares.
fn governing(identity: &Identity) -> (&Key, &Vec<SourceRef>, IdentityState, &Vec<Assignment>) {
    (
        &identity.identifier,
        &identity.sources,
        identity.state,
        &identity.assignments,
    )
}

impl Authority {
    // ---- who and what ----------------------------------------------------------------------

    fn giver(actor: &Actor) -> Result<Giver, Refusal> {
        match actor.principal()? {
            Caller::Identifier { identifier, .. } => Ok(Giver::Principal(identifier)),
            other => Err(Refusal::Denied(AccessDenial::Forbidden {
                code: codes::iam::OWNER_FORBIDDEN,
                message: format!("`{other}` holds no identity to give from"),
            })),
        }
    }

    /// Whether `actor` may `operation` the identities of `tenant`.
    fn may(&self, actor: &Actor, operation: &str, tenant: Tenant) -> bool {
        self.authorization
            .authorize(actor, operation, &identities_resource(tenant))
            .is_ok()
    }

    /// Admits `operation` on the identities of `tenant`, and answers the principal.
    fn admit_identities(
        &self,
        actor: &Actor,
        operation: &str,
        tenant: Tenant,
    ) -> Result<String, Refusal> {
        self.admit_on(actor, operation, &identities_resource(tenant))
    }

    /// The tenants whose identities `actor` may `operation`: those of the directory it manages.
    fn tenants_managed(&self, actor: &Actor, operation: &str) -> Vec<Tenant> {
        [Tenant::Administration, Tenant::Application]
            .into_iter()
            .filter(|tenant| self.directory.tenant(*tenant).is_some())
            .filter(|tenant| self.may(actor, operation, *tenant))
            .collect()
    }

    /// The identity `name` of `tenant`.
    pub(crate) fn held_identity(&self, tenant: Tenant, name: &str) -> Result<Identity, Refusal> {
        self.identities
            .get(&IdentityRef {
                tenant,
                name: name.trim().to_owned(),
            })
            .map_err(unavailable)?
            .ok_or_else(|| not_found(format!("no identity `{name}` in the tenant `{tenant}`")))
    }

    fn committed(&self) -> Result<Vec<Identity>, Refusal> {
        self.identities.all().map_err(unavailable)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, Refusal> {
        self.identities.tenant_revision(tenant).map_err(unavailable)
    }

    fn credential_view(&self, credential: &Credential, now: u64) -> CredentialView {
        CredentialView {
            access_key: credential.access_key.clone(),
            created_at: rfc3339(credential.created_at),
            expires_at: credential.expires_at.map(rfc3339),
            // A view never fails for it: a store that cannot say shows no last use.
            last_used_at: self
                .registry
                .last_used(&credential.access_key)
                .ok()
                .flatten()
                .map(rfc3339),
            status: if credential.is_live(now) {
                "active"
            } else {
                "expired"
            }
            .to_owned(),
        }
    }

    fn view(&self, identity: &Identity, revision: u64) -> IdentityView {
        let now = self.now();
        IdentityView {
            tenant: identity.tenant.to_string(),
            name: identity.name.clone(),
            identifier: identity.identifier.to_string(),
            subject: identity.subject.clone(),
            sources: source_names(identity),
            state: identity.state.as_str().to_owned(),
            description: identity.description.clone(),
            service_account: identity.is_service_account(),
            administrator: identity.is_admin(),
            permissions: destination_views(identity),
            credentials: identity
                .credentials
                .iter()
                .map(|credential| self.credential_view(credential, now))
                .collect(),
            created_at: rfc3339(identity.created_at),
            updated_at: rfc3339(identity.updated_at),
            revision,
        }
    }

    /// The sources `names` name for an identity of `tenant` (Identities and permissions, Sources
    /// admitted): `administration/<name>` the platform's; a bare name the tenant's own source,
    /// else `administration`'s, resolved now and kept by tenant and name.
    fn sources_named(&self, tenant: Tenant, names: &[String]) -> Result<Vec<SourceRef>, Refusal> {
        let held = self.identity_sources.all().map_err(unavailable)?;
        names
            .iter()
            .map(|text| {
                let text = text.trim();
                if let Some((owner, name)) = text.split_once('/') {
                    let owner = Tenant::parse(owner)
                        .filter(|owner| *owner == Tenant::Administration || *owner == tenant);
                    return owner
                        .map(|owner| SourceRef {
                            tenant: owner,
                            name: name.to_owned(),
                        })
                        .ok_or_else(|| {
                            invalid(format!(
                                "`{text}`: an identity admits its own tenant's sources and \
                                 `administration`'s"
                            ))
                        });
                }
                let own = text == identity_sources::BUILT_IN
                    || held
                        .iter()
                        .any(|source| source.tenant == tenant && source.name == text);
                Ok(SourceRef {
                    tenant: if own { tenant } else { Tenant::Administration },
                    name: text.to_owned(),
                })
            })
            .collect()
    }

    fn source_held(&self, reference: &SourceRef) -> Result<IdentitySource, Refusal> {
        self.source_of(reference.tenant, &reference.name)?
            .ok_or_else(|| {
                invalid(format!(
                    "{reference} is no Identity Source of this Authority Plane"
                ))
            })
    }

    /// The identifier and subject of a new identity of `tenant` named `name` admitting `sources`
    /// (Identities and permissions, What `create` takes): a service account's derived; an exact
    /// identity's what its subject maps to by its source; a prefix's as given, ending with `/`.
    fn identifier_of(
        &self,
        tenant: Tenant,
        name: &str,
        sources: &[SourceRef],
        subject: Option<&str>,
        identifier: Option<&str>,
    ) -> Result<(Key, Option<String>), Refusal> {
        let mut kinds = Vec::new();
        for reference in sources {
            kinds.push(self.source_held(reference)?);
        }
        if kinds
            .iter()
            .any(|source| source.kind == identity_sources::PERMGUARD)
        {
            if subject.is_some() || identifier.is_some() {
                return Err(invalid(
                    "a service account, of the source `permguard`, takes neither a subject nor an \
                     identifier: its identifier is …/service-account/<name>",
                ));
            }
            let identifier =
                identities::service_account(&self.own, tenant, name).map_err(invalid)?;
            return Ok((Key::Identifier(identifier), None));
        }
        match (subject.map(str::trim), identifier.map(str::trim)) {
            (Some(subject), None) => {
                let [source] = kinds.as_slice() else {
                    return Err(invalid(
                        "an exact identity admits exactly one source: the one its subject lies in",
                    ));
                };
                let identifier = self.mapped(source, subject)?;
                Ok((Key::Identifier(identifier), Some(subject.to_owned())))
            }
            (None, Some(prefix)) => {
                if !prefix.ends_with('/') {
                    return Err(invalid(format!(
                        "`{prefix}`: an exact identity gives its subject, and `identifier` is a \
                         prefix's, ending with `/`"
                    )));
                }
                Ok((key_of(prefix)?, None))
            }
            _ => Err(invalid(
                "an identity of a certificate source gives its `subject`, exact, or its \
                 `identifier`, a prefix ending with `/`: one of them",
            )),
        }
    }

    /// The Permguard ID `subject` maps to by `source` (SEC-052): `subject_outside_source` when it
    /// lies outside it, in another trust domain or partition, or, for a tenant's source, outside
    /// its tenant.
    fn mapped(&self, source: &IdentitySource, subject: &str) -> Result<Identifier, Refusal> {
        if source.kind == identity_sources::PERMGUARD {
            return Err(invalid(format!(
                "the source {}/{} maps no subject: it proves service accounts by their access keys",
                source.tenant, source.name
            )));
        }
        let outside = |why: &str| {
            Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::iam::SUBJECT_OUTSIDE_SOURCE,
                format!(
                    "`{subject}` lies outside the source {}/{}: {why}",
                    source.tenant, source.name
                ),
            ))
        };
        let identifier = identity_sources::check::subject_mapped(source, subject)
            .map_err(|why| outside(&why))?;
        if identifier.org() != self.own.org() || identifier.partition() != self.own.partition() {
            return Err(outside(
                "it maps to an identifier of another trust domain or partition",
            ));
        }
        if source.tenant != Tenant::Administration
            && !Key::Identifier(identifier.clone()).within_tenant(&self.own, source.tenant)
        {
            return Err(outside("it maps outside the source's tenant"));
        }
        Ok(identifier)
    }

    fn rules<'a>(&'a self, sources: &'a [IdentitySource]) -> Rules<'a> {
        Rules {
            own: &self.own,
            directory: &*self.directory,
            policy: &*self.policy,
            platform: self.platform_record(),
            profile: self.profile,
            sources,
        }
    }

    /// The one check, on the state as it stands in this transaction.
    fn judge(
        &self,
        giver: &Giver,
        before: &[Identity],
        after: &[Identity],
        allow_widen: bool,
    ) -> Result<check::Checked, ChangeError> {
        let tenants: BTreeSet<Tenant> = before
            .iter()
            .chain(after)
            .map(|identity| identity.tenant)
            .collect();
        let sources = self.sources_with_built_ins(tenants)?;
        check::check(&self.rules(&sources), giver, before, after, allow_widen).map_err(refusal)
    }

    /// `expected_revision` against the revision of `tenant`'s identities.
    fn expect(&self, tenant: Tenant, expected: Option<u64>) -> Result<(), ChangeError> {
        let Some(expected) = expected else {
            return Ok(());
        };
        let held = self.identities.tenant_revision(tenant)?;
        if held == expected {
            Ok(())
        } else {
            Err(refused_with(
                ErrorClass::Conflict,
                codes::catalog::REVISION_CONFLICT,
                format!("the change expected revision {expected}, the tenant's is {held}"),
            ))
        }
    }

    /// The built-in `admin` changes only by its credentials (Configure).
    fn not_admin(tenant: Tenant, name: &str) -> Result<(), Refusal> {
        if tenant == Tenant::Administration && name == ADMIN {
            return Err(invalid(
                "the built-in `admin` and its assignment never change: only its credentials do",
            ));
        }
        Ok(())
    }

    // ---- reads -----------------------------------------------------------------------------

    /// `GET …/identities[?identifier=…][&source=…]`: the identities of `tenant`, or of every tenant
    /// the caller manages, by tenant, each with the tenant's revision; `identifier` keeps those
    /// that cover it, longest first, `source` those that admit it.
    pub fn list_identities(
        &self,
        actor: &Actor,
        tenant: Option<Tenant>,
        identifier: Option<&str>,
        source: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<IdentityList, Refusal> {
        let size = page_size.unwrap_or(DEFAULT_PAGE);
        if size == 0 || size > MAX_PAGE {
            return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
        }
        let tenants = match tenant {
            Some(tenant) => {
                self.admit_identities(actor, op::READ, tenant)?;
                vec![tenant]
            }
            None => {
                let tenants = self.tenants_managed(actor, op::READ);
                if tenants.is_empty() {
                    self.admit_identities(actor, op::READ, Tenant::Administration)?;
                }
                tenants
            }
        };
        let covered = identifier
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(key_of)
            .transpose()?;
        let all = self.committed()?;
        let longest = match &covered {
            Some(Key::Identifier(asked)) => {
                identities::applying_among(&all, asked).map(Identity::reference)
            }
            _ => None,
        };
        let mut listed: Vec<&Identity> = all
            .iter()
            .filter(|identity| tenants.contains(&identity.tenant))
            .filter(|identity| {
                covered
                    .as_ref()
                    .is_none_or(|asked| identity.identifier.covers_key(asked))
            })
            .filter(|identity| {
                source
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .is_none_or(|text| {
                        source_names(identity).iter().any(|named| named == text)
                            || identity.sources.iter().any(|held| held.to_string() == text)
                    })
            })
            .collect();
        let order = |identity: &Identity| format!("{}/{}", identity.tenant, identity.name);
        match &covered {
            Some(_) => listed.sort_by(|a, b| {
                b.identifier
                    .depth()
                    .cmp(&a.identifier.depth())
                    .then_with(|| order(a).cmp(&order(b)))
            }),
            None => listed.sort_by_key(|identity| order(identity)),
        }
        if let Some(after) = page_token.filter(|token| !token.is_empty()) {
            match listed.iter().position(|identity| order(identity) == after) {
                Some(at) => {
                    listed.drain(..=at);
                }
                None => return Err(invalid("`page_token` names no identity of this listing")),
            }
        }
        let next_page_token = if listed.len() > size {
            listed.truncate(size);
            listed
                .last()
                .map(|identity| order(identity))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let mut by_tenant: BTreeMap<String, TenantIdentities> = BTreeMap::new();
        for tenant in &tenants {
            by_tenant.insert(
                tenant.to_string(),
                TenantIdentities {
                    tenant: tenant.to_string(),
                    revision: self.tenant_revision(*tenant)?,
                    identities: Vec::new(),
                },
            );
        }
        for identity in listed {
            if let Some(held) = by_tenant.get_mut(&identity.tenant.to_string()) {
                held.identities.push(IdentitySummary {
                    name: identity.name.clone(),
                    identifier: identity.identifier.to_string(),
                    sources: source_names(identity),
                    state: identity.state.as_str().to_owned(),
                    assignments: identity.assignments.len(),
                    longest_match: longest.as_ref() == Some(&identity.reference()),
                });
            }
        }
        Ok(IdentityList {
            tenants: by_tenant.into_values().collect(),
            next_page_token,
        })
    }

    /// `GET …/identities/{name}`.
    pub fn get_identity(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
    ) -> Result<IdentityView, Refusal> {
        self.admit_identities(actor, op::READ, tenant)?;
        let identity = self.held_identity(tenant, name)?;
        Ok(self.view(&identity, self.tenant_revision(tenant)?))
    }

    /// The caller's own identity, the longest match for its identifier, which any principal reads
    /// without `identities.read`: what `whoami` reads (Identities and permissions, Its own
    /// identity).
    pub fn own_identity(&self, actor: &Actor) -> Result<IdentityView, Refusal> {
        let Caller::Identifier { identifier, .. } = actor.principal()? else {
            return Err(Refusal::Denied(AccessDenial::Forbidden {
                code: codes::iam::OWNER_FORBIDDEN,
                message: "the caller holds no identity".to_owned(),
            }));
        };
        let covering = self.identities.covering(&identifier).map_err(unavailable)?;
        let identity = identities::applying_among(&covering, &identifier)
            .ok_or_else(|| not_found(format!("no identity covers {identifier}")))?;
        Ok(self.view(identity, self.tenant_revision(identity.tenant)?))
    }

    /// `GET …/identities/{name}:explain?resource=…`: which destination of the identity covers
    /// `resource`, the longest, the permissions a token would carry and their operations, and for
    /// an operation standing alone the permissions that give the same; changes nothing.
    pub fn explain_identity(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        resource: &str,
    ) -> Result<Explained, Refusal> {
        self.admit_identities(actor, op::READ, tenant)?;
        let identity = self.held_identity(tenant, name)?;
        let toward = Identifier::parse(resource.trim())
            .map_err(|why| invalid(format!("`{resource}` is not an identifier: {why}")))?;
        let Some((destination, assignments)) = identity.destination(&toward) else {
            return Ok(Explained {
                identity: identity.name.clone(),
                identifier: identity.identifier.to_string(),
                destination: String::new(),
                permissions: Vec::new(),
                authorization_details: Vec::new(),
                equivalents: Vec::new(),
            });
        };
        let catalogue = self.permissions.permissions().map_err(unavailable)?;
        let equivalents = assignments
            .iter()
            .filter(|assignment| assignment.permission.contains('.'))
            .map(|assignment| Equivalent {
                operation: assignment.permission.clone(),
                permissions: catalogue
                    .iter()
                    .filter(|permission| permission.operations == [assignment.permission.clone()])
                    .map(|permission| permission.name.clone())
                    .collect(),
            })
            .collect();
        Ok(Explained {
            identity: identity.name.clone(),
            identifier: identity.identifier.to_string(),
            destination: destination.to_string(),
            permissions: assignments
                .iter()
                .map(|assignment| assignment.written())
                .collect(),
            authorization_details: identities::effective(
                assignments.iter().copied(),
                toward.kind(),
                |_, _| true,
            ),
            equivalents,
        })
    }

    /// The document `export` writes of `identity`: no credential.
    fn document_of(identity: &Identity) -> IdentityDocument {
        IdentityDocument {
            name: identity.name.clone(),
            identifier: identity.identifier.to_string(),
            subject: identity.subject.clone(),
            sources: source_names(identity),
            state: Some(identity.state),
            description: (!identity.description.is_empty()).then(|| identity.description.clone()),
            permissions: identity
                .destinations()
                .into_iter()
                .map(|(resource, assignments)| DestinationDocument {
                    resource: resource.to_string(),
                    assignments: assignments
                        .iter()
                        .map(|assignment| assignment.written())
                        .collect(),
                })
                .collect(),
        }
    }

    /// `GET …/identities:export`: every identity of `tenant` but the built-in `admin`, with the
    /// tenant's revision `apply` compares, in the format `apply` reads; no credential.
    pub fn export_identities(
        &self,
        actor: &Actor,
        tenant: Tenant,
    ) -> Result<IdentitiesDocument, Refusal> {
        self.admit_identities(actor, op::READ, tenant)?;
        let mut identities: Vec<Identity> = self
            .identities
            .of_tenant(tenant)
            .map_err(unavailable)?
            .into_iter()
            .filter(|identity| !identity.is_admin())
            .collect();
        identities.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(IdentitiesDocument {
            version: 1,
            tenant: tenant.to_string(),
            revision: Some(self.tenant_revision(tenant)?),
            identities: identities.iter().map(Self::document_of).collect(),
        })
    }

    /// `GET …/identities/{name}/credentials`: a service account's, never a secret.
    pub fn list_credentials(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<CredentialList, Refusal> {
        self.admit_identities(actor, op::READ, tenant)?;
        let identity = self.held_identity(tenant, name)?;
        Self::service_account_only(&identity)?;
        let now = self.now();
        let (held, next_page_token) = super::page(
            identity.credentials,
            |credential| credential.access_key.clone(),
            page_size,
            page_token,
        )?;
        Ok(CredentialList {
            credentials: held
                .iter()
                .map(|credential| self.credential_view(credential, now))
                .collect(),
            next_page_token,
        })
    }

    /// Credentials are a service account's only: any other identity's answer `invalid_argument`.
    fn service_account_only(identity: &Identity) -> Result<(), Refusal> {
        if identity.is_service_account() {
            Ok(())
        } else {
            Err(invalid(format!(
                "`{}` is not a service account: only an identity of the source `permguard` holds \
                 credentials; its holder proves it with what its source issued it",
                identity.name
            )))
        }
    }

    /// `GET …/identities/{name}/permissions`: its assignments by destination, each with its id.
    pub fn list_assignments(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
    ) -> Result<AssignmentList, Refusal> {
        self.admit_identities(actor, op::READ, tenant)?;
        let identity = self.held_identity(tenant, name)?;
        Ok(AssignmentList {
            identity: identity.name.clone(),
            identifier: identity.identifier.to_string(),
            permissions: destination_views(&identity),
            revision: self.tenant_revision(tenant)?,
        })
    }

    /// The catalogue is read under `permissions.read`, on `plane/authority` or the caller's own
    /// tenant.
    fn admit_catalogue(&self, actor: &Actor) -> Result<(), Refusal> {
        let tenant = match actor.principal() {
            Ok(Caller::Identifier { identifier, .. }) => identifier.tenant(),
            _ => None,
        };
        if tenant.is_some_and(|tenant| {
            self.authorization
                .authorize(actor, op::CATALOGUE, &super::tenant_resource(tenant))
                .is_ok()
        }) {
            return Ok(());
        }
        self.admit_on(actor, op::CATALOGUE, &super::resource())
            .map(|_| ())
    }

    /// `GET /authority/v1/permissions`: the catalogue, in its order.
    pub fn list_permissions(
        &self,
        actor: &Actor,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<PermissionList, Refusal> {
        self.admit_catalogue(actor)?;
        let size = page_size.unwrap_or(DEFAULT_PAGE);
        if size == 0 || size > MAX_PAGE {
            return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
        }
        let mut permissions = self.permissions.permissions().map_err(unavailable)?;
        if let Some(after) = page_token.filter(|token| !token.is_empty()) {
            match permissions
                .iter()
                .position(|permission| permission.name == after)
            {
                Some(at) => {
                    permissions.drain(..=at);
                }
                None => return Err(invalid("`page_token` names no permission of the catalogue")),
            }
        }
        let next_page_token = if permissions.len() > size {
            permissions.truncate(size);
            permissions
                .last()
                .map(|permission| permission.name.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(PermissionList {
            version: self.permissions.version().map_err(unavailable)?,
            permissions: permissions.iter().map(PermissionView::of).collect(),
            next_page_token,
        })
    }

    fn permission_held(&self, name: &str) -> Result<Permission, Refusal> {
        self.permissions
            .permission(name.trim())
            .map_err(unavailable)?
            .ok_or_else(|| {
                Refusal::Api(ApiError::new(
                    ErrorClass::Validation,
                    codes::iam::PERMISSION_UNKNOWN,
                    format!("`{name}` is not a permission of the catalogue"),
                ))
            })
    }

    /// `GET /authority/v1/permissions/{name}`.
    pub fn get_permission(&self, actor: &Actor, name: &str) -> Result<PermissionView, Refusal> {
        self.admit_catalogue(actor)?;
        Ok(PermissionView::of(&self.permission_held(name)?))
    }

    /// `GET /authority/v1/permissions/{name}/holders[?tenant=…]`: the identities whose
    /// assignments name it, only of the tenants the caller manages.
    pub fn list_holders(
        &self,
        actor: &Actor,
        name: &str,
        tenant: Option<Tenant>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<HolderList, Refusal> {
        self.admit_catalogue(actor)?;
        let permission = self.permission_held(name)?;
        let tenants = match tenant {
            Some(tenant) => {
                self.admit_identities(actor, op::READ, tenant)?;
                vec![tenant]
            }
            None => self.tenants_managed(actor, op::READ),
        };
        let holders: Vec<HolderView> = self
            .committed()?
            .iter()
            .filter(|identity| tenants.contains(&identity.tenant))
            .flat_map(|identity| {
                identity
                    .assignments
                    .iter()
                    .filter(|assignment| assignment.permission == permission.name)
                    .map(|assignment| HolderView {
                        tenant: identity.tenant.to_string(),
                        name: identity.name.clone(),
                        identifier: identity.identifier.to_string(),
                        resource: assignment.resource.to_string(),
                        assignment: assignment.written(),
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let (holders, next_page_token) = super::page(
            holders,
            |holder| format!("{}/{}/{}", holder.tenant, holder.name, holder.assignment),
            page_size,
            page_token,
        )?;
        Ok(HolderList {
            permission: permission.name,
            holders,
            next_page_token,
        })
    }

    // ---- changes ---------------------------------------------------------------------------

    /// `POST …/tenants/{tenant}/identities` (Identities and permissions, One way to create): an
    /// identity of `tenant`, its input by the kind of its source, with no assignment until
    /// `permissions attach` gives one; a service account with its first credential, its secret
    /// shown once in this answer and kept as a hash only (SEC-051); no credential for any other
    /// (SEC-052).
    pub fn create_identity(
        &self,
        actor: &Actor,
        tenant: Tenant,
        create: CreateIdentity,
    ) -> Result<IdentityAnswer, Refusal> {
        let principal = self.admit_identities(actor, op::WRITE, tenant)?;
        self.admitted(actor, Some(tenant), op::WRITE)?;
        let giver = Self::giver(actor)?;
        let name = create.name.trim().to_owned();
        identities::check_name(&name).map_err(invalid)?;
        let sources = self.sources_named(tenant, &create.sources)?;
        let (identifier, subject) = self.identifier_of(
            tenant,
            &name,
            &sources,
            create.subject.as_deref(),
            create.identifier.as_deref(),
        )?;
        let now = self.now();
        let mut identity = Identity {
            tenant,
            name: name.clone(),
            identifier,
            subject,
            sources,
            state: IdentityState::Active,
            description: create.description.clone(),
            credentials: Vec::new(),
            assignments: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        // A service account's first credential, drawn once: its secret answers this call alone.
        let secret = if identity.is_service_account() {
            let access_key = credentials::draw_access_key().map_err(unavailable)?;
            let secret = credentials::draw_secret_key().map_err(unavailable)?;
            identity.credentials.push(Credential {
                access_key,
                secret_hash: credentials::hash(&secret).map_err(unavailable)?,
                created_at: now,
                expires_at: None,
            });
            Some(secret)
        } else {
            None
        };
        let reference = identity.reference();
        let target = reference.to_string();
        let (mut answered, applied) = self.transact(
            &principal,
            identities::DOMAIN,
            journal::CREATE,
            actions::CREATED,
            &create.idempotency,
            &(tenant.to_string(), &create),
            &target,
            || Ok(()),
            |applying| {
                let before = self.identities.all().map_err(backend_failure)?;
                if before.iter().any(|held| held.reference() == reference) {
                    return Err(Failure::Refused(ChangeError::Conflict(format!(
                        "the identity `{name}` of the tenant `{tenant}` exists"
                    ))));
                }
                if identity.is_service_account()
                    && before
                        .iter()
                        .filter(|held| held.is_service_account())
                        .count()
                        >= MAX_SERVICE_ACCOUNTS
                {
                    return Err(Failure::Refused(ChangeError::Conflict(format!(
                        "this Authority Plane holds {MAX_SERVICE_ACCOUNTS} service accounts, the \
                         most it holds"
                    ))));
                }
                let mut after = before.clone();
                after.push(identity.clone());
                let wrote = self
                    .commit(
                        applying,
                        &principal,
                        &giver,
                        &before,
                        after,
                        false,
                        Some(None),
                        None,
                        now,
                    )?
                    .0;
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: self.identity_answer(applying, &identity, &wrote, now)?,
                })
            },
            |_| {
                Err(conflict(
                    "the identity was made before a restart: read it, and make a credential for a \
                     service account whose secret is gone",
                ))
            },
        )?;
        if let Some(secret) = secret.filter(|_| applied)
            && let Some(credential) = identity.credentials.first()
        {
            answered.credential = Some(CredentialCreated {
                access_key: credential.access_key.clone(),
                secret_key: secret.to_string(),
                expires_at: None,
            });
        }
        Ok(answered)
    }

    /// The answer of a change of `identity`, as the change left it.
    fn identity_answer(
        &self,
        applying: &Applying<'_>,
        identity: &Identity,
        wrote: &Wrote,
        now: u64,
    ) -> Result<IdentityAnswer, Failure<ChangeError>> {
        let revision = self
            .identities
            .tenant_revision(identity.tenant)
            .map_err(backend_failure)?;
        Ok(IdentityAnswer {
            answer: self.answer(
                applying.operation_id().to_string(),
                revision,
                wrote.revoked,
                now,
                false,
            ),
            identity: self.view(identity, revision),
            credential: None,
        })
    }

    /// Runs `change` on the identity `name` of `tenant` as it stands in the transaction, and
    /// answers it as the change left it: what `update`, `suspend`, `resume` and the credentials'
    /// changes share.
    #[allow(clippy::too_many_arguments)]
    fn change_identity<R: Serialize>(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        (operation, action): (&'static str, &'static str),
        idempotency: &Idempotency,
        request: &R,
        expected: Option<u64>,
        change: &dyn Fn(&Identity, u64) -> Result<Identity, ChangeError>,
    ) -> Result<(IdentityAnswer, bool), Refusal> {
        let principal = self.admit_identities(actor, op::WRITE, tenant)?;
        self.admitted(actor, Some(tenant), op::WRITE)?;
        let giver = Self::giver(actor)?;
        self.held_identity(tenant, name)?;
        let now = self.now();
        let reference = IdentityRef {
            tenant,
            name: name.trim().to_owned(),
        };
        let target = reference.to_string();
        self.transact(
            &principal,
            identities::DOMAIN,
            operation,
            action,
            idempotency,
            &(tenant.to_string(), name, request),
            &target,
            || Ok(()),
            |applying| {
                let before = self.identities.all().map_err(backend_failure)?;
                self.expect(tenant, expected).map_err(Failure::Refused)?;
                let held = before
                    .iter()
                    .find(|held| held.reference() == reference)
                    .ok_or_else(|| {
                        Failure::Refused(ChangeError::NotFound(format!(
                            "no identity `{name}` in the tenant `{tenant}`"
                        )))
                    })?;
                let changed = change(held, now).map_err(Failure::Refused)?;
                let after: Vec<Identity> = before
                    .iter()
                    .map(|identity| {
                        if identity.reference() == reference {
                            changed.clone()
                        } else {
                            identity.clone()
                        }
                    })
                    .collect();
                let wrote = self
                    .commit(
                        applying,
                        &principal,
                        &giver,
                        &before,
                        after,
                        false,
                        Some(None),
                        None,
                        now,
                    )?
                    .0;
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: self.identity_answer(applying, &changed, &wrote, now)?,
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: read the identity again",
                ))
            },
        )
    }

    /// `PATCH …/identities/{name}`: the description, and the sources a prefix identity admits; a
    /// source taken away revokes the tokens obtained through it. Never the identifier, the subject
    /// or an exact identity's source.
    pub fn update_identity(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        update: UpdateIdentity,
    ) -> Result<IdentityAnswer, Refusal> {
        Self::not_admin(tenant, name)?;
        let sources = update
            .sources
            .as_ref()
            .map(|names| self.sources_named(tenant, names))
            .transpose()?;
        let description = update.description.clone();
        self.change_identity(
            actor,
            tenant,
            name,
            (journal::UPDATE, actions::UPDATED),
            &update.idempotency,
            &update,
            update.expected_revision,
            &|held, now| {
                Ok(Identity {
                    description: description
                        .clone()
                        .unwrap_or_else(|| held.description.clone()),
                    sources: sources.clone().unwrap_or_else(|| held.sources.clone()),
                    updated_at: now,
                    ..held.clone()
                })
            },
        )
        .map(|(answer, _)| answer)
    }

    /// `POST …/identities/{name}:suspend` and `:resume`: `suspended` gets no token and revokes the
    /// tokens it had, and stays the longest match for what it covers.
    pub fn set_identity_state(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        state: IdentityState,
        change: IdentityChange,
    ) -> Result<IdentityAnswer, Refusal> {
        Self::not_admin(tenant, name)?;
        let (operation, action) = match state {
            IdentityState::Active => (journal::RESUME, actions::RESUMED),
            IdentityState::Suspended => (journal::SUSPEND, actions::SUSPENDED),
        };
        self.change_identity(
            actor,
            tenant,
            name,
            (operation, action),
            &change.idempotency,
            &change,
            change.expected_revision,
            &|held, now| {
                if held.state == state {
                    return Err(ChangeError::Conflict(format!(
                        "the identity `{}` is {} already",
                        held.name,
                        state.as_str()
                    )));
                }
                Ok(Identity {
                    state,
                    updated_at: now,
                    ..held.clone()
                })
            },
        )
        .map(|(answer, _)| answer)
    }

    /// `DELETE …/identities/{name}`: the identity, its assignments and, for a service account, its
    /// credentials, every token it had revoked; answers what applies after it (Widening).
    pub fn delete_identity(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        delete: IdentityChange,
    ) -> Result<IdentitiesAnswer, Refusal> {
        Self::not_admin(tenant, name)?;
        let principal = self.admit_identities(actor, op::WRITE, tenant)?;
        self.admitted(actor, Some(tenant), op::WRITE)?;
        let giver = Self::giver(actor)?;
        self.held_identity(tenant, name)?;
        let now = self.now();
        let reference = IdentityRef {
            tenant,
            name: name.trim().to_owned(),
        };
        let target = reference.to_string();
        let (answer, _) = self.transact(
            &principal,
            identities::DOMAIN,
            journal::DELETE,
            actions::DELETED,
            &delete.idempotency,
            &(tenant.to_string(), name, &delete),
            &target,
            || Ok(()),
            |applying| {
                let before = self.identities.all().map_err(backend_failure)?;
                self.expect(tenant, delete.expected_revision)
                    .map_err(Failure::Refused)?;
                if !before.iter().any(|held| held.reference() == reference) {
                    return Err(Failure::Refused(ChangeError::NotFound(format!(
                        "no identity `{name}` in the tenant `{tenant}`"
                    ))));
                }
                let after: Vec<Identity> = before
                    .iter()
                    .filter(|held| held.reference() != reference)
                    .cloned()
                    .collect();
                let (wrote, checked) = self.commit(
                    applying,
                    &principal,
                    &giver,
                    &before,
                    after,
                    delete.allow_widen,
                    Some(None),
                    None,
                    now,
                )?;
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: IdentitiesAnswer {
                        answer: self.tenant_answer(applying, tenant, &wrote, now)?,
                        changes: views(&checked),
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the identity was deleted before a restart: read the identities again",
                ))
            },
        )?;
        Ok(answer)
    }

    /// The answer of a change, with the revision of `tenant`'s identities.
    fn tenant_answer(
        &self,
        applying: &Applying<'_>,
        tenant: Tenant,
        wrote: &Wrote,
        now: u64,
    ) -> Result<ManagementAnswer, Failure<ChangeError>> {
        let revision = self
            .identities
            .tenant_revision(tenant)
            .map_err(backend_failure)?;
        Ok(self.answer(
            applying.operation_id().to_string(),
            revision,
            wrote.revoked,
            now,
            false,
        ))
    }

    /// `POST …/identities/{name}/credentials`: another credential for a service account, for a
    /// rotation, its secret shown once in this answer; refused (`conflict`) while it holds
    /// [`MAX_LIVE_CREDENTIALS`] live.
    pub fn create_credential(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        create: CreateCredential,
    ) -> Result<CredentialAnswer, Refusal> {
        Self::service_account_only(&self.held_identity(tenant, name)?)?;
        let now = self.now();
        let expires_at = create
            .expires_at
            .as_deref()
            .map(|text| parse_time(text, "expires_at"))
            .transpose()?;
        if expires_at.is_some_and(|expires| expires <= now) {
            return Err(invalid("`expires_at` is in the future"));
        }
        let access_key = credentials::draw_access_key().map_err(unavailable)?;
        let secret: Zeroizing<String> = credentials::draw_secret_key().map_err(unavailable)?;
        let credential = Credential {
            access_key: access_key.clone(),
            secret_hash: credentials::hash(&secret).map_err(unavailable)?,
            created_at: now,
            expires_at,
        };
        let (answered, applied) = self.change_identity(
            actor,
            tenant,
            name,
            (journal::CREDENTIAL_CREATE, actions::CREDENTIAL_CREATED),
            &create.idempotency,
            &create,
            None,
            &|held, now| {
                if held.live_credentials(now).count() >= MAX_LIVE_CREDENTIALS {
                    return Err(ChangeError::Conflict(format!(
                        "`{}` holds {MAX_LIVE_CREDENTIALS} live credentials already: revoke one \
                         first",
                        held.name
                    )));
                }
                let mut credentials = held.credentials.clone();
                credentials.push(credential.clone());
                Ok(Identity {
                    credentials,
                    updated_at: now,
                    ..held.clone()
                })
            },
        )?;
        // The credential the change added, the last the identity holds: this call's when it
        // applied, the first attempt's when it answers a retry from what that attempt committed.
        let made = answered
            .identity
            .credentials
            .last()
            .cloned()
            .ok_or_else(|| unavailable("the credential made is not held"))?;
        Ok(CredentialAnswer {
            answer: answered.answer,
            credential: CredentialCreated {
                // The secret went to the first attempt's caller alone: empty on a retry.
                secret_key: if applied && made.access_key == access_key {
                    secret.to_string()
                } else {
                    String::new()
                },
                access_key: made.access_key,
                expires_at: made.expires_at,
            },
        })
    }

    /// `DELETE …/identities/{name}/credentials/{access_key}`: the credential, and every token it
    /// obtained; `admin`'s last live credential that does not expire is never revoked, or the
    /// Authority Plane would stand without a way in until `recover`.
    pub fn revoke_credential(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        access_key: &str,
        revoke: RevokeCredential,
    ) -> Result<IdentityAnswer, Refusal> {
        Self::service_account_only(&self.held_identity(tenant, name)?)?;
        let access_key = access_key.trim().to_owned();
        self.change_identity(
            actor,
            tenant,
            name,
            (journal::CREDENTIAL_REVOKE, actions::CREDENTIAL_REVOKED),
            &revoke.idempotency,
            &(&access_key, &revoke),
            revoke.expected_revision,
            &|held, now| {
                if held.credential(&access_key).is_none() {
                    return Err(ChangeError::NotFound(format!(
                        "`{}` holds no credential `{access_key}`",
                        held.name
                    )));
                }
                let lasting = |credential: &&Credential| {
                    credential.access_key != access_key
                        && credential.is_live(now)
                        && credential.expires_at.is_none()
                };
                if held.is_admin()
                    && !held
                        .credentials
                        .iter()
                        .any(|credential| lasting(&credential))
                {
                    return Err(ChangeError::Conflict(
                        "`admin` keeps one live credential that does not expire: create another \
                         first"
                            .to_owned(),
                    ));
                }
                Ok(Identity {
                    credentials: held
                        .credentials
                        .iter()
                        .filter(|credential| credential.access_key != access_key)
                        .cloned()
                        .collect(),
                    updated_at: now,
                    ..held.clone()
                })
            },
        )
        .map(|(answer, _)| answer)
    }

    /// `POST …/identities/{name}/permissions`: toward `resource`, one assignment for each
    /// `<permission>@<selector>`, beside those the identity holds; one held already is a success.
    /// A moved Data Plane gets its new Control Plane only through the move's barrier.
    pub fn attach_permission(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        attach: AttachPermission,
    ) -> Result<AttachAnswer, Refusal> {
        Self::not_admin(tenant, name)?;
        let principal = self.admit_identities(actor, op::WRITE, tenant)?;
        self.admitted(actor, Some(tenant), op::WRITE)?;
        let giver = Self::giver(actor)?;
        self.held_identity(tenant, name)?;
        if attach.assignments.is_empty() {
            return Err(invalid(
                "attach names at least one `<permission>@<selector>`",
            ));
        }
        let destination = DestinationDocument {
            resource: attach.resource.clone(),
            assignments: attach.assignments.clone(),
        };
        let resource = key_of(&attach.resource)?;
        let now = self.now();
        let barrier = match attach.barrier.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(kind @ ("stopped" | "expired")) => Some(Barrier {
                kind: kind.to_owned(),
                expire_after: attach.expire_after,
                max_session: attach.max_session,
            }),
            Some(other) => {
                return Err(invalid(format!(
                    "`{other}` is no barrier: `stopped` or `expired`"
                )));
            }
        };
        let reference = IdentityRef {
            tenant,
            name: name.trim().to_owned(),
        };
        let target = reference.to_string();
        // A stopped barrier is the operator's statement: under dual control, a second principal's.
        let approved = match &barrier {
            Some(barrier) if barrier.kind == "stopped" => self.dual_controlled(
                actor,
                Controlled {
                    action: actions::PERMISSIONS_ATTACHED,
                    operation: op::WRITE,
                    resource: identities_resource(tenant),
                    target: &target,
                    request: plans::asked(&attach)?,
                    plan: attach.plan.as_deref(),
                },
                now,
            )?,
            _ => None,
        };
        let approval = approved.as_ref().map(plans::Approval::of);
        let (answer, _) = self.transact(
            &principal,
            identities::DOMAIN,
            journal::ATTACH,
            actions::PERMISSIONS_ATTACHED,
            &attach.idempotency,
            &(tenant.to_string(), name, &attach),
            &target,
            || Ok(()),
            |applying| {
                let before = self.identities.all().map_err(backend_failure)?;
                self.expect(tenant, attach.expected_revision)
                    .map_err(Failure::Refused)?;
                let held = before
                    .iter()
                    .find(|held| held.reference() == reference)
                    .ok_or_else(|| {
                        Failure::Refused(ChangeError::NotFound(format!(
                            "no identity `{name}` in the tenant `{tenant}`"
                        )))
                    })?;
                let mut id =
                    || identities::assignment_id(now.saturating_mul(1_000)).map_err(unavailable);
                let added = assignments_of(
                    std::slice::from_ref(&destination),
                    &held.assignments,
                    &mut id,
                )
                .map_err(|refused| Failure::Refused(Self::change_error(refused)))?;
                let mut changed = held.clone();
                for assignment in added {
                    if !changed
                        .assignments
                        .iter()
                        .any(|kept| kept.id == assignment.id)
                    {
                        changed.assignments.push(assignment);
                    }
                }
                changed.updated_at = now;
                let after: Vec<Identity> = before
                    .iter()
                    .map(|identity| {
                        if identity.reference() == reference {
                            changed.clone()
                        } else {
                            identity.clone()
                        }
                    })
                    .collect();
                if let Some(held) = &approved {
                    self.consume_plan(applying, held, &principal, now)?;
                }
                let (wrote, _) = self.commit(
                    applying,
                    &principal,
                    &giver,
                    &before,
                    after,
                    false,
                    Some(barrier.clone()),
                    approval.as_ref(),
                    now,
                )?;
                let toward = changed.toward(&resource);
                let operations: BTreeSet<String> = identities::resolved(toward.iter().copied())
                    .into_iter()
                    .flat_map(|detail| detail.actions)
                    .collect();
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: AttachAnswer {
                        answer: self.tenant_answer(applying, tenant, &wrote, now)?,
                        identity: changed.name.clone(),
                        identifier: changed.identifier.to_string(),
                        resource: resource.to_string(),
                        assignments: toward
                            .iter()
                            .map(|assignment| AssignmentView {
                                id: assignment.id.clone(),
                                assignment: assignment.written(),
                            })
                            .collect(),
                        operations: operations.into_iter().collect(),
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: read the identity again",
                ))
            },
        )?;
        Ok(answer)
    }

    fn change_error(refusal: Refusal) -> ChangeError {
        match refusal {
            Refusal::Api(error) => ChangeError::Refused(error),
            Refusal::Denied(denial) => ChangeError::Denied(denial),
        }
    }

    /// `DELETE …/identities/{name}/permissions/{id}`, or every assignment toward `resource` in one
    /// change; answers what applies after it (Widening).
    pub fn detach_permission(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        detach: DetachPermission,
    ) -> Result<IdentitiesAnswer, Refusal> {
        Self::not_admin(tenant, name)?;
        let principal = self.admit_identities(actor, op::WRITE, tenant)?;
        self.admitted(actor, Some(tenant), op::WRITE)?;
        let giver = Self::giver(actor)?;
        self.held_identity(tenant, name)?;
        let id = detach
            .id
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned);
        let resource = detach
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(key_of)
            .transpose()?;
        if id.is_some() == resource.is_some() {
            return Err(invalid(
                "detach names one assignment by its id, or a destination with `resource`: one of \
                 them",
            ));
        }
        let now = self.now();
        let reference = IdentityRef {
            tenant,
            name: name.trim().to_owned(),
        };
        let target = reference.to_string();
        let (answer, _) = self.transact(
            &principal,
            identities::DOMAIN,
            journal::DETACH,
            actions::PERMISSIONS_DETACHED,
            &detach.idempotency,
            &(tenant.to_string(), name, &detach),
            &target,
            || Ok(()),
            |applying| {
                let before = self.identities.all().map_err(backend_failure)?;
                self.expect(tenant, detach.expected_revision)
                    .map_err(Failure::Refused)?;
                let held = before
                    .iter()
                    .find(|held| held.reference() == reference)
                    .ok_or_else(|| {
                        Failure::Refused(ChangeError::NotFound(format!(
                            "no identity `{name}` in the tenant `{tenant}`"
                        )))
                    })?;
                let kept: Vec<Assignment> = held
                    .assignments
                    .iter()
                    .filter(|assignment| match (&id, &resource) {
                        (Some(id), _) => assignment.id != *id,
                        (None, Some(resource)) => assignment.resource != *resource,
                        (None, None) => true,
                    })
                    .cloned()
                    .collect();
                if kept.len() == held.assignments.len() {
                    return Err(Failure::Refused(ChangeError::NotFound(
                        match (&id, &resource) {
                            (Some(id), _) => format!("`{name}` holds no assignment {id}"),
                            (None, Some(resource)) => {
                                format!("{resource} is not a destination of `{name}`")
                            }
                            (None, None) => String::new(),
                        },
                    )));
                }
                let changed = Identity {
                    assignments: kept,
                    updated_at: now,
                    ..held.clone()
                };
                let after: Vec<Identity> = before
                    .iter()
                    .map(|identity| {
                        if identity.reference() == reference {
                            changed.clone()
                        } else {
                            identity.clone()
                        }
                    })
                    .collect();
                let (wrote, checked) = self.commit(
                    applying,
                    &principal,
                    &giver,
                    &before,
                    after,
                    detach.allow_widen,
                    Some(None),
                    None,
                    now,
                )?;
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: IdentitiesAnswer {
                        answer: self.tenant_answer(applying, tenant, &wrote, now)?,
                        changes: views(&checked),
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: read the identity again",
                ))
            },
        )?;
        Ok(answer)
    }

    /// The identities of `tenant` a file states, each replacing the live one of its name whole:
    /// its sources, its state and every assignment, an assignment that stays keeping its id, a
    /// service account its credentials. A service account of the file is made without one.
    fn documented(
        &self,
        tenant: Tenant,
        documents: &[IdentityDocument],
        before: &[Identity],
        now: u64,
    ) -> Result<Vec<Identity>, Refusal> {
        let mut named = BTreeSet::new();
        let mut identities = Vec::with_capacity(documents.len());
        for document in documents {
            let name = document.name.trim().to_owned();
            identities::check_name(&name).map_err(invalid)?;
            Self::not_admin(tenant, &name)?;
            if !named.insert(name.clone()) {
                return Err(invalid(format!("the file names `{name}` twice")));
            }
            let sources = self.sources_named(tenant, &document.sources)?;
            let identifier = key_of(&document.identifier)?;
            let (derived, subject) = match (&identifier, document.subject.as_deref()) {
                (Key::Prefix(_), None) => {
                    self.identifier_of(tenant, &name, &sources, None, Some(&document.identifier))?
                }
                (Key::Prefix(_), Some(_)) => {
                    return Err(invalid(format!(
                        "`{name}`: a prefix identity names no subject"
                    )));
                }
                (Key::Identifier(_), subject) => {
                    self.identifier_of(tenant, &name, &sources, subject, None)?
                }
            };
            if derived != identifier {
                return Err(invalid(format!(
                    "`{name}`: its subject maps to {derived}, not to {identifier}"
                )));
            }
            let held = before
                .iter()
                .find(|held| held.tenant == tenant && held.name == name);
            let mut id =
                || identities::assignment_id(now.saturating_mul(1_000)).map_err(unavailable);
            let assignments = assignments_of(
                &document.permissions,
                held.map(|held| held.assignments.as_slice())
                    .unwrap_or_default(),
                &mut id,
            )?;
            let identity = Identity {
                tenant,
                name: name.clone(),
                identifier,
                subject,
                sources,
                state: document.state.unwrap_or(IdentityState::Active),
                description: document
                    .description
                    .clone()
                    .or_else(|| held.map(|held| held.description.clone()))
                    .unwrap_or_default(),
                credentials: held
                    .map(|held| held.credentials.clone())
                    .unwrap_or_default(),
                assignments,
                created_at: held.map_or(now, |held| held.created_at),
                updated_at: now,
            };
            identities.push(match held {
                Some(held)
                    if Identity {
                        updated_at: held.updated_at,
                        ..identity.clone()
                    } == *held =>
                {
                    held.clone()
                }
                _ => identity,
            });
        }
        Ok(identities)
    }

    /// The identities after `documents` apply to `before`, for `tenant`: each replaced whole, and
    /// with `prune` every one of the tenant the file lacks removed, `admin` never.
    fn applied_to(
        before: &[Identity],
        tenant: Tenant,
        documents: Vec<Identity>,
        prune: bool,
    ) -> Vec<Identity> {
        let named: BTreeSet<IdentityRef> = documents.iter().map(Identity::reference).collect();
        let mut after: BTreeMap<IdentityRef, Identity> = before
            .iter()
            .filter(|identity| {
                !(prune
                    && identity.tenant == tenant
                    && !identity.is_admin()
                    && !named.contains(&identity.reference()))
            })
            .map(|identity| (identity.reference(), identity.clone()))
            .collect();
        for identity in documents {
            after.insert(identity.reference(), identity);
        }
        after.into_values().collect()
    }

    /// `POST …/identities:apply`: the file in one change, all of it or nothing; with `prune` an
    /// identity of the tenant the file lacks is removed, `admin` never; with `dry_run`, the
    /// difference, nothing applied.
    pub fn apply_identities(
        &self,
        actor: &Actor,
        tenant: Tenant,
        apply: ApplyIdentities,
    ) -> Result<IdentitiesAnswer, Refusal> {
        if apply.document.version != 1 {
            return Err(invalid("the file is version 1"));
        }
        if apply.document.tenant.trim() != tenant.to_string() {
            return Err(invalid(format!(
                "the file is the tenant `{}`'s, not `{tenant}`'s",
                apply.document.tenant
            )));
        }
        let principal = self.admit_identities(actor, op::WRITE, tenant)?;
        let giver = Self::giver(actor)?;
        let now = self.now();
        let decide = |before: &[Identity]| -> Result<(Plan, check::Checked), ChangeError> {
            if let Some(revision) = apply.document.revision {
                self.expect(tenant, Some(revision)).map_err(|error| match error {
                    ChangeError::Refused(_) => refused_with(
                        ErrorClass::Conflict,
                        codes::catalog::REVISION_CONFLICT,
                        format!(
                            "the file was exported at revision {revision}: the tenant moved since; \
                             export again, merge, apply"
                        ),
                    ),
                    other => other,
                })?;
            }
            let documents = self
                .documented(tenant, &apply.document.identities, before, now)
                .map_err(Self::change_error)?;
            let after = Self::applied_to(before, tenant, documents, apply.prune);
            let checked = self.judge(&giver, before, &after, apply.allow_widen)?;
            let plan = self.plan_moves(before, after, None, now)?;
            Ok((plan, checked))
        };
        if apply.dry_run {
            let before = self.committed()?;
            let (_, checked) = decide(&before).map_err(refusal_of)?;
            return Ok(IdentitiesAnswer {
                answer: self.answer(
                    String::new(),
                    self.tenant_revision(tenant)?,
                    RevokedTokens::default(),
                    now,
                    true,
                ),
                changes: views(&checked),
            });
        }
        self.admitted(actor, Some(tenant), op::WRITE)?;
        let target = format!("{tenant}/identities");
        let (answer, _) = self.transact(
            &principal,
            identities::DOMAIN,
            journal::APPLY,
            actions::APPLIED,
            &apply.idempotency,
            &(tenant.to_string(), &apply),
            &target,
            || Ok(()),
            |applying| {
                let before = self.identities.all().map_err(backend_failure)?;
                let (plan, checked) = decide(&before).map_err(Failure::Refused)?;
                let wrote = self.write(applying, &principal, &before, &plan, None, now)?;
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: IdentitiesAnswer {
                        answer: self.tenant_answer(applying, tenant, &wrote, now)?,
                        changes: views(&checked),
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: export again",
                ))
            },
        )?;
        Ok(answer)
    }

    /// `permguard authority bootstrap`, offline, every replica stopped (Manage identities and
    /// permissions, `bootstrap`): the bootstrap bundle in one change, each Identity Source and
    /// each identity in it new or replaced whole, every check of the two `apply`s run but
    /// `admin_lockout`. The bundle holds at least one person of `administration` given
    /// `authority-admin@plane/authority` toward this Authority Plane, proved by a certificate
    /// source of the bundle that maps its subject to its identifier; it gives no service account.
    pub fn bootstrap(&self, bundle: crate::bootstrap::Bundle) -> Result<Bootstrapped, Refusal> {
        if bundle.version != 1 {
            return Err(invalid("the bootstrap bundle is version 1"));
        }
        if bundle.tenant.trim() != Tenant::Administration.to_string() {
            return Err(invalid(
                "the bootstrap bundle is the tenant `administration`'s: the platform's own",
            ));
        }
        let tenant = Tenant::Administration;
        let by = permguard_host::operations::plan::OFFLINE_PLANNER;
        let now = self.now();
        let target = "administration/bootstrap".to_owned();
        let (answer, _) = self.transact(
            by,
            identities::DOMAIN,
            journal::BOOTSTRAP,
            actions::BOOTSTRAPPED,
            &Idempotency::none(),
            &bundle,
            &target,
            || Ok(()),
            |applying| {
                let sources =
                    self.bootstrap_sources(applying, by, &bundle.identity_sources, now)?;
                let before = self.identities.all().map_err(backend_failure)?;
                let documents = self
                    .documented(tenant, &bundle.identities, &before, now)
                    .map_err(|refusal| Failure::Refused(Self::change_error(refusal)))?;
                self.bootstrap_holds_an_administrator(&documents, &sources)
                    .map_err(|refusal| Failure::Refused(Self::change_error(refusal)))?;
                let names: Vec<String> = documents
                    .iter()
                    .map(|identity| identity.name.clone())
                    .collect();
                let after = Self::applied_to(&before, tenant, documents, false);
                let (wrote, _) = self.commit(
                    applying,
                    by,
                    &Giver::Offline,
                    &before,
                    after,
                    false,
                    None,
                    None,
                    now,
                )?;
                Ok(Applied {
                    revision: wrote.revision,
                    target: Some(target.clone()),
                    value: Bootstrapped {
                        sources: sources.iter().map(ToString::to_string).collect(),
                        identities: names,
                        revision: wrote.revision,
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the bootstrap was made before a crash: read the identities",
                ))
            },
        )?;
        self.follow_identity_sources();
        Ok(answer)
    }

    /// What `bootstrap` gives (Manage identities and permissions): no service account, and at least
    /// one person of `administration`, exact, proved by a source of the bundle, given
    /// `authority-admin@plane/authority` toward this Authority Plane.
    fn bootstrap_holds_an_administrator(
        &self,
        identities: &[Identity],
        sources: &[SourceRef],
    ) -> Result<(), Refusal> {
        if let Some(account) = identities
            .iter()
            .find(|identity| identity.is_service_account())
        {
            return Err(invalid(format!(
                "`{}` is a service account: bootstrap gives none, and no administrator to one",
                account.name
            )));
        }
        let administrator = identities.iter().any(|identity| {
            matches!(&identity.identifier, Key::Identifier(identifier)
                if identities::is_person(identifier)
                    && identities::is_principal_of(&self.own, identifier)
                    && identifier.tenant() == Some(Tenant::Administration))
                && identity
                    .sources
                    .iter()
                    .any(|source| sources.contains(source))
                && identity
                    .toward(&Key::Identifier(self.own.clone()))
                    .iter()
                    .any(|assignment| assignment.written() == "authority-admin@plane/authority")
        });
        if administrator {
            Ok(())
        } else {
            Err(invalid(format!(
                "the bootstrap bundle holds no administrator: a person under {}/tenants/\
                 administration/identity/, proved by a source of the bundle, given \
                 `authority-admin@plane/authority` toward {}",
                self.own, self.own
            )))
        }
    }

    /// Removes every identity of `tenant`, with its credentials and assignments, inside
    /// `applying`: each recorded whole, and the tokens they had revoked. What deleting a tenant
    /// does once nothing names it any more; no check of the identities runs, since nothing is
    /// given. Answers how many identities went.
    pub(super) fn remove_identities_of(
        &self,
        applying: &Applying<'_>,
        by: &str,
        tenant: Tenant,
        now: u64,
    ) -> Result<(usize, RevokedTokens), Failure<ChangeError>> {
        let before = self.identities.all().map_err(backend_failure)?;
        let after: Vec<Identity> = before
            .iter()
            .filter(|identity| identity.tenant != tenant)
            .cloned()
            .collect();
        let removed = before.len() - after.len();
        let wrote = self.write(
            applying,
            by,
            &before,
            &Plan {
                after,
                recorded: Vec::new(),
                ended: Vec::new(),
                barrier: None,
            },
            None,
            now,
        )?;
        Ok((removed, wrote.revoked))
    }

    // ---- the change itself -----------------------------------------------------------------

    /// Judges, plans and writes the change from `before` to `after`, inside `applying`.
    #[allow(clippy::too_many_arguments)]
    fn commit(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        giver: &Giver,
        before: &[Identity],
        after: Vec<Identity>,
        allow_widen: bool,
        barrier: Option<Option<Barrier>>,
        approval: Option<&plans::Approval>,
        now: u64,
    ) -> Result<(Wrote, check::Checked), Failure<ChangeError>> {
        let checked = self
            .judge(giver, before, &after, allow_widen)
            .map_err(Failure::Refused)?;
        let mut plan = self
            .plan_moves(before, after, barrier.clone(), now)
            .map_err(Failure::Refused)?;
        plan.barrier = barrier.flatten();
        let wrote = self.write(applying, principal, before, &plan, approval, now)?;
        Ok((wrote, checked))
    }

    /// The moves a change records or ends (Moving a Data Plane to another cluster): a Data Plane's
    /// exact identity losing its Control Plane records the old one and T; one given a Control
    /// Plane while a move is recorded passes only `barrier`, which `apply` never has.
    fn plan_moves(
        &self,
        before: &[Identity],
        after: Vec<Identity>,
        barrier: Option<Option<Barrier>>,
        now: u64,
    ) -> Result<Plan, ChangeError> {
        let mut recorded = Vec::new();
        let mut ended = Vec::new();
        let control_of = |identities: &[Identity], data_plane: &Identifier| {
            identities
                .iter()
                .find(|identity| identity.identifier == Key::Identifier(data_plane.clone()))
                .and_then(check::control_plane_of)
        };
        let data_planes: BTreeSet<Identifier> = before
            .iter()
            .chain(&after)
            .filter_map(|identity| match &identity.identifier {
                Key::Identifier(identifier) if identifier.kind() == Kind::DataPlane => {
                    Some(identifier.clone())
                }
                _ => None,
            })
            .collect();
        for data_plane in data_planes {
            let (was, is) = (
                control_of(before, &data_plane),
                control_of(&after, &data_plane),
            );
            if let (Some(old), None) = (&was, &is) {
                recorded.push(Move {
                    data_plane: data_plane.clone(),
                    control_plane: old.clone(),
                    at: now,
                });
                continue;
            }
            let Some(new) = is.filter(|new| was.as_ref() != Some(new)) else {
                continue;
            };
            let Some(held) = self
                .moves
                .get(&data_plane.to_string())
                .map_err(|error| ChangeError::Unavailable(error.to_string()))?
            else {
                continue;
            };
            let unmet =
                |why: String| refused_with(ErrorClass::Conflict, codes::iam::BARRIER_UNMET, why);
            let barrier = match &barrier {
                None => {
                    return Err(unmet(format!(
                        "{data_plane} moved from {} at T={}: `apply` never gives it a Control \
                         Plane; `identities permissions attach --barrier stopped` or `expired` \
                         does",
                        held.control_plane, held.at
                    )));
                }
                Some(None) => {
                    return Err(unmet(format!(
                        "{data_plane} moved from {} at T={}: give {new} with `--barrier stopped`, \
                         every replica stopped, or `--barrier expired --expire-after <duration>`",
                        held.control_plane, held.at
                    )));
                }
                Some(Some(barrier)) => barrier,
            };
            if barrier.kind == "expired" {
                let Some(expire_after) = barrier.expire_after else {
                    return Err(unmet(format!(
                        "{data_plane} without `expire_after` and with a replica not stopped is not \
                         moved: `--barrier expired` takes `--expire-after`"
                    )));
                };
                let deadline = held
                    .at
                    .saturating_add(super::WORKLOAD_LIFETIME)
                    .saturating_add(permguard_host::authz::access_tokens::CLOCK_SKEW)
                    .saturating_add(barrier.max_session.unwrap_or(DEFAULT_MAX_SESSION))
                    .saturating_add(expire_after)
                    .saturating_add(self.max_clock_skew);
                if now < deadline {
                    return Err(unmet(format!(
                        "the barrier `expired` holds from {}: the last mirror round the old \
                         Control Plane can authorize ends by then",
                        rfc3339(deadline)
                    )));
                }
            }
            ended.push(data_plane.to_string());
        }
        if let Some(Some(barrier)) = &barrier
            && ended.is_empty()
        {
            return Err(ChangeError::Invalid(format!(
                "no move is recorded for this destination: `--barrier {}` crosses nothing",
                barrier.kind
            )));
        }
        Ok(Plan {
            after,
            recorded,
            ended,
            barrier: None,
        })
    }

    /// Writes `plan` inside `applying`: the record of each identity whole before and after, its
    /// credentials by access key and hash, never a secret, with the space's next `security_seq`,
    /// in its tenant's trail; the moves recorded before the identities and ended after them, so a
    /// crash between leaves a move recorded, never one lost; then the tokens the change takes away
    /// are revoked.
    fn write(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        before: &[Identity],
        plan: &Plan,
        approval: Option<&plans::Approval>,
        now: u64,
    ) -> Result<Wrote, Failure<ChangeError>> {
        let was = identities::by_reference(before);
        let is = identities::by_reference(&plan.after);
        let mut written: Vec<Identity> = Vec::new();
        let mut removed: Vec<IdentityRef> = Vec::new();
        for (reference, identity) in &is {
            if was.get(reference) != Some(identity) {
                written.push((*identity).clone());
            }
        }
        for reference in was.keys() {
            if !is.contains_key(reference) {
                removed.push(reference.clone());
            }
        }
        // A change that changes nothing writes nothing, takes no number and revokes nothing.
        if written.is_empty()
            && removed.is_empty()
            && plan.recorded.is_empty()
            && plan.ended.is_empty()
        {
            return Ok(Wrote {
                revision: self.identities.revision().map_err(backend_failure)?,
                revoked: RevokedTokens::default(),
            });
        }
        let taken = self.counter.next(applying).map_err(state_failure)?;
        let changed: Vec<IdentityRef> = written
            .iter()
            .map(Identity::reference)
            .chain(removed.iter().cloned())
            .collect();
        let parts = changed.len().max(1) as u64;
        for (part, reference) in changed.iter().enumerate() {
            let before_text = was.get(reference).map(serde_json::to_string).transpose();
            let after_text = is.get(reference).map(serde_json::to_string).transpose();
            let (Ok(before_text), Ok(after_text)) = (before_text, after_text) else {
                return Err(Failure::Refused(ChangeError::Invalid(
                    "an identity did not encode".to_owned(),
                )));
            };
            let identifier = is
                .get(reference)
                .or_else(|| was.get(reference))
                .map(|identity| identity.identifier.to_string())
                .unwrap_or_default();
            let moved = plan
                .recorded
                .iter()
                .find(|recorded| recorded.data_plane.to_string() == identifier)
                .map(|recorded| (recorded.control_plane.to_string(), recorded.at));
            let tenant = reference.tenant.to_string();
            let mut facts: Vec<(&str, Fact<'_>)> = vec![
                ("tenant", Fact::Text(&tenant)),
                ("name", Fact::Text(&reference.name)),
                ("identifier", Fact::Text(&identifier)),
                ("security_epoch", Fact::Uint(taken.epoch())),
                ("security_number", Fact::Uint(taken.number())),
                ("part", Fact::Uint(part as u64 + 1)),
                ("parts", Fact::Uint(parts)),
            ];
            if let Some(text) = &before_text {
                facts.push(("before", Fact::Text(text)));
            }
            if let Some(text) = &after_text {
                facts.push(("after", Fact::Text(text)));
            }
            // The move travels in the mutation itself, its old Control Plane and T, and so does
            // its end: a replay rebuilds the barrier the next attach meets.
            if let Some((from, at)) = &moved {
                facts.push(("moved_from", Fact::Text(from)));
                facts.push(("moved_at", Fact::Uint(*at)));
            }
            if plan.ended.contains(&identifier) {
                facts.push(("move_ended", Fact::Bool(true)));
            }
            if let Some(barrier) = plan
                .barrier
                .as_ref()
                .filter(|_| plan.ended.contains(&identifier))
            {
                facts.push(("barrier", Fact::Text(&barrier.kind)));
                if let Some(expire_after) = barrier.expire_after {
                    facts.push(("expire_after", Fact::Uint(expire_after)));
                }
                facts.push((
                    "max_session",
                    Fact::Uint(barrier.max_session.unwrap_or(DEFAULT_MAX_SESSION)),
                ));
            }
            if let Some(approval) = approval {
                facts.extend(approval.facts());
            }
            self.record_security(
                applying,
                actions::RECORDED,
                principal,
                reference.tenant,
                &reference.to_string(),
                &facts,
            )?;
        }
        if !plan.recorded.is_empty() {
            self.moves
                .change(
                    Some(applying),
                    plan.recorded
                        .iter()
                        .cloned()
                        .map(state::Written::put)
                        .collect(),
                    principal,
                    now,
                )
                .map_err(state_failure)?;
        }
        let revision = if written.is_empty() && removed.is_empty() {
            self.identities.revision().map_err(backend_failure)?
        } else {
            self.identities
                .change(
                    Some(applying),
                    IdentitiesChange { written, removed },
                    principal,
                    now,
                )
                .map_err(backend_failure)?
        };
        if !plan.ended.is_empty() {
            self.moves
                .change(
                    Some(applying),
                    plan.ended
                        .iter()
                        .map(|key| state::Written::removed(key.clone(), None))
                        .collect(),
                    principal,
                    now,
                )
                .map_err(state_failure)?;
        }
        let revoked = self.revoke_changed(before, &plan.after, principal, now)?;
        Ok(Wrote { revision, revoked })
    }

    /// Revokes the live tokens the change takes away (Manage identities and permissions,
    /// Revocation): of every identifier whose longest match it moves, or changes in its
    /// identifier, sources, state or assignments; and every token obtained by a credential it
    /// removes.
    fn revoke_changed(
        &self,
        before: &[Identity],
        after: &[Identity],
        by: &str,
        now: u64,
    ) -> Result<RevokedTokens, Failure<ChangeError>> {
        let taken = |token: &crate::tokens::IssuedToken| {
            let Ok(subject) = Identifier::parse(&token.subject) else {
                return false;
            };
            let was = identities::applying_among(before, &subject);
            let is = identities::applying_among(after, &subject);
            let moved = was.map(|identity| (identity.reference(), governing(identity)))
                != is.map(|identity| (identity.reference(), governing(identity)));
            let unheld = !token.access_key.is_empty()
                && is.is_none_or(|identity| identity.credential(&token.access_key).is_none());
            moved || unheld
        };
        self.revoke(None, &taken, crate::tokens::status::INVALID, by, now)
    }
}
