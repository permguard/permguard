// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's three ports (`req1-iam-community.md` An Authority Plane of another
//! product, Extension points for Enterprise): the public traits through which it reads and writes
//! what it governs, documented as an extension point.
//!
//! | Port                       | What its backend holds                                             |
//! | -------------------------- | ------------------------------------------------------------------ |
//! | [`IdentityDirectory`]      | the identities, each with its assignments                          |
//! | [`IdentitySourceRegistry`] | the Identity Sources, each with its settings, its rules among them |
//! | [`PermissionCatalog`]      | the permission catalogue, read-only                                |
//! | [`Backends`]               | one backend of each port, and the source kinds a composition adds  |
//!
//! Permguard's one backend of each is its local store, on a volume or on `postgresql-s3`; a product
//! that builds its own Authority Plane on the Permguard Host writes backends of its own and composes
//! them with `permguard-authority-plane-server`'s `module_with(Backends)`. The tokens, the status
//! lists, the revocations and the plans stay in the Authority Plane's own store, whatever the
//! backends.
//!
//! | Rule of every backend                                                                  | Where                   |
//! | -------------------------------------------------------------------------------------- | ----------------------- |
//! | every read answers one revision, the state a committed change left                     | every read              |
//! | a change is all of what it writes and removes, or none of it                           | each port's `change`    |
//! | a change raises the port's revision by one, and the revision of each tenant it touches | each port's `change`    |
//! | a change runs inside the operation `applying` names, when one does                     | each port's `change`    |
//! | an operation's revision is found again after a crash                                   | each port's `operation` |
//!
//! A backend never decides: every change goes through the Authority Plane's checks first, tenant
//! containment, the owner, the ceiling, the sources admitted and the lockout among them, and
//! `/token` reads the backends inside its transaction, in the turn of an issue
//! ([`crate::issuing`]). A backend whose state changes elsewhere needs a change feed that raises
//! the revision and revokes the tokens a change narrows, which Community does not offer.

use std::sync::Arc;

use permguard_authority_contract::permissions::Permission;
use permguard_core::identifier::{PermguardId, Tenant};
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;

use crate::identities::{Identity, IdentityRef};
use crate::identity_sources::{IdentitySource, IdentitySourceKind, SourceRef};

/// What a backend refuses, and what it could not do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// What the change would write is not valid for the backend.
    Invalid(String),
    /// The backend did not answer, or what it holds does not read: nothing is known of the change.
    Unavailable(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(detail) | Self::Unavailable(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for BackendError {}

/// What a change weighs, in a backend that takes no more than `most` bytes at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heavy {
    pub bytes: usize,
    pub most: usize,
}

impl std::fmt::Display for Heavy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the change weighs {} bytes in the store, past the {} bytes it takes at once: make it \
             in two, each writing a part of it",
            self.bytes, self.most
        )
    }
}

/// The local store's refusals are the local backends' own.
impl From<crate::state::StateError> for BackendError {
    fn from(error: crate::state::StateError) -> Self {
        match error {
            crate::state::StateError::Invalid(detail) => Self::Invalid(detail),
            crate::state::StateError::Unavailable(detail) => Self::Unavailable(detail),
        }
    }
}

/// One change of the identities: each identity of `written` replaces the one of its tenant and
/// name whole, its assignments with it; each of `removed` goes, with its assignments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentitiesChange {
    pub written: Vec<Identity>,
    pub removed: Vec<IdentityRef>,
}

/// One change of the Identity Sources: each source of `written` replaces the one of its tenant
/// and name whole; each of `removed` goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentitySourcesChange {
    pub written: Vec<IdentitySource>,
    pub removed: Vec<SourceRef>,
}

/// The identities of every tenant, each with its assignments
/// (`req1-iam-community.md` Identities and permissions).
pub trait IdentityDirectory: Send + Sync {
    /// The identities' revision: zero before their first change.
    fn revision(&self) -> Result<u64, BackendError>;

    /// The revision of the identities of `tenant`: zero before their first change.
    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError>;

    /// Every identity of every tenant: what a check of a change reads whole, prefixes included.
    fn all(&self) -> Result<Vec<Identity>, BackendError>;

    /// Every identity of `tenant`.
    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<Identity>, BackendError>;

    /// The identity `name` of its tenant.
    fn get(&self, identity: &IdentityRef) -> Result<Option<Identity>, BackendError>;

    /// Every identity, of any tenant, whose identifier is `identifier` or whose prefix covers it:
    /// the longest match is the longest of them.
    fn covering(&self, identifier: &PermguardId) -> Result<Vec<Identity>, BackendError>;

    /// Writes `change` in one change, inside the operation `applying` names when one does: the
    /// identities' revision rises by one, and the revision of each tenant it touches by one.
    /// Answers the identities' revision it left.
    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitiesChange,
        by: &str,
        now: u64,
    ) -> Result<u64, BackendError>;

    /// Whether the backend takes `change` at once: none, or what it weighs and the most it takes,
    /// read before anything of the change is written, so a change past it is refused whole. A
    /// backend that bounds no change keeps this answer.
    fn past_one_change(&self, change: &IdentitiesChange) -> Result<Option<Heavy>, BackendError> {
        let _ = change;
        Ok(None)
    }

    /// The revision `operation_id` produced and what it named, when the backend holds it: what
    /// recovery of the mutation journal reads.
    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, BackendError>;

    /// Removes what the backend keeps of `tenant` at rest, once a deletion of the tenant has
    /// removed every identity of it (`req1-iam-community.md` Tenants on the volume, deleting a
    /// tenant): no credential outlives its tenant. No revision goes back.
    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError>;
}

/// The Identity Sources of every tenant (`req1-iam-community.md` Register the CA as an Identity
/// Source).
pub trait IdentitySourceRegistry: Send + Sync {
    /// The Identity Sources' revision: zero before their first change.
    fn revision(&self) -> Result<u64, BackendError>;

    /// The revision of the sources of `tenant`: zero before their first change.
    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError>;

    /// Every source of every tenant: what `/token` and the published document read.
    fn all(&self) -> Result<Vec<IdentitySource>, BackendError>;

    /// Every source of `tenant`.
    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<IdentitySource>, BackendError>;

    /// The source `name` of its tenant.
    fn get(&self, source: &SourceRef) -> Result<Option<IdentitySource>, BackendError>;

    /// Writes `change` in one change, inside the operation `applying` names when one does: the
    /// sources' revision rises by one, and the revision of each tenant it touches by one. Answers
    /// the sources' revision it left.
    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitySourcesChange,
        by: &str,
        now: u64,
    ) -> Result<u64, BackendError>;

    /// Whether the backend takes `change` at once: none, or what it weighs and the most it takes,
    /// read before anything of the change is written, so a change past it is refused whole, and an
    /// export its `apply` would not write. A backend that bounds no change keeps this answer.
    fn past_one_change(
        &self,
        change: &IdentitySourcesChange,
    ) -> Result<Option<Heavy>, BackendError> {
        let _ = change;
        Ok(None)
    }

    /// The revision `operation_id` produced and what it named, when the backend holds it: what
    /// recovery of the mutation journal reads.
    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, BackendError>;

    /// Removes what the backend keeps of `tenant` at rest, its retired sources with it, once a
    /// deletion of the tenant has retired every source of it (`req1-iam-community.md` Tenants on
    /// the volume, deleting a tenant). No revision goes back.
    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError>;
}

/// The permission catalogue (`req1-iam-community.md` Permissions): Permguard's, the contract's
/// versioned document, read-only; no API writes a permission. Every assignment is read against it,
/// when it is attached or applied, when a change is checked, at `/token` and when a start
/// completes the tokens. A Plane reads only the operations a token carries, so a catalogue that
/// adds permissions of its own, each a set of registered operations, needs no change of any Plane.
pub trait PermissionCatalog: Send + Sync {
    /// The catalogue's version, `major.minor`.
    fn version(&self) -> Result<String, BackendError>;

    /// Every permission, in the catalogue's order.
    fn permissions(&self) -> Result<Vec<Permission>, BackendError>;

    /// The permission `name`.
    fn permission(&self, name: &str) -> Result<Option<Permission>, BackendError>;
}

/// What `module_with(Backends)` composes the Authority Plane over: one backend of each port, and
/// the Identity Source kinds it serves beside Community's `x509`, `spiffe` and `oidc`.
#[derive(Clone)]
pub struct Backends {
    pub identities: Arc<dyn IdentityDirectory>,
    pub identity_sources: Arc<dyn IdentitySourceRegistry>,
    pub permissions: Arc<dyn PermissionCatalog>,
    /// Each a kind no other serves: a name taken twice refuses the composition.
    pub kinds: Vec<Arc<dyn IdentitySourceKind>>,
}
