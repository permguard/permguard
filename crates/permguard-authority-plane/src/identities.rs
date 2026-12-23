// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identities (`req1-iam-community.md` Identities and permissions, Manage identities and
//! permissions, Service accounts): who. An identity is a resource of its tenant, named there: a
//! Permguard ID, exact or a prefix, the Identity Sources it admits, its state and the permissions
//! attached to it; a service account, an identity of the `permguard` source, also holds the
//! credentials Permguard gives it.
//!
//! | Here                    | What                                                                   |
//! | ----------------------- | ---------------------------------------------------------------------- |
//! | [`Identity`]            | one identity of one tenant, its credentials and assignments with it    |
//! | [`IdentityRef`]         | an identity by its tenant and its name                                 |
//! | [`IdentityState`]       | `active` admits; `suspended` gets no token and stays the longest match |
//! | [`Credential`]          | a service account's access key, its secret kept as a hash only         |
//! | [`Assignment`]          | a permission given on a selector, toward one destination               |
//! | [`DOMAIN`], [`actions`] | the domain the identities' changes run in, and their audit actions     |
//!
//! | Rule             | What it means                                                                      |
//! | ---------------- | ---------------------------------------------------------------------------------- |
//! | Exact or prefix  | one Permguard ID, or a prefix ending with `/`; `*` is refused                      |
//! | Sources admitted | exactly one for an exact identity, one or more for a prefix                        |
//! | Never changed    | its identifier, its subject and an exact identity's source                         |
//! | Longest match    | the identity with the longest matching identifier or prefix applies, alone         |
//! | Credentials      | a service account's only: at most [`MAX_LIVE_CREDENTIALS`] live, secret shown once |

use permguard_core::identifier::Tenant;
use serde::{Deserialize, Serialize};

use crate::identity_sources::SourceRef;
use crate::key::Key;

/// The domain the identities' changes run in, their credentials and assignments included: each
/// change one mutation of it, recorded whole as a security mutation.
pub const DOMAIN: &str = "authority.identities";

/// The audit actions of the identities' changes.
pub mod actions {
    pub const CREATED: &str = "authority.identities.created";
    pub const UPDATED: &str = "authority.identities.updated";
    pub const SUSPENDED: &str = "authority.identities.suspended";
    pub const RESUMED: &str = "authority.identities.resumed";
    pub const DELETED: &str = "authority.identities.deleted";
    pub const CREDENTIAL_CREATED: &str = "authority.identities.credential_created";
    pub const CREDENTIAL_REVOKED: &str = "authority.identities.credential_revoked";
    pub const PERMISSIONS_ATTACHED: &str = "authority.identities.permissions_attached";
    pub const PERMISSIONS_DETACHED: &str = "authority.identities.permissions_detached";
    pub const APPLIED: &str = "authority.identities.applied";
    /// The bootstrap bundle applied offline, recorded at the next start.
    pub const BOOTSTRAPPED: &str = "authority.identities.bootstrapped";
    /// A credential `recover` gave `admin` offline, recorded at the next start.
    pub const RECOVERED: &str = "authority.identities.recovered";
    /// The whole identity after a change, its assignments and its credentials by access key,
    /// never a secret, with its `security_seq`: what `restore reconcile` replays.
    pub const RECORDED: &str = "authority.identities.recorded";
}

/// The service account every Authority Plane makes at its first start, in the tenant
/// `administration`: built in, its assignment `platform-admin`, only its credentials change.
pub const ADMIN: &str = "admin";
/// The most live credentials of one service account: room for a rotation's overlap, no more.
pub const MAX_LIVE_CREDENTIALS: usize = 2;

/// An identity by its tenant and its name, `[a-z0-9-]`, 1 to 63 characters: the API reaches an
/// identity by its name within its tenant, never by its identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRef {
    pub tenant: Tenant,
    pub name: String,
}

impl std::fmt::Display for IdentityRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.tenant, self.name)
    }
}

/// Whether an identity admits a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityState {
    /// Admits.
    Active,
    /// Gets no token, its tokens revoked, and stays the longest match for what it covers, so no
    /// shorter identity speaks for it. `resume` makes it `active` again.
    Suspended,
}

/// One credential of a service account: an access key, `pgak_…`, and the hash of its secret,
/// `pgsk_…`, which is shown once, in the answer that creates it, and never read back.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub access_key: String,
    /// The secret's Argon2id hash, in its PHC string.
    pub secret_hash: String,
    pub created_at: u64,
    /// Past it the credential obtains no token; never when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("access_key", &self.access_key)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// One assignment: a permission of the catalogue, or an operation standing for itself, given on
/// one selector toward one destination, written `<permission>@<selector>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// A UUID, given when it is attached and kept until it is detached.
    pub id: String,
    /// The destination: a Plane's or a Host's identifier, or a prefix of them ending with `/`.
    pub resource: Key,
    /// A permission of the catalogue, or an operation standing for itself.
    pub permission: String,
    /// The selector it is given on, in its canonical form.
    pub selector: String,
}

/// One identity, as the state holds it: of one tenant, read from its identifier, never given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub tenant: Tenant,
    pub name: String,
    /// Its Permguard ID, or a prefix of them ending with `/`: the `sub` of every token it is the
    /// longest match for.
    pub identifier: Key,
    /// What its source vouches for, for an exact identity of a source that maps one: a SAN URI or
    /// a DNS name, or a SPIFFE ID. None for a prefix, which takes every subject its sources map
    /// under it, and for a service account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The sources it admits, each of its own tenant or of `administration`, resolved when it is
    /// written and kept by tenant and name.
    pub sources: Vec<SourceRef>,
    pub state: IdentityState,
    pub description: String,
    /// A service account's only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<Credential>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<Assignment>,
    pub created_at: u64,
    pub updated_at: u64,
}
