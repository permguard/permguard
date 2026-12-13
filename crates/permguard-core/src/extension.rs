// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The extension points of Enterprise (`req1-iam-community.md` Extension points for Enterprise):
//! Rust traits composed at build time, never plugins loaded at run time, each with Community's
//! implementation, so Enterprise reaches Community through them alone and changes no Community
//! code. Nothing else decides what they decide.
//!
//! | Trait                  | Community                                                    |
//! | ---------------------- | ------------------------------------------------------------ |
//! | [`TenantDirectory`]    | [`FixedTenants`]: `administration` and `application`         |
//! | [`RolePolicy`]         | [`TenantBound`]: type `application`, zone roles in its tenant |
//! | [`Admission`]          | [`AdmitAll`]: every management write and `/token` call       |
//! | [`CredentialVerifier`] | X.509, SPIFFE and access keys, at the Authority Plane        |
//!
//! The registry of security mutation types, the fifth extension point, is
//! [`crate::security::MutationRegistry`].

use crate::ApiError;
use crate::authz::operations::{self, Reach};
use crate::authz::{Principal, Selector, contained};
use crate::identifier::{Identifier, Tenant, TenantType};

/// A tenant's state in a directory: in Community every tenant the directory holds is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantState {
    /// Served as its tokens allow.
    Active,
    /// No token for its principals, and none with an element inside it but for what a fence
    /// serves.
    Suspended,
    /// Being deleted: as suspended, and the deletion sequence only.
    Deleting,
}

/// A tenant a directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantEntry {
    /// How far the tenant reaches: what every check reads, never the tenant's name.
    pub tenant_type: TenantType,
    pub state: TenantState,
}

/// Which tenants exist at the Authority Plane, of which type and in which state: `/token` step 8
/// and every write of the rights table ask it. A Plane checks a tenant's form only, never this.
pub trait TenantDirectory: Send + Sync {
    /// The tenant, or `None` when the directory does not hold it: `tenant_unknown`.
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry>;
}

/// Community's tenant directory: the two fixed tenants, created at first start and never changed;
/// any other is unknown.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedTenants;

impl TenantDirectory for FixedTenants {
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry> {
        let tenant_type = match tenant {
            Tenant::Administration => TenantType::Administration,
            Tenant::Application => TenantType::Application,
            Tenant::Id(_) => return None,
        };
        Some(TenantEntry {
            tenant_type,
            state: TenantState::Active,
        })
    }
}

/// Which operations a principal or an application of a tenant may hold, and where: the Authority
/// Plane resolves an entry's roles through it at `/token`, and `rights set` and `apply` refuse what
/// it does not admit (`tenant_forbidden`).
pub trait RolePolicy: Send + Sync {
    /// Whether a principal or an application of `tenant`, of type `tenant_type`, may hold
    /// `operation` on `selector`.
    fn admits(
        &self,
        tenant: Tenant,
        tenant_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool;

    /// The delegation check `--allow-widen` asks for the caller (Manage the rights, Widening):
    /// whether a giver of `giver`, of type `giver_type`, may let `operation` on `selector` become
    /// reachable through a shorter entry or destination. The giver is an input of the check.
    fn delegates(
        &self,
        giver: Tenant,
        giver_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool;
}

/// Community's role policy, Tenant bound: under a tenant of type `application`, zone operations
/// only, inside `plane/<plane>/tenant/<that tenant>/`; under a tenant of type `administration`,
/// any operation, anywhere. A giver delegates what it may hold itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct TenantBound;

impl RolePolicy for TenantBound {
    fn admits(
        &self,
        tenant: Tenant,
        tenant_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool {
        match tenant_type {
            TenantType::Administration => true,
            TenantType::Application => {
                operations::reach(operation) == Some(Reach::Zone) && contained(tenant, selector)
            }
        }
    }

    fn delegates(
        &self,
        giver: Tenant,
        giver_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool {
        self.admits(giver, giver_type, operation, selector)
    }
}

/// What a management write or a `/token` call is, as limits read it.
#[derive(Debug, Clone, Copy)]
pub struct AdmissionRequest<'a> {
    /// Who asks.
    pub principal: &'a Principal,
    /// The tenant the call is about, when it names one.
    pub tenant: Option<Tenant>,
    /// The operation a management write asks; `None` for a `/token` call, which asks none.
    pub operation: Option<&'a str>,
}

/// The one check every management write and every `/token` call passes before the change, never
/// inside a Plane's checks: where Enterprise applies its quotas and limits per tenant or plan.
pub trait Admission: Send + Sync {
    /// Whether the call may go on; the refusal is answered as it is.
    fn admit(&self, request: &AdmissionRequest<'_>) -> Result<(), ApiError>;
}

/// Community's admission: every call is admitted.
#[derive(Debug, Clone, Copy, Default)]
pub struct AdmitAll;

impl Admission for AdmitAll {
    fn admit(&self, _request: &AdmissionRequest<'_>) -> Result<(), ApiError> {
        Ok(())
    }
}

/// Who an authority belongs to: the platform, or one tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Owner {
    Platform,
    Tenant(Tenant),
}

/// An authority, by its owner and its `id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorityRef {
    pub owner: Owner,
    pub id: String,
}

/// What a credential proved at `/token`: the canonical identifier, and the authority that attested
/// it, when one did; an access key is the Authority Plane's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub identifier: Identifier,
    pub authority: Option<AuthorityRef>,
    /// The credential's own subject when it differs from the identifier: a SPIFFE ID.
    pub subject: Option<String>,
}

/// Proves who a caller is from one kind of credential at the token endpoint, the only place a
/// credential gives an identity, and resolves it to its canonical identifier. Community verifies
/// X.509 certificates, SPIFFE SVIDs and access keys; Enterprise adds its own, OIDC or SAML,
/// resolving a federated identity by its provider and subject, never by an address.
pub trait CredentialVerifier: Send + Sync {
    /// What the verifier reads: a certificate chain, an SVID, an access key and its secret.
    type Credential: ?Sized;

    /// The method that proves a caller with it, as `permguard_attestation.method` names it:
    /// `tls_client_auth`, `client_secret_basic`, `client_secret_post`.
    fn method(&self) -> &'static str;

    /// What `credential` proves, under the authorities in force; refused `invalid_client`, naming
    /// no authority, when none verifies it.
    fn verify(&self, credential: &Self::Credential) -> Result<Attested, ApiError>;
}
