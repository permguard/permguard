// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The extension points of Enterprise (`req1-iam-community.md` Extension points for Enterprise):
//! Rust traits composed at build time, never plugins loaded at run time, each with Community's
//! implementation, so Enterprise reaches Community through them alone and changes no Community
//! code. Nothing else decides what they decide.
//!
//! | Trait                  | Community                                                           |
//! | ---------------------- | ------------------------------------------------------------------- |
//! | [`TenantDirectory`]    | [`FixedTenants`]: `platform`                                        |
//! | [`PermissionPolicy`]   | [`TenantBound`]: type `application`, zone permissions in its tenant |
//! | [`Admission`]          | [`AdmitAll`]: every management write and `/token` call              |
//!
//! A credential at `/token` is verified by a kind of Identity Source, the Authority Plane's own
//! extension point (`permguard_authority_plane::identity_sources::IdentitySourceKind`), which
//! reads the [`Presented`] credential and answers a [`CertificateProof`] or an [`Unproved`].
//!
//! The registry of security mutation types, the fifth extension point, is
//! [`crate::security::MutationRegistry`].

use crate::ApiError;
use crate::authz::operations::{self, Reach};
use crate::authz::{Principal, Selector, contained};
use crate::identifier::{Tenant, TenantType};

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
/// and every write of an identity or its assignments ask it. A Plane checks a tenant's form only, never this.
pub trait TenantDirectory: Send + Sync {
    /// The tenant, or `None` when the directory does not hold it: `tenant_unknown`.
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry>;
}

/// Community's tenant directory: the one fixed tenant `platform`, there from first start and never
/// changed; any Account ID is unknown.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedTenants;

impl TenantDirectory for FixedTenants {
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry> {
        let tenant_type = match tenant {
            // Until the tenant directory says which types a tenant's principals may take
            // (iteration 3, WP-03), `platform` answers the narrower type: never wider than a
            // principal's own record.
            Tenant::Platform => TenantType::Application,
            Tenant::Account(_) => return None,
        };
        Some(TenantEntry {
            tenant_type,
            state: TenantState::Active,
        })
    }
}

/// Which operations a principal or an application of a tenant may hold, and where
/// (`req1-iam-community.md` Identities and permissions, Tenant bound): the Authority Plane resolves
/// an identity's assignments through it at `/token`, and `identities permissions attach` and
/// `identities apply` refuse what it does not admit (`tenant_forbidden`).
pub trait PermissionPolicy: Send + Sync {
    /// Whether a principal or an application of `tenant`, of type `tenant_type`, may hold
    /// `operation` on `selector`.
    fn admits(
        &self,
        tenant: Tenant,
        tenant_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool;

    /// The delegation check `--allow-widen` asks for the caller (Manage identities and
    /// permissions, Widening): whether a giver of `giver`, of type `giver_type`, may let
    /// `operation` on `selector` become reachable through a shorter identity or destination. The
    /// giver is an input of the check.
    fn delegates(
        &self,
        giver: Tenant,
        giver_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool;
}

/// Community's permission policy, Tenant bound: under a tenant of type `application`, zone operations
/// only, inside `plane/<plane>/tenant/<that tenant>/`; under a tenant of type `administration`,
/// any operation, anywhere. A giver delegates what it may hold itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct TenantBound;

impl PermissionPolicy for TenantBound {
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

/// A credential as the token endpoint received it, what each kind of source reads: the client the
/// request names, the certificate chain its TLS handshake proved, and the client assertion it
/// sent. Permguard keeps no secret of any identity, so no credential is a secret (SEC-059).
#[derive(Clone, Copy)]
pub struct Presented<'a> {
    /// `client_id`: the Permguard ID a certificate proves, empty when the client leaves it to the
    /// source's rules; an SVID's SPIFFE ID; with a client assertion, the Permguard ID the JWT maps
    /// to, when sent.
    pub client_id: &'a str,
    /// The certificate chain the handshake proved the key of, end entity first, DER; empty when
    /// none came. Never one a proxy asserted.
    pub chain: &'a [Vec<u8>],
    /// The client assertion, a JWT its issuer signed (RFC 7523, section 2.2); empty when none
    /// came.
    pub assertion: &'a str,
}

impl std::fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Presented")
            .field("client_id", &self.client_id)
            .field("certificates", &self.chain.len())
            .field("assertion", &!self.assertion.is_empty())
            .finish()
    }
}

/// What a certificate the handshake proved is, as every token issued on it keeps it, so that a
/// revocation of the certificate, its key or its anchor reaches the token (Revocation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateProof {
    /// `x5t#S256`: the SHA-256 of the end entity's DER, unpadded base64url (RFC 8705).
    pub thumbprint: String,
    /// The RFC 7638 thumbprint of its public key: what `cnf.jkt` names for the same key.
    pub key: Option<String>,
    /// The SHA-256 of the anchor the chain ends at, lower-case hex.
    pub anchor: String,
    /// The end entity's serial number, lower-case hex, as its anchor's CRL names it.
    pub serial: String,
}

/// Why a credential gives no identity at `/token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unproved {
    /// No kind of source reads it, or none that reads it proves it: `invalid_client`, which names
    /// no source or key.
    InvalidClient,
    /// Refused by a source it names, for `reason`, the code the trail and the log record:
    /// `invalid_client` on the wire, naming no source or key. `read_again` when the source's
    /// material lacks what the credential names, such as a key its JWKS does not hold yet, so it
    /// is read again at once.
    Refused {
        reason: &'static str,
        read_again: bool,
    },
    /// The request does not carry what the credential needs: `invalid_request`.
    InvalidRequest(String),
    /// The state it is checked against could not be read: answered `503`, said in the log.
    Unavailable(String),
}
