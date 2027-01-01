// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The extension points of Enterprise (`req1-iam-community.md` Extension points for Enterprise):
//! Rust traits composed at build time, never plugins loaded at run time, each with Community's
//! implementation, so Enterprise reaches Community through them alone and changes no Community
//! code. Nothing else decides what they decide.
//!
//! | Trait                  | Community                                                           |
//! | ---------------------- | ------------------------------------------------------------------- |
//! | [`TenantDirectory`]    | [`FixedTenants`]: `platform`, of both types                         |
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

/// A tenant a directory holds: its state, and the types its principals may take. A principal's
/// own type is its identity record's, never the tenant's; an identity of a type its tenant does not
/// admit is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantEntry {
    pub state: TenantState,
    /// The types the tenant's principals may take: [`TenantEntry::PLATFORM_TYPES`] for
    /// `platform`, [`TenantEntry::ACCOUNT_TYPES`] for a tenant named by an Account ID.
    pub types: &'static [TenantType],
}

impl TenantEntry {
    /// What `platform` admits: whoever runs the platform, and the people and workloads of its
    /// applications.
    pub const PLATFORM_TYPES: &'static [TenantType] =
        &[TenantType::Administration, TenantType::Application];
    /// What a tenant named by an Account ID admits: its applications' people and workloads only.
    pub const ACCOUNT_TYPES: &'static [TenantType] = &[TenantType::Application];

    /// Whether a principal of `tenant_type` may be of this tenant.
    pub fn admits(&self, tenant_type: TenantType) -> bool {
        self.types.contains(&tenant_type)
    }
}

/// Which tenants exist at the Authority Plane, in which state, and which types their principals
/// may take: `/token` step 8 and every write of an identity or its assignments ask it. A Plane
/// checks a tenant's form only, never this.
pub trait TenantDirectory: Send + Sync {
    /// The tenant, or `None` when the directory does not hold it: `tenant_unknown`.
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry>;
}

/// Community's tenant directory: the one fixed tenant `platform`, there from first start, never
/// changed, `active`, admitting principals of both types; any Account ID is unknown.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedTenants;

impl TenantDirectory for FixedTenants {
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry> {
        match tenant {
            Tenant::Platform => Some(TenantEntry {
                state: TenantState::Active,
                types: TenantEntry::PLATFORM_TYPES,
            }),
            Tenant::Account(_) => None,
        }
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

/// Community's permission policy, Tenant bound: a principal or an application of type
/// `application`, zone operations only, inside `plane/<plane>/tenant/<its tenant>/`; one of type
/// `administration`, any operation, anywhere. The type is the one it is given, its identity
/// record's. A giver delegates what it may hold itself.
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
    /// The end entity's serial number, lower-case hex.
    pub serial: String,
    /// Each certificate of the chain below its anchor as a CRL names it, the end entity first,
    /// from a kind whose sources hold CRLs: the Authority Plane refuses a chain with one revoked,
    /// and keeps the end entity until it ends. Empty from a kind without CRLs.
    pub path: Vec<IssuedCertificate>,
}

/// A certificate as the CRL of its CA names it: the CA, which is its public key, never its name
/// nor its own certificate, and the serial number that CA gave it, which each CA counts by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    /// The SHA-256 of the DER of the public key (`SubjectPublicKeyInfo`) of the CA that signed it,
    /// lower-case hex.
    pub issuer_key: String,
    /// Its serial number, lower-case hex.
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// D-008: Community's directory holds `platform` alone, active, admitting both types; every
    /// Account ID is unknown.
    #[test]
    fn community_s_directory_holds_platform_alone_of_both_types() {
        let platform = FixedTenants
            .tenant(Tenant::Platform)
            .expect("platform is held");
        assert_eq!(platform.state, TenantState::Active);
        assert!(platform.admits(TenantType::Administration));
        assert!(platform.admits(TenantType::Application));
        let account = Tenant::parse("1048293746102938").expect("an Account ID");
        assert_eq!(FixedTenants.tenant(account), None);
    }

    /// A tenant named by an Account ID admits principals of type `application` only.
    #[test]
    fn an_account_tenant_admits_type_application_only() {
        let entry = TenantEntry {
            state: TenantState::Active,
            types: TenantEntry::ACCOUNT_TYPES,
        };
        assert!(entry.admits(TenantType::Application));
        assert!(!entry.admits(TenantType::Administration));
    }
}
