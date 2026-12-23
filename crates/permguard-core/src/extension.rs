// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The extension points of Enterprise (`req1-iam-community.md` Extension points for Enterprise):
//! Rust traits composed at build time, never plugins loaded at run time, each with Community's
//! implementation, so Enterprise reaches Community through them alone and changes no Community
//! code. Nothing else decides what they decide.
//!
//! | Trait                  | Community                                                           |
//! | ---------------------- | ------------------------------------------------------------------- |
//! | [`TenantDirectory`]    | [`FixedTenants`]: `administration` and `application`                |
//! | [`PermissionPolicy`]   | [`TenantBound`]: type `application`, zone permissions in its tenant |
//! | [`Admission`]          | [`AdmitAll`]: every management write and `/token` call              |
//! | [`CredentialVerifier`] | X.509, SPIFFE and access keys, at the Authority Plane               |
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

/// A credential as the token endpoint received it, what each verifier reads: the client the request
/// names, the secret it sent, and the certificate chain its TLS handshake proved.
#[derive(Clone, Copy)]
pub struct Presented<'a> {
    /// `client_id`: an access key, the identifier a certificate attests, or an SVID's SPIFFE ID.
    pub client_id: &'a str,
    /// The client's secret; empty when none came.
    pub secret: &'a str,
    /// Whether the secret came in `Authorization: Basic` (`client_secret_basic`).
    pub basic: bool,
    /// The certificate chain the handshake proved the key of, end entity first, DER; empty when
    /// none came. Never one a proxy asserted.
    pub chain: &'a [Vec<u8>],
}

impl std::fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Presented")
            .field("client_id", &self.client_id)
            .field("secret", &!self.secret.is_empty())
            .field("basic", &self.basic)
            .field("certificates", &self.chain.len())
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

/// What a credential proved at `/token`, read by its steps 5 to 8 whichever verifier proved it:
/// the canonical identifier, how it was proved and by which authority, and what bounds and binds
/// the token issued on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub identifier: Identifier,
    /// The method that proved the caller, as `permguard_attestation.method` names it.
    pub method: &'static str,
    /// The authority that attested it; none for an access key, the Authority Plane's own.
    pub authority: Option<AuthorityRef>,
    /// The credential's own subject when it differs from the identifier: a SPIFFE ID.
    pub subject: Option<String>,
    /// The access key that proved the caller: in `production` it holds no privileged operation,
    /// and its tokens are bound only to a key a DPoP proof proves.
    pub access_key: Option<String>,
    /// The certificate that proved the caller, when one did.
    pub certificate: Option<CertificateProof>,
    /// When the credential ends, seconds since the epoch: no token outlives it.
    pub not_after: Option<u64>,
}

/// Why a credential gives no identity at `/token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unproved {
    /// No verifier reads it, or the one that reads it refuses it: `invalid_client`, which names no
    /// authority, account or key.
    InvalidClient,
    /// The request does not carry what the credential needs: `invalid_request`.
    InvalidRequest(String),
    /// The state it is checked against could not be read: answered `503`, said in the log.
    Unavailable(String),
}

/// Proves who a caller is from one kind of credential at the token endpoint, the only place a
/// credential gives an identity, and resolves it to its canonical identifier. Community verifies
/// access keys, X.509 certificates and SPIFFE SVIDs; Enterprise adds its own beside them, OIDC or
/// SAML, resolving a federated identity by its provider and subject, never by an address. The
/// token endpoint asks the verifiers in turn: the first that reads a credential alone decides, and
/// one that none reads is `invalid_client`.
pub trait CredentialVerifier: Send + Sync {
    /// The methods it proves a caller by, as the token endpoint's metadata lists them
    /// (`token_endpoint_auth_methods_supported`).
    fn methods(&self) -> &'static [&'static str];

    /// Whether `credential` is of the form this verifier reads.
    fn reads(&self, credential: &Presented<'_>) -> bool;

    /// What can be checked before the token's transaction, once a request: the slow part, a
    /// secret's hash, which a transaction run again must not repeat. Nothing by default.
    fn precheck(&self, _credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        Ok(())
    }

    /// What `credential` proves, in the token's transaction, under the authorities, accounts and
    /// keys read there: a credential they no longer accept gives no token, whatever connection
    /// carried it.
    fn verify(&self, credential: &Presented<'_>, now: u64) -> Result<Attested, Unproved>;
}
