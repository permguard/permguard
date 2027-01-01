// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `/token`'s first step (`req1-iam-community.md` Exchange a credential for a token, 5. Exchange
//! it for a token, steps 1 to 4; Present the JWT at `/token`, steps 2 to 9): who the caller is,
//! proved by the Identity Source that vouches for its credential, one path for every kind.
//!
//! | Step | Here                                                                                                  |
//! | ---: | ----------------------------------------------------------------------------------------------------- |
//! | 1    | the handshake proved the key of the chain presented, or the DPoP proof the caller's key: the transport's and the token endpoint's, before this step |
//! | 2    | the one kind that reads the credential verifies it against each `active` source of that kind it names, its anchors, CRLs, bundle or JWKS in force; a JWT that names none, `issuer_unknown`; no CRL that a source of its tenant holds, whatever that source's state, revokes a certificate of its chain ([`HeldCrls`]) |
//! | 3    | a JWT's `jti` unspent for its issuer, whichever source admits it, the source that admits it not full ([`crate::tokens::TokenStore::spending`]) |
//! | 4    | the source's rules map exactly one subject to a Permguard ID, in the Authority Plane's namespace and, for a tenant's source, inside its tenant |
//! | 5    | `client_id`, when sent, is the Permguard ID the credential maps to, for a kind whose `client_id` is [`ClientId::PermguardId`] and whenever it names a Permguard ID; otherwise, for a kind whose `client_id` is [`ClientId::Verified`], the name its `verify` held the credential to, as an SVID's SPIFFE ID; naming no Permguard ID, the credential's sources map it to one Permguard ID alone, `platform`'s of type `administration` alone counting for an identifier outside every tenant, and beside it only the tenant's it maps one into |
//!
//! It answers every [`Proved`] the credential gives, one a source that verified and mapped it, its
//! tenant's own first: the identity of the longest match for each Permguard ID decides which
//! source it admits, and a credential no source proves is `invalid_client`, naming no source; a
//! source's refusal is recorded by its reason.

use permguard_core::codes;
use permguard_core::extension::{Presented, Unproved};
use permguard_core::identifier::{Tenant, TenantType};

use super::{ASSERTIONS_HELD, Authority, TokenRefusal};
use crate::identity_sources::{ClientId, IdentitySource, Proved, SourceState, check};
use crate::revocations::HeldCrls;
use crate::subject::Subject;
use crate::tokens::Spending;

/// Says in the log why a credential was refused: `invalid_client`, which names no source.
fn refused(why: &str) -> TokenRefusal {
    crate::identity_sources::kinds::refused(why);
    TokenRefusal::InvalidClient
}

fn unavailable(error: impl std::fmt::Display) -> TokenRefusal {
    TokenRefusal::Unavailable(error.to_string())
}

/// The refusal the first step's answer is.
pub(super) fn refusal(unproved: Unproved) -> TokenRefusal {
    match unproved {
        Unproved::InvalidClient => TokenRefusal::InvalidClient,
        Unproved::Refused { reason, .. } => TokenRefusal::Assertion(reason),
        Unproved::InvalidRequest(detail) => TokenRefusal::InvalidRequest(detail),
        Unproved::Unavailable(detail) => TokenRefusal::Unavailable(detail),
    }
}

impl Authority {
    /// The kind that reads `credential`: none, and it is `invalid_client`.
    pub(super) fn kind_reading(
        &self,
        credential: &Presented<'_>,
    ) -> Result<&dyn crate::identity_sources::IdentitySourceKind, TokenRefusal> {
        self.kinds
            .iter()
            .find(|kind| kind.reads(credential))
            .map(|kind| &**kind)
            .ok_or(TokenRefusal::InvalidClient)
    }

    /// What can be checked of `credential` before the token's transaction, once a request: the
    /// slow part.
    pub(super) fn precheck(
        &self,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<(), TokenRefusal> {
        self.kind_reading(credential)?
            .precheck(credential, now)
            .map_err(refusal)
    }

    /// `/token`'s first step, in the token's transaction, under the sources and the tokens read
    /// there: every source the credential names that verifies it and maps its subject, as a
    /// [`Proved`] each, the sources of the tenant whose identifier it proves first. None, and the
    /// first reason a source that verified it gave refuses it, else the first reason another gave,
    /// else `invalid_client`.
    pub(super) fn prove(
        &self,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Vec<Proved>, TokenRefusal> {
        let kind = self.kind_reading(credential)?;
        let held = self.identity_sources.all().map_err(unavailable)?;
        // The sources that may prove it: each `active` one of its kind it names.
        let named: Vec<&IdentitySource> = held
            .iter()
            .filter(|source| {
                source.kind == kind.kind()
                    && source.state == SourceState::Active
                    && kind.names(source, credential)
            })
            .collect();
        // A JWT names its issuer: one no `active` source holds is `issuer_unknown`.
        if named.is_empty() && !credential.assertion.is_empty() {
            tracing::info!(
                event.name = "authority.credential_refused",
                component = crate::COMPONENT,
                reason = codes::iam::ISSUER_UNKNOWN,
                "no active source of its kind is named by the credential"
            );
            return Err(TokenRefusal::Assertion(codes::iam::ISSUER_UNKNOWN));
        }
        let mut proved = Vec::new();
        // The sources of `platform` of type `administration` that proved it.
        let mut administration_sources: Vec<crate::identity_sources::SourceRef> = Vec::new();
        // The first reason a source that verified the credential gave, and the first a source
        // that did not: what refuses the credential when none proves it, the one of a source that
        // verified it before any other, as it says the most of it.
        let mut first: Option<TokenRefusal> = None;
        let mut unverified: Option<TokenRefusal> = None;
        for source in named {
            let reference = source.reference();
            let verified = match kind.verify(source, credential, now) {
                Ok(verified) => verified,
                Err(Unproved::InvalidClient) => continue,
                Err(Unproved::Refused { reason, read_again }) => {
                    if read_again {
                        self.want_jwks(&reference, now);
                    }
                    unverified.get_or_insert(TokenRefusal::Assertion(reason));
                    continue;
                }
                Err(other) => return Err(refusal(other)),
            };
            // Each CRL of the source's tenant counts, whichever source of it holds it and whatever
            // that one's state (Certificate revoked); the source's own are checked by its kind,
            // fresh and one for each CA.
            let path = verified
                .certificate
                .as_ref()
                .map_or(&[][..], |certificate| &certificate.path);
            if !path.is_empty() {
                let of_tenant = held.iter().filter(|other| other.tenant == source.tenant);
                if HeldCrls::of(of_tenant).revoke(source.tenant, path) {
                    first.get_or_insert(refused(
                        "a CRL held by a source of its tenant revokes a certificate of the chain",
                    ));
                    continue;
                }
            }
            // A JWT's `jti` is spent once its issuer's, whichever source admits it, and counted in
            // the bound of the source that admits it (step 8).
            if let Some(asserted) = &verified.asserted {
                match self
                    .registry
                    .spending(&reference.key(), &asserted.issuer, &asserted.jti, now)
                    .map_err(unavailable)?
                {
                    Spending::Unspent => {}
                    Spending::Spent => {
                        refused("the JWT's jti was admitted before for its issuer");
                        first
                            .get_or_insert(TokenRefusal::Assertion(codes::iam::ASSERTION_REPLAYED));
                        continue;
                    }
                    Spending::Full => {
                        tracing::warn!(
                            event.name = "authority.assertions_saturated",
                            component = crate::COMPONENT,
                            identity_source = %reference,
                            "an Identity Source holds as many unexpired jtis as it may: the JWTs \
                             it admits are refused until entries expire"
                        );
                        first.get_or_insert(TokenRefusal::RateLimited(ASSERTIONS_HELD));
                        continue;
                    }
                }
            }
            let Ok((subject, identifier)) = check::mapped(source, &verified.subjects) else {
                first.get_or_insert(refused("no rule, or two, map its subject"));
                continue;
            };
            // Admitted only as an object kind Community serves (D-021): a credential mapped to a
            // `group`, a `role` or another of Enterprise's is no principal here.
            if let Err(error) =
                permguard_core::identifier::community_serves(identifier.object_kind())
            {
                first.get_or_insert(refused(error.message()));
                continue;
            }
            let outside = identifier.org() != self.own.org()
                || identifier.partition() != self.own.partition()
                || (source.source_type() != TenantType::Administration
                    && !Subject::Exact(identifier.clone()).within_tenant(&self.own, source.tenant));
            if outside {
                first.get_or_insert(refused("it maps outside its source's namespace or tenant"));
                continue;
            }
            // `client_id`, when sent to a kind that takes a Permguard ID, or when it names one,
            // names the one the credential maps to; any other name a kind's `verify` judged
            // (SEC-053).
            let misnamed = !credential.client_id.is_empty()
                && (kind.client_id() == ClientId::PermguardId
                    || permguard_core::identifier::has_scheme(credential.client_id))
                && identifier.to_string() != credential.client_id;
            if source.source_type() == TenantType::Administration {
                administration_sources.push(reference.clone());
            }
            proved.push((
                misnamed,
                Proved {
                    source: reference,
                    method: verified.method,
                    subject,
                    identifier,
                    certificate: verified.certificate,
                    not_after: verified.not_after,
                    asserted: verified.asserted,
                },
            ));
        }
        // A source of `platform` of type `administration` alone speaks for an identifier outside
        // every pool, a Host's or a Plane's, and beside it only the sources of the tenant it maps
        // the credential into: a tenant's candidate never sets it aside, nor is named in its place
        // by `client_id`, nor refuses it (SEC-046, SEC-054).
        let administration =
            |candidate: &Proved| administration_sources.contains(&candidate.source);
        let administration_s: Vec<Tenant> = proved
            .iter()
            .filter(|(_, candidate)| administration(candidate))
            .map(|(_, candidate)| candidate.identifier.tenant())
            .collect();
        if !administration_s.is_empty() {
            proved.retain(|(_, candidate)| {
                administration(candidate) || administration_s.contains(&candidate.source.tenant)
            });
        }
        if proved.iter().any(|(misnamed, _)| *misnamed) {
            first.get_or_insert(refused(
                "client_id is not the Permguard ID its credential maps to",
            ));
        }
        let mut proved: Vec<Proved> = proved
            .into_iter()
            .filter_map(|(misnamed, candidate)| (!misnamed).then_some(candidate))
            .collect();
        if proved.is_empty() {
            return Err(first
                .or(unverified)
                .unwrap_or_else(|| refused("no source of its kind proves it")));
        }
        // Named by no `client_id` that is a Permguard ID, a credential is the one Permguard ID its
        // sources map it to: two sources that map it to two are refused, never one chosen for it,
        // a certificate's, an SVID's and a JWT's alike (One CA, one source).
        if !permguard_core::identifier::has_scheme(credential.client_id)
            && proved
                .iter()
                .any(|other| other.identifier != proved[0].identifier)
        {
            return Err(refused(
                "its sources map it to two Permguard IDs and no client_id names one",
            ));
        }
        // A credential two sources prove, one of its identity's tenant and one of `platform` of
        // type `administration` mapping it into that tenant, is proved by its own tenant's first
        // (One CA, one source); the identity that applies admits the one it names.
        proved.sort_by_key(|proved| {
            (
                proved.identifier.tenant() != proved.source.tenant,
                administration_sources.contains(&proved.source),
            )
        });
        Ok(proved)
    }
}
