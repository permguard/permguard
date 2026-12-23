// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `/token`'s first step (`req1-iam-community.md` Exchange a credential for a token, 5. Exchange
//! it for a token, steps 1 to 4): who the caller is, proved by the Identity Source that vouches
//! for its credential.
//!
//! | Step | Here                                                                                                  |
//! | ---: | ----------------------------------------------------------------------------------------------------- |
//! | 1    | the handshake proved the key of the chain presented: the transport's, before this step                |
//! | 2    | the one kind that reads the credential verifies it against each `active` source of that kind, its anchors, CRLs or bundle in force |
//! | 3    | the source's rules map exactly one subject to a Permguard ID, in the Authority Plane's namespace and, for a tenant's source, inside its tenant |
//! | 4    | a certificate's Permguard ID is `client_id`, an SVID's SPIFFE ID is                                   |
//!
//! It answers every [`Proved`] the credential gives, one a source that verified and mapped it, its
//! tenant's own first: the identity of the longest match for each Permguard ID decides which
//! source it admits, and a credential no source proves is `invalid_client`, naming no source.

use permguard_core::extension::{Presented, Unproved};
use permguard_core::identifier::Tenant;

use super::Authority;
use crate::identity_sources::kinds::refused;
use crate::identity_sources::{
    BUILT_IN, IdentitySource, PERMGUARD, Proved, SourceRef, SourceState, X509, built_in, check,
};
use crate::key::Key;

fn unavailable(error: impl std::fmt::Display) -> Unproved {
    Unproved::Unavailable(error.to_string())
}

impl Authority {
    /// The kind that reads `credential`: none, and it is `invalid_client`.
    pub(super) fn kind_reading(
        &self,
        credential: &Presented<'_>,
    ) -> Result<&dyn crate::identity_sources::IdentitySourceKind, Unproved> {
        self.kinds
            .iter()
            .find(|kind| kind.reads(credential))
            .map(|kind| &**kind)
            .ok_or(Unproved::InvalidClient)
    }

    /// What can be checked of `credential` before the token's transaction, once a request: the
    /// slow part, a secret's hash.
    pub(super) fn precheck(&self, credential: &Presented<'_>, now: u64) -> Result<(), Unproved> {
        self.kind_reading(credential)?.precheck(credential, now)
    }

    /// The sources a credential of `kind` may be proved by: each of that kind held; for an access
    /// key, only the `permguard` source of its service account's tenant, built in.
    fn sources_for(
        &self,
        kind: &str,
        credential: &Presented<'_>,
    ) -> Result<Vec<IdentitySource>, Unproved> {
        if kind == PERMGUARD {
            let Some(identity) = self
                .identities
                .holding(credential.client_id)
                .map_err(unavailable)?
            else {
                return Ok(Vec::new());
            };
            let reference = SourceRef {
                tenant: identity.tenant,
                name: BUILT_IN.to_owned(),
            };
            let held = self.identity_sources.get(&reference).map_err(unavailable)?;
            return Ok(vec![held.unwrap_or_else(|| built_in(identity.tenant))]);
        }
        Ok(self
            .identity_sources
            .all()
            .map_err(unavailable)?
            .into_iter()
            .filter(|source| source.kind == kind && source.state == SourceState::Active)
            .collect())
    }

    /// `/token`'s first step, in the token's transaction, under the sources read there: every
    /// source that verifies `credential` and maps its subject, as a [`Proved`] each, the sources of
    /// the tenant whose identifier it proves first. None, and it is `invalid_client`.
    pub(super) fn prove(
        &self,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Vec<Proved>, Unproved> {
        let kind = self.kind_reading(credential)?;
        let mut proved = Vec::new();
        let mut last = "no source of its kind proves it";
        for source in self.sources_for(kind.kind(), credential)? {
            let verified = match kind.verify(&source, credential, now) {
                Ok(verified) => verified,
                Err(Unproved::InvalidClient) => continue,
                Err(other) => return Err(other),
            };
            let (subject, identifier) = if kind.kind() == PERMGUARD {
                let Some(identity) = self
                    .identities
                    .holding(credential.client_id)
                    .map_err(unavailable)?
                else {
                    continue;
                };
                let Key::Identifier(identifier) = identity.identifier else {
                    continue;
                };
                (credential.client_id.to_owned(), identifier)
            } else {
                match check::mapped(&source, &verified) {
                    Ok(mapped) => mapped,
                    Err(_) => {
                        last = "no rule, or two, map its subject";
                        continue;
                    }
                }
            };
            if identifier.org() != self.own.org() || identifier.partition() != self.own.partition()
            {
                last = "it maps to an identifier of another trust domain or partition";
                continue;
            }
            if source.tenant != Tenant::Administration
                && !Key::Identifier(identifier.clone()).within_tenant(&self.own, source.tenant)
            {
                last = "a tenant's source outside its tenant";
                continue;
            }
            if kind.kind() == X509 && identifier.to_string() != credential.client_id {
                last = "the Permguard ID its certificate maps to is not client_id";
                continue;
            }
            let access_key = (kind.kind() == PERMGUARD).then(|| subject.clone());
            proved.push(Proved {
                source: source.reference(),
                method: verified.method,
                subject: (kind.kind() != PERMGUARD).then_some(subject),
                identifier,
                access_key,
                certificate: verified.certificate,
                not_after: verified.not_after,
            });
        }
        if proved.is_empty() {
            return Err(refused(last));
        }
        // A credential two sources prove, one of its identity's tenant and one of
        // `administration`, is proved by its own tenant's (One CA, one source).
        proved.sort_by_key(|proved| proved.identifier.tenant() != Some(proved.source.tenant));
        Ok(proved)
    }
}
