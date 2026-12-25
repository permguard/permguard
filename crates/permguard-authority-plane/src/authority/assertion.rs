// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `/token`'s way in for a JWT (`req1-iam-community.md` Present the JWT at `/token`, The JWKS:
//! fetched and refreshed): a client assertion of `client_credentials` (RFC 7523, section 2.2),
//! `private_key_jwt`, always with a DPoP proof of the caller's key, which the token is bound to.
//! The JWT itself is proved as every credential is, by the kind that reads it (`proved`); here
//! are its type, and the JWKS a JWT asks to be read again.
//!
//! | Step | Here                                                                                       | Refused, the reason recorded |
//! | ---: | ------------------------------------------------------------------------------------------ | ---------------------------- |
//! | 1    | a DPoP proof, checked as every proof at `/token` is (`token`)                              | `invalid_dpop_proof`         |
//! | 2    | [`Authority::assertion_type`]: `client_assertion_type` jwt-bearer; the JWT read by its kind's `precheck` | `assertion_malformed` |
//! | 3-9  | `Authority::prove`, through the kind's `names` and `verify`; a `kid` the JWKS lacks asks one fetch ([`Authority::want_jwks`]) | as there |
//!
//! Every refusal but `rate_limited` and the proof's is `invalid_client` on the wire, naming no
//! source; the `jti` is spent with the token, in the same transaction, once its issuer's across
//! replicas.

use std::sync::PoisonError;

use permguard_authority_contract::token::JWT_BEARER;
use permguard_core::codes;

use super::{Authority, TokenRefusal, TokenRequest};
use crate::identity_sources::SourceRef;

/// How often one source's JWKS is fetched for a `kid` it lacks, at most: once a minute.
pub const WANTED_EVERY: u64 = 60;

impl Authority {
    /// Step 2 of a request carrying a client assertion, before the transaction and once its DPoP
    /// proof is checked: its type jwt-bearer.
    pub(super) fn assertion_type(&self, request: &TokenRequest) -> Result<(), TokenRefusal> {
        if request.client_assertion_type.as_deref() != Some(JWT_BEARER) {
            tracing::info!(
                event.name = "authority.credential_refused",
                component = crate::COMPONENT,
                reason = codes::iam::ASSERTION_MALFORMED,
                "a client assertion whose client_assertion_type is not jwt-bearer was refused"
            );
            return Err(TokenRefusal::Assertion(codes::iam::ASSERTION_MALFORMED));
        }
        Ok(())
    }

    /// Asks the fetcher to read `source`'s JWKS at once, a JWT having named a `kid` it lacks: at
    /// most once every [`WANTED_EVERY`] seconds a source, so an issuer's new key is followed
    /// without waiting for the refresh, and a caller naming keys that do not exist causes no
    /// storm.
    pub(crate) fn want_jwks(&self, source: &SourceRef, now: u64) {
        let mut wanted = self
            .jwks_wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        wanted.retain(|_, (asked, pending)| *pending || asked.saturating_add(WANTED_EVERY) > now);
        let key = source.key();
        if wanted
            .get(&key)
            .is_some_and(|(asked, _)| asked.saturating_add(WANTED_EVERY) > now)
        {
            return;
        }
        wanted.insert(key, (now, true));
    }

    /// The sources whose JWKS the fetcher is asked to read now, each given once.
    pub fn wanted_jwks(&self) -> std::collections::BTreeSet<String> {
        let mut wanted = self
            .jwks_wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        wanted
            .iter_mut()
            .filter(|(_, (_, pending))| *pending)
            .map(|(key, (_, pending))| {
                *pending = false;
                key.clone()
            })
            .collect()
    }
}
