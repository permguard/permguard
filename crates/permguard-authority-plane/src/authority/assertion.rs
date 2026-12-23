// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `/token`'s way in for a JWT of an `oidc` source (`req1-iam-community.md` Present the JWT at
//! `/token`, The JWKS: fetched and refreshed, The `jti` replay cache): a client assertion of
//! `client_credentials` (RFC 7523, section 2.2), `private_key_jwt`, always with a DPoP proof of the
//! caller's key, which the token is bound to.
//!
//! | Step | Here                                                                                       | Refused, the reason recorded |
//! | ---: | ------------------------------------------------------------------------------------------ | ---------------------------- |
//! | 1    | a DPoP proof, checked as every proof at `/token` is (`token`)                              | `invalid_dpop_proof`         |
//! | 2    | [`Authority::assertion_of`]: `client_assertion_type` jwt-bearer, [`oidc::Assertion::read`], before the transaction | `assertion_malformed` |
//! | 3    | [`Authority::prove_assertion`]: its `iss` the issuer of `active` `oidc` sources, of any tenant | `issuer_unknown`         |
//! | 4-7  | [`oidc::Checked::of`] against each; a `kid` the JWKS lacks asks one fetch ([`Authority::want_jwks`]) | as there    |
//! | 8    | its `jti` unspent for that source, its source not full ([`crate::tokens::TokenStore::spending`]) | `assertion_replayed`, `rate_limited` |
//! | 9    | exactly one rule maps its claim's value, in the namespace and, for a tenant's source, inside its tenant; `client_id`, when sent, that Permguard ID; then admission, as for any credential | `invalid_client` |
//!
//! Every refusal but `rate_limited` and the proof's is `invalid_client` on the wire, naming no
//! source; the `jti` is spent with the token, in the same transaction, once across replicas.

use std::sync::PoisonError;

use permguard_authority_contract::token::JWT_BEARER;
use permguard_core::codes;
use permguard_core::identifier::Tenant;

use super::{Authority, TokenRefusal, TokenRequest};
use crate::identity_sources::kinds::{PRIVATE_KEY_JWT, refused};
use crate::identity_sources::oidc::{self, Assertion, Checked};
use crate::identity_sources::settings::{self, OidcSettings};
use crate::identity_sources::{
    Asserted, OIDC, Proved, SourceRef, SourceState, Subject, SubjectForm, Verified, check,
};
use crate::key::Key;
use crate::tokens::Spending;

/// How often one source's JWKS is fetched for a `kid` it lacks, at most: once a minute.
pub const WANTED_EVERY: u64 = 60;

/// A refused JWT: the reason the trail and the log record, `invalid_client` on the wire.
fn refusal(refused: &oidc::Refused) -> TokenRefusal {
    tracing::info!(
        event.name = "authority.credential_refused",
        component = crate::COMPONENT,
        reason = refused.code,
        detail = refused.why,
        "a client assertion was refused at the token endpoint"
    );
    TokenRefusal::Assertion(refused.code)
}

impl Authority {
    /// Step 2 of a request carrying a client assertion, before the transaction and once its DPoP
    /// proof is checked: its type jwt-bearer, and the JWT read.
    pub(super) fn assertion_of(&self, request: &TokenRequest) -> Result<Assertion, TokenRefusal> {
        if request.client_assertion_type.as_deref() != Some(JWT_BEARER) {
            return Err(refusal(&oidc::Refused {
                code: codes::iam::ASSERTION_MALFORMED,
                why: "the client_assertion_type is not jwt-bearer",
            }));
        }
        Assertion::read(&request.client_assertion).map_err(|refused| refusal(&refused))
    }

    /// Steps 3 to 9 of `assertion`, in the token's transaction, under the sources and the tokens
    /// read there: one [`Proved`] for each `active` `oidc` source of its issuer that it passes,
    /// the sources of the tenant its Permguard ID lies in first. None, and the first source's
    /// reason refuses it.
    pub(super) fn prove_assertion(
        &self,
        request: &TokenRequest,
        assertion: &Assertion,
        now: u64,
    ) -> Result<Vec<Proved>, TokenRefusal> {
        let unavailable =
            |error: &dyn std::fmt::Display| TokenRefusal::Unavailable(error.to_string());
        let candidates: Vec<_> = self
            .identity_sources
            .all()
            .map_err(|error| unavailable(&error))?
            .into_iter()
            .filter(|source| {
                source.kind == OIDC
                    && source.state == SourceState::Active
                    && settings::read::<OidcSettings>(&source.settings)
                        .is_ok_and(|held| held.issuer == assertion.iss)
            })
            .collect();
        let mut first: Option<TokenRefusal> = None;
        let mut refuse = |refused: TokenRefusal| {
            first.get_or_insert(refused);
        };
        if candidates.is_empty() {
            refuse(refusal(&oidc::Refused {
                code: codes::iam::ISSUER_UNKNOWN,
                why: "the JWT's iss is the issuer of no active oidc source",
            }));
        }
        let mut proved = Vec::new();
        for source in candidates {
            let reference = source.reference();
            let checked = match Checked::of(&source, assertion, now) {
                Ok(checked) => checked,
                Err((refused, unknown_kid)) => {
                    if unknown_kid.is_some() {
                        self.want_jwks(&reference, now);
                    }
                    refuse(refusal(&refused));
                    continue;
                }
            };
            match self
                .registry
                .spending(&reference, &assertion.jti, now)
                .map_err(|error| unavailable(&error))?
            {
                Spending::Unspent => {}
                Spending::Spent => {
                    refuse(refusal(&oidc::Refused {
                        code: codes::iam::ASSERTION_REPLAYED,
                        why: "the JWT's jti was admitted before for its source",
                    }));
                    continue;
                }
                Spending::Full => {
                    tracing::warn!(
                        event.name = "authority.assertions_saturated",
                        component = crate::COMPONENT,
                        identity_source = %reference,
                        "an oidc source holds as many unexpired jtis as it may: its JWTs are \
                         refused until entries expire"
                    );
                    refuse(TokenRefusal::RateLimited);
                    continue;
                }
            }
            let Checked { subject, key } = checked;
            let verified = Verified {
                method: PRIVATE_KEY_JWT,
                subjects: vec![Subject {
                    form: SubjectForm::Claim,
                    value: subject,
                }],
                certificate: None,
                not_after: None,
            };
            let (subject, identifier) = match check::mapped(&source, &verified) {
                Ok(mapped) => mapped,
                Err(_) => {
                    refused("no rule, or two, map the JWT's claim");
                    refuse(TokenRefusal::InvalidClient);
                    continue;
                }
            };
            let outside = identifier.org() != self.own.org()
                || identifier.partition() != self.own.partition()
                || (source.tenant != Tenant::Administration
                    && !Key::Identifier(identifier.clone())
                        .within_tenant(&self.own, source.tenant));
            if outside {
                refused("the JWT's claim maps outside its source's namespace or tenant");
                refuse(TokenRefusal::InvalidClient);
                continue;
            }
            // `client_id`, when sent, names the Permguard ID the JWT maps to (SEC-053).
            if !request.client_id.is_empty() && request.client_id != identifier.to_string() {
                refused("client_id is not the Permguard ID the JWT maps to");
                refuse(TokenRefusal::InvalidClient);
                continue;
            }
            proved.push(Proved {
                source: reference,
                method: PRIVATE_KEY_JWT,
                subject: Some(subject),
                identifier,
                certificate: None,
                not_after: None,
                asserted: Some(Asserted {
                    key,
                    jti: assertion.jti.clone(),
                    spent_until: assertion.spent_until(),
                }),
            });
        }
        if proved.is_empty() {
            return Err(first.unwrap_or(TokenRefusal::InvalidClient));
        }
        // One issuer in two tenants: its own tenant's source first (One CA, one source).
        proved.sort_by_key(|proved| proved.identifier.tenant() != Some(proved.source.tenant));
        Ok(proved)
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
