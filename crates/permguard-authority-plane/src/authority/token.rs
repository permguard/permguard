// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The token endpoint (`req1-iam-community.md` Exchange a credential for a token): a credential
//! gives an identity here only, and the identity's assignments say what a token for one
//! destination carries.
//!
//! | Step | Check                                                                              |
//! | ---: | ---------------------------------------------------------------------------------- |
//! | 1-4  | who: the credential, proved by the Identity Source that vouches for it, in the token's transaction, into [`Proved`]: its source, the Permguard ID its subject maps to, the method; a JWT of an `oidc` source by its own steps (`assertion`) |
//! | 5    | admission (SEC-053): the identity of the longest match for that Permguard ID admits the source, both `active`, and, exact, names the subject proved; an SVID proves no person and not the trust root; a Host or a Plane only through the sources the platform record in force names, the trust root through `anchor` besides (SEC-050, SEC-054); otherwise `invalid_client`, naming no source, said in the log, and no shorter identity tried; only then the tenant's state |
//! | 6-7  | what: `resource`, the Authority Plane when left out, is a destination of that identity, the longest destination applying alone; its permissions resolved, one element per selector; toward the Authority Plane, when its assignments give nothing there and the request asks nothing, the one element that reads the caller's own identity ([`AuthorizationDetail::own_identity`]); no destination, `invalid_target` |
//! | 8    | one confirmation: `cnf.jkt` and `token_type` `DPoP` when a DPoP proof came, signed by the certificate's key when a certificate is the credential, by the caller's own key with a JWT, which always sends one; `cnf.x5t#S256` and `Bearer` for a certificate without one; a credential with neither gets no token (`invalid_dpop_proof`): no token is issued without `cnf` |
//! | 9    | the tenant held by the directory, every element admitted by `PermissionPolicy` and inside the tenant; `permguard_identity_source` names the source, the method and the subject |
//!
//! No token is issued to a Host revoked, or for a key denied, whatever certificate or proof
//! carries it (Revocation). Every read runs in the turn of an issue ([`crate::issuing`]), so the
//! token is issued under the state a change committed, or before it and then revoked by it.

use std::collections::{BTreeMap, BTreeSet};

use permguard_authority_contract::claims::{
    AUTHORIZATION_DETAILS, IDENTITY_SOURCE, IdentitySourceClaim, TENANT,
};
use permguard_authority_contract::dpop::{BEARER, ConfirmationClaim, DPOP};
use permguard_authority_contract::status::StatusClaim;
use permguard_authority_contract::token::{CLIENT_CREDENTIALS, TokenAnswer};
use permguard_core::authz::TenantClaim;
use permguard_core::authz::{AuthorizationDetail, Principal, contained};
use permguard_core::extension::{AdmissionRequest, Presented, TenantState};
use permguard_core::identifier::{Kind, ObjectKind, PermguardId, Tenant, TenantType};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::authz::dpop;
use permguard_host::composition::{AccessTokenV1, Jws};

use super::{
    ASSERTIONS_HELD, Authority, CERTIFICATES_HELD, DpopProof, Issued, SOURCE_REQUESTS_PER_MINUTE,
    TokenRefusal, TokenRequest, max_lifetime, source_key,
};
use crate::identities::{self, Identity, IdentityState, check::privileged};
use crate::identity_sources::{Proved, SPIFFE, SourceState};
use crate::tokens::{IssuedToken, SeenCertificate, Spent, TokenDraft, TokenError};

/// A workload's token: ten minutes, never past its credential's `notAfter`.
pub const WORKLOAD_LIFETIME: u64 = 600;
/// A person's or the CLI's token, as today.
pub const DEFAULT_LIFETIME: u64 = 3_600;

/// The resource a token is for: the Authority Plane itself when left out (RFC 8707).
fn destination(own: &PermguardId, resource: Option<&str>) -> Result<PermguardId, TokenRefusal> {
    let Some(resource) = resource.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(own.clone());
    };
    let identifier = PermguardId::parse(resource).map_err(|_| {
        TokenRefusal::InvalidTarget(format!(
            "`{resource}` is not the identifier of a Plane or a Host"
        ))
    })?;
    if identifier.org() != own.org() || identifier.partition() != own.partition() {
        return Err(TokenRefusal::InvalidTarget(format!(
            "`{resource}` is outside this Authority Plane's trust domain and partition"
        )));
    }
    let destination = identities::plane_of(identifier.kind()).is_some()
        && (identifier.kind() != Kind::AuthorityPlane || identifier == *own);
    if !destination {
        return Err(TokenRefusal::InvalidTarget(format!(
            "`{resource}` is not a Plane or a Host this Authority Plane issues tokens for"
        )));
    }
    Ok(identifier)
}

/// The certificate `proved` names, to record with its token, when its source's kind reads CRLs:
/// one read after the token ended still denies its key (Revocation). `None` for a JWT, and for a
/// certificate of a kind without CRLs.
fn seen(proved: &Proved) -> Result<Option<SeenCertificate>, TokenRefusal> {
    let Some(certificate) = &proved.certificate else {
        return Ok(None);
    };
    let Some(issued) = certificate.path.first() else {
        return Ok(None);
    };
    let Some(not_after) = proved.not_after else {
        return Err(TokenRefusal::Unavailable(format!(
            "the kind of {} names the CA of a certificate and not when the certificate ends",
            proved.source
        )));
    };
    Ok(Some(SeenCertificate {
        source: proved.source.key(),
        certificate: certificate.thumbprint.clone(),
        issuer_key: issued.issuer_key.clone(),
        serial: issued.serial.clone(),
        key: certificate.key.clone(),
        until: not_after.saturating_add(CLOCK_SKEW),
    }))
}

/// The elements `granted` gives that the request asks: the operations of `scope`, when it names
/// some, and the elements of `authorization_details`, when it holds some, each inside one element
/// granted (RFC 9396): its selector covered, its actions among that element's.
fn asked(
    granted: Vec<AuthorizationDetail>,
    scope: Option<&str>,
    authorization_details: Option<&str>,
) -> Result<Vec<AuthorizationDetail>, TokenRefusal> {
    let operations: BTreeSet<&str> = scope
        .map(|scope| scope.split_whitespace().collect())
        .unwrap_or_default();
    if let Some(missing) = operations.iter().find(|operation| {
        !granted
            .iter()
            .any(|detail| detail.actions.contains(**operation))
    }) {
        return Err(TokenRefusal::InvalidScope(format!(
            "the assignments give no `{missing}` toward this destination"
        )));
    }
    let narrowed: Vec<AuthorizationDetail> = granted
        .into_iter()
        .filter_map(|detail| {
            let actions: BTreeSet<String> = detail
                .actions
                .into_iter()
                .filter(|operation| {
                    operations.is_empty() || operations.contains(operation.as_str())
                })
                .collect();
            (!actions.is_empty()).then_some(AuthorizationDetail {
                selector: detail.selector,
                actions,
            })
        })
        .collect();
    let Some(text) = authorization_details
        .map(str::trim)
        .filter(|text| !text.is_empty())
    else {
        return Ok(narrowed);
    };
    let requested: Vec<AuthorizationDetail> = serde_json::from_str(text).map_err(|error| {
        TokenRefusal::InvalidAuthorizationDetails(format!(
            "`authorization_details` is an array of elements of the type `{}`: {error}",
            permguard_authority_contract::claims::SCOPE_TYPE
        ))
    })?;
    if requested.is_empty() {
        return Err(TokenRefusal::InvalidAuthorizationDetails(
            "`authorization_details` asks no element".to_owned(),
        ));
    }
    let mut merged: BTreeMap<String, AuthorizationDetail> = BTreeMap::new();
    for element in requested {
        let inside = narrowed.iter().any(|granted| {
            granted.selector.covers(&element.selector)
                && element.actions.is_subset(&granted.actions)
        });
        if !inside {
            return Err(TokenRefusal::InvalidAuthorizationDetails(format!(
                "the assignments give no `{}` on `{}` toward this destination",
                element
                    .actions
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" "),
                element.selector
            )));
        }
        merged
            .entry(element.selector.to_string())
            .or_insert_with(|| AuthorizationDetail {
                selector: element.selector.clone(),
                actions: BTreeSet::new(),
            })
            .actions
            .extend(element.actions);
    }
    Ok(merged.into_values().collect())
}

impl Authority {
    /// Issues a token for `request`, from `source`: called off the async workers.
    pub fn issue_token(
        &self,
        request: &TokenRequest,
        source: &str,
    ) -> Result<Issued, TokenRefusal> {
        let now = self.now();
        // While the database or the bucket does not answer, no token is issued (BUG-0383).
        if let Some(reason) = self
            .outage
            .as_ref()
            .and_then(permguard_host::backend::Outage::held)
        {
            return Err(TokenRefusal::Unavailable(format!(
                "the database or the bucket does not answer, and no token is issued until both \
                 do: {reason}"
            )));
        }
        // Who asks is known before anything of the request is read: a client that presents a
        // certificate, naming its Permguard ID or leaving it to its source's rules, or one that
        // presents a client assertion alone.
        let by_assertion =
            !request.client_assertion.is_empty() || request.client_assertion_type.is_some();
        if by_assertion {
            if !request.chain.is_empty() {
                return Err(TokenRefusal::InvalidRequest(
                    "the client authenticates once: a client assertion or a certificate".to_owned(),
                ));
            }
        } else if request.chain.is_empty() {
            return Err(TokenRefusal::InvalidClient);
        }
        if request.grant_type != CLIENT_CREDENTIALS {
            return Err(TokenRefusal::UnsupportedGrantType(format!(
                "`{}` is not a grant this Authority Plane serves: {CLIENT_CREDENTIALS}",
                request.grant_type
            )));
        }
        self.limiter
            .admit(&source_key(source), SOURCE_REQUESTS_PER_MINUTE, now)?;
        let resource = destination(&self.own, request.resource.as_deref())?;
        // The one kind that reads the credential proves it; none reads it, no client.
        let presented = Presented {
            client_id: &request.client_id,
            chain: &request.chain,
            assertion: &request.client_assertion,
        };
        // Step 1 of a JWT: its token is bound to the caller's key, always (D-264).
        if by_assertion && request.dpop.is_none() {
            return Err(TokenRefusal::Dpop(dpop::Refusal::Invalid(
                "a JWT's token is bound to the caller's key: send a DPoP proof to the token \
                 endpoint",
            )));
        }
        let requested_lifetime = match request.requested_lifetime {
            Some(0) => {
                return Err(TokenRefusal::InvalidRequest(
                    "`requested_lifetime` is at least one second".to_owned(),
                ));
            }
            Some(asked) if asked > max_lifetime(self.profile) => {
                return Err(TokenRefusal::InvalidRequest(format!(
                    "`requested_lifetime` is at most {} seconds under the `{}` profile",
                    max_lifetime(self.profile),
                    self.profile.as_str()
                )));
            }
            other => other,
        };
        let signer = self
            .tokens
            .as_ref()
            .ok_or_else(|| TokenRefusal::Unavailable("no authority.tokens ring".to_owned()))?;
        signer
            .ready()
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;

        // The key a DPoP proof proves, checked once, before the transaction, which a database may
        // run again: a proof is accepted once.
        let jkt = request
            .dpop
            .as_ref()
            .map(|proof| self.proved_key(proof, request, now))
            .transpose()?;
        if by_assertion {
            self.assertion_type(request)?;
        }
        // What costs is checked before the issue takes its turn, once.
        self.precheck(&presented, now)?;
        let (issued, now) = self
            .issuing
            .share(|| {
                // The time of the turn, not of the request: a credential that ended while it
                // waited is refused, and the token lives from here.
                let now = self.now();
                let proved = self.prove(&presented, now)?;
                let (proved, identity, tenant) = self.admit(proved)?;
                self.record_token(
                    &proved,
                    &identity,
                    tenant,
                    jkt.as_deref(),
                    &resource,
                    request,
                    requested_lifetime,
                    now,
                )
                .map(|issued| (issued, now))
            })
            .map_err(TokenRefusal::Unavailable)??;
        let (token, tenant, identity_source) = issued;
        let mut claims = serde_json::json!({
            "iss": self.issuer,
            "sub": token.subject,
            "client_id": token.subject,
            "aud": token.audience,
            "scope": scope_words(&token.details),
            AUTHORIZATION_DETAILS: token.details,
            "iat": now,
            "nbf": now,
            "exp": token.expires_at,
            "jti": token.jti_text(),
            "status": StatusClaim::new(token.index, self.list_uri(&token.list_id)),
        });
        claims[IDENTITY_SOURCE] = serde_json::to_value(identity_source)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        if let Some(tenant) = tenant {
            claims[TENANT] = serde_json::to_value(tenant)
                .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        }
        // One confirmation: the key a DPoP proof proved (RFC 9449 §6), else the certificate that
        // proved the caller (RFC 8705 §3.1); never both, and never none.
        let token_type = match (&jkt, &token.certificate) {
            (Some(jkt), _) => {
                claims["cnf"] = serde_json::json!(ConfirmationClaim::key(jkt));
                DPOP
            }
            (None, Some(certificate)) => {
                claims["cnf"] = serde_json::json!(ConfirmationClaim::certificate(certificate));
                BEARER
            }
            (None, None) => unreachable!("record_token binds every token it records to a key"),
        };
        let bytes = serde_json::to_vec(&claims)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        let parts = signer
            .sign(&Jws::<AccessTokenV1>::new(&bytes))
            .map_err(|error| TokenRefusal::Unavailable(format!("signing the token: {error}")))?;
        let compact = format!("{}.{}.{}", parts.protected, parts.payload, parts.signature);
        if compact.len() > super::MAX_TOKEN_BYTES {
            // Never handed out: an over-long token is revoked at once.
            let _ = self.registry.invalidate(
                None,
                &|held: &IssuedToken| held.jti == token.jti,
                "authority",
                now,
            );
            return Err(TokenRefusal::InvalidScope(format!(
                "the token would take {} bytes, past {}: ask fewer elements",
                compact.len(),
                super::MAX_TOKEN_BYTES
            )));
        }
        // A token's list changed: this Host's Planes hold it before anyone presents the token.
        self.feed_trust();
        Ok(Issued {
            answer: TokenAnswer {
                access_token: compact,
                token_type: token_type.to_owned(),
                expires_in: token.expires_at.saturating_sub(now),
                scope: scope_words(&token.details),
                authorization_details: token
                    .details
                    .iter()
                    .map(AuthorizationDetail::written)
                    .collect(),
            },
            subject: token.subject.clone(),
            client_id: if request.client_id.is_empty() {
                token.subject.to_string()
            } else {
                request.client_id.clone()
            },
            jti: token.jti_text(),
            expires_at: token.expires_at,
        })
    }

    /// The key a DPoP proof sent to `/token` proves (RFC 9449, section 5): checked as a Plane checks
    /// one, with no access token and no `cnf.jkt` to match, its `jti` spent under the share of the
    /// key of the certificate the handshake proved, which signs the proof too, so one key proves
    /// both; with a JWT, which proves its holder only once the transaction has verified it, under
    /// the share of the proof's own key.
    fn proved_key(
        &self,
        proof: &DpopProof,
        request: &TokenRequest,
        now: u64,
    ) -> Result<String, TokenRefusal> {
        // A certificate's key signs the proof too, so one key proves both and its share is spent;
        // a JWT proves its holder only once the transaction has verified it, so its proof spends
        // the share of the proof's own key.
        let certificate_key = match request.chain.first() {
            Some(leaf) => Some(permguard_host_core::x509::key_of(leaf).ok_or(
                TokenRefusal::Dpop(dpop::Refusal::Invalid(
                    "the certificate's key is of no type a DPoP proof's key may be",
                )),
            )?),
            None => None,
        };
        let principal = match &certificate_key {
            Some(key) => key.clone(),
            None => proof_thumbprint(&proof.proof).ok_or(TokenRefusal::Dpop(
                dpop::Refusal::Invalid("the proof's header names no key"),
            ))?,
        };
        let accepted = self
            .dpop
            .check(
                &proof.proof,
                &dpop::Expected {
                    method: "POST",
                    url: &proof.url,
                    access_token: None,
                    jkt: None,
                    principal: &principal,
                },
                now,
            )
            .map_err(TokenRefusal::Dpop)?;
        if certificate_key.is_some_and(|key| key != accepted.jkt) {
            return Err(TokenRefusal::Dpop(dpop::Refusal::Invalid(
                "the proof is not signed by the key of the certificate that proves the caller",
            )));
        }
        Ok(accepted.jkt)
    }

    /// Steps 6 to 9 and the record, in the token's transaction, on what the credential proved and
    /// the identity that admitted it.
    #[allow(clippy::too_many_arguments)]
    fn record_token(
        &self,
        proved: &Proved,
        identity: &Identity,
        tenant: Option<TenantClaim>,
        jkt: Option<&str>,
        resource: &PermguardId,
        request: &TokenRequest,
        requested_lifetime: Option<u64>,
        now: u64,
    ) -> Result<(IssuedToken, Option<TenantClaim>, IdentitySourceClaim), TokenRefusal> {
        let identifier = &proved.identifier;
        // Every token is bound to its caller's key: by a DPoP proof, or by the certificate the
        // handshake proved. A credential that proves neither gets none.
        if jkt.is_none() && proved.certificate.is_none() {
            return Err(TokenRefusal::Dpop(dpop::Refusal::Invalid(
                "a token is bound to a key: send a DPoP proof to the token endpoint",
            )));
        }
        // A Host revoked, and a key denied, get no token, whatever certificate or proof carries
        // them (Revocation).
        let keys: Vec<&str> = proved
            .certificate
            .as_ref()
            .and_then(|certificate| certificate.key.as_deref())
            .into_iter()
            .chain(jkt)
            .collect();
        if self
            .barred(identifier, &keys)
            .map_err(TokenRefusal::Unavailable)?
        {
            tracing::info!(
                event.name = "authority.credential_refused",
                component = crate::COMPONENT,
                reason = "a Host revoked, or a key denied",
                "a revoked credential was refused at the token endpoint"
            );
            return Err(TokenRefusal::InvalidClient);
        }
        // An identifier of a tenant's pool takes its permissions only from an identity of its
        // tenant's pool, never from a key above the pool's object kinds, which no write leaves.
        if let Some(claim) = tenant
            && (identity.tenant != claim.id || !identity.identifier.in_pool())
        {
            return Err(TokenRefusal::TenantForbidden(format!(
                "the identity {} that applies to {identifier} lies outside its tenant",
                identity.identifier
            )));
        }
        // Toward the Authority Plane, a request that asks nothing gets a token that reads the
        // caller's own identity when its assignments give nothing there (Identities and
        // permissions, Its own identity): a person's, a workload's or an application's,
        // never a Host's or a Plane's, whose credential reaches nothing outside its memberships.
        let reads_itself = identifier
            .object_kind()
            .is_some_and(|kind| kind != ObjectKind::IdentitySource);
        let own_identity_only = reads_itself
            && *resource == self.own
            && request
                .scope
                .as_deref()
                .is_none_or(|text| text.trim().is_empty())
            && request
                .authorization_details
                .as_deref()
                .is_none_or(|text| text.trim().is_empty());
        let details = match identity.destination(resource) {
            Some((_, assignments)) => {
                // In `production` the privileged operations are held through a certificate or an
                // SVID only (Configure, SEC-062): a credential the handshake did not prove, a JWT
                // of an `oidc` source among them, gets a token of what is left.
                let unproved_key = proved.certificate.is_none()
                    && self
                        .profile
                        .at_least(permguard_core::assurance::AssuranceProfile::Production);
                let permissions = self
                    .permissions
                    .permissions()
                    .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
                let granted = identities::effective(
                    assignments,
                    &permissions,
                    resource.kind(),
                    |_, operation| !(unproved_key && privileged(operation)),
                );
                asked(
                    granted,
                    request.scope.as_deref(),
                    request.authorization_details.as_deref(),
                )?
            }
            None if own_identity_only => Vec::new(),
            None => {
                return Err(TokenRefusal::InvalidTarget(format!(
                    "not a destination of {identifier}"
                )));
            }
        };
        let details = if !details.is_empty() {
            if let Some(claim) = tenant {
                self.within_tenant(claim, &details)?;
            }
            details
        } else if own_identity_only {
            // No assignment of the identity there: the one element no route asks, inside the
            // caller's tenant.
            vec![AuthorizationDetail::own_identity(
                tenant.map(|claim| claim.id),
            )]
        } else {
            return Err(TokenRefusal::InvalidScope(
                "the assignments give nothing toward this destination: a token would allow \
                 nothing"
                    .to_owned(),
            ));
        };
        // Toward the partition's Audit or Inventory Plane, only the one its state holds active,
        // past the cutover barrier for a write, or one before it for reads (Changing the Audit
        // Plane, step 4), read in this transaction.
        let held = match &self.successions {
            Some(successions) => successions
                .all()
                .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?,
            None => Vec::new(),
        };
        let record = self.platform_record();
        crate::successions::check(
            &crate::successions::Standing {
                held: &held,
                record: record.as_ref(),
                restored: self.restored,
                now,
                max_clock_skew: self.max_clock_skew,
            },
            resource,
            &details,
        )
        .map_err(TokenRefusal::InvalidTarget)?;
        // A token that writes to an Audit or Inventory Plane lives no longer than a workload's,
        // the life the cutover barrier counts.
        let shared_write = matches!(resource.kind(), Kind::AuditPlane | Kind::InventoryPlane)
            && !crate::successions::reads_only(&details);
        let principal = Principal::identified(self.issuer.clone(), identifier.clone());
        self.admission
            .admit(&AdmissionRequest {
                principal: &principal,
                tenant: tenant.map(|claim| claim.id),
                operation: None,
            })
            .map_err(|refusal| TokenRefusal::Admission(refusal.message().to_owned()))?;
        // A person's token, the CLI's a person runs, lives an hour; every workload's, a tenant's
        // among them, ten minutes (After the token: every API, Short).
        let workload = !identities::is_person(identifier);
        let mut lifetime = requested_lifetime.unwrap_or(if workload {
            WORKLOAD_LIFETIME
        } else {
            DEFAULT_LIFETIME
        });
        if workload || shared_write {
            lifetime = lifetime.min(WORKLOAD_LIFETIME);
        }
        // The credential's end bounds its tokens: a certificate's `notAfter`; a JWT is spent here,
        // and its `exp` bounds when it is presented, not the token.
        let mut expires_at = now.saturating_add(lifetime);
        if let Some(end) = proved.not_after {
            expires_at = expires_at.min(end);
        }
        if expires_at <= now {
            return Err(TokenRefusal::InvalidClient);
        }
        let certificate = proved.certificate.as_ref();
        let token = self
            .registry
            .issue(
                TokenDraft {
                    subject: identifier.clone(),
                    audience: resource.clone(),
                    details,
                    identity_source: Some(proved.source.key()),
                    // What the credential chained to: the CA certificate, or the JWKS key that
                    // signed the JWT, whose removal revokes the token.
                    anchor: certificate
                        .map(|certificate| certificate.anchor.clone())
                        .or_else(|| {
                            proved
                                .asserted
                                .as_ref()
                                .map(|asserted| asserted.key.clone())
                        }),
                    certificate: certificate.map(|certificate| certificate.thumbprint.clone()),
                    // The key's thumbprint whichever confirmation the token carries: a revocation
                    // of the key reaches it in both profiles.
                    key: jkt
                        .map(str::to_owned)
                        .or_else(|| certificate.and_then(|certificate| certificate.key.clone())),
                    serial: certificate.map(|certificate| certificate.serial.clone()),
                    source_subject: Some(proved.subject.clone()),
                    expires_at,
                    spent: proved.asserted.as_ref().map(|asserted| Spent {
                        source: proved.source.key(),
                        issuer: asserted.issuer.clone(),
                        jti: asserted.jti.clone(),
                        until: asserted.spent_until,
                    }),
                    seen: seen(proved)?,
                },
                now,
            )
            .map_err(|error| match error {
                // Another replica spent the JWT first, or its source filled meanwhile.
                TokenError::Replayed => {
                    TokenRefusal::Assertion(permguard_core::codes::iam::ASSERTION_REPLAYED)
                }
                TokenError::Saturated => TokenRefusal::RateLimited(ASSERTIONS_HELD),
                TokenError::CertificatesSaturated => {
                    tracing::warn!(
                        event.name = "authority.certificates_saturated",
                        component = crate::COMPONENT,
                        identity_source = %proved.source,
                        "an Identity Source records as many certificates as it may: one not \
                         recorded yet gets no token until records end"
                    );
                    TokenRefusal::RateLimited(CERTIFICATES_HELD)
                }
                other => TokenRefusal::Unavailable(other.to_string()),
            })?;
        // The subject the source's rules mapped, when it is not `sub`.
        let subject = Some(proved.subject.value.clone())
            .filter(|subject| *subject != token.subject.to_string());
        Ok((
            token,
            tenant,
            IdentitySourceClaim {
                name: proved.source.name.clone(),
                tenant: proved.source.tenant.to_string(),
                method: proved.method.to_owned(),
                subject,
            },
        ))
    }

    /// Step 5 over what the first step proved: of the sources that proved the credential, its
    /// identity's tenant's own first, the first one the identity of its longest match admits
    /// ([`Self::admitting`]); then the tenant the directory holds for it, so a caller learns
    /// nothing of a tenant it cannot prove itself into; none admitted, and it is `invalid_client`.
    #[allow(clippy::type_complexity)]
    fn admit(
        &self,
        proved: Vec<Proved>,
    ) -> Result<(Proved, Identity, Option<TenantClaim>), TokenRefusal> {
        for candidate in proved {
            match self.admitting(&candidate) {
                Ok(identity) => {
                    let tenant = self.tenant_claim(&candidate.identifier, &identity)?;
                    return Ok((candidate, identity, tenant));
                }
                Err(TokenRefusal::InvalidClient) => continue,
                Err(other) => return Err(other),
            }
        }
        Err(TokenRefusal::InvalidClient)
    }

    /// The tenant of `identifier` the directory holds, for a `sub` in a tenant's identity pool, a
    /// person's, a workload's or an application's, with the type of `identity`, the record that
    /// applies to it, never one the credential says: none for a Host or a Plane;
    /// `tenant_unknown` when the directory does not hold the tenant, `tenant_fenced` when it holds
    /// it suspended, `tenant_forbidden` when the record carries no type the tenant admits.
    fn tenant_claim(
        &self,
        identifier: &PermguardId,
        identity: &Identity,
    ) -> Result<Option<TenantClaim>, TokenRefusal> {
        if identifier.object_kind().is_none() {
            return Ok(None);
        }
        let tenant = identifier.tenant();
        let entry = self
            .directory
            .tenant(tenant)
            .ok_or_else(|| TokenRefusal::TenantUnknown(format!("`{tenant}` is no tenant")))?;
        // Community's directory holds every tenant active; a directory Enterprise composes
        // suspends one, and no token is issued for its principals (Extension points for
        // Enterprise, `TenantDirectory`, Suspension).
        if entry.state != TenantState::Active {
            return Err(TokenRefusal::TenantFenced);
        }
        let tenant_type = identity
            .r#type
            .filter(|tenant_type| entry.admits(*tenant_type))
            .ok_or_else(|| {
                TokenRefusal::TenantForbidden(format!(
                    "the identity {} that applies to {identifier} carries no type the tenant \
                     `{tenant}` admits",
                    identity.identifier
                ))
            })?;
        Ok(Some(TenantClaim {
            id: tenant,
            r#type: tenant_type,
        }))
    }

    /// Admission (`req1-iam-community.md` Exchange a credential for a token, SEC-053): the identity
    /// of the longest match for the Permguard ID the credential proved, which admits the source
    /// that proved it, both `active`, and, exact, names the subject the source vouched for. Any
    /// other is `invalid_client`, which names no source, and no shorter identity is tried in its
    /// place; the reason is said in the log.
    fn admitting(&self, proved: &Proved) -> Result<Identity, TokenRefusal> {
        let refused = |reason: &'static str| {
            tracing::info!(
                event.name = "authority.credential_refused",
                component = crate::COMPONENT,
                reason = reason,
                "a credential its identity does not admit was refused at the token endpoint"
            );
            TokenRefusal::InvalidClient
        };
        let covering = self
            .identities
            .covering(&proved.identifier)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        let identity = identities::applying_for(&covering, &proved.identifier, |identity| {
            identity.admits(&proved.source)
        })
        .cloned()
        .ok_or_else(|| refused("no identity covers the Permguard ID it proves"))?;
        if identity.state != IdentityState::Active {
            return Err(refused("the identity of its longest match is suspended"));
        }
        if !identity.admits(&proved.source) {
            return Err(refused(
                "the identity of its longest match does not admit the source that proved it",
            ));
        }
        let source = self
            .identity_sources
            .get(&proved.source)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        let Some(source) = source.filter(|source| source.state == SourceState::Active) else {
            return Err(refused("the source that proved it is not active"));
        };
        // A source of type `application` vouches for an identity of that type alone (D-014): a
        // record that says otherwise, which no write leaves, admits nothing.
        if !source.vouches_for(identity.r#type) {
            return Err(refused(
                "the source that proved it does not vouch for the type of its identity",
            ));
        }
        // An SVID never proves a person, whatever identity covers the Permguard ID.
        if source.kind == SPIFFE && identities::is_person(&proved.identifier) {
            return Err(refused("an SVID never proves a person"));
        }
        // Nor the trust root, which proves itself by a certificate under `platform.anchor`
        // (SEC-050).
        if source.kind == SPIFFE && identities::check::trust_root(&identity) {
            return Err(refused("an SVID never proves the trust root"));
        }
        // The infrastructure is proved only by the sources the platform record in force names,
        // and the trust root by `anchor` besides, whenever its identity was written (SEC-054).
        // Before a record is held, `anchor` alone proves the trust root, and no other source a
        // Host or a Plane: that is not refused but not yet answered.
        if identity.identifier.reaches_host_or_plane() {
            let platform_s = source.tenant == Tenant::Platform
                && source.source_type() == TenantType::Administration;
            let admitted = if platform_s && proved.source.name == crate::identity_sources::ANCHOR {
                identities::check::trust_root(&identity)
            } else {
                let Some(record) = self.platform_record() else {
                    return Err(TokenRefusal::Unavailable(
                        "the Authority Plane holds no platform record yet: only `anchor` proves \
                         the trust root, and no source proves another Host or Plane yet: retry \
                         once the platform record is written"
                            .to_owned(),
                    ));
                };
                platform_s
                    && record
                        .infrastructure()
                        .iter()
                        .any(|named| named.name == proved.source.name)
            };
            if !admitted {
                return Err(refused(
                    "the source that proved a Host or a Plane is none of the infrastructure's",
                ));
            }
        }
        if !identity.is_prefix()
            && let Some(subject) = &identity.subject
            && proved.subject.value != *subject
        {
            return Err(refused("the exact identity names another subject"));
        }
        Ok(identity)
    }

    /// Tenant containment at `/token` (Authority Plane, Important): every element of a token of a
    /// tenant's principal or application is admitted by `PermissionPolicy` and lies inside its
    /// tenant; one outside refuses the token, never narrows it, since it means the stored state
    /// broke the rule.
    fn within_tenant(
        &self,
        claim: TenantClaim,
        details: &[AuthorizationDetail],
    ) -> Result<(), TokenRefusal> {
        for detail in details {
            for operation in &detail.actions {
                if !self
                    .policy
                    .admits(claim.id, claim.r#type, operation, &detail.selector)
                {
                    return Err(TokenRefusal::TenantForbidden(format!(
                        "`{operation}` on `{}` is not a permission the tenant `{}` may hold",
                        detail.selector, claim.id
                    )));
                }
            }
            if claim.r#type != TenantType::Administration && !contained(claim.id, &detail.selector)
            {
                return Err(TokenRefusal::TenantForbidden(format!(
                    "`{}` lies outside the tenant `{}`",
                    detail.selector, claim.id
                )));
            }
        }
        Ok(())
    }
}

/// The operations of `details`, space separated, as OAuth tools read `scope`: only their
/// projection, which no Plane authorizes from.
pub fn scope_words(details: &[AuthorizationDetail]) -> String {
    details
        .iter()
        .flat_map(|detail| detail.actions.iter().map(String::as_str))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The RFC 7638 thumbprint of the key in a DPoP proof's header, read before the proof is checked:
/// the share of the token endpoint's DPoP cache a proof with a JWT spends.
fn proof_thumbprint(proof: &str) -> Option<String> {
    use base64::Engine as _;
    let header = proof.split('.').next()?;
    let header: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .ok()?,
    )
    .ok()?;
    permguard_host_core::token::thumbprint(header.get("jwk")?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::authz::Selector;

    use super::*;

    fn detail(actions: &[&str], selector: &str) -> AuthorizationDetail {
        AuthorizationDetail {
            actions: actions.iter().map(|action| (*action).to_owned()).collect(),
            selector: Selector::parse(selector).expect("a selector"),
        }
    }

    const ZONE: &str =
        "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

    #[test]
    fn a_request_narrows_by_operation_or_by_element_and_never_widens() {
        let granted = vec![detail(
            &["catalog.read", "catalog.write"],
            "plane/control/tenant/platform/profile/native/*",
        )];
        let by_scope = asked(granted.clone(), Some("catalog.read"), None).expect("narrowed");
        assert_eq!(
            by_scope,
            vec![detail(
                &["catalog.read"],
                "plane/control/tenant/platform/profile/native/*"
            )]
        );
        assert!(matches!(
            asked(granted.clone(), Some("policy.push"), None),
            Err(TokenRefusal::InvalidScope(_))
        ));
        let element = serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": ZONE,
            "actions": ["catalog.read"],
        }])
        .to_string();
        assert_eq!(
            asked(granted.clone(), None, Some(&element)).expect("narrowed"),
            vec![detail(&["catalog.read"], ZONE)]
        );
        for refused in [
            serde_json::json!([{ "type": "payment_initiation", "selector": ZONE, "actions": ["catalog.read"] }]),
            serde_json::json!([{ "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "plane/data/*", "actions": ["catalog.read"] }]),
            serde_json::json!([{ "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE, "actions": ["policy.push"] }]),
            serde_json::json!([{ "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE, "actions": ["catalog.read"], "permission": "ledger-reader" }]),
            serde_json::json!({}),
            serde_json::json!([]),
        ] {
            assert!(
                matches!(
                    asked(granted.clone(), None, Some(&refused.to_string())),
                    Err(TokenRefusal::InvalidAuthorizationDetails(_))
                ),
                "{refused}"
            );
        }
    }

    /// What is recorded of a credential: the certificate of a kind that reads CRLs, until it ends
    /// and the clock skew; nothing of a certificate of another kind, nor of a JWT. A kind that
    /// names the CA and no end is refused, never recorded for ever nor left out in silence.
    #[test]
    fn a_certificate_a_crl_may_revoke_is_what_a_token_records() {
        let certificate = permguard_core::extension::CertificateProof {
            thumbprint: "x5t".to_owned(),
            key: Some("jkt".to_owned()),
            anchor: "ab".repeat(32),
            serial: "05".to_owned(),
            path: vec![permguard_core::extension::IssuedCertificate {
                issuer_key: "a1".repeat(32),
                serial: "05".to_owned(),
            }],
        };
        let proved = Proved {
            source: crate::identity_sources::SourceRef {
                tenant: Tenant::Platform,
                name: "acme-ca".to_owned(),
            },
            method: crate::identity_sources::kinds::TLS_CLIENT_AUTH,
            subject: crate::identity_sources::Subject {
                form: permguard_authority_contract::published::RuleForm::Uri,
                value: "billing".to_owned(),
            },
            identifier: crate::tokens::test_id("billing"),
            certificate: Some(certificate.clone()),
            not_after: Some(1_000),
            asserted: None,
        };
        assert_eq!(
            seen(&proved).expect("recorded"),
            Some(SeenCertificate {
                source: "platform/acme-ca".to_owned(),
                certificate: "x5t".to_owned(),
                issuer_key: "a1".repeat(32),
                serial: "05".to_owned(),
                key: Some("jkt".to_owned()),
                until: 1_000 + CLOCK_SKEW,
            })
        );
        let of = |certificate, not_after| Proved {
            certificate,
            not_after,
            ..proved.clone()
        };
        let without = permguard_core::extension::CertificateProof {
            path: Vec::new(),
            ..certificate.clone()
        };
        assert_eq!(seen(&of(Some(without), Some(1_000))).expect("read"), None);
        assert_eq!(seen(&of(None, Some(1_000))).expect("read"), None);
        assert!(matches!(
            seen(&of(Some(certificate), None)),
            Err(TokenRefusal::Unavailable(_))
        ));
    }

    #[test]
    fn a_resource_is_a_plane_or_a_host_of_the_partition() {
        let own =
            PermguardId::parse("permguard://acme.com/global/eu-west-1/platform/authority-plane")
                .expect("an identifier");
        assert_eq!(destination(&own, None).expect("itself"), own);
        destination(
            &own,
            Some("permguard://acme.com/global/us-east-1/platform/control-plane/billing"),
        )
        .expect("a Control Plane in any region");
        for refused in [
            "permguard://pluto.com/global/eu-west-1/platform/control-plane/billing",
            "permguard://acme.com/global/us-east-1/platform/authority-plane",
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
            "permguard://acme.com/global/eu-west-1/platform/data-plane/",
            "permguard://acme.com/global/eu-west-1/platform/platform-plane",
            "permguard",
        ] {
            assert!(
                matches!(
                    destination(&own, Some(refused)),
                    Err(TokenRefusal::InvalidTarget(_))
                ),
                "{refused}"
            );
        }
    }
}
