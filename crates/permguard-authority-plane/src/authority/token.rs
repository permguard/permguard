// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The token endpoint (`req1-iam-community.md` Exchange a credential for a token): a credential
//! gives an identity here only, and the identity's assignments say what a token for one
//! destination carries.
//!
//! | Step | Check                                                                              |
//! | ---: | ---------------------------------------------------------------------------------- |
//! | 1-4  | who: the credential, proved by the Identity Source that vouches for it, in the token's transaction, into [`Proved`]: its source, the Permguard ID its subject maps to, the method |
//! | 5    | admission (SEC-053): the identity of the longest match for that Permguard ID admits the source, both `active`, and, exact, names the subject proved; otherwise `invalid_client`, naming no source, said in the log, and no shorter identity tried |
//! | 6-7  | what: `resource`, the Authority Plane when left out, is a destination of that identity, the longest destination applying alone; its permissions resolved, one element per selector; toward the Authority Plane, when its assignments give nothing there and the request asks nothing, the one element that reads the caller's own identity ([`AuthorizationDetail::own_identity`]); no destination, `invalid_target` |
//! | 8    | one confirmation: `cnf.jkt` and `token_type` `DPoP` when a DPoP proof came, signed by the certificate's key when a certificate is the credential; `cnf.x5t#S256` and `Bearer` for a certificate without one; none for an access key without one |
//! | 9    | the tenant held by the directory, every element admitted by `PermissionPolicy` and inside the tenant; `permguard_identity_source` names the source, the method and the subject |
//!
//! No token is issued to a Host revoked, or for a key denied, whatever certificate or proof
//! carries it (Revocation). Every read runs under the tokens' revision row in share mode, so the
//! token is issued under the state a change committed, or before it and then revoked by it.

use std::collections::{BTreeMap, BTreeSet};

use permguard_authority_contract::claims::{
    AUTHORIZATION_DETAILS, IDENTITY_SOURCE, IdentitySourceClaim, TENANT,
};
use permguard_authority_contract::dpop::{BEARER, ConfirmationClaim, DPOP};
use permguard_authority_contract::status::StatusClaim;
use permguard_authority_contract::token::{CLIENT_CREDENTIALS, TokenAnswer};
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::TenantClaim;
use permguard_core::authz::{AuthorizationDetail, Principal, contained};
use permguard_core::extension::{AdmissionRequest, Presented, TenantState, Unproved};
use permguard_core::identifier::{Identifier, Kind, Tenant, TenantType};
use permguard_host::authz::dpop;
use permguard_host::composition::{AccessTokenV1, Jws};

use super::{
    Authority, DpopProof, Issued, SOURCE_REQUESTS_PER_MINUTE, TokenRefusal, TokenRequest,
    max_lifetime, source_key,
};
use crate::identities::{self, Identity, IdentityState, check::privileged};
use crate::identity_sources::{BUILT_IN, Proved, SPIFFE, SourceState, built_in};
use crate::tokens::{IssuedToken, TokenDraft, status};

/// A workload's token: ten minutes, never past its credential's `notAfter`.
pub const WORKLOAD_LIFETIME: u64 = 600;
/// A person's or the CLI's token, as today.
pub const DEFAULT_LIFETIME: u64 = 3_600;

/// The refusal the first step's answer is.
fn refusal(unproved: Unproved) -> TokenRefusal {
    match unproved {
        Unproved::InvalidClient => TokenRefusal::InvalidClient,
        Unproved::InvalidRequest(detail) => TokenRefusal::InvalidRequest(detail),
        Unproved::Unavailable(detail) => TokenRefusal::Unavailable(detail),
    }
}

/// The resource a token is for: the Authority Plane itself when left out (RFC 8707).
fn destination(own: &Identifier, resource: Option<&str>) -> Result<Identifier, TokenRefusal> {
    let Some(resource) = resource.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(own.clone());
    };
    let identifier = Identifier::parse(resource).map_err(|_| {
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
    /// Issues a token for `request`, from `source`. Verifies a secret key with Argon2id: called
    /// off the async workers, within [`Self::hashing`].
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
        // Who asks is known before anything of the request is read: a client that names itself and
        // presents a secret key or a certificate.
        if request.client_id.is_empty()
            || (request.client_secret.is_empty() && request.chain.is_empty())
        {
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
        let by_key = !request.client_secret.is_empty();
        // Without a DPoP proof a secret's token is a bearer: under `regulated` every token is
        // bound, so it gets none without one (iteration 06, D17). The refusal names the missing
        // proof, which a client answers by binding a key of its own, before the secret is read: it
        // tells nothing of the key or its secret.
        if by_key && self.profile == AssuranceProfile::Regulated && request.dpop.is_none() {
            return Err(TokenRefusal::Dpop(
                permguard_host::authz::dpop::Refusal::Invalid(
                    "under `regulated` an access key's token is bound to a key: send a DPoP proof \
                     to the token endpoint",
                ),
            ));
        }
        // The one kind that reads the credential proves it; none reads it, no client.
        let presented = Presented {
            client_id: &request.client_id,
            secret: &request.client_secret,
            basic: request.basic,
            chain: &request.chain,
        };
        // What costs, a secret's hash, is checked before the row is taken, once.
        self.precheck(&presented, now).map_err(refusal)?;
        if by_key {
            // Only a request that proved its secret counts against its client (BUG-0334).
            self.limiter
                .admit(&request.client_id, super::CLIENT_REQUESTS_PER_MINUTE, now)?;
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
            .map(|proof| self.proved_key(proof, request, by_key, now))
            .transpose()?;
        let issued = self
            .issuing
            .share(|| {
                let proved = self.prove(&presented, now).map_err(refusal)?;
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
            })
            .map_err(TokenRefusal::Unavailable)??;
        let (token, tenant, identity_source) = issued;
        let mut claims = serde_json::json!({
            "iss": self.issuer,
            "sub": token.subject,
            "client_id": if token.access_key.is_empty() { &token.subject } else { &token.access_key },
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
        // proved the caller (RFC 8705 §3.1); never both.
        let token_type = match (&jkt, &token.certificate) {
            (Some(jkt), _) => {
                claims["cnf"] = serde_json::json!(ConfirmationClaim::key(jkt));
                DPOP
            }
            (None, Some(certificate)) => {
                claims["cnf"] = serde_json::json!(ConfirmationClaim::certificate(certificate));
                BEARER
            }
            (None, None) => BEARER,
        };
        let bytes = serde_json::to_vec(&claims)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        let parts = signer
            .sign(&Jws::<AccessTokenV1>::new(&bytes))
            .map_err(|error| TokenRefusal::Unavailable(format!("signing the token: {error}")))?;
        let compact = format!("{}.{}.{}", parts.protected, parts.payload, parts.signature);
        if compact.len() > super::MAX_TOKEN_BYTES {
            // Never handed out: an over-long token is revoked at once.
            let _ = self.registry.set_status(
                None,
                &|held: &IssuedToken| held.jti == token.jti,
                status::INVALID,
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
            client_id: request.client_id.clone(),
            jti: token.jti_text(),
            expires_at: token.expires_at,
        })
    }

    /// The key a DPoP proof sent to `/token` proves (RFC 9449, section 5): checked as a Plane checks
    /// one, with no access token and no `cnf.jkt` to match, its `jti` spent under the share of the
    /// caller its credential proved: the access key, its secret verified, or the key of the
    /// certificate the handshake proved, which signs the proof too, so one key proves both.
    fn proved_key(
        &self,
        proof: &DpopProof,
        request: &TokenRequest,
        by_key: bool,
        now: u64,
    ) -> Result<String, TokenRefusal> {
        let certificate_key = if by_key {
            None
        } else {
            let key = request
                .chain
                .first()
                .and_then(|leaf| permguard_host::x509::key_of(leaf))
                .ok_or(TokenRefusal::Dpop(dpop::Refusal::Invalid(
                    "the certificate's key is of no type a DPoP proof's key may be",
                )))?;
            Some(key)
        };
        let principal = certificate_key.as_deref().unwrap_or(&request.client_id);
        let accepted = self
            .dpop
            .check(
                &proof.proof,
                &dpop::Expected {
                    method: "POST",
                    url: &proof.url,
                    access_token: None,
                    jkt: None,
                    principal,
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
        resource: &Identifier,
        request: &TokenRequest,
        requested_lifetime: Option<u64>,
        now: u64,
    ) -> Result<(IssuedToken, Option<TenantClaim>, IdentitySourceClaim), TokenRefusal> {
        let identifier = &proved.identifier;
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
        // A tenant's identifiers take their permissions only from identities under its own
        // branch.
        if let Some(claim) = tenant
            && identity.tenant != claim.id
        {
            return Err(TokenRefusal::TenantForbidden(format!(
                "the identity {} that applies to {identifier} lies outside its tenant",
                identity.identifier
            )));
        }
        // Toward the Authority Plane, a request that asks nothing gets a token that reads the
        // caller's own identity when its assignments give nothing there (Identities and
        // permissions, Its own identity): a person's, a service account's or an application's,
        // never a Host's or a Plane's, whose credential reaches nothing outside its memberships.
        let reads_itself = identifier.kind() == Kind::Application
            || (identifier.kind() == Kind::AuthorityPlane && identifier.principal().is_some());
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
                // In `production` no access key holds a privileged operation, through any
                // permission, `admin` included (Configure): its token carries what is left.
                let keyless = proved.access_key.is_some()
                    && self
                        .profile
                        .at_least(permguard_core::assurance::AssuranceProfile::Production);
                let granted =
                    identities::effective(assignments, resource.kind(), |_, operation| {
                        !(keyless && privileged(operation))
                    });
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
        let workload = proved.access_key.is_none()
            && !(identifier.kind() == Kind::AuthorityPlane && identifier.principal().is_some());
        let mut lifetime = requested_lifetime.unwrap_or(if workload {
            WORKLOAD_LIFETIME
        } else {
            DEFAULT_LIFETIME
        });
        if workload || shared_write {
            lifetime = lifetime.min(WORKLOAD_LIFETIME);
        }
        // The credential's end bounds its tokens: a certificate's `notAfter`, an access key's
        // expiry.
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
                    subject: identifier.to_string(),
                    access_key: proved.access_key.clone().unwrap_or_default(),
                    audience: resource.to_string(),
                    details,
                    identity_source: Some(proved.source.key()),
                    anchor: certificate.map(|certificate| certificate.anchor.clone()),
                    certificate: certificate.map(|certificate| certificate.thumbprint.clone()),
                    // The key's thumbprint whichever confirmation the token carries: a revocation
                    // of the key reaches it in both profiles.
                    key: jkt
                        .map(str::to_owned)
                        .or_else(|| certificate.and_then(|certificate| certificate.key.clone())),
                    serial: certificate.map(|certificate| certificate.serial.clone()),
                    spiffe_id: proved.subject.clone(),
                    expires_at,
                },
                now,
            )
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        // The subject the source's rules mapped, when it is not `sub`.
        let subject = proved
            .subject
            .clone()
            .filter(|subject| *subject != token.subject);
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
    /// ([`Self::admitting`]), with the tenant the directory holds for it, which is checked first;
    /// none, and it is `invalid_client`.
    #[allow(clippy::type_complexity)]
    fn admit(
        &self,
        proved: Vec<Proved>,
    ) -> Result<(Proved, Identity, Option<TenantClaim>), TokenRefusal> {
        for candidate in proved {
            let tenant = self.tenant_claim(&candidate.identifier)?;
            match self.admitting(&candidate) {
                Ok(identity) => return Ok((candidate, identity, tenant)),
                Err(TokenRefusal::InvalidClient) => continue,
                Err(other) => return Err(other),
            }
        }
        Err(TokenRefusal::InvalidClient)
    }

    /// The tenant of `identifier` the directory holds, for a `sub` under a tenant's branch, and
    /// its type: none for any other workload; `tenant_unknown` when the directory does not hold
    /// it, `tenant_fenced` when it holds it suspended.
    fn tenant_claim(&self, identifier: &Identifier) -> Result<Option<TenantClaim>, TokenRefusal> {
        let Some(tenant) = identifier.tenant() else {
            return Ok(None);
        };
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
        Ok(Some(TenantClaim {
            id: tenant,
            r#type: entry.tenant_type,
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
        let identity = identities::applying_among(&covering, &proved.identifier)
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
        // The built-in `permguard` source of a tenant is `active` until the state holds it
        // otherwise.
        let source = self
            .identity_sources
            .get(&proved.source)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?
            .or_else(|| (proved.source.name == BUILT_IN).then(|| built_in(proved.source.tenant)));
        let Some(source) = source.filter(|source| source.state == SourceState::Active) else {
            return Err(refused("the source that proved it is not active"));
        };
        // An SVID never proves a person, whatever identity covers the Permguard ID.
        if source.kind == SPIFFE
            && proved.identifier.principal()
                == Some(permguard_core::identifier::Principal::Identity)
        {
            return Err(refused("an SVID never proves a person"));
        }
        if !identity.is_prefix()
            && let Some(subject) = &identity.subject
            && proved.subject.as_ref() != Some(subject)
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

/// The tenant a token's `sub` names, for the trail: never decided from the claim itself.
pub fn tenant_of(subject: &str) -> Option<Tenant> {
    Identifier::parse(subject)
        .ok()
        .and_then(|identifier| identifier.tenant())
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

    const ZONE: &str = "plane/control/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

    #[test]
    fn a_request_narrows_by_operation_or_by_element_and_never_widens() {
        let granted = vec![detail(
            &["catalog.read", "catalog.write"],
            "plane/control/tenant/application/profile/native/*",
        )];
        let by_scope = asked(granted.clone(), Some("catalog.read"), None).expect("narrowed");
        assert_eq!(
            by_scope,
            vec![detail(
                &["catalog.read"],
                "plane/control/tenant/application/profile/native/*"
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
            serde_json::json!([{ "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE, "actions": ["catalog.read"], "role": "x" }]),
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

    #[test]
    fn a_resource_is_a_plane_or_a_host_of_the_partition() {
        let own = Identifier::parse("permguard://acme.com/global/eu-west-1/authority-plane")
            .expect("an identifier");
        assert_eq!(destination(&own, None).expect("itself"), own);
        destination(
            &own,
            Some("permguard://acme.com/global/us-east-1/control-plane/billing"),
        )
        .expect("a Control Plane in any region");
        for refused in [
            "permguard://pluto.com/global/eu-west-1/control-plane/billing",
            "permguard://acme.com/global/us-east-1/authority-plane",
            "permguard://acme.com/global/eu-west-1/application/orders",
            "permguard://acme.com/global/eu-west-1/data-plane/",
            "permguard://acme.com/global/eu-west-1/platform-plane",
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
