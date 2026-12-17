// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The token endpoint (`req1-iam-community.md` Exchange a credential for a token): a credential
//! gives an identity here only, and the rights table says what a token for one destination
//! carries.
//!
//! | Step | Check                                                                              |
//! | ---: | ---------------------------------------------------------------------------------- |
//! | 1-3  | an access key and its secret; or the certificate the handshake proved, chaining to the one `active` authority whose prefix is the longest for its URI SAN, within its CRL, read in the token's transaction; or an X.509-SVID, chaining to the bundle of the trust domain in its SAN, held within `bundle.max_age`, its SPIFFE ID mapped by exactly one rule of that authority to an identifier whose longest prefix is that authority's |
//! | 4    | the URI SAN equals `client_id`: it becomes `sub`, or the identifier an SVID's SPIFFE ID maps to; a service account only when it is held `active` (D-962), and a person never by an SVID |
//! | 5-6  | `resource`, the Authority Plane when left out, is a destination of the longest entry, the longest destination applying alone; the roles resolved, one element per selector |
//! | 7    | one confirmation: `cnf.jkt` and `token_type` `DPoP` when a DPoP proof came, signed by the certificate's key when a certificate is the credential; `cnf.x5t#S256` and `Bearer` for a certificate without one; none for an access key without one |
//! | 8    | the tenant held by the directory, every element admitted by the role policy and inside the tenant |
//!
//! No token is issued to a Host revoked, or for a key denied, whatever certificate or proof
//! carries it (Revocation). Every read runs under the tokens' revision row in share mode, so the
//! token is issued under the state a change committed, or before it and then revoked by it.

use std::collections::{BTreeMap, BTreeSet};

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{ATTESTATION, AUTHORIZATION_DETAILS, TENANT, TenantClaim};
use permguard_core::authz::{AuthorizationDetail, Principal, contained};
use permguard_core::extension::{AdmissionRequest, Owner, TenantState};
use permguard_core::identifier::{Identifier, Kind, Tenant, TenantType};
use permguard_host::authz::dpop;
use permguard_host::composition::{AccessTokenV1, Jws};

use super::{
    Authority, CLIENT_CREDENTIALS, DpopProof, Issued, SOURCE_REQUESTS_PER_MINUTE, TokenAnswer,
    TokenRefusal, TokenRequest, max_lifetime, source_key,
};
use crate::access_keys;
use crate::accounts::{self, Status};
use crate::authorities::{self, State};
use crate::rights;
use crate::tokens::{IssuedToken, TokenDraft, status};
use permguard_host::x509;

/// A workload's token: ten minutes, never past its attestation's `notAfter`.
pub const WORKLOAD_LIFETIME: u64 = 600;
/// A person's or the CLI's token, as today.
pub const DEFAULT_LIFETIME: u64 = 3_600;
/// The `token_type` of a token bound to a DPoP key (RFC 9449, section 5).
pub const DPOP: &str = "DPoP";
/// The `token_type` of a bearer token, or of one bound to a certificate (RFC 8705).
pub const BEARER: &str = "Bearer";

/// How a caller proved who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    ClientSecretBasic,
    ClientSecretPost,
    TlsClientAuth,
}

impl Method {
    /// The method as `permguard_attestation.method` names it (RFC 8705, RFC 6749).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::TlsClientAuth => "tls_client_auth",
        }
    }
}

/// Who the credential proved, in the token's transaction.
struct Proved {
    identifier: Identifier,
    method: Method,
    access_key: String,
    /// The authority that attested it, with what the chain proved; none for an access key.
    attested: Option<(authorities::Trusted, x509::Proved)>,
    /// The SPIFFE ID of an X.509-SVID, which `permguard_attestation.subject` names.
    subject: Option<String>,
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
    let destination = rights::plane_of(identifier.kind()).is_some()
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
            "the rights give no `{missing}` toward this destination"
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
            permguard_core::authz::SCOPE_TYPE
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
                "the rights give no `{}` on `{}` toward this destination",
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
        // An access key is proved before the row is taken: the hash is the slow part, and only a
        // caller naming a held key makes the endpoint spend it.
        let by_key = if request.client_secret.is_empty() {
            None
        } else {
            // Without a DPoP proof an access key's token is a bearer: under `regulated` every
            // token is bound, so it gets none without one (iteration 06, D17). The refusal names
            // the missing proof, which a client answers by binding a key of its own, before the
            // secret is read: it tells nothing of the key or its secret.
            if self.profile == AssuranceProfile::Regulated && request.dpop.is_none() {
                return Err(TokenRefusal::Dpop(
                    permguard_host::authz::dpop::Refusal::Invalid(
                        "under `regulated` an access key's token is bound to a key: send a DPoP \
                         proof to the token endpoint",
                    ),
                ));
            }
            if !access_keys::is_access_key(&request.client_id)
                || !access_keys::is_secret_key(&request.client_secret)
            {
                return Err(TokenRefusal::InvalidClient);
            }
            let (_, key) = self
                .accounts
                .by_access_key(&request.client_id)
                .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?
                .ok_or(TokenRefusal::InvalidClient)?;
            if !access_keys::verify(&request.client_secret, &key.secret_hash) {
                return Err(TokenRefusal::InvalidClient);
            }
            // Only a request that proved the key counts against it (BUG-0334).
            self.limiter
                .admit(&request.client_id, super::CLIENT_REQUESTS_PER_MINUTE, now)?;
            Some(if request.basic {
                Method::ClientSecretBasic
            } else {
                Method::ClientSecretPost
            })
        };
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
            .map(|proof| self.proved_key(proof, request, by_key.is_some(), now))
            .transpose()?;
        let issued = self
            .issuing
            .share(|| {
                let proved = match by_key {
                    Some(method) => self.proved_by_key(&request.client_id, method, now)?,
                    None => self.proved_by_certificate(request, now)?,
                };
                self.record_token(
                    &proved,
                    jkt.as_deref(),
                    &resource,
                    request,
                    requested_lifetime,
                    now,
                )
            })
            .map_err(TokenRefusal::Unavailable)??;
        let (token, tenant, proved_method, attested, subject) = issued;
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
            "status": {"status_list": {"idx": token.index, "uri": self.list_uri(&token.list_id)}},
        });
        let mut attestation = serde_json::json!({ "method": proved_method.as_str() });
        if let Some(authority) = &attested {
            attestation["authority"] = serde_json::json!(authority.id);
            attestation["owner"] = serde_json::json!(authority.owner);
        }
        if let Some(subject) = &subject {
            attestation["subject"] = serde_json::json!(subject);
        }
        claims[ATTESTATION] = attestation;
        if let Some(tenant) = tenant {
            claims[TENANT] = serde_json::to_value(tenant)
                .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        }
        // One confirmation: the key a DPoP proof proved (RFC 9449 §6), else the certificate that
        // proved the caller (RFC 8705 §3.1); never both.
        let token_type = match (&jkt, &token.certificate) {
            (Some(jkt), _) => {
                claims["cnf"] = serde_json::json!({ "jkt": jkt });
                DPOP
            }
            (None, Some(certificate)) => {
                claims["cnf"] = serde_json::json!({ "x5t#S256": certificate });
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
                authorization_details: token.details.clone(),
            },
            subject: token.subject.clone(),
            client_id: request.client_id.clone(),
            jti: token.jti_text(),
            expires_at: token.expires_at,
        })
    }

    /// The account holding `access_key`, read again in the token's transaction: no token for an
    /// account, a key or a tenant a change that has ended its tokens took away.
    fn proved_by_key(
        &self,
        access_key: &str,
        method: Method,
        now: u64,
    ) -> Result<Proved, TokenRefusal> {
        let (account, key) = self
            .accounts
            .by_access_key(access_key)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?
            .ok_or(TokenRefusal::InvalidClient)?;
        if account.status != Status::Active || !key.is_live(now) {
            return Err(TokenRefusal::InvalidClient);
        }
        let identifier = accounts::identifier_of(&self.own, account.tenant, &account.name)
            .map_err(TokenRefusal::Unavailable)?;
        Ok(Proved {
            identifier,
            method,
            access_key: key.access_key,
            attested: None,
            subject: None,
        })
    }

    /// Whether `identifier`, when it is a service account, is one of its tenant held `active`: an
    /// automated operator proves itself with a certificate or an SVID (D-962), and a suspended or
    /// deleted account gets no token whatever proves it, as with its access keys.
    fn account_stands(&self, identifier: &Identifier) -> Result<(), &'static str> {
        if identifier.principal() != Some(permguard_core::identifier::Principal::ServiceAccount) {
            return Ok(());
        }
        let (Some(tenant), Some(name)) = (identifier.tenant(), identifier.name()) else {
            return Err("a service account names its tenant and its name");
        };
        match self.accounts.get(tenant, name.as_str()) {
            Ok(Some(account)) if account.status == Status::Active => Ok(()),
            Ok(Some(_)) => Err("the service account is not active"),
            Ok(None) => Err("no such service account in its tenant"),
            Err(_) => Err("the service accounts could not be read"),
        }
    }

    /// The certificate chain the handshake proved, verified again in the token's transaction
    /// against the authorities read there: the one whose prefix is the longest for the identifier
    /// `client_id` names, `active`, its anchors and CRL in force. `invalid_client` otherwise,
    /// naming no authority.
    fn proved_by_certificate(
        &self,
        request: &TokenRequest,
        now: u64,
    ) -> Result<Proved, TokenRefusal> {
        let refuse = |why: &str| {
            tracing::info!(
                event.name = "authority.attestation_refused",
                component = crate::COMPONENT,
                reason = why,
                "an attestation was refused at the token endpoint"
            );
            TokenRefusal::InvalidClient
        };
        if request.client_id.trim().is_empty() {
            return Err(TokenRefusal::InvalidRequest(
                "`client_id` names the identifier the certificate attests (RFC 8705)".to_owned(),
            ));
        }
        if request
            .client_id
            .starts_with(permguard_host::spiffe::SCHEME)
        {
            return self.proved_by_svid(request, now);
        }
        let identifier = Identifier::parse(&request.client_id)
            .map_err(|_| refuse("client_id is no identifier"))?;
        if identifier.org() != self.own.org() || identifier.partition() != self.own.partition() {
            return Err(refuse("an identifier of another trust domain or partition"));
        }
        if identifier.kind() == Kind::AuthorityPlane
            && identifier.principal().is_some()
            && identifier.region() != self.own.region()
        {
            return Err(refuse("a principal of another Authority Plane"));
        }
        let held = self
            .authorities
            .matching(&authorities::terms_of(&identifier))
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        let (authority, _) =
            authorities::attesting(&held, &identifier).ok_or_else(|| refuse("no authority"))?;
        if authority.state != State::Active {
            return Err(refuse("the authority for its prefix is not active"));
        }
        if authority.format != authorities::X509 {
            return Err(refuse(
                "the authority for its prefix is a SPIFFE trust domain's: it attests SVIDs only",
            ));
        }
        if let Owner::Tenant(tenant) = authority.owner_ref()
            && !crate::key::Key::Identifier(identifier.clone()).within_tenant(&self.own, tenant)
        {
            return Err(refuse("a tenant's authority outside its tenant"));
        }
        let anchors = authority.roots_der().map_err(TokenRefusal::Unavailable)?;
        let crl = match (&authority.crl, authority.crl_pem()) {
            (None, _) => None,
            (Some(_), Some(pem)) => Some(x509::pem_crl(pem).map_err(TokenRefusal::Unavailable)?),
            // A CRL to fetch, which the fetcher has not read: no token under it.
            (Some(_), None) => return Err(refuse("the authority's CRL has not been read")),
        };
        let proved = x509::verify(&request.chain, &anchors, crl.as_deref(), now)
            .map_err(|refused| refuse(&refused.0))?;
        if proved.identifier != identifier {
            return Err(refuse("the URI SAN is not client_id"));
        }
        self.account_stands(&identifier).map_err(refuse)?;
        Ok(Proved {
            identifier,
            method: Method::TlsClientAuth,
            access_key: String::new(),
            attested: Some((authority.clone(), proved)),
            subject: None,
        })
    }

    /// The X.509-SVID the handshake proved, verified again in the token's transaction against the
    /// authorities read there (`req1-iam-community.md` Authority Plane and SPIFFE): `client_id` its
    /// SPIFFE ID; the chain verified only with the bundle of the trust domain in its SAN, held
    /// within `bundle.max_age`, or its fixed root; the SPIFFE ID mapped by exactly one rule of that
    /// authority to an identifier of this partition, a workload's, whose longest prefix is that
    /// authority's, `active`. Of the authorities of that trust domain, one owner's each, exactly
    /// one attests it; `invalid_client` otherwise, naming no authority and no owner.
    fn proved_by_svid(&self, request: &TokenRequest, now: u64) -> Result<Proved, TokenRefusal> {
        let refuse = |why: &str| {
            tracing::info!(
                event.name = "authority.attestation_refused",
                component = crate::COMPONENT,
                reason = why,
                "an attestation was refused at the token endpoint"
            );
            TokenRefusal::InvalidClient
        };
        let asked = permguard_host::spiffe::SpiffeId::parse(&request.client_id)
            .map_err(|_| refuse("client_id is no SPIFFE ID"))?;
        let held = self
            .authorities
            .all()
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        let mut attested = Vec::new();
        let mut last = "no authority of its trust domain";
        for authority in held.iter().filter(|authority| {
            authority.state == State::Active
                && authority
                    .spiffe
                    .as_ref()
                    .is_some_and(|spiffe| spiffe.trust_domain == asked.trust_domain())
        }) {
            let Some(spiffe) = &authority.spiffe else {
                continue;
            };
            if !authority.material_in_force(now) {
                last = "the bundle of its trust domain is past its max_age, or not read yet";
                continue;
            }
            let roots = authority.roots_der().map_err(TokenRefusal::Unavailable)?;
            let svid = match x509::verify_svid(&request.chain, &roots, now) {
                Ok(svid) => svid,
                Err(_) => {
                    last = "it chains to no root of the bundle of its trust domain";
                    continue;
                }
            };
            if svid.spiffe_id != asked {
                return Err(refuse("the URI SAN is not client_id"));
            }
            let Ok(identifier) = permguard_host::spiffe::map(&spiffe.map, &asked) else {
                last = "no rule, or two, map its SPIFFE ID";
                continue;
            };
            if identifier.org() != self.own.org() || identifier.partition() != self.own.partition()
            {
                last = "it maps to an identifier of another trust domain or partition";
                continue;
            }
            // A workload, or the service account an automated operator is (D-962): never a person.
            if identifier.principal().is_some_and(|principal| {
                principal != permguard_core::identifier::Principal::ServiceAccount
            }) {
                last = "SPIFFE attests workloads and service accounts, never a person";
                continue;
            }
            if let Err(why) = self.account_stands(&identifier) {
                last = why;
                continue;
            }
            let longest = authorities::attesting(&held, &identifier).is_some_and(|(by, _)| {
                crate::state::Item::key(by) == crate::state::Item::key(authority)
            });
            if !longest {
                last = "the identifier it maps to is not under that authority's longest prefix";
                continue;
            }
            if let Owner::Tenant(tenant) = authority.owner_ref()
                && !crate::key::Key::Identifier(identifier.clone()).within_tenant(&self.own, tenant)
            {
                last = "a tenant's authority outside its tenant";
                continue;
            }
            let proved = svid.proved(identifier.clone());
            attested.push((authority, identifier, proved));
        }
        let mut attested = attested.into_iter();
        let (Some((authority, identifier, proved)), None) = (attested.next(), attested.next())
        else {
            return Err(refuse(last));
        };
        Ok(Proved {
            identifier,
            method: Method::TlsClientAuth,
            access_key: String::new(),
            attested: Some((authority.clone(), proved)),
            subject: Some(asked.to_string()),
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

    /// Steps 5 to 8 and the record, in the token's transaction.
    #[allow(clippy::type_complexity)]
    fn record_token(
        &self,
        proved: &Proved,
        jkt: Option<&str>,
        resource: &Identifier,
        request: &TokenRequest,
        requested_lifetime: Option<u64>,
        now: u64,
    ) -> Result<
        (
            IssuedToken,
            Option<TenantClaim>,
            Method,
            Option<authorities::Trusted>,
            Option<String>,
        ),
        TokenRefusal,
    > {
        let identifier = &proved.identifier;
        // A Host revoked, and a key denied, get no token, whatever certificate or proof carries
        // them (Revocation).
        let keys: Vec<&str> = proved
            .attested
            .as_ref()
            .and_then(|(_, chain)| chain.key.as_deref())
            .into_iter()
            .chain(jkt)
            .collect();
        if self
            .barred(identifier, &keys)
            .map_err(TokenRefusal::Unavailable)?
        {
            tracing::info!(
                event.name = "authority.attestation_refused",
                component = crate::COMPONENT,
                reason = "a Host revoked, or a key denied",
                "a revoked credential was refused at the token endpoint"
            );
            return Err(TokenRefusal::InvalidClient);
        }
        let tenant = match identifier.tenant() {
            None => None,
            Some(tenant) => {
                let entry = self.directory.tenant(tenant).ok_or_else(|| {
                    TokenRefusal::TenantUnknown(format!("`{tenant}` is no tenant"))
                })?;
                // Community's directory holds every tenant active; a directory Enterprise composes
                // suspends one, and no token is issued for its principals (Extension points for
                // Enterprise, `TenantDirectory`, Suspension).
                if entry.state != TenantState::Active {
                    return Err(TokenRefusal::TenantFenced);
                }
                Some(TenantClaim {
                    id: tenant,
                    r#type: entry.tenant_type,
                })
            }
        };
        let entry = self
            .rights
            .applying(identifier)
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?
            .ok_or_else(|| {
                TokenRefusal::InvalidTarget(format!("no rights entry for {identifier}"))
            })?;
        // A tenant's identifiers take their rights only from entries under its own branch.
        if let Some(claim) = tenant
            && entry.owner() != Some(claim.id)
        {
            return Err(TokenRefusal::TenantForbidden(format!(
                "the entry {} that applies to {identifier} lies outside its tenant",
                entry.identifier
            )));
        }
        let grant = entry.destination(resource).ok_or_else(|| {
            TokenRefusal::InvalidTarget(format!("not a destination of {identifier}"))
        })?;
        // In `production` no access key holds a privileged operation, through any role, `admin`
        // included (Configure): its token carries what is left.
        let access_key = proved.attested.is_none();
        let keyless = access_key
            && self
                .profile
                .at_least(permguard_core::assurance::AssuranceProfile::Production);
        let granted = rights::effective(&grant.scopes, resource.kind(), |_, operation| {
            !(keyless && rights::check::privileged(operation))
        });
        let details = asked(
            granted,
            request.scope.as_deref(),
            request.authorization_details.as_deref(),
        )?;
        if details.is_empty() {
            return Err(TokenRefusal::InvalidScope(
                "the rights give nothing toward this destination: a token would allow nothing"
                    .to_owned(),
            ));
        }
        if let Some(claim) = tenant {
            self.within_tenant(claim, &details)?;
        }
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
        let workload = proved.access_key.is_empty()
            && !(identifier.kind() == Kind::AuthorityPlane && identifier.principal().is_some());
        let mut lifetime = requested_lifetime.unwrap_or(if workload {
            WORKLOAD_LIFETIME
        } else {
            DEFAULT_LIFETIME
        });
        if workload || shared_write {
            lifetime = lifetime.min(WORKLOAD_LIFETIME);
        }
        let mut expires_at = now.saturating_add(lifetime);
        if let Some((_, chain)) = &proved.attested {
            expires_at = expires_at.min(chain.not_after);
        }
        if proved.attested.is_none() {
            // An access key that expires bounds its tokens.
            let (_, key) = self
                .accounts
                .by_access_key(&proved.access_key)
                .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?
                .ok_or(TokenRefusal::InvalidClient)?;
            if let Some(end) = key.expires_at {
                expires_at = expires_at.min(end);
            }
        }
        if expires_at <= now {
            return Err(TokenRefusal::InvalidClient);
        }
        let (authority, chain) = match &proved.attested {
            Some((authority, chain)) => (Some(authority.clone()), Some(chain)),
            None => (None, None),
        };
        let token = self
            .registry
            .issue(
                TokenDraft {
                    subject: identifier.to_string(),
                    access_key: proved.access_key.clone(),
                    audience: resource.to_string(),
                    details,
                    authority: authority.as_ref().map(crate::state::Item::key),
                    anchor: chain.map(|chain| chain.anchor.clone()),
                    certificate: chain.map(|chain| chain.certificate.clone()),
                    // The key's thumbprint whichever confirmation the token carries: a revocation
                    // of the key reaches it in both profiles.
                    key: jkt
                        .map(str::to_owned)
                        .or_else(|| chain.and_then(|chain| chain.key.clone())),
                    serial: chain.map(|chain| chain.serial.clone()),
                    spiffe_id: proved.subject.clone(),
                    expires_at,
                },
                now,
            )
            .map_err(|error| TokenRefusal::Unavailable(error.to_string()))?;
        Ok((
            token,
            tenant,
            proved.method,
            authority,
            proved.subject.clone(),
        ))
    }

    /// Tenant containment at `/token` (Authority Plane, Important): every element of a token of a
    /// tenant's principal or application is admitted by the role policy and lies inside its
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
                        "`{operation}` on `{}` is not a role the tenant `{}` may hold",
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
            "type": permguard_core::authz::SCOPE_TYPE,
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
            serde_json::json!([{ "type": permguard_core::authz::SCOPE_TYPE, "selector": "plane/data/*", "actions": ["catalog.read"] }]),
            serde_json::json!([{ "type": permguard_core::authz::SCOPE_TYPE, "selector": ZONE, "actions": ["policy.push"] }]),
            serde_json::json!([{ "type": permguard_core::authz::SCOPE_TYPE, "selector": ZONE, "actions": ["catalog.read"], "role": "x" }]),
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
