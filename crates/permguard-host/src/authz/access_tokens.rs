// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The access token verifier (`req1-iam-community.md` What a Plane checks): the Authority Plane's
//! `at+jwt` checked with nothing but what the Host holds, in order, the first failing step
//! answering.
//!
//! | #   | Check                                                                                    |
//! | --- | ---------------------------------------------------------------------------------------- |
//! | 1   | a compact JWS of at most 8 KiB, strictly decoded                                         |
//! | 2   | `typ` `at+jwt`; `alg` the suite of `kid`; `kid` in the held `authority.tokens` set       |
//! | 3   | the signature verifies                                                                   |
//! | 4   | `iss` the issuer; `aud` an identifier the listener answers as; `sub` an identifier;      |
//! |     | `permguard_crit` names only claims the token holds and the Plane enforces;               |
//! |     | `authorization_details` read one element at a time; `permguard_tenant` the tenant of `sub` |
//! | 5   | `nbf` and `iat` not in the future, `exp` not passed, within 60 s of skew                 |
//! | 6   | `status` present; the held list current; the index in range and `VALID`; the list's age  |
//! |     | within `revocation.max_staleness`, else the Plane degraded                               |
//! | 7   | `cnf` present and proved as the listener proves keys (Accept or refuse): `x5t#S256` by   |
//! |     | the certificate on mTLS, `jkt` by a DPoP proof on TLS ([`super::dpop`]); none, refused   |
//!
//! What the token allows, one element's operation and selector against the route's resource, the
//! resource inside the token's tenant, is the authorization's: the verified token becomes an actor
//! carrying its grant.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_authority_contract::claims::{CRIT, CritError, SCOPE_TYPE, TENANT, check_crit};
use permguard_core::authz::{
    AuthorizationDetail, Confirmation, ListenerProfile, MAX_TOKEN_SCOPES, Principal, TenantClaim,
    TokenGrant, TokenScheme,
};
use permguard_core::identifier::PermguardId;

use super::dpop;
use super::status_lists::{HeldList, HeldLists, PinnedKey};

/// The most bytes an access token takes, checked before it is split.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// The clock skew a token's times are judged within.
pub const CLOCK_SKEW: u64 = 60;
/// A list's status for a token that may be used.
const VALID: u8 = 0;

/// What a Host trusts tokens from: the one Authority Plane of its cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The Authority Plane's issuer URL, as `iss` names it.
    pub issuer: String,
    /// The Authority Plane's identifier: what every subject it vouches for is stored beside, so a
    /// principal is (`…/authority-plane`, `sub`) and a new URL changes none
    /// (`req1-iam-community.md` Every caller has an identifier).
    pub authority: permguard_core::identifier::PermguardId,
    /// The held `authority.tokens` set: the current keys, and those retiring while they overlap.
    pub keys: Vec<PinnedKey>,
    /// The `regulated` profile: a Plane whose status lists are older than `max_staleness` refuses
    /// decisions too.
    pub regulated: bool,
    /// `revocation.max_staleness`, in seconds: past it a held list's age runs the Plane degraded.
    pub max_staleness: u64,
}

/// The listener a token came on: how it proves a caller's key, the certificate the connection
/// showed, the identifiers it answers as, and how the request carried its token.
#[derive(Debug, Clone, Copy)]
pub struct Listener<'a> {
    pub profile: ListenerProfile,
    /// The `x5t#S256` thumbprint of the certificate the connection presented ([`thumbprint_of`]).
    pub certificate: Option<&'a str>,
    /// What a token's `aud` must be one of.
    pub audiences: &'a [PermguardId],
    /// The scheme of the `Authorization` header: `Bearer`, or `DPoP` for a `jkt` token.
    pub scheme: TokenScheme,
    /// The DPoP proof the request presented, with what it must sign.
    pub proof: Option<Proving<'a>>,
}

/// A DPoP proof a request presented, the request it signs and the replica that judges its nonce
/// and `jti`.
#[derive(Debug, Clone, Copy)]
pub struct Proving<'a> {
    pub proof: &'a str,
    /// The request's method; none when the transport could not say it.
    pub method: Option<&'a str>,
    /// The listener's `public_url` joined to the request's path ([`dpop::url_of`]); none when the
    /// listener has no public URL or the transport could not say the path.
    pub url: Option<&'a str>,
    pub replica: &'a dpop::Replica,
}

/// The `x5t#S256` thumbprint of the certificate `peer` presented (RFC 8705 §3.1): the SHA-256 of
/// its DER, in unpadded base64url. Only the certificate the TLS handshake verified is a peer: one a
/// proxy asserted in a header never reaches here.
pub fn thumbprint_of(peer: &permguard_core::PeerIdentity) -> Option<String> {
    let hex = peer.fingerprint();
    if hex.len() != 64 {
        return None;
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// Where a token's status is read: the lists the Host holds, by issuer and `uri`.
pub trait StatusLists: Send + Sync {
    fn list(&self, issuer: &str, uri: &str) -> Option<Arc<HeldList>>;
}

impl StatusLists for HeldLists {
    fn list(&self, issuer: &str, uri: &str) -> Option<Arc<HeldList>> {
        self.get(issuer, uri)
    }
}

/// Where a token's standing is read again after it was verified: what an approval of a plan is
/// judged by when the plan runs (BUG-0099).
pub trait TokenStanding: Send + Sync {
    /// Whether the token at `index` of the list `uri` is still `VALID` at `now`: `Some(false)`
    /// once revoked, `None` while the list is not held or has expired, which a
    /// caller must read as not standing.
    fn standing(&self, uri: &str, index: u64, now: u64) -> Option<bool>;

    /// Whether the list `uri` held at `now` is older than `revocation.max_staleness`: the Plane
    /// then serves `decision.evaluate` alone, and a long session is refused at its next renewal.
    fn degraded(&self, _uri: &str, _now: u64) -> bool {
        false
    }
}

/// The standing of the token at `index` of `list`, held for `issuer`, at `now`.
pub fn standing_in(list: Option<&HeldList>, index: u64, now: u64) -> Option<bool> {
    let list = list?;
    if list.exp <= now {
        return None;
    }
    let entry = usize::try_from(index)
        .ok()
        .and_then(|index| list.list.get(index).ok())?;
    Some(entry == VALID)
}

/// Why a token was refused: `401 invalid_token` to the caller, which learns nothing more, or `503`
/// when the Plane itself is at fault ([`NO_KEY_SET`], [`LIST_EXPIRED`], [`LIST_STALE`]);
/// the step is for the log and the metric. A DPoP proof refused carries its own code, which the
/// caller is answered with its challenge ([`dpop::Refusal::code`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub step: u8,
    pub reason: &'static str,
    pub code: Option<&'static str>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "step {}: {}", self.step, self.reason)
    }
}

fn refused(step: u8, reason: &'static str) -> Refused {
    Refused {
        step,
        reason,
        code: None,
    }
}

/// A token refused at step 7 because its DPoP proof was.
fn refused_proof(refusal: dpop::Refusal) -> Refused {
    Refused {
        step: 7,
        reason: refusal.sentence(),
        code: Some(refusal.code()),
    }
}

/// What a verified token says of its subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub subject: Principal,
    /// `client_id`, the identifier of the workload it was obtained by.
    pub client_id: String,
    pub grant: TokenGrant,
}

/// Whether `token` reads as a compact JWS whose header says `at+jwt`.
pub fn is_access_token(token: &str) -> bool {
    token.len() <= MAX_TOKEN_BYTES
        && token
            .split('.')
            .next()
            .and_then(|header| URL_SAFE_NO_PAD.decode(header).ok())
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|header| header.get("typ")?.as_str().map(str::to_owned))
            .is_some_and(|typ| typ == permguard_core::domains::jwt::ACCESS_TOKEN)
}

/// The claims a token carries, read without verifying anything: what a client shows of the token
/// it holds, never what a Plane decides by. `None` for anything that is not a compact JWS of at
/// most [`MAX_TOKEN_BYTES`] whose payload is an object.
pub fn claims_of(token: &str) -> Option<serde_json::Value> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let payload = token.trim().split('.').nth(1)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims.is_object().then_some(claims)
}

/// The `kid` a token's header names, read without verifying anything: what tells a Host that the
/// Authority Plane rotated to a key it does not hold yet.
pub fn key_id_of(token: &str) -> Option<String> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let header = token.split('.').next()?;
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    header.get("kid")?.as_str().map(str::to_owned)
}

/// The status list `uri` a token names, read without verifying: what a token refused for a list
/// this Host does not hold yet asks to be fetched (BUG-0336). Only asked of a token whose
/// signature already verified, so what it names is the issuer's.
pub fn status_list_uri_of(token: &str) -> Option<String> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let payload = token.split('.').nth(1)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims
        .get("status")?
        .get("status_list")?
        .get("uri")?
        .as_str()
        .map(str::to_owned)
}

/// Why step 6 refuses a token whose list this Host holds none of: not yet fetched.
pub const LIST_NOT_HELD: &str = "no list of that issuer and uri is held";
/// A refusal at step 2 for a key the held set lacks.
pub const KEY_NOT_HELD: &str = "its key is not in the held authority.tokens set";
/// The reason of a token whose list is held but past its `exp`: the Plane's fault, not the token's.
pub const LIST_EXPIRED: &str = "the held list has expired";
/// The reason of a token refused while the Plane holds no key set: the Plane's fault too.
pub const NO_KEY_SET: &str = "no key set of the Authority Plane is held yet";
/// The reason of every token refused under `regulated` while the held list is older than
/// `revocation.max_staleness`: the Plane's fault too, never the token's.
pub const LIST_STALE: &str = "the held list is older than revocation.max_staleness";

/// The longest text of a token's claim a log line carries.
const LOGGED_CLAIM: usize = 128;

/// What a token says of itself, read without verifying, for a log line: never the token, never its
/// signature. Each value is cut to [`LOGGED_CLAIM`] characters: a token refused may be anybody's.
struct Said {
    kid: String,
    iss: String,
    sub: String,
    client_id: String,
    jti: String,
    exp: Option<u64>,
}

fn said_of(token: &str) -> Said {
    let decode = |part: Option<&str>| -> serde_json::Value {
        part.filter(|_| token.len() <= MAX_TOKEN_BYTES)
            .and_then(|part| URL_SAFE_NO_PAD.decode(part).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(serde_json::Value::Null)
    };
    let mut parts = token.split('.');
    let header = decode(parts.next());
    let claims = decode(parts.next());
    let text = |value: &serde_json::Value, name: &str| -> String {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(LOGGED_CLAIM)
            .collect()
    };
    Said {
        kid: text(&header, "kid"),
        iss: text(&claims, "iss"),
        sub: text(&claims, "sub"),
        client_id: text(&claims, "client_id"),
        jti: text(&claims, "jti"),
        exp: claims.get("exp").and_then(serde_json::Value::as_u64),
    }
}

/// Reads `authorization_details` (RFC 9396) one element at a time, at most [`MAX_TOKEN_SCOPES`]:
/// an element of the scope type holds exactly `type`, `selector` and `actions`, and any other field,
/// a selector that does not read or no action refuses the token; an element of another `type`
/// grants nothing and is left out. An operation outside the registry is kept: it matches no route,
/// so it allows nothing.
pub fn details_of(
    value: Option<&serde_json::Value>,
) -> Result<Vec<AuthorizationDetail>, &'static str> {
    let entries = value
        .and_then(serde_json::Value::as_array)
        .ok_or("it carries no authorization_details")?;
    if entries.is_empty() || entries.len() > MAX_TOKEN_SCOPES {
        return Err("its authorization_details hold no element, or more than a token carries");
    }
    let mut details = Vec::new();
    for entry in entries {
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or("an element of its authorization_details names no type")?;
        if kind != SCOPE_TYPE {
            continue;
        }
        details.push(
            serde_json::from_value::<AuthorizationDetail>(entry.clone())
                .map_err(|_| "an element of the scope type that does not read as one")?,
        );
    }
    Ok(details)
}

/// Reads the token's `permguard_crit`: absent, or an array of strings, each the name of a claim the
/// token holds and this Plane enforces (`req1-iam-community.md` Tenants). A Plane that does not know
/// a claim named there refuses the token.
fn critical(claims: &serde_json::Value) -> Result<(), CritError> {
    let Some(crit) = claims.get(CRIT) else {
        return Ok(());
    };
    let names = crit
        .as_array()
        .ok_or(CritError::Form)?
        .iter()
        .map(serde_json::Value::as_str)
        .collect::<Option<Vec<&str>>>()
        .ok_or(CritError::Form)?;
    check_crit(&names, |name| claims.get(name).is_some())
}

/// Reads `permguard_tenant` against `subject` (`req1-iam-community.md` What a Plane checks, step
/// 7): required, naming the tenant of `sub` and a type, `administration` or `application`, for an
/// `identity`, a `workload` or an `application` of an identity pool; refused on the token of a Host
/// or a Plane, which is decided by its elements alone; any other `sub` refuses the token
/// ([`TenantClaim::check`]). A member the Plane does not know inside the claim is ignored.
pub fn tenant_of(
    claims: &serde_json::Value,
    subject: &PermguardId,
) -> Result<Option<TenantClaim>, &'static str> {
    let Some(claim) = claims.get(TENANT) else {
        return TenantClaim::check(subject, None);
    };
    if TenantClaim::required_for(subject)?.is_none() {
        return Err("permguard_tenant on the token of a Host or a Plane");
    }
    let claim = serde_json::from_value::<TenantClaim>(claim.clone())
        .map_err(|_| "its permguard_tenant does not read")?;
    TenantClaim::check(subject, Some(claim))
}

/// The confirmation `cnf` holds: exactly one member, `x5t#S256` or `jkt`, a string. A token
/// without `cnf` is never issued, and refused (Accept or refuse).
fn confirmation_of(claims: &serde_json::Value) -> Result<Confirmation, &'static str> {
    let Some(cnf) = claims.get("cnf") else {
        return Err("no cnf: a token is bound to a key");
    };
    let members = cnf
        .as_object()
        .filter(|members| members.len() == 1)
        .ok_or("a cnf of other than one confirmation")?;
    let text = |name: &str| members.get(name).and_then(serde_json::Value::as_str);
    match (text("x5t#S256"), text("jkt")) {
        (Some(thumbprint), _) => Ok(Confirmation::Certificate(thumbprint.to_owned())),
        (_, Some(thumbprint)) => Ok(Confirmation::Key(thumbprint.to_owned())),
        _ => Err("a cnf that is neither x5t#S256 nor jkt"),
    }
}

/// Whether the listener `on` proves the key `confirmation` names (`req1-iam-community.md` Accept or
/// refuse): the listener decides, never the token, and a token has one profile: `x5t#S256` only on
/// mTLS, as `Bearer`, with that certificate; `jkt` only on TLS, as `DPoP`, with a proof of that key
/// for this request ([`dpop::Replica::check`]), its `jti` spent against `principal`'s share at
/// `now`.
fn proved(
    confirmation: &Confirmation,
    on: &Listener<'_>,
    token: &str,
    principal: &str,
    now: u64,
) -> Result<(), Refused> {
    let refuse = |reason| Err(refused(7, reason));
    // A DPoP proof, or the `DPoP` scheme, goes with a `jkt` token alone: a certificate-bound
    // token is never sent as `DPoP`.
    if !matches!(confirmation, Confirmation::Key(_))
        && (on.scheme == TokenScheme::Dpop || on.proof.is_some())
    {
        return refuse("a token not bound by DPoP, sent as DPoP");
    }
    match (confirmation, on.profile) {
        (Confirmation::Certificate(bound), ListenerProfile::Credential) => match on.certificate {
            Some(presented) if presented == bound => Ok(()),
            Some(_) => refuse("bound to another certificate"),
            None => refuse("bound to a certificate the connection does not present"),
        },
        (Confirmation::Certificate(_), ListenerProfile::Tls) => {
            refuse("bound to a certificate, on a listener that proves keys by DPoP")
        }
        (Confirmation::Key(_), ListenerProfile::Credential) => {
            refuse("bound to a key by DPoP, on a listener that proves keys by certificate")
        }
        (Confirmation::Key(_), ListenerProfile::Tls) if on.scheme != TokenScheme::Dpop => {
            refuse("a DPoP token sent as Bearer")
        }
        (Confirmation::Key(jkt), ListenerProfile::Tls) => {
            let Some(proving) = on.proof else {
                return Err(refused_proof(dpop::Refusal::Invalid(
                    "a DPoP token without its DPoP proof",
                )));
            };
            let (Some(method), Some(url)) = (proving.method, proving.url) else {
                return Err(refused_proof(dpop::Refusal::Invalid(
                    "this listener cannot say which URL a proof must name: set its public_url",
                )));
            };
            proving
                .replica
                .check(
                    proving.proof,
                    &dpop::Expected {
                        method,
                        url,
                        access_token: Some(token),
                        jkt: Some(jkt),
                        principal,
                    },
                    now,
                )
                .map(|_| ())
                .map_err(refused_proof)
        }
    }
}

/// Verifies `token` in the order of What a Plane checks, under `anchor`, its status read from
/// `lists`, as it came on the listener `on`.
pub fn verify(
    token: &str,
    anchor: &Anchor,
    lists: &dyn StatusLists,
    now: u64,
    on: &Listener<'_>,
) -> Result<Verified, Refused> {
    // 1. Shape and size.
    if token.len() > MAX_TOKEN_BYTES {
        return Err(refused(1, "larger than an access token may be"));
    }
    let mut parts = token.split('.');
    let (Some(protected), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(refused(1, "not a compact JWS"));
    };
    let decode = |part: &str| -> Option<serde_json::Value> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let header = decode(protected).ok_or_else(|| refused(1, "the header does not read"))?;
    let claims = decode(payload).ok_or_else(|| refused(1, "the claims do not read"))?;
    if !claims.is_object() {
        return Err(refused(1, "the claims are not an object"));
    }
    let text = |value: &serde_json::Value, name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    // 2. Type and key.
    if text(&header, "typ").as_deref() != Some(permguard_core::domains::jwt::ACCESS_TOKEN) {
        return Err(refused(2, "not an at+jwt"));
    }
    let (alg, kid) = (text(&header, "alg"), text(&header, "kid"));
    let key = anchor
        .keys
        .iter()
        .find(|key| {
            Some(key.kid.as_str()) == kid.as_deref() && Some(key.algorithm) == alg.as_deref()
        })
        .ok_or_else(|| refused(2, KEY_NOT_HELD))?;
    // 3. The signature.
    let algorithm: &dyn ring::signature::VerificationAlgorithm = match key.algorithm {
        "EdDSA" => &ring::signature::ED25519,
        "ES256" => &ring::signature::ECDSA_P256_SHA256_FIXED,
        _ => return Err(refused(2, "an algorithm the set does not sign with")),
    };
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| refused(3, "the signature does not read"))?;
    ring::signature::UnparsedPublicKey::new(algorithm, &key.public_key)
        .verify(format!("{protected}.{payload}").as_bytes(), &signature)
        .map_err(|_| refused(3, "the signature does not verify"))?;
    // 4. Issuer, audience, subject, critical claims, elements and tenant.
    if text(&claims, "iss").as_deref() != Some(anchor.issuer.as_str()) {
        return Err(refused(4, "another issuer"));
    }
    // One destination, the identifier this listener answers as (RFC 8707): a token received is
    // never replayed elsewhere.
    let audience = match claims.get("aud") {
        Some(serde_json::Value::String(one)) => Some(one.as_str()),
        Some(serde_json::Value::Array(many)) if many.len() == 1 => many[0].as_str(),
        _ => None,
    }
    .and_then(|aud| PermguardId::parse(aud).ok())
    .ok_or_else(|| refused(4, "no identifier as its audience"))?;
    if !on.audiences.contains(&audience) {
        return Err(refused(4, "an audience this listener does not answer as"));
    }
    // Every caller has an identifier: any other subject, today's `sa:` included, is never issued.
    let subject = text(&claims, "sub")
        .and_then(|sub| PermguardId::parse(&sub).ok())
        .ok_or_else(|| refused(4, "no identifier as its subject"))?;
    critical(&claims).map_err(|error| refused(4, error.sentence()))?;
    let details =
        details_of(claims.get(permguard_authority_contract::claims::AUTHORIZATION_DETAILS))
            .map_err(|why| refused(4, why))?;
    let tenant = tenant_of(&claims, &subject).map_err(|why| refused(4, why))?;
    // 5. Time, each claim an integer when present.
    let number = |name: &str| -> Result<Option<u64>, Refused> {
        match claims.get(name) {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| refused(5, "a time that is not a number of seconds")),
        }
    };
    let (Some(iat), Some(exp)) = (number("iat")?, number("exp")?) else {
        return Err(refused(5, "no iat or exp"));
    };
    let nbf = number("nbf")?.unwrap_or(iat);
    let ahead = now.saturating_add(CLOCK_SKEW);
    if nbf > ahead || iat > ahead {
        return Err(refused(5, "not valid yet"));
    }
    if exp.saturating_add(CLOCK_SKEW) <= now {
        return Err(refused(5, "expired"));
    }
    // 6. Status, from the list the issuer signed for its uri, and how old that list is.
    let status = claims
        .get("status")
        .and_then(|status| status.get("status_list"))
        .ok_or_else(|| refused(6, "no status"))?;
    let (Some(uri), Some(index)) = (
        status.get("uri").and_then(serde_json::Value::as_str),
        status.get("idx").and_then(serde_json::Value::as_u64),
    ) else {
        return Err(refused(6, "the status names no list or index"));
    };
    let list = lists
        .list(&anchor.issuer, uri)
        .ok_or_else(|| refused(6, LIST_NOT_HELD))?;
    if list.exp <= now {
        return Err(refused(6, LIST_EXPIRED));
    }
    let entry = usize::try_from(index)
        .ok()
        .and_then(|index| list.list.get(index).ok())
        .ok_or_else(|| refused(6, "the index is out of the list's range"))?;
    // `VALID` alone stands: a value the Authority Plane never writes is refused with `INVALID`.
    if entry != VALID {
        return Err(refused(6, "revoked"));
    }
    // Past `revocation.max_staleness` the Plane runs degraded: `decision.evaluate` alone, and
    // nothing under `regulated` (When the Authority Plane is unreachable).
    let degraded = now.saturating_sub(list.iat) > anchor.max_staleness;
    if degraded && anchor.regulated {
        return Err(refused(6, LIST_STALE));
    }
    // 7. The key the token is bound to, proved as the listener proves keys: a copied token is
    // worth nothing without it. A DPoP proof spends its principal's share of the `jti` cache only
    // once everything else of its token verified.
    let confirmation = confirmation_of(&claims).map_err(|why| refused(7, why))?;
    let principal = format!("{} {subject}", anchor.authority);
    proved(&confirmation, on, token, &principal, now)?;
    Ok(Verified {
        subject: Principal::identified(anchor.authority.to_string(), subject),
        client_id: text(&claims, "client_id").unwrap_or_default(),
        grant: TokenGrant {
            details,
            tenant,
            audience: audience.to_string(),
            confirmation,
            expires_at: exp,
            degraded,
            jti: text(&claims, "jti").unwrap_or_default(),
            list_uri: uri.to_owned(),
            list_iat: list.iat,
            list_digest: list.digest,
            list_index: index,
        },
    })
}

/// What a Host trusts access tokens from and reads their status in.
pub trait Trust: Send + Sync {
    /// The anchor in force now; none while no key set is held, every token then refused.
    fn anchor(&self) -> Option<Anchor>;
    /// The lists the status is read from.
    fn lists(&self) -> &dyn StatusLists;
    /// A token named a key the held set lacks: the Authority Plane may have rotated, so the set is
    /// fetched again, at most once a minute for one key (`2-security/8` Keys and lists on a
    /// Plane). Answers whether that fetch is still to come: the token is then not judged yet
    /// (BUG-0451).
    fn unknown_key(&self, _kid: &str) -> bool {
        false
    }
    /// A token named a status list none of which is held: the issuer may have opened it since the
    /// last fetch, so the lists are fetched again at once, at most once per `uri` in a while
    /// (BUG-0336).
    fn unknown_list(&self, _uri: &str) {}
}

/// The Host's authenticator: a bearer is an access token of the Authority Plane, verified here,
/// the request acting within its grant, `401` when it fails, never handed on; a request without
/// one is the inner authenticator's, which knows the bootstrap certificate. A `DPoP` token's proof
/// is judged by this replica's DPoP state, one for the process.
pub struct TokenAuthenticator {
    pub trust: Arc<dyn Trust>,
    pub inner: Arc<dyn permguard_core::authz::Authenticator>,
    pub time: Arc<crate::time::TimeGuard>,
    pub dpop: Arc<dpop::Replica>,
}

impl permguard_core::authz::Authenticator for TokenAuthenticator {
    fn verifies_bearer_tokens(&self) -> bool {
        true
    }

    fn dpop_nonce(&self) -> Option<String> {
        self.dpop.nonce(self.time.now_secs())
    }

    fn authenticate(
        &self,
        presented: &permguard_core::authz::Presented<'_>,
    ) -> Result<permguard_core::authz::Actor, permguard_core::AccessDenial> {
        let Some(token) = presented.bearer else {
            return self.inner.authenticate(presented);
        };
        let mut key_fetched = false;
        let certificate = presented.peer.and_then(thumbprint_of);
        let url = presented
            .public_url
            .zip(presented.request)
            .map(|(public_url, request)| dpop::url_of(public_url, request.path));
        let on = Listener {
            profile: presented.profile,
            certificate: certificate.as_deref(),
            audiences: presented.audiences,
            scheme: presented.scheme,
            proof: presented.dpop.map(|proof| Proving {
                proof,
                method: presented.request.map(|request| request.method),
                url: url.as_deref(),
                replica: &self.dpop,
            }),
        };
        let outcome = match self.trust.anchor() {
            Some(anchor) => verify(
                token,
                &anchor,
                self.trust.lists(),
                self.time.now_secs(),
                &on,
            )
            .inspect_err(|refused| {
                if refused.step == 2
                    && refused.reason == KEY_NOT_HELD
                    && let Some(kid) = key_id_of(token)
                {
                    key_fetched = self.trust.unknown_key(&kid);
                }
                if refused.step == 6
                    && refused.reason == LIST_NOT_HELD
                    && let Some(uri) = status_list_uri_of(token)
                {
                    self.trust.unknown_list(&uri);
                }
            }),
            None => Err(refused(2, NO_KEY_SET)),
        };
        match outcome {
            Ok(verified) => Ok(permguard_core::authz::Actor::Authenticated(
                permguard_core::authz::ActorContext::of_token(verified.subject, verified.grant),
            )),
            // A list the issuer opened since the last fetch: not judged yet, never `401`; the
            // boundary asks again while the list is fetched (BUG-0336).
            Err(refused) if refused.step == 6 && refused.reason == LIST_NOT_HELD => {
                tracing::debug!(
                    event.name = "authz.token_pending",
                    component = "host",
                    list = status_list_uri_of(token).as_deref().unwrap_or(""),
                    "an access token names a status list not held yet: it is fetched"
                );
                Err(permguard_core::AccessDenial::pending(
                    "the access token names a status list this Host is fetching: retry in a moment",
                ))
            }
            // A key the Authority Plane signs with since the last fetch, after a rotation that
            // revoked the active key: not judged until the key set is fetched again, never `401`
            // (BUG-0451). A key still missing from the set fetched since is refused below.
            Err(refused) if refused.step == 2 && key_fetched => {
                tracing::debug!(
                    event.name = "authz.token_pending",
                    component = "host",
                    kid = key_id_of(token).as_deref().unwrap_or(""),
                    "an access token names a key not held yet: the key set is fetched"
                );
                Err(permguard_core::AccessDenial::pending(
                    "the access token names a key this Host is fetching: retry in a moment",
                ))
            }
            // The Plane's own fault, no key set held or its list expired: the token is not judged,
            // and never answered `401`, which would have its client drop a good token and ask the
            // token endpoint again for nothing (`2-security/8` Verifying a token).
            Err(refused)
                if refused.reason == NO_KEY_SET
                    || refused.reason == LIST_EXPIRED
                    || refused.reason == LIST_STALE =>
            {
                tracing::warn!(
                    event.name = "authz.token_pending",
                    component = "host",
                    step = refused.step,
                    reason = refused.reason,
                    "an access token cannot be judged: this Host's key set or status list is not current"
                );
                Err(permguard_core::AccessDenial::pending(
                    "this Host cannot judge access tokens now: retry in a moment",
                ))
            }
            // A DPoP proof refused: its own code and challenge, the nonce given beside it.
            Err(Refused {
                code: Some(code),
                reason,
                ..
            }) => {
                tracing::info!(
                    event.name = "authz.dpop_refused",
                    component = "host",
                    error.code = code,
                    reason,
                    "a DPoP proof was refused"
                );
                Err(permguard_core::AccessDenial::dpop(code, reason))
            }
            Err(refused) => {
                let said = said_of(token);
                tracing::info!(
                    event.name = "authz.token_refused",
                    component = "host",
                    step = refused.step,
                    reason = refused.reason,
                    kid = %said.kid,
                    iss = %said.iss,
                    sub = %said.sub,
                    client_id = %said.client_id,
                    jti = %said.jti,
                    exp = said.exp,
                    "an access token was refused"
                );
                Err(permguard_core::AccessDenial::unauthenticated(
                    "the access token is not valid",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::authz::{
        Actor, Authenticator as _, Presented, Resource, TokenRefusal, operations,
    };
    use permguard_core::identifier::Tenant;
    use permguard_objects::status_list::StatusList;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use serde_json::json;

    const ISSUER: &str = "https://authority.example:8443";
    const AUTHORITY_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
    const URI: &str = "https://authority.example:8443/authority/v1/status-lists/0198f2aa-0000-7000-8000-000000000003";
    const NOW: u64 = 1_800_000_000;
    const SUB: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
    const AUD: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    const ZONE: &str = "plane/data/tenant/platform/profile/native/zone/billing/*";

    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[5; 32]).expect("a key")
    }

    fn anchor(pair: &Ed25519KeyPair) -> Anchor {
        Anchor {
            issuer: ISSUER.to_owned(),
            authority: PermguardId::parse(AUTHORITY_PLANE).expect("an identifier"),
            keys: vec![PinnedKey {
                kid: "authority.tokens:k1".to_owned(),
                algorithm: "EdDSA",
                public_key: pair.public_key().as_ref().to_vec(),
            }],
            regulated: false,
            max_staleness: 300,
        }
    }

    fn audiences() -> Vec<PermguardId> {
        vec![PermguardId::parse(AUD).expect("an identifier")]
    }

    /// A TLS listener of `audiences`, no certificate shown.
    fn tls(audiences: &[PermguardId]) -> Listener<'_> {
        Listener {
            profile: ListenerProfile::Tls,
            certificate: None,
            audiences,
            scheme: TokenScheme::Bearer,
            proof: None,
        }
    }

    /// An mTLS listener of `audiences`, the connection showing `certificate`.
    fn mtls<'a>(audiences: &'a [PermguardId], certificate: Option<&'a str>) -> Listener<'a> {
        Listener {
            profile: ListenerProfile::Credential,
            certificate,
            audiences,
            scheme: TokenScheme::Bearer,
            proof: None,
        }
    }

    /// A peer whose certificate's SHA-256 is 32 bytes of `byte`, and its `x5t#S256`.
    fn peer(byte: u8) -> (permguard_core::PeerIdentity, String) {
        let hex: String = std::iter::repeat_n(format!("{byte:02x}"), 32).collect();
        (
            permguard_core::PeerIdentity::new("CN=client", Some("client".to_owned()), hex, "01"),
            URL_SAFE_NO_PAD.encode([byte; 32]),
        )
    }

    /// The issuer's list holding entry 1 revoked and entry 2 at a value no Authority Plane writes,
    /// `exp` as given, signed ten seconds before `NOW`.
    fn list_of(exp: u64) -> HeldList {
        list_signed(NOW - 10, exp)
    }

    fn list_signed(iat: u64, exp: u64) -> HeldList {
        let mut list = StatusList::new(2, permguard_objects::status_list::ENTRIES).expect("a list");
        list.set(1, 1).expect("revoked");
        list.set(2, 2).expect("never written");
        HeldList {
            issuer: ISSUER.to_owned(),
            uri: URI.to_owned(),
            iat,
            exp,
            ttl: 300,
            list,
            digest: [7; 32],
            token: String::new(),
        }
    }

    fn lists(exp: u64) -> HeldLists {
        let lists = HeldLists::in_memory();
        lists.accept(list_of(exp)).expect("held");
        lists
    }

    fn sign(pair: &Ed25519KeyPair, header: serde_json::Value, claims: serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(header.to_string());
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signature = URL_SAFE_NO_PAD.encode(pair.sign(format!("{header}.{payload}").as_bytes()));
        format!("{header}.{payload}.{signature}")
    }

    /// The claims of a workload of `platform`, of type `application`, bound to the certificate of
    /// [`shown`], for `AUD`, holding `decision.evaluate` on the zone `billing`, with `changes`
    /// applied: a `null` removes a claim.
    fn claims(changes: serde_json::Value) -> serde_json::Value {
        let mut claims = json!({
            "iss": ISSUER, "sub": SUB, "client_id": SUB,
            "cnf": {"x5t#S256": shown().1},
            "aud": AUD, "scope": "decision.evaluate",
            "authorization_details": [{
                "type": permguard_authority_contract::claims::SCOPE_TYPE,
                "selector": ZONE,
                "actions": ["decision.evaluate"],
            }],
            "permguard_tenant": {"id": "platform", "type": "application"},
            "iat": NOW, "nbf": NOW, "exp": NOW + 3_600, "jti": "j",
            "status": {"status_list": {"idx": 0, "uri": URI}},
        });
        for (name, value) in changes.as_object().expect("an object") {
            if value.is_null() {
                claims.as_object_mut().expect("an object").remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        claims
    }

    fn header() -> serde_json::Value {
        json!({"alg": "EdDSA", "kid": "authority.tokens:k1", "typ": "at+jwt"})
    }

    /// The certificate the tokens of [`claims`] are bound to, and its `x5t#S256`.
    fn shown() -> (permguard_core::PeerIdentity, String) {
        peer(0xab)
    }

    /// `changes` signed, verified on an mTLS listener of `AUD`, the connection showing the
    /// certificate of [`shown`].
    fn verified(changes: serde_json::Value) -> Result<Verified, Refused> {
        let pair = pair();
        let audiences = audiences();
        let thumbprint = shown().1;
        verify(
            &sign(&pair, header(), claims(changes)),
            &anchor(&pair),
            &lists(NOW + 60),
            NOW,
            &mtls(&audiences, Some(&thumbprint)),
        )
    }

    fn ledger(tenant: Tenant, zone: &str) -> Resource {
        Resource::parse(&format!(
            "plane/data/tenant/{tenant}/profile/native/zone/{zone}/ledger/l1"
        ))
        .expect("a resource")
    }

    /// A token of the Authority Plane, for this listener, current and `VALID`, becomes its subject
    /// acting within its elements, the list version with it.
    #[test]
    fn a_valid_token_verifies_into_its_scopes() {
        let pair = pair();
        let token = sign(&pair, header(), claims(json!({})));
        assert!(is_access_token(&token));
        assert_eq!(
            claims_of(&token).and_then(|claims| claims["sub"].as_str().map(str::to_owned)),
            Some(SUB.to_owned())
        );
        assert_eq!(claims_of("not.a.token"), None);
        assert_eq!(claims_of(&"x".repeat(MAX_TOKEN_BYTES + 1)), None);
        assert_eq!(key_id_of(&token).as_deref(), Some("authority.tokens:k1"));
        verified(json!({ "aud": [AUD] })).expect("an audience given as an array of one");
        let verified = verified(json!({})).expect("verified");
        assert_eq!(verified.subject.to_string(), SUB);
        assert_eq!(verified.client_id, SUB);
        let billing = ledger(Tenant::Platform, "billing");
        assert!(
            verified
                .grant
                .permits(operations::DECISION_EVALUATE, &billing)
        );
        assert!(!verified.grant.permits(
            operations::DECISION_EVALUATE,
            &ledger(Tenant::Platform, "payroll")
        ));
        assert!(!verified.grant.permits(operations::EVENT_SUBMIT, &billing));
        assert_eq!(
            (verified.grant.list_iat, verified.grant.list_digest),
            (NOW - 10, [7; 32])
        );
        assert_eq!(verified.grant.expires_at, NOW + 3_600);
        assert!(!verified.grant.degraded);
        // The subject is the pair (`iss`, `sub`), and the token says how it is bound.
        // Stored beside the Authority Plane's identifier, never its issuer URL.
        assert_eq!(verified.subject.issuer(), Some(AUTHORITY_PLANE));
        assert_eq!(verified.grant.audience, AUD);
        assert_eq!(
            verified.grant.confirmation,
            Confirmation::Certificate(shown().1)
        );
    }

    /// One audience a Plane: a token for another Plane, or for none this listener answers as, is
    /// refused at step 4, so a token received is never replayed elsewhere.
    #[test]
    fn a_token_for_another_plane_is_refused() {
        for aud in [
            json!("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02"),
            json!("permguard://acme.com/global/eu-west-1/platform/control-plane/billing"),
            json!("permguard://acme.com/global/eu-west-1/platform/authority-plane"),
            json!("permguard"),
            json!([AUD, AUD]),
        ] {
            let refused = verified(json!({ "aud": aud })).expect_err("another destination");
            assert_eq!(refused.step, 4, "{aud}");
        }
        let pair = pair();
        let token = sign(&pair, header(), claims(json!({})));
        let thumbprint = shown().1;
        let refused = verify(
            &token,
            &anchor(&pair),
            &lists(NOW + 60),
            NOW,
            &mtls(&[], Some(&thumbprint)),
        )
        .expect_err("a listener that answers as nothing");
        assert_eq!(refused.step, 4);
    }

    /// SEC-004: no path turns a key-bound token into a bearer. The listener decides which proof
    /// a `cnf` needs, every row of Accept or refuse: without `cnf` never, whoever its `sub` is;
    /// `x5t#S256` only on mTLS with that certificate; `jkt` never without its DPoP proof (proved
    /// in `sec_017_a_jkt_token_is_accepted_only_on_tls_with_its_proof`); both, or anything else,
    /// never.
    #[test]
    fn sec_004_no_path_turns_a_key_bound_token_into_a_bearer() {
        let pair = pair();
        let held = lists(NOW + 60);
        let audiences = audiences();
        let (one, thumbprint) = peer(0xab);
        let (other, _) = peer(0xcd);
        assert_eq!(thumbprint_of(&one).as_deref(), Some(thumbprint.as_str()));
        let other = thumbprint_of(&other).expect("a thumbprint");
        let check = |changes: serde_json::Value, on: &Listener<'_>| {
            verify(
                &sign(&pair, header(), claims(changes)),
                &anchor(&pair),
                &held,
                NOW,
                on,
            )
        };
        // No `cnf`: refused everywhere, a tenant's workload, a person and an application alike.
        for (sub, tenant) in [
            (SUB, json!({"id": "platform", "type": "application"})),
            (
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
                json!({"id": "platform", "type": "application"}),
            ),
            (
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
                json!({"id": "platform", "type": "application"}),
            ),
        ] {
            for on in [tls(&audiences), mtls(&audiences, Some(&thumbprint))] {
                let refused = check(
                    json!({"sub": sub, "permguard_tenant": tenant, "cnf": null}),
                    &on,
                )
                .expect_err("unbound");
                assert_eq!(
                    (refused.step, refused.reason),
                    (7, "no cnf: a token is bound to a key"),
                    "{sub}"
                );
            }
        }
        // `x5t#S256`: on mTLS, with that certificate only.
        let bound = json!({"cnf": {"x5t#S256": thumbprint}});
        let verified = check(bound.clone(), &mtls(&audiences, Some(&thumbprint)))
            .expect("its own certificate");
        assert_eq!(
            verified.grant.confirmation,
            Confirmation::Certificate(thumbprint.clone())
        );
        for on in [
            mtls(&audiences, Some(&other)),
            mtls(&audiences, None),
            tls(&audiences),
            Listener {
                certificate: Some(&thumbprint),
                ..tls(&audiences)
            },
        ] {
            assert_eq!(check(bound.clone(), &on).expect_err("refused").step, 7);
        }
        // `jkt` without a DPoP proof, as a bearer: nowhere; both, or another confirmation, never.
        for confirmation in [
            json!({"jkt": "pjWakjxuKS_si4pTXSzDOKRylCtUO0dAgEaNeVe55yw"}),
            json!({"x5t#S256": thumbprint, "jkt": "abc"}),
            json!({"x5t": thumbprint}),
            json!({}),
            json!("x5t"),
        ] {
            for on in [tls(&audiences), mtls(&audiences, Some(&thumbprint))] {
                let refused = check(json!({"cnf": confirmation}), &on).expect_err("never a bearer");
                assert_eq!(refused.step, 7, "{confirmation}");
            }
        }
        // Under `regulated` too, a token without `cnf` is refused and a bound one admitted.
        let regulated = Anchor {
            regulated: true,
            ..anchor(&pair)
        };
        let refused = verify(
            &sign(&pair, header(), claims(json!({"cnf": null}))),
            &regulated,
            &held,
            NOW,
            &tls(&audiences),
        )
        .expect_err("unbound under regulated");
        assert_eq!(refused.step, 7);
        verify(
            &sign(&pair, header(), claims(bound)),
            &regulated,
            &held,
            NOW,
            &mtls(&audiences, Some(&thumbprint)),
        )
        .expect("bound under regulated");
    }

    /// SEC-008: a revoked credential is accepted at most `revocation.max_staleness`, or the
    /// token's life for decisions. Past it the Plane runs degraded: a token's other operations are
    /// refused, the Plane's state, `503`; under `regulated` its decisions too.
    #[test]
    fn sec_008_a_revoked_token_survives_at_most_max_staleness_or_its_life_for_decisions() {
        let pair = pair();
        let audiences = audiences();
        let thumbprint = shown().1;
        let token = sign(
            &pair,
            header(),
            claims(json!({"authorization_details": [{
                "type": permguard_authority_contract::claims::SCOPE_TYPE,
                "selector": ZONE,
                "actions": ["decision.evaluate", "event.submit"],
            }]})),
        );
        let billing = ledger(Tenant::Platform, "billing");
        let held = |iat: u64| {
            let lists = HeldLists::in_memory();
            lists.accept(list_signed(iat, NOW + 3_600)).expect("held");
            lists
        };
        // Within the bound: every operation the token holds.
        let fresh = verify(
            &token,
            &anchor(&pair),
            &held(NOW - 300),
            NOW,
            &mtls(&audiences, Some(&thumbprint)),
        )
        .expect("fresh");
        assert!(!fresh.grant.degraded);
        assert!(fresh.grant.permits(operations::EVENT_SUBMIT, &billing));
        // Past it: decisions alone, until the token's `exp`.
        let stale = verify(
            &token,
            &anchor(&pair),
            &held(NOW - 301),
            NOW,
            &mtls(&audiences, Some(&thumbprint)),
        )
        .expect("degraded, not refused");
        assert!(stale.grant.degraded);
        assert!(stale.grant.permits(operations::DECISION_EVALUATE, &billing));
        assert_eq!(
            stale.grant.check(operations::EVENT_SUBMIT, &billing),
            Err(TokenRefusal::Degraded)
        );
        let denial = TokenRefusal::Degraded.denial(&stale.subject, operations::EVENT_SUBMIT);
        assert_eq!(denial.http_status(), 503);
        // Under `regulated`, nothing: the Plane's fault, never answered `401`.
        let regulated = Anchor {
            regulated: true,
            ..anchor(&pair)
        };
        let bound = sign(
            &pair,
            header(),
            claims(json!({"cnf": {"x5t#S256": peer(0xab).1}})),
        );
        let refused = verify(
            &bound,
            &regulated,
            &held(NOW - 301),
            NOW,
            &mtls(&audiences, Some(&peer(0xab).1)),
        )
        .expect_err("stale under regulated");
        assert_eq!((refused.step, refused.reason), (6, LIST_STALE));
        struct Held(Anchor, HeldLists);
        impl Trust for Held {
            fn anchor(&self) -> Option<Anchor> {
                Some(self.0.clone())
            }
            fn lists(&self) -> &dyn StatusLists {
                &self.1
            }
        }
        let authenticator = TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::new(Held(regulated, held(NOW - 301))),
            inner: Arc::new(permguard_core::NoRules),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let (shown, _) = peer(0xab);
        let pending = authenticator
            .authenticate(
                &Presented::new(Some(&shown), Some(&bound))
                    .on(ListenerProfile::Credential, &audiences),
            )
            .expect_err("stale under regulated");
        assert!(pending.is_pending(), "{pending}");
        assert_eq!(pending.http_status(), 503);
        // Revoked in a list within the bound: refused at once.
        let revoked = sign(
            &pair,
            header(),
            claims(json!({"status": {"status_list": {"idx": 1, "uri": URI}}})),
        );
        assert_eq!(
            verify(
                &revoked,
                &anchor(&pair),
                &held(NOW - 300),
                NOW,
                &mtls(&audiences, Some(&thumbprint))
            )
            .expect_err("revoked")
            .step,
            6
        );
    }

    /// SEC-025: a Plane decides from one element's operation and selector only. The same elements
    /// give a person, a workload, an application and a member the same answer; `scope` is
    /// never read; elements are never joined.
    #[test]
    fn sec_025_the_same_elements_give_every_caller_the_same_answer() {
        let pair = pair();
        let audiences = audiences();
        let (shown, thumbprint) = peer(0xab);
        let application = json!({"id": "platform", "type": "application"});
        let callers = [
            (SUB, application.clone(), json!({"x5t#S256": thumbprint})),
            (
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
                application.clone(),
                json!({"x5t#S256": thumbprint}),
            ),
            (
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices",
                application.clone(),
                json!({"x5t#S256": thumbprint}),
            ),
            (
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
                application,
                json!({"x5t#S256": thumbprint}),
            ),
            (
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02",
                json!(null),
                json!({"x5t#S256": thumbprint}),
            ),
        ];
        let asked = [
            (
                operations::DECISION_EVALUATE,
                ledger(Tenant::Platform, "billing"),
            ),
            (
                operations::DECISION_EVALUATE,
                ledger(Tenant::Platform, "payroll"),
            ),
            (
                operations::EVENT_SUBMIT,
                ledger(Tenant::Platform, "billing"),
            ),
            (
                operations::POLICY_MIRROR,
                ledger(Tenant::Platform, "billing"),
            ),
        ];
        let mut answers = Vec::new();
        for (sub, tenant, cnf) in callers {
            let on = mtls(&audiences, Some(&thumbprint));
            let verified = verify(
                &sign(
                    &pair,
                    header(),
                    claims(json!({
                        "sub": sub, "permguard_tenant": tenant, "cnf": cnf,
                        // `scope` names more than the elements: never read.
                        "scope": "decision.evaluate event.submit policy.mirror",
                    })),
                ),
                &anchor(&pair),
                &lists(NOW + 60),
                NOW,
                &on,
            )
            .expect(sub);
            answers.push(
                asked
                    .iter()
                    .map(|(operation, resource)| verified.grant.permits(operation, resource))
                    .collect::<Vec<bool>>(),
            );
        }
        let _ = shown;
        assert!(
            answers
                .iter()
                .all(|answer| *answer == [true, false, false, false]),
            "{answers:?}"
        );
        // An operation in one element and a selector in another are never joined.
        let split = verified(json!({"authorization_details": [
            {"type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE, "actions": ["event.submit"]},
            {"type": permguard_authority_contract::claims::SCOPE_TYPE,
             "selector": "plane/data/tenant/platform/profile/native/zone/payroll/*",
             "actions": ["decision.evaluate"]},
        ]}))
        .expect("verified");
        assert!(!split.grant.permits(
            operations::DECISION_EVALUATE,
            &ledger(Tenant::Platform, "billing")
        ));
    }

    /// SEC-026, SEC-066, step 7: the token of an `identity`, a `workload` or an `application` of an
    /// identity pool carries `permguard_tenant`, naming the tenant its `sub` names and a type; a
    /// Host's or a Plane's carries none; any other token is refused. Then containment: type
    /// `administration`, a person's, a workload's or an application's, reaches everything its
    /// elements name, as a Host's or a Plane's token does; type `application` only resources of its
    /// own tenant, never the Host or a Plane, refused `tenant_forbidden`; a list only its own tenant.
    #[test]
    fn sec_026_a_tenant_s_token_carries_the_tenant_its_sub_names() {
        let lucia =
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia";
        let invoices = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices";
        let mario =
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario";
        let orders = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";
        let host = "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
        let plane = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
        let source = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/acme-ca";
        let pool = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default";
        let application = json!({"id": "platform", "type": "application"});
        let administration = json!({"id": "platform", "type": "administration"});
        let another = json!({"id": "2000000000000099", "type": "application"});
        // Refused, at step 4: a pool object's sub without its claim, or with another tenant's; a
        // Host's or a Plane's with one; a sub that is no caller, with a claim or without; a claim
        // that does not read, its type missing or unknown among it.
        for (sub, tenant) in [
            (SUB, json!(null)),
            (invoices, json!(null)),
            (mario, json!(null)),
            (SUB, another.clone()),
            (orders, another),
            (host, administration.clone()),
            (plane, application.clone()),
            (source, administration.clone()),
            (source, json!(null)),
            (pool, application.clone()),
            (SUB, json!({"id": "Platform", "type": "application"})),
            (
                SUB,
                json!({"id": "administration", "type": "administration"}),
            ),
            (SUB, json!({"id": "platform", "type": "tenant"})),
            (SUB, json!({"id": "platform"})),
            (SUB, json!("platform")),
        ] {
            let refused = verified(json!({"sub": sub, "permguard_tenant": tenant}))
                .expect_err("its tenant claim");
            assert_eq!(refused.step, 4, "{sub} {tenant}");
        }
        // A member the Plane does not know inside the claim is ignored.
        verified(
            json!({"permguard_tenant": {"id": "platform", "type": "application", "plan": "gold"}}),
        )
        .expect("an unknown member");
        let everywhere = json!({"authorization_details": [{
            "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "plane/data/*",
            "actions": ["decision.evaluate"],
        }, {
            "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "host",
            "actions": ["keys.read"],
        }]});
        let tenant = Tenant::parse("2000000000000099").expect("a tenant");
        // Type `application`: inside its own tenant only, whatever its elements say.
        let mut changes = everywhere.clone();
        changes["sub"] = json!(lucia);
        changes["permguard_tenant"] = application.clone();
        let contained = verified(changes).expect("lucia");
        let grant = &contained.grant;
        assert!(grant.permits(
            operations::DECISION_EVALUATE,
            &ledger(Tenant::Platform, "z")
        ));
        assert_eq!(
            grant.check(operations::DECISION_EVALUATE, &ledger(tenant, "z")),
            Err(TokenRefusal::OutsideTenant),
            "another tenant's"
        );
        assert_eq!(
            grant.check(operations::KEYS_READ, &Resource::Host),
            Err(TokenRefusal::OutsideTenant),
            "the infrastructure has no tenant"
        );
        let denial =
            TokenRefusal::OutsideTenant.denial(&contained.subject, operations::DECISION_EVALUATE);
        assert_eq!(
            (denial.http_status(), denial.code()),
            (403, permguard_core::codes::iam::TENANT_FORBIDDEN)
        );
        // A list: under the Plane, its own tenant's only.
        assert!(
            grant.permits_anywhere_under(operations::DECISION_EVALUATE, &Resource::plane("data"))
        );
        assert!(grant.permits_whole(
            operations::DECISION_EVALUATE,
            &Resource::plane_tenant("data", Tenant::Platform)
        ));
        assert_eq!(
            grant.check_whole(
                operations::DECISION_EVALUATE,
                &Resource::plane_tenant("data", tenant)
            ),
            Err(TokenRefusal::OutsideTenant)
        );
        assert_eq!(
            grant.check_anywhere_under(
                operations::DECISION_EVALUATE,
                &Resource::plane_tenant("data", tenant)
            ),
            Err(TokenRefusal::OutsideTenant)
        );
        // Type `administration`, a person's and an application's, and a Host's token, which
        // carries no tenant: the elements alone decide.
        let mut reaching = Vec::new();
        for (sub, claim) in [
            (mario, administration.clone()),
            (orders, administration),
            (host, json!(null)),
        ] {
            let mut changes = everywhere.clone();
            changes["sub"] = json!(sub);
            changes["permguard_tenant"] = claim;
            reaching.push(verified(changes).expect("verified"));
        }
        assert_eq!(reaching[2].grant.tenant, None, "a Host's token");
        for verified in &reaching {
            for resource in [ledger(Tenant::Platform, "z"), ledger(tenant, "z")] {
                assert!(
                    verified
                        .grant
                        .permits(operations::DECISION_EVALUATE, &resource),
                    "{resource}"
                );
            }
            assert!(
                verified
                    .grant
                    .permits(operations::KEYS_READ, &Resource::Host)
            );
        }
    }

    /// SEC-043: a Plane ignores a claim it does not know, but refuses, `401 invalid_token` at
    /// step 4, a token whose `permguard_crit` names a claim the Plane does not enforce, a claim
    /// the token does not hold, or is anything but an array of claim names; and a scope element
    /// with a field the scope type does not define. An element of another type grants nothing.
    #[test]
    fn sec_043_a_token_naming_in_permguard_crit_a_claim_the_plane_does_not_know_is_refused() {
        verified(json!({"permguard_plan": "gold"})).expect("an unknown claim is ignored");
        verified(json!({"permguard_crit": ["aud", "authorization_details", "permguard_tenant"]}))
            .expect("claims the Plane enforces");
        for (crit, reason) in [
            (
                json!(["permguard_plan"]),
                CritError::Unknown(String::new()).sentence(),
            ),
            (
                json!(["scope"]),
                CritError::Unknown(String::new()).sentence(),
            ),
            (json!([]), CritError::Empty.sentence()),
            (json!("aud"), CritError::Form.sentence()),
            (json!(["aud", 7]), CritError::Form.sentence()),
            (json!({"aud": true}), CritError::Form.sentence()),
        ] {
            let refused = verified(json!({"permguard_crit": crit, "permguard_plan": "gold"}))
                .expect_err("refused");
            assert_eq!((refused.step, refused.reason), (4, reason), "{crit}");
        }
        // A claim the token does not hold, here its `cnf`: refused at step 4, before its key.
        let refused =
            verified(json!({"permguard_crit": ["cnf"], "cnf": null})).expect_err("refused");
        assert_eq!(
            (refused.step, refused.reason),
            (4, CritError::NotHeld(String::new()).sentence())
        );
        // A scope element with a field it does not define refuses the token.
        let refused = verified(json!({"authorization_details": [{
            "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE,
            "actions": ["decision.evaluate"], "limit": 10,
        }]}))
        .expect_err("a field the scope type does not define");
        assert_eq!(refused.step, 4);
        // An element of another type grants nothing, and refuses nothing.
        let other = verified(json!({"authorization_details": [
            {"type": "payment_initiation", "actions": ["initiate"], "locations": ["x"]},
            {"type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE, "actions": ["decision.evaluate"]},
        ]}))
        .expect("another type is left out");
        assert_eq!(other.grant.details.len(), 1);
        let only_other = verified(json!({"authorization_details": [
            {"type": "payment_initiation", "selector": ZONE, "actions": ["decision.evaluate"]},
        ]}))
        .expect("another type only");
        assert!(!only_other.grant.permits(
            operations::DECISION_EVALUATE,
            &ledger(Tenant::Platform, "billing")
        ));
        // The authenticator answers it as every refused token: `401`, never naming the claim.
        let pair = pair();
        let audiences = audiences();
        struct Held(Anchor, HeldLists);
        impl Trust for Held {
            fn anchor(&self) -> Option<Anchor> {
                Some(self.0.clone())
            }
            fn lists(&self) -> &dyn StatusLists {
                &self.1
            }
        }
        let authenticator = TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::new(Held(anchor(&pair), lists(NOW + 60))),
            inner: Arc::new(permguard_core::NoRules),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let token = sign(
            &pair,
            header(),
            claims(json!({"permguard_crit": ["permguard_plan"], "permguard_plan": "gold"})),
        );
        let denied = authenticator
            .authenticate(&Presented::new(None, Some(&token)).on(ListenerProfile::Tls, &audiences))
            .expect_err("refused");
        assert_eq!(denied.http_status(), 401);
        assert!(
            !denied.message().contains("permguard_plan"),
            "{}",
            denied.message()
        );
    }

    /// ARCH-008: no token carries a role, and a Plane authorizes from `authorization_details`
    /// alone: an element naming a role is refused, `scope` and today's `permguard_scopes` grant
    /// nothing, and a token without elements is refused.
    #[test]
    fn arch_008_a_plane_authorizes_from_authorization_details_alone() {
        let refused = verified(json!({"authorization_details": [{
            "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": ZONE,
            "actions": ["decision.evaluate"], "roles": ["evaluator"],
        }]}))
        .expect_err("a role in an element");
        assert_eq!(refused.step, 4);
        for changes in [
            json!({"authorization_details": null, "scope": "decision.evaluate"}),
            json!({"authorization_details": null,
                   "permguard_scopes": [{"operations": ["decision.evaluate"], "selector": ZONE}]}),
            json!({"authorization_details": []}),
            json!({"authorization_details": {"type": permguard_authority_contract::claims::SCOPE_TYPE}}),
        ] {
            assert_eq!(
                verified(changes.clone()).expect_err("no elements").step,
                4,
                "{changes}"
            );
        }
        let narrow = verified(json!({"scope": "decision.evaluate event.submit evaluator"}))
            .expect("verified");
        assert!(
            !narrow.grant.permits(
                operations::EVENT_SUBMIT,
                &ledger(Tenant::Platform, "billing")
            ),
            "scope is never read"
        );
    }

    /// SEC-048: an element's selector covers the call's native resource, segment by segment; a
    /// selector with another profile, none where a zone follows, or `profile/*`, refuses the token
    /// and is never read as native.
    #[test]
    fn sec_048_an_element_covers_the_native_resource_segment_by_segment() {
        let element = |selector: &str| {
            json!({"authorization_details": [{
                "type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": selector,
                "actions": ["decision.evaluate"],
            }]})
        };
        let native = verified(element("plane/data/tenant/platform/profile/native/*"))
            .expect("every native resource of the tenant");
        assert!(native.grant.permits(
            operations::DECISION_EVALUATE,
            &ledger(Tenant::Platform, "z")
        ));
        assert!(
            !native
                .grant
                .permits(operations::DECISION_EVALUATE, &Resource::plane("data"))
        );
        let zone = verified(element(
            "plane/data/tenant/platform/profile/native/zone/app/*",
        ))
        .expect("one zone");
        assert!(zone.grant.permits(
            operations::DECISION_EVALUATE,
            &ledger(Tenant::Platform, "app")
        ));
        assert!(
            !zone.grant.permits(
                operations::DECISION_EVALUATE,
                &ledger(Tenant::Platform, "application2")
            ),
            "segment by segment, never a string prefix"
        );
        for refused in [
            "plane/data/tenant/platform/profile/iam/*",
            "plane/data/tenant/platform/profile/*",
            "plane/data/tenant/platform/zone/app/*",
            "plane/data/tenant/platform/profile/iam/zone/app/*",
            "plane/data/zone/app/*",
        ] {
            assert_eq!(
                verified(element(refused)).expect_err("not native").step,
                4,
                "{refused}"
            );
        }
    }

    #[test]
    fn every_step_refuses_what_it_checks() {
        let pair = pair();
        let other = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).expect("a key");
        let held = lists(NOW + 60);
        let audiences = audiences();
        let step = |token: &str| {
            verify(token, &anchor(&pair), &held, NOW, &tls(&audiences))
                .expect_err("refused")
                .step
        };
        // 1.
        assert_eq!(step(&"a".repeat(MAX_TOKEN_BYTES + 1)), 1);
        assert_eq!(step("a.b"), 1);
        assert_eq!(step("a.b.c.d"), 1);
        // 2.
        let jwt = json!({"alg": "EdDSA", "kid": "authority.tokens:k1", "typ": "JWT"});
        assert_eq!(step(&sign(&pair, jwt, claims(json!({})))), 2);
        let unknown = json!({"alg": "EdDSA", "kid": "authority.tokens:k9", "typ": "at+jwt"});
        assert_eq!(step(&sign(&pair, unknown, claims(json!({})))), 2);
        let es256 = json!({"alg": "ES256", "kid": "authority.tokens:k1", "typ": "at+jwt"});
        assert_eq!(step(&sign(&pair, es256, claims(json!({})))), 2);
        // 3.
        assert_eq!(step(&sign(&other, header(), claims(json!({})))), 3);
        // 4.
        for changes in [
            json!({"iss": "https://another.example"}),
            json!({"aud": "permguard"}),
            json!({"aud": [AUD, AUD]}),
            json!({"aud": null}),
            json!({"sub": "user:alice"}),
            json!({"sub": "sa:billing"}),
            json!({"sub": null}),
            json!({"authorization_details": null}),
            json!({"authorization_details": []}),
            json!({"permguard_scopes": [{"operations": ["x"], "selector": "host"}], "authorization_details": null}),
            json!({"authorization_details": [{"type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "plane/data/*", "actions": []}]}),
            json!({"authorization_details": [{"type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "nowhere/*", "actions": ["x"]}]}),
            json!({"authorization_details": [{"type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "host", "actions": ["x"], "y": 1}]}),
            json!({"authorization_details": [{"selector": "host", "actions": ["x"]}]}),
            json!({"authorization_details": ["host"]}),
        ] {
            assert_eq!(
                step(&sign(&pair, header(), claims(changes.clone()))),
                4,
                "{changes}"
            );
        }
        // More elements than a token carries: past the size bound already, so refused at step 1,
        // and refused by the reading of step 4 on its own.
        let many: Vec<serde_json::Value> = (0..=MAX_TOKEN_SCOPES)
            .map(|_| {
                json!({"type": permguard_authority_contract::claims::SCOPE_TYPE, "selector": "host", "actions": ["x"]})
            })
            .collect();
        assert_eq!(
            step(&sign(
                &pair,
                header(),
                claims(json!({ "authorization_details": many.clone() }))
            )),
            1
        );
        assert!(details_of(Some(&json!(many))).is_err());
        assert_eq!(
            details_of(Some(&json!(many[..MAX_TOKEN_SCOPES]))).map(|details| details.len()),
            Ok(MAX_TOKEN_SCOPES)
        );
        // 5.
        for changes in [
            json!({"exp": NOW - CLOCK_SKEW}),
            json!({"nbf": NOW + CLOCK_SKEW + 1}),
            json!({"iat": NOW + CLOCK_SKEW + 1}),
            json!({"exp": null}),
            json!({"iat": "now"}),
        ] {
            assert_eq!(
                step(&sign(&pair, header(), claims(changes.clone()))),
                5,
                "{changes}"
            );
        }
        // 6.
        for (changes, why) in [
            (json!({"status": null}), "no status"),
            (
                json!({"status": {"status_list": {"idx": 1, "uri": URI}}}),
                "revoked",
            ),
            (
                json!({"status": {"status_list": {"idx": 2, "uri": URI}}}),
                "a value never written",
            ),
            (
                json!({"status": {"status_list": {"idx": 0, "uri": "https://x/other"}}}),
                "no such list",
            ),
            (
                json!({"status": {"status_list": {"idx": 1_u64 << 21, "uri": URI}}}),
                "out of range",
            ),
        ] {
            assert_eq!(step(&sign(&pair, header(), claims(changes))), 6, "{why}");
        }
        let expired = lists(NOW);
        assert_eq!(
            verify(
                &sign(&pair, header(), claims(json!({}))),
                &anchor(&pair),
                &expired,
                NOW,
                &tls(&audiences)
            )
            .expect_err("an expired list")
            .step,
            6
        );
    }

    struct Fixed(
        Option<Anchor>,
        HeldLists,
        std::sync::Mutex<Vec<String>>,
        std::sync::Mutex<Vec<String>>,
    );

    impl Trust for Fixed {
        fn anchor(&self) -> Option<Anchor> {
            self.0.clone()
        }

        fn lists(&self) -> &dyn StatusLists {
            &self.1
        }

        fn unknown_key(&self, kid: &str) -> bool {
            self.2.lock().expect("held").push(kid.to_owned());
            false
        }

        fn unknown_list(&self, uri: &str) {
            self.3.lock().expect("held").push(uri.to_owned());
        }
    }

    struct Inner;

    impl permguard_core::authz::Authenticator for Inner {
        fn authenticate(
            &self,
            presented: &Presented<'_>,
        ) -> Result<Actor, permguard_core::AccessDenial> {
            assert!(presented.bearer.is_none(), "a bearer is never handed on");
            Ok(Actor::Anonymous)
        }
    }

    #[test]
    fn the_authenticator_decides_every_bearer_and_asks_for_a_key_it_lacks() {
        let pair = pair();
        let audiences = audiences();
        let trust = Arc::new(Fixed(
            Some(anchor(&pair)),
            lists(NOW + 60),
            std::sync::Mutex::default(),
            std::sync::Mutex::default(),
        ));
        let authenticator = TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::clone(&trust) as Arc<dyn Trust>,
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let token = sign(&pair, header(), claims(json!({})));
        let (peer, _) = shown();
        let ask = |token: Option<&str>| {
            authenticator.authenticate(
                &Presented::new(Some(&peer), token).on(ListenerProfile::Credential, &audiences),
            )
        };
        let actor = ask(Some(&token)).expect("verified");
        assert_eq!(actor.principal().expect("a principal").to_string(), SUB);
        assert_eq!(ask(None).expect("the inner's"), Actor::Anonymous);
        assert!(ask(Some("opaque")).is_err());
        let rotated = sign(
            &pair,
            json!({"alg": "EdDSA", "kid": "authority.tokens:k2", "typ": "at+jwt"}),
            claims(json!({})),
        );
        assert!(ask(Some(&rotated)).is_err());
        assert_eq!(
            *trust.2.lock().expect("held"),
            vec!["authority.tokens:k2".to_owned()]
        );
        // BUG-0336: a list none of which is held is not judged yet, never refused as invalid,
        // and the lists are asked for once per uri.
        let other =
            format!("{ISSUER}/authority/v1/status-lists/0198f2aa-0000-7000-8000-000000000009");
        let opened = sign(
            &pair,
            header(),
            claims(json!({"status": {"status_list": {"idx": 0, "uri": other}}})),
        );
        let pending = ask(Some(&opened)).expect_err("not held");
        assert!(pending.is_pending(), "{pending}");
        assert_eq!(pending.http_status(), 503);
        assert_eq!(status_list_uri_of(&opened).as_deref(), Some(other.as_str()));
        assert_eq!(*trust.3.lock().expect("held"), vec![other.clone()]);

        // No key set held yet: every bearer refused, as the Host's fault, `503` and never `401`,
        // so no client drops a good token for it.
        let empty = TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::new(Fixed(
                None,
                HeldLists::in_memory(),
                Default::default(),
                Default::default(),
            )),
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let refused = empty
            .authenticate(
                &Presented::new(Some(&peer), Some(&token))
                    .on(ListenerProfile::Credential, &audiences),
            )
            .expect_err("no key set");
        assert!(refused.is_pending(), "{refused}");
        assert_eq!(refused.http_status(), 503);

        // The token's list held but expired, the Authority Plane away: refused as the Host's
        // fault too.
        let stale = TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::new(Fixed(
                Some(anchor(&pair)),
                lists(NOW - 1),
                Default::default(),
                Default::default(),
            )),
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let refused = stale
            .authenticate(
                &Presented::new(Some(&peer), Some(&token))
                    .on(ListenerProfile::Credential, &audiences),
            )
            .expect_err("stale");
        assert!(refused.is_pending(), "{refused}");

        // A token at fault is `401`: expired, here.
        let expired = sign(&pair, header(), claims(json!({"exp": NOW - 3_600})));
        let refused = ask(Some(&expired)).expect_err("expired");
        assert!(!refused.is_pending(), "{refused}");
        assert_eq!(refused.http_status(), 401);
    }

    /// BUG-0451: a token naming a key the Host is fetching is not judged yet, `503` and never
    /// `401`; once the key set fetched for it lacks the key, it is refused as not valid.
    #[test]
    fn a_token_of_a_key_being_fetched_is_pending_not_refused() {
        struct Fetching(Anchor, HeldLists, std::sync::atomic::AtomicBool);
        impl Trust for Fetching {
            fn anchor(&self) -> Option<Anchor> {
                Some(self.0.clone())
            }
            fn lists(&self) -> &dyn StatusLists {
                &self.1
            }
            fn unknown_key(&self, _kid: &str) -> bool {
                self.2.load(std::sync::atomic::Ordering::SeqCst)
            }
        }
        let pair = pair();
        let audiences = audiences();
        let trust = Arc::new(Fetching(
            anchor(&pair),
            lists(NOW + 60),
            std::sync::atomic::AtomicBool::new(true),
        ));
        let authenticator = TokenAuthenticator {
            dpop: std::sync::Arc::new(crate::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::clone(&trust) as Arc<dyn Trust>,
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let rotated = sign(
            &pair,
            json!({"alg": "EdDSA", "kid": "authority.tokens:k2", "typ": "at+jwt"}),
            claims(json!({})),
        );
        let (peer, _) = shown();
        let presented =
            Presented::new(Some(&peer), Some(&rotated)).on(ListenerProfile::Credential, &audiences);
        let pending = authenticator
            .authenticate(&presented)
            .expect_err("not held yet");
        assert!(pending.is_pending(), "{pending}");
        assert_eq!(pending.http_status(), 503);

        trust.2.store(false, std::sync::atomic::Ordering::SeqCst);
        let refused = authenticator
            .authenticate(&presented)
            .expect_err("not in the set fetched");
        assert!(!refused.is_pending(), "{refused}");
        assert_eq!(refused.http_status(), 401);
    }

    /// A refusal's log line names what the token says of itself, cut short, never the token.
    #[test]
    fn a_refused_token_is_told_by_its_claims_never_itself() {
        let pair = pair();
        let token = sign(
            &pair,
            header(),
            claims(json!({"sub": format!("sa:{}", "x".repeat(400))})),
        );
        let said = said_of(&token);
        assert_eq!(said.kid, "authority.tokens:k1");
        assert_eq!(said.iss, ISSUER);
        assert_eq!(said.jti, "j");
        assert_eq!(said.client_id, SUB);
        assert_eq!(said.exp, Some(NOW + 3_600));
        assert_eq!(said.sub.chars().count(), LOGGED_CLAIM);
        let nothing = said_of("opaque");
        assert!(nothing.kid.is_empty() && nothing.sub.is_empty() && nothing.exp.is_none());
    }

    /// A DPoP proof of `key` for `token` on `URL`, under `nonce`, with `changes` to its claims.
    fn dpop_proof(
        key: &Ed25519KeyPair,
        token: &str,
        nonce: Option<&str>,
        jti: &str,
        changes: serde_json::Value,
    ) -> String {
        let mut claims = json!({
            "jti": jti, "htm": "POST", "htu": DPOP_URL, "iat": NOW,
            "ath": crate::authz::dpop::token_hash(token),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        for (name, value) in changes.as_object().expect("an object") {
            claims[name] = value.clone();
        }
        sign(
            key,
            json!({"typ": "dpop+jwt", "alg": "EdDSA", "jwk": dpop_jwk(key)}),
            claims,
        )
    }

    fn dpop_jwk(key: &Ed25519KeyPair) -> serde_json::Value {
        json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref())})
    }

    const DPOP_PUBLIC_URL: &str = "https://dp-01.billing.acme.internal:7443";
    const DPOP_PATH: &str = "/permguard.data.v1.PolicyDecisionPoint/Evaluate";
    const DPOP_URL: &str =
        "https://dp-01.billing.acme.internal:7443/permguard.data.v1.PolicyDecisionPoint/Evaluate";

    /// The Host's authenticator over `pair`'s key set, its DPoP replica made at `NOW`.
    fn dpop_authenticator(pair: &Ed25519KeyPair) -> TokenAuthenticator {
        struct Held(Anchor, HeldLists);
        impl Trust for Held {
            fn anchor(&self) -> Option<Anchor> {
                Some(self.0.clone())
            }
            fn lists(&self) -> &dyn StatusLists {
                &self.1
            }
        }
        TokenAuthenticator {
            trust: Arc::new(Held(anchor(pair), lists(NOW + 60))),
            inner: Arc::new(permguard_core::NoRules),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
            dpop: Arc::new(crate::authz::dpop::Replica::new(
                crate::authz::dpop::Settings::default(),
                permguard_core::Metrics::none(),
                NOW,
            )),
        }
    }

    /// SEC-017, its DPoP half: a token has one profile and is accepted only on a listener of that
    /// profile. A `jkt` token is accepted on a TLS listener under the `DPoP` scheme with a proof of
    /// its key for this request, at this replica, once; never as `Bearer`, never without its proof,
    /// never on mTLS. A bearer and a certificate-bound token are never sent as `DPoP`. The refusals
    /// of the proof carry their own code and challenge, and the replica gives its nonce.
    #[test]
    fn sec_017_a_jkt_token_is_accepted_only_on_tls_with_its_proof() {
        use permguard_core::authz::{RequestLine, TokenScheme};
        use permguard_core::codes;
        let pair = pair();
        let audiences = audiences();
        let authenticator = dpop_authenticator(&pair);
        let key = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).expect("a key");
        let jkt = crate::authz::dpop::thumbprint(&dpop_jwk(&key)).expect("a thumbprint");
        let workload = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";
        let token = sign(
            &pair,
            header(),
            claims(json!({
                "sub": workload,
                "permguard_tenant": {"id": "platform", "type": "application"},
                "cnf": {"jkt": jkt},
            })),
        );
        let request = RequestLine {
            method: "POST",
            path: DPOP_PATH,
        };
        let present = |scheme: TokenScheme, proof: Option<&str>, profile: ListenerProfile| {
            authenticator.authenticate(
                &Presented::new(None, Some(&token))
                    .on(profile, &audiences)
                    .proving(scheme, proof, Some(request))
                    .at(Some(DPOP_PUBLIC_URL)),
            )
        };
        // The first proof carries no nonce: `use_dpop_nonce`, the replica's nonce given beside it.
        let refused = present(
            TokenScheme::Dpop,
            Some(&dpop_proof(&key, &token, None, "first", json!({}))),
            ListenerProfile::Tls,
        )
        .expect_err("no nonce");
        assert_eq!(refused.code(), codes::iam::USE_DPOP_NONCE);
        assert_eq!(refused.http_status(), 401);
        assert_eq!(
            refused.challenge(),
            Some(permguard_core::api::DPOP_NONCE_CHALLENGE)
        );
        let nonce = authenticator.dpop_nonce().expect("the replica's nonce");
        // With it: accepted, bound to that key.
        let proof = dpop_proof(&key, &token, Some(&nonce), "second", json!({}));
        let actor = present(TokenScheme::Dpop, Some(&proof), ListenerProfile::Tls)
            .expect("a DPoP token with its proof on TLS");
        let Actor::Authenticated(context) = &actor else {
            panic!("authenticated: {actor:?}");
        };
        assert_eq!(context.authorization_principal().to_string(), workload);
        assert_eq!(
            context.token().map(|grant| grant.confirmation.clone()),
            Some(Confirmation::Key(jkt.clone()))
        );
        // The same proof again: replayed.
        let refused =
            present(TokenScheme::Dpop, Some(&proof), ListenerProfile::Tls).expect_err("replayed");
        assert_eq!(refused.code(), codes::iam::DPOP_PROOF_REPLAYED);
        assert_eq!(
            refused.challenge(),
            Some(permguard_core::api::DPOP_PROOF_CHALLENGE)
        );
        // A proof for another request, another key or another token: `invalid_dpop_proof`.
        let other = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).expect("a key");
        for (case, proof) in [
            (
                "another URL",
                dpop_proof(
                    &key,
                    &token,
                    Some(&nonce),
                    "u",
                    json!({"htu": "https://dp-02.billing.acme.internal:7443/permguard.data.v1.PolicyDecisionPoint/Evaluate"}),
                ),
            ),
            (
                "another method",
                dpop_proof(&key, &token, Some(&nonce), "m", json!({"htm": "GET"})),
            ),
            (
                "another key",
                dpop_proof(&other, &token, Some(&nonce), "k", json!({})),
            ),
            (
                "another token",
                dpop_proof(&key, "another", Some(&nonce), "t", json!({})),
            ),
        ] {
            let refused =
                present(TokenScheme::Dpop, Some(&proof), ListenerProfile::Tls).expect_err(case);
            assert_eq!(refused.code(), codes::iam::INVALID_DPOP_PROOF, "{case}");
        }
        let fresh = || dpop_proof(&key, &token, Some(&nonce), "fresh", json!({}));
        // Without its proof, as `Bearer`, or on mTLS: refused, whatever proof came.
        let refused = present(TokenScheme::Dpop, None, ListenerProfile::Tls).expect_err("no proof");
        assert_eq!(refused.code(), codes::iam::INVALID_DPOP_PROOF);
        for (scheme, proof, profile) in [
            (TokenScheme::Bearer, None, ListenerProfile::Tls),
            (TokenScheme::Bearer, Some(fresh()), ListenerProfile::Tls),
            (
                TokenScheme::Dpop,
                Some(fresh()),
                ListenerProfile::Credential,
            ),
            (TokenScheme::Bearer, None, ListenerProfile::Credential),
        ] {
            let refused =
                present(scheme, proof.as_deref(), profile).expect_err("not this token's profile");
            assert_eq!(refused.http_status(), 401, "{scheme:?} on {profile:?}");
            assert_eq!(refused.code(), codes::common::UNAUTHENTICATED);
        }
        // A listener that cannot say its URL cannot check a proof: refused, never admitted.
        let refused = authenticator
            .authenticate(
                &Presented::new(None, Some(&token))
                    .on(ListenerProfile::Tls, &audiences)
                    .proving(TokenScheme::Dpop, Some(&fresh()), Some(request)),
            )
            .expect_err("no public URL");
        assert_eq!(refused.code(), codes::iam::INVALID_DPOP_PROOF);
        // A token without `cnf` nowhere, with no proof or as `DPoP`; a certificate-bound token
        // never as `DPoP` either.
        let bearer = sign(&pair, header(), claims(json!({"cnf": null})));
        let (shown, thumbprint) = peer(0xab);
        let bound = sign(
            &pair,
            header(),
            claims(json!({
                "sub": workload,
                "permguard_tenant": {"id": "platform", "type": "application"},
                "cnf": {"x5t#S256": thumbprint},
            })),
        );
        let refused = authenticator
            .authenticate(&Presented::new(None, Some(&bearer)).on(ListenerProfile::Tls, &audiences))
            .expect_err("no cnf on TLS");
        assert_eq!(refused.code(), codes::common::UNAUTHENTICATED);
        for (token, peer, profile) in [
            (&bearer, None, ListenerProfile::Tls),
            (&bound, Some(&shown), ListenerProfile::Credential),
        ] {
            let proof = dpop_proof(&key, token, Some(&nonce), "sent-as-dpop", json!({}));
            let refused = authenticator
                .authenticate(
                    &Presented::new(peer, Some(token))
                        .on(profile, &audiences)
                        .proving(TokenScheme::Dpop, Some(&proof), Some(request))
                        .at(Some(DPOP_PUBLIC_URL)),
                )
                .expect_err("sent as DPoP");
            assert_eq!(refused.code(), codes::common::UNAUTHENTICATED);
        }
    }
}
