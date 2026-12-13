// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The access token verifier (`2-security/8` Verifying a token): the Authority Plane's `at+jwt`
//! checked with nothing but what the Host holds, in the spec's order, the first failing step
//! answering.
//!
//! | #   | Check                                                                               |
//! | --- | ----------------------------------------------------------------------------------- |
//! | 1   | a compact JWS of at most 8 KiB, strictly decoded                                    |
//! | 2   | `typ` `at+jwt`; `alg` the suite of `kid`; `kid` in the held `authority.tokens` set  |
//! | 3   | the signature verifies                                                              |
//! | 4   | `iss` the issuer, `aud` one identifier, `sub` a principal, `permguard_crit` names only  |
//! |     | claims the token holds and the Plane enforces, `authorization_details` read            |
//! | 5   | `nbf` and `iat` not in the future, `exp` not passed, within 60 s of skew            |
//! | 6   | `status` present; the held list current; the index in range and `VALID`            |
//!
//! Step 7, the route's operation on its resource within the token's scopes, is the
//! authorization's: the verified token becomes an actor carrying its grant.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::{
    AuthorizationDetail, CRIT, Confirmation, CritError, MAX_TOKEN_SCOPES, Principal, TokenGrant,
    check_crit,
};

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
    /// The held `authority.tokens` set: the current keys, and those retiring while they overlap.
    pub keys: Vec<PinnedKey>,
    /// Whether only tokens bound to a certificate are admitted: `regulated` (iteration 06, D17).
    pub bound_only: bool,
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
    /// once revoked or suspended, `None` while the list is not held or has expired, which a
    /// caller must read as not standing.
    fn standing(&self, uri: &str, index: u64, now: u64) -> Option<bool>;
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
/// when the Plane itself is at fault ([`NO_KEY_SET`], [`LIST_EXPIRED`]);
/// the step is for the log and the metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub step: u8,
    pub reason: &'static str,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "step {}: {}", self.step, self.reason)
    }
}

fn refused(step: u8, reason: &'static str) -> Refused {
    Refused { step, reason }
}

/// What a verified token says of its subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub subject: Principal,
    /// The access key it was obtained with, `client_id`.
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

/// Reads `authorization_details` (RFC 9396): at most [`MAX_TOKEN_SCOPES`] elements, each of the
/// scope type with exactly `type`, `selector` and `actions`, as the token's elements. An operation
/// outside the registry is kept: it matches no route, so it allows nothing.
pub fn details_of(value: Option<&serde_json::Value>) -> Option<Vec<AuthorizationDetail>> {
    let entries = value?.as_array()?;
    if entries.is_empty() || entries.len() > MAX_TOKEN_SCOPES {
        return None;
    }
    entries
        .iter()
        .map(|entry| serde_json::from_value::<AuthorizationDetail>(entry.clone()).ok())
        .collect()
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

/// Verifies `token` in the order of `2-security/8` Verifying a token, under `anchor`, its status
/// read from `lists`, on a connection that presented no client certificate.
pub fn verify(
    token: &str,
    anchor: &Anchor,
    lists: &dyn StatusLists,
    now: u64,
) -> Result<Verified, Refused> {
    verify_presented(token, anchor, lists, now, None)
}

/// [`verify`], on a connection that presented the certificate whose `x5t#S256` thumbprint is
/// `certificate` ([`thumbprint_of`]): a token bound to a certificate is admitted only with that
/// one (step 7, RFC 8705 §3).
pub fn verify_presented(
    token: &str,
    anchor: &Anchor,
    lists: &dyn StatusLists,
    now: u64,
    certificate: Option<&str>,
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
    // 4. Issuer, audience, subject and scopes.
    if text(&claims, "iss").as_deref() != Some(anchor.issuer.as_str()) {
        return Err(refused(4, "another issuer"));
    }
    // One destination: the identifier the token was issued for (RFC 8707).
    let audience = match claims.get("aud") {
        Some(serde_json::Value::String(one)) => Some(one.as_str()),
        Some(serde_json::Value::Array(many)) if many.len() == 1 => many[0].as_str(),
        _ => None,
    }
    .filter(|aud| permguard_core::identifier::Identifier::parse(aud).is_ok())
    .ok_or_else(|| refused(4, "no identifier as its audience"))?
    .to_owned();
    let subject = text(&claims, "sub")
        .and_then(|sub| Principal::of_subject(anchor.issuer.clone(), &sub).ok())
        .ok_or_else(|| refused(4, "no principal as its subject"))?;
    critical(&claims).map_err(|error| refused(4, error.sentence()))?;
    let details = details_of(claims.get(permguard_core::authz::AUTHORIZATION_DETAILS))
        .ok_or_else(|| refused(4, "its authorization_details do not read"))?;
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
    // 6. Status, from the list the issuer signed for its uri.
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
    if entry != VALID {
        return Err(refused(6, "revoked or suspended"));
    }
    // 7. The certificate the token is bound to (RFC 8705): a copied token is worth nothing
    // without the certificate's key.
    let confirmation = match claims.get("cnf") {
        None if anchor.bound_only => {
            return Err(refused(
                7,
                "not bound to a certificate, which `regulated` requires",
            ));
        }
        None => Confirmation::Bearer,
        Some(confirmation) => {
            let bound = confirmation
                .as_object()
                .filter(|members| members.len() == 1)
                .and_then(|members| members.get("x5t#S256"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| refused(7, "a confirmation other than a certificate thumbprint"))?;
            match certificate {
                Some(presented) if presented == bound => {}
                Some(_) => return Err(refused(7, "bound to another certificate")),
                None => {
                    return Err(refused(
                        7,
                        "bound to a certificate the connection does not present",
                    ));
                }
            }
            Confirmation::Certificate(bound.to_owned())
        }
    };
    Ok(Verified {
        subject,
        client_id: text(&claims, "client_id").unwrap_or_default(),
        grant: TokenGrant {
            details,
            audience,
            confirmation,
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
/// one is the inner authenticator's, which knows the bootstrap certificate.
pub struct TokenAuthenticator {
    pub trust: Arc<dyn Trust>,
    pub inner: Arc<dyn permguard_core::authz::Authenticator>,
    pub time: Arc<crate::time::TimeGuard>,
}

impl permguard_core::authz::Authenticator for TokenAuthenticator {
    fn verifies_bearer_tokens(&self) -> bool {
        true
    }

    fn authenticate(
        &self,
        peer: Option<&permguard_core::PeerIdentity>,
        bearer: Option<&str>,
    ) -> Result<permguard_core::authz::Actor, permguard_core::AccessDenial> {
        let Some(token) = bearer else {
            return self.inner.authenticate(peer, None);
        };
        let mut key_fetched = false;
        let outcome = match self.trust.anchor() {
            Some(anchor) => verify_presented(
                token,
                &anchor,
                self.trust.lists(),
                self.time.now_secs(),
                peer.and_then(thumbprint_of).as_deref(),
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
            Err(refused) if refused.reason == NO_KEY_SET || refused.reason == LIST_EXPIRED => {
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
    use permguard_core::authz::{Actor, Authenticator as _, Resource, operations};
    use permguard_objects::status_list::StatusList;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use serde_json::json;

    const ISSUER: &str = "https://authority.example:8443";
    const URI: &str = "https://authority.example:8443/authority/v1/status-lists/0198f2aa-0000-7000-8000-000000000003";
    const NOW: u64 = 1_800_000_000;
    const SUB: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing";
    const AUD: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";

    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[5; 32]).expect("a key")
    }

    fn anchor(pair: &Ed25519KeyPair) -> Anchor {
        Anchor {
            issuer: ISSUER.to_owned(),
            keys: vec![PinnedKey {
                kid: "authority.tokens:k1".to_owned(),
                algorithm: "EdDSA",
                public_key: pair.public_key().as_ref().to_vec(),
            }],
            bound_only: false,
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

    /// D16: a token bound to a certificate verifies only on a connection presenting it: another
    /// certificate, none, or a confirmation other than a thumbprint is refused at step 7.
    #[test]
    fn a_bound_token_verifies_only_with_its_certificate() {
        let pair = pair();
        let held = lists(NOW + 60);
        let (one, thumbprint) = peer(0xab);
        let (other, _) = peer(0xcd);
        assert_eq!(thumbprint_of(&one).as_deref(), Some(thumbprint.as_str()));
        let bound = sign(
            &pair,
            header(),
            claims(json!({"cnf": {"x5t#S256": thumbprint}})),
        );
        let at = |certificate: Option<&permguard_core::PeerIdentity>| {
            verify_presented(
                &bound,
                &anchor(&pair),
                &held,
                NOW,
                certificate.and_then(thumbprint_of).as_deref(),
            )
        };
        at(Some(&one)).expect("its own certificate");
        assert_eq!(at(Some(&other)).expect_err("another").step, 7);
        assert_eq!(at(None).expect_err("none").step, 7);
        assert_eq!(
            verify(&bound, &anchor(&pair), &held, NOW)
                .expect_err("no certificate")
                .step,
            7
        );
        for confirmation in [
            json!({"jkt": "abc"}),
            json!({"x5t#S256": thumbprint, "jkt": "abc"}),
            json!("x5t"),
        ] {
            let token = sign(&pair, header(), claims(json!({"cnf": confirmation})));
            let refused = verify_presented(&token, &anchor(&pair), &held, NOW, Some(&thumbprint))
                .expect_err("not a thumbprint alone");
            assert_eq!(refused.step, 7, "{confirmation}");
        }
    }

    /// D17: under `regulated` an unbound token is refused at step 7; under the other profiles it
    /// is admitted, with a certificate or without.
    #[test]
    fn regulated_admits_bound_tokens_only() {
        let pair = pair();
        let held = lists(NOW + 60);
        let (_, thumbprint) = peer(0xab);
        let unbound = sign(&pair, header(), claims(json!({})));
        verify_presented(&unbound, &anchor(&pair), &held, NOW, Some(&thumbprint))
            .expect("unbound, with a certificate");
        verify(&unbound, &anchor(&pair), &held, NOW).expect("unbound, without");
        let regulated = Anchor {
            bound_only: true,
            ..anchor(&pair)
        };
        assert_eq!(
            verify_presented(&unbound, &regulated, &held, NOW, Some(&thumbprint))
                .expect_err("unbound under regulated")
                .step,
            7
        );
        let bound = sign(
            &pair,
            header(),
            claims(json!({"cnf": {"x5t#S256": thumbprint}})),
        );
        verify_presented(&bound, &regulated, &held, NOW, Some(&thumbprint))
            .expect("bound under regulated");
    }

    /// The issuer's list holding entry 1 revoked and entry 2 suspended, `exp` as given.
    fn list_of(exp: u64) -> HeldList {
        let mut list = StatusList::new(2, permguard_objects::status_list::ENTRIES).expect("a list");
        list.set(1, 1).expect("revoked");
        list.set(2, 2).expect("suspended");
        HeldList {
            issuer: ISSUER.to_owned(),
            uri: URI.to_owned(),
            iat: NOW - 10,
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

    fn claims(changes: serde_json::Value) -> serde_json::Value {
        let mut claims = json!({
            "iss": ISSUER, "sub": SUB, "client_id": "pgak_AAAAAAAAAAAAAAAAAAAA",
            "aud": AUD, "scope": "decision.evaluate",
            "authorization_details": [{
                "type": permguard_core::authz::SCOPE_TYPE,
                "selector": "plane/data/tenant/application/profile/native/zone/billing/*",
                "actions": ["decision.evaluate"],
            }],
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

    /// A token of the Authority Plane, for one destination, current and `VALID`, becomes its
    /// subject acting within its elements, the list version with it.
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
        let verified = verify(&token, &anchor(&pair), &lists(NOW + 60), NOW).expect("verified");
        assert_eq!(verified.subject.to_string(), SUB);
        assert_eq!(verified.client_id, "pgak_AAAAAAAAAAAAAAAAAAAA");
        let billing = Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Application,
            "billing",
            "l1",
        );
        assert!(
            verified
                .grant
                .permits(operations::DECISION_EVALUATE, &billing)
        );
        assert!(!verified.grant.permits(
            operations::DECISION_EVALUATE,
            &Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Application,
                "payroll",
                "l1"
            )
        ));
        assert!(!verified.grant.permits(operations::EVENT_SUBMIT, &billing));
        assert_eq!(
            (verified.grant.list_iat, verified.grant.list_digest),
            (NOW - 10, [7; 32])
        );
        // An audience given as an array of one names it too.
        let token = sign(&pair, header(), claims(json!({ "aud": [AUD] })));
        verify(&token, &anchor(&pair), &lists(NOW + 60), NOW).expect("addressed");
        // The subject is the pair (`iss`, `sub`), and the token says how it is bound.
        assert_eq!(verified.subject.issuer(), Some(ISSUER));
        assert_eq!(verified.grant.audience, AUD);
        assert_eq!(
            verified.grant.confirmation,
            permguard_core::authz::Confirmation::Bearer
        );
    }

    /// SEC-043: a Plane ignores a claim it does not know, but refuses, `401 invalid_token` at
    /// step 4, a token whose `permguard_crit` names a claim the Plane does not enforce, a claim
    /// the token does not hold, or is anything but an array of claim names.
    #[test]
    fn sec_043_a_token_naming_in_permguard_crit_a_claim_the_plane_does_not_know_is_refused() {
        let pair = pair();
        let held = lists(NOW + 60);
        let unknown = sign(&pair, header(), claims(json!({"permguard_plan": "gold"})));
        verify(&unknown, &anchor(&pair), &held, NOW).expect("an unknown claim is ignored");
        let enforced = sign(
            &pair,
            header(),
            claims(json!({"permguard_crit": ["aud", "authorization_details"]})),
        );
        verify(&enforced, &anchor(&pair), &held, NOW).expect("claims the Plane enforces");
        for (crit, reason) in [
            (
                json!(["permguard_plan"]),
                CritError::Unknown(String::new()).sentence(),
            ),
            (
                json!(["scope"]),
                CritError::Unknown(String::new()).sentence(),
            ),
            (json!(["cnf"]), CritError::NotHeld(String::new()).sentence()),
            (json!([]), CritError::Empty.sentence()),
            (json!("aud"), CritError::Form.sentence()),
            (json!(["aud", 7]), CritError::Form.sentence()),
            (json!({"aud": true}), CritError::Form.sentence()),
        ] {
            let token = sign(
                &pair,
                header(),
                claims(json!({"permguard_crit": crit, "permguard_plan": "gold"})),
            );
            let refused = verify(&token, &anchor(&pair), &held, NOW).expect_err("refused");
            assert_eq!((refused.step, refused.reason), (4, reason), "{crit}");
        }
        // The authenticator answers it as every refused token: `401`, never naming the claim.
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
            .authenticate(None, Some(&token))
            .expect_err("refused");
        assert_eq!(denied.http_status(), 401);
        assert!(
            !denied.message().contains("permguard_plan"),
            "{}",
            denied.message()
        );
    }

    #[test]
    fn every_step_refuses_what_it_checks() {
        let pair = pair();
        let other = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).expect("a key");
        let held = lists(NOW + 60);
        let step = |token: &str| {
            verify(token, &anchor(&pair), &held, NOW)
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
            json!({"sub": null}),
            json!({"authorization_details": null}),
            json!({"authorization_details": []}),
            json!({"permguard_scopes": [{"operations": ["x"], "selector": "host"}], "authorization_details": null}),
            json!({"authorization_details": [{"type": permguard_core::authz::SCOPE_TYPE, "selector": "plane/data/*", "actions": []}]}),
            json!({"authorization_details": [{"type": permguard_core::authz::SCOPE_TYPE, "selector": "nowhere/*", "actions": ["x"]}]}),
            json!({"authorization_details": [{"type": permguard_core::authz::SCOPE_TYPE, "selector": "host", "actions": ["x"], "y": 1}]}),
            json!({"authorization_details": [{"type": "payment_initiation", "selector": "host", "actions": ["x"]}]}),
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
                json!({"type": permguard_core::authz::SCOPE_TYPE, "selector": "host", "actions": ["x"]})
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
        assert!(details_of(Some(&json!(many))).is_none());
        assert_eq!(
            details_of(Some(&json!(many[..MAX_TOKEN_SCOPES]))).map(|details| details.len()),
            Some(MAX_TOKEN_SCOPES)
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
                "suspended",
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
                NOW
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
            _peer: Option<&permguard_core::PeerIdentity>,
            bearer: Option<&str>,
        ) -> Result<Actor, permguard_core::AccessDenial> {
            assert!(bearer.is_none(), "a bearer is never handed on");
            Ok(Actor::Anonymous)
        }
    }

    #[test]
    fn the_authenticator_decides_every_bearer_and_asks_for_a_key_it_lacks() {
        let pair = pair();
        let trust = Arc::new(Fixed(
            Some(anchor(&pair)),
            lists(NOW + 60),
            std::sync::Mutex::default(),
            std::sync::Mutex::default(),
        ));
        let authenticator = TokenAuthenticator {
            trust: Arc::clone(&trust) as Arc<dyn Trust>,
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let token = sign(&pair, header(), claims(json!({})));
        let actor = authenticator
            .authenticate(None, Some(&token))
            .expect("verified");
        assert_eq!(actor.principal().expect("a principal").to_string(), SUB);
        assert_eq!(
            authenticator.authenticate(None, None).expect("the inner's"),
            Actor::Anonymous
        );
        assert!(authenticator.authenticate(None, Some("opaque")).is_err());
        let rotated = sign(
            &pair,
            json!({"alg": "EdDSA", "kid": "authority.tokens:k2", "typ": "at+jwt"}),
            claims(json!({})),
        );
        assert!(authenticator.authenticate(None, Some(&rotated)).is_err());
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
        let pending = authenticator
            .authenticate(None, Some(&opened))
            .expect_err("not held");
        assert!(pending.is_pending(), "{pending}");
        assert_eq!(pending.http_status(), 503);
        assert_eq!(status_list_uri_of(&opened).as_deref(), Some(other.as_str()));
        assert_eq!(*trust.3.lock().expect("held"), vec![other.clone()]);

        // No key set held yet: every bearer refused, as the Host's fault, `503` and never `401`,
        // so no client drops a good token for it.
        let empty = TokenAuthenticator {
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
            .authenticate(None, Some(&token))
            .expect_err("no key set");
        assert!(refused.is_pending(), "{refused}");
        assert_eq!(refused.http_status(), 503);

        // The token's list held but expired, the Authority Plane away: refused as the Host's
        // fault too.
        let stale = TokenAuthenticator {
            trust: Arc::new(Fixed(
                Some(anchor(&pair)),
                lists(NOW - 1),
                Default::default(),
                Default::default(),
            )),
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let refused = stale.authenticate(None, Some(&token)).expect_err("stale");
        assert!(refused.is_pending(), "{refused}");

        // A token at fault is `401`: expired, here.
        let expired = sign(&pair, header(), claims(json!({"exp": NOW - 3_600})));
        let refused = authenticator
            .authenticate(None, Some(&expired))
            .expect_err("expired");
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
        let trust = Arc::new(Fetching(
            anchor(&pair),
            lists(NOW + 60),
            std::sync::atomic::AtomicBool::new(true),
        ));
        let authenticator = TokenAuthenticator {
            trust: Arc::clone(&trust) as Arc<dyn Trust>,
            inner: Arc::new(Inner),
            time: Arc::new(crate::time::TimeGuard::fixed(NOW)),
        };
        let rotated = sign(
            &pair,
            json!({"alg": "EdDSA", "kid": "authority.tokens:k2", "typ": "at+jwt"}),
            claims(json!({})),
        );
        let pending = authenticator
            .authenticate(None, Some(&rotated))
            .expect_err("not held yet");
        assert!(pending.is_pending(), "{pending}");
        assert_eq!(pending.http_status(), 503);

        trust.2.store(false, std::sync::atomic::Ordering::SeqCst);
        let refused = authenticator
            .authenticate(None, Some(&rotated))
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
        assert_eq!(said.client_id, "pgak_AAAAAAAAAAAAAAAAAAAA");
        assert_eq!(said.exp, Some(NOW + 3_600));
        assert_eq!(said.sub.chars().count(), LOGGED_CLAIM);
        let nothing = said_of("opaque");
        assert!(nothing.kid.is_empty() && nothing.sub.is_empty() && nothing.exp.is_none());
    }
}
