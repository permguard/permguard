// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! DPoP at a TLS listener (`req1-iam-community.md` What a Plane checks, step 4): the proof of
//! RFC 9449 that a request's caller holds the key its token's `cnf.jkt` names, and the state each
//! replica keeps to accept a proof once.
//!
//! | Check     | Value                                                                                 |
//! | --------- | ------------------------------------------------------------------------------------- |
//! | Header    | `typ` `dpop+jwt`, an asymmetric `alg` of [`ALGORITHMS`], `jwk` a public key            |
//! | Signature | With that `jwk`                                                                       |
//! | `htm`     | The request's method; `POST` on gRPC                                                  |
//! | `htu`     | The listener's `public_url` and the operation's path, without query; on gRPC          |
//! |           | `https://<host>:<port>/<service>/<method>`, Permguard's profile of RFC 9449            |
//! | `iat`     | Within a minute of now                                                                |
//! | `nonce`   | The replica's current `DPoP-Nonce`, else `use_dpop_nonce`                              |
//! | `jti`     | Not seen at this replica while that nonce is valid, inserted atomically               |
//! | `ath`     | The SHA-256 of the access token, when one is presented                                |
//! | Key       | The RFC 7638 thumbprint of `jwk` = the token's `cnf.jkt`                              |
//!
//! A replica's nonce changes every `dpop.nonce_lifetime` and at every start, and its `jti` cache
//! holds only the proofs of the nonce in force: a proof works at one replica, once. Each principal
//! holds at most `dpop.jti_per_principal` of the cache's `dpop.jti_cache` entries, and its proofs
//! past it are refused, never another's; when the whole cache is full the replica changes its
//! nonce and empties the cache, so no `jti` is forgotten while its nonce works, and the refusal is
//! counted ([`NONCE_SATURATION`]).
//!
//! [`Replica::check`] is what a Plane runs on a `DPoP` token's request; the Authority Plane runs the
//! same at `/token`, with no access token and no `cnf.jkt` to match, and binds the token it issues
//! to the [`Proved::jkt`] it answers.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::codes;
use permguard_core::{Metric, Metrics};
use sha2::{Digest as _, Sha256};

/// The `typ` of a DPoP proof (RFC 9449, section 4.2).
pub const PROOF_TYPE: &str = "dpop+jwt";
/// The most bytes a proof takes, checked before it is split.
pub const MAX_PROOF_BYTES: usize = 8 * 1024;
/// How far a proof's `iat` may be from now, either way.
pub const IAT_WINDOW: u64 = 60;
/// The signature algorithms a proof may use: asymmetric, as RFC 9449 requires.
pub const ALGORITHMS: [&str; 5] = ["ES256", "ES384", "EdDSA", "RS256", "PS256"];
/// The proofs refused because the replica changed its nonce when its `jti` cache was full
/// (`dpop.nonce_saturation`): never silent (SEC-014).
pub const NONCE_SATURATION: Metric = Metric::counter(
    "permguard_dpop_nonce_saturation_total",
    "DPoP proofs refused `use_dpop_nonce` because the replica's jti cache filled and its nonce changed.",
);

/// How full a replica's `jti` cache is: the pressure that, at `dpop.jti_cache`, changes its nonce
/// and costs every client a retry.
pub const JTI_CACHE: Metric = Metric::gauge(
    "permguard_dpop_jti_cache_entries",
    "The DPoP proofs' jti this replica remembers under its current nonce, at most dpop.jti_cache; \
     the nonce changes and the cache empties when it fills.",
);

/// The bounds of a replica's DPoP state, from `dpop.*` (`req1-iam-community.md` Configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// `dpop.nonce_lifetime`: how long one nonce is in force.
    pub nonce_lifetime: Duration,
    /// `dpop.jti_cache`: the `jti` the replica remembers at most, every principal together.
    pub jti_cache: u32,
    /// `dpop.jti_per_principal`: the share of the cache one principal may hold.
    pub jti_per_principal: u32,
}

impl Default for Settings {
    /// The defaults of `dpop.*`: a nonce of 5 minutes, 100 000 `jti`, 1 000 a principal.
    fn default() -> Self {
        Self {
            nonce_lifetime: permguard_core::config::DEFAULT_DPOP_NONCE_LIFETIME,
            jti_cache: permguard_core::config::DEFAULT_DPOP_JTI_CACHE,
            jti_per_principal: permguard_core::config::DEFAULT_DPOP_JTI_PER_PRINCIPAL,
        }
    }
}

impl Settings {
    /// The settings `config` holds.
    pub fn of(config: &permguard_core::Config) -> Self {
        Self {
            nonce_lifetime: config.dpop_nonce_lifetime(),
            jti_cache: config.dpop_jti_cache(),
            jti_per_principal: config.dpop_jti_per_principal(),
        }
    }
}

/// What a proof must name: the request it signs, the token it goes with and who presents it.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The request's method: `POST` on gRPC.
    pub method: &'a str,
    /// The listener's `public_url` joined to the operation's path ([`url_of`]).
    pub url: &'a str,
    /// The access token the request carries, whose SHA-256 the proof's `ath` is; none at `/token`.
    pub access_token: Option<&'a str>,
    /// The token's `cnf.jkt`, which the proof's key must be; none at `/token`.
    pub jkt: Option<&'a str>,
    /// Whose share of the `jti` cache the proof spends: the issuer and subject of its token, or the
    /// client at `/token`.
    pub principal: &'a str,
}

/// A proof accepted: the thumbprint (RFC 7638) of the key it proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    pub jkt: String,
}

/// Why a proof was refused, each with the code the caller is answered (RFC 9449, sections 7.1 and
/// 8): `401` with `WWW-Authenticate: DPoP error="…"`, and the replica's nonce with
/// `use_dpop_nonce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The proof does not verify, or does not name this request, its token or its key.
    Invalid(&'static str),
    /// The proof carries no nonce, or not the one in force: sign again with the current one.
    UseNonce,
    /// The cache filled and the replica changed its nonce: sign again with the new one.
    Saturated,
    /// A `jti` already seen at this replica under the nonce in force.
    Replayed,
    /// The proof's principal holds its whole share of the cache until the nonce changes.
    OverQuota,
}

impl Refusal {
    /// The stable code the caller is answered with.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid(_) | Self::OverQuota => codes::iam::INVALID_DPOP_PROOF,
            Self::UseNonce | Self::Saturated => codes::iam::USE_DPOP_NONCE,
            Self::Replayed => codes::iam::DPOP_PROOF_REPLAYED,
        }
    }

    /// Why, in a sentence for the log and the caller.
    pub fn sentence(self) -> &'static str {
        match self {
            Self::Invalid(reason) => reason,
            Self::UseNonce => "the proof does not carry this replica's current DPoP-Nonce",
            Self::Saturated => {
                "this replica's DPoP cache filled and its nonce changed: sign again with the new one"
            }
            Self::Replayed => "the proof's jti was already used at this replica",
            Self::OverQuota => {
                "the caller holds its whole share of this replica's DPoP cache until its nonce changes"
            }
        }
    }
}

/// The URL a proof's `htu` must name for a request of `path` on a listener reached at
/// `public_url`: the two joined, never what the request says its host was, so a gateway that
/// rewrites the host or the path does not break a proof.
pub fn url_of(public_url: &str, path: &str) -> String {
    format!("{}{path}", public_url.trim_end_matches('/'))
}

/// The thumbprint (RFC 7638) of a public `jwk`: the SHA-256 of its required members, in that
/// order and with no spaces, in unpadded base64url. `None` for a key of no type this module reads.
pub fn thumbprint(jwk: &serde_json::Value) -> Option<String> {
    let text = |name: &str| jwk.get(name)?.as_str().map(str::to_owned);
    let quoted = |value: String| serde_json::to_string(&value).ok();
    let members = match jwk.get("kty")?.as_str()? {
        "EC" => format!(
            "{{\"crv\":{},\"kty\":\"EC\",\"x\":{},\"y\":{}}}",
            quoted(text("crv")?)?,
            quoted(text("x")?)?,
            quoted(text("y")?)?
        ),
        "OKP" => format!(
            "{{\"crv\":{},\"kty\":\"OKP\",\"x\":{}}}",
            quoted(text("crv")?)?,
            quoted(text("x")?)?
        ),
        "RSA" => format!(
            "{{\"e\":{},\"kty\":\"RSA\",\"n\":{}}}",
            quoted(text("e")?)?,
            quoted(text("n")?)?
        ),
        _ => return None,
    };
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes())))
}

/// The SHA-256 of an access token, as a proof's `ath` carries it.
pub fn token_hash(access_token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()))
}

/// What a proof that verified says, before the replica judges its nonce and `jti`.
#[derive(Debug)]
struct Claims {
    jti: String,
    nonce: Option<String>,
    jkt: String,
}

/// Checks `proof` against `expected` at `now`: everything RFC 9449 asks of it but its nonce and its
/// `jti`, which only the replica that holds them judges.
fn verified(proof: &str, expected: &Expected<'_>, now: u64) -> Result<Claims, Refusal> {
    let invalid = Refusal::Invalid;
    if proof.len() > MAX_PROOF_BYTES {
        return Err(invalid("the proof is larger than a proof may be"));
    }
    let mut parts = proof.split('.');
    let (Some(protected), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("the proof is not a compact JWS"));
    };
    let decode = |part: &str| -> Option<serde_json::Value> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let header = decode(protected)
        .filter(serde_json::Value::is_object)
        .ok_or(invalid("the proof's header does not read"))?;
    let claims = decode(payload)
        .filter(serde_json::Value::is_object)
        .ok_or(invalid("the proof's claims do not read"))?;
    let text = |value: &serde_json::Value, name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    // The header: its type, an asymmetric algorithm, and a public key alone.
    if text(&header, "typ").as_deref() != Some(PROOF_TYPE) {
        return Err(invalid("the proof's typ is not dpop+jwt"));
    }
    let alg = text(&header, "alg").ok_or(invalid("the proof names no alg"))?;
    let jwk = header
        .get("jwk")
        .filter(|jwk| jwk.is_object())
        .ok_or(invalid("the proof carries no jwk"))?;
    if ["d", "p", "q", "dp", "dq", "qi", "k"]
        .iter()
        .any(|private| jwk.get(private).is_some())
    {
        return Err(invalid("the proof's jwk holds a private key"));
    }
    // The signature, with that key.
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| invalid("the proof's signature does not read"))?;
    let signed = format!("{protected}.{payload}");
    verify_signature(&alg, jwk, signed.as_bytes(), &signature)?;
    // The request it signs.
    if text(&claims, "htm").as_deref() != Some(expected.method) {
        return Err(invalid("the proof's htm is not this request's method"));
    }
    let named = text(&claims, "htu").ok_or(invalid("the proof names no htu"))?;
    match (normalized(&named), normalized(expected.url)) {
        (Some(named), Some(called)) if named == called => {}
        _ => {
            return Err(invalid(
                "the proof's htu is not this listener's URL for this request",
            ));
        }
    }
    let iat = claims
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .ok_or(invalid("the proof's iat is not a number of seconds"))?;
    if iat.abs_diff(now) > IAT_WINDOW {
        return Err(invalid("the proof's iat is not within a minute of now"));
    }
    let jti = text(&claims, "jti")
        .filter(|jti| !jti.is_empty())
        .ok_or(invalid("the proof names no jti"))?;
    if let Some(access_token) = expected.access_token
        && text(&claims, "ath").as_deref() != Some(token_hash(access_token).as_str())
    {
        return Err(invalid(
            "the proof's ath is not the SHA-256 of the access token",
        ));
    }
    let nonce = match claims.get("nonce") {
        None => None,
        Some(serde_json::Value::String(nonce)) => Some(nonce.clone()),
        Some(_) => return Err(invalid("the proof's nonce is not a string")),
    };
    // The key: the one the token is bound to.
    let jkt = thumbprint(jwk).ok_or(invalid("the proof's jwk is of no key type it may be"))?;
    if expected.jkt.is_some_and(|bound| bound != jkt) {
        return Err(invalid(
            "the proof's key is not the one the token is bound to",
        ));
    }
    Ok(Claims { jti, nonce, jkt })
}

/// Verifies `signature` over `signed` with `jwk` under `alg`: the key's type and curve must be the
/// algorithm's.
fn verify_signature(
    alg: &str,
    jwk: &serde_json::Value,
    signed: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    use ring::signature;
    let member = |name: &str| -> Result<Vec<u8>, Refusal> {
        jwk.get(name)
            .and_then(serde_json::Value::as_str)
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
            .ok_or(Refusal::Invalid(
                "the proof's jwk lacks a member its key type needs",
            ))
    };
    let kind = |kty: &str, crv: Option<&str>| {
        jwk.get("kty").and_then(serde_json::Value::as_str) == Some(kty)
            && crv.is_none_or(|crv| jwk.get("crv").and_then(serde_json::Value::as_str) == Some(crv))
    };
    let elliptic = |crv: &str, size: usize| -> Result<Vec<u8>, Refusal> {
        if !kind("EC", Some(crv)) {
            return Err(Refusal::Invalid("the proof's jwk is not a key of its alg"));
        }
        let (x, y) = (member("x")?, member("y")?);
        if x.len() != size || y.len() != size {
            return Err(Refusal::Invalid(
                "the proof's jwk is not a point of its curve",
            ));
        }
        Ok([&[0x04][..], &x, &y].concat())
    };
    let verified = match alg {
        "ES256" => signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_FIXED,
            elliptic("P-256", 32)?,
        )
        .verify(signed, signature),
        "ES384" => signature::UnparsedPublicKey::new(
            &signature::ECDSA_P384_SHA384_FIXED,
            elliptic("P-384", 48)?,
        )
        .verify(signed, signature),
        "EdDSA" => {
            if !kind("OKP", Some("Ed25519")) {
                return Err(Refusal::Invalid("the proof's jwk is not a key of its alg"));
            }
            signature::UnparsedPublicKey::new(&signature::ED25519, member("x")?)
                .verify(signed, signature)
        }
        "RS256" | "PS256" => {
            if !kind("RSA", None) {
                return Err(Refusal::Invalid("the proof's jwk is not a key of its alg"));
            }
            let algorithm: &signature::RsaParameters = if alg == "RS256" {
                &signature::RSA_PKCS1_2048_8192_SHA256
            } else {
                &signature::RSA_PSS_2048_8192_SHA256
            };
            signature::RsaPublicKeyComponents {
                n: member("n")?,
                e: member("e")?,
            }
            .verify(algorithm, signed, signature)
        }
        _ => {
            return Err(Refusal::Invalid(
                "the proof's alg is not an asymmetric one it may use",
            ));
        }
    };
    verified.map_err(|_| Refusal::Invalid("the proof's signature does not verify"))
}

/// A URL as an `htu` is compared (RFC 9449, section 4.3): without its query and fragment, its
/// scheme and host in lower case, a default port left out. `None` for anything but an `http` or
/// `https` URL with a host.
fn normalized(url: &str) -> Option<String> {
    let url = url.split(['?', '#']).next()?;
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    let authority = match scheme.as_str() {
        "https" => authority.strip_suffix(":443").unwrap_or(&authority),
        "http" => authority.strip_suffix(":80").unwrap_or(&authority),
        _ => return None,
    };
    Some(format!("{scheme}://{authority}{path}"))
}

/// A fresh nonce: 128 bits of the OS random source, in unpadded base64url; `None` when the source
/// refuses.
fn fresh_nonce() -> Option<String> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// The nonce in force and the proofs it has accepted.
#[derive(Debug)]
struct State {
    /// The nonce in force: none only while the OS random source refuses one, every proof then
    /// refused.
    nonce: Option<String>,
    /// When it was made, in seconds since the epoch.
    made: u64,
    /// The SHA-256 of every `jti` accepted under it: a bounded size whatever a `jti` holds.
    seen: HashSet<[u8; 32]>,
    /// How many of them each principal spent.
    spent: HashMap<String, u32>,
    /// The nonce the last full cache retired: a proof still carrying it is a saturation refusal.
    saturated: Option<String>,
}

impl State {
    fn fresh(now: u64) -> Self {
        Self {
            nonce: fresh_nonce(),
            made: now,
            seen: HashSet::new(),
            spent: HashMap::new(),
            saturated: None,
        }
    }

    /// A new nonce and an empty cache; the retired nonce remembered when the cache was full.
    fn renew(&mut self, now: u64, saturated: bool) {
        let retired = self.nonce.take();
        *self = Self::fresh(now);
        if saturated {
            self.saturated = retired;
        }
    }
}

/// One replica's DPoP state: its nonce and the `jti` it accepted under it. A restart makes a new
/// one, so every proof made before it is void.
pub struct Replica {
    settings: Settings,
    state: Mutex<State>,
    metrics: Metrics,
}

impl std::fmt::Debug for Replica {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Replica")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Replica {
    /// A replica's state at its start, `now`: a nonce of its own and an empty cache.
    pub fn new(settings: Settings, metrics: Metrics, now: u64) -> Self {
        Self {
            settings,
            state: Mutex::new(State::fresh(now)),
            metrics,
        }
    }

    /// A replica whose nonce in force at `now` is `nonce`: what the shared DPoP vectors
    /// (`contracts/vectors/dpop.json`) are judged by, since a proof names the nonce it was given.
    /// Tests only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_nonce(settings: Settings, metrics: Metrics, now: u64, nonce: &str) -> Self {
        let replica = Self::new(settings, metrics, now);
        replica
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .nonce = Some(nonce.to_owned());
        replica
    }

    /// The nonce in force at `now`, a new one once the last has lived `dpop.nonce_lifetime`: what
    /// `DPoP-Nonce` answers.
    pub fn nonce(&self, now: u64) -> Option<String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.current(&mut state, now);
        state.nonce.clone()
    }

    /// Renews the nonce of `state` when its lifetime has passed at `now`.
    fn current(&self, state: &mut State, now: u64) {
        if now.saturating_sub(state.made) >= self.settings.nonce_lifetime.as_secs() {
            state.renew(now, false);
        }
    }

    // conformance: boundary
    /// Checks `proof` for the request `expected` names, at `now`, and accepts its `jti` once: the
    /// proof verifies, carries the nonce in force, and its `jti` is new at this replica and within
    /// its principal's share, inserted under the one lock that judged the nonce.
    pub fn check(&self, proof: &str, expected: &Expected<'_>, now: u64) -> Result<Proved, Refusal> {
        let claims = verified(proof, expected, now)?;
        let digest: [u8; 32] = Sha256::digest(claims.jti.as_bytes()).into();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.current(&mut state, now);
        let Some(nonce) = state.nonce.as_deref() else {
            return Err(Refusal::Invalid("this replica holds no DPoP nonce"));
        };
        match claims.nonce.as_deref() {
            Some(carried) if carried == nonce => {}
            Some(carried) if state.saturated.as_deref() == Some(carried) => {
                drop(state);
                self.saturation();
                return Err(Refusal::Saturated);
            }
            _ => return Err(Refusal::UseNonce),
        }
        if state.seen.contains(&digest) {
            return Err(Refusal::Replayed);
        }
        let spent = state.spent.get(expected.principal).copied().unwrap_or(0);
        if spent >= self.settings.jti_per_principal {
            return Err(Refusal::OverQuota);
        }
        if state.seen.len() >= self.settings.jti_cache as usize {
            state.renew(now, true);
            self.metrics.set(&JTI_CACHE, &[], state.seen.len() as f64);
            drop(state);
            self.saturation();
            return Err(Refusal::Saturated);
        }
        state.seen.insert(digest);
        state.spent.insert(expected.principal.to_owned(), spent + 1);
        self.metrics.set(&JTI_CACHE, &[], state.seen.len() as f64);
        Ok(Proved { jkt: claims.jkt })
    }

    /// A proof refused because the cache filled: counted, and said in the log.
    fn saturation(&self) {
        self.metrics.count(&NONCE_SATURATION, &[]);
        tracing::warn!(
            event.name = "dpop.nonce_saturation",
            component = "host",
            "a DPoP proof was refused: this replica's jti cache filled and its nonce changed"
        );
    }
}

#[cfg(test)]
mod tests;
