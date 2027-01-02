// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An issuer of JWTs as an Identity Source (`req1-iam-community.md` Authority Plane and OIDC): its
//! settings, the keys of its JWKS that count, and the checks a JWT presented at `/token` as a
//! client assertion passes against it. Permguard keeps no secret of the issuer: only its public
//! keys, read from where it publishes them; nothing of a JWT is ever stored, shown or logged.
//!
//! | Step | Check, against one source                                                                 | Refused, the reason recorded |
//! | ---: | ----------------------------------------------------------------------------------------- | ---------------------------- |
//! | 2    | [`Assertion::read`]: a compact JWS naming an algorithm and a `kid`, holding `iss`, `aud`, `exp`, `jti`; [`Checked::of`]: its algorithm among the source's, its claim a string | `assertion_malformed` |
//! | 4    | the JWKS read within `jwks.max_age`                                                       | `jwks_stale`                 |
//! | 5    | its `kid` a key of the JWKS in force, of a type its algorithm needs, which verifies it    | `assertion_signature`        |
//! | 6    | `aud` the source's `audience`, a string or an array of that one value                    | `assertion_audience`         |
//! | 7    | `exp` ahead by no more than `max_lifetime`, `nbf` and `iat` not ahead, with [`LEEWAY`]   | `assertion_expired`          |
//!
//! The issuer (step 3), the `jti` (step 8) and the rules (step 9) are the Authority Plane's, which
//! holds every source and the tokens (`crate::authority`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::codes;

use super::settings::{self, MAX_LIFETIME_CEILING, Material, OidcSettings};
use super::{IdentitySource, MAP, Settings, SourceState};

/// The signing algorithms an `oidc` source may admit: never `none` or an `HS*`, whose key would
/// be a secret Permguard holds.
pub const ALGORITHMS: [&str; 9] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];
/// The tolerance for clocks on `exp`, `nbf` and `iat`, in seconds.
pub const LEEWAY: u64 = 60;
/// The longest `jti` admitted.
pub const MAX_JTI_CHARS: usize = 256;
/// The most keys a JWKS answer holds.
pub const MAX_KEYS: usize = 100;
/// The longest JWT read.
pub const MAX_ASSERTION_BYTES: usize = 16 * 1024;
/// Where an issuer's discovery document is, below its URL.
pub const DISCOVERY: &str = "/.well-known/openid-configuration";

/// The members of a JWK kept: what verifies a signature and names the key, never a private one.
const PUBLIC_MEMBERS: [&str; 9] = ["kty", "kid", "use", "alg", "crv", "x", "y", "n", "e"];
/// The members only a private or a symmetric JWK holds.
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Why a JWT is refused against a source: the code the trail and the log record, never sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    pub why: &'static str,
}

fn refused(code: &'static str, why: &'static str) -> Refused {
    Refused { code, why }
}

/// The key type an algorithm needs: `kty`, and `crv` for an elliptic or an Edwards curve.
fn key_type(alg: &str) -> Option<(&'static str, Option<&'static str>)> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => Some(("RSA", None)),
        "ES256" => Some(("EC", Some("P-256"))),
        "ES384" => Some(("EC", Some("P-384"))),
        "EdDSA" => Some(("OKP", Some("Ed25519"))),
        _ => None,
    }
}

/// Whether `alg` is one no source may admit: `none`, or an `HS*`.
fn symmetric_or_none(alg: &str) -> bool {
    alg.eq_ignore_ascii_case("none") || alg.to_ascii_uppercase().starts_with("HS")
}

/// Whether `text` is a duration of the settings: digits, the first not zero, and `s`, `m`, `h` or
/// `d`.
fn duration_form(text: &str, units: &[char]) -> bool {
    let Some(digits) = text.strip_suffix(units) else {
        return false;
    };
    !digits.is_empty() && !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Checks an `https` URL with a host and no user or fragment.
fn check_https(url: &str, what: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("the {what} `{url}` is not https"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.contains('@') || url.contains('#') {
        return Err(format!(
            "the {what} `{url}` names no host, or names a user or a fragment"
        ));
    }
    Ok(())
}

/// Checks an `oidc` source's settings, what its schema states and what it cannot: its issuer and
/// JWKS URL `https`, its `tls.anchor`, when given, as an `x509` source's anchor is checked, its
/// algorithms 1 to 9 of [`ALGORITHMS`], `none` and `HS*` refused by name, its durations,
/// `max_lifetime` at most one hour, and 1 to 64 rules, which the Authority Plane checks with the
/// rest of its `map`. An anchor's validity depends on the time: [`check_anchor_in_force`].
pub fn check(settings: &Settings) -> Result<OidcSettings, String> {
    let held: OidcSettings = settings::read(settings)?;
    check_https(&held.issuer, "issuer")?;
    if held.audience.is_empty() {
        return Err("`audience` names the one value each JWT's `aud` holds".to_owned());
    }
    if let Some(anchor) = held.anchor() {
        super::kinds::check_anchor(anchor).map_err(|why| format!("`tls.anchor`: {why}"))?;
    }
    if let Some(jwks) = &held.jwks {
        if let Some(url) = &jwks.url {
            check_https(url, "JWKS URL")?;
        }
        if let Some(max_age) = &jwks.max_age {
            if !duration_form(max_age, &['s', 'm', 'h', 'd']) {
                return Err(format!(
                    "`jwks.max_age` `{max_age}` is a duration such as `24h`"
                ));
            }
            held.max_age()?;
        }
    }
    if held.algorithms.is_empty() || held.algorithms.len() > ALGORITHMS.len() {
        return Err(format!(
            "`algorithms` names 1 to {} signing algorithms",
            ALGORITHMS.len()
        ));
    }
    for (at, alg) in held.algorithms.iter().enumerate() {
        if symmetric_or_none(alg) {
            return Err(format!(
                "`{alg}` is never admitted: `none` signs nothing, and an HS algorithm's key is a \
                 secret Permguard would hold"
            ));
        }
        if !ALGORITHMS.contains(&alg.as_str()) {
            return Err(format!(
                "`{alg}` is not an algorithm an `oidc` source admits: {}",
                ALGORITHMS.join(", ")
            ));
        }
        if held.algorithms[..at].contains(alg) {
            return Err(format!("`algorithms` names `{alg}` twice"));
        }
    }
    if held.claim.as_deref().is_some_and(str::is_empty) {
        return Err("`claim` names a top-level claim".to_owned());
    }
    if let Some(max_lifetime) = &held.max_lifetime {
        if !duration_form(max_lifetime, &['s', 'm', 'h']) {
            return Err(format!(
                "`max_lifetime` `{max_lifetime}` is a duration such as `10m`"
            ));
        }
        if held.max_lifetime()? > MAX_LIFETIME_CEILING {
            return Err(format!(
                "`max_lifetime` `{max_lifetime}` is past one hour: a JWT presented is short-lived"
            ));
        }
    }
    if held.map.is_empty() {
        return Err(format!(
            "an `oidc` source maps its claim by 1 to {} rules, `{MAP}`",
            permguard_host::rules::MAX_RULES
        ));
    }
    Ok(held)
}

/// Checks that each CA certificate of the `tls.anchor` of `settings`, an `oidc` source's, is
/// within its validity at `now` (`req3-oidc-private-issuers.md` Content): judged when the anchor
/// is given or changed, at a create, an update or an apply. One that expires once accepted fails
/// the source's fetches instead (Expiry later), and never refuses a change that keeps it, such as
/// a disable.
pub fn check_anchor_in_force(settings: &Settings, now: u64) -> Result<(), String> {
    let held: OidcSettings = settings::read(settings)?;
    let Some(anchor) = held.anchor() else {
        return Ok(());
    };
    for der in anchor.der()? {
        permguard_host_core::x509::check_valid_at(&der, now)
            .map_err(|why| format!("`tls.anchor`: {why}"))?;
    }
    Ok(())
}

// conformance: boundary
/// The JWKS URL `<issuer>/.well-known/openid-configuration` names, read from its discovery
/// document `bytes`: its `issuer` the source's, byte for byte, and its `jwks_uri` `https`.
pub fn jwks_uri(bytes: &[u8], issuer: &str) -> Result<String, String> {
    let document: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("the discovery document does not read: {error}"))?;
    if document.get("issuer").and_then(serde_json::Value::as_str) != Some(issuer) {
        return Err(format!(
            "the discovery document's `issuer` is not the source's, `{issuer}`"
        ));
    }
    let uri = document
        .get("jwks_uri")
        .and_then(serde_json::Value::as_str)
        .ok_or("the discovery document names no `jwks_uri`")?;
    check_https(uri, "discovery document's `jwks_uri`")?;
    Ok(uri.to_owned())
}

/// The discovery document's URL of `issuer`.
pub fn discovery_url(issuer: &str) -> String {
    format!("{}{DISCOVERY}", issuer.trim_end_matches('/'))
}

// conformance: boundary
/// The keys of a JWKS answer that count for a source admitting `algorithms`, each with its public
/// members only: of `use` `sig` or without `use`, naming a `kid`, of a type an admitted algorithm
/// needs, its `alg`, when it names one, admitted; a key holding a private member counts for
/// nothing. At most [`MAX_KEYS`] keys an answer, and one key of a type a `kid`.
pub fn counted_keys(bytes: &[u8], algorithms: &[String]) -> Result<Vec<serde_json::Value>, String> {
    let document: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("the JWKS does not read: {error}"))?;
    let keys = document
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or("the JWKS holds no `keys` array")?;
    if keys.len() > MAX_KEYS {
        return Err(format!(
            "the JWKS holds {} keys, past {MAX_KEYS}",
            keys.len()
        ));
    }
    let text = |key: &serde_json::Value, name: &str| {
        key.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let mut counted: Vec<serde_json::Value> = Vec::new();
    for key in keys.iter().filter(|key| key.is_object()) {
        if PRIVATE_MEMBERS
            .iter()
            .any(|member| key.get(member).is_some())
        {
            continue;
        }
        if text(key, "use").is_some_and(|used| used != "sig")
            || key.get("use").is_some_and(|used| !used.is_string())
        {
            continue;
        }
        let Some(kid) = text(key, "kid").filter(|kid| !kid.is_empty()) else {
            continue;
        };
        let (kty, crv) = (text(key, "kty"), text(key, "crv"));
        let fits = |alg: &String| {
            key_type(alg).is_some_and(|(wanted, curve)| {
                kty.as_deref() == Some(wanted) && (curve.is_none() || crv.as_deref() == curve)
            }) && text(key, "alg").is_none_or(|named| named == *alg)
        };
        if !algorithms.iter().any(fits) {
            continue;
        }
        let mut kept = serde_json::Map::new();
        for member in PUBLIC_MEMBERS {
            if let Some(value) = key.get(member) {
                if !value.is_string() {
                    return Err(format!(
                        "the JWKS key `{kid}` holds a `{member}` that is not text"
                    ));
                }
                kept.insert(member.to_owned(), value.clone());
            }
        }
        let kept = serde_json::Value::Object(kept);
        if permguard_host_core::token::thumbprint(&kept).is_none() {
            return Err(format!(
                "the JWKS key `{kid}` lacks a member its type needs"
            ));
        }
        if counted.iter().any(|held| {
            text(held, "kid") == Some(kid.clone())
                && text(held, "kty") == kty
                && text(held, "crv") == crv
        }) {
            return Err(format!(
                "the JWKS holds two keys of one type under the `kid` `{kid}`"
            ));
        }
        counted.push(kept);
    }
    Ok(counted)
}

/// A JWT as `/token` received it, read once: its header and claims, never kept past the request.
pub struct Assertion {
    /// The header and payload as signed, `<header>.<payload>`.
    signed: String,
    signature: Vec<u8>,
    pub alg: String,
    pub kid: String,
    pub iss: String,
    aud: serde_json::Value,
    exp: u64,
    nbf: Option<u64>,
    iat: Option<u64>,
    pub jti: String,
    claims: serde_json::Map<String, serde_json::Value>,
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("iss", &self.iss)
            .finish_non_exhaustive()
    }
}

/// A NumericDate (RFC 7519, section 2), whole seconds; `None` for anything else.
fn numeric_date(value: &serde_json::Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|date| *date >= 0.0)
            .map(|date| date as u64)
    })
}

impl Assertion {
    // conformance: boundary
    /// Step 2, what holds whatever its source: a compact JWS of at most [`MAX_ASSERTION_BYTES`],
    /// its header naming an algorithm, never `none` or an `HS*`, a `kid`, and no `crit`; its
    /// claims holding `iss`, `aud`, `exp`, and a `jti` of 1 to [`MAX_JTI_CHARS`] characters.
    pub fn read(text: &str) -> Result<Self, Refused> {
        let malformed = |why| refused(codes::iam::ASSERTION_MALFORMED, why);
        if text.len() > MAX_ASSERTION_BYTES {
            return Err(malformed(
                "the JWT is longer than a client assertion may be",
            ));
        }
        let mut parts = text.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(malformed("the JWT is not a compact JWS"));
        };
        let object = |part: &str| -> Option<serde_json::Map<String, serde_json::Value>> {
            match serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()? {
                serde_json::Value::Object(members) => Some(members),
                _ => None,
            }
        };
        let header_members = object(header).ok_or(malformed("the JWT's header does not read"))?;
        let claims = object(payload).ok_or(malformed("the JWT's claims do not read"))?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| malformed("the JWT's signature does not read"))?;
        let text_of = |members: &serde_json::Map<String, serde_json::Value>, name: &str| {
            members
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let alg = text_of(&header_members, "alg").ok_or(malformed("the JWT names no alg"))?;
        if symmetric_or_none(&alg) {
            return Err(malformed("the JWT's alg is `none` or an HS algorithm"));
        }
        let kid = text_of(&header_members, "kid")
            .filter(|kid| !kid.is_empty())
            .ok_or(malformed("the JWT names no kid"))?;
        if header_members.contains_key("crit") {
            return Err(malformed(
                "the JWT names a critical header it does not define",
            ));
        }
        let iss = text_of(&claims, "iss").ok_or(malformed("the JWT names no iss"))?;
        let aud = claims
            .get("aud")
            .filter(|aud| aud.is_string() || aud.is_array())
            .cloned()
            .ok_or(malformed("the JWT names no aud"))?;
        let exp = claims
            .get("exp")
            .and_then(numeric_date)
            .ok_or(malformed("the JWT's exp is not a NumericDate"))?;
        let date = |name: &str| match claims.get(name) {
            None => Ok(None),
            Some(value) => numeric_date(value)
                .map(Some)
                .ok_or(malformed("the JWT's nbf or iat is not a NumericDate")),
        };
        let (nbf, iat) = (date("nbf")?, date("iat")?);
        let jti = text_of(&claims, "jti")
            .filter(|jti| !jti.is_empty() && jti.chars().count() <= MAX_JTI_CHARS)
            .ok_or(malformed("the JWT's jti is not 1 to 256 characters"))?;
        Ok(Self {
            signed: format!("{header}.{payload}"),
            signature,
            alg,
            kid,
            iss,
            aud,
            exp,
            nbf,
            iat,
            jti,
            claims,
        })
    }

    /// Until when its `jti` counts as spent: its `exp` and the leeway, past which it is refused at
    /// step 7 whatever the cache holds.
    pub fn spent_until(&self) -> u64 {
        self.exp.saturating_add(LEEWAY)
    }
}

/// What a JWT proved against one source, steps 2 and 4 to 7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The value of the source's claim: the subject its rules map.
    pub subject: String,
    /// The RFC 7638 thumbprint of the JWKS key that signed it: what a token it obtains records, so
    /// that the key's removal revokes the token.
    pub key: String,
}

impl Checked {
    /// Steps 2 and 4 to 7 of `assertion` against `source`, at `now`: its algorithm among the
    /// source's and its claim a string; the JWKS within its `max_age`; its `kid` a key of the JWKS
    /// in force that verifies it; its `aud` and its times. `Err` with `Some(kid)` when the JWKS in
    /// force lacks the key it names, so that one fetch follows the issuer's new key.
    pub fn of(
        source: &IdentitySource,
        assertion: &Assertion,
        now: u64,
    ) -> Result<Self, (Refused, Option<String>)> {
        let at_once = |refusal| (refusal, None);
        if source.state != SourceState::Active {
            return Err(at_once(refused(
                codes::iam::ISSUER_UNKNOWN,
                "the source is not active",
            )));
        }
        let held: OidcSettings = settings::read(&source.settings).map_err(|_| {
            at_once(refused(
                codes::iam::ISSUER_UNKNOWN,
                "the source's settings do not read",
            ))
        })?;
        // Step 2, of this source.
        if !held.algorithms.contains(&assertion.alg) {
            return Err(at_once(refused(
                codes::iam::ASSERTION_MALFORMED,
                "the JWT's alg is not one its source admits",
            )));
        }
        let subject = assertion
            .claims
            .get(held.claim())
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                at_once(refused(
                    codes::iam::ASSERTION_MALFORMED,
                    "the JWT's claim its source maps is no string",
                ))
            })?
            .to_owned();
        // Step 4.
        let material = Material::of(source).map_err(|_| {
            at_once(refused(
                codes::iam::JWKS_STALE,
                "the source's JWKS does not read",
            ))
        })?;
        let max_age = held.max_age().map_err(|_| {
            at_once(refused(
                codes::iam::JWKS_STALE,
                "the source's jwks.max_age does not read",
            ))
        })?;
        if !material
            .jwks_at
            .is_some_and(|at| now < at.saturating_add(max_age))
        {
            return Err(at_once(refused(
                codes::iam::JWKS_STALE,
                "the source's JWKS is past its max_age, or not read yet",
            )));
        }
        // Step 5.
        let signature = |why| refused(codes::iam::ASSERTION_SIGNATURE, why);
        let (kty, crv) = key_type(&assertion.alg)
            .ok_or_else(|| at_once(signature("the JWT's alg needs no key type a JWKS holds")))?;
        let member = |key: &serde_json::Value, name: &str| {
            key.get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let key = material.keys.iter().find(|key| {
            member(key, "kid").as_deref() == Some(assertion.kid.as_str())
                && member(key, "kty").as_deref() == Some(kty)
                && (crv.is_none() || member(key, "crv").as_deref() == crv)
                && member(key, "alg").is_none_or(|named| named == assertion.alg)
        });
        let Some(key) = key else {
            let unknown = !material
                .keys
                .iter()
                .any(|key| member(key, "kid").as_deref() == Some(assertion.kid.as_str()));
            return Err((
                signature("the JWT's kid names no key of the JWKS in force of its alg's type"),
                unknown.then(|| assertion.kid.clone()),
            ));
        };
        if !verifies(
            &assertion.alg,
            key,
            assertion.signed.as_bytes(),
            &assertion.signature,
        ) {
            return Err(at_once(signature("the JWT's signature does not verify")));
        }
        let thumbprint = permguard_host_core::token::thumbprint(key)
            .ok_or_else(|| at_once(signature("the JWKS key has no thumbprint")))?;
        // Step 6.
        let audience = match &assertion.aud {
            serde_json::Value::String(aud) => aud == &held.audience,
            serde_json::Value::Array(auds) => {
                matches!(auds.as_slice(), [serde_json::Value::String(aud)] if aud == &held.audience)
            }
            _ => false,
        };
        if !audience {
            return Err(at_once(refused(
                codes::iam::ASSERTION_AUDIENCE,
                "the JWT's aud is not its source's audience alone",
            )));
        }
        // Step 7.
        let expired = |why| at_once(refused(codes::iam::ASSERTION_EXPIRED, why));
        let max_lifetime = held
            .max_lifetime()
            .map_err(|_| expired("the source's max_lifetime does not read"))?;
        if assertion.exp.saturating_add(LEEWAY) <= now {
            return Err(expired("the JWT's exp has passed"));
        }
        if assertion.exp > now.saturating_add(max_lifetime).saturating_add(LEEWAY) {
            return Err(expired("the JWT's exp lies past its source's max_lifetime"));
        }
        let ahead = |date: Option<u64>| date.is_some_and(|date| date > now.saturating_add(LEEWAY));
        if ahead(assertion.nbf) || ahead(assertion.iat) {
            return Err(expired("the JWT's nbf or iat lies ahead"));
        }
        Ok(Self {
            subject,
            key: thumbprint,
        })
    }
}

/// Whether `signature` over `signed` verifies by `jwk` under `alg`, the key of the type `alg`
/// needs.
fn verifies(alg: &str, jwk: &serde_json::Value, signed: &[u8], signature: &[u8]) -> bool {
    use ring::signature as ring_signature;
    let member = |name: &str| -> Option<Vec<u8>> {
        jwk.get(name)
            .and_then(serde_json::Value::as_str)
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
    };
    let point = |size: usize| -> Option<Vec<u8>> {
        let (x, y) = (member("x")?, member("y")?);
        (x.len() == size && y.len() == size).then(|| [&[0x04][..], &x, &y].concat())
    };
    let rsa = |parameters: &'static ring_signature::RsaParameters| -> bool {
        let (Some(n), Some(e)) = (member("n"), member("e")) else {
            return false;
        };
        ring_signature::RsaPublicKeyComponents { n, e }
            .verify(parameters, signed, signature)
            .is_ok()
    };
    let unparsed = |algorithm: &'static dyn ring_signature::VerificationAlgorithm,
                    key: Option<Vec<u8>>| {
        key.is_some_and(|key| {
            ring_signature::UnparsedPublicKey::new(algorithm, key)
                .verify(signed, signature)
                .is_ok()
        })
    };
    match alg {
        "RS256" => rsa(&ring_signature::RSA_PKCS1_2048_8192_SHA256),
        "RS384" => rsa(&ring_signature::RSA_PKCS1_2048_8192_SHA384),
        "RS512" => rsa(&ring_signature::RSA_PKCS1_2048_8192_SHA512),
        "PS256" => rsa(&ring_signature::RSA_PSS_2048_8192_SHA256),
        "PS384" => rsa(&ring_signature::RSA_PSS_2048_8192_SHA384),
        "PS512" => rsa(&ring_signature::RSA_PSS_2048_8192_SHA512),
        "ES256" => unparsed(&ring_signature::ECDSA_P256_SHA256_FIXED, point(32)),
        "ES384" => unparsed(&ring_signature::ECDSA_P384_SHA384_FIXED, point(48)),
        "EdDSA" => unparsed(&ring_signature::ED25519, member("x")),
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod tests;
