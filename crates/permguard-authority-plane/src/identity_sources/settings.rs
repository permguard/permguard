// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The settings of Community's kinds, as their schemas describe them (`req1-iam-community.md`
//! Register the CA as an Identity Source, An external PKI, The bundle: an endpoint or a fixed
//! root), and the material the fetcher reads for a source.
//!
//! | Kind     | Settings                                                                                       |
//! | -------- | ---------------------------------------------------------------------------------------------- |
//! | `x509`   | `anchor`, 1 to 16 CA certificates; `crl`, a list, one CRL a CA, each a `url` or a `pem`; `map` |
//! | `spiffe` | `trust_domain`; `bundle`, its endpoint, or `anchor`, a fixed root, one of the two; `map`       |
//! | `oidc`   | `issuer`; `audience`; `jwks`, its `url` and `max_age`; `algorithms`; `claim`; `max_lifetime`; `map` |
//!
//! A source holds its certificates whole, never a path: the command line reads a file and sends
//! its content. What the fetcher reads, a bundle, a CRL or a JWKS, is the source's [`Material`],
//! stored with it and never part of what its tenant states.

use std::collections::BTreeMap;

use permguard_authority_contract::published::MapRule;
use permguard_host::x509;
use serde::{Deserialize, Serialize};

use super::Settings;

/// The most CA certificates one anchor holds.
pub const MAX_ANCHORS: usize = 16;
/// How long a bundle serves without a fresh one when `bundle.max_age` is left out: 24 hours.
pub const BUNDLE_MAX_AGE: u64 = 24 * 3_600;

/// CA certificates, PEM, one text: a CA rotates by adding its new one first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub pem: String,
}

impl Anchor {
    /// Its certificates, DER, in their order.
    pub fn der(&self) -> Result<Vec<Vec<u8>>, String> {
        x509::pem_certificates(&self.pem)
    }
}

/// One CRL of a source: read from `url` through the fetcher, or given as `pem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

/// How a SPIFFE bundle endpoint is trusted (`req1-iam-community.md` Federation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// By a public TLS certificate: the URL alone is needed at the start.
    #[default]
    HttpsWeb,
    /// By an SVID of the same trust domain, `endpoint_spiffe_id`, under the bundle held: a first
    /// bundle is handed over once.
    HttpsSpiffe,
}

/// A SPIFFE trust domain's bundle endpoint: read again on the bundle's refresh hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub url: String,
    #[serde(default)]
    pub profile: Profile,
    /// With `https_spiffe`: the SPIFFE ID the endpoint shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_spiffe_id: Option<String>,
    /// With `https_spiffe`: the first bundle, handed over once; read into the source's material
    /// when it is written, never kept in its settings and never answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<String>,
    /// Seconds past which, without a fresh bundle, no token is issued under the source;
    /// [`BUNDLE_MAX_AGE`] when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
}

impl Bundle {
    /// How long a bundle read from it serves.
    pub fn max_age(&self) -> u64 {
        self.max_age.unwrap_or(BUNDLE_MAX_AGE)
    }
}

/// An `x509` source's settings: a CA, private or of an external PKI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509Settings {
    pub anchor: Anchor,
    /// One full CRL per CA of the source's chains; none, no revocation by its CA.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crl: Vec<Crl>,
    /// From a SAN URI or a DNS name to a Permguard ID; none, and the certificate's one SAN URI is
    /// the Permguard ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<MapRule>,
}

/// A `spiffe` source's settings: a trust domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpiffeSettings {
    /// An SVID is verified only with this domain's bundle.
    pub trust_domain: String,
    /// Its bundle endpoint; `None` for a fixed root, `anchor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<Bundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Anchor>,
    /// From a SPIFFE ID to a Permguard ID, 1 to 64.
    pub map: Vec<MapRule>,
}

/// How long a JWKS serves without a fresh one when `jwks.max_age` is left out: 24 hours.
pub const JWKS_MAX_AGE: u64 = 24 * 3_600;
/// How far ahead a JWT's `exp` may lie when `max_lifetime` is left out: 10 minutes.
pub const MAX_LIFETIME: u64 = 600;
/// The longest `max_lifetime`: one hour.
pub const MAX_LIFETIME_CEILING: u64 = 3_600;
/// The claim mapped when `claim` is left out.
pub const SUBJECT_CLAIM: &str = "sub";

/// Where an `oidc` source's JWKS is read, and how long it serves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jwks {
    /// The JWKS's `https` URL; left out, the `jwks_uri` of the issuer's discovery document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// A duration, `24h`: past it, without a fresh JWKS, no token is issued under the source;
    /// [`JWKS_MAX_AGE`] when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<String>,
}

/// An `oidc` source's settings: an issuer of JWTs, which publishes the keys that verify them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSettings {
    /// An `https` URL, compared byte for byte with each JWT's `iss`.
    pub issuer: String,
    /// The one value each JWT's `aud` holds.
    pub audience: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Jwks>,
    /// The signing algorithms admitted, 1 to 9, never `none` or an `HS*`.
    pub algorithms: Vec<String>,
    /// The top-level claim mapped, a string; [`SUBJECT_CLAIM`] when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// A duration, `10m`: how far ahead of now a JWT's `exp` may lie, at most one hour;
    /// [`MAX_LIFETIME`] when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lifetime: Option<String>,
    /// From the claim's value to a Permguard ID, 1 to 64 `subject` rules.
    pub map: Vec<MapRule>,
}

/// The whole seconds a duration of the settings, `30s`, `10m`, `24h` or `1d`, stands for.
pub fn seconds(text: &str, what: &str) -> Result<u64, String> {
    let duration = permguard_core::config::parse_duration(text)
        .map_err(|error| format!("`{what}` `{text}` is no duration: {error}"))?;
    if duration.subsec_nanos() != 0 || duration.as_secs() == 0 {
        return Err(format!(
            "`{what}` `{text}` is not a whole number of seconds, at least one"
        ));
    }
    Ok(duration.as_secs())
}

impl OidcSettings {
    /// How long a JWKS read serves without a fresh one, in seconds.
    pub fn max_age(&self) -> Result<u64, String> {
        match self.jwks.as_ref().and_then(|jwks| jwks.max_age.as_deref()) {
            Some(text) => seconds(text, "jwks.max_age"),
            None => Ok(JWKS_MAX_AGE),
        }
    }

    /// How far ahead of now a JWT's `exp` may lie, in seconds.
    pub fn max_lifetime(&self) -> Result<u64, String> {
        match self.max_lifetime.as_deref() {
            Some(text) => seconds(text, "max_lifetime"),
            None => Ok(MAX_LIFETIME),
        }
    }

    /// The claim mapped.
    pub fn claim(&self) -> &str {
        self.claim.as_deref().unwrap_or(SUBJECT_CLAIM)
    }

    /// The JWKS URL the source names, when it names one.
    pub fn jwks_url(&self) -> Option<&str> {
        self.jwks.as_ref().and_then(|jwks| jwks.url.as_deref())
    }
}

/// `settings` read as `T`, the settings of one kind: what its schema states, refused naming why.
pub fn read<T: serde::de::DeserializeOwned>(settings: &Settings) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::Object(settings.clone()))
        .map_err(|error| format!("the settings do not read: {error}"))
}

/// `settings` written back as a source's settings.
pub fn written<T: Serialize>(settings: &T) -> Result<Settings, String> {
    match serde_json::to_value(settings).map_err(|error| error.to_string())? {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err("the settings are not an object".to_owned()),
    }
}

/// What the fetcher last read for a source: the bundle from its endpoint, the CRLs from their
/// `url`, the JWKS from its URL, each the last good one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Material {
    /// When the bundle was read, or the first one handed over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_at: Option<u64>,
    /// The bundle's CA certificates, PEM.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    /// The bundle's `spiffe_sequence`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// The bundle's `spiffe_refresh_hint`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_hint: Option<u64>,
    /// Each CRL read, PEM, by the `url` it was read from.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub crls: BTreeMap<String, String>,
    /// When the JWKS was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_at: Option<u64>,
    /// The JWKS's keys that count, each its public members only, as JWKs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<serde_json::Value>,
    /// The JWKS URL the issuer's discovery document gave, when the source names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// The JWKS answer's `Cache-Control` `max-age`, in seconds, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_max_age: Option<u64>,
}

impl Material {
    /// The material a source holds, none when the fetcher has read nothing for it.
    pub fn of(source: &super::IdentitySource) -> Result<Self, String> {
        source
            .material
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|error| format!("the material of `{}` does not read: {error}", source.name))
    }

    /// This material as a source keeps it: none when it holds nothing.
    pub fn kept(&self) -> Result<Option<serde_json::Value>, String> {
        if *self == Self::default() {
            return Ok(None);
        }
        serde_json::to_value(self)
            .map(Some)
            .map_err(|error| error.to_string())
    }

    /// The bundle's roots, DER.
    pub fn roots_der(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut all = Vec::new();
        for pem in &self.roots {
            all.extend(x509::pem_certificates(pem)?);
        }
        Ok(all)
    }
}

/// A certificate's DER, as one PEM block.
pub fn pem_of(der: &[u8]) -> String {
    pem_block("CERTIFICATE", der)
}

/// A CRL's DER, as one PEM block.
pub fn crl_pem(der: &[u8]) -> String {
    pem_block("X509 CRL", der)
}

/// `der` as one PEM block of `label`.
pub fn pem_block(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}
