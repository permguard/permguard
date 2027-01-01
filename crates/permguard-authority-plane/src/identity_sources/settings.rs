// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The settings of Community's kinds, as their schemas describe them (`req1-iam-community.md`
//! Register the CA as an Identity Source, An external PKI, The bundle: an endpoint or a fixed
//! root), and the material the fetcher reads for a source.
//!
//! | Kind     | Settings                                                                                       |
//! | -------- | ---------------------------------------------------------------------------------------------- |
//! | `x509`   | `anchor`, 1 to 16 CA certificates; `crl`, at most 16, one CRL a CA, each a `url` or a `pem`, with the `issuer` that signs it when it is not an anchor; `map` |
//! | `spiffe` | `trust_domain`; `bundle`, its endpoint, or `anchor`, a fixed root, one of the two; `map`       |
//! | `oidc`   | `issuer`; `audience`; `jwks`, its `url` and `max_age`; `tls.anchor`, 1 to 16 CA certificates its fetches trust alone; `algorithms`; `claim`; `max_lifetime`; `map` |
//!
//! A source holds its certificates whole, never a path: the command line reads a file and sends
//! its content. What the fetcher reads, a bundle, a CRL or a JWKS, is the source's [`Material`],
//! stored with it and never part of what its tenant states.

use std::collections::BTreeMap;

use permguard_authority_contract::published::MapRule;
use permguard_host_core::x509;
use serde::{Deserialize, Serialize};

use super::Settings;

/// The most CA certificates one anchor holds.
pub const MAX_ANCHORS: usize = 16;
/// The most CRLs an `x509` source holds: one a CA of its chains.
pub const MAX_CRLS: usize = 16;
/// The most bytes one CRL takes, DER, given or read.
pub const MAX_CRL_BYTES: usize = 256 * 1024;
// A source with every CRL at its bound, each written as PEM in its JSON, fits the record its
// change is journaled in, with room for its anchors and the rest of the change.
const _: () = assert!(MAX_CRLS * MAX_CRL_BYTES * 2 <= crate::cbor::MAX_RECORD_BYTES);
/// The most Identity Sources one tenant holds, whatever their state.
pub const MAX_SOURCES_PER_TENANT: usize = 64;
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

/// One CRL of a source: read from `url` through the fetcher, or given as `pem`; signed by an
/// anchor of the source, or by the intermediate `issuer` holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    /// The intermediate CA that signs the CRL, when it is not an anchor: its certificate first,
    /// then each CA between it and an anchor, PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<Issuer>,
}

/// The intermediate CA that signs a CRL, and the CAs between it and an anchor of the source, PEM,
/// one text: the source verifies the CRL by it when it is read, never holds it as an anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub pem: String,
}

impl Crl {
    /// Checks `der`, this CRL as it is given or read, against `anchors`, the source's: a full
    /// CRL, neither a delta nor an indirect one, of at most [`MAX_CRL_BYTES`], signed by one of
    /// the anchors or by the intermediate its `issuer` names, which chains to one of them; never
    /// a CRL nothing the source holds signed.
    pub fn check(&self, der: &[u8], anchors: &[Vec<u8>]) -> Result<(), String> {
        if der.len() > MAX_CRL_BYTES {
            return Err(format!(
                "the CRL takes {} bytes, past {MAX_CRL_BYTES}",
                der.len()
            ));
        }
        x509::check_full_crl(der)?;
        let issuer = match &self.issuer {
            Some(issuer) => {
                let chain = x509::pem_certificates(&issuer.pem)?;
                x509::check_issuer_chain(&chain, anchors)?;
                chain.into_iter().next()
            }
            None => None,
        };
        let signed = anchors
            .iter()
            .chain(issuer.as_ref())
            .any(|ca| x509::signed_crl(ca, der));
        if !signed {
            return Err(
                "the CRL is signed by no anchor of its source, nor by the intermediate its \
                 `issuer` names: give the issuing CA's certificate, and the CAs up to an anchor, \
                 as the CRL's `issuer`"
                    .to_owned(),
            );
        }
        Ok(())
    }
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

/// How an `oidc` source's fetches verify its issuer's TLS (`req3-oidc-private-issuers.md`): its
/// discovery document and its JWKS under `anchor` alone, never under the platform's roots, and no
/// other source's fetches under it. No member turns verification off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// The CA certificates the issuer is served under, as an `x509` source's anchor is written.
    pub anchor: Anchor,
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
    /// The CA certificates its fetches trust alone; the platform's roots when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Tls>,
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

    /// The CA certificates its fetches trust alone, when it names them.
    pub fn anchor(&self) -> Option<&Anchor> {
        self.tls.as_ref().map(|tls| &tls.anchor)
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
    /// For a `url` whose CRL was dropped, the `thisUpdate` it had: none issued before it is taken
    /// there (SEC-013). A CRL held says its own.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub crl_floors: BTreeMap<String, u64>,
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
    /// The last bundle read that was not kept, the one held serving, while no bundle read since
    /// was kept: a root of it another source holds, or a CA of its chain another tenant's holds
    /// (One CA, one source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<RefusedMaterial>,
    /// Each fetch that failed, by the address it reads, while no fetch of that address since was
    /// kept or read again unchanged: why, and since when (SEC-072).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fetch_failed: BTreeMap<String, FailedFetch>,
}

/// The longest reason a failed fetch keeps, in bytes: past it, the reason is cut at a character
/// boundary and ends with `…`, so what an address answers never grows the source without bound.
pub const MAX_FAILED_FETCH_REASON: usize = 1_024;

/// A fetch that failed: its answer refused, unreachable or past its bounds, or what it read not
/// kept. Why, naming no source of another tenant and no credential, and since when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedFetch {
    /// When it first failed for this reason, seconds.
    pub at: u64,
    /// Why, at most [`MAX_FAILED_FETCH_REASON`] bytes.
    pub reason: String,
}

impl FailedFetch {
    /// `reason`, as a failed fetch keeps it: within [`MAX_FAILED_FETCH_REASON`].
    pub fn reason_of(reason: &str) -> String {
        if reason.len() <= MAX_FAILED_FETCH_REASON {
            return reason.to_owned();
        }
        let ellipsis = '…';
        let mut end = MAX_FAILED_FETCH_REASON - ellipsis.len_utf8();
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}{ellipsis}", &reason[..end])
    }
}

/// Material the fetcher read and did not keep: why, and since when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedMaterial {
    /// When it was first refused for this reason, seconds.
    pub at: u64,
    /// Why, naming no source of another tenant.
    pub reason: String,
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::identity_sources::IdentitySourceKind as _;
    use crate::identity_sources::kinds::X509Kind;
    use permguard_host_core::x509::testing::Ca;

    fn given(pem: &str, issuer: Option<String>) -> Crl {
        Crl {
            url: None,
            pem: Some(pem.to_owned()),
            issuer: issuer.map(|pem| Issuer { pem }),
        }
    }

    fn checked(crl: &Crl, anchors: &[Vec<u8>]) -> Result<(), String> {
        crl.check(
            &x509::pem_crl(crl.pem.as_deref().expect("given")).expect("a CRL"),
            anchors,
        )
    }

    /// WP-16 security, finding 1; `req1-iam-community.md` An external PKI (The CRLs): a CRL is
    /// held only signed by a CA of its source, an anchor or the intermediate its `issuer` names,
    /// which chains to an anchor; another CA's CRL, an intermediate's CRL without its `issuer`,
    /// and an `issuer` of another PKI are refused.
    #[test]
    fn a_crl_is_held_only_signed_by_an_anchor_or_the_intermediate_its_entry_names() {
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing 1");
        let anchors = [root.der()];
        checked(&given(&root.crl_pem(&[]), None), &anchors).expect("the anchor's");
        checked(&given(&issuing.crl_pem(&[]), Some(issuing.pem())), &anchors)
            .expect("the intermediate's, by its issuer");
        let refused = checked(&given(&issuing.crl_pem(&[]), None), &anchors)
            .expect_err("an intermediate's CRL without its issuer");
        assert!(refused.contains("signed by no anchor"), "{refused}");
        let refused = checked(
            &given(&Ca::new("another CA", None).crl_pem(&[]), None),
            &anchors,
        )
        .expect_err("another CA's CRL");
        assert!(refused.contains("signed by no anchor"), "{refused}");
        let stranger = Ca::root("another root").intermediate("another issuing");
        let refused = checked(
            &given(&stranger.crl_pem(&[]), Some(stranger.pem())),
            &anchors,
        )
        .expect_err("an issuer of another PKI");
        assert!(refused.contains("chains to no anchor"), "{refused}");
    }

    /// SEC-072: a failed fetch keeps at most [`MAX_FAILED_FETCH_REASON`] bytes of its reason, cut
    /// at a character boundary and marked; a shorter one whole.
    #[test]
    fn a_failed_fetch_keeps_a_bounded_reason() {
        assert_eq!(FailedFetch::reason_of("answered 503"), "answered 503");
        let exact = "a".repeat(MAX_FAILED_FETCH_REASON);
        assert_eq!(FailedFetch::reason_of(&exact), exact);
        for long in [
            "a".repeat(4_096),
            "é".repeat(2_048),
            format!("a{}", "€".repeat(1_000)),
        ] {
            let cut = FailedFetch::reason_of(&long);
            assert!(cut.len() <= MAX_FAILED_FETCH_REASON, "{}", cut.len());
            assert!(cut.len() > MAX_FAILED_FETCH_REASON - 8, "{}", cut.len());
            assert!(cut.ends_with('…'));
            assert!(long.starts_with(cut.trim_end_matches('…')));
        }
    }

    /// WP-16 security, finding 1: a CRL is at most [`MAX_CRL_BYTES`], and a source at most
    /// [`MAX_CRLS`] of them. What they weigh together in the document every Host reads is judged
    /// at each write, by `Authority::fits_published`.
    #[test]
    fn a_crl_and_a_source_s_crls_are_bounded() {
        let ca = Ca::new("acme CA", None);
        let anchors = [ca.der()];
        let large = ca.crl_pem_listing(20_000);
        assert!(x509::pem_crl(&large).expect("a CRL").len() > MAX_CRL_BYTES);
        let refused = checked(&given(&large, None), &anchors).expect_err("past the bound");
        assert!(refused.contains("bytes, past"), "{refused}");
        let crl = |count: usize| {
            serde_json::json!({
                "anchor": { "pem": ca.pem() },
                "crl": vec![serde_json::json!({ "pem": ca.crl_pem(&[]) }); count],
            })
        };
        let settings = |value: serde_json::Value| match value {
            serde_json::Value::Object(settings) => settings,
            _ => unreachable!("an object"),
        };
        X509Kind
            .check(&settings(crl(MAX_CRLS)))
            .expect("as many CRLs as a source holds");
        let refused = X509Kind
            .check(&settings(crl(MAX_CRLS + 1)))
            .expect_err("one too many");
        assert!(refused.contains("at most 16 CRLs"), "{refused}");
    }
}
