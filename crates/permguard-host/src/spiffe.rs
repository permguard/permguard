// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SPIFFE, as Permguard reads it (`req1-iam-community.md` Authority Plane and SPIFFE): a workload's
//! SPIFFE ID and a trust domain's bundle.
//!
//! | Here         | What                                                                                                                                          |
//! | ------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
//! | [`SpiffeId`] | `spiffe://<trust domain>/<path>`, the one URI SAN of an X.509-SVID (SPIFFE ID standard)                                                       |
//! | [`Bundle`]   | the SPIFFE trust bundle format: a JWK set whose `x509-svid` keys carry each a CA certificate, its `spiffe_sequence` and `spiffe_refresh_hint` |
//!
//! Permguard keeps its own identifiers: a `spiffe` Identity Source's rules map the SPIFFE ID to a
//! `permguard://` identifier, which every Plane uses ([`crate::rules`]), and the identities that
//! admit the source decide what it proves. A JWT-SVID is a bearer and is never read here.

use crate::x509;
use base64::Engine as _;

/// The scheme of a SPIFFE ID.
pub const SCHEME: &str = "spiffe://";
/// The largest bundle read: an answer of the trust fetcher is never longer.
pub const MAX_BUNDLE_BYTES: usize = 1 << 20;
/// The most keys a bundle holds.
pub const MAX_BUNDLE_KEYS: usize = 100;
/// The `use` of a JWK that holds a trust domain's X.509-SVID authority.
const X509_SVID: &str = "x509-svid";

/// A SPIFFE ID: its trust domain and its path, as the SPIFFE ID standard writes them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeId(String);

impl SpiffeId {
    /// The SPIFFE ID `text` writes, a workload's, with a path: refused in any other form.
    pub fn parse(text: &str) -> Result<Self, String> {
        permguard_core::credential::check_spiffe_id(text)?;
        Ok(Self(text.to_owned()))
    }

    /// Its trust domain.
    pub fn trust_domain(&self) -> &str {
        self.rest().split_once('/').map_or("", |(domain, _)| domain)
    }

    /// The segments of its path.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.rest()
            .split_once('/')
            .map_or("", |(_, path)| path)
            .split('/')
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn rest(&self) -> &str {
        self.0.strip_prefix(SCHEME).unwrap_or_default()
    }
}

impl std::fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Checks a trust domain as an authority names it: what a SPIFFE ID's trust domain may be.
pub fn check_trust_domain(trust_domain: &str) -> Result<(), String> {
    permguard_core::credential::check_spiffe_id(&format!("{SCHEME}{trust_domain}/workload"))
        .map_err(|_| {
            format!(
                "`{trust_domain}` is not a trust domain: lower-case letters, digits, `.`, `-` and \
                 `_`"
            )
        })
}

/// A trust domain's bundle, as its endpoint serves it in the SPIFFE trust bundle format: the CA
/// certificates its X.509-SVIDs chain to, its sequence and the refresh it hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The CA certificates of its `x509-svid` keys, DER, each once, in the bundle's order.
    pub roots: Vec<Vec<u8>>,
    /// `spiffe_sequence`: a bundle never goes back to a lower one.
    pub sequence: u64,
    /// `spiffe_refresh_hint`, in seconds, when the bundle gives one.
    pub refresh_hint: Option<u64>,
}

impl Bundle {
    /// The bundle `bytes` hold: at most [`MAX_BUNDLE_BYTES`] and [`MAX_BUNDLE_KEYS`] keys; each
    /// `x509-svid` key with exactly one certificate in `x5c`, a CA's; at least one; a
    /// `spiffe_sequence`. A key of another `use`, a `jwt-svid` one among them, is left out: no
    /// JWT-SVID is accepted.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(format!("a bundle holds at most {MAX_BUNDLE_BYTES} bytes"));
        }
        let document: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|error| format!("the bundle is not JSON: {error}"))?;
        let keys = document
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or("the bundle has no `keys`")?;
        if keys.len() > MAX_BUNDLE_KEYS {
            return Err(format!("a bundle holds at most {MAX_BUNDLE_KEYS} keys"));
        }
        let mut roots: Vec<Vec<u8>> = Vec::new();
        for key in keys {
            if key.get("use").and_then(serde_json::Value::as_str) != Some(X509_SVID) {
                continue;
            }
            let chain = key
                .get("x5c")
                .and_then(serde_json::Value::as_array)
                .ok_or("an `x509-svid` key has no `x5c`")?;
            let [certificate] = chain.as_slice() else {
                return Err("an `x509-svid` key holds exactly one certificate in `x5c`".to_owned());
            };
            let der = certificate
                .as_str()
                .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
                .ok_or("an `x5c` certificate is not base64")?;
            x509::check_anchor(&der)?;
            if !roots.contains(&der) {
                roots.push(der);
            }
        }
        if roots.is_empty() {
            return Err("the bundle holds no `x509-svid` authority".to_owned());
        }
        let sequence = document
            .get("spiffe_sequence")
            .and_then(serde_json::Value::as_u64)
            .ok_or("the bundle has no `spiffe_sequence`: whether it goes back cannot be told")?;
        let refresh_hint = match document.get("spiffe_refresh_hint") {
            None => None,
            Some(hint) => Some(
                hint.as_u64()
                    .ok_or("`spiffe_refresh_hint` is not a number of seconds")?,
            ),
        };
        Ok(Self {
            roots,
            sequence,
            refresh_hint,
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    //! A bundle as a SPIFFE endpoint serves it, for the tests.

    use base64::Engine as _;

    /// The SPIFFE trust bundle of `roots`, DER, at `sequence`, hinting `refresh_hint` seconds.
    pub fn bundle_json(roots: &[Vec<u8>], sequence: u64, refresh_hint: u64) -> String {
        let keys: Vec<serde_json::Value> = roots
            .iter()
            .map(|der| {
                serde_json::json!({
                    "use": "x509-svid",
                    "kty": "EC",
                    "x5c": [base64::engine::general_purpose::STANDARD.encode(der)],
                })
            })
            .collect();
        serde_json::json!({
            "keys": keys,
            "spiffe_sequence": sequence,
            "spiffe_refresh_hint": refresh_hint,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::x509::testing::Ca;
    use permguard_core::identifier::PermguardId;

    /// ARCH-004: the SPIFFE trust bundle format, its X.509-SVID authorities only.
    #[test]
    fn arch_004_a_bundle_is_read_in_the_spiffe_trust_bundle_format() {
        let ca = Ca::new("acme SPIRE", None);
        let text = testing::bundle_json(&[ca.der()], 42, 300);
        let bundle = Bundle::parse(text.as_bytes()).expect("a bundle");
        assert_eq!(bundle.roots, vec![ca.der()]);
        assert_eq!(bundle.sequence, 42);
        assert_eq!(bundle.refresh_hint, Some(300));
        // A JWT-SVID key is left out: a bundle of it alone attests nothing.
        let jwt = serde_json::json!({
            "keys": [{"use": "jwt-svid", "kty": "EC", "kid": "k"}],
            "spiffe_sequence": 1
        })
        .to_string();
        assert!(Bundle::parse(jwt.as_bytes()).is_err());
        let unsequenced = serde_json::json!({
            "keys": [{"use": "x509-svid", "x5c": [base64::engine::general_purpose::STANDARD.encode(ca.der())]}]
        })
        .to_string();
        assert!(Bundle::parse(unsequenced.as_bytes()).is_err());
        let too_many = testing::bundle_json(&vec![ca.der(); MAX_BUNDLE_KEYS + 1], 1, 1);
        assert!(Bundle::parse(too_many.as_bytes()).is_err());
        assert!(Bundle::parse(&vec![b' '; MAX_BUNDLE_BYTES + 1]).is_err());
    }

    /// An X.509-SVID chains to a root of its trust domain's bundle, holds one URI SAN, a SPIFFE ID;
    /// a certificate whose URI SAN is a `permguard://` identifier is no SVID, and a root the bundle
    /// does not hold verifies nothing.
    #[test]
    fn an_x509_svid_is_verified_under_the_roots_of_its_bundle() {
        let spire = Ca::new("acme SPIRE", None);
        let (svid, _) = spire.issue("spiffe://acme.com/ns/payments/sa/payments-dp-01");
        let now = permguard_core::time::unix_now();
        let proved =
            x509::verify_svid(std::slice::from_ref(&svid), &[spire.der()], now).expect("an SVID");
        assert_eq!(
            proved.spiffe_id.as_str(),
            "spiffe://acme.com/ns/payments/sa/payments-dp-01"
        );
        assert_eq!(proved.spiffe_id.trust_domain(), "acme.com");
        let identifier = PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01",
        )
        .expect("an identifier");
        assert_eq!(proved.proved(identifier.clone()).identifier, identifier);
        assert!(
            x509::verify_svid(
                std::slice::from_ref(&svid),
                &[Ca::new("another", None).der()],
                now
            )
            .is_err()
        );
        let (named, _) =
            spire.issue("permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01");
        assert!(x509::verify_svid(std::slice::from_ref(&named), &[spire.der()], now).is_err());
        assert!(
            x509::verify(&[svid], &[spire.der()], None, now).is_err(),
            "an SVID is no credential of an identifier"
        );
        x509::verify(&[named], &[spire.der()], None, now).expect("a credential");
    }
}
