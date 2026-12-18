// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SPIFFE, as Permguard reads it (`req1-iam-community.md` Authority Plane and SPIFFE): a workload's
//! SPIFFE ID, the rules that map it to a `permguard://` identifier, and a trust domain's bundle.
//!
//! | Here          | What                                                                            |
//! | ------------- | ------------------------------------------------------------------------------- |
//! | [`SpiffeId`]  | `spiffe://<trust domain>/<path>`, the one URI SAN of an X.509-SVID (SPIFFE ID standard) |
//! | [`Rule`]      | `spiffe` a pattern, each segment a literal or a `{name}`; `permguard` the identifier it gives, the same names as whole segments |
//! | [`map`]       | the identifier exactly one rule gives a SPIFFE ID; no rule, two rules, or one that gives no identifier in its canonical form, refused |
//! | [`Bundle`]    | the SPIFFE trust bundle format: a JWK set whose `x509-svid` keys carry each a CA certificate, its `spiffe_sequence` and `spiffe_refresh_hint` |
//!
//! Permguard keeps its own identifiers: the SPIFFE ID is mapped to a `permguard://` identifier,
//! which every Plane uses, and the authority's prefixes, not its rules, decide what it attests. A
//! JWT-SVID is a bearer and is never read here.

use std::collections::BTreeMap;

use base64::Engine as _;
use permguard_core::identifier::Identifier;
use serde::{Deserialize, Serialize};

use crate::x509;

/// The scheme of a SPIFFE ID.
pub const SCHEME: &str = "spiffe://";
/// The largest bundle read: an answer of the trust fetcher is never longer.
pub const MAX_BUNDLE_BYTES: usize = 1 << 20;
/// The most keys a bundle holds.
pub const MAX_BUNDLE_KEYS: usize = 100;
/// The most rules an authority maps by.
pub const MAX_RULES: usize = 64;
/// The `use` of a JWK that holds a trust domain's X.509-SVID authority.
const X509_SVID: &str = "x509-svid";

/// A SPIFFE ID: its trust domain and its path, as the SPIFFE ID standard writes them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeId(String);

impl SpiffeId {
    /// The SPIFFE ID `text` writes, a workload's, with a path: refused in any other form.
    pub fn parse(text: &str) -> Result<Self, String> {
        permguard_core::attestation::check_spiffe_id(text)?;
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
    permguard_core::attestation::check_spiffe_id(&format!("{SCHEME}{trust_domain}/workload"))
        .map_err(|_| {
            format!(
                "`{trust_domain}` is not a trust domain: lower-case letters, digits, `.`, `-` and \
                 `_`"
            )
        })
}

/// One rule of an authority's mapping, as its file writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// `spiffe://<trust domain>/…`, each segment a literal or a `{name}`.
    pub spiffe: String,
    /// `permguard://<org>/<partition>/…`, the names of `spiffe` as whole segments.
    pub permguard: String,
}

/// One segment of a rule's SPIFFE pattern.
enum Pattern<'a> {
    Literal(&'a str),
    Name(&'a str),
}

/// The name a segment `{name}` stands for, when it is one.
fn name_of(segment: &str) -> Option<&str> {
    segment.strip_prefix('{')?.strip_suffix('}')
}

fn valid_name(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

impl Rule {
    /// Checks the rule as an authority of `trust_domain`, at the Authority Plane `own`, holds it:
    /// its pattern of that trust domain, each segment a literal of a SPIFFE path or a `{name}`
    /// named once; the identifier of `own`'s trust domain and partition, written literally, every
    /// name it uses a whole segment the pattern names.
    pub fn check(&self, trust_domain: &str, own: &Identifier) -> Result<(), String> {
        let pattern = self.pattern().ok_or_else(|| {
            format!(
                "the rule `{}` is not `spiffe://<trust domain>/<path>`",
                self.spiffe
            )
        })?;
        if pattern.0 != trust_domain {
            return Err(format!(
                "the rule `{}` maps another trust domain than the authority's, `{trust_domain}`",
                self.spiffe
            ));
        }
        let mut names = Vec::new();
        for segment in &pattern.1 {
            match segment {
                Pattern::Name(name) => {
                    if !valid_name(name) || names.contains(name) {
                        return Err(format!(
                            "the rule `{}` names `{{{name}}}` badly: a name is lower-case \
                             letters, digits and `_`, named once",
                            self.spiffe
                        ));
                    }
                    names.push(*name);
                }
                Pattern::Literal(literal) => {
                    permguard_core::attestation::check_spiffe_id(&format!(
                        "{SCHEME}{trust_domain}/{literal}"
                    ))
                    .map_err(|_| {
                        format!(
                            "the rule `{}` holds a segment that is no SPIFFE path segment: \
                             `{literal}`",
                            self.spiffe
                        )
                    })?;
                }
            }
        }
        let Some(target) = self
            .permguard
            .strip_prefix(permguard_core::identifier::SCHEME)
        else {
            return Err(format!(
                "the rule's identifier `{}` is not `permguard://…`",
                self.permguard
            ));
        };
        let segments: Vec<&str> = target.split('/').collect();
        let (org, partition) = (segments.first(), segments.get(1));
        if org != Some(&own.org().as_str())
            || partition != Some(&own.partition().to_string().as_str())
        {
            return Err(format!(
                "the rule's identifier `{}` is outside this Authority Plane's trust domain and \
                 partition, `{}{}/{}/`",
                self.permguard,
                permguard_core::identifier::SCHEME,
                own.org(),
                own.partition()
            ));
        }
        for segment in &segments {
            if let Some(name) = name_of(segment) {
                if !names.contains(&name) {
                    return Err(format!(
                        "the rule's identifier `{}` uses `{{{name}}}`, which its SPIFFE pattern \
                         does not name",
                        self.permguard
                    ));
                }
            } else if segment.contains(['{', '}']) {
                return Err(format!(
                    "the rule's identifier `{}` holds a name that is not a whole segment",
                    self.permguard
                ));
            }
        }
        Ok(())
    }

    /// The trust domain and the segments of its pattern.
    fn pattern(&self) -> Option<(&str, Vec<Pattern<'_>>)> {
        let rest = self.spiffe.strip_prefix(SCHEME)?;
        let (trust_domain, path) = rest.split_once('/')?;
        let segments = path
            .split('/')
            .map(|segment| match name_of(segment) {
                Some(name) => Pattern::Name(name),
                None => Pattern::Literal(segment),
            })
            .collect();
        Some((trust_domain, segments))
    }

    /// The text of the identifier this rule gives `id`, when its pattern matches it.
    fn apply(&self, id: &SpiffeId) -> Option<String> {
        let (trust_domain, pattern) = self.pattern()?;
        if trust_domain != id.trust_domain() {
            return None;
        }
        let segments: Vec<&str> = id.segments().collect();
        if segments.len() != pattern.len() {
            return None;
        }
        let mut bound = BTreeMap::new();
        for (segment, wanted) in segments.iter().zip(&pattern) {
            match wanted {
                Pattern::Literal(literal) if literal == segment => {}
                Pattern::Literal(_) => return None,
                Pattern::Name(name) => {
                    bound.insert(*name, *segment);
                }
            }
        }
        Some(
            self.permguard
                .split('/')
                .map(|segment| match name_of(segment) {
                    Some(name) => bound.get(name).copied().unwrap_or(segment),
                    None => segment,
                })
                .collect::<Vec<_>>()
                .join("/"),
        )
    }
}

/// The identifier `rules` give `id`: the one rule that matches it gives it, in canonical form. A
/// SPIFFE ID no rule maps, that two rules map, or that a rule maps to no identifier, is refused;
/// whether its authority's prefixes cover the identifier is the caller's to check.
pub fn map(rules: &[Rule], id: &SpiffeId) -> Result<Identifier, String> {
    let mut matched = rules.iter().filter_map(|rule| rule.apply(id));
    let (Some(text), None) = (matched.next(), matched.next()) else {
        return Err(if rules.iter().any(|rule| rule.apply(id).is_some()) {
            format!("two rules map `{id}`")
        } else {
            format!("no rule maps `{id}`")
        });
    };
    Identifier::parse(&text)
        .map_err(|error| format!("`{id}` maps to `{text}`, which is no identifier: {error}"))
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

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

    fn own() -> Identifier {
        Identifier::parse(AP).expect("an identifier")
    }

    fn rule(spiffe: &str, permguard: &str) -> Rule {
        Rule {
            spiffe: spiffe.to_owned(),
            permguard: permguard.to_owned(),
        }
    }

    /// The specification's three rules and four SPIFFE IDs (Why a mapping).
    fn rules() -> Vec<Rule> {
        vec![
            rule(
                "spiffe://acme.com/{region}/{kind}/{name}",
                "permguard://acme.com/global/{region}/{kind}/{name}",
            ),
            rule(
                "spiffe://acme.com/ns/payments/sa/{name}",
                "permguard://acme.com/global/eu-west-1/data-plane/{name}",
            ),
            rule(
                "spiffe://acme.com/ns/checkout/sa/{name}",
                "permguard://acme.com/global/eu-west-1/application/{name}",
            ),
        ]
    }

    fn mapped(id: &str) -> Result<String, String> {
        map(&rules(), &SpiffeId::parse(id).expect("a SPIFFE ID")).map(|found| found.to_string())
    }

    #[test]
    fn the_specifications_mapping_gives_its_identifiers() {
        for rule in rules() {
            rule.check("acme.com", &own()).expect("a rule");
        }
        assert_eq!(
            mapped("spiffe://acme.com/eu-west-1/data-plane/payments-dp-01").as_deref(),
            Ok("permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01")
        );
        assert_eq!(
            mapped("spiffe://acme.com/ns/payments/sa/payments-dp-01").as_deref(),
            Ok("permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01")
        );
        assert_eq!(
            mapped("spiffe://acme.com/ns/checkout/sa/checkout").as_deref(),
            Ok("permguard://acme.com/global/eu-west-1/application/checkout")
        );
        // A name no identifier takes is refused, never normalised.
        assert!(mapped("spiffe://acme.com/eu-west-1/data-plane/Payments").is_err());
        assert!(mapped("spiffe://acme.com/a/b/c/d/e").is_err(), "no rule");
        assert!(mapped("spiffe://evil.com/eu-west-1/data-plane/x").is_err());
        let both = [
            rule(
                "spiffe://acme.com/ns/{ns}/sa/{name}",
                "permguard://acme.com/global/eu-west-1/application/{name}",
            ),
            rule(
                "spiffe://acme.com/ns/checkout/sa/{name}",
                "permguard://acme.com/global/eu-west-1/application/{name}",
            ),
        ];
        let refused = map(
            &both,
            &SpiffeId::parse("spiffe://acme.com/ns/checkout/sa/checkout").expect("an id"),
        )
        .expect_err("two rules");
        assert!(refused.contains("two rules"), "{refused}");
    }

    #[test]
    fn a_rule_stays_in_its_trust_domain_and_partition() {
        for (spiffe, permguard) in [
            (
                "spiffe://evil.com/{name}",
                "permguard://acme.com/global/eu-west-1/application/{name}",
            ),
            (
                "spiffe://acme.com/{name}",
                "permguard://acme.com/0198f2aa-0000-7000-8000-000000000001/eu-west-1/application/{name}",
            ),
            (
                "spiffe://acme.com/{name}",
                "permguard://pluto.com/global/eu-west-1/application/{name}",
            ),
            (
                "spiffe://acme.com/{name}",
                "permguard://{name}/global/eu-west-1/application/x",
            ),
            (
                "spiffe://acme.com/{name}",
                "permguard://acme.com/global/eu-west-1/application/{other}",
            ),
            (
                "spiffe://acme.com/{name}/{name}",
                "permguard://acme.com/global/eu-west-1/application/{name}",
            ),
            (
                "spiffe://acme.com/{name}",
                "permguard://acme.com/global/eu-west-1/application/x{name}",
            ),
            (
                "spiffe://acme.com/a b",
                "permguard://acme.com/global/eu-west-1/application/x",
            ),
            (
                "https://acme.com/{name}",
                "permguard://acme.com/global/eu-west-1/application/{name}",
            ),
        ] {
            assert!(
                rule(spiffe, permguard).check("acme.com", &own()).is_err(),
                "{spiffe} → {permguard}"
            );
        }
    }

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
        let (svid, _) = spire.attest("spiffe://acme.com/ns/payments/sa/payments-dp-01");
        let now = permguard_core::time::unix_now();
        let proved =
            x509::verify_svid(std::slice::from_ref(&svid), &[spire.der()], now).expect("an SVID");
        assert_eq!(
            proved.spiffe_id.as_str(),
            "spiffe://acme.com/ns/payments/sa/payments-dp-01"
        );
        assert_eq!(proved.spiffe_id.trust_domain(), "acme.com");
        let identifier =
            Identifier::parse("permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01")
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
            spire.attest("permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01");
        assert!(x509::verify_svid(std::slice::from_ref(&named), &[spire.der()], now).is_err());
        assert!(
            x509::verify(&[svid], &[spire.der()], None, now).is_err(),
            "an SVID is no attestation of an identifier"
        );
        x509::verify(&[named], &[spire.der()], None, now).expect("an attestation");
    }
}
