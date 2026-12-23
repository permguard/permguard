// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The document the Authority Plane publishes of its Identity Sources, `identity-sources+jwt`,
//! signed with its `trust` key set (`req1-iam-community.md` Who the server is, Register the CA as
//! an Identity Source): every Host reads it to verify its peers' credentials and, proved by an
//! SVID, to map its own SPIFFE ID; the CLI reads it to verify a Plane other than the trust root.
//!
//! These are its claims as written; verifying the signature, the digest, the times and the order
//! against the document held is the reader's.

use serde::{Deserialize, Serialize};

/// The path the document is served at, `GET /authority/v1/identity-sources`.
pub const PATH: &str = "/authority/v1/identity-sources";

/// One Identity Source as the Authority Plane publishes it: by its tenant and name, with its
/// state, the CA certificates in force, its CRLs, a SPIFFE trust domain's bundle, its rules and
/// the identities of Hosts and Planes that admit it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedIdentitySource {
    pub tenant: String,
    pub name: String,
    /// `x509` or `spiffe`: the kinds a peer's certificate or SVID is verified under.
    pub kind: String,
    /// `active`, `disabled` or `retired`: a source that is not `active` proves nothing, and what
    /// only it proved is refused, never proved by another.
    pub state: String,
    /// The CA certificates in force, PEM: an `x509` source's anchors; a `spiffe` one's fixed
    /// root, or the roots of the bundle it last read from its endpoint.
    pub anchors: Vec<String>,
    /// An `x509` source's CRLs, one a CA of its chains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<PublishedCrl>,
    /// A `spiffe` source's trust domain: the one an SVID it proves names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// A `spiffe` source's bundle endpoint, and the bundle it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<PublishedBundle>,
    /// Its rules, from a subject to a Permguard ID: an `x509` source without any takes a
    /// certificate's one SAN URI as the Permguard ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<MapRule>,
    /// The identities of Hosts and Planes that admit it, each a Permguard ID or a prefix ending
    /// with `/`: the servers it may vouch for, the longest that covers a peer applying alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<String>,
}

/// One CRL of a source, as it is held: where the fetcher reads it, the CRL itself, or both once
/// the fetcher has read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedCrl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

/// A `spiffe` source's bundle endpoint and the bundle held from it: its roots are the source's
/// `anchors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedBundle {
    pub url: String,
    /// The `spiffe_sequence` of the bundle held; none before the first one is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// Past it, without a fresh bundle, the source proves nothing: `bundle.max_age` after the
    /// bundle held was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_until: Option<u64>,
}

/// What a rule maps: a SPIFFE ID, a SAN URI, a SAN DNS name, or the value of an `oidc` source's
/// claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleForm {
    Spiffe,
    Uri,
    Dns,
    Subject,
}

/// One rule of a source's `map`, as its file writes it: exactly one pattern, `spiffe`, `uri`,
/// `dns` or `subject`, and the Permguard ID it maps to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapRule {
    /// `spiffe://<trust domain>/…`, each segment a literal or a `{name}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe: Option<String>,
    /// `scheme://host/…`, each path segment a literal or a `{name}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Labels, each a literal or a `{name}`: the `{name}` labels first, at least two literal
    /// labels last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
    /// An `oidc` source's claim value: literal text and at most four `{name}`, never two side by
    /// side, each standing for 1 to 63 characters of `[a-z0-9-]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// `permguard://<org>/<partition>/…`, the names of its pattern as whole segments.
    pub permguard: String,
}

impl MapRule {
    /// Its one pattern and the form it maps; `None` when it states none, or more than one.
    pub fn pattern(&self) -> Option<(RuleForm, &str)> {
        match (&self.spiffe, &self.uri, &self.dns, &self.subject) {
            (Some(pattern), None, None, None) => Some((RuleForm::Spiffe, pattern)),
            (None, Some(pattern), None, None) => Some((RuleForm::Uri, pattern)),
            (None, None, Some(pattern), None) => Some((RuleForm::Dns, pattern)),
            (None, None, None, Some(pattern)) => Some((RuleForm::Subject, pattern)),
            _ => None,
        }
    }
}

/// The Identity Sources' document, its claims: what the Authority Plane signs with `trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySources {
    /// The Authority Plane's identifier.
    pub authority_plane: String,
    /// The revision of what it publishes, which rises with every change of it; one revision never
    /// holds two digests.
    pub revision: u64,
    pub issued_at: u64,
    /// One hour after `issued_at`.
    pub expires_at: u64,
    /// Every source, by tenant and name.
    pub identity_sources: Vec<PublishedIdentitySource>,
    /// `sha256:<hex>` of the canonical sources alone (RFC 8785).
    pub digest: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_document_round_trips_and_refuses_a_member_it_does_not_define() {
        let document = IdentitySources {
            authority_plane: "permguard://acme.com/global/eu-west-1/authority-plane".to_owned(),
            revision: 3,
            issued_at: 100,
            expires_at: 3_700,
            identity_sources: vec![PublishedIdentitySource {
                tenant: "administration".to_owned(),
                name: "acme-spire".to_owned(),
                kind: "spiffe".to_owned(),
                state: "active".to_owned(),
                anchors: vec![],
                crls: vec![],
                trust_domain: Some("acme.com".to_owned()),
                bundle: Some(PublishedBundle {
                    url: "https://spire.acme.com:8443".to_owned(),
                    sequence: Some(4),
                    fresh_until: Some(86_500),
                }),
                map: vec![MapRule {
                    spiffe: Some("spiffe://acme.com/{region}/{kind}/{name}".to_owned()),
                    uri: None,
                    dns: None,
                    subject: None,
                    permguard: "permguard://acme.com/global/{region}/{kind}/{name}".to_owned(),
                }],
                identities: vec!["permguard://acme.com/global/eu-west-1/host/".to_owned()],
            }],
            digest: "sha256:00".to_owned(),
        };
        let mut written = serde_json::to_value(&document).expect("written");
        assert_eq!(
            serde_json::from_value::<IdentitySources>(written.clone()).expect("read"),
            document
        );
        written["identity_sources"][0]["prefixes"] = serde_json::json!([]);
        assert!(serde_json::from_value::<IdentitySources>(written).is_err());
    }

    /// `req1-iam-community.md` An external PKI, Register an `oidc` issuer as an Identity Source:
    /// a rule states exactly one pattern, `spiffe`, `uri`, `dns` or `subject`.
    #[test]
    fn a_rule_states_exactly_one_pattern() {
        let rule = |spiffe: Option<&str>, uri: Option<&str>, dns: Option<&str>| MapRule {
            spiffe: spiffe.map(str::to_owned),
            uri: uri.map(str::to_owned),
            dns: dns.map(str::to_owned),
            subject: None,
            permguard: "permguard://acme.com/global/eu-west-1/data-plane/{name}".to_owned(),
        };
        let subject = MapRule {
            subject: Some("pipeline/{name}".to_owned()),
            ..rule(None, None, None)
        };
        assert_eq!(
            subject.pattern(),
            Some((RuleForm::Subject, "pipeline/{name}"))
        );
        assert_eq!(
            MapRule {
                dns: Some("{name}.acme.com".to_owned()),
                ..subject
            }
            .pattern(),
            None
        );
        assert_eq!(
            rule(None, None, Some("{name}.dp.acme.internal")).pattern(),
            Some((RuleForm::Dns, "{name}.dp.acme.internal"))
        );
        assert_eq!(
            rule(None, Some("https://id.acme.internal/{name}"), None)
                .pattern()
                .map(|(form, _)| form),
            Some(RuleForm::Uri)
        );
        assert_eq!(rule(None, None, None).pattern(), None);
        assert_eq!(
            rule(
                Some("spiffe://acme.com/{name}"),
                None,
                Some("{name}.acme.com")
            )
            .pattern(),
            None
        );
    }
}
