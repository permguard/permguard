// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The document the Authority Plane publishes of the sources it trusts, signed with its `trust`
//! key set (`req1-iam-community.md` Who the server is): every Host reads it to verify its peers'
//! credentials and, proved by an SVID, to map its own SPIFFE ID.
//!
//! These are its claims as written; verifying the signature, the digest, the times and the order
//! against the document held is the reader's.

use serde::{Deserialize, Serialize};

/// One authority as the Authority Plane publishes it: by its owner and `id`, with its state, the
/// roots in force, its prefixes and, for a SPIFFE trust domain, its mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedAuthority {
    /// `platform`, or the tenant.
    pub owner: String,
    pub id: String,
    /// `active`, `disabled` or `retired`: one that is not `active` attests nothing, and what its
    /// prefixes cover is refused, never attested by a shorter one.
    pub state: String,
    /// `x509` or `spiffe`.
    pub format: String,
    /// The CA certificates in force, PEM: an `x509` authority's anchors; a `spiffe` one's fixed
    /// root, or the roots of the bundle it last read from its endpoint.
    pub anchors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<PublishedCrl>,
    pub prefixes: Vec<String>,
    /// A `spiffe` authority's trust domain: the one an SVID it attests names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// A `spiffe` authority's bundle endpoint, and the bundle it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<PublishedBundle>,
    /// A `spiffe` authority's rules, mapping each SPIFFE ID to its identifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<MapRule>,
}

/// An authority's CRL, as it is held: where the fetcher reads it, the CRL itself, or both once
/// the fetcher has read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedCrl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

/// A `spiffe` authority's bundle endpoint and the bundle held from it: its roots are the
/// authority's `anchors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedBundle {
    pub url: String,
    /// The `spiffe_sequence` of the bundle held; none before the first one is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// Past it, without a fresh bundle, the authority attests nothing: `bundle.max_age` after the
    /// bundle held was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_until: Option<u64>,
}

/// One rule of an authority's mapping, as its file writes it: a SPIFFE ID pattern and the
/// identifier it maps to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapRule {
    /// `spiffe://<trust domain>/…`, each segment a literal or a `{name}`.
    pub spiffe: String,
    /// `permguard://<org>/<partition>/…`, the names of `spiffe` as whole segments.
    pub permguard: String,
}

/// The authorities' document, its claims: what the Authority Plane signs with `trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorities {
    /// The Authority Plane's identifier.
    pub authority_plane: String,
    /// The authorities' revision.
    pub revision: u64,
    pub issued_at: u64,
    /// One hour after `issued_at`.
    pub expires_at: u64,
    /// Every authority, by owner and `id`.
    pub authorities: Vec<PublishedAuthority>,
    /// `sha256:<hex>` of the canonical authorities alone (RFC 8785).
    pub digest: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_document_round_trips_and_refuses_a_member_it_does_not_define() {
        let document = Authorities {
            authority_plane: "permguard://acme.com/global/eu-west-1/authority-plane".to_owned(),
            revision: 3,
            issued_at: 100,
            expires_at: 3_700,
            authorities: vec![PublishedAuthority {
                owner: "platform".to_owned(),
                id: "acme-spire".to_owned(),
                state: "active".to_owned(),
                format: "spiffe".to_owned(),
                anchors: vec![],
                crl: None,
                prefixes: vec!["permguard://acme.com/global/eu-west-1/".to_owned()],
                trust_domain: Some("acme.com".to_owned()),
                bundle: Some(PublishedBundle {
                    url: "https://spire.acme.com:8443".to_owned(),
                    sequence: Some(4),
                    fresh_until: Some(86_500),
                }),
                map: vec![MapRule {
                    spiffe: "spiffe://acme.com/{region}/{kind}/{name}".to_owned(),
                    permguard: "permguard://acme.com/global/{region}/{kind}/{name}".to_owned(),
                }],
            }],
            digest: "sha256:00".to_owned(),
        };
        let mut written = serde_json::to_value(&document).expect("written");
        assert_eq!(
            serde_json::from_value::<Authorities>(written.clone()).expect("read"),
            document
        );
        written["authorities"][0]["key"] = serde_json::json!("never");
        assert!(serde_json::from_value::<Authorities>(written).is_err());
    }
}
