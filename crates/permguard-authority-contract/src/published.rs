// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The document the Authority Plane publishes of its Identity Sources, `identity-sources+jwt`,
//! signed with its `trust` key set (`req1-iam-community.md` Who the server is, Register the CA as
//! an Identity Source): every Host reads it to verify its peers' credentials and, proved by an
//! SVID, to map its own SPIFFE ID; the CLI reads it to verify a Plane other than the trust root.
//! It is served at [`crate::paths::IDENTITY_SOURCES`].
//!
//! These are its claims as written; verifying the signature, the digest, the times and the order
//! against the document held is the reader's.

use serde::{Deserialize, Serialize};

/// One Identity Source as the Authority Plane publishes it: a source of `platform`, of type
/// `administration`, that an identity of a Host or a Plane admits, by its name, with its type, its
/// state, the CA certificates in force, its CRLs, a SPIFFE trust domain's bundle, its rules and
/// those identities. Any other source is never published: no identity of a Host or a Plane admits
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedIdentitySource {
    pub tenant: String,
    pub name: String,
    /// The type it vouches for: `administration` for every source published, the only type that
    /// vouches for a Host or a Plane (D-014). A reader takes no other as a server's.
    #[serde(rename = "type")]
    pub r#type: SourceType,
    /// The kind a peer's certificate or SVID is verified under.
    pub kind: SourceKind,
    /// A source that is not `active` proves nothing, and what only it proved is refused, never
    /// proved by another.
    pub state: SourceState,
    /// The CA certificates in force, PEM, each written again from its DER: an `x509` source's
    /// anchors; a `spiffe` one's fixed root, or the roots of the bundle it last read from its
    /// endpoint.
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
    /// The identities of Hosts and Planes that admit it: the servers it may vouch for, the
    /// longest that covers a peer applying alone, as at `/token`.
    pub identities: Vec<PublishedIdentity>,
}

/// The kind of a published source, and of an infrastructure's source: the credential a peer
/// shows, a certificate with its key and chain, or an SVID from the Workload API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// A certificate chained to the source's anchors.
    X509,
    /// An X.509-SVID chained to the trust domain's bundle.
    Spiffe,
}

impl SourceKind {
    /// Its name, as the configuration, the document and the Identity Source write it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X509 => "x509",
            Self::Spiffe => "spiffe",
        }
    }

    /// The kind `text` names; `None` for any other.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "x509" => Some(Self::X509),
            "spiffe" => Some(Self::Spiffe),
            _ => None,
        }
    }
}

impl std::fmt::Display for SourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The type of a source of `platform`, the type of the identities it vouches for: `administration`
/// vouches for an identity of either type, a Host and a Plane; `application` for an identity of
/// type `application` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    Administration,
    Application,
}

impl SourceType {
    /// Its name, as the API and the document write it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Administration => "administration",
            Self::Application => "application",
        }
    }

    /// The type `text` names; `None` for any other.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "administration" => Some(Self::Administration),
            "application" => Some(Self::Application),
            _ => None,
        }
    }
}

impl std::fmt::Display for SourceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a source proves anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceState {
    /// Proves.
    Active,
    /// Proves nothing; the identities that admit it keep it, so what only it proved is refused,
    /// never proved by another source. `enable` makes it `active` again.
    Disabled,
    /// Disabled for good: its tenant never uses its name again.
    Retired,
}

impl SourceState {
    /// Its name, as the API and the document write it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Retired => "retired",
        }
    }

    /// The state `text` names; `None` for any other.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "disabled" => Some(Self::Disabled),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
}

/// Whether an identity admits a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityState {
    /// Admits.
    Active,
    /// Gets no token, its tokens revoked, and stays the longest match for what it covers, so no
    /// shorter identity speaks for it. `resume` makes it `active` again.
    Suspended,
}

impl IdentityState {
    /// Its name, as the API and the document write it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

/// One identity of a Host or a Plane that admits a source, as `/token` judges it: a peer server
/// is proved only as the Authority Plane would give it a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedIdentity {
    /// A Permguard ID, or a prefix of them ending with `/`.
    pub identifier: String,
    /// An exact identity's subject, the SAN URI, the DNS name or the SPIFFE ID its source vouches
    /// for: a credential proves it only with that subject. None for a prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub state: IdentityState,
}

impl PublishedIdentity {
    /// Whether it is a prefix, which takes every subject its sources map under it.
    pub fn is_prefix(&self) -> bool {
        self.identifier.ends_with('/')
    }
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

/// The form of a subject, and so of the rule that maps it, named as the rule's key: a SPIFFE ID
/// (`spiffe`), a SAN URI (`uri`), a SAN DNS name (`dns`), or the value of an `oidc` source's claim
/// (`subject`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleForm {
    Spiffe,
    Uri,
    Dns,
    Subject,
}

impl RuleForm {
    /// Its name, the rule's key.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spiffe => "spiffe",
            Self::Uri => "uri",
            Self::Dns => "dns",
            Self::Subject => "subject",
        }
    }

    /// The form named `name`; `None` for a name no rule takes.
    pub fn named(name: &str) -> Option<Self> {
        [Self::Spiffe, Self::Uri, Self::Dns, Self::Subject]
            .into_iter()
            .find(|form| form.as_str() == name)
    }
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
    /// The sources an identity of a Host or a Plane admits, by tenant and name.
    pub identity_sources: Vec<PublishedIdentitySource>,
    /// `sha256:<hex>` of the canonical sources alone (RFC 8785).
    pub digest: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A rule's form is named as the rule's key, in the code, on the wire and in a store; no other
    /// name reads as one.
    #[test]
    fn a_rule_form_is_named_as_its_key() {
        for (form, name) in [
            (RuleForm::Spiffe, "spiffe"),
            (RuleForm::Uri, "uri"),
            (RuleForm::Dns, "dns"),
            (RuleForm::Subject, "subject"),
        ] {
            assert_eq!(form.as_str(), name);
            assert_eq!(RuleForm::named(name), Some(form));
            assert_eq!(serde_json::to_value(form).expect("written"), name);
            assert_eq!(
                serde_json::from_value::<RuleForm>(name.into()).expect("read"),
                form
            );
        }
        for other in ["claim", "cn", "Uri", ""] {
            assert_eq!(RuleForm::named(other), None, "{other}");
        }
    }

    #[test]
    fn a_document_round_trips_and_refuses_a_member_it_does_not_define() {
        let document = IdentitySources {
            authority_plane: "permguard://acme.com/global/eu-west-1/platform/authority-plane"
                .to_owned(),
            revision: 3,
            issued_at: 100,
            expires_at: 3_700,
            identity_sources: vec![PublishedIdentitySource {
                tenant: "platform".to_owned(),
                name: "acme-spire".to_owned(),
                r#type: SourceType::Administration,
                kind: SourceKind::Spiffe,
                state: SourceState::Active,
                anchors: vec![],
                crls: vec![],
                trust_domain: Some("acme.com".to_owned()),
                bundle: Some(PublishedBundle {
                    url: "https://spire.acme.com:8443".to_owned(),
                    sequence: Some(4),
                    fresh_until: Some(86_500),
                }),
                map: vec![MapRule {
                    spiffe: Some(
                        "spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
                    ),
                    uri: None,
                    dns: None,
                    subject: None,
                    permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}"
                        .to_owned(),
                }],
                identities: vec![
                    PublishedIdentity {
                        identifier: "permguard://acme.com/global/eu-west-1/platform/host/"
                            .to_owned(),
                        subject: None,
                        state: IdentityState::Active,
                    },
                    PublishedIdentity {
                        identifier:
                            "permguard://acme.com/global/eu-west-1/platform/authority-plane"
                                .to_owned(),
                        subject: Some(
                            "spiffe://acme.com/global/eu-west-1/platform/authority-plane"
                                .to_owned(),
                        ),
                        state: IdentityState::Suspended,
                    },
                ],
            }],
            digest: "sha256:00".to_owned(),
        };
        let mut written = serde_json::to_value(&document).expect("written");
        assert_eq!(
            serde_json::from_value::<IdentitySources>(written.clone()).expect("read"),
            document
        );
        assert_eq!(
            written["identity_sources"][0]["identities"][1],
            serde_json::json!({
                "identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane",
                "subject": "spiffe://acme.com/global/eu-west-1/platform/authority-plane",
                "state": "suspended",
            })
        );
        assert_eq!(
            written["identity_sources"][0]["type"],
            serde_json::json!("administration")
        );
        for refused in [serde_json::Value::Null, serde_json::json!("platform")] {
            let mut typed = written.clone();
            match refused {
                serde_json::Value::Null => {
                    typed["identity_sources"][0]
                        .as_object_mut()
                        .expect("an object")
                        .remove("type");
                }
                other => typed["identity_sources"][0]["type"] = other,
            }
            assert!(serde_json::from_value::<IdentitySources>(typed).is_err());
        }
        let mut unknown_kind = written.clone();
        unknown_kind["identity_sources"][0]["kind"] = serde_json::json!("oidc");
        assert!(serde_json::from_value::<IdentitySources>(unknown_kind).is_err());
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
            permguard: "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}"
                .to_owned(),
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
