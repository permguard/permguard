// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's own revocations (`req1-iam-community.md` Revocation): what bars a token
//! beside the Identity Sources and the identities, and how every revocation is recorded.
//!
//! | Revoked                | No new token                                         | Marked revoked                       |
//! | ---------------------- | ---------------------------------------------------- | ------------------------------------ |
//! | a Host, `…/host/<id>`  | for its identifier                                   | every token of that `sub`            |
//! | a key                  | for any certificate of the key, or a DPoP proof by it | every token bound to it or obtained with a certificate of it, whatever its `cnf` |
//!
//! A key is also denied when a coordinator that held a revoked Host's registrations reports it
//! (`keys.report`), a registration the Host's identity key and the key itself signed proving it
//! the Host's: [`Revoked::Reported`].
//!
//! A key is denied when a CRL of its source revokes a certificate of it (Certificate revoked): the
//! certificate is refused at `/token` by the CRL itself, its key by this table, so a new
//! certificate for a denied key gets no token. The table holds what bars a token; a revoked token
//! is the tokens' own state, and only its record carries it.
//!
//! Every revocation is a security mutation: it takes the space's next `security_seq` and its record,
//! [`Revocation`], carries it whole in the trail of the tenant it is about, `administration` for
//! the platform's, so `restore reconcile` replays it. A credential revoked, or an identity
//! suspended, resumed or deleted, is a change of the identities, recorded as one
//! (`crate::identities::actions::RECORDED`).

use std::collections::{BTreeMap, BTreeSet};

use permguard_core::identifier::Identifier;
use serde::{Deserialize, Serialize};

use crate::identities::identifier_text;
use crate::identity_sources::settings::{self, Material, SpiffeSettings, X509Settings};
use crate::identity_sources::{IdentitySource, OIDC, SPIFFE, SourceState, X509, check};
use crate::state::Item;
use crate::tokens::IssuedToken;
use permguard_host::x509;

/// The table's name among the Authority Plane's state.
pub const STORE: &str = "revocations";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "trust/revocations";
/// The mutation domain a Host's revocation runs in.
pub const DOMAIN: &str = "authority.revocations";

/// What bars a token: a Host revoked, or a key denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "revoked", rename_all = "snake_case", deny_unknown_fields)]
pub enum Revoked {
    /// A Host revoked: its identifier gets no token again.
    Host {
        #[serde(with = "identifier_text")]
        identifier: Identifier,
        /// When, in seconds.
        at: u64,
    },
    /// A key denied, by its RFC 7638 thumbprint: no token in any certificate or proof of it.
    Key {
        thumbprint: String,
        /// The Identity Source, `<tenant>/<name>`, whose CRL revoked a certificate of the key.
        identity_source: String,
        /// That certificate's serial number, lower-case hex.
        serial: String,
        /// When, in seconds.
        at: u64,
    },
    /// A credential key of a revoked Host, reported by a coordinator that held its
    /// registration (`keys.report`): no token in any certificate or proof of it.
    Reported {
        thumbprint: String,
        /// The revoked Host whose registration named it.
        #[serde(with = "identifier_text")]
        host: Identifier,
        /// When, in seconds.
        at: u64,
    },
}

/// The term a Host's revocation is found by.
pub fn host_term(identifier: &Identifier) -> String {
    format!("host/{identifier}")
}

/// The term a key's denial is found by.
pub fn key_term(thumbprint: &str) -> String {
    format!("key/{thumbprint}")
}

impl Item for Revoked {
    fn key(&self) -> String {
        match self {
            Self::Host { identifier, .. } => host_term(identifier),
            Self::Key { thumbprint, .. } | Self::Reported { thumbprint, .. } => {
                key_term(thumbprint)
            }
        }
    }

    /// The space's own state.
    fn tenant(&self) -> Option<permguard_core::identifier::Tenant> {
        None
    }

    fn terms(&self) -> Vec<String> {
        vec![self.key()]
    }
}

/// A revocation as its security record carries it, whole: what `restore reconcile` replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "revocation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Revocation {
    /// A Host revoked, as [`Revoked::Host`].
    Host {
        #[serde(with = "identifier_text")]
        identifier: Identifier,
        at: u64,
    },
    /// A key denied, as [`Revoked::Key`].
    Key {
        thumbprint: String,
        identity_source: String,
        serial: String,
        at: u64,
    },
    /// A key reported, as [`Revoked::Reported`].
    Reported {
        thumbprint: String,
        #[serde(with = "identifier_text")]
        host: Identifier,
        at: u64,
    },
    /// One token revoked by its `jti` (`tokens.revoke`).
    Token { jti: String },
}

impl From<&Revoked> for Revocation {
    fn from(revoked: &Revoked) -> Self {
        match revoked.clone() {
            Revoked::Host { identifier, at } => Self::Host { identifier, at },
            Revoked::Key {
                thumbprint,
                identity_source,
                serial,
                at,
            } => Self::Key {
                thumbprint,
                identity_source,
                serial,
                at,
            },
            Revoked::Reported {
                thumbprint,
                host,
                at,
            } => Self::Reported {
                thumbprint,
                host,
                at,
            },
        }
    }
}

impl Revocation {
    /// What it records under: its kind, as the record's `revocation` fact names it.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Host { .. } => "host",
            Self::Key { .. } => "key",
            Self::Reported { .. } => "reported",
            Self::Token { .. } => "token",
        }
    }
}

/// What the state says of the tokens issued: the Identity Sources, the CRLs they hold, the Hosts
/// revoked and the keys denied. A token it revokes is one a change of that state ends: read in the
/// change's own transaction, and again at a start, which completes what a crash left undone.
#[derive(Debug, Clone)]
pub struct Standing {
    /// Each source, by its key.
    sources: BTreeMap<String, IdentitySource>,
    /// The serials each source's CRLs revoke, by the source's key: a CRL signed by one of its
    /// anchors is verified by it; one of an intermediate, which the source does not hold, is
    /// taken as the fetcher read it from the source's own address, so it only ever revokes.
    crls: BTreeMap<String, BTreeSet<String>>,
    hosts: BTreeSet<String>,
    keys: BTreeSet<String>,
}

/// The serials the CRLs of `source` in force revoke.
fn revoked_by(source: &IdentitySource) -> BTreeSet<String> {
    let mut serials = BTreeSet::new();
    if source.kind != X509 {
        return serials;
    }
    let (Ok(held), Ok(material)) = (
        settings::read::<X509Settings>(&source.settings),
        Material::of(source),
    ) else {
        return serials;
    };
    let anchors = held.anchor.der().unwrap_or_default();
    for crl in &held.crl {
        let pem = crl
            .pem
            .as_ref()
            .or_else(|| crl.url.as_ref().and_then(|url| material.crls.get(url)));
        let Some(der) = pem.and_then(|pem| x509::pem_crl(pem).ok()) else {
            continue;
        };
        let signed_by_anchor = anchors
            .iter()
            .find(|anchor| x509::crl_names_issuer(&der, anchor));
        let listed = match signed_by_anchor {
            Some(anchor) => x509::revoked_serials(&der, anchor),
            None => x509::listed_serials(&der),
        };
        serials.extend(listed.unwrap_or_default());
    }
    serials
}

/// The roots of `source` in force: by their SHA-256, its anchor, its fixed root, or the roots of
/// the bundle it holds; by their RFC 7638 thumbprint, the keys of the JWKS an `oidc` source holds.
fn roots_of(source: &IdentitySource) -> BTreeSet<String> {
    if source.kind == OIDC {
        return Material::of(source)
            .map(|material| {
                material
                    .keys
                    .iter()
                    .filter_map(permguard_host::authz::dpop::thumbprint)
                    .collect()
            })
            .unwrap_or_default();
    }
    let der = match source.kind.as_str() {
        X509 => settings::read::<X509Settings>(&source.settings)
            .ok()
            .and_then(|held| held.anchor.der().ok()),
        SPIFFE => settings::read::<SpiffeSettings>(&source.settings)
            .ok()
            .and_then(|held| match (held.bundle, held.anchor) {
                (Some(_), _) => Material::of(source).ok()?.roots_der().ok(),
                (None, Some(anchor)) => anchor.der().ok(),
                (None, None) => None,
            }),
        _ => None,
    };
    der.unwrap_or_default()
        .iter()
        .map(|der| x509::sha256_hex(der))
        .collect()
}

impl Standing {
    /// The standing `sources` and `revoked` give.
    pub fn of(sources: &[IdentitySource], revoked: &[Revoked]) -> Self {
        let mut crls = BTreeMap::new();
        for source in sources {
            let serials = revoked_by(source);
            if !serials.is_empty() {
                crls.insert(source.reference().key(), serials);
            }
        }
        let mut hosts = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for item in revoked {
            match item {
                Revoked::Host { identifier, .. } => {
                    hosts.insert(identifier.to_string());
                }
                Revoked::Key { thumbprint, .. } | Revoked::Reported { thumbprint, .. } => {
                    keys.insert(thumbprint.clone());
                }
            }
        }
        Self {
            sources: sources
                .iter()
                .map(|source| (source.reference().key(), source.clone()))
                .collect(),
            crls,
            hosts,
            keys,
        }
    }

    /// Whether a CRL of the source that proved `token` revokes its certificate.
    fn certificate_revoked(&self, token: &IssuedToken) -> bool {
        let (Some(source), Some(serial)) = (&token.identity_source, &token.serial) else {
            return false;
        };
        self.crls
            .get(source)
            .is_some_and(|serials| serials.contains(serial))
    }

    /// Whether `token` is revoked: its `sub` a Host revoked, its key denied, its certificate
    /// revoked by a CRL of its source, or the source that proved it gone or no longer `active`,
    /// the root it chained to no longer among the roots in force, its anchor, the bundle the
    /// fetcher read or, for a JWT, the key of the JWKS that signed it, or the subject it was
    /// issued for no longer mapped to its `sub` by that source's rules (Revocation: "a rule that
    /// maps a subject elsewhere", "A key removed from an `oidc` source's JWKS").
    pub fn revokes(&self, token: &IssuedToken) -> bool {
        if self.hosts.contains(&token.subject)
            || token
                .key
                .as_ref()
                .is_some_and(|key| self.keys.contains(key))
            || self.certificate_revoked(token)
        {
            return true;
        }
        let Some(proved_by) = &token.identity_source else {
            return false;
        };
        let Some(source) = self.sources.get(proved_by).cloned() else {
            return true;
        };
        if source.state != SourceState::Active {
            return true;
        }
        let anchored = token
            .anchor
            .as_ref()
            .is_some_and(|anchor| roots_of(&source).contains(anchor));
        !anchored || !still_mapped(&source, token)
    }

    /// The keys to deny at `now`: the key of every token in `tokens` whose certificate a CRL of its
    /// source revokes, each once, none denied already (Certificate revoked).
    pub fn crl_denials(&self, tokens: &[IssuedToken], now: u64) -> Vec<Revoked> {
        let mut denied: BTreeMap<String, Revoked> = BTreeMap::new();
        for token in tokens
            .iter()
            .filter(|token| self.certificate_revoked(token))
        {
            let (Some(key), Some(source), Some(serial)) =
                (&token.key, &token.identity_source, &token.serial)
            else {
                continue;
            };
            if self.keys.contains(key) {
                continue;
            }
            denied.entry(key.clone()).or_insert_with(|| Revoked::Key {
                thumbprint: key.clone(),
                identity_source: source.clone(),
                serial: serial.clone(),
                at: now,
            });
        }
        denied.into_values().collect()
    }
}

/// Whether `source`, as it stands, still maps the subject `token` was issued for to its `sub`:
/// exactly one of its rules giving that identifier, or, without rules, the subject the `sub`
/// itself. A token that names no subject stands under none.
fn still_mapped(source: &IdentitySource, token: &IssuedToken) -> bool {
    let Some(subject) = token.spiffe_id.as_deref() else {
        return false;
    };
    let form = if source.kind == OIDC {
        crate::identity_sources::SubjectForm::Claim
    } else if subject.starts_with(permguard_host::spiffe::SCHEME) {
        crate::identity_sources::SubjectForm::Spiffe
    } else if subject.contains("://") {
        crate::identity_sources::SubjectForm::Uri
    } else {
        crate::identity_sources::SubjectForm::Dns
    };
    let verified = crate::identity_sources::Verified {
        method: "",
        subjects: vec![crate::identity_sources::Subject {
            form,
            value: subject.to_owned(),
        }],
        certificate: None,
        not_after: None,
        asserted: None,
    };
    check::mapped(source, &verified).is_ok_and(|(_, mapped)| mapped.to_string() == token.subject)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const HOST: &str =
        "permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";

    #[test]
    fn a_revocation_reads_back_whole_and_nothing_else() {
        let host = Revoked::Host {
            identifier: Identifier::parse(HOST).expect("an identifier"),
            at: 7,
        };
        assert_eq!(host.key(), format!("host/{HOST}"));
        assert_eq!(host.terms(), vec![host.key()]);
        let text = serde_json::to_string(&host).expect("encoded");
        assert_eq!(
            serde_json::from_str::<Revoked>(&text).expect("decoded"),
            host
        );
        let record = Revocation::from(&host);
        let text = serde_json::to_string(&record).expect("encoded");
        assert_eq!(
            serde_json::from_str::<Revocation>(&text).expect("decoded"),
            record
        );
        for refused in [
            r#"{"revoked":"host","identifier":"permguard://acme.com/global/eu-west-1/host/x","at":1}"#,
            r#"{"revoked":"host","identifier":"permguard://ACME.com/global/eu-west-1/host/x","at":1}"#,
            r#"{"revoked":"tenant","identifier":"x","at":1}"#,
            r#"{"revoked":"key","thumbprint":"t","identity_source":"administration/a","serial":"01","at":1,"x":2}"#,
        ] {
            assert!(
                serde_json::from_str::<Revoked>(refused).is_err(),
                "{refused}"
            );
        }
    }
}
