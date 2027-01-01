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
//! A key is denied when a CRL revokes a certificate of it that got a token (Certificate revoked):
//! the certificate is refused at `/token` by the CRL itself ([`HeldCrls`]), its key by this table, so a new
//! certificate for a denied key gets no token. A CRL names its CA and a serial number, never a key,
//! so the key is the one the tokens' store kept with the certificate, whatever became of its
//! tokens. A CA is its public key, not its name nor its certificate: a CRL counts for the
//! certificates of the key that signed it, whichever source of its tenant proved them and whatever
//! the state of the source that holds it. The table holds what bars a token; a revoked token
//! is the tokens' own state, and only its record carries it.
//!
//! Every revocation is a security mutation: it takes the space's next `security_seq` and its record,
//! [`Revocation`], carries it whole in the trail of what it is about, `plane/authority` for a Host,
//! a key or a token of an administrator, so `restore reconcile` replays it. A credential revoked, or an identity
//! suspended, resumed or deleted, is a change of the identities, recorded as one
//! (`crate::identities::actions::RECORDED`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use permguard_core::extension::IssuedCertificate;
use permguard_core::identifier::{PermguardId, Tenant};
use serde::{Deserialize, Serialize};

use crate::identities::identifier_text;
use crate::identity_sources::settings::{self, Material, X509Settings};
use crate::identity_sources::{
    IdentitySource, IdentitySourceKind, SourceRef, SourceState, X509, check,
};
use crate::state::Item;
use crate::tokens::{IssuedToken, Listed, SeenCertificate, TokenError, TokenStore};
use permguard_host_core::x509;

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
        identifier: PermguardId,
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
        host: PermguardId,
        /// When, in seconds.
        at: u64,
    },
}

/// The term a Host's revocation is found by.
pub fn host_term(identifier: &PermguardId) -> String {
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
    fn tenant(&self) -> Option<Tenant> {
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
        identifier: PermguardId,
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
        host: PermguardId,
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

/// A certificate given a token that a CRL revokes.
#[derive(Debug, Clone)]
struct RevokedCertificate {
    /// The source that holds the CRL.
    listed_by: String,
    serial: String,
    /// Its key's thumbprint, when its type has one.
    key: Option<String>,
}

/// What the state says of the tokens issued: the Identity Sources, the certificates their CRLs
/// revoke, the Hosts revoked and the keys denied. A token it revokes is one a change of that state
/// ends: read in the change's own transaction, and again at a start, which completes what a crash
/// left undone.
#[derive(Debug, Clone)]
pub struct Standing {
    /// Each source, by its key.
    sources: BTreeMap<String, IdentitySource>,
    /// The roots each source holds in force, by its key, as its kind answers them
    /// ([`IdentitySourceKind::roots`]): none for a kind whose credentials chain to no root; a
    /// source of a kind not served holds no entry, and proves nothing.
    roots: BTreeMap<String, Option<BTreeSet<String>>>,
    /// The certificates given a token that a CRL revokes, by the source that proved each and its
    /// `x5t#S256`.
    certificates: BTreeMap<String, BTreeMap<String, RevokedCertificate>>,
    hosts: BTreeSet<PermguardId>,
    keys: BTreeSet<String>,
}

/// What the CRLs `source` holds revoke, whatever its state: a source disabled or retired proves no
/// credential, and what its CA revoked stays revoked.
fn listed_by(source: &IdentitySource) -> Listed {
    let mut listed = Listed::new();
    if source.kind != X509 {
        return listed;
    }
    let (Ok(held), Ok(material)) = (
        settings::read::<X509Settings>(&source.settings),
        Material::of(source),
    ) else {
        return listed;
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
        let intermediate = crl
            .issuer
            .as_ref()
            .and_then(|issuer| x509::pem_certificates(&issuer.pem).ok())
            .and_then(|chain| chain.into_iter().next());
        if let Some(listing) = x509::listing(&der, &anchors, intermediate.as_deref()) {
            listed
                .entry(listing.issuer_key)
                .or_default()
                .extend(listing.serials);
        }
    }
    listed
}

/// What the CRLs of some sources revoke, each source's apart. One rule says which certificates
/// they count for: those of the CA that signed the CRL, which is its public key, whichever source
/// of the same tenant proved them.
pub struct HeldCrls(Vec<(SourceRef, Listed)>);

impl HeldCrls {
    /// The CRLs `sources` hold.
    pub fn of<'a>(sources: impl IntoIterator<Item = &'a IdentitySource>) -> Self {
        Self(
            sources
                .into_iter()
                .map(|source| (source.reference(), listed_by(source)))
                .filter(|(_, listed)| !listed.is_empty())
                .collect(),
        )
    }

    /// The sources of `tenant` a CRL of which revokes the certificate numbered `serial` of the CA
    /// whose key is `issuer_key`.
    fn revoking<'a>(
        &'a self,
        tenant: &'a str,
        issuer_key: &'a str,
        serial: &'a str,
    ) -> impl Iterator<Item = &'a SourceRef> {
        self.0
            .iter()
            .filter(move |(source, listed)| {
                source.tenant.to_string() == tenant
                    && listed
                        .get(issuer_key)
                        .is_some_and(|serials| serials.contains(serial))
            })
            .map(|(source, _)| source)
    }

    /// Whether a CRL of a source of `tenant` revokes one of `path`, a chain's certificates: what
    /// `/token` refuses, whichever source proves the chain.
    pub fn revoke(&self, tenant: Tenant, path: &[IssuedCertificate]) -> bool {
        let tenant = tenant.to_string();
        path.iter().any(|issued| {
            self.revoking(&tenant, &issued.issuer_key, &issued.serial)
                .next()
                .is_some()
        })
    }

    /// Every certificate they list, for any tenant.
    fn listed(&self) -> Listed {
        let mut all = Listed::new();
        for (issuer_key, serials) in self.0.iter().flat_map(|(_, listed)| listed) {
            all.entry(issuer_key.clone())
                .or_default()
                .extend(serials.iter().cloned());
        }
        all
    }
}

impl Standing {
    /// The standing `sources` and `revoked` give at `now`, each source's roots as its kind among
    /// `kinds` answers them, and the certificates `tokens` keeps that a CRL of theirs revokes.
    pub fn read(
        sources: &[IdentitySource],
        revoked: &[Revoked],
        kinds: &[Arc<dyn IdentitySourceKind>],
        tokens: &dyn TokenStore,
        now: u64,
    ) -> Result<Self, TokenError> {
        let roots: BTreeMap<String, Option<BTreeSet<String>>> = sources
            .iter()
            .filter_map(|source| {
                let kind = kinds.iter().find(|kind| kind.kind() == source.kind)?;
                Some((source.reference().key(), kind.roots(source)))
            })
            .collect();
        let crls = HeldCrls::of(sources);
        // The source that proved a certificate names its denial before another that revokes it.
        let revoking = |certificate: &SeenCertificate| {
            let (tenant, _) = certificate.source.rsplit_once('/')?;
            crls.revoking(tenant, &certificate.issuer_key, &certificate.serial)
                .map(SourceRef::key)
                .min_by_key(|source| *source != certificate.source)
        };
        let listed = crls.listed();
        let mut certificates: BTreeMap<String, BTreeMap<String, RevokedCertificate>> =
            BTreeMap::new();
        if !listed.is_empty() {
            for certificate in tokens.certificates(&listed, now)? {
                if let Some(listed_by) = revoking(&certificate) {
                    certificates.entry(certificate.source).or_default().insert(
                        certificate.certificate,
                        RevokedCertificate {
                            listed_by,
                            serial: certificate.serial,
                            key: certificate.key,
                        },
                    );
                }
            }
        }
        let mut standing = Self {
            sources: sources
                .iter()
                .map(|source| (source.reference().key(), source.clone()))
                .collect(),
            roots,
            certificates,
            hosts: BTreeSet::new(),
            keys: BTreeSet::new(),
        };
        standing.add(revoked);
        Ok(standing)
    }

    /// Adds `revoked`, what a change writes beside the sources it was read from.
    pub fn add(&mut self, revoked: &[Revoked]) {
        for item in revoked {
            match item {
                Revoked::Host { identifier, .. } => {
                    self.hosts.insert(identifier.clone());
                }
                Revoked::Key { thumbprint, .. } | Revoked::Reported { thumbprint, .. } => {
                    self.keys.insert(thumbprint.clone());
                }
            }
        }
    }

    /// Whether a CRL revokes the certificate `token` was obtained with.
    fn certificate_revoked(&self, token: &IssuedToken) -> bool {
        let (Some(source), Some(certificate)) = (&token.identity_source, &token.certificate) else {
            return false;
        };
        self.certificates
            .get(source)
            .is_some_and(|revoked| revoked.contains_key(certificate))
    }

    /// Whether `token` is revoked: its `sub` a Host revoked, its key denied, its certificate
    /// revoked by a CRL, or the source that proved it gone or no longer `active`,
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
        // The root it chained to still in force; a token of a kind that chains to none records
        // none.
        let anchored = match (self.roots.get(proved_by), &token.anchor) {
            (Some(Some(roots)), Some(anchor)) => roots.contains(anchor),
            (Some(None), None) => true,
            _ => false,
        };
        !anchored || !still_mapped(&source, token)
    }

    /// The keys to deny at `now`: the key of every certificate given a token that a CRL revokes,
    /// whether or not a token of it is live, each once, none denied already (Certificate revoked).
    pub fn crl_denials(&self, now: u64) -> Vec<Revoked> {
        let mut denied: BTreeMap<&str, Revoked> = BTreeMap::new();
        for certificate in self.certificates.values().flat_map(BTreeMap::values) {
            let Some(key) = &certificate.key else {
                continue;
            };
            if self.keys.contains(key) {
                continue;
            }
            denied.entry(key).or_insert_with(|| Revoked::Key {
                thumbprint: key.clone(),
                identity_source: certificate.listed_by.clone(),
                serial: certificate.serial.clone(),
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
    let Some(subject) = &token.source_subject else {
        return false;
    };
    check::mapped(source, std::slice::from_ref(subject))
        .is_ok_and(|(_, mapped)| mapped == token.subject)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const HOST: &str =
        "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";

    #[test]
    fn a_revocation_reads_back_whole_and_nothing_else() {
        let host = Revoked::Host {
            identifier: PermguardId::parse(HOST).expect("an identifier"),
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
            r#"{"revoked":"host","identifier":"permguard://acme.com/global/eu-west-1/platform/host/x","at":1}"#,
            r#"{"revoked":"host","identifier":"permguard://ACME.com/global/eu-west-1/platform/host/x","at":1}"#,
            r#"{"revoked":"tenant","identifier":"x","at":1}"#,
            r#"{"revoked":"key","thumbprint":"t","identity_source":"platform/a","serial":"01","at":1,"x":2}"#,
        ] {
            assert!(
                serde_json::from_str::<Revoked>(refused).is_err(),
                "{refused}"
            );
        }
    }
}
