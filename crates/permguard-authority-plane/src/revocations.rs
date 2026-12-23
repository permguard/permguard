// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's own revocations (`req1-iam-community.md` Revocation): what bars a token
//! beside the authorities, the rights and the accounts, and how every revocation is recorded.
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
//! A key is denied when its authority's CRL revokes a certificate of it (Certificate revoked): the
//! certificate is refused at `/token` by the CRL itself, its key by this table, so a new
//! certificate for a denied key gets no token. The table holds what bars a token; a revoked token
//! is the tokens' own state, and only its record carries it.
//!
//! Every revocation is a security mutation: it takes the space's next `security_seq` and its record,
//! [`Revocation`], carries it whole in the trail of the tenant it is about, `administration` for
//! the platform's, so `restore reconcile` replays it. An access key or an account deleted, or an
//! account suspended or resumed, is a change under `identities.write`, recorded as one
//! (`crate::accounts::recorded`).

use std::collections::{BTreeMap, BTreeSet};

use permguard_core::identifier::Identifier;
use serde::{Deserialize, Serialize};

use crate::authorities::{self, State, Trusted};
use crate::rights::identifier_text;
use crate::state::{self, Item};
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
        /// The authority, `<owner>/<id>`, whose CRL revoked a certificate of the key.
        authority: String,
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

    /// A Host and a key are the platform's.
    fn owner(&self) -> String {
        state::PLATFORM.to_owned()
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
        authority: String,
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
                authority,
                serial,
                at,
            } => Self::Key {
                thumbprint,
                authority,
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

/// What the state says of the tokens issued: the authorities, the CRLs they hold, the Hosts revoked
/// and the keys denied. A token it revokes is one a change of that state ends: read in the change's
/// own transaction, and again at a start, which completes what a crash left undone.
#[derive(Debug, Clone)]
pub struct Standing {
    authorities: Vec<Trusted>,
    /// The serials each authority's CRL revokes, by the authority's key and the anchor that
    /// signed it.
    crls: BTreeMap<(String, String), BTreeSet<String>>,
    hosts: BTreeSet<String>,
    keys: BTreeSet<String>,
}

impl Standing {
    /// The standing `authorities` and `revoked` give.
    pub fn of(authorities: &[Trusted], revoked: &[Revoked]) -> Self {
        let mut crls = BTreeMap::new();
        for authority in authorities {
            let Some(crl) = authority.crl_pem().and_then(|pem| x509::pem_crl(pem).ok()) else {
                continue;
            };
            for anchor in authority.roots_der().unwrap_or_default() {
                if let Some(serials) = x509::revoked_serials(&crl, &anchor) {
                    crls.insert((authority.key(), x509::sha256_hex(&anchor)), serials);
                }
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
            authorities: authorities.to_vec(),
            crls,
            hosts,
            keys,
        }
    }

    /// Whether the CRL of the authority that attested `token` revokes its certificate.
    fn certificate_revoked(&self, token: &IssuedToken) -> bool {
        let (Some(authority), Some(anchor), Some(serial)) =
            (&token.authority, &token.anchor, &token.serial)
        else {
            return false;
        };
        self.crls
            .get(&(authority.clone(), anchor.clone()))
            .is_some_and(|serials| serials.contains(serial))
    }

    /// Whether `token` is revoked: its `sub` a Host revoked, its key denied, its certificate
    /// revoked by its authority's CRL, or the authority that attested it no longer the one, or no
    /// longer `active`, or the root it chained to no longer among the roots in force, its anchors
    /// or the bundle the fetcher read, or, for a SPIFFE trust domain's, the SPIFFE ID it was
    /// issued for no longer mapped to its `sub` by that authority's trust domain and rules
    /// (Revocation: "a mapping that maps a SPIFFE ID elsewhere").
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
        let Some(was) = &token.authority else {
            return false;
        };
        let Ok(identifier) = Identifier::parse(&token.subject) else {
            return true;
        };
        match authorities::attesting(&self.authorities, &identifier) {
            Some((now, _)) => {
                now.key() != *was
                    || now.state != State::Active
                    || now
                        .spiffe
                        .as_ref()
                        .is_some_and(|spiffe| !still_mapped(spiffe, token))
                    || !token.anchor.as_ref().is_some_and(|anchor| {
                        now.roots_der()
                            .unwrap_or_default()
                            .iter()
                            .any(|der| x509::sha256_hex(der) == *anchor)
                    })
            }
            None => true,
        }
    }

    /// The keys to deny at `now`: the key of every token in `tokens` whose certificate its
    /// authority's CRL revokes, each once, none denied already (Certificate revoked).
    pub fn crl_denials(&self, tokens: &[IssuedToken], now: u64) -> Vec<Revoked> {
        let mut denied: BTreeMap<String, Revoked> = BTreeMap::new();
        for token in tokens
            .iter()
            .filter(|token| self.certificate_revoked(token))
        {
            let (Some(key), Some(authority), Some(serial)) =
                (&token.key, &token.authority, &token.serial)
            else {
                continue;
            };
            if self.keys.contains(key) {
                continue;
            }
            denied.entry(key.clone()).or_insert_with(|| Revoked::Key {
                thumbprint: key.clone(),
                authority: authority.clone(),
                serial: serial.clone(),
                at: now,
            });
        }
        denied.into_values().collect()
    }
}

/// Whether `spiffe`, a SPIFFE trust domain's authority as it stands, still maps the SPIFFE ID
/// `token` was issued for to its `sub`: of its trust domain, and exactly one of its rules giving
/// that identifier. A token of such an authority that names no SPIFFE ID stands under none.
fn still_mapped(spiffe: &authorities::Spiffe, token: &IssuedToken) -> bool {
    let Some(id) = token
        .spiffe_id
        .as_deref()
        .and_then(|id| permguard_host::spiffe::SpiffeId::parse(id).ok())
    else {
        return false;
    };
    id.trust_domain() == spiffe.trust_domain
        && permguard_host::spiffe::map(&spiffe.map, &id)
            .is_ok_and(|mapped| mapped.to_string() == token.subject)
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
            r#"{"revoked":"key","thumbprint":"t","authority":"platform/a","serial":"01","at":1,"x":2}"#,
        ] {
            assert!(
                serde_json::from_str::<Revoked>(refused).is_err(),
                "{refused}"
            );
        }
    }
}
