// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane's own listener verifies a client certificate against
//! (`req1-iam-community.md` Trust the CA at the Authority Plane, The listener follows; Who can use
//! mTLS): every active authority it holds, an `x509` one with its anchors and its CRL, a SPIFFE
//! trust domain's with the roots of its bundle, for the X.509-SVIDs of that trust domain.
//!
//! | Rule                          | Here                                                           |
//! | ----------------------------- | -------------------------------------------------------------- |
//! | asked, never required         | the listener's verifier; access keys come without a certificate |
//! | every registered authority    | [`ListenerTrust::follow`]: the active authorities, read at a revision |
//! | rebuilt and swapped           | one swap of the whole set: a handshake reads the old or the new, and no connection is dropped |
//! | an optimisation               | `/token` verifies the credential again in its own transaction, against the one authority of its prefix |

use std::sync::{Arc, RwLock};

use permguard_core::tls::ClientTrust;

use crate::authorities::{State, Trusted, X509};
use crate::state::{StateError, Table};
use permguard_host::x509;

/// One authority's material, as a handshake verifies a chain against it.
enum Anchored {
    /// An `x509` authority's anchors and CRL.
    X509 {
        anchors: Vec<Vec<u8>>,
        crl: Option<Vec<u8>>,
    },
    /// A SPIFFE trust domain's roots: an SVID of that trust domain only.
    Spiffe {
        trust_domain: String,
        roots: Vec<Vec<u8>>,
    },
}

/// The authorities the listener trusts, at the revision they were read.
#[derive(Default)]
struct Held {
    revision: Option<u64>,
    authorities: Arc<Vec<Anchored>>,
}

/// The listener's trust: rebuilt from the authorities' table whenever its revision moved.
#[derive(Default)]
pub struct ListenerTrust {
    held: RwLock<Held>,
}

impl std::fmt::Debug for ListenerTrust {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ListenerTrust")
            .field("revision", &self.revision())
            .finish_non_exhaustive()
    }
}

impl ListenerTrust {
    /// The revision of the authorities the trust holds; `None` before it first read them.
    pub fn revision(&self) -> Option<u64> {
        self.held.read().ok().and_then(|held| held.revision)
    }

    /// Reads `table` again when its revision is not the one held, and swaps the whole set at once.
    /// Answers whether it changed. An authority whose material does not read attests nothing here,
    /// as it attests nothing at `/token`.
    pub fn follow(&self, table: &dyn Table<Trusted>) -> Result<bool, StateError> {
        let revision = table.revision()?;
        if self.revision() == Some(revision) {
            return Ok(false);
        }
        let authorities: Vec<Anchored> = table
            .all()?
            .iter()
            .filter(|authority| authority.state == State::Active)
            .filter_map(anchored)
            .collect();
        let mut held = self
            .held
            .write()
            .map_err(|_| StateError::Unavailable("the listener's trust is poisoned".to_owned()))?;
        *held = Held {
            revision: Some(revision),
            authorities: Arc::new(authorities),
        };
        Ok(true)
    }
}

/// The material of `authority`, when it reads: its anchors and, when it holds one, its CRL; a
/// SPIFFE trust domain's roots. A CRL or a bundle still to fetch leaves the authority out, as
/// `/token` issues nothing under it; a bundle past its `max_age` stays until the next revision,
/// since `/token` decides.
fn anchored(authority: &Trusted) -> Option<Anchored> {
    let roots = authority.roots_der().ok()?;
    if roots.is_empty() {
        return None;
    }
    if authority.format == X509 {
        let crl = match &authority.crl {
            None => None,
            Some(_) => Some(x509::pem_crl(authority.crl_pem()?).ok()?),
        };
        return Some(Anchored::X509 {
            anchors: roots,
            crl,
        });
    }
    Some(Anchored::Spiffe {
        trust_domain: authority.spiffe.as_ref()?.trust_domain.clone(),
        roots,
    })
}

impl ClientTrust for ListenerTrust {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        // The set in force at this handshake: a swap meanwhile changes the next one's.
        let authorities = self
            .held
            .read()
            .map(|held| Arc::clone(&held.authorities))
            .map_err(|_| "the listener's trust is poisoned".to_owned())?;
        if authorities.iter().any(|authority| match authority {
            Anchored::X509 { anchors, crl } => {
                x509::verify(chain, anchors, crl.as_deref(), now).is_ok()
            }
            Anchored::Spiffe {
                trust_domain,
                roots,
            } => x509::verify_svid(chain, roots, now)
                .is_ok_and(|svid| svid.spiffe_id.trust_domain() == trust_domain),
        }) {
            Ok(())
        } else {
            Err("no registered authority attests the certificate".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::authorities::Crl;
    use crate::key::Key;
    use crate::state::Written;
    use permguard_host::x509::testing::Ca;

    fn authority(ca: &Ca, id: &str, state: State) -> Trusted {
        Trusted {
            owner: crate::state::PLATFORM.to_owned(),
            id: id.to_owned(),
            state,
            format: X509.to_owned(),
            anchors: vec![ca.pem()],
            crl: None,
            prefixes: vec![Key::parse("permguard://acme.com/global/").expect("a prefix")],
            spiffe: None,
            fetched: None,
        }
    }

    /// `req1-iam-community.md` The listener follows: a certificate of a registered, active
    /// authority is verified; each change of the authorities is followed at once, a disabled one
    /// attests nothing, and a CRL revokes as at `/token`.
    #[test]
    fn the_listener_follows_every_change_of_the_authorities() {
        let root =
            std::env::temp_dir().join(format!("pg-authority-listener-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host::storage::Dir::open(&root).expect("a directory");
        let (table, _) = crate::state::files::FileTable::<Trusted>::open(
            &dir,
            crate::authorities::DIRECTORY,
            permguard_host::storage::journal::Options::default(),
        )
        .expect("opens");
        let trust = ListenerTrust::default();
        let ca = Ca::new("acme CA", None);
        let (leaf, _) = ca.attest("permguard://acme.com/global/eu-west-1/application/orders");
        let now = permguard_core::time::unix_now();
        assert!(trust.follow(&*table).expect("read"), "the first read");
        assert!(
            trust.verify(std::slice::from_ref(&leaf), now).is_err(),
            "none registered"
        );

        table
            .change(
                None,
                vec![Written::put(authority(&ca, "acme", State::Active))],
                "test",
                now,
            )
            .expect("set");
        assert!(trust.follow(&*table).expect("read"), "a new revision");
        assert!(!trust.follow(&*table).expect("read"), "the same revision");
        trust
            .verify(std::slice::from_ref(&leaf), now)
            .expect("attested");

        table
            .change(
                None,
                vec![Written::put(authority(&ca, "acme", State::Disabled))],
                "test",
                now,
            )
            .expect("disabled");
        trust.follow(&*table).expect("read");
        assert!(
            trust.verify(std::slice::from_ref(&leaf), now).is_err(),
            "disabled"
        );

        let revoked = Trusted {
            crl: Some(Crl {
                url: None,
                pem: Some(ca.crl_pem(&[&leaf])),
            }),
            ..authority(&ca, "acme", State::Active)
        };
        table
            .change(None, vec![Written::put(revoked)], "test", now)
            .expect("revoked");
        trust.follow(&*table).expect("read");
        assert!(trust.verify(&[leaf], now).is_err(), "revoked by its CRL");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// CL-AUTHOR-32, `req1-iam-community.md` Federation rules: the listener asks a certificate of
    /// every active SPIFFE trust domain too, an X.509-SVID verified under that trust domain's roots
    /// only, a fixed root or the bundle the fetcher holds; an SVID of another trust domain signed
    /// by the same roots, one no root of the trust domain signs, and a bundle not read yet attest
    /// nothing.
    #[test]
    fn the_listener_verifies_an_svid_under_its_trust_domains_roots_only() {
        use crate::authorities::{BundleEndpoint, Fetched, Profile, SPIFFE, Spiffe};

        let root =
            std::env::temp_dir().join(format!("pg-authority-listener-svid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host::storage::Dir::open(&root).expect("a directory");
        let (table, _) = crate::state::files::FileTable::<Trusted>::open(
            &dir,
            crate::authorities::DIRECTORY,
            permguard_host::storage::journal::Options::default(),
        )
        .expect("opens");
        let now = permguard_core::time::unix_now();
        let (fixed, rotating, stranger) = (
            Ca::new("acme SPIRE root", None),
            Ca::new("payments SPIRE", None),
            Ca::new("evil SPIRE", None),
        );
        let spiffe = |id: &str, trust_domain: &str, ca: &Ca, endpoint: bool| Trusted {
            owner: crate::state::PLATFORM.to_owned(),
            id: id.to_owned(),
            state: State::Active,
            format: SPIFFE.to_owned(),
            anchors: if endpoint { Vec::new() } else { vec![ca.pem()] },
            crl: None,
            prefixes: vec![Key::parse("permguard://acme.com/global/").expect("a prefix")],
            spiffe: Some(Spiffe {
                trust_domain: trust_domain.to_owned(),
                bundle: endpoint.then(|| BundleEndpoint {
                    url: format!("https://spire.{trust_domain}/bundle"),
                    profile: Profile::HttpsWeb,
                    endpoint_spiffe_id: None,
                    max_age: None,
                }),
                map: Vec::new(),
            }),
            fetched: None,
        };
        let pending = spiffe("payments", "payments.acme.com", &rotating, true);
        table
            .change(
                None,
                vec![
                    Written::put(spiffe("acme", "acme.com", &fixed, false)),
                    Written::put(pending.clone()),
                ],
                "test",
                now,
            )
            .expect("set");
        let trust = ListenerTrust::default();
        trust.follow(&*table).expect("read");

        let svid = |ca: &Ca, id: &str| ca.attest(id).0;
        trust
            .verify(
                &[svid(
                    &fixed,
                    "spiffe://acme.com/ns/payments/sa/payments-dp-01",
                )],
                now,
            )
            .expect("an SVID of the trust domain, under its fixed root");
        assert!(
            trust
                .verify(&[svid(&fixed, "spiffe://evil.com/ns/payments/sa/x")], now)
                .is_err(),
            "another trust domain's SVID, though the same root signs it"
        );
        assert!(
            trust
                .verify(
                    &[svid(&stranger, "spiffe://acme.com/ns/payments/sa/x")],
                    now
                )
                .is_err(),
            "a root the trust domain does not hold"
        );
        let payments = svid(&rotating, "spiffe://payments.acme.com/ns/billing/sa/dp");
        assert!(
            trust.verify(std::slice::from_ref(&payments), now).is_err(),
            "a bundle not read yet attests nothing"
        );

        // The fetcher keeps the bundle: the listener follows it at the next revision.
        let read = Trusted {
            fetched: Some(Fetched {
                at: now,
                roots: vec![rotating.pem()],
                sequence: Some(1),
                refresh_hint: Some(300),
                crl: None,
            }),
            ..pending
        };
        table
            .change(None, vec![Written::put(read)], "test", now)
            .expect("fetched");
        assert!(trust.follow(&*table).expect("read"));
        trust
            .verify(&[payments], now)
            .expect("an SVID under the bundle held");
        let _ = std::fs::remove_dir_all(&root);
    }
}
