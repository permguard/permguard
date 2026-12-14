// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane's own listener verifies a client certificate against
//! (`req1-iam-community.md` Trust the CA at the Authority Plane, The listener follows; Who can use
//! mTLS): every active `x509` authority it holds, each with its anchors and its CRL.
//!
//! | Rule                          | Here                                                           |
//! | ----------------------------- | -------------------------------------------------------------- |
//! | asked, never required         | the listener's verifier; access keys come without a certificate |
//! | every registered authority    | [`ListenerTrust::follow`]: the active `x509` authorities, read at a revision |
//! | rebuilt and swapped           | one swap of the whole set: a handshake reads the old or the new, and no connection is dropped |
//! | an optimisation               | `/token` verifies the credential again in its own transaction, against the one authority of its prefix |

use std::sync::{Arc, RwLock};

use permguard_core::tls::ClientTrust;

use crate::authorities::{State, Trusted, X509};
use crate::state::{StateError, Table};
use permguard_host::x509;

/// One authority's material, as a handshake verifies a chain against it.
struct Anchored {
    anchors: Vec<Vec<u8>>,
    crl: Option<Vec<u8>>,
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
            .filter(|authority| authority.state == State::Active && authority.format == X509)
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
/// CRL still to fetch leaves the authority out, as `/token` issues nothing under it.
fn anchored(authority: &Trusted) -> Option<Anchored> {
    let anchors = authority.anchors_der().ok()?;
    let crl = match &authority.crl {
        None => None,
        Some(crl) => Some(x509::pem_crl(crl.pem.as_deref()?).ok()?),
    };
    Some(Anchored { anchors, crl })
}

impl ClientTrust for ListenerTrust {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        // The set in force at this handshake: a swap meanwhile changes the next one's.
        let authorities = self
            .held
            .read()
            .map(|held| Arc::clone(&held.authorities))
            .map_err(|_| "the listener's trust is poisoned".to_owned())?;
        if authorities.iter().any(|authority| {
            x509::verify(chain, &authority.anchors, authority.crl.as_deref(), now).is_ok()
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
}
