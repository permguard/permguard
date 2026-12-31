// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane's own listener verifies a client certificate against
//! (`req1-iam-community.md` Register the CA as an Identity Source, The listener follows; Who can
//! use mTLS): every `active` source of kind `x509` or `spiffe` it holds, an `x509` one with its
//! anchor and its CRLs, a `spiffe` one with the roots of its bundle, for the X.509-SVIDs of its
//! trust domain.
//!
//! | Rule                    | Here                                                                       |
//! | ----------------------- | -------------------------------------------------------------------------- |
//! | asked, never required   | the listener's verifier; a Host reading keys and lists comes without one   |
//! | every source            | [`ListenerTrust::follow`]: the active sources, read at a revision          |
//! | rebuilt and swapped     | one swap of the whole set: a handshake reads the old or the new, and no connection is dropped |
//! | an optimisation         | `/token` verifies the credential again in its own transaction, against each source of its kind |

use std::sync::{Arc, RwLock};

use permguard_core::tls::ClientTrust;

use crate::identity_sources::settings::{self, Material, SpiffeSettings, X509Settings};
use crate::identity_sources::{IdentitySource, SPIFFE, SourceState, X509};
use crate::ports::{BackendError, IdentitySourceRegistry};
use permguard_host_core::x509;

/// One source's material, as a handshake verifies a chain against it.
enum Anchored {
    /// An `x509` source's anchors and CRLs.
    X509 {
        anchors: Vec<Vec<u8>>,
        crls: Option<Vec<Vec<u8>>>,
    },
    /// A SPIFFE trust domain's roots: an SVID of that trust domain only.
    Spiffe {
        trust_domain: String,
        roots: Vec<Vec<u8>>,
    },
}

/// The sources the listener trusts, at the revision they were read.
#[derive(Default)]
struct Held {
    revision: Option<u64>,
    sources: Arc<Vec<Anchored>>,
}

/// The listener's trust: rebuilt from the sources whenever their revision moved.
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
    /// The revision of the sources the trust holds; `None` before it first read them.
    pub fn revision(&self) -> Option<u64> {
        self.held.read().ok().and_then(|held| held.revision)
    }

    /// Reads `sources` again when their revision is not the one held, and swaps the whole set at
    /// once. Answers whether it changed. A source whose material does not read proves nothing
    /// here, as it proves nothing at `/token`.
    pub fn follow(&self, sources: &dyn IdentitySourceRegistry) -> Result<bool, BackendError> {
        let revision = sources.revision()?;
        if self.revision() == Some(revision) {
            return Ok(false);
        }
        let anchored: Vec<Anchored> = sources
            .all()?
            .iter()
            .filter(|source| source.state == SourceState::Active)
            .filter_map(anchored)
            .collect();
        let mut held = self.held.write().map_err(|_| {
            BackendError::Unavailable("the listener's trust is poisoned".to_owned())
        })?;
        *held = Held {
            revision: Some(revision),
            sources: Arc::new(anchored),
        };
        Ok(true)
    }
}

/// The material of `source`, when it reads: an `x509` source's anchors and the CRLs it holds; a
/// `spiffe` source's roots. A CRL or a bundle still to fetch leaves the source out, as `/token`
/// issues nothing under it; a bundle past its `max_age` stays until the next revision, since
/// `/token` decides.
fn anchored(source: &IdentitySource) -> Option<Anchored> {
    let material = Material::of(source).ok()?;
    match source.kind.as_str() {
        X509 => {
            let held: X509Settings = settings::read(&source.settings).ok()?;
            let crls = if held.crl.is_empty() {
                None
            } else {
                let mut crls = Vec::new();
                for crl in &held.crl {
                    let pem = crl
                        .pem
                        .as_ref()
                        .or_else(|| crl.url.as_ref().and_then(|url| material.crls.get(url)))?;
                    crls.push(x509::pem_crl(pem).ok()?);
                }
                Some(crls)
            };
            Some(Anchored::X509 {
                anchors: held.anchor.der().ok()?,
                crls,
            })
        }
        SPIFFE => {
            let held: SpiffeSettings = settings::read(&source.settings).ok()?;
            let roots = match (&held.bundle, &held.anchor) {
                (Some(_), _) => material.roots_der().ok()?,
                (None, Some(anchor)) => anchor.der().ok()?,
                (None, None) => return None,
            };
            (!roots.is_empty()).then_some(Anchored::Spiffe {
                trust_domain: held.trust_domain,
                roots,
            })
        }
        _ => None,
    }
}

impl ClientTrust for ListenerTrust {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        // The set in force at this handshake: a swap meanwhile changes the next one's.
        let sources = self
            .held
            .read()
            .map(|held| Arc::clone(&held.sources))
            .map_err(|_| "the listener's trust is poisoned".to_owned())?;
        if sources.iter().any(|source| match source {
            Anchored::X509 { anchors, crls } => {
                x509::verify_named(chain, anchors, crls.as_deref(), now).is_ok()
            }
            Anchored::Spiffe {
                trust_domain,
                roots,
            } => x509::verify_svid(chain, roots, now)
                .is_ok_and(|svid| svid.spiffe_id.trust_domain() == trust_domain),
        }) {
            Ok(())
        } else {
            Err("no Identity Source vouches for the certificate".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::identity_sources::Settings;
    use crate::identity_sources::local::LocalSources;
    use crate::ports::IdentitySourcesChange;
    use permguard_core::identifier::Tenant;
    use permguard_host_core::x509::testing::Ca;

    fn sources(tag: &str) -> (std::path::PathBuf, LocalSources) {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-listener-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host_core::storage::Dir::open(&root).expect("a directory");
        let (table, _) = crate::state::files::FileTable::<IdentitySource>::of_tenants(
            &dir,
            crate::identity_sources::STORE,
            permguard_host_core::storage::journal::Options::default(),
        )
        .expect("opens");
        (root, LocalSources::new(table))
    }

    fn put(sources: &LocalSources, source: IdentitySource, now: u64) {
        sources
            .change(
                None,
                IdentitySourcesChange {
                    written: vec![source],
                    removed: Vec::new(),
                },
                "test",
                now,
            )
            .expect("written");
    }

    fn source(
        name: &str,
        kind: &str,
        state: SourceState,
        settings: serde_json::Value,
    ) -> IdentitySource {
        let serde_json::Value::Object(settings) = settings else {
            unreachable!("settings are an object")
        };
        IdentitySource {
            tenant: Tenant::Platform,
            r#type: crate::identity_sources::test_type(Tenant::Platform),
            name: name.to_owned(),
            kind: kind.to_owned(),
            state,
            settings: Settings::from_iter(settings),
            material: None,
        }
    }

    /// `req1-iam-community.md` The listener follows: a certificate of a registered, active source
    /// is verified, its names whatever they are; each change of the sources is followed at once,
    /// a disabled one proves nothing, and a CRL revokes as at `/token`.
    #[test]
    fn the_listener_follows_every_change_of_the_sources() {
        let (root, held) = sources("x509");
        let trust = ListenerTrust::default();
        let ca = Ca::new("acme CA", None);
        let (leaf, _) = ca.issue_for(
            "https://id.acme.internal/eu-west-1/app/orders",
            &["orders.acme.internal"],
            &[rcgen::ExtendedKeyUsagePurpose::ClientAuth],
        );
        let now = permguard_core::time::unix_now();
        assert!(trust.follow(&held).expect("read"), "the first read");
        assert!(
            trust.verify(std::slice::from_ref(&leaf), now).is_err(),
            "none registered"
        );
        let anchor = serde_json::json!({ "anchor": { "pem": ca.pem() } });
        put(
            &held,
            source("acme", X509, SourceState::Active, anchor.clone()),
            now,
        );
        assert!(trust.follow(&held).expect("read"), "a new revision");
        assert!(!trust.follow(&held).expect("read"), "the same revision");
        trust
            .verify(std::slice::from_ref(&leaf), now)
            .expect("vouched for");

        put(
            &held,
            source("acme", X509, SourceState::Disabled, anchor),
            now,
        );
        trust.follow(&held).expect("read");
        assert!(
            trust.verify(std::slice::from_ref(&leaf), now).is_err(),
            "disabled"
        );

        let revoked = serde_json::json!({
            "anchor": { "pem": ca.pem() },
            "crl": [{ "pem": ca.crl_pem(&[&leaf]) }],
        });
        put(
            &held,
            source("acme", X509, SourceState::Active, revoked),
            now,
        );
        trust.follow(&held).expect("read");
        assert!(trust.verify(&[leaf], now).is_err(), "revoked by its CRL");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// CL-AUTHOR-32, `req1-iam-community.md` Federation rules: the listener asks a certificate of
    /// every active `spiffe` source too, an X.509-SVID verified under that trust domain's roots
    /// only, a fixed root or the bundle the fetcher holds; an SVID of another trust domain signed
    /// by the same roots, one no root of the trust domain signs, and a bundle not read yet prove
    /// nothing.
    #[test]
    fn the_listener_verifies_an_svid_under_its_trust_domains_roots_only() {
        let (root, held) = sources("svid");
        let now = permguard_core::time::unix_now();
        let (fixed, rotating, stranger) = (
            Ca::new("acme SPIRE root", None),
            Ca::new("payments SPIRE", None),
            Ca::new("evil SPIRE", None),
        );
        let map = serde_json::json!([{
            "spiffe": "spiffe://acme.com/ns/{ns}/sa/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
        }]);
        put(
            &held,
            source(
                "acme",
                SPIFFE,
                SourceState::Active,
                serde_json::json!({ "trust_domain": "acme.com", "anchor": { "pem": fixed.pem() }, "map": map }),
            ),
            now,
        );
        let pending = source(
            "payments",
            SPIFFE,
            SourceState::Active,
            serde_json::json!({
                "trust_domain": "payments.acme.com",
                "bundle": { "url": "https://spire.payments.acme.com/bundle" },
                "map": [{
                    "spiffe": "spiffe://payments.acme.com/ns/{ns}/sa/{name}",
                    "permguard": "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
                }],
            }),
        );
        put(&held, pending.clone(), now);
        let trust = ListenerTrust::default();
        trust.follow(&held).expect("read");

        let svid = |ca: &Ca, id: &str| ca.issue(id).0;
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
            "a bundle not read yet proves nothing"
        );

        // The fetcher keeps the bundle: the listener follows it at the next revision.
        let material = Material {
            bundle_at: Some(now),
            roots: vec![rotating.pem()],
            sequence: Some(1),
            refresh_hint: Some(300),
            ..Material::default()
        };
        put(
            &held,
            IdentitySource {
                material: material.kept().expect("kept"),
                ..pending
            },
            now,
        );
        assert!(trust.follow(&held).expect("read"));
        trust
            .verify(&[payments], now)
            .expect("an SVID under the bundle held");
        let _ = std::fs::remove_dir_all(&root);
    }
}
