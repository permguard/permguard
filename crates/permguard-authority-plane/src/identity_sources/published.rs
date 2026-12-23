// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `identity-sources` document, as each source is published in it (`req1-iam-community.md`
//! Who the server is, Register the CA as an Identity Source): every Host reads it to verify its
//! peers' credentials and, proved by an SVID, to map its own SPIFFE ID.
//!
//! | Member       | What it carries                                                                     |
//! | ------------ | ----------------------------------------------------------------------------------- |
//! | `tenant`, `name`, `kind`, `state` | the source                                                     |
//! | `anchors`    | the CA certificates in force: an `x509` source's anchor, a `spiffe` one's fixed root or the roots of the bundle it last read |
//! | `crls`       | an `x509` source's CRLs, as given and as the fetcher read them                      |
//! | `trust_domain`, `bundle` | a `spiffe` source's, with the bundle held and until when it is fresh    |
//! | `map`        | its rules                                                                           |
//! | `identities` | the identifiers and prefixes of the identities of Hosts and Planes that admit it: the servers it may vouch for |
//!
//! Only the kinds a peer shows, `x509` and `spiffe`, are published: no Host verifies a server by
//! an access key, and a kind composed in is verified at `/token` alone.

use permguard_authority_contract::published::{
    PublishedBundle, PublishedCrl, PublishedIdentitySource,
};

use super::check::rules;
use super::settings::{self, Material, SpiffeSettings, X509Settings};
use super::{IdentitySource, SPIFFE, X509};
use crate::identities::Identity;

/// `source` as it is published, admitted by those of `identities` that cover a Host or a Plane,
/// whatever their state, so a suspended identity stays the longest match for what it covers and
/// no shorter one speaks for it; `None` for a kind no peer shows.
pub fn published(
    source: &IdentitySource,
    identities: &[Identity],
) -> Result<Option<PublishedIdentitySource>, String> {
    let material = Material::of(source)?;
    let (anchors, crls, trust_domain, bundle) = match source.kind.as_str() {
        X509 => {
            let held: X509Settings = settings::read(&source.settings)?;
            let crls = held
                .crl
                .iter()
                .map(|crl| PublishedCrl {
                    url: crl.url.clone(),
                    pem: crl.pem.clone().or_else(|| {
                        crl.url
                            .as_ref()
                            .and_then(|url| material.crls.get(url).cloned())
                    }),
                })
                .collect();
            (vec![held.anchor.pem], crls, None, None)
        }
        SPIFFE => {
            let held: SpiffeSettings = settings::read(&source.settings)?;
            match (&held.bundle, held.anchor) {
                (Some(endpoint), _) => (
                    material.roots.clone(),
                    Vec::new(),
                    Some(held.trust_domain),
                    Some(PublishedBundle {
                        url: endpoint.url.clone(),
                        sequence: material.sequence,
                        fresh_until: material
                            .bundle_at
                            .filter(|_| !material.roots.is_empty())
                            .map(|at| at.saturating_add(endpoint.max_age())),
                    }),
                ),
                (None, anchor) => (
                    anchor.map(|anchor| anchor.pem).into_iter().collect(),
                    Vec::new(),
                    Some(held.trust_domain),
                    None,
                ),
            }
        }
        _ => return Ok(None),
    };
    let reference = source.reference();
    let mut admitting: Vec<String> = identities
        .iter()
        .filter(|identity| {
            identity.identifier.reaches_host_or_plane() && identity.sources.contains(&reference)
        })
        .map(|identity| identity.identifier.to_string())
        .collect();
    admitting.sort();
    admitting.dedup();
    Ok(Some(PublishedIdentitySource {
        tenant: source.tenant.to_string(),
        name: source.name.clone(),
        kind: source.kind.clone(),
        state: source.state.as_str().to_owned(),
        anchors,
        crls,
        trust_domain,
        bundle,
        map: rules(source)?,
        identities: admitting,
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::identities::IdentityState;
    use crate::identity_sources::SourceState;
    use crate::key::Key;
    use permguard_core::identifier::Tenant;
    use permguard_host::x509::testing::Ca;

    fn identity(name: &str, identifier: &str, sources: &[&str]) -> Identity {
        Identity {
            tenant: Tenant::Administration,
            name: name.to_owned(),
            identifier: Key::parse(identifier).expect("a key"),
            subject: None,
            sources: sources
                .iter()
                .map(|name| crate::identity_sources::SourceRef {
                    tenant: Tenant::Administration,
                    name: (*name).to_owned(),
                })
                .collect(),
            state: IdentityState::Active,
            description: String::new(),
            credentials: Vec::new(),
            assignments: Vec::new(),
            created_at: 1,
            updated_at: 1,
        }
    }

    /// `req1-iam-community.md` Who the server is: a source is published with its anchors, its
    /// CRLs as the fetcher read them, its rules and the identities of Hosts and Planes that admit
    /// it, a person's identity never among them; the built-in `permguard` source is no peer's.
    #[test]
    fn a_source_is_published_with_the_hosts_and_planes_that_admit_it() {
        let ca = Ca::new("acme CA", None);
        let mut settings = crate::identity_sources::Settings::new();
        settings.insert("anchor".to_owned(), serde_json::json!({ "pem": ca.pem() }));
        settings.insert(
            "crl".to_owned(),
            serde_json::json!([{ "url": "https://pki.acme.com/acme-ca.crl" }]),
        );
        let crl = ca.crl_pem(&[]);
        let mut material = Material::default();
        material
            .crls
            .insert("https://pki.acme.com/acme-ca.crl".to_owned(), crl.clone());
        let source = IdentitySource {
            tenant: Tenant::Administration,
            name: "acme-ca".to_owned(),
            kind: X509.to_owned(),
            state: SourceState::Active,
            settings,
            material: material.kept().expect("kept"),
        };
        let identities = [
            identity(
                "hosts",
                "permguard://acme.com/global/eu-west-1/host/",
                &["acme-ca"],
            ),
            identity(
                "billing-dp-01",
                "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
                &["acme-ca"],
            ),
            identity(
                "mario",
                "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario",
                &["acme-ca"],
            ),
            identity(
                "control-planes",
                "permguard://acme.com/global/eu-west-1/control-plane/",
                &["acme-spire"],
            ),
        ];
        let published = published(&source, &identities)
            .expect("published")
            .expect("an x509 source is a peer's");
        assert_eq!(published.anchors, vec![ca.pem()]);
        assert_eq!(published.crls[0].pem.as_deref(), Some(crl.as_str()));
        assert_eq!(
            published.identities,
            vec![
                "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01".to_owned(),
                "permguard://acme.com/global/eu-west-1/host/".to_owned(),
            ]
        );
        let built_in = crate::identity_sources::built_in(Tenant::Administration);
        assert_eq!(published_of(&built_in, &identities), None);
    }

    fn published_of(source: &IdentitySource, identities: &[Identity]) -> Option<String> {
        published(source, identities)
            .expect("published")
            .map(|source| source.name)
    }
}
