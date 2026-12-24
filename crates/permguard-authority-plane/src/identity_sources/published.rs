// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `identity-sources` document, as each source is published in it (`req1-iam-community.md`
//! Who the server is, Register the CA as an Identity Source): every Host reads it to verify its
//! peers' credentials and, proved by an SVID or by an external PKI's names, to map its own.
//!
//! | Member       | What it carries                                                                     |
//! | ------------ | ----------------------------------------------------------------------------------- |
//! | `tenant`, `name`, `kind`, `state` | the source                                                     |
//! | `anchors`    | the CA certificates in force, each written again from its DER: an `x509` source's anchor, a `spiffe` one's fixed root or the roots of the bundle it last read |
//! | `crls`       | an `x509` source's CRLs, as given and as the fetcher read them, written again from their DER |
//! | `trust_domain`, `bundle` | a `spiffe` source's, with the bundle held and until when it is fresh    |
//! | `map`        | its rules                                                                           |
//! | `identities` | the identities of Hosts and Planes that admit it, each its identifier or prefix, an exact one's subject, and its state: the servers it may vouch for |
//!
//! Only what a Host uses is published: a source of `administration`, of a kind a peer shows,
//! `x509` or `spiffe`, that an identity of a Host or a Plane admits. A tenant's source is never
//! admitted by such an identity, so it is never published, and a kind composed in is verified at
//! `/token` alone. Nothing is published as its writer sent it: a PEM text is written again from
//! the DER it holds, so no text between its blocks reaches the document.

use permguard_authority_contract::published::{
    self as contract, PublishedBundle, PublishedCrl, PublishedIdentity, PublishedIdentitySource,
};
use permguard_core::identifier::Tenant;
use permguard_host::x509;

use super::check::rules;
use super::settings::{self, Material, SpiffeSettings, X509Settings, crl_pem, pem_of};
use super::{IdentitySource, SPIFFE, SourceState, X509};
use crate::identities::{Identity, IdentityState};

/// `source` as it is published, with those of `identities` that cover a Host or a Plane and
/// admit it, whatever their state, so a suspended identity stays the longest match for what it
/// covers and no shorter one speaks for it; `None` for a tenant's source, a kind no peer shows,
/// or a source no such identity admits.
pub fn published(
    source: &IdentitySource,
    identities: &[Identity],
) -> Result<Option<PublishedIdentitySource>, String> {
    let kind = match source.kind.as_str() {
        X509 => contract::SourceKind::X509,
        SPIFFE => contract::SourceKind::Spiffe,
        _ => return Ok(None),
    };
    if source.tenant != Tenant::Administration {
        return Ok(None);
    }
    let reference = source.reference();
    let mut admitting: Vec<PublishedIdentity> = identities
        .iter()
        .filter(|identity| {
            identity.identifier.reaches_host_or_plane() && identity.admits(&reference)
        })
        .map(|identity| PublishedIdentity {
            identifier: identity.identifier.to_string(),
            subject: identity.subject.clone(),
            state: match identity.state {
                IdentityState::Active => contract::IdentityState::Active,
                IdentityState::Suspended => contract::IdentityState::Suspended,
            },
        })
        .collect();
    if admitting.is_empty() {
        return Ok(None);
    }
    admitting.sort_by(|one, other| one.identifier.cmp(&other.identifier));
    admitting.dedup();
    let material = Material::of(source)?;
    let (anchors, crls, trust_domain, bundle) = match kind {
        contract::SourceKind::X509 => {
            let held: X509Settings = settings::read(&source.settings)?;
            let crls = held
                .crl
                .iter()
                .map(|crl| {
                    let pem = crl
                        .pem
                        .as_ref()
                        .or_else(|| crl.url.as_ref().and_then(|url| material.crls.get(url)));
                    Ok(PublishedCrl {
                        url: crl.url.clone(),
                        pem: pem
                            .map(|pem| x509::pem_crl(pem).map(|der| crl_pem(&der)))
                            .transpose()?,
                    })
                })
                .collect::<Result<_, String>>()?;
            (reencoded(&[held.anchor.pem])?, crls, None, None)
        }
        contract::SourceKind::Spiffe => {
            let held: SpiffeSettings = settings::read(&source.settings)?;
            match (&held.bundle, held.anchor) {
                (Some(endpoint), _) => (
                    reencoded(&material.roots)?,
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
                    reencoded(
                        &anchor
                            .map(|anchor| anchor.pem)
                            .into_iter()
                            .collect::<Vec<_>>(),
                    )?,
                    Vec::new(),
                    Some(held.trust_domain),
                    None,
                ),
            }
        }
    };
    Ok(Some(PublishedIdentitySource {
        tenant: source.tenant.to_string(),
        name: source.name.clone(),
        kind,
        state: match source.state {
            SourceState::Active => contract::SourceState::Active,
            SourceState::Disabled => contract::SourceState::Disabled,
            SourceState::Retired => contract::SourceState::Retired,
        },
        anchors,
        crls,
        trust_domain,
        bundle,
        map: rules(source)?,
        identities: admitting,
    }))
}

/// Each certificate of `pems`, written again as one PEM block from its DER.
fn reencoded(pems: &[String]) -> Result<Vec<String>, String> {
    let mut certificates = Vec::new();
    for pem in pems {
        certificates.extend(x509::pem_certificates(pem)?.iter().map(|der| pem_of(der)));
    }
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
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
            assignments: Vec::new(),
            created_at: 1,
            updated_at: 1,
        }
    }

    fn acme_ca(tenant: Tenant, anchor: &str, crl: &str) -> IdentitySource {
        let mut settings = crate::identity_sources::Settings::new();
        settings.insert("anchor".to_owned(), serde_json::json!({ "pem": anchor }));
        settings.insert(
            "crl".to_owned(),
            serde_json::json!([{ "url": "https://pki.acme.com/acme-ca.crl" }]),
        );
        let mut material = Material::default();
        material.crls.insert(
            "https://pki.acme.com/acme-ca.crl".to_owned(),
            crl.to_owned(),
        );
        IdentitySource {
            tenant,
            name: "acme-ca".to_owned(),
            kind: X509.to_owned(),
            state: SourceState::Active,
            settings,
            material: material.kept().expect("kept"),
        }
    }

    /// `req1-iam-community.md` Who the server is: a source is published with its anchors, its
    /// CRLs as the fetcher read them, its rules and the identities of Hosts and Planes that admit
    /// it, each with an exact one's subject and its state, a person's identity never among them;
    /// a kind composed in is no peer's.
    #[test]
    fn a_source_is_published_with_the_hosts_and_planes_that_admit_it() {
        let ca = Ca::new("acme CA", None);
        let crl = ca.crl_pem(&[]);
        let source = acme_ca(Tenant::Administration, &ca.pem(), &crl);
        let mut suspended = identity(
            "billing-dp-01",
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
            &["acme-ca"],
        );
        suspended.subject =
            Some("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01".to_owned());
        suspended.state = IdentityState::Suspended;
        let identities = [
            identity(
                "hosts",
                "permguard://acme.com/global/eu-west-1/host/",
                &["acme-ca"],
            ),
            suspended,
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
        assert_eq!(published.kind, contract::SourceKind::X509);
        assert_eq!(published.state, contract::SourceState::Active);
        assert_eq!(published.anchors, vec![pem_of(&ca.der())]);
        assert_eq!(
            published.crls[0].pem.as_deref(),
            Some(crl_pem(&x509::pem_crl(&crl).expect("a CRL")).as_str())
        );
        assert_eq!(
            published.identities,
            vec![
                PublishedIdentity {
                    identifier: "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
                        .to_owned(),
                    subject: Some(
                        "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01".to_owned()
                    ),
                    state: contract::IdentityState::Suspended,
                },
                PublishedIdentity {
                    identifier: "permguard://acme.com/global/eu-west-1/host/".to_owned(),
                    subject: None,
                    state: contract::IdentityState::Active,
                },
            ]
        );
        let composed = IdentitySource {
            kind: "federated".to_owned(),
            ..source.clone()
        };
        assert_eq!(published_of(&composed, &identities), None);
    }

    /// WP-16 security, finding 1 and 4: only what a Host uses is published, a source of
    /// `administration` an identity of a Host or a Plane admits; a tenant's source, which no such
    /// identity may admit, and a source of `administration` that none admits stay unpublished,
    /// behind `identity-sources.read` of their tenant.
    #[test]
    fn a_tenant_s_source_and_a_source_no_host_or_plane_admits_are_never_published() {
        let ca = Ca::new("acme CA", None);
        let crl = ca.crl_pem(&[]);
        let hosts = [identity(
            "hosts",
            "permguard://acme.com/global/eu-west-1/host/",
            &["acme-ca"],
        )];
        let tenant = Tenant::parse("application").expect("a tenant");
        let tenants = acme_ca(tenant, &ca.pem(), &crl);
        let admitted_by_its_tenant = [Identity {
            tenant,
            sources: vec![tenants.reference()],
            ..identity(
                "lucia",
                "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia",
                &[],
            )
        }];
        assert_eq!(published_of(&tenants, &admitted_by_its_tenant), None);
        assert_eq!(
            published_of(
                &tenants,
                &[Identity {
                    sources: vec![tenants.reference()],
                    ..hosts[0].clone()
                }]
            ),
            None
        );
        let unadmitted = acme_ca(Tenant::Administration, &ca.pem(), &crl);
        assert_eq!(published_of(&unadmitted, &admitted_by_its_tenant), None);
        assert_eq!(published_of(&unadmitted, &[]), None);
        assert_eq!(
            published_of(&unadmitted, &hosts),
            Some("acme-ca".to_owned())
        );
    }

    /// WP-16 security, finding 1: an anchor is published written again from its DER, never as the
    /// PEM text its writer sent, so text between its blocks never reaches the document.
    #[test]
    fn an_anchor_is_published_from_its_der_never_as_the_text_sent() {
        let ca = Ca::new("acme CA", None);
        let padded = format!("{}\n{}\n{}", "x".repeat(4096), ca.pem(), "y".repeat(4096));
        let source = acme_ca(Tenant::Administration, &padded, &ca.crl_pem(&[]));
        let hosts = [identity(
            "hosts",
            "permguard://acme.com/global/eu-west-1/host/",
            &["acme-ca"],
        )];
        let published = published(&source, &hosts)
            .expect("published")
            .expect("published");
        assert_eq!(published.anchors, vec![pem_of(&ca.der())]);
        assert!(published.anchors[0].len() < padded.len() - 8000);
    }

    fn published_of(source: &IdentitySource, identities: &[Identity]) -> Option<String> {
        published(source, identities)
            .expect("published")
            .map(|source| source.name)
    }
}
