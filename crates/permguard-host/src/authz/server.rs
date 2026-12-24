// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who the server is (`req1-iam-community.md` Who the server is, Platform Plane): without pins a
//! Host still checks that it reached the Plane it meant, not only a server with a valid
//! certificate.
//!
//! | Server                                         | Proved by                                                   |
//! | ---------------------------------------------- | ----------------------------------------------------------- |
//! | the Platform Plane, and each Plane it names    | its credential chained to `platform.anchor`, its one URI SAN the identifier expected ([`UnderAnchor`]) |
//! | a peer: Host to Host, Plane to Plane           | its credential from an Identity Source the identity expected admits, that identity the longest the published document names that covers the identifier expected, the source `active`, under a document still in force ([`verify_peer`], [`UnderPublished`], on the Identity Sources [`AuthorityTrust::identity_sources`] holds): a SAN URI equal to the identifier expected, or a SAN URI, a DNS name or a SPIFFE ID that source's rules map to it |
//!
//! Every Host roots that trust in one setting, `platform.anchor`: the certificate of the CA under
//! which the Platform Plane and the Authority Plane prove themselves ([`PlatformAnchor`]). The
//! name the caller dialled is never what proves who answers: an address says where, never who. A
//! server shows its credential with `serverAuth` when its extended key usage is stated.
//!
//! [`AuthorityTrust::identity_sources`]: super::authority::AuthorityTrust::identity_sources

use std::path::Path;
use std::sync::Arc;

use permguard_authority_contract::published::{PublishedIdentitySource, RuleForm};
use permguard_core::identifier::{Identifier, Prefix};
use permguard_core::tls::ServerTrust;

use super::published::PublishedDocument;
use crate::x509;

/// The certificates of `platform.anchor`: the CA under which the Platform Plane and the Authority
/// Plane prove themselves, every Host's one root of who answers. A CA rotates by adding its new
/// certificate first, so the file holds one or more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformAnchor {
    anchors: Vec<Vec<u8>>,
}

impl PlatformAnchor {
    /// The anchor `path` holds: PEM certificates, each a CA's.
    pub fn read(path: &Path) -> Result<Self, String> {
        let pem = std::fs::read_to_string(path)
            .map_err(|error| format!("reading platform.anchor `{}`: {error}", path.display()))?;
        Self::from_pem(&pem).map_err(|why| format!("platform.anchor `{}`: {why}", path.display()))
    }

    /// The anchor of `pem`: one or more CA certificates.
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        let anchors = x509::pem_certificates(pem)?;
        for anchor in &anchors {
            x509::check_anchor(anchor)?;
        }
        Ok(Self { anchors })
    }

    /// Whether `chain`, a server's, chains to this anchor at `now` and proves `expected`: its one
    /// URI SAN, and nothing the name it was reached by says.
    fn verify(
        &self,
        chain: &[Vec<u8>],
        expected: &Identifier,
        now: u64,
    ) -> Result<x509::Proved, String> {
        let proved = x509::verify_server(chain, &self.anchors, None, now)
            .map_err(|refused| format!("it does not chain to platform.anchor: {refused}"))?;
        proves(proved, expected)
    }
}

/// A server reached under `platform.anchor`: the Platform Plane `platform.identifier` names, or a
/// Plane its document names, each the identifier expected.
#[derive(Debug, Clone)]
pub struct UnderAnchor {
    anchor: Arc<PlatformAnchor>,
    expected: Identifier,
}

impl UnderAnchor {
    pub fn new(anchor: Arc<PlatformAnchor>, expected: Identifier) -> Self {
        Self { anchor, expected }
    }

    /// The identifier the server must prove.
    pub fn expected(&self) -> &Identifier {
        &self.expected
    }
}

impl ServerTrust for UnderAnchor {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        self.anchor.verify(chain, &self.expected, now).map(|_| ())
    }
}

/// A peer reached under the Identity Sources the Authority Plane publishes, as the Host holds them
/// now: a Control Plane a space follows, its server the identifier its `control.identifier` names
/// ([`verify_peer`]).
#[derive(Clone)]
pub struct UnderPublished {
    trust: Arc<super::authority::AuthorityTrust>,
    expected: Identifier,
}

impl std::fmt::Debug for UnderPublished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnderPublished")
            .field("expected", &self.expected.to_string())
            .finish_non_exhaustive()
    }
}

impl UnderPublished {
    pub fn new(trust: Arc<super::authority::AuthorityTrust>, expected: Identifier) -> Self {
        Self { trust, expected }
    }
}

impl ServerTrust for UnderPublished {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        verify_peer(
            self.trust.identity_sources(now).as_ref(),
            chain,
            &self.expected,
            now,
        )
        .map(|_| ())
    }
}

/// Whether `chain`, a peer server's, proves `expected` at `now` under `document`, the published
/// Identity Sources in force: refused with none, since no new peer connection is accepted under a
/// document past its `expires_at`; then the identity that applies to `expected`, the longest that
/// covers it, and the sources it admits, never a shorter identity's in their place; proved when one
/// of them, `active`, proves the chain: it chains to one of the source's anchors, its CRLs when
/// the document carries them, and its SAN URI is `expected`, or a SAN URI, a DNS name or a SPIFFE
/// ID the source's rules map to it.
pub fn verify_peer(
    document: Option<&PublishedDocument>,
    chain: &[Vec<u8>],
    expected: &Identifier,
    now: u64,
) -> Result<x509::Proved, String> {
    let document = document
        .filter(|document| document.in_force(now))
        .ok_or_else(|| {
            "no published Identity Sources in force are held: no new peer connection is accepted"
                .to_owned()
        })?;
    let admitted = admitting(&document.claims.identity_sources, expected);
    if admitted.is_empty() {
        return Err(format!(
            "no identity the Authority Plane publishes covers `{expected}`"
        ));
    }
    let mut refusals = Vec::with_capacity(admitted.len());
    for source in admitted {
        match prove(source, chain, expected, now) {
            Ok(proved) => return Ok(proved),
            Err(why) => refusals.push(why),
        }
    }
    Err(refusals.join("; "))
}

/// Whether `source`, one the identity of `expected` admits, proves `chain` as `expected`.
fn prove(
    source: &PublishedIdentitySource,
    chain: &[Vec<u8>],
    expected: &Identifier,
    now: u64,
) -> Result<x509::Proved, String> {
    let named = || format!("the source `{}` of {}", source.name, source.tenant);
    if source.state != "active" || !matches!(source.kind.as_str(), "x509" | "spiffe") {
        return Err(format!(
            "`{expected}` is admitted through the {} `{}` source `{}` of {}, which proves nothing",
            source.state, source.kind, source.name, source.tenant
        ));
    }
    let anchors = source
        .anchors
        .iter()
        .map(|pem| x509::pem_certificates(pem))
        .collect::<Result<Vec<_>, _>>()?
        .concat();
    if source.kind == "spiffe" {
        return verify_svid_peer(source, &anchors, chain, expected, now);
    }
    let crls = published_crls(source)?;
    let crls = (!crls.is_empty()).then_some(crls.as_slice());
    let verified = x509::verify_server_named(chain, &anchors, crls, now)
        .map_err(|refused| format!("it does not chain to {}: {refused}", named()))?;
    // Without rules, the certificate's one SAN URI is its Permguard ID; with them, the one name
    // exactly one rule maps (An external PKI).
    let identifier = if source.map.is_empty() {
        match verified.uris.as_slice() {
            [uri] => Identifier::parse(uri)
                .map_err(|error| format!("its SAN URI is not an identifier: {error}"))?,
            uris => {
                return Err(format!(
                    "{} SAN URIs and no rule of {}: it holds exactly one, its Permguard ID",
                    uris.len(),
                    named()
                ));
            }
        }
    } else {
        let subjects: Vec<(RuleForm, &str)> = verified
            .uris
            .iter()
            .map(|uri| (RuleForm::Uri, uri.as_str()))
            .chain(verified.dns.iter().map(|dns| (RuleForm::Dns, dns.as_str())))
            .collect();
        crate::rules::map(&source.map, &subjects)
            .map(|(_, identifier)| identifier)
            .map_err(|why| format!("{}: {why}", named()))?
    };
    if identifier != *expected {
        return Err(format!(
            "it is proved as `{identifier}` by {}, not `{expected}`",
            named()
        ));
    }
    Ok(verified.proved(identifier))
}

/// A peer that shows an X.509-SVID, under `source`, a SPIFFE trust domain's
/// (`req1-iam-community.md` Who the server is: "a SPIFFE ID that source's rules map to it"): its
/// bundle fresh, the chain to one of its roots, the SPIFFE ID of its trust domain, and the one
/// rule that maps it giving `expected`.
fn verify_svid_peer(
    source: &PublishedIdentitySource,
    roots: &[Vec<u8>],
    chain: &[Vec<u8>],
    expected: &Identifier,
    now: u64,
) -> Result<x509::Proved, String> {
    let named = || format!("the source `{}` of {}", source.name, source.tenant);
    if let Some(bundle) = &source.bundle
        && bundle.fresh_until.is_none_or(|until| now >= until)
    {
        return Err(format!(
            "{} holds no bundle fresh enough to prove anything",
            named()
        ));
    }
    let svid = x509::verify_svid_server(chain, roots, now)
        .map_err(|refused| format!("it does not chain to {}: {refused}", named()))?;
    if Some(svid.spiffe_id.trust_domain()) != source.trust_domain.as_deref() {
        return Err(format!(
            "its SPIFFE ID `{}` is not of the trust domain of {}",
            svid.spiffe_id,
            named()
        ));
    }
    let mapped = crate::rules::map_spiffe(&source.map, &svid.spiffe_id)?;
    if mapped != *expected {
        return Err(format!(
            "its SPIFFE ID `{}` maps to `{mapped}`, not `{expected}`",
            svid.spiffe_id
        ));
    }
    Ok(svid.proved(mapped))
}

/// The CRLs `source`, an `x509` source the document publishes, holds, DER: one not read yet
/// refuses whatever chain it would judge.
fn published_crls(source: &PublishedIdentitySource) -> Result<Vec<Vec<u8>>, String> {
    source
        .crls
        .iter()
        .map(|crl| {
            crl.pem.as_deref().map(x509::pem_crl).unwrap_or_else(|| {
                Err(format!(
                    "a CRL of the source `{}` of {} is not read yet",
                    source.name, source.tenant
                ))
            })
        })
        .collect()
}

/// The identifier of a space of `kind` proved by `chain`, an X.509-SVID, under `document`, the
/// published Identity Sources in force (`req1-iam-community.md` Authority Plane and SPIFFE, One
/// SVID per space): the one `active` source of the SVID's trust domain whose bundle is fresh and
/// whose roots the chain verifies under maps its SPIFFE ID, by exactly one of its rules, to an
/// identifier of `kind` whose identity, the longest that covers it, admits that source, as `/token`
/// maps it. None, or two sources that would, refuse it, naming no owner.
pub fn mapped_identifier(
    document: &PublishedDocument,
    chain: &[Vec<u8>],
    kind: permguard_core::identifier::Kind,
    now: u64,
) -> Result<Identifier, String> {
    let sources = &document.claims.identity_sources;
    let mut mapped = Vec::new();
    let mut last = "no Identity Source of its trust domain is published".to_owned();
    for source in sources.iter().filter(|source| {
        source.state == "active" && source.kind == "spiffe" && source.trust_domain.is_some()
    }) {
        if source
            .bundle
            .as_ref()
            .is_some_and(|bundle| bundle.fresh_until.is_none_or(|until| now >= until))
        {
            last = "the bundle of its trust domain is not fresh".to_owned();
            continue;
        }
        let roots = source
            .anchors
            .iter()
            .map(|pem| x509::pem_certificates(pem))
            .collect::<Result<Vec<_>, _>>()?
            .concat();
        let Ok(svid) = x509::verify_svid(chain, &roots, now) else {
            last = "it chains to no root of an Identity Source of its trust domain".to_owned();
            continue;
        };
        if Some(svid.spiffe_id.trust_domain()) != source.trust_domain.as_deref() {
            continue;
        }
        let identifier = match crate::rules::map_spiffe(&source.map, &svid.spiffe_id) {
            Ok(identifier) => identifier,
            Err(why) => {
                last = why;
                continue;
            }
        };
        if identifier.kind() != kind || identifier.tenant().is_some() {
            last = format!(
                "its SPIFFE ID maps to `{identifier}`, not an identifier of a {} space",
                kind.as_str()
            );
            continue;
        }
        let admits = admitting(sources, &identifier)
            .iter()
            .any(|by| by.tenant == source.tenant && by.name == source.name);
        if !admits {
            last = format!(
                "the identity that covers `{identifier}` does not admit the Identity Source that \
                 maps it"
            );
            continue;
        }
        mapped.push(identifier);
    }
    match mapped.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(last),
        _ => Err("two Identity Sources map its SPIFFE ID".to_owned()),
    }
}

/// The identifier of a space of `kind` proved by `chain`, a certificate an external PKI names by
/// its own names alone, a SAN URI or a DNS name and no `permguard://` URI SAN, under `document`,
/// the published Identity Sources in force (`req1-iam-community.md` An external PKI; The
/// infrastructure's sources, Mapping): the `active` `x509` sources whose anchors and CRLs the
/// chain verifies under, each mapping one of its names by exactly one rule to an identifier of
/// `kind` whose identity, the longest that covers it, admits that source, as `/token` maps it.
/// None, or two identifiers, refuse it, naming no owner.
pub fn mapped_certificate(
    document: &PublishedDocument,
    chain: &[Vec<u8>],
    kind: permguard_core::identifier::Kind,
    now: u64,
) -> Result<Identifier, String> {
    let sources = &document.claims.identity_sources;
    let mut mapped: Vec<Identifier> = Vec::new();
    let mut last = "no Identity Source of kind `x509` that maps names is published".to_owned();
    for source in sources.iter().filter(|source| {
        source.state == "active" && source.kind == "x509" && !source.map.is_empty()
    }) {
        let anchors = source
            .anchors
            .iter()
            .map(|pem| x509::pem_certificates(pem))
            .collect::<Result<Vec<_>, _>>()?
            .concat();
        let crls = match published_crls(source) {
            Ok(crls) => crls,
            Err(why) => {
                last = why;
                continue;
            }
        };
        let Ok(named) = x509::verify_named(
            chain,
            &anchors,
            (!crls.is_empty()).then_some(crls.as_slice()),
            now,
        ) else {
            last = "it chains to no anchor of an Identity Source of kind `x509`, or a CRL \
                    revokes it"
                .to_owned();
            continue;
        };
        let subjects: Vec<(RuleForm, &str)> = named
            .uris
            .iter()
            .map(|uri| (RuleForm::Uri, uri.as_str()))
            .chain(named.dns.iter().map(|dns| (RuleForm::Dns, dns.as_str())))
            .collect();
        let identifier = match crate::rules::map(&source.map, &subjects) {
            Ok((_, identifier)) => identifier,
            Err(why) => {
                last = why;
                continue;
            }
        };
        if identifier.kind() != kind || identifier.tenant().is_some() {
            last = format!(
                "its names map to `{identifier}`, not an identifier of a {} space",
                kind.as_str()
            );
            continue;
        }
        let admits = admitting(sources, &identifier)
            .iter()
            .any(|by| by.tenant == source.tenant && by.name == source.name);
        if !admits {
            last = format!(
                "the identity that covers `{identifier}` does not admit the Identity Source that \
                 maps it"
            );
            continue;
        }
        if !mapped.contains(&identifier) {
            mapped.push(identifier);
        }
    }
    match mapped.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(last),
        _ => Err("two Identity Sources map its names to two identifiers".to_owned()),
    }
}

/// The sources the identity that applies to `identifier` admits: of the identities the document
/// names beside its sources, the longest that covers it, an exact one before a prefix of the same
/// depth, and every source published with it. A prefix without a trailing `/` is one identifier,
/// with it everything below it, segment by segment.
fn admitting<'a>(
    sources: &'a [PublishedIdentitySource],
    identifier: &Identifier,
) -> Vec<&'a PublishedIdentitySource> {
    let covering = |source: &'a PublishedIdentitySource| {
        source.identities.iter().filter_map(move |identity| {
            depth_covering(identity, identifier).map(|depth| (depth, identity.as_str(), source))
        })
    };
    let Some((depth, identity)) = sources
        .iter()
        .flat_map(covering)
        .map(|(depth, identity, _)| (depth, identity))
        .max_by_key(|(depth, identity)| (*depth, !identity.ends_with('/')))
    else {
        return Vec::new();
    };
    sources
        .iter()
        .flat_map(covering)
        .filter(|(at, named, _)| *at == depth && *named == identity)
        .map(|(_, _, source)| source)
        .collect()
}

/// How many segments `identity` names below the partition, when it covers `identifier`.
fn depth_covering(identity: &str, identifier: &Identifier) -> Option<usize> {
    if identity.ends_with('/') {
        let prefix = Prefix::parse(identity).ok()?;
        prefix.covers(identifier).then(|| prefix.segments().len())
    } else {
        let one = Identifier::parse(identity).ok()?;
        (one == *identifier).then(|| one.path().len())
    }
}

/// `proved`, when its one URI SAN is `expected`.
fn proves(proved: x509::Proved, expected: &Identifier) -> Result<x509::Proved, String> {
    if proved.identifier != *expected {
        return Err(format!(
            "it is proved as `{}`, not `{expected}`",
            proved.identifier
        ));
    }
    Ok(proved)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_authority_contract::published::{MapRule, PublishedBundle, PublishedCrl};

    use crate::authz::published;
    use crate::x509::testing::Ca;

    const AUTHORITY_PLANE: &str = "permguard://acme.com/global/eu-west-1/authority-plane";
    const CONTROL_PLANE: &str = "permguard://acme.com/global/eu-west-1/control-plane/billing";

    fn id(text: &str) -> Identifier {
        Identifier::parse(text).expect("an identifier")
    }

    fn now() -> u64 {
        permguard_core::time::unix_now()
    }

    fn source(name: &str, state: &str, ca: &Ca, identities: &[&str]) -> PublishedIdentitySource {
        PublishedIdentitySource {
            tenant: "administration".to_owned(),
            name: name.to_owned(),
            kind: "x509".to_owned(),
            state: state.to_owned(),
            anchors: vec![ca.pem()],
            crls: Vec::new(),
            trust_domain: None,
            bundle: None,
            map: Vec::new(),
            identities: identities
                .iter()
                .map(|identity| (*identity).to_owned())
                .collect(),
        }
    }

    fn document(sources: Vec<PublishedIdentitySource>, issued_at: u64) -> PublishedDocument {
        PublishedDocument {
            claims: published::document(&id(AUTHORITY_PLANE), 1, issued_at, sources)
                .expect("a document"),
            token: String::new(),
        }
    }

    /// `req1-iam-community.md` Who the server is: the Platform Plane and the Authority Plane are
    /// reached only when their credential is the identifier expected under `platform.anchor`;
    /// another identifier, a certificate of another CA, and a client-only credential are refused.
    #[test]
    fn a_server_under_the_platform_anchor_proves_the_identifier_expected() {
        let ca = Ca::new("acme credential CA", None);
        let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("an anchor"));
        let (server, _) = ca.attest_server(AUTHORITY_PLANE, &["ap.acme.com"]);
        UnderAnchor::new(Arc::clone(&anchor), id(AUTHORITY_PLANE))
            .verify(std::slice::from_ref(&server), now())
            .expect("the Authority Plane named");
        let elsewhere = UnderAnchor::new(Arc::clone(&anchor), id(CONTROL_PLANE))
            .verify(std::slice::from_ref(&server), now())
            .expect_err("another identifier");
        assert!(elsewhere.contains("not `"), "{elsewhere}");
        let other = Ca::new("another CA", None);
        let (foreign, _) = other.attest_server(AUTHORITY_PLANE, &["ap.acme.com"]);
        let refused = UnderAnchor::new(Arc::clone(&anchor), id(AUTHORITY_PLANE))
            .verify(&[foreign], now())
            .expect_err("another CA");
        assert!(refused.contains("platform.anchor"), "{refused}");
        let (client_only, _) = ca.attest(AUTHORITY_PLANE);
        assert!(
            UnderAnchor::new(anchor, id(AUTHORITY_PLANE))
                .verify(&[client_only], now())
                .is_err()
        );
        let (leaf, _) = ca.attest(CONTROL_PLANE);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, leaf)
        );
        assert!(
            PlatformAnchor::from_pem(&pem).is_err(),
            "a credential is no anchor"
        );
    }

    /// A peer is checked under the sources of the identity that is the longest to cover the
    /// identifier expected, never a shorter one's: a disabled source refuses what only it proves,
    /// and a CA admitted by one prefix vouches for no server outside it.
    #[test]
    fn a_peer_is_proved_by_the_sources_of_the_longest_identity_only() {
        let region = Ca::new("acme region CA", None);
        let carve = Ca::new("billing CA", None);
        let (billing, _) = region.attest_server(CONTROL_PLANE, &["cp.billing.acme.internal"]);
        let held = document(
            vec![source(
                "acme-ca",
                "active",
                &region,
                &["permguard://acme.com/global/eu-west-1/"],
            )],
            now(),
        );
        verify_peer(
            Some(&held),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("proved by the region's source");
        let carved = document(
            vec![
                source(
                    "acme-ca",
                    "active",
                    &region,
                    &["permguard://acme.com/global/eu-west-1/"],
                ),
                source("billing-ca", "disabled", &carve, &[CONTROL_PLANE]),
            ],
            now(),
        );
        let refused = verify_peer(
            Some(&carved),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect_err("the longest identity's one source is disabled");
        assert!(refused.contains("billing-ca"), "{refused}");
        let elsewhere = document(
            vec![source(
                "acme-ca",
                "active",
                &region,
                &["permguard://acme.com/global/us-east-1/"],
            )],
            now(),
        );
        assert!(
            verify_peer(
                Some(&elsewhere),
                std::slice::from_ref(&billing),
                &id(CONTROL_PLANE),
                now()
            )
            .is_err(),
            "a CA trusted for another prefix vouches for nothing here"
        );
        let other = "permguard://acme.com/global/eu-west-1/control-plane/payments";
        assert!(
            verify_peer(Some(&held), &[billing], &id(other), now())
                .expect_err("another identifier")
                .contains("not `"),
        );
    }

    /// `req1-iam-community.md` Who the server is: no new peer connection is accepted under a
    /// document past its `expires_at`, nor with none held; a certificate its source's CRL revokes
    /// is refused.
    #[test]
    fn no_peer_is_accepted_past_the_document_s_expiry_or_once_revoked() {
        let region = Ca::new("acme region CA", None);
        let (billing, _) = region.attest_server(CONTROL_PLANE, &[]);
        let prefixes = ["permguard://acme.com/global/eu-west-1/"];
        let stale = document(
            vec![source("acme-ca", "active", &region, &prefixes)],
            now() - 3_700,
        );
        let refused = verify_peer(
            Some(&stale),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect_err("past expires_at");
        assert!(refused.contains("no new peer connection"), "{refused}");
        assert!(
            verify_peer(
                None,
                std::slice::from_ref(&billing),
                &id(CONTROL_PLANE),
                now()
            )
            .is_err()
        );
        let mut revoking = source("acme-ca", "active", &region, &prefixes);
        revoking.crls = vec![PublishedCrl {
            url: None,
            pem: Some(region.crl_pem(&[&billing])),
        }];
        let revoked = document(vec![revoking], now());
        assert!(
            verify_peer(Some(&revoked), &[billing], &id(CONTROL_PLANE), now())
                .expect_err("revoked")
                .contains("revoked"),
        );
    }

    /// `req1-iam-community.md` Who the server is: a peer that shows an X.509-SVID is proved by its
    /// SPIFFE ID, which the source's rules map to the identifier expected, under the
    /// bundle the document holds while it is fresh; an SVID of another trust domain, one mapped
    /// elsewhere, and a bundle past `bundle.max_age` are refused.
    #[test]
    fn a_peer_with_an_svid_is_proved_by_the_mapping_of_its_spiffe_id() {
        let spire = Ca::new("acme SPIRE", None);
        let (svid, _) =
            spire.attest_server("spiffe://acme.com/eu-west-1/control-plane/billing", &["cp"]);
        let spiffe = |fresh_until: u64| PublishedIdentitySource {
            kind: "spiffe".to_owned(),
            trust_domain: Some("acme.com".to_owned()),
            bundle: Some(PublishedBundle {
                url: "https://spire.acme.com:8443".to_owned(),
                sequence: Some(42),
                fresh_until: Some(fresh_until),
            }),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/{region}/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/{kind}/{name}".to_owned(),
            }],
            ..source("acme-spire", "active", &spire, &[CONTROL_PLANE])
        };
        let held = document(vec![spiffe(now() + 3_600)], now());
        let proved = verify_peer(
            Some(&held),
            std::slice::from_ref(&svid),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("its SPIFFE ID maps to the identifier expected");
        assert_eq!(proved.identifier, id(CONTROL_PLANE));
        let (elsewhere, _) = spire.attest_server(
            "spiffe://acme.com/eu-west-1/control-plane/payments",
            &["cp"],
        );
        assert!(
            verify_peer(Some(&held), &[elsewhere], &id(CONTROL_PLANE), now())
                .expect_err("mapped elsewhere")
                .contains("maps to"),
        );
        let (evil, _) =
            spire.attest_server("spiffe://evil.com/eu-west-1/control-plane/billing", &["cp"]);
        assert!(
            verify_peer(Some(&held), &[evil], &id(CONTROL_PLANE), now())
                .expect_err("another trust domain")
                .contains("trust domain"),
        );
        let stale = document(vec![spiffe(now() - 1)], now());
        assert!(
            verify_peer(Some(&stale), &[svid], &id(CONTROL_PLANE), now())
                .expect_err("a bundle past its max_age")
                .contains("fresh"),
        );
    }

    /// SEC-030, Authority Plane and SPIFFE (One SVID per space): a space proved by an X.509-SVID
    /// takes the identifier its source's rules give its SPIFFE ID when the identity that covers it
    /// admits that source, as `/token` maps it; an identifier of another kind, one no identity
    /// admitting the source covers, and a bundle past its max_age are refused.
    #[test]
    fn sec_030_an_svid_space_takes_the_identifier_its_source_maps() {
        use permguard_core::identifier::Kind;
        let spire = Ca::new("acme SPIRE", None);
        let (svid, _) =
            spire.attest_server("spiffe://acme.com/eu-west-1/control-plane/billing", &["cp"]);
        let spiffe = |name: &str, identities: &[&str], fresh_until: u64| PublishedIdentitySource {
            kind: "spiffe".to_owned(),
            trust_domain: Some("acme.com".to_owned()),
            bundle: Some(PublishedBundle {
                url: "https://spire.acme.com:8443".to_owned(),
                sequence: Some(42),
                fresh_until: Some(fresh_until),
            }),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/{region}/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/{kind}/{name}".to_owned(),
            }],
            ..source(name, "active", &spire, identities)
        };
        let held = document(
            vec![spiffe("acme-spire", &[CONTROL_PLANE], now() + 3_600)],
            now(),
        );
        let chain = std::slice::from_ref(&svid);
        assert_eq!(
            mapped_identifier(&held, chain, Kind::ControlPlane, now()).expect("mapped"),
            id(CONTROL_PLANE)
        );
        assert!(
            mapped_identifier(&held, chain, Kind::DataPlane, now())
                .expect_err("another kind")
                .contains("not an identifier of a data-plane space")
        );
        // The infrastructure's prefix identity admits the CA and the trust domain alike (D29).
        let planes = "permguard://acme.com/global/eu-west-1/control-plane/";
        let ca = Ca::new("acme CA", None);
        let both = document(
            vec![
                source("acme-ca", "active", &ca, &[planes]),
                spiffe("acme-spire", &[planes], now() + 3_600),
            ],
            now(),
        );
        assert_eq!(
            mapped_identifier(&both, chain, Kind::ControlPlane, now()).expect("mapped"),
            id(CONTROL_PLANE)
        );
        // A longer identity that admits only the CA leaves the SVID unproved, never mapped by the
        // shorter identity's trust domain in its place.
        let carved = document(
            vec![
                source("acme-ca", "active", &ca, &[planes, CONTROL_PLANE]),
                spiffe("acme-spire", &[planes], now() + 3_600),
            ],
            now(),
        );
        assert!(
            mapped_identifier(&carved, chain, Kind::ControlPlane, now())
                .expect_err("the longest identity does not admit the trust domain")
                .contains("does not admit")
        );
        let outside = document(
            vec![spiffe(
                "acme-spire",
                &["permguard://acme.com/global/eu-west-1/data-plane/"],
                now() + 3_600,
            )],
            now(),
        );
        assert!(
            mapped_identifier(&outside, chain, Kind::ControlPlane, now())
                .expect_err("no identity admitting it covers the identifier")
                .contains("does not admit")
        );
        let stale = document(
            vec![spiffe("acme-spire", &[CONTROL_PLANE], now() - 1)],
            now(),
        );
        assert!(
            mapped_identifier(&stale, chain, Kind::ControlPlane, now())
                .expect_err("a bundle past its max_age")
                .contains("fresh")
        );
    }

    /// D29, Who the server is: a prefix identity of the infrastructure admits more than one
    /// source, so a peer under it is proved by a certificate of the CA or by an SVID of the trust
    /// domain alike; a source the identity does not admit proves nothing for it, even one that
    /// would chain the certificate.
    #[test]
    fn a_peer_is_proved_by_any_source_its_identity_admits() {
        let planes = "permguard://acme.com/global/eu-west-1/control-plane/";
        let ca = Ca::new("acme CA", None);
        let spire = Ca::new("acme SPIRE", None);
        let stranger = Ca::new("another CA", None);
        let spiffe = PublishedIdentitySource {
            kind: "spiffe".to_owned(),
            trust_domain: Some("acme.com".to_owned()),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/{region}/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/{kind}/{name}".to_owned(),
            }],
            ..source("acme-spire", "active", &spire, &[planes])
        };
        let held = document(
            vec![
                source("acme-ca", "active", &ca, &[planes]),
                spiffe,
                source("other-ca", "active", &stranger, &[]),
            ],
            now(),
        );
        let (certificate, _) = ca.attest_server(CONTROL_PLANE, &[]);
        let (svid, _) =
            spire.attest_server("spiffe://acme.com/eu-west-1/control-plane/billing", &[]);
        for (shown, chain) in [("a certificate", certificate), ("an SVID", svid)] {
            let proved = verify_peer(Some(&held), &[chain], &id(CONTROL_PLANE), now())
                .unwrap_or_else(|why| panic!("{shown}: {why}"));
            assert_eq!(proved.identifier, id(CONTROL_PLANE), "{shown}");
        }
        let (foreign, _) = stranger.attest_server(CONTROL_PLANE, &[]);
        let refused = verify_peer(Some(&held), &[foreign], &id(CONTROL_PLANE), now())
            .expect_err("a source the identity does not admit");
        assert!(refused.contains("acme-ca"), "{refused}");
        assert!(!refused.contains("other-ca"), "{refused}");
    }

    /// An external PKI (A DNS rule), Who the server is: an `x509` source with rules proves a peer
    /// by the one name a rule maps, a DNS name here, to the identifier expected; a name mapped to
    /// another identifier, and one no rule maps, are refused.
    #[test]
    fn a_peer_of_an_external_pki_is_proved_by_the_name_its_rules_map() {
        let pki = Ca::new("corp PKI", None);
        let corp = PublishedIdentitySource {
            map: vec![MapRule {
                spiffe: None,
                uri: None,
                dns: Some("{name}.cp.acme.internal".to_owned()),
                subject: None,
                permguard: "permguard://acme.com/global/eu-west-1/control-plane/{name}".to_owned(),
            }],
            ..source(
                "corp-pki",
                "active",
                &pki,
                &["permguard://acme.com/global/eu-west-1/control-plane/"],
            )
        };
        let held = document(vec![corp], now());
        let (billing, _) = pki.attest_server_dns(&["billing.cp.acme.internal"]);
        let proved = verify_peer(
            Some(&held),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("its DNS name maps to the identifier expected");
        assert_eq!(proved.identifier, id(CONTROL_PLANE));
        let (payments, _) = pki.attest_server_dns(&["payments.cp.acme.internal"]);
        assert!(
            verify_peer(Some(&held), &[payments], &id(CONTROL_PLANE), now())
                .expect_err("mapped to another identifier")
                .contains("control-plane/payments"),
        );
        let (unmapped, _) = pki.attest_server_dns(&["billing.elsewhere.example"]);
        assert!(
            verify_peer(Some(&held), &[unmapped], &id(CONTROL_PLANE), now())
                .expect_err("no rule maps it")
                .contains("no rule maps"),
        );
    }

    /// An external PKI, The infrastructure's sources (Mapping): a space proved by a certificate the
    /// PKI names by its own names alone takes the identifier its source's rules map them to when
    /// the identity that covers it admits that source, as `/token` maps it; an identifier of
    /// another kind, a name no rule maps, a chain to another CA and a revoked certificate are
    /// refused.
    #[test]
    fn a_space_of_an_external_pki_takes_the_identifier_its_names_map_to() {
        use permguard_core::identifier::Kind;
        let pki = Ca::new("corp PKI", None);
        let (revoked, _) = pki.attest_named(&[], &["revoked.dp.acme.internal"]);
        let corp = |crls: Vec<permguard_authority_contract::published::PublishedCrl>| {
            PublishedIdentitySource {
                map: vec![MapRule {
                    spiffe: None,
                    uri: None,
                    dns: Some("{name}.dp.acme.internal".to_owned()),
                    subject: None,
                    permguard: "permguard://acme.com/global/eu-west-1/data-plane/{name}".to_owned(),
                }],
                crls,
                ..source(
                    "corp-pki",
                    "active",
                    &pki,
                    &["permguard://acme.com/global/eu-west-1/data-plane/"],
                )
            }
        };
        let held = document(vec![corp(Vec::new())], now());
        let (dp, _) = pki.attest_named(&[], &["billing-dp-01.dp.acme.internal", "localhost"]);
        assert_eq!(
            mapped_certificate(&held, std::slice::from_ref(&dp), Kind::DataPlane, now())
                .expect("its DNS name maps"),
            id("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
        );
        assert!(
            mapped_certificate(&held, std::slice::from_ref(&dp), Kind::ControlPlane, now())
                .expect_err("a Data Plane's identifier")
                .contains("not an identifier of a control-plane space"),
        );
        let (unmapped, _) = pki.attest_named(&[], &["billing.elsewhere.example"]);
        assert!(
            mapped_certificate(&held, &[unmapped], Kind::DataPlane, now())
                .expect_err("no rule maps it")
                .contains("no rule maps"),
        );
        let (stranger, _) =
            Ca::new("another CA", None).attest_named(&[], &["billing-dp-01.dp.acme.internal"]);
        assert!(
            mapped_certificate(&held, &[stranger], Kind::DataPlane, now())
                .expect_err("another CA")
                .contains("chains to no anchor"),
        );
        let listing = document(
            vec![corp(vec![
                permguard_authority_contract::published::PublishedCrl {
                    url: None,
                    pem: Some(pki.crl_pem(&[revoked.as_slice()])),
                },
            ])],
            now(),
        );
        assert!(
            mapped_certificate(
                &listing,
                std::slice::from_ref(&revoked),
                Kind::DataPlane,
                now()
            )
            .is_err(),
            "revoked by its CA's CRL"
        );
        assert!(
            mapped_certificate(&listing, std::slice::from_ref(&dp), Kind::DataPlane, now()).is_ok(),
            "the CRL lists another"
        );
        let elsewhere = document(
            vec![PublishedIdentitySource {
                identities: vec!["permguard://acme.com/global/eu-west-1/control-plane/".to_owned()],
                ..corp(Vec::new())
            }],
            now(),
        );
        assert!(
            mapped_certificate(&elsewhere, &[dp], Kind::DataPlane, now())
                .expect_err("no identity admitting it covers the identifier")
                .contains("does not admit"),
        );
    }
}
