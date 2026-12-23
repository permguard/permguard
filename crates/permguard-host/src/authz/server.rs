// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who the server is (`req1-iam-community.md` Who the server is, Platform Plane): without pins a
//! Host still checks that it reached the Plane it meant, not only a server with a valid
//! certificate.
//!
//! | Server                                         | Proved by                                                   |
//! | ---------------------------------------------- | ----------------------------------------------------------- |
//! | the Platform Plane, and each Plane it names    | its credential chained to `platform.anchor`, its one URI SAN the identifier expected ([`UnderAnchor`]) |
//! | a peer: Host to Host, Plane to Plane           | its credential chained to the authority the Authority Plane publishes for the identifier expected, the longest prefix that covers it, `active`, under a published document still in force ([`verify_peer`], [`UnderPublished`], on the authorities [`AuthorityTrust::authorities`] holds): its one URI SAN the identifier expected, or, under a SPIFFE trust domain's authority, its SPIFFE ID mapped to it by the authority's rules |
//!
//! Every Host roots that trust in one setting, `platform.anchor`: the certificate of the authority
//! that attests the Platform Plane and the Authority Plane ([`PlatformAnchor`]). The name the
//! caller dialled is never what proves who answers: an address says where, never who. A server
//! shows its credential with `serverAuth` when its extended key usage is stated.
//!
//! [`AuthorityTrust::authorities`]: super::authority::AuthorityTrust::authorities

use std::path::Path;
use std::sync::Arc;

use permguard_authority_contract::published::PublishedIdentitySource;
use permguard_core::identifier::{Identifier, Prefix};
use permguard_core::tls::ServerTrust;

use super::published::PublishedDocument;
use crate::x509;

/// The certificates of `platform.anchor`: the authority that attests the Platform Plane and the
/// Authority Plane, every Host's one root of who answers. A CA rotates by adding its new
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

/// A peer reached under the authorities the Authority Plane publishes, as the Host holds them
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
            self.trust.authorities(now).as_ref(),
            chain,
            &self.expected,
            now,
        )
        .map(|_| ())
    }
}

/// Whether `chain`, a peer server's, proves `expected` at `now` under `document`, the published
/// authorities in force: refused with none, since no new peer connection is accepted under a
/// document past its `expires_at`; then the one authority whose prefix is the longest that covers
/// `expected`, which must be `active`, never a shorter one in its place; then the chain to one of
/// its anchors, its CRL when the document carries it, and its one URI SAN `expected`, or, for a
/// SPIFFE trust domain's authority, its SPIFFE ID mapped to `expected`.
pub fn verify_peer(
    document: Option<&PublishedDocument>,
    chain: &[Vec<u8>],
    expected: &Identifier,
    now: u64,
) -> Result<x509::Proved, String> {
    let document = document
        .filter(|document| document.in_force(now))
        .ok_or_else(|| {
            "no published authorities in force are held: no new peer connection is accepted"
                .to_owned()
        })?;
    let authority = longest(&document.authorities.identity_sources, expected).ok_or_else(|| {
        format!("no authority the Authority Plane publishes attests `{expected}`")
    })?;
    if authority.state != "active" || !matches!(authority.kind.as_str(), "x509" | "spiffe") {
        return Err(format!(
            "`{expected}` is proved by the {} `{}` source `{}` of {}, which proves nothing",
            authority.state, authority.kind, authority.name, authority.tenant
        ));
    }
    let anchors = authority
        .anchors
        .iter()
        .map(|pem| x509::pem_certificates(pem))
        .collect::<Result<Vec<_>, _>>()?
        .concat();
    if authority.kind == "spiffe" {
        return verify_svid_peer(authority, &anchors, chain, expected, now);
    }
    let crls = authority
        .crls
        .iter()
        .map(|crl| {
            crl.pem.as_deref().map(x509::pem_crl).unwrap_or_else(|| {
                Err(format!(
                    "a CRL of the source `{}` of {} is not read yet",
                    authority.name, authority.tenant
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let verified = if crls.is_empty() {
        x509::verify_server(chain, &anchors, None, now)
    } else {
        x509::verify_server_crls(chain, &anchors, &crls, now)
    };
    let proved = verified.map_err(|refused| {
        format!(
            "it does not chain to the source `{}` of {}: {refused}",
            authority.name, authority.tenant
        )
    })?;
    proves(proved, expected)
}

/// A peer that shows an X.509-SVID, under `authority`, a SPIFFE trust domain's (`req1-iam-community.md`
/// Who the server is: "a SPIFFE ID the authority's mapping turns into it"): its bundle fresh, the
/// chain to one of its roots, the SPIFFE ID of its trust domain, and the one rule that maps it
/// giving `expected`.
fn verify_svid_peer(
    authority: &PublishedIdentitySource,
    roots: &[Vec<u8>],
    chain: &[Vec<u8>],
    expected: &Identifier,
    now: u64,
) -> Result<x509::Proved, String> {
    let named = || format!("the source `{}` of {}", authority.name, authority.tenant);
    if let Some(bundle) = &authority.bundle
        && bundle.fresh_until.is_none_or(|until| now >= until)
    {
        return Err(format!(
            "{} holds no bundle fresh enough to attest anything",
            named()
        ));
    }
    let svid = x509::verify_svid_server(chain, roots, now)
        .map_err(|refused| format!("it does not chain to {}: {refused}", named()))?;
    if Some(svid.spiffe_id.trust_domain()) != authority.trust_domain.as_deref() {
        return Err(format!(
            "its SPIFFE ID `{}` is not of the trust domain of {}",
            svid.spiffe_id,
            named()
        ));
    }
    let mapped = crate::rules::map_spiffe(&authority.map, &svid.spiffe_id)?;
    if mapped != *expected {
        return Err(format!(
            "its SPIFFE ID `{}` maps to `{mapped}`, not `{expected}`",
            svid.spiffe_id
        ));
    }
    Ok(svid.proved(mapped))
}

/// The identifier of a space of `kind` attested by `chain`, an X.509-SVID, under `document`, the
/// published authorities in force (`req1-iam-community.md` Authority Plane and SPIFFE, One SVID per
/// space): the one `active` authority of the SVID's trust domain whose bundle is fresh and whose
/// roots the chain verifies under maps its SPIFFE ID, by exactly one of its rules, to an
/// identifier of `kind` it is the longest authority of, as `/token` maps it. None, or two
/// authorities that would, refuse it, naming no owner.
pub fn mapped_identifier(
    document: &PublishedDocument,
    chain: &[Vec<u8>],
    kind: permguard_core::identifier::Kind,
    now: u64,
) -> Result<Identifier, String> {
    let authorities = &document.authorities.identity_sources;
    let mut mapped = Vec::new();
    let mut last = "no authority of its trust domain is published".to_owned();
    for authority in authorities.iter().filter(|authority| {
        authority.state == "active"
            && authority.kind == "spiffe"
            && authority.trust_domain.is_some()
    }) {
        if authority
            .bundle
            .as_ref()
            .is_some_and(|bundle| bundle.fresh_until.is_none_or(|until| now >= until))
        {
            last = "the bundle of its trust domain is not fresh".to_owned();
            continue;
        }
        let roots = authority
            .anchors
            .iter()
            .map(|pem| x509::pem_certificates(pem))
            .collect::<Result<Vec<_>, _>>()?
            .concat();
        let Ok(svid) = x509::verify_svid(chain, &roots, now) else {
            last = "it chains to no root of an authority of its trust domain".to_owned();
            continue;
        };
        if Some(svid.spiffe_id.trust_domain()) != authority.trust_domain.as_deref() {
            continue;
        }
        let identifier = match crate::rules::map_spiffe(&authority.map, &svid.spiffe_id) {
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
        let longest = longest(authorities, &identifier)
            .is_some_and(|by| by.tenant == authority.tenant && by.name == authority.name);
        if !longest {
            last = format!(
                "`{identifier}` is not under the longest prefix of the authority that maps it"
            );
            continue;
        }
        mapped.push(identifier);
    }
    match mapped.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(last),
        _ => Err("two authorities map its SPIFFE ID".to_owned()),
    }
}

/// The one authority whose prefix is the longest that covers `identifier`: a prefix without a
/// trailing `/` is one identifier, with it everything below it, segment by segment.
fn longest<'a>(
    authorities: &'a [PublishedIdentitySource],
    identifier: &Identifier,
) -> Option<&'a PublishedIdentitySource> {
    authorities
        .iter()
        .filter_map(|authority| {
            authority
                .identities
                .iter()
                .filter_map(|prefix| depth_covering(prefix, identifier))
                .max()
                .map(|depth| (depth, authority))
        })
        .max_by_key(|(depth, _)| *depth)
        .map(|(_, authority)| authority)
}

/// How many segments `prefix` names below the partition, when it covers `identifier`.
fn depth_covering(prefix: &str, identifier: &Identifier) -> Option<usize> {
    if prefix.ends_with('/') {
        let prefix = Prefix::parse(prefix).ok()?;
        prefix.covers(identifier).then(|| prefix.segments().len())
    } else {
        let one = Identifier::parse(prefix).ok()?;
        (one == *identifier).then(|| one.path().len())
    }
}

/// `proved`, when its one URI SAN is `expected`.
fn proves(proved: x509::Proved, expected: &Identifier) -> Result<x509::Proved, String> {
    if proved.identifier != *expected {
        return Err(format!(
            "it is attested as `{}`, not `{expected}`",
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

    fn authority(id: &str, state: &str, ca: &Ca, prefixes: &[&str]) -> PublishedIdentitySource {
        PublishedIdentitySource {
            tenant: "administration".to_owned(),
            name: id.to_owned(),
            kind: "x509".to_owned(),
            state: state.to_owned(),
            anchors: vec![ca.pem()],
            crls: Vec::new(),
            trust_domain: None,
            bundle: None,
            map: Vec::new(),
            identities: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
        }
    }

    fn document(authorities: Vec<PublishedIdentitySource>, issued_at: u64) -> PublishedDocument {
        PublishedDocument {
            authorities: published::document(&id(AUTHORITY_PLANE), 1, issued_at, authorities)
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

    /// A peer is checked under the authority whose prefix is the longest that covers the
    /// identifier expected, never a shorter one: a disabled authority refuses what its prefixes
    /// cover, and a CA trusted for one prefix vouches for no server outside it.
    #[test]
    fn a_peer_is_proved_by_the_longest_authority_only() {
        let region = Ca::new("acme region CA", None);
        let carve = Ca::new("billing CA", None);
        let (billing, _) = region.attest_server(CONTROL_PLANE, &["cp.billing.acme.internal"]);
        let held = document(
            vec![authority(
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
        .expect("attested by the region's authority");
        let carved = document(
            vec![
                authority(
                    "acme-ca",
                    "active",
                    &region,
                    &["permguard://acme.com/global/eu-west-1/"],
                ),
                authority("billing-ca", "disabled", &carve, &[CONTROL_PLANE]),
            ],
            now(),
        );
        let refused = verify_peer(
            Some(&carved),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect_err("the longest authority is disabled");
        assert!(refused.contains("billing-ca"), "{refused}");
        let elsewhere = document(
            vec![authority(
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
    /// document past its `expires_at`, nor with none held; a certificate its authority's CRL
    /// revokes is refused.
    #[test]
    fn no_peer_is_accepted_past_the_document_s_expiry_or_once_revoked() {
        let region = Ca::new("acme region CA", None);
        let (billing, _) = region.attest_server(CONTROL_PLANE, &[]);
        let prefixes = ["permguard://acme.com/global/eu-west-1/"];
        let stale = document(
            vec![authority("acme-ca", "active", &region, &prefixes)],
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
        let mut revoking = authority("acme-ca", "active", &region, &prefixes);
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
    /// SPIFFE ID, which the authority's mapping turns into the identifier expected, under the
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
            ..authority("acme-spire", "active", &spire, &[CONTROL_PLANE])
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

    /// SEC-030, Authority Plane and SPIFFE (One SVID per space): a space attested by an X.509-SVID
    /// takes the identifier its longest authority's rules give its SPIFFE ID, as `/token` maps it;
    /// an identifier of another kind, one outside the authority's prefixes, and a bundle past its
    /// max_age are refused.
    #[test]
    fn sec_030_an_svid_space_takes_the_identifier_its_longest_authority_maps() {
        use permguard_core::identifier::Kind;
        let spire = Ca::new("acme SPIRE", None);
        let (svid, _) =
            spire.attest_server("spiffe://acme.com/eu-west-1/control-plane/billing", &["cp"]);
        let spiffe = |id: &str, prefixes: &[&str], fresh_until: u64| PublishedIdentitySource {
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
            ..authority(id, "active", &spire, prefixes)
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
                .expect_err("outside its prefixes")
                .contains("longest prefix")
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
}
