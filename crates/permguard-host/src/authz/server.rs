// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who the server is (`req1-iam-community.md` Who the server is, Platform Plane): without pins a
//! Host still checks that it reached the Plane it meant, not only a server with a valid
//! certificate.
//!
//! | Server                                         | Proved by                                                   |
//! | ---------------------------------------------- | ----------------------------------------------------------- |
//! | the Platform Plane, and each Plane it names    | its credential chained to `platform.anchor`, its one URI SAN the identifier expected ([`UnderAnchor`]) |
//! | a peer: Host to Host, Plane to Plane           | its credential from an Identity Source the identity expected admits, as `/token` would admit it: that identity the longest the published document names that covers the identifier expected, `active`, exact with the subject proved, the source `active`, under a document still in force ([`verify_peer`], [`UnderPublished`], on the Identity Sources [`AuthorityTrust::identity_sources`] holds): a SAN URI equal to the identifier expected, or a SAN URI, a DNS name or a SPIFFE ID that source's rules map to it |
//!
//! Every Host roots that trust in one setting, `platform.anchor`: the certificate of the CA under
//! which the Platform Plane and the Authority Plane prove themselves ([`PlatformAnchor`]). The
//! name the caller dialled is never what proves who answers: an address says where, never who. A
//! server shows its credential with `serverAuth` when its extended key usage is stated.
//!
//! [`AuthorityTrust::identity_sources`]: super::authority::AuthorityTrust::identity_sources

use std::path::Path;
use std::sync::Arc;

use permguard_authority_contract::published::{
    IdentityState, PublishedIdentity, PublishedIdentitySource, RuleForm, SourceKind, SourceState,
    SourceType,
};
use permguard_core::identifier::{PermguardId, PermguardIdPrefix, Tenant};
use permguard_core::platform::InfrastructureSource;
use permguard_core::tls::ServerTrust;

use super::published::PublishedDocument;
use permguard_host_core::x509;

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

    /// Its CA certificates, DER.
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.anchors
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
        expected: &PermguardId,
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
    expected: PermguardId,
}

impl UnderAnchor {
    pub fn new(anchor: Arc<PlatformAnchor>, expected: PermguardId) -> Self {
        Self { anchor, expected }
    }

    /// The identifier the server must prove.
    pub fn expected(&self) -> &PermguardId {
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
    expected: PermguardId,
}

impl std::fmt::Debug for UnderPublished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnderPublished")
            .field("expected", &self.expected.to_string())
            .finish_non_exhaustive()
    }
}

impl UnderPublished {
    pub fn new(trust: Arc<super::authority::AuthorityTrust>, expected: PermguardId) -> Self {
        Self { trust, expected }
    }
}

impl ServerTrust for UnderPublished {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        verify_peer(
            self.trust.identity_sources(now).as_ref(),
            &self.trust.infrastructure(),
            chain,
            &self.expected,
            now,
        )
        .map(|_| ())
    }
}

/// Whether `chain`, a peer server's, proves `expected` at `now` under `document`, the published
/// Identity Sources in force, as `/token` would admit it: refused with none, since no new peer
/// connection is accepted under a document past its `expires_at`; then the identity that applies
/// to `expected`, the longest that covers it, `active`, and the sources it admits that are the
/// infrastructure's, never a shorter identity's in their place; proved when one of them,
/// `active`, proves the chain: it chains to one of the source's anchors, its CRLs when the
/// document carries them, and its SAN URI is `expected`, or a SAN URI, a DNS name or a SPIFFE ID
/// the source's rules map to it, and, for an exact identity, the subject it names.
///
/// The infrastructure's sources are those `infrastructure`, the platform record the Host holds,
/// names, and `anchor`, the trust root's: none but `anchor` before a record is held (The
/// infrastructure's sources, SEC-054).
pub fn verify_peer(
    document: Option<&PublishedDocument>,
    infrastructure: &[InfrastructureSource],
    chain: &[Vec<u8>],
    expected: &PermguardId,
    now: u64,
) -> Result<x509::Proved, String> {
    let document = document
        .filter(|document| document.in_force(now))
        .ok_or_else(|| {
            "no published Identity Sources in force are held: no new peer connection is accepted"
                .to_owned()
        })?;
    let (identity, admitted) = admitting(&document.claims.identity_sources, expected)
        .ok_or_else(|| format!("no identity the Authority Plane publishes covers `{expected}`"))?;
    let admitted: Vec<&PublishedIdentitySource> = admitted
        .into_iter()
        .filter(|source| infrastructure_s(source, infrastructure))
        .collect();
    if admitted.is_empty() {
        return Err(format!(
            "the identity that covers `{expected}` admits no source the platform record held \
             names among the infrastructure's"
        ));
    }
    let mut refusals = Vec::with_capacity(admitted.len());
    for source in admitted {
        let proved = mapped_by(source, chain, Shown::Server, now).and_then(|mapped| {
            if mapped.proved.identifier != *expected {
                return Err(format!(
                    "it maps to `{}` by {}, not `{expected}`",
                    mapped.proved.identifier,
                    named(source)
                ));
            }
            admitted_by(identity, &mapped)?;
            Ok(mapped.proved)
        });
        match proved {
            Ok(proved) => return Ok(proved),
            Err(why) => refusals.push(why),
        }
    }
    Err(refusals.join("; "))
}

/// The identifier of a space of `kind` proved by `chain`, its own credential shown as `by`, an
/// X.509-SVID or a certificate an external PKI names by its own names alone, under `document`,
/// the published Identity Sources in force (`req1-iam-community.md` Authority Plane and SPIFFE,
/// One SVID per space; An external PKI; The infrastructure's sources, Mapping): the `active`
/// sources of that kind, an `x509` one with rules, that the chain verifies under, each mapping
/// one of its names by exactly one rule to an identifier of `kind` whose identity, the longest
/// that covers it, admits that source, as `/token` admits it. Only the infrastructure's sources
/// map one: those `infrastructure`, the platform record, names (SEC-054). None, or two sources
/// that would, refuse it, naming no owner.
pub fn mapped_space(
    document: &PublishedDocument,
    infrastructure: &[InfrastructureSource],
    chain: &[Vec<u8>],
    kind: permguard_core::identifier::Kind,
    by: permguard_core::platform::SourceKind,
    now: u64,
) -> Result<PermguardId, String> {
    let sources = &document.claims.identity_sources;
    let mut mapped: Vec<PermguardId> = Vec::new();
    let mut last = format!(
        "no Identity Source of kind `{}` that maps names is published",
        by.as_str()
    );
    for source in sources.iter().filter(|source| {
        source.state == SourceState::Active
            && source.kind == by
            && (by == SourceKind::Spiffe || !source.map.is_empty())
            && infrastructure_s(source, infrastructure)
    }) {
        let identifier = mapped_by(source, chain, Shown::Held, now).and_then(|proved| {
            let identifier = proved.proved.identifier.clone();
            if identifier.kind() != kind || identifier.tenant() != Tenant::Platform {
                return Err(format!(
                    "its names map to `{identifier}`, not an identifier of a {} space",
                    kind.as_str()
                ));
            }
            let admitted = admitting(sources, &identifier).filter(|(_, admitted)| {
                admitted
                    .iter()
                    .any(|by| by.tenant == source.tenant && by.name == source.name)
            });
            let Some((identity, _)) = admitted else {
                return Err(format!(
                    "the identity that covers `{identifier}` does not admit the Identity Source \
                     that maps it"
                ));
            };
            admitted_by(identity, &proved)?;
            Ok(identifier)
        });
        match identifier {
            Ok(identifier) => mapped.push(identifier),
            Err(why) => last = why,
        }
    }
    match mapped.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(last),
        _ => Err("two Identity Sources map its names".to_owned()),
    }
}

/// Whether `source` is one of the infrastructure's: `platform`'s, of type `administration`, as
/// `/token` requires (WP-11 F-3), and `anchor`, the trust root's, or one `infrastructure`, the
/// platform record held, names by its name and its kind. A source's name is unique in its tenant
/// only, so another tenant's of the same name is never one.
fn infrastructure_s(
    source: &PublishedIdentitySource,
    infrastructure: &[InfrastructureSource],
) -> bool {
    Tenant::parse(&source.tenant) == Some(Tenant::Platform)
        && source.r#type == SourceType::Administration
        && (source.name == permguard_core::platform::ANCHOR
            || infrastructure
                .iter()
                .any(|named| named.name == source.name && named.kind == source.kind))
}

/// How a chain is shown: by a peer server, whose end entity must allow server authentication
/// when it states an extended key usage, or as a space's own credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    Server,
    Held,
}

/// What one source proved of a chain: the subject its rules mapped, and the chain proved as the
/// identifier they map it to.
struct Mapped {
    subject: String,
    proved: x509::Proved,
}

/// The source, as a refusal names it.
fn named(source: &PublishedIdentitySource) -> String {
    format!("the source `{}` of {}", source.name, source.tenant)
}

/// What `source` proves of `chain`, shown as `shown`, at `now`: refused when it is not `active`;
/// an `x509` source's anchors and CRLs, its one SAN URI without rules or the one name exactly one
/// rule maps; a `spiffe` source's bundle fresh, the SVID of its trust domain, its SPIFFE ID
/// mapped by exactly one rule.
fn mapped_by(
    source: &PublishedIdentitySource,
    chain: &[Vec<u8>],
    shown: Shown,
    now: u64,
) -> Result<Mapped, String> {
    if source.state != SourceState::Active {
        return Err(format!(
            "{} is not active, and proves nothing",
            named(source)
        ));
    }
    let anchors = anchors_of(source)?;
    match source.kind {
        SourceKind::Spiffe => {
            if !bundle_fresh(source, now) {
                return Err(format!(
                    "{} holds no bundle fresh enough to prove anything",
                    named(source)
                ));
            }
            let svid = match shown {
                Shown::Server => x509::verify_svid_server(chain, &anchors, now),
                Shown::Held => x509::verify_svid(chain, &anchors, now),
            }
            .map_err(|refused| format!("it does not chain to {}: {refused}", named(source)))?;
            if Some(svid.spiffe_id.trust_domain()) != source.trust_domain.as_deref() {
                return Err(format!(
                    "its SPIFFE ID `{}` is not of the trust domain of {}",
                    svid.spiffe_id,
                    named(source)
                ));
            }
            let identifier = crate::rules::map_spiffe(&source.map, &svid.spiffe_id)
                .map_err(|why| format!("{}: {why}", named(source)))?;
            Ok(Mapped {
                subject: svid.spiffe_id.to_string(),
                proved: svid.proved(identifier),
            })
        }
        SourceKind::X509 => {
            let crls = crls_of(source)?;
            let crls = (!crls.is_empty()).then_some(crls.as_slice());
            let verified = match shown {
                Shown::Server => x509::verify_server_named(chain, &anchors, crls, now),
                Shown::Held => x509::verify_named(chain, &anchors, crls, now),
            }
            .map_err(|refused| format!("it does not chain to {}: {refused}", named(source)))?;
            // Without rules, the certificate's one SAN URI is its Permguard ID and its subject;
            // with them, the one name exactly one rule maps (An external PKI).
            let (subject, identifier) = if source.map.is_empty() {
                let [uri] = verified.uris.as_slice() else {
                    return Err(format!(
                        "{} SAN URIs and no rule of {}: it holds exactly one, its Permguard ID",
                        verified.uris.len(),
                        named(source)
                    ));
                };
                let identifier = PermguardId::parse(uri)
                    .map_err(|error| format!("its SAN URI is not an identifier: {error}"))?;
                (uri.clone(), identifier)
            } else {
                let subjects: Vec<(RuleForm, &str)> = verified
                    .uris
                    .iter()
                    .map(|uri| (RuleForm::Uri, uri.as_str()))
                    .chain(verified.dns.iter().map(|dns| (RuleForm::Dns, dns.as_str())))
                    .collect();
                let (at, identifier) = crate::rules::map(&source.map, &subjects)
                    .map_err(|why| format!("{}: {why}", named(source)))?;
                (subjects[at].1.to_owned(), identifier)
            };
            Ok(Mapped {
                subject,
                proved: verified.proved(identifier),
            })
        }
    }
}

/// Whether `identity`, the longest that covers what `mapped` proves, admits it as `/token` would:
/// `active`, and, exact, naming the subject its source mapped (SEC-053).
fn admitted_by(identity: &PublishedIdentity, mapped: &Mapped) -> Result<(), String> {
    if identity.state != IdentityState::Active {
        return Err(format!(
            "the identity `{}` that covers it is suspended",
            identity.identifier
        ));
    }
    if !identity.is_prefix() && identity.subject.as_deref() != Some(mapped.subject.as_str()) {
        return Err(format!(
            "the identity `{}` names another subject than `{}`",
            identity.identifier, mapped.subject
        ));
    }
    Ok(())
}

/// The CA certificates `source` holds in force, DER.
fn anchors_of(source: &PublishedIdentitySource) -> Result<Vec<Vec<u8>>, String> {
    Ok(source
        .anchors
        .iter()
        .map(|pem| x509::pem_certificates(pem))
        .collect::<Result<Vec<_>, _>>()?
        .concat())
}

/// Whether the bundle `source` holds from its endpoint is fresh at `now`: a fixed root always is.
fn bundle_fresh(source: &PublishedIdentitySource, now: u64) -> bool {
    source
        .bundle
        .as_ref()
        .is_none_or(|bundle| bundle.fresh_until.is_some_and(|until| now < until))
}

/// The CRLs `source`, an `x509` source the document publishes, holds, DER: one not read yet
/// refuses whatever chain it would judge.
fn crls_of(source: &PublishedIdentitySource) -> Result<Vec<Vec<u8>>, String> {
    source
        .crls
        .iter()
        .map(|crl| {
            crl.pem
                .as_deref()
                .map(x509::pem_crl)
                .unwrap_or_else(|| Err(format!("a CRL of {} is not read yet", named(source))))
        })
        .collect()
}

/// The identity that applies to `identifier` and the sources it admits: of the identities the
/// document names beside its sources, the longest that covers it, an exact one before a prefix of
/// the same depth, and every source published with it. A prefix without a trailing `/` is one
/// identifier, with it everything below it, segment by segment.
fn admitting<'a>(
    sources: &'a [PublishedIdentitySource],
    identifier: &PermguardId,
) -> Option<(&'a PublishedIdentity, Vec<&'a PublishedIdentitySource>)> {
    let covering = |source: &'a PublishedIdentitySource| {
        source.identities.iter().filter_map(move |identity| {
            depth_covering(&identity.identifier, identifier).map(|depth| (depth, identity, source))
        })
    };
    let (depth, identity, _) = sources
        .iter()
        .flat_map(covering)
        .max_by_key(|(depth, identity, _)| (*depth, !identity.is_prefix()))?;
    let admitted = sources
        .iter()
        .flat_map(covering)
        .filter(|(at, named, _)| *at == depth && named.identifier == identity.identifier)
        .map(|(_, _, source)| source)
        .collect();
    Some((identity, admitted))
}

/// How many segments `identity` names below the partition, when it covers `identifier`.
fn depth_covering(identity: &str, identifier: &PermguardId) -> Option<usize> {
    if identity.ends_with('/') {
        let prefix = PermguardIdPrefix::parse(identity).ok()?;
        prefix.covers(identifier).then(|| prefix.depth())
    } else {
        let one = PermguardId::parse(identity).ok()?;
        (one == *identifier).then(|| one.depth())
    }
}

/// `proved`, when its one URI SAN is `expected`.
fn proves(proved: x509::Proved, expected: &PermguardId) -> Result<x509::Proved, String> {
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
    use permguard_host_core::x509::testing::Ca;

    const AUTHORITY_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
    const CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    /// The infrastructure's sources of the platform record the Host holds in these tests.
    fn infrastructure() -> Vec<InfrastructureSource> {
        [
            ("acme-ca", SourceKind::X509),
            ("billing-ca", SourceKind::X509),
            ("other-ca", SourceKind::X509),
            ("corp-pki", SourceKind::X509),
            ("acme-spire", SourceKind::Spiffe),
        ]
        .into_iter()
        .map(|(name, kind)| InfrastructureSource {
            name: name.to_owned(),
            kind,
        })
        .collect()
    }

    fn id(text: &str) -> PermguardId {
        PermguardId::parse(text).expect("an identifier")
    }

    fn now() -> u64 {
        permguard_core::time::unix_now()
    }

    /// An `active` identity of `identifier`: a prefix, or an exact one whose subject is its
    /// identifier, as an `x509` source without rules proves it.
    fn admitting(identifier: &str) -> PublishedIdentity {
        PublishedIdentity {
            identifier: identifier.to_owned(),
            subject: (!identifier.ends_with('/')).then(|| identifier.to_owned()),
            state: IdentityState::Active,
        }
    }

    const BILLING_SVID: &str = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";

    /// An `active` identity of `identifier` admitting a trust domain: an exact one names the
    /// SPIFFE ID of billing's SVID.
    fn svid_admitting(identifier: &str) -> PublishedIdentity {
        PublishedIdentity {
            subject: (!identifier.ends_with('/')).then(|| BILLING_SVID.to_owned()),
            ..admitting(identifier)
        }
    }

    fn source(name: &str, state: &str, ca: &Ca, identities: &[&str]) -> PublishedIdentitySource {
        PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            tenant: "platform".to_owned(),
            name: name.to_owned(),
            kind: SourceKind::X509,
            state: serde_json::from_value(serde_json::json!(state)).expect("a state"),
            anchors: vec![ca.pem()],
            crls: Vec::new(),
            trust_domain: None,
            bundle: None,
            map: Vec::new(),
            identities: identities
                .iter()
                .map(|identity| admitting(identity))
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
        let (server, _) = ca.issue_server(AUTHORITY_PLANE, &["ap.acme.com"]);
        UnderAnchor::new(Arc::clone(&anchor), id(AUTHORITY_PLANE))
            .verify(std::slice::from_ref(&server), now())
            .expect("the Authority Plane named");
        let elsewhere = UnderAnchor::new(Arc::clone(&anchor), id(CONTROL_PLANE))
            .verify(std::slice::from_ref(&server), now())
            .expect_err("another identifier");
        assert!(elsewhere.contains("not `"), "{elsewhere}");
        let other = Ca::new("another CA", None);
        let (foreign, _) = other.issue_server(AUTHORITY_PLANE, &["ap.acme.com"]);
        let refused = UnderAnchor::new(Arc::clone(&anchor), id(AUTHORITY_PLANE))
            .verify(&[foreign], now())
            .expect_err("another CA");
        assert!(refused.contains("platform.anchor"), "{refused}");
        let (client_only, _) = ca.issue(AUTHORITY_PLANE);
        assert!(
            UnderAnchor::new(anchor, id(AUTHORITY_PLANE))
                .verify(&[client_only], now())
                .is_err()
        );
        let (leaf, _) = ca.issue(CONTROL_PLANE);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, leaf)
        );
        assert!(
            PlatformAnchor::from_pem(&pem).is_err(),
            "a credential is no anchor"
        );
        // Refused where it is configured, as an Identity Source's CA is (`x509::check_anchor`).
        assert!(
            PlatformAnchor::from_pem(&Ca::uri_constrained("acme CA", "acme.com").pem())
                .is_err_and(|why| why.contains("constrains URI names")),
        );
    }

    /// WP-20 security review 4; SEC-054 at the Host: a peer server is proved only by a source the
    /// platform record held names among the infrastructure's, or by `anchor`, the trust root's;
    /// before a record is held, by `anchor` alone; and a space's own credential maps only by one.
    #[test]
    fn a_peer_and_a_space_are_proved_only_by_the_sources_the_record_held_names() {
        let ca = Ca::new("acme region CA", None);
        let (billing, _) = ca.issue_server(CONTROL_PLANE, &["cp.billing.acme.internal"]);
        let held = document(
            vec![source("acme-ca", "active", &ca, &[CONTROL_PLANE])],
            now(),
        );
        verify_peer(
            Some(&held),
            &infrastructure(),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("acme-ca is the infrastructure's");
        for named in [
            Vec::new(),
            vec![InfrastructureSource {
                name: "acme-spire".to_owned(),
                kind: SourceKind::Spiffe,
            }],
        ] {
            let refused = verify_peer(
                Some(&held),
                &named,
                std::slice::from_ref(&billing),
                &id(CONTROL_PLANE),
                now(),
            )
            .expect_err("acme-ca is not named");
            assert_eq!(
                refused,
                format!(
                    "the identity that covers `{CONTROL_PLANE}` admits no source the platform \
                     record held names among the infrastructure's"
                )
            );
        }
        let trust_root = document(
            vec![source(
                permguard_core::platform::ANCHOR,
                "active",
                &ca,
                &[CONTROL_PLANE],
            )],
            now(),
        );
        verify_peer(
            Some(&trust_root),
            &[],
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("`anchor` before any record");
    }

    /// WP-11 F-3, SEC-054 at the Host as at `/token`: a source is the infrastructure's only when it
    /// is `platform`'s and of type `administration`, besides its name and its kind; a tenant's
    /// source, or `platform`'s of type `application`, of the name the record lists proves no peer.
    #[test]
    fn only_platform_s_administration_sources_are_the_infrastructure_s() {
        use permguard_authority_contract::published::SourceType;
        let ca = Ca::new("acme region CA", None);
        let (billing, _) = ca.issue_server(CONTROL_PLANE, &["cp.billing.acme.internal"]);
        let platform_s = source("acme-ca", "active", &ca, &[CONTROL_PLANE]);
        assert!(infrastructure_s(&platform_s, &infrastructure()));
        for (tenant, source_type) in [
            ("1048293746102938", SourceType::Application),
            ("1048293746102938", SourceType::Administration),
            ("platform", SourceType::Application),
        ] {
            for name in ["acme-ca", permguard_core::platform::ANCHOR] {
                let other = PublishedIdentitySource {
                    tenant: tenant.to_owned(),
                    r#type: source_type,
                    ..source(name, "active", &ca, &[CONTROL_PLANE])
                };
                assert!(
                    !infrastructure_s(&other, &infrastructure()),
                    "{name} of {tenant}, of type {}",
                    source_type.as_str()
                );
                let held = document(vec![other], now());
                verify_peer(
                    Some(&held),
                    &infrastructure(),
                    std::slice::from_ref(&billing),
                    &id(CONTROL_PLANE),
                    now(),
                )
                .expect_err("not the infrastructure's");
            }
        }
    }

    /// A peer is checked under the sources of the identity that is the longest to cover the
    /// identifier expected, never a shorter one's: a disabled source refuses what only it proves,
    /// and a CA admitted by one prefix vouches for no server outside it.
    #[test]
    fn a_peer_is_proved_by_the_sources_of_the_longest_identity_only() {
        let region = Ca::new("acme region CA", None);
        let carve = Ca::new("billing CA", None);
        let (billing, _) = region.issue_server(CONTROL_PLANE, &["cp.billing.acme.internal"]);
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
            &infrastructure(),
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
            &infrastructure(),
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
                &infrastructure(),
                std::slice::from_ref(&billing),
                &id(CONTROL_PLANE),
                now()
            )
            .is_err(),
            "a CA trusted for another prefix vouches for nothing here"
        );
        let other = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
        assert!(
            verify_peer(
                Some(&held),
                &infrastructure(),
                &[billing],
                &id(other),
                now()
            )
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
        let (billing, _) = region.issue_server(CONTROL_PLANE, &[]);
        let prefixes = ["permguard://acme.com/global/eu-west-1/"];
        let stale = document(
            vec![source("acme-ca", "active", &region, &prefixes)],
            now() - 3_700,
        );
        let refused = verify_peer(
            Some(&stale),
            &infrastructure(),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect_err("past expires_at");
        assert!(refused.contains("no new peer connection"), "{refused}");
        assert!(
            verify_peer(
                None,
                &infrastructure(),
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
            verify_peer(
                Some(&revoked),
                &infrastructure(),
                &[billing],
                &id(CONTROL_PLANE),
                now()
            )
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
        let (svid, _) = spire.issue_server(
            "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing",
            &["cp"],
        );
        let spiffe = |fresh_until: u64| PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            kind: SourceKind::Spiffe,
            trust_domain: Some("acme.com".to_owned()),
            bundle: Some(PublishedBundle {
                url: "https://spire.acme.com:8443".to_owned(),
                sequence: Some(42),
                fresh_until: Some(fresh_until),
            }),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
            }],
            identities: vec![svid_admitting(CONTROL_PLANE)],
            ..source("acme-spire", "active", &spire, &[])
        };
        let held = document(vec![spiffe(now() + 3_600)], now());
        let proved = verify_peer(
            Some(&held),
            &infrastructure(),
            std::slice::from_ref(&svid),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("its SPIFFE ID maps to the identifier expected");
        assert_eq!(proved.identifier, id(CONTROL_PLANE));
        let (elsewhere, _) = spire.issue_server(
            "spiffe://acme.com/global/eu-west-1/platform/control-plane/payments",
            &["cp"],
        );
        assert!(
            verify_peer(
                Some(&held),
                &infrastructure(),
                &[elsewhere],
                &id(CONTROL_PLANE),
                now()
            )
            .expect_err("mapped elsewhere")
            .contains("maps to"),
        );
        let (evil, _) = spire.issue_server(
            "spiffe://evil.com/global/eu-west-1/platform/control-plane/billing",
            &["cp"],
        );
        assert!(
            verify_peer(
                Some(&held),
                &infrastructure(),
                &[evil],
                &id(CONTROL_PLANE),
                now()
            )
            .expect_err("another trust domain")
            .contains("trust domain"),
        );
        let stale = document(vec![spiffe(now() - 1)], now());
        assert!(
            verify_peer(
                Some(&stale),
                &infrastructure(),
                &[svid],
                &id(CONTROL_PLANE),
                now()
            )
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
        let (svid, _) = spire.issue_server(
            "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing",
            &["cp"],
        );
        let spiffe = |name: &str, identities: &[&str], fresh_until: u64| PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            kind: SourceKind::Spiffe,
            trust_domain: Some("acme.com".to_owned()),
            bundle: Some(PublishedBundle {
                url: "https://spire.acme.com:8443".to_owned(),
                sequence: Some(42),
                fresh_until: Some(fresh_until),
            }),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
            }],
            identities: identities
                .iter()
                .map(|identity| svid_admitting(identity))
                .collect(),
            ..source(name, "active", &spire, &[])
        };
        let held = document(
            vec![spiffe("acme-spire", &[CONTROL_PLANE], now() + 3_600)],
            now(),
        );
        let chain = std::slice::from_ref(&svid);
        assert_eq!(
            mapped_space(
                &held,
                &infrastructure(),
                chain,
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now()
            )
            .expect("mapped"),
            id(CONTROL_PLANE)
        );
        assert!(
            mapped_space(
                &held,
                &infrastructure(),
                chain,
                Kind::DataPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now()
            )
            .expect_err("another kind")
            .contains("not an identifier of a data-plane space")
        );
        // The infrastructure's prefix identity admits the CA and the trust domain alike (D29).
        let planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
        let ca = Ca::new("acme CA", None);
        let both = document(
            vec![
                source("acme-ca", "active", &ca, &[planes]),
                spiffe("acme-spire", &[planes], now() + 3_600),
            ],
            now(),
        );
        assert_eq!(
            mapped_space(
                &both,
                &infrastructure(),
                chain,
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now()
            )
            .expect("mapped"),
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
            mapped_space(
                &carved,
                &infrastructure(),
                chain,
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now()
            )
            .expect_err("the longest identity does not admit the trust domain")
            .contains("does not admit")
        );
        let outside = document(
            vec![spiffe(
                "acme-spire",
                &["permguard://acme.com/global/eu-west-1/platform/data-plane/"],
                now() + 3_600,
            )],
            now(),
        );
        assert!(
            mapped_space(
                &outside,
                &infrastructure(),
                chain,
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now()
            )
            .expect_err("no identity admitting it covers the identifier")
            .contains("does not admit")
        );
        let stale = document(
            vec![spiffe("acme-spire", &[CONTROL_PLANE], now() - 1)],
            now(),
        );
        assert!(
            mapped_space(
                &stale,
                &infrastructure(),
                chain,
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now()
            )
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
        let planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
        let ca = Ca::new("acme CA", None);
        let spire = Ca::new("acme SPIRE", None);
        let stranger = Ca::new("another CA", None);
        let spiffe = PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            kind: SourceKind::Spiffe,
            trust_domain: Some("acme.com".to_owned()),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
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
        let (certificate, _) = ca.issue_server(CONTROL_PLANE, &[]);
        let (svid, _) = spire.issue_server(
            "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing",
            &[],
        );
        for (shown, chain) in [("a certificate", certificate), ("an SVID", svid)] {
            let proved = verify_peer(
                Some(&held),
                &infrastructure(),
                &[chain],
                &id(CONTROL_PLANE),
                now(),
            )
            .unwrap_or_else(|why| panic!("{shown}: {why}"));
            assert_eq!(proved.identifier, id(CONTROL_PLANE), "{shown}");
        }
        let (foreign, _) = stranger.issue_server(CONTROL_PLANE, &[]);
        let refused = verify_peer(
            Some(&held),
            &infrastructure(),
            &[foreign],
            &id(CONTROL_PLANE),
            now(),
        )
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
            r#type: permguard_authority_contract::published::SourceType::Administration,
            map: vec![MapRule {
                spiffe: None,
                uri: None,
                dns: Some("{name}.cp.acme.internal".to_owned()),
                subject: None,
                permguard: "permguard://acme.com/global/eu-west-1/platform/control-plane/{name}"
                    .to_owned(),
            }],
            ..source(
                "corp-pki",
                "active",
                &pki,
                &["permguard://acme.com/global/eu-west-1/platform/control-plane/"],
            )
        };
        let held = document(vec![corp], now());
        let (billing, _) = pki.issue_server_dns(&["billing.cp.acme.internal"]);
        let proved = verify_peer(
            Some(&held),
            &infrastructure(),
            std::slice::from_ref(&billing),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("its DNS name maps to the identifier expected");
        assert_eq!(proved.identifier, id(CONTROL_PLANE));
        let (payments, _) = pki.issue_server_dns(&["payments.cp.acme.internal"]);
        assert!(
            verify_peer(
                Some(&held),
                &infrastructure(),
                &[payments],
                &id(CONTROL_PLANE),
                now()
            )
            .expect_err("mapped to another identifier")
            .contains("control-plane/payments"),
        );
        let (unmapped, _) = pki.issue_server_dns(&["billing.elsewhere.example"]);
        assert!(
            verify_peer(
                Some(&held),
                &infrastructure(),
                &[unmapped],
                &id(CONTROL_PLANE),
                now()
            )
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
        let (revoked, _) = pki.issue_named(&[], &["revoked.dp.acme.internal"]);
        let corp = |crls: Vec<permguard_authority_contract::published::PublishedCrl>| {
            PublishedIdentitySource {
                r#type: permguard_authority_contract::published::SourceType::Administration,
                map: vec![MapRule {
                    spiffe: None,
                    uri: None,
                    dns: Some("{name}.dp.acme.internal".to_owned()),
                    subject: None,
                    permguard: "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}"
                        .to_owned(),
                }],
                crls,
                ..source(
                    "corp-pki",
                    "active",
                    &pki,
                    &["permguard://acme.com/global/eu-west-1/platform/data-plane/"],
                )
            }
        };
        let held = document(vec![corp(Vec::new())], now());
        let (dp, _) = pki.issue_named(&[], &["billing-dp-01.dp.acme.internal", "localhost"]);
        assert_eq!(
            mapped_space(
                &held,
                &infrastructure(),
                std::slice::from_ref(&dp),
                Kind::DataPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
            .expect("its DNS name maps"),
            id("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
        );
        assert!(
            mapped_space(
                &held,
                &infrastructure(),
                std::slice::from_ref(&dp),
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
            .expect_err("a Data Plane's identifier")
            .contains("not an identifier of a control-plane space"),
        );
        let (unmapped, _) = pki.issue_named(&[], &["billing.elsewhere.example"]);
        assert!(
            mapped_space(
                &held,
                &infrastructure(),
                &[unmapped],
                Kind::DataPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
            .expect_err("no rule maps it")
            .contains("no rule maps"),
        );
        let (stranger, _) =
            Ca::new("another CA", None).issue_named(&[], &["billing-dp-01.dp.acme.internal"]);
        assert!(
            mapped_space(
                &held,
                &infrastructure(),
                &[stranger],
                Kind::DataPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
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
            mapped_space(
                &listing,
                &infrastructure(),
                std::slice::from_ref(&revoked),
                Kind::DataPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
            .is_err(),
            "revoked by its CA's CRL"
        );
        assert!(
            mapped_space(
                &listing,
                &infrastructure(),
                std::slice::from_ref(&dp),
                Kind::DataPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
            .is_ok(),
            "the CRL lists another"
        );
        let elsewhere = document(
            vec![PublishedIdentitySource {
                r#type: permguard_authority_contract::published::SourceType::Administration,
                identities: vec![admitting(
                    "permguard://acme.com/global/eu-west-1/platform/control-plane/",
                )],
                ..corp(Vec::new())
            }],
            now(),
        );
        assert!(
            mapped_space(
                &elsewhere,
                &infrastructure(),
                &[dp],
                Kind::DataPlane,
                permguard_core::platform::SourceKind::X509,
                now()
            )
            .expect_err("no identity admitting it covers the identifier")
            .contains("does not admit"),
        );
    }

    /// WP-16 security, finding 3; Who the server is: a peer server, and a space mapping its own
    /// SVID, are proved only as `/token` would admit them: an exact identity proves only the
    /// subject it names, whatever other SPIFFE ID the source's rules map to its identifier, and a
    /// suspended identity proves nothing.
    #[test]
    fn a_peer_is_proved_only_with_the_exact_identity_s_subject_and_while_it_is_active() {
        use permguard_core::identifier::Kind;
        let spire = Ca::new("acme SPIRE", None);
        let rule = |spiffe: &str, permguard: &str| MapRule {
            spiffe: Some(spiffe.to_owned()),
            uri: None,
            dns: None,
            subject: None,
            permguard: permguard.to_owned(),
        };
        let spiffe = |identity: PublishedIdentity| PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            kind: SourceKind::Spiffe,
            trust_domain: Some("acme.com".to_owned()),
            map: vec![
                rule(
                    "spiffe://acme.com/global/{region}/platform/{kind}/{name}",
                    "permguard://acme.com/global/{region}/platform/{kind}/{name}",
                ),
                rule(
                    "spiffe://acme.com/ns/billing/sa/{name}",
                    "permguard://acme.com/global/eu-west-1/platform/control-plane/{name}",
                ),
            ],
            identities: vec![identity],
            ..source("acme-spire", "active", &spire, &[])
        };
        let held = document(vec![spiffe(svid_admitting(CONTROL_PLANE))], now());
        let (named, _) = spire.issue_server(BILLING_SVID, &["cp"]);
        let (aliased, _) = spire.issue_server("spiffe://acme.com/ns/billing/sa/billing", &["cp"]);
        verify_peer(
            Some(&held),
            &infrastructure(),
            std::slice::from_ref(&named),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect("the subject the exact identity names");
        let refused = verify_peer(
            Some(&held),
            &infrastructure(),
            std::slice::from_ref(&aliased),
            &id(CONTROL_PLANE),
            now(),
        )
        .expect_err("another SPIFFE ID mapped to the same identifier");
        assert!(refused.contains("names another subject"), "{refused}");
        let refused = mapped_space(
            &held,
            &infrastructure(),
            std::slice::from_ref(&aliased),
            Kind::ControlPlane,
            permguard_core::platform::SourceKind::Spiffe,
            now(),
        )
        .expect_err("another SPIFFE ID mapped to the same identifier");
        assert!(refused.contains("names another subject"), "{refused}");
        let suspended = document(
            vec![spiffe(PublishedIdentity {
                state: IdentityState::Suspended,
                ..svid_admitting(CONTROL_PLANE)
            })],
            now(),
        );
        for refused in [
            verify_peer(
                Some(&suspended),
                &infrastructure(),
                std::slice::from_ref(&named),
                &id(CONTROL_PLANE),
                now(),
            )
            .expect_err("a suspended identity"),
            mapped_space(
                &suspended,
                &infrastructure(),
                std::slice::from_ref(&named),
                Kind::ControlPlane,
                permguard_core::platform::SourceKind::Spiffe,
                now(),
            )
            .expect_err("a suspended identity"),
        ] {
            assert!(refused.contains("is suspended"), "{refused}");
        }
    }
}
