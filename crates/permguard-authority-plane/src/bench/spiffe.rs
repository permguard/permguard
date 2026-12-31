// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SPIFFE at the token endpoint, end to end on a whole Authority (`req1-iam-community.md`
//! Authority Plane and SPIFFE): an X.509-SVID verified with the bundle of its trust domain only,
//! its SPIFFE ID mapped by exactly one rule of its `spiffe` source, the bundle held never going
//! back, a bundle or a CRL the trust fetcher read stored as a change of the Identity Sources, and a
//! bundle past `bundle.max_age` stopping its own source only.

#![allow(clippy::expect_used, clippy::panic)]

use super::*;
use crate::authority::{Kept, NotKept};
use crate::fetcher::Read;
use crate::identity_sources::SourceRef;
use crate::identity_sources::settings::Material;
use crate::identity_sources::settings::pem_of;
use permguard_host_core::spiffe::Bundle;

const PAYMENTS: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01";
const PAYMENTS_CP: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
const SPIRE: &str = "platform/acme-spire";
const SPIRE_URL: &str = "https://spire.acme.com:8443";

/// The specification's rules (Why a mapping).
fn rules() -> serde_json::Value {
    serde_json::json!([
        {
            "spiffe": "spiffe://acme.com/global/{region}/platform/{kind}/{name}",
            "permguard": "permguard://acme.com/global/{region}/platform/{kind}/{name}",
        },
        {
            "spiffe": "spiffe://acme.com/ns/payments/sa/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
        },
        {
            "spiffe": "spiffe://acme.com/ns/checkout/sa/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
        },
    ])
}

/// The bundle of `roots` at `sequence`, read `age` seconds ago, as the fetcher keeps it.
fn bundle_read(roots: &[&Ca], sequence: u64, age: u64) -> Option<serde_json::Value> {
    Material {
        bundle_at: Some(now() - age),
        // In the one form the fetcher writes a root, whatever line ends the platform's PEM
        // writer uses: rcgen's are `\r\n` on Windows.
        roots: roots.iter().map(|ca| pem_of(&ca.der())).collect(),
        sequence: Some(sequence),
        refresh_hint: Some(300),
        ..Material::default()
    }
    .kept()
    .expect("kept")
}

/// `acme-spire`, as the specification registers it, holding the bundle of `roots` at `sequence`,
/// read `age` seconds ago.
fn spire(roots: &[&Ca], sequence: u64, age: u64) -> IdentitySource {
    IdentitySource {
        tenant: Tenant::Platform,
        r#type: crate::identity_sources::test_type(Tenant::Platform),
        name: "acme-spire".to_owned(),
        kind: crate::identity_sources::SPIFFE.to_owned(),
        state: SourceState::Active,
        settings: settings(serde_json::json!({
            "trust_domain": "acme.com",
            "bundle": { "url": SPIRE_URL },
            "map": rules(),
        })),
        material: bundle_read(roots, sequence, age),
    }
}

/// A token request with an X.509-SVID `ca` signed for `spiffe_id`, toward `resource`.
fn svid(ca: &Ca, spiffe_id: &str, resource: &str) -> TokenRequest {
    let (certificate, _) = ca.issue(spiffe_id);
    TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: spiffe_id.to_owned(),
        resource: Some(resource.to_owned()),
        chain: vec![certificate],
        ..TokenRequest::default()
    }
}

/// The source `key`, `<tenant>/<name>`, as the state holds it.
fn held(bench: &Bench, key: &str) -> IdentitySource {
    let (tenant, name) = key.split_once('/').expect("a key");
    bench
        .authority
        .identity_sources()
        .get(&SourceRef {
            tenant: Tenant::parse(tenant).expect("a tenant"),
            name: name.to_owned(),
        })
        .expect("read")
        .expect("held")
}

/// The bundle's sequence a source holds.
fn sequence(source: &IdentitySource) -> Option<u64> {
    Material::of(source).expect("its material").sequence
}

fn payments_entry() -> Identity {
    Identity {
        subject: Some("spiffe://acme.com/ns/payments/sa/payments-dp-01".to_owned()),
        ..identity_admitting(
            PAYMENTS,
            "acme-spire",
            &[(PAYMENTS_CP, &["data-plane-member@plane/control/*"])],
        )
    }
}

/// The partner's application, proved by an SVID of the partner's trust domain.
fn partner_entry(partner_app: &str) -> Identity {
    Identity {
        subject: Some("spiffe://partner.example/partner-app".to_owned()),
        ..identity_admitting(
            partner_app,
            "partner-spire",
            &[(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/",
                &[&format!(
                    "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                )],
            )],
        )
    }
}

/// `req1-iam-community.md` Authority Plane and SPIFFE, Example: an X.509-SVID that chains to the
/// bundle of the trust domain in its SAN gets the token of the Permguard ID its source's rule maps
/// its SPIFFE ID to, `permguard_identity_source` naming the SPIFFE ID, bound to the SVID; a SPIFFE
/// ID of another trust domain, signed outside the bundle, mapped to a person, or not `client_id`,
/// gets none.
#[test]
fn an_svid_gets_the_token_of_the_identifier_its_mapping_gives() {
    let bench = bench("spiffe-token");
    let spire_ca = Ca::new("acme SPIRE", None);
    bench.trust(&spire(&[&spire_ca], 42, 0));
    bench.seed(payments_entry());
    let asked = svid(
        &spire_ca,
        "spiffe://acme.com/ns/payments/sa/payments-dp-01",
        PAYMENTS_CP,
    );
    let token = bench.issue(&asked).expect("issued");
    assert_eq!(token["sub"], PAYMENTS);
    assert_eq!(token["aud"], PAYMENTS_CP);
    assert_eq!(
        token["permguard_identity_source"],
        serde_json::json!({
            "name": "acme-spire",
            "tenant": "platform",
            "method": "tls_client_auth",
            "subject": "spiffe://acme.com/ns/payments/sa/payments-dp-01",
        })
    );
    let x5t = {
        use base64::Engine as _;
        use sha2::Digest as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(&asked.chain[0]))
    };
    assert_eq!(token["cnf"], serde_json::json!({"x5t#S256": x5t}));
    let recorded = bench.tokens.live_tokens(0).expect("read");
    let recorded = recorded.first().expect("recorded");
    assert_eq!(
        recorded.identity_source.as_deref(),
        Some("platform/acme-spire")
    );
    assert_eq!(
        recorded.anchor.as_deref(),
        Some(permguard_host_core::x509::sha256_hex(&spire_ca.der()).as_str()),
        "the root of the bundle it chained to"
    );
    // The rule that mirrors the identifier maps the same Data Plane, and the exact identity is
    // proved by the one subject it names (D-051): another SPIFFE ID of it gets no token.
    assert!(matches!(
        bench.issue(&svid(
            &spire_ca,
            "spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01",
            PAYMENTS_CP,
        )),
        Err(TokenRefusal::InvalidClient)
    ));

    let refused = |request: &TokenRequest, why: &str| {
        assert!(
            matches!(bench.issue(request), Err(TokenRefusal::InvalidClient)),
            "{why}"
        );
    };
    refused(
        &svid(
            &spire_ca,
            "spiffe://evil.com/ns/payments/sa/payments-dp-01",
            PAYMENTS_CP,
        ),
        "no source of its trust domain",
    );
    refused(
        &svid(
            &Ca::new("evil SPIRE", None),
            "spiffe://acme.com/ns/payments/sa/payments-dp-01",
            PAYMENTS_CP,
        ),
        "signed outside the bundle of its trust domain",
    );
    refused(
        &svid(&spire_ca, "spiffe://acme.com/a/b/c/d/e", PAYMENTS_CP),
        "no rule maps it",
    );
    let mut other = asked.clone();
    other.client_id = "spiffe://acme.com/ns/payments/sa/payments-dp-02".to_owned();
    refused(&other, "the SAN is not client_id");

    // An SVID never proves a person: a rule that maps to one gives no token.
    let mut people = spire(&[&spire_ca], 42, 0);
    let mut map = rules();
    map.as_array_mut().expect("rules").push(serde_json::json!({
        "spiffe": "spiffe://acme.com/people/{name}",
        "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
    }));
    people.settings.insert("map".to_owned(), map);
    bench.trust(&people);
    bench.seed(identity(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/platform/profile/native/*"],
        )],
    ));
    refused(
        &svid(&spire_ca, "spiffe://acme.com/people/lucia", CP),
        "a person uses a certificate, never an SVID",
    );
}

/// ARCH-004: SPIFFE comes in as the X.509-SVID of the SPIFFE standards only: a JWT-SVID, a bearer,
/// is no grant the token endpoint serves (`urn:ietf:params:oauth:grant-type:jwt-bearer`), and a
/// bundle is read in the SPIFFE trust bundle format alone.
#[test]
fn arch_004_a_jwt_svid_is_never_exchanged() {
    let bench = bench("arch-004-spiffe");
    let jwt_svid = TokenRequest {
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer".to_owned(),
        client_id: "spiffe://acme.com/ns/payments/sa/payments-dp-01".to_owned(),
        ..TokenRequest::default()
    };
    assert!(matches!(
        bench.issue(&jwt_svid),
        Err(TokenRefusal::UnsupportedGrantType(_) | TokenRefusal::InvalidClient)
    ));
    assert!(
        Bundle::parse(br#"{"keys":[{"use":"jwt-svid","kty":"EC"}],"spiffe_sequence":1}"#).is_err(),
        "a bundle of JWT-SVID keys alone proves nothing"
    );
}

fn bundle(roots: &[&Ca], sequence: u64) -> Read {
    Read::Bundle(Bundle {
        roots: roots.iter().map(|ca| ca.der()).collect(),
        sequence,
        refresh_hint: Some(300),
    })
}

/// SEC-013 for bundles: a bundle with a lower `spiffe_sequence` than the one held is refused, and so
/// is another bundle at the same one; a higher one is stored as a change of the sources, recorded
/// whole and published, and a bundle without a root it had revokes the tokens whose certificate
/// chained only to that root.
#[test]
fn sec_013_a_bundle_never_goes_back_and_a_root_it_drops_revokes_its_tokens() {
    let bench = bench("sec-013-bundle");
    let (first, next) = (Ca::new("SPIRE root 1", None), Ca::new("SPIRE root 2", None));
    bench.trust(&spire(&[&first], 42, 0));
    bench.seed(payments_entry());
    let id = "spiffe://acme.com/ns/payments/sa/payments-dp-01";
    bench
        .issue(&svid(&first, id, PAYMENTS_CP))
        .expect("issued under the first root");
    let keep = |read: Read| {
        bench
            .authority
            .keep_fetched(&held(&bench, SPIRE), SPIRE_URL, read)
    };
    let revision = bench.authority.identity_sources().revision().expect("read");
    // Refused by the answer's checks, which the same answer fails again (F8).
    let back = keep(bundle(&[&first], 41)).expect_err("a lower sequence");
    assert!(
        matches!(&back, NotKept::Refused(why) if why.contains("never goes back")),
        "{back:?}"
    );
    let changed = keep(bundle(&[&next], 42)).expect_err("another bundle at the sequence held");
    assert!(
        matches!(&changed, NotKept::Refused(why) if why.contains("kept")),
        "{changed:?}"
    );
    assert_eq!(
        bench.authority.identity_sources().revision().expect("read"),
        revision,
        "nothing refused is stored"
    );
    assert_eq!(
        keep(bundle(&[&first], 42)).expect("the same bundle"),
        Kept::Unchanged
    );

    // A rotation: the new root beside the old one, then the old one dropped.
    assert_eq!(
        keep(bundle(&[&first, &next], 43)).expect("a higher sequence"),
        Kept::Stored { revoked: 0 }
    );
    assert!(bench.authority.identity_sources().revision().expect("read") > revision);
    assert_eq!(valid_tokens(&bench, PAYMENTS), 1);
    let document = bench
        .authority
        .identity_sources_document()
        .expect("published");
    let payload = document.split('.').nth(1).expect("a payload");
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
            .expect("base64"),
    )
    .expect("JSON");
    let published = claims["identity_sources"]
        .as_array()
        .expect("sources")
        .iter()
        .find(|source| source["name"] == "acme-spire")
        .expect("published")
        .clone();
    assert_eq!(published["anchors"].as_array().expect("roots").len(), 2);
    assert_eq!(published["bundle"]["sequence"], 43);
    assert_eq!(published["trust_domain"], "acme.com");
    assert_eq!(published["map"].as_array().expect("rules").len(), 3);
    assert_eq!(
        keep(bundle(&[&next], 44)).expect("the old root dropped"),
        Kept::Stored { revoked: 1 }
    );
    assert_eq!(valid_tokens(&bench, PAYMENTS), 0, "its root is gone");
    assert!(matches!(
        bench.issue(&svid(&first, id, PAYMENTS_CP)),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .issue(&svid(&next, id, PAYMENTS_CP))
        .expect("issued under the new root");
    let records = bench.recorded(
        "plane/authority",
        crate::identity_sources::actions::RECORDED,
    );
    assert!(
        records.len() >= 2,
        "each stored bundle is a security mutation"
    );
    // The record carries the source whole, the bundle read included: a replay rebuilds it.
    let after = records
        .last()
        .map(permguard_host::restore::reconcile::replay_bytes)
        .expect("the source after");
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    assert_eq!(
        registry
            .decode(crate::security::IDENTITY_SOURCES, 1, &after)
            .expect("replayed"),
        crate::security::Mutation::IdentitySource(held(&bench, SPIRE)),
        "a replay rebuilds the source and the bundle it read"
    );
    // A bundle read for a source whose endpoint changed meanwhile is of no use.
    let mut moved = held(&bench, SPIRE);
    moved.settings.insert(
        "bundle".to_owned(),
        serde_json::json!({ "url": "https://spire2.acme.com:8443" }),
    );
    assert_eq!(
        bench
            .authority
            .keep_fetched(&moved, "https://spire2.acme.com:8443", bundle(&[&next], 45))
            .expect("kept nothing"),
        Kept::Stale
    );
}

/// WP-20 final verification N2, `req1-iam-community.md` One CA, one source: a tenant's `spiffe`
/// source reading its bundle from an endpoint it controls is judged on what the fetcher reads. A
/// bundle holding `administration`'s CA, or a CA of its chain, is refused: the bundle held serves,
/// the source keeps why, naming no source of another tenant, and since when, recorded as a change
/// of it and shown by `get`, once a reason; the next bundle kept, or the one held read again,
/// clears it.
#[test]
fn a_bundle_holding_another_tenant_s_ca_is_refused_and_the_one_held_serves() {
    const PARTNER: &str = "1048293746102938/partner-spire";
    const PARTNER_URL: &str = "https://spire.partner.example:8443";
    let bench = bench("fetched-roots").with_account();
    let root = Ca::root("corp root");
    let issuing = root.intermediate("corp issuing");
    let (first, next) = (
        Ca::new("partner root 1", None),
        Ca::new("partner root 2", None),
    );
    bench.trust(&x509_source(Tenant::Platform, "corp-pki", &root));
    bench.trust(&IdentitySource {
        tenant: crate::test_account(),
        r#type: None,
        name: "partner-spire".to_owned(),
        kind: crate::identity_sources::SPIFFE.to_owned(),
        state: SourceState::Active,
        settings: settings(serde_json::json!({
            "trust_domain": "partner.example",
            "bundle": { "url": PARTNER_URL },
            "map": [{
                "spiffe": "spiffe://partner.example/{name}",
                "permguard": "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/{name}",
            }],
        })),
        material: bundle_read(&[&first], 1, 0),
    });
    let keep = |read: Read| {
        bench
            .authority
            .keep_fetched(&held(&bench, PARTNER), PARTNER_URL, read)
    };
    let refused = |source: &IdentitySource| Material::of(source).expect("its material").refused;
    // SEC-072: a refused bundle is a failed fetch of its address, kept the same way.
    let failed = |source: &IdentitySource| {
        Material::of(source)
            .expect("its material")
            .fetch_failed
            .get(PARTNER_URL)
            .map(|failed| failed.reason.clone())
    };
    let revision = || bench.authority.identity_sources().revision().expect("read");
    let one_ca = "`partner-spire`: another source already holds a root of its `bundle`: a CA \
                  certificate, a trust domain and an issuer with its audience each belong to one \
                  source of one tenant";
    let before = revision();

    assert_eq!(
        keep(bundle(&[&first, &root], 2)).expect("judged"),
        Kept::Refused(one_ca.to_owned())
    );
    let partner = held(&bench, PARTNER);
    let material = Material::of(&partner).expect("its material");
    assert_eq!(
        material.roots,
        [pem_of(&first.der())],
        "the bundle held serves, never the refused one"
    );
    assert_eq!(material.sequence, Some(1));
    let marked = refused(&partner).expect("why is kept on the source");
    assert_eq!(marked.reason, one_ca);
    assert_eq!(
        failed(&partner).as_deref(),
        Some(one_ca),
        "and as a failed fetch"
    );
    assert!(revision() > before, "the refusal is a change of the source");
    let got = bench
        .authority
        .get_identity_source(&operator(), "1048293746102938", "partner-spire")
        .expect("read");
    assert_eq!(
        got.refused_material
            .map(|refused| (refused.at, refused.reason)),
        Some((marked.at, marked.reason.clone()))
    );
    // Recorded whole in the tenant's trail, as every change of a source.
    let after = bench
        .recorded(
            "plane/authority/tenant/1048293746102938",
            crate::identity_sources::actions::RECORDED,
        )
        .last()
        .map(permguard_host::restore::reconcile::replay_bytes)
        .expect("the source after");
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    assert_eq!(
        registry
            .decode(crate::security::IDENTITY_SOURCES, 1, &after)
            .expect("replayed"),
        crate::security::Mutation::IdentitySource(partner.clone()),
        "the record carries the refusal"
    );

    // The same refusal again changes nothing: one record a reason.
    let marked_at = revision();
    assert_eq!(
        keep(bundle(&[&first, &root], 3)).expect("judged"),
        Kept::Refused(one_ca.to_owned())
    );
    assert_eq!(revision(), marked_at);
    // A CA its chain shares with administration's is refused the same way, for its own reason.
    let chain = "`partner-spire`: another source holds a CA that issued, or was issued by, a root \
                 of its `bundle`: the CAs of one chain belong to the sources of one tenant";
    assert_eq!(
        keep(bundle(&[&issuing], 3)).expect("judged"),
        Kept::Refused(chain.to_owned())
    );
    assert_eq!(
        refused(&held(&bench, PARTNER)).map(|refused| refused.reason),
        Some(chain.to_owned())
    );
    assert_eq!(failed(&held(&bench, PARTNER)).as_deref(), Some(chain));
    for refusal in [one_ca, chain] {
        assert!(
            !refusal.contains("platform") && !refusal.contains("corp-pki"),
            "{refusal}"
        );
    }

    // The bundle held, read again, is what the endpoint serves: nothing is refused any more.
    assert_eq!(
        keep(bundle(&[&first], 1)).expect("the bundle held"),
        Kept::Stored { revoked: 0 }
    );
    assert_eq!(refused(&held(&bench, PARTNER)), None);
    assert_eq!(failed(&held(&bench, PARTNER)), None);
    // A refused bundle, then a good one kept: the refusal is gone with it.
    assert!(matches!(
        keep(bundle(&[&root], 4)).expect("judged"),
        Kept::Refused(_)
    ));
    assert_eq!(
        keep(bundle(&[&first, &next], 4)).expect("a good bundle"),
        Kept::Stored { revoked: 0 }
    );
    let partner = held(&bench, PARTNER);
    assert_eq!(refused(&partner), None);
    assert_eq!(failed(&partner), None);
    assert_eq!(
        Material::of(&partner).expect("its material").roots,
        [pem_of(&first.der()), pem_of(&next.der())]
    );
    assert_eq!(
        bench
            .authority
            .get_identity_source(&operator(), "1048293746102938", "partner-spire")
            .expect("read")
            .refused_material,
        None
    );
}

/// SEC-013 for CRLs, `req1-iam-community.md` An external PKI (The CRLs, Fresh, or closed): a CRL
/// the fetcher read is stored only when it is not issued before the one held from the same `url`,
/// nor another at the same time; with a CRL to read, a chain through a CA whose CRL the source does
/// not hold proves nothing; a CRL that revokes a certificate revokes its tokens and denies its key.
/// WP-16 security, finding 1: a CRL nothing the source holds signed, another CA's, is never kept.
#[test]
fn sec_013_a_crl_never_goes_back_and_revokes_what_it_lists() {
    let bench = bench("sec-013-crl");
    let url = "https://pki.acme.com/acme-ca.crl";
    let mut fetched = x509_source(Tenant::Platform, "acme-ca", &bench.ca);
    fetched
        .settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": url }]));
    bench.trust(&fetched);
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
        "a CRL not read yet: no token under it"
    );
    let crl = |ca: &Ca, revoked: &[&[u8]], issued: i32| {
        Read::Crl(
            permguard_host_core::x509::pem_crl(&ca.crl_pem_between(revoked, issued, 9999))
                .expect("a CRL"),
        )
    };
    let key = "platform/acme-ca";
    let keep = |read: Read| bench.authority.keep_fetched(&held(&bench, key), url, read);
    assert!(matches!(
        keep(crl(&Ca::new("another CA", None), &[], 2020)).expect_err("another CA's CRL"),
        NotKept::Refused(why) if why.contains("signed by no anchor of its source")
    ));
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
        "no CRL of the CA its chain ends at"
    );
    // An ECDSA signature differs at every signing: the same CRL is these bytes, read again.
    let first = crl(&bench.ca, &[], 2021);
    assert_eq!(
        keep(first.clone()).expect("read"),
        Kept::Stored { revoked: 0 }
    );
    bench.issue(&asked).expect("issued under the CRL read");
    assert!(matches!(
        keep(crl(&bench.ca, &[], 2020)).expect_err("an older CRL"),
        NotKept::Refused(why) if why.contains("never goes back")
    ));
    assert!(matches!(
        keep(crl(&bench.ca, &[&asked.chain[0]], 2021))
            .expect_err("another CRL issued at the same time"),
        NotKept::Refused(why) if why.contains("kept")
    ));
    assert_eq!(keep(first).expect("the same CRL"), Kept::Unchanged);
    assert_eq!(
        keep(crl(&bench.ca, &[&asked.chain[0]], 2022)).expect("a newer CRL"),
        Kept::Stored { revoked: 1 }
    );
    assert_eq!(valid_tokens(&bench, DP), 0, "the certificate it lists");
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// SEC-034, the source's side: a bundle past `bundle.max_age` stops its own source only; the
/// sources of other trust domains go on issuing, and a fresh read brings it back.
#[test]
fn sec_034_a_bundle_past_its_max_age_stops_only_its_own_source() {
    let bench = bench("sec-034-max-age");
    let (acme, partner) = (Ca::new("acme SPIRE", None), Ca::new("partner SPIRE", None));
    bench.trust(&spire(&[&acme], 42, 0));
    let partner_app = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/partner-app";
    let partner_url = "https://spire.partner.example:8443";
    let stale = IdentitySource {
        name: "partner-spire".to_owned(),
        settings: settings(serde_json::json!({
            "trust_domain": "partner.example",
            "bundle": { "url": partner_url, "max_age": 60 },
            "map": [{
                "spiffe": "spiffe://partner.example/{name}",
                "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
            }],
        })),
        material: bundle_read(&[&partner], 7, 61),
        ..spire(&[&partner], 7, 61)
    };
    bench.trust(&stale);
    bench.seed(payments_entry());
    bench.seed(partner_entry(partner_app));
    let partner_asked = svid(&partner, "spiffe://partner.example/partner-app", PAYMENTS);
    assert!(
        matches!(
            bench.issue(&partner_asked),
            Err(TokenRefusal::InvalidClient)
        ),
        "its bundle is past its max_age"
    );
    bench
        .issue(&svid(
            &acme,
            "spiffe://acme.com/ns/payments/sa/payments-dp-01",
            PAYMENTS_CP,
        ))
        .expect("another trust domain goes on");
    bench
        .authority
        .keep_fetched(
            &held(&bench, "platform/partner-spire"),
            partner_url,
            Read::Bundle(Bundle {
                roots: vec![partner.der()],
                sequence: 7,
                refresh_hint: None,
            }),
        )
        .expect("read again");
    bench
        .issue(&partner_asked)
        .expect("a fresh bundle proves again");
}

/// SEC-032 and Register the CA as an Identity Source (Revocation: "a rule that maps a subject
/// elsewhere"), through the API: a fixed root or an endpoint with its first bundle; a trust domain
/// one source of a tenant; each token keeps the SPIFFE ID it was issued for, so a change of its
/// rules revokes only the tokens whose SPIFFE ID no longer maps to their `sub`, and what the
/// fetcher read is kept across a change of anything else.
#[test]
fn sec_032_a_change_of_rules_revokes_only_the_tokens_whose_spiffe_id_maps_elsewhere() {
    let bench = bench("spiffe-api");
    let spire_ca = Ca::new("acme SPIRE root", None);
    bench.seed(payments_entry());
    let fixed = |name: &str, map: serde_json::Value| {
        write(source_body(
            name,
            "spiffe",
            serde_json::json!({
                "trust_domain": "acme.com",
                "anchor": { "pem": spire_ca.pem() },
                "map": map,
            }),
        ))
    };
    let rule = |at: usize| rules()[at].clone();
    bench
        .authority
        .create_identity_source(&operator(), "platform", fixed("acme-spire", rules()))
        .expect("a fixed root");
    // Two SPIFFE IDs one identifier: the Kubernetes-style one by the second rule, the mirrored one
    // by the first; the exact identity is proved by the one it names (D-051).
    let by_namespace = "spiffe://acme.com/ns/payments/sa/payments-dp-01";
    let mirrored = "spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01";
    bench
        .issue(&svid(&spire_ca, by_namespace, PAYMENTS_CP))
        .expect("issued under the fixed root");
    assert!(matches!(
        bench.issue(&svid(&spire_ca, mirrored, PAYMENTS_CP)),
        Err(TokenRefusal::InvalidClient)
    ));
    assert_eq!(valid_tokens(&bench, PAYMENTS), 1);
    let issued_for = |id: &str| {
        bench
            .tokens
            .live_tokens(0)
            .expect("the tokens read")
            .into_iter()
            .filter(|token| {
                token
                    .source_subject
                    .as_ref()
                    .is_some_and(|subject| subject.value == id)
            })
            .map(|token| token.status)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        issued_for(by_namespace),
        vec![status::VALID],
        "it keeps its SPIFFE ID"
    );
    let twice = bench
        .authority
        .create_identity_source(&operator(), "platform", fixed("other-spire", rules()))
        .expect_err("the trust domain is a source of the tenant already");
    assert!(format!("{twice:?}").contains("trust domain"), "{twice:?}");
    // The second rule goes: the Kubernetes-style ID maps nowhere now, the mirrored one as before.
    let answer = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-spire",
            fixed("acme-spire", serde_json::json!([rule(0), rule(2)])),
        )
        .expect("its rules changed");
    assert_eq!(
        answer.answer.tokens_revoked, 1,
        "only the token whose SPIFFE ID no longer maps to its sub"
    );
    assert_eq!(issued_for(by_namespace), vec![status::INVALID]);
    assert!(issued_for(mirrored).is_empty(), "never issued");
    // A rule that maps the mirrored ID elsewhere revokes its token too.
    let elsewhere = serde_json::json!({
        "spiffe": "spiffe://acme.com/global/{region}/platform/{kind}/{name}",
        "permguard": "permguard://acme.com/global/{region}/platform/identity-pool/default/application/{name}",
    });
    let answer = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-spire",
            fixed("acme-spire", serde_json::json!([elsewhere, rule(2)])),
        )
        .expect("its rules changed again");
    assert_eq!(
        answer.answer.tokens_revoked, 0,
        "none left to map elsewhere"
    );
    assert_eq!(valid_tokens(&bench, PAYMENTS), 0);
    let exported = bench
        .authority
        .export_identity_sources(&operator(), "platform", Some("administration"))
        .expect("exported");
    let spire = exported
        .identity_sources
        .iter()
        .find(|source| source.name == "acme-spire")
        .expect("exported");
    assert_eq!(spire.settings["trust_domain"], "acme.com");
    assert_eq!(spire.settings["map"].as_array().map(Vec::len), Some(2));

    // An endpoint that shows an SVID needs its first bundle.
    let endpoint = |initial: Option<String>| {
        let mut bundle = serde_json::json!({
            "url": SPIRE_URL,
            "profile": "https_spiffe",
            "endpoint_spiffe_id": "spiffe://acme.com/spire/server",
            "max_age": 3_600,
        });
        if let Some(initial) = initial {
            bundle["initial"] = serde_json::json!(initial);
        }
        write(source_body(
            "acme-spire",
            "spiffe",
            serde_json::json!({ "trust_domain": "acme.com", "bundle": bundle, "map": rules() }),
        ))
    };
    let refused = bench
        .authority
        .update_identity_source(&operator(), "platform", "acme-spire", endpoint(None))
        .expect_err("no first bundle");
    assert!(format!("{refused:?}").contains("initial"), "{refused:?}");
    let answer = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-spire",
            endpoint(Some(permguard_host_core::spiffe::testing::bundle_json(
                &[spire_ca.der()],
                3,
                300,
            ))),
        )
        .expect("with its first bundle");
    assert!(
        answer.identity_source.settings["bundle"]
            .get("initial")
            .is_none(),
        "the first bundle is read, never answered"
    );
    let kept = held(&bench, SPIRE);
    assert_eq!(sequence(&kept), Some(3));
    // Set again with no first bundle and another `max_age`: what is held from the same endpoint
    // is kept.
    let mut again = endpoint(None);
    again.identity_source.settings["bundle"]["max_age"] = serde_json::json!(7_200);
    bench
        .authority
        .update_identity_source(&operator(), "platform", "acme-spire", again)
        .expect("the same endpoint, another max_age");
    assert_eq!(
        sequence(&held(&bench, SPIRE)),
        Some(3),
        "the bundle read is kept"
    );
    assert_eq!(
        crate::authority::merged(
            &kept,
            SPIRE_URL,
            &Read::Bundle(Bundle {
                roots: vec![spire_ca.der()],
                sequence: 2,
                refresh_hint: None,
            }),
            now()
        )
        .expect_err("below the first bundle"),
        "the bundle's spiffe_sequence 2 is below the one held, 3: a bundle never goes back"
    );
    let mut again = endpoint(None);
    again
        .identity_source
        .settings
        .insert("map".to_owned(), serde_json::json!([rule(0), rule(1)]));
    bench
        .authority
        .update_identity_source(&operator(), "platform", "acme-spire", again)
        .expect("its rules changed");
    assert_eq!(
        sequence(&held(&bench, SPIRE)),
        Some(3),
        "the material held from the same endpoint is kept"
    );
}

/// The bench's Authority, shared with the fetcher's loop.
#[derive(Clone)]
struct Shared(Arc<Bench>);

impl AsRef<Authority> for Shared {
    fn as_ref(&self) -> &Authority {
        &self.0.authority
    }
}

/// SEC-034 end to end: the fetcher's loop reads each source's bundle through the network it is
/// given; an endpoint that fails touches its own source only, whose last good bundle serves until
/// its `max_age`, while another source's new bundle is stored and proves.
#[test]
fn sec_034_a_failing_endpoint_stops_only_its_own_source() {
    use crate::fetcher::tests::Answers;
    use crate::fetcher::{Failure, Refused};

    let bench = Arc::new(bench("sec-034-fetch"));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let (acme_old, acme_new, partner) = (
            Ca::new("acme SPIRE, old", None),
            Ca::new("acme SPIRE, new", None),
            Ca::new("partner SPIRE", None),
        );
        let mut acme = spire(&[&acme_old], 42, 400);
        acme.settings.insert(
            "bundle".to_owned(),
            serde_json::json!({ "url": "https://spire.acme.com/bundle" }),
        );
        let partner_app = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/partner-app";
        let other = IdentitySource {
            name: "partner-spire".to_owned(),
            settings: settings(serde_json::json!({
                "trust_domain": "partner.example",
                "bundle": { "url": "https://spire.partner.example/bundle" },
                "map": [{
                    "spiffe": "spiffe://partner.example/{name}",
                    "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
                }],
            })),
            ..spire(&[&partner], 7, 400)
        };
        bench.trust(&acme);
        bench.trust(&other);
        bench.seed(payments_entry());
        bench.seed(partner_entry(partner_app));
        let mut answers = Answers::default();
        answers.0.insert(
            "https://spire.acme.com/bundle".to_owned(),
            Ok(permguard_host_core::spiffe::testing::bundle_json(
                &[acme_old.der(), acme_new.der()],
                43,
                300,
            )
            .into_bytes()),
        );
        answers.0.insert(
            "https://spire.partner.example/bundle".to_owned(),
            Err(Refused::new(
                "https://spire.partner.example/bundle",
                Failure::Status {
                    status: "500 Internal Server Error".to_owned(),
                    redirect: false,
                },
            )),
        );
        let looping = tokio::spawn(crate::fetcher::run(
            Shared(Arc::clone(&bench)),
            Arc::new(answers) as Arc<dyn crate::fetcher::Fetch>,
            permguard_core::Metrics::none(),
        ));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while sequence(&held(&bench, SPIRE)) != Some(43) {
            assert!(
                std::time::Instant::now() < deadline,
                "the bundle was never read"
            );
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        looping.abort();
        bench
            .issue(&svid(
                &acme_new,
                "spiffe://acme.com/ns/payments/sa/payments-dp-01",
                PAYMENTS_CP,
            ))
            .expect("the new root, read from the endpoint, proves");
        assert_eq!(
            sequence(&held(&bench, "platform/partner-spire")),
            Some(7),
            "the failing endpoint's source keeps its last good bundle"
        );
        bench
            .issue(&svid(
                &partner,
                "spiffe://partner.example/partner-app",
                PAYMENTS,
            ))
            .expect("which serves until its max_age");
    });
}

/// WP-16 security, finding 9; SEC-054 at `/token`: a Host or a Plane is proved only by a source
/// the platform record in force names, whenever its identity was written, so a source the
/// platform's configuration drops proves none of the infrastructure from the next token on.
#[test]
fn a_host_or_a_plane_is_proved_only_by_a_source_the_record_in_force_names() {
    use permguard_core::platform::SourceKind::{Spiffe, X509};
    let mut bench = bench("sec-054-at-token");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    bench
        .authority
        .read_platform(Arc::new(permguard_host::platform::HeldPlatform::in_memory(
            identifier("permguard://acme.com/global/eu-west-1/platform/platform-plane"),
        )));
    let unheld = bench.issue(&asked).expect_err("no record held yet");
    assert!(
        matches!(&unheld, TokenRefusal::Unavailable(reason)
            if reason == "the Authority Plane holds no platform record yet: only `anchor` proves \
                          the trust root, and no source proves another Host or Plane yet: retry \
                          once the platform record is written"),
        "{unheld:?}"
    );
    bench
        .authority
        .read_platform(record_naming(&[("acme-ca", X509), ("acme-spire", Spiffe)]));
    bench
        .issue(&asked)
        .expect("acme-ca is among the infrastructure's sources");
    bench
        .authority
        .read_platform(record_naming(&[("acme-spire", Spiffe)]));
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
        "acme-ca dropped from infrastructure.sources"
    );
}

/// WP-20 security review 1; SEC-046, SEC-054; `req1-iam-community.md` One CA, one source: a tenant
/// never registers the trust domain the infrastructure's SVIDs come from, refused `conflict`
/// naming the setting and nothing of `administration`'s source. A tenant's source of it that the
/// state holds anyway neither takes a Host's SVID nor refuses it: `administration`'s source alone
/// speaks for an identifier outside every tenant. And an SVID two sources map to two Permguard
/// IDs, `client_id` its SPIFFE ID naming neither, is refused, never given to one of them.
#[test]
fn a_tenant_s_source_never_takes_nor_blocks_the_infrastructure_s_svids() {
    let bench = bench("spiffe-tenant-taken").with_account();
    let spire_ca = Ca::new("acme SPIRE", None);
    bench.trust(&spire(&[&spire_ca], 42, 0));
    bench.seed(payments_entry());
    let workloads =
        "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/";
    let tenant_rules = serde_json::json!([
        {
            "spiffe": "spiffe://acme.com/ns/payments/sa/{name}",
            "permguard": format!("{workloads}{{name}}"),
        },
        {
            "spiffe": "spiffe://acme.com/ns/shop/sa/{name}",
            "permguard": format!("{workloads}{{name}}"),
        },
    ]);
    let tenant_settings = serde_json::json!({
        "trust_domain": "acme.com",
        "anchor": { "pem": spire_ca.pem() },
        "map": tenant_rules,
    });
    let refused = bench
        .authority
        .create_identity_source(
            &operator(),
            "1048293746102938",
            write(account_body(
                "their-spire",
                "spiffe",
                tenant_settings.clone(),
            )),
        )
        .expect_err("the infrastructure's trust domain");
    let Refusal::Api(error) = refused else {
        panic!("a conflict, not {refused:?}");
    };
    assert_eq!(error.code(), codes::common::CONFLICT);
    assert_eq!(
        error.message(),
        "`their-spire`: another source already holds its `trust_domain`: a CA certificate, a trust \
         domain and an issuer with its audience each belong to one source of one tenant"
    );

    // Held anyway, and admitted by the tenant's workloads.
    let theirs = IdentitySource {
        tenant: crate::test_account(),
        r#type: None,
        name: "their-spire".to_owned(),
        kind: crate::identity_sources::SPIFFE.to_owned(),
        state: SourceState::Active,
        settings: settings(tenant_settings),
        material: None,
    };
    bench.trust(&theirs);
    let mut taking = identity_admitting(
        workloads,
        "unused",
        &[(
            PAYMENTS_CP,
            &["ledger-reader@plane/control/tenant/1048293746102938/profile/native/*"],
        )],
    );
    taking.sources = vec![theirs.reference()];
    bench.seed(taking);
    let token = bench
        .issue(&svid(
            &spire_ca,
            "spiffe://acme.com/ns/payments/sa/payments-dp-01",
            PAYMENTS_CP,
        ))
        .expect("the Host's own identity");
    assert_eq!(token["sub"], PAYMENTS);
    assert_eq!(token["permguard_identity_source"]["name"], "acme-spire");
    assert_eq!(
        bench
            .issue(&svid(
                &spire_ca,
                "spiffe://acme.com/ns/shop/sa/cart",
                PAYMENTS_CP
            ))
            .expect("the tenant's workload, which one source maps")["sub"],
        format!("{workloads}cart")
    );

    // `administration`'s source maps the same SVID into its own tenant: two Permguard IDs.
    let mut both = spire(&[&spire_ca], 42, 0);
    let mut map = rules();
    map.as_array_mut().expect("rules").push(serde_json::json!({
        "spiffe": "spiffe://acme.com/ns/shop/sa/{name}",
        "permguard": format!("{POOL}/workload/{{name}}"),
    }));
    both.settings.insert("map".to_owned(), map);
    bench.trust(&both);
    assert!(matches!(
        bench.issue(&svid(
            &spire_ca,
            "spiffe://acme.com/ns/shop/sa/cart",
            PAYMENTS_CP
        )),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// WP-16 security, finding 8; SEC-050 at `/token`: an SVID never proves the trust root, the
/// Platform Plane or the Authority Plane, whatever identity admits its trust domain and however it
/// was written; the same trust domain proves a Control Plane.
#[test]
fn an_svid_never_proves_the_trust_root_at_token() {
    let bench = bench("sec-050-at-token");
    let roots = Ca::new("acme SPIRE", None);
    let mut source = spire(&[&roots], 42, 0);
    source.settings.insert(
        "map".to_owned(),
        serde_json::json!([
            {
                "spiffe": "spiffe://acme.com/global/{region}/platform/authority-plane",
                "permguard": "permguard://acme.com/global/{region}/platform/authority-plane",
            },
            {
                "spiffe": "spiffe://acme.com/global/{region}/platform/{kind}/{name}",
                "permguard": "permguard://acme.com/global/{region}/platform/{kind}/{name}",
            },
        ]),
    );
    bench.trust(&source);
    let svid_of = "spiffe://acme.com/global/eu-west-1/platform/authority-plane";
    bench.seed(Identity {
        subject: Some(svid_of.to_owned()),
        ..identity_admitting(
            AP,
            "acme-spire",
            &[(CP, &["membership.read@plane/control/*"])],
        )
    });
    assert!(
        matches!(
            bench.issue(&svid(&roots, svid_of, CP)),
            Err(TokenRefusal::InvalidClient)
        ),
        "an SVID never proves the Authority Plane"
    );
    let control = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
    bench.seed(Identity {
        subject: Some(control.to_owned()),
        ..identity_admitting(CP, "acme-spire", &[(DP, &["membership.read@plane/data/*"])])
    });
    bench
        .issue(&svid(&roots, control, DP))
        .expect("the same trust domain proves a Control Plane");
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): these security tests again,
/// unchanged, with the bench's state on `postgresql-s3`.
mod sec_042_on_postgresql {
    #[test]
    fn arch_004_a_jwt_svid_is_never_exchanged_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_004_a_jwt_svid_is_never_exchanged_on_postgresql",
            super::arch_004_a_jwt_svid_is_never_exchanged,
        );
    }

    #[test]
    fn sec_013_a_bundle_never_goes_back_and_a_root_it_drops_revokes_its_tokens_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_013_a_bundle_never_goes_back_and_a_root_it_drops_revokes_its_tokens_on_postgresql",
            super::sec_013_a_bundle_never_goes_back_and_a_root_it_drops_revokes_its_tokens,
        );
    }

    #[test]
    fn a_bundle_holding_another_tenant_s_ca_is_refused_and_the_one_held_serves_on_postgresql() {
        crate::bench::on_postgresql(
            "a_bundle_holding_another_tenant_s_ca_is_refused_and_the_one_held_serves_on_postgresql",
            super::a_bundle_holding_another_tenant_s_ca_is_refused_and_the_one_held_serves,
        );
    }

    #[test]
    fn sec_013_a_crl_never_goes_back_and_revokes_what_it_lists_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_013_a_crl_never_goes_back_and_revokes_what_it_lists_on_postgresql",
            super::sec_013_a_crl_never_goes_back_and_revokes_what_it_lists,
        );
    }

    #[test]
    fn sec_034_a_bundle_past_its_max_age_stops_only_its_own_source_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_034_a_bundle_past_its_max_age_stops_only_its_own_source_on_postgresql",
            super::sec_034_a_bundle_past_its_max_age_stops_only_its_own_source,
        );
    }

    #[test]
    fn sec_032_a_change_of_rules_revokes_only_the_tokens_whose_spiffe_id_maps_elsewhere_on_postgresql()
     {
        crate::bench::on_postgresql(
            "sec_032_a_change_of_rules_revokes_only_the_tokens_whose_spiffe_id_maps_elsewhere_on_postgresql",
            super::sec_032_a_change_of_rules_revokes_only_the_tokens_whose_spiffe_id_maps_elsewhere,
        );
    }

    #[test]
    fn sec_034_a_failing_endpoint_stops_only_its_own_source_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_034_a_failing_endpoint_stops_only_its_own_source_on_postgresql",
            super::sec_034_a_failing_endpoint_stops_only_its_own_source,
        );
    }
}
