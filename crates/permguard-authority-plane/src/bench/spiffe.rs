// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SPIFFE at the token endpoint, end to end on a whole Authority (`req1-iam-community.md`
//! Authority Plane and SPIFFE): an X.509-SVID verified with the bundle of its trust domain only,
//! its SPIFFE ID mapped by exactly one rule inside the authority's prefixes, the bundle held never
//! going back, a bundle or a CRL the trust fetcher read stored as a change of the authorities, and
//! a bundle past `bundle.max_age` stopping its own authority only.

#![allow(clippy::expect_used, clippy::panic)]

use super::*;
use crate::authorities::{BundleEndpoint, Crl, Fetched, Profile, SPIFFE, Spiffe};
use crate::authority::{BundleBody, Kept, SetAuthority};
use crate::fetcher::Read;
use permguard_authority_contract::published::MapRule;
use permguard_host::spiffe::Bundle;

const PAYMENTS: &str = "permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01";
const CHECKOUT: &str = "permguard://acme.com/global/eu-west-1/application/checkout";
const PAYMENTS_CP: &str = "permguard://acme.com/global/eu-west-1/control-plane/payments";
const SPIRE: &str = "platform/acme-spire";

/// The specification's rules (Why a mapping).
fn rules() -> Vec<MapRule> {
    [
        (
            "spiffe://acme.com/{region}/{kind}/{name}",
            "permguard://acme.com/global/{region}/{kind}/{name}",
        ),
        (
            "spiffe://acme.com/ns/payments/sa/{name}",
            "permguard://acme.com/global/eu-west-1/data-plane/{name}",
        ),
        (
            "spiffe://acme.com/ns/checkout/sa/{name}",
            "permguard://acme.com/global/eu-west-1/application/{name}",
        ),
    ]
    .into_iter()
    .map(|(spiffe, permguard)| MapRule {
        spiffe: spiffe.to_owned(),
        permguard: permguard.to_owned(),
    })
    .collect()
}

/// `acme-spire`, as the specification registers it, holding the bundle of `roots` at `sequence`,
/// read `age` seconds ago.
fn spire(roots: &[&Ca], sequence: u64, age: u64) -> Trusted {
    Trusted {
        owner: state::PLATFORM.to_owned(),
        id: "acme-spire".to_owned(),
        state: State::Active,
        format: SPIFFE.to_owned(),
        anchors: Vec::new(),
        crl: None,
        prefixes: [PAYMENTS, CHECKOUT]
            .iter()
            .map(|prefix| Key::parse(prefix).expect("a prefix"))
            .collect(),
        spiffe: Some(Spiffe {
            trust_domain: "acme.com".to_owned(),
            bundle: Some(BundleEndpoint {
                url: "https://spire.acme.com:8443".to_owned(),
                profile: Profile::HttpsWeb,
                endpoint_spiffe_id: None,
                max_age: None,
            }),
            map: rules(),
        }),
        fetched: Some(Fetched {
            at: now() - age,
            roots: roots.iter().map(|ca| ca.pem()).collect(),
            sequence: Some(sequence),
            refresh_hint: Some(300),
            crl: None,
        }),
    }
}

/// A token request with an X.509-SVID `ca` signed for `spiffe_id`, toward `resource`.
fn svid(ca: &Ca, spiffe_id: &str, resource: &str) -> TokenRequest {
    let (certificate, _) = ca.attest(spiffe_id);
    TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: spiffe_id.to_owned(),
        resource: Some(resource.to_owned()),
        chain: vec![certificate],
        ..TokenRequest::default()
    }
}

fn held(bench: &Bench, key: &str) -> Trusted {
    bench
        .authority
        .authorities()
        .get(key)
        .expect("read")
        .expect("held")
}

fn payments_entry() -> Entry {
    entry(
        PAYMENTS,
        &[(PAYMENTS_CP, &["data-plane-member@plane/control/*"])],
    )
}

/// `req1-iam-community.md` Authority Plane and SPIFFE, Example: an X.509-SVID that chains to the
/// bundle of the trust domain in its SAN gets the token of the identifier the authority's rule maps
/// its SPIFFE ID to, `permguard_attestation` naming the SPIFFE ID, bound to the SVID; a SPIFFE ID
/// mapped outside the prefixes, of another trust domain, signed outside the bundle, mapped to a
/// principal, or not `client_id`, gets none, and the domain's CA attests nothing the SPIFFE
/// authority's prefix covers.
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
        token["permguard_attestation"],
        serde_json::json!({
            "authority": "acme-spire",
            "owner": "platform",
            "subject": "spiffe://acme.com/ns/payments/sa/payments-dp-01",
            "method": "tls_client_auth"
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
    assert_eq!(recorded.authority.as_deref(), Some(SPIRE));
    assert_eq!(
        recorded.anchor.as_deref(),
        Some(permguard_host::x509::sha256_hex(&spire_ca.der()).as_str()),
        "the root of the bundle it chained to"
    );
    // The rule that mirrors the identifier maps the same Data Plane.
    bench
        .issue(&svid(
            &spire_ca,
            "spiffe://acme.com/eu-west-1/data-plane/payments-dp-01",
            PAYMENTS_CP,
        ))
        .expect("the first form maps it too");

    let refused = |request: &TokenRequest, why: &str| {
        assert!(
            matches!(bench.issue(request), Err(TokenRefusal::InvalidClient)),
            "{why}"
        );
    };
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/application/",
        &[(
            "permguard://acme.com/global/eu-west-1/data-plane/",
            &[&format!(
                "evaluator@plane/data/tenant/application/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
    refused(
        &svid(
            &spire_ca,
            "spiffe://acme.com/ns/checkout/sa/other",
            "permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01",
        ),
        "the rule maps it outside the authority's prefixes",
    );
    refused(
        &svid(
            &spire_ca,
            "spiffe://evil.com/ns/payments/sa/payments-dp-01",
            PAYMENTS_CP,
        ),
        "no authority of its trust domain",
    );
    refused(
        &svid(
            &Ca::new("evil SPIRE", None),
            "spiffe://acme.com/ns/payments/sa/payments-dp-01",
            PAYMENTS_CP,
        ),
        "signed outside the bundle of its trust domain",
    );
    let mut other = asked.clone();
    other.client_id = "spiffe://acme.com/ns/payments/sa/payments-dp-02".to_owned();
    refused(&other, "the SAN is not client_id");
    refused(
        &Bench::attested(&bench.ca, PAYMENTS, Some(PAYMENTS_CP)),
        "the domain's CA attests nothing the SPIFFE authority's prefix covers",
    );

    // SPIFFE attests workloads only: a rule that maps to a person gives no token.
    let lucia_prefix =
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/";
    let mut people = spire(&[&spire_ca], 42, 0);
    people
        .prefixes
        .push(Key::parse(lucia_prefix).expect("a prefix"));
    if let Some(spiffe) = &mut people.spiffe {
        spiffe.map.push(MapRule {
            spiffe: "spiffe://acme.com/people/{name}".to_owned(),
            permguard: format!("{lucia_prefix}{{name}}"),
        });
    }
    bench.trust(&people);
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/application/profile/native/*"],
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
        client_secret: Zeroizing::new("eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_owned()),
        ..TokenRequest::default()
    };
    assert!(matches!(
        bench.issue(&jwt_svid),
        Err(TokenRefusal::UnsupportedGrantType(_) | TokenRefusal::InvalidClient)
    ));
    assert!(
        Bundle::parse(br#"{"keys":[{"use":"jwt-svid","kty":"EC"}],"spiffe_sequence":1}"#).is_err(),
        "a bundle of JWT-SVID keys alone attests nothing"
    );
}

/// SEC-013 for bundles: a bundle with a lower `spiffe_sequence` than the one held is refused, and so
/// is another bundle at the same one; a higher one is stored as a change of the authorities,
/// recorded whole and published, and a bundle without a root it had revokes the tokens whose
/// certificate chained only to that root.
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
    let read = |roots: &[&Ca], sequence: u64| {
        Read::Bundle(Bundle {
            roots: roots.iter().map(|ca| ca.der()).collect(),
            sequence,
            refresh_hint: Some(300),
        })
    };
    let revision = bench.authority.authorities().revision().expect("read");
    let back = bench
        .authority
        .keep_fetched(&held(&bench, SPIRE), read(&[&first], 41))
        .expect_err("a lower sequence");
    assert!(back.contains("never goes back"), "{back}");
    let changed = bench
        .authority
        .keep_fetched(&held(&bench, SPIRE), read(&[&next], 42))
        .expect_err("another bundle at the sequence held");
    assert!(changed.contains("kept"), "{changed}");
    assert_eq!(
        bench.authority.authorities().revision().expect("read"),
        revision,
        "nothing refused is stored"
    );
    assert_eq!(
        bench
            .authority
            .keep_fetched(&held(&bench, SPIRE), read(&[&first], 42))
            .expect("the same bundle"),
        Kept::Unchanged
    );

    // A rotation: the new root beside the old one, then the old one dropped.
    assert_eq!(
        bench
            .authority
            .keep_fetched(&held(&bench, SPIRE), read(&[&first, &next], 43))
            .expect("a higher sequence"),
        Kept::Stored { revoked: 0 }
    );
    assert!(bench.authority.authorities().revision().expect("read") > revision);
    assert_eq!(valid_tokens(&bench, PAYMENTS), 1);
    let document = bench.authority.authorities_document().expect("published");
    let payload = document.split('.').nth(1).expect("a payload");
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
            .expect("base64"),
    )
    .expect("JSON");
    let published = claims["authorities"]
        .as_array()
        .expect("authorities")
        .iter()
        .find(|authority| authority["id"] == "acme-spire")
        .expect("published")
        .clone();
    assert_eq!(published["anchors"].as_array().expect("roots").len(), 2);
    assert_eq!(published["bundle"]["sequence"], 43);
    assert_eq!(published["trust_domain"], "acme.com");
    assert_eq!(published["map"].as_array().expect("rules").len(), 3);
    assert_eq!(
        bench
            .authority
            .keep_fetched(&held(&bench, SPIRE), read(&[&next], 44))
            .expect("the old root dropped"),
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
        "plane/authority/tenant/administration",
        crate::authority::actions::AUTHORITY_RECORDED,
    );
    assert!(
        records.len() >= 2,
        "each stored bundle is a security mutation"
    );
    // The record carries the authority whole, the bundle read included: a replay rebuilds it.
    let after = records
        .last()
        .map(permguard_host::restore::reconcile::replay_bytes)
        .expect("the authority after");
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    assert_eq!(
        registry
            .decode(crate::security::AUTHORITIES, 1, &after)
            .expect("replayed"),
        crate::security::Mutation::Authority(held(&bench, SPIRE)),
        "a replay rebuilds the authority and the bundle it read"
    );
    // A bundle read for an authority whose source changed meanwhile is of no use.
    let mut moved = held(&bench, SPIRE);
    if let Some(bundle) = moved
        .spiffe
        .as_mut()
        .and_then(|spiffe| spiffe.bundle.as_mut())
    {
        bundle.url = "https://spire2.acme.com:8443".to_owned();
    }
    assert_eq!(
        bench
            .authority
            .keep_fetched(&moved, read(&[&next], 45))
            .expect("kept nothing"),
        Kept::Stale
    );
}

/// SEC-013 for CRLs: a CRL the fetcher read is stored only when its authority's anchor signed it
/// and it is not issued before the one held, nor another at the same time; a CRL that revokes a
/// certificate revokes its tokens and denies its key.
#[test]
fn sec_013_a_crl_never_goes_back_and_revokes_what_it_lists() {
    let bench = bench("sec-013-crl");
    let mut fetched = trusted(
        "platform",
        "acme-ca",
        &bench.ca,
        &["permguard://acme.com/global/eu-west-1/"],
    );
    fetched.crl = Some(Crl {
        url: Some("https://pki.acme.com/acme-ca.crl".to_owned()),
        pem: None,
    });
    bench.trust(&fetched);
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let asked = Bench::attested(&bench.ca, DP, Some(CP));
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
        "a CRL not read yet: no token under it"
    );
    let crl = |ca: &Ca, revoked: &[&[u8]], issued: i32| {
        Read::Crl(
            permguard_host::x509::pem_crl(&ca.crl_pem_between(revoked, issued, 9999))
                .expect("a CRL"),
        )
    };
    let key = "platform/acme-ca";
    assert!(
        bench
            .authority
            .keep_fetched(
                &held(&bench, key),
                crl(&Ca::new("another CA", None), &[], 2021)
            )
            .is_err(),
        "a CRL its anchor did not sign"
    );
    // An ECDSA signature differs at every signing: the same CRL is these bytes, read again.
    let first = crl(&bench.ca, &[], 2021);
    assert_eq!(
        bench
            .authority
            .keep_fetched(&held(&bench, key), first.clone())
            .expect("read"),
        Kept::Stored { revoked: 0 }
    );
    bench.issue(&asked).expect("issued under the CRL read");
    assert!(
        bench
            .authority
            .keep_fetched(&held(&bench, key), crl(&bench.ca, &[], 2020))
            .expect_err("an older CRL")
            .contains("never goes back")
    );
    assert!(
        bench
            .authority
            .keep_fetched(&held(&bench, key), crl(&bench.ca, &[&asked.chain[0]], 2021))
            .expect_err("another CRL issued at the same time")
            .contains("kept")
    );
    assert_eq!(
        bench
            .authority
            .keep_fetched(&held(&bench, key), first)
            .expect("the same CRL"),
        Kept::Unchanged
    );
    assert_eq!(
        bench
            .authority
            .keep_fetched(&held(&bench, key), crl(&bench.ca, &[&asked.chain[0]], 2022))
            .expect("a newer CRL"),
        Kept::Stored { revoked: 1 }
    );
    assert_eq!(valid_tokens(&bench, DP), 0, "the certificate it lists");
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// SEC-034, the authority's side: a bundle past `bundle.max_age` stops its own authority only; the
/// authorities of other trust domains go on issuing, and a fresh read brings it back.
#[test]
fn sec_034_a_bundle_past_its_max_age_stops_only_its_own_authority() {
    let bench = bench("sec-034-max-age");
    let (acme, partner) = (Ca::new("acme SPIRE", None), Ca::new("partner SPIRE", None));
    bench.trust(&spire(&[&acme], 42, 0));
    let partner_app = "permguard://acme.com/global/eu-west-1/application/partner-app";
    let mut stale = spire(&[&partner], 7, 61);
    stale.id = "partner-spire".to_owned();
    stale.prefixes = vec![Key::parse(partner_app).expect("a prefix")];
    if let Some(spiffe) = &mut stale.spiffe {
        spiffe.trust_domain = "partner.example".to_owned();
        spiffe.map = vec![MapRule {
            spiffe: "spiffe://partner.example/{name}".to_owned(),
            permguard: "permguard://acme.com/global/eu-west-1/application/{name}".to_owned(),
        }];
        if let Some(bundle) = &mut spiffe.bundle {
            bundle.max_age = Some(60);
        }
    }
    bench.trust(&stale);
    bench.seed(payments_entry());
    bench.seed(entry(
        partner_app,
        &[(
            "permguard://acme.com/global/eu-west-1/data-plane/",
            &[&format!(
                "evaluator@plane/data/tenant/application/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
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
            Read::Bundle(Bundle {
                roots: vec![partner.der()],
                sequence: 7,
                refresh_hint: None,
            }),
        )
        .expect("read again");
    bench
        .issue(&partner_asked)
        .expect("a fresh bundle attests again");
}

/// SEC-032 and Trust the CA at the Authority Plane (Revocation: "a mapping that maps a SPIFFE ID
/// elsewhere"), through the attestations API: a fixed root or an endpoint with its first bundle;
/// its trust domain registered once per owner; each token keeps the SPIFFE ID it was issued for,
/// so a change of its rules revokes only the tokens whose SPIFFE ID no longer maps to their `sub`,
/// and what the fetcher read is kept across a change of anything else.
#[test]
fn sec_032_a_change_of_rules_revokes_only_the_tokens_whose_spiffe_id_maps_elsewhere() {
    let bench = bench("spiffe-api");
    let spire_ca = Ca::new("acme SPIRE root", None);
    bench.seed(payments_entry());
    let body = |id: &str, map: Vec<MapRule>| AuthorityBody {
        id: id.to_owned(),
        owner: None,
        state: None,
        format: SPIFFE.to_owned(),
        anchor: Some(AnchorBody {
            pem: spire_ca.pem(),
        }),
        crl: None,
        prefixes: vec![PAYMENTS.to_owned()],
        trust_domain: Some("acme.com".to_owned()),
        bundle: None,
        map,
    };
    let set = |body: AuthorityBody| SetAuthority {
        authority: body,
        tenant: None,
        expected_revision: None,
        allow_widen: false,
        idempotency: permguard_core::idempotency::Idempotency::none(),
        plan: None,
    };
    bench
        .authority
        .set_authority(&operator(), "acme-spire", set(body("acme-spire", rules())))
        .expect("a fixed root");
    // Two SPIFFE IDs one identifier: the Kubernetes-style one by the second rule, the mirrored one
    // by the first.
    let by_namespace = "spiffe://acme.com/ns/payments/sa/payments-dp-01";
    let mirrored = "spiffe://acme.com/eu-west-1/data-plane/payments-dp-01";
    for id in [by_namespace, mirrored] {
        bench
            .issue(&svid(&spire_ca, id, PAYMENTS_CP))
            .expect("issued under the fixed root");
    }
    assert_eq!(valid_tokens(&bench, PAYMENTS), 2);
    let issued_for = |id: &str| {
        bench
            .tokens
            .live_tokens(0)
            .expect("the tokens read")
            .into_iter()
            .filter(|token| token.spiffe_id.as_deref() == Some(id))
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
        .set_authority(
            &operator(),
            "other-spire",
            set(body("other-spire", rules())),
        )
        .expect_err("the trust domain is registered");
    assert!(format!("{twice:?}").contains("registered"), "{twice:?}");
    // The second rule goes: the Kubernetes-style ID maps nowhere now, the mirrored one as before.
    let answer = bench
        .authority
        .set_authority(
            &operator(),
            "acme-spire",
            set(body(
                "acme-spire",
                vec![rules()[0].clone(), rules()[2].clone()],
            )),
        )
        .expect("its rules changed");
    assert_eq!(
        answer.answer.tokens_revoked, 1,
        "only the token whose SPIFFE ID no longer maps to its sub"
    );
    assert_eq!(issued_for(by_namespace), vec![status::INVALID]);
    assert_eq!(
        issued_for(mirrored),
        vec![status::VALID],
        "still mapped to its sub"
    );
    // A rule that maps the mirrored ID elsewhere revokes its token too.
    let elsewhere = MapRule {
        spiffe: "spiffe://acme.com/{region}/{kind}/{name}".to_owned(),
        permguard: "permguard://acme.com/global/{region}/application/{name}".to_owned(),
    };
    let answer = bench
        .authority
        .set_authority(
            &operator(),
            "acme-spire",
            set(body("acme-spire", vec![elsewhere, rules()[2].clone()])),
        )
        .expect("its rules changed again");
    assert_eq!(answer.answer.tokens_revoked, 1, "mapped elsewhere");
    assert_eq!(valid_tokens(&bench, PAYMENTS), 0);
    let exported = bench
        .authority
        .export_authorities(&operator(), None)
        .expect("exported");
    let spire = exported
        .authorities
        .iter()
        .find(|authority| authority.id == "acme-spire")
        .expect("exported");
    assert_eq!(spire.trust_domain.as_deref(), Some("acme.com"));
    assert_eq!(spire.map.len(), 2);

    // An endpoint that shows an SVID needs its first bundle.
    let endpoint = |initial: Option<String>| AuthorityBody {
        anchor: None,
        bundle: Some(BundleBody {
            url: "https://spire.acme.com:8443".to_owned(),
            profile: Some("https_spiffe".to_owned()),
            endpoint_spiffe_id: Some("spiffe://acme.com/spire/server".to_owned()),
            initial,
            max_age: Some(3_600),
        }),
        ..body("acme-spire", rules())
    };
    let refused = bench
        .authority
        .set_authority(&operator(), "acme-spire", set(endpoint(None)))
        .expect_err("no first bundle");
    assert!(format!("{refused:?}").contains("initial"), "{refused:?}");
    bench
        .authority
        .set_authority(
            &operator(),
            "acme-spire",
            set(endpoint(Some(
                permguard_host::spiffe::testing::bundle_json(&[spire_ca.der()], 3, 300),
            ))),
        )
        .expect("with its first bundle");
    let kept = held(&bench, SPIRE);
    assert_eq!(
        kept.fetched.as_ref().and_then(|fetched| fetched.sequence),
        Some(3)
    );
    // Set again with no first bundle: what is held from the same endpoint is kept.
    let mut again = endpoint(None);
    again.prefixes.push(CHECKOUT.to_owned());
    bench
        .authority
        .set_authority(&operator(), "acme-spire", set(again))
        .expect("its prefixes changed");
    assert_eq!(
        crate::authority::merged(
            &kept,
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
    assert_eq!(
        held(&bench, SPIRE)
            .fetched
            .and_then(|fetched| fetched.sequence),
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

/// SEC-034 end to end: the fetcher's loop reads each authority's bundle through the network it is
/// given; an endpoint that fails touches its own authority only, whose last good bundle serves
/// until its `max_age`, while another authority's new bundle is stored and attests.
#[test]
fn sec_034_a_failing_endpoint_stops_only_its_own_authority() {
    use crate::fetcher::Refused;
    use crate::fetcher::tests::Answers;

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
        if let Some(bundle) = acme
            .spiffe
            .as_mut()
            .and_then(|spiffe| spiffe.bundle.as_mut())
        {
            bundle.url = "https://spire.acme.com/bundle".to_owned();
        }
        let partner_app = "permguard://acme.com/global/eu-west-1/application/partner-app";
        let mut other = spire(&[&partner], 7, 400);
        other.id = "partner-spire".to_owned();
        other.prefixes = vec![Key::parse(partner_app).expect("a prefix")];
        if let Some(spiffe) = &mut other.spiffe {
            spiffe.trust_domain = "partner.example".to_owned();
            spiffe.map = vec![MapRule {
                spiffe: "spiffe://partner.example/{name}".to_owned(),
                permguard: "permguard://acme.com/global/eu-west-1/application/{name}".to_owned(),
            }];
            if let Some(bundle) = &mut spiffe.bundle {
                bundle.url = "https://spire.partner.example/bundle".to_owned();
            }
        }
        bench.trust(&acme);
        bench.trust(&other);
        bench.seed(payments_entry());
        bench.seed(entry(
            partner_app,
            &[(
                "permguard://acme.com/global/eu-west-1/data-plane/",
                &[&format!(
                    "evaluator@plane/data/tenant/application/profile/native/zone/{ZONE}/*"
                )],
            )],
        ));
        let mut answers = Answers::default();
        answers.0.insert(
            "https://spire.acme.com/bundle".to_owned(),
            Ok(permguard_host::spiffe::testing::bundle_json(
                &[acme_old.der(), acme_new.der()],
                43,
                300,
            )
            .into_bytes()),
        );
        answers.0.insert(
            "https://spire.partner.example/bundle".to_owned(),
            Err(Refused::Failed("answered 500".to_owned())),
        );
        let looping = tokio::spawn(crate::fetcher::run(
            Shared(Arc::clone(&bench)),
            Arc::new(answers) as Arc<dyn crate::fetcher::Fetch>,
        ));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while held(&bench, SPIRE)
            .fetched
            .and_then(|fetched| fetched.sequence)
            != Some(43)
        {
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
            .expect("the new root, read from the endpoint, attests");
        assert_eq!(
            held(&bench, "platform/partner-spire")
                .fetched
                .and_then(|fetched| fetched.sequence),
            Some(7),
            "the failing endpoint's authority keeps its last good bundle"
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
    fn sec_013_a_crl_never_goes_back_and_revokes_what_it_lists_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_013_a_crl_never_goes_back_and_revokes_what_it_lists_on_postgresql",
            super::sec_013_a_crl_never_goes_back_and_revokes_what_it_lists,
        );
    }

    #[test]
    fn sec_034_a_bundle_past_its_max_age_stops_only_its_own_authority_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_034_a_bundle_past_its_max_age_stops_only_its_own_authority_on_postgresql",
            super::sec_034_a_bundle_past_its_max_age_stops_only_its_own_authority,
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
    fn sec_034_a_failing_endpoint_stops_only_its_own_authority_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_034_a_failing_endpoint_stops_only_its_own_authority_on_postgresql",
            super::sec_034_a_failing_endpoint_stops_only_its_own_authority,
        );
    }
}
