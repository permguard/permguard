// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trust fetcher's rules and pacing: the egress rules every address and URL passes, when a
//! source's material is read again, and a failure that waits on its own source only. The
//! network itself is the server package's, tested there against real TLS endpoints.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use permguard_host_core::x509::testing::Ca;

use super::*;

/// A network that answers each URL as the test says: the endpoints of a test, in process.
#[derive(Default)]
pub(crate) struct Answers(
    pub BTreeMap<String, Result<Vec<u8>, Refused>>,
    /// The `max-age` every answer's `Cache-Control` gives.
    pub Option<u64>,
);

impl Fetch for Answers {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _accept: &'a str,
        _endpoint: &'a Endpoint,
    ) -> permguard_core::BoxFuture<'a, Result<Fetched, Refused>> {
        Box::pin(async move {
            self.0
                .get(url)
                .cloned()
                .unwrap_or_else(|| {
                    Err(Refused::detailed(
                        url,
                        Failure::NoConnection,
                        format!("{url}: no endpoint"),
                    ))
                })
                .map(|body| Fetched {
                    body,
                    max_age: self.1,
                })
        })
    }
}

/// SEC-034, the rules: every address that is not a public unicast address is refused unless
/// `authorityPlane.egress.allow` lists it, loopback, private, link-local (the cloud metadata
/// address among them), unspecified, and (WP-16 security, finding 5) shared, benchmarking,
/// reserved, multicast and documentation ranges, and an IPv6 address that carries one, mapped,
/// compatible, NAT64 or 6to4; only `https`, but in `development`; no user, no fragment.
#[test]
fn sec_034_the_egress_rules_refuse_what_the_specification_names() {
    let closed = Egress::default();
    for refused in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "::",
        "fd00:ec2::254",
        "fe80::1",
        "::ffff:127.0.0.1",
        "100.64.0.1",
        "100.100.100.200",
        "198.18.0.1",
        "198.19.255.254",
        "192.0.0.8",
        "0.1.2.3",
        "240.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "203.0.113.7",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
        "2002:a9fe:a9fe::1",
        "2002:0a00:0001::1",
        "::169.254.169.254",
        "::8.8.8.8",
        "::ffff:100.64.0.1",
        "fec0::1",
        "ff02::1",
        "2001:db8::1",
        "2001::1",
        "100::1",
    ] {
        let address: IpAddr = refused.parse().expect("an address");
        let refusal = closed
            .admits("https://idp.example/keys", address)
            .expect_err(refused);
        assert_eq!(
            refusal.failure(),
            &Failure::Egress(Rule::Address),
            "{refused}"
        );
        // SEC-072: the address a name resolved to is the operator's detail, never the reason.
        assert_eq!(
            refusal.to_string(),
            "https://idp.example/keys: refused by the egress rules: an address of its host is \
             not one they admit"
        );
        assert!(
            refusal.detail().contains(&format!("{address} is ")),
            "{refused}: {}",
            refusal.detail()
        );
    }
    for public in [
        "8.8.8.8",
        "100.128.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "2002:808:808::1",
        "2606:4700::1111",
    ] {
        closed
            .admits(
                "https://idp.example/keys",
                public.parse().expect("an address"),
            )
            .unwrap_or_else(|refused| panic!("{public} is a public address: {refused}"));
    }
    let allowed = Egress::new(vec!["10.1.0.0/16".parse().expect("a network")], false);
    allowed
        .admits(
            "https://idp.example/keys",
            "10.1.2.3".parse().expect("an address"),
        )
        .expect("listed");
    assert!(
        allowed
            .admits(
                "https://idp.example/keys",
                "10.2.0.1".parse().expect("an address")
            )
            .is_err()
    );
    let target = closed
        .target("https://spire.acme.com:8443/bundle?x=1")
        .expect("https");
    assert_eq!(
        (target.host.as_str(), target.port, target.path.as_str()),
        ("spire.acme.com", 8443, "/bundle?x=1")
    );
    assert_eq!(
        closed.target("https://[::1]/").expect("a literal").host,
        "::1"
    );
    for (refused, rule) in [
        ("http://spire.acme.com/bundle", Rule::NotHttps),
        ("ftp://spire.acme.com/bundle", Rule::NotHttps),
        ("https://user@spire.acme.com/bundle", Rule::UserOrFragment),
        ("https://spire.acme.com/bundle#x", Rule::UserOrFragment),
        ("https://spire.acme.com:x/bundle", Rule::Port),
        ("https:///bundle", Rule::Host),
    ] {
        let refusal = closed.target(refused).expect_err(refused);
        assert_eq!(refusal.failure(), &Failure::Egress(rule), "{refused}");
        assert_eq!(
            refusal.to_string(),
            format!("{refused}: refused by the egress rules: {rule}")
        );
    }
    Egress::new(Vec::new(), true)
        .target("http://spire.acme.com/bundle")
        .expect("http in development");
}

/// The source `name`, of `kind`, with `settings` and `material`.
fn source(name: &str, kind: &str, settings: serde_json::Value, material: Held) -> IdentitySource {
    let serde_json::Value::Object(settings) = settings else {
        panic!("settings are an object")
    };
    IdentitySource {
        tenant: permguard_core::identifier::Tenant::Platform,
        r#type: crate::identity_sources::test_type(permguard_core::identifier::Tenant::Platform),
        name: name.to_owned(),
        kind: kind.to_owned(),
        state: crate::identity_sources::SourceState::Active,
        settings,
        material: material.kept().expect("kept"),
    }
}

/// The one fetch a source asks.
fn one(source: &IdentitySource) -> Due {
    let mut due = Due::of(source).expect("its fetches");
    assert_eq!(due.len(), 1, "one address");
    due.remove(0)
}

/// SEC-034, the pacing: a source whose endpoint fails waits, with a wait that grows, while
/// another's is read; one fetch at a time an address; a bundle is read again on its hint, never
/// sooner than `MIN_REFRESH`, a CRL halfway to its `nextUpdate`.
#[tokio::test]
async fn sec_034_a_failing_endpoint_waits_on_its_own_source_only() {
    let ca = Ca::new("acme SPIRE", None);
    let spiffe = |name: &str, material: Held| {
        source(
            name,
            SPIFFE,
            serde_json::json!({
                "trust_domain": format!("{name}.example"),
                "bundle": { "url": format!("https://{name}.example/bundle") },
                "map": [],
            }),
            material,
        )
    };
    let (broken, working) = (
        one(&spiffe("broken", Held::default())),
        one(&spiffe("working", Held::default())),
    );
    let mut answers = Answers::default();
    answers.0.insert(
        "https://broken.example/bundle".to_owned(),
        Err(Refused::new(
            "https://broken.example/bundle",
            Failure::Status {
                status: "500 Internal Server Error".to_owned(),
                redirect: false,
            },
        )),
    );
    answers.0.insert(
        "https://working.example/bundle".to_owned(),
        Ok(permguard_host_core::spiffe::testing::bundle_json(&[ca.der()], 3, 300).into_bytes()),
    );
    let schedule = Schedule::default();
    let now = 1_000;
    assert!(schedule.due(&broken, now) && schedule.due(&working, now));
    for due in [&broken, &working] {
        assert!(schedule.start(&due.key()));
        assert!(!schedule.start(&due.key()), "one fetch at a time");
        match due.read(&answers).await {
            Ok(Read::Bundle(bundle)) => {
                assert_eq!(bundle.sequence, 3);
                schedule.read(&due.key(), now);
            }
            Ok(Read::Crl(_) | Read::Jwks { .. }) => panic!("a bundle was asked"),
            Err(refused) => schedule.failed(due, Fault::of(&refused), now),
        }
    }
    // It holds no bundle yet: asked again a second on (F8), never in the same second.
    assert!(!schedule.due(&broken, now), "it waits before trying again");
    assert!(schedule.due(&broken, now + 1), "and tries again");
    // The working one, once its bundle is held, is read again on its hint.
    let held = |hint: u64| Held {
        bundle_at: Some(now),
        roots: vec![ca.pem()],
        sequence: Some(3),
        refresh_hint: Some(hint),
        ..Held::default()
    };
    let read = one(&spiffe("working", held(300)));
    assert!(!schedule.due(&read, now + 299));
    assert!(schedule.due(&read, now + 300));
    assert_eq!(
        next_read(&one(&spiffe("working", held(0))), None),
        now + MIN_REFRESH
    );
    // A CRL is read again halfway to its `nextUpdate`, each of a source's CRLs a fetch of its own.
    let url = "https://pki.acme.com/acme.crl";
    let x509 = |material: Held| {
        source(
            "crl",
            X509,
            serde_json::json!({
                "anchor": { "pem": ca.pem() },
                "crl": [{ "url": url }, { "url": "https://pki.acme.com/issuing.crl" }],
            }),
            material,
        )
    };
    let fetches = Due::of(&x509(Held::default())).expect("its fetches");
    assert_eq!(fetches.len(), 2, "one fetch a CRL");
    assert_eq!(next_read(&fetches[0], None), 0, "none read yet");
    let crl = ca.crl_pem_between(&[], 2020, 2040);
    let (issued, next_update) = permguard_host_core::x509::crl_times(
        &permguard_host_core::x509::pem_crl(&crl).expect("a CRL"),
    )
    .expect("its dates");
    let mut material = Held::default();
    material.crls.insert(url.to_owned(), crl);
    let fetches = Due::of(&x509(material)).expect("its fetches");
    let next_update = next_update.expect("a nextUpdate");
    assert_eq!(
        next_read(&fetches[0], None),
        issued + (next_update - issued) / 2
    );
    assert_eq!(next_read(&fetches[1], None), 0, "the other still to read");
}

/// An update keeps what the fetcher read only from the same addresses: an `x509` source its CRLs
/// while their `url`s stand, a `spiffe` source its bundle while its endpoint and how it is trusted
/// stand, `https_web` being the profile left out; a changed address holds nothing until the fetcher
/// reads it again, and a source with nothing before it keeps nothing.
#[test]
fn an_update_keeps_the_material_read_from_the_same_addresses_only() {
    let ca = Ca::new("acme CA", None);
    let x509 = |url: &str, material: Held| {
        source(
            "acme-ca",
            X509,
            serde_json::json!({ "anchor": { "pem": ca.pem() }, "crl": [{ "url": url }] }),
            material,
        )
    };
    let crl = "https://pki.acme.com/acme.crl";
    let mut read = Held::default();
    read.crls
        .insert(crl.to_owned(), ca.crl_pem_between(&[], 2020, 2040));
    let held = x509(crl, read);
    assert!(held.material.is_some(), "the CRL is held");
    assert_eq!(
        carried(x509(crl, Held::default()), Some(&held)).material,
        held.material,
        "the same url"
    );
    assert_eq!(
        carried(
            x509("https://pki.acme.com/other.crl", Held::default()),
            Some(&held)
        )
        .material,
        None,
        "another url"
    );
    assert_eq!(carried(x509(crl, Held::default()), None).material, None);

    let spiffe = |bundle: serde_json::Value, material: Held| {
        source(
            "spire",
            SPIFFE,
            serde_json::json!({ "trust_domain": "acme.com", "bundle": bundle, "map": [] }),
            material,
        )
    };
    let bundle = Held {
        bundle_at: Some(1_000),
        roots: vec![ca.pem()],
        sequence: Some(3),
        ..Held::default()
    };
    let url = "https://spire.acme.com/bundle";
    let held = spiffe(serde_json::json!({ "url": url }), bundle);
    assert_eq!(
        carried(
            spiffe(
                serde_json::json!({ "url": url, "profile": "https_web", "max_age": 600 }),
                Held::default()
            ),
            Some(&held)
        )
        .material,
        held.material,
        "the same endpoint, trusted the same way, however long the bundle serves"
    );
    assert_eq!(
        carried(
            spiffe(
                serde_json::json!({ "url": "https://spire.acme.com/other" }),
                Held::default()
            ),
            Some(&held)
        )
        .material,
        None,
        "another endpoint"
    );
}

/// SEC-069, `req3-oidc-private-issuers.md` Scope and Change: an `oidc` source that names a
/// `tls.anchor` reads its discovery document, and the JWKS it names, or the JWKS at its own URL,
/// under those CA certificates alone; one that names none, under the platform's roots. Its JWKS
/// is kept by an update only under the same trust: an anchor given, changed or taken out holds
/// nothing until the fetcher reads it again under the new one.
#[test]
fn sec_069_an_oidc_source_reads_under_its_anchor_and_reads_again_when_it_changes() {
    let private = Ca::new("corp private CA", None);
    let other = Ca::new("another private CA", None);
    let oidc = |tls: Option<&Ca>, jwks_url: Option<&str>, material: Held| {
        let mut settings = serde_json::json!({
            "issuer": "https://idp.corp.internal/realms/acme",
            "audience": "https://ap.acme.com:8443/authority/v1/token",
            "algorithms": ["ES256"],
            "map": [],
        });
        if let Some(ca) = tls {
            settings["tls"] = serde_json::json!({ "anchor": { "pem": ca.pem() } });
        }
        if let Some(url) = jwks_url {
            settings["jwks"] = serde_json::json!({ "url": url });
        }
        source("corp-idp", OIDC, settings, material)
    };
    let roots = |due: &Due| match &due.endpoint {
        Endpoint::Anchored { roots } => Some(roots.clone()),
        Endpoint::Web => None,
        Endpoint::Spiffe { .. } => panic!("an oidc source is never trusted by an SVID"),
    };
    let discovered = one(&oidc(Some(&private), None, Held::default()));
    assert_eq!(discovered.kind, Material::Discovery);
    assert_eq!(roots(&discovered), Some(vec![private.der()]));
    let named = one(&oidc(
        Some(&private),
        Some("https://idp.corp.internal/keys"),
        Held::default(),
    ));
    assert_eq!(named.kind, Material::Jwks);
    assert_eq!(roots(&named), Some(vec![private.der()]));
    assert_eq!(
        roots(&one(&oidc(None, None, Held::default()))),
        None,
        "the platform's roots"
    );

    let read = Held {
        jwks_at: Some(1_000),
        keys: vec![serde_json::json!({ "kty": "EC", "kid": "k-1" })],
        ..Held::default()
    };
    let held = oidc(Some(&private), None, read);
    assert_eq!(
        carried(oidc(Some(&private), None, Held::default()), Some(&held)).material,
        held.material,
        "the same anchor"
    );
    for (changed, why) in [
        (oidc(Some(&other), None, Held::default()), "another anchor"),
        (oidc(None, None, Held::default()), "the anchor taken out"),
    ] {
        assert_eq!(carried(changed, Some(&held)).material, None, "{why}");
    }
    let unanchored = oidc(None, None, held_material(&held));
    assert_eq!(
        carried(
            oidc(Some(&private), None, Held::default()),
            Some(&unanchored)
        )
        .material,
        None,
        "an anchor given"
    );
}

/// The material `source` holds.
fn held_material(source: &IdentitySource) -> Held {
    Held::of(source).expect("its material")
}

/// SEC-034, the Refresh's concurrency: four fetches at a time a tenant and 32 at a time an
/// Authority Plane; a fetch that ends gives its room back.
#[test]
fn sec_034_four_fetches_a_tenant_and_thirty_two_an_authority_plane() {
    assert_eq!((PER_TENANT, PER_PLANE), (4, 32));
    let mut limits = Limits::default();
    let administration: Vec<Permits> = (0..PER_TENANT)
        .map(|_| limits.admit("administration").expect("room"))
        .collect();
    assert_eq!(
        limits.admit("administration").err(),
        Some(Full::Tenant),
        "a fifth of one tenant waits"
    );
    // Other tenants take what is left of the Plane's 32, four each.
    let tenants: Vec<String> = (0..7).map(|tenant| format!("tenant-{tenant}")).collect();
    let mut running: Vec<Permits> = Vec::new();
    for tenant in &tenants {
        for _ in 0..PER_TENANT {
            running.push(limits.admit(tenant).expect("room"));
        }
    }
    assert_eq!(administration.len() + running.len(), PER_PLANE);
    assert_eq!(
        limits.admit("another").err(),
        Some(Full::Plane),
        "the 33rd fetch of the Authority Plane waits, whatever its tenant"
    );
    // One ends: its tenant, and the Plane, have room again.
    drop(administration.into_iter().next());
    let _again = limits.admit("administration").expect("room given back");
}

/// The waits `due` is tried again after, failing `times` in a row by `fault`, each failure at the
/// time the one before let it be tried again.
fn waits(due: &Due, fault: Fault, times: usize) -> Vec<u64> {
    let schedule = Schedule::default();
    let mut now = 1_000;
    (0..times)
        .map(|_| {
            schedule.failed(due, fault, now);
            let retry_at = schedule
                .lock_held()
                .get(&due.key())
                .expect("its attempts")
                .retry_at;
            assert!(!schedule.due(due, retry_at - 1), "not before its wait");
            // A source that holds its material is due at its next read as well.
            if next_read(due, None) == 0 {
                assert!(schedule.due(due, retry_at), "and at its end");
            }
            let wait = retry_at - now;
            now = retry_at;
            wait
        })
        .collect()
}

/// Whether each of `waits` is its `expected` wait, give or take the fifth `jittered` gives.
fn jittered_from(waits: &[u64], expected: &[u64]) -> bool {
    waits.len() == expected.len()
        && waits.iter().zip(expected).all(|(wait, expected)| {
            (expected - expected / 5..=expected + expected / 5).contains(wait)
        })
}

/// The waits of a held source, or of a refusal: a minute, doubling, up to an hour.
const HELD_WAITS: [u64; 8] = [60, 120, 240, 480, 960, 1_920, 3_600, 3_600];

/// F8 (`req5-startup-and-lab-robustness.md`; `req1-iam-community.md` The bundle: an endpoint or
/// a fixed root, Refresh and Failure): a fetch of a source that holds no material for it, as
/// `next_read` finds it, a bundle and a CRL alike, is tried again from a second, doubling, up to
/// thirty, with the same jitter; once the source holds the material, the same failures wait from
/// a minute up to an hour, as before.
#[test]
fn f8_a_source_without_material_is_asked_again_from_a_second_up_to_thirty() {
    let ca = Ca::new("acme SPIRE", None);
    let spiffe = |material: Held| {
        one(&source(
            "acme",
            SPIFFE,
            serde_json::json!({
                "trust_domain": "acme.example",
                "bundle": { "url": "https://acme.example/bundle" },
                "map": [],
            }),
            material,
        ))
    };
    let crl = |material: Held| {
        one(&source(
            "crl",
            X509,
            serde_json::json!({
                "anchor": { "pem": ca.pem() },
                "crl": [{ "url": "https://pki.acme.com/acme.crl" }],
            }),
            material,
        ))
    };
    let first = [1, 2, 4, 8, 16, 30, 30, 30];
    for due in [spiffe(Held::default()), crl(Held::default())] {
        assert_eq!(next_read(&due, None), 0, "{}: holds none", due.key());
        let waits = waits(&due, Fault::Failed, first.len());
        assert!(jittered_from(&waits, &first), "{}: {waits:?}", due.key());
    }
    // Held: a bundle read, a CRL kept.
    let bundle = Held {
        bundle_at: Some(900),
        roots: vec![ca.pem()],
        sequence: Some(3),
        refresh_hint: Some(300),
        ..Held::default()
    };
    let mut crls = Held::default();
    crls.crls.insert(
        "https://pki.acme.com/acme.crl".to_owned(),
        ca.crl_pem_between(&[], 2020, 2040),
    );
    for due in [spiffe(bundle), crl(crls)] {
        assert_ne!(
            next_read(&due, None),
            0,
            "{}: holds its material",
            due.key()
        );
        let waits = waits(&due, Fault::Failed, HELD_WAITS.len());
        assert!(
            jittered_from(&waits, &HELD_WAITS),
            "{}: {waits:?}",
            due.key()
        );
    }
}

/// F8: a fetch the egress rules refuse, and one whose answer is refused when kept, keep the
/// schedule of a held source, from a minute up to an hour, though the source holds no material:
/// trying again soon changes neither. What the platform's egress proxy did not carry, an
/// endpoint that does not answer and an answer that does not read are failures, tried again
/// from a second.
#[test]
fn f8_a_refusal_waits_as_a_held_source_does_and_a_failure_does_not() {
    let due = one(&source(
        "acme",
        SPIFFE,
        serde_json::json!({
            "trust_domain": "acme.example",
            "bundle": { "url": "https://acme.example/bundle" },
            "map": [],
        }),
        Held::default(),
    ));
    let url = "https://acme.example/bundle";
    let egress = Egress::default()
        .admits(url, "10.20.0.7".parse().expect("an address"))
        .expect_err("a private address");
    assert_eq!(Fault::of(&egress), Fault::Refused);
    for rule in [Rule::NotHttps, Rule::Port, Rule::Host, Rule::Request] {
        assert_eq!(
            Fault::of(&Refused::new(url, Failure::Egress(rule))),
            Fault::Refused,
            "{rule}"
        );
    }
    for failure in [
        Failure::Unresolved,
        Failure::NoConnection,
        Failure::Timeout,
        Failure::Tls("the handshake failed".to_owned()),
        Failure::Status {
            status: "503 Service Unavailable".to_owned(),
            redirect: false,
        },
        Failure::Answer("not a bundle".to_owned()),
        Failure::Proxy(Proxied::Failed),
        Failure::Proxy(Proxied::Refused),
        Failure::Proxy(Proxied::NoAddress),
        Failure::Platform,
    ] {
        assert_eq!(
            Fault::of(&Refused::new(url, failure.clone())),
            Fault::Failed,
            "{failure:?}"
        );
    }
    let refused = waits(&due, Fault::Refused, HELD_WAITS.len());
    assert!(jittered_from(&refused, &HELD_WAITS), "{refused:?}");
}
