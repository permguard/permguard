// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trust fetcher's rules and pacing: the egress rules every address and URL passes, when an
//! authority's material is read again, and a failure that waits on its own authority only. The
//! network itself is the server package's, tested there against real TLS endpoints.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use permguard_host::x509::testing::Ca;

use super::*;

/// A network that answers each URL as the test says: the endpoints of a test, in process.
#[derive(Default)]
pub(crate) struct Answers(pub BTreeMap<String, Result<Vec<u8>, Refused>>);

impl Fetch for Answers {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _accept: &'a str,
        _endpoint: &'a Endpoint,
    ) -> permguard_core::BoxFuture<'a, Result<Vec<u8>, Refused>> {
        Box::pin(async move {
            self.0
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err(Refused::Failed(format!("{url}: no endpoint"))))
        })
    }
}

/// SEC-034, the rules: loopback, private, link-local (the cloud metadata address among them) and
/// unspecified addresses are refused unless `authorityPlane.egress.allow` lists them, an
/// IPv4-mapped address read as IPv4; only `https`, but in `development`; no user, no fragment.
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
    ] {
        let address: IpAddr = refused.parse().expect("an address");
        assert!(
            matches!(closed.admits(address), Err(Refused::Egress(_))),
            "{refused}"
        );
    }
    closed
        .admits("203.0.113.7".parse().expect("an address"))
        .expect("a public address");
    let allowed = Egress::new(vec!["10.1.0.0/16".parse().expect("a network")], false);
    allowed
        .admits("10.1.2.3".parse().expect("an address"))
        .expect("listed");
    assert!(
        allowed
            .admits("10.2.0.1".parse().expect("an address"))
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
    for refused in [
        "http://spire.acme.com/bundle",
        "ftp://spire.acme.com/bundle",
        "https://user@spire.acme.com/bundle",
        "https://spire.acme.com/bundle#x",
        "https:///bundle",
    ] {
        assert!(
            matches!(closed.target(refused), Err(Refused::Egress(_))),
            "{refused}"
        );
    }
    Egress::new(Vec::new(), true)
        .target("http://spire.acme.com/bundle")
        .expect("http in development");
}

/// SEC-034, the pacing: an authority whose endpoint fails waits, with a wait that grows, while
/// another's is read; one fetch at a time an authority; a bundle is read again on its hint, never
/// sooner than `MIN_REFRESH`, a CRL halfway to its `nextUpdate`.
#[tokio::test]
async fn sec_034_a_failing_endpoint_waits_on_its_own_authority_only() {
    let ca = Ca::new("acme SPIRE", None);
    let authority = |id: &str| Trusted {
        owner: crate::state::PLATFORM.to_owned(),
        id: id.to_owned(),
        state: crate::authorities::State::Active,
        format: crate::authorities::SPIFFE.to_owned(),
        anchors: Vec::new(),
        crl: None,
        prefixes: Vec::new(),
        spiffe: Some(crate::authorities::Spiffe {
            trust_domain: format!("{id}.example"),
            bundle: Some(crate::authorities::BundleEndpoint {
                url: format!("https://{id}.example/bundle"),
                profile: Profile::HttpsWeb,
                endpoint_spiffe_id: None,
                max_age: None,
            }),
            map: Vec::new(),
        }),
        fetched: None,
    };
    let (broken, working) = (authority("broken"), authority("working"));
    let mut answers = Answers::default();
    answers.0.insert(
        "https://broken.example/bundle".to_owned(),
        Err(Refused::Failed("answered 500".to_owned())),
    );
    answers.0.insert(
        "https://working.example/bundle".to_owned(),
        Ok(permguard_host::spiffe::testing::bundle_json(&[ca.der()], 3, 300).into_bytes()),
    );
    let schedule = Schedule::default();
    let now = 1_000;
    assert!(schedule.due(&broken, now) && schedule.due(&working, now));
    for held in [&broken, &working] {
        assert!(schedule.start(&held.key()));
        assert!(!schedule.start(&held.key()), "one fetch at a time");
        let due = Due::of(held).expect("a fetch").expect("an endpoint");
        match due.read(&answers).await {
            Ok(Read::Bundle(bundle)) => {
                assert_eq!(bundle.sequence, 3);
                schedule.read(&held.key(), now);
            }
            Ok(Read::Crl(_)) => panic!("a bundle was asked"),
            Err(_) => schedule.failed(&held.key(), now),
        }
    }
    assert!(
        !schedule.due(&broken, now + 1),
        "it waits before trying again"
    );
    assert!(
        schedule.due(&broken, now + MAX_BACKOFF * 2),
        "and tries again"
    );
    // The working one, once its bundle is held, is read again on its hint.
    let mut read = working.clone();
    read.fetched = Some(crate::authorities::Fetched {
        at: now,
        roots: vec![ca.pem()],
        sequence: Some(3),
        refresh_hint: Some(300),
        crl: None,
    });
    assert!(!schedule.due(&read, now + 299));
    assert!(schedule.due(&read, now + 300));
    if let Some(fetched) = &mut read.fetched {
        fetched.refresh_hint = Some(0);
    }
    assert_eq!(next_read(&read, None), now + MIN_REFRESH);
    // A CRL is read again halfway to its `nextUpdate`.
    let mut revoking = authority("crl");
    revoking.format = crate::authorities::X509.to_owned();
    revoking.spiffe = None;
    revoking.anchors = vec![ca.pem()];
    revoking.crl = Some(crate::authorities::Crl {
        url: Some("https://pki.acme.com/acme.crl".to_owned()),
        pem: None,
    });
    assert_eq!(next_read(&revoking, None), 0, "none read yet");
    let crl = ca.crl_pem_between(&[], 2020, 2040);
    let issued =
        permguard_host::x509::crl_times(&permguard_host::x509::pem_crl(&crl).expect("a CRL"))
            .expect("its dates");
    let read_at = issued.0;
    revoking.fetched = Some(crate::authorities::Fetched {
        at: read_at,
        roots: Vec::new(),
        sequence: None,
        refresh_hint: None,
        crl: Some(crl),
    });
    let next_update = issued.1.expect("a nextUpdate");
    assert_eq!(
        next_read(&revoking, None),
        read_at + (next_update - read_at) / 2
    );
}

/// SEC-034, the Refresh's concurrency: four fetches at a time an owner, the platform or a tenant,
/// and 32 at a time an Authority Plane; a fetch that ends gives its room back.
#[test]
fn sec_034_four_fetches_an_owner_and_thirty_two_an_authority_plane() {
    assert_eq!((PER_OWNER, PER_PLANE), (4, 32));
    let mut limits = Limits::default();
    let platform: Vec<Permits> = (0..PER_OWNER)
        .map(|_| limits.admit(crate::state::PLATFORM).expect("room"))
        .collect();
    assert_eq!(
        limits.admit(crate::state::PLATFORM).err(),
        Some(Full::Owner),
        "a fifth of one owner waits"
    );
    // Other owners take what is left of the Plane's 32, four each.
    let tenants: Vec<String> = (0..7).map(|tenant| format!("tenant-{tenant}")).collect();
    let mut running: Vec<Permits> = Vec::new();
    for tenant in &tenants {
        for _ in 0..PER_OWNER {
            running.push(limits.admit(tenant).expect("room"));
        }
    }
    assert_eq!(platform.len() + running.len(), PER_PLANE);
    assert_eq!(
        limits.admit("another").err(),
        Some(Full::Plane),
        "the 33rd fetch of the Authority Plane waits, whatever its owner"
    );
    // One ends: its owner, and the Plane, have room again.
    drop(platform.into_iter().next());
    let _again = limits
        .admit(crate::state::PLATFORM)
        .expect("room given back");
}
