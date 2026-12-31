// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SEC-072, a failed fetch seen without the log (`req1-iam-community.md` One CA, one source; The
//! bundle: an endpoint or a fixed root, Failure; `req4-egress-proxy-otlp-tls.md` Part 2,
//! Observed), on a whole Authority: a fetch that fails is kept on its source, `fetch_failed` of
//! the address it reads, with why and since when, once for each reason, its last good material
//! still serving; `get` shows it; the next fetch of that address kept, or its material held read
//! again unchanged, clears it; and the fetcher's loop counts each failure by its material.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use super::*;
use crate::authority::Kept;
use crate::fetcher::{Egress, FETCH_FAILURES, Failure, Proxied, Read, Refused};
use crate::identity_sources::settings::{FailedFetch, MAX_FAILED_FETCH_REASON, Material, pem_of};
use permguard_authority_contract::management::FetchFailed;

const ACME_CA: &str = "acme-ca";
const ROOT_CRL: &str = "https://pki.acme.com/root.crl";
const ISSUING_CRL: &str = "https://pki.acme.com/issuing.crl";

/// The source `name` of `platform`, as the state holds it.
fn held(bench: &Bench, name: &str) -> IdentitySource {
    bench
        .authority
        .identity_sources()
        .get(&SourceRef {
            tenant: Tenant::Platform,
            name: name.to_owned(),
        })
        .expect("read")
        .expect("held")
}

/// The failed fetches `name` keeps, by their address.
fn failed(bench: &Bench, name: &str) -> BTreeMap<String, FailedFetch> {
    Material::of(&held(bench, name))
        .expect("its material")
        .fetch_failed
}

/// The security records of every change of the sources of `platform`, on either resource a
/// source of `platform` is recorded on.
fn recorded(bench: &Bench) -> usize {
    ["plane/authority", "plane/authority/tenant/platform"]
        .iter()
        .map(|resource| {
            bench
                .recorded(resource, crate::identity_sources::actions::RECORDED)
                .len()
        })
        .sum()
}

/// A CRL of `ca` listing `revoked`, issued in `issued`.
fn crl(ca: &Ca, revoked: &[&[u8]], issued: i32) -> Read {
    Read::Crl(
        permguard_host_core::x509::pem_crl(&ca.crl_pem_between(revoked, issued, 9999))
            .expect("a CRL"),
    )
}

/// SEC-072 on the Authority: an `x509` source reading two CRLs keeps each fetch that fails, by its
/// address, with why and since when, recorded in its tenant's trail as every change of it and
/// shown by `get`, while the CRLs it holds serve; the same reason again writes nothing, another
/// reason is recorded again; the other address's fetch kept leaves it, the material of its
/// address read again unchanged clears it, and so does the next fetch of it kept. A source that
/// changed meanwhile, or that is not `active`, records nothing.
fn sec_072_a_failed_fetch_is_kept_on_its_source_once_for_each_reason() {
    let bench = bench("sec-072-kept");
    let mut source = x509_source(Tenant::Platform, ACME_CA, &bench.ca);
    source.settings.insert(
        "crl".to_owned(),
        serde_json::json!([{ "url": ROOT_CRL }, { "url": ISSUING_CRL }]),
    );
    bench.trust(&source);
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    let keep = |url: &str, read: Read| {
        bench
            .authority
            .keep_fetched(&held(&bench, ACME_CA), url, read)
            .expect("judged")
    };
    let fail = |url: &str, reason: &str| {
        bench
            .authority
            .keep_failed(&held(&bench, ACME_CA), url, reason)
            .expect("judged")
    };
    let revision = || bench.authority.identity_sources().revision().expect("read");
    let got = || {
        bench
            .authority
            .get_identity_source(&operator(), "platform", ACME_CA)
            .expect("read")
            .fetch_failed
    };
    // An ECDSA signature differs at every signing: the same CRL is these bytes, read again.
    let (root_crl, issuing_crl) = (crl(&bench.ca, &[], 2021), crl(&bench.ca, &[], 2021));
    assert_eq!(
        keep(ROOT_CRL, root_crl.clone()),
        Kept::Stored { revoked: 0 }
    );
    assert_eq!(
        keep(ISSUING_CRL, issuing_crl.clone()),
        Kept::Stored { revoked: 0 }
    );
    bench.issue(&asked).expect("issued under the CRLs read");
    assert_eq!(got(), Vec::new(), "no fetch failed yet");

    // The root CRL's address answers no more: kept on the source, why and since when.
    let unreachable = format!("{ROOT_CRL}: connecting: Connection refused (os error 61)");
    let (before, records, since) = (revision(), recorded(&bench), now());
    assert_eq!(fail(ROOT_CRL, &unreachable), Kept::Stored { revoked: 0 });
    let first = failed(&bench, ACME_CA)
        .remove(ROOT_CRL)
        .expect("the failure is kept on the source");
    assert_eq!(first.reason, unreachable);
    assert!(
        (since..=now()).contains(&first.at),
        "{} since {since}",
        first.at
    );
    assert!(revision() > before, "the failure is a change of the source");
    assert_eq!(
        recorded(&bench),
        records + 1,
        "recorded in its tenant's trail"
    );
    assert_eq!(
        got(),
        vec![FetchFailed {
            url: ROOT_CRL.to_owned(),
            at: first.at,
            reason: unreachable.clone(),
        }],
        "`get` shows it"
    );
    bench
        .issue(&asked)
        .expect("the CRLs held serve while the fetch fails");

    // The same failure again, on its schedule: nothing is written.
    let (before, records) = (revision(), recorded(&bench));
    assert_eq!(fail(ROOT_CRL, &unreachable), Kept::Unchanged);
    assert_eq!(revision(), before, "once for each reason");
    assert_eq!(recorded(&bench), records);
    assert_eq!(
        failed(&bench, ACME_CA)[ROOT_CRL],
        first,
        "since it first failed"
    );

    // Another reason is recorded again, since then.
    let answered = format!("{ROOT_CRL} answered 503 Service Unavailable");
    assert_eq!(fail(ROOT_CRL, &answered), Kept::Stored { revoked: 0 });
    let second = failed(&bench, ACME_CA)[ROOT_CRL].clone();
    assert_eq!(second.reason, answered);
    assert!(second.at >= first.at);
    assert_eq!(recorded(&bench), records + 1);

    // The other address's fetch kept, or failing, touches its own entry only.
    assert_eq!(keep(ISSUING_CRL, issuing_crl.clone()), Kept::Unchanged);
    assert_eq!(failed(&bench, ACME_CA)[ROOT_CRL], second);
    let timed_out = format!("{ISSUING_CRL}: no complete answer within 10s");
    assert_eq!(fail(ISSUING_CRL, &timed_out), Kept::Stored { revoked: 0 });
    assert_eq!(
        got()
            .iter()
            .map(|failed| failed.url.as_str())
            .collect::<Vec<_>>(),
        [ISSUING_CRL, ROOT_CRL],
        "each address failing, by its address"
    );

    // The root CRL held, read again unchanged, clears its failure: the address answers again.
    let records = recorded(&bench);
    assert_eq!(keep(ROOT_CRL, root_crl), Kept::Stored { revoked: 0 });
    assert_eq!(
        failed(&bench, ACME_CA).keys().collect::<Vec<_>>(),
        [ISSUING_CRL]
    );
    assert_eq!(
        recorded(&bench),
        records + 1,
        "the clearing is a change too"
    );
    // The next CRL of the issuing address kept clears its own.
    assert_eq!(
        keep(ISSUING_CRL, crl(&bench.ca, &[], 2022)),
        Kept::Stored { revoked: 0 }
    );
    assert_eq!(failed(&bench, ACME_CA), BTreeMap::new());
    assert_eq!(got(), Vec::new());
    assert_eq!(
        held(&bench, ACME_CA)
            .material
            .as_ref()
            .and_then(|material| material.get("fetch_failed")),
        None,
        "nothing of the failures is left in the material"
    );
    // Cleared, the same reason is a failure again.
    assert_eq!(fail(ROOT_CRL, &unreachable), Kept::Stored { revoked: 0 });

    // A reason past its bound is kept cut, within it.
    let long = format!("{ROOT_CRL}: {}", "é".repeat(MAX_FAILED_FETCH_REASON));
    assert_eq!(fail(ROOT_CRL, &long), Kept::Stored { revoked: 0 });
    let cut = failed(&bench, ACME_CA)[ROOT_CRL].reason.clone();
    assert!(cut.len() <= MAX_FAILED_FETCH_REASON, "{}", cut.len());
    assert!(cut.starts_with(ROOT_CRL) && cut.ends_with('…'), "{cut}");
    assert_eq!(
        fail(ROOT_CRL, &long),
        Kept::Unchanged,
        "judged as it is kept"
    );

    // The source changed meanwhile, or not `active`: the failure of the fetch planned before is
    // of no use, and nothing is written.
    let planned = held(&bench, ACME_CA);
    let mut changed = planned.clone();
    changed
        .settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": ROOT_CRL }]));
    bench.trust(&changed);
    let before = revision();
    assert_eq!(
        bench
            .authority
            .keep_failed(&planned, ISSUING_CRL, "an address it no longer reads")
            .expect("judged"),
        Kept::Stale
    );
    bench.trust(&IdentitySource {
        state: SourceState::Disabled,
        ..changed
    });
    assert_eq!(fail(ROOT_CRL, "another reason"), Kept::Stale);
    assert_eq!(revision(), before + 1, "only the bench's own change");
}

#[test]
fn sec_072_a_failed_fetch_is_kept_on_its_source_once_for_each_reason_on_a_volume() {
    sec_072_a_failed_fetch_is_kept_on_its_source_once_for_each_reason();
}

#[test]
fn sec_072_a_failed_fetch_is_kept_on_its_source_once_for_each_reason_on_postgresql() {
    on_postgresql(
        "sec_072_a_failed_fetch_is_kept_on_its_source_once_for_each_reason_on_postgresql",
        sec_072_a_failed_fetch_is_kept_on_its_source_once_for_each_reason,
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

/// What a test's metrics recorded: each counter by its name and its labels, `name=value` joined.
#[derive(Debug, Default)]
struct Counted(Mutex<BTreeMap<(String, String), f64>>);

impl Counted {
    fn of(&self, metric: &permguard_core::Metric, labels: &str) -> f64 {
        self.0
            .lock()
            .expect("the counters")
            .get(&(metric.name().to_owned(), labels.to_owned()))
            .copied()
            .unwrap_or_default()
    }
}

impl permguard_core::Recorder for Counted {
    fn record(
        &self,
        metric: &permguard_core::Metric,
        labels: &[permguard_core::Label<'_>],
        value: f64,
    ) {
        let labels = labels
            .iter()
            .map(|(name, value)| format!("{}={value}", name.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        *self
            .0
            .lock()
            .expect("the counters")
            .entry((metric.name().to_owned(), labels))
            .or_default() += value;
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// A `spiffe` source of `platform`, `name`, of `trust_domain`, reading its bundle from `url` and
/// holding `ca`'s, read 400 seconds ago: due again.
fn endpoint(name: &str, trust_domain: &str, url: &str, ca: &Ca) -> IdentitySource {
    IdentitySource {
        tenant: Tenant::Platform,
        r#type: crate::identity_sources::test_type(Tenant::Platform),
        name: name.to_owned(),
        kind: crate::identity_sources::SPIFFE.to_owned(),
        state: SourceState::Active,
        settings: settings(serde_json::json!({
            "trust_domain": trust_domain,
            "bundle": { "url": url },
            "map": [{
                "spiffe": format!("spiffe://{trust_domain}/ns/application/{{name}}"),
                "permguard": format!("{POOL}/workload/{{name}}"),
            }],
        })),
        material: Material {
            bundle_at: Some(now() - 400),
            roots: vec![pem_of(&ca.der())],
            sequence: Some(7),
            refresh_hint: Some(300),
            ..Material::default()
        }
        .kept()
        .expect("kept"),
    }
}

/// SEC-072 through the fetcher's loop: every fetch that fails, unreachable or its answer not kept,
/// is kept on its own source, the material it holds left as it was, shown by `get`, and counted
/// by `permguard_authority_fetch_failures_total` by its material, once a failure; a fetch that
/// reads counts nothing and keeps no failure.
fn sec_072_the_fetcher_keeps_and_counts_each_failed_fetch() {
    use crate::fetcher::tests::Answers;
    use crate::identity_sources::oidc::{discovery_url, tests::source};

    const ACME_BUNDLE: &str = "https://spire.acme.com/bundle";
    const PARTNER_BUNDLE: &str = "https://spire.partner.example/bundle";
    const SUPPLIER_BUNDLE: &str = "https://spire.supplier.example/bundle";
    const JWKS: &str = "https://login.acme.com/keys";

    let bench = Arc::new(bench("sec-072-loop"));
    let (acme, partner, supplier) = (
        Ca::new("acme SPIRE", None),
        Ca::new("partner SPIRE", None),
        Ca::new("supplier SPIRE", None),
    );
    let mut crls = x509_source(Tenant::Platform, ACME_CA, &bench.ca);
    crls.settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": ROOT_CRL }]));
    let rules = serde_json::json!([{
        "subject": "pipeline/{name}",
        "permguard": format!("{POOL}/workload/{{name}}"),
    }]);
    let discovered = source(Tenant::Platform, "corp-idp", rules.clone(), None);
    let mut named = source(Tenant::Platform, "login-idp", rules, None);
    named.settings.insert(
        "issuer".to_owned(),
        serde_json::json!("https://login.acme.com"),
    );
    named
        .settings
        .insert("jwks".to_owned(), serde_json::json!({ "url": JWKS }));
    for source in [
        endpoint("acme-spire", "acme.com", ACME_BUNDLE, &acme),
        endpoint("partner-spire", "partner.example", PARTNER_BUNDLE, &partner),
        endpoint(
            "supplier-spire",
            "supplier.example",
            SUPPLIER_BUNDLE,
            &supplier,
        ),
        crls,
        discovered,
        named,
    ] {
        bench.trust(&source);
    }
    let mut answers = Answers::default();
    answers.0.insert(
        ACME_BUNDLE.to_owned(),
        Ok(permguard_host_core::spiffe::testing::bundle_json(&[acme.der()], 8, 300).into_bytes()),
    );
    answers.0.insert(
        PARTNER_BUNDLE.to_owned(),
        Err(Refused::new(
            PARTNER_BUNDLE,
            Failure::Status {
                status: "502 Bad Gateway".to_owned(),
                redirect: false,
            },
        )),
    );
    answers.0.insert(
        SUPPLIER_BUNDLE.to_owned(),
        Err(Egress::default()
            .admits(SUPPLIER_BUNDLE, "10.20.0.7".parse().expect("an address"))
            .expect_err("a private address")),
    );
    // Read, and not kept: a CRL no anchor of the source signed.
    answers.0.insert(
        ROOT_CRL.to_owned(),
        Ok(Ca::new("another CA", None).crl_pem(&[]).into_bytes()),
    );
    // The issuers answer nothing: their discovery document and JWKS are unreachable.
    let counted = Arc::new(Counted::default());
    let metrics =
        permguard_core::Metrics::new(Arc::clone(&counted) as Arc<dyn permguard_core::Recorder>);
    let failing = [
        "partner-spire",
        "supplier-spire",
        ACME_CA,
        "corp-idp",
        "login-idp",
    ];
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let network = Arc::new(Counting::new(answers));
    let discovery = discovery_url(crate::identity_sources::oidc::tests::ISSUER);
    // Each fetch of these addresses fails, unreachable, refused or its answer not kept: the
    // failures of a material are the fetches of its addresses, one each.
    let fetches = |material: &str| -> usize {
        let urls: &[&str] = match material {
            "bundle" => &[PARTNER_BUNDLE, SUPPLIER_BUNDLE],
            "crl" => &[ROOT_CRL],
            "discovery" => &[discovery.as_str()],
            "jwks" => &[JWKS],
            _ => &[],
        };
        urls.iter().map(|url| network.gets(url)).sum()
    };
    const MATERIALS: [&str; 4] = ["bundle", "crl", "discovery", "jwks"];
    let all_counted = || {
        MATERIALS.iter().all(|material| {
            counted.of(&FETCH_FAILURES, &format!("material={material}")) == fetches(material) as f64
        })
    };
    runtime.block_on(async {
        let looping = tokio::spawn(crate::fetcher::run(
            Shared(Arc::clone(&bench)),
            Arc::clone(&network) as Arc<dyn crate::fetcher::Fetch>,
            metrics,
        ));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let read = Material::of(&held(&bench, "acme-spire"))
                .expect("its material")
                .sequence
                == Some(8);
            if read && failing.iter().all(|name| !failed(&bench, name).is_empty()) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "every fetch was not read or kept as failed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        looping.abort();
        // No fetch starts any more; one already running ends, and is counted, on its own.
        while !all_counted() {
            assert!(
                std::time::Instant::now() < deadline,
                "a failed fetch was not counted"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });

    let only = |name: &str| {
        let mut failures = failed(&bench, name);
        assert_eq!(failures.len(), 1, "{name}: {failures:?}");
        failures.pop_first().expect("one")
    };
    let (url, partner_failed) = only("partner-spire");
    assert_eq!(
        (url.as_str(), partner_failed.reason.as_str()),
        (
            PARTNER_BUNDLE,
            format!("{PARTNER_BUNDLE} answered 502 Bad Gateway").as_str()
        )
    );
    assert_eq!(
        Material::of(&held(&bench, "partner-spire"))
            .expect("its material")
            .roots,
        [pem_of(&partner.der())],
        "the last good bundle is left as it was"
    );
    let (url, supplier_failed) = only("supplier-spire");
    assert_eq!(url, SUPPLIER_BUNDLE);
    assert_eq!(
        supplier_failed.reason,
        format!(
            "{SUPPLIER_BUNDLE}: refused by the egress rules: an address of its host is not one \
             they admit"
        )
    );
    let (url, crl_failed) = only(ACME_CA);
    assert_eq!(url, ROOT_CRL);
    assert!(
        crl_failed
            .reason
            .contains("signed by no anchor of its source"),
        "what was read and not kept says why: {}",
        crl_failed.reason
    );
    assert!(
        !crl_failed.reason.contains("internal") && !crl_failed.reason.contains("Api("),
        "the sentence safe for any wire alone: {}",
        crl_failed.reason
    );
    assert_eq!(
        only("corp-idp").0,
        discovery_url(crate::identity_sources::oidc::tests::ISSUER)
    );
    assert_eq!(only("login-idp").0, JWKS);
    assert_eq!(
        failed(&bench, "acme-spire"),
        BTreeMap::new(),
        "a fetch that read keeps none"
    );
    assert_eq!(
        bench
            .authority
            .get_identity_source(&operator(), "platform", "partner-spire")
            .expect("read")
            .fetch_failed,
        vec![FetchFailed {
            url: PARTNER_BUNDLE.to_owned(),
            at: partner_failed.at,
            reason: partner_failed.reason.clone(),
        }]
    );
    // Each failed fetch counted once, by its material: the discovery document and the JWKS,
    // never held and unreachable, are asked again from a second (F8), as often as they failed.
    for material in MATERIALS {
        assert!(fetches(material) >= 1, "{material}: fetched");
        assert_eq!(
            counted.of(&FETCH_FAILURES, &format!("material={material}")),
            fetches(material) as f64,
            "{material}: once a failed fetch"
        );
    }
    // A refusal waits a minute and more: the held partner's, the supplier's the egress rules
    // refuse, and the CRL its checks refuse were each fetched once.
    for url in [PARTNER_BUNDLE, SUPPLIER_BUNDLE, ROOT_CRL] {
        assert_eq!(network.gets(url), 1, "{url}");
    }
}

/// `inner`, counting the fetches of each address.
struct Counting {
    inner: crate::fetcher::tests::Answers,
    gets: Mutex<BTreeMap<String, usize>>,
}

impl Counting {
    fn new(inner: crate::fetcher::tests::Answers) -> Self {
        Self {
            inner,
            gets: Mutex::new(BTreeMap::new()),
        }
    }

    /// How many times `url` was fetched.
    fn gets(&self, url: &str) -> usize {
        self.gets
            .lock()
            .expect("the fetches")
            .get(url)
            .copied()
            .unwrap_or_default()
    }
}

impl crate::fetcher::Fetch for Counting {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        endpoint: &'a crate::fetcher::Endpoint,
    ) -> permguard_core::BoxFuture<'a, Result<crate::fetcher::Fetched, Refused>> {
        *self
            .gets
            .lock()
            .expect("the fetches")
            .entry(url.to_owned())
            .or_default() += 1;
        self.inner.get(url, accept, endpoint)
    }
}

#[test]
fn sec_072_the_fetcher_keeps_and_counts_each_failed_fetch_on_a_volume() {
    sec_072_the_fetcher_keeps_and_counts_each_failed_fetch();
}

#[test]
fn sec_072_the_fetcher_keeps_and_counts_each_failed_fetch_on_postgresql() {
    on_postgresql(
        "sec_072_the_fetcher_keeps_and_counts_each_failed_fetch_on_postgresql",
        sec_072_the_fetcher_keeps_and_counts_each_failed_fetch,
    );
}

/// SEC-072, what a tenant reads (`req1-iam-community.md` One CA, one source, A reason a tenant
/// reads): a fetch failing on the operator's side, its host resolving to an address the egress
/// rules refuse, the egress proxy unreachable, refusing, answering 407 or reaching no address of
/// the host, is answered in a create's `jwks.not_fetched` and kept in `fetch_failed` by the
/// fetcher's loop as the address and what failed, by its kind: never the proxy's URL, host or
/// port, nor an address a name resolved to, which the warning `authority.fetch_failed` carries,
/// in the log, for the operator. The failures are made as the server package's fetcher makes them
/// (its SEC-072 test proves that through a real proxy); here, what each path keeps and logs.
fn sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved() {
    use crate::authority::FirstJwks;
    use crate::fetcher::read_once;
    use crate::fetcher::tests::Answers;
    use crate::identity_sources::OIDC;

    const PROXY: &str = "http://proxy.corp.test:3128";
    /// What a tenant never reads: the proxy, and every address a name resolved to.
    const UNSAID: [&str; 6] = [
        "proxy.corp.test",
        "3128",
        "10.20.0.7",
        "10.231.78.5",
        "198.51.100.",
        "2001:db8::",
    ];
    let keys = |name: &str| format!("https://{name}.example/keys");
    let proxied = |name: &str, how: Proxied, what: &str| {
        let url = keys(name);
        let detail = format!("{url}: the egress proxy {PROXY}: {what}");
        Refused::detailed(url, Failure::Proxy(how), detail)
    };
    let failures = [
        (
            "refused-idp",
            Egress::default()
                .admits(
                    &keys("refused-idp"),
                    "10.20.0.7".parse().expect("an address"),
                )
                .expect_err("a private address"),
            "refused by the egress rules: an address of its host is not one they admit",
        ),
        (
            "unreachable-idp",
            proxied(
                "unreachable-idp",
                Proxied::Failed,
                "connecting: no address accepted a connection: 10.231.78.5:3128: Connection \
                 refused (os error 61)",
            ),
            "not read: the platform's egress failed",
        ),
        (
            "forbidden-idp",
            proxied(
                "forbidden-idp",
                Proxied::Refused,
                "CONNECT 198.51.100.7:443: answered 403 Forbidden",
            ),
            "refused by the platform's egress",
        ),
        (
            "unauthorized-idp",
            proxied(
                "unauthorized-idp",
                Proxied::Failed,
                "CONNECT 198.51.100.8:443: answered 407 Proxy Authentication Required",
            ),
            "not read: the platform's egress failed",
        ),
        (
            "gateway-idp",
            proxied(
                "gateway-idp",
                Proxied::NoAddress,
                "CONNECT 198.51.100.9:443: answered 502 Bad Gateway; CONNECT [2001:db8::9]:443: \
                 answered 502 Bad Gateway",
            ),
            "the platform's egress reached no address of its host",
        ),
    ];
    let mut answers = Answers::default();
    for (name, refused, _) in &failures {
        answers.0.insert(keys(name), Err(refused.clone()));
    }
    let answers = Arc::new(answers);
    let bench = Arc::new(bench("sec-072-unsaid"));
    let body = |name: &str| {
        let mut source = crate::identity_sources::oidc::tests::source(
            Tenant::Platform,
            name,
            serde_json::json!([{
                "subject": "pipeline/{name}",
                "permguard": format!("{POOL}/workload/{{name}}"),
            }]),
            None,
        );
        source.settings.insert(
            "issuer".to_owned(),
            serde_json::json!(format!("https://{name}.example")),
        );
        source
            .settings
            .insert("jwks".to_owned(), serde_json::json!({ "url": keys(name) }));
        write(source_body(
            name,
            OIDC,
            serde_json::Value::Object(source.settings),
        ))
    };
    let mut answered = BTreeMap::new();
    let log = logged(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        // A create: its one fetch of the JWKS, as the route runs it after the commit.
        for (name, _, _) in &failures {
            let created = bench
                .authority
                .create_identity_source(&operator(), "platform", body(name))
                .expect("created whatever the network");
            let FirstJwks::Read(due) = bench.authority.first_jwks("platform", &created) else {
                panic!("{name}: its one fetch");
            };
            let read = runtime.block_on(read_once(&due, answers.as_ref()));
            let jwks = bench
                .authority
                .kept_first_jwks(&due, read)
                .expect("an oidc source's JWKS");
            answered.insert(*name, jwks.not_fetched.expect("why it read nothing"));
        }
        // The fetcher's loop: each failure kept on its source.
        runtime.block_on(async {
            let looping = tokio::spawn(crate::fetcher::run(
                Shared(Arc::clone(&bench)),
                Arc::clone(&answers) as Arc<dyn crate::fetcher::Fetch>,
                permguard_core::Metrics::none(),
            ));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while failures
                .iter()
                .any(|(name, _, _)| failed(&bench, name).is_empty())
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "every failed fetch was not kept"
                );
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            looping.abort();
        });
    });
    for (name, refused, what) in &failures {
        let reason = format!("{}: {what}", keys(name));
        assert_eq!(refused.to_string(), reason, "{name}");
        assert_eq!(answered[name], reason, "{name}: the create's answer");
        let kept = failed(&bench, name);
        assert_eq!(
            kept.get(&keys(name)).map(|failed| failed.reason.as_str()),
            Some(reason.as_str()),
            "{name}: fetch_failed"
        );
        for unsaid in UNSAID {
            assert!(!reason.contains(unsaid), "{name}: {unsaid} in {reason}");
        }
        // The operator reads it all: the proxy and the addresses, by the create's fetch and the
        // loop's.
        let said: Vec<&str> = log
            .lines()
            .filter(|line| {
                line.contains("event.name=\"authority.fetch_failed\"")
                    && line.contains(&format!("{} ", keys(name)))
            })
            .collect();
        assert!(
            said.len() >= 2,
            "{name}: the create's and the loop's\n{log}"
        );
        for line in said {
            assert!(line.contains(" WARN "), "{line}");
            assert!(line.contains(refused.detail()), "{name}: {line}");
            assert!(line.contains(&reason), "{name}: {line}");
        }
        let detail = refused.detail();
        assert!(
            if *name == "refused-idp" {
                detail.contains("10.20.0.7 is private")
            } else {
                detail.contains(PROXY)
            },
            "{name}: {detail}"
        );
    }
}

#[test]
fn sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved_on_a_volume() {
    sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved();
}

#[test]
fn sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved_on_postgresql() {
    on_postgresql(
        "sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved_on_postgresql",
        sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved,
    );
}

/// F8 (`req5-startup-and-lab-robustness.md`; `req1-iam-community.md` The bundle: an endpoint or
/// a fixed root, Refresh), what the fetcher's loop hands its schedule, on a whole Authority: of
/// four tenant sources holding no bundle yet, the one whose bundle is refused when kept, another
/// tenant's CA in it, and the one the egress rules refuse are refusals, waiting a minute and more
/// as a held source does; the one whose endpoint answers 503 and the one the platform's egress
/// proxy does not carry are failures, asked again a second on.
fn f8_a_refused_fetch_keeps_the_held_schedule_and_a_failed_one_is_asked_again_soon() {
    use crate::fetcher::tests::Answers;
    use crate::fetcher::{Due, Fault, Schedule, fetched};

    let bench = Arc::new(bench("f8-fault").with_account());
    let root = Ca::root("corp root");
    bench.trust(&x509_source(Tenant::Platform, "corp-pki", &root));
    let url = |name: &str| format!("https://spire.{name}.example/bundle");
    let reference = |name: &str| SourceRef {
        tenant: crate::test_account(),
        name: name.to_owned(),
    };
    let names = ["refused", "egress", "down", "proxied"];
    for name in names {
        bench.trust(&IdentitySource {
            tenant: crate::test_account(),
            r#type: None,
            name: name.to_owned(),
            kind: crate::identity_sources::SPIFFE.to_owned(),
            state: SourceState::Active,
            settings: settings(serde_json::json!({
                "trust_domain": format!("{name}.example"),
                "bundle": { "url": url(name) },
                "map": [{
                    "spiffe": format!("spiffe://{name}.example/{{name}}"),
                    "permguard": "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/{name}",
                }],
            })),
            material: None,
        });
    }
    let mut answers = Answers::default();
    answers.0.insert(
        url("refused"),
        Ok(permguard_host_core::spiffe::testing::bundle_json(&[root.der()], 1, 300).into_bytes()),
    );
    answers.0.insert(
        url("egress"),
        Err(Egress::default()
            .admits(&url("egress"), "10.20.0.7".parse().expect("an address"))
            .expect_err("a private address")),
    );
    answers.0.insert(
        url("down"),
        Err(Refused::new(
            url("down"),
            Failure::Status {
                status: "503 Service Unavailable".to_owned(),
                redirect: false,
            },
        )),
    );
    answers.0.insert(
        url("proxied"),
        Err(Refused::detailed(
            url("proxied"),
            Failure::Proxy(Proxied::Failed),
            "the proxy answered nothing in time",
        )),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let now = 1_000;
    for (name, fault) in [
        ("refused", Fault::Refused),
        ("egress", Fault::Refused),
        ("down", Fault::Failed),
        ("proxied", Fault::Failed),
    ] {
        let source = bench
            .authority
            .identity_sources()
            .get(&reference(name))
            .expect("read")
            .expect("held");
        let mut due = Due::of(&source).expect("its fetches");
        assert_eq!(due.len(), 1, "{name}: one address");
        let due = due.remove(0);
        let failed = runtime
            .block_on(fetched(&Shared(Arc::clone(&bench)), &answers, &due))
            .err()
            .unwrap_or_else(|| panic!("{name}: the fetch failed"));
        assert_eq!(failed.fault, fault, "{name}");
        let schedule = Schedule::default();
        schedule.failed(&due, failed.fault, now);
        match fault {
            Fault::Refused => assert!(
                !schedule.due(&due, now + 47) && schedule.due(&due, now + 72),
                "{name}: a minute, give or take a fifth"
            ),
            Fault::Failed => assert!(
                !schedule.due(&due, now) && schedule.due(&due, now + 1),
                "{name}: a second"
            ),
        }
    }
    // The refused bundle is kept on its source as why, the bundle refused never held.
    let refused = bench
        .authority
        .identity_sources()
        .get(&reference("refused"))
        .expect("read")
        .expect("held");
    let material = Material::of(&refused).expect("its material");
    assert!(material.roots.is_empty(), "nothing held");
    assert!(material.refused.is_some(), "why it was refused");
}

/// F8 (`req1-iam-community.md` The bundle: an endpoint or a fixed root, Refresh: "but when the
/// egress rules or the answer's checks refuse it"), the answer's own checks, on a whole Authority:
/// a CRL its source's anchors did not sign, on a source that holds no CRL, and a bundle whose
/// `spiffe_sequence` goes back, are refusals, the same answer failing them again, so they wait a
/// minute and more; a CRL the platform could not store, its revocation not committing, is a
/// failure, asked again a second on while its source holds no CRL. Each is not kept, and says
/// so in the same sentence as before.
fn f8_an_answer_its_checks_refuse_keeps_the_held_schedule_and_a_platform_failure_does_not() {
    use crate::authority::NotKept;
    use crate::fetcher::tests::Answers;
    use crate::fetcher::{Due, Fault, Schedule, fetched};

    const OTHER_CRL: &str = "https://pki.other.example/other.crl";
    const BACK_BUNDLE: &str = "https://spire.back.example/bundle";
    let bench = Arc::new(bench("f8-checks"));
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    // A live token under `acme-ca`, before it reads any CRL: a CRL listing its certificate
    // revokes it, which the token store must commit.
    bench.trust(&x509_source(Tenant::Platform, ACME_CA, &bench.ca));
    bench.issue(&asked).expect("issued");
    let mut crls = x509_source(Tenant::Platform, ACME_CA, &bench.ca);
    crls.settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": ROOT_CRL }]));
    bench.trust(&crls);
    let other = Ca::new("other CA", None);
    let mut unsigned = x509_source(Tenant::Platform, "other-ca", &other);
    unsigned
        .settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": OTHER_CRL }]));
    bench.trust(&unsigned);
    let spire = Ca::new("back SPIRE", None);
    bench.trust(&endpoint("back-spire", "back.example", BACK_BUNDLE, &spire));

    let mut answers = Answers::default();
    answers.0.insert(
        OTHER_CRL.to_owned(),
        Ok(Ca::new("a stranger", None).crl_pem(&[]).into_bytes()),
    );
    answers.0.insert(
        BACK_BUNDLE.to_owned(),
        Ok(permguard_host_core::spiffe::testing::bundle_json(&[spire.der()], 5, 300).into_bytes()),
    );
    answers.0.insert(
        ROOT_CRL.to_owned(),
        Ok(bench.ca.crl_pem(&[&asked.chain[0]]).into_bytes()),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let due = |name: &str| {
        let mut due = Due::of(&held(&bench, name)).expect("its fetches");
        assert_eq!(due.len(), 1, "{name}: one address");
        due.remove(0)
    };
    let now = 1_000;
    let fault_of = |name: &str| {
        let due = due(name);
        let failed = runtime
            .block_on(fetched(&Shared(Arc::clone(&bench)), &answers, &due))
            .err()
            .unwrap_or_else(|| panic!("{name}: not kept"));
        let schedule = Schedule::default();
        schedule.failed(&due, failed.fault, now);
        (failed.fault, failed.reason, schedule, due)
    };

    // A CRL no anchor of its source signed, the source holding none: a refusal.
    assert_eq!(next_read_of(&due("other-ca")), 0, "no CRL held");
    let (fault, reason, schedule, other_due) = fault_of("other-ca");
    assert_eq!(fault, Fault::Refused);
    assert!(!schedule.due(&other_due, now + 47) && schedule.due(&other_due, now + 72));
    assert!(
        reason.contains("signed by no anchor of its source"),
        "{reason}"
    );

    // A bundle that goes back: a refusal (its source holds a bundle, sequence 7).
    let (fault, reason, _, _) = fault_of("back-spire");
    assert_eq!(fault, Fault::Refused);
    assert!(reason.contains("never goes back"), "{reason}");

    // A CRL the platform could not store, the revocation it makes not committing: a failure. The
    // fetch is planned while its source holds no CRL, as the loop plans it.
    let root_due = due(ACME_CA);
    assert_eq!(next_read_of(&root_due), 0, "no CRL held");
    bench.commits.fail(true);
    let failed = runtime
        .block_on(fetched(&Shared(Arc::clone(&bench)), &answers, &root_due))
        .expect_err("its revocation does not commit");
    assert_eq!(failed.fault, Fault::Failed, "{}", failed.reason);
    let schedule = Schedule::default();
    schedule.failed(&root_due, failed.fault, now);
    assert!(!schedule.due(&root_due, now) && schedule.due(&root_due, now + 1));
    let read = Read::Crl(
        permguard_host_core::x509::pem_crl(&bench.ca.crl_pem(&[&asked.chain[0]])).expect("a CRL"),
    );
    let not_kept = bench
        .authority
        .keep_fetched(&root_due.source, ROOT_CRL, read)
        .expect_err("not stored");
    assert!(matches!(not_kept, NotKept::Failed(_)), "{not_kept:?}");
    bench.commits.fail(false);
}

/// When `due` is next read, as the schedule finds it from its source alone.
fn next_read_of(due: &crate::fetcher::Due) -> u64 {
    crate::fetcher::next_read(due, None)
}

#[test]
fn f8_a_refused_fetch_keeps_the_held_schedule_and_a_failed_one_is_asked_again_soon_on_a_volume() {
    f8_a_refused_fetch_keeps_the_held_schedule_and_a_failed_one_is_asked_again_soon();
}

#[test]
fn f8_a_refused_fetch_keeps_the_held_schedule_and_a_failed_one_is_asked_again_soon_on_postgresql() {
    on_postgresql(
        "f8_a_refused_fetch_keeps_the_held_schedule_and_a_failed_one_is_asked_again_soon_on_postgresql",
        f8_a_refused_fetch_keeps_the_held_schedule_and_a_failed_one_is_asked_again_soon,
    );
}

#[test]
fn f8_an_answer_its_checks_refuse_keeps_the_held_schedule_and_a_platform_failure_does_not_on_a_volume()
 {
    f8_an_answer_its_checks_refuse_keeps_the_held_schedule_and_a_platform_failure_does_not();
}

#[test]
fn f8_an_answer_its_checks_refuse_keeps_the_held_schedule_and_a_platform_failure_does_not_on_postgresql()
 {
    on_postgresql(
        "f8_an_answer_its_checks_refuse_keeps_the_held_schedule_and_a_platform_failure_does_not_on_postgresql",
        f8_an_answer_its_checks_refuse_keeps_the_held_schedule_and_a_platform_failure_does_not,
    );
}
