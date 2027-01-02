// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The certificates the Authority Plane gave a token, end to end on a whole Authority
//! (`req1-iam-community.md` Revocation, Certificate revoked): each is recorded with its first token
//! and until it ends, so a CRL denies its key whatever became of its tokens.
//!
//! Each case runs on a volume and, as `…_on_postgresql`, on PostgreSQL.

#![allow(clippy::expect_used, clippy::panic)]

use super::revocations::{fact_uint, replayed};
use super::*;
use crate::identity_sources::settings::{MAX_CRL_BYTES, Material};
use crate::revocations::Revoked;
use crate::tokens::{Listed, SeenCertificate};
use permguard_host_core::x509;

/// What the certificate `der`, signed by `ca`, proves.
fn proof_of(der: &[u8], ca: &Ca) -> x509::Proof {
    x509::verify_named(&[der.to_vec()], &[ca.der()], None, now())
        .expect("it chains")
        .proof()
}

/// The records a CRL of the CA of `proof` that lists its serial finds.
fn recorded(bench: &Bench, proof: &x509::Proof) -> Vec<SeenCertificate> {
    bench
        .tokens
        .certificates(
            &Listed::from([(
                proof.path[0].issuer_key.clone(),
                [proof.serial.clone()].into(),
            )]),
            now(),
        )
        .expect("the certificates read")
}

/// SEC-008: a certificate of an `x509` source is recorded with its token, whole and until its end
/// and the clock skew, though its source holds no CRL yet; one refused is not, and an SVID, which
/// no CRL revokes, neither.
#[test]
fn sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not() {
    const ORDERS: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/orders";
    const ORDERS_SVID: &str = "spiffe://acme.com/ns/application/orders";

    let bench = bench("certificates-recorded");
    bench.seed(billing_entry());
    let (certificate, _) = bench.ca.issue(BILLING);
    let proof = proof_of(&certificate, &bench.ca);
    let asking = |certificate: &[u8], name: &str| TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: name.to_owned(),
        resource: Some(DP.to_owned()),
        chain: vec![certificate.to_vec()],
        ..TokenRequest::default()
    };
    bench
        .issue(&asking(&certificate, BILLING))
        .expect("a token");
    assert_eq!(
        recorded(&bench, &proof),
        vec![SeenCertificate {
            source: "platform/acme-ca".to_owned(),
            certificate: proof.certificate.clone(),
            issuer_key: proof.path[0].issuer_key.clone(),
            serial: proof.serial.clone(),
            key: proof.key.clone(),
            until: proof.not_after + permguard_host::authz::access_tokens::CLOCK_SKEW,
        }]
    );

    let (stranger, _) = bench.ca.issue(LUCIA);
    bench
        .issue(&asking(&stranger, LUCIA))
        .expect_err("no identity of it");
    assert!(recorded(&bench, &proof_of(&stranger, &bench.ca)).is_empty());

    let trust_domain = Ca::new("acme SPIRE", None);
    bench.trust(&spiffe_source(
        Tenant::Platform,
        "acme-spire",
        &trust_domain,
    ));
    bench.seed(Identity {
        subject: Some(ORDERS_SVID.to_owned()),
        ..identity_admitting(
            ORDERS,
            "acme-spire",
            &[(
                DP,
                &[&format!(
                    "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                )],
            )],
        )
    });
    let (svid, _) = trust_domain.issue(ORDERS_SVID);
    bench.issue(&asking(&svid, ORDERS_SVID)).expect("a token");
    assert!(
        recorded(&bench, &proof_of(&svid, &trust_domain)).is_empty(),
        "no CRL revokes an SVID"
    );
}

/// The bound: a source that records as many certificates as it may refuses a new one
/// `rate_limited`, `429`, saying so to the caller without naming the source, and in the log naming
/// it; the store's suite proves that it refuses that one alone.
#[test]
fn a_certificate_past_its_source_s_bound_is_rate_limited_and_said_in_the_log() {
    let bench = bench("certificates-full");
    bench.seed(billing_entry());
    let request = Bench::certified(&bench.ca, BILLING, Some(DP));
    bench.commits.fill(true);
    let mut refused = None;
    let said = logged(|| refused = bench.issue(&request).err());
    let refused = refused.expect("refused");
    assert_eq!(
        (refused.error(), refused.status(), refused.reason()),
        (codes::host::RATE_LIMITED, 429, codes::host::RATE_LIMITED)
    );
    assert_eq!(
        refused.description(),
        "too many certificates are recorded until they end: ask again later"
    );
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("authority.certificates_saturated"))
        .collect();
    assert_eq!(lines.len(), 1, "{said}");
    assert!(
        lines[0].contains("identity_source=platform/acme-ca"),
        "{said}"
    );
    bench.commits.fill(false);
    bench.issue(&request).expect("once records end");
}

/// What the gauge of the certificates recorded read each time it was set.
#[derive(Debug, Default)]
struct Measured(Mutex<Vec<f64>>);

impl permguard_core::Recorder for Measured {
    fn record(
        &self,
        metric: &permguard_core::Metric,
        labels: &[permguard_core::Label<'_>],
        value: f64,
    ) {
        assert_eq!(
            metric.name(),
            crate::authority::CERTIFICATES_RECORDED.name()
        );
        assert!(labels.is_empty(), "no label names a source");
        self.0.lock().expect("the values").push(value);
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// The bound is seen before it is met: the gauge reads what the source nearest to it records, and
/// past 80 % of it the log names the source, once until it is below again.
#[test]
fn what_a_source_records_is_measured_and_said_once_past_80_percent() {
    let bench = bench("certificates-measured");
    let most = crate::tokens::MAX_CERTIFICATES_PER_SOURCE as u64;
    let near = most / 10 * 8;
    let read = Arc::new(Measured::default());
    let metrics = permguard_core::Metrics::new(Arc::<Measured>::clone(&read));
    let measure = |now: u64| {
        let said = logged(|| bench.authority.measure_certificates(&metrics, now));
        let lines: Vec<String> = said
            .lines()
            .filter(|line| line.contains("authority.certificates_near_bound"))
            .map(str::to_owned)
            .collect();
        (read.0.lock().expect("the values").last().copied(), lines)
    };
    assert_eq!(measure(now()), (Some(0.0), vec![]), "none recorded");

    let mut recorded = recorded_of(&bench.ca, "acme-ca", near);
    let last = recorded.pop().expect("one");
    let end = last.until;
    bench.tokens.seed(recorded);
    bench.tokens.seed(recorded_of(&bench.ca, "orders-ca", 3));
    assert_eq!(
        measure(now()),
        (Some((near - 1) as f64), vec![]),
        "below 80 %"
    );
    bench.tokens.seed(vec![last]);
    let (value, lines) = measure(now());
    assert_eq!(value, Some(near as f64));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("identity_source=platform/acme-ca")
            && lines[0].contains(&format!("recorded={near}"))
            && lines[0].contains(&format!("most={most}")),
        "{lines:?}"
    );
    assert_eq!(measure(now()), (Some(near as f64), vec![]), "said once");

    // Their certificates end: below again, and the next time is said again.
    assert_eq!(measure(end), (Some(0.0), vec![]), "all ended");
    bench.tokens.seed(
        recorded_of(&bench.ca, "acme-ca", near)
            .into_iter()
            .map(|seen| SeenCertificate {
                until: end + 60,
                ..seen
            })
            .collect(),
    );
    assert_eq!(measure(end).1.len(), 1, "said again");
}

/// A CRL of each of `cas`, PEM: the one of the CA listed first lists `revoked`, the others none.
/// Every CA of a source that checks CRLs needs one.
fn crls(cas: &[&Ca], revoked: &[&[u8]]) -> serde_json::Value {
    cas.iter()
        .enumerate()
        .map(|(at, ca)| {
            let revoked = if at == 0 { revoked } else { &[] };
            serde_json::json!({ "pem": ca.crl_pem(revoked) })
        })
        .collect()
}

/// The settings of an `x509` source that holds `anchors` and, when some are given, `crls`.
fn holding(anchors: &[&Ca], crls: Option<serde_json::Value>) -> serde_json::Value {
    let pem: String = anchors.iter().map(|ca| ca.pem()).collect();
    let mut settings = serde_json::json!({ "anchor": { "pem": pem } });
    if let Some(crls) = crls {
        settings["crl"] = crls;
    }
    settings
}

/// Writes `settings` in the source `name` of `platform`, as its administrator does, and answers how
/// many tokens that revoked.
fn rewrite(bench: &Bench, name: &str, settings: serde_json::Value) -> u64 {
    bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            name,
            write(source_body(name, "x509", settings)),
        )
        .expect("written")
        .answer
        .tokens_revoked
}

/// The keys denied, each with the source whose CRL denied it and the serial it names.
fn denied(bench: &Bench) -> Vec<(String, String, String)> {
    bench
        .authority
        .revocations()
        .all()
        .expect("read")
        .into_iter()
        .map(|revoked| match revoked {
            Revoked::Key {
                thumbprint,
                identity_source,
                serial,
                ..
            } => (thumbprint, identity_source, serial),
            other => panic!("a key: {other:?}"),
        })
        .collect()
}

/// A whole Authority whose clock the test moves: it starts a day back, so that the bench reopened,
/// which reads the system's clock, reads a later time.
struct Timed {
    bench: Bench,
    wall: Arc<permguard_core::time::ManualClock>,
    monotonic: Arc<permguard_host::time::ManualMonotonic>,
}

impl Timed {
    fn new(tag: &str) -> Self {
        let wall = Arc::new(permguard_core::time::ManualClock::at(
            i64::try_from(now() - 86_400).expect("a time"),
        ));
        let monotonic = Arc::new(permguard_host::time::ManualMonotonic::default());
        let bench = bench_at(
            tag,
            AssuranceProfile::Development,
            Authorization::permissive(),
            Arc::new(TimeGuard::new(
                Arc::clone(&wall) as Arc<dyn permguard_core::time::Clock>,
                Arc::clone(&monotonic) as Arc<dyn permguard_host::time::Monotonic>,
                std::time::Duration::from_secs(30),
            )),
        );
        bench.seed(identity(
            DP,
            &[(CP, &["data-plane-member@plane/control/*"])],
        ));
        Self {
            bench,
            wall,
            monotonic,
        }
    }

    /// Eleven minutes pass: every token of a workload ends, which lives ten at most.
    fn outlive_the_tokens(&self) {
        self.wall.jump(11 * 60);
        self.monotonic
            .advance(std::time::Duration::from_secs(11 * 60));
        let at = u64::try_from(permguard_core::time::Clock::now(&*self.wall)).expect("a time");
        assert!(
            self.bench.tokens.live_tokens(at).expect("read").is_empty(),
            "no token is live"
        );
    }
}

/// A request of `DP` with `certificate`, toward the Control Plane.
fn presenting(certificate: &[u8]) -> TokenRequest {
    TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: DP.to_owned(),
        resource: Some(CP.to_owned()),
        chain: vec![certificate.to_vec()],
        ..TokenRequest::default()
    }
}

/// `certificate` gets no token, as any credential no source vouches for.
fn refused(bench: &Bench, certificate: &[u8], why: &str) {
    assert!(
        matches!(
            bench.issue(&presenting(certificate)),
            Err(TokenRefusal::InvalidClient)
        ),
        "{why}"
    );
}

/// SEC-008 and Revocation, Certificate revoked: a CRL denies the key of a certificate that got a
/// token, though every token of it has ended: a new certificate for that key gets none. A new key
/// gets its token.
#[test]
fn sec_008_a_crl_denies_the_key_of_a_certificate_whose_tokens_ended() {
    let timed = Timed::new("crl-tokens-ended");
    let bench = &timed.bench;
    let (certificate, key) = bench.ca.issue(DP);
    let proof = proof_of(&certificate, &bench.ca);
    bench.issue(&presenting(&certificate)).expect("a token");
    timed.outlive_the_tokens();

    let revoked = rewrite(
        bench,
        "acme-ca",
        holding(&[&bench.ca], Some(crls(&[&bench.ca], &[&certificate]))),
    );
    assert_eq!(revoked, 0, "none was left");
    assert_eq!(
        denied(bench),
        [(
            proof.key.expect("a thumbprint"),
            "platform/acme-ca".to_owned(),
            proof.serial
        )]
    );
    refused(
        bench,
        &bench.ca.issue_key(DP, &key),
        "a new certificate of the denied key",
    );
    bench
        .issue(&presenting(&bench.ca.issue(DP).0))
        .expect("a new key");
}

/// The same, the CRL read by the trust fetcher at the source's address.
#[test]
fn sec_008_a_crl_read_at_its_address_denies_the_key_of_a_certificate_whose_tokens_ended() {
    const URL: &str = "https://pki.acme.com/acme-ca.crl";

    let timed = Timed::new("crl-fetched-tokens-ended");
    let bench = &timed.bench;
    let mut fetched = x509_source(Tenant::Platform, "acme-ca", &bench.ca);
    fetched
        .settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": URL }]));
    bench.trust(&fetched);
    let keep = |revoked: &[&[u8]], issued: i32| {
        let crl = x509::pem_crl(&bench.ca.crl_pem_between(revoked, issued, 9999)).expect("a CRL");
        let held = bench
            .authority
            .identity_sources()
            .get(&SourceRef {
                tenant: Tenant::Platform,
                name: "acme-ca".to_owned(),
            })
            .expect("read")
            .expect("held");
        bench
            .authority
            .keep_fetched(&held, URL, crate::fetcher::Read::Crl(crl))
            .expect("kept")
    };
    keep(&[], 2021);
    let (certificate, key) = bench.ca.issue(DP);
    bench.issue(&presenting(&certificate)).expect("a token");
    timed.outlive_the_tokens();

    assert_eq!(
        keep(&[&certificate], 2022),
        crate::authority::Kept::Stored { revoked: 0 }
    );
    assert_eq!(denied(bench).len(), 1);
    refused(
        bench,
        &bench.ca.issue_key(DP, &key),
        "a new certificate of the denied key",
    );
}

/// D-053: a fetched CRL the published document has no room for is not kept, and its source says so,
/// but what it lists is revoked: the key of each certificate that got a token is denied and its
/// tokens end. Read again it writes nothing more, until a certificate it lists gets a token under
/// the CRL held; the next CRL that fits is kept, and a serial it no longer lists stays denied.
#[test]
fn sec_008_a_crl_past_what_a_host_reads_denies_the_keys_it_lists_and_is_not_kept() {
    const URL: &str = "https://pki.acme.com/acme-ca.crl";

    let bench = bench("crl-past-what-a-host-reads");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    // What the Hosts' identity admits is published: two long CRLs leave no room for a third.
    let filling = Ca::new("filling CA", None);
    let crl = serde_json::json!({ "pem": filling.crl_pem_listing(11_000) });
    bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(source_body(
                "filling",
                "x509",
                serde_json::json!({ "anchor": { "pem": filling.pem() }, "crl": vec![crl; 2] }),
            )),
        )
        .expect("within what a Host reads");
    bench.admits_hosts(&["acme-ca", "filling"]);
    let mut fetched = x509_source(Tenant::Platform, "acme-ca", &bench.ca);
    fetched
        .settings
        .insert("crl".to_owned(), serde_json::json!([{ "url": URL }]));
    bench.trust(&fetched);
    let held = || {
        bench
            .authority
            .identity_sources()
            .get(&SourceRef {
                tenant: Tenant::Platform,
                name: "acme-ca".to_owned(),
            })
            .expect("read")
            .expect("held")
    };
    let material = || Material::of(&held()).expect("its material");
    let listing = |revoked: &[&[u8]], issued: i32| {
        x509::pem_crl(&bench.ca.crl_pem_between(revoked, issued, 9999)).expect("a CRL")
    };
    let keep = |crl: &[u8]| {
        bench
            .authority
            .keep_fetched(&held(), URL, crate::fetcher::Read::Crl(crl.to_vec()))
            .expect("judged")
    };
    let written = || {
        let records: usize = ["plane/authority", "plane/authority/tenant/platform"]
            .iter()
            .flat_map(|resource| {
                [
                    crate::identity_sources::actions::RECORDED,
                    crate::authority::actions::REVOCATION_RECORDED,
                ]
                .map(|action| bench.recorded(resource, action).len())
            })
            .sum();
        (
            bench.authority.identity_sources().revision().expect("read"),
            bench.authority.revocations().revision().expect("read"),
            records,
        )
    };
    let valid = || {
        let live = bench.tokens.live_tokens(now()).expect("read");
        live.iter()
            .filter(|token| token.status == crate::tokens::status::VALID)
            .count()
    };

    let first = listing(&[], 2021);
    assert_eq!(keep(&first), crate::authority::Kept::Stored { revoked: 0 });
    let (seen, seen_key) = bench.ca.issue(DP);
    let (unseen, unseen_key) = bench.ca.issue(DP);
    bench.issue(&presenting(&seen)).expect("a token");
    assert_eq!(valid(), 1);

    // Enough entries to pass what is left, and two certificates in all.
    let entries: Vec<&[u8]> = [seen.as_slice(), unseen.as_slice()]
        .into_iter()
        .cycle()
        .take(5_000)
        .collect();
    let long = listing(&entries, 2022);
    let crate::authority::Kept::Refused(why) = keep(&long) else {
        panic!("the published document has no room for it");
    };
    assert!(why.contains("past what a Host reads"), "{why}");
    let key_of = |certificate: &[u8]| proof_of(certificate, &bench.ca).key.expect("a key");
    let denied_keys =
        || -> Vec<String> { denied(&bench).into_iter().map(|(key, ..)| key).collect() };
    assert_eq!(denied_keys(), [key_of(&seen)]);
    assert_eq!(valid(), 0, "the token of the certificate it lists ended");
    refused(
        &bench,
        &bench.ca.issue_key(DP, &seen_key),
        "a new certificate of the denied key",
    );
    let pem = |der: &[u8]| crate::identity_sources::settings::crl_pem(der);
    assert_eq!(material().crls[URL], pem(&first), "the one held stays");
    assert_eq!(
        material().fetch_failed[URL].reason,
        crate::identity_sources::settings::FailedFetch::reason_of(&why),
        "its source says why it was not taken"
    );

    // Read again, as at every fetch: nothing is written.
    let before = written();
    assert_eq!(keep(&long), crate::authority::Kept::Refused(why.clone()));
    assert_eq!(written(), before);

    // A certificate never seen is judged by the CRL held; the CRL read denies it once it was seen.
    bench.issue(&presenting(&unseen)).expect("a token");
    assert_eq!(keep(&long), crate::authority::Kept::Refused(why));
    let mut both = vec![key_of(&seen), key_of(&unseen)];
    both.sort();
    let mut keys = denied_keys();
    keys.sort();
    assert_eq!(keys, both);
    assert_eq!(valid(), 0);

    // One that fits is kept, and what it no longer lists stays denied.
    let short = listing(&[], 2023);
    assert_eq!(keep(&short), crate::authority::Kept::Stored { revoked: 0 });
    assert_eq!(material().crls[URL], pem(&short));
    assert!(material().fetch_failed.is_empty());
    for key in [&seen_key, &unseen_key] {
        refused(
            &bench,
            &bench.ca.issue_key(DP, key),
            "a new certificate of a denied key",
        );
    }
}

/// The same once every list is retired with its tokens, as a restore for disaster recovery does,
/// and the store is opened again.
#[test]
fn sec_008_a_crl_read_past_a_restore_denies_the_key_of_a_certificate_used_before() {
    let timed = Timed::new("crl-restored");
    let (certificate, key) = timed.bench.ca.issue(DP);
    timed
        .bench
        .issue(&presenting(&certificate))
        .expect("a token");
    timed
        .bench
        .tokens
        .retire_every_list("restore", now())
        .expect("retired");
    let bench = timed
        .bench
        .reopen(Authorization::permissive(), Extensions::community());
    assert!(bench.tokens.list_ids().expect("read").is_empty());

    rewrite(
        &bench,
        "acme-ca",
        holding(&[&bench.ca], Some(crls(&[&bench.ca], &[&certificate]))),
    );
    assert_eq!(denied(&bench).len(), 1);
    refused(
        &bench,
        &bench.ca.issue_key(DP, &key),
        "a new certificate of the denied key",
    );
}

/// A key of two certificates is denied when one of them is revoked, no token of either live: the
/// other, which no CRL lists, gets none.
#[test]
fn sec_008_a_key_of_two_certificates_is_denied_when_one_is_revoked() {
    let timed = Timed::new("crl-two-certificates");
    let bench = &timed.bench;
    let (first, key) = bench.ca.issue(DP);
    let second = bench.ca.issue_key(DP, &key);
    for certificate in [&first, &second] {
        bench.issue(&presenting(certificate)).expect("a token");
    }
    timed.outlive_the_tokens();
    rewrite(
        bench,
        "acme-ca",
        holding(&[&bench.ca], Some(crls(&[&bench.ca], &[&first]))),
    );
    assert_eq!(denied(bench).len(), 1, "one key, once");
    refused(bench, &second, "the other certificate of the key");
}

/// A CRL revokes a certificate by the CA that signed it and by its serial number: of two CAs of one
/// source, each with a certificate numbered 5, the CRL of the first ends the tokens and denies the
/// key of its own, and leaves the other's.
#[test]
fn sec_008_a_crl_revokes_by_its_ca_and_its_serial() {
    let bench = bench("crl-ca-and-serial");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let other = Ca::new("acme CA 2", None);
    rewrite(
        &bench,
        "acme-ca",
        holding(&[&bench.ca, &other], Some(crls(&[&bench.ca, &other], &[]))),
    );
    let (ours, _) = bench.ca.issue_serial(DP, &[5]);
    let (theirs, _) = other.issue_serial(DP, &[5]);
    for certificate in [&ours, &theirs] {
        bench.issue(&presenting(certificate)).expect("a token");
    }

    assert_eq!(
        rewrite(
            &bench,
            "acme-ca",
            holding(
                &[&bench.ca, &other],
                Some(crls(&[&bench.ca, &other], &[&ours]))
            ),
        ),
        1,
        "the token of its own certificate alone"
    );
    assert_eq!(
        denied(&bench),
        [(
            proof_of(&ours, &bench.ca).key.expect("a thumbprint"),
            "platform/acme-ca".to_owned(),
            "05".to_owned()
        )]
    );
    refused(&bench, &ours, "the certificate revoked");
    bench
        .issue(&presenting(&theirs))
        .expect("the other CA's certificate of the same number");
}

/// A CA that renewed its key under its own name is two anchors of one name: the CRL either signs
/// revokes what it lists, whichever of the two the source holds first.
#[test]
fn sec_008_a_crl_of_the_second_of_two_anchors_of_one_name_revokes_what_it_lists() {
    let bench = bench("crl-renewed-ca");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let renewed = Ca::new("acme CA", None);
    let anchors = [&bench.ca, &renewed];
    rewrite(
        &bench,
        "acme-ca",
        holding(&anchors, Some(crls(&anchors, &[]))),
    );
    let (certificate, _) = renewed.issue(DP);
    bench.issue(&presenting(&certificate)).expect("a token");
    assert_eq!(
        rewrite(
            &bench,
            "acme-ca",
            holding(
                &anchors,
                Some(crls(&[&renewed, &bench.ca], &[&certificate]))
            ),
        ),
        1
    );
    assert_eq!(denied(&bench).len(), 1);
}

/// A CA is its public key, not its name: of two anchors of one name, each with a certificate
/// numbered 5, the CRL of the first ends the token and denies the key of its own, and leaves the
/// other's.
#[test]
fn sec_008_a_crl_of_one_of_two_anchors_of_one_name_leaves_the_other_s_certificates() {
    let bench = bench("crl-namesake-anchors");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let namesake = Ca::new("acme CA", None);
    let anchors = [&bench.ca, &namesake];
    rewrite(
        &bench,
        "acme-ca",
        holding(&anchors, Some(crls(&anchors, &[]))),
    );
    let (ours, _) = bench.ca.issue_serial(DP, &[5]);
    let (theirs, _) = namesake.issue_serial(DP, &[5]);
    for certificate in [&ours, &theirs] {
        bench.issue(&presenting(certificate)).expect("a token");
    }
    assert_eq!(
        rewrite(
            &bench,
            "acme-ca",
            holding(&anchors, Some(crls(&anchors, &[&ours]))),
        ),
        1,
        "the token of its own certificate alone"
    );
    assert_eq!(
        denied(&bench),
        [(
            proof_of(&ours, &bench.ca).key.expect("a thumbprint"),
            "platform/acme-ca".to_owned(),
            "05".to_owned()
        )]
    );
    bench
        .issue(&presenting(&theirs))
        .expect("the namesake's certificate of the same number");
}

/// A CA is its public key, not its certificate: renewed with the same key and given to another
/// source of its tenant, its CRL denies the key of a certificate that got a token under the
/// certificate it had before.
#[test]
fn sec_008_a_ca_renewed_with_its_key_and_moved_still_denies() {
    let timed = Timed::new("crl-ca-renewed-moved");
    let bench = &timed.bench;
    let (certificate, _) = bench.ca.issue(DP);
    bench.issue(&presenting(&certificate)).expect("a token");
    timed.outlive_the_tokens();

    let renewed = bench.ca.renewed();
    let mut moved = x509_source(Tenant::Platform, "payments-ca", &renewed);
    moved
        .settings
        .insert("crl".to_owned(), crls(&[&renewed], &[&certificate]));
    bench.trust(&moved);
    any_change(bench);
    assert_eq!(
        denied(bench),
        [(
            proof_of(&certificate, &bench.ca).key.expect("a thumbprint"),
            "platform/payments-ca".to_owned(),
            proof_of(&certificate, &bench.ca).serial
        )]
    );
}

/// The CA that signs certificates below its root: one source is anchored at the root and proves
/// them, another at that CA and holds its CRL, which denies what the first gave a token.
#[test]
fn sec_008_a_crl_of_an_intermediate_s_source_denies_what_its_root_s_source_proved() {
    let timed = Timed::new("crl-root-and-intermediate");
    let bench = &timed.bench;
    let root = Ca::root("corporate root");
    let issuing = root.intermediate("corporate issuing CA");
    rewrite(bench, "acme-ca", holding(&[&root], None));
    let (certificate, _) = issuing.issue(DP);
    bench
        .issue(&TokenRequest {
            chain: vec![certificate.clone(), issuing.der()],
            ..presenting(&certificate)
        })
        .expect("a token");
    timed.outlive_the_tokens();

    let mut below = x509_source(Tenant::Platform, "issuing-ca", &issuing);
    below
        .settings
        .insert("crl".to_owned(), crls(&[&issuing], &[&certificate]));
    bench.trust(&below);
    any_change(bench);
    assert_eq!(
        denied(bench),
        [(
            proof_of(&certificate, &issuing).key.expect("a thumbprint"),
            "platform/issuing-ca".to_owned(),
            proof_of(&certificate, &issuing).serial
        )]
    );
}

/// How a source that holds a CRL stands when a certificate the CRL lists asks another source of its
/// tenant for a token.
#[derive(Debug, Clone, Copy)]
enum Stands {
    Disabled,
    Retired,
}

/// Disables or retires the source `name` of `platform`, as its administrator does.
fn stand(bench: &Bench, name: &str, stands: Stands) {
    let action = || crate::authority::IdentitySourceAction {
        expected_revision: None,
        plan: None,
        idempotency: permguard_core::idempotency::Idempotency::none(),
    };
    match stands {
        Stands::Disabled => bench
            .authority
            .set_identity_source_state(&operator(), "platform", name, false, action())
            .map(|_| ()),
        Stands::Retired => bench
            .authority
            .retire_identity_source(&operator(), "platform", name, action())
            .map(|_| ()),
    }
    .expect("its state is set");
}

/// `/token` and the denials keep one rule: a certificate listed by a CRL that a source of its
/// tenant holds gets no token under another source that proves it and holds no CRL, whatever the
/// state of the one that does; another tenant's CRL refuses nothing here.
#[test]
fn sec_008_a_crl_of_a_source_disabled_or_retired_refuses_what_another_source_proves() {
    for stands in [Stands::Disabled, Stands::Retired] {
        let bench = bench("crl-of-another-source");
        bench.seed(identity(
            DP,
            &[(CP, &["data-plane-member@plane/control/*"])],
        ));
        let root = Ca::root("corporate root");
        let issuing = root.intermediate("corporate issuing CA");
        rewrite(&bench, "acme-ca", holding(&[&root], None));
        // Neither got a token when the CRL that lists both is written: no key of them is denied.
        let (certificate, _) = issuing.issue(DP);
        let (elsewhere, _) = issuing.issue(DP);
        let asking = |certificate: &[u8]| TokenRequest {
            chain: vec![certificate.to_vec(), issuing.der()],
            ..presenting(certificate)
        };
        let below = |tenant: Tenant| {
            let mut source = x509_source(tenant, "issuing-ca", &issuing);
            source.settings.insert(
                "crl".to_owned(),
                crls(&[&issuing], &[&certificate, &elsewhere]),
            );
            source
        };
        bench.trust(&below(crate::test_account()));
        bench
            .issue(&asking(&elsewhere))
            .expect("another tenant's CRL");
        bench
            .authority
            .identity_sources()
            .change(
                None,
                IdentitySourcesChange {
                    written: Vec::new(),
                    removed: vec![below(crate::test_account()).reference()],
                },
                "bench",
                now(),
            )
            .expect("removed");

        bench.trust(&below(Tenant::Platform));
        stand(&bench, "issuing-ca", stands);
        assert!(
            matches!(
                bench.issue(&asking(&certificate)),
                Err(TokenRefusal::InvalidClient)
            ),
            "{stands:?}"
        );
        bench
            .issue(&asking(&issuing.issue(DP).0))
            .expect("one no CRL lists");
    }
}

/// The other order: the certificate got its token before the source that is disabled or retired
/// held the CRL that lists it. Its token ends and its key is denied.
#[test]
fn sec_008_a_crl_of_a_source_disabled_or_retired_denies_what_another_source_proved() {
    for stands in [Stands::Disabled, Stands::Retired] {
        let bench = bench("crl-of-another-source-after");
        bench.seed(identity(
            DP,
            &[(CP, &["data-plane-member@plane/control/*"])],
        ));
        let root = Ca::root("corporate root");
        let issuing = root.intermediate("corporate issuing CA");
        rewrite(&bench, "acme-ca", holding(&[&root], None));
        bench.trust(&x509_source(Tenant::Platform, "issuing-ca", &issuing));
        let (certificate, key) = issuing.issue(DP);
        let asking = |certificate: &[u8]| TokenRequest {
            chain: vec![certificate.to_vec(), issuing.der()],
            ..presenting(certificate)
        };
        bench.issue(&asking(&certificate)).expect("a token");
        stand(&bench, "issuing-ca", stands);
        // A retired source is never written again through the API: an import writes it whole.
        let mut source = x509_source(Tenant::Platform, "issuing-ca", &issuing);
        source
            .settings
            .insert("crl".to_owned(), crls(&[&issuing], &[&certificate]));
        source.state = match stands {
            Stands::Disabled => SourceState::Disabled,
            Stands::Retired => SourceState::Retired,
        };
        bench.trust(&source);
        any_change(&bench);
        assert_eq!(denied(&bench).len(), 1, "{stands:?}");
        assert_eq!(valid_tokens(&bench, DP), 0, "{stands:?}");
        assert!(
            matches!(
                bench.issue(&asking(&issuing.issue_key(DP, &key))),
                Err(TokenRefusal::InvalidClient)
            ),
            "{stands:?}: a new certificate of the denied key"
        );
    }
}

/// A CRL counts for every certificate its CA signed, an intermediate CA's too: one revoked by a
/// root whose CRL another source of the tenant holds gives no new token below it; the tokens given
/// before end at their own time, since none of them is the intermediate's.
#[test]
fn sec_008_an_intermediate_revoked_by_another_source_s_crl_gets_no_new_token() {
    let bench = bench("crl-intermediate");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let root = Ca::root("corporate root");
    let issuing = root.intermediate("corporate issuing CA");
    rewrite(&bench, "acme-ca", holding(&[&root], None));
    let (certificate, _) = issuing.issue(DP);
    let asked = TokenRequest {
        chain: vec![certificate.clone(), issuing.der()],
        ..presenting(&certificate)
    };
    bench.issue(&asked).expect("a token");
    let mut before = x509_source(Tenant::Platform, "corporate-root", &root);
    before
        .settings
        .insert("crl".to_owned(), crls(&[&root], &[&issuing.der()]));
    before.state = SourceState::Retired;
    bench.trust(&before);
    any_change(&bench);
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
    assert!(denied(&bench).is_empty(), "no key of it got a token");
    assert_eq!(valid_tokens(&bench, DP), 1, "until its own end");
}

/// A change of a source that changes no CRL: every change reads every CRL held. The source takes
/// another CA each time, since a change that asks for what is held already writes nothing.
fn any_change(bench: &Bench) {
    bench.trust(&x509_source(
        Tenant::Platform,
        "another-ca",
        &Ca::new("another CA", None),
    ));
    rewrite(
        bench,
        "another-ca",
        holding(&[&Ca::new("another CA 2", None)], None),
    );
}

/// A CA given to another source of its tenant still denies: the CRL the new source holds finds
/// what its certificates obtained under the old one, by their anchor. The same CA in another tenant
/// denies nothing of this one's, nor does another CA of the same name.
#[test]
fn sec_008_a_ca_moved_to_another_source_still_denies() {
    let timed = Timed::new("crl-ca-moved");
    let bench = &timed.bench;
    let moved = Ca::new("corporate CA", None);
    bench.trust(&x509_source(Tenant::Platform, "corporate-ca", &moved));
    bench.seed(identity_admitting(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/corporate-dp-01",
        "corporate-ca",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    const CORPORATE_DP: &str =
        "permguard://acme.com/global/eu-west-1/platform/data-plane/corporate-dp-01";
    let (certificate, _) = moved.issue_serial(CORPORATE_DP, &[5]);
    bench
        .issue(&TokenRequest {
            client_id: CORPORATE_DP.to_owned(),
            ..presenting(&certificate)
        })
        .expect("a token");
    timed.outlive_the_tokens();

    // The old source takes another CA; the CA is the new source's.
    let next = Ca::new("corporate CA 2", None);
    bench.trust(&x509_source(Tenant::Platform, "corporate-ca", &next));
    let namesake = Ca::new("corporate CA", None);
    let with_crl = |tenant: Tenant, name: &str, ca: &Ca| {
        let mut source = x509_source(tenant, name, ca);
        source
            .settings
            .insert("crl".to_owned(), crls(&[ca], &[&certificate]));
        source
    };
    for (source, why) in [
        (
            with_crl(crate::test_account(), "team-ca", &moved),
            "another tenant's",
        ),
        (
            with_crl(Tenant::Platform, "legacy", &namesake),
            "another CA of the name",
        ),
    ] {
        bench.trust(&source);
        any_change(bench);
        assert!(denied(bench).is_empty(), "{why}");
    }
    bench.trust(&with_crl(Tenant::Platform, "payments-ca", &moved));
    any_change(bench);
    assert_eq!(
        denied(bench),
        [(
            proof_of(&certificate, &moved).key.expect("a thumbprint"),
            "platform/payments-ca".to_owned(),
            "05".to_owned()
        )]
    );
}

/// A CRL written in a source that is disabled denies at once the key of a certificate it proved
/// before: enabled again, the source gives the key no token.
#[test]
fn sec_008_a_disabled_source_s_crl_denies() {
    let timed = Timed::new("crl-disabled");
    let bench = &timed.bench;
    let corporate = Ca::new("corporate CA", None);
    bench.trust(&x509_source(Tenant::Platform, "corporate-ca", &corporate));
    let other = "permguard://acme.com/global/eu-west-1/platform/data-plane/corporate-dp-01";
    bench.seed(identity_admitting(
        other,
        "corporate-ca",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asking = |certificate: &[u8]| TokenRequest {
        client_id: other.to_owned(),
        ..presenting(certificate)
    };
    let (certificate, key) = corporate.issue(other);
    bench.issue(&asking(&certificate)).expect("a token");
    timed.outlive_the_tokens();
    let set = |enable: bool| {
        bench
            .authority
            .set_identity_source_state(
                &operator(),
                "platform",
                "corporate-ca",
                enable,
                crate::authority::IdentitySourceAction {
                    expected_revision: None,
                    plan: None,
                    idempotency: permguard_core::idempotency::Idempotency::none(),
                },
            )
            .expect("its state is set")
    };
    set(false);
    rewrite(
        bench,
        "corporate-ca",
        holding(&[&corporate], Some(crls(&[&corporate], &[&certificate]))),
    );
    assert_eq!(denied(bench).len(), 1);
    set(true);
    assert!(matches!(
        bench.issue(&asking(&corporate.issue_key(other, &key))),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .issue(&asking(&corporate.issue(other).0))
        .expect("a new key");
}

/// A CRL written while a token is issued on the certificate it lists, the first the certificate
/// gets: the change waits for the issue, which has read the source without the CRL, and then finds
/// its record. The key is denied and the token ends.
#[test]
fn sec_008_a_crl_written_beside_an_issue_denies_the_key_of_its_certificate() {
    let bench = bench("crl-beside-issue");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let (certificate, _) = bench.ca.issue(DP);
    let asked = presenting(&certificate);
    let listing = holding(&[&bench.ca], Some(crls(&[&bench.ca], &[&certificate])));

    let (ended, change) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        bench.identities.arm();
        let issuing = scope.spawn(|| bench.issue(&asked));
        // The issue has read the source, which holds no CRL, and holds there.
        bench.identities.wait_reached();
        let bench = &bench;
        scope.spawn(move || {
            rewrite(bench, "acme-ca", listing);
            let _ = ended.send(());
        });
        // The change runs as far as it can: to the turn the issue holds.
        let _ = change.recv_timeout(Pausing::HELD_FOR);
        bench.identities.release();
        issuing
            .join()
            .expect("the issue ended")
            .expect("issued before the change");
    });
    assert_eq!(denied(&bench).len(), 1, "the key is denied");
    assert_eq!(valid_tokens(&bench, DP), 0, "its token ends");
}

/// `at` as a CRL lists a serial: the shortest octets DER writes it in, lower-case hex, the sign
/// octet before a first bit set.
fn serial_of(at: u64) -> String {
    let bytes: Vec<u8> = at
        .to_be_bytes()
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();
    let sign = if bytes[0] >= 0x80 { "00" } else { "" };
    format!("{sign}{}", permguard_core::encoding::hex(&bytes))
}

/// The certificates numbered 1 to `count` of `ca`, each of its own key, recorded under the source
/// `source` of `platform`.
fn recorded_of(ca: &Ca, source: &str, count: u64) -> Vec<SeenCertificate> {
    let (model, _) = ca.issue(DP);
    let proof = proof_of(&model, ca);
    let issuer_key = &proof.path[0].issuer_key;
    (1..=count)
        .map(|at| SeenCertificate {
            source: format!("platform/{source}"),
            certificate: format!("x5t-{issuer_key}-{at}"),
            issuer_key: issuer_key.clone(),
            serial: serial_of(at),
            // As long as a thumbprint is.
            key: Some(format!("{at:0>43}").replacen("000000", &issuer_key[..6], 1)),
            until: proof.not_after,
        })
        .collect()
}

/// A thousand keys denied by one CRL, in one change: one number of the space's `security_seq`, and
/// a record for as many keys as one carries, which a replay reads back whole; the time it takes is
/// printed.
#[test]
fn sec_008_a_crl_of_a_thousand_certificates_denies_their_keys_in_one_change() {
    const KEYS: u64 = 1_000;

    let bench = bench("crl-thousand");
    let recorded = recorded_of(&bench.ca, "acme-ca", KEYS);
    bench.tokens.seed(recorded.clone());
    let crl = serde_json::json!([{ "pem": bench.ca.crl_pem_listing(KEYS) }]);
    let started = std::time::Instant::now();
    rewrite(&bench, "acme-ca", holding(&[&bench.ca], Some(crl)));
    println!("{KEYS} keys denied by one CRL in {:?}", started.elapsed());
    assert_eq!(denied(&bench).len() as u64, KEYS);

    let records = bench.recorded(
        "plane/authority",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    assert_eq!(
        records.len(),
        1_000_usize.div_ceil(crate::revocations::KEYS_A_RECORD),
        "not one a key"
    );
    let numbers: std::collections::BTreeSet<u64> = records
        .iter()
        .map(|record| fact_uint(record, "security_number"))
        .collect();
    assert_eq!(numbers.len(), 1, "one change");
    let parts: Vec<(u64, u64)> = records
        .iter()
        .map(|record| (fact_uint(record, "part"), fact_uint(record, "parts")))
        .collect();
    assert_eq!(parts, [(2, 5), (3, 5), (4, 5), (5, 5)], "past the source's");
    let carried: std::collections::BTreeSet<String> = records
        .iter()
        .flat_map(|record| replayed(record).revoked())
        .map(|revoked| match revoked {
            Revoked::Key { thumbprint, .. } => thumbprint,
            other => panic!("a key: {other:?}"),
        })
        .collect();
    assert_eq!(
        carried,
        recorded.into_iter().filter_map(|seen| seen.key).collect(),
        "every key, and no other"
    );
}

/// No CRL is refused for how many keys it denies: a source whose sixteen CRLs, each as large as
/// one may be, deny more than one frame of a volume's journal holds, sixteen mebibytes, is written,
/// and every key is denied. How long the change takes, a `/token` asked beside it waits, and one
/// takes once the CRLs are held, on a certificate of another CA and of one of theirs, is printed.
#[test]
fn sec_008_crls_that_deny_more_than_a_frame_holds_are_written() {
    const CAS: usize = 16;
    /// What one CRL lists: as many entries as 256 KiB hold.
    const LISTED: u64 = 12_470;
    /// Of those, the certificates that got a token.
    const EACH: u64 = 6_000;
    // As long a name as a source may have: each key denied names it.
    let name = format!("corporate-{}", "a".repeat(53));

    let bench = bench("crl-past-a-frame");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    // One the source admits that is no Plane's: the sources of those are published, in a document
    // of one mebibyte.
    let workload =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
    bench.seed(identity_admitting(
        workload,
        &name,
        &[(
            DP,
            &["evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*"],
        )],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    let cas: Vec<Ca> = (0..CAS)
        .map(|at| Ca::new(&format!("corporate CA {at}"), None))
        .collect();
    let of: Vec<&Ca> = cas.iter().collect();
    bench.trust(&x509_source(Tenant::Platform, &name, &cas[0]));
    for ca in &cas {
        bench.tokens.seed(recorded_of(ca, &name, EACH));
    }
    let listings: Vec<String> = cas.iter().map(|ca| ca.crl_pem_listing(LISTED)).collect();
    let octets = permguard_host_core::x509::pem_crl(&listings[0])
        .expect("a CRL")
        .len();
    assert!(
        (MAX_CRL_BYTES - 2_048..=MAX_CRL_BYTES).contains(&octets),
        "a CRL of {octets} octets is not a full one"
    );
    let crls: serde_json::Value = listings
        .iter()
        .map(|pem| serde_json::json!({ "pem": pem }))
        .collect();

    let timed = |asked: &TokenRequest| {
        let started = std::time::Instant::now();
        bench.issue(asked).expect("issued");
        started.elapsed()
    };
    let before = timed(&asked);
    let (took, waited) = std::thread::scope(|scope| {
        let change = scope.spawn(|| {
            let started = std::time::Instant::now();
            rewrite(&bench, &name, holding(&of, Some(crls)));
            started.elapsed()
        });
        // Asked once the change is under way.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let waited = timed(&asked);
        (change.join().expect("the change ends"), waited)
    });
    println!(
        "{} keys denied by {CAS} CRLs of {LISTED} entries in {took:?}; a /token took {before:?} \
         before, {waited:?} beside it, {:?} after it and {:?} on one of their certificates",
        CAS as u64 * EACH,
        timed(&asked),
        timed(&Bench::certified(&cas[0], workload, Some(DP)))
    );

    let held = bench.authority.revocations().all().expect("read");
    assert_eq!(held.len() as u64, CAS as u64 * EACH);
    let bytes: usize = held
        .iter()
        .map(|revoked| serde_json::to_string(revoked).expect("JSON").len())
        .sum();
    assert!(
        bytes > crate::cbor::MAX_RECORD_BYTES,
        "{bytes} bytes fit one frame: the test proves nothing"
    );
}

/// What stops between the key denied and the CRL stored leaves the key denied, never a CRL in force
/// whose key is not, and the change made again completes it; what stops between the CRL stored and
/// its tokens leaves the tokens, which a start ends.
#[test]
fn sec_008_a_crash_inside_a_crl_s_change_leaves_no_revoked_key_undenied() {
    use permguard_core::fault::{self, Fault};

    let bench = bench("crl-crash");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let (certificate, _) = bench.ca.issue(DP);
    bench.issue(&presenting(&certificate)).expect("a token");
    let source = || {
        write(source_body(
            "acme-ca",
            "x509",
            holding(&[&bench.ca], Some(crls(&[&bench.ca], &[&certificate]))),
        ))
    };
    let update = || {
        bench
            .authority
            .update_identity_source(&operator(), "platform", "acme-ca", source())
    };
    let data = bench.root.join("plane");
    {
        let _stopped = fault::inject(data.join("tenants"), Fault::WriteFails);
        update().expect_err("the source is not written");
    }
    assert_eq!(denied(&bench).len(), 1, "the key is denied");
    assert_eq!(valid_tokens(&bench, DP), 1, "its source is as it was");
    {
        let _stopped = fault::inject(data.join("lists"), Fault::WriteFails);
        update().expect_err("the tokens are not written");
    }
    assert_eq!(valid_tokens(&bench, DP), 1);
    let complete = || {
        crate::completion::complete_revocations(
            &*bench.tokens,
            &**bench.authority.identity_sources(),
            &**bench.authority.revocations(),
            bench.authority.kinds(),
            now(),
        )
        .expect("completed")
    };
    assert_eq!(complete(), 1);
    assert_eq!(valid_tokens(&bench, DP), 0);
    assert_eq!(complete(), 0, "running it twice is running it once");
    assert_eq!(denied(&bench).len(), 1);
}

/// Each case on `postgresql-s3` (SEC-042), its state on a schema of its own.
mod sec_042_on_postgresql {
    #[test]
    fn what_a_source_records_is_measured_and_said_once_past_80_percent_on_postgresql() {
        super::super::on_postgresql(
            "what_a_source_records_is_measured_and_said_once_past_80_percent_on_postgresql",
            super::what_a_source_records_is_measured_and_said_once_past_80_percent,
        );
    }

    #[test]
    fn sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not_on_postgresql",
            super::sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not,
        );
    }

    #[test]
    fn sec_008_a_crl_past_what_a_host_reads_denies_the_keys_it_lists_and_is_not_kept_on_postgresql()
    {
        super::super::on_postgresql(
            "sec_008_a_crl_past_what_a_host_reads_denies_the_keys_it_lists_and_is_not_kept_on_postgresql",
            super::sec_008_a_crl_past_what_a_host_reads_denies_the_keys_it_lists_and_is_not_kept,
        );
    }

    #[test]
    fn sec_008_a_crl_denies_the_key_of_a_certificate_whose_tokens_ended_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_crl_denies_the_key_of_a_certificate_whose_tokens_ended_on_postgresql",
            super::sec_008_a_crl_denies_the_key_of_a_certificate_whose_tokens_ended,
        );
    }

    #[test]
    fn sec_008_a_crl_read_at_its_address_denies_the_key_of_a_certificate_whose_tokens_ended_on_postgresql()
     {
        super::super::on_postgresql(
            "sec_008_a_crl_read_at_its_address_denies_the_key_of_a_certificate_whose_tokens_ended_on_postgresql",
            super::sec_008_a_crl_read_at_its_address_denies_the_key_of_a_certificate_whose_tokens_ended,
        );
    }

    #[test]
    fn sec_008_a_crl_read_past_a_restore_denies_the_key_of_a_certificate_used_before_on_postgresql()
    {
        super::super::on_postgresql(
            "sec_008_a_crl_read_past_a_restore_denies_the_key_of_a_certificate_used_before_on_postgresql",
            super::sec_008_a_crl_read_past_a_restore_denies_the_key_of_a_certificate_used_before,
        );
    }

    #[test]
    fn sec_008_a_key_of_two_certificates_is_denied_when_one_is_revoked_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_key_of_two_certificates_is_denied_when_one_is_revoked_on_postgresql",
            super::sec_008_a_key_of_two_certificates_is_denied_when_one_is_revoked,
        );
    }

    #[test]
    fn sec_008_a_crl_revokes_by_its_ca_and_its_serial_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_crl_revokes_by_its_ca_and_its_serial_on_postgresql",
            super::sec_008_a_crl_revokes_by_its_ca_and_its_serial,
        );
    }

    #[test]
    fn sec_008_a_crl_of_the_second_of_two_anchors_of_one_name_revokes_what_it_lists_on_postgresql()
    {
        super::super::on_postgresql(
            "sec_008_a_crl_of_the_second_of_two_anchors_of_one_name_revokes_what_it_lists_on_postgresql",
            super::sec_008_a_crl_of_the_second_of_two_anchors_of_one_name_revokes_what_it_lists,
        );
    }

    #[test]
    fn sec_008_a_crl_of_one_of_two_anchors_of_one_name_leaves_the_other_s_certificates_on_postgresql()
     {
        super::super::on_postgresql(
            "sec_008_a_crl_of_one_of_two_anchors_of_one_name_leaves_the_other_s_certificates_on_postgresql",
            super::sec_008_a_crl_of_one_of_two_anchors_of_one_name_leaves_the_other_s_certificates,
        );
    }

    #[test]
    fn sec_008_a_ca_renewed_with_its_key_and_moved_still_denies_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_ca_renewed_with_its_key_and_moved_still_denies_on_postgresql",
            super::sec_008_a_ca_renewed_with_its_key_and_moved_still_denies,
        );
    }

    #[test]
    fn sec_008_a_crl_of_an_intermediate_s_source_denies_what_its_root_s_source_proved_on_postgresql()
     {
        super::super::on_postgresql(
            "sec_008_a_crl_of_an_intermediate_s_source_denies_what_its_root_s_source_proved_on_postgresql",
            super::sec_008_a_crl_of_an_intermediate_s_source_denies_what_its_root_s_source_proved,
        );
    }

    #[test]
    fn sec_008_a_crl_of_a_source_disabled_or_retired_refuses_what_another_source_proves_on_postgresql()
     {
        super::super::on_postgresql(
            "sec_008_a_crl_of_a_source_disabled_or_retired_refuses_what_another_source_proves_on_postgresql",
            super::sec_008_a_crl_of_a_source_disabled_or_retired_refuses_what_another_source_proves,
        );
    }

    #[test]
    fn sec_008_a_crl_of_a_source_disabled_or_retired_denies_what_another_source_proved_on_postgresql()
     {
        super::super::on_postgresql(
            "sec_008_a_crl_of_a_source_disabled_or_retired_denies_what_another_source_proved_on_postgresql",
            super::sec_008_a_crl_of_a_source_disabled_or_retired_denies_what_another_source_proved,
        );
    }

    #[test]
    fn sec_008_an_intermediate_revoked_by_another_source_s_crl_gets_no_new_token_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_an_intermediate_revoked_by_another_source_s_crl_gets_no_new_token_on_postgresql",
            super::sec_008_an_intermediate_revoked_by_another_source_s_crl_gets_no_new_token,
        );
    }

    #[test]
    fn sec_008_a_ca_moved_to_another_source_still_denies_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_ca_moved_to_another_source_still_denies_on_postgresql",
            super::sec_008_a_ca_moved_to_another_source_still_denies,
        );
    }

    #[test]
    fn sec_008_a_disabled_source_s_crl_denies_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_disabled_source_s_crl_denies_on_postgresql",
            super::sec_008_a_disabled_source_s_crl_denies,
        );
    }

    #[test]
    fn sec_008_a_crl_of_a_thousand_certificates_denies_their_keys_in_one_change_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_crl_of_a_thousand_certificates_denies_their_keys_in_one_change_on_postgresql",
            super::sec_008_a_crl_of_a_thousand_certificates_denies_their_keys_in_one_change,
        );
    }

    #[test]
    fn sec_008_crls_that_deny_more_than_a_frame_holds_are_written_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_crls_that_deny_more_than_a_frame_holds_are_written_on_postgresql",
            super::sec_008_crls_that_deny_more_than_a_frame_holds_are_written,
        );
    }

    #[test]
    fn sec_008_a_crl_written_beside_an_issue_denies_the_key_of_its_certificate_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_crl_written_beside_an_issue_denies_the_key_of_its_certificate_on_postgresql",
            super::sec_008_a_crl_written_beside_an_issue_denies_the_key_of_its_certificate,
        );
    }
}
