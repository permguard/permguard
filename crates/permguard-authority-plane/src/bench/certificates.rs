// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The certificates the Authority Plane gave a token, end to end on a whole Authority
//! (`req1-iam-community.md` Revocation, Certificate revoked): each is recorded with its first token
//! and until it ends, so a CRL denies its key whatever became of its tokens.
//!
//! Each case runs on a volume and, as `…_on_postgresql`, on PostgreSQL.

#![allow(clippy::expect_used, clippy::panic)]

use super::*;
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
            &Listed::from([(proof.issuer.clone(), [proof.serial.clone()].into())]),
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
            issuer: proof.issuer.clone(),
            serial: proof.serial.clone(),
            anchor: proof.anchor.clone(),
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

/// Each case on `postgresql-s3` (SEC-042), its state on a schema of its own.
mod sec_042_on_postgresql {
    #[test]
    fn sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not_on_postgresql() {
        super::super::on_postgresql(
            "sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not_on_postgresql",
            super::sec_008_a_certificate_given_a_token_is_recorded_and_an_svid_is_not,
        );
    }
}
