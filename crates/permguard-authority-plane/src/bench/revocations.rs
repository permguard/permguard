// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! DPoP-bound tokens and the Authority Plane's revocations, end to end on a whole Authority
//! (`req1-iam-community.md` Token profiles, Exchange a credential for a token step 7, Revocation):
//! one confirmation a token, the key a proof proves, and every revocation reaching the tokens it
//! rests on, whatever their `cnf`, each a security mutation with its `security_seq`.

#![allow(clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::idempotency::Idempotency;
use permguard_host::audit::record::{AuditRecord, FactValue};
use permguard_host::authz::dpop;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

use super::*;
use crate::authority::{DpopProof, RevokeHost, RevokeToken};
use crate::revocations::{Revocation, Revoked};
use crate::security::Mutation;
use permguard_host_core::x509;

/// The URL a proof sent to the bench's token endpoint names.
pub(super) const TOKEN_URL: &str = "https://authority.example:8443/authority/v1/token";
const HOST: &str =
    "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
const OTHER_HOST: &str =
    "permguard://acme.com/global/eu-west-1/platform/host/7d14c0e2-0000-7000-8000-0000000041b8";

/// A key that signs DPoP proofs: a P-256 key, as a workload's credential key is.
pub(crate) struct Prover(EcdsaKeyPair);

impl Prover {
    /// The prover of `key`, the private key of a credential.
    pub(super) fn of(key: &rcgen::KeyPair) -> Self {
        Self(
            EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &key.serialize_der(),
                &SystemRandom::new(),
            )
            .expect("a P-256 key"),
        )
    }

    /// A key of its own, no certificate's.
    pub(crate) fn new() -> Self {
        Self::of(&rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key"))
    }

    fn jwk(&self) -> serde_json::Value {
        let point = self.0.public_key().as_ref();
        serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        })
    }

    pub(super) fn jkt(&self) -> String {
        permguard_host_core::token::thumbprint(&self.jwk()).expect("a thumbprint")
    }

    /// A proof of a request to `htu` carrying `nonce`, with a `jti` of its own.
    pub(super) fn proof(&self, htu: &str, nonce: Option<&str>) -> String {
        let mut jti = [0u8; 16];
        SystemRandom::new().fill(&mut jti).expect("random");
        let mut claims = serde_json::json!({
            "jti": URL_SAFE_NO_PAD.encode(jti), "htm": "POST", "htu": htu, "iat": now(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::json!(nonce);
        }
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk()});
        let signing = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .0
            .sign(&SystemRandom::new(), signing.as_bytes())
            .expect("signed");
        format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    /// `request` with a proof of this key carrying the token endpoint's nonce.
    pub(super) fn proving(&self, bench: &Bench, request: &TokenRequest) -> TokenRequest {
        self.proving_to(&bench.authority, request)
    }

    /// [`Self::proving`], to the token endpoint of `authority`.
    pub(crate) fn proving_to(&self, authority: &Authority, request: &TokenRequest) -> TokenRequest {
        let nonce = authority.dpop_nonce().expect("a nonce");
        TokenRequest {
            dpop: Some(DpopProof {
                proof: self.proof(TOKEN_URL, Some(&nonce)),
                url: TOKEN_URL.to_owned(),
            }),
            ..request.clone()
        }
    }
}

/// A token request with the credential `certificate` for `uri`, toward `resource`.
fn with_certificate(certificate: &[u8], uri: &str, resource: &str) -> TokenRequest {
    TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: uri.to_owned(),
        resource: Some(resource.to_owned()),
        chain: vec![certificate.to_vec()],
        ..TokenRequest::default()
    }
}

fn refused_dpop(result: Result<serde_json::Value, TokenRefusal>) -> dpop::Refusal {
    match result {
        Err(TokenRefusal::Dpop(refusal)) => refusal,
        other => panic!("refused as a DPoP proof: {other:?}"),
    }
}

/// A caller whose token gives `tokens.read` and `tokens.revoke` on `plane/authority`.
fn revoker() -> Actor {
    bearer(
        MARIO,
        &[(&["tokens.read", "tokens.revoke"], "plane/authority")],
    )
}

fn revoke(identifier: &str) -> RevokeHost {
    RevokeHost {
        idempotency: Idempotency::none(),
        identifier: identifier.to_owned(),
    }
}

pub(super) fn fact_uint(record: &AuditRecord, name: &str) -> u64 {
    match record.facts.get(name) {
        Some(FactValue::Uint(value)) => *value,
        other => panic!("{name}: {other:?}"),
    }
}

fn fact_text<'a>(record: &'a AuditRecord, name: &str) -> &'a str {
    match record.facts.get(name) {
        Some(FactValue::Text(value)) => value,
        other => panic!("{name}: {other:?}"),
    }
}

/// The revocation a record carries, as `restore reconcile` replays it.
pub(super) fn replayed(record: &AuditRecord) -> Revocation {
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    match registry
        .decode(
            crate::security::REVOCATIONS,
            1,
            &permguard_host::restore::reconcile::replay_bytes(record),
        )
        .expect("replayed")
    {
        Mutation::Revocation(revocation) => revocation,
        other => panic!("a revocation: {other:?}"),
    }
}

fn status_of(bench: &Bench, jti: &str) -> u8 {
    bench
        .tokens
        .token(&crate::tokens::parse_id(jti).expect("a jti"))
        .expect("read")
        .expect("held")
        .status
}

/// SEC-004 and step 7 of `/token`: a token has one confirmation, the one the client asks. A DPoP
/// proof signed by the certificate's key gives `cnf.jkt` and `token_type` `DPoP`, never the
/// certificate's thumbprint beside it; without one, `cnf.x5t#S256` and `Bearer`. A proof by
/// another key, of another request, without this replica's nonce, or replayed gives none.
#[test]
fn sec_004_a_token_has_one_confirmation_the_key_its_proof_proves() {
    let bench = bench("dpop-binding");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let (certificate, key) = bench.ca.issue(DP);
    let prover = Prover::of(&key);
    let asked = with_certificate(&certificate, DP, CP);

    let bound = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    assert_eq!(bound.answer.token_type, "Bearer");
    let token = claims(&bound.answer.access_token);
    assert_eq!(
        token["cnf"],
        serde_json::json!({
            "x5t#S256": URL_SAFE_NO_PAD.encode(<sha2::Sha256 as sha2::Digest>::digest(&certificate))
        })
    );

    // Without this replica's nonce, the client is told to sign again with it.
    let unnonced = TokenRequest {
        dpop: Some(DpopProof {
            proof: prover.proof(TOKEN_URL, None),
            url: TOKEN_URL.to_owned(),
        }),
        ..asked.clone()
    };
    let refused = refused_dpop(bench.issue(&unnonced));
    assert_eq!(refused, dpop::Refusal::UseNonce);
    assert_eq!(
        TokenRefusal::Dpop(refused).error(),
        codes::iam::USE_DPOP_NONCE
    );

    let proved = prover.proving(&bench, &asked);
    let issued = bench
        .authority
        .issue_token(&proved, "192.0.2.1")
        .expect("issued");
    assert_eq!(issued.answer.token_type, "DPoP");
    let token = claims(&issued.answer.access_token);
    assert_eq!(
        token["cnf"],
        serde_json::json!({ "jkt": prover.jkt() }),
        "one confirmation, never the certificate's beside it"
    );
    let kept = bench
        .tokens
        .token(&crate::tokens::parse_id(&issued.jti).expect("a jti"))
        .expect("read")
        .expect("held");
    assert_eq!(kept.key.as_deref(), Some(prover.jkt().as_str()));
    assert!(
        kept.certificate.is_some() && kept.serial.is_some(),
        "the certificate's thumbprint and serial are kept whichever confirmation it carries"
    );

    // The same proof twice: refused at this replica.
    assert_eq!(refused_dpop(bench.issue(&proved)), dpop::Refusal::Replayed);
    // A proof by another key than the certificate's: one key proves both, or none.
    let other = Prover::new().proving(&bench, &asked);
    assert!(matches!(
        refused_dpop(bench.issue(&other)),
        dpop::Refusal::Invalid(_)
    ));
    // A proof of another request.
    let nonce = bench.authority.dpop_nonce().expect("a nonce");
    let elsewhere = TokenRequest {
        dpop: Some(DpopProof {
            proof: prover.proof("https://elsewhere.example/authority/v1/token", Some(&nonce)),
            url: TOKEN_URL.to_owned(),
        }),
        ..asked.clone()
    };
    assert!(matches!(
        refused_dpop(bench.issue(&elsewhere)),
        dpop::Refusal::Invalid(_)
    ));

    // A tenant's workload the same: bound to its certificate, or to its key by a proof.
    bench.seed(billing_entry());
    let (certificate, key) = bench.ca.issue(BILLING);
    let workload = with_certificate(&certificate, BILLING, DP);
    let by_certificate = bench
        .authority
        .issue_token(&workload, "192.0.2.1")
        .expect("issued");
    assert_eq!(by_certificate.answer.token_type, "Bearer");
    assert!(claims(&by_certificate.answer.access_token)["cnf"]["x5t#S256"].is_string());
    let client = Prover::of(&key);
    let bound = bench
        .authority
        .issue_token(&client.proving(&bench, &workload), "192.0.2.1")
        .expect("issued");
    assert_eq!(bound.answer.token_type, "DPoP");
    assert_eq!(
        claims(&bound.answer.access_token)["cnf"],
        serde_json::json!({ "jkt": client.jkt() })
    );
    // The metadata says which algorithms a proof may use (RFC 9449, section 5.1).
    assert_eq!(
        bench.authority.metadata().dpop_signing_alg_values_supported,
        permguard_authority_contract::dpop::ALGORITHMS
    );
}

/// SEC-004 under `regulated`: every token is bound, as under any profile: to the certificate, or
/// to its key by a proof that key signed; a proof of another key gives none.
#[test]
fn sec_004_under_regulated_every_token_is_bound_to_its_caller_s_key() {
    let bench = bench_with(
        "dpop-regulated",
        AssuranceProfile::Regulated,
        Authorization::permissive(),
    );
    bench.seed(billing_entry());
    let (certificate, key) = bench.ca.issue(BILLING);
    let asked = with_certificate(&certificate, BILLING, DP);
    let issued = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    assert!(claims(&issued.answer.access_token)["cnf"]["x5t#S256"].is_string());
    match bench.issue(&Prover::new().proving(&bench, &asked)) {
        Err(refusal @ TokenRefusal::Dpop(_)) => {
            assert_eq!(refusal.error(), codes::iam::INVALID_DPOP_PROOF);
            assert_eq!(refusal.status(), 400);
        }
        other => panic!("a proof of another key: {other:?}"),
    }
    let client = Prover::of(&key);
    let issued = bench
        .authority
        .issue_token(&client.proving(&bench, &asked), "192.0.2.1")
        .expect("issued");
    assert_eq!(issued.answer.token_type, "DPoP");
    assert_eq!(
        claims(&issued.answer.access_token)["cnf"],
        serde_json::json!({ "jkt": client.jkt() })
    );
}

/// SEC-008 and Revocation, Host compromised: a Host revoked gets no token again, whatever
/// certificate it shows, and every token it holds is marked revoked in its list; the revocation is
/// a security mutation with its `security_seq`, in the platform's trail.
#[test]
fn sec_008_a_revoked_host_gets_no_token_and_its_tokens_are_revoked() {
    let bench = bench_with(
        "revoke-host",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/host/",
        &[(CP, &["hosts.enroll@plane/control/*"])],
    ));
    let (certificate, _) = bench.ca.issue(HOST);
    let held = bench
        .authority
        .issue_token(&with_certificate(&certificate, HOST, CP), "192.0.2.1")
        .expect("issued");
    let (other, _) = bench.ca.issue(OTHER_HOST);

    // Only a caller with `tokens.revoke` on `plane/authority`, only a Host.
    let reader = bearer(MARIO, &[(&["tokens.read"], "plane/authority")]);
    assert!(bench.authority.revoke_host(&reader, revoke(HOST)).is_err());
    let refused = bench
        .authority
        .revoke_host(&revoker(), revoke(DP))
        .expect_err("a Data Plane is not a Host");
    assert!(
        format!("{refused:?}").contains(codes::common::INVALID_ARGUMENT),
        "{refused:?}"
    );

    let revoked = bench
        .authority
        .revoke_host(&revoker(), revoke(HOST))
        .expect("revoked");
    assert_eq!(revoked.answer.tokens_revoked, 1);
    assert_eq!(revoked.answer.propagation, "bounded");
    assert_eq!(revoked.revocation.identifier.as_deref(), Some(HOST));
    assert_eq!(status_of(&bench, &held.jti), status::INVALID);
    let kept = bench
        .tokens
        .token(&crate::tokens::parse_id(&held.jti).expect("a jti"))
        .expect("read")
        .expect("held");
    let list = bench
        .tokens
        .list(&kept.list_id)
        .expect("read")
        .expect("the list");
    assert_eq!(
        list.list
            .get(usize::try_from(kept.index).expect("an index"))
            .expect("in range"),
        status::INVALID,
        "marked in the list every Plane reads"
    );

    // No token again, with this certificate or a new one; another Host is untouched.
    assert!(matches!(
        bench.issue(&with_certificate(&certificate, HOST, CP)),
        Err(TokenRefusal::InvalidClient)
    ));
    let (renewed, _) = bench.ca.issue(HOST);
    assert!(matches!(
        bench.issue(&with_certificate(&renewed, HOST, CP)),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .issue(&with_certificate(&other, OTHER_HOST, CP))
        .expect("another Host");
    let again = bench
        .authority
        .revoke_host(&revoker(), revoke(HOST))
        .expect_err("revoked already");
    assert!(
        format!("{again:?}").contains(codes::common::CONFLICT),
        "{again:?}"
    );

    let listed = bench
        .authority
        .list_revocations(&revoker(), Some(1), None)
        .expect("listed");
    assert_eq!(listed.revocations.len(), 1);
    assert_eq!(listed.revocations[0].revoked, "host");
    assert!(listed.next_page_token.is_empty());

    let records = bench.recorded(
        "plane/authority",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    assert_eq!(records.len(), 1);
    assert_eq!(fact_text(&records[0], "revocation"), "host");
    assert_eq!(fact_uint(&records[0], "security_number"), 1);
    assert_eq!(
        replayed(&records[0]),
        Revocation::Host {
            identifier: identifier(HOST),
            at: match bench.authority.revocations().all().expect("read").first() {
                Some(Revoked::Host { at, .. }) => *at,
                other => panic!("a Host: {other:?}"),
            },
        }
    );
}

/// SEC-008 and Revocation, Certificate revoked: a CRL that revokes a certificate marks every
/// token issued for it or its key, whichever confirmation it carries, and denies the key, so a
/// new certificate for it gets no token; another replica's certificate is untouched.
#[test]
fn sec_008_a_crl_ends_every_token_of_the_certificate_and_its_key_and_denies_the_key() {
    let bench = bench("revoke-crl");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let (certificate, key) = bench.ca.issue(DP);
    let prover = Prover::of(&key);
    let asked = with_certificate(&certificate, DP, CP);
    let x5t = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    let jkt = bench
        .authority
        .issue_token(&prover.proving(&bench, &asked), "192.0.2.1")
        .expect("issued");
    let (replica, replica_key) = bench.ca.issue(DP);
    let other = bench
        .authority
        .issue_token(&with_certificate(&replica, DP, CP), "192.0.2.1")
        .expect("issued");

    let answer = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-ca",
            write(source_body(
                "acme-ca",
                "x509",
                serde_json::json!({
                    "anchor": { "pem": bench.ca.pem() },
                    "crl": [{ "pem": bench.ca.crl_pem(&[&certificate]) }],
                }),
            )),
        )
        .expect("the CRL is set");
    assert_eq!(answer.answer.tokens_revoked, 2, "both profiles");
    assert_eq!(status_of(&bench, &x5t.jti), status::INVALID);
    assert_eq!(status_of(&bench, &jkt.jti), status::INVALID);
    assert_eq!(status_of(&bench, &other.jti), status::VALID);

    let denied = bench.authority.revocations().all().expect("read");
    let serial = x509::verify(
        std::slice::from_ref(&certificate),
        &[bench.ca.der()],
        None,
        now(),
    )
    .expect("proved")
    .serial;
    assert_eq!(
        denied,
        vec![Revoked::Key {
            thumbprint: prover.jkt(),
            identity_source: "platform/acme-ca".to_owned(),
            serial,
            at: match denied.first() {
                Some(Revoked::Key { at, .. }) => *at,
                other => panic!("a key: {other:?}"),
            },
        }]
    );
    // A new certificate for the denied key, which the CRL does not name: no token, with a proof
    // of the key or without.
    let renewed = bench.ca.issue_key(DP, &key);
    let renewed_asked = with_certificate(&renewed, DP, CP);
    assert!(matches!(
        bench.issue(&renewed_asked),
        Err(TokenRefusal::InvalidClient)
    ));
    assert!(matches!(
        bench.issue(&prover.proving(&bench, &renewed_asked)),
        Err(TokenRefusal::InvalidClient)
    ));
    // The denied key in a tenant's workload's certificate: no token either.
    bench.seed(billing_entry());
    let by_key = with_certificate(&bench.ca.issue_key(BILLING, &key), BILLING, DP);
    assert!(matches!(
        bench.issue(&prover.proving(&bench, &by_key)),
        Err(TokenRefusal::InvalidClient)
    ));
    // The other replica's key, and a new key, still get theirs.
    let _ = replica_key;
    bench
        .issue(&with_certificate(&replica, DP, CP))
        .expect("another replica");
    let (fresh, _) = bench.ca.issue(DP);
    bench
        .issue(&with_certificate(&fresh, DP, CP))
        .expect("a new key");

    // One security mutation: the source and the key it denies, under one number.
    let authority = bench.recorded(
        "plane/authority",
        crate::identity_sources::actions::RECORDED,
    );
    let key_record = bench.recorded(
        "plane/authority",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    assert_eq!((authority.len(), key_record.len()), (1, 1));
    assert_eq!(
        fact_uint(&key_record[0], "security_number"),
        fact_uint(&authority[0], "security_number")
    );
    assert_eq!(
        (
            fact_uint(&key_record[0], "part"),
            fact_uint(&key_record[0], "parts")
        ),
        (2, 2)
    );
    assert!(matches!(replayed(&key_record[0]), Revocation::Keys { .. }));
}

/// The status `jti` holds in the list every Plane reads.
fn listed(bench: &Bench, jti: &str) -> u8 {
    let kept = bench
        .tokens
        .token(&crate::tokens::parse_id(jti).expect("a jti"))
        .expect("read")
        .expect("held");
    let list = bench
        .tokens
        .list(&kept.list_id)
        .expect("read")
        .expect("the list");
    list.list
        .get(usize::try_from(kept.index).expect("an index"))
        .expect("in range")
}

/// SEC-008 and Revocation, a source taken from an identity: every token of the identity is marked
/// revoked, whichever confirmation it carries, in the list every Plane reads, since its change
/// changes what they rest on; the source taken proves it no more, another it admits still does.
#[test]
fn sec_008_a_source_taken_away_ends_every_token_it_proved() {
    use crate::authority::UpdateIdentity;

    let bench = bench("revoke-source");
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Platform, "acme-pki", &spire));
    let mut workloads = identity(
        &format!("{POOL}/workload/"),
        &[(
            DP,
            &[&format!(
                "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
            )],
        )],
    );
    workloads.name = "workloads".to_owned();
    workloads.sources.push(SourceRef {
        tenant: Tenant::Platform,
        name: "acme-pki".to_owned(),
    });
    bench.seed(workloads);
    let (certificate, key) = bench.ca.issue(BILLING);
    let asked = with_certificate(&certificate, BILLING, DP);
    let by_certificate = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    let bound = bench
        .authority
        .issue_token(&Prover::of(&key).proving(&bench, &asked), "192.0.2.1")
        .expect("issued");
    assert_eq!(bound.answer.token_type, "DPoP");
    let (other_certificate, _) = spire.issue(BILLING);
    let by_other = with_certificate(&other_certificate, BILLING, DP);
    let other = bench
        .authority
        .issue_token(&by_other, "192.0.2.1")
        .expect("issued");

    let administrator = bench.administrator();
    let taken = bench
        .authority
        .update_identity(
            &administrator,
            Tenant::Platform,
            "workloads",
            UpdateIdentity {
                idempotency: Idempotency::keyed("bench-1".to_owned()),
                description: None,
                sources: Some(vec!["acme-pki".to_owned()]),
                expected_revision: None,
            },
        )
        .expect("taken away");
    assert_eq!(taken.answer.tokens_revoked, 3);
    for jti in [&by_certificate.jti, &bound.jti, &other.jti] {
        assert_eq!(status_of(&bench, jti), status::INVALID, "{jti}");
        assert_eq!(listed(&bench, jti), status::INVALID, "{jti}: in the list");
    }
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .issue(&by_other)
        .expect("the other source still proves it");
}

/// SEC-027, the Authority Plane's records: every revocation, of a token or a Host, and every
/// change of the identities that ends tokens, an identity suspended or deleted, is a
/// security mutation that takes the next number of the space's `security_seq`, recorded whole in
/// the trail of the tenant it is about.
#[test]
fn sec_027_every_revocation_takes_the_next_security_seq_in_its_record() {
    let bench = bench("revoke-seq");
    bench.seed(billing_entry());
    let asked = Bench::certified(&bench.ca, BILLING, Some(DP));
    let issued = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    bench
        .authority
        .revoke_token(
            &operator(),
            &issued.jti,
            RevokeToken {
                idempotency: Idempotency::none(),
            },
        )
        .expect("revoked");
    let administrator = bench.administrator();
    bench
        .authority
        .set_identity_state(
            &administrator,
            Tenant::Platform,
            "billing",
            IdentityState::Suspended,
            change(1),
        )
        .expect("suspended");
    bench
        .authority
        .delete_identity(&administrator, Tenant::Platform, "billing", change(2))
        .expect("deleted");
    bench
        .authority
        .revoke_host(&operator(), revoke(HOST))
        .expect("revoked");

    let tenant = bench.recorded(
        "plane/authority/tenant/platform",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    let identities = bench.recorded(
        "plane/authority/tenant/platform",
        crate::identities::actions::RECORDED,
    );
    let platform = bench.recorded(
        "plane/authority",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    assert_eq!((tenant.len(), identities.len(), platform.len()), (1, 2, 1));
    let mut numbers: Vec<u64> = tenant
        .iter()
        .chain(&identities)
        .chain(&platform)
        .map(|record| fact_uint(record, "security_number"))
        .collect();
    numbers.sort_unstable();
    assert_eq!(numbers, vec![1, 2, 3, 4], "one order across the trails");
    assert_eq!(
        replayed(&tenant[0]),
        Revocation::Token {
            jti: issued.jti.clone()
        }
    );
    assert_eq!(fact_uint(&tenant[0], "security_number"), 1);
    // The identity suspended and deleted, each the identity whole after it, or none.
    let (suspended, deleted) = (
        identity_replayed(&identities[0]),
        identity_replayed(&identities[1]),
    );
    assert!(
        suspended
            .as_ref()
            .is_some_and(|identity| identity.state == IdentityState::Suspended)
    );
    assert_eq!(deleted, None);
    assert_eq!(
        (
            fact_uint(&identities[0], "security_number"),
            fact_uint(&identities[1], "security_number"),
            fact_uint(&platform[0], "security_number")
        ),
        (2, 3, 4)
    );
    assert!(matches!(replayed(&platform[0]), Revocation::Host { .. }));
}

/// The identity a record carries, as `restore reconcile` replays it: `None` for a removal.
fn identity_replayed(record: &AuditRecord) -> Option<crate::identities::Identity> {
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    match registry
        .decode(
            crate::security::IDENTITIES,
            1,
            &permguard_host::restore::reconcile::replay_bytes(record),
        )
        .expect("replayed")
    {
        Mutation::Identity { after, .. } => after.map(|identity| *identity),
        other => panic!("an identity's change: {other:?}"),
    }
}

/// Restore and clone (D-WP00-3): every change of the identities is a security mutation, a
/// registered type with the space's next `security_seq`, recorded whole in the trail of the
/// identity's tenant; no record carries a credential, since no identity holds one (SEC-059).
#[test]
fn sec_027_every_change_of_the_identities_takes_the_next_security_seq_in_its_record() {
    use crate::authority::{AttachPermission, CreateIdentity, DetachPermission, UpdateIdentity};

    let bench = bench("identities-seq");
    let administrator = bench.administrator();
    let idempotency = |at: usize| Idempotency::keyed(format!("identities-{at}"));
    let created = bench
        .authority
        .create_identity(
            &administrator,
            Tenant::Platform,
            CreateIdentity {
                idempotency: idempotency(1),
                name: "billing".to_owned(),
                description: "the billing job".to_owned(),
                sources: vec!["acme-ca".to_owned()],
                r#type: Some("application".to_owned()),
                subject: Some(BILLING.to_owned()),
                identifier: None,
            },
        )
        .expect("created");
    assert_eq!(created.identity.identifier, BILLING);
    bench
        .authority
        .update_identity(
            &administrator,
            Tenant::Platform,
            "billing",
            UpdateIdentity {
                idempotency: idempotency(2),
                description: Some("the nightly billing job".to_owned()),
                sources: None,
                expected_revision: None,
            },
        )
        .expect("updated");
    let administrator = bench.administrator();
    let attached = bench
        .authority
        .attach_permission(
            &administrator,
            Tenant::Platform,
            "billing",
            AttachPermission {
                idempotency: idempotency(3),
                resource: DP.to_owned(),
                assignments: vec![format!(
                    "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                )],
                expected_revision: None,
                barrier: None,
                expire_after: None,
                max_session: None,
                plan: None,
            },
        )
        .expect("attached");
    for (at, state) in [(4, IdentityState::Suspended), (5, IdentityState::Active)] {
        bench
            .authority
            .set_identity_state(
                &administrator,
                Tenant::Platform,
                "billing",
                state,
                change(at),
            )
            .expect("suspended, then resumed");
    }
    bench
        .authority
        .detach_permission(
            &administrator,
            Tenant::Platform,
            "billing",
            DetachPermission {
                idempotency: idempotency(6),
                id: None,
                resource: Some(DP.to_owned()),
                expected_revision: None,
                allow_widen: false,
            },
        )
        .expect("detached");
    bench
        .authority
        .delete_identity(&administrator, Tenant::Platform, "billing", change(7))
        .expect("deleted");

    let records = bench.recorded(
        "plane/authority/tenant/platform",
        crate::identities::actions::RECORDED,
    );
    let numbers: Vec<u64> = records
        .iter()
        .map(|record| fact_uint(record, "security_number"))
        .collect();
    assert_eq!(
        numbers,
        (1..=7).collect::<Vec<_>>(),
        "one number each, in order"
    );
    let replayed: Vec<Option<crate::identities::Identity>> =
        records.iter().map(identity_replayed).collect();
    let updated = replayed[1].as_ref().expect("the identity updated");
    assert_eq!(updated.description, "the nightly billing job");
    let with_one = replayed[2].as_ref().expect("the permission attached");
    assert_eq!(with_one.assignments.len(), 1);
    assert!(!attached.answer.operation_id.is_empty());
    assert_eq!(
        replayed[3].as_ref().map(|identity| identity.state),
        Some(IdentityState::Suspended)
    );
    assert_eq!(
        replayed[4].as_ref().map(|identity| identity.state),
        Some(IdentityState::Active)
    );
    assert!(
        replayed[5]
            .as_ref()
            .is_some_and(|identity| identity.assignments.is_empty())
    );
    assert_eq!(replayed[6], None, "deleted");
    for record in &records {
        for fact in ["before", "after"] {
            assert!(
                record.facts.get(fact).is_none_or(|value| {
                    let text = format!("{value:?}");
                    !text.contains("credential") && !text.contains("secret")
                }),
                "no credential in a record"
            );
        }
    }
    // None of them is a revocation: each is recorded once, as a change of the identities.
    assert!(
        bench
            .recorded(
                "plane/authority/tenant/platform",
                crate::authority::actions::REVOCATION_RECORDED,
            )
            .is_empty()
    );
}

/// When the Authority Plane is unreachable, a start completes the tokens of a change a crash
/// interrupted: a revocation written, its tokens not yet marked, ends them before anything is
/// served; run twice, it changes nothing more.
#[test]
fn a_start_completes_the_tokens_a_revocation_left() {
    let bench = bench("revoke-completion");
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/host/",
        &[(CP, &["hosts.enroll@plane/control/*"])],
    ));
    let (certificate, _) = bench.ca.issue(HOST);
    let held = bench
        .authority
        .issue_token(&with_certificate(&certificate, HOST, CP), "192.0.2.1")
        .expect("issued");
    // The revocation alone, as a crash between it and its tokens leaves it.
    bench
        .authority
        .revocations()
        .change(
            None,
            vec![state::Written::put(Revoked::Host {
                identifier: identifier(HOST),
                at: now(),
            })],
            "bench",
            now(),
        )
        .expect("written");
    assert_eq!(status_of(&bench, &held.jti), status::VALID);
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
    assert_eq!(status_of(&bench, &held.jti), status::INVALID);
    assert_eq!(complete(), 0, "running it twice is running it once");
}

/// A Host of its own volume, the keys it registers, and a registration of `DP` at a coordinator
/// with the credential `certificate`, `key` its private half, and the Host's enrollment there:
/// what a coordinator reports once the Host is revoked.
struct Registered {
    _root: std::path::PathBuf,
    host: String,
    enrollment: String,
    registration: String,
}

fn registered(tag: &str, certificate: &[u8], key: &rcgen::KeyPair) -> Registered {
    use permguard_core::KeyManager as _;
    use permguard_host::registration::host::{RegisteringKey as _, RingKey};
    use permguard_host::registration::record::{
        Body, Countersigner, Enrollment, Generation, LIFETIME, Registration,
    };
    use permguard_objects::crypto::suite::Suite;

    struct Countersigning(permguard_host::first_contact::SigningCredential, String);
    impl Countersigner for Countersigning {
        fn countersign(
            &self,
            envelope: &mut permguard_objects::cose::Sign,
            kid: &[u8],
        ) -> Result<(), String> {
            self.0.countersign(envelope, kid, &self.1)
        }
    }

    let root = std::env::temp_dir().join(format!(
        "permguard-authority-reported-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root.join("volume"),
        AssuranceProfile::Development,
    )
    .expect("claimed");
    let (_, keys) = permguard_host::identity::directories(&volume).expect("directories");
    let identity = permguard_host::identity::Identity::provision(
        &volume,
        Arc::new(permguard_host::keys::FileKeyProvider::new(keys)),
        Suite::Ed25519Sha256V1,
        now(),
        now() * 1000,
    )
    .expect("provisioned");
    let ring = permguard_host::keys::ring::Ring::open(
        &volume,
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Suite::Ed25519Sha256V1,
        permguard_host::keys::ring::Policy {
            publish_ahead: std::time::Duration::from_secs(600),
            rotate_every: std::time::Duration::from_secs(86_400),
            retain: std::time::Duration::from_secs(86_400),
        },
        Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
    )
    .expect("the ring");
    ring.maintain().expect("its first key");
    let ring = RingKey(Arc::new(ring), permguard_host_core::rings::DATA_ATTEST);
    let pem = |label: &str, der: &[u8]| {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    };
    std::fs::write(root.join("dp.pem"), pem("CERTIFICATE", certificate)).expect("written");
    std::fs::write(root.join("dp.key"), key.serialize_pem()).expect("written");
    let thumbprint = x509::key_of(certificate).expect("a thumbprint");
    let credential = Countersigning(
        permguard_host::first_contact::SigningCredential::at(
            root.join("dp.pem"),
            root.join("dp.key"),
        ),
        thumbprint.clone(),
    );
    let (registered_key, signer) = ring.prepare().expect("prepared");
    let challenge = permguard_host::first_contact::challenge().expect("a challenge");
    let body = Body {
        identifier: permguard_core::identifier::PermguardId::parse(DP).expect("an identifier"),
        host_id: identity.host_id(),
        host_key: identity.first_fingerprint().to_owned(),
        plane_id: [2; 16],
        boot_id: identity.boot_id(),
        generation: Generation::Claim(identity.generation()),
        credential_key: thumbprint,
        keys: vec![registered_key],
        previous: None,
        challenge: challenge.clone(),
        issued_at: now(),
        expires_at: now() + LIFETIME,
        earlier: Vec::new(),
    };
    let registration =
        Registration::sign(body, &identity, &credential, &[signer.as_ref()]).expect("signed");
    let enrollment = Enrollment::sign(&identity, &challenge, now()).expect("enrolled");
    Registered {
        host: format!(
            "permguard://acme.com/global/eu-west-1/platform/host/{}",
            identity.host_id().hyphenated()
        ),
        enrollment: URL_SAFE_NO_PAD.encode(enrollment.bytes()),
        registration: URL_SAFE_NO_PAD.encode(registration.bytes()),
        _root: root,
    }
}

fn reporter() -> Actor {
    bearer(DP, &[(&["keys.report"], "plane/authority")])
}

fn report(registered: &Registered, credential: serde_json::Value) -> crate::authority::ReportKeys {
    crate::authority::ReportKeys {
        idempotency: Idempotency::none(),
        host: registered.host.clone(),
        enrollment: registered.enrollment.clone(),
        registrations: vec![permguard_host::registration::report::ReportedRegistration {
            registration: registered.registration.clone(),
            credential,
        }],
    }
}

/// SEC-003 and Revocation, Host compromised: a coordinator reports the keys a revoked Host
/// registered (`keys.report`), and the Authority Plane denies each only for a Host it revoked
/// itself, only when the registration verifies under the Host's identity key and under the key
/// itself: every token bound to it is revoked, a new certificate of the key gets no token, and the
/// report repeated is acknowledged again, denying nothing more.
#[test]
fn sec_003_a_reported_key_of_a_revoked_host_gets_no_token_and_its_tokens_are_revoked() {
    let bench = bench_with(
        "report-keys",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = bench.ca.issue_key(DP, &key);
    let held = bench
        .authority
        .issue_token(&with_certificate(&certificate, DP, CP), "192.0.2.1")
        .expect("issued");
    let registered = registered("sec-003", &certificate, &key);
    let jwk = x509::key_jwk(&certificate).expect("its key");

    // Only `keys.report`; only for a Host this Authority Plane revoked.
    assert!(
        bench
            .authority
            .report_keys(&revoker(), report(&registered, jwk.clone()))
            .is_err()
    );
    let refused = bench
        .authority
        .report_keys(&reporter(), report(&registered, jwk.clone()))
        .expect_err("not revoked here");
    assert!(
        format!("{refused:?}").contains(codes::common::CONFLICT),
        "{refused:?}"
    );
    bench
        .authority
        .revoke_host(&revoker(), revoke(&registered.host))
        .expect("revoked");
    // Another workload's key named in place of the one that signed: denied nothing.
    let stranger = x509::key_jwk(&bench.ca.issue(OTHER_HOST).0).expect("its key");
    let refused = bench
        .authority
        .report_keys(&reporter(), report(&registered, stranger))
        .expect_err("not the key that signed");
    assert!(
        format!("{refused:?}").contains(codes::common::INVALID_ARGUMENT),
        "{refused:?}"
    );
    assert_eq!(status_of(&bench, &held.jti), status::VALID);

    let reported = bench
        .authority
        .report_keys(&reporter(), report(&registered, jwk.clone()))
        .expect("reported");
    assert_eq!(reported.denied.len(), 1);
    assert_eq!(
        reported.denied[0].thumbprint.as_deref(),
        x509::key_of(&certificate).as_deref()
    );
    assert_eq!(reported.answer.tokens_revoked, 1);
    assert_eq!(status_of(&bench, &held.jti), status::INVALID);
    // No token for the key again, whatever certificate carries it.
    assert!(matches!(
        bench.issue(&with_certificate(&bench.ca.issue_key(DP, &key), DP, CP)),
        Err(TokenRefusal::InvalidClient)
    ));
    // Repeated: acknowledged, nothing more denied.
    let again = bench
        .authority
        .report_keys(&reporter(), report(&registered, jwk))
        .expect("acknowledged again");
    assert!(again.denied.is_empty());
    let records = bench.recorded(
        "plane/authority",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    assert_eq!(
        fact_text(records.last().expect("recorded"), "revocation"),
        "reported"
    );
}

/// D-WP21-6, D-WP88-3: the revocations are read under `tokens.read`, whole; under `keys.report`, a
/// coordinator's, the Hosts revoked, which it refuses and whose keys it reports, and the keys
/// denied, whose registrations it revokes (Revocation, Key of a replica revoked); by the Inventory
/// Plane the platform record names, on a token bound to its credential, the Hosts alone; a caller
/// with none of these reads nothing.
#[test]
fn a_coordinator_reads_the_hosts_and_keys_revoked_and_the_named_inventory_plane_the_hosts_alone() {
    use permguard_core::platform::{AuthorityPlane, SharedPlane};

    let planes = "permguard://acme.com/global/eu-west-1/platform";
    let inventory = format!("{planes}/inventory-plane/default");
    let shared = |identifier: &str| SharedPlane {
        identifier: PermguardId::parse(identifier).expect("parses"),
        peer: "https://peer.acme.internal:5445".to_owned(),
        url: "https://shared.acme.com".to_owned(),
        history: Vec::new(),
    };
    let platform = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
        PermguardId::parse(&format!("{planes}/platform-plane")).expect("parses"),
    ));
    platform.offer(
        permguard_host::platform::document::sealed(
            PermguardId::parse(&format!("{planes}/platform-plane")).expect("parses"),
            permguard_core::platform::development_infrastructure(),
            AuthorityPlane {
                identifier: PermguardId::parse(AP).expect("parses"),
                url: "https://authority.example:8443".to_owned(),
                issuer: "https://authority.example:8443".to_owned(),
            },
            shared(&format!("{planes}/audit-plane/default")),
            shared(&inventory),
        )
        .expect("a record"),
    );
    let mut bench = bench_with(
        "list-under-keys-report",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    bench.authority.read_platform(platform);
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = bench.ca.issue_key(DP, &key);
    let registered = registered("list-under-keys-report", &certificate, &key);
    let jwk = x509::key_jwk(&certificate).expect("its key");
    bench
        .authority
        .revoke_host(&revoker(), revoke(&registered.host))
        .expect("revoked");
    bench
        .authority
        .report_keys(&reporter(), report(&registered, jwk))
        .expect("reported");

    let whole = bench
        .authority
        .list_revocations(&revoker(), None, None)
        .expect("listed under tokens.read");
    let kinds = |listed: &permguard_authority_contract::revocations::RevocationList| {
        listed
            .revocations
            .iter()
            .map(|held| held.revoked.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(kinds(&whole), ["host", "key"]);
    let reported = bench
        .authority
        .list_revocations(&reporter(), None, None)
        .expect("listed under keys.report");
    assert_eq!(kinds(&reported), ["host", "key"]);
    assert_eq!(
        reported.revocations[0].identifier.as_deref(),
        Some(registered.host.as_str())
    );
    assert!(
        reported.revocations[1].thumbprint.is_some(),
        "the key denied"
    );
    assert_eq!(reported.revision, whole.revision);
    // Paged as the whole list is.
    let first = bench
        .authority
        .list_revocations(&reporter(), Some(1), None)
        .expect("one page");
    assert_eq!(kinds(&first), ["host"]);
    assert!(!first.next_page_token.is_empty());

    // The Inventory Plane the record names, on a token bound to its credential: the Hosts alone.
    let certified = |subject: &str, confirmation: Confirmation| {
        let Actor::Authenticated(context) =
            bearer(subject, &[(&["members.join"], "plane/authority")])
        else {
            unreachable!("a token's caller")
        };
        let mut grant = context.token().expect("a token").clone();
        grant.confirmation = confirmation;
        Actor::Authenticated(ActorContext::of_token(
            context.authorization_principal().clone(),
            grant,
        ))
    };
    let hosts = bench
        .authority
        .list_revocations(
            &certified(&inventory, Confirmation::Certificate("x5t".to_owned())),
            None,
            None,
        )
        .expect("listed to the Inventory Plane named");
    assert_eq!(kinds(&hosts), ["host"]);
    let caller = format!("{planes}/inventory-plane/2027");
    let refused = bench
        .authority
        .list_revocations(
            &certified(&caller, Confirmation::Certificate("x5t".to_owned())),
            None,
            None,
        )
        .expect_err("not the Inventory Plane named, on a bound token");
    assert!(
        format!("{refused:?}").contains(codes::common::FORBIDDEN),
        "{refused:?}"
    );

    let neither = bench
        .authority
        .list_revocations(
            &bearer(DP, &[(&["members.join"], "plane/authority")]),
            None,
            None,
        )
        .expect_err("neither tokens.read nor keys.report");
    assert!(
        format!("{neither:?}").contains(codes::common::FORBIDDEN),
        "{neither:?}"
    );
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): these security tests again,
/// unchanged, with the bench's state on `postgresql-s3`.
mod sec_042_on_postgresql {
    #[test]
    fn sec_004_a_token_has_one_confirmation_the_key_its_proof_proves_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_004_a_token_has_one_confirmation_the_key_its_proof_proves_on_postgresql",
            super::sec_004_a_token_has_one_confirmation_the_key_its_proof_proves,
        );
    }

    #[test]
    fn sec_004_under_regulated_every_token_is_bound_to_its_caller_s_key_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_004_under_regulated_every_token_is_bound_to_its_caller_s_key_on_postgresql",
            super::sec_004_under_regulated_every_token_is_bound_to_its_caller_s_key,
        );
    }

    #[test]
    fn sec_008_a_revoked_host_gets_no_token_and_its_tokens_are_revoked_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_008_a_revoked_host_gets_no_token_and_its_tokens_are_revoked_on_postgresql",
            super::sec_008_a_revoked_host_gets_no_token_and_its_tokens_are_revoked,
        );
    }

    #[test]
    fn sec_008_a_crl_ends_every_token_of_the_certificate_and_its_key_and_denies_the_key_on_postgresql()
     {
        crate::bench::on_postgresql(
            "sec_008_a_crl_ends_every_token_of_the_certificate_and_its_key_and_denies_the_key_on_postgresql",
            super::sec_008_a_crl_ends_every_token_of_the_certificate_and_its_key_and_denies_the_key,
        );
    }

    #[test]
    fn sec_008_a_source_taken_away_ends_every_token_it_proved_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_008_a_source_taken_away_ends_every_token_it_proved_on_postgresql",
            super::sec_008_a_source_taken_away_ends_every_token_it_proved,
        );
    }

    #[test]
    fn sec_027_every_revocation_takes_the_next_security_seq_in_its_record_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_027_every_revocation_takes_the_next_security_seq_in_its_record_on_postgresql",
            super::sec_027_every_revocation_takes_the_next_security_seq_in_its_record,
        );
    }

    #[test]
    fn sec_027_every_change_of_the_identities_takes_the_next_security_seq_in_its_record_on_postgresql()
     {
        crate::bench::on_postgresql(
            "sec_027_every_change_of_the_identities_takes_the_next_security_seq_in_its_record_on_postgresql",
            super::sec_027_every_change_of_the_identities_takes_the_next_security_seq_in_its_record,
        );
    }

    #[test]
    fn sec_003_a_reported_key_of_a_revoked_host_gets_no_token_and_its_tokens_are_revoked_on_postgresql()
     {
        crate::bench::on_postgresql("sec_003_a_reported_key_of_a_revoked_host_gets_no_token_and_its_tokens_are_revoked_on_postgresql", super::sec_003_a_reported_key_of_a_revoked_host_gets_no_token_and_its_tokens_are_revoked);
    }
}

/// req5 P3: the longest each member of a revocation may be, as the contract states it for the
/// bound of a page, is the longest this Authority Plane writes: an identifier as long as a
/// Permguard ID may be, an Identity Source's `<tenant>/<name>` as long as a tenant and a source's
/// name may be, a key's thumbprint as long as SHA-256 is in base64url, and `revoked_at` as long as
/// the latest second it writes. The serial's bound is the token endpoint's
/// (`a_certificate_whose_serial_is_longer_than_rfc_5280_allows_gets_no_token`).
#[test]
fn the_longest_members_of_a_revocation_are_the_longest_written() {
    use permguard_authority_contract::revocations as contract;
    assert_eq!(
        contract::IDENTIFIER_LONGEST,
        permguard_core::identifier::MAX_BYTES
    );

    let longest_tenant = Tenant::parse("9999999999999999").expect("an Account ID");
    assert!(Tenant::parse("99999999999999999").is_none(), "no longer");
    assert!(Tenant::Platform.to_string().len() <= longest_tenant.to_string().len());
    let longest_name = "a".repeat(63);
    crate::identity_sources::check::check_name(&longest_name).expect("a source's name");
    crate::identity_sources::check::check_name(&"a".repeat(64)).expect_err("no longer");
    let source = crate::identity_sources::SourceRef {
        tenant: longest_tenant,
        name: longest_name,
    };
    assert_eq!(source.key().len(), contract::IDENTITY_SOURCE_LONGEST);

    let bench = bench("longest-members");
    let (certificate, _) = bench.ca.issue(DP);
    let thumbprint = x509::verify(
        std::slice::from_ref(&certificate),
        &[bench.ca.der()],
        None,
        now(),
    )
    .expect("proved")
    .key
    .expect("the key's thumbprint");
    assert_eq!(thumbprint.len(), contract::THUMBPRINT_LONGEST);
    assert_eq!(Prover::new().jkt().len(), contract::THUMBPRINT_LONGEST);

    assert_eq!(
        permguard_core::time::to_rfc3339(i64::MAX).len(),
        contract::REVOKED_AT_LONGEST,
        "the Authority Plane writes a second past i64::MAX as i64::MAX"
    );
}

/// req5 P3: the Authority Plane answers a page of no more revocations than its reader asked for,
/// the 250 the revocations watch reads at once among them, with where the next starts.
#[test]
fn a_page_of_revocations_holds_no_more_than_the_page_size_asked() {
    let bench = bench("page-size");
    let held: Vec<_> = (0..260)
        .map(|index| {
            state::Written::put(Revoked::Key {
                thumbprint: format!("{index:043}"),
                identity_source: "platform/acme-ca".to_owned(),
                serial: format!("{index:x}"),
                at: now(),
            })
        })
        .collect();
    bench
        .authority
        .revocations()
        .change(None, held, "bench", now())
        .expect("written");
    let first = bench
        .authority
        .list_revocations(&revoker(), Some(250), None)
        .expect("one page");
    assert_eq!(first.revocations.len(), 250);
    assert!(!first.next_page_token.is_empty());
    let rest = bench
        .authority
        .list_revocations(&revoker(), Some(250), Some(&first.next_page_token))
        .expect("the next");
    assert_eq!(rest.revocations.len(), 10);
    assert!(rest.next_page_token.is_empty());
}
