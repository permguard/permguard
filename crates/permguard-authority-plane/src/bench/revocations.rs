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
use permguard_host::x509;

/// The URL a proof sent to the bench's token endpoint names.
const TOKEN_URL: &str = "https://authority.example:8443/authority/v1/token";
const HOST: &str =
    "permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
const OTHER_HOST: &str =
    "permguard://acme.com/global/eu-west-1/host/7d14c0e2-0000-7000-8000-0000000041b8";

/// A key that signs DPoP proofs: a P-256 key, as a workload's credential key is.
struct Prover(EcdsaKeyPair);

impl Prover {
    /// The prover of `key`, the private key of a credential.
    fn of(key: &rcgen::KeyPair) -> Self {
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
    fn new() -> Self {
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

    fn jkt(&self) -> String {
        dpop::thumbprint(&self.jwk()).expect("a thumbprint")
    }

    /// A proof of a request to `htu` carrying `nonce`, with a `jti` of its own.
    fn proof(&self, htu: &str, nonce: Option<&str>) -> String {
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
    fn proving(&self, bench: &Bench, request: &TokenRequest) -> TokenRequest {
        let nonce = bench.authority.dpop_nonce().expect("a nonce");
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

fn fact_uint(record: &AuditRecord, name: &str) -> u64 {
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
fn replayed(record: &AuditRecord) -> Revocation {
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
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let (certificate, key) = bench.ca.attest(DP);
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

    // An access key whose client bound a key gets a `jkt` token too; without a proof, a bearer.
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut by_key = request(&access_key, &secret);
    by_key.resource = Some(DP.to_owned());
    let bearer = bench
        .authority
        .issue_token(&by_key, "192.0.2.1")
        .expect("issued");
    assert_eq!(bearer.answer.token_type, "Bearer");
    assert!(claims(&bearer.answer.access_token).get("cnf").is_none());
    let client = Prover::new();
    let bound = bench
        .authority
        .issue_token(&client.proving(&bench, &by_key), "192.0.2.1")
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

/// SEC-004 under `regulated`: every token is bound, so an access key gets one only bound to the
/// key its client proved.
#[test]
fn sec_004_under_regulated_an_access_key_gets_a_token_only_bound_to_a_key() {
    let bench = bench_with(
        "dpop-regulated",
        AssuranceProfile::Regulated,
        Authorization::permissive(),
    );
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());
    // Refused for the proof it lacks, which a client answers by binding a key (D-WP55-8).
    match bench.issue(&asked) {
        Err(refusal @ TokenRefusal::Dpop(_)) => {
            assert_eq!(refusal.error(), codes::iam::INVALID_DPOP_PROOF);
            assert_eq!(refusal.status(), 400);
        }
        other => panic!("a bearer under regulated: {other:?}"),
    }
    let client = Prover::new();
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
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/host/",
        &[(CP, &["hosts.enroll@plane/control/*"])],
    ));
    let (certificate, _) = bench.ca.attest(HOST);
    let held = bench
        .authority
        .issue_token(&with_certificate(&certificate, HOST, CP), "192.0.2.1")
        .expect("issued");
    let (other, _) = bench.ca.attest(OTHER_HOST);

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
    let (renewed, _) = bench.ca.attest(HOST);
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
        "plane/authority/tenant/administration",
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
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let (certificate, key) = bench.ca.attest(DP);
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
    let (replica, replica_key) = bench.ca.attest(DP);
    let other = bench
        .authority
        .issue_token(&with_certificate(&replica, DP, CP), "192.0.2.1")
        .expect("issued");

    let answer = bench
        .authority
        .update_identity_source(
            &operator(),
            "administration",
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
            authority: "administration/acme-ca".to_owned(),
            serial,
            at: match denied.first() {
                Some(Revoked::Key { at, .. }) => *at,
                other => panic!("a key: {other:?}"),
            },
        }]
    );
    // A new certificate for the denied key, which the CRL does not name: no token, with a proof
    // of the key or without.
    let renewed = bench.ca.attest_key(DP, &key);
    let renewed_asked = with_certificate(&renewed, DP, CP);
    assert!(matches!(
        bench.issue(&renewed_asked),
        Err(TokenRefusal::InvalidClient)
    ));
    assert!(matches!(
        bench.issue(&prover.proving(&bench, &renewed_asked)),
        Err(TokenRefusal::InvalidClient)
    ));
    // The denied key as an access key's DPoP key: no token either.
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut by_key = request(&access_key, &secret);
    by_key.resource = Some(DP.to_owned());
    assert!(matches!(
        bench.issue(&prover.proving(&bench, &by_key)),
        Err(TokenRefusal::InvalidClient)
    ));
    // The other replica's key, and a new key, still get theirs.
    let _ = replica_key;
    bench
        .issue(&with_certificate(&replica, DP, CP))
        .expect("another replica");
    let (fresh, _) = bench.ca.attest(DP);
    bench
        .issue(&with_certificate(&fresh, DP, CP))
        .expect("a new key");

    // One security mutation: the source and the key it denies, under one number.
    let authority = bench.recorded(
        "plane/authority/tenant/administration",
        crate::identity_sources::actions::RECORDED,
    );
    let key_record = bench.recorded(
        "plane/authority/tenant/administration",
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
    assert!(matches!(replayed(&key_record[0]), Revocation::Key { .. }));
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

/// SEC-008 and Revocation, Credential revoked: revoking a service account's credential marks
/// every token it got revoked, whichever confirmation it carries, in the list every Plane reads,
/// and the credential gets no token again; a token of another credential of the same service
/// account stays valid.
#[test]
fn sec_008_a_revoked_credential_ends_every_token_it_got() {
    use crate::authority::{CreateCredential, RevokeCredential};

    let bench = bench("revoke-credential");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());
    let bearer = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    assert_eq!(bearer.answer.token_type, "Bearer");
    let bound = bench
        .authority
        .issue_token(&Prover::new().proving(&bench, &asked), "192.0.2.1")
        .expect("issued");
    assert_eq!(bound.answer.token_type, "DPoP");
    let administrator = bench.administrator();
    let made = bench
        .authority
        .create_credential(
            &administrator,
            Tenant::Application,
            "billing",
            CreateCredential {
                idempotency: Idempotency::none(),
                expires_at: None,
            },
        )
        .expect("another credential");
    let mut by_other = request(
        &made.credential.access_key,
        &Zeroizing::new(made.credential.secret_key),
    );
    by_other.resource = Some(DP.to_owned());
    let other = bench
        .authority
        .issue_token(&by_other, "192.0.2.1")
        .expect("issued");

    let revoked = bench
        .authority
        .revoke_credential(
            &administrator,
            Tenant::Application,
            "billing",
            &access_key,
            RevokeCredential {
                idempotency: Idempotency::keyed("bench-1".to_owned()),
                expected_revision: None,
            },
        )
        .expect("revoked");
    assert_eq!(revoked.answer.tokens_revoked, 2);
    for jti in [&bearer.jti, &bound.jti] {
        assert_eq!(status_of(&bench, jti), status::INVALID, "{jti}");
        assert_eq!(listed(&bench, jti), status::INVALID, "{jti}: in the list");
    }
    assert_eq!(status_of(&bench, &other.jti), status::VALID);
    assert_eq!(listed(&bench, &other.jti), status::VALID);
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .issue(&by_other)
        .expect("the other credential still gets one");
}

/// SEC-027, the Authority Plane's records: every revocation, of a token or a Host, and every
/// change of the identities that ends tokens, a credential revoked or an identity deleted, is a
/// security mutation that takes the next number of the space's `security_seq`, recorded whole in
/// the trail of the tenant it is about.
#[test]
fn sec_027_every_revocation_takes_the_next_security_seq_in_its_record() {
    use crate::authority::RevokeCredential;

    let bench = bench("revoke-seq");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());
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
        .revoke_credential(
            &administrator,
            Tenant::Application,
            "billing",
            &access_key,
            RevokeCredential {
                idempotency: Idempotency::keyed("bench-1".to_owned()),
                expected_revision: None,
            },
        )
        .expect("revoked");
    bench
        .authority
        .delete_identity(&administrator, Tenant::Application, "billing", change(2))
        .expect("deleted");
    bench
        .authority
        .revoke_host(&operator(), revoke(HOST))
        .expect("revoked");

    let tenant = bench.recorded(
        "plane/authority/tenant/application",
        crate::authority::actions::REVOCATION_RECORDED,
    );
    let identities = bench.recorded(
        "plane/authority/tenant/application",
        crate::identities::actions::RECORDED,
    );
    let platform = bench.recorded(
        "plane/authority/tenant/administration",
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
    // The credential revoked and the identity deleted, each the identity whole after it, or none.
    let (revoked, deleted) = (
        identity_replayed(&identities[0]),
        identity_replayed(&identities[1]),
    );
    assert!(
        revoked
            .as_ref()
            .is_some_and(|identity| identity.credential(&access_key).is_none())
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
/// identity's tenant; a credential's record carries its hash, which verifies the secret answered
/// once, never the secret itself (SEC-051).
#[test]
fn sec_027_every_change_of_the_identities_takes_the_next_security_seq_in_its_record() {
    use crate::authority::{CreateCredential, CreateIdentity, RevokeCredential, UpdateIdentity};

    let bench = bench("identities-seq");
    let administrator = bench.administrator();
    let idempotency = |at: usize| Idempotency::keyed(format!("identities-{at}"));
    let created = bench
        .authority
        .create_identity(
            &administrator,
            Tenant::Application,
            CreateIdentity {
                idempotency: idempotency(1),
                name: "billing".to_owned(),
                description: "the billing job".to_owned(),
                sources: vec!["permguard".to_owned()],
                subject: None,
                identifier: None,
            },
        )
        .expect("created");
    let first = created.credential.expect("its first credential, once");
    bench
        .authority
        .update_identity(
            &administrator,
            Tenant::Application,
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
    let made = bench
        .authority
        .create_credential(
            &administrator,
            Tenant::Application,
            "billing",
            CreateCredential {
                idempotency: idempotency(3),
                expires_at: None,
            },
        )
        .expect("a credential");
    for (at, state) in [(4, IdentityState::Suspended), (5, IdentityState::Active)] {
        bench
            .authority
            .set_identity_state(
                &administrator,
                Tenant::Application,
                "billing",
                state,
                change(at),
            )
            .expect("suspended, then resumed");
    }
    bench
        .authority
        .revoke_credential(
            &administrator,
            Tenant::Application,
            "billing",
            &made.credential.access_key,
            RevokeCredential {
                idempotency: idempotency(6),
                expected_revision: None,
            },
        )
        .expect("revoked");
    bench
        .authority
        .delete_identity(&administrator, Tenant::Application, "billing", change(7))
        .expect("deleted");

    let records = bench.recorded(
        "plane/authority/tenant/application",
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
    let with_two = replayed[2].as_ref().expect("the second credential");
    let held = with_two
        .credential(&made.credential.access_key)
        .expect("held");
    assert!(
        credentials::verify(&made.credential.secret_key, &held.secret_hash),
        "the hash the Authority Plane keeps, which verifies the secret"
    );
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
            .is_some_and(|identity| identity.credential(&made.credential.access_key).is_none())
    );
    assert_eq!(replayed[6], None, "deleted");
    for record in &records {
        for secret in [&first.secret_key, &made.credential.secret_key] {
            for fact in ["before", "after"] {
                assert!(
                    record
                        .facts
                        .get(fact)
                        .is_none_or(|value| !format!("{value:?}").contains(secret.as_str())),
                    "never the secret"
                );
            }
        }
    }
    // None of them is a revocation: each is recorded once, as a change of the identities.
    assert!(
        bench
            .recorded(
                "plane/authority/tenant/application",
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
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/host/",
        &[(CP, &["hosts.enroll@plane/control/*"])],
    ));
    let (certificate, _) = bench.ca.attest(HOST);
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
    use permguard_host::membership::registration::host::{RegisteringKey as _, RingKey};
    use permguard_host::membership::registration::record::{
        Body, Countersigner, Enrollment, Generation, LIFETIME, Registration,
    };
    use permguard_objects::crypto::suite::Suite;

    struct Attests(permguard_host::first_contact::Attesting, String);
    impl Countersigner for Attests {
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
    let volume = permguard_host::storage::volume::Volume::claim(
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
    let ring = RingKey(Arc::new(ring), permguard_host::keys::ring::DATA_ATTEST);
    let pem = |label: &str, der: &[u8]| {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    };
    std::fs::write(root.join("dp.pem"), pem("CERTIFICATE", certificate)).expect("written");
    std::fs::write(root.join("dp.key"), key.serialize_pem()).expect("written");
    let thumbprint = x509::key_of(certificate).expect("a thumbprint");
    let attesting = Attests(
        permguard_host::first_contact::Attesting::at(root.join("dp.pem"), root.join("dp.key")),
        thumbprint.clone(),
    );
    let (registered_key, signer) = ring.prepare().expect("prepared");
    let challenge = permguard_host::first_contact::challenge().expect("a challenge");
    let body = Body {
        identifier: permguard_core::identifier::Identifier::parse(DP).expect("an identifier"),
        host_id: identity.host_id(),
        host_key: identity.first_fingerprint().to_owned(),
        plane_id: [2; 16],
        boot_id: identity.boot_id(),
        generation: Generation::Claim(identity.generation()),
        credential: thumbprint,
        keys: vec![registered_key],
        previous: None,
        challenge: challenge.clone(),
        issued_at: now(),
        expires_at: now() + LIFETIME,
        earlier: Vec::new(),
    };
    let registration =
        Registration::sign(body, &identity, &attesting, &[signer.as_ref()]).expect("signed");
    let enrollment = Enrollment::sign(&identity, &challenge, now()).expect("enrolled");
    Registered {
        host: format!(
            "permguard://acme.com/global/eu-west-1/host/{}",
            identity.host_id_text()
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
        registrations: vec![
            permguard_host::membership::registration::report::ReportedRegistration {
                registration: registered.registration.clone(),
                credential,
            },
        ],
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
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = bench.ca.attest_key(DP, &key);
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
    let stranger = x509::key_jwk(&bench.ca.attest(OTHER_HOST).0).expect("its key");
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
        bench.issue(&with_certificate(&bench.ca.attest_key(DP, &key), DP, CP)),
        Err(TokenRefusal::InvalidClient)
    ));
    // Repeated: acknowledged, nothing more denied.
    let again = bench
        .authority
        .report_keys(&reporter(), report(&registered, jwk))
        .expect("acknowledged again");
    assert!(again.denied.is_empty());
    let records = bench.recorded(
        "plane/authority/tenant/administration",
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

    let planes = "permguard://acme.com/global/eu-west-1";
    let inventory = format!("{planes}/inventory-plane");
    let shared = |identifier: &str| SharedPlane {
        identifier: Identifier::parse(identifier).expect("parses"),
        peer: "https://peer.acme.internal:5445".to_owned(),
        url: "https://shared.acme.com".to_owned(),
        history: Vec::new(),
    };
    let platform = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
        Identifier::parse(&format!("{planes}/platform-plane")).expect("parses"),
    ));
    platform.offer(
        permguard_host::platform::document::sealed(
            Identifier::parse(&format!("{planes}/platform-plane")).expect("parses"),
            AuthorityPlane {
                identifier: Identifier::parse(AP).expect("parses"),
                url: "https://authority.example:8443".to_owned(),
                issuer: "https://authority.example:8443".to_owned(),
            },
            shared(&format!("{planes}/audit-plane")),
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
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = bench.ca.attest_key(DP, &key);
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
    let attested = |subject: &str, confirmation: Confirmation| {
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
            &attested(&inventory, Confirmation::Certificate("x5t".to_owned())),
            None,
            None,
        )
        .expect("listed to the Inventory Plane named");
    assert_eq!(kinds(&hosts), ["host"]);
    for (caller, confirmation) in [
        (inventory.clone(), Confirmation::Bearer),
        (
            format!("{planes}/inventory-plane/2027"),
            Confirmation::Certificate("x5t".to_owned()),
        ),
    ] {
        let refused = bench
            .authority
            .list_revocations(&attested(&caller, confirmation), None, None)
            .expect_err("not the Inventory Plane named, on a bound token");
        assert!(
            format!("{refused:?}").contains(codes::common::FORBIDDEN),
            "{refused:?}"
        );
    }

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
    fn sec_004_under_regulated_an_access_key_gets_a_token_only_bound_to_a_key_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_004_under_regulated_an_access_key_gets_a_token_only_bound_to_a_key_on_postgresql",
            super::sec_004_under_regulated_an_access_key_gets_a_token_only_bound_to_a_key,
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
    fn sec_008_a_revoked_credential_ends_every_token_it_got_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_008_a_revoked_credential_ends_every_token_it_got_on_postgresql",
            super::sec_008_a_revoked_credential_ends_every_token_it_got,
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
