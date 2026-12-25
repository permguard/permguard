// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use serde_json::json;

use super::*;

const NOW: u64 = 1_800_000_000;
const URL: &str =
    "https://dp-01.billing.acme.internal:7443/permguard.data.v1.PolicyDecisionPoint/Evaluate";
const TOKEN: &str = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl";
const PRINCIPAL: &str = "https://ap.acme.com:8443 permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";

/// A P-256 key, as a workload's credential key is in the specification's examples.
struct Key(EcdsaKeyPair);

impl Key {
    fn new() -> Self {
        let random = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).expect("a key");
        Self(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("a key"),
        )
    }

    fn jwk(&self) -> serde_json::Value {
        let point = self.0.public_key().as_ref();
        json!({
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        })
    }

    fn jkt(&self) -> String {
        thumbprint(&self.jwk()).expect("a thumbprint")
    }

    /// A proof of `claims` with `header`, signed by this key.
    fn signed(&self, header: serde_json::Value, claims: serde_json::Value) -> String {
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

    /// A proof for `URL` and `TOKEN` carrying `nonce`, with `changes` to its claims: a `null`
    /// removes one.
    fn proof(&self, jti: &str, nonce: Option<&str>, changes: serde_json::Value) -> String {
        let mut claims = json!({
            "jti": jti, "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        for (name, value) in changes.as_object().expect("an object") {
            if value.is_null() {
                claims.as_object_mut().expect("an object").remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        self.signed(
            json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk()}),
            claims,
        )
    }
}

fn expected<'a>(jkt: &'a str, principal: &'a str) -> Expected<'a> {
    Expected {
        method: "POST",
        url: URL,
        access_token: Some(TOKEN),
        jkt: Some(jkt),
        principal,
    }
}

fn settings(cache: u32, per_principal: u32) -> Settings {
    Settings {
        nonce_lifetime: Duration::from_secs(300),
        jti_cache: cache,
        jti_per_principal: per_principal,
    }
}

/// Counts what is recorded against [`NONCE_SATURATION`], and keeps the last [`JTI_CACHE`].
#[derive(Debug, Default)]
struct Saturations(AtomicU64, AtomicU64);

impl permguard_core::Recorder for Saturations {
    fn record(&self, metric: &Metric, _labels: &[permguard_core::Label<'_>], value: f64) {
        if metric.name() == NONCE_SATURATION.name() && value > 0.0 {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        if metric.name() == JTI_CACHE.name() {
            self.1.store(value as u64, Ordering::SeqCst);
        }
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// ARCH-004: the DPoP proof is RFC 9449's, on gRPC with Permguard's stated profile: `typ`
/// `dpop+jwt`, an asymmetric `alg`, `jwk` a public key whose RFC 7638 thumbprint is `cnf.jkt`, the
/// method and the URL the Plane computes from its `public_url` and the operation's path (on gRPC
/// `POST` and `https://<host>:<port>/<service>/<method>`), `iat` within a minute, `ath` the token's
/// SHA-256, and the replica's nonce. Each departure refuses the proof as `invalid_dpop_proof`.
#[test]
fn arch_004_a_proof_follows_rfc_9449_and_the_grpc_profile() {
    let key = Key::new();
    let jkt = key.jkt();
    let replica = Replica::new(settings(100, 10), Metrics::none(), NOW);
    let nonce = replica.nonce(NOW).expect("a nonce");
    // The gRPC profile: `POST`, the listener's public URL and `/<service>/<method>`.
    assert_eq!(
        url_of(
            "https://dp-01.billing.acme.internal:7443/",
            "/permguard.data.v1.PolicyDecisionPoint/Evaluate"
        ),
        URL
    );
    let proved = replica
        .check(
            &key.proof("j-1", Some(&nonce), json!({})),
            &expected(&jkt, PRINCIPAL),
            NOW,
        )
        .expect("a proof of this request");
    assert_eq!(proved.jkt, jkt);
    // The thumbprint is RFC 7638's (its section 3.1 vector).
    let rfc_7638 = json!({
        "kty": "RSA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    });
    assert_eq!(
        thumbprint(&rfc_7638).as_deref(),
        Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    );
    // The query and the fragment are not compared, nor the case of the host or a default port.
    for (n, htu) in [
        format!("{URL}?zone=billing"),
        format!("{URL}#evaluate"),
        URL.replace("dp-01.billing", "DP-01.Billing"),
        "https://dp.acme.internal:443/permguard.data.v1.PolicyDecisionPoint/Evaluate".to_owned(),
    ]
    .iter()
    .enumerate()
    {
        let url = if n == 3 {
            "https://dp.acme.internal/permguard.data.v1.PolicyDecisionPoint/Evaluate"
        } else {
            URL
        };
        replica
            .check(
                &key.proof(&format!("same-{n}"), Some(&nonce), json!({"htu": htu})),
                &Expected {
                    url,
                    ..expected(&jkt, PRINCIPAL)
                },
                NOW,
            )
            .expect(htu);
    }
    // Every other departure: `invalid_dpop_proof`.
    let other = Key::new();
    let ed25519 = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).expect("a key");
    let ed_jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(ed25519.public_key().as_ref())});
    let mut private = key.jwk();
    private["d"] = json!("AAAA");
    let cases: Vec<(&str, String)> = vec![
        (
            "typ",
            key.signed(
                json!({"typ": "jwt", "alg": "ES256", "jwk": key.jwk()}),
                json!({"jti": "t", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN), "nonce": nonce}),
            ),
        ),
        (
            "symmetric alg",
            key.signed(
                json!({"typ": "dpop+jwt", "alg": "HS256", "jwk": key.jwk()}),
                json!({"jti": "t", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN), "nonce": nonce}),
            ),
        ),
        (
            "private key",
            key.signed(
                json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": private}),
                json!({"jti": "t", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN), "nonce": nonce}),
            ),
        ),
        (
            "another key's signature",
            key.signed(
                json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": other.jwk()}),
                json!({"jti": "t", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN), "nonce": nonce}),
            ),
        ),
        (
            "a key of another alg",
            key.signed(
                json!({"typ": "dpop+jwt", "alg": "EdDSA", "jwk": key.jwk()}),
                json!({"jti": "t", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN), "nonce": nonce}),
            ),
        ),
        ("htm", key.proof("t", Some(&nonce), json!({"htm": "GET"}))),
        (
            "htu host",
            key.proof(
                "t",
                Some(&nonce),
                json!({"htu": URL.replace("dp-01", "dp-02")}),
            ),
        ),
        (
            "htu path",
            key.proof(
                "t",
                Some(&nonce),
                json!({"htu": URL.replace("Evaluate", "EvaluateBatch")}),
            ),
        ),
        (
            "htu scheme",
            key.proof(
                "t",
                Some(&nonce),
                json!({"htu": URL.replace("https", "http")}),
            ),
        ),
        ("iat ahead", key.proof("t", Some(&nonce), json!({"iat": NOW + 61}))),
        ("iat behind", key.proof("t", Some(&nonce), json!({"iat": NOW - 61}))),
        ("no jti", key.proof("t", Some(&nonce), json!({"jti": null}))),
        ("no ath", key.proof("t", Some(&nonce), json!({"ath": null}))),
        (
            "another token's ath",
            key.proof("t", Some(&nonce), json!({"ath": token_hash("another")})),
        ),
        ("not a JWS", "a.b".to_owned()),
        ("too large", "a".repeat(MAX_PROOF_BYTES + 1)),
    ];
    for (case, proof) in cases {
        let refused = replica
            .check(&proof, &expected(&jkt, PRINCIPAL), NOW)
            .expect_err(case);
        assert!(
            matches!(refused, Refusal::Invalid(_)),
            "{case}: {refused:?}"
        );
        assert_eq!(refused.code(), codes::iam::INVALID_DPOP_PROOF, "{case}");
    }
    // A key other than the token's `cnf.jkt`, though the proof verifies.
    let refused = replica
        .check(
            &other.proof("t", Some(&nonce), json!({})),
            &expected(&jkt, PRINCIPAL),
            NOW,
        )
        .expect_err("another key than cnf.jkt");
    assert_eq!(refused.code(), codes::iam::INVALID_DPOP_PROOF);
    // An Ed25519 key proves as well, its thumbprint its own.
    let ed_proof = {
        let signing = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"typ": "dpop+jwt", "alg": "EdDSA", "jwk": ed_jwk}).to_string()),
            URL_SAFE_NO_PAD.encode(
                json!({"jti": "ed", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash(TOKEN), "nonce": nonce})
                    .to_string()
            )
        );
        let signature = ed25519.sign(signing.as_bytes());
        format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    };
    let ed_jkt = thumbprint(&ed_jwk).expect("a thumbprint");
    assert_eq!(
        replica
            .check(&ed_proof, &expected(&ed_jkt, PRINCIPAL), NOW)
            .expect("Ed25519")
            .jkt,
        ed_jkt
    );
}

/// The nonce (RFC 9449, section 8): a proof without one, or with another than the replica's in
/// force, is answered `use_dpop_nonce`; each replica holds its own, so a proof works at one only;
/// a nonce lives `dpop.nonce_lifetime`, and a replica's start makes a new one.
#[test]
fn a_proof_carries_the_nonce_of_its_replica_in_force() {
    let key = Key::new();
    let jkt = key.jkt();
    let a = Replica::new(settings(100, 10), Metrics::none(), NOW);
    let b = Replica::new(settings(100, 10), Metrics::none(), NOW);
    let (na, nb) = (a.nonce(NOW).expect("a"), b.nonce(NOW).expect("b"));
    assert_ne!(na, nb, "each replica gives its own nonce");
    for nonce in [None, Some("another")] {
        let refused = a
            .check(
                &key.proof("j", nonce, json!({})),
                &expected(&jkt, PRINCIPAL),
                NOW,
            )
            .expect_err("not the nonce in force");
        assert_eq!(refused, Refusal::UseNonce);
        assert_eq!(refused.code(), codes::iam::USE_DPOP_NONCE);
    }
    let proof = key.proof("j", Some(&na), json!({}));
    a.check(&proof, &expected(&jkt, PRINCIPAL), NOW)
        .expect("replica A's nonce");
    // The same proof at replica B: B expects its own nonce, no shared cache needed.
    assert_eq!(
        b.check(&proof, &expected(&jkt, PRINCIPAL), NOW),
        Err(Refusal::UseNonce)
    );
    // Past its lifetime the nonce changes, and the cache with it.
    let later = NOW + 300;
    let renewed = a.nonce(later).expect("renewed");
    assert_ne!(renewed, na);
    let late = key.proof("k", Some(&na), json!({"iat": later}));
    assert_eq!(
        a.check(&late, &expected(&jkt, PRINCIPAL), later),
        Err(Refusal::UseNonce)
    );
    // A restart is a new replica: a new nonce, so no proof made before it works.
    let restarted = Replica::new(settings(100, 10), Metrics::none(), NOW);
    assert_ne!(restarted.nonce(NOW).expect("restarted"), na);
    assert_eq!(
        restarted.check(&proof, &expected(&jkt, PRINCIPAL), NOW),
        Err(Refusal::UseNonce)
    );
}

/// A proof is accepted once: its `jti` again under the same nonce is `dpop_proof_replayed`,
/// whatever else changed in the proof.
#[test]
fn a_replayed_proof_is_refused() {
    let key = Key::new();
    let jkt = key.jkt();
    let replica = Replica::new(settings(100, 10), Metrics::none(), NOW);
    let nonce = replica.nonce(NOW).expect("a nonce");
    let proof = key.proof("once", Some(&nonce), json!({}));
    replica
        .check(&proof, &expected(&jkt, PRINCIPAL), NOW)
        .expect("first");
    for again in [
        proof,
        key.proof("once", Some(&nonce), json!({"iat": NOW + 1})),
    ] {
        let refused = replica
            .check(&again, &expected(&jkt, PRINCIPAL), NOW + 1)
            .expect_err("replayed");
        assert_eq!(refused, Refusal::Replayed);
        assert_eq!(refused.code(), codes::iam::DPOP_PROOF_REPLAYED);
    }
}

/// SEC-009: no principal holds unbounded resources in the `jti` cache: past its share, its proofs
/// are refused until the nonce changes, and the cache itself never holds more than its bound.
#[test]
fn sec_009_a_principal_holds_at_most_its_share_of_the_jti_cache() {
    let key = Key::new();
    let jkt = key.jkt();
    let replica = Replica::new(settings(10, 3), Metrics::none(), NOW);
    let nonce = replica.nonce(NOW).expect("a nonce");
    for n in 0..3 {
        replica
            .check(
                &key.proof(&format!("a-{n}"), Some(&nonce), json!({})),
                &expected(&jkt, PRINCIPAL),
                NOW,
            )
            .expect("within its share");
    }
    let refused = replica
        .check(
            &key.proof("a-3", Some(&nonce), json!({})),
            &expected(&jkt, PRINCIPAL),
            NOW,
        )
        .expect_err("past its share");
    assert_eq!(refused, Refusal::OverQuota);
    assert_eq!(refused.code(), codes::iam::INVALID_DPOP_PROOF);
    // Its share comes back with the next nonce.
    let later = NOW + 300;
    let renewed = replica.nonce(later).expect("renewed");
    replica
        .check(
            &key.proof("a-4", Some(&renewed), json!({"iat": later})),
            &expected(&jkt, PRINCIPAL),
            later,
        )
        .expect("a new nonce, a new share");
    let state = replica.state.lock().expect("the state");
    assert!(state.seen.len() <= 10 && state.spent.len() <= 10);
}

/// SEC-014: one principal never spends another's share of the `jti` cache, and a refusal under
/// global saturation is counted, never silent: the full cache changes the nonce and empties, the
/// proof that met it and any still carrying the retired nonce are answered `use_dpop_nonce` and
/// counted, and every principal proves again under the new nonce.
#[test]
fn sec_014_one_principal_never_spends_anothers_share_and_saturation_is_counted() {
    let key = Key::new();
    let jkt = key.jkt();
    let counted = Arc::new(Saturations::default());
    let replica = Replica::new(
        settings(4, 2),
        Metrics::new(Arc::clone(&counted) as Arc<dyn permguard_core::Recorder>),
        NOW,
    );
    let nonce = replica.nonce(NOW).expect("a nonce");
    let (a, b, c) = ("iss a", "iss b", "iss c");
    let prove = |jti: &str, nonce: &str, principal: &str| {
        replica.check(
            &key.proof(jti, Some(nonce), json!({})),
            &expected(&jkt, principal),
            NOW,
        )
    };
    // A spends its whole share; its next proof is refused, and B's still accepted.
    prove("a-0", &nonce, a).expect("a");
    prove("a-1", &nonce, a).expect("a");
    assert_eq!(prove("a-2", &nonce, a), Err(Refusal::OverQuota));
    prove("b-0", &nonce, b).expect("b, beside a full share of a");
    prove("b-1", &nonce, b).expect("b");
    assert_eq!(counted.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        counted.1.load(Ordering::SeqCst),
        4,
        "the cache's pressure, full"
    );
    // The whole cache is full: C's proof changes the nonce, refused and counted.
    let refused = prove("c-0", &nonce, c).expect_err("saturated");
    assert_eq!(refused, Refusal::Saturated);
    assert_eq!(refused.code(), codes::iam::USE_DPOP_NONCE);
    assert_eq!(counted.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        counted.1.load(Ordering::SeqCst),
        0,
        "emptied with its nonce"
    );
    let renewed = replica.nonce(NOW).expect("the new nonce");
    assert_ne!(renewed, nonce);
    // A retry still under the retired nonce is refused the same way, and counted.
    assert_eq!(prove("b-2", &nonce, b), Err(Refusal::Saturated));
    assert_eq!(counted.0.load(Ordering::SeqCst), 2);
    // Under the new nonce every principal proves again, A's share renewed.
    prove("c-0", &renewed, c).expect("c retries with the new nonce");
    prove("a-2", &renewed, a).expect("a's share is back");
    prove("b-2", &renewed, b).expect("b");
}
