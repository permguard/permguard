// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! DPoP on the client's side (RFC 9449; `req1-iam-community.md` What a Plane checks): the proof a
//! workload signs with its credential key for every request to a TLS listener, and the one retry
//! a `use_dpop_nonce` refusal earns.
//!
//! | Member      | Value                                                                           |
//! | ----------- | ------------------------------------------------------------------------------- |
//! | `typ`       | `dpop+jwt`                                                                      |
//! | `alg`       | `ES256`, `ES384`, `EdDSA` or `PS256`, the credential key's                     |
//! | `jwk`       | The credential key's public half, the one its certificate carries              |
//! | `htm`       | The request's method; `POST` on gRPC                                            |
//! | `htu`       | The URL called, without query; on gRPC `https://<host>:<port>/<service>/<method>` |
//! | `iat`, `jti`| Now, and 128 random bits                                                         |
//! | `nonce`     | The one the connection was given, once it was given one                         |
//! | `ath`       | The SHA-256 of the access token, beside a token; none at the token endpoint     |
//!
//! A client keeps the nonce per connection: a new connection signs its first proof without one,
//! is refused `use_dpop_nonce` with the replica's `DPoP-Nonce`, and signs again with it, once, on
//! the same connection; a second refusal is the answer, never a loop.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_authority_contract::dpop::PROOF_TYPE;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use x509_parser::prelude::{FromDer as _, X509Certificate};

/// The OID of an Ed25519 public key (RFC 8410).
const ED25519: &str = "1.3.101.112";

/// The key a proof is signed with: a credential's private key, checked against its certificate.
pub struct ProofKey {
    alg: &'static str,
    signer: Signer,
    jwk: serde_json::Value,
    jkt: String,
}

enum Signer {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
    /// A key the Host's custody holds: the proof is signed there, never in this process.
    Held(std::sync::Arc<permguard_host_core::keys::HeldKey>),
}

impl std::fmt::Debug for ProofKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofKey")
            .field("alg", &self.alg)
            .field("jkt", &self.jkt)
            .finish_non_exhaustive()
    }
}

impl ProofKey {
    /// The key of `key_pem` (PKCS#8, or PKCS#1 for RSA), refused unless it is the key of the
    /// certificate `certificate_der`: a proof's key is the credential's, so `cnf.jkt` names the
    /// same key the certificate does.
    pub fn of_certificate(certificate_der: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let (_, certificate) = X509Certificate::from_der(certificate_der)
            .map_err(|error| format!("the certificate does not read: {error}"))?;
        let spki = certificate.public_key();
        let public = spki.subject_public_key.data.as_ref();
        let random = SystemRandom::new();
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| "the credential's key is not a PEM private key".to_owned())?;
        let mismatch = || "the credential's key is not the key of its certificate".to_owned();
        let (alg, signer, jwk) = match &key {
            PrivateKeyDer::Pkcs8(pkcs8) => {
                let der = pkcs8.secret_pkcs8_der();
                if spki.algorithm.algorithm.to_id_string() == ED25519 {
                    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
                        .map_err(|error| format!("the Ed25519 key does not read: {error}"))?;
                    if pair.public_key().as_ref() != public {
                        return Err(mismatch());
                    }
                    let jwk = serde_json::json!({
                        "kty": "OKP", "crv": "Ed25519",
                        "x": URL_SAFE_NO_PAD.encode(public),
                    });
                    ("EdDSA", Signer::Ed25519(pair), jwk)
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    (
                        "ES256",
                        Signer::Ecdsa(check_point(pair, public, "P-256", 32)?),
                        point_jwk(public, "P-256", 32),
                    )
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    (
                        "ES384",
                        Signer::Ecdsa(check_point(pair, public, "P-384", 48)?),
                        point_jwk(public, "P-384", 48),
                    )
                } else {
                    let pair = RsaKeyPair::from_pkcs8(der).map_err(|error| {
                        format!(
                            "the credential's key is none a proof is signed with (EC P-256, \
                             P-384, Ed25519 or RSA): {error}"
                        )
                    })?;
                    rsa(pair, &certificate)?
                }
            }
            PrivateKeyDer::Pkcs1(pkcs1) => {
                let pair = RsaKeyPair::from_der(pkcs1.secret_pkcs1_der())
                    .map_err(|error| format!("the RSA key does not read: {error}"))?;
                rsa(pair, &certificate)?
            }
            _ => {
                return Err(
                    "the credential's key is a SEC1 key: write it as PKCS#8 (`openssl pkcs8 \
                     -topk8 -nocrypt`)"
                        .to_owned(),
                );
            }
        };
        let jkt = permguard_host_core::token::thumbprint(&jwk)
            .ok_or_else(|| "the key has no thumbprint".to_owned())?;
        Ok(Self {
            alg,
            signer,
            jwk,
            jkt,
        })
    }

    /// The key `key_pem` holds, PKCS#8 (EC P-256 or P-384, Ed25519, RSA) or PKCS#1 (RSA), with no
    /// certificate to match: the key a token given is bound to, `cnf.jkt` its thumbprint
    /// (`req1-iam-community.md` CLI: `--token-key-file`; SDKs: a token given with its key).
    pub fn of_pem(key_pem: &[u8]) -> Result<Self, String> {
        let random = SystemRandom::new();
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| "the key is not a PEM private key".to_owned())?;
        let (alg, signer, jwk) = match &key {
            PrivateKeyDer::Pkcs8(pkcs8) => {
                let der = pkcs8.secret_pkcs8_der();
                if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    let jwk = point_jwk(pair.public_key().as_ref(), "P-256", 32);
                    ("ES256", Signer::Ecdsa(pair), jwk)
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    let jwk = point_jwk(pair.public_key().as_ref(), "P-384", 48);
                    ("ES384", Signer::Ecdsa(pair), jwk)
                } else if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
                    let jwk = serde_json::json!({
                        "kty": "OKP", "crv": "Ed25519",
                        "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
                    });
                    ("EdDSA", Signer::Ed25519(pair), jwk)
                } else {
                    let pair = RsaKeyPair::from_pkcs8(der).map_err(|error| {
                        format!(
                            "the key is none a proof is signed with (EC P-256, P-384, Ed25519 or \
                             RSA): {error}"
                        )
                    })?;
                    let jwk = rsa_jwk(&pair);
                    ("PS256", Signer::Rsa(pair), jwk)
                }
            }
            PrivateKeyDer::Pkcs1(pkcs1) => {
                let pair = RsaKeyPair::from_der(pkcs1.secret_pkcs1_der())
                    .map_err(|error| format!("the RSA key does not read: {error}"))?;
                let jwk = rsa_jwk(&pair);
                ("PS256", Signer::Rsa(pair), jwk)
            }
            _ => {
                return Err(
                    "the key is a SEC1 key: write it as PKCS#8 (`openssl pkcs8 -topk8 \
                            -nocrypt`)"
                        .to_owned(),
                );
            }
        };
        let jkt = permguard_host_core::token::thumbprint(&jwk)
            .ok_or_else(|| "the key has no thumbprint".to_owned())?;
        Ok(Self {
            alg,
            signer,
            jwk,
            jkt,
        })
    }

    /// The key the Host's custody holds for a credential, already matched to its certificate
    /// ([`HeldKey::of_certificate`](permguard_host_core::keys::HeldKey::of_certificate)): `ES256`
    /// or `EdDSA`, each proof signed in the custody (`req1-iam-community.md` CL Host: sign DPoP proofs with the
    /// space's credential key, kept in the Host's custody).
    pub fn held(key: std::sync::Arc<permguard_host_core::keys::HeldKey>) -> Result<Self, String> {
        use permguard_objects::crypto::suite::Suite;
        let (alg, jwk) = match key.suite() {
            Suite::P256Sha256V1 => ("ES256", point_jwk(key.public(), "P-256", 32)),
            Suite::Ed25519Sha256V1 => (
                "EdDSA",
                serde_json::json!({
                    "kty": "OKP", "crv": "Ed25519",
                    "x": URL_SAFE_NO_PAD.encode(key.public()),
                }),
            ),
        };
        let jkt = permguard_host_core::token::thumbprint(&jwk)
            .ok_or_else(|| "the key has no thumbprint".to_owned())?;
        Ok(Self {
            alg,
            signer: Signer::Held(key),
            jwk,
            jkt,
        })
    }

    /// A new EC P-256 key the client generates for itself, kept in memory only, an `ES256` signer:
    /// what binds a token when its client sends a DPoP proof to `/token` with no key of its
    /// credential to sign with (`req1-iam-community.md` Who can use mTLS).
    pub fn generate() -> Result<Self, String> {
        Self::p256(&Self::new_p256()?)
    }

    /// A new EC P-256 key, PKCS#8 DER: what a client that binds its tokens to one key across runs
    /// writes, owner-only, beside the tokens it binds (`req1-iam-community.md` CLI).
    pub fn new_p256() -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .map(|pkcs8| zeroize::Zeroizing::new(pkcs8.as_ref().to_vec()))
        .map_err(|_| "the system's random source refused a key".to_owned())
    }

    /// The EC P-256 key `pkcs8` holds, PKCS#8 DER, an `ES256` signer.
    pub fn p256(pkcs8: &[u8]) -> Result<Self, String> {
        let pair = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|_| "the key is no EC P-256 key in PKCS#8".to_owned())?;
        let jwk = point_jwk(pair.public_key().as_ref(), "P-256", 32);
        let jkt = permguard_host_core::token::thumbprint(&jwk)
            .ok_or_else(|| "the key has no thumbprint".to_owned())?;
        Ok(Self {
            alg: "ES256",
            signer: Signer::Ecdsa(pair),
            jwk,
            jkt,
        })
    }

    /// The RFC 7638 thumbprint of the public key: what `cnf.jkt` names.
    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    /// A proof of a request of `method` to `url`, beside `access_token` when there is one and
    /// carrying `nonce` once the connection was given one.
    pub fn proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        now: u64,
    ) -> Result<String, String> {
        let random = SystemRandom::new();
        let mut jti = [0u8; 16];
        random
            .fill(&mut jti)
            .map_err(|_| "the system's random source refused".to_owned())?;
        let mut claims = serde_json::json!({
            "jti": URL_SAFE_NO_PAD.encode(jti),
            "htm": method,
            "htu": url.split(['?', '#']).next().unwrap_or(url),
            "iat": now,
        });
        if let Some(token) = access_token {
            claims["ath"] = permguard_host_core::token::token_hash(token).into();
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        let header = serde_json::json!({ "typ": PROOF_TYPE, "alg": self.alg, "jwk": self.jwk });
        let signing = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = match &self.signer {
            Signer::Ecdsa(pair) => pair
                .sign(&random, signing.as_bytes())
                .map(|signature| signature.as_ref().to_vec()),
            Signer::Ed25519(pair) => Ok(pair.sign(signing.as_bytes()).as_ref().to_vec()),
            Signer::Rsa(pair) => {
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(
                    &signature::RSA_PSS_SHA256,
                    &random,
                    signing.as_bytes(),
                    &mut signature,
                )
                .map(|()| signature)
            }
            Signer::Held(key) => {
                // Both suites a custody holds sign `r ‖ s` or `R ‖ S`: what JWS carries.
                return key
                    .sign(signing.as_bytes())
                    .map(|signature| format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature)))
                    .map_err(|why| format!("the proof could not be signed in the custody: {why}"));
            }
        }
        .map_err(|_| "the proof could not be signed".to_owned())?;
        Ok(format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// The URL a gRPC call's proof names, Permguard's profile of RFC 9449: `https://`, the endpoint's
/// host and port, and the call's `/<service>/<method>`.
pub fn grpc_url(authority: &str, path: &str) -> String {
    format!("https://{authority}{path}")
}

/// Whether an answer refuses a proof for its nonce (RFC 9449, section 8): the challenge, or on
/// gRPC the code, says `use_dpop_nonce`.
pub fn asks_nonce(challenge_or_code: &str) -> bool {
    challenge_or_code.contains(permguard_core::codes::iam::USE_DPOP_NONCE)
}

fn check_point(
    pair: EcdsaKeyPair,
    public: &[u8],
    curve: &str,
    size: usize,
) -> Result<EcdsaKeyPair, String> {
    if pair.public_key().as_ref() != public || public.len() != 1 + 2 * size {
        return Err(format!(
            "the credential's {curve} key is not the key of its certificate"
        ));
    }
    Ok(pair)
}

fn point_jwk(point: &[u8], curve: &str, size: usize) -> serde_json::Value {
    serde_json::json!({
        "kty": "EC", "crv": curve,
        "x": URL_SAFE_NO_PAD.encode(&point[1..=size]),
        "y": URL_SAFE_NO_PAD.encode(&point[1 + size..]),
    })
}

fn rsa(
    pair: RsaKeyPair,
    certificate: &X509Certificate<'_>,
) -> Result<(&'static str, Signer, serde_json::Value), String> {
    let spki = certificate.public_key();
    if pair.public().as_ref() != spki.subject_public_key.data.as_ref() {
        return Err("the credential's RSA key is not the key of its certificate".to_owned());
    }
    let Ok(x509_parser::public_key::PublicKey::RSA(public)) = spki.parsed() else {
        return Err("the certificate's RSA key does not read".to_owned());
    };
    let unsigned = |bytes: &[u8]| {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        URL_SAFE_NO_PAD.encode(&bytes[first..])
    };
    let jwk = serde_json::json!({
        "kty": "RSA", "n": unsigned(public.modulus), "e": unsigned(public.exponent),
    });
    Ok(("PS256", Signer::Rsa(pair), jwk))
}

/// The public JWK of an RSA key pair: its modulus and exponent, unsigned big-endian.
fn rsa_jwk(pair: &RsaKeyPair) -> serde_json::Value {
    let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public());
    let unsigned = |bytes: &[u8]| {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        URL_SAFE_NO_PAD.encode(&bytes[first..])
    };
    serde_json::json!({ "kty": "RSA", "n": unsigned(&public.n), "e": unsigned(&public.e) })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::Metrics;
    use permguard_host::authz::dpop::{Expected, Refusal, Replica, Settings};

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const URL: &str = "https://dp-01.billing.acme.internal:7443/catalog/v1/zones";
    const TOKEN: &str = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl";

    fn credential(algorithm: &'static rcgen::SignatureAlgorithm) -> (Vec<u8>, String) {
        let key = rcgen::KeyPair::generate_for(algorithm).expect("a key");
        let certificate = rcgen::CertificateParams::new(Vec::new())
            .expect("parameters")
            .self_signed(&key)
            .expect("signed");
        (certificate.der().to_vec(), key.serialize_pem())
    }

    fn expected<'a>(jkt: &'a str, access_token: Option<&'a str>) -> Expected<'a> {
        Expected {
            method: "GET",
            url: URL,
            access_token,
            jkt: Some(jkt),
            principal: "orders",
        }
    }

    /// ARCH-004, the client's side: a proof signed with a credential key of each kind a proof
    /// may use verifies at the Planes' verifier (WP-09), names the request with its query left
    /// out, carries the token's `ath`, and is refused `use_dpop_nonce` until it carries the
    /// replica's nonce: the second proof, with it, is accepted, and the same proof again is a
    /// replay.
    #[test]
    fn arch_004_a_client_proof_verifies_at_the_planes_and_follows_the_nonce() {
        for algorithm in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
        ] {
            let (certificate, key) = credential(algorithm);
            let key = ProofKey::of_certificate(&certificate, key.as_bytes()).expect("a proof key");
            let replica = Replica::new(Settings::default(), Metrics::none(), NOW);
            let nonce = replica.nonce(NOW).expect("a nonce");
            let first = key
                .proof(
                    "GET",
                    &format!("{URL}?page_size=10"),
                    Some(TOKEN),
                    None,
                    NOW,
                )
                .expect("a proof");
            assert_eq!(
                replica.check(&first, &expected(key.jkt(), Some(TOKEN)), NOW),
                Err(Refusal::UseNonce),
                "{algorithm:?}: the first proof of a connection carries no nonce"
            );
            let second = key
                .proof("GET", URL, Some(TOKEN), Some(&nonce), NOW)
                .expect("a proof");
            let proved = replica
                .check(&second, &expected(key.jkt(), Some(TOKEN)), NOW)
                .unwrap_or_else(|refusal| panic!("{algorithm:?}: {}", refusal.sentence()));
            assert_eq!(proved.jkt, key.jkt());
            assert_eq!(
                replica.check(&second, &expected(key.jkt(), Some(TOKEN)), NOW),
                Err(Refusal::Replayed)
            );
            // At the token endpoint: no token, so no `ath`.
            let at_token = key
                .proof("POST", URL, None, Some(&nonce), NOW)
                .expect("a proof");
            let expected = Expected {
                method: "POST",
                access_token: None,
                jkt: None,
                ..expected(key.jkt(), None)
            };
            assert!(replica.check(&at_token, &expected, NOW).is_ok());
        }
    }

    /// A proof's key is the credential's: a key that is not the certificate's is refused before
    /// anything is signed, and so is a SEC1 key, named with what to do.
    #[test]
    fn a_proof_key_is_the_key_of_its_certificate() {
        let (certificate, _) = credential(&rcgen::PKCS_ECDSA_P256_SHA256);
        let (_, other) = credential(&rcgen::PKCS_ECDSA_P256_SHA256);
        let refused =
            ProofKey::of_certificate(&certificate, other.as_bytes()).expect_err("another key");
        assert!(
            refused.contains("not the key of its certificate"),
            "{refused}"
        );
        let (_, ed25519) = credential(&rcgen::PKCS_ED25519);
        assert!(ProofKey::of_certificate(&certificate, ed25519.as_bytes()).is_err());
        assert!(ProofKey::of_certificate(&certificate, b"not a key").is_err());
    }

    /// A token given is given with its key alone (`req1-iam-community.md` CLI: `--token-key-file`):
    /// read with no certificate, each kind a proof may use names the thumbprint its certificate's
    /// key names, and signs a proof the Planes' verifier accepts; a SEC1 key or no key is refused.
    #[test]
    fn a_token_s_key_reads_alone_with_the_thumbprint_of_its_certificate_s() {
        for algorithm in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
        ] {
            let (certificate, pem) = credential(algorithm);
            let alone = ProofKey::of_pem(pem.as_bytes()).expect("the key reads alone");
            let of_certificate =
                ProofKey::of_certificate(&certificate, pem.as_bytes()).expect("a proof key");
            assert_eq!(alone.jkt(), of_certificate.jkt(), "{algorithm:?}");
            let replica = Replica::new(Settings::default(), Metrics::none(), NOW);
            let nonce = replica.nonce(NOW).expect("a nonce");
            let proof = alone
                .proof("GET", URL, Some(TOKEN), Some(&nonce), NOW)
                .expect("a proof");
            let proved = replica
                .check(&proof, &expected(alone.jkt(), Some(TOKEN)), NOW)
                .unwrap_or_else(|refusal| panic!("{algorithm:?}: {}", refusal.sentence()));
            assert_eq!(proved.jkt, alone.jkt());
        }
        assert!(ProofKey::of_pem(b"not a key").is_err());
        let sec1 = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\n-----END EC PRIVATE KEY-----\n";
        assert!(
            ProofKey::of_pem(sec1.as_bytes()).is_err_and(|refused| refused.contains("PKCS#8")),
            "SEC1 is named with what to do"
        );
    }

    #[test]
    fn the_grpc_url_and_the_nonce_challenge() {
        assert_eq!(
            grpc_url(
                "dp-01.billing.acme.internal:7443",
                "/permguard.data.v1.PolicyDecisionPoint/Evaluate"
            ),
            "https://dp-01.billing.acme.internal:7443/permguard.data.v1.PolicyDecisionPoint/Evaluate"
        );
        assert!(asks_nonce(permguard_core::api::DPOP_NONCE_CHALLENGE));
        assert!(!asks_nonce(permguard_core::api::DPOP_PROOF_CHALLENGE));
    }
}
