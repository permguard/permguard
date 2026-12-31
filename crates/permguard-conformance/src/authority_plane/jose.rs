// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The JOSE of the profile: the DPoP proofs it signs, with the vectors' test keys or with the
//! credential's key, and the Authority Plane's signed documents it checks under `/keys`.
//!
//! It is not `permguard_peer_client::dpop`'s on purpose: a client signs well-formed proofs of its own
//! key, while the profile signs each vector's header and claims as the vector writes them, a
//! malformed one included, with the vector's private JWK, in every algorithm the vectors use,
//! `RS256` among them, which no client of Permguard signs with.
//!
//! | Algorithm | Key                         | Signs a proof | Checks a document |
//! | --------- | --------------------------- | :-----------: | :---------------: |
//! | `ES256`   | EC P-256                    | yes           | yes               |
//! | `ES384`   | EC P-384                    | yes           | yes               |
//! | `EdDSA`   | Ed25519                     | yes           | yes               |
//! | `PS256`   | RSA, 2048 bits or more      | yes           | yes               |
//! | `RS256`   | RSA, 2048 bits or more      | yes           | yes               |

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use serde_json::{Value, json};

/// A private key a proof is signed with, and its public JWK.
pub struct Key {
    alg: &'static str,
    signer: Signer,
    jwk: Value,
}

enum Signer {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

impl Key {
    /// A private JWK, as the DPoP vectors write their test keys.
    pub fn of_jwk(private: &Value) -> Result<Self, String> {
        let member = |name: &str| {
            private[name]
                .as_str()
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .ok_or_else(|| format!("the JWK has no `{name}`"))
        };
        let random = SystemRandom::new();
        let ecdsa = |alg, crv: &str| -> Result<(Signer, Value), String> {
            let point = [vec![4], member("x")?, member("y")?].concat();
            let pair =
                EcdsaKeyPair::from_private_key_and_public_key(alg, &member("d")?, &point, &random)
                    .map_err(|error| format!("the {crv} key does not read: {error}"))?;
            Ok((
                Signer::Ecdsa(pair),
                public_of(private, &["kty", "crv", "x", "y"]),
            ))
        };
        let (alg, (signer, jwk)) = match (private["kty"].as_str(), private["crv"].as_str()) {
            (Some("EC"), Some("P-256")) => (
                "ES256",
                ecdsa(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, "P-256")?,
            ),
            (Some("EC"), Some("P-384")) => (
                "ES384",
                ecdsa(&signature::ECDSA_P384_SHA384_FIXED_SIGNING, "P-384")?,
            ),
            (Some("OKP"), Some("Ed25519")) => (
                "EdDSA",
                (
                    Signer::Ed25519(
                        Ed25519KeyPair::from_seed_and_public_key(&member("d")?, &member("x")?)
                            .map_err(|error| format!("the Ed25519 key does not read: {error}"))?,
                    ),
                    public_of(private, &["kty", "crv", "x"]),
                ),
            ),
            (Some("RSA"), _) => {
                let components = ring::rsa::KeyPairComponents {
                    public_key: ring::rsa::PublicKeyComponents {
                        n: member("n")?,
                        e: member("e")?,
                    },
                    d: member("d")?,
                    p: member("p")?,
                    q: member("q")?,
                    dP: member("dp")?,
                    dQ: member("dq")?,
                    qInv: member("qi")?,
                };
                let pair = RsaKeyPair::from_components(&components)
                    .map_err(|error| format!("the RSA key does not read: {error}"))?;
                (
                    "PS256",
                    (Signer::Rsa(pair), public_of(private, &["kty", "n", "e"])),
                )
            }
            _ => return Err("the JWK is of no key type a proof is signed with".to_owned()),
        };
        Ok(Self { alg, signer, jwk })
    }

    /// A private key in PEM, PKCS #8, or PKCS #1 for RSA: a credential's.
    pub fn of_pem(pem: &[u8]) -> Result<Self, String> {
        let random = SystemRandom::new();
        let key =
            PrivateKeyDer::from_pem_slice(pem).map_err(|_| "the key is no PEM private key")?;
        let (alg, signer) = match &key {
            PrivateKeyDer::Pkcs8(pkcs8) => {
                let der = pkcs8.secret_pkcs8_der();
                if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    ("ES256", Signer::Ecdsa(pair))
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                    &random,
                ) {
                    ("ES384", Signer::Ecdsa(pair))
                } else if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
                    ("EdDSA", Signer::Ed25519(pair))
                } else {
                    let pair = RsaKeyPair::from_pkcs8(der).map_err(|error| {
                        format!("the key is of no type a proof is signed with: {error}")
                    })?;
                    ("PS256", Signer::Rsa(pair))
                }
            }
            PrivateKeyDer::Pkcs1(pkcs1) => (
                "PS256",
                Signer::Rsa(
                    RsaKeyPair::from_der(pkcs1.secret_pkcs1_der())
                        .map_err(|error| format!("the RSA key does not read: {error}"))?,
                ),
            ),
            _ => return Err("the key is a SEC1 key: write it as PKCS #8".to_owned()),
        };
        let jwk = match &signer {
            Signer::Ecdsa(pair) => {
                let point = pair.public_key().as_ref();
                let size = (point.len() - 1) / 2;
                json!({
                    "kty": "EC",
                    "crv": if alg == "ES256" { "P-256" } else { "P-384" },
                    "x": b64(&point[1..=size]),
                    "y": b64(&point[1 + size..]),
                })
            }
            Signer::Ed25519(pair) => {
                json!({ "kty": "OKP", "crv": "Ed25519", "x": b64(pair.public_key().as_ref()) })
            }
            Signer::Rsa(pair) => {
                let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public());
                json!({ "kty": "RSA", "n": b64(unsigned(&public.n)), "e": b64(unsigned(&public.e)) })
            }
        };
        Ok(Self { alg, signer, jwk })
    }

    /// The algorithm this key signs with.
    pub fn alg(&self) -> &'static str {
        self.alg
    }

    /// Its public JWK.
    pub fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// A compact JWS of `header` and `claims`, signed by this key as it signs whatever `alg` the
    /// header names: an RSA key signs `RS256` or `PS256` as named, every other key its own. With
    /// `altered`, the claims sent are those, not the ones signed.
    pub fn sign(
        &self,
        header: &Value,
        claims: &Value,
        altered: Option<&Value>,
    ) -> Result<String, String> {
        let signing = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let random = SystemRandom::new();
        let signed = match &self.signer {
            Signer::Ecdsa(pair) => pair
                .sign(&random, signing.as_bytes())
                .map(|signature| signature.as_ref().to_vec()),
            Signer::Ed25519(pair) => Ok(pair.sign(signing.as_bytes()).as_ref().to_vec()),
            Signer::Rsa(pair) => {
                let padding: &dyn signature::RsaEncoding = if header["alg"] == "RS256" {
                    &signature::RSA_PKCS1_SHA256
                } else {
                    &signature::RSA_PSS_SHA256
                };
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(padding, &random, signing.as_bytes(), &mut signature)
                    .map(|()| signature)
            }
        }
        .map_err(|_| "the proof could not be signed".to_owned())?;
        let sent = match altered {
            Some(claims) => format!("{}.{}", b64(header.to_string()), b64(claims.to_string())),
            None => signing,
        };
        Ok(format!("{sent}.{}", b64(signed)))
    }
}

/// The members of `jwk` a public key keeps.
fn public_of(jwk: &Value, members: &[&str]) -> Value {
    Value::Object(
        members
            .iter()
            .filter_map(|member| Some(((*member).to_owned(), jwk.get(*member)?.clone())))
            .collect(),
    )
}

fn unsigned(bytes: &[u8]) -> &[u8] {
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[first..]
}

/// Unpadded base64url.
pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The SHA-256 of `bytes`, unpadded base64url: a certificate's `x5t#S256`.
pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    b64(sha2::Sha256::digest(bytes))
}

/// A compact JWS read: its header and its claims, as JSON objects.
pub fn read(compact: &str) -> Result<(Value, Value), String> {
    let mut parts = compact.split('.');
    let (Some(header), Some(claims), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a compact JWS of three parts".to_owned());
    };
    let decode = |part: &str, what: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter(Value::is_object)
            .ok_or_else(|| format!("its {what} is no JSON object"))
    };
    Ok((decode(header, "header")?, decode(claims, "claims")?))
}

/// Checks the signature of `compact` under the key of `keys`, a JWK set's `keys`, its header's
/// `kid` names, by the algorithm its header names; answers the header and the claims.
pub fn verify(compact: &str, keys: &[Value]) -> Result<(Value, Value), String> {
    let (header, claims) = read(compact)?;
    let kid = header["kid"].as_str().ok_or("its header names no `kid`")?;
    let key = keys
        .iter()
        .find(|key| key["kid"] == kid)
        .ok_or_else(|| format!("no key of `/keys` is `{kid}`"))?;
    let member = |name: &str| {
        key[name]
            .as_str()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .ok_or_else(|| format!("the key `{kid}` has no `{name}`"))
    };
    let (signing, signature) = compact
        .rsplit_once('.')
        .ok_or("not a compact JWS of three parts")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| "its signature is no base64url")?;
    let alg = header["alg"].as_str().unwrap_or_default();
    let checked = match alg {
        "EdDSA" => signature::UnparsedPublicKey::new(&signature::ED25519, member("x")?)
            .verify(signing.as_bytes(), &signature),
        "ES256" | "ES384" => {
            let algorithm: &dyn signature::VerificationAlgorithm = if alg == "ES256" {
                &signature::ECDSA_P256_SHA256_FIXED
            } else {
                &signature::ECDSA_P384_SHA384_FIXED
            };
            let point = [vec![4], member("x")?, member("y")?].concat();
            signature::UnparsedPublicKey::new(algorithm, point)
                .verify(signing.as_bytes(), &signature)
        }
        "RS256" | "PS256" => {
            let algorithm = if alg == "RS256" {
                &signature::RSA_PKCS1_2048_8192_SHA256
            } else {
                &signature::RSA_PSS_2048_8192_SHA256
            };
            ring::rsa::PublicKeyComponents {
                n: member("n")?,
                e: member("e")?,
            }
            .verify(algorithm, signing.as_bytes(), &signature)
        }
        other => return Err(format!("`{other}` is no algorithm the contract signs with")),
    };
    checked.map_err(|_| format!("its signature does not verify under `{kid}`"))?;
    Ok((header, claims))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(super::super::DPOP_VECTORS).expect("the vectors parse")
    }

    /// Every test key of the vectors reads, its public JWK is the vectors' and its thumbprint the
    /// one the Planes compute; what it signs verifies under that JWK, as a document of the
    /// Authority Plane is checked.
    #[test]
    fn every_test_key_signs_what_its_public_key_verifies() {
        for entry in vectors()["keys"].as_array().expect("keys") {
            let key = Key::of_jwk(&entry["private_jwk"]).expect("the key reads");
            assert_eq!(key.jwk(), &entry["public_jwk"], "{}", entry["name"]);
            assert_eq!(key.alg(), entry["alg"], "{}", entry["name"]);
            assert_eq!(
                permguard_host_core::token::thumbprint(key.jwk()).as_deref(),
                entry["thumbprint"].as_str()
            );
            let mut published = key.jwk().clone();
            published["kid"] = json!("k");
            let header = json!({ "alg": key.alg(), "kid": "k" });
            let signed = key
                .sign(&header, &json!({ "sub": "x" }), None)
                .expect("signed");
            assert_eq!(
                verify(&signed, std::slice::from_ref(&published))
                    .expect("verified")
                    .1["sub"],
                "x"
            );
            let altered = key
                .sign(
                    &header,
                    &json!({ "sub": "x" }),
                    Some(&json!({ "sub": "y" })),
                )
                .expect("signed");
            assert!(verify(&altered, &[published]).is_err(), "{}", entry["name"]);
        }
    }
}
