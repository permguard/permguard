// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The keys that sign a key registration, and how each signature is checked: the Host's identity
//! key and the keys it registers are of a suite; the attestation key is whatever key the
//! workload's certificate holds, proved by the call that carries the registration.
//!
//! | Key                | Algorithms                                      | Public form, as checked        |
//! | ------------------ | ----------------------------------------------- | ------------------------------ |
//! | identity, a ring's | `EdDSA` (Ed25519), `ES256` (P-256)              | the suite's raw bytes          |
//! | attestation        | `EdDSA`, `ES256`, `ES384` (P-384), `PS256` (RSA) | from its JWK (RFC 7638 members) |

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_objects::crypto::suite::Suite;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

/// A signature algorithm a registration's signer may use, by its COSE value (RFC 9053).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    EdDsa,
    Es256,
    Es384,
    Ps256,
}

impl Alg {
    /// The COSE `alg` value.
    pub fn cose(self) -> i64 {
        match self {
            Self::EdDsa => -8,
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Ps256 => -37,
        }
    }

    /// The algorithm of the COSE value `alg`.
    pub fn of_cose(alg: i64) -> Option<Self> {
        match alg {
            -8 => Some(Self::EdDsa),
            -7 => Some(Self::Es256),
            -35 => Some(Self::Es384),
            -37 => Some(Self::Ps256),
            _ => None,
        }
    }

    /// The algorithm a key of `suite` signs with.
    pub fn of_suite(suite: Suite) -> Self {
        match suite {
            Suite::Ed25519Sha256V1 => Self::EdDsa,
            Suite::P256Sha256V1 => Self::Es256,
        }
    }

    /// The JOSE name of the algorithm, as a JWS header names it.
    pub fn of_jose(name: &str) -> Option<Self> {
        match name {
            "EdDSA" => Some(Self::EdDsa),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "PS256" => Some(Self::Ps256),
            _ => None,
        }
    }

    fn verification(self) -> &'static dyn VerificationAlgorithm {
        match self {
            Self::EdDsa => &signature::ED25519,
            Self::Es256 => &signature::ECDSA_P256_SHA256_FIXED,
            Self::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
            Self::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
        }
    }

    /// Whether `signature` over `message` holds under `public`, a key of this algorithm in the
    /// form [`AttestationKey`] keeps.
    pub fn verify(self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(self.verification(), public)
            .verify(message, signature)
            .is_ok()
    }
}

/// The attestation key a call proved, by the certificate on its connection or the key of its DPoP
/// proof: what the registration's `attestation` must name, and what signs it beside the Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationKey {
    alg: Alg,
    public: Vec<u8>,
    thumbprint: String,
    jwk: serde_json::Value,
}

impl AttestationKey {
    /// The key of the certificate `der`, as the TLS handshake verified it.
    pub fn of_certificate(der: &[u8]) -> Result<Self, String> {
        let jwk = crate::x509::key_jwk(der)
            .ok_or_else(|| "the certificate's key is of no type a registration reads".to_owned())?;
        Self::of_jwk(&jwk)
    }

    /// The key `jwk` names, a DPoP proof's or one a report carries: EC P-256 or P-384, Ed25519, or
    /// RSA of at least 2048 bits.
    pub fn of_jwk(jwk: &serde_json::Value) -> Result<Self, String> {
        let member = |name: &str| -> Result<Vec<u8>, String> {
            let text = jwk
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("the key names no `{name}`"))?;
            URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|_| format!("the key's `{name}` is not unpadded base64url"))
        };
        let kty = jwk.get("kty").and_then(serde_json::Value::as_str);
        let crv = jwk.get("crv").and_then(serde_json::Value::as_str);
        let (alg, public) = match (kty, crv) {
            (Some("OKP"), Some("Ed25519")) => {
                let x = member("x")?;
                if x.len() != 32 {
                    return Err("an Ed25519 key is 32 bytes".to_owned());
                }
                (Alg::EdDsa, x)
            }
            (Some("EC"), Some(curve @ ("P-256" | "P-384"))) => {
                let (alg, size) = if curve == "P-256" {
                    (Alg::Es256, 32)
                } else {
                    (Alg::Es384, 48)
                };
                let (x, y) = (member("x")?, member("y")?);
                if x.len() != size || y.len() != size {
                    return Err(format!("a {curve} coordinate is {size} bytes"));
                }
                let mut point = Vec::with_capacity(1 + 2 * size);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                (alg, point)
            }
            (Some("RSA"), _) => {
                let (n, e) = (member("n")?, member("e")?);
                (Alg::Ps256, rsa_public_key(&n, &e)?)
            }
            _ => return Err("the key is of no type a registration reads".to_owned()),
        };
        let thumbprint = crate::authz::dpop::thumbprint(jwk)
            .ok_or_else(|| "the key has no RFC 7638 thumbprint".to_owned())?;
        let jwk = required_members(jwk, kty.unwrap_or_default());
        Ok(Self {
            alg,
            public,
            thumbprint,
            jwk,
        })
    }

    /// Its RFC 7638 thumbprint: what a registration's `attestation`, and a token's `cnf.jkt`,
    /// name.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// The algorithm it signs with.
    pub fn alg(&self) -> Alg {
        self.alg
    }

    /// The key as a JWK of its required members alone: what a key report carries.
    pub fn jwk(&self) -> &serde_json::Value {
        &self.jwk
    }

    /// Whether `signature` over `message` by `alg` holds under this key.
    pub fn verifies(&self, alg: i64, message: &[u8], signature: &[u8]) -> bool {
        Alg::of_cose(alg) == Some(self.alg) && self.alg.verify(&self.public, message, signature)
    }
}

/// `jwk` with only the members RFC 7638 names for its type.
fn required_members(jwk: &serde_json::Value, kty: &str) -> serde_json::Value {
    let names: &[&str] = match kty {
        "EC" => &["crv", "kty", "x", "y"],
        "OKP" => &["crv", "kty", "x"],
        _ => &["e", "kty", "n"],
    };
    serde_json::Value::Object(
        names
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), jwk.get(*name)?.clone())))
            .collect(),
    )
}

/// The DER `RSAPublicKey` (RFC 8017 A.1.1) of the modulus `n` and the exponent `e`, unsigned
/// big-endian: what `ring` verifies an RSA signature with.
fn rsa_public_key(n: &[u8], e: &[u8]) -> Result<Vec<u8>, String> {
    fn integer(bytes: &[u8]) -> Vec<u8> {
        let start = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        let mut value = bytes[start..].to_vec();
        if value.first().is_none_or(|byte| byte & 0x80 != 0) {
            value.insert(0, 0);
        }
        let mut out = vec![0x02];
        out.extend(length(value.len()));
        out.extend(value);
        out
    }
    fn length(len: usize) -> Vec<u8> {
        if len < 0x80 {
            return vec![len as u8];
        }
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
    if n.len() < 256 || n.len() > 1024 || e.is_empty() || e.len() > 8 {
        return Err("an RSA key is 2048 to 8192 bits, its exponent at most 64".to_owned());
    }
    let body = [integer(n), integer(e)].concat();
    let mut out = vec![0x30];
    out.extend(length(body.len()));
    out.extend(body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_certificates_key_is_read_with_the_thumbprint_its_token_names() {
        for algorithm in [
            &rcgen::PKCS_ED25519,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ] {
            let key = rcgen::KeyPair::generate_for(algorithm).expect("a key");
            let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
                .expect("params")
                .self_signed(&key)
                .expect("a certificate");
            let read = AttestationKey::of_certificate(certificate.der()).expect("read");
            assert_eq!(
                Some(read.thumbprint().to_owned()),
                crate::x509::key_of(certificate.der())
            );
            assert_eq!(AttestationKey::of_jwk(read.jwk()).expect("again"), read);
        }
    }

    #[test]
    fn an_rsa_jwk_is_read_as_the_der_key_ring_verifies() {
        let n = vec![0xc5; 256];
        let der = rsa_public_key(&n, &[1, 0, 1]).expect("encodes");
        // SEQUENCE, long length, INTEGER of 257 bytes (a leading zero), INTEGER 65537.
        assert_eq!(&der[..4], &[0x30, 0x82, 0x01, 0x0a]);
        assert_eq!(&der[4..8], &[0x02, 0x82, 0x01, 0x01]);
        assert_eq!(&der[der.len() - 5..], &[0x02, 0x03, 1, 0, 1]);
        assert!(rsa_public_key(&[0xc5; 128], &[1, 0, 1]).is_err());
    }

    #[test]
    fn a_key_of_another_type_is_refused() {
        assert!(AttestationKey::of_jwk(&serde_json::json!({"kty": "oct", "k": "AAAA"})).is_err());
        assert!(
            AttestationKey::of_jwk(
                &serde_json::json!({"kty": "OKP", "crv": "X25519", "x": "AAAA"})
            )
            .is_err()
        );
    }
}
