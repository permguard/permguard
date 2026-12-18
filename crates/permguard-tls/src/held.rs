// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A private key a TLS handshake signs with and never reads: held by a key custody, a PKCS#11
//! token or a KMS, so it is never a file (`req1-iam-community.md` The key is the identity, "The key
//! stays put"). The handshake hands the message to [`Sign`], which the custody signs; the bytes of
//! the key never reach this process.
//!
//! | Algorithm         | Scheme offered           | The custody answers   | The handshake sends |
//! | ----------------- | ------------------------ | --------------------- | ------------------- |
//! | Ed25519           | `ED25519`                | `R ‖ S`, 64 bytes     | the same            |
//! | ECDSA P-256       | `ECDSA_NISTP256_SHA256`  | `r ‖ s`, 64 bytes     | DER `ECDSA-Sig-Value` |

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// The SubjectPublicKeyInfo of an Ed25519 key, before its 32 bytes (RFC 8410).
const ED25519_SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The SubjectPublicKeyInfo of a P-256 key, before its uncompressed point of 65 bytes (RFC 5480).
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// What signs a message with a held key: the custody's signature, `R ‖ S` for Ed25519 and `r ‖ s`
/// for P-256, or why it refused.
pub type Sign = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// The algorithm of a held key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldAlgorithm {
    Ed25519,
    EcdsaP256,
}

/// A key a custody holds, as a TLS handshake signs with it.
pub struct HeldKey {
    algorithm: HeldAlgorithm,
    spki: Vec<u8>,
    sign: Sign,
}

impl fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl HeldKey {
    /// The key of `algorithm` whose public half is `public` (Ed25519's 32 bytes, P-256's
    /// uncompressed point), signing through `sign`. Refused when `public` is not of the algorithm.
    pub fn signing(
        algorithm: HeldAlgorithm,
        public: &[u8],
        sign: Sign,
    ) -> Result<Arc<dyn SigningKey>, String> {
        let spki = match algorithm {
            HeldAlgorithm::Ed25519 if public.len() == 32 => [&ED25519_SPKI[..], public].concat(),
            HeldAlgorithm::EcdsaP256 if public.len() == 65 && public[0] == 0x04 => {
                [&P256_SPKI[..], public].concat()
            }
            _ => {
                return Err(format!(
                    "a public key of {} bytes is no {algorithm:?} key",
                    public.len()
                ));
            }
        };
        Ok(Arc::new(Self {
            algorithm,
            spki,
            sign,
        }))
    }

    fn scheme(&self) -> SignatureScheme {
        match self.algorithm {
            HeldAlgorithm::Ed25519 => SignatureScheme::ED25519,
            HeldAlgorithm::EcdsaP256 => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
}

impl SigningKey for HeldKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.scheme();
        offered.contains(&scheme).then(|| {
            Box::new(HeldSigner {
                algorithm: self.algorithm,
                scheme,
                sign: Arc::clone(&self.sign),
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.algorithm {
            HeldAlgorithm::Ed25519 => SignatureAlgorithm::ED25519,
            HeldAlgorithm::EcdsaP256 => SignatureAlgorithm::ECDSA,
        }
    }
}

struct HeldSigner {
    algorithm: HeldAlgorithm,
    scheme: SignatureScheme,
    sign: Sign,
}

impl fmt::Debug for HeldSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl Signer for HeldSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let signature = (self.sign)(message).map_err(|why| {
            rustls::Error::General(format!("the key custody refused to sign: {why}"))
        })?;
        match self.algorithm {
            HeldAlgorithm::Ed25519 if signature.len() == 64 => Ok(signature),
            HeldAlgorithm::EcdsaP256 if signature.len() == 64 => {
                Ok(der_signature(&signature[..32], &signature[32..]))
            }
            _ => Err(rustls::Error::General(format!(
                "the key custody answered a signature of {} bytes, not 64",
                signature.len()
            ))),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// The DER `ECDSA-Sig-Value` of `r` and `s` (RFC 3279, section 2.2.3): two positive INTEGERs.
fn der_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let integer = |bytes: &[u8]| {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let digits = &bytes[first..];
        let mut out = vec![0x02];
        // A leading bit set reads as negative: a zero byte keeps the integer positive.
        if digits[0] & 0x80 != 0 {
            out.push(u8::try_from(digits.len() + 1).unwrap_or(u8::MAX));
            out.push(0);
        } else {
            out.push(u8::try_from(digits.len()).unwrap_or(u8::MAX));
        }
        out.extend_from_slice(digits);
        out
    };
    let (r, s) = (integer(r), integer(s));
    let mut out = vec![0x30, u8::try_from(r.len() + s.len()).unwrap_or(u8::MAX)];
    out.extend(r);
    out.extend(s);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    /// A P-256 key held by a stand-in custody: the handshake's signature is the custody's `r ‖ s`
    /// in DER, and it verifies under the key's public half.
    #[test]
    fn a_held_p256_key_signs_a_handshake_in_der() {
        use ring::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED_SIGNING};
        use ring::signature::{EcdsaKeyPair, KeyPair as _, UnparsedPublicKey};

        let random = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).expect("a key");
        let pair = Arc::new(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("reads"),
        );
        let public = pair.public_key().as_ref().to_vec();
        let custody = Arc::clone(&pair);
        let key = HeldKey::signing(
            HeldAlgorithm::EcdsaP256,
            &public,
            Arc::new(move |message: &[u8]| {
                custody
                    .sign(&ring::rand::SystemRandom::new(), message)
                    .map(|signature| signature.as_ref().to_vec())
                    .map_err(|error| error.to_string())
            }),
        )
        .expect("a P-256 key");
        assert_eq!(key.algorithm(), SignatureAlgorithm::ECDSA);
        assert!(key.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        let signer = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("its scheme is offered");
        for _ in 0..16 {
            let signature = signer.sign(b"the handshake").expect("signed");
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public)
                .verify(b"the handshake", &signature)
                .expect("the DER signature verifies");
        }
        let spki = key.public_key().expect("its public key");
        assert!(spki.as_ref().ends_with(&public));
    }

    #[test]
    fn a_held_ed25519_key_signs_as_is_and_a_wrong_public_half_is_refused() {
        use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};

        let random = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).expect("a key");
        let pair = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("reads"));
        let public = pair.public_key().as_ref().to_vec();
        let custody = Arc::clone(&pair);
        let key = HeldKey::signing(
            HeldAlgorithm::Ed25519,
            &public,
            Arc::new(move |message: &[u8]| Ok(custody.sign(message).as_ref().to_vec())),
        )
        .expect("an Ed25519 key");
        let signature = key
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("offered")
            .sign(b"m")
            .expect("signed");
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(b"m", &signature)
            .expect("verifies");
        assert!(
            HeldKey::signing(HeldAlgorithm::EcdsaP256, &public, Arc::new(|_| Ok(vec![]))).is_err()
        );

        let refusing = HeldKey::signing(
            HeldAlgorithm::Ed25519,
            &public,
            Arc::new(|_: &[u8]| Err("the token is gone".to_owned())),
        )
        .expect("a key");
        let refused = refusing
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("offered")
            .sign(b"m")
            .expect_err("the custody refused");
        assert!(
            refused.to_string().contains("the token is gone"),
            "{refused}"
        );
    }
}
