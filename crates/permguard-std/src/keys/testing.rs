// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A ring for a test that signs (`test-support` only): one Ed25519 key, active from the start,
//! held in memory and published under `<ring>:<thumbprint>`, the one form a key is selected by;
//! or no key at all, for a test of a ring not prepared. What a deployment signs with is the
//! Host's ring (`permguard_host::keys::ring`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use permguard_core::keys::{PublicSet, Result, Sign};
use permguard_core::{Jwk, KeyError, KeyId, KeyManager, Maintenance, Signature};

/// The active Ed25519 key of the ring a test names, as `control.attest` or `data.attest`, or none.
pub struct TestRing {
    key: Option<(String, Ed25519KeyPair)>,
}

impl TestRing {
    /// A fresh key of `ring`, signing at once.
    pub fn new(ring: &str) -> Self {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap_or_else(|error| unreachable!("the system random source: {error}"));
        let pair = Ed25519KeyPair::from_pkcs8(document.as_ref())
            .unwrap_or_else(|error| unreachable!("a key just generated reads: {error}"));
        let x = B64.encode(pair.public_key().as_ref());
        // RFC 7638: the required members of an OKP key, in lexicographic order.
        let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
        let thumbprint = B64.encode(ring::digest::digest(
            &ring::digest::SHA256,
            canonical.as_bytes(),
        ));
        Self {
            key: Some((format!("{ring}:{thumbprint}"), pair)),
        }
    }

    /// A ring with no key: it publishes nothing and refuses to sign.
    pub fn empty() -> Self {
        Self { key: None }
    }

    fn key(&self) -> Result<&(String, Ed25519KeyPair)> {
        self.key
            .as_ref()
            .ok_or_else(|| KeyError::not_ready("the ring has no active key"))
    }
}

impl Sign for TestRing {
    fn active_key_id(&self) -> Result<KeyId> {
        Ok(KeyId::new(self.key()?.0.clone()))
    }

    fn sign(&self, payload: &[u8]) -> Result<Signature> {
        let (kid, pair) = self.key()?;
        Ok(Signature::new(
            KeyId::new(kid.clone()),
            "EdDSA",
            pair.sign(payload).as_ref().to_vec(),
        ))
    }
}

impl PublicSet for TestRing {
    fn public_keys(&self) -> Result<Vec<Jwk>> {
        Ok(self
            .key
            .iter()
            .map(|(kid, pair)| {
                Jwk::okp(
                    kid,
                    "Ed25519",
                    "EdDSA",
                    B64.encode(pair.public_key().as_ref()),
                )
            })
            .collect())
    }
}

impl KeyManager for TestRing {
    fn name(&self) -> &'static str {
        "test"
    }

    /// Nothing moves: the ring keeps the key it was made with, or none.
    fn maintain(&self) -> Result<Maintenance> {
        Ok(Maintenance::default())
    }
}
