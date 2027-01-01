// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host a Plane's declaration is registered on, with rings that sign whatever they are given:
//! what the tests of the Control Plane's composition share with those of the all-in-one, where the
//! Data Plane is registered beside it.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_core::keys::{Jwk, PublicSet, Sign, Signature};
use permguard_core::{BuildSettings, Config, KeyId, KeyManager, Layers, Maintenance};
use permguard_host::composition::{DATA_ATTEST, HOST_OPERATIONS, Host};

/// A ring of one key, that signs whatever it is given.
pub struct Ring(pub &'static str);

impl Sign for Ring {
    fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
        Ok(KeyId::new(self.0))
    }

    fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<Signature> {
        Ok(Signature::new(
            KeyId::new(self.0),
            "EdDSA",
            payload.to_vec(),
        ))
    }
}

impl PublicSet for Ring {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
        Ok(vec![Jwk::okp(self.0, "Ed25519", "EdDSA", "x")])
    }
    fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
        Ok(permguard_core::keys::KeySetView {
            epoch: 1,
            digest: [0x5a; 32],
            algorithm: "EdDSA",
        })
    }
}

impl KeyManager for Ring {
    fn name(&self) -> &'static str {
        "ring"
    }

    fn maintain(&self) -> permguard_core::keys::Result<Maintenance> {
        Ok(Maintenance::default())
    }
}

/// The configuration of a Host that states nothing.
pub fn config() -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new(),
    )
    .expect("the config builds")
}

/// A Host holding the rings the Control and the Data Plane name, and its operations'.
pub fn host() -> Host {
    Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .ring(
            permguard_host::composition::CONTROL_ATTEST,
            Arc::new(Ring("control")),
        )
        .ring(DATA_ATTEST, Arc::new(Ring("data")))
        .ring(HOST_OPERATIONS, Arc::new(Ring("operations")))
        .build()
}
