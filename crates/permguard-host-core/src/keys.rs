// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A key as its public half is known.

use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;

/// A public key and its suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub suite: Suite,
    pub bytes: Vec<u8>,
}

impl PublicKey {
    /// `sha256:` over the canonical public key, the suite's raw encoding: the value an operator
    /// pins out of band.
    pub fn fingerprint(&self) -> String {
        Digest::compute(&self.bytes).to_string()
    }
}
