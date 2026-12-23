// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_authority_plane::identity_sources::oidc::{self, Assertion};

fuzz_target!(|data: &[u8]| {
    // A client assertion as `/token` reads it: a JWT that reads is never one Permguard keeps.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Assertion::read(text);
    }
    // A JWKS answer and a discovery document, as the trust fetcher reads them.
    let algorithms: Vec<String> = oidc::ALGORITHMS.iter().map(|alg| (*alg).to_owned()).collect();
    if let Ok(keys) = oidc::counted_keys(data, &algorithms) {
        assert!(keys.len() <= oidc::MAX_KEYS);
        for key in keys {
            assert!(key.get("d").is_none(), "a private member is never kept");
        }
    }
    let _ = oidc::jwks_uri(data, "https://idp.example");
});
