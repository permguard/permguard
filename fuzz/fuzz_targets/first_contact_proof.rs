// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host::first_contact;

fuzz_target!(|data: &[u8]| {
    let Ok(proof) = std::str::from_utf8(data) else {
        return;
    };
    // Whatever it decodes, a proof that verifies carries a chain to check and its claims.
    if let Ok((_, chain)) = first_contact::verify(proof) {
        assert!(!chain.is_empty(), "a verified proof names its attestation");
    }
});
