// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host_core::spiffe::{Bundle, SpiffeId};

// What a SPIFFE trust domain hands the Authority Plane: its bundle, as its endpoint serves it or
// as the first one handed over, and a SPIFFE ID, as an X.509-SVID's URI SAN or `client_id` names
// it.
fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = Bundle::parse(data) {
        assert!(!bundle.roots.is_empty(), "a bundle read holds a root");
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(id) = SpiffeId::parse(text)
    {
        assert_eq!(id.as_str(), text, "a SPIFFE ID reads as it is written");
    }
});
