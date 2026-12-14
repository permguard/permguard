// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_core::Metrics;
use permguard_host::authz::dpop::{self, Expected, Replica, Settings};

const NOW: u64 = 1_800_000_000;
const TOKEN: &str = "eyJhbGciOiJFZERTQSJ9.e30.c2lnbmF0dXJl";

fuzz_target!(|data: &[u8]| {
    let Ok(proof) = std::str::from_utf8(data) else {
        return;
    };
    // A replica of its own per input: its nonce is fresh randomness, so no input carries it and
    // the cache never fills across inputs.
    let replica = Replica::new(Settings::default(), Metrics::none(), NOW);
    let url = dpop::url_of("https://plane.example:9443", "/control/v1/zones");
    let expected = Expected {
        method: "POST",
        url: &url,
        access_token: Some(TOKEN),
        jkt: Some("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"),
        principal: "https://authority.example:8443 subject",
    };
    assert!(
        Replica::check(&replica, proof, &expected, NOW).is_err(),
        "no proof carries a nonce this replica made a moment ago"
    );
    let at_token = Expected {
        access_token: None,
        jkt: None,
        ..expected
    };
    assert!(Replica::check(&replica, proof, &at_token, NOW).is_err());
});
