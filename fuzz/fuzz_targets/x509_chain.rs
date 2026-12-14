// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_authority_plane::x509;

// A client's chain as the TLS handshake hands it to `/token`: the bytes as one certificate, and
// split in two as an end entity and an intermediate, against the same bytes as an anchor; and the
// end entity's key, which a DPoP proof sent with it names.
fuzz_target!(|data: &[u8]| {
    let now = 1_800_000_000;
    let _ = x509::key_of(data);
    let _ = x509::verify(&[data.to_vec()], &[], None, now);
    let middle = data.len() / 2;
    let chain = [data[..middle].to_vec(), data[middle..].to_vec()];
    let _ = x509::verify(&chain, &[data.to_vec()], Some(data), now);
});
