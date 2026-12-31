// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host_core::x509;

// A chain as a TLS handshake hands it over, a client's to `/token` and a server's to a Host that
// checks who answers: the bytes as one certificate, and split in two as an end entity and an
// intermediate, against the same bytes as an anchor; and the end entity's key, which a DPoP proof
// sent with it names.
fuzz_target!(|data: &[u8]| {
    let now = 1_800_000_000;
    let _ = x509::key_of(data);
    let _ = x509::key_jwk(data);
    let _ = x509::verify(&[data.to_vec()], &[], None, now);
    let middle = data.len() / 2;
    let chain = [data[..middle].to_vec(), data[middle..].to_vec()];
    let _ = x509::verify(&chain, &[data.to_vec()], Some(data), now);
    let _ = x509::verify_server(&[data.to_vec()], &[], None, now);
    let _ = x509::verify_server(&chain, &[data.to_vec()], Some(data), now);
    // The same bytes as an X.509-SVID under a bundle's roots, a client's and a server's, and as a
    // CRL the trust fetcher read.
    let _ = x509::verify_svid(&[data.to_vec()], &[], now);
    let _ = x509::verify_svid(&chain, &[data.to_vec()], now);
    let _ = x509::verify_svid_server(&chain, &[data.to_vec()], now);
    let _ = x509::crl_of(data);
    // An external PKI's chain, its names unread, checked against the CRL of each CA.
    let crls = [data.to_vec()];
    let _ = x509::verify_named(&chain, &[data.to_vec()], None, now);
    let _ = x509::verify_named(&chain, &[data.to_vec()], Some(&crls[..]), now);
    let _ = x509::verify_server_named(&chain, &[data.to_vec()], None, now);
    let _ = x509::verify_server_named(&chain, &[data.to_vec()], Some(&crls[..]), now);
    let _ = x509::check_full_crl(data);
    // A CRL's issuer an operator gives: the intermediate and the CAs up to an anchor.
    let _ = x509::check_issuer_chain(&chain, &[data.to_vec()]);
});
