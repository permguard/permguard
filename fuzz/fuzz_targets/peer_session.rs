// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every frame of a membership session on the PeerChannel, the member's `open` and the
//! coordinator's `proved`, and the Host identity a `proved` presents.

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host_core::records::{Document, Succession};
use permguard_objects::crypto::suite::Suite;
use permguard_host_core::published::verify_published;
use permguard_host::session::record::{Open, Proved};
use permguard_host_core::published::Presentation;
use permguard_objects::cose::Sign1;

fuzz_target!(|data: &[u8]| {
    // Whatever decodes re-encodes to the same bytes: each message has one encoding.
    if let Ok(open) = Open::decode(data) {
        assert_eq!(open.encode().ok().as_deref(), Some(data));
    }
    if let Ok(proved) = Proved::decode(data) {
        assert_eq!(proved.encode().ok().as_deref(), Some(data));
        // A proof never verifies without its credential; it must never panic trying.
        let _ = permguard_host::first_contact::verify(&proved.proof);
    }
    if let Ok(presentation) = Presentation::decode(data) {
        assert_eq!(presentation.encode().ok().as_deref(), Some(data));
        // A presentation never verifies without a valid chain; it must never panic trying.
        let _ = verify_published(
            &presentation.document,
            &presentation.successions,
            &presentation.first_public_key,
        );
    }
    if let Ok(envelope) = Sign1::decode(data) {
        let _ = Document::decode(envelope.payload_unverified());
        let _ = Succession::decode(envelope.payload_unverified());
        let _ = Sign1::verify(&envelope, Suite::Ed25519Sha256V1, &[0; 32], "x");
    }
});
