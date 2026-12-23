// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_authority_plane::cbor;
use permguard_authority_plane::state::files::{Change, Commit};

fuzz_target!(|data: &[u8]| {
    // The labelled map every record of the Authority Plane is read through.
    let _ = cbor::decode(data, 16);
    // A change of a table of its state, its identities or its Identity Sources, and the commit of
    // a table of the tenants' data, the same labelled map: whatever decodes re-encodes to the same
    // bytes, the format having one encoding.
    if let Ok(change) = Change::decode(data) {
        assert_eq!(change.encode().ok().as_deref(), Some(data));
    }
    if let Ok(commit) = Commit::decode(data) {
        assert_eq!(commit.encode().ok().as_deref(), Some(data));
    }
});
