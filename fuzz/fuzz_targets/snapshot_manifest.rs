// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host::operations::backup::{self, SnapshotManifest};
use permguard_host::spaces::rules::PlaneRules;

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = SnapshotManifest::decode(data) {
        // Whatever decodes re-encodes to the same bytes: the format has one encoding.
        assert_eq!(manifest.encode().ok().as_deref(), Some(data));
    }
    // A manifest and a bundle an operator hands an offline verification, over no snapshot at all:
    // refused, never a panic, and never a label.
    let missing = std::path::Path::new("/nonexistent/permguard-fuzz-snapshot");
    let rules = PlaneRules::default();
    assert!(backup::verify(missing, &rules, data, data, &[data.to_vec()], "pin").is_err());
    // An inventory a restored database holds: whatever decodes re-encodes to the same bytes.
    if let Ok(entries) = backup::decode_inventory(data, &["bucket", "database"]) {
        let encoded: Vec<u8> = entries
            .iter()
            .flat_map(|entry| entry.encode().unwrap_or_default())
            .collect();
        assert_eq!(encoded, data);
    }
});
