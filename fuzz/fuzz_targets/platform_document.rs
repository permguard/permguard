// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host::platform::document;

fuzz_target!(|data: &[u8]| {
    // Whatever it decodes, a document read is one this Host would publish the same.
    if let Ok(record) = document::decode(data) {
        let encoded = document::encode(&record).expect("a decoded document encodes");
        assert_eq!(
            document::decode(&encoded).expect("its own encoding decodes"),
            record,
            "a decoded document reads the same once encoded again"
        );
    }
});
