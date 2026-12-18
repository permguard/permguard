// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

use permguard_host::inventory::{Ack, Heartbeat, Report};

fuzz_target!(|data: &[u8]| {
    // An `inventory.report`, its heartbeat and the Inventory Plane's acknowledgement: whatever one
    // decodes is canonical, so it encodes back to the bytes it was read from.
    if let Ok(report) = Report::decode(data) {
        assert_eq!(report.encode().ok().as_deref(), Some(data));
    }
    if let Ok(heartbeat) = Heartbeat::decode(data) {
        assert_eq!(heartbeat.encode().ok().as_deref(), Some(data));
    }
    if let Ok(ack) = Ack::decode(data) {
        assert_eq!(ack.encode().ok().as_deref(), Some(data));
    }
});
