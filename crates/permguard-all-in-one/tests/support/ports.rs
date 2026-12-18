// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The loopback ports the tests give the Hosts they start as processes of their own.
//!
//! A port the kernel hands out for `127.0.0.1:0` is an ephemeral one, which it also gives the client
//! side of every connection. A test chooses its ports before the Hosts that bind them start, stop
//! and start again, sometimes minutes later, and a connection of a test running beside it took one
//! in between: "Address already in use". So these come from below every platform's ephemeral range
//! (Linux from 32768, macOS and Windows from 49152), from a place of the range each process picks
//! for itself, each checked free when it is handed out and never handed out twice by one process.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

/// The first port handed out, and how many there are: 10000 through 31999.
const FIRST: u32 = 10_000;
const SPAN: u32 = 22_000;
/// The step between two candidates: a prime that divides no factor of [`SPAN`], so the walk
/// visits every port of the span once.
const STRIDE: u32 = 7_919;

static GIVEN: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

/// A loopback port nothing listens on now, outside the ephemeral range.
pub fn free_port() -> u16 {
    let mut given = GIVEN.lock().unwrap_or_else(PoisonError::into_inner);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let start = std::process::id().wrapping_mul(2_654_435_761) ^ nanos;
    for step in 0..SPAN {
        let offset = start.wrapping_add(step.wrapping_mul(STRIDE)) % SPAN;
        let port = u16::try_from(FIRST + offset).expect("below 32000");
        if !given.contains(&port) && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            given.insert(port);
            return port;
        }
    }
    panic!(
        "no free loopback port from {FIRST} through {}",
        FIRST + SPAN - 1
    )
}
