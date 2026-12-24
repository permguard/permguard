// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The loopback ports the tests give the Hosts they start as processes of their own: each reserved
//! for the test's process until it ends, so no test running beside it is handed the same one
//! ([`permguard_conformance::ports`]).

#![allow(dead_code)]

/// A loopback port nothing listens on now, outside the ephemeral range, reserved for this test.
pub fn free_port() -> u16 {
    permguard_conformance::ports::free_port().expect("a free loopback port")
}
