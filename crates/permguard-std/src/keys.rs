// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The service that advances every key ring's lifecycle, at start and on a timer.
//!
//! The rings themselves are the Host's (`permguard_host::keys::ring`): this crate keeps no key of
//! its own. A test that signs takes [`testing::TestRing`] (`test-support` only).

mod service;
#[cfg(feature = "test-support")]
pub mod testing;

pub use service::KeyService;
