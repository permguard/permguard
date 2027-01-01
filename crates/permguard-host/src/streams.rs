// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Host knows of an evidence stream, whoever owns it: its declaration ([`descriptor`]),
//! the passes that delete what is past its retention ([`retention`]), what the Operations API reads
//! of it ([`reads`]), what the Host serves of them all ([`served`]) and how a copy of one is checked
//! offline ([`verify`]). How a stream is written, signed and read is its engine's,
//! `permguard-stream`.

pub mod descriptor;
pub mod reads;
pub mod retention;
pub mod served;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
pub mod verify;

pub use descriptor::{RegistryError, Role, StreamDescriptor, StreamIdentity, StreamRegistry};
pub use reads::{Inspect, Reads};
pub use retention::{Pass, PassAudit, Passed, Retention};
pub use served::{Consumed, Imported, Produced, Served, StreamIngest};
pub use verify::{StreamVerifier, Verdict};
