// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Host knows of an evidence stream, whoever owns it: its declaration ([`descriptor`]),
//! and the passes that delete what is past its retention ([`retention`]). How a stream is
//! written, signed and read is its engine's, `permguard-stream`.

pub mod descriptor;
pub mod retention;

pub use descriptor::{RegistryError, Role, StreamDescriptor, StreamIdentity, StreamRegistry};
pub use retention::{Pass, PassAudit, Passed, Retention};
