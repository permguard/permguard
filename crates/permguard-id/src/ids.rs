// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The ids of a Host, a zone and a ledger: three UUIDs that mean three things, so each is a type
//! of its own and none stands where another is expected.
//!
//! ```compile_fail,E0308
//! # use permguard_id::{LedgerId, ZoneId};
//! fn read(zone: ZoneId, ledger: LedgerId) {}
//! let zone = ZoneId::from_bytes([1; 16]);
//! let ledger = LedgerId::from_bytes([2; 16]);
//! read(ledger, zone);
//! ```
//!
//! ```compile_fail,E0308
//! # use permguard_id::{HostId, ZoneId};
//! let host: HostId = ZoneId::from_bytes([1; 16]);
//! ```
//!
//! ```compile_fail,E0277
//! # use permguard_id::{HostId, ZoneId};
//! let host: HostId = ZoneId::from_bytes([1; 16]).into();
//! ```
//!
//! ```compile_fail,E0308
//! # use permguard_id::{LedgerId, ZoneId};
//! assert!(ZoneId::from_bytes([1; 16]) == LedgerId::from_bytes([1; 16]));
//! ```
//!
//! A Host's id is written two ways, and which one goes where is a contract, so [`HostId`] names
//! the spelling at every use and has neither [`fmt::Display`] nor a serde form of its own: a
//! document's field names one of [`crate::host_id`].
//!
//! ```compile_fail,E0277
//! # use permguard_id::HostId;
//! println!("{}", HostId::from_bytes([1; 16]));
//! ```

use std::fmt;

use crate::parts::{Uuid, hexadecimal, unhexadecimal};

/// The id of a Host, a UUID v7 minted with its identity.
///
/// | Spelling                         | Written                                | Where                                                                    |
/// | -------------------------------- | -------------------------------------- | ------------------------------------------------------------------------ |
/// | [`hyphenated`](Self::hyphenated) | `0198f2aa-0000-7000-8000-000000000001` | identifiers, discovery, signed answers, the Host's and the Planes' APIs  |
/// | [`hex`](Self::hex)               | `0198f2aa000070008000000000000001`     | the names of streams, the producer of a run, an archive's provenance     |
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostId(Uuid);

impl HostId {
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// Reads the 16 bytes a binary document or a column holds, and no other length.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        Uuid::from_slice(bytes).map(Self)
    }

    pub const fn uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// The id as a UUID's text: 36 characters, lower case, 8-4-4-4-12.
    pub fn hyphenated(self) -> String {
        self.0.to_string()
    }

    /// Reads [`Self::hyphenated`], and no other spelling.
    // conformance: boundary
    pub fn parse_hyphenated(text: &str) -> Option<Self> {
        Uuid::parse(text).map(Self)
    }

    /// The id as 32 hexadecimal digits, in lower case.
    pub fn hex(self) -> String {
        hexadecimal(self.as_bytes())
    }

    /// Reads [`Self::hex`], and no other spelling.
    // conformance: boundary
    pub fn parse_hex(text: &str) -> Option<Self> {
        unhexadecimal(text.as_bytes()).map(Self::from_bytes)
    }
}

impl fmt::Debug for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostId({})", self.0)
    }
}

/// The id of a zone, minted by the catalog that created it and never reused. Written one way
/// everywhere: a UUID's text, which [`fmt::Display`] and serde carry.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ZoneId(Uuid);

impl ZoneId {
    /// Reads a zone's id in its one spelling, a UUID in lower case with hyphens.
    pub fn parse(text: &str) -> Option<Self> {
        Uuid::parse(text).map(Self)
    }

    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    pub const fn uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }
}

impl fmt::Display for ZoneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for ZoneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZoneId({})", self.0)
    }
}

/// The id of a ledger of a zone, minted by the catalog that created it and never reused. Written
/// one way everywhere: a UUID's text, which [`fmt::Display`] and serde carry.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LedgerId(Uuid);

impl LedgerId {
    /// Reads a ledger's id in its one spelling, a UUID in lower case with hyphens.
    pub fn parse(text: &str) -> Option<Self> {
        Uuid::parse(text).map(Self)
    }

    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    pub const fn uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }
}

impl fmt::Display for LedgerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for LedgerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LedgerId({})", self.0)
    }
}
