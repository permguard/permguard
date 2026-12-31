// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The ids a Host mints, which what it writes and what it signs carry.

use std::fmt;

use permguard_core::identifier::Uuid;

/// One operation's identity: 16 bytes from the OS random source, written as 32 hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OperationId([u8; 16]);

impl OperationId {
    /// From its bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// A fresh identity, or `None` when the OS random source refuses.
    pub fn mint() -> Option<Self> {
        use ring::rand::SecureRandom as _;
        let mut bytes = [0u8; 16];
        ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
        Some(Self(bytes))
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OperationId({self})")
    }
}

/// A space's plane id: a UUIDv7 the Host assigns at the Plane's first start.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PlaneId(Uuid);

impl PlaneId {
    /// The Host's own space, `host`, which runs no Plane: the nil UUID, which no plane id is, so
    /// its `security_seq` is apart from every Plane's.
    pub const HOST: Self = Self(Uuid::from_bytes([0; 16]));

    /// From its bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// Reads a plane id in its one spelling, a UUID in lower case with hyphens.
    pub fn parse(text: &str) -> Option<Self> {
        Uuid::parse(text).map(Self)
    }

    /// Its bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// A new plane id, minted at `unix_millis`; `None` when the OS random source refuses.
    pub fn mint(unix_millis: u64) -> Option<Self> {
        use ring::rand::SecureRandom as _;
        let mut random = [0u8; 10];
        ring::rand::SystemRandom::new().fill(&mut random).ok()?;
        Some(Self(Uuid::v7(unix_millis, random)))
    }
}

impl fmt::Display for PlaneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for PlaneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PlaneId({self})")
    }
}
