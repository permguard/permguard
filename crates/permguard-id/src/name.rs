// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A name: the `{name}` of an instance, the `{pool}` of an identity pool, the `{id}` of a pool's
//! object (`req2-permguard-ids.md` Names).

use std::fmt;
use std::str::FromStr;

use crate::parts::{SEGMENT_LONGEST, UUID_HYPHENS, UUID_LENGTH, Uuid};
use crate::{Expected, MAX_BYTES, ParseError, Reason, TENANTS};

/// A name, in one of two forms, read the same in every edition:
///
/// - a **UUID v7**, in its one spelling: lower-case hexadecimal, 8-4-4-4-12, version 7, the RFC
///   variant; what a server generates when nobody names the resource;
/// - a **chosen name**: `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a
///   digit, never shaped as a UUID: 36 characters with hyphens at 8, 13, 18 and 23 are a UUID's
///   shape, and must then be a UUID v7.
///
/// `tenants` is never a name: it opens what a Plane holds of a tenant. A name is immutable: another
/// name is another resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    /// Reads a name in its one spelling, refusing every other.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        Self::read(text).map_err(|reason| ParseError::new(Expected::Name, text, reason))
    }

    /// The name `text` is, or why it is none.
    pub(crate) fn read(text: &str) -> Result<Self, Reason> {
        if text.len() > MAX_BYTES {
            // Refused before it is read, and never quoted back whole.
            return Err(Reason::TooLong);
        }
        if text == TENANTS {
            return Err(Reason::TenantsName);
        }
        if uuid_shaped(text) {
            return match Uuid::parse(text) {
                Some(uuid) if uuid.is_v7() => Ok(Self(text.to_owned())),
                _ => Err(Reason::NameUuid),
            };
        }
        let bytes = text.as_bytes();
        let chosen = (1..=SEGMENT_LONGEST).contains(&bytes.len())
            && bytes
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-';
        if chosen {
            Ok(Self(text.to_owned()))
        } else {
            Err(Reason::Name)
        }
    }

    /// A new name, the UUID v7 of `unix_millis` and `random`: what a server makes when it creates
    /// a resource nobody named. The caller brings the time and the randomness.
    pub fn generate_v7(unix_millis: u64, random: [u8; 10]) -> Self {
        Self::from_uuid_v7(Uuid::v7(unix_millis, random))
    }

    /// The name a UUID v7 is, or `None` for a UUID of another version or variant.
    pub fn from_uuid(uuid: Uuid) -> Option<Self> {
        uuid.is_v7().then(|| Self::from_uuid_v7(uuid))
    }

    fn from_uuid_v7(uuid: Uuid) -> Self {
        Self(uuid.to_string())
    }

    /// Whether the name is a UUID v7, rather than a chosen name.
    pub fn is_uuid(&self) -> bool {
        self.as_uuid().is_some()
    }

    /// The UUID v7 the name is, when it is one.
    pub fn as_uuid(&self) -> Option<Uuid> {
        if uuid_shaped(&self.0) {
            Uuid::parse(&self.0)
        } else {
            None
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `text` has a UUID's shape: 36 characters with hyphens at 8, 13, 18 and 23.
fn uuid_shaped(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == UUID_LENGTH && UUID_HYPHENS.iter().all(|at| bytes[*at] == b'-')
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Name {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<&str> for Name {
    type Error = ParseError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}
