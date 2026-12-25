// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The parts of an identifier, each read in its one canonical spelling and never normalised.

use std::fmt;

/// The positions of the hyphens in a UUID's text: 8-4-4-4-12.
const UUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// A UUID in its one spelling: lower-case hexadecimal with hyphens, 8-4-4-4-12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uuid([u8; 16]);

impl Uuid {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 36 || UUID_HYPHENS.iter().any(|at| bytes[*at] != b'-') {
            return None;
        }
        let digits: Vec<u8> = bytes
            .iter()
            .enumerate()
            .filter(|(at, _)| !UUID_HYPHENS.contains(at))
            .map(|(_, digit)| *digit)
            .collect();
        let mut value = [0u8; 16];
        for (byte, pair) in value.iter_mut().zip(digits.chunks(2)) {
            *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
        }
        Some(Self(value))
    }
}

/// A lower-case hexadecimal digit's value: an upper-case one is another spelling, refused.
fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, byte) in self.0.iter().enumerate() {
            if matches!(at, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The longest DNS name, in bytes (RFC 1035, section 2.3.4).
const ORG_LONGEST: usize = 253;

/// The longest label of a DNS name, and the longest segment of an identifier.
const SEGMENT_LONGEST: usize = 63;

/// The trust domain: a DNS name in lower-case ASCII, with no port, no user and no trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Org(String);

impl Org {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let label = |label: &str| {
            (1..=SEGMENT_LONGEST).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        };
        // A name whose last label is all digits is an IPv4 address, never a DNS name
        // (RFC 1123, section 2.1).
        let address = text
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|c| c.is_ascii_digit()));
        (text.len() <= ORG_LONGEST && text.split('.').all(label) && !address)
            .then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Org {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A region or a name: `[a-z0-9-]`, 1 to 63 characters, not starting with `-`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Segment(String);

impl Segment {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        ((1..=SEGMENT_LONGEST).contains(&text.len())
            && !text.starts_with('-')
            && text
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
        .then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who owns the infrastructure: `global`, the operator's and the only one of Community, or a UUID
/// for a partition dedicated to one customer. `global` is a name, never a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Partition {
    Global,
    Id(Uuid),
}

impl Partition {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "global" => Some(Self::Global),
            _ => Uuid::parse(text).map(Self::Id),
        }
    }
}

impl fmt::Display for Partition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("global"),
            Self::Id(id) => id.fmt(f),
        }
    }
}

/// Who uses the infrastructure, after `tenants/`: `administration` and `application` are names,
/// any other tenant a UUID. Which tenants exist is the Authority Plane's tenant directory, never
/// the parser's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tenant {
    Administration,
    Application,
    Id(Uuid),
}

impl Tenant {
    /// Reads a tenant in its canonical form: `administration`, `application` or a UUID in lower
    /// case; whether it exists is the tenant directory's.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "administration" => Some(Self::Administration),
            "application" => Some(Self::Application),
            _ => Uuid::parse(text).map(Self::Id),
        }
    }

    /// The tenant a call names beside its zone: its canonical form, `application` when it names
    /// none or an empty one (`req1-iam-community.md` Tenants; CL CLI, "`--tenant` … is
    /// `application` when left out"). Anything else than `administration`, `application` or a
    /// UUID in lower case is refused `invalid_argument`, before anything is authorized.
    pub fn named(named: Option<&str>) -> Result<Self, crate::ApiError> {
        match named.filter(|named| !named.is_empty()) {
            None => Ok(Self::Application),
            Some(named) => Self::parse(named).ok_or_else(|| {
                crate::ApiError::new(
                    crate::ErrorClass::Validation,
                    crate::codes::common::INVALID_ARGUMENT,
                    format!(
                        "`{named}` is not a tenant: `administration`, `application` or a UUID in \
                         lower case"
                    ),
                )
            }),
        }
    }
}

impl fmt::Display for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Administration => f.write_str("administration"),
            Self::Application => f.write_str("application"),
            Self::Id(id) => id.fmt(f),
        }
    }
}

/// Kept and carried as its canonical text, the only spelling read back.
impl serde::Serialize for Tenant {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Tenant {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "`{text}` is not a tenant: `administration`, `application` or a UUID in lower case"
            ))
        })
    }
}

/// How far a tenant reaches: every check reads it, never the tenant's name. Not a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TenantType {
    Administration,
    Application,
}

impl TenantType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Administration => "administration",
            Self::Application => "application",
        }
    }
}

impl fmt::Display for TenantType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A principal of the Authority Plane, always of one tenant: a person, or a workload, the tenant's
/// automation that no person runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Principal {
    Identity,
    Workload,
}

impl Principal {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "identity" => Some(Self::Identity),
            "workload" => Some(Self::Workload),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Workload => "workload",
        }
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the identifier of a kind takes a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// Any number in each region, each named.
    Always,
    /// One per partition, without a name.
    Never,
    /// One active per partition, without a name; a successor takes one, to be told apart from the
    /// Plane before it.
    Successor,
}

/// What a workload is: always the fourth segment of its identifier, read and never guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    PlatformPlane,
    AuthorityPlane,
    AuditPlane,
    InventoryPlane,
    ControlPlane,
    DataPlane,
    Host,
    Application,
    /// Enterprise's Tenant Plane: Community parses the kind and runs none.
    TenantPlane,
    /// An unfederated Host (`req1-iam-community.md` Trust: federated or unfederated): its name is
    /// its `host_id`, as a Host's, and no check that admits a `host` admits it.
    InfrastructureHost,
}

impl Kind {
    /// Every kind the parser knows.
    pub const ALL: [Kind; 10] = [
        Self::PlatformPlane,
        Self::AuthorityPlane,
        Self::AuditPlane,
        Self::InventoryPlane,
        Self::ControlPlane,
        Self::DataPlane,
        Self::Host,
        Self::Application,
        Self::TenantPlane,
        Self::InfrastructureHost,
    ];

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlatformPlane => "platform-plane",
            Self::AuthorityPlane => "authority-plane",
            Self::AuditPlane => "audit-plane",
            Self::InventoryPlane => "inventory-plane",
            Self::ControlPlane => "control-plane",
            Self::DataPlane => "data-plane",
            Self::Host => "host",
            Self::Application => "application",
            Self::TenantPlane => "tenant-plane",
            Self::InfrastructureHost => "infrastructure-host",
        }
    }

    /// Whether this kind's identifier takes a name.
    pub fn naming(self) -> Naming {
        match self {
            Self::ControlPlane
            | Self::DataPlane
            | Self::Host
            | Self::InfrastructureHost
            | Self::Application => Naming::Always,
            Self::AuditPlane | Self::InventoryPlane => Naming::Successor,
            Self::PlatformPlane | Self::AuthorityPlane | Self::TenantPlane => Naming::Never,
        }
    }

    /// The port the kind owns, where an address resolved for one of its identifiers names none;
    /// `None` for the kinds a client never reaches by resolution.
    pub fn port(self) -> Option<u16> {
        match self {
            Self::AuthorityPlane => Some(8443),
            Self::ControlPlane => Some(6443),
            Self::DataPlane => Some(7443),
            Self::AuditPlane => Some(9443),
            Self::InventoryPlane => Some(10443),
            Self::PlatformPlane => Some(11443),
            Self::Host | Self::InfrastructureHost | Self::Application | Self::TenantPlane => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
