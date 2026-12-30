// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Permguard ID, each read in its one canonical spelling and never normalised.

use std::fmt::{self, Write as _};

/// The positions of the hyphens in a UUID's text: 8-4-4-4-12.
pub(crate) const UUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// The length of a UUID's text.
pub(crate) const UUID_LENGTH: usize = 36;

/// A UUID in its one spelling: lower-case hexadecimal with hyphens, 8-4-4-4-12. Of any version: a
/// dedicated partition is one; a name that is a UUID is a [`crate::Name`], of version 7 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// Reads a UUID in its one spelling; upper case or another layout is refused.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != UUID_LENGTH || UUID_HYPHENS.iter().any(|at| bytes[*at] != b'-') {
            return None;
        }
        let mut digits = [0u8; 32];
        let hexadecimal = bytes
            .iter()
            .enumerate()
            .filter(|(at, _)| !UUID_HYPHENS.contains(at));
        for (digit, (_, byte)) in digits.iter_mut().zip(hexadecimal) {
            *digit = *byte;
        }
        unhexadecimal(&digits).map(Self)
    }

    /// A UUID v7 (RFC 9562, section 5.7): 48 bits of Unix milliseconds, the version, the RFC
    /// variant, and the random bits given. The caller brings the time and the randomness, so that
    /// this crate reads no clock and depends on no random source.
    pub fn v7(unix_millis: u64, random: [u8; 10]) -> Self {
        let mut id = [0u8; 16];
        id[..6].copy_from_slice(&unix_millis.to_be_bytes()[2..]);
        id[6..].copy_from_slice(&random);
        id[6] = (id[6] & 0x0f) | 0x70;
        id[8] = (id[8] & 0x3f) | 0x80;
        Self(id)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Reads the 16 bytes a binary document or a column holds, and no other length.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Whether this is a UUID v7 with the RFC variant: the only UUID a name may be.
    pub fn is_v7(&self) -> bool {
        self.0[6] >> 4 == 7 && self.0[8] >> 6 == 0b10
    }
}

/// 16 bytes as 32 hexadecimal digits, in lower case.
pub(crate) fn hexadecimal(bytes: &[u8; 16]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(32), |mut out, byte| {
            // Writing to a `String` never fails.
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The 16 bytes that exactly 32 lower-case hexadecimal digits spell.
pub(crate) fn unhexadecimal(digits: &[u8]) -> Option<[u8; 16]> {
    if digits.len() != 32 {
        return None;
    }
    let mut value = [0u8; 16];
    for (byte, pair) in value.iter_mut().zip(digits.chunks(2)) {
        *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(value)
}

/// Reads 16 bytes written as 32 hexadecimal digits in either case: the id of a run, a boot, a plan
/// or an operation, which has no type of its own and which a caller may spell in upper case. An id
/// that has a type is read by it, in its one spelling.
// conformance: boundary
pub fn read_hex(text: &str) -> Option<[u8; 16]> {
    let mut digits: [u8; 32] = text.as_bytes().try_into().ok()?;
    digits.make_ascii_lowercase();
    unhexadecimal(&digits)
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

/// The longest label of a DNS name, and the longest segment of a Permguard ID.
pub(crate) const SEGMENT_LONGEST: usize = 63;

/// The trust domain: a DNS name in lower-case ASCII, with no port, no user and no trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Org(String);

impl Org {
    /// Reads an org in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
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

/// A plain segment: `[a-z0-9-]`, 1 to 63 characters, not starting with `-`. A region is one, and
/// every segment of a [`crate::PermguardIdPrefix`] after its partition.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Segment(String);

impl Segment {
    /// Reads a plain segment in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        ((1..=SEGMENT_LONGEST).contains(&text.len())
            && !text.starts_with('-')
            && text
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
        .then(|| Self(text.to_owned()))
    }

    /// A segment written from a part already checked: a tenant, a kind, a name or an object kind,
    /// each a plain segment by its own grammar.
    pub(crate) fn of_checked(text: impl fmt::Display) -> Self {
        Self(text.to_string())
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
    /// Reads a partition in its one spelling: `global`, or a UUID in lower case.
    pub fn parse(text: &str) -> Option<Self> {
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

/// The number of digits of an Account ID.
const ACCOUNT_DIGITS: usize = 16;

/// A tenant other than `platform`: exactly 16 decimal digits, the first not `0`, in that one
/// spelling. Which Account IDs exist is the Authority Plane's tenant directory, never the parser's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(u64);

impl AccountId {
    /// Reads an Account ID: 16 decimal digits, the first not `0`; any other spelling is refused.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != ACCOUNT_DIGITS
            || bytes[0] == b'0'
            || !bytes.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        text.parse().ok().map(Self)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never shorter than 16 digits: the first is not `0`.
        write!(f, "{}", self.0)
    }
}

/// Who a resource is of: always the fourth segment of a Permguard ID, the value after `tenants/` in
/// a reference and after `tenant/` in a selector. `platform` is the installation's own tenant and
/// a name, never a pattern; any other is an Account ID. Which tenants exist is the Authority
/// Plane's tenant directory, never the parser's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tenant {
    Platform,
    Account(AccountId),
}

/// What a refused tenant is told it should have been.
pub(crate) const TENANT_FORM: &str =
    "`platform` or an Account ID, exactly 16 decimal digits, the first not `0`";

impl Tenant {
    /// Reads a tenant in its canonical form: `platform` or an Account ID; whether it exists is the
    /// tenant directory's.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "platform" => Some(Self::Platform),
            _ => AccountId::parse(text).map(Self::Account),
        }
    }

    /// What a text refused as a tenant should have been, for a refusal's message.
    pub fn form() -> &'static str {
        TENANT_FORM
    }
}

impl fmt::Display for Tenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform => f.write_str("platform"),
            Self::Account(id) => id.fmt(f),
        }
    }
}

/// What an identity pool holds, the seventh segment, only after `identity-pool/{pool}/`. The parser
/// reads every object kind of `req2-permguard-ids.md`, Enterprise's included; Community serves
/// [`ObjectKind::COMMUNITY`] only, and refuses the others where it creates, admits or resolves an
/// object (D-021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObjectKind {
    /// A person.
    Identity,
    /// Automation that no person runs: a script, a pipeline, the CLI or an SDK unattended.
    Workload,
    /// An application calling Planes through an SDK.
    Application,
    /// An Identity Source: what authenticates, named and recorded, never a caller.
    IdentitySource,
    /// Enterprise's: a group of a pool's principals.
    Group,
    /// Enterprise's: a role.
    Role,
    /// Enterprise's: a permission.
    Permission,
    /// Enterprise's: a service catalog.
    ServiceCatalog,
    /// Enterprise's: an AI gateway.
    AiGateway,
    /// Enterprise's: a model.
    Model,
    /// Enterprise's: an MCP gateway.
    McpGateway,
    /// Enterprise's: an MCP server.
    McpServer,
    /// Enterprise's: a tool.
    Tool,
}

impl ObjectKind {
    /// Every object kind the parser knows, Community's first.
    pub const ALL: [ObjectKind; 13] = [
        Self::Identity,
        Self::Workload,
        Self::Application,
        Self::IdentitySource,
        Self::Group,
        Self::Role,
        Self::Permission,
        Self::ServiceCatalog,
        Self::AiGateway,
        Self::Model,
        Self::McpGateway,
        Self::McpServer,
        Self::Tool,
    ];

    /// The object kinds Community serves.
    pub const COMMUNITY: [ObjectKind; 4] = [
        Self::Identity,
        Self::Workload,
        Self::Application,
        Self::IdentitySource,
    ];

    /// Reads an object kind in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Workload => "workload",
            Self::Application => "application",
            Self::IdentitySource => "identity-source",
            Self::Group => "group",
            Self::Role => "role",
            Self::Permission => "permission",
            Self::ServiceCatalog => "service-catalog",
            Self::AiGateway => "ai-gateway",
            Self::Model => "model",
            Self::McpGateway => "mcp-gateway",
            Self::McpServer => "mcp-server",
            Self::Tool => "tool",
        }
    }

    /// Whether Community serves objects of this kind: an identity, a workload, an application or
    /// an Identity Source.
    pub fn is_served_by_community(self) -> bool {
        Self::COMMUNITY.contains(&self)
    }

    /// Whether an object of this kind is a principal: a person or a workload. An application calls
    /// Planes too, but is never one; an Identity Source never calls.
    pub fn is_principal(self) -> bool {
        matches!(self, Self::Identity | Self::Workload)
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the identifier of a kind takes a name: there is no third rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// An instance: any number in each region, each named.
    Always,
    /// A singleton: one per partition, never named.
    Never,
}

/// What a resource is: always the fifth segment of its identifier, after the tenant, read and never
/// guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    PlatformPlane,
    AuthorityPlane,
    AuditPlane,
    InventoryPlane,
    ControlPlane,
    DataPlane,
    Host,
    /// A tenant's identity pool: its name is the pool, and below it its objects, each an
    /// [`ObjectKind`] with its id. A namespace, never a caller.
    IdentityPool,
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
        Self::IdentityPool,
        Self::TenantPlane,
        Self::InfrastructureHost,
    ];

    /// Reads a kind in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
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
            Self::IdentityPool => "identity-pool",
            Self::TenantPlane => "tenant-plane",
            Self::InfrastructureHost => "infrastructure-host",
        }
    }

    /// Whether this kind's identifier takes a name: a singleton never, an instance always (D-019).
    pub fn naming(self) -> Naming {
        match self {
            Self::PlatformPlane | Self::AuthorityPlane | Self::TenantPlane => Naming::Never,
            Self::ControlPlane
            | Self::DataPlane
            | Self::AuditPlane
            | Self::InventoryPlane
            | Self::Host
            | Self::InfrastructureHost
            | Self::IdentityPool => Naming::Always,
        }
    }

    /// Whether this kind is only ever the tenant `platform`'s: the Planes of the platform and the
    /// Hosts, which hold no tenant's data. A Control Plane, a Data Plane and an identity pool are
    /// of their tenant.
    pub fn platform_only(self) -> bool {
        !matches!(
            self,
            Self::ControlPlane | Self::DataPlane | Self::IdentityPool
        )
    }

    /// Whether this kind's name is its `host_id`, a UUID: a Host's, federated or not.
    pub fn named_by_host_id(self) -> bool {
        matches!(self, Self::Host | Self::InfrastructureHost)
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
            Self::Host | Self::InfrastructureHost | Self::IdentityPool | Self::TenantPlane => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
