// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Workload identifiers, the prefixes that cover them and the references below a Plane: one
//! parser, with types, and the canonical form only.
//!
//! ```text
//! permguard://{org}/{partition}/{region}/{kind}[/{name}]
//! permguard://{org}/{partition}/{region}/authority-plane/tenants/{tenant}/{principal}/{name}
//! permguard://{org}/{partition}/{region}/application/tenants/{tenant}/{name}
//! ```
//!
//! The kind is always the fourth segment. An identifier has one spelling: any other is refused,
//! never normalised, so every check runs on these types and never on a string. A [`Prefix`] ends
//! with `/` and covers identifiers segment by segment; a [`Reference`] names what a Plane holds,
//! below its identifier, and is never read as one. `*` is refused everywhere.
//!
//! Every refusal is [`codes::common::INVALID_ARGUMENT`].

mod parts;
mod reference;

use std::fmt;

use crate::codes;

pub use parts::{Kind, Naming, Org, Partition, Principal, Segment, Tenant, TenantType, Uuid};
pub use reference::Reference;

/// The scheme every identifier starts with, in lower case.
pub const SCHEME: &str = "permguard://";

/// The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.
pub const MAX_BYTES: usize = 2048;

/// The segment that opens a tenant's principals or applications: never a name.
const TENANTS: &str = "tenants";

/// A workload: a Plane, a Host, an application or a principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identifier {
    org: Org,
    partition: Partition,
    region: Segment,
    kind: Kind,
    /// Under `authority-plane`, with a principal; for an application of a tenant, without one.
    tenant: Option<Tenant>,
    /// Only under `authority-plane`.
    principal: Option<Principal>,
    /// `None` for the kinds one per partition; for an Audit or Inventory Plane, `Some` only for a
    /// successor.
    name: Option<Segment>,
}

impl Identifier {
    /// Reads an identifier in its canonical form, refusing every other spelling.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::Identifier, text, reason);
        let (org, path) = split(text).map_err(refused)?;
        let path = path.ok_or(Reason::Shape).map_err(refused)?;
        if path.ends_with('/') {
            return Err(refused(Reason::TrailingSlash));
        }
        let segments = segments(path).map_err(refused)?;
        Self::from_segments(org, &segments).map_err(refused)
    }

    /// The identifier `segments` spell after the org, or why they spell none.
    fn from_segments(org: Org, segments: &[&str]) -> Result<Self, Reason> {
        let [partition, region, kind, tail @ ..] = segments else {
            return Err(Reason::Shape);
        };
        let partition = Partition::parse(partition).ok_or(Reason::Partition)?;
        let region = Segment::parse(region).ok_or(Reason::Segment)?;
        let kind = Kind::parse(kind).ok_or(Reason::Kind)?;
        let (tenant, principal, name) = match (kind, tail) {
            (Kind::Host | Kind::InfrastructureHost, [name]) => {
                Uuid::parse(name).ok_or(Reason::HostName)?;
                (None, None, Some(name_segment(name)?))
            }
            (Kind::Application, [TENANTS, tenant, name]) => (
                Some(application_tenant(tenant)?),
                None,
                Some(name_segment(name)?),
            ),
            (Kind::AuthorityPlane, [TENANTS, tenant, principal, name]) => (
                Some(Tenant::parse(tenant).ok_or(Reason::Tenant)?),
                Some(Principal::parse(principal).ok_or(Reason::Principal)?),
                Some(name_segment(name)?),
            ),
            (kind, []) if kind.naming() == Naming::Always => return Err(Reason::NameRequired),
            (kind, [_]) if kind.naming() == Naming::Never => return Err(Reason::NameRefused),
            (_, []) => (None, None, None),
            (_, [name]) => (None, None, Some(name_segment(name)?)),
            _ => return Err(Reason::Shape),
        };
        Ok(Self {
            org,
            partition,
            region,
            kind,
            tenant,
            principal,
            name,
        })
    }

    pub fn org(&self) -> &Org {
        &self.org
    }

    pub fn partition(&self) -> Partition {
        self.partition
    }

    pub fn region(&self) -> &Segment {
        &self.region
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn tenant(&self) -> Option<Tenant> {
        self.tenant
    }

    pub fn principal(&self) -> Option<Principal> {
        self.principal
    }

    pub fn name(&self) -> Option<&Segment> {
        self.name.as_ref()
    }

    /// The segments after the partition, as the canonical form writes them.
    pub fn path(&self) -> Vec<String> {
        let mut path = vec![self.region.to_string(), self.kind.to_string()];
        if let Some(tenant) = self.tenant {
            path.extend([TENANTS.to_owned(), tenant.to_string()]);
        }
        path.extend(self.principal.map(|principal| principal.to_string()));
        path.extend(self.name.as_ref().map(Segment::to_string));
        path
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SCHEME}{}/{}/{}",
            self.org,
            self.partition,
            self.path().join("/")
        )
    }
}

/// Whole segments ending with `/`, covering every identifier below them: `…/data-plane/` covers
/// every Data Plane, and never part of a name.
///
/// A prefix reaches at least the partition, its fourth segment, when present, is a kind, and it
/// covers at least one identifier: one that could cover none, such as `…/platform-plane/`, is
/// refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    org: Org,
    partition: Partition,
    /// The segments after the partition.
    segments: Vec<Segment>,
}

impl Prefix {
    /// Reads a prefix in its canonical form, refusing every other spelling.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::Prefix, text, reason);
        let (org, path) = split(text).map_err(refused)?;
        if !text.ends_with('/') {
            return Err(refused(Reason::MissingSlash));
        }
        let path = path
            .and_then(|path| path.strip_suffix('/'))
            .unwrap_or_default();
        if path.is_empty() {
            // `permguard://{org}/` names the trust domain: a prefix reaches at least the partition.
            return Err(refused(Reason::Shape));
        }
        let segments = segments(path).map_err(refused)?;
        let [partition, below @ ..] = segments.as_slice() else {
            return Err(refused(Reason::Shape));
        };
        let partition = Partition::parse(partition)
            .ok_or(Reason::Partition)
            .map_err(refused)?;
        let below = below
            .iter()
            .map(|segment| Segment::parse(segment).ok_or(Reason::Segment))
            .collect::<Result<Vec<_>, _>>()
            .map_err(refused)?;
        covers_some(&segments[1..]).map_err(refused)?;
        Ok(Self {
            org,
            partition,
            segments: below,
        })
    }

    pub fn org(&self) -> &Org {
        &self.org
    }

    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The segments after the partition.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Whether `identifier` lies below this prefix: the same org and partition, then each of the
    /// prefix's segments equal to the identifier's, which has more.
    pub fn covers(&self, identifier: &Identifier) -> bool {
        let path = identifier.path();
        self.org == identifier.org
            && self.partition == identifier.partition
            && path.len() > self.segments.len()
            && self
                .segments
                .iter()
                .zip(&path)
                .all(|(segment, part)| segment.as_str() == part.as_str())
    }

    /// Whether `other` lies below this prefix: the same org and partition, then each of this
    /// prefix's segments equal to `other`'s, which has more.
    pub fn covers_prefix(&self, other: &Prefix) -> bool {
        self.org == other.org
            && self.partition == other.partition
            && other.segments.len() > self.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(segment, part)| segment == part)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}/", self.org, self.partition)?;
        for segment in &self.segments {
            write!(f, "{segment}/")?;
        }
        Ok(())
    }
}

/// Whether the segments after a prefix's partition can be followed by more of some identifier.
fn covers_some(below: &[&str]) -> Result<(), Reason> {
    let [_region, kind, tail @ ..] = below else {
        return Ok(());
    };
    let kind = Kind::parse(kind).ok_or(Reason::Kind)?;
    match (kind, tail) {
        (Kind::PlatformPlane | Kind::TenantPlane, []) => Err(Reason::CoversNothing),
        (_, []) => Ok(()),
        (Kind::Application | Kind::AuthorityPlane, [TENANTS]) => Ok(()),
        (Kind::Application, [TENANTS, tenant]) => application_tenant(tenant).map(drop),
        (Kind::AuthorityPlane, [TENANTS, tenant]) => {
            Tenant::parse(tenant).map(drop).ok_or(Reason::Tenant)
        }
        (Kind::AuthorityPlane, [TENANTS, tenant, principal]) => {
            Tenant::parse(tenant).ok_or(Reason::Tenant)?;
            Principal::parse(principal)
                .map(drop)
                .ok_or(Reason::Principal)
        }
        _ => Err(Reason::CoversNothing),
    }
}

/// A name: a segment, never `tenants`.
fn name_segment(text: &str) -> Result<Segment, Reason> {
    if text == TENANTS {
        return Err(Reason::TenantsName);
    }
    Segment::parse(text).ok_or(Reason::Segment)
}

/// The tenant of an application: any tenant but `administration`, whose applications are the
/// platform's, `…/application/<name>`.
fn application_tenant(text: &str) -> Result<Tenant, Reason> {
    match Tenant::parse(text).ok_or(Reason::Tenant)? {
        Tenant::Administration => Err(Reason::AdministrationApplication),
        tenant => Ok(tenant),
    }
}

/// The org and the path after it, once the checks every form shares have passed: the length, the
/// scheme, and no `%`, `*`, query or fragment anywhere.
fn split(text: &str) -> Result<(Org, Option<&str>), Reason> {
    if text.len() > MAX_BYTES {
        return Err(Reason::TooLong);
    }
    let rest = text.strip_prefix(SCHEME).ok_or(Reason::Scheme)?;
    if rest.contains('%') {
        return Err(Reason::Encoded);
    }
    if rest.contains('*') {
        return Err(Reason::Wildcard);
    }
    if rest.contains(['?', '#']) {
        return Err(Reason::QueryOrFragment);
    }
    let (org, path) = match rest.split_once('/') {
        Some((org, path)) => (org, Some(path)),
        None => (rest, None),
    };
    Ok((Org::parse(org).ok_or(Reason::Org)?, path))
}

/// The `/`-separated segments of `path`, none empty.
fn segments(path: &str) -> Result<Vec<&str>, Reason> {
    let segments: Vec<&str> = path.split('/').collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return Err(Reason::EmptySegment);
    }
    Ok(segments)
}

/// What the refused text was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    Identifier,
    Prefix,
    Reference,
}

impl Expected {
    fn noun(self) -> &'static str {
        match self {
            Self::Identifier => "an identifier",
            Self::Prefix => "a prefix",
            Self::Reference => "a reference",
        }
    }
}

/// Why a text is not the canonical form it was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    TooLong,
    Scheme,
    Encoded,
    Wildcard,
    QueryOrFragment,
    Org,
    EmptySegment,
    TrailingSlash,
    MissingSlash,
    Segment,
    Partition,
    Kind,
    Tenant,
    Principal,
    HostName,
    NameRequired,
    NameRefused,
    TenantsName,
    AdministrationApplication,
    CoversNothing,
    NotAPlane,
    ProfileRequired,
    ProfileOther,
    ProfileNotHere,
    CatalogName,
    RefName,
    Shape,
}

impl Reason {
    fn sentence(self) -> &'static str {
        match self {
            Self::TooLong => "it is longer than 2048 bytes",
            Self::Scheme => "it starts with `permguard://`, in lower case",
            Self::Encoded => "percent-encoding is refused, never decoded",
            Self::Wildcard => "`*` is refused everywhere: nothing holds a wildcard",
            Self::QueryOrFragment => "a query or a fragment is refused",
            Self::Org => {
                "the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot"
            }
            Self::EmptySegment => "an empty segment is refused",
            Self::TrailingSlash => "it never ends with `/`: a prefix does",
            Self::MissingSlash => "a prefix ends with `/`: without it an entry is one identifier",
            Self::Segment => {
                "a region or a name is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`"
            }
            Self::Partition => "the partition is `global` or a UUID in lower case with hyphens",
            Self::Kind => {
                "the fourth segment is a kind: platform-plane, authority-plane, audit-plane, \
                 inventory-plane, control-plane, data-plane, host, application or tenant-plane"
            }
            Self::Tenant => {
                "a tenant is `administration`, `application` or a UUID in lower case with hyphens"
            }
            Self::Principal => "a principal is `identity` or `service-account`",
            Self::HostName => "a Host's name is its host_id, a UUID in lower case with hyphens",
            Self::NameRequired => {
                "a Control Plane, a Data Plane, a Host or an application always has a name"
            }
            Self::NameRefused => {
                "the Platform, Authority and Tenant Plane are one per partition and take no name"
            }
            Self::TenantsName => "`tenants` is never a name: it opens a tenant's identifiers",
            Self::AdministrationApplication => {
                "`administration` has no applications: the platform's are `…/application/<name>`"
            }
            Self::CoversNothing => "no identifier lies below it",
            Self::NotAPlane => {
                "a reference starts with the identifier of an Authority, Audit, Inventory, \
                 Control or Data Plane"
            }
            Self::ProfileRequired => "a zone follows the resource profile, `profile/native`",
            Self::ProfileOther => "the resource profile is `native`, and nothing else",
            Self::ProfileNotHere => "only a Control or Data Plane takes a resource profile",
            Self::CatalogName => {
                "a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens"
            }
            Self::RefName => {
                "a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter \
                 and ending with a letter or a digit"
            }
            Self::Shape => "its segments are not one of the forms it takes",
        }
    }
}

/// A text refused as an identifier, a prefix or a reference: always `invalid_argument`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    expected: Expected,
    text: String,
    reason: Reason,
}

impl ParseError {
    fn new(expected: Expected, text: &str, reason: Reason) -> Self {
        Self {
            expected,
            text: text.to_owned(),
            reason,
        }
    }

    pub fn expected(&self) -> Expected {
        self.expected
    }

    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The stable code of every refusal: [`codes::common::INVALID_ARGUMENT`].
    pub fn code(&self) -> &'static str {
        codes::common::INVALID_ARGUMENT
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let noun = self.expected.noun();
        let sentence = self.reason.sentence();
        match self.reason {
            // Never quoted back whole: the bound is what keeps a log line short.
            Reason::TooLong => write!(
                f,
                "{noun} of {} bytes is refused: {sentence}",
                self.text.len()
            ),
            _ => write!(f, "`{}` is not {noun}: {sentence}", self.text),
        }
    }
}

impl std::error::Error for ParseError {}

#[cfg(test)]
mod tests;
