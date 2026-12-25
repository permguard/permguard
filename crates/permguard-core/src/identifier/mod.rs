// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Workload identifiers, the prefixes that cover them and the references below a Plane: one
//! parser, with types, and the canonical form only (`req2-permguard-ids.md`).
//!
//! ```text
//! permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}]
//! permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}[/{object-kind}/{id}]
//! ```
//!
//! Every position is fixed: the tenant is always the fourth segment, the kind the fifth, and an
//! object kind the seventh, only under `identity-pool/{pool}`. An identifier has one spelling: any
//! other is refused, never normalised, so every check runs on these types and never on a string;
//! an identifier of the form before Permguard IDs, the kind the fourth segment, is refused too. A
//! [`Prefix`] ends with `/` and covers identifiers segment by segment, strictly below it; a
//! [`Reference`] names what a Plane holds, below its identifier, and is never read as one. `*` is
//! refused everywhere.
//!
//! Every refusal is [`codes::common::INVALID_ARGUMENT`].

mod parts;
mod reference;

use std::fmt;

use crate::codes;

pub use parts::{
    AccountId, Kind, Naming, ObjectKind, Org, Partition, Segment, Tenant, TenantType, Uuid,
    administration_principal,
};
pub use reference::Reference;

/// The scheme every identifier starts with, in lower case.
pub const SCHEME: &str = "permguard://";

/// The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.
pub const MAX_BYTES: usize = 2048;

/// The segment that opens what a Plane holds of a tenant: never a name, so that the references of
/// a tenant's first Control Plane, which has none, read as one way only.
const TENANTS: &str = "tenants";

/// The kind of the form before Permguard IDs that is no kind any more: an application.
const KIND_BEFORE: &str = "application";

/// A workload or what an identity pool holds: a Plane, a Host, an identity pool, or an identity, a
/// workload, an application or an Identity Source of a pool.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identifier {
    org: Org,
    partition: Partition,
    region: Segment,
    /// Always present: the fourth segment.
    tenant: Tenant,
    kind: Kind,
    /// `None` for the kinds one per partition and for a tenant's first Control Plane; for an Audit
    /// or Inventory Plane, `Some` only for a successor; the pool under `identity-pool`.
    name: Option<Segment>,
    /// Only under `identity-pool/{pool}`: the object kind and its id.
    object: Option<(ObjectKind, Segment)>,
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
        let [partition, region, tenant, rest @ ..] = segments else {
            return Err(Reason::Shape);
        };
        let partition = Partition::parse(partition).ok_or(Reason::Partition)?;
        let region = Segment::parse(region).ok_or(Reason::Segment)?;
        let tenant = tenant_segment(tenant)?;
        let [kind, tail @ ..] = rest else {
            return Err(Reason::Shape);
        };
        let kind = kind_of(kind, tenant)?;
        let (name, object) = match (kind, tail) {
            (Kind::IdentityPool, []) => return Err(Reason::PoolRequired),
            (Kind::IdentityPool, [pool]) => (Some(name_segment(pool)?), None),
            (Kind::IdentityPool, [_, object_kind]) => {
                return Err(match ObjectKind::parse(object_kind) {
                    Some(_) => Reason::ObjectIdRequired,
                    None => Reason::ObjectKind,
                });
            }
            (Kind::IdentityPool, [pool, object_kind, id]) => {
                let pool = name_segment(pool)?;
                let object_kind = ObjectKind::parse(object_kind).ok_or(Reason::ObjectKind)?;
                (Some(pool), Some((object_kind, name_segment(id)?)))
            }
            (Kind::IdentityPool, _) => return Err(Reason::Shape),
            (kind, []) if kind.naming() == Naming::Always => return Err(Reason::NameRequired),
            (kind, [_, ..]) if kind.naming() == Naming::Never => return Err(Reason::NameRefused),
            (Kind::Host | Kind::InfrastructureHost, [name]) => {
                Uuid::parse(name).ok_or(Reason::HostName)?;
                (Some(name_segment(name)?), None)
            }
            (_, []) => (None, None),
            (_, [name]) => (Some(name_segment(name)?), None),
            (_, [_, object_kind, ..]) if ObjectKind::parse(object_kind).is_some() => {
                return Err(Reason::ObjectOutsidePool);
            }
            _ => return Err(Reason::Shape),
        };
        Ok(Self {
            org,
            partition,
            region,
            tenant,
            kind,
            name,
            object,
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

    /// Who the resource is of: always present, the fourth segment.
    pub fn tenant(&self) -> Tenant {
        self.tenant
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The sixth segment, when there is one: a Plane's or a Host's name, or the pool of an
    /// `identity-pool`.
    pub fn name(&self) -> Option<&Segment> {
        self.name.as_ref()
    }

    /// The pool, only under `identity-pool`.
    pub fn pool(&self) -> Option<&Segment> {
        match self.kind {
            Kind::IdentityPool => self.name.as_ref(),
            _ => None,
        }
    }

    /// The object kind, only below `identity-pool/{pool}`.
    pub fn object_kind(&self) -> Option<ObjectKind> {
        self.object.as_ref().map(|(kind, _)| *kind)
    }

    /// The object's id, only below `identity-pool/{pool}`: a readable name, or a UUID v7.
    pub fn object_id(&self) -> Option<&Segment> {
        self.object.as_ref().map(|(_, id)| id)
    }

    /// The segments after the partition, as the canonical form writes them.
    pub fn path(&self) -> Vec<String> {
        let mut path = vec![
            self.region.to_string(),
            self.tenant.to_string(),
            self.kind.to_string(),
        ];
        path.extend(self.name.as_ref().map(Segment::to_string));
        if let Some((kind, id)) = &self.object {
            path.extend([kind.to_string(), id.to_string()]);
        }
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

/// Whole segments ending with `/`, covering every identifier strictly below them:
/// `…/platform/data-plane/` covers every Data Plane of `platform`, and never part of a name;
/// `…/platform/control-plane/` covers a tenant's further Control Planes and never its first,
/// `…/platform/control-plane`, which only an exact identity covers.
///
/// A prefix reaches at least the partition, its fourth segment, when present, is a tenant, its
/// fifth a kind, and it covers at least one identifier: one that could cover none, such as
/// `…/platform/platform-plane/`, is refused.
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
    let [_region, tenant, rest @ ..] = below else {
        return Ok(());
    };
    let tenant = tenant_segment(tenant)?;
    let [kind, tail @ ..] = rest else {
        return Ok(());
    };
    match (kind_of(kind, tenant)?, tail) {
        (kind, []) if kind.naming() == Naming::Never => Err(Reason::CoversNothing),
        (_, []) => Ok(()),
        (Kind::IdentityPool, [pool]) => name_segment(pool).map(drop),
        (Kind::IdentityPool, [pool, object_kind]) => {
            name_segment(pool)?;
            ObjectKind::parse(object_kind)
                .map(drop)
                .ok_or(Reason::ObjectKind)
        }
        _ => Err(Reason::CoversNothing),
    }
}

/// The fourth segment: a tenant. A kind there, or the kind `application` of before, is the form
/// before Permguard IDs, refused for that.
fn tenant_segment(text: &str) -> Result<Tenant, Reason> {
    Tenant::parse(text).ok_or(if Kind::parse(text).is_some() || text == KIND_BEFORE {
        Reason::NoTenant
    } else {
        Reason::Tenant
    })
}

/// The fifth segment: a kind, of `tenant` when the kind is only ever `platform`'s.
fn kind_of(text: &str, tenant: Tenant) -> Result<Kind, Reason> {
    let kind = Kind::parse(text).ok_or(Reason::Kind)?;
    if kind.platform_only() && tenant != Tenant::Platform {
        return Err(Reason::PlatformKind);
    }
    Ok(kind)
}

/// A name, a pool or an object's id: a segment, never `tenants`.
fn name_segment(text: &str) -> Result<Segment, Reason> {
    if text == TENANTS {
        return Err(Reason::TenantsName);
    }
    Segment::parse(text).ok_or(Reason::Segment)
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
    /// The fourth segment is neither `platform` nor an Account ID.
    Tenant,
    /// The fourth segment is a kind: the form before Permguard IDs, which had no tenant there.
    NoTenant,
    Kind,
    /// A kind only ever `platform`'s, under another tenant.
    PlatformKind,
    /// `identity-pool` without its pool.
    PoolRequired,
    /// The seventh segment is not an object kind Permguard knows.
    ObjectKind,
    /// An object kind without its id.
    ObjectIdRequired,
    /// An object kind below anything but `identity-pool/{pool}`.
    ObjectOutsidePool,
    HostName,
    NameRequired,
    NameRefused,
    TenantsName,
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
                "a region, a name, a pool or an id is `[a-z0-9-]`, 1 to 63 characters, not \
                 starting with `-`"
            }
            Self::Partition => "the partition is `global` or a UUID in lower case with hyphens",
            Self::Tenant => {
                "a tenant, the fourth segment and the one after `tenants/`, is `platform` or an \
                 Account ID, exactly 16 decimal digits, the first not `0`"
            }
            Self::NoTenant => {
                "the fourth segment is the tenant, `platform` or an Account ID, and the kind the \
                 fifth: `…/{region}/{kind}` is the form before Permguard IDs, now \
                 `…/{region}/platform/{kind}`, and an application or a principal is an object of \
                 an identity pool, `…/{region}/platform/identity-pool/default/{object-kind}/{id}`"
            }
            Self::Kind => {
                "the fifth segment is a kind: platform-plane, authority-plane, audit-plane, \
                 inventory-plane, control-plane, data-plane, host, infrastructure-host, \
                 identity-pool or tenant-plane"
            }
            Self::PlatformKind => {
                "the Platform, Authority, Audit, Inventory and Tenant Plane and the Hosts are the \
                 tenant `platform`'s: only a Control Plane, a Data Plane and an identity pool are \
                 of an Account ID"
            }
            Self::PoolRequired => "an identity pool always has its pool, `default` in Community",
            Self::ObjectKind => {
                "an object kind is `identity`, `workload`, `application` or `identity-source`"
            }
            Self::ObjectIdRequired => "an object kind is always followed by its id",
            Self::ObjectOutsidePool => "an object kind follows only `identity-pool/{pool}`",
            Self::HostName => "a Host's name is its host_id, a UUID in lower case with hyphens",
            Self::NameRequired => "a Data Plane, a Host or an unfederated Host always has a name",
            Self::NameRefused => {
                "the Platform, Authority and Tenant Plane are one per partition and take no name"
            }
            Self::TenantsName => {
                "`tenants` is never a name: it opens what a Plane holds of a tenant"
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
