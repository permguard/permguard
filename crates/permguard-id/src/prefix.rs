// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Whole segments ending with `/`: what covers every Permguard ID strictly below it.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use crate::grammar::{kind_of, segments, split, tenant_segment};
use crate::id::PermguardId;
use crate::name::Name;
use crate::parts::{Kind, Naming, ObjectKind, Org, Partition, Segment, Tenant};
use crate::scope::Scope;
use crate::{Expected, ParseError, Reason, SCHEME};

/// Whole segments ending with `/`, covering every Permguard ID strictly below them:
/// `…/platform/data-plane/` covers every Data Plane of `platform`, and never part of a name;
/// `…/platform/control-plane/` covers every Control Plane of `platform` (D-019).
///
/// A prefix reaches at least the partition, its fourth segment, when present, is a tenant, its
/// fifth a kind, and it covers at least one identifier: one that could cover none, such as
/// `…/platform/platform-plane/`, is refused. Like [`PermguardId`], it keeps its canonical text,
/// which equality, order and hashing use.
#[derive(Debug, Clone)]
pub struct PermguardIdPrefix {
    /// The canonical form, ending with `/`.
    text: String,
    org: Org,
    partition: Partition,
    /// The segments after the partition.
    segments: Vec<Segment>,
}

impl PermguardIdPrefix {
    /// Reads a prefix in its canonical form, refusing every other spelling.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Expected::Prefix, text, reason);
        let (org, path) = split(text, SCHEME, Reason::Scheme).map_err(refused)?;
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
        covers_some(below).map_err(refused)?;
        Ok(Self {
            text: text.to_owned(),
            org,
            partition,
            segments: below.iter().map(Segment::of_checked).collect(),
        })
    }

    /// Every identifier of the partition: `permguard://{org}/{partition}/`.
    pub fn for_partition(org: &Org, partition: Partition) -> Self {
        Self::write(org, partition, Vec::new())
    }

    /// Every identifier created in `scope`: `…/{region}/`.
    pub fn for_scope(scope: &Scope) -> Self {
        Self::write(scope.org(), scope.partition(), vec![scope.region().clone()])
    }

    /// Every identifier of `tenant` in `scope`: `…/{region}/{tenant}/`.
    pub fn for_tenant(scope: &Scope, tenant: Tenant) -> Self {
        Self::write(
            scope.org(),
            scope.partition(),
            vec![scope.region().clone(), Segment::of_checked(tenant)],
        )
    }

    /// Every instance of `kind` of `tenant`: `…/{tenant}/{kind}/`, such as every Control Plane.
    /// Refused for a singleton, below which nothing lies, and for a kind only `platform` has under
    /// an Account ID.
    pub fn for_instances(scope: &Scope, tenant: Tenant, kind: Kind) -> Result<Self, ParseError> {
        let segments = vec![
            scope.region().clone(),
            Segment::of_checked(tenant),
            Segment::of_checked(kind),
        ];
        let refused = |reason| {
            let text = Self::write(scope.org(), scope.partition(), segments.clone()).text;
            ParseError::new(Expected::Prefix, &text, reason)
        };
        kind_of(kind.as_str(), tenant).map_err(refused)?;
        if kind.naming() == Naming::Never {
            return Err(refused(Reason::CoversNothing));
        }
        Ok(Self::write(scope.org(), scope.partition(), segments))
    }

    /// Every object of the pool `pool` of `tenant`: `…/identity-pool/{pool}/`.
    pub fn for_pool(scope: &Scope, tenant: Tenant, pool: &Name) -> Self {
        Self::write(
            scope.org(),
            scope.partition(),
            vec![
                scope.region().clone(),
                Segment::of_checked(tenant),
                Segment::of_checked(Kind::IdentityPool),
                Segment::of_checked(pool),
            ],
        )
    }

    /// Every object of kind `object_kind` of the pool `pool`:
    /// `…/identity-pool/{pool}/{object-kind}/`.
    pub fn for_pool_objects(
        scope: &Scope,
        tenant: Tenant,
        pool: &Name,
        object_kind: ObjectKind,
    ) -> Self {
        Self::write(
            scope.org(),
            scope.partition(),
            vec![
                scope.region().clone(),
                Segment::of_checked(tenant),
                Segment::of_checked(Kind::IdentityPool),
                Segment::of_checked(pool),
                Segment::of_checked(object_kind),
            ],
        )
    }

    /// The prefix of segments that hold the rules of the grammar, with its canonical text.
    pub(crate) fn write(org: &Org, partition: Partition, segments: Vec<Segment>) -> Self {
        let mut text = format!("{SCHEME}{org}/{partition}/");
        for segment in &segments {
            text.push_str(segment.as_str());
            text.push('/');
        }
        Self {
            text,
            org: org.clone(),
            partition,
            segments,
        }
    }

    /// The canonical text, the only spelling written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn org(&self) -> &Org {
        &self.org
    }

    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The segments after the partition: the region, the tenant, the kind, the pool and the object
    /// kind, as far as the prefix reaches.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The region, the first segment after the partition, when the prefix reaches it.
    pub fn region(&self) -> Option<&Segment> {
        self.segments.first()
    }

    /// The tenant, the fourth segment, when the prefix reaches it: `None` for a prefix above it,
    /// which covers every tenant.
    pub fn tenant(&self) -> Option<Tenant> {
        self.segments
            .get(1)
            .and_then(|segment| Tenant::parse(segment.as_str()))
    }

    /// The kind every identifier it covers is of, the fifth segment, when the prefix reaches it.
    pub fn kind(&self) -> Option<Kind> {
        self.segments
            .get(2)
            .and_then(|segment| Kind::parse(segment.as_str()))
    }

    /// The pool every identifier it covers lies in, when the prefix reaches it below
    /// `identity-pool/`.
    pub fn pool(&self) -> Option<Name> {
        match self.kind()? {
            Kind::IdentityPool => self
                .segments
                .get(3)
                .and_then(|segment| Name::parse(segment.as_str()).ok()),
            _ => None,
        }
    }

    /// The object kind every identifier it covers is of, when the prefix reaches it below
    /// `identity-pool/{pool}/`.
    pub fn object_kind(&self) -> Option<ObjectKind> {
        match self.kind()? {
            Kind::IdentityPool => self
                .segments
                .get(4)
                .and_then(|segment| ObjectKind::parse(segment.as_str())),
            _ => None,
        }
    }

    /// How many segments it names after the partition: of two prefixes that cover one
    /// identifier, the one with more is the longer match.
    pub fn depth(&self) -> usize {
        self.segments.len()
    }

    /// Whether `identifier` lies below this prefix: the same org and partition, then each of the
    /// prefix's segments equal to the identifier's, which has more. Both texts are canonical, and
    /// the prefix's ends with `/`, so this is the identifier's text starting with the prefix's.
    pub fn covers(&self, identifier: &PermguardId) -> bool {
        identifier.as_str().starts_with(&self.text)
    }

    /// Whether `other` lies below this prefix: the same org and partition, then each of this
    /// prefix's segments equal to `other`'s, which has more.
    pub fn covers_prefix(&self, other: &PermguardIdPrefix) -> bool {
        other.text.len() > self.text.len() && other.text.starts_with(&self.text)
    }
}

/// Whether the segments after a prefix's partition can be followed by more of some identifier.
fn covers_some(below: &[&str]) -> Result<(), Reason> {
    let [region, rest @ ..] = below else {
        return Ok(());
    };
    Segment::parse(region).ok_or(Reason::Segment)?;
    let [tenant, rest @ ..] = rest else {
        return Ok(());
    };
    let tenant = tenant_segment(tenant)?;
    let [kind, tail @ ..] = rest else {
        return Ok(());
    };
    match (kind_of(kind, tenant)?, tail) {
        (kind, []) if kind.naming() == Naming::Never => Err(Reason::CoversNothing),
        (_, []) => Ok(()),
        (Kind::IdentityPool, [pool]) => Name::read(pool).map(drop),
        (Kind::IdentityPool, [pool, object_kind]) => {
            Name::read(pool)?;
            ObjectKind::parse(object_kind)
                .map(drop)
                .ok_or(Reason::ObjectKind)
        }
        _ => Err(Reason::CoversNothing),
    }
}

impl fmt::Display for PermguardIdPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl PartialEq for PermguardIdPrefix {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for PermguardIdPrefix {}

impl Hash for PermguardIdPrefix {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.text.hash(state);
    }
}

impl PartialOrd for PermguardIdPrefix {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PermguardIdPrefix {
    fn cmp(&self, other: &Self) -> Ordering {
        self.text.cmp(&other.text)
    }
}

impl FromStr for PermguardIdPrefix {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<&str> for PermguardIdPrefix {
    type Error = ParseError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}
