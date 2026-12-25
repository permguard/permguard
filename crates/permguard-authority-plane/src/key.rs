// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An identifier or a prefix, as an identity names who it is and its destinations name where its
//! assignments apply (`req1-iam-community.md` Identities and permissions): without a trailing `/` one identifier, with it everything below it, compared segment by
//! segment on the typed parts, never as text.

use std::fmt;

use permguard_core::identifier::{
    Kind, ObjectKind, Org, Partition, PermguardId, PermguardIdPrefix, Tenant,
};

/// One identifier, or a prefix of whole segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    Identifier(PermguardId),
    Prefix(PermguardIdPrefix),
}

impl Key {
    /// Reads a key in its canonical form: a prefix when it ends with `/`, an identifier
    /// otherwise; `*` and every other spelling are refused (`invalid_argument`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let read = if text.ends_with('/') {
            PermguardIdPrefix::parse(text).map(Self::Prefix)
        } else {
            PermguardId::parse(text).map(Self::Identifier)
        };
        read.map_err(|error| error.to_string())
    }

    pub fn org(&self) -> &Org {
        match self {
            Self::Identifier(identifier) => identifier.org(),
            Self::Prefix(prefix) => prefix.org(),
        }
    }

    pub fn partition(&self) -> Partition {
        match self {
            Self::Identifier(identifier) => identifier.partition(),
            Self::Prefix(prefix) => prefix.partition(),
        }
    }

    /// Whether `identifier` is this key, or lies below this prefix.
    pub fn covers(&self, identifier: &PermguardId) -> bool {
        match self {
            Self::Identifier(own) => own == identifier,
            Self::Prefix(prefix) => prefix.covers(identifier),
        }
    }

    /// Whether everything `other` names, this key names too: the same key, or a prefix above it.
    pub fn covers_key(&self, other: &Key) -> bool {
        match (self, other) {
            (Self::Identifier(own), Self::Identifier(other)) => own == other,
            (Self::Identifier(_), Self::Prefix(_)) => false,
            (Self::Prefix(prefix), Self::Identifier(identifier)) => prefix.covers(identifier),
            (Self::Prefix(prefix), Self::Prefix(other)) => {
                prefix == other || prefix.covers_prefix(other)
            }
        }
    }

    /// How many segments it names after the partition: of two keys that cover one identifier,
    /// the one with more is the longer match.
    pub fn depth(&self) -> usize {
        match self {
            Self::Identifier(identifier) => identifier.path().len(),
            Self::Prefix(prefix) => prefix.segments().len(),
        }
    }

    /// The segments after the partition, as the canonical form writes them.
    fn path(&self) -> Vec<String> {
        match self {
            Self::Identifier(identifier) => identifier.path(),
            Self::Prefix(prefix) => prefix
                .segments()
                .iter()
                .map(|segment| segment.as_str().to_owned())
                .collect(),
        }
    }

    /// The tenant whose identifiers this key lies among, its fourth segment: an identifier's
    /// always, a prefix's when it reaches it. `None` for a prefix above the tenant segment, the
    /// platform's, which covers every tenant.
    pub fn tenant(&self) -> Option<Tenant> {
        match self {
            Self::Identifier(identifier) => Some(identifier.tenant()),
            Self::Prefix(prefix) => prefix
                .segments()
                .get(1)
                .and_then(|segment| Tenant::parse(segment.as_str())),
        }
    }

    /// The kind every identifier it names is of, when it names one: an identifier's, or the
    /// fifth segment of a prefix that reaches it.
    pub fn kind(&self) -> Option<Kind> {
        match self {
            Self::Identifier(identifier) => Some(identifier.kind()),
            Self::Prefix(_) => {
                let path = self.path();
                let named = path.get(2)?;
                Kind::ALL.into_iter().find(|kind| kind.as_str() == named)
            }
        }
    }

    /// The object kind every identifier it names is of, below `identity-pool/{pool}/`: an
    /// identifier's, or the seventh segment of a prefix that reaches it.
    pub fn object_kind(&self) -> Option<ObjectKind> {
        match self {
            Self::Identifier(identifier) => identifier.object_kind(),
            Self::Prefix(_) => match self.path().as_slice() {
                [_, _, pool, _, object_kind, ..] if pool == Kind::IdentityPool.as_str() => {
                    ObjectKind::ALL
                        .into_iter()
                        .find(|kind| kind.as_str() == object_kind)
                }
                _ => None,
            },
        }
    }

    /// Whether it lies in an identity pool, at or below an object kind: an object's identifier,
    /// `…/<t>/identity-pool/<pool>/<object-kind>/<id>`, or a prefix of one object kind,
    /// `…/<t>/identity-pool/<pool>/<object-kind>/`. What carries a type (D-002).
    pub fn in_pool(&self) -> bool {
        self.object_kind().is_some()
    }

    /// Whether it names, or lies above, a workload of `kind` itself, never an object of a pool:
    /// the identifier of one, or a prefix some identifier of that kind lies below.
    pub fn reaches(&self, kind: Kind) -> bool {
        match self {
            Self::Identifier(identifier) => identifier.kind() == kind && kind != Kind::IdentityPool,
            Self::Prefix(_) => match self.path().as_slice() {
                [] | [_] | [_, _] => kind != Kind::IdentityPool,
                // Below `…/<kind>/` lie the named ones of a kind, a tenant's further Control
                // Planes, and an Audit or Inventory Plane's successors.
                [_, _, named, ..] => {
                    named == kind.as_str()
                        && matches!(
                            kind,
                            Kind::ControlPlane
                                | Kind::DataPlane
                                | Kind::Host
                                | Kind::AuditPlane
                                | Kind::InventoryPlane
                        )
                }
            },
        }
    }

    /// Whether it names, or lies above, a Host or a Plane: what holds only member permissions.
    pub fn reaches_host_or_plane(&self) -> bool {
        Kind::ALL
            .into_iter()
            .filter(|kind| *kind != Kind::IdentityPool)
            .any(|kind| self.reaches(kind))
    }

    /// Whether it is a prefix above the object kinds of a tenant's pool, covering identifiers of
    /// a pool from outside one object kind: `…/<partition>/`, `…/<region>/`, `…/<t>/`,
    /// `…/<t>/identity-pool/` or `…/<t>/identity-pool/<pool>/` (Manage identities and
    /// permissions, Tenant branches).
    pub fn above_pool(&self) -> bool {
        match self {
            Self::Identifier(_) => false,
            Self::Prefix(_) => match self.path().as_slice() {
                [] | [_] | [_, _] => true,
                [_, _, kind] | [_, _, kind, _] => kind == Kind::IdentityPool.as_str(),
                _ => false,
            },
        }
    }

    /// Whether it names, or lies above, an object of `object_kind` of a pool: an identifier of
    /// one, or a prefix some identifier of one lies below.
    pub fn reaches_object(&self, object_kind: ObjectKind) -> bool {
        match self {
            Self::Identifier(identifier) => identifier.object_kind() == Some(object_kind),
            Self::Prefix(_) => match self.path().as_slice() {
                [] | [_] | [_, _] => true,
                [_, _, kind, rest @ ..] if kind == Kind::IdentityPool.as_str() => match rest {
                    [] | [_] => true,
                    [_, named, ..] => named == object_kind.as_str(),
                },
                _ => false,
            },
        }
    }

    /// Whether it names, or lies above, a person: one of `…/identity-pool/<pool>/identity/`.
    pub fn reaches_people(&self) -> bool {
        self.reaches_object(ObjectKind::Identity)
    }

    /// Whether it names, or lies above, a workload of a pool: one of
    /// `…/identity-pool/<pool>/workload/`.
    pub fn reaches_workloads(&self) -> bool {
        self.reaches_object(ObjectKind::Workload)
    }

    /// Whether it names, or lies above, an application of a pool: one of
    /// `…/identity-pool/<pool>/application/`.
    pub fn reaches_applications(&self) -> bool {
        self.reaches_object(ObjectKind::Application)
    }

    /// Whether it lies in the identity pool of `tenant`, `…/<tenant>/identity-pool/`, in the
    /// namespace of the Authority Plane `own`, its trust domain and partition, in any region: what
    /// a source of type `application` may vouch for.
    pub fn within_tenant(&self, own: &PermguardId, tenant: Tenant) -> bool {
        if self.org() != own.org() || self.partition() != own.partition() {
            return false;
        }
        let tenant = tenant.to_string();
        match self.path().as_slice() {
            [_, named, kind, ..] => *named == tenant && kind == Kind::IdentityPool.as_str(),
            _ => false,
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identifier(identifier) => identifier.fmt(f),
            Self::Prefix(prefix) => prefix.fmt(f),
        }
    }
}

impl serde::Serialize for Key {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The longest of `keys` that covers `identifier`, alone: entries never add up.
pub fn longest<'a, T>(
    candidates: impl IntoIterator<Item = &'a T>,
    key: impl Fn(&T) -> &Key,
    identifier: &PermguardId,
) -> Option<&'a T>
where
    T: 'a,
{
    candidates
        .into_iter()
        .filter(|candidate| key(candidate).covers(identifier))
        .max_by_key(|candidate| key(candidate).depth())
}

/// The texts of every key that could cover `identifier`: itself, and each prefix above it from
/// its partition down. What a backend asks its rows by.
pub fn candidates(identifier: &PermguardId) -> Vec<String> {
    let mut found = Vec::new();
    let mut text = format!(
        "{}{}/{}/",
        permguard_core::identifier::SCHEME,
        identifier.org(),
        identifier.partition()
    );
    found.push(text.clone());
    for segment in identifier.path() {
        text.push_str(&segment);
        text.push('/');
        found.push(text.clone());
    }
    found.pop();
    found.push(identifier.to_string());
    found
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn key(text: &str) -> Key {
        Key::parse(text).expect("a key")
    }

    fn identifier(text: &str) -> PermguardId {
        PermguardId::parse(text).expect("an identifier")
    }

    const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    const ACCOUNT: &str = "1048293746102938";

    #[test]
    fn a_key_is_an_identifier_or_a_prefix_never_a_pattern() {
        assert!(matches!(key(DP), Key::Identifier(_)));
        assert!(matches!(
            key("permguard://acme.com/global/eu-west-1/platform/data-plane/"),
            Key::Prefix(_)
        ));
        assert!(Key::parse("permguard://acme.com/global/*/platform/data-plane/").is_err());
        assert!(Key::parse("permguard://ACME.com/global/").is_err());
        assert!(
            Key::parse("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01").is_err(),
            "an identifier of before, without its tenant"
        );
        assert_eq!(key(DP).to_string(), DP);
    }

    #[test]
    fn the_longest_key_that_covers_an_identifier_applies_alone() {
        let keys = [
            key("permguard://acme.com/global/"),
            key("permguard://acme.com/global/eu-west-1/platform/data-plane/"),
            key(DP),
            key("permguard://acme.com/global/eu-west-1/platform/control-plane/"),
        ];
        let dp = identifier(DP);
        assert_eq!(longest(&keys, |key| key, &dp), Some(&keys[2]));
        let other =
            identifier("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02");
        assert_eq!(longest(&keys, |key| key, &other), Some(&keys[1]));
        let elsewhere = identifier("permguard://pluto.com/global/eu-west-1/platform/data-plane/x");
        assert_eq!(longest(&keys, |key| key, &elsewhere), None);
        assert_eq!(
            candidates(&dp),
            vec![
                "permguard://acme.com/global/",
                "permguard://acme.com/global/eu-west-1/",
                "permguard://acme.com/global/eu-west-1/platform/",
                "permguard://acme.com/global/eu-west-1/platform/data-plane/",
                DP,
            ]
        );
        for candidate in candidates(&dp) {
            assert!(key(&candidate).covers(&dp), "{candidate}");
        }
        let first = identifier("permguard://acme.com/global/eu-west-1/platform/control-plane");
        assert_eq!(
            longest(&keys, |key| key, &first),
            Some(&keys[0]),
            "a prefix covers only what lies strictly below it: never a tenant's first Control Plane"
        );
    }

    #[test]
    fn segments_are_compared_whole() {
        let apps = key(
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/",
        );
        assert!(!apps.covers(&identifier(&format!(
            "permguard://acme.com/global/eu-west-1/{ACCOUNT}/identity-pool/default/application/x"
        ))));
        assert!(!apps.covers(&identifier(
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/x"
        )));
        assert!(key("permguard://acme.com/global/").covers_key(&apps));
        assert!(!apps.covers_key(&key("permguard://acme.com/global/")));
        assert!(apps.covers_key(&apps));
    }

    #[test]
    fn a_key_belongs_to_its_tenant_and_lies_in_a_pool_only_below_an_object_kind() {
        let own = identifier("permguard://acme.com/global/eu-west-1/platform/authority-plane");
        let lucia = key(
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
        );
        assert_eq!(lucia.tenant(), Some(Tenant::Platform));
        assert!(lucia.in_pool());
        assert!(lucia.reaches_people() && !lucia.reaches_workloads());
        assert!(!lucia.reaches_host_or_plane());
        assert!(lucia.within_tenant(&own, Tenant::Platform));
        let account = Tenant::parse(ACCOUNT).expect("an Account ID");
        assert!(!lucia.within_tenant(&own, account));
        let apps = key(&format!(
            "permguard://acme.com/global/us-east-1/{ACCOUNT}/identity-pool/default/application/"
        ));
        assert_eq!(apps.tenant(), Some(account));
        assert!(apps.in_pool() && apps.reaches_applications() && !apps.reaches_people());
        assert!(
            apps.within_tenant(&own, account),
            "a pool of any region of the partition"
        );
        for above in [
            "permguard://acme.com/global/",
            "permguard://acme.com/global/eu-west-1/",
            "permguard://acme.com/global/eu-west-1/platform/",
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/",
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/",
        ] {
            let above = key(above);
            assert!(above.above_pool(), "{above}");
            assert!(!above.in_pool(), "{above}");
        }
        assert_eq!(key("permguard://acme.com/global/eu-west-1/").tenant(), None);
        let hosts = key("permguard://acme.com/global/eu-west-1/platform/host/");
        assert!(!hosts.above_pool() && !hosts.in_pool() && hosts.reaches_host_or_plane());
        assert!(!key(DP).within_tenant(&own, Tenant::Platform));
        assert!(!key(DP).in_pool());
        let elsewhere =
            key("permguard://pluto.com/global/eu-west-1/platform/identity-pool/default/identity/");
        assert!(
            !elsewhere.within_tenant(&own, Tenant::Platform),
            "another trust domain's pool"
        );
    }
}
