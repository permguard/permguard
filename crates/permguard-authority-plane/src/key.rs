// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An identifier or a prefix, as an identity names who it is and its destinations name where its
//! assignments apply (`req1-iam-community.md` Identities and permissions): without a trailing `/` one identifier, with it everything below it, compared segment by
//! segment on the typed parts, never as text.

use std::fmt;

use permguard_core::identifier::{Identifier, Kind, Org, Partition, Prefix, Tenant};

/// One identifier, or a prefix of whole segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    Identifier(Identifier),
    Prefix(Prefix),
}

impl Key {
    /// Reads a key in its canonical form: a prefix when it ends with `/`, an identifier
    /// otherwise; `*` and every other spelling are refused (`invalid_argument`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let read = if text.ends_with('/') {
            Prefix::parse(text).map(Self::Prefix)
        } else {
            Identifier::parse(text).map(Self::Identifier)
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
    pub fn covers(&self, identifier: &Identifier) -> bool {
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

    /// The tenant whose identifiers this key lies among, read from its key: `…/authority-plane/
    /// tenants/<t>/…` or `…/application/tenants/<t>/…`, the prefix of the branch itself included.
    /// `None` for the platform's: any other key, one above a tenant's branch among them.
    pub fn tenant(&self) -> Option<Tenant> {
        if let Self::Identifier(identifier) = self {
            return identifier.tenant();
        }
        let path = self.path();
        match path.as_slice() {
            [_, kind, tenants, tenant, ..]
                if (kind == Kind::AuthorityPlane.as_str()
                    || kind == Kind::Application.as_str())
                    && tenants == "tenants" =>
            {
                Tenant::parse(tenant)
            }
            _ => None,
        }
    }

    /// The kind every identifier it names is of, when it names one: an identifier's, or the
    /// fourth segment of a prefix that reaches it.
    pub fn kind(&self) -> Option<Kind> {
        match self {
            Self::Identifier(identifier) => Some(identifier.kind()),
            Self::Prefix(_) => {
                let path = self.path();
                let named = path.get(1)?;
                Kind::ALL.into_iter().find(|kind| kind.as_str() == named)
            }
        }
    }

    /// Whether it names, or lies above, a workload of `kind` itself, never a principal under it:
    /// the identifier of one, or a prefix some identifier of that kind lies below.
    pub fn reaches(&self, kind: Kind) -> bool {
        match self {
            Self::Identifier(identifier) => {
                identifier.kind() == kind && identifier.principal().is_none()
            }
            Self::Prefix(_) => match self.path().as_slice() {
                [] | [_] => true,
                // Below `…/<kind>/` lie the named ones of a kind, and an Audit or Inventory
                // Plane's successors; below `…/authority-plane/`, only principals.
                [_, named, ..] => {
                    named == kind.as_str()
                        && matches!(
                            kind,
                            Kind::ControlPlane
                                | Kind::DataPlane
                                | Kind::Host
                                | Kind::Application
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
            .filter(|kind| *kind != Kind::Application)
            .any(|kind| self.reaches(kind))
    }

    /// Whether it is a prefix above a tenant's branch, covering identifiers of a tenant from
    /// outside `…/authority-plane/tenants/<t>/` and `…/application/tenants/<t>/`: such as
    /// `…/application/` or `…/authority-plane/` (Manage identities and permissions, Tenant branches).
    pub fn above_tenants(&self) -> bool {
        if matches!(self, Self::Identifier(_)) || self.tenant().is_some() {
            return false;
        }
        let tenant_kind = |kind: &str| {
            kind == Kind::AuthorityPlane.as_str() || kind == Kind::Application.as_str()
        };
        match self.path().as_slice() {
            [] | [_] => true,
            [_, kind] => tenant_kind(kind),
            [_, kind, tenants] => tenant_kind(kind) && tenants == "tenants",
            _ => false,
        }
    }

    /// Whether it names, or lies above, a person: one of `…/tenants/<t>/identity/`.
    pub fn reaches_people(&self) -> bool {
        match self {
            Self::Identifier(identifier) => {
                identifier.principal() == Some(permguard_core::identifier::Principal::Identity)
            }
            Self::Prefix(_) => match self.path().as_slice() {
                [] | [_] => true,
                [_, kind, rest @ ..] if kind == Kind::AuthorityPlane.as_str() => match rest {
                    [] | [_] | [_, _] => true,
                    [_, _, principal, ..] => principal == "identity",
                },
                _ => false,
            },
        }
    }

    /// Whether it names, or lies above, a tenant's workload: one of `…/tenants/<t>/workload/`.
    pub fn reaches_workloads(&self) -> bool {
        match self {
            Self::Identifier(identifier) => {
                identifier.principal() == Some(permguard_core::identifier::Principal::Workload)
            }
            Self::Prefix(_) => match self.path().as_slice() {
                [] | [_] => true,
                [_, kind, rest @ ..] if kind == Kind::AuthorityPlane.as_str() => match rest {
                    [] | [_] | [_, _] => true,
                    [_, _, principal, ..] => principal == "workload",
                },
                _ => false,
            },
        }
    }

    /// Whether it lies among the identifiers of `tenant` that the Authority Plane `own` vouches
    /// for: its principals, `<own>/tenants/<tenant>/…`, and the tenant's applications in any
    /// region, `…/application/tenants/<tenant>/…`. What a tenant's Identity Source may vouch for.
    pub fn within_tenant(&self, own: &Identifier, tenant: Tenant) -> bool {
        if self.org() != own.org() || self.partition() != own.partition() {
            return false;
        }
        let path = self.path();
        let tenant = tenant.to_string();
        match path.as_slice() {
            [region, kind, tenants, named, ..] if tenants == "tenants" && *named == tenant => {
                kind == Kind::Application.as_str()
                    || (kind == Kind::AuthorityPlane.as_str() && region == own.region().as_str())
            }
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
    identifier: &Identifier,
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
pub fn candidates(identifier: &Identifier) -> Vec<String> {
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

    fn identifier(text: &str) -> Identifier {
        Identifier::parse(text).expect("an identifier")
    }

    const DP: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";

    #[test]
    fn a_key_is_an_identifier_or_a_prefix_never_a_pattern() {
        assert!(matches!(key(DP), Key::Identifier(_)));
        assert!(matches!(
            key("permguard://acme.com/global/eu-west-1/data-plane/"),
            Key::Prefix(_)
        ));
        assert!(Key::parse("permguard://acme.com/global/*/data-plane/").is_err());
        assert!(Key::parse("permguard://ACME.com/global/").is_err());
        assert_eq!(key(DP).to_string(), DP);
    }

    #[test]
    fn the_longest_key_that_covers_an_identifier_applies_alone() {
        let keys = [
            key("permguard://acme.com/global/"),
            key("permguard://acme.com/global/eu-west-1/data-plane/"),
            key(DP),
            key("permguard://acme.com/global/eu-west-1/control-plane/"),
        ];
        let dp = identifier(DP);
        assert_eq!(longest(&keys, |key| key, &dp), Some(&keys[2]));
        let other = identifier("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02");
        assert_eq!(longest(&keys, |key| key, &other), Some(&keys[1]));
        let elsewhere = identifier("permguard://pluto.com/global/eu-west-1/data-plane/x");
        assert_eq!(longest(&keys, |key| key, &elsewhere), None);
        assert_eq!(
            candidates(&dp),
            vec![
                "permguard://acme.com/global/",
                "permguard://acme.com/global/eu-west-1/",
                "permguard://acme.com/global/eu-west-1/data-plane/",
                DP,
            ]
        );
        for candidate in candidates(&dp) {
            assert!(key(&candidate).covers(&dp), "{candidate}");
        }
    }

    #[test]
    fn segments_are_compared_whole() {
        let app = key("permguard://acme.com/global/eu-west-1/application/tenants/application/");
        assert!(!app.covers(&identifier(
            "permguard://acme.com/global/eu-west-1/application/tenants/00000000-0000-7000-8000-000000000001/x"
        )));
        assert!(key("permguard://acme.com/global/").covers_key(&app));
        assert!(!app.covers_key(&key("permguard://acme.com/global/")));
        assert!(app.covers_key(&app));
    }

    #[test]
    fn a_key_belongs_to_a_tenant_only_inside_its_branches() {
        let own = identifier("permguard://acme.com/global/eu-west-1/authority-plane");
        let lucia = key(
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia",
        );
        assert_eq!(lucia.tenant(), Some(Tenant::Application));
        assert!(lucia.within_tenant(&own, Tenant::Application));
        assert!(!lucia.within_tenant(&own, Tenant::Administration));
        let apps = key("permguard://acme.com/global/us-east-1/application/tenants/application/");
        assert_eq!(apps.tenant(), Some(Tenant::Application));
        assert!(apps.within_tenant(&own, Tenant::Application));
        let above = key("permguard://acme.com/global/eu-west-1/application/");
        assert_eq!(above.tenant(), None);
        assert!(!above.within_tenant(&own, Tenant::Application));
        let elsewhere = key(
            "permguard://acme.com/global/us-east-1/authority-plane/tenants/application/identity/",
        );
        assert!(
            !elsewhere.within_tenant(&own, Tenant::Application),
            "another Authority Plane's principals"
        );
        assert!(!key(DP).within_tenant(&own, Tenant::Application));
    }
}
