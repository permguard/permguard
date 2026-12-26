// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An identity's key, and its destinations', as they name who it is and where its assignments
//! apply (`req1-iam-community.md` Identities and permissions, The crate `permguard-id`): a
//! [`Subject::Exact`] Permguard ID, or a [`Subject::Prefix`] ending with `/` that covers everything
//! below it, read by the typed parts of `permguard-id`, never as text.
//!
//! Not to be confused with [`crate::identity_sources::Subject`], what a credential proves, which an
//! Identity Source's rules map to a Permguard ID.

use std::fmt;

use permguard_core::identifier::{
    Kind, ObjectKind, Org, Partition, PermguardId, PermguardIdPrefix, Tenant,
};

/// One Permguard ID, or a prefix of whole segments (D-023).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Subject {
    Exact(PermguardId),
    Prefix(PermguardIdPrefix),
}

impl Subject {
    /// Reads a subject in its canonical form: a prefix when it ends with `/`, an identifier
    /// otherwise; `*` and every other spelling are refused (`invalid_argument`), and so is an
    /// object kind Community does not serve, by the one shared check (D-021), before anything
    /// reads it further.
    pub fn parse(text: &str) -> Result<Self, String> {
        let read = if text.ends_with('/') {
            PermguardIdPrefix::parse(text).map(Self::Prefix)
        } else {
            PermguardId::parse(text).map(Self::Exact)
        }
        .map_err(|error| error.to_string())?;
        permguard_core::identifier::community_serves(read.object_kind())
            .map_err(|error| error.message().to_owned())?;
        Ok(read)
    }

    pub fn org(&self) -> &Org {
        match self {
            Self::Exact(identifier) => identifier.org(),
            Self::Prefix(prefix) => prefix.org(),
        }
    }

    pub fn partition(&self) -> Partition {
        match self {
            Self::Exact(identifier) => identifier.partition(),
            Self::Prefix(prefix) => prefix.partition(),
        }
    }

    /// Whether `identifier` is this subject, or lies below this prefix.
    pub fn covers(&self, identifier: &PermguardId) -> bool {
        match self {
            Self::Exact(own) => own == identifier,
            Self::Prefix(prefix) => prefix.covers(identifier),
        }
    }

    /// Whether everything `other` names, this subject names too: the same, or a prefix above it.
    pub fn covers_key(&self, other: &Subject) -> bool {
        match (self, other) {
            (Self::Exact(own), Self::Exact(other)) => own == other,
            (Self::Exact(_), Self::Prefix(_)) => false,
            (Self::Prefix(prefix), Self::Exact(identifier)) => prefix.covers(identifier),
            (Self::Prefix(prefix), Self::Prefix(other)) => {
                prefix == other || prefix.covers_prefix(other)
            }
        }
    }

    /// How many segments it names after the partition: of two subjects that cover one
    /// identifier, the one with more is the longer match.
    pub fn depth(&self) -> usize {
        match self {
            Self::Exact(identifier) => identifier.depth(),
            Self::Prefix(prefix) => prefix.depth(),
        }
    }

    /// The tenant whose identifiers this subject lies among, its fourth segment: an identifier's
    /// always, a prefix's when it reaches it. `None` for a prefix above the tenant segment, the
    /// platform's, which covers every tenant.
    pub fn tenant(&self) -> Option<Tenant> {
        match self {
            Self::Exact(identifier) => Some(identifier.tenant()),
            Self::Prefix(prefix) => prefix.tenant(),
        }
    }

    /// The kind every identifier it names is of, when it names one: an identifier's, or the
    /// fifth segment of a prefix that reaches it.
    pub fn kind(&self) -> Option<Kind> {
        match self {
            Self::Exact(identifier) => Some(identifier.kind()),
            Self::Prefix(prefix) => prefix.kind(),
        }
    }

    /// The object kind every identifier it names is of, below `identity-pool/{pool}/`: an
    /// identifier's, or the seventh segment of a prefix that reaches it.
    pub fn object_kind(&self) -> Option<ObjectKind> {
        match self {
            Self::Exact(identifier) => identifier.object_kind(),
            Self::Prefix(prefix) => prefix.object_kind(),
        }
    }

    /// Whether it lies in an identity pool, at or below an object kind: an object's identifier,
    /// `…/<t>/identity-pool/<pool>/<object-kind>/<id>`, or a prefix of one object kind,
    /// `…/<t>/identity-pool/<pool>/<object-kind>/`. What carries a type (D-002).
    pub fn in_pool(&self) -> bool {
        self.object_kind().is_some()
    }

    /// Whether it names, or lies above, a Plane or a Host of `kind` itself, never an object of a
    /// pool: the identifier of one, or a prefix some identifier of that kind lies below.
    pub fn reaches(&self, kind: Kind) -> bool {
        match self {
            Self::Exact(identifier) => identifier.kind() == kind && kind != Kind::IdentityPool,
            Self::Prefix(prefix) => match prefix.kind() {
                // Above the kinds, a prefix covers every one of them.
                None => kind != Kind::IdentityPool,
                // Below `…/<kind>/` lie the instances of a kind, each named: a tenant's Control
                // Planes, its Data Planes, its Hosts, its unfederated Hosts, its Audit and
                // Inventory Planes, every kind the crate always names but the pool, as the exact
                // identifier of one reaches it (WP-11).
                Some(named) => {
                    named == kind
                        && kind.naming() == permguard_core::identifier::Naming::Always
                        && kind != Kind::IdentityPool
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
            Self::Exact(_) => false,
            Self::Prefix(prefix) => match prefix.kind() {
                None => true,
                Some(kind) => kind == Kind::IdentityPool && prefix.object_kind().is_none(),
            },
        }
    }

    /// Whether it names, or lies above, an object of `object_kind` of a pool: an identifier of
    /// one, or a prefix some identifier of one lies below.
    pub fn reaches_object(&self, object_kind: ObjectKind) -> bool {
        match self {
            Self::Exact(identifier) => identifier.object_kind() == Some(object_kind),
            Self::Prefix(prefix) => match prefix.kind() {
                None => true,
                Some(Kind::IdentityPool) => prefix
                    .object_kind()
                    .is_none_or(|named| named == object_kind),
                Some(_) => false,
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
        self.org() == own.org()
            && self.partition() == own.partition()
            && self.tenant() == Some(tenant)
            && self.kind() == Some(Kind::IdentityPool)
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(identifier) => identifier.fmt(f),
            Self::Prefix(prefix) => prefix.fmt(f),
        }
    }
}

impl serde::Serialize for Subject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Subject {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The longest of `candidates` whose subject covers `identifier`, alone: entries never add up.
pub fn longest<'a, T>(
    candidates: impl IntoIterator<Item = &'a T>,
    subject: impl Fn(&T) -> &Subject,
    identifier: &PermguardId,
) -> Option<&'a T>
where
    T: 'a,
{
    candidates
        .into_iter()
        .filter(|candidate| subject(candidate).covers(identifier))
        .max_by_key(|candidate| subject(candidate).depth())
}

/// The texts of every subject that could cover `identifier`: each prefix above it from its
/// partition down, and itself. What a backend asks its rows by.
pub fn candidates(identifier: &PermguardId) -> Vec<String> {
    identifier
        .prefixes()
        .iter()
        .map(ToString::to_string)
        .chain([identifier.to_string()])
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn key(text: &str) -> Subject {
        Subject::parse(text).expect("a key")
    }

    fn identifier(text: &str) -> PermguardId {
        PermguardId::parse(text).expect("an identifier")
    }

    const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    const ACCOUNT: &str = "1048293746102938";

    #[test]
    fn a_key_is_an_identifier_or_a_prefix_never_a_pattern() {
        assert!(matches!(key(DP), Subject::Exact(_)));
        assert!(matches!(
            key("permguard://acme.com/global/eu-west-1/platform/data-plane/"),
            Subject::Prefix(_)
        ));
        assert!(Subject::parse("permguard://acme.com/global/*/platform/data-plane/").is_err());
        assert!(Subject::parse("permguard://ACME.com/global/").is_err());
        assert!(
            Subject::parse("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
                .is_err(),
            "an identifier of before, without its tenant"
        );
        assert_eq!(key(DP).to_string(), DP);
    }

    #[test]
    fn d_021_a_subject_of_an_object_kind_community_does_not_serve_is_refused() {
        for text in [
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/group/admins",
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/role/",
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/mcp-server/x",
        ] {
            let refused = Subject::parse(text).expect_err("refused");
            assert!(refused.contains("Community does not serve"), "{refused}");
        }
        for served in ["identity", "workload", "application", "identity-source"] {
            key(&format!(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/{served}/"
            ));
        }
        key("permguard://acme.com/global/eu-west-1/platform/identity-pool/default/");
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
        let first =
            identifier("permguard://acme.com/global/eu-west-1/platform/control-plane/default");
        assert_eq!(
            longest(&keys, |key| key, &first),
            Some(&keys[3]),
            "one prefix covers every Control Plane, the tenant's first, named, among them (D-019)"
        );
        assert!(
            Subject::parse("permguard://acme.com/global/eu-west-1/platform/control-plane").is_err(),
            "an unnamed Control Plane is no Permguard ID"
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
        // WP-11 (fresh eyes 8): the prefix of the unfederated Hosts reaches them as the exact
        // identifier of one does, so it holds member permissions only.
        for unfederated in [
            "permguard://acme.com/global/eu-west-1/platform/infrastructure-host/",
            "permguard://acme.com/global/eu-west-1/platform/infrastructure-host/0198f2aa-0000-7000-8000-000000000001",
        ] {
            let unfederated = key(unfederated);
            assert!(unfederated.reaches_host_or_plane(), "{unfederated}");
            assert!(!unfederated.in_pool() && !unfederated.above_pool());
        }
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
