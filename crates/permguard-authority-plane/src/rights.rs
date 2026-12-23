// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The rights table (`req1-iam-community.md` Rights): one entry per identifier or prefix, each a
//! list of destinations with the scopes, `<roles>@<selector>`, a token for that destination
//! carries. What `/token` reads; its writes are the rights API's.
//!
//! | Rule              | Here                                                                   |
//! | ----------------- | ---------------------------------------------------------------------- |
//! | Longest match     | [`Rights::applying`]: the entry with the longest key covering the identifier, alone |
//! | One destination   | [`Entry::destination`]: the scopes of the destination asked, no other  |
//! | Longest destination | [`Entry::destination`]: of two destinations covering `resource`, the longer |
//! | Effective details | [`effective`]: roles resolved, one element per selector, fit to the destination |
//! | the built-in `admin` | [`admin_entry`]: `platform-admin` toward the whole partition        |
//! | Owner             | [`Entry::owner`]: read from the key, never given                      |
//!
//! The table and its revision live in the Authority Plane's state, the table of [`crate::state`]
//! named [`STORE`]; no configuration holds a right.

use std::sync::Arc;

use permguard_core::authz::operations::{self, Reach};
use permguard_core::authz::{AuthorizationDetail, Scope, Selector, resolve};
use permguard_core::identifier::{Identifier, Kind, Tenant};
use serde::{Deserialize, Serialize};

use crate::key::{self, Key};
use crate::state::{self, Item, StateError, Table};

pub mod check;

/// The entry of `entries` that applies to `identifier`, the longest match, alone.
pub fn applying_among<'a>(entries: &'a [Entry], identifier: &Identifier) -> Option<&'a Entry> {
    key::longest(entries, |entry| &entry.identifier, identifier)
}

/// The table's name among the Authority Plane's state.
pub const STORE: &str = "rights";
/// The domain the table's changes run in.
pub const DOMAIN: &str = "authority.rights";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "rights";

/// A scope, kept as it is written: `<roles>@<selector>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written(pub Scope);

impl Serialize for Written {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Written {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Scope::parse(&text)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// One destination of an entry: a Plane's or a Host's identifier, or a prefix of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub resource: Key,
    pub scopes: Vec<Written>,
}

/// One entry of the table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub identifier: Key,
    pub grants: Vec<Grant>,
}

impl Entry {
    /// Who the entry belongs to, read from its key: the tenant whose principals or applications
    /// it names, or the platform.
    pub fn owner(&self) -> Option<Tenant> {
        self.identifier.tenant()
    }

    /// The destination that covers `resource`: the longest, alone.
    pub fn destination(&self, resource: &Identifier) -> Option<&Grant> {
        key::longest(&self.grants, |grant| &grant.resource, resource)
    }
}

impl Item for Entry {
    fn key(&self) -> String {
        self.identifier.to_string()
    }

    fn owner(&self) -> String {
        owner_name(self.owner())
    }

    fn terms(&self) -> Vec<String> {
        vec![self.identifier.to_string()]
    }
}

/// A Data Plane's move to another cluster, recorded when its exact entry loses its Control Plane
/// destination (Moving a Data Plane to another cluster, step 2): the old Control Plane and the
/// commit time T, until `rights set` gives it a new one through the barrier (step 4). Kept apart
/// from the entries, so no removal of the entry forgets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Move {
    #[serde(with = "identifier_text")]
    pub data_plane: Identifier,
    #[serde(with = "identifier_text")]
    pub control_plane: Identifier,
    /// The commit time of the removal, T, in seconds.
    pub at: u64,
}

impl Item for Move {
    fn key(&self) -> String {
        self.data_plane.to_string()
    }

    /// A Data Plane's entry is the platform's.
    fn owner(&self) -> String {
        state::PLATFORM.to_owned()
    }

    fn terms(&self) -> Vec<String> {
        vec![self.key()]
    }
}

/// An identifier kept as its canonical text.
pub(crate) mod identifier_text {
    use permguard_core::identifier::Identifier;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        identifier: &Identifier,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(identifier)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Identifier, D::Error> {
        let text = String::deserialize(deserializer)?;
        Identifier::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The table of the moves among the Authority Plane's state.
pub const MOVES: &str = "moves";
/// The directory of the moves on a volume, below `spaces/<plane_id>/data/`.
pub const MOVES_DIRECTORY: &str = "rights/moves";

/// The owner as the state names it: the tenant, or the platform.
pub fn owner_name(owner: Option<Tenant>) -> String {
    owner.map_or_else(|| state::PLATFORM.to_owned(), |tenant| tenant.to_string())
}

/// The identifier of the built-in `admin` under the Authority Plane `own`.
pub fn admin_identifier(own: &Identifier) -> Identifier {
    Identifier::parse(&format!(
        "{own}/tenants/{}/service-account/{}",
        Tenant::Administration,
        crate::accounts::ADMIN
    ))
    .unwrap_or_else(|_| unreachable!("the administrator's identifier is canonical"))
}

/// The built-in `admin` entry (Configure): `platform-admin` on every selector of the Plane or
/// Host a token is for, toward every Plane and Host of the partition that trusts this Authority
/// Plane. Never stored: `list` and `get` show it, `export` leaves it out, no write changes it.
pub fn admin_entry(own: &Identifier) -> Entry {
    let partition = Key::parse(&format!(
        "{}{}/{}/",
        permguard_core::identifier::SCHEME,
        own.org(),
        own.partition()
    ))
    .unwrap_or_else(|_| unreachable!("a partition is a prefix"));
    let scopes = [
        "host",
        "plane/authority",
        "plane/control/*",
        "plane/data/*",
        "plane/audit/*",
        "plane/inventory/*",
    ]
    .into_iter()
    .map(|selector| {
        Scope::parse(&format!("platform-admin@{selector}"))
            .map(Written)
            .unwrap_or_else(|_| unreachable!("a built-in scope reads"))
    })
    .collect();
    Entry {
        identifier: Key::Identifier(admin_identifier(own)),
        grants: vec![Grant {
            resource: partition,
            scopes,
        }],
    }
}

/// The Plane a token for `destination` is for, as a selector names it: `None` for a Host, whose
/// selector names no Plane, and for a kind no token is for, an unfederated Host's among them
/// (SEC-049).
pub fn plane_of(destination: Kind) -> Option<Option<&'static str>> {
    match destination {
        Kind::AuthorityPlane => Some(Some("authority")),
        Kind::ControlPlane => Some(Some("control")),
        Kind::DataPlane => Some(Some("data")),
        Kind::AuditPlane => Some(Some("audit")),
        Kind::InventoryPlane => Some(Some("inventory")),
        Kind::Host => Some(None),
        Kind::PlatformPlane | Kind::Application | Kind::TenantPlane | Kind::InfrastructureHost => {
            None
        }
    }
}

/// Whether `operation` on `selector` fits a token for `destination` (Rights, Effective details):
/// the selector names the destination's Plane, or, toward a Control Plane, it is the selector of a
/// membership task the Control Plane coordinates, on the Data Plane's tree: a member's operation,
/// or the grant, the approval, the revocation and the reading of the grants and memberships that
/// carry such a task (Grants and delegation; Example: `billing-dp-01` joins its Control Plane,
/// `membership-manager` on `plane/data/…` toward the Control Plane).
pub fn fits(destination: Kind, selector: &Selector, operation: &str) -> bool {
    let Some(plane) = plane_of(destination) else {
        return false;
    };
    let manages_memberships = matches!(
        operation,
        operations::MEMBERS_GRANT
            | operations::MEMBERS_APPROVE
            | operations::MEMBERS_REVOKE
            | operations::MEMBERSHIP_READ
            | operations::MEMBERSHIP_ADMIN
    );
    selector.plane() == plane
        || (destination == Kind::ControlPlane
            && selector.plane() == Some("data")
            && (operations::reach(operation) == Some(Reach::Member) || manages_memberships))
}

/// What a token for `destination` carries of `scopes` (Rights, Effective details): each role
/// resolved into its operations, kept when it fits the destination and `asked` asks it, one
/// element per selector. A subset of the scopes, never more.
pub fn effective(
    scopes: &[Written],
    destination: Kind,
    asked: impl Fn(&Selector, &str) -> bool,
) -> Vec<AuthorizationDetail> {
    resolve(
        scopes.iter().map(|written| &written.0),
        |selector, operation| fits(destination, selector, operation) && asked(selector, operation),
    )
}

/// The rights of one Authority Plane: its table, and the built-in `admin` entry beside it.
#[derive(Debug, Clone)]
pub struct Rights {
    table: Arc<dyn Table<Entry>>,
    own: Identifier,
}

impl Rights {
    /// The table `table` of the Authority Plane `own`.
    pub fn new(table: Arc<dyn Table<Entry>>, own: Identifier) -> Self {
        Self { table, own }
    }

    /// The table.
    pub fn table(&self) -> &Arc<dyn Table<Entry>> {
        &self.table
    }

    /// The entry that applies to `identifier`: the one whose key is the longest that covers it,
    /// alone; the built-in `admin` entry among them.
    pub fn applying(&self, identifier: &Identifier) -> Result<Option<Entry>, StateError> {
        let mut entries = self.table.matching(&key::candidates(identifier))?;
        entries.push(admin_entry(&self.own));
        Ok(key::longest(&entries, |entry| &entry.identifier, identifier).cloned())
    }

    /// Every entry, the built-in `admin` entry first.
    pub fn entries(&self) -> Result<Vec<Entry>, StateError> {
        let mut entries = vec![admin_entry(&self.own)];
        entries.extend(self.table.all()?);
        Ok(entries)
    }

    /// The Authority Plane these rights are of.
    pub fn own(&self) -> &Identifier {
        &self.own
    }

    /// Writes `entry` as `authority rights bootstrap` does, offline or at a first start: the
    /// table's revision and its owner's rise. Never the built-in `admin` entry.
    pub fn seed(&self, entry: Entry, by: &str, now: u64) -> Result<u64, StateError> {
        if entry.identifier == admin_entry(&self.own).identifier {
            return Err(StateError::Invalid(
                "the built-in `admin` entry is never written".to_owned(),
            ));
        }
        Ok(self
            .table
            .change(None, vec![state::Written::put(entry)], by, now)?
            .revision)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::storage::Dir;
    use permguard_host::storage::journal::Options;

    use super::*;
    use crate::state::files::FileTable;

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";
    const ZONE: &str = "plane/control/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

    fn identifier(text: &str) -> Identifier {
        Identifier::parse(text).expect("an identifier")
    }

    fn entry(key: &str, grants: &[(&str, &[&str])]) -> Entry {
        Entry {
            identifier: Key::parse(key).expect("a key"),
            grants: grants
                .iter()
                .map(|(resource, scopes)| Grant {
                    resource: Key::parse(resource).expect("a destination"),
                    scopes: scopes
                        .iter()
                        .map(|scope| Written(Scope::parse(scope).expect("a scope")))
                        .collect(),
                })
                .collect(),
        }
    }

    fn rights(tag: &str) -> Rights {
        let root =
            std::env::temp_dir().join(format!("pg-authority-rights-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = Dir::open(&root).expect("a directory");
        let (table, _) = FileTable::open(&dir, DIRECTORY, Options::default()).expect("opens");
        Rights::new(table, identifier(AP))
    }

    #[test]
    fn the_longest_match_applies_alone_and_the_longest_destination_with_it() {
        let rights = rights("longest");
        rights
            .seed(
                entry(
                    "permguard://acme.com/global/eu-west-1/data-plane/",
                    &[(
                        "permguard://acme.com/global/eu-west-1/audit-plane",
                        &["audit-member@plane/audit/*"],
                    )],
                ),
                "test",
                1,
            )
            .expect("seeded");
        rights
            .seed(
                entry(
                    "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
                    &[
                        (
                            "permguard://acme.com/global/eu-west-1/control-plane/",
                            &["data-plane-member@plane/control/*"],
                        ),
                        (
                            "permguard://acme.com/global/eu-west-1/control-plane/billing",
                            &[&format!("data-plane-member@{ZONE}")],
                        ),
                    ],
                ),
                "test",
                2,
            )
            .expect("seeded");
        let dp = identifier("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01");
        let applying = rights.applying(&dp).expect("read").expect("an entry");
        assert_eq!(
            applying.identifier.to_string(),
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
        );
        assert!(
            applying
                .destination(&identifier(
                    "permguard://acme.com/global/eu-west-1/audit-plane"
                ))
                .is_none(),
            "entries never add up: the shorter entry's destination is not this one's"
        );
        let billing = identifier("permguard://acme.com/global/eu-west-1/control-plane/billing");
        let grant = applying.destination(&billing).expect("a destination");
        assert_eq!(
            grant.resource.to_string(),
            "permguard://acme.com/global/eu-west-1/control-plane/billing",
            "the longer destination applies alone"
        );
        let other = identifier("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02");
        assert_eq!(
            rights
                .applying(&other)
                .expect("read")
                .expect("an entry")
                .identifier
                .to_string(),
            "permguard://acme.com/global/eu-west-1/data-plane/"
        );
        assert_eq!(rights.table().revision().expect("read"), 2);
    }

    #[test]
    fn the_builtin_admin_entry_gives_platform_admin_toward_the_partition() {
        let rights = rights("admin");
        let own = identifier(AP);
        let admin = admin_identifier(&own);
        assert_eq!(
            admin.to_string(),
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/admin"
        );
        let applying = rights
            .applying(&admin)
            .expect("read")
            .expect("the built-in entry");
        assert_eq!(applying.owner(), Some(Tenant::Administration));
        let grant = applying
            .destination(&own)
            .expect("toward the Authority Plane");
        let details = effective(&grant.scopes, Kind::AuthorityPlane, |_, _| true);
        assert_eq!(
            details.len(),
            1,
            "one element: the Authority Plane's selector"
        );
        assert_eq!(details[0].selector.to_string(), "plane/authority");
        assert!(details[0].actions.contains(operations::IDENTITIES_WRITE));
        let control = identifier("permguard://acme.com/global/us-east-1/control-plane/billing");
        let details = effective(
            &applying.destination(&control).expect("any region").scopes,
            Kind::ControlPlane,
            |_, _| true,
        );
        assert_eq!(details.len(), 2);
        assert_eq!(details[0].selector.to_string(), "plane/control/*");
        assert!(details[0].actions.contains(operations::ZONES_WRITE));
        assert!(
            !details[0].actions.contains(operations::POLICY_PUSH),
            "no zone role"
        );
        // The Data Plane's tree, where a Control Plane's `decisions.ship` and `events.ship`
        // memberships select: their grant, approval, revocation and reading, and nothing else.
        assert_eq!(details[1].selector.to_string(), "plane/data/*");
        assert_eq!(
            details[1].actions,
            [
                operations::MEMBERS_APPROVE,
                operations::MEMBERS_GRANT,
                operations::MEMBERS_REVOKE,
                operations::MEMBERSHIP_ADMIN,
                operations::MEMBERSHIP_READ
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
        assert!(rights.seed(admin_entry(&own), "test", 1).is_err());
        let other = identifier("permguard://pluto.com/global/eu-west-1/control-plane/billing");
        assert!(
            applying.destination(&other).is_none(),
            "another trust domain"
        );
    }

    #[test]
    fn a_selector_fits_the_plane_of_its_destination() {
        let selector = |text: &str| Selector::parse(text).expect("a selector");
        assert!(fits(
            Kind::ControlPlane,
            &selector(ZONE),
            operations::CATALOG_READ
        ));
        assert!(!fits(
            Kind::DataPlane,
            &selector(ZONE),
            operations::CATALOG_READ
        ));
        let data_zone = ZONE.replace("plane/control", "plane/data");
        assert!(fits(
            Kind::ControlPlane,
            &selector(&data_zone),
            operations::DECISIONS_SHIP
        ));
        assert!(!fits(
            Kind::ControlPlane,
            &selector(&data_zone),
            operations::DECISION_EVALUATE
        ));
        // A grant of `decisions.ship` selects on the Data Plane's tree: who grants, approves,
        // revokes and reads its memberships holds those operations there, toward the Control Plane.
        for operation in [
            operations::MEMBERS_GRANT,
            operations::MEMBERS_APPROVE,
            operations::MEMBERS_REVOKE,
            operations::MEMBERSHIP_READ,
            operations::MEMBERSHIP_ADMIN,
        ] {
            assert!(fits(Kind::ControlPlane, &selector(&data_zone), operation));
            assert!(!fits(Kind::DataPlane, &selector(ZONE), operation));
        }
        assert!(!fits(
            Kind::ControlPlane,
            &selector(&data_zone),
            operations::CATALOG_WRITE
        ));
        assert!(fits(Kind::Host, &selector("host"), operations::KEYS_ADMIN));
        assert!(!fits(
            Kind::Application,
            &selector("host"),
            operations::KEYS_ADMIN
        ));
    }
}
