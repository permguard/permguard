// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Roles (`req1-iam-community.md` Roles): named sets of operations, built in and fixed in
//! Community; the scopes of the rights table, `<roles>@<selector>`; and their resolution into the
//! token's elements, one per selector, with no role in them.
//!
//! A role lives in the rights table and stops at the Authority Plane: a Plane reads only the
//! operations of an element, so it checks a person, a workload and a member the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::operations::{self as op, Reach};
use super::{AuthorizationDetail, ParseError, Selector};
use crate::codes;

/// A named set of operations: what a right gives on a selector.
#[derive(Debug, PartialEq, Eq)]
pub struct Role {
    pub name: &'static str,
    pub operations: &'static [&'static str],
}

impl Role {
    /// The built-in role named `name`.
    pub fn find(name: &str) -> Option<&'static Role> {
        BUILT_IN_ROLES.iter().find(|role| role.name == name)
    }

    /// The role's class, its operations': zone when every one is a zone operation, member when
    /// every one is a member operation, platform otherwise.
    pub fn class(&self) -> Reach {
        let every = |reach| {
            self.operations
                .iter()
                .all(|operation| op::reach(operation) == Some(reach))
        };
        if every(Reach::Zone) {
            Reach::Zone
        } else if every(Reach::Member) {
            Reach::Member
        } else {
            Reach::Platform
        }
    }
}

const ZONE_MANAGER: &[&str] = &[op::ZONES_WRITE, op::TENANTS_FENCE, op::CATALOG_READ];
const MEMBERSHIP_MANAGER: &[&str] = &[op::MEMBERS_GRANT, op::MEMBERS_APPROVE, op::MEMBERS_REVOKE];
const AUTHORITY_ADMIN: &[&str] = &[
    op::RIGHTS_READ,
    op::RIGHTS_WRITE,
    op::ATTESTATIONS_READ,
    op::ATTESTATIONS_WRITE,
    op::ACCOUNTS_READ,
    op::ACCOUNTS_WRITE,
    op::TOKENS_READ,
    op::TOKENS_REVOKE,
];
const INVENTORY_READER: &[&str] = &[op::INVENTORY_READ];
const OPERATOR: &[&str] = &[
    op::LIFECYCLE_READ,
    op::CONFIG_READ,
    op::KEYS_READ,
    op::KEYS_ADMIN,
    op::IDENTITY_READ,
    op::IDENTITY_ADMIN,
    op::MEMBERSHIP_READ,
    op::MEMBERSHIP_ADMIN,
    op::STREAMS_READ,
    op::AUDIT_READ,
    op::BACKUP_READ,
    op::BACKUP_MANAGE,
    op::GC_MANAGE,
];

/// Community's roles, built in and never changed: no API writes one.
pub const BUILT_IN_ROLES: &[Role] = &[
    Role {
        name: "ledger-reader",
        operations: &[op::CATALOG_READ],
    },
    Role {
        name: "ledger-pusher",
        operations: &[op::CATALOG_READ, op::POLICY_PUSH],
    },
    Role {
        name: "ledger-manager",
        operations: &[op::CATALOG_READ, op::CATALOG_WRITE],
    },
    Role {
        name: "evidence-reader",
        operations: &[op::EVIDENCE_READ],
    },
    Role {
        name: "evaluator",
        operations: &[op::DECISION_EVALUATE],
    },
    Role {
        name: "event-producer",
        operations: &[op::EVENT_SUBMIT],
    },
    Role {
        name: "auditor",
        operations: &[op::AUDIT_READ],
    },
    Role {
        name: "data-plane-member",
        operations: &[
            op::MEMBERS_JOIN,
            op::POLICY_MIRROR,
            op::EVENTS_IMPORT,
            op::ZONE_SECRETS,
            op::DECISIONS_SHIP,
            op::EVENTS_SHIP,
        ],
    },
    Role {
        name: "audit-member",
        operations: &[op::MEMBERS_JOIN, op::AUDIT_SHIP],
    },
    Role {
        name: "host-member",
        operations: &[
            op::HOSTS_ENROLL,
            op::MEMBERS_JOIN,
            op::AUDIT_SHIP,
            op::INVENTORY_REPORT,
        ],
    },
    Role {
        name: "key-reporter",
        operations: &[op::KEYS_REPORT],
    },
    Role {
        name: "zone-manager",
        operations: ZONE_MANAGER,
    },
    Role {
        name: "membership-manager",
        operations: MEMBERSHIP_MANAGER,
    },
    Role {
        name: "authority-admin",
        operations: AUTHORITY_ADMIN,
    },
    Role {
        name: "inventory-reader",
        operations: INVENTORY_READER,
    },
    Role {
        name: "operator",
        operations: OPERATOR,
    },
    // Every operation of `zone-manager`, `membership-manager`, `authority-admin`,
    // `inventory-reader` and `operator`: the built-in `admin` entry's.
    Role {
        name: "platform-admin",
        operations: &[
            op::ZONES_WRITE,
            op::TENANTS_FENCE,
            op::CATALOG_READ,
            op::MEMBERS_GRANT,
            op::MEMBERS_APPROVE,
            op::MEMBERS_REVOKE,
            op::RIGHTS_READ,
            op::RIGHTS_WRITE,
            op::ATTESTATIONS_READ,
            op::ATTESTATIONS_WRITE,
            op::ACCOUNTS_READ,
            op::ACCOUNTS_WRITE,
            op::TOKENS_READ,
            op::TOKENS_REVOKE,
            op::INVENTORY_READ,
            op::LIFECYCLE_READ,
            op::CONFIG_READ,
            op::KEYS_READ,
            op::KEYS_ADMIN,
            op::IDENTITY_READ,
            op::IDENTITY_ADMIN,
            op::MEMBERSHIP_READ,
            op::MEMBERSHIP_ADMIN,
            op::STREAMS_READ,
            op::AUDIT_READ,
            op::BACKUP_READ,
            op::BACKUP_MANAGE,
            op::GC_MANAGE,
        ],
    },
];

/// What a scope gives on its selector: a built-in role, or a registered operation standing for a
/// role that holds only it. A role's name never holds a `.` and an operation's always does, so the
/// two never clash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grantable {
    Role(&'static Role),
    Operation(&'static str),
}

impl Grantable {
    /// The role or the operation named `name`; `None` for a name Community does not define.
    pub fn find(name: &str) -> Option<Self> {
        if name.contains('.') {
            op::ALL
                .iter()
                .find(|operation| **operation == name)
                .map(|operation| Self::Operation(operation))
        } else {
            Role::find(name).map(Self::Role)
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Role(role) => role.name,
            Self::Operation(operation) => operation,
        }
    }

    /// The operations it gives.
    pub fn operations(self) -> impl Iterator<Item = &'static str> {
        let (role, operation) = match self {
            Self::Role(role) => (role.operations, None),
            Self::Operation(operation) => (&[][..], Some(operation)),
        };
        role.iter().copied().chain(operation)
    }
}

/// A scope of the rights table, `<roles>@<selector>`: roles and operations, comma separated, on one
/// selector. Read for the rights table only: a token carries its resolution, never a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    grants: Vec<Grantable>,
    selector: Selector,
}

impl Scope {
    /// Reads a scope in its one spelling: one `@`, at least one role or operation before it, each
    /// defined and named once, and a selector after it.
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        let refused = |reason| ScopeError {
            text: text.to_owned(),
            reason,
        };
        let (names, selector) = text.split_once('@').ok_or(refused(ScopeReason::Form))?;
        let selector =
            Selector::parse(selector).map_err(|error| refused(ScopeReason::Selector(error)))?;
        let mut grants: Vec<Grantable> = Vec::new();
        for name in names.split(',') {
            if name.is_empty() {
                return Err(refused(ScopeReason::Form));
            }
            let grant = Grantable::find(name)
                .ok_or_else(|| refused(ScopeReason::Unknown(name.to_owned())))?;
            if grants.contains(&grant) {
                return Err(refused(ScopeReason::Form));
            }
            grants.push(grant);
        }
        Ok(Self { grants, selector })
    }

    /// The roles and operations it gives, as written.
    pub fn grants(&self) -> &[Grantable] {
        &self.grants
    }

    pub fn selector(&self) -> &Selector {
        &self.selector
    }

    /// The operations it gives on its selector: the union of its roles' and operations'.
    pub fn operations(&self) -> BTreeSet<&'static str> {
        self.grants
            .iter()
            .flat_map(|grant| grant.operations())
            .collect()
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.grants.iter().map(|grant| grant.name()).collect();
        write!(f, "{}@{}", names.join(","), self.selector)
    }
}

/// Why a scope did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeReason {
    /// Not `<roles>@<selector>`: no `@`, an empty name, or one named twice.
    Form,
    /// A role or an operation the Authority Plane does not define.
    Unknown(String),
    /// The selector does not read.
    Selector(ParseError),
}

/// A text refused as a scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeError {
    text: String,
    reason: ScopeReason,
}

impl ScopeError {
    pub fn reason(&self) -> &ScopeReason {
        &self.reason
    }

    /// The stable code of the refusal: `role_unknown` for a role or an operation not defined,
    /// `invalid_selector` for a selector that does not read, `invalid_argument` for the form.
    pub fn code(&self) -> &'static str {
        match &self.reason {
            ScopeReason::Form => codes::common::INVALID_ARGUMENT,
            ScopeReason::Unknown(_) => codes::iam::ROLE_UNKNOWN,
            ScopeReason::Selector(error) => error.code(),
        }
    }
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reason {
            ScopeReason::Form => write!(
                f,
                "`{}` is not a scope: `<roles>@<selector>`, the roles comma separated, each named once",
                self.text
            ),
            ScopeReason::Unknown(name) => write!(
                f,
                "`{name}` in `{}` is neither a built-in role nor a registered operation",
                self.text
            ),
            ScopeReason::Selector(error) => write!(f, "in the scope `{}`: {error}", self.text),
        }
    }
}

impl std::error::Error for ScopeError {}

/// The elements `scopes` give, one per selector (Rights, Effective details): each role resolved
/// into its operations, two scopes on one selector one element with the union of their
/// operations, two selectors two elements, never merged. `keep` narrows each (selector, operation)
/// as the token asks it, the role policy, the destination and the request; an element left with no
/// operation is not given. Deriving only narrows: no element holds a selector no scope named.
pub fn resolve<'a>(
    scopes: impl IntoIterator<Item = &'a Scope>,
    keep: impl Fn(&Selector, &str) -> bool,
) -> Vec<AuthorizationDetail> {
    let mut elements: BTreeMap<String, AuthorizationDetail> = BTreeMap::new();
    for scope in scopes {
        let actions: BTreeSet<String> = scope
            .operations()
            .into_iter()
            .filter(|operation| keep(&scope.selector, operation))
            .map(str::to_owned)
            .collect();
        if actions.is_empty() {
            continue;
        }
        elements
            .entry(scope.selector.to_string())
            .or_insert_with(|| AuthorizationDetail {
                selector: scope.selector.clone(),
                actions: BTreeSet::new(),
            })
            .actions
            .extend(actions);
    }
    elements.into_values().collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn scope(text: &str) -> Scope {
        Scope::parse(text).expect("a scope")
    }

    /// The table of Roles, whole: each role's exact operations, spelt as the specification writes
    /// them, every one registered, and its class.
    #[test]
    fn the_built_in_roles_are_the_table_of_roles() {
        const ZONE_MANAGER: &[&str] = &["zones.write", "tenants.fence", "catalog.read"];
        const MEMBERSHIP_MANAGER: &[&str] = &["members.grant", "members.approve", "members.revoke"];
        const AUTHORITY_ADMIN: &[&str] = &[
            "rights.read",
            "rights.write",
            "attestations.read",
            "attestations.write",
            "accounts.read",
            "accounts.write",
            "tokens.read",
            "tokens.revoke",
        ];
        const INVENTORY_READER: &[&str] = &["inventory.read"];
        const OPERATOR: &[&str] = &[
            "lifecycle.read",
            "config.read",
            "keys.read",
            "keys.admin",
            "identity.read",
            "identity.admin",
            "membership.read",
            "membership.admin",
            "streams.read",
            "audit.read",
            "backup.read",
            "backup.manage",
            "gc.manage",
        ];
        let platform_admin: Vec<&str> = [
            ZONE_MANAGER,
            MEMBERSHIP_MANAGER,
            AUTHORITY_ADMIN,
            INVENTORY_READER,
            OPERATOR,
        ]
        .concat();
        let table: [(&str, &[&str], Reach); 17] = [
            ("ledger-reader", &["catalog.read"], Reach::Zone),
            (
                "ledger-pusher",
                &["catalog.read", "policy.push"],
                Reach::Zone,
            ),
            (
                "ledger-manager",
                &["catalog.read", "catalog.write"],
                Reach::Zone,
            ),
            ("evidence-reader", &["evidence.read"], Reach::Zone),
            ("evaluator", &["decision.evaluate"], Reach::Zone),
            ("event-producer", &["event.submit"], Reach::Zone),
            ("auditor", &["audit.read"], Reach::Zone),
            (
                "data-plane-member",
                &[
                    "members.join",
                    "policy.mirror",
                    "events.import",
                    "zone.secrets",
                    "decisions.ship",
                    "events.ship",
                ],
                Reach::Member,
            ),
            (
                "audit-member",
                &["members.join", "audit.ship"],
                Reach::Member,
            ),
            (
                "host-member",
                &[
                    "hosts.enroll",
                    "members.join",
                    "audit.ship",
                    "inventory.report",
                ],
                Reach::Member,
            ),
            ("key-reporter", &["keys.report"], Reach::Member),
            ("zone-manager", ZONE_MANAGER, Reach::Platform),
            ("membership-manager", MEMBERSHIP_MANAGER, Reach::Platform),
            ("authority-admin", AUTHORITY_ADMIN, Reach::Platform),
            ("inventory-reader", INVENTORY_READER, Reach::Platform),
            ("operator", OPERATOR, Reach::Platform),
            ("platform-admin", &platform_admin, Reach::Platform),
        ];
        for (name, operations, class) in table {
            let role = Role::find(name).expect(name);
            let held: BTreeSet<&str> = role.operations.iter().copied().collect();
            let specified: BTreeSet<&str> = operations.iter().copied().collect();
            assert_eq!(held, specified, "{name}: its operations are the table's");
            assert_eq!(
                role.operations.len(),
                operations.len(),
                "{name}: no operation twice"
            );
            assert_eq!(role.class(), class, "{name}");
            assert!(!role.name.contains('.'), "{name}");
            for operation in role.operations {
                assert!(op::is_registered(operation), "{name}: {operation}");
            }
        }
        let names: BTreeSet<&str> = BUILT_IN_ROLES.iter().map(|role| role.name).collect();
        let specified: BTreeSet<&str> = table.iter().map(|(name, _, _)| *name).collect();
        assert_eq!(
            names, specified,
            "the built-in roles are the table's, and no other"
        );
        assert_eq!(BUILT_IN_ROLES.len(), 17);
    }

    /// One form: roles comma separated, an operation standing for itself, then a selector.
    #[test]
    fn a_scope_reads_roles_and_operations_on_one_selector() {
        let given =
            scope("ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*");
        assert_eq!(
            given.to_string(),
            "ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*"
        );
        assert_eq!(
            given.operations(),
            BTreeSet::from([op::CATALOG_READ, op::CATALOG_WRITE, op::POLICY_PUSH]),
            "roles add up"
        );
        let alone = scope("hosts.enroll@plane/control/*");
        assert_eq!(alone.grants(), &[Grantable::Operation(op::HOSTS_ENROLL)]);
        assert_eq!(alone.operations(), BTreeSet::from([op::HOSTS_ENROLL]));
        for (text, code) in [
            ("ledger-reader", codes::common::INVALID_ARGUMENT),
            ("@plane/control/*", codes::common::INVALID_ARGUMENT),
            (
                "ledger-reader,@plane/control/*",
                codes::common::INVALID_ARGUMENT,
            ),
            (
                "ledger-reader,ledger-reader@plane/control/*",
                codes::common::INVALID_ARGUMENT,
            ),
            ("ledger-writer@plane/control/*", codes::iam::ROLE_UNKNOWN),
            ("catalog.delete@plane/control/*", codes::iam::ROLE_UNKNOWN),
            (
                "ledger-reader@plane/control/zone/z/*",
                codes::host::INVALID_SELECTOR,
            ),
            (
                "ledger-reader@plane/control/tenant/application/profile/*",
                codes::host::INVALID_SELECTOR,
            ),
        ] {
            assert_eq!(Scope::parse(text).expect_err(text).code(), code, "{text}");
        }
    }

    /// Effective details: one element per selector, the union of its operations, never a role, and
    /// `keep` only narrows.
    #[test]
    fn resolving_gives_one_element_per_selector_and_no_role() {
        let scopes = [
            scope("ledger-manager@plane/control/tenant/application/profile/native/*"),
            scope("ledger-pusher@plane/control/tenant/application/profile/native/*"),
            scope("auditor@plane/audit/tenant/application/*"),
        ];
        let elements = resolve(&scopes, |_, _| true);
        assert_eq!(elements.len(), 2, "two selectors, two elements");
        let native = elements
            .iter()
            .find(|element| element.selector.to_string().contains("profile/native"))
            .expect("the native element");
        assert_eq!(
            native.actions,
            BTreeSet::from(
                [op::CATALOG_READ, op::CATALOG_WRITE, op::POLICY_PUSH].map(str::to_owned)
            )
        );
        assert!(elements.iter().all(|element| {
            element
                .actions
                .iter()
                .all(|action| op::is_registered(action) && Role::find(action).is_none())
        }));

        let narrowed = resolve(&scopes, |_, operation| operation == op::POLICY_PUSH);
        assert_eq!(
            narrowed.len(),
            1,
            "an element left with no operation is not given"
        );
        assert_eq!(
            narrowed[0].actions,
            BTreeSet::from([op::POLICY_PUSH.to_owned()])
        );
    }
}
