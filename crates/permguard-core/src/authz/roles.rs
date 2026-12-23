// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Roles (`req1-iam-community.md` Permissions): named sets of operations, the permissions of the
//! contract's catalogue, built in and fixed in Community; the scopes of the rights table,
//! `<roles>@<selector>`; and their resolution into the token's elements, one per selector, with no
//! role in them. The catalogue is read from `permguard-authority-contract`, and held nowhere else.
//!
//! A role lives in the rights table and stops at the Authority Plane: a Plane reads only the
//! operations of an element, so it checks a person, a workload and a member the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use permguard_authority_contract::permissions::{Permission, catalogue};

use super::operations as op;
use super::{AuthorizationDetail, ParseError, Selector};
use crate::codes;

/// What a scope gives on its selector: a built-in role, or a registered operation standing for a
/// role that holds only it. A role's name never holds a `.` and an operation's always does, so the
/// two never clash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grantable {
    Role(&'static Permission),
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
            catalogue().find(name).map(Self::Role)
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Role(role) => &role.name,
            Self::Operation(operation) => operation,
        }
    }

    /// The operations it gives.
    pub fn operations(self) -> impl Iterator<Item = &'static str> {
        let (role, operation) = match self {
            Self::Role(role) => (&role.operations[..], None),
            Self::Operation(operation) => (&[][..], Some(operation)),
        };
        role.iter().map(String::as_str).chain(operation)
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

    /// The stable code of the refusal: `permission_unknown` for a role or an operation not defined,
    /// `invalid_selector` for a selector that does not read, `invalid_argument` for the form.
    pub fn code(&self) -> &'static str {
        match &self.reason {
            ScopeReason::Form => codes::common::INVALID_ARGUMENT,
            ScopeReason::Unknown(_) => codes::iam::PERMISSION_UNKNOWN,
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
    use crate::authz::operations::Reach;

    fn scope(text: &str) -> Scope {
        Scope::parse(text).expect("a scope")
    }

    /// The table of Permissions, whole, as the contract's catalogue holds it: each role's exact
    /// operations, every one registered, and its class, the one its operations give.
    #[test]
    fn the_built_in_roles_are_the_table_of_roles() {
        const ZONE_MANAGER: &[&str] = &["zones.write", "tenants.fence", "catalog.read"];
        const MEMBERSHIP_MANAGER: &[&str] = &["members.grant", "members.approve", "members.revoke"];
        const AUTHORITY_ADMIN: &[&str] = &[
            "identities.read",
            "identities.write",
            "identity-sources.read",
            "identity-sources.write",
            "permissions.read",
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
            let role = catalogue().find(name).expect(name);
            let held: BTreeSet<&str> = role.operations.iter().map(String::as_str).collect();
            let specified: BTreeSet<&str> = operations.iter().copied().collect();
            assert_eq!(held, specified, "{name}: its operations are the table's");
            assert_eq!(
                role.operations.len(),
                operations.len(),
                "{name}: no operation twice"
            );
            assert_eq!(role.class.as_str(), class.as_str(), "{name}");
            assert_eq!(
                role.class.as_str(),
                class_of(&role.operations).as_str(),
                "{name}: its class is its operations'"
            );
            assert!(!role.name.contains('.'), "{name}");
            for operation in &role.operations {
                assert!(op::is_registered(operation), "{name}: {operation}");
            }
        }
        let names: BTreeSet<&str> = catalogue()
            .permissions
            .iter()
            .map(|role| role.name.as_str())
            .collect();
        let specified: BTreeSet<&str> = table.iter().map(|(name, _, _)| *name).collect();
        assert_eq!(
            names, specified,
            "the built-in roles are the table's, and no other"
        );
        assert_eq!(catalogue().permissions.len(), 17);
    }

    /// A role's class, its operations': zone when every one is a zone operation, member when every
    /// one is a member operation, platform otherwise.
    fn class_of(operations: &[String]) -> Reach {
        let every = |reach| {
            operations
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
            (
                "ledger-writer@plane/control/*",
                codes::iam::PERMISSION_UNKNOWN,
            ),
            (
                "catalog.delete@plane/control/*",
                codes::iam::PERMISSION_UNKNOWN,
            ),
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
                .all(|action| op::is_registered(action) && catalogue().find(action).is_none())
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
