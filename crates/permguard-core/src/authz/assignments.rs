// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Assignments (`req1-iam-community.md` Permissions, Identities and permissions): a permission of
//! a catalogue, or a registered operation standing for itself, given on one selector,
//! `<permission>@<selector>`; and their resolution into the token's elements, one per selector,
//! with no permission in them. An assignment is read against the permissions of the catalogue the
//! Authority Plane serves, the contract's or one its backend adds to, never a copy held here.
//!
//! A permission stops at the Authority Plane: a Plane reads only the operations of an element, so
//! it checks a person, a workload and a member the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use permguard_authority_contract::permissions::Permission;

use super::operations as op;
use super::{AuthorizationDetail, ParseError, Selector};
use crate::codes;

/// What an assignment gives: a permission of the catalogue, or a registered operation standing for
/// a permission that holds only it. A permission's name never holds a `.` and an operation's
/// always does, so the two never clash.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Given {
    Permission(Permission),
    Operation(&'static str),
}

impl Given {
    /// The permission of `permissions` or the operation named `name`; `None` for a name neither
    /// defines.
    fn find(name: &str, permissions: &[Permission]) -> Option<Self> {
        if name.contains('.') {
            op::ALL
                .iter()
                .find(|operation| **operation == name)
                .map(|operation| Self::Operation(operation))
        } else {
            permissions
                .iter()
                .find(|permission| permission.name == name)
                .cloned()
                .map(Self::Permission)
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Permission(permission) => &permission.name,
            Self::Operation(operation) => operation,
        }
    }

    fn operations(&self) -> impl Iterator<Item = &str> {
        let (permission, operation) = match self {
            Self::Permission(permission) => (&permission.operations[..], None),
            Self::Operation(operation) => (&[][..], Some(*operation)),
        };
        permission.iter().map(String::as_str).chain(operation)
    }
}

/// One assignment, `<permission>@<selector>`: one permission of the catalogue, or one operation
/// standing for itself, on one selector. Several permissions on one selector are several
/// assignments; a token carries their resolution, never a permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    given: Given,
    selector: Selector,
}

impl Assignment {
    /// Reads an assignment in its one spelling: one `@`, one permission of `permissions` or one
    /// registered operation before it, and a selector after it.
    pub fn parse(text: &str, permissions: &[Permission]) -> Result<Self, AssignmentError> {
        let refused = |reason| AssignmentError {
            text: text.to_owned(),
            reason,
        };
        let (name, selector) = text
            .split_once('@')
            .ok_or(refused(AssignmentReason::Form))?;
        if name.is_empty() || name.contains(',') {
            return Err(refused(AssignmentReason::Form));
        }
        let selector = Selector::parse(selector)
            .map_err(|error| refused(AssignmentReason::Selector(error)))?;
        let given = Given::find(name, permissions)
            .ok_or_else(|| refused(AssignmentReason::Unknown(name.to_owned())))?;
        Ok(Self { given, selector })
    }

    /// The permission it gives, or the operation that stands for itself.
    pub fn permission(&self) -> &str {
        self.given.name()
    }

    /// Whether it gives an operation standing for itself rather than a permission.
    pub fn is_operation(&self) -> bool {
        matches!(self.given, Given::Operation(_))
    }

    pub fn selector(&self) -> &Selector {
        &self.selector
    }

    /// The operations it gives on its selector.
    pub fn operations(&self) -> BTreeSet<&str> {
        self.given.operations().collect()
    }
}

impl fmt::Display for Assignment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.given.name(), self.selector)
    }
}

/// Why an assignment did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignmentReason {
    /// Not `<permission>@<selector>`: no `@`, no permission, or several.
    Form,
    /// A permission or an operation the Authority Plane does not define.
    Unknown(String),
    /// The selector does not read.
    Selector(ParseError),
}

/// A text refused as an assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignmentError {
    text: String,
    reason: AssignmentReason,
}

impl AssignmentError {
    pub fn reason(&self) -> &AssignmentReason {
        &self.reason
    }

    /// The stable code of the refusal: `permission_unknown` for a permission or an operation not
    /// defined, `invalid_selector` for a selector that does not read, `invalid_argument` for the
    /// form.
    pub fn code(&self) -> &'static str {
        match &self.reason {
            AssignmentReason::Form => codes::common::INVALID_ARGUMENT,
            AssignmentReason::Unknown(_) => codes::iam::PERMISSION_UNKNOWN,
            AssignmentReason::Selector(error) => error.code(),
        }
    }
}

impl fmt::Display for AssignmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reason {
            AssignmentReason::Form => write!(
                f,
                "`{}` is not an assignment: `<permission>@<selector>`, one permission each",
                self.text
            ),
            AssignmentReason::Unknown(name) => write!(
                f,
                "`{name}` in `{}` is neither a permission of the catalogue nor a registered \
                 operation",
                self.text
            ),
            AssignmentReason::Selector(error) => {
                write!(f, "in the assignment `{}`: {error}", self.text)
            }
        }
    }
}

impl std::error::Error for AssignmentError {}

/// The elements `assignments` give, one per selector (Identities and permissions, Effective
/// details): each permission resolved into its operations, two assignments on one selector one
/// element with the union of their operations, two selectors two elements, never merged. `keep`
/// narrows each (selector, operation) as the token asks it, the permission policy, the destination
/// and the request; an element left with no operation is not given. Deriving only narrows: no
/// element holds a selector no assignment named.
pub fn resolve<'a>(
    assignments: impl IntoIterator<Item = &'a Assignment>,
    keep: impl Fn(&Selector, &str) -> bool,
) -> Vec<AuthorizationDetail> {
    let mut elements: BTreeMap<String, AuthorizationDetail> = BTreeMap::new();
    for assignment in assignments {
        let actions: BTreeSet<String> = assignment
            .operations()
            .into_iter()
            .filter(|operation| keep(&assignment.selector, operation))
            .map(str::to_owned)
            .collect();
        if actions.is_empty() {
            continue;
        }
        elements
            .entry(assignment.selector.to_string())
            .or_insert_with(|| AuthorizationDetail {
                selector: assignment.selector.clone(),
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

    use permguard_authority_contract::permissions::{Class, catalog};

    use super::*;
    use crate::authz::operations::Reach;

    fn assignment(text: &str) -> Assignment {
        Assignment::parse(text, &catalog().permissions).expect("an assignment")
    }

    /// The table of Permissions, whole, as the contract's catalogue holds it: each permission's
    /// exact operations, every one registered, and its class, the one its operations give.
    #[test]
    fn the_catalogue_is_the_table_of_permissions() {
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
            let permission = catalog().find(name).expect(name);
            let held: BTreeSet<&str> = permission.operations.iter().map(String::as_str).collect();
            let specified: BTreeSet<&str> = operations.iter().copied().collect();
            assert_eq!(held, specified, "{name}: its operations are the table's");
            assert_eq!(
                permission.operations.len(),
                operations.len(),
                "{name}: no operation twice"
            );
            assert_eq!(permission.class.as_str(), class.as_str(), "{name}");
            assert_eq!(
                permission.class.as_str(),
                class_of(&permission.operations).as_str(),
                "{name}: its class is its operations'"
            );
            assert!(!permission.name.contains('.'), "{name}");
            for operation in &permission.operations {
                assert!(op::is_registered(operation), "{name}: {operation}");
            }
        }
        let names: BTreeSet<&str> = catalog()
            .permissions
            .iter()
            .map(|permission| permission.name.as_str())
            .collect();
        let specified: BTreeSet<&str> = table.iter().map(|(name, _, _)| *name).collect();
        assert_eq!(
            names, specified,
            "the catalogue is the table's, and no other"
        );
        assert_eq!(catalog().permissions.len(), 17);
    }

    /// A permission's class, its operations': zone when every one is a zone operation, member when every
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

    /// One form: one permission or one operation standing for itself, then a selector; several
    /// permissions on one selector are several assignments.
    #[test]
    fn an_assignment_reads_one_permission_on_one_selector() {
        let given = assignment("ledger-manager@plane/control/tenant/application/profile/native/*");
        assert_eq!(
            given.to_string(),
            "ledger-manager@plane/control/tenant/application/profile/native/*"
        );
        assert_eq!(given.permission(), "ledger-manager");
        assert!(!given.is_operation());
        assert_eq!(
            given.operations(),
            BTreeSet::from([op::CATALOG_READ, op::CATALOG_WRITE])
        );
        let alone = assignment("hosts.enroll@plane/control/*");
        assert_eq!(alone.permission(), op::HOSTS_ENROLL);
        assert!(alone.is_operation());
        assert_eq!(alone.operations(), BTreeSet::from([op::HOSTS_ENROLL]));
        for (text, code) in [
            ("ledger-reader", codes::common::INVALID_ARGUMENT),
            ("@plane/control/*", codes::common::INVALID_ARGUMENT),
            (
                "ledger-manager,ledger-pusher@plane/control/*",
                codes::common::INVALID_ARGUMENT,
            ),
            (
                "ledger-reader,@plane/control/*",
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
                "authority.whoami@plane/authority",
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
            assert_eq!(
                Assignment::parse(text, &catalog().permissions)
                    .expect_err(text)
                    .code(),
                code,
                "{text}"
            );
        }
        let refused = Assignment::parse(
            "ledger-manager,ledger-pusher@plane/control/*",
            &catalog().permissions,
        )
        .expect_err("a list");
        assert_eq!(refused.reason(), &AssignmentReason::Form);
        assert!(refused.to_string().contains("one permission each"));
    }

    /// An assignment reads against the catalogue it is given, never the contract's alone: a
    /// permission a backend's catalogue adds resolves into its operations, and one the catalogue
    /// given lacks is unknown.
    #[test]
    fn an_assignment_reads_against_the_catalogue_it_is_given() {
        let mut permissions = catalog().permissions.clone();
        permissions.push(Permission {
            name: "ledger-auditor".to_owned(),
            class: Class::Zone,
            operations: vec![op::CATALOG_READ.to_owned(), op::AUDIT_READ.to_owned()],
            description: "Reads a ledger and its audit.".to_owned(),
        });
        let added = Assignment::parse("ledger-auditor@plane/control/*", &permissions)
            .expect("a permission the catalogue adds");
        assert_eq!(
            added.operations(),
            BTreeSet::from([op::CATALOG_READ, op::AUDIT_READ])
        );
        assert_eq!(
            Assignment::parse("ledger-auditor@plane/control/*", &catalog().permissions)
                .expect_err("not the contract's")
                .code(),
            codes::iam::PERMISSION_UNKNOWN
        );
        assert_eq!(
            Assignment::parse("evaluator@plane/data/*", &[])
                .expect_err("not in the catalogue given")
                .code(),
            codes::iam::PERMISSION_UNKNOWN
        );
        let operation =
            Assignment::parse("hosts.enroll@plane/control/*", &[]).expect("an operation");
        assert_eq!(operation.operations(), BTreeSet::from([op::HOSTS_ENROLL]));
    }

    /// Effective details: one element per selector, the union of its operations, never a
    /// permission, and `keep` only narrows.
    #[test]
    fn resolving_gives_one_element_per_selector_and_no_permission() {
        let assignments = [
            assignment("ledger-manager@plane/control/tenant/application/profile/native/*"),
            assignment("ledger-pusher@plane/control/tenant/application/profile/native/*"),
            assignment("auditor@plane/audit/tenant/application/*"),
        ];
        let elements = resolve(&assignments, |_, _| true);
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
                .all(|action| op::is_registered(action) && catalog().find(action).is_none())
        }));

        let narrowed = resolve(&assignments, |_, operation| operation == op::POLICY_PUSH);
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
