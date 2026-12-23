// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The permission catalogue (`req1-iam-community.md` Permissions; The contract of an Authority
//! Plane, Permission catalogue): Permguard's named sets of operations, a versioned document of the
//! contract, `contracts/permissions.json`, embedded here and read by every Authority Plane, so one
//! that is not Permguard's writes `authorization_details` from the same permissions.
//!
//! | Rule        | What it means                                                                        |
//! | ----------- | ------------------------------------------------------------------------------------ |
//! | Read-only   | built in, never changed at runtime: no API writes a permission                       |
//! | Names       | a permission's name never holds a `.`, an operation's always does: they never clash  |
//! | Class       | its operations': `zone`, `member` or `platform`                                      |
//! | Version     | `major.minor`: a minor version only adds a permission                                |
//!
//! The document is part of this crate's bytes, so it reads the same in every build: the tests read
//! it, and a build whose document did not read could not pass them.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

/// The catalogue as the contract writes it.
const DOCUMENT: &str = include_str!("../../../contracts/permissions.json");

static CATALOGUE: LazyLock<PermissionCatalogue> =
    LazyLock::new(|| match PermissionCatalogue::read(DOCUMENT) {
        Ok(catalogue) => catalogue,
        // The bytes are fixed when the crate is built, and its tests read them: unreachable in a
        // build that passed them, and never a catalogue read in part.
        Err(error) => panic!("the embedded permission catalogue does not read: {error}"),
    });

/// The permission catalogue of this build.
pub fn catalogue() -> &'static PermissionCatalogue {
    &CATALOGUE
}

/// The catalogue: its version and every permission, in its order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionCatalogue {
    /// `major.minor`.
    pub version: String,
    pub permissions: Vec<Permission>,
}

/// A named set of operations: what an assignment gives on its selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    pub name: String,
    pub class: Class,
    pub operations: Vec<String>,
    /// What it is for.
    pub description: String,
}

/// A permission's class, its operations': zone when every one is a zone operation, member when
/// every one acts through an enrollment, a registration or a membership, platform otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Zone,
    Member,
    Platform,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zone => "zone",
            Self::Member => "member",
            Self::Platform => "platform",
        }
    }
}

impl PermissionCatalogue {
    /// Reads a catalogue: its version `major.minor`, and each permission named once, without a
    /// `.`, with one operation or more, each holding a `.` and listed once.
    pub fn read(text: &str) -> Result<Self, CatalogueError> {
        let catalogue: Self =
            serde_json::from_str(text).map_err(|error| CatalogueError::Form(error.to_string()))?;
        let version_read = catalogue
            .version
            .split_once('.')
            .is_some_and(|(major, minor)| {
                [major, minor]
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            });
        if !version_read {
            return Err(CatalogueError::Version(catalogue.version));
        }
        let mut names = BTreeSet::new();
        for permission in &catalogue.permissions {
            if permission.name.is_empty()
                || permission.name.contains('.')
                || !names.insert(permission.name.as_str())
            {
                return Err(CatalogueError::Name(permission.name.clone()));
            }
            let mut operations = BTreeSet::new();
            if permission.operations.is_empty()
                || !permission.operations.iter().all(|operation| {
                    operation.contains('.') && operations.insert(operation.as_str())
                })
            {
                return Err(CatalogueError::Operations(permission.name.clone()));
            }
        }
        Ok(catalogue)
    }

    /// The permission named `name`.
    pub fn find(&self, name: &str) -> Option<&Permission> {
        self.permissions
            .iter()
            .find(|permission| permission.name == name)
    }
}

/// Why a catalogue does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueError {
    /// Not the catalogue's JSON.
    Form(String),
    /// A version that is not `major.minor`.
    Version(String),
    /// A permission's name empty, holding a `.`, or named twice.
    Name(String),
    /// A permission with no operation, an operation without a `.`, or one listed twice.
    Operations(String),
}

impl fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form(detail) => {
                write!(f, "the catalogue is not a permission catalogue: {detail}")
            }
            Self::Version(version) => {
                write!(
                    f,
                    "the catalogue's version `{version}` is not `major.minor`"
                )
            }
            Self::Name(name) => write!(
                f,
                "the permission `{name}` is named empty, with a `.`, or twice"
            ),
            Self::Operations(name) => write!(
                f,
                "the permission `{name}` lists no operation, one without a `.`, or one twice"
            ),
        }
    }
}

impl std::error::Error for CatalogueError {}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn the_embedded_catalogue_reads_and_round_trips_unchanged() {
        let read = PermissionCatalogue::read(DOCUMENT).expect("the embedded catalogue reads");
        assert_eq!(&read, catalogue());
        let written = serde_json::to_value(&read).expect("written");
        let committed: serde_json::Value =
            serde_json::from_str(DOCUMENT).expect("the document is JSON");
        assert_eq!(written, committed, "the document round-trips unchanged");
        assert_eq!(
            PermissionCatalogue::read(&written.to_string()).expect("read again"),
            read
        );
    }

    #[test]
    fn the_catalogue_holds_todays_permissions_in_their_order() {
        let names: Vec<&str> = catalogue()
            .permissions
            .iter()
            .map(|permission| permission.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "ledger-reader",
                "ledger-pusher",
                "ledger-manager",
                "evidence-reader",
                "evaluator",
                "event-producer",
                "auditor",
                "data-plane-member",
                "audit-member",
                "host-member",
                "key-reporter",
                "zone-manager",
                "membership-manager",
                "authority-admin",
                "inventory-reader",
                "operator",
                "platform-admin",
            ]
        );
        assert_eq!(catalogue().version, "1.0");
        let evaluator = catalogue().find("evaluator").expect("evaluator");
        assert_eq!(evaluator.operations, ["decision.evaluate"]);
        assert_eq!(evaluator.class, Class::Zone);
        assert!(catalogue().find("decision.evaluate").is_none());
    }

    #[test]
    fn the_catalogue_reads_the_same_with_windows_line_endings() {
        let crlf = DOCUMENT.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_eq!(
            PermissionCatalogue::read(&crlf).expect("read with CRLF"),
            *catalogue()
        );
    }

    #[test]
    fn a_catalogue_that_breaks_a_rule_is_refused_naming_it() {
        let refused = |document: serde_json::Value| {
            PermissionCatalogue::read(&document.to_string())
                .expect_err("refused")
                .to_string()
        };
        let one = |name: &str, operations: serde_json::Value| {
            serde_json::json!({
                "version": "1.0",
                "permissions": [
                    { "name": name, "class": "zone", "operations": operations, "description": "x" }
                ],
            })
        };
        assert_eq!(
            refused(serde_json::json!({ "version": "1", "permissions": [] })),
            "the catalogue's version `1` is not `major.minor`"
        );
        assert_eq!(
            refused(one("catalog.read", serde_json::json!(["catalog.read"]))),
            "the permission `catalog.read` is named empty, with a `.`, or twice"
        );
        assert_eq!(
            refused(one("reader", serde_json::json!([]))),
            "the permission `reader` lists no operation, one without a `.`, or one twice"
        );
        assert_eq!(
            refused(one(
                "reader",
                serde_json::json!(["catalog.read", "catalog.read"])
            )),
            "the permission `reader` lists no operation, one without a `.`, or one twice"
        );
        let mut twice = one("reader", serde_json::json!(["catalog.read"]));
        let first = twice["permissions"][0].clone();
        twice["permissions"]
            .as_array_mut()
            .expect("permissions")
            .push(first);
        assert_eq!(
            refused(twice),
            "the permission `reader` is named empty, with a `.`, or twice"
        );
        let mut unknown = one("reader", serde_json::json!(["catalog.read"]));
        unknown["permissions"][0]["plane"] = serde_json::json!("control");
        assert!(refused(unknown).contains("unknown field `plane`"));
    }
}
