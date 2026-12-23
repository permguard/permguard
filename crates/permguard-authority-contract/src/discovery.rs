// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's discovery document, `GET /.well-known/server-configuration`
//! (`req1-iam-community.md` The contract of an Authority Plane): what it serves, and nothing about
//! it is read from anywhere else.
//!
//! | Member                  | What it says                                                                  |
//! | ----------------------- | ----------------------------------------------------------------------------- |
//! | `contract.version`      | the contract's version, `major.minor`: a minor only adds                      |
//! | `contract.levels`       | `runtime` always; `management` when it serves the management level            |
//! | `contract.managed_at`   | present only without `management`: the `https` link where it is managed       |
//! | `grant_types_supported` | the grants its token endpoint serves, as its metadata lists them              |
//! | `identity_source_kinds` | every kind of Identity Source it serves, with its settings' JSON Schema       |
//!
//! A reader checks the document with [`Discovery::check`] before it acts on it: a Plane, a client
//! or Permguard Admin refuses an Authority Plane of a major version it does not read, naming both,
//! and a member it does not know is ignored, as an unknown claim is.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The version of the contract this crate writes and reads.
pub const VERSION: &str = "1.0";

/// The level every Plane and client needs: discovery and metadata, `/token`, `/keys`, the status
/// lists, the published sources and the revocations. Every Authority Plane serves it.
pub const RUNTIME: &str = "runtime";

/// The level Permguard Admin and the CLI manage identities, sources and permissions with; an
/// Authority Plane may leave it out.
pub const MANAGEMENT: &str = "management";

/// The dialect of every source kind's settings schema.
pub const JSON_SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// The Authority Plane's discovery document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovery {
    /// `authority-plane`.
    pub plane: String,
    /// Its lifecycle phase: `bootstrap`, `ready`, `draining`…
    pub state: String,
    pub edition: String,
    pub issuer: String,
    pub jwks_uri: String,
    pub token_endpoint: String,
    pub status_lists_endpoint: String,
    pub authorization_server_metadata: String,
    pub grant_types_supported: Vec<String>,
    pub contract: Contract,
    pub identity_source_kinds: Vec<IdentitySourceKind>,
    pub transports: Transports,
}

/// What of the contract an Authority Plane serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    /// `major.minor`.
    pub version: String,
    /// [`RUNTIME`], and [`MANAGEMENT`] when it is served; a level a reader does not know is
    /// ignored.
    pub levels: Vec<String>,
    /// Without [`MANAGEMENT`]: the `https` link where the identities, sources and permissions are
    /// managed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_at: Option<String>,
}

/// One kind of Identity Source an Authority Plane serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceKind {
    /// `permguard`, `x509`, `spiffe`, or a kind composed in outside Permguard.
    pub kind: String,
    /// The JSON Schema (2020-12) of a source's settings of this kind: what Permguard Admin draws
    /// its form from, a kind it does not know included.
    pub settings_schema: serde_json::Value,
}

/// The transports the document's Plane answers on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transports {
    pub http: bool,
    pub grpc: bool,
}

impl Contract {
    /// The contract of an Authority Plane that serves both levels.
    pub fn managed() -> Self {
        Self {
            version: VERSION.to_owned(),
            levels: vec![RUNTIME.to_owned(), MANAGEMENT.to_owned()],
            managed_at: None,
        }
    }

    /// The contract of an Authority Plane that serves the runtime alone, managed at `link`.
    pub fn managed_at(link: impl Into<String>) -> Self {
        Self {
            version: VERSION.to_owned(),
            levels: vec![RUNTIME.to_owned()],
            managed_at: Some(link.into()),
        }
    }

    /// Whether it serves `level`.
    pub fn serves(&self, level: &str) -> bool {
        self.levels.iter().any(|served| served == level)
    }

    /// Whether this build reads it: a version of this crate's major, the runtime served, and a
    /// link to where it is managed exactly when management is not served, over `https`.
    pub fn check(&self) -> Result<(), ContractError> {
        let read = major(VERSION).unwrap_or_default();
        match major(&self.version) {
            Some(served) if served == read => {}
            Some(_) => {
                return Err(ContractError::Version {
                    served: self.version.clone(),
                });
            }
            None => {
                return Err(ContractError::VersionForm {
                    served: self.version.clone(),
                });
            }
        }
        if !self.serves(RUNTIME) {
            return Err(ContractError::NoRuntime);
        }
        match (&self.managed_at, self.serves(MANAGEMENT)) {
            (Some(_), true) => Err(ContractError::ManagedAtWithManagement),
            (None, false) => Err(ContractError::ManagedAtMissing),
            (Some(link), false) if !link.starts_with("https://") => {
                Err(ContractError::ManagedAtNotHttps)
            }
            _ => Ok(()),
        }
    }
}

/// The major of a `major.minor` version, `None` for any other text.
fn major(version: &str) -> Option<u64> {
    let (major, minor) = version.split_once('.')?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(major) || !digits(minor) {
        return None;
    }
    major.parse().ok()
}

impl Discovery {
    /// Whether this build reads the document: its contract, as [`Contract::check`] says, and its
    /// source kinds, each named once with an object schema of the 2020-12 dialect.
    pub fn check(&self) -> Result<(), ContractError> {
        self.contract.check()?;
        let mut seen: Vec<&str> = Vec::new();
        for kind in &self.identity_source_kinds {
            if kind.kind.is_empty() || seen.contains(&kind.kind.as_str()) {
                return Err(ContractError::Kind {
                    kind: kind.kind.clone(),
                });
            }
            seen.push(&kind.kind);
            if kind
                .settings_schema
                .get("$schema")
                .and_then(|value| value.as_str())
                != Some(JSON_SCHEMA_DIALECT)
                || kind
                    .settings_schema
                    .get("type")
                    .and_then(|value| value.as_str())
                    != Some("object")
            {
                return Err(ContractError::Schema {
                    kind: kind.kind.clone(),
                });
            }
        }
        Ok(())
    }

    /// The kind named `kind`, when it is served.
    pub fn identity_source_kind(&self, kind: &str) -> Option<&IdentitySourceKind> {
        self.identity_source_kinds
            .iter()
            .find(|served| served.kind == kind)
    }
}

/// Why a reader refuses an Authority Plane's discovery document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    /// A major version this build does not read.
    Version { served: String },
    /// A version that is not `major.minor`.
    VersionForm { served: String },
    /// `runtime` not among the levels.
    NoRuntime,
    /// `managed_at` beside `management`.
    ManagedAtWithManagement,
    /// No `management` and no `managed_at`.
    ManagedAtMissing,
    /// A `managed_at` that is not an `https` link.
    ManagedAtNotHttps,
    /// A source kind unnamed or named twice.
    Kind { kind: String },
    /// A source kind whose settings schema is not an object schema of the 2020-12 dialect.
    Schema { kind: String },
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version { served } => write!(
                f,
                "the Authority Plane serves contract {served}, and this build reads contract \
                 {VERSION}: a major version it does not read"
            ),
            Self::VersionForm { served } => write!(
                f,
                "the Authority Plane's contract version `{served}` is not `major.minor`; this \
                 build reads contract {VERSION}"
            ),
            Self::NoRuntime => {
                f.write_str("the Authority Plane's contract does not list `runtime`")
            }
            Self::ManagedAtWithManagement => f.write_str(
                "the Authority Plane's contract names `managed_at` beside `management`: one or the \
                 other",
            ),
            Self::ManagedAtMissing => f.write_str(
                "the Authority Plane's contract serves no `management` and names no `managed_at`",
            ),
            Self::ManagedAtNotHttps => {
                f.write_str("the Authority Plane's `managed_at` is not an `https` link")
            }
            Self::Kind { kind } => write!(
                f,
                "the Authority Plane's identity source kinds name `{kind}` empty or twice"
            ),
            Self::Schema { kind } => write!(
                f,
                "the settings schema of the identity source kind `{kind}` is not an object schema \
                 of {JSON_SCHEMA_DIALECT}"
            ),
        }
    }
}

impl std::error::Error for ContractError {}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn kind(name: &str) -> IdentitySourceKind {
        IdentitySourceKind {
            kind: name.to_owned(),
            settings_schema: serde_json::json!({
                "$schema": JSON_SCHEMA_DIALECT,
                "type": "object",
                "additionalProperties": false,
            }),
        }
    }

    fn document(contract: Contract) -> Discovery {
        Discovery {
            plane: "authority-plane".to_owned(),
            state: "ready".to_owned(),
            edition: "community".to_owned(),
            issuer: "https://ap.acme.com:8443".to_owned(),
            jwks_uri: "https://ap.acme.com:8443/authority/v1/keys".to_owned(),
            token_endpoint: "https://ap.acme.com:8443/authority/v1/token".to_owned(),
            status_lists_endpoint: "https://ap.acme.com:8443/authority/v1/status-lists".to_owned(),
            authorization_server_metadata:
                "https://ap.acme.com:8443/.well-known/oauth-authorization-server".to_owned(),
            grant_types_supported: vec![crate::token::CLIENT_CREDENTIALS.to_owned()],
            contract,
            identity_source_kinds: vec![kind("permguard"), kind("x509"), kind("spiffe")],
            transports: Transports {
                http: true,
                grpc: true,
            },
        }
    }

    #[test]
    fn the_document_round_trips_with_its_contract_and_every_kind() {
        let served = document(Contract::managed());
        let written = serde_json::to_value(&served).expect("written");
        assert_eq!(
            written["contract"],
            serde_json::json!({ "version": VERSION, "levels": [RUNTIME, MANAGEMENT] })
        );
        let kinds: Vec<&str> = written["identity_source_kinds"]
            .as_array()
            .expect("kinds")
            .iter()
            .filter_map(|kind| kind["kind"].as_str())
            .collect();
        assert_eq!(kinds, ["permguard", "x509", "spiffe"]);
        let read: Discovery = serde_json::from_value(written).expect("read");
        assert_eq!(read, served);
        assert_eq!(read.check(), Ok(()));
        assert!(read.identity_source_kind("x509").is_some());
        assert!(read.identity_source_kind("oidc").is_none());
    }

    #[test]
    fn a_member_or_a_level_a_reader_does_not_know_is_ignored() {
        let mut written = serde_json::to_value(document(Contract::managed())).expect("written");
        written["contract"]["version"] = serde_json::json!("1.7");
        written["contract"]["levels"] = serde_json::json!([RUNTIME, MANAGEMENT, "audit"]);
        written["permguard_later"] = serde_json::json!({ "anything": true });
        let read: Discovery = serde_json::from_value(written).expect("read");
        assert_eq!(read.check(), Ok(()));
    }

    #[test]
    fn without_management_the_link_where_it_is_managed_is_given() {
        let external = document(Contract::managed_at("https://iam.example.com/permguard"));
        let written = serde_json::to_value(&external).expect("written");
        assert_eq!(
            written["contract"],
            serde_json::json!({
                "version": VERSION,
                "levels": [RUNTIME],
                "managed_at": "https://iam.example.com/permguard",
            })
        );
        let read: Discovery = serde_json::from_value(written).expect("read");
        assert_eq!(read.check(), Ok(()));
        assert!(!read.contract.serves(MANAGEMENT));
    }

    #[test]
    fn a_major_version_this_build_does_not_read_is_refused_naming_both() {
        let mut contract = Contract::managed();
        contract.version = "2.0".to_owned();
        let refused = contract.check().expect_err("refused");
        assert_eq!(
            refused,
            ContractError::Version {
                served: "2.0".to_owned()
            }
        );
        assert_eq!(
            refused.to_string(),
            "the Authority Plane serves contract 2.0, and this build reads contract 1.0: a major \
             version it does not read"
        );
        for form in ["1", "1.", "v1.0", "1.0.0", ""] {
            contract.version = form.to_owned();
            assert_eq!(
                contract.check(),
                Err(ContractError::VersionForm {
                    served: form.to_owned()
                }),
                "{form}"
            );
        }
    }

    #[test]
    fn the_levels_and_the_link_must_agree() {
        let mut runtime_alone = Contract::managed_at("https://iam.example.com");
        runtime_alone.managed_at = None;
        assert_eq!(runtime_alone.check(), Err(ContractError::ManagedAtMissing));
        runtime_alone.managed_at = Some("http://iam.example.com".to_owned());
        assert_eq!(runtime_alone.check(), Err(ContractError::ManagedAtNotHttps));
        let mut both = Contract::managed();
        both.managed_at = Some("https://iam.example.com".to_owned());
        assert_eq!(both.check(), Err(ContractError::ManagedAtWithManagement));
        let mut none = Contract::managed();
        none.levels = vec![MANAGEMENT.to_owned()];
        assert_eq!(none.check(), Err(ContractError::NoRuntime));
    }

    #[test]
    fn every_kind_is_named_once_with_an_object_schema_of_the_dialect() {
        let mut twice = document(Contract::managed());
        twice.identity_source_kinds.push(kind("x509"));
        assert_eq!(
            twice.check(),
            Err(ContractError::Kind {
                kind: "x509".to_owned()
            })
        );
        let mut loose = document(Contract::managed());
        loose.identity_source_kinds[0].settings_schema = serde_json::json!({ "type": "object" });
        let refused = loose.check().expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the settings schema of the identity source kind `permguard` is not an object schema \
             of https://json-schema.org/draft/2020-12/schema"
        );
    }
}
