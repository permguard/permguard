// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The platform record (`req1-iam-community.md` Platform Plane): the Platform Plane's document as
//! a Host holds it, the one place every space reads the partition's Authority, Audit and Inventory
//! Plane from, never from its own configuration.
//!
//! A record is checked as a Host checks the document at start: its version, the Planes it names of
//! the Platform Plane's org and partition, each of its kind, with no name but an Audit or Inventory
//! Plane's successor's, and each `history` of the same kind as the Plane it came before, none of
//! them the active one, none twice. Reading it, keeping it and following a succession are the
//! Host's.

use std::fmt;

use crate::identifier::{Identifier, Kind};

/// The partition's Authority Plane: a new one is another installation, never followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPlane {
    pub identifier: Identifier,
    /// Its public listener.
    pub url: String,
    /// The `iss` its tokens carry, the only issuer a Plane accepts.
    pub issuer: String,
}

/// The partition's active Audit or Inventory Plane, and the ones before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPlane {
    pub identifier: Identifier,
    /// Its Peer API, where Hosts ship and report.
    pub peer: String,
    /// Its public listener, where readers read.
    pub url: String,
    /// The Planes that came before it, newest first, read only: empty until a change.
    pub history: Vec<Predecessor>,
}

/// An Audit or Inventory Plane that came before the active one: it receives nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Predecessor {
    pub identifier: Identifier,
    /// Where readers read it.
    pub url: String,
}

/// The Platform Plane's document, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformRecord {
    platform: Identifier,
    authority: AuthorityPlane,
    audit: SharedPlane,
    inventory: SharedPlane,
    digest: String,
}

/// Why a document is no platform record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformError {
    /// A version this release does not read.
    Version(u64),
    /// A Plane named with the wrong kind, a name where it takes none, or of another org or
    /// partition than the Platform Plane's.
    Plane {
        field: &'static str,
        identifier: String,
    },
    /// A `history` that names the active Plane, one Plane twice, or one of another kind.
    History {
        field: &'static str,
        identifier: String,
    },
    /// A `digest` that is not `sha256:` and 64 lower-case hex characters.
    Digest,
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => write!(
                f,
                "the platform document's version {version} is not {}",
                PlatformRecord::VERSION
            ),
            Self::Plane { field, identifier } => write!(
                f,
                "the platform document's `{field}` names `{identifier}`: a Plane of its kind, of \
                 the Platform Plane's org and partition, with no name but an Audit or Inventory \
                 Plane's successor's"
            ),
            Self::History { field, identifier } => write!(
                f,
                "the platform document's `{field}` lists `{identifier}`: a Plane of the active \
                 one's kind, never the active one, never twice"
            ),
            Self::Digest => f.write_str(
                "the platform document's `digest` is not `sha256:` and 64 lower-case hex characters",
            ),
        }
    }
}

impl std::error::Error for PlatformError {}

impl PlatformRecord {
    /// The document's format this release reads.
    pub const VERSION: u64 = 1;

    /// The record of the document of version `version` the Platform Plane `platform` publishes,
    /// checked.
    pub fn new(
        version: u64,
        platform: Identifier,
        authority: AuthorityPlane,
        audit: SharedPlane,
        inventory: SharedPlane,
        digest: String,
    ) -> Result<Self, PlatformError> {
        if version != Self::VERSION {
            return Err(PlatformError::Version(version));
        }
        let of_partition = |identifier: &Identifier| {
            identifier.org() == platform.org() && identifier.partition() == platform.partition()
        };
        let named = |field: &'static str, identifier: &Identifier, kind: Kind| {
            // The parser already refused a name on a kind that takes none.
            (identifier.kind() == kind && of_partition(identifier))
                .then_some(())
                .ok_or_else(|| PlatformError::Plane {
                    field,
                    identifier: identifier.to_string(),
                })
        };
        named("platform", &platform, Kind::PlatformPlane)?;
        named(
            "authority.identifier",
            &authority.identifier,
            Kind::AuthorityPlane,
        )?;
        named("audit.identifier", &audit.identifier, Kind::AuditPlane)?;
        named(
            "inventory.identifier",
            &inventory.identifier,
            Kind::InventoryPlane,
        )?;
        for (field, plane) in [("audit.history", &audit), ("inventory.history", &inventory)] {
            let mut seen = vec![&plane.identifier];
            for before in &plane.history {
                let refused = || PlatformError::History {
                    field,
                    identifier: before.identifier.to_string(),
                };
                if before.identifier.kind() != plane.identifier.kind()
                    || !of_partition(&before.identifier)
                    || seen.contains(&&before.identifier)
                {
                    return Err(refused());
                }
                seen.push(&before.identifier);
            }
        }
        let hex = digest.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        });
        if !hex {
            return Err(PlatformError::Digest);
        }
        Ok(Self {
            platform,
            authority,
            audit,
            inventory,
            digest,
        })
    }

    /// The Platform Plane that publishes the document.
    pub fn platform(&self) -> &Identifier {
        &self.platform
    }

    /// The partition's Authority Plane.
    pub fn authority(&self) -> &AuthorityPlane {
        &self.authority
    }

    /// The partition's active Audit Plane, and the ones before it.
    pub fn audit(&self) -> &SharedPlane {
        &self.audit
    }

    /// The partition's active Inventory Plane, and the ones before it.
    pub fn inventory(&self) -> &SharedPlane {
        &self.inventory
    }

    /// `sha256:` and the hex SHA-256 of the canonical document without it: what tells a change
    /// from a refresh.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const ROOT: &str = "permguard://acme.com/global/eu-west-1";

    fn id(path: &str) -> Identifier {
        Identifier::parse(&format!("{ROOT}/{path}")).expect("an identifier")
    }

    fn shared(path: &str, history: &[&str]) -> SharedPlane {
        SharedPlane {
            identifier: id(path),
            peer: "https://peer.acme.internal:5445".to_owned(),
            url: "https://read.acme.com".to_owned(),
            history: history
                .iter()
                .map(|before| Predecessor {
                    identifier: id(before),
                    url: "https://old.acme.com".to_owned(),
                })
                .collect(),
        }
    }

    fn record(audit: SharedPlane, inventory: SharedPlane) -> Result<PlatformRecord, PlatformError> {
        PlatformRecord::new(
            1,
            id("platform-plane"),
            AuthorityPlane {
                identifier: id("authority-plane"),
                url: "https://ap.acme.com:8443".to_owned(),
                issuer: "https://ap.acme.com:8443".to_owned(),
            },
            audit,
            inventory,
            format!("sha256:{}", "0".repeat(64)),
        )
    }

    #[test]
    fn a_record_names_the_partition_s_planes_each_of_its_kind() {
        let held = record(
            shared("audit-plane/2027", &["audit-plane"]),
            shared("inventory-plane", &[]),
        )
        .expect("a record");
        assert_eq!(held.authority().identifier, id("authority-plane"));
        assert_eq!(held.audit().identifier, id("audit-plane/2027"));
        assert_eq!(held.audit().history[0].identifier, id("audit-plane"));
        assert_eq!(held.inventory().identifier, id("inventory-plane"));

        for (audit, inventory) in [
            (
                shared("inventory-plane", &[]),
                shared("inventory-plane", &[]),
            ),
            (
                shared("audit-plane", &["audit-plane"]),
                shared("inventory-plane", &[]),
            ),
            (
                shared(
                    "audit-plane/2028",
                    &["audit-plane/2027", "audit-plane/2027"],
                ),
                shared("inventory-plane", &[]),
            ),
            (
                shared("audit-plane", &["inventory-plane"]),
                shared("inventory-plane", &[]),
            ),
        ] {
            assert!(record(audit, inventory).is_err());
        }
        let foreign = Identifier::parse(
            "permguard://acme.com/0198f2aa-0000-7000-8000-000000000001/eu-west-1/audit-plane",
        )
        .expect("an identifier");
        let mut audit = shared("audit-plane", &[]);
        audit.identifier = foreign;
        assert!(matches!(
            record(audit, shared("inventory-plane", &[])),
            Err(PlatformError::Plane { .. })
        ));
        assert!(matches!(
            PlatformRecord::new(
                2,
                id("platform-plane"),
                AuthorityPlane {
                    identifier: id("authority-plane"),
                    url: String::new(),
                    issuer: String::new(),
                },
                shared("audit-plane", &[]),
                shared("inventory-plane", &[]),
                format!("sha256:{}", "0".repeat(64)),
            ),
            Err(PlatformError::Version(2))
        ));
    }
}
