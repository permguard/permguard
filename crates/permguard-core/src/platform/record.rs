// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The platform record (`req1-iam-community.md` Platform Plane): the Platform Plane's document as
//! a Host holds it, the one place every space reads the partition's Authority, Audit and Inventory
//! Plane from, never from its own configuration.
//!
//! A record is checked as a Host checks the document at start: its version, the infrastructure's
//! sources, one or more, each named once, the Planes it names of the Platform Plane's org and
//! partition, each of its kind, with no name but an Audit or Inventory Plane's successor's, and each
//! `history` of the same kind as the Plane it came before, none of them the active one, none twice. The same check reads the Platform Plane's own configuration
//! ([`check_succession`]), so the document it publishes and the record a Host holds are judged
//! alike.
//!
//! Which record a Host follows from the one it holds is [`PlatformRecord::follow`] (Platform
//! Plane, Refresh): a new address of the same Plane at once, and new infrastructure's sources, a
//! new Audit or Inventory Plane only as the succession its `history` declares, a new Authority
//! Plane never.

use std::fmt;

use crate::identifier::{Identifier, Kind};

/// The kind of an Identity Source that proves the partition's Hosts and Planes, and of the
/// credential a Host proves itself with (`req1-iam-community.md` The infrastructure's sources): a
/// certificate with its key and chain is `x509`, an SVID from the Workload API `spiffe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceKind {
    X509,
    Spiffe,
}

impl SourceKind {
    /// Its name, as the configuration, the document and the Identity Source write it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X509 => "x509",
            Self::Spiffe => "spiffe",
        }
    }

    /// The kind `text` names; `None` for any other.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "x509" => Some(Self::X509),
            "spiffe" => Some(Self::Spiffe),
            _ => None,
        }
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One Identity Source of the tenant `administration` that proves the partition's Hosts and
/// Planes, by its name at the Authority Plane and its kind: never its certificates, bundle or
/// rules, which are the Authority Plane's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfrastructureSource {
    pub name: String,
    pub kind: SourceKind,
}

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
    infrastructure: Vec<InfrastructureSource>,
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
    /// No infrastructure's source, or one named twice.
    Infrastructure(String),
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
            Self::Infrastructure(name) if name.is_empty() => f.write_str(
                "the platform document's `infrastructure.sources` names no source: at least one \
                 proves the partition's Hosts and Planes",
            ),
            Self::Infrastructure(name) => write!(
                f,
                "the platform document's `infrastructure.sources` names `{name}` twice: each \
                 source is named once"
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

/// Why the identifiers of one succession, the active Plane then its `history` newest first, are not
/// a succession: the partition's first Audit or Inventory Plane takes no name, every one after it a
/// name of its own, and none comes twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Misnamed {
    /// `history[at]` names a Plane named before it, the active one included.
    Again { at: usize },
    /// The active Plane takes a name, and no Plane came before it.
    NamedFirst,
    /// The active Plane takes no name, and Planes came before it.
    UnnamedSuccessor,
    /// The last entry of `history`, the partition's first Plane, takes a name.
    NamedLast,
    /// `history[at]`, before the last, takes no name.
    UnnamedBetween { at: usize },
}

/// The one check of a succession's names, for the configuration and the record alike.
pub(crate) fn check_succession(
    active: &Identifier,
    history: &[&Identifier],
) -> Result<(), Misnamed> {
    let mut seen = vec![active];
    for (at, former) in history.iter().enumerate() {
        if seen.contains(former) {
            return Err(Misnamed::Again { at });
        }
        seen.push(former);
    }
    let Some((first, successors)) = history.split_last() else {
        return match active.name() {
            Some(_) => Err(Misnamed::NamedFirst),
            None => Ok(()),
        };
    };
    if active.name().is_none() {
        return Err(Misnamed::UnnamedSuccessor);
    }
    if first.name().is_some() {
        return Err(Misnamed::NamedLast);
    }
    match successors.iter().position(|former| former.name().is_none()) {
        Some(at) => Err(Misnamed::UnnamedBetween { at }),
        None => Ok(()),
    }
}

/// What following a record from the one held changes (Platform Plane, Refresh).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Followed {
    /// The same document: a refresh.
    Same,
    /// The same Planes, at new addresses, or new infrastructure's sources: applied at once.
    Moved,
    /// A new Audit or Inventory Plane, as the succession the document declares: the kinds whose
    /// active Plane changed.
    Succeeded(Vec<Kind>),
}

/// Why a record is never followed from the one held: another installation, or a `history` that is
/// no succession of the held one. The Host keeps the held record and reports `platform_changed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfollowed {
    /// Another Platform Plane than the one held.
    Platform { held: String, offered: String },
    /// Another Authority Plane: another installation, never followed.
    Authority { held: String, offered: String },
    /// Another active Audit or Inventory Plane that is no succession of the held one, or the same
    /// one with another `history`.
    Succession {
        kind: Kind,
        held: String,
        offered: String,
    },
}

impl fmt::Display for Unfollowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform { held, offered } => write!(
                f,
                "the document is published by `{offered}`, not by `{held}`, the Platform Plane \
                 this Host follows"
            ),
            Self::Authority { held, offered } => write!(
                f,
                "the document names the Authority Plane `{offered}`, not `{held}`: a new \
                 Authority Plane is another installation, never followed"
            ),
            Self::Succession {
                kind,
                held,
                offered,
            } => write!(
                f,
                "the document names the {kind} `{offered}` with a history that is no succession \
                 of `{held}` and the history held: a new one is followed only as the succession \
                 its history declares, and a history is never changed"
            ),
        }
    }
}

impl std::error::Error for Unfollowed {}

impl PlatformRecord {
    /// The document's format this release reads.
    pub const VERSION: u64 = 1;

    /// The record of the document of version `version` the Platform Plane `platform` publishes,
    /// checked.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        version: u64,
        platform: Identifier,
        infrastructure: Vec<InfrastructureSource>,
        authority: AuthorityPlane,
        audit: SharedPlane,
        inventory: SharedPlane,
        digest: String,
    ) -> Result<Self, PlatformError> {
        if version != Self::VERSION {
            return Err(PlatformError::Version(version));
        }
        if infrastructure.is_empty() {
            return Err(PlatformError::Infrastructure(String::new()));
        }
        for (at, source) in infrastructure.iter().enumerate() {
            if infrastructure[..at]
                .iter()
                .any(|named| named.name == source.name)
            {
                return Err(PlatformError::Infrastructure(source.name.clone()));
            }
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
            if let Some(before) = plane.history.iter().find(|before| {
                before.identifier.kind() != plane.identifier.kind()
                    || !of_partition(&before.identifier)
            }) {
                return Err(PlatformError::History {
                    field,
                    identifier: before.identifier.to_string(),
                });
            }
            let history: Vec<&Identifier> = plane
                .history
                .iter()
                .map(|before| &before.identifier)
                .collect();
            if let Err(misnamed) = check_succession(&plane.identifier, &history) {
                let identifier = match misnamed {
                    Misnamed::Again { at } | Misnamed::UnnamedBetween { at } => history[at],
                    Misnamed::NamedLast => history[history.len() - 1],
                    Misnamed::NamedFirst | Misnamed::UnnamedSuccessor => &plane.identifier,
                };
                return Err(PlatformError::History {
                    field,
                    identifier: identifier.to_string(),
                });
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
            infrastructure,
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

    /// The Identity Sources that prove the partition's Hosts and Planes, by name and kind.
    pub fn infrastructure(&self) -> &[InfrastructureSource] {
        &self.infrastructure
    }

    /// Whether a source of `kind` is among the infrastructure's: what a Host's credential of that
    /// kind needs to start (`req1-iam-community.md` The infrastructure's sources, At the Host).
    pub fn admits(&self, kind: SourceKind) -> bool {
        self.infrastructure.iter().any(|source| source.kind == kind)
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

    /// Whether a Host holding this record follows `offered`, and what it changes: the same Planes
    /// at new addresses, or new infrastructure's sources, at once; a new Audit or Inventory Plane only as a succession `offered`
    /// declares, its `history` the held active Plane then the held `history`, unchanged, after the
    /// Planes named since, newest first, however many successions were missed; never another
    /// Platform Plane, another Authority Plane, or a changed `history` (Platform Plane, Refresh).
    pub fn follow(&self, offered: &PlatformRecord) -> Result<Followed, Unfollowed> {
        if offered.platform != self.platform {
            return Err(Unfollowed::Platform {
                held: self.platform.to_string(),
                offered: offered.platform.to_string(),
            });
        }
        if offered.authority.identifier != self.authority.identifier {
            return Err(Unfollowed::Authority {
                held: self.authority.identifier.to_string(),
                offered: offered.authority.identifier.to_string(),
            });
        }
        let mut succeeded = Vec::new();
        for (held, offered) in [
            (&self.audit, &offered.audit),
            (&self.inventory, &offered.inventory),
        ] {
            let identifiers = |plane: &SharedPlane| -> Vec<Identifier> {
                plane
                    .history
                    .iter()
                    .map(|before| before.identifier.clone())
                    .collect()
            };
            let (was, is) = (identifiers(held), identifiers(offered));
            let followed = if offered.identifier == held.identifier {
                is == was
            } else {
                // The held active Plane, then the held history, at the end of the offered one,
                // after the Planes named between, when successions were missed.
                let mut tail = vec![held.identifier.clone()];
                tail.extend(was);
                is.ends_with(&tail)
            };
            if !followed {
                return Err(Unfollowed::Succession {
                    kind: held.identifier.kind(),
                    held: held.identifier.to_string(),
                    offered: offered.identifier.to_string(),
                });
            }
            if offered.identifier != held.identifier {
                succeeded.push(held.identifier.kind());
            }
        }
        Ok(if !succeeded.is_empty() {
            Followed::Succeeded(succeeded)
        } else if offered.digest == self.digest {
            Followed::Same
        } else {
            Followed::Moved
        })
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

    fn infrastructure() -> Vec<InfrastructureSource> {
        vec![
            InfrastructureSource {
                name: "acme-ca".to_owned(),
                kind: SourceKind::X509,
            },
            InfrastructureSource {
                name: "acme-spire".to_owned(),
                kind: SourceKind::Spiffe,
            },
        ]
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
            infrastructure(),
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
                infrastructure(),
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

    #[test]
    fn a_record_names_a_successor_and_its_first_plane_as_the_configuration_does() {
        for (audit, refused) in [
            (shared("audit-plane/2027", &[]), "audit-plane/2027"),
            (shared("audit-plane", &["audit-plane/2027"]), "audit-plane"),
            (
                shared("audit-plane/2028", &["audit-plane/2027"]),
                "audit-plane/2027",
            ),
            (
                shared("audit-plane/2028", &["audit-plane", "audit-plane"]),
                "audit-plane",
            ),
        ] {
            assert_eq!(
                record(audit, shared("inventory-plane", &[])),
                Err(PlatformError::History {
                    field: "audit.history",
                    identifier: id(refused).to_string(),
                })
            );
        }
    }

    fn named(audit: SharedPlane, inventory: SharedPlane, digest: char) -> PlatformRecord {
        let mut held = record(audit, inventory).expect("a record");
        held.digest = format!("sha256:{}", digest.to_string().repeat(64));
        held
    }

    /// SEC-047, its follow at the Host: a new address applies at once, a new Audit or Inventory
    /// Plane only as the succession `history` declares, one or several missed; another Authority
    /// Plane, a successor `history` does not declare and a changed `history` never.
    #[test]
    fn sec_047_a_host_follows_only_the_succession_a_record_declares() {
        let held = named(
            shared("audit-plane", &[]),
            shared("inventory-plane", &[]),
            '0',
        );
        assert_eq!(held.follow(&held), Ok(Followed::Same));
        let mut moved = held.clone();
        moved.audit.peer = "https://audit-2.acme.internal:5445".to_owned();
        moved.digest = format!("sha256:{}", "1".repeat(64));
        assert_eq!(held.follow(&moved), Ok(Followed::Moved));

        let one = named(
            shared("audit-plane/2027", &["audit-plane"]),
            shared("inventory-plane", &[]),
            '2',
        );
        assert_eq!(
            held.follow(&one),
            Ok(Followed::Succeeded(vec![Kind::AuditPlane]))
        );
        let two = named(
            shared("audit-plane/2028", &["audit-plane/2027", "audit-plane"]),
            shared("inventory-plane/2027", &["inventory-plane"]),
            '3',
        );
        assert_eq!(
            held.follow(&two),
            Ok(Followed::Succeeded(vec![
                Kind::AuditPlane,
                Kind::InventoryPlane
            ])),
            "two successions missed, followed to the head of the chain"
        );
        assert_eq!(one.follow(&two).map(|_| ()), Ok(()));

        // Never followed: back to a Plane in `history`, a successor whose history does not name
        // the held one, a history reordered or dropped, another Authority Plane.
        for offered in [
            named(
                shared("audit-plane", &[]),
                shared("inventory-plane", &[]),
                '4',
            ),
            named(
                shared("audit-plane/2029", &["audit-plane/2028", "audit-plane"]),
                shared("inventory-plane", &[]),
                '5',
            ),
        ] {
            assert!(
                matches!(one.follow(&offered), Err(Unfollowed::Succession { .. })),
                "{offered:?}"
            );
        }
        let reordered = named(
            shared(
                "audit-plane/2029",
                &["audit-plane/2027", "audit-plane/2028", "audit-plane"],
            ),
            shared("inventory-plane/2027", &["inventory-plane"]),
            '6',
        );
        assert!(matches!(
            two.follow(&reordered),
            Err(Unfollowed::Succession { .. })
        ));
        let dropped = named(
            shared("audit-plane/2028", &["audit-plane"]),
            shared("inventory-plane/2027", &["inventory-plane"]),
            '7',
        );
        assert!(matches!(
            two.follow(&dropped),
            Err(Unfollowed::Succession { .. })
        ));
        let mut elsewhere = held.clone();
        elsewhere.authority.identifier =
            Identifier::parse("permguard://acme.com/global/us-east-1/authority-plane")
                .expect("an identifier");
        assert!(matches!(
            held.follow(&elsewhere),
            Err(Unfollowed::Authority { .. })
        ));
    }

    /// The infrastructure's sources (`req1-iam-community.md` The infrastructure's sources): one or
    /// more, each named once; what a Host's credential of a kind needs is a source of that kind;
    /// and a new set of sources is followed at once, as a new address is.
    #[test]
    fn a_record_names_the_infrastructure_s_sources_each_once_and_follows_a_change_at_once() {
        let held = named(
            shared("audit-plane", &[]),
            shared("inventory-plane", &[]),
            '0',
        );
        assert_eq!(held.infrastructure(), infrastructure().as_slice());
        assert!(held.admits(SourceKind::X509) && held.admits(SourceKind::Spiffe));

        let with = |sources: Vec<InfrastructureSource>| {
            PlatformRecord::new(
                1,
                id("platform-plane"),
                sources,
                held.authority().clone(),
                held.audit().clone(),
                held.inventory().clone(),
                format!("sha256:{}", "1".repeat(64)),
            )
        };
        let none = with(Vec::new()).expect_err("no source");
        assert_eq!(none, PlatformError::Infrastructure(String::new()));
        assert!(none.to_string().contains("names no source"), "{none}");
        let mut twice = infrastructure();
        twice.push(InfrastructureSource {
            name: "acme-ca".to_owned(),
            kind: SourceKind::Spiffe,
        });
        let twice = with(twice).expect_err("a name twice");
        assert_eq!(twice, PlatformError::Infrastructure("acme-ca".to_owned()));
        assert!(twice.to_string().contains("`acme-ca` twice"), "{twice}");

        let spiffe_only = with(vec![InfrastructureSource {
            name: "acme-spire".to_owned(),
            kind: SourceKind::Spiffe,
        }])
        .expect("a SPIFFE-only record");
        assert!(spiffe_only.admits(SourceKind::Spiffe) && !spiffe_only.admits(SourceKind::X509));
        assert_eq!(held.follow(&spiffe_only), Ok(Followed::Moved));
    }
}
