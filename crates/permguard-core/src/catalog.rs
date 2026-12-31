// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Zones and the ledgers inside them: what they are, and how one is referred to. What keeps them is
//! the contract of the Plane that does.
//!
//! A **zone** is the isolation boundary — the tenant. A **ledger** is a named container inside a
//! zone; what a ledger *holds* is deliberately not decided here yet, so its record carries identity
//! and nothing else. Both are identified two ways, and the distinction is load-bearing:
//!
//! * the **id** is a GUID, minted by the store, permanent, and what other records should reference;
//! * the **name** is for people and command lines, unique in its scope — zone names across the
//!   deployment, ledger names within their zone — and free to change without anything dangling.
//!
//! # Why names are this strict
//!
//! `a-z`, `0-9`, `-` and `_`; a letter first, an alphanumeric last, three to sixty-three long.
//! Every one of those characters is unreserved in RFC 3986, so a name travels through a URL path,
//! a query string or a header with no encoding, ever — and what you read in a log is byte-for-byte
//! what was typed. Uppercase is refused rather than folded: a name that silently changes under
//! somebody's hands is worse than an error. A name shaped like a GUID is refused too, because
//! anything accepting "name or id" must never have to guess which one it was handed.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::identifier::{HostId, LedgerId, Tenant, Uuid, ZoneId, host_id};

/// The shortest and longest a name may be.
const NAME_SHORTEST: usize = 3;
const NAME_LONGEST: usize = 63;

/// One zone, as every interface answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    /// The permanent identity, a GUID minted at creation.
    pub id: ZoneId,
    /// The human name, unique across the deployment, free to change.
    pub name: String,
    /// The tenant the zone belongs to, given at its creation and never changed: `platform`
    /// unless an Account ID was named (`req1-iam-community.md`, Partitions and tenants, Data has a
    /// tenant). Always written: a record that names none is refused, never read as anyone's.
    pub tenant: Tenant,
    /// When it was created, seconds since the Unix epoch.
    pub created_at: u64,
    /// When it last changed.
    pub updated_at: u64,
    /// The record's revision, 1 at creation and one more at each mutation: what a mutation's
    /// `expected_revision` is compared with (WP-7.3a). A record written before reads as 1.
    #[serde(default = "first_revision")]
    pub revision: u64,
    /// The WP-3.6 operation that last wrote the record, what recovery reads (WP-7.3a). Kept by
    /// the store, never answered on the wire: see [`Zone::public`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

impl Zone {
    /// The record as every interface answers it: without the operation that wrote it.
    #[must_use]
    pub fn public(mut self) -> Self {
        self.operation = None;
        self
    }
}

/// One ledger, inside one zone.
///
/// Identity only, on purpose: what a ledger holds is a design still being made, and a field shipped
/// now is a field to be compatible with forever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    /// The permanent identity, a GUID minted at creation.
    pub id: LedgerId,
    /// The zone this ledger belongs to, by id.
    pub zone_id: ZoneId,
    /// The human name, unique within the zone.
    pub name: String,
    /// The ref this ledger considers its default line, `main` unless said
    /// otherwise. A reference, never a copy: the head digest lives only in
    /// the ledger's own `refs/<name>`, and anything showing a head reads it
    /// through the ref — one source of truth, no second head to drift.
    #[serde(default = "default_ref")]
    pub default_ref: String,
    /// When it was created, seconds since the Unix epoch.
    pub created_at: u64,
    /// When it last changed.
    pub updated_at: u64,
    /// The record's revision, as [`Zone::revision`].
    #[serde(default = "first_revision")]
    pub revision: u64,
    /// The WP-3.6 operation that last wrote the record, as [`Zone::operation`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Whether the ledger takes pushes (WP-7.3b): a record written before reads as active.
    #[serde(default)]
    pub state: LedgerState,
    /// Where a re-homed ledger came from (WP-7.10): the export it was imported from, recorded at
    /// its creation and never changed. Absent on a ledger created here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// Whether the re-home that created the ledger has not filled it yet (BUG-0390): a head its
    /// provenance names is not kept as a root, the last thing a re-home writes. Told by the
    /// Control Plane from the ledger's store when it answers the record, never kept by a catalog,
    /// which reads every record as `false`; answered only when `true`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub import_incomplete: bool,
}

/// The export a re-homed ledger was imported from (WP-7.10): its genesis names the source, never
/// the source's authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// `sha256:` over the export manifest's COSE_Sign1 bytes.
    pub manifest_digest: String,
    /// The source Host, 32 lowercase hex characters.
    #[serde(with = "host_id::hex")]
    pub source_host_id: HostId,
    pub source_zone_id: ZoneId,
    pub source_ledger_id: LedgerId,
    /// When the source exported it, seconds since the Unix epoch.
    pub exported_at: u64,
    /// The source's refs and the heads they named, which the ledger keeps as roots (BUG-0185): a
    /// checkout of the ledger before its first push starts from the head of its ref, and that
    /// push continues the imported history. Empty on a ledger re-homed before they were recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<ImportedHead>,
}

/// One ref of a re-homed ledger's source and the head it named at the export (BUG-0185).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedHead {
    #[serde(rename = "ref")]
    pub r#ref: String,
    /// The head commit, `sha256:` and 64 lowercase hex characters.
    pub head: String,
}

/// A ledger's state (WP-7.3b, owner decision of 2026-10-21): an archived ledger stays readable,
/// pulled and mirrored, and refuses a push.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LedgerState {
    #[default]
    Active,
    Archived,
}

impl LedgerState {
    /// The name the wire carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }
}

impl Ledger {
    /// The record as every interface answers it: without the operation that wrote it.
    #[must_use]
    pub fn public(mut self) -> Self {
        self.operation = None;
        self
    }
}

/// What a deleted zone or ledger leaves (WP-7.3b, owner decision of 2026-10-21): its id, never
/// minted again, the name it had, when it went, the revision it was deleted at, and the WP-3.6
/// operation that deleted it, for recovery. Never on the wire in 7.3b.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// The id of the zone, or of the ledger where `zone_id` names its zone.
    pub id: Uuid,
    /// The zone a deleted ledger belonged to; absent for a zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<ZoneId>,
    pub name: String,
    pub deleted_at: u64,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// The tenant a deleted zone or ledger was of, what `gc tenant` removes with it; always
    /// written, a tombstone that names none refused.
    pub tenant: Tenant,
}

/// The revision a record is born at, and one written before revisions existed reads as.
pub const FIRST_REVISION: u64 = 1;

fn first_revision() -> u64 {
    FIRST_REVISION
}

/// The ref a ledger starts life pointing at, and one written before refs were named reads as.
pub const DEFAULT_REF: &str = "main";

fn default_ref() -> String {
    DEFAULT_REF.to_owned()
}

/// The id of what a catalog holds, a zone or a ledger: what a [`Selector`] of that kind refers by.
pub trait CatalogId: Copy + fmt::Display {
    /// The id `uuid` is.
    fn from_uuid(uuid: Uuid) -> Self;
}

impl CatalogId for ZoneId {
    fn from_uuid(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

impl CatalogId for LedgerId {
    fn from_uuid(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

/// A zone (`Selector<ZoneId>`) or a ledger (`Selector<LedgerId>`) as somebody referred to it: by
/// id, or by name.
///
/// Parsing is what keeps "name or id" unambiguous: a GUID-shaped value is an id, everything else is
/// a name — and names shaped like GUIDs cannot be created, so the rule never guesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector<I> {
    /// Referred to by its GUID.
    Id(I),
    /// Referred to by its name.
    Name(String),
}

impl<I: CatalogId> Selector<I> {
    /// Reads a reference the way every interface does. An id is read in either case, and is one
    /// id: what a [`Uuid`] reads is the lower case alone.
    pub fn parse(value: &str) -> Self {
        let value = value.trim();

        match is_guid_shaped(value)
            .then(|| Uuid::parse(&value.to_ascii_lowercase()))
            .flatten()
        {
            Some(uuid) => Self::Id(I::from_uuid(uuid)),
            None => Self::Name(value.to_owned()),
        }
    }
}

/// What was written, for an error message that quotes it back.
impl<I: fmt::Display> fmt::Display for Selector<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => id.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// Checks that `name` is one a zone or a ledger may have, and says exactly what is wrong when not.
pub fn validate_name(name: &str) -> Result<(), String> {
    let refused = |detail: &str| Err(detail.to_owned());

    if name.len() < NAME_SHORTEST || name.len() > NAME_LONGEST {
        return refused(&format!(
            "it must be between {NAME_SHORTEST} and {NAME_LONGEST} characters"
        ));
    }

    if !name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
    }) {
        // Named precisely: the most common mistake is an uppercase letter, and "invalid character"
        // sends someone hunting for a symbol that is not there.
        if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return refused("uppercase is refused rather than converted: use lowercase");
        }

        return refused("only a-z, 0-9, `-` and `_` are accepted");
    }

    if !name.as_bytes()[0].is_ascii_lowercase() {
        return refused("it must start with a letter");
    }

    let last = name.as_bytes()[name.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return refused("it must end with a letter or a digit");
    }

    if is_guid_shaped(name) {
        return refused("it is shaped like an id, and a name must never be mistakable for one");
    }

    Ok(())
}

/// Whether `value` has the 8-4-4-4-12 hexadecimal shape of a GUID, in either case.
pub fn is_guid_shaped(value: &str) -> bool {
    Uuid::parse(&value.to_ascii_lowercase()).is_some()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn test_what_a_name_may_be() {
        for good in ["abc", "delivery-authz", "zone_2", "a1", "a-b_c9"] {
            if good.len() >= NAME_SHORTEST {
                assert!(validate_name(good).is_ok(), "refused {good:?}");
            }
        }

        for (bad, why) in [
            ("ab", "too short"),
            (&"a".repeat(64), "too long"),
            ("Pharma", "uppercase"),
            ("has space", "space"),
            ("caffè", "non-ascii"),
            ("-abc", "starts with dash"),
            ("1abc", "starts with digit"),
            ("abc-", "ends with dash"),
            ("abc_", "ends with underscore"),
            ("a.b.c", "dot"),
            ("a/b", "slash"),
            ("00000000-0000-7000-8000-000000000000", "guid-shaped"),
        ] {
            assert!(validate_name(bad).is_err(), "accepted {why}: {bad:?}");
        }
    }

    #[test]
    fn test_a_reference_is_an_id_or_a_name_and_never_a_guess() {
        let id = ZoneId::parse("0198f2a0-1234-7abc-8def-0123456789ab").expect("a zone's id");
        assert_eq!(
            Selector::<ZoneId>::parse("0198f2a0-1234-7abc-8def-0123456789ab"),
            Selector::Id(id)
        );
        // Ids are compared case-insensitively by lowering at the door.
        assert_eq!(
            Selector::<ZoneId>::parse("0198F2A0-1234-7ABC-8DEF-0123456789AB"),
            Selector::Id(id)
        );
        assert_eq!(
            Selector::<ZoneId>::parse("delivery-authz"),
            Selector::Name("delivery-authz".to_owned())
        );
        // 36 characters but not hex in the right places: a name.
        assert_eq!(
            Selector::<ZoneId>::parse("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"),
            Selector::Name("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz".to_owned())
        );
    }
}
