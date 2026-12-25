// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The partition's Audit and Inventory Plane at the Authority Plane (`req1-iam-community.md`
//! Changing the Audit Plane, step 4; Platform Plane, One partition, one set): which one its state
//! holds active, recorded from the platform record, and the cutover barrier every token toward one
//! of them meets.
//!
//! | Rule                         | Here                                                                 |
//! | ---------------------------- | -------------------------------------------------------------------- |
//! | the succession row           | [`plan`]: the first record read names the active Planes; a later one naming another records one row, from the active Plane the state holds to the one named, its T, however many successions it declares; a `history` that does not name the active one held records nothing, and no write token toward that kind is issued until a record declares a succession ([`check`]) |
//! | written                      | under the tokens' revision row taken exclusively, a security mutation, by the first replica that reads the document (`Authority::follow_platform`) |
//! | the barrier                  | [`check`]: no write token toward the old Plane from T; none toward the new one before T + a workload token's life + its clock tolerance + `time.max_clock_skew`; read tokens toward a Plane in `history` stay |
//! | after a restore              | no token toward either until the document is read again by this process and recorded ([`Held::Read`]) |
//!
//! So at most one Audit Plane, and one Inventory Plane, accepts writes at any time, a stale record
//! included: no write token outlives the barrier, since a token toward one of them that carries a
//! write lives no longer than a workload's.

use permguard_core::authz::AuthorizationDetail;
use permguard_core::authz::operations;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::platform::PlatformRecord;
use serde::{Deserialize, Serialize};

use crate::identities::identifier_text;
use crate::state::Item;

/// The table's name among the Authority Plane's state.
pub const STORE: &str = "successions";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "trust/successions";
/// The mutation domain a succession is recorded in.
pub const DOMAIN: &str = "authority.successions";

/// What the state holds of the partition's Audit and Inventory Planes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "held", rename_all = "snake_case", deny_unknown_fields)]
pub enum Held {
    /// One succession, as this Authority Plane recorded it.
    Succession(Box<Succession>),
    /// The Platform Plane's document this process read after the volume's restore `generation`:
    /// what lets tokens toward an Audit or Inventory Plane be issued again.
    Read {
        generation: u64,
        digest: String,
        at: u64,
    },
}

/// One succession: from the active Plane the state held, none at the first record read, to the one
/// the record names, at T.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Succession {
    /// `audit-plane` or `inventory-plane`.
    pub kind: String,
    #[serde(default, with = "optional_identifier")]
    pub from: Option<PermguardId>,
    #[serde(with = "identifier_text")]
    pub to: PermguardId,
    /// T, in seconds.
    pub at: u64,
}

impl Held {
    /// The succession this row records, `None` for a read.
    pub fn succession(&self) -> Option<&Succession> {
        match self {
            Self::Succession(succession) => Some(succession),
            Self::Read { .. } => None,
        }
    }
}

impl Item for Held {
    fn key(&self) -> String {
        match self {
            Self::Succession(succession) => {
                format!(
                    "{}/{:020}/{}",
                    succession.kind, succession.at, succession.to
                )
            }
            Self::Read { .. } => "read".to_owned(),
        }
    }

    /// The space's own state.
    fn tenant(&self) -> Option<permguard_core::identifier::Tenant> {
        None
    }

    fn terms(&self) -> Vec<String> {
        vec![self.key()]
    }
}

mod optional_identifier {
    use permguard_core::identifier::PermguardId;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        identifier: &Option<PermguardId>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match identifier {
            Some(identifier) => serializer.serialize_some(&identifier.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<PermguardId>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| PermguardId::parse(&text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// The kinds a succession is recorded for.
const KINDS: [Kind; 2] = [Kind::AuditPlane, Kind::InventoryPlane];

/// The active Plane of `kind` the state holds: the last succession recorded for it, and its T and
/// the Plane before it. A succession no row as late or later succeeds is the last one, so two
/// recorded within one second are ordered by the chain they make, never by their names.
pub fn active(held: &[Held], kind: Kind) -> Option<(&PermguardId, Option<&PermguardId>, u64)> {
    let rows: Vec<&Succession> = held
        .iter()
        .filter_map(Held::succession)
        .filter(|succession| succession.kind == kind.as_str())
        .collect();
    let succeeded = |row: &Succession| {
        rows.iter()
            .any(|later| later.at >= row.at && later.from.as_ref() == Some(&row.to))
    };
    rows.iter()
        .filter(|row| !succeeded(row))
        .map(|row| (&row.to, row.from.as_ref(), row.at))
        .max_by_key(|(_, _, at)| *at)
}

/// The rows `record` adds to the state `held` at `now`: for each kind, none when the state holds
/// the Plane it names; the first when it holds none; one from the active Plane held to the one
/// named when `record`'s `history` lists the held one, however many successions are between.
/// Refused when the `history` does not list it: the record is no succession of this state, which
/// keeps what it holds, and every token toward that kind stops.
pub fn plan(held: &[Held], record: &PlatformRecord, now: u64) -> Result<Vec<Held>, String> {
    let mut rows = Vec::new();
    for kind in KINDS {
        let named = match kind {
            Kind::AuditPlane => record.audit(),
            _ => record.inventory(),
        };
        let from = match active(held, kind) {
            None => None,
            Some((to, _, _)) if *to == named.identifier => continue,
            Some((to, _, _)) if named.history.iter().any(|before| before.identifier == *to) => {
                Some(to.clone())
            }
            Some((to, _, _)) => {
                return Err(format!(
                    "the platform record names the {kind} `{}` with a history that does not list \
                     `{to}`, the one this Authority Plane holds active: no succession is \
                     recorded, and no token toward a {kind} is issued",
                    named.identifier
                ));
            }
        };
        rows.push(Held::Succession(Box::new(Succession {
            kind: kind.as_str().to_owned(),
            from,
            to: named.identifier.clone(),
            at: now,
        })));
    }
    Ok(rows)
}

/// The cutover barrier of a succession recorded at `at`: T + a workload token's life + the clock
/// tolerance a Plane gives a token's expiry + `time.max_clock_skew`.
pub fn barrier(at: u64, max_clock_skew: u64) -> u64 {
    at + crate::authority::WORKLOAD_LIFETIME
        + permguard_host::authz::access_tokens::CLOCK_SKEW
        + max_clock_skew
}

/// Whether `details` only read: `audit.read`, `inventory.read` or an operation of the `Read`
/// class.
pub fn reads_only(details: &[AuthorizationDetail]) -> bool {
    details.iter().all(|detail| {
        detail.actions.iter().all(|operation| {
            operations::class(operation) == Some(operations::Class::Read)
                || operation == operations::AUDIT_READ
                || operation == operations::INVENTORY_READ
        })
    })
}

/// What a token toward `destination` is checked against when it is an Audit or Inventory Plane.
pub struct Standing<'a> {
    /// The state's successions and reads.
    pub held: &'a [Held],
    /// The platform record the Authority Plane's Host holds.
    pub record: Option<&'a PlatformRecord>,
    /// The volume's restore generation, when it was restored.
    pub restored: Option<u64>,
    pub now: u64,
    pub max_clock_skew: u64,
}

/// No token toward an Audit or Inventory Plane but the active one the state holds, past its
/// barrier for a write, or one the record lists in its `history`, or the state held active
/// before, for reads only; none at all after a restore until the document is read again, and no
/// write token toward a kind whose record is no succession of the state.
pub fn check(
    standing: &Standing<'_>,
    destination: &PermguardId,
    details: &[AuthorizationDetail],
) -> Result<(), String> {
    let kind = destination.kind();
    if !KINDS.contains(&kind) {
        return Ok(());
    }
    if let Some(generation) = standing.restored {
        let read = standing
            .held
            .iter()
            .any(|item| matches!(item, Held::Read { generation: read, .. } if *read >= generation));
        if !read {
            return Err(format!(
                "this Authority Plane was restored, and issues no token toward a {kind} until it \
                 has read the Platform Plane's document again"
            ));
        }
    }
    let Some((active, before, at)) = active(standing.held, kind) else {
        return Err(format!(
            "this Authority Plane holds no {kind} yet: it records the one the platform record \
             names once it reads it"
        ));
    };
    let reads = reads_only(details);
    let named = standing.record.map(|record| match kind {
        Kind::AuditPlane => record.audit(),
        _ => record.inventory(),
    });
    // A record that names another Plane of this kind than the active one the state holds, with a
    // `history` that does not list it, is no succession of this state: the state keeps what it
    // holds, and no write token toward that kind is issued until a record declares one.
    if !reads
        && let Some(named) = named
        && named.identifier != *active
        && !named
            .history
            .iter()
            .any(|before| before.identifier == *active)
    {
        return Err(format!(
            "the platform record names the {kind} `{}` with a history that does not list `{active}`, \
             the one this Authority Plane holds active: no write token toward a {kind} is issued \
             until a record declares the succession",
            named.identifier
        ));
    }
    if active == destination {
        let barrier = barrier(at, standing.max_clock_skew);
        if !reads && before.is_some() && standing.now < barrier {
            return Err(format!(
                "{destination} succeeds {} past its cutover barrier, at {barrier}: no write token \
                 toward it before",
                before.map(PermguardId::to_string).unwrap_or_default()
            ));
        }
        return Ok(());
    }
    let listed = named.is_some_and(|named| {
        named
            .history
            .iter()
            .any(|former| former.identifier == *destination)
    });
    let held_before = standing
        .held
        .iter()
        .filter_map(Held::succession)
        .any(|succession| succession.from.as_ref() == Some(destination));
    match (listed || held_before, reads) {
        (true, true) => Ok(()),
        (true, false) => Err(format!(
            "{destination} came before the active {kind}: it is read only"
        )),
        (false, _) => Err(format!(
            "{destination} is not the {kind} the platform record names"
        )),
    }
}

#[cfg(test)]
mod tests;
