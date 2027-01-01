// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships with another Host that stand in a space, as the Host itself reads them.
//!
//! What opens and runs a space's memberships is a part of the Host a composition selects
//! ([`crate::composition::HostPart::reads_sides`]). A Host that composes none would forget what its
//! spaces still owe: a revocation, a fence, evidence to ship. So it reads here whether any stands,
//! and refuses to start over one.
//!
//! ```text
//! entry ─▶ enrolled, joined    a membership stands, pending, between the two it names
//!          manifest            it takes the manifest's status: a last one ends it
//!          orphaned            it ended
//!          any other known     it changes none
//! ```
//!
//! The entries alone are read: they are what the memberships are replayed from, and every view of
//! them may be behind. A membership of a Host with itself never stands here: nobody else waits for
//! it.

use std::collections::BTreeMap;
use std::fmt;

use permguard_core::identifier::{PermguardId, Uuid};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::manifest::{Manifest, SpaceRef, Status};
use permguard_host_core::records::{Labelled, RecordError};
use permguard_objects::cbor::Value;
use permguard_objects::cose::Sign1;

use crate::composition::Backend;

pub mod files;

/// A membership with another Host that has not ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub membership_id: [u8; 16],
    pub coordinator: PermguardId,
    pub member: PermguardId,
    pub status: Status,
}

impl fmt::Display for Standing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of `{}` with `{}`, {}",
            Uuid::from_bytes(self.membership_id),
            self.member,
            self.coordinator,
            self.status.as_str()
        )
    }
}

/// The entries each space keeps of its memberships on a backend that is not a volume: what a start
/// finds among [`crate::backend::Shared::host_handles`].
pub struct SharedEntries(pub Box<EntriesOf>);

/// Reads the entries of a space, oldest first.
pub type EntriesOf = dyn Fn(PlaneId) -> Result<Vec<Value>, String> + Send + Sync;

/// The memberships with another Host that stand in the space `plane_id` of `backend`. An entry that
/// does not read refuses: what stands cannot be said then.
pub fn of_space(backend: Backend<'_>, plane_id: PlaneId) -> Result<Vec<Standing>, String> {
    let entries = match backend {
        Backend::Volume(volume) => {
            files::entries(volume, plane_id).map_err(|error| error.to_string())?
        }
        Backend::Shared(shared) => shared
            .host_handle::<SharedEntries>()
            .ok_or("the shared backend does not say which memberships its spaces keep")?
            .0(plane_id)?,
    };
    standing(entries).map_err(|error| error.to_string())
}

/// The memberships with another Host `entries` leave standing, in the order of their ids.
fn standing(entries: Vec<Value>) -> Result<Vec<Standing>, RecordError> {
    let mut held = BTreeMap::new();
    for entry in entries {
        let mut entry = Labelled::from_value(entry, "a membership journal entry")?;
        let (kind, membership_id) = (entry.text(2)?, entry.id(3)?);
        match kind.as_str() {
            "enrolled" | "joined" => {
                let mut request = Labelled::read(&entry.bytes(8)?, "a pending membership")?;
                let between = (
                    SpaceRef::read(request.value(3)?)?,
                    SpaceRef::read(request.value(4)?)?,
                );
                held.insert(membership_id, (between, Status::Pending));
            }
            "manifest" => {
                let envelope = Sign1::decode(&entry.bytes(8)?)
                    .map_err(|error| RecordError(format!("a membership's manifest: {error}")))?;
                let manifest = Manifest::decode(envelope.payload_unverified())?;
                let between = (manifest.coordinator, manifest.member);
                held.insert(membership_id, (between, manifest.status));
            }
            "orphaned" => {
                held.remove(&membership_id);
            }
            "granted" | "grant_suspended" | "grant_resumed" | "grant_revoked" | "held"
            | "host_revoked" => {}
            other => {
                return Err(RecordError(format!(
                    "`{other}` is no membership journal entry this build reads"
                )));
            }
        }
    }
    Ok(held
        .into_iter()
        .filter(|(_, ((coordinator, member), status))| {
            !status.is_terminal() && coordinator.host_id != member.host_id
        })
        .map(
            |(membership_id, ((coordinator, member), status))| Standing {
                membership_id,
                coordinator: coordinator.identifier,
                member: member.identifier,
                status,
            },
        )
        .collect())
}

/// What a side holds of its memberships, written with none of what runs them (tests and
/// `test-support` only): the labels [`of_space`] reads, and no others.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::*;
    use permguard_core::identifier::HostId;
    use permguard_host_core::records::{encode, uint};

    const DATA: &str = "permguard://cluster.local/global/local-region/platform/data-plane/default";
    const CONTROL: &str =
        "permguard://cluster.local/global/local-region/platform/control-plane/default";

    /// Another Host than any a test runs.
    pub const ANOTHER: HostId = HostId::from_bytes([
        0x01, 0x8f, 0x3a, 0x6b, 0x9c, 0x2e, 0x7d, 0x41, 0x8a, 0x55, 0x3f, 0x09, 0xb7, 0x6c, 0x1e,
        0x24,
    ]);

    /// The entry that records the request of the Data Plane of `member` at the Control Plane of
    /// `coordinator`.
    pub fn joined(id: [u8; 16], coordinator: HostId, member: HostId) -> Result<Vec<u8>, String> {
        let space = |host_id, identifier: &str| -> Result<Value, RecordError> {
            SpaceRef {
                identifier: PermguardId::parse(identifier)
                    .map_err(|error| RecordError(error.to_string()))?,
                host_id,
                plane_id: [7; 16],
                epoch: 1,
                fingerprint: permguard_host_core::records::zero_digest().to_string(),
            }
            .value()
        };
        let request = || {
            encode(vec![
                (Value::Int(3), space(coordinator, CONTROL)?),
                (Value::Int(4), space(member, DATA)?),
            ])
        };
        entry("joined", id, Some(request().map_err(|e| e.to_string())?))
    }

    /// The entry `kind` of the membership `id`.
    pub fn entry(kind: &str, id: [u8; 16], detail: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
        let mut pairs = vec![
            (Value::Int(1), uint(1).map_err(|e| e.to_string())?),
            (Value::Int(2), Value::Text(kind.to_owned())),
            (Value::Int(3), Value::Bytes(id.to_vec())),
        ];
        if let Some(detail) = detail {
            pairs.push((Value::Int(8), Value::Bytes(detail)));
        }
        encode(pairs).map_err(|e| e.to_string())
    }
}
