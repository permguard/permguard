// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's `security_seq` (`req1-iam-community.md` Restore and clone): each change of
//! the identities or of the Identity Sources and each revocation, a security mutation, takes the next
//! number of the space's counter in the operation that makes it, and the record of the change in
//! the trail carries it.
//!
//! | Backend         | The counter                                                                |
//! | --------------- | -------------------------------------------------------------------------- |
//! | A volume        | The Host's row of the space, raised by its mutation engine's journal       |
//! | `postgresql-s3` | The space's row of the Host's shared state, raised in the mutation's commit |

use permguard_core::identifier::TenantType;
use permguard_core::security::SecuritySeq;
use permguard_host::operations::mutation::Applying;
use permguard_host::spaces::SecurityCounter;
use serde::Deserialize;

use crate::state::StateError;

/// The counter of the Authority Plane's space: the Host's row, the number the space's once the
/// operation commits, on either backend.
#[derive(Debug, Clone)]
pub struct Counter(pub SecurityCounter);

impl Counter {
    /// The place the mutation `applying` names takes: the first of the space, or the next of the
    /// last taken, the same each time the operation asks.
    pub fn next(&self, applying: &Applying<'_>) -> Result<SecuritySeq, StateError> {
        self.0
            .next(applying)
            .map_err(StateError::Unavailable)?
            .ok_or_else(|| {
                StateError::Unavailable("the Host keeps no security_seq here".to_owned())
            })
    }
}

/// The security mutation types the Authority Plane makes, as `restore reconcile` replays them
/// (Restore and clone): each a name, a version and a decoder of its record.
pub const IDENTITIES: &str = crate::identities::actions::RECORDED;
pub const IDENTITY_SOURCES: &str = crate::identity_sources::actions::RECORDED;
pub const REVOCATIONS: &str = crate::authority::actions::REVOCATION_RECORDED;
pub const SUCCESSIONS: &str = crate::authority::actions::SUCCESSION_RECORDED;

/// A security mutation of the Authority Plane, as its record replays it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    /// An identity as the change left it, its assignments with it, `None` when it removed it; the
    /// move of its Data Plane the change recorded, with its old Control Plane and T, and whether
    /// the change ended the move it held (Moving a Data Plane to another cluster, steps 2 and 4).
    Identity {
        identity: crate::identities::IdentityRef,
        /// The identity's key, as its record names it in its canonical text.
        identifier: crate::subject::Subject,
        /// Its type: of a removed one, as it was before; `None` when it has none, or its record does
        /// not say it.
        r#type: Option<TenantType>,
        after: Option<Box<crate::identities::Identity>>,
        moved: Option<Box<crate::identities::Move>>,
        move_ended: bool,
    },
    /// An Identity Source as the change left it, its certificates whole.
    IdentitySource(crate::identity_sources::IdentitySource),
    /// A revocation, whole.
    Revocation(crate::revocations::Revocation),
    /// A succession of the partition's Audit or Inventory Plane with its T, or a document read
    /// after a restore, whole.
    Succession(crate::successions::Held),
}

/// What a decoder reads of a record: its facts, as `restore reconcile` hands them
/// (`permguard_host::restore::reconcile::replay_bytes`), one JSON object.
fn facts(record: &[u8]) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    match serde_json::from_slice(record).map_err(|error| error.to_string())? {
        serde_json::Value::Object(facts) => Ok(facts),
        _ => Err("a record's facts are one object".to_owned()),
    }
}

/// The mutation a record carries whole in its `after` fact, as its JSON text.
fn after(record: &[u8]) -> Result<Vec<u8>, String> {
    match facts(record)?.remove("after") {
        Some(serde_json::Value::String(text)) => Ok(text.into_bytes()),
        _ => Err("the record carries no `after`, the mutation whole".to_owned()),
    }
}

/// What an identity's record replays: its `tenant`, `name` and `identifier`, and its `after`, the
/// identity whole as JSON text, or absent when the change removed it; `moved_from` and `moved_at`
/// when the change recorded its Data Plane's move, `move_ended` when it ended the one held. Of the
/// identity before, only the type of one removed is taken, when it says it: the identity after is the
/// mutation. The facts that describe the change (the barrier a move crossed, the plan it ran under)
/// are read and left.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRecord {
    tenant: String,
    name: String,
    identifier: String,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default, rename = "barrier")]
    _barrier: Option<String>,
    #[serde(default, rename = "expire_after")]
    _expire_after: Option<u64>,
    #[serde(default, rename = "max_session")]
    _max_session: Option<u64>,
    #[serde(default, rename = "plan_id")]
    _plan_id: Option<String>,
    #[serde(default, rename = "planned_by")]
    _planned_by: Option<String>,
    #[serde(default, rename = "approved_by")]
    _approved_by: Option<String>,
    #[serde(default, rename = "approved_at")]
    _approved_at: Option<u64>,
    #[serde(default)]
    moved_from: Option<String>,
    #[serde(default)]
    moved_at: Option<u64>,
    #[serde(default)]
    move_ended: bool,
}

fn decode_identity(record: &[u8]) -> Result<Mutation, String> {
    let read: IdentityRecord = serde_json::from_slice(record).map_err(|error| error.to_string())?;
    let tenant = permguard_core::identifier::Tenant::parse(&read.tenant)
        .ok_or_else(|| format!("`{}` is not a tenant", read.tenant))?;
    let identity = crate::identities::IdentityRef {
        tenant,
        name: read.name,
    };
    let identifier = crate::subject::Subject::parse(&read.identifier)
        .map_err(|error| format!("the identity's identifier: {error}"))?;
    let after: Option<crate::identities::Identity> = read
        .after
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| format!("the identity after: {error}"))?;
    if after.as_ref().is_some_and(|recorded| {
        recorded.reference() != identity || recorded.identifier != identifier
    }) {
        return Err("the identity recorded is not the one its record names".to_owned());
    }
    let r#type = match &after {
        Some(after) => after.r#type,
        None => read.before.as_deref().and_then(type_of),
    };
    let moved = match (read.moved_from, read.moved_at) {
        (None, None) => None,
        (Some(from), Some(at)) => {
            let data_plane = match &identifier {
                crate::subject::Subject::Exact(exact)
                    if exact.kind() == permguard_core::identifier::Kind::DataPlane =>
                {
                    Some(exact.clone())
                }
                _ => None,
            }
            .ok_or_else(|| {
                "a move is recorded for a Data Plane's exact identity only".to_owned()
            })?;
            let control_plane = permguard_core::identifier::PermguardId::parse(&from)
                .map_err(|error| format!("`moved_from` is not an identifier: {error}"))?;
            Some(Box::new(crate::identities::Move {
                data_plane,
                control_plane,
                at,
            }))
        }
        _ => return Err("a move is recorded with its old Control Plane and T, both".to_owned()),
    };
    Ok(Mutation::Identity {
        identity,
        identifier,
        r#type,
        after: after.map(Box::new),
        moved,
        move_ended: read.move_ended,
    })
}

/// The type the identity recorded as `text` carries.
fn type_of(text: &str) -> Option<TenantType> {
    let recorded: serde_json::Value = serde_json::from_str(text).ok()?;
    crate::identities::tenant_type(recorded["type"].as_str()?)
}

/// An Identity Source's record: the source whole, its certificates' armour put back.
fn decode_identity_source(record: &[u8]) -> Result<Mutation, String> {
    crate::identity_sources::from_recorded(&after(record)?).map(Mutation::IdentitySource)
}

/// A revocation's record: the revocation whole.
fn decode_revocation(record: &[u8]) -> Result<Mutation, String> {
    serde_json::from_slice(&after(record)?)
        .map(Mutation::Revocation)
        .map_err(|error| error.to_string())
}

/// A succession's record: the row whole.
fn decode_succession(record: &[u8]) -> Result<Mutation, String> {
    serde_json::from_slice(&after(record)?)
        .map(Mutation::Succession)
        .map_err(|error| error.to_string())
}

/// Registers the Authority Plane's security mutation types in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Mutation>,
) -> Result<(), permguard_core::security::RegistryError> {
    use permguard_core::security::MutationType;
    registry.register(MutationType {
        name: IDENTITIES,
        version: 1,
        decode: decode_identity,
    })?;
    registry.register(MutationType {
        name: IDENTITY_SOURCES,
        version: 1,
        decode: decode_identity_source,
    })?;
    registry.register(MutationType {
        name: REVOCATIONS,
        version: 1,
        decode: decode_revocation,
    })?;
    registry.register(MutationType {
        name: SUCCESSIONS,
        version: 1,
        decode: decode_succession,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use super::*;

    #[test]
    fn each_mutation_takes_the_next_number_of_the_space() {
        use permguard_host::operations::journal::Initiator;
        use permguard_host::operations::mutation::{Applied, Begin, Engine, Failure, Mutations};

        let root = std::env::temp_dir().join(format!("pg-authority-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let engine: Arc<dyn Engine> = Arc::new(
            Mutations::open_offline(&volume, permguard_host::audit::REGISTRY, "test")
                .expect("the engine opens"),
        );
        let space = permguard_host_core::ids::PlaneId::from_bytes([4; 16]);
        let counter = Counter(SecurityCounter::new(Arc::clone(&engine), space));
        let mut taken = Vec::new();
        for _ in 0..2 {
            engine
                .run(
                    Begin {
                        domain: crate::identities::DOMAIN,
                        operation: "identities.write",
                        action: crate::identities::actions::RECORDED,
                        initiator: Initiator::System("test".to_owned()),
                        request: None,
                        target: None,
                    },
                    |applying| {
                        let number = counter
                            .next(applying)
                            .map_err(|error| Failure::Refused(error.to_string()))?;
                        assert_eq!(
                            counter.next(applying).expect("asked again"),
                            number,
                            "one mutation, one number"
                        );
                        taken.push(number);
                        Ok::<_, Failure<String>>(Applied {
                            revision: 1,
                            target: None,
                            value: (),
                        })
                    },
                )
                .expect("applied");
        }
        assert_eq!(
            taken,
            [
                SecuritySeq::FIRST,
                SecuritySeq::new(0, 2).expect("a number")
            ]
        );
        drop(volume);
        let _ = std::fs::remove_dir_all(&root);
    }
}
