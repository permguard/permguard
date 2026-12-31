// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's security mutations (`req1-iam-community.md` Restore and clone): each change
//! under `zones.write`, each change of a tenant's fence under `tenants.fence` and the tombstone
//! `gc tenant run` leaves takes the next number of the space's `security_seq` in the operation that
//! makes it, and a record of its own, in the trail of the tenant it is about, carries that number
//! and the mutation whole, which `restore reconcile` writes back into a stopped Control Plane.
//!
//! | Type                      | Carries, whole                                         | Replayed as                          |
//! | ------------------------- | ------------------------------------------------------ | ------------------------------------ |
//! | `catalog.zone.recorded`   | the zone created or renamed; the tombstone of a deleted one | an empty zone; the rename; a deletion, its ledgers with it |
//! | `tenants.fence.recorded`  | the fence set or excluded from: state, generation, `changed_at`, participants | the fence merged: no participant dropped |
//! | `catalog.tenant.recorded` | the tenant's tombstone                                  | the tombstone left                   |
//!
//! The phase records of these operations (`catalog.zone.created`, `tenants.fence.set`, …) name the
//! operation and its target and carry no number: the record of its own does.

use std::sync::Arc;

use crate::catalog::Catalog;
use crate::catalog::{ReplayedZone, TenantTombstone, Write};
use permguard_core::audit::Fact;
use permguard_core::catalog::{Tombstone, Zone};
use permguard_core::fence::FenceState;
use permguard_core::identifier::{Tenant, ZoneId};
use permguard_core::security::Taken;
use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Subject};
use permguard_host::composition::MutationHandle;
use permguard_host::operations::mutation::Applying;
use serde::{Deserialize, Serialize};

use crate::fences::{Failed, FenceRecord, FenceStore, Participant};

/// A zone created, renamed or deleted.
pub const ZONES: &str = "catalog.zone.recorded";
/// A tenant's fence set, or a replica excluded from its deletion.
pub const FENCES: &str = "tenants.fence.recorded";
/// A tenant deleted on this Control Plane: its tombstone.
pub const TENANTS: &str = "catalog.tenant.recorded";

/// A security mutation of the Control Plane, as its record replays it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    Zone(ReplayedZone),
    /// The fence as the change left it.
    Fence(Fence),
    /// The tombstone of a deleted tenant.
    Tombstone(TenantTombstone),
}

/// A tenant's fence as its record carries it: what the change left of its state, generation,
/// time and participants. Never the plans a `stopped` exclusion waits on, which hold tokens and
/// change no fence, nor the operation that wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fence {
    pub tenant: Tenant,
    pub state: FenceState,
    pub generation: u64,
    pub changed_at: u64,
    pub participants: Vec<Participant>,
}

impl Fence {
    pub fn of(record: &FenceRecord) -> Self {
        Self {
            tenant: record.tenant,
            state: record.state,
            generation: record.generation,
            changed_at: record.changed_at,
            participants: record.participants.clone(),
        }
    }
}

/// How a zone's record names its change.
const CREATED: &str = "created";
const RENAMED: &str = "renamed";
const DELETED: &str = "deleted";
/// How a fence's record names its change.
const SET: &str = "set";
const EXCLUDED: &str = "excluded";

/// Records `mutation`, of the operation `applying` names, whole, with the number the operation
/// takes of the space's `security_seq`, in the trail of its tenant, as `subject` made it. A handle
/// whose Host keeps no counter numbers nothing and records nothing of its own.
pub fn record(
    mutations: &MutationHandle,
    applying: &Applying<'_>,
    subject: Subject<'_>,
    change: &'static str,
    mutation: &Mutation,
) -> Result<(), String> {
    let Some(taken) = mutations.security_seq(applying)? else {
        return Ok(());
    };
    let (action, tenant, target, after) = match mutation {
        Mutation::Zone(ReplayedZone::Created(zone) | ReplayedZone::Renamed(zone)) => (
            ZONES,
            zone.tenant,
            crate::catalog::target::zone(zone.tenant, zone.id),
            encode(&zone.clone().public())?,
        ),
        Mutation::Zone(ReplayedZone::Deleted(tombstone)) => (
            ZONES,
            tombstone.tenant,
            crate::catalog::target::zone(tombstone.tenant, ZoneId::from_uuid(tombstone.id)),
            encode(&Tombstone {
                operation: None,
                ..tombstone.clone()
            })?,
        ),
        Mutation::Fence(fence) => (
            FENCES,
            fence.tenant,
            format!("tenant/{}", fence.tenant),
            encode(fence)?,
        ),
        Mutation::Tombstone(tombstone) => (
            TENANTS,
            tombstone.tenant,
            format!("tenant/{}", tombstone.tenant),
            encode(&TenantTombstone {
                operation: None,
                ..tombstone.clone()
            })?,
        ),
    };
    let resource = permguard_core::authz::Resource::plane_tenant(crate::PLANE, tenant).to_string();
    let facts = [
        ("change", Fact::Text(change)),
        ("after", Fact::Text(&after)),
        ("security_epoch", Fact::Uint(taken.epoch())),
        ("security_number", Fact::Uint(taken.number())),
    ];
    mutations
        .project(
            AuditEvent::new(action, subject)
                .in_operation(applying.operation_id().as_bytes(), AuditPhase::Intent)
                .with_outcome(AuditOutcome::Ok)
                .on(&target)
                .in_resource(&resource)
                .with_facts(&facts),
        )
        .map_err(|error| format!("the security trail did not take the change's record: {error}"))
}

/// The JSON a record's `after` carries.
fn encode<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|error| format!("the change did not encode: {error}"))
}

/// What a record carries of its change: its kind and the mutation whole, as `restore reconcile`
/// hands a decoder the record's facts (`permguard_host::restore::reconcile::replay_bytes`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recorded {
    change: String,
    after: String,
}

fn recorded(record: &[u8]) -> Result<Recorded, String> {
    serde_json::from_slice(record).map_err(|error| format!("a record's facts: {error}"))
}

fn after<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| format!("the {what} recorded: {error}"))
}

/// A zone the Control Plane could have written: of `platform` or an Account ID and by an id it
/// mints, which the record's types already hold, and by a valid name.
fn check_zone(name: &str) -> Result<(), String> {
    crate::catalog::validate_name(name).map_err(|error| error.to_string())
}

fn decode_zone(record: &[u8]) -> Result<Mutation, String> {
    let read = recorded(record)?;
    let change = match read.change.as_str() {
        CREATED | RENAMED => {
            let zone: Zone = after(&read.after, "zone")?;
            check_zone(&zone.name)?;
            if read.change == CREATED {
                ReplayedZone::Created(zone)
            } else {
                ReplayedZone::Renamed(zone)
            }
        }
        DELETED => {
            let tombstone: Tombstone = after(&read.after, "tombstone")?;
            check_zone(&tombstone.name)?;
            if tombstone.zone_id.is_some() {
                return Err("a zone's tombstone names no zone it is in".to_owned());
            }
            ReplayedZone::Deleted(tombstone)
        }
        other => return Err(format!("`{other}` is no change of a zone")),
    };
    Ok(Mutation::Zone(change))
}

fn decode_fence(record: &[u8]) -> Result<Mutation, String> {
    let read = recorded(record)?;
    if read.change != SET && read.change != EXCLUDED {
        return Err(format!("`{}` is no change of a fence", read.change));
    }
    let fence: Fence = after(&read.after, "fence")?;
    if fence.generation == 0 {
        return Err("a fence changed is at a generation above 0".to_owned());
    }
    Ok(Mutation::Fence(fence))
}

fn decode_tombstone(record: &[u8]) -> Result<Mutation, String> {
    let read = recorded(record)?;
    if read.change != DELETED {
        return Err(format!("`{}` is no change of a tenant", read.change));
    }
    let tombstone: TenantTombstone = after(&read.after, "tombstone")?;
    if tombstone.tenant == Tenant::Platform {
        return Err(format!(
            "the fixed tenant `{}` is never deleted",
            tombstone.tenant
        ));
    }
    after::<Vec<Participant>>(&tombstone.participants, "participants")?;
    Ok(Mutation::Tombstone(tombstone))
}

/// Registers the Control Plane's security mutation types in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Mutation>,
) -> Result<(), permguard_core::security::RegistryError> {
    use permguard_core::security::MutationType;
    registry.register(MutationType {
        name: ZONES,
        version: 1,
        decode: decode_zone,
    })?;
    registry.register(MutationType {
        name: FENCES,
        version: 1,
        decode: decode_fence,
    })?;
    registry.register(MutationType {
        name: TENANTS,
        version: 1,
        decode: decode_tombstone,
    })
}

/// The kind of change a zone's mutation is, as its record names it.
pub fn zone_change(change: &ReplayedZone) -> &'static str {
    match change {
        ReplayedZone::Created(_) => CREATED,
        ReplayedZone::Renamed(_) => RENAMED,
        ReplayedZone::Deleted(_) => DELETED,
    }
}

/// A fence set, as its record names it.
pub const FENCE_SET: &str = SET;
/// A replica excluded, as its record names it.
pub const FENCE_EXCLUDED: &str = EXCLUDED;
/// A tenant deleted, as its record names it.
pub const TENANT_DELETED: &str = DELETED;

/// The stopped Control Plane's state a replay writes: its catalog and its fences.
pub struct State {
    pub catalog: Arc<dyn Catalog>,
    pub fences: Arc<dyn FenceStore>,
}

/// Writes `mutation` back into `state`, by the operation `operation`. Each write states the
/// result, never a step from the state before, so a replay a crash interrupted runs again from
/// the snapshot's watermark and leaves the same state; no replayed change takes a number or
/// writes a record of its own.
pub fn apply(state: &State, mutation: &Mutation, operation: &str) -> Result<(), String> {
    let write = Write {
        operation: Some(operation),
        ..Write::default()
    };
    match mutation {
        Mutation::Zone(change) => state
            .catalog
            .replay_zone(change, &write)
            .map_err(|error| format!("replaying a zone: {error}")),
        Mutation::Fence(fence) => state
            .fences
            .update(fence.tenant, &mut |held| Ok(merge(held, fence)))
            .map(|_| ())
            .map_err(failed_fence),
        Mutation::Tombstone(tombstone) => state
            .catalog
            .delete_tenant_with(tombstone, &write)
            .map(|_| ())
            .map_err(|error| format!("replaying a tenant's tombstone: {error}")),
    }
}

/// Applies to `state` what `mutation`, past the last number proved, takes away: a tenant's fence
/// set to `suspended` or `deleting`, when the one held serves more. A fence opened gives, and so
/// does a replica excluded, whose acknowledgement a deletion no longer waits for. A zone made,
/// renamed or deleted takes no one's access: who may reach it is decided elsewhere, and a deletion
/// destroys what the restored Plane holds. A deleted tenant is fenced `deleting` for the same
/// reason, and its deletion run again.
pub fn take(state: &State, mutation: &Mutation) -> Result<Taken, String> {
    match mutation {
        Mutation::Zone(_) => Ok(Taken::Left(None)),
        Mutation::Fence(fence) => {
            if fence.state == FenceState::Open {
                return Ok(Taken::Left(None));
            }
            let held = tighten(state, fence)?;
            let excludes = fence.participants.iter().any(|recorded| {
                recorded.exclusion.is_some()
                    && !held.participants.iter().any(|participant| {
                        participant.is(recorded) && participant.exclusion == recorded.exclusion
                    })
            });
            Ok(if excludes {
                Taken::Left(Some(format!(
                    "the fence of the tenant {} is {}, no replica excluded: exclude it again",
                    fence.tenant,
                    held.state.as_str()
                )))
            } else {
                Taken::Applied(None)
            })
        }
        Mutation::Tombstone(tombstone) => {
            tighten(
                state,
                &Fence {
                    tenant: tombstone.tenant,
                    state: FenceState::Deleting,
                    generation: tombstone.generation,
                    changed_at: tombstone.deleted_at,
                    participants: after(&tombstone.participants, "participants")?,
                },
            )?;
            Ok(Taken::Left(Some(format!(
                "the tenant {} was deleted: it is fenced `deleting`, to be deleted again",
                tombstone.tenant
            ))))
        }
    }
}

/// Raises the fence held of `fence.tenant` to `fence.state` when that serves less, at a generation
/// no replica has acknowledged, and adds the participants it lacks, none of them past the fence:
/// what one acknowledged, cleaned or was excluded from was of a state not proved. Answers the
/// fence held then.
fn tighten(state: &State, fence: &Fence) -> Result<FenceRecord, String> {
    let updated = state.fences.update(fence.tenant, &mut |held| {
        let serves_less = matches!(
            (held.state, fence.state),
            (
                FenceState::Open,
                FenceState::Suspended | FenceState::Deleting
            ) | (FenceState::Suspended, FenceState::Deleting)
        );
        if serves_less {
            held.state = fence.state;
            held.generation = fence.generation.max(held.generation + 1);
            held.changed_at = fence.changed_at;
        }
        let mut changed = serves_less;
        for recorded in &fence.participants {
            if !held.participants.iter().any(|held| held.is(recorded)) {
                held.participants.push(Participant {
                    acknowledged: 0,
                    cleaned: false,
                    exclusion: None,
                    overdue: 0,
                    ..recorded.clone()
                });
                changed = true;
            }
        }
        Ok(changed)
    });
    updated.map(|updated| updated.record).map_err(failed_fence)
}

/// Why a fence was not written back.
fn failed_fence(failed: Failed) -> String {
    match failed {
        Failed::Refused(refused) => format!("replaying a fence: {refused:?}"),
        Failed::Store(detail) => format!("replaying a fence: {detail}"),
    }
}

/// `held` with `fence` merged in: its state, generation and time when the generation is above the
/// one held, which only rises; every participant of either kept, each with the most it
/// acknowledged, cleaned or was excluded with, so no participant is dropped (SEC-039). Answers
/// whether it changed.
fn merge(held: &mut FenceRecord, fence: &Fence) -> bool {
    let mut changed = false;
    if fence.generation > held.generation {
        held.state = fence.state;
        held.generation = fence.generation;
        held.changed_at = fence.changed_at;
        changed = true;
    }
    for recorded in &fence.participants {
        match held
            .participants
            .iter_mut()
            .find(|participant| participant.is(recorded))
        {
            Some(participant) => {
                let merged = Participant {
                    data_plane: participant.data_plane.clone(),
                    host_id: participant.host_id,
                    plane_id: participant.plane_id.clone(),
                    acknowledged: participant.acknowledged.max(recorded.acknowledged),
                    cleaned: participant.cleaned || recorded.cleaned,
                    exclusion: recorded
                        .exclusion
                        .clone()
                        .or_else(|| participant.exclusion.clone()),
                    overdue: participant.overdue.max(recorded.overdue),
                };
                if merged != *participant {
                    *participant = merged;
                    changed = true;
                }
            }
            None => {
                held.participants.push(recorded.clone());
                changed = true;
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests;
