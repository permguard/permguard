// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the memberships of this Host answer the Host itself, which names none of them: the
//! peers its key bundle projects, who proves a peer, what a reset of the identity settles and what
//! it serves without them.
//!
//! It holds the sides and what they are read with, never the facade that asks it.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::Resource;
use permguard_core::identifier::{PermguardId, Uuid};
use permguard_core::lifecycle::Degraded;
use permguard_core::{BoxFuture, ErrorClass, codes};
use permguard_host_core::manifest::{Role, Status, TaskType};

use super::{MembershipService, refusal_of};
use crate::api::Refusal;
use crate::api::identity::in_force;
use crate::api::reset::{ResetFence, ResetPart, ResetPlanned};
use crate::identity::Identity;
use crate::identity::prover::{PeerProver, ProvedPeer};
use crate::keys::bundle::{BundleError, BundledPeers, Item, MAX_PEERS, PeerFrontier};
use crate::keys::registry::Registry;
use crate::membership::contracts::POLICY_MIRROR;
use crate::membership::member::{Connector, Member, Standing, Target};
use crate::membership::reset::{self as settle, Step};
use crate::membership::{Coordinator, Held, MembershipError, Store};
use crate::operations::journal::Initiator;
use crate::operations::mutation::Engine;
use crate::time::TimeGuard;
use permguard_host_core::operations::host::{ResetEnded, ResetMembership, ResetOrphaned};

/// The membership sides of this Host, as the Host asks them.
pub struct Declared {
    sides: Vec<Arc<MembershipService>>,
    identity: Option<Arc<Identity>>,
    keys: Arc<Registry>,
    /// The assurance profile this Host declares to a coordinator: the one its volume runs under.
    assurance: String,
    time: Arc<TimeGuard>,
}

/// A required task of a member's active membership past its lease and its offline grace
/// (BUG-0437).
struct OfflineTask {
    membership_id: [u8; 16],
    task_id: String,
    task_type: TaskType,
    /// When its grace ended, Unix seconds.
    grace_until: u64,
    offline_grace_seconds: u64,
}

impl From<OfflineTask> for Degraded {
    fn from(offline: OfflineTask) -> Self {
        let membership = Uuid::from_bytes(offline.membership_id).to_string();
        let what = if offline.task_type == POLICY_MIRROR.task_type {
            "what it mirrors is not served"
        } else {
            "it takes no remote action"
        };
        Self {
            capability: format!("membership.{membership}.{}", offline.task_id),
            reason: format!(
                "the required task `{}` ({}) of membership {membership} is offline since {}: its \
                 coordinator has not leased it within the offline grace its lease policy signs \
                 (`offline_grace_seconds` {}), and {what} until a session leases it again",
                offline.task_id,
                offline.task_type.as_str(),
                permguard_core::time::to_rfc3339(
                    i64::try_from(offline.grace_until).unwrap_or(i64::MAX)
                ),
                offline.offline_grace_seconds
            ),
        }
    }
}

impl Declared {
    pub fn new(
        sides: Vec<Arc<MembershipService>>,
        identity: Option<Arc<Identity>>,
        keys: Arc<Registry>,
        assurance: String,
        time: Arc<TimeGuard>,
    ) -> Self {
        Self {
            sides,
            identity,
            keys,
            assurance,
            time,
        }
    }

    /// The Host's peer client, when it has one.
    pub fn prover(&self) -> Option<Arc<dyn PeerProver>> {
        let connector = self.sides.iter().find_map(|side| side.connector.clone())?;
        Some(Arc::new(Dialer(connector)))
    }

    /// What every side would settle, one after the other in the order of their spaces.
    fn to_settle(&self) -> Vec<([u8; 16], Held, Step)> {
        self.sides
            .iter()
            .flat_map(|side| settle::plan(&side.store))
            .collect()
    }

    /// This Host as the coordinating party.
    pub(super) fn coordinator(&self) -> Result<Coordinator<'_>, Refusal> {
        Ok(Coordinator {
            identity: in_force(self.identity.as_deref())?,
            rings: self.keys.rings(),
        })
    }

    /// This Host as the member `side` acts for, over `connector`.
    pub(super) fn acting_member<'a>(
        &'a self,
        side: &'a MembershipService,
        connector: &'a dyn Connector,
        mutations: &'a dyn Engine,
    ) -> Result<Member<'a>, Refusal> {
        Ok(Member {
            space: &side.space,
            store: &side.store,
            mutations,
            identity: in_force(self.identity.as_deref())?,
            contracts: &side.contracts,
            connector,
            declared_assurance: self.assurance.parse().map_err(|_| {
                Refusal::new(
                    ErrorClass::Internal,
                    codes::common::INTERNAL,
                    "the assurance profile in force does not read back",
                )
            })?,
            time: &self.time,
            shipping: side.shipping.as_deref(),
        })
    }

    /// The side whose coordinated memberships cover `resource`, a zone being one Control Plane's;
    /// the one side of a Host that keeps one when none covers it.
    fn coordinating_for(&self, resource: &Resource) -> Option<&MembershipService> {
        self.sides
            .iter()
            .find(|side| {
                side.store.memberships().into_iter().any(|(_, held)| {
                    held.role == Role::Coordinator
                        && held.manifest.as_ref().is_some_and(|(manifest, ..)| {
                            manifest
                                .tasks
                                .iter()
                                .any(|task| task.selector.contains(resource))
                        })
                })
            })
            .or(match self.sides.as_slice() {
                [side] => Some(side),
                _ => None,
            })
            .map(AsRef::as_ref)
    }

    /// The required tasks of the active memberships this Host holds as a member that stand
    /// `offline`: past the last lease this incarnation kept and the offline grace the manifest
    /// signs (BUG-0437). What `host status` reports as degraded until a session leases them
    /// again; a lease that cannot be read is logged where the lapse is judged and left out here.
    pub fn degraded(&self) -> Vec<Degraded> {
        let Some(identity) = self
            .identity
            .as_deref()
            .filter(|identity| !identity.is_retired())
        else {
            return Vec::new();
        };
        let boot_id = identity.boot_id();
        let now = self.time.now_secs();
        self.sides
            .iter()
            .flat_map(|side| offline_tasks(side, &boot_id, now))
            .map(Into::into)
            .collect()
    }
}

impl BundledPeers for Declared {
    fn seq(&self, resource: &Resource) -> Option<u64> {
        self.coordinating_for(resource).map(|side| side.store.seq())
    }

    /// Those this Host coordinates, active, not past their `not_after`, one of their tasks
    /// covering `resource`, the member's identity held; each with its peer item, carrying only
    /// the statements its manifest pins.
    fn at(
        &self,
        resource: &Resource,
        seq: u64,
        issued_at: u64,
    ) -> Result<(Vec<PeerFrontier>, Vec<Item>), BundleError> {
        let Some(side) = self.coordinating_for(resource) else {
            return Ok((Vec::new(), Vec::new()));
        };
        let mut projected: Vec<(PeerFrontier, Item)> = Vec::new();
        for (request, manifest, envelope, digest, coordinator) in side.store.coordinated_at(seq) {
            let covered = manifest
                .tasks
                .iter()
                .any(|task| task.selector.contains(resource));
            let Some(presentation) = request.identity.clone() else {
                continue;
            };
            if manifest.status != Status::Active || manifest.not_after <= issued_at || !covered {
                continue;
            }
            projected.push((
                PeerFrontier {
                    membership_id: manifest.membership_id,
                    epoch: manifest.epoch,
                    manifest_digest: *digest.raw(),
                },
                Item::Peer {
                    manifest: envelope,
                    presentation,
                    coordinator,
                },
            ));
        }
        if projected.len() > MAX_PEERS {
            return Err(BundleError::Malformed(format!(
                "a bundle projects at most {MAX_PEERS} memberships: ask for a narrower resource"
            )));
        }
        projected.sort_by_key(|(entry, _)| entry.membership_id);
        Ok(projected.into_iter().unzip())
    }
}

/// The Host's one peer client, which every side of its memberships is given.
struct Dialer(Arc<dyn Connector>);

impl PeerProver for Dialer {
    fn prove(
        &self,
        address: String,
        identifier: PermguardId,
    ) -> BoxFuture<'_, Result<ProvedPeer, crate::refusal::Refusal>> {
        self.0.prove(Target {
            address,
            identifier,
            space: None,
            coordinator: None,
        })
    }
}

impl ResetPart for Declared {
    fn catch_up(&self) {
        for side in &self.sides {
            side.store.catch_up();
        }
    }

    fn planned(&self) -> ResetPlanned {
        let planned = self.to_settle();
        ResetPlanned {
            digest: settle::digest_target(&planned),
            memberships: planned
                .iter()
                .map(|(id, held, step)| reset_membership(id, held, *step))
                .collect(),
        }
    }

    fn fence(&self) -> Result<Box<dyn ResetFence + '_>, Refusal> {
        Ok(Box::new(Settling {
            fences: self
                .sides
                .iter()
                .map(|side| Fence::take(&side.store))
                .collect::<Result<_, _>>()
                .map_err(refusal_of)?,
            memberships: self,
            planned: Vec::new(),
            ended: Vec::new(),
            unreached: Vec::new(),
        }))
    }
}

/// A run of a reset over the memberships of every side.
struct Settling<'a> {
    memberships: &'a Declared,
    fences: Vec<Fence<'a>>,
    planned: Vec<([u8; 16], Held, Step)>,
    ended: Vec<ResetEnded>,
    unreached: Vec<[u8; 16]>,
}

impl ResetFence for Settling<'_> {
    fn plan(&mut self) -> String {
        self.planned = self.memberships.to_settle();
        settle::digest_target(&self.planned)
    }

    fn preflight(&self, now: u64) -> Result<(), Refusal> {
        let coordinator = self.memberships.coordinator()?;
        for side in &self.memberships.sides {
            settle::preflight(&side.store, &coordinator, now).map_err(refusal_of)?;
        }
        Ok(())
    }

    fn holds(&self) -> Result<(), Refusal> {
        for side in &self.memberships.sides {
            side.store.fence_holds().map_err(refusal_of)?;
        }
        Ok(())
    }

    fn revoke_remote<'a>(
        &'a mut self,
        mutations: &'a dyn Engine,
        initiator: &'a Initiator,
    ) -> BoxFuture<'a, Result<Vec<ResetOrphaned>, Refusal>> {
        Box::pin(async move {
            let mut unreached = Vec::new();
            for (id, held, step) in &self.planned {
                if *step != Step::RevokeRemote {
                    continue;
                }
                let Some(side) = self
                    .memberships
                    .sides
                    .iter()
                    .find(|side| side.store.membership(id).is_some())
                else {
                    continue;
                };
                let answered = match side.connector.as_deref() {
                    Some(connector) => {
                        self.memberships
                            .acting_member(side, connector, mutations)?
                            .revoke(initiator.clone(), id)
                            .await
                    }
                    None => Err(MembershipError::Remote {
                        code: codes::host::PEER_CLIENT_UNCONFIGURED.to_owned(),
                        reason: "this Host has no peer client".to_owned(),
                    }),
                };
                match answered {
                    Ok(revoked) => self.ended.push(reset_ended(&revoked)),
                    Err(error) => {
                        tracing::warn!(
                            event.name = "host.identity_reset_unacknowledged",
                            component = crate::api::COMPONENT,
                            membership_id = %Uuid::from_bytes(*id),
                            error = %error,
                            "a coordinator did not acknowledge the revocation a reset asked for"
                        );
                        self.unreached.push(*id);
                        unreached.push(reset_orphaned(held));
                    }
                }
            }
            Ok(unreached)
        })
    }

    fn hold(&mut self) {
        for fence in &mut self.fences {
            fence.held = true;
        }
    }

    fn end(
        &mut self,
        mutations: &dyn Engine,
        initiator: &Initiator,
        now: u64,
    ) -> Result<(Vec<ResetEnded>, Vec<ResetOrphaned>), Refusal> {
        let coordinator = self.memberships.coordinator()?;
        let mut orphaned = Vec::new();
        for side in &self.memberships.sides {
            for held in
                settle::end_coordinated(&side.store, mutations, &coordinator, initiator, now)
                    .map_err(refusal_of)?
            {
                self.ended.push(reset_ended(&held));
            }
            let ids: Vec<[u8; 16]> = self
                .unreached
                .iter()
                .copied()
                .filter(|id| side.store.membership(id).is_some())
                .collect();
            orphaned.extend(
                settle::orphan(&side.store, mutations, &ids, initiator, now)
                    .map_err(refusal_of)?
                    .iter()
                    .map(reset_orphaned),
            );
        }
        Ok((std::mem::take(&mut self.ended), orphaned))
    }

    fn release(&self) {
        for side in &self.memberships.sides {
            side.store.release_shared_fence();
        }
    }
}

/// The fence of one side: lifted when dropped, unless it is held.
struct Fence<'a> {
    store: &'a Store,
    held: bool,
}

impl<'a> Fence<'a> {
    /// Fences `store`, in every instance on a store they share; a fence an earlier run left held
    /// stays held whatever this run does. A fence that cannot be taken refuses the run.
    fn take(store: &'a Store) -> Result<Self, MembershipError> {
        let held = store.is_fenced();
        store.fence()?;
        Ok(Self { store, held })
    }
}

impl Drop for Fence<'_> {
    fn drop(&mut self) {
        if !self.held {
            self.store.unfence();
        }
    }
}

fn reset_membership(id: &[u8; 16], held: &Held, step: Step) -> ResetMembership {
    let peer = match held.role {
        Role::Coordinator => &held.request.member,
        Role::Member => &held.request.coordinator,
    };
    ResetMembership {
        membership_id: Uuid::from_bytes(*id).to_string(),
        role: held.role.as_str().to_owned(),
        status: held.status.as_str().to_owned(),
        peer: peer.into(),
        address: held.request.coordinator_address.clone(),
        step: step.as_str().to_owned(),
    }
}

fn reset_ended(held: &Held) -> ResetEnded {
    ResetEnded {
        membership_id: Uuid::from_bytes(held.request.membership_id).to_string(),
        role: held.role.as_str().to_owned(),
        status: held.status.as_str().to_owned(),
        epoch: held.epoch(),
        manifest: held
            .manifest
            .as_ref()
            .map(|(_, envelope, _)| URL_SAFE_NO_PAD.encode(envelope)),
    }
}

fn reset_orphaned(held: &Held) -> ResetOrphaned {
    ResetOrphaned {
        membership_id: Uuid::from_bytes(held.request.membership_id).to_string(),
        coordinator: (&held.request.coordinator).into(),
        address: held.request.coordinator_address.clone(),
    }
}

fn offline_tasks(side: &MembershipService, boot_id: &[u8; 16], now: u64) -> Vec<OfflineTask> {
    let mut offline = Vec::new();
    for (id, held) in side.store.memberships() {
        let Some((manifest, ..)) = &held.manifest else {
            continue;
        };
        if held.role != Role::Member || held.status != Status::Active {
            continue;
        }
        for task in manifest.tasks.iter().filter(|task| task.required) {
            let Ok(Some(bounds)) = Member::lease_bounds(&side.store, &id, &task.task_id, boot_id)
            else {
                continue;
            };
            if bounds.standing(now) == Standing::Offline {
                offline.push(OfflineTask {
                    membership_id: id,
                    task_id: task.task_id.clone(),
                    task_type: task.task_type,
                    grace_until: bounds.grace_until,
                    offline_grace_seconds: manifest.lease_policy.offline_grace_seconds,
                });
            }
        }
    }
    offline
}
