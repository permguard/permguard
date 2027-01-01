// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host serves of its memberships: the sessions its members open, and the Operations API it
//! is administered by.

use permguard_host::membership::contracts::ZONE_SECRETS;
use permguard_host::tasks::contracts::ContractRole;
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::planes::settings::FollowedControl;
use permguard_host::api::members::{MembershipService, MembershipsApi};
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{HostApi, Replay};
use permguard_host::backend::Shared;
use permguard_host::composition::{ArrivalsRelayed, Backend, Declaration, StreamShipping};
use permguard_host::membership::appraisal::Appraisal;
use permguard_host::membership::local::{LocalKeys, LocalShipping, LocalTask};
use permguard_host::membership::registrations::Registering;
use permguard_host::membership::service::Coordinating;
use permguard_host::membership::task::{LiveSessions, SharedSessions, TaskHandlers, Tasks};
use permguard_host::session::CoordinatingSpace;
use permguard_host::spaces::Space;
use permguard_host::streams::Served as Streams;
use permguard_host::tasks::contracts::Contracts;
use permguard_host::tasks::watch::{Hub, Relayed};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::operations::host::Assurance;

use super::super::Composition;
use super::super::capabilities::Capabilities;
use super::super::context::HostContext;
use super::super::identity::{Identified, by_key};
use super::super::storage::OpenedStorage;
use crate::task_slots::TaskSlots;

/// The memberships of this Host, served.
pub(in crate::composition) struct Served {
    /// The memberships over the Operations API facade (WP-2.5), which serve a ledger under them for
    /// the Plane that provides `policy.mirror` (WP-4.4); `None` on a Host that has no listener for
    /// it and follows no Control Plane.
    pub(in crate::composition) api: Option<Arc<MembershipsApi>>,
    /// The coordinating sides, whose silent members the dormancy pass suspends (WP-4.6).
    pub(in crate::composition) coordinating: Vec<Arc<Coordinating>>,
    /// The open task sessions of each Control Plane's space: what its registrar reads to tell
    /// another boot beside a live session (Key registration, SEC-007).
    pub(in crate::composition) live: BTreeMap<PlaneId, Arc<LiveSessions>>,
    /// Whether an embedded Host opens sessions, one of its spaces following a Control Plane.
    pub(in crate::composition) dials_out: bool,
    /// What listens to the instances this one shares its backend with, for as long as it is held:
    /// the batches their consumers acknowledge, and the hints of their watches.
    _heard: Heard,
    pub(in crate::composition) hub: Arc<Hub>,
    /// What each Plane fills with the handlers of its own tasks.
    pub(in crate::composition) task_slots: TaskSlots,
}

/// The listening to the other instances of a shared backend.
struct Heard {
    _arrivals: Vec<Box<dyn Any + Send + Sync>>,
    _hints: Option<Box<dyn Any + Send + Sync>>,
}

/// The Control Planes' spaces, as they coordinate their members.
#[derive(Default)]
struct Coordinated {
    sides: Vec<Arc<Coordinating>>,
    live: BTreeMap<PlaneId, Arc<LiveSessions>>,
}

/// Where what reaches a coordinating space goes: each task to its slot, each watch to the hub.
#[derive(Clone, Copy)]
struct TaskRoutes<'a> {
    task_slots: &'a TaskSlots,
    hub: &'a Arc<Hub>,
}

/// What an enrollment is approved by: the tasks this Host can take a part in, and the policy the
/// member's assurance is appraised under.
struct Approving {
    contracts: Arc<Contracts>,
    appraisal: Appraisal,
}

/// Serves the memberships `capabilities` opened, to who `context` authorizes.
pub(in crate::composition) fn serve(
    composition: &Composition,
    declared: &[Declaration],
    context: &HostContext<'_>,
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
) -> Result<Served> {
    let config = &identified.config;
    // The handlers of the tasks a coordinating Plane answers are its own, and it is composed
    // after the task sessions: each task of each such space routes to a slot its Plane fills
    // (WP-7.12). The watches' hub is shared the same way, so a commit's hint reaches every
    // watch of the ledger.
    let task_slots = TaskSlots::new(
        capabilities.memberships.sides.coordinating().map(|side| {
            let plane_id = side.space.plane_id();
            let own = identified
                .placed
                .iter()
                .find(|placed| placed.space.plane_id() == plane_id)
                .and_then(|placed| {
                    declared
                        .iter()
                        .find(|declaration| declaration.plane() == placed.served.plane)
                });
            (plane_id, own.cloned())
        }),
        declared
            .iter()
            .filter(|declaration| {
                identified
                    .placed
                    .iter()
                    .all(|placed| placed.served.plane != declaration.plane())
            })
            .cloned(),
    );
    let hub = Arc::new(Hub::default());
    let shared = storage.backend.shared();
    let heard = heard(
        shared.and_then(Shared::handle),
        shared.and_then(Shared::handle),
        capabilities.planes.all.as_deref(),
        &hub,
    );
    // A member opens every session, so it needs no listener to be one (`1-architecture/3`, A
    // member with no listener): a Host embedded in an application composes the same membership
    // side with no ingress when one of its Data Planes follows a Control Plane, each session
    // showing that space's credential. A served Host composes it beside its listener.
    let dials_out = config.is_embedded()
        && identified
            .placed
            .iter()
            .try_fold(false, |follows, placed| {
                followed_of(identified, &placed.space).map(|followed| follows || followed.is_some())
            })?;
    let (api, coordinated) =
        if config.admin_addr().is_some() || config.peer_addr().is_some() || dials_out {
            let (api, coordinated) = operations_api(
                composition,
                context,
                storage,
                identified,
                capabilities,
                TaskRoutes {
                    task_slots: &task_slots,
                    hub: &hub,
                },
            )?;
            (Some(Arc::new(api)), coordinated)
        } else {
            (None, Coordinated::default())
        };
    Ok(Served {
        api,
        coordinating: coordinated.sides,
        live: coordinated.live,
        dials_out,
        _heard: heard,
        hub,
        task_slots,
    })
}

/// Listens to the instances this one shares its backend with, over the relays `hints` and `arrivals`
/// of that backend: none on a volume, which is one process's.
fn heard(
    hints: Option<Arc<Relayed>>,
    arrivals: Option<Arc<ArrivalsRelayed>>,
    streams: Option<&Streams>,
    hub: &Arc<Hub>,
) -> Heard {
    // On a backend other instances share, a hint published here reaches the watches they
    // hold, and theirs the ones held here (WP-28.4); the listening lasts as the Host serves.
    let hints = hints.map(|relayed| {
        hub.relay_to(Arc::clone(&relayed.0));
        relayed.0.listen(Arc::downgrade(hub))
    });
    // On a backend other instances share, a batch a consumer here acknowledges wakes the tails
    // waiting on them, and theirs the ones waiting here (iteration 04, WP-33.2).
    let arrivals = streams
        .into_iter()
        .flat_map(Streams::consumers)
        .filter_map(|(name, consumer)| {
            let relayed = arrivals.as_ref()?;
            // A stream is announced by its type alone.
            let stream = name.rsplit_once('/').map_or(name, |(_, of_type)| of_type);
            let announced = stream.to_owned();
            let relay = Arc::clone(&relayed.0);
            consumer.relay_to(Arc::new(move || relay.send(&announced)));
            let (stream, consumer) = (stream.to_owned(), Arc::clone(consumer));
            Some(relayed.0.listen(Box::new(move |announced| {
                if announced == stream {
                    consumer.heard();
                }
            })))
        })
        .collect();
    Heard {
        _arrivals: arrivals,
        _hints: hints,
    }
}

/// The Operations API facade (WP-2.5), when the deployment has an Operations API: the replay
/// journal on the volume, the grant store, every ring this process composes and the lifecycle,
/// built once and served by both transports. Without `admin.addr` nothing is opened: a volume
/// without a listener keeps no replay window.
///
/// Answered with the spaces it coordinates, whose tasks and watches `routes` names.
fn operations_api(
    composition: &Composition,
    context: &HostContext<'_>,
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    routes: TaskRoutes<'_>,
) -> Result<(MembershipsApi, Coordinated)> {
    let (time, config) = (&storage.time, &identified.config);
    let memberships = &capabilities.memberships;
    let (trails, trust) = (&identified.trails, &context.authority.trust);
    let (host_streams, slots) = (&capabilities.planes.streams, &capabilities.slots);
    let replay = opened_replay(storage, identified)?;
    // Without a Control Plane's space this Host serves no zone keys: it does not offer the
    // coordinator's side of `zone.secrets`, so an approval naming it is refused
    // `task_unserved` instead of signing a task nothing can deliver (BUG-0096).
    let contracts = if memberships.coordinators.is_empty() {
        Arc::new(
            (*memberships.contracts)
                .clone()
                .without(&ZONE_SECRETS, ContractRole::Provider),
        )
    } else {
        Arc::clone(&memberships.contracts)
    };
    // The appraisal policy configured; no verifier ships, so `attested` is refused until a
    // composition registers one (WP-4.2, owner decision).
    let appraisal = Appraisal::new(
        permguard_host::membership::appraisal::Policy::new(
            config.membership_appraisal_controls().clone(),
            config.membership_appraisal_max_binding(),
        ),
        permguard_host::membership::appraisal::Verifiers::default(),
    );
    let approving = Approving {
        contracts,
        appraisal,
    };
    let (spaces, coordinated) = coordinated(
        context,
        storage,
        identified,
        capabilities,
        &approving,
        routes,
    )?;
    let session_context = permguard_host::session::Context {
        time: Arc::clone(time),
        audit: Some(Arc::clone(trails)),
        metrics: context.server.metrics().clone(),
    };
    // How this Host, as a member, reaches the Control Planes its spaces follow: each
    // session with the token of the space it acts for. The connection itself is an
    // adapter's: without one composed, this Host reaches no coordinator.
    let connector = composition
        .peer_connector
        .as_ref()
        .map(|connect| connect(config, &context.server))
        .transpose()
        .context("building how this Host reaches the Control Planes its spaces follow")?;
    let api = HostApi::new(permguard_host::api::Composition {
        authorization: Arc::clone(&context.authority.authorization),
        replay,
        keys: Arc::clone(&capabilities.rings.registry),
        health: context.server.health().clone(),
        // The profile in force, the controls added and the relaxations the values amount
        // to: the block discovery publishes too (WP-2.8).
        assurance: Assurance::of(&config.assurance().report(&config.relaxations_in_force())),
        // The settings, and the public grants beside them (BUG-0202): a structured section
        // with no variable, read from the file the authorization was built from.
        effective: permguard_host::api::config::effective(config.effective_settings())
            .with_public_grants(context.authority.public.iter().map(|grant| {
                permguard_host_core::operations::host::PublicGrant {
                    operations: grant.operations.clone(),
                    selector: grant.selector.to_string(),
                    resource_types: grant.resource_types.clone(),
                }
            })),
        // The trail every Operations API mutation is recorded in, as the audit routes name
        // it (BUG-0095): never the name of the sink.
        trail: format!(
            "{}:{}",
            permguard_host::audit::Class::Security.as_str(),
            permguard_host::audit::HOST
        ),
        mutations: Some(Arc::clone(&identified.mutations)),
        identity: Some(Arc::clone(&identified.identity)),
        time: Arc::clone(time),
        // What the listener's configuration amounts to for membership sessions, the PeerChannel
        // refusing when it serves none.
        peer_sessions: config.peer_sessions(),
        // Every listener and what it demands of its clients (WP-2.11), as discovery
        // publishes them.
        listeners: match &composition.listeners {
            Some(report) => report(config),
            None => Vec::new(),
        },
        audit: Some(Arc::clone(trails)),
    });
    let streams = &capabilities.planes.all;
    let api = match streams {
        Some(streams) => api.with_streams(Arc::new(streams.reads())),
        None => api,
    };
    // The Audit and Inventory Planes of this Host, as its Peer API serves them.
    let api = api.with_peer_planes(Arc::clone(&context.exchange.peer_planes));
    // The spaces of this Host, what a call about a space's own key sets is checked against.
    let api = api.with_spaces(
        by_key(&identified.placed)
            .into_iter()
            .map(|placed| placed.space.clone())
            .collect(),
    );
    // Every stream the Host ships, judged by a drain, a reset and the shipping watch.
    let api = match streams {
        Some(streams) => api.with_shipping(Arc::clone(streams) as Arc<dyn StreamShipping>),
        None => api,
    };
    // The volume a drain receipt names (TD-2).
    let api = match storage.backend.open() {
        Backend::Volume(volume) => api.with_volume(volume.id(), volume.generation()),
        Backend::Shared(_) => api,
    };
    // An approval stands for its ttl, and while the approver's token is valid (BUG-0099).
    let api = api.with_approvals(
        config.dual_control_approval_ttl(),
        Arc::clone(trust) as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
    );
    // The Authority Plane's Host identity an operator confirms (`host authority trust`).
    let api = api.with_authority(Arc::clone(trust));
    // Each space's credential (`permguard host credential show`).
    let api = api.with_credentials(identified.credentials.clone());
    // The application-consistent snapshot's barrier (WP-7.8), on either backend.
    let api = match &capabilities.backups {
        Some(backups) => api.with_backups(
            Arc::clone(backups),
            config.backup_recovery_key_id().map(str::to_owned),
            config.backup_encryption_profile().map(str::to_owned),
        ),
        None => api,
    };
    let api = Arc::new(api);
    // The membership side of each space: a Control Plane's coordinates, a Data
    // Plane's follows its Control Plane (Host Space Capabilities, Membership sides).
    let sides = memberships
        .sides
        .iter()
        .map(|side| {
            let plane_id = side.space.plane_id();
            let served = host_streams.of_space(&plane_id);
            Ok(Arc::new(MembershipService {
                space: side.space.clone(),
                // The Control Plane a Data Plane's side follows and joins.
                control: followed_of(identified, &side.space)?,
                store: Arc::clone(&side.store),
                contracts: Arc::clone(&approving.contracts),
                connector: connector.clone(),
                appraisal: approving.appraisal.clone(),
                live: coordinated.live.get(&plane_id).cloned().unwrap_or_default(),
                // The batches its ship tasks deliver (WP-5.4).
                shipping: served.map(|engine| Arc::clone(engine) as Arc<dyn StreamShipping>),
                // The origins' history its `events.import` tasks deliver, into this
                // space's event consumer, for the ledgers a shared consistency mode
                // names (WP-6.2c2a).
                importing: served
                    .and_then(|served| served.imported())
                    .zip(slots.import_receipts.get(&plane_id))
                    .and_then(|(imported, receipts)| {
                        imported.ledgers.clone().map(|ledgers| {
                            Arc::new(permguard_host::membership::member::import::Importing {
                                engine: Arc::clone(&imported.engine),
                                ledgers,
                                receipt: Arc::clone(receipts)
                                    as Arc<dyn permguard_host::composition::RunReceipt>,
                            })
                        })
                    }),
            }))
        })
        .collect::<Result<_>>()?;
    // Membership sessions: the Control Plane spaces a session reaches by its token's `aud`.
    let sessions = PeerSessions {
        context: Some(session_context),
        spaces,
    };
    let memberships = MembershipsApi::new(Arc::clone(&api), sides, sessions);
    // The gaps of the history each space imports, which an operator accepts (BUG-0128).
    let memberships = host_streams
        .by_space()
        .filter_map(|(_, served)| served.imported())
        .fold(memberships, |api, imported| {
            api.with_imports(Arc::clone(&imported.engine))
        });
    let memberships = match local_shipping(identified, capabilities, &approving.contracts) {
        Some(local) => memberships.with_local_shipping(local),
        None => memberships,
    };
    // What the Host asks its memberships, held before anything serves it.
    api.with_parts(vec![memberships.answers()])
        .map_err(anyhow::Error::msg)?;
    Ok((memberships, coordinated))
}

/// The replay journal, its plans recovered.
fn opened_replay(storage: &OpenedStorage, identified: &Identified) -> Result<Replay> {
    let time = &storage.time;
    let (replay, truncated): (Arc<dyn permguard_host::api::replay::ReplayStore>, u64) =
        match storage.backend.open() {
            Backend::Volume(volume) => {
                let (replay, recovery) =
                    permguard_host::api::replay::files::FileReplay::open(volume, time.now_secs())
                        .with_context(|| {
                        format!(
                            "opening the replay journal on {}",
                            volume.host().path().display()
                        )
                    })?;
                (Arc::new(replay), recovery.truncated_bytes)
            }
            Backend::Shared(shared) => (Arc::clone(&shared.plans), 0),
        };
    let replay = Replay::new(replay).with_time(Arc::clone(time));
    // An approval a crash left open is committed when its frame is durable (WP-3.9).
    identified
        .mutations
        .recover(&replay)
        .map_err(anyhow::Error::msg)
        .context("recovering the plans' mutations a crash left open")?;
    tracing::info!(
        event.name = "operations_api.replay_opened",
        component = "server",
        held = replay.held().context("reading the replay window")?,
        recovered_truncated_bytes = truncated,
        "the replay journal is open"
    );
    Ok(replay)
}

/// The open task sessions, shared by the PeerChannel and the sessions route. A contract
/// the Planes declared answers `not_served_yet` until its package registers the handler
/// (WP-4.4, owner decision). Each Control Plane's space its own: its handlers, its
/// slots and its sessions, over its own side of the memberships (Host Space
/// Capabilities, Membership sides).
///
/// Answered with each space as the Peer API, which holds it from then on, routes a session to it.
fn coordinated(
    context: &HostContext<'_>,
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    approving: &Approving,
    routes: TaskRoutes<'_>,
) -> Result<(Vec<CoordinatingSpace>, Coordinated)> {
    let time = &storage.time;
    let slots = &capabilities.slots;
    let mut spaces = Vec::new();
    let mut coordinated = Coordinated::default();
    for side in capabilities.memberships.sides.coordinating() {
        let plane_id = side.space.plane_id();
        // The space's registrations: the keys its members registered here, what their batches and
        // checkpoints verify under (Key registration).
        let registrations = slots
            .registrations
            .get(&plane_id)
            .cloned()
            .with_context(|| {
                format!("no registrations composed for {}", side.space.identifier())
            })?;
        let member_keys =
            Arc::clone(&registrations) as Arc<dyn permguard_host::composition::MemberKeys>;
        // The tenant fences of the Control Plane whose side this is.
        let fences = slots.fences.get(&plane_id).cloned().with_context(|| {
            format!("no tenant fences composed for {}", side.space.identifier())
        })?;
        // The Host serves `zone.secrets` itself, each Control Plane's space with the zone
        // roots it keeps by tenant (WP-4.7).
        let mut handlers = TaskHandlers::default();
        if let Some(coordinator) = capabilities
            .memberships
            .coordinators
            .get(&plane_id)
            .cloned()
        {
            handlers = permguard_host::membership::zone::ZoneSecrets {
                coordinator,
                store: Arc::clone(&side.store),
                time: Arc::clone(time),
                fences,
            }
            .served_by(handlers)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        }
        // The ingest of the tasks that ship this space's streams, on the consumers its Plane
        // opened (WP-5.3).
        if let (Some(served), Some(receipts)) = (
            capabilities.planes.streams.of_space(&plane_id),
            slots.run_receipts.get(&plane_id),
        ) {
            for (_, consumer) in served.consumers() {
                let Some((task, version)) = consumer.shipped_by() else {
                    continue;
                };
                let ingest = Arc::clone(consumer).ingest(
                    Arc::clone(&member_keys),
                    Some(Arc::clone(receipts) as Arc<dyn permguard_host::composition::RunReceipt>),
                );
                handlers = handlers
                    .register(task, version, ingest)
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
            }
        }
        // What is left of the tasks its Plane answers is the Plane's own.
        let handlers = routes.task_slots.served_by(&plane_id, handlers)?;
        // On a backend other instances share, the open sessions are every instance's: the
        // clone alarm meets an incarnation another instance holds (WP-28.4).
        let live = storage
            .backend
            .shared()
            .and_then(|shared| shared.handle::<SharedSessions>())
            .map_or_else(Arc::default, |sessions| {
                Arc::new(LiveSessions::shared((sessions.0)(plane_id)))
            });
        let tasks = Arc::new(Tasks {
            live,
            appraisal: Arc::new(approving.appraisal.clone()),
            handlers,
            hub: Arc::clone(routes.hub),
            // A member restarted while a cut path kept its old sessions open is refused
            // until the Operations API drops them, not taken for a clone (BUG-0411).
            clone_grace: identified.config.limits().dead_peer_noticed_within(),
            ..Tasks::default()
        });
        coordinated.live.insert(plane_id, Arc::clone(&tasks.live));
        // What a coordinator serves on a proven session: an enrollment, a manifest fetch,
        // a revocation asked by its member, and its task sessions.
        let coordinating = Arc::new(Coordinating {
            space: side.space.clone(),
            store: Arc::clone(&side.store),
            mutations: Arc::clone(&identified.mutations),
            identity: Arc::clone(&identified.identity),
            keys: Arc::clone(&capabilities.rings.registry),
            contracts: Arc::clone(&approving.contracts),
            time: Arc::clone(time),
            tasks,
        });
        // The Hosts its Control Plane learns are revoked, suspended here.
        if let Some(slot) = slots.revocations.get(&plane_id) {
            slot.fill(
                Arc::clone(&coordinating) as Arc<dyn permguard_host::composition::RevokedHosts>
            )
            .map_err(anyhow::Error::msg)?;
        }
        // The space as its Peer API routes a session to it by the token's `aud`: its
        // registrations, its side of the memberships, and its credential, what signs the
        // first-contact proof each session opens with.
        let credential = identified
            .credentials
            .iter()
            .find(|credential| credential.space == Some(plane_id))
            .and_then(|credential| {
                permguard_host::first_contact::SigningCredential::of(
                    credential,
                    context.exchange.svid_keys.as_ref(),
                )
            })
            .with_context(|| {
                format!(
                    "{} has no credential to prove its identifier with in its sessions",
                    side.space.identifier()
                )
            })?;
        // Its Peer API serves its registrations from now on, refused until its Plane opens them.
        context.exchange.peer_planes.publish(Arc::new(Registering {
            identifier: side.space.identifier().clone(),
            registrations: Arc::clone(&registrations),
        }));
        spaces.push(CoordinatingSpace {
            identifier: side.space.identifier().clone(),
            plane_id,
            registrations,
            service: Arc::clone(&coordinating) as Arc<dyn permguard_host::session::Service>,
            credential,
        });
        coordinated.sides.push(coordinating);
    }
    Ok((spaces, coordinated))
}

/// A Host running one coordinating space and one that follows ships the streams of the
/// second to the consumers of the first through local tasks, verified under the ring the
/// streams are signed under, the second's own: what the first's public reads answer from,
/// with no membership. A space beside several coordinating ones follows one of them
/// through a membership of its own, never a local task.
fn local_shipping(
    identified: &Identified,
    capabilities: &Capabilities,
    contracts: &Contracts,
) -> Option<Arc<LocalShipping>> {
    let sides = &capabilities.memberships.sides;
    let streams = &capabilities.planes.streams;
    let coordinating: Vec<_> = sides
        .coordinating()
        .map(|side| side.space.plane_id())
        .collect();
    let following: Vec<_> = sides
        .following()
        .map(|side| side.space.plane_id())
        .collect();
    let ([to], [from]) = (coordinating.as_slice(), following.as_slice()) else {
        return None;
    };
    let receipts = capabilities.slots.run_receipts.get(to)?;
    let (consumers, engine) = (streams.of_space(to)?, streams.of_space(from)?);
    let shipped: Vec<_> = consumers
        .consumers()
        .filter_map(|(_, consumer)| Some((consumer.shipped_by()?, consumer)))
        .collect();
    let ring = shipped
        .iter()
        .find(|((task, version), _)| contracts.known(*task, *version).is_some())
        .and_then(|(_, consumer)| capabilities.rings.kept(consumer.ring()))?;
    let keys: Arc<dyn permguard_host::composition::MemberKeys> = Arc::new(LocalKeys {
        ring: Arc::clone(&ring),
    });
    let ingests: Vec<LocalTask> = shipped
        .into_iter()
        .map(|(task, consumer)| {
            let receipts = Arc::clone(receipts) as Arc<dyn permguard_host::composition::RunReceipt>;
            (
                task,
                Arc::clone(consumer).ingest(Arc::clone(&keys), Some(receipts)),
            )
        })
        .collect();
    Some(Arc::new(LocalShipping::new(
        Arc::clone(engine) as Arc<dyn StreamShipping>,
        ingests,
        identified.identity.host_id(),
        ring,
    )))
}

/// The Control Plane each Data Plane's space follows, `dataPlane.control` of its own entry:
/// the entry's configuration, one of a list as well as the only one.
fn followed_of(identified: &Identified, space: &Space) -> Result<Option<FollowedControl>> {
    match identified
        .placed
        .iter()
        .find(|placed| placed.space.plane_id() == space.plane_id())
    {
        Some(placed) if space.kind() == permguard_core::identifier::Kind::DataPlane => {
            permguard_core::planes::settings::followed_control(&placed.served.config)
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::membership::contracts::POLICY_MIRROR;
    use std::sync::{Mutex, Weak};

    use permguard_core::authz::Resource;
    use permguard_host::composition::ArrivalRelay;
    use permguard_host::tasks::watch::Relay;
    use permguard_host::tasks::watch::WatchHint;
    use permguard_host_core::manifest::TaskType;

    use super::*;
    use crate::streams::tests::Empty;

    /// What is called with each stream another instance announces.
    type Heeds = Box<dyn Fn(&str) + Send + Sync>;

    /// A backend two instances share, as the other one sees it: what this one sent, and who
    /// listens here for as long as its listening is held.
    #[derive(Default)]
    struct Elsewhere {
        sent: Mutex<Vec<String>>,
        listening: Mutex<Vec<(Weak<()>, Heeds)>>,
    }

    impl Elsewhere {
        fn listened_to_by(&self, heeds: Heeds) -> Box<dyn Any + Send + Sync> {
            let held = Arc::new(());
            let listening = (Arc::downgrade(&held), heeds);
            self.listening.lock().expect("held").push(listening);
            Box::new(held)
        }

        /// The other instance announces `stream`: how many listened.
        fn announces(&self, stream: &str) -> usize {
            let listening = self.listening.lock().expect("held");
            listening
                .iter()
                .filter(|(held, _)| held.strong_count() > 0)
                .map(|(_, heeds)| heeds(stream))
                .count()
        }
    }

    impl ArrivalRelay for Elsewhere {
        fn send(&self, stream: &str) {
            self.sent.lock().expect("held").push(stream.to_owned());
        }

        fn listen(&self, heard: Heeds) -> Box<dyn Any + Send + Sync> {
            self.listened_to_by(heard)
        }
    }

    impl Relay for Elsewhere {
        fn send(&self, _: TaskType, _: &Resource, hint: &WatchHint) {
            self.sent.lock().expect("held").push(hint.key.clone());
        }

        fn listen(&self, _: Weak<Hub>) -> Box<dyn Any + Send + Sync> {
            self.listened_to_by(Box::new(|_| {}))
        }
    }

    /// WP-28.4, WP-33.2: on a shared backend a Host listens to the hints and the arrivals of the
    /// other instances for as long as it is served, each arrival heard by the consumers of its
    /// stream alone, and tells them its own hints.
    #[test]
    fn the_other_instances_are_listened_to_for_as_long_as_it_is_held() {
        let (hints, arrivals) = (
            Arc::new(Elsewhere::default()),
            Arc::new(Elsewhere::default()),
        );
        let (decisions, events) = (
            Arc::new(Empty::of("control", "decisions")),
            Arc::new(Empty::of("control", "events")),
        );
        let streams = Streams::default()
            .with_consumer("control/decisions", Arc::clone(&decisions) as _)
            .with_consumer("control/events", Arc::clone(&events) as _);
        let hub = Arc::new(Hub::default());

        let heard = heard(
            Some(Arc::new(Relayed(Arc::clone(&hints) as _))),
            Some(Arc::new(ArrivalsRelayed(Arc::clone(&arrivals) as _))),
            Some(&streams),
            &hub,
        );

        hub.publish(
            POLICY_MIRROR.task_type,
            &Resource::parse("plane/control/tenant/platform/profile/native/zone/z1")
                .expect("a resource"),
            &WatchHint {
                key: "ledger/l1".to_owned(),
                head: "sha256:ab".to_owned(),
                counter: 3,
            },
        );
        assert_eq!(*hints.sent.lock().expect("held"), ["ledger/l1"]);
        assert_eq!(hints.announces(""), 1, "the hints are listened to");
        assert_eq!(arrivals.announces("decisions"), 2, "by each consumer");
        assert_eq!(
            (decisions.taken_elsewhere(), events.taken_elsewhere()),
            (1, 0)
        );
        drop(heard);
        assert_eq!(hints.announces("") + arrivals.announces("decisions"), 0);
    }
}
