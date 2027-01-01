// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host as its Planes see it: what it hands each of them, and the space each acts in.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::KeyManager;
use permguard_host::api::members::SpaceSide;
use permguard_host::composition::{Backend, Host, MemberKeys, SpaceMembers};
use permguard_host::keys::ring::Ring;
use permguard_host::membership::Side;
use permguard_host::tasks::handler::{Deferred, TaskHandler};
use permguard_host::tasks::member::MemberTasks;

use super::super::capabilities::Capabilities;
use super::super::context::Prepared;
use super::super::identity::{Identified, by_key};
use super::super::memberships::Served;
use super::super::storage::OpenedStorage;

/// The Host `prepared` makes ready, before any Plane registers with it.
pub(super) fn composed(
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    prepared: &Prepared<'_>,
) -> Result<Host> {
    let mut host = Host::builder()
        // The tasks a membership grants, which a Plane declares its side of.
        .contracts(permguard_host::membership::contracts::contracts())
        .audit(prepared.context.recorder.clone())
        .authorization(Arc::clone(&prepared.context.authority.authorization))
        .time(Arc::clone(&storage.time))
        .host_id(identified.identity.host_id())
        // A Plane's security mutations run in the Host's transaction (WP-3.6): the Control
        // Plane's ref updates (WP-7.12).
        .mutations(Arc::clone(&identified.mutations))
        // What the Control Plane's garbage collection keeps (WP-7.3c), read against the
        // security trail that recorded each hold (BUG-0365).
        .holds(Arc::new(permguard_host::holds::trail::TrailChecked::new(
            match storage.backend.open() {
                Backend::Volume(volume) => Arc::new(
                    permguard_host::holds::files::FileHolds::open(volume)
                        .context("opening the holds")?,
                ),
                Backend::Shared(shared) => Arc::clone(&shared.holds),
            },
            Arc::clone(&identified.trails) as Arc<dyn permguard_host::holds::trail::SecurityTrail>,
        )))
        .watch_hub(Arc::clone(&prepared.memberships.hub));
    // Each stream lives in the space of the Plane that opened it (Host Space Capabilities,
    // Streams), and only the Plane of that space reaches it.
    for (space, served) in capabilities.planes.streams.by_space() {
        host = host.space_streams(
            space,
            Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
        );
    }
    // A Plane that runs in no space reaches those it opened itself.
    for (plane, served) in capabilities.planes.streams.of_no_space() {
        host = host.plane_streams(
            plane,
            Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
        );
    }
    // The zone keys each side received as a member as its receipts stand now, and those the
    // Control Plane's space of this Host derives for every purpose none delivered: a Data
    // Plane keys with its coordinator's keys, so its records compare with that coordinator's
    // (BUG-0344, DEC-0035). The zone pass reloads them at every change (iteration 05,
    // decision C11), so a key received later serves at once.
    crate::zone::reload(
        &capabilities.memberships.sides,
        &prepared.zone_keys.received,
        &prepared.zone_keys.keyrings,
        prepared.zone_keys.own.as_ref(),
    )
    .context("reading the delivered zone keys")?;
    host = host.zone_keyring(Arc::clone(&prepared.zone_keys.keyrings.host));
    // The Host's own ring, for the one Plane artifact on it whose payload the Host writes, an
    // export manifest (WP-7.10): the composition refuses any other.
    if let Some(ring) = &capabilities.rings.operations {
        let keys = Arc::clone(ring) as Arc<dyn KeyManager>;
        host = host.ring(permguard_host::composition::HOST_OPERATIONS, keys);
    }
    let beside = beside(identified, capabilities, &prepared.memberships);
    host = host.authority_trust(Arc::clone(&prepared.context.authority.trust));
    if let Backend::Volume(volume) = storage.backend.open() {
        host = host.volume(volume);
    }
    // Each Plane's space, from the Host's registry: every handle a Plane is given acts in it.
    for placed in by_key(&identified.placed) {
        host = host.space(placed.key, placed.space.clone());
    }
    // Each space's key sets sign for the Plane of that space alone.
    for (plane_id, ring, keys) in &capabilities.rings.of_spaces {
        host = host.space_ring(*plane_id, *ring, Arc::clone(keys) as Arc<dyn KeyManager>);
    }
    // A Plane in no space signs under the Host's ring of its own name.
    for (ring, keys) in &capabilities.rings.of_no_space {
        host = host.ring(*ring, Arc::clone(keys) as Arc<dyn KeyManager>);
    }
    // Each space its own side of the memberships (Host Space Capabilities, Membership sides):
    // a Control Plane's space serves its members through its own slots, its own receipts and
    // the members it coordinates; a Data Plane's space mirrors through the tasks of its own
    // memberships, and the local task's beside them when the Host runs one Control Plane
    // (WP-7.2a, WP-7.7), and keys with what its side received.
    for side in capabilities.memberships.sides.iter() {
        let members = members(
            side,
            storage,
            identified,
            capabilities,
            prepared,
            beside.as_ref(),
        );
        host = host.space_members(side.space.plane_id(), members);
    }
    if let Some(api) = &prepared.memberships.api {
        host = host
            // The garbage-collection jobs the Planes provide to the Operations API (WP-7.11b).
            .gc_jobs(api.host().gc_jobs())
            // The presentation and ring statements a pinning caller reads (iteration 06, D9).
            .presenter(Arc::clone(api.host()) as Arc<dyn permguard_host::composition::Presenter>);
    } else {
        // No Operations API listener: the Host is still presented, from the identity and the
        // rings the key registry holds, or no workspace pinning it could pull from this Server.
        host = host.presenter(Arc::clone(&capabilities.rings.registry)
            as Arc<dyn permguard_host::composition::Presenter>);
    }
    // A Plane in no space fills its tasks' slots, which every coordinating space routes to.
    for ((task, version), slot) in prepared.memberships.task_slots.of_the_spaceless() {
        host = host.task_slot(*task, *version, Arc::clone(slot));
    }
    Ok(host.build())
}

/// The one Control Plane of this Host, as a Data Plane beside it follows it: through a local task,
/// beside those of its memberships (WP-7.7), with no configured URL.
struct Beside {
    /// What the copies verify under: the Control Plane's own `control.attest`, the pinned set.
    attest: Arc<Ring>,
    /// The slot its Plane fills with what serves the task.
    task: Arc<Deferred>,
}

/// The Control Plane a Data Plane of this Host copies from beside it; `None` when none does.
fn beside(
    identified: &Identified,
    capabilities: &Capabilities,
    memberships: &Served,
) -> Option<Beside> {
    let served_locally = &permguard_host::membership::contracts::POLICY_MIRROR;
    let sides = &capabilities.memberships.sides;
    if sides.coordinating().next().is_none()
        || !sides.following().any(|side| keeps_copies(identified, side))
    {
        return None;
    }
    let Some(attest) = sides
        .coordinating()
        .find_map(|side| capabilities.rings.kept_by(side.space.plane_id()))
    else {
        tracing::warn!(
            event.name = "sync.local_unavailable",
            component = "server",
            "this process hosts both Planes and mirrors, but its Control Plane signs under no \
             `control.attest` ring: its own ledgers cannot be verified, so it does not mirror them"
        );
        return None;
    };
    let task = memberships
        .task_slots
        .of_the_only_space((served_locally.task_type, served_locally.version))?;
    Some(Beside { attest, task })
}

/// Whether the Plane of `side`'s space mirrors what its Control Plane publishes, as its own
/// configuration says: one of a list is asked by its entry.
fn keeps_copies(identified: &Identified, side: &Side) -> bool {
    identified
        .placed
        .iter()
        .filter(|placed| placed.space.plane_id() == side.space.plane_id())
        .any(|placed| placed.served.config.mirrors_enabled())
}

/// What the Plane of `side`'s space is handed of its memberships.
fn members(
    side: &Side,
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    prepared: &Prepared<'_>,
    beside: Option<&Beside>,
) -> SpaceMembers {
    let plane_id = side.space.plane_id();
    let own = prepared.memberships.api.as_ref().map(|api| {
        Arc::new(SpaceSide {
            api: Arc::clone(api),
            space: plane_id,
        })
    });
    let mut members = SpaceMembers {
        zone_keys: prepared
            .zone_keys
            .keyrings
            .spaces
            .iter()
            .find(|(space, _)| *space == plane_id)
            .map(|(_, keyring)| Arc::clone(keyring)),
        // On the shared backend a tenant's secrets are rows the space's deletion removes;
        // on a volume its directory goes whole.
        secrets: storage
            .backend
            .shared()
            .and_then(|_| capabilities.memberships.secrets.get(&plane_id).cloned()),
        ..SpaceMembers::default()
    };
    if side.coordinates() {
        members.task_slots = prepared.memberships.task_slots.of(&plane_id);
        members.serving =
            own.map(|own| own as Arc<dyn permguard_host::tasks::serving::ServingMembers>);
        members.run_receipts = capabilities.slots.run_receipts.get(&plane_id).cloned();
        members.tenant_fences = capabilities.slots.fences.get(&plane_id).cloned();
        members.revoked_hosts = capabilities.slots.revocations.get(&plane_id).cloned();
        members.member_keys = capabilities
            .slots
            .registrations
            .get(&plane_id)
            .map(|slot| Arc::clone(slot) as Arc<dyn MemberKeys>);
        // Its open task sessions, what its registrar tells a clone by (SEC-007).
        members.sessions = prepared.memberships.live.get(&plane_id).map(|live| {
            Arc::clone(live) as Arc<dyn permguard_host::registration::registrar::Sessions>
        });
    } else {
        let tasks = own.map(|own| own as Arc<dyn MemberTasks>);
        members.member_tasks = match beside.filter(|_| keeps_copies(identified, side)) {
            Some(beside) => Some(
                Arc::new(permguard_host::membership::local::LocalMirrors::new(
                    tasks,
                    identified.identity.host_id(),
                    Arc::clone(&beside.task) as Arc<dyn TaskHandler>,
                    Arc::clone(&beside.attest),
                )) as Arc<dyn MemberTasks>,
            ),
            None => tasks,
        };
        members.import_receipts = capabilities.slots.import_receipts.get(&plane_id).cloned();
    }
    members
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::config::SETTING_MIRRORS_ENABLED;
    use permguard_core::planes::settings::{CONTROL_CREDENTIAL, DATA_CREDENTIAL};
    use permguard_host::composition::{CONTROL_ATTEST, Declaration, Registration, RingCustody};
    use permguard_host::membership::contracts::POLICY_MIRROR;
    use permguard_host::tasks::contracts::ContractRole;
    use permguard_host::tasks::local::LOCAL_TASK;

    use super::super::super::testing::TestHost;

    fn control() -> Declaration {
        Declaration::new("control")
            .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
            .receives_runs()
            .fences_tenants()
            .learns_revoked_hosts()
            .coordinates_registrations()
            .task(&POLICY_MIRROR, ContractRole::Provider)
    }

    fn data() -> Declaration {
        Declaration::new("data").task(&POLICY_MIRROR, ContractRole::Consumer)
    }

    /// Each Data Plane of a list mirrors the Control Plane beside it when its own entry asks for
    /// mirrors, whatever the configuration of the process, which holds no entry's settings.
    #[tokio::test]
    async fn each_data_plane_of_a_list_mirrors_the_control_plane_beside_it_by_its_entry() {
        let host = TestHost::new("composed-mirrors");
        host.administered();
        host.signing();
        let composition = host
            .composition()
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_declared_settings(CONTROL_CREDENTIAL.settings())
            .with_declared_settings(DATA_CREDENTIAL.settings())
            .with_declared_settings([SETTING_MIRRORS_ENABLED])
            .with_plane_declaration(|_| Some(("control", true, control())))
            .with_plane_declaration(|_| Some(("data", true, data())));
        let (cert, key) = host.credential("control-plane/default");
        let config = host
            .config(
                &composition,
                &[
                    (CONTROL_CREDENTIAL.cert, cert.as_str()),
                    (CONTROL_CREDENTIAL.key, key.as_str()),
                ],
            )
            .with_plane_instances(
                "data",
                [("mirroring", "true"), ("serving", "false")]
                    .map(|(name, mirrors)| {
                        host.data_plane(&composition, name, &[(SETTING_MIRRORS_ENABLED, mirrors)])
                    })
                    .to_vec(),
            );
        let (storage, identified) = host.identified_with(&composition, &config);
        let declared = [control(), data()];
        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");
        let prepared = composition
            .prepare(
                &host.file(),
                &declared,
                &storage,
                &identified,
                &capabilities,
            )
            .await
            .expect("the Host");

        let registered = composition
            .register_planes(&storage, &identified, &capabilities, prepared)
            .await
            .expect("the Planes");

        let server = &registered.prepared.context.server;
        let mirrors: Vec<bool> = server
            .plane_instances("data")
            .iter()
            .map(|plane| {
                let handles = server
                    .plane_handles::<Registration>(plane.key)
                    .expect("its handles");
                let tasks = handles.member_tasks().expect("its tasks").tasks();
                tasks.iter().any(|task| task.task_id == LOCAL_TASK)
            })
            .collect();
        assert_eq!(mirrors, [true, false]);
    }
}
