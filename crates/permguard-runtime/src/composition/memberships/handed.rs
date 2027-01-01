// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Plane of each space is handed of the memberships: its own side, and no other's.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::identifier::HostId;
use permguard_host::api::members::{MembershipsApi, SpaceSide};
use permguard_host::composition::{Backend, HostBuilder, HostState, MemberKeys, SpaceMembers};
use permguard_host::keys::ring::Ring;
use permguard_host::membership::Side;
use permguard_host::membership::task::LiveSessions;
use permguard_host::tasks::handler::{Deferred, TaskHandler};
use permguard_host::tasks::member::MemberTasks;
use permguard_host_core::ids::PlaneId;

use super::Memberships;
use super::passes::DeliveredZoneKeys;
use super::served::Served;

/// What hands the Planes of a Host their own sides.
pub(super) struct Handing {
    memberships: Arc<Memberships>,
    api: Option<Arc<MembershipsApi>>,
    live: BTreeMap<PlaneId, Arc<LiveSessions>>,
    keys: DeliveredZoneKeys,
    host_id: HostId,
    /// Whether the backend is one that other instances share, where the secrets of a tenant are
    /// rows.
    shared: bool,
    /// The spaces whose Plane mirrors what its Control Plane publishes, as its own configuration
    /// says: one of a list is asked by its entry.
    mirroring: BTreeSet<PlaneId>,
    beside: Option<Beside>,
}

impl Handing {
    /// What hands the sides `served` serves, with the zone `keys` delivered to them.
    pub(super) fn of(served: &Served, keys: DeliveredZoneKeys, host: &HostState<'_>) -> Self {
        let memberships = Arc::clone(&served.memberships);
        let mirroring = host
            .planes
            .iter()
            .filter(|placed| placed.config.mirrors_enabled())
            .map(|placed| placed.space.plane_id())
            .collect();
        let beside = beside(&memberships, &mirroring, host);
        Self {
            api: served.api.clone(),
            live: served.live.clone(),
            keys,
            host_id: host.identity.host_id(),
            shared: matches!(host.backend, Backend::Shared(_)),
            mirroring,
            beside,
            memberships,
        }
    }

    /// `host` with the side each space takes, and the slots of the Planes that run in none.
    pub(super) fn hand(&self, mut host: HostBuilder) -> Result<HostBuilder> {
        let memberships = &self.memberships;
        host = host.watch_hub(Arc::clone(&memberships.hub));
        // The zone keys each side received as a member as its receipts stand now, and those the
        // Control Plane's space of this Host derives for every purpose none delivered: a Data
        // Plane keys with its coordinator's keys, so its records compare with that coordinator's
        // (BUG-0344, DEC-0035). The zone pass reloads them at every change (iteration 05,
        // decision C11), so a key received later serves at once.
        crate::zone::reload(
            &memberships.sides,
            &self.keys.received,
            &self.keys.keyrings,
            self.keys.own.as_ref(),
        )
        .context("reading the delivered zone keys")?;
        host = host.zone_keyring(Arc::clone(&self.keys.keyrings.host));
        // Each space its own side of the memberships (Host Space Capabilities, Membership sides):
        // a Control Plane's space serves its members through its own slots, its own receipts and
        // the members it coordinates; a Data Plane's space mirrors through the tasks of its own
        // memberships, and the local task's beside them when the Host runs one Control Plane
        // (WP-7.2a, WP-7.7), and keys with what its side received.
        for side in memberships.sides.iter() {
            host = host.space_members(side.space.plane_id(), self.members(side));
        }
        // A Plane in no space fills its tasks' slots, which every coordinating space routes to.
        for ((task, version), slot) in memberships.task_slots.of_the_spaceless() {
            host = host.task_slot(*task, *version, Arc::clone(slot));
        }
        Ok(host)
    }

    /// What the Plane of `side`'s space is handed of its memberships.
    fn members(&self, side: &Side) -> SpaceMembers {
        let plane_id = side.space.plane_id();
        let (memberships, slots) = (&self.memberships, &self.memberships.slots);
        let own = self.api.as_ref().map(|api| {
            Arc::new(SpaceSide {
                api: Arc::clone(api),
                space: plane_id,
            })
        });
        let mut members = SpaceMembers {
            zone_keys: self
                .keys
                .keyrings
                .spaces
                .iter()
                .find(|(space, _)| *space == plane_id)
                .map(|(_, keyring)| Arc::clone(keyring)),
            // On the shared backend a tenant's secrets are rows the space's deletion removes;
            // on a volume its directory goes whole.
            secrets: memberships
                .secrets
                .get(&plane_id)
                .filter(|_| self.shared)
                .cloned(),
            ..SpaceMembers::default()
        };
        if side.coordinates() {
            members.task_slots = memberships.task_slots.of(&plane_id);
            members.serving =
                own.map(|own| own as Arc<dyn permguard_host::tasks::serving::ServingMembers>);
            members.run_receipts = slots.run_receipts.get(&plane_id).cloned();
            members.tenant_fences = slots.fences.get(&plane_id).cloned();
            members.revoked_hosts = slots.revocations.get(&plane_id).cloned();
            let registrations = slots.registrations.get(&plane_id);
            members.registration_slot = registrations.map(|slot| Arc::clone(slot) as _);
            members.member_keys = registrations.map(|slot| Arc::clone(slot) as Arc<dyn MemberKeys>);
            // Its open task sessions, what its registrar tells a clone by (SEC-007).
            members.sessions = self.live.get(&plane_id).map(|live| {
                Arc::clone(live) as Arc<dyn permguard_host::registration::registrar::Sessions>
            });
        } else {
            let tasks = own.map(|own| own as Arc<dyn MemberTasks>);
            members.member_tasks = match self
                .beside
                .as_ref()
                .filter(|_| self.mirroring.contains(&plane_id))
            {
                Some(beside) => Some(
                    Arc::new(permguard_host::membership::local::LocalMirrors::new(
                        tasks,
                        self.host_id,
                        Arc::clone(&beside.task) as Arc<dyn TaskHandler>,
                        Arc::clone(&beside.attest),
                    )) as Arc<dyn MemberTasks>,
                ),
                None => tasks,
            };
            members.import_receipts = slots.import_receipts.get(&plane_id).cloned();
        }
        members
    }
}

/// The one Control Plane of this Host, as a Data Plane beside it follows it: through a local task,
/// beside those of its memberships (WP-7.7), with no configured URL.
struct Beside {
    /// What the copies verify under: the Control Plane's own set, the ring its task declares
    /// (`control.attest`), the pinned set.
    attest: Arc<Ring>,
    /// The slot its Plane fills with what serves the task.
    task: Arc<Deferred>,
}

/// The Control Plane a Data Plane of this Host copies from beside it; `None` when none does.
fn beside(
    memberships: &Memberships,
    mirroring: &BTreeSet<PlaneId>,
    host: &HostState<'_>,
) -> Option<Beside> {
    let served_locally = &permguard_host::membership::contracts::POLICY_MIRROR;
    let sides = &memberships.sides;
    if sides.coordinating().next().is_none()
        || !sides
            .following()
            .any(|side| mirroring.contains(&side.space.plane_id()))
    {
        return None;
    }
    let Some(attest) = sides
        .coordinating()
        .find_map(|side| {
            let space = side.space.plane_id();
            let signed_under = host
                .plane_of(&space)?
                .declaration
                .task_ring(served_locally.task_type, served_locally.version)?;
            host.rings
                .iter()
                .find(|(keeper, ring, _)| *keeper == space && *ring == signed_under)
        })
        .map(|(_, _, ring)| Arc::clone(ring))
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::config::SETTING_MIRRORS_ENABLED;
    use permguard_core::planes::settings::{CONTROL_CREDENTIAL, DATA_CREDENTIAL};
    use permguard_host::composition::{
        CONTROL_ATTEST, Declaration, Registration, RingCustody, RingId,
    };
    use permguard_host::keys::ring::statement_of;
    use permguard_host::membership::contracts::POLICY_MIRROR;
    use permguard_host::tasks::contracts::ContractRole;
    use permguard_host::tasks::local::LOCAL_TASK;

    use permguard_core::keys::KeyManager;
    use permguard_core::{PlaneContext, ServerContext};
    use permguard_host::api::HostApi;
    use permguard_host::api::members::MembershipsApi;
    use permguard_host::audit::ship::ShippedState;
    use permguard_host::composition::ArrivalsRelayed;
    use permguard_host::jobs::Jobs;
    use permguard_host::membership::registrations::RegistrationSlot;
    use permguard_host::membership::store::SharedMembers;
    use permguard_host::membership::task::SharedSessions;
    use permguard_host::registration::store::SharedRegistrations;
    use permguard_host::tasks::watch::Relayed;

    use super::super::super::Composition;
    use super::super::super::testing::TestHost;
    use crate::drain::DrivenParts;
    use permguard_host_core::statement::keys_digest;

    fn control() -> Declaration {
        coordinating(Declaration::new("control"))
    }

    /// `declaration` with what a Control Plane that serves its mirrors declares.
    fn coordinating(declaration: Declaration) -> Declaration {
        declaration
            .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
            .receives_runs()
            .fences_tenants()
            .learns_revoked_hosts()
            .coordinates_registrations()
            .provides_task(POLICY_MIRROR.signed_under(CONTROL_ATTEST))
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

    /// The copies of the Control Plane beside it verify under the ring its task declares, whatever
    /// other ring that Plane keeps and in whatever order.
    #[tokio::test]
    async fn the_local_mirror_verifies_with_the_ring_its_task_declares() {
        let host = TestHost::new("composed-mirror-ring");
        host.administered();
        host.signing();
        let first = RingId::new("control.anchors");
        let control = move || {
            coordinating(Declaration::new("control").keeps_ring(first, RingCustody::Default))
        };
        let composition = host
            .composition()
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_declared_settings(CONTROL_CREDENTIAL.settings())
            .with_declared_settings(DATA_CREDENTIAL.settings())
            .with_declared_settings([SETTING_MIRRORS_ENABLED])
            .with_plane_declaration(move |_| Some(("control", true, control())))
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
                vec![host.data_plane(
                    &composition,
                    "mirroring",
                    &[(SETTING_MIRRORS_ENABLED, "true")],
                )],
            );
        let (storage, identified) = host.identified_with(&composition, &config);
        let declared = [control(), data()];
        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");
        // Their first keys, as the maintenance of the Host gives them.
        for (_, _, ring) in &capabilities.rings.of_spaces {
            ring.maintain().expect("its keys");
        }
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
        let mirroring = server.plane_instances("data")[0].key;
        let handles = server
            .plane_handles::<Registration>(mirroring)
            .expect("its handles");
        let tasks = handles.member_tasks().expect("its tasks");
        let listed = tasks.tasks();
        let local = listed
            .iter()
            .find(|task| task.task_id == LOCAL_TASK)
            .expect("the local task");
        let session = tasks.open(local).await.expect("its session");
        let verified_under = session.ring().expect("its ring").key_set_digest;
        let digest = |named: RingId| {
            let rings = &capabilities.rings.of_spaces;
            let (_, _, ring) = rings
                .iter()
                .find(|(_, ring, _)| *ring == named)
                .expect("the ring");
            let statement = statement_of(ring).expect("its statement");
            keys_digest(&statement).expect("its digest")
        };
        assert_ne!(digest(first), digest(CONTROL_ATTEST));
        assert_eq!(verified_under, digest(CONTROL_ATTEST));
    }

    /// Has `reached` look at the server of `host`, whose Control Plane `composition` runs.
    async fn composed(
        host: &TestHost,
        composition: Composition,
        reached: impl FnOnce(&ServerContext<'_>),
    ) {
        let composition = composition
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_declared_settings(CONTROL_CREDENTIAL.settings())
            .with_plane_declaration(|_| Some(("control", true, control())));
        let (cert, key) = host.credential("control-plane/default");
        let config = host.config(
            &composition,
            &[
                (CONTROL_CREDENTIAL.cert, cert.as_str()),
                (CONTROL_CREDENTIAL.key, key.as_str()),
            ],
        );
        let (storage, identified) = host.identified_with(&composition, &config);
        let declared = [control()];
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
        reached(&registered.prepared.context.server);
    }

    /// SEC-018: no Plane reaches what a part hands the services of the Host, through which it would
    /// change a membership, or the space of another Plane, with no authorization.
    #[tokio::test]
    async fn no_plane_reaches_what_the_memberships_hand_the_host() {
        let host = TestHost::new("handed-apart");
        host.administered();
        host.signing();
        composed(&host, host.composition(), |server| {
            let plane = PlaneContext::new(server, server.plane_instances("control")[0].key);
            let registration = plane.handles::<Registration>().expect("its registration");
            assert!(
                registration
                    .registration_slot::<RegistrationSlot>()
                    .is_some()
            );
            assert!(server.host_handles::<HostApi>().is_some());
            assert!(server.host_handles::<MembershipsApi>().is_some());
            assert!(server.host_handles::<DrivenParts>().is_some());
            assert!(plane.extension::<HostApi>().is_none());
            assert!(plane.extension::<MembershipsApi>().is_none());
            assert!(plane.extension::<DrivenParts>().is_none());
            assert!(plane.extension::<RegistrationSlot>().is_none());
        })
        .await;
    }

    /// SEC-018, on a backend other instances share: no Plane reaches the memberships of any space,
    /// their sessions, or what the Host keeps and sends there for itself. It reaches what its own
    /// stores are made of.
    #[tokio::test]
    async fn no_plane_reaches_what_the_host_keeps_on_a_shared_backend() {
        let host = TestHost::new("handed-apart-shared");
        host.administered();
        let composition = host.on_a_shared_backend(host.composition());
        composed(&host, composition, |server| {
            let plane = PlaneContext::new(server, server.plane_instances("control")[0].key);
            assert!(server.host_handles::<MembershipsApi>().is_some());
            let of_the_host = [
                (
                    "SharedMembers",
                    plane.extension::<SharedMembers>().is_some(),
                ),
                (
                    "SharedSessions",
                    plane.extension::<SharedSessions>().is_some(),
                ),
                ("ShippedState", plane.extension::<ShippedState>().is_some()),
                ("Relayed", plane.extension::<Relayed>().is_some()),
                (
                    "ArrivalsRelayed",
                    plane.extension::<ArrivalsRelayed>().is_some(),
                ),
            ];
            let reached: Vec<_> = of_the_host.iter().filter(|(_, held)| *held).collect();
            assert!(reached.is_empty(), "{reached:?}");
            assert!(plane.extension::<SharedRegistrations>().is_some());
            assert!(plane.extension::<Jobs>().is_some());
        })
        .await;
    }
}
