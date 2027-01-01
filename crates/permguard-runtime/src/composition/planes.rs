// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The sixth phase of a start: the Planes registered with the Host, each holding its handles in its
//! space.
//!
//! | Part       | What it does                                                          |
//! | ---------- | --------------------------------------------------------------------- |
//! | `composed` | composes what the Host hands its Planes                               |
//! | `recovery` | watches the recovery principal of a Host that is a member and no more |

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::{KeyManager, PlaneInstance};
use permguard_host::composition::{Host, Registration};

use super::Composition;
use super::capabilities::{Capabilities, Rings};
use super::context::Prepared;
use super::identity::{Identified, instances_of};
use super::storage::OpenedStorage;

mod composed;
mod recovery;

/// A Host and the Planes registered with it: each is composed and none serves.
pub(super) struct Registered<'a> {
    /// What the Planes registered with.
    _host: Host,
    pub(super) prepared: Prepared<'a>,
}

impl Composition {
    /// Every selected Plane registers before any service starts, so its state opens with its
    /// handles in place, and two Planes claiming one thing stop the start. A kind whose
    /// section is a list registers once per entry, each Plane under its key and in its space.
    pub(super) async fn register_planes<'a>(
        &self,
        storage: &OpenedStorage,
        identified: &Identified,
        capabilities: &Capabilities,
        prepared: Prepared<'a>,
    ) -> Result<Registered<'a>> {
        let composed = self
            .part_contracts(&identified.config)
            .and_then(|contracts| {
                composed::composed(storage, identified, capabilities, &prepared, contracts)
            });
        let host = match composed {
            Ok(host) => host,
            Err(error) => return Err(prepared.released(error).await),
        };
        let mut prepared = recovery::watched(
            storage,
            identified,
            capabilities,
            maintained(&capabilities.rings, prepared),
        );
        let registrations = match self.registrations(&host, identified, capabilities, &prepared) {
            Ok(registrations) => registrations,
            Err(error) => return Err(prepared.released(error).await),
        };
        for (plane, instance, registration) in registrations {
            prepared.context.server = prepared
                .context
                .server
                .with_plane_handles(instance.key, Arc::new(registration))
                .with_plane_instance(plane, instance);
        }
        Ok(Registered {
            _host: host,
            prepared,
        })
    }

    /// Each selected Plane registered with `host`: its kind, the Plane, its handles.
    fn registrations(
        &self,
        host: &Host,
        identified: &Identified,
        capabilities: &Capabilities,
        prepared: &Prepared<'_>,
    ) -> Result<Vec<(&'static str, PlaneInstance, Registration)>> {
        let (config, lifecycle) = (
            &identified.config,
            prepared.context.server.health().lifecycle(),
        );
        let mut registrations = Vec::new();
        for declare in &self.plane_declarations {
            let Some((plane, _, _)) = declare(config) else {
                continue;
            };
            for instance in instances_of(plane, &identified.placed, config) {
                let Some((_, required, declaration)) = declare(&instance.config) else {
                    continue;
                };
                let key = instance.key;
                // Listed from here on, in Bootstrap: a Plane is never omitted from what the Host
                // reports, whatever it binds later.
                lifecycle.enter(
                    key,
                    permguard_core::lifecycle::Kind::Plane,
                    required,
                    permguard_core::lifecycle::Phase::Bootstrap,
                );
                // A Plane whose space a `dr` restore left awaiting `restore reconcile` stays in
                // Load, its domain routes answering `restore_not_reconciled`, until reconcile has
                // run.
                if let (Some(restored), Some(space)) = (&prepared.context.restored, instance.space)
                    && restored.awaits(space.plane_id())
                {
                    lifecycle.wait(
                        key,
                        permguard_host::restore::RESTORE_NOT_RECONCILED,
                        format!(
                            "restored from a snapshot ({}): the space {} serves only once \
                             `restore reconcile` has run",
                            restored.mode.as_str(),
                            space.plane_id()
                        ),
                        std::time::SystemTime::now(),
                    );
                }
                let registration = host
                    .register_in(key, declaration)
                    .with_context(|| format!("registering the {key} plane with the Host"))?;
                let instance = PlaneInstance {
                    key,
                    config: instance.config,
                    state: capabilities.planes.states.get(key).cloned().flatten(),
                };
                registrations.push((plane, instance, registration));
            }
        }
        Ok(registrations)
    }
}

/// `prepared`, its maintenance rotating the rings of its Planes with the Host's own.
fn maintained<'a>(rings: &Rings, mut prepared: Prepared<'a>) -> Prepared<'a> {
    // Each space's key sets rotate with the Host's other rings.
    for (plane_id, ring, keys) in &rings.of_spaces {
        prepared.context.server = prepared.context.server.with_maintained_ring(
            permguard_host_core::rings::in_space(*plane_id, ring.as_str()),
            Arc::clone(keys) as Arc<dyn KeyManager>,
        );
    }
    // A Plane in no space signs under the Host's ring of its own name, which rotates with
    // the others.
    for (ring, keys) in &rings.of_no_space {
        prepared.context.server = prepared
            .context
            .server
            .with_maintained_ring(ring.as_str(), Arc::clone(keys) as Arc<dyn KeyManager>);
    }
    prepared
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::composition::Declaration;

    use super::super::testing::TestHost;
    use super::*;

    /// A member with an Operations API, which watches its recovery principal.
    fn host(name: &str) -> TestHost {
        let host = TestHost::new(name);
        host.administered();
        host
    }

    /// What starts it, with a Data Plane.
    fn composition(host: &TestHost) -> Composition {
        host.with_data_plane(Declaration::receives_imports)
            .with_keys_factory(permguard_offline::factories::key_manager_for)
    }

    /// The Host `composition` makes ready for its Planes, with a recovery principal committed.
    async fn prepared<'a>(
        composition: &'a Composition,
        host: &TestHost,
        storage: &OpenedStorage,
        identified: &'a Identified,
        capabilities: &Capabilities,
    ) -> Prepared<'a> {
        let declared = [Declaration::new("data")];
        let mut prepared = composition
            .prepare(&host.file(), &declared, storage, identified, capabilities)
            .await
            .expect("the Host");
        prepared.context.recovery = Some(
            permguard_host::authz::store::bootstrap_principal(&"ab".repeat(32))
                .expect("a principal"),
        );
        prepared
    }

    /// ISO-014: dropped before anything serves, registered Planes leave nothing running and nothing
    /// held, and the same process registers them again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn iso_014_registered_planes_dropped_leave_nothing_running() {
        let host = host("planes-drop");
        let composition = composition(&host);
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let running = tokio::runtime::Handle::current().metrics();
        let (tasks, files) = (running.num_alive_tasks(), host.open_files());

        for turn in ["once", "and once more"] {
            let capabilities = composition
                .open_capabilities(&declared, &storage, &identified)
                .expect("the capabilities");
            let prepared =
                prepared(&composition, &host, &storage, &identified, &capabilities).await;
            let registered = composition
                .register_planes(&storage, &identified, &capabilities, prepared)
                .await
                .expect(turn);

            let server = &registered.prepared.context.server;
            let (key, instances) = (identified.placed[0].key, server.plane_instances("data"));
            assert_eq!(instances.len(), 1);
            assert_eq!(instances[0].key, key);
            let handles = server
                .plane_handles::<permguard_host::composition::Registration>(key)
                .expect("its handles");
            let held = Arc::downgrade(&handles);
            drop(handles);
            assert!(
                registered
                    .prepared
                    .tasks
                    .names()
                    .contains(&"the recovery principal's watch")
            );
            drop((registered, capabilities));
            host.left_nothing(tasks, &files, turn).await;
            assert!(held.upgrade().is_none(), "the Plane's handles are held");
        }
    }

    /// ISO-014: refused as the Host is composed, and by a second Plane claiming what the first
    /// holds, the phase leaves nothing running and nothing of the volume open, and the same process
    /// registers the Planes next. On one thread, so a task that was only asked to end has not when
    /// the refusal comes back.
    #[tokio::test]
    async fn iso_014_planes_that_are_not_registered_leave_nothing_running() {
        let host = host("planes-refuse");
        let composition = composition(&host);
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let running = tokio::runtime::Handle::current().metrics();
        let (tasks, files) = (running.num_alive_tasks(), host.open_files());
        let holds = host.volume().join("host").join("holds");

        for (why, refusing, unusable) in [
            ("opening the holds", self::composition(&host), true),
            (
                "registering the data plane with the Host",
                self::composition(&host)
                    .with_plane_declaration(|_| Some(("data", true, Declaration::new("data")))),
                false,
            ),
        ] {
            if unusable {
                std::fs::write(&holds, "not a directory").expect("what is in the way");
            }
            let capabilities = refusing
                .open_capabilities(&declared, &storage, &identified)
                .expect("the capabilities");
            let mut prepared =
                prepared(&refusing, &host, &storage, &identified, &capabilities).await;
            let (entered, entering) = tokio::sync::oneshot::channel();
            let working = Arc::new(());
            let held = Arc::clone(&working);
            prepared.tasks.spawn("a pass", async move {
                let pass = permguard_host::blocking::hand_over(move || {
                    let _held = held;
                    entered.send(()).expect("somebody waits");
                    std::thread::sleep(std::time::Duration::from_millis(200));
                });
                pass.await.expect("the pass");
            });
            entering.await.expect("the pass runs");
            let refused = refusing
                .register_planes(&storage, &identified, &capabilities, prepared)
                .await
                .err()
                .expect(why);
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
            assert_eq!(running.num_alive_tasks(), tasks, "{why}");
            assert_eq!(Arc::strong_count(&working), 1, "{why}: a pass still runs");
            drop(capabilities);
            host.left_nothing(tasks, &files, why).await;
            if unusable {
                std::fs::remove_file(&holds).expect("what was in the way");
            }
        }

        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");
        let prepared = prepared(&composition, &host, &storage, &identified, &capabilities).await;
        composition
            .register_planes(&storage, &identified, &capabilities, prepared)
            .await
            .expect("the next start");
    }
}
