// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The rings of a Host (`req1-iam-community.md` Keys): its own, and the key sets each Plane keeps in
//! its space.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_host::composition::{Backend, Declaration, RingCustody, RingId};
use permguard_host::keys::ring::Ring;
use permguard_host::operations::mutation::BarrierView;
use permguard_host_core::ids::PlaneId;

use super::super::Composition;
use super::super::identity::{Identified, by_key};
use super::super::runs_in_no_space;
use super::super::storage::OpenedStorage;

/// Every ring this Host keeps.
pub(in crate::composition) struct Rings {
    /// All of them together, as an operator rotates and reads them.
    pub(in crate::composition) registry: Arc<permguard_host::keys::registry::Registry>,
    /// Those of each Plane that runs in no space, under their own names.
    pub(in crate::composition) of_no_space: Vec<(RingId, Arc<Ring>)>,
    /// Those of each Plane, in its space.
    pub(in crate::composition) of_spaces: Vec<(PlaneId, RingId, Arc<Ring>)>,
    _sealed: Option<Sealed>,
    /// The Host's own, `host.operations`; `None` when its keys are turned off.
    pub(in crate::composition) operations: Option<Arc<Ring>>,
}

impl Rings {
    /// The ring `id` of `space`, or the Host's own in none: what each registers of its own.
    pub(in crate::composition) fn own(
        &self,
        space: Option<PlaneId>,
        id: RingId,
    ) -> Option<Arc<Ring>> {
        match space {
            Some(space) => self
                .of_spaces
                .iter()
                .find(|(held, ring, _)| *held == space && *ring == id)
                .map(|(_, _, ring)| Arc::clone(ring)),
            None => self
                .operations
                .as_ref()
                .filter(|_| id == permguard_host::composition::HOST_OPERATIONS)
                .cloned(),
        }
    }
}

impl Composition {
    /// Opens the rings of the Host and of the Planes it runs, those of no space among `declared`.
    pub(super) fn open_rings(
        &self,
        declared: &[Declaration],
        storage: &OpenedStorage,
        identified: &Identified,
    ) -> Result<Rings> {
        let (backend, time, config) = (storage.backend.open(), &storage.time, &identified.config);
        // The Host's rings (WP-3.1): its own under `host/keys`, every set bound by the identity and
        // every transition recorded by the audit engine; an operator's rotation or revocation a
        // crash left open resolved now.
        let opener = permguard_host::keys::registry::Opener {
            home: match backend {
                Backend::Volume(volume) => Box::new(permguard_host::keys::home::VolumeHome {
                    volume,
                    time: Arc::clone(time),
                }),
                Backend::Shared(shared) => Box::new(Arc::clone(&shared.rings)),
            },
            host_id: identified.identity.host_id(),
            custodian: Arc::clone(&identified.custodian),
            time: Arc::clone(time),
            binder: Some(
                Arc::clone(&identified.identity) as Arc<dyn permguard_host::keys::ring::Binder>
            ),
            recorder: Some(
                Arc::clone(&identified.trails) as Arc<dyn permguard_host::keys::ring::Recorder>
            ),
        };
        let operations = self
            .keys_for(config, &opener)
            .context("opening the host.operations key ring")?;
        let sealed = operations
            .as_ref()
            .map(|ring| Sealed::under(ring, &identified.trails));
        // Each Plane's key sets, those it declares that it keeps (`req1-iam-community.md` Keys):
        // opened as the Host's are, so they rotate, journal, audit and answer `/host/v1/keys` like
        // them. Each in the Plane's space, `spaces/<plane_id>/keys/<set>`, named `<plane_id>.<kind>`
        // and bound by the identity naming the space, so two Planes, even of one kind, never share
        // keys or signatures.
        let mut of_spaces = Vec::new();
        for placed in by_key(&identified.placed) {
            let plane_id = placed.space.plane_id();
            for (ring, custody) in kept_rings(&placed.declaration)? {
                let opened = permguard_offline::factories::plane_ring_for(
                    &placed.served.config,
                    &opener,
                    permguard_host_core::rings::in_space(plane_id, ring.as_str()),
                    ring,
                    custody,
                )
                .with_context(|| {
                    format!(
                        "opening the {} key set of {plane_id}",
                        permguard_host_core::rings::set_of(ring.as_str())
                    )
                })?;
                of_spaces.push((plane_id, ring, opened));
            }
        }
        // A Plane of a kind the workspace does not know, one a build assembles from the kit beside
        // the open-source ones, runs in no space, since a space is one of the partition's kinds: its
        // rings are the Host's, under their own names.
        let mut of_no_space = Vec::new();
        for declaration in declared
            .iter()
            .filter(|declaration| runs_in_no_space(declaration))
        {
            for (ring, custody) in kept_rings(declaration)? {
                let opened = permguard_offline::factories::plane_ring_for(
                    config,
                    &opener,
                    ring.as_str(),
                    ring,
                    custody,
                )
                .with_context(|| format!("opening the {} key ring", ring.as_str()))?;
                of_no_space.push((ring, opened));
            }
        }
        let registry = Arc::new(permguard_host::keys::registry::Registry::new(
            Some(Arc::clone(&identified.identity)),
            operations
                .iter()
                .cloned()
                .chain(of_spaces.iter().map(|(_, _, ring)| Arc::clone(ring)))
                .chain(of_no_space.iter().map(|(_, ring)| Arc::clone(ring)))
                .collect(),
        ));
        identified
            .mutations
            .recover(registry.as_ref())
            .map_err(anyhow::Error::msg)
            .context("recovering the key ring mutations a crash left open")?;
        // No ring publishes, activates, retires or archives a key while a backup barrier holds,
        // whatever keeps the Host's state: the snapshot holds the rings it was inventoried with
        // (BUG-0207).
        for ring in registry.rings() {
            ring.set_hold(Arc::new(BarrierView::of(&identified.mutations)));
        }
        Ok(Rings {
            registry,
            of_no_space,
            of_spaces,
            _sealed: sealed,
            operations,
        })
    }
}

/// Every ended day of every trail sealed under `host.operations` (WP-3.7) for as long as this is
/// held: without the ring no day is sealed, and one no seal closed is never deleted.
struct Sealed(Arc<permguard_host::audit::Engine>);

impl Sealed {
    fn under(ring: &Arc<Ring>, trails: &Arc<permguard_host::audit::Engine>) -> Self {
        trails.seal_with(
            Arc::clone(ring) as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>
        );
        Self(Arc::clone(trails))
    }
}

impl Drop for Sealed {
    fn drop(&mut self) {
        self.0.seal_no_more();
    }
}

/// The key sets `declaration` keeps, refused before one is opened when any is not its Plane's.
fn kept_rings(declaration: &Declaration) -> Result<Vec<(RingId, RingCustody)>> {
    declaration
        .kept_rings()
        .with_context(|| format!("reading the key sets of the {} plane", declaration.plane()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::KeyManager as _;
    use permguard_host::operations::backup::Signing;
    use permguard_host::operations::journal::Initiator;

    use super::super::super::testing::TestHost;

    /// BUG-0207 and D-058 (SEC-042): a ring whose next key is due waits for a backup's barrier to
    /// lower, and then is given it, on a volume and on a backend other instances share.
    #[test]
    fn sec_042_no_ring_moves_while_a_backup_is_prepared_on_either_backend() {
        for (case, shared) in [("volume", false), ("shared", true)] {
            let host = TestHost::new(&format!("rings-held-{case}"));
            let composition = host
                .with_data_plane(|data| data)
                .with_keys_factory(permguard_offline::factories::key_manager_for);
            let composition = if shared {
                host.on_a_shared_backend(composition)
            } else {
                host.signing();
                composition
            };
            let config = host.data_plane(&composition, "default", &[]);
            let (wall, storage, identified) = host.identified_with_at_will(&composition, &config);
            let capabilities = composition
                .open_capabilities(&[], &storage, &identified)
                .expect("the capabilities");
            let ring = capabilities.rings.operations.as_ref().expect("the ring");
            ring.maintain().expect("its first key");
            let epoch = ring.epoch();
            // Past when the next key is published: every hour, ten minutes ahead.
            wall.jump(55 * 60);
            let backups = capabilities.backups.as_ref().expect("the backups");
            let asked = || Initiator::System("test".to_owned());
            let prepared = backups
                .prepare(
                    asked(),
                    &Signing {
                        ring,
                        host_id: identified.identity.host_id(),
                        recovery_key_id: None,
                        encryption_profile: None,
                    },
                    storage.time.now_secs(),
                )
                .expect("prepared");

            ring.maintain().expect("held");
            assert_eq!(ring.epoch(), epoch, "{case}: moved under the barrier");

            backups
                .abort(asked(), &prepared.token, storage.time.now_secs())
                .expect("aborted");
            ring.maintain().expect("maintained");
            assert!(ring.epoch() > epoch, "{case}: what was due is not done");
        }
    }
}
