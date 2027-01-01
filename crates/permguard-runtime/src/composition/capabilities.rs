// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The fourth phase of a start: what the Host gives its Planes, and what each keeps of its own.
//!
//! | Part      | What it opens                                                   |
//! | --------- | --------------------------------------------------------------- |
//! | `rings`   | the key rings of the Host and of each Plane                     |
//! | `planes`  | the stores and the streams of each Plane, which the Plane opens |
//! | `parts`   | what each part of the Host keeps, over what the Planes opened   |
//! | `backups` | the Host's backups                                              |

use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use permguard_host::audit::lag::ShipLag;
use permguard_host::audit::ship::{ShippedFloor, ShippedState, ShippedStore, VolumeShipped};
use permguard_host::composition::{Backend, Declaration, HostState};
use permguard_host::operations::backup::BackupStore;
use permguard_host::streams::Retention;
use permguard_host::tasks::contracts::Contracts;

use super::Composition;
use super::identity::Identified;
use super::parts::{OpenedParts, host_state};
use super::storage::OpenedStorage;
use backups::open_backups;
pub(super) use planes::OpenedPlanes;
pub(super) use rings::Rings;

mod backups;
mod planes;
mod rings;

/// What a Host opened for its Planes, on its storage and under its identity. Its fields go in the
/// reverse of the order they were acquired in.
pub(super) struct Capabilities {
    pub(super) shipped: Shipped,
    /// The Host's backups; `None` on a backend that keeps none.
    pub(super) backups: Option<Arc<dyn BackupStore>>,
    pub(super) parts: OpenedParts,
    /// The tasks known here: those of the parts, and those the Planes declare.
    pub(super) contracts: Arc<Contracts>,
    pub(super) planes: OpenedPlanes,
    pub(super) rings: Rings,
}

/// What the Audit Plane acknowledged of the Host's trails.
pub(super) struct Shipped {
    /// How far the trails stand behind the Audit Plane: the shipper tells it each
    /// acknowledgement (`ShipLag::acknowledged`), the objectives' pass measures it.
    pub(super) lag: Arc<ShipLag>,
    /// The acknowledgements, kept by the Host (Audit Plane, Kept first): `host/shipped.cbor` on a
    /// volume, a row of the shared state on `postgresql-s3`.
    pub(super) store: Arc<dyn ShippedStore>,
}

impl Composition {
    /// Opens what the Planes `declared` are given, over `storage` and for who this Host is.
    pub(super) fn open_capabilities(
        &self,
        declared: &[Declaration],
        storage: &OpenedStorage,
        identified: &Identified,
    ) -> Result<Capabilities> {
        self.refuse_unread_memberships(storage, identified)?;
        let rings = self.open_rings(declared, storage, identified)?;
        // What a stream's retention asks the parts of the Host, bound once they are open below.
        let kept = Arc::new(OnceLock::new());
        let retention: Arc<dyn Retention> = Arc::new(crate::stream_gc::Kept(Arc::clone(&kept)));
        let planes = self.open_planes(storage, identified, &rings, &retention)?;
        // The task contracts this Host speaks: those of its parts, then those its Planes declare,
        // each with the side it takes. One that contradicts another stops the start.
        let contracts = Arc::new(
            declared
                .iter()
                .try_fold(
                    self.part_contracts(&identified.config)?,
                    Contracts::with_declared,
                )
                .context("reading the task contracts of the Planes")?,
        );
        let parts = self.open_parts(&host_state(
            declared, storage, identified, &rings, &planes, &contracts,
        ))?;
        let backups = open_backups(storage, identified)?;
        let _ = kept.set(parts.retention());
        let shipped = Shipped::open(storage, identified)?;
        Ok(Capabilities {
            shipped,
            backups,
            parts,
            contracts,
            planes,
            rings,
        })
    }
}

impl Capabilities {
    /// The Host of the Planes `declared`, as its parts read it.
    pub(super) fn host_state<'a>(
        &'a self,
        declared: &'a [Declaration],
        storage: &'a OpenedStorage,
        identified: &'a Identified,
    ) -> HostState<'a> {
        host_state(
            declared,
            storage,
            identified,
            &self.rings,
            &self.planes,
            &self.contracts,
        )
    }
}

impl Shipped {
    /// Opens the acknowledgements, and holds the trails' retention to them: a day is deleted only
    /// once its seal is acknowledged (Audit Plane, Retention).
    fn open(storage: &OpenedStorage, identified: &Identified) -> Result<Self> {
        let store: Arc<dyn ShippedStore> = match storage.backend.open() {
            Backend::Volume(volume) => Arc::new(VolumeShipped::new(volume.root())),
            Backend::Shared(shared) => Arc::clone(
                &shared
                    .host_handle::<ShippedState>()
                    .context("the shared backend keeps no audit.ship acknowledgements")?
                    .0,
            ),
        };
        identified
            .trails
            .gate_retention_with(Arc::new(ShippedFloor(Arc::clone(&store))));
        let lag = Arc::new(ShipLag::new(
            Arc::clone(&identified.trails),
            Arc::clone(&store),
            storage.time.now_secs(),
        ));
        Ok(Self { lag, store })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::collections::BTreeMap;

    use permguard_core::config::SETTING_AUDIT_RETENTION_SECURITY;
    use permguard_host::audit::ship::{Acked, Shipped as Acknowledged, Shipper};
    use permguard_host::audit::{Class, HOST};
    use permguard_host::composition::Opened;
    use permguard_membership::run::testing::Followed;

    use super::super::testing::TestHost;
    use super::*;

    /// What starts a Host with its own ring and a Data Plane that keeps `"kept"`.
    fn composition(host: &TestHost) -> Composition {
        host.with_data_plane(Declaration::receives_imports)
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_plane_open("data", Arc::new(|_| Ok(Opened::with_state("kept"))))
    }

    /// ISO-014: once dropped, what the Host opened for its Planes holds nothing of the volume, and
    /// opens again over the same identity.
    #[test]
    fn iso_014_capabilities_dropped_give_back_what_they_opened() {
        let host = TestHost::new("capabilities-open");
        let memberships = Followed::default();
        let composition = composition(&host).with_its_part_replaced(Arc::new(memberships.clone()));
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let before = host.open_files();
        let opened = || composition.open_capabilities(&declared, &storage, &identified);

        let capabilities = opened().expect("opens");

        let space = identified.placed[0].space.plane_id();
        assert!(capabilities.rings.operations.is_some());
        assert!(memberships.keep_what_is_of(&space));
        assert!(capabilities.backups.is_some());
        let kept = capabilities.planes.states["data"].clone().expect("a state");
        assert_eq!(kept.downcast_ref::<&str>(), Some(&"kept"));
        let held = (
            Arc::downgrade(&capabilities.rings.registry),
            Arc::downgrade(capabilities.rings.operations.as_ref().expect("the ring")),
            Arc::downgrade(&capabilities.shipped.lag),
            Arc::downgrade(&capabilities.shipped.store),
            Arc::downgrade(&identified.trails),
        );
        drop(capabilities);
        assert_eq!(
            Arc::strong_count(&kept),
            1,
            "the Plane's state is still held"
        );
        assert!(held.0.upgrade().is_none(), "the key registry is still held");
        assert!(held.1.upgrade().is_none(), "the Host's ring is still held");
        assert!(held.2.upgrade().is_none(), "the lag is still held");
        assert!(memberships.are_gone(), "the memberships are still held");
        assert_eq!(host.open_files(), before);
        drop(opened().expect("opens again in the same process"));
        drop(identified);
        assert!(
            held.3.upgrade().is_none() && held.4.upgrade().is_none(),
            "the trails hold themselves, or what gates their retention"
        );
    }

    /// ISO-014: refused at its start, by a Plane halfway and at its end, the phase leaves nothing of
    /// the volume open, and the same process opens it next.
    #[test]
    fn iso_014_capabilities_that_do_not_open_leave_nothing_open() {
        let host = TestHost::new("capabilities-refuse");
        let composition = composition(&host);
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let before = host.open_files();
        // What the last of them opens, the directory of the backups, is a file.
        let backups = host
            .volume()
            .join("host")
            .join(permguard_host::operations::backup::DIRECTORY);
        std::fs::write(&backups, b"").expect("written");

        for (why, refusing) in [
            (
                "no key manager",
                self::composition(&host).with_keys_factory(|_, _| anyhow::bail!("no key manager")),
            ),
            (
                "no store of its own",
                self::composition(&host)
                    .with_plane_open("data", Arc::new(|_| anyhow::bail!("no store of its own"))),
            ),
            ("opening the backups", self::composition(&host)),
        ] {
            let refused = refusing
                .open_capabilities(&declared, &storage, &identified)
                .err()
                .expect("refused");
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
            assert_eq!(host.open_files(), before, "{why}");
        }

        std::fs::remove_file(&backups).expect("removed");
        composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the next start");
    }

    /// A day of a trail past its retention is kept until the Audit Plane acknowledged the seal that
    /// closes it, and goes then (Audit Plane, Retention).
    #[test]
    fn a_day_is_kept_until_the_audit_plane_acknowledged_it() {
        let host = TestHost::new("capabilities-unshipped");
        let composition = composition(&host);
        let (wall, storage, identified) =
            host.identified_at_will(&composition, &[(SETTING_AUDIT_RETENTION_SECURITY, "24h")]);
        let declared = [Declaration::new("data")];
        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");
        let trails = &identified.trails;
        // `None` once retention deleted a part of the trail.
        let kept = || {
            trails
                .holds(Class::Security, HOST, &[])
                .expect("the trail reads")
                .is_some()
        };

        // What seals the days signs from its first pass on, which the run makes.
        let ring = capabilities.rings.operations.as_ref().expect("the ring");
        ring.maintain_now().expect("its first key signs");
        wall.jump(4 * 86_400);
        let sealed = trails.sweep().expect("swept");
        assert!(kept(), "nothing is acknowledged");
        let acknowledged = Acked {
            audit_plane:
                "permguard://cluster.local/global/local-region/platform/audit-plane/default"
                    .parse()
                    .expect("an identifier"),
            through: None,
            seal: Some((sealed[0].clone(), [0; 32])),
        };
        let trail = format!("{}:{HOST}", Class::Security.as_str());
        capabilities
            .shipped
            .store
            .store(&Acknowledged(BTreeMap::from([(
                (Shipper::Host, trail),
                acknowledged,
            )])))
            .expect("kept");
        trails.sweep().expect("swept");
        assert!(!kept(), "its seal is acknowledged");
    }

    /// What a Plane's streams are kept by asks the parts this Host opened after them.
    #[test]
    fn a_planes_retention_is_handed_the_parts() {
        let host = TestHost::new("capabilities-retention");
        let memberships = Followed::default();
        let composition = host
            .with_data_plane(Declaration::receives_imports)
            .with_its_part_replaced(Arc::new(memberships.clone()))
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_plane_open(
                "data",
                Arc::new(|opening| {
                    let streams = opening.streams.as_ref().expect("the Host's ring");
                    Ok(Opened::with_state(Arc::clone(streams.retention)))
                }),
            );
        let (storage, identified) = host.identified(&composition);
        let capabilities = composition
            .open_capabilities(&[Declaration::new("data")], &storage, &identified)
            .expect("the capabilities");

        let retention = capabilities.planes.states["data"].clone().expect("held");
        drop(capabilities);

        assert!(!memberships.stores_are_gone(), "the retention reads them");
        drop(retention);
        assert!(memberships.stores_are_gone(), "and nothing else does");
    }
}
