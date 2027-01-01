// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The fourth phase of a start: what the Host gives its Planes, and what each keeps of its own.
//!
//! | Part          | What it opens                                                    |
//! | ------------- | ---------------------------------------------------------------- |
//! | `rings`       | the key rings of the Host and of each Plane                      |
//! | `planes`      | the stores and the streams of each Plane, which the Plane opens  |
//! | `memberships` | the side each space takes of the memberships, and its secrets    |
//! | `backups`     | the Host's backups                                               |

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use permguard_host::audit::lag::ShipLag;
use permguard_host::audit::ship::{ShippedFloor, ShippedState, ShippedStore, VolumeShipped};
use permguard_host::composition::{Backend, Declaration, FenceGate, RevocationSlot, RunReceipts};
use permguard_host::membership::registrations::RegistrationSlot;
use permguard_host::operations::backup::BackupStore;
use permguard_host::streams::Retention;
use permguard_host_core::ids::PlaneId;

use super::Composition;
use super::identity::{Identified, Placed};
use super::memberships::{self, Memberships};
use super::storage::OpenedStorage;
use backups::open_backups;
use planes::Opened;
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
    pub(super) memberships: Memberships,
    pub(super) planes: Opened,
    pub(super) rings: Rings,
    pub(super) slots: Slots,
}

/// The slots each space's own Plane fills once it registers, one for each space whose Plane
/// declares that it does.
pub(super) struct Slots {
    /// Which stream runs the space keeps of what it receives (Tenants on the volume, Filed on
    /// receipt).
    pub(super) run_receipts: BTreeMap<PlaneId, Arc<RunReceipts>>,
    /// Which batches of the history it imports over `events.import` it keeps (Filed on receipt).
    pub(super) import_receipts: BTreeMap<PlaneId, Arc<RunReceipts>>,
    /// The tenant fences the memberships it coordinates are held to (Tenants).
    pub(super) fences: BTreeMap<PlaneId, Arc<FenceGate>>,
    /// Where it hands the Hosts it learned are revoked: the coordinator of the memberships of its
    /// space, which suspends theirs (Revocation).
    pub(super) revocations: BTreeMap<PlaneId, Arc<RevocationSlot>>,
    /// Where it hands the registrations its space coordinates, which the Peer API serves by the
    /// space the token's `aud` names (Key registration).
    pub(super) registrations: BTreeMap<PlaneId, Arc<RegistrationSlot>>,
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
        let slots = Slots::of(&identified.placed);
        let rings = self.open_rings(declared, storage, identified)?;
        // The memberships a stream's retention reads, bound once they are open below.
        let members = Arc::new(OnceLock::new());
        let retention: Arc<dyn Retention> =
            Arc::new(crate::stream_gc::Memberships(Arc::clone(&members)));
        let planes = self.open_planes(storage, identified, &rings, &retention)?;
        let memberships = memberships::open(declared, storage, identified, &slots.fences)?;
        let backups = open_backups(storage, identified)?;
        let _ = members.set(memberships.sides.clone());
        let shipped = Shipped::open(storage, identified)?;
        Ok(Capabilities {
            shipped,
            backups,
            memberships,
            planes,
            rings,
            slots,
        })
    }
}

impl Slots {
    fn of(placed: &[Placed]) -> Self {
        Self {
            run_receipts: slots(placed, Declaration::is_receiving_runs),
            import_receipts: slots(placed, Declaration::is_receiving_imports),
            fences: slots(placed, Declaration::is_fencing_tenants),
            revocations: slots(placed, Declaration::is_learning_revoked_hosts),
            registrations: slots(placed, Declaration::is_coordinating_registrations),
        }
    }
}

/// One empty slot of `T` for each space whose Plane declares the part `takes` reads.
fn slots<T: Default>(
    placed: &[Placed],
    takes: impl Fn(&Declaration) -> bool,
) -> BTreeMap<PlaneId, Arc<T>> {
    placed
        .iter()
        .filter(|placed| takes(&placed.declaration))
        .map(|placed| (placed.space.plane_id(), Arc::default()))
        .collect()
}

impl Shipped {
    /// Opens the acknowledgements, and holds the trails' retention to them: a day is deleted only
    /// once its seal is acknowledged (Audit Plane, Retention).
    fn open(storage: &OpenedStorage, identified: &Identified) -> Result<Self> {
        let store: Arc<dyn ShippedStore> = match storage.backend.open() {
            Backend::Volume(volume) => Arc::new(VolumeShipped::new(volume.root())),
            Backend::Shared(shared) => Arc::clone(
                &shared
                    .handle::<ShippedState>()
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

    use permguard_core::config::SETTING_AUDIT_RETENTION_SECURITY;
    use permguard_host::audit::ship::{Acked, Shipped as Acknowledged, Shipper};
    use permguard_host::audit::{Class, HOST};
    use permguard_host::composition::Opened;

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
        let composition = composition(&host);
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let before = host.open_files();
        let opened = || composition.open_capabilities(&declared, &storage, &identified);

        let capabilities = opened().expect("opens");

        let space = identified.placed[0].space.plane_id();
        assert!(capabilities.rings.operations.is_some());
        assert!(capabilities.slots.import_receipts.contains_key(&space));
        assert!(capabilities.memberships.secrets.contains_key(&space));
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

    /// What a Plane's streams are kept by reads the memberships this Host opened after them.
    #[test]
    fn a_planes_retention_is_handed_the_memberships() {
        let host = TestHost::new("capabilities-retention");
        let composition = host
            .with_data_plane(Declaration::receives_imports)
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

        let side = capabilities.memberships.sides.iter().next().expect("one");
        let side = Arc::downgrade(&side.store);
        let retention = capabilities.planes.states["data"].clone().expect("held");
        drop(capabilities);

        assert!(side.upgrade().is_some(), "the retention reads them");
        drop(retention);
        assert!(side.upgrade().is_none(), "and nothing else does");
    }
}
