// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The slots each space's own Plane fills once it registers, one for each space whose Plane
//! declares that it does: what its memberships are served with.

use std::collections::BTreeMap;
use std::sync::Arc;

use permguard_host::composition::{
    Declaration, FenceGate, PlacedPlane, RevocationSlot, RunReceipts,
};
use permguard_host::membership::registrations::RegistrationSlot;
use permguard_host_core::ids::PlaneId;

/// The slots of every space of a Host.
pub(super) struct PlaneSlots {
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

impl PlaneSlots {
    pub(super) fn of(planes: &[PlacedPlane<'_>]) -> Self {
        Self {
            run_receipts: slots(planes, Declaration::is_receiving_runs),
            import_receipts: slots(planes, Declaration::is_receiving_imports),
            fences: slots(planes, Declaration::is_fencing_tenants),
            revocations: slots(planes, Declaration::is_learning_revoked_hosts),
            registrations: slots(planes, Declaration::is_coordinating_registrations),
        }
    }
}

/// One empty slot of `T` for each space whose Plane declares the part `takes` reads.
fn slots<T: Default>(
    planes: &[PlacedPlane<'_>],
    takes: impl Fn(&Declaration) -> bool,
) -> BTreeMap<PlaneId, Arc<T>> {
    planes
        .iter()
        .filter(|placed| takes(placed.declaration))
        .map(|placed| (placed.space.plane_id(), Arc::default()))
        .collect()
}
