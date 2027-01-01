// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Each space's side of its memberships (`req1-iam-community.md` Host Space Capabilities,
//! Membership sides; Files on the volume, Memberships).
//!
//! A Control Plane's space coordinates the memberships of its members; a Data Plane's space
//! follows the one Control Plane its configuration names. Each keeps its own side in its own
//! store, `spaces/<plane_id>/members/` on a volume and rows keyed by its plane id on
//! `postgresql-s3`: two Control Planes of one Host never hold each other's members, and two Data
//! Planes of one Host each follow their own Control Plane, so each mirrors and ships only through
//! its own memberships.
//!
//! | Space kind      | Its side                                   |
//! | --------------- | ------------------------------------------ |
//! | `control-plane` | the memberships it coordinates             |
//! | `data-plane`    | the memberships it holds with its Control Plane |
//! | any other       | none: the Host's own memberships are registrations |

use std::sync::Arc;

use permguard_core::identifier::{Kind, PermguardId};

use super::{Held, Store};
use crate::spaces::Space;
use permguard_host_core::ids::PlaneId;

/// Whether a space of `kind` keeps a side of memberships.
pub fn keeps_a_side(kind: Kind) -> bool {
    matches!(kind, Kind::ControlPlane | Kind::DataPlane)
}

/// One space's side: the space, and the store of its memberships.
#[derive(Clone)]
pub struct Side {
    pub space: Space,
    pub store: Arc<Store>,
}

impl Side {
    /// Whether the side coordinates: a Control Plane's.
    pub fn coordinates(&self) -> bool {
        self.space.kind() == Kind::ControlPlane
    }
}

/// The sides of every space a Host runs that keeps one, in the order of their plane ids.
#[derive(Clone, Default)]
pub struct Sides(Vec<Side>);

impl Sides {
    /// Holds each side to the rule of its space (CL Memberships: "a Control Plane's space follows
    /// none, and no longer stops the other spaces of its Host from following a remote one";
    /// D-606): a Control Plane's side is its own `control` coordinator, so every remote one it
    /// holds is ignored; every other side keeps the `control` memberships it follows, local or
    /// remote, even beside a Control Plane of its Host.
    pub fn hold_control_planes(&self) {
        for side in &self.0 {
            side.store.hold_control_plane(side.coordinates());
        }
    }

    /// The sides given, one per space: a space named twice keeps its first.
    pub fn new(mut sides: Vec<Side>) -> Self {
        sides.sort_by_key(|side| side.space.plane_id());
        sides.dedup_by_key(|side| side.space.plane_id());
        Self(sides)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Side> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The side of the space `plane_id`.
    pub fn of(&self, plane_id: PlaneId) -> Option<&Side> {
        self.0.iter().find(|side| side.space.plane_id() == plane_id)
    }

    /// The side of the space that runs `identifier`.
    pub fn named(&self, identifier: &PermguardId) -> Option<&Side> {
        self.0
            .iter()
            .find(|side| side.space.identifier() == identifier)
    }

    /// The sides that coordinate: every Control Plane's.
    pub fn coordinating(&self) -> impl Iterator<Item = &Side> {
        self.0.iter().filter(|side| side.coordinates())
    }

    /// The sides that follow a Control Plane: every Data Plane's.
    pub fn following(&self) -> impl Iterator<Item = &Side> {
        self.0.iter().filter(|side| !side.coordinates())
    }

    /// The side that holds the membership `id`, of whatever role.
    pub fn holding(&self, id: &[u8; 16]) -> Option<&Side> {
        self.0
            .iter()
            .find(|side| side.store.membership(id).is_some())
    }

    /// The one side of the Host, when it keeps exactly one: what a call that names no space is
    /// about.
    pub fn only(&self) -> Option<&Side> {
        match self.0.as_slice() {
            [side] => Some(side),
            _ => None,
        }
    }
}

impl Sides {
    /// The store of every side.
    pub fn stores(&self) -> Vec<&Store> {
        self.0.iter().map(|side| side.store.as_ref()).collect()
    }

    /// Every membership of every side, by id.
    pub fn memberships(&self) -> Vec<([u8; 16], Held)> {
        self.0
            .iter()
            .flat_map(|side| side.store.memberships())
            .collect()
    }
}

/// The memberships a Host holds as a member, on every side.
impl crate::authz::bootstrap::Coordinators for Sides {
    fn followed(&self) -> usize {
        self.0
            .iter()
            .map(|side| crate::authz::bootstrap::Coordinators::followed(side.store.as_ref()))
            .sum()
    }
}

/// What tests open a side in.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used)]
pub mod testing {
    use crate::spaces::Space;
    use permguard_host_core::ids::PlaneId;

    /// The plane id of the space a test keeps its memberships in.
    pub const SPACE: PlaneId = PlaneId::from_bytes([0x24; 16]);

    /// The space a test keeps its memberships in: a Data Plane's.
    pub fn space() -> Space {
        Space::new(
            SPACE,
            permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/local",
            )
            .expect("an identifier"),
        )
        .expect("a space")
    }

    /// The one side of a test's Host, its memberships in `store`.
    pub fn sides(store: std::sync::Arc<super::Store>) -> super::Sides {
        super::Sides::new(vec![super::Side {
            space: space(),
            store,
        }])
    }
}
