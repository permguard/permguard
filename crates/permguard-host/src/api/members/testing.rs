// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships served over a facade on a scratch volume, for the tests of their operations
//! and of what the Host asks them.

use std::path::Path;
use std::sync::Arc;

use permguard_host_core::manifest::Role;
use permguard_host_core::storage::volume::Volume;

use super::{MembershipService, MembershipsApi};
use crate::api::sessions::PeerSessions;
use crate::api::testing::{self, Recording};
use crate::api::{HostApi, PartApi};
use crate::membership::contracts::{DECISIONS_SHIP, EVENTS_SHIP, POLICY_MIRROR};
use crate::operations::mutation::Mutations;

/// [`testing::facade`] with the memberships of one side.
pub(crate) fn facade(tag: &str) -> MembershipsApi {
    facade_with(tag, vec![permguard_host_core::rings::HOST_OPERATIONS])
}

/// [`testing::facade_with`] with the memberships of one side.
pub(crate) fn facade_with(tag: &str, rings: Vec<&'static str>) -> MembershipsApi {
    let root = testing::scratch(tag);
    let (api, _, volume) = reopen(&root, rings);
    std::mem::forget(volume);
    api
}

/// [`testing::reopen`] with the memberships `root` holds.
pub(crate) fn reopen(
    root: &Path,
    rings: Vec<&'static str>,
) -> (MembershipsApi, Arc<Mutations>, Volume) {
    reopen_with(root, rings, Arc::new(Recording::default()))
}

/// [`testing::reopen_with`] with the memberships `root` holds.
pub(crate) fn reopen_with(
    root: &Path,
    rings: Vec<&'static str>,
    trail: Arc<Recording>,
) -> (MembershipsApi, Arc<Mutations>, Volume) {
    let (host, mutations, volume) = testing::reopen_with(root, rings, trail);
    let api = over(host, &mutations, &volume);
    (api, mutations, volume)
}

/// The memberships `volume` holds, of one side, over `host`, which asks them.
fn over(host: HostApi, mutations: &Mutations, volume: &Volume) -> MembershipsApi {
    let store = crate::membership::Store::open(
        volume,
        crate::membership::sides::testing::SPACE,
        Arc::new(crate::membership::contracts::testing::known()),
    )
    .expect("the memberships open");
    mutations
        .recover(&crate::membership::Memberships(&store))
        .expect("the membership mutations recover");
    let side = MembershipService {
        space: crate::membership::sides::testing::space(),
        // The Control Plane the facade's Data Plane follows, `dataPlane.control`.
        control: Some(permguard_core::planes::settings::FollowedControl {
            url: "https://coordinator:7443".to_owned(),
            identifier: permguard_core::identifier::PermguardId::parse(
                crate::session::testing::CONTROL_PLANE,
            )
            .expect("an identifier"),
        }),
        store,
        // The coordinator's Planes consume shipped decisions and events and provide the
        // mirror, as a Control Plane declares (WP-4.4, WP-6.2c1).
        contracts: Arc::new(crate::membership::contracts::testing::acting([
            (DECISIONS_SHIP.task_type, Role::Coordinator),
            (EVENTS_SHIP.task_type, Role::Coordinator),
            (POLICY_MIRROR.task_type, Role::Coordinator),
        ])),
        connector: None,
        // A fixed policy and a verifier that checks its nonce: tasks requiring none of
        // these controls are untouched (WP-4.2).
        appraisal: crate::membership::appraisal::tests::appraisal(),
        live: Arc::default(),
        shipping: None,
        importing: None,
    };
    served(host, vec![Arc::new(side)])
}

/// The memberships `sides` holds over `host`, which asks them.
fn served(host: HostApi, sides: Vec<Arc<MembershipService>>) -> MembershipsApi {
    let api = MembershipsApi::new(PartApi::over(Arc::new(host)), sides, PeerSessions::none());
    api.host()
        .with_parts(vec![api.answers()])
        .expect("the memberships answer alone");
    api
}

/// Changes the side `at` of `api`, which the Host then asks as one made with the change.
pub(crate) fn change_side(
    api: &mut MembershipsApi,
    at: usize,
    change: impl FnOnce(&mut MembershipService),
) {
    let mut side = api.sides[at].as_ref().clone();
    change(&mut side);
    let mut sides = api.sides.clone();
    sides[at] = Arc::new(side);
    give_sides(api, sides);
}

/// Gives `api` the membership sides `sides`, as one made with them.
pub(crate) fn give_sides(api: &mut MembershipsApi, sides: Vec<Arc<MembershipService>>) {
    let declared = MembershipsApi::new(api.host.clone(), sides, api.sessions.clone());
    api.sides = declared.sides;
    api.declared = declared.declared;
    drop(declared.host);
    let answers = api.answers();
    let host = host_mut(api);
    host.parts = std::sync::OnceLock::new();
    host.with_parts(vec![answers])
        .expect("the memberships answer alone");
}

/// The Host's facade beneath `api`, to change what it was made with.
pub(crate) fn host_mut(api: &mut MembershipsApi) -> &mut HostApi {
    Arc::get_mut(&mut api.host.0).expect("nothing else holds the Host's facade")
}
