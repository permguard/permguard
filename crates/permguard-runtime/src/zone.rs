// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The zone keys pass (WP-4.7): every minute, this Host receives, as a member, the keys each of its
//! `zone.secrets` tasks grants whose receipt is not of its manifest's epoch, each into its own
//! space's secrets, then reloads the keyrings its Planes read, so the keys they use follow the
//! receipts (iteration 05, decision C11). A Host running one Control Plane keys with that space's
//! zone roots only what no coordinator delivered (BUG-0344). Each space keeps its own keyring, the
//! keys its side received from its own Control Plane, so two Data Planes of one Host, each
//! following a Control Plane of its own, never key with the other's (`req1-iam-community.md` Host
//! Space Capabilities, Secrets).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use permguard_host::api::HostApi;
use permguard_host::membership::{MembershipError, Sides};
use permguard_host::secrets::{Coordinator, ZoneHandle, ZoneKeyring, ZoneKeys, ZonePurpose};
use permguard_host_core::ids::PlaneId;

/// The keyrings a Host's Planes read: each side's, and the Host's own for every other space.
#[derive(Clone, Default)]
pub struct Keyrings {
    /// The keyring of a space that keeps no side: the keys of the Host's one Control Plane alone.
    pub host: Arc<ZoneKeyring>,
    /// Each side's keyring, by its space.
    pub spaces: Vec<(PlaneId, Arc<ZoneKeyring>)>,
}

impl Keyrings {
    /// A keyring for each side of `sides`.
    pub fn of(sides: &Sides) -> Self {
        Self {
            host: Arc::default(),
            spaces: sides
                .iter()
                .map(|side| (side.space.plane_id(), Arc::default()))
                .collect(),
        }
    }
}

/// The delivered zone keys of each space that follows a Control Plane, by its plane id.
pub type SpaceKeys = BTreeMap<PlaneId, Arc<ZoneKeys>>;

/// Holds in each keyring the zone keys it reads now: a side's, those it received from its Control
/// Plane into its space's keys, then for every purpose none delivered those of the Control Plane's
/// space of this Host, `own`; the Host's, `own`'s alone.
pub fn reload(
    sides: &Sides,
    keys: &SpaceKeys,
    keyrings: &Keyrings,
    own: Option<&Coordinator>,
) -> Result<(), MembershipError> {
    for (space, keyring) in &keyrings.spaces {
        if let (Some(side), Some(keys)) = (sides.of(*space), keys.get(space)) {
            side.store.reload_zone_keys(keys, keyring, own)?;
        }
    }
    keyrings.host.replace(own.map_or_else(Vec::new, |own| {
        [ZonePurpose::AuditPseudonym, ZonePurpose::DecisionCommitment]
            .into_iter()
            .map(|purpose| ZoneHandle::coordinated(purpose, own.clone()))
            .collect()
    }));
    Ok(())
}

/// How often the pass runs.
pub const PASS: Duration = Duration::from_secs(60);
/// How often the pass looks for a membership newly active or revised, between two whole passes.
const LOOK: Duration = Duration::from_secs(1);

/// The running pass; dropping it stops it.
pub struct Receiving(tokio::task::JoinHandle<()>);

impl Drop for Receiving {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs the pass now, every [`PASS`], and within a [`LOOK`] of a membership as a member becoming
/// active or revised, until the handle is dropped, reloading `keyrings` after each, as [`reload`]
/// does: a Data Plane approved decides with its zone keys at once, not a minute later.
pub fn drive(
    api: Arc<HostApi>,
    sides: Sides,
    keys: SpaceKeys,
    keyrings: Keyrings,
    own: Option<Coordinator>,
) -> Receiving {
    Receiving(tokio::spawn(async move {
        let mut looks = tokio::time::interval(LOOK);
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last: Option<tokio::time::Instant> = None;
        let mut active = Vec::new();
        loop {
            looks.tick().await;
            let now_active = api.active_as_member();
            if now_active == active && last.is_some_and(|last| last.elapsed() < PASS) {
                continue;
            }
            active = now_active;
            last = Some(tokio::time::Instant::now());
            let received = api.zone_due(&keys).await;
            if received > 0 {
                tracing::info!(
                    event.name = "host.membership.zone_keys_received",
                    component = "host",
                    tasks = received,
                    "zone keys are received and confirmed"
                );
            }
            if let Err(error) = reload(&sides, &keys, &keyrings, own.as_ref()) {
                tracing::warn!(
                    event.name = "host.membership.zone_keys_unread",
                    component = "host",
                    error = %error,
                    "the zone keys received could not be read: the Planes keep the ones they hold \
                     until the next pass"
                );
            }
        }
    }))
}
