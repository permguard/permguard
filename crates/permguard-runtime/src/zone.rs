// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The zone keys pass (WP-4.7): every minute, this Host receives, as a member, the keys each of its
//! `zone.secrets` tasks grants whose receipt is not of its manifest's epoch, then reloads the
//! keyrings its Planes read, so the keys they use follow the receipts (iteration 05, decision C11).
//! A Host holding a coordinator root keys with it only what no coordinator delivered (BUG-0344).
//! Each space keeps its own keyring, the keys its side received from its own Control Plane, so two
//! Data Planes of one Host, each following a Control Plane of its own, never key with the other's
//! (`req1-iam-community.md` Host Space Capabilities, Secrets).

use std::sync::Arc;
use std::time::Duration;

use permguard_host::api::HostApi;
use permguard_host::membership::{MembershipError, Sides};
use permguard_host::secrets::{Coordinator, ZoneHandle, ZoneKeyring, ZoneKeys, ZonePurpose};
use permguard_host::spaces::PlaneId;

/// The keyrings a Host's Planes read: each side's, and the Host's own for every other space.
#[derive(Clone, Default)]
pub struct Keyrings {
    /// The keyring of a space that keeps no side: its coordinator root's keys alone.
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

/// Holds in each keyring the zone keys it reads now: a side's, those it received from its Control
/// Plane, then for every purpose none delivered those of this Host's own coordinator root, `own`;
/// the Host's, its root's alone.
pub fn reload(
    sides: &Sides,
    keys: &ZoneKeys,
    keyrings: &Keyrings,
    own: Option<&Coordinator>,
) -> Result<(), MembershipError> {
    for (space, keyring) in &keyrings.spaces {
        if let Some(side) = sides.of(*space) {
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

/// The running pass; dropping it stops it.
pub struct Receiving(tokio::task::JoinHandle<()>);

impl Drop for Receiving {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs the pass now and every [`PASS`] until the handle is dropped, reloading `keyrings` after
/// each, as [`reload`] does.
pub fn drive(
    api: Arc<HostApi>,
    sides: Sides,
    keys: Arc<ZoneKeys>,
    keyrings: Keyrings,
    own: Option<Coordinator>,
) -> Receiving {
    Receiving(tokio::spawn(async move {
        let mut interval = tokio::time::interval(PASS);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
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
