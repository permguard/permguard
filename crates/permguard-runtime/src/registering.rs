// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's enrollment and key registration at the shared Planes that run in its own process
//! (`req1-iam-community.md` Key registration, Audit Plane, Inventory Plane, Instances).
//!
//! ```text
//! at start, once each coordinator is published, and every audit.ship_interval:
//!   Inventory Plane  ◀── the Host's enrollment, with its own token
//!   Audit Plane      ◀── the Host's enrollment, then each space's keys, each with its own token
//! ```
//!
//! | Rule                 | Here                                                                 |
//! | -------------------- | -------------------------------------------------------------------- |
//! | only what changed    | a space registers again only when its keys, attestation key, boot or generation changed: a ring rotation registers it again |
//! | one generation       | on a volume the claim generation; on a shared Host the generation of the job's lease it registers under, one instance at a time |
//! | kept before it leaves| `host/registered` on a volume, a row of the Host's shared state on `postgresql-s3` |
//! | which spaces, which keys | [`key_sets`]: the Host's own with `host.operations`, every Plane's but the Audit and the Platform Plane's |
//!
//! The coordinators are the Planes' own, published by their modules ([`InProcess`]); a Host whose
//! Audit or Inventory Plane runs elsewhere reaches it on its Peer API (WP-26).

use std::sync::Arc;
use std::time::Duration;

use permguard_core::identifier::Identifier;
use permguard_host::first_contact::Attesting;
use permguard_host::identity::Identity;
use permguard_host::jobs::Jobs;
use permguard_host::keys::ring::Ring;
use permguard_host::membership::registration::host::{
    InProcess, RegisteredStore, Registering, RegisteringKey, Registrant, RingKey, Space, key_sets,
};
use permguard_host::membership::registration::record::Generation;
use permguard_host::time::TimeGuard;

/// The single job the registrations run as on a shared Host: one instance at a time, under its
/// lease and with its generation.
const JOB: &str = "host-registrations";
/// How often the pass looks for a coordinator newly published, between two whole passes.
const LOOK: Duration = Duration::from_secs(1);

/// One space as it registers: who it calls as, its identifier, its attestation and its keys.
pub struct Registers {
    pub registrant: Registrant,
    pub identifier: Identifier,
    pub attesting: Attesting,
    pub keys: Vec<RingKey>,
}

impl Registers {
    /// The space of `kind` attested as `identifier`, registering `rings`, signing with `attesting`,
    /// its files or its X.509-SVID: `None` when it registers nowhere ([`key_sets`]), or when a key
    /// set it registers is not held or its attestation cannot be read, said in the log.
    pub fn of(
        registrant: Registrant,
        identifier: Identifier,
        attesting: Option<Attesting>,
        rings: &dyn Fn(
            Option<permguard_host::spaces::PlaneId>,
            permguard_host::composition::RingId,
        ) -> Option<Arc<Ring>>,
    ) -> Option<Self> {
        let sets = key_sets(identifier.kind())?;
        let Some(attesting) = attesting else {
            tracing::warn!(
                event.name = "host.registration_unattested",
                component = "host",
                identifier = %identifier,
                "the space's attestation is an SVID and this binary reads no Workload API: it \
                 registers nowhere"
            );
            return None;
        };
        let mut keys = Vec::new();
        for set in sets {
            // A space registers the sets of its own space, the Host its own ring.
            let space = match registrant {
                Registrant::Host => None,
                Registrant::Space(plane_id) => Some(plane_id),
            };
            let Some(ring) = rings(space, *set) else {
                tracing::warn!(
                    event.name = "host.registration_keyless",
                    component = "host",
                    identifier = %identifier,
                    ring = set.as_str(),
                    "the space's key set is not held: it registers nowhere"
                );
                return None;
            };
            keys.push(RingKey(ring, set.as_str()));
        }
        Some(Self {
            registrant,
            identifier,
            attesting,
            keys,
        })
    }
}

/// What the pass runs with.
pub struct Driving {
    pub identity: Arc<Identity>,
    pub store: Arc<dyn RegisteredStore>,
    pub jobs: Jobs,
    pub coordinators: Arc<InProcess>,
    pub spaces: Vec<Registers>,
    /// `audit.ship_interval`.
    pub every: Duration,
    pub time: Arc<TimeGuard>,
}

/// One pass at the coordinators published: under the job, the generation its holding gives.
fn pass(driving: &Driving, runtime: &tokio::runtime::Handle) -> (bool, bool) {
    let (audit, inventory) = (
        driving.coordinators.audit(),
        driving.coordinators.inventory(),
    );
    let reached = (audit.is_some(), inventory.is_some());
    if reached == (false, false) {
        return reached;
    }
    // Held two intervals, so its holder asks again while it still holds it: the same generation,
    // extended, and no registration made again only because a holding lapsed between two passes.
    driving
        .jobs
        .run_fenced(JOB, driving.every.saturating_mul(2), &mut |lease| {
            let generation = lease.map_or_else(
                || Generation::Claim(driving.identity.generation()),
                Generation::Lease,
            );
            let registering =
                Registering::new(&driving.identity, driving.store.as_ref(), generation);
            let spaces: Vec<Space<'_>> = driving
                .spaces
                .iter()
                .map(|space| Space {
                    registrant: space.registrant,
                    identifier: space.identifier.clone(),
                    attestation: &space.attesting,
                    keys: space
                        .keys
                        .iter()
                        .map(|key| key as &dyn RegisteringKey)
                        .collect(),
                })
                .collect();
            let refused = runtime.block_on(registering.at_shared_planes(
                audit.as_deref(),
                inventory.as_deref(),
                &spaces,
                driving.time.now_secs(),
            ));
            for (at, refusal) in &refused {
                tracing::warn!(
                    event.name = "host.registration_refused",
                    component = "host",
                    at = %at,
                    code = refusal.code,
                    reason = %refusal.reason,
                    "a registration at a shared Plane of this process was not made: the next pass \
                     makes it again"
                );
            }
            // The pass ran: what was refused goes again at the next one, under the same holding, so
            // a refusal never hands the job, and a new generation, to another instance.
            true
        });
    reached
}

/// The pass, stopped when dropped.
pub struct Driven(tokio::task::JoinHandle<()>);

impl Drop for Driven {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs the pass at once each coordinator is published, and every `audit.ship_interval` after.
pub fn drive(driving: Driving) -> Driven {
    let driving = Arc::new(driving);
    Driven(tokio::spawn(async move {
        let mut looks = tokio::time::interval(LOOK);
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut reached = (false, false);
        let mut last: Option<tokio::time::Instant> = None;
        loop {
            looks.tick().await;
            let published = (
                driving.coordinators.audit().is_some(),
                driving.coordinators.inventory().is_some(),
            );
            let due = last.is_none_or(|last| last.elapsed() >= driving.every);
            if published == (false, false) || (published == reached && !due) {
                continue;
            }
            let (driving, runtime) = (Arc::clone(&driving), tokio::runtime::Handle::current());
            match tokio::task::spawn_blocking(move || pass(&driving, &runtime)).await {
                Ok(passed) => reached = passed,
                Err(error) => tracing::error!(
                    event.name = "host.registration_failed",
                    component = "host",
                    error = %error,
                    "the registration pass stopped; it runs again at the next interval"
                ),
            }
            last = Some(tokio::time::Instant::now());
        }
    }))
}
