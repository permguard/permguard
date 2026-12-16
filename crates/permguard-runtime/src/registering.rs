// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's enrollment and key registration at the shared Planes that run in its own process,
//! and at the Control Plane each of its Data Planes follows (`req1-iam-community.md` Key
//! registration, Memberships step 3, Audit Plane, Inventory Plane, Instances).
//!
//! ```text
//! at start, once each coordinator is published, within a second of a key set's rotation, and
//! every audit.ship_interval:
//!   Inventory Plane  ◀── the Host's enrollment, with its own token
//!   Audit Plane      ◀── the Host's enrollment, then each space's keys, each with its own token
//!   Control Plane    ◀── the Host's enrollment, then the keys of each space that follows it,
//!                        each with its own token, on the Control Plane's Peer API
//! ```
//!
//! | Rule                 | Here                                                                 |
//! | -------------------- | -------------------------------------------------------------------- |
//! | only what changed    | a space registers again only when its keys, attestation key, boot or generation changed: a ring rotation registers it again |
//! | one generation       | on a volume the claim generation; on a shared Host the generation of the job's lease it registers under, one instance at a time |
//! | kept before it leaves| `host/registered` on a volume, a row of the Host's shared state on `postgresql-s3` |
//! | which spaces, which keys | [`key_sets`]: the Host's own with `host.operations`, every Plane's but the Audit and the Platform Plane's |
//!
//! The shared Planes' coordinators are the Planes' own, published by their modules ([`InProcess`]);
//! a Host whose Audit or Inventory Plane runs elsewhere reaches it on its Peer API (WP-26). The
//! Control Plane a space follows is reached on its Peer API, the calls published by the space's
//! Plane ([`Followed`]), whatever process the Control Plane runs in.

use std::sync::Arc;
use std::time::Duration;

use permguard_core::identifier::Identifier;
use permguard_host::first_contact::Attesting;
use permguard_host::identity::Identity;
use permguard_host::jobs::Jobs;
use permguard_host::keys::ring::Ring;
use permguard_host::membership::registration::host::{
    Coordinator, Followed, InProcess, RegisteredStore, Registering, RegisteringKey, Registrant,
    RingKey, Space, key_sets,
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
    /// The Control Plane each space follows, once its Plane published it.
    pub followed: Arc<Followed>,
    pub spaces: Vec<Registers>,
    /// `audit.ship_interval`.
    pub every: Duration,
    pub time: Arc<TimeGuard>,
    /// How many spaces the last pass registered at the Control Plane each follows, none refused:
    /// what a join at start waits for, since a Control Plane opens no session to a space it holds
    /// no registration of (SEC-002).
    pub at_control_planes: tokio::sync::watch::Sender<usize>,
}

/// The coordinators published: the Audit and the Inventory Plane, and how many spaces follow a
/// Control Plane published.
type Reached = (bool, bool, usize);

/// What is published now.
fn published(driving: &Driving) -> Reached {
    (
        driving.coordinators.audit().is_some(),
        driving.coordinators.inventory().is_some(),
        driving
            .spaces
            .iter()
            .filter(|space| following(driving, space).is_some())
            .count(),
    )
}

/// The Control Plane `space` follows, once published: a space of the Host's, never the Host's own.
fn following(driving: &Driving, space: &Registers) -> Option<Arc<dyn Coordinator>> {
    match space.registrant {
        Registrant::Space(plane_id) => driving.followed.of(plane_id),
        Registrant::Host => None,
    }
}

/// One pass at the coordinators published: under the job, the generation its holding gives.
fn pass(driving: &Driving, runtime: &tokio::runtime::Handle) -> Reached {
    let (audit, inventory) = (
        driving.coordinators.audit(),
        driving.coordinators.inventory(),
    );
    let reached = published(driving);
    if reached == (false, false, 0) {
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
            let mut refused = runtime.block_on(registering.at_shared_planes(
                audit.as_deref(),
                inventory.as_deref(),
                &spaces,
                driving.time.now_secs(),
            ));
            // Each space that follows a Control Plane, toward the one it follows.
            let controls: Vec<(Arc<dyn Coordinator>, &Space<'_>)> = driving
                .spaces
                .iter()
                .zip(&spaces)
                .filter_map(|(held, space)| {
                    following(driving, held).map(|control| (control, space))
                })
                .collect();
            let controls: Vec<(&dyn Coordinator, &Space<'_>)> = controls
                .iter()
                .map(|(control, space)| (control.as_ref(), *space))
                .collect();
            let at_controls =
                runtime.block_on(registering.at_control_planes(&controls, driving.time.now_secs()));
            driving
                .at_control_planes
                .send_replace(controls.len().saturating_sub(at_controls.len()));
            refused.extend(at_controls);
            for (at, refusal) in &refused {
                tracing::warn!(
                    event.name = "host.registration_refused",
                    component = "host",
                    at = %at,
                    code = refusal.code,
                    reason = %refusal.reason,
                    "a registration at a shared Plane of this process, or at a Control Plane, was \
                     not made: the next pass makes it again"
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

/// The key each registering set signs with now: a rotation, a revocation's replacement included,
/// is the next registration in the chain (`req1-iam-community.md` Key registration), made at the
/// next look rather than at the next interval, so the coordinators verify the new key's batches
/// as soon as they can.
fn signing(driving: &Driving) -> Vec<Option<String>> {
    use permguard_core::keys::Sign as _;
    driving
        .spaces
        .iter()
        .flat_map(|space| space.keys.iter())
        .map(|key| {
            key.0
                .active_key_id()
                .ok()
                .map(|kid| kid.as_str().to_owned())
        })
        .collect()
}

/// Runs the pass at once each coordinator is published, at once a key set rotates, and every
/// `audit.ship_interval` after.
pub fn drive(driving: Driving) -> Driven {
    let driving = Arc::new(driving);
    Driven(tokio::spawn(async move {
        let mut looks = tokio::time::interval(LOOK);
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut reached = (false, false, 0);
        let mut signed = Vec::new();
        let mut last: Option<tokio::time::Instant> = None;
        loop {
            looks.tick().await;
            let published = published(&driving);
            let signing = signing(&driving);
            let due = last.is_none_or(|last| last.elapsed() >= driving.every);
            if published == (false, false, 0) || (published == reached && signing == signed && !due)
            {
                continue;
            }
            signed = signing;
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
