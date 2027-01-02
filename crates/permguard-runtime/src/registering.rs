// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's work toward the shared Planes its platform record names, and its key registration
//! at the Control Plane each of its Data Planes follows (`req1-iam-community.md` Key registration,
//! Memberships step 3, Audit Plane, Inventory Plane, Instances, Platform Plane).
//!
//! ```text
//! at start, once each coordinator is reached, within a second of a key set's rotation or of the
//! Identity Sources a Control Plane is proved under being held or changed, and every
//! audit.ship_interval:
//!   Inventory Plane  ◀── the Host's enrollment, with its own token
//!   Audit Plane      ◀── the Host's enrollment, then each space's keys, each with its own token
//!   Control Plane    ◀── the Host's enrollment, then the keys of each space that follows it,
//!                        each with its own token, on the Control Plane's Peer API
//!   Audit Plane      ◀── audit.ship, else its heartbeat ([`crate::audit_ship`])
//! at start and every inventory.report_interval:
//!   Inventory Plane  ◀── inventory.report, else its heartbeat ([`crate::reporting`])
//! ```
//!
//! The Audit and Inventory Plane are those the platform record names now, read at every pass, so
//! a succession moves the Host's work to the new one: each reached in this process when it runs
//! that very Plane ([`InProcess`]), else on its Peer API ([`SharedPeers`]). The record held keeps
//! serving while the Platform Plane is unreachable.
//!
//! | Rule                 | Here                                                                 |
//! | -------------------- | -------------------------------------------------------------------- |
//! | only what changed    | a space registers again only when its keys, credential key, boot or generation changed: a ring rotation registers it again |
//! | one generation       | on a volume the claim generation; on a shared Host the generation of the job's lease it registers under, one instance at a time |
//! | kept before it leaves| `host/registered` on a volume, a row of the Host's shared state on `postgresql-s3` |
//! | which spaces, which keys | [`key_sets`]: the Host's own with `host.operations`, every Plane's but the Audit and the Platform Plane's |
//!
//! The Control Plane a space follows is reached on its Peer API, the calls published by the
//! space's Plane ([`Followed`]), whatever process the Control Plane runs in. Registering, shipping
//! and reporting run in one job, so on a shared Host one instance does all three under one lease
//! generation, the one it registers with: the boot and generation the Audit Plane's sessions name
//! are those that ship.

use std::sync::Arc;
use std::time::Duration;

use permguard_core::identifier::PermguardId;
use permguard_host::authz::AuthorityTrust;
use permguard_host::first_contact::SigningCredential;
use permguard_host::identity::Identity;
use permguard_host::jobs::Jobs;
use permguard_host::keys::ring::Ring;
use permguard_host::platform::HeldPlatform;
use permguard_host::registration::host::{
    Coordinator, Destination, Followed, InProcess, Refused, RegisteredStore, Registering,
    RegisteringKey, Registrant, RingKey, SharedPeers, Space, key_sets, shared_coordinator,
};
use permguard_host::registration::record::{EarlierEpoch, Generation};
use permguard_host::time::TimeGuard;

use crate::tasks::Tasks;

/// The single job the registrations run as on a shared Host: one instance at a time, under its
/// lease and with its generation.
const JOB: &str = "host-registrations";
/// How often the pass looks for a coordinator newly published, between two whole passes.
const LOOK: Duration = Duration::from_secs(1);
/// What the Host reports while a coordinator refuses a space as a clone of the boot before it.
pub const REGISTRATION_CLONE: &str = permguard_core::codes::iam::REGISTRATION_CLONE;
/// The spaces the last pass found refused as a clone: the window a crash leaves, until the last
/// boot's session ends at its token's expiry.
pub const CLONE_WINDOW: permguard_core::metrics::Metric = permguard_core::metrics::Metric::gauge(
    "permguard_host_registration_clone_window",
    "Spaces the last registering pass found refused as a clone of the boot before (registration_clone): their records wait in the spool until that boot's session ends.",
);

/// One space as it registers: who it calls as, its identifier, its credential and its keys.
pub struct Registers {
    pub registrant: Registrant,
    pub identifier: PermguardId,
    pub credential: SigningCredential,
    pub keys: Vec<RingKey>,
}

impl Registers {
    /// The space of `kind` proved as `identifier`, registering `rings`, signing with `credential`,
    /// its files or its X.509-SVID: `None` when it registers nowhere ([`key_sets`]), or when a key
    /// set it registers is not held or its credential cannot be read, said in the log.
    pub fn of(
        registrant: Registrant,
        identifier: PermguardId,
        credential: Option<SigningCredential>,
        rings: &dyn Fn(
            Option<permguard_host_core::ids::PlaneId>,
            permguard_host::composition::RingId,
        ) -> Option<Arc<Ring>>,
    ) -> Option<Self> {
        let sets = key_sets(identifier.kind())?;
        let Some(credential) = credential else {
            tracing::warn!(
                event.name = "host.registration_without_credential",
                component = "host",
                identifier = %identifier,
                "the space's credential is an SVID and this binary reads no Workload API: it \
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
                    "the key set is not held, `operations.keys` or the Plane's own `keys` being off: \
                     its space registers nowhere, and of a Host that does not register no trail \
                     ships"
                );
                return None;
            };
            keys.push(RingKey(ring, set.as_str()));
        }
        Some(Self {
            registrant,
            identifier,
            credential,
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
    /// The shared Planes on their Peer API, when this Host reaches any there.
    pub peers: Option<Arc<dyn SharedPeers>>,
    /// The platform record held: the Audit and Inventory Plane it names now.
    pub platform: Arc<HeldPlatform>,
    /// The Control Plane each space follows, once its Plane published it.
    pub followed: Arc<Followed>,
    /// What the Host trusts of its Authority Plane: the Identity Sources it publishes are the only
    /// ones a Control Plane's credential is proved under ([`proving`]).
    pub trust: Arc<AuthorityTrust>,
    pub spaces: Vec<Registers>,
    /// The shared Planes an embedded Host's application composes beside it, facades it reaches in
    /// process: registered nowhere, shipped and reported to never (D-584, D-889).
    pub local: Vec<PermguardId>,
    /// The Host's `audit.ship`, when its trails are composed.
    pub shipping: Option<crate::audit_ship::Shipped>,
    /// The Host's `inventory.report`.
    pub reporting: Option<crate::reporting::Reporting>,
    /// `audit.ship_interval`.
    pub every: Duration,
    /// Set by an answer under `regulated` that waits for its witness: ship at once.
    pub nudged: Arc<std::sync::atomic::AtomicBool>,
    /// `inventory.report_interval`.
    pub report_every: Duration,
    pub time: Arc<TimeGuard>,
    /// How many spaces the last pass registered at the Control Plane each follows, none refused:
    /// what a join at start waits for, since a Control Plane opens no session to a space it holds
    /// no registration of (SEC-002).
    pub at_control_planes: tokio::sync::watch::Sender<usize>,
    /// Where a clone window is reported: the Host's readiness, `host status`.
    pub lifecycle: permguard_core::lifecycle::Lifecycle,
    pub metrics: permguard_core::Metrics,
}

impl Driving {
    /// How long a pass holds the job: two of the longer interval, so its holder asks again while it
    /// still holds it: the same generation, extended, and no registration made again only because a
    /// holding lapsed between two passes.
    fn hold(&self) -> Duration {
        self.every.max(self.report_every).saturating_mul(2)
    }
}

/// The coordinators reached: the Audit and the Inventory Plane, by identifier, and how many spaces
/// follow a Control Plane published.
type Reached = (Option<String>, Option<String>, usize);

/// The Audit and the Inventory Plane reached, each when it is.
type SharedPlanes = (Option<Arc<dyn Coordinator>>, Option<Arc<dyn Coordinator>>);

/// The Audit and the Inventory Plane the record names now, each in this process or on its Peer
/// API: `None` while no record is held, or one is not reached yet.
fn shared(driving: &Driving) -> SharedPlanes {
    let Some(record) = driving.platform.current() else {
        return (None, None);
    };
    let peers = driving.peers.as_deref();
    let reached = |named: Destination, in_process| {
        (!driving.local.contains(&named.coordinator))
            .then(|| shared_coordinator(&named, in_process, peers))
            .flatten()
    };
    (
        reached(Destination::audit(&record), driving.coordinators.audit()),
        reached(
            Destination::inventory(&record),
            driving.coordinators.inventory(),
        ),
    )
}

/// What is reached now.
fn published(driving: &Driving) -> Reached {
    let (audit, inventory) = shared(driving);
    (
        audit.map(|held| held.identifier().to_string()),
        inventory.map(|held| held.identifier().to_string()),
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

/// What a pass does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Due {
    register: bool,
    /// `audit.ship` alone, under the registrations held; it follows every registration too.
    ship: bool,
    report: bool,
}

impl Due {
    /// What is due: what the pass before asked for, the registrations when something they follow
    /// changed or their interval passed, `register`, and the report.
    fn of(asked: Asked, register: bool, report: bool) -> Self {
        Self {
            register: register || asked.register,
            ship: asked.ship,
            report,
        }
    }
}

/// What a pass of `audit.ship` asks for at once, not an interval later.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Asked {
    /// A trail handed over waits for key epochs the last registration did not carry.
    register: bool,
    /// A backlog leaves over many passes, each bounded, so the job's other work goes on between two
    /// of them.
    ship: bool,
}

/// One pass at the coordinators reached: under the job, the generation its holding gives; the
/// registrations when `due.register`, `audit.ship` then or when `due.ship`, `inventory.report` when
/// `due.report`. Answers what was reached, and what the pass asks to go on with at once.
fn pass(driving: &Driving, runtime: &tokio::runtime::Handle, due: Due) -> (Reached, Asked) {
    let (audit, inventory) = shared(driving);
    let reached = published(driving);
    if reached == (None, None, 0) {
        return (reached, Asked::default());
    }
    let mut asked = Asked::default();
    driving.jobs.run_fenced(JOB, driving.hold(), &mut |lease| {
        let generation = lease.map_or_else(
            || Generation::Claim(driving.identity.generation()),
            Generation::Lease,
        );
        if due.register {
            register(
                driving,
                runtime,
                audit.as_deref(),
                inventory.as_deref(),
                generation,
            );
        }
        if due.register || due.ship {
            asked = ship(driving, runtime, audit.as_deref(), generation);
        }
        if due.report {
            report(driving, runtime, inventory.as_deref(), generation);
        }
        // The pass ran: what was refused goes again at the next one, under the same holding, so a
        // refusal never hands the job, and a new generation, to another instance.
        true
    });
    (reached, asked)
}

/// The earlier `host.operations` epochs the Host's own registration at `audit` carries (D-942):
/// those whose records or seals `audit` receives past another Audit Plane's acknowledgement,
/// below the epoch the Host signs with now, each proved by the identity's binding of it. None for
/// a space, or while nothing is handed over. An epoch the ring keeps no binding of is said in the
/// log: its seals go to the quarantine there, kept, never accepted unproved.
fn earlier_at(
    driving: &Driving,
    space: &Registers,
    audit: Option<&dyn Coordinator>,
) -> Vec<EarlierEpoch> {
    let (Registrant::Host, Some(audit), Some(shipped)) =
        (space.registrant, audit, driving.shipping.as_ref())
    else {
        return Vec::new();
    };
    let Some(RingKey(ring, _)) = space.keys.first() else {
        return Vec::new();
    };
    let toward = audit.identifier().to_string();
    let epochs = match shipped.shipping.handed_over_epochs(&toward) {
        Ok(epochs) => epochs
            .into_iter()
            .filter(|epoch| *epoch < ring.epoch())
            .collect::<std::collections::BTreeSet<u64>>(),
        Err(error) => {
            tracing::warn!(
                event.name = "host.registration_earlier_unread",
                component = "host",
                audit_plane = %toward,
                error = %error,
                "the key epochs of what is handed over could not be read: the Host registers its \
                 current key alone this pass"
            );
            return Vec::new();
        }
    };
    if epochs.is_empty() {
        return Vec::new();
    }
    let proved = match ring.earlier_epochs(&epochs) {
        Ok(proved) => proved,
        Err(error) => {
            tracing::warn!(
                event.name = "host.registration_earlier_unread",
                component = "host",
                audit_plane = %toward,
                error = %error,
                "the earlier key epochs could not be proved: the Host registers its current key \
                 alone this pass"
            );
            return Vec::new();
        }
    };
    let earlier: Vec<EarlierEpoch> = proved
        .into_iter()
        .filter_map(|statement| {
            Some(EarlierEpoch {
                epoch: statement.epoch,
                suite: statement.suite,
                keys: statement
                    .keys
                    .iter()
                    .filter_map(permguard_host::keys::bundle::public_of)
                    .map(|(_, public)| public)
                    .collect(),
                binding: statement.binding?,
            })
        })
        .collect();
    for epoch in &epochs {
        if !earlier.iter().any(|held| held.epoch == *epoch) {
            tracing::warn!(
                event.name = "host.registration_earlier_unbound",
                component = "host",
                audit_plane = %toward,
                epoch,
                "an earlier key epoch signs what is handed over and the ring keeps no binding of \
                 it: its seals go to the Audit Plane's quarantine"
            );
        }
    }
    earlier
}

/// The Host enrolled and its spaces' keys registered at the shared Planes reached, and each space
/// that follows a Control Plane registered there.
fn register(
    driving: &Driving,
    runtime: &tokio::runtime::Handle,
    audit: Option<&dyn Coordinator>,
    inventory: Option<&dyn Coordinator>,
    generation: Generation,
) {
    let registering = Registering::new(&driving.identity, driving.store.as_ref(), generation);
    let spaces: Vec<Space<'_>> = driving
        .spaces
        .iter()
        .map(|space| Space {
            registrant: space.registrant,
            identifier: space.identifier.clone(),
            credential: &space.credential,
            keys: space
                .keys
                .iter()
                .map(|key| key as &dyn RegisteringKey)
                .collect(),
            earlier: earlier_at(driving, space, audit),
        })
        .collect();
    let mut refused = runtime.block_on(registering.at_shared_planes(
        audit,
        inventory,
        &spaces,
        driving.time.now_secs(),
    ));
    // Each space that follows a Control Plane, toward the one it follows.
    let controls: Vec<(Arc<dyn Coordinator>, &Space<'_>)> = driving
        .spaces
        .iter()
        .zip(&spaces)
        .filter_map(|(held, space)| following(driving, held).map(|control| (control, space)))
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
    report_clones(driving, &refused);
    for refused in &refused {
        tracing::warn!(
            event.name = "host.registration_refused",
            component = "host",
            at = %refused.coordinator,
            space = refused.space.as_ref().map(tracing::field::display),
            code = refused.refusal.code,
            reason = %refused.refusal.reason,
            "a registration at a shared Plane, or at a Control Plane, was not made: the next \
             pass makes it again"
        );
    }
}

/// Says, on the Host's readiness and its gauge, which coordinators refused a space as a clone of
/// the boot before it: after a crash, the last boot's sessions stay live until their tokens
/// expire (`req1-iam-community.md` Key registration), and the space's records wait in the spool
/// meanwhile, never lost. A graceful stop ends them ([`Driven::close`]), so a planned restart
/// shows none.
fn report_clones(driving: &Driving, refused: &[Refused]) {
    let clones: Vec<String> = refused
        .iter()
        .filter(|refused| refused.refusal.code == REGISTRATION_CLONE)
        .map(|refused| {
            let space = refused.space.as_ref().map(|space| format!("`{space}` "));
            format!(
                "{}at {}: {}",
                space.unwrap_or_default(),
                refused.coordinator,
                refused.refusal.reason
            )
        })
        .collect();
    driving.metrics.set(&CLONE_WINDOW, &[], clones.len() as f64);
    if clones.is_empty() {
        driving
            .lifecycle
            .restore(permguard_core::lifecycle::HOST, REGISTRATION_CLONE);
    } else {
        let reported = driving
            .lifecycle
            .component(permguard_core::lifecycle::HOST)
            .is_some_and(|host| {
                host.degraded
                    .iter()
                    .any(|held| held.capability == REGISTRATION_CLONE)
            });
        if !reported {
            tracing::warn!(
                event.name = "host.registration_clone_window",
                component = "host",
                spaces = clones.len(),
                "the boot before this one still holds a live session, as after a crash: the \
                 Host reports `degraded: registration_clone` until it ends"
            );
        }
        driving.lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            REGISTRATION_CLONE,
            format!(
                "the boot before this one still holds a live session, as after a crash: its \
                 spaces register once that session's token expires, their records spooled \
                 meanwhile; {}",
                clones.join("; ")
            ),
        );
    }
}

/// The link to the Audit Plane `audit` names: this process's when it runs that very Plane, else
/// its Peer API.
fn audit_link(
    driving: &Driving,
    audit: &dyn Coordinator,
) -> Option<Arc<dyn permguard_host::audit::ship::AuditPlane>> {
    let in_process = driving
        .coordinators
        .audit()
        .filter(|held| held.identifier() == audit.identifier())
        .and_then(|_| driving.coordinators.audit_link());
    in_process.or_else(|| driving.peers.as_ref().map(|peers| peers.audit()))
}

/// `audit.ship` toward the Audit Plane the record names, reached as `audit` is: through this
/// process's link when it runs that Plane, else on its Peer API. Answers what goes on at once.
fn ship(
    driving: &Driving,
    runtime: &tokio::runtime::Handle,
    audit: Option<&dyn Coordinator>,
    generation: Generation,
) -> Asked {
    let (Some(shipping), Some(audit), Some(record)) =
        (&driving.shipping, audit, driving.platform.current())
    else {
        return Asked::default();
    };
    let Some(link) = audit_link(driving, audit) else {
        return Asked::default();
    };
    let registered = match driving.store.load() {
        Ok(registered) => registered,
        Err(error) => {
            tracing::warn!(
                event.name = "host.audit_ship_failed",
                component = "host",
                error = %error,
                "the Host's registrations could not be read: nothing ships this pass"
            );
            return Asked::default();
        }
    };
    match runtime.block_on(crate::audit_ship::pass(
        shipping,
        &record,
        link.as_ref(),
        &registered,
        driving.identity.boot_id(),
        generation,
        &driving.platform,
        driving.time.now_secs(),
    )) {
        Ok(passed) => {
            tracing::debug!(
                event.name = "host.audit_ship_passed",
                component = "host",
                audit_plane = %audit.identifier(),
                shipped = passed.shipped,
                behind = passed.behind,
                waiting = passed.waiting,
                heartbeat = passed.heartbeat,
                more = passed.more,
                "audit.ship ran"
            );
            // The new Audit Plane acknowledged every handover from these: the Host's membership
            // with each ends here, under the job that writes the registrations.
            if !passed.released.is_empty()
                && let Err(error) = permguard_host::registration::host::release(
                    driving.store.as_ref(),
                    &passed.released,
                )
            {
                tracing::warn!(
                    event.name = "host.audit_release_failed",
                    component = "host",
                    error = %error,
                    "the membership with an Audit Plane before a succession could not be ended: \
                     the next pass ends it"
                );
            }
            Asked {
                register: passed.register,
                ship: passed.more,
            }
        }
        Err(error) => {
            tracing::warn!(
                event.name = "host.audit_ship_failed",
                component = "host",
                error = %error,
                "audit.ship could not run: the next pass runs it again"
            );
            Asked::default()
        }
    }
}

/// `inventory.report` toward the Inventory Plane the record names, reached as `inventory` is.
fn report(
    driving: &Driving,
    runtime: &tokio::runtime::Handle,
    inventory: Option<&dyn Coordinator>,
    generation: Generation,
) {
    let (Some(reporting), Some(inventory), Some(record)) =
        (&driving.reporting, inventory, driving.platform.current())
    else {
        return;
    };
    let in_process = driving
        .coordinators
        .inventory()
        .filter(|held| held.identifier() == inventory.identifier())
        .and_then(|_| driving.coordinators.inventory_link());
    let Some(link) = in_process.or_else(|| driving.peers.as_ref().map(|peers| peers.inventory()))
    else {
        return;
    };
    let generation = match generation {
        Generation::Claim(value) => permguard_host::inventory::Generation::Claim(value),
        Generation::Lease(value) => permguard_host::inventory::Generation::Lease(value),
    };
    if let Err(error) = runtime.block_on(reporting.step(
        &record,
        link.as_ref(),
        generation,
        &driving.platform,
        driving.time.now_secs(),
    )) {
        tracing::warn!(
            event.name = "host.inventory_report_refused",
            component = "host",
            inventory_plane = %inventory.identifier(),
            error = %error,
            "inventory.report was not acknowledged: the next interval sends the report whole"
        );
    }
}

/// The pass, stopped when dropped.
pub struct Driven(
    tokio::task::AbortHandle,
    Arc<Driving>,
    /// Held by a pass while it runs: what the close waits for, so no batch of a pass under way
    /// reopens a session after the last heartbeat.
    Arc<tokio::sync::Mutex<()>>,
);

impl Drop for Driven {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Driven {
    /// Ends the driving within `within`, and with it this boot's `audit.ship` sessions at the Audit
    /// Plane the record names, once what that Plane has not acknowledged has shipped
    /// ([`crate::audit_ship::stop`]): a graceful stop's last word, so the next boot under the same
    /// claim registers at once, never refused as a clone (`req1-iam-community.md` Key registration,
    /// "once the last holder's session has ended, closed or past its lease"). The membership
    /// sessions at the Control Planes live as long as their connections, which the stop has closed.
    /// A crash says nothing: its sessions stay live until their tokens expire.
    ///
    /// The last batch leaves in the first half of `within`; the other half is the last heartbeat's.
    /// The caller cuts the close at `within`, and nothing of it goes on past that.
    pub async fn close(self, within: Duration) {
        let ship_until = tokio::time::Instant::now() + within / 2;
        self.0.abort();
        let driving = Arc::clone(&self.1);
        let passing = Arc::clone(&self.2);
        drop(self);
        // A pass under way runs on to its end: nothing of it ships after the close.
        let _passing = passing.lock().await;
        let runtime = tokio::runtime::Handle::current();
        // Dropped with this future when the close is cut: the job's thread then stops waiting.
        let (_waiting, cut) = tokio::sync::oneshot::channel();
        // Off the async workers, as every pass: it reads and writes the Host's trails.
        let closed =
            permguard_host::blocking::hand_over(move || close(&driving, &runtime, ship_until, cut));
        if let Err(error) = closed.await {
            tracing::error!(
                event.name = "host.audit_ship_close_failed",
                component = "host",
                error = %error,
                "ending this boot's audit.ship sessions stopped: they end at their tokens' expiry, \
                 the next boot refused as a clone until then"
            );
        }
    }
}

/// The last word of [`Driven::close`], on this thread: the last passes and the last heartbeat under
/// the job, which it then gives up, so another instance of a shared Host goes on at its next turn.
/// While another instance holds the job, that one ships, and this one only ends its own sessions.
/// `cut` ends the wait on the Audit Plane.
fn close(
    driving: &Driving,
    runtime: &tokio::runtime::Handle,
    ship_until: tokio::time::Instant,
    mut cut: tokio::sync::oneshot::Receiver<()>,
) {
    let (Some(shipping), Some(record)) = (&driving.shipping, driving.platform.current()) else {
        return;
    };
    let (Some(audit), _) = shared(driving) else {
        return;
    };
    let Some(link) = audit_link(driving, audit.as_ref()) else {
        return;
    };
    let mut stop = |ship_until| {
        let registered = driving
            .store
            .load()
            .map_err(|error| format!("the Host's registrations could not be read: {error}"))?;
        runtime.block_on(async {
            tokio::select! {
                stopped = crate::audit_ship::stop(
                    shipping,
                    &record,
                    link.as_ref(),
                    &registered,
                    driving.identity.boot_id(),
                    ship_until,
                    driving.time.now_secs(),
                ) => stopped,
                _ = &mut cut => Err("the time the stop has for it is over".to_owned()),
            }
        })
    };
    let mut stopped = None;
    driving.jobs.run_fenced(JOB, driving.hold(), &mut |_| {
        stopped = Some(stop(Some(ship_until)));
        false
    });
    match stopped.unwrap_or_else(|| stop(None)) {
        Ok(()) => tracing::info!(
            event.name = "host.audit_ship_closed",
            component = "host",
            audit_plane = %audit.identifier(),
            "this boot's audit.ship sessions ended at the Audit Plane: the next boot registers at \
             once"
        ),
        Err(error) => tracing::warn!(
            event.name = "host.audit_ship_close_failed",
            component = "host",
            audit_plane = %audit.identifier(),
            error = %error,
            "this boot's audit.ship sessions could not be ended: they end at their tokens' expiry, \
             the next boot refused as a clone until then"
        ),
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

/// The revision of the Identity Sources in force the Host holds, `None` while it holds none: no
/// connection to a Control Plane opens before they are held, so a pass that ran without them, at a
/// fresh start, did not register there, and the one after them registers there at once, not an
/// `audit.ship_interval` later (SEC-002); a new revision may prove a peer the last one did not.
fn proving(driving: &Driving) -> Option<u64> {
    driving
        .trust
        .identity_sources(driving.time.now_secs())
        .map(|document| document.claims.revision)
}

/// Runs the pass at once each coordinator is reached, at once a key set rotates, at once the
/// Identity Sources a Control Plane is proved under are held or change, and every
/// `audit.ship_interval` after; `audit.ship` alone while a backlog drains; the report at once and
/// every `inventory.report_interval` after.
pub fn drive(driving: Driving, tasks: &mut Tasks) -> Driven {
    let driving = Arc::new(driving);
    let held = Arc::clone(&driving);
    let passing = Arc::new(tokio::sync::Mutex::new(()));
    let running = Arc::clone(&passing);
    Driven(
        tasks.spawn("the pass at the shared Planes", async move {
            let mut looks = tokio::time::interval(LOOK);
            looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut reached: Reached = (None, None, 0);
            let mut signed = Vec::new();
            let mut proved = None;
            let mut last: Option<tokio::time::Instant> = None;
            let mut reported: Option<tokio::time::Instant> = None;
            let mut asked = Asked::default();
            loop {
                looks.tick().await;
                let published = published(&driving);
                if published == (None, None, 0) {
                    continue;
                }
                let nudged = driving
                    .nudged
                    .swap(false, std::sync::atomic::Ordering::SeqCst);
                let signing = signing(&driving);
                let proving = proving(&driving);
                let due = Due::of(
                    asked,
                    nudged
                        || published != reached
                        || signing != signed
                        || proving != proved
                        || last.is_none_or(|last| last.elapsed() >= driving.every),
                    published.1.is_some()
                        && (published.1 != reached.1
                            || reported.is_none_or(|at| at.elapsed() >= driving.report_every)),
                );
                if !due.register && !due.ship && !due.report {
                    continue;
                }
                if due.register {
                    signed = signing;
                    proved = proving;
                }
                asked = Asked::default();
                let (held, runtime) = (Arc::clone(&driving), tokio::runtime::Handle::current());
                // Taken before the pass is handed to its thread, so a close waits for every pass
                // handed over, one its thread has not begun included.
                let running = Arc::clone(&running).lock_owned().await;
                match permguard_host::blocking::hand_over(move || {
                    let _running = running;
                    pass(&held, &runtime, due)
                })
                .await
                {
                    Ok((passed, asks)) => {
                        // What a pass without registrations finds newly reached, the next one
                        // registers at.
                        if due.register {
                            reached = passed;
                        }
                        asked = asks;
                    }
                    Err(error) => tracing::error!(
                        event.name = "host.registration_failed",
                        component = "host",
                        error = %error,
                        "the Host's pass at its shared Planes stopped; it runs again at the next \
                         interval"
                    ),
                }
                let now = Some(tokio::time::Instant::now());
                if due.register {
                    last = now;
                }
                if due.report {
                    reported = now;
                }
            }
        }),
        held,
        passing,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use permguard_core::BoxFuture;
    use permguard_host::refusal::Refusal;
    use permguard_host::registration::host::Registered;

    use permguard_host::audit::ship::AuditPlane;
    use permguard_host::jobs::SingleJobs;

    use super::*;
    use crate::audit_ship::Shipped;
    use crate::audit_ship::tests::{Keeping, World, registered_by, secured, world};

    /// `audit.ship_interval`, longer than a test looks: past the first pass, no other is due.
    const EVERY: Duration = Duration::from_secs(3_600);
    /// What a stop has for its close.
    const CLOSING: Duration = Duration::from_secs(5);

    /// A backlog drains one pass after another without registering at each; only a trail handed
    /// over whose epochs the registration does not carry, or what a registration follows, makes one.
    #[test]
    fn a_backlog_that_drains_does_not_register_at_every_pass() {
        let draining = Asked {
            register: false,
            ship: true,
        };
        let due = Due::of(draining, false, false);
        assert_eq!((due.register, due.ship), (false, true));
        let handing_over = Asked {
            register: true,
            ship: false,
        };
        assert!(Due::of(handing_over, false, false).register);
        assert!(Due::of(draining, true, false).register);
        let nothing = Due::of(Asked::default(), false, false);
        assert!(!nothing.register && !nothing.ship && !nothing.report);
    }

    /// An Audit Plane that refuses the Host's enrollment, so every registering pass asks it for a
    /// challenge: how many did.
    struct Asking {
        identifier: PermguardId,
        asked: AtomicUsize,
    }

    impl Asking {
        fn refused<'a, T>(&self) -> BoxFuture<'a, Result<T, Refusal>> {
            Box::pin(async {
                Err(Refusal {
                    code: permguard_core::codes::common::UNAVAILABLE,
                    reason: "not now".to_owned(),
                })
            })
        }
    }

    impl Coordinator for Asking {
        fn identifier(&self) -> &PermguardId {
            &self.identifier
        }

        fn challenge(&self, _registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.refused()
        }

        fn enroll<'a>(&'a self, _enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>> {
            self.refused()
        }

        fn register<'a>(
            &'a self,
            _registrant: Registrant,
            _registration: &'a [u8],
        ) -> BoxFuture<'a, Result<String, Refusal>> {
            self.refused()
        }
    }

    /// The registrations a Host keeps, in memory.
    struct Kept(Mutex<Registered>);

    impl RegisteredStore for Kept {
        fn load(&self) -> Result<Registered, String> {
            Ok(self.0.lock().expect("held").clone())
        }

        fn store(&self, registered: &Registered) -> Result<(), String> {
            *self.0.lock().expect("held") = registered.clone();
            Ok(())
        }
    }

    /// What a Host on `world` drives with, toward an Audit Plane that registers as `asking` and
    /// keeps what it ships through `link`, its jobs held as `jobs` holds them: already registered
    /// there, and asking for no other pass within `every`.
    fn driving(
        world: &World,
        shipping: Shipped,
        asking: &Arc<Asking>,
        link: Arc<dyn AuditPlane>,
        jobs: Jobs,
        every: Duration,
    ) -> Driving {
        let keys = world.volume.root().join("test-identity-keys");
        std::fs::create_dir_all(&keys).expect("a directory");
        let identity = Arc::new(
            Identity::provision(
                &world.volume,
                Arc::new(permguard_host::keys::FileKeyProvider::new(
                    permguard_host_core::storage::Dir::open(&keys).expect("opens"),
                )),
                permguard_host::identity::Suite::Ed25519Sha256V1,
                world.time.now_secs(),
                world.time.now_secs() * 1000,
            )
            .expect("an identity"),
        );
        let coordinators = Arc::new(InProcess::new(Arc::new(permguard_core::authz::NoRules)));
        coordinators.publish_audit(Arc::clone(asking) as Arc<dyn Coordinator>);
        coordinators.publish_audit_link(link);
        let record = platform_record();
        let platform = Arc::new(HeldPlatform::in_memory(record.platform().clone()));
        let _ = platform.offer(record);
        Driving {
            store: Arc::new(Kept(Mutex::new(registered_by(
                identity.boot_id(),
                identity.generation(),
            )))),
            identity,
            jobs,
            coordinators,
            peers: None,
            platform,
            followed: Arc::new(Followed::default()),
            trust: Arc::new(AuthorityTrust::in_memory(None)),
            spaces: Vec::new(),
            local: Vec::new(),
            shipping: Some(shipping),
            reporting: None,
            every,
            nudged: Arc::default(),
            report_every: every,
            time: Arc::clone(&world.time),
            at_control_planes: tokio::sync::watch::channel(0).0,
            lifecycle: permguard_core::lifecycle::Lifecycle::new(),
            metrics: world.shipped.metrics.clone(),
        }
    }

    fn platform_record() -> permguard_core::platform::PlatformRecord {
        permguard_host::platform::testing::record("https://localhost:8443").expect("a record")
    }

    fn asking() -> Arc<Asking> {
        Arc::new(Asking {
            identifier: platform_record().audit().identifier.clone(),
            asked: AtomicUsize::new(0),
        })
    }

    /// The last record of `security:host` the Audit Plane keeps.
    fn kept(keeping: &Keeping) -> Option<u64> {
        let kept = keeping.kept.lock().expect("held");
        kept.get("security:host").copied()
    }

    /// The driving loop, one batch a pass over a backlog of several: it leaves pass after pass
    /// within the minute, not at the next `audit.ship_interval`, the Host registering at the first
    /// pass alone and again at the interval.
    #[tokio::test(start_paused = true)]
    async fn a_backlog_leaves_pass_after_pass_under_one_registration() {
        const RECORDS: u64 = 1_200;
        let world = world("driving");
        // A few hundred of them a batch.
        let long = "x".repeat(2_048);
        for _ in 0..RECORDS {
            secured(&world.shipped.engine, &long);
        }
        let (asking, keeping) = (asking(), Arc::new(Keeping::default()));
        let mut shipping = world.restarted();
        shipping.shipping = shipping
            .shipping
            .bounded(1, permguard_host::audit::ship::LOOK_AHEAD);
        let link = Arc::clone(&keeping) as Arc<dyn AuditPlane>;
        let mut tasks = Tasks::default();
        let _driven = drive(
            driving(&world, shipping, &asking, link, Jobs::on_volume(), EVERY),
            &mut tasks,
        );
        let kept = || kept(&keeping).map(|through| through + 1);
        let registered = || asking.asked.load(Ordering::SeqCst);

        tokio::time::sleep(LOOK / 2).await;
        assert!(
            kept().is_some_and(|kept| kept < RECORDS / 2),
            "{:?}",
            kept()
        );
        assert_eq!(registered(), 1, "at the first pass");
        tokio::time::sleep(LOOK * 30).await;
        assert_eq!(
            (kept(), registered()),
            (Some(RECORDS), 1),
            "the backlog left, no registration made for it"
        );
        tokio::time::sleep(EVERY).await;
        assert_eq!(registered(), 2, "registered again at the interval");
    }

    /// Key registration, "A Host that stops gracefully"; Restore and clone, `recovery_uncertain`:
    /// what the Host wrote since its last pass leaves before its last heartbeat, which states no
    /// trail ahead of what the Audit Plane keeps.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ships_what_was_written_since_the_last_pass() {
        let world = world("closing");
        let shipping = world.restarted();
        let engine = Arc::clone(&shipping.engine);
        secured(&engine, "before the pass");
        let keeping = Arc::new(Keeping::default());
        let link = Arc::clone(&keeping) as Arc<dyn AuditPlane>;
        let mut tasks = Tasks::default();
        let driven = drive(
            driving(&world, shipping, &asking(), link, Jobs::on_volume(), EVERY),
            &mut tasks,
        );
        tokio::time::sleep(LOOK / 2).await;
        assert_eq!(kept(&keeping), Some(0), "the pass");
        secured(&engine, "before the stop");

        driven.close(CLOSING).await;
        assert_eq!(kept(&keeping), Some(1), "shipped by the stop");
        let last = keeping.heartbeats.lock().expect("held").pop();
        let last = last.expect("a heartbeat");
        assert!(last.stopping, "{last:?}");
        assert_eq!(stated(&last), Some(1), "what is kept, no more");
    }

    /// Instances, "one instance at a time": while another instance of a shared Host holds the job,
    /// a stop ships nothing, and still ends its own sessions, stating what is held; the holder's
    /// ships, and gives the job up.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ships_only_as_the_holder_of_the_job_and_gives_it_up() {
        /// A job this instance holds, or another does: what its last work answered.
        struct Shared {
            holds: AtomicBool,
            kept: AtomicBool,
        }

        impl SingleJobs for Shared {
            fn run(
                &self,
                _name: &str,
                _every: Duration,
                work: &mut dyn FnMut() -> bool,
            ) -> Result<bool, String> {
                let holds = self.holds.load(Ordering::SeqCst);
                if holds {
                    self.kept.store(work(), Ordering::SeqCst);
                }
                Ok(holds)
            }
        }

        for holds in [true, false] {
            let world = world(if holds { "holder" } else { "not-holder" });
            let shipping = world.restarted();
            let engine = Arc::clone(&shipping.engine);
            secured(&engine, "before the pass");
            let keeping = Arc::new(Keeping::default());
            let link = Arc::clone(&keeping) as Arc<dyn AuditPlane>;
            let shared = Arc::new(Shared {
                holds: AtomicBool::new(true),
                kept: AtomicBool::new(false),
            });
            let jobs = Jobs(Arc::clone(&shared) as Arc<dyn SingleJobs>);
            let mut tasks = Tasks::default();
            let driven = drive(
                driving(&world, shipping, &asking(), link, jobs, EVERY),
                &mut tasks,
            );
            tokio::time::sleep(LOOK / 2).await;
            assert!(shared.kept.load(Ordering::SeqCst), "held between passes");
            secured(&engine, "before the stop");
            shared.holds.store(holds, Ordering::SeqCst);

            driven.close(CLOSING).await;
            assert_eq!(kept(&keeping), Some(u64::from(holds)), "holds: {holds}");
            let last = keeping.heartbeats.lock().expect("held").pop();
            let last = last.expect("a heartbeat");
            assert!(last.stopping, "holds: {holds}, {last:?}");
            assert_eq!(stated(&last), Some(1), "holds: {holds}");
            assert_eq!(shared.kept.load(Ordering::SeqCst), !holds, "given up");
        }
    }

    /// An Audit Plane that takes a batch and does not answer it for minutes: the stop cuts the
    /// close, and its thread ends with it, holding nothing of the Host's past that.
    #[tokio::test]
    async fn a_close_cut_on_an_audit_plane_that_never_answers_leaves_nothing_behind() {
        struct Silent(AtomicUsize);

        async fn late<T>() -> Result<T, Refusal> {
            tokio::time::sleep(Duration::from_secs(180)).await;
            Err(Refusal {
                code: permguard_core::codes::common::UNAVAILABLE,
                reason: "too late".to_owned(),
            })
        }

        impl AuditPlane for Silent {
            fn ship<'a>(
                &'a self,
                _destination: &'a permguard_host::audit::ship::Destination,
                _shipper: permguard_host::audit::ship::Shipper,
                _batch: &'a permguard_host::audit::ship::Batch,
            ) -> BoxFuture<'a, Result<permguard_host::audit::ship::Ack, Refusal>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(late())
            }

            fn heartbeat<'a>(
                &'a self,
                _destination: &'a permguard_host::audit::ship::Destination,
                _heartbeat: &'a permguard_host::audit::ship::Heartbeat,
            ) -> BoxFuture<'a, Result<permguard_host::audit::ship::HeartbeatAck, Refusal>>
            {
                Box::pin(late())
            }
        }

        let world = world("silent");
        let shipping = world.restarted();
        secured(&shipping.engine, "before the stop");
        let silent = Arc::new(Silent(AtomicUsize::new(0)));
        let link = Arc::clone(&silent) as Arc<dyn AuditPlane>;
        let held = Arc::new(driving(
            &world,
            shipping,
            &asking(),
            link,
            Jobs::on_volume(),
            EVERY,
        ));
        // Driving, no pass made yet: the close alone reaches the Audit Plane.
        let driven = Driven(
            tokio::spawn(std::future::pending::<()>()).abort_handle(),
            Arc::clone(&held),
            Arc::default(),
        );
        let asked = async {
            while silent.0.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = driven.close(CLOSING) => panic!("closed with no answer"),
            () = asked => {}
        }
        // The thread's own hold of what the Host drives with is gone.
        let ended = async {
            while Arc::strong_count(&held) > 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let ended = tokio::time::timeout(Duration::from_secs(60), ended).await;
        ended.expect("its thread ended");
        assert_eq!(silent.0.load(Ordering::SeqCst), 1, "a batch, no other");
    }

    /// The last record of `security:host` that `heartbeat` states.
    fn stated(heartbeat: &permguard_host::audit::ship::Heartbeat) -> Option<u64> {
        let trails = &heartbeat.trails;
        trails
            .iter()
            .find(|head| head.trail == "security:host")
            .expect("stated")
            .last_seq
    }
}
