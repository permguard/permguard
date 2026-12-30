// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Whether the Audit Plane witnessed a space's security mutations (`req1-iam-community.md` Restore
//! and clone, `witnessed`; Management APIs): under `regulated` a security mutation applies at
//! once, but is answered as witnessed only once the Audit Plane has acknowledged it, and only an
//! Audit Plane on another Host than the space's witnesses anything.
//!
//! ```text
//! a change commits ─▶ its record in its space's security trail, shipped in `security_seq` order
//! answer           ─▶ mark: each security trail of the space, its last record now
//!                  ─▶ nudge the shipper, and wait, at most [`BOUND`], until the active Audit
//!                     Plane acknowledged every trail up to its mark, and a seal over each
//!                     mutation in it
//!                  ─▶ `witnessed: true` then; `false` past the bound, outside `regulated`, or
//!                     when the active Audit Plane is a space of this Host
//! ```
//!
//! The acknowledgements are the ones the shipper keeps ([`super::ship::ShippedStore`]), and the
//! trails the engine's: on a shared Host both are its shared state, so an instance answers what the
//! instance shipping acknowledged. A mark counts every record of the trail up to it, the mutation's
//! own included, so the answer never claims more than was acknowledged. The seal is asked for since
//! `restore reconcile` replays only sealed mutations; the ordinary records after the mutation need
//! none.

use std::sync::Arc;
use std::time::{Duration, Instant};

use permguard_core::identifier::PermguardId;

use super::backlog::{Records, acknowledged_seal, security_seq, view};
use super::ship::{Acked, ShippedStore, Shipper};
use super::{Class, Engine, HeldTrail, trail_name};
use crate::platform::HeldPlatform;

/// How long an answer under `regulated` waits for the Audit Plane's acknowledgement by default:
/// past it the answer says `false`, the change still applied.
pub const BOUND: Duration = Duration::from_secs(10);
/// How often the acknowledgements are read again while an answer waits.
const LOOK: Duration = Duration::from_millis(50);

/// The security trails of one space up to their last record when an answer marked them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// Each trail, and the sequence of its last record.
    heads: Vec<(HeldTrail, u64)>,
    shipper: Shipper,
}

/// What tells whether the Audit Plane witnessed a space's security mutations.
pub struct Witness {
    engine: Arc<Engine>,
    shipped: Arc<dyn ShippedStore>,
    platform: Arc<HeldPlatform>,
    /// Whether the assurance profile is `regulated`: outside it nothing is answered witnessed.
    regulated: bool,
    /// The identifiers of this Host's spaces, from its space registry: an active Audit Plane among
    /// them runs on this Host, and witnesses nothing of it.
    own: Vec<PermguardId>,
    /// What wakes the shipper to ship at once: called while an answer waits.
    nudge: Nudge,
    /// How long an answer waits at most.
    bound: Duration,
}

/// What wakes the Host's shipper to ship at once, beside its interval.
pub type Nudge = Arc<dyn Fn() + Send + Sync>;

impl std::fmt::Debug for Witness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Witness")
            .field("regulated", &self.regulated)
            .finish_non_exhaustive()
    }
}

impl Witness {
    /// The witness of the Host whose trails `engine` keeps and whose acknowledgements `shipped`
    /// holds, its Audit Plane the one `platform` names, `own` its spaces' identifiers; `nudge`
    /// wakes its shipper, and an answer waits at most `bound` ([`BOUND`] unless a test says).
    pub fn new(
        engine: Arc<Engine>,
        shipped: Arc<dyn ShippedStore>,
        platform: Arc<HeldPlatform>,
        regulated: bool,
        own: Vec<PermguardId>,
        nudge: Nudge,
        bound: Duration,
    ) -> Self {
        Self {
            engine,
            shipped,
            platform,
            regulated,
            own,
            nudge,
            bound,
        }
    }

    /// The security trails `shipper` ships up to their last record now: `None` outside
    /// `regulated`, when the active Audit Plane runs on this Host, or when the trails cannot be
    /// read, so nothing is answered witnessed then.
    pub fn mark(&self, shipper: Shipper) -> Option<Mark> {
        if !self.regulated || self.on_this_host() {
            return None;
        }
        let mut heads = Vec::new();
        let trails = self.engine.shipped_trails().ok()?;
        // One of the space's own trails does not say what it holds.
        if trails.unreadable.iter().any(|(class, unreadable)| {
            *class == Class::Security && unreadable.plane_id == shipper.plane_id()
        }) {
            return None;
        }
        for held in trails.held {
            let (apart, class, resource) = &held;
            let shipping = apart
                .or_else(|| self.engine.space_of(resource))
                .map_or(Shipper::Host, Shipper::Space);
            if *class != Class::Security || shipping != shipper {
                continue;
            }
            let state = self.engine.trail_state(&held).ok()?;
            if let Some(last) = state.and_then(|state| state.next_seq.checked_sub(1)) {
                heads.push((held, last));
            }
        }
        (!heads.is_empty()).then_some(Mark { heads, shipper })
    }

    /// Whether the active Audit Plane, on another Host, acknowledged every trail of `mark` up to
    /// it, and a seal over each mutation in it.
    pub fn witnessed(&self, mark: &Mark) -> bool {
        let Some(record) = self.platform.current() else {
            return false;
        };
        if self.on_this_host() {
            return false;
        }
        let active = &record.audit().identifier;
        let Ok(shipped) = self.shipped.load() else {
            return false;
        };
        mark.heads.iter().all(|(held, seq)| {
            shipped
                .of(mark.shipper, &trail_name(held.1, &held.2))
                .is_some_and(|acked| {
                    acked.audit_plane == *active
                        && acked.through.is_some_and(|through| through >= *seq)
                        && self.sealed(held, *seq, acked).unwrap_or(false)
                })
        })
    }

    /// Whether every record of `held` up to `seq` that carries a `security_seq` is under the last
    /// seal acknowledged.
    fn sealed(&self, held: &HeldTrail, seq: u64, acked: &Acked) -> Result<bool, String> {
        let store = view(&self.engine, held)?;
        let from = match &acked.seal {
            Some((name, digest)) => acknowledged_seal(store.as_ref(), name, digest)?.1 + 1,
            None => 0,
        };
        for read in Records::of(store.as_ref(), None, from, seq + 1)? {
            if security_seq(&read?.record).is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The `witnessed` of an answer about what `shipper` ships, from a blocking caller: marked
    /// now, the shipper nudged, waited for at most its bound.
    pub fn wait_blocking(&self, shipper: Shipper) -> bool {
        let Some(mark) = self.mark(shipper) else {
            return false;
        };
        let started = Instant::now();
        loop {
            if self.witnessed(&mark) {
                return true;
            }
            if started.elapsed() >= self.bound {
                return false;
            }
            (self.nudge)();
            std::thread::sleep(LOOK);
        }
    }

    /// Whether the active Audit Plane is a space of this Host.
    fn on_this_host(&self) -> bool {
        self.platform
            .current()
            .is_some_and(|record| self.own.contains(&record.audit().identifier))
    }
}

/// The witness of one space: what a Plane answers its security mutations' `witnessed` with,
/// `shipper` the space whose trails its records are kept in.
#[derive(Debug, Clone)]
pub struct SpaceWitness {
    pub witness: Arc<Witness>,
    pub shipper: Shipper,
}

impl SpaceWitness {
    /// The witness of the space the Host registered a Plane in, when the Host composes one: the
    /// `Witness` among `context`'s extensions, which the runtime places beside its shipper.
    pub fn of_plane(
        context: &permguard_core::PlaneContext<'_>,
        registration: &crate::composition::Registration,
    ) -> Option<Self> {
        Some(Self {
            witness: context.extension::<Witness>()?,
            shipper: Shipper::Space(*registration.space()?.plane_id().as_bytes()),
        })
    }

    /// The `witnessed` of an answer about this space: it blocks, at most [`BOUND`], under
    /// `regulated` only.
    pub fn witnessed(&self) -> bool {
        self.witness.wait_blocking(self.shipper)
    }
}

/// A witness for the tests of the Planes that answer `witnessed`.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use permguard_core::identifier::PermguardId;
    use permguard_core::platform::PlatformRecord;

    use super::super::ship::{Acked, ShippedStore, Shipper};
    use super::super::{Class, Engine};
    use super::Witness;
    use crate::platform::HeldPlatform;

    /// A witness over `engine`'s trails, its acknowledgements kept in `shipped`, its Audit Plane
    /// the one `record` names, `own` this Host's spaces, waiting at most `bound`. Its nudge
    /// seals and acknowledges, when `acknowledging`, every security trail up to its last record, as
    /// a shipper whose Audit Plane keeps all it is sent would; it counts the nudges.
    pub fn witness(
        engine: Arc<Engine>,
        shipped: Arc<dyn ShippedStore>,
        record: PlatformRecord,
        regulated: bool,
        own: Vec<PermguardId>,
        acknowledging: bool,
        bound: Duration,
    ) -> (Arc<Witness>, Arc<AtomicUsize>) {
        if acknowledging && !engine.seals() {
            engine.seal_with(Arc::new(super::super::suite::SuiteSigner));
        }
        let audit_plane = record.audit().identifier.to_string();
        let platform = Arc::new(HeldPlatform::in_memory(record.platform().clone()));
        platform.offer(record);
        let nudges = Arc::new(AtomicUsize::new(0));
        let nudge = {
            let (engine, shipped, nudges) = (
                Arc::clone(&engine),
                Arc::clone(&shipped),
                Arc::clone(&nudges),
            );
            Arc::new(move || {
                nudges.fetch_add(1, Ordering::SeqCst);
                if acknowledging {
                    acknowledge(&engine, shipped.as_ref(), &audit_plane);
                }
            })
        };
        let witness = Witness::new(engine, shipped, platform, regulated, own, nudge, bound);
        (Arc::new(witness), nudges)
    }

    /// Every security trail of `engine` sealed now, and acknowledged by `audit_plane` up to its last
    /// record.
    fn acknowledge(engine: &Engine, shipped: &dyn ShippedStore, audit_plane: &str) {
        let mut held = shipped.load().expect("the acknowledgements");
        for (apart, class, resource) in engine.every_trail().expect("the trails") {
            if class != Class::Security {
                continue;
            }
            let shipper = apart
                .or_else(|| engine.space_of(&resource))
                .map_or(Shipper::Host, Shipper::Space);
            let state = engine
                .seal_in(apart, class, &resource, true)
                .expect("sealed");
            held.0.insert(
                (shipper, format!("{}:{resource}", class.as_str())),
                Acked {
                    audit_plane: permguard_core::identifier::PermguardId::parse(audit_plane)
                        .expect("an Audit Plane"),
                    through: state.next_seq.checked_sub(1),
                    seal: state
                        .last_checkpoint
                        .map(|seal| (seal.name, *seal.digest.raw())),
                },
            );
        }
        shipped.store(&held).expect("kept");
    }
}
