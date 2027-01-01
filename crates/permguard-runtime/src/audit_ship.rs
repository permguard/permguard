// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's `audit.ship` (`req1-iam-community.md` Audit Plane: Heartbeat, Kept by the Host;
//! Platform Plane, Unreachable): at start and every `audit.ship_interval`, the records and seals
//! the Audit Plane the platform record names has not acknowledged, then a heartbeat.
//!
//! ```text
//! platform record held ─▶ the active Audit Plane: in this process, or on its Peer API
//! each trail           ─▶ Shipping::pass, a trail of a space only under that space's
//!                         registration of this boot and generation, acknowledged there
//! nothing left a pass could move ─▶ a heartbeat: boot, generation, each trail's head as the pass
//!                         read it
//! a Host that stops        ─▶ what is not acknowledged ships first, then the last heartbeat
//! a space restored, not settled  ─▶ nothing of it leaves, and no heartbeat states it
//! infrastructure_mismatch         ─▶ the Platform Plane's document asked again at once
//! less kept than acknowledged     ─▶ `audit_rollback`: recorded, in the heartbeat and degraded
//! records lost, or unreadable     ─▶ `audit_unreadable`: degraded, the heartbeats going on
//! a pass that cannot run          ─▶ `audit_ship`: degraded, nothing leaving meanwhile
//! ```
//!
//! | Rule                 | Here                                                                 |
//! | -------------------- | -------------------------------------------------------------------- |
//! | the record held      | the Platform Plane unreachable changes nothing: the held record serves |
//! | the boot that ships  | a space ships, and the Host sends its heartbeat, only under a registration of this boot and generation the Audit Plane acknowledged, so the session it records names the boot that ships |
//! | one holder           | the pass runs inside the Host's registering job ([`crate::registering`]), one instance of a shared Host at a time, under the generation it registered with |
//! | `audit_rollback`     | an Audit Plane that refuses as a gap the batch right after what it acknowledged, or whose heartbeat answer keeps less than it acknowledged, restored from an older backup: each trail recorded once in the Host's trail, stated in every heartbeat, `degraded: audit_rollback` and counted, until it keeps it again; never rebuilt. A Host that lost the records after what was acknowledged is refused the same way: the Audit Plane keeps the evidence in its quarantine |
//! | `audit_unreadable`   | a trail that lost records or cannot be read: `degraded: audit_unreadable`, naming it and why, counted and said once in the log, until it is read again; the ordinary records of the other trails ship and the heartbeats leave meanwhile. The records of its space that carry a `security_seq` wait for it, for as long as it takes, since they ship in the order of their numbers, and a day not shipped is not deleted: the way on is the day file put back as it was |

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::{HostId, PermguardId, Uuid};
use permguard_core::metrics::labels::OUTCOME;
use permguard_core::metrics::{Metric, Metrics};
use permguard_core::platform::PlatformRecord;
use permguard_host::audit::Engine;
use permguard_host::audit::ship::{
    Ack, AuditPlane, Batch, Destination, Heartbeat, HeartbeatAck, Pass, RolledBack, Shipper,
    Shipping, TrailHead, Unreadable,
};
use permguard_host::platform::HeldPlatform;
use permguard_host::refusal::Refusal;
use permguard_host::registration::host::Registered;
use permguard_host::registration::record::Generation;
use permguard_host_core::ids::PlaneId;
use tokio::time::Instant;

/// The batches a pass sent, by outcome: `ok`, `refused`.
pub const BATCHES: Metric = Metric::counter(
    "permguard_audit_ship_batches_total",
    "audit.ship batches sent to the Audit Plane, by outcome.",
);
/// The heartbeats sent, by outcome: `ok`, `refused`.
pub const HEARTBEATS: Metric = Metric::counter(
    "permguard_audit_ship_heartbeats_total",
    "audit.ship heartbeats sent to the Audit Plane, by outcome.",
);
/// The trails the last pass left behind, and those waiting for their handover.
pub const BEHIND: Metric = Metric::gauge(
    "permguard_audit_ship_trails_behind",
    "Trails holding records or seals the Audit Plane has not acknowledged after the last pass.",
);
/// The trails acknowledged by an Audit Plane the record no longer names.
pub const WAITING: Metric = Metric::gauge(
    "permguard_audit_ship_trails_waiting",
    "Trails waiting for their handover to the Audit Plane the record names.",
);
/// The trails the Audit Plane keeps less of than it acknowledged (`audit_rollback`).
pub const ROLLED_BACK: Metric = Metric::gauge(
    "permguard_audit_ship_trails_rolled_back",
    "Trails the Audit Plane keeps less of than it acknowledged to this Host (audit_rollback).",
);
/// The trails that lost records or cannot be read, so ship no further (`audit_unreadable`).
pub const UNREADABLE: Metric = Metric::gauge(
    "permguard_audit_ship_trails_unreadable",
    "Trails that lost records or cannot be read, so ship no further (audit_unreadable).",
);
/// What the Host reports while its Audit Plane keeps less than it acknowledged.
pub const AUDIT_ROLLBACK: &str = "audit_rollback";
/// What the Host reports while a trail lost records or cannot be read.
pub const AUDIT_UNREADABLE: &str = "audit_unreadable";
/// What the Host reports while no pass can run: its acknowledgements or its trails do not read.
pub const AUDIT_SHIP: &str = "audit_ship";
/// The most trails a degradation names.
const NAMED: usize = 8;

/// What the shipping pass runs with.
pub struct Shipped {
    pub shipping: Shipping,
    pub engine: Arc<Engine>,
    /// The Host's id, what its heartbeat names.
    pub host_id: HostId,
    pub metrics: Metrics,
    /// How far the trails stand behind the Audit Plane: told of every batch and heartbeat it
    /// acknowledged.
    pub lag: Arc<permguard_host::audit::lag::ShipLag>,
    /// Where `audit_rollback` is reported: the Host's readiness, `host status`.
    pub lifecycle: permguard_core::lifecycle::Lifecycle,
    /// The trails the Audit Plane keeps less of than it acknowledged, by space and trail.
    pub rollback: Rollback,
    /// When the Host was last restored; `None` when it never was.
    pub restored_at: Option<u64>,
}

/// The trails the Host found its Audit Plane keeping less of than it acknowledged
/// (`req1-iam-community.md` Restore and clone: "every Host keeps the last acknowledgement it got,
/// and reports `audit_rollback` when the Audit Plane no longer holds it").
#[derive(Debug, Default)]
pub struct Rollback(Mutex<BTreeMap<TrailOf, RolledBack>>);

/// A trail by the space that wrote it, the Host's own under `None`, and its name.
type TrailOf = (Option<[u8; 16]>, String);

impl Rollback {
    /// The trails held, in a heartbeat's order.
    pub fn current(&self) -> Vec<RolledBack> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Adds `found`, and forgets each trail of `kept_again`: answers the trails new to it.
    fn update<'a>(
        &self,
        found: impl IntoIterator<Item = &'a RolledBack>,
        kept_again: impl Fn(&TrailOf) -> bool,
    ) -> Vec<RolledBack> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|trail, _| !kept_again(trail));
        let mut new = Vec::new();
        for rolled in found {
            let key = (rolled.plane_id, rolled.trail.clone());
            if !held.contains_key(&key) {
                new.push(rolled.clone());
            }
            held.insert(key, rolled.clone());
        }
        new
    }
}

/// Records each trail newly found rolled back in the Host's trail, and reports what is held now:
/// `degraded: audit_rollback`, naming the trails, and the gauge.
fn report_rollback(shipped: &Shipped, audit_plane: &PermguardId, new: &[RolledBack]) {
    let audit_plane_text = audit_plane.to_string();
    for rolled in new {
        let plane_id = rolled
            .plane_id
            .map(|plane_id| PlaneId::from_bytes(plane_id).to_string());
        let mut facts = vec![
            ("audit_plane", permguard_core::Fact::Text(&audit_plane_text)),
            ("trail", permguard_core::Fact::Text(&rolled.trail)),
        ];
        if let Some(plane_id) = &plane_id {
            facts.push(("plane_id", permguard_core::Fact::Text(plane_id)));
        }
        if let Some(acknowledged) = rolled.acknowledged {
            facts.push(("acknowledged", permguard_core::Fact::Uint(acknowledged)));
        }
        if let Some(kept) = rolled.kept {
            facts.push(("kept", permguard_core::Fact::Uint(kept)));
        }
        let event = permguard_core::AuditEvent::new(
            permguard_host::audit::AUDIT_ROLLBACK,
            permguard_core::Subject::System("audit-ship"),
        )
        .with_facts(&facts);
        if let Err(error) = shipped.engine.append(&event, None) {
            tracing::error!(
                event.name = "host.audit_rollback_unrecorded",
                component = "host",
                error = %error,
                "an audit_rollback could not be recorded in the Host's trail"
            );
        }
        tracing::error!(
            event.name = "host.audit_rollback",
            component = "host",
            audit_plane = %audit_plane,
            trail = %rolled.trail,
            acknowledged = rolled.acknowledged,
            kept = rolled.kept,
            "the Audit Plane keeps less of a trail than it acknowledged, restored from an older \
             backup, or the Host lost the records that follow (`audit_unreadable`); the loss is \
             reported, never rebuilt"
        );
    }
    let held = shipped.rollback.current();
    shipped.metrics.set(&ROLLED_BACK, &[], held.len() as f64);
    if held.is_empty() {
        shipped
            .lifecycle
            .restore(permguard_core::lifecycle::HOST, AUDIT_ROLLBACK);
    } else {
        shipped.lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            AUDIT_ROLLBACK,
            format!(
                "the Audit Plane `{audit_plane}` keeps less than it acknowledged, or the Host lost \
                 the records that follow, of: {}",
                held.iter()
                    .map(|rolled| rolled.trail.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

/// Reports that no pass can run, `error` saying why: `degraded: audit_ship`, its remedy named.
fn report_failed(shipped: &Shipped, error: &str) {
    shipped.lifecycle.degrade(
        permguard_core::lifecycle::HOST,
        AUDIT_SHIP,
        format!(
            "audit.ship cannot run: no record, seal or heartbeat leaves this Host, and no audit \
             day is deleted meanwhile. If its acknowledgements do not read (`host/shipped.cbor` \
             on a volume), stop the Host and put the file back from a backup, or remove it: every \
             trail is then sent again from its start, and the Audit Plane acknowledges again what \
             it keeps: {error}"
        ),
    );
}

/// Reports the trails that lost records or cannot be read: `degraded: audit_unreadable`, naming
/// each with why, and the gauge.
fn report_unreadable(shipped: &Shipped, unreadable: &[Unreadable]) {
    shipped
        .metrics
        .set(&UNREADABLE, &[], unreadable.len() as f64);
    if unreadable.is_empty() {
        shipped
            .lifecycle
            .restore(permguard_core::lifecycle::HOST, AUDIT_UNREADABLE);
        return;
    }
    let named: Vec<String> = unreadable
        .iter()
        .take(NAMED)
        .map(|unreadable| format!("{}: {}", unreadable.trail, unreadable.reason))
        .collect();
    let more = match unreadable.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!("; and {more} more"),
    };
    shipped.lifecycle.degrade(
        permguard_core::lifecycle::HOST,
        AUDIT_UNREADABLE,
        format!(
            "audit trails that lost records or cannot be read ship no further. The security \
             numbers of their spaces wait for them, and no day holding one is deleted meanwhile: \
             put back each day file as it was, from a backup, for them to go on: {}{more}",
            named.join("; ")
        ),
    );
}

/// A link that lets a shipper through only under its registration of this boot and generation,
/// acknowledged at the Audit Plane shipped to: any other batch is held back, sent again once the
/// registration is.
struct Registering<'a> {
    link: &'a dyn AuditPlane,
    registered: &'a Registered,
    boot_id: [u8; 16],
    generation: Generation,
    /// When the last batch may leave, on a stop, so its last heartbeat keeps its time: a batch
    /// sent before it is waited for.
    until: Option<Instant>,
}

impl Registering<'_> {
    /// Whether a batch may still leave.
    fn open(&self) -> Result<(), Refusal> {
        if self.until.is_some_and(|until| Instant::now() >= until) {
            return Err(Refusal {
                code: codes::common::UNAVAILABLE,
                reason:
                    "the Host stops, and its time to ship is over: the next boot ships the rest"
                        .to_owned(),
            });
        }
        Ok(())
    }

    fn current(&self, audit_plane: &PermguardId, shipper: Shipper) -> Result<(), Refusal> {
        let plane_id = match shipper {
            Shipper::Host => PlaneId::HOST,
            Shipper::Space(plane_id) => PlaneId::from_bytes(plane_id),
        };
        if self
            .registered
            .current(audit_plane, plane_id, &self.boot_id, self.generation)
        {
            return Ok(());
        }
        Err(Refusal {
            code: codes::common::UNAVAILABLE,
            reason: format!(
                "the space {plane_id} holds no registration of this boot at `{audit_plane}` yet: \
                 its trail ships once it does"
            ),
        })
    }
}

impl AuditPlane for Registering<'_> {
    fn ready(&self, destination: &Destination, shipper: Shipper) -> Result<(), Refusal> {
        self.open()?;
        self.current(&destination.audit_plane, shipper)?;
        self.link.ready(destination, shipper)
    }

    fn ship<'a>(
        &'a self,
        destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, Refusal>> {
        Box::pin(async move {
            self.open()?;
            self.current(&destination.audit_plane, shipper)?;
            self.link.ship(destination, shipper, batch).await
        })
    }

    fn heartbeat<'a>(
        &'a self,
        destination: &'a Destination,
        heartbeat: &'a Heartbeat,
    ) -> BoxFuture<'a, Result<HeartbeatAck, Refusal>> {
        Box::pin(async move {
            self.current(&destination.audit_plane, Shipper::Host)?;
            self.link.heartbeat(destination, heartbeat).await
        })
    }
}

/// What one pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Passed {
    pub shipped: usize,
    pub behind: usize,
    pub waiting: usize,
    /// Whether a heartbeat was heard.
    pub heartbeat: bool,
    /// Whether another pass has more to do at once ([`permguard_host::audit::ship::Pass::more`]).
    pub more: bool,
    /// Whether the Host registers again at once
    /// ([`permguard_host::audit::ship::Pass::register`]).
    pub register: bool,
    /// The Audit Planes in the record's `history` no trail is acknowledged by any longer: the
    /// Host's membership with each ends (Changing the Audit Plane, the Host's step 3).
    pub released: Vec<String>,
}

/// Ships through `link` what the Audit Plane `record` names has not acknowledged, one pass of it
/// ([`Shipping::pass`]) at `now` by the Host's clock, and reports what it found: the refusals, the
/// trails left behind, rolled back or unreadable.
async fn ship(
    shipped: &Shipped,
    record: &PlatformRecord,
    link: &Registering<'_>,
    now: u64,
) -> Result<Pass, String> {
    let pass = match shipped.shipping.pass(record, link).await {
        Ok(pass) => pass,
        Err(error) => {
            report_failed(shipped, &error);
            return Err(error);
        }
    };
    shipped
        .lifecycle
        .restore(permguard_core::lifecycle::HOST, AUDIT_SHIP);
    let destination = Destination::of(record);
    for (trail, refusal) in &pass.refused {
        if refusal.code != codes::common::UNAVAILABLE {
            tracing::warn!(
                event.name = "host.audit_ship_refused",
                component = "host",
                audit_plane = %destination.audit_plane,
                trail = %trail,
                code = refusal.code,
                reason = %refusal.reason,
                "the Audit Plane refused a batch: it is kept and sent again at the next pass"
            );
        }
    }
    shipped
        .metrics
        .add(&BATCHES, &[(OUTCOME, "ok")], pass.shipped as f64);
    shipped
        .metrics
        .add(&BATCHES, &[(OUTCOME, "refused")], pass.refused.len() as f64);
    shipped.metrics.set(&BEHIND, &[], pass.behind as f64);
    shipped.metrics.set(&WAITING, &[], pass.waiting as f64);
    if pass.shipped > 0 {
        shipped.lag.acknowledged(now);
    }
    let new = shipped
        .rollback
        .update(&pass.rolled_back, |trail| pass.acknowledged.contains(trail));
    report_rollback(shipped, &destination.audit_plane, &new);
    report_unreadable(shipped, &pass.unreadable);
    Ok(pass)
}

/// One pass toward the Audit Plane `record` names, through `link`, under `generation`, the
/// registrations the Host holds `registered`, at `now` by the Host's clock: a trail's records and
/// seals not acknowledged, then a heartbeat; `platform` asked again at once on
/// `infrastructure_mismatch`.
#[allow(clippy::too_many_arguments)]
pub async fn pass(
    shipped: &Shipped,
    record: &PlatformRecord,
    link: &dyn AuditPlane,
    registered: &Registered,
    boot_id: [u8; 16],
    generation: Generation,
    platform: &HeldPlatform,
    now: u64,
) -> Result<Passed, String> {
    let gated = Registering {
        link,
        registered,
        boot_id,
        generation,
        until: None,
    };
    let pass = ship(shipped, record, &gated, now).await?;
    let destination = Destination::of(record);
    let mut mismatch = pass
        .refused
        .iter()
        .any(|(_, refusal)| refusal.code == codes::iam::INFRASTRUCTURE_MISMATCH);
    let mut passed = Passed {
        shipped: pass.shipped,
        behind: pass.behind,
        waiting: pass.waiting,
        heartbeat: false,
        more: pass.more,
        register: pass.register,
        released: pass.released.clone(),
    };
    // Whatever the pass shipped: a Host that writes at every interval would never state its trails
    // otherwise, and what it stated last would stand for ever. A trail the Audit Plane refuses for
    // what was lost, or that cannot be read, may never ship again: the Host is heard all the same,
    // its heartbeat stating the loss.
    if pass.behind == pass.stuck {
        let heartbeat = Heartbeat {
            audit_plane: destination.audit_plane.clone(),
            host_id: shipped.host_id,
            boot_id,
            generation,
            trails: pass.heads,
            audit_rollback: shipped.rollback.current(),
            stopping: false,
            restored_at: shipped.restored_at,
        };
        match gated.heartbeat(&destination, &heartbeat).await {
            Ok(ack)
                if ack.audit_plane == heartbeat.audit_plane && ack.host_id == heartbeat.host_id =>
            {
                shipped.metrics.count(&HEARTBEATS, &[(OUTCOME, "ok")]);
                shipped.lag.acknowledged(now);
                passed.heartbeat = true;
                // What the Audit Plane keeps of every trail stated, against what it acknowledged:
                // the trails it keeps again are forgotten, those it keeps less of held, those it
                // refused in this very pass, as it keeps what it acknowledged, not what follows,
                // and those that cannot be read.
                let found = shipped.shipping.rolled_back(&ack)?;
                let stated: BTreeSet<_> = heartbeat
                    .trails
                    .iter()
                    .filter(|head| !head.unreadable)
                    .map(|head| (head.plane_id, head.trail.clone()))
                    .collect();
                let refused: BTreeSet<_> = pass
                    .rolled_back
                    .iter()
                    .map(|rolled| (rolled.plane_id, rolled.trail.clone()))
                    .collect();
                let new = shipped.rollback.update(&found, |trail| {
                    stated.contains(trail) && !refused.contains(trail)
                });
                report_rollback(shipped, &destination.audit_plane, &new);
            }
            Ok(_) => {
                shipped.metrics.count(&HEARTBEATS, &[(OUTCOME, "refused")]);
                tracing::warn!(
                    event.name = "host.audit_heartbeat_refused",
                    component = "host",
                    audit_plane = %destination.audit_plane,
                    "the Audit Plane answered the heartbeat of another Host or for another Plane"
                );
            }
            Err(refusal) => {
                shipped.metrics.count(&HEARTBEATS, &[(OUTCOME, "refused")]);
                mismatch |= refusal.code == codes::iam::INFRASTRUCTURE_MISMATCH;
                tracing::warn!(
                    event.name = "host.audit_heartbeat_refused",
                    component = "host",
                    audit_plane = %destination.audit_plane,
                    code = refusal.code,
                    reason = %refusal.reason,
                    "the heartbeat was not heard: the next pass sends one again"
                );
            }
        }
    }
    if mismatch {
        // The Audit Plane refuses this Host's record: read the document again at once (Platform
        // Plane, Refresh).
        platform.want();
    }
    Ok(passed)
}

/// The generation the Host's own registration at `audit_plane` was made under, when it was made
/// under the boot `boot_id`: what its heartbeat names.
fn held_generation(
    registered: &Registered,
    audit_plane: &PermguardId,
    boot_id: &[u8; 16],
) -> Option<Generation> {
    let made = registered
        .coordinators
        .get(&audit_plane.to_string())?
        .spaces
        .get(&PlaneId::HOST.to_string())?
        .made
        .as_ref()?;
    if made.boot_id != Uuid::from_bytes(*boot_id).to_string() {
        return None;
    }
    match made.generation_kind.as_str() {
        "claim" => Some(Generation::Claim(made.generation)),
        "lease" => Some(Generation::Lease(made.generation)),
        _ => None,
    }
}

/// The end of a Host that stops gracefully, `now` by its clock: what the Audit Plane `record` names
/// has not acknowledged ships first, then the last heartbeat, `stopping`, ends there every
/// `audit.ship` session of the boot `boot_id`, the Host's own and its spaces', so the next boot
/// registers at once (`req1-iam-community.md` Key registration).
///
/// | Rule             | Here                                                                     |
/// | ---------------- | ------------------------------------------------------------------------ |
/// | what is stated   | each trail as the last pass read it: a Host that shipped it all is behind on nothing, and one that could not is behind, as it states |
/// | written meanwhile| the Planes still serve: a record written after its trail was read is not stated, and ships with the next boot |
/// | the close        | recorded in the Host's trail after that, so it ships with the next boot too |
/// | `ship_until`     | when the last batch may leave, so the heartbeat keeps the time after it. `None` when another instance of a shared Host holds the job: this one ships nothing and states what is held |
///
/// Sent only under the Host's registration of this boot there; without one there is no session of
/// this boot to end.
pub async fn stop(
    shipped: &Shipped,
    record: &PlatformRecord,
    link: &dyn AuditPlane,
    registered: &Registered,
    boot_id: [u8; 16],
    ship_until: Option<Instant>,
    now: u64,
) -> Result<(), String> {
    let destination = Destination::of(record);
    let Some(generation) = held_generation(registered, &destination.audit_plane, &boot_id) else {
        return Ok(());
    };
    let gated = Registering {
        link,
        registered,
        boot_id,
        generation,
        until: ship_until,
    };
    let trails = match ship_until {
        Some(until) => ship_last(shipped, record, &gated, until, now).await?,
        None => shipped.shipping.heads()?,
    };
    let audit_rollback = shipped.rollback.current();
    let audit_plane = destination.audit_plane.to_string();
    let facts = [("audit_plane", permguard_core::Fact::Text(&audit_plane))];
    let event = permguard_core::AuditEvent::new(
        permguard_host::audit::AUDIT_SHIP_CLOSED,
        permguard_core::Subject::System("audit-ship"),
    )
    .with_facts(&facts);
    shipped
        .engine
        .append(&event, None)
        .map_err(|error| format!("recording the close: {error}"))?;
    let heartbeat = Heartbeat {
        audit_plane: destination.audit_plane.clone(),
        host_id: shipped.host_id,
        boot_id,
        generation,
        trails,
        audit_rollback,
        stopping: true,
        restored_at: shipped.restored_at,
    };
    let ack = gated
        .heartbeat(&destination, &heartbeat)
        .await
        .map_err(|refusal| format!("{}: {}", refusal.code, refusal.reason))?;
    if ack.audit_plane != heartbeat.audit_plane || ack.host_id != heartbeat.host_id {
        return Err("the Audit Plane answered for another Host or another Plane".to_owned());
    }
    Ok(())
}

/// The last passes of a Host that stops, one after another while a backlog drains and until
/// `until`: the trails as the last one read them, or as they are held when it could not run.
async fn ship_last(
    shipped: &Shipped,
    record: &PlatformRecord,
    link: &Registering<'_>,
    until: Instant,
    now: u64,
) -> Result<Vec<TrailHead>, String> {
    loop {
        match ship(shipped, record, link, now).await {
            Ok(pass) if pass.more && Instant::now() < until => {}
            Ok(pass) => {
                if pass.behind > 0 {
                    tracing::warn!(
                        event.name = "host.audit_ship_left",
                        component = "host",
                        behind = pass.behind,
                        "the Host stops with audit trails not acknowledged whole: the next boot \
                         ships the rest"
                    );
                }
                return Ok(pass.heads);
            }
            Err(error) => {
                tracing::warn!(
                    event.name = "host.audit_ship_failed",
                    component = "host",
                    error = %error,
                    "audit.ship could not run before the Host stops: the next boot runs it"
                );
                return shipped.shipping.heads();
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;

    use permguard_host::registration::host::{AtCoordinator, Made, SpaceRegistered};

    use super::*;

    const AUDIT: &str =
        "permguard://cluster.local/global/local-region/platform/audit-plane/default";
    const BOOT: [u8; 16] = [0xb1; 16];
    const SPACE: [u8; 16] = [0x0c; 16];

    /// A link that answers every heartbeat, and counts what reached it.
    #[derive(Default)]
    struct Heard(Mutex<usize>);

    impl AuditPlane for Heard {
        fn ship<'a>(
            &'a self,
            destination: &'a Destination,
            _shipper: Shipper,
            batch: &'a Batch,
        ) -> BoxFuture<'a, Result<Ack, Refusal>> {
            Box::pin(async move {
                *self.0.lock().expect("held") += 1;
                Ok(Ack {
                    audit_plane: destination.audit_plane.clone(),
                    trail: batch.trail.clone(),
                    through: None,
                    seal: None,
                    received_at: 0,
                })
            })
        }

        fn heartbeat<'a>(
            &'a self,
            destination: &'a Destination,
            heartbeat: &'a Heartbeat,
        ) -> BoxFuture<'a, Result<HeartbeatAck, Refusal>> {
            Box::pin(async move {
                *self.0.lock().expect("held") += 1;
                Ok(HeartbeatAck {
                    audit_plane: destination.audit_plane.clone(),
                    host_id: heartbeat.host_id,
                    received_at: 0,
                    kept: Vec::new(),
                })
            })
        }
    }

    /// What the Host keeps of its registrations at the Audit Plane: its own space's and `SPACE`'s,
    /// acknowledged under `BOOT` and the claim generation 1.
    fn registered() -> Registered {
        registered_by(BOOT, 1)
    }

    /// The same, acknowledged under `boot_id` and the claim generation `generation`.
    pub(crate) fn registered_by(boot_id: [u8; 16], generation: u64) -> Registered {
        let made = Made {
            credential_key: "a".to_owned(),
            keys: Vec::new(),
            earlier: Vec::new(),
            boot_id: Uuid::from_bytes(boot_id).to_string(),
            generation_kind: "claim".to_owned(),
            generation,
        };
        let held = SpaceRegistered {
            acknowledged: Some("sha256:00".to_owned()),
            made: Some(made),
            pending: None,
        };
        let mut at = AtCoordinator::default();
        at.spaces.insert(PlaneId::HOST.to_string(), held.clone());
        at.spaces
            .insert(PlaneId::from_bytes(SPACE).to_string(), held);
        let mut registered = Registered::default();
        registered.coordinators.insert(AUDIT.to_owned(), at);
        registered
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
            .block_on(future)
    }

    /// Key registration; Audit Plane, Heartbeat (D-720): a space ships, and the Host sends its
    /// heartbeat, only under a registration of this boot and generation the Audit Plane
    /// acknowledged; another boot, another generation or a space registered nowhere is held back,
    /// `unavailable`, and nothing reaches the Audit Plane.
    #[test]
    fn a_trail_ships_only_under_a_registration_of_this_boot_and_generation() {
        let registered = registered();
        let link = Heard::default();
        let destination = Destination {
            audit_plane: permguard_core::identifier::PermguardId::parse(AUDIT)
                .expect("an identifier"),
            peer: "https://audit-plane.localhost:5445".to_owned(),
        };
        let heartbeat = |boot_id, generation| Heartbeat {
            audit_plane: destination.audit_plane.clone(),
            host_id: HostId::from_bytes([1; 16]),
            boot_id,
            generation,
            trails: Vec::new(),
            audit_rollback: Vec::new(),
            stopping: false,
            restored_at: None,
        };
        let gated = |boot_id, generation| Registering {
            link: &link,
            registered: &registered,
            boot_id,
            generation,
            until: None,
        };
        let batch = Batch {
            audit_plane: Some(destination.audit_plane.clone()),
            trail: "operations:host".to_owned(),
            host_id: HostId::from_bytes([1; 16]),
            plane_id: Some(SPACE),
            tenant: "platform".to_owned(),
            zone: None,
            records: Vec::new(),
            seals: Vec::new(),
            anchor: None,
            handover: None,
        };
        let current = gated(BOOT, Generation::Claim(1));
        block_on(current.heartbeat(&destination, &heartbeat(BOOT, Generation::Claim(1))))
            .expect("heard");
        current
            .ready(&destination, Shipper::Space(SPACE))
            .expect("ready");
        block_on(current.ship(&destination, Shipper::Space(SPACE), &batch)).expect("shipped");
        assert_eq!(*link.0.lock().expect("held"), 2);
        for (boot, generation, shipper) in [
            ([0xb2; 16], Generation::Claim(1), Shipper::Host),
            (BOOT, Generation::Claim(2), Shipper::Host),
            (BOOT, Generation::Lease(1), Shipper::Host),
            (BOOT, Generation::Claim(1), Shipper::Space([0x0d; 16])),
        ] {
            let held_back = gated(boot, generation);
            let refused = held_back
                .ready(&destination, shipper)
                .expect_err("known before anything is read");
            assert_eq!(refused.code, codes::common::UNAVAILABLE);
            let refused =
                block_on(held_back.ship(&destination, shipper, &batch)).expect_err("held back");
            assert_eq!(refused.code, codes::common::UNAVAILABLE);
        }
        let refused = block_on(
            gated([0xb2; 16], Generation::Claim(1))
                .heartbeat(&destination, &heartbeat([0xb2; 16], Generation::Claim(1))),
        )
        .expect_err("held back");
        assert_eq!(refused.code, codes::common::UNAVAILABLE);
        assert_eq!(*link.0.lock().expect("held"), 2, "nothing more reached it");
    }

    /// An Audit Plane that keeps each trail in order, refuses a gap, and answers a heartbeat with
    /// what it keeps.
    #[derive(Default)]
    pub(crate) struct Keeping {
        pub(crate) kept: Mutex<BTreeMap<String, u64>>,
        /// The actions of the records it kept.
        actions: Mutex<Vec<String>>,
        /// The last seal of each trail it kept.
        sealed: Mutex<BTreeMap<String, [u8; 32]>>,
        pub(crate) heartbeats: Mutex<Vec<Heartbeat>>,
    }

    impl Keeping {
        fn keep(&self, destination: &Destination, batch: &Batch) -> Result<Ack, Refusal> {
            let mut kept = self.kept.lock().expect("held");
            if batch.records.is_empty()
                && batch.seals.is_empty()
                && !kept.contains_key(&batch.trail)
            {
                return Err(Refusal {
                    code: codes::common::CONFLICT,
                    reason: "nothing of the trail is kept".to_owned(),
                });
            }
            for bytes in &batch.records {
                let record =
                    permguard_host::audit::record::AuditRecord::decode(bytes).expect("a record");
                let next = kept.get(&batch.trail).map_or(0, |through| through + 1);
                if record.seq > next {
                    return Err(Refusal {
                        code: codes::common::CONFLICT,
                        reason: format!("the records {next} to {} are not kept", record.seq - 1),
                    });
                }
                kept.insert(batch.trail.clone(), record.seq);
                self.actions.lock().expect("held").push(record.action);
            }
            let seal = batch.seals.last().map(|envelope| {
                *permguard_host::audit::checkpoint::envelope_digest(envelope).raw()
            });
            if let Some(seal) = seal {
                let mut sealed = self.sealed.lock().expect("held");
                sealed.insert(batch.trail.clone(), seal);
            }
            Ok(Ack {
                audit_plane: destination.audit_plane.clone(),
                trail: batch.trail.clone(),
                through: kept.get(&batch.trail).copied(),
                seal,
                received_at: 0,
            })
        }

        /// How many rollbacks the Host's trail recorded, of what this Audit Plane keeps of it.
        fn rollbacks_recorded(&self) -> usize {
            self.actions
                .lock()
                .expect("held")
                .iter()
                .filter(|action| *action == permguard_host::audit::AUDIT_ROLLBACK)
                .count()
        }
    }

    impl AuditPlane for Keeping {
        fn ship<'a>(
            &'a self,
            destination: &'a Destination,
            _shipper: Shipper,
            batch: &'a Batch,
        ) -> BoxFuture<'a, Result<Ack, Refusal>> {
            Box::pin(async move { self.keep(destination, batch) })
        }

        fn heartbeat<'a>(
            &'a self,
            destination: &'a Destination,
            heartbeat: &'a Heartbeat,
        ) -> BoxFuture<'a, Result<HeartbeatAck, Refusal>> {
            Box::pin(async move {
                let kept = self.kept.lock().expect("held");
                self.heartbeats
                    .lock()
                    .expect("held")
                    .push(heartbeat.clone());
                Ok(HeartbeatAck {
                    audit_plane: destination.audit_plane.clone(),
                    host_id: heartbeat.host_id,
                    received_at: 0,
                    kept: heartbeat
                        .trails
                        .iter()
                        .map(|head| permguard_host::audit::ship::TrailKept {
                            trail: head.trail.clone(),
                            plane_id: head.plane_id,
                            through: kept.get(&head.trail).copied(),
                        })
                        .collect(),
                })
            })
        }
    }

    /// 2026-11-20T12:00:00Z.
    pub(crate) const START: i64 = 1_795_176_000;
    const DAY: i64 = 86_400;
    const OWN: &str = "operations:host";

    /// A Host on a volume, its trails sealed under its `host.operations` ring, and what it ships
    /// with.
    pub(crate) struct World {
        root: std::path::PathBuf,
        wall: Arc<permguard_host::time::ManualClock>,
        pub(crate) time: Arc<permguard_host::time::TimeGuard>,
        pub(crate) volume: permguard_host_core::storage::volume::Volume,
        gauges: Arc<Gauges>,
        pub(crate) shipped: Shipped,
        platform: HeldPlatform,
        audit: Keeping,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The last value of each metric.
    #[derive(Debug, Default)]
    struct Gauges(Mutex<BTreeMap<String, f64>>);

    impl permguard_core::Recorder for Gauges {
        fn record(
            &self,
            metric: &Metric,
            _labels: &[permguard_core::metrics::Label<'_>],
            value: f64,
        ) {
            self.0
                .lock()
                .expect("held")
                .insert(metric.name().to_owned(), value);
        }

        fn snapshot(&self) -> Vec<permguard_core::metrics::Sample> {
            Vec::new()
        }
    }

    /// What a Host that starts now on `volume` ships with, counted in `gauges`.
    fn shipped(
        gauges: &Arc<Gauges>,
        root: &std::path::Path,
        volume: &permguard_host_core::storage::volume::Volume,
        time: &Arc<permguard_host::time::TimeGuard>,
    ) -> Shipped {
        use permguard_core::KeyManager as _;
        use permguard_host::audit::ship::{ShippedStore, VolumeShipped};
        use permguard_host::keys::ring::{Policy, Ring};
        use permguard_host_core::rings::HOST_OPERATIONS;

        let years = std::time::Duration::from_secs(3650 * 86_400);
        let engine = Engine::open(
            volume,
            permguard_host::audit::REGISTRY,
            permguard_host::audit::Stamp {
                host_id: HostId::from_bytes([1; 16]),
                boot_id: BOOT,
                build: "9.9.9".to_owned(),
                config_revision: permguard_host::audit::checkpoint::no_checkpoint(),
            },
            Arc::clone(time),
            None,
        )
        .expect("the engine opens");
        let ring = Ring::open(
            volume,
            HOST_OPERATIONS,
            permguard_host::identity::Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: std::time::Duration::from_secs(600),
                rotate_every: years,
                retain: years,
            },
            Arc::clone(time),
        )
        .expect("the ring opens");
        ring.maintain().expect("a key");
        engine.seal_with(Arc::new(ring));
        let engine = Arc::new(engine);
        let kept = Arc::new(VolumeShipped::new(root)) as Arc<dyn ShippedStore>;
        Shipped {
            shipping: Shipping::new(
                Arc::clone(&engine),
                Arc::clone(&kept),
                HostId::from_bytes([1; 16]),
            ),
            engine: Arc::clone(&engine),
            host_id: HostId::from_bytes([1; 16]),
            metrics: Metrics::new(Arc::clone(gauges) as Arc<dyn permguard_core::Recorder>),
            lag: Arc::new(permguard_host::audit::lag::ShipLag::new(
                engine,
                kept,
                START.unsigned_abs(),
            )),
            lifecycle: permguard_core::lifecycle::Lifecycle::new(),
            rollback: Rollback::default(),
            restored_at: None,
        }
    }

    pub(crate) fn world(tag: &str) -> World {
        let root = std::env::temp_dir().join(format!("pg-audit-ship-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let wall = Arc::new(permguard_host::time::ManualClock::at(START));
        let time = Arc::new(permguard_host::time::TimeGuard::new(
            wall.clone(),
            Arc::new(permguard_host::time::ManualMonotonic::default()),
            std::time::Duration::from_secs(30),
        ));
        let gauges = Arc::new(Gauges::default());
        let shipped = shipped(&gauges, &root, &volume, &time);
        World {
            gauges,
            root,
            wall,
            time,
            volume,
            shipped,
            platform: HeldPlatform::in_memory(
                PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/platform-plane",
                )
                .expect("parses"),
            ),
            audit: Keeping::default(),
        }
    }

    /// A record of the Host's own `security:host`, `text` in it.
    pub(crate) fn secured(engine: &Engine, text: &str) {
        let facts = [("trail", permguard_core::Fact::Text(text))];
        let event = permguard_core::AuditEvent::new(
            permguard_host::audit::AUDIT_ROLLBACK,
            permguard_core::Subject::System("audit-ship"),
        )
        .with_facts(&facts);
        engine.append(&event, None).expect("a record");
    }

    impl World {
        /// A record of the Host's own trail `operations:host`.
        pub(crate) fn write(&self) {
            self.shipped
                .engine
                .append(
                    &permguard_core::AuditEvent::new(
                        "server.start",
                        permguard_core::Subject::System("host"),
                    ),
                    None,
                )
                .expect("a record");
        }

        fn pass(&self) -> Passed {
            self.try_pass().expect("a pass")
        }

        fn try_pass(&self) -> Result<Passed, String> {
            self.pass_through(&self.audit)
        }

        fn pass_through(&self, link: &dyn AuditPlane) -> Result<Passed, String> {
            let record = permguard_host::platform::testing::record("https://localhost:8443")
                .expect("a record");
            block_on(pass(
                &self.shipped,
                &record,
                link,
                &registered(),
                BOOT,
                Generation::Claim(1),
                &self.platform,
                self.time.now_secs(),
            ))
        }

        /// The Host stops, with a minute to ship in.
        fn stop(&self, link: &dyn AuditPlane) {
            let until = Instant::now() + std::time::Duration::from_secs(60);
            block_on(self.stop_until(link, Some(until))).expect("heard");
        }

        async fn stop_until(
            &self,
            link: &dyn AuditPlane,
            until: Option<Instant>,
        ) -> Result<(), String> {
            let record = permguard_host::platform::testing::record("https://localhost:8443")
                .expect("a record");
            let now = self.time.now_secs();
            stop(
                &self.shipped,
                &record,
                link,
                &registered(),
                BOOT,
                until,
                now,
            )
            .await
        }

        /// What this Host ships with once started again.
        pub(crate) fn restarted(&self) -> Shipped {
            shipped(&self.gauges, &self.root, &self.volume, &self.time)
        }

        /// The day files of `operations:host`, oldest first.
        fn days(&self) -> Vec<std::path::PathBuf> {
            let trails = self.root.join("host/audit/trails/operations");
            let trail = std::fs::read_dir(trails)
                .expect("the trails")
                .next()
                .expect("one")
                .expect("read");
            let mut days: Vec<_> = std::fs::read_dir(trail.path())
                .expect("the trail")
                .map(|entry| entry.expect("read").path())
                .filter(|path| {
                    path.file_name()
                        .and_then(std::ffi::OsStr::to_str)
                        .is_some_and(|name| name.starts_with("20"))
                })
                .collect();
            days.sort();
            days
        }

        /// Why the Host is degraded on `capability`, when it is.
        fn degraded(&self, capability: &str) -> Option<String> {
            self.shipped
                .lifecycle
                .component(permguard_core::lifecycle::HOST)?
                .degraded
                .into_iter()
                .find(|held| held.capability == capability)
                .map(|held| held.reason)
        }

        fn gauge(&self, metric: &Metric) -> Option<f64> {
            self.gauges
                .0
                .lock()
                .expect("held")
                .get(metric.name())
                .copied()
        }

        fn heartbeats(&self) -> Vec<Heartbeat> {
            self.audit.heartbeats.lock().expect("held").clone()
        }
    }

    /// Restore and clone, `audit_rollback`; Audit Plane, Heartbeat: a Host that lost a day it had
    /// not shipped, with nothing else to ship, is degraded and heard all the same, each heartbeat
    /// stating the loss, which its own trail records once, however many passes follow; the day put
    /// back clears all of it.
    #[test]
    fn a_day_lost_and_nothing_else_to_ship_degrades_the_host_and_stops_no_heartbeat() {
        let w = world("lost");
        w.write();
        assert_eq!((w.pass().shipped, w.pass().heartbeat), (1, true));
        for _ in 0..2 {
            w.wall.jump(DAY);
            w.write();
        }
        let day = w.days()[1].clone();
        let lost = std::fs::read(&day).expect("the day");
        std::fs::remove_file(&day).expect("deleted");
        let before = w.heartbeats().len();
        for pass in 1..=6 {
            let passed = w.pass();
            assert!(
                passed.heartbeat || passed.shipped > 0,
                "pass {pass}: {passed:?}"
            );
            let rollback = w.degraded(AUDIT_ROLLBACK).expect("degraded");
            assert!(rollback.contains(OWN), "pass {pass}: {rollback}");
            let unreadable = w.degraded(AUDIT_UNREADABLE).expect("degraded");
            assert!(
                unreadable.contains(
                    "operations:host: the trail does not hold its records 1 to 1, and goes on at 2"
                ),
                "pass {pass}: {unreadable}"
            );
            assert_eq!(w.gauge(&UNREADABLE), Some(1.0));
            assert_eq!(w.gauge(&ROLLED_BACK), Some(1.0));
        }
        let heartbeats = w.heartbeats().split_off(before);
        assert!(heartbeats.len() >= 4, "{} heartbeats", heartbeats.len());
        for heartbeat in &heartbeats {
            assert_eq!(heartbeat.audit_rollback.len(), 1, "{heartbeat:?}");
            assert_eq!(heartbeat.audit_rollback[0].trail, OWN);
            assert_eq!(heartbeat.audit_rollback[0].acknowledged, Some(0));
        }
        assert_eq!(w.audit.rollbacks_recorded(), 1, "recorded once");
        assert_eq!(w.audit.kept.lock().expect("held")[OWN], 0);

        std::fs::write(&day, lost).expect("put back");
        while w.pass().shipped > 0 {}
        assert_eq!(w.degraded(AUDIT_ROLLBACK), None);
        assert_eq!(w.degraded(AUDIT_UNREADABLE), None);
        assert_eq!(w.gauge(&UNREADABLE), Some(0.0));
        assert_eq!(w.audit.kept.lock().expect("held")[OWN], 2);
    }

    /// The last heartbeat of a Host that stops with nothing left to ship states heads the Audit Plane
    /// keeps, and the close it records past them ships with the next boot: a Host restored after a
    /// planned stop is not behind on its own close (Restore and clone, `recovery_uncertain`).
    #[test]
    fn a_graceful_stop_with_nothing_left_to_ship_states_no_trail_ahead_of_what_is_kept() {
        let w = world("stop");
        w.write();
        while w.pass().shipped > 0 {}
        let kept = w.audit.kept.lock().expect("held").clone();
        w.stop(&w.audit);
        let last = w.heartbeats().pop().expect("the last heartbeat");
        assert!(last.stopping);
        assert_eq!(last.trails.len(), kept.len());
        for head in &last.trails {
            assert_eq!(head.last_seq, kept.get(&head.trail).copied(), "{head:?}");
        }
        assert_eq!(w.pass().shipped, 1, "the close, with the next pass");
        assert_eq!(
            w.audit
                .actions
                .lock()
                .expect("held")
                .last()
                .map(String::as_str),
            Some(permguard_host::audit::AUDIT_SHIP_CLOSED)
        );
    }

    /// A trail whose newest day does not read, as a start finds it, is named, and the Host's other
    /// trails ship and its heartbeats leave, stating that trail unreadable.
    #[test]
    fn a_trail_that_cannot_be_read_stops_neither_the_others_nor_the_heartbeats() {
        let mut w = world("unreadable");
        w.write();
        w.pass();
        w.wall.jump(DAY);
        w.write();
        let day = w.days()[1].clone();
        let mut bytes = std::fs::read(&day).expect("the day");
        bytes[4] = 0xff;
        std::fs::write(&day, bytes).expect("damaged");
        w.shipped = w.restarted();
        let facts = [("audit_plane", permguard_core::Fact::Text(AUDIT))];
        w.shipped
            .engine
            .append(
                &permguard_core::AuditEvent::new(
                    permguard_host::audit::AUDIT_ROLLBACK,
                    permguard_core::Subject::System("audit-ship"),
                )
                .with_facts(&facts),
                None,
            )
            .expect("a record of the other trail");
        let passed = w.pass();
        assert_eq!((passed.shipped, passed.behind), (1, 1), "{passed:?}");
        for _ in 0..3 {
            let passed = w.pass();
            assert!(passed.heartbeat && !passed.more, "{passed:?}");
        }
        let unreadable = w.degraded(AUDIT_UNREADABLE).expect("degraded");
        assert!(unreadable.contains(OWN), "{unreadable}");
        assert_eq!(w.gauge(&UNREADABLE), Some(1.0));
        let heartbeats = w.heartbeats();
        let trails: Vec<(&str, bool, Option<u64>)> = heartbeats[heartbeats.len() - 1]
            .trails
            .iter()
            .map(|head| (head.trail.as_str(), head.unreadable, head.last_seq))
            .collect();
        assert_eq!(
            trails,
            [(OWN, true, None), ("security:host", false, Some(0))]
        );
    }

    /// Restore and clone, `recovery_uncertain`: a Host that writes before every pass still states its
    /// trails at each, as the Audit Plane then keeps them, so nothing stated once stands for ever.
    #[test]
    fn a_host_that_always_has_something_to_ship_states_its_trails() {
        let w = world("busy");
        for pass in 0..3_u64 {
            w.write();
            let passed = w.pass();
            assert_eq!((passed.shipped, passed.heartbeat), (1, true), "{passed:?}");
            let heartbeats = w.heartbeats();
            assert_eq!(heartbeats.len() as u64, pass + 1);
            let stated = &heartbeats[heartbeats.len() - 1].trails;
            let own = stated
                .iter()
                .find(|head| head.trail == OWN)
                .expect("stated");
            assert_eq!(own.last_seq, Some(pass));
        }
    }

    /// The Audit Plane of a Host that writes and seals a record while each batch leaves, and that
    /// takes a second to answer one when `slow`.
    struct Busy<'a> {
        world: &'a World,
        slow: bool,
    }

    impl AuditPlane for Busy<'_> {
        fn ship<'a>(
            &'a self,
            destination: &'a Destination,
            shipper: Shipper,
            batch: &'a Batch,
        ) -> BoxFuture<'a, Result<Ack, Refusal>> {
            Box::pin(async move {
                if self.slow {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                self.world.write();
                self.world.shipped.engine.sweep().expect("sealed");
                self.world.audit.ship(destination, shipper, batch).await
            })
        }

        fn heartbeat<'a>(
            &'a self,
            destination: &'a Destination,
            heartbeat: &'a Heartbeat,
        ) -> BoxFuture<'a, Result<HeartbeatAck, Refusal>> {
            self.world.audit.heartbeat(destination, heartbeat)
        }
    }

    /// Key registration, "A Host that stops gracefully": a record written while the stop ships is
    /// not in what its last heartbeat states, which the Audit Plane keeps whole, and leaves with the
    /// next boot.
    #[test]
    fn a_stop_states_no_record_written_while_it_ships() {
        let w = world("busy-stop");
        w.write();
        w.stop(&Busy {
            world: &w,
            slow: false,
        });
        let last = w.heartbeats().pop().expect("the last heartbeat");
        assert!(last.stopping, "{last:?}");
        let kept = w.audit.kept.lock().expect("held").clone();
        for head in &last.trails {
            assert_eq!(head.last_seq, kept.get(&head.trail).copied(), "{head:?}");
        }
        assert_eq!(kept[OWN], 0);
        while w.pass().shipped > 0 {}
        assert_eq!(w.audit.kept.lock().expect("held")[OWN], 1);
    }

    /// The same, a backlog longer than the stop has time for, in one pass and over several: batches
    /// leave until its time to ship is over, the one under way waited for, and the last heartbeat
    /// still leaves, stating all the Host holds, ahead of what the Audit Plane keeps: the doubt is
    /// real and is not hidden.
    #[tokio::test(start_paused = true)]
    async fn a_stop_short_of_time_ships_what_it_can_and_states_what_it_holds() {
        const RECORDS: u64 = 1_200;
        for batches in [1, permguard_host::audit::ship::PASS_BATCHES] {
            let mut w = world(&format!("short-stop-{batches}"));
            // A few hundred of them a batch.
            let long = "x".repeat(2_048);
            for _ in 0..RECORDS {
                secured(&w.shipped.engine, &long);
            }
            let restarted = w.restarted();
            w.shipped = Shipped {
                shipping: restarted
                    .shipping
                    .bounded(batches, permguard_host::audit::ship::LOOK_AHEAD),
                ..restarted
            };
            let began = Instant::now();
            let until = began + std::time::Duration::from_millis(2_500);
            let slow = Busy {
                world: &w,
                slow: true,
            };
            w.stop_until(&slow, Some(until)).await.expect("heard");
            assert_eq!(began.elapsed(), std::time::Duration::from_secs(3));
            let last = w.heartbeats().pop().expect("the last heartbeat");
            assert!(last.stopping, "{last:?}");
            let mut stated = last.trails.iter();
            let stated = stated.find(|head| head.trail == "security:host");
            assert_eq!(stated.expect("stated").last_seq, Some(RECORDS - 1));
            let kept = w.audit.kept.lock().expect("held")["security:host"];
            assert!(kept < RECORDS - 1, "{kept}");
        }
    }

    /// Audit Plane, Heartbeat: a record written and sealed while a pass ships is not in what the
    /// heartbeat after it states, which the Audit Plane keeps whole.
    #[test]
    fn a_heartbeat_states_each_trail_as_its_pass_read_it() {
        let w = world("busy-pass");
        w.write();
        for _ in 0..3 {
            let busy = Busy {
                world: &w,
                slow: false,
            };
            let passed = w.pass_through(&busy).expect("a pass");
            assert!(passed.shipped > 0 && passed.heartbeat, "{passed:?}");
            let heartbeat = w.heartbeats().pop().expect("a heartbeat");
            let own = heartbeat.trails.iter().find(|head| head.trail == OWN);
            let kept = w.audit.kept.lock().expect("held").get(OWN).copied();
            assert_eq!(own.expect("stated").last_seq, kept);
            let sealed = w.audit.sealed.lock().expect("held").get(OWN).copied();
            assert_eq!(own.expect("stated").checkpoint, sealed);
        }
    }

    /// Restore and clone: nothing of a space restored and not reconciled leaves the Host, and its
    /// heartbeats, the last one too, state none of its trails; settled, it ships and is stated.
    #[test]
    fn a_space_not_reconciled_neither_ships_nor_is_stated() {
        let mut w = world("unreconciled");
        w.write();
        while w.pass().shipped > 0 {}
        w.write();
        for settled in [false, true] {
            w.shipped = w.restarted();
            w.shipped.restored_at = Some(7);
            if !settled {
                w.shipped.shipping = Shipping::new(
                    Arc::clone(&w.shipped.engine),
                    Arc::new(permguard_host::audit::ship::VolumeShipped::new(&w.root)),
                    w.shipped.host_id,
                )
                .unreconciled(BTreeSet::from([Shipper::Host]));
            }
            let passed = w.pass();
            assert_eq!(
                (passed.shipped > 0, passed.behind, passed.heartbeat),
                (settled, 0, true),
                "{passed:?}"
            );
            w.stop(&w.audit);
            let heartbeats = w.heartbeats();
            let [.., heard, last] = heartbeats.as_slice() else {
                panic!("two heartbeats: {heartbeats:?}");
            };
            assert!(!heard.stopping && last.stopping);
            for heartbeat in [heard, last] {
                let stated = heartbeat.trails.iter().any(|head| head.trail == OWN);
                assert_eq!(stated, settled, "{heartbeat:?}");
                assert_eq!(heartbeat.restored_at, Some(7));
            }
        }
    }

    /// Acknowledgements that do not read stop every pass: the Host is degraded with the file and
    /// what to do about it, and once it is removed every trail is sent again from its start.
    #[test]
    fn acknowledgements_that_do_not_read_degrade_the_host_with_their_remedy() {
        let w = world("acknowledgements");
        w.write();
        assert_eq!(w.pass().shipped, 1);
        let kept = w.root.join("host/shipped.cbor");
        std::fs::write(&kept, b"damaged").expect("damaged");
        w.write();
        w.try_pass().expect_err("no pass");
        let reason = w.degraded(AUDIT_SHIP).expect("degraded");
        assert!(
            reason.contains("host/shipped.cbor") && reason.contains("from a backup"),
            "{reason}"
        );
        std::fs::remove_file(&kept).expect("removed");
        assert_eq!(w.pass().shipped, 1);
        assert_eq!(w.degraded(AUDIT_SHIP), None);
        assert_eq!(w.audit.kept.lock().expect("held")[OWN], 1);
    }
}
