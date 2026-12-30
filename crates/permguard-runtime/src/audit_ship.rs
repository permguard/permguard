// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's `audit.ship` (`req1-iam-community.md` Audit Plane: Heartbeat, Kept by the Host;
//! Platform Plane, Unreachable): at start and every `audit.ship_interval`, the records and seals
//! the Audit Plane the platform record names has not acknowledged, else a heartbeat.
//!
//! ```text
//! platform record held ─▶ the active Audit Plane: in this process, or on its Peer API
//! each trail           ─▶ Shipping::pass, a trail of a space only under that space's
//!                         registration of this boot and generation, acknowledged there
//! nothing shipped, nothing behind ─▶ a heartbeat: boot, generation, each trail's head
//! infrastructure_mismatch         ─▶ the Platform Plane's document asked again at once
//! less kept than acknowledged     ─▶ `audit_rollback`: recorded, in the heartbeat and degraded
//! ```
//!
//! | Rule                 | Here                                                                 |
//! | -------------------- | -------------------------------------------------------------------- |
//! | the record held      | the Platform Plane unreachable changes nothing: the held record serves |
//! | the boot that ships  | a space ships, and the Host sends its heartbeat, only under a registration of this boot and generation the Audit Plane acknowledged, so the session it records names the boot that ships |
//! | one holder           | the pass runs inside the Host's registering job ([`crate::registering`]), one instance of a shared Host at a time, under the generation it registered with |
//! | `audit_rollback`     | an Audit Plane that refuses as a gap the batch right after what it acknowledged, or whose heartbeat answer keeps less than it acknowledged, restored from an older backup: each trail recorded once in the Host's trail, stated in every heartbeat, `degraded: audit_rollback` and counted, until it keeps it again; never rebuilt |

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::{HostId, PermguardId, Uuid};
use permguard_core::metrics::labels::OUTCOME;
use permguard_core::metrics::{Metric, Metrics};
use permguard_core::platform::PlatformRecord;
use permguard_host::audit::Engine;
use permguard_host::audit::ship::{
    Ack, AuditPlane, Batch, Destination, Heartbeat, HeartbeatAck, RolledBack, Shipper, Shipping,
    TrailHead,
};
use permguard_host::membership::registration::host::Registered;
use permguard_host::membership::registration::record::Generation;
use permguard_host::platform::HeldPlatform;
use permguard_host::session::Refusal;
use permguard_host::spaces::PlaneId;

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
/// What the Host reports while its Audit Plane keeps less than it acknowledged.
pub const AUDIT_ROLLBACK: &str = "audit_rollback";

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
            "the Audit Plane keeps less of a trail than it acknowledged: restored from an older \
             backup; the loss is reported, never rebuilt"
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
                "the Audit Plane `{audit_plane}` keeps less than it acknowledged of: {}",
                held.iter()
                    .map(|rolled| rolled.trail.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

/// A link that lets a shipper through only under its registration of this boot and generation,
/// acknowledged at the Audit Plane shipped to: any other batch is held back, sent again once the
/// registration is.
struct Registering<'a> {
    link: &'a dyn AuditPlane,
    registered: &'a Registered,
    boot_id: [u8; 16],
    generation: Generation,
}

impl Registering<'_> {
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

/// Every trail the Host ships, its own and its spaces', by space then trail, with its last record
/// and its last checkpoint: what a heartbeat states.
pub fn heads(engine: &Engine) -> Result<Vec<TrailHead>, String> {
    let mut heads = Vec::new();
    for held in engine.shipped_trails().map_err(|error| error.to_string())? {
        let Some(state) = engine.trail_state(&held)? else {
            continue;
        };
        let (apart, class, resource) = held;
        let plane_id = apart.or_else(|| engine.space_of(&resource));
        heads.push(TrailHead {
            trail: format!("{}:{resource}", class.as_str()),
            plane_id,
            last_seq: state.next_seq.checked_sub(1),
            checkpoint: state.last_checkpoint.map(|sealed| *sealed.digest.raw()),
        });
    }
    heads.sort_by(|left, right| (left.plane_id, &left.trail).cmp(&(right.plane_id, &right.trail)));
    heads.dedup_by(|left, right| (left.plane_id, &left.trail) == (right.plane_id, &right.trail));
    Ok(heads)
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
    /// The Audit Planes in the record's `history` no trail is acknowledged by any longer: the
    /// Host's membership with each ends (Changing the Audit Plane, the Host's step 3).
    pub released: Vec<String>,
}

/// One pass toward the Audit Plane `record` names, through `link`, under `generation`, the
/// registrations the Host holds `registered`, at `now` by the Host's clock: a trail's records and
/// seals not acknowledged, else a heartbeat; `platform` asked again at once on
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
    };
    let pass = shipped.shipping.pass(record, &gated).await?;
    let destination = Destination::of(record);
    let mut mismatch = false;
    for (trail, refusal) in &pass.refused {
        mismatch |= refusal.code == codes::iam::INFRASTRUCTURE_MISMATCH;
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
    let mut passed = Passed {
        shipped: pass.shipped,
        behind: pass.behind,
        waiting: pass.waiting,
        heartbeat: false,
        more: pass.more,
        released: pass.released.clone(),
    };
    // A trail the Audit Plane refuses for what it lost never ships again: the Host is heard all
    // the same, its heartbeat stating the loss.
    if pass.shipped == 0 && pass.behind == pass.rolled_back.len() {
        let heartbeat = Heartbeat {
            audit_plane: destination.audit_plane.clone(),
            host_id: shipped.host_id,
            boot_id,
            generation,
            trails: heads(&shipped.engine)?,
            audit_rollback: shipped.rollback.current(),
            stopping: false,
        };
        match gated.heartbeat(&destination, &heartbeat).await {
            Ok(ack)
                if ack.audit_plane == heartbeat.audit_plane && ack.host_id == heartbeat.host_id =>
            {
                shipped.metrics.count(&HEARTBEATS, &[(OUTCOME, "ok")]);
                shipped.lag.acknowledged(now);
                passed.heartbeat = true;
                // What the Audit Plane keeps of every trail stated, against what it acknowledged:
                // the trails it keeps again are forgotten, those it keeps less of held.
                let found = shipped.shipping.rolled_back(&ack)?;
                let stated: std::collections::BTreeSet<_> = ack
                    .kept
                    .iter()
                    .map(|kept| (kept.plane_id, kept.trail.clone()))
                    .collect();
                let new = shipped
                    .rollback
                    .update(&found, |trail| stated.contains(trail));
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

/// The last heartbeat of a Host that stops gracefully, `stopping`: the Audit Plane `record` names
/// ends every `audit.ship` session of the boot `boot_id`, the Host's own and its spaces', so the
/// next boot registers at once (`req1-iam-community.md` Key registration). Recorded in the Host's
/// trail first, so the record ships with the next boot. Sent only under the Host's registration of
/// this boot there; without one there is no session of this boot to end.
pub async fn stop(
    shipped: &Shipped,
    record: &PlatformRecord,
    link: &dyn AuditPlane,
    registered: &Registered,
    boot_id: [u8; 16],
) -> Result<(), String> {
    let destination = Destination::of(record);
    let Some(generation) = held_generation(registered, &destination.audit_plane, &boot_id) else {
        return Ok(());
    };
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
        trails: heads(&shipped.engine)?,
        audit_rollback: shipped.rollback.current(),
        stopping: true,
    };
    let gated = Registering {
        link,
        registered,
        boot_id,
        generation,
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;

    use permguard_host::membership::registration::host::{AtCoordinator, Made, SpaceRegistered};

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
        let made = Made {
            credential_key: "a".to_owned(),
            keys: Vec::new(),
            earlier: Vec::new(),
            boot_id: Uuid::from_bytes(BOOT).to_string(),
            generation_kind: "claim".to_owned(),
            generation: 1,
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
        };
        let gated = |boot_id, generation| Registering {
            link: &link,
            registered: &registered,
            boot_id,
            generation,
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
}
