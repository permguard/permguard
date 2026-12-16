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
//! ```
//!
//! | Rule                 | Here                                                                 |
//! | -------------------- | -------------------------------------------------------------------- |
//! | the record held      | the Platform Plane unreachable changes nothing: the held record serves |
//! | the boot that ships  | a space ships, and the Host sends its heartbeat, only under a registration of this boot and generation the Audit Plane acknowledged, so the session it records names the boot that ships |
//! | one holder           | the pass runs inside the Host's registering job ([`crate::registering`]), one instance of a shared Host at a time, under the generation it registered with |

use std::sync::Arc;

use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::Identifier;
use permguard_core::metrics::labels::OUTCOME;
use permguard_core::metrics::{Metric, Metrics};
use permguard_core::platform::PlatformRecord;
use permguard_host::audit::Engine;
use permguard_host::audit::ship::{
    Ack, AuditPlane, Batch, Destination, Heartbeat, HeartbeatAck, Shipper, Shipping, TrailHead,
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

/// What the shipping pass runs with.
pub struct Shipped {
    pub shipping: Shipping,
    pub engine: Arc<Engine>,
    /// The Host's id, what its heartbeat names.
    pub host_id: [u8; 16],
    pub metrics: Metrics,
    /// How far the trails stand behind the Audit Plane: told of every batch and heartbeat it
    /// acknowledged.
    pub lag: Arc<permguard_host::audit::lag::ShipLag>,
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
    fn current(&self, audit_plane: &Identifier, shipper: Shipper) -> Result<(), Refusal> {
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

/// Every trail of the Host, its own and its spaces', by space then trail, with its last record
/// and its last checkpoint: what a heartbeat states.
pub fn heads(engine: &Engine) -> Result<Vec<TrailHead>, String> {
    let mut heads = Vec::new();
    for (apart, class, resource) in engine.every_trail().map_err(|error| error.to_string())? {
        let plane_id = apart.or_else(|| engine.space_of(&resource));
        let Some(store) = engine.trail_view_in(apart, class, &resource)? else {
            continue;
        };
        let state = permguard_host::audit::trail::state_of(store.as_ref())
            .map_err(|error| error.to_string())?;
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
    let mut passed = Passed {
        shipped: pass.shipped,
        behind: pass.behind,
        waiting: pass.waiting,
        heartbeat: false,
        released: pass.released,
    };
    if pass.shipped == 0 && pass.behind == 0 {
        let heartbeat = Heartbeat {
            audit_plane: destination.audit_plane.to_string(),
            host_id: shipped.host_id,
            boot_id,
            generation,
            trails: heads(&shipped.engine)?,
        };
        match gated.heartbeat(&destination, &heartbeat).await {
            Ok(ack)
                if ack.audit_plane == heartbeat.audit_plane && ack.host_id == heartbeat.host_id =>
            {
                shipped.metrics.count(&HEARTBEATS, &[(OUTCOME, "ok")]);
                shipped.lag.acknowledged(now);
                passed.heartbeat = true;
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Mutex;

    use permguard_host::identity::record::uuid_text;
    use permguard_host::membership::registration::host::{AtCoordinator, Made, SpaceRegistered};

    use super::*;

    const AUDIT: &str = "permguard://localhost/global/local/audit-plane";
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
                    audit_plane: destination.audit_plane.to_string(),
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
                    audit_plane: destination.audit_plane.to_string(),
                    host_id: heartbeat.host_id,
                    received_at: 0,
                })
            })
        }
    }

    /// What the Host keeps of its registrations at the Audit Plane: its own space's and `SPACE`'s,
    /// acknowledged under `BOOT` and the claim generation 1.
    fn registered() -> Registered {
        let made = Made {
            attestation: "a".to_owned(),
            keys: Vec::new(),
            boot_id: uuid_text(&BOOT),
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
            audit_plane: permguard_core::identifier::Identifier::parse(AUDIT)
                .expect("an identifier"),
            peer: "https://audit-plane.localhost:5445".to_owned(),
        };
        let heartbeat = |boot_id, generation| Heartbeat {
            audit_plane: AUDIT.to_owned(),
            host_id: [1; 16],
            boot_id,
            generation,
            trails: Vec::new(),
        };
        let gated = |boot_id, generation| Registering {
            link: &link,
            registered: &registered,
            boot_id,
            generation,
        };
        let batch = Batch {
            audit_plane: AUDIT.to_owned(),
            trail: "operations:host".to_owned(),
            host_id: [1; 16],
            plane_id: Some(SPACE),
            tenant: "administration".to_owned(),
            zone: None,
            records: Vec::new(),
            seals: Vec::new(),
            anchor: None,
            handover: None,
        };
        let current = gated(BOOT, Generation::Claim(1));
        block_on(current.heartbeat(&destination, &heartbeat(BOOT, Generation::Claim(1))))
            .expect("heard");
        block_on(current.ship(&destination, Shipper::Space(SPACE), &batch)).expect("shipped");
        assert_eq!(*link.0.lock().expect("held"), 2);
        for (boot, generation, shipper) in [
            ([0xb2; 16], Generation::Claim(1), Shipper::Host),
            (BOOT, Generation::Claim(2), Shipper::Host),
            (BOOT, Generation::Lease(1), Shipper::Host),
            (BOOT, Generation::Claim(1), Shipper::Space([0x0d; 16])),
        ] {
            let refused = block_on(gated(boot, generation).ship(&destination, shipper, &batch))
                .expect_err("held back");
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
