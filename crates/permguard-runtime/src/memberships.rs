// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership pass of a Host's member side: every minute, what the coordinators decided is
//! synced, the `control` memberships and the Authority Planes of each relationship checked, the
//! streams' shipping reconciled, the origins' history imported and the audit checkpoints
//! exported (`req1-iam-community.md` Memberships, step 4).
//!
//! Shipping itself is continuous, woken by every append (iteration 04, `1-architecture/6`
//! Reconciliation): the pass only makes sure a wake lost leaves nothing behind for longer than one
//! pass. A key set's rotation needs no pass of its own: it is the space's next registration in the
//! chain, made by the registering pass ([`crate::registering`]).

use std::sync::Arc;
use std::time::Duration;

use permguard_host::api::HostApi;

/// How often the pass runs.
pub const PASS: Duration = Duration::from_secs(60);

/// The running pass; dropping it stops it.
pub struct Passing(tokio::task::JoinHandle<()>);

impl Drop for Passing {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the pass checks of the audit checkpoints' egress (WP-5.9).
#[derive(Debug, Clone, Copy)]
pub struct Egress {
    /// Whether the assurance profile requires the checkpoints to leave the volume.
    pub enforce: bool,
    /// How long a checkpoint may wait for its acknowledgement.
    pub max_lag: Duration,
}

/// Runs the pass now and every [`PASS`] until the handle is dropped. With `imports`, the pass
/// also imports the origins' history.
pub fn drive(api: Arc<HostApi>, egress: Egress, imports: bool) -> Passing {
    Passing(tokio::spawn(async move {
        let mut interval = tokio::time::interval(PASS);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            // What the coordinators decided since the last pass, adopted before anything is
            // shipped under a membership they may have suspended or revoked (BUG-0152).
            let _ = api.sync_due().await;
            // The `control` memberships ignored, named on the readiness until their operator
            // ends them (iteration 05, decision C6).
            let _ = api.check_memberships();
            // The Authority Planes of each relationship, as this pass found them (iteration 05,
            // decision C7).
            let _ = api.check_authority();
            // Reconciled, never shipped here: without a shipper (an embedded test composition),
            // the pass ships as it did.
            let shipped = if api.wake_shipping(true) {
                0
            } else {
                api.ship_due().await
            };
            // The origins' history this Host imports, after what it ships (WP-6.2c2a), unless a
            // `shared-bounded` member's own pass imports it (BUG-0130).
            let imported = if imports { api.import_due().await } else { 0 };
            if imported > 0 {
                tracing::debug!(
                    event.name = "host.membership.imported",
                    component = "host",
                    batches = imported,
                    "this Host's import tasks brought the origins' batches"
                );
            }
            // The Authority Plane's status lists are fetched on their own cadence
            // (`authority_refresh`).
            // The audit checkpoints after the streams, then whether they left in time (WP-5.9).
            let exported = api.export_checkpoints_due().await;
            if exported > 0 {
                tracing::debug!(
                    event.name = "host.audit_exported",
                    component = "host",
                    checkpoints = exported,
                    "audit checkpoints were acknowledged by their coordinators"
                );
            }
            if let Err(error) = api.check_audit_egress(egress.enforce, egress.max_lag) {
                tracing::warn!(
                    event.name = "host.audit_egress_check_failed",
                    component = "host",
                    error = %error,
                    "the audit checkpoints' egress could not be checked; the next pass tries again"
                );
            }
            // A drain's marks go once their streams are shipped, and the Host's readiness with
            // them (WP-5.8).
            if let Err(error) = api.settle_unshipped() {
                tracing::warn!(
                    event.name = "host.stream_settle_failed",
                    component = "host",
                    error = %error,
                    "the unshipped marks could not be settled; the next pass tries again"
                );
            }
            if shipped > 0 {
                tracing::debug!(
                    event.name = "host.membership.shipped",
                    component = "host",
                    batches = shipped,
                    "this Host's ship tasks delivered their batches"
                );
            }
        }
    }))
}
