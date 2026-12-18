// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The pass beside whatever serves the Audit Plane, a server's listeners or an embedding
//! application: its readiness held on the platform record its Host holds, and its quarantine kept
//! within its retention.
//!
//! | Every            | What                                                                       |
//! | ---------------- | -------------------------------------------------------------------------- |
//! | five seconds     | readiness held `infrastructure_mismatch` while the record names it neither active nor in its `history`, released once it does |
//! | minute           | the Hosts that ship here by liveness, and the quarantine's bytes, measured (`permguard_audit_hosts`, `permguard_audit_quarantine_bytes`) |
//! | hour             | a quarantined batch past `audit.quarantine.retention` keeps its digest only, unless a hold keeps it |

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::{BoxFuture, PlaneContext, PlaneTask};

use crate::{AuditPlane, COMPONENT, Composition};

/// How often the pass reads the platform record again for the Plane's readiness.
const STANDING_EVERY: Duration = Duration::from_secs(5);
/// How often the Hosts' liveness and the quarantine are measured.
const MEASURE_EVERY: Duration = Duration::from_secs(60);
/// How often the quarantine's retention is applied.
const QUARANTINE_EVERY: Duration = Duration::from_secs(3600);
/// The key and capability the Plane's readiness is held under while the record does not name it.
const NOT_NAMED: (&str, &str) = (
    "audit-plane.platform",
    permguard_core::codes::iam::INFRASTRUCTURE_MISMATCH,
);

/// Holds the Plane's readiness while the platform record names it neither active nor in its
/// `history`, and releases it once it does.
fn report(plane: &AuditPlane, health: &permguard_core::PlaneHealth) {
    match plane.standing().not_ready(plane.identifier()) {
        Some(reason) => health.hold(NOT_NAMED.0, NOT_NAMED.1, reason),
        None => health.release(NOT_NAMED.0, NOT_NAMED.1),
    }
}

/// The pass, over the Plane its composition gives.
pub struct Upkeep {
    composition: Arc<Composition>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Upkeep {
    /// The pass of the Plane `composition` composes.
    pub fn new(composition: Arc<Composition>) -> Self {
        Self {
            composition,
            task: Mutex::new(None),
        }
    }
}

impl PlaneTask for Upkeep {
    fn name(&self) -> &'static str {
        "audit-plane-standing"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(plane) = self.composition.plane(context) else {
                return Ok(());
            };
            let health = context.health();
            let metrics = context.metrics().clone();
            report(&plane, &health);
            // What the quarantine's retention keeps: the Host's holds, which this Plane declared
            // it reads (`req1-iam-community.md` Audit Plane, Hold).
            let holds = context
                .handles::<permguard_host::composition::Registration>()
                .and_then(|registration| registration.holds());
            let task = tokio::spawn(async move {
                let mut standing = tokio::time::interval(STANDING_EVERY);
                let mut measure = tokio::time::interval(MEASURE_EVERY);
                let mut quarantine = tokio::time::interval(QUARANTINE_EVERY);
                loop {
                    tokio::select! {
                        _ = standing.tick() => report(&plane, &health),
                        _ = measure.tick() => {
                            let (plane, metrics) = (Arc::clone(&plane), metrics.clone());
                            let measured =
                                tokio::task::spawn_blocking(move || plane.measure(&metrics)).await;
                            if let Ok(Err(error)) = measured {
                                tracing::warn!(
                                    event.name = "audit.measure_failed",
                                    component = COMPONENT,
                                    error = %error,
                                    "the Hosts and the quarantine could not be measured: the next pass tries again"
                                );
                            }
                        }
                        _ = quarantine.tick() => {
                            let Some(holds) = holds.clone() else {
                                tracing::warn!(
                                    event.name = "audit.quarantine_expiry_failed",
                                    component = COMPONENT,
                                    "the Host handed this Plane no holds: no quarantined batch loses its bytes"
                                );
                                continue;
                            };
                            let plane = Arc::clone(&plane);
                            let expired = tokio::task::spawn_blocking(move || {
                                plane.expire_quarantine(holds.as_ref())
                            })
                            .await;
                            match expired {
                                Ok(Ok(0)) => {}
                                Ok(Ok(expired)) => tracing::info!(
                                    event.name = "audit.quarantine_expired",
                                    component = COMPONENT,
                                    expired,
                                    "quarantined batches past their retention keep their digest only"
                                ),
                                Ok(Err(error)) => tracing::warn!(
                                    event.name = "audit.quarantine_expiry_failed",
                                    component = COMPONENT,
                                    error = %error,
                                    "the quarantine's retention could not be applied: the next pass tries again"
                                ),
                                Err(error) => tracing::warn!(
                                    event.name = "audit.quarantine_expiry_failed",
                                    component = COMPONENT,
                                    error = %error,
                                    "the quarantine's retention could not be applied: the next pass tries again"
                                ),
                            }
                        }
                    }
                }
            });
            *self.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            if let Some(task) = self
                .task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                task.abort();
            }
            Ok(())
        })
    }
}
