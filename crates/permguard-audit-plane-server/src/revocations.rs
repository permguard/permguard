// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts and the keys the Authority Plane revoked, learnt by the Audit Plane, and a revoked
//! Host's keys reported (`req1-iam-community.md` Revocation, Host compromised and Key of a replica
//! revoked; CL Memberships: "Control and Audit Planes report a revoked Host's keys with
//! `keys.report`").
//!
//! ```text
//! every revocation.refresh, with the Audit Plane's own token (key-reporter@plane/authority):
//!   GET  /authority/v1/revocations        the Hosts and the keys revoked, read under keys.report
//!   each Host enrolled here, not revoked here ─▶ revoked here: its registrations and keys refused
//!   each key a registration here proved       ─▶ that registration revoked: its batches quarantined
//!   POST /authority/v1/revocations/keys   each revoked Host's keys, until acknowledged
//! ```
//!
//! A report refused or unanswered stays pending and goes again at the next pass; meanwhile the
//! Audit Plane already refuses those keys. The pass itself, retried at every tick and degrading
//! the Plane past `revocation.max_staleness`, is `permguard_server::plane::revocations`.

use std::sync::{Arc, Mutex, PoisonError};

use permguard_audit_plane::{AuditPlane, COMPONENT, Composition};
use permguard_core::authz::Principal;
use permguard_core::identifier::Identifier;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask, codes};
use permguard_host::membership::registration::report::{self, KeyReport, KeyReports};
use permguard_host::membership::registration::revocations::Revoked;
use permguard_host::session::Refusal;
use permguard_server::plane::in_process::{Authority, Parts};
use permguard_server::plane::revocations::{Learning, Watching, watch};

/// Where a revoked Host's keys are reported.
const REPORT: &str = "/authority/v1/revocations/keys";

fn unavailable(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

/// The Authority Plane, as the Audit Plane reports keys to it.
struct Reporting<'a>(&'a Authority);

impl KeyReports for Reporting<'_> {
    fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let body =
                serde_json::to_string(report).map_err(|error| unavailable(error.to_string()))?;
            // The same report sent again is the same change: its key is its digest, so a retry
            // after a lost answer is answered with the first result.
            let key = permguard_core::encoding::hex(
                ring::digest::digest(&ring::digest::SHA256, body.as_bytes()).as_ref(),
            );
            let answer = self
                .0
                .client
                .request_keyed(&self.0.endpoint, "POST", REPORT, Some(&body), &key)
                .map_err(|error| unavailable(error.to_string()))?;
            if answer.status == 200 {
                Ok(())
            } else {
                Err(unavailable(format!(
                    "the Authority Plane answered {}: {}",
                    answer.status, answer.body
                )))
            }
        })
    }
}

/// The Audit Plane as it learns the revocations.
struct Learns(Arc<AuditPlane>);

impl Learning for Learns {
    fn identifier(&self) -> &Identifier {
        self.0.identifier()
    }

    fn learn(
        &self,
        revoked: &Revoked,
        authority: &Authority,
        initiator: &Principal,
        runtime: &tokio::runtime::Handle,
    ) -> Result<Option<String>, String> {
        let learnt = self
            .0
            .learn(revoked, initiator)
            .map_err(|refusal| refusal.to_string())?;
        let reported = runtime
            .block_on(report::send(
                self.0.registrar(),
                &Reporting(authority),
                initiator,
            ))
            .map_err(|refusal| refusal.reason)?;
        Ok((learnt.hosts + learnt.keys + reported > 0).then(|| {
            format!(
                "{} Hosts and {} keys revoked here, {reported} reports acknowledged",
                learnt.hosts, learnt.keys
            )
        }))
    }

    fn degraded(&self) -> bool {
        self.0.degraded()
    }
}

/// The pass, every `revocation.refresh`, over the Plane its composition gives.
pub struct Revocations {
    composition: Arc<Composition>,
    watching: Mutex<Option<Watching>>,
}

impl Revocations {
    pub fn new(composition: Arc<Composition>) -> Self {
        Self {
            composition,
            watching: Mutex::new(None),
        }
    }
}

impl PlaneTask for Revocations {
    fn name(&self) -> &'static str {
        "audit-plane-revocations"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(plane) = self.composition.plane(context) else {
                return Ok(());
            };
            let watching = watch(
                Parts::of(context),
                Arc::new(Learns(plane)),
                context.config().revocation_refresh(),
                COMPONENT,
            );
            *self.watching.lock().unwrap_or_else(PoisonError::into_inner) = Some(watching);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            self.watching
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            Ok(())
        })
    }
}
