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
use permguard_core::identifier::PermguardId;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::registration::report;
use permguard_host::registration::revocations::Revoked;
use permguard_server::plane::in_process::{Authority, Parts};
use permguard_server::plane::revocations::{Learning, Observed, Reporting, Watching, watch};

/// The Audit Plane as it learns the revocations.
struct Learns(Arc<AuditPlane>);

impl Learning for Learns {
    fn identifier(&self) -> &PermguardId {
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
                revoked,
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
                Observed::of(context),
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
