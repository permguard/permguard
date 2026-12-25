// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts the Authority Plane revoked, learnt by the Inventory Plane (`req1-iam-community.md`
//! Revocation, Host compromised: "Control, Audit and Inventory Planes suspend every membership of
//! that `host_id` and refuse every enrollment of it").
//!
//! ```text
//! every revocation.refresh, with the Inventory Plane's own token toward the Authority Plane:
//!   GET /authority/v1/revocations   the Hosts revoked, the read the Authority Plane admits to
//!                                   the Inventory Plane its platform record names
//!   each Host enrolled here, not revoked here ─▶ revoked here: its reports, heartbeats and
//!                                                enrollments refused
//! ```
//!
//! The Inventory Plane holds no registration, so it reports no key: the Control and Audit Planes
//! do. The pass itself, retried at every tick and degrading the Plane past
//! `revocation.max_staleness`, is `permguard_server::plane::revocations`.

use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::authz::Principal;
use permguard_core::identifier::PermguardId;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::membership::registration::revocations::Revoked;
use permguard_inventory_plane::plane::Composition;
use permguard_inventory_plane::{COMPONENT, Inventory};
use permguard_server::plane::in_process::{Authority, Parts};
use permguard_server::plane::revocations::{Learning, Observed, Watching, watch};

/// The Inventory Plane as it learns the revocations.
struct Learns(Arc<Inventory>);

impl Learning for Learns {
    fn identifier(&self) -> &PermguardId {
        self.0.own()
    }

    fn learn(
        &self,
        revoked: &Revoked,
        _authority: &Authority,
        initiator: &Principal,
        _runtime: &tokio::runtime::Handle,
    ) -> Result<Option<String>, String> {
        let learnt = self.0.learn(revoked, initiator).map_err(|refusal| {
            format!("{}: {}", refusal.code(), refusal.to_registration().reason)
        })?;
        Ok((learnt.hosts > 0).then(|| format!("{} Hosts revoked here", learnt.hosts)))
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
        "inventory-plane-revocations"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(inventory) = self.composition.inventory(context) else {
                return Ok(());
            };
            let watching = watch(
                Parts::of(context),
                Arc::new(Learns(inventory)),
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
