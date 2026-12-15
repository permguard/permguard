// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts the Authority Plane revoked, learnt by the Control Plane for the memberships its
//! space coordinates (`req1-iam-community.md` Revocation, Host compromised: "Control, Audit and
//! Inventory Planes suspend every membership of that `host_id` and refuse every enrollment of it").
//!
//! ```text
//! every revocation.refresh, with the Control Plane's own token (key-reporter@plane/authority):
//!   GET /authority/v1/revocations        the Hosts revoked, read under keys.report
//!   each one                             ─▶ its memberships here suspended, its enrollments and
//!                                           leases refused
//! ```
//!
//! The pass itself, retried at every tick, is `permguard_server::plane::revocations`, the one every
//! coordinator runs; the rule that bounds how long the coordinator may go without a read is
//! `permguard_host`'s (`membership::registration::revocations::Freshness`): past
//! `revocation.max_staleness` with no successful read, since the last one or since start, the
//! space's coordinator admits no enrollment and no lease (D-WP24a-6, D-WP88-1). The Control Plane
//! holds no registration yet, so it reports no key.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::authz::Principal;
use permguard_core::identifier::{Identifier, Kind};
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::composition::RevokedHosts;
use permguard_host::membership::registration::revocations::Revoked;
use permguard_server::plane::in_process::{Authority, Parts};
use permguard_server::plane::revocations::{Learning, Watching, watch};

const COMPONENT: &str = "control-plane";

/// The `host_id` of each Host identifier among `revoked`; any other identifier names no Host.
pub fn host_ids(revoked: &[Identifier]) -> BTreeSet<[u8; 16]> {
    revoked
        .iter()
        .filter(|identifier| identifier.kind() == Kind::Host)
        .filter_map(|identifier| identifier.name())
        .filter_map(|name| permguard_host::secrets::parse_uuid(name.as_str()))
        .collect()
}

/// The Control Plane as it learns the revocations: its identifier, and the coordinator of the
/// memberships its space coordinates.
struct Learns {
    identifier: Identifier,
    coordinator: Arc<dyn RevokedHosts>,
}

impl Learning for Learns {
    fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    fn learn(
        &self,
        revoked: &Revoked,
        _authority: &Authority,
        _initiator: &Principal,
        _runtime: &tokio::runtime::Handle,
    ) -> Result<Option<String>, String> {
        let learnt = self.coordinator.revoked(&host_ids(&revoked.hosts));
        Ok((learnt.hosts + learnt.memberships > 0).then(|| {
            format!(
                "{} Hosts revoked here, {} memberships of theirs suspended",
                learnt.hosts, learnt.memberships
            )
        }))
    }

    fn degraded(&self) -> bool {
        self.coordinator.degraded()
    }
}

/// The reading, every `revocation.refresh`, while the Plane runs.
#[derive(Default)]
pub struct Revocations {
    watching: Mutex<Option<Watching>>,
}

impl PlaneTask for Revocations {
    fn name(&self) -> &'static str {
        "control-plane-revocations"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(coordinator) = permguard_control_plane::handles::registration(context)
                .and_then(|registration| registration.revoked_hosts())
            else {
                return Ok(());
            };
            let Some(identifier) = context.identifier().cloned() else {
                return Ok(());
            };
            let watching = watch(
                Parts::of(context),
                Arc::new(Learns {
                    identifier,
                    coordinator,
                }),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a Host's identifier names a `host_id`: a Plane or a principal revoked names none.
    #[test]
    fn a_revocation_names_a_host_by_its_host_id() {
        let parse = |text: &str| Identifier::parse(text).expect("an identifier");
        let ids = host_ids(&[
            parse(
                "permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            ),
            parse("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"),
        ]);
        assert_eq!(
            ids,
            BTreeSet::from([permguard_host::secrets::parse_uuid(
                "01a26437-4af8-7cdf-a862-9ef8d58f9abf"
            )
            .expect("a UUID")])
        );
    }
}
