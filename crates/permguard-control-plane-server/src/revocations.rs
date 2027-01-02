// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts and the keys the Authority Plane revoked, learnt by the Control Plane for the
//! memberships and the registrations its space coordinates, and a revoked Host's keys reported
//! (`req1-iam-community.md` Revocation, Host compromised: "Control, Audit and Inventory Planes
//! suspend every membership of that `host_id` and refuse every enrollment of it; Control and Audit
//! Planes, which hold its registrations, refuse every registration of it and every call proving a
//! key it registered, and report those keys to the Authority Plane"; Key of a replica revoked).
//!
//! ```text
//! every revocation.refresh, with the Control Plane's own token (key-reporter@plane/authority):
//!   GET  /authority/v1/revocations        the Hosts and the keys revoked, read under keys.report
//!   each Host revoked                     ─▶ its memberships here suspended, its enrollments and
//!                                            leases refused
//!   each Host enrolled here, revoked      ─▶ revoked here: its registrations and keys refused
//!   each key a registration here proved   ─▶ that registration revoked
//!   POST /authority/v1/revocations/keys   each revoked Host's keys, until acknowledged
//! ```
//!
//! The pass itself, retried at every tick, is `permguard_server::plane::revocations`, the one every
//! coordinator runs; the rule that bounds how long the coordinator may go without a read is
//! `permguard_host`'s (`registration::revocations::Freshness`): before the first
//! successful read since start, and past `revocation.max_staleness` from the last one, the space's
//! coordinator admits no enrollment, no lease and no registration (D-WP24a-6, D-WP88-1, D-WP84-1).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context as _;
use permguard_core::authz::Principal;
use permguard_core::identifier::{HostId, Kind, PermguardId};
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::composition::RevokedHosts;
use permguard_host::membership::registrations::RegistrationSlot;
use permguard_host::registration::report;
use permguard_host::registration::revocations::Revoked;
use permguard_server::plane::in_process::{Authority, Parts};
use permguard_server::plane::revocations::{Learning, Observed, Reporting, Watching, watch};

const COMPONENT: &str = "control-plane";

/// The `host_id` of each Host identifier among `revoked`; any other identifier names no Host.
pub fn host_ids(revoked: &[PermguardId]) -> BTreeSet<HostId> {
    revoked
        .iter()
        .filter(|identifier| identifier.kind() == Kind::Host)
        .filter_map(|identifier| identifier.name())
        .filter_map(|name| HostId::parse_hyphenated(name.as_str()))
        .collect()
}

/// The Control Plane as it learns the revocations: its identifier, the coordinator of the
/// memberships its space coordinates, and where the registrations its space coordinates are once it
/// opened them.
struct Learns {
    identifier: PermguardId,
    coordinator: Arc<dyn RevokedHosts>,
    registrations: Arc<RegistrationSlot>,
}

impl Learning for Learns {
    fn identifier(&self) -> &PermguardId {
        &self.identifier
    }

    fn learn(
        &self,
        revoked: &Revoked,
        authority: &Authority,
        initiator: &Principal,
        runtime: &tokio::runtime::Handle,
    ) -> Result<Option<String>, String> {
        let suspended = self.coordinator.revoked(&host_ids(&revoked.hosts));
        let mut learnt = format!(
            "{} Hosts revoked for the memberships here, {} memberships of theirs suspended",
            suspended.hosts, suspended.memberships
        );
        let mut changed = suspended.hosts + suspended.memberships;
        if let Some(registrations) = self.registrations.get() {
            let here = registrations
                .learn(revoked, initiator)
                .map_err(|refusal| refusal.reason)?;
            let reported = runtime
                .block_on(report::send(
                    registrations.registrar(),
                    &Reporting(authority),
                    initiator,
                    revoked,
                ))
                .map_err(|refusal| refusal.reason)?;
            learnt.push_str(&format!(
                "; {} Hosts and {} keys revoked for the registrations here, {reported} reports \
                 acknowledged",
                here.hosts, here.keys
            ));
            changed += here.hosts + here.keys + reported;
        }
        Ok((changed > 0).then_some(learnt))
    }

    fn degraded(&self) -> bool {
        self.coordinator.degraded()
            || self
                .registrations
                .get()
                .is_some_and(|registrations| registrations.degraded())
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
            let Some(registration) = permguard_control_plane::handles::registration(context) else {
                return Ok(());
            };
            // This Plane coordinates registrations: on a Host where nothing takes them no Data
            // Plane could register its keys.
            let registrations = registration.registration_slot().context(
                "this plane coordinates registrations, and no part of this Host takes them: \
                 compose its `memberships`",
            )?;
            let Some(coordinator) = registration.revoked_hosts() else {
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
                    registrations,
                }),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a Host's identifier names a `host_id`: a Plane or a principal revoked names none.
    #[test]
    fn a_revocation_names_a_host_by_its_host_id() {
        let parse = |text: &str| PermguardId::parse(text).expect("an identifier");
        let ids = host_ids(&[
            parse(
                "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            ),
            parse("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
        ]);
        assert_eq!(
            ids,
            BTreeSet::from([
                HostId::parse_hyphenated("01a26437-4af8-7cdf-a862-9ef8d58f9abf").expect("a UUID")
            ])
        );
    }
}
