// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts the Authority Plane revoked, learnt by the Control Plane for the memberships its Host
//! coordinates (`req1-iam-community.md` Revocation, Host compromised: "Control, Audit and
//! Inventory Planes suspend every membership of that `host_id` and refuse every enrollment of it").
//!
//! ```text
//! every revocation.refresh, with the Control Plane's own token (key-reporter@plane/authority):
//!   GET /authority/v1/revocations        the Hosts revoked, read under keys.report
//!   each one                             ─▶ its memberships here suspended, its enrollments and
//!                                           leases refused
//! ```
//!
//! A read that fails is tried again at the next tick. The Host's coordinator admits no enrollment
//! and no lease once the revocations it holds are older than `revocation.max_staleness`, the bound
//! a Plane holding a status list past it serves under: the read failing for longer fails closed.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::identifier::{Identifier, Kind};
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::composition::RevokedHosts;
use permguard_server::plane::in_process::{Registrants, revoked_hosts};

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

/// One reading: the revoked Hosts read and handed to the coordinator; answers how many
/// memberships it suspended.
fn pass(
    registrants: &Registrants,
    identifier: &Identifier,
    coordinator: &dyn RevokedHosts,
) -> Result<usize, String> {
    let authority = registrants.authority(identifier)?;
    let revoked = revoked_hosts(&authority)?;
    Ok(coordinator.revoked(&host_ids(&revoked)))
}

/// The reading, every `revocation.refresh`, while the Plane runs.
#[derive(Default)]
pub struct Revocations {
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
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
            let (registrants, identifier) =
                match (Registrants::of(context), context.identifier().cloned()) {
                    (Ok(registrants), Some(identifier)) => (Arc::new(registrants), identifier),
                    (Err(error), _) => {
                        tracing::warn!(
                            event.name = "control.revocations_unread",
                            component = COMPONENT,
                            error = %error,
                            "the Control Plane cannot read the Authority Plane's revocations: its \
                             Host admits no enrollment or lease once revocation.max_staleness \
                             passes"
                        );
                        return Ok(());
                    }
                    (_, None) => return Ok(()),
                };
            let every = context.config().revocation_refresh();
            let task = tokio::spawn(async move {
                let mut ticks = tokio::time::interval(every);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticks.tick().await;
                    let (registrants, identifier, coordinator) = (
                        Arc::clone(&registrants),
                        identifier.clone(),
                        Arc::clone(&coordinator),
                    );
                    let passed = tokio::task::spawn_blocking(move || {
                        pass(&registrants, &identifier, coordinator.as_ref())
                    })
                    .await
                    .map_err(|error| error.to_string())
                    .and_then(|passed| passed);
                    match passed {
                        Ok(0) => {}
                        Ok(suspended) => tracing::info!(
                            event.name = "control.hosts_revoked",
                            component = COMPONENT,
                            suspended,
                            "memberships of Hosts the Authority Plane revoked are suspended"
                        ),
                        Err(error) => tracing::warn!(
                            event.name = "control.revocations_unread",
                            component = COMPONENT,
                            error = %error,
                            "the Authority Plane's revocations were not read: the next tick reads \
                             them again"
                        ),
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
