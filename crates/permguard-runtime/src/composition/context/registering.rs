// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's work at the Planes its platform record names, in this process or another.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_host::composition::Backend;

use super::super::Composition;
use super::super::capabilities::Capabilities;
use super::super::identity::Identified;
use super::super::storage::OpenedStorage;
use super::HostContext;
use crate::registering::Driven;
use crate::tasks::Tasks;

impl Composition {
    /// Starts it, when this Host has any, and answers how many of its spaces are registered at the
    /// Control Plane each follows. `calls_out` says whether an embedded Host opens the sessions of its
    /// memberships.
    pub(super) fn registering(
        &self,
        context: &HostContext<'_>,
        storage: &OpenedStorage,
        identified: &Identified,
        capabilities: &Capabilities,
        calls_out: bool,
        tasks: &mut Tasks,
    ) -> Result<Option<(Driven, tokio::sync::watch::Receiver<usize>)>> {
        let (time, config, exchange) = (&storage.time, &identified.config, &context.exchange);
        // The Host's work at the Audit and Inventory Plane its platform record names, in this
        // process or on their Peer API: enrolled, its spaces' keys registered, its trails shipped
        // and its report sent; and each Data Plane's keys registered at the Control Plane it
        // follows. At once each is reached, then every `audit.ship_interval` and
        // `inventory.report_interval`, with the record held while the Platform Plane is
        // unreachable. An embedded Host publishes no coordinator of its own, its Planes being
        // facades its application calls (D-584): it runs the pass when its Data Plane follows a
        // Control Plane, as a member registers there before any session, and when its record names
        // an Audit or Inventory Plane in another process, which it reaches on its Peer API as a
        // server Host does; one its application composes beside it is a facade, registered
        // nowhere.
        // An unfederated Host reaches no Audit or Inventory Plane, so how it would is never built,
        // whatever its composition supplies (Trust: federated or unfederated).
        let peers = self
            .shared_peers
            .as_ref()
            .filter(|_| config.host_trust().is_federated())
            .map(|reach| reach(config, &context.server))
            .transpose()
            .context("building how this Host reaches its Audit and Inventory Plane")?;
        let local: Vec<permguard_core::identifier::PermguardId> = if config.is_embedded() {
            identified
                .placed
                .iter()
                .map(|placed| placed.served.identifier.clone())
                .filter(|identifier| {
                    matches!(
                        identifier.kind(),
                        permguard_core::identifier::Kind::AuditPlane
                            | permguard_core::identifier::Kind::InventoryPlane
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        if config.is_embedded()
            && peers.is_none()
            && let Some(platform) = &context.authority.platform
        {
            embedded_reaches_its_shared_planes(platform, &local, context.server.health())?;
        }
        // An unfederated Host ships to no Audit Plane and reports to no Inventory Plane: its
        // trail stays sealed on its state (Trust: federated or unfederated).
        let ships =
            config.host_trust().is_federated() && (!config.is_embedded() || peers.is_some());
        // How many spaces the registering pass registered at the Control Plane each follows: what
        // a join at start waits for (SEC-002).
        let (at_control_planes, registered_at_control) = tokio::sync::watch::channel(0_usize);
        (ships || calls_out)
            .then(|| -> Result<_> {
                use crate::registering::{Driving, Registers};
                use permguard_host::registration::host::Registrant;
                let store: Arc<dyn permguard_host::registration::host::RegisteredStore> =
                    match storage.backend.open() {
                        Backend::Volume(volume) => {
                            Arc::new(permguard_host::registration::store::VolumeRegistered::new(
                                volume.root(),
                            ))
                        }
                        Backend::Shared(shared) => shared
                            .handle::<permguard_host::registration::store::SharedRegistrations>()
                            .context("the shared backend keeps no registrations of the Host")?
                            .host
                            .clone(),
                    };
                // A space registers its own sets, the Host its operations ring.
                let ring = |space, id| capabilities.rings.own(space, id);
                let spaces = identified
                    .credentials
                    .iter()
                    .filter_map(|credential| {
                        Registers::of(
                            credential.space.map_or(Registrant::Host, Registrant::Space),
                            credential.identifier.clone(),
                            permguard_host::first_contact::SigningCredential::of(
                                credential,
                                exchange.svid_keys.as_ref(),
                            ),
                            &ring,
                        )
                    })
                    .collect();
                let driving = Driving {
                    identity: Arc::clone(&identified.identity),
                    store,
                    jobs: storage.jobs.clone(),
                    coordinators: Arc::clone(&exchange.in_process),
                    peers: peers.clone(),
                    platform: Arc::clone(context.authority.platform.as_ref().context(
                        "a Host that registers, ships or reports is federated: it holds a platform \
                     record",
                    )?),
                    followed: Arc::clone(&exchange.followed),
                    trust: Arc::clone(&context.authority.trust),
                    spaces,
                    // The acknowledgements the Host keeps, the one store retention and the audit watch
                    // read: `host/shipped.cbor` on a volume, a row of the shared state on
                    // `postgresql-s3`.
                    local: local.clone(),
                    shipping: ships.then(|| crate::audit_ship::Shipped {
                        shipping: permguard_host::audit::ship::Shipping::new(
                            Arc::clone(&identified.trails),
                            Arc::clone(&capabilities.shipped.store),
                            identified.identity.host_id(),
                        )
                        .unreconciled(
                            context
                                .restored
                                .iter()
                                .flat_map(|marker| {
                                    let awaiting =
                                        marker.awaiting.iter().map(|space| space.plane_id);
                                    awaiting.filter(|plane_id| marker.awaits(*plane_id))
                                })
                                .map(|plane_id| {
                                    if plane_id == permguard_host_core::ids::PlaneId::HOST {
                                        permguard_host::audit::ship::Shipper::Host
                                    } else {
                                        permguard_host::audit::ship::Shipper::Space(
                                            *plane_id.as_bytes(),
                                        )
                                    }
                                })
                                .collect(),
                        ),
                        engine: Arc::clone(&identified.trails),
                        host_id: identified.identity.host_id(),
                        metrics: context.server.metrics().clone(),
                        lag: Arc::clone(&capabilities.shipped.lag),
                        lifecycle: context.server.health().lifecycle().clone(),
                        rollback: crate::audit_ship::Rollback::default(),
                        restored_at: context.restored.as_ref().map(|marker| marker.at),
                    }),
                    nudged: Arc::clone(&exchange.nudged),
                    reporting: identified
                        .credentials
                        .iter()
                        .find(|credential| credential.space.is_none())
                        .filter(|_| ships)
                        .map(|host| {
                            crate::reporting::Reporting::new(
                                host.identifier.clone(),
                                identified.identity.host_id(),
                                identified.identity.boot_id(),
                                config.peer_public_url(),
                                identified
                                    .placed
                                    .iter()
                                    .map(|placed| crate::reporting::Space {
                                        plane_id: placed.space.plane_id(),
                                        identifier: placed.served.identifier.clone(),
                                        endpoint: config
                                            .planes()
                                            .iter()
                                            .find(|plane| {
                                                plane.id().as_str() == placed.served.plane
                                            })
                                            .and_then(|plane| {
                                                permguard_core::planes::discovery::advertised(
                                                    &placed.served.config,
                                                    plane,
                                                )
                                            })
                                            // A listener without TLS is reached from nowhere but
                                            // its own loopback: reported absent, as one not
                                            // reachable from outside (Inventory Plane, Endpoints).
                                            .filter(|url| url.starts_with("https://")),
                                        component: placed.key.to_owned(),
                                        tenants: placed.declaration.tenants_held(),
                                    })
                                    .collect(),
                                capabilities.memberships.sides.clone(),
                                Arc::clone(&exchange.counted),
                                context.server.health().lifecycle().clone(),
                                Arc::clone(&exchange.holdings),
                                context.server.metrics().clone(),
                            )
                        }),
                    every: config.audit_ship_interval(),
                    report_every: config.inventory_report_interval(),
                    time: Arc::clone(time),
                    at_control_planes,
                    lifecycle: context.server.health().lifecycle().clone(),
                    metrics: context.server.metrics().clone(),
                };
                let driven = crate::registering::drive(driving, tasks);
                Ok((driven, registered_at_control))
            })
            .transpose()
    }
}

/// What `permguard-embedded` must be built with to reach an Audit or Inventory Plane in another
/// process.
const SHARED_PLANES_FEATURE: &str = "`permguard-embedded`'s `shared-planes` feature";

/// The Audit and Inventory Plane `record` names that this process does not run among `local`.
fn remote_shared_planes(
    record: &permguard_core::platform::PlatformRecord,
    local: &[permguard_core::identifier::PermguardId],
) -> Vec<String> {
    [&record.audit().identifier, &record.inventory().identifier]
        .into_iter()
        .filter(|named| !local.contains(named))
        .map(ToString::to_string)
        .collect()
}

/// An embedded Host composed with no way to reach a shared Plane in another process
/// (`req1-iam-community.md` Audit Plane: "Every Host ships"; Key registration; D-889): refused at
/// start when the record it holds names an Audit or Inventory Plane this process does not run,
/// naming the feature; a record that comes later and names one is reported, `degraded:
/// shared_planes`, so the gap is never silent.
fn embedded_reaches_its_shared_planes(
    platform: &Arc<permguard_host::platform::HeldPlatform>,
    local: &[permguard_core::identifier::PermguardId],
    health: &permguard_core::Health,
) -> Result<()> {
    if let Some(record) = platform.current() {
        let remote = remote_shared_planes(&record, local);
        if !remote.is_empty() {
            bail!(
                "the platform record names {} in another process: this embedded Host ships and \
                 reports there only when built with {SHARED_PLANES_FEATURE}",
                remote.join(" and ")
            );
        }
    }
    let (lifecycle, local) = (health.lifecycle().clone(), local.to_vec());
    platform.follow(Box::new(move |record| {
        let remote = remote_shared_planes(record, &local);
        if remote.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, "shared_planes");
        } else {
            lifecycle.degrade(
                permguard_core::lifecycle::HOST,
                "shared_planes",
                format!(
                    "the platform record names {} in another process: this embedded Host ships \
                     and reports there only when built with {SHARED_PLANES_FEATURE}",
                    remote.join(" and ")
                ),
            );
        }
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// D-889 (Audit Plane: "Every Host ships"; Key registration): an embedded Host composed with
    /// no way to reach a shared Plane in another process is refused at start when the record it
    /// holds names one this process does not run, naming the feature; one whose Planes it composes
    /// beside it starts and registers nowhere; a record naming one that comes later is reported,
    /// `degraded: shared_planes`, never silent.
    #[test]
    fn an_embedded_host_without_the_client_refuses_a_remote_shared_plane() {
        use permguard_core::identifier::PermguardId;
        let platform = PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/platform-plane",
        )
        .expect("an identifier");
        let record =
            permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
        let local = vec![record.audit().identifier.clone()];

        let held = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
            platform.clone(),
        ));
        held.offer(record.clone());
        let refused =
            embedded_reaches_its_shared_planes(&held, &local, &permguard_core::Health::new())
                .expect_err("the Inventory Plane runs in another process");
        let said = refused.to_string();
        assert!(said.contains("shared-planes"), "{said}");
        assert!(
            said.contains(&record.inventory().identifier.to_string())
                && !said.contains(&record.audit().identifier.to_string()),
            "{said}"
        );

        let both = vec![
            record.audit().identifier.clone(),
            record.inventory().identifier.clone(),
        ];
        embedded_reaches_its_shared_planes(&held, &both, &permguard_core::Health::new())
            .expect("both run in this process: nothing to reach");

        let later = Arc::new(permguard_host::platform::HeldPlatform::in_memory(platform));
        let health = permguard_core::Health::new();
        health.lifecycle().enter(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Kind::Host,
            true,
            permguard_core::lifecycle::Phase::Serving,
        );
        let degraded = || {
            health
                .lifecycle()
                .component(permguard_core::lifecycle::HOST)
                .expect("the Host")
                .degraded
        };
        embedded_reaches_its_shared_planes(&later, &local, &health)
            .expect("no record held yet: nothing to refuse");
        assert!(degraded().is_empty());
        later.offer(record);
        assert!(
            degraded()
                .iter()
                .any(|held| held.capability == "shared_planes"
                    && held.reason.contains("shared-planes")),
            "{:?}",
            degraded()
        );
    }
}
