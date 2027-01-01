// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What keeps the memberships of a Host while it runs: each pass is a task beside the server.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use permguard_core::{BoxFuture, Drained};
use permguard_host::composition::{Backend, DrivenPart, Handover, HostState, PartDriving};
use permguard_host::secrets::Coordinator;

use super::Memberships;
use super::handed::Handing;
use super::served::Served;

/// The zone keys this Host's Planes read, which the zone pass reloads.
pub(super) struct DeliveredZoneKeys {
    /// Those delivered to each space as a member.
    pub(super) received: crate::zone::SpaceKeys,
    pub(super) keyrings: crate::zone::Keyrings,
    /// What derives those of the one Control Plane's space of this Host, when it runs one.
    pub(super) own: Option<Coordinator>,
}

impl DeliveredZoneKeys {
    /// Those each side of `memberships` that follows a Control Plane is granted as a member,
    /// received and confirmed into its own space's secrets, under each key's tenant (WP-4.7).
    pub(super) fn of(memberships: &Memberships, backend: Backend<'_>) -> Result<Self> {
        let received: std::collections::BTreeMap<_, _> = memberships
            .sides
            .following()
            .filter_map(|side| {
                let plane_id = side.space.plane_id();
                memberships.secrets.get(&plane_id).map(|secrets| {
                    let witnesses = match backend {
                        Backend::Volume(volume) => permguard_host::secrets::Witnesses::open(volume),
                        Backend::Shared(shared) => Ok(permguard_host::secrets::Witnesses::new(
                            Arc::clone(&shared.witnesses),
                        )),
                    };
                    witnesses.map(|witnesses| {
                        (
                            plane_id,
                            Arc::new(permguard_host::secrets::ZoneKeys::new(
                                Arc::clone(secrets),
                                witnesses,
                            )),
                        )
                    })
                })
            })
            .collect::<Result<_, _>>()
            .context("opening the delivered zone keys")?;
        // The zone keys this Host's Planes use, read at each use (iteration 05, decision C11): those
        // delivered to each space as a member, reloaded at every zone pass, and for every purpose
        // none delivered those the Control Plane's space of this Host derives, when it runs one
        // (BUG-0344). Each space its own keyring (Host Space Capabilities, Secrets).
        let own = match memberships
            .coordinators
            .values()
            .collect::<Vec<_>>()
            .as_slice()
        {
            [only] => Some((*only).clone()),
            _ => None,
        };
        let keyrings = crate::zone::Keyrings::of(&memberships.sides);
        Ok(Self {
            received,
            keyrings,
            own,
        })
    }
}

impl DrivenPart for Served {
    fn drive<'a>(
        &'a self,
        host: &'a HostState<'a>,
        driving: PartDriving<'a>,
    ) -> BoxFuture<'a, Result<Handover>> {
        Box::pin(async move {
            let keys = drive(self, host, driving).await?;
            let handing = Handing::of(self, keys, host);
            Ok(Box::new(move |host| handing.hand(host)) as Handover)
        })
    }

    fn drain(&self, deadline: Instant) -> BoxFuture<'_, Result<Drained>> {
        Box::pin(async move {
            match &self.api {
                Some(api) => crate::shipping::drain(api, deadline).await,
                // No membership side, so nothing is owed anybody.
                None => Ok(Drained::Complete),
            }
        })
    }
}

/// Runs the passes over `served`, once `registered` says each space is known at the Control Plane
/// it follows, and ships what an incomplete drain left.
async fn drive(
    served: &Served,
    host: &HostState<'_>,
    driving: PartDriving<'_>,
) -> Result<DeliveredZoneKeys> {
    let PartDriving {
        server,
        registered,
        evidence_freshness,
        run,
    } = driving;
    let (config, memberships) = (host.config, &served.memberships);
    let (sides, space_secrets) = (&memberships.sides, &memberships.secrets);
    // Members silent past their thresholds suspended, then revoked (WP-4.6).
    if !served.coordinating.is_empty() {
        run(
            "the dormancy pass",
            Box::pin(crate::dormancy::drive(
                served.coordinating.clone(),
                host.jobs.clone(),
            )),
        );
    }
    // A Data Plane's space whose `dataPlane.control` now names another Control Plane drops
    // everything it kept of the cluster it left, before it serves, receives a zone key or
    // joins (`req1-iam-community.md` Moving a Data Plane to another cluster, step 5): the join
    // at start comes after this, toward the Control Plane named.
    if let Some(api) = served.api.as_ref() {
        for side in sides.following() {
            let plane_id = side.space.plane_id();
            let cluster = permguard_host::composition::ClusterData {
                tenants: permguard_host::composition::TenantData::of_space(
                    match host.backend {
                        Backend::Volume(volume) => Some(volume.root().to_path_buf()),
                        Backend::Shared(_) => None,
                    },
                    side.space.clone(),
                    space_secrets.get(&plane_id).cloned(),
                ),
                consumers: host
                    .streams_of(&plane_id)
                    .map(|streams| {
                        streams
                            .consumers()
                            .map(|(_, consumer)| {
                                Arc::clone(consumer)
                                    as Arc<dyn permguard_host::composition::StreamConsumerReads>
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            };
            api.leave_other_cluster(plane_id, &cluster)
                .map_err(|refusal| {
                    anyhow::anyhow!(
                        "{}",
                        refusal.error().map(ToString::to_string).unwrap_or_default()
                    )
                })
                .with_context(|| {
                    format!(
                        "dropping what `{}` kept of the cluster it left",
                        side.space.identifier()
                    )
                })?;
        }
    }
    let keys = DeliveredZoneKeys::of(memberships, host.backend)?;
    if let Some(api) = &served.api {
        run(
            "the zone keys' pass",
            Box::pin(crate::zone::drive(
                Arc::clone(api),
                sides.clone(),
                keys.received.clone(),
                keys.keyrings.clone(),
                keys.own.clone(),
            )),
        );
    }
    // Each Data Plane joins, at start, the Control Plane `dataPlane.control` names, inside the
    // grants there (Memberships, step 2), once its space registered there (SEC-002), and only
    // after it dropped what it kept of a cluster it left (step 5, above).
    if let Some(api) = &served.api {
        for joining in crate::join::drive(Arc::clone(api), server.health().clone(), registered)? {
            run("the join of a space", Box::pin(joining));
        }
    }
    // Streams an incomplete drain left are shipped again before the Host leaves Load
    // (WP-5.8, owner decision): one pass within the drain budget.
    if let Some(api) = served.api.as_ref() {
        crate::shipping::resume(api, config.shutdown_drain_timeout()).await;
    }
    // One shipper for the memberships' ship tasks and the local ones, woken by every durable
    // append (iteration 04, WP-31.3): what is decided reaches its Control Plane within the
    // linger, not at a pass.
    if let Some(shipping) = served.api.as_ref().and_then(|api| {
        crate::shipping::drive_observed(
            Arc::clone(api),
            config.ship_linger(),
            Some(crate::shipping::Observing {
                health: server.health().clone(),
                metrics: server.metrics().clone(),
                objective: evidence_freshness,
            }),
        )
    }) {
        run("the streams' shipper", Box::pin(shipping));
    }
    // A `shared-bounded` member imports on a pass its bound can meet, every half of it, and
    // the membership pass leaves the import to it (BUG-0130). Each space states its own, in
    // the configuration of its Plane.
    let bound = crate::imports::bound_of(host.planes.iter().map(|placed| placed.config));
    if let Some(api) = &served.api {
        if let Some(bound) = bound {
            run(
                "the history's import",
                Box::pin(crate::imports::drive(Arc::clone(api), bound)),
            );
        }
        run(
            "the memberships' pass",
            Box::pin(crate::memberships::drive(Arc::clone(api), bound.is_none())),
        );
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::config::{SETTING_EVENTS_PULL_MAX_STALENESS, SETTING_EVENTS_PULL_MODE};
    use permguard_host::composition::Declaration;

    use super::super::super::testing::TestHost;

    /// A Host whose Data Planes are a list imports their history on a pass of its own when an entry
    /// asks for `shared-bounded`, whatever the Host's own configuration, which holds no entry's
    /// settings; without one, the memberships' pass brings it.
    #[tokio::test]
    async fn the_history_of_a_shared_bounded_entry_of_a_list_has_a_pass_of_its_own() {
        for (name, mode, a_pass) in [
            ("import-bounded", "shared-bounded", true),
            ("import-eventual", "shared-eventual", false),
        ] {
            let host = TestHost::new(name);
            host.administered();
            host.signing();
            let composition = host
                .with_data_plane(Declaration::receives_imports)
                .with_keys_factory(permguard_offline::factories::key_manager_for)
                .with_declared_settings([
                    SETTING_EVENTS_PULL_MODE,
                    SETTING_EVENTS_PULL_MAX_STALENESS,
                ]);
            let config = host.config(&composition, &[]).with_plane_instances(
                "data",
                vec![
                    host.data_plane(&composition, "local", &[]),
                    host.data_plane(
                        &composition,
                        "asking",
                        &[
                            (SETTING_EVENTS_PULL_MODE, mode),
                            (SETTING_EVENTS_PULL_MAX_STALENESS, "20s"),
                        ],
                    ),
                ],
            );
            let (storage, identified) = host.identified_with(&composition, &config);
            let declared = [Declaration::new("data")];
            let capabilities = composition
                .open_capabilities(&declared, &storage, &identified)
                .expect("the capabilities");

            let prepared = composition
                .prepare(
                    &host.file(),
                    &declared,
                    &storage,
                    &identified,
                    &capabilities,
                )
                .await
                .expect("prepared");

            let passes = prepared.tasks.names();
            assert!(passes.contains(&"the memberships' pass"), "{passes:?}");
            assert_eq!(
                passes.contains(&"the history's import"),
                a_pass,
                "{name}: {passes:?}"
            );
        }
    }
}
