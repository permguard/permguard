// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host watches of its own while it runs, each on a task beside the server.

use std::any::Any;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::Config;
use permguard_host::composition::{Backend, Declaration};

use super::super::capabilities::Capabilities;
use super::super::identity::Identified;
use super::super::memberships::Served;
use super::super::storage::OpenedStorage;
use super::super::{AuthorityObserving, AuthoritySource, Composition, runs_in_no_space};
use super::HostContext;
use crate::tasks::Tasks;
use crate::time::HostClockObserver;

impl Composition {
    /// Watches the Host's clock and its credentials: answers what hears of the clock's anomalies,
    /// for as long as it is held.
    pub(super) fn watch_the_host(
        &self,
        context: &HostContext<'_>,
        storage: &OpenedStorage,
        identified: &Identified,
        tasks: &mut Tasks,
    ) -> Result<Arc<HostClockObserver>> {
        let (time, config) = (&storage.time, &identified.config);
        // Readiness, the log and the trail hear of every clock anomaly, one already found at
        // Bootstrap included; a periodic pass notices a jump when no request reads the time.
        let observer = Arc::new(HostClockObserver::new(
            context.server.health().clone(),
            Some(context.recorder.clone()),
        ));
        time.observe(&observer);
        tasks.spawn("the clock's pass", crate::time::tick(Arc::clone(time)));
        // The Host's credential and its spaces', warned of near their end and recorded, then
        // recorded once expired.
        tasks.spawn(
            "the credentials' watch",
            crate::credential::watch(
                self.credentials(config)?
                    .metered(context.server.metrics().clone()),
                context.recorder.clone(),
                Arc::clone(time),
            ),
        );
        Ok(observer)
    }

    /// Starts reading the Platform Plane's document, by what it answers for as long as it is held.
    pub(super) fn read_the_platform(
        &self,
        context: &HostContext<'_>,
        storage: &OpenedStorage,
        identified: &Identified,
    ) -> Result<Option<Box<dyn Any + Send>>> {
        let config = &identified.config;
        // The Platform Plane's document, read into the platform record at once and every
        // `platform.refresh`, and the Authority Plane's key set and lists it names, fetched off
        // the request path when the Authority Plane runs in another process (`2-security/8` Keys
        // and lists on a Plane). Beside it, the Authority Plane hands them over in-process.
        // An unfederated Host reads neither (Trust: federated or unfederated).
        match &context.authority.platform {
            None => Ok(None),
            Some(platform) => {
                let refresh = self.authority_refresh.as_ref().context(
                    "this composition has no client to read the Platform Plane's document with: \
                 every Host reads it",
                )?;
                let named = config
                    .platform()
                    .context("`platform` names no Platform Plane")?;
                refresh(
                    Arc::clone(&context.authority.trust),
                    AuthoritySource {
                        platform: Arc::clone(platform),
                        url: named.url().trim_end_matches('/').to_owned(),
                        // Relative to the volume, as every TLS path of the configuration is.
                        anchor: config.resolve(named.anchor()),
                        platform_refresh: config.platform_refresh(),
                        refresh: config.revocation_refresh(),
                        fetch_authority: !context.authority.in_process,
                    },
                    AuthorityObserving {
                        health: context.server.health().clone(),
                        metrics: context.server.metrics().clone(),
                        time: Arc::clone(&storage.time),
                    },
                )
                .map(Some)
            }
        }
    }

    /// The credentials of this Host and of each Plane it runs, configured or provisioned, a
    /// certificate or an X.509-SVID, watched for their end (`req1-iam-community.md` Run a Plane with its
    /// credential).
    fn credentials(&self, config: &Config) -> Result<crate::credential::Credentials> {
        use crate::credential::Watched;
        use permguard_host::credential::{HOST, certificate_of, svid_of};

        if !config.host_trust().is_federated() {
            return Ok(crate::credential::Credentials::new(
                Vec::new(),
                self.svid_client.clone(),
            ));
        }
        let mut spaces = vec![(HOST, Arc::new(config.clone()))];
        spaces.extend(
            self.plane_configs(config)
                .into_iter()
                .map(|(_, space, config)| (space, config)),
        );
        let mut watched = Vec::new();
        for (space, config) in spaces {
            if let Some((socket, id)) = svid_of(&config, &space).map_err(anyhow::Error::msg)? {
                watched.push((space.kind.as_str(), Watched::Svid { socket, id }));
            } else if let Some(path) =
                certificate_of(&config, &space).map_err(anyhow::Error::msg)?
            {
                watched.push((space.kind.as_str(), Watched::Certificate(path)));
            }
        }
        Ok(crate::credential::Credentials::new(
            watched,
            self.svid_client.clone(),
        ))
    }
}

/// Watches what the Host keeps: its trails, its objectives, its storage and its streams.
pub(super) fn watch_the_storage(
    context: &HostContext<'_>,
    declared: &[Declaration],
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    memberships: &Served,
    tasks: &mut Tasks,
) {
    let (time, config) = (&storage.time, &identified.config);
    // Every trail checkpointed now and every `audit.checkpoint_interval` after, a trail with
    // nothing new with a silent checkpoint, and the ended days a stopped process left unsealed
    // sealed with it.
    tasks.spawn(
        "the audit sweep",
        crate::checkpoints::sweep(
            Arc::clone(&identified.trails),
            storage.jobs.clone(),
            config.audit_checkpoint_interval(),
        ),
    );
    // Readiness held while a measured lag or headroom is past its objective's margin (TS-5).
    let monitoring = crate::objectives::drive(
        storage.objectives.clone(),
        crate::objectives::Sources {
            health: context.server.health().clone(),
            metrics: context.server.metrics().clone(),
            backups: capabilities.backups.clone(),
            spools: identified
                .placed
                .iter()
                .map(|placed| (Some(placed.space.plane_id()), &placed.declaration))
                .chain(
                    declared
                        .iter()
                        .filter(|declaration| runs_in_no_space(declaration))
                        .map(|declaration| (None, declaration)),
                )
                .filter_map(|(space, declaration)| Some((space, declaration.spool()?)))
                .collect(),
            time: Arc::clone(time),
            volume_created: match storage.backend.open() {
                Backend::Volume(volume) => volume_created(volume, time),
                Backend::Shared(_) => time.now_secs(),
            },
            qualification_expires_at: match storage
                .backend
                .claimed()
                .map(|claimed| &claimed.standing)
            {
                Some(permguard_host_core::storage::qualify::Standing::Qualified {
                    expires_at,
                    ..
                }) if config
                    .assurance()
                    .profile()
                    .at_least(permguard_core::assurance::AssuranceProfile::Production) =>
                {
                    *expires_at
                }
                _ => None,
            },
            shipping: memberships
                .api
                .as_ref()
                .map(|api| Arc::clone(api.host()))
                .filter(|api| api.ships_streams()),
            audit: Some(Arc::clone(&capabilities.shipped.lag)),
            // Not in force on an unfederated Host, which has no audit target yet: published as
            // such, never enforced against an Audit Plane it does not have.
            audit_enforced: config
                .assurance()
                .requires(permguard_core::assurance::Control::AuditExternalCheckpoints)
                .then(|| config.audit_ship_max_lag()),
        },
    );
    tasks.spawn("the objectives' watch", monitoring);
    // Readiness held while free space is at the emergency floor; the quota measured and reported.
    // A backend with no volume measures no free space of its own.
    if let Some(quota) = storage
        .backend
        .claimed()
        .map(|claimed| claimed.quota.clone())
    {
        tasks.spawn(
            "the volume's watch",
            crate::storage_quota::watch(
                quota,
                context.server.health().clone(),
                context.server.metrics().clone(),
            ),
        );
    }
    // On a shared backend, readiness held while the database or the bucket does not answer
    // (E28): no change is made then, and the work goes to an instance that can make it.
    if let Backend::Shared(shared) = storage.backend.open() {
        tasks.spawn(
            "the backend's watch",
            crate::backend_ready::watch(
                Arc::clone(&shared.ready),
                context.server.health().clone(),
                shared.outage.clone(),
            ),
        );
    }
    // The streams' garbage collection, at start and every hour, off the request path (WP-5.6b).
    tasks.spawn(
        "the streams' collection",
        crate::stream_gc::drive(
            capabilities
                .planes
                .all
                .as_ref()
                .map(|streams| streams.passes())
                .unwrap_or_default(),
            Arc::clone(&identified.trails),
            Arc::clone(time),
            storage.jobs.clone(),
        ),
    );
}

/// When the volume was created, in seconds: its `VOLUME_ID`, written once, at creation. Read from
/// the file, so a restart never moves it; the guarded time when it cannot be read.
fn volume_created(
    volume: &permguard_host_core::storage::volume::Volume,
    time: &permguard_host::time::TimeGuard,
) -> u64 {
    std::fs::symlink_metadata(
        volume
            .host()
            .path()
            .join(permguard_host_core::storage::volume::VOLUME_ID),
    )
    .and_then(|metadata| metadata.modified())
    .ok()
    .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
    .map_or_else(|| time.now_secs(), |since| since.as_secs())
}
