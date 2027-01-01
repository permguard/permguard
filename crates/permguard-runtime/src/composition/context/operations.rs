// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The facade the Host is operated through: made before the capabilities that are served over it,
//! and before anything that serves it.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_host::api::{HostApi, Replay};
use permguard_host::composition::{Backend, StreamShipping};
use permguard_host_core::operations::host::Assurance;

use super::super::Composition;
use super::super::capabilities::Capabilities;
use super::super::identity::{Identified, by_key};
use super::super::storage::OpenedStorage;
use super::HostContext;

impl Composition {
    /// The Operations API facade (WP-2.5): the replay journal on the volume, the grant store, every
    /// ring this process composes and the lifecycle, built once and served by both transports. Only
    /// a Host that has who to serve it to makes one: a volume without a listener keeps no replay
    /// window.
    pub(super) fn operations_api(
        &self,
        context: &HostContext<'_>,
        storage: &OpenedStorage,
        identified: &Identified,
        capabilities: &Capabilities,
    ) -> Result<Arc<HostApi>> {
        let (time, config) = (&storage.time, &identified.config);
        let (trails, trust) = (&identified.trails, &context.authority.trust);
        let replay = opened_replay(storage, identified)?;
        let api = HostApi::new(permguard_host::api::Composition {
            authorization: Arc::clone(&context.authority.authorization),
            replay,
            keys: Arc::clone(&capabilities.rings.registry),
            health: context.server.health().clone(),
            // The profile in force, the controls added and the relaxations the values amount
            // to: the block discovery publishes too (WP-2.8).
            assurance: Assurance::of(&config.assurance().report(&config.relaxations_in_force())),
            // The settings, and the public grants beside them (BUG-0202): a structured section
            // with no variable, read from the file the authorization was built from.
            effective: permguard_host::api::config::effective(config.effective_settings())
                .with_public_grants(context.authority.public.iter().map(|grant| {
                    permguard_host_core::operations::host::PublicGrant {
                        operations: grant.operations.clone(),
                        selector: grant.selector.to_string(),
                        resource_types: grant.resource_types.clone(),
                    }
                })),
            // The trail every Operations API mutation is recorded in, as the audit routes name
            // it (BUG-0095): never the name of the sink.
            trail: format!(
                "{}:{}",
                permguard_host::audit::Class::Security.as_str(),
                permguard_host::audit::HOST
            ),
            mutations: Some(Arc::clone(&identified.mutations)),
            identity: Some(Arc::clone(&identified.identity)),
            time: Arc::clone(time),
            // What the listener's configuration amounts to for membership sessions, the PeerChannel
            // refusing when it serves none.
            peer_sessions: config.peer_sessions(),
            // Every listener and what it demands of its clients (WP-2.11), as discovery
            // publishes them.
            listeners: match &self.listeners {
                Some(report) => report(config),
                None => Vec::new(),
            },
            audit: Some(Arc::clone(trails)),
        });
        let streams = &capabilities.planes.all;
        let api = match streams {
            Some(streams) => api.with_streams(Arc::new(streams.reads())),
            None => api,
        };
        // The Audit and Inventory Planes of this Host, as its Peer API serves them.
        let api = api.with_peer_planes(Arc::clone(&context.exchange.peer_planes));
        // The spaces of this Host, what a call about a space's own key sets is checked against.
        let api = api.with_spaces(
            by_key(&identified.placed)
                .into_iter()
                .map(|placed| placed.space.clone())
                .collect(),
        );
        // Every stream the Host ships, judged by a drain, a reset and the shipping watch.
        let api = match streams {
            Some(streams) => api.with_shipping(Arc::clone(streams) as Arc<dyn StreamShipping>),
            None => api,
        };
        // The volume a drain receipt names (TD-2).
        let api = match storage.backend.open() {
            Backend::Volume(volume) => api.with_volume(volume.id(), volume.generation()),
            Backend::Shared(_) => api,
        };
        // An approval stands for its ttl, and while the approver's token is valid (BUG-0099).
        let api = api.with_approvals(
            config.dual_control_approval_ttl(),
            Arc::clone(trust) as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
        );
        // The Authority Plane's Host identity an operator confirms (`host authority trust`).
        let api = api.with_authority(Arc::clone(trust));
        // Each space's credential (`permguard host credential show`).
        let api = api.with_credentials(identified.credentials.clone());
        // The application-consistent snapshot's barrier (WP-7.8), on either backend.
        let api = match &capabilities.backups {
            Some(backups) => api.with_backups(
                Arc::clone(backups),
                config.backup_recovery_key_id().map(str::to_owned),
                config.backup_encryption_profile().map(str::to_owned),
            ),
            None => api,
        };
        Ok(Arc::new(api))
    }
}

/// The replay journal, its plans recovered.
fn opened_replay(storage: &OpenedStorage, identified: &Identified) -> Result<Replay> {
    let time = &storage.time;
    let (replay, truncated): (Arc<dyn permguard_host::api::replay::ReplayStore>, u64) =
        match storage.backend.open() {
            Backend::Volume(volume) => {
                let (replay, recovery) =
                    permguard_host::api::replay::files::FileReplay::open(volume, time.now_secs())
                        .with_context(|| {
                        format!(
                            "opening the replay journal on {}",
                            volume.host().path().display()
                        )
                    })?;
                (Arc::new(replay), recovery.truncated_bytes)
            }
            Backend::Shared(shared) => (Arc::clone(&shared.plans), 0),
        };
    let replay = Replay::new(replay).with_time(Arc::clone(time));
    // An approval a crash left open is committed when its frame is durable (WP-3.9).
    identified
        .mutations
        .recover(&replay)
        .map_err(anyhow::Error::msg)
        .context("recovering the plans' mutations a crash left open")?;
    tracing::info!(
        event.name = "operations_api.replay_opened",
        component = "server",
        held = replay.held().context("reading the replay window")?,
        recovered_truncated_bytes = truncated,
        "the replay journal is open"
    );
    Ok(replay)
}
