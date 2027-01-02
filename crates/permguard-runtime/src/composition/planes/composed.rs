// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host as its Planes see it: what it hands each of them, and the space each acts in.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::KeyManager;
use permguard_host::composition::{Backend, Host};
use permguard_host::tasks::contracts::Contracts;

use super::super::capabilities::Capabilities;
use super::super::context::Prepared;
use super::super::identity::{Identified, by_key};
use super::super::storage::OpenedStorage;

/// The Host `prepared` makes ready, before any Plane registers with it.
pub(super) fn composed(
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    prepared: &Prepared<'_>,
    contracts: Contracts,
) -> Result<Host> {
    let mut host = Host::builder()
        // The tasks its parts read, which a Plane declares its side of.
        .contracts(contracts)
        .audit(prepared.context.recorder.clone())
        .authorization(Arc::clone(&prepared.context.authority.authorization))
        .time(Arc::clone(&storage.time))
        .host_id(identified.identity.host_id())
        // A Plane's security mutations run in the Host's transaction (WP-3.6): the Control
        // Plane's ref updates (WP-7.12).
        .mutations(Arc::clone(&identified.mutations))
        // What the Control Plane's garbage collection keeps (WP-7.3c), read against the
        // security trail that recorded each hold (BUG-0365).
        .holds(Arc::new(permguard_host::holds::trail::TrailChecked::new(
            match storage.backend.open() {
                Backend::Volume(volume) => Arc::new(
                    permguard_host::holds::files::FileHolds::open(volume)
                        .context("opening the holds")?,
                ),
                Backend::Shared(shared) => Arc::clone(&shared.holds),
            },
            Arc::clone(&identified.trails) as Arc<dyn permguard_host::holds::trail::SecurityTrail>,
        )));
    // Each stream lives in the space of the Plane that opened it (Host Space Capabilities,
    // Streams), and only the Plane of that space reaches it.
    for (space, served) in capabilities.planes.streams.by_space() {
        host = host.space_streams(
            space,
            Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
        );
    }
    // A Plane that runs in no space reaches those it opened itself.
    for (plane, served) in capabilities.planes.streams.of_no_space() {
        host = host.plane_streams(
            plane,
            Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
        );
    }
    // What each part of the Host hands its Planes, as it stands now.
    for hand in &prepared.handovers {
        host = hand(host)?;
    }
    // The Host's own ring, for the one Plane artifact on it whose payload the Host writes, an
    // export manifest (WP-7.10): the composition refuses any other.
    if let Some(ring) = &capabilities.rings.operations {
        let keys = Arc::clone(ring) as Arc<dyn KeyManager>;
        host = host.ring(permguard_host::composition::HOST_OPERATIONS, keys);
    }
    host = host.authority_trust(Arc::clone(&prepared.context.authority.trust));
    if let Backend::Volume(volume) = storage.backend.open() {
        host = host.volume(volume);
    }
    // Each Plane's space, from the Host's registry: every handle a Plane is given acts in it.
    for placed in by_key(&identified.placed) {
        host = host.space(placed.key, placed.space.clone());
    }
    // What the spaces removed had published, which those added since publish above.
    host = host.floors(identified.floors.clone());
    // Each space's key sets sign for the Plane of that space alone.
    for (plane_id, ring, keys) in &capabilities.rings.of_spaces {
        host = host.space_ring(*plane_id, *ring, Arc::clone(keys) as Arc<dyn KeyManager>);
    }
    // A Plane in no space signs under the Host's ring of its own name.
    for (ring, keys) in &capabilities.rings.of_no_space {
        host = host.ring(*ring, Arc::clone(keys) as Arc<dyn KeyManager>);
    }
    if let Some(api) = &prepared.api {
        host = host
            // The garbage-collection jobs the Planes provide to the Operations API (WP-7.11b).
            .gc_jobs(api.gc_jobs())
            // The presentation and ring statements a pinning caller reads (iteration 06, D9).
            .presenter(Arc::clone(api) as Arc<dyn permguard_host::composition::Presenter>);
    } else {
        // No Operations API listener: the Host is still presented, from the identity and the
        // rings the key registry holds, or no workspace pinning it could pull from this Server.
        host = host.presenter(Arc::clone(&capabilities.rings.registry)
            as Arc<dyn permguard_host::composition::Presenter>);
    }
    Ok(host.build())
}
