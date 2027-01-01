// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where the Planes of this process and the Host's own work meet: each is handed to the Planes in
//! their context before one is composed, filled by a Plane once it is, and read by the Host's work.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result};
use permguard_core::ServerContext;
use permguard_host::api::peer_planes::PeerServedPlanes;
use permguard_host::first_contact::SvidKeysOf;
use permguard_host::inventory::{Counted, SpaceHoldings};
use permguard_host::membership::registration::host::{Followed, InProcess};

use super::super::Composition;
use super::super::capabilities::Capabilities;
use super::super::identity::Identified;
use super::authority::Authority;

/// What the Planes publish and the Host's work reads.
pub(in crate::composition) struct Exchange {
    /// The SVIDs' keys, when this build reads them from the Workload API.
    pub(in crate::composition) svid_keys: Option<SvidKeysOf>,
    /// The Control Plane each space follows.
    pub(in crate::composition) followed: Arc<Followed>,
    /// What each space holds, by tenant.
    pub(in crate::composition) holdings: Arc<SpaceHoldings>,
    /// What each space counts this boot, by tenant.
    pub(in crate::composition) counted: Arc<Counted>,
    /// The Audit and Inventory Planes of this process.
    pub(in crate::composition) peer_planes: Arc<PeerServedPlanes>,
    /// The coordinators of this process.
    pub(in crate::composition) in_process: Arc<InProcess>,
    /// Set by an answer that waits for the Audit Plane, which wakes the shipper.
    pub(in crate::composition) nudged: Arc<AtomicBool>,
}

/// `server` with each of them in it, and what answers whether the Audit Plane witnessed a change.
pub(super) fn published<'a>(
    composition: &Composition,
    mut server: ServerContext<'a>,
    authority: &Authority,
    identified: &Identified,
    capabilities: &Capabilities,
) -> Result<(ServerContext<'a>, Exchange)> {
    // Whether the Audit Plane witnessed a space's security mutations (Restore and clone,
    // `witnessed`): read by every answer under `regulated`, which wakes the shipper
    // (`nudged`) and waits for the acknowledgement; an Audit Plane that is a space of this
    // Host witnesses nothing.
    let nudged = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // An unfederated Host has no Audit Plane to witness anything: it composes no witness.
    if let Some(platform) = &authority.platform {
        let witness = Arc::new(permguard_host::audit::witness::Witness::new(
            Arc::clone(&identified.trails),
            Arc::clone(&capabilities.shipped.store),
            Arc::clone(platform),
            identified.config.assurance().profile()
                == permguard_core::assurance::AssuranceProfile::Regulated,
            identified
                .placed
                .iter()
                .map(|placed| placed.served.identifier.clone())
                .collect(),
            {
                let nudged = Arc::clone(&nudged);
                Arc::new(move || nudged.store(true, std::sync::atomic::Ordering::SeqCst))
            },
            permguard_host::audit::witness::BOUND,
        ));
        server =
            server.with_extension(Arc::clone(&witness) as Arc<dyn std::any::Any + Send + Sync>);
    }
    // The spaces the Peer API serves, each by its credential.
    server = server.with_extension(Arc::new(permguard_host::credential::PeerApiSpaces::of(
        &identified.credentials,
    )));
    // Every space's credential, what a Plane proves who it is with.
    server = server.with_extension(Arc::new(permguard_host::credential::SpaceCredentials(
        identified.credentials.clone(),
    )));
    // The coordinators of this process, each published by its Plane once composed: the Host
    // enrolls and registers at them in process (`registering`).
    let in_process = Arc::new(
        permguard_host::membership::registration::host::InProcess::new(
            server
                .authenticator()
                .context("the process composes no authenticator")?,
        ),
    );
    server = server.with_extension(Arc::clone(&in_process) as Arc<dyn std::any::Any + Send + Sync>);
    // The Audit and Inventory Planes of this process, each published by its module once
    // composed: what the Peer API serves every other Host's shipping, reports and
    // registrations at, by the token's `aud`.
    let peer_planes = Arc::new(permguard_host::api::peer_planes::PeerServedPlanes::default());
    server =
        server.with_extension(Arc::clone(&peer_planes) as Arc<dyn std::any::Any + Send + Sync>);
    // The decisions and events each space counts this boot, by tenant: what the Host's
    // Inventory report carries as each tenant's usage (`reporting`).
    let counted = Arc::new(permguard_host::inventory::Counted::default());
    server = server.with_extension(Arc::clone(&counted) as Arc<dyn std::any::Any + Send + Sync>);
    // What each space holds, by tenant, each published by its Plane once composed and
    // measured through its own stores on either backend: what the report carries as each
    // tenant's zones and bytes (`reporting`).
    let holdings = Arc::new(permguard_host::inventory::SpaceHoldings::default());
    server = server.with_extension(Arc::clone(&holdings) as Arc<dyn std::any::Any + Send + Sync>);
    // The Control Plane each space follows, on its Peer API, each published by the Plane of
    // its space once composed: the Host registers the space's keys there (`registering`).
    let followed = Arc::new(permguard_host::membership::registration::host::Followed::default());
    server = server.with_extension(Arc::clone(&followed) as Arc<dyn std::any::Any + Send + Sync>);
    // The Identity Sources the Authority Plane publishes, as this Host holds them: what proves
    // a peer server to be the identifier expected (Who the server is).
    server =
        server.with_extension(Arc::clone(&authority.trust) as Arc<dyn std::any::Any + Send + Sync>);
    // The SVIDs' keys, read from the Workload API by what the composition was given: what a space attested
    // by an X.509-SVID signs its first-contact proof and its registrations with.
    let svid_keys = composition.svid_client.as_ref().map(|client| {
        permguard_host::first_contact::SvidKeysOf(
            Arc::clone(client) as Arc<dyn permguard_host::first_contact::SvidKeys>
        )
    });
    if let Some(keys) = &svid_keys {
        server = server.with_extension(Arc::new(keys.clone()));
    }
    Ok((
        server,
        Exchange {
            svid_keys,
            followed,
            holdings,
            counted,
            peer_planes,
            in_process,
            nudged,
        },
    ))
}
