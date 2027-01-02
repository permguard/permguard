// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Peer API listener as a [`Service`] (`req1-iam-community.md` APIs): binds `peer.addr` and
//! serves the PeerChannel, one listener for every space of the Host. The TLS handshake shows the
//! credential of the space the caller's server name names, each space's key signing through the
//! Host's custody when it holds it; a token's `aud` must name that space, or the request is refused
//! before any space reads it. It starts and stops with the Host's other services.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use tracing::info;

use permguard_core::{BoxFuture, ServerContext, Service, ready};
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;
use permguard_host::credential::{KeyAt, PeerApiSpaces, Source};
use permguard_transport::{Credentials, Served, ServedCredential, ServedKey, Surface};

use super::{HostSurfaces, PEER_COMPONENT};

/// The Peer API listener.
#[derive(Default)]
pub struct PeerApiService {
    running: Mutex<Option<Surface>>,
    surfaces: HostSurfaces,
}

impl PeerApiService {
    /// Builds a listener that has not started yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// A listener that serves what the Planes bring, `surfaces`, beside what the Host answers.
    pub fn with_surfaces(surfaces: HostSurfaces) -> Self {
        Self {
            surfaces,
            ..Self::default()
        }
    }

    /// The address the listener is bound to, while it runs.
    pub fn bound(&self) -> Option<std::net::SocketAddr> {
        self.running
            .lock()
            .ok()
            .and_then(|running| running.as_ref().map(Surface::address))
    }
}

/// The credentials the listener serves, one per space of `spaces`, a certificate or the X.509-SVID
/// the space's Workload API gives: refused when none is left.
pub fn served(spaces: &PeerApiSpaces) -> Result<Credentials> {
    let mut served = Vec::with_capacity(spaces.0.len());
    for space in &spaces.0 {
        let source = match &space.source {
            Source::Files {
                certificate,
                chain,
                key,
            } => Served::Files {
                certificate: certificate.clone(),
                chain: chain.clone(),
                key: match key {
                    KeyAt::File(path) => ServedKey::File(path.clone()),
                    KeyAt::Held(held) => ServedKey::Held(
                        permguard_peer_client::credentials::held_signing_key(held)
                            .map_err(anyhow::Error::msg)?,
                    ),
                },
            },
            Source::Svid { socket, id } => {
                // The reader this process shares for the space's socket and SPIFFE ID, with its
                // first-contact proofs and its outbound connections: renewed in the background, so
                // a handshake reads the SVID held and never waits on the agent.
                let api =
                    permguard_peer_client::workload_api::WorkloadApi::shared(socket, Some(id))
                        .map_err(anyhow::Error::msg)?;
                Served::Svid {
                    spiffe_id: id.clone(),
                    read: Arc::new(move || api.fetch().map(|(chain, key)| (chain, key.to_vec()))),
                }
            }
        };
        served.push(ServedCredential {
            identifier: space.identifier.clone(),
            source,
        });
    }
    Credentials::new(served).context(
        "the Peer API serves the Control, Audit and Inventory Planes of this Host, each by its \
         credential",
    )
}

impl Service for PeerApiService {
    fn name(&self) -> &'static str {
        PEER_COMPONENT
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // No address: no Peer API, as a Data Plane's Host, which opens every connection
            // itself, needs none.
            let Some(configured) = context.config().peer_addr() else {
                info!(
                    event.name = "peer_api.disabled",
                    component = PEER_COMPONENT,
                    "no Peer API address is configured; this Host opens its peer connections itself"
                );
                return Ok(());
            };
            let Some(api) = context.host_handles::<HostApi>() else {
                bail!(
                    "`peer.addr` is {configured} and the composition built no Peer API: it has nothing \
                     to serve"
                );
            };
            let spaces = context
                .extension::<PeerApiSpaces>()
                .unwrap_or_else(|| Arc::new(PeerApiSpaces::default()));
            let credentials = Arc::new(
                served(&spaces)
                    .with_context(|| format!("starting the Peer API at {configured}"))?,
            );
            let identifiers = credentials.identifiers();
            let admission = Arc::clone(api.authorization());
            let surfaces = self.surfaces.of(context.config());
            let peer_served = super::Served::new(
                api,
                context.config().error_detail(),
                permguard_host::blocking::store(
                    permguard_host::blocking::Store::PeerApi,
                    context.config(),
                    context.metrics(),
                ),
            )
            .on_the_peer_api();
            let routes = super::peer_routes(&peer_served, context.host_handles::<MembershipsApi>());
            let surface = Surface::listener(
                PEER_COMPONENT,
                configured,
                crate::plane::admission::admitted(
                    surfaces.beside_peer(routes, &peer_served, context)?,
                    "Peer API",
                    &crate::plane::admission::Stated::of_the_host(surfaces.contracts())?,
                    admission,
                )?,
            )
            .credentials(credentials)
            .limits(context.config().limits())
            .metrics(context.metrics().clone())
            .authenticator(context.authenticator())
            // Where peers reach it, what a DPoP proof's `htu` names: `peer.public_url`.
            .public_url(context.config().peer_public_url())
            // The peer channel is one long-lived stream: bounded per frame, not in total.
            .streaming(
                [super::peer::channel_path()]
                    .into_iter()
                    .chain(surfaces.streaming().into_iter().map(str::to_owned)),
            )
            .start()
            .await
            .context("starting the Peer API listener")?;

            let bound = surface.address();
            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the Peer API listener lock is poisoned"))? = Some(surface);

            info!(
                event.name = "peer_api.listening",
                component = PEER_COMPONENT,
                address = %bound,
                spaces = %identifiers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                "listening"
            );

            Ok(())
        })
    }

    fn stop_intake(&self, _context: &ServerContext<'_>) {
        if let Ok(running) = self.running.lock()
            && let Some(surface) = running.as_ref()
        {
            surface.stop_intake();
        }
    }

    fn drain<'a>(
        &'a self,
        _context: &'a ServerContext<'a>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<permguard_core::Drained>> {
        let surface = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the Peer API listener lock is poisoned"))),
        };
        Box::pin(crate::host::drain_surfaces(
            PEER_COMPONENT,
            surface.into_iter().collect(),
            deadline,
        ))
    }

    fn stop<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        let surface = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the Peer API listener lock is poisoned"))),
        };

        Box::pin(async move {
            let Some(surface) = surface else {
                return Ok(());
            };
            let address = surface
                .stop(context.config().shutdown_timeout())
                .await
                .context("waiting for the Peer API listener to finish")?;
            info!(
                event.name = "peer_api.stopped_listening",
                component = PEER_COMPONENT,
                address = %address,
                "stopped listening"
            );
            Ok(())
        })
    }
}
