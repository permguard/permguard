// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API's listener as a [`Service`]: binds `admin.addr` over `admin.tls` and serves both
//! transports of the Operations API on it. It starts and stops with
//! the Host's other services and is listed by the lifecycle like them.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use tracing::info;

use permguard_core::tls::{ClientTrust, ShownCertificate};
use permguard_core::{BoxFuture, ServerContext, Service, ready};
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;
use permguard_runtime::drain::DrivenParts;
use permguard_transport::Surface;

use super::{COMPONENT, HostSurfaces, Served};

/// The Operations API's listener.
#[derive(Default)]
pub struct OperationsApiService {
    running: Mutex<Option<Surface>>,
    surfaces: HostSurfaces,
}

impl OperationsApiService {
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

    /// The address the listener is bound to, while it runs: what a test connects to when the
    /// configuration asked for an ephemeral port.
    pub fn bound(&self) -> Option<std::net::SocketAddr> {
        self.running
            .lock()
            .ok()
            .and_then(|running| running.as_ref().map(Surface::address))
    }
}

impl Service for OperationsApiService {
    fn name(&self) -> &'static str {
        COMPONENT
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // No address means the deployment did not ask for this listener: the Host is then
            // administered offline.
            let Some(configured) = context.config().admin_addr() else {
                info!(
                    event.name = "operations_api.disabled",
                    component = COMPONENT,
                    "no Operations API address is configured; the Host is administered offline"
                );
                return Ok(());
            };
            let Some(api) = context.host_handles::<HostApi>() else {
                bail!(
                    "`admin.addr` is {configured} and the composition built no Operations API: the \
                     listener has nothing to serve"
                );
            };
            // Validation refused a listener without TLS; this is the same decision, kept where
            // the socket is bound, so a composition that skipped validation cannot serve in the
            // clear.
            let Some(tls) = context.config().admin_tls() else {
                bail!(
                    "the Operations API at {configured} has no TLS material: nothing \
                     administrative travels in the clear"
                );
            };
            // Peer Hosts and the recovery principal prove their certificate's key on every
            // connection (`client_auth: credential`); only a loopback bind in development serves
            // plain TLS.
            if !tls.is_mutual() && !context.config().admin_plain_tls_allowed() {
                bail!(
                    "the Operations API at {configured} demands no client certificate and is not a \
                     loopback bind in development: set `admin.tls.client_auth: credential`"
                );
            }
            // Every closed route, as the contract states it, is asked only by a caller with
            // standing under it, before the route reads anything.
            let admission = Arc::clone(api.authorization());
            let surfaces = self.surfaces.of(context.config());
            let stated = crate::plane::admission::Stated::of_the_host(surfaces.contracts())?;
            let served = Served::new(
                api,
                context.config().error_detail(),
                permguard_host::blocking::store(
                    permguard_host::blocking::Store::OperationsApi,
                    context.config(),
                    context.metrics(),
                ),
            );
            let routes = super::routes(&served, context.host_handles::<MembershipsApi>());
            let surface = Surface::listener(
                COMPONENT,
                configured,
                crate::plane::admission::admitted(
                    surfaces.beside_operations(routes, &served, context)?,
                    "Operations API",
                    &stated,
                    admission,
                )?,
            )
            .tls(Some(&tls))
            // On plain TLS a client certificate is asked without being required, as the Authority
            // Plane's own listener asks it: the recovery principal `host grants bootstrap`
            // commits proves its certificate's key, and a credential binds its token by
            // `cnf.x5t#S256` (`req1-iam-community.md` Who can use
            // mTLS; Configuration and runtime state, Bootstrap and recovery).
            .client_trust(
                (!tls.is_mutual()).then(|| Arc::new(ShownCertificate) as Arc<dyn ClientTrust>),
            )
            // A listener asking a certificate serves nobody as anonymous but where the contract
            // opens a route: the public rings and the peer sessions, which prove their own caller.
            .readable_by_anyone(
                stated
                    .open_paths()
                    .iter()
                    .cloned()
                    .chain([super::peer::channel_path()])
                    .chain(surfaces.streaming().into_iter().map(str::to_owned)),
            )
            .limits(context.config().limits())
            .metrics(context.metrics().clone())
            .authenticator(context.authenticator())
            // A token for what a call is about: the Host, `…/host/<host_id>`, for its own
            // resources, or one of its spaces for that space's memberships and grants.
            .serving(context.identifiers())
            // Where callers reach it, what a DPoP proof's `htu` names: `admin.public_url`.
            .public_url(context.config().admin_public_url().map(str::to_owned))
            // The peer channel is one long-lived stream: bounded per frame, not in total.
            .streaming(
                [super::peer::channel_path()]
                    .into_iter()
                    .chain(surfaces.streaming().into_iter().map(str::to_owned)),
            )
            .start()
            .await
            .context("starting the Operations API")?;

            let bound = surface.address();
            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the Operations API's lock is poisoned"))? = Some(surface);

            info!(
                event.name = "operations_api.listening",
                component = COMPONENT,
                address = %bound,
                mutual_tls = tls.is_mutual(),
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
        context: &'a ServerContext<'a>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<permguard_core::Drained>> {
        use permguard_core::Drained;

        let surface = self
            .running
            .lock()
            .map(|mut running| running.take())
            .map_err(|_| anyhow!("the Operations API's lock is poisoned"));
        Box::pin(async move {
            let surfaces = match surface {
                Ok(surface) => {
                    crate::host::drain_surfaces(COMPONENT, surface.into_iter().collect(), deadline)
                        .await
                }
                Err(error) => Err(error),
            };
            // The evidence after the requests (WP-5.8): the producers ship to their required
            // subscriptions, and a stream left behind makes the drain incomplete.
            let shipped = match context.host_handles::<DrivenParts>() {
                Some(parts) => parts.drain(deadline).await,
                None => Ok(Drained::Complete),
            };
            if matches!(
                (&surfaces, &shipped),
                (Ok(Drained::Complete), Ok(Drained::Complete))
            ) && context.config().shutdown_recover_drain()
                && let Some(api) = context.host_handles::<HostApi>()
            {
                permguard_runtime::drain::print_receipt(&api)?;
            }
            // Neither hides what the other left.
            permguard_runtime::drain::together([surfaces, shipped])
        })
    }

    fn stop<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        let surface = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the Operations API's lock is poisoned"))),
        };

        Box::pin(async move {
            let Some(surface) = surface else {
                return Ok(());
            };

            let address = surface
                .stop(context.config().shutdown_timeout())
                .await
                .context("waiting for the Operations API to finish")?;

            info!(
                event.name = "operations_api.stopped_listening",
                component = COMPONENT,
                address = %address,
                "stopped listening"
            );

            Ok(())
        })
    }
}
