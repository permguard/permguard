// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host listener as a [`Service`]: binds `admin.addr` over `admin.tls` and serves both
//! transports of the Host API on it. It starts and stops with
//! the Host's other services and is listed by the lifecycle like them.

use std::sync::Mutex;

use anyhow::{Context, Result, anyhow, bail};
use tracing::info;

use permguard_core::tls::ClientTrust;
use permguard_core::{BoxFuture, ServerContext, Service, ready};
use permguard_host::api::HostApi;
use permguard_transport::Surface;

use super::COMPONENT;

/// The Host listener.
#[derive(Default)]
pub struct HostApiService {
    running: Mutex<Option<Surface>>,
}

impl HostApiService {
    /// Builds a listener that has not started yet.
    pub fn new() -> Self {
        Self::default()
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

/// What a TLS Operations API asks of a client certificate a caller shows: its key proved in the
/// handshake and its dates, checked before this; who it names is decided by the token bound to it,
/// or by the recovery principal's commitment, never by an authority.
struct ShownCertificate;

impl ClientTrust for ShownCertificate {
    fn verify(&self, chain: &[Vec<u8>], _now: u64) -> Result<(), String> {
        if chain.is_empty() {
            return Err("no certificate was shown".to_owned());
        }
        Ok(())
    }
}

impl Service for HostApiService {
    fn name(&self) -> &'static str {
        COMPONENT
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            // No address means the deployment did not ask for this listener: the Host is then
            // administered offline.
            let Some(configured) = context.config().admin_addr() else {
                info!(
                    event.name = "host_api.disabled",
                    component = COMPONENT,
                    "no Host listener address is configured; the Host is administered offline"
                );
                return Ok(());
            };
            let Some(api) = context.host_handles::<HostApi>() else {
                bail!(
                    "`admin.addr` is {configured} and the composition built no Host API: the \
                     listener has nothing to serve"
                );
            };
            // Validation refused a listener without TLS; this is the same decision, kept where
            // the socket is bound, so a composition that skipped validation cannot serve in the
            // clear.
            let Some(tls) = context.config().admin_tls() else {
                bail!(
                    "the Host listener at {configured} has no TLS material: nothing \
                     administrative travels in the clear"
                );
            };
            // Peer Hosts and the recovery principal prove their certificate's key on every
            // connection (`client_auth: attestation`); only a loopback bind in development serves
            // plain TLS.
            if !tls.is_mutual() && !context.config().admin_plain_tls_allowed() {
                bail!(
                    "the Host listener at {configured} demands no client certificate and is not a \
                     loopback bind in development: set `admin.tls.client_auth: attestation`"
                );
            }
            // Every closed route, as the contract states it, is asked only by a caller with
            // standing under it, before the route reads anything.
            let admission = api.authorization();
            let surface =
                Surface::listener(
                    COMPONENT,
                    configured,
                    crate::plane::admission::admitted(
                        super::routes(api, context.config().error_detail()),
                        "host",
                        admission,
                    ),
                )
                .tls(Some(&tls))
                // On plain TLS a client certificate is asked without being required, as the Authority
                // Plane's own listener asks it: the recovery principal `host grants bootstrap`
                // commits proves its certificate's key, an attestation binds its token by
                // `cnf.x5t#S256`, and an access key shows none (`req1-iam-community.md` Who can use
                // mTLS; Configuration and runtime state, Bootstrap and recovery).
                .client_trust((!tls.is_mutual()).then(|| {
                    std::sync::Arc::new(ShownCertificate) as std::sync::Arc<dyn ClientTrust>
                }))
                // A listener asking a certificate serves nobody as anonymous but where the contract
                // opens a route: the public rings and the peer sessions, which prove their own caller.
                .readable_by_anyone(
                    crate::plane::admission::open_paths_of("host")
                        .into_iter()
                        .chain([super::peer::channel_path()]),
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
                .streaming([super::peer::channel_path()])
                .start()
                .await
                .context("starting the Host listener")?;

            let bound = surface.address();
            *self
                .running
                .lock()
                .map_err(|_| anyhow!("the Host listener lock is poisoned"))? = Some(surface);

            info!(
                event.name = "host_api.listening",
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

        let surface = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the Host listener lock is poisoned"))),
        };
        Box::pin(async move {
            let surfaces =
                crate::host::drain_surfaces(COMPONENT, surface.into_iter().collect(), deadline)
                    .await?;
            // The evidence after the requests (WP-5.8): the producers ship to their required
            // subscriptions, and a stream left behind makes the drain incomplete.
            let shipped = match context.host_handles::<HostApi>() {
                Some(api) => crate::shipping::drain(&api, deadline).await?,
                None => Drained::Complete,
            };
            if (&surfaces, &shipped) == (&Drained::Complete, &Drained::Complete)
                && context.config().shutdown_recover_drain()
                && let Some(api) = context.host_handles::<HostApi>()
            {
                crate::shipping::print_receipt(&api)?;
            }
            Ok(match (surfaces, shipped) {
                (Drained::Complete, Drained::Complete) => Drained::Complete,
                (Drained::Incomplete(cut), Drained::Complete)
                | (Drained::Complete, Drained::Incomplete(cut)) => Drained::Incomplete(cut),
                (Drained::Incomplete(cut), Drained::Incomplete(unshipped)) => {
                    Drained::Incomplete(format!("{cut}; {unshipped}"))
                }
            })
        })
    }

    fn stop<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        let surface = match self.running.lock() {
            Ok(mut running) => running.take(),
            Err(_) => return ready(Err(anyhow!("the Host listener lock is poisoned"))),
        };

        Box::pin(async move {
            let Some(surface) = surface else {
                return Ok(());
            };

            let address = surface
                .stop(context.config().shutdown_timeout())
                .await
                .context("waiting for the Host listener to finish")?;

            info!(
                event.name = "host_api.stopped_listening",
                component = COMPONENT,
                address = %address,
                "stopped listening"
            );

            Ok(())
        })
    }
}
