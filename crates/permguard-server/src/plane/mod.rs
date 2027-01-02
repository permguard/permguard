// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Planes: an API bundle that can be hosted alone or beside others.
//!
//! A plane is a [`PlaneModule`] — HTTP routes, gRPC services, a name — that
//! the process mounts as a lifecycle [`Service`] on its own listeners.
//! [`PlaneServer`] is the bootstrap every shipped binary shares: one plane
//! for the standalone servers, several for the all-in-one, the same
//! composition either way.
//!
//! The parts around it, split by domain: [`settings`] (the setting keys and
//! the configuration-file sections that feed them), [`discovery`] (what the
//! well-known documents say about which planes are loaded), and
//! [`factories`] (what the composition root builds: rings, sinks).

#[cfg(all(feature = "cli", feature = "signals", feature = "authority-refresh"))]
use std::process::ExitCode;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use tracing::{info, warn};

use permguard_core::{
    BoxFuture, BuildSettings, Config, Metrics, PlaneContext, PlaneTask, ProductIdentity,
    ServerContext, Service, TlsSettings, ready,
};
use permguard_host::composition::HostPart;
use permguard_runtime::StreamReadsPart;
use permguard_std::audit::TracingAuditSink;
use permguard_std::keys::KeyService;
use permguard_std::metrics::Registry;
use permguard_std::storage::MemoryStorage;
use permguard_telemetry::TelemetryService;
use permguard_transport::Surface;

use crate::{App, DefaultServerHost};

pub mod admission;
pub mod discovery;
pub mod following;
/// The implementations a deployment's configuration names, built for it: `permguard-offline`'s.
pub use permguard_offline::factories;
pub mod health;
pub mod in_process;
pub mod listeners;
mod open;
pub mod revocations;
pub mod routes;
pub mod settings;

pub use discovery::{
    DiscoveredPlane, InterfaceLink, PlaneConfiguration, PlaneDescriptor, PlaneKeys, PlaneName,
    discovered_planes, plane_configuration, plane_discovery_routes, plane_http_base,
    plane_keys_route, server_configuration_document, streams_document, streams_route,
};
pub use factories::build_settings;
pub use open::{OpenRoute, OpenRoutes};
pub use permguard_core::planes::{PlaneAddress, PlaneAddresses, PlaneTls};
/// The caller a request acts as, which the surface decided before any route of a Plane runs: what
/// a Plane's handler authorizes with its registration's `Authorization` (HX-6).
pub use permguard_transport::ActorOf;
pub use routes::{GrpcServices, Routes};
pub use settings::*;

use crate::host_api::{HostSurface, HostSurfaces, OperationsApiService, PeerApiService};
use discovery::{plane_enabled, plane_required};
use factories::{audit_sink_for, key_manager_for, secret_store_for};

/// A plane API bundle that can be hosted alone or beside other planes.
///
/// It says which capabilities of a Host it brings, none as well as any:
///
/// ```
/// # use permguard_core::PlaneContext;
/// # use permguard_server::plane::{PlaneModule, Routes};
/// # struct Quiet;
/// impl PlaneModule for Quiet {
/// #   fn id(&self) -> &'static str { "quiet" }
/// #   fn component(&self) -> &'static str { "quiet-plane" }
/// #   fn description(&self) -> &'static str { "quiet plane" }
/// #   fn http_routes(&self, _: &PlaneContext<'_>) -> Routes { Routes::new() }
/// #   fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes { Routes::new() }
///     // Its id, its routes, and:
///     fn host_surfaces(&self) -> Vec<std::sync::Arc<dyn permguard_server::HostSurface>> {
///         Vec::new()
///     }
/// }
/// ```
///
/// One that says nothing does not compile, so none is ever brought for it unasked:
///
/// ```compile_fail
/// # use permguard_core::PlaneContext;
/// # use permguard_server::plane::{PlaneModule, Routes};
/// # struct Quiet;
/// impl PlaneModule for Quiet {
/// #   fn id(&self) -> &'static str { "quiet" }
/// #   fn component(&self) -> &'static str { "quiet-plane" }
/// #   fn description(&self) -> &'static str { "quiet plane" }
/// #   fn http_routes(&self, _: &PlaneContext<'_>) -> Routes { Routes::new() }
/// #   fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes { Routes::new() }
///     // Its id and its routes alone.
/// }
/// ```
pub trait PlaneModule: Send + Sync + 'static {
    /// Stable plane id used in runtime selection, for example `control`.
    fn id(&self) -> &'static str;

    /// Component name written in logs and metrics.
    fn component(&self) -> &'static str;

    /// Human-readable service name used in startup errors.
    fn description(&self) -> &'static str;

    /// The configuration-file section this plane reads its listeners from, and the keys it fills:
    /// `controlPlane` with [`PlaneSettingKeys::CONTROL`], say, or a section of its own with keys
    /// from [`plane_setting_keys!`](permguard_core::plane_setting_keys). `None`, the default,
    /// reads no section: its listeners read the addresses it was registered with.
    fn section(&self) -> Option<PlaneSection> {
        None
    }

    /// The settings its section gives, as the file wrote it: its listeners, their TLS and its
    /// credential under `keys`, read by the generic reader unless the section is a shape of its
    /// own, as the Platform Plane's is.
    fn section_settings(
        &self,
        value: &permguard_core::Value,
        keys: PlaneSettingKeys,
    ) -> Result<Vec<(String, String)>> {
        plane_settings(value, keys)
    }

    /// Applies what its section holds that a flat setting cannot: a list, a structure. Runs once
    /// the layers are resolved, with the section as the file wrote it; the default changes
    /// nothing.
    fn structured(&self, config: Config, section: &permguard_core::Value) -> Result<Config> {
        let _ = section;

        Ok(config)
    }

    /// Builds this plane's HTTP routes, from the plane's own view of the Host.
    fn http_routes(&self, context: &PlaneContext<'_>) -> Routes;

    /// Builds this plane's gRPC routes, from the plane's own view of the Host.
    fn grpc_routes(&self, context: &PlaneContext<'_>) -> Routes;

    /// The OpenAPI documents that state this plane's routes, beside the server's own: under each
    /// operation, `x-permguard-endpoint` names this plane, the credential the route takes, and the
    /// operation and the resource a token must hold to ask it ([`admission`]). A route no document
    /// states, and a document that leaves one of these out, stop the plane's start. None by
    /// default.
    fn contracts(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// The routes this plane answers in every phase, before it is ready too, beside its health,
    /// version and discovery: its public keys, and the gRPC service that says who it is. None by
    /// default.
    fn open_routes(&self) -> Vec<OpenRoute> {
        Vec::new()
    }

    /// Background work this plane runs beside its listeners.
    ///
    /// Most planes contribute none: they answer requests and that is all. A
    /// plane that keeps state current — a mirroring data plane, say — hands
    /// its loop over here, so it starts and stops with the process instead of
    /// inventing a lifecycle of its own.
    fn services(&self) -> Vec<Box<dyn PlaneTask>> {
        Vec::new()
    }

    /// The transport limits this plane's surfaces run under.
    ///
    /// The configured limits, unless a plane knows better. The hook exists
    /// because limits compose across layers, and the transport is the outer
    /// one: a body ceiling below what a plane's own protocol advertises turns
    /// the advertisement into a lie — the control plane negotiates NOTP
    /// batches of `notp.max_batch_bytes` and must therefore accept a request
    /// that large, whatever the generic default says.
    fn limits(&self, config: &permguard_core::Config) -> permguard_core::Limits {
        config.limits().clone()
    }

    /// What this plane declares to the Host before its state opens: the artifacts it signs, the
    /// public keys it reads, its audit schemas, secrets, streams, tasks and scope schemas. The Host
    /// answers the handles the declaration grants — read with `context.plane_handles::<Registration>`
    /// under this plane's id — and refuses a declaration that collides with another plane's. The
    /// default declares nothing.
    fn declaration(
        &self,
        config: &permguard_core::Config,
    ) -> permguard_host::composition::Declaration {
        let _ = config;

        permguard_host::composition::Declaration::new(self.id())
    }

    /// Opens what this plane keeps of its own, once for each space it runs in: after the Host opened
    /// its storage, its identity and its rings, and before any plane registers. Its routes and its
    /// background work read the state back, by its type, with `PlaneContext::state`. An error
    /// stops the start. The default opens nothing.
    fn open(
        &self,
        opening: &permguard_host::composition::Opening<'_>,
    ) -> Result<permguard_host::composition::Opened> {
        let _ = opening;

        Ok(permguard_host::composition::Opened::default())
    }

    /// The content-addressed trees this plane keeps on the volume, for deep verification: each
    /// path relative to the volume root, with the check that says whether a file holds what its
    /// name says. `volume verify` checks every one. A plane that keeps none declares none.
    fn verified_trees(&self) -> Vec<crate::VerifiedTree> {
        Vec::new()
    }

    /// How a copy of one of the streams this plane carries is checked offline: what `streams
    /// verify` runs over a directory of one. A plane that carries none, the default, gives none,
    /// and a build none of whose planes gives one has no such command.
    fn stream_verifier(&self) -> Option<Box<dyn permguard_host::streams::StreamVerifier>> {
        None
    }

    /// The paths where `Authorization` is answered by the route, not read as a bearer token: a
    /// token endpoint, which the boundary hands it to unread and which refuses a client secret
    /// itself, `invalid_client`. The default names none.
    fn client_authentication_paths(&self) -> Vec<String> {
        Vec::new()
    }

    /// The paths where the token a caller presents is this plane's own to verify, not the
    /// Authority Plane's: a security token service's API, answering the tokens it issued. The
    /// boundary hands `Authorization` and `DPoP` to the route unread, and the route verifies them
    /// and refuses what it cannot verify. A path, or a prefix ending in `/`. The default names
    /// none.
    fn own_token_paths(&self) -> Vec<String> {
        Vec::new()
    }

    /// Paths whose documents anybody may read: served to a caller with neither a certificate nor
    /// a token on a listener that asks for a certificate without requiring one, which refuses
    /// such a caller elsewhere (BUG-0487). A path, or a prefix ending in `/`. None by default.
    fn open_paths(&self) -> Vec<String> {
        Vec::new()
    }

    /// What this plane's TLS listeners verify a presented client certificate against, asking for
    /// one without requiring it (`req1-iam-community.md` Who can use mTLS): the Authority Plane's
    /// Identity Sources, which it rebuilds and swaps on each change. `None`, the default,
    /// asks for no certificate beyond what `client_auth` says.
    fn client_trust(
        &self,
        context: &PlaneContext<'_>,
    ) -> Option<Arc<dyn permguard_core::tls::ClientTrust>> {
        let _ = context;

        None
    }

    /// What this plane brings to the Host beside its own state, when the configuration runs it: the
    /// capabilities that answer the operations the Host alone does not, each a part of the Host and
    /// the routes that ask it ([`HostSurface`]). A part several planes bring is the same instance of
    /// each, and the Host runs it and serves it once: two different ones of a name refuse the start.
    ///
    /// A surface is trusted as the Host is: whoever composes the binary chooses it with the Plane,
    /// which reaches what the surface it brings is handed.
    fn host_surfaces(&self) -> Vec<Arc<dyn HostSurface>>;

    /// A new module of this plane's kind, for another space of it: a Host runs several Planes of a
    /// kind whose module gives one, each in its own space, its section in the configuration a list
    /// with one entry per space (`req1-iam-community.md` Host, several Planes of one kind). `None`,
    /// the default: the kind runs once per Host, its section one mapping.
    fn another(&self) -> Option<Box<dyn PlaneModule>> {
        None
    }

    /// Whether this plane, though selected, has nothing to serve under `config`: it is then not
    /// declared to the Host, and runs no check and no service. The default is never dormant.
    fn dormant(&self, config: &permguard_core::Config) -> bool {
        let _ = config;

        false
    }

    /// What this plane requires of a configuration before the process starts.
    ///
    /// The hook exists because a plane's own requirements are the plane's, and the server has no
    /// way to know them: whether an event producer has been named, whether a retention floor
    /// covers the runtimes a build carries. Checked at startup rather than at the first request,
    /// because both are configuration mistakes, and a configuration mistake should stop a process
    /// rather than start one that refuses every request for a reason nobody is watching for.
    ///
    /// The default requires nothing.
    fn startup_check(&self, config: &permguard_core::Config) -> anyhow::Result<()> {
        let _ = config;

        Ok(())
    }
}

/// The listeners a plane's addresses resolve to: the server's question about addresses the core
/// declares.
pub(crate) trait ListenerEndpoints {
    /// The listeners these addresses resolve to under `config`: none, one serving HTTP and gRPC on
    /// a shared address, or one per protocol. `description` names the plane in a refusal.
    fn endpoints(&self, config: &Config, description: &str) -> Result<Vec<listeners::Endpoint>>;
}

impl ListenerEndpoints for PlaneAddresses {
    /// The listeners these addresses resolve to under `config`: none, one serving HTTP and gRPC on
    /// a shared address, or one per protocol. `description` names the plane in a refusal.
    fn endpoints(&self, config: &Config, description: &str) -> Result<Vec<listeners::Endpoint>> {
        // Both protocols' TLS is read whether or not its address is bound, as the start always
        // did: a malformed setting stops the start even on an endpoint left off.
        let http_tls = (
            self.http_tls().resolve(config)?,
            self.http_tls().terminated_upstream(config)?,
        );
        let grpc_tls = (
            self.grpc_tls().resolve(config)?,
            self.grpc_tls().terminated_upstream(config)?,
        );
        let endpoint =
            |addr: String, protocol, policy: &(Option<TlsSettings>, bool)| listeners::Endpoint {
                addr,
                protocol,
                tls: policy.0.clone(),
                terminated_upstream: policy.1,
            };
        let http = self.http().resolve(config)?;
        let grpc = self.grpc().resolve(config)?;
        Ok(match (http, grpc) {
            (None, None) => Vec::new(),
            (Some(addr), Some(grpc)) if addr == grpc => {
                if http_tls != grpc_tls {
                    anyhow::bail!(
                        "{description} HTTP and gRPC share `{addr}` but declare different TLS \
                         policies: use the same TLS policy or split the HTTP and gRPC addresses"
                    );
                }
                vec![endpoint(addr, listeners::SHARED, &http_tls)]
            }
            (Some(addr), Some(grpc)) => vec![
                endpoint(addr, listeners::HTTP, &http_tls),
                endpoint(grpc, listeners::GRPC, &grpc_tls),
            ],
            (Some(addr), None) => vec![endpoint(addr, listeners::HTTP, &http_tls)],
            (None, Some(addr)) => vec![endpoint(addr, listeners::GRPC, &grpc_tls)],
        })
    }
}

/// A plane mounted as a lifecycle service.
pub struct PlaneService {
    /// Shared rather than owned, so the composition can also register the plane's startup check
    /// without holding the module twice. One module, asked two questions at two moments.
    module: std::sync::Arc<dyn PlaneModule>,
    addresses: PlaneAddresses,
    running: Mutex<Vec<Surface>>,
    /// The Planes of this kind beyond the first, when the Host runs several, each a module of its
    /// own and its background work, under the key of its space.
    others: Mutex<Vec<Other>>,
}

/// How long each task of a Plane that failed to start has to stop: the rest of the start, or of its
/// release, goes on whatever it answers.
const FAILED_TASK_STOP: Duration = Duration::from_secs(10);

/// A Plane of a kind the Host runs beside the first: its key and its background work.
struct Other {
    key: &'static str,
    tasks: Vec<Box<dyn PlaneTask>>,
}

impl PlaneService {
    /// Hosts `module` at `addresses`.
    pub fn new(module: Box<dyn PlaneModule>, addresses: PlaneAddresses) -> Self {
        Self {
            module: std::sync::Arc::from(module),
            addresses,
            running: Mutex::new(Vec::new()),
            others: Mutex::new(Vec::new()),
        }
    }

    /// The module this plane hosts, for the composition's own checks.
    pub fn module(&self) -> std::sync::Arc<dyn PlaneModule> {
        std::sync::Arc::clone(&self.module)
    }

    /// What the Host knows of this plane before it serves it: its id, the name its documents and
    /// logs use, where its listeners read their addresses from, and the settings its section
    /// states its credential under.
    pub fn descriptor(&self) -> PlaneDescriptor {
        let descriptor = PlaneDescriptor::new(
            PlaneName::new(self.module.id(), self.module.component()),
            self.addresses,
        );
        match self.module.section() {
            Some(section) => descriptor.with_credential(section.keys.credential()),
            None => descriptor,
        }
    }
}

impl Service for PlaneService {
    fn name(&self) -> &'static str {
        self.module.component()
    }

    fn plane(&self) -> Option<&'static str> {
        Some(self.module.id())
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if !plane_enabled(context.config(), self.module.id()) {
                info!(
                    event.name = "plane.disabled",
                    component = self.module.component(),
                    plane = self.module.id(),
                    "plane is not selected by runtime configuration"
                );

                return Ok(());
            }

            let started = self.start_instances(context).await;
            if started.is_err() {
                // The Host stops what started, and this did not: what it had brought up ends here,
                // its listeners at once, since nothing they took was ready to be served.
                if let Err(error) = self
                    .take_down(context, Duration::ZERO, FAILED_TASK_STOP)
                    .await
                {
                    warn!(
                        event.name = "plane.withdraw_failed",
                        component = self.module.component(),
                        plane = self.module.id(),
                        error = %format!("{error:#}"),
                        "what a plane that failed to start had brought up did not end cleanly"
                    );
                }
            }

            started
        })
    }

    fn stop_intake(&self, _context: &ServerContext<'_>) {
        if let Ok(running) = self.running.lock() {
            for surface in running.iter() {
                surface.stop_intake();
            }
        }
    }

    fn drain<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<permguard_core::Drained>> {
        let surfaces = match self.running.lock() {
            Ok(mut running) => std::mem::take(&mut *running),
            Err(_) => {
                return ready(Err(anyhow!(
                    "the {} surface lock is poisoned",
                    self.module.description()
                )));
            }
        };

        let others = match self.others.lock() {
            Ok(mut others) => std::mem::take(&mut *others),
            Err(_) => {
                return ready(Err(anyhow!(
                    "the {} instances lock is poisoned",
                    self.module.description()
                )));
            }
        };

        Box::pin(async move {
            let mut drained =
                crate::host::drain_surfaces(self.module.component(), surfaces, deadline).await?;
            // The background work of the Planes beside the first, once their listeners drained,
            // kept for their stop.
            for other in &others {
                let plane_context = PlaneContext::new(context, other.key);
                for task in &other.tasks {
                    if let permguard_core::Drained::Incomplete(why) =
                        task.drain(&plane_context, deadline).await?
                    {
                        drained = permguard_core::Drained::Incomplete(why);
                    }
                }
            }
            if let Ok(mut held) = self.others.lock() {
                *held = others;
            }
            Ok(drained)
        })
    }

    fn stop<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        // The Host bounds the whole of it by what is left of the same budget.
        let grace = context.config().shutdown_timeout();
        Box::pin(self.take_down(context, grace, grace))
    }
}

impl PlaneService {
    /// Starts every Plane of the kind: one, under its id, unless the Host runs several, each in its
    /// space under its own key (`req1-iam-community.md` Host, several Planes of one kind).
    async fn start_instances(&self, context: &ServerContext<'_>) -> Result<()> {
        let instances = context.plane_instances(self.module.id());
        if instances.is_empty() {
            return self
                .start_instance(context, self.module.id(), &self.module)
                .await;
        }
        for (at, instance) in instances.iter().enumerate() {
            if at == 0 {
                self.start_instance(context, instance.key, &self.module)
                    .await?;
                continue;
            }
            let module: std::sync::Arc<dyn PlaneModule> =
                std::sync::Arc::from(self.module.another().ok_or_else(|| {
                    anyhow!(
                        "the {} runs once per Host: its section is one mapping",
                        self.module.description()
                    )
                })?);
            // Its background work first, as the first Plane's: it starts before the
            // listeners it feeds, and stops after them.
            let plane_context = PlaneContext::new(context, instance.key);
            let mut tasks = Vec::new();
            let mut refused = Ok(());
            for task in module.services() {
                refused = task.start(&plane_context).await;
                if refused.is_err() {
                    break;
                }
                tasks.push(task);
            }
            self.others
                .lock()
                .map_err(|_| {
                    anyhow!(
                        "the {} instances lock is poisoned",
                        self.module.description()
                    )
                })?
                .push(Other {
                    key: instance.key,
                    tasks,
                });
            refused?;
            self.start_instance(context, instance.key, &module).await?;
        }

        Ok(())
    }

    /// Ends the listeners, each within `grace`, then the background work of the Planes beside the
    /// first, each task within `each`. One that does not end keeps none of the others from ending:
    /// the answer names every one.
    async fn take_down(
        &self,
        context: &ServerContext<'_>,
        grace: Duration,
        each: Duration,
    ) -> Result<()> {
        let poisoned =
            |what: &str| anyhow!("the {} {what} lock is poisoned", self.module.description());
        let surfaces = std::mem::take(&mut *self.running.lock().map_err(|_| poisoned("surface"))?);
        let others = std::mem::take(&mut *self.others.lock().map_err(|_| poisoned("instances"))?);

        let mut left = Vec::new();
        for surface in surfaces {
            match surface.stop(grace).await {
                Ok(address) => info!(
                    event.name = "plane.stopped_listening",
                    component = self.module.component(),
                    plane = self.module.id(),
                    address = %address,
                    "stopped listening"
                ),
                Err(error) => left.push(format!(
                    "waiting for the {} surface to finish: {error:#}",
                    self.module.description()
                )),
            }
        }
        for other in others {
            let plane_context = PlaneContext::new(context, other.key);
            for task in &other.tasks {
                match tokio::time::timeout(each, task.stop(&plane_context)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        left.push(format!(
                            "stopping {} of {}: {error:#}",
                            task.name(),
                            other.key
                        ));
                    }
                    Err(_) => left.push(format!(
                        "stopping {} of {}: it did not finish within {}s",
                        task.name(),
                        other.key,
                        each.as_secs()
                    )),
                }
            }
        }
        if !left.is_empty() {
            bail!("{}", left.join("; "));
        }

        Ok(())
    }

    /// Binds the listeners of the Plane `module` serves under `key`, from that Plane's own
    /// configuration, and settles its phase once they are up.
    async fn start_instance(
        &self,
        context: &ServerContext<'_>,
        key: &'static str,
        module: &std::sync::Arc<dyn PlaneModule>,
    ) -> Result<()> {
        let plane_context = PlaneContext::new(context, key);
        let config = plane_context.config();
        let endpoints = self.addresses.endpoints(config, module.description())?;
        match endpoints.as_slice() {
            [] => {
                info!(
                    event.name = "plane.disabled",
                    component = module.component(),
                    plane = key,
                    "no plane address is configured"
                );
                // Still watched: its background work runs, and its phase is what discovery
                // and readiness report.
            }
            [http, grpc] => {
                // One plane, one role port is the documented shape; two addresses is a
                // deliberate override and stays one, but it should never be an accident a
                // deployment discovers from a firewall rule.
                warn!(
                    event.name = "plane.split_ports",
                    component = module.component(),
                    plane = key,
                    http = %http.addr,
                    grpc = %grpc.addr,
                    "this plane splits HTTP and gRPC across two addresses; the canonical \
                     shape is one role port serving both"
                );
            }
            _ => {}
        }
        // Every closed route of the plane, as its contract states it, is asked only by a
        // caller with standing under it, before the route reads anything: the Host's
        // authorization decides, a closed one for a plane the Host did not register.
        let admission: Arc<dyn permguard_core::authz::Admission> = plane_context
            .handles::<permguard_host::composition::Registration>()
            .map_or_else(
                || Arc::new(permguard_host::composition::Authorization::closed()),
                |registration| registration.authorization(),
            );
        let stated = admission::Stated::of(module.as_ref())?;
        let surfaces = endpoints
            .into_iter()
            .map(|endpoint| {
                let routes = match endpoint.protocol {
                    listeners::SHARED => shared_port(
                        module.http_routes(&plane_context),
                        module.grpc_routes(&plane_context),
                    ),
                    listeners::HTTP => module.http_routes(&plane_context),
                    _ => module.grpc_routes(&plane_context),
                };
                let router = admission::admitted(
                    routes,
                    module.description(),
                    &stated,
                    Arc::clone(&admission),
                )?;
                Ok((
                    endpoint.addr,
                    endpoint.protocol,
                    router,
                    endpoint.tls,
                    endpoint.terminated_upstream,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        // Initialize: the listeners bind, and until the plane is Ready every domain route
        // they serve refuses with the phase. A plane still waiting for a requirement stays in
        // Load, listed as such, and refuses the same way.
        let lifecycle = context.health().lifecycle().clone();
        lifecycle.initialize(key);
        for (configured, protocol, router, tls, terminated_upstream) in surfaces {
            let router = gated(router, lifecycle.clone(), key, stated.always().clone());
            let surface = self
                .start_surface(
                    context,
                    &plane_context,
                    module,
                    configured,
                    protocol,
                    router,
                    tls,
                    terminated_upstream,
                )
                .await?;
            self.running
                .lock()
                .map_err(|_| anyhow!("the {} surface lock is poisoned", module.description()))?
                .push(surface);
        }

        // The plane's start is complete: Ready now, or as soon as its services report the last
        // requirement satisfied. Its services started before this, so what they wait for is
        // already recorded.
        lifecycle.settle(key);

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_surface(
        &self,
        server: &ServerContext<'_>,
        context: &PlaneContext<'_>,
        module: &std::sync::Arc<dyn PlaneModule>,
        configured: String,
        protocol: &'static str,
        router: Router,
        secured: Option<TlsSettings>,
        terminated_upstream: bool,
    ) -> Result<Surface> {
        let config = context.config();
        // What a presented client certificate is verified against, on a listener that asks for one
        // without requiring it: the Authority Plane's own.
        let client_trust = module.client_trust(context);
        // A listener whose key the Host's custody holds signs through it: the key of the Plane's
        // own credential, which the Host opened at start (D-961).
        let held_key = secured
            .as_ref()
            .and_then(TlsSettings::held_key)
            .map(|reference| held_listener_key(context, secured.as_ref(), reference))
            .transpose()
            .with_context(|| format!("the {} listener's key", module.description()))?;
        if let Some(settings) = &secured {
            settings
                .validate()
                .with_context(|| format!("validating TLS for {protocol}"))?;
        }
        // Where callers reach this listener, what a DPoP proof's `htu` names: its own
        // `public_url`, the HTTP one for a port both protocols share.
        let public_url = match protocol {
            listeners::GRPC => self.addresses.grpc_public_url_setting(),
            _ => self.addresses.http_public_url_setting(),
        }
        .and_then(|setting| config.setting(setting))
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(|url| url.trim_end_matches('/').to_owned());

        let surface = Surface::listener(module.component(), configured.as_str(), router)
            .tls(secured.as_ref())
            .held_key(held_key)
            .limits(module.limits(config))
            .metrics(server.metrics().clone())
            .authenticator(server.authenticator())
            // A token for this Plane alone: its `aud` the identifier of the Plane's credential.
            .serving(context.identifier().cloned().into_iter().collect())
            .public_url(public_url)
            .client_authentication(module.client_authentication_paths())
            .own_tokens(module.own_token_paths())
            .readable_by_anyone(module.open_paths())
            .client_trust(client_trust)
            // A TLS terminator declared for this listener, in its own block, or for every one
            // (BUG-0322): the bearer rule reads the declaration the start check accepted.
            .upstream_tls(terminated_upstream || config.public_tls_terminated_upstream())
            // The client a proxy of the deployment names, in place of the proxy (Iteration 06,
            // D12): every Plane listener reads the one list.
            .trusted_proxies(config.public_trusted_proxies().clone())
            .start()
            .await
            .with_context(|| format!("starting the {} surface", module.description()))?;

        let bound = surface.address();

        info!(
            event.name = "plane.listening",
            component = module.component(),
            plane = context.plane(),
            protocol,
            address = %bound,
            tls = secured.is_some(),
            mtls = secured.as_ref().is_some_and(TlsSettings::is_mutual),
            "listening"
        );

        // Beside the line that says where it listens, because that is where an operator looks and
        // because the two addresses are only confusing together. A plane that binds every
        // interface and was told nothing to advertise publishes discovery links naming `0.0.0.0`,
        // which nothing can dial — and the symptom afterwards is a client that cannot connect,
        // with no error anywhere near this process.
        //
        // Warned rather than refused: a process reachable at the address it binds is the normal
        // local case. Said *here* rather than in a startup check, because those run while the
        // configuration is still being assembled — before the log subscriber exists, so nobody
        // hears them.
        if protocol.contains("http")
            && let Some(plane) = config.plane(module.id())
            && let Some(published) = discovery::plane_http_base(config, plane.id())
            && published
                .split_once("://")
                .is_some_and(|(_, rest)| discovery::is_wildcard_address(rest))
        {
            tracing::warn!(
                event.name = "plane.unroutable_advertisement",
                component = module.component(),
                plane = context.plane(),
                published = published.as_str(),
                "this plane publishes an address nothing can dial: it binds every interface and \
                 was told none to advertise, so every client that follows a discovery link goes \
                 nowhere. Set `public.http.public_url` to where clients actually reach it"
            );
        }

        Ok(surface)
    }
}

/// Shared bootstrap for single-plane and all-in-one binaries.
pub struct PlaneServer {
    identity: ProductIdentity,
    build_settings: BuildSettings,
    planes: Vec<PlaneService>,
    shared_backend: Option<SharedBackend>,
}

/// What opens the stores of the `postgresql-s3` backend, as a binary selects it.
type SharedBackend = Box<
    dyn Fn(
            &Config,
            Option<&dyn permguard_core::secrets::SecretStore>,
        ) -> anyhow::Result<permguard_host::backend::Shared>
        + Send
        + Sync,
>;

impl PlaneServer {
    /// Starts a server with no planes registered yet.
    pub fn new(identity: ProductIdentity, build_settings: BuildSettings) -> Self {
        Self {
            identity,
            build_settings,
            planes: Vec::new(),
            shared_backend: None,
        }
    }

    /// Serves the `postgresql-s3` backend through `open`, the adapter a binary selects
    /// (iteration 03, WP-28.1); without one the process serves from files alone.
    pub fn with_shared_backend<F>(mut self, open: F) -> Self
    where
        F: Fn(
                &Config,
                Option<&dyn permguard_core::secrets::SecretStore>,
            ) -> anyhow::Result<permguard_host::backend::Shared>
            + Send
            + Sync
            + 'static,
    {
        self.shared_backend = Some(Box::new(open));
        self
    }

    /// Adds a plane to the process.
    pub fn with_plane(mut self, module: Box<dyn PlaneModule>, addresses: PlaneAddresses) -> Self {
        self.planes.push(PlaneService::new(module, addresses));
        self
    }

    /// Runs the composed process, as a Permguard binary does: the command line parsed, the
    /// process's signals answered, the Authority Plane's client composed.
    #[cfg(all(feature = "cli", feature = "signals", feature = "authority-refresh"))]
    pub async fn run(self) -> ExitCode {
        self.compose()
            .with_process_signals()
            .with_authority_client()
            .run()
            .await
    }

    /// [`PlaneServer::run`] on a runtime of its own, built once the configuration is read and sized
    /// from it ([`crate::App::run_on_own_runtime`]): what a Permguard binary's entry point calls,
    /// before any runtime exists.
    #[cfg(all(feature = "cli", feature = "signals", feature = "authority-refresh"))]
    pub fn run_on_own_runtime(self) -> ExitCode {
        self.compose()
            .with_process_signals()
            .with_authority_client()
            .run_on_own_runtime()
    }

    /// Composes the server these Planes are served by, and returns it: the kit, with every
    /// registered Plane's declaration, checks, background services and listeners, the Host
    /// listener and the default implementations a configuration names. It owns no process: the
    /// program that holds it adds what it selected and serves it, with
    /// [`App::serve_until`] or its own command line.
    pub fn compose(self) -> App {
        let binary_name = self.identity.binary_name();
        let version = self.build_settings.version();

        let app = App::kit(
            self.identity,
            self.build_settings,
            Box::new(DefaultServerHost::new()),
            Box::new(MemoryStorage::new()),
            Box::new(TracingAuditSink::new(binary_name, version)),
        )
        .with_metrics(Metrics::new(Arc::new(Registry::new())))
        .with_provisioner(permguard_std::provision::prepare)
        .with_host_credential_provisioner(permguard_std::provision::prepare_host_credential)
        .with_secrets_factory(secret_store_for);
        let app = match self.shared_backend {
            Some(open) => app.with_shared_backend(open),
            None => app,
        };
        // The planes discovery publishes and a plane id is looked up in: the ones registered here.
        let app = app.with_planes(self.planes.iter().map(PlaneService::descriptor));
        // What the offline commands read on a stopped volume: a ring's journal for
        // `keys export --directory` (WP-3.4), the Host's trails, their checkpoints and anchors for
        // `audit verify --directory` (WP-3.7), the Planes' content-addressed trees for
        // `volume verify`, and their streams' own checks for `streams verify`.
        #[cfg(feature = "cli")]
        let app = app
            .with_keys_exporter(|directory| {
                permguard_host::keys::ring::export(directory).map_err(anyhow::Error::from)
            })
            .with_audit_verifier(crate::checkpoints::verify)
            .with_verified_trees(
                self.planes
                    .iter()
                    .flat_map(|plane| plane.module().verified_trees())
                    .collect(),
            )
            .with_stream_verifiers(
                self.planes
                    .iter()
                    .filter_map(|plane| plane.module().stream_verifier())
                    .collect(),
            );
        // What the Planes bring to the whole Host: a part it runs, and its routes on the Host's two
        // APIs.
        let mut surfaces = HostSurfaces::default();
        for plane in &self.planes {
            for surface in plane.module.host_surfaces() {
                surfaces.bring(plane.module.id(), surface);
            }
        }
        let mut app = app
            .with_audit_factory(move |config| audit_sink_for(binary_name, config))
            .with_keys_factory(key_manager_for)
            .with_reload_handler(|| {
                permguard_transport::reload_all();
            })
            .with_declared_settings(declared_settings_for(&self.planes))
            .with_section_settings("runtime", runtime_settings)
            .with_service(Box::new(
                TelemetryService::new()
                    .with_configuration(server_configuration_document)
                    .with_keys_location(discovery::host_keys_location),
            ))
            .with_service(Box::new(KeyService::new()))
            // The Operations API (WP-2.5): the `admin` section, serving `/host/v1` over REST and
            // gRPC when `admin.addr` is set, and nothing otherwise.
            .with_service(Box::new(OperationsApiService::with_surfaces(
                surfaces.clone(),
            )))
            .with_service(Box::new(PeerApiService::with_surfaces(surfaces.clone())));

        // A Plane of another product takes an id of its own: Permguard's Plane ids are Permguard's,
        // and the runtime treats a Plane under one as that Plane, a space with its credential
        // (Trust: federated or unfederated). Refused before anything binds.
        let borrowed: Vec<String> = self
            .planes
            .iter()
            .filter_map(|plane| {
                let module = plane.module();
                borrowed_plane_id(module.id(), module.component())
            })
            .collect();
        app = app.with_startup_check(move |_| match borrowed.as_slice() {
            [] => Ok(()),
            refusals => anyhow::bail!("{}", refusals.join("; ")),
        });

        // Each plane's own section: its listeners and TLS as settings, and what only a structure
        // can say — the data plane's `mirrors` lists, say — attached once the layers are
        // resolved, its shape checked while somebody is watching.
        for (section, module) in sections_of(&self.planes) {
            let reader = Arc::clone(&module);
            // A kind whose module gives another for another space takes a list, one entry per
            // space, each read into a configuration of its own (`req1-iam-community.md` Host,
            // several Planes of one kind); any other kind's section is one mapping.
            if module.another().is_some() {
                app = app.with_instanced_section(section.name, module.id());
            }
            app = app
                .with_section_settings(section.name, move |value| {
                    if value.is_sequence() {
                        anyhow::bail!(
                            "`{}` is one mapping: a Host runs one {} in this release",
                            section.name,
                            reader.description()
                        );
                    }
                    reader.section_settings(value, section.keys)
                })
                .with_structured_section(section.name, move |config, value| {
                    module.structured(config, value)
                })
                // The plane's own credential and the Authority Plane's egress rules, as every
                // layer states them, refused before anything binds (target).
                .with_startup_check(move |config| {
                    settings::check_plane_settings(config, section.keys)
                });
        }

        // Each selected plane declares itself to the Host before any service starts.
        for (plane, surface) in surfaces.iter() {
            app = app.with_plane_part(plane, surface.part());
        }
        for plane in &self.planes {
            let module = plane.module();
            app = app.with_plane_declaration(move |config| {
                (plane_enabled(config, module.id()) && !module.dormant(config)).then(|| {
                    (
                        module.id(),
                        plane_required(config, module.id()),
                        module.declaration(config),
                    )
                })
            });
            let module = plane.module();
            app = app.with_plane_open(module.id(), Arc::new(move |opening| module.open(opening)));
        }

        // Every stream every selected plane declares, registered once — a validation pass, by
        // design: the registry lives for this check and is dropped with it, because nothing at
        // runtime consumes it yet. Discovery serves the descriptors directly (`/streams/v1` on
        // each plane), and a long-lived registry arrives with the stream runtime itself. What
        // this pass buys today is that the first directory collision is a refusal here, at
        // startup, rather than a runtime surprise on a volume.
        let modules: Vec<std::sync::Arc<dyn PlaneModule>> =
            self.planes.iter().map(PlaneService::module).collect();
        app = app.with_startup_check(move |config| {
            permguard_runtime::planes::register_streams(
                modules
                    .iter()
                    .filter(|module| plane_enabled(config, module.id()))
                    .map(|module| permguard_runtime::planes::DeclaredStreams {
                        description: module.description(),
                        streams: module.declaration(config).streams().to_vec(),
                    })
                    .collect(),
            )
        });

        // Every Plane public listener against its class, before anything binds (WP-2.11): the
        // planes as this server registered them, whatever addresses they were given.
        let registered: Vec<(&'static str, PlaneAddresses)> = self
            .planes
            .iter()
            .map(|plane| (plane.module.id(), plane.addresses))
            .collect();
        app = app.with_startup_check(move |config| listeners::check(config, &registered));

        for plane in self.planes {
            // What this plane requires of the configuration, before anything binds — but only
            // when the runtime actually selects the plane. A process told to host `control`
            // alone must not be stopped by the data plane's requirements, and must not run the
            // data plane's background work either: `runtime.planes` selects the plane whole,
            // checks and services included, not merely its listeners.
            let module = plane.module();
            app = app.with_startup_check(move |config| {
                if !plane_enabled(config, module.id()) || module.dormant(config) {
                    return Ok(());
                }

                module.startup_check(config)
            });
            // The plane's own background work first: it starts before the
            // listeners it feeds, and stops after them.
            for service in plane.module.services() {
                app = app.with_service(Box::new(SelectedService {
                    plane: plane.module.id(),
                    inner: service,
                }));
            }
            app = app.with_service(Box::new(plane));
        }

        app
    }
}

/// The reads of the streams of a Host, as a server brings them: the same ones at every call, so the
/// Planes of a Host that bring them bring one part. The kit answers their routes itself.
pub fn stream_reads() -> Arc<dyn HostSurface> {
    static PART: LazyLock<Arc<dyn HostPart>> = LazyLock::new(|| Arc::new(StreamReadsPart));
    struct StreamReads;

    impl HostSurface for StreamReads {
        fn part(&self) -> Arc<dyn HostPart> {
            Arc::clone(&PART)
        }
    }

    Arc::new(StreamReads)
}

/// A plane's background service, started only when the runtime selects its plane.
///
/// The listeners already honour `runtime.planes`; this makes the plane's services honour the same
/// selection, so a disabled plane contributes nothing at all — no checks, no listeners, no loops.
struct SelectedService {
    plane: &'static str,
    inner: Box<dyn PlaneTask>,
}

impl Service for SelectedService {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn plane(&self) -> Option<&'static str> {
        Some(self.plane)
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        let lifecycle = context.health().lifecycle();
        if !plane_enabled(context.config(), self.plane) {
            // Listed as what it is: a task that has nothing to do here, not one that runs.
            lifecycle.service(
                self.name(),
                permguard_core::lifecycle::ServiceState::Disabled,
                None,
                None,
                Some(format!(
                    "the {} plane is not selected by the runtime configuration",
                    self.plane
                )),
            );
            return Box::pin(std::future::ready(Ok(())));
        }

        // The plane's view of the Host, built here and nowhere a plane can reach (P1): the first
        // Plane of its kind, whose module this work is.
        Box::pin(async move {
            let plane_context = PlaneContext::new(context, self.key(context));
            self.inner.start(&plane_context).await?;
            // A task that reported its own state keeps it; the rest are running once started.
            if lifecycle.component(self.name()).is_none() {
                lifecycle.service(
                    self.name(),
                    permguard_core::lifecycle::ServiceState::Running,
                    None,
                    None,
                    None,
                );
            }

            Ok(())
        })
    }

    fn drain<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        deadline: std::time::Instant,
    ) -> BoxFuture<'a, Result<permguard_core::Drained>> {
        if !plane_enabled(context.config(), self.plane) {
            return Box::pin(std::future::ready(Ok(permguard_core::Drained::Complete)));
        }
        Box::pin(async move {
            let plane_context = PlaneContext::new(context, self.key(context));
            self.inner.drain(&plane_context, deadline).await
        })
    }

    fn stop<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        // Delegated unconditionally: a service that never started has nothing to release and
        // must say so gracefully, and one that did start must always be given its stop.
        Box::pin(async move {
            let plane_context = PlaneContext::new(context, self.key(context));
            self.inner.stop(&plane_context).await
        })
    }
}

impl SelectedService {
    /// The key of the Plane this work is the first of its kind's: its kind's id, unless the Host
    /// runs several, each under the key of its space.
    fn key(&self, context: &ServerContext<'_>) -> &'static str {
        context
            .plane_instances(self.plane)
            .first()
            .map_or(self.plane, |instance| instance.key)
    }
}

/// HTTP and gRPC on one port, with each protocol answering its own "no such thing".
///
/// # Why this is not a plain `merge`
///
/// The gRPC router carries a fallback of its own — the `UNIMPLEMENTED` a gRPC client expects for a
/// method a server does not serve — and merging hands that fallback every unmatched path. So an
/// **HTTP** client asking a shared port for a path that does not exist was answered `200 OK`, with
/// `content-type: application/grpc`, `grpc-status: 12` and an empty body. Nothing was wrong with
/// the server and nothing was wrong with the request except the path, and the one thing the answer
/// did not say was *404*.
///
/// That is worse than unhelpful for discovery in particular: a client probing for a document, or a
/// person checking whether an endpoint they read about is still served, is told "yes, 200" by a
/// port that serves nothing there.
///
/// So the fallback asks which protocol is speaking — a gRPC request says so in its content type —
/// and answers in that protocol's own vocabulary.
pub(crate) fn shared_port(http: Routes, grpc: Routes) -> Routes {
    http.merge(grpc).fallback(unmatched)
}

/// Answers `plane_not_ready` on every domain route of `plane` while it is not Ready or Serving
/// (P2: no partial serving). Those of `open` stay open in every phase, health, version, discovery
/// and the public keys, because they are how a client finds out when to come back.
///
/// A plane the lifecycle does not list is in Bootstrap, where nothing is answered: a composition
/// that mounts a plane without declaring it to the Host gets a closed plane, not an open one.
///
/// Applied to the routes only, so a path nothing serves is still the protocol's own "no such
/// thing" in every phase.
fn gated(
    router: Router,
    lifecycle: permguard_core::lifecycle::Lifecycle,
    plane: &'static str,
    open: OpenRoutes,
) -> Router {
    // A Plane that serves nothing over a transport hands in a router with no route: there is no
    // route to close, and a layer over none is refused by the router itself.
    if !router.has_routes() {
        return router;
    }
    router.route_layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let phase = lifecycle
                .phase(plane)
                .unwrap_or(permguard_core::lifecycle::Phase::Bootstrap);
            let lifecycle = lifecycle.clone();
            let open = open.clone();
            async move {
                let grpc = is_grpc(request.headers());
                if !phase.accepts_work() && !open.answers(request.uri().path(), grpc) {
                    // A Plane a `dr` restore left awaiting `restore reconcile` says so.
                    let code = if lifecycle
                        .awaiting(plane)
                        .iter()
                        .any(|requirement| requirement == RESTORE_NOT_RECONCILED)
                    {
                        RESTORE_NOT_RECONCILED
                    } else {
                        permguard_core::codes::common::PLANE_NOT_READY
                    };
                    not_ready(plane, phase, code, grpc)
                } else {
                    next.run(request).await
                }
            }
        },
    ))
}

/// Whether a request speaks gRPC: it says so in its content type.
fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/grpc"))
}

/// What a Plane restored for disaster recovery waits for, and the code its domain routes answer
/// until `restore reconcile` has run (`req1-iam-community.md` Restore and clone).
const RESTORE_NOT_RECONCILED: &str = permguard_core::codes::iam::RESTORE_NOT_RECONCILED;

/// The refusal for a domain route asked before the plane is ready: class `unavailable`, `code`
/// (`plane_not_ready`, or `restore_not_reconciled` for a Plane awaiting `restore reconcile`), the
/// phase in the message and beside it — the `Permguard-Phase` header on HTTP, `permguard-phase`
/// metadata on gRPC — so the closed envelope stays closed.
fn not_ready(
    plane: &'static str,
    phase: permguard_core::lifecycle::Phase,
    code: &'static str,
    grpc: bool,
) -> Response {
    use permguard_core::ErrorClass;

    let message = if code == RESTORE_NOT_RECONCILED {
        format!(
            "the {plane} plane was restored from a snapshot: it serves once `restore reconcile` \
             has run"
        )
    } else {
        format!(
            "the {plane} plane is in {}, not ready: retry once its health reports it ready",
            phase.as_str()
        )
    };
    let phase_value = header::HeaderValue::from_static(phase.as_str());
    let class = ErrorClass::Unavailable;

    if grpc {
        let mut response = Response::new(axum::body::Body::empty());
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/grpc"),
        );
        if let Ok(status) = header::HeaderValue::from_str(&class.grpc_code().number().to_string()) {
            headers.insert("grpc-status", status);
        }
        if let Ok(value) = header::HeaderValue::from_str(&message) {
            headers.insert("grpc-message", value);
        }
        headers.insert(
            permguard_core::GRPC_ERROR_CLASS,
            header::HeaderValue::from_static(class.as_str()),
        );
        headers.insert(
            permguard_core::GRPC_ERROR_CODE,
            header::HeaderValue::from_static(code),
        );
        headers.insert(PHASE_HEADER, phase_value);

        return response;
    }

    let body = serde_json::json!({
        "class": class.as_str(),
        "code": code,
        "message": message,
    });
    let mut response = (
        StatusCode::from_u16(class.http_status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
        axum::Json(body),
    )
        .into_response();
    response.headers_mut().insert(PHASE_HEADER, phase_value);

    response
}

/// Where a refusal before Ready carries the plane's phase: the `Permguard-Phase` header on HTTP and
/// the `permguard-phase` metadata key on gRPC, one name since gRPC metadata are HTTP/2 headers.
pub const PHASE_HEADER: &str = "permguard-phase";

/// The answer for a path neither surface serves.
async fn unmatched(headers: HeaderMap) -> Response {
    permguard_transport::unserved(is_grpc(&headers))
}

/// The key the Host's custody holds for the Plane of `context`'s own credential, which its
/// listener names by `reference`: the credential the Host opened at start, the certificate the
/// listener serves its own. A listener whose key is held serves nothing else (D-961).
fn held_listener_key(
    context: &PlaneContext<'_>,
    secured: Option<&TlsSettings>,
    reference: &str,
) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>> {
    use permguard_host::credential::{KeyAt, Source, SpaceCredentials};
    let identifier = context.identifier().ok_or_else(|| {
        anyhow!("`{reference}` is held by the custody, and the Plane has no credential of its own")
    })?;
    let credential = context
        .extension::<SpaceCredentials>()
        .and_then(|held| held.of(identifier).cloned())
        .ok_or_else(|| anyhow!("`{reference}` is held by the custody, and the Host opened no credential of {identifier}"))?;
    match &credential.source {
        Source::Files {
            certificate,
            key: KeyAt::Held(held),
            ..
        } if secured.is_some_and(|settings| settings.certificate() == certificate.as_path()) => {
            permguard_peer_client::credentials::held_signing_key(held).map_err(anyhow::Error::msg)
        }
        _ => bail!(
            "`{reference}` is held by the custody: the listener serves the credential of \
             {identifier}, its certificate and its key held there, and nothing else"
        ),
    }
}

/// Permguard's own Planes, whose ids no other Plane takes.
const PERMGUARD_PLANES: [PlaneName; 6] = [
    PlaneName::PLATFORM,
    PlaneName::AUTHORITY,
    PlaneName::AUDIT,
    PlaneName::CONTROL,
    PlaneName::DATA,
    PlaneName::INVENTORY,
];

/// Why a module named `component` may not take the id `id`: it is one of Permguard's Plane ids,
/// and the module is not that Plane, whose component is the id's public name. `None` for
/// Permguard's own Planes and for any id of a Plane's own.
fn borrowed_plane_id(id: &str, component: &str) -> Option<String> {
    let owner = PERMGUARD_PLANES
        .into_iter()
        .find(|plane| plane.as_str() == id)?;
    (owner.public_name() != component).then(|| {
        format!(
            "the Plane `{component}` takes the id `{id}`, which is Permguard's {}: a Plane of \
             another product takes an id of its own",
            owner.public_name()
        )
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::{get, post};
    use permguard_core::lifecycle::{Kind, Lifecycle, Phase};
    use tower::ServiceExt as _;

    /// Two Planes of one Host bring one part of each name, which a Host refuses two of.
    #[test]
    fn the_part_every_plane_brings_is_the_same_one() {
        assert!(std::ptr::addr_eq(
            Arc::as_ptr(&stream_reads().part()),
            Arc::as_ptr(&stream_reads().part())
        ));
    }

    #[test]
    fn a_plane_of_another_product_never_takes_a_permguard_plane_id() {
        for plane in PERMGUARD_PLANES {
            assert_eq!(
                borrowed_plane_id(plane.as_str(), plane.public_name()),
                None,
                "{}",
                plane.as_str()
            );
        }
        let refused = borrowed_plane_id("audit", "audit-trail-plane").expect("refused");
        assert!(refused.contains("`audit-trail-plane`"), "{refused}");
        assert!(refused.contains("`audit`"), "{refused}");
        assert!(refused.contains("audit-plane"), "{refused}");
        assert!(borrowed_plane_id("platform", "platform").is_some());
        assert_eq!(borrowed_plane_id("audittrail", "audit-trail-plane"), None);
        assert_eq!(
            borrowed_plane_id("missioncontrol", "mission-control-plane"),
            None
        );
    }

    /// A Plane of another product, its listeners and its credential in a section of its own.
    struct Edge;

    const EDGE: PlaneSettingKeys =
        permguard_core::plane_setting_keys!("edge", "PERMGUARD_TEST_EDGE");

    impl PlaneModule for Edge {
        fn id(&self) -> &'static str {
            "edge"
        }

        fn component(&self) -> &'static str {
            "edge-plane"
        }

        fn description(&self) -> &'static str {
            "edge plane"
        }

        fn section(&self) -> Option<PlaneSection> {
            Some(PlaneSection {
                name: "edgePlane",
                keys: EDGE,
            })
        }

        fn http_routes(&self, _: &PlaneContext<'_>) -> Routes {
            Routes::new()
        }

        fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes {
            Routes::new()
        }

        fn host_surfaces(&self) -> Vec<Arc<dyn HostSurface>> {
            Vec::new()
        }
    }

    /// The credential key of a Plane the workspace does not know is found as the others' are: the
    /// custody that holds it is asked for, here a KMS the configuration gives no address of.
    #[test]
    fn a_held_credential_key_of_a_plane_of_another_product_asks_for_its_custody() {
        let root = std::env::temp_dir().join(format!("pg-server-edge-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume");
        let witnesses = permguard_host::secrets::Witnesses::open(&volume).expect("the witnesses");
        let edge = PlaneService::new(Box::new(Edge), EDGE.addresses()).descriptor();
        assert_eq!(edge.credential(), Some(EDGE.credential()));

        for (key, asked) in [("edge.key", false), ("kms:pg-credential-edge", true)] {
            let config = permguard_core::Config::from_layers(
                permguard_core::BuildSettings::new("9.9.9", "2026", "Test Holder"),
                EDGE.settings(),
                permguard_core::config::Layers::new().with_file(
                    [
                        (
                            permguard_core::config::SETTING_ASSURANCE_PROFILE,
                            "development",
                        ),
                        (EDGE.credential().cert, "edge.pem"),
                        (EDGE.credential().key, key),
                    ]
                    .map(|(setting, value)| (setting.to_owned(), value.to_owned())),
                ),
            )
            .expect("the configuration")
            .with_planes([edge]);
            let refused = permguard_offline::keys::custodian_for(&config, None, &witnesses)
                .err()
                .map(|error| format!("{error:#}"));
            assert_eq!(
                refused
                    .as_deref()
                    .is_some_and(|error| error.contains("`kms` custody")),
                asked,
                "{key}: {refused:?}"
            );
        }
        drop((witnesses, volume));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn plane_in(phase: Phase) -> Lifecycle {
        let lifecycle = Lifecycle::new();
        lifecycle.enter("data", Kind::Plane, true, phase);
        lifecycle
    }

    fn routes(lifecycle: &Lifecycle) -> Router {
        gated(
            Router::new()
                .route("/v1/decide", post(|| async { "decided" }))
                .route("/health", get(|| async { "healthy" }))
                .route(
                    "/permguard.data.v1.PolicyDecisionPoint/Evaluate",
                    post(|| async { "evaluated" }),
                ),
            lifecycle.clone(),
            "data",
            OpenRoutes::of_the_host(),
        )
    }

    async fn text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("the body reads");
        String::from_utf8(bytes.to_vec()).expect("UTF-8")
    }

    /// `req1-iam-community.md` Restore and clone: a Plane a `dr` restore left awaiting `restore
    /// reconcile` serves nothing until it has run, and says so with `restore_not_reconciled`, over
    /// HTTP and gRPC; its health stays open.
    #[tokio::test]
    async fn a_plane_awaiting_reconcile_answers_restore_not_reconciled() {
        let lifecycle = plane_in(Phase::Bootstrap);
        lifecycle.wait(
            "data",
            RESTORE_NOT_RECONCILED,
            "restored",
            std::time::SystemTime::now(),
        );
        let router = routes(&lifecycle);

        let refused = router
            .clone()
            .oneshot(
                Request::post("/v1/decide")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value =
            serde_json::from_str(&text(refused).await).expect("the envelope is JSON");
        assert_eq!(body["code"], "restore_not_reconciled");
        assert_eq!(body["class"], "unavailable");

        let refused = router
            .clone()
            .oneshot(
                Request::post("/permguard.data.v1.PolicyDecisionPoint/Evaluate")
                    .header(header::CONTENT_TYPE, "application/grpc")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(
            refused
                .headers()
                .get(permguard_core::GRPC_ERROR_CODE)
                .and_then(|value| value.to_str().ok()),
            Some("restore_not_reconciled")
        );

        let open = router
            .oneshot(
                Request::get("/health")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(open.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_domain_route_before_ready_is_refused_with_the_phase_and_health_is_not() {
        let lifecycle = plane_in(Phase::Load);
        let router = routes(&lifecycle);

        let refused = router
            .clone()
            .oneshot(
                Request::post("/v1/decide")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            refused
                .headers()
                .get(PHASE_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("load")
        );
        let body: serde_json::Value =
            serde_json::from_str(&text(refused).await).expect("the envelope is JSON");
        assert_eq!(body["class"], "unavailable");
        assert_eq!(body["code"], "plane_not_ready");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("in load")),
            "{body}"
        );
        assert_eq!(
            body.as_object().map(|fields| fields.len()),
            Some(3),
            "the envelope stays closed"
        );

        let open = router
            .clone()
            .oneshot(
                Request::get("/health")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(open.status(), StatusCode::OK);
        assert_eq!(text(open).await, "healthy");

        let unknown = router
            .clone()
            .oneshot(
                Request::get("/nowhere")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(
            unknown.status(),
            StatusCode::NOT_FOUND,
            "a path nothing serves is still 404 in every phase"
        );

        // Ready: the same route answers.
        lifecycle.advance("data", Phase::Serving);
        let served = router
            .oneshot(
                Request::post("/v1/decide")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(served.status(), StatusCode::OK);
        assert_eq!(text(served).await, "decided");
    }

    #[tokio::test]
    async fn a_grpc_domain_route_before_ready_carries_the_refusal_in_its_own_vocabulary() {
        let lifecycle = plane_in(Phase::Initialize);
        let refused = routes(&lifecycle)
            .oneshot(
                Request::post("/permguard.data.v1.PolicyDecisionPoint/Evaluate")
                    .header(header::CONTENT_TYPE, "application/grpc")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        let headers = refused.headers();
        let text_of = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        assert_eq!(
            refused.status(),
            StatusCode::OK,
            "gRPC carries its status in the metadata"
        );
        assert_eq!(
            text_of("grpc-status").as_deref(),
            Some(
                permguard_core::ErrorClass::Unavailable
                    .grpc_code()
                    .number()
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(
            text_of(permguard_core::GRPC_ERROR_CLASS).as_deref(),
            Some("unavailable")
        );
        assert_eq!(
            text_of(permguard_core::GRPC_ERROR_CODE).as_deref(),
            Some("plane_not_ready")
        );
        assert_eq!(text_of(PHASE_HEADER).as_deref(), Some("initialize"));
    }

    #[tokio::test]
    async fn a_plane_the_lifecycle_does_not_list_is_closed_as_bootstrap() {
        let lifecycle = Lifecycle::new();
        let refused = routes(&lifecycle)
            .oneshot(
                Request::post("/v1/decide")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            refused
                .headers()
                .get(PHASE_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("bootstrap"),
            "unlisted is closed, never open"
        );
    }

    #[tokio::test]
    async fn a_draining_plane_refuses_too() {
        let lifecycle = plane_in(Phase::Serving);
        lifecycle.advance("data", Phase::Draining);
        let refused = routes(&lifecycle)
            .oneshot(
                Request::post("/v1/decide")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            refused
                .headers()
                .get(PHASE_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("draining")
        );
    }
}
