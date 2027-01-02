#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Data Plane embedded in an application, over a Host composed for it
//! (`11-refactoring/1-dependencies.md`, Publication boundary: applications are not expected to
//! assemble the runtime manually).
//!
//! `permguard_data_plane::embedded` takes a Host the application composed by hand. This package
//! composes it: `permguard-runtime` opens the Host on its volume from the configuration file a
//! server reads, with the implementations that file names, and runs the Data Plane as one of its
//! services, with no listener.
//!
//! ```text
//! Embedded::builder(identity, build) ── engine(..), worker_executable(..), metrics(..)
//!        │ build()
//!        ▼
//!   (Embedded, Started)
//!        │                         │
//!        │ serve(config, file,     │ handle().await ── evaluate, submit, health
//!        │       shutdown)         │
//!        ▼                         ▼
//!   the Host's life: opened, its services and the Plane's started, drained and stopped in order
//! ```
//!
//! | Rule            | Here                                                                           |
//! | --------------- | ------------------------------------------------------------------------------ |
//! | the Host        | composed here from the configuration: identity, rings, streams, authorization  |
//! | the volume      | claimed by `serve`, held until it returns                                      |
//! | the runtime     | the caller's: `serve` is a future the application drives, and none is created  |
//! | signals         | none installed: the application's `shutdown` future ends the Host              |
//! | listeners       | none: no Plane listener, no Operations API, no telemetry endpoint              |
//! | configuration   | the server's file and contract; `runtime.planes` is `data` and the shared Planes composed, whatever it says |
//! | authorization   | the Host's: access tokens, and the public grants the configuration declares    |
//! | synchronization | a verified local mirror; with `membership`, the tasks of a coordinator it joins |
//! | the network     | nothing by default; each adapter is a feature the application selects          |
//! | shared Planes   | with `audit-plane`, `inventory-plane`: each in its own space when its section names its credential, dormant otherwise |
//! | shipping        | with `shared-planes`: the Host registers, ships its trails and reports to the Audit and Inventory Plane the platform record names in another process; without it, a record naming one refuses the start, naming the feature; a Plane composed beside it is a facade, registered nowhere |
//!
//! The partition's Audit and Inventory Planes are composed as the all-in-one composes them
//! (`req1-iam-community.md` New Planes): each in a space of its own, under the identifier its
//! credential names, not ready while the platform record names it neither active nor in its
//! `history`. With no listener, its section names no address to wake it: its credential does, as
//! every space starts with its own. The application reaches it through its facade, which
//! authorizes every call as its routes do.
//!
//! `serve` borrows nothing from the application and is not `Send`: it runs where it is awaited,
//! beside the application's own work, as a server's start runs in its `main`.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use permguard_core::planes::discovery::{PlaneDescriptor, PlaneName};
use permguard_core::planes::settings::{
    PlaneSettingKeys, SETTING_RUNTIME_OPTIONAL_PLANES, SETTING_RUNTIME_PLANES,
    check_plane_settings, plane_settings, runtime_settings,
};
use permguard_core::{BoxFuture, BuildSettings, Config, Metrics, ProductIdentity};
use permguard_data_plane::embedded::Hosted;
#[cfg(feature = "membership")]
use permguard_host::membership::member::Connector;
#[cfg(feature = "membership")]
use permguard_membership::MembershipsPart;
use permguard_offline::factories::{audit_sink_for, key_manager_for, secret_store_for};
use permguard_runtime::host::DefaultServerHost;
use permguard_runtime::planes::{DeclaredStreams, register_streams};
use permguard_runtime::{Composition, StreamReadsPart};
use permguard_std::audit::TracingAuditSink;
use permguard_std::storage::MemoryStorage;

#[cfg(feature = "audit-plane")]
pub use permguard_audit_plane::AuditPlane;
#[cfg(feature = "inventory-plane")]
pub use permguard_inventory_plane::Inventory;

pub use permguard_data_plane::embedded::{
    Actor, CheckRequest, CheckResponse, Engine, Handle, Health, Refused, Started, SubmitRequest,
    SubmitResponse, TraceContext,
};
pub use permguard_languages::Unregistered;

/// The Plane this package embeds, as `runtime.planes` names it.
const PLANE: &str = "data";
/// The section of the configuration file the Data Plane owns.
const SECTION: &str = "dataPlane";
/// The sections of the shared Planes, as the all-in-one reads them.
#[cfg(feature = "audit-plane")]
const AUDIT_SECTION: &str = "auditPlane";
#[cfg(feature = "inventory-plane")]
const INVENTORY_SECTION: &str = "inventoryPlane";

/// What an application sets before the Host is composed.
pub struct Builder {
    identity: ProductIdentity,
    build_settings: BuildSettings,
    metrics: Metrics,
    worker: Option<std::path::PathBuf>,
    engines: Vec<Engine>,
}

impl Builder {
    /// Registers an engine the application links itself, as
    /// [`permguard_data_plane::embedded::Builder::engine`] does: never beside the feature that
    /// selects the same language.
    pub fn engine(mut self, engine: Engine) -> Self {
        self.engines.push(engine);
        self
    }

    /// Names the dedicated evaluation worker, `permguard-evaluation-worker`: an absolute path to
    /// a regular file its owner may execute and nobody else may write.
    pub fn worker_executable(mut self, executable: impl Into<std::path::PathBuf>) -> Self {
        self.worker = Some(executable.into());
        self
    }

    /// Where the numbers the Host and the Plane record go; nothing is recorded otherwise.
    pub fn metrics(mut self, metrics: Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Composes the Host and the Data Plane it runs, and the promise of the Plane's handle.
    ///
    /// The engines are registered here, before any configuration is read: reading one checks it
    /// against the catalogue, and the catalogue is sealed by its first read. An engine whose
    /// language the process already carries is refused.
    pub fn build(self) -> Result<(Embedded, Started), Unregistered> {
        for engine in self.engines {
            permguard_languages::register(engine)?;
        }
        let (hosted, started) = Hosted::new();
        let hosted = match self.worker {
            Some(worker) => hosted.worker_executable(worker),
            None => hosted,
        };
        let binary_name = self.identity.binary_name();
        let version = self.build_settings.version();
        let mut declared = vec![SETTING_RUNTIME_PLANES, SETTING_RUNTIME_OPTIONAL_PLANES];
        declared.extend(PlaneSettingKeys::DATA.settings());

        let composition = Composition::new(
            self.identity,
            self.build_settings,
            Box::new(DefaultServerHost::new()),
            Box::new(MemoryStorage::new()),
            Box::new(TracingAuditSink::new(binary_name, version)),
        )
        .with_metrics(self.metrics)
        // The implementations the configuration names, as a server resolves them.
        .with_secrets_factory(secret_store_for)
        .with_audit_factory(move |config| audit_sink_for(binary_name, config))
        .with_keys_factory(key_manager_for)
        // The configuration a server's Data Plane reads, read the same way.
        .with_declared_settings(declared)
        .with_section_settings("runtime", runtime_settings)
        .with_section_settings(SECTION, |value| {
            plane_settings(value, PlaneSettingKeys::DATA)
        })
        .with_structured_section(SECTION, permguard_data_plane::plane::section)
        // The Data Plane's own credential, as every layer states it, refused before it starts.
        .with_startup_check(|config| check_plane_settings(config, PlaneSettingKeys::DATA))
        // A Control Plane to follow, asked of a build that holds no memberships.
        .with_startup_check(check_followed)
        // The Plane declares itself to the Host before any service starts, and is required.
        .with_plane_declaration(|config| Some((PLANE, true, plane_declaration(config))))
        // What the Host serves beside its Plane: its streams' reads here, and its memberships once
        // it serves.
        .with_host_part(Arc::new(StreamReadsPart))
        // What the Plane opens in its space before it starts: the streams of its evidence.
        .with_plane_open(PLANE, Arc::new(permguard_data_plane::embedded::open))
        .with_startup_check(|config| {
            register_streams(vec![DeclaredStreams {
                description: "embedded Data Plane",
                streams: plane_declaration(config).streams().to_vec(),
            }])
        })
        .with_startup_check(permguard_data_plane::embedded::startup_check)
        // The Host's rings are kept: a first key when a ring has none, its rotation on schedule.
        // The Host's own service, so it starts before the Plane and stops after it.
        .with_service(Box::new(permguard_std::keys::KeyService::new()))
        .with_service(Box::new(hosted));
        // The Audit and Inventory Plane the platform record names in another process, reached on
        // their Peer API as a server Host reaches them (D-889).
        #[cfg(feature = "shared-planes")]
        let composition = composition.with_shared_peers(permguard_outbound::shared_planes::peers);

        Ok((
            Embedded {
                composition,
                planes: vec![PlaneDescriptor::of_section(
                    PlaneName::DATA,
                    PlaneSettingKeys::DATA,
                )],
                #[cfg(feature = "membership")]
                memberships: MembershipsPart::default(),
            },
            started,
        ))
    }
}

/// What the Data Plane declares to the Host composed for it. Its tasks are given by a membership, so
/// a build that holds none declares none.
fn plane_declaration(config: &Config) -> permguard_host::composition::Declaration {
    let declaration = permguard_data_plane::embedded::declaration(config);
    if cfg!(feature = "membership") {
        declaration
    } else {
        declaration.without_tasks()
    }
}

/// Refuses a Data Plane that follows a Control Plane in a build with no memberships, which would
/// never join it: it would serve what its mirror holds, and nobody would say that nothing fills it.
fn check_followed(config: &Config) -> Result<()> {
    let followed = permguard_core::planes::settings::followed_control(config)?;
    if cfg!(not(feature = "membership"))
        && let Some(control) = followed
    {
        anyhow::bail!(
            "dataPlane.control: the Data Plane follows `{}`, and this build holds no memberships: \
             build it with the feature `membership` of `permguard-embedded`, or name no Control \
             Plane",
            control.identifier
        );
    }
    Ok(())
}

/// Publishes, once the Host is composed, the Control Plane its Data Plane follows
/// (`dataPlane.control`), on that Control Plane's Peer API: the Host registers the Data Plane's
/// keys there with its token before any membership session (`req1-iam-community.md` Memberships,
/// step 3; Key registration), its server proved by its credential as `control.identifier`.
#[cfg(feature = "membership")]
struct Following;

#[cfg(feature = "membership")]
impl permguard_core::Service for Following {
    fn name(&self) -> &'static str {
        "data-plane-control-followed"
    }

    fn start<'a>(
        &'a self,
        context: &'a permguard_core::ServerContext<'a>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            follow(context)
                .map_err(anyhow::Error::msg)
                .context("the Control Plane the Data Plane follows")
        })
    }
}

/// Publishes the Control Plane the Data Plane of `context` follows, when it follows one.
#[cfg(feature = "membership")]
fn follow(context: &permguard_core::ServerContext<'_>) -> Result<(), String> {
    use permguard_host::authz::AuthorityTrust;
    use permguard_host::authz::server::UnderPublished;
    use permguard_host::credential::SpaceCredentials;
    use permguard_host::registration::host::Followed;
    use permguard_outbound::registration::{PeerCoordinator, SpaceSources};

    let Some(followed) = context.extension::<Followed>() else {
        return Ok(());
    };
    let config = context
        .plane_instance(PLANE)
        .map_or(context.config(), |instance| &*instance.config);
    let Some(control) = permguard_core::planes::settings::followed_control(config)
        .map_err(|error| format!("{error:#}"))?
    else {
        return Ok(());
    };
    let own = context
        .identifier(PLANE)
        .ok_or("the Data Plane has no identifier")?;
    let space = context
        .extension::<SpaceCredentials>()
        .and_then(|credentials| credentials.of(own).and_then(|held| held.space))
        .ok_or("the Data Plane has no space of its own")?;
    let trust = context
        .extension::<AuthorityTrust>()
        .ok_or("the Host holds no published Identity Sources")?;
    let sources = Arc::new(SpaceSources::of(context.config(), context)?);
    let coordinator = PeerCoordinator::new(
        control.identifier.clone(),
        &control.url,
        Arc::new(move |space| sources.source(space)),
        Arc::new(UnderPublished::new(trust, control.identifier)),
    )?;
    followed.publish(space, Arc::new(coordinator));
    Ok(())
}

/// A Host composed for the application, with the Data Plane and the shared Planes it composes.
pub struct Embedded {
    composition: Composition,
    /// The Planes the Host runs, which its configuration holds and `runtime.planes` selects: the
    /// Data Plane, and each shared Plane composed.
    planes: Vec<PlaneDescriptor>,
    /// The memberships of the Host, which reach no coordinator until `with_membership` says how.
    #[cfg(feature = "membership")]
    memberships: MembershipsPart,
}

impl Embedded {
    /// A builder for the product `identity` names, at the version `build_settings` states.
    pub fn builder(identity: ProductIdentity, build_settings: BuildSettings) -> Builder {
        Builder {
            identity,
            build_settings,
            metrics: Metrics::none(),
            worker: None,
            engines: Vec::new(),
        }
    }

    /// Composes the partition's Audit Plane beside the Data Plane, as the all-in-one does: in a
    /// space of its own when `auditPlane` names its credential, its readiness held on the
    /// platform record and its quarantine kept within its retention; dormant otherwise. The
    /// promise answers its facade once it is up.
    #[cfg(feature = "audit-plane")]
    pub fn with_audit_plane(self) -> (Self, Composed<AuditPlane>) {
        let composition = Arc::new(permguard_audit_plane::Composition::default());
        let (shared, composed) = Shared::new(
            "audit-plane-embedded",
            PlaneSettingKeys::AUDIT,
            {
                let composition = Arc::clone(&composition);
                move |context| composition.plane(context)
            },
            vec![Box::new(permguard_audit_plane::Upkeep::new(composition))],
        );
        let embedded = self.with_shared(
            AUDIT_SECTION,
            PlaneName::AUDIT,
            shared,
            permguard_audit_plane::plane::declaration,
        );
        (embedded, composed)
    }

    /// Composes the partition's Inventory Plane beside the Data Plane, as the all-in-one does: in
    /// a space of its own when `inventoryPlane` names its credential, its readiness held on the
    /// platform record; dormant otherwise. The promise answers its facade once it is up.
    #[cfg(feature = "inventory-plane")]
    pub fn with_inventory_plane(self) -> (Self, Composed<Inventory>) {
        let composition = permguard_inventory_plane::plane::Composition::default();
        let (shared, composed) = Shared::new(
            "inventory-plane-embedded",
            PlaneSettingKeys::INVENTORY,
            move |context| composition.inventory(context),
            Vec::new(),
        );
        let embedded = self.with_shared(
            INVENTORY_SECTION,
            PlaneName::INVENTORY,
            shared,
            permguard_inventory_plane::plane::declaration,
        );
        (embedded, composed)
    }

    /// Composes `shared`, the Plane `plane`, read from the section `section`: its settings as a server reads them,
    /// declared to the Host, so given its space, only when the section names its credential.
    #[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
    fn with_shared<T: Send + Sync + 'static>(
        mut self,
        section: &'static str,
        plane: PlaneName,
        shared: Shared<T>,
        declaration: fn(&Config) -> permguard_host::composition::Declaration,
    ) -> Self {
        let keys = shared.keys;
        self.planes.push(PlaneDescriptor::of_section(plane, keys));
        self.compose(|composition| {
            composition
                .with_declared_settings(keys.settings())
                .with_section_settings(section, move |value| plane_settings(value, keys))
                .with_startup_check(move |config| check_plane_settings(config, keys))
                .with_plane_declaration(move |config| {
                    configured(config, keys).then(|| {
                        (
                            keys.id(),
                            permguard_core::planes::discovery::plane_required(config, keys.id()),
                            declaration(config),
                        )
                    })
                })
                .with_service(Box::new(shared))
        })
    }

    /// Adds what the composition does not carry by itself: a reload handler, a service or a part of
    /// the application's own. The composition is `permguard-runtime`'s, and every
    /// adapter it names may be composed here.
    pub fn compose(mut self, compose: impl FnOnce(Composition) -> Composition) -> Self {
        self.composition = compose(self.composition);
        self
    }

    /// Reads the Platform Plane's document into the platform record, and fetches the Authority
    /// Plane's key set and status lists it names with `permguard-outbound`, over https, each server
    /// proved under `platform.anchor`: every Host reads them, so without it the start is refused.
    #[cfg(feature = "authority-refresh")]
    pub fn with_authority_refresh(self) -> Self {
        use permguard_outbound::authority_refresh;

        self.compose(|composition| {
            composition.with_authority_refresh(|trust, source, observing| {
                let anchor = permguard_host::authz::server::PlatformAnchor::read(&source.anchor)
                    .map_err(anyhow::Error::msg)?;
                let refreshing = authority_refresh::drive(
                    trust,
                    authority_refresh::Source {
                        platform: source.platform,
                        url: source.url,
                        anchor: std::sync::Arc::new(anchor),
                        platform_refresh: source.platform_refresh,
                        refresh: source.refresh,
                        fetch_authority: source.fetch_authority,
                    },
                    authority_refresh::Observing {
                        health: observing.health,
                        metrics: observing.metrics,
                        time: observing.time,
                    },
                )?;
                Ok(Box::new(refreshing) as Box<dyn std::any::Any + Send>)
            })
        })
    }

    /// Composes the membership side's connector: the Data Plane joins the Control Plane its
    /// configuration follows, `dataPlane.control`, and this Host opens every session itself, on
    /// TLS 1.3, showing the Data Plane's credential and carrying its token toward that Control
    /// Plane, whose credential and first-contact proof must name `control.identifier`.
    /// Its policies are then mirrored, and its decisions and events shipped, over the tasks of
    /// that membership, and what it still owes is shipped when it stops, or the stop is reported
    /// incomplete. No listener is bound, and nobody enrolls with this Host.
    ///
    /// Without it a configured `dataPlane.control` refuses the start.
    #[cfg(feature = "membership")]
    pub fn with_membership(self) -> Self {
        self.with_membership_reaching(permguard_membership::dial::connector)
    }

    /// [`Self::with_membership`], the Control Plane reached through what `connect` makes, as
    /// [`MembershipsPart::reaching`] takes it.
    #[cfg(feature = "membership")]
    pub fn with_membership_reaching<F>(mut self, connect: F) -> Self
    where
        F: Fn(&Config, &permguard_core::ServerContext<'_>) -> Result<Arc<dyn Connector>>
            + Send
            + Sync
            + 'static,
    {
        self.memberships = MembershipsPart::reaching(connect);
        self.compose(|composition| {
            composition
                // The Control Plane the Data Plane follows, where the Host registers its keys
                // before any session.
                .with_service(Box::new(Following))
                // What this Host owes its coordinator is shipped before it stops, or the stop
                // says it was not: registered after the Plane, so it drains once the Plane did.
                .with_service(Box::new(permguard_runtime::drain::EvidenceDrain))
        })
    }

    /// The effective configuration of `config_file`, read as a server reads it: the file, the
    /// environment, and `runtime.planes` set to the Data Plane and the shared Planes composed.
    pub fn config(&self, config_file: &Path) -> Result<Config> {
        let selected: Vec<&str> = self
            .planes
            .iter()
            .map(|plane| plane.id().as_str())
            .collect();
        self.composition
            .config_from(
                Some(config_file),
                [(SETTING_RUNTIME_PLANES.to_owned(), selected.join(","))],
            )
            .map(|config| config.with_planes(self.planes.iter().copied()))
            // Reached by its application: no listener is bound, whatever address the file names.
            .map(Config::embedded)
            .with_context(|| {
                format!(
                    "reading the configuration of the embedded Data Plane from {}",
                    config_file.display()
                )
            })
    }

    /// Opens the Host on its volume, starts its services and the Data Plane, and runs until
    /// `shutdown` resolves; then drains and stops everything in order and releases the volume.
    ///
    /// The future is the Host's whole life, on the caller's runtime: the application awaits it
    /// beside its own work. What it returns is what a server's start returns: an error when the
    /// Host could not start, or did not drain within its budget.
    pub async fn serve<S>(self, config: &Config, config_file: &Path, shutdown: S) -> Result<()>
    where
        S: Future<Output = ()> + Send + 'static,
    {
        // A factory, since a composition may serve more than once; this one serves once, and a
        // second ask finds the signal already taken and stops at once.
        let signal: Arc<Mutex<Option<BoxFuture<'static, ()>>>> =
            Arc::new(Mutex::new(Some(Box::pin(shutdown))));
        let composition = self.composition;
        #[cfg(feature = "membership")]
        let composition = composition.with_host_part(Arc::new(self.memberships));
        let composition = composition.with_shutdown_signal(move || {
            signal
                .lock()
                .ok()
                .and_then(|mut held| held.take())
                .unwrap_or_else(|| Box::pin(std::future::ready(())))
        });
        // The banner a terminal start announces itself with is a server's: nothing is printed.
        let mut out = std::io::sink();
        composition.serve(config, config_file, &mut out).await
    }
}

/// Whether `config` configures the shared Plane of `keys`: its section names its credential, its
/// certificate or its SVID. One named wrongly is configured, so the start refuses it.
#[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
fn configured(config: &Config, keys: PlaneSettingKeys) -> bool {
    !matches!(
        permguard_core::credential::Credential::stated(keys.credential(), |key| config
            .setting(key)),
        Ok(None)
    )
}

/// The promise of a shared Plane's facade.
#[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
pub struct Composed<T>(tokio::sync::oneshot::Receiver<Arc<T>>);

#[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
impl<T> Composed<T> {
    /// The facade, once the Plane is up in its space; `None` when its section names no
    /// credential, so it is dormant, or when the Host ended before it was up, which the Host's
    /// own result says why.
    pub async fn plane(self) -> Option<Arc<T>> {
        self.0.await.ok()
    }
}

/// A shared Plane as a service of the Host composed for the application, with no listener: its
/// facade composed in the space the Host gave it, its background work started beside it, and the
/// facade handed to the application.
#[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
struct Shared<T> {
    name: &'static str,
    keys: PlaneSettingKeys,
    #[allow(clippy::type_complexity)]
    compose: Box<dyn Fn(&permguard_core::PlaneContext<'_>) -> Option<Arc<T>> + Send + Sync>,
    tasks: Vec<Box<dyn permguard_core::PlaneTask>>,
    started: Mutex<Option<tokio::sync::oneshot::Sender<Arc<T>>>>,
    running: std::sync::atomic::AtomicBool,
}

#[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
impl<T> Shared<T> {
    fn new(
        name: &'static str,
        keys: PlaneSettingKeys,
        compose: impl Fn(&permguard_core::PlaneContext<'_>) -> Option<Arc<T>> + Send + Sync + 'static,
        tasks: Vec<Box<dyn permguard_core::PlaneTask>>,
    ) -> (Self, Composed<T>) {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        (
            Self {
                name,
                keys,
                compose: Box::new(compose),
                tasks,
                started: Mutex::new(Some(sender)),
                running: std::sync::atomic::AtomicBool::new(false),
            },
            Composed(receiver),
        )
    }

    /// Stops the background work started, the last first; each stopped whatever an earlier one
    /// answered.
    async fn stop_tasks(
        &self,
        context: &permguard_core::PlaneContext<'_>,
        tasks: &[Box<dyn permguard_core::PlaneTask>],
    ) -> Vec<String> {
        let mut failures = Vec::new();
        for task in tasks.iter().rev() {
            if let Err(error) = task.stop(context).await {
                failures.push(format!("{}: {error:#}", task.name()));
            }
        }
        failures
    }
}

#[cfg(any(feature = "audit-plane", feature = "inventory-plane"))]
impl<T: Send + Sync + 'static> permguard_core::Service for Shared<T> {
    fn name(&self) -> &'static str {
        self.name
    }

    fn plane(&self) -> Option<&'static str> {
        Some(self.keys.id())
    }

    fn start<'a>(
        &'a self,
        server: &'a permguard_core::ServerContext<'a>,
    ) -> permguard_core::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let plane = self.keys.id();
            let context = permguard_core::PlaneContext::new(server, plane);
            // Its section names no credential: the Host declared it nothing and gave it no space,
            // and the promise answers at once that it is dormant.
            if context
                .handles::<permguard_host::composition::Registration>()
                .is_none()
            {
                self.started.lock().ok().and_then(|mut held| held.take());
                return Ok(());
            }
            let composed = (self.compose)(&context).with_context(|| {
                format!(
                    "the shared Plane `{plane}` composes nothing in its space: the log says why"
                )
            })?;
            let lifecycle = server.health().lifecycle().clone();
            lifecycle.initialize(plane);
            for (at, task) in self.tasks.iter().enumerate() {
                if let Err(error) = task.start(&context).await {
                    // Those started before it are stopped: a Plane that did not start runs nothing.
                    let unstopped = self.stop_tasks(&context, &self.tasks[..at]).await;
                    let mut why = format!(
                        "starting the `{}` service of the shared Plane `{plane}`",
                        task.name()
                    );
                    if !unstopped.is_empty() {
                        why.push_str(&format!(
                            "; those started before it did not stop: {}",
                            unstopped.join("; ")
                        ));
                    }
                    return Err(error.context(why));
                }
            }
            self.running
                .store(true, std::sync::atomic::Ordering::SeqCst);
            // Ready now, or once the platform record names it.
            lifecycle.settle(plane);
            if let Some(sender) = self.started.lock().ok().and_then(|mut held| held.take()) {
                // An application that dropped the promise asks nothing: the Plane still runs.
                let _ = sender.send(composed);
            }
            Ok(())
        })
    }

    fn stop<'a>(
        &'a self,
        server: &'a permguard_core::ServerContext<'a>,
    ) -> permguard_core::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if !self
                .running
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(());
            }
            let plane = self.keys.id();
            let context = permguard_core::PlaneContext::new(server, plane);
            let failures = self.stop_tasks(&context, &self.tasks).await;
            anyhow::ensure!(
                failures.is_empty(),
                "services of the shared Plane `{plane}` did not stop: {}",
                failures.join("; ")
            );
            Ok(())
        })
    }
}
