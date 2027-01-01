// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The composition of a Host, headless (the crate boundaries refactoring, RD-15): the object a
//! build composes its edition of the product out of, and the start that opens the Host on its
//! volume, registers its Planes and runs the server host it was handed.
//!
//! The composition owns nothing it could have resolved itself. Identity, build metadata, server
//! host, storage, audit sink, secret store, and services are all handed to it by the binary, which
//! is the only place in a build that names a concrete implementation.
//!
//! What reaches outside the process is an adapter the build composes, and never this package's:
//!
//! | Adapter                                 | Without it                                           |
//! | --------------------------------------- | ---------------------------------------------------- |
//! | [`Composition::with_peer_connector`]    | this Host reaches no coordinator: a join is refused  |
//! | [`Composition::with_authority_refresh`] | the Platform Plane is never read: the start is refused |
//! | [`Composition::with_process_shutdown`]  | the start needs a composed shutdown signal           |
//! | [`Composition::with_hangup_listener`]   | no reload is heard                                   |
//! | [`Composition::with_listeners`]         | the Host publishes no listener                       |
//!
//! No listener is bound here, no signal handler installed and no runtime created: the start runs
//! on the Tokio runtime of whoever calls it.
//!
//! [`Composition::serve`] takes the phases of a start in turn (`req5-plane-isolation.md` The phases
//! of a start). Each is a module of its own and answers what it acquired, released in the reverse
//! order when the start ends or a later phase fails.
//!
//! | Phase          | What it does                                                                 |
//! | -------------- | ---------------------------------------------------------------------------- |
//! | `admission`    | chooses the backend, listens for the stop, judges process and volume private |
//! | `storage`      | claims the volume or opens the shared backend; the clock, the secrets        |
//! | `identity`     | opens who the Host and its Planes are, and the trail of what they do         |
//! | `capabilities` | opens the rings, what each Plane keeps, the memberships and the backups      |
//! | `context`      | makes what the Planes read, serves the memberships, runs the Host's watches  |

use std::env;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::identifier::HostId;
use permguard_core::{
    AuditRecorder, AuditSink, BoxFuture, BuildSettings, Config, ConfigFile, ConfigSection,
    KeyManager, Layers, Metrics, ProductIdentity, Pseudonymizer, SecretStore, ServerContext,
    ServerHost, Service, Storage, Value,
};

use permguard_host::composition::{Backend, Declaration};
use permguard_offline::keys::resolve_root;

use context::{HostContext, Prepared};
use identity::{ServedSpace, by_key, instances_of};

mod admission;
mod capabilities;
mod context;
mod identity;
mod memberships;
mod storage;
#[cfg(test)]
mod testing;

pub use context::record_build;

/// What a build does when it is asked to re-read what it can.
pub type ReloadHandler = Arc<dyn Fn() + Send + Sync>;

/// Listens for the request to reload and calls the handler each time, until its task is aborted.
type HangupListener = Box<dyn Fn(ReloadHandler) -> tokio::task::JoinHandle<()> + Send + Sync>;

/// Builds how this Host, as a member, reaches the Control Planes its spaces follow, from its
/// configuration and what its composition holds: its platform record, its spaces' credentials and
/// the Identity Sources the Authority Plane publishes.
/// How the Host reaches the Audit and Inventory Plane its platform record names when they run
/// elsewhere, built from the composed context.
type SharedPeersFactory = Box<
    dyn Fn(
            &Config,
            &permguard_core::ServerContext<'_>,
        ) -> Result<Arc<dyn permguard_host::membership::registration::host::SharedPeers>>
        + Send
        + Sync,
>;

type PeerConnectorFactory = Box<
    dyn Fn(
            &Config,
            &permguard_core::ServerContext<'_>,
        ) -> Result<Arc<dyn permguard_host::membership::member::Connector>>
        + Send
        + Sync,
>;

/// Where the platform record is read from, and through it the Authority Plane's key sets and
/// status lists (`req1-iam-community.md` Platform Plane, Who the server is).
#[derive(Debug, Clone)]
pub struct AuthoritySource {
    /// The record the Host holds, which the fetch offers every document it reads.
    pub platform: Arc<permguard_host::platform::HeldPlatform>,
    /// `platform.url`, without a trailing slash.
    pub url: String,
    /// `platform.anchor`, below the working directory: what attests the Platform Plane and the
    /// Authority Plane.
    pub anchor: std::path::PathBuf,
    /// `platform.refresh`: how often the document is read again.
    pub platform_refresh: std::time::Duration,
    /// `revocation.refresh`: how often the key set and the status lists are read.
    pub refresh: std::time::Duration,
    /// Whether the Authority Plane's key sets and lists are fetched: not when it runs in this
    /// process, which hands them over.
    pub fetch_authority: bool,
}

/// What a Host reads for a space proved by an X.509-SVID (`req1-iam-community.md` Authority Plane
/// and SPIFFE), and for one proved by a certificate an external PKI names by its own names (An
/// external PKI), through the client its binary supplies: the runtime reaches no socket and no
/// network of its own. Each call blocks, and is made off the runtime's threads.
pub trait SvidClient: permguard_host::first_contact::SvidKeys {
    /// The chain of the SVID `id` the Workload API at `socket` gives, DER, the SVID first.
    fn svid(&self, socket: &str, id: &str) -> Result<Vec<Vec<u8>>, String>;

    /// The Authority Plane's published Identity Sources, verified at `now`, with the platform
    /// record that names that Authority Plane: `record` when the Host holds one, else the record
    /// the Platform Plane at `url`, proved as `platform`, answers. Each server is proved under
    /// `anchor`, `platform.anchor`.
    fn published(
        &self,
        url: &str,
        platform: &permguard_core::identifier::PermguardId,
        anchor: Arc<permguard_host::authz::server::PlatformAnchor>,
        record: Option<&permguard_core::platform::PlatformRecord>,
        now: u64,
    ) -> Result<Published, String>;
}

/// The published Identity Sources a Host reads, and the platform record that names the Authority
/// Plane publishing them, whose infrastructure's sources the Host checks its spaces against.
pub struct Published {
    pub document: permguard_host::authz::published::PublishedDocument,
    pub record: permguard_core::platform::PlatformRecord,
}

/// Where the standing of what was fetched is reported.
#[derive(Clone)]
pub struct AuthorityObserving {
    /// The readiness the standing degrades.
    pub health: permguard_core::server::Health,
    /// The numbers the fetch records.
    pub metrics: Metrics,
    /// The Host's one time service.
    pub time: Arc<permguard_host::time::TimeGuard>,
}

/// Starts the fetch of the Authority Plane's key set and status lists into the trust this Host
/// verifies tokens with; what it returns is held for as long as the Host runs, and stops the fetch
/// when dropped.
type AuthorityRefresh = Box<
    dyn Fn(
            Arc<permguard_host::authz::AuthorityTrust>,
            AuthoritySource,
            AuthorityObserving,
        ) -> Result<Box<dyn std::any::Any + Send>>
        + Send
        + Sync,
>;

/// Every listener of the process and what it demands of its clients, as discovery publishes them.
type ListenerReports =
    Box<dyn Fn(&Config) -> Vec<permguard_core::listener::ListenerReport> + Send + Sync>;

/// Turns one configuration-file section into settings of the configuration-file layer.
type SectionReader = Box<dyn Fn(&Value) -> Result<Vec<(String, String)>> + Send + Sync>;

/// A check a composed build makes on the assembled configuration.
type StartupCheck = Box<dyn Fn(&Config) -> Result<()> + Send + Sync>;

/// Builds the secret store the effective configuration names.
///
/// A factory because where secrets live is configuration, and the
/// app is composed before any configuration has been read. The binary still names the type.
type SecretStoreFactory =
    Box<dyn Fn(&Config) -> Result<Option<Box<dyn SecretStore>>> + Send + Sync>;

/// Builds one of the Host's rings (WP-3.1): laid out on the volume, opened, bound by the identity
/// and recorded by the audit; its rotation reads the Host's time guard (WP-2.12).
type RingFactory = Box<
    dyn Fn(
            &Config,
            &permguard_host::keys::registry::Opener<'_>,
        ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>>
        + Send
        + Sync,
>;

/// Opens the stores of a backend that is not a volume (iteration 03, WP-28.1), from the
/// configuration and the secret store: what a build that serves `postgresql-s3` registers.
type SharedBackendFactory = Box<
    dyn Fn(&Config, Option<&dyn SecretStore>) -> Result<permguard_host::backend::Shared>
        + Send
        + Sync,
>;

/// Builds the audit destination the effective configuration names.
///
/// Returning nothing means "the one this app was composed with", so a build that offers a choice of
/// destinations and a build that has exactly one are the same code path.
///
/// The Host's rings are composed after the audit engine, which records their transitions
/// (WP-3.1): a destination is built before them and is handed none.
type AuditSinkFactory = Box<dyn Fn(&Config) -> Result<Option<Arc<dyn AuditSink>>> + Send + Sync>;

/// What a Plane declares to the Host under a configuration, when the configuration selects it.
type PlaneDeclarationFactory =
    Box<dyn Fn(&Config) -> Option<(&'static str, bool, Declaration)> + Send + Sync>;

/// Parses one registered section out of a configuration file and keeps it on the config.
///
/// The closure is what carries the section's type from where it was registered to where the file is
/// read, so nothing between the two has to name it.
type SectionParser = Box<dyn Fn(Config, &Value) -> Result<Config> + Send + Sync>;

/// Produces the future that resolves when the server is asked to stop.
///
/// It is a factory rather than a future because a future is consumed by awaiting it, and an app may
/// serve more than once in a process — a test certainly does.
type ShutdownFactory = Box<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>;

/// Prepares whatever the effective configuration needs and does not have.
///
/// Runs before validation, so validation sees the finished picture and reports what is still missing
/// in the same words whether it was generated or supplied.
type Provisioner = Box<dyn Fn(&Config) -> Result<()> + Send + Sync>;

/// Writes the Host's own credential once its identity is open, its name being the `host_id`: the
/// development provisioning a build that serves registers, so the runtime links none itself.
type HostCredentialProvisioner = Box<dyn Fn(&Config, HostId) -> Result<()> + Send + Sync>;

/// A composed Host: one identity, one set of collaborators, and the adapters that reach outside it.
pub struct Composition {
    identity: ProductIdentity,
    build_settings: BuildSettings,
    server: Box<dyn ServerHost>,
    storage: Box<dyn Storage>,
    /// Shared rather than owned outright, so work that outlives a call can still record — see
    /// [`AuditRecorder`].
    audit: Arc<dyn AuditSink>,
    secrets: Option<Box<dyn SecretStore>>,
    /// Where the numbers this process records about itself go. A handle that discards until a
    /// build installs something, so nothing has to check whether it is there.
    metrics: Metrics,
    services: Vec<Box<dyn Service>>,
    /// Checks a composed build makes on the assembled configuration.
    ///
    /// The layered pipeline validates a setting against the contract; these validate it against
    /// *this* build — a configuration that names a surface nothing here serves, say. Whoever
    /// composes the binary knows what it serves; the contract does not.
    startup_checks: Vec<StartupCheck>,
    shutdown_factory: Option<ShutdownFactory>,
    secrets_factory: Option<SecretStoreFactory>,
    keys_factory: Option<RingFactory>,
    shared_backend: Option<SharedBackendFactory>,
    audit_factory: Option<AuditSinkFactory>,
    checkpoint_witness: Option<Arc<dyn permguard_host::audit::checkpoint::CheckpointWitness>>,
    plane_declarations: Vec<PlaneDeclarationFactory>,
    /// What opens each Plane's own state, by the Plane's id.
    plane_opens: std::collections::BTreeMap<&'static str, permguard_host::composition::Open>,
    reload_handler: Option<ReloadHandler>,
    provisioner: Option<Provisioner>,
    host_credential: Option<HostCredentialProvisioner>,
    declared_settings: Vec<String>,
    claimed_sections: Vec<String>,
    section_readers: Vec<(String, SectionReader)>,
    section_parsers: Vec<(&'static str, SectionParser)>,
    /// The sections a list may give, one entry per space, each with the Plane kind it configures.
    instanced_sections: Vec<(&'static str, &'static str)>,
    /// The process's own stop signals, when whoever owns the process listens for them.
    process_shutdown: Option<ShutdownFactory>,
    hangup_listener: Option<HangupListener>,
    peer_connector: Option<PeerConnectorFactory>,
    shared_peers: Option<SharedPeersFactory>,
    authority_refresh: Option<AuthorityRefresh>,
    svid_client: Option<Arc<dyn SvidClient>>,
    listeners: Option<ListenerReports>,
    /// The planes the server registered, when one did: every configuration this composition
    /// builds carries them (HX-1).
    planes: Option<Vec<permguard_core::planes::discovery::PlaneDescriptor>>,
}

impl Composition {
    /// Composes an application from the identity it presents and the collaborators it always needs.
    ///
    /// Everything a build may or may not have — secrets, services, extra settings — is added on top,
    /// so a collaborator introduced later never changes this signature.
    pub fn new(
        identity: ProductIdentity,
        build_settings: BuildSettings,
        server: Box<dyn ServerHost>,
        storage: Box<dyn Storage>,
        audit: Box<dyn AuditSink>,
    ) -> Self {
        Self {
            identity,
            build_settings,
            server,
            storage,
            audit: Arc::from(audit),
            secrets: None,
            metrics: Metrics::none(),
            services: Vec::new(),
            startup_checks: Vec::new(),
            shutdown_factory: None,
            secrets_factory: None,
            keys_factory: None,
            shared_backend: None,
            audit_factory: None,
            checkpoint_witness: None,
            plane_declarations: Vec::new(),
            plane_opens: std::collections::BTreeMap::new(),
            reload_handler: None,
            provisioner: None,
            host_credential: None,
            declared_settings: Vec::new(),
            claimed_sections: Vec::new(),
            section_readers: Vec::new(),
            section_parsers: Vec::new(),
            instanced_sections: Vec::new(),
            process_shutdown: None,
            hangup_listener: None,
            peer_connector: None,
            shared_peers: None,
            authority_refresh: None,
            svid_client: None,
            listeners: None,
            planes: None,
        }
    }

    /// Adds the secret store this build resolves secret material from.
    pub fn with_secrets(mut self, secrets: Box<dyn SecretStore>) -> Self {
        self.secrets = Some(secrets);

        self
    }

    /// Installs somewhere for the numbers this process records about itself to go.
    ///
    /// Without one, every measurement in every crate is a branch and a return, and `/metrics`
    /// publishes liveness and readiness alone. Which registry it is, is a decision for the
    /// composition root, exactly like the audit sink and the key ring.
    pub fn with_metrics(mut self, metrics: Metrics) -> Self {
        // The schema version is the first series: a dashboard reads which label vocabulary it is
        // looking at before it reads anything else.
        metrics.publish_schema();
        self.metrics = metrics;

        self
    }

    /// Supplies what opens the stores of the `postgresql-s3` backend (iteration 03, WP-28.1).
    ///
    /// The runtime links no database and no object store: a build that serves the backend
    /// registers the adapter that opens them, as it registers the KMS custody. A build that
    /// registers none serves from files alone, and refuses a configuration that names another.
    pub fn with_shared_backend<F>(mut self, factory: F) -> Self
    where
        F: Fn(&Config, Option<&dyn SecretStore>) -> Result<permguard_host::backend::Shared>
            + Send
            + Sync
            + 'static,
    {
        self.shared_backend = Some(Box::new(factory));

        self
    }

    /// Supplies the step that prepares the volume before anything is validated.
    ///
    /// A build that registers none simply never creates anything, which is the right behaviour for
    /// one that is always given its material.
    pub fn with_provisioner<F>(mut self, provisioner: F) -> Self
    where
        F: Fn(&Config) -> Result<()> + Send + Sync + 'static,
    {
        self.provisioner = Some(Box::new(provisioner));

        self
    }

    /// Supplies the step that writes the Host's own credential once its identity is open, before
    /// the identifiers of the Host and its Planes are read from their credentials.
    ///
    /// A build that registers none never writes one: its Host is given its credential.
    pub fn with_host_credential_provisioner<F>(mut self, provisioner: F) -> Self
    where
        F: Fn(&Config, HostId) -> Result<()> + Send + Sync + 'static,
    {
        self.host_credential = Some(Box::new(provisioner));

        self
    }

    /// Supplies the secret store this build resolves references from.
    ///
    /// A build that registers none can still run: it simply has nowhere to resolve a secret, and
    /// anything that needs one refuses rather than inventing a default.
    pub fn with_secrets_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(&Config) -> Result<Option<Box<dyn SecretStore>>> + Send + Sync + 'static,
    {
        self.secrets_factory = Some(Box::new(factory));

        self
    }

    /// Supplies the key ring this build signs with and publishes.
    ///
    /// A factory for the same reason as the secret store: where the keys live and how long each of
    /// them lives are configuration, and the app is composed before any configuration has been read.
    pub fn with_keys_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(
                &Config,
                &permguard_host::keys::registry::Opener<'_>,
            ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>>
            + Send
            + Sync
            + 'static,
    {
        self.keys_factory = Some(Box::new(factory));

        self
    }

    /// Supplies the audit destinations this build offers a deployment a choice of.
    ///
    /// The sink handed to [`App::new`] stays the one used when the factory names none, so a build
    /// with a single destination needs none of this.
    pub fn with_audit_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(&Config) -> Result<Option<Arc<dyn AuditSink>>> + Send + Sync + 'static,
    {
        self.audit_factory = Some(Box::new(factory));

        self
    }

    /// Registers the external witness asked to co-sign every audit checkpoint (WP-3.7): none
    /// ships, and a build that registers none seals its checkpoints alone.
    pub fn with_checkpoint_witness(
        mut self,
        witness: Arc<dyn permguard_host::audit::checkpoint::CheckpointWitness>,
    ) -> Self {
        self.checkpoint_witness = Some(witness);

        self
    }

    /// What the Planes this build carries and `config` selects declare.
    fn declarations(&self, config: &Config) -> Vec<Declaration> {
        self.plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .map(|(_, _, declaration)| declaration)
            .collect()
    }

    /// What each Plane `config` selects declares under the configuration of its own space: one for
    /// each entry of a section that is a list, with that entry.
    fn declared_by_space<'a>(&self, config: &'a Config) -> Vec<(Declaration, &'a Config)> {
        self.plane_declarations
            .iter()
            .filter_map(|declare| Some((declare, declare(config)?.0)))
            .flat_map(|(declare, plane)| {
                let entries = match config.plane_instances(plane) {
                    [] => std::slice::from_ref(config),
                    entries => entries,
                };
                entries
                    .iter()
                    .filter_map(|entry| Some((declare(entry)?.2, entry)))
            })
            .collect()
    }

    /// The audit actions the selected Planes register themselves (HX-5), which the audit trails
    /// open with beside the Host's registry.
    fn plane_actions(&self, config: &Config) -> Vec<permguard_host::audit::ActionSchema> {
        self.plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .flat_map(|(_, _, declaration)| declaration.own_actions().to_vec())
            .collect()
    }

    /// The operations the selected Planes declared of their own (HX-6), beside the registered
    /// ones: what the public grants are checked against and the Authority Plane in this process
    /// lets a scope name.
    fn plane_operations(&self, config: &Config) -> permguard_core::authz::operations::Known {
        permguard_core::authz::operations::Known::new(
            self.plane_declarations
                .iter()
                .filter_map(|declare| declare(config))
                .flat_map(|(_, _, declaration)| declaration.own_operations().to_vec()),
        )
    }

    /// What the Plane of the space `served` declares under that space's configuration.
    fn declaration_of(&self, served: &ServedSpace) -> Result<Declaration> {
        self.plane_declarations
            .iter()
            .filter_map(|declare| declare(&served.config))
            .find(|(plane, _, _)| *plane == served.plane)
            .map(|(_, _, declaration)| declaration)
            .with_context(|| format!("no module of this build declares {}", served.space.what))
    }

    /// Whether `config` selects the Plane `id` among the ones this build declares.
    fn runs_plane(&self, config: &Config, id: &str) -> bool {
        self.plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .any(|(plane, _, _)| plane == id)
    }

    /// Supplies what a Plane declares to the Host, registered before any service starts: its
    /// handles reach it through [`ServerContext::plane_handles`] and nothing else.
    pub fn with_plane_declaration<F>(mut self, declare: F) -> Self
    where
        F: Fn(&Config) -> Option<(&'static str, bool, Declaration)> + Send + Sync + 'static,
    {
        self.plane_declarations.push(Box::new(declare));

        self
    }

    /// Supplies what opens the state of the Plane `plane`: called once for each space it runs in,
    /// once the Host's storage, identity and rings are open and before any Plane registers. The
    /// Plane reads the state back with `PlaneContext::state`; one given none keeps none.
    pub fn with_plane_open(
        mut self,
        plane: &'static str,
        open: permguard_host::composition::Open,
    ) -> Self {
        self.plane_opens.insert(plane, open);

        self
    }

    /// Supplies what this build does when it is asked to re-read what it can.
    ///
    /// Registered by the binary rather than resolved here, because the server host has no idea what
    /// a certificate is: the composition root knows it composed a transport, and hands over the
    /// function that re-reads it. A build that registers none simply cannot be asked, and says so
    /// once at startup instead of silently ignoring the signal.
    pub fn with_reload_handler<F>(mut self, handler: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.reload_handler = Some(Arc::new(handler));

        self
    }

    /// Supplies what counts as being asked to stop.
    ///
    /// A build that registers none waits for a process signal, which is what a server in a container
    /// should do. A test registers one that resolves immediately, or on its own command, and never
    /// has to send itself a signal to check the shutdown sequence.
    pub fn with_shutdown_signal<F>(mut self, factory: F) -> Self
    where
        F: Fn() -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.shutdown_factory = Some(Box::new(factory));

        self
    }

    /// Registers a service the server host is expected to start, after the ones already registered.
    /// Adds a check the assembled configuration must pass before anything starts.
    ///
    /// Runs on every path that builds a config, `serve` and the named actions alike: a
    /// configuration that is wrong for this build is wrong whatever it was asked to do.
    pub fn with_startup_check<F>(mut self, check: F) -> Self
    where
        F: Fn(&Config) -> Result<()> + Send + Sync + 'static,
    {
        self.startup_checks.push(Box::new(check));
        self
    }

    pub fn with_service(mut self, service: Box<dyn Service>) -> Self {
        self.services.push(service);

        self
    }

    /// Registers a typed configuration section this build understands.
    ///
    /// This is how a capability outside this workspace gets configuration of its own shape — nested,
    /// typed, validated — rather than the flat string settings [`App::with_declared_settings`] gives.
    /// Registering claims the section name, so a file that declares it is accepted and a file that
    /// misspells it is still rejected.
    ///
    /// The section is parsed from the configuration file and validated before anything starts; a build
    /// whose section does not make sense fails where a human is watching.
    /// # Panics
    ///
    /// When two types claim the same section name. It is a mistake in how a binary was composed, not
    /// something a deployment can cause, and the alternative — the last registration silently winning
    /// — means one crate's configuration is read into the other's type at runtime.
    pub fn with_config_section<T: ConfigSection>(mut self) -> Self {
        assert!(
            !self
                .section_parsers
                .iter()
                .any(|(name, _)| *name == T::NAME),
            "two types claim the configuration section `{}`",
            T::NAME
        );

        self.claimed_sections.push(T::NAME.to_owned());
        self.section_parsers.push((
            T::NAME,
            Box::new(|config: Config, value: &Value| Ok(config.with_section(T::parse(value)?))),
        ));

        self
    }

    /// Declares extra setting keys this build understands, on top of the typed ones.
    ///
    /// A key that is not declared is discarded at every configuration layer.
    pub fn with_declared_settings<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.declared_settings
            .extend(keys.into_iter().map(Into::into));

        self
    }

    /// The planes the server registered: what discovery publishes and what a plane id is looked up
    /// in. Without them a configuration holds the three first-party planes.
    pub fn with_planes(
        mut self,
        planes: impl IntoIterator<Item = permguard_core::planes::discovery::PlaneDescriptor>,
    ) -> Self {
        self.planes = Some(planes.into_iter().collect());

        self
    }

    /// Claims configuration-file sections this build parses itself.
    ///
    /// A section nobody claims is reported as an error, so a typo never passes silently.
    pub fn with_claimed_sections<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.claimed_sections
            .extend(names.into_iter().map(Into::into));

        self
    }

    /// Claims a configuration-file section and turns it into settings of the configuration-file layer.
    ///
    /// This is how a capability outside this workspace gets its own YAML section without either crate
    /// knowing about the other: the section is claimed, `reader` converts it to setting pairs, and
    /// those pairs travel through the same precedence layers as everything else. Only keys the build
    /// also declared with [`App::with_declared_settings`] survive into the config.
    pub fn with_section_settings<N, F>(mut self, name: N, reader: F) -> Self
    where
        N: Into<String>,
        F: Fn(&Value) -> Result<Vec<(String, String)>> + Send + Sync + 'static,
    {
        let name = name.into();

        self.claimed_sections.push(name.clone());
        self.section_readers.push((name, Box::new(reader)));

        self
    }

    /// Claims a configuration-file section and lets it attach structured configuration to the config.
    ///
    /// The twin of [`App::with_section_settings`], for what a flat setting cannot express: a list.
    /// The section is claimed the same way, and `apply` runs once the layers are resolved, so it sees
    /// the configuration the process will actually run with.
    pub fn with_structured_section<F>(mut self, name: &'static str, apply: F) -> Self
    where
        F: Fn(Config, &Value) -> Result<Config> + Send + Sync + 'static,
    {
        // A section may be claimed twice — once for its settings, once for the
        // list beside them — and the list of known sections an error prints is
        // read by a person: name it once.
        if !self.claimed_sections.iter().any(|claimed| claimed == name) {
            self.claimed_sections.push(name.to_owned());
        }
        self.section_parsers.push((name, Box::new(apply)));

        self
    }

    /// Lets the section `name`, the one Plane of the kind `plane` reads, be a list: one entry per
    /// space, each Plane of the kind configured by its entry alone, which [`Config::plane_instances`]
    /// answers (`req1-iam-community.md` Host, several Planes of one kind).
    pub fn with_instanced_section(mut self, name: &'static str, plane: &'static str) -> Self {
        self.instanced_sections.push((name, plane));

        self
    }

    /// Whether `value`, the section `name`, is a list of spaces, read entry by entry.
    fn instanced(&self, name: &str, value: &Value) -> bool {
        value.is_sequence()
            && self
                .instanced_sections
                .iter()
                .any(|(instanced, _)| *instanced == name)
    }

    /// Supplies the process's own stop signals: what the start waits for when no shutdown signal
    /// was composed and the configuration asks for no recovery drain.
    pub fn with_process_shutdown<F>(mut self, listen: F) -> Self
    where
        F: Fn() -> BoxFuture<'static, ()> + Send + Sync + 'static,
    {
        self.process_shutdown = Some(Box::new(listen));

        self
    }

    /// Supplies how a request to reload is heard: called with the reload handler for exactly as
    /// long as the server runs, its task aborted on every way out of the start.
    pub fn with_hangup_listener<F>(mut self, listen: F) -> Self
    where
        F: Fn(ReloadHandler) -> tokio::task::JoinHandle<()> + Send + Sync + 'static,
    {
        self.hangup_listener = Some(Box::new(listen));

        self
    }

    /// Supplies how this Host, as a member, reaches the Control Planes its spaces follow: each
    /// session with the token of the space it acts for (`req1-iam-community.md` Memberships).
    pub fn with_peer_connector<F>(mut self, connect: F) -> Self
    where
        F: Fn(
                &Config,
                &permguard_core::ServerContext<'_>,
            ) -> Result<Arc<dyn permguard_host::membership::member::Connector>>
            + Send
            + Sync
            + 'static,
    {
        self.peer_connector = Some(Box::new(connect));

        self
    }

    /// Supplies how this Host reaches the Audit and Inventory Plane its platform record names when
    /// they run in another process: enrollment, registrations, `audit.ship` and
    /// `inventory.report` on their Peer API (`req1-iam-community.md` Audit Plane, Inventory Plane).
    pub fn with_shared_peers<F>(mut self, reach: F) -> Self
    where
        F: Fn(
                &Config,
                &permguard_core::ServerContext<'_>,
            )
                -> Result<Arc<dyn permguard_host::membership::registration::host::SharedPeers>>
            + Send
            + Sync
            + 'static,
    {
        self.shared_peers = Some(Box::new(reach));

        self
    }

    /// Supplies the client that reads a space's X.509-SVID from the Workload API, and the published
    /// Identity Sources whose rules give that space its identifier: without it, a space proved by
    /// an SVID stops the start.
    pub fn with_svid_client(mut self, client: Arc<dyn SvidClient>) -> Self {
        self.svid_client = Some(client);

        self
    }

    /// Supplies the client that reads the Platform Plane's document into the platform record, and
    /// the Authority Plane's key set and status lists it names, for a Host whose Authority Plane
    /// runs in another process: every Host reads the document, so a composition without it does
    /// not start.
    pub fn with_authority_refresh<F>(mut self, refresh: F) -> Self
    where
        F: Fn(
                Arc<permguard_host::authz::AuthorityTrust>,
                AuthoritySource,
                AuthorityObserving,
            ) -> Result<Box<dyn std::any::Any + Send>>
            + Send
            + Sync
            + 'static,
    {
        self.authority_refresh = Some(Box::new(refresh));

        self
    }

    /// Supplies the listeners of the process, as the Operations API and discovery publish them.
    pub fn with_listeners<F>(mut self, report: F) -> Self
    where
        F: Fn(&Config) -> Vec<permguard_core::listener::ListenerReport> + Send + Sync + 'static,
    {
        self.listeners = Some(Box::new(report));

        self
    }

    /// Returns where the numbers this process records about itself go.
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Returns the identity this application presents as.
    pub fn identity(&self) -> &ProductIdentity {
        &self.identity
    }

    /// Returns the build metadata layer this application was composed with.
    pub fn build_settings(&self) -> &BuildSettings {
        &self.build_settings
    }

    /// Returns the server host this application runs.
    pub fn server(&self) -> &dyn ServerHost {
        self.server.as_ref()
    }

    /// Returns the store this application runs against.
    pub fn storage(&self) -> &dyn Storage {
        self.storage.as_ref()
    }

    /// Returns the audit sink this application records to.
    pub fn audit(&self) -> &dyn AuditSink {
        self.audit.as_ref()
    }

    /// Returns the secret store, when this build composed one.
    pub fn secrets(&self) -> Option<&dyn SecretStore> {
        self.secrets.as_deref()
    }

    /// Returns the services registered with this application, in registration order.
    pub fn services(&self) -> &[Box<dyn Service>] {
        &self.services
    }

    /// Assembles the context the server host and its services run against.
    ///
    /// Public because a command a downstream build adds needs the same context the `serve` command
    /// gets, without reassembling it by hand.
    pub fn context<'a>(
        &'a self,
        config: &'a Config,
        pseudonymizer: Option<&'a dyn Pseudonymizer>,
        keys: Option<Arc<dyn KeyManager>>,
    ) -> ServerContext<'a> {
        let mut context = ServerContext::new(
            self.identity,
            config,
            self.storage.as_ref(),
            self.audit.as_ref(),
        )
        .with_services(&self.services)
        .with_metrics(self.metrics.clone());

        if let Some(pseudonymizer) = pseudonymizer {
            context = context.with_pseudonymizer(pseudonymizer);
        }

        if let Some(keys) = keys {
            context = context.with_keys(keys);
        }

        context
    }

    /// Builds the way spawned work records audit events: the same sink, the same policy.
    pub fn recorder(
        &self,
        audit: &Arc<dyn AuditSink>,
        pseudonymizer: Option<&Arc<dyn Pseudonymizer>>,
    ) -> AuditRecorder {
        let recorder = AuditRecorder::new(Arc::clone(audit));

        match pseudonymizer {
            Some(policy) => recorder.with_policy(Arc::clone(policy)),
            None => recorder,
        }
    }

    /// Builds the audit destination the effective configuration names.
    pub fn audit_for(&self, config: &Config) -> Result<Arc<dyn AuditSink>> {
        let chosen = match &self.audit_factory {
            Some(factory) => factory(config)?,
            None => None,
        };

        Ok(chosen.unwrap_or_else(|| Arc::clone(&self.audit)))
    }

    /// Builds the Host's operations ring, `host.operations`, when the configuration enables it.
    pub fn keys_for(
        &self,
        config: &Config,
        rings: &permguard_host::keys::registry::Opener<'_>,
    ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>> {
        if !config.keys_enabled() {
            return Ok(None);
        }

        let factory = self
            .keys_factory
            .as_ref()
            .context("signing keys are enabled but this build composes no key manager")?;

        factory(config, rings)
    }

    /// The Host-local `audit.pseudonym` root (WP-3.3), when pseudonymisation is on: resolved
    /// from the secret store, at least 256 bits, witnessed per reference and version on the
    /// volume, and bound to this Host. A version that now yields other material refuses the start.
    pub fn pseudonym_root_for(
        &self,
        config: &Config,
        secrets: Option<&dyn SecretStore>,
        witnesses: &permguard_host::secrets::Witnesses,
        host_id: HostId,
    ) -> Result<Option<permguard_host::secrets::HostLocal>> {
        if !config.audit_pseudonym_enabled() {
            return Ok(None);
        }
        let reference = config
            .audit_pseudonym_key_ref()
            .context("audit pseudonymisation is enabled but names no secret")?;
        let secrets = secrets
            .context("audit pseudonymisation is enabled but this build resolved no secret store")?;
        let root = resolve_root(
            secrets,
            witnesses,
            reference,
            config.audit_pseudonym_key_version(),
            "the audit pseudonymisation key",
            "audit-pseudonym",
        )?;
        Ok(Some(permguard_host::secrets::HostLocal::new(root, host_id)))
    }

    /// Builds the privacy policy the effective configuration asks for: pseudonyms of principals
    /// in the records a sink renders, under the Host-local key of the resource `host`.
    ///
    /// Returns nothing when pseudonymisation is off, which is the default: principals then reach a
    /// sink masked.
    pub fn pseudonymizer_for(
        &self,
        config: &Config,
        secrets: Option<&dyn SecretStore>,
        witnesses: &permguard_host::secrets::Witnesses,
        host_id: HostId,
    ) -> Result<Option<Box<dyn Pseudonymizer>>> {
        let Some(local) = self.pseudonym_root_for(config, secrets, witnesses, host_id)? else {
            return Ok(None);
        };
        Ok(Some(Box::new(
            local
                .pseudonymizer(permguard_host::audit::HOST)
                .map_err(|error| anyhow::anyhow!("{error}"))?,
        )))
    }

    /// Builds the secret store the effective configuration names.
    pub fn secrets_for(&self, config: &Config) -> Result<Option<Box<dyn SecretStore>>> {
        match &self.secrets_factory {
            Some(factory) => factory(config),
            None => Ok(None),
        }
    }

    /// Builds the effective config for one action, from every precedence layer.
    ///
    /// Every action shares the same layered config, so a command added later needs no loading logic
    /// of its own: it declares which layers it contributes and reads the result.
    ///
    /// `config_file` is the file the action reads, when it reads one, and `command_line` what its
    /// arguments set: whoever parses the command line names both.
    pub fn config_from<I>(&self, config_file: Option<&Path>, command_line: I) -> Result<Config>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let file = match config_file {
            Some(path) => Some((path, self.load(path)?)),
            None => None,
        };
        let environment: Vec<(String, String)> = env::vars().collect();
        let command_line: Vec<(String, String)> = command_line.into_iter().collect();
        let layered =
            |file: Option<(&Path, &ConfigFile)>| self.layered(file, &environment, &command_line);
        let mut config = layered(file.as_ref().map(|(path, parsed)| (*path, parsed)))?;

        // A kind's section given as a list runs one Plane per entry, each in its own space
        // (`req1-iam-community.md` Host, several Planes of one kind): each entry is that Plane's
        // configuration, resolved as the file would be with the kind's section that entry alone.
        let mut instances: Vec<Config> = Vec::new();
        if let Some((path, parsed)) = &file {
            for (name, plane) in &self.instanced_sections {
                let Some(Value::Sequence(entries)) = parsed.section(name) else {
                    continue;
                };
                if entries.is_empty() {
                    bail!(
                        "in the configuration file {}: `{name}` is an empty list, which runs no \
                         Plane: give one entry per space, or leave the section out",
                        path.display()
                    );
                }
                let mut each = Vec::new();
                for (at, entry) in entries.iter().enumerate() {
                    let one = parsed.with_section(name, entry.clone());
                    each.push(layered(Some((path, &one))).with_context(|| {
                        format!("in entry {at} of `{name}`, the configuration of one space")
                    })?);
                }
                instances.extend(each.iter().cloned());
                config = config.with_plane_instances(plane, each);
            }
        }

        // A `PERMGUARD_*` variable no setting reads is a typo or a retired name: refused by name
        // rather than ignored (WP-2.9).
        let names: Vec<String> = env::vars().map(|(name, _)| name).collect();
        config.check_environment(names.iter().map(String::as_str))?;

        // A plane's own checks read settings too, and name a file value by its key the same way
        // (BUG-0422): on the process's configuration, and on each space's own.
        let file_inputs = match &file {
            Some((path, parsed)) => self.file_inputs(path, parsed)?,
            None => Vec::new(),
        };
        for checked in std::iter::once(&config).chain(&instances) {
            for check in &self.startup_checks {
                check(checked).map_err(|error| {
                    named_by_file(
                        error,
                        file.as_ref().map(|(path, _)| *path),
                        &file_inputs,
                        &environment,
                        &command_line,
                    )
                })?;
            }
        }

        Ok(config)
    }

    /// The configuration of every precedence layer, `file` read as its sections say: what
    /// [`Composition::config_from`] resolves once for the process and once for each space of a
    /// kind whose section is a list.
    fn layered(
        &self,
        file: Option<(&Path, &ConfigFile)>,
        environment: &[(String, String)],
        command_line: &[(String, String)],
    ) -> Result<Config> {
        let file_inputs = match file {
            Some((path, parsed)) => self.file_inputs(path, parsed)?,
            None => Vec::new(),
        };

        let mut config = Config::from_layers(
            self.build_settings,
            self.declared_settings.clone(),
            Layers::new()
                .with_file(file_inputs.clone())
                .with_environment(environment.to_vec())
                .with_command_line(command_line.to_vec()),
        )
        .map_err(|error| {
            named_by_file(
                error,
                file.map(|(path, _)| path),
                &file_inputs,
                environment,
                command_line,
            )
        })?;
        if let Some(planes) = &self.planes {
            config = config.with_planes(planes.iter().copied());
        }

        // Anything structured — the tasks a mirroring plane narrows — arrives through
        // `with_structured_section`, claimed by whoever owns the section.
        if let Some((path, parsed)) = file {
            // The public grants are relaxations like any other (BUG-0202, BUG-0318): checked
            // against the profile before anything binds, naming the entry the profile refuses,
            // and published in the assurance block when they stand.
            let auth = parsed
                .host_auth_knowing(&self.plane_operations(&config))
                .with_context(|| format!("in the configuration file {}", path.display()))?;
            auth.check(&config.assurance()).map_err(|refused| {
                anyhow::anyhow!("in the configuration file {}: {refused}", path.display())
            })?;
            for relaxation in auth.relaxations() {
                config = config.with_host_relaxation(relaxation);
            }
        }

        match file {
            Some((path, parsed)) => self.apply_sections(config, path, parsed),
            None => Ok(config),
        }
    }

    /// The Planes this Host runs under `config`, each with its configuration and its space's
    /// credential settings: one for a kind whose section is a mapping, one per entry of a kind
    /// whose section is a list (`req1-iam-community.md` Host, several Planes of one kind).
    fn plane_configs(
        &self,
        config: &Config,
    ) -> Vec<(&'static str, permguard_host::credential::Space, Arc<Config>)> {
        let mut planes = Vec::new();
        for (plane, space) in permguard_host::credential::PLANES {
            if !self.runs_plane(config, plane)
                || !permguard_core::planes::discovery::plane_enabled(config, plane)
            {
                continue;
            }
            match config.plane_instances(plane) {
                [] => planes.push((plane, space, Arc::new(config.clone()))),
                instances => planes.extend(
                    instances
                        .iter()
                        .map(|instance| (plane, space, Arc::new(instance.clone()))),
                ),
            }
        }
        planes
    }

    /// Reads and parses the configuration file, rejecting sections nothing in this build accounts for.
    pub fn load(&self, config_file: &Path) -> Result<ConfigFile> {
        let file = ConfigFile::load(config_file)?;

        file.reject_unknown_sections(self.claimed_sections.iter().map(String::as_str))
            .with_context(|| format!("parsing the configuration file {}", config_file.display()))?;

        Ok(file)
    }

    /// Parses every registered section the file declares and keeps it on the config.
    fn apply_sections(
        &self,
        mut config: Config,
        config_file: &Path,
        file: &ConfigFile,
    ) -> Result<Config> {
        for (name, parse) in &self.section_parsers {
            let Some(value) = file.section(name) else {
                continue;
            };
            if self.instanced(name, value) {
                continue;
            }

            config = parse(config, value)
                .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        }

        Ok(config)
    }

    /// The configuration-file layer, typed settings plus whatever the registered readers contribute.
    fn file_inputs(&self, config_file: &Path, file: &ConfigFile) -> Result<Vec<(String, String)>> {
        let mut settings = file.settings();

        for (name, reader) in &self.section_readers {
            let Some(section) = file.section(name) else {
                continue;
            };
            // A list of spaces is read entry by entry, each into a configuration of its own.
            if self.instanced(name, section) {
                continue;
            }

            settings.extend(reader(section).with_context(|| {
                format!(
                    "reading the `{name}` section of the configuration file {}",
                    config_file.display()
                )
            })?);
        }

        Ok(settings)
    }

    /// Validates that the effective config can start a server, announces the build, then runs the
    /// composed server host.
    ///
    /// The banner is rendered only for the `terminal` format. In `json` the output stream belongs to a
    /// log pipeline, and six lines of ASCII art in the middle of it are something a parser has to be
    /// told to ignore. What the banner says that matters — which build this is — is said by the build
    /// record instead, which every format gets.
    pub async fn serve(
        &self,
        config: &Config,
        config_file: &Path,
        out: &mut dyn Write,
    ) -> Result<()> {
        // On the heap: a binary awaits this on its first thread, whose stack is a megabyte on
        // Windows, and the whole start held on that stack overflowed it there.
        Box::pin(self.serve_composed(config, config_file, out)).await
    }

    async fn serve_composed(
        &self,
        config: &Config,
        config_file: &Path,
        out: &mut dyn Write,
    ) -> Result<()> {
        let admission::Admitted { shutdown, declared } = self.admit(config)?;
        let storage = self.open_storage(config, config_file)?;
        let identified = self.open_identity(&storage, out)?;
        let capabilities = self.open_capabilities(&declared, &storage, &identified)?;
        let Prepared {
            mut tasks,
            registering,
            zone_keys,
            memberships,
            context:
                HostContext {
                    server: mut context,
                    recovery: bootstrap_principal,
                    restored,
                    authority,
                    recorder,
                    ..
                },
            ..
        } = self
            .prepare(config_file, &declared, &storage, &identified, &capabilities)
            .await?;
        let (config, placed) = (&identified.config, &identified.placed);
        let (rings, slots) = (&capabilities.rings, &capabilities.slots);
        let (sides, host_streams) = (
            &capabilities.memberships.sides,
            &capabilities.planes.streams,
        );
        let served_locally = &permguard_host::membership::contracts::POLICY_MIRROR;
        let mut host = permguard_host::composition::Host::builder()
            .audit(recorder)
            .authorization(Arc::clone(&authority.authorization))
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
                Arc::clone(&identified.trails)
                    as Arc<dyn permguard_host::holds::trail::SecurityTrail>,
            )))
            .watch_hub(Arc::clone(&memberships.hub));
        // Each stream lives in the space of the Plane that opened it (Host Space Capabilities,
        // Streams), and only the Plane of that space reaches it.
        for (space, served) in host_streams.by_space() {
            host = host.space_streams(
                space,
                Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
            );
        }
        // A Plane that runs in no space reaches those it opened itself.
        for (plane, served) in host_streams.of_no_space() {
            host = host.plane_streams(
                plane,
                Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
            );
        }
        // The zone keys each side received as a member as its receipts stand now, and those the
        // Control Plane's space of this Host derives for every purpose none delivered: a Data
        // Plane keys with its coordinator's keys, so its records compare with that coordinator's
        // (BUG-0344, DEC-0035). The zone pass reloads them at every change (iteration 05,
        // decision C11), so a key received later serves at once.
        crate::zone::reload(
            sides,
            &zone_keys.received,
            &zone_keys.keyrings,
            zone_keys.own.as_ref(),
        )
        .context("reading the delivered zone keys")?;
        host = host.zone_keyring(Arc::clone(&zone_keys.keyrings.host));
        // The Host's own ring, for the one Plane artifact on it whose payload the Host writes, an
        // export manifest (WP-7.10): the composition refuses any other.
        if let Some(ring) = &rings.operations {
            let keys = Arc::clone(ring) as Arc<dyn KeyManager>;
            host = host.ring(permguard_host::composition::HOST_OPERATIONS, keys);
        }
        // A Host running both Planes mirrors its own Control Plane through a local task beside
        // its memberships' (WP-7.7): no configured URL, its own `control.attest` the pinned set.
        let both_planes_mirror = sides.coordinating().next().is_some()
            && sides.following().next().is_some()
            && config.mirrors_enabled();
        let local_mirror = both_planes_mirror
            .then(|| rings.kept(served_locally.ring))
            .flatten();
        // The slot of the one Control Plane of a Host serves the local task of a Host running
        // both Planes (WP-7.7).
        let local_mirror_slot = memberships
            .task_slots
            .of_the_only_space((served_locally.task_type, served_locally.version));
        if both_planes_mirror && local_mirror.is_none() {
            tracing::warn!(
                event.name = "sync.local_unavailable",
                component = "server",
                "this process hosts both Planes and mirrors, but its Control Plane signs under no \
                 `control.attest` ring: its own ledgers cannot be verified, so it does not mirror them"
            );
        }
        host = host.authority_trust(Arc::clone(&authority.trust));
        if let Backend::Volume(volume) = storage.backend.open() {
            host = host.volume(volume);
        }
        // Each Plane's space, from the Host's registry: every handle a Plane is given acts in it.
        for placed in by_key(placed) {
            host = host.space(placed.key, placed.space.clone());
        }
        // Each space's key sets rotate with the Host's other rings, and sign for the Plane of that
        // space alone.
        for (plane_id, ring, keys) in &rings.of_spaces {
            let (plane_id, ring) = (*plane_id, *ring);
            let keys: Arc<dyn KeyManager> = Arc::clone(keys) as _;
            context = context.with_maintained_ring(
                permguard_host_core::rings::in_space(plane_id, ring.as_str()),
                Arc::clone(&keys),
            );
            host = host.space_ring(plane_id, ring, keys);
        }
        // A Plane in no space signs under the Host's ring of its own name, which rotates with
        // the others.
        for (ring, keys) in &rings.of_no_space {
            let keys: Arc<dyn KeyManager> = Arc::clone(keys) as _;
            context = context.with_maintained_ring(ring.as_str(), Arc::clone(&keys));
            host = host.ring(*ring, keys);
        }
        // Each space its own side of the memberships (Host Space Capabilities, Membership sides):
        // a Control Plane's space serves its members through its own slots, its own receipts and
        // the members it coordinates; a Data Plane's space mirrors through the tasks of its own
        // memberships, and the local task's beside them when the Host runs one Control Plane
        // (WP-7.2a, WP-7.7), and keys with what its side received.
        for side in sides.iter() {
            let plane_id = side.space.plane_id();
            let own = memberships.api.as_ref().map(|api| {
                Arc::new(permguard_host::composition::SpaceSide {
                    api: Arc::clone(api),
                    space: plane_id,
                })
            });
            let mut members = permguard_host::composition::SpaceMembers {
                zone_keys: zone_keys
                    .keyrings
                    .spaces
                    .iter()
                    .find(|(space, _)| *space == plane_id)
                    .map(|(_, keyring)| Arc::clone(keyring)),
                // On the shared backend a tenant's secrets are rows the space's deletion removes;
                // on a volume its directory goes whole.
                secrets: storage
                    .backend
                    .shared()
                    .and_then(|_| capabilities.memberships.secrets.get(&plane_id).cloned()),
                ..permguard_host::composition::SpaceMembers::default()
            };
            if side.coordinates() {
                members.task_slots = memberships.task_slots.of(&plane_id);
                members.serving =
                    own.map(|own| own as Arc<dyn permguard_host::composition::ServingMembers>);
                members.run_receipts = slots.run_receipts.get(&plane_id).cloned();
                members.tenant_fences = slots.fences.get(&plane_id).cloned();
                members.revoked_hosts = slots.revocations.get(&plane_id).cloned();
                members.registrations = slots.registrations.get(&plane_id).cloned();
                // Its open task sessions, what its registrar tells a clone by (SEC-007).
                members.sessions = memberships.live.get(&plane_id).map(|live| {
                    Arc::clone(live)
                        as Arc<dyn permguard_host::membership::registration::registrar::Sessions>
                });
            } else {
                let tasks = own.map(|own| own as Arc<dyn permguard_host::composition::MirrorTasks>);
                members.mirror_tasks = match (&local_mirror, &local_mirror_slot) {
                    (Some(attest), Some(slot)) => Some(Arc::new(
                        permguard_host::membership::local::LocalMirrors::new(
                            tasks,
                            identified.identity.host_id(),
                            Arc::clone(slot)
                                as Arc<dyn permguard_host::membership::task::TaskHandler>,
                            Arc::clone(attest),
                        ),
                    )
                        as Arc<dyn permguard_host::composition::MirrorTasks>),
                    _ => tasks,
                };
                members.import_receipts = slots.import_receipts.get(&plane_id).cloned();
            }
            host = host.space_members(plane_id, members);
        }
        if let Some(api) = memberships.api {
            host = host
                // The garbage-collection jobs the Planes provide to the Operations API (WP-7.11b).
                .gc_jobs(api.gc_jobs())
                // The presentation and ring statements a pinning caller reads (iteration 06, D9).
                .presenter(Arc::clone(&api) as Arc<dyn permguard_host::composition::Presenter>);
        } else {
            // No Operations API listener: the Host is still presented, from the identity and the
            // rings the key registry holds, or no workspace pinning it could pull from this Server.
            host = host.presenter(
                Arc::clone(&rings.registry) as Arc<dyn permguard_host::composition::Presenter>
            );
        }
        // A Plane in no space fills its tasks' slots, which every coordinating space routes to.
        for ((task, version), slot) in memberships.task_slots.of_the_spaceless() {
            host = host.task_slot(*task, *version, Arc::clone(slot));
        }
        let host = host.build();
        // On a member, a Host that follows a coordinator and is none itself, its bootstrap principal
        // is watched, whatever surface it reaches: every use once joined is audited and reported,
        // and the report cleared on a tick (WP-12.4).
        let members_joined: Arc<dyn permguard_host::authz::bootstrap::Joined> =
            Arc::new(sides.clone());
        let is_member = sides.following().next().is_some() && sides.coordinating().next().is_none();
        if is_member {
            match (context.authenticator(), bootstrap_principal) {
                (Some(inner), Some(principal)) => {
                    let watch = Arc::new(permguard_host::authz::bootstrap::BootstrapWatch::new(
                        inner,
                        principal,
                        Arc::clone(&members_joined),
                        Some(Arc::clone(&identified.trails)),
                        context.health().clone(),
                        Arc::clone(&storage.time),
                    ));
                    context = context.with_authenticator(
                        Arc::clone(&watch) as Arc<dyn permguard_core::authz::Authenticator>
                    );
                    tasks.spawn("the recovery principal's watch", async move {
                        let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
                        loop {
                            every.tick().await;
                            watch.expire();
                        }
                    });
                }
                (_, None) if members_joined.memberships() == 0 => tracing::warn!(
                    event.name = "host.bootstrap_missing",
                    component = "server",
                    "this member has no bootstrap principal and no membership: nobody administers \
                     it; commit one offline (`permguard host grants bootstrap`)"
                ),
                _ => {}
            }
        }
        // Every selected Plane registers before any service starts, so its state opens with its
        // handles in place, and two Planes claiming one thing stop the start. A kind whose
        // section is a list registers once per entry, each Plane under its key and in its space.
        for declare in &self.plane_declarations {
            let Some((plane, _, _)) = declare(config) else {
                continue;
            };
            for instance in instances_of(plane, placed, config) {
                let Some((_, required, declaration)) = declare(&instance.config) else {
                    continue;
                };
                let key = instance.key;
                // Listed from here on, in Bootstrap: a Plane is never omitted from what the Host
                // reports, whatever it binds later.
                context.health().lifecycle().enter(
                    key,
                    permguard_core::lifecycle::Kind::Plane,
                    required,
                    permguard_core::lifecycle::Phase::Bootstrap,
                );
                // A Plane whose space a `dr` restore left awaiting `restore reconcile` stays in
                // Load, its domain routes answering `restore_not_reconciled`, until reconcile has
                // run.
                if let (Some(restored), Some(space)) = (&restored, instance.space)
                    && restored.awaits(space.plane_id())
                {
                    context.health().lifecycle().wait(
                        key,
                        permguard_host::restore::RESTORE_NOT_RECONCILED,
                        format!(
                            "restored from a snapshot ({}): the space {} serves only once \
                             `restore reconcile` has run",
                            restored.mode.as_str(),
                            space.plane_id()
                        ),
                        std::time::SystemTime::now(),
                    );
                }
                let registration = host
                    .register_in(key, declaration)
                    .with_context(|| format!("registering the {key} plane with the Host"))?;
                context = context
                    .with_plane_handles(key, Arc::new(registration))
                    .with_plane_instance(
                        plane,
                        permguard_core::PlaneInstance {
                            key,
                            config: instance.config,
                            state: capabilities.planes.states.get(key).cloned().flatten(),
                        },
                    );
            }
        }

        // A graceful stop ships what its Audit Plane has not acknowledged and ends this boot's
        // `audit.ship` sessions first, while the Planes still serve, an Audit Plane of this process
        // among them, so the next boot registers at once and the Host is behind on nothing; a crash
        // says nothing and keeps the clone window (D-941).
        // A Host stops, too, when the first document it reads names no source of a credential it
        // holds (SEC-054): it refuses to start, saying why.
        let mut infrastructure_refused = authority.refused;
        let asked = std::sync::OnceLock::new();
        // The stop signal alone: the host marks itself not ready the moment it resolves, before
        // the close below waits on any other process, and bounds that close (req5 P2).
        let shutdown = Box::pin(async {
            let refused = async {
                // No credential is checked on this Host when nothing can send: it never stops so.
                if infrastructure_refused
                    .wait_for(|refused| *refused)
                    .await
                    .is_err()
                {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = shutdown => {}
                () = refused => {}
            }
            let _ = asked.set(tokio::time::Instant::now());
        }) as permguard_core::BoxFuture<'_, ()>;
        let closing = Box::pin(async move {
            if let Some(registering) = registering {
                registering.close(config.shutdown_closing_timeout()).await;
            }
        }) as permguard_core::BoxFuture<'_, ()>;
        let outcome = self.server.run_closing(&context, shutdown, closing).await;
        // A stop asked has one budget for all of it. A start that failed has used its own to
        // release what it started: what is left of it here is the least a release is given.
        let deadline = match asked.get() {
            Some(asked) => *asked + config.shutdown_timeout(),
            None => tokio::time::Instant::now() + permguard_core::config::MIN_SHUTDOWN_RELEASE,
        };
        let outcome = ended(outcome, tasks.finish(deadline).await);
        if let Some(reason) = authority
            .platform
            .as_ref()
            .and_then(|platform| platform.stop_reason())
        {
            outcome?;
            bail!("{reason}");
        }

        outcome
    }
}

/// How a run that answered `outcome` ended, once `left`, the tasks still running at the end of its
/// budget, are told: a stop that left one is incomplete, and a failure stays the failure it was.
fn ended(outcome: Result<()>, left: Vec<&'static str>) -> Result<()> {
    if left.is_empty() {
        return outcome;
    }
    tracing::warn!(
        event.name = "server.tasks_left",
        component = "server",
        tasks = %left.join("; "),
        "what runs beside the server did not end within the shutdown budget"
    );
    outcome?;
    Err(anyhow::Error::new(permguard_core::IncompleteDrain {
        unfinished: left
            .into_iter()
            .map(|task| format!("{task}: still running when the shutdown budget ran out"))
            .collect(),
    }))
}

/// Whether the Plane of `declaration` is of a kind the workspace does not know, which runs in no
/// space.
fn runs_in_no_space(declaration: &Declaration) -> bool {
    permguard_host::credential::Space::of_plane(declaration.plane()).is_none()
}

/// A refusal that names settings the configuration file set, said by the file and the key the
/// operator wrote, never only by an environment variable they did not set (BUG-0121, BUG-0177).
/// Applied to every refusal that reads the settings: the layers' own and each plane's startup
/// checks (BUG-0422). A setting the environment or the command line also states is theirs.
fn named_by_file(
    error: anyhow::Error,
    file: Option<&Path>,
    file_inputs: &[(String, String)],
    environment: &[(String, String)],
    command_line: &[(String, String)],
) -> anyhow::Error {
    // A value refused from the file is reported by the file and the key the operator
    // wrote, never only by an environment variable they did not set (BUG-0121).
    let Some(path) = file else {
        return error;
    };
    let mut said = format!("{error:#}");
    // Every name the message carries that the file set, each by its own key: a refusal
    // that weighs two settings names both as the operator wrote them (BUG-0177). Longest
    // first, and only as a whole name: `PERMGUARD_LOG` is inside `PERMGUARD_LOG_LEVEL`.
    let mut from_file: Vec<&(String, String)> = file_inputs
        .iter()
        .filter(|(key, _)| {
            whole_name_at(&said, key).is_some()
                && !environment.iter().any(|(set, _)| set == key)
                && !command_line.iter().any(|(set, _)| set == key)
        })
        .collect();
    if from_file.is_empty() {
        return error;
    }
    from_file.sort_by_key(|(key, _)| std::cmp::Reverse(key.len()));
    let text = std::fs::read_to_string(path).ok();
    for (key, value) in from_file {
        let Some(at) = whole_name_at(&said, key) else {
            continue;
        };
        let yaml = text
            .as_deref()
            .and_then(|text| permguard_core::config_file::yaml_key_of(text, key, value));
        let named = match yaml {
            Some(yaml) => format!(
                "`{yaml}` in the configuration file {} ({key})",
                path.display()
            ),
            None => format!("{key}, set in the configuration file {}", path.display()),
        };
        said.replace_range(at..at + key.len(), &named);
    }
    anyhow::anyhow!("{said}")
}

/// Where `name` first stands in `text` as a whole setting name, not inside a longer one: neither
/// preceded nor followed by a character a setting name carries.
fn whole_name_at(text: &str, name: &str) -> Option<usize> {
    let carried = |character: char| {
        character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
    };
    let mut from = 0;
    while let Some(found) = text[from..].find(name) {
        let at = from + found;
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        if !before.is_some_and(carried) && !after.is_some_and(carried) {
            return Some(at);
        }
        from = at + name.len();
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A task left running makes a clean stop incomplete, which exits 75, and names it; a failure
    /// stays the one it was.
    #[test]
    fn iso_014_a_task_left_running_is_an_incomplete_stop() {
        ended(Ok(()), Vec::new()).expect("nothing left");
        let left = ended(Ok(()), vec!["the audit sweep"]).expect_err("one is left");
        assert_eq!(
            left.downcast_ref::<permguard_core::IncompleteDrain>(),
            Some(&permguard_core::IncompleteDrain {
                unfinished: vec![
                    "the audit sweep: still running when the shutdown budget ran out".to_owned()
                ],
            })
        );
        let failed = ended(Err(anyhow::anyhow!("no port")), vec!["the audit sweep"]);
        assert_eq!(failed.expect_err("it failed").to_string(), "no port");
    }
}
