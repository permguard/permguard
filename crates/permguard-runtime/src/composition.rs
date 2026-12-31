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

use std::env;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::identifier::{HostId, Uuid};

use permguard_core::{
    AuditRecorder, AuditSink, BoxFuture, BuildSettings, Catalog, Config, ConfigFile, ConfigSection,
    KeyManager, Layers, LogFormat, Metrics, ProductIdentity, Pseudonymizer, SecretStore,
    ServerContext, ServerHost, Service, Storage, Value,
};

use permguard_offline::custodian_for;
use permguard_offline::keys::resolve_root;

use crate::banner::Banner;
use crate::tasks::Tasks;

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

/// What `authorization_for` opens on the volume: the authorization every Plane and the Host
/// listener decide with, the authenticator in front of it, the Authority Plane's key set and lists
/// tokens verify under, and the recovery principal's commitment.
struct HostAuthz {
    authorization: Arc<permguard_host::authz::Authorization>,
    authenticator: Arc<dyn permguard_core::authz::Authenticator>,
    /// The Authority Plane's key set and status lists, as this Host holds them.
    trust: Arc<permguard_host::authz::AuthorityTrust>,
    bootstrap: Arc<dyn permguard_host::authz::BootstrapStore>,
}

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

/// Builds the key set of one Plane's space (`req1-iam-community.md` Keys): the ring of that space
/// alone, `spaces/<plane_id>/keys/<set>`, opened, bound by the identity naming the space and
/// recorded by the audit.
type SpaceRingFactory = Box<
    dyn Fn(
            &Config,
            &permguard_host::keys::registry::Opener<'_>,
            permguard_host_core::ids::PlaneId,
        ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>>
        + Send
        + Sync,
>;

/// Builds the catalog of zones and ledgers a deployment keeps, from its effective configuration.
type CatalogFactory = Box<dyn Fn(&Config, &Path) -> Result<Option<Arc<dyn Catalog>>> + Send + Sync>;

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
type PlaneDeclarationFactory = Box<
    dyn Fn(&Config) -> Option<(&'static str, bool, permguard_host::composition::Declaration)>
        + Send
        + Sync,
>;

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
    catalog_factory: Option<CatalogFactory>,
    shared_backend: Option<SharedBackendFactory>,
    control_signing_keys_factory: Option<SpaceRingFactory>,
    data_signing_keys_factory: Option<SpaceRingFactory>,
    audit_factory: Option<AuditSinkFactory>,
    checkpoint_witness: Option<Arc<dyn permguard_host::audit::checkpoint::CheckpointWitness>>,
    plane_declarations: Vec<PlaneDeclarationFactory>,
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
            catalog_factory: None,
            shared_backend: None,
            control_signing_keys_factory: None,
            data_signing_keys_factory: None,
            audit_factory: None,
            checkpoint_witness: None,
            plane_declarations: Vec::new(),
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

    /// Supplies how this build keeps zones and ledgers.
    /// Names how the `attest` set of each Control Plane's space is built.
    pub fn with_control_signing_keys_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(
                &Config,
                &permguard_host::keys::registry::Opener<'_>,
                permguard_host_core::ids::PlaneId,
            ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>>
            + Send
            + Sync
            + 'static,
    {
        self.control_signing_keys_factory = Some(Box::new(factory));

        self
    }

    /// Names how the `attest` set of each Data Plane's space is built.
    pub fn with_data_signing_keys_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(
                &Config,
                &permguard_host::keys::registry::Opener<'_>,
                permguard_host_core::ids::PlaneId,
            ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>>
            + Send
            + Sync
            + 'static,
    {
        self.data_signing_keys_factory = Some(Box::new(factory));

        self
    }

    pub fn with_catalog_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(&Config, &Path) -> Result<Option<Arc<dyn Catalog>>> + Send + Sync + 'static,
    {
        self.catalog_factory = Some(Box::new(factory));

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

    /// Supplies what a Plane declares to the Host, registered before any service starts: its
    /// handles reach it through [`ServerContext::plane_handles`] and nothing else.
    /// Whether `config` selects the Plane `id` among the ones this build declares.
    /// Whether this Host is a member: it runs a Data Plane and no Control Plane, so it joins a
    /// coordinator rather than coordinating.
    fn is_member(&self, config: &Config) -> bool {
        self.runs_plane(config, "data") && !self.runs_plane(config, "control")
    }

    /// Opens the rings of their own the selected Planes declare a signer on (HX-3): the default
    /// custody, the configured ring policy, Ed25519 as the first-party Planes' rings.
    fn plane_rings(
        &self,
        config: &Config,
        opener: &permguard_host::keys::registry::Opener<'_>,
        spaces: Option<&std::collections::BTreeMap<&'static str, permguard_host::spaces::Space>>,
    ) -> Result<
        Vec<(
            permguard_host_core::ids::PlaneId,
            permguard_host::composition::RingId,
            Arc<permguard_host::keys::ring::Ring>,
        )>,
    > {
        let mut opened = Vec::new();
        for (plane, _, declaration) in self
            .plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
        {
            // Each space the Plane runs in holds its own copy of each of its rings.
            let held_in = spaces
                .into_iter()
                .flatten()
                .filter(|(key, _)| key.split('/').next() == Some(plane))
                .map(|(_, space)| space.plane_id());
            for plane_id in held_in {
                for ring in declaration.own_rings() {
                    let name = permguard_host_core::rings::in_space(plane_id, ring.as_str());
                    let ring_of_space = opener
                        .open(
                            name,
                            permguard_host::identity::Suite::Ed25519Sha256V1,
                            permguard_offline::factories::ring_policy(config),
                        )
                        .with_context(|| format!("opening the {name} key ring"))?;
                    opened.push((plane_id, ring, ring_of_space));
                }
            }
        }
        Ok(opened)
    }

    /// Opens the rings of their own the selected Planes of a kind the workspace does not know
    /// declare a signer on (HX-3): such a Plane, one a build assembles from the kit beside the
    /// open-source ones, runs in no space, since a space is one of the partition's kinds, so each
    /// of its rings is the Host's, under the ring's own name, as every Plane's was before spaces.
    fn spaceless_plane_rings(
        &self,
        config: &Config,
        opener: &permguard_host::keys::registry::Opener<'_>,
    ) -> Result<
        Vec<(
            permguard_host::composition::RingId,
            Arc<permguard_host::keys::ring::Ring>,
        )>,
    > {
        let mut rings: Vec<permguard_host::composition::RingId> = self
            .plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .filter(|(plane, _, _)| permguard_host::credential::Space::of_plane(plane).is_none())
            .flat_map(|(_, _, declaration)| declaration.own_rings())
            .collect();
        rings.sort();
        rings.dedup();
        rings
            .into_iter()
            .map(|ring| {
                let opened = opener
                    .open(
                        ring.as_str(),
                        permguard_host::identity::Suite::Ed25519Sha256V1,
                        permguard_offline::factories::ring_policy(config),
                    )
                    .with_context(|| format!("opening the {} key ring", ring.as_str()))?;
                Ok((ring, opened))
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

    fn runs_plane(&self, config: &Config, id: &str) -> bool {
        self.plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .any(|(plane, _, _)| plane == id)
    }

    pub fn with_plane_declaration<F>(mut self, declare: F) -> Self
    where
        F: Fn(&Config) -> Option<(&'static str, bool, permguard_host::composition::Declaration)>
            + Send
            + Sync
            + 'static,
    {
        self.plane_declarations.push(Box::new(declare));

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

    /// Builds the catalog the effective configuration names, kept in `data`, the Control Plane's
    /// data in its space, when this build composes one.
    pub fn catalog_for(&self, config: &Config, data: &Path) -> Result<Option<Arc<dyn Catalog>>> {
        match &self.catalog_factory {
            Some(factory) => factory(config, data),
            None => Ok(None),
        }
    }

    /// Builds the `attest` set of the Control Plane's space `space`, when this build composes one.
    pub fn control_signing_keys_for(
        &self,
        config: &Config,
        rings: &permguard_host::keys::registry::Opener<'_>,
        space: permguard_host_core::ids::PlaneId,
    ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>> {
        match &self.control_signing_keys_factory {
            Some(factory) => factory(config, rings, space),
            None => Ok(None),
        }
    }

    /// Builds the `attest` set of the Data Plane's space `space`, when this build composes one.
    pub fn data_signing_keys_for(
        &self,
        config: &Config,
        rings: &permguard_host::keys::registry::Opener<'_>,
        space: permguard_host_core::ids::PlaneId,
    ) -> Result<Option<Arc<permguard_host::keys::ring::Ring>>> {
        match &self.data_signing_keys_factory {
            Some(factory) => factory(config, rings, space),
            None => Ok(None),
        }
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

    /// The Host identity of `volume`: opened when provisioned; provisioned here only under the
    /// `development` profile, refused otherwise until `permguard host identity provision` ran
    /// (owner decision of 2026-10-08); matched to `host.identity.witness`, which the
    /// `production` profile and above require. Answers whether this start provisioned it.
    /// What the file backend judges of the volume it claimed before anything opens on it: a
    /// restore it must not serve, the clock's high-water mark it keeps, the filesystem's probe
    /// and the tuple's qualification, the Host's quota, and the layouts this build reads.
    fn opened_volume(
        &self,
        config: &Config,
        volume: &permguard_host_core::storage::volume::Volume,
        storage: &permguard_core::volume::VolumeConfig,
    ) -> Result<(
        Arc<permguard_host::time::TimeGuard>,
        permguard_host_core::storage::qualify::Standing,
        permguard_host_core::storage::quota::Quota,
    )> {
        // A volume restored for forensics is never served, nor one a `clone` run left under way
        // (D-1166); another restore is logged (WP-7.9).
        if let Some(reason) = permguard_host::restore::serving_refused(volume)
            .with_context(|| format!("reading the restore of {}", config.working_dir().display()))?
        {
            bail!("{reason}");
        }
        if let Some(restored) = permguard_host::restore::marked(volume)
            .with_context(|| format!("reading the restore of {}", config.working_dir().display()))?
        {
            tracing::info!(
                event.name = "volume.restored",
                mode = restored.mode.as_str(),
                generation = restored.generation,
                "this volume was restored: every remote task opens its session for a fresh lease"
            );
        }

        // The Host's one time service (WP-2.12), opened against the high-water mark the volume
        // keeps: a clock set back across a restart is in anomaly from here on.
        let mark = permguard_host::time::files::FileClockMark::open(volume).with_context(|| {
            format!(
                "opening the clock's high-water mark on {}",
                volume.host().path().display()
            )
        })?;
        let time = time_guard(config, Arc::new(mark)).with_context(|| {
            format!(
                "opening the clock's high-water mark on {}",
                volume.host().path().display()
            )
        })?;

        // The filesystem prerequisites probed and the volume's tuple qualified (WP-1.3, TS-5): a
        // failed probe is refused under every profile, an unqualified, incomplete or stale record
        // from `production`. Discovery publishes the qualification and its evidence id only.
        let standing = qualify_volume(volume, storage, config.assurance().profile(), time.now())
            .with_context(|| {
                format!(
                    "qualifying the volume at {} for the `{}` profile",
                    config.working_dir().display(),
                    config.assurance().profile()
                )
            })?;

        // The Host's quota and emergency floor (BUG-0062): the volume measured now when the Host has
        // a quota, and judged by a pass once the Host serves.
        let host_quota = crate::storage_quota::for_volume(volume, storage).with_context(|| {
            format!(
                "opening the storage quota of the volume at {}",
                config.working_dir().display()
            )
        })?;
        // Every write of this volume through the storage primitives is charged to it from here
        // on, whichever crate writes (BUG-0062).
        permguard_host_core::storage::gate::install(volume.root(), host_quota.clone());

        // No layout this build does not read is served at all (WP-1.9): the rings' own, which
        // this build lays out (WP-3.1), and those of the Planes it runs, each at the one version
        // it reads, and no other subsystem.
        let mut layouts = permguard_host::keys::home::layouts();
        layouts.extend(
            self.plane_declarations
                .iter()
                .filter_map(|declare| declare(config))
                .flat_map(|(_, _, declaration)| declaration.own_layouts().to_vec()),
        );
        permguard_host_core::storage::layout::check_servable(volume, &layouts).with_context(
            || format!("checking the layouts on {}", config.working_dir().display()),
        )?;
        Ok((time, standing, host_quota))
    }

    fn host_identity_for(
        &self,
        config: &Config,
        volume: &permguard_host_core::storage::volume::Volume,
        time: &Arc<permguard_host::time::TimeGuard>,
        custodian: &Arc<permguard_host::keys::custody::Custodian>,
    ) -> Result<(
        Arc<permguard_host::identity::Identity>,
        bool,
        Config,
        permguard_host::keys::custody::Prepared,
    )> {
        use permguard_host::identity::{self, Identity, IdentityError};
        use permguard_host_core::rings::HOST_IDENTITY;

        let (_, keys) = identity::directories(volume).with_context(|| {
            format!(
                "opening the identity directory on {}",
                volume.host().path().display()
            )
        })?;
        // A reset a crash interrupted is completed offline before the Host starts: its INIT may
        // already be gone, and provisioning over it would leave the old keys and rings behind.
        if identity::reset::marked(volume)
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .is_some()
        {
            bail!(
                "an identity reset began on this volume and did not complete: run `permguard host \
                 identity reset run --volume {}` to complete it",
                volume.root().display()
            );
        }
        let witness = permguard_host::identity::witness_of(volume)
            .map_err(|error| anyhow::anyhow!("{error}"))
            .context("reading the Host identity's INIT")?;
        // Before anything is written to the identity: its custody, a relaxation of the Host the
        // profile may forbid (owner decision of 2026-10-08, until the custody providers of
        // WP-3.2), and its witness, which a replaced or rolled-back volume fails.
        let config = custody_checked(config, custodian)?;
        // The identity's keys through its custody's provider (WP-3.2): a `file` custody seals a
        // key it finds in plaintext, and rewraps one the previous KEK wrapped, before it opens.
        let stored = identity::stored_public(
            permguard_host_core::storage::Dir::open(keys.path())
                .context("opening the identity's keys")?,
        );
        let mut prepared = permguard_host::keys::custody::Prepared::default();
        let (opened, provisioned) = if witness.is_some() {
            let host_id = identity::host_id_of(volume)
                .map_err(|error| anyhow::anyhow!("{error}"))?
                .context("the identity's INIT names no Host")?;
            let suite = identity::suite_of(volume)
                .map_err(|error| anyhow::anyhow!("{error}"))?
                .unwrap_or(identity::Suite::Ed25519Sha256V1);
            let (provider, done) = custodian
                .provider(
                    HOST_IDENTITY,
                    host_id,
                    std::sync::Arc::new(permguard_host::keys::slots::files::FileSlots::new(keys)),
                    stored,
                    suite,
                )
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("preparing the custody of the Host identity's keys")?;
            prepared = done;
            (Identity::open(volume, provider), false)
        } else {
            let suite = config
                .host_identity_suite()
                .and_then(identity::Suite::from_name)
                .unwrap_or(identity::Suite::Ed25519Sha256V1);
            let now = time.now_secs();
            (
                Identity::provision_with(
                    volume,
                    |host_id| {
                        custodian
                            .provider(
                                HOST_IDENTITY,
                                *host_id,
                                std::sync::Arc::new(
                                    permguard_host::keys::slots::files::FileSlots::new(keys),
                                ),
                                stored,
                                suite,
                            )
                            .map(|(provider, _)| provider)
                            .map_err(IdentityError::from)
                    },
                    suite,
                    now,
                    now.saturating_mul(1000),
                ),
                true,
            )
        };
        let opened = opened
            .map_err(|error| anyhow::anyhow!("{error}"))
            .with_context(|| {
                format!(
                    "opening the Host identity on {}",
                    volume.host().path().display()
                )
            })?;
        if provisioned
            && let Some(expected) = config.host_identity_witness()
            && expected != opened.witness()
        {
            bail!("`host.identity.witness` names another identity than the one just provisioned");
        }
        // What a reset provisions the next identity with (WP-4.1): the same custody, its keys
        // bound to the `host_id` the reset mints.
        let provisioner =
            permguard_offline::volume::provisioner(custodian, volume, opened.suite())?;
        Ok((
            Arc::new(opened.with_provisioner(provisioner)),
            provisioned,
            config,
            prepared,
        ))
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

    /// The stream engine of this Host on `volume`, the decision log and the event journal
    /// registered on it as producers in each space of `producing` (WP-5.1, owner decision),
    /// sealing their batches under `data_attest` when the Host holds it (WP-5.2), each batch kept
    /// `acknowledged_retention` after its coordinators acknowledged it (WP-7.9b), and their
    /// consumers in each space of `consuming` (Host Space Capabilities, Streams: each space its
    /// own streams).
    #[allow(clippy::too_many_arguments)]
    fn stream_engine(
        &self,
        volume: &permguard_host_core::storage::volume::Volume,
        producing: &[permguard_host_core::ids::PlaneId],
        consuming: &[permguard_host_core::ids::PlaneId],
        identity: &permguard_host::identity::Identity,
        operations: &Arc<permguard_host::keys::ring::Ring>,
        data_attest: Option<&Arc<permguard_host::keys::ring::Ring>>,
        time: &Arc<permguard_host::time::TimeGuard>,
        members: &Arc<std::sync::OnceLock<permguard_host::membership::Sides>>,
        acknowledged_retention: std::time::Duration,
        ceiling: Option<permguard_core::decisions::IncludeSection>,
    ) -> Result<HostStreams, permguard_stream::engine::StreamError> {
        let engine = permguard_stream::engine::Streams::open(
            volume,
            identity,
            Arc::clone(operations),
            Arc::clone(time),
        )?;
        let mut streams = HostStreams::default();
        for &space in producing {
            let mut decisions = engine.register_producer(
                space,
                permguard_decisions::stream::descriptor(),
                permguard_decisions::stream::Codec,
            )?;
            // The event log is a `history` stream: kept whole until the Data Plane registers the
            // floor its loaded contracts read from (WP-6.2a).
            let mut events = engine
                .register_producer(
                    space,
                    permguard_events::stream::descriptor(),
                    permguard_events::stream::Codec,
                )?
                .with_retention_floor(Arc::new(permguard_stream::engine::retention::KeepWhole));
            if let Some(ring) = data_attest {
                decisions = decisions.with_signer(Arc::clone(ring))?;
                events = events.with_signer(Arc::clone(ring))?;
            }
            // Each batch kept after its coordinators acknowledged it, so one restored from a
            // snapshot is resent what it lost (WP-7.9b).
            let decisions = Arc::new(decisions.with_acknowledged_retention(acknowledged_retention));
            let events = Arc::new(events.with_acknowledged_retention(acknowledged_retention));
            streams.all = std::mem::take(&mut streams.all)
                .with(permguard_decisions::stream::STREAM, Arc::clone(&decisions))
                .with(permguard_events::stream::STREAM, Arc::clone(&events));
            streams.spaces.insert(
                space,
                permguard_stream::engine::Served::default()
                    .with(permguard_decisions::stream::STREAM, decisions)
                    .with(permguard_events::stream::STREAM, events),
            );
        }
        for &space in consuming {
            let (decision_consumer, event_consumer) = configured_consumers(
                engine.register_consumer(
                    space,
                    permguard_decisions::stream::descriptor(),
                    permguard_decisions::stream::Codec,
                )?,
                engine.register_consumer(
                    space,
                    permguard_events::stream::descriptor(),
                    permguard_events::stream::Codec,
                )?,
                members,
                ceiling.clone(),
            );
            streams.consume(space, decision_consumer, event_consumer);
        }
        Ok(streams)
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

    /// The Host's authorization (`2-security/8` Authorization): the access tokens of the
    /// Authority Plane, verified with the key set and lists this Host holds; the recovery
    /// principal's certificate; and `host.authz.public[]`, what anybody may do without a token.
    fn authorization_for(
        &self,
        config: &Config,
        config_file: &Path,
        file: &ConfigFile,
        stores: AuthzStores,
        time: &Arc<permguard_host::time::TimeGuard>,
        mutations: &Arc<dyn permguard_host::operations::mutation::Engine>,
    ) -> Result<HostAuthz> {
        use permguard_host::authz::access_tokens::TokenAuthenticator;
        use permguard_host::authz::{AuthorityTrust, Authorization, PrincipalMapper, PublicGrant};

        let auth = file
            .host_auth_knowing(&self.plane_operations(config))
            .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        let AuthzStores {
            bootstrap,
            held: kept,
            trail,
        } = stores;
        // A commitment a crash left open is committed or failed before anything reads it.
        mutations
            .recover(&permguard_host::operations::grants::Grants(
                bootstrap.as_ref(),
            ))
            .map_err(anyhow::Error::msg)
            .context("recovering the bootstrap commitment a crash left open")?;
        let held = bootstrap
            .bootstrap()
            .context("reading the bootstrap commitment")?;
        let mapper = PrincipalMapper::new(held.as_ref().map(|held| held.fingerprint.as_str()))
            .context("reading the bootstrap commitment")?;
        let public: Vec<PublicGrant> = auth
            .public
            .iter()
            .map(|grant| PublicGrant {
                operations: grant.operations.clone(),
                selector: grant.selector.clone(),
                resource_types: grant.resource_types.clone(),
            })
            .collect();
        if !public.is_empty() {
            // A warning, not a note: what the grants name is answered to anybody, and the
            // assurance block publishes it as `authz.public` (BUG-0318).
            tracing::warn!(
                // The event is named after the relaxation it reports.
                event.name = permguard_core::domains::assurance::RELAX_AUTHZ_PUBLIC,
                component = "server",
                grants = public.len(),
                assurance = config.assurance().profile().as_str(),
                development_mode = config.development_mode(),
                "the configuration declares public grants: what they name needs no credential"
            );
        }
        // `authorityPlane.operations` is checked whatever Planes this process runs: a malformed
        // entry stops the start where it is written, not only where an Authority Plane reads it
        // (BUG-0464).
        permguard_core::planes::settings::authority_operations(config)?;
        // The Authority Plane this Host verifies tokens for: the one the platform record names, or
        // the one in this process, which announces itself; until either, every token is refused.
        let trust = Arc::new(
            AuthorityTrust::kept_in(kept, None, time.now_secs())
                // The Authority Plane's Host identity trusted at first contact, in the Host's
                // trail before it is held (`req1-iam-community.md` Who the server is).
                .recording(Arc::new(permguard_host::authz::authority::TrailRecorder(
                    trail,
                )))
                .regulated(
                    config.assurance().profile()
                        == permguard_core::assurance::AssuranceProfile::Regulated,
                )
                .max_staleness(config.revocation_max_staleness()),
        );
        tracing::info!(
            event.name = "authz.opened",
            component = "server",
            keys = trust.keys().len(),
            bootstrap = held.is_some(),
            "the Host verifies the Authority Plane's tokens"
        );
        let authorization = Arc::new(
            Authorization::public_only(&public)
                .with_bootstrap(held.map(|held| held.principal))
                .with_standing(
                    Arc::clone(&trust)
                        as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
                    Arc::clone(time),
                ),
        );
        let authenticator: Arc<dyn permguard_core::authz::Authenticator> =
            Arc::new(TokenAuthenticator {
                trust: Arc::clone(&trust) as Arc<dyn permguard_host::authz::access_tokens::Trust>,
                inner: Arc::new(mapper),
                time: Arc::clone(time),
                // This replica's DPoP nonce and `jti` cache, new at every start.
                dpop: Arc::new(permguard_host::authz::dpop::Replica::new(
                    permguard_host::authz::dpop::Settings::of(config),
                    self.metrics.clone(),
                    time.now_secs(),
                )),
            });
        Ok(HostAuthz {
            authorization,
            authenticator,
            trust,
            bootstrap,
        })
    }

    /// The Planes this Host runs under `config`, each with its configuration and its space's
    /// credential settings: one for a kind whose section is a mapping, one per entry of a kind
    /// whose section is a list (`req1-iam-community.md` Host, several Planes of one kind).
    fn plane_configs(
        &self,
        config: &Config,
    ) -> Vec<(&'static str, permguard_host::credential::Space, Arc<Config>)> {
        use permguard_host::credential::Space;

        let mut planes = Vec::new();
        for plane in [
            "platform",
            "authority",
            "audit",
            "control",
            "data",
            "inventory",
        ] {
            let Some(space) = Space::of_plane(plane) else {
                continue;
            };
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

    /// The identifier of the Host, `…/host/<host_id>`, and of each Plane this Host serves, each the
    /// one URI SAN of its credential, with the configuration it is read from; in development,
    /// under `autogenerate`, the one provisioning wrote when none is configured. Every space needs
    /// one at start (`req1-iam-community.md` Run a Plane with its credential): a space without a
    /// credential, or a Host whose credential names another `host_id`, stops the start.
    fn served_spaces(
        &self,
        config: &Config,
        host_id: HostId,
        mapped: &MappedIdentifiers<'_>,
    ) -> Result<Vec<ServedSpace>> {
        use permguard_host::credential::{
            HOST, check_key, own_identifier_if_any, svid_of, unnamed_chain,
        };

        // An unfederated Host (`req1-iam-community.md` Trust: federated or unfederated) holds no
        // credential and runs no space: its identifier is `<host.namespace>infrastructure-host/
        // <host_id>`, which its identity states, and a Plane that needs a space stops the start.
        if !config.host_trust().is_federated() {
            self.refuse_spaces_unfederated(config)?;
            let namespace = config.host_namespace().context(
                "an unfederated Host names its `host.namespace`, checked when the configuration \
                 is read",
            )?;
            let identifier = permguard_core::trust::infrastructure_host(namespace, host_id)
                .map_err(anyhow::Error::msg)?;
            return Ok(vec![ServedSpace {
                plane: permguard_core::server::HOST_IDENTIFIER,
                space: HOST,
                config: Arc::new(config.clone()),
                identifier,
            }]);
        }
        if let Some(provisioner) = &self.host_credential {
            provisioner(config, host_id).context("preparing the Host's development credential")?;
        }
        let mut spaces = vec![(
            permguard_core::server::HOST_IDENTIFIER,
            HOST,
            Arc::new(config.clone()),
        )];
        spaces.extend(self.plane_configs(config));
        refuse_svid_on_trust_root(&spaces)?;
        let trust_root = spaces.iter().any(|(_, space, _)| is_trust_root(space.kind));
        let mut served = Vec::new();
        for (key, space, config) in spaces {
            // A space proved by an X.509-SVID takes the identifier the published Identity Sources
            // map its SPIFFE ID to (Authority Plane and SPIFFE, One SVID per space), and one proved
            // by a certificate an external PKI names by its own names the one they map those
            // names to (An external PKI).
            let identifier = match svid_of(&config, &space).map_err(anyhow::Error::msg)? {
                Some((socket, id)) => Some(mapped.svid(&space, &socket, &id)?),
                None => match unnamed_chain(&config, &space).map_err(anyhow::Error::msg)? {
                    Some(_) if trust_root => bail!(
                        "{}'s certificate names no Permguard ID, and this Host runs the trust \
                         root: every space of a Host that runs the Platform Plane or the \
                         Authority Plane proves itself under `platform.anchor` by a certificate \
                         whose URI SAN is its identifier, before any mapping can be read; give it \
                         one ({}.cert and .key)",
                        space.what,
                        space.section
                    ),
                    Some(chain) => Some(mapped.certificate(&space, &chain)?),
                    None => own_identifier_if_any(&config, &space).map_err(anyhow::Error::msg)?,
                },
            };
            let Some(identifier) = identifier else {
                bail!(
                    "{} has no credential: every space starts with its own, its certificate and \
                     key in `{}.cert` and `{}.key` (or the development one `autogenerate` writes)",
                    space.what,
                    space.section,
                    space.section
                );
            };
            if space.kind == permguard_core::identifier::Kind::Host
                && identifier.name().map(|name| name.as_str())
                    != Some(host_id.hyphenated().as_str())
            {
                bail!(
                    "the Host's credential names `{identifier}`, not this Host, whose \
                     `host_id` is {}: give it a credential of its own (credential.cert and .key)",
                    host_id.hyphenated()
                );
            }
            // The Platform Plane of the Host's own org and partition, and the authority that
            // attests it and the Authority Plane, read now so a wrong one stops the start
            // (`req1-iam-community.md` Run a Plane with its credential, Who the server is): every
            // Host names it, the only Plane its configuration names.
            if space.kind == permguard_core::identifier::Kind::Host {
                let platform = config.platform().context(
                    "`platform` names no Platform Plane: every Host reads the partition's \
                     Authority, Audit and Inventory Plane from its Platform Plane, named by its \
                     `url`, its `identifier` and the `anchor` its credential chains to",
                )?;
                platform.check_host(&identifier)?;
                permguard_host::authz::server::PlatformAnchor::read(
                    &config.resolve(platform.anchor()),
                )
                .map_err(anyhow::Error::msg)?;
            }
            // A Data Plane follows a Control Plane of its own org and partition, in any region
            // (`req1-iam-community.md` Run a Plane with its credential, Memberships).
            if space.kind == permguard_core::identifier::Kind::DataPlane
                && let Some(control) = permguard_core::planes::settings::followed_control(&config)?
                && (control.identifier.org() != identifier.org()
                    || control.identifier.partition() != identifier.partition())
            {
                bail!(
                    "`dataPlane.control.identifier` is `{}`, of another org or partition than \
                     the Data Plane `{identifier}`: a Data Plane follows a Control Plane of its \
                     own org and partition",
                    control.identifier
                );
            }
            // No private key is readable by anyone but its owner, on every platform (SEC-015).
            if let Some(report) = check_key(&config, &space, config.assurance().profile())
                .map_err(anyhow::Error::msg)?
            {
                tracing::warn!(
                    event.name = "host.credential_key_mode",
                    component = "server",
                    code = permguard_core::codes::storage::MODE,
                    "{report}"
                );
            }
            served.push(ServedSpace {
                plane: key,
                space,
                config,
                identifier,
            });
        }
        Ok(served)
    }

    /// Refuses a Plane that needs a space on an unfederated Host: Permguard's Planes each run in a
    /// space of their own, which only a federated Host keeps (SEC-049).
    fn refuse_spaces_unfederated(&self, config: &Config) -> Result<()> {
        if config.host_trust().is_federated() {
            return Ok(());
        }
        let spaces: Vec<&str> = self
            .plane_configs(config)
            .into_iter()
            .map(|(plane, _, _)| plane)
            .collect();
        if !spaces.is_empty() {
            bail!(
                "an unfederated Host (`host.trust: unfederated`) runs no space, and the {} Plane \
                 needs one: run it on a federated Host, or leave it out of `runtime.planes`",
                spaces.join(", ")
            );
        }
        Ok(())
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
        // The backend is chosen here, per process (iteration 03, decision E7). A build that
        // registered no adapter for the other backend serves from files alone: a configuration
        // that names it is refused before anything is opened, never served from a volume it did
        // not ask for. A Data Plane keeps its state on files alone (E6, decision X111).
        let on_volume = config.storage_backend().has_volume();
        if !on_volume && self.shared_backend.is_none() {
            anyhow::bail!(
                "storage.backend is `{}`, and this build serves from `{}` alone",
                config.storage_backend().as_str(),
                permguard_core::volume::Backend::Files.as_str()
            );
        }
        if !on_volume && self.runs_plane(config, "data") {
            anyhow::bail!(
                "storage.backend is `{}`, and a process that runs the Data Plane keeps its state \
                 on `{}`: run the Data Plane in a process of its own",
                config.storage_backend().as_str(),
                permguard_core::volume::Backend::Files.as_str()
            );
        }

        // First, before anything that takes time. Preparing a volume generates keys and writes them
        // down, and a stop signal that arrives while that is happening is a stop signal the process
        // has to survive — the alternative is dying where it stands, halfway through writing the
        // material it will be asked for on the next start. What this resolves to is awaited far
        // below; that it is listening starts here.
        let shutdown = match (&self.shutdown_factory, &self.process_shutdown) {
            (Some(factory), _) => factory(),
            // A recovery drain (TD-2) stops as soon as it has started: Load has resumed what an
            // earlier drain left, and the drain that follows ships the rest or says it did not.
            (None, _) if config.shutdown_recover_drain() => {
                Box::pin(async {}) as permguard_core::BoxFuture<'static, ()>
            }
            // The process's own stop signals, which whoever owns the process listens for: this
            // package installs no signal handler.
            (None, Some(listen)) => listen(),
            (None, None) => bail!(
                "this composition was given no way to be stopped: compose a shutdown signal, or \
                 the process's own"
            ),
        };

        // An unfederated Host runs no space (`req1-iam-community.md` Trust: federated or
        // unfederated): a Plane that needs one is refused before the volume is touched.
        self.refuse_spaces_unfederated(config)?;

        // The process and the volume are private before the claim writes or reads anything on it
        // (TS-5): core dumps disabled, no root, every entry the process's own and owner-only, no
        // link. A volume not yet created has nothing to judge, and is created owner-only. From
        // `production` a shortfall stops Bootstrap; below, each is logged with its code.
        let hardened =
            permguard_host::hardening::harden(config.working_dir(), config.assurance().profile())
                .with_context(|| {
                format!(
                    "verifying the process and the volume at {} are private",
                    config.working_dir().display()
                )
            })?;
        for shortfall in &hardened.reported {
            tracing::warn!(
                event.name = "host.hardening_reported",
                code = shortfall.code,
                detail = %shortfall.detail,
                "accepted under `development`, refused from `production`"
            );
        }
        tracing::info!(
            event.name = "host.hardened",
            directories = hardened.directories,
            files = hardened.files,
            reported = hardened.reported.len(),
            "the process and the volume were verified private"
        );

        // The volume is claimed before anything writes to it — the provisioner, the stores — and
        // held until this returns: a second process on the same mount fails here instead of writing
        // beside this one. The configuration states no assurance profile yet (WP-07), so a volume
        // without a claim is served as under `development`.
        // On files: the volume is claimed before anything writes to it — the provisioner, the
        // stores — and held until this returns: a second process on the same mount fails here
        // instead of writing beside this one. On the shared backend there is no volume: what
        // follows that judges one is the file backend's own.
        let storage = self
            .load(config_file)?
            .volume()
            .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        let mut on_files = None;
        let config = &if on_volume {
            let volume = permguard_host_core::storage::volume::Volume::claim(
                config.working_dir(),
                config.assurance().profile(),
            )
            .with_context(|| {
                format!("claiming the volume at {}", config.working_dir().display())
            })?;
            tracing::info!(
                event.name = "volume.claimed",
                volume_id = %volume.id_hex(),
                generation = volume.generation(),
                "this process holds the volume"
            );
            let (time, standing, host_quota) = self.opened_volume(config, &volume, &storage)?;
            let config =
                config
                    .clone()
                    .with_storage_report(permguard_core::volume::StorageReport {
                        qualification: standing.as_str().to_owned(),
                        evidence: standing.evidence().map(str::to_owned),
                    });
            on_files = Some((volume, time, standing, host_quota));
            config
        } else {
            config.clone()
        };

        if let Some(provisioner) = &self.provisioner {
            provisioner(config).with_context(|| {
                format!("preparing the volume at {}", config.working_dir().display())
            })?;
        }

        // A value refused from the file is named by its key there, as at load (BUG-0121): the
        // merged settings say which layer wrote each one, so one the environment or the command
        // line set keeps its own name (BUG-0379).
        config
            .validate()
            .map_err(|error| {
                let from_file: Vec<(String, String)> = config
                    .supplied_settings()
                    .filter(|(_, _, origin)| *origin == permguard_core::config::SettingOrigin::File)
                    .map(|(key, value, _)| (key.to_owned(), value.to_owned()))
                    .collect();
                named_by_file(error, Some(config_file), &from_file, &[], &[])
            })
            .with_context(|| {
                format!(
                    "validating the configuration loaded from {}",
                    config_file.display()
                )
            })?;

        // The store is built first: everything that needs a secret needs it to exist, the
        // key-encryption key of the `file` custody included (WP-3.2).
        let resolved = self.secrets_for(config)?;
        let secrets = resolved.as_deref().or(self.secrets.as_deref());
        // The password of the Authority Plane's egress proxy (`req4-egress-proxy-otlp-tls.md`
        // Part 2, Credentials): resolved here, once, from the store the storage's passwords come
        // from, and handed to the Plane below as what it reads, never the store; a reference that
        // does not resolve refuses the start.
        let egress_proxy_password =
            permguard_core::planes::settings::authority_egress_proxy_password(config, secrets)?;
        // The shared backend opened, once the secrets its connections need resolve: every store
        // of the Host below comes from it, and the time service from the mark it keeps.
        let (volume, time, standing, host_quota, shared) = match on_files {
            Some((volume, time, standing, host_quota)) => {
                (Some(volume), time, Some(standing), Some(host_quota), None)
            }
            None => {
                let open = self
                    .shared_backend
                    .as_ref()
                    .context("this build registered no adapter for the shared backend")?;
                let shared = open(config, secrets).with_context(|| {
                    format!(
                        "opening the `{}` storage backend",
                        config.storage_backend().as_str()
                    )
                })?;
                // A shared backend restored for forensics is never served, nor one a `clone`
                // run left under way, as a volume is not (`req1-iam-community.md` Restore and
                // clone; D-1166).
                if let Some(reason) =
                    permguard_host::restore::refused_start(shared.restore.as_ref())
                        .map_err(anyhow::Error::msg)
                        .context("reading the restore of the shared backend")?
                {
                    bail!("the `{}` backend: {reason}", shared.backend);
                }
                let marker = shared
                    .restore
                    .load()
                    .map_err(anyhow::Error::msg)
                    .context("reading the restore of the shared backend")?;
                if let Some(marker) = &marker {
                    tracing::info!(
                        event.name = "volume.restored",
                        mode = marker.mode.as_str(),
                        generation = marker.generation,
                        "this backend was restored: every remote task opens its session for a \
                         fresh lease"
                    );
                }
                let time = time_guard(config, Arc::clone(&shared.clock_mark))
                    .context("opening the clock's high-water mark in the database")?;
                (None, time, None, None, Some(shared))
            }
        };
        // The single jobs (WP-28.2): on a volume this process runs them all; on the shared
        // backend the holder of each job's lease does.
        let jobs = shared
            .as_ref()
            .and_then(|shared| shared.handle::<permguard_host::jobs::Jobs>())
            .map_or_else(permguard_host::jobs::Jobs::on_volume, |jobs| {
                permguard_host::jobs::Jobs::clone(&jobs)
            });
        // The backups' recovery key (TS-5): resolved, its id its fingerprint, which every snapshot
        // manifest binds from here on; from `production` the whole backup policy is declared. On
        // a volume and on `postgresql-s3` alike, whose backups bind it the same way (One
        // semantics on both backends).
        let recovery_key_id = permguard_offline::volume::recovery_key_id_from(config, secrets)
            .context("resolving the backups' recovery key")?;
        let shortfalls =
            permguard_offline::volume::backup_policy_shortfalls(config, recovery_key_id.as_deref());
        if !shortfalls.is_empty() {
            if config
                .assurance()
                .profile()
                .at_least(permguard_core::assurance::AssuranceProfile::Production)
            {
                bail!(
                    "{}: from the `{}` profile every backup is encrypted under a recovery key and \
                     kept under a tested retention and destruction policy; declare {}",
                    permguard_core::codes::storage::BACKUP_POLICY_INCOMPLETE,
                    config.assurance().profile(),
                    shortfalls.join(", ")
                );
            }
            tracing::warn!(
                event.name = "host.backup_policy_incomplete",
                code = permguard_core::codes::storage::BACKUP_POLICY_INCOMPLETE,
                missing = %shortfalls.join(", "),
                "accepted under `development`, refused from `production`"
            );
        }
        let config = &match recovery_key_id {
            Some(id) => config.clone().with_backup_recovery_key_id(id),
            None => config.clone(),
        };
        // The service objectives (TS-5): bounded whatever the profile; from `production` every one
        // declared and consistent with the subsystem bounds that act on it.
        let objectives = self
            .load(config_file)?
            .objectives()
            .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        let validation = objectives_checked(config, &objectives, &storage)?;
        let config = &config
            .clone()
            .with_objectives_report(objectives.report(validation));
        // The identity's witness before the custody writes the key-encryption key's.
        // Each ring's provider, from its custody (WP-3.2): the identity's first.
        let witnesses = match (&volume, &shared) {
            (Some(volume), _) => {
                identity_witness_checked(
                    config,
                    permguard_host::identity::witness_of(volume)
                        .map_err(|error| anyhow::anyhow!("{error}"))
                        .context("reading the Host identity's INIT")?,
                    &format!("on {}", volume.root().display()),
                )?;
                permguard_host::secrets::Witnesses::open(volume)
                    .map_err(|error| anyhow::anyhow!("{error}"))
                    .context("opening the secrets' witnesses")?
            }
            (None, Some(shared)) => {
                identity_witness_checked(
                    config,
                    permguard_host::identity::provisioned_in(
                        shared.identity.as_ref(),
                        &shared.home,
                    )
                    .map_err(|error| anyhow::anyhow!("{error}"))
                    .context("reading the Host identity's INIT")?
                    .map(|provisioned| provisioned.witness),
                    &format!("in the `{}` backend", shared.backend),
                )?;
                permguard_host::secrets::Witnesses::new(Arc::clone(&shared.witnesses))
            }
            (None, None) => unreachable!("a process is on a volume or on a shared backend"),
        };
        let custodian = custodian_for(config, secrets, &witnesses)?;

        // The Host identity (WP-2.2), before anything is recorded under it: opened and verified,
        // or provisioned when the profile allows it, and matched to its external witness.
        let (host_identity, provisioned, config, identity_custody) = match (&volume, &shared) {
            (Some(volume), _) => self.host_identity_for(config, volume, &time, &custodian)?,
            (None, Some(shared)) => host_identity_shared(config, shared, &time, &custodian)?,
            (None, None) => unreachable!("a process is on a volume or on a shared backend"),
        };
        let config = &config;

        // Who this Host and each Plane it runs are, from their credentials, before any Plane's
        // state opens: every space starts with its own (`req1-iam-community.md` Run a Plane with
        // its credential).
        let mapped = MappedIdentifiers {
            client: self.svid_client.as_deref(),
            config,
            volume: volume.as_ref(),
            shared: shared.as_ref(),
            now: &|| time.now_secs(),
            wait: PUBLISHED_WAIT,
            read: std::sync::OnceLock::new(),
        };
        let served = self.served_spaces(config, host_identity.host_id(), &mapped)?;
        let host_served = served
            .iter()
            .find(|served| served.plane == permguard_core::server::HOST_IDENTIFIER)
            .context("the Host's own credential is read first")?;
        // The Host's spaces (`req1-iam-community.md` Host, Configuration and runtime state): the
        // registry, reconciled with the Planes this configuration runs, the one record every
        // component reads them from: `host/spaces.cbor` on the volume, a table of the Host's
        // shared state on `postgresql-s3`, written under the Host's lease; a start whose
        // configuration names other spaces is refused `spaces_mismatch`.
        let registry = match (&volume, &shared) {
            (Some(volume), _) => opened_spaces(
                &permguard_host::spaces::VolumeSpaces::new(volume),
                &served,
                &time,
            )?,
            (None, Some(shared)) => opened_spaces(&*(shared.spaces)(), &served, &time)?,
            (None, None) => unreachable!("a process is on a volume or on a shared backend"),
        };
        // Each Plane under its key and in its space: several of one kind, each in its own.
        let placed = placed(&served, &registry)?;
        let spaces: Option<
            std::collections::BTreeMap<&'static str, permguard_host::spaces::Space>,
        > = Some(
            placed
                .iter()
                .map(|placed| (placed.key, placed.space.clone()))
                .collect(),
        );
        // Each space's credential as the Host serves and shows it, a key the custody holds opened
        // and matched to its certificate now, so one the custody does not hold stops the start
        // (`req1-iam-community.md` The key is the identity).
        let space_credentials = if config.host_trust().is_federated() {
            space_credentials(host_served, &placed, &custodian)?
        } else {
            Vec::new()
        };

        tracing::info!(
            event.name = "host.identity_opened",
            host_id = %host_identity.host_id().hyphenated(),
            epoch = host_identity.epoch(),
            fingerprint = %host_identity.fingerprint(),
            boot_id = %Uuid::from_bytes(host_identity.boot_id()),
            provisioned,
            "the Host identity is open"
        );

        if config.log_format() == LogFormat::Terminal {
            let banner = Banner::new(&self.identity, config);

            write!(out, "{}", banner.render_full()).context("writing the startup banner")?;
            out.flush().context("flushing the startup banner")?;
        }

        // The Host-local pseudonym root (WP-3.3): the sinks' policy for the resource `host`, and
        // the audit engine's per-resource pseudonyms below.
        let pseudonym_root =
            self.pseudonym_root_for(config, secrets, &witnesses, host_identity.host_id())?;
        let pseudonymizer: Option<Arc<dyn Pseudonymizer>> = match &pseudonym_root {
            Some(local) => Some(Arc::new(
                local
                    .pseudonymizer(permguard_host::audit::HOST)
                    .map_err(|error| anyhow::anyhow!("{error}"))?,
            )),
            None => None,
        };

        // Before the first record is written, not after: the damage a silent key change does is
        // done by the records made under it.
        // Per Host (BUG-0079): a reset's new identity derives new keys under the same labels.
        let host_scope = permguard_host::identity::witness::HostScope::new(
            &host_identity.host_id(),
            host_identity
                .was_reset()
                .context("reading the identities a reset retired")?,
        );
        let file_versions;
        let versions: &dyn permguard_host::identity::witness::VersionWitnesses = match &shared {
            Some(shared) => shared.versions.as_ref(),
            None => {
                file_versions = permguard_host::identity::witness::files::FileVersionWitnesses::new(
                    config.working_dir(),
                );
                &file_versions
            }
        };
        crate::witness::check_for(versions, pseudonymizer.as_deref(), &host_scope)?;

        let destination = self.audit_for(config)?;
        // The audit engine (WP-3.5): every record of the process in a trail per (class,
        // resource), in the space that acted: the Host's own under `host/audit/trails`, each
        // Plane's under `spaces/<plane_id>/audit/trails` as the registry opened above names the
        // spaces, whatever `audit.destination` says; the sink the destination chose sees every
        // record too, the log stream by default, nothing under `file` (owner decisions of
        // 2026-10-07).
        let audit_engine = {
            use permguard_host::audit::{Engine, Stamp, config_revision};

            let settings = config.effective_settings();
            let revision = config_revision(
                settings
                    .iter()
                    .map(|setting| (setting.key.as_str(), setting.value.as_deref())),
            );
            let stamp = Stamp {
                host_id: host_identity.host_id(),
                boot_id: host_identity.boot_id(),
                build: config.version().to_owned(),
                config_revision: revision,
            };
            let pseudonyms =
                pseudonym_root.map(permguard_host::audit::pseudonym::ResourcePseudonyms::new);
            let registry = permguard_host::audit::registry_with(self.plane_actions(config));
            Arc::new(
                match (&volume, &shared) {
                    (Some(volume), _) => {
                        Engine::open_with(volume, registry, stamp, Arc::clone(&time), pseudonyms)
                    }
                    (None, Some(shared)) => Engine::over_registry(
                        Arc::clone(&shared.trails),
                        Vec::new(),
                        registry,
                        stamp,
                        Arc::clone(&time),
                        pseudonyms,
                    ),
                    (None, None) => unreachable!("a process is on a volume or on a shared backend"),
                }
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("opening the audit trails")?,
            )
        };
        // Every record names the Audit Plane the record held names when it is written
        // (`req1-iam-community.md` Audit Plane, Bound), from the first record of this start: an
        // engine on a volume names the one the volume holds as it opens; one on a shared backend
        // is told here, before any record, the platform record itself followed once the trail
        // signs (below), so its own records name a key.
        if let (None, Some(shared)) = (&volume, &shared)
            && let Ok(Some(record)) =
                permguard_host::platform::PlatformStore::load(shared.platform.as_ref())
        {
            audit_engine.name_audit_plane(record.audit().identifier.to_string());
        }
        // The Audit Plane's own space keeps its trail in its own store, never shipped (Audit Plane,
        // One per Host): the records of its registrations stay there.
        for placed in &placed {
            if placed.space.kind() == permguard_core::identifier::Kind::AuditPlane {
                audit_engine.keep_unshipped(*placed.space.plane_id().as_bytes());
            }
        }
        // On a shared backend the cursors of an audit query are issued under one root every
        // instance holds, sealed by the `file` custody's key-encryption key bound to this Host: the
        // next page is answered by whichever instance it reaches (WP-28.6).
        if let Some(shared) = &shared {
            let sealer = custodian
                .sealer(host_identity.host_id())
                .map_err(anyhow::Error::msg)
                .context("sealing the audit queries' cursor root")?;
            let root = (shared.audit_cursor_root)(Arc::new(sealer))
                .map_err(anyhow::Error::msg)
                .context("reading the audit queries' cursor root")?;
            audit_engine
                .cursors_from_root(&root)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("keying the audit queries' cursors")?;
        }
        // Sealed `access` and `operations` days older than `audit.retention` go; sealed
        // `security` ones only past `audit.retention_security`, kept for ever when it is unset
        // (owner decisions of 2026-10-07 and 2026-10-11).
        audit_engine.retain_for(config.audit_retention());
        if let Some(retention) = config.audit_retention_security() {
            audit_engine.retain_security_for(retention);
        }
        if let Some(witness) = &self.checkpoint_witness {
            audit_engine.witness_with(Arc::clone(witness));
        }
        let also = match config.audit_destination() {
            permguard_core::AuditDestination::Tracing => Some(destination),
        };
        // The security-mutation journal (WP-3.6), its records written as every other record is:
        // the audit engine under the privacy policy, and the destination too. Its open intents
        // are resolved once each domain is open, the grants just below.
        let projection: Arc<dyn permguard_host::operations::mutation::Projection> =
            Arc::new(permguard_host::operations::mutation::HostProjection::new(
                Arc::clone(&audit_engine),
                pseudonymizer.clone(),
                also.clone(),
            ));
        // On files the engine is also what a backup's barrier holds (WP-7.8).
        let file_mutations = match &volume {
            Some(volume) => Some(Arc::new(
                permguard_host::operations::mutation::Mutations::open(
                    volume,
                    Arc::clone(&projection),
                    Arc::clone(&time),
                )
                .with_context(|| {
                    format!(
                        "opening the mutation journal on {}",
                        volume.host().path().display()
                    )
                })?,
            )),
            None => None,
        };
        let mutations: Arc<dyn permguard_host::operations::mutation::Engine> =
            match (&file_mutations, &shared) {
                (Some(engine), _) => Arc::clone(engine) as _,
                (None, Some(shared)) => (shared.mutations)(projection),
                (None, None) => unreachable!("a process is on a volume or on a shared backend"),
            };
        // A rotation of the identity a crash left open is resolved now; the grants are below.
        mutations
            .recover(&permguard_host::identity::Identities(&host_identity))
            .map_err(anyhow::Error::msg)
            .context("recovering the identity mutations a crash left open")?;
        // So is a settlement of `restore reconcile` a crash stopped once its marker was written: a
        // space takes no number while it stands open.
        if let Some(volume) = &volume {
            mutations
                .recover(&permguard_host::restore::Restores(
                    &permguard_host::restore::VolumeRestore(volume),
                ))
                .map_err(anyhow::Error::msg)
                .context("recovering the restore a crash left open")?;
        }
        // The provisioning is recorded by the start that provisions, or, when that start was
        // refused before it could record it, by the next one: a Host identity never goes without
        // its record (BUG-0084). An identity a reset provisioned is recorded by the reset, under
        // `host:<host_id>`; a trail whose older part retention deleted is not second-guessed.
        let host_id = host_identity.host_id().hyphenated();
        let reset_target = format!("host:{host_id}");
        let unrecorded = !provisioned
            && audit_engine
                .holds(
                    permguard_host::audit::Class::Security,
                    permguard_host::audit::HOST,
                    &[
                        (
                            permguard_host::identity::AUDIT_PROVISIONED,
                            host_id.as_str(),
                        ),
                        (
                            permguard_host::identity::reset::AUDIT_RESET,
                            reset_target.as_str(),
                        ),
                    ],
                )
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("reading the record of the identity's provisioning")?
                == Some(false);
        if unrecorded {
            tracing::warn!(
                event.name = "host.identity_provisioning_recorded_late",
                component = "host",
                "the Host identity had no provisioning record: a start refused after it provisioned \
                 the identity; recorded now"
            );
        }
        if provisioned || unrecorded {
            audit_engine
                .append(
                    &permguard_core::AuditEvent::new(
                        permguard_host::identity::AUDIT_PROVISIONED,
                        permguard_core::Subject::System("host"),
                    )
                    .on(&host_identity.host_id().hyphenated()),
                    None,
                )
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("recording the identity's provisioning")?;
        }
        // What the identity's custody did at this start: its keys sealed in place or rewrapped.
        for (kind, slots) in [
            (
                permguard_host::keys::record::Kind::Sealed,
                &identity_custody.sealed,
            ),
            (
                permguard_host::keys::record::Kind::Rewrapped,
                &identity_custody.rewrapped,
            ),
        ] {
            for slot in slots {
                permguard_host::keys::ring::Recorder::record(
                    audit_engine.as_ref(),
                    permguard_host_core::rings::HOST_IDENTITY,
                    &permguard_host::keys::record::Entry {
                        seq: 0,
                        kind,
                        kid: format!("{}:epoch-{slot}", permguard_host_core::rings::HOST_IDENTITY),
                        epoch: host_identity.epoch(),
                        at: time.now_secs(),
                        operation_id: None,
                        reason: None,
                        jwk: None,
                        compromised_at: None,
                    },
                );
            }
        }
        let audit: Arc<dyn AuditSink> = Arc::new(permguard_host::audit::HostAuditSink::new(
            Arc::clone(&audit_engine),
            also,
        ));
        // The catalog is the Control Plane's, in its space, on a volume and in the shared state
        // alike: a Host running none keeps no catalog.
        let catalog = match (
            &shared,
            &volume,
            spaces.as_ref().and_then(|spaces| spaces.get("control")),
        ) {
            (Some(shared), _, Some(control)) => Some(
                shared
                    .catalog(control.plane_id())
                    .map_err(anyhow::Error::msg)
                    .context("opening the Control Plane's catalog")?,
            ),
            (None, Some(volume), Some(control)) => self.catalog_for(
                config,
                &volume
                    .root()
                    .join(control.directory())
                    .join(permguard_host::spaces::DATA),
            )?,
            (None, None, Some(_)) => {
                unreachable!("a process is on a volume or on a shared backend")
            }
            (_, _, None) => None,
        };
        // Beside other Control Planes, each keeps its catalog in its own space, on a volume and
        // in the shared state alike.
        let mut catalogs: std::collections::BTreeMap<&'static str, Arc<dyn Catalog>> =
            std::collections::BTreeMap::new();
        for placed in &placed {
            if placed.served.plane != "control" || placed.key == "control" {
                continue;
            }
            let space = &placed.space;
            let catalog = match (&shared, &volume) {
                (Some(shared), _) => Some(
                    shared
                        .catalog(space.plane_id())
                        .map_err(anyhow::Error::msg)
                        .with_context(|| format!("opening the catalog of `{}`", placed.key))?,
                ),
                (None, Some(volume)) => self.catalog_for(
                    &placed.served.config,
                    &volume
                        .root()
                        .join(space.directory())
                        .join(permguard_host::spaces::DATA),
                )?,
                (None, None) => unreachable!("a process is on a volume or on a shared backend"),
            };
            if let Some(catalog) = catalog {
                catalogs.insert(placed.key, catalog);
            }
        }
        // Which stream runs each space keeps of what it receives: the Plane that receives them, a
        // Control Plane, decides once it registers (Tenants on the volume, Filed on receipt).
        let receipts_of = |kind| {
            placed
                .iter()
                .filter(|placed| placed.space.kind() == kind)
                .map(|placed| {
                    (
                        placed.space.plane_id(),
                        Arc::new(permguard_host::composition::RunReceipts::default()),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let run_receipts = receipts_of(permguard_core::identifier::Kind::ControlPlane);
        // Which batches of the history each space imports over `events.import` it keeps: the
        // Plane that keeps it, a Data Plane, decides once it registers (Filed on receipt).
        let import_receipts = receipts_of(permguard_core::identifier::Kind::DataPlane);
        // The tenant fences the memberships each Control Plane's space coordinates are held to:
        // that Control Plane, which keeps them, fills its gate once it registers (Tenants).
        let fence_gates = placed
            .iter()
            .filter(|placed| placed.space.kind() == permguard_core::identifier::Kind::ControlPlane)
            .map(|placed| {
                (
                    placed.space.plane_id(),
                    Arc::new(permguard_host::composition::FenceGate::default()),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        // Where each Control Plane hands the Hosts the Authority Plane revoked: the coordinator of
        // the memberships its space coordinates, which suspends theirs (Revocation).
        let revocation_slots = fence_gates
            .keys()
            .map(|plane_id| {
                (
                    *plane_id,
                    Arc::new(permguard_host::composition::RevocationSlot::default()),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        // Where each Control Plane hands the registrations its space coordinates, which the Peer
        // API serves by the space the token's `aud` names (Key registration).
        let registration_slots = placed
            .iter()
            .filter(|placed| placed.space.kind() == permguard_core::identifier::Kind::ControlPlane)
            .map(|placed| {
                (
                    placed.space.plane_id(),
                    (
                        placed.space.identifier().clone(),
                        Arc::new(permguard_host::composition::RegistrationSlot::default()),
                    ),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        // The Host's rings (WP-3.1): its own under `host/keys`, every set bound by the identity and
        // every transition recorded by the audit engine; an operator's rotation or revocation a
        // crash left open resolved now.
        let opener = permguard_host::keys::registry::Opener {
            home: match (&volume, &shared) {
                (Some(volume), _) => Box::new(permguard_host::keys::home::VolumeHome {
                    volume,
                    time: Arc::clone(&time),
                }),
                (None, Some(shared)) => Box::new(Arc::clone(&shared.rings)),
                (None, None) => unreachable!("a process is on a volume or on a shared backend"),
            },
            host_id: host_identity.host_id(),
            custodian: Arc::clone(&custodian),
            time: Arc::clone(&time),
            binder: Some(Arc::clone(&host_identity) as Arc<dyn permguard_host::keys::ring::Binder>),
            recorder: Some(
                Arc::clone(&audit_engine) as Arc<dyn permguard_host::keys::ring::Recorder>
            ),
        };
        let keys = self
            .keys_for(config, &opener)
            .context("opening the host.operations key ring")?;
        // Every ended day of every trail sealed under `host.operations` (WP-3.7); without the
        // ring nothing is sealed, so nothing is deleted.
        if let Some(ring) = &keys {
            audit_engine
                .seal_with(Arc::clone(ring)
                    as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
        }
        let authority_host = self.runs_plane(config, "authority");
        // Each space's key sets (`req1-iam-community.md` Keys): opened in its space,
        // `spaces/<plane_id>/keys/<set>`, named `<plane_id>.<kind>` and bound by the identity naming
        // the space, so two Planes, even of one kind, never share keys or signatures.
        let mut space_rings: Vec<(
            permguard_host_core::ids::PlaneId,
            permguard_host::composition::RingId,
            Arc<permguard_host::keys::ring::Ring>,
        )> = Vec::new();
        for space in spaces.iter().flat_map(std::collections::BTreeMap::values) {
            use permguard_core::identifier::Kind;
            use permguard_host::composition::{
                AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST, DATA_ATTEST,
            };
            let plane_id = space.plane_id();
            let opened = match space.kind() {
                Kind::ControlPlane => vec![(
                    CONTROL_ATTEST,
                    self.control_signing_keys_for(config, &opener, plane_id)
                        .with_context(|| format!("opening the attest key set of {plane_id}"))?,
                )],
                Kind::DataPlane => vec![(
                    DATA_ATTEST,
                    self.data_signing_keys_for(config, &opener, plane_id)
                        .with_context(|| format!("opening the attest key set of {plane_id}"))?,
                )],
                // The access tokens' ring and the one the published Identity Sources are signed
                // with, never a token: on the Host of a Server running the Authority Plane alone.
                Kind::AuthorityPlane => vec![
                    (
                        AUTHORITY_TOKENS,
                        Some(
                            permguard_offline::factories::authority_tokens_keys_for(
                                config, &opener, plane_id,
                            )
                            .with_context(|| format!("opening the tokens key set of {plane_id}"))?,
                        ),
                    ),
                    (
                        AUTHORITY_TRUST,
                        Some(
                            permguard_offline::factories::authority_trust_keys_for(
                                config, &opener, plane_id,
                            )
                            .with_context(|| format!("opening the trust key set of {plane_id}"))?,
                        ),
                    ),
                ],
                _ => Vec::new(),
            };
            space_rings.extend(
                opened
                    .into_iter()
                    .filter_map(|(id, ring)| ring.map(|ring| (plane_id, id, ring))),
            );
        }
        // The rings the selected Planes sign under of their own (HX-3), each named under its Plane,
        // in each of its spaces: opened as the Host's are, so they rotate, journal, audit and
        // answer `/host/v1/keys` like them.
        space_rings.extend(
            self.plane_rings(config, &opener, spaces.as_ref())
                .context("opening the Planes' own key rings")?,
        );
        // Those of the Planes that run in no space, the Host's under their own names.
        let spaceless_rings = self
            .spaceless_plane_rings(config, &opener)
            .context("opening the Planes' own key rings")?;
        // The ring of the set `id` of the one space of `kind`: what the Host's streams and a
        // process running both Planes sign and verify with.
        let ring_of_kind = |kind: permguard_core::identifier::Kind,
                            id: permguard_host::composition::RingId| {
            let space = spaces
                .iter()
                .flat_map(std::collections::BTreeMap::values)
                .find(|space| space.kind() == kind)?
                .plane_id();
            space_rings
                .iter()
                .find(|(held, ring, _)| *held == space && *ring == id)
                .map(|(_, _, ring)| Arc::clone(ring))
        };
        let control_signing_keys = ring_of_kind(
            permguard_core::identifier::Kind::ControlPlane,
            permguard_host::composition::CONTROL_ATTEST,
        );
        let data_signing_keys = ring_of_kind(
            permguard_core::identifier::Kind::DataPlane,
            permguard_host::composition::DATA_ATTEST,
        );
        // The Host's own operations ring, which the Host registers with its own space.
        let host_operations = keys.clone();
        let key_registry = Arc::new(permguard_host::keys::registry::Registry::new(
            Some(Arc::clone(&host_identity)),
            keys.iter()
                .cloned()
                .chain(space_rings.iter().map(|(_, _, ring)| Arc::clone(ring)))
                .chain(spaceless_rings.iter().map(|(_, ring)| Arc::clone(ring)))
                .collect(),
        ));
        mutations
            .recover(key_registry.as_ref())
            .map_err(anyhow::Error::msg)
            .context("recovering the key ring mutations a crash left open")?;
        // No ring publishes, activates, retires or archives a key while a backup barrier holds:
        // the snapshot holds the rings it was inventoried with (BUG-0207).
        if let Some(engine) = &file_mutations {
            for ring in key_registry.rings() {
                ring.set_hold(Arc::new(engine.barrier()));
            }
        }
        // The Host's stream engine (WP-5.1), its runs signed under `host.operations`: the decision
        // log and the event journal registered on it, their Planes' adoption WP-6.1 and WP-6.2's.
        // The memberships a consumer's retention reads, bound once they are open below.
        let retention_members = Arc::new(std::sync::OnceLock::new());
        let mut prunables: Vec<Arc<dyn permguard_stream::engine::retention::Prunable>> = Vec::new();
        // What the Operations API reads of the streams (WP-5.7a).
        let mut stream_reads: Option<Arc<dyn permguard_host::api::streams::StreamReads>> = None;
        // On a volume each stream lives in a space (Files on the volume; Host Space Capabilities,
        // Streams: each space its own): the producers in each Data Plane's, the consumers in each
        // Control Plane's, which receives the runs, and in each Data Plane's, which keeps the
        // history it imports; a Host running neither keeps no stream.
        let of_kind = |kind| -> Vec<permguard_host_core::ids::PlaneId> {
            placed
                .iter()
                .filter(|placed| placed.space.kind() == kind)
                .map(|placed| placed.space.plane_id())
                .collect()
        };
        let data_spaces = of_kind(permguard_core::identifier::Kind::DataPlane);
        let control_spaces = of_kind(permguard_core::identifier::Kind::ControlPlane);
        let producing = if data_spaces.is_empty() {
            control_spaces.clone()
        } else {
            data_spaces.clone()
        };
        let consuming: Vec<_> = control_spaces.iter().chain(&data_spaces).copied().collect();
        // Streams live in a Plane's space, on a volume and in the shared state alike: a Host
        // running neither a Control Plane nor a Data Plane keeps none.
        let host_streams = match keys.as_ref().filter(|_| !consuming.is_empty()) {
            Some(operations) => {
                let built = match (&volume, &shared) {
                    (Some(volume), _) => self
                        .stream_engine(
                            volume,
                            &producing,
                            &consuming,
                            &host_identity,
                            operations,
                            data_signing_keys.as_ref(),
                            &time,
                            &retention_members,
                            config.stream_acknowledged_retention(),
                            config.decision_ceiling(),
                        )
                        .map_err(|error| anyhow::anyhow!("{error}"))
                        .context("opening the stream engine")?,
                    (None, Some(shared)) => shared_stream_parts(
                        shared,
                        &consuming,
                        &time,
                        &retention_members,
                        config.decision_ceiling(),
                    )
                    .context("opening the stream consumers")?,
                    (None, None) => {
                        unreachable!("a process is on a volume or on a shared backend")
                    }
                };
                // What the garbage collection runs (WP-5.6b): every producer and consumer.
                prunables = built.all.prunables();
                let mut reads = built.all.reads();
                for (decisions, events) in built.consumers.values() {
                    prunables.push(Arc::clone(decisions) as _);
                    prunables.push(Arc::clone(events) as _);
                    reads = reads
                        .with(Arc::clone(decisions) as _)
                        .with(Arc::clone(events) as _);
                }
                stream_reads = Some(Arc::new(reads));
                Some(built)
            }
            None => None,
        };
        // Each space's streams, the consumers of each consuming space, and every producer of the
        // Host together.
        let (streams, space_streams, ingests) = match host_streams {
            Some(built) => (
                Some(Arc::new(built.all)),
                built
                    .spaces
                    .into_iter()
                    .map(|(space, served)| (space, Arc::new(served)))
                    .collect::<std::collections::BTreeMap<_, _>>(),
                built.consumers,
            ),
            None => (
                None,
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
            ),
        };
        // The memberships (WP-4.1): each space's own side, a Control Plane's the memberships it
        // coordinates, a Data Plane's those it follows its Control Plane with
        // (`req1-iam-community.md` Host Space Capabilities, Membership sides): its store in the
        // space on the volume, rows keyed by its plane id on the shared backend, so a membership
        // mutation a crash left open is resolved before anything reads it.
        // A coordinator restored for disaster recovery on the shared backend re-anchors each
        // membership's chain at its first revision since, as a volume's does (BUG-0199).
        let restored = match &shared {
            Some(shared) if volume.is_none() => {
                permguard_host::restore::anchor(shared.restore.as_ref())
                    .map_err(anyhow::Error::msg)
                    .context("reading the restore of the shared backend")?
            }
            _ => None,
        };
        let sides = permguard_host::membership::Sides::new(
            placed
                .iter()
                .filter(|placed| permguard_host::membership::keeps_a_side(placed.space.kind()))
                .map(|placed| {
                    let plane_id = placed.space.plane_id();
                    let store = match (&volume, &shared) {
                        (Some(volume), _) => permguard_host::membership::Store::open(
                            volume, plane_id,
                        )
                        .with_context(|| {
                            format!(
                                "opening the memberships of {} on {}",
                                placed.space.identifier(),
                                volume.root().display()
                            )
                        })?,
                        (None, Some(shared)) => permguard_host::membership::Store::open_in(
                            (shared.members)(plane_id),
                            restored.clone(),
                        )
                        .with_context(|| {
                            format!("opening the memberships of {}", placed.space.identifier())
                        })?,
                        (None, None) => {
                            unreachable!("a process is on a volume or on a shared backend")
                        }
                    };
                    Ok(permguard_host::membership::Side {
                        space: placed.space.clone(),
                        store,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        );
        // A Control Plane's space follows none: it is its own `control` coordinator, so a remote
        // one it held is ignored; every other space follows the one its configuration names, local
        // or remote (iteration 05, decision C6; CL Memberships).
        sides.hold_control_planes();
        for side in sides.iter() {
            // A member's leases are written once a backup barrier lowers, as the rings' maintenance
            // waits: the snapshot holds the memberships it was inventoried with (BUG-0475).
            if let Some(engine) = &file_mutations {
                side.store.set_hold(Arc::new(engine.barrier()));
            }
            mutations
                .recover(&permguard_host::membership::Memberships(&side.store))
                .map_err(anyhow::Error::msg)
                .with_context(|| {
                    format!(
                        "recovering the membership mutations of {} a crash left open",
                        side.space.identifier()
                    )
                })?;
            // No new invitation, enrollment or approval naming a tenant its fence does not serve
            // (Tenants): the fences of the Control Plane whose side it is.
            if let Some(gate) = fence_gates.get(&side.space.plane_id()) {
                side.store.hold_fences(Arc::clone(gate));
            }
            // The Control Plane reads the Authority Plane's revocations for the memberships it
            // coordinates: until its first successful read since this start, and past
            // `revocation.max_staleness` with none since the last, nothing is admitted (the one
            // rule of `membership::registration::revocations`).
            if side.coordinates() {
                // Every change of the memberships it coordinates is a security mutation of the
                // Control Plane's space, replayed by `restore reconcile` (Restore and clone).
                side.store
                    .number_security(Arc::clone(&mutations), side.space.plane_id());
                side.store.require_revocations(Arc::new(
                    permguard_host::membership::registration::revocations::Freshness::new(
                        config.revocation_max_staleness(),
                    ),
                ));
            }
        }
        // Each side's space keeps its secrets by tenant (`req1-iam-community.md` Files on the
        // volume, Secrets; Tenants on the volume): `spaces/<plane_id>/secrets/tenants/<tenant>/`
        // on the volume, rows keyed by its plane id and tenant on the shared backend, sealed by
        // the `file` custody's key-encryption key, bound to this Host. A Control Plane's space
        // keeps there the zone root it mints per tenant, a Data Plane's the zone keys its Control
        // Plane delivered to it.
        let space_secrets: std::collections::BTreeMap<
            permguard_host_core::ids::PlaneId,
            Arc<dyn permguard_host::secrets::SpaceSecrets>,
        > = {
            let sealer = match &shared {
                Some(_) if volume.is_none() => Some(Arc::new(
                    custodian
                        .sealer(host_identity.host_id())
                        .map_err(anyhow::Error::msg)
                        .context("sealing the spaces' secrets")?,
                )),
                _ => None,
            };
            sides
                .iter()
                .map(|side| {
                    let plane_id = side.space.plane_id();
                    let secrets: Arc<dyn permguard_host::secrets::SpaceSecrets> =
                        match (&volume, &shared, &sealer) {
                            (Some(volume), ..) => Arc::new(
                                permguard_host::secrets::files::FileSpaceSecrets::open(
                                    volume, plane_id,
                                )
                                .with_context(|| {
                                    format!("opening the secrets of {}", side.space.identifier())
                                })?,
                            ),
                            (None, Some(shared), Some(sealer)) => {
                                (shared.secrets)(Arc::clone(sealer), plane_id)
                            }
                            _ => unreachable!("a process is on a volume or on a shared backend"),
                        };
                    Ok((plane_id, secrets))
                })
                .collect::<Result<_>>()?
        };
        // Each Control Plane's space coordinates the zones of its tenants with the roots it keeps,
        // at `operations.secrets.zone_key_version`, this Host the authority of their keys (WP-3.3).
        let zone_key_version: permguard_host::secrets::KeyVersion = config
            .secrets_zone_key_version()
            .parse()
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let coordinators: std::collections::BTreeMap<
            permguard_host_core::ids::PlaneId,
            permguard_host::secrets::Coordinator,
        > = sides
            .coordinating()
            .filter_map(|side| {
                let plane_id = side.space.plane_id();
                space_secrets.get(&plane_id).map(|secrets| {
                    (
                        plane_id,
                        permguard_host::secrets::Coordinator::new(
                            Arc::clone(secrets),
                            host_identity.host_id(),
                            zone_key_version,
                        ),
                    )
                })
            })
            .collect();
        for side in sides.coordinating() {
            // The version keys are delivered at, what the member view compares a receipt with
            // (BUG-0097).
            side.store.hold_root_version(zone_key_version.get());
        }
        let members_joined: Arc<dyn permguard_host::authz::bootstrap::Joined> =
            Arc::new(sides.clone());
        // The Host's backups (WP-7.8). On a volume a prepare a restart cut short is aborted, and
        // recorded: recovery first, so an ending a crash left open is judged on its own write,
        // then what is still prepared is cut. On `postgresql-s3` the barrier is the Host's, kept
        // in its database for every instance until its backup ends or it expires: a start
        // records aborted what expired while no instance ran.
        let backups: Option<Arc<dyn permguard_host::operations::backup::BackupStore>> =
            match (&volume, &file_mutations, &shared) {
                (Some(volume), Some(engine), _) => {
                    let backups = permguard_host::operations::backup::Backups::open(volume)
                        .with_context(|| {
                            format!("opening the backups on {}", volume.host().path().display())
                        })?;
                    engine
                        .recover(&backups)
                        .context("recovering the backup mutations a crash left open")?;
                    let cut = backups
                        .cut(time.now_secs())
                        .context("aborting the backups a restart cut short")?;
                    if !cut.is_empty() {
                        let recorded = backups.record_cut(engine, &cut, time.now_secs());
                        tracing::warn!(
                            event.name = "host.backup_cut",
                            component = "server",
                            backups = cut.len(),
                            recorded,
                            "a restart cut a prepared backup short: it is aborted"
                        );
                    }
                    Some(Arc::new(permguard_host::operations::backup::OnVolume::new(
                        Arc::new(backups),
                        Arc::clone(engine),
                    )))
                }
                (None, None, Some(shared)) => {
                    let backups = (shared.backups)(Arc::clone(&mutations));
                    if let Some(ended) = backups.expire(time.now_secs()) {
                        tracing::warn!(
                            event.name = "host.backup_cut",
                            component = "server",
                            backup = %ended.backup,
                            "a prepared backup's barrier expired with no instance to end it: it is \
                             aborted"
                        );
                    }
                    Some(backups)
                }
                _ => None,
            };
        let _ = retention_members.set(sides.clone());
        // What the Audit Plane acknowledged of the Host's trails, kept by the Host (Audit Plane,
        // Kept first): `host/shipped.cbor` on a volume, a row of the shared state on
        // `postgresql-s3`. Retention deletes a day only once its seal is acknowledged (Audit
        // Plane, Retention), and the audit watch measures the trails against it.
        let shipped_store: Arc<dyn permguard_host::audit::ship::ShippedStore> =
            match (&volume, &shared) {
                (Some(volume), _) => Arc::new(permguard_host::audit::ship::VolumeShipped::new(
                    volume.root(),
                )),
                (None, Some(shared)) => Arc::clone(
                    &shared
                        .handle::<permguard_host::audit::ship::ShippedState>()
                        .context("the shared backend keeps no audit.ship acknowledgements")?
                        .0,
                ),
                (None, None) => unreachable!("a process is on a volume or on a shared backend"),
            };
        audit_engine.gate_retention_with(Arc::new(permguard_host::audit::ship::ShippedFloor {
            engine: Arc::clone(&audit_engine),
            shipped: Arc::clone(&shipped_store),
        }));
        // How far the trails stand behind the Audit Plane: the shipper tells it each
        // acknowledgement (`ShipLag::acknowledged`), the objectives' pass measures it.
        let ship_lag = Arc::new(permguard_host::audit::lag::ShipLag::new(
            Arc::clone(&audit_engine),
            Arc::clone(&shipped_store),
            time.now_secs(),
        ));
        let keys: Option<Arc<dyn KeyManager>> = keys.map(|ring| ring as Arc<dyn KeyManager>);
        let operations_ring = keys.clone();

        record_build(&self.identity, config, self.server.name());

        // What runs beside the server from here on, ended on every way out of this start.
        let mut tasks = Tasks::default();
        // Registered for exactly as long as the server runs. An app may serve more than once in a
        // process — a test certainly does — and a handler left behind by the previous run would be
        // a second listener for the same signal.
        if let (Some(handler), Some(listen)) = (&self.reload_handler, &self.hangup_listener) {
            tasks.hold("the reload listener", listen(Arc::clone(handler)));
        }

        let recorder = self.recorder(&audit, pseudonymizer.as_ref());
        let mut context = self
            .context(config, pseudonymizer.as_deref(), keys)
            .with_audit(audit.as_ref())
            .with_recorder(recorder.clone())
            // The operations the Planes declared of their own, which the Authority Plane in this
            // process lets a scope name (HX-6).
            .with_extension(Arc::new(self.plane_operations(config)));
        if let Some(password) = egress_proxy_password {
            context = context.with_extension(Arc::new(password));
        }
        // On a shared backend, what the Planes compose their own stores over: the one
        // database and the one bucket of the process.
        if let Some(shared) = &shared {
            for handle in &shared.handles {
                context = context.with_extension(Arc::clone(handle));
            }
            // What seals the secrets the Planes keep there, their cursor roots: the `file`
            // custody's key-encryption key, bound to this Host.
            context = context.with_extension(Arc::new(
                custodian
                    .sealer(host_identity.host_id())
                    .map_err(anyhow::Error::msg)
                    .context("sealing the Planes' secrets")?,
            ));
        }
        // An `operations` record the engine could not write degrades the Host's readiness.
        audit_engine.observe(context.health().clone());
        // The process document names the Host by its id (WP-7.4a).
        context
            .health()
            .lifecycle()
            .set_host_id(host_identity.host_id());
        // `host status` publishes where the volume stands, the compatibility mode included (TS-5).
        if let Some(report) = config.storage_report() {
            context.health().lifecycle().set_storage(report.clone());
        }
        if let Some(engine) = &file_mutations {
            engine.observe(context.health().clone());
        }
        // `production` admits the ring in files on this volume, and the Host says so until it
        // moves to a PKCS#11 token or a KMS: whoever holds the volume signs every token.
        if let Some(advice) = authority_host
            .then(|| permguard_offline::factories::authority_tokens_custody_advice(config))
            .flatten()
        {
            tracing::warn!(
                event.name = "keys.token_custody",
                component = "server",
                "{advice}"
            );
            context.health().lifecycle().degrade(
                permguard_core::lifecycle::HOST,
                permguard_offline::factories::TOKEN_CUSTODY,
                advice,
            );
        }

        if let Some(catalog) = &catalog {
            context = context.with_catalog(Arc::clone(catalog));
        }

        // Bootstrap is behind us: the volume is claimed and the configuration validated, and the
        // Host's own state is opening. No listener is bound yet, so nothing earlier is observable.
        context.health().lifecycle().advance(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Phase::Load,
        );

        // The authorization and its authenticator: the Authority Plane's tokens, what the
        // configuration declares public, and the recovery principal's certificate. Built before the
        // Planes register, since every Plane decides with them.
        let file = self.load(config_file)?;
        let HostAuthz {
            authorization,
            authenticator,
            trust,
            bootstrap,
        } = self.authorization_for(
            config,
            config_file,
            &file,
            match (&volume, &shared) {
                (Some(volume), _) => AuthzStores {
                    bootstrap: Arc::new(
                        permguard_host::authz::store::files::FileBootstrap::open(volume)
                            .with_context(|| {
                                format!(
                                    "opening the recovery principal's commitment on {}",
                                    volume.host().path().display()
                                )
                            })?,
                    ),
                    held: Arc::new(
                        permguard_host::authz::held::files::FileHeld::open(volume).with_context(
                            || {
                                format!(
                                    "opening the Authority Plane's keys and lists on {}",
                                    volume.host().path().display()
                                )
                            },
                        )?,
                    ),
                    trail: Arc::clone(&audit_engine),
                },
                (None, Some(shared)) => AuthzStores {
                    bootstrap: Arc::clone(&shared.bootstrap),
                    held: Arc::clone(&shared.held),
                    trail: Arc::clone(&audit_engine),
                },
                (None, None) => unreachable!("a process is on a volume or on a shared backend"),
            },
            &time,
            &mutations,
        )?;
        context = context.with_authenticator(authenticator);
        // The platform record (`req1-iam-community.md` Platform Plane): every space reads the
        // partition's Authority, Audit and Inventory Plane there, never from the configuration.
        // An unfederated Host holds none (Trust: federated or unfederated).
        // Each credential the Host holds is of a kind `infrastructure.sources` names
        // (`req1-iam-community.md` The infrastructure's sources, At the Host; SEC-054): checked now
        // against the record held, and at the first start against the first document read, which
        // stops the Host when it names none of a kind; the trust root is excepted, SEC-050 governs
        // it.
        let held_credentials = permguard_host::platform::held_credentials(
            served
                .iter()
                .map(|served| (&served.space, served.config.as_ref())),
        )
        .map_err(anyhow::Error::msg)?;
        let (stop_infrastructure, infrastructure_refused) = tokio::sync::watch::channel(false);
        let platform = config
            .host_trust()
            .is_federated()
            .then(|| -> Result<_> {
                let held =
                    self.platform_record(config, volume.as_ref(), shared.as_ref(), &audit_engine)?;
                let Some(credentials) = held_credentials else {
                    return Ok(Arc::new(held));
                };
                if let Some(record) = held.current() {
                    permguard_host::platform::check_credentials(&record, &credentials)
                        .map_err(anyhow::Error::msg)?;
                }
                Ok(Arc::new(held.admitting(
                    credentials,
                    Box::new(move || {
                        let _ = stop_infrastructure.send(true);
                    }),
                )))
            })
            .transpose()?;
        // Every record names the Audit Plane the record held names when it is written
        // (`req1-iam-community.md` Audit Plane, Bound): told again at each record the Host
        // follows.
        if let Some(platform) = &platform {
            let engine = Arc::clone(&audit_engine);
            platform.follow(Box::new(move |record| {
                engine.name_audit_plane(record.audit().identifier.to_string());
            }));
        }
        // A peer server is proved only by the infrastructure's sources the record held names
        // (`req1-iam-community.md` The infrastructure's sources, SEC-054).
        if let Some(platform) = &platform {
            let trust = Arc::clone(&trust);
            platform.follow(Box::new(move |record| {
                trust.hold_infrastructure(record.infrastructure());
            }));
        }
        if let Some(platform) = &platform {
            let trust = Arc::clone(&trust);
            platform.follow(Box::new(move |record| {
                let named = record.authority();
                match trust.authority() {
                    // The Authority Plane in this process is the partition's, or it is not this
                    // Host's to trust: a record never names another (Platform Plane, Refresh).
                    Some(held) if authority_host && held != named.identifier => {
                        tracing::error!(
                            event.name = "host.platform_authority_mismatch",
                            component = "server",
                            named = %named.identifier,
                            in_process = %held,
                            "the Authority Plane of this process is not the one the platform \
                             record names: tokens are verified for the one in this process"
                        );
                    }
                    _ if authority_host => {}
                    _ => trust.announce(&named.issuer, &named.identifier),
                }
            }));
        }
        if let Some(platform) = &platform {
            context = context
                .with_extension(Arc::clone(platform) as Arc<dyn std::any::Any + Send + Sync>);
        }
        // A restored Host: its Authority Plane issues no token toward an Audit or Inventory Plane
        // until it has read the Platform Plane's document again (Changing the Audit Plane), and
        // the Planes a `dr` restore left awaiting `restore reconcile` start not ready (Restore and
        // clone): the marker `host/RESTORE` on a volume, a row of the Host's shared state on
        // `postgresql-s3`.
        let restored = match (&volume, &shared) {
            (Some(volume), _) => {
                use permguard_host::restore::RestoreStore as _;
                permguard_host::restore::VolumeRestore(volume)
                    .load()
                    .map_err(|error| anyhow::anyhow!("{error}"))
                    .with_context(|| {
                        format!("reading the restore of {}", config.working_dir().display())
                    })?
            }
            (None, Some(shared)) => shared
                .restore
                .load()
                .map_err(anyhow::Error::msg)
                .context("reading the restore of the shared backend")?,
            (None, None) => unreachable!("a process is on a volume or on a shared backend"),
        };
        if let Some(restored) = &restored {
            context = context.with_extension(Arc::new(permguard_host::restore::Restored(
                restored.generation,
            )));
        }
        // Who this Host and each Plane it runs are, from their credentials: what a token's `aud`
        // must name for their listeners to admit it (One audience a Plane).
        context = context.with_identifier(
            permguard_core::server::HOST_IDENTIFIER,
            host_served.identifier.clone(),
        );
        for placed in &placed {
            context = context.with_identifier(placed.key, placed.served.identifier.clone());
        }
        // What the Audit Plane acknowledged of the Host's trails, and how far they stand behind
        // it: the one store and the one measure the shipper and the audit watch share.
        context = context.with_extension(Arc::new(permguard_host::audit::ship::ShippedState(
            Arc::clone(&shipped_store),
        )));
        context =
            context.with_extension(Arc::clone(&ship_lag) as Arc<dyn std::any::Any + Send + Sync>);
        // Whether the Audit Plane witnessed a space's security mutations (Restore and clone,
        // `witnessed`): read by every answer under `regulated`, which wakes the shipper
        // (`ship_nudged`) and waits for the acknowledgement; an Audit Plane that is a space of this
        // Host witnesses nothing.
        let ship_nudged = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // An unfederated Host has no Audit Plane to witness anything: it composes no witness.
        if let Some(platform) = &platform {
            let witness = Arc::new(permguard_host::audit::witness::Witness::new(
                Arc::clone(&audit_engine),
                Arc::clone(&shipped_store),
                Arc::clone(platform),
                config.assurance().profile()
                    == permguard_core::assurance::AssuranceProfile::Regulated,
                placed
                    .iter()
                    .map(|placed| placed.served.identifier.clone())
                    .collect(),
                {
                    let nudged = Arc::clone(&ship_nudged);
                    Arc::new(move || nudged.store(true, std::sync::atomic::Ordering::SeqCst))
                },
                permguard_host::audit::witness::BOUND,
            ));
            context = context
                .with_extension(Arc::clone(&witness) as Arc<dyn std::any::Any + Send + Sync>);
        }
        // The spaces the Peer API serves, each by its credential.
        context = context.with_extension(Arc::new(permguard_host::credential::PeerApiSpaces::of(
            &space_credentials,
        )));
        // Every space's credential, what a Plane proves who it is with.
        context = context.with_extension(Arc::new(permguard_host::credential::SpaceCredentials(
            space_credentials.clone(),
        )));
        // The coordinators of this process, each published by its Plane once composed: the Host
        // enrolls and registers at them in process (`registering`).
        let in_process = Arc::new(
            permguard_host::membership::registration::host::InProcess::new(
                context
                    .authenticator()
                    .context("the process composes no authenticator")?,
            ),
        );
        context =
            context.with_extension(Arc::clone(&in_process) as Arc<dyn std::any::Any + Send + Sync>);
        // The Audit and Inventory Planes of this process, each published by its module once
        // composed: what the Peer API serves every other Host's shipping, reports and
        // registrations at, by the token's `aud`.
        let peer_planes = Arc::new(permguard_host::api::peer_planes::PeerServedPlanes::default());
        context = context
            .with_extension(Arc::clone(&peer_planes) as Arc<dyn std::any::Any + Send + Sync>);
        // The decisions and events each space counts this boot, by tenant: what the Host's
        // Inventory report carries as each tenant's usage (`reporting`).
        let counted = Arc::new(permguard_host::inventory::Counted::default());
        context =
            context.with_extension(Arc::clone(&counted) as Arc<dyn std::any::Any + Send + Sync>);
        // What each space holds, by tenant, each published by its Plane once composed and
        // measured through its own stores on either backend: what the report carries as each
        // tenant's zones and bytes (`reporting`).
        let holdings = Arc::new(permguard_host::inventory::SpaceHoldings::default());
        context =
            context.with_extension(Arc::clone(&holdings) as Arc<dyn std::any::Any + Send + Sync>);
        // The Control Plane each space follows, on its Peer API, each published by the Plane of
        // its space once composed: the Host registers the space's keys there (`registering`).
        let followed =
            Arc::new(permguard_host::membership::registration::host::Followed::default());
        context =
            context.with_extension(Arc::clone(&followed) as Arc<dyn std::any::Any + Send + Sync>);
        // The Identity Sources the Authority Plane publishes, as this Host holds them: what proves
        // a peer server to be the identifier expected (Who the server is).
        context =
            context.with_extension(Arc::clone(&trust) as Arc<dyn std::any::Any + Send + Sync>);
        // The SVIDs' keys, read from the Workload API by what the composition was given: what a space attested
        // by an X.509-SVID signs its first-contact proof and its registrations with.
        let svid_keys = self.svid_client.as_ref().map(|client| {
            permguard_host::first_contact::SvidKeysOf(
                Arc::clone(client) as Arc<dyn permguard_host::first_contact::SvidKeys>
            )
        });
        if let Some(keys) = &svid_keys {
            context = context.with_extension(Arc::new(keys.clone()));
        }
        let bootstrap_principal = bootstrap
            .bootstrap()
            .context("reading the bootstrap commitment")?
            .map(|held| held.principal);
        // The Authority Plane this Host trusts, what each `control` relationship compares
        // (iteration 05, decision C7): held before any membership session is served.
        for side in sides.iter() {
            side.store.hold_authority(Arc::clone(&trust));
            // Where this Host is reached, as its discovery publishes it, for its coordinators
            // (iteration 05, decisions C8 and I6).
            side.store
                .hold_endpoints(permguard_host::membership::record::Endpoints::dialable(
                    permguard_core::planes::discovery::operations_api_base(config),
                    permguard_core::planes::discovery::host_http_base(config),
                ));
        }

        // The Operations API facade (WP-2.5), when the deployment has an Operations API: the replay
        // journal on the volume, the grant store, every ring this process composes and the
        // lifecycle, built once and served by both transports. Without `admin.addr` nothing is
        // opened: a volume without a listener keeps no replay window.
        // Who serves a ledger under this Host's memberships, for the Plane that provides
        // `policy.mirror` (WP-4.4); none without an Operations API.
        let mut serving: Option<Arc<permguard_host::api::HostApi>> = None;
        // The handler of `policy.mirror` is the Control Plane's, which is composed after the task
        // sessions: they route to a slot it fills (WP-7.12). The watches' hub is shared the same
        // way, so a commit's hint reaches every watch of the ledger.
        // Each Control Plane's space its own slot: its side's task sessions route to it.
        let slots_of = || {
            sides
                .coordinating()
                .map(|side| {
                    (
                        side.space.plane_id(),
                        Arc::new(permguard_host::membership::task::Deferred::default()),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let mirror_slots = slots_of();
        // The slot of the one Control Plane of a Host serves the local task of a Host running
        // both Planes (WP-7.7).
        let local_mirror_slot = match mirror_slots.values().collect::<Vec<_>>().as_slice() {
            [only] => Some(Arc::clone(only)),
            _ => None,
        };
        // And `events.import`'s, which the Control Plane serves from the event consumer
        // (WP-6.2c1).
        let import_slots = slots_of();
        let watch_hub = Arc::new(permguard_host::membership::watch::Hub::default());
        // On a backend other instances share, a hint published here reaches the watches they
        // hold, and theirs the ones held here (WP-28.4); the listening lasts as the Host serves.
        let _hints = shared
            .as_ref()
            .and_then(|shared| shared.handle::<permguard_host::membership::watch::Relayed>())
            .map(|relayed| {
                watch_hub.relay_to(Arc::clone(&relayed.0));
                relayed.0.listen(Arc::downgrade(&watch_hub))
            });
        // On a backend other instances share, a batch a consumer here acknowledges wakes the tails
        // waiting on them, and theirs the ones waiting here (iteration 04, WP-33.2).
        let _arrivals: Vec<_> = match &shared {
            Some(shared) => ingests
                .values()
                .filter_map(|(decisions, events)| {
                    let relayed =
                        shared.handle::<permguard_host::composition::ArrivalsRelayed>()?;
                    let relay = Arc::clone(&relayed.0);
                    decisions.add_relay(Arc::new(move || relay.send("decisions")));
                    let relay = Arc::clone(&relayed.0);
                    events.add_relay(Arc::new(move || relay.send("events")));
                    let (decisions, events) = (Arc::clone(decisions), Arc::clone(events));
                    Some(relayed.0.listen(Box::new(move |stream| match stream {
                        "decisions" => decisions.heard(),
                        "events" => events.heard(),
                        _ => {}
                    })))
                })
                .collect(),
            None => Vec::new(),
        };
        // The coordinating sides, whose silent members the dormancy pass suspends (WP-4.6).
        let mut local_shipper: Option<Arc<permguard_host::membership::local::LocalShipping>> = None;
        let mut coordinating_sides: Vec<Arc<permguard_host::membership::service::Coordinating>> =
            Vec::new();
        // The open task sessions of each Control Plane's space: what its registrar reads to tell
        // another boot beside a live session (Key registration, SEC-007).
        let mut live_sessions = std::collections::BTreeMap::new();
        // The Control Plane each Data Plane's space follows, `dataPlane.control` of its own entry:
        // the entry's configuration, one of a list as well as the only one.
        let followed_of = |space: &permguard_host::spaces::Space| -> Result<
            Option<permguard_core::planes::settings::FollowedControl>,
        > {
            match placed
                .iter()
                .find(|placed| placed.space.plane_id() == space.plane_id())
            {
                Some(placed) if space.kind() == permguard_core::identifier::Kind::DataPlane => {
                    permguard_core::planes::settings::followed_control(&placed.served.config)
                }
                _ => Ok(None),
            }
        };
        // A member opens every session, so it needs no listener to be one (`1-architecture/3`, A
        // member with no listener): a Host embedded in an application composes the same membership
        // side with no ingress when one of its Data Planes follows a Control Plane, each session
        // showing that space's credential. A served Host composes it beside its listener.
        let dials_out = config.is_embedded()
            && placed.iter().try_fold(false, |follows, placed| {
                followed_of(&placed.space).map(|followed| follows || followed.is_some())
            })?;
        if config.admin_addr().is_some() || config.peer_addr().is_some() || dials_out {
            use permguard_host::api::{Assurance, Composition, Effective, HostApi};

            let (replay, truncated): (Arc<dyn permguard_host::api::replay::ReplayStore>, u64) =
                match (&volume, &shared) {
                    (Some(volume), _) => {
                        let (replay, recovery) =
                            permguard_host::api::replay::files::FileReplay::open(
                                volume,
                                time.now_secs(),
                            )
                            .with_context(|| {
                                format!(
                                    "opening the replay journal on {}",
                                    volume.host().path().display()
                                )
                            })?;
                        (Arc::new(replay), recovery.truncated_bytes)
                    }
                    (None, Some(shared)) => (Arc::clone(&shared.plans), 0),
                    (None, None) => {
                        unreachable!("a process is on a volume or on a shared backend")
                    }
                };
            let replay = permguard_host::api::Replay::new(replay);
            let replay = replay.with_time(Arc::clone(&time));
            // An approval a crash left open is committed when its frame is durable (WP-3.9).
            mutations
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
            // The task contracts this Host registered: its own and those its selected Planes
            // declare (WP-4.4), so an approval names no task this Host cannot serve.
            let capabilities = self
                .plane_declarations
                .iter()
                .filter_map(|declare| declare(config))
                .fold(
                    permguard_host::membership::Capabilities::host(),
                    |capabilities, (_, _, declaration)| capabilities.with_declared(&declaration),
                );
            // Without a Control Plane's space this Host serves no zone keys: it does not offer the
            // coordinator's side of `zone.secrets`, so an approval naming it is refused
            // `task_unserved` instead of signing a task nothing can deliver (BUG-0096).
            let capabilities = if coordinators.is_empty() {
                use permguard_host::membership::record::TaskType;
                capabilities.without(TaskType::ZoneSecrets, TaskType::ZoneSecrets.provider())
            } else {
                capabilities
            };
            // The appraisal policy configured; no verifier ships, so `attested` is refused until a
            // composition registers one (WP-4.2, owner decision).
            let appraisal = permguard_host::membership::appraisal::Appraisal::new(
                permguard_host::membership::appraisal::Policy::new(
                    config.membership_appraisal_controls().clone(),
                    config.membership_appraisal_max_binding(),
                ),
                permguard_host::membership::appraisal::Verifiers::default(),
            );
            // The open task sessions, shared by the PeerChannel and the sessions route. A contract
            // the Planes declared answers `not_served_yet` until its package registers the handler
            // (WP-4.4, owner decision). Each Control Plane's space its own: its handlers, its
            // slots and its sessions, over its own side of the memberships (Host Space
            // Capabilities, Membership sides).
            let mut coordinating_spaces = Vec::new();
            let mut tasks_of = std::collections::BTreeMap::new();
            for side in sides.coordinating() {
                let plane_id = side.space.plane_id();
                // The keys this space's members registered here: what their batches and
                // checkpoints verify under (Key registration).
                let member_keys: Arc<dyn permguard_host::composition::MemberKeys> =
                    registration_slots
                        .get(&plane_id)
                        .map(|(_, slot)| Arc::clone(slot) as _)
                        .with_context(|| {
                            format!("no registrations composed for {}", side.space.identifier())
                        })?;
                // The tenant fences of the Control Plane whose side this is.
                let fences = fence_gates.get(&plane_id).cloned().with_context(|| {
                    format!("no tenant fences composed for {}", side.space.identifier())
                })?;
                // The Host serves `zone.secrets` itself, each Control Plane's space with the zone
                // roots it keeps by tenant (WP-4.7).
                let handlers = match coordinators.get(&plane_id).cloned() {
                    Some(coordinator) => permguard_host::membership::task::TaskHandlers::default()
                        .register(
                            permguard_host::membership::record::TaskType::ZoneSecrets,
                            permguard_host::membership::zone::VERSION,
                            Arc::new(permguard_host::membership::zone::ZoneSecrets {
                                coordinator,
                                store: Arc::clone(&side.store),
                                time: Arc::clone(&time),
                                fences,
                            }),
                        )
                        .map_err(|error| anyhow::anyhow!("{error}"))?,
                    None => permguard_host::membership::task::TaskHandlers::default(),
                };
                // The ship tasks' ingest, on this space's consumers (WP-5.3).
                let handlers = match (ingests.get(&plane_id), run_receipts.get(&plane_id)) {
                    (Some((decisions, events)), Some(receipts)) => handlers
                        .register(
                            permguard_host::membership::record::TaskType::DecisionsShip,
                            permguard_stream::engine::ingest::VERSION,
                            Arc::new(permguard_stream::engine::ingest::Ingest {
                                receipt: Some(Arc::clone(receipts)
                                    as Arc<dyn permguard_host::composition::RunReceipt>),
                                consumer: Arc::clone(decisions),
                                keys: Arc::clone(&member_keys),
                            }),
                        )
                        .and_then(|handlers| {
                            handlers.register(
                                permguard_host::membership::record::TaskType::EventsShip,
                                permguard_stream::engine::ingest::VERSION,
                                Arc::new(permguard_stream::engine::ingest::Ingest {
                                    receipt: Some(Arc::clone(receipts)
                                        as Arc<dyn permguard_host::composition::RunReceipt>),
                                    consumer: Arc::clone(events),
                                    keys: Arc::clone(&member_keys),
                                }),
                            )
                        })
                        .map_err(|error| anyhow::anyhow!("{error}"))?,
                    _ => handlers,
                };
                let handlers = match (mirror_slots.get(&plane_id), import_slots.get(&plane_id)) {
                    (Some(mirror), Some(import)) => handlers
                        .register(
                            permguard_host::membership::record::TaskType::PolicyMirror,
                            1,
                            Arc::clone(mirror)
                                as Arc<dyn permguard_host::membership::task::TaskHandler>,
                        )
                        .and_then(|handlers| {
                            handlers.register(
                                permguard_host::membership::record::TaskType::EventsImport,
                                permguard_host::membership::import::VERSION,
                                Arc::clone(import)
                                    as Arc<dyn permguard_host::membership::task::TaskHandler>,
                            )
                        })
                        .map_err(|error| anyhow::anyhow!("{error}"))?,
                    _ => handlers,
                };
                // On a backend other instances share, the open sessions are every instance's: the
                // clone alarm meets an incarnation another instance holds (WP-28.4).
                let live = shared
                    .as_ref()
                    .and_then(|shared| {
                        shared.handle::<permguard_host::membership::task::SharedSessions>()
                    })
                    .map_or_else(Arc::default, |sessions| {
                        Arc::new(permguard_host::membership::task::LiveSessions::shared(
                            (sessions.0)(plane_id),
                        ))
                    });
                let tasks = Arc::new(permguard_host::membership::task::Tasks {
                    live,
                    appraisal: Arc::new(appraisal.clone()),
                    handlers,
                    hub: Arc::clone(&watch_hub),
                    // A member restarted while a cut path kept its old sessions open is refused
                    // until the Operations API drops them, not taken for a clone (BUG-0411).
                    clone_grace: config.limits().dead_peer_noticed_within(),
                    ..permguard_host::membership::task::Tasks::default()
                });
                tasks_of.insert(plane_id, Arc::clone(&tasks));
                live_sessions.insert(plane_id, Arc::clone(&tasks.live));
                // What a coordinator serves on a proven session: an enrollment, a manifest fetch,
                // a revocation asked by its member, and its task sessions.
                let coordinating = Arc::new(permguard_host::membership::service::Coordinating {
                    space: side.space.clone(),
                    store: Arc::clone(&side.store),
                    mutations: Arc::clone(&mutations),
                    identity: Arc::clone(&host_identity),
                    keys: Arc::clone(&key_registry),
                    capabilities: capabilities.clone(),
                    time: Arc::clone(&time),
                    tasks,
                });
                // The Hosts its Control Plane learns are revoked, suspended here.
                if let Some(slot) = revocation_slots.get(&plane_id) {
                    slot.fill(Arc::clone(&coordinating)
                        as Arc<dyn permguard_host::composition::RevokedHosts>)
                        .map_err(anyhow::Error::msg)?;
                }
                // The space as its Peer API routes a session to it by the token's `aud`: its
                // registrations, its side of the memberships, and its credential, what signs the
                // first-contact proof each session opens with.
                let registrations = registration_slots
                    .get(&plane_id)
                    .map(|(_, slot)| Arc::clone(slot))
                    .with_context(|| {
                        format!("no registrations composed for {}", side.space.identifier())
                    })?;
                let credential = space_credentials
                    .iter()
                    .find(|credential| credential.space == Some(plane_id))
                    .and_then(|credential| {
                        permguard_host::first_contact::SigningCredential::of(
                            credential,
                            svid_keys.as_ref(),
                        )
                    })
                    .with_context(|| {
                        format!(
                            "{} has no credential to prove its identifier with in its sessions",
                            side.space.identifier()
                        )
                    })?;
                coordinating_spaces.push(permguard_host::session::CoordinatingSpace {
                    identifier: side.space.identifier().clone(),
                    plane_id,
                    registrations,
                    service: Arc::clone(&coordinating) as Arc<dyn permguard_host::session::Service>,
                    credential,
                });
                coordinating_sides.push(coordinating);
            }
            let session_context = permguard_host::session::Context {
                time: Arc::clone(&time),
                audit: Some(Arc::clone(&audit_engine)),
                metrics: context.metrics().clone(),
            };
            // How this Host, as a member, reaches the Control Planes its spaces follow: each
            // session with the token of the space it acts for. The connection itself is an
            // adapter's: without one composed, this Host reaches no coordinator.
            let connector = self
                .peer_connector
                .as_ref()
                .map(|connect| connect(config, &context))
                .transpose()
                .context("building how this Host reaches the Control Planes its spaces follow")?;
            let api = HostApi::new(Composition {
                authorization: Arc::clone(&authorization),
                replay,
                keys: Arc::clone(&key_registry),
                health: context.health().clone(),
                // The profile in force, the controls added and the relaxations the values amount
                // to: the block discovery publishes too (WP-2.8).
                assurance: Assurance::of(
                    &config.assurance().report(&config.relaxations_in_force()),
                ),
                // The settings, and the public grants beside them (BUG-0202): a structured section
                // with no variable, read from the file the authorization was built from.
                effective: Effective::of(config.effective_settings()).with_public_grants(
                    file.host_auth_knowing(&self.plane_operations(config))
                        .with_context(|| {
                            format!("in the configuration file {}", config_file.display())
                        })?
                        .public
                        .into_iter()
                        .map(|grant| permguard_host::api::config::PublicGrant {
                            operations: grant.operations,
                            selector: grant.selector.to_string(),
                            resource_types: grant.resource_types,
                        }),
                ),
                // The trail every Operations API mutation is recorded in, as the audit routes name
                // it (BUG-0095): never the name of the sink.
                trail: format!(
                    "{}:{}",
                    permguard_host::audit::Class::Security.as_str(),
                    permguard_host::audit::HOST
                ),
                mutations: Some(Arc::clone(&mutations)),
                identity: Some(Arc::clone(&host_identity)),
                time: Arc::clone(&time),
                // Membership sessions: what the listener's configuration amounts to, the
                // PeerChannel refusing when it serves none, and the Control Plane spaces a
                // session reaches by its token's `aud`.
                peer_sessions: permguard_host::api::sessions::PeerSessions {
                    report: config.peer_sessions(),
                    context: Some(session_context),
                    spaces: coordinating_spaces,
                },
                // Every listener and what it demands of its clients (WP-2.11), as discovery
                // publishes them.
                listeners: match &self.listeners {
                    Some(report) => report(config),
                    None => Vec::new(),
                },
                audit: Some(Arc::clone(&audit_engine)),
                // The membership side of each space: a Control Plane's coordinates, a Data
                // Plane's follows its Control Plane (Host Space Capabilities, Membership sides).
                memberships: sides
                    .iter()
                    .map(|side| {
                        let plane_id = side.space.plane_id();
                        let served = space_streams.get(&plane_id);
                        Ok(Arc::new(permguard_host::api::members::MembershipService {
                            space: side.space.clone(),
                            // The Control Plane a Data Plane's side follows and joins.
                            control: followed_of(&side.space)?,
                            store: Arc::clone(&side.store),
                            capabilities: capabilities.clone(),
                            connector: connector.clone(),
                            appraisal: appraisal.clone(),
                            live: tasks_of
                                .get(&plane_id)
                                .map_or_else(Arc::default, |tasks| Arc::clone(&tasks.live)),
                            // The batches its ship tasks deliver (WP-5.4).
                            shipping: served.map(|engine| {
                                Arc::clone(engine)
                                    as Arc<dyn permguard_host::composition::StreamShipping>
                            }),
                            // The origins' history its `events.import` tasks deliver, into this
                            // space's event consumer, for the ledgers a shared consistency mode
                            // names (WP-6.2c2a).
                            importing: ingests
                                .get(&plane_id)
                                .zip(import_receipts.get(&plane_id))
                                .and_then(|((_, events), receipts)| {
                                    import_ledgers(config).map(|ledgers| {
                                        Arc::new(
                                            permguard_host::membership::member::import::Importing {
                                                engine: Arc::clone(events)
                                                    as Arc<
                                                        dyn permguard_host::composition::StreamImport,
                                                    >,
                                                ledgers,
                                                receipt: Arc::clone(receipts)
                                                    as Arc<dyn permguard_host::composition::RunReceipt>,
                                            },
                                        )
                                    })
                                }),
                        }))
                    })
                    .collect::<Result<_>>()?,
            });
            let api = match stream_reads.clone() {
                Some(reads) => api.with_streams(reads),
                None => api,
            };
            // The Audit and Inventory Planes of this Host, as its Peer API serves them.
            let api = api.with_peer_planes(Arc::clone(&peer_planes));
            // The spaces of this Host, what a call about a space's own key sets is checked against.
            let api = api.with_spaces(
                spaces
                    .iter()
                    .flat_map(std::collections::BTreeMap::values)
                    .cloned()
                    .collect(),
            );
            // Every stream the Host ships, judged by a drain, a reset and the shipping watch.
            let api = match &streams {
                Some(streams) => api.with_shipping(
                    Arc::clone(streams) as Arc<dyn permguard_host::composition::StreamShipping>
                ),
                None => api,
            };
            // The gaps of the history each space imports, which an operator accepts (BUG-0128).
            let api = ingests.values().fold(api, |api, (_, events)| {
                api.with_imports(
                    Arc::clone(events) as Arc<dyn permguard_host::composition::StreamImport>
                )
            });
            // The volume a drain receipt names (TD-2).
            let api = match &volume {
                Some(volume) => api.with_volume(volume.id(), volume.generation()),
                None => api,
            };
            // An approval stands for its ttl, and while the approver's token is valid (BUG-0099).
            let api = api.with_approvals(
                config.dual_control_approval_ttl(),
                Arc::clone(&trust) as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
            );
            // The Authority Plane's Host identity an operator confirms (`host authority trust`).
            let api = api.with_authority(Arc::clone(&trust));
            // Each space's credential (`permguard host credential show`).
            let api = api.with_credentials(space_credentials.clone());
            // The application-consistent snapshot's barrier (WP-7.8), on either backend.
            let api = match &backups {
                Some(backups) => api.with_backups(
                    Arc::clone(backups),
                    config.backup_recovery_key_id().map(str::to_owned),
                    config.backup_encryption_profile().map(str::to_owned),
                ),
                None => api,
            };
            // A Host running both Planes ships its Data Plane's decisions and events to its own
            // Control Plane through local tasks, verified under its own `data.attest`: what the
            // Control Plane's public reads answer from, with no membership.
            let both_planes = {
                let selected: Vec<&'static str> = self
                    .plane_declarations
                    .iter()
                    .filter_map(|declare| declare(config))
                    .map(|(plane, _, _)| plane)
                    .collect();
                selected.contains(&"control") && selected.contains(&"data")
            };
            // A Host running one of each: a Data Plane beside several Control Planes follows one
            // of them through a membership of its own space, never a local task.
            let local_shipping = match (
                both_planes,
                control_spaces.as_slice(),
                data_spaces.as_slice(),
                &data_signing_keys,
            ) {
                (true, [control], [data], Some(data_attest)) => match (
                    space_streams.get(data),
                    ingests.get(control),
                    run_receipts.get(control),
                ) {
                    (Some(engine), Some((decisions, events)), Some(receipts)) => {
                        let keys: Arc<dyn permguard_host::composition::MemberKeys> =
                            Arc::new(permguard_host::membership::local::LocalKeys {
                                ring: Arc::clone(data_attest),
                            });
                        Some(Arc::new(
                            permguard_host::membership::local::LocalShipping::new(
                                Arc::clone(engine)
                                    as Arc<dyn permguard_host::composition::StreamShipping>,
                                Arc::new(permguard_stream::engine::ingest::Ingest {
                                    receipt: Some(Arc::clone(receipts)
                                        as Arc<dyn permguard_host::composition::RunReceipt>),
                                    consumer: Arc::clone(decisions),
                                    keys: Arc::clone(&keys),
                                }),
                                Arc::new(permguard_stream::engine::ingest::Ingest {
                                    receipt: Some(Arc::clone(receipts)
                                        as Arc<dyn permguard_host::composition::RunReceipt>),
                                    consumer: Arc::clone(events),
                                    keys,
                                }),
                                host_identity.host_id(),
                                Arc::clone(data_attest),
                            ),
                        ))
                    }
                    _ => None,
                },
                _ => None,
            };
            let api = match local_shipping.clone() {
                Some(local) => api.with_local_shipping(local),
                None => api,
            };
            local_shipper = local_shipping;
            let api = Arc::new(api);
            serving = Some(Arc::clone(&api));
            context = context.with_host_handles(api);
        }

        // The Host: every generic capability once. The Planes' rings, the audit recorder and the
        // secret store reach a Plane only as the handles its declaration grants (P1); the rings are
        // also handed to the Host's own maintenance pass.
        // Readiness, the log and the trail hear of every clock anomaly, one already found at
        // Bootstrap included; a periodic pass notices a jump when no request reads the time.
        time.observe(Arc::new(crate::time::HostClockObserver::new(
            context.health().clone(),
            Some(recorder.clone()),
        )));
        tasks.spawn("the clock's pass", crate::time::tick(Arc::clone(&time)));
        // The Host's credential and its spaces', warned of near their end and recorded, then
        // recorded once expired.
        tasks.spawn(
            "the credentials' watch",
            crate::credential::watch(
                self.credentials(config)?.metered(context.metrics().clone()),
                recorder.clone(),
                Arc::clone(&time),
            ),
        );
        // The Host's work at the Audit and Inventory Plane its platform record names, in this
        // process or on their Peer API: enrolled, its spaces' keys registered, its trails shipped
        // and its report sent; and each Data Plane's keys registered at the Control Plane it
        // follows. At once each is reached, then every `audit.ship_interval` and
        // `inventory.report_interval`, with the record held while the Platform Plane is
        // unreachable. An embedded Host publishes no coordinator of its own, its Planes being
        // facades its application calls (D-584): it runs the pass when its Data Plane follows a
        // Control Plane, as a member registers there before any session, and when its record names
        // an Audit or Inventory Plane in another process, which it reaches on its Peer API as a
        // server Host does; one its application composes beside it is a facade, registered
        // nowhere.
        // An unfederated Host reaches no Audit or Inventory Plane, so how it would is never built,
        // whatever its composition supplies (Trust: federated or unfederated).
        let peers = self
            .shared_peers
            .as_ref()
            .filter(|_| config.host_trust().is_federated())
            .map(|reach| reach(config, &context))
            .transpose()
            .context("building how this Host reaches its Audit and Inventory Plane")?;
        let local: Vec<permguard_core::identifier::PermguardId> = if config.is_embedded() {
            placed
                .iter()
                .map(|placed| placed.served.identifier.clone())
                .filter(|identifier| {
                    matches!(
                        identifier.kind(),
                        permguard_core::identifier::Kind::AuditPlane
                            | permguard_core::identifier::Kind::InventoryPlane
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        if config.is_embedded()
            && peers.is_none()
            && let Some(platform) = &platform
        {
            embedded_reaches_its_shared_planes(platform, &local, context.health())?;
        }
        // An unfederated Host ships to no Audit Plane and reports to no Inventory Plane: its
        // trail stays sealed on its state (Trust: federated or unfederated).
        let ships =
            config.host_trust().is_federated() && (!config.is_embedded() || peers.is_some());
        // How many spaces the registering pass registered at the Control Plane each follows: what
        // a join at start waits for (SEC-002).
        let (at_control_planes, registered_at_control) = tokio::sync::watch::channel(0_usize);
        let registering = (ships || dials_out)
        .then(|| -> Result<crate::registering::Driven> {
            use crate::registering::{Driving, Registers};
            use permguard_host::membership::registration::host::Registrant;
            let store: Arc<dyn permguard_host::membership::registration::host::RegisteredStore> =
                match (&volume, &shared) {
                    (Some(volume), _) => Arc::new(
                        permguard_host::membership::registration::store::VolumeRegistered::new(
                            volume.root(),
                        ),
                    ),
                    (None, Some(shared)) => {
                        shared
                            .handle::<permguard_host::membership::registration::store::SharedRegistrations>()
                            .context("the shared backend keeps no registrations of the Host")?
                            .host
                            .clone()
                    }
                    (None, None) => {
                        unreachable!("a process is on a volume or on a shared backend")
                    }
                };
            // A space registers its own sets, the Host its operations ring.
            let ring = |space: Option<permguard_host_core::ids::PlaneId>,
                        id: permguard_host::composition::RingId| {
                match space {
                    Some(space) => space_rings
                        .iter()
                        .find(|(held, ring, _)| *held == space && *ring == id)
                        .map(|(_, _, ring)| Arc::clone(ring)),
                    None => host_operations
                        .as_ref()
                        .filter(|_| id == permguard_host::composition::HOST_OPERATIONS)
                        .cloned(),
                }
            };
            let spaces = space_credentials
                .iter()
                .filter_map(|credential| {
                    Registers::of(
                        credential
                            .space
                            .map_or(Registrant::Host, Registrant::Space),
                        credential.identifier.clone(),
                        permguard_host::first_contact::SigningCredential::of(
                            credential,
                            svid_keys.as_ref(),
                        ),
                        &ring,
                    )
                })
                .collect();
            Ok(crate::registering::drive(Driving {
                identity: Arc::clone(&host_identity),
                store,
                jobs: jobs.clone(),
                coordinators: Arc::clone(&in_process),
                peers: peers.clone(),
                platform: Arc::clone(platform.as_ref().context(
                    "a Host that registers, ships or reports is federated: it holds a platform \
                     record",
                )?),
                followed: Arc::clone(&followed),
                trust: Arc::clone(&trust),
                spaces,
                // The acknowledgements the Host keeps, the one store retention and the audit watch
                // read: `host/shipped.cbor` on a volume, a row of the shared state on
                // `postgresql-s3`.
                local: local.clone(),
                shipping: ships.then(|| crate::audit_ship::Shipped {
                    shipping: permguard_host::audit::ship::Shipping::new(
                        Arc::clone(&audit_engine),
                        Arc::clone(&shipped_store),
                        host_identity.host_id(),
                    )
                    .unreconciled(
                        restored
                            .iter()
                            .flat_map(|marker| {
                                let awaiting = marker.awaiting.iter().map(|space| space.plane_id);
                                awaiting.filter(|plane_id| marker.awaits(*plane_id))
                            })
                            .map(|plane_id| {
                                if plane_id == permguard_host_core::ids::PlaneId::HOST {
                                    permguard_host::audit::ship::Shipper::Host
                                } else {
                                    permguard_host::audit::ship::Shipper::Space(
                                        *plane_id.as_bytes(),
                                    )
                                }
                            })
                            .collect(),
                    ),
                    engine: Arc::clone(&audit_engine),
                    host_id: host_identity.host_id(),
                    metrics: context.metrics().clone(),
                    lag: Arc::clone(&ship_lag),
                    lifecycle: context.health().lifecycle().clone(),
                    rollback: crate::audit_ship::Rollback::default(),
                    restored_at: restored.as_ref().map(|marker| marker.at),
                }),
                nudged: Arc::clone(&ship_nudged),
                reporting: space_credentials
                    .iter()
                    .find(|credential| credential.space.is_none())
                    .filter(|_| ships)
                    .map(|host| {
                        crate::reporting::Reporting::new(
                            host.identifier.clone(),
                            host_identity.host_id(),
                            host_identity.boot_id(),
                            config.peer_public_url(),
                            placed
                                .iter()
                                .map(|placed| crate::reporting::Space {
                                    plane_id: placed.space.plane_id(),
                                    identifier: placed.served.identifier.clone(),
                                    endpoint: config
                                        .planes()
                                        .iter()
                                        .find(|plane| plane.id().as_str() == placed.served.plane)
                                        .and_then(|plane| {
                                            permguard_core::planes::discovery::advertised(
                                                &placed.served.config,
                                                plane,
                                            )
                                        })
                                        // A listener without TLS is reached from nowhere but
                                        // its own loopback: reported absent, as one not
                                        // reachable from outside (Inventory Plane, Endpoints).
                                        .filter(|url| url.starts_with("https://")),
                                    component: placed.key.to_owned(),
                                })
                                .collect(),
                            sides.clone(),
                            Arc::clone(&counted),
                            context.health().lifecycle().clone(),
                            Arc::clone(&holdings),
                            context.metrics().clone(),
                        )
                    }),
                every: config.audit_ship_interval(),
                report_every: config.inventory_report_interval(),
                time: Arc::clone(&time),
                at_control_planes,
                lifecycle: context.health().lifecycle().clone(),
                metrics: context.metrics().clone(),
            }))
        })
        .transpose()?;
        // Every trail checkpointed now and every `audit.checkpoint_interval` after, a trail with
        // nothing new with a silent checkpoint, and the ended days a stopped process left unsealed
        // sealed with it.
        tasks.spawn(
            "the audit sweep",
            crate::checkpoints::sweep(
                Arc::clone(&audit_engine),
                jobs.clone(),
                config.audit_checkpoint_interval(),
            ),
        );
        // Readiness held while a measured lag or headroom is past its objective's margin (TS-5).
        let monitoring = crate::objectives::drive(
            objectives.clone(),
            crate::objectives::Sources {
                health: context.health().clone(),
                metrics: context.metrics().clone(),
                backups: backups.clone(),
                spool_capacity: (permguard_core::planes::discovery::plane_enabled(config, "data")
                    && config.log_enabled())
                .then(|| config.log_spool_bytes()),
                time: Arc::clone(&time),
                volume_created: volume
                    .as_ref()
                    .map_or(time.now_secs(), |volume| volume_created(volume, &time)),
                qualification_expires_at: match &standing {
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
                shipping: serving
                    .as_ref()
                    .filter(|api| api.ships_streams())
                    .map(Arc::clone),
                audit: Some(Arc::clone(&ship_lag)),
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
        if let Some(quota) = host_quota {
            tasks.spawn(
                "the volume's watch",
                crate::storage_quota::watch(
                    quota,
                    context.health().clone(),
                    context.metrics().clone(),
                ),
            );
        }
        // On a shared backend, readiness held while the database or the bucket does not answer
        // (E28): no change is made then, and the work goes to an instance that can make it.
        if let Some(shared) = &shared {
            tasks.spawn(
                "the backend's watch",
                crate::backend_ready::watch(
                    Arc::clone(&shared.ready),
                    context.health().clone(),
                    shared.outage.clone(),
                ),
            );
        }
        // The streams' garbage collection, at start and every hour, off the request path (WP-5.6b).
        tasks.spawn(
            "the streams' collection",
            crate::stream_gc::drive(
                prunables,
                Arc::clone(&audit_engine),
                Arc::clone(&time),
                jobs.clone(),
            ),
        );
        // The Platform Plane's document, read into the platform record at once and every
        // `platform.refresh`, and the Authority Plane's key set and lists it names, fetched off
        // the request path when the Authority Plane runs in another process (`2-security/8` Keys
        // and lists on a Plane). Beside it, the Authority Plane hands them over in-process.
        // An unfederated Host reads neither (Trust: federated or unfederated).
        let _platform_client = match &platform {
            None => None,
            Some(platform) => Some({
                let refresh = self.authority_refresh.as_ref().context(
                    "this composition has no client to read the Platform Plane's document with: \
                 every Host reads it",
                )?;
                let named = config
                    .platform()
                    .context("`platform` names no Platform Plane")?;
                refresh(
                    Arc::clone(&trust),
                    AuthoritySource {
                        platform: Arc::clone(platform),
                        url: named.url().trim_end_matches('/').to_owned(),
                        // Relative to the volume, as every TLS path of the configuration is.
                        anchor: config.resolve(named.anchor()),
                        platform_refresh: config.platform_refresh(),
                        refresh: config.revocation_refresh(),
                        fetch_authority: !authority_host,
                    },
                    AuthorityObserving {
                        health: context.health().clone(),
                        metrics: context.metrics().clone(),
                        time: Arc::clone(&time),
                    },
                )?
            }),
        };
        // Members silent past their thresholds suspended, then revoked (WP-4.6).
        if !coordinating_sides.is_empty() {
            tasks.spawn(
                "the dormancy pass",
                crate::dormancy::drive(coordinating_sides, jobs.clone()),
            );
        }
        // A Data Plane's space whose `dataPlane.control` now names another Control Plane drops
        // everything it kept of the cluster it left, before it serves, receives a zone key or
        // joins (`req1-iam-community.md` Moving a Data Plane to another cluster, step 5): the join
        // at start comes after this, toward the Control Plane named.
        if let Some(api) = serving.as_ref() {
            for side in sides.following() {
                let plane_id = side.space.plane_id();
                let cluster = permguard_host::composition::ClusterData {
                    tenants: permguard_host::composition::TenantData::of_space(
                        volume.as_ref().map(|volume| volume.root().to_path_buf()),
                        side.space.clone(),
                        space_secrets.get(&plane_id).cloned(),
                    ),
                    consumers: ingests
                        .get(&plane_id)
                        .map(|(decisions, events)| {
                            vec![
                                Arc::clone(decisions)
                                    as Arc<dyn permguard_host::composition::StreamConsumerReads>,
                                Arc::clone(events)
                                    as Arc<dyn permguard_host::composition::StreamConsumerReads>,
                            ]
                        })
                        .unwrap_or_default(),
                };
                api.leave_other_cluster(plane_id, &cluster)
                    .map_err(|refusal| {
                        anyhow::anyhow!(
                            "{}",
                            refusal.error().map(ToString::to_string).unwrap_or_default()
                        )
                    })
                    .with_context(|| {
                        format!(
                            "dropping what `{}` kept of the cluster it left",
                            side.space.identifier()
                        )
                    })?;
            }
        }
        // The zone keys each side that follows a Control Plane is granted as a member, received
        // and confirmed into its own space's secrets, under each key's tenant (WP-4.7).
        let zone_keys: std::collections::BTreeMap<_, _> = sides
            .following()
            .filter_map(|side| {
                let plane_id = side.space.plane_id();
                space_secrets.get(&plane_id).map(|secrets| {
                    let witnesses = match (&volume, &shared) {
                        (Some(volume), _) => permguard_host::secrets::Witnesses::open(volume),
                        (None, Some(shared)) => Ok(permguard_host::secrets::Witnesses::new(
                            Arc::clone(&shared.witnesses),
                        )),
                        (None, None) => {
                            unreachable!("a process is on a volume or on a shared backend")
                        }
                    };
                    witnesses.map(|witnesses| {
                        (
                            plane_id,
                            Arc::new(permguard_host::secrets::ZoneKeys::new(
                                Arc::clone(secrets),
                                witnesses,
                            )),
                        )
                    })
                })
            })
            .collect::<Result<_, _>>()
            .context("opening the delivered zone keys")?;
        // The zone keys this Host's Planes use, read at each use (iteration 05, decision C11): those
        // delivered to each space as a member, reloaded at every zone pass, and for every purpose
        // none delivered those the Control Plane's space of this Host derives, when it runs one
        // (BUG-0344). Each space its own keyring (Host Space Capabilities, Secrets).
        let own_coordinator = match coordinators.values().collect::<Vec<_>>().as_slice() {
            [only] => Some((*only).clone()),
            _ => None,
        };
        let zone_keyrings = crate::zone::Keyrings::of(&sides);
        if let Some(api) = &serving {
            tasks.spawn(
                "the zone keys' pass",
                crate::zone::drive(
                    Arc::clone(api),
                    sides.clone(),
                    zone_keys.clone(),
                    zone_keyrings.clone(),
                    own_coordinator.clone(),
                ),
            );
        }
        // Each Data Plane joins, at start, the Control Plane `dataPlane.control` names, inside the
        // grants there (Memberships, step 2), once its space registered there (SEC-002), and only
        // after it dropped what it kept of a cluster it left (step 5, above).
        if let Some(api) = &serving {
            for joining in crate::join::drive(
                Arc::clone(api),
                context.health().clone(),
                registering.as_ref().map(|_| registered_at_control),
            )? {
                tasks.spawn("the join of a space", joining);
            }
        }
        // Streams an incomplete drain left are shipped again before the Host leaves Load
        // (WP-5.8, owner decision): one pass within the drain budget.
        if let Some(api) = serving.as_ref() {
            crate::shipping::resume(api, config.shutdown_drain_timeout()).await;
        }
        // One shipper for the memberships' ship tasks and the local ones, woken by every durable
        // append (iteration 04, WP-31.3): what is decided reaches its Control Plane within the
        // linger, not at a pass.
        if let Some(shipping) = serving.as_ref().and_then(|api| {
            crate::shipping::drive_observed(
                Arc::clone(api),
                config.ship_linger(),
                Some(crate::shipping::Observing {
                    health: context.health().clone(),
                    metrics: context.metrics().clone(),
                    objective: objectives.evidence_freshness,
                }),
            )
        }) {
            tasks.spawn("the streams' shipper", shipping);
        }
        drop(local_shipper);
        // A `shared-bounded` member imports on a pass its bound can meet, every half of it, and
        // the membership pass leaves the import to it (BUG-0130).
        let shared_bounded =
            config.events_pull_mode() == permguard_core::config::Consistency::SharedBounded;
        if let Some(api) = &serving {
            if shared_bounded {
                tasks.spawn(
                    "the history's import",
                    crate::imports::drive(Arc::clone(api), config.events_pull_max_staleness()),
                );
            }
            tasks.spawn(
                "the memberships' pass",
                crate::memberships::drive(Arc::clone(api), !shared_bounded),
            );
        }
        let mut host = permguard_host::composition::Host::builder()
            .audit(recorder)
            .authorization(authorization)
            .time(Arc::clone(&time))
            .host_id(host_identity.host_id())
            // A Plane's security mutations run in the Host's transaction (WP-3.6): the Control
            // Plane's ref updates (WP-7.12).
            .mutations(Arc::clone(&mutations))
            // What the Control Plane's garbage collection keeps (WP-7.3c), read against the
            // security trail that recorded each hold (BUG-0365).
            .holds(Arc::new(permguard_host::holds::trail::TrailChecked::new(
                match (&volume, &shared) {
                    (Some(volume), _) => Arc::new(
                        permguard_host::holds::files::FileHolds::open(volume)
                            .context("opening the holds")?,
                    ),
                    (None, Some(shared)) => Arc::clone(&shared.holds),
                    (None, None) => {
                        unreachable!("a process is on a volume or on a shared backend")
                    }
                },
                Arc::clone(&audit_engine) as Arc<dyn permguard_host::holds::trail::SecurityTrail>,
            )))
            .watch_hub(watch_hub);
        // On a volume each stream lives in its space (Host Space Capabilities, Streams): the
        // producers in each Data Plane's, the consumers in each Control Plane's, and only the
        // Plane of that space reaches them; on a shared backend each Control Plane's consumers in
        // its space alike.
        for (space, served) in &space_streams {
            host = host.space_streams(
                *space,
                Arc::clone(served) as Arc<dyn permguard_host::composition::StreamEngine>,
            );
        }
        // The zone keys each side received as a member as its receipts stand now, and those the
        // Control Plane's space of this Host derives for every purpose none delivered: a Data
        // Plane keys with its coordinator's keys, so its records compare with that coordinator's
        // (BUG-0344, DEC-0035). The zone pass reloads them at every change (iteration 05,
        // decision C11), so a key received later serves at once.
        crate::zone::reload(&sides, &zone_keys, &zone_keyrings, own_coordinator.as_ref())
            .context("reading the delivered zone keys")?;
        host = host.zone_keyring(Arc::clone(&zone_keyrings.host));
        // The Host's own ring, for the one Plane artifact on it whose payload the Host writes, an
        // export manifest (WP-7.10): the composition refuses any other.
        if let Some(keys) = operations_ring {
            host = host.ring(permguard_host::composition::HOST_OPERATIONS, keys);
        }
        // A Host running both Planes mirrors its own Control Plane through a local task beside
        // its memberships' (WP-7.7): no configured URL, its own `control.attest` the pinned set.
        let selected: Vec<&'static str> = self
            .plane_declarations
            .iter()
            .filter_map(|declare| declare(config))
            .map(|(plane, _, _)| plane)
            .collect();
        let both_planes_mirror =
            selected.contains(&"control") && selected.contains(&"data") && config.mirrors_enabled();
        let local_mirror = both_planes_mirror
            .then(|| control_signing_keys.clone())
            .flatten();
        if both_planes_mirror && local_mirror.is_none() {
            tracing::warn!(
                event.name = "sync.local_unavailable",
                component = "server",
                "this process hosts both Planes and mirrors, but its Control Plane signs under no \
                 `control.attest` ring: its own ledgers cannot be verified, so it does not mirror them"
            );
        }
        host = host.authority_trust(Arc::clone(&trust));
        if let Some(volume) = &volume {
            host = host.volume(volume);
        }
        // Each Plane's space, from the Host's registry: every handle a Plane is given acts in it.
        for (plane, space) in spaces.iter().flatten() {
            host = host.space(*plane, space.clone());
        }
        // Each space's key sets rotate with the Host's other rings, and sign for the Plane of that
        // space alone.
        for (plane_id, ring, keys) in space_rings {
            let keys: Arc<dyn KeyManager> = keys;
            context = context.with_maintained_ring(
                permguard_host_core::rings::in_space(plane_id, ring.as_str()),
                Arc::clone(&keys),
            );
            host = host.space_ring(plane_id, ring, keys);
        }
        // A Plane in no space signs under the Host's ring of its own name, which rotates with
        // the others.
        for (ring, keys) in spaceless_rings {
            let keys: Arc<dyn KeyManager> = keys;
            context = context.with_maintained_ring(ring.as_str(), Arc::clone(&keys));
            host = host.ring(ring, keys);
        }
        // Each space its own side of the memberships (Host Space Capabilities, Membership sides):
        // a Control Plane's space serves its members through its own slots, its own receipts and
        // the members it coordinates; a Data Plane's space mirrors through the tasks of its own
        // memberships, and the local task's beside them when the Host runs one Control Plane
        // (WP-7.2a, WP-7.7), and keys with what its side received.
        for side in sides.iter() {
            let plane_id = side.space.plane_id();
            let own = serving.as_ref().map(|api| {
                Arc::new(permguard_host::composition::SpaceSide {
                    api: Arc::clone(api),
                    space: plane_id,
                })
            });
            let mut members = permguard_host::composition::SpaceMembers {
                zone_keys: zone_keyrings
                    .spaces
                    .iter()
                    .find(|(space, _)| *space == plane_id)
                    .map(|(_, keyring)| Arc::clone(keyring)),
                // On the shared backend a tenant's secrets are rows the space's deletion removes;
                // on a volume its directory goes whole.
                secrets: volume
                    .is_none()
                    .then(|| space_secrets.get(&plane_id).cloned())
                    .flatten(),
                ..permguard_host::composition::SpaceMembers::default()
            };
            if side.coordinates() {
                if let Some(slot) = mirror_slots.get(&plane_id) {
                    members.task_slots.insert(
                        (
                            permguard_host::membership::record::TaskType::PolicyMirror,
                            1,
                        ),
                        Arc::clone(slot),
                    );
                }
                if let Some(slot) = import_slots.get(&plane_id) {
                    members.task_slots.insert(
                        (
                            permguard_host::membership::record::TaskType::EventsImport,
                            permguard_host::membership::import::VERSION,
                        ),
                        Arc::clone(slot),
                    );
                }
                members.serving =
                    own.map(|own| own as Arc<dyn permguard_host::composition::ServingMembers>);
                members.run_receipts = run_receipts.get(&plane_id).cloned();
                members.tenant_fences = fence_gates.get(&plane_id).cloned();
                members.revoked_hosts = revocation_slots.get(&plane_id).cloned();
                members.registrations = registration_slots
                    .get(&plane_id)
                    .map(|(_, slot)| Arc::clone(slot));
                // Its open task sessions, what its registrar tells a clone by (SEC-007).
                members.sessions = live_sessions.get(&plane_id).map(|live| {
                    Arc::clone(live)
                        as Arc<dyn permguard_host::membership::registration::registrar::Sessions>
                });
            } else {
                let tasks = own.map(|own| own as Arc<dyn permguard_host::composition::MirrorTasks>);
                members.mirror_tasks = match (&local_mirror, &local_mirror_slot) {
                    (Some(control_attest), Some(slot)) => Some(Arc::new(
                        permguard_host::membership::local::LocalMirrors::new(
                            tasks,
                            host_identity.host_id(),
                            Arc::clone(slot)
                                as Arc<dyn permguard_host::membership::task::TaskHandler>,
                            Arc::clone(control_attest),
                        ),
                    )
                        as Arc<dyn permguard_host::composition::MirrorTasks>),
                    _ => tasks,
                };
                members.import_receipts = import_receipts.get(&plane_id).cloned();
            }
            host = host.space_members(plane_id, members);
        }
        if let Some(api) = serving {
            host = host
                // The garbage-collection jobs the Planes provide to the Operations API (WP-7.11b).
                .gc_jobs(api.gc_jobs())
                // The presentation and ring statements a pinning caller reads (iteration 06, D9).
                .presenter(Arc::clone(&api) as Arc<dyn permguard_host::composition::Presenter>);
        } else {
            // No Operations API listener: the Host is still presented, from the identity and the
            // rings the key registry holds, or no workspace pinning it could pull from this Server.
            host = host.presenter(
                Arc::clone(&key_registry) as Arc<dyn permguard_host::composition::Presenter>
            );
        }
        let host = host.build();
        // On a member its bootstrap principal is watched, whatever surface it reaches: every use
        // once joined is audited and reported, and the report cleared on a tick (WP-12.4).
        if self.is_member(config) {
            match (context.authenticator(), bootstrap_principal) {
                (Some(inner), Some(principal)) => {
                    let watch = Arc::new(permguard_host::authz::bootstrap::BootstrapWatch::new(
                        inner,
                        principal,
                        Arc::clone(&members_joined),
                        Some(Arc::clone(&audit_engine)),
                        context.health().clone(),
                        Arc::clone(&time),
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
            let mut instances: Vec<permguard_core::PlaneInstance> = placed
                .iter()
                .filter(|placed| placed.served.plane == plane)
                .map(|placed| permguard_core::PlaneInstance {
                    key: placed.key,
                    config: Arc::clone(&placed.served.config),
                    catalog: catalogs
                        .get(placed.key)
                        .cloned()
                        .or_else(|| catalog.clone()),
                })
                .collect();
            // A Plane this release gives no space, an extension's, runs once, as the process.
            if instances.is_empty() {
                instances.push(permguard_core::PlaneInstance {
                    key: plane,
                    config: Arc::new(config.clone()),
                    catalog: catalog.clone(),
                });
            }
            for instance in instances {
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
                if let (Some(restored), Some(space)) = (
                    &restored,
                    spaces.as_ref().and_then(|spaces| spaces.get(key)),
                ) && restored.awaits(space.plane_id())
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
                    .with_plane_instance(plane, instance);
            }
        }

        // A graceful stop ends this boot's `audit.ship` sessions first, while the Planes still
        // serve, an Audit Plane of this process among them, so the next boot registers at once; a
        // crash says nothing and keeps the clone window (D-941).
        // A Host stops, too, when the first document it reads names no source of a credential it
        // holds (SEC-054): it refuses to start, saying why.
        let mut infrastructure_refused = infrastructure_refused;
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
                registering.close().await;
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
        if let Some(reason) = platform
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

/// Records which build is running, as the first record of the stream.
///
/// In `json` there is no banner, so this record is the only thing that says which build produced
/// everything after it — and a stream nobody can attribute to a build is a stream nobody can act on.
/// In `terminal` the banner says the same thing to a human; the record is emitted either way so the
/// two formats carry the same information.
pub fn record_build(identity: &ProductIdentity, config: &Config, host: &str) {
    tracing::info!(
        event.name = "server.build",
        service.name = identity.binary_name(),
        service.version = config.version(),
        server.host = host,
        log.level = config.log_level().as_str(),
        log.format = config.log_format().as_str(),
        otel.enabled = config.otel_enabled(),
        process.pid = std::process::id(),
        "build"
    );
    // Development mode turns refusals into acceptances, and it is allowed only under the
    // `development` profile: said once, at the head of the stream, by its setting's name
    // (BUG-0488).
    if config.development_mode() {
        tracing::warn!(
            event.name = "server.development_mode",
            setting = "development_mode",
            assurance = config.assurance().profile().as_str(),
            "development mode is on: configurations a production profile refuses are accepted"
        );
    }
}

/// The service objectives judged under the profile (TS-5): missing or inconsistent ones refused
/// from `production`, reported below. Answers the validation state discovery publishes.
fn objectives_checked(
    config: &Config,
    objectives: &permguard_core::objectives::Objectives,
    storage: &permguard_core::volume::VolumeConfig,
) -> Result<&'static str> {
    use permguard_core::codes::storage as codes;

    let data = permguard_core::planes::discovery::plane_enabled(config, "data");
    let limits = permguard_core::objectives::Limits {
        mirrors_stale_after: (data && config.mirrors_enabled())
            .then(|| config.mirrors_stale_after()),
        decision_spool_age: (data && config.log_enabled()).then(|| config.log_spool_age()),
        audit_ship_max_lag: config.audit_ship_max_lag(),
        audit_ship_interval: config.audit_ship_interval(),
        backup_retention: config.backup_retention(),
        host_quota_bytes: storage.quotas.host.bytes,
        ship_linger: Some(config.ship_linger()),
    };
    let missing = objectives.missing();
    let inconsistent = objectives.inconsistencies(&limits);
    let production = config
        .assurance()
        .profile()
        .at_least(permguard_core::assurance::AssuranceProfile::Production);
    if production && !missing.is_empty() {
        bail!(
            "{}: from the `{}` profile every service objective is declared; add {} to \
             `objectives`",
            codes::OBJECTIVES_INCOMPLETE,
            config.assurance().profile(),
            missing.join(", ")
        );
    }
    if production && !inconsistent.is_empty() {
        bail!(
            "{}: {}",
            codes::OBJECTIVES_INCONSISTENT,
            inconsistent.join("; ")
        );
    }
    if !missing.is_empty() {
        tracing::warn!(
            event.name = "host.objectives_incomplete",
            code = codes::OBJECTIVES_INCOMPLETE,
            missing = %missing.join(", "),
            "accepted under `development`, refused from `production`"
        );
    }
    for found in &inconsistent {
        tracing::warn!(
            event.name = "host.objectives_inconsistent",
            code = codes::OBJECTIVES_INCONSISTENT,
            detail = %found,
            "accepted under `development`, refused from `production`"
        );
    }
    Ok(if missing.is_empty() && inconsistent.is_empty() {
        "validated"
    } else {
        "incomplete"
    })
}

/// A space this Host serves, the Host's own or a Plane's: what its credential names, read from the
/// configuration of that space.
struct ServedSpace {
    /// The kind's Plane id (`control`), or [`permguard_core::server::HOST_IDENTIFIER`].
    plane: &'static str,
    space: permguard_host::credential::Space,
    config: Arc<Config>,
    identifier: permguard_core::identifier::PermguardId,
}

/// Whether `kind` is a Plane of the trust root, which every Host proves under `platform.anchor`
/// before any SPIFFE mapping can be read: the Platform Plane or the Authority Plane.
fn is_trust_root(kind: permguard_core::identifier::Kind) -> bool {
    use permguard_core::identifier::Kind;
    matches!(kind, Kind::PlatformPlane | Kind::AuthorityPlane)
}

/// Refuses an X.509-SVID on any space of a Host that runs the Platform Plane or the Authority
/// Plane, before anything is read (`req1-iam-community.md` Authority Plane and SPIFFE, Trust root;
/// SEC-050). A space's SVID takes the identifier the published rules give it, read from the
/// Identity Sources the Host holds in force, else from the Authority Plane its platform record
/// names: on such a Host that read reaches this very process before it listens, so the Host would
/// start only while the Identity Sources it holds are in force, and never again once it stayed
/// stopped past their expiry, an hour after they were signed. The two Planes' own spaces are
/// refused an SVID by their own rule, as the start reads their identifiers
/// ([`MappedIdentifiers::svid`]).
fn refuse_svid_on_trust_root(
    spaces: &[(&'static str, permguard_host::credential::Space, Arc<Config>)],
) -> Result<()> {
    let Some(root) = spaces
        .iter()
        .map(|(_, space, _)| space)
        .find(|space| is_trust_root(space.kind))
    else {
        return Ok(());
    };
    for (_, space, config) in spaces {
        if is_trust_root(space.kind) {
            continue;
        }
        if permguard_host::credential::svid_of(config, space)
            .map_err(anyhow::Error::msg)?
            .is_some()
        {
            bail!(
                "{}'s credential is an SVID, and this Host runs {}: an SVID's identifier is what \
                 the Authority Plane's published Identity Sources map it to, which this Host would \
                 read from itself before it listens, and could not once the ones it holds expire, \
                 an hour after they were signed. Every space of a Host that runs the Platform Plane \
                 or the Authority Plane proves itself by a certificate under `platform.anchor`: \
                 give it one (`{}.cert` and `.key`), or let `autogenerate` write the development \
                 one; prove by SVIDs the Hosts that run neither",
                space.what,
                root.what,
                space.section
            );
        }
    }
    Ok(())
}

/// How long a Host asks again, at start, for the documents that map the identifiers of its spaces
/// while they fail (`req1-iam-community.md` Authority Plane and SPIFFE; An external PKI): with the
/// first SVID's 30 s, a start stays within the 120 s a lab waits for its Host to answer.
const PUBLISHED_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The first pause before those documents are asked again, doubled each time up to
/// [`PUBLISHED_AGAIN_AT_MOST`]: the rule the first SVID is waited for by.
const PUBLISHED_AGAIN_FIRST: std::time::Duration = std::time::Duration::from_millis(100);

/// The longest pause between two asks for those documents.
const PUBLISHED_AGAIN_AT_MOST: std::time::Duration = std::time::Duration::from_secs(2);

/// The identifiers of this Host's spaces proved by an X.509-SVID or by a certificate an external
/// PKI names by its own names (`req1-iam-community.md` Authority Plane and SPIFFE, One SVID per
/// space; An external PKI; Who the server is): what the published rules give each SPIFFE ID or
/// certificate's names, read from the published Identity Sources the Host holds in force, else
/// from the Authority Plane its platform record names, or, with none held, the Platform Plane's
/// document names, each server proved under `platform.anchor`. That read is asked again while it
/// fails, for [`Self::wait`] at most, and what it gave, or why it gave nothing, is kept for every
/// space.
struct MappedIdentifiers<'a> {
    client: Option<&'a dyn SvidClient>,
    config: &'a Config,
    volume: Option<&'a permguard_host_core::storage::volume::Volume>,
    shared: Option<&'a permguard_host::backend::Shared>,
    /// The time, seconds since the epoch, each document is checked against: taken again at each
    /// ask, so a document read late is checked against the time it is read at.
    now: &'a (dyn Fn() -> u64 + Sync),
    /// How long the documents are asked again while they fail: [`PUBLISHED_WAIT`], but in a test.
    wait: std::time::Duration,
    /// The documents read and the time they were read at, or why none were.
    read: std::sync::OnceLock<Result<(Published, u64), String>>,
}

impl MappedIdentifiers<'_> {
    /// The identifier of `space`, proved by the SVID `id` the Workload API at `socket` gives.
    fn svid(
        &self,
        space: &permguard_host::credential::Space,
        socket: &str,
        id: &str,
    ) -> Result<permguard_core::identifier::PermguardId> {
        // The Platform Plane and the Authority Plane are proved under `platform.anchor` by a URI
        // SAN of their own identifier, before any mapping can be read (Who the server is).
        if is_trust_root(space.kind) {
            bail!(
                "{}'s credential is an SVID: every Host and client proves it under \
                 `platform.anchor` by the identifier its certificate names, before any SPIFFE \
                 mapping is read; give it a certificate ({}.cert and .key)",
                space.what,
                space.section
            );
        }
        // An SVID where the platform record the Host holds names no `spiffe` source is refused by
        // its setting before any mapping is read (`req1-iam-community.md` The infrastructure's
        // sources, At the Host; SEC-054).
        if let Some(record) = self.record().map_err(anyhow::Error::msg)? {
            permguard_host::platform::check_credentials(
                &record,
                &[permguard_host::platform::HeldCredential {
                    setting: space.section,
                    kind: permguard_core::platform::SourceKind::Spiffe,
                }],
            )
            .map_err(anyhow::Error::msg)?;
        }
        let client = self.client.context(
            "this build reads no SVID from the Workload API: give the space a certificate",
        )?;
        let chain = off_the_runtime(|| client.svid(socket, id))
            .map_err(|why| anyhow::anyhow!("reading {}'s SVID {id}: {why}", space.what))?;
        let (read, at) = self
            .read
            .get_or_init(|| self.published())
            .as_ref()
            .map_err(|why| anyhow::anyhow!("{why}"))
            .with_context(|| {
                format!(
                    "{}'s identifier is what the published Identity Sources map the SVID {id} to",
                    space.what
                )
            })?;
        permguard_host::authz::server::mapped_space(
            &read.document,
            read.record.infrastructure(),
            &chain,
            space.kind,
            permguard_core::platform::SourceKind::Spiffe,
            *at,
        )
        .map_err(|why| anyhow::anyhow!("{why}"))
        .with_context(|| {
            format!(
                "`{}` is an SVID, {id}, which maps to no identifier of {}: the \
                     infrastructure's identities admit only the sources the platform's \
                     `infrastructure.sources` names",
                space.section, space.what
            )
        })
    }

    /// The identifier of `space`, proved by `chain`, its certificate and intermediates, DER, a
    /// certificate an external PKI names by its own names alone.
    fn certificate(
        &self,
        space: &permguard_host::credential::Space,
        chain: &[Vec<u8>],
    ) -> Result<permguard_core::identifier::PermguardId> {
        // A certificate where the platform record the Host holds names no `x509` source is
        // refused by its setting before any mapping is read (SEC-054).
        if let Some(record) = self.record().map_err(anyhow::Error::msg)? {
            permguard_host::platform::check_credentials(
                &record,
                &[permguard_host::platform::HeldCredential {
                    setting: space.section,
                    kind: permguard_core::platform::SourceKind::X509,
                }],
            )
            .map_err(anyhow::Error::msg)?;
        }
        let (read, at) = self
            .read
            .get_or_init(|| self.published())
            .as_ref()
            .map_err(|why| anyhow::anyhow!("{why}"))
            .with_context(|| {
                format!(
                    "{}'s identifier is what the published Identity Sources map the names of its \
                     certificate to",
                    space.what
                )
            })?;
        permguard_host::authz::server::mapped_space(
            &read.document,
            read.record.infrastructure(),
            chain,
            space.kind,
            permguard_core::platform::SourceKind::X509,
            *at,
        )
        .map_err(|why| anyhow::anyhow!("{why}"))
        .with_context(|| {
            format!(
                "`{}` is a certificate that names no Permguard ID, whose names map to no \
                     identifier of {}: the infrastructure's identities admit only the sources the \
                     platform's `infrastructure.sources` names",
                space.section, space.what
            )
        })
    }

    /// The platform record the Host holds, none before its first start read one.
    fn record(&self) -> Result<Option<permguard_core::platform::PlatformRecord>, String> {
        use permguard_host::platform::PlatformStore as _;
        match (self.volume, self.shared) {
            (Some(volume), _) => {
                permguard_host::platform::VolumePlatform::new(volume.root()).load()
            }
            (None, Some(shared)) => shared.platform.load(),
            (None, None) => unreachable!("a process is on a volume or on a shared backend"),
        }
    }

    /// The published Identity Sources in force and the platform record that names the
    /// infrastructure's sources among them, with the time they are checked against: the ones the
    /// Host holds, else read now, asked again while the read fails, for [`Self::wait`] at most;
    /// past it, why the last ask failed.
    fn published(&self) -> Result<(Published, u64), String> {
        let store: Arc<dyn permguard_host::authz::held::HeldStore> =
            match (self.volume, self.shared) {
                (Some(volume), _) => Arc::new(
                    permguard_host::authz::held::files::FileHeld::open(volume)
                        .map_err(|error| error.to_string())?,
                ),
                (None, Some(shared)) => Arc::clone(&shared.held),
                (None, None) => unreachable!("a process is on a volume or on a shared backend"),
            };
        let now = (self.now)();
        let held =
            permguard_host::authz::AuthorityTrust::kept_in(store, None, now).identity_sources(now);
        let record = self.record()?;
        if let (Some(document), Some(record)) = (held, &record) {
            return Ok((
                Published {
                    document,
                    record: record.clone(),
                },
                now,
            ));
        }
        let named = self
            .config
            .platform()
            .ok_or("`platform` names no Platform Plane")?;
        let anchor = Arc::new(permguard_host::authz::server::PlatformAnchor::read(
            &self.config.resolve(named.anchor()),
        )?);
        let client = self
            .client
            .ok_or("this build reads no published Identity Sources")?;
        asked_again(self.wait, || {
            let (anchor, now) = (Arc::clone(&anchor), (self.now)());
            off_the_runtime(|| {
                client.published(
                    named.url(),
                    named.identifier(),
                    anchor,
                    record.as_ref(),
                    now,
                )
            })
            .map(|published| (published, now))
        })
        .map_err(|why| {
            format!(
                "the published Identity Sources were not read within {}s, asked again while the \
                 read failed; its last answer: {why}",
                self.wait.as_secs()
            )
        })
    }
}

/// What `read` answers, asked again while it fails, after a pause that doubles from
/// [`PUBLISHED_AGAIN_FIRST`] to [`PUBLISHED_AGAIN_AT_MOST`], for `bound` at most: past it, why its
/// last ask failed. The first failure is logged, once, so a start that waits says why.
fn asked_again<T>(
    bound: std::time::Duration,
    mut read: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    let until = std::time::Instant::now() + bound;
    let mut pauses = published_pauses();
    let mut first = true;
    loop {
        let why = match read() {
            Ok(read) => return Ok(read),
            Err(why) => why,
        };
        let pause = pauses.next().unwrap_or(PUBLISHED_AGAIN_AT_MOST);
        if std::time::Instant::now() + pause >= until {
            return Err(why);
        }
        if first {
            first = false;
            tracing::warn!(
                event.name = "host.identity_sources_unread",
                component = "host",
                error = %why,
                wait_secs = bound.as_secs(),
                "the published Identity Sources that map this Host's identifiers were not read: \
                 asked again while the read fails"
            );
        }
        std::thread::sleep(pause);
    }
}

/// The pauses between two asks for the documents that map a space's identifier, in turn: from
/// [`PUBLISHED_AGAIN_FIRST`], doubled each time up to [`PUBLISHED_AGAIN_AT_MOST`].
fn published_pauses() -> impl Iterator<Item = std::time::Duration> {
    std::iter::successors(Some(PUBLISHED_AGAIN_FIRST), |pause| {
        Some((*pause * 2).min(PUBLISHED_AGAIN_AT_MOST))
    })
}

/// Runs `work`, which blocks on a runtime of its own, on a thread outside the one the caller runs
/// on: a runtime is never started inside another.
pub(crate) fn off_the_runtime<T: Send>(
    work: impl FnOnce() -> Result<T, String> + Send,
) -> Result<T, String> {
    std::thread::scope(|scope| {
        scope
            .spawn(work)
            .join()
            .unwrap_or_else(|_| Err("the read stopped unexpectedly".to_owned()))
    })
}

/// A Plane this Host runs: the key its handles, identifier and lifecycle are kept under, the kind's
/// Plane id when the Host runs one Plane of the kind, else one of its space's own; and its space,
/// from the registry.
struct Placed<'a> {
    served: &'a ServedSpace,
    key: &'static str,
    space: permguard_host::spaces::Space,
}

/// The Planes `served` names, each given its key and its space in `registry`. Several Planes of
/// one kind are told apart by their plane id alone, on a volume and on the shared backend alike:
/// each keeps its state, and its audit trails, under its own plane id.
fn placed<'a>(
    served: &'a [ServedSpace],
    registry: &permguard_host::spaces::Spaces,
) -> Result<Vec<Placed<'a>>> {
    let planes: Vec<&ServedSpace> = served
        .iter()
        .filter(|served| served.plane != permguard_core::server::HOST_IDENTIFIER)
        .collect();
    planes
        .iter()
        .map(|served| {
            let space = registry.of(&served.identifier).cloned().with_context(|| {
                format!("{} has no space in the Host's registry", served.space.what)
            })?;
            let several = planes
                .iter()
                .filter(|other| other.plane == served.plane)
                .count()
                > 1;
            let key = if several {
                permguard_host::spaces::qualified(served.plane, space.plane_id())
            } else {
                served.plane
            };
            Ok(Placed { served, key, space })
        })
        .collect()
}

/// Each space's credential, the Host's first: `served` read again with its source and key, in
/// the space the registry holds for it, a key `custodian` holds opened and matched to its certificate.
fn space_credentials(
    host: &ServedSpace,
    planes: &[Placed<'_>],
    custodian: &permguard_host::keys::custody::Custodian,
) -> Result<Vec<permguard_host::credential::SpaceCredential>> {
    use permguard_host::credential::SpaceCredential;

    std::iter::once((host, None))
        .chain(
            planes
                .iter()
                .map(|placed| (placed.served, Some(placed.space.plane_id()))),
        )
        .map(|(served, plane_id)| {
            SpaceCredential::read(
                &served.config,
                &served.space,
                plane_id,
                served.identifier.clone(),
                custodian,
            )
            .map_err(anyhow::Error::msg)
        })
        .collect()
}

/// The Host's spaces kept in `registry`: reconciled with the Planes `served` names, each added
/// space recorded in the log.
fn opened_spaces(
    registry: &dyn permguard_host::spaces::SpaceStore,
    served: &[ServedSpace],
    time: &permguard_host::time::TimeGuard,
) -> Result<permguard_host::spaces::Spaces> {
    let configured: Vec<_> = served
        .iter()
        .filter(|served| served.plane != permguard_core::server::HOST_IDENTIFIER)
        .map(|served| served.identifier.clone())
        .collect();
    let reconciled =
        permguard_host::spaces::open(registry, &configured, time.now_secs().saturating_mul(1000))
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    for space in &reconciled.added {
        tracing::info!(
            event.name = "host.space_added",
            component = "host",
            plane_id = %space.plane_id(),
            identifier = %space.identifier(),
            "a new space, recorded in the Host's registry"
        );
    }
    Ok(reconciled.spaces)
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

/// Probes the filesystem under the volume's `host/state` and qualifies its tuple for `profile`
/// (WP-1.3, TS-5) at `now`, the Host's guarded time, logging what was found; the refusal carries
/// the reason's registered code.
/// The custody of the Host identity's keys, judged before anything is written to it: a
/// relaxation of the Host the profile may forbid (owner decision of 2026-10-08). Answers the
/// configuration with the relaxation it carries.
fn custody_checked(
    config: &Config,
    custodian: &permguard_host::keys::custody::Custodian,
) -> Result<Config> {
    use permguard_core::assurance::Relaxation;
    use permguard_core::config::KeyCustody;

    let config = match custodian.custody_of(permguard_host_core::rings::HOST_IDENTITY) {
        KeyCustody::Development => config
            .clone()
            .with_host_relaxation(Relaxation::CustodyPlaintext),
        KeyCustody::File | KeyCustody::Pkcs11 | KeyCustody::Kms => config.clone(),
    };
    config
        .assurance()
        .check(&config.relaxations_in_force())
        .map_err(|refused| {
            anyhow::anyhow!(
                "{refused}; keys held in plaintext are the `development` custody: set \
                 `operations.keys.custody` to `file`, `pkcs11` or `kms`"
            )
        })?;
    Ok(config)
}

/// The Host identity a shared backend keeps (iteration 03, WP-28.1): opened and verified, or
/// provisioned when the profile allows it, under the deployment's id, its keys through their
/// custody in the backend's slots. What [`Composition::host_identity_for`] does on a volume.
fn host_identity_shared(
    config: &Config,
    shared: &permguard_host::backend::Shared,
    time: &Arc<permguard_host::time::TimeGuard>,
    custodian: &Arc<permguard_host::keys::custody::Custodian>,
) -> Result<(
    Arc<permguard_host::identity::Identity>,
    bool,
    Config,
    permguard_host::keys::custody::Prepared,
)> {
    use permguard_host::identity::{self, Home, Identity, IdentityError};
    use permguard_host_core::rings::HOST_IDENTITY;

    // A reset a crash interrupted is completed offline before the Host starts.
    if identity::reset::marked_in(shared.identity.as_ref())
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .is_some()
    {
        bail!(
            "an identity reset began in the `{}` backend and did not complete: complete it \
             before a start",
            shared.backend
        );
    }
    let config = custody_checked(config, custodian)?;
    let provisioned = identity::provisioned_in(shared.identity.as_ref(), &shared.home)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("reading the Host identity's INIT")?;
    // One home for every instance: the deployment's id. The claim generation a volume gives a
    // start has no counterpart here; a boot id per instance is WP-28.5's.
    let home = Home {
        id: shared.home,
        generation: 0,
    };
    let provider_for = |host_id: &HostId, suite| {
        custodian.provider(
            HOST_IDENTITY,
            *host_id,
            Arc::clone(&shared.identity_slots),
            identity::stored_public_in(Arc::clone(&shared.identity)),
            suite,
        )
    };
    let mut prepared = permguard_host::keys::custody::Prepared::default();
    let (opened, fresh) = match &provisioned {
        Some(held) => {
            let suite = held.suite.unwrap_or(identity::Suite::Ed25519Sha256V1);
            let (provider, done) = provider_for(&held.host_id, suite)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("preparing the custody of the Host identity's keys")?;
            prepared = done;
            (
                Identity::open_in(Arc::clone(&shared.identity), home, provider),
                false,
            )
        }
        None => {
            let suite = config
                .host_identity_suite()
                .and_then(identity::Suite::from_name)
                .unwrap_or(identity::Suite::Ed25519Sha256V1);
            let now = time.now_secs();
            (
                Identity::provision_in(
                    Arc::clone(&shared.identity),
                    home,
                    |host_id| {
                        provider_for(host_id, suite)
                            .map(|(provider, _)| provider)
                            .map_err(IdentityError::from)
                    },
                    suite,
                    now,
                    now.saturating_mul(1000),
                ),
                true,
            )
        }
    };
    let opened = opened
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| {
            format!(
                "opening the Host identity in the `{}` backend",
                shared.backend
            )
        })?;
    if fresh
        && let Some(expected) = config.host_identity_witness()
        && expected != opened.witness()
    {
        bail!("`host.identity.witness` names another identity than the one just provisioned");
    }
    // What a reset provisions the next identity with (WP-4.1): the same custody, in the same
    // slots, its keys bound to the `host_id` the reset mints.
    let (slots, store, custody, suite) = (
        Arc::clone(&shared.identity_slots),
        Arc::clone(&shared.identity),
        Arc::clone(custodian),
        opened.suite(),
    );
    let provisioner: permguard_host::identity::reset::Provisioner = Arc::new(move |host_id| {
        custody
            .provider(
                HOST_IDENTITY,
                *host_id,
                Arc::clone(&slots),
                identity::stored_public_in(Arc::clone(&store)),
                suite,
            )
            .map(|(provider, _)| provider)
            .map_err(IdentityError::from)
    });
    Ok((
        Arc::new(opened.with_provisioner(provisioner)),
        fresh,
        config,
        prepared,
    ))
}

/// The decision and event consumers of a coordinator, whatever keeps their runs: kept as long as
/// the task shipping them says (WP-5.6b), the decisions held to what the store accepts in clear.
fn configured_consumers(
    decision_consumer: permguard_stream::engine::Consumer<permguard_decisions::stream::Codec>,
    event_consumer: permguard_stream::engine::Consumer<permguard_events::stream::Codec>,
    members: &Arc<std::sync::OnceLock<permguard_host::membership::Sides>>,
    ceiling: Option<permguard_core::decisions::IncludeSection>,
) -> (
    Arc<permguard_stream::engine::Consumer<permguard_decisions::stream::Codec>>,
    Arc<permguard_stream::engine::Consumer<permguard_events::stream::Codec>>,
) {
    // Their consumers, what this Host ingests as a coordinator over `decisions.ship` and
    // `events.ship` (WP-5.3), kept as long as the task shipping them says (WP-5.6b).
    let retention = |task| {
        Arc::new(crate::stream_gc::ShipRetention {
            members: Arc::clone(members),
            task,
        })
    };
    let decision_consumer = decision_consumer.with_retention_source(retention(
        permguard_host::membership::record::TaskType::DecisionsShip,
    ));
    // What the decision store accepts in clear, held over what a coordinator ingests exactly
    // as over the Control Plane's own ingest (`controlPlane.decisions.accept`).
    let decision_consumer = match ceiling {
        Some(ceiling) => decision_consumer.with_admission(Arc::new(move |bytes: &[u8]| {
            let record: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
            match permguard_decisions::ceiling::beyond(&record, &ceiling) {
                Some(member) => Err(permguard_decisions::ceiling::refusal(&member)),
                None => Ok(()),
            }
        })),
        None => decision_consumer,
    };
    // The events' also keeps the origins this Host imports as long as its Data Plane's
    // windows read them (WP-6.2c2b1).
    let event_retention = Arc::new(crate::stream_gc::EventRetention {
        ship: crate::stream_gc::ShipRetention {
            members: Arc::clone(members),
            task: permguard_host::membership::record::TaskType::EventsShip,
        },
        consumer: std::sync::OnceLock::new(),
    });
    let event_consumer = event_consumer.with_retention_source(Arc::clone(&event_retention)
        as Arc<dyn permguard_stream::engine::retention::RetentionSource>);
    let decision_consumer = Arc::new(decision_consumer);
    let event_consumer = Arc::new(event_consumer);
    let _ = event_retention
        .consumer
        .set(Arc::downgrade(&event_consumer));
    (decision_consumer, event_consumer)
}

/// The consumers of each space of `consuming` on a backend that is not a volume (iteration 03,
/// WP-28.1): their runs where the backend keeps them, under the plane id of the space that
/// consumes them. No producer: a Data Plane, the only producer, keeps its state on files (E6).
fn shared_stream_parts(
    shared: &permguard_host::backend::Shared,
    consuming: &[permguard_host_core::ids::PlaneId],
    time: &Arc<permguard_host::time::TimeGuard>,
    members: &Arc<std::sync::OnceLock<permguard_host::membership::Sides>>,
    ceiling: Option<permguard_core::decisions::IncludeSection>,
) -> Result<HostStreams> {
    let runs = shared
        .handle::<permguard_stream::engine::consumer::store::ConsumerRuns>()
        .context("the shared backend keeps no stream consumer's runs")?;
    let decisions = permguard_decisions::stream::descriptor();
    let events = permguard_events::stream::descriptor();
    let mut streams = HostStreams::default();
    for &space in consuming {
        let (decision_consumer, event_consumer) = configured_consumers(
            permguard_stream::engine::Consumer::over(
                (runs.0)(space, &decisions),
                decisions.clone(),
                permguard_decisions::stream::Codec,
                Arc::clone(time),
            )?,
            permguard_stream::engine::Consumer::over(
                (runs.0)(space, &events),
                events.clone(),
                permguard_events::stream::Codec,
                Arc::clone(time),
            )?,
            members,
            ceiling.clone(),
        );
        streams.consume(space, decision_consumer, event_consumer);
    }
    Ok(streams)
}

/// A space's decision and event consumers.
type Consumers = (
    Arc<permguard_stream::engine::Consumer<permguard_decisions::stream::Codec>>,
    Arc<permguard_stream::engine::Consumer<permguard_events::stream::Codec>>,
);

/// The streams of a Host (Host Space Capabilities, Streams): each space's own, served to the Plane
/// of that space alone, and every producer together, what the Host ships, cuts over and reads.
#[derive(Default)]
struct HostStreams {
    /// Every producer of the Host, whatever space it lives in.
    all: permguard_stream::engine::Served,
    /// Each space's producers and consumers.
    spaces: std::collections::BTreeMap<
        permguard_host_core::ids::PlaneId,
        permguard_stream::engine::Served,
    >,
    /// Each consuming space's consumers.
    consumers: std::collections::BTreeMap<permguard_host_core::ids::PlaneId, Consumers>,
}

impl HostStreams {
    /// Serves `decisions` and `events` as the consumers of `space`.
    fn consume(
        &mut self,
        space: permguard_host_core::ids::PlaneId,
        decisions: Arc<permguard_stream::engine::Consumer<permguard_decisions::stream::Codec>>,
        events: Arc<permguard_stream::engine::Consumer<permguard_events::stream::Codec>>,
    ) {
        let served = self.spaces.remove(&space).unwrap_or_default();
        self.spaces.insert(
            space,
            served
                // What the Control Plane's public decision reads answer from (WP-6.1b).
                .with_consumer(permguard_decisions::stream::STREAM, Arc::clone(&decisions))
                // And its public event reads (WP-6.2b).
                .with_consumer(permguard_events::stream::STREAM, Arc::clone(&events)),
        );
        self.consumers.insert(space, (decisions, events));
    }
}

/// The stores the Host's authorization reads: the recovery principal's commitment, what it
/// holds of the Authority Plane, and the trail its first contact with the Authority Plane's Host
/// identity is recorded in.
struct AuthzStores {
    bootstrap: Arc<dyn permguard_host::authz::BootstrapStore>,
    held: Arc<dyn permguard_host::authz::held::HeldStore>,
    trail: Arc<permguard_host::audit::Engine>,
}

/// The Host's one time service over `mark`, the high-water mark its backend keeps.
fn time_guard(
    config: &Config,
    mark: Arc<dyn permguard_host::time::ClockMark>,
) -> Result<Arc<permguard_host::time::TimeGuard>> {
    Ok(Arc::new(permguard_host::time::TimeGuard::open(
        mark,
        Arc::new(permguard_host::time::SystemClock),
        Arc::new(permguard_host::time::SystemMonotonic::new()),
        config.time_max_clock_skew(),
    )?))
}

fn qualify_volume(
    volume: &permguard_host_core::storage::volume::Volume,
    storage: &permguard_core::volume::VolumeConfig,
    profile: permguard_core::assurance::AssuranceProfile,
    now: i64,
) -> Result<permguard_host_core::storage::qualify::Standing> {
    use permguard_host_core::storage::{probe, qualify};

    let state = volume
        .host()
        .subdir("state", true)
        .context("opening the state directory the probe works in")?;
    let report = probe::probe(
        &state,
        &probe::Request {
            floors: storage.floors,
            reserve_bytes: 0,
        },
    )?;
    let tuple = qualify::running_tuple(&report.identity, storage);
    let standing = qualify::qualify(&report.identity, storage, profile, now)?;
    tracing::info!(
        event.name = "volume.qualified",
        qualification = standing.as_str(),
        evidence = standing.evidence().unwrap_or(""),
        storage_class = %tuple.storage_class,
        driver = %tuple.driver,
        filesystem = %tuple.filesystem,
        version = %tuple.version,
        device = %report.identity.device,
        "the volume passed the probe"
    );
    if !matches!(standing, qualify::Standing::Qualified { .. }) {
        tracing::warn!(
            event.name = "volume.unqualified",
            code = permguard_core::codes::storage::UNQUALIFIED,
            qualification = standing.as_str(),
            "the volume is not qualified: accepted below `production`, or under its published \
             compatibility mode, and never under `regulated`"
        );
    }
    Ok(standing)
}

/// The most bytes a witness file holds: `sha256:`, 64 hex characters, and room for line ends.
const WITNESS_FILE_MAX_BYTES: u64 = 128;

/// The Host identity's witness on `volume`, checked against `config` before anything is written
/// to the volume — the key-encryption key's witness included (WP-3.2): a replaced or rolled-back
/// volume, or one never provisioned where the profile requires it, is refused first.
fn identity_witness_checked(
    config: &Config,
    witness: Option<String>,
    place: &str,
) -> Result<Option<String>> {
    use permguard_core::assurance::{AssuranceProfile, Control};

    let assurance = config.assurance();
    // The witness from its file, when the orchestrator mounts one per replica: a file not there
    // yet is a witness not recorded yet, said below as one. A witness is a line: a file that is
    // not a regular one, or longer than one, holds none.
    let from_file = match config.host_identity_witness_file() {
        Some(path) => match std::fs::metadata(path) {
            Ok(meta) if !meta.is_file() || meta.len() > WITNESS_FILE_MAX_BYTES => bail!(
                "`host.identity.witness_file` {} is not a file holding one witness",
                path.display()
            ),
            Ok(_) => Some(
                std::fs::read_to_string(path)
                    .with_context(|| {
                        format!("reading `host.identity.witness_file` {}", path.display())
                    })?
                    .trim()
                    .to_owned(),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "reading `host.identity.witness_file` {}: {error}",
                    path.display()
                ));
            }
        },
        None => None,
    };
    if let Some(stated) = from_file.as_deref() {
        let hex = stated.strip_prefix("sha256:").unwrap_or_default();
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            bail!(
                "`host.identity.witness_file` holds no witness: `sha256:` and 64 lowercase hex \
                 characters, as `permguard host identity provision` prints it"
            );
        }
    }
    let expected = config.host_identity_witness().or(from_file.as_deref());
    if witness.is_none() && assurance.profile() != AssuranceProfile::Development {
        bail!(
            "the Host identity is not provisioned {place}: under the `{}` profile it is \
             created by `permguard host identity provision` before the first start, which \
             prints the witness to keep outside where the identity is kept",
            assurance.profile()
        );
    }
    match (expected, &witness) {
        (Some(expected), Some(held)) if expected != held => bail!(
            "`host.identity.witness` does not match this volume's identity: the volume was \
             replaced or rolled back, or the witness is another Host's"
        ),
        // The value is not printed here: a witness copied from the volume it is meant to check
        // checks nothing. It is the one recorded at provisioning, outside the volume.
        (None, Some(_)) if assurance.requires(Control::IdentityWitness) => bail!(
            "the `{}` profile requires `host.identity.witness`, the value `permguard host \
             identity provision` printed and the operator kept outside the volume{}",
            assurance.profile(),
            config
                .host_identity_witness_file()
                .map(|path| format!(
                    ", in {}: record it there (a chart prints it in the Pod's `identity` log)",
                    path.display()
                ))
                .unwrap_or_default()
        ),
        _ => {}
    }
    Ok(witness)
}

/// The ledgers the member side imports (WP-6.2c2a, owner decision of 2026-10-19): `ledgers[]` of
/// the pull configuration, under a shared consistency mode; `None` when there are none. A ledger
/// whose zone or ledger is not an identifier is left out, said once.
fn import_ledgers(config: &Config) -> Option<Vec<permguard_core::authz::Resource>> {
    if !config.events_pull_mode().is_shared() {
        return None;
    }
    let ledgers: Vec<permguard_core::authz::Resource> = config
        .events_pull_ledgers()
        .iter()
        .filter_map(|held| {
            let named = format!(
                "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                held.zone, held.ledger
            );
            match permguard_core::authz::Resource::parse(&named) {
                Ok(resource) => Some(resource),
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.membership.import_ledger_invalid",
                        component = "host",
                        resource = %named,
                        error = %error,
                        "a configured ledger names no resource: it is not imported"
                    );
                    None
                }
            }
        })
        .collect();
    (!ledgers.is_empty()).then_some(ledgers)
}

impl Composition {
    /// The platform record the Host holds (`req1-iam-community.md` Platform Plane, Held): on a
    /// volume `host/platform.cbor`; on the shared backend a row of the Host's shared state,
    /// written under its lease. Each document it follows, and each it refuses, is in the Host's
    /// trail.
    fn platform_record(
        &self,
        config: &Config,
        volume: Option<&permguard_host_core::storage::volume::Volume>,
        shared: Option<&permguard_host::backend::Shared>,
        trail: &Arc<permguard_host::audit::Engine>,
    ) -> Result<permguard_host::platform::HeldPlatform> {
        use permguard_host::platform::{HeldPlatform, TrailRecorder, VolumePlatform};
        let named = config
            .platform()
            .context("`platform` names no Platform Plane")?;
        let store: Arc<dyn permguard_host::platform::PlatformStore> = match (volume, shared) {
            (Some(volume), _) => Arc::new(VolumePlatform::new(volume.root())),
            (None, Some(shared)) => Arc::clone(&shared.platform),
            (None, None) => unreachable!("a process is on a volume or on a shared backend"),
        };
        let held = HeldPlatform::kept_in(named.identifier().clone(), store);
        Ok(held.recording(Arc::new(TrailRecorder(Arc::clone(trail)))))
    }
}

/// What `permguard-embedded` must be built with to reach an Audit or Inventory Plane in another
/// process.
const SHARED_PLANES_FEATURE: &str = "`permguard-embedded`'s `shared-planes` feature";

/// The Audit and Inventory Plane `record` names that this process does not run among `local`.
fn remote_shared_planes(
    record: &permguard_core::platform::PlatformRecord,
    local: &[permguard_core::identifier::PermguardId],
) -> Vec<String> {
    [&record.audit().identifier, &record.inventory().identifier]
        .into_iter()
        .filter(|named| !local.contains(named))
        .map(ToString::to_string)
        .collect()
}

/// An embedded Host composed with no way to reach a shared Plane in another process
/// (`req1-iam-community.md` Audit Plane: "Every Host ships"; Key registration; D-889): refused at
/// start when the record it holds names an Audit or Inventory Plane this process does not run,
/// naming the feature; a record that comes later and names one is reported, `degraded:
/// shared_planes`, so the gap is never silent.
fn embedded_reaches_its_shared_planes(
    platform: &Arc<permguard_host::platform::HeldPlatform>,
    local: &[permguard_core::identifier::PermguardId],
    health: &permguard_core::Health,
) -> Result<()> {
    if let Some(record) = platform.current() {
        let remote = remote_shared_planes(&record, local);
        if !remote.is_empty() {
            bail!(
                "the platform record names {} in another process: this embedded Host ships and \
                 reports there only when built with {SHARED_PLANES_FEATURE}",
                remote.join(" and ")
            );
        }
    }
    let (lifecycle, local) = (health.lifecycle().clone(), local.to_vec());
    platform.follow(Box::new(move |record| {
        let remote = remote_shared_planes(record, &local);
        if remote.is_empty() {
            lifecycle.restore(permguard_core::lifecycle::HOST, "shared_planes");
        } else {
            lifecycle.degrade(
                permguard_core::lifecycle::HOST,
                "shared_planes",
                format!(
                    "the platform record names {} in another process: this embedded Host ships \
                     and reports there only when built with {SHARED_PLANES_FEATURE}",
                    remote.join(" and ")
                ),
            );
        }
    }));
    Ok(())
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

    fn served(path: &str) -> ServedSpace {
        ServedSpace {
            plane: "control",
            space: permguard_host::credential::Space::of_plane("control").expect("a space"),
            config: Arc::new(Config::default()),
            identifier: permguard_core::identifier::PermguardId::parse(&format!(
                "permguard://cluster.local/global/local-region/platform/{path}"
            ))
            .expect("an identifier"),
        }
    }

    /// Two Control Planes of one Host, in the registry of a volume.
    fn two_control_planes(
        root: &std::path::Path,
    ) -> (Vec<ServedSpace>, permguard_host::spaces::Spaces) {
        let volume = permguard_host_core::storage::volume::Volume::claim(
            root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let served = vec![
            served("control-plane/billing"),
            served("control-plane/payments"),
        ];
        let configured: Vec<_> = served.iter().map(|a| a.identifier.clone()).collect();
        let registry = permguard_host::spaces::open(
            &permguard_host::spaces::VolumeSpaces::new(&volume),
            &configured,
            1_800_000_000_000,
        )
        .expect("the registry")
        .spaces;
        (served, registry)
    }

    /// SEC-018, Instances (`req1-iam-community.md`): two Planes of one kind are each kept under its
    /// own plane id, on a volume and on `postgresql-s3` alike, and one Plane of a kind keeps the
    /// kind's key.
    #[test]
    fn sec_018_several_planes_of_one_kind_are_each_kept_under_its_plane_id() {
        let root = std::env::temp_dir().join(format!("pg-placed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a folder");
        let (served, registry) = two_control_planes(&root);
        let kept = placed(&served, &registry).expect("kept apart");
        let keys: Vec<_> = kept.iter().map(|placed| placed.key).collect();
        for (placed, key) in kept.iter().zip(&keys) {
            assert_eq!(
                *key,
                permguard_host::spaces::qualified("control", placed.space.plane_id()),
                "each under its own plane id"
            );
        }
        assert_ne!(keys[0], keys[1]);
        // One Plane of a kind keeps the kind's key.
        let one = placed(&served[..1], &registry).expect("one Plane of a kind");
        assert_eq!(one[0].key, "control");
        let _ = std::fs::remove_dir_all(root);
    }

    /// A space of this Host, `plane` its Plane or the Host's own, attested by the SVID `id` from
    /// the Workload API when given, by nothing stated otherwise.
    fn space_of(
        plane: &'static str,
        svid: Option<&str>,
    ) -> (&'static str, permguard_host::credential::Space, Arc<Config>) {
        let space = if plane == permguard_core::server::HOST_IDENTIFIER {
            permguard_host::credential::HOST
        } else {
            permguard_host::credential::Space::of_plane(plane).expect("a Plane's space")
        };
        let stated: Vec<(String, String)> = svid
            .map(|id| {
                vec![
                    (
                        space.keys.spiffe_socket.to_owned(),
                        "unix:///run/spire/sockets/agent.sock".to_owned(),
                    ),
                    (space.keys.spiffe_id.to_owned(), id.to_owned()),
                ]
            })
            .unwrap_or_default();
        let config = Config::from_layers(
            permguard_core::BuildSettings::new("9.9.9", "2026", "Test Holder"),
            space.keys.settings().map(str::to_owned).to_vec(),
            Layers::new().with_environment(stated),
        )
        .expect("the layers build a config");
        (plane, space, Arc::new(config))
    }

    const HOST: &str = permguard_core::server::HOST_IDENTIFIER;

    /// Authority Plane and SPIFFE, Trust root (`req1-iam-community.md`), SEC-050: an SVID on any
    /// space of a Host that runs the Authority Plane or the Platform Plane stops the start, naming
    /// the space, the Plane that makes it the trust root, and the certificate to give instead.
    #[test]
    fn sec_050_an_svid_on_a_space_of_the_trust_root_is_refused() {
        let said = refuse_svid_on_trust_root(&[
            space_of(
                HOST,
                Some("spiffe://acme.com/global/eu-west-1/platform/host/01a26437"),
            ),
            space_of("authority", None),
        ])
        .expect_err("the Host's own SVID beside the Authority Plane")
        .to_string();
        assert!(
            said.starts_with(
                "the Host's credential is an SVID, and this Host runs the Authority Plane"
            ),
            "{said}"
        );
        assert!(said.contains("`platform.anchor`"), "{said}");
        assert!(said.contains("(`credential.cert` and `.key`)"), "{said}");

        let said = refuse_svid_on_trust_root(&[
            space_of(HOST, None),
            space_of("platform", None),
            space_of(
                "data",
                Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
            ),
        ])
        .expect_err("a Data Plane's SVID beside the Platform Plane")
        .to_string();
        assert!(
            said.starts_with(
                "the Data Plane's credential is an SVID, and this Host runs the Platform Plane"
            ),
            "{said}"
        );
        assert!(
            said.contains("(`dataPlane.credential.cert` and `.key`)"),
            "{said}"
        );
    }

    /// SEC-054, D29 (`req1-iam-community.md` The infrastructure's sources, At the Host): the
    /// credentials the start checks against `infrastructure.sources` are each space's, by the
    /// setting that states it and its kind, an SVID `spiffe`, anything else `x509`; a Host that
    /// runs the Platform Plane or the Authority Plane, the trust root, is checked against none,
    /// SEC-050 governing it; and a certificate in a SPIFFE-only platform or an SVID in a CA-only
    /// one stops the start, naming the setting.
    #[test]
    fn sec_054_the_start_checks_each_spaces_credential_by_its_kind_outside_the_trust_root() {
        use permguard_core::platform::SourceKind;
        use permguard_host::platform::{HeldCredential, check_credentials, held_credentials};
        let spaces = [
            space_of(HOST, None),
            space_of(
                "data",
                Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
            ),
        ];
        let held = held_credentials(
            spaces
                .iter()
                .map(|(_, space, config)| (space, config.as_ref())),
        )
        .expect("read")
        .expect("no trust root on this Host");
        assert_eq!(
            held,
            [
                HeldCredential {
                    setting: "credential",
                    kind: SourceKind::X509
                },
                HeldCredential {
                    setting: "dataPlane.credential",
                    kind: SourceKind::Spiffe
                },
            ]
        );
        let platform = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("the development record, its source `local` of kind x509");
        let said = check_credentials(&platform, &held).expect_err("an SVID in a CA-only platform");
        assert!(
            said.starts_with("`dataPlane.credential` is an SVID, of kind `spiffe`"),
            "{said}"
        );
        for trust_root in ["authority", "platform"] {
            let spaces = [
                space_of(HOST, None),
                space_of(trust_root, None),
                space_of("data", None),
            ];
            assert_eq!(
                held_credentials(
                    spaces
                        .iter()
                        .map(|(_, space, config)| (space, config.as_ref()))
                ),
                Ok(None),
                "{trust_root}: the trust root is checked under `platform.anchor`"
            );
        }
    }

    /// SEC-054, D29 (`req1-iam-community.md` The infrastructure's sources, At the Host): on a Host
    /// that holds a platform record naming no `spiffe` source, a space configured with an SVID is
    /// refused by its setting before its SVID is read or mapped.
    #[test]
    fn sec_054_an_svid_the_platform_record_names_no_source_of_is_refused_by_its_setting() {
        use permguard_host::platform::PlatformStore as _;
        let root = std::env::temp_dir().join(format!("pg-svid-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a folder");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let record = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("the development record, its source `local` of kind x509");
        permguard_host::platform::VolumePlatform::new(volume.root())
            .store(&record)
            .expect("held");
        let (_, space, config) = space_of(
            "data",
            Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
        );
        let mapped = MappedIdentifiers {
            client: None,
            config: &config,
            volume: Some(&volume),
            shared: None,
            now: &permguard_core::time::unix_now,
            wait: PUBLISHED_WAIT,
            read: std::sync::OnceLock::new(),
        };
        let said = mapped
            .svid(
                &space,
                "unix:///run/spire/sockets/agent.sock",
                "spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01",
            )
            .expect_err("no `spiffe` source in the record")
            .to_string();
        assert!(
            said.starts_with("`dataPlane.credential` is an SVID, of kind `spiffe`"),
            "{said}"
        );
        assert!(said.contains("only local (x509)"), "{said}");
        drop(volume);
        let _ = std::fs::remove_dir_all(root);
    }

    /// SEC-050: a Host that runs neither Plane of the trust root takes SVIDs for any of its spaces;
    /// the trust root with certificates alone starts; and the trust root's own SVID is left to its
    /// own rule, which names the Plane, as the start reads its identifier.
    #[test]
    fn sec_050_svids_are_taken_wherever_the_trust_root_does_not_run() {
        refuse_svid_on_trust_root(&[
            space_of(
                HOST,
                Some("spiffe://acme.com/global/eu-west-1/platform/host/01a26437"),
            ),
            space_of(
                "control",
                Some("spiffe://acme.com/global/eu-west-1/platform/control-plane/billing"),
            ),
            space_of(
                "data",
                Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
            ),
        ])
        .expect("no trust root on this Host");
        refuse_svid_on_trust_root(&[
            space_of(HOST, None),
            space_of("platform", None),
            space_of("authority", None),
            space_of("control", None),
        ])
        .expect("every space by a certificate");
        refuse_svid_on_trust_root(&[
            space_of(HOST, None),
            space_of(
                "authority",
                Some("spiffe://acme.com/global/eu-west-1/platform/authority-plane"),
            ),
        ])
        .expect("the Authority Plane's own SVID is refused by its own rule");
    }

    /// The Workload API of a test: the one SVID it gives.
    struct OneSvid(Vec<u8>);

    impl permguard_host::first_contact::SvidKeys for OneSvid {
        fn read(
            &self,
            _socket: &str,
            _id: &str,
        ) -> Result<(Vec<u8>, permguard_host::first_contact::Zeroizing<Vec<u8>>), String> {
            Err("no key is read here".to_owned())
        }
    }

    impl SvidClient for OneSvid {
        fn svid(&self, _socket: &str, _id: &str) -> Result<Vec<Vec<u8>>, String> {
            Ok(vec![self.0.clone()])
        }

        fn published(
            &self,
            _url: &str,
            _platform: &permguard_core::identifier::PermguardId,
            _anchor: Arc<permguard_host::authz::server::PlatformAnchor>,
            _record: Option<&permguard_core::platform::PlatformRecord>,
            _now: u64,
        ) -> Result<Published, String> {
            Err("the Identity Sources the Host holds are in force: nothing is read".to_owned())
        }
    }

    /// `req1-iam-community.md` Authority Plane and SPIFFE (One SVID per space), D29: a space proved
    /// by an SVID takes, at start, the identifier its source's rules give its SPIFFE ID, read from
    /// the published Identity Sources the Host holds on its volume, when the identity that covers
    /// it admits that source beside a CA; one the identity does not admit maps to nothing.
    #[test]
    fn an_svid_space_takes_its_identifier_from_the_identity_sources_the_host_holds() {
        use permguard_authority_contract::published::{
            IdentityState, MapRule, PublishedIdentity, PublishedIdentitySource, SourceKind,
        };
        use permguard_host::authz::authority::Contact;
        use permguard_host::authz::testing::{ISSUER, TestAuthority, identity_source};
        use permguard_host_core::x509::testing::Ca;

        let root = std::env::temp_dir().join(format!(
            "permguard-runtime-svid-held-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a folder");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let now = permguard_core::time::unix_now();
        let publisher = TestAuthority::new();
        let trust = permguard_host::authz::AuthorityTrust::kept_in(
            Arc::new(
                permguard_host::authz::held::files::FileHeld::open(&volume).expect("the store"),
            ),
            Some(ISSUER),
            now,
        );
        trust
            .accept_keys(&publisher.key_set(), now, Contact::Attested)
            .expect("the key sets");
        let planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
        let spire = Ca::new("acme SPIRE", None);
        let spiffe = |name: &str, identities: &[&str]| PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            name: name.to_owned(),
            kind: SourceKind::Spiffe,
            anchors: vec![spire.pem()],
            trust_domain: Some("acme.com".to_owned()),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
            }],
            identities: identities
                .iter()
                .map(|identity| PublishedIdentity {
                    identifier: (*identity).to_owned(),
                    subject: None,
                    state: IdentityState::Active,
                })
                .collect(),
            ..identity_source(name, planes)
        };
        // The platform record the Host holds names both among the infrastructure's sources.
        let development =
            permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
        let held = permguard_host::platform::document::sealed(
            development.platform().clone(),
            vec![
                permguard_core::platform::InfrastructureSource {
                    name: "acme-ca".to_owned(),
                    kind: SourceKind::X509,
                },
                permguard_core::platform::InfrastructureSource {
                    name: "acme-spire".to_owned(),
                    kind: SourceKind::Spiffe,
                },
            ],
            development.authority().clone(),
            development.audit().clone(),
            development.inventory().clone(),
        )
        .expect("the record");
        {
            use permguard_host::platform::PlatformStore as _;
            permguard_host::platform::VolumePlatform::new(volume.root())
                .store(&held)
                .expect("held");
        }
        let id = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
        let (svid, _) = spire.issue_server(id, &[]);
        let (_, space, config) = space_of("control", Some(id));
        let identifier = |sources: Vec<PublishedIdentitySource>, revision: u64| {
            trust
                .accept_identity_sources(&publisher.identity_sources(revision, now, sources), now)
                .expect("held");
            let client = OneSvid(svid.clone());
            MappedIdentifiers {
                client: Some(&client),
                config: &config,
                volume: Some(&volume),
                shared: None,
                now: &|| now,
                wait: PUBLISHED_WAIT,
                read: std::sync::OnceLock::new(),
            }
            .svid(&space, "unix:///run/spire/sockets/agent.sock", id)
        };
        assert_eq!(
            identifier(
                vec![
                    identity_source("acme-ca", planes),
                    spiffe("acme-spire", &[planes])
                ],
                1
            )
            .expect("mapped")
            .to_string(),
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
        );
        // The identity of `billing` admits the CA alone: the trust domain proves nothing for it.
        let carved = PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            identities: vec![
                PublishedIdentity {
                    identifier: planes.to_owned(),
                    subject: None,
                    state: IdentityState::Active,
                },
                PublishedIdentity {
                    identifier:
                        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
                            .to_owned(),
                    subject: Some(
                        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
                            .to_owned(),
                    ),
                    state: IdentityState::Active,
                },
            ],
            ..identity_source("acme-ca", planes)
        };
        let refused =
            identifier(vec![carved, spiffe("acme-spire", &[planes])], 2).expect_err("not admitted");
        assert!(
            format!("{refused:#}").contains("does not admit"),
            "{refused:#}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The Platform Plane and the Authority Plane of a test: each ask of the published Identity
    /// Sources refused `refusals` times, then answered with what `answer` makes; every ask kept,
    /// whether it held a platform record and the time it was asked at.
    struct Answering {
        svid: Vec<u8>,
        refusals: usize,
        answer: Box<dyn Fn() -> Published + Send + Sync>,
        asked: std::sync::Mutex<Vec<(bool, u64)>>,
    }

    impl Answering {
        fn asked(&self) -> Vec<(bool, u64)> {
            self.asked.lock().expect("the asks").clone()
        }
    }

    impl permguard_host::first_contact::SvidKeys for Answering {
        fn read(
            &self,
            _socket: &str,
            _id: &str,
        ) -> Result<(Vec<u8>, permguard_host::first_contact::Zeroizing<Vec<u8>>), String> {
            Err("no key is read here".to_owned())
        }
    }

    impl SvidClient for Answering {
        fn svid(&self, _socket: &str, _id: &str) -> Result<Vec<Vec<u8>>, String> {
            Ok(vec![self.svid.clone()])
        }

        fn published(
            &self,
            _url: &str,
            _platform: &permguard_core::identifier::PermguardId,
            _anchor: Arc<permguard_host::authz::server::PlatformAnchor>,
            record: Option<&permguard_core::platform::PlatformRecord>,
            now: u64,
        ) -> Result<Published, String> {
            let mut asked = self.asked.lock().expect("the asks");
            asked.push((record.is_some(), now));
            if asked.len() <= self.refusals {
                return Err(format!(
                    "ask {}: the {} at https://localhost:8443 refused the connection",
                    asked.len(),
                    if record.is_some() {
                        "Authority Plane"
                    } else {
                        "Platform Plane"
                    }
                ));
            }
            Ok((self.answer)())
        }
    }

    /// What the F5 tests share: a Host's volume, holding the platform record or not, a Control
    /// Plane space configured with the SVID [`F5_SVID`] or a certificate of the external PKI
    /// `pki`, the Platform Plane named with its anchor, and the published Identity Sources the
    /// Planes answer with: `acme-spire`, which maps SPIFFE IDs, and `corp-pki`, which maps DNS
    /// names.
    struct F5Host {
        root: std::path::PathBuf,
        volume: permguard_host_core::storage::volume::Volume,
        space: permguard_host::credential::Space,
        config: Arc<Config>,
        svid: Vec<u8>,
        certificate: Vec<u8>,
        answer: Arc<dyn Fn() -> Published + Send + Sync>,
    }

    const F5_SVID: &str = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
    const F5_BILLING: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    impl F5Host {
        fn new(tag: &str, record_held: bool) -> Self {
            use permguard_authority_contract::published::{
                MapRule, PublishedIdentitySource, SourceKind,
            };
            use permguard_host::authz::authority::Contact;
            use permguard_host::authz::testing::{ISSUER, TestAuthority, identity_source};
            use permguard_host_core::x509::testing::Ca;

            let root = std::env::temp_dir().join(format!("pg-f5-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("a folder");
            let volume = permguard_host_core::storage::volume::Volume::claim(
                &root,
                permguard_core::assurance::AssuranceProfile::Development,
            )
            .expect("claimed");
            let planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
            let (spire, pki) = (Ca::new("acme SPIRE", None), Ca::new("corp PKI", None));
            let mapped =
                |name: &str, kind: SourceKind, ca: &Ca, rule: MapRule| PublishedIdentitySource {
                    r#type: permguard_authority_contract::published::SourceType::Administration,
                    kind,
                    anchors: vec![ca.pem()],
                    trust_domain: (kind == SourceKind::Spiffe).then(|| "acme.com".to_owned()),
                    map: vec![rule],
                    ..identity_source(name, planes)
                };
            let sources = vec![
                mapped(
                    "acme-spire",
                    SourceKind::Spiffe,
                    &spire,
                    MapRule {
                        spiffe: Some(
                            "spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
                        ),
                        uri: None,
                        dns: None,
                        subject: None,
                        permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}"
                            .to_owned(),
                    },
                ),
                mapped(
                    "corp-pki",
                    SourceKind::X509,
                    &pki,
                    MapRule {
                        spiffe: None,
                        uri: None,
                        dns: Some("{name}.cp.acme.internal".to_owned()),
                        subject: None,
                        permguard:
                            "permguard://acme.com/global/eu-west-1/platform/control-plane/{name}"
                                .to_owned(),
                    },
                ),
            ];
            // What the Authority Plane publishes, read by a trust of its own: never the Host's.
            let now = permguard_core::time::unix_now();
            let publisher = TestAuthority::new();
            let published = permguard_host::authz::AuthorityTrust::in_memory(Some(ISSUER));
            published
                .accept_keys(&publisher.key_set(), now, Contact::Attested)
                .expect("the key sets");
            published
                .accept_identity_sources(&publisher.identity_sources(1, now, sources), now)
                .expect("the Identity Sources");
            let document = published
                .identity_sources(now)
                .expect("the Identity Sources in force");
            let development = permguard_host::platform::testing::record("https://localhost:8443")
                .expect("a record");
            let record = permguard_host::platform::document::sealed(
                development.platform().clone(),
                vec![
                    permguard_core::platform::InfrastructureSource {
                        name: "acme-spire".to_owned(),
                        kind: SourceKind::Spiffe,
                    },
                    permguard_core::platform::InfrastructureSource {
                        name: "corp-pki".to_owned(),
                        kind: SourceKind::X509,
                    },
                ],
                development.authority().clone(),
                development.audit().clone(),
                development.inventory().clone(),
            )
            .expect("the record");
            if record_held {
                use permguard_host::platform::PlatformStore as _;
                permguard_host::platform::VolumePlatform::new(volume.root())
                    .store(&record)
                    .expect("held");
            }
            let anchor = root.join("platform-anchor.pem");
            std::fs::write(&anchor, Ca::new("platform anchor", None).pem()).expect("the anchor");
            let space =
                permguard_host::credential::Space::of_plane("control").expect("a Plane's space");
            let config = Config::from_layers(
                permguard_core::BuildSettings::new("9.9.9", "2026", "Test Holder"),
                space.keys.settings().map(str::to_owned).to_vec(),
                Layers::new().with_environment(vec![
                    (
                        space.keys.spiffe_socket.to_owned(),
                        "unix:///run/spire/sockets/agent.sock".to_owned(),
                    ),
                    (space.keys.spiffe_id.to_owned(), F5_SVID.to_owned()),
                    (
                        permguard_core::config::SETTING_PLATFORM_URL.to_owned(),
                        "https://localhost:8443".to_owned(),
                    ),
                    (
                        permguard_core::config::SETTING_PLATFORM_IDENTIFIER.to_owned(),
                        record.platform().to_string(),
                    ),
                    (
                        permguard_core::config::SETTING_PLATFORM_ANCHOR.to_owned(),
                        anchor.display().to_string(),
                    ),
                ]),
            )
            .expect("the layers build a config");
            let (svid, _) = spire.issue_server(F5_SVID, &[]);
            let (certificate, _) = pki.issue_named(&[], &["billing.cp.acme.internal"]);
            Self {
                root,
                volume,
                space,
                config: Arc::new(config),
                svid,
                certificate,
                answer: Arc::new(move || Published {
                    document: document.clone(),
                    record: record.clone(),
                }),
            }
        }

        /// The Planes of this Host, refusing `refusals` asks.
        fn planes(&self, refusals: usize) -> Answering {
            let answer = Arc::clone(&self.answer);
            Answering {
                svid: self.svid.clone(),
                refusals,
                answer: Box::new(move || answer()),
                asked: std::sync::Mutex::new(Vec::new()),
            }
        }

        /// The identifier of the Control Plane space, mapped through `planes` at `now`, asked
        /// again for `wait` at most: by its SVID, or by its certificate.
        fn identifier(
            &self,
            planes: &Answering,
            now: &(dyn Fn() -> u64 + Sync),
            wait: std::time::Duration,
            by_svid: bool,
        ) -> Result<permguard_core::identifier::PermguardId> {
            let mapped = MappedIdentifiers {
                client: Some(planes),
                config: &self.config,
                volume: Some(&self.volume),
                shared: None,
                now,
                wait,
                read: std::sync::OnceLock::new(),
            };
            let first = self.mapped(&mapped, by_svid);
            // A second space shares what the first read: the Planes are not asked again.
            let asked = planes.asked().len();
            let second = self.mapped(&mapped, !by_svid);
            assert_eq!(planes.asked().len(), asked, "read once for every space");
            assert_eq!(
                first.as_ref().ok().map(ToString::to_string),
                second.as_ref().ok().map(ToString::to_string),
                "the same documents for every space"
            );
            first
        }

        fn mapped(
            &self,
            mapped: &MappedIdentifiers<'_>,
            by_svid: bool,
        ) -> Result<permguard_core::identifier::PermguardId> {
            if by_svid {
                mapped.svid(&self.space, "unix:///run/spire/sockets/agent.sock", F5_SVID)
            } else {
                mapped.certificate(&self.space, std::slice::from_ref(&self.certificate))
            }
        }
    }

    impl Drop for F5Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// F5 (`req5-startup-and-lab-robustness.md`; `req1-iam-community.md` Authority Plane and
    /// SPIFFE, An external PKI): a Host whose Authority Plane, or whose Platform Plane when it holds
    /// no platform record, refuses the first asks for the published Identity Sources asks again
    /// until they answer, and its space takes the identifier they map, by an SVID and by an
    /// external PKI's certificate alike; each ask takes the time again, and the identifier is
    /// checked against the time the answer was read at.
    #[test]
    fn f5_a_space_s_identifier_is_mapped_once_its_planes_answer_after_refusals() {
        for (record_held, by_svid) in [(true, true), (true, false), (false, true), (false, false)] {
            let shown = format!(
                "{} by {}",
                if record_held {
                    "the Authority Plane"
                } else {
                    "the Platform Plane"
                },
                if by_svid { "an SVID" } else { "a certificate" }
            );
            let host = F5Host::new(&format!("answer-{record_held}-{by_svid}"), record_held);
            let planes = host.planes(3);
            let base = permguard_core::time::unix_now();
            let ticks = std::sync::atomic::AtomicU64::new(0);
            let now = || base + ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let identifier = host
                .identifier(&planes, &now, PUBLISHED_WAIT, by_svid)
                .unwrap_or_else(|why| panic!("{shown}: {why:#}"));
            assert_eq!(identifier.to_string(), F5_BILLING, "{shown}");
            let asked = planes.asked();
            assert_eq!(asked.len(), 4, "{shown}: three refusals, then the answer");
            assert!(
                asked.iter().all(|(held, _)| *held == record_held),
                "{shown}: {asked:?}"
            );
            assert!(
                asked.windows(2).all(|pair| pair[0].1 < pair[1].1),
                "{shown}: each ask takes the time again: {asked:?}"
            );
        }
    }

    /// F5: Planes that never answer stop the start within the bound, by an SVID and by an external
    /// PKI's certificate alike, the refusal naming the last answer; the bound a Host starts with is
    /// 60 seconds, and the pauses double from 100 ms up to 2 s.
    #[test]
    fn f5_planes_that_never_answer_stop_the_start_within_the_bound_naming_the_last_answer() {
        assert_eq!(PUBLISHED_WAIT, std::time::Duration::from_secs(60));
        assert_eq!(
            published_pauses()
                .take(8)
                .map(|pause| pause.as_millis())
                .collect::<Vec<_>>(),
            [100, 200, 400, 800, 1_600, 2_000, 2_000, 2_000]
        );
        let wait = std::time::Duration::from_secs(1);
        for by_svid in [true, false] {
            let host = F5Host::new(&format!("never-{by_svid}"), false);
            let planes = host.planes(usize::MAX);
            let started = std::time::Instant::now();
            let refused = host
                .identifier(&planes, &permguard_core::time::unix_now, wait, by_svid)
                .expect_err("never answered");
            let took = started.elapsed();
            let asked = planes.asked().len();
            assert!(asked > 1, "asked again: {asked}");
            assert!(
                took < wait + std::time::Duration::from_millis(500),
                "refused within the bound: {took:?}"
            );
            let said = format!("{refused:#}");
            assert!(
                said.contains("the published Identity Sources were not read within 1s"),
                "{said}"
            );
            assert!(
                said.ends_with(&format!(
                    "its last answer: ask {asked}: the Platform Plane at https://localhost:8443 \
                     refused the connection"
                )),
                "{said}"
            );
        }
    }

    /// D-889 (Audit Plane: "Every Host ships"; Key registration): an embedded Host composed with
    /// no way to reach a shared Plane in another process is refused at start when the record it
    /// holds names one this process does not run, naming the feature; one whose Planes it composes
    /// beside it starts and registers nowhere; a record naming one that comes later is reported,
    /// `degraded: shared_planes`, never silent.
    #[test]
    fn an_embedded_host_without_the_client_refuses_a_remote_shared_plane() {
        use permguard_core::identifier::PermguardId;
        let platform = PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/platform-plane",
        )
        .expect("an identifier");
        let record =
            permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
        let local = vec![record.audit().identifier.clone()];

        let held = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
            platform.clone(),
        ));
        held.offer(record.clone());
        let refused =
            embedded_reaches_its_shared_planes(&held, &local, &permguard_core::Health::new())
                .expect_err("the Inventory Plane runs in another process");
        let said = refused.to_string();
        assert!(said.contains("shared-planes"), "{said}");
        assert!(
            said.contains(&record.inventory().identifier.to_string())
                && !said.contains(&record.audit().identifier.to_string()),
            "{said}"
        );

        let both = vec![
            record.audit().identifier.clone(),
            record.inventory().identifier.clone(),
        ];
        embedded_reaches_its_shared_planes(&held, &both, &permguard_core::Health::new())
            .expect("both run in this process: nothing to reach");

        let later = Arc::new(permguard_host::platform::HeldPlatform::in_memory(platform));
        let health = permguard_core::Health::new();
        health.lifecycle().enter(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Kind::Host,
            true,
            permguard_core::lifecycle::Phase::Serving,
        );
        let degraded = || {
            health
                .lifecycle()
                .component(permguard_core::lifecycle::HOST)
                .expect("the Host")
                .degraded
        };
        embedded_reaches_its_shared_planes(&later, &local, &health)
            .expect("no record held yet: nothing to refuse");
        assert!(degraded().is_empty());
        later.offer(record);
        assert!(
            degraded()
                .iter()
                .any(|held| held.capability == "shared_planes"
                    && held.reason.contains("shared-planes")),
            "{:?}",
            degraded()
        );
    }
}
