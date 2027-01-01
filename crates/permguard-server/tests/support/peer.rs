// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host as the tests of membership sessions run it over loopback mutual TLS: its volume and its
//! identity, a Control Plane's space that coordinates and a Data Plane's that follows, the grant a
//! member joins under, and what an embedded Host composed by an application registers and dials.

#![allow(clippy::expect_used, dead_code)]

#[path = "members.rs"]
pub mod members;

use permguard_host::membership::contracts::{DECISIONS_SHIP, POLICY_MIRROR, ZONE_SECRETS};
use permguard_host::tasks::contracts::Contracts;
use permguard_host::tasks::handler::{TaskContext, TaskHandler};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{Health, PeerSessionsReport};
use permguard_host::api::members::{MembershipService, MembershipsApi};
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{Composition, HostApi};
use permguard_host::authz::Authorization;
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::membership::member::Target;
use permguard_host::membership::registrations::ControlRegistrations;
use permguard_host::session::Context;
use permguard_host::spaces::Space;
use permguard_host::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::operations::host::{Assurance, Effective};
use permguard_host_core::storage::volume::Volume;
use permguard_server::host_api::peer::PeerConnector;
use permguard_transport::Surface;

use members::{Trusted, WorkloadCredential};

pub fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-peer-session-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

/// One Host: its volume, identity and time.
pub struct Host {
    pub volume: Volume,
    pub identity: Arc<Identity>,
    pub time: Arc<TimeGuard>,
}

/// The Host of `root`: its identity provisioned on the first open, opened again on a restart.
pub fn host(root: &Path) -> Host {
    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    let provider: Arc<dyn permguard_host_core::keys::KeyProvider> = Arc::new(FileKeyProvider::new(
        directories(&volume).expect("the identity directory").1,
    ));
    let identity = if permguard_host::identity::is_provisioned(&volume).expect("read") {
        Identity::open(&volume, provider).expect("opened")
    } else {
        Identity::provision(
            &volume,
            provider,
            Suite::Ed25519Sha256V1,
            permguard_core::time::unix_now(),
            permguard_core::time::unix_now() * 1000,
        )
        .expect("provisioned")
    };
    // A reset provisions the next identity in the same `keys/`.
    let keys = directories(&volume)
        .expect("the identity directory")
        .1
        .path()
        .to_path_buf();
    let identity = identity.with_provisioner(Arc::new(move |_| {
        Ok(Arc::new(FileKeyProvider::new(
            permguard_host_core::storage::Dir::open(&keys)?,
        ))
            as Arc<dyn permguard_host_core::keys::KeyProvider>)
    }));
    Host {
        volume,
        identity: Arc::new(identity),
        time: Arc::new(TimeGuard::system(Duration::from_secs(30))),
    }
}

pub const SERVED: PeerSessionsReport = PeerSessionsReport {
    served: true,
    reason: None,
};

/// One Host as the tests run it (WP-4.1): its Control Plane's space coordinates memberships,
/// served on its Peer API by the Control Plane's credential, and its Data Plane's space follows
/// the Control Plane another side runs, when it follows one; one store holds both sides of its
/// memberships, its facade composes its rings, a mutation journal and an administrator.
pub struct Side {
    pub host: Host,
    pub api: Arc<MembershipsApi>,
    pub listener: Surface,
    pub members: Arc<permguard_host::membership::Store>,
    pub mutations: Arc<permguard_host::operations::mutation::Mutations>,
    pub keys: Arc<permguard_host::keys::registry::Registry>,
    pub connector: Option<Arc<dyn permguard_host::membership::member::Connector>>,
    pub tasks: Arc<permguard_host::membership::task::Tasks>,
    /// The decision log's producer on the Host's stream engine, when the side runs one (WP-5.8).
    pub producer: Option<Arc<DecisionProducer>>,
    /// The Control Plane this Host runs, as its Peer API routes a session to it, and its
    /// registrations.
    pub control: Space,
    pub coordinating: permguard_host::session::CoordinatingSpace,
    pub registrations: Arc<ControlRegistrations>,
    /// The Data Plane this Host runs, and the `data.attest` set it registers.
    pub data: Space,
    pub data_ring: Arc<permguard_host::keys::ring::Ring>,
    /// The credentials of the Host and of its two spaces.
    pub host_credential: WorkloadCredential,
    pub control_credential: WorkloadCredential,
    pub data_credential: WorkloadCredential,
    pub trusted: Arc<Trusted>,
}

impl Side {
    /// Stops this Host: its listener first, then everything of its process, its volume's lock
    /// with it, as a restart does.
    pub async fn stop(self) {
        self.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }

    /// How this Host reaches the Control Planes its Data Plane follows, on its own.
    pub fn peer_connector(&self) -> PeerConnector {
        self.trusted
            .connector(&self.host_credential, &self.data_credential)
    }

    /// The Peer API of this Host's Control Plane: `https://localhost:<port>`.
    pub fn peer_url(&self) -> String {
        format!("https://localhost:{}", self.listener.address().port())
    }

    /// The Control Plane this Host runs, as a member targets it from `space`.
    pub fn target(&self, space: Option<PlaneId>) -> Target {
        Target {
            address: self.peer_url(),
            identifier: self.control.identifier().clone(),
            space,
            coordinator: Some(self.host.identity.host_id()),
        }
    }
}

/// Registers the Data Plane of `member` at the Control Plane of `coordinator`, as a member space
/// does before any session: once per boot.
pub fn registered(member: &Side, coordinator: &Side) {
    members::register(
        &coordinator.registrations,
        &member.host.identity,
        &member.data,
        &member.data_credential,
        &member.data_ring,
    )
    .expect("registered");
}

/// The decision log's producer, as the server registers it.
pub type DecisionProducer = permguard_stream::engine::Producer<permguard_decisions::stream::Codec>;

/// A task handler that answers each body with `echo:` before it.
pub struct Echo;

impl TaskHandler for Echo {
    fn handle(
        &self,
        _context: &TaskContext,
        body: &[u8],
    ) -> Result<Vec<u8>, permguard_host::refusal::Refusal> {
        Ok([b"echo:".as_slice(), body].concat())
    }
}

pub const ADMIN: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/admin";

/// The administrator: an access token holding every operation on the Host and on the Planes' trees,
/// where a grant's selector lies.
pub fn admin() -> permguard_core::authz::Actor {
    use permguard_core::authz::{AuthorizationDetail, Resource, Selector, TokenGrant, operations};

    permguard_core::authz::Actor::Authenticated(permguard_core::authz::ActorContext::of_token(
        permguard_core::authz::Principal::of_subject("https://authority.test", ADMIN)
            .expect("a principal"),
        TokenGrant {
            tenant: None,
            expires_at: u64::MAX,
            degraded: false,
            audience:
                "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                    .to_owned(),
            confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
            details: [
                Resource::host(),
                Resource::plane("control"),
                Resource::plane("data"),
            ]
            .into_iter()
            .map(|resource| AuthorizationDetail {
                actions: operations::ALL
                    .iter()
                    .map(|operation| (*operation).to_owned())
                    .collect(),
                selector: Selector::under(resource),
            })
            .collect(),
            jti: "0198f2aa-0000-7000-8000-0000000000ad".to_owned(),
            list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// A side that follows the Control Plane of `follows`, when it names one.
pub async fn side(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    contracts: Contracts,
    follows: Option<&Side>,
) -> Side {
    side_with(
        root,
        trusted,
        stem,
        ring,
        contracts,
        false,
        "127.0.0.1:0",
        follows,
    )
    .await
}

/// A side running the Host's stream engine as the server composes it: the decision log's
/// producer, signed under `ring`, shipped by the member side, and its consumer behind the
/// `decisions.ship` ingest (WP-5.8).
pub async fn streaming_side(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    contracts: Contracts,
    follows: Option<&Side>,
) -> Side {
    side_with(
        root,
        trusted,
        stem,
        ring,
        contracts,
        true,
        "127.0.0.1:0",
        follows,
    )
    .await
}

/// A streaming side whose listener binds `address`: restarted there, it serves where its members
/// reach it.
pub async fn streaming_side_at(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    contracts: Contracts,
    address: &str,
) -> Side {
    side_with(root, trusted, stem, ring, contracts, true, address, None).await
}

/// A side, its listener bound to `address`, its Data Plane following the Control Plane of
/// `follows`.
#[allow(clippy::too_many_arguments)]
pub async fn side_with(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    contracts: Contracts,
    streaming: bool,
    address: &str,
    follows: Option<&Side>,
) -> Side {
    let contracts = Arc::new(contracts);
    let host = host(root);
    // One audit engine for the mutations and the checkpoints, as the server composes it.
    let audit = Arc::new(
        permguard_host::audit::Engine::open(
            &host.volume,
            permguard_host::membership::registry(),
            permguard_host::audit::Stamp {
                host_id: host.identity.host_id(),
                boot_id: host.identity.boot_id(),
                build: "test".to_owned(),
                config_revision: permguard_host::audit::config_revision(std::iter::empty()),
            },
            Arc::clone(&host.time),
            None,
        )
        .expect("the audit engine opens"),
    );
    let mutations = Arc::new(
        permguard_host::operations::mutation::Mutations::open(
            &host.volume,
            Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>,
            Arc::clone(&host.time),
        )
        .expect("the mutation journal opens"),
    );
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
        &host.volume,
        permguard_core::time::unix_now(),
    )
    .expect("the replay");
    let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
    let open_ring = |id: &'static str| {
        let ring = Arc::new(
            permguard_host::keys::ring::Ring::open(
                &host.volume,
                id,
                Suite::Ed25519Sha256V1,
                permguard_host::keys::ring::Policy {
                    publish_ahead: Duration::from_secs(600),
                    rotate_every: Duration::from_secs(3600),
                    retain: Duration::from_secs(7200),
                },
                Arc::clone(&host.time),
            )
            .expect("the ring opens")
            .with_binder(host.identity.clone()),
        );
        permguard_core::KeyManager::maintain(ring.as_ref()).expect("the ring is maintained");
        ring
    };
    let signing = open_ring(ring);
    let mut rings = vec![Arc::clone(&signing)];
    // `host.operations` signs the plan receipts of either side (WP-3.9) and seals the trails.
    if ring != permguard_host_core::rings::HOST_OPERATIONS {
        rings.push(open_ring(permguard_host_core::rings::HOST_OPERATIONS));
    }
    // The Control Plane space's `control.attest`, which every session's proof presents.
    if ring != permguard_host::keys::ring::testing::CONTROL_ATTEST {
        rings.push(open_ring(
            permguard_host::keys::ring::testing::CONTROL_ATTEST,
        ));
    }
    // The set the Data Plane registers at the Control Plane it follows.
    let data_ring = if ring == permguard_host::keys::ring::testing::DATA_ATTEST {
        Arc::clone(&signing)
    } else {
        open_ring(permguard_host::keys::ring::testing::DATA_ATTEST)
    };
    let operations = rings
        .iter()
        .find(|held| held.id() == permguard_host_core::rings::HOST_OPERATIONS)
        .cloned()
        .expect("the operations ring");
    // The decision log on the Host's stream engine, as the server registers it (WP-5.8).
    let engine = streaming.then(|| {
        let engine = permguard_stream::engine::Streams::open(
            &host.volume,
            &host.identity,
            Arc::clone(&operations),
            Arc::clone(&host.time),
        )
        .expect("the stream engine opens");
        let producer = engine
            .register_producer(
                PlaneId::from_bytes([0x5a; 16]),
                permguard_decisions::stream::descriptor(),
                permguard_decisions::stream::Codec,
            )
            .expect("the producer");
        // The member seals under its `data.attest`; a coordinator produces nothing here.
        let producer = if permguard_host_core::rings::of_kind(
            signing.id(),
            permguard_host::composition::DATA_ATTEST.as_str(),
        ) {
            producer
                .with_signer(Arc::clone(&signing))
                .expect("its signer")
        } else {
            producer
        };
        let consumer = engine
            .register_consumer(
                PlaneId::from_bytes([0x5a; 16]),
                permguard_decisions::stream::descriptor(),
                permguard_decisions::stream::Codec,
            )
            .expect("the consumer");
        (Arc::new(producer), Arc::new(consumer))
    });
    if let Some(operations) = rings
        .iter()
        .find(|held| held.id() == permguard_host_core::rings::HOST_OPERATIONS)
    {
        audit
            .seal_with(Arc::clone(operations)
                as Arc<dyn permguard_host::audit::checkpoint::CheckpointSigner>);
    }
    let keys = Arc::new(permguard_host::keys::registry::Registry::new(
        Some(Arc::clone(&host.identity)),
        rings,
    ));
    let members = permguard_host::membership::Store::open(
        &host.volume,
        permguard_host::membership::sides::testing::SPACE,
        Arc::new(permguard_host::membership::contracts::testing::known()),
    )
    .expect("the memberships");
    // The keys the members registered here: filled once the coordinating space's registrations
    // are open, below.
    let registered =
        Arc::new(permguard_host::membership::registrations::RegistrationSlot::default());
    let ship: Arc<dyn TaskHandler> = match &engine {
        Some((_, consumer)) => Arc::new(permguard_stream::engine::ingest::Ingest {
            receipt: None,
            consumer: Arc::clone(consumer),
            keys: Arc::clone(&registered) as Arc<dyn permguard_host::composition::MemberKeys>,
        }),
        None => Arc::new(Echo),
    };
    let tasks = Arc::new(permguard_host::membership::task::Tasks {
        handlers: permguard_host::membership::task::TaskHandlers::default()
            .register(DECISIONS_SHIP.task_type, 1, ship)
            .and_then(|handlers| {
                // A `policy.mirror` provider that echoes what a member's session carries
                // (WP-7.2a).
                handlers.register(POLICY_MIRROR.task_type, 1, Arc::new(Echo))
            })
            .and_then(|handlers| {
                // The zone keys of its zones, under the roots its space mints per tenant (D-617).
                handlers.register(
                    ZONE_SECRETS.task_type,
                    permguard_host::membership::zone::VERSION,
                    Arc::new(permguard_host::membership::zone::ZoneSecrets {
                        coordinator: permguard_host::secrets::Coordinator::new(
                            Arc::new(
                                permguard_host::secrets::files::FileSpaceSecrets::open(
                                    &host.volume,
                                    permguard_host::membership::sides::testing::SPACE,
                                )
                                .expect("the space's secrets"),
                            ),
                            host.identity.host_id(),
                            permguard_host::secrets::KeyVersion::new(1).expect("v1"),
                        ),
                        store: Arc::clone(&members),
                        time: Arc::clone(&host.time),
                        fences: Arc::default(),
                    }),
                )
            })
            .expect("the handlers"),
        // A quiet watch heartbeats soon, so a test sees one.
        watch_heartbeat: Duration::from_millis(300),
        ..permguard_host::membership::task::Tasks::default()
    });
    let served = engine.as_ref().map(|(producer, _)| {
        Arc::new(permguard_host::streams::Served::default().with(
            permguard_decisions::stream::STREAM,
            Arc::clone(producer) as _,
        ))
    });
    // The Host's spaces and their credentials under the test Authority Plane's CA: a Data
    // Plane's space of its own, so two members of a test are two spaces.
    let control = Space::new(
        permguard_host::keys::ring::testing::CONTROL_SPACE,
        members::control_plane(stem),
    )
    .expect("a space");
    let data = Space::new(
        PlaneId::from_bytes(*host.identity.host_id().as_bytes()),
        members::data_plane(stem),
    )
    .expect("a space");
    let credentials = root.join("credential");
    let host_credential = trusted.attest(
        &credentials,
        "host",
        &members::host_identifier(&host.identity),
        false,
    );
    let control_credential = trusted.attest(&credentials, "control", control.identifier(), true);
    let data_credential = trusted.attest(&credentials, "data", data.identifier(), false);
    let (coordinating, registrations) = members::coordinating(
        trusted,
        members::Coordinator {
            volume: &host.volume,
            space: &control,
            credential: &control_credential,
            service: Arc::new(permguard_host::membership::service::Coordinating {
                space: control.clone(),
                store: Arc::clone(&members),
                mutations: Arc::clone(&mutations) as _,
                identity: Arc::clone(&host.identity),
                keys: Arc::clone(&keys),
                contracts: Arc::clone(&contracts),
                time: Arc::clone(&host.time),
                tasks: Arc::clone(&tasks),
            }),
            sessions: Arc::clone(&tasks.live)
                as Arc<dyn permguard_host::registration::registrar::Sessions>,
            mutations: Arc::clone(&mutations),
            time: Arc::clone(&host.time),
        },
    );
    registered
        .fill(Arc::clone(&registrations))
        .expect("filled once");
    let connector = Some(
        Arc::new(trusted.connector(&host_credential, &data_credential))
            as Arc<dyn permguard_host::membership::member::Connector>,
    );
    let sides = vec![Arc::new(MembershipService {
        space: data.clone(),
        control: follows.map(
            |coordinator| permguard_core::planes::settings::FollowedControl {
                url: coordinator.peer_url(),
                identifier: coordinator.control.identifier().clone(),
            },
        ),
        store: Arc::clone(&members),
        contracts,
        connector: connector.clone(),
        appraisal: permguard_host::membership::appraisal::Appraisal::default(),
        live: Arc::clone(&tasks.live),
        shipping: served
            .clone()
            .map(|served| served as Arc<dyn permguard_host::composition::StreamShipping>),
        importing: None,
    })];
    let sessions = PeerSessions {
        context: Some(Context {
            time: Arc::clone(&host.time),
            audit: None,
            metrics: permguard_core::Metrics::none(),
        }),
        spaces: vec![coordinating.clone()],
    };
    let api = HostApi::new(Composition {
        // Every route decides with the callers' access tokens alone.
        authorization: Arc::new(Authorization::closed()),
        replay,
        keys: Arc::clone(&keys),
        health: Health::new(),
        assurance: Assurance::of(
            &permguard_core::assurance::Assurance::new(AssuranceProfile::Production, [])
                .report(&[]),
        ),
        effective: Effective {
            revision: 0,
            settings: Vec::new(),
            public_grants: Vec::new(),
        },
        trail: "test".to_owned(),
        mutations: Some(Arc::clone(&mutations) as _),
        identity: Some(Arc::clone(&host.identity)),
        time: Arc::clone(&host.time),
        peer_sessions: SERVED,
        listeners: Vec::new(),
        audit: Some(Arc::clone(&audit)),
    });
    // Its Peer API serves the registrations of its coordinating space, as the composition publishes.
    let peer_planes = Arc::new(permguard_host::api::peer_planes::PeerServedPlanes::default());
    peer_planes.publish(Arc::new(
        permguard_host::membership::registrations::Registering {
            identifier: coordinating.identifier.clone(),
            registrations: Arc::clone(&coordinating.registrations),
        },
    ));
    let api = api.with_peer_planes(peer_planes);
    // Every stream the Host ships, what a drain and the shipping watch judge.
    let api = match served {
        Some(served) => {
            api.with_shipping(served as Arc<dyn permguard_host::composition::StreamShipping>)
        }
        None => api,
    };
    let host_api = Arc::new(api);
    let api = Arc::new(MembershipsApi::new(
        permguard_host::api::PartApi::over(Arc::clone(&host_api)),
        sides,
        sessions,
    ));
    host_api
        .with_parts(vec![api.answers()])
        .expect("the memberships answer alone");
    let listener = members::peer_api(Arc::clone(&api), trusted, &control_credential, address).await;
    // A Data Plane registers at the Control Plane it follows at every start, before any session.
    if let Some(coordinator) = follows {
        members::register(
            &coordinator.registrations,
            &host.identity,
            &data,
            &data_credential,
            &data_ring,
        )
        .expect("registered");
    }
    Side {
        host,
        api,
        listener,
        members,
        mutations,
        keys,
        connector,
        tasks,
        producer: engine.map(|(producer, _)| producer),
        control,
        coordinating,
        registrations,
        data,
        data_ring,
        host_credential,
        control_credential,
        data_credential,
        trusted: Arc::clone(trusted),
    }
}

pub fn decisions() -> permguard_host_core::operations::membership::TaskView {
    permguard_host_core::operations::membership::TaskView {
        version: None,
        task_id: "decisions".to_owned(),
        task_type: "decisions.ship".to_owned(),
        provider_role: None,
        consumer_role: None,
        selector: "plane/data/*".to_owned(),
        resource_types: vec!["decision".to_owned()],
        required: true,
        limits: permguard_host_core::operations::membership::LimitsView {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 86_400,
        },
        assurance_requirements: Vec::new(),
    }
}

/// A grant at `coordinator` of `tasks` under `selector` to every Data Plane of the partition,
/// approved by an operator, for Hosts declaring `production` at least.
pub async fn granted(
    coordinator: &Side,
    selector: &str,
    tasks: Vec<permguard_host_core::operations::membership::TaskView>,
) -> permguard_host_core::operations::membership::GrantView {
    coordinator
        .api
        .create_grant(
            &admin(),
            permguard_host_core::operations::membership::CreateGrant {
                idempotency: permguard_core::idempotency::Idempotency::none(),
                parent: None,
                prefix: "permguard://cluster.local/global/local-region/platform/data-plane/"
                    .to_owned(),
                selector: selector.to_owned(),
                tasks,
                approval: "manual".to_owned(),
                auto_approve_limit: None,
                max_instances: None,
                max_depth: None,
                expires: None,
                min_assurance: Some("production".to_owned()),
            },
        )
        .await
        .expect("granted")
        .grant
}

/// The credentials of the Host composed under `context` and of its one Data Plane, as the
/// composition read them.
pub fn embedded_credentials(
    context: &permguard_core::ServerContext<'_>,
) -> (WorkloadCredential, WorkloadCredential) {
    use permguard_host::credential::{KeyAt, Source, SpaceCredentials};

    let held = context
        .extension::<SpaceCredentials>()
        .expect("the spaces' credentials");
    let of = |space: bool| {
        let credential = held
            .0
            .iter()
            .find(|credential| credential.space.is_some() == space)
            .expect("a credential");
        let Source::Files {
            certificate,
            key: KeyAt::File(key),
            ..
        } = &credential.source
        else {
            panic!("a credential of files");
        };
        WorkloadCredential {
            identifier: credential.identifier.clone(),
            certificate: certificate.clone(),
            key: key.clone(),
        }
    };
    (of(false), of(true))
}

/// How an embedded Host composed under `context` reaches `coordinator`: its sessions carry the
/// tokens the test Authority Plane issues its credentials, which a Host obtains at the
/// Authority Plane its platform record names, none answering in these tests.
pub fn embedded_connector(
    trusted: &Arc<Trusted>,
    context: &permguard_core::ServerContext<'_>,
) -> Arc<dyn permguard_host::membership::member::Connector> {
    let (host, data) = embedded_credentials(context);
    Arc::new(trusted.connector(&host, &data))
}

/// Publishes, once the embedded Host is composed, the Control Plane of `coordinator` as the one
/// its Data Plane follows, its calls carrying the tokens the test Authority Plane issues: the
/// Host registers the Data Plane's keys there before any session, as its own `Following` does
/// with the tokens it obtains.
pub struct Registers {
    pub trusted: Arc<Trusted>,
    pub identifier: permguard_core::identifier::PermguardId,
    pub url: String,
}

impl permguard_core::Service for Registers {
    fn name(&self) -> &'static str {
        "registers"
    }

    fn start<'a>(
        &'a self,
        context: &'a permguard_core::ServerContext<'a>,
    ) -> permguard_core::BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            use permguard_host::registration::host::Followed;

            let (host, data) = embedded_credentials(context);
            let space = context
                .extension::<permguard_host::credential::SpaceCredentials>()
                .and_then(|held| held.of(&data.identifier).and_then(|held| held.space))
                .expect("the Data Plane's space");
            let trusted = Arc::clone(&self.trusted);
            let coordinator = permguard_outbound::registration::PeerCoordinator::new(
                self.identifier.clone(),
                &self.url,
                Arc::new(move |space| {
                    Ok(trusted.source(if space.is_some() { &data } else { &host }))
                }),
                Arc::new(permguard_host::authz::server::UnderPublished::new(
                    self.trusted.trust(),
                    self.identifier.clone(),
                )),
            )
            .map_err(anyhow::Error::msg)?;
            context
                .extension::<Followed>()
                .expect("the Control Planes followed")
                .publish(space, Arc::new(coordinator));
            Ok(())
        })
    }
}
