// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Membership sessions between in-process Hosts over loopback mutual TLS 1.3
//! (`req1-iam-community.md` Memberships, Transport, Who the server is): each Host's Peer API
//! serves its Control Plane's space by its attestation, and a member space reaches it with its
//! own token, the server proved by its attestation and its first-contact proof as the Control
//! Plane the space follows; nothing is pinned.

#![allow(clippy::expect_used)]

#[path = "support/members.rs"]
mod members;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{Health, PeerSessionsReport, codes};
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{Assurance, Composition, Effective, HostApi};
use permguard_host::authz::Authorization;
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::membership::member::{Connector as _, Target};
use permguard_host::membership::registration::control::ControlRegistrations;
use permguard_host::session::record::Operation;
use permguard_host::session::{Context, Frame};
use permguard_host::spaces::{PlaneId, Space};
use permguard_host::storage::volume::Volume;
use permguard_host::time::TimeGuard;
use permguard_server::host_api::peer::{Connection, PeerConnector};
use permguard_transport::Surface;

use members::{Attestation, Trusted};

fn scratch(tag: &str) -> PathBuf {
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
struct Host {
    volume: Volume,
    identity: Arc<Identity>,
    time: Arc<TimeGuard>,
}

/// The Host of `root`: its identity provisioned on the first open, opened again on a restart.
fn host(root: &Path) -> Host {
    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    let provider: Arc<dyn permguard_host::keys::KeyProvider> = Arc::new(FileKeyProvider::new(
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
        Ok(
            Arc::new(FileKeyProvider::new(permguard_host::storage::Dir::open(
                &keys,
            )?)) as Arc<dyn permguard_host::keys::KeyProvider>,
        )
    }));
    Host {
        volume,
        identity: Arc::new(identity),
        time: Arc::new(TimeGuard::system(Duration::from_secs(30))),
    }
}

const SERVED: PeerSessionsReport = PeerSessionsReport {
    served: true,
    reason: None,
};

/// One Host as the tests run it (WP-4.1): its Control Plane's space coordinates memberships,
/// served on its Peer API by the Control Plane's attestation, and its Data Plane's space follows
/// the Control Plane another side runs, when it follows one; one store holds both sides of its
/// memberships, its facade composes its rings, a mutation journal and an administrator.
struct Side {
    host: Host,
    api: Arc<HostApi>,
    listener: Surface,
    members: Arc<permguard_host::membership::Store>,
    mutations: Arc<permguard_host::operations::mutation::Mutations>,
    keys: Arc<permguard_host::keys::registry::Registry>,
    connector: Option<Arc<dyn permguard_host::membership::member::Connector>>,
    tasks: Arc<permguard_host::membership::task::Tasks>,
    /// The decision log's producer on the Host's stream engine, when the side runs one (WP-5.8).
    producer: Option<Arc<DecisionProducer>>,
    /// The Host's audit engine, sealing under its operations ring (WP-5.9).
    audit: Arc<permguard_host::audit::Engine>,
    /// The Control Plane this Host runs, as its Peer API routes a session to it, and its
    /// registrations.
    control: Space,
    coordinating: permguard_host::session::CoordinatingSpace,
    registrations: Arc<ControlRegistrations>,
    /// The Data Plane this Host runs, and the `data.attest` set it registers.
    data: Space,
    data_ring: Arc<permguard_host::keys::ring::Ring>,
    /// The attestations of the Host and of its two spaces.
    host_attestation: Attestation,
    control_attestation: Attestation,
    data_attestation: Attestation,
    trusted: Arc<Trusted>,
}

impl Side {
    /// Stops this Host: its listener first, then everything of its process, its volume's lock
    /// with it, as a restart does.
    async fn stop(self) {
        self.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }

    /// How this Host reaches the Control Planes its Data Plane follows, on its own.
    fn peer_connector(&self) -> PeerConnector {
        self.trusted
            .connector(&self.host_attestation, &self.data_attestation)
    }

    /// The Peer API of this Host's Control Plane: `https://localhost:<port>`.
    fn peer_url(&self) -> String {
        format!("https://localhost:{}", self.listener.address().port())
    }

    /// The Control Plane this Host runs, as a member targets it from `space`.
    fn target(&self, space: Option<PlaneId>) -> Target {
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
fn registered(member: &Side, coordinator: &Side) {
    members::register(
        &coordinator.registrations,
        &member.host.identity,
        &member.data,
        &member.data_attestation,
        &member.data_ring,
    )
    .expect("registered");
}

/// The decision log's producer, as the server registers it.
type DecisionProducer = permguard_stream::engine::Producer<permguard_decisions::stream::Codec>;

/// A coordinator's `audit.checkpoints` handler acknowledging a checkpoint it was not sent.
struct Liar;

impl permguard_host::membership::task::TaskHandler for Liar {
    fn handle(
        &self,
        context: &permguard_host::membership::task::TaskContext,
        _body: &[u8],
    ) -> Result<Vec<u8>, permguard_host::session::Refusal> {
        Ok(permguard_host::membership::egress::Ack {
            trail: format!("security:{}", context.resource),
            checkpoint: [0; 32],
            received_at: 1,
        }
        .encode()
        .expect("encodes"))
    }
}

/// A task handler that answers each body with `echo:` before it.
struct Echo;

impl permguard_host::membership::task::TaskHandler for Echo {
    fn handle(
        &self,
        _context: &permguard_host::membership::task::TaskContext,
        body: &[u8],
    ) -> Result<Vec<u8>, permguard_host::session::Refusal> {
        Ok([b"echo:".as_slice(), body].concat())
    }
}

const ADMIN: &str = "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/admin";

/// The administrator: an access token holding every operation on the Host.
fn admin() -> permguard_core::authz::Actor {
    use permguard_core::authz::{AuthorizationDetail, Resource, Selector, TokenGrant, operations};

    permguard_core::authz::Actor::Authenticated(permguard_core::authz::ActorContext::of_token(
        permguard_core::authz::Principal::of_subject("https://authority.test", ADMIN)
            .expect("a principal"),
        TokenGrant {
            tenant: None,
            expires_at: u64::MAX,
            degraded: false,
            audience:
                "permguard://localhost/global/local/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                    .to_owned(),
            confirmation: permguard_core::authz::Confirmation::Bearer,
            details: vec![AuthorizationDetail {
                actions: operations::ALL
                    .iter()
                    .map(|operation| (*operation).to_owned())
                    .collect(),
                selector: Selector::under(Resource::host()),
            }],
            jti: "0198f2aa-0000-7000-8000-0000000000ad".to_owned(),
            list_uri: "https://authority.example/authority/v1/status-lists/l".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// A side that follows the Control Plane of `follows`, when it names one.
async fn side(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
    follows: Option<&Side>,
) -> Side {
    side_with(
        root,
        trusted,
        stem,
        ring,
        capabilities,
        false,
        "127.0.0.1:0",
        follows,
    )
    .await
}

/// A side running the Host's stream engine as the server composes it: the decision log's
/// producer, signed under `ring`, shipped by the member side, and its consumer behind the
/// `decisions.ship` ingest (WP-5.8).
async fn streaming_side(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
    follows: Option<&Side>,
) -> Side {
    side_with(
        root,
        trusted,
        stem,
        ring,
        capabilities,
        true,
        "127.0.0.1:0",
        follows,
    )
    .await
}

/// A streaming side whose listener binds `address`: restarted there, it serves where its members
/// reach it.
async fn streaming_side_at(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
    address: &str,
) -> Side {
    side_with(root, trusted, stem, ring, capabilities, true, address, None).await
}

/// A side, its listener bound to `address`, its Data Plane following the Control Plane of
/// `follows`.
#[allow(clippy::too_many_arguments)]
async fn side_with(
    root: &Path,
    trusted: &Arc<Trusted>,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
    streaming: bool,
    address: &str,
    follows: Option<&Side>,
) -> Side {
    let host = host(root);
    // One audit engine for the mutations and the checkpoints, as the server composes it.
    let audit = Arc::new(
        permguard_host::audit::Engine::open(
            &host.volume,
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
    if ring != permguard_host::keys::ring::HOST_OPERATIONS {
        rings.push(open_ring(permguard_host::keys::ring::HOST_OPERATIONS));
    }
    // The set the Data Plane registers at the Control Plane it follows.
    let data_ring = if ring == permguard_host::keys::ring::testing::DATA_ATTEST {
        Arc::clone(&signing)
    } else {
        open_ring(permguard_host::keys::ring::testing::DATA_ATTEST)
    };
    let operations = rings
        .iter()
        .find(|held| held.id() == permguard_host::keys::ring::HOST_OPERATIONS)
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
        let producer = if permguard_host::keys::ring::of_kind(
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
        .find(|held| held.id() == permguard_host::keys::ring::HOST_OPERATIONS)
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
    )
    .expect("the memberships");
    let ship: Arc<dyn permguard_host::membership::task::TaskHandler> = match &engine {
        Some((_, consumer)) => Arc::new(permguard_stream::engine::ingest::Ingest {
            receipt: None,
            consumer: Arc::clone(consumer),
            pins: Arc::clone(&members) as Arc<dyn permguard_stream::engine::ingest::StreamPins>,
        }),
        None => Arc::new(Echo),
    };
    let tasks = Arc::new(permguard_host::membership::task::Tasks {
        handlers: permguard_host::membership::task::TaskHandlers::default()
            .register(
                permguard_host::membership::record::TaskType::DecisionsShip,
                1,
                ship,
            )
            .and_then(|handlers| {
                // A `policy.mirror` provider that echoes what a member's session carries
                // (WP-7.2a).
                handlers.register(
                    permguard_host::membership::record::TaskType::PolicyMirror,
                    1,
                    Arc::new(Echo),
                )
            })
            .and_then(|handlers| {
                // The checkpoints its members export (WP-5.9).
                handlers.register(
                    permguard_host::membership::record::TaskType::AuditCheckpoints,
                    permguard_host::membership::egress::VERSION,
                    // A coordinator named `liar` acknowledges what it was not sent.
                    if stem == "liar" {
                        Arc::new(Liar) as Arc<dyn permguard_host::membership::task::TaskHandler>
                    } else {
                        Arc::new(permguard_host::membership::egress::AuditCheckpoints {
                            store: Arc::clone(&members),
                            time: Arc::clone(&host.time),
                        })
                    },
                )
            })
            .and_then(|handlers| {
                // The zone keys of its zones, under the roots its space mints per tenant (D-617).
                handlers.register(
                    permguard_host::membership::record::TaskType::ZoneSecrets,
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
        Arc::new(
            permguard_stream::engine::Served::default()
                .with(permguard_decisions::stream::STREAM, Arc::clone(producer)),
        )
    });
    // The Host's spaces and their attestations under the test Authority Plane's CA: a Data
    // Plane's space of its own, so two members of a test are two spaces.
    let control = Space::new(
        PlaneId::from_bytes([0x25; 16]),
        members::control_plane(stem),
    )
    .expect("a space");
    let data = Space::new(
        PlaneId::from_bytes(host.identity.host_id()),
        members::data_plane(stem),
    )
    .expect("a space");
    let attestations = root.join("attestation");
    let host_attestation = trusted.attest(
        &attestations,
        "host",
        &members::host_identifier(&host.identity),
        false,
    );
    let control_attestation = trusted.attest(&attestations, "control", control.identifier(), true);
    let data_attestation = trusted.attest(&attestations, "data", data.identifier(), false);
    let (coordinating, registrations) = members::coordinating(
        trusted,
        members::Coordinator {
            volume: &host.volume,
            space: &control,
            attestation: &control_attestation,
            service: Arc::new(permguard_host::membership::service::Coordinating {
                space: control.clone(),
                store: Arc::clone(&members),
                mutations: Arc::clone(&mutations) as _,
                identity: Arc::clone(&host.identity),
                keys: Arc::clone(&keys),
                capabilities: capabilities.clone(),
                time: Arc::clone(&host.time),
                tasks: Arc::clone(&tasks),
            }),
            sessions: Arc::clone(&tasks.live)
                as Arc<dyn permguard_host::membership::registration::registrar::Sessions>,
            mutations: Arc::clone(&mutations),
            time: Arc::clone(&host.time),
        },
    );
    let connector = Some(
        Arc::new(trusted.connector(&host_attestation, &data_attestation))
            as Arc<dyn permguard_host::membership::member::Connector>,
    );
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
        peer_sessions: PeerSessions {
            report: SERVED,
            context: Some(Context {
                time: Arc::clone(&host.time),
                audit: None,
                metrics: permguard_core::Metrics::none(),
            }),
            spaces: vec![coordinating.clone()],
        },
        listeners: Vec::new(),
        audit: Some(Arc::clone(&audit)),
        memberships: vec![Arc::new(permguard_host::api::members::MembershipService {
            space: data.clone(),
            control: follows.map(
                |coordinator| permguard_core::planes::settings::FollowedControl {
                    url: coordinator.peer_url(),
                    identifier: coordinator.control.identifier().clone(),
                },
            ),
            store: Arc::clone(&members),
            capabilities,
            connector: connector.clone(),
            appraisal: permguard_host::membership::appraisal::Appraisal::default(),
            live: Arc::clone(&tasks.live),
            streams: served
                .clone()
                .map(|served| served as Arc<dyn permguard_host::composition::StreamCutovers>),
            shipping: served
                .clone()
                .map(|served| served as Arc<dyn permguard_host::composition::StreamShipping>),
            importing: None,
        })],
    });
    // Every stream the Host ships, what a drain and the shipping watch judge.
    let api = match served {
        Some(served) => {
            api.with_shipping(served as Arc<dyn permguard_host::composition::StreamShipping>)
        }
        None => api,
    };
    let api = Arc::new(api);
    let listener =
        members::peer_api(Arc::clone(&api), trusted, &control_attestation, address).await;
    // A Data Plane registers at the Control Plane it follows at every start, before any session.
    if let Some(coordinator) = follows {
        members::register(
            &coordinator.registrations,
            &host.identity,
            &data,
            &data_attestation,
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
        audit,
        control,
        coordinating,
        registrations,
        data,
        data_ring,
        host_attestation,
        control_attestation,
        data_attestation,
        trusted: Arc::clone(trusted),
    }
}

fn decisions() -> permguard_host::api::members::TaskView {
    permguard_host::api::members::TaskView {
        version: None,
        task_id: "decisions".to_owned(),
        task_type: "decisions.ship".to_owned(),
        provider_role: None,
        consumer_role: None,
        selector: "plane/data/*".to_owned(),
        resource_types: vec!["decision".to_owned()],
        required: true,
        limits: permguard_host::api::members::LimitsView {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 86_400,
        },
        assurance_requirements: Vec::new(),
    }
}

/// The join of `member` into `coordinator`'s Control Plane, which its Data Plane follows, from
/// `invited`: its space registered there first, as a member space does before any session.
fn join_of(
    coordinator: &Side,
    member: &Side,
    invited: &permguard_host::api::members::InviteCreated,
    request_id: &str,
) -> permguard_host::api::members::JoinMembership {
    registered(member, coordinator);
    permguard_host::api::members::JoinMembership {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        coordinator: permguard_host::api::members::CoordinatorView { authority: None },
        invite_id: invited.invite_id.clone(),
        token: invited.token.clone(),
        requested: permguard_host::api::members::NarrowView {
            selector: "plane/data/*".to_owned(),
            tasks: vec![decisions()],
        },
        groups: None,
        name: None,
    }
}

/// A membership session opened by hand from `member` to `coordinator`'s Control Plane, with
/// `bearer` as its token: the connection the member's client makes, its server proved by its
/// attestation as that Control Plane.
async fn connection(member: &Side, coordinator: &Side, bearer: Option<&str>) -> Connection {
    opening(member, coordinator, bearer)
        .await
        .expect("the channel opens")
}

/// [`connection`], or why it did not open.
async fn opening(
    member: &Side,
    coordinator: &Side,
    bearer: Option<&str>,
) -> Result<Connection, permguard_server::host_api::peer::PeerError> {
    use permguard_host::authz::server::UnderPublished;

    let tls = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(permguard_tls::AttestedServer::new(Arc::new(
            UnderPublished::new(
                member.trusted.trust(),
                coordinator.control.identifier().clone(),
            ),
        )))
        .with_client_auth_cert(
            permguard_transport::load_certificates(&member.data_attestation.certificate)
                .expect("the certificate"),
            permguard_transport::load_key(&member.data_attestation.key).expect("the key"),
        )
        .expect("a client configuration");
    Connection::open(
        coordinator.listener.address(),
        rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
        &tls,
        bearer,
    )
    .await
}

/// The frames the coordinator answers to `frames`, until it has answered them all.
async fn exchange(connection: &mut Connection, frames: Vec<Frame>, answers: usize) -> Vec<Frame> {
    for frame in frames {
        connection.send(frame).await.expect("sent");
    }
    let mut received = Vec::new();
    while received.len() < answers {
        match tokio::time::timeout(Duration::from_secs(10), connection.receive())
            .await
            .expect("an answer in time")
            .expect("readable")
        {
            Some(frame) => received.push(frame),
            None => break,
        }
    }
    received
}

/// A side running a Control Plane and a Data Plane with no membership task of its own.
fn capabilities() -> permguard_host::membership::Capabilities {
    use permguard_host::membership::record::{Role, TaskType};

    permguard_host::membership::Capabilities::default()
        .declare(TaskType::DecisionsShip, Role::Coordinator)
        .declare(TaskType::DecisionsShip, Role::Member)
}

/// Two Hosts over loopback mutual TLS, both ways: each one's Host proves the other's Control
/// Plane with a `prove` session, its own token toward it, and learns the Host identity the
/// proof binds to that identifier; nothing is pinned or kept.
#[tokio::test]
async fn two_hosts_prove_each_others_control_plane_over_loopback_mutual_tls_both_ways() {
    let root = scratch("both-ways");
    let trusted = Trusted::new();
    let a = side(
        &root.join("a"),
        &trusted,
        "a",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let b = side(
        &root.join("b"),
        &trusted,
        "b",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    for (from, to) in [(&a, &b), (&b, &a)] {
        let proved = from
            .peer_connector()
            .prove(to.target(None))
            .await
            .expect("proved");
        assert_eq!(proved.identifier, *to.control.identifier());
        assert_eq!(proved.host_id, to.host.identity.host_id());
        assert_eq!(
            proved.first_fingerprint,
            to.host.identity.first_fingerprint()
        );
    }
    for side in [a, b] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// H-11, in the session on tokens: a coordinator's proof answers the challenge its own session
/// opened with, on the connection that showed its attestation; the same proof is refused for
/// another session's challenge, and a session carries one exchange.
#[tokio::test]
async fn a_proof_answers_only_the_challenge_of_the_session_it_was_given_on() {
    let root = scratch("challenge");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        capabilities(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    let token = trusted.token(
        &member.data_attestation,
        coordinator.control.identifier(),
        members::TOKEN_LIFETIME,
    );
    let identifier = coordinator.control.identifier().clone();
    let trust =
        permguard_host::authz::server::UnderPublished::new(trusted.trust(), identifier.clone());
    let opened = |connection: &Connection| connection.server().to_vec();

    let mut first = connection(&member, &coordinator, Some(&token)).await;
    let (challenge, open) = permguard_host::session::open_frame(
        Operation::Membership,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        None,
        AssuranceProfile::Production,
    )
    .expect("an opening");
    let Some(Frame::Proved(proved)) = exchange(&mut first, vec![open.clone()], 1).await.pop()
    else {
        panic!("the coordinator proves its Control Plane");
    };
    let server = opened(&first);
    let now = permguard_core::time::unix_now();
    let peer = permguard_host::session::check_proved(
        &proved,
        &challenge,
        &identifier,
        &server,
        &trust,
        now,
    )
    .expect("the proof of this session");
    assert_eq!(peer.host_id, coordinator.host.identity.host_id());

    // A second session's challenge: the first proof answers none but its own.
    let mut second = connection(&member, &coordinator, Some(&token)).await;
    let (other, open_again) = permguard_host::session::open_frame(
        Operation::Membership,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        None,
        AssuranceProfile::Production,
    )
    .expect("an opening");
    assert_ne!(other, challenge);
    assert!(matches!(
        exchange(&mut second, vec![open_again], 1).await.as_slice(),
        [Frame::Proved(_)]
    ));
    let refused = permguard_host::session::check_proved(
        &proved,
        &other,
        &identifier,
        &opened(&second),
        &trust,
        now,
    )
    .expect_err("another session's challenge");
    assert_eq!(refused.code, codes::host::SESSION_REFUSED);

    // One exchange per connection: a second opening on an established session ends it.
    assert_eq!(
        exchange(&mut first, vec![open], 1).await,
        vec![Frame::Refusal {
            code: codes::host::SESSION_REFUSED.to_owned()
        }]
    );
    drop((first, second));
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// SEC-047 (memberships), member half: a member refuses a coordinator whose attestation names
/// another identifier than the Control Plane its space follows, at the handshake, before its
/// token is sent; and one whose attestation is the right one but whose first-contact proof names
/// another, before its request is sent. Neither is passed over for the next endpoint.
#[tokio::test]
async fn sec_047_a_member_refuses_a_coordinator_whose_attestation_or_proof_names_another_identifier()
 {
    let root = scratch("sec-047-member");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let other = side(
        &root.join("other"),
        &trusted,
        "other",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        capabilities(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);

    // Another Control Plane's listener at the address: its attestation proves `other`.
    let elsewhere = Target {
        address: other.peer_url(),
        ..coordinator.target(Some(member.data.plane_id()))
    };
    let refused = member
        .peer_connector()
        .prove(elsewhere)
        .await
        .expect_err("another Control Plane's attestation");
    assert_eq!(
        refused.code,
        codes::host::SESSION_REFUSED,
        "{}",
        refused.reason
    );
    assert!(
        refused.reason.contains("did not prove the Control Plane"),
        "{}",
        refused.reason
    );

    // The right attestation at the handshake, and a proof signed for another Control Plane: a
    // Host whose Peer API shows `coordinator`'s attestation and proves with `other`'s.
    let lying = peer_api_of(
        &root.join("lying"),
        &coordinator,
        proving_as(&coordinator, &other),
    )
    .await;
    let refused = member
        .peer_connector()
        .prove(Target {
            address: format!("https://localhost:{}", lying.address().port()),
            ..coordinator.target(None)
        })
        .await
        .expect_err("a proof of another identifier");
    assert_eq!(
        refused.code,
        codes::host::SESSION_REFUSED,
        "{}",
        refused.reason
    );
    assert!(
        refused
            .reason
            .contains(&format!("the proof names `{}`", other.control.identifier())),
        "{}",
        refused.reason
    );
    lying.stop(Duration::from_secs(5)).await.expect("stops");
    for side in [coordinator, other, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// A Peer API in front of `shown`'s Host, its Control Plane's attestation shown and its
/// sessions answered as `sessions` says, its facade otherwise composed of nothing: a replay
/// journal of its own at `root`.
async fn peer_api_of(root: &Path, shown: &Side, sessions: PeerSessions) -> Surface {
    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
        &volume,
        permguard_core::time::unix_now(),
    )
    .expect("the replay");
    let api = Arc::new(HostApi::new(Composition {
        authorization: Arc::new(Authorization::closed()),
        replay: permguard_host::api::Replay::new(Arc::new(replay)),
        keys: Arc::clone(&shown.keys),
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
        mutations: None,
        identity: Some(Arc::clone(&shown.host.identity)),
        time: Arc::clone(&shown.host.time),
        peer_sessions: sessions,
        listeners: Vec::new(),
        audit: None,
        memberships: Vec::new(),
    }));
    let listener = members::peer_api(
        api,
        &shown.trusted,
        &shown.control_attestation,
        "127.0.0.1:0",
    )
    .await;
    drop(volume);
    listener
}

/// The sessions `side` serves, its Control Plane proving with `proving`'s attestation: what a
/// coordinator that relays another's proof would answer.
fn proving_as(side: &Side, proving: &Side) -> PeerSessions {
    let mut space = side.coordinating.clone();
    space.attesting = proving.control_attestation.attesting();
    PeerSessions {
        report: SERVED,
        context: Some(Context {
            time: Arc::clone(&side.host.time),
            audit: None,
            metrics: permguard_core::Metrics::none(),
        }),
        spaces: vec![space],
    }
}

/// A deployment behind a TLS-terminating proxy states `peer_sessions: disabled`: the channel is
/// refused with the unserveable code before any frame is read, and said as the endpoint's.
#[tokio::test]
async fn a_listener_that_serves_no_peer_sessions_refuses_the_channel() {
    let root = scratch("disabled");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let listener = peer_api_of(
        &root.join("disabled"),
        &coordinator,
        PeerSessions {
            report: PeerSessionsReport {
                served: false,
                reason: Some(PeerSessionsReport::DISABLED),
            },
            ..proving_as(&coordinator, &coordinator)
        },
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        capabilities(),
        Some(&coordinator),
    )
    .await;
    let refused = member
        .peer_connector()
        .prove(Target {
            address: format!("https://localhost:{}", listener.address().port()),
            ..coordinator.target(None)
        })
        .await
        .expect_err("no peer sessions served");
    assert_eq!(
        refused.code,
        codes::host::PEER_SESSIONS_UNSERVEABLE,
        "{}",
        refused.reason
    );
    listener.stop(Duration::from_secs(5)).await.expect("stops");
}

/// The channel is long-lived: the listener's cumulative body limit (1 MiB by default) does not
/// end it, each frame being bounded on its own: a frame past the body limit reaches the
/// established session, which answers it.
#[tokio::test]
async fn an_established_channel_carries_more_than_the_body_limit_frame_by_frame() {
    let root = scratch("long-lived");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        capabilities(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    let token = trusted.token(
        &member.data_attestation,
        coordinator.control.identifier(),
        members::TOKEN_LIFETIME,
    );
    let mut connection = connection(&member, &coordinator, Some(&token)).await;
    let (_, open) = permguard_host::session::open_frame(
        Operation::Task,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        Some("decisions".to_owned()),
        AssuranceProfile::Production,
    )
    .expect("an opening");
    assert!(matches!(
        exchange(&mut connection, vec![open], 1).await.as_slice(),
        [Frame::Proved(_)]
    ));
    // Each frame past the body limit reaches the session: what no lease request is, and no
    // membership names, is refused by the session, never cut by the listener.
    let answered = exchange(&mut connection, vec![Frame::Task(vec![7; 400 * 1024])], 1).await;
    assert!(
        matches!(answered.as_slice(), [Frame::Refusal { code }] if code != codes::host::PEER_SESSIONS_UNSERVEABLE),
        "{answered:?}"
    );
    drop(connection);
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// SEC-008 (memberships), on the wire: a session's token is asked again at every frame; once the
/// Authority Plane revokes it, the next frame ends the channel `unauthenticated`, and a session
/// opened with it is refused before any frame is read.
#[tokio::test]
async fn sec_008_a_session_whose_token_is_revoked_is_ended_at_its_next_frame() {
    let root = scratch("sec-008");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        capabilities(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    let token = trusted.token(
        &member.data_attestation,
        coordinator.control.identifier(),
        members::TOKEN_LIFETIME,
    );
    let index = permguard_host::authz::access_tokens::claims_of(&token).expect("claims")["status"]
        ["status_list"]["idx"]
        .as_u64()
        .expect("its list index");
    let mut connection = connection(&member, &coordinator, Some(&token)).await;
    let (_, open) = permguard_host::session::open_frame(
        Operation::Membership,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        None,
        AssuranceProfile::Production,
    )
    .expect("an opening");
    assert!(matches!(
        exchange(&mut connection, vec![open.clone()], 1)
            .await
            .as_slice(),
        [Frame::Proved(_)]
    ));
    trusted.authority.revoke(index);
    assert_eq!(
        exchange(&mut connection, vec![Frame::Task(b"a request".to_vec())], 1).await,
        vec![Frame::Refusal {
            code: codes::common::UNAUTHENTICATED.to_owned()
        }],
        "the next frame meets the revocation"
    );
    // A new session with the revoked token is refused by the listener, before any space reads
    // its frames.
    match opening(&member, &coordinator, Some(&token)).await {
        Err(permguard_server::host_api::peer::PeerError::Refused(refusal)) => {
            assert_eq!(
                refusal.code,
                codes::common::UNAUTHENTICATED,
                "{}",
                refusal.reason
            );
        }
        Ok(_) => panic!("a revoked token opened a session"),
        Err(other) => panic!("refused for another reason: {other:?}"),
    }
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// WP-28.7: a member reaches its coordinator at the endpoints its configuration names besides
/// the address its membership holds. An endpoint that cannot connect, an instance that stopped,
/// passes to the next, where the coordinator proves the pinned identity; another Host at an
/// endpoint is refused, never passed over; none reachable is said.
#[tokio::test]
async fn a_member_reaches_its_coordinator_at_the_next_endpoint_when_one_cannot_connect() {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("endpoints");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let stranger = side(
        &root.join("stranger"),
        &trusted,
        "stranger",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    // Ports nothing listens on: instances that stopped.
    let stopped = || {
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        format!(
            "https://localhost:{}",
            bound.local_addr().expect("its address").port()
        )
    };
    let (first, second) = (stopped(), stopped());
    let live = coordinator.peer_url();
    let elsewhere = stranger.peer_url();
    let connector = |endpoints: &[&str]| {
        let named: Vec<permguard_core::peer::CoordinatorEndpoints> = (!endpoints.is_empty())
            .then(|| {
                format!(
                    "{} {}",
                    coordinator.host.identity.host_id_text(),
                    endpoints.join(" ")
                )
                .parse()
                .expect("the coordinator's endpoints")
            })
            .into_iter()
            .collect();
        member.peer_connector().with_endpoints(&named)
    };
    let target = |address: &str| Target {
        address: address.to_owned(),
        ..coordinator.target(None)
    };

    // The address a membership holds, alone, where the instance stopped: unreachable.
    let alone = connector(&[])
        .prove(target(&first))
        .await
        .expect_err("nothing listens");
    assert_eq!(alone.code, permguard_core::codes::common::UNAVAILABLE);
    // Named with the live instance: the session opens on the next, which proves the Control
    // Plane.
    let failing_over = connector(&[&first, &live]);
    for _ in 0..2 {
        let proved = failing_over
            .prove(target(&first))
            .await
            .expect("proved at the next endpoint");
        assert_eq!(proved.host_id, coordinator.host.identity.host_id());
        assert_eq!(
            proved.first_fingerprint,
            coordinator.host.identity.first_fingerprint()
        );
    }
    // Another Control Plane at an endpoint answers for itself, and its attestation refuses it:
    // never passed over, and said as the endpoint's, not as the coordinator's answer (BUG-0436).
    let refused = connector(&[&elsewhere, &live])
        .prove(target(&elsewhere))
        .await
        .expect_err("another Control Plane than the one followed");
    assert_ne!(refused.code, permguard_core::codes::common::UNAVAILABLE);
    assert!(
        refused.reason.starts_with(&format!(
            "the endpoint `{elsewhere}` did not prove the Control Plane `{}`",
            coordinator.control.identifier()
        )),
        "{}",
        refused.reason
    );
    // The coordinator itself, proved, answers for itself: nothing is said of its endpoint.
    let proved = connector(&[&live])
        .prove(target(&live))
        .await
        .expect("the coordinator proves its Control Plane");
    assert_eq!(proved.host_id, coordinator.host.identity.host_id());
    // None that connects: said, with how many were tried.
    let none = connector(&[&first, &second])
        .prove(target(&first))
        .await
        .expect_err("none reachable");
    assert_eq!(none.code, permguard_core::codes::common::UNAVAILABLE);
    assert!(
        none.reason
            .contains("none of the coordinator's 2 endpoints could be reached"),
        "{}",
        none.reason
    );
}

fn code(refusal: &permguard_host::api::Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

/// Two Hosts over loopback mutual TLS (WP-4.1): the member joins the Control Plane its Data
/// Plane follows on a session carrying its space's token, its invitation's token proof bound to
/// the connection's exporter; the coordinator approves, suspends and revokes, and every manifest
/// reaches the member on a sync, verified against the coordinator its join proved.
#[tokio::test]
async fn a_member_joins_a_coordinator_over_mutual_tls_and_follows_its_manifests() {
    use permguard_host::api::members::{
        ApproveMember, ChangeMember, CreateInvite, PlanMemberRevoke, RunMemberRevoke,
        SyncMembership,
    };
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("membership");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;

    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: Some(member.host.identity.first_fingerprint().to_owned()),
                min_assurance: Some("production".to_owned()),
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let joined = member
        .api
        .join_membership(&admin(), join_of(&coordinator, &member, &invited, "join"))
        .await
        .expect("joined");
    assert_eq!(
        (joined.status.as_str(), joined.role.as_str()),
        ("pending", "member")
    );
    let id = joined.membership_id.clone();
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    assert_eq!(
        (pending.status.as_str(), pending.role.as_str()),
        ("pending", "coordinator")
    );
    assert_eq!(pending.member.host_id, member.host.identity.host_id_text());

    // A retried join answers what it recorded; the spent token enrols nobody else.
    let again = member
        .api
        .join_membership(
            &admin(),
            join_of(&coordinator, &member, &invited, "join-again"),
        )
        .await
        .expect("answered locally");
    assert_eq!(again.membership_id, id);
    let stranger = side(
        &root.join("stranger"),
        &trusted,
        "stranger",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let refused = stranger
        .api
        .join_membership(
            &admin(),
            join_of(&coordinator, &stranger, &invited, "steal"),
        )
        .await
        .expect_err("the token was used, and named another Host");
    assert_eq!(code(&refused), codes::host::ENROLLMENT_REFUSED);

    // Pending on the member until the coordinator decides.
    let synced = member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("s0".to_owned()),
            },
        )
        .await
        .expect("synced");
    assert_eq!((synced.status.as_str(), synced.epoch), ("pending", 0));

    let approved = coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    let synced = member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("s1".to_owned()),
            },
        )
        .await
        .expect("synced");
    assert_eq!((synced.status.as_str(), synced.epoch), ("active", 1));
    assert_eq!(synced.manifest.as_deref(), Some(approved.manifest.as_str()));

    let suspended = coordinator
        .api
        .suspend_member(
            &admin(),
            &id,
            ChangeMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("suspend".to_owned()),
                expected_revision: approved.receipt.revision,
                reason: Some("maintenance".to_owned()),
            },
        )
        .await
        .expect("suspended");
    let planned = coordinator
        .api
        .plan_member_revoke(
            &admin(),
            &id,
            PlanMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("plan".to_owned()),
                reason: "decommissioned".to_owned(),
                expected_revision: Some(suspended.receipt.revision),
            },
        )
        .await
        .expect("planned");
    coordinator
        .api
        .run_member_revoke(
            &admin(),
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("revoked");
    // Both successors in one sync, each the exact successor of the last.
    let synced = member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("s2".to_owned()),
            },
        )
        .await
        .expect("synced");
    assert_eq!((synced.status.as_str(), synced.epoch), ("revoked", 3));

    for side in [coordinator, member, stranger] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// A normal identity reset on the member (WP-4.1): the coordinator, reached over mutual TLS,
/// revokes the membership and its revoked manifest is the member's receipt; nothing is orphaned.
#[tokio::test]
async fn a_members_normal_reset_is_acknowledged_by_its_coordinator() {
    use permguard_host::api::members::{ApproveMember, CreateInvite};
    use permguard_host::api::reset::{PlanIdentityReset, RunIdentityReset};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("member-reset");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let joined = member
        .api
        .join_membership(&admin(), join_of(&coordinator, &member, &invited, "join"))
        .await
        .expect("joined");
    let id = joined.membership_id;
    let revision = coordinator
        .api
        .member(&admin(), &id)
        .expect("read")
        .revision;
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");

    member
        .api
        .sync_membership(
            &admin(),
            &id,
            permguard_host::api::members::SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    // A session the member holds open across the reset (WP-4.9).
    let membership_id = only_membership(&coordinator);
    let mut live = acting(&member)
        .open(&membership_id)
        .await
        .expect("a lease before the reset");
    assert_eq!(
        live.send("before", b"x".to_vec()).await.expect("answered"),
        b"echo:x"
    );

    let old = member.host.identity.host_id_text();
    let planned = member
        .api
        .plan_identity_reset(
            &admin(),
            PlanIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("plan".to_owned()),
                mode: "normal".to_owned(),
                reason: "a drill".to_owned(),
            },
        )
        .await
        .expect("planned");
    assert_eq!(planned.memberships.len(), 1);
    assert_eq!(planned.memberships[0].step, "revoke_remote");
    let done = member
        .api
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("reset");
    assert!(done.orphaned.is_empty(), "the coordinator acknowledged");
    assert_eq!(done.ended.len(), 1);
    assert_eq!(
        (done.ended[0].role.as_str(), done.ended[0].status.as_str()),
        ("member", "revoked")
    );
    assert!(done.ended[0].manifest.is_some(), "the receipt is kept");
    assert_eq!(done.old_host_id, old);
    assert_ne!(done.host_id, old);
    assert_eq!(
        coordinator.api.member(&admin(), &id).expect("read").status,
        "revoked"
    );
    // The member's rings retired with its identity: their public records kept.
    let kept = std::fs::read_dir(root.join("member/spaces"))
        .expect("the spaces")
        .flatten()
        .filter_map(|space| {
            std::fs::read_dir(space.path().join(format!("keys/retired/{old}"))).ok()
        })
        .flatten()
        .flatten()
        .any(|ring| {
            ring.file_name().to_string_lossy().ends_with(".data.attest")
                && ring.path().join("public").is_dir()
        });
    assert!(kept, "the Data Plane space's attest set is kept retired");
    // Recorded on both sides (WP-4.9): the coordinator's revocation, the member's reset.
    assert!(security_actions(&coordinator).contains(&"host.membership.revoked".to_owned()));
    assert!(security_actions(&member).contains(&"host.identity.reset".to_owned()));
    // The session open across the reset ends at its next frame: the membership is revoked.
    assert!(
        live.send("after", b"x".to_vec()).await.is_err(),
        "a live session outlived the revocation"
    );
    drop(live);
    let mut waited = 0;
    while !coordinator.tasks.live.of(&membership_id).is_empty() {
        assert!(waited < 100, "the coordinator kept the old session");
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
    }
    // The old membership is usable nowhere: the coordinator holds its revocation and takes no
    // task session for it (WP-4.9).
    assert!(
        acting(&member).open_task_now(&membership_id).await.is_err(),
        "no task session on a revoked membership"
    );
    assert!(coordinator.tasks.live.of(&membership_id).is_empty());

    // Restarted, the member serves its new identity and carries nothing of the old one over.
    member.stop().await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    assert_eq!(member.host.identity.host_id_text(), done.host_id);
    assert_eq!(member.host.identity.first_fingerprint(), done.fingerprint);
    let held = member.api.members(&admin(), None).expect("listed").members;
    assert_eq!(held.len(), 1, "the old membership, kept as evidence");
    assert_eq!(
        (held[0].membership_id.as_str(), held[0].status.as_str()),
        (id.as_str(), "revoked")
    );
    assert_eq!(held[0].member.host_id, old, "it names the old identity");
    assert!(
        member.tasks.live.of(&membership_id).is_empty() && held[0].last_session_at.is_none(),
        "no session under it"
    );
    // The used invitation does not admit the new identity; a new one enrolls it from zero, pending.
    let replayed = member
        .api
        .join_membership(
            &admin(),
            join_of(&coordinator, &member, &invited, "join-again"),
        )
        .await
        .expect_err("an invitation is used once");
    assert_eq!(
        code(&replayed),
        codes::host::ENROLLMENT_REFUSED,
        "{replayed:?}"
    );
    let again = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "invite-again".to_owned(),
                ),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let rejoined = member
        .api
        .join_membership(&admin(), join_of(&coordinator, &member, &again, "rejoin"))
        .await
        .expect("joined");
    assert_ne!(rejoined.membership_id, id);
    let enrolled = coordinator
        .api
        .member(&admin(), &rejoined.membership_id)
        .expect("read");
    assert_eq!(enrolled.status, "pending");
    assert_eq!(enrolled.member.host_id, done.host_id);
    assert!(enrolled.manifest.is_none(), "no authority before approval");

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// The actions of `side`'s security trail on the Host, as its volume holds them.
fn security_actions(side: &Side) -> Vec<String> {
    security_records(side)
        .into_iter()
        .map(|record| record.action)
        .collect()
}

/// `side`'s security trail on the Host, as its volume holds it.
fn security_records(side: &Side) -> Vec<permguard_host::audit::record::AuditRecord> {
    use permguard_host::audit::{Class, Engine, HOST, Stamp, query::Query};
    let engine = Engine::open(
        &side.host.volume,
        Stamp {
            host_id: side.host.identity.host_id(),
            boot_id: side.host.identity.boot_id(),
            build: "test".to_owned(),
            config_revision: permguard_host::audit::config_revision(std::iter::empty()),
        },
        Arc::clone(&side.host.time),
        None,
    )
    .expect("the audit engine opens");
    engine
        .read(
            Class::Security,
            HOST,
            &Query {
                limit: Some(permguard_host::audit::query::MAX_LIMIT),
                ..Query::default()
            },
        )
        .expect("read")
        .records
}

/// The one membership `side` holds.
fn only_membership(side: &Side) -> [u8; 16] {
    let held = side.members.memberships();
    assert_eq!(held.len(), 1, "one membership");
    held[0].0
}

/// The member side of `side`, acting with its own store, identity, rings and peer client.
struct Acting<'a> {
    side: &'a Side,
    capabilities: permguard_host::membership::Capabilities,
}

fn acting(side: &Side) -> Acting<'_> {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};
    Acting {
        side,
        capabilities: Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
    }
}

impl Acting<'_> {
    async fn open_task_now(
        &self,
        membership_id: &[u8; 16],
    ) -> Result<(), permguard_host::membership::MembershipError> {
        self.open(membership_id).await.map(drop)
    }

    async fn open(
        &self,
        membership_id: &[u8; 16],
    ) -> Result<
        permguard_host::membership::member::MemberTask,
        permguard_host::membership::MembershipError,
    > {
        let member = permguard_host::membership::member::Member {
            space: &self.side.data,
            store: &self.side.members,
            mutations: self.side.mutations.as_ref(),
            identity: &self.side.host.identity,
            rings: self.side.keys.rings(),
            capabilities: &self.capabilities,
            connector: self.side.connector.as_deref().expect("a peer client"),
            declared_assurance: AssuranceProfile::Production,
            time: &self.side.host.time,
            streams: None,
            shipping: None,
        };
        member
            .open_task(
                permguard_host::operations::journal::Initiator::System("test".to_owned()),
                membership_id,
                "decisions",
                "plane/data/tenant/application/profile/native/zone/z1",
                Vec::new(),
            )
            .await
    }
}

/// A coordinator and a member joined, approved and synced over mutual TLS: the membership id.
async fn approved_pair(coordinator: &Side, member: &Side) -> String {
    use permguard_host::api::members::{ApproveMember, CreateInvite, SyncMembership};

    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let id = member
        .api
        .join_membership(&admin(), join_of(coordinator, member, &invited, "join"))
        .await
        .expect("joined")
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    id
}

/// TD-5: a member joins by itself from a configured invitation: a handoff naming another
/// coordinator than the pinned one, an expired one or a spent one is refused; the join it makes
/// is pending, the approval the coordinator's; a Host that joined holds a membership and never
/// joins again.
#[tokio::test]
async fn a_member_joins_by_itself_from_an_invitation_and_waits_for_its_approval() {
    use permguard_host::api::host_input::InvitationHandoff;
    use permguard_host::api::members::CreateInvite;

    let root = scratch("join-at-start");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Coordinator,
        ),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Member,
        ),
        Some(&coordinator),
    )
    .await;
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let join = join_of(&coordinator, &member, &invited, "join");
    let handoff = InvitationHandoff {
        version: 1,
        coordinator: join.coordinator.clone(),
        invite_id: join.invite_id.clone(),
        token: join.token.clone(),
        requested: join.requested.clone(),
        expires: invited.expires.clone(),
    };
    assert!(!member.api.holds_a_membership_as_member());

    // An old version, an expired invitation: refused, and nothing is sent.
    for (handoff, why) in [
        (
            InvitationHandoff {
                version: 2,
                ..handoff.clone()
            },
            "the version",
        ),
        (
            InvitationHandoff {
                expires: "2001-01-01T00:00:00Z".to_owned(),
                ..handoff.clone()
            },
            "the expiry",
        ),
    ] {
        assert!(
            member
                .api
                .join_from_invitation(&handoff, None, Vec::new())
                .await
                .is_err(),
            "{why}"
        );
    }
    // A Data Plane that follows no Control Plane joins none: the coordinator is the one
    // `dataPlane.control` names, never one an invitation says.
    let unfollowing = side(
        &root.join("unfollowing"),
        &trusted,
        "unfollowing",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Member,
        ),
        None,
    )
    .await;
    let refused = unfollowing
        .api
        .join_from_invitation(&handoff, None, Vec::new())
        .await
        .expect_err("no Control Plane followed");
    assert_eq!(
        code(&refused),
        codes::common::INVALID_ARGUMENT,
        "{refused:?}"
    );
    // Another Control Plane than the invitation's, the one this Data Plane follows: the invitation
    // is not its own there, and nothing reaches the coordinator that issued it.
    let other = side(
        &root.join("other"),
        &trusted,
        "other",
        "host.operations",
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Coordinator,
        ),
        None,
    )
    .await;
    let elsewhere = side(
        &root.join("elsewhere"),
        &trusted,
        "elsewhere",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Member,
        ),
        Some(&other),
    )
    .await;
    elsewhere
        .api
        .join_from_invitation(&handoff, None, Vec::new())
        .await
        .expect_err("an invitation of another Control Plane");
    assert!(
        !member.api.holds_a_membership_as_member(),
        "nothing was made"
    );
    assert!(
        coordinator
            .api
            .members(&admin(), Some("pending"))
            .expect("listed")
            .members
            .is_empty(),
        "nothing reached the coordinator"
    );

    // The invitation of the Control Plane the Data Plane follows joins: pending, the approval
    // the coordinator's.
    let joined = member
        .api
        .join_from_invitation(&handoff, None, Vec::new())
        .await
        .expect("joined");
    assert_eq!(joined.status, "pending");
    assert!(member.api.holds_a_membership_as_member());
    let pending = coordinator
        .api
        .member(&admin(), &joined.membership_id)
        .expect("the coordinator holds it");
    assert_eq!(
        pending.status, "pending",
        "the approval is the coordinator's"
    );
    assert_eq!(
        member
            .api
            .sync_joined(&joined.membership_id)
            .await
            .expect("synced")
            .status,
        "pending",
        "nothing is decided until the coordinator approves"
    );
    coordinator
        .api
        .approve_member(
            &admin(),
            &joined.membership_id,
            permguard_host::api::members::ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    assert_eq!(
        member
            .api
            .sync_joined(&joined.membership_id)
            .await
            .expect("synced")
            .status,
        "active",
        "the member reads its approval by itself"
    );

    // The invitation is spent: a second Host with the same file is refused.
    let second = side(
        &root.join("second"),
        &trusted,
        "second",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Member,
        ),
        Some(&coordinator),
    )
    .await;
    let spent = second
        .api
        .join_from_invitation(&handoff, None, Vec::new())
        .await
        .expect_err("a spent invitation");
    assert_eq!(
        code(&spent),
        permguard_core::codes::host::ENROLLMENT_REFUSED,
        "refused for good, never `unavailable`, which the driver would retry"
    );
    assert!(!second.api.holds_a_membership_as_member());
}

/// WP-4.9: while a reset is under way, the member opens no task session and the coordinator
/// accepts none, each with its own refusal; lifted, both serve again.
#[tokio::test]
async fn a_reset_under_way_neither_opens_nor_accepts_a_task_session() {
    use permguard_host::membership::record::{Role, TaskType};
    use permguard_host::membership::{Capabilities, MembershipError};

    let root = scratch("reset-fence");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let acting = acting(&member);
    acting
        .open_task_now(&membership_id)
        .await
        .expect("a lease before any reset");

    coordinator.members.fence().expect("fenced");
    match acting.open_task_now(&membership_id).await {
        // The member is told the code; the coordinator's reason stays in its own log.
        Err(MembershipError::Remote { code, reason }) => {
            assert_eq!(code, codes::common::UNAVAILABLE, "{reason}");
        }
        other => panic!("the coordinator under a reset accepted a session: {other:?}"),
    }
    assert!(coordinator.tasks.live.of(&membership_id).is_empty());
    coordinator.members.unfence();
    acting
        .open_task_now(&membership_id)
        .await
        .expect("a lease once the coordinator's fence is lifted");

    member.members.fence().expect("fenced");
    match acting.open_task_now(&membership_id).await {
        Err(MembershipError::Invalid(reason)) => {
            assert!(reason.contains("identity reset"), "{reason}");
        }
        other => panic!("the member under a reset opened a session: {other:?}"),
    }
    member.members.unfence();
    acting
        .open_task_now(&membership_id)
        .await
        .expect("a lease once the member's fence is lifted");

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-4.9: a coordinator nobody reaches refuses a normal reset, the fence lifted and the identity
/// unchanged; an emergency reset orphans the membership and names that coordinator, which still
/// holds it active until it is revoked out of band.
#[tokio::test]
async fn an_unreachable_coordinator_refuses_a_normal_reset_and_is_named_by_an_emergency_one() {
    use permguard_host::api::reset::{PlanIdentityReset, RunIdentityReset};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("reset-orphan");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let address = coordinator.peer_url();
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");

    let plan = |request_id: &str, mode: &str| PlanIdentityReset {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        mode: mode.to_owned(),
        reason: "a drill".to_owned(),
    };
    let planned = member
        .api
        .plan_identity_reset(&admin(), plan("plan-1", "normal"))
        .await
        .expect("planned");
    let refused = member
        .api
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run-1".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect_err("the coordinator is unreachable");
    assert_eq!(
        code(&refused),
        codes::host::IDENTITY_RESET_INCOMPLETE,
        "{refused:?}"
    );
    assert!(!member.host.identity.is_retired(), "the identity unchanged");
    assert!(!member.members.is_fenced(), "the fence lifted");

    let planned = member
        .api
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned");
    let done = member
        .api
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run-2".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("reset");
    assert!(done.ended.is_empty(), "nothing acknowledged");
    assert_eq!(done.orphaned.len(), 1);
    assert_eq!(done.orphaned[0].membership_id, id);
    assert_eq!(
        done.orphaned[0].coordinator.host_id,
        coordinator.host.identity.host_id_text()
    );
    assert_eq!(done.orphaned[0].address.as_deref(), Some(address.as_str()));
    assert_eq!(
        member.api.member(&admin(), &id).expect("read").status,
        "orphaned"
    );
    // The coordinator never heard of it: revoked out of band, by the operator the report names.
    assert_eq!(
        coordinator.api.member(&admin(), &id).expect("read").status,
        "active"
    );
    member
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// WP-4.3: over mutual TLS the member opens a task session to its coordinator, verifies the lease
/// bound to that connection, exchanges a message; the coordinator lists the session with the
/// member's boot id and drops it with the connection.
#[tokio::test]
async fn a_member_opens_a_task_session_over_mutual_tls_and_the_coordinator_lists_it() {
    use permguard_host::api::members::{ApproveMember, CreateInvite, SyncMembership};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::member::Member;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("task-session");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: Some(member.host.identity.first_fingerprint().to_owned()),
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let id = member
        .api
        .join_membership(&admin(), join_of(&coordinator, &member, &invited, "join"))
        .await
        .expect("joined")
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");

    let capabilities = Capabilities::default().declare(TaskType::DecisionsShip, Role::Member);
    let acting = Member {
        space: &member.data,
        store: &member.members,
        mutations: member.mutations.as_ref(),
        identity: &member.host.identity,
        rings: member.keys.rings(),
        capabilities: &capabilities,
        connector: member.connector.as_deref().expect("a peer client"),
        declared_assurance: AssuranceProfile::Production,
        time: &member.host.time,
        streams: None,
        shipping: None,
    };
    let membership_id = coordinator
        .members
        .memberships()
        .into_iter()
        .map(|(id, _)| id)
        .next()
        .expect("one membership");
    let mut task = acting
        .open_task(
            permguard_host::operations::journal::Initiator::System("test".to_owned()),
            &membership_id,
            "decisions",
            "plane/data/tenant/application/profile/native/zone/z1",
            Vec::new(),
        )
        .await
        .expect("a lease over mutual TLS");
    assert_eq!(task.lease.member_boot_id, member.host.identity.boot_id());
    assert_eq!(
        task.lease.coordinator_boot_id,
        coordinator.host.identity.boot_id()
    );
    assert_eq!(
        task.send("r-1", b"over tls".to_vec())
            .await
            .expect("answered"),
        b"echo:over tls"
    );
    // Frame after frame on the one connection, together past the listener's body limit.
    for round in 0..4 {
        let body = vec![7_u8; 400 * 1024];
        let answer = task
            .send(&format!("big-{round}"), body.clone())
            .await
            .expect("answered");
        assert_eq!(answer.len(), body.len() + 5);
    }
    let listed = coordinator
        .api
        .member_sessions(&admin(), &id)
        .expect("listed")
        .sessions;
    assert_eq!(listed.len(), 1);
    let hex: String = member
        .host
        .identity
        .boot_id()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(listed[0].member_boot_id, hex);
    assert_eq!(listed[0].task_id, "decisions");
    // The connection closed, the coordinator drops the session.
    drop(task);
    let mut waited = 0;
    while !coordinator.tasks.live.of(&membership_id).is_empty() {
        assert!(
            waited < 100,
            "the session was not dropped with its connection"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
    }

    // A watch on its own session (WP-4.4): a hint the coordinator publishes is pushed to the
    // member over the same connection, and a quiet watch heartbeats.
    let mut watching = acting
        .open_task(
            permguard_host::operations::journal::Initiator::System("test".to_owned()),
            &membership_id,
            "decisions",
            "plane/data/tenant/application/profile/native/zone/z1",
            Vec::new(),
        )
        .await
        .expect("a second lease");
    watching
        .watch(vec![("l1".to_owned(), 1)])
        .await
        .expect("watching");
    let hint = permguard_host::membership::record::WatchHint {
        key: "l1".to_owned(),
        head: "head-2".to_owned(),
        counter: 2,
    };
    coordinator.tasks.hub.publish(
        TaskType::DecisionsShip,
        &permguard_core::authz::Resource::parse(
            "plane/data/tenant/application/profile/native/zone/z1",
        )
        .expect("a resource"),
        &hint,
    );
    let event = watching.next_event().await.expect("pushed");
    assert_eq!(event.hints, vec![hint]);
    let quiet = watching.next_event().await.expect("a heartbeat");
    assert!(quiet.hints.is_empty());
    // The session belongs to its watch: a message on it is refused over the wire too.
    match watching.send("r-late", b"late".to_vec()).await {
        Err(permguard_host::membership::MembershipError::Remote { code, .. }) => {
            assert_eq!(code, permguard_core::codes::common::INVALID_ARGUMENT);
        }
        other => panic!("refused, not {other:?}"),
    }
    let _ = (&coordinator.listener, &member.listener);
}

/// `req1-iam-community.md` Who the server is: a member proves the Control Plane it follows under
/// the authorities the Authority Plane publishes as the Host holds them at each connection: once
/// they no longer attest it, the next connection of the same client is refused at the handshake,
/// with no restart, and said as the endpoint's.
#[tokio::test]
async fn a_member_refuses_a_coordinator_its_published_authorities_no_longer_attest() {
    let root = scratch("unattested-coordinator");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        capabilities(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        capabilities(),
        Some(&coordinator),
    )
    .await;
    let connector = member.peer_connector();
    connector
        .prove(coordinator.target(None))
        .await
        .expect("attested under the published authorities");

    // The Authority Plane publishes no authority that attests the Control Plane any more.
    trusted
        .authority
        .publish_authorities(3, permguard_core::time::unix_now(), Vec::new());
    let refused = connector
        .prove(coordinator.target(None))
        .await
        .expect_err("no published authority attests the coordinator");
    assert_eq!(
        refused.code,
        codes::host::SESSION_REFUSED,
        "{}",
        refused.reason
    );
    assert!(
        refused.reason.contains("did not prove the Control Plane"),
        "{}",
        refused.reason
    );
    for side in [coordinator, member] {
        side.stop().await;
    }
}

/// WP-2.11 Part 2 step 3: an enrolled member whose attestation then expires cannot establish a
/// task session; its attestation valid again, it can. The member's client takes the
/// attestation on disk at every session and asks no token with one past its dates
/// (`req1-iam-community.md` Run a Plane with its attestation: certificate expired); a revocation
/// is the Authority Plane's, by the authority's CRL at `/token`: no listener holds a list.
#[tokio::test]
async fn an_expired_member_cannot_open_a_task_session() {
    use permguard_host::api::members::{ApproveMember, CreateInvite, SyncMembership};
    use permguard_host::membership::member::Member;
    use permguard_host::membership::record::{Role, TaskType};
    use permguard_host::membership::{Capabilities, MembershipError};

    let root = scratch("expired-member");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: Some(member.host.identity.first_fingerprint().to_owned()),
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let id = member
        .api
        .join_membership(&admin(), join_of(&coordinator, &member, &invited, "join"))
        .await
        .expect("joined")
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    let capabilities = Capabilities::default().declare(TaskType::DecisionsShip, Role::Member);
    let acting = Member {
        space: &member.data,
        store: &member.members,
        mutations: member.mutations.as_ref(),
        identity: &member.host.identity,
        rings: member.keys.rings(),
        capabilities: &capabilities,
        connector: member.connector.as_deref().expect("a peer client"),
        declared_assurance: AssuranceProfile::Production,
        time: &member.host.time,
        streams: None,
        shipping: None,
    };
    let membership_id = coordinator
        .members
        .memberships()
        .into_iter()
        .map(|(id, _)| id)
        .next()
        .expect("one membership");
    let open = || {
        acting.open_task(
            permguard_host::operations::journal::Initiator::System("test".to_owned()),
            &membership_id,
            "decisions",
            "plane/data/tenant/application/profile/native/zone/z1",
            Vec::new(),
        )
    };
    drop(open().await.expect("a lease under a valid certificate"));
    let wait_closed = || async {
        let mut waited = 0;
        while !coordinator.tasks.live.of(&membership_id).is_empty() {
            assert!(waited < 100, "the session was not dropped");
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
    };
    wait_closed().await;

    // The Data Plane's attestation past its dates: no token is asked with it and no connection
    // shows it, its own fault, before any connection; the coordinator holds no session.
    let attestation = &member.data_attestation;
    let held = (
        std::fs::read(&attestation.certificate).expect("the certificate"),
        std::fs::read(&attestation.key).expect("the key"),
    );
    let mut expired = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    expired.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(attestation.identifier.to_string()).expect("a URI"),
    )];
    expired.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let key = rcgen::KeyPair::generate().expect("a key");
    std::fs::write(
        &attestation.certificate,
        expired.self_signed(&key).expect("signed").pem(),
    )
    .expect("written");
    std::fs::write(&attestation.key, key.serialize_pem()).expect("written");
    match open().await {
        Err(MembershipError::Remote { code, reason }) => {
            assert_eq!(code, codes::host::PEER_CLIENT_UNCONFIGURED, "{reason}");
            assert!(reason.contains("expired"), "{reason}");
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a task session was established"),
    }
    assert!(
        coordinator.tasks.live.of(&membership_id).is_empty(),
        "the coordinator holds no session"
    );
    // Material this Host cannot read is its own fault: the same code, before any connection.
    std::fs::write(&attestation.certificate, &held.0).expect("written");
    std::fs::write(&attestation.key, "not a key").expect("written");
    match open().await {
        Err(MembershipError::Remote { code, .. }) => {
            assert_eq!(code, codes::host::PEER_CLIENT_UNCONFIGURED);
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a task session without a usable key"),
    }
    std::fs::write(&attestation.key, &held.1).expect("written");
    drop(open().await.expect("valid again, a lease"));
    wait_closed().await;

    let _ = (&coordinator.listener, &member.listener);
}

/// One decision record of the log, the marker of its stream: what the producer appends.
fn decision_record(seq: u64) -> serde_json::Value {
    serde_json::json!({
        "v": 1,
        "kind": "marker",
        "stream": { "id": "plane", "instance": "drain-f28" },
        "seq": seq,
        "prev": format!("sha256:{}", "0".repeat(64)),
        "at": "2026-10-15T10:00:00Z",
        "pdp": { "version": "0.1.0", "engines": { "cedar": "4.4.0" } },
        "commitments": { "alg": "HMAC-SHA256", "key_version": "v1" },
        "sampling": { "permits": "1.0" }
    })
}

/// Whether `side`'s Host is `degraded: evidence`.
fn evidence_degraded(side: &Side) -> bool {
    side.api
        .status(&admin())
        .expect("the status")
        .degraded
        .iter()
        .any(|degraded| degraded.capability == "evidence")
}

/// Iteration 04, `1-architecture/6` Shipping: with the shipper running, a record appended on a
/// member reaches its coordinator in the round its append wakes, after the linger, never at a
/// later round a retry or a pass runs: no round leaves anything behind; records appended later
/// ride the session kept open.
#[tokio::test]
async fn a_members_append_reaches_its_coordinator_within_the_linger_not_at_a_pass() {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("continuous");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Application,
        "zone-a",
        "ledger-1",
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");
    let rounds = Arc::new(permguard_std::metrics::Registry::new());
    let _shipping = permguard_server::shipping::drive_observed(
        Arc::clone(&member.api),
        Duration::from_millis(50),
        Some(permguard_server::shipping::Observing {
            health: permguard_core::Health::new(),
            metrics: permguard_core::Metrics::new(Arc::clone(&rounds) as _),
            objective: None,
        }),
    )
    .expect("the member ships");
    // The rounds the shipper ran, by outcome: `ok` shipped and left nothing behind.
    let ran = |outcome: &str| -> f64 {
        permguard_core::metrics::Recorder::snapshot(rounds.as_ref())
            .into_iter()
            .filter(|sample| {
                sample.metric.name() == permguard_server::shipping::SHIP_ROUNDS.name()
                    && sample.labels.iter().any(|(_, value)| value == outcome)
            })
            .map(|sample| match sample.reading {
                permguard_core::metrics::Reading::Value(value) => value,
                permguard_core::metrics::Reading::Distribution { .. } => 0.0,
            })
            .sum()
    };
    for (n, through) in [(1_u64, 1_u64), (5, 6), (1, 7)] {
        let shipped_before = ran("ok");
        for seq in through - n + 1..=through {
            producer
                .append(&resource, &decision_record(seq))
                .expect("appended");
        }
        let started = std::time::Instant::now();
        while producer_acked(&producer, &resource, &run) < through {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "record {through} not acknowledged after {:?}",
                started.elapsed()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Delivered by the rounds the appends woke, and no round was left behind for a retry to
        // finish, whatever the machine's load made a round take.
        assert!(
            ran("ok") > shipped_before,
            "records through {through}: shipped by a round an append woke"
        );
        assert_eq!(
            (ran("partial"), ran("deferred")),
            (0.0, 0.0),
            "records through {through}: no round left anything behind"
        );
    }
    assert!(!member.api.shipping_behind().expect("read"));
    assert_eq!(
        member.api.ship_sessions_open(),
        1,
        "one session kept for the stream"
    );
}

/// What a coordinator does once its member's identity rotated (BUG-0442).
#[derive(Clone, Copy)]
enum CoordinatorAfter {
    /// Rotates its own identity, its rings maintained.
    Rotates,
    /// Restarts on its volume, at the address its member reaches.
    Restarts,
}

/// BUG-0442: once a member's identity rotates, the key maintenance binds its rings' sets again
/// under the new identity, and the coordinator's pin, which fixed the old binding, answered every
/// batch `unverifiable`. The member's re-pin, which each shipping round runs first, carries the
/// new binding to the coordinator in place, so the next record ships. The coordinator rotating its
/// own identity is the same in the other direction: its re-pin pass revises the membership for
/// its rings bound again, the member adopts it, and what it appends next is acknowledged.
#[tokio::test]
async fn a_member_keeps_shipping_after_its_rotation_and_then_its_coordinators() {
    ships_across_rotations(CoordinatorAfter::Rotates).await;
}

/// BUG-0442: the member's rotation re-pinned, the coordinator restarting on its volume changes
/// nothing of it: what the member appends next is acknowledged.
#[tokio::test]
async fn a_member_keeps_shipping_after_its_rotation_and_its_coordinators_restart() {
    ships_across_rotations(CoordinatorAfter::Restarts).await;
}

/// A member ships, rotates its identity and ships again, then its coordinator does as `after`
/// says and the member ships a third record.
async fn ships_across_rotations(after: CoordinatorAfter) {
    use permguard_host::api::identity::RotateIdentity;
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch(match after {
        CoordinatorAfter::Rotates => "rotations",
        CoordinatorAfter::Restarts => "rotation-restart",
    });
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Application,
        "zone-a",
        "ledger-1",
    );
    let producer = member.producer.clone().expect("a producer");
    producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens");
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");
    let _shipping =
        permguard_server::shipping::drive(Arc::clone(&member.api), Duration::from_millis(50))
            .expect("the member ships");
    let append = |seq: u64| {
        producer
            .append(&resource, &decision_record(seq))
            .expect("appended");
    };
    // Every run the stream produced, a run fenced at a later membership epoch included, is
    // acknowledged through its last record, and together they hold `through` records.
    let acked = |through: u64| {
        let producer = Arc::clone(&producer);
        let resource = resource.clone();
        async move {
            let started = std::time::Instant::now();
            loop {
                let runs = producer.produced_runs(&resource).expect("the runs");
                let held: u64 = runs.iter().map(|produced| produced.last_seq).sum();
                if held == through
                    && runs.iter().all(|produced| {
                        producer_acked(&producer, &resource, &produced.run) == produced.last_seq
                    })
                {
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(15),
                    "record {through} not acknowledged after {:?}",
                    started.elapsed()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let rotate = |side: &Side, tag: &str| {
        let api = Arc::clone(&side.api);
        let request_id = format!("rotate-{tag}");
        async move {
            api.rotate_identity(
                &admin(),
                RotateIdentity {
                    idempotency: permguard_core::idempotency::Idempotency::keyed(request_id),
                    expected_epoch: 1,
                },
            )
            .await
            .expect("the identity rotates");
        }
    };
    // What the server's key maintenance does after a rotation: each ring's binding is issued
    // again under the identity that signs now.
    let maintain = |side: &Side| {
        for ring in side.keys.rings() {
            permguard_core::KeyManager::maintain(ring.as_ref()).expect("the ring is maintained");
        }
    };

    append(1);
    acked(1).await;
    rotate(&member, "member").await;
    maintain(&member);
    // The member's registering pass enrolls its rotated identity at the Control Plane it follows.
    registered(&member, &coordinator);
    // The round re-pins the set bound again before it ships (BUG-0409): the batch is verified
    // under the binding the coordinator now pins, never answered `unverifiable`.
    append(2);
    acked(2).await;
    assert_eq!(
        member.api.repin_due().await,
        0,
        "the round re-pinned the bound set"
    );
    let _coordinator = match after {
        CoordinatorAfter::Rotates => {
            rotate(&coordinator, "coordinator").await;
            maintain(&coordinator);
            // The coordinator's own re-pin pass revises the membership for its rings bound again.
            let coordinating = permguard_host::membership::service::Coordinating {
                space: coordinator.control.clone(),
                store: Arc::clone(&coordinator.members),
                mutations: Arc::clone(&coordinator.mutations) as _,
                identity: Arc::clone(&coordinator.host.identity),
                keys: Arc::clone(&coordinator.keys),
                capabilities: Capabilities::default()
                    .declare(TaskType::DecisionsShip, Role::Coordinator),
                time: Arc::clone(&coordinator.host.time),
                tasks: Arc::clone(&coordinator.tasks),
            };
            assert_eq!(
                coordinating.revise_coordinated().expect("revised"),
                1,
                "the membership is revised for the coordinator's rings bound again"
            );
            // The member's pass adopts the revision before it ships again.
            member.api.sync_due().await;
            coordinator
        }
        CoordinatorAfter::Restarts => {
            let address = format!("127.0.0.1:{}", coordinator.listener.address().port());
            coordinator.stop().await;
            streaming_side_at(
                &root.join("coordinator"),
                &trusted,
                "coordinator",
                "host.operations",
                Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
                &address,
            )
            .await
        }
    };
    append(3);
    acked(3).await;
    assert_eq!(member.api.repin_due().await, 0, "nothing left to re-pin");
}

/// What `producer` holds acknowledged of `run` on `resource`.
fn producer_acked(
    producer: &DecisionProducer,
    resource: &permguard_core::authz::Resource,
    run: &[u8; 16],
) -> u64 {
    producer
        .truncate_safe(resource, run)
        .expect("safe")
        .unwrap_or(0)
}

/// WP-5.8, F-28: a drain with 1 000 records the coordinator has not acknowledged ships them all
/// while it answers, and is complete; while it does not, the drain is incomplete, the stream is
/// marked `unshipped`, nothing past the acknowledgement is truncated and the Host stays
/// `degraded: evidence`; a restart on the same volume resumes in Load and, the coordinator back,
/// ships every record, clears the mark and reports the stream `shipped` to the coordinator. The
/// coordinator stops answering through the fence an identity reset takes (WP-4.9), which refuses
/// every task session with `unavailable` as an unreachable Host would leave the drain.
#[tokio::test]
async fn a_drain_ships_every_record_or_leaves_a_marked_recoverable_volume() {
    use permguard_core::Drained;
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("drain-f28");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Application,
        "zone-a",
        "ledger-1",
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    let append = |producer: &DecisionProducer, from: u64| {
        for seq in from..from + 1_000 {
            producer
                .append(&resource, &decision_record(seq))
                .expect("appended");
        }
    };
    let budget = || std::time::Instant::now() + Duration::from_secs(60);

    // Before any pass the stream owes nobody it knows of; kept subscriptions make it owed.
    append(&producer, 1);
    assert!(!member.api.shipping_behind().expect("read"));
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");
    assert!(member.api.shipping_behind().expect("read"));

    // A deadline already passed ships nothing and is never complete: no pass judged anything.
    // The stream behind is still marked, and the reason says the pass never ran (BUG-0222).
    let spent = permguard_server::shipping::drain(&member.api, std::time::Instant::now())
        .await
        .expect("drained");
    let Drained::Incomplete(reason) = spent else {
        panic!("a spent deadline is never a complete drain: {spent:?}");
    };
    assert_eq!(
        reason,
        "the drain deadline passed before the shipping pass ran: 1 stream(s) left unshipped \
         behind their required subscriptions; the volume keeps them for a fenced recovery"
    );
    assert!(
        evidence_degraded(&member),
        "the marked stream degrades the Host"
    );

    // The coordinator answers: every record is shipped, and the drain is complete.
    assert_eq!(
        permguard_server::shipping::drain(&member.api, budget())
            .await
            .expect("drained"),
        Drained::Complete
    );
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(1_000)
    );
    assert!(!evidence_degraded(&member));

    // It does not: the drain is incomplete, the stream marked, nothing past 1 000 truncated.
    append(&producer, 1_001);
    coordinator.members.fence().expect("fenced");
    let drained = permguard_server::shipping::drain(
        &member.api,
        std::time::Instant::now() + Duration::from_secs(2),
    )
    .await
    .expect("drained");
    assert!(matches!(drained, Drained::Incomplete(_)), "{drained:?}");
    let marked = permguard_host::composition::Unshipped {
        stream: permguard_decisions::stream::STREAM.to_owned(),
        resource: resource.to_string(),
        tail: 2_000,
        truncate_safe: 1_000,
    };
    assert_eq!(
        member.api.settle_unshipped().expect("settled"),
        vec![marked.clone()]
    );
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(1_000)
    );
    assert!(evidence_degraded(&member));

    // Restarted on the same volume: the mark is the volume's, and the Load pass, the coordinator
    // still silent, leaves it and the degradation.
    drop(producer);
    member.stop().await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    permguard_server::shipping::resume(&member.api, Duration::from_secs(2)).await;
    assert_eq!(
        member.api.settle_unshipped().expect("settled"),
        vec![marked]
    );
    assert!(evidence_degraded(&member));

    // The coordinator back: the next pass ships every record, the mark goes, the Host is no
    // longer degraded, and the coordinator holds the member's report that the stream is shipped.
    coordinator.members.unfence();
    permguard_server::shipping::resume(&member.api, Duration::from_secs(30)).await;
    assert!(member.api.settle_unshipped().expect("settled").is_empty());
    assert!(!evidence_degraded(&member));
    let producer = member.producer.clone().expect("a producer");
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(2_000)
    );
    let reported = coordinator
        .api
        .member(&admin(), &id)
        .expect("read")
        .task_progress
        .into_iter()
        .find(|task| task.task_id == "decisions")
        .and_then(|task| task.member_reported)
        .expect("a report");
    assert_eq!(reported.resources.len(), 1);
    assert_eq!(reported.resources[0].resource, resource.to_string());
    assert_eq!(reported.resources[0].state, "shipped");
    assert_eq!(reported.resources[0].frontier.as_deref(), Some("2000"));

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// A ship task's signed `max_body_bytes` is a ceiling, and a shipment is also one task message in
/// one peer frame: under a task signed at 1 MiB, as the chart and the CLI sign it, records taking
/// more than a frame carries ship whole, in batches a frame carries, and the drain is complete.
/// A batch sealed to the task's own limit would be dropped by the coordinator with its frame,
/// every pass, and the stream would stop behind it.
#[tokio::test]
async fn records_past_one_frame_ship_in_batches_a_frame_carries() {
    use permguard_core::Drained;
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("ship-past-frame");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Application,
        "zone-a",
        "ledger-1",
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    // 1 000 records of about 1.5 KiB each: past the task's 1 MiB, past a 512 KiB frame twice over.
    for seq in 1..=1_000 {
        let mut record = decision_record(seq);
        record["pdp"]["engines"]["padding"] = serde_json::json!("x".repeat(1_400));
        producer.append(&resource, &record).expect("appended");
    }
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");

    let drained = permguard_server::shipping::drain(
        &member.api,
        std::time::Instant::now() + Duration::from_secs(60),
    )
    .await
    .expect("drained");
    assert_eq!(drained, Drained::Complete);
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(1_000)
    );
    assert!(!evidence_degraded(&member));

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-5.8: a Host that ships no stream drains complete at once, whatever its deadline.
#[tokio::test]
async fn a_host_shipping_no_stream_drains_complete() {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("drain-no-stream");
    let trusted = Trusted::new();
    let alone = side(
        &root.join("alone"),
        &trusted,
        "alone",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        None,
    )
    .await;
    assert_eq!(
        permguard_server::shipping::drain(&alone.api, std::time::Instant::now())
            .await
            .expect("drained"),
        permguard_core::Drained::Complete
    );
    alone
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// `member` restarted on its volume, its Data Plane now following the Control Plane of
/// `follows`, as its configuration names it once the Data Plane moves (Moving a Data Plane to
/// another cluster); its space registered again at `still`, whose memberships it holds.
async fn moved(
    member: Side,
    root: &Path,
    trusted: &Arc<Trusted>,
    follows: &Side,
    still: &Side,
) -> Side {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    member.stop().await;
    let member = streaming_side(
        root,
        trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(follows),
    )
    .await;
    registered(&member, still);
    member
}

/// A `control` replace of `member`'s coordinator for `coordinator`'s invitation `invited`.
fn replace_of(
    coordinator: &Side,
    member: &Side,
    invited: &permguard_host::api::members::InviteCreated,
    request_id: &str,
    drain_timeout_seconds: Option<u64>,
    abandon_unshipped: bool,
) -> permguard_host::api::members::ReplaceControl {
    let join = join_of(coordinator, member, invited, request_id);
    permguard_host::api::members::ReplaceControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        reason: "moved to another Control Plane".to_owned(),
        coordinator: join.coordinator,
        invite_id: join.invite_id,
        token: join.token,
        requested: join.requested,
        name: None,
        groups: None,
        drain_timeout_seconds,
        abandon_unshipped,
    }
}

/// An invitation of `coordinator` for the `decisions.ship` task.
async fn decisions_invited(
    coordinator: &Side,
    request_id: &str,
) -> permguard_host::api::members::InviteCreated {
    coordinator
        .api
        .create_invite(
            &admin(),
            permguard_host::api::members::CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited")
}

/// The reasons `side` recorded with its membership revocations.
fn revocation_reasons(side: &Side) -> Vec<String> {
    security_records(side)
        .into_iter()
        .filter(|record| record.action == permguard_host::membership::AUDIT_REVOKED)
        .filter_map(|record| {
            record
                .facts
                .get("reason")
                .map(|reason| format!("{reason:?}"))
        })
        .collect()
}

/// Iteration 05, decision C10: a replace changes nothing while its invitation fails the checks a
/// join makes, or while a stream is still behind its subscriptions at the deadline; the operator
/// abandoning the unshipped records, the coordinator in force is ended, `orphaned` when it does
/// not answer, the records stay in the trail, their count audited, and the new one is joined.
#[tokio::test]
async fn a_control_replace_changes_nothing_until_its_invitation_checks_and_its_streams_drain() {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("control-replace");
    let trusted = Trusted::new();
    let coordinating =
        || Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator);
    let old = streaming_side(
        &root.join("old"),
        &trusted,
        "old",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let new = side(
        &root.join("new"),
        &trusted,
        "new",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&old),
    )
    .await;
    let id = approved_pair(&old, &member).await;
    let membership_id = only_membership(&old);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Application,
        "zone-a",
        "ledger-1",
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    for seq in 1..=10 {
        producer
            .append(&resource, &decision_record(seq))
            .expect("appended");
    }
    // The Data Plane's configuration names the new Control Plane: restarted, it follows `new`.
    drop(producer);
    let member = moved(member, &root.join("member"), &trusted, &new, &old).await;
    let producer = member.producer.clone().expect("a producer");
    let invited = decisions_invited(&new, "invite-new").await;
    let unchanged = |member: &Side| {
        assert_eq!(
            member.api.member(&admin(), &id).expect("read").status,
            "active",
            "the coordinator in force stays"
        );
        assert!(new.members.memberships().is_empty(), "nobody joined");
    };

    // An invitation granting no `control` task is refused before anything ends.
    let mut no_control = replace_of(&new, &member, &invited, "replace-audit", None, false);
    no_control.requested.selector = "host/*".to_owned();
    no_control.requested.tasks = vec![audit_task()];
    let refused = member
        .api
        .replace_control(&admin(), no_control)
        .await
        .expect_err("refused");
    assert_eq!(code(&refused), "invalid_argument", "{refused:?}");
    unchanged(&member);

    // The coordinator in force no longer answers: the stream cannot drain, so nothing ends.
    old.listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
    // The drain waits between its passes on the runtime's timer, here a counted one. Its deadline
    // leaves room for a pass: on Windows a dial to a closed loopback port is refused only after
    // its SYN retries, about two seconds, and a pass that outlives the deadline judges unpaused.
    let paused = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let paused = Arc::clone(&paused);
        member.api.set_pause(Arc::new(move |wait| {
            paused.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(tokio::time::sleep(wait))
        }));
    }
    let started = std::time::Instant::now();
    let refused = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, &invited, "replace-1", Some(5), false),
        )
        .await
        .expect_err("refused");
    assert_eq!(code(&refused), "control_not_drained", "{refused:?}");
    assert!(
        paused.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the drain waited before it judged"
    );
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "the whole deadline was given to the drain"
    );
    assert!(format!("{refused:?}").contains("ledger-1"), "{refused:?}");
    unchanged(&member);

    // Abandoned: the old membership is ended here alone, the records stay, the new one joined.
    let replaced = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, &invited, "replace-2", Some(1), true),
        )
        .await
        .expect("replaced");
    assert_eq!(replaced.ended.len(), 1);
    assert_eq!(replaced.ended[0].membership_id, id);
    assert_eq!(replaced.ended[0].status, "orphaned");
    assert_eq!(
        replaced.ended[0].coordinator,
        old.host.identity.host_id_text()
    );
    assert_eq!(replaced.abandoned.len(), 1);
    assert_eq!(replaced.abandoned[0].tail, 10);
    assert_eq!(replaced.abandoned[0].acknowledged_through, 0);
    assert_eq!(replaced.joined.status, "pending");
    assert_eq!(new.members.memberships().len(), 1, "joined");
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(0),
        "the orphaned membership's subscription still holds every record: none may be truncated"
    );
    let reasons = revocation_reasons(&member);
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("abandoning 10 unshipped record(s) of 1 stream(s)")),
        "{reasons:?}"
    );

    // Asked again, the replace finds the new coordinator in force and ends nothing more.
    let again = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, &invited, "replace-2", Some(1), true),
        )
        .await
        .expect_err("the new coordinator is in force already");
    assert_eq!(
        again.error().map(|error| error.code()),
        Some("membership_conflict"),
        "{again:?}"
    );
    let joined = member
        .members
        .memberships()
        .into_iter()
        .find(|(_, held)| held.request.coordinator.host_id == new.host.identity.host_id())
        .expect("the new membership is held");
    assert_eq!(joined.1.status.as_str(), "pending", "and is not ended");
    for side in [new, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// Iteration 05, decision C10: a replace whose streams drain ships every record before it ends
/// the coordinator in force, which acknowledges the revocation; a release then ends the new one,
/// and nothing recorded is deleted.
#[tokio::test]
async fn a_control_replace_drains_first_and_a_release_leaves_the_trail_whole() {
    use permguard_host::api::members::{ApproveMember, ReleaseControl, SyncMembership};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("control-release");
    let trusted = Trusted::new();
    let coordinating =
        || Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator);
    let old = streaming_side(
        &root.join("old"),
        &trusted,
        "old",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let new = side(
        &root.join("new"),
        &trusted,
        "new",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
        Some(&old),
    )
    .await;
    let id = approved_pair(&old, &member).await;
    let membership_id = only_membership(&old);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Application,
        "zone-a",
        "ledger-1",
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    for seq in 1..=10 {
        producer
            .append(&resource, &decision_record(seq))
            .expect("appended");
    }
    // The Data Plane's configuration names the new Control Plane: restarted, it follows `new`.
    drop(producer);
    let member = moved(member, &root.join("member"), &trusted, &new, &old).await;
    let producer = member.producer.clone().expect("a producer");

    let invited = decisions_invited(&new, "invite-new").await;
    let replaced = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, &invited, "replace", None, false),
        )
        .await
        .expect("replaced");
    assert!(replaced.abandoned.is_empty());
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(10),
        "every record shipped before the revocation"
    );
    assert_eq!(replaced.ended.len(), 1);
    assert_eq!(replaced.ended[0].status, "revoked");
    assert_eq!(
        old.api.member(&admin(), &id).expect("read").status,
        "revoked",
        "the old coordinator acknowledged"
    );

    // The new coordinator approves; the member then releases it.
    let joined = replaced.joined.membership_id.clone();
    let pending = new.api.member(&admin(), &joined).expect("enrolled");
    new.api
        .approve_member(
            &admin(),
            &joined,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &joined,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    let release = ReleaseControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed("release".to_owned()),
        reason: "decommissioned".to_owned(),
    };
    let released = member
        .api
        .release_control(&admin(), release.clone())
        .await
        .expect("released");
    assert_eq!(released.ended.len(), 1);
    assert_eq!(released.ended[0].membership_id, joined);
    assert_eq!(released.ended[0].status, "revoked");
    assert_eq!(
        new.api.member(&admin(), &joined).expect("read").status,
        "revoked"
    );
    // The trail is whole: both memberships still held, both revocations recorded with why.
    assert_eq!(member.members.memberships().len(), 2);
    let reasons = revocation_reasons(&member);
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("moved to another Control Plane"))
            && reasons
                .iter()
                .any(|reason| reason.contains("decommissioned")),
        "{reasons:?}"
    );
    // Nothing left to release.
    let again = member
        .api
        .release_control(
            &admin(),
            ReleaseControl {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "release-again".to_owned(),
                ),
                ..release
            },
        )
        .await
        .expect("released");
    assert!(again.ended.is_empty());
    for side in [old, new, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// The `audit.checkpoints` task: every checkpoint of the Host's own trails, required.
fn audit_task() -> permguard_host::api::members::TaskView {
    permguard_host::api::members::TaskView {
        task_id: "checkpoints".to_owned(),
        task_type: "audit.checkpoints".to_owned(),
        selector: "host/*".to_owned(),
        resource_types: vec!["*".to_owned()],
        ..decisions()
    }
}

/// A member joined to `coordinator` for `audit_task`, approved and synced: the membership id.
async fn exporting_pair(coordinator: &Side, member: &Side) -> String {
    exporting_pair_as(coordinator, member, "audit").await
}

/// [`exporting_pair`], its request ids tagged `tag`: a member joining two coordinators.
async fn exporting_pair_as(coordinator: &Side, member: &Side, tag: &str) -> String {
    use permguard_host::api::members::{ApproveMember, CreateInvite, NarrowView, SyncMembership};

    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed(format!(
                    "invite-{tag}"
                )),
                selector: "host/*".to_owned(),
                tasks: vec![audit_task()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let join = permguard_host::api::members::JoinMembership {
        requested: NarrowView {
            selector: "host/*".to_owned(),
            tasks: vec![audit_task()],
        },
        ..join_of(coordinator, member, &invited, &format!("join-{tag}"))
    };
    let id = member
        .api
        .join_membership(&admin(), join)
        .await
        .expect("joined")
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed(format!(
                    "approve-{tag}"
                )),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed(format!("sync-{tag}")),
            },
        )
        .await
        .expect("synced");
    id
}

/// The checkpoint envelopes `side` holds of `(class, resource)`, in the trail's order.
fn sealed_checkpoints(
    side: &Side,
    class: permguard_host::audit::Class,
    resource: &str,
) -> Vec<Vec<u8>> {
    side.audit
        .checkpoints(class, resource, None)
        .expect("listed")
        .files
        .into_iter()
        .map(|file| file.envelope)
        .collect()
}

/// Whether `side`'s Host is `degraded: audit_egress`.
fn egress_degraded(side: &Side) -> bool {
    side.api
        .status(&admin())
        .expect("the status")
        .degraded
        .iter()
        .any(|degraded| degraded.capability == "audit_egress")
}

/// WP-5.9: a member's checkpoints leave its volume for its coordinator over `audit.checkpoints`,
/// verified and kept there in the trail's order; while they wait past the lag, or the
/// coordinator does not answer, the member is `degraded: audit_egress`, and once acknowledged it
/// is not; below the profile that requires the egress nothing degrades.
#[tokio::test]
async fn a_members_checkpoints_leave_its_volume_for_its_coordinator() {
    use permguard_host::audit::{Class, HOST};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("audit-egress");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
        Some(&coordinator),
    )
    .await;
    exporting_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);

    // The member's security trail holds its joining: checkpointed, not yet acknowledged.
    member.audit.checkpoint_all().expect("checkpointed");
    let sealed = sealed_checkpoints(&member, Class::Security, HOST);
    assert!(!sealed.is_empty());
    assert!(
        member
            .api
            .check_audit_egress(true, Duration::from_secs(3600))
            .expect("checked")
            .is_empty(),
        "within the lag nothing is late"
    );
    assert!(
        !member
            .api
            .check_audit_egress(true, Duration::ZERO)
            .expect("checked")
            .is_empty()
    );
    assert!(egress_degraded(&member));
    assert!(
        member
            .api
            .check_audit_egress(false, Duration::ZERO)
            .expect("checked")
            .is_empty(),
        "below the profile that requires it nothing degrades"
    );
    assert!(!egress_degraded(&member));

    // Retention waits: a required task exports the trail and acknowledged nothing yet.
    use permguard_host::audit::EgressFloor as _;
    let floor = permguard_host::membership::egress::ExportFloor {
        sides: permguard_host::membership::sides::testing::sides(Arc::clone(&member.members)),
    };
    assert_eq!(floor.acknowledged(None, Class::Security, HOST), Some(None));
    let not_exported = permguard_host::membership::egress::ExportFloor {
        sides: permguard_host::membership::sides::testing::sides(Arc::clone(&coordinator.members)),
    };
    assert_eq!(not_exported.acknowledged(None, Class::Security, HOST), None);

    // Exported: kept by the coordinator in the trail's order, and acknowledged.
    assert!(member.api.export_checkpoints_due().await >= sealed.len());
    assert!(
        floor
            .acknowledged(None, Class::Security, HOST)
            .is_some_and(|acked| acked.is_some()),
        "retention may now go up to the acknowledged seal"
    );
    // D-505: a trail a space keeps apart beside another Plane of its kind, of the same resource,
    // is never acknowledged by the export: none of its days goes.
    assert_eq!(
        floor.acknowledged(Some([7; 16]), Class::Security, HOST),
        Some(None)
    );
    assert_eq!(
        not_exported.acknowledged(Some([7; 16]), Class::Security, HOST),
        None,
        "no task exports it: retention as configured"
    );
    let trail = format!("security:{HOST}");
    assert_eq!(
        coordinator
            .members
            .kept_checkpoints(&membership_id, &trail)
            .expect("kept"),
        sealed
    );
    assert!(
        member
            .api
            .check_audit_egress(true, Duration::ZERO)
            .expect("checked")
            .is_empty()
    );
    assert!(!egress_degraded(&member));
    assert_eq!(
        member.api.export_checkpoints_due().await,
        0,
        "nothing pending"
    );
    // The coordinator's own trails: no task exports them, which the profile does not allow.
    coordinator.audit.checkpoint_all().expect("checkpointed");
    assert!(
        coordinator
            .api
            .check_audit_egress(true, Duration::from_secs(3600))
            .expect("checked")
            .iter()
            .any(|late| late.contains("no required audit.checkpoints task exports it"))
    );

    // A checkpoint the coordinator cannot take now waits, and the member says so.
    member
        .api
        .create_invite(
            &admin(),
            permguard_host::api::members::CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "invite-after".to_owned(),
                ),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("an invitation, a security record more");
    member.audit.checkpoint_all().expect("checkpointed");
    coordinator.members.fence().expect("fenced");
    assert_eq!(member.api.export_checkpoints_due().await, 0);
    assert!(
        !member
            .api
            .check_audit_egress(true, Duration::ZERO)
            .expect("checked")
            .is_empty()
    );
    assert!(egress_degraded(&member));
    coordinator.members.unfence();
    assert!(member.api.export_checkpoints_due().await >= 1);
    assert_eq!(
        coordinator
            .members
            .kept_checkpoints(&membership_id, &trail)
            .expect("kept"),
        sealed_checkpoints(&member, Class::Security, HOST)
    );
    assert!(
        member
            .api
            .check_audit_egress(true, Duration::ZERO)
            .expect("checked")
            .is_empty()
    );

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-5.9, after the review: the coordinator keeps only a checkpoint the member's pinned
/// `host.operations` statement verifies, sealed by that member, of the trail the session and the
/// class name, with an anchor of that trail: everything else is refused and nothing kept.
#[tokio::test]
async fn the_coordinator_refuses_a_checkpoint_it_cannot_verify() {
    use permguard_host::audit::{Class, HOST};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::egress::{AuditCheckpoints, Ship};
    use permguard_host::membership::record::{Limits, Role, TaskType};
    use permguard_host::membership::task::{TaskContext, TaskHandler};

    let root = scratch("audit-egress-refused");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
        Some(&coordinator),
    )
    .await;
    let id = exporting_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    member.audit.checkpoint_all().expect("checkpointed");
    let envelope = sealed_checkpoints(&member, Class::Security, HOST)
        .into_iter()
        .next()
        .expect("a checkpoint");
    let statement_of = |ring: &str| {
        let ring = member
            .keys
            .rings()
            .iter()
            .find(|held| permguard_host::keys::ring::of_kind(held.id(), ring))
            .cloned()
            .expect("the ring");
        permguard_host::membership::statement_of(&ring)
            .expect("a statement")
            .encode()
            .expect("encodes")
    };
    let operations = statement_of(permguard_host::keys::ring::HOST_OPERATIONS);
    // The very keys, under a statement of another epoch: not the set the membership pins.
    let unpinned = {
        let mut statement = permguard_host::membership::record::RingStatement::decode(&operations)
            .expect("decodes");
        statement.epoch += 1;
        statement.encode().expect("encodes")
    };
    let handler = AuditCheckpoints {
        store: Arc::clone(&coordinator.members),
        time: Arc::clone(&coordinator.host.time),
    };
    let context = |member_host: [u8; 16]| TaskContext {
        selector: permguard_core::authz::Selector::under(permguard_core::authz::Resource::host()),
        membership_id,
        task_id: "checkpoints".to_owned(),
        task_type: TaskType::AuditCheckpoints,
        version: 1,
        epoch: coordinator.api.member(&admin(), &id).expect("read").epoch,
        resource: HOST.to_owned(),
        member: member_host,
        request_id: "checkpoint".to_owned(),
        limits: Limits {
            max_body_bytes: 1 << 20,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 86_400,
        },
        channel_binding: [0; 32],
    };
    let ship = |class: &str, checkpoint: Vec<u8>, statement: Vec<u8>, anchor: Option<Vec<u8>>| {
        Ship {
            class: class.to_owned(),
            checkpoint,
            statement,
            anchor,
        }
        .encode()
        .expect("encodes")
    };
    let mine = member.host.identity.host_id();
    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let other_anchor = permguard_host::audit::checkpoint::Anchor {
        trail: format!("operations:{HOST}"),
        low_watermark: 1,
        through: "2026-10-15".to_owned(),
        checkpoint: permguard_host::audit::record::genesis(),
    }
    .encode()
    .expect("encodes");
    for (case, member_host, body) in [
        (
            "a signature that does not verify",
            mine,
            ship("security", tampered, operations.clone(), None),
        ),
        (
            "a statement of another ring",
            mine,
            ship(
                "security",
                envelope.clone(),
                statement_of(permguard_host::keys::ring::DATA_ATTEST),
                None,
            ),
        ),
        (
            "the operations keys under a statement that is not the pinned one",
            mine,
            ship("security", envelope.clone(), unpinned.clone(), None),
        ),
        (
            "a checkpoint another Host sealed",
            [7; 16],
            ship("security", envelope.clone(), operations.clone(), None),
        ),
        (
            "a class the checkpoint is not of",
            mine,
            ship("operations", envelope.clone(), operations.clone(), None),
        ),
        (
            "an anchor of another trail",
            mine,
            ship(
                "security",
                envelope.clone(),
                operations.clone(),
                Some(other_anchor.clone()),
            ),
        ),
    ] {
        let refused = handler
            .handle(&context(member_host), &body)
            .expect_err(case);
        assert_eq!(refused.code, codes::common::INVALID_ARGUMENT, "{case}");
    }
    let trail = format!("security:{HOST}");
    assert!(
        coordinator
            .members
            .kept_checkpoints(&membership_id, &trail)
            .expect("kept")
            .is_empty(),
        "nothing kept"
    );
    handler
        .handle(
            &context(mine),
            &ship("security", envelope.clone(), operations, None),
        )
        .expect("the member's own checkpoint, under its pinned statement");
    assert_eq!(
        coordinator
            .members
            .kept_checkpoints(&membership_id, &trail)
            .expect("kept"),
        vec![envelope]
    );

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-5.9: an acknowledgement of a checkpoint the member did not send is no acknowledgement: the
/// member keeps none, and the checkpoint stays late.
#[tokio::test]
async fn a_member_keeps_no_acknowledgement_of_another_checkpoint() {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("audit-egress-liar");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("liar"),
        &trusted,
        "liar",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
        Some(&coordinator),
    )
    .await;
    exporting_pair(&coordinator, &member).await;
    member.audit.checkpoint_all().expect("checkpointed");
    assert_eq!(member.api.export_checkpoints_due().await, 0);
    assert!(
        !member
            .api
            .check_audit_egress(true, Duration::ZERO)
            .expect("checked")
            .is_empty()
    );
    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-5.9: with two required tasks exporting a trail, retention waits for the one that
/// acknowledged nothing.
#[tokio::test]
async fn retention_waits_for_every_required_task_exporting_a_trail() {
    use permguard_host::audit::{Class, EgressFloor as _, HOST};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("audit-egress-two");
    let trusted = Trusted::new();
    let honest = side(
        &root.join("honest"),
        &trusted,
        "honest",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
        None,
    )
    .await;
    let liar = side(
        &root.join("liar"),
        &trusted,
        "liar",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
        Some(&honest),
    )
    .await;
    exporting_pair_as(&honest, &member, "honest").await;
    // Its configuration then names the other Control Plane: restarted, it joins that one too,
    // its space registered again at the first, whose membership it keeps.
    member.stop().await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
        Some(&liar),
    )
    .await;
    registered(&member, &honest);
    exporting_pair_as(&liar, &member, "liar").await;
    member.audit.checkpoint_all().expect("checkpointed");
    member.api.export_checkpoints_due().await;
    let trail = format!("security:{HOST}");
    let membership = only_membership(&honest);
    assert!(
        !honest
            .members
            .kept_checkpoints(&membership, &trail)
            .expect("kept")
            .is_empty(),
        "one coordinator acknowledged"
    );
    let floor = permguard_host::membership::egress::ExportFloor {
        sides: permguard_host::membership::sides::testing::sides(Arc::clone(&member.members)),
    };
    assert_eq!(
        floor.acknowledged(None, Class::Security, HOST),
        Some(None),
        "the other acknowledged nothing: nothing goes"
    );
    for side in [honest, liar, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-7.2a: the member side of `policy.mirror`. A member lists the tasks of its active
/// memberships, the coordinator as their authority, and opens a session on one whose messages the
/// coordinator's handler answers in turn, each under its own request id; the coordinator, which
/// never dials, lists none.
#[tokio::test]
async fn a_member_lists_its_mirror_tasks_and_reads_over_a_session_it_opens() {
    use permguard_host::api::members::{ApproveMember, CreateInvite, SyncMembership, TaskView};
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("mirror-tasks");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        // The ring a `policy.mirror` manifest pins: what the member verifies head statements
        // under.
        permguard_host::keys::ring::testing::CONTROL_ATTEST,
        Capabilities::default()
            .declare(TaskType::PolicyMirror, Role::Coordinator)
            .declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default()
            .declare(TaskType::PolicyMirror, Role::Member)
            .declare(TaskType::DecisionsShip, Role::Member),
        Some(&coordinator),
    )
    .await;
    let mirror_view = TaskView {
        task_id: "mirror".to_owned(),
        task_type: "policy.mirror".to_owned(),
        selector: "plane/control/*".to_owned(),
        resource_types: vec!["ledger".to_owned()],
        ..decisions()
    };
    let shipping = TaskView {
        selector: "plane/control/*".to_owned(),
        ..decisions()
    };
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/control/*".to_owned(),
                // A task of another type beside it: the member side of `policy.mirror` lists
                // only its own.
                tasks: vec![mirror_view.clone(), shipping.clone()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    // The member asks for exactly what it was invited to: the mirror task over the control plane.
    let mut joining = join_of(&coordinator, &member, &invited, "join");
    joining.requested = permguard_host::api::members::NarrowView {
        selector: "plane/control/*".to_owned(),
        tasks: vec![mirror_view.clone(), shipping.clone()],
    };
    let id = member
        .api
        .join_membership(&admin(), joining)
        .await
        .expect("joined")
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");

    let tasks = member.api.mirror_tasks();
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    let task = &tasks[0];
    assert_eq!(task.membership_id, only_membership(&member));
    assert_eq!(task.task_id, "mirror");
    assert_eq!(task.coordinator, coordinator.host.identity.host_id());
    assert_eq!(task.resource, "plane/control");
    assert!(task.required);
    assert!(task.revision >= 1);
    assert_eq!(task.max_body_bytes, 1 << 20);
    assert!(
        coordinator.api.mirror_tasks().is_empty(),
        "the coordinator never dials: it holds no member side of its own membership"
    );

    let mut session = member
        .api
        .open_mirror(task)
        .await
        .expect("the session opens");
    // The coordinator's `control.attest` set the manifest pins, its binding verified under the
    // coordinator's identity the session proved (WP-7.2b): every key one of that ring's.
    let ring = session
        .ring()
        .expect("the membership pins the coordinator's ring");
    assert!(ring.epoch >= 1);
    assert!(!ring.binding.is_empty());
    assert!(!ring.keys.is_empty());
    for key in &ring.keys {
        let jwk: serde_json::Value = serde_json::from_str(key).expect("a JWK");
        assert!(
            jwk["kid"]
                .as_str()
                .is_some_and(|kid| permguard_host::keys::ring::of_kind(
                    kid.split_once(':').map_or(kid, |(name, _)| name),
                    "control.attest"
                )),
            "{jwk}"
        );
    }
    assert_eq!(
        session.call(b"first".to_vec()).await.expect("answered"),
        b"echo:first".to_vec()
    );
    assert_eq!(
        session.call(b"second".to_vec()).await.expect("answered"),
        b"echo:second".to_vec(),
        "each message its own request id: never answered from the replay window as the first"
    );
    // The task's progress on the session (WP-7.2d): the coordinator keeps the member's report.
    session
        .report(vec![permguard_host::membership::record::ProgressResource {
            resource: "plane/control/tenant/application/profile/native/zone/zone/ledger/ledger"
                .to_owned(),
            state: "verified".to_owned(),
            frontier: Some("3".to_owned()),
            checkpoint_digest: None,
            verified_at: Some(1_700_000_000),
            reason: None,
        }])
        .await
        .expect("the coordinator keeps the report");
    let reported = coordinator
        .api
        .member(&admin(), &id)
        .expect("read")
        .task_progress
        .into_iter()
        .find(|task| task.task_id == "mirror")
        .and_then(|task| task.member_reported)
        .expect("a report");
    assert_eq!(reported.resources.len(), 1);
    assert_eq!(
        reported.resources[0].resource,
        "plane/control/tenant/application/profile/native/zone/zone/ledger/ledger"
    );
    assert_eq!(reported.resources[0].state, "verified");
    assert_eq!(reported.resources[0].frontier.as_deref(), Some("3"));
    assert_eq!(
        reported.manifest_epoch, task.revision,
        "the session's epoch"
    );
    assert!(
        !reported.reported_at.starts_with("1970"),
        "dated by the member's clock: {}",
        reported.reported_at
    );
    // And a watch over the task (WP-7.2c): the coordinator takes it on a session of its own.
    let mut watch = member
        .api
        .watch_mirror(task, vec![("zone/ledger/main".to_owned(), 0)])
        .await
        .expect("the watch opens");

    // BUG-0222: the coordinator's drain ends the open watch rather than waiting for it, and
    // completes in moments; the member is told, and opens it again later.
    let started = std::time::Instant::now();
    let (_, complete) = coordinator
        .listener
        .finish(tokio::time::Instant::now() + std::time::Duration::from_secs(20))
        .await
        .expect("the listener drains");
    assert!(complete, "the drain completed: nothing was cut");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the drain did not wait for the watch: {:?}",
        started.elapsed()
    );
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Err(refusal) = watch.next().await {
                return refusal;
            }
        }
    })
    .await
    .expect("the watch ends with the drain");
    assert_eq!(ended.code, "unavailable", "{}", ended.reason);
}

/// `1-architecture/3`, A member with no listener: a Host embedded in an application binds
/// nothing, and is a member all the same. Composed by the headless runtime with `admin.tls` as
/// the client identity it dials out with and no `admin.addr`, it joins the coordinator its
/// invitation names over mutual TLS 1.3, pending until the coordinator approves; the same
/// composition without that identity refuses the start, by name.
// The invitation is a file only its owner reads, which is said in Unix permissions.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_host_with_no_listener_joins_the_coordinator_it_dials_out_to() {
    use std::os::unix::fs::PermissionsExt as _;

    use permguard_core::{BoxFuture, BuildSettings, ProductIdentity, ServerContext};
    use permguard_host::api::host_input::InvitationHandoff;
    use permguard_host::api::members::CreateInvite;
    use permguard_host::composition::Declaration;
    use permguard_host::membership::record::{Role, TaskType};
    use permguard_runtime::Composition;
    use permguard_server::plane::factories::{
        data_signing_keys_for, key_manager_for, secret_store_for,
    };

    /// A service of the application's own: it hands the test the Host API the composition built
    /// in process, which no listener serves.
    struct Probe(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<Arc<HostApi>>>>>);

    impl permguard_core::Service for Probe {
        fn name(&self) -> &'static str {
            "probe"
        }

        fn start<'a>(
            &'a self,
            context: &'a ServerContext<'a>,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            Box::pin(async move {
                if let Some(report) = self.0.lock().ok().and_then(|mut held| held.take()) {
                    let _ = report.send(context.host_handles::<HostApi>());
                }
                Ok(())
            })
        }
    }

    let root = scratch("embedded-member");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::Capabilities::default()
            .declare(TaskType::DecisionsShip, Role::Coordinator),
        None,
    )
    .await;
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let invitation = root.join("invitation.json");
    std::fs::write(
        &invitation,
        serde_json::to_vec(&InvitationHandoff {
            version: 1,
            coordinator: permguard_host::api::members::CoordinatorView { authority: None },
            invite_id: invited.invite_id.clone(),
            token: invited.token.clone(),
            requested: permguard_host::api::members::NarrowView {
                selector: "plane/data/*".to_owned(),
                tasks: vec![decisions()],
            },
            expires: invited.expires.clone(),
        })
        .expect("JSON"),
    )
    .expect("the invitation file");
    std::fs::set_permissions(&invitation, std::fs::Permissions::from_mode(0o400))
        .expect("owner-only");

    // The embedded Host: a volume of its own, its attestations, and no listener anywhere.
    let anchor = root.join("anchor.pem");
    std::fs::write(&anchor, trusted.ca.pem()).expect("the platform anchor");
    let configuration = |extra: &str| {
        let file = root.join(format!("embedded-{}.yml", extra.len()));
        std::fs::write(
            &file,
            format!(
                "assurance:\n  profile: development\nworking_dir: {}\nhost:\n  addr: \"off\"\n  \
                 join:\n    invitation_file: {}\n\
                 attestation:\n  cert: {}\n  key: {}\n\
                 platform:\n  url: https://localhost:1\n  \
                 identifier: permguard://localhost/global/local/platform-plane\n  anchor: {}\n{extra}",
                root.join(format!("embedded-volume-{}", extra.len()))
                    .display(),
                invitation.display(),
                root.join(format!("embedded-host-{}.pem", extra.len())).display(),
                root.join(format!("embedded-host-{}.key", extra.len())).display(),
                anchor.display(),
            ),
        )
        .expect("the configuration file");
        file
    };
    // Every space starts with its attestation: the Data Plane's, stated as the Data Plane's
    // settings, and the Host's, written once its identity is open.
    permguard_host::attestation::testing::write_attestation(
        &root.join("embedded-data-plane.pem"),
        &root.join("embedded-data-plane.key"),
        "permguard://localhost/global/local/data-plane/local",
    )
    .expect("the Data Plane's attestation");
    // The Data Plane's attestation, and the Control Plane it follows when `follows`.
    let attested = |follows: bool| {
        let keys = permguard_core::planes::settings::DATA_ATTESTATION;
        let mut settings = vec![
            (
                keys.cert.to_owned(),
                root.join("embedded-data-plane.pem").display().to_string(),
            ),
            (
                keys.key.to_owned(),
                root.join("embedded-data-plane.key").display().to_string(),
            ),
        ];
        if follows {
            settings.extend([
                (
                    permguard_core::planes::settings::SETTING_DATA_CONTROL_URL.to_owned(),
                    coordinator.peer_url(),
                ),
                (
                    permguard_core::planes::settings::SETTING_DATA_CONTROL_IDENTIFIER.to_owned(),
                    coordinator.control.identifier().to_string(),
                ),
            ]);
        }
        settings
    };
    let composed = |probe, stop: Option<tokio::sync::oneshot::Receiver<()>>| {
        let stop = std::sync::Mutex::new(stop);
        Composition::new(
            ProductIdentity::new("an-application", "An Application", "", "", ""),
            BuildSettings::new("9.9.9", "2026", "Test Holder"),
            // The runtime's own host: it starts the services below and binds nothing.
            Box::new(permguard_runtime::host::DefaultServerHost::new()),
            Box::new(permguard_std::storage::MemoryStorage::new()),
            Box::new(permguard_std::audit::RecordingAuditSink::new()),
        )
        .with_host_attestation_provisioner(|config, host_id| {
            permguard_host::attestation::testing::provision_host(config, host_id)
                .map_err(anyhow::Error::msg)
        })
        .with_declared_settings(permguard_core::planes::settings::DATA_ATTESTATION.settings())
        .with_declared_settings(vec![
            permguard_core::planes::settings::SETTING_DATA_CONTROL_URL,
            permguard_core::planes::settings::SETTING_DATA_CONTROL_IDENTIFIER,
        ])
        .with_secrets_factory(secret_store_for)
        .with_keys_factory(key_manager_for)
        .with_data_signing_keys_factory(data_signing_keys_for)
        // The Data Plane's part in a membership: it ships its decisions as a member.
        .with_plane_declaration(|_| {
            Some((
                "data",
                true,
                Declaration::new("data").handles_task(TaskType::DecisionsShip, 1),
            ))
        })
        .with_peer_connector({
            let trusted = Arc::clone(&trusted);
            move |_, context| Ok(embedded_connector(&trusted, context))
        })
        // The Control Plane its Data Plane follows, where it registers before any session.
        .with_service(Box::new(Registers {
            trusted: Arc::clone(&trusted),
            identifier: coordinator.control.identifier().clone(),
            url: coordinator.peer_url(),
        }))
        // The Platform Plane's document, read as every Host reads it: it does not answer here.
        .with_authority_refresh(|trust, source, observing| {
            use permguard_server::authority_refresh;
            let anchor = permguard_host::authz::server::PlatformAnchor::read(&source.anchor)
                .map_err(anyhow::Error::msg)?;
            let refreshing = authority_refresh::drive(
                trust,
                authority_refresh::Source {
                    platform: source.platform,
                    url: source.url,
                    anchor: Arc::new(anchor),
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
        // The rings' upkeep, which gives each its first key, as an embedded Host composes it.
        .with_service(Box::new(permguard_std::keys::KeyService::new()))
        .with_service(Box::new(Probe(std::sync::Mutex::new(probe))))
        .with_shutdown_signal(move || {
            match stop.lock().ok().and_then(|mut held| held.take()) {
                Some(stop) => Box::pin(async move {
                    let _ = stop.await;
                }) as BoxFuture<'static, ()>,
                None => Box::pin(std::future::ready(())),
            }
        })
    };

    // With no Control Plane followed the member side is not composed, and the join refuses the
    // start.
    let file = configuration("");
    let alone = composed(None, None);
    let config = alone
        .config_from(Some(&file), attested(false))
        .expect("the configuration")
        .embedded();
    let refused = alone
        .serve(&config, &file, &mut Vec::new())
        .await
        .expect_err("a join with no Control Plane to join");
    assert!(
        format!("{refused:#}").contains("`dataPlane.control.url`"),
        "{refused:#}"
    );

    // Following it, and still with no listener, the Host registers its Data Plane there, dials
    // out with its token and joins.
    let file = configuration(
        // Its rings are on, as on any Host that is a member: a membership pins `data.attest`; it
        // registers again every second until its Control Plane holds it.
        "operations:\n  keys:\n    enabled: true\n    publish_ahead: 1h\n    rotate_every: 30d\n    \
         retain: 365d\naudit:\n  ship_interval: 1s\n",
    );
    let (probe, probed) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let member = composed(Some(probe), Some(stopped));
    let config = member
        .config_from(Some(&file), attested(true))
        .expect("the configuration")
        .embedded();
    assert!(config.admin_addr().is_none(), "no listener is configured");

    let application = async {
        let api = probed
            .await
            .ok()
            .flatten()
            .expect("the membership side is composed with no listener");
        let mut joined = false;
        for _ in 0..400 {
            if api.holds_a_membership_as_member() {
                joined = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = stop.send(());
        joined
    };
    let mut out = Vec::new();
    let (served, joined) = tokio::join!(member.serve(&config, &file, &mut out), application);
    served.expect("the embedded Host started and ended");
    assert!(joined, "the embedded Host joined no coordinator");

    let pending = coordinator
        .api
        .members(&admin(), Some("pending"))
        .expect("listed")
        .members;
    assert_eq!(pending.len(), 1, "the coordinator holds the join");
    assert_eq!(
        pending[0].status, "pending",
        "the approval is the coordinator's"
    );
}

/// The attestations of the Host composed under `context` and of its one Data Plane, as the
/// composition read them.
fn embedded_attestations(
    context: &permguard_core::ServerContext<'_>,
) -> (Attestation, Attestation) {
    use permguard_host::attestation::{KeyAt, Source, SpaceAttestations};

    let held = context
        .extension::<SpaceAttestations>()
        .expect("the spaces' attestations");
    let of = |space: bool| {
        let attestation = held
            .0
            .iter()
            .find(|attestation| attestation.space.is_some() == space)
            .expect("an attestation");
        let Source::Files {
            certificate,
            key: KeyAt::File(key),
        } = &attestation.source
        else {
            panic!("an attestation of files");
        };
        Attestation {
            identifier: attestation.identifier.clone(),
            certificate: certificate.clone(),
            key: key.clone(),
        }
    };
    (of(false), of(true))
}

/// How an embedded Host composed under `context` reaches `coordinator`: its sessions carry the
/// tokens the test Authority Plane issues its attestations, which a Host obtains at the
/// Authority Plane its platform record names, none answering in these tests.
fn embedded_connector(
    trusted: &Arc<Trusted>,
    context: &permguard_core::ServerContext<'_>,
) -> Arc<dyn permguard_host::membership::member::Connector> {
    let (host, data) = embedded_attestations(context);
    Arc::new(trusted.connector(&host, &data))
}

/// Publishes, once the embedded Host is composed, the Control Plane of `coordinator` as the one
/// its Data Plane follows, its calls carrying the tokens the test Authority Plane issues: the
/// Host registers the Data Plane's keys there before any session, as its own `Following` does
/// with the tokens it obtains.
struct Registers {
    trusted: Arc<Trusted>,
    identifier: permguard_core::identifier::Identifier,
    url: String,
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
            use permguard_host::membership::registration::host::Followed;

            let (host, data) = embedded_attestations(context);
            let space = context
                .extension::<permguard_host::attestation::SpaceAttestations>()
                .and_then(|held| held.of(&data.identifier).and_then(|held| held.space))
                .expect("the Data Plane's space");
            let trusted = Arc::clone(&self.trusted);
            let coordinator = permguard_client::registration::PeerCoordinator::new(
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

#[cfg(unix)]
#[allow(dead_code)]
#[path = "../../permguard-data-plane/tests/support/examples.rs"]
mod examples;

/// The whole of it, in one process and over one wire: an application embeds the Data Plane with
/// no listener, joins a served coordinator from an invitation, is approved, receives the zone keys
/// its coordinator mints per tenant over `zone.secrets` (D-617), decides the repository's example,
/// records each decision on its Host's stream, and ships them to the
/// coordinator over the `decisions.ship` task of its membership when it stops. Nothing is owed
/// once it has stopped, and the stop is complete.
// The invitation is a file only its owner reads, which is said in Unix permissions.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_data_plane_decides_and_ships_its_decisions_to_the_coordinator_it_joined() {
    use std::os::unix::fs::PermissionsExt as _;

    use permguard_core::{BoxFuture, BuildSettings, ProductIdentity, ServerContext};
    use permguard_embedded::Embedded;
    use permguard_host::api::host_input::InvitationHandoff;
    use permguard_host::api::members::{ApproveMember, CreateInvite};
    use permguard_host::membership::record::{Role, TaskType};

    const ZONE_ID: &str = "01a1a166-5743-7014-b7bf-197ed0437363";
    const LEDGER_ID: &str = "01a1a166-5747-7d8c-a96a-6e17f5281a37";

    /// A service of the application's own: it hands the test the Host API composed in process.
    struct Probe(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<Arc<HostApi>>>>>);

    impl permguard_core::Service for Probe {
        fn name(&self) -> &'static str {
            "probe"
        }

        fn start<'a>(
            &'a self,
            context: &'a ServerContext<'a>,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            Box::pin(async move {
                if let Some(report) = self.0.lock().ok().and_then(|mut held| held.take()) {
                    let _ = report.send(context.host_handles::<HostApi>());
                }
                Ok(())
            })
        }
    }

    let root = scratch("embedded-ships");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::Capabilities::default()
            .declare(TaskType::DecisionsShip, Role::Coordinator)
            .declare(TaskType::ZoneSecrets, Role::Coordinator),
        None,
    )
    .await;
    // The zone keys the member records with: its zone's shared pseudonym key and its ledger's
    // input-tag key, delivered by its coordinator under the root of the zone's tenant, never a
    // root of its own (D-617).
    let zone_keys =
        |task_id: &str, selector: String, purpose: &str| permguard_host::api::members::TaskView {
            task_id: task_id.to_owned(),
            task_type: "zone.secrets".to_owned(),
            selector,
            resource_types: vec![purpose.to_owned()],
            ..decisions()
        };
    let zone = format!("plane/data/tenant/application/profile/native/zone/{ZONE_ID}");
    let tasks = vec![
        decisions(),
        zone_keys(
            "zone-pseudonyms",
            format!("{zone}/*"),
            permguard_core::domains::kdf::AUDIT_PSEUDONYM,
        ),
        zone_keys(
            "ledger-tags",
            format!("{zone}/ledger/{LEDGER_ID}"),
            permguard_core::domains::kdf::DECISION_COMMITMENT,
        ),
    ];
    let invited = coordinator
        .api
        .create_invite(
            &admin(),
            CreateInvite {
                idempotency: permguard_core::idempotency::Idempotency::keyed("invite".to_owned()),
                selector: "plane/data/*".to_owned(),
                tasks: tasks.clone(),
                expires: None,
                expected_fingerprint: None,
                min_assurance: None,
                max_uses: 1,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("invited");
    let invitation = root.join("invitation.json");
    std::fs::write(
        &invitation,
        serde_json::to_vec(&InvitationHandoff {
            version: 1,
            coordinator: permguard_host::api::members::CoordinatorView { authority: None },
            invite_id: invited.invite_id.clone(),
            token: invited.token.clone(),
            requested: permguard_host::api::members::NarrowView {
                selector: "plane/data/*".to_owned(),
                tasks,
            },
            expires: invited.expires.clone(),
        })
        .expect("JSON"),
    )
    .expect("the invitation file");
    std::fs::set_permissions(&invitation, std::fs::Permissions::from_mode(0o400))
        .expect("owner-only");

    // The application's Host: its volume, its attestations, its rings, a decision log, one public
    // grant, the Control Plane its Data Plane follows, and no listener anywhere.
    let volume = root.join("embedded-volume");
    let secrets = volume.join("operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secrets directory");
    std::fs::write(secrets.join("audit-pseudonym"), "6b".repeat(32)).expect("the key");
    // The Platform Plane's document, read before and kept on the volume: the Host works on it
    // while the Platform Plane does not answer.
    permguard_host::platform::testing::record("https://localhost:8443")
        .and_then(|record| permguard_host::platform::testing::keep(&volume, &record))
        .expect("the platform record");
    let anchor = root.join("anchor.pem");
    std::fs::write(&anchor, trusted.ca.pem()).expect("the platform anchor");
    let file = root.join("embedded.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {volume}\nhost:\n  addr: \"off\"\n  \
             join:\n    invitation_file: {invitation}\n  authz:\n    \
             public:\n      - operations: [decision.evaluate]\n        selector: \
             \"plane/data/tenant/application/profile/native/zone/{ZONE_ID}/ledger/{LEDGER_ID}\"\n\
             audit:\n  ship_interval: 1s\noperations:\n  keys:\n    enabled: true\n    \
             publish_ahead: 1h\n    rotate_every: 30d\n    retain: 365d\n  secrets:\n    \
             provider: directory\n  audit:\n    \
             pseudonym:\n      enabled: true\n      key_ref: audit-pseudonym\n      \
             key_version: \"v1\"\nattestation:\n  cert: {host_cert}\n  key: {host_key}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://localhost/global/local/platform-plane\n  anchor: {anchor}\n\
             dataPlane:\n  attestation:\n    cert: {plane_cert}\n    key: {plane_key}\n  \
             control:\n    url: \"{control_url}\"\n    identifier: \"{control}\"\n  \
             decisions:\n    log:\n      enabled: \"true\"\n",
            host_cert = root.join("embedded-host.pem").display(),
            host_key = root.join("embedded-host.key").display(),
            plane_cert = root.join("embedded-data-plane.pem").display(),
            plane_key = root.join("embedded-data-plane.key").display(),
            volume = volume.display(),
            invitation = invitation.display(),
            anchor = anchor.display(),
            control_url = coordinator.peer_url(),
            control = coordinator.control.identifier(),
        ),
    )
    .expect("the configuration file");

    let (probe, probed) = tokio::sync::oneshot::channel();
    let (embedded, started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");
    // Every space starts with its attestation: the Data Plane's here, the Host's once its
    // identity is open.
    permguard_host::attestation::testing::write_attestation(
        &root.join("embedded-data-plane.pem"),
        &root.join("embedded-data-plane.key"),
        "permguard://localhost/global/local/data-plane/local",
    )
    .expect("the Data Plane's attestation");
    let embedded = embedded
        .with_membership()
        .with_authority_refresh()
        .compose(|composition| {
            composition
                .with_service(Box::new(Probe(std::sync::Mutex::new(Some(probe)))))
                // The tokens of the test Authority Plane in place of those the Host obtains at
                // the Authority Plane its platform record names, none answering here.
                .with_peer_connector({
                    let trusted = Arc::clone(&trusted);
                    move |_, context| Ok(embedded_connector(&trusted, context))
                })
                .with_service(Box::new(Registers {
                    trusted: Arc::clone(&trusted),
                    identifier: coordinator.control.identifier().clone(),
                    url: coordinator.peer_url(),
                }))
                .with_host_attestation_provisioner(|config, host_id| {
                    permguard_host::attestation::testing::provision_host(config, host_id)
                        .map_err(anyhow::Error::msg)
                })
        });
    let config = embedded.config(&file).expect("the server's configuration");
    assert!(config.admin_addr().is_none(), "no listener is configured");
    // The mirrors live in the Data Plane's space: recorded before the Host's first start.
    let (_, mirrors) = permguard_host::spaces::testing::registered(
        config.working_dir(),
        "permguard://localhost/global/local/data-plane/local",
    )
    .expect("the Data Plane's space");
    examples::provision_as(&mirrors, "basics", ZONE_ID, LEDGER_ID);

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let application = async {
        let api = probed
            .await
            .ok()
            .flatten()
            .expect("the membership side is composed with no listener");
        let handle = started.handle().await.expect("the Plane started");

        // Joined by itself, pending until the coordinator approves; then active by itself.
        let mut pending = Vec::new();
        for _ in 0..400 {
            pending = coordinator
                .api
                .members(&admin(), Some("pending"))
                .expect("listed")
                .members;
            if !pending.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let joined = pending.first().expect("the coordinator holds the join");
        coordinator
            .api
            .approve_member(
                &admin(),
                &joined.membership_id,
                ApproveMember {
                    idempotency: permguard_core::idempotency::Idempotency::keyed(
                        "approve".to_owned(),
                    ),
                    expected_revision: joined.revision,
                    narrow: None,
                    lease_policy: None,
                    assurance: None,
                    groups: None,
                    name: None,
                },
            )
            .await
            .expect("approved");

        // The member reads its approval over a session it opens: the pass its join runs every
        // fifteen seconds, asked for here at once. What it decided is then owed its coordinator:
        // a required subscription holds the stream until it is acknowledged.
        let mut active = false;
        for _ in 0..200 {
            if api
                .sync_joined(&joined.membership_id)
                .await
                .is_ok_and(|view| view.status == "active")
            {
                active = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(active, "the member never read its approval");
        // A member now: the example decided as its cases say, each decision recorded on the
        // Host's stream before it is answered, once the zone keys its coordinator delivers are
        // held: received at the member's zone pass, which runs at start and every minute.
        let mut decided = 0;
        for (name, case) in examples::cases("basics") {
            let Some(wanted) = case.expect.decision.as_deref() else {
                continue;
            };
            let mut answered = None;
            for _ in 0..300 {
                let asked = handle
                    .evaluate(
                        &permguard_core::authz::Actor::Anonymous,
                        examples::request(&name, &case),
                        None,
                    )
                    .await;
                let waiting = asked
                    .as_ref()
                    .is_err_and(|refused| format!("{refused:?}").contains("key is not held"));
                answered = Some(asked);
                if !waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let answer = answered
                .expect("asked")
                .unwrap_or_else(|refused| panic!("{name}/{}: refused: {refused:?}", case.name));
            assert_eq!(answer.decision, wanted == "permit", "{name}/{}", case.name);
            decided += 1;
        }
        assert!(decided > 0, "the example claims decisions");

        let mut owed = false;
        for _ in 0..200 {
            if api.shipping_behind().unwrap_or(false) {
                owed = true;
                break;
            }
            let _ = api.register_subscriptions();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = stop.send(());
        (api, owed)
    };

    let (served, (api, owed)) = tokio::join!(
        embedded.serve(&config, &file, async {
            let _ = stopped.await;
        }),
        application
    );
    assert!(owed, "the decisions were never owed the coordinator");
    served.expect("the Host stopped with nothing owed: the drain shipped every decision");
    assert!(
        !api.shipping_behind().expect("read"),
        "decisions are still owed the coordinator after the stop"
    );
}
