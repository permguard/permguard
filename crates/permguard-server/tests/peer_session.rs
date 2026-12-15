// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Peer Host sessions between two in-process Hosts over loopback mutual TLS (WP-2.3): the
//! PeerChannel each Host listener serves, the initiator's one-connection channel, and the H-11
//! cases, a connection changed between phases and a relayed channel, refused.

#![allow(clippy::expect_used)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{
    ClientAuth, Disclosure, Health, PeerSessionsReport, PinnedPeer, TlsSettings, codes,
};
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{Assurance, Composition, Effective, HostApi};
use permguard_host::authz::Authorization;
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::session::peers::Peers;
use permguard_host::session::record::Operation;
use permguard_host::session::{Context, Frame, Initiator, Request};
use permguard_host::storage::volume::Volume;
use permguard_host::time::TimeGuard;
use permguard_server::host_api::peer::{Connection, PeerError, initiate};
use permguard_transport::{Surface, load_certificates, load_key};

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

/// A certificate authority both Hosts' listeners trust for their clients, and the certificates it
/// signed.
struct Pki {
    directory: PathBuf,
    authority: rcgen::Certificate,
    authority_key: rcgen::KeyPair,
    authority_params: rcgen::CertificateParams,
}

impl Pki {
    fn new(directory: &Path) -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority_key = rcgen::KeyPair::generate().expect("a key");
        let authority = params.self_signed(&authority_key).expect("self-signed");
        Self {
            directory: directory.to_path_buf(),
            authority,
            authority_key,
            authority_params: params,
        }
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.directory.join(name);
        std::fs::File::create(&path)
            .and_then(|mut file| file.write_all(contents.as_bytes()))
            .expect("written");
        path
    }

    fn authority(&self) -> PathBuf {
        self.write("ca.pem", &self.authority.pem())
    }

    fn issue(&self, stem: &str, name: &str) -> (PathBuf, PathBuf) {
        let params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("parameters");
        let key = rcgen::KeyPair::generate().expect("a key");
        let issuer = rcgen::Issuer::from_params(&self.authority_params, &self.authority_key);
        let certificate = params.signed_by(&key, &issuer).expect("signed");
        (
            self.write(&format!("{stem}.pem"), &certificate.pem()),
            self.write(&format!("{stem}.key"), &key.serialize_pem()),
        )
    }

    /// `stem`'s certificate for `name` under `serial`, written over any earlier one; already
    /// expired when `expired` (WP-2.11).
    fn issue_serial(&self, stem: &str, name: &str, serial: u64, expired: bool) {
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("parameters");
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let key = rcgen::KeyPair::generate().expect("a key");
        let issuer = rcgen::Issuer::from_params(&self.authority_params, &self.authority_key);
        let certificate = params.signed_by(&key, &issuer).expect("signed");
        self.write(&format!("{stem}.pem"), &certificate.pem());
        self.write(&format!("{stem}.key"), &key.serialize_pem());
    }

    /// A client configuration presenting `stem`'s certificate.
    fn client(&self, stem: &str) -> rustls::ClientConfig {
        let (certificate, key) = self.issue(stem, stem);
        let mut roots = rustls::RootCertStore::empty();
        for root in load_certificates(&self.authority()).expect("the authority") {
            roots.add(root).expect("a root");
        }
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                load_certificates(&certificate).expect("the certificate"),
                load_key(&key).expect("the key"),
            )
            .expect("a client configuration")
    }
}

/// One Host: its volume, identity and time, and the listener serving its Host API.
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

fn pin(identity: &Identity) -> PinnedPeer {
    format!(
        "{} {}",
        identity.host_id_text(),
        identity.first_fingerprint()
    )
    .parse()
    .expect("a pin")
}

impl Host {
    /// This Host's session context, pinning `peers`.
    fn context(&self, peers: &[&Identity]) -> Context {
        let pins: Vec<PinnedPeer> = peers.iter().map(|identity| pin(identity)).collect();
        Context {
            identity: Arc::clone(&self.identity),
            peers: Arc::new(Peers::new(
                Arc::new(
                    permguard_host::session::peers::files::FileSeen::open(&self.volume)
                        .expect("the peers"),
                ),
                &pins,
            )),
            time: Arc::clone(&self.time),
            declared_assurance: AssuranceProfile::Development,
            audit: None,
            metrics: permguard_core::Metrics::none(),
            service: None,
        }
    }

    /// Serves this Host's API on a loopback mutual-TLS listener, peer sessions as `report` says.
    async fn listen(&self, pki: &Pki, peers: &[&Identity], report: PeerSessionsReport) -> Surface {
        let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
            &self.volume,
            permguard_core::time::unix_now(),
        )
        .expect("the replay");
        let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
        let api = Arc::new(HostApi::new(Composition {
            authorization: Arc::new(Authorization::closed()),
            replay,
            keys: Arc::new(permguard_host::keys::registry::Registry::default()),
            health: Health::new(),
            assurance: Assurance::of(
                &permguard_core::assurance::Assurance::new(AssuranceProfile::Development, [])
                    .report(&[]),
            ),
            effective: Effective {
                revision: 0,
                settings: Vec::new(),
                public_grants: Vec::new(),
            },
            trail: "test".to_owned(),
            mutations: None,
            identity: Some(Arc::clone(&self.identity)),
            time: Arc::clone(&self.time),
            peer_sessions: PeerSessions {
                report,
                context: Some(self.context(peers)),
            },
            listeners: Vec::new(),
            audit: None,
            memberships: Vec::new(),
        }));
        pki.issue_serial("server", "localhost", SERVER_SERIAL, false);
        let settings = TlsSettings::new(
            pki.directory.join("server.pem"),
            pki.directory.join("server.key"),
        )
        .with_client_auth(ClientAuth::Attestation);
        Surface::listener(
            "host-api",
            "127.0.0.1:0",
            permguard_server::host_api::peer_routes(api, Disclosure::Full),
        )
        .tls(Some(&settings))
        .streaming([permguard_server::host_api::peer::channel_path()])
        .start()
        .await
        .expect("the listener binds")
    }
}

/// The serial of every test listener's own certificate, so a list can name it.
const SERVER_SERIAL: u64 = 7001;

const SERVED: PeerSessionsReport = PeerSessionsReport {
    served: true,
    reason: None,
};

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").expect("a name")
}

fn request(peer: &Identity) -> Request {
    Request {
        peer: peer.host_id(),
        operation: Operation::Task,
        // A task session names its one membership and task (WP-4.3).
        membership_id: Some("m-1".to_owned()),
        task: Some("decisions".to_owned()),
        request_digest: None,
        pin: None,
    }
}

async fn open(address: SocketAddr, pki: &Pki, stem: &str) -> Connection {
    Connection::open(address, localhost(), &pki.client(stem))
        .await
        .expect("the channel opens")
}

/// The frames the responder answers to `frames`, until it has answered them all.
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

#[tokio::test]
async fn two_hosts_establish_a_session_over_loopback_mutual_tls_both_ways() {
    let root = scratch("both-ways");
    let pki = Pki::new(&root);
    let a = host(&root.join("a"));
    let b = host(&root.join("b"));
    let a_listener = a.listen(&pki, &[&b.identity], SERVED).await;
    let b_listener = b.listen(&pki, &[&a.identity], SERVED).await;

    let established = initiate(
        open(b_listener.address(), &pki, "host-a").await,
        a.context(&[&b.identity]),
        request(&b.identity),
    )
    .await
    .expect("A's session with B");
    assert_eq!(established.session.peer, b.identity.host_id());
    assert_eq!(established.session.peer_epoch, 1);
    // B recorded A's epoch once A's proof verified.
    let seen = b
        .context(&[&a.identity])
        .peers
        .seen(&a.identity.host_id())
        .expect("readable")
        .expect("A is seen by B");
    assert_eq!(seen.epoch, 1);

    // The session stays on its channel: a task message is answered there, `not_served_yet`.
    let mut connection = established.connection;
    let answered = exchange(&mut connection, vec![Frame::Task(b"t".to_vec())], 1).await;
    assert_eq!(
        answered,
        vec![Frame::Refusal {
            code: codes::host::NOT_SERVED_YET.to_owned()
        }]
    );

    initiate(
        open(a_listener.address(), &pki, "host-b").await,
        b.context(&[&a.identity]),
        request(&a.identity),
    )
    .await
    .expect("B's session with A");

    drop(connection);
    a_listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
    b_listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// H-11: a phase moved to another connection fails the session. The responder's state, its
/// nonce and the exporter it signs, belong to one channel on one connection: the proof alone on
/// a fresh connection is out of order there, and after that connection's own `hello` it signs
/// another challenge and another exporter. The relay case below is the one where the exporter
/// alone differs; the initiator's connector never reconnects (`peer::tests`).
#[tokio::test]
async fn a_connection_changed_between_phases_fails_the_session() {
    let root = scratch("connection-change");
    let pki = Pki::new(&root);
    let a = host(&root.join("a"));
    let b = host(&root.join("b"));
    let listener = b.listen(&pki, &[&a.identity], SERVED).await;

    let mut first = open(listener.address(), &pki, "host-a").await;
    let mut initiator = Initiator::new(
        a.context(&[&b.identity]),
        first.exporter(),
        request(&b.identity),
    );
    let opening = initiator.start().expect("started");
    let answers = exchange(&mut first, opening.clone(), 2).await;
    let mut proof = Vec::new();
    for frame in answers {
        proof.extend(initiator.receive(frame).expect("answered"));
    }
    assert!(matches!(proof.as_slice(), [Frame::Proof(_)]));

    // The proof alone, on a new connection: out of order there.
    let mut second = open(listener.address(), &pki, "host-a").await;
    assert_ne!(second.exporter(), first.exporter());
    let refused = exchange(&mut second, proof.clone(), 1).await;
    assert_eq!(
        refused,
        vec![Frame::Refusal {
            code: codes::host::SESSION_REFUSED.to_owned()
        }]
    );

    // The same opening again on a third connection, then the first connection's proof: it
    // signs the first connection's exporter and challenge, and is refused.
    let mut third = open(listener.address(), &pki, "host-a").await;
    let challenged = exchange(&mut third, opening, 2).await;
    assert!(matches!(
        challenged.as_slice(),
        [Frame::Identity(_), Frame::Challenge(_)]
    ));
    let refused = exchange(&mut third, proof, 1).await;
    assert_eq!(
        refused,
        vec![Frame::Refusal {
            code: codes::host::SESSION_REFUSED.to_owned()
        }]
    );
    assert!(
        b.context(&[&a.identity])
            .peers
            .seen(&a.identity.host_id())
            .expect("readable")
            .is_none(),
        "no session was established"
    );
    drop((first, second, third));
    listener.stop(Duration::from_secs(5)).await.expect("stops");
}

/// A relay between two connections forwards every frame: the initiator signs the exporter of its
/// own connection, the responder the exporter of the relay's, and the proof is refused. No frame
/// can carry an exporter, so none can be forwarded in its place.
#[tokio::test]
async fn a_relayed_channel_is_refused() {
    let root = scratch("relay");
    let pki = Pki::new(&root);
    let a = host(&root.join("a"));
    let b = host(&root.join("b"));
    let listener = b.listen(&pki, &[&a.identity], SERVED).await;

    let mine = open(listener.address(), &pki, "host-a").await;
    let mut relayed = open(listener.address(), &pki, "relay").await;
    let mut initiator = Initiator::new(
        a.context(&[&b.identity]),
        mine.exporter(),
        request(&b.identity),
    );
    let answers = exchange(&mut relayed, initiator.start().expect("started"), 2).await;
    let mut proof = Vec::new();
    for frame in answers {
        proof.extend(initiator.receive(frame).expect("answered"));
    }
    let refused = exchange(&mut relayed, proof, 1).await;
    assert_eq!(
        refused,
        vec![Frame::Refusal {
            code: codes::host::SESSION_REFUSED.to_owned()
        }]
    );
    drop((mine, relayed));
    listener.stop(Duration::from_secs(5)).await.expect("stops");
}

/// A deployment behind a TLS-terminating proxy states `admin.peer_sessions: disabled`: the
/// channel is refused with the unserveable code before any frame is read.
#[tokio::test]
async fn a_listener_that_serves_no_peer_sessions_refuses_the_channel() {
    let root = scratch("disabled");
    let pki = Pki::new(&root);
    let a = host(&root.join("a"));
    let b = host(&root.join("b"));
    let listener = b
        .listen(
            &pki,
            &[&a.identity],
            PeerSessionsReport {
                served: false,
                reason: Some(PeerSessionsReport::DISABLED),
            },
        )
        .await;
    let refused =
        match Connection::open(listener.address(), localhost(), &pki.client("host-a")).await {
            Err(PeerError::Transport(detail)) => detail,
            Ok(mut connection) => match connection.receive().await {
                Err(PeerError::Transport(detail)) => detail,
                other => panic!("the channel was served: {other:?}"),
            },
            Err(other) => panic!("{other}"),
        };
    assert!(
        refused.contains(codes::host::PEER_SESSIONS_UNSERVEABLE)
            || refused.contains("serves no peer sessions"),
        "{refused}"
    );
    listener.stop(Duration::from_secs(5)).await.expect("stops");
}

/// The channel is long-lived: the listener's cumulative body limit (1 MiB by default) does not
/// end it, each frame being bounded on its own.
#[tokio::test]
async fn an_established_channel_carries_more_than_the_body_limit_frame_by_frame() {
    let root = scratch("long-lived");
    let pki = Pki::new(&root);
    let a = host(&root.join("a"));
    let b = host(&root.join("b"));
    let listener = b.listen(&pki, &[&a.identity], SERVED).await;
    let mut connection = initiate(
        open(listener.address(), &pki, "host-a").await,
        a.context(&[&b.identity]),
        request(&b.identity),
    )
    .await
    .expect("established")
    .connection;
    // A frame past the body limit reaches the session; this listener serves no task session, so
    // its lease request is refused (WP-4.3). The task messages of an open session, frame after
    // frame past the body limit, are in
    // `a_member_opens_a_task_session_over_mutual_tls_and_the_coordinator_lists_it`.
    let answered = exchange(&mut connection, vec![Frame::Task(vec![7; 400 * 1024])], 1).await;
    assert_eq!(
        answered,
        vec![Frame::Refusal {
            code: codes::host::NOT_SERVED_YET.to_owned()
        }]
    );
    drop(connection);
    listener.stop(Duration::from_secs(5)).await.expect("stops");
}

/// One side of a membership (WP-4.1): a Host whose facade composes its memberships, its rings,
/// a mutation journal and an administrator, served on a listener whose certificate names
/// `127.0.0.1`.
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
    /// The authorization every route decides with: the callers' access tokens alone.
    authorization: Arc<Authorization>,
    /// What its peer sessions initiate with, and its listener's TLS: another connector's makings.
    context: Context,
    settings: TlsSettings,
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

async fn side(
    root: &Path,
    pki: &Pki,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
) -> Side {
    side_with(root, pki, stem, ring, capabilities, false, "127.0.0.1:0").await
}

/// A side running the Host's stream engine as the server composes it: the decision log's
/// producer, signed under `ring`, shipped by the member side, and its consumer behind the
/// `decisions.ship` ingest (WP-5.8).
async fn streaming_side(
    root: &Path,
    pki: &Pki,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
) -> Side {
    side_with(root, pki, stem, ring, capabilities, true, "127.0.0.1:0").await
}

/// A streaming side whose listener binds `address`: restarted there, it serves where its members
/// reach it.
async fn streaming_side_at(
    root: &Path,
    pki: &Pki,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
    address: &str,
) -> Side {
    side_with(root, pki, stem, ring, capabilities, true, address).await
}

/// A side, its listener bound to `address`.
async fn side_with(
    root: &Path,
    pki: &Pki,
    stem: &str,
    ring: &'static str,
    capabilities: permguard_host::membership::Capabilities,
    streaming: bool,
    address: &str,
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
                permguard_host::spaces::PlaneId::from_bytes([0x5a; 16]),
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
                permguard_host::spaces::PlaneId::from_bytes([0x5a; 16]),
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
    let peers = Arc::new(Peers::new(
        Arc::new(
            permguard_host::session::peers::files::FileSeen::open(&host.volume).expect("the peers"),
        ),
        &[],
    ));
    peers.with_source(Arc::clone(&members) as Arc<dyn permguard_host::session::peers::PinSource>);
    let context = Context {
        identity: Arc::clone(&host.identity),
        peers,
        time: Arc::clone(&host.time),
        declared_assurance: AssuranceProfile::Production,
        audit: None,
        metrics: permguard_core::Metrics::none(),
        service: Some(Arc::new(
            permguard_host::membership::service::Coordinating {
                store: Arc::clone(&members),
                mutations: Arc::clone(&mutations) as _,
                identity: Arc::clone(&host.identity),
                keys: Arc::clone(&keys),
                capabilities: capabilities.clone(),
                time: Arc::clone(&host.time),
                tasks: Arc::clone(&tasks),
            },
        )),
    };
    // The listener's own certificate is the member's client identity, proving its key on the
    // coordinator's `attestation` listener as the coordinator's proves its own.
    let (certificate, key) = pki.issue(stem, "127.0.0.1");
    let settings = TlsSettings::new(&certificate, &key).with_client_auth(ClientAuth::Attestation);
    let connector = permguard_server::host_api::peer::member_client(Some(&settings))
        .expect("the peer client")
        .map(|tls| {
            Arc::new(permguard_server::host_api::peer::PeerConnector::new(
                context.clone(),
                tls,
            )) as Arc<dyn permguard_host::membership::member::Connector>
        });
    assert!(
        connector.is_some(),
        "an `attestation` listener makes a peer client"
    );
    let authorization = Arc::new(Authorization::closed());
    let api = HostApi::new(Composition {
        authorization: Arc::clone(&authorization),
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
            context: Some(context.clone()),
        },
        listeners: Vec::new(),
        audit: Some(Arc::clone(&audit)),
        memberships: vec![Arc::new(permguard_host::api::members::MembershipService {
            space: permguard_host::membership::sides::testing::space(),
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
    let listener = Surface::listener(
        "host-api",
        address,
        permguard_server::host_api::peer_routes(Arc::clone(&api), Disclosure::Full),
    )
    .tls(Some(&settings))
    .streaming([permguard_server::host_api::peer::channel_path()])
    .start()
    .await
    .expect("the listener binds");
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
        authorization,
        context,
        settings,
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

fn join_of(
    coordinator: &Side,
    invited: &permguard_host::api::members::InviteCreated,
    request_id: &str,
) -> permguard_host::api::members::JoinMembership {
    permguard_host::api::members::JoinMembership {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        coordinator: permguard_host::api::members::CoordinatorView {
            address: format!(
                "https://127.0.0.1:{}",
                coordinator.listener.address().port()
            ),
            host_id: coordinator.host.identity.host_id_text(),
            fingerprint: coordinator.host.identity.first_fingerprint().to_owned(),
            authority: None,
        },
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

/// WP-28.7: a member reaches its coordinator at the endpoints its configuration names besides
/// the address its membership holds. An endpoint that cannot connect, an instance that stopped,
/// passes to the next, where the coordinator proves the pinned identity; another Host at an
/// endpoint is refused, never passed over; none reachable is said.
#[tokio::test]
async fn a_member_reaches_its_coordinator_at_the_next_endpoint_when_one_cannot_connect() {
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::member::{Connector as _, Target};
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("endpoints");
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
    )
    .await;
    let stranger = side(
        &root.join("stranger"),
        &pki,
        "stranger",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    // Ports nothing listens on: instances that stopped.
    let stopped = || {
        let bound = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        format!(
            "https://127.0.0.1:{}",
            bound.local_addr().expect("its address").port()
        )
    };
    let (first, second) = (stopped(), stopped());
    let live = format!(
        "https://127.0.0.1:{}",
        coordinator.listener.address().port()
    );
    let elsewhere = format!("https://127.0.0.1:{}", stranger.listener.address().port());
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
        permguard_server::host_api::peer::PeerConnector::new(
            member.context.clone(),
            permguard_server::host_api::peer::member_client(Some(&member.settings))
                .expect("the peer client")
                .expect("a client CA"),
        )
        .with_endpoints(&named)
    };
    let target = |address: &str| Target {
        address: address.to_owned(),
        host_id: coordinator.host.identity.host_id(),
        fingerprint: coordinator.host.identity.first_fingerprint().to_owned(),
    };

    // The address a membership holds, alone, where the instance stopped: unreachable.
    let alone = connector(&[])
        .prove(target(&first))
        .await
        .expect_err("nothing listens");
    assert_eq!(alone.code, permguard_core::codes::common::UNAVAILABLE);
    // Named with the live instance: the session opens on the next, which proves the pin.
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
    // Another Host at an endpoint answers for itself, and the pin refuses it: never passed over,
    // and said as the endpoint's, not as the coordinator's answer (BUG-0436).
    let refused = connector(&[&elsewhere, &live])
        .prove(target(&elsewhere))
        .await
        .expect_err("another Host than the pinned one");
    assert_ne!(refused.code, permguard_core::codes::common::UNAVAILABLE);
    assert!(
        refused.reason.starts_with(&format!(
            "the endpoint `{elsewhere}` did not prove the coordinator's identity"
        )),
        "{}",
        refused.reason
    );
    // The coordinator itself, proved, answers for itself: nothing is said of its endpoint.
    let proved = connector(&[&live])
        .prove(target(&live))
        .await
        .expect("the coordinator proves the pin");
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

/// Two Hosts over loopback mutual TLS (WP-4.1): the member joins on a proven session whose
/// exporter binds its token proof, the coordinator approves, suspends and revokes, and every
/// manifest reaches the member on a sync, verified against the coordinator it pinned at join.
#[tokio::test]
async fn a_member_joins_a_coordinator_over_mutual_tls_and_follows_its_manifests() {
    use permguard_host::api::members::{
        ApproveMember, ChangeMember, CreateInvite, PlanMemberRevoke, RunMemberRevoke,
        SyncMembership,
    };
    use permguard_host::membership::Capabilities;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("membership");
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
        .join_membership(&admin(), join_of(&coordinator, &invited, "join"))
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
        .join_membership(&admin(), join_of(&coordinator, &invited, "join-again"))
        .await
        .expect("answered locally");
    assert_eq!(again.membership_id, id);
    let stranger = side(
        &root.join("stranger"),
        &pki,
        "stranger",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
    )
    .await;
    let refused = stranger
        .api
        .join_membership(&admin(), join_of(&coordinator, &invited, "steal"))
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
        .join_membership(&admin(), join_of(&coordinator, &invited, "join"))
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
    let Side {
        host,
        api,
        listener,
        members,
        mutations,
        keys,
        connector,
        tasks,
        producer,
        audit,
        authorization,
        context,
        settings: _,
    } = member;
    listener.stop(Duration::from_secs(5)).await.expect("stops");
    // Everything of the old process goes, the volume's lock with it.
    drop((
        host,
        api,
        members,
        mutations,
        keys,
        connector,
        tasks,
        producer,
        audit,
        authorization,
        context,
    ));
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
        .join_membership(&admin(), join_of(&coordinator, &invited, "join-again"))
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
        .join_membership(&admin(), join_of(&coordinator, &again, "rejoin"))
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
        .join_membership(&admin(), join_of(coordinator, &invited, "join"))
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Coordinator,
        ),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Member,
        ),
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
    let join = join_of(&coordinator, &invited, "join");
    let handoff = InvitationHandoff {
        version: 1,
        coordinator: join.coordinator.clone(),
        invite_id: join.invite_id.clone(),
        token: join.token.clone(),
        requested: join.requested.clone(),
        expires: invited.expires.clone(),
    };
    let pin = coordinator.host.identity.first_fingerprint().to_owned();
    assert!(!member.api.holds_a_membership_as_member());

    // Another coordinator than the pinned one, an old version, an expired invitation: refused,
    // and nothing is sent.
    let other = format!("sha256:{}", "0".repeat(64));
    for (handoff, pin, why) in [
        (handoff.clone(), other.as_str(), "another coordinator"),
        (
            InvitationHandoff {
                version: 2,
                ..handoff.clone()
            },
            pin.as_str(),
            "the version",
        ),
        (
            InvitationHandoff {
                expires: "2001-01-01T00:00:00Z".to_owned(),
                ..handoff.clone()
            },
            pin.as_str(),
            "the expiry",
        ),
        (
            InvitationHandoff {
                coordinator: permguard_host::api::members::CoordinatorView {
                    address: handoff.coordinator.address.replace("https://", "http://"),
                    ..handoff.coordinator.clone()
                },
                ..handoff.clone()
            },
            pin.as_str(),
            "a clear-text coordinator",
        ),
    ] {
        assert!(
            member
                .api
                .join_from_invitation(&handoff, pin, None, Vec::new())
                .await
                .is_err(),
            "{why}"
        );
    }
    // A handoff whose address no member can reach is refused as the handoff's, before anything
    // is sent, never as the coordinator's (BUG-0370).
    let numeric = InvitationHandoff {
        coordinator: permguard_host::api::members::CoordinatorView {
            address: "https://999.1.1.1:5444".to_owned(),
            ..handoff.coordinator.clone()
        },
        ..handoff.clone()
    };
    let refused = member
        .api
        .join_from_invitation(&numeric, &pin, None, Vec::new())
        .await
        .expect_err("an address no member can reach");
    let said = format!("{refused:?}");
    assert!(
        said.contains("the invitation's coordinator address")
            && said.contains("a DNS name or an IP address")
            && !said.contains("did not complete it"),
        "{said}"
    );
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

    // The pinned coordinator's invitation joins: pending, the approval the coordinator's.
    let joined = member
        .api
        .join_from_invitation(
            &handoff,
            &pin.to_uppercase().replace("SHA256:", "sha256:"),
            None,
            Vec::new(),
        )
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
        &pki,
        "second",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::Capabilities::default().declare(
            permguard_host::membership::record::TaskType::DecisionsShip,
            permguard_host::membership::record::Role::Member,
        ),
    )
    .await;
    let spent = second
        .api
        .join_from_invitation(&handoff, &pin, None, Vec::new())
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let address = format!(
        "https://127.0.0.1:{}",
        coordinator.listener.address().port()
    );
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
        .join_membership(&admin(), join_of(&coordinator, &invited, "join"))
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

/// `req1-iam-community.md` Configure a listener: the member's peer client proves the
/// coordinator's key and checks its certificate's dates, with no authority, read again for every
/// connection: a coordinator certificate past its dates refuses the next connection of the same
/// client, with no restart; who answers is proved by the pinned session itself.
#[tokio::test]
async fn a_member_refuses_a_coordinator_whose_certificate_has_expired() {
    let root = scratch("expired-coordinator");
    let pki = Pki::new(&root);
    let coordinator = host(&root.join("coordinator"));
    let member = host(&root.join("member"));
    let listener = coordinator.listen(&pki, &[&member.identity], SERVED).await;
    pki.issue_serial("member", "member", 8001, false);
    let settings = TlsSettings::new(
        pki.directory.join("member.pem"),
        pki.directory.join("member.key"),
    )
    .with_client_auth(ClientAuth::Attestation);
    let client = permguard_server::host_api::peer::member_client(Some(&settings))
        .expect("the peer client builds")
        .expect("an `attestation` listener makes one");
    let config = client.config().expect("the material reads");
    // The pinned algorithm policy, as every listener's.
    let suites: Vec<String> = config
        .crypto_provider()
        .cipher_suites
        .iter()
        .map(|suite| format!("{:?}", suite.suite()))
        .collect();
    let pinned: Vec<String> = permguard_transport::CIPHER_SUITES
        .iter()
        .map(|suite| format!("{:?}", suite.suite()))
        .collect();
    assert_eq!(suites, pinned);
    Connection::open(listener.address(), localhost(), &config)
        .await
        .map(drop)
        .unwrap_or_else(|error| panic!("a current certificate: {error:?}"));

    // The coordinator's listener renews to a certificate past its dates.
    pki.issue_serial("server", "localhost", SERVER_SERIAL, true);
    permguard_transport::reload_all();
    let config = client.config().expect("the material reads again");
    match Connection::open(listener.address(), localhost(), &config).await {
        Err(PeerError::Transport(detail)) => {
            assert!(detail.contains("Expired"), "{detail}");
        }
        Err(other) => panic!("refused for another reason: {other:?}"),
        Ok(_) => panic!("a coordinator certificate past its dates was trusted"),
    }
    let _ = &listener;
}

/// WP-2.11 Part 2 step 3: an enrolled member whose certificate then expires cannot establish a
/// task session; its certificate valid again, it can. The coordinator's `attestation` listener
/// refuses at the handshake, and the member's client takes the certificate on disk at every
/// connection. A revocation is the Authority Plane's, by the authority's CRL at `/token`: no
/// listener holds a list (`req1-iam-community.md` Configure a listener).
#[tokio::test]
async fn an_expired_member_cannot_open_a_task_session() {
    use permguard_host::api::members::{ApproveMember, CreateInvite, SyncMembership};
    use permguard_host::membership::member::Member;
    use permguard_host::membership::record::{Role, TaskType};
    use permguard_host::membership::{Capabilities, MembershipError};

    let root = scratch("expired-member");
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
        .join_membership(&admin(), join_of(&coordinator, &invited, "join"))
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

    for (case, serial, expired) in [("expired", 9002, true)] {
        pki.issue_serial("member", "127.0.0.1", serial, expired);
        match open().await {
            Err(MembershipError::Remote { code, reason }) => {
                // The coordinator's handshake, never this Host's own material.
                assert_eq!(code, codes::common::UNAVAILABLE, "{case}: {reason}");
                assert!(
                    reason.contains("Certificate") || reason.contains("certificate"),
                    "{case}: {reason}"
                );
            }
            Err(other) => panic!("{case}: refused for another reason: {other}"),
            Ok(_) => panic!("{case}: a task session was established"),
        }
        assert!(
            coordinator.tasks.live.of(&membership_id).is_empty(),
            "{case}: the coordinator holds no session"
        );
    }
    // Material this Host cannot read is its own fault: another code, before any connection.
    std::fs::write(pki.directory.join("member.key"), "not a key").expect("written");
    match open().await {
        Err(MembershipError::Remote { code, .. }) => {
            assert_eq!(code, codes::host::PEER_CLIENT_UNCONFIGURED);
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a task session without a usable key"),
    }
    pki.issue_serial("member", "127.0.0.1", 9003, false);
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
    let pki = Pki::new(&root);
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
    let pki = Pki::new(&root);
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
            let Side {
                host,
                api,
                listener,
                members,
                mutations,
                keys,
                connector,
                tasks,
                producer,
                audit,
                authorization,
                context,
                settings: _,
            } = coordinator;
            listener.stop(Duration::from_secs(5)).await.expect("stops");
            drop((
                host,
                api,
                members,
                mutations,
                keys,
                connector,
                tasks,
                producer,
                audit,
                authorization,
                context,
            ));
            streaming_side_at(
                &root.join("coordinator"),
                &pki,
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
    let pki = Pki::new(&root);
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
    let Side {
        host,
        api,
        listener,
        members,
        mutations,
        keys,
        connector,
        tasks,
        producer: _,
        audit,
        authorization,
        context,
        settings: _,
    } = member;
    drop(producer);
    listener.stop(Duration::from_secs(5)).await.expect("stops");
    drop((
        host,
        api,
        members,
        mutations,
        keys,
        connector,
        tasks,
        audit,
        authorization,
        context,
    ));
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
    let pki = Pki::new(&root);
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
    let pki = Pki::new(&root);
    let alone = side(
        &root.join("alone"),
        &pki,
        "alone",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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

/// A `control` replace of `member`'s coordinator for `coordinator`'s invitation `invited`.
fn replace_of(
    coordinator: &Side,
    invited: &permguard_host::api::members::InviteCreated,
    request_id: &str,
    drain_timeout_seconds: Option<u64>,
    abandon_unshipped: bool,
) -> permguard_host::api::members::ReplaceControl {
    let join = join_of(coordinator, invited, request_id);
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
    let pki = Pki::new(&root);
    let coordinating =
        || Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator);
    let old = streaming_side(
        &root.join("old"),
        &pki,
        "old",
        "host.operations",
        coordinating(),
    )
    .await;
    let new = side(
        &root.join("new"),
        &pki,
        "new",
        "host.operations",
        coordinating(),
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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
    let mut no_control = replace_of(&new, &invited, "replace-audit", None, false);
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
            replace_of(&new, &invited, "replace-1", Some(5), false),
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
            replace_of(&new, &invited, "replace-2", Some(1), true),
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
            replace_of(&new, &invited, "replace-2", Some(1), true),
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
    let pki = Pki::new(&root);
    let coordinating =
        || Capabilities::default().declare(TaskType::DecisionsShip, Role::Coordinator);
    let old = streaming_side(
        &root.join("old"),
        &pki,
        "old",
        "host.operations",
        coordinating(),
    )
    .await;
    let new = side(
        &root.join("new"),
        &pki,
        "new",
        "host.operations",
        coordinating(),
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::DecisionsShip, Role::Member),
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

    let invited = decisions_invited(&new, "invite-new").await;
    let replaced = member
        .api
        .replace_control(&admin(), replace_of(&new, &invited, "replace", None, false))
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
        ..join_of(coordinator, &invited, &format!("join-{tag}"))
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("liar"),
        &pki,
        "liar",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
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
    let pki = Pki::new(&root);
    let honest = side(
        &root.join("honest"),
        &pki,
        "honest",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
    )
    .await;
    let liar = side(
        &root.join("liar"),
        &pki,
        "liar",
        "host.operations",
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default().declare(TaskType::AuditCheckpoints, Role::Member),
    )
    .await;
    exporting_pair_as(&honest, &member, "honest").await;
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        // The ring a `policy.mirror` manifest pins: what the member verifies head statements
        // under.
        permguard_host::keys::ring::testing::CONTROL_ATTEST,
        Capabilities::default()
            .declare(TaskType::PolicyMirror, Role::Coordinator)
            .declare(TaskType::DecisionsShip, Role::Coordinator),
    )
    .await;
    let member = side(
        &root.join("member"),
        &pki,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        Capabilities::default()
            .declare(TaskType::PolicyMirror, Role::Member)
            .declare(TaskType::DecisionsShip, Role::Member),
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
    let mut joining = join_of(&coordinator, &invited, "join");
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
    let pki = Pki::new(&root);
    let coordinator = side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        permguard_host::membership::Capabilities::default()
            .declare(TaskType::DecisionsShip, Role::Coordinator),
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
    let join = join_of(&coordinator, &invited, "join");
    let invitation = root.join("invitation.json");
    std::fs::write(
        &invitation,
        serde_json::to_vec(&InvitationHandoff {
            version: 1,
            coordinator: join.coordinator.clone(),
            invite_id: join.invite_id.clone(),
            token: join.token.clone(),
            requested: join.requested.clone(),
            expires: invited.expires.clone(),
        })
        .expect("JSON"),
    )
    .expect("the invitation file");
    std::fs::set_permissions(&invitation, std::fs::Permissions::from_mode(0o400))
        .expect("owner-only");

    // The embedded Host: a volume of its own, a client identity, and no listener anywhere.
    let (certificate, key) = pki.issue("embedded", "embedded.example");
    let configuration = |tls: &str| {
        let file = root.join(format!("embedded-{}.yml", tls.len()));
        std::fs::write(
            &file,
            format!(
                "assurance:\n  profile: development\nworking_dir: {}\nhost:\n  addr: \"off\"\n  \
                 join:\n    invitation_file: {}\n    pin_fingerprint: {}\n\
                 attestation:\n  cert: {}\n  key: {}\n\
                 platform:\n  url: https://localhost:1\n  \
                 identifier: permguard://localhost/global/local/platform-plane\n  anchor: {}\n{tls}",
                root.join(format!("embedded-volume-{}", tls.len()))
                    .display(),
                invitation.display(),
                coordinator.host.identity.first_fingerprint(),
                root.join(format!("embedded-host-{}.pem", tls.len())).display(),
                root.join(format!("embedded-host-{}.key", tls.len())).display(),
                pki.authority().display(),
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
    let attested = || {
        let keys = permguard_core::planes::settings::DATA_ATTESTATION;
        vec![
            (
                keys.cert.to_owned(),
                root.join("embedded-data-plane.pem").display().to_string(),
            ),
            (
                keys.key.to_owned(),
                root.join("embedded-data-plane.key").display().to_string(),
            ),
        ]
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
        .with_peer_connector(|config, session| {
            permguard_client::peer::connector(
                config.admin_tls().as_ref(),
                session,
                config.host_coordinator_endpoints(),
            )
        })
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

    // With no client identity the member side is not composed, and the join refuses the start.
    let file = configuration("");
    let alone = composed(None, None);
    let config = alone
        .config_from(Some(&file), attested())
        .expect("the configuration")
        .embedded();
    let refused = alone
        .serve(&config, &file, &mut Vec::new())
        .await
        .expect_err("a join with nothing to dial out with");
    assert!(
        format!("{refused:#}").contains("`admin.tls.client_auth: attestation`"),
        "{refused:#}"
    );

    // With it, and still no listener, the Host dials out and joins.
    let file = configuration(&format!(
        // Its rings are on, as on any Host that is a member: a membership pins `data.attest`.
        "admin:\n  tls:\n    cert: {}\n    key: {}\n    client_auth: attestation\noperations:\n  \
         keys:\n    enabled: true\n    publish_ahead: 1h\n    rotate_every: 30d\n    retain: 365d\n",
        certificate.display(),
        key.display(),
    ));
    let (probe, probed) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let member = composed(Some(probe), Some(stopped));
    let config = member
        .config_from(Some(&file), attested())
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
    let pki = Pki::new(&root);
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &pki,
        "coordinator",
        "host.operations",
        permguard_host::membership::Capabilities::default()
            .declare(TaskType::DecisionsShip, Role::Coordinator)
            .declare(TaskType::ZoneSecrets, Role::Coordinator),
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
    let mut join = join_of(&coordinator, &invited, "join");
    join.requested.tasks = tasks;
    let invitation = root.join("invitation.json");
    std::fs::write(
        &invitation,
        serde_json::to_vec(&InvitationHandoff {
            version: 1,
            coordinator: join.coordinator.clone(),
            invite_id: join.invite_id.clone(),
            token: join.token.clone(),
            requested: join.requested.clone(),
            expires: invited.expires.clone(),
        })
        .expect("JSON"),
    )
    .expect("the invitation file");
    std::fs::set_permissions(&invitation, std::fs::Permissions::from_mode(0o400))
        .expect("owner-only");

    // The application's Host: its volume, its client identity, its rings, a decision log, one
    // public grant, and no listener anywhere.
    let volume = root.join("embedded-volume");
    let secrets = volume.join("operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secrets directory");
    std::fs::write(secrets.join("audit-pseudonym"), "6b".repeat(32)).expect("the key");
    // The Platform Plane's document, read before and kept on the volume: the Host works on it
    // while the Platform Plane does not answer.
    permguard_host::platform::testing::record("https://localhost:8443")
        .and_then(|record| permguard_host::platform::testing::keep(&volume, &record))
        .expect("the platform record");
    let (certificate, key) = pki.issue("embedded", "embedded.example");
    let file = root.join("embedded.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {volume}\nhost:\n  addr: \"off\"\n  \
             join:\n    invitation_file: {invitation}\n    pin_fingerprint: {pin}\n  authz:\n    \
             public:\n      - operations: [decision.evaluate]\n        selector: \
             \"plane/data/tenant/application/profile/native/zone/{ZONE_ID}/ledger/{LEDGER_ID}\"\nadmin:\n  tls:\n    cert: {cert}\n    \
             key: {key}\n    client_auth: attestation\noperations:\n  keys:\n    enabled: true\n    \
             publish_ahead: 1h\n    rotate_every: 30d\n    retain: 365d\n  secrets:\n    \
             provider: directory\n  audit:\n    \
             pseudonym:\n      enabled: true\n      key_ref: audit-pseudonym\n      \
             key_version: \"v1\"\nattestation:\n  cert: {host_cert}\n  key: {host_key}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://localhost/global/local/platform-plane\n  anchor: {anchor}\n\
             dataPlane:\n  attestation:\n    cert: {plane_cert}\n    key: {plane_key}\n  \
             decisions:\n    log:\n      enabled: \"true\"\n",
            host_cert = root.join("embedded-host.pem").display(),
            host_key = root.join("embedded-host.key").display(),
            plane_cert = root.join("embedded-data-plane.pem").display(),
            plane_key = root.join("embedded-data-plane.key").display(),
            volume = volume.display(),
            invitation = invitation.display(),
            pin = coordinator.host.identity.first_fingerprint(),
            cert = certificate.display(),
            key = key.display(),
            anchor = pki.authority().display(),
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
