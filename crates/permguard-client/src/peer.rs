// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The peer channel, the initiator's half (WP-2.3): how a member Host reaches its coordinators
//! over `permguard.host.v1.IdentityService/PeerChannel`, one bidirectional stream per peer
//! session, on one TLS 1.3 connection.
//!
//! [`Connection`] is one TCP connection and one TLS handshake, handed to the gRPC client by a
//! connector that answers once and never again, so a channel can never be moved to another
//! connection by a pool or a reconnect (H-11). Each side takes its RFC 9266 exporter from its own
//! connection; none ever travels in a frame.
//!
//! The responder's half, the stream a Host listener serves, is the server's. This half is a
//! client: a Host that only ever dials out, embedded in an application or served, links it and no
//! listener (the crate boundaries refactoring).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tonic::Streaming;
use tonic::transport::Endpoint;

use permguard_core::{ChannelBinding, codes};
use permguard_host::identity::Verified;
use permguard_host::membership::member::{
    Connector, Exchange, Exchanged, ProvedPeer, Target, TaskChannel, TaskOpen, TaskOpened,
};
use permguard_host::session::record::Operation;
use permguard_host::session::{
    Context, Frame, Initiator, NONCE_LIFETIME, Refusal, Request, Session,
};

use crate::host_v1 as v1;
use crate::host_v1::identity_service_client::IdentityServiceClient;
use crate::host_v1::peer_frame::Frame as Wire;

/// How long the handshake may take, every frame of it, before the channel is given up.
pub const HANDSHAKE: Duration = NONCE_LIFETIME;
/// How long an established session may stay silent before the channel is closed: nothing uses
/// a session yet (WP-11 brings memberships and their leases), and a stream nobody speaks on is
/// a stream held for nothing.
pub const IDLE: Duration = Duration::from_secs(15 * 60);
/// The largest message the PeerChannel decodes: a frame and its protobuf envelope.
pub const MAX_MESSAGE_BYTES: usize = permguard_host::session::record::MAX_FRAME_BYTES + 1024;

/// The HTTP/2 path of the PeerChannel, which the listener exempts from its cumulative body
/// limit.
pub fn channel_path() -> String {
    format!(
        "/{}/PeerChannel",
        permguard_core::domains::grpc::HOST_IDENTITY_SERVICE
    )
}
/// How many frames wait to be sent on one channel.
pub const QUEUE: usize = 8;
/// How long a member waits for its watch's next frame: three heartbeats (WP-4.4).
const WATCH_SILENCE: Duration = Duration::from_secs(45);

/// A frame as the session reads it; `None` for a frame that carries nothing.
pub fn frame_of(frame: v1::PeerFrame) -> Option<Frame> {
    Some(match frame.frame? {
        Wire::Identity(bytes) => Frame::Identity(bytes),
        Wire::Hello(bytes) => Frame::Hello(bytes),
        Wire::Challenge(bytes) => Frame::Challenge(bytes),
        Wire::Proof(bytes) => Frame::Proof(bytes),
        Wire::Task(bytes) => Frame::Task(bytes),
        Wire::Refusal(refusal) => Frame::Refusal { code: refusal.code },
    })
}

/// A frame as the wire carries it.
pub fn wire_of(frame: Frame) -> v1::PeerFrame {
    v1::PeerFrame {
        frame: Some(match frame {
            Frame::Identity(bytes) => Wire::Identity(bytes),
            Frame::Hello(bytes) => Wire::Hello(bytes),
            Frame::Challenge(bytes) => Wire::Challenge(bytes),
            Frame::Proof(bytes) => Wire::Proof(bytes),
            Frame::Task(bytes) => Wire::Task(bytes),
            Frame::Refusal { code } => Wire::Refusal(v1::PeerRefusal { code }),
        }),
    }
}

/// What a channel's receiver yields, as a stream: the response body of the served half, the
/// request body of the initiator's.
pub struct Receiving<T>(pub mpsc::Receiver<T>);

impl<T> futures_core::Stream for Receiving<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<T>> {
        self.0.poll_recv(context)
    }
}

/// A refusal as the wire carries it: its code, and nothing else of it.
pub fn refused(refusal: &Refusal) -> v1::PeerFrame {
    wire_of(Frame::Refusal {
        code: refusal.code.to_owned(),
    })
}

/// Why an initiated session did not establish.
#[derive(Debug)]
pub enum PeerError {
    /// The session protocol refused: this side, or the peer.
    Refused(Refusal),
    /// The connection or the stream failed.
    Transport(String),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "the peer session was refused: {refusal}"),
            Self::Transport(detail) => write!(f, "the peer channel failed: {detail}"),
        }
    }
}

impl std::error::Error for PeerError {}

fn transport(error: impl std::fmt::Display) -> PeerError {
    PeerError::Transport(error.to_string())
}

/// The initiator's channel: one connection, one stream, the exporter of that connection.
pub struct Connection {
    binding: ChannelBinding,
    outbound: mpsc::Sender<v1::PeerFrame>,
    inbound: Streaming<v1::PeerFrame>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Connects to the Host listener at `address`, verified as `server_name` under `tls` (a
    /// client certificate in it, mutual TLS being what the listener asks), and opens the
    /// PeerChannel stream. Refused unless the connection is TLS 1.3.
    pub async fn open(
        address: SocketAddr,
        server_name: ServerName<'static>,
        tls: &rustls::ClientConfig,
    ) -> Result<Self, PeerError> {
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        // Never from a decision (TS-4).
        permguard_core::egress::check(permguard_core::egress::Target::HostPeer)
            .map_err(transport)?;
        let tcp = TcpStream::connect(address).await.map_err(transport)?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(server_name.clone(), tcp)
            .await
            .map_err(transport)?;
        let binding = permguard_tls::channel_binding(&**stream.get_ref().1).ok_or_else(|| {
            PeerError::Refused(Refusal {
                code: codes::host::PEER_SESSIONS_UNSERVEABLE,
                reason: "the connection is not TLS 1.3: it exports no channel binding".to_owned(),
            })
        })?;
        // Handed over once: a second call, a reconnect or a pool growing, finds nothing, so the
        // channel lives and dies with this connection.
        let connector = once(TokioIo::new(stream));
        let authority = match &server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            _ => address.to_string(),
        };
        let channel = Endpoint::from_shared(format!("http://{authority}"))
            .map_err(transport)?
            .connect_with_connector(connector)
            .await
            .map_err(transport)?;
        let (outbound, receiver) = mpsc::channel(QUEUE);
        let inbound = IdentityServiceClient::new(channel)
            .peer_channel(Receiving(receiver))
            .await
            .map_err(transport)?
            .into_inner();
        Ok(Self {
            binding,
            outbound,
            inbound,
        })
    }

    /// The exporter of this connection.
    pub fn exporter(&self) -> [u8; 32] {
        *self.binding.exporter()
    }

    /// Sends one frame.
    pub async fn send(&self, frame: Frame) -> Result<(), PeerError> {
        self.outbound
            .send(wire_of(frame))
            .await
            .map_err(|_| transport("the stream is closed"))
    }

    /// The next frame, `None` once the peer closed; a frame carrying nothing is an error.
    pub async fn receive(&mut self) -> Result<Option<Frame>, PeerError> {
        match self.inbound.message().await.map_err(transport)? {
            Some(frame) => frame_of(frame)
                .map(Some)
                .ok_or_else(|| transport("a frame carrying nothing")),
            None => Ok(None),
        }
    }
}

/// A connector that hands `connection` over once and refuses every later call: a reconnect, or
/// a pool growing, finds nothing, so a channel lives and dies with the one connection whose
/// exporter its session signs (H-11).
fn once<T: Send + 'static>(
    connection: T,
) -> impl tower::Service<
    tonic::codegen::http::Uri,
    Response = T,
    Error = std::io::Error,
    Future = impl std::future::Future<Output = Result<T, std::io::Error>> + Send,
> + Clone
+ Send
+ 'static {
    let held = Arc::new(Mutex::new(Some(connection)));
    tower::service_fn(move |_: tonic::codegen::http::Uri| {
        let held = Arc::clone(&held);
        async move {
            held.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .ok_or_else(|| std::io::Error::other("the peer channel never reconnects"))
        }
    })
}

/// A session this Host initiated, the peer as its pin verified it, and the connection it runs on.
#[derive(Debug)]
pub struct Established {
    pub session: Session,
    pub peer: Verified,
    pub connection: Connection,
}

/// Runs the initiator's handshake over `connection`, bounded by [`HANDSHAKE`].
pub async fn initiate(
    connection: Connection,
    context: Context,
    request: Request,
) -> Result<Established, PeerError> {
    handshake(connection, context, request)
        .await
        .map_err(|unestablished| unestablished.error)
}

/// Why a handshake did not establish, and whether the responder had proved the identity asked
/// for when it ended.
struct Unestablished {
    error: PeerError,
    proved: bool,
}

/// [`initiate`], saying whether the responder had proved the identity asked for when it failed.
async fn handshake(
    mut connection: Connection,
    context: Context,
    request: Request,
) -> Result<Established, Unestablished> {
    let unproved = |error| Unestablished {
        error,
        proved: false,
    };
    let mut initiator = Initiator::new(context, connection.exporter(), request);
    for frame in initiator
        .start()
        .map_err(|refusal| unproved(PeerError::Refused(refusal)))?
    {
        connection.send(frame).await.map_err(unproved)?;
    }
    let deadline = tokio::time::Instant::now() + HANDSHAKE;
    while initiator.session().is_none() {
        let proved = initiator.proved();
        let ended = |error| Unestablished { error, proved };
        let frame = match tokio::time::timeout_at(deadline, connection.receive()).await {
            Ok(Ok(Some(frame))) => frame,
            Ok(Ok(None)) => {
                return Err(ended(PeerError::Refused(initiator.abort(
                    "the responder closed the channel before the session was established",
                ))));
            }
            Ok(Err(error)) => {
                initiator.abort(error.to_string());
                return Err(ended(error));
            }
            Err(_) => {
                return Err(ended(PeerError::Refused(
                    initiator.abort("the handshake took too long"),
                )));
            }
        };
        match initiator.receive(frame) {
            Ok(frames) => {
                let proved = initiator.proved();
                for frame in frames {
                    connection
                        .send(frame)
                        .await
                        .map_err(|error| Unestablished { error, proved })?;
                }
            }
            Err(refusal) => {
                let _ = connection
                    .send(Frame::Refusal {
                        code: refusal.code.to_owned(),
                    })
                    .await;
                return Err(ended(PeerError::Refused(refusal)));
            }
        }
    }
    let session = initiator.session().cloned().ok_or_else(|| Unestablished {
        error: transport("no session"),
        proved: true,
    })?;
    let peer = initiator.peer().cloned().ok_or_else(|| Unestablished {
        error: transport("no verified peer"),
        proved: true,
    })?;
    Ok(Established {
        session,
        peer,
        connection,
    })
}

/// The client a member reaches its coordinators with (WP-4.1, owner decision of 2026-10-09): the
/// Host listener's own certificate and key as its client identity, the listener's `client_ca` as
/// the anchors a coordinator's certificate is verified against, and TLS 1.3 only, since the
/// session signs the connection's exporter. With the listener's `crl`, a coordinator whose
/// certificate the list names is refused, the list's own expiry enforced as the listener does
/// (WP-2.11, owner decision of 2026-10-10). The configuration is built again for every
/// connection, so a renewed certificate or a new list reaches the next session without a restart.
#[derive(Debug, Clone)]
pub struct PeerClient {
    settings: permguard_core::TlsSettings,
}

impl PeerClient {
    /// The configuration of the next connection, read from the material as it is now.
    pub fn config(&self) -> anyhow::Result<Arc<rustls::ClientConfig>> {
        let settings = &self.settings;
        let client_ca = settings
            .client_ca()
            .ok_or_else(|| anyhow::anyhow!("the peer client has no client CA"))?;
        let mut roots = rustls::RootCertStore::empty();
        let authorities = permguard_tls::load_certificates(client_ca)?;
        for certificate in authorities.iter().cloned() {
            roots.add(certificate).map_err(|error| {
                anyhow::anyhow!(
                    "adding {} to the peer anchors: {error}",
                    client_ca.display()
                )
            })?;
        }
        let mut verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            permguard_tls::provider(),
        );
        if let Some(crl) = settings.crl() {
            // The coordinator's own certificate, as the listener checks its clients: the
            // authority above it is trusted by configuration, and a list past its `nextUpdate`
            // refuses rather than vouches.
            verifier = verifier
                .with_crls(permguard_tls::load_revocations_signed_by(
                    crl,
                    &authorities,
                )?)
                .only_check_end_entity_revocation()
                .enforce_revocation_expiration();
        }
        let verifier = verifier
            .build()
            .map_err(|error| anyhow::anyhow!("the peer client's verifier: {error}"))?;
        let config = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| anyhow::anyhow!("the TLS versions of the peer client: {error}"))?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(
                permguard_tls::load_certificates(settings.certificate())?,
                permguard_tls::load_key(settings.key())?,
            )
            .map_err(|error| anyhow::anyhow!("the client identity of the peer client: {error}"))?;
        Ok(Arc::new(config))
    }
}

impl PeerClient {
    /// The configuration of the next connection, its files read off the async runtime. Material
    /// this Host cannot read is its own fault, never the coordinator's: `peer_client_unconfigured`
    /// (WP-2.11). It is read for every connection whatever `tls.reload` says, a renewal reaching
    /// the next session.
    async fn connection_config(&self) -> Result<Arc<rustls::ClientConfig>, Refusal> {
        let client = self.clone();
        let built = tokio::task::spawn_blocking(move || client.config())
            .await
            .map_err(|error| anyhow::anyhow!("reading the peer client's material: {error}"))
            .and_then(|built| built);
        built.map_err(|error| Refusal {
            code: codes::host::PEER_CLIENT_UNCONFIGURED,
            reason: format!("the peer client's TLS material cannot be used: {error:#}"),
        })
    }
}

/// The peer client of the Host listener's `settings`, its material read once here so a mistake
/// stops the start. `None` without a client CA: a join is then `peer_client_unconfigured`.
pub fn member_client(
    settings: Option<&permguard_core::TlsSettings>,
) -> anyhow::Result<Option<PeerClient>> {
    let Some(settings) = settings else {
        return Ok(None);
    };
    if settings.client_ca().is_none() {
        return Ok(None);
    }
    let client = PeerClient {
        settings: settings.clone(),
    };
    client.config()?;
    Ok(Some(client))
}

/// How a member reaches its coordinators (WP-4.1): one connection, one session and one request
/// per exchange, the request's digest signed by the session's transcript and its token proof, if
/// any, bound to the connection's exporter.
pub struct PeerConnector {
    context: Context,
    tls: PeerClient,
    /// Where each coordinator is reached besides the address its memberships name (WP-28.7).
    endpoints: std::collections::BTreeMap<[u8; 16], Endpoints>,
}

/// The endpoints of one coordinator, and the one a connection opened on last: where the next
/// session starts, whichever address its membership names.
struct Endpoints {
    named: Vec<String>,
    last: Mutex<Option<String>>,
}

impl PeerConnector {
    /// A connector initiating with `context` over `tls`.
    pub fn new(context: Context, tls: PeerClient) -> Self {
        Self {
            context,
            tls,
            endpoints: std::collections::BTreeMap::new(),
        }
    }

    /// This connector, reaching each coordinator `coordinators` names at its endpoints besides
    /// the address its memberships name (iteration 03, WP-28.7): a session opens on the one a
    /// connection opened on last, and on the next when it cannot connect. Only the connection
    /// moves: nothing is sent before it opens, so no request reaches two instances, and the peer
    /// proves the pinned identity on whichever endpoint answers.
    pub fn with_endpoints(
        mut self,
        coordinators: &[permguard_core::peer::CoordinatorEndpoints],
    ) -> Self {
        self.endpoints = coordinators
            .iter()
            .map(|coordinator| {
                (
                    coordinator.host_id(),
                    Endpoints {
                        named: coordinator.endpoints().to_vec(),
                        last: Mutex::new(None),
                    },
                )
            })
            .collect();
        self
    }

    /// Where a session to `target` may open, in order: the coordinator's configured endpoints,
    /// then the address its membership names when they leave it out; and the index to start at.
    fn candidates(&self, target: &Target) -> (Vec<String>, usize) {
        let Some(endpoints) = self.endpoints.get(&target.host_id) else {
            return (vec![target.address.clone()], 0);
        };
        let mut candidates = endpoints.named.clone();
        let named = permguard_host::membership::peer_address(&target.address)
            .unwrap_or_else(|_| target.address.clone());
        if !candidates.contains(&named) {
            candidates.push(target.address.clone());
        }
        let last = endpoints
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let start = last
            .and_then(|last| candidates.iter().position(|candidate| *candidate == last))
            .unwrap_or(0);
        (candidates, start)
    }

    /// The bound of a whole exchange with `target`: the connection's attempts, the handshake and
    /// the answer.
    fn bound(&self, target: &Target) -> Duration {
        let attempts = u32::try_from(self.candidates(target).0.len()).unwrap_or(u32::MAX);
        HANDSHAKE.saturating_mul(attempts.saturating_add(2))
    }

    /// A connection to `target`, and the endpoint it opened at: the first of its candidates that
    /// opens one, each attempt bounded: resolution, TCP and TLS. The endpoint that opened is where
    /// the next starts.
    async fn connect(&self, target: &Target, late: &str) -> Result<(Connection, String), Refusal> {
        let (candidates, start) = self.candidates(target);
        let mut failed = None;
        for step in 0..candidates.len() {
            let at = (start + step) % candidates.len();
            let address = &candidates[at];
            // Every address the name resolves to, in turn: a name several instances share
            // resolves to one that stopped as well, until it is gone from the name.
            let opened = tokio::time::timeout(HANDSHAKE, async {
                let (addresses, name) = endpoint(address).await?;
                let tls = self.tls.connection_config().await?;
                let mut refused = None;
                // Each address bounded on its own: one whose packets are dropped does not take
                // the endpoint's whole bound from the next.
                for resolved in addresses {
                    match tokio::time::timeout(
                        ADDRESS_BOUND,
                        Connection::open(resolved, name.clone(), &tls),
                    )
                    .await
                    {
                        Ok(Ok(connection)) => return Ok(connection),
                        Ok(Err(error)) => refused = Some(refusal_of(error)),
                        Err(_) => {
                            refused = Some(unreachable_peer(format!(
                                "{resolved} did not open a connection within {ADDRESS_BOUND:?}"
                            )));
                        }
                    }
                }
                Err(refused.unwrap_or_else(|| unreachable_peer(late)))
            })
            .await
            .map_err(|_| unreachable_peer(late))
            .and_then(|opened| opened);
            match opened {
                Ok(connection) => {
                    if let Some(endpoints) = self.endpoints.get(&target.host_id) {
                        *endpoints
                            .last
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(address.clone());
                    }
                    return Ok((connection, address.clone()));
                }
                // The peer client's own material refuses on every endpoint alike.
                Err(refusal) if refusal.code == codes::host::PEER_CLIENT_UNCONFIGURED => {
                    return Err(refusal);
                }
                Err(refusal) => failed = Some((address.clone(), refusal)),
            }
        }
        Err(match failed {
            Some((_, refusal)) if candidates.len() == 1 => refusal,
            Some((address, refusal)) => Refusal {
                code: refusal.code,
                reason: format!(
                    "none of the coordinator's {} endpoints could be reached; the last, \
                     `{address}`: {}",
                    candidates.len(),
                    refusal.reason
                ),
            },
            None => unreachable_peer(late),
        })
    }

    async fn exchange_once(
        &self,
        target: Target,
        exchange: Exchange,
    ) -> Result<Exchanged, Refusal> {
        // A configured pin wins over the fingerprint an operator types: a join naming another
        // one is refused before the invitation is spent.
        if exchange.operation == Operation::Enroll
            && let Some(pinned) = self
                .context
                .peers
                .pinned_for(&target.host_id, Some(Operation::Membership))
            && pinned != target.fingerprint
        {
            return Err(Refusal {
                code: codes::common::INVALID_ARGUMENT,
                reason: "a pin already names this coordinator by another fingerprint".to_owned(),
            });
        }
        // Resolution, TCP, TLS and the stream bounded together: an address that drops packets
        // never holds a request.
        let (connection, address) = self
            .connect(&target, "the coordinator could not be reached in time")
            .await?;
        let bytes = (exchange.build)(&connection.exporter())?;
        let request = Request {
            peer: target.host_id,
            operation: exchange.operation,
            membership_id: exchange
                .membership_id
                .as_ref()
                .map(permguard_host::identity::record::uuid_text),
            task: None,
            request_digest: Some(permguard_host::membership::record::request_digest(&bytes)),
            // Only a join brings its own pin: every other exchange reaches the coordinator by
            // the pin its membership holds, gated by the membership's status.
            pin: (exchange.operation == Operation::Enroll)
                .then(|| (target.host_id, target.fingerprint.clone())),
        };
        let Established {
            peer,
            mut connection,
            ..
        } = initiate_at(connection, self.context.clone(), request, &address).await?;
        connection
            .send(Frame::Task(bytes))
            .await
            .map_err(refusal_of)?;
        match tokio::time::timeout(HANDSHAKE, connection.receive()).await {
            Ok(Ok(Some(Frame::Task(answer)))) => Ok(Exchanged { peer, answer }),
            Ok(Ok(Some(Frame::Refusal { code }))) => Err(Refusal {
                // A registered code is kept, so the operator reads why; anything else is not
                // repeated.
                code: codes::all()
                    .into_iter()
                    .map(|(_, registered)| registered)
                    .find(|registered| *registered == code)
                    .unwrap_or(codes::host::SESSION_REFUSED),
                reason: "the coordinator refused the request".to_owned(),
            }),
            Ok(Ok(_)) => Err(unreachable_peer("the coordinator answered no request")),
            Ok(Err(error)) => Err(refusal_of(error)),
            Err(_) => Err(unreachable_peer("the coordinator did not answer in time")),
        }
    }

    async fn prove_once(&self, target: Target) -> Result<ProvedPeer, Refusal> {
        let (connection, address) = self
            .connect(&target, "the peer could not be reached in time")
            .await?;
        let request = Request {
            peer: target.host_id,
            operation: Operation::Enroll,
            membership_id: None,
            task: None,
            // `enroll` is the pre-membership proof scope. The digest names an empty request
            // because identity verification deliberately sends no enrollment Task frame.
            request_digest: Some(permguard_host::membership::record::request_digest(b"")),
            pin: Some((target.host_id, target.fingerprint)),
        };
        let Established { peer, .. } =
            initiate_at(connection, self.context.clone(), request, &address).await?;
        Ok(ProvedPeer {
            host_id: peer.host_id,
            epoch: peer.epoch,
            fingerprint: peer.fingerprint().to_owned(),
            first_fingerprint: peer.first_fingerprint().to_owned(),
        })
    }
}

/// [`initiate`] over a connection opened at the endpoint `address`. A failure before the
/// endpoint proved the coordinator's identity, another Host answering there or refusing first, is
/// said as the endpoint's, not as the coordinator's answer (BUG-0436). The session does not move to
/// the next endpoint for it: it moves only when a connection cannot be opened, and a refusal is
/// answered as it is (owner decision X164).
async fn initiate_at(
    connection: Connection,
    context: Context,
    request: Request,
    address: &str,
) -> Result<Established, Refusal> {
    handshake(connection, context, request)
        .await
        .map_err(|unestablished| {
            let refusal = refusal_of(unestablished.error);
            if unestablished.proved {
                return refusal;
            }
            Refusal {
                code: refusal.code,
                reason: format!(
                    "the endpoint `{address}` did not prove the coordinator's identity, and a \
                     session moves to the next endpoint only when one cannot connect: {}",
                    refusal.reason
                ),
            }
        })
}

/// The refusal a coordinator answered, its code kept when registered.
fn answered(code: &str, reason: &str) -> Refusal {
    Refusal {
        code: codes::all()
            .into_iter()
            .map(|(_, registered)| registered)
            .find(|registered| *registered == code)
            .unwrap_or(codes::host::SESSION_REFUSED),
        reason: reason.to_owned(),
    }
}

/// The connection of an open task session: one message, one answer, each bounded.
struct PeerTask {
    connection: Connection,
}

impl TaskChannel for PeerTask {
    fn exchange(
        &mut self,
        message: Vec<u8>,
    ) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, Refusal>> {
        Box::pin(async move {
            self.connection
                .send(Frame::Task(message))
                .await
                .map_err(refusal_of)?;
            match tokio::time::timeout(HANDSHAKE, self.connection.receive()).await {
                Ok(Ok(Some(Frame::Task(answer)))) => Ok(answer),
                Ok(Ok(Some(Frame::Refusal { code }))) => {
                    Err(answered(&code, "the coordinator refused the message"))
                }
                Ok(Ok(_)) => Err(unreachable_peer("the coordinator closed the task session")),
                Ok(Err(error)) => Err(refusal_of(error)),
                Err(_) => Err(unreachable_peer("the coordinator did not answer in time")),
            }
        })
    }

    fn receive(&mut self) -> permguard_core::BoxFuture<'_, Result<Vec<u8>, Refusal>> {
        Box::pin(async move {
            match tokio::time::timeout(WATCH_SILENCE, self.connection.receive()).await {
                Ok(Ok(Some(Frame::Task(frame)))) => Ok(frame),
                Ok(Ok(Some(Frame::Refusal { code }))) => {
                    Err(answered(&code, "the coordinator ended the watch"))
                }
                Ok(Ok(_)) => Err(unreachable_peer("the coordinator closed the watch")),
                Ok(Err(error)) => Err(refusal_of(error)),
                Err(_) => Err(unreachable_peer(
                    "the watch fell silent past three heartbeats",
                )),
            }
        })
    }
}

impl PeerConnector {
    async fn open_task_once(&self, target: Target, open: TaskOpen) -> Result<TaskOpened, Refusal> {
        let (connection, address) = self
            .connect(&target, "the coordinator could not be reached in time")
            .await?;
        // A task session reaches the coordinator by the pin its membership holds, and names the
        // one membership and the one task it serves.
        let request = Request {
            peer: target.host_id,
            operation: Operation::Task,
            membership_id: Some(permguard_host::identity::record::uuid_text(
                &open.membership_id,
            )),
            task: Some(open.task_id),
            request_digest: None,
            pin: None,
        };
        let Established {
            peer,
            mut connection,
            ..
        } = initiate_at(connection, self.context.clone(), request, &address).await?;
        let exporter = connection.exporter();
        connection
            .send(Frame::Task(open.request))
            .await
            .map_err(refusal_of)?;
        match tokio::time::timeout(HANDSHAKE, connection.receive()).await {
            Ok(Ok(Some(Frame::Task(answer)))) => Ok(TaskOpened {
                peer,
                exporter,
                answer,
                channel: Box::new(PeerTask { connection }),
            }),
            Ok(Ok(Some(Frame::Refusal { code }))) => {
                Err(answered(&code, "the coordinator refused the lease"))
            }
            Ok(Ok(_)) => Err(unreachable_peer("the coordinator answered no lease")),
            Ok(Err(error)) => Err(refusal_of(error)),
            Err(_) => Err(unreachable_peer("the coordinator did not answer in time")),
        }
    }
}

impl Connector for PeerConnector {
    fn prove(&self, target: Target) -> permguard_core::BoxFuture<'_, Result<ProvedPeer, Refusal>> {
        Box::pin(async move {
            tokio::time::timeout(self.bound(&target), self.prove_once(target))
                .await
                .map_err(|_| unreachable_peer("the peer did not prove in time"))?
        })
    }

    fn open_task(
        &self,
        target: Target,
        open: TaskOpen,
    ) -> permguard_core::BoxFuture<'_, Result<TaskOpened, Refusal>> {
        Box::pin(async move {
            tokio::time::timeout(self.bound(&target), self.open_task_once(target, open))
                .await
                .map_err(|_| unreachable_peer("the coordinator did not answer in time"))?
        })
    }

    fn exchange(
        &self,
        target: Target,
        exchange: Exchange,
    ) -> permguard_core::BoxFuture<'_, Result<Exchanged, Refusal>> {
        // The connection, the handshake and the answer each have their bound; the whole exchange
        // has one too, so no step a peer slows holds a request past it.
        Box::pin(async move {
            tokio::time::timeout(self.bound(&target), self.exchange_once(target, exchange))
                .await
                .map_err(|_| unreachable_peer("the coordinator did not answer in time"))?
        })
    }
}

fn unreachable_peer(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

fn refusal_of(error: PeerError) -> Refusal {
    match error {
        PeerError::Refused(refusal) => refusal,
        PeerError::Transport(detail) => unreachable_peer(detail),
    }
}

/// The most addresses one name is tried at: a Service or a round-robin name of a few instances.
const ADDRESSES_TRIED: usize = 8;
/// How long one address may take to open a connection, TCP and TLS, before the next is tried.
const ADDRESS_BOUND: Duration = Duration::from_secs(5);

/// The socket addresses, as the name resolves, and server name of `https://<host>:<port>`.
async fn endpoint(address: &str) -> Result<(Vec<SocketAddr>, ServerName<'static>), Refusal> {
    let invalid = || Refusal {
        code: codes::common::INVALID_ARGUMENT,
        reason: format!("`{address}` is not `https://<host>:<port>`"),
    };
    let uri: tonic::codegen::http::Uri = address.parse().map_err(|_| invalid())?;
    if uri.scheme_str() != Some("https")
        || uri.query().is_some()
        || uri.path() != "/" && !uri.path().is_empty()
    {
        return Err(invalid());
    }
    let host = uri.host().ok_or_else(invalid)?;
    let port = uri.port_u16().ok_or_else(invalid)?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let name = ServerName::try_from(host.clone()).map_err(|_| invalid())?;
    // Never from a decision (TS-4): refused before the name leaves the process.
    permguard_core::egress::check(permguard_core::egress::Target::Resolve)
        .map_err(|error| unreachable_peer(format!("resolving `{address}`: {error}")))?;
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|error| unreachable_peer(format!("resolving `{address}`: {error}")))?
        .take(ADDRESSES_TRIED)
        .collect();
    if resolved.is_empty() {
        return Err(unreachable_peer(format!("`{address}` resolves to nothing")));
    }
    Ok((resolved, name))
}

/// How a Host reaches its coordinators under `settings`, the Host listener's TLS block,
/// initiating with `context`, at the endpoints `coordinators` names besides their memberships'
/// address (WP-28.7): what a composition hands the membership side. `None` without a
/// client CA, and a join is then `peer_client_unconfigured`; material that cannot be read stops
/// the start.
pub fn connector(
    settings: Option<&permguard_core::TlsSettings>,
    context: &Context,
    coordinators: &[permguard_core::peer::CoordinatorEndpoints],
) -> anyhow::Result<Option<Arc<dyn Connector>>> {
    Ok(member_client(settings)?.map(|tls| {
        Arc::new(PeerConnector::new(context.clone(), tls).with_endpoints(coordinators))
            as Arc<dyn Connector>
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use tower::{Service as _, ServiceExt as _};

    use super::*;

    /// TS-4: a peer Host is never reached from a decision: inside the decision path's scope the
    /// name is not resolved and no socket is opened; outside it the same address resolves.
    #[tokio::test]
    async fn a_decision_never_resolves_or_dials_a_peer() {
        let refused = permguard_core::egress::decision(endpoint("https://localhost:5444"))
            .await
            .expect_err("refused on the decision path");
        assert!(
            refused.reason.contains("decision path"),
            "{}",
            refused.reason
        );
        assert!(
            endpoint("https://localhost:5444").await.is_ok(),
            "outside a decision the same name resolves"
        );

        // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let refused = permguard_core::egress::decision(Connection::open(
            "127.0.0.1:9".parse().expect("an address"),
            ServerName::try_from("localhost").expect("a name"),
            &tls,
        ))
        .await
        .expect_err("refused on the decision path");
        assert!(
            matches!(&refused, PeerError::Transport(detail) if detail.contains("decision path")),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn the_connector_hands_its_connection_over_once_and_never_reconnects() {
        let uri = tonic::codegen::http::Uri::from_static("http://peer.invalid");
        let mut connector = once("the connection");
        let first = connector
            .ready()
            .await
            .expect("ready")
            .call(uri.clone())
            .await;
        assert_eq!(first.expect("the first call"), "the connection");
        let again = connector
            .ready()
            .await
            .expect("ready")
            .call(uri.clone())
            .await
            .expect_err("a second call finds nothing");
        assert!(again.to_string().contains("never reconnects"), "{again}");
        // A clone, as a pool would hold, shares the one connection already taken.
        let cloned = connector.clone().oneshot(uri).await;
        assert!(cloned.is_err());
    }

    #[tokio::test]
    async fn a_coordinator_address_is_https_with_a_host_and_a_port() {
        let (addresses, name) = endpoint("https://127.0.0.1:7443")
            .await
            .expect("an address");
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].port(), 7443);
        assert_eq!(name, ServerName::try_from("127.0.0.1").expect("a name"));
        let (addresses, _) = endpoint("https://[::1]:7443")
            .await
            .expect("an IPv6 address");
        assert!(addresses.iter().all(SocketAddr::is_ipv6));
        for refused in [
            "http://127.0.0.1:7443",
            "https://127.0.0.1",
            "https://127.0.0.1:7443/path",
            "https://127.0.0.1:7443/?query",
            "127.0.0.1:7443",
            "",
        ] {
            assert_eq!(
                endpoint(refused).await.expect_err(refused).code,
                codes::common::INVALID_ARGUMENT,
                "{refused}"
            );
        }
    }

    #[test]
    fn the_channel_path_names_the_identity_service_method() {
        assert_eq!(
            channel_path(),
            format!(
                "/{}/PeerChannel",
                permguard_core::domains::grpc::HOST_IDENTITY_SERVICE
            )
        );
        const { assert!(MAX_MESSAGE_BYTES > permguard_host::session::record::MAX_FRAME_BYTES) };
    }
}
