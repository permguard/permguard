// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership session, the member's half (`req1-iam-community.md` Memberships, Transport, Who
//! the server is): how a member space reaches the Control Plane it follows over
//! `permguard.host.v1.IdentityService/PeerChannel`, one bidirectional stream per session, on one
//! TLS 1.3 connection.
//!
//! ```text
//! member ── TLS 1.3, the space's credential shown ── the server proved `control.identifier`
//!           under the Identity Sources the Authority Plane publishes, before any byte is sent
//!        ── authorization: Bearer <the space's token toward that Control Plane>
//!        ── open { operation, membership, task, challenge, declared profile } ──────────▶
//!        ◀── proved { first-contact proof, Host identity, key ring } ── checked
//!        ── the request, or the lease request and the task messages ───────────────────▶
//! ```
//!
//! | Rule              | Here                                                                   |
//! | ----------------- | ---------------------------------------------------------------------- |
//! | who answers       | the server's credential and its first-contact proof name the identifier the space's configuration names, never the name it was dialled by |
//! | one token         | the space's own, from its credential, its `aud` the Control Plane, bound to the certificate the connection shows (`cnf.x5t#S256`); the Host's own for `prove` |
//! | the coordinator   | the Host identity the proof binds to that identifier, handed to what builds the request before anything else is sent |
//!
//! [`Connection`] is one TCP connection and one TLS handshake, handed to the gRPC client by a
//! connector that answers once and never again, so a channel can never be moved to another
//! connection by a pool or a reconnect (H-11). Each side takes its RFC 9266 exporter from its own
//! connection; none ever travels in a frame.
//!
//! The coordinator's half, the stream a Peer API listener serves, is the server's. This half is a
//! client: a Host that only ever dials out, embedded in an application or served, links it and no
//! listener (the crate boundaries refactoring).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context as _;
use hyper_util::rt::TokioIo;
use permguard_core::identifier::{HostId, Uuid};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tonic::Streaming;
use tonic::transport::Endpoint;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{ChannelBinding, codes};
use permguard_host::authz::AuthorityTrust;
use permguard_host::authz::server::UnderPublished;
use permguard_host::identity::prover::ProvedPeer;
use permguard_host::membership::member::{
    Connector, Exchange, Exchanged, Target, TaskChannel, TaskOpen, TaskOpened,
};
use permguard_host::refusal::Refusal;
use permguard_host::session::record::Operation;
use permguard_host::session::{Frame, ProvedRings, check_proved, open_frame};
use permguard_host_core::published::Verified;

use crate::registration::{Sources, SpaceSources};
use permguard_contracts::host::v1;
use permguard_contracts::host::v1::identity_service_client::IdentityServiceClient;
use permguard_contracts::host::v1::peer_frame::Frame as Wire;
use permguard_peer_client::credentials::Listener;
use permguard_peer_client::token_source::TokenSource;

/// How long the opening may take: the connection, the `open` and the `proved` that answers it.
pub const HANDSHAKE: Duration = Duration::from_secs(60);
/// How long an established session may stay silent before the channel is closed: a stream nobody
/// speaks on is a stream held for nothing.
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
        Wire::Open(bytes) => Frame::Open(bytes),
        Wire::Proved(bytes) => Frame::Proved(bytes),
        Wire::Task(bytes) => Frame::Task(bytes),
        Wire::Refusal(refusal) => Frame::Refusal { code: refusal.code },
    })
}

/// A frame as the wire carries it.
pub fn wire_of(frame: Frame) -> v1::PeerFrame {
    v1::PeerFrame {
        frame: Some(match frame {
            Frame::Open(bytes) => Wire::Open(bytes),
            Frame::Proved(bytes) => Wire::Proved(bytes),
            Frame::Task(bytes) => Wire::Task(bytes),
            Frame::Refusal { code } => Wire::Refusal(v1::PeerRefusal { code }),
        }),
    }
}

/// What a channel's receiver yields, as a stream: the response body of the served half, the
/// request body of the member's.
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

/// Why a channel did not open or a frame did not pass.
#[derive(Debug)]
pub enum PeerError {
    /// The session protocol refused: this side, or the coordinator.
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

/// The member's channel: one connection, one stream, the exporter of that connection and the
/// certificate its server showed.
pub struct Connection {
    binding: ChannelBinding,
    /// The end entity the TLS server showed, DER: what the coordinator's proof must be signed
    /// under.
    server: Vec<u8>,
    outbound: mpsc::Sender<v1::PeerFrame>,
    inbound: Streaming<v1::PeerFrame>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Connects to the Peer API at `address` under `tls`, which shows the client certificate and
    /// proves the server, and opens the PeerChannel stream with `bearer`, the token the session
    /// acts with, as its `authorization`. Refused unless the connection is TLS 1.3; a server
    /// whose certificate `tls` refuses, and a stream the listener refuses, are refused with their
    /// code, never taken for a connection that could not be opened.
    pub async fn open(
        address: SocketAddr,
        server_name: ServerName<'static>,
        tls: &rustls::ClientConfig,
        bearer: Option<&str>,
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
            .map_err(|error| {
                // A server whose credential does not prove who was asked answered, and is
                // refused: never a connection that could not be opened.
                match error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                {
                    Some(rustls::Error::InvalidCertificate(_)) => PeerError::Refused(Refusal {
                        code: codes::host::SESSION_REFUSED,
                        reason: format!("the server's credential is refused: {error}"),
                    }),
                    _ => transport(error),
                }
            })?;
        let binding = permguard_tls::channel_binding(&**stream.get_ref().1).ok_or_else(|| {
            PeerError::Refused(Refusal {
                code: codes::host::PEER_SESSIONS_UNSERVEABLE,
                reason: "the connection is not TLS 1.3: it exports no channel binding".to_owned(),
            })
        })?;
        let server = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(<[_]>::first)
            .map(|certificate| certificate.as_ref().to_vec())
            .ok_or_else(|| transport("the server showed no certificate"))?;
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
        let mut request = tonic::Request::new(Receiving(receiver));
        if let Some(bearer) = bearer {
            let value = tonic::metadata::AsciiMetadataValue::try_from(format!("Bearer {bearer}"))
                .map_err(|_| transport("the token is not one printable word"))?;
            request.metadata_mut().insert("authorization", value);
        }
        let inbound = IdentityServiceClient::new(channel)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .peer_channel(request)
            .await
            .map_err(|status| {
                let failure = permguard_peer_client::grpc::failure_of(status);
                PeerError::Refused(answered(&failure.reason, &failure.detail))
            })?
            .into_inner();
        Ok(Self {
            binding,
            server,
            outbound,
            inbound,
        })
    }

    /// The exporter of this connection.
    pub fn exporter(&self) -> [u8; 32] {
        *self.binding.exporter()
    }

    /// The end entity the server showed on this connection, DER.
    pub fn server(&self) -> &[u8] {
        &self.server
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
/// a pool growing, finds nothing, so a channel lives and dies with the one connection its session
/// was opened on (H-11).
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

/// What a session with one Control Plane shows and sends: the TLS of its connection and the token
/// it acts with, and the source the token came from.
struct Presenting {
    tls: Arc<rustls::ClientConfig>,
    bearer: String,
    source: Arc<TokenSource>,
}

/// How a member reaches the Control Plane its space follows: one connection, one session and one
/// request per exchange, each with the token of the space it acts for, the server proved by its
/// credential and its first-contact proof as the identifier the space's configuration names.
pub struct PeerConnector {
    sources: Sources,
    trust: Arc<AuthorityTrust>,
    declared_assurance: AssuranceProfile,
    /// Where each coordinator is reached besides the address its Control Plane names (WP-28.7).
    endpoints: std::collections::BTreeMap<HostId, Endpoints>,
}

/// The endpoints of one coordinator, and the one a connection opened on last: where the next
/// session starts, whichever address its Control Plane names.
struct Endpoints {
    named: Vec<String>,
    last: Mutex<Option<String>>,
}

impl PeerConnector {
    /// A connector whose sessions carry the tokens of `sources`, each server proved under the
    /// Identity Sources `trust` holds, the member declaring `declared_assurance`.
    pub fn new(
        sources: Sources,
        trust: Arc<AuthorityTrust>,
        declared_assurance: AssuranceProfile,
    ) -> Self {
        Self {
            sources,
            trust,
            declared_assurance,
            endpoints: std::collections::BTreeMap::new(),
        }
    }

    /// This connector, reaching each coordinator Host `coordinators` names at its endpoints
    /// besides the address its Control Plane names (iteration 03, WP-28.7): a session opens on the
    /// one a connection opened on last, and on the next when it cannot connect. Only the
    /// connection moves: nothing is sent before it opens, so no request reaches two instances, and
    /// whichever endpoint answers proves the Control Plane's identifier.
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

    /// The endpoints of the coordinator Host `target` names, when its configuration gives some.
    fn endpoints_of(&self, target: &Target) -> Option<&Endpoints> {
        target
            .coordinator
            .as_ref()
            .and_then(|host_id| self.endpoints.get(host_id))
    }

    /// Where a session to `target` may open, in order: the coordinator's configured endpoints,
    /// then the address its Control Plane names when they leave it out; and the index to start at.
    fn candidates(&self, target: &Target) -> (Vec<String>, usize) {
        let Some(endpoints) = self.endpoints_of(target) else {
            return (vec![target.address.clone()], 0);
        };
        let mut candidates = endpoints.named.clone();
        let named = permguard_core::peer::peer_address(&target.address)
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

    /// The bound of a whole exchange with `target`: the token, the connection's attempts, the
    /// opening and the answer.
    fn bound(&self, target: &Target) -> Duration {
        let attempts = u32::try_from(self.candidates(target).0.len()).unwrap_or(u32::MAX);
        HANDSHAKE.saturating_mul(attempts.saturating_add(2))
    }

    /// What a session with `target` shows and sends, read off the async runtime: the credential
    /// of the space it acts for, as its files hold it now, and that space's token toward
    /// `target.identifier`, bound to its certificate. Material this Host cannot read is its own
    /// fault, never the coordinator's: `peer_client_unconfigured` (WP-2.11).
    async fn presenting(&self, target: &Target) -> Result<Presenting, Refusal> {
        let sources = Arc::clone(&self.sources);
        let trust = Arc::clone(&self.trust);
        let target = target.clone();
        permguard_host::blocking::hand_over(move || presenting(&sources, trust, &target))
            .await
            .map_err(|error| unreachable_peer(format!("reading the session's credential: {error}")))
            .and_then(|made| made)
    }

    /// A connection to `target` showing `presenting`, and the endpoint it opened at: the first of
    /// its candidates that opens one, each attempt bounded: resolution, TCP and TLS. The endpoint
    /// that opened is where the next starts.
    async fn connect(
        &self,
        target: &Target,
        presenting: &Presenting,
        late: &str,
    ) -> Result<(Connection, String), Refusal> {
        let (candidates, start) = self.candidates(target);
        let mut failed = None;
        for step in 0..candidates.len() {
            let at = (start + step) % candidates.len();
            let address = &candidates[at];
            // Every address the name resolves to, in turn: a name several instances share
            // resolves to one that stopped as well, until it is gone from the name.
            let opened = tokio::time::timeout(HANDSHAKE, async {
                let (addresses, name) = endpoint(address).await.map_err(Unreached)?;
                let mut refused = None;
                // Each address bounded on its own: one whose packets are dropped does not take
                // the endpoint's whole bound from the next.
                for resolved in addresses {
                    match tokio::time::timeout(
                        ADDRESS_BOUND,
                        Connection::open(
                            resolved,
                            name.clone(),
                            &presenting.tls,
                            Some(&presenting.bearer),
                        ),
                    )
                    .await
                    {
                        Ok(Ok(connection)) => return Ok(connection),
                        // A server that answered: no other address is asked.
                        Ok(Err(PeerError::Refused(refusal))) => return Err(Answered(refusal)),
                        Ok(Err(error)) => refused = Some(refusal_of(error)),
                        Err(_) => {
                            refused = Some(unreachable_peer(format!(
                                "{resolved} did not open a connection within {ADDRESS_BOUND:?}"
                            )));
                        }
                    }
                }
                Err(Unreached(refused.unwrap_or_else(|| unreachable_peer(late))))
            })
            .await
            .map_err(|_| Unreached(unreachable_peer(late)))
            .and_then(|opened| opened);
            match opened {
                Ok(connection) => {
                    if let Some(endpoints) = self.endpoints_of(target) {
                        *endpoints
                            .last
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(address.clone());
                    }
                    return Ok((connection, address.clone()));
                }
                // An endpoint that answered, another server or a refusal, is said as the
                // endpoint's and never passed over; a token refused is forgotten, the next
                // session asking another.
                Err(Answered(refusal)) => {
                    if refusal.code == codes::common::UNAUTHENTICATED {
                        presenting.source.forget();
                    }
                    return Err(unproved(address, &target.identifier, refusal));
                }
                Err(Unreached(refusal)) => failed = Some((address.clone(), refusal)),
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

    /// A session of `operation` with `target`, naming `membership_id` and `task`: the connection,
    /// the member's `open`, and the coordinator's `proved` checked as the identifier
    /// `target.identifier` names. Answers the connection and the coordinator Host identity the
    /// proof bound to that identifier. A failure before it, another Host answering there or a
    /// refusal, is said as the endpoint's, not as the coordinator's answer (BUG-0436); the
    /// session moves to the next endpoint only when a connection cannot be opened (owner decision
    /// X164).
    async fn opened(
        &self,
        target: &Target,
        operation: Operation,
        membership_id: Option<String>,
        task: Option<String>,
    ) -> Result<(Connection, Verified, ProvedRings), Refusal> {
        let presenting = self.presenting(target).await?;
        let (mut connection, address) = self
            .connect(
                target,
                &presenting,
                "the coordinator could not be reached in time",
            )
            .await?;
        let unproved = |refusal: Refusal| unproved(&address, &target.identifier, refusal);
        let (challenge, open) =
            open_frame(operation, membership_id, task, self.declared_assurance)?;
        connection
            .send(open)
            .await
            .map_err(|error| unproved(refusal_of(error)))?;
        let proved = match tokio::time::timeout(HANDSHAKE, connection.receive()).await {
            Ok(Ok(Some(Frame::Proved(proved)))) => proved,
            Ok(Ok(Some(Frame::Refusal { code }))) => {
                if code == codes::common::UNAUTHENTICATED {
                    presenting.source.forget();
                }
                return Err(unproved(answered(
                    &code,
                    "the coordinator refused the session",
                )));
            }
            Ok(Ok(Some(_))) => {
                let refusal = Refusal {
                    code: codes::host::SESSION_REFUSED,
                    reason: "the coordinator answered the opening with another frame than its \
                             proof"
                        .to_owned(),
                };
                let _ = connection
                    .send(Frame::Refusal {
                        code: refusal.code.to_owned(),
                    })
                    .await;
                return Err(unproved(refusal));
            }
            Ok(Ok(None)) => {
                return Err(unproved(unreachable_peer(
                    "the coordinator closed the channel before it proved its identifier",
                )));
            }
            Ok(Err(error)) => return Err(unproved(refusal_of(error))),
            Err(_) => {
                return Err(unproved(unreachable_peer(
                    "the coordinator did not prove its identifier in time",
                )));
            }
        };
        let trust = UnderPublished::new(Arc::clone(&self.trust), target.identifier.clone());
        match check_proved(
            &proved,
            &challenge,
            &target.identifier,
            connection.server(),
            &trust,
            permguard_core::time::unix_now(),
        ) {
            Ok((peer, rings)) => Ok((connection, peer, rings)),
            Err(refusal) => {
                let _ = connection
                    .send(Frame::Refusal {
                        code: refusal.code.to_owned(),
                    })
                    .await;
                Err(unproved(refusal))
            }
        }
    }

    async fn exchange_once(
        &self,
        target: Target,
        exchange: Exchange,
    ) -> Result<Exchanged, Refusal> {
        let (mut connection, peer, rings) = self
            .opened(
                &target,
                exchange.operation,
                exchange
                    .membership_id
                    .as_ref()
                    .map(|membership_id| Uuid::from_bytes(*membership_id).to_string()),
                None,
            )
            .await?;
        // Built for the coordinator the proof bound, on this connection: a coordinator other than
        // the one the membership names is refused before the request leaves.
        let bytes = match (exchange.build)(&peer, &connection.exporter()) {
            Ok(bytes) => bytes,
            Err(refusal) => {
                let _ = connection
                    .send(Frame::Refusal {
                        code: refusal.code.to_owned(),
                    })
                    .await;
                return Err(refusal);
            }
        };
        connection
            .send(Frame::Task(bytes))
            .await
            .map_err(refusal_of)?;
        match tokio::time::timeout(HANDSHAKE, connection.receive()).await {
            Ok(Ok(Some(Frame::Task(answer)))) => Ok(Exchanged {
                peer,
                rings,
                answer,
            }),
            Ok(Ok(Some(Frame::Refusal { code }))) => {
                Err(answered(&code, "the coordinator refused the request"))
            }
            Ok(Ok(_)) => Err(unreachable_peer("the coordinator answered no request")),
            Ok(Err(error)) => Err(refusal_of(error)),
            Err(_) => Err(unreachable_peer("the coordinator did not answer in time")),
        }
    }

    async fn prove_once(&self, target: Target) -> Result<ProvedPeer, Refusal> {
        let (_, peer, _) = self.opened(&target, Operation::Prove, None, None).await?;
        Ok(ProvedPeer {
            identifier: target.identifier,
            host_id: peer.host_id,
            epoch: peer.epoch,
            fingerprint: peer.fingerprint().to_owned(),
            first_fingerprint: peer.first_fingerprint().to_owned(),
        })
    }

    async fn open_task_once(&self, target: Target, open: TaskOpen) -> Result<TaskOpened, Refusal> {
        // A task session names the one membership and the one task it serves.
        let (mut connection, peer, rings) = self
            .opened(
                &target,
                Operation::Task,
                Some(Uuid::from_bytes(open.membership_id).to_string()),
                Some(open.task_id),
            )
            .await?;
        let exporter = connection.exporter();
        let request = match (open.build)(&peer, &exporter) {
            Ok(request) => request,
            Err(refusal) => {
                let _ = connection
                    .send(Frame::Refusal {
                        code: refusal.code.to_owned(),
                    })
                    .await;
                return Err(refusal);
            }
        };
        connection
            .send(Frame::Task(request))
            .await
            .map_err(refusal_of)?;
        match tokio::time::timeout(HANDSHAKE, connection.receive()).await {
            Ok(Ok(Some(Frame::Task(answer)))) => Ok(TaskOpened {
                peer,
                rings,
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

/// What a session with `target` shows and sends: the credential of `target.space`, the Host's
/// own under `None`, its token toward `target.identifier` from `sources`, and a TLS 1.3 client
/// that shows the credential and proves the server under `trust` as `target.identifier`.
fn presenting(
    sources: &Sources,
    trust: Arc<AuthorityTrust>,
    target: &Target,
) -> Result<Presenting, Refusal> {
    let unconfigured = |reason: String| Refusal {
        code: codes::host::PEER_CLIENT_UNCONFIGURED,
        reason,
    };
    let source = sources(target.space).map_err(unreachable_peer)?;
    let certificate = source
        .certificate()
        .map_err(|failure| {
            unconfigured(format!(
                "the credential the session shows cannot be used: {}",
                failure.detail
            ))
        })?
        .ok_or_else(|| unconfigured("the session's credential is not a credential".to_owned()))?;
    let issued = source
        .token(
            Some(&target.identifier.to_string()),
            Listener::Mtls,
            Some(&certificate),
        )
        .map_err(|failure| {
            let reason = format!(
                "no token toward `{}` for `{}`: {}",
                target.identifier,
                certificate.named(),
                failure.detail
            );
            // A credential past its dates asks no token: this Host's own to renew.
            if failure.usage {
                unconfigured(reason)
            } else {
                answered(&failure.reason, &reason)
            }
        })?;
    let bearer = std::str::from_utf8(issued.token.expose())
        .ok()
        .filter(|token| token.bytes().all(|byte| (0x21..0x7f).contains(&byte)))
        .ok_or_else(|| unreachable_peer("the token is not one printable word"))?
        .to_owned();
    let base = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| unconfigured(format!("the TLS versions of the session: {error}")))?
        .dangerous()
        .with_custom_certificate_verifier(permguard_tls::TrustedServer::new(Arc::new(
            UnderPublished::new(trust, target.identifier.clone()),
        )))
        .with_no_client_auth();
    let (tls, _) = permguard_peer_client::credentials::showing(&Arc::new(base), Some(&certificate))
        .map_err(|error| unconfigured(format!("the credential the session shows: {error}")))?;
    Ok(Presenting {
        tls,
        bearer,
        source,
    })
}

/// How an attempt to connect to one endpoint ended without a connection.
enum Failed {
    /// Something answered: a server that proved another identifier, a listener that refused,
    /// an address that is not one.
    Answered(Refusal),
    /// Nothing answered: the next endpoint is tried.
    Unreached(Refusal),
}

use Failed::{Answered, Unreached};

/// `refusal`, met at the endpoint `address` before it proved `identifier`: said as the
/// endpoint's, not as the coordinator's answer (BUG-0436), since a session moves to the next
/// endpoint only when one cannot connect (owner decision X164).
fn unproved(
    address: &str,
    identifier: &permguard_core::identifier::PermguardId,
    refusal: Refusal,
) -> Refusal {
    Refusal {
        code: refusal.code,
        reason: format!(
            "the endpoint `{address}` did not prove the coordinator `{identifier}`, and a \
             session moves to the next endpoint only when one cannot connect: {}",
            refusal.reason
        ),
    }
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

impl Connector for PeerConnector {
    fn prove(&self, target: Target) -> permguard_core::BoxFuture<'_, Result<ProvedPeer, Refusal>> {
        Box::pin(async move {
            tokio::time::timeout(self.bound(&target), self.prove_once(target))
                .await
                .map_err(|_| {
                    unreachable_peer("the coordinator did not prove its identifier in time")
                })?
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
        // The connection, the opening and the answer each have their bound; the whole exchange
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
    let resolved: Vec<SocketAddr> = permguard_peer_client::resolve::addresses(&host, port)
        .await
        .map_err(|error| unreachable_peer(format!("resolving `{address}`: {error}")))?
        .into_iter()
        .take(ADDRESSES_TRIED)
        .collect();
    if resolved.is_empty() {
        return Err(unreachable_peer(format!("`{address}` resolves to nothing")));
    }
    Ok((resolved, name))
}

/// How the Host composed under `context` reaches the Control Planes its spaces follow: each
/// session with the token of the space it acts for, the Host's own for `prove`, at the Authority
/// Plane its platform record names, proved under `platform.anchor`; each server proved under the
/// Identity Sources that Authority Plane publishes; at the endpoints `host.coordinators` names
/// besides the address of the Control Plane (WP-28.7). What a composition hands the membership side.
pub fn connector(
    config: &permguard_core::Config,
    context: &permguard_core::ServerContext<'_>,
) -> anyhow::Result<Arc<dyn Connector>> {
    let sources = Arc::new(SpaceSources::of(config, context).map_err(anyhow::Error::msg)?);
    let trust = context
        .extension::<AuthorityTrust>()
        .context("the Host holds no published Identity Sources")?;
    Ok(Arc::new(
        PeerConnector::new(
            Arc::new(move |space| sources.source(space)),
            trust,
            config.assurance().profile(),
        )
        .with_endpoints(config.host_coordinator_endpoints()),
    ))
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
            None,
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
        // A name under `localhost` is resolved as `permguard_core::resolve` says, the loopback on
        // this system, and the server is still proved by that name.
        let (addresses, name) = endpoint("https://audit-plane.localhost:7443")
            .await
            .expect("the loopback");
        assert!(
            !addresses.is_empty()
                && addresses
                    .iter()
                    .all(|address| address.ip().is_loopback() && address.port() == 7443),
            "{addresses:?}"
        );
        assert_eq!(
            name,
            ServerName::try_from("audit-plane.localhost").expect("a name")
        );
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
