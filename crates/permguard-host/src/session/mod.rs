// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership session on tokens (`req1-iam-community.md` Memberships, Transport, Who the server
//! is; session protocol version 2): one framed channel, the Peer API's `PeerChannel` stream, on one
//! mutual TLS 1.3 connection, authenticated by the access token of the space it acts for.
//!
//! ```text
//! member (a Data Plane's space)                       coordinator (a Control Plane's space)
//! │── TLS 1.3, the space's credential as client certificate ─────────────────────────────▶│
//! │── authorization: Bearer <the space's token, aud = control.identifier> ────────────────▶│
//! │── open {version 2, operation, membership_id?, task?, challenge, declared_assurance} ──▶│
//! │                         admitted: aud, members.join, the token stands, the registration │
//! │◀─ proved {first-contact proof for the challenge, presentation, statement} ─────────────│
//! │── task frames: the one request, or the lease request and every message after it ─────▶│
//! ```
//!
//! | Rule                                         | Where                                                                  |
//! | -------------------------------------------- | ---------------------------------------------------------------------- |
//! | the space reached is the token's `aud`       | [`crate::api::HostApi::peer_responder`], before any frame is read      |
//! | the member is its token's `sub` and the registration its connection's key proves | [`Responder`], at `open` |
//! | the token stands, revocations read within `revocation.max_staleness` | at `open`, at every later frame and every watch poll, and in every commit |
//! | the coordinator proves `control.identifier`  | its first-contact proof over the member's challenge, checked by [`check_proved`] |
//! | one exchange per connection                  | a channel carries one session; a second `open` ends it                 |
//!
//! The state machine here knows nothing of the transport: it takes frames and answers frames. The
//! server's `PeerChannel` drives a [`Responder`] per stream; the member's client sends the frames
//! itself and checks the answer with [`check_proved`]. Any refusal ends the channel.

pub mod bounds;
pub mod record;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

/// Why a session is refused when the coordinator that proved the identifier is not the Host the
/// membership names: what a coordinator whose identity was reset presents (BUG-0164).
pub const ANOTHER_HOST: &str = "the responder is another Host than the one asked for";

use std::sync::Arc;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::audit::{AuditEvent, AuditOutcome, Fact, Subject};
use permguard_core::authz::{Actor, Principal, Selector, TokenGrant};
use permguard_core::codes;
use permguard_core::identifier::{HostId, PermguardId, Uuid};
use permguard_core::metrics::{Metric, Metrics, labels};
use permguard_core::tls::ServerTrust;

use crate::audit::Engine;
use crate::composition::RegistrationSlot;
use crate::first_contact::SigningCredential;
use crate::keys::registry::Registry;
use crate::membership::registration::keys::CredentialKey;
use crate::time::TimeGuard;
use permguard_host_core::published::{Presentation, Verified};

use record::{EXPORTER_BYTES, Open, Operation, Proved, VERSION};

/// The audit action of an established session.
pub const AUDIT_ESTABLISHED: &str = "host.session.established";
/// The audit action of a refused session.
pub const AUDIT_REFUSED: &str = "host.session.refused";
/// Peer sessions, established or refused.
pub const SESSIONS: Metric = Metric::counter(
    "permguard_host_peer_sessions_total",
    "Membership sessions a coordinator served: established (`ok`) or refused, a refusal by its \
     stable code.",
);
/// The longest refusal reason a record carries.
const REASON_BYTES: usize = 512;

/// One message on the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// The member's first frame: [`Open`].
    Open(Vec<u8>),
    /// The coordinator's answer to it: [`Proved`].
    Proved(Vec<u8>),
    /// A request or a task message, inside an established session (WP-11).
    Task(Vec<u8>),
    /// The other side refused: a stable code, nothing more.
    Refusal { code: String },
}

impl Frame {
    fn name(&self) -> &'static str {
        match self {
            Self::Open(_) => "open",
            Self::Proved(_) => "proved",
            Self::Task(_) => "task",
            Self::Refusal { .. } => "refusal",
        }
    }
}

/// Why a session ended before or instead of being established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What the peer is told.
    pub code: &'static str,
    /// What the audit record and the log say; never sent.
    pub reason: String,
}

impl Refusal {
    fn session(reason: impl Into<String>) -> Self {
        Self {
            code: codes::host::SESSION_REFUSED,
            reason: reason.into(),
        }
    }

    fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            code: codes::common::UNAVAILABLE,
            reason: reason.into(),
        }
    }

    pub(crate) fn forbidden(reason: impl Into<String>) -> Self {
        Self {
            code: codes::common::FORBIDDEN,
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for Refusal {}

/// What the coordinator knew of the member when a session was refused: recorded with the refusal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    /// The token's `sub`.
    pub subject: Option<String>,
    pub operation: Option<Operation>,
}

/// The space a session acts for, as the coordinator's registrar holds its registration: the
/// registration whose `identifier` is the token's `sub` and whose credential key the connection's
/// client certificate proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub identifier: PermguardId,
    pub host_id: HostId,
    pub plane_id: [u8; 16],
    pub boot_id: [u8; 16],
}

/// What admits a session beside its token: the member's space, the Host identity its enrollment
/// at this Control Plane proved, and that identity's presentation.
#[derive(Debug, Clone)]
pub struct Admitted {
    pub member: Member,
    pub host: Verified,
    pub presentation: Vec<u8>,
}

/// Whether the token of a session still stands, and the Authority Plane's revocations were read
/// within `revocation.max_staleness`: asked at every frame and inside every commit a request makes.
pub type Stands = Arc<dyn Fn() -> Result<(), Refusal> + Send + Sync>;

/// An established session, as the coordinator holds it.
#[derive(Clone)]
pub struct Session {
    /// Who the token names: its issuer and `sub`.
    pub principal: Principal,
    /// The registration the coordinator holds for that `sub` under the credential key the
    /// connection proves: `None` only for `prove`.
    pub registration: Option<Member>,
    /// What the member declared: for compatibility and audit only, never authority.
    pub declared_assurance: AssuranceProfile,
    pub operation: Operation,
    pub membership_id: Option<String>,
    pub task: Option<String>,
    /// The token the session was opened with, as the transport verified it: its `exp` bounds
    /// every lease issued on the session, its elements every task the session runs.
    pub token: TokenGrant,
    /// The token's standing, asked again at every frame and in every commit.
    pub stands: Stands,
}

impl Session {
    /// Refuses once the session's token no longer stands.
    pub fn stands(&self) -> Result<(), Refusal> {
        (self.stands)()
    }

    /// Refuses a task whose operation the session's token does not hold on the task's selector
    /// (`req1-iam-community.md` Roles, Tasks are operations; Memberships: a task's session opens
    /// only when the token holds that operation on the task's selector): `forbidden`, or
    /// `unavailable` while the Plane runs degraded. A task type the registry holds no operation
    /// of is held by no token.
    pub fn holds(&self, operation: &str, selector: &Selector) -> Result<(), Refusal> {
        self.token
            .check_selector(operation, selector)
            .map_err(|refused| {
                let denial = refused.denial(&self.principal, operation);
                Refusal {
                    code: denial.code(),
                    reason: format!("{} on `{selector}`", denial.message()),
                }
            })
    }

    /// The token's `exp`: no lease issued on this session outlives it.
    pub fn expires_at(&self) -> u64 {
        self.token.expires_at
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("principal", &self.principal)
            .field("registration", &self.registration)
            .field("operation", &self.operation)
            .field("membership_id", &self.membership_id)
            .field("task", &self.task)
            .field("expires_at", &self.token.expires_at)
            .finish_non_exhaustive()
    }
}

/// What serves the one request of an `enroll` or `membership` session, and opens a `task`
/// session (WP-4.1, WP-4.3): a Control Plane's side of the memberships.
pub trait Service: Send + Sync {
    /// Observes a session before it serves any request: what a durable verification challenge
    /// whose answer is the session itself reads (WP-4.8).
    fn established(&self, _session: &Session) -> Result<(), Refusal> {
        Ok(())
    }

    /// Answers `request`; `peer` is the member's Host identity as its enrollment at this Control
    /// Plane proved it, `presentation` that identity's presentation and `exporter` the
    /// connection's RFC 9266 exporter.
    fn serve(
        &self,
        session: &Session,
        peer: &Verified,
        presentation: &[u8],
        exporter: &[u8; EXPORTER_BYTES],
        request: &[u8],
    ) -> Result<Vec<u8>, Refusal>;

    /// Opens a task session on its first frame, the lease request (WP-4.3): the answer and the
    /// session that serves every later frame of the connection, ended when the connection is.
    fn open_task(
        &self,
        session: &Session,
        peer: &Verified,
        exporter: &[u8; EXPORTER_BYTES],
        request: &[u8],
    ) -> Result<(Vec<u8>, Box<dyn TaskSession>), Refusal>;
}

/// One open task session, on its connection: dropped with the connection.
pub trait TaskSession: Send {
    /// Answers one task message; a refusal that ends the session says so.
    fn message(&mut self, request: &[u8]) -> Result<Vec<u8>, TaskRefusal>;

    /// The watch this session became with the message just answered, taken once (WP-4.4): the
    /// transport then sends what it yields, and the session takes no other message.
    fn take_watch(&mut self) -> Option<Box<dyn Watching>> {
        None
    }
}

/// A task session that became a watch (WP-4.4): what the transport sends until it ends. The
/// transport owns the waiting: it sends what [`Watching::poll`] yields, waits for the wake it
/// registered or for [`Watching::interval`], and sends a heartbeat when nothing came.
pub trait Watching: Send {
    /// The hints queued, as a frame to send, `None` when nothing is queued, or the refusal that
    /// ends the watch.
    fn poll(&mut self) -> Result<Option<Vec<u8>>, Refusal>;
    /// A heartbeat frame, or the refusal that ends the watch.
    fn heartbeat(&mut self) -> Result<Vec<u8>, Refusal>;
    /// Calls `wake` whenever a hint is queued.
    fn on_hint(&self, wake: Box<dyn Fn() + Send + Sync>);
    /// How long a quiet watch waits before its heartbeat.
    fn interval(&self) -> std::time::Duration;
}

/// A task message refused: answered with its code, the session kept unless `end`.
#[derive(Debug)]
pub struct TaskRefusal {
    pub refusal: Refusal,
    pub end: bool,
}

/// One Control Plane space of this Host that coordinates memberships, as its Peer API routes a
/// session to it by the token's `aud`.
#[derive(Clone)]
pub struct CoordinatingSpace {
    /// The Control Plane's identifier.
    pub identifier: PermguardId,
    /// Its space: whose `control.attest` set the proof presents.
    pub plane_id: permguard_host_core::ids::PlaneId,
    /// Its registrations, filled by the Plane once it opened them.
    pub registrations: Arc<RegistrationSlot>,
    /// Its side of the memberships.
    pub service: Arc<dyn Service>,
    /// Its credential, what signs the first-contact proof a session opens with.
    pub credential: SigningCredential,
}

impl std::fmt::Debug for CoordinatingSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatingSpace")
            .field("identifier", &self.identifier.to_string())
            .finish_non_exhaustive()
    }
}

/// What every session needs of the Host: its time and its audit.
#[derive(Clone)]
pub struct Context {
    pub time: Arc<TimeGuard>,
    /// Where established and refused sessions are recorded; without one nothing is.
    pub audit: Option<Arc<Engine>>,
    /// Where [`SESSIONS`] is counted.
    pub metrics: Metrics,
}

impl Context {
    /// Records a session established on `admitted`'s registration, and counts it: a session the
    /// trail cannot record is not established.
    fn establish(&self, session: &Session) -> Result<(), Refusal> {
        if let Some(audit) = &self.audit {
            let subject = subject_of(&session.principal);
            let mut facts = vec![
                ("operation", Fact::Text(session.operation.as_str())),
                (
                    "declared_assurance",
                    Fact::Text(session.declared_assurance.as_str()),
                ),
            ];
            let ids = session.registration.as_ref().map(|member| {
                (
                    member.host_id.hyphenated(),
                    Uuid::from_bytes(member.plane_id).to_string(),
                )
            });
            if let Some((host_id, plane_id)) = &ids {
                facts.push(("host_id", Fact::Text(host_id)));
                facts.push(("plane_id", Fact::Text(plane_id)));
            }
            let mut event = AuditEvent::new(AUDIT_ESTABLISHED, Subject::System(&subject))
                .with_outcome(AuditOutcome::Ok)
                .with_facts(&facts);
            if let Some((_, plane_id)) = &ids {
                event = event.on(plane_id);
            }
            audit
                .append(&event, None)
                .map_err(|error| Refusal::unavailable(error.to_string()))?;
        }
        self.metrics.count(&SESSIONS, &[(labels::OUTCOME, "ok")]);
        Ok(())
    }

    /// Records a refusal, with what was known of the member, and counts it; a trail that cannot
    /// record it is logged, the session being refused anyway. Also what the listener calls for a
    /// channel it refuses before any frame is read.
    pub fn refused(&self, known: &Known, refusal: &Refusal) {
        self.metrics.count(
            &SESSIONS,
            &[(labels::OUTCOME, "refused"), (labels::REASON, refusal.code)],
        );
        // Bounded in the log as in the trail: a reason can quote what a peer sent.
        let mut end = refusal.reason.len().min(REASON_BYTES);
        while !refusal.reason.is_char_boundary(end) {
            end -= 1;
        }
        let reason = &refusal.reason[..end];
        tracing::warn!(
            event.name = "host.session_refused",
            component = "host",
            operation = known.operation.map(Operation::as_str).unwrap_or_default(),
            code = refusal.code,
            reason = %reason,
            "a membership session was refused"
        );
        let Some(audit) = &self.audit else {
            return;
        };
        let mut facts = vec![
            ("code", Fact::Text(refusal.code)),
            ("reason", Fact::Text(reason)),
        ];
        if let Some(operation) = known.operation {
            facts.push(("operation", Fact::Text(operation.as_str())));
        }
        let event = AuditEvent::new(
            AUDIT_REFUSED,
            known
                .subject
                .as_deref()
                .map_or(Subject::Anonymous, Subject::System),
        )
        .with_outcome(AuditOutcome::Refused)
        .with_facts(&facts);
        if let Err(error) = audit.append(&event, None) {
            tracing::error!(
                event.name = "host.session_refusal_unrecorded",
                component = "host",
                error = %error,
                "a refused session could not be recorded"
            );
        }
    }
}

/// How a principal is named in the trail: its identifier, never its credential.
fn subject_of(principal: &Principal) -> String {
    match principal {
        Principal::Identifier { identifier, .. } => identifier.to_string(),
        other => other.to_string(),
    }
}

/// A frame this side did not expect now.
fn unexpected(frame: &Frame) -> Refusal {
    Refusal::session(format!("a {} frame out of order", frame.name()))
}

/// The other side refused.
fn refused_by_peer(code: &str) -> Refusal {
    // A registered code is quoted; anything else a peer sends is not repeated.
    let quoted = codes::all()
        .into_iter()
        .map(|(_, registered)| registered)
        .find(|registered| *registered == code)
        .unwrap_or("an unregistered code");
    Refusal {
        code: codes::host::SESSION_REFUSED,
        reason: format!("the peer refused the session: `{quoted}`"),
    }
}

/// A frame beyond [`record::MAX_FRAME_BYTES`]: refused before anything reads it.
fn oversized(frame: &Frame) -> bool {
    match frame {
        Frame::Open(bytes) | Frame::Proved(bytes) | Frame::Task(bytes) => {
            bytes.len() > record::MAX_FRAME_BYTES
        }
        Frame::Refusal { code } => code.len() > record::MAX_NAME_BYTES,
    }
}

/// An established session waiting for its request, with the member's Host identity.
struct Proven {
    session: Session,
    peer: Verified,
    presentation: Vec<u8>,
}

enum Responding {
    Open,
    Established(Box<Proven>),
    /// The session's one request was answered, or a `prove` was.
    Served(Session),
    /// A task session with its lease (WP-4.3): every frame a task message.
    Task(Session, Box<dyn TaskSession>),
    Closed,
}

/// The coordinator's side of one channel.
pub struct Responder {
    context: Context,
    space: CoordinatingSpace,
    /// The Host's identity and rings: what the proof presents.
    keys: Arc<Registry>,
    /// The token the channel was opened with, already verified by the transport for its `aud`.
    actor: Actor,
    /// The key the connection's client certificate proves.
    credential: CredentialKey,
    exporter: [u8; EXPORTER_BYTES],
    state: Responding,
    known: Known,
    /// The session's place among its principal's and its coordinator's open sessions, given back
    /// when the responder, and so the channel, ends.
    admitted: Option<bounds::Admitted>,
}

impl Responder {
    /// A responder for `space`, reached by `actor`'s token on a connection whose client
    /// certificate proves `credential` and whose RFC 9266 exporter is `exporter`.
    pub fn new(
        context: Context,
        space: CoordinatingSpace,
        keys: Arc<Registry>,
        actor: Actor,
        credential: CredentialKey,
        exporter: [u8; EXPORTER_BYTES],
    ) -> Self {
        let subject = match &actor {
            Actor::Authenticated(context) => Some(subject_of(context.authorization_principal())),
            _ => None,
        };
        Self {
            context,
            space,
            keys,
            actor,
            credential,
            exporter,
            state: Responding::Open,
            known: Known {
                subject,
                operation: None,
            },
            admitted: None,
        }
    }

    /// The responder holding `admitted`, its place among the open sessions, for its whole life.
    pub fn holding(mut self, admitted: bounds::Admitted) -> Self {
        self.admitted = Some(admitted);
        self
    }

    /// The session, once established.
    pub fn session(&self) -> Option<&Session> {
        match &self.state {
            Responding::Established(proven) => Some(&proven.session),
            Responding::Served(session) | Responding::Task(session, _) => Some(session),
            _ => None,
        }
    }

    /// The watch the task session became with its last message, taken once (WP-4.4): every poll
    /// and heartbeat asks the session's token again first.
    pub fn take_watch(&mut self) -> Option<Box<dyn Watching>> {
        match &mut self.state {
            Responding::Task(session, task) => task.take_watch().map(|watch| {
                Box::new(Standing {
                    watch,
                    stands: Arc::clone(&session.stands),
                }) as Box<dyn Watching>
            }),
            _ => None,
        }
    }

    /// Ends the channel for a reason the transport found before the session was established:
    /// a frame it could not read, a handshake that took too long. Recorded like any refusal.
    pub fn abort(&mut self, reason: impl Into<String>) -> Refusal {
        let refusal = Refusal::session(reason);
        self.state = Responding::Closed;
        self.context.refused(&self.known, &refusal);
        refusal
    }

    /// Takes one frame and answers the frames to send. A refusal ends the channel: it is
    /// recorded here, and the caller sends its code and closes.
    pub fn receive(&mut self, frame: Frame) -> Result<Vec<Frame>, Refusal> {
        let state = std::mem::replace(&mut self.state, Responding::Closed);
        match self.step(state, frame) {
            Ok((state, frames)) => {
                self.state = state;
                Ok(frames)
            }
            Err(refusal) => {
                self.context.refused(&self.known, &refusal);
                Err(refusal)
            }
        }
    }

    fn step(
        &mut self,
        state: Responding,
        frame: Frame,
    ) -> Result<(Responding, Vec<Frame>), Refusal> {
        if oversized(&frame) {
            return Err(Refusal::session("a frame beyond the frame bound"));
        }
        match (state, frame) {
            (_, Frame::Refusal { code }) => Err(refused_by_peer(&code)),
            (Responding::Open, Frame::Open(bytes)) => self.open(&bytes),
            // The one request of an `enroll` or `membership` session.
            (Responding::Established(proven), Frame::Task(bytes))
                if proven.session.operation != Operation::Task =>
            {
                let Proven {
                    session,
                    peer,
                    presentation,
                } = *proven;
                session.stands()?;
                let answer = self.space.service.serve(
                    &session,
                    &peer,
                    &presentation,
                    &self.exporter,
                    &bytes,
                )?;
                Ok((Responding::Served(session), vec![Frame::Task(answer)]))
            }
            // A task session's first frame is its lease request (WP-4.3): the service opens it,
            // or the session ends with the refusal.
            (Responding::Established(proven), Frame::Task(bytes)) => {
                let Proven { session, peer, .. } = *proven;
                session.stands()?;
                let (answer, task) =
                    self.space
                        .service
                        .open_task(&session, &peer, &self.exporter, &bytes)?;
                Ok((Responding::Task(session, task), vec![Frame::Task(answer)]))
            }
            // Every later frame is a task message of the open session, under a token that still
            // stands: one that expired or was revoked ends the channel.
            (Responding::Task(session, mut task), Frame::Task(bytes)) => {
                session.stands()?;
                match task.message(&bytes) {
                    Ok(answer) => Ok((Responding::Task(session, task), vec![Frame::Task(answer)])),
                    Err(TaskRefusal {
                        refusal,
                        end: false,
                    }) => Ok((
                        Responding::Task(session, task),
                        vec![Frame::Refusal {
                            code: refusal.code.to_owned(),
                        }],
                    )),
                    Err(TaskRefusal { refusal, end: true }) => Err(refusal),
                }
            }
            (Responding::Served(_), Frame::Task(_)) => Err(Refusal::session(
                "a second request on a session that serves one",
            )),
            (
                Responding::Established(..) | Responding::Served(_) | Responding::Task(..),
                frame @ Frame::Open(_),
            ) => Err(Refusal::session(format!(
                "a {} on an established session: one exchange per connection",
                frame.name()
            ))),
            (_, frame) => Err(unexpected(&frame)),
        }
    }

    /// The member's `open`: admitted, then answered by the coordinator's proof.
    fn open(&mut self, bytes: &[u8]) -> Result<(Responding, Vec<Frame>), Refusal> {
        let open = Open::decode(bytes).map_err(|error| Refusal::session(error.0))?;
        self.known.operation = Some(open.operation);
        let registrations = self.space.registrations.get().ok_or_else(|| {
            Refusal::unavailable(format!(
                "the registrations of `{}` are not open yet: open the session again",
                self.space.identifier
            ))
        })?;
        let admitted = registrations.admit(&self.actor, &self.credential, open.operation)?;
        let Actor::Authenticated(context) = &self.actor else {
            return Err(Refusal::forbidden(
                "a session is opened with an access token",
            ));
        };
        let token = context
            .token()
            .cloned()
            .ok_or_else(|| Refusal::forbidden("a session is opened with an access token"))?;
        let stands: Stands = {
            let registrations = Arc::clone(&registrations);
            let actor = self.actor.clone();
            Arc::new(move || registrations.stands(&actor))
        };
        let session = Session {
            principal: context.authorization_principal().clone(),
            registration: admitted.as_ref().map(|admitted| admitted.member.clone()),
            declared_assurance: open.declared_assurance,
            operation: open.operation,
            membership_id: open.membership_id,
            task: open.task,
            token,
            stands,
        };
        let proved = self.prove(&open.challenge)?;
        if admitted.is_some() {
            self.space.service.established(&session)?;
        }
        self.context.establish(&session)?;
        let state = match admitted {
            None => Responding::Served(session),
            Some(admitted) => Responding::Established(Box::new(Proven {
                session,
                peer: admitted.host,
                presentation: admitted.presentation,
            })),
        };
        Ok((state, vec![Frame::Proved(proved)]))
    }

    /// The `proved` frame for the member's `challenge`: this Host's presentation, its
    /// `host.operations` statement, the space's first-contact proof binding both to its
    /// identifier, and the space's `control.attest` statement.
    fn prove(&self, challenge: &str) -> Result<Vec<u8>, Refusal> {
        let identity = self
            .keys
            .identity()
            .filter(|identity| !identity.is_retired())
            .ok_or_else(|| Refusal::unavailable("no Host identity is served on this process"))?;
        let presentation =
            crate::api::identity::presentation_of(identity).map_err(Refusal::unavailable)?;
        let statement = crate::api::identity::ring_statement_of(
            &self.keys,
            permguard_host_core::rings::HOST_OPERATIONS,
        )
        .map_err(Refusal::unavailable)?;
        let proof = self
            .space
            .credential
            .prove(challenge, &presentation, &statement)
            .map_err(|error| Refusal::unavailable(format!("the first-contact proof: {error}")))?;
        let attest = crate::api::identity::ring_statement_of(
            &self.keys,
            permguard_host_core::rings::in_space(
                self.space.plane_id,
                permguard_host_core::rings::CONTROL_ATTEST,
            ),
        )
        .map_err(Refusal::unavailable)?;
        Proved {
            proof,
            presentation,
            statement,
            attest,
        }
        .encode()
        .map_err(|error| Refusal::unavailable(error.0))
    }
}

/// A watch whose every poll and heartbeat asks the session's token first.
struct Standing {
    watch: Box<dyn Watching>,
    stands: Stands,
}

impl Watching for Standing {
    fn poll(&mut self) -> Result<Option<Vec<u8>>, Refusal> {
        (self.stands)()?;
        self.watch.poll()
    }

    fn heartbeat(&mut self) -> Result<Vec<u8>, Refusal> {
        (self.stands)()?;
        self.watch.heartbeat()
    }

    fn on_hint(&self, wake: Box<dyn Fn() + Send + Sync>) {
        self.watch.on_hint(wake);
    }

    fn interval(&self) -> std::time::Duration {
        self.watch.interval()
    }
}

/// The `open` frame a member sends first: version 2, its operation, what it names, a fresh
/// challenge (which it keeps, to check the answer with [`check_proved`]) and its declared profile.
pub fn open_frame(
    operation: Operation,
    membership_id: Option<String>,
    task: Option<String>,
    declared_assurance: AssuranceProfile,
) -> Result<(String, Frame), Refusal> {
    let challenge = crate::first_contact::challenge().map_err(Refusal::unavailable)?;
    let bytes = Open {
        version: VERSION,
        operation,
        membership_id,
        task,
        challenge: challenge.clone(),
        declared_assurance,
    }
    .encode()
    .map_err(|error| Refusal::unavailable(error.0))?;
    Ok((challenge, Frame::Open(bytes)))
}

/// What a member checks of the coordinator's `proved` answer, on a connection whose server showed
/// `server` (its end entity, DER) and was verified by `trust` as `expected`, the Control Plane its
/// configuration names (`req1-iam-community.md` Who the server is): the proof's signature under
/// the end entity of the chain it carries; the chain proving `expected` under `trust` and being
/// the certificate the TLS server showed; the claims naming the member's `challenge` and
/// `expected`; the key ring the statement presented; the presentation verifying, its first
/// fingerprint the one the proof names; the `host.operations` and `control.attest` statements
/// bound to that Host identity. Answers the coordinator Host identity the proof bound to
/// `expected`, and those two key sets.
pub fn check_proved(
    proved: &[u8],
    challenge: &str,
    expected: &PermguardId,
    server: &[u8],
    trust: &dyn ServerTrust,
    now: u64,
) -> Result<(Verified, ProvedRings), Refusal> {
    let proved = Proved::decode(proved).map_err(|error| Refusal::session(error.0))?;
    let (claims, chain) = crate::first_contact::verify(&proved.proof).map_err(Refusal::session)?;
    if claims.challenge != challenge {
        return Err(Refusal::session(
            "the proof answers another challenge than this session's",
        ));
    }
    if claims.identifier != expected.to_string() {
        return Err(Refusal::session(format!(
            "the proof names `{}`, not `{expected}`: whatever answered is another Control Plane",
            claims.identifier
        )));
    }
    trust.verify(&chain, now).map_err(|why| {
        Refusal::session(format!(
            "the proof's credential does not prove `{expected}`: {why}"
        ))
    })?;
    if chain.first().map(Vec::as_slice) != Some(server) {
        return Err(Refusal::session(
            "the proof is signed under another credential than the one the connection showed",
        ));
    }
    if claims.key_ring != crate::first_contact::ring_digest(&proved.statement) {
        return Err(Refusal::session(
            "the proof binds another key ring than the one presented",
        ));
    }
    let presentation =
        Presentation::decode(&proved.presentation).map_err(|error| Refusal::session(error.0))?;
    let peer = permguard_host_core::published::verify_published(
        &presentation.document,
        &presentation.successions,
        &presentation.first_public_key,
    )
    .map_err(|error| Refusal::session(format!("the coordinator's Host identity: {error}")))?;
    if peer.first_fingerprint() != claims.host_identity {
        return Err(Refusal::session(
            "the proof binds another Host identity than the one presented",
        ));
    }
    let statement = |bytes: &[u8], kind: &str| {
        let statement = permguard_host_core::statement::RingStatement::decode(bytes)
            .map_err(|error| Refusal::session(error.0))?;
        crate::membership::verified_ring(&statement, &peer, kind)
            .map_err(|error| Refusal::session(format!("the coordinator's `{kind}`: {error}")))?;
        Ok::<_, Refusal>(statement)
    };
    let rings = ProvedRings {
        operations: statement(
            &proved.statement,
            permguard_host_core::rings::HOST_OPERATIONS,
        )?,
        attest: statement(&proved.attest, permguard_host_core::rings::CONTROL_ATTEST)?,
    };
    Ok((peer, rings))
}

/// The coordinator's key sets a session's proof presented, each bound to the Host identity the
/// proof proved (`req1-iam-community.md` Who the server is): what a member verifies what the
/// coordinator signs under, never a set the coordinator names otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedRings {
    /// `host.operations`: what signs manifests, leases and zone keys.
    pub operations: permguard_host_core::statement::RingStatement,
    /// The Control Plane space's `control.attest`: what signs head statements and import
    /// checkpoints.
    pub attest: permguard_host_core::statement::RingStatement,
}

#[cfg(test)]
mod tests;
