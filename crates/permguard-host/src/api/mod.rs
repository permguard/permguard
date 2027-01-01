// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The facade of the Host's two APIs (WP-2.5, `req1-iam-community.md` APIs): every operation of
//! `/host/v1` and `permguard.host.v1` defined once, behind the common envelope of the Operations
//! API contract; the Operations API serves them to operators, and the Peer API the few operations
//! another Host calls. The transports own decoding, the authenticated context and response
//! mapping, and nothing else.
//!
//! The envelope, as the contract names it:
//!
//! | Element    | Here                                                                            |
//! | ---------- | ------------------------------------------------------------------------------- |
//! | request id | every mutation carries one; [`replay`] returns the stored result inside the window |
//! | revision   | a mutation states the revision it expects; a lost race is `revision_mismatch`     |
//! | receipt    | every mutation answers a [`Receipt`]: operation id, revision, audit reference      |
//! | errors     | `{class, code, message}`; a conflict carries the current revision                  |
//! | bounds     | the transport bounds the body; [`bounds`] bounds each principal's rate and concurrency |
//!
//! Every route authorizes before it acts: a caller without a grant reads nothing and changes
//! nothing, and learns of a route a later package serves only after it is admitted. What a
//! transport decides before the facade is its own shape check — a body that is not the request's
//! shape is refused as such on REST, as a message that does not decode is on gRPC — and nothing
//! of the state.

pub mod audit;
pub mod authority;
pub mod backups;
pub mod bounds;
pub mod config;
pub mod drain;
pub mod gc;
pub mod identity;
pub mod imports;
pub mod keys;
pub mod members;
pub mod peer_planes;
pub mod plans;
pub mod registrations;
pub mod replay;
pub mod reset;
pub mod sessions;
pub mod status;
pub mod streams;

use permguard_core::idempotency::Idempotency;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, Principal, Resource};
use permguard_core::{AccessDenial, ApiError, ErrorClass, Health, Refusal, codes};

use crate::authz::Authorization;
use crate::operations::journal::{Initiator, RequestKey};
use crate::operations::mutation::{self, Applying, Begin, Failure, MutationError, Outcome};
use permguard_host_core::ids::OperationId;

pub use bounds::Bounds;
pub use config::{Effective, Setting};
pub use identity::{
    IdentityRotated, IdentityVerified, IdentityView, RotateIdentity, VerifyIdentity,
};
pub use keys::{
    KeyBundlePage, KeyBundleQuery, KeyRevoked, KeyStateView, PlanKeyRevoke, RingBinding,
    RingBindings, RingKeyStates, RingRotated, RingSummary, RingView, Rings, RotateRing,
    RunKeyRevoke,
};
pub use replay::Replay;
pub use status::{Assurance, ComponentView, DegradedSource, DegradedView, StatusView};

/// The `component` every record of the facade carries: the operators' operations it records are
/// the Operations API's.
pub const COMPONENT: &str = "operations-api";

/// The longest request id a mutation may carry, in bytes.
pub const MAX_REQUEST_ID_BYTES: usize = 128;

/// Decodes a closed operator JSON document after its caller has enforced the carrier's byte
/// ceiling. The CLI is its current caller; keeping this entry point public lets the untrusted
/// boundary be fuzzed with each concrete document type.
// conformance: boundary
pub fn decode_external_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, serde_json::Error> {
    serde_json::from_slice(bytes)
}

/// What a mutation carries beside its own members: its idempotency key and, when the record it
/// replaces has one, the revision it expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    /// The request's idempotency key and what it is bound to (`req1-iam-community.md` Management
    /// APIs, Retry): optional, a change without one applied whenever it is asked.
    pub idempotency: Idempotency,
    /// The revision the caller read, when it read one.
    pub expected_revision: Option<u64>,
}

impl Mutation {
    /// The idempotency key, when the request gives one; one out of bounds is refused before any
    /// intent.
    pub fn validated(&self) -> Result<Option<&str>, Refusal> {
        self.idempotency.key().map_err(Refusal::Api)
    }
}

/// Where the audit trail recorded a mutation: the trail as the audit routes name it
/// (`<class>:<resource>`, `security:host` for every Operations API mutation) and the `seq` and
/// `digest` of the operation's intent record, which the records of its other phases follow under
/// the same operation id (BUG-0095). They are absent, never invented, only for an operation this
/// process did not record itself: one reconciled after a restart (owner decision, 2026-10-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReference {
    /// The trail that recorded the event.
    pub trail: String,
    /// The position of the operation's intent record in the trail.
    pub seq: Option<u64>,
    /// The digest of that record, as the audit routes answer it.
    pub digest: Option<String>,
}

/// What every mutation answers: the contract's `{operation_id, revision, audit}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// This process's name for the mutation as applied; minted once, replayed with the result.
    pub operation_id: String,
    /// The revision the mutation produced.
    pub revision: u64,
    /// Where the audit trail recorded it.
    pub audit: AuditReference,
}

/// What the composition hands the facade: everything it serves with, built once in the
/// composition root.
pub struct Composition {
    /// The Host's authorization: every route decides with it.
    pub authorization: Arc<Authorization>,
    /// The durable request-id replay window and the server-held plans.
    pub replay: Replay,
    /// The key rings this process composes, `host.identity` among them when the identity is
    /// open (WP-3.1).
    pub keys: Arc<crate::keys::registry::Registry>,
    /// The lifecycle the status route reports.
    pub health: Health,
    /// The assurance profile the volume runs under.
    pub assurance: Assurance,
    /// The effective configuration, masked.
    pub effective: Effective,
    /// The name of the audit trail receipts point at.
    pub trail: String,
    /// The security-mutation engine every mutation runs through (WP-3.6): its journal, its
    /// audit records and its idempotent answers. Without it the mutations are refused.
    pub mutations: Option<Arc<dyn crate::operations::mutation::Engine>>,
    /// The Host identity (WP-2.2); without it the identity routes are `identity_unavailable`.
    pub identity: Option<Arc<crate::identity::Identity>>,
    /// The Host's time guard: grant expiry and the times receipts carry (WP-2.12).
    pub time: Arc<crate::time::TimeGuard>,
    /// Peer Host sessions on the listener (WP-2.3).
    pub peer_sessions: sessions::PeerSessions,
    /// Every listener of the process and what it demands of its clients, as the status route
    /// publishes them (WP-2.11).
    pub listeners: Vec<permguard_core::ListenerReport>,
    /// The membership side of each space that keeps one (WP-4.1; `req1-iam-community.md` Host
    /// Space Capabilities, Membership sides); without any the membership routes are
    /// `unavailable`.
    pub memberships: Vec<Arc<members::MembershipService>>,
    /// The audit engine (WP-3.7); without it the audit routes are `audit_unavailable`.
    pub audit: Option<Arc<crate::audit::Engine>>,
}

/// The Operations API facade: one instance per process, shared by both transports.
pub struct HostApi {
    authorization: Arc<Authorization>,
    replay: Replay,
    bounds: Bounds,
    /// The peer sessions open on this Host, by principal (SEC-009, SEC-014).
    session_bounds: Arc<crate::session::bounds::SessionBounds>,
    keys: Arc<crate::keys::registry::Registry>,
    health: Health,
    assurance: Assurance,
    effective: Effective,
    trail: String,
    mutations: Option<Arc<dyn crate::operations::mutation::Engine>>,
    identity: Option<Arc<crate::identity::Identity>>,
    time: Arc<crate::time::TimeGuard>,
    peer_sessions: sessions::PeerSessions,
    listeners: Vec<permguard_core::ListenerReport>,
    memberships: Vec<Arc<members::MembershipService>>,
    declared: Arc<members::Declared>,
    /// The memberships the key bundle projects.
    peers: Arc<dyn crate::keys::bundle::BundledPeers>,
    /// The Host's one peer client, when it has one.
    prover: Option<Arc<dyn crate::identity::prover::PeerProver>>,
    /// What a reset of the identity settles first.
    reset: Arc<dyn reset::ResetPart>,
    /// What each capability of the whole Host serves without, beside the lifecycle's.
    degraded: Vec<status::DegradedSource>,
    audit: Option<Arc<crate::audit::Engine>>,
    /// The stream engine's reads (WP-5.7a), given once the server composed the engine.
    streams: Option<Arc<dyn streams::StreamReads>>,
    /// The spaces of this Host, as its registry holds them: what a call about a space's own is
    /// checked against, the token's `aud` that space's identifier.
    spaces: Vec<crate::spaces::Space>,
    /// The application-consistent snapshots (WP-7.8), given once the server opened them, on the
    /// volume or on the shared backend.
    backups: Option<Arc<dyn crate::operations::backup::BackupStore>>,
    /// The recovery-key id and encryption profile every snapshot manifest binds.
    backup_labels: (Option<String>, Option<String>),
    /// The garbage-collection jobs the Planes provide (WP-7.11b), filled as they register.
    gc: Arc<crate::gc::Jobs>,
    /// The volume this process claimed and the claim generation it holds, which a drain receipt
    /// names (TD-2).
    volume: Option<([u8; 16], u64)>,
    /// The local ship tasks of a Host that runs both Planes, given once the server composed them.
    local_shipping: Option<Arc<crate::membership::local::LocalShipping>>,
    /// The ship sessions and buckets kept across rounds (iteration 04, WP-31.2).
    ship_sessions: Arc<crate::membership::shipping::ShipSessions>,
    /// The shipper's wake, `true` asking it to reconcile, once the runtime drives one
    /// (iteration 04, WP-31.3).
    shipper: std::sync::OnceLock<Arc<dyn Fn(bool) + Send + Sync>>,
    /// How this facade waits between the shipping passes of a drain it runs itself, once the
    /// runtime gives one (iteration 05, decision C10): this library holds no timer of its own.
    pause: std::sync::OnceLock<Pause>,
    /// How long an approval of a plan stands (BUG-0099).
    approval_ttl: std::time::Duration,
    /// Where an approver's access token stands now; without it an approval made with a token
    /// does not stand (BUG-0099).
    token_standing: Option<Arc<dyn crate::authz::access_tokens::TokenStanding>>,
    /// The member's imported history, whose gaps an operator accepts (BUG-0128).
    /// The history each space imports, a Data Plane's own (Host Space Capabilities, Streams).
    imports: Vec<Arc<dyn crate::composition::StreamImport>>,
    /// Every stream the Host ships, whatever space it lives in: what a drain, a reset and the
    /// shipping watch judge; each side ships its own space's.
    shipping: Option<Arc<dyn crate::composition::StreamShipping>>,
    /// The Authority Plane's trust, whose Host identity an operator confirms
    /// (`permguard host authority trust`).
    authority: Option<Arc<crate::authz::AuthorityTrust>>,
    /// Each space's credential, the Host's first (`permguard host credential show`).
    credentials: Vec<crate::credential::SpaceCredential>,
    /// The Audit and Inventory Planes of this Host the Peer API serves, each published once its
    /// Plane composed.
    peer_planes: Arc<peer_planes::PeerServedPlanes>,
}

/// A wait of the given length, which the runtime's timer completes (iteration 05, decision C10).
pub type Pause =
    Arc<dyn Fn(std::time::Duration) -> permguard_core::BoxFuture<'static, ()> + Send + Sync>;

impl std::fmt::Debug for HostApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostApi")
            .field("rings", &self.keys.ids())
            .finish_non_exhaustive()
    }
}

impl HostApi {
    /// The Host's authorization, what every route of the Operations API decides with.
    pub fn authorization(&self) -> Arc<Authorization> {
        Arc::clone(&self.authorization)
    }

    /// Builds the facade. For composition roots and tests only.
    pub fn new(composition: Composition) -> Self {
        let declared = Arc::new(members::Declared::new(
            composition.memberships.clone(),
            composition.identity.clone(),
            Arc::clone(&composition.keys),
            composition.assurance.profile.clone(),
            Arc::clone(&composition.time),
        ));
        let degraded = Arc::clone(&declared);
        Self {
            authorization: composition.authorization,
            replay: composition.replay,
            bounds: Bounds::default(),
            session_bounds: Arc::default(),
            keys: composition.keys,
            health: composition.health,
            assurance: composition.assurance,
            effective: composition.effective,
            trail: composition.trail,
            mutations: composition.mutations,
            identity: composition.identity,
            time: composition.time,
            peer_sessions: composition.peer_sessions,
            listeners: composition.listeners,
            memberships: composition.memberships,
            declared: Arc::clone(&declared),
            peers: Arc::clone(&declared) as _,
            prover: declared.prover(),
            reset: Arc::clone(&declared) as _,
            degraded: vec![Arc::new(move || degraded.degraded())],
            audit: composition.audit,
            streams: None,
            spaces: Vec::new(),
            backups: None,
            backup_labels: (None, None),
            gc: Arc::default(),
            volume: None,
            local_shipping: None,
            ship_sessions: Arc::default(),
            shipper: std::sync::OnceLock::new(),
            pause: std::sync::OnceLock::new(),
            approval_ttl: plans::DEFAULT_APPROVAL_TTL,
            token_standing: None,
            imports: Vec::new(),
            shipping: None,
            authority: None,
            credentials: Vec::new(),
            peer_planes: Arc::default(),
        }
    }

    /// The same, its Peer API serving the shared Planes `planes` holds, as each is published.
    #[must_use]
    pub fn with_peer_planes(mut self, planes: Arc<peer_planes::PeerServedPlanes>) -> Self {
        self.peer_planes = planes;
        self
    }

    /// This facade listing `credentials`, each space's, the Host's first
    /// (`permguard host credential show`).
    pub fn with_credentials(
        mut self,
        credentials: Vec<crate::credential::SpaceCredential>,
    ) -> Self {
        self.credentials = credentials;
        self
    }

    /// This facade judging `shipping`, every stream the Host ships, for a drain, a reset and the
    /// shipping watch (WP-5.8).
    pub fn with_shipping(mut self, shipping: Arc<dyn crate::composition::StreamShipping>) -> Self {
        self.shipping = Some(shipping);
        self
    }

    /// This facade accepting the gaps of the history `imports` holds too (BUG-0128): one a space
    /// that imports.
    pub fn with_imports(mut self, imports: Arc<dyn crate::composition::StreamImport>) -> Self {
        self.imports.push(imports);
        self
    }

    /// This facade judging approvals of plans (BUG-0099): each stands for `ttl` and, when made
    /// with an access token, while `tokens` reads that token `VALID`.
    pub fn with_approvals(
        mut self,
        ttl: std::time::Duration,
        tokens: Arc<dyn crate::authz::access_tokens::TokenStanding>,
    ) -> Self {
        self.approval_ttl = ttl;
        self.token_standing = Some(tokens);
        self
    }

    /// This facade shipping its Data Plane's streams to its own Control Plane through `local`
    /// on every ship pass.
    pub fn with_local_shipping(
        mut self,
        local: Arc<crate::membership::local::LocalShipping>,
    ) -> Self {
        self.local_shipping = Some(local);
        self
    }

    /// This facade serving the Host's backups (WP-7.8), on whichever backend keeps them, binding
    /// `recovery_key_id` and `encryption_profile` in every manifest.
    pub fn with_backups(
        mut self,
        backups: Arc<dyn crate::operations::backup::BackupStore>,
        recovery_key_id: Option<String>,
        encryption_profile: Option<String>,
    ) -> Self {
        self.backups = Some(backups);
        self.backup_labels = (recovery_key_id, encryption_profile);
        self
    }

    /// This facade reading the Host's streams through `streams` (WP-5.7a).
    /// Names the volume this process claimed and its claim generation (TD-2).
    pub fn with_volume(mut self, volume_id: [u8; 16], generation: u64) -> Self {
        self.volume = Some((volume_id, generation));
        self
    }

    pub fn with_streams(mut self, streams: Arc<dyn streams::StreamReads>) -> Self {
        self.streams = Some(streams);
        self
    }

    /// The spaces of this Host, as its registry holds them.
    pub fn with_spaces(mut self, spaces: Vec<crate::spaces::Space>) -> Self {
        self.spaces = spaces;
        self
    }

    /// [`Self::admit`] for a call about what is the Host's own, its configuration, keys, identity,
    /// backups and plans: a token, when the caller holds one, is for the Host, `…/host/<host_id>`,
    /// never for one of its spaces (`req1-iam-community.md` APIs).
    fn admit_host(&self, actor: &Actor, operation: &str) -> Result<Admitted<'_>, Refusal> {
        self.toward(
            actor,
            |audience| audience.kind() == permguard_core::identifier::Kind::Host,
            "the Host, `…/host/<host_id>`",
        )?;
        self.admit(actor, operation)
    }

    /// [`Self::admit`] for a call about a key set of the space `plane_id`: a token, when the caller
    /// holds one, is for the Host, whose keys they are, or for that space's identifier, `--space`;
    /// never for another space. A token for the space carries what the Authority Plane gives
    /// toward it, selectors of that space's Plane alone (Identities and permissions, Effective details), so an
    /// operation that fits a Plane, `keys.read`, is asked there, `plane/<plane>`; the Host's
    /// token, a caller with none, and an operation of the Host's alone, `keys.admin`, on the
    /// Host.
    fn admit_space(
        &self,
        actor: &Actor,
        operation: &str,
        plane_id: permguard_host_core::ids::PlaneId,
    ) -> Result<Admitted<'_>, Refusal> {
        let space = self
            .spaces
            .iter()
            .find(|space| space.plane_id() == plane_id)
            .ok_or_else(|| {
                Refusal::new(
                    ErrorClass::NotFound,
                    codes::common::NOT_FOUND,
                    format!("this Host runs no space {plane_id}"),
                )
            })?;
        self.toward(
            actor,
            |audience| {
                audience.kind() == permguard_core::identifier::Kind::Host
                    || audience == space.identifier()
            },
            &format!("the Host or the space `{}`", space.identifier()),
        )?;
        if self.token_toward(actor).as_ref() == Some(space.identifier()) {
            let plane = plane_of(space.identifier());
            let selector = permguard_core::authz::Selector::exactly(plane.clone());
            if permguard_core::authz::operation_fits(operation, &selector) {
                return self.admit_on(actor, operation, &plane);
            }
        }
        self.admit(actor, operation)
    }

    /// [`Self::admit`] for a call about the ring `name`: a space's set is that space's own, the
    /// Host's rings the Host's (`req1-iam-community.md` CLI, `host keys` takes `--space`).
    fn admit_ring(
        &self,
        actor: &Actor,
        operation: &str,
        name: &str,
    ) -> Result<Admitted<'_>, Refusal> {
        match permguard_host_core::rings::space_of(name) {
            Some(plane_id) => self.admit_space(actor, operation, plane_id),
            None => self.admit_host(actor, operation),
        }
    }

    /// The destination of `actor`'s token: a space of this Host for a call made with `--space`,
    /// the Host for one made with `--host`; `None` for a caller with no token.
    pub(super) fn token_toward(
        &self,
        actor: &Actor,
    ) -> Option<permguard_core::identifier::PermguardId> {
        let Actor::Authenticated(context) = actor else {
            return None;
        };
        context.token()?;
        context
            .audience()
            .and_then(|audience| permguard_core::identifier::PermguardId::parse(audience).ok())
    }

    /// Refuses a token whose `aud` is not what the call is about: the operation's right is asked
    /// toward that destination. A caller with no token, the recovery principal or a public grant,
    /// is judged by the authorization alone.
    fn toward(
        &self,
        actor: &Actor,
        about: impl Fn(&permguard_core::identifier::PermguardId) -> bool,
        what: &str,
    ) -> Result<(), Refusal> {
        let Actor::Authenticated(context) = actor else {
            return Ok(());
        };
        if context.token().is_none() {
            return Ok(());
        }
        let toward = context
            .audience()
            .and_then(|audience| permguard_core::identifier::PermguardId::parse(audience).ok());
        if toward.as_ref().is_some_and(about) {
            return Ok(());
        }
        Err(Refusal::from(AccessDenial::forbidden(format!(
            "this call is about {what}: its token is asked toward it"
        ))))
    }

    /// Whether `actor` may do `operation` on the Host itself, with the principal it acts as.
    /// Every route starts here; the per-principal bounds are charged to the principal it names.
    fn admit(&self, actor: &Actor, operation: &str) -> Result<Admitted<'_>, Refusal> {
        self.admit_on(actor, operation, &Resource::host())
    }

    /// The refusal of a request whose query is malformed (BUG-0167): `invalid_argument` naming
    /// `detail` to a caller holding one of `operations` on `resource`, and to anyone else the
    /// denial the route gives them, so a caller without the grant learns nothing of the query.
    pub fn refuse_query(
        &self,
        actor: &Actor,
        operations: &[&str],
        resource: &Resource,
        detail: &str,
    ) -> Refusal {
        let mut denied = None;
        for operation in operations {
            match self.authorization.authorize(actor, operation, resource) {
                Ok(_) => {
                    return Refusal::new(
                        ErrorClass::Validation,
                        codes::common::INVALID_ARGUMENT,
                        detail.to_owned(),
                    );
                }
                Err(denial) => {
                    denied.get_or_insert(Refusal::from(denial));
                }
            }
        }
        denied.unwrap_or_else(|| {
            Refusal::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                detail.to_owned(),
            )
        })
    }

    /// [`Self::admit`] on `resource`: a grant whose selector covers it (WP-3.4).
    fn admit_on(
        &self,
        actor: &Actor,
        operation: &str,
        resource: &Resource,
    ) -> Result<Admitted<'_>, Refusal> {
        self.authorization.authorize(actor, operation, resource)?;
        self.admitted(actor, operation, resource)
    }

    /// A caller already authorized for `operation` on `resource`, admitted: held to its
    /// principal's bounds, the token it presented recorded.
    fn admitted(
        &self,
        actor: &Actor,
        operation: &str,
        resource: &Resource,
    ) -> Result<Admitted<'_>, Refusal> {
        let principal = actor.principal()?;
        let permit = self.bounds.admit(&principal)?;
        if let Actor::Authenticated(context) = actor
            && let Some(token) = context.token()
        {
            self.record_token(&principal, token, operation, resource);
        }
        Ok(Admitted {
            principal,
            _permit: permit,
        })
    }

    /// [`Self::admit`] on everything `selector` covers, whole: what a membership grant asks of its
    /// maker (`req1-iam-community.md` Grants and delegation).
    pub(super) fn admit_selector(
        &self,
        actor: &Actor,
        operation: &str,
        selector: &permguard_core::authz::Selector,
    ) -> Result<Admitted<'_>, Refusal> {
        self.authorization
            .authorize_selector(actor, operation, selector)?;
        let principal = actor.principal()?;
        let permit = self.bounds.admit(&principal)?;
        if let Actor::Authenticated(context) = actor
            && let Some(token) = context.token()
        {
            self.record_token(&principal, token, operation, &Resource::host());
        }
        Ok(Admitted {
            principal,
            _permit: permit,
        })
    }

    /// Records that an access token allowed `operation`: its `jti`, so an administration through
    /// a token is traced to the issuance the Authority Plane recorded.
    fn record_token(
        &self,
        principal: &Principal,
        token: &permguard_core::authz::TokenGrant,
        operation: &str,
        resource: &Resource,
    ) {
        let Some(audit) = self.audit.as_ref() else {
            return;
        };
        let target = resource.to_string();
        let subject = principal.to_string();
        let facts = [
            ("jti", permguard_core::Fact::Text(&token.jti)),
            ("operation", permguard_core::Fact::Text(operation)),
        ];
        let event = permguard_core::AuditEvent::new(
            crate::audit::AUTHZ_TOKEN,
            permguard_core::Subject::Principal(&subject),
        )
        .issued_by(principal.issuer())
        .on(&target)
        .with_facts(&facts);
        if let Err(error) = audit.append(&event, None) {
            tracing::warn!(
                event.name = "host.authz_token_unrecorded",
                component = COMPONENT,
                error = %error,
                "the token that allowed a call could not be recorded"
            );
        }
    }

    /// The mutation engine, or the refusal a mutation without one answers.
    fn mutations(&self) -> Result<&dyn crate::operations::mutation::Engine, Refusal> {
        self.mutations.as_deref().ok_or_else(|| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::host::REPLAY_UNAVAILABLE,
                "no mutation journal is open on this process: nothing was applied",
            )
        })
    }

    /// Takes, for the operation `applying` names, the next number of the Host's own space's
    /// `security_seq` (`req1-iam-community.md` Restore and clone): a security mutation of the
    /// Host, its outcome record carrying the number. The Host's key rings and its identity are
    /// files of the Host (`host/`), so their mutations are numbered in its space.
    fn numbered_in_host(
        &self,
        applying: &Applying<'_>,
    ) -> Result<Option<permguard_core::security::SecuritySeq>, Failure<Refusal>> {
        self.mutations()
            .map_err(Failure::Refused)?
            .security_seq(applying, &permguard_host_core::ids::PlaneId::HOST)
            .map_err(|why| {
                Failure::Refused(Refusal::new(
                    ErrorClass::Unavailable,
                    codes::common::UNAVAILABLE,
                    why,
                ))
            })
    }

    /// Records `mutation`, a security mutation of the Host's own space numbered `seq`, whole, from
    /// inside the operation `applying` names (`req1-iam-community.md` Restore and clone): what
    /// `restore reconcile` replays. An engine that numbers nothing records nothing of its own.
    fn record_in_host(
        &self,
        applying: &Applying<'_>,
        principal: &Principal,
        seq: Option<permguard_core::security::SecuritySeq>,
        mutation: &crate::restore::host::Mutation,
    ) -> Result<(), Failure<Refusal>> {
        let Some(seq) = seq else {
            return Ok(());
        };
        let name = principal.to_string();
        crate::restore::host::record(
            self.mutations().map_err(Failure::Refused)?,
            applying,
            permguard_core::Subject::Principal(&name),
            seq,
            mutation,
        )
        .map_err(|why| {
            Failure::Indeterminate(Refusal::new(
                ErrorClass::Unavailable,
                codes::host::AUDIT_UNAVAILABLE,
                format!("the security trail did not take the change's record: {why}"),
            ))
        })
    }

    /// Runs one grant mutation of `principal` through the transaction (WP-3.6): once per
    /// `(principal, request id)` inside the window, the same request answered with what the
    /// first attempt committed, across a restart; the same request id under another request
    /// refused. `check` validates against the current state once a retry is answered and before
    /// the intent; `apply` is the domain mutation; `reconciled` rebuilds the answer of an
    /// operation recovery committed without one, from the domain's state.
    #[allow(clippy::too_many_arguments)]
    fn transact<T, R>(
        &self,
        domain: &'static str,
        principal: &Principal,
        operation: &'static str,
        action: &'static str,
        mutation: &Mutation,
        request: &R,
        target: Option<String>,
        check: impl FnMut() -> Result<(), Refusal>,
        apply: impl FnMut(&Applying<'_>) -> Result<mutation::Applied<T>, Failure<Refusal>>,
        reconciled: impl FnOnce(OperationId, u64, Option<String>) -> Result<T, Refusal>,
    ) -> Result<T, Refusal>
    where
        T: Serialize + serde::de::DeserializeOwned,
        R: Serialize,
    {
        let mutations = self.mutations()?;
        let request = RequestKey::of(&mutation.idempotency, operation, request)?;
        // Held from here to the answer, across both windows.
        let _in_flight = request
            .as_ref()
            .map(|key| self.replay.begin(principal, &key.request_id))
            .transpose()?;
        // An answer the replay journal recorded before WP-3.6 answers until its window ends.
        if let Some(key) = &request
            && let Some(stored) =
                self.replay
                    .lookup::<T>(principal, &key.request_id, operation, &key.digest)?
        {
            return Ok(stored);
        }
        let outcome = mutations.run_checked(
            Begin {
                domain,
                operation,
                action,
                initiator: Initiator::of(principal),
                request,
                target,
            },
            check,
            apply,
        );
        match outcome {
            Ok(Outcome::Applied(value)) => Ok(value),
            Ok(Outcome::Replayed(value)) => {
                tracing::debug!(
                    event.name = "host.replayed",
                    component = COMPONENT,
                    operation = operation,
                    "a retried mutation was answered from the replay window"
                );
                Ok(value)
            }
            Ok(Outcome::Reconciled {
                operation_id,
                revision,
                target,
            }) => reconciled(operation_id, revision, target),
            Err(error) => Err(refusal_of_mutation(operation, error)),
        }
    }

    /// Returns or rejects an existing mutation before a caller performs external I/O. `None`
    /// means no completed request exists and the caller may do its preparatory work before
    /// entering [`Self::transact`].
    #[allow(clippy::too_many_arguments)]
    fn replayed<T, R>(
        &self,
        domain: &'static str,
        principal: &Principal,
        operation: &'static str,
        action: &'static str,
        mutation: &Mutation,
        request: &R,
        target: Option<String>,
        reconciled: impl FnOnce(OperationId, u64, Option<String>) -> Result<T, Refusal>,
    ) -> Result<Option<T>, Refusal>
    where
        T: Serialize + serde::de::DeserializeOwned,
        R: Serialize,
    {
        let mutations = self.mutations()?;
        let Some(request) = RequestKey::of(&mutation.idempotency, operation, request)? else {
            // Without a key nothing was kept to answer from.
            return Ok(None);
        };
        let _in_flight = self.replay.begin(principal, &request.request_id)?;
        if let Some(stored) =
            self.replay
                .lookup::<T>(principal, &request.request_id, operation, &request.digest)?
        {
            return Ok(Some(stored));
        }
        let begin = Begin {
            domain,
            operation,
            action,
            initiator: Initiator::of(principal),
            request: Some(request),
            target,
        };
        match mutations.replayed::<T, Refusal>(&begin) {
            Ok(Some(Outcome::Replayed(value))) => Ok(Some(value)),
            Ok(Some(Outcome::Reconciled {
                operation_id,
                revision,
                target,
            })) => reconciled(operation_id, revision, target).map(Some),
            Ok(Some(Outcome::Applied(_))) => unreachable!("a lookup cannot apply a mutation"),
            Ok(None) => Ok(None),
            Err(error) => Err(refusal_of_mutation(operation, error)),
        }
    }

    /// Mints the receipt of the operation `operation_id`, which produced `revision`.
    fn receipt(&self, operation_id: OperationId, revision: u64) -> Receipt {
        let recorded = self
            .mutations
            .as_ref()
            .and_then(|mutations| mutations.intent_recorded(&operation_id));
        Receipt {
            operation_id: operation_id.to_string(),
            revision,
            audit: match recorded {
                Some(recorded) => AuditReference {
                    trail: recorded.trail,
                    seq: Some(recorded.seq),
                    digest: Some(recorded.digest.to_string()),
                },
                None => AuditReference {
                    trail: self.trail.clone(),
                    seq: None,
                    digest: None,
                },
            },
        }
    }
}

/// The Plane tree a space's token carries its selectors on, `plane/<plane>`: the Authority Plane
/// gives a destination selectors of its own Plane alone (Identities and permissions, Effective
/// details).
fn plane_of(space: &permguard_core::identifier::PermguardId) -> Resource {
    let kind = space.kind().as_str();
    Resource::plane(kind.strip_suffix("-plane").unwrap_or(kind))
}

/// The refusal of a mutation the engine did not end applied.
fn refusal_of_mutation(operation: &str, error: MutationError<Refusal>) -> Refusal {
    match error {
        MutationError::Refused(refusal) => refusal,
        MutationError::IdempotencyConflict(detail) => Refusal::new(
            ErrorClass::Conflict,
            codes::iam::IDEMPOTENCY_CONFLICT,
            detail,
        ),
        MutationError::InFlight(detail) => Refusal::new(
            ErrorClass::Unavailable,
            codes::host::REQUEST_IN_FLIGHT,
            detail,
        ),
        MutationError::AuditUnavailable(detail) => {
            tracing::error!(
                event.name = "host.audit_unavailable",
                component = COMPONENT,
                operation = operation,
                error = %detail,
                "a security mutation was refused: the audit trail cannot record it"
            );
            Refusal::Api(
                ApiError::new(
                    ErrorClass::Unavailable,
                    codes::host::AUDIT_UNAVAILABLE,
                    "the audit trail cannot record security mutations: nothing was applied",
                )
                .with_internal(detail),
            )
        }
        MutationError::Unrecorded(detail) => {
            tracing::error!(
                event.name = "host.mutation_unrecorded",
                component = COMPONENT,
                operation = operation,
                error = %detail,
                "a Host mutation was applied and its record could not be written"
            );
            Refusal::Api(
                ApiError::new(
                    ErrorClass::Internal,
                    codes::host::MUTATION_UNRECORDED,
                    "the mutation may have been applied and its record could not be written: read \
                     the current state before retrying",
                )
                .with_internal(detail),
            )
        }
        MutationError::Indeterminate(refusal) => {
            let detail = refusal
                .error()
                .map_or_else(|| format!("{refusal:?}"), ToString::to_string);
            tracing::error!(
                event.name = "host.mutation_indeterminate",
                component = COMPONENT,
                operation = operation,
                error = %detail,
                "a Host mutation may have been applied; the next start resolves it"
            );
            Refusal::Api(
                ApiError::new(
                    ErrorClass::Internal,
                    codes::host::MUTATION_UNRECORDED,
                    "the mutation may have been applied and could not be recorded: read the \
                     current state before retrying",
                )
                .with_internal(detail),
            )
        }
        MutationError::Unavailable(detail) => Refusal::Api(
            ApiError::new(
                ErrorClass::Unavailable,
                codes::host::REPLAY_UNAVAILABLE,
                "the mutation journal is unavailable before the mutation: nothing was applied",
            )
            .with_internal(detail),
        ),
        // A backup barrier (WP-7.8): the same request succeeds once the backup ends.
        MutationError::Quiesced(detail) => Refusal::Api(ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            format!("{detail}; nothing was applied"),
        )),
    }
}

/// An admitted caller: the principal it acts as, holding its concurrency permit.
pub(super) struct Admitted<'a> {
    principal: Principal,
    /// Held for the life of the request; dropping it releases the slot.
    _permit: bounds::Permit<'a>,
}

/// What a plan answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    pub plan_id: String,
    /// What the plan changes, `sha256:<hex>`: what each approval names (WP-3.9).
    pub plan_digest: String,
    /// RFC 3339: when the plan can no longer be run.
    pub expires: String,
    /// The revision the plan was made against.
    pub revision: u64,
    /// The receipt the run presents, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
    /// How many principals other than the planner must approve it before it runs.
    pub approvals_required: u64,
}

/// The refusal of a reconciled operation whose answer cannot be rebuilt: said as applied, so the
/// caller reads before it retries.
pub(super) fn unreachable_reconciliation(operation: &str) -> Refusal {
    Refusal::new(
        ErrorClass::Internal,
        codes::host::MUTATION_UNRECORDED,
        format!(
            "`{operation}` was applied before a restart and its answer cannot be rebuilt: read \
             the current state before retrying"
        ),
    )
}

/// `seconds` since the epoch as RFC 3339.
pub fn rfc3339(seconds: u64) -> String {
    permguard_core::time::to_rfc3339(i64::try_from(seconds).unwrap_or(i64::MAX))
}

#[cfg(test)]
pub(crate) mod testing {
    //! A facade over a scratch volume, for the tests of every operation.

    use crate::membership::contracts::{DECISIONS_SHIP, EVENTS_SHIP, POLICY_MIRROR};
    use std::sync::Arc;

    use crate::operations::mutation::Mutations;

    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::authz::{ActorContext, Selector, operations};

    use super::*;
    use crate::authz::PublicGrant;
    use crate::operations::mutation::Projection;
    use permguard_host_core::manifest::Role;
    use permguard_host_core::storage::volume::Volume;

    /// One audit record as the facade's tests read it: action, subject, target and phase.
    pub(crate) type Recorded = (String, String, Option<String>, Option<&'static str>);

    /// The facts of one audit record: its action, and each fact's name and value as text.
    pub(crate) type RecordedFacts = (String, Vec<(String, String)>);

    /// The audit trail of the facade's tests: remembers every record, or refuses them all.
    #[derive(Default)]
    pub(crate) struct Recording {
        pub(crate) events: std::sync::Mutex<Vec<Recorded>>,
        /// The facts of each record that carries any, by action, rendered as text.
        pub(crate) facts: std::sync::Mutex<Vec<RecordedFacts>>,
        /// Every record refused.
        pub(crate) refuse: std::sync::atomic::AtomicBool,
        /// The records of this phase refused.
        pub(crate) refuse_phase: std::sync::Mutex<Option<&'static str>>,
        /// Run once, when the next intent record is written: how a test fails a later step.
        #[allow(clippy::type_complexity)]
        pub(crate) on_intent: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Projection for Recording {
        fn registry(&self) -> &[crate::audit::ActionSchema] {
            crate::audit::REGISTRY
        }

        fn project(&self, event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
            let phase = event.operation().map(|(_, phase)| phase.as_str());
            let refused_phase = *self
                .refuse_phase
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst)
                || (refused_phase.is_some() && refused_phase == phase)
            {
                return Err("the trail is full".to_owned());
            }
            if phase == Some("intent")
                && let Some(hook) = self
                    .on_intent
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
            {
                hook();
            }
            let subject = match event.subject() {
                permguard_core::Subject::Principal(principal) => format!("principal:{principal}"),
                permguard_core::Subject::System(system) => format!("system:{system}"),
                other => other.to_string(),
            };
            if !event.facts().is_empty() {
                self.facts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((
                        event.action().to_owned(),
                        event
                            .facts()
                            .iter()
                            .map(|(name, fact)| {
                                let value = match fact {
                                    permguard_core::Fact::Text(text) => (*text).to_owned(),
                                    permguard_core::Fact::Uint(value) => value.to_string(),
                                    permguard_core::Fact::Bool(value) => value.to_string(),
                                };
                                ((*name).to_owned(), value)
                            })
                            .collect(),
                    ));
            }
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((
                    event.action().to_owned(),
                    subject,
                    event.target().map(str::to_owned),
                    phase,
                ));
            Ok(())
        }
    }

    pub(crate) fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-host-api-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        dir
    }

    /// The workload of `platform` the test caller `name` stands for: its
    /// name in the characters an identifier takes.
    pub(crate) fn principal(name: &str) -> Principal {
        if let Ok(principal) = Principal::of_subject("https://authority.test", name) {
            return principal;
        }
        let segment: String = name
            .strip_prefix("permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/")
            .unwrap_or(name)
            .chars()
            .map(|c| match c {
                'a'..='z' | '0'..='9' => c,
                'A'..='Z' => c.to_ascii_lowercase(),
                _ => '-',
            })
            .collect();
        Principal::of_subject(
            "https://authority.test",
            &format!(
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/x{segment}"
            ),
        )
        .expect("a principal")
    }

    /// The bearer of a token of the Authority Plane holding `scopes`.
    /// The test's Control Plane space, as `keys::ring::testing::spaces` attests it.
    pub(crate) const CONTROL_PLANE: &str =
        "permguard://cluster.local/global/local-region/platform/control-plane/local";
    /// The test's Data Plane space.
    pub(crate) const DATA_PLANE: &str =
        "permguard://cluster.local/global/local-region/platform/data-plane/local";

    /// `actor` with its token for the space whose set `ring` is, or for the Host for a Host ring:
    /// what a call about that ring asks.
    pub(crate) fn toward_ring(actor: &Actor, ring: &str) -> Actor {
        let audience = match permguard_host_core::rings::space_of(ring) {
            Some(space) if space == crate::keys::ring::testing::CONTROL_SPACE => CONTROL_PLANE,
            Some(space) if space == crate::keys::ring::testing::DATA_SPACE => DATA_PLANE,
            Some(_) => "permguard://cluster.local/global/local-region/platform/authority-plane",
            None => HOST,
        };
        match actor {
            Actor::Authenticated(context) => match context.token() {
                Some(grant) => {
                    let mut grant = grant.clone();
                    grant.audience = audience.to_owned();
                    Actor::Authenticated(ActorContext::of_token(
                        context.authorization_principal().clone(),
                        grant,
                    ))
                }
                None => actor.clone(),
            },
            _ => actor.clone(),
        }
    }

    /// The Host a test's tokens are for, `…/host/<host_id>`: what a call about the Host's own asks.
    pub(crate) const HOST: &str = "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";

    pub(crate) fn bearer(
        name: &str,
        scopes: Vec<permguard_core::authz::AuthorizationDetail>,
    ) -> Actor {
        bearer_toward(name, scopes, HOST)
    }

    /// [`bearer`], its token for `audience`: a space's identifier for a call about that space.
    pub(crate) fn bearer_toward(
        name: &str,
        scopes: Vec<permguard_core::authz::AuthorizationDetail>,
        audience: &str,
    ) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            principal(name),
            permguard_core::authz::TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                details: scopes,
                audience: audience.to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                jti: format!("jti-of-{name}"),
                list_uri: "https://authority.test/authority/v1/status-lists/l".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        ))
    }

    std::thread_local! {
        /// The scopes each test caller's token holds, by name: a test thread's own.
        static GRANTED: std::cell::RefCell<std::collections::BTreeMap<String, Vec<permguard_core::authz::AuthorizationDetail>>> =
            std::cell::RefCell::default();
    }

    /// Adds `operations` on `selector` to the scopes `name`'s token holds from now on.
    pub(crate) fn grant_to(name: &str, operations: &[&str], selector: &str) {
        let scope = permguard_core::authz::AuthorizationDetail {
            actions: operations.iter().map(|op| (*op).to_owned()).collect(),
            selector: Selector::parse(selector).expect("a selector"),
        };
        GRANTED.with(|granted| {
            granted
                .borrow_mut()
                .entry(name.to_owned())
                .or_default()
                .push(scope);
        });
    }

    /// The caller `name`, its token holding what [`grant_to`] gave it: nothing by default, so
    /// refused `403` by every route.
    pub(crate) fn actor(name: &str) -> Actor {
        let scopes =
            GRANTED.with(|granted| granted.borrow().get(name).cloned().unwrap_or_default());
        bearer(name, scopes)
    }

    pub(crate) const ADMIN: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/admin";

    /// A facade whose administrator's token holds every Host operation, on a volume that
    /// outlives the test (the claim is leaked on purpose: the store keeps the directory open).
    pub(crate) fn facade(tag: &str) -> HostApi {
        // `host.operations` signs the plan receipts (WP-3.9).
        facade_with(tag, vec![permguard_host_core::rings::HOST_OPERATIONS])
    }

    /// Changes the side `at` of `api`, which the Host then asks as one made with the change.
    pub(crate) fn change_side(
        api: &mut HostApi,
        at: usize,
        change: impl FnOnce(&mut members::MembershipService),
    ) {
        let mut side = api.memberships[at].as_ref().clone();
        change(&mut side);
        let mut sides = api.memberships.clone();
        sides[at] = Arc::new(side);
        give_sides(api, sides);
    }

    /// Gives `api` the membership sides `sides`, as one made with them.
    pub(crate) fn give_sides(api: &mut HostApi, sides: Vec<Arc<members::MembershipService>>) {
        let declared = Arc::new(members::Declared::new(
            sides.clone(),
            api.identity.clone(),
            Arc::clone(&api.keys),
            api.assurance.profile.clone(),
            Arc::clone(&api.time),
        ));
        api.memberships = sides;
        api.declared = Arc::clone(&declared);
        api.peers = Arc::clone(&declared) as _;
        api.prover = declared.prover();
        api.reset = Arc::clone(&declared) as _;
        api.degraded = vec![Arc::new(move || declared.degraded())];
    }

    /// `receipt` with its signature's last byte changed: the same plan, not the bytes the plan
    /// step answered.
    pub(crate) fn tampered(receipt: &str) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut bytes = URL_SAFE_NO_PAD.decode(receipt).expect("a receipt");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// A well-formed receipt of a plan nobody made.
    pub(crate) fn unknown_receipt() -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let receipt = crate::operations::plan::PlanReceipt {
            plan_id: [0x11; 16],
            operation: crate::operations::plan::KEYS_REVOKE.to_owned(),
            target: "nothing".to_owned(),
            revision: 0,
            principal: ADMIN.to_owned(),
            plan_digest: crate::operations::plan::plan_digest(
                crate::operations::plan::KEYS_REVOKE,
                "nothing",
                0,
                &[],
            ),
            expires: u64::MAX >> 2,
            nonce: [0; 16],
            approvals_required: 0,
            host_id: permguard_core::identifier::HostId::from_bytes([0; 16]),
            created_at: 0,
            issuer: None,
        };
        let envelope = permguard_objects::cose::Sign1::sign_with(
            permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
            permguard_core::domains::protected::OPERATION_PLAN,
            b"host.operations:none",
            receipt.encode().expect("encodes"),
            |_| Ok(vec![0; 64]),
        )
        .expect("an envelope")
        .encode()
        .expect("encodes");
        URL_SAFE_NO_PAD.encode(envelope)
    }

    pub(crate) fn facade_with(tag: &str, rings: Vec<&'static str>) -> HostApi {
        let root = scratch(tag);
        let (api, _, volume) = reopen(&root, rings);
        std::mem::forget(volume);
        api
    }

    /// Opens, or reopens, a facade on `root`, so a test can watch what survives a restart: the
    /// volume is handed back, and dropping it releases the lock for the next open.
    pub(crate) fn reopen(
        root: &std::path::Path,
        rings: Vec<&'static str>,
    ) -> (HostApi, Arc<Mutations>, Volume) {
        reopen_with(root, rings, Arc::new(Recording::default()))
    }

    /// [`reopen`], recording the audit trail in `trail`.
    pub(crate) fn reopen_with(
        root: &std::path::Path,
        rings: Vec<&'static str>,
        trail: Arc<Recording>,
    ) -> (HostApi, Arc<Mutations>, Volume) {
        let volume =
            Volume::claim(root, AssuranceProfile::Development).expect("the volume is claimed");
        let time = Arc::new(crate::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let mutations = Arc::new(
            Mutations::open(&volume, trail, Arc::clone(&time)).expect("the mutation journal opens"),
        );
        let provider: Arc<dyn permguard_host_core::keys::KeyProvider> =
            Arc::new(crate::keys::FileKeyProvider::new(
                crate::identity::directories(&volume)
                    .expect("the identity")
                    .1,
            ));
        // A reset provisions the next identity in the same `keys/`, under the file provider.
        let keys = crate::identity::directories(&volume)
            .expect("the identity")
            .1
            .path()
            .to_path_buf();
        let provisioner: crate::identity::reset::Provisioner = Arc::new(move |_| {
            Ok(Arc::new(crate::keys::FileKeyProvider::new(
                permguard_host_core::storage::Dir::open(&keys)?,
            ))
                as Arc<dyn permguard_host_core::keys::KeyProvider>)
        });
        let identity = Arc::new(
            if crate::identity::is_provisioned(&volume).expect("read") {
                crate::identity::Identity::open(&volume, provider)
            } else {
                crate::identity::Identity::provision(
                    &volume,
                    provider,
                    crate::identity::Suite::Ed25519Sha256V1,
                    permguard_core::time::unix_now(),
                    permguard_core::time::unix_now() * 1000,
                )
            }
            .expect("the identity opens")
            .with_provisioner(provisioner),
        );
        mutations
            .recover(&crate::identity::Identities(&identity))
            .expect("the identity recovers");
        // The rings a test asks for, each on the volume and bound by the identity (WP-3.1).
        let rings: Vec<Arc<crate::keys::ring::Ring>> = rings
            .into_iter()
            .map(|id| {
                let ring = Arc::new(
                    crate::keys::ring::Ring::open(
                        &volume,
                        id,
                        crate::identity::Suite::Ed25519Sha256V1,
                        crate::keys::ring::Policy {
                            publish_ahead: std::time::Duration::from_secs(600),
                            rotate_every: std::time::Duration::from_secs(3600),
                            retain: std::time::Duration::from_secs(7200),
                        },
                        Arc::clone(&time),
                    )
                    .expect("the ring opens")
                    .with_binder(identity.clone()),
                );
                permguard_core::KeyManager::maintain(ring.as_ref())
                    .expect("the ring is maintained");
                ring
            })
            .collect();
        let registry = crate::keys::registry::Registry::new(Some(Arc::clone(&identity)), rings);
        mutations
            .recover(&registry)
            .expect("the key mutations recover");
        let memberships = crate::membership::Store::open(
            &volume,
            crate::membership::sides::testing::SPACE,
            Arc::new(crate::membership::contracts::testing::known()),
        )
        .expect("the memberships open");
        mutations
            .recover(&crate::membership::Memberships(&memberships))
            .expect("the membership mutations recover");
        let (replay, _) =
            replay::files::FileReplay::open(&volume, permguard_core::time::unix_now())
                .expect("the replay journal opens");
        let replay = Replay::new(std::sync::Arc::new(replay));
        mutations
            .recover(&replay)
            .expect("the plans' mutations recover");
        let authorization = Arc::new(Authorization::public_only(&[PublicGrant::new(
            &[operations::KEYS_READ],
            Selector::exactly(Resource::host()),
        )]));
        let api = HostApi::new(Composition {
            authorization,
            replay,
            keys: Arc::new(registry),
            health: Health::new(),
            assurance: Assurance::of(
                &permguard_core::assurance::Assurance::new(
                    permguard_core::assurance::AssuranceProfile::Development,
                    [],
                )
                .report(&[]),
            ),
            effective: Effective {
                revision: 0,
                settings: Vec::new(),
                public_grants: Vec::new(),
            },
            trail: "audit".to_owned(),
            mutations: Some(Arc::clone(&mutations) as _),
            identity: Some(identity),
            time,
            peer_sessions: sessions::PeerSessions::none(),
            listeners: vec![permguard_core::ListenerReport::of(
                permguard_core::listener::OPERATIONS_LISTENER,
                permguard_core::ListenerClass::Operations,
                Some(
                    &permguard_core::TlsSettings::new("c", "k")
                        .with_client_auth(permguard_core::ClientAuth::Credential),
                ),
                false,
            )],
            audit: None,
            memberships: vec![Arc::new(members::MembershipService {
                space: crate::membership::sides::testing::space(),
                // The Control Plane the facade's Data Plane follows, `dataPlane.control`.
                control: Some(permguard_core::planes::settings::FollowedControl {
                    url: "https://coordinator:7443".to_owned(),
                    identifier: permguard_core::identifier::PermguardId::parse(
                        crate::session::testing::CONTROL_PLANE,
                    )
                    .expect("an identifier"),
                }),
                store: memberships,
                // The coordinator's Planes consume shipped decisions and events and provide the
                // mirror, as a Control Plane declares (WP-4.4, WP-6.2c1).
                contracts: Arc::new(crate::membership::contracts::testing::acting([
                    (DECISIONS_SHIP.task_type, Role::Coordinator),
                    (EVENTS_SHIP.task_type, Role::Coordinator),
                    (POLICY_MIRROR.task_type, Role::Coordinator),
                ])),
                connector: None,
                // A fixed policy and a verifier that checks its nonce: tasks requiring none of
                // these controls are untouched (WP-4.2).
                appraisal: crate::membership::appraisal::tests::appraisal(),
                live: Arc::default(),
                shipping: None,
                importing: None,
            })],
        });
        // The test's spaces, whose sets a ring of a space names.
        let api = api.with_spaces(crate::keys::ring::testing::spaces());
        (api, mutations, volume)
    }

    /// The administrator: every operation on the Host, and what [`grant_to`] added.
    pub(crate) fn admin() -> Actor {
        admin_toward(HOST)
    }

    /// [`admin`], its token for `audience`: a space's identifier for a call about that space.
    pub(crate) fn admin_toward(audience: &str) -> Actor {
        let every = || {
            operations::ALL
                .iter()
                .map(|operation| (*operation).to_owned())
                .collect()
        };
        // The Host's own operations, and those a membership grant asks, and its reading, on the
        // Planes' trees.
        let mut scopes = vec![permguard_core::authz::AuthorizationDetail {
            actions: every(),
            selector: Selector::under(Resource::host()),
        }];
        // Toward a space, its key set read on its Plane, the selector the Authority Plane gives a
        // token toward that space.
        if let Ok(space) = permguard_core::identifier::PermguardId::parse(audience)
            && space.kind() != permguard_core::identifier::Kind::Host
        {
            scopes.push(permguard_core::authz::AuthorizationDetail {
                actions: [operations::KEYS_READ.to_owned()].into(),
                selector: Selector::under(super::plane_of(&space)),
            });
        }
        scopes.extend(["plane/control/*", "plane/data/*"].map(|selector| {
            permguard_core::authz::AuthorizationDetail {
                actions: [
                    operations::MEMBERS_GRANT,
                    operations::MEMBERS_APPROVE,
                    operations::MEMBERS_REVOKE,
                    operations::MEMBERSHIP_READ,
                ]
                .map(str::to_owned)
                .into(),
                selector: Selector::parse(selector).expect("a selector"),
            }
        }));
        scopes.extend(
            GRANTED.with(|granted| granted.borrow().get(ADMIN).cloned().unwrap_or_default()),
        );
        bearer_toward(ADMIN, scopes, audience)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::testing::{actor, admin, facade, facade_with};
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use permguard_core::identifier::PermguardId;

    /// An idempotency key is optional, and bounded and printable when given.
    #[test]
    fn an_idempotency_key_is_optional_bounded_and_printable() {
        let keyed = |key: &str| Mutation {
            idempotency: Idempotency::keyed(key),
            expected_revision: None,
        };
        assert_eq!(keyed("r-1").validated().expect("fits"), Some("r-1"));
        let none = Mutation {
            idempotency: Idempotency::none(),
            expected_revision: None,
        };
        assert_eq!(none.validated().expect("none"), None);
        for bad in ["x".repeat(MAX_REQUEST_ID_BYTES + 1), "a\u{7}b".to_owned()] {
            let refused = keyed(&bad).validated().expect_err("refused");
            let error = refused.error().expect("a domain refusal");
            assert_eq!(error.code(), codes::common::INVALID_ARGUMENT);
            assert_eq!(error.http_status(), 400);
        }
    }

    /// `permguard host credential show` (`req1-iam-community.md` Run a Plane with its
    /// credential): each space's credential, the Host's first, under `identity.read`, with its
    /// identifier, its source, its authority, its expiry and its `x5t#S256`.
    #[test]
    fn the_credentials_are_listed_under_identity_read() {
        use crate::credential::{KeyAt, Source, SpaceCredential};

        let dir = std::env::temp_dir().join(format!(
            "permguard-host-api-credentials-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch");
        let identifier = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "dp-01");
        params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(identifier).expect("a URI"),
        ));
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let certificate = params.self_signed(&key).expect("signed");
        let path = dir.join("data-plane.pem");
        std::fs::write(&path, certificate.pem()).expect("written");
        let plane_id = permguard_host_core::ids::PlaneId::from_bytes([7; 16]);
        let api = facade("credentials").with_credentials(vec![
            SpaceCredential {
                space: None,
                identifier: PermguardId::parse(
                    "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
                )
                .expect("the Host"),
                source: Source::Svid {
                    socket: "unix:///run/spire/sockets/agent.sock".to_owned(),
                    id: "spiffe://acme.com/global/eu-west-1/platform/host/h".to_owned(),
                },
            },
            SpaceCredential {
                space: Some(plane_id),
                identifier: PermguardId::parse(identifier).expect("the Data Plane"),
                source: Source::Files {
                    certificate: path.clone(),
                    chain: None,
                    key: KeyAt::File(dir.join("data-plane.key")),
                },
            },
        ]);
        let refused = api
            .credentials(&actor("spiffe://acme/nobody"))
            .expect_err("no grant");
        assert!(matches!(refused, Refusal::Denied(denial) if denial.http_status() == 403));
        let listed = api.credentials(&admin()).expect("served").credentials;
        assert_eq!(listed.len(), 2);
        assert_eq!(
            (listed[0].space.as_str(), listed[0].kind.as_str()),
            ("host", "svid")
        );
        assert_eq!(
            listed[0].spiffe_id.as_deref(),
            Some("spiffe://acme.com/global/eu-west-1/platform/host/h")
        );
        assert_eq!((&listed[0].expires, &listed[0].x5t_s256), (&None, &None));
        let data = &listed[1];
        assert_eq!(data.space, plane_id.to_string());
        assert_eq!(data.identifier, identifier);
        assert_eq!(
            (data.kind.as_str(), data.key.as_deref()),
            ("files", Some("file"))
        );
        assert_eq!(data.issuer.as_deref(), Some("dp-01"), "self-signed: itself");
        let der = certificate.der().to_vec();
        assert_eq!(
            data.x5t_s256.as_deref(),
            Some(
                URL_SAFE_NO_PAD
                    .encode(ring::digest::digest(&ring::digest::SHA256, &der))
                    .as_str()
            )
        );
        assert!(data.expires.as_deref().is_some_and(|at| at.ends_with('Z')));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_ring_bindings_are_read_under_identity_read() {
        let api = facade_with("bindings", vec![crate::keys::ring::testing::DATA_ATTEST]);
        let refused = api
            .ring_bindings(&actor("spiffe://acme/nobody"))
            .expect_err("no grant");
        assert!(matches!(refused, Refusal::Denied(denial) if denial.http_status() == 403));
        let refused = api.ring_bindings(&Actor::Anonymous).expect_err("nobody");
        assert!(matches!(refused, Refusal::Denied(denial) if denial.http_status() == 401));
        let bindings = api.ring_bindings(&admin()).expect("served");
        assert_eq!(bindings.bindings.len(), 1);
        assert_eq!(
            bindings.bindings[0].ring,
            crate::keys::ring::testing::DATA_ATTEST
        );
        assert_eq!(bindings.bindings[0].epoch, 1);
    }
}
