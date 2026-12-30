// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The server side of NOTP: negotiation, ingest, and the commit acceptance
//! invariants — every check the specification lists, run in full on what is
//! actually on disk, fail-closed. Transports call this and shape answers;
//! nothing here knows HTTP or gRPC.

use std::collections::{BTreeMap, BTreeSet};

use crate::store::{Landed, LedgerStore, RefState, RefUpdate, StoreError};
use crate::transfer;
use permguard_core::codes;
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use permguard_notp::*;
use permguard_objects::digest::Digest;
use permguard_objects::grammar;
use permguard_objects::limits;
use permguard_objects::object::{self, Commit, Kind, Object, Tree};
use permguard_objects::policy_id::{self, ResolvedId};
use permguard_objects::statement::HeadStatement;

use permguard_languages::registry;
pub use permguard_languages::registry::{
    ENGINE_NAME, ENGINE_VERSION, MEDIA_TYPE_MANIFEST, MEDIA_TYPE_POLICY_CEDAR,
    MEDIA_TYPE_POLICY_REGO, MEDIA_TYPE_SCHEMA_CEDAR, provided_runtimes,
};
use permguard_objects::policy_id::POLICY_FAMILY_PREFIX;
pub use permguard_objects::policy_id::{
    ANNOTATION_POLICY_ALIAS, ANNOTATION_POLICY_ID, ANNOTATION_POLICY_KIND,
};

/// The well-known root entry holding the manifest.
const MANIFEST_ENTRY: &str = "manifest";

/// A hard stop on history walks, far above any real ledger: a corrupted
/// predecessor loop must terminate, not spin.
const MAX_HISTORY_WALK: usize = 1_000_000;

/// The aggregate bounds one deployment enforces — configuration, not model.
#[derive(Debug, Clone, Copy)]
pub struct EngineLimits {
    /// Advertised in every negotiate response, per transport.
    pub max_batch_bytes: u64,
    pub max_batch_objects: u64,
    /// The caps of one push delta, preflight at negotiate and re-enforced at commit.
    pub max_push_objects: u64,
    pub max_push_bytes: u64,
    /// The storage quota of one ledger, checked atomically at upload.
    pub ledger_quota_bytes: u64,
}

/// The identity of the ledger being served, for the signed statement.
#[derive(Debug, Clone)]
pub struct LedgerIdentity {
    /// The tenant of its zone.
    pub tenant: permguard_core::identifier::Tenant,
    pub zone_id: ZoneId,
    pub ledger_id: LedgerId,
}

/// Signs head statements: given the statement, returns the COSE envelope.
/// The engine never holds a key; the composition root decides what signs.
pub type HeadSigner<'a> = &'a dyn Fn(&HeadStatement) -> std::result::Result<Vec<u8>, EngineError>;

/// Why the engine refused — the vocabulary transports map onto the taxonomy.
#[derive(Debug)]
pub enum EngineError {
    /// The request breaks a rule of the model or the protocol.
    Validation { code: &'static str, message: String },
    /// The ref moved, or a creation raced: carries what is current.
    Conflict { current: Option<RefState> },
    /// A transfer session refused the message: unknown, ended, or bound to something else.
    Transfer { code: &'static str, message: String },
    /// The ref update was applied, or may have been, and its record could not be written: the
    /// caller reads the state before retrying.
    Unrecorded { detail: String },
    /// The audit trail cannot record a security mutation: nothing was applied.
    AuditUnavailable { detail: String },
    /// The mutation journal could not be written: nothing was applied.
    MutationsUnavailable { detail: String },
    /// A backup barrier holds new mutations (WP-7.8): nothing was applied, and the push succeeds
    /// once the backup ends.
    Quiesced { detail: String },
    /// The same request id is in flight: retried once it has answered (BUG-0169).
    InFlight { detail: String },
    /// Nothing answers: an absent ref, an absent object.
    NotFound { what: String },
    /// A quota refused the work.
    Unavailable { message: String },
    /// The head statement cannot be signed now and can later: the Host's clock is in anomaly
    /// (WP-2.12), or the ring is not ready yet.
    SigningUnavailable { message: String },
    /// The store did not answer: nothing was applied by this request, and a retry later is
    /// reasonable (BUG-0452).
    StoreUnavailable { detail: String },
    /// The store or the signer failed.
    Internal { detail: String },
    /// The tenant's fence, read where the ref update commits, no longer serves the push: nothing
    /// was applied (`req1-iam-community.md`, Tenants).
    Fenced(permguard_core::fence::Fenced),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Validation { code, message } => write!(f, "{code}: {message}"),
            EngineError::Conflict { .. } => write!(f, "the ref moved: compare-and-swap conflict"),
            EngineError::Transfer { code, message } => write!(f, "{code}: {message}"),
            EngineError::Unrecorded { detail } => {
                write!(
                    f,
                    "the ref update may have landed and was not recorded: {detail}"
                )
            }
            EngineError::AuditUnavailable { detail } => {
                write!(f, "the audit trail cannot record the ref update: {detail}")
            }
            EngineError::MutationsUnavailable { detail } => {
                write!(f, "the mutation journal is unavailable: {detail}")
            }
            EngineError::Quiesced { detail } | EngineError::InFlight { detail } => {
                write!(f, "{detail}")
            }
            EngineError::NotFound { what } => write!(f, "not found: {what}"),
            EngineError::Unavailable { message } => write!(f, "refused by quota: {message}"),
            EngineError::SigningUnavailable { message } => {
                write!(f, "signing is unavailable: {message}")
            }
            EngineError::StoreUnavailable { detail } => {
                write!(f, "the ledger store does not answer: {detail}")
            }
            EngineError::Internal { detail } => write!(f, "internal: {detail}"),
            EngineError::Fenced(fenced) => write!(
                f,
                "the tenant `{}` is fenced `{}`: the push is not served",
                fenced.tenant, fenced.state
            ),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<StoreError> for EngineError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict { current } => EngineError::Conflict { current },
            StoreError::Object(e) => EngineError::Validation {
                code: permguard_core::codes::notp::OBJECT_REJECTED,
                message: e.to_string(),
            },
            StoreError::Grammar(e) => EngineError::Validation {
                code: permguard_core::codes::notp::GRAMMAR,
                message: e.to_string(),
            },
            StoreError::Corrupt { digest } => EngineError::Internal {
                detail: format!("stored object {digest} is corrupt"),
            },
            StoreError::Incompatible { found } => EngineError::Internal {
                detail: format!("the store layout is `{found}`; this build speaks another"),
            },
            StoreError::Unavailable { detail } => EngineError::StoreUnavailable { detail },
            StoreError::Backend { detail } => EngineError::Internal { detail },
            StoreError::Fenced(fenced) => EngineError::Fenced(fenced),
        }
    }
}

/// The alias annotation must mirror the source: both present and equal, or both absent — the tree
/// never says something the file does not. A source whose alias the language refuses, two of them
/// or one outside the identity grammar, is refused first, before identity resolution reads it.
/// Answers the declared alias.
fn alias_mirrors(
    path: &str,
    media_type: &str,
    source: &[u8],
    annotated: Option<&String>,
) -> Result<Option<String>> {
    let declared = declared_alias(media_type, source).map_err(|why| {
        invalid(
            permguard_core::codes::notp::POLICY_ALIAS_REJECTED,
            format!("the policy `{path}` declares an alias this ledger refuses: {why}"),
        )
    })?;
    match (&declared, annotated) {
        (Some(held), Some(alias)) if held == alias => Ok(declared),
        (None, None) => Ok(None),
        _ => Err(invalid(
            permguard_core::codes::notp::POLICY_ALIAS_MISMATCH,
            format!(
                "the policy `{path}` annotates an alias that does not mirror the source's @alias"
            ),
        )),
    }
}

/// A transfer session refusal with its stable code.
fn transfer_refusal(code: &'static str, message: impl Into<String>) -> EngineError {
    EngineError::Transfer {
        code,
        message: message.into(),
    }
}

fn unknown_transfer() -> EngineError {
    transfer_refusal(
        codes::notp::TRANSFER_UNKNOWN,
        "no transfer of this ledger has this id for this caller",
    )
}

/// The digest a push session binds: the request, its closure sorted and its request id left out,
/// so the same push reordered is the same push.
fn push_parameters(request: &NegotiatePushRequest) -> Result<Digest> {
    let mut closure = request.closure.clone();
    closure.sort_by(|a, b| a.digest.cmp(&b.digest).then(a.size.cmp(&b.size)));
    let normalized = NegotiatePushRequest {
        r#ref: request.r#ref.clone(),
        new_head: request.new_head.clone(),
        expected_ref: request.expected_ref.clone(),
        closure,
        request_id: "-".to_owned(),
    };
    Ok(Digest::compute(&normalized.encode().map_err(|error| {
        EngineError::Internal {
            detail: format!("encoding a push's parameters: {error}"),
        }
    })?))
}

fn invalid(code: &'static str, message: impl Into<String>) -> EngineError {
    EngineError::Validation {
        code,
        message: message.into(),
    }
}

type Result<T> = std::result::Result<T, EngineError>;

/// Validate one blob at ingest — the model rule, mapped onto the engine's
/// error vocabulary.
pub fn validate_blob(media_type: &str, data: &[u8]) -> Result<()> {
    registry::validate_blob(media_type, data).map_err(|refused| EngineError::Validation {
        code: refused.code,
        message: refused.message,
    })
}

/// The alias a policy source declares — see [`registry::declared_alias`].
pub fn declared_alias(
    media_type: &str,
    source: &[u8],
) -> std::result::Result<Option<String>, String> {
    registry::declared_alias(media_type, source)
}

/// The old head of the state a push names, `(counter, ref_digest)`: `None` for a creation. A state
/// that is not the current one is a conflict, carrying what is current.
fn expected_head(
    expected: Option<&ExpectedRef>,
    current: Option<RefState>,
) -> Result<Option<Digest>> {
    match (expected, &current) {
        (None, None) => Ok(None),
        (Some(expected), Some(state))
            if expected.counter == state.counter
                && expected.digest == crate::store::ref_digest(state)? =>
        {
            Ok(Some(state.head.clone()))
        }
        _ => Err(EngineError::Conflict { current }),
    }
}

/// The NOTP engine over one ledger's store.
pub struct Engine<'a> {
    pub store: &'a dyn LedgerStore,
    pub identity: LedgerIdentity,
    /// The `host_id` of the Control Plane Host whose ring signs this ledger's head statements.
    pub authority: HostId,
    /// The signing ring's epoch and key-set digest now: a cached statement bound to another is
    /// signed again. The signer binds the ring it signs under whatever is named here.
    pub ring: (u64, Digest),
    pub limits: EngineLimits,
    /// What this deployment has opted into among the provisional contracts.
    ///
    /// Ingest is one of the three places that asks the manifest gate — the CLI at validate, this
    /// engine at push, every data plane at load — and it is the one that decides what gets
    /// *stored*. A plane that has not enabled a provisional runtime must refuse the push rather
    /// than accept a ledger it will then refuse to serve.
    pub enabled: permguard_languages::registry::Enabled,
    /// Where a head statement's `signed_at` comes from: the signing ring's time, which for a ring
    /// the Host hands out is the Host's time guard (WP-2.12). Sessions expire on it too.
    pub clock: &'a dyn permguard_core::time::Clock,
    /// The authorization principal of the caller: what a transfer session is bound to.
    pub caller: String,
    /// How long a session stays open, and how long a closed one keeps its pins and answer.
    pub transfer: TransferPolicy,
    /// The Host's security mutation transaction for the ref updates (WP-3.6).
    pub mutations: &'a permguard_host::composition::MutationHandle,
}

/// The `security` action a ref update records at each of its phases.
pub const LEDGER_PUSHED: &str = "ledger.pushed";

/// The lifetimes of a transfer session (WP-7.12; owner decision of 2026-10-14).
#[derive(Debug, Clone, Copy)]
pub struct TransferPolicy {
    /// `notp.transfer_ttl`.
    pub ttl: std::time::Duration,
    /// `storage.gc.grace`.
    pub grace: std::time::Duration,
}

/// What one partition's walk gathers for the set-level semantic check: every
/// policy's verbatim bytes and every schema's, each named by its entry path so
/// a refusal can cite the file the author will look for.
#[derive(Default)]
struct PartitionSources {
    policies: Vec<(String, Vec<u8>)>,
    schemas: Vec<(String, Vec<u8>)>,
    /// The typed artifacts, by registered type name, each with the entry path it was found at.
    ///
    /// The generalisation of `schemas`: a runtime with an action schema, an event schema and a
    /// macro library cannot say which of the three it means through a single `Option`, and a
    /// bundle check handed one of them would be checking something no plane will serve.
    artifacts: BTreeMap<&'static str, Vec<(String, Vec<u8>)>>,
}

impl Engine<'_> {
    // ---- negotiation ----

    /// Push negotiation: preflight the declared delta, open (or resume) the transfer session
    /// that reserves its bytes and pins its closure, answer what is missing.
    ///
    /// The same caller, request id and parameters resume the session they opened, which answers
    /// what is still missing; the same request id with other parameters is `transfer_mismatch`.
    pub fn negotiate_push(&self, request: &NegotiatePushRequest) -> Result<NegotiatePushResponse> {
        grammar::validate_ref_name(&request.r#ref)
            .map_err(|e| invalid(codes::notp::GRAMMAR, e.to_string()))?;
        self.not_quiesced()?;
        if request.closure.len() as u64 > self.limits.max_push_objects {
            return Err(EngineError::Unavailable {
                message: format!(
                    "the push declares more than {} objects",
                    self.limits.max_push_objects
                ),
            });
        }
        // A push that names a state that is no longer current learns it before it uploads; a
        // retry of a commit that already landed is not one.
        let current = self.store.read_ref(&request.r#ref)?;
        if current
            .as_ref()
            .is_none_or(|state| state.head != request.new_head)
        {
            expected_head(request.expected_ref.as_ref(), current)?;
        }
        let declared_bytes = request
            .closure
            .iter()
            .map(|c| c.size)
            .fold(0u64, u64::saturating_add);
        if declared_bytes > self.limits.max_push_bytes {
            return Err(EngineError::Unavailable {
                message: format!(
                    "the push declares more than {} bytes",
                    self.limits.max_push_bytes
                ),
            });
        }
        let parameters = push_parameters(request)?;
        let now = self.now();
        let transfers = self.store.transfers()?;
        transfers.sweep(now, self.transfer.grace)?;
        let session = match transfers.find_request(
            &self.caller,
            transfer::Direction::Push,
            &request.request_id,
        )? {
            Some(session) if session.parameters != parameters => {
                return Err(transfer_refusal(
                    codes::notp::TRANSFER_MISMATCH,
                    "this request id opened a transfer with other parameters",
                ));
            }
            Some(session) if session.state == transfer::State::Open => session,
            Some(session) if session.state == transfer::State::Committed => session,
            Some(_) => {
                return Err(transfer_refusal(
                    codes::notp::TRANSFER_EXPIRED,
                    "the transfer this request opened has ended: negotiate with a new request id",
                ));
            }
            None => {
                let open = transfers.list()?;
                self.admit(&open, now, transfer::Direction::Push)?;
                // The quota counts what the ledger holds and what every open push may still
                // land: a reservation is made before a byte of it arrives.
                let used = self.ledger_bytes()?;
                let reserved = transfers.reserved()?;
                if used.saturating_add(reserved).saturating_add(declared_bytes)
                    > self.limits.ledger_quota_bytes
                {
                    return Err(EngineError::Unavailable {
                        message: "the ledger storage quota cannot reserve this push".to_string(),
                    });
                }
                let mut pins: Vec<Digest> =
                    request.closure.iter().map(|c| c.digest.clone()).collect();
                pins.sort();
                pins.dedup();
                let session = transfer::Session {
                    transfer_id: self.transfer_id()?,
                    direction: transfer::Direction::Push,
                    principal: self.caller.clone(),
                    authority_host_id: self.authority,
                    zone: self.identity.zone_id,
                    ledger: self.identity.ledger_id,
                    r#ref: request.r#ref.clone(),
                    request_id: request.request_id.clone(),
                    parameters,
                    new_head: Some(request.new_head.clone()),
                    expected_ref: request.expected_ref.clone(),
                    max_batch_bytes: self.limits.max_batch_bytes,
                    max_batch_objects: self.limits.max_batch_objects,
                    reservation: declared_bytes,
                    landed: 0,
                    expiry: now.saturating_add(self.transfer.ttl.as_secs()),
                    state: transfer::State::Open,
                    closed_at: None,
                    pins,
                    result: None,
                };
                transfers.put(&session)?;
                session
            }
        };
        let missing = request
            .closure
            .iter()
            .filter(|claim| !self.store.has_object(&claim.digest))
            .map(|claim| claim.digest.clone())
            .collect();
        // Raw at this layer: the transport facade stamps the negotiated
        // compression, the engine only ever sees canonical bytes.
        Ok(NegotiatePushResponse {
            missing,
            max_batch_bytes: session.max_batch_bytes,
            max_batch_objects: session.max_batch_objects,
            compression: None,
            transfer_id: session.transfer_id,
            reservation: session.reservation,
            expiry: session.expiry,
        })
    }

    /// Ingest one batch into the open push session it names: canonical, within limits, media
    /// types validated, idempotent, each object one the session declared, and inside what the
    /// session reserved.
    pub fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse> {
        self.not_quiesced()?;
        if request.objects.len() as u64 > self.limits.max_batch_objects {
            return Err(invalid(
                permguard_core::codes::stream::BATCH_REJECTED,
                "more objects than the advertised batch limit",
            ));
        }
        let batch_bytes: u64 = request.objects.iter().map(|o| o.len() as u64).sum();
        if batch_bytes > self.limits.max_batch_bytes {
            return Err(invalid(
                permguard_core::codes::stream::BATCH_REJECTED,
                "more bytes than the advertised batch limit",
            ));
        }
        // The session is held for the whole batch: two batches of one session land one after
        // the other, so neither lands past what the session reserved.
        let transfers = self.store.transfers()?;
        let mut session =
            self.session(&transfers, &request.transfer_id, transfer::Direction::Push)?;
        let mut arriving = Vec::with_capacity(request.objects.len());
        let mut new_bytes = 0u64;
        for bytes in &request.objects {
            let digest = Digest::compute(bytes);
            if !session.pinned(&digest) {
                return Err(transfer_refusal(
                    codes::notp::TRANSFER_MISMATCH,
                    format!("{digest} is not in the closure this transfer declared"),
                ));
            }
            if !self.store.has_object(&digest) {
                new_bytes = new_bytes.saturating_add(bytes.len() as u64);
            }
            arriving.push(digest);
        }
        if session.landed.saturating_add(new_bytes) > session.reservation {
            return Err(EngineError::Unavailable {
                message: "the batch lands past what the transfer reserved".to_string(),
            });
        }
        // The ledger's own bound too, on what it holds now: a reservation is a promise inside
        // it, never a way past it.
        if self.ledger_bytes()?.saturating_add(new_bytes) > self.limits.ledger_quota_bytes {
            return Err(EngineError::Unavailable {
                message: "the ledger storage quota is exhausted".to_string(),
            });
        }
        // Each object is checked before it lands and counted as it lands: a batch refused half
        // way keeps what landed before, and the session counts it, so a retry cannot land it
        // again outside the reservation.
        let mut received = Vec::with_capacity(request.objects.len());
        let mut outcome = Ok(());
        for bytes in &request.objects {
            match self.land(bytes) {
                Ok((digest, written)) => {
                    if written {
                        session.landed = session.landed.saturating_add(bytes.len() as u64);
                    }
                    received.push(digest);
                }
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        transfers.put(&session)?;
        outcome?;
        debug_assert_eq!(received, arriving);
        Ok(UploadObjectsResponse {
            received,
            remaining: session.reservation.saturating_sub(session.landed),
        })
    }

    /// One object of a batch: decoded and its blob validated before anything is written, then
    /// published; answers whether this call wrote it.
    fn land(&self, bytes: &[u8]) -> Result<(Digest, bool)> {
        if let Object::Blob(blob) = object::decode(bytes).map_err(|error| {
            invalid(
                permguard_core::codes::notp::OBJECT_REJECTED,
                error.to_string(),
            )
        })? {
            validate_blob(&blob.media_type, &blob.data)?;
        }
        let (digest, _, published) = self.store.publish_object(bytes)?;
        Ok((digest, published == Landed::Written))
    }

    // ---- commit ----

    /// The commit: the session it names, bound to this caller, ref, head, expected state and
    /// request; every acceptance invariant, re-run on what is actually on disk; the idempotent
    /// CAS; the signed statement. A commit the session already answered is answered again.
    pub fn commit_push(
        &self,
        request: &CommitPushRequest,
        signer: HeadSigner<'_>,
    ) -> Result<CommitPushResponse> {
        grammar::validate_ref_name(&request.r#ref)
            .map_err(|e| invalid(codes::notp::GRAMMAR, e.to_string()))?;
        let session = {
            let transfers = self.store.transfers()?;
            let session = match transfers.get(&request.transfer_id)? {
                Some(session) => session,
                None => return Err(unknown_transfer()),
            };
            self.bound(&session, transfer::Direction::Push)?;
            if session.r#ref != request.r#ref
                || session.new_head.as_ref() != Some(&request.new_head)
                || session.expected_ref != request.expected_ref
                || session.request_id != request.request_id
            {
                return Err(transfer_refusal(
                    codes::notp::TRANSFER_MISMATCH,
                    "the commit names another ref, head, expected state or request than its \
                     transfer",
                ));
            }
            if session.state == transfer::State::Committed
                && let Some(result) = &session.result
            {
                return CommitPushResponse::decode(result).map_err(|error| EngineError::Internal {
                    detail: format!("a committed transfer's answer: {error}"),
                });
            }
            self.open_or_expire(&transfers, session)?
        };

        // The lock is not held while the commit is verified: the ref's compare-and-swap is what
        // serializes two commits, and the session is only closed once the outcome is durable.
        let outcome = self.commit_bound(request, signer, &session);
        // The session's bookkeeping follows the outcome and never changes it: a ref that landed
        // is answered as landed even when its session could not be closed now; a retry learns
        // it from the ref.
        if let Err(error) = self.close(&session.transfer_id, &outcome) {
            tracing::warn!(
                event.name = "notp.transfer_unclosed",
                component = "control-plane",
                error = %error,
                "a commit's transfer session could not be closed; a retry closes it"
            );
        }
        outcome
    }

    /// Ends the session `transfer_id` as `outcome` ends its commit: `committed` with the answer
    /// on success, `aborted` on a refusal of what the session is bound to, which the same commit
    /// would meet again; open on any other failure, for the retry.
    fn close(&self, transfer_id: &TransferId, outcome: &Result<CommitPushResponse>) -> Result<()> {
        let transfers = self.store.transfers()?;
        let Some(mut latest) = transfers.get(transfer_id)? else {
            return Ok(());
        };
        match (outcome, latest.state) {
            // Another commit of it closed it meanwhile: what that one wrote stands.
            (_, transfer::State::Committed | transfer::State::Aborted) => return Ok(()),
            // Expired while this commit ran, which landed: the ref is durable, so the session
            // is what it answered, not a refusal a retry would meet.
            (Ok(response), transfer::State::Open | transfer::State::Expired) => {
                latest.state = transfer::State::Committed;
                latest.result = Some(response.encode().map_err(|error| EngineError::Internal {
                    detail: format!("encoding a committed transfer's answer: {error}"),
                })?);
                if latest.closed_at.is_none() {
                    latest.closed_at = Some(self.now());
                }
            }
            (
                Err(EngineError::Validation { .. } | EngineError::Conflict { .. }),
                transfer::State::Open,
            ) => {
                latest.state = transfer::State::Aborted;
                latest.closed_at = Some(self.now());
            }
            (Err(_), _) => return Ok(()),
        }
        transfers.put(&latest)?;
        transfers.retire(&self.caller, transfer::KEEP_CLOSED_PER_PRINCIPAL)?;
        Ok(())
    }

    fn commit_bound(
        &self,
        request: &CommitPushRequest,
        signer: HeadSigner<'_>,
        session: &transfer::Session,
    ) -> Result<CommitPushResponse> {
        // Idempotency first: a retry whose commit already landed is a
        // success and re-runs nothing.
        let current = self.store.read_ref(&request.r#ref)?;
        if let Some(current) = &current
            && current.head == request.new_head
        {
            // A success is a durable claim: the ref may be one another commit renamed into place
            // and has not flushed yet.
            self.store.make_ref_durable(&request.r#ref)?;
            return self.answer_with_statement(&request.r#ref, current.clone(), signer);
        }

        // The compare-and-swap below asks again under the ref lock.
        let expected_old = expected_head(request.expected_ref.as_ref(), current)?;

        let old_reachable = match &expected_old {
            Some(old) => Some(self.reachable_from(old)?),
            None => None,
        };

        // Branch creation: no expected state, but the head already exists
        // and is reachable from an existing ref — nothing new to validate.
        let is_branch = expected_old.is_none()
            && self.store.has_object(&request.new_head)
            && self.reachable_from_any_ref(&request.new_head)?;

        if !is_branch {
            let region = self.check_acceptance_invariants(
                &request.new_head,
                expected_old.as_ref(),
                old_reachable.as_ref(),
            )?;
            // Every object the commit makes reachable is one its transfer pinned, so a sweep never
            // removes it between its listing and the ref (WP-7.11), or one a ref already reaches:
            // an object old, undeclared and unreached is refused. What a ref reaches now another
            // commit may unreach before this ref lands, so it is pinned too, under the ledger's
            // transfer lock a sweep holds, and found present after (the review).
            let unpinned: Vec<&Digest> = region
                .iter()
                .filter(|digest| !session.pinned(digest))
                .collect();
            if !unpinned.is_empty() {
                let mut reached = BTreeSet::new();
                for (_, state) in self.store.list_refs()? {
                    reached.extend(self.reachable_from(&state.head)?);
                }
                if let Some(undeclared) = unpinned.iter().find(|digest| !reached.contains(**digest))
                {
                    return Err(transfer_refusal(
                        codes::notp::TRANSFER_MISMATCH,
                        format!(
                            "the commit reaches {undeclared}, which its transfer did not declare: \
                             negotiate the push with its whole closure"
                        ),
                    ));
                }
                let transfers = self.store.transfers()?;
                let Some(mut latest) = transfers.get(&session.transfer_id)? else {
                    return Err(unknown_transfer());
                };
                latest
                    .pins
                    .extend(unpinned.iter().map(|digest| (*digest).clone()));
                // A session's pins are sorted, each once.
                latest.pins.sort();
                latest.pins.dedup();
                transfers.put(&latest)?;
                if let Some(gone) = unpinned
                    .iter()
                    .find(|digest| !self.store.has_object(digest))
                {
                    return Err(transfer_refusal(
                        codes::notp::TRANSFER_MISMATCH,
                        format!(
                            "the commit reaches {gone}, which is no longer held: negotiate the \
                             push with its whole closure"
                        ),
                    ));
                }
            }
            // The ref is a durable claim on every object it reaches. Negotiation told this push
            // not to send what was already present, and another push may have linked those
            // objects without flushing them yet: their directories are flushed before the ref is
            // written. What the old head reaches was made durable by the commit that wrote it, and
            // a branch only names a commit an existing ref already reaches.
            self.store.make_durable(&region)?;
        }

        let state = self.update_ref(request)?;
        let response = self.sign_and_cache(&request.r#ref, &state, signer)?;
        Ok(response)
    }

    /// The ref's compare-and-swap, as one operation of the Host's security mutation transaction
    /// (WP-3.6): intent, the durable write carrying the operation id, commit, its audit records.
    /// A retry of the same request inside the transaction's window learns the first answer.
    fn update_ref(&self, request: &CommitPushRequest) -> Result<RefState> {
        use permguard_host::operations::journal::{Initiator, RequestKey};
        use permguard_host::operations::mutation::{Applied, Begin, Failure, MutationError};

        let target = crate::store::RefDomain::target(
            self.identity.tenant,
            self.identity.zone_id,
            self.identity.ledger_id,
            &request.r#ref,
        );
        let digest = Digest::compute(&request.encode().map_err(|error| EngineError::Internal {
            detail: format!("encoding a commit: {error}"),
        })?);
        let begin = Begin {
            domain: crate::store::REFS_DOMAIN,
            operation: crate::store::REF_UPDATE,
            action: LEDGER_PUSHED,
            initiator: Initiator::named(self.caller.clone()),
            request: Some(RequestKey {
                request_id: request.request_id.clone(),
                digest: digest.to_string(),
            }),
            target: Some(target.clone()),
        };
        let outcome = self.mutations.run_checked(
            begin,
            || Ok::<(), EngineError>(()),
            |applying| match self.store.update_ref(
                applying,
                &request.r#ref,
                request.expected_ref.as_ref(),
                &request.new_head,
            ) {
                Ok(RefUpdate::Updated(state) | RefUpdate::AlreadyCurrent(state)) => Ok(Applied {
                    revision: state.counter,
                    target: Some(target.clone()),
                    value: (),
                }),
                // A write that failed may have landed: recovery asks the record.
                Err(StoreError::Backend { detail }) => {
                    Err(Failure::Indeterminate(EngineError::Internal { detail }))
                }
                Err(StoreError::Unavailable { detail }) => {
                    Err(Failure::Indeterminate(EngineError::StoreUnavailable {
                        detail,
                    }))
                }
                Err(other) => Err(Failure::Refused(other.into())),
            },
        );
        match outcome {
            Ok(_) => {
                let current = self.store.read_ref(&request.r#ref)?;
                match current {
                    Some(state) if state.head == request.new_head => Ok(state),
                    // A replayed answer whose ref has moved on since: the truth is what is now.
                    current => Err(EngineError::Conflict { current }),
                }
            }
            Err(MutationError::Refused(error)) => Err(error),
            Err(MutationError::IdempotencyConflict(detail)) => Err(EngineError::Transfer {
                code: permguard_core::codes::host::REQUEST_ID_REUSED,
                message: detail.to_owned(),
            }),
            Err(MutationError::AuditUnavailable(detail)) => {
                Err(EngineError::AuditUnavailable { detail })
            }
            Err(MutationError::Unrecorded(detail)) => Err(EngineError::Unrecorded { detail }),
            Err(MutationError::Indeterminate(error)) => Err(EngineError::Unrecorded {
                detail: error.to_string(),
            }),
            Err(MutationError::Unavailable(detail)) => {
                Err(EngineError::MutationsUnavailable { detail })
            }
            Err(MutationError::Quiesced(detail)) => Err(EngineError::Quiesced { detail }),
            Err(MutationError::InFlight(detail)) => Err(EngineError::InFlight {
                detail: detail.to_owned(),
            }),
        }
    }

    // ---- pull ----

    /// Pull negotiation: the head (or a pinned commit reachable from it),
    /// the signed statement, and the delta past the client's checkpoints, in a pull session
    /// that pins it until the session's expiry.
    pub fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
        signer: HeadSigner<'_>,
    ) -> Result<NegotiatePullResponse> {
        grammar::validate_ref_name(&request.r#ref)
            .map_err(|e| invalid(codes::notp::GRAMMAR, e.to_string()))?;
        let Some(state) = self.store.read_ref(&request.r#ref)? else {
            return self.negotiate_imported_pull(request);
        };

        let head_reachable = self.reachable_from(&state.head)?;
        let target = match &request.at {
            Some(at) => {
                if !head_reachable.contains(at) {
                    return Err(invalid(
                        permguard_core::codes::notp::NOT_REACHABLE,
                        format!("`{at}` is not reachable from `{}`", request.r#ref),
                    ));
                }
                at.clone()
            }
            None => state.head.clone(),
        };

        // Everything behind a `have` checkpoint stays home.
        let mut haved: BTreeSet<Digest> = BTreeSet::new();
        for have in &request.have {
            if self.store.has_object(have) {
                haved.extend(self.reachable_from(have)?);
            }
        }
        let missing = self
            .walk_region(&target, &haved)?
            .into_iter()
            .collect::<Vec<_>>();

        let statement = self.current_statement(&request.r#ref, &state, signer)?;

        let now = self.now();
        let expiry = now.saturating_add(self.transfer.ttl.as_secs());
        // Nothing to fetch, nothing to keep: the round that finds its mirror current opens no
        // session, and a fetch naming its id finds none.
        if missing.is_empty() {
            return Ok(NegotiatePullResponse {
                ref_digest: crate::store::ref_digest(&state)?,
                head: state.head,
                counter: state.counter,
                statement,
                missing,
                max_batch_bytes: self.limits.max_batch_bytes,
                max_batch_objects: self.limits.max_batch_objects,
                compression: None,
                transfer_id: self.transfer_id()?,
                expiry,
            });
        }
        let transfers = self.store.transfers()?;
        transfers.sweep(now, self.transfer.grace)?;
        self.admit(&transfers.list()?, now, transfer::Direction::Pull)?;
        let session = transfer::Session {
            transfer_id: self.transfer_id()?,
            direction: transfer::Direction::Pull,
            principal: self.caller.clone(),
            authority_host_id: self.authority,
            zone: self.identity.zone_id,
            ledger: self.identity.ledger_id,
            r#ref: request.r#ref.clone(),
            request_id: String::new(),
            parameters: Digest::compute(&request.encode().map_err(|error| {
                EngineError::Internal {
                    detail: format!("encoding a pull's parameters: {error}"),
                }
            })?),
            new_head: None,
            expected_ref: None,
            max_batch_bytes: self.limits.max_batch_bytes,
            max_batch_objects: self.limits.max_batch_objects,
            reservation: 0,
            landed: 0,
            expiry,
            state: transfer::State::Open,
            closed_at: None,
            // `walk_region` answers a set: sorted, each once.
            pins: missing.clone(),
            result: None,
        };
        transfers.put(&session)?;
        Ok(NegotiatePullResponse {
            ref_digest: crate::store::ref_digest(&state)?,
            head: state.head,
            counter: state.counter,
            statement,
            missing,
            max_batch_bytes: session.max_batch_bytes,
            max_batch_objects: session.max_batch_objects,
            compression: None,
            transfer_id: session.transfer_id,
            expiry: session.expiry,
        })
    }

    /// A pull of a ref no push created yet, at a head a re-home kept as a root (BUG-0185): the
    /// imported history a checkout starts from, before the first push continues it. Nothing
    /// signs it here, so it answers no statement and counter 0; the client checks every object
    /// by its digest against the head the ledger's provenance names. Anything else is the
    /// ref's absence, as before.
    fn negotiate_imported_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse> {
        let absent = || EngineError::NotFound {
            what: format!("ref `{}`", request.r#ref),
        };
        let Some(at) = &request.at else {
            return Err(absent());
        };
        if !self.store.roots()?.contains(at) {
            return Err(absent());
        }
        let mut haved: BTreeSet<Digest> = BTreeSet::new();
        for have in &request.have {
            if self.store.has_object(have) {
                haved.extend(self.reachable_from(have)?);
            }
        }
        let missing = self
            .walk_region(at, &haved)?
            .into_iter()
            .collect::<Vec<_>>();
        let now = self.now();
        let expiry = now.saturating_add(self.transfer.ttl.as_secs());
        let mut transfer_id = self.transfer_id()?;
        if !missing.is_empty() {
            let transfers = self.store.transfers()?;
            transfers.sweep(now, self.transfer.grace)?;
            self.admit(&transfers.list()?, now, transfer::Direction::Pull)?;
            let session = transfer::Session {
                transfer_id,
                direction: transfer::Direction::Pull,
                principal: self.caller.clone(),
                authority_host_id: self.authority,
                zone: self.identity.zone_id,
                ledger: self.identity.ledger_id,
                r#ref: request.r#ref.clone(),
                request_id: String::new(),
                parameters: Digest::compute(&request.encode().map_err(|error| {
                    EngineError::Internal {
                        detail: format!("encoding a pull's parameters: {error}"),
                    }
                })?),
                new_head: None,
                expected_ref: None,
                max_batch_bytes: self.limits.max_batch_bytes,
                max_batch_objects: self.limits.max_batch_objects,
                reservation: 0,
                landed: 0,
                expiry,
                state: transfer::State::Open,
                closed_at: None,
                pins: missing.clone(),
                result: None,
            };
            transfers.put(&session)?;
            transfer_id = session.transfer_id;
        }
        Ok(NegotiatePullResponse {
            head: at.clone(),
            counter: 0,
            statement: Vec::new(),
            missing,
            max_batch_bytes: self.limits.max_batch_bytes,
            max_batch_objects: self.limits.max_batch_objects,
            compression: None,
            transfer_id,
            ref_digest: at.clone(),
            expiry,
        })
    }

    /// Serve objects of the open pull session the request names, hash-verified on the way out:
    /// only what that negotiation answered missing.
    pub fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse> {
        self.fetch_within(request, None)
    }

    /// [`Engine::fetch`], the answer's objects within `max_bytes` when given (BUG-0443): the
    /// longest prefix of the digests asked whose objects fit, each framed as the answer encodes
    /// it. The session keeps pinning the rest, which the caller asks again. An object that alone
    /// does not fit is refused, naming its size.
    pub fn fetch_within(
        &self,
        request: &FetchObjectsRequest,
        max_bytes: Option<usize>,
    ) -> Result<FetchObjectsResponse> {
        if request.digests.len() as u64 > self.limits.max_batch_objects {
            return Err(invalid(
                permguard_core::codes::stream::BATCH_REJECTED,
                "more objects than the advertised batch limit",
            ));
        }
        let (session, objects) = {
            let transfers = self.store.transfers()?;
            let mut session =
                self.session(&transfers, &request.transfer_id, transfer::Direction::Pull)?;
            if let Some(digest) = request
                .digests
                .iter()
                .find(|digest| !session.pinned(digest))
            {
                return Err(transfer_refusal(
                    codes::notp::TRANSFER_MISMATCH,
                    format!("{digest} is not an object this transfer answered missing"),
                ));
            }
            let objects = self.answered(&request.digests, max_bytes)?;
            // What is fetched is fetched: the session pins what is still to come, and ends with
            // the last of it.
            let answered: BTreeSet<&Digest> = request.digests[..objects.len()].iter().collect();
            session.pins.retain(|digest| !answered.contains(digest));
            if session.pins.is_empty() {
                transfers.remove(&session.transfer_id)?;
            } else {
                transfers.put(&session)?;
            }
            (session, objects)
        };
        Ok(FetchObjectsResponse {
            objects,
            compression: None,
            expiry: session.expiry,
        })
    }

    /// The objects of `digests`, in order: all of them, or the longest prefix within `max_bytes`.
    fn answered(&self, digests: &[Digest], max_bytes: Option<usize>) -> Result<Vec<Vec<u8>>> {
        // What one object adds to an answer besides its bytes: its CBOR byte-string head.
        const FRAMING: usize = 9;
        let mut objects = Vec::with_capacity(digests.len());
        let mut taken = 0usize;
        for digest in digests {
            let bytes = self
                .store
                .get_object(digest)?
                .ok_or_else(|| EngineError::NotFound {
                    what: format!("object {digest}"),
                })?;
            if let Some(bound) = max_bytes {
                let framed = bytes.len().saturating_add(FRAMING);
                if taken.saturating_add(framed) > bound {
                    if objects.is_empty() {
                        return Err(invalid(
                            permguard_core::codes::stream::BATCH_REJECTED,
                            format!(
                                "object {digest} takes {} bytes, more than one answer carries \
                                 ({bound})",
                                bytes.len()
                            ),
                        ));
                    }
                    break;
                }
                taken += framed;
            }
            objects.push(bytes);
        }
        Ok(objects)
    }

    // ---- sessions ----

    /// Refuses a push while a backup barrier holds (BUG-0208): asked before its session or any of
    /// its objects is written, not only at its ref update, so a refused push leaves nothing in the
    /// ledger's storage and the snapshot under the barrier holds the ledger as inventoried.
    fn not_quiesced(&self) -> Result<()> {
        if self.mutations.engine().quiesced() {
            return Err(EngineError::Quiesced {
                detail: "a backup is being prepared: pushes resume when it is finalized or \
                         aborted"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn now(&self) -> u64 {
        transfer::unix_now(self.clock)
    }

    /// Whether this caller may open one more session on this ledger: the ledger keeps a bounded
    /// number open, and one caller a bounded number of pushes. Pulls end as they are fetched, and
    /// public readers share one principal, so they are bounded by the ledger alone.
    fn admit(
        &self,
        kept: &[transfer::Session],
        now: u64,
        direction: transfer::Direction,
    ) -> Result<()> {
        let open: Vec<&transfer::Session> = kept.iter().filter(|s| s.live(now)).collect();
        if open.len() >= transfer::MAX_OPEN
            || (direction == transfer::Direction::Push
                && open
                    .iter()
                    .filter(|session| {
                        session.direction == transfer::Direction::Push
                            && session.principal == self.caller
                    })
                    .count()
                    >= transfer::MAX_OPEN_PER_PRINCIPAL)
        {
            return Err(EngineError::Unavailable {
                message: "this ledger has as many open transfers as it keeps".to_string(),
            });
        }
        Ok(())
    }

    /// The open session `transfer_id` names, bound to this caller and `direction`; one past its
    /// expiry is closed `expired` first.
    fn session(
        &self,
        transfers: &transfer::Transfers<'_>,
        transfer_id: &TransferId,
        direction: transfer::Direction,
    ) -> Result<transfer::Session> {
        let session = transfers.get(transfer_id)?.ok_or_else(unknown_transfer)?;
        self.bound(&session, direction)?;
        self.open_or_expire(transfers, session)
    }

    /// Whether `session` is this caller's, on this ledger, in `direction`. A session of another
    /// caller is refused as unknown: its existence is not this caller's to learn.
    fn bound(&self, session: &transfer::Session, direction: transfer::Direction) -> Result<()> {
        if session.principal != self.caller
            || session.zone != self.identity.zone_id
            || session.ledger != self.identity.ledger_id
            || session.authority_host_id != self.authority
        {
            return Err(unknown_transfer());
        }
        if session.direction != direction {
            return Err(transfer_refusal(
                codes::notp::TRANSFER_MISMATCH,
                "the transfer moves objects the other way",
            ));
        }
        Ok(())
    }

    fn open_or_expire(
        &self,
        transfers: &transfer::Transfers<'_>,
        mut session: transfer::Session,
    ) -> Result<transfer::Session> {
        let now = self.now();
        if session.state == transfer::State::Open && now >= session.expiry {
            // Closed durably before anything it reserved is released; a pull keeps nothing.
            if session.direction == transfer::Direction::Pull {
                transfers.remove(&session.transfer_id)?;
            } else {
                session.state = transfer::State::Expired;
                session.closed_at = Some(now);
                transfers.put(&session)?;
            }
        }
        if session.state != transfer::State::Open {
            return Err(transfer_refusal(
                codes::notp::TRANSFER_EXPIRED,
                "the transfer has ended: negotiate again",
            ));
        }
        Ok(session)
    }

    /// The advertised ref: state plus current statement.
    pub fn get_ref(&self, name: &str, signer: HeadSigner<'_>) -> Result<(RefState, Vec<u8>)> {
        grammar::validate_ref_name(name)
            .map_err(|e| invalid(codes::notp::GRAMMAR, e.to_string()))?;
        let state = self
            .store
            .read_ref(name)?
            .ok_or_else(|| EngineError::NotFound {
                what: format!("ref `{name}`"),
            })?;
        let statement = self.current_statement(name, &state, signer)?;
        Ok((state, statement))
    }

    // ---- invariants ----

    /// Answers the new region it checked: every object the new head reaches that the old head
    /// does not.
    fn check_acceptance_invariants(
        &self,
        new_head: &Digest,
        expected_old: Option<&Digest>,
        old_reachable: Option<&BTreeSet<Digest>>,
    ) -> Result<BTreeSet<Digest>> {
        // The new region: reachable from the new head, minus the old closure. A push creating a
        // ref stops at what a re-home's kept roots reach (BUG-0185): that history is landed and
        // never swept, so the push neither carries it again nor counts it against its caps.
        let rooted;
        let stop = match old_reachable {
            Some(old) => old,
            None => {
                let mut reached = BTreeSet::new();
                for root in self.store.roots()? {
                    if self.store.has_object(&root) {
                        reached.extend(self.reachable_from(&root)?);
                    }
                }
                rooted = reached;
                &rooted
            }
        };
        let region = self.walk_region(new_head, stop)?;

        let mut total_bytes: u64 = 0;
        let mut decoded: BTreeMap<Digest, Object> = BTreeMap::new();
        for digest in &region {
            let bytes = self
                .store
                .get_object(digest)?
                .ok_or_else(|| EngineError::NotFound {
                    what: format!("object {digest}"),
                })?;
            total_bytes += bytes.len() as u64;
            let object = object::decode(&bytes).map_err(|e| {
                invalid(
                    permguard_core::codes::notp::OBJECT_REJECTED,
                    format!("{digest}: {e}"),
                )
            })?;
            decoded.insert(digest.clone(), object);
        }

        // Re-enforced at commit, on actual state: the push delta caps.
        if region.len() as u64 > self.limits.max_push_objects
            || total_bytes > self.limits.max_push_bytes
        {
            return Err(EngineError::Unavailable {
                message: "the push exceeds the delta caps".to_string(),
            });
        }

        let head_commit = match decoded.get(new_head) {
            Some(Object::Commit(commit)) => commit.clone(),
            Some(_) => {
                return Err(invalid(
                    permguard_core::codes::notp::COMMIT_REJECTED,
                    "the new head is not a commit",
                ));
            }
            None => {
                return Err(EngineError::NotFound {
                    what: format!("commit {new_head}"),
                });
            }
        };

        // Fast-forward: the expected old head must be an ancestor of the new
        // head; `[]` predecessors are legal only for a history root, or on the
        // head a re-home kept as a root, which a ref-creating push continues
        // (BUG-0185).
        let mut continued: Option<Digest> = None;
        match expected_old {
            Some(old) => {
                if !self.is_ancestor(old, new_head)? {
                    return Err(invalid(
                        permguard_core::codes::notp::NOT_FAST_FORWARD,
                        format!("`{old}` is not an ancestor of `{new_head}`"),
                    ));
                }
            }
            None => {
                if !head_commit.predecessors.is_empty() {
                    let roots = self.store.roots()?;
                    match head_commit.predecessors.as_slice() {
                        [imported] if roots.contains(imported) => {
                            continued = Some(imported.clone());
                        }
                        _ => {
                            return Err(invalid(
                                permguard_core::codes::notp::NOT_A_ROOT,
                                "a push creating a ref must carry a history root, or continue the \
                                 head a re-home imported",
                            ));
                        }
                    }
                }
            }
        }

        // Kind checks and tree structure, across the region.
        for (digest, object) in &decoded {
            if let Object::Tree(tree) = object {
                for entry in &tree.entries {
                    let actual = self.kind_of(&entry.digest, &decoded)?;
                    if actual != entry.kind {
                        return Err(invalid(
                            permguard_core::codes::notp::KIND_MISMATCH,
                            format!(
                                "entry `{}` of tree {digest} declares the wrong kind",
                                entry.name
                            ),
                        ));
                    }
                }
            }
        }

        // The manifest invariants and the partition + identity rules run on
        // the new snapshot, whether or not its trees are new objects.
        self.check_snapshot(&head_commit, expected_old.or(continued.as_ref()))?;

        // Every commit in the region within predecessor rules is already
        // enforced by decoding; depth of trees is enforced by walk_region.
        Ok(region)
    }

    /// Validate the head commit's snapshot: manifest authority, partitions,
    /// and policy identity against the previous tree(s).
    fn check_snapshot(&self, head: &Commit, expected_old: Option<&Digest>) -> Result<()> {
        let root = self.load_tree(&head.tree)?;

        // Commit.manifest must equal the digest of the root entry `manifest`,
        // and that blob must be a manifest.
        let manifest_entry = root
            .entries
            .iter()
            .find(|entry| entry.name == MANIFEST_ENTRY && entry.kind == Kind::Blob)
            .ok_or_else(|| {
                invalid(
                    permguard_core::codes::notp::MANIFEST_MISSING,
                    "the root tree has no `manifest` entry",
                )
            })?;
        if manifest_entry.digest != head.manifest {
            return Err(invalid(
                codes::notp::MANIFEST_MISMATCH,
                "the commit's manifest digest differs from the root entry `manifest`",
            ));
        }
        let manifest_blob = self.load_blob(&head.manifest)?;
        if manifest_blob.media_type != MEDIA_TYPE_MANIFEST {
            return Err(invalid(
                permguard_core::codes::notp::MANIFEST_REJECTED,
                "the manifest entry is not a manifest blob",
            ));
        }
        let manifest =
            permguard_objects::manifest::Manifest::decode(&manifest_blob.data).map_err(|e| {
                invalid(
                    permguard_core::codes::notp::MANIFEST_REJECTED,
                    e.to_string(),
                )
            })?;

        // The whole manifest gate, server side, and the same call the CLI makes at validate and
        // every data plane makes at load: the runtime gate, the input contracts, the artifact
        // contracts, the experimental opt-in and the profile/runtime pairing. Asking only for the
        // runtime gate here is how this surface came to accept manifests the CLI rejects and
        // reject ones it accepts — three call sites asking the question in their own words is
        // exactly the drift `check_manifest_with` exists to prevent.
        permguard_languages::registry::check_manifest_with(&manifest, &self.enabled)
            .map_err(|e| invalid(permguard_core::codes::notp::RUNTIME_GATE, e.to_string()))?;

        // Kind discipline: a policy ledger allows only media types owned by
        // its partitions' language plugins — one kind per ledger, never
        // mixed; and every partition's media types must belong to the
        // language its runtime names (schema types only where schema: true).
        for (name, partition) in &manifest.partitions {
            let runtime = manifest.runtimes.get(&partition.runtime).ok_or_else(|| {
                invalid(
                    permguard_core::codes::notp::MANIFEST_REJECTED,
                    format!("partition `{name}` names an undeclared runtime"),
                )
            })?;
            let plugin =
                permguard_languages::language(&runtime.language.name).ok_or_else(|| {
                    invalid(
                        permguard_core::codes::notp::RUNTIME_GATE,
                        format!(
                            "no built-in plugin for the language `{}`",
                            runtime.language.name
                        ),
                    )
                })?;
            if partition.schema && plugin.schema_media_type().is_none() {
                return Err(invalid(
                    permguard_core::codes::notp::MANIFEST_REJECTED,
                    format!(
                        "partition `{name}` declares schema: true, but the language `{}` has no schema",
                        runtime.language.name
                    ),
                ));
            }
            for media_type in &partition.media_types {
                let is_policy = plugin.policy_media_type() == media_type;
                let is_schema = plugin.schema_media_type() == Some(media_type.as_str());
                // A runtime that describes its contents as typed artifacts owns those media types
                // as surely as it owns its policy type. Judging them by the legacy pair alone
                // refused every Dogwood partition here — `schema_media_type` is `None` for a
                // runtime with several artifacts, by its own contract — while the CLI that built
                // the commit and the plane that would load it both accepted it.
                let is_artifact = plugin
                    .artifacts()
                    .iter()
                    .any(|artifact| artifact.media_type() == media_type);
                if !is_policy && !is_schema && !is_artifact {
                    return Err(invalid(
                        permguard_core::codes::notp::MEDIA_TYPE_NOT_ALLOWED,
                        format!(
                            "partition `{name}` allows `{media_type}`, which does not belong to the language `{}`",
                            runtime.language.name
                        ),
                    ));
                }
                if is_schema && !partition.schema {
                    return Err(invalid(
                        permguard_core::codes::notp::MANIFEST_REJECTED,
                        format!(
                            "partition `{name}` allows a schema media type but declares schema: false"
                        ),
                    ));
                }
            }
        }

        // Partitions and root subtrees must match 1:1 — declared-but-absent
        // rejects here; present-but-undeclared rejects in the walk below.
        for name in manifest.partitions.keys() {
            let present = root
                .entries
                .iter()
                .any(|entry| entry.kind == Kind::Tree && entry.name == *name);
            if !present {
                return Err(invalid(
                    permguard_core::codes::notp::PARTITION_MISSING,
                    format!("the manifest declares the partition `{name}`, which has no subtree"),
                ));
            }
        }

        // Previous root tree(s), for the identity cascade — plus, per parent,
        // the alias → id map of the WHOLE snapshot, so a rename that moves an
        // entry across subtrees still finds its identity by alias.
        let previous_roots: Vec<Tree> = match expected_old {
            Some(old) => {
                let commit = self.load_commit(old)?;
                vec![self.load_tree(&commit.tree)?]
            }
            None => Vec::new(),
        };
        let previous_alias_maps: Vec<BTreeMap<String, String>> = previous_roots
            .iter()
            .map(|tree| {
                let mut map = BTreeMap::new();
                self.collect_aliases(tree, &mut map)?;
                Ok(map)
            })
            .collect::<Result<_>>()?;

        // Partitions: every root subtree must be declared; every blob inside
        // must carry an allowed media type; policies must carry their ids.
        let mut all_policy_ids: Vec<String> = Vec::new();
        let mut all_policy_aliases: Vec<String> = Vec::new();
        for entry in &root.entries {
            match entry.kind {
                Kind::Blob => {
                    if entry.name != MANIFEST_ENTRY {
                        return Err(invalid(
                            permguard_core::codes::notp::PARTITION_REJECTED,
                            format!(
                                "the root entry `{}` is neither a partition nor the manifest",
                                entry.name
                            ),
                        ));
                    }
                }
                Kind::Tree => {
                    let declared = manifest.partitions.get(&entry.name).ok_or_else(|| {
                        invalid(
                            permguard_core::codes::notp::PARTITION_UNDECLARED,
                            format!(
                                "the partition `{}` is not declared by the manifest",
                                entry.name
                            ),
                        )
                    })?;
                    // The runtime and its plugin, resolved before the walk rather than after it:
                    // the walk classifies every non-policy blob against the types this runtime
                    // owns, so it cannot be handed them afterwards.
                    let runtime = manifest.runtimes.get(&declared.runtime).ok_or_else(|| {
                        invalid(
                            permguard_core::codes::notp::MANIFEST_REJECTED,
                            format!("partition `{}` names an undeclared runtime", entry.name),
                        )
                    })?;
                    let plugin =
                        permguard_languages::language(&runtime.language.name).ok_or_else(|| {
                            invalid(
                                permguard_core::codes::notp::RUNTIME_GATE,
                                format!(
                                    "no built-in plugin for the language `{}`",
                                    runtime.language.name
                                ),
                            )
                        })?;
                    // What may appear inside, which is what the manifest says plus what it
                    // implies: declaring an artifact contract declares the media type that
                    // artifact is stored under. Without the implication a partition would have to
                    // name each type twice, and a manifest that named it once — every Dogwood
                    // manifest, since `media_types` defaults to the policy type alone — would have
                    // its own declared artifacts refused as foreign content.
                    let mut allowed = declared.media_types.clone();
                    for contract in &declared.artifacts {
                        if let Some(artifact) = plugin
                            .artifacts()
                            .iter()
                            .copied()
                            .find(|held| held.name() == contract.r#type)
                        {
                            let media_type = artifact.media_type().to_owned();
                            if !allowed.contains(&media_type) {
                                allowed.push(media_type);
                            }
                        }
                    }
                    let previous = previous_roots
                        .iter()
                        .filter_map(|tree| {
                            tree.entries
                                .iter()
                                .find(|e| e.name == entry.name && e.kind == Kind::Tree)
                                .map(|e| e.digest.clone())
                        })
                        .collect::<Vec<_>>();
                    let mut sources = PartitionSources::default();
                    self.check_partition(
                        &entry.name,
                        &entry.digest,
                        plugin,
                        &allowed,
                        &previous,
                        &previous_alias_maps,
                        &mut all_policy_ids,
                        &mut all_policy_aliases,
                        &mut sources,
                        1,
                    )?;
                    // One schema per partition, at most: two schemas is the
                    // same ambiguity as two manifests — nobody guesses which
                    // one validates the set.
                    let schemas = sources.schemas.len();
                    if schemas > 1 {
                        return Err(invalid(
                            permguard_core::codes::notp::SCHEMA_AMBIGUOUS,
                            format!(
                                "the partition `{}` holds {schemas} schemas: at most one",
                                entry.name
                            ),
                        ));
                    }
                    // A partition that declares a schema and ships none would
                    // be accepted here and refused at every data plane's load
                    // gate — fail-closed, but the error belongs to the push.
                    if declared.schema && sources.schemas.is_empty() {
                        return Err(invalid(
                            permguard_core::codes::notp::SCHEMA_MISSING,
                            format!(
                                "the partition `{}` declares a schema and the commit carries none",
                                entry.name
                            ),
                        ));
                    }
                    // Cardinality and requirement, from the registry rather than from a rule
                    // written here — the same two questions the CLI's build walk asks, so a
                    // bundle that could not be authored cannot be pushed either.
                    for contract in &declared.artifacts {
                        let Some(artifact) = plugin
                            .artifacts()
                            .iter()
                            .copied()
                            .find(|held| held.name() == contract.r#type)
                        else {
                            continue;
                        };
                        let held = sources
                            .artifacts
                            .get(artifact.name())
                            .map(Vec::len)
                            .unwrap_or_default();
                        if (contract.required || artifact.required_by_default()) && held == 0 {
                            return Err(invalid(
                                permguard_core::codes::notp::ARTIFACT_MISSING,
                                format!(
                                    "the partition `{}` declares `{}` and the commit carries none",
                                    entry.name,
                                    artifact.name()
                                ),
                            ));
                        }
                        if held > 1
                            && !matches!(
                                artifact.cardinality(),
                                permguard_languages::artifact::Cardinality::Many
                            )
                        {
                            return Err(invalid(
                                permguard_core::codes::notp::ARTIFACT_AMBIGUOUS,
                                format!(
                                    "the partition `{}` holds {held} of `{}`: at most one",
                                    entry.name,
                                    artifact.name()
                                ),
                            ));
                        }
                    }
                    // The set-level semantic check the data plane's load gate
                    // runs — the same code, run where the error still belongs
                    // to whoever pushed. Without this, a schema-incompatible
                    // policy is stored, mirrored, and turns into a 503 at
                    // every plane serving the ledger.
                    //
                    // The whole bundle, not just "the schema": a Dogwood partition lowers its
                    // policies against an action schema *and* an event schema *and* its macros,
                    // and `validate_set` could only ever be handed one of them.
                    let named: Vec<(&str, &[u8])> = sources
                        .policies
                        .iter()
                        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
                        .collect();
                    let bundle: BTreeMap<String, Vec<u8>> = sources
                        .artifacts
                        .iter()
                        .filter_map(|(type_name, held)| {
                            held.first()
                                .map(|(_, bytes)| ((*type_name).to_owned(), bytes.clone()))
                        })
                        .collect();
                    plugin
                        .validate_bundle(&entry.name, &named, &bundle, declared)
                        .map_err(|error| {
                            invalid(permguard_core::codes::notp::SCHEMA_UNSATISFIED, error)
                        })?;
                    // The engine's warnings, after its errors: refused under `regulated`, each by
                    // its code, where the push can still be fixed; logged below it by code and
                    // policy, never by the engine's sentence, which can quote policy text.
                    let warnings = permguard_languages::registry::check_warnings_of(
                        plugin,
                        self.enabled.refuses_warnings(),
                        &named,
                        &bundle,
                    )
                    .map_err(|error| {
                        invalid(
                            permguard_core::codes::notp::PARTITION_REJECTED,
                            format!("the partition `{}`: {error}", entry.name),
                        )
                    })?;
                    if !warnings.is_empty() {
                        let said: Vec<String> = warnings
                            .iter()
                            .map(|warning| match &warning.policy {
                                Some(policy) => format!("{} ({policy})", warning.code),
                                None => format!("{} (schema)", warning.code),
                            })
                            .collect();
                        tracing::warn!(
                            event.name = "catalog.partition_warnings",
                            warnings = %said.join(", "),
                            "a pushed partition draws engine warnings, which `regulated` refuses"
                        );
                    }
                }
                Kind::Commit => unreachable!("entries never reference commits: enforced at decode"),
            }
        }
        policy_id::check_uniqueness(all_policy_ids.iter().map(String::as_str)).map_err(|e| {
            invalid(
                permguard_core::codes::notp::POLICY_ID_REJECTED,
                e.to_string(),
            )
        })?;
        policy_id::check_alias_uniqueness(all_policy_aliases.iter().map(String::as_str)).map_err(
            |e| {
                invalid(
                    permguard_core::codes::notp::POLICY_ALIAS_REJECTED,
                    e.to_string(),
                )
            },
        )?;
        Ok(())
    }

    /// Walk one snapshot tree collecting `alias → id` for every policy entry.
    fn collect_aliases(&self, tree: &Tree, map: &mut BTreeMap<String, String>) -> Result<()> {
        for entry in &tree.entries {
            match entry.kind {
                Kind::Tree => {
                    let subtree = self.load_tree(&entry.digest)?;
                    self.collect_aliases(&subtree, map)?;
                }
                Kind::Blob => {
                    if let (Some(alias), Some(id)) = (
                        entry.annotations.get(ANNOTATION_POLICY_ALIAS),
                        entry.annotations.get(ANNOTATION_POLICY_ID),
                    ) {
                        map.insert(alias.clone(), id.clone());
                    }
                }
                Kind::Commit => unreachable!("entries never reference commits: enforced at decode"),
            }
        }
        Ok(())
    }

    /// One partition subtree, recursively: media types, identity cascade.
    #[allow(clippy::too_many_arguments)]
    fn check_partition(
        &self,
        path: &str,
        tree_digest: &Digest,
        language: &'static dyn permguard_languages::role::Language,
        allowed_media_types: &[String],
        previous_trees: &[Digest],
        previous_alias_maps: &[BTreeMap<String, String>],
        policy_ids: &mut Vec<String>,
        policy_aliases: &mut Vec<String>,
        sources: &mut PartitionSources,
        depth: usize,
    ) -> Result<()> {
        if depth > limits::MAX_TREE_DEPTH {
            return Err(invalid(
                codes::notp::LIMIT,
                "tree depth exceeds the model limit",
            ));
        }
        let tree = self.load_tree(tree_digest)?;
        let previous: Vec<Tree> = previous_trees
            .iter()
            .map(|digest| self.load_tree(digest))
            .collect::<Result<_>>()?;

        for entry in &tree.entries {
            let entry_path = format!("{path}/{}", entry.name);
            match entry.kind {
                Kind::Tree => {
                    let previous_subtrees = previous
                        .iter()
                        .filter_map(|tree| {
                            tree.entries
                                .iter()
                                .find(|e| e.name == entry.name && e.kind == Kind::Tree)
                                .map(|e| e.digest.clone())
                        })
                        .collect::<Vec<_>>();
                    self.check_partition(
                        &entry_path,
                        &entry.digest,
                        language,
                        allowed_media_types,
                        &previous_subtrees,
                        previous_alias_maps,
                        policy_ids,
                        policy_aliases,
                        sources,
                        depth + 1,
                    )?;
                }
                Kind::Blob => {
                    let blob = self.load_blob(&entry.digest)?;
                    if !allowed_media_types.contains(&blob.media_type) {
                        return Err(invalid(
                            permguard_core::codes::notp::MEDIA_TYPE_NOT_ALLOWED,
                            format!("`{}` is not allowed in this partition", blob.media_type),
                        ));
                    }
                    if blob.media_type.starts_with(POLICY_FAMILY_PREFIX) {
                        self.check_policy_identity(
                            &entry_path,
                            entry,
                            &blob.media_type,
                            &blob.data,
                            &previous,
                            previous_alias_maps,
                            policy_ids,
                            policy_aliases,
                        )?;
                        sources
                            .policies
                            .push((entry_path.clone(), blob.data.clone()));
                        continue;
                    }
                    // Everything else is resolved against the types *this* partition's runtime
                    // owns — the same lookup the data plane's load walk makes. Asking whether any
                    // compiled-in language claims the media type would file a Cedar schema under a
                    // Rego partition and call it validated.
                    if let Some(artifact) = language
                        .artifacts()
                        .iter()
                        .copied()
                        .find(|held| held.media_type() == blob.media_type)
                    {
                        sources
                            .artifacts
                            .entry(artifact.name())
                            .or_default()
                            .push((entry_path.clone(), blob.data.clone()));
                        // A one-schema runtime registers that schema as an artifact too — Cedar
                        // and Rego both do — so the legacy `schema: true` checks below keep
                        // reading the same list they always read, rather than silently seeing an
                        // empty one now that the blob is also filed by type.
                        if language.schema_media_type() == Some(blob.media_type.as_str()) {
                            sources
                                .schemas
                                .push((entry_path.clone(), blob.data.clone()));
                        }
                        continue;
                    }
                    if language.schema_media_type() == Some(blob.media_type.as_str()) {
                        sources
                            .schemas
                            .push((entry_path.clone(), blob.data.clone()));
                        continue;
                    }

                    return Err(invalid(
                        permguard_core::codes::notp::MEDIA_TYPE_NOT_ALLOWED,
                        format!(
                            "`{}` holds `{}`, which the language `{}` does not own",
                            entry_path,
                            blob.media_type,
                            language.name()
                        ),
                    ));
                }
                Kind::Commit => unreachable!("entries never reference commits: enforced at decode"),
            }
        }
        Ok(())
    }

    /// The identity cascade of one policy entry, recomputed and compared.
    #[allow(clippy::too_many_arguments)]
    fn check_policy_identity(
        &self,
        path: &str,
        entry: &object::TreeEntry,
        media_type: &str,
        source: &[u8],
        previous_trees: &[Tree],
        previous_alias_maps: &[BTreeMap<String, String>],
        policy_ids: &mut Vec<String>,
        policy_aliases: &mut Vec<String>,
    ) -> Result<()> {
        let annotated = entry.annotations.get(ANNOTATION_POLICY_ID).ok_or_else(|| {
            invalid(
                permguard_core::codes::notp::POLICY_ID_MISSING,
                format!("the policy `{path}` carries no {ANNOTATION_POLICY_ID} annotation"),
            )
        })?;
        if !entry.annotations.contains_key(ANNOTATION_POLICY_KIND) {
            return Err(invalid(
                permguard_core::codes::notp::POLICY_KIND_MISSING,
                format!("the policy `{path}` carries no {ANNOTATION_POLICY_KIND} annotation"),
            ));
        }

        let declared = alias_mirrors(
            path,
            media_type,
            source,
            entry.annotations.get(ANNOTATION_POLICY_ALIAS),
        )?;

        // Rule 1 hook: the same logical path in the parent tree(s).
        let previous_ids: Vec<String> = previous_trees
            .iter()
            .filter_map(|tree| {
                tree.entries
                    .iter()
                    .find(|e| e.name == entry.name && e.kind == Kind::Blob)
                    .and_then(|e| e.annotations.get(ANNOTATION_POLICY_ID).cloned())
            })
            .collect();
        let previous_by_path: Vec<&str> = previous_ids.iter().map(String::as_str).collect();

        // Rule 2 hook: the alias, anywhere in the parent snapshot(s).
        let alias_ids: Vec<String> = match &declared {
            Some(alias) => previous_alias_maps
                .iter()
                .filter_map(|map| map.get(alias).cloned())
                .collect(),
            None => Vec::new(),
        };
        let previous_by_alias: Vec<&str> = alias_ids.iter().map(String::as_str).collect();

        let resolved: ResolvedId =
            policy_id::resolve_id(path, &previous_by_path, &previous_by_alias, source).map_err(
                |e| {
                    invalid(
                        permguard_core::codes::notp::POLICY_ID_REJECTED,
                        e.to_string(),
                    )
                },
            )?;

        if resolved.id() != annotated {
            return Err(invalid(
                permguard_core::codes::notp::POLICY_ID_MISMATCH,
                format!(
                    "the policy `{path}` annotates id `{annotated}` but the cascade resolves `{}`",
                    resolved.id()
                ),
            ));
        }
        policy_ids.push(annotated.clone());
        if let Some(alias) = declared {
            policy_aliases.push(alias);
        }
        Ok(())
    }

    // ---- graph walks ----

    /// Everything reachable from `start` that is not reachable through
    /// `stop`: the region a push adds, the delta a pull sends.
    fn walk_region(&self, start: &Digest, stop: &BTreeSet<Digest>) -> Result<BTreeSet<Digest>> {
        let mut region = BTreeSet::new();
        let mut queue = vec![start.clone()];
        while let Some(digest) = queue.pop() {
            if stop.contains(&digest) || region.contains(&digest) {
                continue;
            }
            if region.len() >= MAX_HISTORY_WALK {
                return Err(EngineError::Internal {
                    detail: "history walk limit exceeded".into(),
                });
            }
            let Some(bytes) = self.store.get_object(&digest)? else {
                // Absent objects still belong to the region: the caller
                // decides whether absence is an error (commit) or work (pull).
                region.insert(digest);
                continue;
            };
            let object = object::decode(&bytes).map_err(|e| {
                invalid(
                    permguard_core::codes::notp::OBJECT_REJECTED,
                    format!("{digest}: {e}"),
                )
            })?;
            region.insert(digest);
            match object {
                Object::Commit(commit) => {
                    queue.push(commit.tree.clone());
                    queue.push(commit.manifest.clone());
                    queue.extend(commit.predecessors.iter().cloned());
                }
                Object::Tree(tree) => {
                    queue.extend(tree.entries.iter().map(|e| e.digest.clone()));
                }
                Object::Blob(_) => {}
            }
        }
        Ok(region)
    }

    /// The full closure of a commit — used to stop walks.
    fn reachable_from(&self, start: &Digest) -> Result<BTreeSet<Digest>> {
        self.walk_region(start, &BTreeSet::new())
    }

    /// Whether `ancestor` is reachable from `descendant` along predecessors.
    fn is_ancestor(&self, ancestor: &Digest, descendant: &Digest) -> Result<bool> {
        let mut queue = vec![descendant.clone()];
        let mut seen = BTreeSet::new();
        while let Some(digest) = queue.pop() {
            if digest == *ancestor {
                return Ok(true);
            }
            if !seen.insert(digest.clone()) || seen.len() >= MAX_HISTORY_WALK {
                continue;
            }
            if let Ok(commit) = self.load_commit(&digest) {
                queue.extend(commit.predecessors);
            }
        }
        Ok(false)
    }

    /// Whether a commit is reachable from any existing ref — branch creation.
    fn reachable_from_any_ref(&self, target: &Digest) -> Result<bool> {
        for (_, state) in self.store.list_refs()? {
            if self.reachable_from(&state.head)?.contains(target) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn kind_of(&self, digest: &Digest, decoded: &BTreeMap<Digest, Object>) -> Result<Kind> {
        if let Some(object) = decoded.get(digest) {
            return Ok(object.kind());
        }
        let bytes = self
            .store
            .get_object(digest)?
            .ok_or_else(|| EngineError::NotFound {
                what: format!("object {digest}"),
            })?;
        let object = object::decode(&bytes).map_err(|e| {
            invalid(
                permguard_core::codes::notp::OBJECT_REJECTED,
                format!("{digest}: {e}"),
            )
        })?;
        Ok(object.kind())
    }

    fn load_commit(&self, digest: &Digest) -> Result<Commit> {
        match self.load_object(digest)? {
            Object::Commit(commit) => Ok(commit),
            _ => Err(invalid(
                permguard_core::codes::notp::KIND_MISMATCH,
                format!("{digest} is not a commit"),
            )),
        }
    }

    fn load_tree(&self, digest: &Digest) -> Result<Tree> {
        match self.load_object(digest)? {
            Object::Tree(tree) => Ok(tree),
            _ => Err(invalid(
                permguard_core::codes::notp::KIND_MISMATCH,
                format!("{digest} is not a tree"),
            )),
        }
    }

    fn load_blob(&self, digest: &Digest) -> Result<object::Blob> {
        match self.load_object(digest)? {
            Object::Blob(blob) => Ok(blob),
            _ => Err(invalid(
                permguard_core::codes::notp::KIND_MISMATCH,
                format!("{digest} is not a blob"),
            )),
        }
    }

    fn load_object(&self, digest: &Digest) -> Result<Object> {
        let bytes = self
            .store
            .get_object(digest)?
            .ok_or_else(|| EngineError::NotFound {
                what: format!("object {digest}"),
            })?;
        object::decode(&bytes).map_err(|e| {
            invalid(
                permguard_core::codes::notp::OBJECT_REJECTED,
                format!("{digest}: {e}"),
            )
        })
    }

    // ---- transfer sessions ----

    /// A fresh transfer session id: 16 random bytes, unguessable, so a session is named only by
    /// the caller it was answered to.
    fn transfer_id(&self) -> Result<TransferId> {
        use ring::rand::SecureRandom as _;
        let mut id = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| EngineError::Internal {
                detail: "no randomness for a transfer id".to_string(),
            })?;
        Ok(id)
    }

    // ---- statements ----

    /// The statement of a ref's state. The ring's epoch and key set digest are the signer's to
    /// bind: the engine never holds the ring, and names only what it was told is current.
    fn statement(&self, name: &str, state: &RefState) -> Result<HeadStatement> {
        Ok(HeadStatement {
            zone: self.identity.zone_id.to_string(),
            ledger: self.identity.ledger_id.to_string(),
            r#ref: name.to_string(),
            digest: state.head.clone(),
            counter: state.counter,
            signed_at: self.clock.now(),
            authority_host_id: self.authority,
            ref_digest: crate::store::ref_digest(state)?,
            ring_epoch: self.ring.0,
            key_set_digest: self.ring.1.clone(),
        })
    }

    /// The current signed statement for a ref: the cache when it still
    /// matches `(head, counter, ref_digest)`, the authority and the ring in force, a fresh
    /// signature otherwise: a rotation re-signs what it serves.
    ///
    /// A fresh signature only for the state this authority signed last, or the state one push
    /// moved it to: a ref store changed behind the plane is never signed (BUG-0481).
    fn current_statement(
        &self,
        name: &str,
        state: &RefState,
        signer: HeadSigner<'_>,
    ) -> Result<Vec<u8>> {
        // Served only when it matches the current ref — the cache never
        // becomes a second source of truth.
        let ref_digest = crate::store::ref_digest(state)?;
        let last = self.store.read_signature(name)?.and_then(|cached| {
            let statement = permguard_objects::statement::SignedHead::decode(&cached)
                .ok()?
                .statement_unverified()
                .ok()?;
            Some((cached, statement))
        });
        if let Some((cached, statement)) = &last
            && statement.digest == state.head
            && statement.counter == state.counter
            && statement.ref_digest == ref_digest
            && statement.authority_host_id == self.authority
            && statement.ring_epoch == self.ring.0
            && statement.key_set_digest == self.ring.1
        {
            return Ok(cached.clone());
        }
        if let Some((_, signed)) = &last
            && signed.authority_host_id == self.authority
            && !self.continues(signed, state, &ref_digest)?
        {
            tracing::error!(
                event.name = "control.ref_unsigned",
                component = "control-plane",
                zone = %self.identity.zone_id,
                ledger = %self.identity.ledger_id,
                r#ref = name,
                signed_counter = signed.counter,
                counter = state.counter,
                "the ref store holds a state this Control Plane did not sign, and that does not \
                 continue the one it signed last: it is not signed nor served"
            );
            return Err(EngineError::Internal {
                detail: format!(
                    "the ref `{name}` holds a state this Control Plane did not sign (counter {}), \
                     not the one it signed last (counter {}) nor one push past it",
                    state.counter, signed.counter
                ),
            });
        }
        let envelope = signer(&self.statement(name, state)?)?;
        self.cache_statement(name, state, &envelope);
        Ok(envelope)
    }

    /// Keeps `envelope`, the statement just signed for `state`, in the ref's statement cache. A
    /// cache that cannot be written fails neither the push nor the read that signed it: the
    /// statement is answered, and signed again while the cache lags (BUG-0447). It is said every
    /// time, since the next push past an unwritten cache leaves the reads of the ref refused (the
    /// cache names what this plane signed last, BUG-0481), which the plane's readiness reports.
    fn cache_statement(&self, name: &str, state: &RefState, envelope: &[u8]) {
        if let Err(error) = self.store.write_signature(name, envelope) {
            tracing::error!(
                event.name = "control.statement_uncached",
                component = "control-plane",
                zone = %self.identity.zone_id,
                ledger = %self.identity.ledger_id,
                r#ref = name,
                counter = state.counter,
                error = %error,
                "the head statement was signed and answered, and could not be kept in the ref's \
                 statement cache: a second push before it can be leaves the ref's reads refused"
            );
        }
    }

    /// Whether `state` is the state `signed` names, or the one a push moved it to: the counter
    /// one past, the signed state as its previous, and a head that descends from the signed one.
    fn continues(
        &self,
        signed: &HeadStatement,
        state: &RefState,
        ref_digest: &Digest,
    ) -> Result<bool> {
        if signed.counter == state.counter {
            return Ok(signed.ref_digest == *ref_digest && signed.digest == state.head);
        }
        Ok(signed.counter.checked_add(1) == Some(state.counter)
            && state.previous_ref_digest.as_ref() == Some(&signed.ref_digest)
            && self.is_ancestor(&signed.digest, &state.head)?)
    }

    fn sign_and_cache(
        &self,
        name: &str,
        state: &RefState,
        signer: HeadSigner<'_>,
    ) -> Result<CommitPushResponse> {
        let envelope = signer(&self.statement(name, state)?)?;
        self.cache_statement(name, state, &envelope);
        Ok(CommitPushResponse {
            head: state.head.clone(),
            counter: state.counter,
            statement: envelope,
            ref_digest: crate::store::ref_digest(state)?,
        })
    }

    /// The answer to a commit that already landed: the cached statement when it still matches,
    /// signed again when it is missing or stale — the cache is rebuildable, and losing it must
    /// not hand a client a commit it cannot verify.
    fn answer_with_statement(
        &self,
        name: &str,
        state: RefState,
        signer: HeadSigner<'_>,
    ) -> Result<CommitPushResponse> {
        let statement = self.current_statement(name, &state, signer)?;
        Ok(CommitPushResponse {
            ref_digest: crate::store::ref_digest(&state)?,
            head: state.head,
            counter: state.counter,
            statement,
        })
    }

    /// Bytes currently stored in this ledger's objects, for the quota.
    fn ledger_bytes(&self) -> Result<u64> {
        Ok(self.store.stored_bytes()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CEDAR: &str = permguard_core::domains::media::POLICY_CEDAR;

    fn code(outcome: Result<Option<String>>) -> &'static str {
        match outcome {
            Err(EngineError::Validation { code, .. }) => code,
            other => panic!("expected a validation refusal, got {other:?}"),
        }
    }

    /// A pushed Cedar policy whose alias is outside the identity grammar, or declared twice, is
    /// refused as `policy_alias_rejected` before identity resolution; one that the annotation does
    /// not mirror is `policy_alias_mismatch`; a mirrored alias passes.
    #[test]
    fn test_a_pushed_alias_is_held_to_the_identity_grammar_and_must_mirror_its_source() {
        let annotated = |alias: &str| Some(alias.to_owned());
        let good = b"@alias(\"billing-ro\")\npermit (principal, action, resource);";
        assert!(alias_mirrors("p", CEDAR, good, annotated("billing-ro").as_ref()).is_ok());
        assert_eq!(
            code(alias_mirrors("p", CEDAR, good, annotated("other").as_ref())),
            codes::notp::POLICY_ALIAS_MISMATCH
        );
        let outside = b"@alias(\"Billing RO\")\npermit (principal, action, resource);";
        assert_eq!(
            code(alias_mirrors(
                "p",
                CEDAR,
                outside,
                annotated("Billing RO").as_ref()
            )),
            codes::notp::POLICY_ALIAS_REJECTED
        );
        let twice = b"@alias(\"a\")\n@alias(\"b\")\npermit (principal, action, resource);";
        assert_eq!(
            code(alias_mirrors("p", CEDAR, twice, annotated("a").as_ref())),
            codes::notp::POLICY_ALIAS_REJECTED
        );
        let commented = b"// @alias(\"decoy\")\npermit (principal, action, resource);";
        assert!(alias_mirrors("p", CEDAR, commented, None).is_ok());
    }
}
