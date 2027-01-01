// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's facade, composed once from the Host's handles: its identifier, its store,
//! the platform record its Host holds, the authorization every call passes and its clock.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use permguard_core::authz::{Actor, Principal, Resource};
use permguard_core::codes;
use permguard_core::identifier::{HostId, Kind, PermguardId};
use permguard_core::planes::discovery::{PlaneName, plane_http_base};
use permguard_core::planes::settings::PlaneSettingKeys;
use permguard_core::{AccessDenial, Config, ErrorClass, PlaneContext, Refusal};
use permguard_host::audit::ship::{Ack, Batch, Heartbeat, HeartbeatAck};
use permguard_host::authz::Authorization;
use permguard_host::composition::Registration as HostRegistration;
use permguard_host::holds::HoldStore;
use permguard_host::platform::HeldPlatform;
use permguard_host::time::TimeGuard;

use permguard_host::registration::keys::CredentialKey;
use permguard_host::registration::registrar::{self, Registrar, answer_of};
use permguard_host::registration::revocations::{self, Freshness, Learnt, Revoked};
use permguard_host::registration::store::SharedRegistrations;

use crate::ingest::{self, Call, Judged, Registration, Stream};
use crate::standing::Standing;
use crate::store::{
    Quarantined, Quota, Registered, Session, Stated, StatedHead, Store, StoreError,
};

/// The operation a batch is shipped under: the task `audit.ship`, on `plane/audit/*`.
pub const SHIP: &str = "audit.ship";
/// The operation a registration is made under: `members.join`, on `plane/audit/*`.
pub const JOIN: &str = "members.join";
/// The operation every read is made under.
pub const READ: &str = "audit.read";

/// What the Audit Plane reads from its configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// `audit.ship_interval`, seconds: a Host is `stale` after three without a contact.
    pub ship_interval: u64,
    /// `audit.host_dead_after`, seconds: a Host is `dead` past it.
    pub host_dead_after: u64,
    /// `audit.quarantine.retention`, seconds.
    pub quarantine_retention: u64,
    pub quota: Quota,
    /// Whether the assurance profile is `regulated`: a space on this Audit Plane's own Host is
    /// refused its registration.
    pub regulated: bool,
    /// `revocation.max_staleness`, seconds: past it without a read of the Authority Plane's
    /// revocations, the Audit Plane is degraded and accepts no write.
    pub revocation_max_staleness: u64,
}

impl Settings {
    /// The settings `config` holds.
    pub fn of(config: &Config) -> Self {
        Self {
            ship_interval: config.audit_ship_interval().as_secs(),
            host_dead_after: config.audit_host_dead_after().as_secs(),
            quarantine_retention: config.audit_quarantine_retention().as_secs(),
            quota: Quota {
                host: config.audit_quarantine_host_quota(),
                total: config.audit_quarantine_quota(),
            },
            regulated: config.assurance().profile()
                == permguard_core::assurance::AssuranceProfile::Regulated,
            revocation_max_staleness: config.revocation_max_staleness().as_secs(),
        }
    }
}

/// Who ships a batch, once bound: the boot of the registration it ships under, or a registration
/// whose credential key is revoked.
enum Shipping {
    Bound([u8; 16]),
    KeyRevoked,
}

/// A Host's liveness, from its last contact (`req1-iam-community.md` Audit Plane, Liveness): no
/// authorization reads it.
pub fn liveness(settings: &Settings, last_contact: u64, now: u64) -> &'static str {
    let silent = now.saturating_sub(last_contact);
    if silent > settings.host_dead_after {
        "dead"
    } else if silent > settings.ship_interval.saturating_mul(3) {
        "stale"
    } else {
        "live"
    }
}

/// The Hosts that ship here, by their liveness.
pub const HOSTS: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_audit_hosts",
    "The Hosts that ship to this Audit Plane, by liveness: live, stale after three \
     audit.ship_interval without a batch or a heartbeat, dead after audit.host_dead_after.",
);

/// What the quarantine holds, every Host's batches together.
pub const QUARANTINE_BYTES: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_audit_quarantine_bytes",
    "The bytes of the batches this Audit Plane refused and keeps as evidence, every Host's, at \
     most audit.quarantine.quota.",
);

/// How many Hosts one page of the measurement reads.
const MEASURE_PAGE: usize = 1000;

/// The Audit Plane.
pub struct AuditPlane {
    own: PermguardId,
    /// The Host this Audit Plane runs on.
    own_host: Option<HostId>,
    store: Arc<dyn Store>,
    platform: Arc<HeldPlatform>,
    authorization: Arc<Authorization>,
    time: Arc<TimeGuard>,
    settings: Settings,
    /// Key registration's coordinator for this Plane's space: the Hosts enrolled, the
    /// registrations held, the Hosts revoked and their keys to report.
    registrar: Registrar,
    /// When the Authority Plane's revocations were last read here, or it started: past
    /// `revocation.max_staleness`, degraded.
    revocations: Freshness,
    /// One batch judged and kept at a time in this process: what a trail holds is read and
    /// written under it, and the store refuses a trail another instance moved meanwhile.
    writing: Mutex<()>,
    /// The recovery principals `auditPlane.recovery` names: each may read a restored Authority
    /// Plane's export with its certificate, and nothing else (D-892).
    recovery: Vec<permguard_core::planes::settings::RecoveryPrincipal>,
    /// Where the reads it must record are recorded: its own trail.
    audit: Option<permguard_host::composition::AuditHandle<crate::recovery::AuditPlaneAudit>>,
}

impl std::fmt::Debug for AuditPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditPlane")
            .field("own", &self.own.to_string())
            .finish_non_exhaustive()
    }
}

impl AuditPlane {
    /// The Audit Plane `own`, on the Host `own_host`, keeping in `store`, reading the platform
    /// record from `platform`, coordinating Key registration with `registrar`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        own: PermguardId,
        own_host: Option<HostId>,
        store: Arc<dyn Store>,
        platform: Arc<HeldPlatform>,
        authorization: Arc<Authorization>,
        time: Arc<TimeGuard>,
        settings: Settings,
        registrar: Registrar,
    ) -> Self {
        // Degraded until its first read of the revocations, then past `revocation.max_staleness`
        // from its last one.
        let revocations = Freshness::new(std::time::Duration::from_secs(
            settings.revocation_max_staleness,
        ));
        Self {
            own,
            own_host,
            store,
            platform,
            authorization,
            time,
            settings,
            registrar,
            revocations,
            writing: Mutex::new(()),
            recovery: Vec::new(),
            audit: None,
        }
    }

    /// This Audit Plane, admitting `recovery`, the recovery principals of its configuration, for
    /// a restored Authority Plane's export (D-892).
    #[must_use]
    pub fn recovering_for(
        mut self,
        recovery: Vec<permguard_core::planes::settings::RecoveryPrincipal>,
    ) -> Self {
        self.recovery = recovery;
        self
    }

    /// This Audit Plane, recording what it must in its own trail through `audit`.
    #[must_use]
    pub fn recording(
        mut self,
        audit: Option<permguard_host::composition::AuditHandle<crate::recovery::AuditPlaneAudit>>,
    ) -> Self {
        self.audit = audit;
        self
    }

    /// The recovery principals it admits.
    pub fn recovery(&self) -> &[permguard_core::planes::settings::RecoveryPrincipal] {
        &self.recovery
    }

    pub(crate) fn audit(
        &self,
    ) -> Option<&permguard_host::composition::AuditHandle<crate::recovery::AuditPlaneAudit>> {
        self.audit.as_ref()
    }

    /// Key registration's coordinator for this Plane's space.
    pub fn registrar(&self) -> &Registrar {
        &self.registrar
    }

    pub(crate) fn authorization(&self) -> &Authorization {
        &self.authorization
    }

    /// When the Authority Plane's revocations were last read here, against
    /// `revocation.max_staleness`.
    pub(crate) fn revocations(&self) -> &Freshness {
        &self.revocations
    }

    /// Whether it is degraded now: the Authority Plane's revocations not read within
    /// `revocation.max_staleness`, so it accepts no write.
    pub fn degraded(&self) -> bool {
        self.revocations.degraded(self.now())
    }

    /// Its identifier.
    pub fn identifier(&self) -> &PermguardId {
        &self.own
    }

    /// Its settings.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub(crate) fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub(crate) fn now(&self) -> u64 {
        self.time.now_secs()
    }

    /// How it stands now toward the platform record its Host holds.
    pub fn standing(&self) -> Standing {
        Standing::of(&self.own, self.platform.current().as_ref())
    }

    /// The Audit Planes before this one, as the record lists them.
    fn history(&self) -> Vec<String> {
        self.platform
            .current()
            .map(|record| {
                record
                    .audit()
                    .history
                    .iter()
                    .map(|former| former.identifier.to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Refuses a write unless this Audit Plane is the active one: one in the record's `history`,
    /// or one the record does not name, accepts no batch and no registration.
    pub(crate) fn writable(&self) -> Result<(), Refusal> {
        match self.standing() {
            Standing::Active => Ok(()),
            standing => {
                // A Host that ships here holds a record naming this Plane: this Host's may lag,
                // so it is read again at once.
                self.platform.want();
                Err(Refusal::new(
                    ErrorClass::Validation,
                    codes::iam::INFRASTRUCTURE_MISMATCH,
                    match standing {
                        Standing::ReadOnly => format!(
                            "`{}` is in the platform record's history: it receives nothing, and \
                             answers reads only",
                            self.own
                        ),
                        _ => format!(
                            "the platform record does not name `{}` as the partition's Audit \
                             Plane",
                            self.own
                        ),
                    },
                ))
            }
        }
    }

    /// Refuses a read while this Audit Plane is not ready: the record names it neither active nor
    /// in its `history`.
    pub(crate) fn readable(&self) -> Result<(), Refusal> {
        if self.standing().reads() {
            return Ok(());
        }
        Err(Refusal::new(
            ErrorClass::Unavailable,
            codes::common::PLANE_NOT_READY,
            format!(
                "the Audit Plane is not ready: the platform record names `{}` neither as the \
                 partition's Audit Plane nor in its history (infrastructure_mismatch)",
                self.own
            ),
        ))
    }

    /// Authorizes `actor` for `operation` on `resource`.
    pub(crate) fn authorize(
        &self,
        actor: &Actor,
        operation: &str,
        resource: &Resource,
    ) -> Result<(), Refusal> {
        self.authorization
            .authorize(actor, operation, resource)
            .map_err(Refusal::from)
    }

    /// Refuses a caller who holds nothing for `audit.read` on this Audit Plane: what every read
    /// asks before it reads anything the call names.
    pub(crate) fn may_read(&self, actor: &Actor) -> Result<(), Refusal> {
        self.authorization
            .may_act_under(actor, READ, &Resource::plane(crate::PLANE))
            .map_err(Refusal::from)
    }

    /// Opens a stream of `audit.ship` batches for `actor`: a token holding `audit.ship` on
    /// `plane/audit/*`, toward this Audit Plane, active, checked as every batch's is.
    pub fn stream(self: &Arc<Self>, actor: &Actor) -> Result<Stream, Refusal> {
        self.authorize(actor, SHIP, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.commits(actor, &call)?;
        Ok(Stream::new(Arc::clone(self), call))
    }

    /// Who ships the trails of `batch`, `call` proving `credential`: the Host itself for its own
    /// trail, the space registered here for a space's, of a Host not revoked, each on a call
    /// proving the credential key its registration here proved. Answers the boot of the
    /// registration it ships under, or that the key the registration names is revoked.
    fn bound(
        &self,
        call: &Call,
        credential: &CredentialKey,
        batch: &Batch,
    ) -> Result<Shipping, Refusal> {
        let denied = |why: String| Refusal::Denied(AccessDenial::forbidden(why));
        let host_id = batch.host_id.hyphenated();
        if self
            .store
            .registered(&batch.host_id, None)
            .map_err(crate::unavailable)?
            .is_none()
        {
            return Err(denied(format!(
                "the Host {host_id} has not registered at this Audit Plane: it registers before \
                 it ships"
            )));
        }
        let registry = self.registrar().registry().map_err(answer_of)?;
        if registry
            .hosts
            .get(&batch.host_id)
            .is_some_and(|host| host.revoked_at.is_some())
        {
            return Err(denied(format!(
                "the Host {host_id} is revoked: nothing it registered ships here"
            )));
        }
        let shipper = match &batch.plane_id {
            None if call.is_host(&batch.host_id) => self.store.registered(&batch.host_id, None),
            None => {
                return Err(denied(format!(
                    "the Host's own trail is shipped with the Host's token, not `{}`'s",
                    call.subject
                )));
            }
            Some(plane_id) => self.store.registered(&batch.host_id, Some(plane_id)),
        }
        .map_err(crate::unavailable)?
        .filter(|registered| registered.identifier == call.subject)
        .ok_or_else(|| {
            denied(format!(
                "a space's trail is shipped with the token of the space registered here, not \
                 `{}`'s",
                call.subject
            ))
        })?;
        // The key the call proves is the registration's: a replica on another Host, or any other
        // holder of the identifier's token, ships nothing into this trail.
        if shipper.credential_key != credential.thumbprint() {
            return Err(denied(
                "the call proves another credential key than the registration held here: a \
                 trail is shipped only on a call proving the key its registration proved"
                    .to_owned(),
            ));
        }
        if registry.revoked_keys.contains_key(&shipper.credential_key) {
            return Ok(Shipping::KeyRevoked);
        }
        Ok(Shipping::Bound(shipper.boot_id))
    }

    /// Accepts `batch` on a call of `actor` proving `credential`: checked as a unary call is, at
    /// acceptance and again inside the commit that keeps it, verified, kept before it is
    /// acknowledged. Every write it makes holds with the Host's backup barrier.
    pub(crate) fn accept(
        &self,
        actor: &Actor,
        credential: &CredentialKey,
        batch: &Batch,
    ) -> Result<Ack, Refusal> {
        self.authorize(actor, SHIP, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.writable()?;
        if batch.audit_plane.as_ref() != Some(&self.own) {
            return Err(Refusal::new(
                ErrorClass::Validation,
                codes::iam::INFRASTRUCTURE_MISMATCH,
                format!(
                    "the batch is for `{}`, and this is `{}`",
                    batch
                        .audit_plane
                        .as_ref()
                        .map_or("no Audit Plane", PermguardId::as_str),
                    self.own
                ),
            ));
        }
        self.commits(actor, &call)?;
        let shipping = self.bound(&call, credential, batch)?;
        self.beside(|| self.kept(actor, &call, batch, shipping))?
    }

    /// Hears `heartbeat`, `audit.ship` with no batch, on a call of `actor` proving `credential`
    /// (`req1-iam-community.md` Audit Plane, Heartbeat): the Host's own token, for this Audit
    /// Plane, active; the Host registered here, not revoked, its registration's credential key
    /// and boot the call's and the heartbeat's. Checked at acceptance and again in the commit
    /// that keeps it; it records the Host's contact, its own space's live session and each trail
    /// as the Host states it, so a trail that stopped shows. Every write holds with the Host's
    /// backup barrier.
    pub fn heartbeat(
        &self,
        actor: &Actor,
        credential: &CredentialKey,
        heartbeat: &Heartbeat,
    ) -> Result<HeartbeatAck, Refusal> {
        self.authorize(actor, SHIP, &Resource::plane(crate::PLANE))?;
        let call = Call::of(actor)?;
        self.writable()?;
        if heartbeat.audit_plane != self.own {
            self.platform.want();
            return Err(Refusal::new(
                ErrorClass::Validation,
                codes::iam::INFRASTRUCTURE_MISMATCH,
                format!(
                    "the heartbeat is for `{}`, and this is `{}`",
                    heartbeat.audit_plane, self.own
                ),
            ));
        }
        self.commits(actor, &call)?;
        let denied = |why: String| Refusal::Denied(AccessDenial::forbidden(why));
        let host_id = heartbeat.host_id.hyphenated();
        if !call.is_host(&heartbeat.host_id) {
            return Err(denied(format!(
                "a heartbeat is sent with the Host's own token, not `{}`'s",
                call.subject
            )));
        }
        let host = self
            .store
            .registered(&heartbeat.host_id, None)
            .map_err(crate::unavailable)?
            .ok_or_else(|| {
                denied(format!(
                    "the Host {host_id} has not registered at this Audit Plane: it registers \
                     before it ships"
                ))
            })?;
        let registry = self.registrar().registry().map_err(answer_of)?;
        if registry
            .hosts
            .get(&heartbeat.host_id)
            .is_some_and(|held| held.revoked_at.is_some())
        {
            return Err(denied(format!(
                "the Host {host_id} is revoked: it ships nothing here"
            )));
        }
        if host.credential_key != credential.thumbprint()
            || registry.revoked_keys.contains_key(&host.credential_key)
        {
            return Err(denied(
                "the call proves another credential key than the Host's registration held here, \
                 or a revoked one"
                    .to_owned(),
            ));
        }
        // The session a heartbeat keeps live is the boot that registered: a Host started again
        // registers its new boot first, so a clone never ships under another's registration.
        if host.boot_id != heartbeat.boot_id || host.generation != heartbeat.generation.value() {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::iam::REGISTRATION_STALE,
                "the heartbeat's boot or generation is not the Host's registration held here: the \
                 Host registers this boot first",
            ));
        }
        let now = self.now();
        let text = |digest| permguard_objects::digest::Digest::from_raw(digest).to_string();
        let stated = Stated {
            host_id: heartbeat.host_id,
            boot_id: heartbeat.boot_id,
            at: now,
            heads: heartbeat
                .trails
                .iter()
                .map(|head| StatedHead {
                    trail: head.trail.clone(),
                    plane_id: head.plane_id,
                    last_seq: head.last_seq,
                    last_record: head.last_record.map(text),
                    checkpoint: head.checkpoint.map(text),
                    unreadable: head.unreadable,
                    at: None,
                    restored_at: heartbeat.restored_at,
                })
                .collect(),
            audit_rollback: heartbeat
                .audit_rollback
                .iter()
                .map(|rolled| crate::store::StatedRollback {
                    trail: rolled.trail.clone(),
                    plane_id: rolled.plane_id,
                    acknowledged: rolled.acknowledged,
                    kept: rolled.kept,
                    at: None,
                    restored_at: heartbeat.restored_at,
                })
                .collect(),
        };
        // What this Audit Plane keeps of each trail stated: the Host compares it with what it was
        // acknowledged, and reports `audit_rollback` when it is less.
        let mut kept = Vec::with_capacity(heartbeat.trails.len());
        for head in &heartbeat.trails {
            let digest = crate::trail::TrailKey {
                host_id: heartbeat.host_id,
                plane_id: head.plane_id,
                name: head.trail.clone(),
            }
            .digest();
            let held = self.store.trail(&digest).map_err(crate::unavailable)?;
            kept.push(permguard_host::audit::ship::TrailKept {
                trail: head.trail.clone(),
                plane_id: head.plane_id,
                through: held.map(|trail| trail.last_seq),
            });
        }
        self.beside(|| {
            let commit = || self.commits(actor, &call);
            match self.store.heard(&stated, &commit) {
                Ok(Ok(())) => {}
                Ok(Err(refusal)) => return Err(refusal),
                Err(error) => return Err(crate::unavailable(error)),
            }
            // A Host that stops gracefully ends every session of its boot, its own and its
            // spaces': the next boot registers at once, never refused as a clone (Key
            // registration, "once the last holder's session has ended, closed or past its lease").
            if heartbeat.stopping {
                let ended = self
                    .store
                    .close_sessions(&heartbeat.host_id, &heartbeat.boot_id)
                    .map_err(crate::unavailable)?;
                tracing::info!(
                    event.name = "audit_plane.sessions_closed",
                    component = "audit-plane",
                    host_id = %host_id,
                    sessions = ended,
                    "a Host stopping ended the audit.ship sessions of its boot"
                );
            } else {
                self.store
                    .open_session(
                        &Session {
                            host_id: heartbeat.host_id,
                            space: *permguard_host_core::ids::PlaneId::HOST.as_bytes(),
                            boot_id: heartbeat.boot_id,
                            expires_at: call.expires_at,
                        },
                        now,
                    )
                    .map_err(crate::unavailable)?;
            }
            self.store
                .contact(&heartbeat.host_id, now)
                .map_err(crate::unavailable)
        })??;
        Ok(HeartbeatAck {
            audit_plane: self.own.clone(),
            host_id: heartbeat.host_id,
            received_at: now,
            kept,
        })
    }

    /// Runs `write`, a write of this Plane outside the mutation transaction, held by the Host's
    /// backup barrier as a mutation is: while a barrier holds, refused, retryably, and nothing
    /// written; one under way finishes before a snapshot is taken.
    fn beside<R>(&self, write: impl FnOnce() -> R) -> Result<R, Refusal> {
        self.registrar.mutations().beside(write).map_err(|why| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                format!("{why}: send it again"),
            )
        })
    }

    /// Judges and keeps `batch`, bound already, under the backup barrier.
    fn kept(
        &self,
        actor: &Actor,
        call: &Call,
        batch: &Batch,
        shipping: Shipping,
    ) -> Result<Ack, Refusal> {
        let now = self.now();
        let boot = match shipping {
            Shipping::Bound(boot) => boot,
            // A batch under a revoked key, not acknowledged yet, goes to the quarantine (Revocation,
            // Key of a replica revoked).
            Shipping::KeyRevoked => {
                return self.quarantined(
                    batch,
                    crate::store::Reason::Unverified {
                        trail: batch.trail.clone(),
                        detail: "the credential key its registration proved is revoked".to_owned(),
                    },
                    Refusal::Denied(AccessDenial::forbidden(
                        "the credential key the trail's registration proved is revoked: the \
                         batch is kept in the quarantine, and the trail ships again under a new \
                         registration",
                    )),
                    now,
                );
            }
        };
        self.store
            .open_session(
                &Session {
                    host_id: batch.host_id,
                    space: batch
                        .plane_id
                        .unwrap_or(*permguard_host_core::ids::PlaneId::HOST.as_bytes()),
                    boot_id: boot,
                    expires_at: call.expires_at,
                },
                now,
            )
            .map_err(crate::unavailable)?;
        self.store
            .contact(&batch.host_id, now)
            .map_err(crate::unavailable)?;
        let (used, _) = self
            .store
            .quarantine_usage(&batch.host_id)
            .map_err(crate::unavailable)?;
        if used >= self.settings.quota.host {
            return Err(Refusal::new(
                ErrorClass::Unavailable,
                codes::stream::QUOTA_EXHAUSTED,
                "the Host's batches fill its quarantine quota: its next batches are refused until \
                 the quarantine's retention frees it",
            ));
        }
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let key = crate::trail::TrailKey {
            host_id: batch.host_id,
            plane_id: batch.plane_id,
            name: batch.trail.clone(),
        };
        let held = self
            .store
            .trail(&key.digest())
            .map_err(crate::unavailable)?;
        let keys =
            ingest::keys_of(self.store.as_ref(), &batch.host_id).map_err(crate::unavailable)?;
        let judged = ingest::judge(
            self.store.as_ref(),
            &self.own,
            &self.history(),
            batch,
            held.as_ref(),
            keys.as_ref(),
            now,
        )?;
        match judged {
            Judged::Kept(ack) => Ok(ack),
            Judged::Keep(keep, ack) => {
                // Again in the commit: a write begun under a valid token that would commit past
                // its expiry, or once this Plane is no longer the active one, is not kept.
                let commit = || self.commits(actor, call);
                match self.store.keep(&keep, &commit) {
                    Ok(Ok(())) => Ok(ack),
                    Ok(Err(refusal)) => Err(refusal),
                    Err(StoreError::Moved) => Err(Refusal::new(
                        ErrorClass::Unavailable,
                        codes::common::UNAVAILABLE,
                        "the trail moved while the batch was judged: send it again",
                    )),
                    Err(error) => Err(crate::unavailable(error)),
                }
            }
            Judged::Quarantine(reason, refusal) => self.quarantined(batch, reason, refusal, now),
        }
    }

    /// Keeps `batch` in the quarantine for `reason`, as evidence, within its quotas, and answers
    /// `refusal`; a full quarantine keeps it not, and answers so.
    fn quarantined(
        &self,
        batch: &Batch,
        reason: crate::store::Reason,
        refusal: Refusal,
        now: u64,
    ) -> Result<Ack, Refusal> {
        let bytes = batch.encode().map_err(|error| {
            Refusal::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                error.0,
            )
        })?;
        let entry = Quarantined {
            host_id: batch.host_id,
            digest: ingest::batch_digest(&bytes),
            size: bytes.len() as u64,
            arrived_at: now,
            reason,
            bytes: Some(bytes),
        };
        let kept = self
            .store
            .quarantine(&entry, self.settings.quota)
            .map_err(crate::unavailable)?;
        tracing::warn!(
            event.name = "audit.batch_quarantined",
            component = crate::COMPONENT,
            host_id = %batch.host_id.hyphenated(),
            trail = %batch.trail,
            batch = %entry.digest,
            kept,
            error.code = refusal.code(),
            "a batch was refused, and the quarantine keeps the first of its fork or gap as evidence"
        );
        if kept {
            Err(refusal)
        } else {
            Err(Refusal::new(
                ErrorClass::Unavailable,
                codes::stream::QUOTA_EXHAUSTED,
                "the quarantine is full: the refused batch is not kept, and it is refused",
            ))
        }
    }

    /// Applies the Authority Plane's revocations, read whole now: each Host enrolled here that
    /// they name revoked here, each key a registration here proved revoked with its registration
    /// (`req1-iam-community.md` Revocation), then the read recorded, so the Audit Plane is not
    /// degraded until `revocation.max_staleness` from now.
    pub fn learn(&self, revoked: &Revoked, initiator: &Principal) -> Result<Learnt, Refusal> {
        let learnt = revocations::learn(&self.registrar, &self.own, revoked, initiator, self.now())
            .map_err(answer_of)?;
        self.revocations.read(self.now());
        Ok(learnt)
    }

    /// The Audit Plane's own checks of `registration` under `call`, whose subject is what it
    /// registers: what it keeps once the registrar has verified the registration.
    pub(crate) fn prepare(
        &self,
        call: &Call,
        registration: &Registration,
    ) -> Result<Registered, Refusal> {
        let invalid = |why: String| {
            Refusal::new(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
        };
        let conflict =
            |why: String| Refusal::new(ErrorClass::Conflict, codes::common::CONFLICT, why);
        if call.subject != registration.identifier {
            return Err(Refusal::Denied(AccessDenial::forbidden(format!(
                "`{}` registers only itself, not `{}`",
                call.subject, registration.identifier
            ))));
        }
        let partition =
            |identifier: &PermguardId| (identifier.org().clone(), identifier.partition());
        if partition(&registration.identifier) != partition(&self.own) {
            return Err(invalid(format!(
                "`{}` is of another org or partition than this Audit Plane",
                registration.identifier
            )));
        }
        match (&registration.plane_id, &registration.operations) {
            (None, Some(_)) if call.is_host(&registration.host_id) => {}
            (None, _) => {
                return Err(invalid(
                    "the Host registers itself, `…/host/<host_id>`, with its `host.operations` \
                     keys"
                        .to_owned(),
                ));
            }
            (Some(_), None) if registration.identifier.kind() != Kind::Host => {}
            (Some(_), _) => {
                return Err(invalid(
                    "a space registers its own identifier, and no `host.operations` key".to_owned(),
                ));
            }
        }
        if let Some((document, _)) = &registration.operations {
            permguard_host::audit::checkpoint::Keys::from_document(document)
                .map_err(|why| invalid(format!("the Host's `host.operations` keys: {why}")))?;
        }
        let host = self
            .store
            .registered(&registration.host_id, None)
            .map_err(crate::unavailable)?;
        // A known Host keeps its identity key: a new one only once the old one is revoked and the
        // Host is admitted again.
        if let Some(host) = &host
            && host.host_key != registration.host_key
        {
            return Err(conflict(format!(
                "the Host {} registered here with another identity key",
                registration.host_id.hyphenated()
            )));
        }
        if let Some(plane_id) = &registration.plane_id {
            if host.is_none() {
                return Err(Refusal::Denied(AccessDenial::forbidden(
                    "a space registers only on a Host registered here first",
                )));
            }
            // Witnessed means another failure domain: under `regulated` a space of this Audit
            // Plane's own Host is refused.
            if self.settings.regulated && self.own_host == Some(registration.host_id) {
                return Err(Refusal::Denied(AccessDenial::forbidden(
                    "under `regulated` the Audit Plane refuses the registration of a space on its \
                     own Host",
                )));
            }
            if let Some(bound) = self
                .store
                .registered_plane(plane_id)
                .map_err(crate::unavailable)?
                && (bound.host_id != registration.host_id
                    || bound.identifier != registration.identifier)
            {
                return Err(conflict(
                    "the space is bound to another Host or identifier at this Audit Plane"
                        .to_owned(),
                ));
            }
        }
        let (operations, epoch) = match &registration.operations {
            Some((document, epoch)) => (Some(document.clone()), *epoch),
            None => (None, 0),
        };
        Ok(Registered {
            identifier: registration.identifier.clone(),
            host_id: registration.host_id,
            host_key: registration.host_key.clone(),
            credential_key: registration.credential_key.clone(),
            plane_id: registration.plane_id,
            boot_id: registration.boot_id,
            generation: registration.generation,
            operations,
            epoch,
            earlier: registration.earlier.clone(),
            at: self.now(),
        })
    }

    /// Keeps `registered`, checked again in the commit against the token of `actor`'s call.
    pub(crate) fn keep(
        &self,
        actor: &Actor,
        call: &Call,
        registered: &Registered,
    ) -> Result<(), Refusal> {
        let commit = || self.commits(actor, call);
        match self.beside(|| self.store.register(registered, &commit))? {
            Ok(answer) => answer,
            Err(error) => Err(crate::unavailable(error)),
        }
    }

    /// Drops the bytes of every quarantined batch past `audit.quarantine.retention`, keeping its
    /// digest, size and arrival, but of a batch one of the Host's `holds` keeps
    /// (`req1-iam-community.md` Audit Plane, Hold): answers how many lost them. Holds that cannot
    /// be read drop nothing, as they sweep nothing from a Control Plane's ledgers.
    /// Records the Hosts that ship here by their liveness ([`HOSTS`]) and what the quarantine
    /// holds ([`QUARANTINE_BYTES`]) in `metrics`: a Host gone stale or dead, and a quarantine
    /// filling, seen without a read of the API.
    pub fn measure(&self, metrics: &permguard_core::Metrics) -> Result<(), StoreError> {
        use permguard_core::metrics::labels;
        let now = self.now();
        let (mut live, mut stale, mut dead) = (0_u64, 0_u64, 0_u64);
        let mut after = None;
        loop {
            let page = self.store.contacts(after.as_ref(), MEASURE_PAGE)?;
            for (_, last_contact) in &page {
                match liveness(&self.settings, *last_contact, now) {
                    "live" => live += 1,
                    "stale" => stale += 1,
                    _ => dead += 1,
                }
            }
            if page.len() < MEASURE_PAGE {
                break;
            }
            after = page.last().map(|(host_id, _)| *host_id);
        }
        for (state, count) in [("live", live), ("stale", stale), ("dead", dead)] {
            metrics.set(&HOSTS, &[(labels::LIVENESS, state)], count as f64);
        }
        // Every Host's bytes together, asked beside no Host's own.
        let (_, all) = self.store.quarantine_usage(&HostId::from_bytes([0; 16]))?;
        metrics.set(&QUARANTINE_BYTES, &[], all as f64);
        Ok(())
    }

    pub fn expire_quarantine(&self, holds: &dyn HoldStore) -> Result<u64, StoreError> {
        let now = self.now();
        let holds = holds.list().map_err(|error| {
            StoreError::Unavailable(format!(
                "the holds could not be read: no batch loses its bytes this pass: {error}"
            ))
        })?;
        let held = |host_id: &HostId, digest: &str| {
            holds
                .iter()
                .any(|hold| hold.keeps_batch(*host_id, digest, now))
        };
        let before = now.saturating_sub(self.settings.quarantine_retention);
        self.registrar
            .mutations()
            .beside(|| self.store.expire_quarantine(before, &held))
            .map_err(StoreError::Unavailable)?
    }
}

/// The Audit Plane's store on a backend that is not a volume: what the composition hands it among
/// the context's extensions, opened for the space the Plane runs in, by its plane id.
pub struct AuditStores {
    pub space: OpenSpace,
}

/// What opens a space's store on the shared backend, by its plane id.
pub type OpenSpace =
    Box<dyn Fn(permguard_host_core::ids::PlaneId) -> Result<Arc<dyn Store>, String> + Send + Sync>;

/// The facade, composed once from the Host's handles and shared by whatever serves it: `None`
/// when the Plane is dormant or could not compose, as the log says why.
#[derive(Default)]
pub struct Composition {
    plane: OnceLock<Option<Arc<AuditPlane>>>,
}

impl Composition {
    /// The facade under `context`, composed at the first call.
    pub fn plane(&self, context: &PlaneContext<'_>) -> Option<Arc<AuditPlane>> {
        self.plane.get_or_init(|| compose(context)).clone()
    }
}

/// Whether the Audit Plane has a listener of its own: without one it is dormant, as every Plane
/// given no address is.
fn listening(config: &Config) -> bool {
    plane_http_base(config, PlaneName::AUDIT).is_some()
        || config
            .setting(PlaneSettingKeys::AUDIT.grpc().addr)
            .is_some_and(|address| !address.trim().is_empty())
}

/// Whether the Audit Plane, though selected, has nothing to serve under `config`.
pub fn dormant(config: &Config) -> bool {
    !listening(config)
}

/// What the Audit Plane declares to the Host, wherever it is composed: the Host's holds, which
/// keep a quarantined batch past its retention (`req1-iam-community.md` Audit Plane, Hold), and
/// Key registration's mutation domain, a security mutation of its space.
pub fn declaration(_config: &Config) -> permguard_host::composition::Declaration {
    permguard_host::composition::Declaration::new(crate::PLANE)
        .reads_holds()
        .mutates(registrar::AUDIT_DOMAIN)
        .audits::<crate::recovery::AuditPlaneAudit>()
}

fn compose(context: &PlaneContext<'_>) -> Option<Arc<AuditPlane>> {
    let config = context.config();
    let fail = |what: &str, error: &dyn std::fmt::Display| {
        tracing::error!(
            event.name = "audit.unserved",
            component = crate::COMPONENT,
            error = %error,
            "the Audit Plane serves nothing: {what}"
        );
    };
    let Some(registration) = context.handles::<HostRegistration>() else {
        fail("no Host registered it", &"no registration");
        return None;
    };
    // Its identifier is its space's, which its Host took from its credential at start: a
    // certificate's URI SAN, or what the published Identity Sources map an SVID or an external
    // PKI's names to (The infrastructure's sources).
    let Some(own) = registration.space().map(|space| space.identifier().clone()) else {
        fail("the Host gives it no space", &"no space");
        return None;
    };
    let Some(platform) = context.extension::<HeldPlatform>() else {
        fail(
            "its Host holds no platform record",
            &"no Platform Plane is followed",
        );
        return None;
    };
    let store: Arc<dyn Store> = match context.extension::<AuditStores>() {
        Some(stores) => {
            let Some(space) = registration.space() else {
                fail("the Host gives it no space", &"no space");
                return None;
            };
            match (stores.space)(space.plane_id()) {
                Ok(store) => store,
                Err(error) => {
                    fail("its store does not open", &error);
                    return None;
                }
            }
        }
        None => match registration.state_dir() {
            Ok(Some((dir, options))) => match crate::store::files::FileStore::open(dir, options) {
                Ok(store) => Arc::new(store),
                Err(error) => {
                    fail("its store does not open", &error);
                    return None;
                }
            },
            Ok(None) => {
                fail("the Host composes no volume", &"no volume");
                return None;
            }
            Err(error) => {
                fail("its directory does not open", &error);
                return None;
            }
        },
    };
    let shared = context.extension::<SharedRegistrations>();
    let registrar =
        match registrar::of_plane(&registration, shared.as_deref(), registrar::AUDIT_DOMAIN) {
            Ok(registrar) => registrar.metered(context.metrics().clone()),
            Err(error) => {
                fail("its registrations do not open", &error);
                return None;
            }
        };
    let recovery = match permguard_core::planes::settings::audit_recovery(config) {
        Ok(recovery) => recovery,
        Err(error) => {
            fail("its recovery principals do not read", &format!("{error:#}"));
            return None;
        }
    };
    let audit = match registration.audit::<crate::recovery::AuditPlaneAudit>() {
        Ok(audit) => audit,
        Err(error) => {
            fail("it declared no audit schema", &error);
            return None;
        }
    };
    let time = Arc::new(TimeGuard::system(config.time_max_clock_skew()));
    Some(Arc::new(
        AuditPlane::new(
            own,
            registration.host_id(),
            store,
            platform,
            registration.authorization(),
            time,
            Settings::of(config),
            registrar,
        )
        .recovering_for(recovery)
        .recording(audit),
    ))
}
