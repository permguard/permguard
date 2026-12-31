// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The receiving side of `audit.ship` and of the registrations (`req1-iam-community.md` Audit
//! Plane; Changing the Audit Plane, the rules after the step table).
//!
//! ```text
//! batch ─▶ the call's own token, as a unary call's: `audit.ship`, not expired, not revoked, the
//!          Plane not degraded; its subject the Host or the space that wrote the trail, the key
//!          the call proves the one that space registered here, not revoked
//!       ─▶ the Audit Plane it names: this one, active
//!       ─▶ every record: of the trail, its Host and space, consecutive and chained
//!       ─▶ the trail's start: its first record, its anchor or a handover, else a gap
//!       ─▶ every seal: under the Host's registered keys, chained, over records kept
//!       ─▶ every record past the last seal: naming a key the Host registered here
//!       ─▶ kept, the token checked again inside the commit ─▶ acknowledged
//! ```
//!
//! A batch already kept is acknowledged again and adds nothing. One whose first record does not
//! continue the last kept is a fork, one that starts beyond it a gap, one with a record or seal no
//! registered key verifies is unverified: each is refused and kept in the quarantine with its
//! digest, as evidence, within the quotas.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use permguard_core::authz::{Actor, Principal};
use permguard_core::codes;
use permguard_core::identifier::{HostId, Kind, PermguardId};
use permguard_core::{AccessDenial, ErrorClass, Refusal};
use permguard_host::audit::checkpoint::{self, Anchor, Keys, envelope_digest};
use permguard_host::audit::record::{AuditRecord, FactValue, digest_of, genesis};
use permguard_host::audit::ship::{Ack, Batch};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::membership::registration::keys::CredentialKey;
use permguard_host_core::ids::PlaneId;

use crate::plane::AuditPlane;
use crate::store::{Keep, Reason, Store, StoreError};
use crate::trail::{
    HANDOVER_ACTION, HANDOVER_AUDIT_PLANE, HANDOVER_CHECKPOINT, KeptRecord, KeptSeal, Start, Trail,
    TrailKey,
};

/// Who calls, as the token of its call says: its subject and when the token expires. Every write
/// is checked against it when it is accepted and again inside the commit that keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub subject: PermguardId,
    /// The token's `exp`, seconds.
    pub expires_at: u64,
}

impl Call {
    /// The call `actor` makes: a token's subject, by its identifier. Any other caller is refused.
    pub fn of(actor: &Actor) -> Result<Self, Refusal> {
        let Actor::Authenticated(context) = actor else {
            return Err(AccessDenial::unauthenticated("an access token is required").into());
        };
        let (Some(token), Principal::Identifier { identifier, .. }) =
            (context.token(), context.authorization_principal())
        else {
            return Err(AccessDenial::unauthenticated("an access token is required").into());
        };
        Ok(Self {
            subject: identifier.clone(),
            expires_at: token.expires_at,
        })
    }

    /// Whether the token has expired at `now`, with the tolerance every Plane gives a token's
    /// expiry: nothing is accepted nor committed under it from then.
    pub fn expired(&self, now: u64) -> bool {
        Self::expired_at(self.expires_at, now)
    }

    /// Whether a token whose `exp` is `expires_at` has expired at `now`.
    pub fn expired_at(expires_at: u64, now: u64) -> bool {
        expires_at.saturating_add(CLOCK_SKEW) <= now
    }

    /// Refuses once the token has expired at `now`: the write is sent again with a new token.
    pub fn stands(&self, now: u64) -> Result<(), Refusal> {
        if self.expired(now) {
            return Err(AccessDenial::unauthenticated(
                "the access token of this call has expired: the write is not kept, send it again \
                 with a new token",
            )
            .into());
        }
        Ok(())
    }

    /// Whether the subject is the Host `host_id`: `…/host/<host_id>`.
    pub fn is_host(&self, host_id: &HostId) -> bool {
        self.subject.kind() == Kind::Host
            && self
                .subject
                .name()
                .is_some_and(|name| name.as_str() == host_id.hyphenated())
    }
}

/// A registration at this Audit Plane, as the Key registration codec read it: what binds a space,
/// or the Host itself, to the Host, and, for the Host, the `host.operations` keys its seals are
/// verified with. The body's signatures, its `previous` and its challenge are checked where it is
/// decoded, before it reaches the Audit Plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// The Host's identifier, `…/host/<host_id>`, or the space's.
    pub identifier: PermguardId,
    pub host_id: HostId,
    /// The thumbprint of the Host's identity key.
    pub host_key: String,
    /// The RFC 7638 thumbprint of the credential key the registration's call proves.
    pub credential_key: String,
    /// The space's id; `None` for the Host's own registration.
    pub plane_id: Option<[u8; 16]>,
    pub boot_id: [u8; 16],
    /// `claim_generation` on a volume, `lease_generation` on a shared Host.
    pub generation: u64,
    /// For the Host: its `host.operations` keys as `permguard host keys export` prints them, and
    /// the epoch of that key set.
    pub operations: Option<(String, u64)>,
    /// For the Host: the earlier epochs it carried, verification only (D-942).
    pub earlier: Option<crate::store::Earlier>,
}

/// The Host's `host.operations` keys at this Audit Plane: those registered to sign, up to the epoch
/// registered last, and the earlier ones it carried, which verify only what a trail holds before
/// its handover here, never anything written after it (D-942).
pub(crate) struct HostKeys {
    pub signing: Keys,
    pub epoch: u64,
    pub carried: Option<(Keys, Vec<u64>)>,
}

impl HostKeys {
    /// Whether `epoch` is only carried: it verifies what was written before a handover alone.
    fn carried_only(&self, epoch: u64) -> bool {
        self.carried
            .as_ref()
            .is_some_and(|(_, epochs)| epochs.contains(&epoch))
    }
}

/// One stream of `audit.ship` batches, opened with the token of its call: closed once that token
/// has expired, so the Host sends the next batch on a new one, with a new token. Each batch is
/// checked against the token of its own call, never only the one that opened the stream.
pub struct Stream {
    plane: Arc<AuditPlane>,
    call: Call,
    closed: AtomicBool,
}

impl Stream {
    pub(crate) fn new(plane: Arc<AuditPlane>, call: Call) -> Self {
        Self {
            plane,
            call,
            closed: AtomicBool::new(false),
        }
    }

    /// Whether the stream is closed: its token expired.
    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Accepts `batch` on this stream, sent on a call of its own: `actor` its token and
    /// `credential` the key that call proves, checked as a unary call is, at acceptance and in
    /// the commit, then kept and acknowledged. The stream's own token expired closes it for good.
    pub fn accept(
        &self,
        actor: &Actor,
        credential: &CredentialKey,
        batch: &Batch,
    ) -> Result<Ack, Refusal> {
        if self.closed() || self.call.expired(self.plane.now()) {
            self.closed.store(true, Ordering::Release);
            return Err(AccessDenial::unauthenticated(
                "the stream's access token has expired: the stream is closed, open a new one with \
                 a new token",
            )
            .into());
        }
        let answer = self.plane.accept(actor, credential, batch);
        if self.call.expired(self.plane.now()) {
            self.closed.store(true, Ordering::Release);
        }
        answer
    }
}

/// What a batch comes to.
pub(crate) enum Judged {
    /// Something new to keep, and the acknowledgement once it is.
    Keep(Box<Keep>, Ack),
    /// Kept already: acknowledged again.
    Kept(Ack),
    /// Refused, and kept in the quarantine as evidence.
    Quarantine(Reason, Refusal),
}

fn conflict(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::new(ErrorClass::Conflict, code, message)
}

fn unverified(trail: &str, detail: impl Into<String>) -> (Reason, Refusal) {
    let detail = detail.into();
    (
        Reason::Unverified {
            trail: trail.to_owned(),
            detail: detail.clone(),
        },
        Refusal::new(
            ErrorClass::Validation,
            codes::common::FORGED,
            format!("the batch does not verify: {detail}"),
        ),
    )
}

/// One record of a batch, read.
struct Read {
    record: AuditRecord,
    bytes: Vec<u8>,
    digest: String,
}

/// The handover a record states, when it is one: the Audit Plane before and its checkpoint.
fn handover_of(record: &AuditRecord) -> Option<(String, String)> {
    if record.action != HANDOVER_ACTION {
        return None;
    }
    match (
        record.facts.get(HANDOVER_AUDIT_PLANE),
        record.facts.get(HANDOVER_CHECKPOINT),
    ) {
        (Some(FactValue::Text(audit_plane)), Some(FactValue::Text(checkpoint))) => {
            Some((audit_plane.clone(), checkpoint.clone()))
        }
        _ => None,
    }
}

/// The `security_seq` a record of a numbered security mutation carries.
fn security_seq_of(record: &AuditRecord) -> Option<(u64, u64)> {
    match (
        record.facts.get("security_epoch"),
        record.facts.get("security_number"),
    ) {
        (Some(FactValue::Uint(epoch)), Some(FactValue::Uint(number))) => Some((*epoch, *number)),
        _ => None,
    }
}

/// What a batch comes to against what the trail keeps: `held` the trail, `history` the Audit
/// Planes before this one, `keys` the Host's registered `host.operations` keys and the epoch they
/// were registered at, `now` the Audit Plane's clock.
#[allow(clippy::too_many_lines)]
pub(crate) fn judge(
    store: &dyn Store,
    own: &PermguardId,
    history: &[String],
    batch: &Batch,
    held: Option<&Trail>,
    keys: Option<&HostKeys>,
    now: u64,
) -> Result<Judged, Refusal> {
    let (key, tenant, zone) = TrailKey::parse(batch.host_id, batch.plane_id, &batch.trail)
        .map_err(|why| {
            Refusal::new(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
        })?;
    // The tenant and the zone are the trail's, read from its resource: a batch naming others is
    // not of this trail.
    if batch.tenant != tenant.to_string() || batch.zone != zone {
        return Err(Refusal::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            format!(
                "the batch names the tenant `{}` and the zone {:?}, and its trail's resource \
                 `{}` names `{tenant}` and {zone:?}",
                batch.tenant,
                batch.zone,
                key.resource()
            ),
        ));
    }
    let digest = key.digest();
    let mut read = Vec::with_capacity(batch.records.len());
    for bytes in &batch.records {
        let record = match AuditRecord::decode(bytes) {
            Ok(record) => record,
            Err(error) => {
                let (reason, refusal) = unverified(&batch.trail, format!("a record: {error}"));
                return Ok(Judged::Quarantine(reason, refusal));
            }
        };
        // Bound: a record of this trail, its Host and its space.
        if record.trail != batch.trail
            || record.host_id != batch.host_id
            || record.plane_id != batch.plane_id
            || record.resource != key.resource()
        {
            let (reason, refusal) = unverified(
                &batch.trail,
                format!(
                    "the record {} names another trail, Host or space than its batch",
                    record.seq
                ),
            );
            return Ok(Judged::Quarantine(reason, refusal));
        }
        if let Some(before) = read.last().map(|before: &Read| before.record.seq)
            && record.seq != before + 1
        {
            let (reason, refusal) = unverified(
                &batch.trail,
                format!(
                    "the record {} does not follow the record {before}",
                    record.seq
                ),
            );
            return Ok(Judged::Quarantine(reason, refusal));
        }
        let digest = digest_of(bytes).to_string();
        if let Some(before) = read.last()
            && record.previous.to_string() != before.digest
        {
            let (reason, refusal) = unverified(
                &batch.trail,
                format!(
                    "the record {} is not chained to the one before it",
                    record.seq
                ),
            );
            return Ok(Judged::Quarantine(reason, refusal));
        }
        read.push(Read {
            record,
            bytes: bytes.clone(),
            digest,
        });
    }

    // Where the batch's new records start, and what the trail starts from.
    let mut trail = match held {
        Some(trail) => trail.clone(),
        None => {
            let Some(first) = read.first() else {
                return Ok(gap(batch, 0, 0, None, None));
            };
            let start = if let Some(anchor) = &batch.anchor {
                let decoded = match Anchor::decode(anchor) {
                    Ok(decoded) if decoded.trail == batch.trail => decoded,
                    Ok(_) => {
                        let (reason, refusal) =
                            unverified(&batch.trail, "the anchor names another trail");
                        return Ok(Judged::Quarantine(reason, refusal));
                    }
                    Err(error) => {
                        let (reason, refusal) =
                            unverified(&batch.trail, format!("the anchor: {error}"));
                        return Ok(Judged::Quarantine(reason, refusal));
                    }
                };
                if first.record.seq != decoded.low_watermark {
                    return Ok(gap(
                        batch,
                        decoded.low_watermark,
                        first.record.seq.saturating_sub(1),
                        Some(first),
                        read.last(),
                    ));
                }
                Start::Anchor {
                    anchor: anchor.clone(),
                    low_watermark: decoded.low_watermark,
                    checkpoint: decoded.checkpoint.to_string(),
                }
            } else if let Some(handover) = &batch.handover {
                // The trail handed over from an Audit Plane before this one: its records from the
                // one after the checkpoint the handover names, which comes with them.
                let read = match handed_over(batch, &key, handover) {
                    Ok(read) => read,
                    Err(why) => {
                        let (reason, refusal) = unverified(&batch.trail, why);
                        return Ok(Judged::Quarantine(reason, refusal));
                    }
                };
                let Some((audit_plane, checkpoint)) = handover_of(&read.record) else {
                    let (reason, refusal) =
                        unverified(&batch.trail, "the handover is no handover record");
                    return Ok(Judged::Quarantine(reason, refusal));
                };
                let audit_plane = from_before(own.as_str(), history, &audit_plane)?;
                if read.record.seq < first.record.seq {
                    let (reason, refusal) = unverified(
                        &batch.trail,
                        "the handover comes before the first record it binds",
                    );
                    return Ok(Judged::Quarantine(reason, refusal));
                }
                Start::Handover {
                    audit_plane,
                    checkpoint,
                    record: Some((read.record.seq, read.digest)),
                }
            } else if let Some((audit_plane, checkpoint)) = handover_of(&first.record) {
                // A handover binds what follows to this Audit Plane, only from one before it.
                let audit_plane = from_before(own.as_str(), history, &audit_plane)?;
                Start::Handover {
                    audit_plane,
                    checkpoint,
                    record: Some((first.record.seq, first.digest.clone())),
                }
            } else if first.record.seq == 0 && first.record.previous == genesis() {
                Start::First
            } else {
                return Ok(gap(
                    batch,
                    0,
                    first.record.seq.saturating_sub(1),
                    Some(first),
                    read.last(),
                ));
            };
            Trail {
                key: key.clone(),
                tenant,
                zone: zone.clone(),
                start,
                first_seq: first.record.seq,
                last_seq: first.record.seq,
                last_record: first.record.previous.to_string(),
                last_seal: None,
                seals: 0,
                bound: false,
            }
        }
    };
    let expected = held.map(|held| (held.last_seq, held.seals));

    // Bound: each record names this Audit Plane, or, in a trail a handover started, one before
    // it, which the handover binds here past its checkpoint (a Host that missed successions wrote
    // for the Planes between); none only before any record of the trail named one. Its key is the
    // trail's sealing key set, at an epoch the Host registered here.
    let handed = matches!(trail.start, Start::Handover { .. });
    for item in read
        .iter()
        .filter(|item| held.is_none_or(|held| item.record.seq > held.last_seq))
    {
        match item.record.audit_plane.as_deref() {
            Some(named)
                if named == own.as_str() || (handed && history.iter().any(|h| h == named)) =>
            {
                trail.bound = true;
            }
            Some(named) => {
                return Err(Refusal::new(
                    ErrorClass::Validation,
                    codes::iam::INFRASTRUCTURE_MISMATCH,
                    format!(
                        "the record {} was written for `{named}`, and this is `{own}`",
                        item.record.seq
                    ),
                ));
            }
            None if trail.bound => {
                let (reason, refusal) = unverified(
                    &batch.trail,
                    format!(
                        "the record {} names no Audit Plane, after a record of the trail named one",
                        item.record.seq
                    ),
                );
                return Ok(Judged::Quarantine(reason, refusal));
            }
            None => {}
        }
        if let Some(key) = &item.record.key {
            let registered = keys.map(|keys| keys.epoch);
            if key.purpose != permguard_host_core::rings::HOST_OPERATIONS
                || registered.is_none_or(|epoch| key.epoch > epoch)
            {
                let (reason, refusal) = unverified(
                    &batch.trail,
                    format!(
                        "the record {} names the key `{}` at epoch {}, which the Host has not \
                         registered here",
                        item.record.seq, key.purpose, key.epoch
                    ),
                );
                return Ok(Judged::Quarantine(reason, refusal));
            }
            if keys.is_some_and(|keys| keys.carried_only(key.epoch))
                && !before_handover(&trail.start, item.record.seq)
            {
                let (reason, refusal) = unverified(
                    &batch.trail,
                    format!(
                        "the record {} names the earlier epoch {}, carried to verify what was \
                         written before the trail's handover here, and it is not before it",
                        item.record.seq, key.epoch
                    ),
                );
                return Ok(Judged::Quarantine(reason, refusal));
            }
        }
    }

    // Records the trail keeps already must be the same; the first new one must continue it.
    let mut fresh = Vec::new();
    for item in &read {
        let kept = held.is_some_and(|held| item.record.seq <= held.last_seq);
        if kept {
            if item.record.seq < trail.first_seq {
                continue;
            }
            match store
                .record(&digest, item.record.seq)
                .map_err(crate::unavailable)?
            {
                Some(kept) if kept.digest == item.digest => continue,
                _ => {
                    return Ok(fork(batch, item));
                }
            }
        }
        let first_new = fresh.is_empty();
        if first_new && held.is_some() {
            if item.record.seq > trail.last_seq + 1 {
                return Ok(gap(
                    batch,
                    trail.last_seq + 1,
                    item.record.seq - 1,
                    Some(item),
                    read.last(),
                ));
            }
            if item.record.previous.to_string() != trail.last_record {
                return Ok(fork(batch, item));
            }
        }
        if let Start::Handover {
            record: Some((seq, digest)),
            ..
        } = &trail.start
            && item.record.seq == *seq
            && item.digest != *digest
        {
            return Ok(fork(batch, item));
        }
        fresh.push(KeptRecord {
            seq: item.record.seq,
            at: item.record.at,
            digest: item.digest.clone(),
            bytes: item.bytes.clone(),
            security_seq: security_seq_of(&item.record),
            handover: handover_of(&item.record),
        });
    }
    if let Some(last) = fresh.last() {
        trail.last_seq = last.seq;
        trail.last_record = last.digest.clone();
    }

    // Every seal: under the Host's keys, of this trail and Host, chained, over records kept.
    let kept_seals = if batch.seals.is_empty() {
        Vec::new()
    } else {
        store.seals(&digest).map_err(crate::unavailable)?
    };
    let mut new_seals = Vec::new();
    let mut last_batch_seal = None;
    for envelope in &batch.seals {
        let seal_digest = envelope_digest(envelope).to_string();
        last_batch_seal = Some(*envelope_digest(envelope).raw());
        if kept_seals.iter().any(|kept| kept.digest == seal_digest) {
            continue;
        }
        let Some(host_keys) = keys else {
            let (reason, refusal) = unverified(
                &batch.trail,
                "the Host has registered no `host.operations` key here",
            );
            return Ok(Judged::Quarantine(reason, refusal));
        };
        let epoch = &host_keys.epoch;
        // Under a key registered to sign; else under an earlier one carried, only for a seal of
        // what the trail held before its handover here, at that key's epoch (D-942).
        let signed = match host_keys.signing.verify(envelope) {
            Ok(signed) => signed,
            Err(error) => match &host_keys.carried {
                Some((carried, epochs)) => match carried.verify(envelope) {
                    Ok(signed)
                        if epochs.contains(&signed.checkpoint.key_set_epoch)
                            && before_handover(&trail.start, signed.checkpoint.last_seq) =>
                    {
                        signed
                    }
                    Ok(_) => {
                        let (reason, refusal) = unverified(
                            &batch.trail,
                            "a seal under an earlier key carried to verify what was written \
                             before the trail's handover here seals past it: a carried key signs \
                             nothing new",
                        );
                        return Ok(Judged::Quarantine(reason, refusal));
                    }
                    Err(_) => {
                        let (reason, refusal) =
                            unverified(&batch.trail, format!("a seal: {error}"));
                        return Ok(Judged::Quarantine(reason, refusal));
                    }
                },
                None => {
                    let (reason, refusal) = unverified(&batch.trail, format!("a seal: {error}"));
                    return Ok(Judged::Quarantine(reason, refusal));
                }
            },
        };
        let sealed = signed.checkpoint;
        let previous = trail
            .last_seal
            .clone()
            .unwrap_or_else(|| trail.start.previous_checkpoint());
        let covered = if handed && sealed.last_seq + 1 == trail.first_seq {
            // A seal over the record before the first one handed over: the record the first kept
            // names as its `previous`.
            first_previous(store, &digest, &fresh, trail.first_seq)?
        } else if sealed.last_seq > trail.last_seq || sealed.last_seq < trail.first_seq {
            None
        } else if let Some(record) = fresh.iter().find(|record| record.seq == sealed.last_seq) {
            Some(record.digest.clone())
        } else {
            store
                .record(&digest, sealed.last_seq)
                .map_err(crate::unavailable)?
                .map(|record| record.digest)
        };
        if sealed.trail != batch.trail
            || sealed.host_id != batch.host_id
            || sealed.key_set_epoch > *epoch
            || sealed.previous_checkpoint.to_string() != previous
            || covered != Some(sealed.head_digest.to_string())
        {
            let (reason, refusal) = unverified(
                &batch.trail,
                format!(
                    "the seal of {} up to {} is not of this trail, its Host, a key epoch \
                     registered, its chain or its records",
                    sealed.period, sealed.last_seq
                ),
            );
            return Ok(Judged::Quarantine(reason, refusal));
        }
        new_seals.push(KeptSeal {
            ordinal: trail.seals,
            envelope: envelope.clone(),
            digest: seal_digest.clone(),
            last_seq: sealed.last_seq,
        });
        trail.seals += 1;
        trail.last_seal = Some(seal_digest);
    }

    // Every record past the last seal waits for the seal that will cover it: kept now only when it
    // names a key the Host registered here, on a call bound to the registration (`bound`); one
    // naming none is verified by no registered key, and refused.
    let sealed = new_seals.last().map(|seal| seal.last_seq);
    if let Some(unsealed) = fresh
        .iter()
        .filter(|record| sealed.is_none_or(|sealed| record.seq > sealed))
        .find(|record| {
            read.iter()
                .find(|item| item.record.seq == record.seq)
                .is_none_or(|item| item.record.key.is_none())
        })
    {
        let (reason, refusal) = unverified(
            &batch.trail,
            format!(
                "the record {}, past the trail's last seal, names no key the Host registered \
                 here: no registered key verifies it",
                unsealed.seq
            ),
        );
        return Ok(Judged::Quarantine(reason, refusal));
    }

    let through = read
        .last()
        .map(|item| item.record.seq)
        .or_else(|| held.map(|held| held.last_seq));
    let seal = last_batch_seal.or_else(|| {
        trail.last_seal.as_deref().and_then(|text| {
            permguard_objects::digest::Digest::parse(text)
                .ok()
                .map(|digest| *digest.raw())
        })
    });
    let ack = Ack {
        audit_plane: own.clone(),
        trail: batch.trail.clone(),
        through,
        seal,
        received_at: now,
    };
    if fresh.is_empty() && new_seals.is_empty() {
        return Ok(Judged::Kept(ack));
    }
    Ok(Judged::Keep(
        Box::new(Keep {
            trail,
            expected,
            records: fresh,
            seals: new_seals,
        }),
        ack,
    ))
}

/// Refuses a handover from `audit_plane` unless it is an Audit Plane before this one, `own`.
fn from_before(own: &str, history: &[String], audit_plane: &str) -> Result<PermguardId, Refusal> {
    let refused = || {
        Refusal::new(
            ErrorClass::Validation,
            codes::iam::INFRASTRUCTURE_MISMATCH,
            format!(
                "the handover names `{audit_plane}`, which is not an Audit Plane before this one"
            ),
        )
    };
    if audit_plane == own || !history.iter().any(|before| before == audit_plane) {
        return Err(refused());
    }
    // Every Audit Plane the record's `history` names is an identifier already.
    PermguardId::parse(audit_plane).map_err(|_| refused())
}

/// The handover record a batch carries, read: of the batch's trail, Host and space.
fn handed_over(batch: &Batch, key: &TrailKey, bytes: &[u8]) -> Result<Read, String> {
    let record = AuditRecord::decode(bytes).map_err(|error| format!("the handover: {error}"))?;
    if record.trail != batch.trail
        || record.host_id != batch.host_id
        || record.plane_id != batch.plane_id
        || record.resource != key.resource()
    {
        return Err("the handover names another trail, Host or space than its batch".to_owned());
    }
    Ok(Read {
        digest: digest_of(bytes).to_string(),
        bytes: bytes.to_vec(),
        record,
    })
}

/// The `previous` of the trail's first record kept, `first_seq`: among `fresh`, or kept already.
fn first_previous(
    store: &dyn Store,
    digest: &str,
    fresh: &[KeptRecord],
    first_seq: u64,
) -> Result<Option<String>, Refusal> {
    let bytes = match fresh.iter().find(|record| record.seq == first_seq) {
        Some(record) => record.bytes.clone(),
        None => match store
            .record(digest, first_seq)
            .map_err(crate::unavailable)?
        {
            Some(kept) => kept.bytes,
            None => return Ok(None),
        },
    };
    Ok(AuditRecord::decode(&bytes)
        .ok()
        .map(|record| record.previous.to_string()))
}

/// The space that shipped `batch`, as the quarantine names it.
fn space_of(batch: &Batch) -> Option<[u8; 16]> {
    Some(batch.plane_id.unwrap_or(*PlaneId::HOST.as_bytes()))
}

/// `batch` refused for `refused`, a record the trail kept does not continue with.
fn fork(batch: &Batch, refused: &Read) -> Judged {
    let at_seq = refused.record.seq;
    Judged::Quarantine(
        Reason::Fork {
            trail: batch.trail.clone(),
            space: space_of(batch),
            at_seq,
            record: Some(refused.digest.clone()),
        },
        conflict(
            codes::stream::STREAM_FORKED,
            format!("the record {at_seq} does not continue the trail this Audit Plane keeps"),
        ),
    )
}

/// `batch` refused for the records `from_seq` to `to_seq` missing before `next`, its first new one,
/// `last` its last.
fn gap(
    batch: &Batch,
    from_seq: u64,
    to_seq: u64,
    next: Option<&Read>,
    last: Option<&Read>,
) -> Judged {
    Judged::Quarantine(
        Reason::Gap {
            trail: batch.trail.clone(),
            space: space_of(batch),
            from_seq,
            to_seq,
            to_record: next.map(|next| next.record.previous.to_string()),
            through: last.map(|last| (last.record.seq, last.digest.clone())),
        },
        conflict(
            codes::common::CONFLICT,
            format!(
                "the batch starts after the records {from_seq} to {to_seq}, which this Audit \
                 Plane does not keep: a trail starts with its first record, its anchor or a \
                 handover"
            ),
        ),
    )
}

/// The Host's `host.operations` keys its registration at this Audit Plane holds, and their
/// epoch: what every seal of its trails is verified with.
pub(crate) fn keys_of(store: &dyn Store, host_id: &HostId) -> Result<Option<HostKeys>, StoreError> {
    let Some(registered) = store.registered(host_id, None)? else {
        return Ok(None);
    };
    let Some(document) = registered.operations else {
        return Ok(None);
    };
    let unreadable = |error: String| {
        StoreError::Unavailable(format!("the Host's registered keys do not read: {error}"))
    };
    let signing = Keys::from_document(&document).map_err(unreadable)?;
    let carried = registered
        .earlier
        .map(|earlier| Keys::from_document(&earlier.keys).map(|keys| (keys, earlier.epochs)))
        .transpose()
        .map_err(unreadable)?;
    Ok(Some(HostKeys {
        signing,
        epoch: registered.epoch,
        carried,
    }))
}

/// Whether the sequence `seq` of a trail that started at `start` comes before the handover that
/// started it here: what an earlier key carried may verify, and nothing after it (D-942).
fn before_handover(start: &Start, seq: u64) -> bool {
    matches!(
        start,
        Start::Handover {
            record: Some((handover, _)),
            ..
        } if seq < *handover
    )
}

/// The batch digest the quarantine keeps it by: `sha256:` and the hex SHA-256 of its bytes.
pub(crate) fn batch_digest(bytes: &[u8]) -> String {
    permguard_objects::digest::Digest::compute(bytes).to_string()
}

/// A seal's payload read without its signature, for what a read shows of it.
pub(crate) fn seal_last_seq(envelope: &[u8]) -> Option<u64> {
    checkpoint::read_unverified(envelope)
        .ok()
        .map(|sealed| sealed.last_seq)
}
