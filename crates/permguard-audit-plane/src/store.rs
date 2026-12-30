// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Audit Plane keeps, on either backend a Plane uses (`req1-iam-community.md` Audit
//! Plane, Storage; Tenants on the volume, the Audit Plane's row):
//!
//! | Kept                          | Where                                         | By            |
//! | ----------------------------- | --------------------------------------------- | ------------- |
//! | a trail, its records and seals | under its tenant, its Host and its space     | [`Store::keep`] |
//! | the quarantine                | the space's own, by Host: a refused batch's tenant is not proved | [`Store::quarantine`] |
//! | each Host's last contact      | the space's own                               | [`Store::contact`] |
//! | the registrations             | the space's own                               | [`Store::register`] |
//! | the live `audit.ship` sessions | the space's own, read by every instance      | [`Store::open_session`] |
//! | each Host's trails as its last heartbeat stated them | the space's own        | [`Store::heard`] |
//!
//! | Rule of the contract                                          | Where                 |
//! | ------------------------------------------------------------- | --------------------- |
//! | a batch is kept whole or not at all, before it is acknowledged | [`Store::keep`]      |
//! | a write commits only if the call's check passes inside the commit | `commit` of each write |
//! | a trail moved by another writer since it was read is not written over | [`Keep::expected`] |
//! | a tenant's read opens only that tenant's trails               | [`Store::trails`], [`Store::query`] |
//! | a read of [`Reach::Named`] opens no trail of `host` or `plane/<plane>` | [`Store::trails`], [`Store::query`] |
//! | the quarantine keeps within its quotas, per Host and in all   | [`Store::quarantine`] |
//! | a batch's bytes go past its retention, unless a hold keeps them | [`Store::expire_quarantine`] |
//!
//! [`files`] keeps them on the volume, [`postgres`] in the database; [`suite`] is the
//! conformance both pass.

use permguard_core::Refusal;
use permguard_core::identifier::{HostId, Tenant, host_id};
use serde::{Deserialize, Serialize};

use crate::trail::{KeptRecord, KeptSeal, Trail};

pub mod files;
pub mod postgres;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

/// What a store could not do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The store did not answer, or what it holds does not read: nothing is known of the call.
    Unavailable(String),
    /// The trail was moved by another writer since it was read: nothing was written.
    Moved,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(detail) => f.write_str(detail),
            Self::Moved => f.write_str("the trail was moved by another writer"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<permguard_host::storage::StorageError> for StoreError {
    fn from(error: permguard_host::storage::StorageError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<permguard_postgres::DbError> for StoreError {
    fn from(error: permguard_postgres::DbError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// One batch's part a trail did not hold yet: written together, or not at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keep {
    /// The trail as it stands once they are kept.
    pub trail: Trail,
    /// What the trail was when the batch was judged: its last sequence and how many seals it
    /// kept, `None` for a trail this batch starts.
    pub expected: Option<(u64, u64)>,
    pub records: Vec<KeptRecord>,
    pub seals: Vec<KeptSeal>,
}

/// Why a batch is kept in the quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    /// A record or a seal no registered key verifies, or that does not read.
    Unverified { trail: String, detail: String },
    /// Its first record does not continue the last kept: a fork at `at_seq`.
    Fork { trail: String, at_seq: u64 },
    /// It starts after a sequence the trail does not hold: neither its first record, an anchor,
    /// nor a handover.
    Gap {
        trail: String,
        from_seq: u64,
        to_seq: u64,
    },
}

/// A batch the quarantine keeps: evidence, never a trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantined {
    #[serde(with = "host_id::bytes")]
    pub host_id: HostId,
    /// The SHA-256 of the batch's bytes, `sha256:…`.
    pub digest: String,
    pub size: u64,
    /// When it arrived, seconds.
    pub arrived_at: u64,
    pub reason: Reason,
    /// The batch's bytes: gone once `audit.quarantine.retention` passed, its digest, size and
    /// arrival left.
    pub bytes: Option<Vec<u8>>,
}

/// The quarantine's bounds, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// What one Host's batches take: `audit.quarantine.host_quota`.
    pub host: u64,
    /// What every Host's take together: `audit.quarantine.quota`.
    pub total: u64,
}

/// A Host's or a space's registration at this Audit Plane, as it was accepted: what binds a
/// space to its Host, and the Host's `host.operations` keys every seal is verified with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    /// The Host's identifier, `…/host/<host_id>`, or the space's, kept in its canonical form.
    pub identifier: permguard_core::identifier::PermguardId,
    #[serde(with = "host_id::bytes")]
    pub host_id: HostId,
    /// The thumbprint of the Host's identity key the registration is bound to.
    pub host_key: String,
    /// The RFC 7638 thumbprint of the credential key the registration's call proved: the key
    /// every batch of its trail is shipped on a call proving, and no other.
    pub credential_key: String,
    /// The space's id; `None` for the Host's own registration.
    pub plane_id: Option<[u8; 16]>,
    pub boot_id: [u8; 16],
    /// `claim_generation` on a volume, `lease_generation` on a shared Host.
    pub generation: u64,
    /// The Host's `host.operations` keys, as `permguard host keys export` prints them: its
    /// published keys, the retained ones whose old signatures still verify, and the revoked;
    /// empty for a space.
    pub operations: Option<String>,
    /// The epoch of the Host's `host.operations` key set the registration was made at: a seal of
    /// a later epoch waits for the registration of its keys.
    pub epoch: u64,
    /// The earlier `host.operations` epochs the Host carried here, each proved by its identity's
    /// binding: they verify only what was written before a trail was handed over here, never
    /// anything new (D-942).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earlier: Option<Earlier>,
    /// When it was accepted, seconds.
    pub at: u64,
}

/// The earlier `host.operations` epochs a Host carried to this Audit Plane (D-942).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Earlier {
    pub epochs: Vec<u64>,
    /// Their keys, as `permguard host keys export` prints a set.
    pub keys: String,
}

/// An `audit.ship` session: a batch or a heartbeat accepted from the space `space` of `host_id`
/// (the Host's own under the nil plane id), shipping under the registration of `boot_id`, live
/// while the token of its call, expiring at `expires_at`, stands. What a registration of another
/// boot beside it is refused as a clone by (`req1-iam-community.md` Key registration).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    #[serde(with = "host_id::bytes")]
    pub host_id: HostId,
    pub space: [u8; 16],
    pub boot_id: [u8; 16],
    /// The call's token `exp`, seconds.
    pub expires_at: u64,
}

/// One trail as a Host's heartbeat stated it: its last record and its last checkpoint on the Host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatedHead {
    /// `<class>:<resource>`.
    pub trail: String,
    pub plane_id: Option<[u8; 16]>,
    pub last_seq: Option<u64>,
    /// The digest of its last checkpoint, `sha256:<hex>`.
    pub checkpoint: Option<String>,
}

/// What a Host's last heartbeat stated: when, under which boot, and each of its trails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stated {
    #[serde(with = "host_id::bytes")]
    pub host_id: HostId,
    pub boot_id: [u8; 16],
    /// When the Audit Plane heard it, seconds.
    pub at: u64,
    pub heads: Vec<StatedHead>,
    /// The trails the Host reported this Audit Plane keeping less of than it acknowledged
    /// (`audit_rollback`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_rollback: Vec<StatedRollback>,
}

/// One trail a Host's heartbeat reported rolled back: what this Audit Plane acknowledged of it, and
/// what the Host found kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatedRollback {
    /// `<class>:<resource>`.
    pub trail: String,
    pub plane_id: Option<[u8; 16]>,
    pub acknowledged: Option<u64>,
    pub kept: Option<u64>,
}

/// Which of the trails filed under a tenant a read opens (D-007): the Host's and a Plane's, whose
/// resource names no tenant, are filed under `platform` and read only with the reach on
/// `plane/audit` itself, which no principal of type `application` holds, as
/// [`permguard_core::authz::TokenGrant::check`] refuses such a principal every resource that
/// names no tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Every trail filed under the tenant: a caller that may read `plane/audit` too.
    Filed,
    /// Only the trails whose resource names the tenant ([`crate::trail::TrailKey::names_tenant`]):
    /// any other caller, every one of type `application` among them.
    Named,
}

impl Reach {
    /// Whether `trail` is one this reach opens.
    pub fn admits(self, trail: &Trail) -> bool {
        match self {
            Self::Filed => true,
            Self::Named => trail.key.names_tenant(),
        }
    }
}

/// Which records the query across a tenant's trails answers: each filter narrows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pub host_id: Option<HostId>,
    /// The space that wrote them.
    pub plane_id: Option<[u8; 16]>,
    pub zone: Option<String>,
    pub class: Option<String>,
    /// The earliest record time, seconds, inclusive.
    pub from: Option<u64>,
    /// The latest record time, seconds, inclusive.
    pub to: Option<u64>,
}

impl Query {
    /// Whether `trail` may hold a record the query answers.
    pub fn admits_trail(&self, trail: &Trail) -> bool {
        self.host_id.is_none_or(|host| trail.key.host_id == host)
            && self
                .plane_id
                .is_none_or(|plane| trail.key.plane_id == Some(plane))
            && self
                .zone
                .as_ref()
                .is_none_or(|zone| trail.zone.as_ref() == Some(zone))
            && self
                .class
                .as_ref()
                .is_none_or(|class| trail.key.class() == class)
    }

    /// Whether a record at `at` is in the query's time range.
    pub fn admits_time(&self, at: u64) -> bool {
        self.from.is_none_or(|from| at >= from) && self.to.is_none_or(|to| at <= to)
    }
}

/// Where a page of the query across trails stopped: records come by time, then trail and
/// sequence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub at: u64,
    pub trail: String,
    pub seq: u64,
}

/// Where the Audit Plane keeps what it receives.
pub trait Store: Send + Sync {
    /// The trail `digest` names.
    fn trail(&self, digest: &str) -> Result<Option<Trail>, StoreError>;

    /// The trails of `tenant` that `reach` opens whose digest comes after `after`, by digest, at
    /// most `limit`.
    fn trails(
        &self,
        tenant: &Tenant,
        reach: Reach,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Trail>, StoreError>;

    /// Every trail the Host `host_id` shipped, by digest.
    fn host_trails(&self, host_id: &HostId) -> Result<Vec<Trail>, StoreError>;

    /// The record `seq` of the trail `digest`.
    fn record(&self, digest: &str, seq: u64) -> Result<Option<KeptRecord>, StoreError>;

    /// The records of the trail `digest` from `from_seq` on, in order, at most `limit`.
    fn records(
        &self,
        digest: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<KeptRecord>, StoreError>;

    /// Every seal of the trail `digest`, in order.
    fn seals(&self, digest: &str) -> Result<Vec<KeptSeal>, StoreError>;

    /// The records of `tenant`'s trails `reach` opens and `query` admits, by time, then trail and
    /// sequence, after `after`, at most `limit`.
    fn query(
        &self,
        tenant: &Tenant,
        reach: Reach,
        query: &Query,
        after: Option<&Position>,
        limit: usize,
    ) -> Result<Vec<(Trail, KeptRecord)>, StoreError>;

    /// Keeps `keep` whole, once `commit` agrees inside the write: its refusal keeps nothing and
    /// is answered. [`StoreError::Moved`] when the trail is no longer what `keep.expected` says.
    fn keep(
        &self,
        keep: &Keep,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError>;

    /// Keeps `entry` in the quarantine, unless it would take the Host or every Host past
    /// `quota`: answers whether it was kept.
    fn quarantine(&self, entry: &Quarantined, quota: Quota) -> Result<bool, StoreError>;

    /// What the quarantine holds of `host_id`'s batches and of every Host's, in bytes.
    fn quarantine_usage(&self, host_id: &HostId) -> Result<(u64, u64), StoreError>;

    /// The batches the quarantine keeps of `host_id`, oldest first, without their bytes.
    fn quarantined(&self, host_id: &HostId) -> Result<Vec<Quarantined>, StoreError>;

    /// Drops the bytes of every batch that arrived before `before`, keeping its digest, size and
    /// arrival, but of a batch `held` keeps, by its Host's id and its digest: a hold keeps a
    /// quarantined batch past its retention. Answers how many lost them.
    fn expire_quarantine(
        &self,
        before: u64,
        held: &dyn Fn(&HostId, &str) -> bool,
    ) -> Result<u64, StoreError>;

    /// Records a contact of `host_id` at `at`: a batch or a heartbeat.
    fn contact(&self, host_id: &HostId, at: u64) -> Result<(), StoreError>;

    /// The Hosts that ship here and their last contact, by id, after `after`, at most `limit`.
    fn contacts(
        &self,
        after: Option<&HostId>,
        limit: usize,
    ) -> Result<Vec<(HostId, u64)>, StoreError>;

    /// The last contact of `host_id`, when it ever shipped here.
    fn contact_of(&self, host_id: &HostId) -> Result<Option<u64>, StoreError>;

    /// The registration of the space `plane_id` of `host_id`, or the Host's own.
    fn registered(
        &self,
        host_id: &HostId,
        plane_id: Option<&[u8; 16]>,
    ) -> Result<Option<Registered>, StoreError>;

    /// The registration of the space `plane_id`, whichever Host made it.
    fn registered_plane(&self, plane_id: &[u8; 16]) -> Result<Option<Registered>, StoreError>;

    /// Keeps `registered` in place of the one before it, once `commit` agrees inside the write.
    fn register(
        &self,
        registered: &Registered,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError>;

    /// Keeps `session` live until its `expires_at`, the latest of one boot of one space kept, and
    /// forgets the sessions of that space of that Host whose tokens had expired by `now`.
    fn open_session(&self, session: &Session, now: u64) -> Result<(), StoreError>;

    /// When the latest session of the space `space` under the boot `boot_id` expires, whichever
    /// Host it is of and whichever instance accepted it: `None` when none is kept.
    fn session(&self, space: &[u8; 16], boot_id: &[u8; 16]) -> Result<Option<u64>, StoreError>;

    /// Ends every session of `host_id` under the boot `boot_id`, the Host's own and its spaces':
    /// that boot stopped, so a registration of the next is no clone (`req1-iam-community.md` Key
    /// registration, "once the last holder's session has ended, closed or past its lease").
    /// Answers how many it ended.
    fn close_sessions(&self, host_id: &HostId, boot_id: &[u8; 16]) -> Result<usize, StoreError>;

    /// Keeps `stated` in place of the Host's heartbeat before it, once `commit` agrees inside the
    /// write.
    fn heard(
        &self,
        stated: &Stated,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError>;

    /// What the last heartbeat of `host_id` stated, when one was heard.
    fn stated(&self, host_id: &HostId) -> Result<Option<Stated>, StoreError>;
}
