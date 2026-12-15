// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Memberships (WP-4.1): direct, bilateral grants between two Host identities (owner decisions
//! of 2026-10-09), kept by a [`store::MemberStore`] (`1-architecture/3` Stores): [`files`], the
//! default, is `spaces/<plane_id>/members/` on the volume, each space its own side
//! ([`sides`]).
//!
//! | Transition                            | Who                     | Journal entry | Manifest               |
//! | ------------------------------------- | ----------------------- | ------------- | ---------------------- |
//! | invitation issued, revoked            | the coordinator         | `invited`, `invite_revoked` | none     |
//! | enrollment: invitation consumed       | the member, in a proven session | `enrolled` | none, `pending` |
//! | approve, reject                       | the coordinator         | `manifest`    | epoch 1                |
//! | suspend, resume, fence, revoke        | the coordinator         | `manifest`    | the successor          |
//! | revoke asked by the member            | the member, in a session | `manifest`   | the successor, `revoked` |
//! | join                                  | the member              | `joined`      | none, `pending`        |
//! | manifest accepted                     | the member              | `manifest`    | the coordinator's      |
//! | orphaned on an identity reset         | the resetting Host      | `orphaned`    | none                   |
//!
//! Every transition is one operation of the mutation engine (WP-3.6): the store writes only
//! inside it, the entry naming the operation. Every manifest revision is a new epoch, the
//! successor naming its predecessor's digest: the epoch is the fence, and the same epoch with
//! another digest is equivocation.

pub mod appraisal;
pub mod contracts;
pub mod dormancy;
pub mod egress;
pub mod files;
pub mod import;
pub mod local;
pub mod member;
pub mod progress;
pub mod record;
pub mod registration;
pub mod repin;
pub mod replay;
pub mod reset;
pub mod service;
pub mod shipping;
pub mod sides;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
pub mod task;
pub mod watch;
pub mod zone;

use permguard_core::encoding::hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Selector;
use permguard_core::domains::{digest as domain, protected};
use permguard_core::keys::{Jwk, Sign as _};
use permguard_objects::cbor;
use permguard_objects::cose::Sign1;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::crypto::thumbprint::{self, KeySet};
use permguard_objects::digest::Digest;

use crate::identity::record::{RecordError, uuid_text, uuid_v7};
use crate::identity::{self, Identity};
use crate::keys::record::Binding;
use crate::keys::ring::{
    CONTROL_ATTEST, DATA_ATTEST, HOST_OPERATIONS, Ring, RingError, verify_binding,
};
use crate::operations::journal::OperationId;
use crate::operations::mutation::{Applying, Domain, Observed};
use crate::session::record::Operation as SessionOperation;

use store::{Doc, MemberStore};

use record::{
    EnrollRequest, Entry, HostRef, Invitation, Kind, LeasePolicy, Manifest, OperatorApproval,
    Pending, RingPin, RingStatement, Role, Status, Task, TaskType, chain, manifest_digest,
};

pub use sides::{Side, Sides, keeps_a_side};

pub use files::{
    CURRENT, DIRECTORY, FORMAT, HISTORY, INVITES, JOURNAL, LAYOUT_VERSION, LEASES, MANIFESTS,
    SNAPSHOT, VERIFICATION_RESULTS, VERIFICATIONS,
};

/// The mutation domain.
pub const DOMAIN: &str = "memberships";
/// The operations.
pub const INVITE: &str = "members.invite";
pub const INVITE_REVOKE: &str = "members.invite.revoke";
pub const ENROLL: &str = "members.enroll";
pub const APPROVE: &str = "members.approve";
pub const REJECT: &str = "members.reject";
pub const SUSPEND: &str = "members.suspend";
pub const RESUME: &str = "members.resume";
pub const FENCE: &str = "members.fence";
pub const REVOKE_PLAN: &str = "members.revoke.plan";
pub const REVOKE_RUN: &str = "members.revoke.run";
pub const REVOKE_PEER: &str = "members.revoke.peer";
pub const JOIN: &str = "members.join";
pub const SYNC: &str = "members.sync";
/// An operator's durable request for the next live proof of a member.
pub const VERIFY: &str = "members.verify";
pub const ORPHAN: &str = "members.orphan";
/// A membership this Host coordinates, ended by its identity reset.
pub const END_ON_RESET: &str = "members.reset";
/// The appraisal of an active membership's assurance binding: renewed or revoked (WP-4.2).
pub const APPRAISE: &str = "members.appraise";
/// A membership silent past its `dormant_after`, suspended by the coordinator (WP-4.6).
pub const DORMANT: &str = "members.dormant";
/// A membership silent past its `revoke_after`, revoked by the coordinator (WP-4.6).
pub const REVOKE_DORMANT: &str = "members.revoke.dormant";
/// A membership of a Host the Authority Plane revoked, suspended by the coordinator
/// (`req1-iam-community.md`, Revocation: Host compromised).
pub const SUSPEND_REVOKED_HOST: &str = "members.suspend.revoked_host";
/// A Host the Authority Plane revoked, recorded by the coordinator so it stays revoked across a
/// restart (`req1-iam-community.md`, Revocation: Host compromised).
pub const RECORD_REVOKED_HOST: &str = "members.host_revoked";
/// A member renamed, or its groups changed: a successor for each of its live memberships
/// (iteration 02, WP-10.3).
pub const MEMBER_RECORD: &str = "members.record";

/// The audit actions.
pub const AUDIT_INVITED: &str = "host.membership.invited";
pub const AUDIT_INVITE_REVOKED: &str = "host.membership.invite_revoked";
pub const AUDIT_ENROLLED: &str = "host.membership.enrolled";
pub const AUDIT_APPROVED: &str = "host.membership.approved";
pub const AUDIT_REJECTED: &str = "host.membership.rejected";
pub const AUDIT_SUSPENDED: &str = "host.membership.suspended";
/// A Host the Authority Plane revoked, recorded by the coordinator.
pub const AUDIT_HOST_REVOKED: &str = "host.membership.host_revoked";
/// A suspension for dormancy (WP-4.6, owner decision): the blueprint's `membership.dormant`.
pub const AUDIT_DORMANT: &str = "host.membership.dormant";
pub const AUDIT_RESUMED: &str = "host.membership.resumed";
pub const AUDIT_FENCED: &str = "host.membership.fenced";
/// A member renamed or regrouped (WP-10.3).
pub const AUDIT_MEMBER_RECORD: &str = "host.membership.member_record";
pub const AUDIT_REVOKE_PLANNED: &str = "host.membership.revoke_planned";
pub const AUDIT_REVOKED: &str = "host.membership.revoked";
pub const AUDIT_JOINED: &str = "host.membership.joined";
pub const AUDIT_SYNCED: &str = "host.membership.synced";
/// The member adopted a restored coordinator's re-anchoring manifest (BUG-0199): a break in the
/// chain it held, recorded as such.
pub const AUDIT_REANCHORED: &str = "host.membership.reanchored";
/// How far a re-anchoring manifest's epoch leaps past the one it revises: above any epoch a member
/// may have reached after the snapshot the coordinator was restored from (BUG-0199).
pub const REANCHOR_EPOCHS: u64 = 1 << 20;

/// Whether a membership at epoch `revision` was re-anchored since epoch `held` (BUG-0445): a
/// re-anchor leaps [`REANCHOR_EPOCHS`] past the epoch it revises, into a later multiple of it,
/// which no ordinary revision of one chain reaches.
pub fn reanchored_since(held: u64, revision: u64) -> bool {
    revision / REANCHOR_EPOCHS > held / REANCHOR_EPOCHS
}
pub const AUDIT_VERIFIED: &str = "host.membership.verified";
pub const AUDIT_ORPHANED: &str = "host.membership.orphaned";
pub const AUDIT_APPRAISED: &str = "host.membership.appraised";
/// One operator approval an approval or an appraisal took, inside its operation (WP-4.2).
pub const AUDIT_ASSURANCE_APPROVED: &str = "host.membership.assurance_approved";
/// A binding an appraisal revoked, with its principal, reason and controls (WP-4.2).
pub const AUDIT_ASSURANCE_REVOKED: &str = "host.membership.assurance_revoked";

/// The longest an invitation lives, and how long when the request names no expiry (decided in
/// the package, 2026-10-09).
pub const INVITE_MAX_SECONDS: u64 = 7 * 86_400;
pub const INVITE_DEFAULT_SECONDS: u64 = 86_400;
/// How long a manifest is valid from its issue.
pub const MANIFEST_LIFETIME_SECONDS: u64 = 365 * 86_400;
/// The most journal entries one store reads: far beyond any real history.
const MAX_ENTRIES: usize = 1_000_000;

/// When a verification was asked, as its document says it: eight bytes, or the longer form an
/// earlier build wrote. A document of another shape asks nothing.
fn scheduled_at(bytes: &[u8]) -> Result<Option<u64>, MembershipError> {
    let instant = match bytes.len() {
        8 => bytes.get(..8),
        33 if bytes.first() == Some(&0) => bytes.get(1..9),
        _ => return Ok(None),
    };
    let bytes: [u8; 8] = instant
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            MembershipError::Storage("a verification schedule has no eight-byte instant".into())
        })?;
    Ok(Some(u64::from_be_bytes(bytes)))
}

/// The lease policy a membership signs when the approval names none.
pub const DEFAULT_LEASE_POLICY: LeasePolicy = LeasePolicy {
    max_session_seconds: 3600,
    offline_grace_seconds: 86_400,
    clock_skew_seconds: 30,
    dormant_after_seconds: 30 * 86_400,
    revoke_after_seconds: 90 * 86_400,
};

/// Why a membership operation was not applied.
#[derive(Debug)]
pub enum MembershipError {
    /// A request this store never writes: malformed, out of its bounds or contradicting itself.
    Invalid(String),
    /// No invitation or membership of that id.
    Unknown(String),
    /// The revision named is not the current one.
    Conflict { expected: u64, current: u64 },
    /// The transition does not leave this status.
    Transition { from: Status, to: Status },
    /// An approval asked for more than the request.
    Widened(String),
    /// A side of a task neither this Host nor its peer registered at the task's version (WP-4.4).
    TaskUnserved(String),
    /// A control wants a verifier this Host has not registered, or the evidence names one it does
    /// not know (WP-4.2).
    AssuranceUnavailable(String),
    /// A control a task depends on has no current accepted assurance binding (WP-4.2).
    AssuranceRefused(String),
    /// An enrollment refused: the peer is told one code whatever the reason.
    Enrollment(String),
    /// A manifest with the epoch held and another digest.
    Equivocation(String),
    /// A manifest that is not the exact successor of the one held.
    NotSuccessor(String),
    /// A manifest, a binding or a ring statement that does not verify.
    Unverified(String),
    /// A ring needed for signing or pinning is not composed, or not ready.
    Ring(String),
    /// The journal or a file could not be read or written.
    Storage(String),
    /// The coordinator refused, or could not be reached: its stable code and the local reason.
    Remote { code: String, reason: String },
    /// The membership is held for review: only its revocation moves it (WP-4.3).
    Held(String),
    /// A progress report not above the one held (WP-4.4).
    OutOfOrder(String),
    /// A member name another live member Host holds (iteration 02, WP-10.2).
    NameTaken(String),
    /// One member Host with two member records, or one record on two Hosts (WP-10.2).
    RecordConflict(String),
    /// A `control` membership a member cannot hold beside its live ones: another coordinator, or
    /// a task they grant over an overlapping selector; or a remote coordinator of a Host that runs
    /// a Control Plane (iteration 05, decisions C3 and C5).
    MembershipConflict(String),
    /// A `control` membership whose two Hosts trust different Authority Planes (iteration 05,
    /// decision C7).
    AuthorityMismatch(String),
    /// A tenant the membership names is fenced, and its fence serves no new membership work of it
    /// (Tenants): `tenant_fenced`.
    Fenced(String),
    /// What the change is held to could not be read now, the tenant fences or the Authority
    /// Plane's revocations: nothing is taken unchecked.
    Unavailable(String),
    /// The member's Host is revoked at the Authority Plane: no membership of it becomes active.
    HostRevoked(String),
}

impl fmt::Display for MembershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(detail) => write!(f, "{detail}"),
            Self::Unknown(detail) => write!(f, "{detail}"),
            Self::Conflict { expected, current } => write!(
                f,
                "the revision named is {expected}, and the membership is at {current}"
            ),
            Self::Transition { from, to } => {
                write!(f, "a membership that is {from} does not become {to}")
            }
            Self::Widened(detail) => write!(f, "an approval may narrow, never widen: {detail}"),
            Self::TaskUnserved(detail) => write!(f, "{detail}"),
            Self::AssuranceUnavailable(detail) => write!(f, "{detail}"),
            Self::AssuranceRefused(detail) => write!(f, "assurance refused: {detail}"),
            Self::Enrollment(detail) => write!(f, "the enrollment is refused: {detail}"),
            Self::Equivocation(detail) => write!(f, "equivocation: {detail}"),
            Self::NotSuccessor(detail) => write!(f, "not the successor: {detail}"),
            Self::Unverified(detail) => write!(f, "does not verify: {detail}"),
            Self::Ring(detail) => write!(f, "{detail}"),
            Self::Storage(detail) => write!(f, "the membership store: {detail}"),
            Self::Remote { code, reason } => {
                write!(f, "the coordinator answered `{code}`: {reason}")
            }
            Self::Held(detail) => write!(f, "held for review: {detail}"),
            Self::OutOfOrder(detail) => write!(f, "out of order: {detail}"),
            Self::RecordConflict(detail) => write!(f, "member record conflict: {detail}"),
            Self::MembershipConflict(detail) => write!(f, "membership conflict: {detail}"),
            Self::AuthorityMismatch(detail) => write!(f, "authority mismatch: {detail}"),
            Self::Fenced(detail) | Self::Unavailable(detail) | Self::HostRevoked(detail) => {
                write!(f, "{detail}")
            }
            Self::NameTaken(name) => write!(
                f,
                "the member name `{name}` is held by another member Host: revoke its memberships \
                 first, or choose another"
            ),
        }
    }
}

impl std::error::Error for MembershipError {}

impl From<RecordError> for MembershipError {
    fn from(error: RecordError) -> Self {
        Self::Storage(error.to_string())
    }
}

impl MembershipError {
    /// Whether the store may have written before failing: the engine leaves the intent for
    /// recovery.
    pub fn is_indeterminate(&self) -> bool {
        matches!(self, Self::Storage(_))
    }
}

/// The tenant a selector names: the tenant of the resource an exact or `/*` selector names, or the
/// tenant of `…/profile/native/*`; `None` for the Host, a Plane and every tenant, which name none.
pub fn named_tenant(selector: &Selector) -> Option<permguard_core::identifier::Tenant> {
    match selector {
        Selector::Exactly(resource) | Selector::Under(resource) => resource.tenant(),
        Selector::Native { tenant, .. } => Some(*tenant),
        Selector::EveryTenant { .. } => None,
    }
}

/// Where a member reaches its coordinator, in its one canonical form (BUG-0290, DEC-0017): the
/// grammar is the configuration's too, which names a coordinator's endpoints (WP-28.7).
pub use permguard_core::peer::peer_address;

/// The task contracts this Host registered (WP-4.4, owner decisions of 2026-10-11): each a type,
/// the version it speaks and whether it is the provider's handler or the consumer's client, as
/// the Planes and the Host declare them in the composition. Approval refuses a task unless the
/// coordinator registered its side of the task's exact version and the member declared the other
/// side in its request (the task-capability invariant); a member refuses to ask for a task it
/// registered no side of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities(BTreeSet<record::Capability>);

impl Capabilities {
    /// Registers a contract.
    pub fn register(mut self, capability: record::Capability) -> Self {
        self.0.insert(capability);
        self
    }

    /// Declares that this Host acts as `role` in `task` at version 1: the side the role takes.
    pub fn declare(self, task: TaskType, role: Role) -> Self {
        self.register(record::Capability {
            task_type: task,
            version: 1,
            role: record::ContractRole::of(task, role),
        })
    }

    /// The same contracts without the side `role` takes in `task`: a side this Host cannot serve,
    /// as `zone.secrets` on a Host that runs no Control Plane (BUG-0096).
    pub fn without(mut self, task: TaskType, role: Role) -> Self {
        self.0.retain(|held| {
            !(held.task_type == task && held.role == record::ContractRole::of(task, role))
        });
        self
    }

    /// Whether this Host registered the side `role` takes in `task` at `version`.
    pub fn acts(&self, task: TaskType, version: u64, role: Role) -> bool {
        self.0.contains(&record::Capability {
            task_type: task,
            version,
            role: record::ContractRole::of(task, role),
        })
    }

    /// Whether a Plane of this Host provides `policy.mirror`: it runs a Control Plane, which is
    /// its own `control` coordinator (iteration 05, decision C5).
    pub fn runs_a_control_plane(&self) -> bool {
        self.0.iter().any(|held| {
            held.task_type == TaskType::PolicyMirror
                && held.role == record::ContractRole::of(TaskType::PolicyMirror, Role::Coordinator)
        })
    }

    /// Every contract registered, in order.
    pub fn list(&self) -> Vec<record::Capability> {
        self.0.iter().copied().collect()
    }

    /// The contract sides the Host itself serves at version 1 (WP-4.4, owner decision): both
    /// sides of `audit.checkpoints` and `zone.secrets`, whose provider is no Plane, and the
    /// consumer side of `events.import`, the member's Host (WP-6.2c1).
    pub fn host() -> Self {
        contracts::CONTRACTS
            .iter()
            .fold(Self::default(), |capabilities, contract| {
                let task = contract.task_type;
                let capabilities = if contracts::host_side(task, record::ContractRole::Provider) {
                    capabilities.declare(task, task.provider())
                } else {
                    capabilities
                };
                if contracts::host_side(task, record::ContractRole::Consumer) {
                    capabilities.declare(task, task.consumer())
                } else {
                    capabilities
                }
            })
    }

    /// These and the contracts `declaration` registers.
    pub fn with_declared(self, declaration: &crate::composition::Declaration) -> Self {
        declaration
            .task_contracts()
            .iter()
            .fold(self, |capabilities, contract| {
                capabilities.register(*contract)
            })
    }
}

/// An invitation's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteState {
    Issued,
    Consumed,
    Revoked,
}

impl InviteState {
    pub fn as_str(self, expired: bool) -> &'static str {
        match self {
            Self::Issued if expired => "expired",
            Self::Issued => "issued",
            Self::Consumed => "consumed",
            Self::Revoked => "revoked",
        }
    }
}

/// One membership as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// This Host's role in it.
    pub role: Role,
    pub status: Status,
    pub request: Pending,
    /// The manifest in force, its envelope and its digest.
    pub manifest: Option<(Manifest, Vec<u8>, Digest)>,
    /// One more at every entry about the membership.
    pub revision: u64,
    pub updated_at: u64,
    /// The epoch a peer named that this coordinator never issued: the membership is held for
    /// review until revoked (WP-4.3).
    pub held_epoch: Option<u64>,
}

impl Held {
    /// The tasks it grants: the manifest's in force, else those the join asked.
    pub fn granted(&self) -> &[Task] {
        self.manifest
            .as_ref()
            .map_or(&self.request.tasks, |(manifest, ..)| &manifest.tasks)
    }

    /// Whether it is a live `control` membership this Host holds as a member: the ones the
    /// `control` rule counts (iteration 05, decision C3).
    fn live_control(&self) -> bool {
        self.role == Role::Member
            && !self.status.is_terminal()
            && record::MembershipKind::of(self.granted()) == Some(record::MembershipKind::Control)
    }

    pub fn epoch(&self) -> u64 {
        self.manifest
            .as_ref()
            .map_or(0, |(manifest, ..)| manifest.epoch)
    }
}

#[derive(Debug, Default, Clone)]
struct State {
    seq: u64,
    /// The bytes of the last entry: what the next one chains to.
    last: Option<Vec<u8>>,
    invites: BTreeMap<[u8; 16], (Invitation, InviteState)>,
    memberships: BTreeMap<[u8; 16], Held>,
    /// The manifests each membership issued or accepted, by epoch.
    history: BTreeMap<[u8; 16], Vec<Vec<u8>>>,
    /// The journal entry each manifest was recorded at, by membership and epoch: what a bundle's
    /// frontier rebuilds the memberships it projects from.
    manifest_seq: BTreeMap<([u8; 16], u64), u64>,
    /// The coordinator's statements each manifest it issued was signed against, by membership
    /// and epoch.
    statements: BTreeMap<([u8; 16], u64), Vec<RingStatement>>,
    /// `(revision, target)` of every entry an operation made.
    operations: BTreeMap<[u8; 16], (u64, String)>,
    /// The cutovers to re-pinned sets, by membership and ring (WP-4.5).
    cutovers: BTreeMap<([u8; 16], String), repin::CutoverState>,
    /// When each membership last entered `active`, its approval or a resume: where its dormancy
    /// clock starts when no lease came since (WP-4.6).
    active_since: BTreeMap<[u8; 16], u64>,
    /// The Hosts the Authority Plane revoked, by `host_id`, as this coordinator recorded them
    /// (Revocation, Host compromised): kept across restarts, never undone.
    revoked_hosts: BTreeSet<[u8; 16]>,
}

/// The `control` memberships this Host ignores, each with its coordinator (iteration 05, decision
/// C6): on a Host running a Control Plane, every live one, since that Control Plane is its
/// coordinator; otherwise those naming another coordinator than the live `control` membership
/// with the lowest id. Membership ids are UUIDv7, so the lowest is the oldest, at every start.
fn ignored(state: &State, runs_a_control_plane: bool) -> BTreeMap<[u8; 16], [u8; 16]> {
    let live = state
        .memberships
        .iter()
        .filter(|(_, held)| held.live_control())
        .map(|(id, held)| (*id, held.request.coordinator.host_id));
    let mut in_force = None;
    live.filter(|(_, coordinator)| {
        if runs_a_control_plane {
            return true;
        }
        *in_force.get_or_insert(*coordinator) != *coordinator
    })
    .collect()
}

/// The live `control` membership a member's join of `coordinator` for `tasks` conflicts with
/// (iteration 05, decision C3): one naming another coordinator Host, or one granting a task of the
/// same type over a selector that overlaps, one containing the other's prefix. The answer names
/// the membership and its coordinator. A join granting no `control` task conflicts with nothing.
fn control_conflict(
    state: &State,
    coordinator: &[u8; 16],
    tasks: &[Task],
    ending: &std::collections::BTreeSet<[u8; 16]>,
) -> Option<String> {
    use record::MembershipKind;
    if MembershipKind::of(tasks) != Some(MembershipKind::Control) {
        return None;
    }
    let overlap = |left: &Selector, right: &Selector| left.overlaps(right);
    state.memberships.iter().find_map(|(id, held)| {
        if !held.live_control() || ending.contains(id) {
            return None;
        }
        let granted = held.granted();
        let holder = held.request.coordinator.host_id;
        if &holder != coordinator {
            return Some(format!(
                "this Host is the member of the `control` membership {} of the coordinator {}: a \
                 Host has one `control` coordinator",
                uuid_text(id),
                uuid_text(&holder)
            ));
        }
        granted
            .iter()
            .find(|held| {
                tasks.iter().any(|task| {
                    task.task_type == held.task_type && overlap(&task.selector, &held.selector)
                })
            })
            .map(|task| {
                format!(
                    "the `control` membership {} of the coordinator {} grants `{}` over `{}` \
                     already",
                    uuid_text(id),
                    uuid_text(&holder),
                    task.task_type.as_str(),
                    task.selector
                )
            })
    })
}

/// The membership store of one Host.
pub struct Store {
    store: Arc<dyn MemberStore>,
    /// The state of the entries kept: what every reader is answered.
    state: Arc<RwLock<State>>,
    /// The state an attempt wrote and has not seen kept, by attempt (decision X68 of iteration
    /// 03): its next entry follows it, and it shows once the operation is kept.
    pending: Arc<Mutex<BTreeMap<u64, State>>>,
    /// Serializes appends: the chain is a function of the order.
    writing: Mutex<()>,
    /// Set by an identity reset once it starts settling: no invitation, enrollment, approval or
    /// join is taken from then on in this process.
    fenced: std::sync::atomic::AtomicBool,
    /// What holds the fence every instance sees, on a store they share (X171).
    fence_held: Mutex<Option<Box<dyn store::Fence>>>,
    /// The replay windows read so far, by membership and task (WP-4.4).
    windows: Mutex<BTreeMap<([u8; 16], String), replay::Window>>,
    /// The version of the zone roots this side delivers zone keys at, `0` on a side that
    /// delivers none: what a member's receipt is compared with to say it is behind (BUG-0097).
    root_version: std::sync::atomic::AtomicU64,
    /// The `dr` restore of this volume, when it was restored: what a coordinator's first revision
    /// of a membership it held before re-anchors the chain on (BUG-0199).
    restored: Option<record::RestoreAnchor>,
    /// When the entries were last read from a store other instances share (WP-28.4).
    read_at: Mutex<std::time::Instant>,
    /// Set while a thread reads the store's new entries for the bound: the others read the state
    /// as it is meanwhile, rather than all asking the store at once.
    following: std::sync::atomic::AtomicBool,
    /// When a missing membership or invitation was last asked of the store, by what was missing:
    /// a peer naming ids nobody holds is not a query each.
    asked: Mutex<BTreeMap<Vec<u8>, std::time::Instant>>,
    /// Whether this Host runs a Control Plane: its own `control` coordinator, so every remote
    /// `control` membership it holds is ignored (iteration 05, decisions C5 and C6).
    control_plane: std::sync::atomic::AtomicBool,
    /// The Authority Plane trust of this Host: what a `control` relationship compares (iteration
    /// 05, decision C7). None in a composition that verifies no access token.
    authority: RwLock<Option<Arc<crate::authz::AuthorityTrust>>>,
    /// The memberships whose other Host trusts another Authority Plane, as the last pass found
    /// them, each with both pairs described.
    authority_drift: Mutex<BTreeMap<[u8; 16], String>>,
    /// The purposes whose zone keys came from more than one coordinator, each with them, as
    /// the last reading of the receipts found them (iteration 05, decision C11): none is used.
    zone_ambiguity: Mutex<BTreeMap<crate::secrets::ZonePurpose, Vec<[u8; 16]>>>,
    /// Where this Host is reached, what it reports to its coordinators (iteration 05, decision
    /// C8).
    endpoints: RwLock<record::Endpoints>,
    /// The endpoints each member last reported, with when they arrived, by membership: kept in
    /// memory, back within one pass after a restart (iteration 05, decision I7).
    reported: Mutex<BTreeMap<[u8; 16], (record::Endpoints, u64)>>,
    /// The backup barrier the leases a member keeps wait for: a lease is a membership view, which
    /// a snapshot taken under the barrier must hold as inventoried (BUG-0475).
    hold: RwLock<Option<Arc<dyn crate::keys::ring::MaintenanceHold>>>,
    /// The leases kept while the barrier held, by membership and task: read from here, and
    /// written once it lowers.
    deferred_leases: Mutex<DeferredLeases>,
    /// The memberships held as a member whose coordinator, at the last sync, answered as another
    /// Host or under a key no pin names: kept in memory, found again at the next pass after a
    /// restart (BUG-0164).
    coordinator_changed: Mutex<BTreeSet<[u8; 16]>>,
    /// The tenant fences a new invitation, enrollment or approval is held to (Tenants): those of
    /// the Control Plane whose side this is; none on a side that coordinates nothing.
    fences: RwLock<Option<Arc<crate::composition::FenceGate>>>,
    /// The Hosts the Authority Plane revoked, as this process's readings of its revocations found
    /// them (Revocation, Host compromised): held at once, before each is recorded in the journal,
    /// which keeps them across a restart.
    revoked_hosts: RwLock<BTreeSet<[u8; 16]>>,
    /// When the revocations this side's memberships are held to were last read, against
    /// `revocation.max_staleness`: `None` on a side no Plane reads them for.
    revocations: RwLock<Option<Arc<registration::revocations::Freshness>>>,
    /// Tests only: joins as a build before iteration 05 did, without the `control` rule, to
    /// hold the memberships such a build left behind.
    #[cfg(test)]
    before_the_rule: std::sync::atomic::AtomicBool,
}

/// The leases a backup barrier deferred, by membership and task, each its envelope.
type DeferredLeases = BTreeMap<([u8; 16], String), Vec<u8>>;

/// How long a reader waits for the state's other readers before it leaves what it read of the
/// store for the next read (WP-29.1): never long, as one of those readers may be its own thread.
const FOLLOW_WAIT: std::time::Duration = std::time::Duration::from_millis(200);
/// How often one missing id is asked of the store.
const ASK_MISSING_EVERY: std::time::Duration = std::time::Duration::from_secs(1);
/// The most missing ids remembered; past it they are forgotten together.
const MAX_ASKED: usize = 1024;

/// How old the reading of the memberships may be while they are read, on a store other instances
/// share (iteration 03, WP-28.4): a change made through one instance is seen by every instance
/// within this bound; a change is always made on the entries as the store holds them.
pub const FRESH_FOR: std::time::Duration = std::time::Duration::from_secs(5);

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

/// What a coordinator needs to sign a manifest: its identity and its rings.
pub struct Coordinator<'a> {
    pub identity: &'a Identity,
    pub rings: &'a [Arc<Ring>],
}

impl Coordinator<'_> {
    fn host_ref(&self) -> HostRef {
        HostRef {
            host_id: self.identity.host_id(),
            epoch: self.identity.epoch(),
            fingerprint: self.identity.first_fingerprint().to_owned(),
        }
    }

    /// The ring of `kind` this Host composes: its own ring, or the set of the one space that
    /// holds it. Several spaces holding it is no ring to guess between.
    fn ring(&self, kind: &str) -> Result<&Ring, MembershipError> {
        let mut held = self
            .rings
            .iter()
            .filter(|ring| crate::keys::ring::of_kind(ring.id(), kind));
        let ring = held
            .next()
            .ok_or_else(|| MembershipError::Ring(format!("this Host composes no ring `{kind}`")))?;
        if held.next().is_some() {
            return Err(MembershipError::Ring(format!(
                "several spaces of this Host hold `{kind}`: a membership names the space it is \
                 about"
            )));
        }
        Ok(ring)
    }

    /// The statement of `ring` as a pin and as the keys that verify under it.
    fn statement(&self, id: &str) -> Result<RingStatement, MembershipError> {
        statement_of(self.ring(id)?)
    }
}

/// The statement of `ring` as this Host presents it: its published keys and the identity-signed
/// binding of their set. Refused while the ring holds no binding of its epoch.
pub fn statement_of(ring: &Ring) -> Result<RingStatement, MembershipError> {
    let statement = ring
        .statement()
        .map_err(|error| MembershipError::Ring(error.to_string()))?;
    let binding = statement.binding.ok_or_else(|| {
        MembershipError::Ring(format!(
            "the ring `{}` holds no identity-signed binding of its epoch yet",
            statement.ring
        ))
    })?;
    Ok(RingStatement {
        ring: statement.ring,
        epoch: statement.epoch,
        suite: statement.suite,
        keys: statement
            .keys
            .iter()
            .map(|jwk| {
                serde_json::to_string(jwk).map_err(|error| MembershipError::Ring(error.to_string()))
            })
            .collect::<Result<_, _>>()?,
        binding,
    })
}

/// The rings a task needs pinned, by owner: the coordinator's operations ring always signs the
/// manifest; each task adds the ring that signs what its provider sends.
pub fn rings_needed(tasks: &[Task]) -> BTreeSet<(Role, &'static str)> {
    let mut needed = BTreeSet::from([(Role::Coordinator, HOST_OPERATIONS)]);
    for task in tasks {
        needed.insert(match task.task_type {
            TaskType::PolicyMirror | TaskType::EventsImport => (Role::Coordinator, CONTROL_ATTEST),
            TaskType::DecisionsShip | TaskType::EventsShip => (Role::Member, DATA_ATTEST),
            TaskType::AuditCheckpoints => (Role::Member, HOST_OPERATIONS),
            TaskType::ZoneSecrets => (Role::Coordinator, HOST_OPERATIONS),
        });
    }
    needed
}

/// Whether `inner` covers nothing `outer` does not, segment by segment.
pub fn selector_within(inner: &Selector, outer: &Selector) -> bool {
    outer.covers(inner)
}

/// Whether `asked` is a narrowing of `offered`: the same task and type, its selector, resource
/// types and limits within, never optional where it was required.
fn task_within(asked: &Task, offered: &Task) -> bool {
    asked.task_id == offered.task_id
        && asked.task_type == offered.task_type
        && selector_within(&asked.selector, &offered.selector)
        && asked.resource_types.iter().all(|kind| {
            offered.resource_types.contains(kind) || offered.resource_types.iter().any(|t| t == "*")
        })
        && asked.limits.within(&offered.limits)
        && asked.required == offered.required
        && asked.assurance_requirements == offered.assurance_requirements
        && asked.version == offered.version
}

/// Checks `tasks` within `selector` and, when `offered` is given, each a narrowing of the offered
/// task of its id.
fn check_tasks(
    selector: &Selector,
    tasks: &[Task],
    offered: Option<(&Selector, &[Task])>,
) -> Result<(), MembershipError> {
    if tasks.is_empty() || tasks.len() > record::MAX_TASKS {
        return Err(MembershipError::Invalid(format!(
            "a membership grants 1 to {} tasks",
            record::MAX_TASKS
        )));
    }
    let mut named = BTreeSet::new();
    for task in tasks {
        // What the records refuse to read back is refused before anything is written.
        if !named.insert(task.task_id.as_str()) {
            return Err(MembershipError::Invalid(format!(
                "the task `{}` is named twice",
                task.task_id
            )));
        }
        task.check()
            .map_err(|error| MembershipError::Invalid(error.0))?;
        // Every requirement names a registered control.
        appraisal::required(std::slice::from_ref(task))?;
        if !selector_within(&task.selector, selector) {
            return Err(MembershipError::Invalid(format!(
                "the task `{}` reaches outside the membership's selector",
                task.task_id
            )));
        }
    }
    if let Some((outer, offered)) = offered {
        if !selector_within(selector, outer) {
            return Err(MembershipError::Widened(
                "the selector reaches outside the one offered".to_owned(),
            ));
        }
        for task in tasks {
            let Some(original) = offered.iter().find(|held| held.task_id == task.task_id) else {
                return Err(MembershipError::Widened(format!(
                    "the task `{}` was not offered",
                    task.task_id
                )));
            };
            if !task_within(task, original) {
                return Err(MembershipError::Widened(format!(
                    "the task `{}` asks for more than was offered",
                    task.task_id
                )));
            }
        }
    }
    Ok(())
}

fn rank(profile: AssuranceProfile) -> u8 {
    match profile {
        AssuranceProfile::Development => 0,
        AssuranceProfile::Production => 1,
        AssuranceProfile::Regulated => 2,
    }
}

fn random<const N: usize>() -> Result<[u8; N], MembershipError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| MembershipError::Invalid("the OS random source refused".to_owned()))?;
    Ok(bytes)
}

/// The name a member gets when neither its invitation, its request nor its approval named one:
/// `member-` and the twelve hex digits of its Host id's random tail. Never its leading digits: a
/// UUIDv7 begins with its time, which Hosts made in the same second share.
fn default_member_name(member: &HostRef) -> String {
    format!("member-{}", hex(&member.host_id[10..]))
}

fn fresh_id(now: u64) -> Result<[u8; 16], MembershipError> {
    Ok(uuid_v7(now.saturating_mul(1000), random()?))
}

/// The Ed25519 key pair an invitation's token derives: its seed is SHA-256 of the registered
/// domain and the token (owner decision of 2026-10-10). The coordinator keeps only the public key,
/// so nothing it holds can sign a proof.
fn token_key(token: &[u8]) -> Ed25519KeyPair {
    let seed: [u8; 32] = Sha256::new()
        .chain_update(domain::MEMBERSHIP_TOKEN_KEY.as_bytes())
        .chain_update(token)
        .finalize()
        .into();
    Ed25519KeyPair::from_seed_unchecked(&seed)
        .unwrap_or_else(|_| unreachable!("every 32-byte seed is an Ed25519 key"))
}

/// The public key of the token's key pair: what the coordinator keeps of an invitation.
pub fn token_public(token: &[u8]) -> [u8; 32] {
    let mut public = [0u8; 32];
    public.copy_from_slice(token_key(token).public_key().as_ref());
    public
}

/// What an enrollment's token proof signs: the domain, both Host ids and the connection's RFC
/// 9266 exporter.
fn token_message(coordinator: &[u8; 16], member: &[u8; 16], exporter: &[u8; 32]) -> Vec<u8> {
    let mut message = domain::MEMBERSHIP_ENROLL.as_bytes().to_vec();
    message.extend_from_slice(coordinator);
    message.extend_from_slice(member);
    message.extend_from_slice(exporter);
    message
}

/// The token proof a member computes: the token key's Ed25519 signature over the coordinator,
/// itself and the connection's exporter, valid in that session only.
pub fn token_proof(
    token: &[u8],
    coordinator: &[u8; 16],
    member: &[u8; 16],
    exporter: &[u8; 32],
) -> [u8; 64] {
    let mut proof = [0u8; 64];
    proof.copy_from_slice(
        token_key(token)
            .sign(&token_message(coordinator, member, exporter))
            .as_ref(),
    );
    proof
}

/// Whether `proof` is the token proof of the key `public` for that session.
fn token_proof_verifies(
    public: &[u8; 32],
    coordinator: &[u8; 16],
    member: &[u8; 16],
    exporter: &[u8; 32],
    proof: &[u8; 64],
) -> bool {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(&token_message(coordinator, member, exporter), proof)
        .is_ok()
}

/// Verifies a ring statement presented by `owner` (a verified identity chain) at `now`: the
/// binding under the identity key its `kid` names, and the keys digesting to the set it binds.
pub fn verify_statement(
    statement: &RingStatement,
    owner: &identity::Verified,
    now: Option<u64>,
) -> Result<Binding, MembershipError> {
    if !crate::keys::ring::has_keys(&statement.ring) {
        return Err(MembershipError::Unverified(format!(
            "`{}` is not a ring a membership pins",
            statement.ring
        )));
    }
    let sign1 = Sign1::decode(&statement.binding)
        .map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let header = sign1
        .header()
        .map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let signer = std::str::from_utf8(&header.kid)
        .ok()
        .filter(|text| !text.is_empty() && !text.starts_with('0'))
        .and_then(|text| text.parse::<usize>().ok())
        .filter(|epoch| *epoch >= 1 && *epoch <= owner.public_keys.len())
        .ok_or_else(|| {
            MembershipError::Unverified(format!(
                "the binding of `{}` names no identity epoch of its Host",
                statement.ring
            ))
        })?;
    let binding = match now {
        Some(now) => verify_binding(
            &statement.binding,
            owner.suite,
            &owner.public_keys[signer - 1],
            &owner.host_id,
            &statement.ring,
            now,
        )
        .map_err(MembershipError::Unverified)?,
        None => {
            let payload = sign1
                .verify(
                    owner.suite,
                    &owner.public_keys[signer - 1],
                    protected::HOST_RING_BINDING,
                )
                .map_err(|error| MembershipError::Unverified(error.to_string()))?;
            let binding = Binding::decode(payload)?;
            if binding.host_id != owner.host_id || binding.ring != statement.ring {
                return Err(MembershipError::Unverified(
                    "the binding names another Host or ring".to_owned(),
                ));
            }
            binding
        }
    };
    if binding.epoch != statement.epoch || binding.suite != statement.suite {
        return Err(MembershipError::Unverified(format!(
            "the binding of `{}` is of another epoch or suite than the statement",
            statement.ring
        )));
    }
    let digest = keys_digest(statement)?;
    if digest != binding.key_set_digest {
        return Err(MembershipError::Unverified(format!(
            "the keys of `{}` do not digest to the set its binding names",
            statement.ring
        )));
    }
    Ok(binding)
}

/// The digest of the key set `statement` presents, each key's `kid` its thumbprint in the ring.
fn keys_digest(statement: &RingStatement) -> Result<[u8; 32], MembershipError> {
    let mut thumbprints = Vec::with_capacity(statement.keys.len());
    for text in &statement.keys {
        let jwk: Jwk = serde_json::from_str(text).map_err(|error| {
            MembershipError::Unverified(format!("a key of `{}`: {error}", statement.ring))
        })?;
        let thumbprint = thumbprint::jwk_thumbprint_of(&jwk).ok_or_else(|| {
            MembershipError::Unverified(format!(
                "a key of `{}` is no key of a suite",
                statement.ring
            ))
        })?;
        // Its `kid` names the key it holds, in the ring it is presented for.
        if jwk.kid != format!("{}:{thumbprint}", statement.ring) {
            return Err(MembershipError::Unverified(format!(
                "a key of `{}` names another kid than its thumbprint",
                statement.ring
            )));
        }
        thumbprints.push(thumbprint);
    }
    let refs: Vec<&str> = thumbprints.iter().map(String::as_str).collect();
    KeySet::new(&statement.ring, statement.epoch, statement.suite, &refs)
        .and_then(|set| set.digest())
        .map_err(|error| MembershipError::Unverified(error.to_string()))
}

/// Whether `statement` is the set `pin` fixes: the same ring, epoch and binding bytes, its keys
/// digesting to the pinned set. What a stream consumer checks a batch's keys with (WP-5.3); the
/// binding was verified when the pin was taken.
pub fn statement_matches(statement: &RingStatement, pin: &RingPin) -> Result<(), MembershipError> {
    if statement.ring != pin.ring
        || statement.epoch != pin.epoch
        || statement.binding != pin.binding
    {
        return Err(MembershipError::Unverified(format!(
            "the statement of `{}` at epoch {} is not the pinned one",
            statement.ring, statement.epoch
        )));
    }
    if keys_digest(statement)? != pin.key_set_digest {
        return Err(MembershipError::Unverified(format!(
            "the keys of `{}` do not digest to the pinned set",
            statement.ring
        )));
    }
    Ok(())
}

/// The coordinator `control.attest` set a manifest pins and the held statement of it (WP-7.2b):
/// the pin in force, never a retiring one, and the statement that matches it, whatever else is
/// held beside it.
pub fn pinned_control_attest<'a>(
    pins: &'a [RingPin],
    statements: &'a [RingStatement],
) -> Option<(&'a RingPin, &'a RingStatement)> {
    let pin = pins.iter().find(|pin| {
        pin.owner == Role::Coordinator
            && crate::keys::ring::of_kind(&pin.ring, CONTROL_ATTEST)
            && !pin.retiring
    })?;
    let statement = statements
        .iter()
        .find(|statement| statement_matches(statement, pin).is_ok())?;
    Some((pin, statement))
}

/// The coordinator's `ring` set a manifest pins and the held statement of it: the pin in force,
/// never a retiring one, its binding verified under `coordinator` (WP-12.1, `iam.tokens`).
pub fn verified_coordinator_ring(
    pins: &[RingPin],
    statements: &[RingStatement],
    coordinator: &identity::Verified,
    ring: &str,
) -> Option<crate::composition::PinnedRing> {
    let pin = pins.iter().find(|pin| {
        pin.owner == Role::Coordinator
            && crate::keys::ring::of_kind(&pin.ring, ring)
            && !pin.retiring
    })?;
    let statement = statements
        .iter()
        .find(|statement| statement_matches(statement, pin).is_ok())?;
    verify_statement(statement, coordinator, None).ok()?;
    Some(crate::composition::PinnedRing {
        epoch: pin.epoch,
        key_set_digest: pin.key_set_digest,
        binding: pin.binding.clone(),
        keys: statement.keys.clone(),
    })
}

/// [`pinned_control_attest`], its binding verified under `coordinator`, the identity a session
/// just proved (WP-7.2b): the set, epoch and keys a mirror's statements verify under, or `None`
/// when the manifest pins none, its statement is not held, or the binding is not the
/// coordinator's.
pub fn verified_control_attest(
    pins: &[RingPin],
    statements: &[RingStatement],
    coordinator: &identity::Verified,
) -> Option<crate::composition::PinnedRing> {
    let (pin, statement) = pinned_control_attest(pins, statements)?;
    verify_statement(statement, coordinator, None).ok()?;
    Some(crate::composition::PinnedRing {
        epoch: pin.epoch,
        key_set_digest: pin.key_set_digest,
        binding: pin.binding.clone(),
        keys: statement.keys.clone(),
    })
}

/// The public key a JWK of `suite` holds.
fn public_of(text: &str) -> Option<(String, Suite, Vec<u8>)> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    let jwk: Jwk = serde_json::from_str(text).ok()?;
    let suite = crate::keys::ring::suite_of(&jwk)?;
    let mut bytes = B64.decode(&jwk.x).ok()?;
    if let Some(y) = jwk.y.as_deref() {
        bytes.insert(0, 0x04);
        bytes.extend(B64.decode(y).ok()?);
    }
    (bytes.len() == suite.public_key_len()).then_some((jwk.kid, suite, bytes))
}

/// Verifies a manifest in the blueprint's order (owner decisions of 2026-10-09): the
/// coordinator's identity, already verified from its pin; the binding of its `host.operations`
/// set under that identity; the operations keys digesting to that set; the manifest under the
/// key its `kid` names. Answers the manifest and its digest.
pub fn verify_manifest(
    envelope: &[u8],
    coordinator: &identity::Verified,
    statements: &[RingStatement],
) -> Result<(Manifest, Digest), MembershipError> {
    let sign1 =
        Sign1::decode(envelope).map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let claimed = Manifest::decode(sign1.payload_unverified())?;
    let pin = claimed
        .ring_pins
        .iter()
        .find(|pin| pin.owner == Role::Coordinator && pin.ring == HOST_OPERATIONS && !pin.retiring)
        .ok_or_else(|| {
            MembershipError::Unverified(
                "the manifest pins no coordinator `host.operations`".to_owned(),
            )
        })?;
    let statement = statements
        .iter()
        .find(|statement| {
            statement.ring == HOST_OPERATIONS
                && statement.epoch == pin.epoch
                && statement.binding == pin.binding
        })
        .ok_or_else(|| {
            MembershipError::Unverified(
                "no statement of the coordinator's `host.operations` at the pinned epoch"
                    .to_owned(),
            )
        })?;
    let binding = verify_statement(statement, coordinator, None)?;
    if binding.key_set_digest != pin.key_set_digest {
        return Err(MembershipError::Unverified(
            "the pinned `host.operations` digest is not the one its binding names".to_owned(),
        ));
    }
    let header = sign1
        .header()
        .map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let (_, suite, public_key) = statement
        .keys
        .iter()
        .filter_map(|text| public_of(text))
        .find(|(kid, ..)| kid.as_bytes() == header.kid.as_slice())
        .ok_or_else(|| {
            MembershipError::Unverified(
                "the manifest is signed by no key of the bound operations set".to_owned(),
            )
        })?;
    let payload = sign1
        .verify(suite, &public_key, protected::MEMBERSHIP_MANIFEST)
        .map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let manifest = Manifest::decode(payload)?;
    if manifest.coordinator.host_id != coordinator.host_id {
        return Err(MembershipError::Unverified(
            "the manifest names another coordinator".to_owned(),
        ));
    }
    Ok((manifest, manifest_digest(envelope)))
}

/// The kids of the coordinator's `host.operations` set that `manifest` pins, as the statement
/// journaled with it names them: the keys a lease may be signed with (WP-4.3).
pub(crate) fn pinned_kids(manifest: &Manifest, statements: &[RingStatement]) -> Vec<String> {
    let Some(pin) = manifest
        .ring_pins
        .iter()
        .find(|pin| pin.owner == Role::Coordinator && pin.ring == HOST_OPERATIONS && !pin.retiring)
    else {
        return Vec::new();
    };
    statements
        .iter()
        .filter(|statement| {
            statement.ring == HOST_OPERATIONS
                && statement.epoch == pin.epoch
                && statement.binding == pin.binding
        })
        .flat_map(|statement| statement.keys.iter().filter_map(|text| public_of(text)))
        .map(|(kid, ..)| kid)
        .collect()
}

/// Verifies a lease under the coordinator's `host.operations` key that `manifest` pins, bound
/// by the statement journaled with it: the pinned identity, then its binding, then the key
/// (WP-4.3). The lease's claims are its caller's to check.
pub fn verify_lease(
    envelope: &[u8],
    coordinator: &identity::Verified,
    manifest: &Manifest,
    statements: &[RingStatement],
) -> Result<record::Lease, MembershipError> {
    let sign1 =
        Sign1::decode(envelope).map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let pin = manifest
        .ring_pins
        .iter()
        .find(|pin| pin.owner == Role::Coordinator && pin.ring == HOST_OPERATIONS && !pin.retiring)
        .ok_or_else(|| {
            MembershipError::Unverified(
                "the manifest pins no coordinator `host.operations`".to_owned(),
            )
        })?;
    let statement = statements
        .iter()
        .find(|statement| {
            statement.ring == HOST_OPERATIONS
                && statement.epoch == pin.epoch
                && statement.binding == pin.binding
        })
        .ok_or_else(|| {
            MembershipError::Unverified(
                "no statement of the coordinator's `host.operations` at the pinned epoch"
                    .to_owned(),
            )
        })?;
    let binding = verify_statement(statement, coordinator, None)?;
    if binding.key_set_digest != pin.key_set_digest {
        return Err(MembershipError::Unverified(
            "the pinned `host.operations` digest is not the one its binding names".to_owned(),
        ));
    }
    let header = sign1
        .header()
        .map_err(|error| MembershipError::Unverified(error.to_string()))?;
    let (_, suite, public_key) = statement
        .keys
        .iter()
        .filter_map(|text| public_of(text))
        .find(|(kid, ..)| kid.as_bytes() == header.kid.as_slice())
        .ok_or_else(|| {
            MembershipError::Unverified(
                "the lease is signed by no key of the pinned operations set".to_owned(),
            )
        })?;
    let payload = sign1
        .verify(suite, &public_key, protected::MEMBERSHIP_LEASE)
        .map_err(|error| MembershipError::Unverified(error.to_string()))?;
    Ok(record::Lease::decode(payload)?)
}

/// How a manifest stands against the one held: the exact current one is a retry, the next epoch
/// naming the held digest is the successor, anything else is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Succession {
    Retry,
    Successor,
}

pub fn succession(
    held: Option<(u64, &Digest)>,
    manifest: &Manifest,
    digest: &Digest,
) -> Result<Succession, MembershipError> {
    match held {
        None if manifest.epoch == 1 && manifest.previous.is_none() => Ok(Succession::Successor),
        None => Err(MembershipError::NotSuccessor(
            "the first manifest held is the genesis, epoch 1".to_owned(),
        )),
        Some((epoch, held)) if manifest.epoch == epoch => {
            if held == digest {
                Ok(Succession::Retry)
            } else {
                Err(MembershipError::Equivocation(format!(
                    "epoch {epoch} with another digest"
                )))
            }
        }
        Some((epoch, held))
            if manifest.epoch == epoch + 1 && manifest.previous.as_ref() == Some(held) =>
        {
            Ok(Succession::Successor)
        }
        Some((epoch, _)) if manifest.epoch < epoch => Err(MembershipError::NotSuccessor(format!(
            "epoch {} below the {epoch} held: rollback",
            manifest.epoch
        ))),
        // A restored coordinator's re-anchor (BUG-0199): its chain lost what the member holds, so
        // it names the restore and leaps past any epoch the member may hold; its signature was
        // verified under the coordinator's pinned identity like any other.
        Some((epoch, _)) if manifest.restore.is_some() && manifest.epoch > epoch => {
            Ok(Succession::Successor)
        }
        Some((epoch, _)) => Err(MembershipError::NotSuccessor(format!(
            "epoch {} does not succeed the {epoch} held: the coordinator's chain diverged from \
             this member's, as a coordinator restored from an older snapshot does; its next \
             revision re-anchors the chain once it runs this build, or revoke and join again",
            manifest.epoch
        ))),
    }
}

/// The new invitation an operator asks for.
#[derive(Debug, Clone)]
pub struct NewInvite {
    pub selector: Selector,
    pub tasks: Vec<Task>,
    pub expires: Option<u64>,
    pub expected_fingerprint: Option<String>,
    pub min_assurance: Option<AssuranceProfile>,
    /// The member name the invitation fixes (WP-10.1).
    pub name: Option<String>,
    /// The groups the invitation fixes (WP-10.1).
    pub groups: Option<Vec<String>>,
}

/// What an enrolling peer brings: its verified chain, its declared profile and the connection's
/// exporter, all from the proven session.
pub struct Enrolling<'a> {
    pub peer: &'a identity::Verified,
    /// The presentation `peer` was verified from, kept with the pending membership.
    pub presentation: &'a [u8],
    pub declared_assurance: AssuranceProfile,
    pub exporter: &'a [u8; 32],
}

/// An approval's narrowing.
#[derive(Debug, Clone)]
pub struct Narrow {
    pub selector: Selector,
    pub tasks: Vec<Task>,
    /// The member name the approval gives a new member (WP-10.1).
    pub name: Option<String>,
    /// The groups the approval gives a new member (WP-10.1).
    pub groups: Option<Vec<String>>,
}

/// What an approval or an appraisal brings for the controls the tasks require (WP-4.2): the
/// coordinator's appraisal, the operator's approvals, the evidence, and who asks.
#[derive(Debug, Clone, Copy)]
pub struct Offered<'a> {
    pub appraisal: &'a appraisal::Appraisal,
    pub approvals: &'a [appraisal::Approval],
    pub evidence: &'a [appraisal::Evidence],
    pub principal: &'a str,
}

/// The state of the entries `store` keeps, their chain checked.
fn replay(store: &dyn MemberStore) -> Result<State, MembershipError> {
    let entries = store.entries()?;
    if entries.len() > MAX_ENTRIES {
        return Err(MembershipError::Storage(
            "the journal is beyond its bound".to_owned(),
        ));
    }
    let mut state = State::default();
    for item in entries {
        let bytes =
            cbor::encode(&item).map_err(|error| MembershipError::Storage(error.to_string()))?;
        let entry = Entry::decode(&bytes)?;
        apply(&mut state, &entry, &bytes)?;
    }
    Ok(state)
}

impl Store {
    /// Opens the memberships `store` keeps and replays their entries, checking their chain.
    /// `restored` is the `dr` restore of where they are kept, when it was restored.
    pub fn open_in(
        store: Arc<dyn MemberStore>,
        restored: Option<record::RestoreAnchor>,
    ) -> Result<Arc<Self>, MembershipError> {
        let state = replay(store.as_ref())?;
        Ok(Arc::new(Self {
            store,
            state: Arc::new(RwLock::new(state)),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            writing: Mutex::new(()),
            fenced: std::sync::atomic::AtomicBool::new(false),
            fence_held: Mutex::new(None),
            windows: Mutex::new(BTreeMap::new()),
            root_version: std::sync::atomic::AtomicU64::new(0),
            restored,
            read_at: Mutex::new(std::time::Instant::now()),
            following: std::sync::atomic::AtomicBool::new(false),
            asked: Mutex::new(BTreeMap::new()),
            control_plane: std::sync::atomic::AtomicBool::new(false),
            authority: RwLock::new(None),
            authority_drift: Mutex::new(BTreeMap::new()),
            zone_ambiguity: Mutex::new(BTreeMap::new()),
            endpoints: RwLock::new(record::Endpoints::default()),
            reported: Mutex::new(BTreeMap::new()),
            hold: RwLock::new(None),
            deferred_leases: Mutex::new(BTreeMap::new()),
            coordinator_changed: Mutex::new(BTreeSet::new()),
            fences: RwLock::new(None),
            revoked_hosts: RwLock::new(BTreeSet::new()),
            revocations: RwLock::new(None),
            #[cfg(test)]
            before_the_rule: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// Holds `hosts`, the Hosts the Authority Plane revoked as its revocations read whole at `now`,
    /// as those whose enrollments and leases are refused (Revocation, Host compromised), and the
    /// read as fresh; answers how many it holds now that it did not before. A revocation is never
    /// undone, so the Hosts held before stay held.
    pub fn hold_revoked_hosts(&self, hosts: &BTreeSet<[u8; 16]>, now: u64) -> usize {
        let mut held = self
            .revoked_hosts
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let before = held.len();
        held.extend(hosts.iter().copied());
        let learnt = held.len() - before;
        drop(held);
        if let Some(freshness) = self
            .revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            freshness.read(now);
        }
        learnt
    }

    /// Holds every enrollment and lease to the revocations `freshness` says were read within
    /// `revocation.max_staleness`: the Plane that reads them reads them at once after its start,
    /// then every `revocation.refresh`; before the first successful read, and past the bound from
    /// the last one, this coordinator admits nothing (Revocation, bounds; the one rule of
    /// `registration::revocations`).
    pub fn require_revocations(&self, freshness: Arc<registration::revocations::Freshness>) {
        *self
            .revocations
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(freshness);
    }

    /// Whether this side runs degraded at `now`: its revocations not read within their bound.
    pub fn revocations_degraded(&self, now: u64) -> bool {
        self.revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|freshness| freshness.degraded(now))
    }

    /// Refused `unavailable`, retryably, while this side runs degraded at `now`.
    pub fn revocations_stand(&self, now: u64) -> Result<(), MembershipError> {
        match self
            .revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            Some(freshness) => freshness
                .stands(now)
                .map_err(|refusal| MembershipError::Unavailable(refusal.reason)),
            None => Ok(()),
        }
    }

    /// Whether the Authority Plane revoked the Host `host_id`, as this coordinator learnt it: in
    /// this process, or recorded before a restart.
    pub fn host_revoked(&self, host_id: &[u8; 16]) -> bool {
        self.host_recorded_revoked(host_id)
            || self
                .revoked_hosts
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(host_id)
    }

    /// Whether the journal records the Host `host_id` revoked.
    pub fn host_recorded_revoked(&self, host_id: &[u8; 16]) -> bool {
        self.read().revoked_hosts.contains(host_id)
    }

    /// Records the Host `host_id` revoked, one journal entry, so the coordinator holds it revoked
    /// across a restart; answers whether it was not recorded before.
    pub fn record_revoked_host(
        &self,
        applying: &Applying<'_>,
        host_id: &[u8; 16],
        now: u64,
    ) -> Result<bool, MembershipError> {
        let writing = self.begin();
        if self.read().revoked_hosts.contains(host_id) {
            return Ok(false);
        }
        self.commit(
            &writing,
            applying,
            Kind::HostRevoked,
            *host_id,
            None,
            now,
            None,
        )?;
        Ok(true)
    }

    /// Refused unless the Host `host_id` may be admitted now: this side's revocations read within
    /// their bound, `unavailable` otherwise, and the Host not revoked (Revocation, Host
    /// compromised).
    fn admits_host(&self, host_id: &[u8; 16], now: u64) -> Result<(), MembershipError> {
        self.revocations_stand(now)?;
        if self.host_revoked(host_id) {
            return Err(MembershipError::HostRevoked(format!(
                "the Authority Plane revoked the Host {}: none of its memberships is active again",
                uuid_text(host_id)
            )));
        }
        Ok(())
    }

    /// Holds every new invitation, enrollment and approval to `gate`, the tenant fences the Control
    /// Plane whose side this is keeps (Tenants).
    pub fn hold_fences(&self, gate: Arc<crate::composition::FenceGate>) {
        *self.fences.write().unwrap_or_else(PoisonError::into_inner) = Some(gate);
    }

    /// Refused when `selector`, or the selector of one of `tasks`, names a tenant whose fence
    /// serves no new `what` of it (Tenants: under `suspended` nothing but reads, audit, `gc` and
    /// the fence itself; under `deleting` "no new grant, request, approval or membership naming the
    /// tenant"). A selector that covers the tenant among others names none: each call it reaches
    /// the tenant by meets the fence on its own resource.
    fn tenants_take(
        &self,
        selector: &Selector,
        tasks: &[Task],
        what: &str,
    ) -> Result<(), MembershipError> {
        let Some(gate) = self
            .fences
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(());
        };
        let named: BTreeSet<permguard_core::identifier::Tenant> = std::iter::once(selector)
            .chain(tasks.iter().map(|task| &task.selector))
            .filter_map(named_tenant)
            .collect();
        for tenant in named {
            gate.serves(tenant, what).map_err(|refusal| {
                if refusal.code == permguard_core::codes::iam::TENANT_FENCED {
                    MembershipError::Fenced(refusal.reason)
                } else {
                    MembershipError::Unavailable(refusal.reason)
                }
            })?;
        }
        Ok(())
    }

    /// Records the version of the zone roots this side delivers zone keys at (BUG-0097).
    pub fn hold_root_version(&self, version: u64) {
        self.root_version
            .store(version, std::sync::atomic::Ordering::SeqCst);
    }

    /// Records that this Host runs a Control Plane, its own `control` coordinator (iteration
    /// 05, decision C6): what the memberships in force are chosen with.
    pub fn hold_control_plane(&self, runs: bool) {
        self.control_plane
            .store(runs, std::sync::atomic::Ordering::SeqCst);
    }

    /// Holds where this Host is reached, as its discovery publishes it (iteration 05, decision
    /// C8).
    pub fn hold_endpoints(&self, endpoints: record::Endpoints) {
        *self
            .endpoints
            .write()
            .unwrap_or_else(PoisonError::into_inner) = endpoints;
    }

    /// Where this Host is reached, what a fetch reports.
    pub fn endpoints(&self) -> record::Endpoints {
        self.endpoints
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Keeps the endpoints the member of `id` reported at `now`, when it reported any: an older
    /// member reports none, and what it reported before stays.
    pub(crate) fn note_endpoints(
        &self,
        id: &[u8; 16],
        reported: Option<&record::Endpoints>,
        now: u64,
    ) {
        if let Some(reported) = reported {
            self.reported
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(*id, (reported.clone(), now));
        }
    }

    /// The endpoints the member of `id` last reported, with when they arrived.
    pub fn reported_endpoints(&self, id: &[u8; 16]) -> Option<(record::Endpoints, u64)> {
        self.reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Holds the Authority Plane trust of this Host (iteration 05, decision C7).
    pub fn hold_authority(&self, trust: Arc<crate::authz::AuthorityTrust>) {
        *self
            .authority
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(trust);
    }

    /// The Authority Plane this Host trusts now, its issuer as the configuration or the Authority
    /// Plane of this process names it; `None` when no trust is held, and nothing is compared.
    pub fn authority(&self) -> Option<record::Authority> {
        self.authority
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|trust| record::Authority::new(trust.issuer().as_deref(), trust.audience()))
    }

    /// Why `theirs` is not the Authority Plane this Host trusts, if it is not.
    pub fn authority_mismatch(&self, theirs: &record::Authority) -> Option<String> {
        let own = self.authority()?;
        (own != *theirs).then(|| {
            format!(
                "this Host trusts {}, the other Host {}",
                own.describe(),
                theirs.describe()
            )
        })
    }

    /// Records what a pass found of membership `id`: the other Host's pair, when it was shown.
    /// A difference is held until a pass finds the two equal; a membership of no kind is not
    /// compared.
    pub(crate) fn note_authority(&self, id: &[u8; 16], theirs: Option<&record::Authority>) {
        let control = self.read().memberships.get(id).is_some_and(|held| {
            record::MembershipKind::of(held.granted()) == Some(record::MembershipKind::Control)
        });
        let theirs = theirs.filter(|_| control);
        let mut drift = self
            .authority_drift
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match theirs.and_then(|theirs| self.authority_mismatch(theirs)) {
            Some(why) => {
                drift.insert(*id, why);
            }
            None => {
                drift.remove(id);
            }
        }
    }

    /// The live memberships whose two Hosts trust different Authority Planes, as the last pass
    /// found them (iteration 05, decision C7), each with both pairs described.
    pub fn authority_drift(&self) -> BTreeMap<[u8; 16], String> {
        let drift = self
            .authority_drift
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let state = self.read();
        drift
            .into_iter()
            .filter(|(id, _)| {
                state
                    .memberships
                    .get(id)
                    .is_some_and(|held| !held.status.is_terminal())
            })
            .collect()
    }

    /// The `control` memberships this Host holds as a member and ignores, each with its
    /// coordinator (iteration 05, decision C6): chosen at every read, never stored.
    pub fn ignored(&self) -> BTreeMap<[u8; 16], [u8; 16]> {
        ignored(
            &self.read(),
            self.control_plane.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// The `control` memberships this Host holds as a member and that have not ended, each with
    /// its coordinator, the ignored ones included: what a release ends (iteration 05, C10).
    pub fn live_control(&self) -> BTreeMap<[u8; 16], [u8; 16]> {
        self.read()
            .memberships
            .iter()
            .filter(|(_, held)| held.live_control())
            .map(|(id, held)| (*id, held.request.coordinator.host_id))
            .collect()
    }

    /// Every membership but the ignored ones (iteration 05, decision C6): what a task of the
    /// `control` kind runs under.
    pub fn memberships_in_force(&self) -> Vec<([u8; 16], Held)> {
        let state = self.read();
        let ignored = ignored(
            &state,
            self.control_plane.load(std::sync::atomic::Ordering::SeqCst),
        );
        state
            .memberships
            .iter()
            .filter(|(id, _)| !ignored.contains_key(*id))
            .map(|(id, held)| (*id, held.clone()))
            .collect()
    }

    /// The version of the zone roots keys are delivered at; `None` on a side that delivers none.
    pub fn root_version(&self) -> Option<u64> {
        Some(self.root_version.load(std::sync::atomic::Ordering::SeqCst)).filter(|held| *held > 0)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.current(false);
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds to the state the entries another instance added since it was read, on a store other
    /// instances share (WP-28.4): when the reading is older than [`FRESH_FOR`], or `now`. One
    /// thread at a time asks the store; the others read the state as it is meanwhile. A store
    /// that does not answer leaves the state as it was, and the next read asks it.
    fn current(&self, now: bool) {
        if !self.store.shared() {
            return;
        }
        let read_at = *self.read_at.lock().unwrap_or_else(PoisonError::into_inner);
        if !now && read_at.elapsed() < FRESH_FOR {
            return;
        }
        if self
            .following
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        self.follow();
        self.following
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Adds to the state, now, the entries another instance added since it was read, on a store
    /// other instances share: what an operator's request reads before it answers or changes
    /// anything (WP-28.6), so a membership another instance made a moment ago is found and its
    /// revision is the one the store holds. A store that does not answer leaves the state as it
    /// was.
    pub fn catch_up(&self) {
        if self.store.shared() {
            self.follow();
        }
    }

    /// [`Store::catch_up`] for what a lookup did not find, `missing`, at most once every
    /// [`ASK_MISSING_EVERY`] for the same: a membership or an invitation another instance made a
    /// moment ago is found at once, and ids nobody holds are not a query each.
    fn catch_up_missing(&self, missing: &[u8]) {
        if !self.store.shared() {
            return;
        }
        {
            let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
            if asked
                .get(missing)
                .is_some_and(|at| at.elapsed() < ASK_MISSING_EVERY)
            {
                return;
            }
            if asked.len() >= MAX_ASKED {
                asked.clear();
            }
            asked.insert(missing.to_vec(), std::time::Instant::now());
        }
        self.follow();
    }

    /// Reads the entries the store holds after the state's, with no lock of the state held, then
    /// applies the ones the state still lacks under its write lock, waited for [`FOLLOW_WAIT`] at
    /// most (WP-29.1): a store slow to answer, or not answering, holds no reader of the state;
    /// a write lock not had in time leaves what was read for the next read.
    fn follow(&self) {
        if let Err(error) = self.follow_or_say() {
            tracing::warn!(
                event.name = "host.membership.state_unread",
                component = "host",
                error = %error,
                "the memberships other instances changed could not be read: the next read asks again"
            );
        }
    }

    /// [`Store::follow`], saying why the state was left as it was: the store did not answer, an
    /// entry does not read or does not follow, or the state's readers held it past the wait.
    fn follow_or_say(&self) -> Result<(), MembershipError> {
        let busy = || {
            MembershipError::Storage(
                "the memberships were held by their readers past the wait".to_owned(),
            )
        };
        let deadline = std::time::Instant::now() + FOLLOW_WAIT;
        let seq = loop {
            match self.state.try_read() {
                Ok(state) => break state.seq,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(_) => return Err(busy()),
            }
        };
        let mut entries = Vec::new();
        for item in self.store.entries_after(seq)? {
            let bytes =
                cbor::encode(&item).map_err(|error| MembershipError::Storage(error.to_string()))?;
            entries.push((Entry::decode(&bytes)?, bytes));
        }
        let deadline = std::time::Instant::now() + FOLLOW_WAIT;
        let mut state = loop {
            match self.state.try_write() {
                Ok(state) => break state,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(_) => return Err(busy()),
            }
        };
        // What another thread applied meanwhile, from the store or from its own change, is not
        // applied again.
        let mut next = state.clone();
        for (entry, bytes) in &entries {
            if entry.seq <= next.seq {
                continue;
            }
            apply(&mut next, entry, bytes).map_err(|error| {
                MembershipError::Storage(format!(
                    "an entry another instance added does not follow the memberships read: {error}"
                ))
            })?;
        }
        *state = next;
        *self.read_at.lock().unwrap_or_else(PoisonError::into_inner) = std::time::Instant::now();
        Ok(())
    }

    /// Appends `entry` (its `seq` and `previous` filled here), then applies it: the journal is
    /// written before the change shows.
    /// Serializes a mutation: its checks, its files and its entry happen under one lock, so two
    /// concurrent operations never both pass a check only one may.
    fn begin(&self) -> MutexGuard<'_, ()> {
        self.writing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Fences the store for an identity reset: what would create authority under the identity
    /// being retired, a task session included, is refused from now on, in this process and, on a
    /// store other instances share, in every instance, once the changes they had under way ended;
    /// the memberships are then read as the store holds them (X171). A fence every instance cannot
    /// be told of refuses the reset.
    pub fn fence(&self) -> Result<(), MembershipError> {
        // Every instance's fence first, with no lock of this process held while it waits for the
        // changes under way, this process's included.
        let held = self
            .fence_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        let taken = if held { None } else { self.store.fence_all()? };
        {
            let _writing = self.begin();
            if let Some(taken) = taken {
                *self
                    .fence_held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(taken);
            }
            self.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        // What the reset reads is every change made before the fence, or the reset is refused.
        if self.store.shared()
            && let Err(error) = self.follow_or_say()
        {
            self.unfence();
            return Err(error);
        }
        Ok(())
    }

    /// Whether the fence of a reset still holds in every instance, before a step that cannot be
    /// undone (X171): on a store instances share the fence held on the database's connection
    /// may have been dropped with it, and every instance then takes changes again.
    pub fn fence_holds(&self) -> Result<(), MembershipError> {
        if !self.store.shared() {
            return Ok(());
        }
        let holds = self
            .fence_held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|fence| fence.held());
        if holds {
            Ok(())
        } else {
            Err(MembershipError::Storage(
                "the fence of the identity reset was lost with its connection to the database: \
                 nothing irreversible is done; run the reset again"
                    .to_owned(),
            ))
        }
    }

    /// Lets the other instances go once the reset is done: the identity is retired, its
    /// memberships ended, and this process, fenced still, serves nothing more until it restarts.
    pub fn release_shared_fence(&self) {
        drop(
            self.fence_held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Whether a reset fenced the memberships, in this process or another instance (X171).
    pub fn fenced_anywhere(&self) -> Result<bool, MembershipError> {
        Ok(self.fenced.load(std::sync::atomic::Ordering::SeqCst)
            || self.store.fenced_elsewhere()?)
    }

    /// Lifts the fence of a reset refused before anything irreversible (WP-4.9): the identity is
    /// unchanged, and serves as before, here and in every instance.
    pub fn unfence(&self) {
        let _writing = self.begin();
        self.fenced
            .store(false, std::sync::atomic::Ordering::SeqCst);
        drop(
            self.fence_held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Whether an identity reset fenced the store.
    pub fn is_fenced(&self) -> bool {
        self.fenced.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn unfenced(&self) -> Result<(), MembershipError> {
        if self.fenced.load(std::sync::atomic::Ordering::SeqCst) || self.store.fenced_elsewhere()? {
            return Err(MembershipError::Invalid(
                "an identity reset is under way: nothing new is taken under this identity"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Appends one entry under the lock `begin` took: applied first to a copy of the state, so
    /// an entry the history refuses is never written; a manifest's files follow the check.
    #[allow(clippy::too_many_arguments)]
    fn commit(
        &self,
        _writing: &MutexGuard<'_, ()>,
        applying: &Applying<'_>,
        kind: Kind,
        subject: [u8; 16],
        epoch: Option<u64>,
        at: u64,
        detail: Option<Vec<u8>>,
    ) -> Result<Entry, MembershipError> {
        self.commit_with(
            _writing,
            applying,
            kind,
            subject,
            epoch,
            at,
            detail,
            Vec::new(),
        )
    }

    /// [`Self::commit`], the entry carrying `statements`.
    #[allow(clippy::too_many_arguments)]
    fn commit_with(
        &self,
        _writing: &MutexGuard<'_, ()>,
        applying: &Applying<'_>,
        kind: Kind,
        subject: [u8; 16],
        epoch: Option<u64>,
        at: u64,
        detail: Option<Vec<u8>>,
        statements: Vec<RingStatement>,
    ) -> Result<Entry, MembershipError> {
        // What this attempt wrote before, or what is kept: an attempt run again starts from what
        // is kept, never from what a lost attempt wrote (decision X68).
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&applying.attempt())
            .cloned();
        let base = match pending {
            Some(pending) => pending,
            None => {
                // A change follows every entry the store holds, another instance's included.
                if self.store.shared() {
                    self.follow();
                }
                self.state
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            }
        };
        let (seq, previous) = (base.seq + 1, chain(base.last.as_deref()));
        let entry = Entry {
            seq,
            kind,
            subject,
            epoch,
            at,
            operation_id: Some(*applying.operation_id().as_bytes()),
            previous,
            detail,
            statements,
        };
        let bytes = entry.encode()?;
        // What the next start reads back is refused here, determinately: an entry over its bound
        // or one the history does not take never reaches the journal.
        Entry::decode(&bytes)
            .map_err(|error| MembershipError::Invalid(format!("the entry: {}", error.0)))?;
        let mut next = base;
        apply(&mut next, &entry, &bytes).map_err(|error| {
            MembershipError::Invalid(format!("the history does not take the entry: {error}"))
        })?;
        if let Err(error) = self.store.append(entry.seq, &bytes) {
            if matches!(error, MembershipError::Conflict { .. }) {
                // The entries kept moved past this process's: once the attempt ends, it reads
                // them again, so the next operation follows what is kept.
                let (store, state) = (Arc::clone(&self.store), Arc::clone(&self.state));
                applying.on_end(move |_| match replay(store.as_ref()) {
                    Ok(read) => *state.write().unwrap_or_else(PoisonError::into_inner) = read,
                    Err(error) => tracing::warn!(
                        event.name = "host.membership.state_unread",
                        component = "host",
                        error = %error,
                        "the memberships could not be read again after a conflict"
                    ),
                });
            }
            return Err(error);
        }
        // Shown once the operation is kept; a later entry of this attempt follows it.
        let attempt = applying.attempt();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(attempt, next);
        let (pending, state) = (Arc::clone(&self.pending), Arc::clone(&self.state));
        applying.on_end(move |kept| {
            let written = pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&attempt);
            if let (true, Some(written)) = (kept, written) {
                *state.write().unwrap_or_else(PoisonError::into_inner) = written;
            }
        });
        // The views follow the journal, best effort: the journal is authoritative.
        if let (Kind::Manifest, Some(envelope), Some(epoch)) =
            (kind, entry.detail.as_deref(), epoch)
            && let Err(error) =
                self.keep_manifest(&subject, envelope, epoch, &manifest_digest(envelope))
        {
            tracing::warn!(
                event.name = "host.membership.view_unwritten",
                component = "host",
                error = %error,
                "a manifest view was not written; the journal stays authoritative"
            );
        }
        self.write_snapshot();
        Ok(entry)
    }

    /// The summary view: what a reader can see without replaying the journal. Best effort: the
    /// journal is authoritative.
    fn write_snapshot(&self) {
        let summary = {
            let state = self.read();
            let memberships: Vec<cbor::Value> = state
                .memberships
                .iter()
                .map(|(id, held)| {
                    cbor::Value::Array(vec![
                        cbor::Value::Bytes(id.to_vec()),
                        cbor::Value::Text(held.status.as_str().to_owned()),
                        cbor::Value::Int(i64::try_from(held.epoch()).unwrap_or(i64::MAX)),
                    ])
                })
                .collect();
            cbor::encode(&cbor::Value::Map(vec![
                (
                    cbor::Value::Int(1),
                    cbor::Value::Int(i64::try_from(state.seq).unwrap_or(i64::MAX)),
                ),
                (
                    cbor::Value::Int(2),
                    cbor::Value::Text(chain(state.last.as_deref()).to_string()),
                ),
                (cbor::Value::Int(3), cbor::Value::Array(memberships)),
            ]))
        };
        if let Ok(bytes) = summary
            && let Err(error) = self.store.replace_summary(&bytes)
        {
            tracing::warn!(
                event.name = "host.membership.snapshot_unwritten",
                component = "host",
                error = %error,
                "the membership snapshot was not replaced; the journal stays authoritative"
            );
        }
    }

    /// Writes a manifest's files: the history entry once, then `current.cose`.
    fn keep_manifest(
        &self,
        membership_id: &[u8; 16],
        envelope: &[u8],
        epoch: u64,
        digest: &Digest,
    ) -> Result<(), MembershipError> {
        self.store.keep_manifest(
            membership_id,
            epoch,
            digest.to_string().trim_start_matches("sha256:"),
            envelope,
        )
    }

    /// Records whether the coordinator of `id`, at its last sync, answered as another Host or
    /// under a key no pin names (BUG-0164).
    pub fn note_coordinator_changed(&self, id: &[u8; 16], changed: bool) {
        let mut held = self
            .coordinator_changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if changed {
            held.insert(*id);
        } else {
            held.remove(id);
        }
    }

    /// The live memberships held as a member whose coordinator, at their last sync, answered as
    /// another Host or under a key no pin names, each with the ship tasks it grants: what a
    /// coordinator whose identity was reset looks like, until the membership is ended here
    /// (BUG-0164).
    pub fn coordinators_changed(&self) -> Vec<([u8; 16], Vec<String>)> {
        let changed = self
            .coordinator_changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        changed
            .into_iter()
            .filter_map(|id| {
                let held = self.membership(&id)?;
                let live = held.role == Role::Member
                    && matches!(
                        held.status,
                        record::Status::Pending
                            | record::Status::Active
                            | record::Status::Suspended
                    );
                let ships: Vec<String> = held
                    .granted()
                    .iter()
                    .filter(|task| {
                        matches!(
                            task.task_type,
                            record::TaskType::DecisionsShip | record::TaskType::EventsShip
                        )
                    })
                    .map(|task| task.task_id.clone())
                    .collect();
                (live && !ships.is_empty()).then_some((id, ships))
            })
            .collect()
    }

    /// Asks `hold` before a lease is written: the Host's backup barrier (BUG-0475).
    pub fn set_hold(&self, hold: Arc<dyn crate::keys::ring::MaintenanceHold>) {
        *self.hold.write().unwrap_or_else(PoisonError::into_inner) = Some(hold);
    }

    /// Whether a backup barrier holds now.
    fn barrier_holds(&self) -> bool {
        self.hold
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|hold| hold.holds())
    }

    /// Writes the leases kept while the barrier held, oldest key first; one that is not written
    /// stays deferred, with those after it.
    fn write_deferred_leases(&self) -> Result<(), MembershipError> {
        let mut deferred = self
            .deferred_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while let Some(((membership, task), envelope)) = deferred.pop_first() {
            let kept = self.store.keep(
                &Doc::Lease {
                    membership: &membership,
                    task: &task,
                },
                &envelope,
            );
            if let Err(error) = kept {
                deferred.insert((membership, task), envelope);
                return Err(error);
            }
        }
        Ok(())
    }

    /// Keeps the lease a member holds for `task_id` of `id`, replacing the one before (WP-4.3).
    /// While a backup barrier holds it is kept in memory, read from there, and written once the
    /// barrier lowers, as the key rings wait (BUG-0207): a snapshot taken under the barrier holds
    /// the memberships as inventoried (BUG-0475). A process ended before then leaves the lease
    /// before it on the volume, an earlier grant, never a later one.
    pub fn keep_lease(
        &self,
        id: &[u8; 16],
        task_id: &str,
        envelope: &[u8],
    ) -> Result<(), MembershipError> {
        if self.barrier_holds() {
            self.deferred_leases
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((*id, task_id.to_owned()), envelope.to_vec());
            tracing::debug!(
                event.name = "host.membership.lease_deferred",
                component = "host",
                membership_id = %crate::identity::record::uuid_text(id),
                task = task_id,
                "a backup barrier holds: the lease is written once it lowers"
            );
            return Ok(());
        }
        self.deferred_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(*id, task_id.to_owned()));
        self.write_deferred_leases()?;
        self.store.keep(
            &Doc::Lease {
                membership: id,
                task: task_id,
            },
            envelope,
        )
    }

    /// The lease a member holds for `task_id` of `id`, if any: once a backup barrier lowered, the
    /// leases it deferred are written first; one still deferred is answered from memory.
    pub fn lease(&self, id: &[u8; 16], task_id: &str) -> Result<Option<Vec<u8>>, MembershipError> {
        if !self.barrier_holds()
            && let Err(error) = self.write_deferred_leases()
        {
            tracing::warn!(
                event.name = "host.membership.lease_unwritten",
                component = "host",
                error = %error,
                "a lease deferred by a backup barrier could not be written; the next lease kept \
                 tries again"
            );
        }
        if let Some(deferred) = self
            .deferred_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(*id, task_id.to_owned()))
        {
            return Ok(Some(deferred.clone()));
        }
        self.store.doc(&Doc::Lease {
            membership: id,
            task: task_id,
        })
    }

    /// The coordinator's ring statements journaled with `id`'s manifest of `epoch`.
    pub fn statements_held(&self, id: &[u8; 16], epoch: u64) -> Vec<RingStatement> {
        self.read()
            .statements
            .get(&(*id, epoch))
            .cloned()
            .unwrap_or_default()
    }

    // ---- reads ----

    /// Every invitation, with its state at `now`; never a token.
    pub fn invitations(&self, now: u64) -> Vec<(Invitation, &'static str)> {
        self.read()
            .invites
            .values()
            .map(|(invitation, state)| {
                (invitation.clone(), state.as_str(now >= invitation.expires))
            })
            .collect()
    }

    /// Every membership, by id.
    pub fn memberships(&self) -> Vec<([u8; 16], Held)> {
        self.read()
            .memberships
            .iter()
            .map(|(id, held)| (*id, held.clone()))
            .collect()
    }

    pub fn membership(&self, id: &[u8; 16]) -> Option<Held> {
        let found = self.read().memberships.get(id).cloned();
        if found.is_some() {
            return found;
        }
        // One another instance made a moment ago is read at once, not within the bound (WP-28.6).
        self.catch_up_missing(id);
        self.read().memberships.get(id).cloned()
    }

    /// Durably asks the member to prove itself on its next inbound peer session. An exact replay
    /// preserves the first schedule time; the member side never schedules one locally.
    pub fn schedule_verification(&self, id: &[u8; 16], now: u64) -> Result<u64, MembershipError> {
        let held = self.held(id)?;
        if held.role != Role::Coordinator || held.status.is_terminal() {
            return Err(MembershipError::Invalid(
                "only a coordinator schedules verification of a live membership".to_owned(),
            ));
        }
        self.schedule(id, now)
    }

    /// [`Self::schedule_verification`] inside the security-mutation transaction. The consumable
    /// pending marker is deliberately separate from the operation's immutable exact result.
    pub fn schedule_verification_mutation(
        &self,
        applying: &Applying<'_>,
        id: &[u8; 16],
        now: u64,
    ) -> Result<u64, MembershipError> {
        let held = self.held(id)?;
        if held.role != Role::Coordinator || held.status.is_terminal() {
            return Err(MembershipError::Invalid(
                "only a coordinator schedules verification of a live membership".to_owned(),
            ));
        }
        let _ = applying;
        self.schedule(id, now)
    }

    /// Keeps `now` as when `id`'s verification was asked, unless one is asked already: the first
    /// time stays, decided in the store on the request as it stands, so of the requests that
    /// arrive together every one is answered the same time.
    fn schedule(&self, id: &[u8; 16], now: u64) -> Result<u64, MembershipError> {
        let mut scheduled = now;
        self.store.change(
            &Doc::Verification { membership: id },
            // Asked again when the store's unit of work is: each time it answers for the
            // document it is given then.
            &mut |held| match held.map(scheduled_at).transpose()?.flatten() {
                Some(first) => {
                    scheduled = first;
                    Ok(None)
                }
                None => {
                    scheduled = now;
                    Ok(Some(now.to_be_bytes().to_vec()))
                }
            },
        )?;
        Ok(scheduled)
    }

    /// Records one verification's exact answer as immutable domain state. Recovery observes this
    /// record by operation id; consuming or replacing a coordinator's pending marker cannot alter
    /// what the original request replays.
    pub fn record_verification_result<T: Serialize>(
        &self,
        applying: &Applying<'_>,
        id: &[u8; 16],
        revision: u64,
        result: &T,
    ) -> Result<(), MembershipError> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&revision.to_be_bytes());
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&serde_json::to_vec(result).map_err(|error| {
            MembershipError::Storage(format!("a verification result does not encode: {error}"))
        })?);
        // Kept once, decided in the store on what it holds: the same result again is the first.
        self.store.change(
            &Doc::VerificationResult {
                operation: applying.operation_id().as_bytes(),
            },
            &mut |held| match held {
                Some(existing) if existing == bytes.as_slice() => Ok(None),
                Some(_) => Err(MembershipError::Storage(
                    "an immutable verification result differs from its operation".to_owned(),
                )),
                None => Ok(Some(bytes.clone())),
            },
        )
    }

    /// The exact answer an applied verification recorded for recovery.
    pub fn verification_result<T: DeserializeOwned>(
        &self,
        operation_id: &OperationId,
    ) -> Result<T, MembershipError> {
        let bytes = self.verification_record(operation_id)?.ok_or_else(|| {
            MembershipError::Storage("a verification result is absent".to_owned())
        })?;
        serde_json::from_slice(bytes.get(24..).unwrap_or_default()).map_err(|error| {
            MembershipError::Storage(format!("a verification result does not decode: {error}"))
        })
    }

    /// When the coordinator scheduled `id` for verification, across restarts.
    pub fn verification_scheduled(&self, id: &[u8; 16]) -> Result<Option<u64>, MembershipError> {
        self.store
            .doc(&Doc::Verification { membership: id })?
            .as_deref()
            .map(scheduled_at)
            .transpose()
            .map(Option::flatten)
    }

    /// What a verification's kept answer shows of `operation_id`. No answer kept is an answer;
    /// one that does not read stops the recovery that asked.
    fn verification_observed(
        &self,
        id: &[u8; 16],
        operation_id: &OperationId,
    ) -> Result<Option<Observed>, String> {
        let Some(bytes) = self
            .verification_record(operation_id)
            .map_err(|error| error.to_string())?
        else {
            return Ok(None);
        };
        let shown = (|| {
            if bytes.len() < 24 || bytes.get(8..24)? != id {
                return None;
            }
            let revision = u64::from_be_bytes(bytes.get(..8)?.try_into().ok()?);
            Some(Observed {
                revision,
                target: Some(uuid_text(id)),
            })
        })();
        Ok(shown)
    }

    fn verification_record(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<Vec<u8>>, MembershipError> {
        self.store.doc(&Doc::VerificationResult {
            operation: operation_id.as_bytes(),
        })
    }

    /// Consumes a scheduled verification only after the exact member completed a proven session.
    pub fn satisfy_verification(
        &self,
        id: &[u8; 16],
        peer: &[u8; 16],
    ) -> Result<bool, MembershipError> {
        let Some(_) = self.verification_scheduled(id)? else {
            return Ok(false);
        };
        let held = self.held(id)?;
        if held.role != Role::Coordinator || &held.request.member.host_id != peer {
            return Ok(false);
        }
        self.store.remove(&Doc::Verification { membership: id })
    }

    /// When `id` last entered `active`, from the journal's clock (WP-4.6).
    pub fn active_since(&self, id: &[u8; 16]) -> Option<u64> {
        self.read().active_since.get(id).copied()
    }

    /// The manifests of `id`, oldest first.
    pub fn history(&self, id: &[u8; 16]) -> Vec<Vec<u8>> {
        self.read().history.get(id).cloned().unwrap_or_default()
    }

    /// The pins memberships hold of their peers that are not terminal: `(host_id, first
    /// fingerprint)`, what a session accepts a peer by.
    pub fn pins(&self) -> Vec<([u8; 16], String)> {
        self.read()
            .memberships
            .values()
            .filter(|held| !held.status.is_terminal())
            .map(|held| {
                let peer = match held.role {
                    Role::Coordinator => &held.request.member,
                    Role::Member => &held.request.coordinator,
                };
                (peer.host_id, peer.fingerprint.clone())
            })
            .collect()
    }

    /// The sequence of the journal's last entry: where a bundle's frontier fixes the memberships.
    pub fn seq(&self) -> u64 {
        self.read().seq
    }

    /// The memberships this Host coordinates as they stood at the journal entry `seq`: each with
    /// the last manifest recorded by then, its envelope and digest, and the request it answered.
    #[allow(clippy::type_complexity)]
    pub fn coordinated_at(
        &self,
        seq: u64,
    ) -> Vec<(Pending, Manifest, Vec<u8>, Digest, Vec<RingStatement>)> {
        let state = self.read();
        state
            .memberships
            .iter()
            .filter(|(_, held)| held.role == Role::Coordinator)
            .filter_map(|(id, held)| {
                let epoch = state
                    .manifest_seq
                    .range((*id, 0)..=(*id, u64::MAX))
                    .filter(|(_, at)| **at <= seq)
                    .map(|((_, epoch), _)| *epoch)
                    .max()?;
                let envelope = state
                    .history
                    .get(id)?
                    .get(usize::try_from(epoch.checked_sub(1)?).ok()?)?
                    .clone();
                let manifest = Sign1::decode(&envelope)
                    .ok()
                    .and_then(|sign1| Manifest::decode(sign1.payload_unverified()).ok())?;
                let digest = manifest_digest(&envelope);
                let statements = state
                    .statements
                    .get(&(*id, epoch))
                    .cloned()
                    .unwrap_or_default();
                Some((held.request.clone(), manifest, envelope, digest, statements))
            })
            .collect()
    }

    /// What the journal shows of `operation_id`.
    pub fn observe(&self, operation_id: &OperationId) -> Option<Observed> {
        self.read()
            .operations
            .get(operation_id.as_bytes())
            .map(|(revision, target)| Observed {
                revision: *revision,
                target: Some(target.clone()),
            })
    }

    fn held(&self, id: &[u8; 16]) -> Result<Held, MembershipError> {
        self.membership(id)
            .ok_or_else(|| MembershipError::Unknown(format!("no membership `{}`", uuid_text(id))))
    }

    // ---- the coordinator ----

    /// Issues an invitation: answers it and the token, which is never kept.
    pub fn invite(
        &self,
        applying: &Applying<'_>,
        new: NewInvite,
        by: &str,
        now: u64,
    ) -> Result<(Invitation, [u8; 32]), MembershipError> {
        let writing = self.begin();
        self.unfenced()?;
        check_tasks(&new.selector, &new.tasks, None)?;
        self.tenants_take(&new.selector, &new.tasks, "new invitation")?;
        let expires = new.expires.unwrap_or(now + INVITE_DEFAULT_SECONDS);
        if expires <= now || expires > now + INVITE_MAX_SECONDS {
            return Err(MembershipError::Invalid(format!(
                "an invitation expires within {} days",
                INVITE_MAX_SECONDS / 86_400
            )));
        }
        if let Some(fingerprint) = &new.expected_fingerprint {
            Digest::parse(fingerprint).map_err(|_| {
                MembershipError::Invalid(
                    "an expected fingerprint is `sha256:` and 64 hex digits".to_owned(),
                )
            })?;
        }
        let name = new.name.map(record::member_name).transpose()?;
        let groups = new.groups.map(record::member_groups).transpose()?;
        let token = random::<32>()?;
        let invitation = Invitation {
            invite_id: fresh_id(now)?,
            token_key: token_public(&token),
            selector: new.selector,
            tasks: new.tasks,
            expires,
            expected_fingerprint: new.expected_fingerprint,
            min_assurance: new.min_assurance,
            max_uses: 1,
            created_at: now,
            created_by: by.to_owned(),
            name,
            groups,
        };
        let bytes = invitation.encode()?;
        self.commit(
            &writing,
            applying,
            Kind::Invited,
            invitation.invite_id,
            None,
            now,
            Some(bytes.clone()),
        )?;
        // The view follows the journal, best effort.
        if let Err(error) = self.store.keep_invitation(&invitation.invite_id, &bytes) {
            tracing::warn!(
                event.name = "host.membership.view_unwritten",
                component = "host",
                error = %error,
                "an invitation view was not written; the journal stays authoritative"
            );
        }
        Ok((invitation, token))
    }

    /// Revokes an invitation not used yet.
    pub fn revoke_invite(
        &self,
        applying: &Applying<'_>,
        invite_id: &[u8; 16],
        now: u64,
    ) -> Result<Invitation, MembershipError> {
        let writing = self.begin();
        let (invitation, state) = self.read().invites.get(invite_id).cloned().ok_or_else(|| {
            MembershipError::Unknown(format!("no invitation `{}`", uuid_text(invite_id)))
        })?;
        if state != InviteState::Issued {
            return Err(MembershipError::Invalid(format!(
                "the invitation is {}",
                state.as_str(false)
            )));
        }
        self.commit(
            &writing,
            applying,
            Kind::InviteRevoked,
            *invite_id,
            None,
            now,
            None,
        )?;
        Ok(invitation)
    }

    /// Checks an enrollment without writing: the invitation, the proof, the peer, the request.
    /// Answers the pending membership the enrollment would create. The invitation is read as the
    /// store holds it: one another instance issued a moment ago is found (WP-28.6).
    pub fn check_enroll(
        &self,
        coordinator: &Coordinator<'_>,
        enrolling: &Enrolling<'_>,
        request: &EnrollRequest,
        now: u64,
    ) -> Result<Pending, MembershipError> {
        let refused = |detail: &str| MembershipError::Enrollment(detail.to_owned());
        let held = self.read().invites.get(&request.invite_id).cloned();
        let held = match held {
            Some(held) => Some(held),
            None => {
                // One another instance issued a moment ago is read at once (WP-28.6).
                self.catch_up_missing(&request.invite_id);
                self.read().invites.get(&request.invite_id).cloned()
            }
        };
        let (invitation, state) = held.ok_or_else(|| refused("no invitation of that id"))?;
        if state != InviteState::Issued {
            return Err(refused("the invitation was used or revoked"));
        }
        if now >= invitation.expires {
            return Err(refused("the invitation expired"));
        }
        let coordinator_id = coordinator.identity.host_id();
        if !token_proof_verifies(
            &invitation.token_key,
            &coordinator_id,
            &enrolling.peer.host_id,
            enrolling.exporter,
            &request.token_proof,
        ) {
            return Err(refused("the token proof does not verify"));
        }
        let peer = enrolling.peer;
        self.revocations_stand(now)?;
        if self.host_revoked(&peer.host_id) {
            return Err(refused("the Authority Plane revoked this Host"));
        }
        if request.member.host_id != peer.host_id
            || request.member.epoch != peer.epoch
            || request.member.fingerprint != peer.first_fingerprint()
        {
            return Err(refused("the request names another Host than the session's"));
        }
        if let Some(expected) = &invitation.expected_fingerprint
            && !expected.eq_ignore_ascii_case(peer.first_fingerprint())
        {
            return Err(refused("the invitation expects another member"));
        }
        if let Some(min) = invitation.min_assurance
            && rank(enrolling.declared_assurance) < rank(min)
        {
            return Err(refused(
                "the declared profile is below the invitation's floor",
            ));
        }
        check_tasks(
            &request.selector,
            &request.tasks,
            Some((&invitation.selector, &invitation.tasks)),
        )
        .map_err(|error| MembershipError::Enrollment(error.to_string()))?;
        self.tenants_take(&request.selector, &request.tasks, "membership")?;
        // What the invitation fixes, the request may repeat but never change (WP-10.1).
        if invitation.name.is_some() && request.name.is_some() && invitation.name != request.name {
            return Err(refused("the invitation fixes another member name"));
        }
        if invitation.groups.is_some()
            && request.groups.is_some()
            && invitation.groups != request.groups
        {
            return Err(refused("the invitation fixes other groups"));
        }
        let mut rings = BTreeSet::new();
        for statement in &request.ring_statements {
            if !rings.insert(statement.ring.clone()) {
                return Err(refused("a ring is presented twice"));
            }
            verify_statement(statement, peer, Some(now))
                .map_err(|error| MembershipError::Enrollment(error.to_string()))?;
        }
        // Exactly the rings the requested tasks need the member's keys of: none missing, which
        // would leave a pending membership no approval can sign, and none beyond.
        // Each presented ring is of a kind needed, a space's set by its set, and each kind needed
        // is presented once.
        let needed: Vec<&str> = rings_needed(&request.tasks)
            .into_iter()
            .filter(|(owner, _)| *owner == Role::Member)
            .map(|(_, ring)| ring)
            .collect();
        let matched = rings.len() == needed.len()
            && needed.iter().all(|kind| {
                rings
                    .iter()
                    .filter(|ring| crate::keys::ring::of_kind(ring, kind))
                    .count()
                    == 1
            });
        if !matched {
            return Err(refused(
                "the ring statements are not the rings the requested tasks need",
            ));
        }
        // A name another live member Host holds is refused now, not left for the approval: the
        // approving operator decides the name, never which of two Hosts keeps it.
        // Refused under its own code, `member_name_taken`, as at approval and rename (BUG-0289):
        // the joining Host is told why, not only the coordinator's log.
        if let Some(name) = invitation.name.as_ref().or(request.name.as_ref()) {
            self.check_name_free(name, &peer.host_id)?;
        }
        // One Authority Plane per `control` relationship (iteration 05, decision C7): the pair a
        // member shows is compared; an older member shows none, and a membership of no kind is
        // not compared.
        if record::MembershipKind::of(&request.tasks) == Some(record::MembershipKind::Control)
            && let Some(why) = request
                .authority
                .as_ref()
                .and_then(|theirs| self.authority_mismatch(theirs))
        {
            return Err(MembershipError::AuthorityMismatch(why));
        }
        Ok(Pending {
            membership_id: fresh_id(now)?,
            invite_id: request.invite_id,
            coordinator: coordinator.host_ref(),
            member: request.member.clone(),
            selector: request.selector.clone(),
            tasks: request.tasks.clone(),
            member_assurance: enrolling.declared_assurance,
            ring_statements: request.ring_statements.clone(),
            requested_at: now,
            coordinator_address: None,
            identity: Some(presented(enrolling)?),
            capabilities: request.capabilities.clone(),
            name: invitation.name.clone().or_else(|| request.name.clone()),
            groups: invitation.groups.clone().or_else(|| request.groups.clone()),
            authority: request.authority.clone(),
        })
        .and_then(|pending| {
            // What the journal keeps stays within a record's bound, its entry's fields included.
            if pending.encode()?.len() > record::MAX_RECORD_BYTES - 4096 {
                return Err(refused(
                    "the request and its presentation are too large to keep",
                ));
            }
            Ok(pending)
        })
    }

    /// Records an enrollment checked by [`Self::check_enroll`]: the invitation consumed and the
    /// membership `pending`, one entry.
    pub fn enroll(
        &self,
        applying: &Applying<'_>,
        pending: &Pending,
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        self.unfenced()?;
        if self
            .read()
            .invites
            .get(&pending.invite_id)
            .is_none_or(|(_, state)| *state != InviteState::Issued)
        {
            return Err(MembershipError::Enrollment(
                "the invitation was used or revoked".to_owned(),
            ));
        }
        self.commit(
            &writing,
            applying,
            Kind::Enrolled,
            pending.membership_id,
            None,
            now,
            Some(pending.encode()?),
        )?;
        Ok(())
    }

    fn expect(held: &Held, expected_revision: Option<u64>) -> Result<(), MembershipError> {
        if let Some(expected) = expected_revision
            && expected != held.revision
        {
            return Err(MembershipError::Conflict {
                expected,
                current: held.revision,
            });
        }
        Ok(())
    }

    /// The member record of `host_id` among the memberships this Host coordinates that are live
    /// (active or suspended): the record every one of them carries.
    pub fn live_member(&self, host_id: &[u8; 16]) -> Option<record::MemberRecord> {
        self.read()
            .memberships
            .values()
            .filter(|held| held.role == Role::Coordinator)
            .filter(|held| matches!(held.status, Status::Active | Status::Suspended))
            .filter_map(|held| held.manifest.as_ref())
            .find(|(manifest, ..)| manifest.member.host_id == *host_id)
            .map(|(manifest, ..)| manifest.member_record.clone())
    }

    /// Every live member this Host coordinates, once each.
    pub fn live_members(&self) -> Vec<(record::MemberRecord, HostRef)> {
        let mut seen = BTreeSet::new();
        self.read()
            .memberships
            .values()
            .filter(|held| held.role == Role::Coordinator)
            .filter(|held| matches!(held.status, Status::Active | Status::Suspended))
            .filter_map(|held| held.manifest.as_ref())
            .filter(|(manifest, ..)| seen.insert(manifest.member_record.member_id))
            .map(|(manifest, ..)| (manifest.member_record.clone(), manifest.member.clone()))
            .collect()
    }

    /// The member record an approval of `pending` carries (WP-10.1, WP-10.2): the live record of
    /// its Host when it has one, which an approval neither renames nor regroups; otherwise a new
    /// member, its name from the approval, then the request, then a default, refused while another
    /// live member Host holds the name; its groups from the approval, then the invitation, never
    /// from the request alone.
    fn member_for(
        &self,
        pending: &Pending,
        narrow: Option<&Narrow>,
        now: u64,
    ) -> Result<record::MemberRecord, MembershipError> {
        let name = narrow.and_then(|narrow| narrow.name.clone());
        let groups = narrow.and_then(|narrow| narrow.groups.clone());
        if let Some(live) = self.live_member(&pending.member.host_id) {
            if name.as_ref().is_some_and(|name| *name != live.name)
                || groups.as_ref().is_some_and(|groups| *groups != live.groups)
            {
                return Err(MembershipError::Invalid(format!(
                    "`{}` is already a member: rename it or change its groups on its own",
                    live.name
                )));
            }
            return Ok(live);
        }
        let name = record::member_name(
            name.or_else(|| pending.name.clone())
                .unwrap_or_else(|| default_member_name(&pending.member)),
        )?;
        // Groups widen what a token addressed to a group reaches, so they are the coordinator's:
        // the approval's, or those its invitation fixed. What the member asked for alone is shown
        // to the approver and never taken unless the approval names it.
        let fixed = self
            .read()
            .invites
            .get(&pending.invite_id)
            .and_then(|(invitation, _)| invitation.groups.clone());
        let groups = record::member_groups(groups.or(fixed).unwrap_or_default())?;
        self.check_name_free(&name, &pending.member.host_id)?;
        Ok(record::MemberRecord {
            member_id: fresh_id(now)?,
            name,
            groups,
        })
    }

    /// Refuses `name` when a live member Host other than `host_id` holds it.
    fn check_name_free(&self, name: &str, host_id: &[u8; 16]) -> Result<(), MembershipError> {
        // Every live manifest, not one per member: a rename interrupted half-way leaves a Host's
        // memberships with two names, and both stay held until it completes.
        if self.live_manifests().iter().any(|manifest| {
            manifest.member_record.name == name && manifest.member.host_id != *host_id
        }) {
            return Err(MembershipError::NameTaken(name.to_owned()));
        }
        Ok(())
    }

    /// The manifests of the memberships this Host coordinates that are live: active or suspended.
    fn live_manifests(&self) -> Vec<Manifest> {
        self.read()
            .memberships
            .values()
            .filter(|held| held.role == Role::Coordinator)
            .filter(|held| matches!(held.status, Status::Active | Status::Suspended))
            .filter_map(|held| {
                held.manifest
                    .as_ref()
                    .map(|(manifest, ..)| manifest.clone())
            })
            .collect()
    }

    /// The member record invariant, checked under the store's writing lock before a live manifest
    /// is issued (WP-10.2): every other live membership of the same Host carries the same
    /// `member_id`, no other Host carries it, and no other Host holds the name. The checks made
    /// before the lock are advisory; this one is what two concurrent operations cannot both pass.
    fn check_record_issuable(&self, manifest: &Manifest) -> Result<(), MembershipError> {
        if !matches!(manifest.status, Status::Active | Status::Suspended) {
            return Ok(());
        }
        let host = manifest.member.host_id;
        let record = &manifest.member_record;
        for other in self.live_manifests() {
            if other.membership_id == manifest.membership_id {
                continue;
            }
            if other.member.host_id == host && other.member_record.member_id != record.member_id {
                return Err(MembershipError::RecordConflict(
                    "this Host is already a member under another record: read the members again \
                     and approve again"
                        .to_owned(),
                ));
            }
            if other.member.host_id != host {
                if other.member_record.member_id == record.member_id {
                    return Err(MembershipError::RecordConflict(
                        "the member record belongs to another Host".to_owned(),
                    ));
                }
                if other.member_record.name == record.name {
                    return Err(MembershipError::NameTaken(record.name.clone()));
                }
            }
        }
        Ok(())
    }

    /// Checks an approval without writing; answers the manifest it would sign and the operator
    /// approvals its binding cites, which the audit keeps whole.
    #[allow(clippy::too_many_arguments)]
    pub fn check_approve(
        &self,
        coordinator: &Coordinator<'_>,
        capabilities: &Capabilities,
        id: &[u8; 16],
        narrow: Option<&Narrow>,
        lease_policy: Option<LeasePolicy>,
        offered: &Offered<'_>,
        expected_revision: Option<u64>,
        now: u64,
    ) -> Result<(Manifest, Vec<RingStatement>, Vec<OperatorApproval>), MembershipError> {
        let held = self.held(id)?;
        Self::expect(&held, expected_revision)?;
        if held.role != Role::Coordinator || held.status != Status::Pending {
            return Err(MembershipError::Transition {
                from: held.status,
                to: Status::Active,
            });
        }
        self.admits_host(&held.request.member.host_id, now)?;
        let (selector, tasks) = match narrow {
            Some(narrow) => {
                check_tasks(
                    &narrow.selector,
                    &narrow.tasks,
                    Some((&held.request.selector, &held.request.tasks)),
                )?;
                (narrow.selector.clone(), narrow.tasks.clone())
            }
            None => (held.request.selector.clone(), held.request.tasks.clone()),
        };
        self.tenants_take(&selector, &tasks, "approval")?;
        // Checked again at approval, against the pair this Host trusts now, for the tasks
        // approved (iteration 05, decision C7).
        if record::MembershipKind::of(&tasks) == Some(record::MembershipKind::Control)
            && let Some(why) = held
                .request
                .authority
                .as_ref()
                .and_then(|theirs| self.authority_mismatch(theirs))
        {
            return Err(MembershipError::AuthorityMismatch(why));
        }
        // The task-capability invariant: the coordinator's side registered here, the member's
        // declared in its request, both at the task's exact version.
        for task in &tasks {
            let ours = record::ContractRole::of(task.task_type, Role::Coordinator);
            if !capabilities.acts(task.task_type, task.version, Role::Coordinator) {
                return Err(MembershipError::TaskUnserved(format!(
                    "no Plane of this Host registered the {} of `{}` version {}",
                    ours.as_str(),
                    task.task_type.as_str(),
                    task.version
                )));
            }
            let theirs = record::Capability {
                task_type: task.task_type,
                version: task.version,
                role: record::ContractRole::of(task.task_type, Role::Member),
            };
            if !held.request.capabilities.contains(&theirs) {
                return Err(MembershipError::TaskUnserved(format!(
                    "the member registered no {} of `{}` version {}",
                    theirs.role.as_str(),
                    task.task_type.as_str(),
                    task.version
                )));
            }
        }
        let lease_policy = lease_policy.unwrap_or(DEFAULT_LEASE_POLICY);
        lease_policy
            .check()
            .map_err(|error| MembershipError::Invalid(error.0))?;
        // The controls the granted tasks require, appraised against the pending request: a
        // declaration alone never meets what the policy wants appraised.
        let state = Digest::compute(&held.request.encode()?);
        let outcome = offered.appraisal.appraise(&appraisal::Request {
            membership_id: id,
            member: &held.request.member,
            declared: held.request.member_assurance,
            tasks: &tasks,
            approvals: offered.approvals,
            evidence: offered.evidence,
            principal: offered.principal,
            nonce: &appraisal::nonce(&coordinator.identity.host_id(), id, &state),
            now,
        })?;
        let (pins, statements) = self.pins_for(coordinator, &held.request, &tasks)?;
        let member_record = self.member_for(&held.request, narrow, now)?;
        Ok((
            Manifest {
                membership_id: *id,
                coordinator: coordinator.host_ref(),
                member: held.request.member.clone(),
                selector,
                tasks,
                member_assurance: held.request.member_assurance,
                min_assurance: self
                    .read()
                    .invites
                    .get(&held.request.invite_id)
                    .and_then(|(invitation, _)| invitation.min_assurance),
                assurance_binding: outcome.binding,
                ring_pins: pins,
                epoch: 1,
                lease_policy,
                previous: None,
                issued_at: now,
                not_after: now + MANIFEST_LIFETIME_SECONDS,
                status: Status::Active,
                member_record,
                restore: None,
            },
            statements,
            outcome.approvals,
        ))
    }

    /// The pins of a manifest granting `tasks`, and the coordinator's statements behind its own.
    fn pins_for(
        &self,
        coordinator: &Coordinator<'_>,
        request: &Pending,
        tasks: &[Task],
    ) -> Result<(Vec<RingPin>, Vec<RingStatement>), MembershipError> {
        let mut pins = Vec::new();
        let mut statements = Vec::new();
        for (owner, ring) in rings_needed(tasks) {
            let statement = match owner {
                Role::Coordinator => {
                    let statement = coordinator.statement(ring)?;
                    statements.push(statement.clone());
                    statement
                }
                Role::Member => request
                    .ring_statements
                    .iter()
                    .find(|statement| crate::keys::ring::of_kind(&statement.ring, ring))
                    .cloned()
                    .ok_or_else(|| {
                        MembershipError::Invalid(format!(
                            "the member presented no `{ring}`, which its tasks need pinned"
                        ))
                    })?,
            };
            let payload = Sign1::decode(&statement.binding)
                .map_err(|error| MembershipError::Unverified(error.to_string()))?;
            let binding = Binding::decode(payload.payload_unverified())?;
            pins.push(RingPin {
                owner,
                // The ring the statement names, its space's set: what a signature under it names.
                ring: statement.ring.clone(),
                epoch: statement.epoch,
                key_set_digest: binding.key_set_digest,
                binding: statement.binding,
                retiring: false,
            });
        }
        Ok((pins, statements))
    }

    /// Signs and records `manifest` for a coordinator's transition.
    fn issue(
        &self,
        writing: &MutexGuard<'_, ()>,
        applying: &Applying<'_>,
        coordinator: &Coordinator<'_>,
        manifest: &Manifest,
        presented: &[RingStatement],
        now: u64,
    ) -> Result<(Vec<u8>, Digest), MembershipError> {
        // The coordinator's statements of the rings it pins, as they stand at this signature: a
        // member verifies the manifest with them whatever the rings do after.
        let mut statements = Vec::new();
        for pin in manifest
            .ring_pins
            .iter()
            .filter(|pin| pin.owner == Role::Coordinator)
        {
            let statement = coordinator.statement(&pin.ring)?;
            if statement.epoch != pin.epoch || statement.binding != pin.binding {
                return Err(MembershipError::Ring(format!(
                    "`{}` moved since the manifest was checked: try again",
                    pin.ring
                )));
            }
            statements.push(statement);
        }
        // The member's statements of the sets it pins, so its keys stay readable whatever the
        // pins become (WP-4.5): the one a re-pin brings, else one journaled before, else the one
        // its enrollment presented.
        for pin in manifest
            .ring_pins
            .iter()
            .filter(|pin| pin.owner == Role::Member)
        {
            let statement = presented
                .iter()
                .find(|statement| statement.ring == pin.ring && statement.binding == pin.binding)
                .cloned()
                .or_else(|| self.member_statement(&manifest.membership_id, pin));
            if let Some(statement) = statement {
                statements.push(statement);
            }
        }
        let envelope = sign_manifest(coordinator.ring(HOST_OPERATIONS)?, manifest)?;
        let digest = manifest_digest(&envelope);
        self.commit_with(
            writing,
            applying,
            Kind::Manifest,
            manifest.membership_id,
            Some(manifest.epoch),
            now,
            Some(envelope.clone()),
            statements,
        )?;
        Ok((envelope, digest))
    }

    /// Approves a pending membership, narrowing when asked: the genesis manifest, epoch 1.
    pub fn approve(
        &self,
        applying: &Applying<'_>,
        coordinator: &Coordinator<'_>,
        manifest: &Manifest,
        now: u64,
    ) -> Result<(Vec<u8>, Digest), MembershipError> {
        let writing = self.begin();
        // A reset under way takes no activation; its own rejections still issue.
        if manifest.status == Status::Active {
            self.unfenced()?;
        }
        let held = self.held(&manifest.membership_id)?;
        if held.status != Status::Pending {
            return Err(MembershipError::Transition {
                from: held.status,
                to: manifest.status,
            });
        }
        self.check_record_issuable(manifest)?;
        self.issue(&writing, applying, coordinator, manifest, &[], now)
    }

    /// The successor of `id`'s manifest with `status`: for reject (a genesis in status
    /// `rejected`), suspend, resume, fence and revoke.
    pub fn check_successor(
        &self,
        coordinator: &Coordinator<'_>,
        id: &[u8; 16],
        to: Status,
        expected_revision: Option<u64>,
        now: u64,
    ) -> Result<Manifest, MembershipError> {
        let held = self.held(id)?;
        Self::expect(&held, expected_revision)?;
        if held.role != Role::Coordinator || !held.status.allows(to) || to == Status::Orphaned {
            return Err(MembershipError::Transition {
                from: held.status,
                to,
            });
        }
        // Nothing of a revoked Host becomes active again, a resume included (Revocation, Host
        // compromised), nor while this side cannot say whether it is revoked.
        if to == Status::Active {
            self.admits_host(&held.request.member.host_id, now)?;
        }
        // Held for review: the manifests the member holds past this coordinator's are lost here,
        // so only a revocation ends it (owner decision of 2026-10-10) — or, on a coordinator
        // restored `dr` since, the re-anchor that leaps past them (BUG-0199).
        if let Some(seen) = held.held_epoch
            && to != Status::Revoked
            && !self.reanchors(&held)
        {
            return Err(MembershipError::Held(format!(
                "a peer named epoch {seen}, which this coordinator never issued: revoke it and \
                 enroll again"
            )));
        }
        // `fence` keeps an active membership active; nothing else moves a status to itself.
        if to == held.status && to != Status::Active {
            return Err(MembershipError::Transition {
                from: held.status,
                to,
            });
        }
        match &held.manifest {
            None => {
                // A pending membership has no manifest: its rejection or expiry is a genesis;
                // its activation is an approval, never a successor.
                if !matches!(to, Status::Rejected | Status::Expired) {
                    return Err(MembershipError::Transition {
                        from: held.status,
                        to,
                    });
                }
                let (pins, _) = self.pins_for(coordinator, &held.request, &[])?;
                Ok(Manifest {
                    membership_id: *id,
                    coordinator: coordinator.host_ref(),
                    member: held.request.member.clone(),
                    selector: held.request.selector.clone(),
                    tasks: held.request.tasks.clone(),
                    member_assurance: held.request.member_assurance,
                    min_assurance: None,
                    assurance_binding: None,
                    ring_pins: pins,
                    epoch: 1,
                    lease_policy: DEFAULT_LEASE_POLICY,
                    previous: None,
                    issued_at: now,
                    not_after: now + MANIFEST_LIFETIME_SECONDS,
                    status: to,
                    // A refused enrollment never makes a live member: its record is provisional.
                    restore: None,
                    member_record: record::MemberRecord {
                        member_id: fresh_id(now)?,
                        name: held
                            .request
                            .name
                            .clone()
                            .unwrap_or_else(|| default_member_name(&held.request.member)),
                        groups: held.request.groups.clone().unwrap_or_default(),
                    },
                })
            }
            Some((manifest, _, digest)) => {
                self.next_manifest(coordinator, &held, manifest, digest, to, now)
            }
        }
    }

    /// Whether this coordinator's next revision of `held` re-anchors its chain: the volume was
    /// restored `dr` after the manifest in force was issued, and that manifest does not already
    /// carry the restore (BUG-0199).
    fn reanchors(&self, held: &Held) -> bool {
        let (Some(restored), Some((manifest, ..))) = (&self.restored, &held.manifest) else {
            return false;
        };
        held.role == Role::Coordinator
            && manifest.issued_at < restored.at
            && manifest.restore.as_ref() != Some(restored)
    }

    /// The successor of `manifest`, its `status` `to`: one more epoch, the coordinator's pins
    /// as its rings are now and the member's as its last re-pin left them.
    fn next_manifest(
        &self,
        coordinator: &Coordinator<'_>,
        held: &Held,
        manifest: &Manifest,
        digest: &Digest,
        to: Status,
        now: u64,
    ) -> Result<Manifest, MembershipError> {
        {
            {
                let mut next = manifest.clone();
                next.epoch += 1;
                next.previous = Some(digest.clone());
                next.restore = None;
                // The first revision since a `dr` restore of a manifest issued before it: the
                // member may hold a later epoch of the chain the snapshot lost, so this one
                // leaps past it and names the restore, which the member accepts in place of
                // the exact successor (BUG-0199).
                if self.reanchors(held)
                    && let Some(restored) = &self.restored
                {
                    next.epoch = manifest.epoch.saturating_add(REANCHOR_EPOCHS);
                    next.restore = Some(restored.clone());
                }
                next.issued_at = now;
                next.not_after = now + MANIFEST_LIFETIME_SECONDS;
                next.status = to;
                // The coordinator's own pins follow its rings as they are now; the member's are
                // what its last re-pin left, retiring sets included (WP-4.5).
                let tasks = next.tasks.clone();
                let (pins, _) = self.pins_for(coordinator, &held.request, &tasks)?;
                next.ring_pins = pins
                    .into_iter()
                    .filter(|pin| pin.owner == Role::Coordinator)
                    .chain(
                        manifest
                            .ring_pins
                            .iter()
                            .filter(|pin| pin.owner == Role::Member)
                            .cloned(),
                    )
                    .collect();
                Ok(next)
            }
        }
    }

    /// The successors that rename the member of `id`, or change its groups (WP-10.3): one for
    /// each live membership of its Host, each keeping its status and carrying the new record.
    /// A membership already carrying it is left out, so a change interrupted half-way completes
    /// when asked again.
    pub fn check_member_record(
        &self,
        coordinator: &Coordinator<'_>,
        id: &[u8; 16],
        name: Option<String>,
        groups: Option<Vec<String>>,
        now: u64,
    ) -> Result<Vec<Manifest>, MembershipError> {
        let held = self.held(id)?;
        let Some((manifest, ..)) = held.manifest.as_ref().filter(|_| {
            held.role == Role::Coordinator
                && matches!(held.status, Status::Active | Status::Suspended)
        }) else {
            return Err(MembershipError::Invalid(
                "only a live membership this Host coordinates names a member".to_owned(),
            ));
        };
        let host_id = manifest.member.host_id;
        let current = self
            .live_member(&host_id)
            .unwrap_or_else(|| manifest.member_record.clone());
        let record = record::MemberRecord {
            member_id: current.member_id,
            name: name
                .map(record::member_name)
                .transpose()?
                .unwrap_or_else(|| current.name.clone()),
            groups: groups
                .map(record::member_groups)
                .transpose()?
                .unwrap_or_else(|| current.groups.clone()),
        };
        if record.name != current.name {
            self.check_name_free(&record.name, &host_id)?;
        }
        let mut successors = Vec::new();
        for (_, held) in self.memberships() {
            let Some((manifest, _, digest)) = held.manifest.as_ref() else {
                continue;
            };
            if held.role != Role::Coordinator
                || !matches!(held.status, Status::Active | Status::Suspended)
                || manifest.member.host_id != host_id
                || manifest.member_record == record
            {
                continue;
            }
            // A held membership leaves only by its revocation: a change it cannot take is refused
            // whole, before any membership is revised.
            if let Some(seen) = held.held_epoch {
                return Err(MembershipError::Held(format!(
                    "a membership of this member is held for review since epoch {seen}: revoke it \
                     first"
                )));
            }
            let mut next =
                self.next_manifest(coordinator, &held, manifest, digest, held.status, now)?;
            next.member_record = record.clone();
            successors.push(next);
        }
        Ok(successors)
    }

    /// Issues a successor checked by [`Self::check_successor`].
    pub fn transition(
        &self,
        applying: &Applying<'_>,
        coordinator: &Coordinator<'_>,
        manifest: &Manifest,
        now: u64,
    ) -> Result<(Vec<u8>, Digest), MembershipError> {
        self.transition_with(applying, coordinator, manifest, &[], now)
    }

    /// [`Self::transition`], journaling beside the manifest the member's statements a re-pin
    /// presented (WP-4.5).
    pub fn transition_with(
        &self,
        applying: &Applying<'_>,
        coordinator: &Coordinator<'_>,
        manifest: &Manifest,
        presented: &[RingStatement],
        now: u64,
    ) -> Result<(Vec<u8>, Digest), MembershipError> {
        let writing = self.begin();
        let held = self.held(&manifest.membership_id)?;
        // A re-anchor leaps its epoch past the chain the snapshot lost (BUG-0199).
        let reanchor = manifest.restore.is_some()
            && manifest.restore.as_ref() == self.restored.as_ref()
            && self.reanchors(&held);
        let step = if reanchor { REANCHOR_EPOCHS } else { 1 };
        if !held.status.allows(manifest.status)
            || held.epoch().saturating_add(step) != manifest.epoch
        {
            return Err(MembershipError::Transition {
                from: held.status,
                to: manifest.status,
            });
        }
        // Rechecked under the lock: a hold committed since the check lets only a revocation by,
        // or the re-anchor of a restored coordinator.
        if let Some(seen) = held.held_epoch
            && manifest.status != Status::Revoked
            && !reanchor
        {
            return Err(MembershipError::Held(format!(
                "a peer named epoch {seen}, which this coordinator never issued: revoke it and \
                 enroll again"
            )));
        }
        self.check_record_issuable(manifest)?;
        self.issue(&writing, applying, coordinator, manifest, presented, now)
    }

    /// Checks an appraisal of an active membership without writing: its successor, a new epoch,
    /// with the binding renewed from what `offered` brings, or revoked when `revoke` is set.
    pub fn check_appraise(
        &self,
        coordinator: &Coordinator<'_>,
        id: &[u8; 16],
        offered: &Offered<'_>,
        revoke: bool,
        expected_revision: Option<u64>,
        now: u64,
    ) -> Result<(Manifest, Vec<OperatorApproval>), MembershipError> {
        let held = self.held(id)?;
        if held.role != Role::Coordinator || held.status != Status::Active {
            return Err(MembershipError::Transition {
                from: held.status,
                to: Status::Active,
            });
        }
        let Some((current, _, digest)) = &held.manifest else {
            return Err(MembershipError::Transition {
                from: held.status,
                to: Status::Active,
            });
        };
        let mut next =
            self.check_successor(coordinator, id, Status::Active, expected_revision, now)?;
        if revoke {
            if !offered.approvals.is_empty() || !offered.evidence.is_empty() {
                return Err(MembershipError::Invalid(
                    "a revocation takes no approval and no evidence".to_owned(),
                ));
            }
            let binding = current.assurance_binding.as_ref().ok_or_else(|| {
                MembershipError::Invalid("the membership has no assurance binding".to_owned())
            })?;
            if binding.verdict == record::Verdict::Revoked {
                return Err(MembershipError::Invalid(
                    "the assurance binding is already revoked".to_owned(),
                ));
            }
            next.assurance_binding = Some(appraisal::Appraisal::revoked(
                binding,
                offered.principal,
                now,
            ));
            return Ok((next, Vec::new()));
        }
        let outcome = offered.appraisal.appraise(&appraisal::Request {
            membership_id: id,
            member: &current.member,
            declared: current.member_assurance,
            tasks: &current.tasks,
            approvals: offered.approvals,
            evidence: offered.evidence,
            principal: offered.principal,
            nonce: &appraisal::nonce(&coordinator.identity.host_id(), id, digest),
            now,
        })?;
        if outcome.binding.is_none() {
            return Err(MembershipError::Invalid(
                "no task of the membership requires a control".to_owned(),
            ));
        }
        next.assurance_binding = outcome.binding;
        Ok((next, outcome.approvals))
    }

    /// What a `membership` session answers its member: the status, the manifests after
    /// `held_epoch` and the coordinator's statements of its pinned rings. When the member showed
    /// its Authority Plane, `shown`, it is compared and the answer shows this Host's (iteration
    /// 05, decision C7).
    pub fn answer(
        &self,
        coordinator: &Coordinator<'_>,
        id: &[u8; 16],
        peer: &[u8; 16],
        held_epoch: Option<u64>,
        shown: Option<&record::Authority>,
    ) -> Result<record::MembershipAnswer, MembershipError> {
        let _ = coordinator;
        // A membership another instance made a moment ago is read at once (WP-28.6).
        let known = self.read().memberships.contains_key(id);
        if !known {
            self.catch_up_missing(id);
        }
        // One reading of the state: the status, the manifests and their statements agree.
        let state = self.read();
        let held = state.memberships.get(id).ok_or_else(|| {
            MembershipError::Unknown("no membership of that id names this member".to_owned())
        })?;
        if held.role != Role::Coordinator || held.request.member.host_id != *peer {
            return Err(MembershipError::Unknown(
                "no membership of that id names this member".to_owned(),
            ));
        }
        let from = held_epoch.unwrap_or(0);
        // By the epoch each manifest names, not its position: a re-anchor leaps the epochs
        // (BUG-0199).
        let manifests: Vec<Vec<u8>> = state
            .history
            .get(id)
            .into_iter()
            .flatten()
            .filter(|envelope| {
                Sign1::decode(envelope)
                    .ok()
                    .and_then(|sign1| Manifest::decode(sign1.payload_unverified()).ok())
                    .is_none_or(|manifest| manifest.epoch > from)
            })
            .cloned()
            .collect();
        // The statements each manifest answered was signed against, once each.
        let mut statements: Vec<RingStatement> = Vec::new();
        let newer = (from < held.epoch())
            .then(|| {
                state
                    .statements
                    .range((*id, from.saturating_add(1))..=(*id, held.epoch()))
            })
            .into_iter()
            .flatten();
        for (_, held_statements) in newer {
            for statement in held_statements {
                if !statements
                    .iter()
                    .any(|held| held.ring == statement.ring && held.epoch == statement.epoch)
                {
                    statements.push(statement.clone());
                }
            }
        }
        let status = held.status;
        drop(state);
        let authority = shown.and_then(|theirs| {
            self.note_authority(id, Some(theirs));
            self.authority()
        });
        Ok(record::MembershipAnswer {
            status,
            manifests,
            ring_statements: statements,
            authority,
        })
    }

    // ---- the member ----

    /// Records a joined membership on the member side: `pending`, with the coordinator's pin and
    /// address.
    pub fn join(
        &self,
        applying: &Applying<'_>,
        pending: &Pending,
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        self.unfenced()?;
        // Under the writing lock, after every entry another instance added: of two joins racing
        // on one Host, the second finds the first (iteration 05, decision C4).
        self.catch_up();
        let state = self.read();
        if state.memberships.contains_key(&pending.membership_id) {
            return Err(MembershipError::Invalid(
                "a membership of that id is held already".to_owned(),
            ));
        }
        if let Some(conflict) = self.conflict(
            &state,
            &pending.coordinator.host_id,
            &pending.tasks,
            &std::collections::BTreeSet::new(),
        ) {
            return Err(MembershipError::MembershipConflict(conflict));
        }
        drop(state);
        self.commit(
            &writing,
            applying,
            Kind::Joined,
            pending.membership_id,
            None,
            now,
            Some(pending.encode()?),
        )?;
        Ok(())
    }

    /// Why this Host, as a member, cannot join `coordinator` for `tasks`, if it cannot: the
    /// `control` rule of iteration 05 (decision C3) against the memberships held now.
    pub fn control_conflict(&self, coordinator: &[u8; 16], tasks: &[Task]) -> Option<String> {
        self.control_conflict_ending(coordinator, tasks, &std::collections::BTreeSet::new())
    }

    /// [`Self::control_conflict`] once the memberships `ending` have ended: what a replace checks
    /// before it ends them (iteration 05, decision C10).
    pub fn control_conflict_ending(
        &self,
        coordinator: &[u8; 16],
        tasks: &[Task],
        ending: &std::collections::BTreeSet<[u8; 16]>,
    ) -> Option<String> {
        self.catch_up();
        self.conflict(&self.read(), coordinator, tasks, ending)
    }

    fn conflict(
        &self,
        state: &State,
        coordinator: &[u8; 16],
        tasks: &[Task],
        ending: &std::collections::BTreeSet<[u8; 16]>,
    ) -> Option<String> {
        #[cfg(test)]
        if self
            .before_the_rule
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        control_conflict(state, coordinator, tasks, ending)
    }

    /// Tests only: this store joins from now on as a build before iteration 05 did, without
    /// the `control` rule.
    #[cfg(test)]
    pub(crate) fn join_as_before_the_rule(&self) {
        self.before_the_rule
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Checks the manifests a coordinator answered against the one held: each verified in order,
    /// each the exact successor of the one before. Answers the ones to record.
    pub fn check_sync(
        &self,
        id: &[u8; 16],
        coordinator: &identity::Verified,
        answer: &record::MembershipAnswer,
        now: u64,
    ) -> Result<Vec<(Manifest, Vec<u8>, Digest)>, MembershipError> {
        let held = self.held(id)?;
        if held.role != Role::Member
            || held.request.coordinator.host_id != coordinator.host_id
            || held.request.coordinator.fingerprint != coordinator.first_fingerprint()
        {
            return Err(MembershipError::Unknown(
                "no membership of that id names this coordinator".to_owned(),
            ));
        }
        let mut current = held
            .manifest
            .as_ref()
            .map(|(manifest, _, digest)| (manifest.epoch, digest.clone()));
        let mut status = held.status;
        let mut accepted = Vec::new();
        for envelope in &answer.manifests {
            let (manifest, digest) =
                verify_manifest(envelope, coordinator, &answer.ring_statements)?;
            // The manifest pins the two Hosts the member enrolled as, byte for byte.
            if manifest.membership_id != *id
                || manifest.member != held.request.member
                || manifest.coordinator.host_id != held.request.coordinator.host_id
                || manifest.coordinator.fingerprint != held.request.coordinator.fingerprint
            {
                return Err(MembershipError::Unverified(
                    "the manifest is of another membership, member or coordinator".to_owned(),
                ));
            }
            match succession(
                current.as_ref().map(|(epoch, digest)| (*epoch, digest)),
                &manifest,
                &digest,
            )? {
                Succession::Retry => continue,
                Succession::Successor => {
                    // Only the transitions of the table, never back from an end.
                    if !status.allows(manifest.status) || manifest.status == Status::Orphaned {
                        return Err(MembershipError::Transition {
                            from: status,
                            to: manifest.status,
                        });
                    }
                    // A coordinator narrows what the member asked for, never widens it.
                    let asked = &manifest.tasks;
                    check_tasks(
                        &manifest.selector,
                        asked,
                        Some((&held.request.selector, &held.request.tasks)),
                    )
                    .map_err(|error| match error {
                        MembershipError::Widened(detail) => MembershipError::Widened(detail),
                        other => MembershipError::Unverified(other.to_string()),
                    })?;
                    if manifest.not_after <= now {
                        return Err(MembershipError::Unverified(
                            "the manifest is past its `not_after`".to_owned(),
                        ));
                    }
                    status = manifest.status;
                    current = Some((manifest.epoch, digest.clone()));
                    accepted.push((manifest, envelope.clone(), digest));
                }
            }
        }
        Ok(accepted)
    }

    /// Records a manifest accepted by [`Self::check_sync`].
    pub fn accept(
        &self,
        applying: &Applying<'_>,
        manifest: &Manifest,
        envelope: &[u8],
        digest: &Digest,
        now: u64,
    ) -> Result<(), MembershipError> {
        self.accept_with(applying, manifest, envelope, digest, &[], now)
    }

    /// [`Self::accept`], journaling with the manifest the coordinator's statements of the rings
    /// it pins, among `statements`: what a lease is later verified with (WP-4.3).
    pub fn accept_with(
        &self,
        applying: &Applying<'_>,
        manifest: &Manifest,
        envelope: &[u8],
        digest: &Digest,
        statements: &[RingStatement],
        now: u64,
    ) -> Result<(), MembershipError> {
        let pinned: Vec<RingStatement> = statements
            .iter()
            .filter(|statement| {
                manifest.ring_pins.iter().any(|pin| {
                    pin.owner == Role::Coordinator
                        && pin.ring == statement.ring
                        && pin.epoch == statement.epoch
                        && pin.binding == statement.binding
                })
            })
            .cloned()
            .collect();
        let writing = self.begin();
        let held = self.held(&manifest.membership_id)?;
        let at = held
            .manifest
            .as_ref()
            .map(|(manifest, _, digest)| (manifest.epoch, digest));
        if succession(at, manifest, digest)? == Succession::Retry {
            return Ok(());
        }
        // Rechecked under the lock: an orphaning or another sync may have moved it since.
        if held.role != Role::Member || !held.status.allows(manifest.status) {
            return Err(MembershipError::Transition {
                from: held.status,
                to: manifest.status,
            });
        }
        self.commit_with(
            &writing,
            applying,
            Kind::Manifest,
            manifest.membership_id,
            Some(manifest.epoch),
            now,
            Some(envelope.to_vec()),
            pinned,
        )?;
        Ok(())
    }

    /// Marks a membership `orphaned` on an identity reset.
    pub fn orphan(
        &self,
        applying: &Applying<'_>,
        id: &[u8; 16],
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        let held = self.held(id)?;
        // Only the resetting Host's memberships as a member are orphaned.
        if held.role != Role::Member || held.status.is_terminal() {
            return Err(MembershipError::Transition {
                from: held.status,
                to: Status::Orphaned,
            });
        }
        self.commit(&writing, applying, Kind::Orphaned, *id, None, now, None)?;
        Ok(())
    }

    /// Holds a membership this Host coordinates for review: a peer named `seen`, an epoch past
    /// any it issued (WP-4.3).
    pub fn hold(
        &self,
        applying: &Applying<'_>,
        id: &[u8; 16],
        seen: u64,
        now: u64,
    ) -> Result<(), MembershipError> {
        let writing = self.begin();
        let held = self.held(id)?;
        // Only a membership with a manifest, active or suspended: a pending one has no epoch.
        if held.role != Role::Coordinator
            || held.manifest.is_none()
            || !matches!(held.status, Status::Active | Status::Suspended)
            || seen <= held.epoch()
        {
            return Err(MembershipError::Invalid(
                "only a membership this Host coordinates, active or suspended, is held, for an \
                 epoch it never issued"
                    .to_owned(),
            ));
        }
        self.commit(&writing, applying, Kind::Held, *id, Some(seen), now, None)?;
        Ok(())
    }
}

/// The enrolling member's presentation, checked to be the identity its session verified.
fn presented(enrolling: &Enrolling<'_>) -> Result<Vec<u8>, MembershipError> {
    let refused = || {
        MembershipError::Enrollment(
            "the presentation is not the identity the session proved".into(),
        )
    };
    let presentation = crate::session::record::Presentation::decode(enrolling.presentation)
        .map_err(|_| refused())?;
    let verified = identity::verify_published(
        &presentation.document,
        &presentation.successions,
        &presentation.first_public_key,
    )
    .map_err(|_| refused())?;
    if verified.host_id != enrolling.peer.host_id
        || verified.epoch != enrolling.peer.epoch
        || verified.first_fingerprint() != enrolling.peer.first_fingerprint()
    {
        return Err(refused());
    }
    Ok(enrolling.presentation.to_vec())
}

/// Applies one journal entry to the state, refusing one the history does not allow.
fn apply(state: &mut State, entry: &Entry, bytes: &[u8]) -> Result<(), MembershipError> {
    let corrupt =
        |detail: String| MembershipError::Storage(format!("journal entry {}: {detail}", entry.seq));
    if entry.seq != state.seq + 1 {
        return Err(corrupt(format!(
            "follows {}: the journal has a gap",
            state.seq
        )));
    }
    if entry.previous != chain(state.last.as_deref()) {
        return Err(corrupt("does not chain to the entry before".to_owned()));
    }
    let detail = || {
        entry
            .detail
            .as_deref()
            .ok_or_else(|| corrupt("carries no detail".to_owned()))
    };
    let mut revision = 0;
    match entry.kind {
        Kind::Invited => {
            let invitation = Invitation::decode(detail()?)?;
            if invitation.invite_id != entry.subject || state.invites.contains_key(&entry.subject) {
                return Err(corrupt("an invitation issued twice".to_owned()));
            }
            state
                .invites
                .insert(entry.subject, (invitation, InviteState::Issued));
        }
        Kind::InviteRevoked => match state.invites.get_mut(&entry.subject) {
            Some((_, invite_state @ InviteState::Issued)) => *invite_state = InviteState::Revoked,
            _ => return Err(corrupt("revokes no issued invitation".to_owned())),
        },
        Kind::Enrolled => {
            let pending = Pending::decode(detail()?)?;
            match state.invites.get_mut(&pending.invite_id) {
                Some((_, invite_state @ InviteState::Issued)) => {
                    *invite_state = InviteState::Consumed
                }
                _ => return Err(corrupt("consumes no issued invitation".to_owned())),
            }
            if pending.membership_id != entry.subject
                || state.memberships.contains_key(&entry.subject)
            {
                return Err(corrupt("a membership enrolled twice".to_owned()));
            }
            revision = 1;
            state.memberships.insert(
                entry.subject,
                Held {
                    role: Role::Coordinator,
                    status: Status::Pending,
                    request: pending,
                    manifest: None,
                    revision,
                    updated_at: entry.at,
                    held_epoch: None,
                },
            );
        }
        Kind::Joined => {
            let pending = Pending::decode(detail()?)?;
            if pending.membership_id != entry.subject
                || state.memberships.contains_key(&entry.subject)
            {
                return Err(corrupt("a membership joined twice".to_owned()));
            }
            revision = 1;
            state.memberships.insert(
                entry.subject,
                Held {
                    role: Role::Member,
                    status: Status::Pending,
                    request: pending,
                    manifest: None,
                    revision,
                    updated_at: entry.at,
                    held_epoch: None,
                },
            );
        }
        Kind::Manifest => {
            let envelope = detail()?;
            let sign1 = Sign1::decode(envelope).map_err(|error| corrupt(error.to_string()))?;
            let manifest = Manifest::decode(sign1.payload_unverified())?;
            let digest = manifest_digest(envelope);
            let held = state
                .memberships
                .get_mut(&entry.subject)
                .ok_or_else(|| corrupt("a manifest of no membership".to_owned()))?;
            let at = held
                .manifest
                .as_ref()
                .map(|(manifest, _, digest)| (manifest.epoch, digest));
            if manifest.membership_id != entry.subject
                || Some(manifest.epoch) != entry.epoch
                || succession(at, &manifest, &digest).map_err(|error| corrupt(error.to_string()))?
                    != Succession::Successor
            {
                return Err(corrupt(
                    "a manifest that does not succeed the one held".to_owned(),
                ));
            }
            if !held.status.allows(manifest.status) {
                return Err(corrupt(
                    "a manifest whose status the one held cannot take".to_owned(),
                ));
            }
            if !entry.statements.is_empty() {
                state
                    .statements
                    .insert((entry.subject, manifest.epoch), entry.statements.clone());
            }
            state
                .manifest_seq
                .insert((entry.subject, manifest.epoch), entry.seq);
            let held = state
                .memberships
                .get_mut(&entry.subject)
                .ok_or_else(|| corrupt("a manifest of no membership".to_owned()))?;
            if manifest.status == Status::Active && held.status != Status::Active {
                state.active_since.insert(entry.subject, entry.at);
            }
            held.status = manifest.status;
            // A re-anchor past the epoch a peer named ends its hold for review (BUG-0199).
            if held.held_epoch.is_some_and(|seen| manifest.epoch > seen) {
                held.held_epoch = None;
            }
            held.manifest = Some((manifest, envelope.to_vec(), digest));
            held.revision += 1;
            held.updated_at = entry.at;
            revision = held.revision;
            state
                .history
                .entry(entry.subject)
                .or_default()
                .push(envelope.to_vec());
        }
        Kind::Held => {
            let held = state
                .memberships
                .get_mut(&entry.subject)
                .ok_or_else(|| corrupt("holds no membership".to_owned()))?;
            let Some(seen) = entry.epoch else {
                return Err(corrupt("a hold names the epoch seen".to_owned()));
            };
            if held.role != Role::Coordinator
                || held.manifest.is_none()
                || held.status.is_terminal()
                || seen <= held.epoch()
            {
                return Err(corrupt(
                    "a hold of a membership this Host does not coordinate, or of an epoch it issued"
                        .to_owned(),
                ));
            }
            held.held_epoch = Some(held.held_epoch.unwrap_or(0).max(seen));
            held.revision += 1;
            held.updated_at = entry.at;
            revision = held.revision;
        }
        Kind::Cutover | Kind::Acknowledged => {
            let held = state
                .memberships
                .get_mut(&entry.subject)
                .ok_or_else(|| corrupt("a cutover of no membership".to_owned()))?;
            let detail = entry
                .detail
                .as_deref()
                .ok_or_else(|| corrupt("a cutover entry carries its record".to_owned()))?;
            repin::apply(&mut state.cutovers, entry.subject, entry.kind, detail)
                .map_err(|error| corrupt(error.to_string()))?;
            held.revision += 1;
            held.updated_at = entry.at;
            revision = held.revision;
        }
        Kind::HostRevoked => {
            if !state.revoked_hosts.insert(entry.subject) {
                return Err(corrupt("a Host recorded revoked twice".to_owned()));
            }
            revision = 1;
        }
        Kind::Orphaned => {
            let held = state
                .memberships
                .get_mut(&entry.subject)
                .ok_or_else(|| corrupt("orphans no membership".to_owned()))?;
            if held.status.is_terminal() {
                return Err(corrupt("orphans a terminal membership".to_owned()));
            }
            held.status = Status::Orphaned;
            held.revision += 1;
            held.updated_at = entry.at;
            revision = held.revision;
        }
    }
    if let Some(operation_id) = entry.operation_id {
        state
            .operations
            .insert(operation_id, (revision, uuid_text(&entry.subject)));
    }
    state.seq = entry.seq;
    state.last = Some(bytes.to_vec());
    Ok(())
}

/// The peers the memberships pin, for the sessions (WP-4.1): a membership that is not terminal
/// pins its peer's first fingerprint.
impl crate::session::peers::PinSource for Store {
    /// An active membership pins its peer for every session; a pending or suspended one only for
    /// a `membership` session; one that ended (revoked, rejected, expired) pins its member only
    /// for a `membership` session, on which the coordinator answers the manifest that ended it:
    /// the member's receipt. An orphaned membership pins nobody.
    fn pin(&self, host_id: &[u8; 16], operation: Option<SessionOperation>) -> Option<String> {
        let pinned = self.pinned(host_id, operation);
        if pinned.is_some() {
            return pinned;
        }
        // A membership another instance made or approved a moment ago pins its peer at once:
        // asked of the store at most once a second for the same peer (WP-29.1).
        self.catch_up_missing(host_id);
        self.pinned(host_id, operation)
    }
}

impl Store {
    /// The pin of `host_id` the memberships held give for `operation`.
    fn pinned(&self, host_id: &[u8; 16], operation: Option<SessionOperation>) -> Option<String> {
        self.read().memberships.values().find_map(|held| {
            let peer = match held.role {
                Role::Coordinator => &held.request.member,
                Role::Member => &held.request.coordinator,
            };
            let reading = operation == Some(SessionOperation::Membership);
            let reachable = match held.status {
                // An active membership pins its peer for every session.
                Status::Active => true,
                // One not yet approved, or suspended, only to read its manifests.
                Status::Pending | Status::Suspended => reading,
                // One that ended lets its member read how it ended, and nothing else.
                Status::Revoked | Status::Rejected | Status::Expired => {
                    reading && held.role == Role::Coordinator
                }
                Status::Orphaned => false,
            };
            (peer.host_id == *host_id && reachable).then(|| peer.fingerprint.clone())
        })
    }
}

/// Signs `manifest` under `operations`, the coordinator's `host.operations` ring.
pub fn sign_manifest(operations: &Ring, manifest: &Manifest) -> Result<Vec<u8>, MembershipError> {
    let kid = operations
        .active_key_id()
        .map_err(|error| MembershipError::Ring(error.to_string()))?;
    let envelope = Sign1::sign_with(
        operations.suite(),
        protected::MEMBERSHIP_MANIFEST,
        kid.as_str().as_bytes(),
        manifest.encode()?,
        |bytes| {
            let signature = operations.sign(bytes).map_err(|error| error.to_string())?;
            if signature.key_id() != &kid {
                return Err("the signing key rotated mid-signature".to_owned());
            }
            Ok(signature.bytes().to_vec())
        },
    )
    .map_err(|error| MembershipError::Ring(error.to_string()))?;
    envelope
        .encode()
        .map_err(|error| MembershipError::Ring(error.to_string()))
}

/// The membership store, as recovery sees it.
pub struct Memberships<'a>(pub &'a Store);

impl Domain for Memberships<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        if let Some(observed) = self.0.observe(operation_id) {
            return Ok(Some(observed));
        }
        let Some(id) = target.and_then(id_from_text) else {
            return Ok(None);
        };
        self.0.verification_observed(&id, operation_id)
    }
}

fn id_from_text(text: &str) -> Option<[u8; 16]> {
    let digits: String = text.chars().filter(|character| *character != '-').collect();
    if text.len() != 36 || digits.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut id = [0u8; 16];
    for (at, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[at * 2..at * 2 + 2], 16).ok()?;
    }
    (uuid_text(&id) == text).then_some(id)
}

/// A ring error, as a membership refusal.
impl From<RingError> for MembershipError {
    fn from(error: RingError) -> Self {
        Self::Ring(error.to_string())
    }
}

#[cfg(test)]
pub(crate) mod tests;
