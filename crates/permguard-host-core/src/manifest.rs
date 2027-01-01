// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A membership's manifest as its coordinator signed it, and the plain records it is made of, byte
//! for byte (`contracts/cbor/membership.json`, `contracts/vectors/membership.json`).
//!
//! | Record            | Shape                                                                                         |
//! | ----------------- | --------------------------------------------------------------------------------------------- |
//! | space_ref         | {1 host_id, 2 epoch, 3 fingerprint, 4 identifier, 5 plane_id}: a membership's party, a space of a Host |
//! | limits            | {1 max_body_bytes, 2 max_concurrency, 3 max_rate_per_minute, 4 max_batch_records, 5 retention_seconds} |
//! | task              | {1 task_id, 2 type, 3 provider_role, 4 consumer_role, 5 selector, 6 resource_types, 7 required, 8 limits, 9 assurance_requirements, 10 version} (10: WP-4.4) |
//! | lease_policy      | {1 max_session_seconds, 2 offline_grace_seconds, 3 clock_skew_seconds, 4 dormant_after_seconds, 5 revoke_after_seconds} |
//! | manifest payload  | {1 membership_id, 2 coordinator, 3 member, 4 selector, 5 tasks, 6 member_assurance, 7? min_assurance, 8? assurance_binding, 10 epoch, 11 lease_policy, 12? previous_manifest_digest, 13 issued_at, 14 not_after, 15 status, 16 member_record, 17? restore} |
//! | claim             | {1 control, 2 class, 3 by, 4? record} (WP-4.2)                                                |
//! | assurance_binding | {1 member, 2 task_ids, 3 policy_revision, 4 claims, 5 result_digest, 6 appraised_by, 7 issued_at, 8 expires_at, 9 verdict} (WP-4.2) |
//! | assurance_result  | {1 member, 2 task_ids, 3 policy_revision, 4 claims}, digested (WP-4.2)                       |
//!
//! Who verifies a key bundle reads the manifests of its peers, a Host that keeps no membership and
//! a program that runs no Host included: a manifest is read here with no store, no session and no
//! list of tasks at hand.

use std::fmt;
use std::str::FromStr;

use permguard_core::assurance::{AssuranceProfile, Control, EvidenceClass};
use permguard_core::authz::Selector;
use permguard_core::domains::digest;
use permguard_core::identifier::{HostId, PermguardId, Uuid};
use permguard_objects::cbor::Value;
use permguard_objects::digest::Digest;

use crate::records::{Labelled, RecordError, encode, uint};
use crate::statement::MAX_RECORD_BYTES;

/// The most tasks one membership grants.
pub const MAX_TASKS: usize = 32;
/// The longest task id, resource type, assurance requirement or principal.
pub const MAX_NAME_BYTES: usize = 128;
/// The highest version a task contract takes (WP-4.4).
pub const MAX_CONTRACT_VERSION: u64 = 65_535;
/// The largest task limit or lease bound: a signed record carries its integers as signed 64-bit
/// CBOR, so `2^63 - 1`, as the contract's `TaskLimits` and `LeasePolicy` state (BUG-0361).
pub const MAX_BOUND: u64 = i64::MAX.unsigned_abs();
/// The most groups one member belongs to.
pub const MAX_GROUPS: usize = 16;
/// The longest name a task type takes.
pub const MAX_TASK_TYPE_BYTES: usize = 63;

/// Which side of a membership a role is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Coordinator,
    Member,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::Member => "member",
        }
    }

    /// The other side of a membership.
    pub fn other(self) -> Self {
        match self {
            Self::Coordinator => Self::Member,
            Self::Member => Self::Coordinator,
        }
    }
}

impl FromStr for Role {
    type Err = RecordError;

    fn from_str(text: &str) -> Result<Self, RecordError> {
        match text {
            "coordinator" => Ok(Self::Coordinator),
            "member" => Ok(Self::Member),
            _ => Err(RecordError(format!("`{text}` is not a membership role"))),
        }
    }
}

/// The name of a task: `policy.mirror`, or another Plane's `<plane>.<verb>`. Two or more labels
/// joined by `.`, each of lowercase letters, digits and `-` and starting with a letter, at most
/// [`MAX_TASK_TYPE_BYTES`] bytes in all.
///
/// A record is read with no list of tasks at hand, so the name alone says nothing of who serves
/// it: the contracts of the Host do . It is kept inline, so it
/// is copied as the closed list it replaces was.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaskType {
    bytes: [u8; MAX_TASK_TYPE_BYTES],
    len: u8,
}

impl TaskType {
    pub const POLICY_MIRROR: Self = Self::named("policy.mirror");
    pub const DECISIONS_SHIP: Self = Self::named("decisions.ship");
    pub const EVENTS_SHIP: Self = Self::named("events.ship");
    pub const EVENTS_IMPORT: Self = Self::named("events.import");
    pub const ZONE_SECRETS: Self = Self::named("zone.secrets");

    /// Permguard's own task types, in the order a signed record lists them.
    const ORDERED: [Self; 5] = [
        Self::POLICY_MIRROR,
        Self::DECISIONS_SHIP,
        Self::EVENTS_SHIP,
        Self::EVENTS_IMPORT,
        Self::ZONE_SECRETS,
    ];

    /// A task type named in the source, for a `const`: a text that is no task type stops the
    /// build. A text read from outside is parsed.
    #[allow(clippy::panic)]
    pub const fn named(text: &str) -> Self {
        match Self::read(text.as_bytes()) {
            Some(task) => task,
            None => panic!("not the name of a task type"),
        }
    }

    const fn read(text: &[u8]) -> Option<Self> {
        if text.len() > MAX_TASK_TYPE_BYTES {
            return None;
        }
        let mut bytes = [0; MAX_TASK_TYPE_BYTES];
        let mut labels = 1;
        let mut starts = true;
        let mut at = 0;
        while at < text.len() {
            let byte = text[at];
            let taken = match byte {
                b'a'..=b'z' => true,
                b'0'..=b'9' | b'-' | b'.' => !starts,
                _ => false,
            };
            if !taken {
                return None;
            }
            starts = byte == b'.';
            if starts {
                labels += 1;
            }
            bytes[at] = byte;
            at += 1;
        }
        if starts || labels < 2 {
            return None;
        }
        Some(Self {
            bytes,
            len: text.len() as u8,
        })
    }

    pub fn as_str(&self) -> &str {
        // The bytes are ASCII: nothing else is read.
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or_default()
    }

    /// Where the type stands in a signed record: Permguard's own first, in the order they were
    /// always listed in, then the others by name.
    fn place(&self) -> usize {
        Self::ORDERED
            .iter()
            .position(|own| own == self)
            .unwrap_or(Self::ORDERED.len())
    }
}

/// The order of a signed record's list of capabilities, which a reader refuses out of order: the
/// five types a build before the names were open knew keep the places it gave them.
impl Ord for TaskType {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.place()
            .cmp(&other.place())
            .then_with(|| self.as_str().cmp(other.as_str()))
    }
}

impl PartialOrd for TaskType {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for TaskType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TaskType({})", self.as_str())
    }
}

impl FromStr for TaskType {
    type Err = RecordError;

    fn from_str(text: &str) -> Result<Self, RecordError> {
        Self::read(text.as_bytes())
            .ok_or_else(|| RecordError(format!("`{text}` is not the name of a task type")))
    }
}

/// A membership's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    Pending,
    Active,
    Suspended,
    Revoked,
    Rejected,
    Expired,
    /// On a Host whose identity was reset while its coordinator had not acknowledged the
    /// revocation: terminal here, tracked until revoked out of band.
    Orphaned,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Orphaned => "orphaned",
        }
    }

    /// No transition leaves it.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Revoked | Self::Rejected | Self::Expired | Self::Orphaned
        )
    }

    /// Whether the membership state machine moves from `self` to `next` (the blueprint's table;
    /// `orphaned` from any status that is not terminal, on an identity reset).
    pub fn allows(self, next: Self) -> bool {
        use Status::{Active, Expired, Orphaned, Pending, Rejected, Revoked, Suspended};
        matches!(
            (self, next),
            (Pending, Active | Rejected | Expired)
                | (Active, Suspended | Expired | Revoked | Active)
                // A suspended membership is revised in place when its member is renamed or
                // regrouped (WP-10.3); an operator's suspension of it is refused before this.
                | (Suspended, Active | Expired | Revoked | Suspended)
        ) || (next == Orphaned && !self.is_terminal())
    }
}

impl FromStr for Status {
    type Err = RecordError;

    fn from_str(text: &str) -> Result<Self, RecordError> {
        [
            Self::Pending,
            Self::Active,
            Self::Suspended,
            Self::Revoked,
            Self::Rejected,
            Self::Expired,
            Self::Orphaned,
        ]
        .into_iter()
        .find(|status| status.as_str() == text)
        .ok_or_else(|| RecordError(format!("`{text}` is not a membership status")))
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A membership's party (`req1-iam-community.md` Memberships, Key registration): the space, by
/// its identifier and its plane id, and its Host, by its id, its identity epoch and the
/// fingerprint of that identity's first key. The coordinator is a Control Plane's space, the member
/// the space its registration at that Control Plane names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRef {
    pub identifier: PermguardId,
    pub host_id: HostId,
    pub plane_id: [u8; 16],
    pub epoch: u64,
    pub fingerprint: String,
}

impl SpaceRef {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (
                Value::Int(1),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(2), uint(self.epoch)?),
            (Value::Int(3), Value::Text(self.fingerprint.clone())),
            (Value::Int(4), Value::Text(self.identifier.to_string())),
            (Value::Int(5), Value::Bytes(self.plane_id.to_vec())),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a space reference")?;
        let host_id = HostId::from_bytes(map.id(1)?);
        let epoch = map.uint(2)?;
        let fingerprint = map.text(3)?;
        let identifier = PermguardId::parse(&map.text(4)?)
            .map_err(|error| RecordError(format!("a space reference's identifier: {error}")))?;
        let plane_id = map.id(5)?;
        map.finish()?;
        if !host_id.uuid().is_v7() || epoch == 0 {
            return Err(RecordError(
                "a space reference names a UUIDv7 Host and an epoch from 1".to_owned(),
            ));
        }
        Digest::parse(&fingerprint)
            .map_err(|_| RecordError("a fingerprint is `sha256:` and 64 hex digits".to_owned()))?;
        Ok(Self {
            identifier,
            host_id,
            plane_id,
            epoch,
            fingerprint,
        })
    }
}

/// A task's limits, signed with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_body_bytes: u64,
    pub max_concurrency: u64,
    pub max_rate_per_minute: u64,
    pub max_batch_records: u64,
    pub retention_seconds: u64,
}

impl Limits {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), uint(self.max_body_bytes)?),
            (Value::Int(2), uint(self.max_concurrency)?),
            (Value::Int(3), uint(self.max_rate_per_minute)?),
            (Value::Int(4), uint(self.max_batch_records)?),
            (Value::Int(5), uint(self.retention_seconds)?),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "task limits")?;
        let limits = Self {
            max_body_bytes: map.uint(1)?,
            max_concurrency: map.uint(2)?,
            max_rate_per_minute: map.uint(3)?,
            max_batch_records: map.uint(4)?,
            retention_seconds: map.uint(5)?,
        };
        map.finish()?;
        Ok(limits)
    }

    /// Whether every limit of `self` is at most `other`'s: what narrowing keeps.
    pub fn within(&self, other: &Self) -> bool {
        self.max_body_bytes <= other.max_body_bytes
            && self.max_concurrency <= other.max_concurrency
            && self.max_rate_per_minute <= other.max_rate_per_minute
            && self.max_batch_records <= other.max_batch_records
            && self.retention_seconds <= other.retention_seconds
    }
}

/// One task a membership grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub task_id: String,
    pub task_type: TaskType,
    /// The role that provides it, as the record states it; the other one consumes it. The task's
    /// contract says the same, or the task is not served.
    pub provider: Role,
    pub selector: Selector,
    pub resource_types: Vec<String>,
    pub required: bool,
    pub limits: Limits,
    pub assurance_requirements: Vec<String>,
    /// The contract version both sides speak (WP-4.4, owner decision), from 1.
    pub version: u64,
}

pub fn names_value(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::Text).collect())
}

pub fn check_name(text: &str, what: &str) -> Result<(), RecordError> {
    if text.is_empty() || text.len() > MAX_NAME_BYTES || text.chars().any(char::is_control) {
        return Err(RecordError(format!(
            "{what} is printable text of 1 to {MAX_NAME_BYTES} bytes"
        )));
    }
    Ok(())
}

impl Task {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), Value::Text(self.task_id.clone())),
            (
                Value::Int(2),
                Value::Text(self.task_type.as_str().to_owned()),
            ),
            (
                Value::Int(3),
                Value::Text(self.provider.as_str().to_owned()),
            ),
            (
                Value::Int(4),
                Value::Text(self.provider.other().as_str().to_owned()),
            ),
            (Value::Int(5), Value::Text(self.selector.to_string())),
            (Value::Int(6), names_value(&self.resource_types)),
            (Value::Int(7), Value::Bool(self.required)),
            (Value::Int(8), self.limits.value()?),
            (Value::Int(9), names_value(&self.assurance_requirements)),
            (Value::Int(10), uint(self.version)?),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a task")?;
        let task_id = map.text(1)?;
        let task_type: TaskType = map.text(2)?.parse()?;
        let provider: Role = map.text(3)?.parse()?;
        let consumer: Role = map.text(4)?.parse()?;
        let selector = Selector::parse(&map.text(5)?)
            .map_err(|error| RecordError(format!("a task's selector: {error}")))?;
        let task = Self {
            task_id,
            task_type,
            provider,
            selector,
            resource_types: map.texts(6)?,
            required: map.boolean(7)?,
            limits: Limits::read(map.value(8)?)?,
            assurance_requirements: map.texts(9)?,
            version: map.uint(10)?,
        };
        map.finish()?;
        if provider == consumer {
            return Err(RecordError(format!(
                "`{}` names the {} as its provider and as its consumer",
                task_type.as_str(),
                provider.as_str()
            )));
        }
        task.check()?;
        Ok(task)
    }

    /// The task's own rules: a well-formed id and names.
    pub fn check(&self) -> Result<(), RecordError> {
        check_name(&self.task_id, "a task id")?;
        if !self
            .task_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(RecordError(
                "a task id is lowercase letters, digits and `-`".to_owned(),
            ));
        }
        for resource_type in &self.resource_types {
            check_name(resource_type, "a resource type")?;
        }
        for requirement in &self.assurance_requirements {
            check_name(requirement, "an assurance requirement")?;
        }
        // Every limit is enforced (WP-4.4) and at least 1, as the contract's `TaskLimits` states:
        // a 0 would refuse every session, every message or every record, or keep nothing
        // (BUG-0094). None is above `MAX_BOUND`, which the signed record cannot carry: refused
        // here, before anything is journaled, not when the record is written (BUG-0361).
        for (limit, value) in [
            ("max_body_bytes", self.limits.max_body_bytes),
            ("max_concurrency", self.limits.max_concurrency),
            ("max_rate_per_minute", self.limits.max_rate_per_minute),
            ("max_batch_records", self.limits.max_batch_records),
            ("retention_seconds", self.limits.retention_seconds),
        ] {
            if value == 0 || value > MAX_BOUND {
                return Err(RecordError(format!(
                    "a task's `{limit}` is at least 1 and at most {MAX_BOUND}"
                )));
            }
        }
        check_version(self.version)
    }
}

pub fn check_version(version: u64) -> Result<(), RecordError> {
    if version == 0 || version > MAX_CONTRACT_VERSION {
        return Err(RecordError(format!(
            "a task contract's version is 1 to {MAX_CONTRACT_VERSION}"
        )));
    }
    Ok(())
}

/// Reads the tasks of a record: at most [`MAX_TASKS`], ids unique.
pub fn read_tasks(values: Vec<Value>) -> Result<Vec<Task>, RecordError> {
    if values.len() > MAX_TASKS {
        return Err(RecordError(format!("at most {MAX_TASKS} tasks")));
    }
    let tasks: Vec<Task> = values
        .into_iter()
        .map(Task::read)
        .collect::<Result<_, _>>()?;
    let mut ids: Vec<&str> = tasks.iter().map(|task| task.task_id.as_str()).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(RecordError("a task id appears twice".to_owned()));
    }
    Ok(tasks)
}

pub fn tasks_value(tasks: &[Task]) -> Result<Value, RecordError> {
    Ok(Value::Array(
        tasks.iter().map(Task::value).collect::<Result<_, _>>()?,
    ))
}

/// The lease policy a membership signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeasePolicy {
    pub max_session_seconds: u64,
    pub offline_grace_seconds: u64,
    pub clock_skew_seconds: u64,
    pub dormant_after_seconds: u64,
    pub revoke_after_seconds: u64,
}

impl LeasePolicy {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), uint(self.max_session_seconds)?),
            (Value::Int(2), uint(self.offline_grace_seconds)?),
            (Value::Int(3), uint(self.clock_skew_seconds)?),
            (Value::Int(4), uint(self.dormant_after_seconds)?),
            (Value::Int(5), uint(self.revoke_after_seconds)?),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a lease policy")?;
        let policy = Self {
            max_session_seconds: map.uint(1)?,
            offline_grace_seconds: map.uint(2)?,
            clock_skew_seconds: map.uint(3)?,
            dormant_after_seconds: map.uint(4)?,
            revoke_after_seconds: map.uint(5)?,
        };
        map.finish()?;
        policy.check()?;
        Ok(policy)
    }

    /// `revoke_after` is greater than `dormant_after`, and no bound is zero: every one is at
    /// least 1, as the contract's `LeasePolicy` states (BUG-0093). A zero grace or skew would end
    /// a lease the moment it is issued, or accept no clock but the coordinator's. None is above
    /// `MAX_BOUND`, which the signed manifest cannot carry (BUG-0361).
    pub fn check(&self) -> Result<(), RecordError> {
        for (bound, seconds) in [
            ("max_session_seconds", self.max_session_seconds),
            ("offline_grace_seconds", self.offline_grace_seconds),
            ("clock_skew_seconds", self.clock_skew_seconds),
            ("dormant_after_seconds", self.dormant_after_seconds),
            ("revoke_after_seconds", self.revoke_after_seconds),
        ] {
            if seconds == 0 || seconds > MAX_BOUND {
                return Err(RecordError(format!(
                    "a lease policy's `{bound}` is at least 1 and at most {MAX_BOUND}"
                )));
            }
        }
        if self.revoke_after_seconds <= self.dormant_after_seconds {
            return Err(RecordError(
                "a lease policy's revoke_after is greater than its dormant_after".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Whether `name` is a member or group name: 1 to 63 lowercase letters, digits, `-`, `_` or `.`.
pub fn is_member_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
}

/// A member name, checked.
pub fn member_name(text: String) -> Result<String, RecordError> {
    if is_member_name(&text) {
        Ok(text)
    } else {
        Err(RecordError(format!(
            "`{text}` is not a member or group name: 1 to 63 of a-z, 0-9, `-`, `_`, `.`"
        )))
    }
}

/// A member's groups, checked: at most [`MAX_GROUPS`] names, sorted, each once.
pub fn member_groups(groups: Vec<String>) -> Result<Vec<String>, RecordError> {
    if groups.len() > MAX_GROUPS {
        return Err(RecordError(format!(
            "a member belongs to at most {MAX_GROUPS} groups"
        )));
    }
    let groups = groups
        .into_iter()
        .map(member_name)
        .collect::<Result<Vec<_>, _>>()?;
    if !sorted_unique(&groups) {
        return Err(RecordError(
            "a member's groups are sorted, each once".to_owned(),
        ));
    }
    Ok(groups)
}

pub fn groups_value(groups: &[String]) -> Value {
    Value::Array(
        groups
            .iter()
            .map(|group| Value::Text(group.clone()))
            .collect(),
    )
}

pub fn read_groups(values: Vec<Value>) -> Result<Vec<String>, RecordError> {
    member_groups(
        values
            .into_iter()
            .map(|value| match value {
                Value::Text(text) => Ok(text),
                _ => Err(RecordError("a group is text".to_owned())),
            })
            .collect::<Result<_, _>>()?,
    )
}

/// The member a membership belongs to (iteration 02, WP-10.1): one record per member Host, which
/// every manifest of that Host carries and every access token addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRecord {
    /// A UUIDv7 the coordinator made at the Host's first approval, bound to its `host_id` for life.
    pub member_id: HostId,
    /// Unique among the coordinator's active members.
    pub name: String,
    /// Decided by the coordinator only, sorted, each once.
    pub groups: Vec<String>,
}

impl MemberRecord {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (
                Value::Int(1),
                Value::Bytes(self.member_id.as_bytes().to_vec()),
            ),
            (Value::Int(2), Value::Text(self.name.clone())),
            (Value::Int(3), groups_value(&self.groups)),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a member record")?;
        let record = Self {
            member_id: HostId::from_bytes(map.id(1)?),
            name: member_name(map.text(2)?)?,
            groups: read_groups(map.array(3)?)?,
        };
        map.finish()?;
        if !record.member_id.uuid().is_v7() {
            return Err(RecordError("a member id is a UUIDv7".to_owned()));
        }
        Ok(record)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl MemberRecord {
    /// A record for tests: `dp-test`, in no group.
    pub fn test() -> Self {
        Self {
            member_id: HostId::from_bytes([
                0x01, 0x9a, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x6d,
            ]),
            name: "dp-test".to_owned(),
            groups: Vec::new(),
        }
    }
}

pub fn read_profile(text: &str) -> Result<AssuranceProfile, RecordError> {
    text.parse()
        .map_err(|_| RecordError(format!("`{text}` is not an assurance profile")))
}

pub fn read_selector(text: &str) -> Result<Selector, RecordError> {
    Selector::parse(text).map_err(|error| RecordError(format!("a selector: {error}")))
}

pub fn check_size(bytes: &[u8], what: &str) -> Result<(), RecordError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(RecordError(format!(
            "{what} takes at most {MAX_RECORD_BYTES} bytes"
        )));
    }
    Ok(())
}

/// The restore a coordinator's re-anchoring manifest names (BUG-0199): a `dr` restore of its
/// volume, by the plan it consumed, the boot id the snapshot recorded and when it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreAnchor {
    pub plan_id: [u8; 16],
    pub previous_boot_id: [u8; 16],
    pub at: u64,
}

impl RestoreAnchor {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), Value::Bytes(self.plan_id.to_vec())),
            (Value::Int(2), Value::Bytes(self.previous_boot_id.to_vec())),
            (Value::Int(3), uint(self.at)?),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a restore anchor")?;
        let anchor = Self {
            plan_id: map.id(1)?,
            previous_boot_id: map.id(2)?,
            at: map.uint(3)?,
        };
        map.finish()?;
        Ok(anchor)
    }
}

/// What a membership manifest signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub membership_id: [u8; 16],
    pub coordinator: SpaceRef,
    pub member: SpaceRef,
    pub selector: Selector,
    pub tasks: Vec<Task>,
    pub member_assurance: AssuranceProfile,
    pub min_assurance: Option<AssuranceProfile>,
    /// The coordinator's appraisal of the controls the tasks require; `None` when none does.
    pub assurance_binding: Option<AssuranceBinding>,
    pub epoch: u64,
    pub lease_policy: LeasePolicy,
    /// The digest of the manifest this one succeeds; `None` at genesis.
    pub previous: Option<Digest>,
    pub issued_at: u64,
    pub not_after: u64,
    pub status: Status,
    /// The member this membership belongs to, as the coordinator approved it.
    pub member_record: MemberRecord,
    /// The restore this manifest re-anchors the chain after (BUG-0199): set on a restored
    /// coordinator's first revision of a membership, whose epoch then leaps past any its member
    /// may hold; absent otherwise.
    pub restore: Option<RestoreAnchor>,
}

impl Manifest {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), Value::Bytes(self.membership_id.to_vec())),
            (Value::Int(2), self.coordinator.value()?),
            (Value::Int(3), self.member.value()?),
            (Value::Int(4), Value::Text(self.selector.to_string())),
            (Value::Int(5), tasks_value(&self.tasks)?),
            (
                Value::Int(6),
                Value::Text(self.member_assurance.as_str().to_owned()),
            ),
        ];
        if let Some(min) = self.min_assurance {
            pairs.push((Value::Int(7), Value::Text(min.as_str().to_owned())));
        }
        if let Some(binding) = &self.assurance_binding {
            pairs.push((Value::Int(8), binding.value()?));
        }
        pairs.push((Value::Int(10), uint(self.epoch)?));
        pairs.push((Value::Int(11), self.lease_policy.value()?));
        if let Some(previous) = &self.previous {
            pairs.push((Value::Int(12), Value::Text(previous.to_string())));
        }
        pairs.push((Value::Int(13), uint(self.issued_at)?));
        pairs.push((Value::Int(14), uint(self.not_after)?));
        pairs.push((Value::Int(15), Value::Text(self.status.as_str().to_owned())));
        pairs.push((Value::Int(16), self.member_record.value()?));
        if let Some(restore) = &self.restore {
            pairs.push((Value::Int(17), restore.value()?));
        }
        encode(pairs)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        check_size(bytes, "a membership manifest")?;
        let mut map = Labelled::read(bytes, "a membership manifest")?;
        let manifest = Self {
            membership_id: map.id(1)?,
            coordinator: SpaceRef::read(map.value(2)?)?,
            member: SpaceRef::read(map.value(3)?)?,
            selector: read_selector(&map.text(4)?)?,
            tasks: read_tasks(map.array(5)?)?,
            member_assurance: read_profile(&map.text(6)?)?,
            min_assurance: map
                .optional_text(7)?
                .as_deref()
                .map(read_profile)
                .transpose()?,
            assurance_binding: map
                .optional_value(8)?
                .map(AssuranceBinding::read)
                .transpose()?,
            epoch: map.uint(10)?,
            lease_policy: LeasePolicy::read(map.value(11)?)?,
            previous: map.optional_digest(12)?,
            issued_at: map.uint(13)?,
            not_after: map.uint(14)?,
            status: match map.text(15)?.parse()? {
                // A manifest states where a relationship stands; pending is before any, and
                // orphaned is the resetting Host's own reading.
                Status::Pending | Status::Orphaned => {
                    return Err(RecordError(
                        "a manifest is active, suspended, revoked, rejected or expired".to_owned(),
                    ));
                }
                status => status,
            },
            member_record: MemberRecord::read(map.value(16)?)?,
            restore: map
                .optional_value(17)?
                .map(RestoreAnchor::read)
                .transpose()?,
        };
        map.finish()?;
        if !Uuid::from_bytes(manifest.membership_id).is_v7() || manifest.epoch == 0 {
            return Err(RecordError(
                "a manifest names a UUIDv7 membership and an epoch from 1".to_owned(),
            ));
        }
        if manifest.previous.is_none() != (manifest.epoch == 1) {
            return Err(RecordError(
                "the genesis manifest is epoch 1 and names no predecessor; every other names one"
                    .to_owned(),
            ));
        }
        if let Some(binding) = &manifest.assurance_binding {
            // A binding appraises this manifest's member, for exactly the tasks it grants that
            // require controls.
            let mut requiring: Vec<&str> = manifest
                .tasks
                .iter()
                .filter(|task| !task.assurance_requirements.is_empty())
                .map(|task| task.task_id.as_str())
                .collect();
            requiring.sort_unstable();
            if binding.member != manifest.member || binding.task_ids != requiring {
                return Err(RecordError(
                    "an assurance binding names the manifest's member and the tasks requiring \
                     controls"
                        .to_owned(),
                ));
            }
        }
        Ok(manifest)
    }
}

/// The digest a successor and the history cite a signed manifest by: over its envelope bytes.
pub fn manifest_digest(envelope: &[u8]) -> Digest {
    let mut input = digest::MEMBERSHIP_MANIFEST.as_bytes().to_vec();
    input.extend_from_slice(envelope);
    Digest::compute(&input)
}

/// Whether `names` is sorted and names each once.
pub fn sorted_unique<T: Ord>(names: &[T]) -> bool {
    names.windows(2).all(|pair| pair[0] < pair[1])
}

/// One control as a coordinator accepted it (WP-4.2): the class of evidence, who vouches for it,
/// and the digest of the record behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub control: Control,
    pub class: EvidenceClass,
    /// The declared profile for `declared`, the approving principal for `operator-approved`, the
    /// verifier id for `attested`.
    pub by: String,
    /// The operator approval's digest, or the evidence's; `None` for `declared`.
    pub record: Option<Digest>,
}

impl Claim {
    pub fn value(&self) -> Result<Value, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), Value::Text(self.control.name().to_owned())),
            (Value::Int(2), Value::Text(self.class.as_str().to_owned())),
            (Value::Int(3), Value::Text(self.by.clone())),
        ];
        if let Some(record) = &self.record {
            pairs.push((Value::Int(4), Value::Text(record.to_string())));
        }
        Ok(Value::Map(pairs))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a claim")?;
        let control = map.text(1)?;
        let class = map.text(2)?;
        let claim = Self {
            control: control.parse().map_err(RecordError)?,
            class: class.parse().map_err(RecordError)?,
            by: map.text(3)?,
            record: map.optional_digest(4)?,
        };
        // Spelled exactly: a record has one encoding.
        if claim.control.name() != control || claim.class.as_str() != class {
            return Err(RecordError(
                "a claim names its control and class exactly".to_owned(),
            ));
        }
        // A declaration is vouched for by the profile declared.
        if claim.class == EvidenceClass::Declared
            && read_profile(&claim.by).map(AssuranceProfile::as_str) != Ok(claim.by.as_str())
        {
            return Err(RecordError(
                "a declared claim names the profile declared".to_owned(),
            ));
        }
        map.finish()?;
        check_name(&claim.by, "a claim's appraiser")?;
        // A declaration has no record behind it; every other class has one.
        if claim.record.is_none() != (claim.class == EvidenceClass::Declared) {
            return Err(RecordError(
                "a claim names its record unless it is declared".to_owned(),
            ));
        }
        Ok(claim)
    }
}

/// Where a binding stands: accepted until it expires, or revoked by an operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    Revoked,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Revoked => "revoked",
        }
    }
}

impl FromStr for Verdict {
    type Err = RecordError;

    fn from_str(text: &str) -> Result<Self, RecordError> {
        match text {
            "accepted" => Ok(Self::Accepted),
            "revoked" => Ok(Self::Revoked),
            _ => Err(RecordError(format!("`{text}` is not a binding verdict"))),
        }
    }
}

/// A coordinator's appraisal of a member's controls, signed in the manifest (WP-4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceBinding {
    pub member: SpaceRef,
    /// The tasks requiring controls, sorted, each once.
    pub task_ids: Vec<String>,
    pub policy_revision: Digest,
    /// One per required control, sorted by the control's name.
    pub claims: Vec<Claim>,
    pub result_digest: Digest,
    pub appraised_by: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub verdict: Verdict,
}

/// The canonical bytes of an appraisal's result: the member, the tasks, the policy and the claims.
pub fn result_bytes(
    member: &SpaceRef,
    task_ids: &[String],
    policy_revision: &Digest,
    claims: &[Claim],
) -> Result<Vec<u8>, RecordError> {
    encode(vec![
        (Value::Int(1), member.value()?),
        (Value::Int(2), names_value(task_ids)),
        (Value::Int(3), Value::Text(policy_revision.to_string())),
        (
            Value::Int(4),
            Value::Array(claims.iter().map(Claim::value).collect::<Result<_, _>>()?),
        ),
    ])
}

/// The digest of an appraisal's result, which the binding names.
pub fn result_digest(
    member: &SpaceRef,
    task_ids: &[String],
    policy_revision: &Digest,
    claims: &[Claim],
) -> Result<Digest, RecordError> {
    let mut input = digest::MEMBERSHIP_ASSURANCE_RESULT.as_bytes().to_vec();
    input.extend_from_slice(&result_bytes(member, task_ids, policy_revision, claims)?);
    Ok(Digest::compute(&input))
}

impl AssuranceBinding {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), self.member.value()?),
            (Value::Int(2), names_value(&self.task_ids)),
            (Value::Int(3), Value::Text(self.policy_revision.to_string())),
            (
                Value::Int(4),
                Value::Array(
                    self.claims
                        .iter()
                        .map(Claim::value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (Value::Int(5), Value::Text(self.result_digest.to_string())),
            (Value::Int(6), Value::Text(self.appraised_by.clone())),
            (Value::Int(7), uint(self.issued_at)?),
            (Value::Int(8), uint(self.expires_at)?),
            (Value::Int(9), Value::Text(self.verdict.as_str().to_owned())),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an assurance binding")?;
        let claims = map.array(4)?;
        if claims.len() > Control::ALL.len() {
            return Err(RecordError(format!(
                "a binding carries at most {} claims",
                Control::ALL.len()
            )));
        }
        let binding = Self {
            member: SpaceRef::read(map.value(1)?)?,
            task_ids: map.texts(2)?,
            policy_revision: map.digest(3)?,
            claims: claims
                .into_iter()
                .map(Claim::read)
                .collect::<Result<_, _>>()?,
            result_digest: map.digest(5)?,
            appraised_by: map.text(6)?,
            issued_at: map.uint(7)?,
            expires_at: map.uint(8)?,
            verdict: map.text(9)?.parse()?,
        };
        map.finish()?;
        // Sorted by the control's stable name, never by this build's order of the controls.
        let controls: Vec<&str> = binding
            .claims
            .iter()
            .map(|claim| claim.control.name())
            .collect();
        if binding.task_ids.is_empty()
            || binding.task_ids.len() > MAX_TASKS
            || !sorted_unique(&binding.task_ids)
            || binding.claims.is_empty()
            || !sorted_unique(&controls)
        {
            return Err(RecordError(
                "a binding names its tasks and its claims each once, sorted".to_owned(),
            ));
        }
        check_name(&binding.appraised_by, "a binding's appraiser")?;
        if binding.expires_at < binding.issued_at {
            return Err(RecordError(
                "a binding expires no earlier than it was issued".to_owned(),
            ));
        }
        // The result digest is over what the binding says: recomputed, never trusted.
        if binding.result_digest
            != result_digest(
                &binding.member,
                &binding.task_ids,
                &binding.policy_revision,
                &binding.claims,
            )?
        {
            return Err(RecordError(
                "a binding's result digest is not the digest of its result".to_owned(),
            ));
        }
        Ok(binding)
    }

    /// The canonical bytes of the binding alone.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let Value::Map(pairs) = self.value()? else {
            unreachable!("a binding is a map");
        };
        encode(pairs)
    }

    /// The digest a task admission answers the binding by.
    pub fn digest(&self) -> Result<Digest, RecordError> {
        let mut input = digest::MEMBERSHIP_ASSURANCE_BINDING.as_bytes().to_vec();
        input.extend_from_slice(&self.encode()?);
        Ok(Digest::compute(&input))
    }

    /// Whether the binding is for `task_id`.
    pub fn covers(&self, task_id: &str) -> bool {
        self.task_ids.iter().any(|id| id == task_id)
    }

    /// The claim for `control`.
    pub fn claim(&self, control: Control) -> Option<&Claim> {
        self.claims.iter().find(|claim| claim.control == control)
    }
}

/// How far a re-anchoring manifest's epoch leaps past the one it revises: above any epoch a member
/// may have reached after the snapshot the coordinator was restored from (BUG-0199).
pub const REANCHOR_EPOCHS: u64 = 1 << 20;

/// Whether a membership at epoch `revision` was re-anchored since epoch `held` (BUG-0445): a
/// re-anchor leaps [`REANCHOR_EPOCHS`] past the epoch it revises, into a later multiple of it,
/// which no ordinary revision of one chain reaches.
pub fn reanchored_since(held: u64, revision: u64) -> bool {
    revision / REANCHOR_EPOCHS > held / REANCHOR_EPOCHS
}

#[cfg(test)]
mod tests;
