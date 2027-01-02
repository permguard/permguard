// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `restore reconcile` (`req1-iam-community.md` Restore and clone): what a space restored from a
//! snapshot replays from its trails at the Audit Plane, and whether that is proved.
//!
//! ```text
//! snapshot      the space's last security_seq S, and the last checkpoint and record of each trail it knew
//! Audit Plane   every trail of the space, in every tenant, read as signed exports, through their
//!               handovers: each verified by its seals with the Host's keys
//! reconcile     the security records S+1 … S+n, in security_seq order, no number missing
//! ```
//!
//! | Case                                                                    | [`Outcome`]                 |
//! | ----------------------------------------------------------------------- | --------------------------- |
//! | every number from S+1 to the last, each in a sealed record of a trail whose chain verifies from the snapshot's checkpoint | [`Outcome::Proved`] |
//! | the same, a trail the Audit Plane holds only the start of, or nothing: the last record both hold is the same one | [`Outcome::Proved`] |
//! | a missing number, a fork, a record that does not read, a seal no key given verifies | [`Outcome::Uncertain`] |
//! | a trail that is not shown to be the snapshot's, by its checkpoint or that record | [`Outcome::Uncertain`] |
//! | a record at a number the snapshot reached, which neither its trails nor a settlement it records holds, or nothing tells whether they do | [`Outcome::Uncertain`] |
//! | an Audit Plane, or an export of it, that does not answer, or one that holds less than the Host had acknowledged, or than it showed a settlement | [`Outcome::Uncertain`] |
//! | a number past S in a record no seal covers yet                          | [`Outcome::Uncertain`]      |
//! | a `security` trail shorter than what an Audit Plane was told of it, or refused of it as a gap ([`Shortfall`]) | [`Outcome::Uncertain`] |
//!
//! A space that is not settled ships nothing, so what is missing may stay missing for good: what is
//! not proved is always the operator's to accept as a risk, never a state without a way out.
//! [`Outcome::Uncertain`] says what accepting it gives up: the numbers proved before the first one
//! that is not are applied whole, and past it a sealed record is applied only in what it takes away
//! ([`Standing`]), whichever trail holds it.
//!
//! The Host ships its mutations in `security_seq` order, so what never left it leaves no number
//! missing: the numbers end early. Only what the Audit Plane was told shows it, and a position says
//! nothing of which record stands there: a Host restored twice from one backup wrote two of them.
//!
//! Only a sealed record is replayed: one past a trail's last seal verifies by no key, and is said,
//! never dropped. A record of another history at any number, in any trail, ends what is proved
//! before it: two histories may hold that number, and only one is the snapshot's.
//!
//! A settlement judges what the Audit Plane holds and writes none of it in the space's own trails, so it
//! records the last record it judged of each ([`judged`]): the last a seal covers, or, of a trail with
//! no seal and no `security_seq`, the last held. A snapshot taken after it carries that, and what a
//! trail holds up to there is judged once, while the same record still stands there: its digest pins
//! every one before it. Ordinary records past it that no seal covers are no doubt either: a Host
//! stopped or lost before its next seal leaves them.
//! The Audit Plane that showed it is kept with it: one that answers and no longer reaches it was
//! restored from before it, and what it held past there is lost.
//!
//! A mutation is recorded whole before it is made, and takes its number once it is: one whose
//! operation failed was not made, whatever number its record names, and the next takes it. A seal
//! covers the record of that failure, in whichever trail, or the space is uncertain there.
//!
//! One security mutation takes one number and may write its record in parts (`part`, `parts`): a
//! number is replayed only with every part. A record of a new epoch, number 1, opens it where it
//! names (`crossed_epoch`, `crossed_number`) the last number proved before it: a number missing
//! before that one is a gap, and one held between the two was given up as it opened, so it stands as
//! past what is proved each time it is read.
//!
//! This module reads and judges; the Planes decode each record with their registered types
//! ([`replay_bytes`]) and apply it, and the run records the watermark (`restore::Reconciled`).

use std::collections::{BTreeMap, BTreeSet};

use permguard_core::identifier::HostId;
use permguard_core::security::SecuritySeq;
use permguard_objects::digest::Digest;

use crate::audit::checkpoint::{Keys, envelope_digest, ordered};
use crate::audit::record::{AuditRecord, FactValue, digest_of};
use crate::audit::ship::{Shipped, Shipper};
use crate::audit::{Class, Engine, HeldTrail, trail_name};
use permguard_host_core::ids::PlaneId;

/// The fact a record of a new epoch's first number names the epoch it crossed from with.
pub const CROSSED_EPOCH: &str = "crossed_epoch";
/// The last number of that epoch the space held.
pub const CROSSED_NUMBER: &str = "crossed_number";
/// The action of a handover record (`req1-iam-community.md` Changing the Audit Plane).
pub const HANDOVER: &str = crate::audit::HANDOVER;
/// The facts a record carries for its place, not for its mutation: never handed to a decoder.
const PLACE: [&str; 5] = [
    "plane_id",
    "security_epoch",
    "security_number",
    "part",
    "parts",
];

/// One trail of the space as the snapshot knew it: its name, `<class>:<resource>`, and the digest
/// of the last checkpoint sealed on it, `None` when none was sealed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub name: String,
    pub checkpoint: Option<Digest>,
    /// The last record the Audit Plane acknowledged to the Host, as the snapshot kept it: an
    /// Audit Plane that no longer holds it was restored from before it (`audit_rollback`).
    pub acknowledged: Option<u64>,
    /// The sequence and the digest of its last record; `None` when it held none, or it did not read.
    pub last: Option<Place>,
    /// The last record a settlement the snapshot records judged of it at the Audit Plane
    /// ([`judged`]): what the trail holds up to there was applied, or named and given up, then.
    pub judged: Option<Judged>,
}

/// The place of a record in its trail: its sequence and its digest.
pub type Place = (u64, Digest);

/// The last record a settlement judged of a trail: the last one a seal covers, or, of a trail with no
/// seal and no `security_seq`, the last one held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub place: Place,
    /// The Audit Plane that showed it, by its identifier; the newest where more than one did.
    pub audit_plane: String,
}

impl Known {
    /// The sequence of the record judged already, while `records` holds the same one there.
    fn judged_in(&self, records: &BTreeMap<u64, (Digest, AuditRecord)>) -> Option<u64> {
        let (seq, judged) = &self.judged.as_ref()?.place;
        let (held, _) = records.get(seq)?;
        (held == judged).then_some(*seq)
    }
}

/// The digest of a record of a trail the snapshot knew, by its sequence ([`snapshot_record`]).
pub type RecordOf<'a> = dyn Fn(&Known, u64) -> Result<Option<Digest>, String> + 'a;

/// What the snapshot a space was restored from held of it.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    /// Its last `security_seq`.
    pub last: Option<SecuritySeq>,
    /// Its trails; `None` when the restore did not record them: nothing is proved then.
    pub known: Option<&'a [Known]>,
    pub record: &'a RecordOf<'a>,
}

impl Snapshot<'_> {
    fn trail(&self, name: &str) -> Option<&Known> {
        self.known?.iter().find(|known| known.name == name)
    }

    /// Whether the snapshot held the record `seq` of the trail `name` with this `digest`; `None`
    /// when nothing tells: it did not record what it knew, or its own trail does not read there.
    fn holds(&self, name: &str, seq: u64, digest: &Digest) -> Option<bool> {
        self.known?;
        let Some(known) = self.trail(name) else {
            return Some(false);
        };
        match &known.last {
            None => known.checkpoint.is_none().then_some(false),
            Some((end, _)) if seq > *end => Some(false),
            Some(_) => {
                let own = (self.record)(known, seq).ok().flatten()?;
                Some(own == *digest)
            }
        }
    }
}

/// What one Audit Plane holds of a trail: its records' canonical bytes and its seals' envelopes,
/// as its export answers them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The Audit Plane that answered, by its identifier.
    pub audit_plane: String,
    pub records: Vec<Vec<u8>>,
    pub seals: Vec<Vec<u8>>,
}

/// One trail of the space at the Audit Planes: the segment of each that holds part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    /// `<class>:<resource>`.
    pub name: String,
    pub segments: Vec<Segment>,
}

/// What an Audit Plane shows of a trail of the space it may hold less of than the Host wrote: the
/// Host stated more of it or another record at its end, reported it lost there, or shipped records
/// that do not continue it. It stands until the very record it names is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shortfall {
    /// `<class>:<resource>`; `None` when the Audit Plane names a trail by a digest alone.
    pub trail: Option<String>,
    /// The record the trail goes to at least; `None` when that is not known.
    pub through: Option<u64>,
    /// The digest of that record; `None` when it is not known, and nothing held covers it.
    pub record: Option<Digest>,
    /// What it is found to be: a [`Finding::TrailForked`] is records of the trail refused, for
    /// another stands where they start.
    pub finding: Finding,
    /// What the Audit Plane shows, in words.
    pub shown: String,
}

impl Shortfall {
    /// Whether it bears on the security mutations: an ordinary trail carries no `security_seq`.
    /// A trail not named may be a `security` one.
    fn of_security(&self) -> bool {
        self.trail.as_deref().is_none_or(|trail| {
            trail
                .strip_prefix(Class::Security.as_str())
                .is_some_and(|resource| resource.starts_with(':'))
        })
    }

    /// Whether what `reads` or the snapshot hold covers it: the very record it names, which chains
    /// to every one before it. What the snapshot's own trail holds, the state restored with it has.
    /// Whether a seal covers those that carry a `security_seq` is judged of every trail, shown short
    /// or not.
    fn covered(&self, reads: &BTreeMap<&str, Read>, snapshot: &Snapshot<'_>) -> bool {
        let (Some(trail), Some(through), Some(named)) = (&self.trail, self.through, &self.record)
        else {
            return false;
        };
        let read = reads.get(trail.as_str());
        let held = read.and_then(|read| read.records.get(&through));
        held.is_some_and(|(held, _)| held == named)
            || snapshot.trail(trail).is_some_and(|known| {
                (snapshot.record)(known, through).is_ok_and(|held| held.as_ref() == Some(named))
            })
    }
}

/// What the Audit Planes asked of a space answered.
#[derive(Clone, Copy, Default)]
pub struct Answers<'a> {
    /// Those that answered which trails they hold of it, by identifier.
    pub audit_planes: &'a [String],
    /// Its trails, as they were read.
    pub exported: &'a [Exported],
    /// What they show missing, and what could not be read.
    pub shortfalls: &'a [Shortfall],
}

/// Why a space cannot be proved whole, as a stable code: the marker, the audit records and the
/// answers name it, and an approval under dual control compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// An Audit Plane that holds a part of the trails does not answer, or cannot be read.
    AuditPlaneUnavailable,
    /// The restore did not record what the snapshot knew of the space's trails.
    SnapshotUnknown,
    /// A record or a seal does not read or verify, or a record a seal covers is not held.
    TrailUnverified,
    /// Two histories of the space: two records or seals at one place, or a snapshot of a life
    /// given up since.
    TrailForked,
    /// Records of a trail missing between two that are held.
    TrailGap,
    /// A trail not shown to be the snapshot's.
    TrailNotShown,
    /// An Audit Plane holds less than it acknowledged to the Host, or than it showed a settlement.
    AuditRollback,
    /// An Audit Plane does not show that it holds all the Host wrote of a trail.
    TrailBehind,
    /// A number of the space's `security_seq`, or a part of one, is held by no record.
    NumberMissing,
    /// A number is held past the last seal of its trail.
    NumberUnsealed,
}

impl Finding {
    pub(crate) const ALL: [Self; 10] = [
        Self::AuditPlaneUnavailable,
        Self::SnapshotUnknown,
        Self::TrailUnverified,
        Self::TrailForked,
        Self::TrailGap,
        Self::TrailNotShown,
        Self::AuditRollback,
        Self::TrailBehind,
        Self::NumberMissing,
        Self::NumberUnsealed,
    ];

    /// The code, as the marker, the records and the answers spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuditPlaneUnavailable => "audit_plane_unavailable",
            Self::SnapshotUnknown => "snapshot_unknown",
            Self::TrailUnverified => "trail_unverified",
            Self::TrailForked => "trail_forked",
            Self::TrailGap => "trail_gap",
            Self::TrailNotShown => "trail_not_shown",
            Self::AuditRollback => "audit_rollback",
            Self::TrailBehind => "trail_behind",
            Self::NumberMissing => "number_missing",
            Self::NumberUnsealed => "number_unsealed",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|finding| finding.as_str() == text)
    }
}

/// The most bytes of a finding's words.
pub const MAX_WORDS: usize = 2048;

/// What reconcile found of a space it could not prove whole: the code, and in words. It is kept
/// beside an operator's reason to accept it, never in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub finding: Finding,
    /// At most [`MAX_WORDS`] bytes: what an Audit Plane answers has no bound of its own.
    pub why: String,
}

impl Found {
    pub fn new(finding: Finding, why: impl Into<String>) -> Self {
        let mut why = why.into();
        // No record carries such a text, and none may keep a space from being settled.
        if crate::audit::looks_secret(&why) {
            why = "withheld: its words look like a secret".to_owned();
        }
        if why.len() > MAX_WORDS {
            let mut end = MAX_WORDS - '…'.len_utf8();
            while !why.is_char_boundary(end) {
                end -= 1;
            }
            why.truncate(end);
            why.push('…');
        }
        Self { finding, why }
    }
}

/// The most bytes of what [`in_ranges`] writes.
pub const MAX_NOT_APPLIED: usize = 48 * 1024;

/// `numbers`, in order, as a record names them: `0.9, 0.11-0.14`, a range the numbers that follow
/// each other in one epoch. Past [`MAX_NOT_APPLIED`] bytes the rest is one range, with how many of
/// its numbers are meant.
pub fn in_ranges(numbers: &[SecuritySeq]) -> String {
    let mut ranges: Vec<(SecuritySeq, SecuritySeq)> = Vec::new();
    for number in numbers {
        match ranges.last_mut() {
            Some((_, last)) if last.next() == Some(*number) => *last = *number,
            _ => ranges.push((*number, *number)),
        }
    }
    let mut text = String::new();
    for (index, (first, last)) in ranges.iter().enumerate() {
        let range = match first == last {
            true => first.to_string(),
            false => format!("{first}-{last}"),
        };
        // Room for the range that closes it: two numbers and a count.
        if text.len() + range.len() + 256 > MAX_NOT_APPLIED {
            let rest = numbers.iter().filter(|number| *number >= first).count();
            let end = numbers.last().unwrap_or(last);
            text.push_str(&format!(", {rest} of {first}-{end}"));
            return text;
        }
        if index > 0 {
            text.push_str(", ");
        }
        text.push_str(&range);
    }
    text
}

/// What may be done with a mutation held past the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    /// Proved: applied whole.
    Proved,
    /// Sealed by the Host, past the first number not proved or given up when an epoch opened:
    /// applied only in what it takes away.
    Past,
    /// Held past its trail's last seal, where no key verifies it: never applied.
    Unsealed,
    /// Held at a number the snapshot reached, where nothing tells whether it is the snapshot's own:
    /// never applied.
    Reached,
}

/// What reconcile proves of a space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every number past the snapshot's, in order: each mutation's records, its parts in order,
    /// and the watermark, the last number, or the snapshot's when nothing followed it.
    Proved {
        mutations: Vec<Numbered>,
        watermark: Option<SecuritySeq>,
    },
    /// Completeness cannot be proved: a missing number, a fork, a trail that is not shown to be the
    /// snapshot's, an Audit Plane that cannot answer, holds less than it acknowledged or was told of,
    /// or holds a mutation no seal covers. Serves only on the operator's confirmation, as
    /// `risk_accepted`.
    Uncertain {
        found: Found,
        /// The last number proved, the snapshot's when none follows it.
        proved: Option<SecuritySeq>,
        /// The mutations proved, in order, then every other one held, in order.
        mutations: Vec<Numbered>,
    },
}

/// One security mutation, with the records that carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numbered {
    pub seq: SecuritySeq,
    pub standing: Standing,
    pub records: Vec<AuditRecord>,
}

/// What the Host's audit `engine` holds of the trails of `space`, on a volume and on the shared
/// backend, each as its Audit Plane names it, with what `shipped` holds acknowledged of it.
/// `restore run` reads it into its marker: a Host started since writes and seals past what was
/// restored. A trail whose name does not read refuses it.
pub fn known_trails(
    engine: &Engine,
    space: PlaneId,
    shipped: &Shipped,
) -> Result<Vec<Known>, String> {
    let trails = engine.shipped_trails().map_err(|error| error.to_string())?;
    let mut unread = trails.unreadable.iter();
    if let Some((_, unread)) = unread.find(|(_, unread)| in_space(unread.plane_id) == space) {
        return Err(format!("the trail `{}`: {}", unread.trail, unread.reason));
    }
    let shipper = match space {
        PlaneId::HOST => Shipper::Host,
        space => Shipper::Space(*space.as_bytes()),
    };
    let mut known = Vec::new();
    for held in trails.held.iter().filter(|held| of(engine, held) == space) {
        let (apart, class, resource) = held;
        let name = trail_name(*class, resource);
        let Some(store) = engine.trail_view_in(*apart, *class, resource)? else {
            continue;
        };
        let failed = |error: permguard_host_core::storage::StorageError| {
            format!("the trail `{name}`: {error}")
        };
        let newest = ordered(store.checkpoint_names().map_err(failed)?).pop();
        let checkpoint = match newest {
            Some(newest) => store.checkpoint(&newest).map_err(failed)?,
            None => None,
        };
        // A day that does not read leaves the last record unknown: only the checkpoint proves then.
        let state = engine.trail_state(held).ok().flatten();
        known.push(Known {
            checkpoint: checkpoint.map(|envelope| envelope_digest(&envelope)),
            acknowledged: shipped.of(shipper, &name).and_then(|acked| acked.through),
            last: state.and_then(|state| Some((state.next_seq.checked_sub(1)?, state.previous))),
            judged: None,
            name,
        });
    }
    known.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(known)
}

/// The digest of the record `seq` of the trail `known` of `space`, as the snapshot held it: read
/// from what was restored to `engine`, up to the snapshot's last record and never past it. `None`
/// when the snapshot held no such record.
pub fn snapshot_record(
    engine: &Engine,
    space: PlaneId,
    known: &Known,
    seq: u64,
) -> Result<Option<Digest>, String> {
    let Some(last) = &known.last else {
        return Ok(None);
    };
    let trails = engine.shipped_trails().map_err(|error| error.to_string())?;
    let mut held = trails.held.iter();
    match held.find(|held| of(engine, held) == space && trail_name(held.1, &held.2) == known.name) {
        Some(held) => engine.digest_up_to(held, seq, last),
        None => Ok(None),
    }
}

/// The last epoch the trails of `space` in `engine` open past the snapshot: a settlement a crash
/// stopped before the marker recorded it wrote its record, and the next one opens another. `known`
/// is where each trail ended in the snapshot; `None` when it was not recorded, and all of it is read.
///
/// Only the trails an opening is written in are read: another of the space's that does not read
/// says nothing of it. One of them that does not read, or that the snapshot held and is gone, is
/// refused.
pub fn last_opened(
    engine: &Engine,
    space: PlaneId,
    known: Option<&[Known]>,
) -> Result<Option<SecuritySeq>, String> {
    // The space's own root; `host` is the Host's own, and where an earlier version wrote the
    // openings of a space kept apart, among that space's trails.
    let mut roots = vec![crate::audit::HOST.to_owned()];
    if space != PlaneId::HOST {
        roots.extend(engine.root_of(space.as_bytes()));
    }
    let trails = engine.shipped_trails().map_err(|error| error.to_string())?;
    let mut opened = None;
    for root in roots {
        let name = trail_name(Class::Security, &root);
        // One that does not say what it is of is named by the digest it is kept under.
        let unnamed = trail_name(
            Class::Security,
            &crate::audit::trail::resource_digest(&root),
        );
        let mut unread = trails.unreadable.iter().map(|(_, unread)| unread);
        if let Some(unread) =
            unread.find(|unread| in_space(unread.plane_id) == space && unread.trail == unnamed)
        {
            return Err(format!("the trail `{name}`: {}", unread.reason));
        }
        let ended = known
            .and_then(|known| known.iter().find(|known| known.name == name))
            .and_then(|known| known.last.as_ref());
        let held = trails
            .held
            .iter()
            .find(|held| held.1 == Class::Security && held.2 == root && of(engine, held) == space);
        let Some(held) = held else {
            if ended.is_some() {
                return Err(format!(
                    "the trail `{name}`: the snapshot held it, and it is gone"
                ));
            }
            continue;
        };
        let from = ended.map_or(0, |(last, _)| last + 1);
        let records = engine
            .records_from(held, from)
            .map_err(|unread| format!("the trail `{name}`: {unread}"))?;
        for record in records {
            if super::opens_epoch(&record.action) {
                opened = opened.max(numbered_in(&record, space));
            }
        }
    }
    Ok(opened)
}

/// The space the Audit Plane keeps the trail `held` under.
fn of(engine: &Engine, (apart, _, resource): &HeldTrail) -> PlaneId {
    in_space(apart.or_else(|| engine.space_of(resource)))
}

fn in_space(space: Option<[u8; 16]>) -> PlaneId {
    space.map_or(PlaneId::HOST, PlaneId::from_bytes)
}

/// The bytes a registered type's decoder reads of `record`: its facts as one JSON object, each
/// fact as it was recorded (text, number or boolean), but those that place it (`plane_id`,
/// `security_epoch`, `security_number`, `part`, `parts`). The record carries the whole mutation,
/// so its facts are what it replays.
pub fn replay_bytes(record: &AuditRecord) -> Vec<u8> {
    let mut facts = serde_json::Map::new();
    for (name, value) in &record.facts {
        if PLACE.contains(&name.as_str()) {
            continue;
        }
        let value = match value {
            FactValue::Text(text) => serde_json::Value::String(text.clone()),
            FactValue::Uint(number) => serde_json::Value::from(*number),
            FactValue::Bool(flag) => serde_json::Value::Bool(*flag),
        };
        facts.insert(name.clone(), value);
    }
    serde_json::Value::Object(facts).to_string().into_bytes()
}

/// The place a record of a numbered security mutation carries.
pub fn security_seq_of(record: &AuditRecord) -> Option<SecuritySeq> {
    match (
        record.facts.get("security_epoch"),
        record.facts.get("security_number"),
    ) {
        (Some(FactValue::Uint(epoch)), Some(FactValue::Uint(number))) => {
            SecuritySeq::new(*epoch, *number)
        }
        _ => None,
    }
}

fn uint_fact(record: &AuditRecord, name: &str) -> Option<u64> {
    match record.facts.get(name) {
        Some(FactValue::Uint(value)) => Some(*value),
        _ => None,
    }
}

/// One trail, read whole from its segments.
struct Read {
    /// Every record held, by its sequence: its digest and itself.
    records: BTreeMap<u64, (Digest, AuditRecord)>,
    /// The envelope digest of every seal that verified, with the last sequence it covers.
    seals: BTreeMap<Digest, u64>,
    /// The last sequence a seal covers.
    sealed_through: Option<u64>,
}

impl Read {
    /// The last record a settlement judges of it: the last one a seal covers. Where no seal covers
    /// any, the last one held, unless one of them carries a `security_seq`: nothing signs that one,
    /// and it stays in doubt.
    fn judged_through(&self) -> Option<u64> {
        let last = || self.records.last_key_value().map(|(last, _)| *last);
        self.sealed_through
            .or_else(|| last().filter(|_| self.unnumbered_from(0)))
    }

    /// Whether nothing past the record `seq` is to judge: no seal covers more, and no record past it
    /// carries a `security_seq`.
    fn leaves_nothing_past(&self, seq: u64) -> bool {
        self.sealed_through.is_none_or(|sealed| sealed <= seq) && self.unnumbered_from(seq + 1)
    }

    /// Whether no record from `seq` on carries a `security_seq`, of whatever space.
    fn unnumbered_from(&self, seq: u64) -> bool {
        let mut records = self.records.range(seq..);
        records.all(|(_, (_, record))| security_seq_of(record).is_none())
    }
}

/// Whether the Audit Plane that showed a settlement the last record it judged of the trail `known`
/// was restored from before it: it answers, and `read`, all that is held of the trail, does not reach
/// that record. An Audit Plane removes no trail (Audit Plane, A deleted tenant), so nothing else takes
/// it away. One that does not answer, whole or of this trail, is said by what could not be read.
fn rolled_back(known: &Known, read: Option<&Read>, answers: &Answers<'_>) -> Option<Found> {
    let Judged {
        place: (seq, _),
        audit_plane,
    } = known.judged.as_ref()?;
    let name = known.name.as_str();
    let end = read.and_then(|read| read.records.last_key_value());
    let mut shortfalls = answers.shortfalls.iter();
    if end.is_some_and(|(end, _)| end >= seq)
        || !answers.audit_planes.contains(audit_plane)
        || shortfalls.any(|shown| {
            shown.finding == Finding::AuditPlaneUnavailable && shown.trail.as_deref() == Some(name)
        })
    {
        return None;
    }
    Some(Found::new(
        Finding::AuditRollback,
        format!(
            "audit_rollback: the Audit Plane {audit_plane} no longer holds the record {seq} of \
             `{name}`, which it showed an earlier `restore reconcile`"
        ),
    ))
}

/// Whether what `read` holds of the trail `known` is of the same life as the snapshot's, so what it
/// holds past the snapshot, if anything, is all that is to replay of it; or why that is not shown.
/// The snapshot's checkpoint shows it, and so does the last record both hold, whichever goes
/// further: a Host stopped, or lost, before its last pass leaves its Audit Plane the start alone.
/// One judged whole at a settlement leaves nothing to replay, whatever the restored Host wrote since
/// in the place of it: nothing past what was judged is sealed or carries a `security_seq`, and a Host
/// lost or stopped before its next seal leaves ordinary records there.
fn continues(known: &Known, read: Option<&Read>, snapshot: &Snapshot<'_>) -> Result<(), Found> {
    let name = &known.name;
    let end = read.and_then(|read| read.records.last_key_value());
    if let Some(acknowledged) = known.acknowledged
        && end.is_none_or(|(last, _)| *last < acknowledged)
    {
        return Err(Found::new(
            Finding::AuditRollback,
            format!(
                "audit_rollback: the Audit Plane no longer holds the record {acknowledged} of \
                 `{name}`, which it acknowledged to the Host"
            ),
        ));
    }
    let (Some(read), Some((end, _))) = (read, end) else {
        return Ok(());
    };
    if known
        .judged_in(&read.records)
        .is_some_and(|judged| read.leaves_nothing_past(judged))
    {
        return Ok(());
    }
    let unsealed = match &known.checkpoint {
        Some(checkpoint) if read.seals.contains_key(checkpoint) => return Ok(()),
        Some(checkpoint) => {
            format!("does not hold the checkpoint the snapshot sealed last ({checkpoint})")
        }
        None if known.last.is_none() => return Ok(()),
        None => "had no checkpoint in the snapshot".to_owned(),
    };
    let unproved = |why: String| {
        Found::new(
            Finding::TrailNotShown,
            format!("the trail `{name}` {unsealed}, and {why}"),
        )
    };
    let Some((last, _)) = &known.last else {
        return Err(unproved(
            "the snapshot's last record is not known".to_owned(),
        ));
    };
    let shared = *last.min(end);
    let of_snapshot = (snapshot.record)(known, shared)
        .map_err(|error| unproved(format!("the snapshot's own does not read: {error}")))?;
    let held = read.records.get(&shared).map(|(digest, _)| digest);
    if held.is_some() && of_snapshot.as_ref() == held {
        return Ok(());
    }
    Err(unproved(format!(
        "its record {shared} is not shown to be the snapshot's"
    )))
}

/// The space whose counter numbered `record`: its `plane_id` fact, else the trail's own. One that
/// names neither counts for the space asked.
fn numbered_in(record: &AuditRecord, space: PlaneId) -> Option<SecuritySeq> {
    let by = match record.facts.get("plane_id") {
        Some(FactValue::Text(text)) => Some(text.clone()),
        _ => record
            .plane_id
            .map(|id| PlaneId::from_bytes(id).to_string()),
    };
    match by {
        Some(by) if by != space.to_string() => None,
        _ => security_seq_of(record),
    }
}

/// The epochs opened by an operator's acceptance: each opening number, and the place its first
/// record goes on from. What is held between the two was given up as it opened.
#[derive(Default)]
struct Opened(Vec<(SecuritySeq, (u64, u64))>);

impl Opened {
    /// The openings `security` holds, from the last back: one given up itself opens nothing.
    fn of(security: &BTreeMap<SecuritySeq, Vec<AuditRecord>>) -> Self {
        let mut opened = Self::default();
        for (number, records) in security.iter().rev() {
            if let Some(from) = crossed(*number, records)
                && opened.gave_up(*number).is_none()
            {
                opened.0.push((*number, from));
            }
        }
        opened
    }

    /// The opening `number` was given up at.
    fn gave_up(&self, number: SecuritySeq) -> Option<SecuritySeq> {
        let place = (number.epoch(), number.number());
        let mut opened = self.0.iter();
        opened
            .find(|(opened, from)| *from < place && number < *opened)
            .map(|(opened, _)| *opened)
    }
}

/// The epoch and the number the first record of a new epoch, `number`, names as the last ones
/// before it.
fn crossed(number: SecuritySeq, records: &[AuditRecord]) -> Option<(u64, u64)> {
    let first = records.first().filter(|_| number.number() == 1)?;
    let from = (
        uint_fact(first, CROSSED_EPOCH)?,
        uint_fact(first, CROSSED_NUMBER)?,
    );
    (from.0 < number.epoch()).then_some(from)
}

/// Judges what `exported` proves of the space `space` of the Host `host_id`, restored from
/// `snapshot`, under `keys`, the Host's `host.operations` keys. Reads only.
pub fn reconcile(
    space: PlaneId,
    host_id: HostId,
    snapshot: &Snapshot<'_>,
    answers: &Answers<'_>,
    keys: &Keys,
) -> Outcome {
    let Answers {
        exported,
        shortfalls,
        ..
    } = *answers;
    let last = snapshot.last;
    // The first thing found, the one said.
    let mut found: Option<Found> = None;
    let mut reads: BTreeMap<&str, Read> = BTreeMap::new();
    // The trails that prove nothing: their sealed records still say what was taken away.
    let mut apart: Vec<&Exported> = Vec::new();
    match snapshot.known {
        None => {
            found = Some(Found::new(
                Finding::SnapshotUnknown,
                "the restore did not record what the snapshot knew of the space's trails, for they \
                 did not read or an earlier version ran it: nothing tells the snapshot's records \
                 from those written since",
            ));
            apart.extend(exported);
        }
        Some(known) => {
            for trail in exported {
                match read_trail(trail, host_id, snapshot, keys) {
                    Ok(read) => {
                        reads.entry(&trail.name).or_insert(read);
                    }
                    Err(Found { finding, why }) => {
                        let why = format!("the trail `{}`: {why}", trail.name);
                        found.get_or_insert_with(|| Found::new(finding, why));
                        apart.push(trail);
                    }
                }
            }
            for known in known {
                let name = known.name.as_str();
                if apart.iter().any(|trail| trail.name == name) {
                    continue;
                }
                let read = reads.get(name);
                let rolled_back = rolled_back(known, read, answers);
                let lost = rolled_back.is_some();
                let Some(mut lacking) =
                    rolled_back.or_else(|| continues(known, read, snapshot).err())
                else {
                    continue;
                };
                let mut shown = shortfalls.iter();
                if let Some(fork) = shown.find(|shown| {
                    shown.finding == Finding::TrailForked && shown.trail.as_deref() == Some(name)
                }) {
                    lacking = Found::new(
                        Finding::TrailForked,
                        format!("{}: {}", lacking.why, fork.shown),
                    );
                } else if !lost
                    && lacking.finding == Finding::AuditRollback
                    && let Some(unread) = unread(shortfalls, Some(name)).next()
                {
                    // What could not be read is not lost.
                    lacking = Found::new(unread.finding, unread.shown.clone());
                }
                found.get_or_insert(lacking);
                reads.remove(name);
                apart.extend(exported.iter().filter(|trail| trail.name == name));
            }
        }
    }

    let mut security: BTreeMap<SecuritySeq, Vec<AuditRecord>> = BTreeMap::new();
    // The numbers in records no seal covers, each with its trail.
    let mut unsealed: BTreeMap<SecuritySeq, (&str, Vec<AuditRecord>)> = BTreeMap::new();
    let apart: Vec<Apart<'_>> = apart
        .into_iter()
        .map(|trail| Apart::of(trail, host_id, keys))
        .collect();
    let failures = Failures::of(&reads, &apart);
    // What the trails that prove nothing hold, and what is of another history.
    let mut past: Vec<Numbered> = apart
        .iter()
        .flat_map(|trail| held_apart(trail, space, snapshot, &failures))
        .collect();
    for (name, read) in &reads {
        let mut own = None;
        for (digest, record) in read.records.values() {
            let Some(number) = numbered_in(record, space) else {
                continue;
            };
            if failures.sealed.contains(&record.operation_id) {
                continue;
            }
            if let Some(last) = last.filter(|last| number <= *last) {
                if Some(record.seq) <= *own.get_or_insert_with(|| own_through(snapshot, name, read))
                {
                    continue;
                }
                let sealed = Some(record.seq) <= read.sealed_through;
                let standing = reached(snapshot.holds(name, record.seq, digest), sealed);
                found.get_or_insert_with(|| another_at(name, number, last, standing));
                past.push(Numbered {
                    seq: number,
                    standing,
                    records: vec![record.clone()],
                });
                continue;
            }
            let failed = failures.unsealed.get(&record.operation_id);
            if let Some(trail) = failed {
                found.get_or_insert_with(|| failed_unsealed_at(trail, number));
            }
            if failed.is_none() && Some(record.seq) <= read.sealed_through {
                security.entry(number).or_default().push(record.clone());
            } else {
                let held = unsealed.entry(number).or_insert((name, Vec::new()));
                held.1.push(record.clone());
            }
        }
    }

    let opened = Opened::of(&security);
    let given_up = last.and_then(|last| Some((last, opened.gave_up(last)?)));
    if let Some((last, opened)) = given_up {
        found.get_or_insert_with(|| {
            Found::new(
                Finding::TrailForked,
                format!(
                    "the snapshot holds the security_seq {last}, which was given up when an \
                     operator opened {opened}: it is of another history"
                ),
            )
        });
    }
    // The first number another history may hold too, whichever trail holds it: none from there on
    // is the snapshot's to go on with, but past an epoch that gave it up.
    let other = past
        .iter()
        .map(|held| held.seq)
        .filter(|seq| last.is_some_and(|last| *seq <= last) || opened.gave_up(*seq).is_none())
        .min();
    // Nothing says which numbers follow the snapshot's when neither its trails nor its place do.
    let mut proving = snapshot.known.is_some() && given_up.is_none();
    let mut proved = last;
    let mut mutations: Vec<Numbered> = Vec::new();
    for (seq, mut records) in security {
        let mut standing = Standing::Past;
        proving = proving && other.is_none_or(|other| seq < other);
        if proving && opened.gave_up(seq).is_none() {
            match follows(proved, seq, &mut records) {
                Ok(()) => {
                    standing = Standing::Proved;
                    proved = Some(seq);
                }
                Err((hole, lacking)) => {
                    // A hole is a mutation held that no seal covers, or a gap.
                    let lacking = match unsealed.get(&hole) {
                        Some((trail, _)) => unsealed_at(trail, hole),
                        None => lacking,
                    };
                    found.get_or_insert(lacking);
                    proving = false;
                }
            }
        }
        let held = if proving { &mut mutations } else { &mut past };
        held.push(Numbered {
            seq,
            standing,
            records,
        });
    }
    for (seq, (trail, records)) in unsealed {
        if opened.gave_up(seq).is_none() {
            found.get_or_insert_with(|| unsealed_at(trail, seq));
        }
        past.push(Numbered {
            seq,
            standing: Standing::Unsealed,
            records,
        });
    }
    let short = shortfalls
        .iter()
        .find(|shortfall| shortfall.of_security() && !shortfall.covered(&reads, snapshot));
    if let Some(shortfall) = short {
        found.get_or_insert_with(|| {
            Found::new(
                shortfall.finding,
                format!(
                    "{}: mutations after {} may be missing",
                    shortfall.shown,
                    proved.map_or_else(|| "the start".to_owned(), |seq| seq.to_string())
                ),
            )
        });
    }
    // Whatever is found first, what could not be read may hold more: what is given up is not known.
    if let Some(found) = &mut found {
        for unread in unread(shortfalls, None).filter(|unread| unread.of_security()) {
            if !found.why.contains(&unread.shown) {
                *found = Found::new(found.finding, format!("{}; {}", found.why, unread.shown));
            }
        }
    }
    past.sort_by_key(|held| (held.seq, held.standing));
    mutations.append(&mut past);
    match found {
        None => Outcome::Proved {
            mutations,
            watermark: proved,
        },
        Some(found) => Outcome::Uncertain {
            found,
            proved,
            mutations,
        },
    }
}

/// What an Audit Plane could not be read of: of the trail `name` or of trails not named, of every
/// trail when `name` is `None`.
fn unread<'a>(
    shortfalls: &'a [Shortfall],
    name: Option<&'a str>,
) -> impl Iterator<Item = &'a Shortfall> {
    shortfalls.iter().filter(move |shown| {
        shown.finding == Finding::AuditPlaneUnavailable
            && (name.is_none() || shown.trail.is_none() || shown.trail.as_deref() == name)
    })
}

/// The last sequence through which `read` of the trail `name` is the snapshot's own, or was judged by
/// a settlement it records: what the checkpoint they share covers, the last record both hold, or the
/// one judged last, which chains to every one before it.
fn own_through(snapshot: &Snapshot<'_>, name: &str, read: &Read) -> Option<u64> {
    let known = snapshot.trail(name)?;
    let checkpoint = known.checkpoint.as_ref();
    let sealed = checkpoint.and_then(|checkpoint| read.seals.get(checkpoint).copied());
    let sealed = sealed.max(known.judged_in(&read.records));
    let from_the_last = read.records.iter().rev();
    from_the_last
        .take_while(|(seq, _)| Some(**seq) > sealed)
        .find(|(seq, (digest, _))| snapshot.holds(name, **seq, digest) == Some(true))
        .map(|(seq, _)| *seq)
        .or(sealed)
}

/// What a settlement judged of the trails `answers` holds of a space of the Host `host_id`, restored
/// from `snapshot`: the last record ([`Judged`]) of each that reads and verifies from its start, or
/// from what the snapshot has of it, and what the snapshot says earlier settlements judged of the
/// others. A trail not read or not verified says nothing of its own, and one the Audit Plane was
/// restored from before is still lacking: what was judged of it stays. Reads only.
pub fn judged(
    host_id: HostId,
    snapshot: &Snapshot<'_>,
    answers: &Answers<'_>,
    keys: &Keys,
) -> BTreeMap<String, Judged> {
    let known = snapshot.known.unwrap_or_default().iter();
    let mut judged: BTreeMap<String, Judged> = known
        .filter_map(|known| Some((known.name.clone(), known.judged.clone()?)))
        .collect();
    for trail in answers.exported {
        let Ok(read) = read_trail(trail, host_id, snapshot, keys) else {
            continue;
        };
        let known = snapshot.trail(&trail.name);
        if known.is_some_and(|known| rolled_back(known, Some(&read), answers).is_some()) {
            continue;
        }
        // What stands before the first record held was not read: only the snapshot may show it.
        let whole = read.records.contains_key(&0);
        if !whole && own_through(snapshot, &trail.name, &read).is_none() {
            continue;
        }
        let last = read.judged_through();
        let last = last.and_then(|last| read.records.get_key_value(&last));
        let shown = last.and_then(|(_, (digest, _))| shown_by(trail, digest));
        if let (Some((seq, (digest, _))), Some(audit_plane)) = (last, shown) {
            let place = (*seq, digest.clone());
            judged.insert(trail.name.clone(), Judged { place, audit_plane });
        }
    }
    judged
}

/// The first Audit Plane of `trail`, the newest, that holds the record `digest`.
fn shown_by(trail: &Exported, digest: &Digest) -> Option<String> {
    let holds =
        |segment: &&Segment| (segment.records.iter()).any(|bytes| digest_of(bytes) == *digest);
    let segment = trail.segments.iter().find(holds)?;
    Some(segment.audit_plane.clone())
}

/// How a record at a number the snapshot reached stands, not shown to be its own: `own` says
/// whether it is, [`Snapshot::holds`].
fn reached(own: Option<bool>, sealed: bool) -> Standing {
    match (own, sealed) {
        (None, _) => Standing::Reached,
        (Some(_), true) => Standing::Past,
        (Some(_), false) => Standing::Unsealed,
    }
}

/// The record at `number` of the trail `name`, which the snapshot, at `last`, reached and is not
/// shown to hold.
fn another_at(name: &str, number: SecuritySeq, last: SecuritySeq, standing: Standing) -> Found {
    let at = format!("the trail `{name}` holds a record at the security_seq {number}");
    match standing {
        Standing::Reached => Found::new(
            Finding::TrailNotShown,
            format!(
                "{at}, which the snapshot, at {last}, had reached, and the snapshot's own trail does \
                 not read there: nothing tells whether it holds it"
            ),
        ),
        _ => Found::new(
            Finding::TrailForked,
            format!(
                "{at}, which the snapshot, at {last}, had reached, and the snapshot does not hold it: \
                 it is of another history"
            ),
        ),
    }
}

/// Whether the mutation `number`, held by `records`, is the one after `proved`, whole: the next
/// number, or the first of an epoch that names `proved` as where it goes on from. Else the number
/// nothing proves, and why.
fn follows(
    proved: Option<SecuritySeq>,
    number: SecuritySeq,
    records: &mut Vec<AuditRecord>,
) -> Result<(), (SecuritySeq, Found)> {
    whole(number, records).map_err(|lacking| (number, lacking))?;
    let next = match proved {
        None => SecuritySeq::FIRST,
        Some(proved) => proved.next().ok_or_else(|| {
            let spent = "the space's security_seq is spent";
            (number, Found::new(Finding::NumberMissing, spent))
        })?,
    };
    let from = proved.map_or((0, 0), |proved| (proved.epoch(), proved.number()));
    if number == next || crossed(number, records) == Some(from) {
        return Ok(());
    }
    let missing =
        format!("the security_seq {next} is missing: the next record held is {number}, a gap");
    Err((next, Found::new(Finding::NumberMissing, missing)))
}

/// The mutation `number`, held in `trail` past its last seal: it was made, and cannot be replayed.
fn unsealed_at(trail: &str, number: SecuritySeq) -> Found {
    Found::new(
        Finding::NumberUnsealed,
        format!(
            "the trail `{trail}` holds the security_seq {number} past its last seal, where no key \
             verifies it: that mutation, and those after it, cannot be replayed"
        ),
    )
}

/// The mutation `number`, whose operation says in `trail`, past its last seal, that it failed.
fn failed_unsealed_at(trail: &str, number: SecuritySeq) -> Found {
    Found::new(
        Finding::NumberUnsealed,
        format!(
            "the trail `{trail}` says past its last seal, where no key verifies it, that the \
             mutation of the security_seq {number} failed: nothing tells whether it was made, and \
             those after it cannot be replayed"
        ),
    )
}

/// A trail that proves nothing: every record of the Host's it holds, and those a seal of the
/// Host's covers, by the chain back from what it seals.
struct Apart<'a> {
    name: &'a str,
    held: BTreeMap<Digest, AuditRecord>,
    sealed: BTreeSet<Digest>,
}

impl<'a> Apart<'a> {
    fn of(trail: &'a Exported, host_id: HostId, keys: &Keys) -> Self {
        let mut held: BTreeMap<Digest, AuditRecord> = BTreeMap::new();
        let mut sealed: BTreeSet<Digest> = BTreeSet::new();
        for bytes in trail.segments.iter().flat_map(|segment| &segment.records) {
            if let Ok(record) = AuditRecord::decode(bytes)
                && record.trail == trail.name
                && record.host_id == host_id
            {
                held.insert(digest_of(bytes), record);
            }
        }
        for envelope in trail.segments.iter().flat_map(|segment| &segment.seals) {
            if let Ok(signed) = keys.verify(envelope)
                && !signed.revoked
                && signed.checkpoint.trail == trail.name
                && signed.checkpoint.host_id == host_id
            {
                back_from(&held, &signed.checkpoint.head_digest, &mut sealed);
            }
        }
        Self {
            name: &trail.name,
            held,
            sealed,
        }
    }
}

/// The operations that failed, by whether a seal of the Host's covers the record that says so, in
/// any of the trails: a mutation is recorded whole in the trail of what it changes, before it is
/// made, and its operation ends in the trail of its Plane. One that failed was not made and took
/// no number, which the next mutation takes.
struct Failures<'a> {
    sealed: BTreeSet<Option<[u8; 16]>>,
    /// Those nothing verifies, each with the trail that says it.
    unsealed: BTreeMap<Option<[u8; 16]>, &'a str>,
}

impl<'a> Failures<'a> {
    fn of(reads: &BTreeMap<&'a str, Read>, apart: &[Apart<'a>]) -> Self {
        let mut failures = Self {
            sealed: BTreeSet::new(),
            unsealed: BTreeMap::new(),
        };
        for (name, read) in reads {
            for (_, record) in read.records.values() {
                failures.add(name, record, Some(record.seq) <= read.sealed_through);
            }
        }
        for trail in apart {
            for (digest, record) in &trail.held {
                failures.add(trail.name, record, trail.sealed.contains(digest));
            }
        }
        failures
    }

    fn add(&mut self, trail: &'a str, record: &AuditRecord, sealed: bool) {
        if record.operation_id.is_none()
            || record.phase.as_deref() != Some(permguard_core::AuditPhase::Failed.as_str())
        {
            return;
        }
        if sealed {
            self.sealed.insert(record.operation_id);
        } else {
            self.unsealed.insert(record.operation_id, trail);
        }
    }
}

/// The mutations `trail`, which proves nothing, holds and the snapshot is not shown to, but those
/// whose operation failed: past what is proved when a seal of the Host's covers their record, and
/// unsealed otherwise. At a number the snapshot reached, one of which nothing tells whether it is
/// the snapshot's own stands apart ([`Standing::Reached`]).
fn held_apart(
    Apart { name, held, sealed }: &Apart<'_>,
    space: PlaneId,
    snapshot: &Snapshot<'_>,
    failures: &Failures<'_>,
) -> Vec<Numbered> {
    let mut of_snapshot: BTreeSet<Digest> = BTreeSet::new();
    let known = snapshot.trail(name);
    let judged = known.and_then(|known| known.judged.as_ref());
    if let Some((seq, judged)) = judged.map(|judged| &judged.place)
        && held.get(judged).is_some_and(|record| record.seq == *seq)
    {
        back_from(held, judged, &mut of_snapshot);
    }
    let mut records: Vec<(&Digest, &AuditRecord)> = held.iter().collect();
    records.sort_by_key(|(_, record)| std::cmp::Reverse(record.seq));
    let mut numbered = Vec::new();
    for (digest, record) in records {
        let Some(seq) = numbered_in(record, space) else {
            continue;
        };
        if of_snapshot.contains(digest) || failures.sealed.contains(&record.operation_id) {
            continue;
        }
        let mut own = Some(false);
        if snapshot.last.is_some_and(|last| seq <= last) {
            own = snapshot.holds(name, record.seq, digest);
            if own == Some(true) {
                // From the last record back: the snapshot's own chains to all before it.
                back_from(held, digest, &mut of_snapshot);
                continue;
            }
        }
        numbered.push(Numbered {
            seq,
            standing: reached(own, sealed.contains(digest)),
            records: vec![record.clone()],
        });
    }
    numbered
}

/// Adds to `reached` the record `from` and every one before it that `held` chains it to.
fn back_from(held: &BTreeMap<Digest, AuditRecord>, from: &Digest, reached: &mut BTreeSet<Digest>) {
    let mut at = from;
    while let Some(record) = held.get(at) {
        if !reached.insert(at.clone()) {
            return;
        }
        at = &record.previous;
    }
}

/// A mutation's records, every part once, in part order: one record, or `parts` records numbered
/// `part` 1 to `parts`.
fn whole(number: SecuritySeq, records: &mut Vec<AuditRecord>) -> Result<(), Found> {
    records.sort_by_key(|record| uint_fact(record, "part").unwrap_or(0));
    records.dedup();
    let parts = uint_fact(&records[0], "parts");
    let complete = match parts {
        None => records.len() == 1,
        Some(parts) => {
            records.len() as u64 == parts
                && records.iter().enumerate().all(|(index, record)| {
                    uint_fact(record, "parts") == Some(parts)
                        && uint_fact(record, "part") == Some(index as u64 + 1)
                })
        }
    };
    if complete {
        Ok(())
    } else {
        // Two records of one part are two histories; anything else is a part no record holds.
        let part = |record: &AuditRecord| uint_fact(record, "part");
        let forked = records
            .windows(2)
            .any(|pair| part(&pair[0]) == part(&pair[1]));
        Err(Found::new(
            if forked {
                Finding::TrailForked
            } else {
                Finding::NumberMissing
            },
            format!(
                "the security_seq {number} is held by records that are not one mutation's parts, \
                 each once: a fork or a part missing"
            ),
        ))
    }
}

/// `sealed`, each seal once, in the order of the chain their `previous_checkpoint` links make:
/// refused as a fork when two seals follow one, or a seal follows none of the others but the first.
fn chained(
    mut sealed: Vec<(crate::audit::checkpoint::Signed, Digest)>,
) -> Result<Vec<(crate::audit::checkpoint::Signed, Digest)>, Found> {
    let forked = |why: &str| Err(Found::new(Finding::TrailForked, why));
    let held: BTreeSet<Digest> = sealed.iter().map(|(_, digest)| digest.clone()).collect();
    let firsts: Vec<usize> = (0..sealed.len())
        .filter(|at| !held.contains(&sealed[*at].0.checkpoint.previous_checkpoint))
        .collect();
    let Some(&first) = firsts.first() else {
        return Ok(sealed);
    };
    if firsts.len() > 1 {
        return forked("two seals start the trail's chain: a fork");
    }
    let mut last = sealed[first].1.clone();
    let mut ordered = vec![sealed.swap_remove(first)];
    while !sealed.is_empty() {
        let next: Vec<usize> = (0..sealed.len())
            .filter(|at| sealed[*at].0.checkpoint.previous_checkpoint == last)
            .collect();
        match next.as_slice() {
            [at] => {
                last = sealed[*at].1.clone();
                ordered.push(sealed.swap_remove(*at));
            }
            [] => return forked("a seal chains to none of the trail's: a fork"),
            _ => return forked("two seals follow one: a fork"),
        }
    }
    Ok(ordered)
}

/// Reads `trail`'s segments into one chain: every record decoded, of the trail and the Host,
/// held once whichever segments hold it, each chained to the record before it; every seal
/// verified under `keys`, chained to the one before it, and naming the record it seals.
fn read_trail(
    trail: &Exported,
    host_id: HostId,
    snapshot: &Snapshot<'_>,
    keys: &Keys,
) -> Result<Read, Found> {
    let unverified = |why: String| Found::new(Finding::TrailUnverified, why);
    let forked = |why: String| Found::new(Finding::TrailForked, why);
    let mut records: BTreeMap<u64, (Digest, AuditRecord)> = BTreeMap::new();
    let mut handed_from = BTreeSet::new();
    for segment in &trail.segments {
        for bytes in &segment.records {
            let record = AuditRecord::decode(bytes)
                .map_err(|error| unverified(format!("a record does not read: {error}")))?;
            if record.trail != trail.name || record.host_id != host_id {
                return Err(unverified(format!(
                    "the record {} is of another trail or Host",
                    record.seq
                )));
            }
            if record.action == HANDOVER
                && let Some(FactValue::Text(from)) = record.facts.get("audit_plane")
            {
                handed_from.insert(from.clone());
            }
            let digest = digest_of(bytes);
            match records.get(&record.seq) {
                Some((held, _)) if *held != digest => {
                    return Err(forked(format!(
                        "two Audit Planes hold two records {}: a fork",
                        record.seq
                    )));
                }
                Some(_) => {}
                None => {
                    records.insert(record.seq, (digest, record));
                }
            }
        }
    }
    // A handover names the Audit Plane that holds the trail before it: without it, what came
    // before cannot be proved, but where a settlement judged it.
    let known = snapshot.trail(&trail.name);
    let judged = known.and_then(|known| known.judged_in(&records));
    if judged.is_none()
        && let Some(from) = handed_from.iter().find(|from| {
            !trail
                .segments
                .iter()
                .any(|segment| &&segment.audit_plane == from)
        })
    {
        return Err(Found::new(
            Finding::AuditPlaneUnavailable,
            format!("it was handed over from `{from}`, which did not answer"),
        ));
    }
    // One chain: each record held names the digest of the one before it, when that one is held.
    let mut previous: Option<(u64, &Digest)> = None;
    for (seq, (digest, record)) in &records {
        if let Some((before, held)) = previous {
            if *seq != before + 1 {
                return Err(Found::new(
                    Finding::TrailGap,
                    format!(
                        "the records {} to {} are missing: a gap",
                        before + 1,
                        seq - 1
                    ),
                ));
            }
            if record.previous != *held {
                return Err(forked(format!(
                    "the record {seq} does not chain to the record before it: a fork"
                )));
            }
        }
        previous = Some((*seq, digest));
    }
    // The seals: each verified, chained in order of what they cover, each sealing its record.
    let mut sealed = Vec::new();
    for segment in &trail.segments {
        for envelope in &segment.seals {
            let signed = keys.verify(envelope).map_err(|why| {
                unverified(format!(
                    "a seal verifies by no key of the Host given: {why}; --keys names those \
                         kept apart"
                ))
            })?;
            if signed.checkpoint.trail != trail.name || signed.checkpoint.host_id != host_id {
                return Err(unverified("a seal of another trail or Host".to_owned()));
            }
            sealed.push((signed, envelope_digest(envelope)));
        }
    }
    // One chain, in the order its links give: across a handover, the seals the Audit Plane
    // before it kept and those the new one keeps, a silent checkpoint repeating the sequence of
    // the one before it included.
    sealed.sort_by(|a, b| a.1.cmp(&b.1));
    sealed.dedup_by(|a, b| a.1 == b.1);
    let sealed = chained(sealed)?;
    let mut seals = BTreeMap::new();
    let mut sealed_through = None;
    for (index, (signed, digest)) in sealed.iter().enumerate() {
        if index > 0 && signed.checkpoint.previous_checkpoint != sealed[index - 1].1 {
            return Err(forked(format!(
                "the seal through {} does not chain to the seal before it: a fork",
                signed.checkpoint.last_seq
            )));
        }
        match records.get(&signed.checkpoint.last_seq) {
            Some((held, _)) if *held == signed.checkpoint.head_digest => {}
            Some(_) => {
                return Err(forked(format!(
                    "the seal through {} seals another record: a fork",
                    signed.checkpoint.last_seq
                )));
            }
            None => {
                return Err(unverified(format!(
                    "the record {} a seal covers is not held",
                    signed.checkpoint.last_seq
                )));
            }
        }
        seals.insert(digest.clone(), signed.checkpoint.last_seq);
        // A seal by a key revoked since stands only once a later seal by another chains over it.
        let stands = !signed.revoked || sealed[index + 1..].iter().any(|(later, _)| !later.revoked);
        if stands {
            sealed_through = Some(signed.checkpoint.last_seq);
        }
    }
    Ok(Read {
        records,
        seals,
        sealed_through,
    })
}
