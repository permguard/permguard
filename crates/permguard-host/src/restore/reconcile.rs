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
//! | an Audit Plane before a handover that does not answer, or one that holds less than the Host had acknowledged | [`Outcome::Uncertain`] |
//! | a number past S in a record no seal covers yet                          | [`Outcome::Uncertain`]      |
//! | a `security` trail shorter than what an Audit Plane was told of it, or refused of it as a gap ([`Shortfall`]) | [`Outcome::Uncertain`] |
//!
//! A space that is not settled ships nothing, so what is missing may stay missing for good: what is
//! not proved is always the operator's to accept as a risk, never a state without a way out.
//!
//! The Host ships its mutations in `security_seq` order, so what never left it leaves no number
//! missing: the numbers end early. Only what the Audit Plane was told shows it, and a position says
//! nothing of which record stands there: a Host restored twice from one backup wrote two of them.
//!
//! Only a sealed record is replayed: one past a trail's last seal verifies by no key, and is said,
//! never dropped. One security mutation takes one number and may write its record in parts (`part`,
//! `parts`): a number is replayed only with every part. A record of a new epoch, number 1, opens it
//! where it names (`crossed_epoch`, `crossed_number`) the last number of the epoch before that the
//! space held: a number missing before it is a gap.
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
use crate::audit::{Engine, HeldTrail, trail_name};
use crate::spaces::PlaneId;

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
    pub last: Option<(u64, Digest)>,
}

/// The digest of a record of a trail the snapshot knew, by its sequence ([`snapshot_record`]).
pub type RecordOf<'a> = dyn Fn(&Known, u64) -> Result<Option<Digest>, String> + 'a;

/// What the snapshot a space was restored from held of it.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    /// Its last `security_seq`.
    pub last: Option<SecuritySeq>,
    pub known: &'a [Known],
    pub record: &'a RecordOf<'a>,
}

impl Snapshot<'_> {
    fn trail(&self, name: &str) -> Option<&Known> {
        self.known.iter().find(|known| known.name == name)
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
    /// Whether it is a fork: records of the trail refused, for another stands where they start.
    pub forked: bool,
    /// What the Audit Plane shows, in words.
    pub shown: String,
}

impl Shortfall {
    /// Whether it bears on the security mutations: an ordinary trail carries no `security_seq`.
    /// A trail not named may be a `security` one.
    fn of_security(&self) -> bool {
        self.trail.as_deref().is_none_or(|trail| {
            trail
                .strip_prefix(crate::audit::Class::Security.as_str())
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
    Uncertain(String),
}

/// One security mutation, with the records that carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numbered {
    pub seq: SecuritySeq,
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
        let failed = |error: crate::storage::StorageError| format!("the trail `{name}`: {error}");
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
    /// The envelope digest of every seal that verified.
    seals: BTreeSet<Digest>,
    /// The last sequence a seal covers.
    sealed_through: Option<u64>,
}

/// Whether what `read` holds of the trail `known` is of the same life as the snapshot's, so what it
/// holds past the snapshot, if anything, is all that is to replay of it; or why that is not shown.
/// The snapshot's checkpoint shows it, and so does the last record both hold, whichever goes
/// further: a Host stopped, or lost, before its last pass leaves its Audit Plane the start alone.
fn continues(known: &Known, read: Option<&Read>, snapshot: &Snapshot<'_>) -> Result<(), String> {
    let name = &known.name;
    let end = read.and_then(|read| read.records.last_key_value());
    if let Some(acknowledged) = known.acknowledged
        && end.is_none_or(|(last, _)| *last < acknowledged)
    {
        return Err(format!(
            "audit_rollback: the Audit Plane no longer holds the record {acknowledged} of `{name}`, \
             which it acknowledged to the Host"
        ));
    }
    let (Some(read), Some((end, _))) = (read, end) else {
        return Ok(());
    };
    let unsealed = match &known.checkpoint {
        Some(checkpoint) if read.seals.contains(checkpoint) => return Ok(()),
        Some(checkpoint) => {
            format!("does not hold the checkpoint the snapshot sealed last ({checkpoint})")
        }
        None if known.last.is_none() => return Ok(()),
        None => "had no checkpoint in the snapshot".to_owned(),
    };
    let unproved = |why: String| format!("the trail `{name}` {unsealed}, and {why}");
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

/// Judges what `exported` proves of the space `space` of the Host `host_id`, restored from
/// `snapshot`, under `keys`, the Host's `host.operations` keys; `shortfalls` is what the Audit
/// Planes show missing of the space's trails. Reads only.
pub fn reconcile(
    space: PlaneId,
    host_id: HostId,
    snapshot: &Snapshot<'_>,
    exported: &[Exported],
    shortfalls: &[Shortfall],
    keys: &Keys,
) -> Outcome {
    let last = snapshot.last;
    let mut reads: BTreeMap<&str, Read> = BTreeMap::new();
    let mut security: BTreeMap<SecuritySeq, Vec<AuditRecord>> = BTreeMap::new();
    // The numbers in records no seal covers, each with its trail.
    let mut unsealed: BTreeMap<SecuritySeq, &str> = BTreeMap::new();
    for trail in exported {
        let read = match read_trail(trail, host_id, keys) {
            Ok(read) => read,
            Err(why) => return Outcome::Uncertain(format!("the trail `{}`: {why}", trail.name)),
        };
        let read = reads.entry(&trail.name).or_insert(read);
        for (_, record) in read.records.values() {
            // The space whose counter numbered it: its `plane_id` fact, else the trail's own.
            let numbered_by = match record.facts.get("plane_id") {
                Some(FactValue::Text(text)) => Some(text.clone()),
                _ => record
                    .plane_id
                    .map(|id| PlaneId::from_bytes(id).to_string()),
            };
            if numbered_by.is_some_and(|by| by != space.to_string()) {
                continue;
            }
            let Some(number) = security_seq_of(record) else {
                continue;
            };
            if last.is_some_and(|last| number <= last) {
                continue;
            }
            if Some(record.seq) <= read.sealed_through {
                security.entry(number).or_default().push(record.clone());
            } else {
                unsealed.entry(number).or_insert(&trail.name);
            }
        }
    }
    for known in snapshot.known {
        if let Err(mut why) = continues(known, reads.get(known.name.as_str()), snapshot) {
            let mut shown = shortfalls.iter();
            if let Some(fork) =
                shown.find(|shown| shown.forked && shown.trail.as_ref() == Some(&known.name))
            {
                why = format!("{why}: {}", fork.shown);
            }
            return Outcome::Uncertain(why);
        }
    }
    // What a hole at `number` is: a mutation held, that no seal covers, or a gap.
    let hole = |number: SecuritySeq, why: String| match unsealed.get(&number) {
        Some(trail) => unsealed_at(trail, number),
        None => Outcome::Uncertain(why),
    };
    let mut mutations = Vec::new();
    let mut expected = match last {
        None => Some(SecuritySeq::FIRST),
        Some(last) => last.next(),
    };
    for (number, mut records) in security {
        if let Err(why) = whole(number, &mut records) {
            return hole(number, why);
        }
        let Some(next) = expected else {
            return Outcome::Uncertain("the space's security_seq is spent".to_owned());
        };
        if number != next {
            let crossed = records.first().and_then(|first| {
                Some((
                    uint_fact(first, CROSSED_EPOCH)?,
                    uint_fact(first, CROSSED_NUMBER)?,
                ))
            });
            let crosses = number.number() == 1
                && number.epoch() == next.epoch() + 1
                && crossed == Some((next.epoch(), next.number() - 1));
            if !crosses {
                return hole(
                    next,
                    format!(
                        "the security_seq {next} is missing: the next record held is {number}, a \
                         gap"
                    ),
                );
            }
        }
        expected = number.next();
        mutations.push(Numbered {
            seq: number,
            records,
        });
    }
    if let Some((number, trail)) = unsealed.first_key_value() {
        return unsealed_at(trail, *number);
    }
    if let Some(shortfall) = shortfalls
        .iter()
        .find(|shortfall| shortfall.of_security() && !shortfall.covered(&reads, snapshot))
    {
        return Outcome::Uncertain(format!(
            "{}: mutations after {} may be missing",
            shortfall.shown,
            mutations
                .last()
                .map(|last| last.seq)
                .or(last)
                .map_or_else(|| "the start".to_owned(), |seq| seq.to_string())
        ));
    }
    let watermark = mutations.last().map(|last| last.seq).or(last);
    Outcome::Proved {
        mutations,
        watermark,
    }
}

/// The mutation `number`, held in `trail` past its last seal: it was made, and cannot be replayed.
fn unsealed_at(trail: &str, number: SecuritySeq) -> Outcome {
    Outcome::Uncertain(format!(
        "the trail `{trail}` holds the security_seq {number} past its last seal, where no key \
         verifies it: that mutation, and those after it, cannot be replayed"
    ))
}

/// A mutation's records, every part once, in part order: one record, or `parts` records numbered
/// `part` 1 to `parts`.
fn whole(number: SecuritySeq, records: &mut Vec<AuditRecord>) -> Result<(), String> {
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
        Err(format!(
            "the security_seq {number} is held by records that are not one mutation's parts, each \
             once: a fork or a part missing"
        ))
    }
}

/// `sealed`, each seal once, in the order of the chain their `previous_checkpoint` links make:
/// refused as a fork when two seals follow one, or a seal follows none of the others but the first.
fn chained(
    mut sealed: Vec<(crate::audit::checkpoint::Signed, Digest)>,
) -> Result<Vec<(crate::audit::checkpoint::Signed, Digest)>, String> {
    let held: BTreeSet<Digest> = sealed.iter().map(|(_, digest)| digest.clone()).collect();
    let firsts: Vec<usize> = (0..sealed.len())
        .filter(|at| !held.contains(&sealed[*at].0.checkpoint.previous_checkpoint))
        .collect();
    let Some(&first) = firsts.first() else {
        return Ok(sealed);
    };
    if firsts.len() > 1 {
        return Err("two seals start the trail's chain: a fork".to_owned());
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
            [] => return Err("a seal chains to none of the trail's: a fork".to_owned()),
            _ => return Err("two seals follow one: a fork".to_owned()),
        }
    }
    Ok(ordered)
}

/// Reads `trail`'s segments into one chain: every record decoded, of the trail and the Host,
/// held once whichever segments hold it, each chained to the record before it; every seal
/// verified under `keys`, chained to the one before it, and naming the record it seals.
fn read_trail(trail: &Exported, host_id: HostId, keys: &Keys) -> Result<Read, String> {
    let mut records: BTreeMap<u64, (Digest, AuditRecord)> = BTreeMap::new();
    let mut handed_from = BTreeSet::new();
    for segment in &trail.segments {
        for bytes in &segment.records {
            let record = AuditRecord::decode(bytes)
                .map_err(|error| format!("a record does not read: {error}"))?;
            if record.trail != trail.name || record.host_id != host_id {
                return Err(format!(
                    "the record {} is of another trail or Host",
                    record.seq
                ));
            }
            if record.action == HANDOVER
                && let Some(FactValue::Text(from)) = record.facts.get("audit_plane")
            {
                handed_from.insert(from.clone());
            }
            let digest = digest_of(bytes);
            match records.get(&record.seq) {
                Some((held, _)) if *held != digest => {
                    return Err(format!(
                        "two Audit Planes hold two records {}: a fork",
                        record.seq
                    ));
                }
                Some(_) => {}
                None => {
                    records.insert(record.seq, (digest, record));
                }
            }
        }
    }
    // A handover names the Audit Plane that holds the trail before it: without it, what came
    // before cannot be proved.
    if let Some(from) = handed_from.iter().find(|from| {
        !trail
            .segments
            .iter()
            .any(|segment| &&segment.audit_plane == from)
    }) {
        return Err(format!(
            "it was handed over from `{from}`, which did not answer"
        ));
    }
    // One chain: each record held names the digest of the one before it, when that one is held.
    let mut previous: Option<(u64, &Digest)> = None;
    for (seq, (digest, record)) in &records {
        if let Some((before, held)) = previous {
            if *seq != before + 1 {
                return Err(format!(
                    "the records {} to {} are missing: a gap",
                    before + 1,
                    seq - 1
                ));
            }
            if record.previous != *held {
                return Err(format!(
                    "the record {seq} does not chain to the record before it: a fork"
                ));
            }
        }
        previous = Some((*seq, digest));
    }
    // The seals: each verified, chained in order of what they cover, each sealing its record.
    let mut sealed = Vec::new();
    for segment in &trail.segments {
        for envelope in &segment.seals {
            let signed = keys.verify(envelope).map_err(|why| {
                format!(
                    "a seal verifies by no key of the Host given: {why}; --keys names those \
                         kept apart"
                )
            })?;
            if signed.checkpoint.trail != trail.name || signed.checkpoint.host_id != host_id {
                return Err("a seal of another trail or Host".to_owned());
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
    let mut seals = BTreeSet::new();
    let mut sealed_through = None;
    for (index, (signed, digest)) in sealed.iter().enumerate() {
        if index > 0 && signed.checkpoint.previous_checkpoint != sealed[index - 1].1 {
            return Err(format!(
                "the seal through {} does not chain to the seal before it: a fork",
                signed.checkpoint.last_seq
            ));
        }
        match records.get(&signed.checkpoint.last_seq) {
            Some((held, _)) if *held == signed.checkpoint.head_digest => {}
            Some(_) => {
                return Err(format!(
                    "the seal through {} seals another record: a fork",
                    signed.checkpoint.last_seq
                ));
            }
            None => {
                return Err(format!(
                    "the record {} a seal covers is not held",
                    signed.checkpoint.last_seq
                ));
            }
        }
        seals.insert(digest.clone());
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
