// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `restore reconcile` (`req1-iam-community.md` Restore and clone): what a space restored from a
//! snapshot replays from its trails at the Audit Plane, and whether that is proved.
//!
//! ```text
//! snapshot      the space's last security_seq S, and the last sealed checkpoint of each trail it knew
//! Audit Plane   every trail of the space, in every tenant, read as signed exports, through their
//!               handovers: each verified by its seals with the Host's keys
//! reconcile     the security records S+1 … S+n, in security_seq order, no number missing
//! ```
//!
//! | Case                                                                    | [`Outcome`]                 |
//! | ----------------------------------------------------------------------- | --------------------------- |
//! | every number from S+1 to the last, each in a sealed record of a trail whose chain verifies from the snapshot's checkpoint | [`Outcome::Proved`] |
//! | a missing number, a fork, a trail the snapshot knew without its checkpoint | [`Outcome::NotReady`]    |
//! | a trail without that checkpoint, whose own records an Audit Plane refused as a fork | [`Outcome::Uncertain`] |
//! | an Audit Plane before a handover that does not answer, or one that holds less than the Host had acknowledged | [`Outcome::Uncertain`] |
//! | a number past S in a record no seal covers yet                          | [`Outcome::Uncertain`]      |
//! | a `security` trail shorter than what an Audit Plane was told of it, or refused of it as a gap ([`Shortfall`]) | [`Outcome::Uncertain`] |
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
use std::path::Path;

use permguard_core::identifier::HostId;
use permguard_core::security::SecuritySeq;
use permguard_objects::digest::Digest;

use crate::audit::checkpoint::{Keys, envelope_digest, ordered};
use crate::audit::record::{AuditRecord, FactValue, TrailMeta, digest_of};
use crate::audit::trail::{CHECKPOINTS, META};
use crate::audit::{DIRECTORY, TRAILS};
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

    /// Whether what `reads` hold covers it: the very record it names, which chains to every one
    /// before it. Whether a seal covers those that carry a `security_seq` is judged of every trail,
    /// shown short or not.
    fn covered(&self, reads: &BTreeMap<&str, Read>) -> bool {
        let read = self.trail.as_deref().and_then(|trail| reads.get(trail));
        let held = read
            .zip(self.through)
            .and_then(|(read, through)| read.records.get(&through));
        held.zip(self.record.as_ref())
            .is_some_and(|((held, _), named)| held == named)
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
    /// A missing number, a fork or a trail without the snapshot's checkpoint: not ready.
    NotReady(String),
    /// Completeness cannot be proved: an Audit Plane that cannot answer, holds less than it
    /// acknowledged or was told of, or holds a mutation no seal covers. Serves only on the
    /// operator's confirmation, as `risk_accepted`.
    Uncertain(String),
}

/// One security mutation, with the records that carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numbered {
    pub seq: SecuritySeq,
    pub records: Vec<AuditRecord>,
}

/// What the volume at `root` holds of the trails of `space`: each trail under
/// `spaces/<plane_id>/audit/trails/`, with the digest of its last checkpoint and the last record
/// the Audit Plane acknowledged of it (`host/shipped.cbor`). `restore run` reads it into its
/// marker: a Host started since seals what was restored in a chain of its own. Reads only.
pub fn known_trails(root: &Path, space: PlaneId) -> Result<Vec<Known>, String> {
    use crate::audit::ship::{ShippedStore as _, Shipper, VolumeShipped};
    let shipped = VolumeShipped::new(root).load()?;
    // The Host's own space keeps its trails under `host/`, every other under `spaces/`.
    let (trails, shipper) = if space == PlaneId::HOST {
        (
            root.join(crate::storage::volume::HOST)
                .join(DIRECTORY)
                .join(TRAILS),
            Shipper::Host,
        )
    } else {
        (
            root.join(crate::spaces::DIRECTORY)
                .join(space.to_string())
                .join(DIRECTORY)
                .join(TRAILS),
            Shipper::Space(*space.as_bytes()),
        )
    };
    let mut known = Vec::new();
    for class in subdirs(&trails)? {
        for digest in subdirs(&trails.join(&class))? {
            let dir = trails.join(&class).join(&digest);
            let meta = std::fs::read(dir.join(META))
                .map_err(|error| format!("reading {}: {error}", dir.join(META).display()))?;
            let meta = TrailMeta::decode(&meta)
                .map_err(|error| format!("{}: {error}", dir.join(META).display()))?;
            let checkpoints = dir.join(CHECKPOINTS);
            let checkpoint = ordered(subfiles(&checkpoints)?)
                .last()
                .map(|name| std::fs::read(checkpoints.join(name)))
                .transpose()
                .map_err(|error| format!("reading {}: {error}", checkpoints.display()))?
                .map(|envelope| envelope_digest(&envelope));
            let name = format!("{}:{}", meta.class, meta.resource);
            let acknowledged = shipped.of(shipper, &name).and_then(|acked| acked.through);
            known.push(Known {
                name,
                checkpoint,
                acknowledged,
            });
        }
    }
    known.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(known)
}

/// What a Host's audit `engine` holds of the trails of `space`, whatever backend keeps them: each
/// trail of the space with the digest of its last checkpoint, and what the Audit Plane
/// acknowledged of it when `shipped` holds that. A trail is the space's when the space keeps it
/// apart, or when its resource names the Plane of the one space of its kind in
/// `spaces`. Reads only: what `known_trails` reads from a volume's files, for the shared backend.
pub fn known_in(
    engine: &crate::audit::Engine,
    spaces: &crate::spaces::Spaces,
    space: PlaneId,
    shipped: Option<&crate::audit::ship::Shipped>,
) -> Result<Vec<Known>, String> {
    use crate::audit::ship::Shipper;
    let owner = |resource: &str| -> Option<PlaneId> {
        let plane = resource.strip_prefix("plane/")?.split('/').next()?;
        let kind = format!("{plane}-plane");
        let mut of_kind = spaces.iter().filter(|held| held.kind().as_str() == kind);
        match (of_kind.next(), of_kind.next()) {
            (Some(one), None) => Some(one.plane_id()),
            _ => None,
        }
    };
    let mut known = Vec::new();
    for (apart, class, resource) in engine.every_trail().map_err(|error| error.to_string())? {
        // A trail no space keeps apart and whose resource names no space's Plane is the Host's.
        let of = apart
            .map(PlaneId::from_bytes)
            .or_else(|| owner(&resource))
            .unwrap_or(PlaneId::HOST);
        if of != space {
            continue;
        }
        let listed = engine
            .checkpoints_in(apart, class, &resource, None)
            .map_err(|error| format!("{error:?}"))?;
        let last = ordered(listed.files.iter().map(|file| file.name.clone())).pop();
        let checkpoint = last
            .and_then(|name| listed.files.iter().find(|file| file.name == name))
            .map(|file| envelope_digest(&file.envelope));
        let name = format!("{}:{resource}", class.as_str());
        let shipper = if space == PlaneId::HOST {
            Shipper::Host
        } else {
            Shipper::Space(*space.as_bytes())
        };
        let acknowledged = shipped
            .and_then(|shipped| shipped.of(shipper, &name))
            .and_then(|acked| acked.through);
        known.push(Known {
            name,
            checkpoint,
            acknowledged,
        });
    }
    known.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(known)
}

fn subdirs(path: &Path) -> Result<Vec<String>, String> {
    entries(path, true)
}

fn subfiles(path: &Path) -> Result<Vec<String>, String> {
    Ok(entries(path, false)?
        .into_iter()
        .filter(|name| name.ends_with(crate::audit::checkpoint::CHECKPOINT_SUFFIX))
        .filter(|name| !name.ends_with(crate::audit::checkpoint::WITNESS_SUFFIX))
        .collect())
}

fn entries(path: &Path, dirs: bool) -> Result<Vec<String>, String> {
    let read = match std::fs::read_dir(path) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("reading {}: {error}", path.display())),
    };
    let mut names = Vec::new();
    for entry in read {
        let entry = entry.map_err(|error| format!("reading {}: {error}", path.display()))?;
        if entry.path().is_dir() == dirs {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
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

/// Judges what `exported` proves of the space `space` of the Host `host_id`, restored with `last`
/// as its last `security_seq` and `known` as its trails, under `keys`, the Host's `host.operations`
/// keys; `shortfalls` is what the Audit Planes show missing of the space's trails. Reads only.
pub fn reconcile(
    space: PlaneId,
    host_id: HostId,
    last: Option<SecuritySeq>,
    known: &[Known],
    exported: &[Exported],
    shortfalls: &[Shortfall],
    keys: &Keys,
) -> Outcome {
    let mut reads: BTreeMap<&str, Read> = BTreeMap::new();
    let mut security: BTreeMap<SecuritySeq, Vec<AuditRecord>> = BTreeMap::new();
    // The numbers in records no seal covers, each with its trail.
    let mut unsealed: BTreeMap<SecuritySeq, &str> = BTreeMap::new();
    for trail in exported {
        let read = match read_trail(trail, host_id, keys) {
            Ok(read) => read,
            Err(Verdict::NotReady(why)) => return Outcome::NotReady(why),
            Err(Verdict::Uncertain(why)) => return Outcome::Uncertain(why),
        };
        // The snapshot's checkpoint must be one of the trail's seals: the chain verifies from it.
        if let Some(Some(checkpoint)) = known
            .iter()
            .find(|held| held.name == trail.name)
            .map(|held| &held.checkpoint)
            && !read.seals.contains(checkpoint)
        {
            let missing = format!(
                "the trail `{}` does not hold the checkpoint the snapshot sealed last ({checkpoint})",
                trail.name
            );
            // The snapshot is of the life the Audit Plane refused: no start will ever bring it.
            return match shortfalls
                .iter()
                .find(|shown| shown.forked && shown.trail.as_ref() == Some(&trail.name))
            {
                Some(fork) => Outcome::Uncertain(format!("{missing}: {}", fork.shown)),
                None => Outcome::NotReady(missing),
            };
        }
        if let Some(acknowledged) = known
            .iter()
            .find(|held| held.name == trail.name)
            .and_then(|held| held.acknowledged)
            && read
                .records
                .keys()
                .next_back()
                .is_none_or(|last| *last < acknowledged)
        {
            return Outcome::Uncertain(format!(
                "audit_rollback: the Audit Plane no longer holds the record {acknowledged} of \
                 `{}`, which it acknowledged to the Host",
                trail.name
            ));
        }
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
    if let Some(missing) = known
        .iter()
        .find(|held| !exported.iter().any(|trail| trail.name == held.name))
    {
        return Outcome::NotReady(format!(
            "the trail `{}` the snapshot knew is not at the Audit Plane",
            missing.name
        ));
    }
    // What a hole at `number` is: a mutation held, that no seal covers, or a gap.
    let hole = |number: SecuritySeq, why: String| match unsealed.get(&number) {
        Some(trail) => unsealed_at(trail, number),
        None => Outcome::NotReady(why),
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
            return Outcome::NotReady("the space's security_seq is spent".to_owned());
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
        .find(|shortfall| shortfall.of_security() && !shortfall.covered(&reads))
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

enum Verdict {
    NotReady(String),
    Uncertain(String),
}

/// Reads `trail`'s segments into one chain: every record decoded, of the trail and the Host,
/// held once whichever segments hold it, each chained to the record before it; every seal
/// verified under `keys`, chained to the one before it, and naming the record it seals.
fn read_trail(trail: &Exported, host_id: HostId, keys: &Keys) -> Result<Read, Verdict> {
    let fork = |why: String| Verdict::NotReady(format!("the trail `{}`: {why}", trail.name));
    let mut records: BTreeMap<u64, (Digest, AuditRecord)> = BTreeMap::new();
    let mut handed_from = BTreeSet::new();
    for segment in &trail.segments {
        for bytes in &segment.records {
            let record = AuditRecord::decode(bytes)
                .map_err(|error| fork(format!("a record does not read: {error}")))?;
            if record.trail != trail.name || record.host_id != host_id {
                return Err(fork(format!(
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
                    return Err(fork(format!(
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
    // before cannot be proved.
    if let Some(from) = handed_from.iter().find(|from| {
        !trail
            .segments
            .iter()
            .any(|segment| &&segment.audit_plane == from)
    }) {
        return Err(Verdict::Uncertain(format!(
            "the trail `{}` was handed over from `{from}`, which did not answer",
            trail.name
        )));
    }
    // One chain: each record held names the digest of the one before it, when that one is held.
    let mut previous: Option<(u64, &Digest)> = None;
    for (seq, (digest, record)) in &records {
        if let Some((before, held)) = previous {
            if *seq != before + 1 {
                return Err(fork(format!(
                    "the records {} to {} are missing: a gap",
                    before + 1,
                    seq - 1
                )));
            }
            if record.previous != *held {
                return Err(fork(format!(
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
            let signed = keys
                .verify(envelope)
                .map_err(|why| fork(format!("a seal verifies by no key of the Host: {why}")))?;
            if signed.checkpoint.trail != trail.name || signed.checkpoint.host_id != host_id {
                return Err(fork("a seal of another trail or Host".to_owned()));
            }
            sealed.push((signed, envelope_digest(envelope)));
        }
    }
    // One chain, in the order its links give: across a handover, the seals the Audit Plane
    // before it kept and those the new one keeps, a silent checkpoint repeating the sequence of
    // the one before it included.
    sealed.sort_by(|a, b| a.1.cmp(&b.1));
    sealed.dedup_by(|a, b| a.1 == b.1);
    let sealed = chained(sealed).map_err(fork)?;
    let mut seals = BTreeSet::new();
    let mut sealed_through = None;
    for (index, (signed, digest)) in sealed.iter().enumerate() {
        if index > 0 && signed.checkpoint.previous_checkpoint != sealed[index - 1].1 {
            return Err(fork(format!(
                "the seal through {} does not chain to the seal before it: a fork",
                signed.checkpoint.last_seq
            )));
        }
        match records.get(&signed.checkpoint.last_seq) {
            Some((held, _)) if *held == signed.checkpoint.head_digest => {}
            Some(_) => {
                return Err(fork(format!(
                    "the seal through {} seals another record: a fork",
                    signed.checkpoint.last_seq
                )));
            }
            None => {
                return Err(fork(format!(
                    "the record {} a seal covers is not held",
                    signed.checkpoint.last_seq
                )));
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
