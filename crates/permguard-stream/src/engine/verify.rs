// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The offline check of a stream's directory (WP-5.7c, owner decisions of 2026-10-17): what
//! `streams verify <dir> --keys <file>` runs over a producer's `<resource>/<host>` directory or a
//! consumer's run, copied off a volume, reading it and changing nothing.
//!
//! | Check                     | A finding                                                        |
//! | ------------------------- | ---------------------------------------------------------------- |
//! | each batch file           | a signature, envelope or Merkle root that does not verify        |
//! | each run's batches        | a gap or an overlap between them, or a run they do not name      |
//! | the chain                 | a `previous_head` that is not genesis, the anchor's head or the  |
//! |                           | batch before                                                     |
//! | the anchor                | its checkpoint not verifying, not ending at `through`, not       |
//! |                           | carrying `terminal_head`, or not its last `covering` digest      |
//! | the records               | a record the journal holds at a sealed sequence that is not the  |
//! |                           | batch's                                                          |
//! | a run's successor         | its statement naming another run, an end the journal does not    |
//! |                           | hold, or a sealed watermark the run's batches do not reach       |
//!
//! Records past the last batch are unsealed, and noted. A producer's run statements are signed
//! under `host.operations`, not under the ring the batches are: given that ring's keys, each is
//! verified and one that does not verify is a finding; without them they are read as the journal
//! holds them, and noted (BUG-0116).
//!
//! A batch signed by a key the document revoked stands when it was signed before the key's
//! `compromised_at` (or, with none recorded, before its revocation), and is noted. Signed at or
//! after it, whoever held the key could have produced it, so it is a finding, unless a later batch
//! of the same run, signed by a key not compromised, chains over it: the rule the audit
//! checkpoints follow (BUG-0166).
//!
//! A view file (`STATE`, `ANCHOR`, `PRUNED`) whose checksum does not match is a finding naming it,
//! and every other check still runs (BUG-0117). An error is only a directory, a file or a key
//! document that cannot be read.

use anyhow::Context as _;
use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, read_hex};
use std::collections::BTreeMap;
use std::path::Path;

use permguard_core::keys::Jwk;
use permguard_host::streams::{StreamVerifier, Verdict};
use permguard_host_core::storage::write::read_view;
use permguard_host_core::storage::{Dir, format};

use super::anchor::{ANCHOR, Anchor, envelope_digest};
use super::batch::{GENESIS_HEAD, KeyView, SealedBatch};
use super::producer::{RECORDS, RUN_OPEN};
use super::{Descriptor, StreamError, decode_group};

/// The keys a stream's batches are verified with: what `keys export` prints for their ring.
#[derive(Debug, Clone, Default)]
pub struct Keys {
    pub keys: Vec<Jwk>,
    /// The keys the ring revoked, by `kid`.
    pub revoked: BTreeMap<String, Revocation>,
}

/// A key a ring revoked: when, and since when someone else may have held it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revocation {
    /// When it was revoked, in Unix seconds.
    pub at: Option<i64>,
    /// Since when it may have been held by someone else, in Unix seconds, when the operator knew.
    pub compromised_at: Option<i64>,
    pub reason: Option<String>,
}

impl Revocation {
    /// From when a signature by the key proves nothing: its compromise, or else its revocation.
    pub fn boundary(&self) -> Option<i64> {
        self.compromised_at.or(self.at)
    }

    fn describe(&self) -> String {
        let mut text = match self.at {
            Some(at) => format!("revoked at {}", permguard_core::time::to_rfc3339(at)),
            None => "revoked".to_owned(),
        };
        if let Some(compromised) = self.compromised_at {
            text.push_str(&format!(
                ", compromised since {}",
                permguard_core::time::to_rfc3339(compromised)
            ));
        }
        if let Some(reason) = self.reason.as_deref().filter(|reason| !reason.is_empty()) {
            text.push_str(&format!(" ({reason})"));
        }
        text
    }
}

/// How a verified signature stands against the revocations a key document carries (BUG-0165,
/// BUG-0166).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Signed by a key no ring revoked.
    Sound,
    /// Signed by a revoked key before its compromise, or before its revocation when no compromise
    /// is recorded: it stands, and is worth saying.
    Before(String),
    /// Signed at or after that moment, or at a time that does not read: whoever held the key could
    /// have produced it.
    Compromised(String),
}

impl Standing {
    pub fn is_compromised(&self) -> bool {
        matches!(self, Self::Compromised(_))
    }
}

impl Keys {
    /// How a signature by `kid`, made at `created_at` (RFC 3339, as an envelope states it),
    /// stands.
    pub fn standing(&self, kid: &str, created_at: &str) -> Standing {
        let Some(revocation) = self.revoked.get(kid) else {
            return Standing::Sound;
        };
        let signed = permguard_core::time::from_rfc3339(created_at);
        match (signed, revocation.boundary()) {
            (Some(signed), Some(boundary)) if signed < boundary => Standing::Before(format!(
                "signed by `{kid}` at {created_at}, before it was {}",
                revocation.describe()
            )),
            _ => Standing::Compromised(format!(
                "signed by `{kid}` at {created_at}, and it was {}: whoever held the key could \
                 have signed it",
                revocation.describe()
            )),
        }
    }
}

/// Seconds as a key export writes them, or as RFC 3339 text.
fn seconds(value: Option<&serde_json::Value>) -> Option<i64> {
    let value = value?;
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(permguard_core::time::from_rfc3339))
}

impl Keys {
    /// Reads a key document: `keys export` of the ring `ring` (its published and retained keys,
    /// and the kids it revoked), or a plain JWKS; a document of another ring, or with no key, is
    /// refused.
    pub fn from_document(text: &str, ring: &str) -> Result<Self, String> {
        let document: serde_json::Value =
            serde_json::from_str(text).map_err(|error| format!("not a key document: {error}"))?;
        if let Some(named) = document.get("ring")
            && !named
                .as_str()
                .is_some_and(|named| permguard_host_core::rings::of_kind(named, ring))
        {
            return Err(format!(
                "the key document is of the ring {named}, and the batches are signed under `{ring}`"
            ));
        }
        let mut keys: Vec<Jwk> = Vec::new();
        for value in document
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            keys.push(
                serde_json::from_value(value.clone())
                    .map_err(|error| format!("a published key: {error}"))?,
            );
        }
        for value in document
            .get("retained")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let jwk = value.get("jwk").cloned().unwrap_or_else(|| value.clone());
            keys.push(
                serde_json::from_value(jwk).map_err(|error| format!("a retained key: {error}"))?,
            );
        }
        if keys.is_empty() {
            return Err("the key document holds no key".to_owned());
        }
        let revoked = document
            .get("revoked")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let kid = entry.get("kid").and_then(serde_json::Value::as_str)?;
                Some((
                    kid.to_owned(),
                    Revocation {
                        at: seconds(entry.get("at")),
                        compromised_at: seconds(entry.get("compromised_at")),
                        reason: entry
                            .get("reason")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                    },
                ))
            })
            .collect();
        Ok(Self { keys, revoked })
    }
}

/// What the check found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// `producer` or `consumer`.
    pub role: String,
    /// The stream the batches name: plane, type and resource.
    pub stream: String,
    pub runs: u64,
    pub batches: u64,
    pub records: u64,
    /// Alterations: any makes the check fail.
    pub findings: Vec<String>,
    /// What holds and is worth saying: unsealed records, revoked keys, a pre-anchor prefix.
    pub notes: Vec<String>,
}

impl Report {
    /// Whether every check held.
    pub fn sound(&self) -> bool {
        self.findings.is_empty()
    }

    /// The report as text, one line per check and finding.
    pub fn render(&self) -> String {
        let mut lines = vec![format!(
            "{} {}: {} run(s), {} batch(es), {} record(s) checked",
            self.role, self.stream, self.runs, self.batches, self.records
        )];
        lines.extend(self.notes.iter().map(|note| format!("note: {note}")));
        lines.extend(
            self.findings
                .iter()
                .map(|finding| format!("finding: {finding}")),
        );
        lines.push(if self.sound() {
            "verified: every batch, chain, anchor and record holds".to_owned()
        } else {
            format!("NOT verified: {} finding(s)", self.findings.len())
        });
        lines.join("\n")
    }
}

/// What one run's check is given.
struct Run<'a> {
    role: &'static str,
    id: [u8; 16],
    /// The stream the run's statement names, when the journal holds it: every batch and the
    /// anchor must name the same.
    key: Option<KeyView>,
    /// The run's batch directory, absent when it never sealed.
    batches: Option<&'a Dir>,
    /// Where its `ANCHOR` lies.
    anchor_dir: Option<&'a Dir>,
    /// The records its journal holds, by sequence.
    records: &'a BTreeMap<u64, Vec<u8>>,
}

/// One run as the producer's journal holds it.
struct JournalRun {
    id: [u8; 16],
    /// The stream its statement names, and the descriptor version.
    key: KeyView,
    version: u32,
    /// Where its statement says the run before it ended, and how far that run was sealed.
    predecessor: Option<(super::run::RunEnd, Option<u64>)>,
    /// Opened below the journal's first frame, as STATE's base names it.
    from_base: bool,
    /// Its records, by sequence.
    records: BTreeMap<u64, Vec<u8>>,
}

impl JournalRun {
    fn of(statement: super::run::RunStatement, from_base: bool) -> Self {
        Self {
            id: statement.run_id,
            key: KeyView::of(&statement.key),
            version: statement.key.version,
            predecessor: statement
                .predecessor
                .map(|end| (end, statement.predecessor_sealed_seq)),
            from_base,
            records: BTreeMap::new(),
        }
    }
}

/// A view file as the check reads it.
enum View {
    Absent,
    Held(Vec<u8>),
    /// Its checksum does not match: the finding is already recorded.
    Damaged,
}

/// Reads the view file `name` of `dir`. One whose checksum does not match is a finding naming it,
/// `what` saying whose it is, and the check goes on without it (BUG-0117).
fn view(dir: &Dir, name: &str, what: &str, report: &mut Report) -> Result<View, StreamError> {
    match read_view(dir, name, format::VIEW) {
        Ok(Some(bytes)) => Ok(View::Held(bytes)),
        Ok(None) => Ok(View::Absent),
        Err(permguard_host_core::storage::StorageError::Corruption(detail)) => {
            report
                .findings
                .push(format!("{what}`{name}` does not read: {detail}"));
            Ok(View::Damaged)
        }
        Err(error) => Err(error.into()),
    }
}

/// How far one run's batches reached.
struct Checked {
    sealed: u64,
}

/// The batch files of `dir`, `(first, last, name)`, in order.
fn batch_files(dir: &Dir) -> Result<Vec<(u64, u64, String)>, StreamError> {
    let mut found = Vec::new();
    for name in dir.names()? {
        let Some((first, last)) = name
            .strip_suffix(".jws")
            .and_then(|range| range.split_once('-'))
            .and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)))
        else {
            continue;
        };
        found.push((first, last, name));
    }
    found.sort();
    Ok(found)
}

fn statement_of(envelope: &[u8]) -> Result<super::run::RunStatement, StreamError> {
    super::run::RunStatement::decode(
        permguard_objects::cose::Sign1::decode(envelope)
            .map_err(|error| StreamError::Invalid(error.to_string()))?
            .payload_unverified(),
    )
}

/// The statement `envelope` carries; verified under `run_keys` when there are any, one that does
/// not verify a finding `what` names, and read as it is so every other check still runs.
fn statement_checked(
    envelope: &[u8],
    run_keys: &[Jwk],
    what: &str,
    report: &mut Report,
) -> Result<super::run::RunStatement, StreamError> {
    let statement = statement_of(envelope)?;
    if !run_keys.is_empty()
        && let Err(error) = super::run::RunStatement::verify_among(envelope, run_keys)
    {
        report.findings.push(format!(
            "{what}: its run statement does not verify under the `host.operations` keys given: \
             {error}"
        ));
    }
    Ok(statement)
}

/// Checks the stream directory `path`, a producer's or a consumer run's, its batches verified
/// under `keys` and the descriptor among `descriptors` they name. An error is a directory or file
/// that cannot be read; anything damaged or altered inside it is a finding (after the review).
pub fn verify_directory(
    path: &Path,
    keys: &Keys,
    descriptors: &[Descriptor],
) -> Result<Report, StreamError> {
    verify_directory_under(path, keys, &[], descriptors)
}

/// [`verify_directory`], a producer's run statements verified under `run_keys`, its
/// `host.operations` public keys; none reads them as the journal holds them, and notes it
/// (BUG-0116).
pub fn verify_directory_under(
    path: &Path,
    keys: &Keys,
    run_keys: &[Jwk],
    descriptors: &[Descriptor],
) -> Result<Report, StreamError> {
    let dir = Dir::open(path)?;
    let subdirs = dir.subdirs()?;
    if !subdirs.iter().any(|name| name == "records") {
        return Err(StreamError::Invalid(format!(
            "{} is neither a producer stream nor a consumer run: it holds no `records`",
            path.display()
        )));
    }
    let batches = if subdirs.iter().any(|name| name == "batches") {
        Some(dir.subdir("batches", false)?)
    } else {
        None
    };
    let mut report = Report::default();
    let (frames, torn) = match permguard_host_core::storage::journal::read_frames_and_tail(
        &dir.subdir("records", false)?,
    ) {
        Ok(read) => read,
        Err(permguard_host_core::storage::StorageError::Corruption(detail)) => {
            report.role = "stream".to_owned();
            report
                .findings
                .push(format!("the journal does not read: {detail}"));
            return Ok(report);
        }
        Err(error) => return Err(error.into()),
    };
    if torn {
        report.notes.push(
            "the journal's last segment ends in a torn frame: an append under way, or damage"
                .to_owned(),
        );
    }
    let (state_bytes, state_damaged) = match view(&dir, "STATE", "", &mut report)? {
        View::Held(bytes) => (Some(bytes), false),
        View::Absent => (None, false),
        View::Damaged => (None, true),
    };
    let producer_state = state_bytes
        .as_ref()
        .and_then(|bytes| super::state::State::decode(bytes).ok());
    // Without a STATE that reads, a producer is still told by its layout: one batch directory a
    // run, where a consumer run holds its batch files directly.
    let runs_laid_out = state_damaged
        && batches
            .as_ref()
            .map(Dir::subdirs)
            .transpose()?
            .is_some_and(|runs| !runs.is_empty());
    let is_producer = producer_state.is_some()
        || runs_laid_out
        || frames.iter().any(|frame| frame.kind == RUN_OPEN);
    if is_producer {
        verify_producer(
            path,
            &dir,
            batches.as_ref(),
            &frames,
            producer_state,
            state_bytes.is_some(),
            state_damaged,
            keys,
            run_keys,
            descriptors,
            &mut report,
        )?;
    } else {
        verify_consumer(
            path,
            &dir,
            batches.as_ref(),
            &frames,
            state_bytes,
            keys,
            descriptors,
            &mut report,
        )?;
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn verify_producer(
    path: &Path,
    dir: &Dir,
    batches: Option<&Dir>,
    frames: &[permguard_host_core::storage::journal::Frame],
    state: Option<super::state::State>,
    state_held: bool,
    state_damaged: bool,
    keys: &Keys,
    run_keys: &[Jwk],
    descriptors: &[Descriptor],
    report: &mut Report,
) -> Result<(), StreamError> {
    report.role = "producer".to_owned();
    if state_held && state.is_none() {
        report.findings.push("its STATE does not decode".to_owned());
    }
    // The runs the journal holds, from STATE's base on, each with the stream its statement names.
    let mut runs: Vec<JournalRun> = Vec::new();
    if let Some(base) = state.as_ref().and_then(|state| state.base.as_ref()) {
        match statement_checked(&base.statement, run_keys, "STATE's base", report) {
            Ok(statement) => runs.push(JournalRun::of(statement, true)),
            Err(error) => report
                .findings
                .push(format!("STATE's base names no run: {error}")),
        }
    }
    let opens = frames.iter().any(|frame| frame.kind == RUN_OPEN);
    if run_keys.is_empty() && (opens || !runs.is_empty()) {
        report.notes.push(
            "the run statements are read as the journal holds them: no `host.operations` keys \
             were given to verify them"
                .to_owned(),
        );
    }
    for frame in frames {
        match frame.kind {
            RUN_OPEN => match statement_checked(
                &frame.payload,
                run_keys,
                &format!("frame {}", frame.index),
                report,
            ) {
                Ok(statement) => runs.push(JournalRun::of(statement, false)),
                Err(error) => {
                    report
                        .findings
                        .push(format!("frame {} opens no run: {error}", frame.index));
                    return Ok(());
                }
            },
            RECORDS => {
                let Some(JournalRun { records, .. }) = runs.last_mut() else {
                    // The run these records continue is named by the STATE that does not read:
                    // its batches are still checked, without the journal beside them.
                    if state_damaged {
                        continue;
                    }
                    report
                        .findings
                        .push(format!("frame {} holds records outside a run", frame.index));
                    return Ok(());
                };
                match decode_group(&frame.payload) {
                    Ok((first, group)) => {
                        for (offset, record) in group.into_iter().enumerate() {
                            records.insert(first + offset as u64, record);
                        }
                    }
                    Err(error) => {
                        report
                            .findings
                            .push(format!("frame {} does not decode: {error}", frame.index));
                        return Ok(());
                    }
                }
            }
            _ => {}
        }
    }
    // The producer the directory is named by, `<host_id>` in hex, in either case since a copy may
    // come from a volume that keeps none. A copy may have a name of its own, which claims nothing.
    let named = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(read_hex)
        .map(HostId::from_bytes);
    // One stream: every run's, and the directory's producer.
    if let Some(JournalRun { key, .. }) = runs.first() {
        report.stream = format!("{}/{}/{}", key.plane, key.stream_type, key.resource);
        if runs.iter().any(|run| run.key != *key) {
            report
                .findings
                .push("the journal's runs name more than one stream".to_owned());
        }
        if let Some(producer) = named
            && producer != key.producer_host_id
        {
            report.findings.push(format!(
                "the directory is producer {}'s, and its runs name {}",
                producer.hex(),
                key.producer_host_id.hyphenated()
            ));
        }
    }
    let run_dirs: Vec<String> = match batches {
        Some(batches) => batches.subdirs()?,
        None => Vec::new(),
    };
    let signed = state.as_ref().map(|state| (state.run_id, state.signed_seq));
    // Each run's id, what its batches reach and its last record: a run the seal passed holds
    // batches through its end (BUG-0116).
    let mut reached: Vec<([u8; 16], u64, u64)> = Vec::new();
    for JournalRun {
        id, key, records, ..
    } in &runs
    {
        let name = hex(id);
        let run_dir = match batches {
            Some(batches) if run_dirs.contains(&name) => Some(batches.subdir(&name, false)?),
            _ => None,
        };
        let checked = check_run(
            &Run {
                role: "producer",
                id: *id,
                key: Some(key.clone()),
                batches: run_dir.as_ref(),
                anchor_dir: run_dir.as_ref(),
                records,
            },
            keys,
            descriptors,
            report,
        )?;
        if let Some((run, signed_seq)) = signed
            && run == *id
            && checked.sealed < signed_seq
        {
            report.findings.push(format!(
                "run {name}: STATE says it was sealed through {signed_seq}, and its batches reach \
                 {}",
                checked.sealed
            ));
        }
        reached.push((
            *id,
            checked.sealed,
            records.keys().next_back().copied().unwrap_or(0),
        ));
        report.runs += 1;
    }
    // Each run's successor names where it ended and how far it was sealed, under the producer's
    // signature: what its journal holds ends there, and its batches reach that far (BUG-0116).
    let mut claimed = vec![0u64; runs.len()];
    for (index, run) in runs.iter().enumerate() {
        let Some((end, sealed)) = &run.predecessor else {
            continue;
        };
        let Some(previous) = index.checked_sub(1).map(|at| &runs[at]) else {
            continue;
        };
        if end.run_id != previous.id {
            report.findings.push(format!(
                "run {}: its statement succeeds run {}, and the journal holds run {} before it",
                hex(&run.id),
                hex(&end.run_id),
                hex(&previous.id)
            ));
            continue;
        }
        let last = previous.records.keys().next_back().copied();
        if last.is_some_and(|last| last != end.last_seq)
            || (last.is_none() && !previous.from_base && end.last_seq > 0)
        {
            report.findings.push(format!(
                "run {}: its journal ends at sequence {}, and its successor's statement says it \
                 ended at {}",
                hex(&previous.id),
                last.unwrap_or(0),
                end.last_seq
            ));
        } else if let Some(record) = previous.records.get(&end.last_seq)
            && let Some(descriptor) = descriptors.iter().find(|descriptor| {
                descriptor.plane == previous.key.plane
                    && descriptor.stream_type == previous.key.stream_type
                    && descriptor.version == previous.version
            })
            && super::record_digest(descriptor.record_domain, record) != end.last_record_digest
        {
            report.findings.push(format!(
                "run {}: the journal's record {} is not the last one its successor's statement \
                 names",
                hex(&previous.id),
                end.last_seq
            ));
        }
        claimed[index - 1] = sealed.unwrap_or(0);
    }
    // The seal moves to a run only once every run before it is sealed through its end: a run
    // whose batches do not reach what its successor says was sealed, or that a later one's
    // batches or STATE passed and whose batches do not reach its last record, lost batches it
    // was sealed with, and whatever it holds past them is no longer covered.
    for (index, (id, sealed, last)) in reached.iter().enumerate() {
        let later = &reached[index + 1..];
        let passed = later.iter().any(|(_, sealed, _)| *sealed > 0)
            || signed
                .is_some_and(|(run, seq)| seq > 0 && later.iter().any(|(later, ..)| *later == run));
        if passed && sealed < last {
            report.findings.push(format!(
                "run {}: the seal passed it, and its batches reach {sealed} of its {last} \
                 record(s): the batches it was sealed with are missing",
                hex(id)
            ));
        } else if *sealed < claimed[index] {
            report.findings.push(format!(
                "run {}: its successor's statement says it was sealed through {}, and its \
                 batches reach {sealed}: the batches it was sealed with are missing",
                hex(id),
                claimed[index]
            ));
        }
    }
    // A batch directory of a run the journal no longer holds: only a run every batch of which its
    // anchor covers, its frames all gone with the prefix.
    for name in run_dirs {
        let Some(id) = read_hex(&name) else {
            report
                .findings
                .push(format!("`batches/{name}` names no run"));
            continue;
        };
        if runs.iter().any(|run| run.id == id) {
            continue;
        }
        let run_dir = batches
            .map(|batches| batches.subdir(&name, false))
            .transpose()?;
        let Some(run_dir) = run_dir else { continue };
        // A damaged anchor is named by the run's own check, which goes on from the first batch.
        let (anchor, anchor_damaged) = match read_view(&run_dir, ANCHOR, format::VIEW) {
            Ok(Some(bytes)) => match Anchor::decode(&bytes) {
                Ok(anchor) => (Some(anchor), false),
                Err(error) => {
                    report
                        .findings
                        .push(format!("run {name}: its anchor does not decode: {error}"));
                    continue;
                }
            },
            Ok(None) => (None, false),
            Err(permguard_host_core::storage::StorageError::Corruption(_)) => (None, true),
            Err(error) => return Err(error.into()),
        };
        // Without a STATE that reads, the journal cannot say which run it holds: every run's
        // batches are checked on their own.
        let covered = state_damaged
            || anchor_damaged
            || anchor.as_ref().is_some_and(|anchor| {
                batch_files(&run_dir)
                    .is_ok_and(|files| files.iter().all(|(_, last, _)| *last <= anchor.through))
            });
        if !covered {
            report.findings.push(format!(
                "run {name}: batches of a run the journal does not hold"
            ));
            continue;
        }
        let empty = BTreeMap::new();
        check_run(
            &Run {
                role: "producer",
                id,
                key: runs.first().map(|run| run.key.clone()),
                batches: Some(&run_dir),
                anchor_dir: Some(&run_dir),
                records: &empty,
            },
            keys,
            descriptors,
            report,
        )?;
        report.runs += 1;
    }
    let _ = dir;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_consumer(
    path: &Path,
    dir: &Dir,
    batches: Option<&Dir>,
    frames: &[permguard_host_core::storage::journal::Frame],
    state_bytes: Option<Vec<u8>>,
    keys: &Keys,
    descriptors: &[Descriptor],
    report: &mut Report,
) -> Result<(), StreamError> {
    report.role = "consumer".to_owned();
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let id = read_hex(name).ok_or_else(|| {
        StreamError::Invalid(format!(
            "a consumer run's directory is named by its run, and `{name}` is not one"
        ))
    })?;
    let state = match state_bytes.map(|bytes| super::consumer::ConsumerState::decode(&bytes)) {
        Some(Ok(state)) => Some(state),
        Some(Err(error)) => {
            report
                .findings
                .push(format!("its STATE does not decode: {error}"));
            None
        }
        None => None,
    };
    let mut records = BTreeMap::new();
    for frame in frames {
        if frame.kind == RECORDS {
            match decode_group(&frame.payload) {
                Ok((first, group)) => {
                    for (offset, record) in group.into_iter().enumerate() {
                        records.insert(first + offset as u64, record);
                    }
                }
                Err(error) => {
                    report
                        .findings
                        .push(format!("frame {} does not decode: {error}", frame.index));
                    return Ok(());
                }
            }
        }
    }
    let checked = check_run(
        &Run {
            role: "consumer",
            id,
            key: None,
            batches,
            anchor_dir: Some(dir),
            records: &records,
        },
        keys,
        descriptors,
        report,
    )?;
    report.runs += 1;
    if let Some(state) = state
        && state.acked > checked.sealed
    {
        report.findings.push(format!(
            "its STATE says {} was acknowledged, and its batches reach {}",
            state.acked, checked.sealed
        ));
    }
    Ok(())
}

/// The stream the directory `path` holds, as its own files name it, nothing verified: the first
/// run its journal opens, the one its STATE keeps, its anchor's checkpoint or its first batch that
/// reads. `None` where no file of it names a stream.
fn stream_named(path: &Path) -> Option<KeyView> {
    let dir = Dir::open(path).ok()?;
    let of_statement = |envelope: &[u8]| {
        statement_of(envelope)
            .ok()
            .map(|statement| KeyView::of(&statement.key))
    };
    let of_batch = |bytes: &[u8]| {
        SealedBatch::decode(bytes)
            .and_then(|batch| batch.envelope_unverified())
            .ok()
            .map(|envelope| envelope.stream_key)
    };
    let view = |name: &str| read_view(&dir, name, format::VIEW).ok().flatten();

    if let Ok((frames, _)) = dir
        .subdir("records", false)
        .and_then(|records| permguard_host_core::storage::journal::read_frames_and_tail(&records))
        && let Some(key) = frames
            .iter()
            .filter(|frame| frame.kind == RUN_OPEN)
            .find_map(|frame| of_statement(&frame.payload))
    {
        return Some(key);
    }
    if let Some(base) = view("STATE")
        .and_then(|bytes| super::state::State::decode(&bytes).ok())
        .and_then(|state| state.base)
        && let Some(key) = of_statement(&base.statement)
    {
        return Some(key);
    }
    if let Some(anchor) = view(ANCHOR).and_then(|bytes| Anchor::decode(&bytes).ok())
        && let Some(key) = of_batch(&anchor.checkpoint)
    {
        return Some(key);
    }
    let batches = dir.subdir("batches", false).ok()?;
    let runs = batches.subdirs().unwrap_or_default();
    let held = runs
        .iter()
        .filter_map(|run| batches.subdir(run, false).ok());
    std::iter::once(&batches)
        .chain(held.collect::<Vec<_>>().iter())
        .find_map(|dir| {
            batch_files(dir)
                .unwrap_or_default()
                .into_iter()
                .find_map(|(_, _, name)| of_batch(&dir.read(&name).ok()??))
        })
}

/// The offline check of the streams `descriptors` describe, one Plane's: what its module gives
/// `streams verify`.
pub struct Verifier {
    descriptors: Vec<Descriptor>,
}

impl Verifier {
    /// The check over `descriptors`; `None` over none, for a build that carries no stream.
    pub fn over(descriptors: Vec<Descriptor>) -> Option<Self> {
        (!descriptors.is_empty()).then_some(Self { descriptors })
    }

    /// The descriptor of the stream `directory` names.
    fn described(&self, directory: &Path) -> Option<&Descriptor> {
        let named = stream_named(directory)?;
        self.descriptors.iter().find(|descriptor| {
            descriptor.plane == named.plane && descriptor.stream_type == named.stream_type
        })
    }
}

impl StreamVerifier for Verifier {
    fn describes(&self, directory: &Path) -> bool {
        self.described(directory).is_some()
    }

    fn verify(
        &self,
        directory: &Path,
        keys: &Path,
        run_keys: Option<&Path>,
    ) -> anyhow::Result<Verdict> {
        let text = std::fs::read_to_string(keys)
            .with_context(|| format!("reading the keys in {}", keys.display()))?;
        // A directory that names none of these streams is read as the first one's: what is wrong
        // with it is a finding, and its keys are still those of a ring this build knows.
        let ring = self
            .described(directory)
            .or(self.descriptors.first())
            .map_or("", |descriptor| descriptor.ring);
        let keys = Keys::from_document(&text, ring)
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("reading the keys in {}", keys.display()))?;
        let run_keys = match run_keys {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading the run keys in {}", path.display()))?;
                Keys::from_document(&text, permguard_host_core::rings::HOST_OPERATIONS)
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("reading the run keys in {}", path.display()))?
                    .keys
            }
            None => Vec::new(),
        };
        let report = verify_directory_under(directory, &keys, &run_keys, &self.descriptors)
            .map_err(|error| anyhow::anyhow!("{error}"))
            .with_context(|| format!("checking the stream in {}", directory.display()))?;

        Ok(Verdict {
            report: report.render(),
            findings: report.findings.len(),
        })
    }
}

/// The descriptor a batch names, among `descriptors`.
fn descriptor_of<'a>(
    descriptors: &'a [Descriptor],
    batch: &SealedBatch,
) -> Result<&'a Descriptor, String> {
    let envelope = batch
        .envelope_unverified()
        .map_err(|error| error.to_string())?;
    descriptors
        .iter()
        .find(|descriptor| {
            descriptor.plane == envelope.stream_key.plane
                && descriptor.stream_type == envelope.stream_key.stream_type
                && descriptor.version == envelope.descriptor_version
        })
        .ok_or_else(|| {
            format!(
                "a batch of `{}/{}` version {}, a stream this build does not describe",
                envelope.stream_key.plane,
                envelope.stream_key.stream_type,
                envelope.descriptor_version
            )
        })
}

fn check_run(
    run: &Run<'_>,
    keys: &Keys,
    descriptors: &[Descriptor],
    report: &mut Report,
) -> Result<Checked, StreamError> {
    let run_hex = hex(&run.id);
    let mut stream = run.key.clone();
    let verify = |bytes: &[u8], what: &str, report: &mut Report, stream: &mut Option<KeyView>| {
        let batch = match SealedBatch::decode(bytes) {
            Ok(batch) => batch,
            Err(error) => {
                report
                    .findings
                    .push(format!("run {run_hex}: {what} does not decode: {error}"));
                return None;
            }
        };
        let descriptor = match descriptor_of(descriptors, &batch) {
            Ok(descriptor) => descriptor,
            Err(detail) => {
                report
                    .findings
                    .push(format!("run {run_hex}: {what}: {detail}"));
                return None;
            }
        };
        match batch.verify(&keys.keys, descriptor.batch_typ, descriptor.record_domain) {
            Ok((envelope, records)) => {
                match stream {
                    Some(key) if *key != envelope.stream_key => {
                        report.findings.push(format!(
                            "run {run_hex}: {what} is of another stream, `{}/{}/{}`",
                            envelope.stream_key.plane,
                            envelope.stream_key.stream_type,
                            envelope.stream_key.resource
                        ));
                        return None;
                    }
                    Some(_) => {}
                    None => *stream = Some(envelope.stream_key.clone()),
                }
                if report.stream.is_empty() {
                    report.stream = format!(
                        "{}/{}/{}",
                        envelope.stream_key.plane,
                        envelope.stream_key.stream_type,
                        envelope.stream_key.resource
                    );
                }
                if envelope.run != run_hex {
                    report
                        .findings
                        .push(format!("run {run_hex}: {what} names run {}", envelope.run));
                    return None;
                }
                let standing = batch
                    .kid()
                    .map(|kid| keys.standing(&kid, &envelope.created_at))
                    .unwrap_or(Standing::Sound);
                Some((envelope, records, standing))
            }
            Err(error) => {
                report
                    .findings
                    .push(format!("run {run_hex}: {what} does not verify: {error}"));
                None
            }
        }
    };

    // The anchor, then where the batches start: after it, after a pre-anchor mark, or at 1.
    // A damaged anchor leaves where the batches start unknown: they are checked from the first
    // one held, the head below it not kept.
    let mut start_unknown = false;
    let whose = format!("run {run_hex}: ");
    let anchor = match run.anchor_dir {
        Some(dir) => match view(dir, ANCHOR, &whose, report)? {
            View::Held(bytes) => match Anchor::decode(&bytes) {
                Ok(anchor) => Some(anchor),
                Err(error) => {
                    report.findings.push(format!(
                        "run {run_hex}: its anchor does not decode: {error}"
                    ));
                    return Ok(Checked { sealed: 0 });
                }
            },
            View::Damaged => {
                start_unknown = true;
                None
            }
            View::Absent => None,
        },
        None => None,
    };
    // A producer run's pruned mark is read even under an anchor, so damage to it is seen.
    let pruned = match run.batches {
        Some(batches) if run.role == "producer" => match view(batches, "PRUNED", &whose, report)? {
            View::Held(bytes) => Some(bytes),
            View::Damaged => {
                start_unknown |= anchor.is_none();
                None
            }
            View::Absent => None,
        },
        _ => None,
    };
    // Every signature verified, in chain order, and how it stands against the revocations.
    let mut signed: Vec<(String, Standing)> = Vec::new();
    let (mut expected, mut previous) = (1u64, Some(GENESIS_HEAD.to_owned()));
    let mut below = 0u64;
    if let Some(anchor) = &anchor {
        if anchor.run != run.id {
            report.findings.push(format!(
                "run {run_hex}: its anchor names run {}",
                hex(&anchor.run)
            ));
        }
        if let Some(key) = &stream
            && anchor.resource != key.resource
        {
            report.findings.push(format!(
                "run {run_hex}: its anchor is of resource `{}`",
                anchor.resource
            ));
        }
        if let Some((envelope, _, standing)) = verify(
            &anchor.checkpoint,
            "the anchor's checkpoint",
            report,
            &mut stream,
        ) {
            signed.push(("the anchor's checkpoint".to_owned(), standing));
            if envelope.last_seq != anchor.through || envelope.head != anchor.terminal_head {
                report.findings.push(format!(
                    "run {run_hex}: the anchor's checkpoint ends at {} with another head than \
                     the anchor's `through` {}",
                    envelope.last_seq, anchor.through
                ));
            }
            if envelope_digest(&envelope).ok().as_ref() != anchor.covering.last() {
                report.findings.push(format!(
                    "run {run_hex}: the anchor's checkpoint is not the last batch it covers"
                ));
            }
        }
        expected = anchor.through + 1;
        below = anchor.through;
        previous = Some(anchor.terminal_head.clone());
    } else if !start_unknown && let Some(bytes) = pruned {
        // A run the WP-5.4 shipping loop truncated before anchors existed: its mark says where
        // the batches start, and the head below them is not kept.
        let mark = super::codec::Map::read(&bytes, "a pruned mark").and_then(|mut map| map.uint(1));
        match mark {
            Ok(mark) if mark > 0 => {
                report.notes.push(format!(
                    "run {run_hex}: deleted through {mark} before anchors existed; the head below \
                     is not kept"
                ));
                expected = mark + 1;
                below = mark;
                previous = None;
            }
            Ok(_) => {}
            Err(error) => report
                .findings
                .push(format!("run {run_hex}: its pruned mark: {error}")),
        }
    }

    let mut sealed = below;
    let files = match run.batches {
        Some(batches) => batch_files(batches)?,
        None => Vec::new(),
    };
    if start_unknown && let Some((first, _, _)) = files.first() {
        expected = *first;
        below = first.saturating_sub(1);
        previous = None;
    }
    let first_held = run.records.keys().next().copied();
    let count = files.iter().filter(|(_, last, _)| *last > below).count();
    let mut seen = 0usize;
    for (first, last, name) in files {
        if last <= below {
            // Below the anchor: a file a crash left before its deletion.
            continue;
        }
        seen += 1;
        let Some(batches) = run.batches else { break };
        let bytes = match batches.read(&name) {
            Ok(bytes) => bytes.unwrap_or_default(),
            Err(error @ permguard_host_core::storage::StorageError::Corruption(_)) => {
                let _ = error;
                report
                    .findings
                    .push(format!("run {run_hex}: batch `{name}` does not read"));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let Some((envelope, records, standing)) =
            verify(&bytes, &format!("batch `{name}`"), report, &mut stream)
        else {
            continue;
        };
        signed.push((format!("batch `{name}`"), standing));
        report.batches += 1;
        if envelope.first_seq != first || envelope.last_seq != last {
            report.findings.push(format!(
                "run {run_hex}: batch `{name}` holds {}-{}",
                envelope.first_seq, envelope.last_seq
            ));
        }
        if envelope.first_seq != expected {
            report.findings.push(format!(
                "run {run_hex}: batch `{name}` starts at {}, and {expected} was next",
                envelope.first_seq
            ));
        }
        if let Some(previous) = &previous
            && &envelope.previous_head != previous
        {
            report.findings.push(format!(
                "run {run_hex}: batch `{name}` does not continue the chain"
            ));
        }
        let last_batch = seen == count;
        for (offset, record) in records.iter().enumerate() {
            let seq = envelope.first_seq + offset as u64;
            report.records += 1;
            match run.records.get(&seq) {
                Some(held) if held != record => report.findings.push(format!(
                    "run {run_hex}: the journal's record {seq} is not the one batch `{name}` signed"
                )),
                Some(_) => {}
                // Held from `first_held` on, every sealed record is in the journal; a consumer's
                // last batch may lack its records, a crash between its file and them.
                None if first_held.is_some_and(|held| seq >= held)
                    || (first_held.is_none() && run.role == "producer" && seq > below) =>
                {
                    if run.role == "consumer" && last_batch {
                        report.notes.push(format!(
                            "run {run_hex}: batch `{name}`'s record {seq} is not in the journal yet"
                        ));
                    } else {
                        report.findings.push(format!(
                            "run {run_hex}: the journal lacks record {seq}, which batch `{name}` \
                             signed"
                        ));
                    }
                }
                None => {}
            }
        }
        previous = Some(envelope.head.clone());
        expected = envelope.last_seq + 1;
        sealed = envelope.last_seq;
    }
    for (index, (what, standing)) in signed.iter().enumerate() {
        match standing {
            Standing::Sound => {}
            Standing::Before(detail) => report
                .notes
                .push(format!("run {run_hex}: {what} is {detail}; it stands")),
            Standing::Compromised(detail) => match signed[index + 1..]
                .iter()
                .find(|(_, later)| !later.is_compromised())
            {
                Some((later, _)) => report.notes.push(format!(
                    "run {run_hex}: {what} is {detail}; it stands, as {later}, signed by a key \
                     not compromised, chains over it"
                )),
                None => report.findings.push(format!(
                    "run {run_hex}: {what} is {detail}, and no later batch signed by a key not \
                     compromised chains over it"
                )),
            },
        }
    }
    let unsealed = run.records.keys().filter(|seq| **seq > sealed).count();
    if unsealed > 0 {
        if run.role == "consumer" {
            report.findings.push(format!(
                "run {run_hex}: {unsealed} record(s) no batch signed"
            ));
        } else {
            report.notes.push(format!(
                "run {run_hex}: {unsealed} record(s) past the last batch, not yet sealed"
            ));
        }
    }
    Ok(Checked { sealed })
}
